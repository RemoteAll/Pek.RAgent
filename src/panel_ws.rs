//! 平台实时通道（Pek.RAgent → Pek.RPanlServer WebSocket）。
//!
//! 配置「平台接入令牌」（`AutoUpgradeToken`）后启用：
//! - 上行：`register`（节点信息 + 子应用清单）/ `heartbeat`（机器数据，60 秒；子应用清单变化才带）
//!   / `appUpgradeResult`（远程应用升级回执）——平台「服务器节点」页可见；
//! - 下行：`checkUpgrade`（立即检查代理自升级）/ `appUpgrade`（下载并部署**已有**子应用包）。
//!
//! 连接地址从自动升级源（`AutoUpgradeUrl`）推导：`scheme://host[:port]` + `/store/agents/ws`
//! （http → ws、https → wss）；断线由 dhrust `WsClient` 会话层自动重连（指数退避），
//! 配置变更（地址/令牌）在 30 秒内自动换连。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};

use dhrust::net::ws::{WsClient, WsClientOptions, WsHooks, WsMessage};

use crate::config::AgentConfig;
use crate::manager::AppManager;
use crate::util;

/// 进程内启动时刻（心跳上报运行时长）。
static STARTED: OnceLock<Instant> = OnceLock::new();
/// 当前连接状态（会话钩子维护；面板状态展示用）。
static CONNECTED: AtomicBool = AtomicBool::new(false);
/// 是否处于「等待平台批准」状态（配对模式，平台已回 `pairPending`）。
static PAIR_PENDING: AtomicBool = AtomicBool::new(false);
/// 当前会话的客户端句柄（平台判定标识重复时用于立即断开触发重连）。
static CURRENT: OnceLock<std::sync::Mutex<Option<WsClient>>> = OnceLock::new();

/// 当前是否已连接平台（令牌未配置/连接中均返回 false）。
pub fn connected() -> bool {
    CONNECTED.load(Ordering::Relaxed)
}

/// 证书部署串行锁（同一时刻只允许一个任务改配置）。
static DEPLOY_BUSY: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// 应用升级串行锁（同一时刻只允许一个应用包部署，避免两个任务同时改同一应用目录）。
static APP_UPGRADE_BUSY: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// 上次上报的子应用清单签名（心跳仅在变化时携带 `apps`，平台侧 `null` = 保留旧值）。
static APPS_SIGNATURE: OnceLock<std::sync::Mutex<String>> = OnceLock::new();

/// 上次上报的 **C# 星尘**子服务清单签名（同上口径；与 Rust 版应用分开比对）。
static CSTAR_SIGNATURE: OnceLock<std::sync::Mutex<String>> = OnceLock::new();

/// 是否启用（升级源地址非空，且「有令牌」或「开配对」）。
pub fn enabled(cfg: &AgentConfig) -> bool {
    !cfg.auto_upgrade_url.trim().is_empty()
        && (!cfg.auto_upgrade_token.trim().is_empty() || cfg.pairing_enabled)
}

/// 当前是否处于「已接入、等待平台批准」状态（面板展示用）。
pub fn pairing_pending() -> bool {
    PAIR_PENDING.load(Ordering::Relaxed)
}

/// 最近一次连接失败/断开的原因（面板诊断展示用）。
static LAST_ERROR: OnceLock<std::sync::Mutex<String>> = OnceLock::new();

pub fn last_error() -> String {
    LAST_ERROR
        .get_or_init(|| std::sync::Mutex::new(String::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// 当前实际连接的目标地址（由升级源推导；面板展示"到底连的哪台"）。
pub fn target_url(cfg: &AgentConfig) -> String {
    ws_url(cfg).unwrap_or_default()
}

/// 向平台发送一条上行事件（未连接时静默忽略）。
///
/// 用于把本机执行结果回报平台（如 `rebootResult`），避免"平台点了没反应、原因只在节点日志里"。
pub fn send_event(agent_id: &str, mut v: Json) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("agentId".to_string(), Json::String(agent_id.to_string()));
    }
    // 发送失败必须留痕：平台侧只会看到「N 秒内未回执」，若节点侧也一片空白就无从定位
    // （2026-11-18 在线查看文件 15s 超时即此类：文件大小/版本均已排除）。
    let kind = v
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let text = v.to_string();
    let bytes = text.len();
    let client = CURRENT
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(client) = client else {
        util::log_error(&format!(
            "上行事件未发送（type={kind}，{bytes} 字节）：实时通道尚未建立，平台将收不到该回执"
        ));
        return;
    };
    if !client.is_connected() {
        util::log_error(&format!(
            "上行事件未发送（type={kind}，{bytes} 字节）：实时通道已断开（等待重连），平台将收不到该回执"
        ));
        return;
    }
    if !client.send_text(text) {
        util::log_error(&format!(
            "上行事件发送失败（type={kind}，{bytes} 字节）：发送队列已满，平台将收不到该回执"
        ));
    }
}

/// 从升级源地址推导 WS 地址（origin + `/store/agents/ws`；仅 http/https）。
pub fn ws_url(cfg: &AgentConfig) -> Option<String> {
    let raw = cfg.auto_upgrade_url.trim();
    let scheme = if raw.starts_with("https://") {
        "wss://"
    } else if raw.starts_with("http://") {
        "ws://"
    } else {
        return None;
    };
    let rest = raw.split_once("://")?.1;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}{host}/store/agents/ws"))
}

// 节点标识（平台「服务器节点」身份）存放于配置 `AgentId`：首次运行由
// `AgentConfig::normalize` 生成随机值并随配置持久化（不用 /etc/machine-id——
// 克隆镜像会重复，会导致多台服务器被平台当成同一个节点；对齐 DHDeploy 的独立标识模型）。

/// 启动后台通道（幂等；专用线程 + current_thread 运行时保持会话存活）。
pub fn start(manager: Arc<AppManager>) {
    let _ = STARTED.set(Instant::now());
    let _ = std::thread::Builder::new()
        .name("ragent-panel-ws".to_string())
        .spawn(move || {
            // 关键后台线程：任何 panic 都不能让整个平台通道静默消失。
            // 外层循环重建运行时并重启通道；panic 本身由全局 panic hook 记录线程/位置。
            loop {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        util::log_error(&format!(
                            "平台实时通道运行时创建失败：{e}（10 秒后重试）"
                        ));
                        std::thread::sleep(Duration::from_secs(10));
                        continue;
                    }
                };
                let mgr = manager.clone();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rt.block_on(run(mgr));
                }));
                match result {
                    Ok(()) => util::log_error(
                        "平台实时通道任务意外结束（0 退出；5 秒后重启）",
                    ),
                    Err(_) => util::log_error(
                        "平台实时通道任务 panic（5 秒后重建运行时并重启，详见上一条 panic 日志）",
                    ),
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        });
}

/// 主循环：未配置时周期探测；已配置时建连并在会话内维持心跳（配置变更自动换连）。
async fn run(manager: Arc<AppManager>) {
    loop {
        let cfg = manager.config();
        if !enabled(&cfg) {
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }
        let Some(url) = ws_url(&cfg) else {
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        };
        let token = cfg.auto_upgrade_token.trim().to_string();
        // 无令牌 → 配对模式（`?pair=1`）：平台会把本节点放进「待批准」队列，
        // 批准后在本连接上下发 `tokenIssue`，写入配置并自动重连。
        let full = if token.is_empty() {
            format!("{url}?pair=1")
        } else {
            format!("{url}?token={}", dhrust::web::url_encode(&token))
        };
        util::log_format("平台实时通道连接中：{}", &[&url]);
        // 会话当前标识（每次连接成功时由 on_connected 刷新）：配置中的标识变更（含平台判定
        // 重复后自动重建）即断开重连，重连时携带新标识重新注册
        let session_id = Arc::new(std::sync::Mutex::new(cfg.agent_id.clone()));
        let client = WsClient::connect(
            full,
            build_hooks(manager.clone(), session_id.clone()),
            WsClientOptions::default(),
        );

        // 会话内循环：60 秒心跳 + 30 秒配置检查（配置变更即断开重连）
        let mut hb = tokio::time::interval(Duration::from_secs(60));
        hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut chk = tokio::time::interval(Duration::from_secs(30));
        chk.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // 连接状态看门狗：WsClient 内部会自动重连，但若其监督任务 panic 或卡死，
        // 仅靠会话循环会永远停在“未连接”。超过 3 分钟未恢复则重建客户端。
        let mut link = tokio::time::interval(Duration::from_secs(30));
        link.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut down_since: Option<Instant> = None;
        // 消费首 tick（避免建连即发心跳；配置检查首 tick 保留）
        hb.tick().await;
        link.tick().await;
        loop {
            tokio::select! {
                _ = hb.tick() => {
                    // 配对（待批准）期间不发心跳：平台此时不接收任何上报，省带宽也省日志
                    if client.is_connected() && !PAIR_PENDING.load(Ordering::Relaxed) {
                        let _ = client.send_text(build_heartbeat(&manager));
                    }
                }
                _ = link.tick() => {
                    if client.is_connected() {
                        down_since = None;
                    } else {
                        let since = *down_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= Duration::from_secs(180) {
                            util::log_error(
                                "平台实时通道 180 秒未恢复，重建客户端（避免监督任务卡死导致永久离线）",
                            );
                            client.close();
                            break;
                        }
                    }
                }
                _ = chk.tick() => {
                    let now = manager.config();
                    let sid = session_id
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let same = enabled(&now)
                        && ws_url(&now).as_deref() == Some(url.as_str())
                        && now.auto_upgrade_token.trim() == token
                        && now.agent_id == sid;
                    if !same {
                        client.close();
                        util::log_info("平台实时通道配置已变更，重新连接");
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// 会话钩子（注册/指令/断开日志）。
fn build_hooks(manager: Arc<AppManager>, session_id: Arc<std::sync::Mutex<String>>) -> WsHooks {
    let reg_mgr = manager.clone();
    let conn_id = session_id.clone();
    let on_connected = Arc::new(move |client: WsClient| {
        CONNECTED.store(true, Ordering::Relaxed);
        PAIR_PENDING.store(false, Ordering::Relaxed);
        // 记录本会话实际使用的标识（重连时若配置已变更——如平台判定重复后重建——取新值）
        {
            let mut sid = conn_id.lock().unwrap_or_else(|e| e.into_inner());
            *sid = reg_mgr.config().agent_id;
        }
        {
            let mut cur = CURRENT
                .get_or_init(|| std::sync::Mutex::new(None))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cur = Some(client.clone());
        }
        let _ = client.send_text(build_register(&reg_mgr));
        // 上线后主动盘点一次站点（平台可能先于心跳建好节点卡片）
        {
            let mgr = reg_mgr.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                let base = crate::util::base_dir();
                let inv = crate::sites::inventory(&mgr.config(), &base);
                let agent_id = mgr.config().agent_id;
                send_event(
                    &agent_id,
                    json!({
                        "type": "siteInventory",
                        "web": inv.web,
                        "sites": inv.sites,
                        "deploy": crate::certdeploy::last_result(&base),
                    }),
                );
            });
        }
    });
    let msg_mgr = manager.clone();
    let on_message = Arc::new(move |msg: WsMessage| {
        let Ok(v) = serde_json::from_str::<Json>(&msg.text) else {
            return;
        };
        match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
            "hello" => util::log_info("平台实时通道已建立（节点已接入）"),
            "pairPending" => {
                PAIR_PENDING.store(true, Ordering::Relaxed);
                util::log_info(
                    "已向平台提交接入申请，等待管理员在「服务器节点」页批准（批准后自动下发令牌并上线）",
                );
            }
            "pairDenied" => {
                PAIR_PENDING.store(false, Ordering::Relaxed);
                let reason = v
                    .get("reason")
                    .and_then(|x| x.as_str())
                    .unwrap_or("平台拒绝配对接入");
                util::log_error(&format!("平台拒绝配对接入：{reason}"));
            }
            "idConflict" => {
                util::log_info("平台检测到节点标识与其他服务器重复，重新生成标识");
                regenerate_agent_id(&msg_mgr);
            }
            "storeConfig" => apply_store_config(&msg_mgr, &v),
            "tokenIssue" => apply_node_token(&msg_mgr, &v),
            "reboot" => reboot_once(&msg_mgr),
            // 平台盘点本机站点（只读；用于「证书」页匹配域名与生成计划）
            "siteScan" => {
                let mgr = msg_mgr.clone();
                std::thread::spawn(move || {
                    let base = crate::util::base_dir();
                    let inv = crate::sites::inventory(&mgr.config(), &base);
                    let agent_id = mgr.config().agent_id;
                    send_event(
                        &agent_id,
                        json!({
                            "type": "siteInventory",
                            "web": inv.web,
                            "sites": inv.sites,
                            "deploy": crate::certdeploy::last_result(&base),
                        }),
                    );
                });
            }
            // 平台下发证书任务（`certFetch`：只带票据 URL；节点**主动拉取**并在本地匹配站点）
            "certFetch" => {
                let mgr = msg_mgr.clone();
                let payload = v.clone();
                std::thread::spawn(move || {
                    let agent_id = mgr.config().agent_id;
                    {
                        // 串行化：同一时刻只跑一个部署（避免两个任务改同一份配置）
                        let mut lock = DEPLOY_BUSY.lock().unwrap_or_else(|e| e.into_inner());
                        if *lock {
                            send_event(
                                &agent_id,
                                json!({"type": "certResult", "result": {
                                    "certId": payload.get("certId").cloned().unwrap_or(json!("")),
                                    "dryRun": payload.get("dryRun").cloned().unwrap_or(json!(true)),
                                    "ok": false,
                                    "items": [],
                                    "message": "节点正在执行另一个证书任务，请稍后重试"
                                }}),
                            );
                            return;
                        }
                        *lock = true;
                    }
                    let req: crate::certdeploy::FetchRequest =
                        match serde_json::from_value(payload) {
                            Ok(r) => r,
                            Err(e) => {
                                send_event(
                                    &agent_id,
                                    json!({"type": "certResult", "result": {
                                        "certId": "", "dryRun": true, "ok": false, "items": [],
                                        "message": format!("证书任务参数无效：{e}")
                                    }}),
                                );
                                if let Ok(mut l) = DEPLOY_BUSY.lock() {
                                    *l = false;
                                }
                                return;
                            }
                        };
                    util::log_format(
                        "平台下发证书任务：{}（{}，目标：{}）",
                        &[
                            if req.cert_name.is_empty() {
                                &req.cert_id
                            } else {
                                &req.cert_name
                            },
                            if req.dry_run { "演练" } else { "执行" },
                            if req.sites.is_empty() {
                                "本地匹配白名单站点"
                            } else {
                                "平台指定站点"
                            },
                        ],
                    );
                    let base = crate::util::base_dir();
                    let result = crate::certdeploy::fetch_and_deploy(&mgr.config(), &base, &req);
                    if let Ok(mut l) = DEPLOY_BUSY.lock() {
                        *l = false;
                    }
                    util::log_format(
                        "证书任务完成：{}（{}）",
                        &[&result.message, if result.ok { "全部成功" } else { "含失败项" }],
                    );
                    send_event(&agent_id, json!({"type": "certResult", "result": result}));
                });
            }
            "checkUpgrade" => {
                util::log_info("平台下发「立即检查升级」指令，开始检查");
                crate::self_upgrade::trigger(msg_mgr.config(), true);
            }
            // 平台下发**直连数据库票据**（`dbTicket`）：客户端带票据直连本机查/写库，不经平台中转
            "dbTicket" => {
                let s = |k: &str, max: usize| -> String {
                    v.get(k)
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .take(max)
                        .collect()
                };
                let id = s("ticket", 64);
                let conn = s("conn", 100);
                let user = s("user", 100);
                let ops: Vec<String> = v
                    .get("ops")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let ticket = crate::db_direct::DbTicket::new(conn.clone(), ops.clone(), user);
                if crate::db_direct::issue(&id, ticket) {
                    util::log_format(
                        "已登记直连数据库票据：连接={}，级别={}（{}…）",
                        &[
                            if conn.is_empty() { "(默认)" } else { &conn },
                            &ops.join(" / "),
                            &id.chars().take(8).collect::<String>(),
                        ],
                    );
                } else {
                    util::log_error(&format!(
                        "直连数据库票据登记失败（票据 id 非法或待处理票据过多）：连接={conn}，id={id}"
                    ));
                }
            }
            // 平台下发**直连部署票据**（`deployTicket`）：客户端拿同一张票据直连本机推包，
            // 包不经平台。票据一次性、10 分钟 TTL（见 `deploy_http`）。
            "deployTicket" => {
                let s = |k: &str, max: usize| -> String {
                    v.get(k)
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .take(max)
                        .collect()
                };
                let id = s("ticket", 64);
                let app_name = s("appName", 100);
                let version = s("version", 50);
                let mode = s("mode", 20);
                let mut ticket = crate::deploy_http::Ticket::new(
                    app_name.clone(),
                    version.clone(),
                    mode.clone(),
                    s("dirPath", 300),
                    Some(s("arguments", 500)),
                    s("sha256", 64),
                );
                // 部署成功后要按实例回报文件清单快照（旧平台不带该字段 → 0 = 不上报）
                ticket.instance_id = v
                    .get("instanceId")
                    .and_then(|x| x.as_i64())
                    .unwrap_or(0);
                // 审计：平台会话用户 + 任务号（旧平台不带 → 空/0，审计回退 direct）
                ticket.user_name = s("userName", 50);
                ticket.job_id = v.get("jobId").and_then(|x| x.as_i64()).unwrap_or(0);
                if crate::deploy_http::issue(&id, ticket) {
                    util::log_format(
                        "已登记直连部署票据：{} v{}（{}，{}…）",
                        &[&app_name, &version, &mode, &id.chars().take(8).collect::<String>()],
                    );
                } else {
                    util::log_error(&format!(
                        "直连部署票据登记失败（票据 id 非法或待处理票据过多）：{} v{}，id={id}",
                        app_name, version
                    ));
                }
            }
            // 平台下发子应用升级（`appUpgrade`）：下载 → SHA-256 校验 → 部署 → 重启 → 回执
            "appUpgrade" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_app_upgrade(&mgr, &cmd));
            }
            // 平台下发**首次部署**（`appDeploy`）：允许应用不存在，可指定工作目录（平台实例预置）
            "appDeploy" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_app_deploy(&mgr, &cmd));
            }
            // 平台下发**存量覆盖**（`deployOverwrite`）：只换目录里的程序文件，重启交给星尘
            "deployOverwrite" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_overwrite(&mgr, &cmd));
            }
            // 平台请求扫描 C# 星尘配置（只读）：返回可纳管的子服务清单
            "cstarScan" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || {
                    let agent_id = mgr.config().agent_id;
                    let reply = run_cstar_scan(&cmd);
                    if reply.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
                        let count = reply
                            .get("apps")
                            .and_then(|x| x.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        util::log_format(
                            "C# 星尘配置扫描完成（{} 个子服务）",
                            &[&count.to_string()],
                        );
                    }
                    send_event(&agent_id, reply);
                });
            }
            // 平台请求**在线目录只读**（部署客户端的在线目录）：返回目录清单
            "fileList" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_file_list(&mgr, &cmd));
            }
            // 平台请求**在线查看单个文本文件**（部署客户端「查看内容」）：只读
            "fileRead" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_file_read(&mgr, &cmd));
            }
            // 平台请求**本机可连数据库清单**（「通过 RAgent 管理数据库」）：只读，不含口令/账号
            "dbList" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_db_list(&mgr, &cmd));
            }
            // 平台/客户端**按连接名只读查询**（客户的库不允许外部直连，由节点代连）
            "dbQuery" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_db_query(&mgr, &cmd));
            }
            // 平台/客户端**按连接名执行写语句**（P3；单条 + 白名单 + ReadOnly 连接拒绝）
            "dbExec" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_db_exec(&mgr, &cmd));
            }
            // 平台/客户端**读取表结构**（表/列/索引；只读，供客户端「表结构树」）
            "dbTables" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                std::thread::spawn(move || handle_db_tables(&mgr, &cmd));
            }
            // 平台请求**立即**上报子应用清单（面板「同步应用」：不必等 60 秒心跳）
            "appsQuery" => {
                let mgr = msg_mgr.clone();
                // 独立线程：清单构造在大配置下也绝不阻塞实时通道
                std::thread::spawn(move || {
                    let services = mgr.list();
                    // force=true：同时刷新签名缓存，避免下一次心跳把同一份清单再发一遍
                    let apps = apps_payload(&services, true);
                    let count = apps.as_array().map(|a| a.len()).unwrap_or(0);
                    let agent_id = mgr.config().agent_id;
                    util::log_format("平台请求同步子应用清单（{} 个）", &[&count.to_string()]);
                    send_event(&agent_id, json!({ "type": "appsSync", "apps": apps }));
                });
            }
            // ————— 平台统一管控面板子用户（平台权威；内置管理员不接管） —————
            "panelUserList" => {
                let base = crate::util::base_dir();
                let agent_id = msg_mgr.config().agent_id;
                let reply = match crate::panel_users::list_json(&base) {
                    Ok(data) => json!({ "type": "panelUsers", "ok": true, "data": data }),
                    Err(e) => json!({ "type": "panelUsers", "ok": false, "message": e }),
                };
                send_event(&agent_id, reply);
            }
            "panelUserUpsert" | "panelUserDelete" | "panelUserSync" => {
                let mgr = msg_mgr.clone();
                let cmd = v.clone();
                // DB 写入放到独立线程：不阻塞实时通道（心跳/其它指令照常）
                std::thread::spawn(move || {
                    let base = crate::util::base_dir();
                    let cfg = mgr.config();
                    let agent_id = cfg.agent_id.clone();
                    let action = cmd
                        .get("type")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let result = match action.as_str() {
                        "panelUserUpsert" => crate::panel_users::upsert(&base, &cfg, &cmd)
                            .map(|name| json!({ "userName": name })),
                        "panelUserDelete" => crate::panel_users::delete(&base, &cfg, &cmd)
                            .map(|name| json!({ "userName": name })),
                        _ => {
                            let users = cmd
                                .get("users")
                                .and_then(|x| x.as_array())
                                .cloned()
                                .unwrap_or_default();
                            let prune = cmd
                                .get("prune")
                                .and_then(|x| x.as_bool())
                                .unwrap_or(true);
                            crate::panel_users::sync(&base, &cfg, &users, prune).map(
                                |(applied, removed, skipped)| {
                                    json!({ "applied": applied, "removed": removed, "skipped": skipped })
                                },
                            )
                        }
                    };
                    match result {
                        Ok(data) => {
                            send_event(
                                &agent_id,
                                json!({ "type": "panelUserResult", "action": action, "ok": true, "data": data }),
                            );
                            // 立即回传新摘要：平台无需等下一次心跳即可确认已对齐
                            let (digest, count) = crate::panel_users::summary(&base);
                            send_event(
                                &agent_id,
                                json!({ "type": "panelUserSummary", "panelUsersVersion": digest, "panelUsersCount": count }),
                            );
                        }
                        Err(e) => {
                            util::log_error(&format!("平台下发用户操作失败（{action}）：{e}"));
                            send_event(
                                &agent_id,
                                json!({ "type": "panelUserResult", "action": action, "ok": false, "message": e }),
                            );
                        }
                    }
                });
            }
            _ => {}
        }
    });
    let on_disconnected = Arc::new(move |reason: String| {
        CONNECTED.store(false, Ordering::Relaxed);
        PAIR_PENDING.store(false, Ordering::Relaxed);
        // 记下原因：面板「平台实时通道」可直接看到为什么没连上（不用去翻日志）
        *LAST_ERROR
            .get_or_init(|| std::sync::Mutex::new(String::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = reason.clone();
        util::log_format("平台实时通道已断开：{}（自动重连中）", &[&reason]);
    });
    WsHooks {
        on_message: Some(on_message),
        on_connected: Some(on_connected),
        on_disconnected: Some(on_disconnected),
        on_ping_tick: None,
    }
}

/// 平台判定标识重复时调用：重新生成 `AgentId` 并写盘，然后断开当前会话——
/// 配置检查周期（30 秒）最迟在下一拍以新标识重连注册（60 秒冷却防异常场景下标识抖动）。
fn regenerate_agent_id(manager: &AppManager) {
    static LAST: OnceLock<std::sync::Mutex<Option<Instant>>> = OnceLock::new();
    let mut last = LAST
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(t) = *last
        && t.elapsed() < Duration::from_secs(60)
    {
        util::log_info("节点标识重复提示过快，已忽略（60 秒冷却）");
        return;
    }
    *last = Some(Instant::now());
    drop(last);

    manager.update_config(|cfg| cfg.agent_id = dhrust::random::hex(16));
    util::log_format(
        "已重新生成节点标识：{}（配置已写盘，重连后以新标识上线）",
        &[&manager.config().agent_id],
    );
    // 断开当前会话触发重连：配置检查周期（30 秒）最迟在下一拍以新标识重新注册
    if let Some(client) = CURRENT
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        client.close();
    }
}

/// 平台下发子应用升级（`appUpgrade`）：
/// 下载（平台相对路径 + 一次性票据）→ SHA-256 校验 → 调用 `apppkg::deploy_bytes` 部署并重启 → 回执。
///
/// 安全边界：只允许升级**本机已存在**的子应用；下载地址只能来自 `AutoUpgradeUrl` 的 origin
/// （平台给的是 `/store/apps/{id}?ticket=...` 相对路径），避免被冒充平台诱导去任意地址下载。
fn handle_app_upgrade(manager: &Arc<AppManager>, cmd: &Json) {
    handle_package_command(manager, cmd, "appUpgrade", "应用升级", run_app_upgrade);
}

/// 平台下发**首次部署**（`appDeploy`）：与升级共用外壳，但允许应用不存在。
fn handle_app_deploy(manager: &Arc<AppManager>, cmd: &Json) {
    handle_package_command(manager, cmd, "appDeploy", "应用部署", run_app_deploy);
}

/// 平台下发**存量覆盖**（`deployOverwrite`，C# 星尘托管的应用）。
fn handle_overwrite(manager: &Arc<AppManager>, cmd: &Json) {
    handle_package_command(manager, cmd, "deployOverwrite", "存量覆盖", run_overwrite);
}

/// 应用包下发类指令的公共外壳：串行锁 → 执行 → 回执（`appUpgradeResult`）→ 审计。
///
/// `appUpgrade` / `appDeploy` / `deployOverwrite` **共用同一份回执格式**：平台侧按
/// `(agentId, appName, version, status=sent)` 就能闭环任务，不必按动作分支。
/// 具体是哪种动作由 `action`/`label` 区分（进日志与审计）。
fn handle_package_command(
    manager: &Arc<AppManager>,
    cmd: &Json,
    action: &'static str,
    label: &'static str,
    run: impl FnOnce(&Arc<AppManager>, &Json, &str, &str) -> Result<String, String>,
) {
    let agent_id = manager.config().agent_id.clone();
    let app_name = cmd
        .get("appName")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let version = cmd
        .get("version")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let reply = |ok: bool, message: String| {
        send_event(
            &agent_id,
            json!({
                "type": "appUpgradeResult",
                "appName": app_name,
                "version": version,
                "ok": ok,
                "message": message,
            }),
        );
    };

    if app_name.is_empty() {
        reply(false, "缺少 appName".to_string());
        return;
    }
    // 有 `path` = 要下载并部署，必须有版本号；`deployOverwrite` 不带 path 的「只重启」不需要
    let has_path = cmd
        .get("path")
        .and_then(|x| x.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if has_path && version.is_empty() {
        reply(false, "缺少 version（下载部署包时必须给出）".to_string());
        return;
    }
    // 串行化：避免两个升级任务同时改同一应用目录
    {
        let mut busy = APP_UPGRADE_BUSY.lock().unwrap_or_else(|e| e.into_inner());
        if *busy {
            reply(false, "节点正在执行另一个应用升级，请稍后重试".to_string());
            return;
        }
        *busy = true;
    }
    // RAII：即使后续逻辑 panic，也会释放串行锁，不会让节点永久拒绝后续升级
    struct BusyGuard;
    impl Drop for BusyGuard {
        fn drop(&mut self) {
            if let Ok(mut busy) = APP_UPGRADE_BUSY.lock() {
                *busy = false;
            }
        }
    }
    let _guard = BusyGuard;
    let result = run(manager, cmd, &app_name, &version);
    match &result {
        Ok(msg) => {
            util::log_format(
                "平台{label}完成：{} v{}——{}",
                &[&app_name, &version, msg],
            );
            reply(true, msg.clone());
            crate::audit::record(
                manager.base(),
                &crate::audit::AuditEntry {
                    category: None,
                    user: "platform".to_string(),
                    ip: "platform".to_string(),
                    action: action.to_string(),
                    title: format!("平台下发{label}：{app_name} v{version}"),
                    method: "WS".to_string(),
                    path: "/store/agents/ws".to_string(),
                    detail: msg.clone(),
                    success: true,
                    code: 0,
                    message: String::new(),
                    elapsed_ms: 0,
                },
            );
        }
        Err(e) => {
            util::log_error(&format!(
                "平台{label}失败：{} v{}——{}",
                app_name, version, e
            ));
            reply(false, e.clone());
            crate::audit::record(
                manager.base(),
                &crate::audit::AuditEntry {
                    category: None,
                    user: "platform".to_string(),
                    ip: "platform".to_string(),
                    action: action.to_string(),
                    title: format!("平台下发{label}：{app_name} v{version}"),
                    method: "WS".to_string(),
                    path: "/store/agents/ws".to_string(),
                    detail: e.clone(),
                    success: false,
                    code: 0,
                    message: e.clone(),
                    elapsed_ms: 0,
                },
            );
        }
    }
}

/// 执行一次应用升级（失败返回可读原因；调用方负责回执与审计）。
fn run_app_upgrade(
    manager: &Arc<AppManager>,
    cmd: &Json,
    app_name: &str,
    version: &str,
) -> Result<String, String> {
    // 只允许升级已有应用：远程新建任意应用会扩大攻击面（首次部署走 `appDeploy`）
    // （大小写不敏感匹配，避免平台包名大小写与配置不一致时误判为「不存在」）
    let actual_name = manager
        .config()
        .apps
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(app_name))
        .map(|a| a.name.clone())
        .ok_or_else(|| {
            format!(
                "节点上没有应用「{app_name}」（远程升级只允许升级已有应用；首次部署请用 appDeploy）"
            )
        })?;
    let pkg = fetch_package(cmd, &manager.config(), app_name, version)?;
    let deployed = crate::apppkg::deploy_bytes(
        manager,
        &pkg.file_name,
        &pkg.body,
        Some(&actual_name),
        None,
        true,
    )?;
    if !deployed.started {
        return Err(format!(
            "应用包已写入，但应用未成功启动（{}）；请查看节点日志与应用日志",
            deployed.program.display()
        ));
    }
    Ok(format!(
        "已部署并启动（{} 个文件，程序 {}）",
        deployed.files,
        deployed.program.display()
    ))
}

/// 平台下发的应用包（已下载并校验）。
struct FetchedPackage {
    /// 包内容
    body: Vec<u8>,
    /// 存储文件名（仅用于推导服务名/日志）
    file_name: String,
}

/// 下载并校验平台下发的应用包（`appUpgrade` / `appDeploy` / `deployOverwrite` 共用）。
///
/// 安全边界同升级：下载地址只能来自 `AutoUpgradeUrl` 的 origin（平台给的是
/// `/store/apps/{id}?ticket=...` 相对路径），避免被冒充平台诱导去任意地址下载。
fn fetch_package(
    cmd: &Json,
    cfg: &AgentConfig,
    app_name: &str,
    version: &str,
) -> Result<FetchedPackage, String> {
    let path = cmd
        .get("path")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if path.len() > 2048
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("..")
        || path.contains('\\')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("平台下发的下载路径非法（只接受平台相对路径）".to_string());
    }
    let origin = platform_origin(cfg)?;
    let url = format!("{origin}{path}");
    let expected_sha = cmd
        .get("sha256")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if expected_sha.len() != 64 || !expected_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("平台下发的 SHA-256 无效".to_string());
    }
    let file_name = cmd
        .get("fileName")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let file_name = if file_name.is_empty() {
        format!("{app_name}-{version}.zip")
    } else {
        file_name
    };
    // **先查本地缓存**：同一 SHA-256 已经下载过就不再联网
    // （重试、回滚、同包多实例 → 零流量；用户 2026-11-08 明确要求）
    if let Some(body) = crate::apppkg_cache::get(&expected_sha) {
        util::log_format(
            "应用包缓存命中，跳过下载：{} v{}（{} KB，SHA-256 {}…）",
            &[
                app_name,
                version,
                &(body.len() / 1024).to_string(),
                &expected_sha[..12],
            ],
        );
        return Ok(FetchedPackage { body, file_name });
    }
    util::log_format(
        "开始下载应用包：{} v{} ← {}",
        &[app_name, version, &redact_url_ticket(&url)],
    );
    let ua = crate::util::user_agent();
    let resp = dhrust::net::http_client::blocking_request_offthread(
        "GET",
        &url,
        &[("User-Agent", ua.as_str())],
        None,
        Vec::new(),
        Duration::from_secs(180),
    )
    .map_err(|e| format!("下载应用包失败（{}）：{e}", redact_url_ticket(&url)))?;
    if resp.status != 200 {
        let body = String::from_utf8_lossy(&resp.body);
        return Err(format!(
            "下载应用包失败：HTTP {}（{}）",
            resp.status,
            body.chars().take(200).collect::<String>()
        ));
    }
    if resp.body.is_empty() {
        return Err("下载应用包失败：响应为空".to_string());
    }
    if resp.body.len() > crate::apppkg::MAX_PACKAGE_SIZE {
        return Err(format!(
            "应用包过大（{} MB，上限 {} MB）",
            resp.body.len() / 1024 / 1024,
            crate::apppkg::MAX_PACKAGE_SIZE / 1024 / 1024
        ));
    }
    let actual = dhrust::sign::sha256_hex(&resp.body);
    if !actual.eq_ignore_ascii_case(&expected_sha) {
        return Err(format!(
            "应用包校验失败：SHA-256 不一致（期望 {}，实际 {}）",
            &expected_sha[..12],
            &actual[..12]
        ));
    }
    util::log_format(
        "应用包校验通过：{} v{}（{} KB，SHA-256 {}…）",
        &[
            app_name,
            version,
            &(resp.body.len() / 1024).to_string(),
            &actual[..12],
        ],
    );
    // 落缓存：下次同包（重试/回滚/多实例）直接命中，不再占用平台出口带宽
    crate::apppkg_cache::put(&actual, &resp.body);
    Ok(FetchedPackage {
        body: resp.body,
        file_name,
    })
}

/// 平台下发**首次部署**（`appDeploy`）：允许应用不存在，并可指定工作目录。
///
/// 与 `appUpgrade` 的唯一差别就是「允许新建」+「新建时可指定目录」——
/// 平台「部署实例」里的 `DirPath` 由管理员预置，客户端不可传，所以这里直接采信。
fn run_app_deploy(
    manager: &Arc<AppManager>,
    cmd: &Json,
    app_name: &str,
    version: &str,
) -> Result<String, String> {
    let work_dir = cmd
        .get("workDir")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let arguments = cmd
        .get("arguments")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // **先检验再上传**：目录非法/危险时在下载前就拒绝，别先拉几十 MB 再报错
    // （解包时 `deploy_bytes_ext` 还会再校验一次，这里纯粹是为了省流量与时间）
    if !work_dir.is_empty() {
        crate::apppkg::validate_deploy_dir(std::path::Path::new(&work_dir), manager.base())?;
    }
    let pkg = fetch_package(cmd, &manager.config(), app_name, version)?;
    let deployed = crate::apppkg::deploy_bytes_ext(
        manager,
        &pkg.file_name,
        &pkg.body,
        &crate::apppkg::DeployOptions {
            name_hint: Some(app_name),
            arguments,
            auto_start: true,
            work_dir: Some(work_dir.as_str()),
        },
    )?;
    if !deployed.started {
        return Err(format!(
            "应用包已写入（{}），但应用未成功启动（{}）；请查看节点日志与应用日志",
            deployed.work_dir.display(),
            deployed.program.display()
        ));
    }
    Ok(format!(
        "已{}并启动（{} 个文件，目录 {}，程序 {}）",
        if deployed.updated { "升级" } else { "新建" },
        deployed.files,
        deployed.work_dir.display(),
        deployed.program.display()
    ))
}

/// 平台下发**存量覆盖**（`deployOverwrite`）：只换目录里的程序文件，重启交给星尘。
///
/// 用于 C# 星尘托管的存量应用（`HostKind=cstar`）：平台不接管它们的托管关系，
/// **绝不改动 C# 的 `StarAgent.config`**，只覆盖 `dirPath` 下的文件并按服务名让本机星尘重启。
fn run_overwrite(
    manager: &Arc<AppManager>,
    cmd: &Json,
    app_name: &str,
    version: &str,
) -> Result<String, String> {
    use dhrust::staragent::ServiceOp;
    let dir_path = cmd
        .get("dirPath")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if dir_path.is_empty() {
        return Err("缺少 dirPath（平台实例未预置部署目录）".to_string());
    }
    let target = std::path::PathBuf::from(&dir_path);
    crate::apppkg::validate_deploy_dir(&target, manager.base())?;
    // 服务名：平台显式给的优先，否则用应用名（C# 子服务名通常与程序名一致）
    let service = cmd
        .get("serviceName")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(app_name)
        .to_string();
    // **先检验再上传**：C# 星尘里没有这个服务、或工作目录对不上时，
    // 一个字节都不下载（包动辄几十 MB，下载完才发现服务不存在＝白烧带宽与时间）。
    precheck_cstar_target(&service, &dir_path)?;
    let pkg = match cmd
        .get("path")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(_) => Some(fetch_package(cmd, &manager.config(), app_name, version)?),
        // 无 `path` = 平台只要求**重启**（不覆盖文件）：存量应用重启不该重装一遍
        None => None,
    };
    let files = match &pkg {
        Some(p) => Some(crate::apppkg::overwrite_into(
            &target,
            &p.file_name,
            &p.body,
            manager.base(),
        )?),
        None => None,
    };
    let restart = cmd
        .get("restart")
        .and_then(|x| x.as_bool())
        .unwrap_or(true);
    let covered = match files {
        Some(n) => format!("已覆盖 {n} 个文件到 {}", target.display()),
        None => format!("未覆盖文件（平台只要求重启，目录 {}）", target.display()),
    };
    if !restart {
        return Ok(format!("{covered}（未重启，按平台要求保留）"));
    }
    util::log_format(
        "存量覆盖完成，尝试重启星尘子服务：{}（{}）",
        &[&service, &dir_path],
    );
    match dhrust::staragent::operate_by_default_ports(
        &service,
        ServiceOp::Restart,
        Duration::from_secs(60),
    ) {
        Ok(msg) => Ok(format!("{covered}，并{msg}")),
        Err(e) => Err(format!(
            "{covered}，但重启服务「{service}」失败：{e}（文件已更新，请人工确认服务状态）"
        )),
    }
}

/// 覆盖部署前的**本地预检**：C# 星尘里是否真有这个服务、工作目录是否与平台实例一致。
///
/// 复用 `migrate::scan`（只读解析 `Config/StarAgent.config`，且**排除 Rust 版自身配置**），
/// 纯本地文件读取、毫秒级；不通过直接返回错误，**调用方据此在下载前中止**。
///
/// 之所以严格比对目录：覆盖写的是 `dirPath`，星尘重启的是「服务名」——
/// 两者对不上就会「把 A 目录的程序换掉、去重启 B 服务」，比直接失败危险得多。
pub(crate) fn precheck_cstar_target(service: &str, dir_path: &str) -> Result<(), String> {
    let scan = crate::migrate::scan(None).map_err(|e| {
        format!(
            "无法确认 C# 星尘里存在服务「{service}」，本次未下载任何文件：{e}\
             （该实例的托管方式若应为 rstar，请在平台改正）"
        )
    })?;
    verify_cstar_entry(&scan, service, dir_path)
}

/// [`precheck_cstar_target`] 的纯判定部分（拆出来便于单测）。
fn verify_cstar_entry(
    scan: &crate::migrate::Scan,
    service: &str,
    dir_path: &str,
) -> Result<(), String> {
    let Some(app) = scan
        .apps
        .iter()
        .find(|a| a.name.trim().eq_ignore_ascii_case(service))
    else {
        let names = scan
            .apps
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>()
            .join("、");
        return Err(format!(
            "C# 星尘（{}）里没有服务「{service}」，本次未下载任何文件；现有服务：{}",
            scan.dir.display(),
            if names.is_empty() { "（空）" } else { &names }
        ));
    };
    // 配置里的工作目录可能为空或相对路径（相对 C# 安装目录），先绝对化再比
    let raw = app.working_directory.as_deref().unwrap_or("").trim();
    if raw.is_empty() {
        // 没有工作目录就无法判断覆盖目标，宁可让运维先补配置
        return Err(format!(
            "服务「{service}」在 C# 星尘里没有工作目录，无法确认部署目标，本次未下载任何文件；\
             请先补全该服务的 WorkingDirectory 或改用 rstar 托管"
        ));
    }
    let raw_path = std::path::Path::new(raw);
    let abs = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        scan.dir.join(raw_path)
    };
    let have = util::lexical_normalize(&abs);
    let want = util::lexical_normalize(std::path::Path::new(dir_path));
    // Windows 路径大小写不敏感，Linux 敏感——按平台选比较方式，避免漏判或误判
    let have_s = have.to_string_lossy().replace('/', "\\");
    let want_s = want.to_string_lossy().replace('/', "\\");
    let same = if cfg!(windows) {
        have_s.trim_end_matches('\\').eq_ignore_ascii_case(want_s.trim_end_matches('\\'))
    } else {
        have.to_string_lossy().trim_end_matches('/') == want.to_string_lossy().trim_end_matches('/')
    };
    if !same {
        return Err(format!(
            "服务「{service}」在 C# 星尘里的工作目录是 {}，与平台实例的部署目录 {} 不一致，\
             本次未下载任何文件；请改正其中一侧后再部署",
            have.display(),
            want.display()
        ));
    }
    Ok(())
}

/// 平台请求**在线目录只读**（`fileList`）：返回目录清单。
///
/// 与面板「文件管理」共用 `fileman::browse`，**只读**：平台侧目前只开放
/// `onlineView`（查看）权限，写入/删除/上传等通道不在本阶段内。
/// 回执带 `reqId` 原样回传，平台据此把异步 WS 回执接回同步的 HTTP 请求。
fn handle_file_list(manager: &Arc<AppManager>, cmd: &Json) {
    let started = std::time::Instant::now();
    let agent_id = manager.config().agent_id.clone();
    let req_id = cmd
        .get("reqId")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let path = cmd.get("path").and_then(|x| x.as_str()).unwrap_or("");
    let reply = match crate::fileman::browse(manager.base(), path) {
        Ok(mut v) => {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("type".to_string(), json!("fileListResult"));
                obj.insert("reqId".to_string(), json!(req_id));
                obj.insert("ok".to_string(), json!(true));
            }
            v
        }
        Err(e) => json!({
            "type": "fileListResult",
            "reqId": req_id,
            "ok": false,
            "message": e,
        }),
    };
    // 与 `handle_file_read` 对照用：目录能开、内容打不开时，一眼看出哪一步慢/失败
    let ok = reply.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
    let note = if ok {
        format!(
            "{} 项",
            reply
                .get("items")
                .and_then(|x| x.as_array())
                .map(|a| a.len())
                .unwrap_or(0)
        )
    } else {
        format!(
            "失败：{}",
            reply
                .get("message")
                .and_then(|x| x.as_str())
                .unwrap_or("未给原因")
        )
    };
    util::log_format(
        "平台在线浏览目录：{}（{}，耗时 {} ms）",
        &[path, &note, &started.elapsed().as_millis().to_string()],
    );
    send_event(&agent_id, reply);
}

/// 平台请求**在线查看单个文本文件**（`fileRead`）：返回文件内容。
///
/// 与面板「文件管理」的 `/star/fileRead` 共用 `fileman::read_text`（同一份大小上限、
/// 二进制判定与路径归一化），平台侧只做只读转发，**不下发任何写入**。
/// 回执带 `reqId` 原样回传，平台据此把异步 WS 回执接回同步的 HTTP 请求。
fn handle_file_read(manager: &Arc<AppManager>, cmd: &Json) {
    let started = std::time::Instant::now();
    let agent_id = manager.config().agent_id.clone();
    let req_id = cmd
        .get("reqId")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let path = cmd.get("path").and_then(|x| x.as_str()).unwrap_or("");
    let reply = match crate::fileman::read_text(manager.base(), path) {
        Ok(mut v) => {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("type".to_string(), json!("fileReadResult"));
                obj.insert("reqId".to_string(), json!(req_id));
                obj.insert("ok".to_string(), json!(true));
            }
            v
        }
        Err(e) => json!({
            "type": "fileReadResult",
            "reqId": req_id,
            "ok": false,
            "message": e,
        }),
    };
    // 一行日志即可定位「平台没收到回执」到底出在节点哪一步（成功读了多少字节 / 失败原因 / 耗时）
    let ok = reply.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
    let note = if ok {
        format!(
            "成功，读取 {} 字节",
            reply.get("size").and_then(|x| x.as_i64()).unwrap_or(0)
        )
    } else {
        format!(
            "失败：{}",
            reply
                .get("message")
                .and_then(|x| x.as_str())
                .unwrap_or("未给原因")
        )
    };
    util::log_format(
        "平台在线查看文件：{}（{}，耗时 {} ms）",
        &[path, &note, &started.elapsed().as_millis().to_string()],
    );
    send_event(&agent_id, reply);
}

/// 平台请求**本机可连数据库清单**（`dbList`）：只读，**不含口令/账号**。
///
/// 实现与面板 `/star/dbConnections` 同一份（`dbconn::list_connections`）：
/// 平台/客户端只认连接名，连接串与口令只在节点本地。
fn handle_db_list(manager: &Arc<AppManager>, cmd: &Json) {
    let agent_id = manager.config().agent_id.clone();
    let req_id = cmd
        .get("reqId")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let mut reply = crate::dbconn::list_connections(manager.base());
    if let Some(obj) = reply.as_object_mut() {
        obj.insert("type".to_string(), json!("dbListResult"));
        obj.insert("reqId".to_string(), json!(req_id));
        obj.insert("ok".to_string(), json!(true));
    }
    send_event(&agent_id, reply);
}

/// 平台/客户端**按连接名只读查询**（`dbQuery`）。
///
/// 安全边界全部在 `dbconn::query`：仅单条 `SELECT`、500 行上限、
/// 外部连接不带模型（不建表）且 SQLite 文件必须已存在。
fn handle_db_query(manager: &Arc<AppManager>, cmd: &Json) {
    let agent_id = manager.config().agent_id.clone();
    let req_id = cmd
        .get("reqId")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let conn = cmd.get("conn").and_then(|x| x.as_str()).unwrap_or("");
    let sql = cmd.get("sql").and_then(|x| x.as_str()).unwrap_or("");
    let reply = match crate::dbconn::query(manager.base(), conn, sql) {
        Ok(data) => {
            // 只记连接名与语句长度：SQL 里常含业务字面量，不整段落日志
            util::log_format(
                "管理查询返回：连接={}，SQL 长度={}，行数={}",
                &[
                    if conn.trim().is_empty() { "(默认)" } else { conn },
                    &sql.chars().count().to_string(),
                    &data
                        .get("rowCount")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0)
                        .to_string(),
                ],
            );
            json!({
                "type": "dbQueryResult",
                "reqId": req_id,
                "ok": true,
                "data": data,
            })
        }
        Err(e) => {
            util::log_format(
                "管理查询失败：连接={}，原因={}",
                &[if conn.trim().is_empty() { "(默认)" } else { conn }, &e],
            );
            json!({
                "type": "dbQueryResult",
                "reqId": req_id,
                "ok": false,
                "message": e,
            })
        }
    };
    send_event(&agent_id, reply);
}

/// 平台/客户端**按连接名执行写语句**（`dbExec`）。
///
/// 安全边界全部在 `dbconn::exec`：单条写语句分级（`validate_sql`）+ 禁账号/库级/服务级语句，
/// 根级 `ReadOnlyConnections` 名单里的连接直接拒绝。写通道只由显式授权的入口下发。
fn handle_db_exec(manager: &Arc<AppManager>, cmd: &Json) {
    let agent_id = manager.config().agent_id.clone();
    let req_id = cmd
        .get("reqId")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let conn = cmd.get("conn").and_then(|x| x.as_str()).unwrap_or("");
    let sql = cmd.get("sql").and_then(|x| x.as_str()).unwrap_or("");
    // 平台在指令里带上发起人（审计用）；旧平台不带时回退为 `platform`
    let user = cmd
        .get("user")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("platform")
        .to_string();
    let reply = match crate::dbconn::exec(manager.base(), conn, sql) {
        Ok(data) => {
            util::log_format(
                "管理写操作返回：用户={}，连接={}，影响行数={}",
                &[
                    &user,
                    if conn.trim().is_empty() { "(默认)" } else { conn },
                    &data
                        .get("affected")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0)
                        .to_string(),
                ],
            );
            crate::dbconn::record_audit(
                manager.base(),
                &user,
                "platform",
                "dbExec",
                "/star/dbExec",
                conn,
                data.get("opLabel").and_then(|x| x.as_str()).unwrap_or("写入"),
                sql,
                true,
                "",
            );
            json!({
                "type": "dbExecResult",
                "reqId": req_id,
                "ok": true,
                "data": data,
            })
        }
        Err(e) => {
            util::log_format(
                "管理写操作失败：用户={}，连接={}，原因={}",
                &[&user, if conn.trim().is_empty() { "(默认)" } else { conn }, &e],
            );
            crate::dbconn::record_audit(
                manager.base(),
                &user,
                "platform",
                "dbExec",
                "/star/dbExec",
                conn,
                "写入",
                sql,
                false,
                &e,
            );
            json!({
                "type": "dbExecResult",
                "reqId": req_id,
                "ok": false,
                "message": e,
            })
        }
    };
    send_event(&agent_id, reply);
}

/// 平台/客户端**读取表结构**（`dbTables`）：只读，返回表/列/索引。
///
/// 实现见 `dbconn::tables`（复用 `pek_rcode::catalog::read_tables`），
/// 不带模型、不建表，SQLite 外部连接要求文件已存在。
fn handle_db_tables(manager: &Arc<AppManager>, cmd: &Json) {
    let agent_id = manager.config().agent_id.clone();
    let req_id = cmd
        .get("reqId")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let conn = cmd.get("conn").and_then(|x| x.as_str()).unwrap_or("");
    let reply = match crate::dbconn::tables(manager.base(), conn) {
        Ok(data) => json!({
            "type": "dbTablesResult",
            "reqId": req_id,
            "ok": true,
            "data": data,
        }),
        Err(e) => {
            util::log_format(
                "读取表结构失败：连接={}，原因={}",
                &[if conn.trim().is_empty() { "(默认)" } else { conn }, &e],
            );
            json!({
                "type": "dbTablesResult",
                "reqId": req_id,
                "ok": false,
                "message": e,
            })
        }
    };
    send_event(&agent_id, reply);
}

/// 平台请求扫描 C# 星尘配置（只读）：返回可纳管的子服务清单。
///
/// 复用 `migrate::scan`（面板「从 C# 星尘迁移」用的同一套解析），
/// **只读不写**：平台据此在「部署实例」里建 `Source=scanned` 的条目，不做任何迁移。
fn run_cstar_scan(cmd: &Json) -> Json {
    let dir = cmd
        .get("dir")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let dir_path = if dir.is_empty() {
        None
    } else {
        Some(std::path::Path::new(dir.as_str()))
    };
    match crate::migrate::scan(dir_path) {
        Ok(scan) => json!({
            "type": "cstarScanResult",
            "ok": true,
            "dir": scan.dir.display().to_string(),
            "configPath": scan.config_path.display().to_string(),
            "serviceName": scan.service_name,
            "serviceInstalled": scan.service_installed,
            "serviceRunning": scan.service_running,
            "localPort": scan.local_port,
            "apps": scan.apps.iter().map(|a| json!({
                "name": a.name,
                "fileName": a.file_name,
                "workingDirectory": a.working_directory.clone().unwrap_or_default(),
                "mode": a.mode,
                "enable": a.enable,
            })).collect::<Vec<_>>(),
            "warnings": scan.warnings,
        }),
        Err(e) => json!({ "type": "cstarScanResult", "ok": false, "message": e }),
    }
}

/// 日志/回执里隐藏一次性下载票据（`ticket=...`），避免凭据落进日志。
fn redact_url_ticket(url: &str) -> String {
    match url.find("ticket=") {
        Some(pos) => format!("{}ticket=***", &url[..pos]),
        None => url.to_string(),
    }
}

/// 平台 origin（只认 `AutoUpgradeUrl` 的 scheme + authority；https，回环例外允许 http）。
fn platform_origin(cfg: &AgentConfig) -> Result<String, String> {
    let raw = cfg.auto_upgrade_url.trim();
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err("未配置 AutoUpgradeUrl，无法解析应用包下载地址".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err("AutoUpgradeUrl 缺少主机名".to_string());
    }
    let host = dhrust::web::url_host(raw).unwrap_or_default();
    let loopback = host == "localhost"
        || host == "[::1]"
        || host.starts_with("127.")
        || host == "::1";
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && !(scheme == "http" && loopback) {
        return Err(format!(
            "AutoUpgradeUrl 必须是 https（当前 {scheme}://{authority}；仅回环地址允许 http）"
        ));
    }
    if authority.contains('@') {
        return Err("AutoUpgradeUrl 不能包含用户名/口令".to_string());
    }
    Ok(format!("{scheme}://{authority}"))
}

/// 平台下发节点专用令牌（`tokenIssue`）：校验格式 → 写配置 → 立即断开重连（用新令牌）。
///
/// 这样管理员在平台侧签发即可，无需逐台手抄令牌（与分发源配置自动下发同一思路）。
fn apply_node_token(manager: &AppManager, v: &Json) {
    let token = v
        .get("token")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        util::log_error("平台下发的节点专用令牌格式无效，已忽略");
        return;
    }
    if manager.config().auto_upgrade_token == token {
        return;
    }
    manager.update_config(|cfg| cfg.auto_upgrade_token = token.clone());
    util::log_info("已接收平台下发的节点专用令牌（配置已更新），即将用新令牌重连");
    if let Some(client) = CURRENT
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        client.close();
    }
}

/// 执行平台下发的「重启服务器」指令（60 秒冷却：同一条指令重复到达只执行一次）。
///
/// **重启的是整台服务器**（不是 Agent 进程）。执行前先预检（容器环境 / 非 root / 无重启工具），
/// 预检失败立即把原因回报平台——平台会显示在节点行上，不再"点了没反应"。
fn reboot_once(manager: &AppManager) {
    static LAST: OnceLock<std::sync::Mutex<Option<Instant>>> = OnceLock::new();
    let mut last = LAST
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(t) = *last
        && t.elapsed() < Duration::from_secs(60)
    {
        util::log_info("重启指令重复（60 秒冷却内），已忽略");
        return;
    }
    *last = Some(Instant::now());
    drop(last);
    let agent_id = manager.config().agent_id;
    if let Err(e) = crate::sys::reboot_precheck() {
        util::log_error(&format!("拒绝执行系统重启：{e}"));
        send_event(
            &agent_id,
            json!({ "type": "rebootResult", "ok": false, "reason": e }),
        );
        return;
    }
    // 先回报"已受理"：随后整机会断开，平台据此判断指令确实到达了节点
    send_event(
        &agent_id,
        json!({ "type": "rebootResult", "ok": true, "reason": "已受理，主机将在数秒内重启" }),
    );
    util::log_info("平台下发「重启服务器」指令，3 秒后重启本机（整机重启，不是重启 Agent）");
    crate::sys::reboot_machine(&agent_id);
}

/// 平台下发分发源配置（`storeConfig`）：插件源目录地址 + 签名公钥。
///
/// 只覆盖**非空且确有变化**的项，并先按节点自己的规则校验（地址必须 https 或 127.0.0.1，
/// 公钥必须能解析），避免平台推一份本地用不了的配置把节点改坏。写盘后立即生效。
fn apply_store_config(manager: &AppManager, v: &Json) {
    let url = v
        .get("pluginStoreUrl")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let pk = v
        .get("pluginStorePubKey")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let url = if !url.is_empty() && crate::plugins::is_allowed_url(&url) {
        url
    } else {
        String::new()
    };
    let pk = if !pk.is_empty() && dhrust::plugin::parse_pubkey(&pk).is_ok() {
        pk
    } else {
        String::new()
    };
    if url.is_empty() && pk.is_empty() {
        return;
    }
    let cur = manager.config();
    let url_diff = !url.is_empty() && cur.plugin_store_url != url;
    let pk_diff = !pk.is_empty() && cur.plugin_store_pubkey != pk;
    if !url_diff && !pk_diff {
        return;
    }
    manager.update_config(|cfg| {
        if url_diff {
            cfg.plugin_store_url = url.clone();
        }
        if pk_diff {
            cfg.plugin_store_pubkey = pk.clone();
        }
    });
    util::log_format(
        "已同步平台下发的分发源配置（{}）",
        &[if url.is_empty() { "仅签名公钥" } else { &url }],
    );
}

/// `register` 报文（连接建立后发送）。
fn build_register(manager: &AppManager) -> String {
    let services = manager.list();
    with_panel_meta(
        manager,
        json!({
            "type": "register",
            "agentId": manager.config().agent_id,
            "name": dhrust::sys::machine::hostname(),
            "version": env!("CARGO_PKG_VERSION"),
            "platform": crate::self_upgrade::current_platform(),
            "os": dhrust::sys::machine::os_description(),
            "hostname": dhrust::sys::machine::hostname(),
            // 子应用清单：每次接入都全量上报（平台据此远程升级指定应用）
            "apps": apps_payload(&services, true),
            // C# 星尘（存量）子服务清单：平台预填实例用，同样接入即全量
            "cstarApps": cstar_apps_payload(true),
        }),
    )
}

/// 子应用清单（平台「服务器节点」展示与远程应用升级选择用）。
///
/// 只上报**无敏感信息**的字段：名称/程序/模式/启用/运行状态；不传启动参数与环境变量
/// （可能含口令/令牌）。`version` 由平台在远程部署后记录，Agent 不额外读盘探测。
fn apps_payload(
    services: &[(crate::config::AppConfig, crate::app::AppStatus)],
    force: bool,
) -> Json {
    // 先用轻量签名判断变化（心跳 60 秒一次；无变化时**不构造 JSON**，省带宽也省分配）
    let mut sig = String::new();
    for (cfg, st) in services {
        sig.push_str(&cfg.name);
        sig.push('|');
        sig.push_str(&cfg.file_name);
        sig.push('|');
        // 工作目录也进签名：平台靠它预填实例的 DirPath，变了不报会让平台拿到旧值
        sig.push_str(cfg.working_directory.as_deref().unwrap_or(""));
        sig.push('|');
        sig.push_str(&cfg.mode_text());
        sig.push('|');
        sig.push_str(if cfg.enable { "1" } else { "0" });
        sig.push(if st.running { '1' } else { '0' });
        sig.push('|');
        sig.push_str(&st.pid.to_string());
        sig.push('|');
        sig.push_str(&st.health_fails.to_string());
        sig.push('|');
        // 健康检查地址也进签名：平台靠它识别「这是哪个面板」（如 DH.IOT 的
        // `http://127.0.0.1:11880/api/ping`）→ 代报云平台的版本/端口（2026-11-24）
        sig.push_str(cfg.health_check.as_deref().unwrap_or(""));
        sig.push(';');
    }
    let cache = APPS_SIGNATURE.get_or_init(|| std::sync::Mutex::new(String::new()));
    let mut last = cache.lock().unwrap_or_else(|e| e.into_inner());
    if !force && *last == sig {
        return Json::Null;
    }
    *last = sig;
    drop(last);
    Json::Array(
        services
            .iter()
            .map(|(cfg, st)| {
                json!({
                    "name": cfg.name,
                    "file": cfg.file_name,
                    // 工作目录：平台「部署管理 → 实例」据此预填 DirPath（不再让人手抄）
                    "workDir": cfg.working_directory.clone().unwrap_or_default(),
                    "mode": cfg.mode_text(),
                    "enable": cfg.enable,
                    "running": st.running,
                    "pid": st.pid,
                    "healthFails": st.health_fails,
                    // 健康检查地址（如 `http://127.0.0.1:11880/api/ping`）：
                    // 平台据此**代报**云平台的版本 / 面板端口 / MQTT 端口（不用在每套
                    // DH.IOT 里填平台地址，也不用平台一台台人工登记；2026-11-24）
                    "healthCheck": cfg.health_check.clone().unwrap_or_default(),
                })
            })
            .collect(),
    )
}

/// C# 星尘子服务清单（`heartbeat` / `register` 携带；变化才上报）。
///
/// 目的：平台「部署管理 → 实例」直接列出**节点已上报的应用**（rstar 走 `apps`，
/// cstar 走这里），导入实例时服务名/程序/目录全部预填，不用人工一个个抄。
///
/// 带宽与性能控制：
/// - **不解析文件**：先用 `{C#安装目录}/Config/StarAgent.config` 的 mtime+长度做签名，
///   未变化直接返回 `null`（平台侧 null = 保留旧值）；
/// - 本机没有 C# 星尘时，探测结果缓存 30 分钟再重探（装星尘是罕见事件），
///   避免每 60 秒去 stat 五个候选目录；
/// - `force`（注册）时才强制全量。
fn cstar_apps_payload(force: bool) -> Json {
    let Some((dir, sig)) = cstar_probe(force) else {
        return Json::Null;
    };
    let cache = CSTAR_SIGNATURE.get_or_init(|| std::sync::Mutex::new(String::new()));
    {
        let mut last = cache.lock().unwrap_or_else(|e| e.into_inner());
        if !force && *last == sig {
            return Json::Null;
        }
        *last = sig;
    }
    match crate::migrate::scan(Some(&dir)) {
        Ok(scan) => Json::Array(
            scan.apps
                .iter()
                .map(|a| {
                    json!({
                        "name": a.name,
                        "file": a.file_name,
                        "workDir": a.working_directory.clone().unwrap_or_default(),
                        "enable": a.enable,
                    })
                })
                .collect(),
        ),
        Err(e) => {
            // 配置存在但解析失败：不上报清单（null 保留旧值），留一行日志供运维定位
            util::log_format("读取 C# 星尘配置失败，本次不上报其子服务清单：{}", &[&e]);
            Json::Null
        }
    }
}

/// 探测 C# 星尘安装目录并算出配置签名（不解析内容）。
///
/// 返回 `None` = 本机没有 C# 星尘（或配置不可读），调用方据此跳过上报。
fn cstar_probe(force: bool) -> Option<(std::path::PathBuf, String)> {
    struct Probe {
        at: Option<Instant>,
        dir: Option<std::path::PathBuf>,
    }
    static PROBE: OnceLock<std::sync::Mutex<Probe>> = OnceLock::new();
    /// 没装 C# 星尘时的重新探测间隔：装星尘是罕见事件，不必每跳都扫目录
    const REPROBE: Duration = Duration::from_secs(1800);

    let m = PROBE.get_or_init(|| {
        std::sync::Mutex::new(Probe {
            at: None,
            dir: None,
        })
    });
    let mut st = m.lock().unwrap_or_else(|e| e.into_inner());
    let need_detect = match (&st.at, &st.dir) {
        (None, _) => true,
        // 已知目录：不重新探测（目录搬家属罕见，靠 force / 进程重启刷新）
        (Some(_), Some(_)) => force,
        // 上次没找到：强制或超过重探间隔才再找
        (Some(at), None) => force || at.elapsed() >= REPROBE,
    };
    if need_detect {
        st.dir = crate::migrate::detect();
        st.at = Some(Instant::now());
    }
    let dir = st.dir.clone()?;
    drop(st);
    let path = crate::migrate::config_file(&dir);
    let md = std::fs::metadata(&path).ok()?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((dir, format!("{}|{mtime}|{}", path.display(), md.len())))
}

/// 供**直连部署**回报结果（与平台下发路径共用同一份回执格式）。
///
/// 直连时包不经平台，但结果必须回到平台，否则任务永远停在 sent、实例版本也不会刷新。
pub fn report_app_result(
    manager: &AppManager,
    app_name: &str,
    version: &str,
    ok: bool,
    message: &str,
) {
    if !connected() {
        util::log_format(
            "平台未连接，直连部署结果无法上报（本地已生效）：{} v{}——{}",
            &[app_name, version, message],
        );
        return;
    }
    let agent_id = manager.config().agent_id.clone();
    send_event(
        &agent_id,
        json!({
            "type": "appUpgradeResult",
            "appName": app_name,
            "version": version,
            "ok": ok,
            "message": message,
        }),
    );
}

/// 上报**部署目录的实际文件清单**（平台据此存快照，多台部署端共享同一份基线）。
///
/// - `files`：`(相对路径, sha256, 字节数)`；
/// - 平台按 `instanceId` 整体替换；`instance_id <= 0`（旧平台未下发）时不上报，
///   避免把「不知道属于哪个实例」的清单写进库。
pub fn report_snapshot(
    manager: &AppManager,
    instance_id: i64,
    app_name: &str,
    dir_path: &str,
    files: &[(String, String, u64)],
) {
    if instance_id <= 0 {
        return;
    }
    if !connected() {
        util::log_format(
            "平台未连接，部署快照无法上报（{} 个文件）：{}",
            &[&files.len().to_string(), dir_path],
        );
        return;
    }
    let agent_id = manager.config().agent_id.clone();
    let list: Vec<serde_json::Value> = files
        .iter()
        .map(|(path, sha, size)| {
            json!({ "path": path, "sha256": sha, "size": *size as i64 })
        })
        .collect();
    // 快照版本号：一次上报一个值（平台按该值整体替换，便于排查是哪次部署写的）
    let version = dhrust::random::hex(8);
    send_event(
        &agent_id,
        json!({
            "type": "appSnapshot",
            "instanceId": instance_id,
            "appName": app_name,
            "dirPath": dir_path,
            "snapshotVersion": version,
            "files": list,
        }),
    );
    util::log_format(
        "已上报部署快照：{} 个文件（{}；实例 {}，版本 {}）",
        &[
            &files.len().to_string(),
            dir_path,
            &instance_id.to_string(),
            &version,
        ],
    );
}

/// 平台「服务器节点」展示用的面板元数据：端口 / 是否允许远程访问 / 内置管理员状态。
///
/// **不含密码与哈希**：只上报「是否仍为出厂默认凭据 admin/admin」这一布尔判定
/// （与面板顶部横幅同口径），平台侧据此给节点打「默认密码」红标。
fn panel_meta(manager: &AppManager) -> Json {
    let cfg = manager.config();
    json!({
        "webPort": cfg.local_port,
        "remoteAccess": !cfg.local_only,
        "webUser": cfg.web_user_name.trim(),
        "defaultPassword": crate::webpanel::uses_default_credentials(&cfg),
    })
}

/// 把面板元数据并入报文（键名平铺，与平台 `agent_ws` 解析一致）。
fn with_panel_meta(manager: &AppManager, base: Json) -> String {
    let mut v = base;
    if let (Some(obj), Json::Object(meta)) = (v.as_object_mut(), panel_meta(manager)) {
        for (k, val) in meta {
            obj.insert(k, val);
        }
    }
    // 统一管控面板子用户：`caps` + 用户清单摘要（平台判断是否需要同步，无需拉全量）
    crate::panel_users::merge_summary(&crate::util::base_dir(), &mut v);
    v.to_string()
}

/// `heartbeat` 报文（60 秒周期；机器数据 + 子服务状态）。
fn build_heartbeat(manager: &AppManager) -> String {
    let snap = crate::sampler::current();
    // sys::memory_info 返回字节（与 webpanel 同口径；面板侧换算 MB）
    let (mem_total, mem_avail) = crate::sys::memory_info().unwrap_or((0, 0));
    let mem_used_mb = mem_total.saturating_sub(mem_avail) / 1024 / 1024;
    let mem_total_mb = mem_total / 1024 / 1024;
    let mut disk_total = 0u64;
    let mut disk_used = 0u64;
    for d in crate::sys::disks() {
        if d.ready && d.total > 0 {
            disk_total += d.total;
            disk_used += d.total.saturating_sub(d.free);
        }
    }
    let services = manager.list();
    let running = services.iter().filter(|(_, s)| s.running).count();
    // 子应用清单：仅名称/启用/运行状态/pid 变化时携带（平台侧 null = 保留旧值）
    let apps = apps_payload(&services, false);
    let uptime = STARTED.get().map(|t| t.elapsed().as_secs()).unwrap_or(0);
    let pid = std::process::id();
    let (site_summary, sites_changed) = {
        let base = crate::util::base_dir();
        // 带缓存：配置/白名单未变时只做元数据比对，且**不重复上传站点清单**（只置 sites:null）
        crate::sites::summary_cached(&manager.config(), &base)
    };
    with_panel_meta(
        manager,
        json!({
            "type": "heartbeat",
            "agentId": manager.config().agent_id,
            "version": env!("CARGO_PKG_VERSION"),
            "cpuRate": snap.cpu_rate.unwrap_or(0.0),
            "memoryUsedMB": mem_used_mb,
            "memoryTotalMB": mem_total_mb,
            "diskUsedMB": disk_used / 1_048_576,
            "diskTotalMB": disk_total / 1_048_576,
            "uptimeSecs": uptime,
            "processMemoryMB": crate::sys::memory_mb(pid).unwrap_or(0),
            "servicesRunning": running,
            "servicesTotal": services.len(),
            "apps": apps,
            // C# 星尘子服务清单：只有配置变过才带（平台侧 null = 保留旧值）
            "cstarApps": cstar_apps_payload(false),
            // 仅在站点/白名单变化时携带清单（平台侧 null = 保留旧值），省带宽
            "sites": if sites_changed { site_summary } else { serde_json::Value::Null },
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// 造一份「C# 星尘扫描结果」（不碰真实文件系统）。
    fn scan_fixture() -> crate::migrate::Scan {
        let dir = PathBuf::from(r"C:\StarAgent");
        let app = |name: &str, wd: Option<&str>| crate::config::AppConfig {
            name: name.to_string(),
            file_name: format!("{name}.exe"),
            working_directory: wd.map(str::to_string),
            enable: true,
            ..Default::default()
        };
        crate::migrate::Scan {
            dir,
            config_path: PathBuf::from(r"C:\StarAgent\Config\StarAgent.config"),
            service_name: "StarAgent".to_string(),
            service_installed: true,
            service_running: true,
            local_port: 5500,
            apps: vec![
                app("demo-agent", Some(r"..\agents\demo")),
                app("site-app", Some("../apps/site-app")),
                app("empty-wd", None),
            ],
            warnings: Vec::new(),
        }
    }

    #[test]
    fn precheck_rejects_missing_service() {
        let scan = scan_fixture();
        let err = verify_cstar_entry(&scan, "nope", r"C:\agents\demo").unwrap_err();
        assert!(err.contains("没有服务"), "{err}");
        // 报错要列出本机现有服务名，运维才好对照
        assert!(err.contains("demo-agent"), "{err}");
        assert!(err.contains("未下载任何文件"), "{err}");
    }

    #[test]
    fn precheck_accepts_relative_working_directory() {
        let scan = scan_fixture();
        // 相对路径按 C# 安装目录绝对化后与实例目录一致
        verify_cstar_entry(&scan, "demo-agent", r"C:\agents\demo").unwrap();
        verify_cstar_entry(&scan, "site-app", "C:/apps/site-app").unwrap();
    }

    #[test]
    fn precheck_rejects_mismatched_directory() {
        let scan = scan_fixture();
        let err = verify_cstar_entry(&scan, "demo-agent", r"C:\agents\other").unwrap_err();
        assert!(err.contains("不一致"), "{err}");
        assert!(err.contains("未下载任何文件"), "{err}");
        // 两侧的真实值都要给出来
        assert!(err.contains("agents"), "{err}");
    }

    #[test]
    fn precheck_rejects_missing_working_directory() {
        let scan = scan_fixture();
        let err = verify_cstar_entry(&scan, "empty-wd", r"C:\apps\empty-wd").unwrap_err();
        assert!(err.contains("没有工作目录"), "{err}");
    }

    #[test]
    fn precheck_ignores_case_and_trailing_slash() {
        let scan = scan_fixture();
        // Windows 路径大小写不敏感 + 尾部斜杠不应造成误判
        #[cfg(windows)]
        {
            verify_cstar_entry(&scan, "DEMO-AGENT", r"c:\AGENTS\demo\").unwrap();
        }
        #[cfg(not(windows))]
        {
            verify_cstar_entry(&scan, "demo-agent", "C:/agents/demo/").unwrap();
        }
    }
}
