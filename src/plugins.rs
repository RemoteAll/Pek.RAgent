//! 轻量插件（一期）：本地放置的扩展页面。
//!
//! - 目录约定：`{base}/Plugins/<id>/`，内含 `plugin.json` 清单（字段均可选）：
//!   `{ "name": "显示名", "description": "说明", "version": "1.0.0",
//!      "icon": "🧩", "entry": "index.html", "app": "关联子服务名" }`
//! - 面板「🧩 插件」页：上传 zip 安装 / 列表 / iframe 打开 / 卸载；
//! - 插件页面经 `/plugins/<id>/...` 同源静态服务：复用登录态，可调用面板接口
//!   （受当前用户菜单权限与服务端审计约束）；
//! - 安全边界：插件由管理员本地放置（管理员本可上传文件、注册子服务，**不新增信任面**）；
//!   无在线市场、不代执行安装脚本；zip 条目经 `enclosed_name` 防目录穿越。

use std::fs;
use std::path::{Path, PathBuf};

use dhrust::net::controller::{arg, json_body, json_error, json_result, ActionResult};
use dhrust::net::http::{HttpRequest, HttpResponse};
use dhrust::net::router::Ctx;
use dhrust::net::static_files::StaticFiles;
use dhrust::plugin::InspectOptions;
use serde_json::{json, Value as Json};

use crate::util;
use crate::webpanel::WebPanel;

// 插件包/插件源协议原语（dhrust::plugin；两仓共用）
pub use dhrust::plugin::validate_id;
pub use dhrust::plugin::CatalogEntry as StoreEntry;
pub use dhrust::plugin::Manifest as PackageManifest;

/// 插件根目录名（`{base}/Plugins`）。
pub const PLUGIN_DIR: &str = "Plugins";

/// 插件根目录（`{base}/Plugins`）。
pub fn root(base: &Path) -> PathBuf {
    base.join(PLUGIN_DIR)
}

/// 读取并校验单个已安装插件清单（`plugin.json`；id 以目录名（调用方给定）为准）。
fn read_plugin(dir: &Path, id: &str) -> Result<Json, String> {
    dhrust::plugin::read_installed_manifest(dir, id).map(|m| m.to_json())
}

/// 列出全部插件（有效条目 + 无效目录提示）。
pub fn list(base: &Path) -> Json {
    let dir = root(base);
    let mut plugins: Vec<Json> = Vec::new();
    let mut invalid: Vec<Json> = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().to_string();
            if id.starts_with('.') {
                continue; // 安装/临时目录
            }
            match read_plugin(&path, &id) {
                Ok(info) => plugins.push(info),
                Err(e) => invalid.push(json!({ "id": id, "error": e })),
            }
        }
    }
    json!({ "dir": dir.display().to_string(), "plugins": plugins, "invalid": invalid })
}

/// 安装插件（手动上传入口；拒绝重名）。
pub fn install(base: &Path, data: &[u8], name: &str) -> Result<String, String> {
    install_bytes(base, data, name, false)
}

/// 安装插件字节流（`data` = zip；`name` = 文件名，扁平包时用作目录名）。
/// `replace` = true 时同 id 已存在则替换（在线更新用；失败自动回滚旧版本）。
pub fn install_bytes(
    base: &Path,
    data: &[u8],
    name: &str,
    replace: bool,
) -> Result<String, String> {
    if data.is_empty() {
        return Err("上传内容为空".to_string());
    }
    let dir = root(base);
    fs::create_dir_all(&dir).map_err(|e| format!("创建插件目录失败：{e}"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let zip_path = dir.join(format!(".upload-{}-{}.zip", std::process::id(), nonce));
    let staging = dir.join(format!(".staging-{}-{}", std::process::id(), nonce));
    fs::write(&zip_path, data).map_err(|e| format!("写入临时文件失败：{e}"))?;
    let result = (|| -> Result<String, String> {
        dhrust::zip::extract_zip(&zip_path, &staging)?;
        let (src, folder) = dhrust::plugin::locate_plugin_root(&staging)?;
        // 扁平包：id 回退为上传文件名（去扩展名）；目录包：回退为子目录名（清单 id 字段优先）
        let fallback = folder.or_else(|| {
            Path::new(name.trim())
                .file_stem()
                .map(|s| s.to_string_lossy().trim().to_string())
                .filter(|s| !s.is_empty())
        });
        let manifest = dhrust::plugin::read_manifest_at(&src, fallback.as_deref(), false)?;
        let id = manifest.id;
        let dest = dir.join(&id);
        if dest.exists() && !replace {
            return Err(format!("插件已存在：{id}（请先卸载）"));
        }
        // 更新：旧目录先让位，替换失败时回滚
        let old = dir.join(format!(".old-{}-{}", std::process::id(), nonce));
        let had_old = dest.exists();
        if had_old {
            fs::rename(&dest, &old).map_err(|e| format!("替换旧版本失败：{e}"))?;
        }
        match fs::rename(&src, &dest) {
            Ok(()) => {
                if had_old {
                    let _ = fs::remove_dir_all(&old);
                }
                Ok(id)
            }
            Err(e) => {
                if had_old {
                    let _ = fs::rename(&old, &dest);
                }
                Err(format!("安装失败：{e}"))
            }
        }
    })();
    let _ = fs::remove_file(&zip_path);
    let _ = fs::remove_dir_all(&staging);
    result
}

/// 卸载插件（删除目录）。
pub fn uninstall(base: &Path, id: &str) -> Result<(), String> {
    validate_id(id)?;
    let dest = root(base).join(id);
    if !dest.is_dir() {
        return Err(format!("插件不存在：{id}"));
    }
    fs::remove_dir_all(&dest).map_err(|e| format!("卸载失败：{e}"))
}

/// 静态服务 `/plugins/<id>/<相对路径>`（目录/空路径命中 `index.html`；
/// 未命中或路径穿越返回 `None`）。
///
/// 按请求服务：承接 `If-None-Match` 条件头（插件页面/资源重复打开 → `304` 零正文）。
pub fn serve(base: &Path, req: &HttpRequest) -> Option<HttpResponse> {
    let plain = req.path.split(['?', '#']).next().unwrap_or("");
    let rest = plain.strip_prefix("/plugins/")?;
    let (id, rel) = match rest.split_once('/') {
        Some((id, rel)) => (id, rel),
        None => (rest, ""),
    };
    validate_id(id).ok()?;
    let dir = root(base).join(id);
    if !dir.is_dir() {
        return None;
    }
    // 视图路径改写为该插件目录下的相对路径（沿用请求的 Accept/If-None-Match）
    let mut scoped = req.clone();
    scoped.path = format!("/{rel}");
    StaticFiles::new(dir).try_serve_request(&scoped)
}

// ————— 在线插件源（catalog.json） —————
// 条目模型与签名原语见 dhrust::plugin（StoreEntry = CatalogEntry 再导出）

/// 下载抽象（生产走 HTTP；单元测试注入映射表）。
pub trait StoreFetcher {
    /// 取回 `url` 全部字节（`max` 上限，超限报错）。
    fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String>;
}

/// 生产下载器：`dhrust::net::http_client`（支持 https；跟随至多 4 次重定向）。
pub struct HttpFetcher;

/// 小文件（清单 / 签名）整体超时。
///
/// **不能按「小文件就该快」来定**：2026-12-08 本机实测发行源
/// `https://p.sc8.fun/store/agents/catalog.json`：DNS 52ms、TCP 63ms、TLS 482ms，
/// **首字节 TTFB 16.27s** —— 慢的是境外链路等待，不是带宽（清单只有几十 KB）。
/// 30s 只够贴边，稍一抖动就「请求超时（30s）」，自动升级永远失败
/// （用户原话：「我之前不是说过境外网络很卡慢么？」）。放宽到 120s 给足抖动余量。
pub(crate) const SMALL_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// 小文件下载失败后的重试次数（仅传输层错误：超时 / 连接失败 / 连接重置）。
///
/// 境外链路慢是常态而非故障：一次 120s 超时后再试一次，成功率显著提升；
/// HTTP 4xx/5xx 与业务校验错误不重试（重试也不会变好）。
const SMALL_FETCH_ATTEMPTS: usize = 2;

/// 重试间隔（秒）：给链路一点喘息，不快速打满。
const SMALL_FETCH_RETRY_DELAY: u64 = 3;

/// 大文件（增量补丁 / 完整升级包）整体超时。
///
/// 注意这是**整体**超时（连接 + 传输合计，见 `dhrust::net::http_client` 的 `tokio::time::timeout`）：
/// 19 MB 的包要在 30s 内下完需 ≥0.65 MB/s，国内链路或首包慢时必然超时。
/// 2026-12-08 实测日志就是补丁与完整包「双超时」（「请求超时（30s）」）→ 自动升级永远失败。
///
/// 再放宽到 60 分钟：用户实测境外节点“整个包上传完都要几分钟”（≈ 几十 KB/s 量级）。
/// 注意这条只在不支持 `Range` 的**兜底整体下载**上与重试判定上用到；
/// 支持 `Range` 时走 `download_resume`，那套是**按进展自适应**（只要还在收字节就继续，不卡总时长）。
pub const BIG_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// 传输层错误是否值得重试（超时 / 连接失败 / 连接重置 / 中断）。
///
/// 判定只看错误文案关键字：这些是「链路问题」，重试有效；
/// `HTTP 404` / 验签失败 / 大小超限属「确定性失败」，重试无意义。
/// 另外，**已判定 TCP 都连不上（`重试无用`）时也不再重试**——链路不通时重试只是白等。
fn retryable_transport_error(err: &str) -> bool {
    if err.contains("重试无用") {
        return false;
    }
    ["超时", "连接", "connect", "timed out", "reset", "broken pipe", "unreachable"]
        .iter()
        .any(|k| err.to_ascii_lowercase().contains(&k.to_ascii_lowercase()) || err.contains(k))
}

/// 从 URL 取 `host:port`（https 默认 443、http 默认 80；支持 `[v6]:port`）。
///
/// 只做**字符串层面**的提取（不引入 url crate）：探测只用得着主机与端口。
fn host_port_of(url: &str) -> Option<String> {
    let rest = url.trim().split_once("://").map(|(_, r)| r)?;
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let default_port = if rest.starts_with("http://") { 80 } else { 443 };
    // IPv6 字面量：[::1] / [::1]:8443
    if let Some(end) = authority.find(']') {
        let host = &authority[..=end];
        let port = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some(format!("{host}:{port}"));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            let port = p.parse::<u16>().ok()?;
            Some(format!("{h}:{port}"))
        }
        _ => Some(format!("{authority}:{default_port}")),
    }
}

/// DNS 解析主机端口：返回（耗时毫秒、地址列表、错误）。
fn resolve_host(host_port: &str) -> (u128, Vec<std::net::SocketAddr>, Option<String>) {
    let t0 = std::time::Instant::now();
    match std::net::ToSocketAddrs::to_socket_addrs(host_port) {
        Ok(iter) => {
            let list: Vec<std::net::SocketAddr> = iter.collect();
            let ms = t0.elapsed().as_millis();
            if list.is_empty() {
                (ms, list, Some("解析结果为空".to_string()))
            } else {
                (ms, list, None)
            }
        }
        Err(e) => (t0.elapsed().as_millis(), Vec::new(), Some(e.to_string())),
    }
}

/// 链路诊断（DNS + TCP 两阶段，供失败日志用；几秒内出结果）。
fn probe_hint(url: &str) -> String {
    let Some(host_port) = host_port_of(url) else {
        return String::new();
    };
    let (dns_ms, addrs, dns_err) = resolve_host(&host_port);
    if let Some(e) = dns_err {
        return format!(
            "；链路诊断：DNS 解析 {host_port} 失败（{dns_ms} ms，{e}） → 检查 DNS/域名，**重试无用**"
        );
    }
    let t0 = std::time::Instant::now();
    let reachable = addrs
        .iter()
        .any(|a| std::net::TcpStream::connect_timeout(a, std::time::Duration::from_secs(5)).is_ok());
    let tcp_ms = t0.elapsed().as_millis();
    if reachable {
        format!(
            "；链路诊断：DNS {dns_ms} ms / TCP {tcp_ms} ms → 链路可通，慢在 TLS/首字节（跨境链路常见），重试有效"
        )
    } else {
        format!(
            "；链路诊断：DNS {dns_ms} ms / TCP {tcp_ms} ms 连不上（{host_port}） → 路由/防火墙/链路被拦，**重试无用**，请把 AutoUpgradeUrl 换成可访问的近源，或关闭自动升级改用离线升级"
        )
    }
}

/// 全链路自检（CLI `-netdiag`）：DNS → TCP → HTTPS 逐段计时 + 结论。
///
/// **必须在目标节点本机跑**才反映真实链路（境外节点的跨境访问与开发机完全不同）。
pub fn diagnose_link(url: &str, timeout: std::time::Duration) -> String {
    let mut out = Vec::new();
    out.push(format!("目标：{url}"));
    if !is_allowed_url(url) {
        out.push("地址不允许（仅 https；127.0.0.1 例外）".to_string());
        return out.join("\n");
    }
    let Some(host_port) = host_port_of(url) else {
        out.push("无法从 URL 解析主机".to_string());
        return out.join("\n");
    };
    let (dns_ms, addrs, dns_err) = resolve_host(&host_port);
    match &dns_err {
        None => {
            let ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
            out.push(format!("DNS    ：{dns_ms} ms（{}）", ips.join(", ")));
        }
        Some(e) => {
            out.push(format!("DNS    ：失败（{dns_ms} ms，{e}）"));
            out.push("结论   ：DNS 解析失败 → 检查 DNS/域名；重试无用".to_string());
            return out.join("\n");
        }
    }
    let t0 = std::time::Instant::now();
    let reachable = addrs
        .iter()
        .any(|a| std::net::TcpStream::connect_timeout(a, std::time::Duration::from_secs(10)).is_ok());
    let tcp_ms = t0.elapsed().as_millis();
    if !reachable {
        out.push(format!("TCP    ：{tcp_ms} ms 连不上（{host_port}）"));
        out.push(
            "结论   ：TCP 不通 → 路由/防火墙/链路被拦；重试无用，请换就近源或走代理"
                .to_string(),
        );
        return out.join("\n");
    }
    out.push(format!("TCP    ：{tcp_ms} ms（已连接）"));
    let t0 = std::time::Instant::now();
    match fetch_blocking_with(url, timeout) {
        Ok(resp) => {
            let secs = t0.elapsed().as_secs_f64();
            let kbps = if secs > 0.0 {
                resp.body.len() as f64 / 1024.0 / secs
            } else {
                0.0
            };
            out.push(format!(
                "HTTPS  ：HTTP {}，耗时 {:.2}s（含 TLS 握手与首字节），{} 字节（≈{:.1} KB/s）",
                resp.status,
                secs,
                resp.body.len(),
                kbps
            ));
            out.push(if secs >= 3.0 {
                format!(
                    "结论   ：可通但慢（{secs:.1}s）→ 典型跨境链路；当前小文件超时 120s 且失败会自动重试，能跑通；要更快请换就近源"
                )
            } else {
                format!("结论   ：链路正常（{secs:.2}s）")
            });
            out.push(
                "提示   ：本项只有几 KB，速率主要反映往返延迟；传大包实际可用面板上传（4MB 分片 + 断点续传，不怕断）"
                    .to_string(),
            );
        }
        Err(e) => {
            out.push(format!("HTTPS  ：失败，耗时 {:.2}s：{e}", t0.elapsed().as_secs_f64()));
            out.push("结论   ：TCP 可通但 HTTPS 失败 → 多为 TLS 被中间设备干扰或服务端异常；重试可试，持续失败请换源".to_string());
        }
    }
    out.join("\n")
}



/// 统一停滞阈值：读响应体期间连续这么久收不到**任何字节**才判失败（与文件大小无关）。
///
/// 这就是“不管多大文件都同一个标准”：只要还有字节进来就一直跑；
/// `SMALL_FETCH_TIMEOUT` / `BIG_FETCH_TIMEOUT` 只做“等响应头（首字节）”的预算。
pub const STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// 阻塞下载（**运行时内安全**：库内独立线程 + join，见 `blocking_request_offthread`）。
///
/// `timeout` = 等待响应头的预算；传输阶段统一按 [`STALL_TIMEOUT`] 判停滞（不按总时长判死）。
fn fetch_blocking_with(
    url: &str,
    timeout: std::time::Duration,
) -> Result<dhrust::net::http_client::HttpResponse, String> {
    let ua = util::user_agent();
    dhrust::net::http_client::blocking_get_stall(
        url,
        &[("User-Agent", ua.as_str())],
        timeout,
        STALL_TIMEOUT,
    )
    .map_err(|e| {
        let detail = if e.0.contains("超时") {
            format!(
                "（整体超时 {}s，含连接与传输；{}）",
                timeout.as_secs(),
                if timeout >= BIG_FETCH_TIMEOUT {
                    "大文件超时多为带宽不足/代理异常"
                } else {
                    "小文件超时多为境外链路首字节慢/网络不通"
                }
            )
        } else {
            String::new()
        };
        // 链路类失败（超时/连接失败/重置）一律追加 TCP 探测结论：
        // 慢 → 「重试有效」；连不上 → 「重试无用，请换源」。
        let probe = if !detail.is_empty() || retryable_transport_error(&e.0) {
            probe_hint(url)
        } else {
            String::new()
        };
        format!("下载失败：{}{detail}{probe}", e.0)
    })
}

/// 下载（跟随至多 4 次重定向）；`timeout` 为整体超时。
///
/// 小文件档（< [`BIG_FETCH_TIMEOUT`]）对**传输层错误**自动重试 [`SMALL_FETCH_ATTEMPTS`] 次：
/// 境外链路首字节常需十几秒，一次抖动就超时，重试一次往往就过。
/// 大文件档不在这里重试——它走 `download_resume`（`.part` + Range），本来就带断点重试。
fn fetch_bytes(url: &str, max: usize, timeout: std::time::Duration) -> Result<Vec<u8>, String> {
    let attempts = if timeout >= BIG_FETCH_TIMEOUT {
        1
    } else {
        SMALL_FETCH_ATTEMPTS
    };
    let mut last = String::new();
    for attempt in 1..=attempts {
        match fetch_bytes_once(url, max, timeout) {
            Ok(v) => return Ok(v),
            Err(e) => {
                let retry = attempt < attempts && retryable_transport_error(&e);
                if !retry {
                    return Err(e);
                }
                util::log_format(
                    "下载失败将重试（第 {}/{} 次，{}s 后）：{}",
                    &[
                        &(attempt + 1).to_string(),
                        &attempts.to_string(),
                        &SMALL_FETCH_RETRY_DELAY.to_string(),
                        &e,
                    ],
                );
                std::thread::sleep(std::time::Duration::from_secs(SMALL_FETCH_RETRY_DELAY));
                last = e;
            }
        }
    }
    Err(last)
}

/// 单次下载尝试（含重定向跟随）。
fn fetch_bytes_once(
    url: &str,
    max: usize,
    timeout: std::time::Duration,
) -> Result<Vec<u8>, String> {
    let mut current = url.trim().to_string();
    for _ in 0..5 {
        if !is_allowed_url(&current) {
            return Err(format!("仅允许 https 地址（127.0.0.1 例外）：{current}"));
        }
        let resp = fetch_blocking_with(&current, timeout)?;
        if (300..400).contains(&resp.status) {
            // 跟随重定向（只接受绝对 https / 回环 http 地址）
            let loc = resp
                .header("location")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("重定向缺少 Location（HTTP {}）", resp.status))?;
            if !is_allowed_url(loc) {
                return Err("重定向目标不是允许的 https 地址".to_string());
            }
            current = loc.to_string();
            continue;
        }
        if !resp.is_success() {
            return Err(format!("下载失败：HTTP {}", resp.status));
        }
        if resp.body.len() > max {
            return Err(format!(
                "内容超出大小上限（{} > {} 字节）",
                resp.body.len(),
                max
            ));
        }
        return Ok(resp.body);
    }
    Err("重定向次数过多".to_string())
}

impl StoreFetcher for HttpFetcher {
    fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String> {
        fetch_bytes(url, max, SMALL_FETCH_TIMEOUT)
    }
}

/// 大文件下载器（增量补丁 / 完整升级包）：超时放宽到 [`BIG_FETCH_TIMEOUT`]。
pub struct BigHttpFetcher;

impl StoreFetcher for BigHttpFetcher {
    fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String> {
        fetch_bytes(url, max, BIG_FETCH_TIMEOUT)
    }
}

/// URL 放行规则：https 一律允许；http 仅 127.0.0.1（本地调试）。
pub fn is_allowed_url(url: &str) -> bool {
    dhrust::plugin::is_allowed_store_url(url)
}

/// 清单 / 插件包大小上限。
const MAX_CATALOG_SIZE: usize = 1024 * 1024;
const MAX_PACKAGE_SIZE: usize = 32 * 1024 * 1024;

/// 加载并校验在线插件源（可选强制验签 `catalog.json.sig`）。
pub fn load_store(
    cfg: &crate::config::AgentConfig,
    fetch: &dyn StoreFetcher,
) -> Result<Vec<StoreEntry>, String> {
    let url = cfg.plugin_store_url.trim();
    if url.is_empty() {
        return Err("未配置插件源".to_string());
    }
    if !is_allowed_url(url) {
        return Err("插件源地址仅允许 https（127.0.0.1 例外）".to_string());
    }
    let bytes = fetch.get(url, MAX_CATALOG_SIZE)?;
    let pubkey = cfg.plugin_store_pubkey.trim();
    if !pubkey.is_empty() {
        let sig_text = fetch.get(&format!("{url}.sig"), 4096)?;
        verify_catalog_signature(pubkey, &bytes, &sig_text)?;
    }
    let json: Json =
        serde_json::from_slice(&bytes).map_err(|e| format!("catalog.json 解析失败：{e}"))?;
    let Some(list) = json.get("plugins").and_then(|v| v.as_array()) else {
        return Err("catalog.json 缺少 plugins 数组".to_string());
    };
    let mut entries = Vec::new();
    for item in list {
        match StoreEntry::from_json(item) {
            Ok(entry) => entries.push(entry),
            Err(e) => util::log_format("在线插件源：忽略无效条目（{}）", &[&e]),
        }
    }
    Ok(entries)
}

/// 校验目录签名（Ed25519；`pubkey_hex` 接受 32 字节裸公钥或 44 字节 SPKI DER，均为 hex）。
pub fn verify_catalog_signature(
    pubkey_hex: &str,
    data: &[u8],
    sig_text: &[u8],
) -> Result<(), String> {
    dhrust::plugin::verify_base64(pubkey_hex, data, &String::from_utf8_lossy(sig_text))
}

/// 在线安装/更新：从插件源按 id 下载（SHA-256 必须匹配），校验通过后安装（同 id 已存在 = 替换更新）。
pub fn install_online(
    base: &Path,
    cfg: &crate::config::AgentConfig,
    fetch: &dyn StoreFetcher,
    id: &str,
) -> Result<String, String> {
    validate_id(id)?;
    let entries = load_store(cfg, fetch)?;
    let entry = entries
        .iter()
        .find(|e| e.id == id)
        .ok_or_else(|| format!("插件源中不存在：{id}"))?;
    let data = fetch.get(&entry.url, MAX_PACKAGE_SIZE)?;
    let got = dhrust::sign::sha256_hex(&data);
    if !got.eq_ignore_ascii_case(&entry.sha256) {
        return Err(format!(
            "SHA-256 校验失败，已拒绝安装（期望 {}，实际 {}）",
            entry.sha256, got
        ));
    }
    install_bytes(base, &data, &format!("{id}.zip"), true)
}

// ————— 发布工具（发布端：校验包 / 入库 / 更新目录 / 签名） —————

/// 校验插件包（zip 字节）并读取其清单（`fallback_name` 为扁平包的目录名回退）。
pub fn inspect_package(data: &[u8], fallback_name: &str) -> Result<PackageManifest, String> {
    let stem = Path::new(fallback_name.trim())
        .file_stem()
        .map(|s| s.to_string_lossy().trim().to_string())
        .filter(|s| !s.is_empty());
    let opts = InspectOptions {
        fallback_id: stem,
        ..Default::default()
    };
    dhrust::plugin::inspect_package(data, &opts)
}

/// 发布信息（发布端输出）。
#[derive(Clone, Debug)]
pub struct PublishedInfo {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub url: String,
    pub file_name: String,
}

/// 对插件源目录（catalog.json）签名，产出 `catalog.json.sig`（base64，Ed25519）。
pub fn sign_catalog_file(catalog: &Path, key_file: &Path) -> Result<(), String> {
    dhrust::plugin::sign_catalog_file(catalog, key_file)
}

/// 发布插件包到插件源目录：
/// 校验包 → 复制为 `{id}-{version}.zip` → 更新 `catalog.json`（url+sha256）→ 重新签名。
/// `base_url` 为空时读取 `store.json` 中保存的地址；首次发布必须提供。
pub fn publish_to_store(
    store: &Path,
    zip_file: &Path,
    base_url: &str,
    key_file: &Path,
) -> Result<PublishedInfo, String> {
    fs::create_dir_all(store).map_err(|e| format!("创建插件源目录失败：{e}"))?;
    let cfg_path = store.join("store.json");
    let mut store_cfg: Json = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({ "name": "插件源" }));
    let base = if base_url.trim().is_empty() {
        store_cfg
            .get("baseUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    } else {
        base_url.trim().trim_end_matches('/').to_string()
    };
    if base.is_empty() {
        return Err("缺少 --base-url（首次发布必须提供插件源的基础 HTTPS 地址）".to_string());
    }
    if !is_allowed_url(&format!("{base}/")) {
        return Err("base-url 仅允许 https（127.0.0.1 例外）".to_string());
    }
    if !base_url.trim().is_empty() {
        store_cfg["baseUrl"] = json!(base);
        fs::write(&cfg_path, serde_json::to_string_pretty(&store_cfg).unwrap())
            .map_err(|e| format!("写入 store.json 失败：{e}"))?;
    }
    // 校验包并读取清单
    let data = fs::read(zip_file).map_err(|e| format!("读取插件包失败：{e}"))?;
    let stem = zip_file
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let manifest = inspect_package(&data, &stem)?;
    let file_name = if manifest.version.is_empty() {
        format!("{}.zip", manifest.id)
    } else {
        format!("{}-{}.zip", manifest.id, manifest.version)
    };
    let dest = store.join(&file_name);
    fs::write(&dest, &data).map_err(|e| format!("写入插件包失败：{e}"))?;
    let sha256 = dhrust::sign::sha256_hex(&data);
    let url = format!("{base}/{file_name}");
    // 更新目录（按 id upsert；记录旧版本包名用于清理）
    let catalog_path = store.join("catalog.json");
    let mut catalog: Json = fs::read_to_string(&catalog_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Json>(&t).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| {
            json!({
                "name": store_cfg.get("name").and_then(|v| v.as_str()).unwrap_or("插件源"),
                "plugins": []
            })
        });
    if catalog.get("plugins").and_then(|v| v.as_array()).is_none() {
        catalog["plugins"] = json!([]);
    }
    let old_file = catalog
        .get("plugins")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|p| p.get("id").and_then(|v| v.as_str()) == Some(manifest.id.as_str()))
        })
        .and_then(|p| p.get("url"))
        .and_then(|v| v.as_str())
        .and_then(|u| u.rsplit('/').next())
        .map(|s| s.to_string())
        .filter(|s| s.ends_with(".zip") && s != &file_name);
    let entry = json!({
        "id": manifest.id,
        "name": manifest.name,
        "description": manifest.description,
        "version": manifest.version,
        "icon": manifest.icon,
        "app": manifest.app,
        "url": url,
        "sha256": sha256,
    });
    if let Some(arr) = catalog.get_mut("plugins").and_then(|v| v.as_array_mut()) {
        arr.retain(|p| p.get("id").and_then(|v| v.as_str()) != Some(manifest.id.as_str()));
        arr.push(entry);
        arr.sort_by(|a, b| {
            a.get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("id").and_then(|v| v.as_str()).unwrap_or(""))
        });
    }
    catalog["updated"] = json!(chrono::Local::now().format("%Y-%m-%d").to_string());
    fs::write(&catalog_path, serde_json::to_string_pretty(&catalog).unwrap())
        .map_err(|e| format!("写入 catalog.json 失败：{e}"))?;
    if let Some(old) = old_file {
        let _ = fs::remove_file(store.join(old));
    }
    // 重新签名
    sign_catalog_file(&catalog_path, key_file)?;
    Ok(PublishedInfo {
        id: manifest.id,
        version: manifest.version,
        sha256,
        url,
        file_name,
    })
}

/// 从插件源目录移除插件（删除条目与包文件并重新签名）。
pub fn remove_from_store(store: &Path, id: &str, key_file: &Path) -> Result<(), String> {
    validate_id(id)?;
    let catalog_path = store.join("catalog.json");
    let text =
        fs::read_to_string(&catalog_path).map_err(|e| format!("读取 catalog.json 失败：{e}"))?;
    let mut catalog: Json =
        serde_json::from_str(&text).map_err(|e| format!("catalog.json 解析失败：{e}"))?;
    let mut removed_file: Option<String> = None;
    let Some(arr) = catalog.get_mut("plugins").and_then(|v| v.as_array_mut()) else {
        return Err("catalog.json 缺少 plugins 数组".to_string());
    };
    arr.retain(|p| {
        if p.get("id").and_then(|v| v.as_str()) == Some(id) {
            removed_file = p
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(|u| u.rsplit('/').next())
                .map(|s| s.to_string());
            false
        } else {
            true
        }
    });
    if removed_file.is_none() {
        return Err(format!("插件源中不存在：{id}"));
    }
    catalog["updated"] = json!(chrono::Local::now().format("%Y-%m-%d").to_string());
    fs::write(&catalog_path, serde_json::to_string_pretty(&catalog).unwrap())
        .map_err(|e| format!("写入 catalog.json 失败：{e}"))?;
    if let Some(f) = removed_file
        && f.ends_with(".zip") {
            let _ = fs::remove_file(store.join(f));
        }
    sign_catalog_file(&catalog_path, key_file)
}

// ————— 面板动作 —————

/// `GET /star/pluginList`：已安装插件列表。
pub fn plugin_list(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    json_result(0, "", Some(list(panel.base())))
}

/// `POST /star/pluginInstall?name=<文件名>`：上传安装（请求体为 zip 字节）。
pub fn plugin_install(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let name = arg(ctx, "name").unwrap_or_default();
    match install(panel.base(), &ctx.req.body, &name) {
        Ok(id) => {
            util::log_format("插件安装完成：{}", &[&id]);
            json_result(0, &format!("插件已安装：{id}"), Some(json!({ "id": id })))
        }
        Err(e) => json_error(400, &e),
    }
}

/// `POST /star/pluginDelete {"id":"..."}`：卸载插件。
pub fn plugin_delete(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let id = json_body(ctx)
        .and_then(|b| {
            b.get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    if id.is_empty() {
        return json_error(400, "缺少插件 id");
    }
    match uninstall(panel.base(), &id) {
        Ok(()) => {
            util::log_format("插件已卸载：{}", &[&id]);
            json_result(0, "插件已卸载", None)
        }
        Err(e) => json_error(400, &e),
    }
}

/// `GET /star/pluginStore`：在线插件源列表（含已安装/可更新状态；未配置时 configured=false）。
pub fn plugin_store(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let cfg = panel.config();
    let url = cfg.plugin_store_url.trim().to_string();
    let signed = !cfg.plugin_store_pubkey.trim().is_empty();
    let installed = installed_index(panel.base());
    if url.is_empty() {
        return json_result(
            0,
            "",
            Some(json!({ "configured": false, "signature": signed, "installed": installed })),
        );
    }
    match load_store(&cfg, &HttpFetcher) {
        Ok(entries) => {
            let list: Vec<Json> = entries
                .iter()
                .map(|e| {
                    let cur = installed.get(&e.id);
                    json!({
                        "id": e.id,
                        "name": e.name,
                        "description": e.description,
                        "author": e.author,
                        "version": e.version,
                        "icon": e.icon,
                        "app": e.app,
                        "url": e.url,
                        "installed": cur.is_some(),
                        "installedVersion": cur.cloned().unwrap_or_default(),
                        "upToDate": cur.map(|v| v == &e.version).unwrap_or(false),
                    })
                })
                .collect();
            json_result(
                0,
                "",
                Some(json!({
                    "configured": true,
                    "url": url,
                    "signature": signed,
                    "plugins": list,
                    "installed": installed,
                })),
            )
        }
        Err(e) => json_result(
            0,
            "",
            Some(json!({
                "configured": true,
                "url": url,
                "signature": signed,
                "error": e,
                "installed": installed,
            })),
        ),
    }
}

/// `POST /star/pluginStoreInstall {"id"}`：从在线插件源安装/更新（HTTPS + SHA-256 校验；可选强制验签）。
pub fn plugin_store_install(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let id = json_body(ctx)
        .and_then(|b| {
            b.get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    if id.is_empty() {
        return json_error(400, "缺少插件 id");
    }
    let cfg = panel.config();
    match install_online(panel.base(), &cfg, &HttpFetcher, &id) {
        Ok(done) => {
            util::log_format("在线插件安装完成：{}", &[&done]);
            json_result(
                0,
                &format!("插件已安装/更新：{done}"),
                Some(json!({ "id": done })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// 已安装插件索引（id → 版本）。
fn installed_index(base: &Path) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    if let Some(arr) = list(base)["plugins"].as_array() {
        for p in arr {
            let id = p["id"].as_str().unwrap_or("").to_string();
            let version = p["version"].as_str().unwrap_or("").to_string();
            if !id.is_empty() {
                map.insert(id, version);
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_base(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ragent-plugins-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_zip(files: &[(&str, &str)]) -> Vec<u8> {
        let mut zip = dhrust::zip::ZipWriter::new();
        for (name, data) in files {
            zip.add_file(name, data.as_bytes());
        }
        zip.finish()
    }

    #[test]
    fn validate_id_rules() {
        assert!(validate_id("demo").is_ok());
        assert!(validate_id("my.plugin_1").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "中 文", "a:b"] {
            assert!(validate_id(bad).is_err(), "{bad} 应被拒绝");
        }
        assert!(validate_id(&"a".repeat(65)).is_err());
    }

    /// 只有「链路类」错误才重试：超时 / 连接失败可重试；HTTP 状态与业务错误不重试。
    #[test]
    fn only_transport_errors_are_retried() {
        assert!(retryable_transport_error(
            "下载失败：请求超时（120s）（整体超时 120s，含连接与传输；…）"
        ));
        assert!(retryable_transport_error("下载失败：Connection refused (os error 111)"));
        assert!(retryable_transport_error("下载失败：connection reset by peer"));
        assert!(retryable_transport_error("下载失败：链路不可用 unreachable"));
        assert!(!retryable_transport_error("下载失败：HTTP 404"));
        assert!(!retryable_transport_error("发行源签名校验失败：bad signature"));
        assert!(!retryable_transport_error("内容超出大小上限（20000 > 1024 字节）"));
    }

    /// 小文件档给足境外链路首字节的余量（实测 TTFB 16.27s，30s 会频繁超时）。
    #[test]
    fn small_fetch_timeout_covers_slow_overseas_links() {
        assert!(
            SMALL_FETCH_TIMEOUT >= std::time::Duration::from_secs(90),
            "小文件超时 {}s 对境外链路过短（实测首字节 16s）",
            SMALL_FETCH_TIMEOUT.as_secs()
        );
        assert!(SMALL_FETCH_ATTEMPTS >= 2, "小文件应至少重试一次");
        assert!(SMALL_FETCH_TIMEOUT < BIG_FETCH_TIMEOUT);
    }

    /// 主机端口提取（用于 TCP 探测）：默认端口、显式端口、IPv6 字面量。
    #[test]
    fn host_port_parsing() {
        assert_eq!(
            host_port_of("https://p.sc8.fun/store/agents/catalog.json").as_deref(),
            Some("p.sc8.fun:443")
        );
        assert_eq!(
            host_port_of("https://p.sc8.fun:8443/x?y=1").as_deref(),
            Some("p.sc8.fun:8443")
        );
        assert_eq!(
            host_port_of("http://127.0.0.1:5502/store/agents/catalog.json").as_deref(),
            Some("127.0.0.1:5502")
        );
        assert_eq!(
            host_port_of("https://[::1]/a").as_deref(),
            Some("[::1]:443")
        );
        assert_eq!(
            host_port_of("https://[::1]:9443/a").as_deref(),
            Some("[::1]:9443")
        );
        assert_eq!(host_port_of("not-a-url"), None);
    }

    /// 链路诊断文案：能连上 → 「可通/重试有效」；端口关闭 → 「连不上/重试无用」。
    #[test]
    fn probe_hint_distinguishes_reachable_and_dead() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let up = format!("http://127.0.0.1:{port}/x");
        let hint = probe_hint(&up);
        assert!(hint.contains("可通"), "监听中的端口应判为可通：{hint}");

        // 关掉监听后再探（Windows 上 RST 立刻返回，不会卡）
        drop(listener);
        let down = format!("http://127.0.0.1:{port}/x");
        let hint = probe_hint(&down);
        assert!(
            hint.contains("连不上") && hint.contains("重试无用"),
            "已关闭端口应判为不通且提示重试无用：{hint}"
        );
        assert!(!retryable_transport_error(&format!("下载失败：x{hint}")));
    }

    #[test]
    fn list_skips_dirs_without_manifest() {
        let base = temp_base("list");
        let dir = root(&base);
        fs::create_dir_all(dir.join("good")).unwrap();
        fs::write(
            dir.join("good/plugin.json"),
            r#"{"name":"好插件","entry":"index.html"}"#,
        )
        .unwrap();
        fs::write(dir.join("good/index.html"), "<html>ok</html>").unwrap();
        fs::create_dir_all(dir.join("nomanifest")).unwrap();
        let j = list(&base);
        let plugins = j["plugins"].as_array().unwrap();
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0]["id"], "good");
        assert_eq!(plugins[0]["name"], "好插件");
        let invalid = j["invalid"].as_array().unwrap();
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0]["id"], "nomanifest");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_flat_folder_and_duplicate_and_uninstall() {
        let base = temp_base("install");
        // 扁平包：目录名取上传文件名
        let flat = build_zip(&[
            ("plugin.json", r#"{"name":"扁平"}"#),
            ("index.html", "<html>flat</html>"),
        ]);
        let id = install(&base, &flat, "myplug.zip").unwrap();
        assert_eq!(id, "myplug");
        assert!(root(&base).join("myplug/index.html").is_file());
        // 重复安装被拒
        assert!(install(&base, &flat, "myplug.zip").is_err());
        // 目录包：唯一顶层子目录
        let folder = build_zip(&[
            ("demo/plugin.json", r#"{"name":"目录包","entry":"main.html"}"#),
            ("demo/main.html", "<html>demo</html>"),
            ("demo/js/app.js", "console.log(1)"),
        ]);
        assert_eq!(install(&base, &folder, "whatever.zip").unwrap(), "demo");
        assert!(root(&base).join("demo/js/app.js").is_file());
        // 无清单 → 拒绝
        let bad = build_zip(&[("readme.txt", "hi")]);
        assert!(install(&base, &bad, "bad.zip").is_err());
        // 入口缺失 → 拒绝
        let noentry = build_zip(&[("plugin.json", r#"{"entry":"missing.html"}"#)]);
        assert!(install(&base, &noentry, "noentry.zip").is_err());
        // 卸载
        uninstall(&base, "myplug").unwrap();
        assert!(!root(&base).join("myplug").exists());
        assert!(uninstall(&base, "myplug").is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn serve_hits_files_and_blocks_traversal() {
        let base = temp_base("serve");
        let dir = root(&base).join("p1");
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(dir.join("index.html"), "<html>p1</html>").unwrap();
        fs::write(dir.join("assets/app.js"), "console.log(1)").unwrap();
        let get = |path: &str| HttpRequest {
            method: "GET".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: Vec::new(),
            body: Default::default(),
            remote_addr: None,
        };
        assert!(serve(&base, &get("/plugins/p1/")).is_some());
        assert!(serve(&base, &get("/plugins/p1/index.html")).is_some());
        assert!(serve(&base, &get("/plugins/p1/assets/app.js")).is_some());
        assert!(serve(&base, &get("/plugins/p1/nope.txt")).is_none());
        assert!(serve(&base, &get("/plugins/missing/")).is_none());
        assert!(serve(&base, &get("/plugins/../secret")).is_none());
        assert!(serve(&base, &get("/plugins/p1/../plugin.json")).is_none());
        assert!(serve(&base, &get("/other/p1/")).is_none());
        let _ = fs::remove_dir_all(&base);
    }

    // ————— 在线插件源 —————

    struct MapFetcher {
        map: std::collections::HashMap<String, Vec<u8>>,
    }

    impl MapFetcher {
        fn new(items: Vec<(&str, Vec<u8>)>) -> Self {
            Self {
                map: items.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            }
        }
    }

    impl StoreFetcher for MapFetcher {
        fn get(&self, url: &str, _max: usize) -> Result<Vec<u8>, String> {
            self.map
                .get(url)
                .cloned()
                .ok_or_else(|| format!("(mock) 未找到：{url}"))
        }
    }

    fn store_cfg(url: &str, pubkey: &str) -> crate::config::AgentConfig {
        crate::config::AgentConfig {
            plugin_store_url: url.to_string(),
            plugin_store_pubkey: pubkey.to_string(),
            ..crate::config::AgentConfig::default()
        }
    }

    fn hex_of(bytes: &[u8]) -> String {
        dhrust::plugin::hex_encode(bytes)
    }

    fn test_key() -> dhrust::plugin::SigningKey {
        dhrust::plugin::SigningKey::from_bytes(&[42u8; 32])
    }

    fn signed_catalog(entries_json: &str) -> (String, String) {
        let catalog = format!(r#"{{"name":"测试源","plugins":{entries_json}}}"#);
        let sig = dhrust::plugin::sign_base64(&test_key(), catalog.as_bytes());
        (catalog, sig)
    }

    #[test]
    fn catalog_signature_roundtrip_and_tamper() {
        let (catalog, sig) = signed_catalog("[]");
        let pub_hex = hex_of(test_key().verifying_key().as_bytes());
        assert!(verify_catalog_signature(&pub_hex, catalog.as_bytes(), sig.as_bytes()).is_ok());
        assert!(verify_catalog_signature(&pub_hex, b"tampered", sig.as_bytes()).is_err());
        assert!(verify_catalog_signature(&pub_hex, catalog.as_bytes(), b"not-base64!!!").is_err());
    }

    #[test]
    fn store_load_and_online_install_with_hash_pinning() {
        let zip = build_zip(&[
            ("demo/plugin.json", r#"{"name":"在线演示","version":"1.0"}"#),
            ("demo/index.html", "<html>online</html>"),
        ]);
        let sha = dhrust::sign::sha256_hex(&zip);
        let entries = format!(
            r#"[{{"id":"demo","name":"在线演示","version":"1.0","url":"https://example.com/demo.zip","sha256":"{sha}"}},{{"id":"bad","url":"http://evil.com/x.zip","sha256":"{sha}"}}]"#
        );
        let (catalog, sig) = signed_catalog(&entries);
        let fetch = MapFetcher::new(vec![
            ("https://example.com/catalog.json", catalog.clone().into_bytes()),
            ("https://example.com/catalog.json.sig", sig.clone().into_bytes()),
            ("https://example.com/demo.zip", zip.clone()),
        ]);
        // 未配置插件源 → 报错
        assert!(load_store(&store_cfg("", ""), &fetch).is_err());
        // 验签开启：正常通过；无效条目（http url）被忽略
        let cfg = store_cfg(
            "https://example.com/catalog.json",
            &hex_of(test_key().verifying_key().as_bytes()),
        );
        let list = load_store(&cfg, &fetch).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "demo");
        // 验签开启但签名缺失 → 拒绝
        let fetch_no_sig = MapFetcher::new(vec![(
            "https://example.com/catalog.json",
            catalog.clone().into_bytes(),
        )]);
        assert!(load_store(&cfg, &fetch_no_sig).is_err());
        // 目录被他人重签 → 拒绝
        let (catalog2, sig2) = {
            let other = dhrust::plugin::SigningKey::from_bytes(&[7u8; 32]);
            let c = catalog.clone();
            let s = dhrust::plugin::sign_base64(&other, c.as_bytes());
            (c, s)
        };
        let fetch_other = MapFetcher::new(vec![
            ("https://example.com/catalog.json", catalog2.into_bytes()),
            ("https://example.com/catalog.json.sig", sig2.into_bytes()),
        ]);
        assert!(load_store(&cfg, &fetch_other).is_err());
        // 在线安装 → 成功；更新替换生效
        let base = temp_base("store");
        assert_eq!(install_online(&base, &cfg, &fetch, "demo").unwrap(), "demo");
        assert!(root(&base).join("demo/index.html").is_file());
        let zip2 = build_zip(&[
            ("demo/plugin.json", r#"{"name":"在线演示","version":"2.0"}"#),
            ("demo/index.html", "<html>online v2</html>"),
        ]);
        let sha2 = dhrust::sign::sha256_hex(&zip2);
        let entries2 = format!(
            r#"[{{"id":"demo","name":"在线演示","version":"2.0","url":"https://example.com/demo.zip","sha256":"{sha2}"}}]"#
        );
        let (catalog_v2, sig_v2) = signed_catalog(&entries2);
        let fetch_v2 = MapFetcher::new(vec![
            ("https://example.com/catalog.json", catalog_v2.into_bytes()),
            ("https://example.com/catalog.json.sig", sig_v2.into_bytes()),
            ("https://example.com/demo.zip", zip2),
        ]);
        assert_eq!(
            install_online(&base, &cfg, &fetch_v2, "demo").unwrap(),
            "demo"
        );
        let v2 = fs::read_to_string(root(&base).join("demo/index.html")).unwrap();
        assert!(v2.contains("online v2"), "{v2}");
        // 下载内容被篡改（与 sha256 不符）→ 拒绝
        let fetch_bad = MapFetcher::new(vec![
            ("https://example.com/catalog.json", catalog.into_bytes()),
            ("https://example.com/catalog.json.sig", sig.into_bytes()),
            ("https://example.com/demo.zip", b"tampered bytes".to_vec()),
        ]);
        let err = install_online(&base, &cfg, &fetch_bad, "demo").unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inspect_package_validates_and_reads_manifest() {
        let flat = build_zip(&[
            ("plugin.json", r#"{"name":"扁平","version":"9"}"#),
            ("index.html", "x"),
        ]);
        let m = inspect_package(&flat, "flatdemo.zip").unwrap();
        assert_eq!(m.id, "flatdemo");
        assert_eq!(m.name, "扁平");
        assert_eq!(m.version, "9");
        let folder = build_zip(&[
            ("d1/plugin.json", r#"{"name":"目录"}"#),
            ("d1/index.html", "x"),
        ]);
        assert_eq!(inspect_package(&folder, "whatever.zip").unwrap().id, "d1");
        let bad = build_zip(&[("readme.txt", "x")]);
        assert!(inspect_package(&bad, "bad.zip").is_err());
    }

    #[test]
    fn publish_flow_updates_catalog_and_signature() {
        let base = temp_base("publish");
        let store = base.join("store");
        let key_file = base.join("k.key");
        fs::write(&key_file, hex_of(&[42u8; 32])).unwrap();
        let zip_file = base.join("demo.zip");
        fs::write(
            &zip_file,
            build_zip(&[
                ("demo/plugin.json", r#"{"name":"发布测试","version":"1.0.0","description":"d"}"#),
                ("demo/index.html", "v1"),
            ]),
        )
        .unwrap();
        let info = publish_to_store(&store, &zip_file, "https://example.com/plugins/", &key_file)
            .unwrap();
        assert_eq!(info.id, "demo");
        assert_eq!(info.file_name, "demo-1.0.0.zip");
        assert!(info.url.ends_with("/demo-1.0.0.zip"));
        let catalog = fs::read_to_string(store.join("catalog.json")).unwrap();
        let j: Json = serde_json::from_str(&catalog).unwrap();
        assert_eq!(j["plugins"][0]["sha256"], info.sha256);
        assert_eq!(j["plugins"][0]["url"], info.url);
        let sig = fs::read(store.join("catalog.json.sig")).unwrap();
        let pubhex = hex_of(test_key().verifying_key().as_bytes());
        assert!(verify_catalog_signature(&pubhex, catalog.as_bytes(), &sig).is_ok());
        // 发布 v2：条目更新、旧版本包清理、base-url 记忆
        let zip2 = base.join("demo2.zip");
        fs::write(
            &zip2,
            build_zip(&[
                ("demo/plugin.json", r#"{"name":"发布测试","version":"2.0.0"}"#),
                ("demo/index.html", "v2"),
            ]),
        )
        .unwrap();
        let info2 = publish_to_store(&store, &zip2, "", &key_file).unwrap();
        assert_eq!(info2.version, "2.0.0");
        assert!(store.join("demo-2.0.0.zip").is_file());
        assert!(!store.join("demo-1.0.0.zip").exists(), "旧版本包应被清理");
        // 下线
        remove_from_store(&store, "demo", &key_file).unwrap();
        let j: Json =
            serde_json::from_str(&fs::read_to_string(store.join("catalog.json")).unwrap()).unwrap();
        assert_eq!(j["plugins"].as_array().unwrap().len(), 0);
        assert!(!store.join("demo-2.0.0.zip").exists());
        assert!(remove_from_store(&store, "missing", &key_file).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
