//! Web 管理面板：登录鉴权、服务状态与控制、配置管理、日志查看、本机信息。
//!
//! **对齐 C# 契约**（StarAgent / DH.NAgent 面板；前端 `index.html` 直接复用）：
//! - `/api/*`：login / logout / status / control / freeMemory / configMetadata /
//!   updateConfig / changePassword / logs / logFiles / health / watchdog / syncTime
//! - `/star/*`：services / startService / stopService / restartService / addService /
//!   removeService / appDeploy / appInstall / starAgentScan / starAgentMigrate / getStarConfig /
//!   updateStarConfig / machine / webTraffic / portTraffic /
//!   trafficHistory / getProcessList / dbInfo / dbConnections / dbQuery / dbExec / dbBackup / dbRestore /
//!   dbListBackups / dbCreateBackup / dbDownloadBackup / dbRestoreBackup / dbDeleteBackup /
//!   fileList / fileRead / fileWrite / fileMkdir / fileMkdirs / fileNewFile / fileDelete / fileRename /
//!   fileMove / fileCopy / fileUpload / fileDownload / fileCompress / fileExtract /
//!   fileChmod / fileSearch（文件管理）/ logCleanScan / logCleanRun（日志清理）
//! - 统一 JSON 信封 `{code, message?, data?}`；Bearer Token 鉴权（`Authorization` 头）
//!
//! 鉴权级别由 `WebAuthLevel` 控制（对齐 C# `ParseAuthLevel`）：`None` 全部放行 /
//! `LocalOnly`（默认）本机回环地址免鉴权、远程需令牌 / `Full` 一律需令牌。
//!
//! 登录爆破防护按客户端 IP 计数（5 次失败封禁 5 分钟，窗口 15 分钟），与 C# 面板一致；
//! 实现已下沉 `dhrust::net::login_guard`（与 HlkProductTool 面板共用）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, TimeZone};
use dhrust::net::controller::{
    ActionResult, Controller, arg, arg_bool, arg_i64, json_body, json_error, json_result,
};
use dhrust::net::http::HttpResponse;
use dhrust::net::login_guard::{LoginGuard, UserDelayGuard};
use dhrust::net::panel_auth::{bearer_token, client_ip, is_loopback, AuthLevel, TokenStore};
use dhrust::net::router::Ctx;
use dhrust::web::{format_bytes, format_speed};
use pek_radmin::panel::{action_name_of, truncate_text};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::agent;
use crate::audit;
use crate::config::AgentConfig;
use crate::manager::AppManager;
use crate::sampler;
use crate::sys;
use crate::util;

/// 请求主体（已认证身份）：内置管理员或数据库面板用户。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Principal {
    /// 登录名（审计记录用；`None` 鉴权级别下远程请求记为 `anon`）
    pub name: String,
    /// 是否内置管理员（全部权限 + 用户管理）
    pub is_admin: bool,
    /// 菜单权限 key 列表（内置管理员为空 = 全部）
    pub perms: Vec<String>,
}

impl Principal {
    /// 是否拥有某菜单权限（管理员恒真）。
    pub fn allowed(&self, perm: &str) -> bool {
        self.is_admin || self.perms.iter().any(|p| p == perm)
    }
}

/// 面板会话文件相对路径（`WebSessionHours > 0` 时启用：未过期令牌落盘，重启/升级后免重登）。
const SESSIONS_FILE: &str = "Data/panel-sessions.json";
/// 内置管理员的虚拟盐值（挑战登录统一口径：`SHA-256(salt:password)`，与数据库用户一致）。
const BUILTIN_SALT: &str = "staragent-builtin";
/// 登录挑战有效期（秒；一次性，用完即废）。
const CHALLENGE_TTL_SECS: i64 = 120;

/// 登录挑战记录（`nonce` → 期望的密码摘要 + 用户名）。
struct Challenge {
    /// 发起挑战时的用户名（登录时必须一致）
    user: String,
    /// 期望的密码摘要（`SHA-256(salt:password)`，与库中存储口径一致）
    expect: String,
    /// 到期墙钟（毫秒）
    expire: i64,
}

/// 面板共享状态。
pub struct WebPanel {
    /// 应用管理器
    pub(crate) manager: Arc<AppManager>,
    /// 程序基础目录
    base: PathBuf,
    /// 面板端口
    port: u16,
    /// 进程启动时刻（运行时长）
    started: Instant,
    /// 进程启动墙钟
    started_at: DateTime<Local>,
    /// 令牌表（令牌 → 会话主体；实现下沉 `dhrust::net::panel_auth::TokenStore`）
    ///
    /// 有效期由 `WebSessionHours` 决定（默认 12 小时），**滑动续期**：期间用过面板就不会掉线。
    tokens: TokenStore<Principal>,
    /// 会话落盘文件（`None` = 不持久化；见 `WebSessionHours`）
    sessions_file: Option<PathBuf>,
    /// 登录挑战表（一次性 nonce；默认 2 分钟过期）
    challenges: Mutex<HashMap<String, Challenge>>,
    /// 登录限流（按「来源 IP + 账号」计数：15 分钟 5 次失败 → 封禁 5 分钟；
    /// 只锁该 IP 下的该账号，**不连带**封禁同出口 IP 的其他用户；实现下沉 `dhrust::net::login_guard`）
    logins: LoginGuard,
    /// 来源 IP 全局兜底限流（防同 IP 轮换账号扫库：15 分钟 50 次失败 → 封禁 5 分钟）
    ip_logins: LoginGuard,
    /// 账号维度递增延时（防换 IP 爆破同一账号；只延时、不硬锁定；`dhrust::net::login_guard::UserDelayGuard`）
    user_delay: UserDelayGuard,
    /// Web 应用防火墙（「安全」页：在线开关 + 参考配置）
    pub waf: Arc<pek_rwaf::Waf>,
}

impl WebPanel {
    /// 创建面板。
    pub fn new(
        manager: Arc<AppManager>,
        base: &Path,
        port: u16,
        waf: Arc<pek_rwaf::Waf>,
    ) -> Arc<WebPanel> {
        let cfg = manager.config();
        let hours = i64::from(cfg.web_session_hours.min(8760));
        // 0 = 关闭持久化：退回进程内 24 小时（旧行为），重启即失效
        let ttl_ms = if hours > 0 {
            hours * 3_600_000
        } else {
            24 * 3_600_000
        };
        let panel = Arc::new(WebPanel {
            manager,
            base: base.to_path_buf(),
            port,
            started: Instant::now(),
            started_at: Local::now(),
            tokens: TokenStore::with_ttl_ms(ttl_ms),
            sessions_file: (hours > 0).then(|| base.join(SESSIONS_FILE)),
            challenges: Mutex::new(HashMap::new()),
            logins: LoginGuard::new(),
            ip_logins: LoginGuard::with_policy(
                50,
                Duration::from_secs(15 * 60),
                Duration::from_secs(5 * 60),
            ),
            user_delay: UserDelayGuard::new(),
            waf,
        });
        panel.load_sessions();
        panel
    }

    /// 恢复上次运行留下的登录会话（令牌文件不存在/损坏时静默跳过）。
    fn load_sessions(&self) {
        let Some(path) = &self.sessions_file else {
            return;
        };
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(root) = serde_json::from_str::<Json>(&text) else {
            util::log_error("面板会话文件格式错误，已忽略（下次登录会重建）");
            return;
        };
        let mut items = Vec::new();
        for item in root
            .get("sessions")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let (Some(token), Some(expire), Some(principal)) = (
                item.get("token").and_then(|v| v.as_str()),
                item.get("expire").and_then(|v| v.as_i64()),
                item.get("principal").cloned(),
            ) else {
                continue;
            };
            let Ok(principal) = serde_json::from_value::<Principal>(principal) else {
                continue;
            };
            items.push((token.to_string(), expire, principal));
        }
        let count = self.tokens.restore(items);
        if count > 0 {
            let restored = count.to_string();
            util::log_format(
                "面板会话已恢复：{} 个（重启后无需重新登录）",
                &[&restored],
            );
        }
    }

    /// 会话落盘（原子替换；Unix 下权限 0600）。失败只记日志，不影响请求。
    fn save_sessions(&self) {
        let Some(path) = &self.sessions_file else {
            return;
        };
        let sessions: Vec<Json> = self
            .tokens
            .snapshot()
            .into_iter()
            .map(|(token, expire, principal)| {
                json!({ "token": token, "expire": expire, "principal": principal })
            })
            .collect();
        let body = json!({
            "version": 1,
            "updatedAt": Local::now().to_rfc3339(),
            "sessions": sessions,
        });
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, body.to_string()) {
            util::log_error(&format!("写入面板会话文件失败：{e}"));
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            util::log_error(&format!("替换面板会话文件失败：{e}"));
        }
    }

    /// 面板端口。
    pub fn port(&self) -> u16 {
        self.port
    }

    /// 程序基础目录（文件管理等模块使用）。
    pub(crate) fn base(&self) -> &Path {
        &self.base
    }

    /// 当前配置（热重载后为最新值；日志清理等模块使用）。
    pub(crate) fn config(&self) -> AgentConfig {
        self.manager.config()
    }

    /// 更新配置（保存并触发热生效；插件相关接口复用）。
    pub(crate) fn update_config(&self, f: impl FnOnce(&mut AgentConfig)) {
        self.manager.update_config(f);
    }

    /// 进程运行时长。
    pub(crate) fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    // ————— 令牌与会话 —————

    /// 校验凭据并返回主体（不发放令牌；登录动作与测试辅助共用）。
    ///
    /// 登录源（按顺序）：
    /// 1. 配置文件内置管理员（`WebUserName`/`WebPassword`）——超级权限；
    /// 2. 数据库面板用户（`Agent_PanelUser`）——按菜单权限受限，禁用用户拒绝登录。
    fn authenticate(&self, user: &str, password: &str) -> Option<Principal> {
        if user.is_empty() || password.is_empty() {
            return None;
        }
        let cfg = self.manager.config();

        // 内置管理员
        if !cfg.web_user_name.trim().is_empty()
            && !cfg.web_user_password.is_empty()
            && user.trim().eq_ignore_ascii_case(cfg.web_user_name.trim())
            && password == cfg.web_user_password
        {
            return Some(Principal {
                name: cfg.web_user_name.trim().to_string(),
                is_admin: true,
                perms: Vec::new(),
            });
        }

        // 数据库用户（数据库不可用时仅内置管理员可登录）
        match audit::verify_login(&self.base, user, password) {
            Ok(Some(u)) => {
                // 本机屏蔽：即使记录还在（竞态/手工）也不允许登录
                if crate::panel_users::is_blocked(&self.base, &u.user_name) {
                    util::log_format(
                        "面板登录被拒绝：{} 在本机屏蔽名单内",
                        &[&u.user_name],
                    );
                    return None;
                }
                Some(Principal {
                    name: u.user_name.clone(),
                    is_admin: false,
                    perms: u.permissions.clone(),
                })
            }
            Ok(None) => None,
            Err(e) => {
                util::log_error(&format!("登录时读取面板用户失败：{e}"));
                None
            }
        }
    }

    /// 签发令牌并绑定会话（校验用户名密码；失败返回 None）。
    ///
    /// 生产路径登录动作见 [`login`]（先 [`WebPanel::authenticate`] 取主体、再发令牌，
    /// 以便审计记录登录名）；本方法供测试等场景一步获取令牌。
    #[cfg(test)]
    fn issue_token(&self, user: &str, password: &str) -> Option<String> {
        let principal = self.authenticate(user, password)?;
        Some(self.tokens.issue_with(principal))
    }

    /// 按用户名解析主体（挑战登录通过后使用；权限/启用状态以当前库为准）。
    fn principal_by_name(&self, user: &str) -> Option<Principal> {
        let name = user.trim();
        if name.is_empty() {
            return None;
        }
        let cfg = self.manager.config();
        if !cfg.web_user_name.trim().is_empty()
            && !cfg.web_user_password.is_empty()
            && name.eq_ignore_ascii_case(cfg.web_user_name.trim())
        {
            return Some(Principal {
                name: cfg.web_user_name.trim().to_string(),
                is_admin: true,
                perms: Vec::new(),
            });
        }
        match audit::find_user(&self.base, name) {
            Ok(Some(u)) if u.enabled => {
                if crate::panel_users::is_blocked(&self.base, &u.user_name) {
                    return None;
                }
                Some(Principal {
                    name: u.user_name.clone(),
                    is_admin: false,
                    perms: u.permissions.clone(),
                })
            }
            _ => None,
        }
    }

    /// 用户口令摘要 `(salt, SHA-256(salt:password))`：挑战登录用。
    ///
    /// 内置管理员用固定虚拟盐现算；数据库用户直接取库中盐与哈希（同一口径）。
    /// 用户不存在/被禁用时返回 `None`（调用方回填随机值，避免用户名枚举）。
    fn credential_digest(&self, user: &str) -> Option<(String, String)> {
        let name = user.trim();
        if name.is_empty() {
            return None;
        }
        let cfg = self.manager.config();
        if !cfg.web_user_name.trim().is_empty()
            && !cfg.web_user_password.is_empty()
            && name.eq_ignore_ascii_case(cfg.web_user_name.trim())
        {
            return Some((
                BUILTIN_SALT.to_string(),
                dhrust::sign::salted_sha256_hex(BUILTIN_SALT, &cfg.web_user_password),
            ));
        }
        match audit::find_user(&self.base, name) {
            Ok(Some(u)) if u.enabled && !u.salt.is_empty() && !u.password_hash.is_empty() => {
                Some((u.salt, u.password_hash))
            }
            _ => None,
        }
    }

    /// 校验一次性挑战：`response == SHA-256(nonce + ":" + SHA-256(salt:password))`。
    ///
    /// `nonce` 一次性（无论成败都作废）、默认 2 分钟过期；**密码本身不经网络传输**，
    /// 抓包只能得到一次性摘要，无法重放、也无法直接得到明文。
    fn verify_challenge(&self, user: &str, nonce: &str, response: &str) -> Option<Principal> {
        let now = dhrust::times::getmilltimestamp() as i64;
        let record = {
            let mut map = self.challenges.lock().unwrap();
            map.retain(|_, c| c.expire > now);
            map.remove(nonce)
        }?;
        if record.expire <= now || !record.user.eq_ignore_ascii_case(user.trim()) {
            return None;
        }
        let expect = dhrust::sign::sha256_hex(format!("{nonce}:{}", record.expect).as_bytes());
        if !expect.eq_ignore_ascii_case(response.trim()) {
            return None;
        }
        self.principal_by_name(user)
    }

    /// 校验令牌（测试辅助；生产路径直接用 `tokens.get`）。
    #[cfg(test)]
    fn validate_token(&self, token: &str) -> bool {
        self.tokens.validate(token)
    }

    /// 吊销令牌（绑定主体随令牌一并失效）。
    fn revoke_token(&self, token: &str) {
        self.tokens.revoke(token);
    }

    /// 让「其它」会话立即失效（改密码/改用户后调用；保留当前令牌，避免自己掉线）。
    fn revoke_other_sessions(&self, ctx: &Ctx) {
        let current = bearer_token(ctx).unwrap_or_default();
        if self.tokens.revoke_all_except(&current) > 0 {
            self.save_sessions();
        }
    }

    /// 重命名当前令牌绑定的会话主体（内置管理员改名后立即生效，无需重新登录）。
    fn rename_session(&self, ctx: &Ctx, new_name: &str) {
        if let Some(token) = bearer_token(ctx) {
            self.tokens.update(&token, |p| p.name = new_name.to_string());
        }
    }

    // ————— 鉴权辅助 —————

    /// 请求鉴权（`/api/login` 与 `/api/logout` 除外）。
    ///
    /// 级别由 `WebAuthLevel` 决定（对齐 C# `AgentWebPanel` 语义，修改后自动生效）：
    /// - `None`：全部放行（不鉴权；本机回环记内置管理员，远程审计记为 `anon`）；
    /// - `LocalOnly`（默认）：本机回环地址免鉴权（视为内置管理员），其余需有效令牌；
    /// - `Full`：一律校验令牌。
    pub(crate) fn check_auth(&self, ctx: &Ctx) -> bool {
        self.principal(ctx).is_some()
    }

    /// 当前请求的真实客户端 IP（含反代口径，见 [`effective_client_ip`]）。
    pub(crate) fn client_ip(&self, ctx: &Ctx) -> String {
        effective_client_ip(self.manager.config().trust_forwarded_for, ctx).0
    }

    /// 当前请求是否可按“本机”对待（`LocalOnly` 免登录、契约接口放行）。
    fn is_local_request(&self, ctx: &Ctx) -> bool {
        let trust = self.manager.config().trust_forwarded_for;
        let (ip, proxied) = effective_client_ip(trust, ctx);
        is_loopback(&ip) && !(proxied && !trust)
    }

    /// 解析请求主体（已认证身份；`None` = 未认证）。
    ///
    /// Bearer 令牌有效 → 会话绑定的用户与权限；无令牌时按鉴权级别兜底
    /// （详见 [`WebPanel::check_auth`]）。
    pub(crate) fn principal(&self, ctx: &Ctx) -> Option<Principal> {
        if let Some(token) = bearer_token(ctx)
            && let Some(p) = self.tokens.get(&token) {
                // 平台远程改/删用户后：非管理员会话必须重新确认「用户仍存在且启用」
                // （命中缓存则零 SQL；平台下发时清空缓存，下一次请求即生效，无需等令牌过期）。
                if !p.is_admin && !user_still_active(&self.base, &p.name) {
                    self.tokens.revoke(&token);
                    self.save_sessions();
                    return None;
                }
                // 滑动续期：一直在用就一直有效；只有改动到期时间时才写盘（低频）
                if self.tokens.touch(&token) {
                    self.save_sessions();
                }
                return Some(p);
            }
        let cfg = self.manager.config();
        let mut admin = Principal {
            name: cfg.web_user_name.trim().to_string(),
            is_admin: true,
            perms: Vec::new(),
        };
        if admin.name.is_empty() {
            admin.name = "admin".to_string();
        }
        match self.auth_level() {
            AuthLevel::None => {
                if !self.is_local_request(ctx) {
                    admin.name = "anon".to_string();
                }
                Some(admin)
            }
            AuthLevel::LocalOnly => {
                if self.is_local_request(ctx) {
                    Some(admin)
                } else {
                    None
                }
            }
            AuthLevel::Full => None,
        }
    }

    /// 解析请求主体（WebSocket 场景：浏览器无法设置请求头，支持查询参数 `token=` 回退）。
    pub(crate) fn principal_with_query_token(&self, ctx: &Ctx) -> Option<Principal> {
        if let Some(p) = self.principal(ctx) {
            return Some(p);
        }
        let token = arg(ctx, "token")?;
        self.tokens.get(token.trim())
    }

    /// 当前鉴权级别（动态读取配置）。
    fn auth_level(&self) -> AuthLevel {
        AuthLevel::parse(&self.manager.config().web_auth_level)
    }
}

// ————— 子用户在线状态（平台统一管控后即时失效） —————

/// 子用户「仍存在且启用」缓存：`用户名(小写) → (校验时刻, 是否有效)`。
///
/// 每次带令牌请求都查库太贵；30 秒 TTL 兜底，平台下发变更时 [`invalidate_user_cache`]
/// 立即清空 → 下一个请求即拒绝（删除/禁用用户后不必等会话过期）。
static USER_ACTIVE: OnceLock<Mutex<HashMap<String, (Instant, bool)>>> = OnceLock::new();

fn user_active_cache() -> &'static Mutex<HashMap<String, (Instant, bool)>> {
    USER_ACTIVE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 清空子用户状态缓存（面板本地改用户、平台下发变更后调用）。
pub(crate) fn invalidate_user_cache() {
    user_active_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// 子用户是否仍存在且启用（30 秒缓存；查不到/禁用 = 无效）。
fn user_still_active(base: &Path, name: &str) -> bool {
    let key = name.trim().to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    {
        let cache = user_active_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, ok)) = cache.get(&key)
            && at.elapsed() < Duration::from_secs(30)
        {
            return *ok;
        }
    }
    let ok = matches!(audit::find_user(base, name), Ok(Some(u)) if u.enabled);
    let mut cache = user_active_cache().lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() > 4096 {
        cache.clear();
    }
    cache.insert(key, (Instant::now(), ok));
    ok
}

// ————— 动作守卫（认证 + 权限 + 审计） —————

/// 权限 key（与前端导航 `data-panel` 一致；可授予列表见 [`crate::audit::ALL_PERMISSIONS`]）。
pub(crate) const PERM_DASHBOARD: &str = "dashboard";
pub(crate) const PERM_SERVICES: &str = "services";
pub(crate) const PERM_TRAFFIC: &str = "traffic";
pub(crate) const PERM_CONTROL: &str = "control";
pub(crate) const PERM_CONFIG: &str = "config";
pub(crate) const PERM_STARCONFIG: &str = "starconfig";
pub(crate) const PERM_LOGS: &str = "logs";
pub(crate) const PERM_WATCHDOG: &str = "watchdog";
pub(crate) const PERM_DATABASE: &str = "database";
pub(crate) const PERM_FILEMAN: &str = "fileman";
pub(crate) const PERM_CLEANUP: &str = "cleanup";
pub(crate) const PERM_PLUGINS: &str = "plugins";
pub(crate) const PERM_AUDIT: &str = "audit";
pub(crate) const PERM_AI: &str = "ai";
pub(crate) const PERM_TERMINAL: &str = "terminal";
/// 网站证书（站点盘点 + 证书部署）。
pub(crate) const PERM_CERT: &str = "cert";
/// 用户管理：仅内置管理员（不参与授权列表）。
pub(crate) const PERM_USERS: &str = "users";

/// 包装业务动作为受保护入口：**认证 → 权限 → 执行 → 审计**。
///
/// - `perm` 为空串表示“登录即可”（如修改本人密码）；
/// - 权限不足（403）与全部变更类操作（POST）及敏感读（文件读取/下载、数据库查询/备份）
///   会写入 `Agent_OperationLog` 审计表（参数摘要脱敏，见 [`summarize_request`]）。
pub(crate) fn guarded<F>(
    panel: Arc<WebPanel>,
    perm: &'static str,
    action: F,
) -> impl Fn(&Ctx) -> ActionResult + Send + Sync + 'static
where
    F: Fn(&WebPanel, &Ctx) -> ActionResult + Send + Sync + 'static,
{
    move |ctx| {
        let started = Instant::now();
        let Some(principal) = panel.principal(ctx) else {
            return json_error(401, "Unauthorized");
        };
        let action_name = action_name_of(&ctx.req.path);
        // 首次登录强制改密：出厂默认口令 + 真实登录会话（带令牌）时，除改密/注销外一律挡住。
        // 免登录的本机访问（LocalOnly 回环）不拦，避免把无人值守节点的本地运维一起锁死。
        if force_password_change(&panel, ctx, &principal)
            && !matches!(action_name.as_str(), "changePassword" | "logout")
        {
            let result = json_error(428, "首次登录必须先修改默认密码（admin/admin）");
            record_audit(&panel, ctx, &principal, &action_name, started, false, &result);
            return result;
        }
        if !perm.is_empty() && !principal.allowed(perm) {
            let result = json_error(403, "没有权限执行该操作");
            record_audit(&panel, ctx, &principal, &action_name, started, true, &result);
            return result;
        }
        let result = action(&panel, ctx);
        if audit_needed(&ctx.req.method, &action_name) {
            record_audit(&panel, ctx, &principal, &action_name, started, false, &result);
        }
        result
    }
}

/// 首次登录强制改密判定：仍是出厂默认口令，且**本次请求带令牌**（真实登录会话）。
///
/// 免登录的本机访问（`LocalOnly` 回环）刻意不拦：避免升级后把无人值守节点的本地运维
/// 一并锁死，该场景继续由面板顶部横幅提示。
fn force_password_change(panel: &WebPanel, ctx: &Ctx, principal: &Principal) -> bool {
    principal.is_admin
        && bearer_token(ctx).is_some()
        && uses_default_credentials(&panel.manager.config())
}

/// 是否需要审计（写操作与敏感读）。
fn audit_needed(method: &str, action: &str) -> bool {
    if method.eq_ignore_ascii_case("POST")
        || method.eq_ignore_ascii_case("PUT")
        || method.eq_ignore_ascii_case("DELETE")
    {
        return true;
    }
    matches!(
        action,
        "fileRead" | "fileDownload" | "dbQuery" | "dbBackup" | "dbDownloadBackup"
    )
}

/// 写入审计记录（`denied` 表示因权限拒绝而记录）。
fn record_audit(
    panel: &WebPanel,
    ctx: &Ctx,
    principal: &Principal,
    action: &str,
    started: Instant,
    denied: bool,
    result: &ActionResult,
) {
    let (code, message) = result_info(result);
    let mut path = ctx.req.path.clone();
    if !ctx.req.query.is_empty() {
        path = format!("{}?{}", path, truncate_text(&ctx.req.query, 100));
    }
    audit::record(
        &panel.base,
        &audit::AuditEntry {
            category: None,
            user: principal.name.clone(),
            ip: panel.client_ip(ctx),
            action: action.to_string(),
            title: action_title(action),
            method: ctx.req.method.clone(),
            path: truncate_text(&path, 200),
            detail: summarize_request(ctx),
            success: !denied && code == 0,
            code: if denied { 403 } else { code },
            message: truncate_text(&message, 300),
            elapsed_ms: started.elapsed().as_millis() as i64,
        },
    );
}

/// 从动作结果提取（结果码, 消息）。
fn result_info(result: &ActionResult) -> (i32, String) {
    match result {
        ActionResult::Response(r) => {
            let is_json = r.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("json")
            });
            if is_json {
                if let Ok(v) = serde_json::from_slice::<Json>(&r.body) {
                    let code = v
                        .get("code")
                        .and_then(|c| c.as_i64())
                        .unwrap_or(r.status as i64) as i32;
                    let message = v
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("")
                        .to_string();
                    (code, message)
                } else {
                    (r.status as i32, String::new())
                }
            } else if r.status < 400 {
                (0, "二进制响应".to_string())
            } else {
                (r.status as i32, String::new())
            }
        }
        ActionResult::View { .. } => (0, String::new()),
    }
}

/// 动作中文名（审计展示；未知动作回退为 `操作 {action}`）。
fn action_title(action: &str) -> String {
    pek_radmin::panel::action_title(action, ACTION_TITLES)
}

/// 动作 → 中文名映射（审计展示；`action_name_of` 来自 `pek_radmin::panel`）。
const ACTION_TITLES: &[(&str, &str)] = &[
    ("login", "登录"),
    ("loginChallenge", "获取登录挑战"),
    ("logout", "退出登录"),
    ("logoutAll", "退出所有设备"),
    ("control", "服务控制"),
    ("dhdeployPanel", "DHDeploy 面板访问"),
    ("freeMemory", "释放内存"),
    ("freeMemoryAll", "清理内存"),
    ("freeSystemMemory", "清理系统缓存"),
    ("swapConfig", "虚拟内存设置"),
    ("updateConfig", "更新配置"),
    ("changePassword", "修改密码"),
    ("upgrade", "程序升级"),
    ("upgradeCommit", "提交升级包"),
    ("upgradeAbort", "放弃升级上传"),
    ("selfUpgradeCheck", "检查升级"),
    ("syncTime", "同步系统时间"),
    ("startService", "启动子服务"),
    ("stopService", "停止子服务"),
    ("restartService", "重启子服务"),
    ("addService", "添加/更新子服务"),
    ("appInstall", "从目录安装子服务"),
    ("appDeploy", "部署应用包"),
    ("starAgentScan", "扫描 C# 星尘"),
    ("starAgentMigrate", "迁移 C# 星尘"),
    ("removeService", "删除子服务"),
    ("updateStarConfig", "更新星尘设置"),
    ("dbQuery", "数据库查询"),
    ("dbExec", "数据库写入"),
    ("dbConnections", "数据库连接清单"),
    ("dbBackup", "数据库备份下载"),
    ("dbRestore", "数据库还原"),
    ("dbCreateBackup", "创建数据库备份"),
    ("dbDownloadBackup", "下载数据库备份"),
    ("dbRestoreBackup", "从备份还原数据库"),
    ("dbDeleteBackup", "删除数据库备份"),
    ("fileRead", "读取文件"),
    ("fileWrite", "保存文件"),
    ("fileMkdir", "新建文件夹"),
    ("fileMkdirs", "批量新建文件夹"),
    ("fileNewFile", "新建文件"),
    ("fileDelete", "删除文件"),
    ("fileRename", "重命名"),
    ("fileMove", "移动文件"),
    ("fileCopy", "复制文件"),
    ("fileUpload", "上传文件"),
    ("fileUploadChunk", "分片上传"),
    ("fileUploadAbort", "放弃上传"),
    ("fileCheck", "检查同名文件"),
    ("fileDownload", "下载文件"),
    ("fileCompress", "压缩文件"),
    ("fileExtract", "解压文件"),
    ("fileChmod", "修改文件权限"),
    ("fileSearch", "搜索文件"),
    ("fileSize", "计算目录大小"),
    ("webLogFix", "启用 IIS 日志字段"),
    ("logCleanRun", "日志清理"),
    ("logCleanConfig", "日志清理配置"),
    ("logCleanConfigSave", "保存日志清理配置"),
    ("pluginInstall", "安装插件"),
    ("pluginDelete", "卸载插件"),
    ("pluginStoreInstall", "安装/更新在线插件"),
    ("aiChat", "AI 助手对话"),
    ("termReset", "重置终端会话"),
    ("termWs", "打开在线终端"),
    ("termClose", "关闭在线终端"),
    ("termCommand", "终端命令"),
    ("userSave", "保存面板用户"),
    ("userDelete", "删除面板用户"),
    ("userBlock", "本机屏蔽面板用户"),
    ("userResetPassword", "重置用户密码"),
    ("auditLogs", "查看操作日志"),
];

/// 解析真实客户端 IP：返回（IP，是否经过反代）。
///
/// - 默认（`trust=false`）：对端是回环又带 `X-Real-IP` / `X-Forwarded-For` 时，按**反代来的远程请求**
///   处理（不享受本机免登录），防止 nginx 后 `LocalOnly` 整体免鉴权；
/// - `trust=true`：仅当对端是回环才采纳转发头（优先 `X-Real-IP`，否则取 XFF 最后一段——反代追加时
///   最后一段才是真实客户端；客户端可伪造左侧字段）。
pub(crate) fn effective_client_ip(trust: bool, ctx: &Ctx) -> (String, bool) {
    resolve_client_ip(
        &client_ip(ctx),
        ctx.header("x-real-ip"),
        ctx.header("x-forwarded-for"),
        trust,
    )
}

/// [`effective_client_ip`] 的纯函数版本（便于单测）。
///
/// 实现已下沉 `dhrust::net::panel_auth::client_ip_with_proxy_flag`（X-Real-IP 优先、返回「是否经反代」）。
fn resolve_client_ip(
    peer: &str,
    real: Option<&str>,
    xff: Option<&str>,
    trust: bool,
) -> (String, bool) {
    dhrust::net::panel_auth::client_ip_with_proxy_flag(peer, real, xff, trust)
}

/// 请求参数摘要（查询串 + JSON/表单体；敏感字段脱敏；截断至 400 字符）。
///
/// 实现已下沉 `pek_radmin::panel::summarize_body`（与 HlkProductTool 面板共用）。
fn summarize_request(ctx: &Ctx) -> String {
    pek_radmin::panel::summarize_body(
        &ctx.req.query,
        ctx.header("content-type").unwrap_or(""),
        ctx.req.body.as_ref(),
    )
}

// ————— 控制器注册 —————

/// 构建 `/api` 控制器（动作经 [`guarded`] 统一做 认证+权限+审计）。
pub fn build_api_controller(panel: Arc<WebPanel>) -> Controller {
    let mut controller = Controller::new("api");

    // 登录/退出：无需令牌（成功与失败均写操作审计）
    let p = panel.clone();
    controller = controller.post("login", move |ctx| login(&p, ctx));
    // 登录挑战：一次性 nonce + 用户盐（前端算摘要，密码不经网络传输）
    let p = panel.clone();
    controller = controller.get("loginChallenge", move |ctx| login_challenge(&p, ctx));
    let p = panel.clone();
    controller = controller.post("logout", move |ctx| logout(&p, ctx));
    // 退出所有设备（仅内置管理员；保留当前会话）
    let p = panel.clone();
    controller = controller.post("logoutAll", guarded(p, PERM_USERS, logout_all));

    // 当前主体（前端登录后取权限渲染菜单；仅认证不校验菜单权限）
    controller = controller.get("me", guarded(panel.clone(), "", me));

    controller = controller.get("status", guarded(panel.clone(), PERM_DASHBOARD, status));
    controller = controller.get("health", guarded(panel.clone(), PERM_DASHBOARD, health));
    controller = controller.get("freeMemory", guarded(panel.clone(), PERM_CONTROL, free_memory));
    // 一键清理：本进程缓存 + 系统页缓存（状态页「内存」卡片按钮）
    controller = controller.get(
        "freeMemoryAll",
        guarded(panel.clone(), PERM_CONTROL, free_memory_all),
    );
    // 清理系统页缓存（Linux sync + drop_caches；不释放进程自身内存）
    controller = controller.get(
        "freeSystemMemory",
        guarded(panel.clone(), PERM_CONTROL, free_system_memory),
    );
    controller = controller.get(
        "configMetadata",
        guarded(panel.clone(), PERM_CONFIG, config_metadata),
    );
    // 面板 HTTPS：状态（证书 SAN/剩余天数/指纹）+ 重新签发 + 下载证书
    controller = controller.get(
        "tls",
        guarded(panel.clone(), PERM_CONFIG, tls_status),
    );
    controller = controller.post(
        "tlsRenew",
        guarded(panel.clone(), PERM_CONFIG, tls_renew),
    );
    controller = controller.get(
        "tlsCert",
        guarded(panel.clone(), PERM_CONFIG, tls_cert),
    );
    // 一键导入脚本（单文件、内嵌证书）：运维在**自己电脑**上下载后双击/执行一次即可
    controller = controller.get(
        "tlsInstall",
        guarded(panel.clone(), PERM_CONFIG, tls_install),
    );
    controller = controller.post(
        "updateConfig",
        guarded(panel.clone(), PERM_CONFIG, update_config),
    );
    controller = controller.post(
        "changePassword",
        guarded(panel.clone(), "", change_password),
    );
    controller = controller.get("logs", guarded(panel.clone(), PERM_LOGS, logs));
    controller = controller.get("logFiles", guarded(panel.clone(), PERM_LOGS, log_files));
    controller = controller.get(
        "watchdog",
        guarded(panel.clone(), PERM_WATCHDOG, watchdog),
    );
    controller = controller.post("upgrade", guarded(panel.clone(), PERM_CONFIG, upgrade));
    // 升级分片续传：分片/状态/放弃**不走 guarded**（每片一条审计会把审计表刷爆），
    // 鉴权与配置权限在函数内校验；真正落盘替换的 upgradeCommit 仍走 guarded 审计一次。
    let p = panel.clone();
    controller = controller.get("upgradeStatus", move |ctx| upgrade_status(&p, ctx));
    let p = panel.clone();
    controller = controller.post("upgradeChunk", move |ctx| upgrade_chunk(&p, ctx));
    let p = panel.clone();
    controller = controller.post("upgradeAbort", move |ctx| upgrade_abort(&p, ctx));
    controller = controller.post(
        "upgradeCommit",
        guarded(panel.clone(), PERM_CONFIG, upgrade_commit),
    );
    controller = controller.post(
        "syncTime",
        guarded(panel.clone(), PERM_DASHBOARD, sync_time),
    );
    controller = controller.post("control", guarded(panel.clone(), PERM_CONTROL, control));
    controller = controller.post(
        "selfUpgradeCheck",
        guarded(panel.clone(), PERM_CONTROL, self_upgrade_check),
    );
    controller.map(
        "*",
        "dhdeployPanel",
        guarded(panel, PERM_CONTROL, dhdeploy_panel),
    )
}

/// 构建 `/star` 控制器（动作经 [`guarded`] 统一做 认证+权限+审计）。
pub fn build_star_controller(panel: Arc<WebPanel>) -> Controller {
    let mut controller = Controller::new("star");

    controller = controller.get("services", guarded(panel.clone(), PERM_SERVICES, services));
    // 应用心跳（子服务调用；`HealthCheck=heartbeat` 时用于无端口应用的假死判定）
    controller = controller.post(
        "appHeartbeat",
        guarded(panel.clone(), "", app_heartbeat),
    );
    controller = controller.post(
        "startService",
        guarded(panel.clone(), PERM_SERVICES, |p, ctx| {
            service_op(p, ctx, Op::Start)
        }),
    );
    controller = controller.post(
        "stopService",
        guarded(panel.clone(), PERM_SERVICES, |p, ctx| {
            service_op(p, ctx, Op::Stop)
        }),
    );
    controller = controller.post(
        "restartService",
        guarded(panel.clone(), PERM_SERVICES, |p, ctx| {
            service_op(p, ctx, Op::Restart)
        }),
    );
    controller = controller.post(
        "addService",
        guarded(panel.clone(), PERM_SERVICES, add_service),
    );
    controller = controller.post(
        "appDeploy",
        guarded(panel.clone(), PERM_SERVICES, app_deploy),
    );
    // 从本机目录安装（程序已存在，只识别主程序 + 注册子服务）
    controller = controller.post(
        "appInstall",
        guarded(panel.clone(), PERM_SERVICES, app_install),
    );
    // C# 版星尘迁移（面板一键；不依赖 SSH）：先 GET 预览，再 POST 执行
    controller = controller.get(
        "starAgentScan",
        guarded(panel.clone(), PERM_SERVICES, star_agent_scan),
    );
    controller = controller.post(
        "starAgentMigrate",
        guarded(panel.clone(), PERM_SERVICES, star_agent_migrate),
    );
    controller = controller.post(
        "removeService",
        guarded(panel.clone(), PERM_SERVICES, remove_service),
    );
    controller = controller.get(
        "getStarConfig",
        guarded(panel.clone(), PERM_STARCONFIG, get_star_config),
    );
    controller = controller.post(
        "updateStarConfig",
        guarded(panel.clone(), PERM_STARCONFIG, update_star_config),
    );
    controller = controller.get("machine", guarded(panel.clone(), PERM_DASHBOARD, machine));
    // 虚拟内存（swap）在线配置：create / remove / swappiness
    controller = controller.post(
        "swapConfig",
        guarded(panel.clone(), PERM_CONTROL, swap_config),
    );
    controller = controller.get(
        "webTraffic",
        guarded(panel.clone(), PERM_TRAFFIC, web_traffic),
    );
    controller = controller.post(
        "webLogFix",
        guarded(panel.clone(), PERM_CONFIG, web_log_fix),
    );
    controller = controller.get(
        "portTraffic",
        guarded(panel.clone(), PERM_TRAFFIC, port_traffic),
    );
    controller = controller.get(
        "trafficHistory",
        guarded(panel.clone(), PERM_TRAFFIC, traffic_history),
    );
    controller = controller.get("dbInfo", guarded(panel.clone(), PERM_DATABASE, db_info));
    controller = controller.get(
        "dbConnections",
        guarded(panel.clone(), PERM_DATABASE, db_connections),
    );
    controller = controller.post("dbQuery", guarded(panel.clone(), PERM_DATABASE, db_query));
    controller = controller.post("dbExec", guarded(panel.clone(), PERM_DATABASE, db_exec));
    controller = controller.get("dbBackup", guarded(panel.clone(), PERM_DATABASE, db_backup));
    controller = controller.post("dbRestore", guarded(panel.clone(), PERM_DATABASE, db_restore));
    controller = controller.get(
        "dbListBackups",
        guarded(panel.clone(), PERM_DATABASE, db_list_backups),
    );
    controller = controller.post(
        "dbCreateBackup",
        guarded(panel.clone(), PERM_DATABASE, db_create_backup),
    );
    controller = controller.get(
        "dbDownloadBackup",
        guarded(panel.clone(), PERM_DATABASE, db_download_backup),
    );
    controller = controller.post(
        "dbRestoreBackup",
        guarded(panel.clone(), PERM_DATABASE, db_restore_backup),
    );
    controller = controller.post(
        "dbDeleteBackup",
        guarded(panel.clone(), PERM_DATABASE, db_delete_backup),
    );

    // WAF（「安全」页：在线开关 + 参考配置）
    controller = controller.get("waf", guarded(panel.clone(), PERM_CONTROL, waf_info));
    controller = controller.post("wafSave", guarded(panel.clone(), PERM_CONTROL, waf_save));

    // 文件管理（「文件管理」页）
    controller = controller.get(
        "fileList",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_list),
    );
    controller = controller.get(
        "fileRead",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_read),
    );
    controller = controller.post(
        "fileWrite",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_write),
    );
    controller = controller.post(
        "fileMkdir",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_mkdir),
    );
    controller = controller.post(
        "fileNewFile",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_new_file),
    );
    controller = controller.post(
        "fileMkdirs",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_mkdirs),
    );
    controller = controller.post(
        "fileDelete",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_delete),
    );
    controller = controller.post(
        "fileRename",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_rename),
    );
    controller = controller.post(
        "fileMove",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_move),
    );
    controller = controller.post(
        "fileCopy",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_copy),
    );
    controller = controller.post(
        "fileUpload",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_upload),
    );
    controller = controller.post(
        "fileCheck",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_check),
    );
    controller = controller.post(
        "fileUploadChunk",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_upload_chunk),
    );
    controller = controller.get(
        "fileUploadStatus",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_upload_status),
    );
    controller = controller.post(
        "fileUploadAbort",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_upload_abort),
    );
    controller = controller.get(
        "fileDownload",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_download),
    );
    controller = controller.post(
        "fileCompress",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_compress),
    );
    controller = controller.post(
        "fileExtract",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_extract),
    );
    controller = controller.post(
        "fileChmod",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_chmod),
    );
    controller = controller.get(
        "fileSearch",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_search),
    );
    controller = controller.post(
        "fileSize",
        guarded(panel.clone(), PERM_FILEMAN, crate::fileman::file_dir_size),
    );

    // 日志清理（供「日志清理」插件使用；接口保留在核心）
    controller = controller.get(
        "logCleanScan",
        guarded(panel.clone(), PERM_CLEANUP, crate::logclean::log_clean_scan),
    );
    controller = controller.post(
        "logCleanRun",
        guarded(panel.clone(), PERM_CLEANUP, crate::logclean::log_clean_run),
    );
    controller = controller.get(
        "logCleanConfig",
        guarded(panel.clone(), PERM_CLEANUP, crate::logclean::log_clean_config),
    );
    controller = controller.post(
        "logCleanConfigSave",
        guarded(panel.clone(), PERM_CLEANUP, crate::logclean::log_clean_config_save),
    );

    // 插件（「插件」页；页面本身经 /plugins/* 静态服务）
    controller = controller.get(
        "pluginList",
        guarded(panel.clone(), PERM_PLUGINS, crate::plugins::plugin_list),
    );
    controller = controller.post(
        "pluginInstall",
        guarded(panel.clone(), PERM_PLUGINS, crate::plugins::plugin_install),
    );
    controller = controller.post(
        "pluginDelete",
        guarded(panel.clone(), PERM_PLUGINS, crate::plugins::plugin_delete),
    );
    controller = controller.get(
        "pluginStore",
        guarded(panel.clone(), PERM_PLUGINS, crate::plugins::plugin_store),
    );
    controller = controller.post(
        "pluginStoreInstall",
        guarded(
            panel.clone(),
            PERM_PLUGINS,
            crate::plugins::plugin_store_install,
        ),
    );

    // 本机 IP 库镜像（/ipdb 静态分发；这里只做状态查看与手动刷新）
    controller = controller.get(
        "ipdbStatus",
        guarded(panel.clone(), PERM_PLUGINS, crate::ipdb::ipdb_status),
    );
    controller = controller.post(
        "ipdbRefresh",
        guarded(panel.clone(), PERM_PLUGINS, crate::ipdb::ipdb_refresh),
    );

    // 用户管理（仅内置管理员）与操作日志
    controller = controller.get("userList", guarded(panel.clone(), PERM_USERS, user_list));
    controller = controller.post("userSave", guarded(panel.clone(), PERM_USERS, user_save));
    controller = controller.post(
        "userDelete",
        guarded(panel.clone(), PERM_USERS, user_delete),
    );
    controller = controller.post("userBlock", guarded(panel.clone(), PERM_USERS, user_block));
    controller = controller.get("auditLogs", guarded(panel.clone(), PERM_AUDIT, audit_logs));

    // AI 助手（服务器问题分析；模型接口/Key 可在配置页自定义）
    controller = controller.get(
        "aiStatus",
        guarded(panel.clone(), PERM_AI, crate::ai::ai_status),
    );
    controller = controller.post(
        "aiChat",
        guarded(panel.clone(), PERM_AI, crate::ai::ai_chat),
    );

    // 在线终端（真 PTY + WebSocket，见 crate::terminal；WS 入口注册在 server.rs）
    controller = controller.post(
        "termReset",
        guarded(panel.clone(), PERM_TERMINAL, crate::terminal::term_reset),
    );
    controller = controller.get(
        "termBanner",
        guarded(panel.clone(), PERM_TERMINAL, crate::terminal::term_banner),
    );

    // 网站证书（站点盘点 + 演练/部署；仅白名单站点可写）
    controller = controller.get("sites", guarded(panel.clone(), PERM_CERT, sites_info));
    controller = controller.post(
        "certDeploy",
        guarded(panel.clone(), PERM_CERT, cert_deploy),
    );
    controller = controller.post(
        "certConfig",
        guarded(panel.clone(), PERM_CERT, cert_config),
    );
    controller = controller.post(
        "certAllow",
        guarded(panel.clone(), PERM_CERT, cert_allow),
    );
    controller = controller.post(
        "certDeny",
        guarded(panel.clone(), PERM_CERT, cert_deny),
    );

    controller.get(
        "getProcessList",
        guarded(panel, PERM_DASHBOARD, get_process_list),
    )
}

// ————— /api 动作 —————

/// 下发登录挑战：一次性 `nonce` + 用户盐（摘要口径 `SHA-256(salt:password)`）。
///
/// 用户不存在/被禁用时同样返回随机盐与随机摘要（仅用于比对必败），避免用户名枚举。
fn login_challenge(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let user = arg(ctx, "user").unwrap_or_default();
    let (salt, expect) = panel
        .credential_digest(&user)
        .unwrap_or_else(|| (dhrust::random::hex(16), dhrust::random::hex(32)));
    let nonce = dhrust::random::hex(16);
    let now = dhrust::times::getmilltimestamp() as i64;
    {
        let mut map = panel.challenges.lock().unwrap();
        map.retain(|_, c| c.expire > now);
        map.insert(
            nonce.clone(),
            Challenge {
                user: user.trim().to_string(),
                expect,
                expire: now + CHALLENGE_TTL_SECS * 1000,
            },
        );
    }
    json_result(
        0,
        "",
        Some(json!({
            "nonce": nonce,
            "salt": salt,
            "expireIn": CHALLENGE_TTL_SECS,
        })),
    )
}

/// 退出所有其它设备：注销除当前请求以外的全部会话（会话文件同步更新）。
fn logout_all(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let Some(principal) = panel.principal(ctx) else {
        return json_error(401, "Unauthorized");
    };
    if !principal.is_admin {
        return json_error(403, "仅内置管理员可执行该操作");
    }
    let current = bearer_token(ctx).unwrap_or_default();
    let removed = panel.tokens.revoke_all_except(&current);
    panel.save_sessions();
    let count = removed.to_string();
    util::log_format(
        "Web 面板已退出其它会话：{} 个（{}）",
        &[&count, &principal.name],
    );
    json_result(0, &format!("已退出 {removed} 个其它会话"), None)
}

/// 登录限流键：来源 IP + 账号（用户名去空白、小写）。
///
/// 按「IP + 账号」计数而非只按 IP：否则同一出口 IP（内网 NAT / 反代未透传）下
/// 任何一个人故意输错 5 次就能让全部人一起被 429（DoS 放大）。
fn login_key(ip: &str, user: &str) -> String {
    format!("{ip}|{}", user.trim().to_ascii_lowercase())
}

/// 登录：签发令牌（成功/失败均写入操作审计）。
fn login(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let ip = panel.client_ip(ctx);

    // IP 全局兜底（高阈值）：防同 IP 轮换账号扫库；正常单人输错不会触发
    if panel.ip_logins.is_blocked(&ip) {
        return json_error(429, "Too many failed attempts. Try again later.");
    }

    let user = arg(ctx, "user").unwrap_or_default();
    let acct_key = login_key(&ip, &user);
    if panel.logins.is_blocked(&acct_key) {
        return json_error(429, "Too many failed attempts. Try again later.");
    }

    // 账号维度递增延时（防换 IP 爆破同一账号；只延时、不硬锁定，
    // 避免「知道用户名就能把管理员锁在门外」）
    let delay = panel.user_delay.delay(&user);
    if !delay.is_zero() {
        util::log_format(
            "Web 面板登录：账号 {} 近期失败 {} 次，本次校验前延时 {} ms（{}）",
            &[
                &user,
                &panel.user_delay.failures(&user).to_string(),
                &delay.as_millis().to_string(),
                &ip,
            ],
        );
        std::thread::sleep(delay);
    }

    // 优先挑战式登录（`nonce` + `response`，密码不出网）；未提供时兼容旧明文口令（脚本/旧前端）
    let challenge = match (arg(ctx, "nonce"), arg(ctx, "response")) {
        (Some(nonce), Some(response))
            if !nonce.trim().is_empty() && !response.trim().is_empty() =>
        {
            Some((nonce, response))
        }
        _ => None,
    };
    let principal = match &challenge {
        Some((nonce, response)) => panel.verify_challenge(&user, nonce.trim(), response.trim()),
        None => {
            let password = arg(ctx, "password").unwrap_or_default();
            panel.authenticate(&user, &password)
        }
    };

    match principal {
        Some(principal) => {
            let token = panel.tokens.issue_with(principal.clone());
            panel.save_sessions();
            panel.logins.record_success(&acct_key);
            panel.user_delay.record_success(&user);
            util::log_format("Web 面板登录成功：{}（{}）", &[&principal.name, &ip]);
            audit::record(
                &panel.base,
                &audit::AuditEntry {
                    category: None,
                    user: principal.name.clone(),
                    ip: ip.clone(),
                    action: "login".to_string(),
                    title: action_title("login"),
                    method: ctx.req.method.clone(),
                    path: ctx.req.path.clone(),
                    detail: String::new(),
                    success: true,
                    code: 0,
                    message: "登录成功".to_string(),
                    elapsed_ms: 0,
                },
            );
            json_result(
                0,
                "",
                Some(json!({
                    "token": token,
                    // 首次登录强制改密：前端据此直接弹不可关闭的改密框（服务端 guarded 也会拦）
                    "mustChangePassword": principal.is_admin
                        && uses_default_credentials(&panel.manager.config()),
                })),
            )
        }
        None => {
            panel.logins.record_failure(&acct_key);
            panel.ip_logins.record_failure(&ip);
            panel.user_delay.record_failure(&user);
            util::log_format("Web 面板登录失败：{}（{}）", &[&user, &ip]);
            audit::record(
                &panel.base,
                &audit::AuditEntry {
                    category: None,
                    user: truncate_text(user.trim(), 50),
                    ip: ip.clone(),
                    action: "login".to_string(),
                    title: action_title("login"),
                    method: ctx.req.method.clone(),
                    path: ctx.req.path.clone(),
                    detail: String::new(),
                    success: false,
                    code: 401,
                    message: "用户名或密码错误".to_string(),
                    elapsed_ms: 0,
                },
            );
            json_error(401, "Invalid credentials")
        }
    }
}

/// 注销：吊销当前令牌（写入操作审计）。
fn logout(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if let Some(token) = bearer_token(ctx) {
        if let Some(principal) = panel.principal(ctx) {
            audit::record(
                &panel.base,
                &audit::AuditEntry {
                    category: None,
                    user: principal.name,
                    ip: panel.client_ip(ctx),
                    action: "logout".to_string(),
                    title: action_title("logout"),
                    method: ctx.req.method.clone(),
                    path: ctx.req.path.clone(),
                    detail: String::new(),
                    success: true,
                    code: 0,
                    message: "已退出登录".to_string(),
                    elapsed_ms: 0,
                },
            );
        }
        panel.revoke_token(&token);
    }
    panel.save_sessions();
    json_result(0, "ok", None)
}

/// 是否仍在使用默认登录凭据（admin/admin）。启动日志与面板横幅共用判定。
pub(crate) fn uses_default_credentials(cfg: &AgentConfig) -> bool {
    cfg.web_user_name.trim().eq_ignore_ascii_case("admin") && cfg.web_user_password == "admin"
}

/// 服务状态。
fn status(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let cfg = panel.manager.config();
    let pid = std::process::id();
    // 整机/网络/磁盘/TCP/线程句柄等指标来自后台 1 秒采样器：
    // 多客户端读数一致、请求路径零采集；CPU 为 1 秒窗口（与任务管理器/宝塔同粒度）
    let sample = sampler::current();
    let threads = sample.agent_threads;
    let handles = sample.agent_handles;
    let memory_mb = sys::memory_mb(pid).unwrap_or(0);
    let (mem_total, mem_avail) = sys::memory_info().unwrap_or((0, 0));
    let mem_used_mb = mem_total.saturating_sub(mem_avail) / 1024 / 1024;
    // 空闲 / 缓存（Linux `/proc/meminfo`：MemFree、Cached+SReclaimable；口径与宝塔/free 一致）
    let mem_detail = dhrust::sys::machine::memory_detail();
    let mem_free_mb = mem_detail.map(|m| m.free_bytes / 1024 / 1024).unwrap_or(0);
    let mem_cached_mb = mem_detail.map(|m| m.cached_bytes / 1024 / 1024).unwrap_or(0);
    let disks = sys::disk_usages();
    // 进程 CPU 时间：供内嵌 health 字段使用（复用本次采集，避免前端第二次请求）
    let (cpu_total, cpu_kernel, cpu_user) = sys::process_cpu_seconds();
    let load = sys::load_average();
    let cpu_rate = sample.cpu_rate;
    let (tcp_estab, tcp_time_wait, tcp_close_wait) =
        (sample.tcp_estab, sample.tcp_time_wait, sample.tcp_close_wait);
    let (net_up, net_down) = (sample.net_up_bps, sample.net_down_bps);
    let (net_rx_total, net_tx_total) = (sample.net_rx_total, sample.net_tx_total);
    let (
        disk_iops_rate,
        disk_read_bps,
        disk_write_bps,
        disk_latency_ms,
        disk_read_bytes,
        disk_write_bytes,
    ) = (
        sample.disk_iops,
        sample.disk_read_bps,
        sample.disk_write_bps,
        sample.disk_latency_ms,
        sample.disk_read_bytes,
        sample.disk_write_bytes,
    );
    let uptime = panel.uptime();
    let cpu_count = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(0);
    // 代理自身 CPU 占用（占整机百分比；采样器 1 秒窗口差分）
    let proc_cpu = sample.agent_cpu_rate;
    // 自动升级检查状态快照（面板自升级卡片）
    let self_upgrade = crate::self_upgrade::status();

    let data = json!({
        "serviceName": cfg.service_name,
        "displayName": cfg.display_name,
        "description": cfg.description,
        "running": true,
        "uptime": dhrust::sys::process::format_uptime(uptime),
        "uptimeSeconds": uptime.as_secs(),
        "processId": pid,
        // 代理版本（编译期常量）：面板页脚直接展示，不依赖自升级卡片是否启用
        "version": env!("CARGO_PKG_VERSION"),
        "memoryMB": memory_mb,
        "memoryUsedMB": mem_used_mb,
        "memoryTotalMB": mem_total / 1024 / 1024,
        // 内存三栏（面板内存卡：已用 / 缓存 / 空闲；Linux 口径 MemFree、Cached+SReclaimable）
        "memoryFreeMB": mem_free_mb,
        "memoryCachedMB": mem_cached_mb,
        "threadCount": threads,
        "handleCount": handles,
        "processCpuRate": format!("{proc_cpu:.1}"),
        "processCpuRateValue": (proc_cpu * 10.0).round() / 10.0,
        "startTime": panel.started_at.format("%m-%d %H:%M:%S").to_string(),
        "hostMachine": sys::hostname(),
        "platform": platform_name(),
        "osVersion": sys::os_description(),
        "cpuName": sys::cpu_model().unwrap_or_default(),
        "cpuCount": cpu_count,
        "cpuRate": cpu_rate.map(|v| format!("{v:.1}")).unwrap_or_default(),
        "cpuRateValue": cpu_rate.map(|v| (v * 10.0).round() / 10.0).unwrap_or(0.0),
        "totalMemory": format!("{} GB", mem_total / 1024 / 1024 / 1024),
        "availableMemory": format!("{} GB", mem_avail / 1024 / 1024 / 1024),
        "freeMemory": format!("{} GB", mem_avail / 1024 / 1024 / 1024),
        "board": "",
        "machineGuid": sys::machine_guid().unwrap_or_default(),
        "uplinkSpeed": format_speed(net_up),
        "downlinkSpeed": format_speed(net_down),
        "uplinkBps": net_up,
        "downlinkBps": net_down,
        "netTxBytes": net_tx_total,
        "netRxBytes": net_rx_total,
        "tcpConnections": tcp_estab,
        "tcpTimeWait": tcp_time_wait,
        "tcpCloseWait": tcp_close_wait,
        "diskIops": disk_iops_rate,
        "diskReadBps": disk_read_bps,
        "diskWriteBps": disk_write_bps,
        "diskLatencyMs": disk_latency_ms,
        "diskReadBytes": disk_read_bytes,
        "diskWriteBytes": disk_write_bytes,
        "disks": disks
            .iter()
            .map(|(used, total, name)| json!({ "name": name, "usedMB": used, "totalMB": total }))
            .collect::<Vec<_>>(),
        "load1": load.map(|l| l.0),
        "load5": load.map(|l| l.1),
        "load15": load.map(|l| l.2),
        "hostUptime": dhrust::sys::process::format_uptime(Duration::from_secs(sys::host_uptime_seconds())),
        // 服务器本地时间（含时区偏移；顶部机器概览以 3 秒粒度刷新，用于时间/时区核对）
        "localTime": chrono::Local::now().format("%Y-%m-%d %H:%M:%S %:z").to_string(),
        "port": panel.port(),
        // 默认凭据提示：面板顶部横幅数据（remoteAccess=允许远程访问时风险更高）
        "defaultPassword": uses_default_credentials(&cfg),
        "remoteAccess": !cfg.local_only,
        // 自动升级（Pek.RPanlServer 发行源）：当前版本 / 检查状态（面板「控制」页展示）
        "selfUpgrade": {
            "enabled": crate::self_upgrade::enabled(&cfg),
            "current": env!("CARGO_PKG_VERSION"),
            "url": cfg.auto_upgrade_url.clone(),
            "intervalMinutes": cfg.auto_upgrade_interval_minutes,
            "checkedAt": self_upgrade.as_ref().map(|s| s.checked_at.clone()).unwrap_or_default(),
            "latest": self_upgrade.as_ref().map(|s| s.latest.clone()).unwrap_or_default(),
            "message": self_upgrade.as_ref().map(|s| s.message.clone()).unwrap_or_default(),
        },
        // 平台实时通道（Pek.RPanlServer「服务器节点」）：令牌已配置 / 当前连接状态
        "panelWs": {
            "enabled": crate::panel_ws::enabled(&cfg),
            "connected": crate::panel_ws::connected(),
            // 配对模式：已连上平台但尚未被管理员批准（面板提示「等待批准」）
            "pairPending": crate::panel_ws::pairing_pending(),
            // 诊断：实际连接目标（由 AutoUpgradeUrl 推导）+ 最近一次断开原因
            "url": crate::panel_ws::target_url(&cfg),
            "lastError": crate::panel_ws::last_error(),
            "tokenConfigured": !cfg.auto_upgrade_token.trim().is_empty(),
        },
        // 进程健康指标（原 /api/health 合并至此：面板每 3 秒刷新只需一次请求，
        // 且复用上面已采集的进程统计，省一次全进程快照与进程内存查询）
        "health": json!({
            "memoryMB": memory_mb,
            "memoryLimitMB": 0,
            "threadCount": threads,
            "threadLimit": 0,
            "handleCount": handles,
            "handleLimit": 0,
            "totalProcessorTime": format!("{cpu_total:.1}"),
            "privilegedProcessorTime": format!("{cpu_kernel:.1}"),
            "userProcessorTime": format!("{cpu_user:.1}"),
            "gcTotalMemory": 0,
            "gcCollections": { "gen0": 0, "gen1": 0, "gen2": 0 },
        }),
    });

    json_result(0, "", Some(data))
}

/// 健康指标。
fn health(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let pid = std::process::id();
    let (threads, handles) = sys::process_stats(pid).unwrap_or((0, 0));
    let memory_mb = sys::memory_mb(pid).unwrap_or(0);
    let (total, kernel, user) = sys::process_cpu_seconds();

    let data = json!({
        "memoryMB": memory_mb,
        "memoryLimitMB": 0,
        "threadCount": threads,
        "threadLimit": 0,
        "handleCount": handles,
        "handleLimit": 0,
        "totalProcessorTime": format!("{total:.1}"),
        "privilegedProcessorTime": format!("{kernel:.1}"),
        "userProcessorTime": format!("{user:.1}"),
        "gcTotalMemory": 0,
        "gcCollections": { "gen0": 0, "gen1": 0, "gen2": 0 },
    });

    json_result(0, "", Some(data))
}

/// 网站流量统计（`/star/webTraffic`）：站点日志聚合快照（今日/累计/UV/状态码）。
fn web_traffic(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    json_result(0, "", Some(crate::weblog::snapshot_json()))
}

/// 为 IIS 站点启用日志记录并勾选 `BytesSent`（sc-bytes）；`{"site":"名称"}` 或 `{"all":true}`。
fn web_log_fix(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let body = json_body(ctx).unwrap_or(Json::Null);
    let all = body.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
    let site = body
        .get("site")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !all && site.is_empty() {
        return json_error(400, "缺少站点名称");
    }
    // appcmd 是阻塞调用：放独立线程，避免占用 tokio 运行时线程
    let joined = std::thread::spawn(move || {
        crate::iis::enable_sc_bytes(if all { None } else { Some(site.as_str()) })
    })
    .join();
    match joined {
        Ok(Ok(msg)) => {
            crate::weblog::request_rediscover();
            json_result(0, &msg, None)
        }
        Ok(Err(e)) => json_error(500, &e),
        Err(_) => json_error(500, "操作线程异常退出"),
    }
}

/// 端口流量统计（`/star/portTraffic`）：各端口收发字节/速率/连接数。
fn port_traffic(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    json_result(0, "", Some(crate::portstat::snapshot_json()))
}

/// 流量历史（`/star/trafficHistory?days=30`）：每日归档（网站+端口）按日期升序。
fn traffic_history(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let days = arg(ctx, "days")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(30)
        .clamp(1, crate::history::MAX_RETENTION_DAYS as usize);
    let cfg = panel.manager.config();
    json_result(
        0,
        "",
        Some(crate::history::snapshot_json(
            panel.manager.base(),
            days,
            cfg.traffic_history_days,
        )),
    )
}

// ————— WAF（/star/waf*：在线开关 + 参考配置；配置落盘 Config/Waf.toml 并立即生效） —————

/// WAF 状态与完整配置（参考配置页数据源）。
fn waf_info(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let cfg = panel.waf.config();
    let mut v = serde_json::to_value(&cfg).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = v.as_object_mut() {
        // 路径取公共库常量（`Config/Waf.toml`），不要在本仓硬编码文件名
        obj.insert(
            "configFile".to_string(),
            serde_json::json!(
                panel
                    .base()
                    .join(pek_rwaf::config::CONFIG_REL)
                    .display()
                    .to_string()
            ),
        );
    }
    json_result(0, "", Some(v))
}

/// 保存 WAF 配置（在线启用/关闭与各项策略；写文件并立即生效）。
fn waf_save(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let body = String::from_utf8_lossy(&ctx.req.body).to_string();
    let cfg: pek_rwaf::WafConfig = match serde_json::from_str(&body) {
        Ok(c) => c,
        Err(e) => return json_error(400, &format!("配置解析失败：{e}")),
    };
    match panel.waf.apply_config(cfg) {
        Ok(()) => json_result(0, "WAF 配置已保存并生效", None),
        Err(e) => json_error(500, &e),
    }
}

// ————— 数据库管理（/star/db*：只读查询 / 备份 / 还原） —————

/// 数据库概况：文件路径/大小/表行数。
fn db_info(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    json_result(
        0,
        "",
        Some(crate::history::database_info(panel.manager.base())),
    )
}

/// 本机连接清单（`Config/Database.toml`；**不含口令/账号**）。
///
/// 平台与部署客户端只认连接名；连接串与口令只留在节点本地。
fn db_connections(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    json_result(
        0,
        "",
        Some(crate::dbconn::list_connections(panel.manager.base())),
    )
}

/// 只读 SQL 查询（仅 SELECT；安全校验 + 500 行上限）。
///
/// `conn` 缺省 = 本机默认连接（Agent 自身库，与原行为一致）；
/// 需要查客户的内网库时由平台/客户端指定连接名（见 `dbconn`）。
fn db_query(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let body = json_body(ctx).unwrap_or(Json::Null);
    let sql = body
        .get("sql")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string();
    let conn = body
        .get("conn")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string();
    match crate::dbconn::query(panel.manager.base(), &conn, &sql) {
        Ok(data) => json_result(0, "", Some(data)),
        Err(e) => json_error(400, &e),
    }
}

/// 执行**写语句**（单条；`ReadOnly` 连接拒绝；影响行数回传）。
///
/// 安全闸门在 `dbconn::exec`：`validate_write_sql`（白名单首关键字 + 禁破坏性片段）
/// 与连接级 `ReadOnly` 标记；本函数只做鉴权与信封处理。
fn db_exec(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let body = json_body(ctx).unwrap_or(Json::Null);
    let sql = body
        .get("sql")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string();
    let conn = body
        .get("conn")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string();
    match crate::dbconn::exec(panel.manager.base(), &conn, &sql) {
        Ok(data) => json_result(0, "已执行", Some(data)),
        Err(e) => json_error(400, &e),
    }
}

/// 备份下载：DbTable zip 包（含两张表与模型 XML，与 C# 生态互通）。
fn db_backup(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match crate::history::backup_zip(panel.manager.base()) {
        Ok(bytes) => {
            let name = format!("traffic-backup-{}.zip", Local::now().format("%Y%m%d-%H%M%S"));
            util::log_format(
                "Web 面板数据库备份下载：{}（{} 字节）",
                &[&name, &bytes.len().to_string()],
            );
            ActionResult::Response(
                HttpResponse::bytes(200, "application/zip", bytes).with_header(
                    "Content-Disposition",
                    &format!("attachment; filename=\"{name}\""),
                ),
            )
        }
        Err(e) => json_error(500, &e),
    }
}

/// 上传还原：请求体即备份 zip 包（先校验，后清空现有两张表并导入）。
fn db_restore(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let body = &ctx.req.body;
    const MAX_SIZE: usize = 64 * 1024 * 1024;
    if body.len() < 512 {
        return json_error(400, "备份文件过小或为空（请上传“备份下载”导出的 zip 包）");
    }
    if body.len() > MAX_SIZE {
        return json_error(400, "备份文件过大（上限 64MB）");
    }
    if !body.starts_with(b"PK") {
        return json_error(400, "文件格式校验失败：不是 zip 备份包");
    }
    match crate::history::restore_zip(panel.manager.base(), body.as_ref()) {
        Ok(data) => json_result(0, "还原完成", Some(data)),
        Err(e) => json_error(500, &e),
    }
}

/// 服务器端备份文件列表。
fn db_list_backups(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    json_result(
        0,
        "",
        Some(crate::history::list_backups(panel.manager.base())),
    )
}

/// 创建服务器端备份文件（`Data/Backup`）。
fn db_create_backup(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match crate::history::create_backup(panel.manager.base()) {
        Ok(data) => json_result(0, "备份完成", Some(data)),
        Err(e) => json_error(500, &e),
    }
}

/// 下载服务器端备份文件（`?name=`）。
fn db_download_backup(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let name = arg(ctx, "name").unwrap_or_default();
    if let Err(e) = crate::history::validate_backup_name(&name) {
        return json_error(400, &e);
    }
    match crate::history::read_backup(panel.manager.base(), &name) {
        Ok(bytes) => {
            util::log_format(
                "Web 面板数据库备份下载：{}（{} 字节）",
                &[&name, &bytes.len().to_string()],
            );
            ActionResult::Response(
                HttpResponse::bytes(200, "application/zip", bytes).with_header(
                    "Content-Disposition",
                    &format!("attachment; filename=\"{name}\""),
                ),
            )
        }
        Err(e) => json_error(500, &e),
    }
}

/// 从服务器端备份文件还原（JSON `{name}`）。
fn db_restore_backup(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let name = json_body(ctx)
        .and_then(|v| v.get("name").and_then(|s| s.as_str()).map(String::from))
        .unwrap_or_default();
    if let Err(e) = crate::history::validate_backup_name(&name) {
        return json_error(400, &e);
    }
    match crate::history::restore_backup(panel.manager.base(), &name) {
        Ok(data) => json_result(0, "还原完成", Some(data)),
        Err(e) => json_error(500, &e),
    }
}

/// 删除服务器端备份文件（JSON `{name}`）。
fn db_delete_backup(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let name = json_body(ctx)
        .and_then(|v| v.get("name").and_then(|s| s.as_str()).map(String::from))
        .unwrap_or_default();
    if let Err(e) = crate::history::validate_backup_name(&name) {
        return json_error(400, &e);
    }
    match crate::history::delete_backup(panel.manager.base(), &name) {
        Ok(()) => json_result(0, "已删除", None),
        Err(e) => json_error(500, &e),
    }
}

/// 释放内存（清理可重建缓存 + 尽力回收工作集）。
///
/// 2026-10-26 重写：原实现只调 `empty_working_set`，而 Linux 静态包是 musl——
/// 没有 `malloc_trim`，按钮实际什么都没做却报成功（用户实测「空操作」）。
/// 现在先清理本进程可重建缓存（真实动作，占大头），再调平台回收并**如实**汇报：
/// Windows 走 `EmptyWorkingSet`、glibc 走 `malloc_trim`、musl 无系统级接口。
fn free_memory(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let pid = std::process::id();
    let before = sys::memory_mb(pid).unwrap_or(0);
    util::log_format("Web 面板触发释放内存，释放前 {}MB", &[&before.to_string()]);

    // ① 清理可重建缓存（站点 UV 集合收缩、站点/文件表多余容量）
    let cleared = crate::weblog::release_caches();
    // ② 系统级回收（musl 无此能力，仅返回 false）
    let trimmed = sys::empty_working_set();
    let supported = sys::working_set_trim_supported();

    let after = sys::memory_mb(pid).unwrap_or(0);
    let freed = before.saturating_sub(after);
    util::log_format(
        "释放内存完成，释放后 {}MB，释放 {}MB（清理缓存 {} 字节）",
        &[&after.to_string(), &freed.to_string(), &cleared.to_string()],
    );

    let cleared_text = format_bytes(cleared as u64);
    let how = if trimmed {
        "，缓存清理 + 系统工作集回收"
    } else if supported {
        "，缓存清理（系统回收未生效）"
    } else {
        "，仅缓存清理（当前平台无系统级回收接口，由分配器按需归还）"
    };
    let message = if freed > 0 {
        format!(
            "释放内存完成：{before}MB → {after}MB，释放 {freed}MB，清理缓存 {cleared_text}{how}"
        )
    } else {
        format!("释放内存完成：当前 {before}MB 已无多余缓存可回收，清理缓存 {cleared_text}{how}")
    };

    json_result(
        0,
        &message,
        Some(json!({
            "beforeMB": before,
            "afterMB": after,
            "freedMB": freed,
            "clearedBytes": cleared,
            "systemTrim": trimmed,
            "systemTrimSupported": supported,
        })),
    )
}

/// 一键清理内存（状态页「内存」卡片按钮）：本进程缓存 + 系统页缓存（Linux）。
///
/// 与两个细分接口的关系：
/// - `free_memory`：只清代理自己；
/// - `free_system_memory`：只清系统页缓存；
/// - 本接口 = 两者合并，给用户一个「点一下就行」的入口（对齐宝塔的使用习惯）。
fn free_memory_all(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let pid = std::process::id();
    let self_before = sys::memory_mb(pid).unwrap_or(0);
    let cleared = crate::weblog::release_caches();
    let trimmed = sys::empty_working_set();
    let self_after = sys::memory_mb(pid).unwrap_or(0);
    let self_freed = self_before.saturating_sub(self_after);

    let system = crate::memsys::drop_caches();
    util::log_format(
        "一键清理内存：代理自身 {} → {} MB，系统缓存 {}",
        &[
            &self_before.to_string(),
            &self_after.to_string(),
            &match &system {
                Ok(r) => format!("释放 {}", format_bytes(r.freed())),
                Err(e) => format!("未执行（{e}）"),
            },
        ],
    );

    let message = match &system {
        Ok(r) => format!(
            "清理完成：系统页缓存释放 {}，可用内存 {} → {}（代理自身 {} → {} MB）",
            format_bytes(r.freed()),
            format_bytes(r.before_avail),
            format_bytes(r.after_avail),
            self_before,
            self_after
        ),
        Err(e) => format!(
            "已清理代理自身缓存（{} → {} MB，清理 {}）；系统页缓存未清理：{e}",
            self_before,
            self_after,
            format_bytes(cleared as u64)
        ),
    };

    let (before_avail, after_avail, sys_freed) = match &system {
        Ok(r) => (r.before_avail, r.after_avail, r.freed()),
        Err(_) => {
            let avail = sys::memory_info().map(|(_, a)| a).unwrap_or(0);
            (avail, avail, 0)
        }
    };

    json_result(
        0,
        &message,
        Some(json!({
            "beforeAvailMB": before_avail / 1024 / 1024,
            "afterAvailMB": after_avail / 1024 / 1024,
            "sysFreedMB": sys_freed / 1024 / 1024,
            "selfFreedMB": self_freed,
            "clearedBytes": cleared,
            "systemTrim": trimmed,
            "systemTrimSupported": sys::working_set_trim_supported(),
        })),
    )
}

/// 清理系统内存缓存（Linux `sync` + `drop_caches`）。
///
/// 与「释放内存」的区别：
/// - 「释放内存」只处理**本代理自己**（清自身缓存 + EmptyWorkingSet/malloc_trim）；
/// - 本接口清理**整机的页缓存/目录项/inode 缓存**（宝塔同类按钮的口径），
///   但不释放任何进程占用的内存——那必须重启对应进程（面板「进程 Top」可定位）。
fn free_system_memory(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match crate::memsys::drop_caches() {
        Ok(r) => {
            let freed = r.freed();
            let tip = if freed < 32 * 1024 * 1024 {
                "（当前可回收的页缓存不多；进程占用的内存需重启对应服务才能释放）"
            } else {
                "（页缓存已释放；进程自身占用的内存不受影响）"
            };
            json_result(
                0,
                &format!(
                    "系统缓存已清理：可用内存 {} → {}，释放 {}{tip}",
                    format_bytes(r.before_avail),
                    format_bytes(r.after_avail),
                    format_bytes(freed)
                ),
                Some(json!({
                    "beforeAvailMB": r.before_avail / 1024 / 1024,
                    "afterAvailMB": r.after_avail / 1024 / 1024,
                    "freedMB": freed / 1024 / 1024,
                    "beforeCachedMB": r.before_cached / 1024 / 1024,
                    "afterCachedMB": r.after_cached / 1024 / 1024,
                })),
            )
        }
        Err(e) => json_error(500, &e),
    }
}

/// 虚拟内存（swap）在线配置：`action=create|remove|swappiness`。
///
/// 成功时把最新状态一并返回，前端无需二次拉取。
fn swap_config(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    // 坑：Controller 注册的路由是 `/star/{action}`——路径最后一段会被捕获成**路由参数 `action`**，
    // 业务参数再叫 `action` 会被路径值（"swapConfig"）覆盖。所以用 `op`，并兼容旧前端直读 JSON 的 `action`。
    let op = arg(ctx, "op")
        .or_else(|| {
            json_body(ctx).and_then(|b| {
                b.get("action")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
        })
        .unwrap_or_default();
    let result = match op.as_str() {
        "create" => {
            let size_mb = arg_i64(ctx, "sizeMB").unwrap_or(0).max(0) as u64;
            let path = arg(ctx, "path").unwrap_or_else(|| "/swapfile".to_string());
            let persist = arg_bool(ctx, "persist").unwrap_or(true);
            crate::swap::create(&path, size_mb, persist)
        }
        "remove" => crate::swap::remove(&arg(ctx, "path").unwrap_or_default()),
        "swappiness" => {
            let value = arg_i64(ctx, "value").unwrap_or(-1);
            if !(0..=100).contains(&value) {
                Err("swappiness 取值 0~100".to_string())
            } else {
                crate::swap::set_swappiness(value as u32)
            }
        }
        _ => {
            Err(format!("未知操作「{op}」（应为 create / remove / swappiness）"))
        }
    };
    match result {
        Ok(msg) => json_result(0, &msg, Some(crate::swap::status_json())),
        Err(e) => json_error(400, &e),
    }
}

/// 同步系统时间（`{"timeMs": 毫秒时间戳}`；Web 面板“同步时间”按钮）。
///
/// 以**访问面板的浏览器所在机器**时间为准（通常已由 NTP 保持准确），
/// 只校正时钟、不改时区；需要相应权限（Unix root / Windows 管理员或服务账户）。
fn sync_time(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let Some(epoch_ms) = arg_i64(ctx, "timeMs") else {
        return json_error(400, "Missing timeMs");
    };

    // 合理区间护栏（2000-01-01 ~ 2100-01-01 UTC）：防止误传把时钟改坏
    const MIN_MS: i64 = 946_684_800_000;
    const MAX_MS: i64 = 4_102_444_800_000;
    if !(MIN_MS..=MAX_MS).contains(&epoch_ms) {
        return json_error(400, "时间戳超出允许范围（2000~2100 年）");
    }

    let ip = panel.client_ip(ctx);
    match sys::set_system_time(epoch_ms) {
        Ok(()) => {
            let local = Local::now().format("%Y-%m-%d %H:%M:%S %:z").to_string();
            util::log_format("Web 面板同步系统时间成功：{}（{}）", &[&local, &ip]);
            json_result(
                0,
                &format!("系统时间已同步：{local}"),
                Some(json!({ "localTime": local })),
            )
        }
        Err(message) => {
            util::log_format("Web 面板同步系统时间失败：{}（{}）", &[&message, &ip]);
            json_error(500, &message)
        }
    }
}

/// 面板配置元数据（凭据类字段除外：内置管理员用户名/密码在「用户」页管理；数据库用户本人改密走 ChangePassword 接口）。
fn config_metadata(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let cfg = panel.manager.config();
    let items = vec![
        config_item("WebAuthLevel", "鉴权级别", "String", cfg.web_auth_level.clone(), "None不鉴权；LocalOnly本地免鉴权、远程需登录（默认）；Full全部需登录；修改后自动生效（无需重启）"),
        config_item("TrustForwardedFor", "信任反代转发头", "Boolean", cfg.trust_forwarded_for.to_string(), "默认 false。面板前有可信 nginx/TLS 反代时开启，按 X-Real-IP / X-Forwarded-For 判定真实 IP（本机免登录、审计、登录限流）；直连部署保持 false；反代须覆盖而非追加 X-Forwarded-For。修改后自动生效"),
        // 面板 HTTPS：自签叶子证书（SAN 含本机全部 IP）；修改后需重启服务生效
        config_item("Tls", "面板HTTPS", "Boolean", cfg.tls.to_string(), "为真时面板同端口改用 HTTPS（自签证书，浏览器首次访问前需导入 Config/keys/panel.pem 信任）；修改需重启服务后生效"),
        config_item("WebSessionHours", "登录保持时长（小时）", "Int32", cfg.web_session_hours.to_string(), "面板登录会话保持时长（滑动续期：期间用过面板就不掉线，重启/升级不用重新登录），默认 12；0=关闭持久化（仅进程内 24 小时）。修改需重启服务后生效（会话已落盘，重启不会掉登录）"),
        config_item("SampleInterval", "采样间隔(ms)", "Int32", cfg.sample_interval.to_string(), "后台资源采样间隔，默认1000（与任务管理器/宝塔同粒度）；0=关闭后台采样（改为面板请求时现采）。修改需重启服务后生效"),
        config_item("WebTraffic", "网站流量统计", "Boolean", cfg.web_traffic.to_string(), "解析 nginx/apache/IIS 访问日志（自动发现站点；IIS 需在日志字段中启用 sc-bytes 才能统计流量；个别未发现的站点可在配置文件 WebLogs 项补充），零侵入只读；修改后自动生效"),
        config_item("PortTraffic", "端口流量统计", "Boolean", cfg.port_traffic.to_string(), "默认开启。Linux 创建独立 nftables 计数表统计各端口收发流量（只计数不改转发，关闭/卸载自动清理；需 root）；无 nft 或权限不足、Windows 时降级为连接视图；端口自动取系统监听（个别端口可在配置文件 PortTrafficPorts 项指定）；修改后自动生效"),
        config_item("TrafficHistoryDays", "流量历史保留天数", "Int32", cfg.traffic_history_days.to_string(), "每日归档（SQLite：Data/traffic.db，Pek.RCode 消费方）的保留天数，默认 90（7~3650）；0=永久保留。修改后自动生效"),
        // 安全/分发源类配置不提供在线编辑（防误改/被改乱），仅支持服务器配置文件修改：
        // PluginStoreUrl / PluginStorePubKey / AutoUpgradeUrl / AutoUpgradeIntervalMinutes / AutoUpgradeToken
        config_item("AiEnabled", "AI 助手", "Boolean", cfg.ai_enabled.to_string(), "启用后可在「AI 助手」页对话分析服务器问题（OpenAI 兼容接口，默认接入 DeepSeek）。修改后自动生效"),
        config_item("AiBaseUrl", "AI 接口地址", "String", cfg.ai_base_url.clone(), "OpenAI 兼容 Base 地址（如 https://api.deepseek.com/v1；也可直接填完整 …/chat/completions 地址）。接入其他厂商/本地模型时修改。修改后自动生效"),
        config_item("AiModel", "AI 模型", "String", cfg.ai_model.clone(), "模型名（如 deepseek-chat 对话 / deepseek-reasoner 推理；接入其他服务时填其模型名）。修改后自动生效"),
        config_item("AiApiKey", "AI API Key", "Password", cfg.ai_api_key.clone(), "模型服务商 API Key（Bearer 令牌）。修改后自动生效"),
        config_item("TerminalEnabled", "在线终端", "Boolean", cfg.terminal_enabled.to_string(), "启用后可在「🖥 在线终端」页执行服务器命令（免 SSH 登录；命令以服务账户权限运行，全部执行记录写入审计）。修改后自动生效"),
        config_item("TerminalCommandAudit", "终端命令审计", "Boolean", cfg.terminal_command_audit.to_string(), "记录每一条完整命令（只记命令行，不记逐键输入；疑似口令输入不记）。关闭后只保留开关会话记录，不推荐。修改后生效"),
        config_item("TerminalDangerPolicy", "终端危险命令策略", "String", cfg.terminal_danger_policy.clone(), "confirm=管理员需二次确认且子用户禁止（默认）；block=所有人禁止；allow=只审计不拦截。修改后生效"),
        config_item("TerminalAllowedCommands", "子用户命令白名单", "String", cfg.terminal_allowed_commands.clone(), "留空=禁止子用户使用终端（终端本质是 root 级 shell）；非空时子用户只能执行这些前缀（分号或换行分隔，如 systemctl status;df -h）；内置管理员不受限。修改后生效"),
        config_item("LocalPort", "本地端口", "Int32", cfg.local_port.to_string(), "本地控制端口（TCP 面板与 UDP RPC 共用），默认5501（与 C# 版 StarAgent 5500 错开）；修改需重启服务后生效"),
        config_item("LocalOnly", "仅本机访问", "Boolean", cfg.local_only.to_string(), "为真时只绑定 127.0.0.1（远程无法连接）；默认为假，允许远程访问（面板凭据兜底）。修改需重启服务后生效"),
        config_item("StartWait", "启动等待(ms)", "Int32", cfg.start_wait.to_string(), "该时间内进程退出视为启动失败，默认3000"),
        config_item("MaxFails", "最大失败次数", "Int32", cfg.max_fails.to_string(), "超过后不再尝试启动，默认20"),
        config_item("GuardPeriod", "守护周期(ms)", "Int32", cfg.guard_period.to_string(), "服务守护检查周期，默认30000；修改需重启服务后生效"),
        config_item("Debug", "调试日志", "Boolean", cfg.debug.to_string(), "开启后应用输出重定向到 Log 目录"),
    ];

    json_result(0, "", Some(json!({ "items": items })))
}

// ————— 面板 HTTPS 证书 —————

/// 面板 HTTPS 状态：证书是否存在、SAN（域名/IP）、剩余天数、指纹、建议访问地址。
///
/// 证书缺失或损坏时返回 `exists=false` 而非报错——面板在明文 HTTP 下也必须可用。
fn tls_status(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let cfg = panel.manager.config();
    let body = crate::tlscfg::status(panel.manager.base(), cfg.tls, cfg.local_port);
    json_result(0, "", Some(body))
}

/// 重新签发面板证书（删除旧证书后重建）；**重启服务后生效**。
fn tls_renew(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match crate::tlscfg::renew(panel.manager.base()) {
        Ok(()) => {
            util::log_info("Web 面板已重新签发 HTTPS 证书（重启服务后生效）");
            let cfg = panel.manager.config();
            let mut body = crate::tlscfg::status(panel.manager.base(), cfg.tls, cfg.local_port);
            body["message"] = json!("证书已重新签发，重启服务后生效");
            json_result(0, "", Some(body))
        }
        Err(e) => json_error(500, &e),
    }
}

/// 下载面板证书（PEM）——运维导入一次浏览器/系统信任库后，`https://内网IP:端口` 即绿锁直开。
fn tls_cert(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.manager.base();
    // 首次点下载时顺带生成，省掉“先启用再下载”的来回
    let _ = crate::tlscfg::ensure_pem(base);
    let (cert_path, _) = crate::tlscfg::cert_paths(base);
    match std::fs::read(&cert_path) {
        Ok(bytes) => ActionResult::Response(
            HttpResponse::bytes(200, "application/x-pem-file", bytes)
                .with_header("Content-Disposition", "attachment; filename=\"panel.pem\""),
        ),
        Err(e) => json_error(500, &format!("读取证书失败：{e}")),
    }
}

/// 下载「一键导入证书」脚本（**单文件、内嵌证书**，无需再传 crt）。
///
/// `?os=win` → `.cmd`（双击 → 导入当前用户 + 尝试导入本机，后者需管理员）；
/// 其它 → `.sh`（macOS 走 security，Linux 走 update-ca-certificates）。
///
/// 说明：证书信任必须在**发起访问的那台电脑**上完成，服务端无法代劳（操作系统安全边界）；
/// 这里把“找文件 + 选存储 + 多步向导”压缩成一次双击。
fn tls_install(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.manager.base();
    let (cert_path, _) = crate::tlscfg::cert_paths(base);
    let _ = crate::tlscfg::ensure_pem(base);
    let Ok(pem) = std::fs::read(&cert_path) else {
        return json_error(500, "读取证书失败");
    };
    let os = ctx
        .query_value("os")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // 脚本生成统一走 dhrust（与 DHDeploy Agent 共用同一实现，避免两份漂移）
    if os == "win" || os == "windows" {
        let script = dhrust::net::tls::install_script_windows(&pem);
        return ActionResult::Response(
            HttpResponse::bytes(200, "text/plain; charset=utf-8", script.into_bytes())
                .with_header(
                    "Content-Disposition",
                    "attachment; filename=\"install-panel-cert.cmd\"",
                ),
        );
    }
    let script = dhrust::net::tls::install_script_unix(&pem);
    ActionResult::Response(
        HttpResponse::bytes(200, "text/plain; charset=utf-8", script.into_bytes()).with_header(
            "Content-Disposition",
            "attachment; filename=\"install-panel-cert.sh\"",
        ),
    )
}


/// 更新面板配置（安全白名单，密码走 ChangePassword）。
fn update_config(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let Some(body) = json_body(ctx) else {
        return json_error(400, "Missing config");
    };
    let Some(object) = body.as_object() else {
        return json_error(400, "Missing config");
    };
    if object.is_empty() {
        return json_error(400, "Missing config");
    }

    let mut changed = false;
    panel.manager.update_config(|cfg| {
        for (name, value) in object {
            if apply_config_value(cfg, name, value) {
                changed = true;
            }
        }
    });

    if !changed {
        return json_error(400, "没有可更新的配置项");
    }

    util::log_info("Web 面板更新配置");
    json_result(0, "配置已更新，部分配置需重启服务后生效", None)
}

/// 修改密码：内置管理员改配置凭据；数据库用户改本人（均校验旧密码，立即生效）。
fn change_password(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(principal) = panel.principal(ctx) else {
        return json_error(401, "Unauthorized");
    };

    let old_password = arg(ctx, "oldPassword").unwrap_or_default();
    let new_password = arg(ctx, "newPassword").unwrap_or_default();

    if old_password.is_empty() {
        return json_error(400, "Missing oldPassword");
    }
    if new_password.is_empty() {
        return json_error(400, "Missing newPassword");
    }

    if principal.is_admin {
        if old_password != panel.manager.config().web_user_password {
            return json_error(403, "Old password is incorrect");
        }
        panel
            .manager
            .update_config(|cfg| cfg.web_user_password = new_password);
        // 改密码后其它设备上的会话立即失效（当前会话保留）
        panel.revoke_other_sessions(ctx);
        util::log_info("Web 面板密码已修改");
        return json_result(0, "密码已修改，下次登录请使用新密码", None);
    }

    match audit::change_user_password(
        panel.base(),
        &principal.name,
        &old_password,
        &new_password,
    ) {
        Ok(()) => {
            util::log_format("面板用户修改密码：{}", &[&principal.name]);
            panel.revoke_other_sessions(ctx);
            json_result(0, "密码已修改，下次登录请使用新密码", None)
        }
        Err(e) => {
            if e.contains("旧密码") {
                json_error(403, &e)
            } else {
                json_error(500, &e)
            }
        }
    }
}

/// 读取日志（尾部若干行）。
fn logs(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let mut count = arg_i64(ctx, "count").unwrap_or(200);
    if count <= 0 {
        count = 200;
    }
    let count = count.min(1000) as usize;

    let file = arg(ctx, "file").unwrap_or_default();
    let level = arg(ctx, "level").unwrap_or_default();

    let log_dir = panel.base.join("Log");
    let path = if file.trim().is_empty() {
        // 最新文件：按文件名倒序（与 C# 的 OrderByDescending 一致）
        dhrust::io::latest_file_by_ext(&log_dir, ".log")
    } else {
        // 安全：只取文件名部分，防目录穿越
        match Path::new(file.trim()).file_name() {
            Some(name) => {
                let candidate = log_dir.join(name);
                if candidate.is_file() {
                    Some(candidate)
                } else {
                    None
                }
            }
            None => None,
        }
    };

    let mut lines = match &path {
        Some(p) => dhrust::io::read_tail(p, count),
        None => Vec::new(),
    };
    if !level.trim().is_empty() {
        let level = level.trim().to_string();
        lines.retain(|l| l.to_ascii_uppercase().contains(&level.to_ascii_uppercase()));
    }

    let file_name = if file.trim().is_empty() {
        "latest".to_string()
    } else {
        file.trim().to_string()
    };

    json_result(
        0,
        "",
        Some(json!({ "fileName": file_name, "count": lines.len(), "lines": lines })),
    )
}

/// 日志文件列表。
fn log_files(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let log_dir = panel.base.join("Log");
    let mut files: Vec<(String, u64, String)> = Vec::new();
    if let Ok(dir) = std::fs::read_dir(&log_dir) {
        for entry in dir.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.to_ascii_lowercase().ends_with(".log") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let modified = meta
                .modified()
                .ok()
                .map(|t| {
                    let dt: DateTime<Local> = t.into();
                    dt.format("%Y-%m-%d %H:%M:%S").to_string()
                })
                .unwrap_or_default();
            files.push((name, meta.len(), modified));
        }
    }

    // 文件名倒序（最新在前），与 C# 一致
    files.sort_by(|a, b| b.0.cmp(&a.0));

    let list: Vec<Json> = files
        .into_iter()
        .map(|(name, size, modified)| {
            json!({
                "name": name,
                "size": size,
                "sizeDisplay": sys::format_gmk(size),
                "lastModified": modified,
            })
        })
        .collect();

    json_result(0, "", Some(json!({ "files": list })))
}

/// 看门狗监控的服务状态。
fn watchdog(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let cfg = panel.manager.config();
    let services: Vec<Json> = cfg
        .watch_dog
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|name| json!({ "name": name, "running": sys::is_process_running(name) }))
        .collect();

    json_result(0, "", Some(json!({ "services": services })))
}

/// 服务控制（启动/停止/重启代理自身）。
fn control(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    // 动作来源：优先 **请求体 JSON** `{action}`（面板当前用法），其次 query `?action=`。
    // 注意不能用 `arg()`——它会先命中路由路径参数，把 URL 里的 `control` 当成 action，
    // 于是「重启服务」会报 `Unknown action: control`。
    let action = json_body(ctx)
        .and_then(|b| {
            b.get("action")
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ctx.query_value("action")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let cfg = panel.manager.config();

    match action.as_str() {
        "stop" => {
            util::log_info("Web 面板触发服务停止");
            agent::SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
            json_result(0, "服务正在停止，Web面板仍可用", None)
        }
        "start" | "restart" => {
            util::log_info("Web 面板触发服务重启");
            schedule_service_restart(&cfg);
            json_result(0, "服务正在重启", None)
        }
        _ => json_error(400, &format!("Unknown action: {action}")),
    }
}

// ————— DHDeploy Agent 面板访问控制（星尘控制开关） —————

/// DHDeploy Agent（Rust）面板控制接口（其仅接受回环请求；面板默认仅本机）。
const DHDEPLOY_PANEL_API: &str = "http://127.0.0.1:8282/api/panel/access";

/// 访问模式白名单（与 DHDeploy `panel_access` 一致）。
fn dhdeploy_valid_mode(mode: &str) -> bool {
    matches!(mode, "off" | "local" | "always")
}

/// 服务访问范围白名单（与 DHDeploy `service_access` 一致）。
fn dhdeploy_valid_service(service: &str) -> bool {
    matches!(service, "remote" | "local")
}

/// 面板模式中文描述。
fn dhdeploy_mode_text(mode: &str) -> &'static str {
    match mode {
        "always" => "允许远程访问",
        "off" => "面板已关闭",
        "local" => "仅本机访问",
        _ => "未知（旧版 Agent）",
    }
}

/// 服务访问范围中文描述。
fn dhdeploy_service_text(service: &str) -> &'static str {
    match service {
        "remote" => "允许远程访问",
        "local" => "仅本机（已关闭远程）",
        _ => "未知（旧版 Agent）",
    }
}

/// 本机探测 DHDeploy Agent 面板/服务访问范围（返回 `(panel_mode, service_access)`）。
///
/// 阻塞 HTTP 经库内包装（独立线程 + join）——运行时线程内直接 `block_on` 会 panic（历史踩坑）。
fn dhdeploy_probe() -> Result<(String, String), String> {
    let ua = util::user_agent();
    let resp = dhrust::net::http_client::blocking_request_offthread(
        "GET",
        DHDEPLOY_PANEL_API,
        &[("User-Agent", ua.as_str())],
        None,
        Vec::new(),
        std::time::Duration::from_millis(2000),
    )
    .map_err(|e| format!("未检测到 DHDeploy Agent 面板（{}）", e.0))?;
    if resp.status != 200 {
        return Err(format!("本机 8282 响应异常（HTTP {}）", resp.status));
    }
    let v: Json = serde_json::from_slice(&resp.body)
        .map_err(|_| "控制接口响应非 JSON（可能为 C# 版 Agent 或其他程序）".to_string())?;
    if v.get("code").and_then(|c| c.as_i64()) != Some(0) {
        return Err("控制接口返回异常".to_string());
    }
    let data = v.get("data").cloned().unwrap_or_default();
    let mode = data
        .get("mode")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !dhdeploy_valid_mode(&mode) {
        return Err("未识别的面板访问模式".to_string());
    }
    let service = data
        .get("service")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // 旧版 Agent 无 service 字段：返回空串（前端显示“未知（旧版 Agent）”）
    if !service.is_empty() && !dhdeploy_valid_service(&service) {
        return Err("未识别的服务访问范围".to_string());
    }
    Ok((mode, service))
}

/// 调用 DHDeploy 控制接口（POST JSON；阻塞 HTTP 经库内包装，运行时内安全）。
fn dhdeploy_post(payload: &Json) -> Result<String, String> {
    let body = payload.to_string().into_bytes();
    let ua = util::user_agent();
    let resp = dhrust::net::http_client::blocking_request_offthread(
        "POST",
        DHDEPLOY_PANEL_API,
        &[("User-Agent", ua.as_str())],
        Some("application/json"),
        body,
        std::time::Duration::from_millis(3000),
    )
    .map_err(|e| format!("调用失败（{}）", e.0))?;
    let v: Json = serde_json::from_slice(&resp.body).unwrap_or_default();
    let code = v
        .get("code")
        .and_then(|c| c.as_i64())
        .unwrap_or(resp.status as i64);
    let message = v
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    if code != 0 {
        return Err(if message.is_empty() {
            format!("切换失败（HTTP {}）", resp.status)
        } else {
            message
        });
    }
    Ok(message)
}

/// `POST /api/selfUpgradeCheck`：立即执行一次自动升级检查（等同平台下发的「立即检查升级」指令；
/// 检查在后台线程执行，结果见「控制」页自动升级卡片与日志）。
fn self_upgrade_check(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let cfg = panel.manager.config();
    if !crate::self_upgrade::enabled(&cfg) {
        return json_error(400, "未配置自动升级源（AutoUpgradeUrl），无法检查");
    }
    // 注意：先 read 到本地再 move（trigger 接收 AgentConfig 所有权；检查在线程内完成）
    let started = crate::self_upgrade::trigger(cfg, true);
    if started {
        json_result(
            0,
            "已开始检查升级：结果见自动升级卡片（发现新版本将自动完成替换重启）",
            None,
        )
    } else {
        json_error(429, "已有检查正在进行，请稍候")
    }
}

/// `GET /api/dhdeployPanel`：探测本机 DHDeploy Agent（Rust）访问范围；
/// `POST /api/dhdeployPanel`：切换——`{"mode":"off|local|always"}` 面板访问；
/// `{"service":"remote|local"}` 服务访问（热重绑监听，外部可达性）。
///
/// 注：控制器动作表按名称去重（同名后注册覆盖先注册），故 GET/POST 合并为一个动作按方法分支。
fn dhdeploy_panel(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    if ctx.req.method.eq_ignore_ascii_case("POST") {
        let mut payload = serde_json::Map::new();
        if let Some(mode) = arg(ctx, "mode") {
            let mode = mode.trim().to_ascii_lowercase();
            if !dhdeploy_valid_mode(&mode) {
                return json_error(
                    400,
                    &format!("无效的面板访问模式：{mode}（可选 off / local / always）"),
                );
            }
            payload.insert("mode".to_string(), json!(mode));
        }
        if let Some(service) = arg(ctx, "service") {
            let service = service.trim().to_ascii_lowercase();
            if !dhdeploy_valid_service(&service) {
                return json_error(
                    400,
                    &format!("无效的服务访问范围：{service}（可选 remote / local）"),
                );
            }
            payload.insert("service".to_string(), json!(service));
        }
        if payload.is_empty() {
            return json_error(
                400,
                "缺少参数（mode = off|local|always；service = remote|local）",
            );
        }
        let message = match dhdeploy_post(&Json::Object(payload)) {
            Ok(message) => message,
            Err(e) => return json_error(500, &e),
        };
        // 切换后重探测（失败则仅回传消息）
        return match dhdeploy_probe() {
            Ok((mode, service)) => json_result(0, &message, Some(dhdeploy_state_json(&mode, &service))),
            Err(_) => json_result(0, &message, Some(json!({ "detected": true }))),
        };
    }
    match dhdeploy_probe() {
        Ok((mode, service)) => json_result(0, "", Some(dhdeploy_state_json(&mode, &service))),
        Err(e) => json_result(0, "", Some(json!({ "detected": false, "reason": e }))),
    }
}

/// 探测结果 JSON（双开关统一结构）。
fn dhdeploy_state_json(mode: &str, service: &str) -> Json {
    json!({
        "detected": true,
        "mode": mode,
        "modeText": dhdeploy_mode_text(mode),
        "service": service,
        "serviceText": dhdeploy_service_text(service),
    })
}

// ————— /star 动作 —————

/// 子服务列表。
/// `GET /star/sites`：站点与证书盘点（只读；本地诊断与平台「证书」页共用）。
fn sites_info(panel: &WebPanel, _ctx: &Ctx) -> ActionResult {
    let cfg = panel.manager.config();
    let base = panel.manager.base();
    let inv = crate::sites::inventory(&cfg, base);
    json_result(
        0,
        "",
        Some(json!({
            "inventory": inv,
            "whitelist": cfg.cert_managed_sites,
            "nginxDirs": cfg.cert_nginx_dirs,
            "nginxBin": cfg.cert_nginx_bin,
            "lastResult": crate::certdeploy::last_result(base),
        })),
    )
}

/// `POST /star/certDeploy`：本地面板直接演练/部署证书（不依赖平台）。
///
/// body 同 `certdeploy::DeployRequest`（certPem/keyPem/sites/action/dryRun…）；
/// 仍受本机白名单 `CertManagedSites` 约束（空 = 拒绝写入），默认演练。
fn cert_deploy(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let req: crate::certdeploy::DeployRequest = match serde_json::from_value(body) {
        Ok(r) => r,
        Err(e) => return json_error(400, &format!("请求格式错误：{e}")),
    };
    let base = panel.manager.base();
    let result = crate::certdeploy::deploy(&panel.manager.config(), base, &req);
    json_result(
        0,
        "",
        Some(serde_json::to_value(result).unwrap_or_default()),
    )
}

/// `POST /star/certConfig`：保存证书托管设置（白名单 / nginx 目录 / nginx 可执行文件）。
///
/// 只改这三个键（写盘后热生效），不影响其它配置；白名单为空 = 全部站点只读。
fn cert_config(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let managed = body
        .get("managedSites")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let dirs = body
        .get("nginxDirs")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let bin = body
        .get("nginxBin")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if managed.len() > 2000 || dirs.len() > 1000 || bin.len() > 300 {
        return json_error(400, "配置内容过长");
    }
    panel.manager.update_config(|cfg| {
        cfg.cert_managed_sites = managed.clone();
        cfg.cert_nginx_dirs = dirs.clone();
        cfg.cert_nginx_bin = bin.clone();
    });
    crate::sites::invalidate_cache();
    crate::util::log_format(
        "证书托管设置已保存（白名单：{}）",
        &[&if managed.is_empty() {
            "空（全部站点只读）".to_string()
        } else {
            managed.clone()
        }],
    );
    json_result(0, "证书托管设置已保存", None)
}

/// 从请求体读取 `sites` 数组（去空、去重空格）。
fn parse_site_list(body: &serde_json::Value) -> Vec<String> {
    body.get("sites")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// `POST /star/certAllow`：把指定站点追加进托管白名单（`CertManagedSites`）。
///
/// body：`{ "sites": ["nginx:/www/server/panel/vhost/nginx/a.conf#1", ...] }`
///
/// 用途：面板「站点盘点」勾选「允许自动部署」——省去手抄站点 key 的麻烦。
/// 只**追加**（去重、保留原条目），不覆盖其它站点；写入后立即热生效。
fn cert_allow(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let items = parse_site_list(&body);
    if items.is_empty() {
        return json_error(400, "未指定要加入白名单的站点");
    }
    if items.iter().any(|s| s.len() > 500) {
        return json_error(400, "站点标识过长");
    }

    let mut list: Vec<String> = panel
        .manager
        .config()
        .cert_managed_sites
        .split([',', ';', '\n'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let added = merge_whitelist(&mut list, &items);
    if added == 0 {
        return json_result(0, "该站点已在允许清单中", None);
    }
    let merged = list.join("; ");
    if merged.len() > 2000 {
        return json_error(400, "白名单过长（>2000 字符），请精简后再试");
    }
    panel.manager.update_config(|cfg| {
        cfg.cert_managed_sites = merged.clone();
    });
    crate::sites::invalidate_cache();
    crate::util::log_format(
        "已加入证书托管白名单：{}（当前共 {} 条）",
        &[&items.join(", "), &list.len().to_string()],
    );
    json_result(
        0,
        "已允许自动部署",
        Some(json!({ "whitelist": merged })),
    )
}

/// 把若干条目追加进白名单列表（去重，忽略大小写；返回新增条数）。
fn merge_whitelist(list: &mut Vec<String>, items: &[String]) -> usize {
    let mut added = 0usize;
    for it in items {
        let it = it.trim();
        if it.is_empty() {
            continue;
        }
        if list.iter().any(|x| x.eq_ignore_ascii_case(it)) {
            continue;
        }
        list.push(it.to_string());
        added += 1;
    }
    added
}

/// 从白名单列表移除指定条目（精确匹配、忽略大小写；返回移除条数）。
fn drop_whitelist(list: &mut Vec<String>, items: &[String]) -> usize {
    let before = list.len();
    list.retain(|x| !items.iter().any(|it| x.eq_ignore_ascii_case(it.trim())));
    before - list.len()
}

/// `POST /star/certDeny`：把站点从托管白名单移除（面板复选框「取消勾选」）。
///
/// body：`{ "sites": ["nginx:/path#1", ...] }`
///
/// 只移除**与站点 key 完全相同**的条目；若该站点是被通配符/目录规则（`*.example.com`、
/// 配置文件路径）带进来的，返回提示让用户去高级设置里改（避免误删别的站点规则）。
fn cert_deny(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let items = parse_site_list(&body);
    if items.is_empty() {
        return json_error(400, "未指定要移出白名单的站点");
    }
    let mut list: Vec<String> = panel
        .manager
        .config()
        .cert_managed_sites
        .split([',', ';', '\n'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let removed = drop_whitelist(&mut list, &items);
    if removed == 0 {
        return json_error(
            400,
            "该站点不是单独加入的（可能由域名通配符或配置文件规则托管），请在「高级」里修改那些规则",
        );
    }
    let merged = list.join("; ");
    panel.manager.update_config(|cfg| {
        cfg.cert_managed_sites = merged.clone();
    });
    crate::sites::invalidate_cache();
    crate::util::log_format(
        "已移出证书托管白名单：{}（剩余 {} 条）",
        &[&items.join(", "), &list.len().to_string()],
    );
    json_result(
        0,
        "已取消允许（以后不再碰该站点）",
        Some(json!({ "whitelist": merged })),
    )
}

fn services(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let list = panel.manager.list();
    let mut running = 0usize;
    let mut services = Vec::with_capacity(list.len());
    for (cfg, st) in &list {
        if st.running {
            running += 1;
        }
        // 运行中应用：CPU（占整机 %，按面板轮询间隔差分）与内存占用（面板“资源”列）
        let (cpu_rate, memory_mb) = if st.running && st.pid > 0 {
            (app_cpu_rate(st.pid), sys::memory_mb(st.pid))
        } else {
            (None, None)
        };
        services.push(json!({
            "Name": cfg.name,
            "FileName": cfg.file_name,
            "Arguments": cfg.arguments,
            "WorkingDirectory": cfg.working_directory,
            "Enable": cfg.enable,
            "Mode": pascal(&cfg.mode_text()),
            "MaxMemory": cfg.max_memory,
            "HealthCheck": cfg.health_check,
            "AllowMultiple": cfg.allow_multiple,
            "AutoStop": cfg.auto_stop,
            "ReloadOnChange": cfg.reload_on_change,
            "Environments": cfg.environments,
            "OomScoreAdjust": cfg.oom_score_adjust,
            "priority": "Normal",
            "UserName": cfg.user_name,
            // 资源占用（Rust 扩展字段；C# 面板反序列化忽略未知字段）
            "CpuRate": cpu_rate.map(|v| (v * 10.0).round() / 10.0),
            "MemoryMB": memory_mb,
            "Running": st.running,
            "ProcessId": st.pid,
            "ProcessName": st.process_name,
            "StartTime": st.start_time,
            // 健康探活（假死可见化）：off 尚未探活 / ok / warn（失败未达重启阈值）/ fail
            // 自动模式（未配置 HealthCheck 时按监听端口探测）同样会体现在这里
            "Health": if st.health_fails >= 3 {
                "fail"
            } else if st.health_fails > 0 {
                "warn"
            } else if st.health_ok_at > 0 {
                "ok"
            } else {
                "off"
            },
            "HealthFails": st.health_fails,
            "HealthError": st.health_error,
            "HealthOkAt": st.health_ok_at,
            "LastHeartbeat": st.last_heartbeat,
        }));
    }

    json_result(
        0,
        "",
        Some(json!({ "services": services, "total": list.len(), "running": running })),
    )
}

/// 子应用 CPU 占用（占整机 %，按面板轮询间隔差分；首次采样无基线返回 None，下一轮即出数）。
fn app_cpu_rate(pid: u32) -> Option<f64> {
    let total = sys::process_cpu_split(pid)?.0;
    let cores = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(1);
    let now = Instant::now();
    static APP_CPU_LAST: Mutex<Option<HashMap<u32, (Instant, f64)>>> = Mutex::new(None);
    let mut slot = APP_CPU_LAST.lock().expect("app cpu sample");
    let map = slot.get_or_insert_with(HashMap::new);
    // 清理长时间未刷新的基线（应用已退出/不再上报）
    map.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(600));
    let pct = map.get(&pid).map(|(t0, c0)| {
        dhrust::sys::monitor::process_cpu_percent(
            (total - c0).max(0.0),
            now.duration_since(*t0).as_secs_f64(),
            cores,
        )
    });
    map.insert(pid, (now, total));
    pct
}

/// 子服务操作类型。
#[derive(Clone, Copy)]
enum Op {
    /// 启动
    Start,
    /// 停止
    Stop,
    /// 重启
    Restart,
}

/// 子服务启停重启。
fn service_op(panel: &WebPanel, ctx: &Ctx, op: Op) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let name = arg(ctx, "serviceName").unwrap_or_default();
    if name.trim().is_empty() {
        return json_error(400, "服务名称不能为空");
    }

    let (code, message) = match op {
        Op::Start => match panel.manager.start_app(&name) {
            Ok(true) => (0, "服务启动成功".to_string()),
            Ok(false) => (0, "服务已在运行".to_string()),
            Err(e) if e.starts_with("服务不存在") => (1, "服务启动失败或服务不存在".to_string()),
            Err(e) => (1, format!("启动服务时发生错误: {e}")),
        },
        Op::Stop => match panel.manager.stop_app(&name, "Web面板调用停止") {
            Ok(true) => (0, "服务停止成功".to_string()),
            Ok(false) => (1, "服务停止失败".to_string()),
            Err(e) if e.starts_with("服务不存在") => (1, "服务停止失败或服务不存在".to_string()),
            Err(e) => (1, format!("停止服务时发生错误: {e}")),
        },
        Op::Restart => match panel.manager.restart_app(&name, "Web面板调用重启") {
            Ok(true) => (0, "服务重启成功".to_string()),
            Ok(false) => (1, "服务重启失败：启动服务失败".to_string()),
            Err(e) if e.starts_with("服务不存在") => (1, "服务不存在".to_string()),
            Err(e) => (1, format!("重启服务时发生错误: {e}")),
        },
    };

    json_result(code, &message, Some(json!({ "serviceName": name })))
}

/// 新增或更新子服务。
fn add_service(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let Some(body) = json_body(ctx) else {
        return json_error(400, "服务名称不能为空");
    };

    let name = field(&body, "name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        return json_error(400, "服务名称不能为空");
    }

    // 已有同名配置时在其基础上合并（保留表单未覆盖的字段，如 Debug/Overwrite）
    let existing = panel.manager.config().find_app(&name).cloned();
    let mut app = existing.unwrap_or_default();

    app.name = name.clone();
    if let Some(v) = field(&body, "fileName").and_then(|v| v.as_str()) {
        app.file_name = v.trim().to_string();
    }
    app.arguments = field(&body, "arguments")
        .and_then(|v| v.as_str())
        .map(|v| v.to_string());
    app.working_directory = field(&body, "workingDirectory")
        .and_then(|v| v.as_str())
        .map(|v| v.to_string());
    if let Some(v) = field(&body, "mode").and_then(|v| v.as_str()) {
        app.mode = v.trim().to_ascii_lowercase();
    }
    if let Some(v) = field(&body, "maxMemory").and_then(|v| v.as_u64()) {
        app.max_memory = v as u32;
    }
    app.health_check = field(&body, "healthCheck")
        .and_then(|v| v.as_str())
        .map(|v| v.to_string());
    app.environments = field(&body, "environments")
        .and_then(|v| v.as_str())
        .map(|v| v.to_string());
    if let Some(v) = field(&body, "enable").and_then(|v| v.as_bool()) {
        app.enable = v;
    }
    if let Some(v) = field(&body, "autoStop").and_then(|v| v.as_bool()) {
        app.auto_stop = v;
    }
    if let Some(v) = field(&body, "reloadOnChange").and_then(|v| v.as_bool()) {
        app.reload_on_change = v;
    }
    if let Some(v) = field(&body, "allowMultiple").and_then(|v| v.as_bool()) {
        app.allow_multiple = v;
    }

    panel.manager.upsert_app(app);

    json_result(
        0,
        &format!("服务 [{name}] 已添加/更新"),
        Some(json!({ "serviceName": name })),
    )
}

/// 应用包一键部署：`POST /star/appDeploy?fileName=<包名>&name=&arguments=&autoStart=1`。
///
/// 请求体即发行包内容（`.zip` / `.tar.gz`）。服务端自动解压、识别主程序、
/// 落到工作目录（`../apps/{名称}`）并按影子模式注册子服务（见 [`crate::apppkg`]），
/// 无需人工填写文件名/工作目录/部署模式。
fn app_deploy(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let package_name = arg(ctx, "fileName").unwrap_or_default();
    let name_hint = arg(ctx, "name").unwrap_or_default();
    let arguments = arg(ctx, "arguments").unwrap_or_default();
    let auto_start = arg(ctx, "autoStart")
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
        .unwrap_or(true);

    let name_opt = {
        let t = name_hint.trim();
        (!t.is_empty()).then_some(t)
    };
    let args_opt = {
        let t = arguments.trim();
        (!t.is_empty()).then_some(t)
    };

    match crate::apppkg::deploy_bytes(
        panel.manager.as_ref(),
        &package_name,
        ctx.req.body.as_ref(),
        name_opt,
        args_opt,
        auto_start,
    ) {
        Ok(d) => {
            let state = if d.started {
                "已启动".to_string()
            } else if d.updated {
                "已更新（未启动）".to_string()
            } else {
                "已安装（未启动）".to_string()
            };
            json_result(
                0,
                &format!("应用包部署完成：{} {state}", d.name),
                Some(json!({
                    "name": d.name,
                    "program": d.program.display().to_string(),
                    "workingDirectory": d.work_dir.display().to_string(),
                    "files": d.files,
                    "updated": d.updated,
                    "started": d.started,
                })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// 从本机目录安装子服务：`POST /star/appInstall`，JSON `{"dir","name?","program?","autoStart?"}`。
///
/// 用于「程序已经在机器上」的场景：星尘按目录识别主程序，把该目录作为工作目录注册
/// 子服务并**一律以影子模式运行**（程序副本在 `{目录}/../shadow/` 下跑，源文件可运行中
/// 覆盖升级）；主程序识别与注册逻辑与上传包安装共用 [`crate::apppkg::install_from_dir`]。
fn app_install(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(body) = json_body(ctx) else {
        return json_error(400, "请求体不是有效 JSON");
    };
    let dir = field(&body, "dir")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if dir.is_empty() {
        return json_error(400, "请填写程序目录");
    }
    let name = field(&body, "name")
        .and_then(|v| v.as_str())
        .map(|v| v.trim())
        .filter(|v| !v.is_empty());
    let program = field(&body, "program")
        .and_then(|v| v.as_str())
        .map(|v| v.trim())
        .filter(|v| !v.is_empty());
    let auto_start = field(&body, "autoStart")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let path = crate::util::resolve(panel.base(), &dir);
    match crate::apppkg::install_from_dir(panel.manager.as_ref(), &path, name, program, auto_start) {
        Ok(d) => {
            let state = if d.started {
                "已启动".to_string()
            } else if d.updated {
                "已更新（未启动）".to_string()
            } else {
                "已安装（未启动）".to_string()
            };
            json_result(
                0,
                &format!("从目录安装完成：{} {state}", d.name),
                Some(json!({
                    "name": d.name,
                    "program": d.program.display().to_string(),
                    "workingDirectory": d.work_dir.display().to_string(),
                    "mode": "shadow",
                    "updated": d.updated,
                    "started": d.started,
                })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// 扫描 C# 版星尘（迁移向导）：`GET /star/starAgentScan?dir=`.
///
/// 只读解析源配置，返回子服务清单与 C# 服务状态。未找到时仍返回 HTTP 200：
/// `data.found=false` + `message` 原因 + `data.candidates` 常见安装目录，
/// 前端据此提示“填路径 / 换一台机器”。
fn star_agent_scan(_panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let dir = arg(ctx, "dir").unwrap_or_default();
    let dir = dir.trim();
    let dir_opt = (!dir.is_empty()).then(|| PathBuf::from(dir));
    match crate::migrate::scan(dir_opt.as_deref()) {
        Ok(s) => json_result(
            0,
            "",
            Some(json!({
                "found": true,
                "dir": s.dir.display().to_string(),
                "configPath": s.config_path.display().to_string(),
                "serviceName": s.service_name,
                "serviceInstalled": s.service_installed,
                "serviceRunning": s.service_running,
                "localPort": s.local_port,
                "apps": s.apps.iter().map(|a| json!({
                    "name": a.name,
                    "fileName": a.file_name,
                    "arguments": a.arguments.clone().unwrap_or_default(),
                    "workingDirectory": a.working_directory.clone().unwrap_or_default(),
                    "mode": crate::deploy::DeployMode::parse(&a.mode).as_str(),
                    "enable": a.enable,
                })).collect::<Vec<_>>(),
                "warnings": s.warnings,
            })),
        ),
        Err(e) => json_result(
            0,
            &e,
            Some(json!({
                "found": false,
                "candidates": crate::migrate::candidates()
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>(),
            })),
        ),
    }
}

/// 执行 C# 星尘迁移：`POST /star/starAgentMigrate?dir=&names=&startApps=&stopApps=&stopService=&disableService=`。
///
/// `names` 为逗号分隔的服务名（空 = 全部）；其余开关默认全开（停 C# 子服务、停并禁用
/// C# 星尘服务、迁移后启动）。执行细节见 [`crate::migrate::migrate`]。
fn star_agent_migrate(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let dir = arg(ctx, "dir").unwrap_or_default();
    let dir = dir.trim().to_string();
    if dir.is_empty() {
        return json_error(400, "请填写 C# 版星尘安装目录");
    }
    let flag = |name: &str, def: bool| {
        arg(ctx, name)
            .map(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off" | ""
                )
            })
            .unwrap_or(def)
    };
    let only: Vec<String> = arg(ctx, "names")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let opts = crate::migrate::Options {
        dir: PathBuf::from(dir),
        stop_source_apps: flag("stopApps", true),
        stop_source_service: flag("stopService", true),
        disable_source_service: flag("disableService", true),
        start_apps: flag("startApps", true),
        only,
    };
    match crate::migrate::migrate(panel.manager.as_ref(), &opts) {
        Ok(r) => {
            let started = r.imported.iter().filter(|i| i.started).count();
            let msg = format!(
                "迁移完成：导入 {} 个子服务（启动 {}）；C# 服务停止={} 禁用={}",
                r.imported.len(),
                started,
                if r.source_service_stopped { "是" } else { "否" },
                if r.source_service_disabled { "是" } else { "否" }
            );
            json_result(
                0,
                &msg,
                Some(json!({
                    "dir": r.dir,
                    "serviceName": r.service_name,
                    "apps": r.imported.iter().map(|i| json!({
                        "name": i.name,
                        "fileName": i.file_name,
                        "workingDirectory": i.working_directory,
                        "mode": i.mode,
                        "enable": i.enable,
                        "started": i.started,
                        "note": i.note,
                    })).collect::<Vec<_>>(),
                    "sourceAppsStopped": r.source_apps_stopped,
                    "sourceServiceStopped": r.source_service_stopped,
                    "sourceServiceDisabled": r.source_service_disabled,
                    "sourceAgentProcessStopped": r.source_agent_process_stopped,
                    "warnings": r.warnings,
                })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// 删除子服务。
fn remove_service(panel: &WebPanel, ctx: &Ctx) -> ActionResult {    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let name = arg(ctx, "serviceName").unwrap_or_default();
    if name.trim().is_empty() {
        return json_error(400, "服务名称不能为空");
    }

    panel.manager.remove_app(&name);

    json_result(
        0,
        &format!("服务 [{name}] 已删除"),
        Some(json!({ "serviceName": name })),
    )
}

/// 星尘配置（分组展示）。
fn get_star_config(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let cfg = panel.manager.config();
    let groups = json!([
        {
            "group": "星尘连接",
            "items": [
                {
                    "name": "Server", "displayName": "服务端地址", "value": cfg.server,
                    "type": "String",
                    "description": "星尘服务端地址（当前版本尚未对接注册中心，保留字段）"
                }
            ]
        },
        {
            "group": "StarAgent 本地配置",
            "items": [
                {
                    "name": "LocalPort", "displayName": "本地端口(UDP)", "value": cfg.local_port,
                    "type": "Int32",
                    "description": "本地API通信端口（UDP），默认5501（与 C# 版 StarAgent 5500 错开）。与 Web 面板端口共用，UDP 用于本地 RPC，TCP 用于 Web 面板"
                },
                {
                    "name": "Project", "displayName": "项目名", "value": cfg.project,
                    "type": "String", "description": "新节点默认所要加入的项目"
                },
                {
                    "name": "StartupHook", "displayName": "启动挂钩", "value": cfg.startup_hook,
                    "type": "Boolean", "description": "拉起目标进程时对dotNet应用注入星尘监控钩子"
                },
                {
                    "name": "Delay", "displayName": "延迟时间(ms)", "value": cfg.delay,
                    "type": "Int32", "description": "重启进程或服务的延迟时间，默认3000ms"
                }
            ]
        }
    ]);

    json_result(0, "", Some(json!({ "groups": groups })))
}

/// 上传升级：请求体即新版本程序文件（原始二进制），校验后影子冒烟并原子替换，随后自动重启。
///
/// 体验对齐 1Panel：面板选文件上传即可，服务端完成"暂存 → 校验 → 影子自检 → 替换 → 退出重拉"，
/// 无需用户手动改名或停服。
fn upgrade(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let body = &ctx.req.body;
    // 上传上限（与 HTTP 服务器默认 body 上限一致）
    const MAX_SIZE: usize = 64 * 1024 * 1024;
    if body.len() < 1024 {
        return json_error(400, "升级文件过小或为空，请上传完整的可执行文件");
    }
    if body.len() > MAX_SIZE {
        return json_error(400, "升级文件过大（上限 64MB）");
    }
    let is_elf = body.starts_with(b"\x7FELF");
    let is_pe = body.starts_with(b"MZ");
    if !is_elf && !is_pe {
        return json_error(400, "文件格式校验失败：不是可执行程序（ELF/PE）");
    }

    let Ok(current) = std::env::current_exe() else {
        return json_error(500, "无法定位当前程序文件");
    };
    let exe = util::lexical_normalize(&current);
    let staged = PathBuf::from(format!("{}.new", exe.display()));
    if let Err(e) = std::fs::write(&staged, body.as_ref()) {
        return json_error(500, &format!("写入升级文件失败：{e}"));
    }

    match agent::apply_upgrade(&staged, &exe, 0) {
        Ok(()) => {
            util::log_info("Web 面板上传升级：影子自检通过，程序文件已替换");
            // 延迟 1 秒再移交新版本：确保本次 HTTP 响应先送达浏览器
            // （Unix 原地接管 / Windows 服务由 SCM 失败恢复拉起 / 其余助手兜底）
            let mgr = panel.manager.clone();
            let target = exe.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1000));
                agent::handoff_to_new_version(&target, &mgr);
            });
            json_result(
                0,
                "升级完成：影子自检通过，程序文件已替换，服务即将自动切换新版本",
                None,
            )
        }
        Err(e) => {
            // 失败清理暂存文件（错误原因已告知，避免残留文件触发周期性重试）
            let _ = std::fs::remove_file(&staged);
            json_error(500, &format!("升级失败（当前程序保持不变）：{e}"))
        }
    }
}

// ————— 程序升级：分片 + 断点续传（复用 `dhrust::upload`，纯文件系统、无解压依赖）—————
//
// 为什么分片：单次 POST 要把整包读进内存，且断网/刷新页面就得整包重传。
// 分片后服务端内存只有一片（前端 4MB/片），断点续传只需从「服务端已收字节」继续。
// 协议与文件管理分片上传同一套 `dhrust::upload`（临时分片 `.pek-upload-{id}.part` → 收齐原子落盘）：
//   GET  /api/upgradeStatus?id=会话                 → {received, max}（断点续传起点）
//   POST /api/upgradeChunk?id=&offset=&total=       → 请求体=本片字节 → {received,total,done}
//   POST /api/upgradeCommit                         → 校验 + 影子自检 + 替换 + 重启（只审计这一次）
//   POST /api/upgradeAbort?id=会话                  → 放弃并删除临时分片
// 会话 id 由前端按「文件名+大小+修改时间」确定性生成 → 刷新/断网后仍是同一会话，可续传。

/// 升级包大小上限（影子自检要完整跑一遍，超过这个体积基本都是选错文件）。
const UPGRADE_MAX_SIZE: u64 = 512 * 1024 * 1024;

/// 空闲分片保留时长（超过即清理，避免程序目录里堆积 `.part`）。
const UPGRADE_PART_IDLE_SECS: u64 = 24 * 3600;

/// 升级目标（程序自身路径、所在目录、暂存文件名 `{程序名}.new`）。
struct UpgradeTarget {
    /// 当前程序完整路径（最终替换目标 / 移交新版本用）
    exe: PathBuf,
    /// 程序所在目录（临时分片与暂存文件都放这里，保证同盘原子改名）
    dir: PathBuf,
    /// 暂存文件名（`{程序名}.new`，与单次上传口径一致）
    staged_name: String,
}

impl UpgradeTarget {
    /// 暂存文件完整路径。
    fn staged(&self) -> PathBuf {
        self.dir.join(&self.staged_name)
    }
}

/// 解析升级目标（定位失败时给出具体原因，便于运维判断是路径还是权限问题）。
fn upgrade_target() -> Result<UpgradeTarget, String> {
    let current = std::env::current_exe().map_err(|e| format!("无法定位当前程序文件：{e}"))?;
    let exe = util::lexical_normalize(&current);
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("无法定位程序所在目录：{}", exe.display()))?;
    let file_name = exe
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("当前程序文件名无法识别：{}", exe.display()))?
        .to_string();
    Ok(UpgradeTarget {
        exe,
        dir,
        staged_name: format!("{file_name}.new"),
    })
}

/// 分片上传/查询/放弃的鉴权（**不写审计**：每片审计一次会把审计表刷爆，
/// 提交（`upgradeCommit`）才经 [`guarded`] 审计一次；这里仍校验登录态与配置权限）。
fn upgrade_upload_auth(panel: &WebPanel, ctx: &Ctx) -> Option<ActionResult> {
    let Some(principal) = panel.principal(ctx) else {
        return Some(json_error(401, "Unauthorized"));
    };
    if !principal.allowed(PERM_CONFIG) {
        return Some(json_error(403, "没有权限执行该操作（需要「配置」权限）"));
    }
    None
}

/// 清理超时未续传的临时分片（只在查询状态时顺带做，低频 O(目录项数)，不新增周期任务）。
fn cleanup_stale_upgrade_parts(dir: &Path) {
    let now = std::time::SystemTime::now();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(dhrust::upload::UPLOAD_TMP_PREFIX) || !name.ends_with(".part") {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age.as_secs() > UPGRADE_PART_IDLE_SECS);
        if stale {
            let path = entry.path();
            match std::fs::remove_file(&path) {
                Ok(()) => util::log_format("清理超时空闲升级分片：{}", &[&path.display().to_string()]),
                Err(e) => util::log_error(&format!(
                    "清理超时空闲升级分片失败（{}）：{e}",
                    path.display()
                )),
            }
        }
    }
}

/// `GET /api/upgradeStatus?id=会话` → `{received, max}`：断点续传起点。
fn upgrade_status(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if let Some(r) = upgrade_upload_auth(panel, ctx) {
        return r;
    }
    let t = match upgrade_target() {
        Ok(v) => v,
        Err(e) => return json_error(500, &e),
    };
    cleanup_stale_upgrade_parts(&t.dir);
    match dhrust::upload::upload_received(&t.dir, &arg(ctx, "id").unwrap_or_default()) {
        Ok(received) => json_result(
            0,
            "",
            Some(json!({ "received": received, "max": UPGRADE_MAX_SIZE })),
        ),
        Err(e) => json_error(400, &e),
    }
}

/// `POST /api/upgradeChunk?id=会话&offset=&total=`：请求体 = 本片字节（前端 4MB/片）。
///
/// 返回 `{received,total,done}`；`done=true` 表示暂存文件 `{程序名}.new` 已原子落盘，
/// 随后调用 `/api/upgradeCommit` 才真正校验并替换（避免「传完即换」）。
fn upgrade_chunk(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if let Some(r) = upgrade_upload_auth(panel, ctx) {
        return r;
    }
    let t = match upgrade_target() {
        Ok(v) => v,
        Err(e) => return json_error(500, &e),
    };
    let id = arg(ctx, "id").unwrap_or_default();
    let offset = match crate::fileman::arg_u64(ctx, "offset") {
        Ok(v) => v,
        Err(e) => return json_error(400, &e),
    };
    let total = match crate::fileman::arg_u64(ctx, "total") {
        Ok(v) => v,
        Err(e) => return json_error(400, &e),
    };
    if total == 0 {
        return json_error(400, "升级文件为空（0 字节），请重新选择文件");
    }
    if total > UPGRADE_MAX_SIZE {
        return json_error(
            400,
            &format!("升级文件过大（上限 {} MB）", UPGRADE_MAX_SIZE / 1048576),
        );
    }
    // `overwrite=true`：目标就是本模块自己的暂存文件 `{程序名}.new`，重传覆盖是正常行为
    match dhrust::upload::upload_chunk(&t.dir, &t.staged_name, &id, offset, total, &ctx.req.body, true)
    {
        Ok(p) => json_result(
            0,
            if p.done { "分片已收齐" } else { "分片已接收" },
            Some(json!({
                "received": p.received,
                "total": p.total,
                "done": p.done,
            })),
        ),
        Err(e) => json_error(400, &e),
    }
}

/// `POST /api/upgradeAbort?id=会话`：放弃上传并删除临时分片（不删除已收齐的暂存文件）。
fn upgrade_abort(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if let Some(r) = upgrade_upload_auth(panel, ctx) {
        return r;
    }
    let t = match upgrade_target() {
        Ok(v) => v,
        Err(e) => return json_error(500, &e),
    };
    match dhrust::upload::upload_abort(&t.dir, &arg(ctx, "id").unwrap_or_default()) {
        Ok(()) => json_result(0, "已放弃上传", None),
        Err(e) => json_error(400, &e),
    }
}

/// `POST /api/upgradeCommit`：校验分片已收齐的暂存文件 → 影子自检 → 原子替换 → 自动重启。
///
/// 与单次上传 [`upgrade`] 的收尾完全一致，区别只是**不再把整包读进内存**：
/// 形态校验只读前 4 字节（ELF/PE 魔数），完整性由分片累加的总大小与 `dhrust::upload`
/// 的「offset 必须等于已收字节」共同保证，链路安全由 HTTPS 保证。
fn upgrade_commit(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let t = match upgrade_target() {
        Ok(v) => v,
        Err(e) => return json_error(500, &e),
    };
    let staged = t.staged();
    let md = match std::fs::metadata(&staged) {
        Ok(m) => m,
        Err(_) => {
            return json_error(
                400,
                "没有待提交的升级文件（分片未收齐、已清理或从未上传），请重新上传",
            );
        }
    };
    if !md.is_file() || md.len() == 0 {
        let _ = std::fs::remove_file(&staged);
        return json_error(400, "升级文件为空，请重新上传");
    }
    if md.len() > UPGRADE_MAX_SIZE {
        let _ = std::fs::remove_file(&staged);
        return json_error(
            400,
            &format!("升级文件过大（上限 {} MB）", UPGRADE_MAX_SIZE / 1048576),
        );
    }
    // 形态校验：只读前 4 字节（旧的单次上传路径是整包在内存里判断魔数）
    let mut head = [0u8; 4];
    {
        use std::io::Read;
        let opened = std::fs::File::open(&staged)
            .and_then(|mut f| f.read_exact(&mut head).map(|()| ()))
            .is_ok();
        if !opened {
            let _ = std::fs::remove_file(&staged);
            return json_error(400, "升级文件读取失败（不足 4 字节），请重新上传");
        }
    }
    if &head[..4] != b"\x7FELF" && &head[..2] != b"MZ" {
        let _ = std::fs::remove_file(&staged);
        return json_error(400, "文件格式校验失败：不是可执行程序（ELF/PE）");
    }

    match agent::apply_upgrade(&staged, &t.exe, 0) {
        Ok(()) => {
            util::log_format(
                "Web 面板分片升级：影子自检通过，程序文件已替换（{} 字节）",
                &[&md.len().to_string()],
            );
            // 延迟 1 秒再移交新版本：确保本次 HTTP 响应先送达浏览器
            let mgr = panel.manager.clone();
            let target = t.exe.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1000));
                agent::handoff_to_new_version(&target, &mgr);
            });
            json_result(
                0,
                "升级完成：影子自检通过，程序文件已替换，服务即将自动切换新版本",
                None,
            )
        }
        Err(e) => {
            // 失败清理暂存文件（原因已告知；避免残留触发周期性重试）
            let _ = std::fs::remove_file(&staged);
            json_error(500, &format!("升级失败（当前程序保持不变）：{e}"))
        }
    }
}

/// 更新星尘配置（安全白名单）。
fn update_star_config(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let Some(body) = json_body(ctx) else {
        return json_error(400, "没有需要更新的配置项");
    };
    let Some(object) = body.as_object() else {
        return json_error(400, "没有需要更新的配置项");
    };
    if object.is_empty() {
        return json_error(400, "没有需要更新的配置项");
    }

    let mut changed = false;
    panel.manager.update_config(|cfg| {
        for (name, value) in object {
            let ok = match name.to_ascii_lowercase().as_str() {
                "server" => set_string(value, |s| cfg.server = s),
                "project" => set_string(value, |s| cfg.project = s),
                "startuphook" => set_bool(value, |b| cfg.startup_hook = b),
                "localport" => set_port(value, |p| cfg.local_port = p),
                "delay" => set_u64(value, |v| cfg.delay = v),
                _ => false,
            };
            if ok {
                changed = true;
            }
        }
    });

    if !changed {
        return json_error(400, "没有需要更新的配置项");
    }

    util::log_info("Web 面板更新星尘配置");
    json_result(0, "配置已保存到: StarAgent.config", None)
}

/// 本机详细信息。
fn machine(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let _ = panel;
    let cpu_count = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(0);
    let cpu_rate = sampler::current().cpu_rate;
    let (mem_total, mem_avail) = sys::memory_info().unwrap_or((0, 0));
    let mem_used = mem_total.saturating_sub(mem_avail);
    let mem_rate = if mem_total > 0 {
        mem_used as f64 / mem_total as f64
    } else {
        0.0
    };

    let drives: Vec<Json> = sys::disks()
        .into_iter()
        .filter(|d| d.ready)
        .map(|d| {
            let used = d.total.saturating_sub(d.free);
            let rate = if d.total > 0 {
                used as f64 / d.total as f64
            } else {
                0.0
            };
            json!({
                "name": d.name,
                "label": d.label,
                "format": d.format,
                "totalSize": sys::format_gmk(d.total),
                "usedSize": sys::format_gmk(used),
                "freeSize": sys::format_gmk(d.free),
                "usedPercent": format!("{:.1}%", rate * 100.0),
                "totalMB": d.total / 1024 / 1024,
                "usedMB": used / 1024 / 1024,
                "freeMB": d.free / 1024 / 1024,
            })
        })
        .collect();

    let nics: Vec<Json> = sys::network_interfaces()
        .into_iter()
        .map(|n| {
            json!({
                "name": n.name,
                "description": n.description,
                "ip": n.ips.first().cloned().unwrap_or_default(),
                "mac": n.mac,
                "type": "",
                "speed": if n.speed_mbps > 0 { format!("{} Mbps", n.speed_mbps) } else { String::new() },
                "operationalStatus": if n.up { "Up" } else { "Down" },
                "bytesReceived": format_bytes(n.bytes_received),
                "bytesSent": format_bytes(n.bytes_sent),
            })
        })
        .collect();

    // 进程 Top：CPU 前 20 与内存前 20 取并集（前端可切换排序，
    // 避免只按单一口径取榜导致「CPU 高的看不到」或「内存高的看不到）。
    // 一次系统扫描出两个榜（不重复遍历进程表），只需要 Top N 的重字段与监听端口。
    let proc_items = sys::top_processes_union(20, 20);
    let processes: Vec<Json> = proc_items.iter().map(process_json).collect();

    let os = json!({
        "os": format!("{} {}", sys::os_description(), std::env::consts::ARCH),
        "platform": platform_name(),
        "hostName": sys::hostname(),
        "userName": sys::user_name(),
        "processorCount": cpu_count,
        "tickCount": sys::host_uptime_seconds(),
        "hostUptime": dhrust::sys::process::format_uptime(Duration::from_secs(sys::host_uptime_seconds())),
        "runtime": format!("Pek.RAgent v{}（Rust）", env!("CARGO_PKG_VERSION")),
        "processArch": arch_name(),
        "systemArch": arch_name(),
    });

    let cpu = json!({
        "cpuName": sys::cpu_model().unwrap_or_default(),
        "cpuCount": cpu_count,
        "cpuRate": cpu_rate.map(|v| (v * 10.0).round() / 100.0).unwrap_or(0.0),
        "cpuRatePercent": cpu_rate.map(|v| format!("{v:.1}%")).unwrap_or_default(),
    });

    let memory = json!({
        "totalMemory": sys::format_gmk(mem_total),
        "usedMemory": sys::format_gmk(mem_used),
        "availableMemory": sys::format_gmk(mem_avail),
        "memoryRate": (mem_rate * 10.0).round() / 10.0,
        "memoryRatePercent": format!("{:.1}%", mem_rate * 100.0),
        "totalMB": mem_total / 1024 / 1024,
        "usedMB": mem_used / 1024 / 1024,
        "availableMB": mem_avail / 1024 / 1024,
    });

    json_result(
        0,
        "",
        Some(json!({
            "os": os,
            "cpu": cpu,
            "memory": memory,
            "swap": crate::swap::status_json(),
            "drives": drives,
            "nics": nics,
            "processes": processes,
        })),
    )
}

/// 解释器宿主：这些进程的 exe 只是运行时，真正的应用在命令行参数里。
const INTERPRETER_HOSTS: &[&str] = &[
    "dotnet", "mono", "python", "python2", "python3", "node", "nodejs", "java", "php", "ruby",
    "perl", "pwsh", "powershell", "bash", "sh", "zsh", "deno", "bun",
];

/// 从命令行解析「真正被加载的应用」。返回 `(短名, 完整路径)`。
///
/// - `dotnet /www/site/App.dll` → (`App.dll`, `/www/site/App.dll`)；
/// - `python3 /opt/app/main.py` → (`main.py`, `/opt/app/main.py`)；
/// - 直接运行的程序 → 用 exe 路径；
/// - 相对路径按进程工作目录（cwd）补全，便于直接定位到部署目录。
fn app_target(command: &str, exe: &str, cwd: &str) -> (String, String) {
    let args = split_command(command);
    let host = args.first().cloned().unwrap_or_default();
    let host_name = base_name(&host).to_ascii_lowercase();
    let host_name = host_name.trim_end_matches(".exe");

    let is_interpreter = INTERPRETER_HOSTS.iter().any(|name| {
        host_name == *name || host_name.starts_with(&format!("{name}."))
    });
    if is_interpreter
        && let Some(script) = args
            .iter()
            .skip(1)
            .find(|arg| !arg.starts_with('-') && looks_like_app(arg))
        {
            let path = resolve_path(script, cwd);
            return (base_name(&path), path);
        }

    if exe.is_empty() {
        (base_name(&host), host)
    } else {
        (base_name(exe), exe.to_string())
    }
}

/// 命令行切分（支持双引号包裹的空格路径）。
fn split_command(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in command.chars() {
        match ch {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// 是否像「应用本体」（按扩展名判断，避免把 `--urls=http://...` 之类当应用）。
fn looks_like_app(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    [
        ".dll", ".exe", ".jar", ".py", ".js", ".mjs", ".php", ".sh", ".bin", ".cmd", ".bat",
        ".wasm",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// 取路径最后一段（兼容 `/` 与 `\`）。
fn base_name(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_string()
}

/// 相对路径按工作目录补全。
fn resolve_path(path: &str, cwd: &str) -> String {
    let absolute = path.starts_with('/')
        || path.starts_with('\\')
        || path.chars().nth(1) == Some(':');
    if absolute || cwd.trim().is_empty() {
        path.to_string()
    } else {
        let relative = path.trim_start_matches("./").trim_start_matches(".\\");
        format!("{}/{}", cwd.trim_end_matches('/'), relative)
    }
}

/// 进程条目 → 面板 JSON（本机详情与「进程」接口共用；口径对齐 htop / 云监控）。
fn process_json(p: &sys::ProcItem) -> Json {
    // IIS w3wp：exe 只是宿主，真正的站点在 applicationHost.config；
    // 能解析出应用池/站点时，显示站点名与物理路径（解析失败回退 exe 路径）。
    let iis = crate::iis::lookup(p.pid, &p.name, &p.user);
    let (mut app, mut app_path) = app_target(&p.command, &p.exe, &p.cwd);
    if let Some(worker) = &iis {
        let (site_app, site_path) = crate::iis::display(worker);
        if !site_app.is_empty() {
            app = site_app;
            app_path = site_path;
        }
    }
    let iis_sites: Vec<Json> = iis
        .as_ref()
        .map(|w| {
            w.sites
                .iter()
                .map(|s| {
                    json!({
                        "site": s.site.clone(),
                        "path": s.path.clone(),
                        "physicalPath": s.physical_path.clone(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "name": p.name,
        "pid": p.pid,
        "memoryMB": p.memory_mb,
        "cpuPercent": (p.cpu_percent * 10.0).round() / 10.0,
        "cpuTime": format!("{:.1}s", p.cpu_seconds),
        "threadCount": p.threads,
        "handleCount": p.handles,
        "user": p.user,
        "exe": p.exe,
        "command": p.command,
        "cwd": p.cwd,
        // 真正被宿主加载的应用（如 `dotnet /www/xxx/App.dll` 里的 App.dll；
        // IIS w3wp 则为站点名）
        "app": app,
        "appPath": app_path,
        "appPool": iis.as_ref().map(|w| w.app_pool.clone()).unwrap_or_default(),
        "iisSites": iis_sites,
        // 监听端口（TCP LISTEN）：直接看出这个进程对外提供哪些服务；
        // 与「未配置 HealthCheck 时自动探活」用的是同一份快照
        "ports": p.ports,
        "startTime": if p.start_time > 0 {
            Local
                .timestamp_opt(p.start_time, 0)
                .single()
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_default()
        } else {
            String::new()
        },
    })
}

/// 应用心跳（子服务调用：`POST /star/appHeartbeat?name=<应用名>`）。
///
/// 供「不监听端口、无 Web 界面」的应用证明自己还活着：配置 `HealthCheck=heartbeat`
/// （可加 `?within=秒`）后，RAgent 超时收不到心跳即判定假死并重启。
fn app_heartbeat(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let name = arg(ctx, "name").unwrap_or_default();
    if name.trim().is_empty() {
        return json_error(400, "缺少应用名");
    }
    if panel.manager.mark_heartbeat(name.trim()) {
        json_result(0, "ok", None)
    } else {
        json_error(404, "未找到应用")
    }
}

/// Top 进程列表。
fn get_process_list(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }

    let sort = arg(ctx, "sort").unwrap_or_else(|| "memory".to_string());
    let count = arg_i64(ctx, "count").unwrap_or(10).clamp(1, 300) as usize;
    let by_cpu = sort.eq_ignore_ascii_case("cpu");

    let processes: Vec<Json> = sys::top_processes(count, by_cpu)
        .iter()
        .map(process_json)
        .collect();

    let total = processes.len();
    json_result(0, "", Some(json!({ "processes": processes, "total": total })))
}

// ————— 主体信息 / 用户管理 / 操作日志 —————

/// 当前登录主体（前端据此渲染菜单与权限；登录后即取）。
fn me(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    let Some(principal) = panel.principal(ctx) else {
        return json_error(401, "Unauthorized");
    };
    let perms: Vec<&str> = if principal.is_admin {
        audit::ALL_PERMISSIONS.iter().map(|(k, _)| *k).collect()
    } else {
        principal.perms.iter().map(|s| s.as_str()).collect()
    };
    json_result(
        0,
        "",
        Some(json!({
            "user": principal.name,
            "isAdmin": principal.is_admin,
            "perms": perms,
            "permissions": audit::ALL_PERMISSIONS
                .iter()
                .map(|(k, n)| json!({ "key": k, "name": n }))
                .collect::<Vec<_>>(),
        })),
    )
}

/// 面板用户列表（含内置管理员虚拟条目与可选权限清单；仅内置管理员）。
fn user_list(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match audit::list_users_json(panel.base()) {
        Ok(mut data) => {
            // 内置管理员（配置文件凭据）以虚拟条目展示在首位：全部权限、不可删除、可改密码
            let cfg = panel.manager.config();
            let keys: Vec<&str> = audit::ALL_PERMISSIONS.iter().map(|(k, _)| *k).collect();
            let names: Vec<&str> = audit::ALL_PERMISSIONS.iter().map(|(_, n)| *n).collect();
            let admin = json!({
                "id": 0,
                "userName": cfg.web_user_name.trim(),
                "permissions": keys,
                "permissionNames": names,
                "enabled": true,
                "remark": "配置文件凭据",
                "isBuiltin": true,
            });
            if let Some(list) = data.get_mut("users").and_then(|v| v.as_array_mut()) {
                list.insert(0, admin);
            }
            // 本机屏蔽名单（不在 users 列表里；前端单独列出并允许解除）
            if let Some(obj) = data.as_object_mut() {
                obj.insert(
                    "blockedUsers".to_string(),
                    json!(crate::panel_users::blocked_list(panel.base())),
                );
            }
            json_result(0, "", Some(data))
        }
        Err(e) => json_error(500, &e),
    }
}

/// 保存面板用户（新增须密码；编辑密码留空 = 不变；仅内置管理员）。
fn user_save(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let password = body
        .get("password")
        .and_then(|v| v.as_str())
        .map(String::from);
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let remark = body
        .get("remark")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let permissions: Vec<String> = body
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let cfg = panel.manager.config();
    if name.eq_ignore_ascii_case(cfg.web_user_name.trim()) {
        // 内置管理员：可改用户名与/或密码（写入配置文件凭据；当前操作者即管理员本人）
        let new_name = body
            .get("newName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| name.clone());
        let pw = password
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from);
        let renamed = !new_name.eq_ignore_ascii_case(cfg.web_user_name.trim());
        if !renamed && pw.is_none() {
            return json_error(400, "未修改任何内容");
        }
        if renamed {
            match audit::find_user(panel.base(), &new_name) {
                Ok(Some(_)) => return json_error(400, "用户名已存在"),
                Ok(None) => {}
                Err(e) => return json_error(500, &e),
            }
        }
        let saved_name = new_name.clone();
        panel.manager.update_config(|cfg| {
            if renamed {
                cfg.web_user_name = saved_name.clone();
            }
            if let Some(p) = &pw {
                cfg.web_user_password = p.clone();
            }
        });
        if renamed {
            panel.rename_session(ctx, &new_name);
        }
        panel.revoke_other_sessions(ctx);
        util::log_info("Web 面板内置管理员凭据已更新（用户管理）");
        return json_result(0, "内置管理员已更新", None);
    }
    match audit::save_user(
        panel.base(),
        &name,
        password.as_deref(),
        &permissions,
        enabled,
        &remark,
    ) {
        Ok(()) => {
            // 权限/启用状态变更：该用户已有会话立即失效（下次登录取新快照）
            invalidate_user_cache();
            crate::panel_users::invalidate_summary();
            if panel
                .tokens
                .revoke_where(|p| !p.is_admin && p.name.eq_ignore_ascii_case(&name))
                > 0
            {
                panel.save_sessions();
            }
            util::log_format("面板用户已保存：{}", &[&name]);
            json_result(0, "已保存", None)
        }
        Err(e) => json_error(400, &e),
    }
}

/// 删除面板用户（仅内置管理员）。
fn user_delete(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let name = arg(ctx, "name").unwrap_or_default();
    if name.trim().is_empty() {
        return json_error(400, "缺少用户名");
    }
    let cfg = panel.manager.config();
    if name.trim().eq_ignore_ascii_case(cfg.web_user_name.trim()) {
        return json_error(400, "内置管理员不能删除");
    }
    match audit::delete_user(panel.base(), &name) {
        Ok(()) => {
            // 用户删除后其会话立即失效
            invalidate_user_cache();
            crate::panel_users::invalidate_summary();
            if panel
                .tokens
                .revoke_where(|p| !p.is_admin && p.name.eq_ignore_ascii_case(&name))
                > 0
            {
                panel.save_sessions();
            }
            util::log_format("面板用户已删除：{}", &[&name]);
            json_result(0, "已删除", None)
        }
        Err(e) => json_error(400, &e),
    }
}

/// 本机屏蔽/解除屏蔽面板用户（仅内置管理员）：
/// 屏蔽后该用户在**本机**不可登录（登录直接拒绝），平台下发/同步也会跳过它。
fn user_block(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        return json_error(400, "缺少用户名");
    }
    let blocked = body.get("blocked").and_then(|v| v.as_bool()).unwrap_or(true);
    let cfg = panel.manager.config();
    if name.eq_ignore_ascii_case(cfg.web_user_name.trim()) {
        return json_error(400, "内置管理员不能屏蔽");
    }
    match crate::panel_users::set_blocked(panel.base(), &name, blocked) {
        Ok(()) => {
            invalidate_user_cache();
            crate::panel_users::invalidate_summary();
            if blocked {
                // 屏蔽即删除本地记录，保证不可登录；同时吊销其已有会话
                if let Err(e) = audit::delete_user(panel.base(), &name)
                    && !e.contains("不存在")
                {
                    util::log_error(&format!("本机屏蔽 {}：删除本地用户记录失败：{e}", name));
                }
                if panel
                    .tokens
                    .revoke_where(|p| !p.is_admin && p.name.eq_ignore_ascii_case(&name))
                    > 0
                {
                    panel.save_sessions();
                }
            }
            util::log_format(
                "面板用户本机屏蔽：{} → {}",
                &[&name, if blocked { "屏蔽" } else { "解除" }],
            );
            json_result(
                0,
                if blocked {
                    "已在本机屏蔽该用户（本机不可登录，平台下发也跳过）"
                } else {
                    "已解除本机屏蔽（若为平台用户，下一次平台同步会重新下发）"
                },
                None,
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// 操作日志分页查询（审计页；`page/size/user/q/success` 筛选）。
fn audit_logs(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let page: usize = arg(ctx, "page")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1);
    let size: usize = arg(ctx, "size")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(50);
    let user = arg(ctx, "user").unwrap_or_default();
    let q = arg(ctx, "q").unwrap_or_default();
    let success = match arg(ctx, "success").unwrap_or_default().trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    match audit::query_logs(panel.base(), page, size, &user, &q, success) {
        Ok(data) => json_result(0, "", Some(data)),
        Err(e) => json_error(500, &e),
    }
}

// ————— 辅助 —————

/// 平台名（与 C# `Runtime.Windows/Linux/OSX` 输出一致）。
fn platform_name() -> &'static str {
    if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "Other"
    }
}

/// 架构名（对齐 .NET `Architecture` 枚举文本）。
fn arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "X64",
        "x86" => "X86",
        "aarch64" => "Arm64",
        "arm" => "Arm",
        other => other,
    }
}

/// 首字母大写（`shadow` → `Shadow`，对齐 C# 枚举文本）。
fn pascal(text: &str) -> String {
    match text.chars().next() {
        Some(first) => {
            let mut out = String::with_capacity(text.len());
            out.extend(first.to_uppercase());
            out.push_str(&text[first.len_utf8()..]);
            out
        }
        None => String::new(),
    }
}

/// 构建配置元数据项。
fn config_item(name: &str, display: &str, kind: &str, value: String, description: &str) -> Json {
    let value = match kind {
        "Int32" => value.parse::<i64>().map(Json::from).unwrap_or(Json::Null),
        "Boolean" => Json::from(value.eq_ignore_ascii_case("true")),
        _ => Json::from(value),
    };
    json!({
        "name": name,
        "displayName": display,
        "type": kind,
        "value": value,
        "description": description,
    })
}

/// 大小写不敏感地取 JSON 对象字段。
fn field<'a>(object: &'a Json, name: &str) -> Option<&'a Json> {
    object
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// JSON 值转字符串（兼容数字/布尔文本值）。
fn value_string(value: &Json) -> Option<String> {
    match value {
        Json::String(text) => Some(text.clone()),
        Json::Number(number) => Some(number.to_string()),
        Json::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// JSON 值转 u64（兼容字符串数字）。
fn value_u64(value: &Json) -> Option<u64> {
    match value {
        Json::Number(number) => number.as_u64(),
        Json::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// JSON 值转布尔（兼容字符串 `true/false`）。
fn value_bool(value: &Json) -> Option<bool> {
    match value {
        Json::Bool(flag) => Some(*flag),
        Json::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// 应用字符串配置项。
fn set_string(value: &Json, f: impl FnOnce(String)) -> bool {
    match value_string(value) {
        Some(text) => {
            f(text);
            true
        }
        None => false,
    }
}

/// 应用布尔配置项。
fn set_bool(value: &Json, f: impl FnOnce(bool)) -> bool {
    match value_bool(value) {
        Some(flag) => {
            f(flag);
            true
        }
        None => false,
    }
}

/// 应用 u64 配置项。
fn set_u64(value: &Json, f: impl FnOnce(u64)) -> bool {
    match value_u64(value) {
        Some(v) => {
            f(v);
            true
        }
        None => false,
    }
}

/// 应用端口配置项（1~65535）。
fn set_port(value: &Json, f: impl FnOnce(u16)) -> bool {
    match value_u64(value) {
        Some(v) if (1..=65535).contains(&v) => {
            f(v as u16);
            true
        }
        _ => false,
    }
}

/// 应用面板配置值（`/api/updateConfig` 白名单）。
fn apply_config_value(cfg: &mut AgentConfig, name: &str, value: &Json) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "webusername" => set_string(value, |s| cfg.web_user_name = s),
        "webauthlevel" => set_string(value, |s| cfg.web_auth_level = s),
        "trustforwardedfor" => set_bool(value, |b| cfg.trust_forwarded_for = b),
        // 面板 HTTPS：写入配置后需重启服务才切换监听协议
        "tls" => set_bool(value, |b| cfg.tls = b),
        "websessionhours" => match value_u64(value) {
            Some(v) if v <= 8760 => {
                cfg.web_session_hours = v as u32;
                true
            }
            _ => false,
        },
        "localport" => set_port(value, |p| cfg.local_port = p),
        "localonly" => set_bool(value, |b| cfg.local_only = b),
        "startwait" => set_u64(value, |v| cfg.start_wait = v),
        "maxfails" => match value_u64(value) {
            Some(v) if v <= i32::MAX as u64 => {
                cfg.max_fails = v as i32;
                true
            }
            _ => false,
        },
        "guardperiod" => set_u64(value, |v| cfg.guard_period = v),
        "sampleinterval" => set_u64(value, |v| cfg.sample_interval = v),
        "webtraffic" => set_bool(value, |b| cfg.web_traffic = b),
        "weblogs" => set_string(value, |s| cfg.web_logs = s),
        "porttraffic" => set_bool(value, |b| cfg.port_traffic = b),
        "porttrafficports" => set_string(value, |s| cfg.port_traffic_ports = s),
        "traffichistorydays" => match value_u64(value) {
            Some(v) if v <= crate::history::MAX_RETENTION_DAYS as u64 => {
                cfg.traffic_history_days = v as u32;
                true
            }
            _ => false,
        },
        "logcleanuppaths" => set_string(value, |s| cfg.log_cleanup_paths = s),
        // 插件源/自动升级/平台接入令牌属于安全项：不在线开放修改，
        // 只能由管理员编辑 Config/StarAgent.config（防误改/被改乱）。
        "aienabled" => set_bool(value, |b| cfg.ai_enabled = b),
        "aibaseurl" => set_string(value, |s| cfg.ai_base_url = s),
        "aimodel" => set_string(value, |s| cfg.ai_model = s),
        "aiapikey" => set_string(value, |s| cfg.ai_api_key = s),
        "terminalenabled" => set_bool(value, |b| cfg.terminal_enabled = b),
        "terminalcommandaudit" => set_bool(value, |b| cfg.terminal_command_audit = b),
        "terminaldangerpolicy" => set_string(value, |s| cfg.terminal_danger_policy = s),
        "terminalallowedcommands" => set_string(value, |s| cfg.terminal_allowed_commands = s),
        "debug" => set_bool(value, |b| cfg.debug = b),
        _ => false,
    }
}

/// 计划服务重启：分离进程延迟 2 秒后停止并启动系统服务。
///
/// 面板响应先返回；Windows 用 `sc stop/start`，Linux 用 `systemctl restart`。
/// 服务未安装（前台运行时）命令会失败但无影响（后台分离，静默）。
fn schedule_service_restart(cfg: &AgentConfig) {
    let name = cfg.service_name.clone();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;

        let script = format!(
            "ping -n 2 127.0.0.1 >nul & sc stop \"{name}\" & ping -n 3 127.0.0.1 >nul & sc start \"{name}\""
        );
        match std::process::Command::new("cmd")
            .args(["/c", &script])
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
        {
            Ok(_) => util::log_format("已安排服务重启（{}）", &[&name]),
            Err(e) => util::log_error(&format!("安排服务重启失败：{}", e)),
        }
    }

    #[cfg(not(windows))]
    {
        let script = format!("sleep 2; systemctl restart '{name}'");
        match std::process::Command::new("sh").args(["-c", &script]).spawn() {
            Ok(_) => util::log_format("已安排服务重启（{}）", &[&name]),
            Err(e) => util::log_error(&format!("安排服务重启失败：{}", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dhrust::net::http::HttpRequest;

    #[test]
    fn merge_whitelist_appends_and_dedupes() {
        let mut list: Vec<String> = vec![
            "nginx:/www/server/panel/vhost/nginx/a.conf#1".to_string(),
            "*.example.com".to_string(),
        ];
        let add = vec![
            "NGINX:/www/server/panel/vhost/nginx/a.conf#1".to_string(),
            "  nginx:/www/server/panel/vhost/nginx/zx.hlktech.com.conf#1  ".to_string(),
            String::new(),
        ];
        assert_eq!(merge_whitelist(&mut list, &add), 1);
        assert_eq!(list.len(), 3);
        assert_eq!(
            list[2],
            "nginx:/www/server/panel/vhost/nginx/zx.hlktech.com.conf#1"
        );
        // 重复调用不再增长（幂等）
        assert_eq!(merge_whitelist(&mut list, &add), 0);
        assert_eq!(list.len(), 3);
        // 取消勾选：精确移除，不误删通配符规则
        let drop_list = vec!["nginx:/www/server/panel/vhost/nginx/zx.hlktech.com.conf#1".to_string()];
        assert_eq!(drop_whitelist(&mut list, &drop_list), 1);
        assert_eq!(list.len(), 2);
        assert_eq!(drop_whitelist(&mut list, &drop_list), 0);
        assert_eq!(list[1], "*.example.com");
    }

    #[test]
    fn app_target_resolves_interpreter_hosts() {
        // dotnet 宿主的 exe 只是运行时，真正的应用在参数里
        assert_eq!(
            app_target(
                "dotnet /www/wwwroot/cloud.tdtbms.cn/HlkTechIoT.Web.dll",
                "/usr/share/dotnet/dotnet",
                "/www/wwwroot/cloud.tdtbms.cn"
            ),
            (
                "HlkTechIoT.Web.dll".to_string(),
                "/www/wwwroot/cloud.tdtbms.cn/HlkTechIoT.Web.dll".to_string()
            )
        );
        // 相对路径按工作目录补全
        assert_eq!(
            app_target("dotnet bin/App.dll", "/usr/share/dotnet/dotnet", "/opt/app"),
            ("App.dll".to_string(), "/opt/app/bin/App.dll".to_string())
        );
        // 选项参数不会被误当成应用
        assert_eq!(
            app_target(
                "dotnet run --urls=http://0.0.0.0:8080",
                "/usr/share/dotnet/dotnet",
                ""
            ),
            (
                "dotnet".to_string(),
                "/usr/share/dotnet/dotnet".to_string()
            )
        );
        // 非解释器：直接用 exe 路径
        assert_eq!(
            app_target("/usr/bin/htop", "/usr/bin/htop", ""),
            ("htop".to_string(), "/usr/bin/htop".to_string())
        );
    }

    #[test]
    fn dhdeploy_mode_helpers() {
        assert!(dhdeploy_valid_mode("local"));
        assert!(dhdeploy_valid_mode("always"));
        assert!(dhdeploy_valid_mode("off"));
        assert!(!dhdeploy_valid_mode("everyone"));
        assert!(!dhdeploy_valid_mode(""));
        assert_eq!(dhdeploy_mode_text("local"), "仅本机访问");
        assert_eq!(dhdeploy_mode_text("always"), "允许远程访问");
        assert_eq!(dhdeploy_mode_text("off"), "面板已关闭");
        assert!(dhdeploy_valid_service("remote"));
        assert!(dhdeploy_valid_service("local"));
        assert!(!dhdeploy_valid_service("off"));
        assert!(!dhdeploy_valid_service("everyone"));
        assert_eq!(dhdeploy_service_text("remote"), "允许远程访问");
        assert_eq!(dhdeploy_service_text("local"), "仅本机（已关闭远程）");
        assert_eq!(dhdeploy_service_text(""), "未知（旧版 Agent）");
    }

    /// 构造来自远程地址的测试上下文（默认配置下需令牌的场景）。
    fn context(method: &str, path: &str, body: &str, token: Option<&str>) -> Ctx {
        context_from("192.168.1.100:50000", method, path, body, token)
    }

    /// 构造指定来源地址的测试上下文。
    fn context_from(remote: &str, method: &str, path: &str, body: &str, token: Option<&str>) -> Ctx {
        let headers = match token {
            Some(token) => vec![("Authorization".to_string(), format!("Bearer {token}"))],
            None => Vec::new(),
        };
        Ctx::build(HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers,
            body: body.to_string().into(),
            remote_addr: Some(remote.to_string()),
        })
    }

    /// 构造二进制请求体的测试上下文（数据库还原上传用）。
    fn context_bytes(method: &str, path: &str, body: Vec<u8>, token: Option<&str>) -> Ctx {
        let headers = match token {
            Some(token) => vec![("Authorization".to_string(), format!("Bearer {token}"))],
            None => Vec::new(),
        };
        Ctx::build(HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers,
            body: body.into(),
            remote_addr: Some("192.168.1.100:50000".to_string()),
        })
    }

    /// 构建独立临时目录的面板。
    fn panel_with_default_password() -> (Arc<WebPanel>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ragent-panel-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = AgentConfig::default();
        let manager = AppManager::new(&dir, cfg);
        let waf = pek_rwaf::Waf::load_with_default(&dir, pek_rwaf::WafConfig::admin_api());
        let panel = WebPanel::new(manager, &dir, 5501, waf);
        (panel, dir)
    }

    /// 取出信封 JSON。
    fn body_json(action: ActionResult) -> Json {
        match action {
            ActionResult::Response(response) => {
                serde_json::from_slice(&response.body).expect("响应应为 JSON")
            }
            _ => panic!("应为响应"),
        }
    }

    /// 复现用户的「未知操作 [swapConfig]」：
    /// Controller 路由是 `/star/{action}`，路径段会被填进 `Ctx.params` 的 `action`，
    /// 业务参数必须用 `op`，否则会被路径值覆盖。
    #[test]
    fn swap_config_parses_op_even_when_route_param_action_exists() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // ① 真实路由环境：params 里已有 ("action","swapConfig")
        let mut ctx = context(
            "POST",
            "/star/swapConfig",
            r#"{"op":"create","sizeMB":256,"path":"/swapfile","persist":"1"}"#,
            Some(&token),
        );
        ctx.params
            .push(("action".to_string(), "swapConfig".to_string()));
        let message = body_json(swap_config(&panel, &ctx))["message"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(
            !message.starts_with("未知操作"),
            "op 未解析（被路由参数覆盖？）：{message}"
        );

        // ② 旧前端只发 action 的 JSON：直读 body 兜底也必须认
        let mut ctx = context(
            "POST",
            "/star/swapConfig",
            r#"{"action":"remove","path":"/swapfile"}"#,
            Some(&token),
        );
        ctx.params
            .push(("action".to_string(), "swapConfig".to_string()));
        let message = body_json(swap_config(&panel, &ctx))["message"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(
            !message.starts_with("未知操作"),
            "旧前端 action 兜底失效：{message}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_issues_token_and_rejects_wrong_password() {
        let (panel, dir) = panel_with_default_password();

        // 错误密码
        let bad = login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"admin","password":"x"}"#, None),
        );
        let bad = body_json(bad);
        assert_eq!(bad["code"], 401);
        assert_eq!(bad["message"], "Invalid credentials");

        // 正确密码
        let ok = login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"admin","password":"admin"}"#,
                None,
            ),
        );
        let ok = body_json(ok);
        assert_eq!(ok["code"], 0);
        let token = ok["data"]["token"].as_str().unwrap().to_string();
        assert!(!token.is_empty());

        // 令牌生效
        assert!(panel.validate_token(&token));
        let status = status(&panel, &context("GET", "/api/status", "", Some(&token)));
        let status = body_json(status);
        assert_eq!(status["code"], 0);
        assert_eq!(status["data"]["port"], 5501);
        assert_eq!(status["data"]["running"], true);

        // 注销后失效
        let _ = logout(&panel, &context("POST", "/api/logout", "", Some(&token)));
        assert!(!panel.validate_token(&token));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_survives_restart() {
        let (panel, dir) = panel_with_default_password();
        let ok = body_json(login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"admin","password":"admin"}"#,
                None,
            ),
        ));
        let token = ok["data"]["token"].as_str().unwrap().to_string();
        assert!(panel.sessions_file.is_some(), "默认应启用会话持久化");
        assert!(
            dir.join(SESSIONS_FILE).is_file(),
            "登录后应写出会话文件：{}",
            SESSIONS_FILE
        );

        // 模拟进程重启：同一目录重新创建面板，旧令牌仍应有效
        drop(panel);
        let manager = AppManager::new(&dir, AgentConfig::default());
        let waf = pek_rwaf::Waf::load_with_default(&dir, pek_rwaf::WafConfig::admin_api());
        let restarted = WebPanel::new(manager, &dir, 5501, waf);
        assert!(restarted.validate_token(&token), "重启后会话应恢复");
        let status = body_json(status(
            &restarted,
            &context("GET", "/api/status", "", Some(&token)),
        ));
        assert_eq!(status["code"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_challenge_never_sends_password() {
        let (panel, dir) = panel_with_default_password();
        let challenge = body_json(login_challenge(
            &panel,
            &context("GET", "/api/loginChallenge", r#"{"user":"admin"}"#, None),
        ));
        assert_eq!(challenge["code"], 0);
        let nonce = challenge["data"]["nonce"].as_str().unwrap().to_string();
        let salt = challenge["data"]["salt"].as_str().unwrap().to_string();
        assert_eq!(salt, BUILTIN_SALT);

        // 客户端口径：SHA-256(nonce : SHA-256(salt:password))
        let digest = dhrust::sign::salted_sha256_hex(&salt, "admin");
        let response = dhrust::sign::sha256_hex(format!("{nonce}:{digest}").as_bytes());
        let body = json!({ "user": "admin", "nonce": nonce, "response": response }).to_string();
        let ok = body_json(login(&panel, &context("POST", "/api/login", &body, None)));
        assert_eq!(ok["code"], 0);
        let token = ok["data"]["token"].as_str().unwrap().to_string();
        assert!(panel.validate_token(&token));

        // nonce 一次性：同一挑战重放必须失败
        let replay = body_json(login(&panel, &context("POST", "/api/login", &body, None)));
        assert_eq!(replay["code"], 401, "重放的挑战应被拒绝");

        // 错误密码算出的摘要同样失败（重新申请挑战，避免与上面的 nonce 消费混淆）
        let challenge2 = body_json(login_challenge(
            &panel,
            &context("GET", "/api/loginChallenge", r#"{"user":"admin"}"#, None),
        ));
        let nonce2 = challenge2["data"]["nonce"].as_str().unwrap().to_string();
        let wrong = dhrust::sign::sha256_hex(
            format!(
                "{nonce2}:{}",
                dhrust::sign::salted_sha256_hex(&salt, "bad-password")
            )
            .as_bytes(),
        );
        assert!(panel.verify_challenge("admin", &nonce2, &wrong).is_none());
        assert_ne!(digest, wrong);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn traffic_endpoints_require_auth() {
        let (panel, dir) = panel_with_default_password();

        // 未鉴权：拒绝
        let r = web_traffic(&panel, &context("GET", "/star/webTraffic", "", None));
        assert_eq!(body_json(r)["code"], 401);
        let r = port_traffic(&panel, &context("GET", "/star/portTraffic", "", None));
        assert_eq!(body_json(r)["code"], 401);
        let r = traffic_history(&panel, &context("GET", "/star/trafficHistory", "", None));
        assert_eq!(body_json(r)["code"], 401);

        // 鉴权后：返回快照信封（模块未启动时为占位数据，但结构完整）
        let ok = login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"admin","password":"admin"}"#, None),
        );
        let token = body_json(ok)["data"]["token"].as_str().unwrap().to_string();

        let j = body_json(web_traffic(
            &panel,
            &context("GET", "/star/webTraffic", "", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        assert!(j["data"].get("enabled").is_some());
        assert!(j["data"].get("sites").is_some());

        let j = body_json(port_traffic(
            &panel,
            &context("GET", "/star/portTraffic", "", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        assert!(j["data"].get("ports").is_some());
        assert!(j["data"].get("mode").is_some());

        let j = body_json(traffic_history(
            &panel,
            &context("GET", "/star/trafficHistory", "", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        assert!(j["data"].get("days").is_some());
        assert!(j["data"].get("retentionDays").is_some());

        // 释放 SQLite 连接后再删除临时目录（Windows 下打开的文件句柄会阻止删除）
        crate::history::drop_storage_for_test(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrade_rejects_invalid_payloads_and_keeps_program() {
        let (panel, dir) = panel_with_default_password();

        let ok = login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"admin","password":"admin"}"#, None),
        );
        let ok = body_json(ok);
        assert_eq!(ok["code"], 0);
        let token = ok["data"]["token"].as_str().unwrap().to_string();

        // 未鉴权：拒绝
        let r = upgrade(&panel, &context("POST", "/api/upgrade", "x", None));
        assert_eq!(body_json(r)["code"], 401);

        // 过小：拒绝
        let r = upgrade(&panel, &context("POST", "/api/upgrade", "tiny", Some(&token)));
        assert_eq!(body_json(r)["code"], 400);

        // 非可执行格式：拒绝
        let big = "x".repeat(4096);
        let r = upgrade(&panel, &context("POST", "/api/upgrade", &big, Some(&token)));
        let j = body_json(r);
        assert_eq!(j["code"], 400);
        assert!(j["message"].as_str().unwrap().contains("格式"));

        // 形态合法但无法运行（假 ELF）：影子自检拦截，不得替换当前程序
        let mut fake = vec![0x7Fu8, b'E', b'L', b'F'];
        fake.extend_from_slice(&[b'x'; 4096]);
        let fake = String::from_utf8_lossy(&fake).to_string();
        let r = upgrade(&panel, &context("POST", "/api/upgrade", &fake, Some(&token)));
        let j = body_json(r);
        assert_eq!(j["code"], 500);
        assert!(j["message"].as_str().unwrap().contains("升级失败"));

        // 升级失败不得残留暂存文件
        let staged = PathBuf::from(format!(
            "{}.new",
            util::lexical_normalize(&std::env::current_exe().unwrap()).display()
        ));
        assert!(!staged.exists(), "失败后应清理暂存文件");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 构造分片升级接口的测试上下文（参数走查询串，请求体是本片字节）。
    fn chunk_ctx(query: &str, body: &[u8], token: Option<&str>) -> Ctx {
        let headers = match token {
            Some(token) => vec![("Authorization".to_string(), format!("Bearer {token}"))],
            None => Vec::new(),
        };
        Ctx::build(HttpRequest {
            method: "POST".to_string(),
            path: "/api/upgradeChunk".to_string(),
            query: query.to_string(),
            headers,
            body: body.to_vec().into(),
            remote_addr: Some("192.168.1.100:50000".to_string()),
        })
    }

    /// 分片升级：状态 → 分片 → 位置校验 → 收齐 → 放弃（提交会替换测试进程自身，不在单测里做）。
    ///
    /// 覆盖断点续传的两个关键性质：① 续传起点来自服务端已收字节；② 乱序/重复分片被拒绝。
    #[test]
    fn upgrade_chunked_upload_resumes_and_rejects_bad_requests() {
        let (panel, dir) = panel_with_default_password();
        let token = body_json(login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"admin","password":"admin"}"#, None),
        ))["data"]["token"]
            .as_str()
            .unwrap()
            .to_string();
        let target = upgrade_target().expect("应能定位升级目标");
        let staged = target.staged();
        let _ = std::fs::remove_file(&staged); // 上次失败残留先清掉，避免误判
        let id = "abcdefgh1234";

        // 未鉴权：一律拒绝（分片接口不上审计，但鉴权与配置权限照旧校验）
        assert_eq!(
            body_json(upgrade_status(&panel, &chunk_ctx(&format!("id={id}"), b"", None)))["code"],
            401
        );
        assert_eq!(
            body_json(upgrade_chunk(&panel, &chunk_ctx(&format!("id={id}&offset=0&total=8"), b"ab", None)))["code"],
            401
        );

        // 空文件 / 超大 → 400（在写盘前就拒）
        let j = body_json(upgrade_chunk(
            &panel,
            &chunk_ctx(&format!("id={id}&offset=0&total=0"), b"ab", Some(&token)),
        ));
        assert_eq!(j["code"], 400);
        let j = body_json(upgrade_chunk(
            &panel,
            &chunk_ctx(
                &format!("id={id}&offset=0&total={}", UPGRADE_MAX_SIZE + 1),
                b"ab",
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 400);

        // 第一片：已收 4 字节，未完成
        let j = body_json(upgrade_chunk(
            &panel,
            &chunk_ctx(&format!("id={id}&offset=0&total=8"), b"abcd", Some(&token)),
        ));
        assert_eq!(j["code"], 0, "首片应被接收：{j}");
        assert_eq!(j["data"]["received"], 4);
        assert_eq!(j["data"]["done"], false);

        // 断点续传起点：服务端已收 4 字节
        let j = body_json(upgrade_status(
            &panel,
            &chunk_ctx(&format!("id={id}"), b"", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        assert_eq!(j["data"]["received"], 4);
        assert_eq!(j["data"]["max"], UPGRADE_MAX_SIZE);

        // 重复/乱序分片：offset 与服务端已收字节不符 → 400（防写出花文件）
        let j = body_json(upgrade_chunk(
            &panel,
            &chunk_ctx(&format!("id={id}&offset=0&total=8"), b"abcd", Some(&token)),
        ));
        assert_eq!(j["code"], 400);
        assert!(
            j["message"].as_str().unwrap_or("").contains("位置不匹配"),
            "应明确提示位置不匹配：{j}"
        );

        // 第二片（从续传起点继续）：收齐并原子落盘到暂存文件
        let j = body_json(upgrade_chunk(
            &panel,
            &chunk_ctx(&format!("id={id}&offset=4&total=8"), b"efgh", Some(&token)),
        ));
        assert_eq!(j["code"], 0, "末片应被接收：{j}");
        assert_eq!(j["data"]["done"], true);
        assert_eq!(
            std::fs::read(&staged).expect("暂存文件应已落盘"),
            b"abcdefgh",
            "分片应按 offset 顺序拼装"
        );
        // 临时分片已被合入，续传起点归零
        assert_eq!(
            body_json(upgrade_status(
                &panel,
                &chunk_ctx(&format!("id={id}"), b"", Some(&token))
            ))["data"]["received"],
            0
        );

        // 放弃上传：只删临时分片，不动已收齐的暂存文件（提交时才决定是否用它）
        let j = body_json(upgrade_abort(
            &panel,
            &chunk_ctx(&format!("id={id}"), b"", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        assert!(staged.exists(), "放弃上传不应删除已收齐的暂存文件");

        // 清理本次测试写入程序目录的暂存文件
        let _ = std::fs::remove_file(&staged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limiter_blocks_after_failures() {
        let (panel, dir) = panel_with_default_password();

        // 默认策略 5 次失败封禁（dhrust::net::login_guard）
        for _ in 0..5 {
            let result = login(
                &panel,
                &context("POST", "/api/login", r#"{"user":"admin","password":"bad"}"#, None),
            );
            assert_eq!(body_json(result)["code"], 401);
        }

        // 已达上限：即使密码正确也被拒绝
        let blocked = login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"admin","password":"admin"}"#,
                None,
            ),
        );
        assert_eq!(body_json(blocked)["code"], 429);

        // 成功记录会清除限流（模拟另一 IP + 同账号）
        let key = login_key("10.0.0.1", "admin");
        panel.logins.record_success(&key);
        assert!(!panel.logins.is_blocked(&key));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 本机屏蔽的用户：即使记录还在也不能登录（登录直接拒绝）；解除后可正常登录。
    #[test]
    fn blocked_user_cannot_login() {
        let (panel, dir) = panel_with_default_password();
        crate::audit::save_user(
            panel.base(),
            "blocked1",
            Some("pw12345"),
            &["logs".to_string()],
            true,
            "",
        )
        .unwrap();

        // 未屏蔽时可登录
        let ok = login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"blocked1","password":"pw12345"}"#,
                None,
            ),
        );
        assert_eq!(body_json(ok)["code"], 0);

        // 管理员经面板接口屏蔽
        let admin = panel.issue_token("admin", "admin").unwrap();
        let blocked = user_block(
            &panel,
            &context(
                "POST",
                "/star/userBlock",
                r#"{"name":"blocked1","blocked":true}"#,
                Some(&admin),
            ),
        );
        assert_eq!(body_json(blocked)["code"], 0);
        assert!(crate::panel_users::is_blocked(panel.base(), "blocked1"));

        // 登录被拒（401，不是限流 429）
        let denied = login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"blocked1","password":"pw12345"}"#,
                None,
            ),
        );
        assert_eq!(body_json(denied)["code"], 401);

        // 解除屏蔽后恢复（本地用户记录已被删，需要重新添加）
        let unblocked = user_block(
            &panel,
            &context(
                "POST",
                "/star/userBlock",
                r#"{"name":"blocked1","blocked":false}"#,
                Some(&admin),
            ),
        );
        assert_eq!(body_json(unblocked)["code"], 0);
        assert!(!crate::panel_users::is_blocked(panel.base(), "blocked1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 限流按「IP + 账号」隔离：同出口 IP 下别人的失败不得连带锁死其他账号（防 DoS 放大）。
    #[test]
    fn login_block_is_scoped_to_ip_and_account() {
        let (panel, dir) = panel_with_default_password();

        // 同一 IP 对 admin 连续失败 5 次 → 该 IP 的 admin 被锁
        for _ in 0..5 {
            let result = login(
                &panel,
                &context("POST", "/api/login", r#"{"user":"admin","password":"bad"}"#, None),
            );
            assert_eq!(body_json(result)["code"], 401);
        }
        let blocked = login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"admin","password":"admin"}"#, None),
        );
        assert_eq!(body_json(blocked)["code"], 429, "同 IP 同账号应被封禁");

        // 同 IP 的其他账号不受影响：凭据错是 401，而不是 429
        let other = login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"someone","password":"bad"}"#, None),
        );
        assert_eq!(body_json(other)["code"], 401, "同 IP 其他账号不应被连带封禁");

        // 其他 IP 的 admin 也不受影响
        let other_ip = login(
            &panel,
            &context_from(
                "192.168.1.200:50000",
                "POST",
                "/api/login",
                r#"{"user":"admin","password":"admin"}"#,
                None,
            ),
        );
        assert_eq!(body_json(other_ip)["code"], 0, "其他 IP 的同账号不应被连带封禁");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// IP 全局兜底：同一 IP 轮换账号扫库（50 次失败）后才整体封禁。
    #[test]
    fn login_ip_fallback_blocks_after_many_accounts() {
        let (panel, dir) = panel_with_default_password();

        for i in 0..50 {
            let body = format!(r#"{{"user":"nobody{i}","password":"bad"}}"#);
            let result = login(&panel, &context("POST", "/api/login", &body, None));
            assert_eq!(
                body_json(result)["code"],
                401,
                "第 {} 次失败不应提前封禁",
                i + 1
            );
        }
        let blocked = login(
            &panel,
            &context("POST", "/api/login", r#"{"user":"admin","password":"admin"}"#, None),
        );
        assert_eq!(body_json(blocked)["code"], 429, "同 IP 全局兜底应封禁");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unauthorized_endpoints_require_token() {
        let (panel, dir) = panel_with_default_password();

        let result = status(&panel, &context("GET", "/api/status", "", None));
        assert_eq!(body_json(result)["code"], 401);

        let result = services(&panel, &context("GET", "/star/services", "", None));
        assert_eq!(body_json(result)["code"], 401);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_time_validates_payload_and_auth() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 未登录：拒绝
        let result = sync_time(
            &panel,
            &context("POST", "/api/syncTime", r#"{"timeMs":946684800000}"#, None),
        );
        assert_eq!(body_json(result)["code"], 401);

        // 缺少 timeMs：400
        let result = sync_time(&panel, &context("POST", "/api/syncTime", "{}", Some(&token)));
        assert_eq!(body_json(result)["code"], 400);

        // 越界时间戳（1970 年）：400（校验先行，不会真正改时钟）
        let result = sync_time(
            &panel,
            &context("POST", "/api/syncTime", r#"{"timeMs":12345}"#, Some(&token)),
        );
        assert_eq!(body_json(result)["code"], 400);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 从目录安装端点：注册成功、固定影子模式、未认证被拒。
    #[test]
    fn install_from_dir_endpoint_registers_shadow_app() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let app_dir = dir.join("installed").join("demo-dir");
        std::fs::create_dir_all(&app_dir).unwrap();
        #[cfg(windows)]
        std::fs::write(app_dir.join("demo-dir.exe"), b"MZ\x90\x00").unwrap();
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = app_dir.join("demo-dir");
            std::fs::write(&p, b"\x7FELF\x02\x01\x01").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let body = format!(
            r#"{{"dir":{},"autoStart":false}}"#,
            serde_json::to_string(&app_dir.display().to_string()).unwrap()
        );

        // 未认证 → 401
        let result = app_install(&panel, &context("POST", "/star/appInstall", &body, None));
        assert_eq!(body_json(result)["code"], 401);

        let result = app_install(
            &panel,
            &context("POST", "/star/appInstall", &body, Some(&token)),
        );
        let json = body_json(result);
        assert_eq!(json["code"], 0, "安装应成功：{json}");
        assert_eq!(json["data"]["mode"], "shadow", "固定影子模式");
        let app = panel
            .manager
            .config()
            .find_app("demo-dir")
            .cloned()
            .expect("配置应已注册");
        assert_eq!(app.mode, "shadow");
        assert!(!app.enable, "autoStart=false 时不应启用");

        // 空目录参数 → 400
        let result = app_install(
            &panel,
            &context("POST", "/star/appInstall", r#"{"dir":""}"#, Some(&token)),
        );
        assert_eq!(body_json(result)["code"], 400);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn services_shape_matches_contract() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let result = services(&panel, &context("GET", "/star/services", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        let list = json["data"]["services"].as_array().unwrap();
        assert!(!list.is_empty());
        let first = &list[0];
        for key in [
            "Name",
            "FileName",
            "Enable",
            "Mode",
            "Running",
            "ProcessId",
            "ProcessName",
            "StartTime",
            "priority",
            "CpuRate",
            "MemoryMB",
        ] {
            assert!(first.get(key).is_some(), "缺少字段 {key}：{first}");
        }
        assert_eq!(json["data"]["total"], list.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_and_remove_service_persist_to_config() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 添加
        let body = r#"{"name":"demo","fileName":"demo.zip","mode":"Shadow","maxMemory":128,"enable":true}"#;
        let result = add_service(&panel, &context("POST", "/star/addService", body, Some(&token)));
        assert_eq!(body_json(result)["code"], 0);

        let cfg = panel.manager.config();
        let app = cfg.find_app("demo").expect("配置中应有 demo");
        assert_eq!(app.file_name, "demo.zip");
        assert_eq!(app.max_memory, 128);
        assert_eq!(app.mode, "shadow");
        assert!(app.enable);

        // 磁盘已落盘
        let path = crate::config::config_path(&dir);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"demo\""));

        // 删除
        let result = remove_service(
            &panel,
            &context("POST", "/star/removeService", r#"{"serviceName":"demo"}"#, Some(&token)),
        );
        assert_eq!(body_json(result)["code"], 0);
        assert!(panel.manager.config().find_app("demo").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensitive_store_config_is_not_online_editable() {
        let mut cfg = crate::config::AgentConfig::default();
        assert!(!apply_config_value(
            &mut cfg,
            "PluginStoreUrl",
            &json!("https://evil.example/catalog.json")
        ));
        assert!(!apply_config_value(
            &mut cfg,
            "PluginStorePubKey",
            &json!("deadbeef")
        ));
        assert!(!apply_config_value(
            &mut cfg,
            "AutoUpgradeUrl",
            &json!("https://evil.example/catalog.json")
        ));
        assert!(!apply_config_value(
            &mut cfg,
            "AutoUpgradeIntervalMinutes",
            &json!(10)
        ));
        assert!(!apply_config_value(
            &mut cfg,
            "AutoUpgradeToken",
            &json!("stolen")
        ));
    }

    #[test]
    fn update_config_and_change_password() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 更新配置（含非法值忽略）
        let body = r#"{"DelayFake":1,"MaxFails":30,"Debug":true}"#;
        let result = update_config(&panel, &context("POST", "/api/updateConfig", body, Some(&token)));
        assert_eq!(body_json(result)["code"], 0);
        let cfg = panel.manager.config();
        assert_eq!(cfg.max_fails, 30);
        assert!(cfg.debug);

        // 旧密码错误
        let result = change_password(
            &panel,
            &context(
                "POST",
                "/api/changePassword",
                r#"{"oldPassword":"bad","newPassword":"newpass"}"#,
                Some(&token),
            ),
        );
        assert_eq!(body_json(result)["code"], 403);

        // 修改成功并即时生效
        let result = change_password(
            &panel,
            &context(
                "POST",
                "/api/changePassword",
                r#"{"oldPassword":"admin","newPassword":"newpass"}"#,
                Some(&token),
            ),
        );
        assert_eq!(body_json(result)["code"], 0);
        assert!(panel.issue_token("admin", "newpass").is_some());
        assert!(panel.issue_token("admin", "admin").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn star_config_roundtrip() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let result = get_star_config(&panel, &context("GET", "/star/getStarConfig", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        let groups = json["data"]["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert!(groups[1]["items"].as_array().unwrap().len() >= 4);

        let body = r#"{"Delay":5000,"StartupHook":true,"UnknownField":1}"#;
        let result = update_star_config(
            &panel,
            &context("POST", "/star/updateStarConfig", body, Some(&token)),
        );
        assert_eq!(body_json(result)["code"], 0);
        let cfg = panel.manager.config();
        assert_eq!(cfg.delay, 5000);
        assert!(cfg.startup_hook);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logs_and_watchdog_endpoints() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 写入一个日志文件
        let log_dir = dir.join("Log");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("2025_01_02.log"), "line1\nline2\nline3\n").unwrap();

        let result = log_files(&panel, &context("GET", "/api/logFiles", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        assert_eq!(json["data"]["files"][0]["name"], "2025_01_02.log");

        let result = logs(&panel, &context("GET", "/api/logs", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        assert_eq!(json["data"]["count"], 3);
        assert_eq!(json["data"]["lines"][2], "line3");

        let result = watchdog(&panel, &context("GET", "/api/watchdog", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        assert_eq!(json["data"]["services"].as_array().unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn machine_and_health_endpoints() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let result = machine(&panel, &context("GET", "/star/machine", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        assert!(json["data"]["os"]["hostName"].is_string());
        assert!(json["data"]["memory"]["totalMB"].is_number());
        assert!(json["data"]["processes"].is_array());

        let result = health(&panel, &context("GET", "/api/health", "", Some(&token)));
        let json = body_json(result);
        assert_eq!(json["code"], 0);
        assert!(json["data"]["memoryMB"].is_number());
        assert!(json["data"]["gcCollections"]["gen0"].is_number());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_reports_host_wide_resources() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let json = body_json(status(&panel, &context("GET", "/api/status", "", Some(&token))));
        assert_eq!(json["code"], 0);
        let d = &json["data"];

        // 整机内存：已用/总量为合理正数
        let used = d["memoryUsedMB"].as_u64().unwrap_or(0);
        let total = d["memoryTotalMB"].as_u64().unwrap_or(0);
        assert!(total > 0, "应返回整机总内存");
        assert!(used > 0 && used <= total, "整机已用内存应介于 0 与总量之间：{used}/{total}");

        // 服务器本地时间（含时区；供顶部机器概览展示）
        let lt = d["localTime"].as_str().unwrap_or_default();
        assert!(
            lt.contains('-') && lt.contains(':'),
            "应返回服务器本地时间：{lt}"
        );

        // 磁盘列表：数组，每项总量为正、已用不超过总量、名称非空
        let disks = d["disks"].as_array().expect("应返回磁盘数组");
        for disk in disks {
            let used = disk["usedMB"].as_u64().unwrap_or(0);
            let total = disk["totalMB"].as_u64().unwrap_or(0);
            assert!(total > 0, "磁盘总量应为正：{disk}");
            assert!(used <= total, "磁盘已用不应超过总量：{disk}");
            assert!(!disk["name"].as_str().unwrap_or_default().is_empty());
        }

        // 平台负载：Linux 有值，Windows 为 null
        #[cfg(target_os = "linux")]
        assert!(d["load1"].as_f64().is_some(), "Linux 应返回负载");
        #[cfg(not(target_os = "linux"))]
        assert!(d["load1"].is_null(), "非 Linux 平台负载应为 null");

        // 趋势图数据：数值速率与累计量齐备
        assert!(d["uplinkBps"].is_number() && d["downlinkBps"].is_number());
        assert!(d["netTxBytes"].as_u64().unwrap_or(0) > 0, "应返回累计发送字节");
        assert!(d["netRxBytes"].as_u64().unwrap_or(0) > 0, "应返回累计接收字节");
        assert!(d["diskReadBytes"].as_u64().is_some() && d["diskWriteBytes"].as_u64().is_some());
        assert!(d["diskLatencyMs"].is_number(), "应返回 IO 延迟数值");

        // health 已合并进 status（面板每 3 秒刷新只需一次请求）
        assert!(d["health"]["memoryMB"].is_number(), "status 应内嵌 health 指标");
        assert!(d["health"]["threadCount"].is_number());
        assert!(d["health"]["gcCollections"]["gen0"].is_number());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_flags_default_password_for_banner() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 默认配置 admin/admin 且 LocalOnly=false：应提示修改默认密码
        let json = body_json(status(&panel, &context("GET", "/api/status", "", Some(&token))));
        let d = &json["data"];
        assert_eq!(d["defaultPassword"], true, "默认凭据应触发横幅提示");
        assert_eq!(d["remoteAccess"], true, "默认配置允许远程访问");
        assert!(uses_default_credentials(&AgentConfig::default()));

        // 修改密码后提示消失（已签发令牌仍有效）
        panel
            .manager
            .update_config(|cfg| cfg.web_user_password = "secret".to_string());
        let json = body_json(status(&panel, &context("GET", "/api/status", "", Some(&token))));
        assert_eq!(json["data"]["defaultPassword"], false, "改密后不应再提示");
        assert!(!uses_default_credentials(&panel.manager.config()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_ip_strips_port() {
        let ctx = context_from("127.0.0.1:50000", "GET", "/", "", None);
        assert_eq!(client_ip(&ctx), "127.0.0.1");
    }

    /// 数据库管理端点：只读闸门、查询、备份与还原全链路。
    #[test]
    fn db_admin_endpoints_query_backup_restore() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 只读闸门：写语句拒绝
        let r = db_query(
            &panel,
            &context(
                "POST",
                "/star/dbQuery",
                r#"{"sql":"DELETE FROM x"}"#,
                Some(&token),
            ),
        );
        assert_eq!(body_json(r)["code"], 400);

        // 查询（含列名与值）
        let r = db_query(
            &panel,
            &context(
                "POST",
                "/star/dbQuery",
                r#"{"sql":"SELECT 1 AS a"}"#,
                Some(&token),
            ),
        );
        let j = body_json(r);
        assert_eq!(j["code"], 0);
        assert_eq!(j["data"]["columns"][0], "a");
        assert_eq!(j["data"]["rows"][0][0], 1);

        // 概况（流量 2 张 + 面板用户 + 操作审计）
        let j = body_json(db_info(
            &panel,
            &context("GET", "/star/dbInfo", "", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        assert_eq!(j["data"]["provider"], "SQLite");
        assert_eq!(j["data"]["tables"].as_array().map(|a| a.len()), Some(4));

        // 备份下载
        let r = db_backup(&panel, &context("GET", "/star/dbBackup", "", Some(&token)));
        let bytes = match r {
            ActionResult::Response(resp) => resp.body,
            _ => panic!("应为二进制响应"),
        };
        assert!(bytes.starts_with(b"PK"));

        // 还原（上传备份包；空库往返）
        let r = db_restore(
            &panel,
            &context_bytes("POST", "/star/dbRestore", bytes.to_vec(), Some(&token)),
        );
        let j = body_json(r);
        assert_eq!(j["code"], 0, "还原应成功：{j}");
        assert_eq!(j["data"]["rows"]["Agent_WebTrafficDaily"], 0);

        // 非法包（非 zip 内容）被拒
        let r = db_restore(
            &panel,
            &context_bytes("POST", "/star/dbRestore", vec![0u8; 600], Some(&token)),
        );
        assert_eq!(body_json(r)["code"], 400);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 服务器端备份档案端点：创建 / 列表 / 下载 / 还原 / 删除。
    #[test]
    fn db_backup_files_endpoints() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 创建
        let j = body_json(db_create_backup(
            &panel,
            &context("POST", "/star/dbCreateBackup", "{}", Some(&token)),
        ));
        assert_eq!(j["code"], 0, "创建备份应成功：{j}");
        let name = j["data"]["name"].as_str().unwrap().to_string();
        assert!(name.ends_with(".zip"), "备份名：{name}");

        // 列表
        let j = body_json(db_list_backups(
            &panel,
            &context("GET", "/star/dbListBackups", "", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        let items = j["data"]["items"].as_array().unwrap();
        assert!(items
            .iter()
            .any(|it| it["name"].as_str() == Some(name.as_str())));

        // 下载（query 参数）
        let headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
        let ctx = Ctx::build(HttpRequest {
            method: "GET".to_string(),
            path: "/star/dbDownloadBackup".to_string(),
            query: format!("name={name}"),
            headers: headers.clone(),
            body: Vec::new().into(),
            remote_addr: Some("192.168.1.100:50000".to_string()),
        });
        match db_download_backup(&panel, &ctx) {
            ActionResult::Response(resp) => assert!(resp.body.starts_with(b"PK")),
            _ => panic!("应为二进制响应"),
        }

        // 非法名称被拒
        let ctx = Ctx::build(HttpRequest {
            method: "GET".to_string(),
            path: "/star/dbDownloadBackup".to_string(),
            query: "name=evil.txt".to_string(),
            headers,
            body: Vec::new().into(),
            remote_addr: Some("192.168.1.100:50000".to_string()),
        });
        assert_eq!(body_json(db_download_backup(&panel, &ctx))["code"], 400);

        // 从档案还原
        let j = body_json(db_restore_backup(
            &panel,
            &context(
                "POST",
                "/star/dbRestoreBackup",
                &format!(r#"{{"name":"{name}"}}"#),
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 0, "还原应成功：{j}");
        assert_eq!(j["data"]["rows"]["Agent_WebTrafficDaily"], 0);

        // 删除
        let j = body_json(db_delete_backup(
            &panel,
            &context(
                "POST",
                "/star/dbDeleteBackup",
                &format!(r#"{{"name":"{name}"}}"#),
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 0);
        let j = body_json(db_list_backups(
            &panel,
            &context("GET", "/star/dbListBackups", "", Some(&token)),
        ));
        assert!(j["data"]["items"].as_array().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_level_local_only_allows_loopback_and_requires_token_remotely() {
        let (panel, dir) = panel_with_default_password();

        // 默认 LocalOnly：本机回环地址（含 127.0.0.0/8 与 IPv6 形式）无令牌放行
        for ip in [
            "127.0.0.1:50000",
            "127.0.0.53:50000",
            "[::1]:50000",
            "[::ffff:127.0.0.1]:50000",
        ] {
            let result = status(&panel, &context_from(ip, "GET", "/api/status", "", None));
            assert_eq!(body_json(result)["code"], 0, "本机地址应免鉴权：{ip}");
        }

        // 远程无令牌：拒绝
        let result = status(
            &panel,
            &context_from("192.168.1.100:50000", "GET", "/api/status", "", None),
        );
        assert_eq!(body_json(result)["code"], 401);

        // 远程持有效令牌：放行
        let token = panel.issue_token("admin", "admin").unwrap();
        let result = status(
            &panel,
            &context_from("192.168.1.100:50000", "GET", "/api/status", "", Some(&token)),
        );
        assert_eq!(body_json(result)["code"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_level_full_requires_token_even_on_loopback() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let result = update_config(
            &panel,
            &context(
                "POST",
                "/api/updateConfig",
                r#"{"WebAuthLevel":"Full"}"#,
                Some(&token),
            ),
        );
        assert_eq!(body_json(result)["code"], 0);

        // 本机无令牌：拒绝；持令牌：放行
        let result = status(
            &panel,
            &context_from("127.0.0.1:50000", "GET", "/api/status", "", None),
        );
        assert_eq!(body_json(result)["code"], 401);
        let result = status(
            &panel,
            &context_from("127.0.0.1:50000", "GET", "/api/status", "", Some(&token)),
        );
        assert_eq!(body_json(result)["code"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_level_none_allows_remote_without_token() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        let result = update_config(
            &panel,
            &context(
                "POST",
                "/api/updateConfig",
                r#"{"WebAuthLevel":"none"}"#,
                Some(&token),
            ),
        );
        assert_eq!(body_json(result)["code"], 0);

        let result = status(
            &panel,
            &context_from("192.168.1.100:50000", "GET", "/api/status", "", None),
        );
        assert_eq!(body_json(result)["code"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_level_parse_matches_csharp_fallback() {
        assert_eq!(AuthLevel::parse("none"), AuthLevel::None);
        assert_eq!(AuthLevel::parse("None"), AuthLevel::None);
        assert_eq!(AuthLevel::parse(" FULL "), AuthLevel::Full);
        assert_eq!(AuthLevel::parse("localonly"), AuthLevel::LocalOnly);
        assert_eq!(AuthLevel::parse(""), AuthLevel::LocalOnly);
        assert_eq!(AuthLevel::parse("unknown"), AuthLevel::LocalOnly);
    }

    #[test]
    fn builtin_admin_listed_and_password_managed_via_user_save() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();

        // 用户列表：内置管理员虚拟条目在首位（全部权限、不可删除）
        let j = body_json(user_list(
            &panel,
            &context("GET", "/star/userList", "", Some(&token)),
        ));
        assert_eq!(j["code"], 0);
        let users = j["data"]["users"].as_array().unwrap();
        assert!(!users.is_empty());
        assert_eq!(users[0]["userName"], "admin");
        assert_eq!(users[0]["isBuiltin"], true);
        assert_eq!(
            users[0]["permissionNames"].as_array().unwrap().len(),
            crate::audit::ALL_PERMISSIONS.len(),
            "内置管理员应拥有全部菜单权限（含新增的证书页）"
        );

        // 删除内置管理员被拒
        let j = body_json(user_delete(
            &panel,
            &context(
                "POST",
                "/star/userDelete",
                r#"{"name":"admin"}"#,
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 400);

        // 通过 userSave 修改内置管理员密码（写入配置文件凭据）
        let j = body_json(user_save(
            &panel,
            &context(
                "POST",
                "/star/userSave",
                r#"{"name":"admin","password":"newpw"}"#,
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 0, "{j}");
        assert!(panel.issue_token("admin", "newpw").is_some());
        assert!(panel.issue_token("admin", "admin").is_none());

        // 无密码且未改名 → 400
        let j = body_json(user_save(
            &panel,
            &context("POST", "/star/userSave", r#"{"name":"admin"}"#, Some(&token)),
        ));
        assert_eq!(j["code"], 400);

        // 改名冲突（与数据库用户重名）→ 400
        audit::save_user(&dir, "taken", Some("tk123"), &[], true, "").unwrap();
        let j = body_json(user_save(
            &panel,
            &context(
                "POST",
                "/star/userSave",
                r#"{"name":"admin","newName":"taken"}"#,
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 400);

        // 改名（不动密码）：admin → boss 立即生效；当前会话主体同步更名
        let j = body_json(user_save(
            &panel,
            &context(
                "POST",
                "/star/userSave",
                r#"{"name":"admin","newName":"boss"}"#,
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 0, "{j}");
        assert!(panel.issue_token("boss", "newpw").is_some());
        assert!(panel.issue_token("admin", "newpw").is_none());
        let j = body_json(user_list(
            &panel,
            &context("GET", "/star/userList", "", Some(&token)),
        ));
        assert_eq!(j["data"]["users"][0]["userName"], "boss");
        let m = body_json(me(&panel, &context("GET", "/api/me", "", Some(&token))));
        assert_eq!(m["data"]["user"], "boss");
        // 改名后删除仍被拒（虚拟条目）
        let j = body_json(user_delete(
            &panel,
            &context(
                "POST",
                "/star/userDelete",
                r#"{"name":"boss"}"#,
                Some(&token),
            ),
        ));
        assert_eq!(j["code"], 400);

        crate::history::drop_storage_for_test(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_bytes_matches_csharp_starapi() {
        // 对齐 C# StarApi.FormatBytes：B/KB/MB/GB，1024 进制
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn login_writes_audit_and_me_reports_permissions() {
        let (panel, dir) = panel_with_default_password();
        audit::save_user(
            &dir,
            "viewer",
            Some("vw123"),
            &["traffic".into(), "dashboard".into()],
            true,
            "只读用户",
        )
        .unwrap();

        // 表用户登录成功
        let r = body_json(login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"viewer","password":"vw123"}"#,
                None,
            ),
        ));
        assert_eq!(r["code"], 0);
        let token = r["data"]["token"].as_str().unwrap().to_string();

        // /api/me 返回其权限（顺序按权限清单归一化）
        let m = body_json(me(&panel, &context("GET", "/api/me", "", Some(&token))));
        assert_eq!(m["code"], 0);
        assert_eq!(m["data"]["user"], "viewer");
        assert_eq!(m["data"]["isAdmin"], false);
        assert_eq!(m["data"]["perms"], json!(["dashboard", "traffic"]));

        // 成功登录已写审计
        let logs = audit::query_logs(&dir, 1, 50, "viewer", "", None).unwrap();
        assert_eq!(logs["total"], 1);
        assert_eq!(logs["items"][0]["action"], "login");
        assert_eq!(logs["items"][0]["success"], true);

        // 失败登录同样写审计
        let _ = login(
            &panel,
            &context(
                "POST",
                "/api/login",
                r#"{"user":"viewer","password":"bad"}"#,
                None,
            ),
        );
        let logs = audit::query_logs(&dir, 1, 50, "viewer", "", None).unwrap();
        assert_eq!(logs["total"], 2);

        crate::history::drop_storage_for_test(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guarded_enforces_permissions_and_audits_changes() {
        let (panel, dir) = panel_with_default_password();
        audit::save_user(&dir, "op1", Some("pw1"), &["fileman".into()], true, "").unwrap();
        let token = panel.issue_token("op1", "pw1").unwrap();

        // 有权限的动作：放行且写入审计
        let file_act = guarded(panel.clone(), PERM_FILEMAN, |_, _| json_result(0, "ok", None));
        let r = body_json(file_act(&context(
            "POST",
            "/star/fileDelete",
            r#"{"paths":["x"]}"#,
            Some(&token),
        )));
        assert_eq!(r["code"], 0);
        let logs = audit::query_logs(&dir, 1, 50, "op1", "", None).unwrap();
        assert_eq!(logs["total"], 1);
        assert_eq!(logs["items"][0]["action"], "fileDelete");
        assert_eq!(logs["items"][0]["success"], true);

        // 无权限的动作：403 且记为失败
        let db_act = guarded(panel.clone(), PERM_DATABASE, |_, _| json_result(0, "ok", None));
        let r = body_json(db_act(&context("POST", "/star/dbQuery", "", Some(&token))));
        assert_eq!(r["code"], 403);
        let denied = audit::query_logs(&dir, 1, 50, "op1", "dbQuery", Some(false)).unwrap();
        assert_eq!(denied["total"], 1);

        // 内置管理员全放行（先改掉出厂默认口令：首登强制改密会拦下其它动作）
        panel
            .manager
            .update_config(|cfg| cfg.web_user_password = "admin-new".to_string());
        let admin_token = panel.issue_token("admin", "admin-new").unwrap();
        let r = body_json(db_act(&context("POST", "/star/dbQuery", "", Some(&admin_token))));
        assert_eq!(r["code"], 0);

        // 远程未认证：401（不写审计）
        let before = audit::query_logs(&dir, 1, 50, "", "", None).unwrap()["total"]
            .as_u64()
            .unwrap();
        let r = body_json(db_act(&context("POST", "/star/dbQuery", "", None)));
        assert_eq!(r["code"], 401);
        let after = audit::query_logs(&dir, 1, 50, "", "", None).unwrap()["total"]
            .as_u64()
            .unwrap();
        assert_eq!(before, after, "未认证请求不写审计");

        crate::history::drop_storage_for_test(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_login_with_default_password_must_change_it() {
        let (panel, dir) = panel_with_default_password();
        let token = panel.issue_token("admin", "admin").unwrap();
        let file_act = guarded(panel.clone(), PERM_FILEMAN, |_, _| json_result(0, "ok", None));

        // 默认口令 + 登录令牌：动作被 428 挡住（面板顶部横幅之外再加服务端闸门）
        let r = body_json(file_act(&context("GET", "/star/fileList", "", Some(&token))));
        assert_eq!(r["code"], 428, "{r}");
        let logged = audit::query_logs(&dir, 1, 50, "admin", "fileList", Some(false)).unwrap();
        assert_eq!(logged["total"], 1, "被拦下的动作也要留痕");

        // 改密动作本身放行
        let pwd_act = guarded(panel.clone(), "", change_password);
        let r = body_json(pwd_act(&context(
            "POST",
            "/api/changePassword",
            r#"{"oldPassword":"admin","newPassword":"newpass123"}"#,
            Some(&token),
        )));
        assert_eq!(r["code"], 0, "{r}");

        // 改完立即恢复
        let r = body_json(file_act(&context("GET", "/star/fileList", "", Some(&token))));
        assert_eq!(r["code"], 0, "{r}");

        crate::history::drop_storage_for_test(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summarize_request_redacts_passwords_and_tokens() {
        // JSON 体：password 字段脱敏
        let ctx = Ctx::build(HttpRequest {
            method: "POST".to_string(),
            path: "/api/changePassword".to_string(),
            query: String::new(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: br#"{"oldPassword":"secretA","newPassword":"secretB"}"#
                .to_vec()
                .into(),
            remote_addr: Some("127.0.0.1:1".to_string()),
        });
        let text = summarize_request(&ctx);
        assert!(text.contains("\"oldPassword\":\"***\""), "{text}");
        assert!(text.contains("\"newPassword\":\"***\""), "{text}");
        assert!(!text.contains("secretA"), "{text}");

        // 查询串：token 参数脱敏
        let ctx = Ctx::build(HttpRequest {
            method: "GET".to_string(),
            path: "/star/dbDownloadBackup".to_string(),
            query: "name=a.zip&token=abcdef".to_string(),
            headers: Vec::new(),
            body: Vec::new().into(),
            remote_addr: Some("127.0.0.1:1".to_string()),
        });
        let text = summarize_request(&ctx);
        assert!(text.contains("token=***"), "{text}");
        assert!(!text.contains("abcdef"), "{text}");

        // AI 密钥：ApiKey 字段脱敏（不落审计明文）
        let ctx = Ctx::build(HttpRequest {
            method: "POST".to_string(),
            path: "/api/updateConfig".to_string(),
            query: String::new(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: br#"{"AiApiKey":"sk-verysecret","AiModel":"deepseek-chat"}"#
                .to_vec()
                .into(),
            remote_addr: Some("127.0.0.1:1".to_string()),
        });
        let text = summarize_request(&ctx);
        assert!(text.contains("\"AiApiKey\":\"***\""), "{text}");
        assert!(!text.contains("sk-verysecret"), "{text}");
    }

    #[test]
    fn forwarded_for_is_never_trusted_by_default() {
        // 直连：回环就是本机
        assert_eq!(
            resolve_client_ip("127.0.0.1", None, None, false),
            ("127.0.0.1".to_string(), false)
        );
        // 反代（对端回环 + 转发头）但未开启信任：按远程处理（proxied=true，不能免登录）
        assert_eq!(
            resolve_client_ip("127.0.0.1", None, Some("203.0.113.9"), false),
            ("127.0.0.1".to_string(), true)
        );
        // 信任后取 X-Real-IP（优先）
        assert_eq!(
            resolve_client_ip("127.0.0.1", Some("203.0.113.9"), Some("10.0.0.1"), true).0,
            "203.0.113.9"
        );
        // 没有 X-Real-IP 时取 XFF 最后一段（防客户端伪造左侧字段）
        assert_eq!(
            resolve_client_ip("127.0.0.1", None, Some("127.0.0.1, 203.0.113.9"), true).0,
            "203.0.113.9"
        );
        // 非回环对端不采纳任何转发头（防直连伪造）
        assert_eq!(
            resolve_client_ip("198.51.100.5", Some("127.0.0.1"), Some("127.0.0.1"), true),
            ("198.51.100.5".to_string(), false)
        );
        // 端口与引号的清理由公共方法负责（`dhrust::net::strip_port`）
        assert_eq!(
            resolve_client_ip("127.0.0.1", Some("[::1]:5501"), None, true).0,
            "::1"
        );
        assert_eq!(
            resolve_client_ip("127.0.0.1", Some("\"203.0.113.9:1234\""), None, true).0,
            "203.0.113.9"
        );
    }
}
