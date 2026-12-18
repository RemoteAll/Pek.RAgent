//! 平台统一管控面板子用户（平台权威 + 上线自动补齐；2026-10-26）。
//!
//! 背景：多台节点各自维护面板子用户，人员离职时要逐台清理。现在由 Pek.RPanlServer
//! 维护**统一用户清单**，通过实时通道下发；本模块负责在节点侧落库：
//!
//! - 下行指令（平台 → 节点）：
//!   - `panelUserList`：查询本机子用户（应答 `panelUsers`，不含哈希）；
//!   - `panelUserUpsert`：新增/更新单个用户（带 `passwordHash`+`salt`，平台不传明文）；
//!   - `panelUserDelete`：删除单个用户；
//!   - `panelUserSync`：**全量对齐**（`prune=true` 时删除清单外的**平台下发用户**）——平台权威；
//!     节点在面板本地新增的用户不在平台名单内（见 `PLATFORM_LIST_FILE`），不会被平台同步误删；
//! - 上行摘要（节点 → 平台，随 register/心跳）：`caps` + `panelUsersVersion`（清单 SHA-256）
//!   + `panelUsersCount`，平台据此判断节点是否与平台一致（差异时自动下发 `panelUserSync`）。
//!
//! 安全边界：**内置管理员（配置文件 `WebUserName`/`WebPassword`）永远不由平台接管**；
//! 权限 key 按本机白名单过滤；哈希格式在 `pek_radmin` 侧校验；改完立即让该用户在线会话失效。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};

use crate::audit;
use crate::config::AgentConfig;
use crate::util;

/// 能力标识（平台据此判断节点是否支持统一用户下发）。
pub const CAP: &str = "panelUsers";

/// 能力标识（平台据此判断节点是否支持远程子应用升级）。
pub const CAP_APP_UPGRADE: &str = "appUpgrade";

/// 能力标识（平台可下发 `appsQuery` 让节点**立即**上报子应用清单，不等 60 秒心跳）。
pub const CAP_APPS_SYNC: &str = "appsSync";

/// 能力标识（平台可下发 `appDeploy`：**首次部署**一个本机还不存在的子应用）。
pub const CAP_APP_DEPLOY: &str = "appDeploy";

/// 能力标识（平台可对 **C# 星尘托管的存量应用**做 `deployOverwrite` 覆盖与 `cstarScan` 扫描）。
pub const CAP_CSTAR: &str = "cstar";

/// 能力标识（平台可下发 `fileList` 读取节点目录，供部署客户端的在线目录使用）。
pub const CAP_FILEMAN: &str = "fileman";

/// 能力标识（平台可下发 `fileRead` 读取节点文本文件内容，供部署客户端「查看内容」）。
///
/// 与 `fileman` 分开是因为它们不是同一批上线的：只报 `fileman` 的旧 Agent
/// 能回 `fileList` 但对 `fileRead` 无响应，平台会白等一次超时——
/// 有了本能力位，平台可以立即给出「请升级节点 Agent」而不是等 15 秒。
pub const CAP_FILEMAN_READ: &str = "filemanRead";

/// 能力标识（平台可下发 `dbList` / `dbQuery`：按连接名查询节点本机可连的数据库）。
///
/// 用途：客户的库常禁止外部直连，由节点代连；平台/客户端只认连接名。
/// 单独一个能力位是为了让旧 Agent 立即得到「请升级」而不是白等超时。
pub const CAP_DB_REMOTE: &str = "dbRemote";

/// 摘要缓存（5 秒）：register 与首次心跳间隔很短，避免重复读库。
static SUMMARY: OnceLock<Mutex<(Instant, String, usize)>> = OnceLock::new();

/// 用户清单摘要（`(sha256, 数量)`；5 秒缓存）。
pub fn summary(base: &Path) -> (String, usize) {
    let cache = SUMMARY.get_or_init(|| Mutex::new((Instant::now() - Duration::from_secs(60), String::new(), 0)));
    {
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.elapsed() < Duration::from_secs(5) {
            return (g.1.clone(), g.2);
        }
    }
    let (digest, count) = match audit::list_users(base) {
        Ok(users) => (
            audit::users_digest(base).unwrap_or_default(),
            users.len(),
        ),
        Err(_) => (String::new(), 0),
    };
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    *g = (Instant::now(), digest.clone(), count);
    (digest, count)
}

/// 变更后使摘要缓存立即失效（无需等 5 秒）。
pub fn invalidate_summary() {
    if let Some(cache) = SUMMARY.get() {
        let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = Instant::now() - Duration::from_secs(60);
    }
}

/// 把面板元数据并入报文：`caps`（能力）+ 用户摘要（注册/心跳）。
pub fn merge_summary(base: &Path, v: &mut Json) {
    let (digest, count) = summary(base);
    if let Some(obj) = v.as_object_mut() {
        // `appUpgrade`：支持平台下发子应用升级包（下载 → SHA-256 校验 → 部署 → 回执）
        // `appsSync`：支持平台请求立即上报子应用清单（`appsQuery` → `appsSync`）
        // `appDeploy`：支持首次部署（应用不存在时按平台预置目录新建）
        // `cstar`：支持 C# 星尘存量纳管（`deployOverwrite` 覆盖 + `cstarScan` 扫描）
        // `fileman`：支持平台下发 `fileList`（部署客户端在线目录用，只读）
        // `filemanRead`：支持平台下发 `fileRead`（部署客户端在线查看文件内容，只读）
        // `dbRemote`：支持平台下发 `dbList` / `dbQuery`（按连接名查询本机可连的库，只读）
        obj.insert(
            "caps".to_string(),
            json!([
                CAP,
                CAP_APP_UPGRADE,
                CAP_APPS_SYNC,
                CAP_APP_DEPLOY,
                CAP_CSTAR,
                CAP_FILEMAN,
                CAP_FILEMAN_READ,
                CAP_DB_REMOTE
            ]),
        );
        obj.insert("panelUsersVersion".to_string(), Json::String(digest));
        obj.insert("panelUsersCount".to_string(), json!(count));
    }
}

/// 子用户清单（`panelUsers` 应答；**不含哈希/盐**）+ 可选权限清单。
pub fn list_json(base: &Path) -> Result<Json, String> {
    let users = audit::list_users(base)?;
    let items: Vec<Json> = users
        .iter()
        .map(|u| {
            json!({
                "userName": u.user_name,
                "permissions": u.permissions,
                "enabled": u.enabled,
                "remark": u.remark,
            })
        })
        .collect();
    let perms: Vec<Json> = audit::ALL_PERMISSIONS
        .iter()
        .map(|(k, n)| json!({ "key": k, "name": n }))
        .collect();
    Ok(json!({
        "users": items,
        "permissions": perms,
        // 本机屏蔽名单（不在 users 列表里；前端单独列出，可解除）
        "blockedUsers": blocked_list(base),
    }))
}

/// 校验并整理一条下发用户（平台传入的 camelCase JSON）。
struct Incoming {
    name: String,
    hash: String,
    salt: String,
    permissions: Vec<String>,
    enabled: bool,
    remark: String,
}

fn parse_incoming(v: &Json) -> Result<Incoming, String> {
    let name = v
        .get("userName")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() || name.chars().count() > 50 || name.contains(',') || name.contains(char::is_whitespace) {
        return Err(format!("用户名不合法：{name:?}"));
    }
    let hash = v
        .get("passwordHash")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let salt = v
        .get("salt")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let permissions: Vec<String> = v
        .get("permissions")
        .and_then(|x| x.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
    let remark = v
        .get("remark")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    Ok(Incoming {
        name,
        hash,
        salt,
        permissions,
        enabled,
        remark,
    })
}

/// 内置管理员判定（配置文件凭据；平台不接管）。
fn is_builtin(cfg: &AgentConfig, name: &str) -> bool {
    let builtin = cfg.web_user_name.trim();
    !builtin.is_empty() && builtin.eq_ignore_ascii_case(name.trim())
}

/// 平台已下发用户名单文件（`Data/PanelUsersPlatform.json`；小写用户名数组）。
///
/// 只记录**平台下发/接管**的用户名：全量对齐（`prune=true`）时只删这份名单里、
/// 但新清单中已不存在的用户；节点在面板本地新增的用户不在名单内，
/// **不会被平台同步误删**（否则本地面板新加的用户约 1 分钟就被清掉）。
const PLATFORM_LIST_FILE: &str = "PanelUsersPlatform.json";

/// 本机屏蔽名单文件（`Data/PanelUsersBlocked.json`；小写用户名数组）。
///
/// 名单内的用户在本节点**不可登录**（登录直接拒绝）；平台下发/全量同步一律跳过它
/// （不会把它重新启用/重建）；已存在的本地记录会被删除。
/// 适用于「平台统一清单里有这个用户，但本机不允许他登录」。
const BLOCKED_LIST_FILE: &str = "PanelUsersBlocked.json";

fn name_list_path(base: &Path, file: &str) -> PathBuf {
    base.join("Data").join(file)
}

/// 读取用户名名单（小写集合；文件缺失 = 空集；读/解析失败记日志并返回空集）。
fn load_name_set(path: &Path, what: &str) -> HashSet<String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HashSet::new(),
        Err(e) => {
            util::log_error(&format!(
                "读取{what}失败（{}）：{e}；按空集处理",
                path.display()
            ));
            return HashSet::new();
        }
    };
    match serde_json::from_str::<Vec<String>>(&text) {
        Ok(list) => list.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
        Err(e) => {
            util::log_error(&format!(
                "解析{what}失败（{}）：{e}；按空集处理",
                path.display()
            ));
            HashSet::new()
        }
    }
}

/// 保存用户名名单（小写、排序）；失败写日志并返回错误。
fn save_name_set(path: &Path, names: &HashSet<String>, what: &str) -> Result<(), String> {
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        let msg = format!("创建数据目录失败（{}）：{e}", dir.display());
        util::log_error(&format!("保存{what}失败：{msg}"));
        return Err(msg);
    }
    let mut list: Vec<String> = names.iter().cloned().collect();
    list.sort();
    let text = serde_json::to_string_pretty(&list)
        .map_err(|e| format!("序列化{what}失败：{e}"))?;
    if let Err(e) = std::fs::write(path, text) {
        let msg = format!("写入{what}失败（{}）：{e}", path.display());
        util::log_error(&msg);
        return Err(msg);
    }
    Ok(())
}

fn load_platform_names(base: &Path) -> HashSet<String> {
    load_name_set(&name_list_path(base, PLATFORM_LIST_FILE), "平台用户名单")
}

fn save_platform_names(base: &Path, names: &HashSet<String>) {
    let _ = save_name_set(
        &name_list_path(base, PLATFORM_LIST_FILE),
        names,
        "平台用户名单",
    );
}

/// 本机屏蔽名单（小写集合）。
pub fn blocked_names(base: &Path) -> HashSet<String> {
    load_name_set(&name_list_path(base, BLOCKED_LIST_FILE), "本机屏蔽名单")
}

/// 该用户名是否被本机屏蔽（大小写不敏感）。
pub fn is_blocked(base: &Path, user_name: &str) -> bool {
    let key = user_name.trim();
    !key.is_empty() && blocked_names(base).contains(&key.to_ascii_lowercase())
}

/// 本机屏蔽名单（展示用；排序）。
pub fn blocked_list(base: &Path) -> Vec<String> {
    let mut list: Vec<String> = blocked_names(base).into_iter().collect();
    list.sort();
    list
}

/// 设置/解除本机屏蔽（幂等；调用方自行删除本地用户记录与吊销会话）。
pub fn set_blocked(base: &Path, user_name: &str, blocked: bool) -> Result<(), String> {
    let key = user_name.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Err("缺少用户名".to_string());
    }
    let mut names = blocked_names(base);
    let changed = if blocked {
        names.insert(key)
    } else {
        names.remove(&key)
    };
    if changed {
        save_name_set(
            &name_list_path(base, BLOCKED_LIST_FILE),
            &names,
            "本机屏蔽名单",
        )?;
        util::log_format(
            "面板用户本机屏蔽：{} → {}",
            &[
                user_name.trim(),
                if blocked {
                    "屏蔽（本机不可登录、平台下发跳过）"
                } else {
                    "解除"
                },
            ],
        );
    }
    Ok(())
}

/// 平台下发单个用户（upsert）后登记到平台名单（之后平台删它时能同步清掉）。
fn mark_platform_user(base: &Path, user_name: &str) {
    let mut names = load_platform_names(base);
    if names.insert(user_name.trim().to_ascii_lowercase()) {
        save_platform_names(base, &names);
    }
}

/// 平台删除单个用户后从名单移除。
fn unmark_platform_user(base: &Path, user_name: &str) {
    let mut names = load_platform_names(base);
    if names.remove(&user_name.trim().to_ascii_lowercase()) {
        save_platform_names(base, &names);
    }
}

/// 新增/更新单个子用户（`panelUserUpsert`）。
///
/// - 本机屏蔽的用户：跳过（已存在的本地记录也删掉）；
/// - 与本地自建用户同名（不在平台名单内）：保留本地，不覆盖（避免悄悄改掉本地密码/权限）。
pub fn upsert(base: &Path, cfg: &AgentConfig, v: &Json) -> Result<String, String> {
    let user = parse_incoming(v)?;
    if is_builtin(cfg, &user.name) {
        return Err(format!(
            "内置管理员[{}]由各节点配置文件维护，平台不接管",
            user.name
        ));
    }
    let key = user.name.to_ascii_lowercase();
    if is_blocked(base, &key) {
        if matches!(audit::find_user(base, &user.name), Ok(Some(_))) {
            audit::delete_user(base, &user.name)?;
            invalidate_summary();
            crate::webpanel::invalidate_user_cache();
        }
        util::log_format(
            "平台下发面板用户 {} 被本机屏蔽：已跳过（本机不允许该用户登录）",
            &[&user.name],
        );
        return Ok(user.name);
    }
    let managed = load_platform_names(base);
    if !managed.contains(&key) && matches!(audit::find_user(base, &user.name), Ok(Some(_))) {
        util::log_format(
            "平台下发面板用户 {} 与本地面板用户同名：保留本地用户（密码/权限不覆盖）；如需交由平台管理请在面板删除该用户",
            &[&user.name],
        );
        return Ok(user.name);
    }
    audit::save_user_hashed(
        base,
        &user.name,
        &user.hash,
        &user.salt,
        &user.permissions,
        user.enabled,
        &user.remark,
    )?;
    mark_platform_user(base, &user.name);
    invalidate_summary();
    crate::webpanel::invalidate_user_cache();
    util::log_format("平台下发面板用户已保存：{}", &[&user.name]);
    Ok(user.name)
}

/// 删除单个子用户（`panelUserDelete`）。
pub fn delete(base: &Path, cfg: &AgentConfig, v: &Json) -> Result<String, String> {
    let name = v
        .get("userName")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        return Err("缺少用户名".to_string());
    }
    if is_builtin(cfg, &name) {
        return Err(format!("内置管理员[{name}]由各节点配置文件维护，平台不接管"));
    }
    audit::delete_user(base, &name)?;
    unmark_platform_user(base, &name);
    invalidate_summary();
    crate::webpanel::invalidate_user_cache();
    util::log_format("平台下发删除面板用户：{}", &[&name]);
    Ok(name)
}

/// 全量对齐（`panelUserSync`）：逐个 upsert；`prune=true` 时删除清单外的平台用户。
///
/// 规则：
/// - 只清理**平台名单内**（平台下发/接管过）且不在新清单里的用户；本地自建用户保留；
/// - 本机屏蔽名单内的用户一律跳过并删除本地记录（平台清单有也不生效）；
/// - 与本地自建用户同名（不在平台名单）的清单项：**保留本地，不覆盖、不接管**；
///   在面板删掉本地用户后，下次同步即按平台清单创建并转由平台管理。
///
/// 返回（新增/更新, 删除, 跳过内置管理员）。
pub fn sync(
    base: &Path,
    cfg: &AgentConfig,
    users: &[Json],
    prune: bool,
) -> Result<(usize, usize, usize), String> {
    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut blocked_skipped = 0usize;
    let mut conflicts = 0usize;
    let managed = load_platform_names(base);
    let blocked = blocked_names(base);
    let existing_now: HashSet<String> = audit::list_users(base)?
        .into_iter()
        .map(|u| u.user_name.to_ascii_lowercase())
        .collect();

    let mut incoming_set: HashSet<String> = HashSet::new();
    let mut platform_next: HashSet<String> = HashSet::new();

    for item in users {
        let user = parse_incoming(item)?;
        if is_builtin(cfg, &user.name) {
            skipped += 1;
            continue;
        }
        let key = user.name.to_ascii_lowercase();
        incoming_set.insert(key.clone());
        if blocked.contains(&key) {
            blocked_skipped += 1;
            continue;
        }
        // 同名冲突：本地自建（不在平台名单）→ 保留本地，不覆盖、不接管
        if existing_now.contains(&key) && !managed.contains(&key) {
            conflicts += 1;
            continue;
        }
        audit::save_user_hashed(
            base,
            &user.name,
            &user.hash,
            &user.salt,
            &user.permissions,
            user.enabled,
            &user.remark,
        )?;
        platform_next.insert(key);
        applied += 1;
    }

    let mut removed = 0usize;
    let mut local_kept = 0usize;
    let existing = audit::list_users(base)?;
    for user in existing {
        if is_builtin(cfg, &user.user_name) {
            continue;
        }
        let key = user.user_name.to_ascii_lowercase();
        // 本机屏蔽：无论 prune 与否，本地记录一律删除（保证不可登录）
        if blocked.contains(&key) {
            audit::delete_user(base, &user.user_name)?;
            removed += 1;
            continue;
        }
        if !prune {
            continue;
        }
        // 只删「平台自己下发过」的用户：本地自建用户不在平台名单内，一律保留
        if !managed.contains(&key) {
            local_kept += 1;
            continue;
        }
        if !incoming_set.contains(&key) {
            audit::delete_user(base, &user.user_name)?;
            removed += 1;
        }
    }

    if conflicts > 0 {
        util::log_format(
            "平台同步：{} 个用户与本地面板用户同名，已保留本地用户（不覆盖）；如需交由平台管理请在面板删除对应用户",
            &[&conflicts.to_string()],
        );
    }
    if blocked_skipped > 0 {
        util::log_format(
            "平台同步：{} 个用户在节点本机屏蔽名单内，已跳过",
            &[&blocked_skipped.to_string()],
        );
    }
    // 更新平台名单：prune=true 为全量覆盖（本次成功应用的清单）；prune=false 为并入
    let names = if prune {
        platform_next.clone()
    } else {
        let mut merged = managed.clone();
        merged.extend(platform_next);
        merged
    };
    save_platform_names(base, &names);

    invalidate_summary();
    if applied > 0 || removed > 0 {
        crate::webpanel::invalidate_user_cache();
    }
    util::log_format(
        "平台全量同步面板用户：应用 {} 个，删除 {} 个，跳过内置 {} 个，保留本地用户 {} 个，冲突保留 {} 个，本机屏蔽跳过 {} 个",
        &[
            applied.to_string().as_str(),
            removed.to_string().as_str(),
            skipped.to_string().as_str(),
            local_kept.to_string().as_str(),
            conflicts.to_string().as_str(),
            blocked_skipped.to_string().as_str(),
        ],
    );
    Ok((applied, removed, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;
    use std::path::PathBuf;

    fn temp_base(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "ragent-panel-users-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    fn hash(salt: &str, pw: &str) -> String {
        dhrust::sign::salted_sha256_hex(salt, pw)
    }

    #[test]
    fn upsert_list_delete_and_digest() {
        let base = temp_base("upsert");
        let cfg = AgentConfig::default();

        let salt = "aabbccdd";
        let v = json!({
            "userName": "alice",
            "passwordHash": hash(salt, "pw123"),
            "salt": salt,
            "permissions": ["services", "logs", "bogus"],
            "enabled": true,
            "remark": "售后",
        });
        assert_eq!(upsert(&base, &cfg, &v).unwrap(), "alice");

        // 权限白名单过滤
        let user = audit::find_user(&base, "alice").unwrap().unwrap();
        assert_eq!(user.permissions, vec!["services".to_string(), "logs".to_string()]);
        assert!(user.verify("pw123"));
        let list = list_json(&base).unwrap();
        assert_eq!(list["users"].as_array().unwrap().len(), 1);
        let (digest1, count) = {
            invalidate_summary();
            summary(&base)
        };
        assert_eq!(count, 1);
        assert!(!digest1.is_empty());

        // 更新不留密码 = 不改密码
        let v2 = json!({ "userName": "alice", "permissions": ["services"], "enabled": false });
        upsert(&base, &cfg, &v2).unwrap();
        let user = audit::find_user(&base, "alice").unwrap().unwrap();
        assert!(!user.enabled);
        assert!(user.verify("pw123"), "未提供新哈希时应保留原密码");

        // 删除
        delete(&base, &cfg, &json!({ "userName": "alice" })).unwrap();
        assert!(audit::find_user(&base, "alice").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn builtin_admin_is_protected() {
        let base = temp_base("builtin");
        let cfg = AgentConfig {
            web_user_name: "boss".to_string(),
            ..Default::default()
        };
        let v = json!({ "userName": "BOSS", "passwordHash": hash("s", "p"), "salt": "s" });
        let err = upsert(&base, &cfg, &v).unwrap_err();
        assert!(err.contains("内置管理员"), "{err}");
        let err = delete(&base, &cfg, &json!({ "userName": "boss" })).unwrap_err();
        assert!(err.contains("内置管理员"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sync_applies_and_prunes() {
        let base = temp_base("sync");
        let cfg = AgentConfig {
            web_user_name: "admin".to_string(),
            ..Default::default()
        };
        upsert(
            &base,
            &cfg,
            &json!({ "userName": "u1", "passwordHash": hash("s1", "p1"), "salt": "s1" }),
        )
        .unwrap();
        upsert(
            &base,
            &cfg,
            &json!({ "userName": "u2", "passwordHash": hash("s2", "p2"), "salt": "s2" }),
        )
        .unwrap();

        let users = vec![
            json!({ "userName": "u1", "passwordHash": hash("s3", "p3"), "salt": "s3", "permissions": ["logs"] }),
            json!({ "userName": "u3", "passwordHash": hash("s4", "p4"), "salt": "s4" }),
            json!({ "userName": "admin", "passwordHash": hash("s5", "p5"), "salt": "s5" }),
        ];
        let (applied, removed, skipped) = sync(&base, &cfg, &users, true).unwrap();
        assert_eq!(applied, 2);
        assert_eq!(removed, 1, "u2 不在清单内应被清理");
        assert_eq!(skipped, 1, "内置管理员应跳过");

        assert!(audit::find_user(&base, "u2").unwrap().is_none());
        assert!(audit::find_user(&base, "u3").unwrap().is_some());
        assert!(audit::find_user(&base, "u1").unwrap().unwrap().verify("p3"));

        // 不 prune 时保留多余用户
        let (_, removed, _) = sync(&base, &cfg, &[json!({ "userName": "u1" })], false).unwrap();
        assert_eq!(removed, 0);
        assert!(audit::find_user(&base, "u3").unwrap().is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 平台全量对齐只删平台自己下发的用户：本地面板新增的用户必须保留。
    #[test]
    fn sync_prune_keeps_local_users() {
        let base = temp_base("local-keep");
        let cfg = AgentConfig::default();

        // 平台下发的两个用户
        upsert(
            &base,
            &cfg,
            &json!({ "userName": "p1", "passwordHash": hash("s1", "p1"), "salt": "s1" }),
        )
        .unwrap();
        upsert(
            &base,
            &cfg,
            &json!({ "userName": "p2", "passwordHash": hash("s2", "p2"), "salt": "s2" }),
        )
        .unwrap();
        // 面板本地新增的用户（不走平台下发）
        audit::save_user(&base, "local1", Some("pw1"), &["logs".to_string()], true, "").unwrap();

        // 平台清单只剩 p1：p2 应被清理，local1 必须保留
        let users = vec![json!({ "userName": "p1", "passwordHash": hash("s1", "p1"), "salt": "s1" })];
        let (_, removed, _) = sync(&base, &cfg, &users, true).unwrap();
        assert_eq!(removed, 1, "平台下发的 p2 应被清理");
        assert!(audit::find_user(&base, "p2").unwrap().is_none());
        assert!(
            audit::find_user(&base, "local1").unwrap().is_some(),
            "本地面板新增的用户不应被平台同步删除"
        );

        // 同名冲突：平台清单也含 local1 但密码不同 → 保留本地用户（不覆盖、不接管）
        let users = vec![
            json!({ "userName": "p1", "passwordHash": hash("s1", "p1"), "salt": "s1" }),
            json!({ "userName": "local1", "passwordHash": hash("s9", "pw9"), "salt": "s9" }),
        ];
        let (_, removed, _) = sync(&base, &cfg, &users, true).unwrap();
        assert_eq!(removed, 0);
        let local = audit::find_user(&base, "local1").unwrap().unwrap();
        assert!(local.verify("pw1"), "同名冲突时不得覆盖本地密码");
        assert!(!local.verify("pw9"));
        // 平台再同步（清单不含 local1）也不能删掉它
        let (_, removed, _) = sync(&base, &cfg, &[json!({ "userName": "p1" })], true).unwrap();
        assert_eq!(removed, 0);
        assert!(
            audit::find_user(&base, "local1").unwrap().is_some(),
            "同名冲突保留的本地用户不受平台清理影响"
        );

        // 在面板删掉本地用户后，下次同步按平台清单重建并由平台接管
        audit::delete_user(&base, "local1").unwrap();
        sync(&base, &cfg, &users, true).unwrap();
        let created = audit::find_user(&base, "local1").unwrap().unwrap();
        assert!(created.verify("pw9"), "本地用户删除后应按平台清单重建");
        // 已由平台接管 → 平台移除它时可被清理
        let (_, removed, _) = sync(&base, &cfg, &[json!({ "userName": "p1" })], true).unwrap();
        assert_eq!(removed, 1, "平台接管的用户可随平台清单移除");
        assert!(audit::find_user(&base, "local1").unwrap().is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// 本机屏蔽：平台下发/同步一律跳过，本地记录被删；解除屏蔽后可由平台同步重建。
    #[test]
    fn blocked_user_is_skipped_and_removed() {
        let base = temp_base("blocked");
        let cfg = AgentConfig::default();

        upsert(
            &base,
            &cfg,
            &json!({ "userName": "p1", "passwordHash": hash("s1", "p1"), "salt": "s1" }),
        )
        .unwrap();
        upsert(
            &base,
            &cfg,
            &json!({ "userName": "p2", "passwordHash": hash("s2", "p2"), "salt": "s2" }),
        )
        .unwrap();
        // 本地自建用户（将被屏蔽）
        audit::save_user(&base, "localblk", Some("pw1"), &["logs".to_string()], true, "").unwrap();

        // 屏蔽 p1 与 localblk；本地记录删除
        set_blocked(&base, "p1", true).unwrap();
        set_blocked(&base, "localblk", true).unwrap();
        audit::delete_user(&base, "p1").unwrap();
        assert!(is_blocked(&base, "P1"), "屏蔽判定大小写不敏感");
        assert_eq!(
            blocked_list(&base),
            vec!["localblk".to_string(), "p1".to_string()]
        );

        // 平台单条下发 p1 → 跳过（不重建）
        upsert(
            &base,
            &cfg,
            &json!({ "userName": "p1", "passwordHash": hash("s1", "p1"), "salt": "s1" }),
        )
        .unwrap();
        assert!(
            audit::find_user(&base, "p1").unwrap().is_none(),
            "屏蔽用户不应被平台下发重建"
        );

        // 平台全量清单含 p1 + p2 → p1 跳过、p2 应用；屏蔽的本地用户被删
        let users = vec![
            json!({ "userName": "p1", "passwordHash": hash("s1", "p1"), "salt": "s1" }),
            json!({ "userName": "p2", "passwordHash": hash("s2", "p2"), "salt": "s2" }),
        ];
        let (applied, _, _) = sync(&base, &cfg, &users, true).unwrap();
        assert_eq!(applied, 1, "只有 p2 被应用");
        assert!(audit::find_user(&base, "p1").unwrap().is_none());
        assert!(audit::find_user(&base, "p2").unwrap().is_some());
        assert!(
            audit::find_user(&base, "localblk").unwrap().is_none(),
            "被屏蔽的本地用户记录应被删除（不可登录）"
        );

        // 解除屏蔽后平台再同步 → 重建为平台用户
        set_blocked(&base, "p1", false).unwrap();
        assert!(!is_blocked(&base, "p1"));
        sync(&base, &cfg, &users, true).unwrap();
        assert!(
            audit::find_user(&base, "p1").unwrap().is_some(),
            "解除屏蔽后可由平台同步重建"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
