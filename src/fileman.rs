//! 文件管理（Web 面板「文件管理」页）：浏览、上传/下载、在线编辑、新建、删除、
//! 重命名、复制/移动、压缩/解压、权限修改与搜索。
//!
//! 安全模型（对齐宝塔文件管理）：
//! - 全部动作走面板鉴权（`WebPanel::check_auth`，随 `WebAuthLevel` 生效）；
//! - 路径词法归一化（相对路径按程序基础目录解析），不访问文件系统即可消除 `.`/`..`；
//! - **删除/重命名/移动**对“根”“一级目录（如 `/etc`、`C:\Windows`）”“程序目录本身”
//!   设保护（目录内部仍可操作）——防止误操作损毁系统；
//! - 上传文件名与压缩包条目名做目录穿越拦截（`..`、绝对路径、分隔符）；
//! - 下载支持 `Range` 断点续传：整文件单次 256MB，分片请求只读该区间（大文件也能续传）；
//! - 在线编辑上限 10MB（二进制拒读），大文件请用下载或 SFTP。

use std::fs;
use std::path::{Path, PathBuf};

use dhrust::net::controller::{ActionResult, arg, json_body, json_error, json_result};
use dhrust::net::http::HttpResponse;
use dhrust::net::router::Ctx;
use serde_json::Value as Json;
use serde_json::json;

use crate::util;
use crate::webpanel::WebPanel;

// ————— 业务实现（下沉 dhrust::fileman；本模块只保留面板 HTTP 适配层） —————

pub(crate) use dhrust::fileman::{
    ByteRange, MAX_DOWNLOAD_SIZE, MAX_EDIT_SIZE, MAX_FOLDER_DIRS, MAX_PANEL_BATCH, chmod,
    compress_zip, create_dirs, ensure_modifiable, file_etag, file_label, if_range_matches, list_dir,
    parse_byte_range, quick_roots, read_range, remove_path, resolve_path, search_dir,
    size_recursive, transfer_many, validate_name,
};

// ————— 动作：浏览 / 读写 —————

/// 目录浏览的核心实现（HTTP 面板与平台 `fileList` **共用**）。
///
/// `raw_input` 为空 → 快捷根/盘符视图；否则按程序基础目录解析并归一化。
/// 平台下发的在线目录请求与面板点目录必须走**同一份**逻辑，否则
/// 「根视图 / 路径归一化 / 隐藏上传分片」的判定很容易两处出现分歧。
///
/// 与 HTTP 版的唯一差别：错误统一成可读文案（HTTP 版曾用 404 区分「目录不存在」，
/// 但面板前端只看 `code != 0`，合并为 400 不影响使用）。
pub fn browse(base: &Path, raw_input: &str) -> Result<Json, String> {
    // Linux：空路径归一为 `/`（根视图即文件系统根，后续逻辑统一处理）
    #[cfg(unix)]
    let raw = {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    };
    #[cfg(windows)]
    let raw = raw_input.to_string();

    // Windows 根视图：列出盘符（Linux 的空路径已在上面归一为 `/`）
    #[cfg(windows)]
    if raw.trim().is_empty() {
        let mut items: Vec<Json> = Vec::new();
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if Path::new(&root).exists() {
                items.push(json!({
                    "name": format!("{}:", letter as char),
                    "isDir": true,
                    "isLink": false,
                    "size": 0,
                    "mtime": "",
                    "perm": "",
                }));
            }
        }
        return Ok(json!({
            "path": "",
            "parent": "",
            "items": items,
            "roots": quick_roots(base),
            "base": base.display().to_string(),
        }));
    }

    let dir = resolve_path(base, &raw)?;
    if !dir.is_dir() {
        return Err(format!("目录不存在：{}", dir.display()));
    }
    let items = list_dir(&dir)?;
    let parent = dir
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    Ok(json!({
        "path": dir.display().to_string(),
        "parent": parent,
        "items": items,
        "roots": quick_roots(base),
        "base": base.display().to_string(),
    }))
}

/// `GET /star/fileList?path=`：目录浏览（path 为空 → 快捷根列表/盘符）。
pub fn file_list(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match browse(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(v) => json_result(0, "", Some(v)),
        Err(e) => json_error(400, &e),
    }
}

/// 读取文本文件内容（面板 `/star/fileRead` 与平台下发 `fileRead` **共用**）。
///
/// `raw_input` 与目录浏览走同一套路径解析（`resolve_path`），
/// 因此平台下发的在线查看同样无法用 `..` 之类的输入跳出基础目录。
/// **只读**：不写盘、不改时间戳。
pub fn read_text(base: &Path, raw_input: &str) -> Result<Json, String> {
    let path = resolve_path(base, raw_input)?;
    let md = fs::metadata(&path).map_err(|_| format!("文件不存在：{}", path.display()))?;
    if md.is_dir() {
        return Err("目标是目录，无法读取内容".to_string());
    }
    if md.len() > MAX_EDIT_SIZE {
        return Err(format!(
            "文件过大（{} KB，上限 {} MB），请使用下载",
            md.len() / 1024,
            MAX_EDIT_SIZE / 1024 / 1024
        ));
    }
    let data = fs::read(&path).map_err(|e| format!("读取文件失败（{}）：{e}", path.display()))?;
    if data.contains(&0) {
        return Err("二进制文件不支持在线查看，请下载后处理".to_string());
    }
    let content = String::from_utf8(data)
        .map_err(|_| "仅支持 UTF-8 文本（该文件编码不受支持）".to_string())?;
    Ok(json!({
        "path": path.display().to_string(),
        "content": content,
        "size": md.len(),
    }))
}

/// `GET /star/fileRead?path=`：读取文本文件（≤10MB，二进制拒读）。
pub fn file_read(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    match read_text(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(v) => json_result(0, "", Some(v)),
        Err(e) => json_error(400, &e),
    }
}

/// `POST /star/fileWrite`：保存文本文件（`{path, content}`）。
pub fn file_write(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let path = match resolve_path(
        panel.base(),
        body.get("path")
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
    ) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let content = body
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if path.is_dir() {
        return json_error(400, "目标是目录，无法写入");
    }
    if let Some(parent) = path.parent()
        && !parent.is_dir()
    {
        return json_error(400, &format!("上级目录不存在：{}", parent.display()));
    }
    if let Err(e) = dhrust::io::write_all_text(&path, &content) {
        return json_error(500, &format!("保存失败：{}", e));
    }
    util::log_format(
        "文件管理：保存文件 {}（{} 字节）",
        &[&path.display().to_string(), &content.len().to_string()],
    );
    json_result(
        0,
        "已保存",
        Some(json!({ "path": path.display().to_string(), "size": content.len() })),
    )
}

/// `POST /star/fileMkdir`：新建目录（`{path: 父目录, name}`）。
pub fn file_mkdir(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    new_entry(panel, ctx, true)
}

/// `POST /star/fileNewFile`：新建空文件（`{path: 父目录, name}`）。
pub fn file_new_file(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    new_entry(panel, ctx, false)
}

fn new_entry(panel: &WebPanel, ctx: &Ctx, is_dir: bool) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let parent = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let name = arg(ctx, "name").unwrap_or_default();
    if let Err(e) = validate_name(&name) {
        return json_error(400, &e);
    }
    if !parent.is_dir() {
        return json_error(404, &format!("目录不存在：{}", parent.display()));
    }
    let dst = parent.join(name.trim());
    if dst.exists() {
        return json_error(400, &format!("已存在：{}", dst.display()));
    }
    let result = if is_dir {
        fs::create_dir(&dst)
    } else {
        fs::File::create(&dst).map(|_| ())
    };
    match result {
        Ok(()) => {
            util::log_format(
                "文件管理：新建{} {}",
                &[
                    if is_dir { "目录" } else { "文件" },
                    &dst.display().to_string(),
                ],
            );
            json_result(
                0,
                "已创建",
                Some(json!({ "path": dst.display().to_string() })),
            )
        }
        Err(e) => json_error(500, &format!("创建失败：{}", e)),
    }
}

/// `POST /star/fileMkdirs`：批量建目录（`{path: 根目录, dirs: ["a", "a/b", "a/b/c"]}`）。
///
/// 供「拖拽/选择文件夹上传」一次补齐整棵目录树（保留空目录；已存在视为成功）。
/// 相对路径的每一段都过 `validate_name`，因此 `..`、绝对路径、盘符无法穿越根目录。
pub fn file_mkdirs(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let root_text = body
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let root = match resolve_path(panel.base(), &root_text) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    if !root.is_dir() {
        return json_error(404, &format!("目录不存在：{}", root.display()));
    }
    let Some(list) = body.get("dirs").and_then(|v| v.as_array()) else {
        return json_error(400, "缺少 dirs 参数");
    };
    if list.len() > MAX_FOLDER_DIRS {
        return json_error(400, &format!("单次最多创建 {MAX_FOLDER_DIRS} 个目录"));
    }
    let mut rels: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        rels.push(item.as_str().unwrap_or_default().to_string());
    }
    let created = match create_dirs(&root, &rels) {
        Ok(n) => n,
        Err(e) => return json_error(400, &e),
    };
    util::log_format(
        "文件管理：批量建目录 {} 项（根：{}）",
        &[&created.to_string(), &root.display().to_string()],
    );
    json_result(0, "目录已就绪", Some(json!({ "created": created })))
}

// ————— 动作：删除 / 重命名 / 复制 / 移动 —————

/// 提取请求体中的 paths 数组。
fn body_paths(panel: &WebPanel, ctx: &Ctx) -> Result<Vec<PathBuf>, String> {
    let Some(body) = json_body(ctx) else {
        return Err("缺少请求体".to_string());
    };
    let Some(list) = body.get("paths").and_then(|v| v.as_array()) else {
        return Err("缺少 paths 参数".to_string());
    };
    if list.is_empty() {
        return Err("未选择任何项目".to_string());
    }
    if list.len() > MAX_PANEL_BATCH {
        return Err(format!("单次最多操作 {MAX_PANEL_BATCH} 项"));
    }
    let mut paths = Vec::new();
    for item in list {
        let text = item.as_str().unwrap_or_default();
        paths.push(resolve_path(panel.base(), text)?);
    }
    Ok(paths)
}

/// `POST /star/fileDelete`：删除（`{paths: []}`）。
pub fn file_delete(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.base().to_path_buf();
    let paths = match body_paths(panel, ctx) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    for p in &paths {
        if let Err(e) = ensure_modifiable(p, &base) {
            return json_error(400, &e);
        }
        if !p.exists() && fs::symlink_metadata(p).is_err() {
            return json_error(404, &format!("不存在：{}", p.display()));
        }
    }
    let mut freed = 0u64;
    let mut files = 0u64;
    for p in &paths {
        match remove_path(p) {
            Ok((f, b)) => {
                files += f;
                freed += b;
            }
            Err(e) => return json_error(500, &e),
        }
    }
    util::log_format(
        "文件管理：删除 {} 项（{} 个文件，{} 字节）",
        &[
            &paths.len().to_string(),
            &files.to_string(),
            &freed.to_string(),
        ],
    );
    json_result(
        0,
        &format!("已删除 {} 项", paths.len()),
        Some(json!({ "deleted": paths.len(), "files": files, "freedBytes": freed })),
    )
}

/// `POST /star/fileRename`：重命名（`{path, newName}`）。
pub fn file_rename(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.base().to_path_buf();
    let path = match resolve_path(base.as_path(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let new_name = arg(ctx, "newName").unwrap_or_default();
    if let Err(e) = validate_name(&new_name) {
        return json_error(400, &e);
    }
    if let Err(e) = ensure_modifiable(&path, &base) {
        return json_error(400, &e);
    }
    if fs::symlink_metadata(&path).is_err() {
        return json_error(404, &format!("不存在：{}", path.display()));
    }
    let Some(parent) = path.parent() else {
        return json_error(400, "无法重命名根目录");
    };
    let dst = parent.join(new_name.trim());
    if dst.exists() {
        return json_error(400, &format!("目标已存在：{}", dst.display()));
    }
    match fs::rename(&path, &dst) {
        Ok(()) => {
            util::log_format(
                "文件管理：重命名 {} → {}",
                &[&path.display().to_string(), &dst.display().to_string()],
            );
            json_result(
                0,
                "已重命名",
                Some(json!({ "path": dst.display().to_string() })),
            )
        }
        Err(e) => json_error(500, &format!("重命名失败：{}", e)),
    }
}

/// `POST /star/fileMove`：移动（`{paths: [], target: 目标目录}`）。
pub fn file_move(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    transfer(panel, ctx, false)
}

/// `POST /star/fileCopy`：复制（`{paths: [], target: 目标目录}`）。
pub fn file_copy(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    transfer(panel, ctx, true)
}

fn transfer(panel: &WebPanel, ctx: &Ctx, copy: bool) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.base().to_path_buf();
    let paths = match body_paths(panel, ctx) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let target = match resolve_path(base.as_path(), &arg(ctx, "target").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    for p in &paths {
        if let Err(e) = ensure_modifiable(p, &base) {
            return json_error(400, &e);
        }
    }
    // 预检（同目录/自嵌套/同名）与跨卷退化都在 dhrust::fileman::transfer_many 里，
    // 与 Pek.RPanlServer 共用同一份规则。
    match transfer_many(&paths, &target, copy) {
        Ok((files, bytes)) => {
            util::log_format(
                "文件管理：{} {} 项到 {}",
                &[
                    if copy { "复制" } else { "移动" },
                    &paths.len().to_string(),
                    &target.display().to_string(),
                ],
            );
            json_result(
                0,
                &format!(
                    "已{} {} 项",
                    if copy { "复制" } else { "移动" },
                    paths.len()
                ),
                Some(json!({ "files": files, "bytes": bytes })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

// ————— 动作：上传 / 下载 / 压缩 / 解压 / 权限 / 搜索 —————

/// `POST /star/fileUpload?path=目录&name=文件名`：请求体为文件内容。
pub fn file_upload(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let dir = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    if !dir.is_dir() {
        return json_error(404, &format!("目录不存在：{}", dir.display()));
    }
    let name = arg(ctx, "name").unwrap_or_default();
    if let Err(e) = validate_name(&name) {
        return json_error(400, &e);
    }
    let data = &ctx.req.body;
    if data.is_empty() {
        return json_error(400, "上传内容为空");
    }
    let dst = dir.join(name.trim());
    if dst.is_dir() {
        return json_error(400, "目标是目录，无法覆盖");
    }
    // 覆盖须由前端确认：`overwrite=0/false` 时同名直接拒绝（缺省 true 保持旧客户端行为）
    if !overwrite_flag(ctx) && dst.exists() {
        return json_error(400, &format!("目标已存在：{}（确认覆盖后重试）", dst.display()));
    }
    // 先写临时文件再替换（覆盖已存在文件；Windows 占用时安全让位）
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".pek-upload-{}-{}.tmp", std::process::id(), nonce));
    if let Err(e) = fs::write(&tmp, data) {
        return json_error(500, &format!("写入临时文件失败：{}", e));
    }
    match dhrust::io::safe_replace_file(&tmp, &dst) {
        Ok(()) => {
            util::log_format(
                "文件管理：上传 {}（{} 字节）",
                &[&dst.display().to_string(), &data.len().to_string()],
            );
            json_result(
                0,
                "上传完成",
                Some(json!({ "path": dst.display().to_string(), "size": data.len() })),
            )
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            json_error(500, &format!("保存失败：{}", e))
        }
    }
}

/// 是否允许覆盖（`overwrite=0/false/no` 拒绝，其余缺省允许——保持旧客户端行为）。
fn overwrite_flag(ctx: &Ctx) -> bool {
    match arg(ctx, "overwrite") {
        Some(v) => {
            let v = v.trim().to_ascii_lowercase();
            !(v == "0" || v == "false" || v == "no")
        }
        None => true,
    }
}

/// 解析非负整数查询参数（分片上传的 `offset` / `total` 等）。
///
/// 供本模块与升级分片接口（[`crate::webpanel`]）共用——两处各写一份就容易一处改了
/// 错误文案或溢出口径另一处没跟上。
pub(crate) fn arg_u64(ctx: &Ctx, key: &str) -> Result<u64, String> {
    let raw = arg(ctx, key).unwrap_or_default();
    raw.trim()
        .parse::<u64>()
        .map_err(|_| format!("参数 {key} 必须是非负整数"))
}

/// `POST /star/fileCheck`：上传前查同名。
///
/// 两种用法（可同时给）：
/// - `{dir, names: []}` → `existing: []`（同目录单层上传，旧契约）；
/// - `{paths: []}` → `existingPaths: []`（文件夹上传：目标路径已递归展开，支持多层目录）。
///
/// 前端据此弹覆盖确认；确认后才带 `overwrite=1` 继续上传，取消则不发数据。
pub fn file_check(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let Some(body) = json_body(ctx) else {
        return json_error(400, "缺少请求体");
    };
    let dir_text = body
        .get("dir")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let mut hits: Vec<String> = Vec::new();
    let mut hit_paths: Vec<String> = Vec::new();
    // `paths` 模式：文件夹上传时前端把每个目标文件的绝对路径一并送来
    if let Some(list) = body.get("paths").and_then(|v| v.as_array()) {
        let raw: Vec<String> = list
            .iter()
            .take(MAX_FOLDER_DIRS * 5)
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        hit_paths = dhrust::fileman::existing_paths(&panel.base(), &raw);
    }
    if !dir_text.trim().is_empty() || body.get("names").is_some() {
        let dir = match resolve_path(panel.base(), &dir_text) {
            Ok(p) => p,
            Err(e) => return json_error(400, &e),
        };
        if !dir.is_dir() {
            return json_error(404, &format!("目录不存在：{}", dir.display()));
        }
        if let Some(list) = body.get("names").and_then(|v| v.as_array()) {
            let raw: Vec<String> = list
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            hits = dhrust::fileman::existing_in(&dir, &raw);
        }
    }
    json_result(
        0,
        "",
        Some(json!({ "existing": hits, "existingPaths": hit_paths })),
    )
}

/// `POST /star/fileUploadChunk?path=目录&name=文件名&id=会话&offset=&total=&overwrite=`
/// 请求体 = 本片字节（建议 ≤ 8MB）。
///
/// 分片上传把「整文件进内存」降为「单片进内存」：2GB 文件也只有几 MB 驻留。
/// 返回 `{received,total,done,path?}`；`done=true` 时文件已原子落盘。
pub fn file_upload_chunk(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let dir = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let name = arg(ctx, "name").unwrap_or_default();
    let id = arg(ctx, "id").unwrap_or_default();
    let offset = match arg_u64(ctx, "offset") {
        Ok(v) => v,
        Err(e) => return json_error(400, &e),
    };
    let total = match arg_u64(ctx, "total") {
        Ok(v) => v,
        Err(e) => return json_error(400, &e),
    };
    match dhrust::fileman::upload_chunk(
        &dir,
        &name,
        &id,
        offset,
        total,
        &ctx.req.body,
        overwrite_flag(ctx),
    ) {
        Ok(p) => {
            if p.done {
                util::log_format(
                    "文件管理：上传 {}（{} 字节，分片）",
                    &[
                        &p.path
                            .as_ref()
                            .map(|x| x.display().to_string())
                            .unwrap_or_default(),
                        &p.total.to_string(),
                    ],
                );
            }
            json_result(
                0,
                if p.done { "上传完成" } else { "分片已接收" },
                Some(json!({
                    "received": p.received,
                    "total": p.total,
                    "done": p.done,
                    "path": p.path.map(|x| x.display().to_string()),
                })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// `GET /star/fileUploadStatus?path=目录&id=会话` → `{received}`（断点续传起点）。
pub fn file_upload_status(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let dir = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let id = arg(ctx, "id").unwrap_or_default();
    match dhrust::fileman::upload_received(&dir, &id) {
        Ok(received) => json_result(0, "", Some(json!({ "received": received }))),
        Err(e) => json_error(400, &e),
    }
}

/// `POST /star/fileUploadAbort?path=目录&id=会话`：放弃未完成的分片上传。
pub fn file_upload_abort(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let dir = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let id = arg(ctx, "id").unwrap_or_default();
    match dhrust::fileman::upload_abort(&dir, &id) {
        Ok(()) => json_result(0, "已放弃上传", None),
        Err(e) => json_error(400, &e),
    }
}

/// `GET /star/fileDownload?path=`：下载文件，支持 `Range` 断点续传。
///
/// - 不带 `Range`：整文件返回（上限 256MB，需整体驻留内存）；
/// - 带 `Range`：**只读该区间**（单次上限 256MB）→ 超过 256MB 的大文件也能分片续传下载；
/// - 响应带 `Accept-Ranges: bytes` + `ETag`，前端用它判断源文件是否变过；
/// - `If-Range` 与服务端 `ETag` 不符 → `412`，前端据此从头重下（避免续传出花文件）。
pub fn file_download(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let path = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return download_error(400, &e),
    };
    let Ok(md) = fs::metadata(&path) else {
        return download_error(404, &format!("文件不存在：{}", path.display()));
    };
    if md.is_dir() {
        return download_error(400, "目标是目录，无法下载（可先压缩）");
    }
    let total = md.len();
    let etag = file_etag(&md);
    // 断点续传时前端会带 If-Range；文件已被改动则拒绝续传（412 → 前端从 0 重下）
    if !if_range_matches(ctx.req.header("if-range"), &etag) {
        return download_error(412, "源文件已更新，请重新下载");
    }
    let (status, start, end) = match parse_byte_range(ctx.req.header("range"), total) {
        ByteRange::Valid(s, e) => (206u16, s, e),
        ByteRange::Unsatisfiable => {
            let body = json!({ "code": 416, "message": "请求的区间超出文件大小" }).to_string();
            return ActionResult::Response(
                HttpResponse::bytes(416, "application/json; charset=utf-8", body)
                    .with_header("Content-Range", &format!("bytes */{total}"))
                    .with_header("Accept-Ranges", "bytes"),
            );
        }
        ByteRange::None => {
            if total > MAX_DOWNLOAD_SIZE {
                return download_error(
                    400,
                    "文件过大（整文件上限 256MB）：请使用面板下载（自动分片续传）或 SFTP",
                );
            }
            (200u16, 0, total.saturating_sub(1))
        }
    };
    let len = if total == 0 { 0 } else { end - start + 1 };
    if len > MAX_DOWNLOAD_SIZE {
        return download_error(400, "单次请求的分片过大（上限 256MB）");
    }
    let data = match read_range(&path, start, len) {
        Ok(v) => v,
        Err(e) => return download_error(500, &format!("读取文件失败：{e}")),
    };
    let name = file_label(&path);
    let disposition = dhrust::fileman::content_disposition(&name);
    // 分片下载只在最后一片记一条日志，避免大文件续传刷屏
    if status == 200 || end + 1 >= total {
        util::log_format(
            "文件管理：下载 {}（{} 字节{}）",
            &[
                &path.display().to_string(),
                &data.len().to_string(),
                if status == 206 { "，续传完成" } else { "" },
            ],
        );
    }
    let mut resp = HttpResponse::bytes(status, "application/octet-stream", data)
        .with_header("Content-Disposition", &disposition)
        .with_header("Accept-Ranges", "bytes")
        .with_header("ETag", &etag)
        .with_header("Cache-Control", "no-store");
    if status == 206 {
        resp = resp.with_header("Content-Range", &format!("bytes {start}-{end}/{total}"));
    }
    ActionResult::Response(resp)
}

/// 下载接口的错误响应：**真正的 HTTP 状态码** + JSON 体。
///
/// 与其它动作（HTTP 200 + body 内 `code`）不同——下载是二进制通道，
/// 前端按 HTTP 状态分流；若错误也用 200 返回，客户端会把错误 JSON 当成文件内容写盘。
fn download_error(status: u16, message: &str) -> ActionResult {
    let body = json!({ "code": status, "message": message }).to_string();
    ActionResult::Response(HttpResponse::json(status, body))
}

/// `POST /star/fileCompress`：压缩（`{paths: [], target: 目标目录, name: 压缩包名}`）。
pub fn file_compress(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.base().to_path_buf();
    let paths = match body_paths(panel, ctx) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let target = match resolve_path(base.as_path(), &arg(ctx, "target").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    if !target.is_dir() {
        return json_error(404, &format!("目标目录不存在：{}", target.display()));
    }
    let mut name = arg(ctx, "name").unwrap_or_default();
    if name.trim().is_empty() {
        name = "archive.zip".to_string();
    }
    let name = name.trim().to_string();
    if let Err(e) = validate_name(&name) {
        return json_error(400, &e);
    }
    let name = if name.to_ascii_lowercase().ends_with(".zip") {
        name
    } else {
        format!("{name}.zip")
    };
    let dst = target.join(&name);
    if dst.exists() {
        return json_error(400, &format!("已存在：{}", dst.display()));
    }
    for p in &paths {
        if let Err(e) = ensure_modifiable(p, &base) {
            return json_error(400, &e);
        }
        if fs::symlink_metadata(p).is_err() {
            return json_error(404, &format!("不存在：{}", p.display()));
        }
    }
    match compress_zip(&dst, &paths) {
        Ok((files, size)) => {
            util::log_format(
                "文件管理：压缩 {} 项 → {}（{} 字节）",
                &[
                    &paths.len().to_string(),
                    &dst.display().to_string(),
                    &size.to_string(),
                ],
            );
            json_result(
                0,
                "压缩完成",
                Some(
                    json!({ "path": dst.display().to_string(), "fileCount": files, "size": size }),
                ),
            )
        }
        Err(e) => json_error(500, &e),
    }
}

/// `POST /star/fileExtract`：解压（`{path, target?, password?}`）。
///
/// 支持 zip / 7z / tar / tar.gz / tar.bz2 / tar.xz / tar.zst / gz / bz2 / xz / zst；
/// zip 与 7z 支持密码（AES-256）。`target` 缺省 = 压缩包同级同名子目录（`a.zip` → `a/`）。
pub fn file_extract(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let base = panel.base().to_path_buf();
    let path = match resolve_path(base.as_path(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    if fs::symlink_metadata(&path).is_err() {
        return json_error(404, &format!("文件不存在：{}", path.display()));
    }
    if path.is_dir() {
        return json_error(400, "目标是目录，无法解压");
    }
    let target = match arg(ctx, "target") {
        Some(t) if !t.trim().is_empty() => match resolve_path(base.as_path(), &t) {
            Ok(p) => p,
            Err(e) => return json_error(400, &e),
        },
        _ => dhrust::fileman::default_extract_target(&path),
    };
    let password = arg(ctx, "password");
    match dhrust::fileman::extract_archive(&path, &target, password.as_deref()) {
        Ok(report) => {
            let label = report.format.map(|f| f.label()).unwrap_or("");
            util::log_format(
                "文件管理：解压 {}（{}）→ {}（{} 个文件，{} 字节，跳过 {}，覆盖 {}）",
                &[
                    &path.display().to_string(),
                    label,
                    &target.display().to_string(),
                    &report.files.to_string(),
                    &report.bytes.to_string(),
                    &report.skipped.to_string(),
                    &report.overridden.to_string(),
                ],
            );
            json_result(
                0,
                &format!("解压完成（{label}）"),
                Some(json!({
                    "target": target.display().to_string(),
                    "fileCount": report.files,
                    "bytes": report.bytes,
                    "format": report.format.map(|f| f.code()).unwrap_or(""),
                    "formatLabel": label,
                    "skipped": report.skipped,
                    "overridden": report.overridden,
                })),
            )
        }
        Err(e) => json_error(400, &e),
    }
}

/// `POST /star/fileChmod`：修改权限（`{path, mode: "755"}`，仅 Unix）。
pub fn file_chmod(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let path = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let mode_text = arg(ctx, "mode").unwrap_or_default();
    let Ok(mode) = u32::from_str_radix(mode_text.trim().trim_start_matches("0o"), 8) else {
        return json_error(400, "权限格式应为八进制（如 755）");
    };
    if mode > 0o7777 {
        return json_error(400, "权限超出范围");
    }
    if fs::symlink_metadata(&path).is_err() {
        return json_error(404, &format!("不存在：{}", path.display()));
    }
    match chmod(&path, mode) {
        Ok(()) => {
            util::log_format(
                "文件管理：修改权限 {} → {:o}",
                &[&path.display().to_string(), &format!("{:o}", mode)],
            );
            json_result(0, "权限已修改", None)
        }
        Err(e) => json_error(500, &e),
    }
}

/// `GET /star/fileSearch?path=&q=`：按名称搜索。
pub fn file_search(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let root = match resolve_path(panel.base(), &arg(ctx, "path").unwrap_or_default()) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    let q = arg(ctx, "q").unwrap_or_default();
    if q.trim().is_empty() {
        return json_error(400, "缺少搜索关键词");
    }
    if !root.is_dir() {
        return json_error(404, &format!("目录不存在：{}", root.display()));
    }
    let mut data = search_dir(&root, q.trim());
    if let Some(obj) = data.as_object_mut() {
        obj.insert("root".to_string(), json!(root.display().to_string()));
    }
    json_result(0, "", Some(data))
}

/// `POST /star/fileSize {"path"}`：按需计算文件夹大小（手动点击“计算”时调用；超限返回部分值）。
pub fn file_dir_size(panel: &WebPanel, ctx: &Ctx) -> ActionResult {
    if !panel.check_auth(ctx) {
        return json_error(401, "Unauthorized");
    }
    let input = json_body(ctx)
        .and_then(|v| v.get("path").and_then(|s| s.as_str()).map(String::from))
        .unwrap_or_default();
    let path = match resolve_path(panel.base(), &input) {
        Ok(p) => p,
        Err(e) => return json_error(400, &e),
    };
    // fs::metadata 跟随符号链接（允许计算链接指向的目录）
    let md = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => return json_error(404, &format!("路径不存在：{}（{}）", path.display(), e)),
    };
    if !md.is_dir() {
        return json_error(400, "仅支持文件夹");
    }
    let (bytes, files, dirs, partial) = size_recursive(&path);
    util::log_format(
        "文件管理：计算目录大小 {}（{} 字节，{} 文件，{} 子目录）",
        &[
            &path.display().to_string(),
            &bytes.to_string(),
            &files.to_string(),
            &dirs.to_string(),
        ],
    );
    json_result(
        0,
        if partial {
            "已计算（目录过大，结果为部分统计）"
        } else {
            "已计算"
        },
        Some(json!({
            "path": path.display().to_string(),
            "bytes": bytes,
            "files": files,
            "dirs": dirs,
            "partial": partial,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    // 仅测试使用的下沉能力（面板 handler 不直接调用）
    use dhrust::fileman::{copy_recursive, dir_stats, is_protected, percent_encode};

    /// 独立临时目录。
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pek-fileman-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn dir_size_recursive_counts() {
        let dir = temp_dir("size");
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("f1.txt"), b"12345").unwrap();
        fs::write(dir.join("a/f2.txt"), b"123").unwrap();
        fs::write(dir.join("a/b/f3.txt"), b"1").unwrap();
        let (bytes, files, dirs, partial) = size_recursive(&dir);
        assert_eq!(bytes, 9);
        assert_eq!(files, 3);
        assert_eq!(dirs, 2);
        assert!(!partial);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Range 解析/区间读取已下沉 `dhrust::fileman`（库内已有完整用例），
    /// 这里只核对面板下载分支依赖的几种取值。
    #[test]
    fn byte_range_variants_cover_download_branches() {
        assert_eq!(parse_byte_range(None, 100), ByteRange::None);
        assert_eq!(
            parse_byte_range(Some("bytes=10-19"), 100),
            ByteRange::Valid(10, 19)
        );
        assert_eq!(
            parse_byte_range(Some("bytes=100-"), 100),
            ByteRange::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range(Some("bytes=0-1,5-9"), 100),
            ByteRange::None
        );
        assert!(if_range_matches(Some("\"stale\""), "\"fresh\"") == false);
        assert!(if_range_matches(None, "\"fresh\""));
        let dir = temp_dir("range");
        let file = dir.join("a.bin");
        fs::write(&file, b"0123456789").unwrap();
        assert_eq!(read_range(&file, 3, 4).unwrap(), b"3456");
        assert!(read_range(&file, 10, 0).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_absolute_relative_and_dotdot_paths() {
        let base = Path::new("/opt/app");
        assert_eq!(
            resolve_path(base, "/var/log/../log/x").unwrap(),
            PathBuf::from("/var/log/x")
        );
        assert_eq!(
            resolve_path(base, "data").unwrap(),
            PathBuf::from("/opt/app/data")
        );
        assert!(resolve_path(base, "  ").is_err());
    }

    #[test]
    fn protects_root_first_level_and_base() {
        let base = Path::new("/opt/star");
        assert!(is_protected(Path::new("/"), base));
        assert!(is_protected(Path::new("/etc"), base));
        assert!(is_protected(Path::new("/usr"), base));
        assert!(!is_protected(Path::new("/etc/nginx"), base));
        assert!(!is_protected(Path::new("/var/log"), base));
        assert!(is_protected(base, base));
    }

    #[test]
    fn validates_names() {
        assert!(validate_name("a.txt").is_ok());
        assert!(validate_name("..").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("a\\b").is_err());
        assert!(validate_name("").is_err());
    }

    #[test]
    fn list_entries_sorted_dirs_first() {
        let dir = temp_dir("list");
        fs::create_dir(dir.join("zdir")).unwrap();
        fs::write(dir.join("b.txt"), b"hello").unwrap();
        fs::write(dir.join("A.txt"), b"world!").unwrap();
        let items = list_dir(&dir).unwrap();
        let names: Vec<String> = items
            .iter()
            .map(|v| v.get("name").unwrap().as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["zdir", "A.txt", "b.txt"]);
        let first = &items[0];
        assert!(first.get("isDir").unwrap().as_bool().unwrap());
        let second = &items[1];
        assert_eq!(second.get("size").unwrap().as_u64().unwrap(), 6);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 在线查看文件内容（`read_text`）：文本可读；二进制/非 UTF-8/目录/不存在都明确拒绝。
    ///
    /// 平台「在线目录 → 查看内容」与面板 `/star/fileRead` 共用本函数，
    /// 所以这里的边界就是两处入口的共同口径。
    #[test]
    fn read_text_reads_utf8_and_rejects_non_text() {
        let dir = temp_dir("read");
        let text = "{\n  \"a\": 1\n}\n中文行";
        fs::write(dir.join("a.json"), text.as_bytes()).unwrap();
        let v = read_text(&dir, "a.json").unwrap();
        assert_eq!(v.get("content").unwrap().as_str().unwrap(), text);
        assert_eq!(v.get("size").unwrap().as_u64().unwrap(), text.len() as u64);
        assert!(v.get("path").unwrap().as_str().unwrap().ends_with("a.json"));

        // 含 NUL → 判为二进制，拒绝在线查看（提示引导去下载）
        fs::write(dir.join("b.bin"), b"MZ\x00\x01\x02").unwrap();
        let e = read_text(&dir, "b.bin").unwrap_err();
        assert!(e.contains("二进制"), "实际：{e}");

        // 非 UTF-8（GBK 的“中”= 0xD6 0xD0）→ 明确拒绝，而不是显示乱码
        fs::write(dir.join("c.txt"), [0xD6u8, 0xD0]).unwrap();
        assert!(read_text(&dir, "c.txt").unwrap_err().contains("UTF-8"));

        // 目录不能“查看内容”
        fs::create_dir(dir.join("sub")).unwrap();
        assert!(read_text(&dir, "sub").unwrap_err().contains("目录"));

        // 不存在
        assert!(read_text(&dir, "none.txt").unwrap_err().contains("不存在"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn delete_copy_move_rename_roundtrip() {
        let dir = temp_dir("ops");
        let src = dir.join("src.txt");
        fs::write(&src, b"payload").unwrap();
        // 复制
        let copy_dst = dir.join("copy.txt");
        let (files, bytes) = copy_recursive(&src, &copy_dst).unwrap();
        assert_eq!((files, bytes), (1, 7));
        assert_eq!(fs::read(&copy_dst).unwrap(), b"payload");

        // 移动（目录）
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("f1.bin"), vec![0u8; 10]).unwrap();
        fs::write(sub.join("f2.bin"), vec![0u8; 20]).unwrap();
        fs::rename(&sub, dir.join("moved")).unwrap();
        let (f, b) = dir_stats(&dir.join("moved"));
        assert_eq!((f, b), (2, 30));

        // 删除（目录递归）
        let (files, bytes) = remove_path(&dir.join("moved")).unwrap();
        assert_eq!((files, bytes), (2, 30));
        assert!(!dir.join("moved").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn compress_and_extract_roundtrip() {
        let dir = temp_dir("zip");
        let a = dir.join("a.txt");
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(&a, b"AAAA").unwrap();
        fs::write(sub.join("b.txt"), b"BBBBBB").unwrap();

        let zip_path = dir.join("out.zip");
        let (files, size) = compress_zip(&zip_path, &[a.clone(), sub.clone()]).unwrap();
        assert_eq!(files, 2);
        assert!(size > 0);

        let out = dir.join("extract");
        fs::create_dir(&out).unwrap();
        let (efiles, _) = dhrust::fileman::extract_zip_file(&zip_path, &out).unwrap();
        assert_eq!(efiles, 2);
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"AAAA");
        assert_eq!(fs::read(out.join("sub/b.txt")).unwrap(), b"BBBBBB");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn search_finds_matches_and_limits() {
        let dir = temp_dir("search");
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::write(dir.join("needle.txt"), b"x").unwrap();
        fs::write(dir.join("inner/needle-2.txt"), b"y").unwrap();
        fs::write(dir.join("other.txt"), b"z").unwrap();
        let data = search_dir(&dir, "NEEDLE");
        let items = data.get("items").unwrap().as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert!(!data.get("truncated").unwrap().as_bool().unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn percent_encode_encodes_utf8() {
        assert_eq!(percent_encode("a b.txt"), "a%20b.txt");
        assert_eq!(percent_encode("日志.zip"), "%E6%97%A5%E5%BF%97.zip");
    }
}
