//! 应用包一键部署（面板「📦 上传应用包」）。
//!
//! 目标：把发行包（`.zip` / `.tar.gz`）直接交给星尘，自动完成
//! 「解压 → 识别主程序 → 落到工作目录 → 注册子服务 → 启动」，不再需要人工填写
//! 文件名/工作目录/部署模式等参数。
//!
//! 与 [`crate::deploy`] 的分工：
//! - 本模块只把「一个发行包」变成「工作目录里的可运行文件 + 一条正确的子服务配置」；
//! - 影子复制、拉起、守护、探活仍由 [`crate::manager`] / [`crate::deploy`] 完成
//!   （配置统一按影子模式，升级=重复上传，旧版本影子目录自动清理）。
//!
//! 包布局兼容两类（实测 DHDeploy Agent 两种发布包）：
//! - 根级布局：`dhdeploy-agent-rust.exe` + `install.ps1`（Windows 包）；
//! - 顶层目录：`dhdeploy-agent-linux/dhdeploy-agent-rust` + `install.sh`（Linux 包）。

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::AppConfig;
use crate::manager::AppManager;
use crate::util;

/// 上传包大小上限（与程序升级一致）。
pub const MAX_PACKAGE_SIZE: usize = 64 * 1024 * 1024;
/// 解压后总大小上限（防 zip bomb 把节点磁盘写满）。
const MAX_UNPACKED_SIZE: u64 = 512 * 1024 * 1024;
/// 解压条目数上限（防海量小文件拖垮磁盘/文件句柄）。
const MAX_ENTRY_COUNT: usize = 20_000;

/// 部署结果（面板回显）。
#[derive(Debug, Clone)]
pub struct Deployed {
    /// 服务名
    pub name: String,
    /// 启动程序（工作目录内的绝对路径）
    pub program: PathBuf,
    /// 工作目录
    pub work_dir: PathBuf,
    /// 写入的文件数
    pub files: usize,
    /// 是否更新了已有服务
    pub updated: bool,
    /// 是否已启动（原本运行中会重启）
    pub started: bool,
}

/// 包类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageKind {
    /// zip（PK 魔数）
    Zip,
    /// tar.gz / tgz（gzip 魔数）
    TarGz,
}

/// 按魔数判定包类型（不信扩展名：浏览器/脚本常把文件名改成 .zip）。
fn package_kind(data: &[u8]) -> Result<PackageKind, String> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return Ok(PackageKind::Zip);
    }
    if data.starts_with(&[0x1F, 0x8B]) {
        return Ok(PackageKind::TarGz);
    }
    Err("不支持的包格式：请上传 .zip 或 .tar.gz（.tgz）发行包".to_string())
}

/// 部署参数（[`deploy_bytes_ext`] 用；比旧签名多一个「新建时的工作目录」）。
#[derive(Debug, Clone, Default)]
pub struct DeployOptions<'a> {
    /// 用户指定的服务名（空 = 按包内主程序名推导）
    pub name_hint: Option<&'a str>,
    /// 启动参数（None = 新建无参数 / 升级保留原值）
    pub arguments: Option<&'a str>,
    /// 部署后是否启动（原本运行中的服务会重启）
    pub auto_start: bool,
    /// **仅新建时生效**：指定工作目录（平台「部署实例」里预置的 `DirPath`）。
    ///
    /// 升级时故意忽略：已有服务的目录不能因为平台传了个新值就被挑走，
    /// 那会让「升级」变成「换目录部署」，旧目录里的数据也跟着失联。
    pub work_dir: Option<&'a str>,
}

/// 部署一个应用包。
///
pub fn deploy_bytes(
    manager: &AppManager,
    package_name: &str,
    data: &[u8],
    name_hint: Option<&str>,
    arguments: Option<&str>,
    auto_start: bool,
) -> Result<Deployed, String> {
    deploy_bytes_ext(
        manager,
        package_name,
        data,
        &DeployOptions {
            name_hint,
            arguments,
            auto_start,
            work_dir: None,
        },
    )
}

/// 部署一个应用包（扩展版：可指定新建时的工作目录）。
///
/// - `package_name`：上传文件名（仅用于推导服务名与日志）；
/// - `opts.work_dir`：**仅新建应用时生效**（升级沿用已有配置，不搬家）。
pub fn deploy_bytes_ext(
    manager: &AppManager,
    package_name: &str,
    data: &[u8],
    opts: &DeployOptions,
) -> Result<Deployed, String> {
    if data.is_empty() {
        return Err("上传内容为空".to_string());
    }
    if data.len() > MAX_PACKAGE_SIZE {
        return Err(format!(
            "包过大（{} MB，上限 {} MB）",
            data.len() / 1024 / 1024,
            MAX_PACKAGE_SIZE / 1024 / 1024
        ));
    }

    // 目录安全校验放在最前：先拒绝，再解包（不把一个注定失败的包解开一遍）
    check_work_dir(opts, manager.base())?;
    let base = manager.base().to_path_buf();
    let staging = staging_dir(&base)?;
    let rs = deploy_staged(manager, &staging, package_name, data, opts);
    // 无论成败都清理暂存目录（成功路径的文件已复制到工作目录）
    let _ = fs::remove_dir_all(&staging);
    rs
}

/// 部署前校验调用方给的目录（`work_dir`）；空白视为未给。
fn check_work_dir(opts: &DeployOptions, base: &Path) -> Result<(), String> {
    if let Some(dir) = opts.work_dir.map(str::trim).filter(|s| !s.is_empty()) {
        validate_deploy_dir(Path::new(dir), base)?;
    }
    Ok(())
}

/// 暂存目录：`{base}/Data/apppkg-{pid}-{nanos}`（与工作目录同盘，保证原子改名可用）。
fn staging_dir(base: &Path) -> Result<PathBuf, String> {
    let data_dir = base.join("Data");
    fs::create_dir_all(&data_dir).map_err(|e| format!("创建 Data 目录失败：{e}"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = data_dir.join(format!("apppkg-{}-{}", std::process::id(), nonce));
    fs::create_dir_all(&dir).map_err(|e| format!("创建暂存目录失败：{e}"))?;
    Ok(dir)
}

/// 部署/覆盖目标目录的安全校验：绝对路径、非根目录、**不落在星尘自身目录内**。
///
/// 两条硬约束都来自「平台被冒充」的假设：即使攻击者能伪造平台下发指令，
/// 也不能让节点往 `/` 或星尘自己的目录里写文件（那句"升级星尘"会变成自毁）。
///
/// 比较前先做**词法规范化**：否则 `/opt/ragent/../apps/demo` 这种写法会被误判成
/// 「落在星尘目录内」而拒绝，反过来 `/opt/ragent/./Data` 之类的变体也可能绕过检查。
pub fn validate_deploy_dir(target: &Path, base: &Path) -> Result<(), String> {
    if target.as_os_str().is_empty() {
        return Err("未指定部署目录".to_string());
    }
    if !target.is_absolute() {
        return Err(format!("部署目录必须是绝对路径：{}", target.display()));
    }
    if target.parent().is_none() {
        return Err("拒绝部署到根目录".to_string());
    }
    let t = flatten(&util::lexical_normalize(target));
    let b = flatten(&util::lexical_normalize(base));
    // 前缀比较必须带分隔符：`/opt/ragent-apps` 不是 `/opt/ragent` 的子目录
    if t == b || t.starts_with(&(b + "/")) {
        return Err(format!(
            "拒绝部署到星尘自身目录（{}）；如需升级星尘本体请用自动升级或面板升级",
            target.display()
        ));
    }
    Ok(())
}

/// 路径 → 紧凑的斜杠形式（Windows 统一小写），用于前缀比较。
fn flatten(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.trim_end_matches('/').to_string();
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// 把包内容**覆盖**解压到目标目录（不注册服务、不动星尘配置）；返回写入文件数。
///
/// 用于「存量纳管」：C# 星尘托管的服务只换目录里的程序文件，重启交给星尘自己做
/// （**绝不改动 C# 的 `StarAgent.config`**，否则会破坏它自己的托管关系）。
///
/// 只覆盖、不删多余文件：删冗余需要「哪些是包内文件」的完整快照，误删线上数据
/// （上传目录、配置、日志）的代价远大于省下的磁盘。
/// 读取包里**指定条目**的文本内容（找不到返回 `Ok(None)`）。
///
/// 用于增量部署的「残留清理清单」（`.pek-prune.txt`）：只解压出该条目，不落盘到部署目录。
pub fn entry_text(data: &[u8], name: &str) -> Result<Option<String>, String> {
    if data.is_empty() {
        return Err("上传内容为空".to_string());
    }
    if data.len() > MAX_PACKAGE_SIZE {
        return Err(format!(
            "包过大（{} MB，上限 {} MB）",
            data.len() / 1024 / 1024,
            MAX_PACKAGE_SIZE / 1024 / 1024
        ));
    }
    let base = std::env::temp_dir().join(format!(
        "ra-entrytext-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&base).map_err(|e| format!("创建暂存目录失败：{e}"))?;
    let result = (|| -> Result<Option<String>, String> {
        let kind = package_kind(data)?;
        let unpack = base.join("unpack");
        fs::create_dir_all(&unpack).map_err(|e| format!("创建解压目录失败：{e}"))?;
        match kind {
            PackageKind::Zip => {
                let pkg = base.join("package.zip");
                fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
                check_zip_limits(&pkg)?;
                dhrust::zip::extract_zip_limited(&pkg, &unpack, MAX_UNPACKED_SIZE, MAX_ENTRY_COUNT)?;
            }
            PackageKind::TarGz => {
                let pkg = base.join("package.tar.gz");
                fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
                extract_tar_gz(&pkg, &unpack)?;
            }
        }
        // 清单可能位于顶层，也可能被单一顶层目录包着（`descend_root` 后）
        let root = descend_root(&unpack);
        for dir in [&root, &unpack] {
            let p = dir.join(name);
            if p.is_file() {
                let text = fs::read_to_string(&p)
                    .map_err(|e| format!("读取 {name} 失败：{e}"))?;
                return Ok(Some(text));
            }
        }
        Ok(None)
    })();
    let _ = fs::remove_dir_all(&base);
    result
}

#[allow(dead_code)]
pub fn package_entries_unused(data: &[u8]) -> Result<Vec<String>, String> {
    if data.is_empty() {
        return Err("上传内容为空".to_string());
    }
    if data.len() > MAX_PACKAGE_SIZE {
        return Err(format!(
            "包过大（{} MB，上限 {} MB）",
            data.len() / 1024 / 1024,
            MAX_PACKAGE_SIZE / 1024 / 1024
        ));
    }
    let base = std::env::temp_dir().join(format!(
        "ra-entries-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&base).map_err(|e| format!("创建暂存目录失败：{e}"))?;
    let result = (|| -> Result<Vec<String>, String> {
        let kind = package_kind(data)?;
        let unpack = base.join("unpack");
        fs::create_dir_all(&unpack).map_err(|e| format!("创建解压目录失败：{e}"))?;
        match kind {
            PackageKind::Zip => {
                let pkg = base.join("package.zip");
                fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
                check_zip_limits(&pkg)?;
                dhrust::zip::extract_zip_limited(&pkg, &unpack, MAX_UNPACKED_SIZE, MAX_ENTRY_COUNT)?;
            }
            PackageKind::TarGz => {
                let pkg = base.join("package.tar.gz");
                fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
                extract_tar_gz(&pkg, &unpack)?;
            }
        }
        let root = descend_root(&unpack);
        let mut out: Vec<String> = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(cur) = stack.pop() {
            let entries = fs::read_dir(&cur).map_err(|e| format!("读取解压目录失败：{e}"))?;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if let Ok(rel) = path.strip_prefix(&root) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        out.sort();
        Ok(out)
    })();
    let _ = fs::remove_dir_all(&base);
    result
}

/// 覆盖写入（**默认先做部署前备份**）。
///
/// `overwrite` / `overlay` 两条链路（直连与平台中转共用本函数）都在这里备份，
/// 备份失败即中止部署 —— 宁可这次不部署，也不要无备份地覆盖用户目录。
///
/// `backup_root` = Agent 数据目录：备份落在它下面的 `Data/DeployBackups/{应用}/`，
/// **不落部署目录同级**（那里常是 Web 根，备份里的源码/配置会被直接下载）。
pub fn overwrite_into(
    target: &Path,
    package_name: &str,
    data: &[u8],
    backup_root: &Path,
) -> Result<usize, String> {
    overwrite_into_ex(target, package_name, data, true, backup_root)
}

/// 覆盖写入（可显式关闭备份）。
pub fn overwrite_into_ex(
    target: &Path,
    package_name: &str,
    data: &[u8],
    backup: bool,
    backup_root: &Path,
) -> Result<usize, String> {
    if data.is_empty() {
        return Err("上传内容为空".to_string());
    }
    if data.len() > MAX_PACKAGE_SIZE {
        return Err(format!(
            "包过大（{} MB，上限 {} MB）",
            data.len() / 1024 / 1024,
            MAX_PACKAGE_SIZE / 1024 / 1024
        ));
    }
    if target.as_os_str().is_empty() {
        return Err("未指定覆盖目标目录".to_string());
    }
    // 存量覆盖的语义是「换掉已有应用目录里的文件」：目录不存在就是平台把 DirPath 填错了，
    // 此时凭空建一个目录并塞进文件，只会缁下一个没人托管、却占了磁盘的孤儿目录。
    if !target.is_dir() {
        return Err(format!(
            "覆盖目标目录不存在或不是目录：{}；存量覆盖只针对已存在的部署目录，不会新建",
            target.display()
        ));
    }
    let base = std::env::temp_dir().join(format!(
        "ra-overwrite-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&base).map_err(|e| format!("创建暂存目录失败：{e}"))?;
    let result = (|| -> Result<usize, String> {
        let kind = package_kind(data)?;
        let unpack = base.join("unpack");
        fs::create_dir_all(&unpack).map_err(|e| format!("创建解压目录失败：{e}"))?;
        match kind {
            PackageKind::Zip => {
                let pkg = base.join("package.zip");
                fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
                check_zip_limits(&pkg)?;
                dhrust::zip::extract_zip_limited(
                    &pkg,
                    &unpack,
                    MAX_UNPACKED_SIZE,
                    MAX_ENTRY_COUNT,
                )?;
            }
            PackageKind::TarGz => {
                let pkg = base.join("package.tar.gz");
                fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
                extract_tar_gz(&pkg, &unpack)?;
            }
        }
        let root = descend_root(&unpack);
        // 部署前备份（用户要求：直连与中转都要有；过滤规则见 crate::backup）
        if backup
            && let Some(b) = crate::backup::backup_target(target, package_name, backup_root)?
        {
            crate::util::log_format("部署前备份：{}", &[&b.summary()]);
        }
        let st = copy_tree(&root, target)?;
        if st.files == 0 && st.kept == 0 {
            return Err(format!(
                "包内没有可覆盖的文件（{}，包 {}）",
                target.display(),
                package_name
            ));
        }
        if st.kept > 0 {
            crate::util::log_format(
                "本次覆盖保留线上受保护文件 {} 个（Data/Settings 目录、appsettings*）",
                &[&st.kept.to_string()],
            );
        }
        Ok(st.files)
    })();
    let _ = fs::remove_dir_all(&base);
    result
}

/// 具体流程（暂存目录由调用方负责清理）。
fn deploy_staged(
    manager: &AppManager,
    staging: &Path,
    package_name: &str,
    data: &[u8],
    opts: &DeployOptions,
) -> Result<Deployed, String> {
    let name_hint = opts.name_hint;
    let arguments = opts.arguments;
    let auto_start = opts.auto_start;
    let kind = package_kind(data)?;
    let unpack = staging.join("unpack");
    fs::create_dir_all(&unpack).map_err(|e| format!("创建解压目录失败：{e}"))?;

    match kind {
        PackageKind::Zip => {
            let pkg = staging.join("package.zip");
            fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
            check_zip_limits(&pkg)?;
            // 双重防护：先按中央目录快速拒绝，解压时再按**实际写入字节**限制（声明 size 不可信）
            dhrust::zip::extract_zip_limited(
                &pkg,
                &unpack,
                MAX_UNPACKED_SIZE,
                MAX_ENTRY_COUNT,
            )?;
        }
        PackageKind::TarGz => {
            let pkg = staging.join("package.tar.gz");
            fs::write(&pkg, data).map_err(|e| format!("写入临时包失败：{e}"))?;
            extract_tar_gz(&pkg, &unpack)?;
        }
    }

    // 顶层目录下沉：Linux 发布包常带一层 `dhdeploy-agent-linux/`
    let root = descend_root(&unpack);

    // 探测用名称：用户指定 > 包文件名（去扩展名与版本/平台后缀）
    let probe = name_hint
        .map(sanitize_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_name(&package_stem(package_name)));

    let rel = find_program(&root, &probe)?;
    let program_src = root.join(&rel);
    ensure_platform(&program_src)?;

    // 服务名：用户指定 > 主程序名（`dhdeploy-agent-rust.exe` → `dhdeploy-agent-rust`）
    let name = name_hint
        .map(sanitize_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_name(&program_stem(&rel)));
    if name.is_empty() {
        return Err("无法推导服务名称，请在名称一栏填写".to_string());
    }

    let base = manager.base().to_path_buf();
    let existing = manager.config().find_app(&name).cloned();
    let is_new = existing.is_none();
    let mut app = existing.clone().unwrap_or_else(|| AppConfig {
        name: name.clone(),
        mode: "shadow".to_string(),
        reload_on_change: true,
        ..Default::default()
    });
    // 新建时采纳调用方给的工作目录（平台「部署实例」预置的 DirPath）；
    // 已有服务一律沿用原配置 —— 升级不该把应用目录搬走。
    if is_new
        && let Some(dir) = opts.work_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        app.working_directory = Some(dir.to_string());
    }

    // 工作目录：沿用已有配置；新应用按 deploy 约定（`{base}/../apps/{name}`）
    let work = crate::deploy::work_dir(&base, &app);
    // 升级场景：覆盖前先备份现有工作目录（新建没有旧内容可备份）
    if !is_new
        && let Some(b) = crate::backup::backup_target(&work, &name, manager.base())?
    {
        util::log_format("部署前备份（应用升级）：{}", &[&b.summary()]);
    }
    let st = copy_tree(&root, &work)?;
    if st.files == 0 && st.kept == 0 {
        return Err("包内没有可部署的文件".to_string());
    }
    let files = st.files;
    if st.kept > 0 {
        util::log_format(
            "本次部署保留线上受保护文件 {} 个（Data/Settings 目录、appsettings*）",
            &[&st.kept.to_string()],
        );
    }

    let program = work.join(&rel);
    app.name = name.clone();
    app.file_name = program.display().to_string();
    if app
        .working_directory
        .as_deref()
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        app.working_directory = Some(work.display().to_string());
    }
    if app.mode.trim().is_empty() {
        app.mode = "shadow".to_string();
    }
    // 参数：显式传入则覆盖；留空时新建保持无参数、升级保留原参数
    if let Some(args) = arguments.map(str::trim).filter(|s| !s.is_empty()) {
        app.arguments = Some(args.to_string());
    }
    // 启用：升级沿用原状态；新部署按「部署后是否启动」决定
    app.enable = existing.as_ref().map(|e| e.enable).unwrap_or(auto_start);

    let was_running = manager
        .find_runtime(&name)
        .map(|rt| rt.status().running)
        .unwrap_or(false);

    manager.upsert_app(app);
    let action = if existing.is_some() { "更新" } else { "新增" };
    util::log_format(
        "部署应用包 {}{} → {}（{} 个文件，工作目录 {}）",
        &[
            action,
            name.as_str(),
            program.display().to_string().as_str(),
            files.to_string().as_str(),
            work.display().to_string().as_str(),
        ],
    );

    let mut started = false;
    if was_running {
        // 升级场景：文件已替换，重启使新版本生效（影子模式运行中也能安全替换）
        match manager.restart_app(&name, "应用包部署更新") {
            Ok(_) => started = true,
            Err(e) => util::log_error(&format!("应用[{name}]部署后重启失败：{e}")),
        }
    } else if auto_start {
        match manager.start_app(&name) {
            Ok(_) => started = true,
            Err(e) => util::log_error(&format!("应用[{name}]部署后启动失败：{e}")),
        }
    }

    Ok(Deployed {
        name,
        program,
        work_dir: work,
        files,
        updated: existing.is_some(),
        started,
    })
}

/// 从本机目录安装子服务：**目录即运行目录**（不复制程序文件）。
///
/// 与 [`deploy_bytes`]（上传包安装）的分工：包安装会把包内文件复制到
/// `{base}/../apps/{名称}` 再运行；本函数用于「程序已经在机器上」（客户自己放的、
/// 或由别的安装器装的），星尘只负责**识别主程序 → 注册子服务 →（可选）拉起**。
///
/// - `dir`：程序所在目录（绝对路径；相对路径由调用方按基础目录解析）；
/// - `name_hint`：服务名提示，留空取主程序名；同时作为主程序探测名（目录里有多个可执行文件时用它点名）；
/// - `program_hint`：主程序文件（相对 `dir` 的路径，如 `bin/app.dll`）；留空自动识别；
/// - `auto_start`：新建时是否立即启动（已有同名服务沿用原启用状态）。
///
/// **运行方式固定为影子模式**（与包安装、自升级一致，不回退标准模式）：
/// - 单文件程序：只复制主程序到 `{目录}/../shadow/{名称}-{md5前8位}`；
/// - **多文件程序（.NET 目录等）**：整目录复制到影子（含 dll / deps / runtimeconfig / 静态资源），
///   但**不复制 `Data` / `Log` / `Temp` / `Cache` 等运行期目录**——数据/日志仍在原目录；
/// 覆盖主程序即自动升级（md5 变化 → 重建影子 → 重启）；配置以工作目录为准，每次启动前同步进影子。
/// 程序需按环境变量 `BasePath` 定位数据目录（星尘标准契约）；把数据写在 exe 旁边的第三方程序
/// 应改用 `Standard` 模式（原地运行）。
///
/// 安全边界：拒绝根目录/盘符根、星尘自身目录及其上级、星尘影子目录；
/// 同名服务已存在且工作目录不同时直接报错（避免误改别人的应用）。
pub fn install_from_dir(
    manager: &AppManager,
    dir: &Path,
    name_hint: Option<&str>,
    program_hint: Option<&str>,
    auto_start: bool,
) -> Result<Deployed, String> {
    let base = manager.base().to_path_buf();
    let dir = crate::util::lexical_normalize(dir);
    validate_install_dir(&base, &dir)?;

    // 探测名：显式名称 > 目录名（与包安装「包文件名」同位）
    let probe = name_hint
        .map(sanitize_name)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            dir.file_name()
                .map(|n| sanitize_name(&n.to_string_lossy()))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let rel = match program_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(hint) => {
            let p = Path::new(hint);
            if p.is_absolute() || hint.contains("..") {
                return Err(
                    "主程序文件请填相对目录的路径（不允许绝对路径或 ..）".to_string()
                );
            }
            if !dir.join(p).is_file() {
                return Err(format!("主程序文件不存在：{}", dir.join(p).display()));
            }
            p.to_path_buf()
        }
        None => find_program(&dir, &probe)?,
    };
    let program = dir.join(&rel);
    ensure_platform(&program)?;

    let name = name_hint
        .map(sanitize_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_name(&program_stem(&rel)));
    if name.is_empty() {
        return Err("无法推导服务名称，请填写名称".to_string());
    }

    let existing = manager.config().find_app(&name).cloned();
    if let Some(e) = &existing {
        let same_dir = e
            .working_directory
            .as_deref()
            .map(|w| crate::util::lexical_normalize(&crate::util::resolve(&base, w)))
            .map(|p| p == dir)
            .unwrap_or(false);
        if !same_dir {
            return Err(format!(
                "已存在同名服务「{name}」（工作目录 {}）；请换一个名称，或先删除该服务再安装",
                e.working_directory
                    .clone()
                    .unwrap_or_else(|| "未配置".to_string())
            ));
        }
    }

    let mut app = existing.clone().unwrap_or_else(|| AppConfig {
        name: name.clone(),
        reload_on_change: true,
        ..Default::default()
    });
    app.name = name.clone();
    app.working_directory = Some(dir.display().to_string());
    app.file_name = program.display().to_string();
    // 硬规则：一律影子模式（用户口径「也要以影子的方式运行，这条不会改变」）
    app.mode = "shadow".to_string();
    // 启用：已有服务沿用原状态（升级不该改变启停策略）；新建按「安装后是否启动」
    app.enable = existing.as_ref().map(|e| e.enable).unwrap_or(auto_start);

    let was_running = manager
        .find_runtime(&name)
        .map(|rt| rt.status().running)
        .unwrap_or(false);

    manager.upsert_app(app);
    util::log_format(
        "从目录安装应用{}{} → {}（工作目录 {}，影子运行）",
        &[
            if existing.is_some() { "（更新）" } else { "（新增）" },
            name.as_str(),
            program.display().to_string().as_str(),
            dir.display().to_string().as_str(),
        ],
    );

    let mut started = false;
    if was_running {
        match manager.restart_app(&name, "从目录重新安装") {
            Ok(_) => started = true,
            Err(e) => util::log_error(&format!("应用[{name}]安装后重启失败：{e}")),
        }
    } else if auto_start {
        match manager.start_app(&name) {
            Ok(_) => started = true,
            Err(e) => util::log_error(&format!("应用[{name}]安装后启动失败：{e}")),
        }
    }

    Ok(Deployed {
        name,
        program,
        work_dir: dir,
        files: 0,
        updated: existing.is_some(),
        started,
    })
}

/// 目录安装的边界检查（根/盘符根、星尘自身目录及其上级、影子目录一律拒绝）。
fn validate_install_dir(base: &Path, dir: &Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!("安装目录不存在或不是目录：{}", dir.display()));
    }
    if dir.parent().is_none() {
        return Err("安装目录不能是根目录/盘符根".to_string());
    }
    if dhrust::io::is_shadow_dir(dir) {
        return Err("安装目录不能是星尘的影子目录（重启即换名并删除）".to_string());
    }
    let base = crate::util::lexical_normalize(base);
    if dir == base || base.starts_with(dir) {
        return Err(format!(
            "安装目录不能是星尘自身目录或其上级：{}",
            dir.display()
        ));
    }
    Ok(())
}

/// 解压 tar.gz（防路径穿越/链接逃逸/zip bomb；Unix 下保留可执行位）。
fn extract_tar_gz(pkg: &Path, target: &Path) -> Result<usize, String> {
    let file = fs::File::open(pkg).map_err(|e| format!("打开压缩包失败：{e}"))?;
    let reader = flate2::read::GzDecoder::new(std::io::BufReader::new(file));
    // 限制解压流读取量（防极端 gzip 炸弹；正常包远小于此值）
    let limited = std::io::Read::take(reader, MAX_UNPACKED_SIZE.saturating_add(64 * 1024));
    let mut archive = tar::Archive::new(limited);

    let mut count = 0usize;
    let mut total: u64 = 0;
    let entries = archive
        .entries()
        .map_err(|e| format!("读取 tar 失败：{e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("读取 tar 条目失败：{e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("tar 条目路径非法：{e}"))?
            .into_owned();
        if is_unsafe_tar_path(&path) {
            return Err(format!("包内路径非法（路径穿越）：{}", path.display()));
        }
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() {
            return Err(format!(
                "包内包含符号链接/硬链接（拒绝，防链接逃逸）：{}",
                path.display()
            ));
        }
        if !kind.is_file() && !kind.is_dir() {
            return Err(format!("包内包含不支持的条目类型：{}", path.display()));
        }
        count += 1;
        if count > MAX_ENTRY_COUNT {
            return Err(format!("压缩包条目过多（上限 {MAX_ENTRY_COUNT}）"));
        }
        total = total.saturating_add(entry.size());
        if total > MAX_UNPACKED_SIZE {
            return Err(format!(
                "解压后总大小超过上限（{} MB）",
                MAX_UNPACKED_SIZE / 1024 / 1024
            ));
        }
        entry
            .unpack_in(target)
            .map_err(|e| format!("解压条目失败 {}：{e}", path.display()))?;
    }
    if count == 0 {
        return Err("压缩包为空".to_string());
    }
    Ok(count)
}

/// 预扫描 zip 条目数与解压后总大小（防 zip bomb；不读文件内容，只读中央目录）。
fn check_zip_limits(pkg: &Path) -> Result<(), String> {
    let file = fs::File::open(pkg).map_err(|e| format!("打开压缩包失败：{e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("读取压缩包失败：{e}"))?;
    if archive.len() > MAX_ENTRY_COUNT {
        return Err(format!(
            "压缩包条目过多（{}，上限 {MAX_ENTRY_COUNT}）",
            archive.len()
        ));
    }
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("读取压缩包条目失败：{e}"))?;
        // 符号链接条目直接拒绝（解压器不会创建链接，但避免后续误用）
        if entry.unix_mode().map(|m| m & 0o170000 == 0o120000).unwrap_or(false) {
            return Err(format!(
                "压缩包包含符号链接（拒绝）：{}",
                entry.name()
            ));
        }
        total = total.saturating_add(entry.size());
        if total > MAX_UNPACKED_SIZE {
            return Err(format!(
                "解压后总大小超过上限（{} MB）",
                MAX_UNPACKED_SIZE / 1024 / 1024
            ));
        }
    }
    Ok(())
}

/// tar 条目路径是否危险（绝对路径、盘符前缀、或含 `..` 上跳）。
fn is_unsafe_tar_path(path: &Path) -> bool {
    path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

/// 顶层目录下沉：包内只有一个目录时继续向下（最多 8 层；根级有文件即停止）。
fn descend_root(unpack: &Path) -> PathBuf {
    let mut cur = unpack.to_path_buf();
    for _ in 0..8 {
        let Ok(rd) = fs::read_dir(&cur) else {
            break;
        };
        let entries: Vec<_> = rd.flatten().collect();
        if entries.len() != 1 {
            break;
        }
        let only = entries[0].path();
        if !only.is_dir() {
            break;
        }
        cur = only;
    }
    cur
}

/// 在解压目录中查找主程序（返回相对 `root` 的路径）。
///
/// 顺序：
/// 1. 标准检索 [`crate::deploy::find_exe`]（名称精确匹配 / `名称.exe` / 唯一 exe /
///    `runtimeconfig.json` 配套 dll / `名称.dll` / `名称.jar`）——根目录优先，再逐层（≤2 层）；
/// 2. 启发式：当前平台的可执行文件（Windows 的 `.exe`；Unix 的「可执行位 + 非脚本」），
///    多个候选时优先无扩展名、再按名称排序取首个。
fn find_program(root: &Path, hint: &str) -> Result<PathBuf, String> {
    for dir in walk_dirs(root, 2) {
        let mut args = String::new();
        if let Some(p) = crate::deploy::find_exe(&dir, hint, &mut args) {
            return Ok(rel_of(root, &p));
        }
    }

    let mut candidates = Vec::new();
    collect_executables(root, 0, &mut candidates);
    if candidates.is_empty() {
        return Err(format!(
            "包内未找到可执行文件或脚本入口（探测名：{hint}）；可在安装时填写「主程序文件」指定"
        ));
    }

    candidates.sort_by_key(|p| {
        let name = p
            .file_name()
            .map(|f| f.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let has_ext = p.extension().is_some();
        // 无扩展名优先；名字越短越可能是主程序（install/readme 已被排除）
        (has_ext, name.len(), name)
    });
    Ok(rel_of(root, &candidates[0]))
}

/// 逐层目录（根优先，深度 ≤ `depth`）。
fn walk_dirs(root: &Path, depth: usize) -> Vec<PathBuf> {
    let mut dirs = vec![root.to_path_buf()];
    let mut frontier = vec![root.to_path_buf()];
    for _ in 0..depth {
        let mut next = Vec::new();
        for dir in frontier {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if entry.path().is_dir() {
                    let p = entry.path();
                    dirs.push(p.clone());
                    next.push(p);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    dirs
}

/// 递归收集可执行文件候选（深度 ≤2，跳过明显的脚本/说明文件）。
fn collect_executables(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if depth < 2 {
                collect_executables(&path, depth + 1, out);
            }
            continue;
        }
        if is_program_candidate(&path) {
            out.push(path);
        }
    }
}

/// 是否可能是主程序。
fn is_program_candidate(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|f| f.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.is_empty() {
        return false;
    }

    // 安装/说明/校验等辅助文件
    const EXCLUDED_SUFFIX: &[&str] = &[
        ".sh", ".ps1", ".bat", ".cmd", ".py", ".pl", ".js", ".md", ".txt", ".json", ".log",
        ".sums", ".sig", ".sha256", ".yaml", ".yml", ".toml", ".xml",
    ];
    if EXCLUDED_SUFFIX.iter().any(|s| name.ends_with(s)) {
        return false;
    }
    const EXCLUDED_PREFIX: &[&str] = &["install", "uninstall", "setup", "start.", "stop."];
    if EXCLUDED_PREFIX.iter().any(|s| name.starts_with(s)) {
        return false;
    }

    #[cfg(windows)]
    {
        name.ends_with(".exe")
    }
    #[cfg(not(windows))]
    {
        // Unix：要求「无扩展名」且（可执行位 或 ELF/Mach-O 文件头）
        if path.extension().is_some() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(md) = fs::metadata(path)
                && md.permissions().mode() & 0o111 != 0
            {
                return true;
            }
        }
        looks_like_binary(path)
    }
}

/// 文件头是否为本平台可执行格式（ELF / Mach-O / `#!` 脚本）。
#[cfg_attr(windows, allow(dead_code))]
fn looks_like_binary(path: &Path) -> bool {
    let Ok(head) = read_head(path, 4) else {
        return false;
    };
    matches!(
        head.as_slice(),
        [0x7F, b'E', b'L', b'F'] | [0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE]
    ) || head.starts_with(b"#!")
}

/// 平台兼容性检查：拒绝明显的跨平台包（Windows 传了 Linux 包 / 反之）。
fn ensure_platform(path: &Path) -> Result<(), String> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    // dll/jar 交由 dotnet/java 运行时，不在此判定
    if ext == "dll" || ext == "jar" {
        return Ok(());
    }

    let head = read_head(path, 4).unwrap_or_default();
    let is_elf = head == [0x7F, b'E', b'L', b'F'];
    let is_macho = matches!(
        head.as_slice(),
        [0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE] | [0xCF, 0xFA, 0xED, 0xFE]
    );
    #[cfg(not(windows))]
    let is_pe = head.starts_with(b"MZ");
    #[cfg(not(windows))]
    let is_script = head.starts_with(b"#!");

    #[cfg(windows)]
    if is_elf || is_macho {
        return Err("包内可执行文件不是 Windows 程序（是否上传了 Linux/macOS 包？）".to_string());
    }
    #[cfg(not(windows))]
    if is_pe {
        return Err("包内可执行文件是 Windows 程序（是否上传了 Windows 包？）".to_string());
    }
    #[cfg(not(windows))]
    if !(is_elf || is_macho || is_script) {
        return Err("包内主程序格式无法识别（期望 ELF/Mach-O 或脚本）".to_string());
    }
    Ok(())
}

/// 读取文件头 N 字节。
fn read_head(path: &Path, n: usize) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut buf = vec![0u8; n];
    let read = f.read(&mut buf)?;
    buf.truncate(read);
    Ok(buf)
}

/// 部署保护判断（对齐 C# `DeployService.IsProtectedDeployPath`）。
///
/// 命中任一即视为「配置类文件」：
/// 1. 相对路径里**任意层级（不含文件名那层）**名为 `Data` / `Settings` 的目录；
/// 2. 任意路径段含 `appsettings`（不区分大小写）。
///
/// 语义：这类文件**线上已存在时保留线上版本**（不覆盖）——新部署时目标目录为空，
/// 自然照常写入；升级/覆盖时不会把线上配置冲掉。
///
/// 实现已下沉 `dhrust::upgrade::is_protected_deploy_path`（2026-12-08，
/// 与 DHDeploy.Agent.Rust 共用同一份规则）。
pub fn is_protected_path(relative: &str) -> bool {
    dhrust::upgrade::is_protected_deploy_path(relative)
}

/// 复制统计。
#[derive(Clone, Copy, Debug, Default)]
struct CopyStats {
    /// 实际写入的文件数
    files: usize,
    /// 因「线上已存在且属于保护范围」而保留线上版本的文件数
    kept: usize,
}

/// 递归复制目录到工作目录（覆盖同名文件；跳过临时文件与受保护配置）。
fn copy_tree(src: &Path, dst: &Path) -> Result<CopyStats, String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建工作目录失败 {}：{e}", dst.display()))?;
    let mut st = CopyStats::default();
    copy_tree_inner(src, dst, "", &mut st)?;
    Ok(st)
}

/// 递归复制实现（`rel` 是相对目标目录的路径，用于保护判断）。
fn copy_tree_inner(
    src: &Path,
    dst: &Path,
    rel: &str,
    st: &mut CopyStats,
) -> Result<(), String> {
    let entries = fs::read_dir(src).map_err(|e| format!("读取目录失败 {}：{e}", src.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let name = entry.file_name().to_string_lossy().to_string();
        let rel_path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if path.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| format!("创建目录失败 {}：{e}", target.display()))?;
            copy_tree_inner(&path, &target, &rel_path, st)?;
            continue;
        }

        let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".del") || lower.ends_with(".tmp") {
            continue;
        }
        // 增量包的残留清理清单：只给节点读，**绝不能**写进部署目录
        if lower == ".pek-prune.txt" {
            continue;
        }
        // 受保护配置：线上已存在同名文件则保留线上版本（不覆盖）
        if is_protected_path(&rel_path) && target.exists() {
            st.kept += 1;
            crate::util::log_format("部署保留线上受保护文件：{}", &[&rel_path]);
            continue;
        }
        crate::deploy::copy_file_safe(&path, &target)
            .map_err(|e| format!("复制文件失败 {}：{e}", target.display()))?;
        st.files += 1;
    }
    Ok(())
}

/// 相对路径（跨盘/异常时回退为绝对路径）。
fn rel_of(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root).unwrap_or(path).to_path_buf()
}

/// 主程序名（去扩展名）。
fn program_stem(rel: &Path) -> String {
    rel.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".to_string())
}

/// 包文件名去扩展名（`.tar.gz` 视为一个扩展名）。
fn package_stem(package_name: &str) -> String {
    let mut name = package_name.trim().to_string();
    let lower = name.to_ascii_lowercase();
    for suffix in [".tar.gz", ".tgz", ".zip"] {
        if lower.ends_with(suffix) {
            name.truncate(name.len() - suffix.len());
            break;
        }
    }
    // 去掉常见平台与版本后缀（`dhdeploy-agent-windows-x64-v1.0.41` → `dhdeploy-agent`）
    let mut cut = name.len();
    let lower = name.to_ascii_lowercase();
    for marker in [
        "-windows", "-linux", "-win", "-x64", "-x86", "-arm64", "-aarch64", "-riscv64",
        "-loongarch64", "-musl", "-v0", "-v1", "-v2", "-v3", "-v4", "-v5", "-v6", "-v7", "-v8",
        "-v9",
    ] {
        if let Some(i) = lower.find(marker)
            && i > 0
            && i < cut
        {
            cut = i;
        }
    }
    if cut > 0 {
        name.truncate(cut);
    }
    name
}

/// 名称规范化：仅保留 `[A-Za-z0-9._-]`，其余替换为 `-`，折叠连续分隔符，截断 64。
pub fn sanitize_name(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_sep = false;
    for c in text.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            out.push(c);
            last_sep = false;
        } else {
            if !last_sep && !out.is_empty() {
                out.push('-');
                last_sep = true;
            }
        }
    }
    // 去掉前导分隔符（`../etc` → `etc`）与尾部分隔符
    while out.starts_with('-') || out.starts_with('.') {
        out.remove(0);
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }
    if out.len() > 64 {
        out.truncate(64);
        while out.ends_with('-') || out.ends_with('.') {
            out.pop();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 保护规则对齐 C# `IsProtectedDeployPath`（与 `DHDeploy.Agent.Rust::is_config_protected` 同口径）。
    #[test]
    fn protected_paths_match_csharp_rules() {
        // 含 appsettings 的文件（任意层级）
        assert!(is_protected_path("appsettings.json"));
        assert!(is_protected_path("appsettings.Production.json"));
        assert!(is_protected_path("sub/dir/appsettings.Staging.json"));
        assert!(is_protected_path("AppSettings.json"), "大小写不敏感");
        // 任意层级名为 Data / Settings 的目录
        assert!(is_protected_path("Data/DH.db"));
        assert!(is_protected_path("sub/Settings/site.json"));
        assert!(is_protected_path("settings/a.json"));
        // 反斜杠路径也认
        assert!(is_protected_path("data\\dh.db"));
        // 不算保护：普通业务文件、只是名字里带 Data 的文件
        assert!(!is_protected_path("app.dll"));
        assert!(!is_protected_path("Data.txt"), "文件名里的 Data 不是目录");
        assert!(!is_protected_path("bin/app.exe"));
        assert!(!is_protected_path(""));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ragent-apppkg-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sanitize_name_rules() {
        assert_eq!(sanitize_name("dhdeploy-agent-rust"), "dhdeploy-agent-rust");
        assert_eq!(sanitize_name("DH Deploy Agent"), "DH-Deploy-Agent");
        assert_eq!(sanitize_name("../etc/passwd"), "etc-passwd");
        assert_eq!(sanitize_name("   "), "");
        assert_eq!(sanitize_name("a//b"), "a-b");
        assert!(sanitize_name(&"x".repeat(100)).len() <= 64);
    }

    #[test]
    fn package_stem_strips_platform_and_version() {
        assert_eq!(
            package_stem("dhdeploy-agent-windows-x64-v1.0.41.zip"),
            "dhdeploy-agent"
        );
        assert_eq!(
            package_stem("dhdeploy-agent-linux-v1.0.41.tar.gz"),
            "dhdeploy-agent"
        );
        assert_eq!(package_stem("myapp.zip"), "myapp");
    }

    #[test]
    fn descend_root_skips_single_top_dir() {
        let tmp = temp_dir("descend");
        let inner = tmp.join("pack").join("dhdeploy-agent-linux");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("dhdeploy-agent-rust"), b"\x7FELF").unwrap();
        assert_eq!(descend_root(&tmp.join("pack")), inner);

        // 根级有文件时不继续下沉
        let flat = temp_dir("flat");
        std::fs::write(flat.join("a.exe"), b"MZ").unwrap();
        std::fs::create_dir_all(flat.join("sub")).unwrap();
        assert_eq!(descend_root(&flat), flat);
    }

    #[test]
    fn find_program_prefers_name_and_falls_back_to_single_exe() {
        let tmp = temp_dir("find");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("README.md"), b"readme").unwrap();
        if cfg!(windows) {
            std::fs::write(tmp.join("helper.exe"), b"MZ").unwrap();
            std::fs::write(tmp.join("dhdeploy-agent-rust.exe"), b"MZ").unwrap();
        } else {
            std::fs::write(tmp.join("install.sh"), b"#!/bin/sh").unwrap();
            let bin = tmp.join("dhdeploy-agent-rust");
            std::fs::write(&bin, b"\x7FELF").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perm = std::fs::metadata(&bin).unwrap().permissions();
                perm.set_mode(0o755);
                std::fs::set_permissions(&bin, perm).unwrap();
            }
        }
        let rel = find_program(&tmp, "dhdeploy-agent-rust").unwrap();
        assert_eq!(program_stem(&rel), "dhdeploy-agent-rust");
    }

    #[test]
    fn extract_tar_gz_roundtrip_rejects_traversal() {
        let tmp = temp_dir("tar");
        let pkg = tmp.join("p.tar.gz");
        {
            let file = std::fs::File::create(&pkg).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_size(5);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "app/bin", &b"hello"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let dst = tmp.join("out");
        std::fs::create_dir_all(&dst).unwrap();
        assert_eq!(extract_tar_gz(&pkg, &dst).unwrap(), 1);
        assert!(dst.join("app").join("bin").is_file());

        // 路径穿越判定（tar crate 的 append_data 会拒绝构造恶意条目，故直接测判别函数）
        assert!(is_unsafe_tar_path(Path::new("../escape.txt")));
        assert!(is_unsafe_tar_path(Path::new("app/../../escape.txt")));
        assert!(is_unsafe_tar_path(Path::new("/etc/passwd")));
        assert!(!is_unsafe_tar_path(Path::new("app/bin")));
        assert!(!is_unsafe_tar_path(Path::new("dhdeploy-agent-linux/install.sh")));
    }

    #[test]
    fn deploy_bytes_registers_service_without_start() {
        use crate::config::AgentConfig;

        let tmp = temp_dir("deploy");
        let base = tmp.join("agent");
        std::fs::create_dir_all(base.join("Config")).unwrap();
        let manager = AppManager::new(&base, AgentConfig::default());

        // 构造一个简单的 zip 包：顶层目录 + 主程序
        let pkg_path = tmp.join("demo.zip");
        {
            let file = std::fs::File::create(&pkg_path).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            zw.start_file("demo-app/README.md", opts).unwrap();
            use std::io::Write;
            zw.write_all(b"readme").unwrap();
            #[cfg(windows)]
            let bin = "demo-app/demo-app.exe";
            #[cfg(not(windows))]
            let bin = "demo-app/demo-app";
            zw.start_file(bin, opts).unwrap();
            #[cfg(windows)]
            zw.write_all(b"MZ\x90\x00").unwrap();
            #[cfg(not(windows))]
            zw.write_all(b"\x7FELF\x02\x01\x01").unwrap();
            zw.finish().unwrap();
        }
        let data = std::fs::read(&pkg_path).unwrap();

        let out = deploy_bytes(&manager, "demo-app-v1.0.zip", &data, None, None, false).unwrap();
        assert_eq!(out.name, "demo-app");
        assert!(!out.updated);
        assert!(!out.started);
        assert!(out.program.is_file(), "主程序应存在于工作目录");

        let cfg = manager.config();
        let app = cfg.find_app("demo-app").expect("配置应已注册");
        assert_eq!(app.mode_text(), "shadow");
        assert!(app.file_name.ends_with(if cfg!(windows) {
            "demo-app.exe"
        } else {
            "demo-app"
        }));

        // 再次部署同一包 → 更新而非新增，参数保留
        let out2 = deploy_bytes(
            &manager,
            "demo-app-v1.0.zip",
            &data,
            None,
            Some("--print-table"),
            false,
        )
        .unwrap();
        assert!(out2.updated);
        let app2 = manager.config().find_app("demo-app").cloned().unwrap();
        assert_eq!(app2.arguments.as_deref(), Some("--print-table"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 从本机目录安装：目录即运行目录（不复制文件），同名不同目录要拒绝。
    #[test]
    fn install_from_dir_registers_existing_directory() {
        use crate::config::AgentConfig;

        let tmp = temp_dir("install-dir");
        let base = tmp.join("agent");
        std::fs::create_dir_all(base.join("Config")).unwrap();
        let manager = AppManager::new(&base, AgentConfig::default());

        let write_program = |dir: &Path, stem: &str| {
            std::fs::create_dir_all(dir).unwrap();
            #[cfg(windows)]
            {
                std::fs::write(dir.join(format!("{stem}.exe")), b"MZ\x90\x00").unwrap();
            }
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::PermissionsExt;
                let p = dir.join(stem);
                std::fs::write(&p, b"\x7FELF\x02\x01\x01").unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };

        let app_dir = tmp.join("demo-install");
        write_program(&app_dir, "demo-install");
        let out = install_from_dir(&manager, &app_dir, None, None, false).unwrap();
        assert_eq!(out.name, "demo-install");
        assert!(!out.updated);
        assert!(!out.started);
        assert_eq!(out.work_dir, crate::util::lexical_normalize(&app_dir));
        let app = manager
            .config()
            .find_app("demo-install")
            .cloned()
            .expect("配置应已注册");
        assert_eq!(app.mode, "shadow", "目录安装固定影子运行");
        assert_eq!(app.file_name, out.program.display().to_string());
        assert_eq!(
            crate::util::lexical_normalize(Path::new(&app.file_name)),
            out.program
        );

        // 同名服务已存在但指向别的目录 → 拒绝（避免误改别人的应用）
        let other = tmp.join("other-install");
        write_program(&other, "other-install");
        let err =
            install_from_dir(&manager, &other, Some("demo-install"), None, false).unwrap_err();
        assert!(err.contains("已存在同名服务"), "实际：{err}");

        // 同名同目录 → 更新而非新增
        let out2 = install_from_dir(&manager, &app_dir, Some("demo-install"), None, false).unwrap();
        assert!(out2.updated);
        assert_eq!(
            manager.config().find_app("demo-install").unwrap().mode,
            "shadow"
        );

        // 边界：根目录/盘符根、星尘自身目录
        #[cfg(unix)]
        assert!(install_from_dir(&manager, Path::new("/"), None, None, false).is_err());
        assert!(install_from_dir(&manager, &base, None, None, false).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 手动指定主程序文件（多入口目录，如 app.py + worker.py），并按扩展名选解释器。
    #[test]
    fn install_from_dir_honors_program_hint() {
        use crate::config::AgentConfig;

        let tmp = temp_dir("install-hint");
        let base = tmp.join("agent");
        std::fs::create_dir_all(base.join("Config")).unwrap();
        let manager = AppManager::new(&base, AgentConfig::default());

        let app_dir = tmp.join("pyapp");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("app.py"), b"print(1)").unwrap();
        std::fs::write(app_dir.join("worker.py"), b"print(2)").unwrap();
        std::fs::write(app_dir.join("install.sh"), b"#!/bin/sh").unwrap();

        // 不指定：两个同名权重脚本 + 辅助脚本，自动识别不唯一 → 报错提示指定
        assert!(install_from_dir(&manager, &app_dir, Some("pyapp"), None, false).is_err());

        // 指定 worker.py
        let out =
            install_from_dir(&manager, &app_dir, Some("pyapp"), Some("worker.py"), false)
                .unwrap();
        assert!(out.program.ends_with("worker.py"));
        let app = manager.config().find_app("pyapp").cloned().expect("应注册");
        assert_eq!(app.mode, "shadow");
        assert!(app.file_name.ends_with("worker.py"));

        // 绝对路径 / .. 被拒
        assert!(
            install_from_dir(&manager, &app_dir, Some("pyapp2"), Some("../x.py"), false)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 造一个含假 ELF 主程序的 zip（x86_64，2KB）。
    fn sample_zip() -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("dhdeploy-agent-rust", opts).unwrap();
            let mut bin = vec![0u8; 2048];
            bin[..4].copy_from_slice(b"\x7fELF");
            bin[4] = 2; // 64-bit
            bin[18] = 0x3E; // x86-64
            zw.write_all(&bin).unwrap();
            zw.finish().unwrap();
        }
        buf
    }

    /// 造一个「文本条目」zip（保护逻辑用例用，不需要真 ELF）。
    fn text_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf
    }

    /// **非新部署**：线上已有的保护文件（Data/Settings 目录、appsettings*）保留线上版本，
    /// 其余文件照常覆盖。
    #[test]
    fn protected_config_is_not_overwritten() {
        let tmp = temp_dir("protect-keep");
        let target = tmp.join("site");
        std::fs::create_dir_all(target.join("Data")).unwrap();
        std::fs::create_dir_all(target.join("Settings")).unwrap();
        std::fs::write(target.join("appsettings.json"), b"online").unwrap();
        std::fs::write(target.join("Data/db.json"), b"online-data").unwrap();
        std::fs::write(target.join("Settings/site.json"), b"online-site").unwrap();
        std::fs::write(target.join("app.dll"), b"old").unwrap();

        let zip = text_zip(&[
            ("appsettings.json", b"packaged"),
            ("Data/db.json", b"packaged-data"),
            ("Settings/site.json", b"packaged-site"),
            ("app.dll", b"new"),
        ]);
        let files = overwrite_into(&target, "demo.zip", &zip, &tmp).unwrap();
        assert_eq!(files, 1, "只有 app.dll 应被覆盖");
        assert_eq!(
            std::fs::read(target.join("appsettings.json")).unwrap(),
            b"online",
            "appsettings.json 必须保留线上版本"
        );
        assert_eq!(
            std::fs::read(target.join("Data/db.json")).unwrap(),
            b"online-data",
            "Data/ 下的配置必须保留线上版本"
        );
        assert_eq!(
            std::fs::read(target.join("Settings/site.json")).unwrap(),
            b"online-site",
            "Settings/ 下的配置必须保留线上版本"
        );
        assert_eq!(std::fs::read(target.join("app.dll")).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// **新部署**（目标目录里还没有这些文件）：保护文件照常写入。
    #[test]
    fn protected_config_is_written_on_first_deploy() {
        let tmp = temp_dir("protect-new");
        let target = tmp.join("site");
        std::fs::create_dir_all(&target).unwrap();

        let zip = text_zip(&[
            ("appsettings.json", b"packaged"),
            ("Data/db.json", b"packaged-data"),
            ("app.dll", b"new"),
        ]);
        let files = overwrite_into(&target, "demo.zip", &zip, &tmp).unwrap();
        assert_eq!(files, 3, "新部署应写入全部文件");
        assert_eq!(
            std::fs::read(target.join("appsettings.json")).unwrap(),
            b"packaged",
            "首次部署应写入包内配置"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 存量覆盖只针对**已存在**的目录：平台把 DirPath 填错时不能凭空建一个孤儿目录。
    #[test]
    fn overwrite_requires_existing_target_dir() {
        let tmp = temp_dir("overwrite");
        let data = sample_zip();
        let missing = tmp.join("not-exist");
        let err = overwrite_into(&missing, "legacyapp-1.0.0.zip", &data, &tmp).unwrap_err();
        assert!(err.contains("不存在"), "错误应说明目录不存在：{err}");
        assert!(!missing.exists(), "失败路径不应创建目录");

        let target = tmp.join("app");
        std::fs::create_dir_all(&target).unwrap();
        let files = overwrite_into(&target, "legacyapp-1.0.0.zip", &data, &tmp).unwrap();
        assert!(files > 0, "应写入文件");
        assert!(target.join("dhdeploy-agent-rust").is_file());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 部署目录安全校验：必须绝对路径、非根、不落在星尘自身目录内。
    ///
    /// 注意 Windows 的 `/opt/...` **不是**绝对路径（需要盘符），所以基准按平台取。
    #[test]
    fn validate_deploy_dir_rejects_dangerous_targets() {
        let (base, root) = if cfg!(windows) {
            (PathBuf::from(r"C:\opt\ragent"), PathBuf::from(r"C:\"))
        } else {
            (PathBuf::from("/opt/ragent"), PathBuf::from("/"))
        };
        // 相对路径
        assert!(validate_deploy_dir(Path::new("apps/demo"), &base).is_err());
        // 根目录
        assert!(validate_deploy_dir(&root, &base).is_err());
        // 星尘自身与其子目录（含 `..` / `.` 变体，规范化后仍应命中）
        assert!(validate_deploy_dir(&base, &base).is_err());
        assert!(validate_deploy_dir(&base.join("Data"), &base).is_err());
        assert!(validate_deploy_dir(&base.join("./Data"), &base).is_err());
        assert!(validate_deploy_dir(&base.join("sub/../Data"), &base).is_err());
        // 正常业务目录：`..` 跳出后不算落在自身目录；同名前缀也不算
        assert!(validate_deploy_dir(&base.join("../apps/demo"), &base).is_ok());
        let sibling = if cfg!(windows) {
            PathBuf::from(r"C:\opt\ragent-apps\demo")
        } else {
            PathBuf::from("/opt/ragent-apps/demo")
        };
        assert!(validate_deploy_dir(&sibling, &base).is_ok());
    }
}
