//! 部署：解压部署包、影子目录、可执行文件检索、运行中文件安全替换。
//!
//! 与 C# StarAgent 的部署策略对齐（`ShadowDeployStrategy` / `StandardDeployStrategy` /
//! `HostedStrategy` / `TaskStrategy`）：
//! - **Shadow（默认）**：解压到 `{工作目录}/../shadow/{名称}-{zip的MD5前8位}`，进程在影子目录运行；
//!   工作目录保持干净（只放配置与数据），运行中的文件永不占用工作目录，
//!   因此上传/覆盖新版本文件时不会被占用，重启后自动切换到新影子目录；
//! - **Standard**：解压到工作目录运行；
//! - **Hosted**：仅解压，由外部宿主（IIS/Nginx）运行；Windows 下带 IIS 离线切换处理；
//! - **Task**：运行一次，不守护，完成后自动禁用；
//! - 替换被占用文件：先尝试原子改名；失败则把目标文件改名为 `*.del`（Windows 允许重命名运行中的文件），
//!   再写入新文件；`*.del` 在应用停止后清理。

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{AgentConfig, AppConfig};
use crate::util;

/// 部署模式（数值与 C# `DeployMode` 对齐，便于配置互通）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployMode {
    /// 标准：解压到工作目录运行
    Standard = 10,
    /// 影子：解压到影子目录运行（默认）
    Shadow = 11,
    /// 托管：仅解压，外部宿主运行
    Hosted = 12,
    /// 任务：运行一次
    Task = 13,
}

impl DeployMode {
    /// 解析模式文本（名称或数值；兼容旧版 0-4 数值）。
    pub fn parse(text: &str) -> DeployMode {
        match text.trim() {
            "" => DeployMode::Shadow,
            s if s.eq_ignore_ascii_case("standard") || s == "10" => DeployMode::Standard,
            s if s.eq_ignore_ascii_case("shadow") || s == "11" => DeployMode::Shadow,
            s if s.eq_ignore_ascii_case("hosted") || s == "12" => DeployMode::Hosted,
            s if s.eq_ignore_ascii_case("task") || s == "13" => DeployMode::Task,
            // 旧版模式：0=Default→Shadow，1=Extract→Hosted，2=ExtractAndRun→Standard，3=RunOnce→Task，4=Multiple→Shadow
            "0" | "4" => DeployMode::Shadow,
            "1" => DeployMode::Hosted,
            "2" => DeployMode::Standard,
            "3" => DeployMode::Task,
            _ => DeployMode::Shadow,
        }
    }

    /// 名称。
    pub fn as_str(self) -> &'static str {
        match self {
            DeployMode::Standard => "standard",
            DeployMode::Shadow => "shadow",
            DeployMode::Hosted => "hosted",
            DeployMode::Task => "task",
        }
    }
}

/// IIS 应用离线页面。
const APP_OFFLINE_HTML: &str = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"/><title>应用维护中</title></head><body><h1>应用正在更新，请稍候...</h1></body></html>";

/// 部署准备上下文。
pub struct PrepareContext<'a> {
    /// 基础目录
    pub base: &'a Path,
    /// 全局配置
    pub global: &'a AgentConfig,
    /// 是否处于多次重启的调试状态
    pub retry: bool,
    /// 显式指定影子目录（zip 发布会话使用）
    pub shadow_override: Option<&'a Path>,
}

/// 部署准备结果。
pub struct Prepared {
    /// 启动程序（可执行文件、dotnet、java 或系统命令）
    pub program: String,
    /// 参数
    pub args: Vec<String>,
    /// 环境变量
    pub envs: Vec<(String, String)>,
    /// 工作目录
    pub work_dir: PathBuf,
    /// 实际运行文件
    pub run_file: Option<PathBuf>,
    /// 影子目录
    pub shadow: Option<PathBuf>,
    /// 是否托管模式（不拉起进程）
    pub hosted: bool,
    /// 是否任务模式（运行一次）
    pub task: bool,
    /// 部署模式
    pub mode: DeployMode,
}

/// 计算应用的工作目录（与 C# `Fix` 约定一致）。
pub fn work_dir(base: &Path, app: &AppConfig) -> PathBuf {
    if let Some(wd) = app.working_directory.as_deref()
        && !wd.trim().is_empty() {
            return util::resolve(base, wd);
        }

    let file_name = app.file_name.trim();
    if !file_name.is_empty() && (file_name.contains('/') || file_name.contains('\\')) {
        let p = util::resolve(base, file_name);
        if let Some(parent) = p.parent() {
            return parent.to_path_buf();
        }
    }

    util::resolve(base, &format!("../apps/{}", app.name))
}

/// 定位 zip 包：绝对路径直接判断，相对路径先在工作目录找，再按基础目录解析。
fn locate_zip(base: &Path, work: &Path, file_name: &str) -> Option<PathBuf> {
    if !file_name.to_ascii_lowercase().ends_with(".zip") {
        return None;
    }

    let p = Path::new(file_name);
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }

    let cand = work.join(p);
    if cand.is_file() {
        return Some(cand);
    }

    let cand = util::resolve(base, file_name);
    cand.is_file().then_some(cand)
}

/// 定位单文件程序（非 zip；用于影子模式的运行副本）。
///
/// 绝对路径直接判断；相对路径先在工作目录找，再按基础目录解析；
/// 简单命令名（不含路径分隔符，如 `ping`）返回 `None`（按 PATH 命令处理，不做影子复制）。
fn locate_program(base: &Path, work: &Path, file_name: &str) -> Option<PathBuf> {
    let file_name = file_name.trim();
    if file_name.is_empty() {
        return None;
    }

    let p = Path::new(file_name);
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }

    if !file_name.contains('/') && !file_name.contains('\\') {
        return None;
    }

    let cand = work.join(p);
    if cand.is_file() {
        return Some(cand);
    }

    let cand = util::resolve(base, file_name);
    cand.is_file().then_some(cand)
}

/// 部署准备：按模式解压部署包并解析出可执行文件与启动参数。
pub fn prepare(ctx: &PrepareContext, app: &AppConfig) -> Result<Prepared, String> {
    let mut work = work_dir(ctx.base, app);
    // **影子目录绝不做数据落点**：它只用于「运行中替换」（重启即换 hash 并删除）。
    // 工作目录配到影子（或软链到影子）里一律上溯回部署根，否则配置/数据/日志会写进随时被删的目录。
    if is_shadow_path(&work) {
        if let Some(root) = dhrust::upgrade::strip_shadow_dir(&norm_path(&work)) {
            util::log_format(
                "工作目录指向影子目录（重启即换名并删除），已改用部署根：{} → {}",
                &[&work.display().to_string(), &root.display().to_string()],
            );
            work = root;
        }
    }
    std::fs::create_dir_all(&work).map_err(|e| format!("创建工作目录失败 {}：{}", work.display(), e))?;

    let mode = DeployMode::parse(&app.mode_text());
    if ctx.retry {
        util::log_format("重新部署应用[{}]", &[&app.name]);
    }
    let file_name = app.file_name.trim().to_string();
    // 程序来源也不能是影子目录：那是星尘自己创建的运行副本，重启就换名删除，
    // 拿它当 FileName 等于「每次重启都换一个程序」。
    if file_name.contains('/') || file_name.contains('\\') {
        if is_shadow_path(Path::new(&file_name)) {
            return Err(format!(
                "服务[{}]的程序路径指向影子目录：{}\n影子目录只用于运行中替换（重启即换名并删除），不能作为程序来源，请指向 <部署根>/bin 下的真实程序",
                app.name, file_name
            ));
        }
    }
    let mut args_text = app.arguments.clone().unwrap_or_default();
    // 启动参数里如果还留着 `--base <影子目录>`，同样剔除（连同取值）：
    // 程序会把它当成 base，配置/日志就写进影子目录了。
    if let Some(cleaned) = drop_shadow_base_arg(&args_text) {
        util::log_format(
            "启动参数里的 --base 指向影子目录（重启即删），已剔除：[{}] → [{}]",
            &[&args_text, &cleaned],
        );
        args_text = cleaned;
    }
    let zip = locate_zip(ctx.base, &work, &file_name);

    let mut shadow: Option<PathBuf> = None;
    let mut run_file: Option<PathBuf> = None;
    let mut hosted = false;

    match mode {
        DeployMode::Shadow => {
            if let Some(z) = &zip {
                let hash = dhrust::sign::md5_file_hex(z).map_err(|e| format!("计算压缩包哈希失败：{}", e))?;
                let hash8 = hash.get(..8).unwrap_or(&hash).to_ascii_lowercase();

                let sdir = match ctx.shadow_override {
                    Some(s) => s.join(format!("{}-{}", app.name, hash8)),
                    None => shadow_base(&work).join(format!("{}-{}", app.name, hash8)),
                };

                if !sdir.is_dir() {
                    clean_old_shadows(
                        sdir.parent().unwrap_or(Path::new(".")),
                        &app.name,
                    );
                    util::log_format("影子模式，解压到影子目录：{}", &[&sdir.display().to_string()]);
                    extract_zip(z, &sdir)?;

                    copy_config_to_workdir(&sdir, &work);
                    copy_overwrite_files(&sdir, &work, app.overwrite.as_deref());
                }

                shadow = Some(sdir.clone());
                audit_shadow_data(&sdir);
                run_file = find_exe(&sdir, &app.name, &mut args_text);
            } else if let Some(src) = locate_program(ctx.base, &work, &file_name) {
                // 无 zip 包：程序（单文件或多文件目录）同样进影子，支持“运行中替换实际目录文件”。
                // 换版判据：单文件 = 程序文件 MD5；多文件 = 主程序内容 + 目录清单（依赖变化也重建）。
                let src_dir = src.parent().unwrap_or_else(|| Path::new("."));
                let multi = is_multi_file_app(src_dir);
                let hash = if multi {
                    program_set_signature(src_dir, &src)?
                } else {
                    dhrust::sign::md5_file_hex(&src)
                        .map_err(|e| format!("计算文件哈希失败：{}", e))?
                };
                let hash8 = hash.get(..8).unwrap_or(&hash).to_ascii_lowercase();

                let sdir = match ctx.shadow_override {
                    Some(s) => s.join(format!("{}-{}", app.name, hash8)),
                    None => shadow_base(&work).join(format!("{}-{}", app.name, hash8)),
                };

                let leaf = src.file_name().unwrap_or_default();
                let dst = sdir.join(leaf);
                if !dst.is_file() {
                    clean_old_shadows(sdir.parent().unwrap_or(Path::new(".")), &app.name);
                    std::fs::create_dir_all(&sdir)
                        .map_err(|e| format!("创建影子目录失败 {}：{}", sdir.display(), e))?;
                    if multi {
                        // 多文件应用（.NET 目录 / 插件式程序）：整目录复制，保留依赖关系
                        util::log_format(
                            "影子模式（多文件应用），复制程序目录：{} → {}",
                            &[
                                &src_dir.display().to_string(),
                                &sdir.display().to_string(),
                            ],
                        );
                        copy_program_tree(src_dir, &sdir)?;
                    } else {
                        util::log_format(
                            "影子模式，复制到影子目录：{}",
                            &[&sdir.display().to_string()],
                        );
                        std::fs::copy(&src, &dst).map_err(|e| {
                            format!(
                                "复制到影子目录失败 {} -> {}：{}",
                                src.display(),
                                dst.display(),
                                e
                            )
                        })?;
                    }
                }

                // 目录/多文件形态的配置以工作目录为准：用户在部署目录改了配置，重启后影子副本必须跟上。
                // （zip 包分支不执行这一步 —— 与 C# `ShadowDeployStrategy` 口径一致：包内配置只在首次
                // 种到工作目录，应用靠 `BasePath` 读工作目录。）
                sync_config_to_shadow(&work, &sdir);
                shadow = Some(sdir);
                if let Some(p) = &shadow {
                    audit_shadow_data(p);
                }
                run_file = Some(dst);
            } else {
                util::log_format("影子模式降级为标准模式（未找到 {}）", &[&file_name]);
                run_file = find_exe(&work, &app.name, &mut args_text);
            }
        }
        DeployMode::Standard | DeployMode::Task => {
            if let Some(z) = &zip {
                util::log_format("解压到工作目录：{}", &[&work.display().to_string()]);
                extract_zip(z, &work)?;
            }
            run_file = find_exe(&work, &app.name, &mut args_text);
        }
        DeployMode::Hosted => {
            if let Some(z) = &zip {
                util::log_format("托管模式，解压到工作目录：{}", &[&work.display().to_string()]);
                extract_zip_hosted(z, &work)?;
            } else {
                return Err(format!("托管模式需要 zip 包：{}", file_name));
            }
            hosted = true;
        }
    }

    // 影子/标准部署：确保运行文件带可执行位。
    // Windows 打出来的包、以及用户"整个文件替换"的上传，都可能让目标文件变成 0644；
    // 星尘复制/解压出来的副本同样是 0644 → exec 失败 → 进程秒退，连日志都来不及写
    // （2026-12-04 现场：影子目录里跑不起来，部署目录里始终没有 Log/）。
    if let Some(rf) = &run_file {
        make_executable(rf);
    }

    // 解析启动程序与参数
    let (program, args, final_run_file) = match run_file {
        Some(rf) => build_program(rf, &args_text),
        None => {
            if file_name.is_empty() {
                return Err("文件名为空".to_string());
            }

            if file_name.contains('/') || file_name.contains('\\') {
                let full = util::resolve(ctx.base, &file_name);
                if full.is_file() {
                    build_program(full, &args_text)
                } else {
                    return Err(format!("无法找到可执行文件：{}", full.display()));
                }
            } else {
                // 不含路径分隔符的简单命令名（如 ping），按系统命令通过 PATH 解析
                (file_name.clone(), dhrust::io::split_args(&args_text), None)
            }
        }
    };

    let envs = build_envs(&work, app, ctx.global, &program, final_run_file.as_deref());
    let task = mode == DeployMode::Task;

    Ok(Prepared {
        program,
        args,
        envs,
        work_dir: work,
        run_file: final_run_file,
        shadow,
        hosted,
        task,
        mode,
    })
}

/// 确保运行文件带可执行位（Unix 下补齐 0755；其它平台无操作）。
///
/// **现场背景（2026-12-04）**：Windows 打出来的 tar/zip 包内程序是 0644；
/// 运维「整个文件替换」上传到 Linux 后目标文件同样 0644；星尘复制/解压到影子目录的副本
/// 也是 0644 → `exec` 失败 → 进程秒退，连日志目录都建不出来（部署目录里始终没有 `Log/`，
/// 而星尘日志只显示「启动成功 PID=…」，因为 spawn 本身成功了）。
///
/// 这里在**启动前**统一兜底补齐，避免「装上去什么都没发生」。已带执行位时不动（不无谓 chmod）。
fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.is_file() {
                let mut perm = meta.permissions();
                let mode = perm.mode();
                if mode & 0o111 == 0 {
                    perm.set_mode(mode | 0o755);
                    match std::fs::set_permissions(path, perm) {
                        Ok(()) => util::log_format(
                            "已补齐可执行位（原权限 {:o}）：{}",
                            &[&format!("{mode:o}"), &path.display().to_string()],
                        ),
                        Err(e) => util::log_format(
                            "补齐可执行位失败（该文件可能无法启动）：{}：{}",
                            &[&path.display().to_string(), &e.to_string()],
                        ),
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// 组装启动程序与参数（.dll → dotnet，.jar → java）。
/// 程序是辅助脚本（安装/卸载/启动器），不作为主程序候选。
fn is_aux_script(name: &str) -> bool {
    const PREFIX: &[&str] = &["install", "uninstall", "setup", "start.", "stop."];
    const SUFFIX: &[&str] = &[".ps1", ".sh", ".bat", ".cmd", ".py", ".js", ".php"];
    let lower = name.to_ascii_lowercase();
    SUFFIX.iter().any(|s| lower.ends_with(s)) && PREFIX.iter().any(|p| lower.starts_with(p))
}

/// 按扩展名/文件名解析「用什么程序启动」（执行模板）。
///
/// 与 C# 对齐的最小集（`.dll → dotnet`、`.jar → java -jar`），并补齐脚本解释器：
/// `.py/.pyw → python(3)`、`.js/.mjs/.cjs → node`、`.php → php`、`.sh → sh`、
/// `.bat/.cmd → cmd /c`、`.ps1 → powershell/pwsh -File`；其余按程序本身直接执行。
///
/// 需要**手动覆盖**时不新增配置字段：「添加服务」把 `FileName` 填解释器（如 `bun`）、
/// `Arguments` 填脚本路径即可（不含路径分隔符的 FileName 按系统命令走 PATH）。
fn build_program(run_file: PathBuf, args_text: &str) -> (String, Vec<String>, Option<PathBuf>) {
    let ext = run_file
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut args = dhrust::io::split_args(args_text);
    let file = run_file.to_string_lossy().into_owned();

    match ext.as_str() {
        "dll" => {
            let mut v = vec![file];
            v.append(&mut args);
            ("dotnet".to_string(), v, Some(run_file))
        }
        "jar" => {
            let mut v = vec!["-jar".to_string(), file];
            v.append(&mut args);
            ("java".to_string(), v, Some(run_file))
        }
        "py" | "pyw" => {
            let mut v = vec![file];
            v.append(&mut args);
            let python = if cfg!(windows) { "python" } else { "python3" };
            (python.to_string(), v, Some(run_file))
        }
        "js" | "mjs" | "cjs" => {
            let mut v = vec![file];
            v.append(&mut args);
            ("node".to_string(), v, Some(run_file))
        }
        "php" => {
            let mut v = vec![file];
            v.append(&mut args);
            ("php".to_string(), v, Some(run_file))
        }
        "sh" => {
            let mut v = vec![file];
            v.append(&mut args);
            ("sh".to_string(), v, Some(run_file))
        }
        "bat" | "cmd" => {
            let mut v = vec!["/c".to_string(), file];
            v.append(&mut args);
            ("cmd".to_string(), v, Some(run_file))
        }
        "ps1" => {
            let mut v = vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                file,
            ];
            v.append(&mut args);
            let shell = if cfg!(windows) { "powershell" } else { "pwsh" };
            (shell.to_string(), v, Some(run_file))
        }
        _ => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&run_file) {
                    let mut perm = meta.permissions();
                    perm.set_mode(perm.mode() | 0o755);
                    let _ = std::fs::set_permissions(&run_file, perm);
                }
            }
            (file, args, Some(run_file))
        }
    }
}

/// 组装环境变量（BasePath、自定义、GC 上限、启动挂钩）。
fn build_envs(
    work: &Path,
    app: &AppConfig,
    global: &AgentConfig,
    program: &str,
    run_file: Option<&Path>,
) -> Vec<(String, String)> {
    let mut envs = vec![("BasePath".to_string(), work.to_string_lossy().into_owned())];

    if let Some(text) = app.environments.as_deref() {
        envs.extend(dhrust::io::parse_environments(text));
    }

    let run_is_dll = run_file
        .and_then(|p| p.extension())
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("dll"))
        .unwrap_or(false);
    if app.max_memory > 0 && (program.eq_ignore_ascii_case("dotnet") || run_is_dll) {
        let bytes = app.max_memory as u64 * 1024 * 1024;
        envs.push(("DOTNET_GCHeapHardLimit".to_string(), format!("{:x}", bytes)));
    }

    if global.startup_hook
        && let Some(dir) = run_file.and_then(|p| p.parent()) {
            let has_runtimeconfig = std::fs::read_dir(dir)
                .map(|it| {
                    it.flatten().any(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .ends_with(".runtimeconfig.json")
                    })
                })
                .unwrap_or(false);
            let hook = dir.join("Stardust.dll");
            if has_runtimeconfig && hook.is_file() {
                envs.push((
                    "DOTNET_STARTUP_HOOKS".to_string(),
                    hook.to_string_lossy().into_owned(),
                ));
            }
        }

    envs
}

/// 路径归一化：存在则 `canonicalize`（**穿透软链**），否则词法归一。
///
/// 为什么必须穿透：`WorkingDirectory=/opt/link-to-shadow` 这种软链，
/// 只看路径文本判断不出它指向影子目录。
fn norm_path(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| util::lexical_normalize(p))
}

/// 这个路径是不是（或最终指向）星尘影子目录。
fn is_shadow_path(p: &Path) -> bool {
    dhrust::io::is_shadow_dir(&norm_path(p))
}

/// 审计影子目录：出现 `Log/`、`Data/`、`*.db`、`*.log` 就说明有程序把 base 判到了影子目录。
///
/// **不自动删除**（可能是唯一的数据副本），只打醒目日志让运维立刻看到。
/// 包内自带的 `Config/`、`wwwroot/` 不算（那是程序资源，不是运行时写入）。
fn audit_shadow_data(shadow: &Path) {
    if !has_runtime_writes(shadow) {
        return;
    }
    util::log_format(
        "警告：影子目录里出现日志/数据（说明有程序把 base 判到了影子目录，重启即丢）：{}。请把该服务的工作目录设为 <部署根>/<服务>",
        &[&shadow.display().to_string()],
    );
}

/// 影子目录里是否有「运行时写入」的痕迹（判定逻辑与测试共用）。
fn has_runtime_writes(shadow: &Path) -> bool {
    for sub in ["Log", "Data"] {
        if shadow.join(sub).exists() {
            return true;
        }
    }
    if let Ok(entries) = std::fs::read_dir(shadow) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".db")
                || name.ends_with(".db-wal")
                || name.ends_with(".log")
                || name.ends_with(".sqlite")
            {
                return true;
            }
        }
    }
    false
}

/// 影子目录基础路径：`{工作目录}/../shadow`；无权限时退到系统临时目录。
pub fn shadow_base(work: &Path) -> PathBuf {
    let base = util::lexical_normalize(&work.join("../shadow"));
    if std::fs::create_dir_all(&base).is_ok() {
        return base;
    }

    let tmp = std::env::temp_dir().join("pek-ragent-shadow");
    let _ = std::fs::create_dir_all(&tmp);
    tmp
}

/// 目录是不是**多文件应用**（需要整目录影子复制）。
///
/// 判据（程序目录里存在任一）：`*.runtimeconfig.json` / `*.deps.json`、
/// 或 `.dll` / `.so` / `.dylib` / `.jar` 旁文件。
/// 单文件程序（Rust / Go / C++ 自包含）目录里没有这些，仍按单文件复制（快、省空间）。
fn is_multi_file_app(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".runtimeconfig.json") || name.ends_with(".deps.json") {
            return true;
        }
        let ext = Path::new(&name)
            .extension()
            .map(|x| x.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "dll" | "so" | "dylib" | "jar") {
            return true;
        }
    }
    false
}

/// 影子复制/签名共同跳过的运行期目录名（任意层级）。
///
/// **影子不做数据落点**：这些目录里的内容属于运行期数据/日志，既不进影子也不参与换版签名。
const SKIP_TREE_DIRS: &[&str] = &[
    "data", "log", "logs", "temp", "tmp", "cache", "backups", "shadow",
];

/// 递归复制程序目录到影子目录（多文件应用：.NET 的 dll / deps / runtimeconfig、原生插件等）。
///
/// 跳过（**影子不做数据落点**）：
/// - 任意层级名为 `Data` / `Log` / `Logs` / `Temp` / `Tmp` / `Cache` / `Backups` / `shadow` 的目录；
/// - `*.log` / `*.tmp` / `*.del` 文件；
/// - 符号链接（不跟随，防环/逃逸）；
/// - 影子目录自身（影子可能位于程序目录之下）。
///
/// 失败即中止：宁可这次不启动，也不要跑一个缺依赖的副本。
fn copy_program_tree(src: &Path, dst: &Path) -> Result<(), String> {
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        std::fs::create_dir_all(&to)
            .map_err(|e| format!("创建影子目录失败 {}：{e}", to.display()))?;
        let rd = std::fs::read_dir(&from)
            .map_err(|e| format!("读取程序目录失败 {}：{e}", from.display()))?;
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            let target = to.join(&name);
            let ft = entry
                .file_type()
                .map_err(|e| format!("读取条目类型失败 {}：{e}", path.display()))?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if SKIP_TREE_DIRS.contains(&lower.as_str()) || path == dst || path.starts_with(dst) {
                    continue;
                }
                stack.push((path, target));
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if lower.ends_with(".log") || lower.ends_with(".tmp") || lower.ends_with(".del") {
                continue;
            }
            std::fs::copy(&path, &target).map_err(|e| {
                format!(
                    "复制到影子目录失败 {} -> {}：{e}",
                    path.display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

/// 程序集合签名（多文件应用的换版判据）：主程序**内容** MD5 + 目录清单（`相对路径|大小`）。
///
/// 为什么不能只看主程序：.NET 目录升级常只换某个依赖 dll（app.dll 不变），
/// 只看主程序会让影子停在旧版本。为什么不逐个文件算内容哈希：目录树可能上百 MB，
/// 每次启动都读一遍会把启动拖慢；主程序仍按内容精确比对（覆盖 exe 即升级）。
///
/// 排除口径与 [`copy_program_tree`] 完全一致（数据/日志目录、临时文件、符号链接不参与）。
fn program_set_signature(src_dir: &Path, program: &Path) -> Result<String, String> {
    let main = dhrust::sign::md5_file_hex(program)
        .map_err(|e| format!("计算主程序哈希失败 {}：{e}", program.display()))?;
    let mut entries: Vec<String> = Vec::new();
    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir)
            .map_err(|e| format!("读取程序目录失败 {}：{e}", dir.display()))?;
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if ft.is_dir() {
                if SKIP_TREE_DIRS.contains(&name.as_str()) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if name.ends_with(".log") || name.ends_with(".tmp") || name.ends_with(".del") {
                continue;
            }
            if path == program {
                continue;
            }
            let rel = path
                .strip_prefix(src_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            // 根级配置（appsettings.json 等）是运行期配置：工作目录为真相源、每次启动同步进影子，
            // 不算程序变更（否则改配置就会整目录重拷贝）。但 `*.deps.json` /
            // `*.runtimeconfig.json` 是程序描述文件，必须参与签名。
            let ext = path
                .extension()
                .map(|x| x.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !rel.contains('/')
                && matches!(ext.as_str(), "json" | "config" | "xml" | "yml" | "ini")
                && !name.ends_with(".deps.json")
                && !name.ends_with(".runtimeconfig.json")
            {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            entries.push(format!("{rel}|{size}"));
        }
    }
    entries.sort();
    let mut text = String::with_capacity(main.len() + entries.len() * 32 + 16);
    text.push_str(&main);
    text.push('\n');
    for e in entries {
        text.push_str(&e);
        text.push('\n');
    }
    Ok(dhrust::sign::md5_hex(&text))
}

/// 把**工作目录里的配置文件**同步进影子目录（仅「目录安装 / 多文件」形态使用）。
///
/// 场景：这类应用的工作目录就是程序所在目录，用户在部署目录改了 `appsettings.json`
/// （或 Agent 配置里的 `Overwrite` 文件），影子副本里仍是旧副本；不覆盖的话，重启后
/// 应用读到的还是旧配置。
/// zip 包分支不走这里（对齐 C# `ShadowDeployStrategy`：包内配置只在首次种到工作目录）。
/// 只处理根级配置文件（`json` / `config` / `xml` / `yml` / `ini`），不碰数据目录。
fn sync_config_to_shadow(work: &Path, shadow: &Path) {
    if work == shadow {
        return;
    }
    let Ok(rd) = std::fs::read_dir(work) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .map(|x| x.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "json" | "config" | "xml" | "yml" | "ini") {
            continue;
        }
        let Some(name) = path.file_name() else {
            continue;
        };
        let dst = shadow.join(name);
        if let Err(e) = copy_file_safe(&path, &dst) {
            util::log_format(
                "同步配置到影子失败：{}（{}）",
                &[&name.to_string_lossy(), &e.to_string()],
            );
        }
    }
}

/// 剔除启动参数里「`--base <影子目录>`」（含 `--base=<影子目录>` 写法）。
///
/// **为什么**：影子目录只服务于「运行中替换」，重启即换 hash 并删除；
/// 任何把配置/数据/日志写进去的配置都是错的。子进程拿到 `--base <影子>` 就会照做，
/// 而且子进程的 stdout 只有 Debug 时才可见，现场根本查不出来。
///
/// # 返回值
/// - `Some(新参数文本)`：确实剔除了（调用方应记日志说明原来是什么）；
/// - `None`：没找到，或指向的不是影子目录（不改动）。
pub fn drop_shadow_base_arg(args_text: &str) -> Option<String> {
    let tokens = dhrust::io::split_args(args_text);
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut dropped = false;
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if t == "--base" {
            if let Some(v) = tokens.get(i + 1) {
                if dhrust::io::is_shadow_dir(Path::new(v)) {
                    dropped = true;
                    i += 2;
                    continue;
                }
            }
        } else if let Some(v) = t.strip_prefix("--base=") {
            if dhrust::io::is_shadow_dir(Path::new(v)) {
                dropped = true;
                i += 1;
                continue;
            }
        }
        out.push(t.clone());
        i += 1;
    }
    dropped.then(|| out.join(" "))
}

/// 清理指定应用的历史影子目录（保留当前版本由调用方控制）。
pub fn clean_old_shadows(shadow_base: &Path, name: &str) {
    let Ok(entries) = std::fs::read_dir(shadow_base) else {
        return;
    };

    let prefix = format!("{}-", name.to_ascii_lowercase());
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if dir_name.starts_with(&prefix) {
            util::log_format("删除旧版影子目录 {}", &[&path.display().to_string()]);
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// 把影子目录中的配置文件拷贝到工作目录（仅当工作目录不存在同名文件）。
fn copy_config_to_workdir(shadow: &Path, work: &Path) {
    let Ok(entries) = std::fs::read_dir(shadow) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "json" | "config" | "xml" | "yml" | "ini") {
            continue;
        }

        let Some(name) = path.file_name() else { continue };
        let dst = work.join(name);
        if !dst.exists() {
            util::log_format("拷贝配置文件 {}", &[&name.to_string_lossy()]);
            let _ = std::fs::copy(&path, &dst);
        }
    }
}

/// 拷贝“覆盖文件/子目录”到工作目录（支持 `*` 模糊匹配，`;` 分隔）。
fn copy_overwrite_files(shadow: &Path, work: &Path, overwrite: Option<&str>) {
    let Some(text) = overwrite else { return };
    let patterns: Vec<&str> = text
        .split(';')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if patterns.is_empty() {
        return;
    }

    let Ok(entries) = std::fs::read_dir(shadow) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();

        let matched = patterns.iter().any(|pat| {
            let pat_clean = pat.trim_end_matches(['*', '/']).trim_end_matches('/');
            dhrust::io::wildcard_match(pat, &name)
                || pat_clean.eq_ignore_ascii_case(&name)
                || pat.trim_end_matches('*').trim_end_matches('/').eq_ignore_ascii_case(&name)
        });
        if !matched {
            continue;
        }

        if path.is_file() {
            let dst = work.join(&name);
            util::log_format("覆盖文件 {}", &[&name]);
            let _ = copy_file_safe(&path, &dst);
        } else if path.is_dir() {
            util::log_format("覆盖目录 {}", &[&name]);
            copy_dir_recursive(&path, &work.join(&name));
        }
    }
}

/// 安全拷贝文件（占用时改名替换）。
pub fn copy_file_safe(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let tmp = PathBuf::from(format!("{}.{}.tmp", dst.display(), std::process::id()));
    std::fs::copy(src, &tmp)?;
    safe_replace_file(&tmp, dst)
}

/// 递归拷贝目录（覆盖已存在文件）。
fn copy_dir_recursive(src: &Path, dst: &Path) {
    let _ = std::fs::create_dir_all(dst);
    let Ok(entries) = std::fs::read_dir(src) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target);
        } else {
            let _ = copy_file_safe(&path, &target);
        }
    }
}

/// 安全替换文件（实现已下沉 `dhrust::io::safe_replace_file`，2026-10-03；占用→改名 `*.del` 语义不变）。
pub use dhrust::io::safe_replace_file;

/// 清理目录中的 `*.del` 与 `*.tmp` 临时文件（尽力而为）。
pub fn cleanup_temp_files(dir: &Path, recursive: bool) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if recursive {
                    cleanup_temp_files(&path, true);
                }
                continue;
            }

            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".del") || name.ends_with(".tmp") {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// 解压 zip 到目标目录（防目录穿越；占用文件安全替换；保留可执行位）。
///
/// 实现已下沉 `dhrust::zip::extract_zip`（2026-10-03）；本函数为薄壳，保持调用点与测试不变。
pub fn extract_zip(zip_path: &Path, target: &Path) -> Result<usize, String> {
    dhrust::zip::extract_zip(zip_path, target)
}

/// 托管模式解压：Windows + IIS（存在 web.config）时先离线再更新，避免文件占用。
fn extract_zip_hosted(zip_path: &Path, work: &Path) -> Result<usize, String> {
    let web_config = work.join("web.config");
    let offline = work.join("app_offline.htm");
    let mut backup: Option<PathBuf> = None;

    if cfg!(windows) && web_config.is_file() {
        let bak = PathBuf::from(format!("{}.bak", web_config.display()));
        let _ = std::fs::write(&offline, APP_OFFLINE_HTML);
        if std::fs::copy(&web_config, &bak).is_ok() {
            let _ = std::fs::remove_file(&web_config);
            backup = Some(bak);
        }
        std::thread::sleep(Duration::from_millis(1_000));
    }

    let rs = extract_zip(zip_path, work);

    if let Some(bak) = backup {
        if web_config.is_file() {
            // 压缩包中已有新 web.config，保留新版本
            let _ = std::fs::remove_file(&bak);
        } else {
            let _ = std::fs::copy(&bak, &web_config);
            let _ = std::fs::remove_file(&bak);
        }
    }
    let _ = std::fs::remove_file(&offline);

    rs
}

/// 检索可执行文件（顺序与 C# `DeployStrategyBase.FindExeFile` 对齐）。
///
/// 1. 名称完全匹配（不区分大小写）；2. Windows 下 `{名称}.exe`；
/// 3. 第一个参数可能就是可执行文件（命中后从参数中移除）；
/// 4. Windows 下唯一 exe；5. `*.runtimeconfig.json` 配套 dll；
/// 6. `{名称}.dll`；7. `{名称}.jar`。
pub fn find_exe(dir: &Path, name: &str, arguments: &mut String) -> Option<PathBuf> {
    let entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();

    let find = |file_name: &str| -> Option<PathBuf> {
        entries
            .iter()
            .find(|p| {
                p.file_name()
                    .map(|f| f.to_string_lossy().eq_ignore_ascii_case(file_name))
                    .unwrap_or(false)
            })
            .cloned()
    };

    // 1. 名称完全匹配
    if let Some(p) = find(name) {
        return Some(p);
    }

    // 2. name.exe（仅 Windows）
    if cfg!(windows)
        && let Some(p) = find(&format!("{}.exe", name)) {
            return Some(p);
        }

    // 3. 第一个参数可能就是可执行文件
    let text = arguments.trim();
    if !text.is_empty() {
        let (first, rest) = match text.find(char::is_whitespace) {
            Some(i) => (text[..i].to_string(), text[i + 1..].trim_start().to_string()),
            None => (text.to_string(), String::new()),
        };
        let file_part = Path::new(&first)
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_else(|| first.clone());
        if let Some(p) = find(&file_part) {
            *arguments = rest;
            return Some(p);
        }
    }

    // 4. Windows 下唯一 exe
    if cfg!(windows) {
        let exes: Vec<PathBuf> = entries
            .iter()
            .filter(|p| {
                p.extension()
                    .map(|e| e.to_string_lossy().eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        if exes.len() == 1 {
            return Some(exes[0].clone());
        }
    }

    // 5. runtimeconfig.json 配套 dll
    const RUNTIME_CONFIG: &str = ".runtimeconfig.json";
    if let Some(cfg_file) = entries.iter().find(|p| {
        p.file_name()
            .map(|f| f.to_string_lossy().to_ascii_lowercase().ends_with(RUNTIME_CONFIG))
            .unwrap_or(false)
    }) {
        let fname = cfg_file.file_name().unwrap().to_string_lossy().into_owned();
        let dll_name = format!("{}.dll", &fname[..fname.len() - RUNTIME_CONFIG.len()]);
        if let Some(p) = find(&dll_name) {
            return Some(p);
        }
    }

    // 6. name.dll
    if let Some(p) = find(&format!("{}.dll", name)) {
        return Some(p);
    }

    // 7. name.jar
    if let Some(p) = find(&format!("{}.jar", name)) {
        return Some(p);
    }

    // 8. 脚本入口：name.py / .js / .php / .sh / .ps1 / .bat / .cmd（执行模板见 build_program）
    const SCRIPT_EXTS: &[&str] = &["py", "pyw", "js", "mjs", "cjs", "php", "sh", "ps1", "bat", "cmd"];
    for ext in SCRIPT_EXTS {
        if let Some(p) = find(&format!("{name}.{ext}")) {
            return Some(p);
        }
    }

    // 9. 目录内**唯一**的脚本入口（排除 install/uninstall/setup/start/stop 等辅助脚本）
    let scripts: Vec<PathBuf> = entries
        .iter()
        .filter(|p| {
            let Some(fname) = p.file_name() else { return false };
            let fname = fname.to_string_lossy();
            let ok_ext = p
                .extension()
                .map(|e| SCRIPT_EXTS.iter().any(|x| e.to_string_lossy().eq_ignore_ascii_case(x)))
                .unwrap_or(false);
            ok_ext && !is_aux_script(&fname)
        })
        .cloned()
        .collect();
    if scripts.len() == 1 {
        return Some(scripts[0].clone());
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 影子目录只服务于「运行中替换」，任何指向它的 `--base` 都必须被剔除。
    #[test]
    fn drop_shadow_base_arg_removes_shadow_base() {
        // 空格写法：连同取值一起删，其余参数保留
        assert_eq!(
            drop_shadow_base_arg("--base /opt/app/shadow/Svc-1a2b3c4d --listen 0.0.0.0:18080")
                .as_deref(),
            Some("--listen 0.0.0.0:18080")
        );
        // 等号写法
        assert_eq!(
            drop_shadow_base_arg("--base=/opt/app/shadow/Svc-1a2b3c4d").as_deref(),
            Some("")
        );
        // 普通目录不动（用户显式意图，尊重）
        assert_eq!(drop_shadow_base_arg("--base /opt/app"), None);
        // 相对路径也能识别（canonicalize 失败时按词法归一）
        assert_eq!(
            drop_shadow_base_arg("--base ../shadow/Svc-1a2b3c4d").as_deref(),
            Some("")
        );
        // 没有 --base
        assert_eq!(drop_shadow_base_arg("--listen 0.0.0.0:18080"), None);
        assert_eq!(drop_shadow_base_arg(""), None);
    }

    /// 影子目录里出现 Log/Data/*.db/*.log 必须被审计发现（包内自带的 Config/wwwroot 不算）。
    #[test]
    fn audit_shadow_detects_runtime_writes() {
        let tmp = std::env::temp_dir().join(format!(
            "ragent-audit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(tmp.join("Config")).unwrap();
        std::fs::create_dir_all(tmp.join("wwwroot")).unwrap();
        // 只有资源目录：不应报（这里无法断言日志内容，改为断言判定函数本身）
        assert!(!has_runtime_writes(&tmp));

        std::fs::create_dir_all(tmp.join("Log")).unwrap();
        assert!(has_runtime_writes(&tmp));

        std::fs::remove_dir_all(tmp.join("Log")).unwrap();
        std::fs::write(tmp.join("app.db"), b"x").unwrap();
        assert!(has_runtime_writes(&tmp));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mode_parsing() {
        assert_eq!(DeployMode::parse(""), DeployMode::Shadow);
        assert_eq!(DeployMode::parse("Shadow"), DeployMode::Shadow);
        assert_eq!(DeployMode::parse("11"), DeployMode::Shadow);
        assert_eq!(DeployMode::parse("0"), DeployMode::Shadow);
        assert_eq!(DeployMode::parse("2"), DeployMode::Standard);
        assert_eq!(DeployMode::parse("standard"), DeployMode::Standard);
        assert_eq!(DeployMode::parse("3"), DeployMode::Task);
    }

    #[test]
    fn shadow_single_file_copies_and_reuses() {
        let tmp = std::env::temp_dir().join(format!(
            "ragent-shadow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = tmp.join("deploy");
        std::fs::create_dir_all(&work).unwrap();
        let src = work.join("myagent");
        std::fs::write(&src, b"v1").unwrap();

        let mut app = AppConfig {
            name: "shadowapp".to_string(),
            file_name: src.to_string_lossy().into_owned(),
            ..AppConfig::default()
        };
        app.working_directory = Some(work.to_string_lossy().into_owned());
        app.mode = "shadow".to_string();

        let global = AgentConfig::default();
        let ctx = PrepareContext {
            base: &tmp,
            global: &global,
            retry: false,
            shadow_override: None,
        };

        let p1 = prepare(&ctx, &app).unwrap();
        let sdir1 = p1.shadow.clone().expect("单文件也应建立影子目录");
        assert!(
            sdir1.starts_with(&tmp),
            "影子目录应在 {{工作目录}}/../shadow 下：{}",
            sdir1.display()
        );
        assert!(
            Path::new(&p1.program).is_file(),
            "程序应指向影子副本：{}",
            p1.program
        );
        assert!(
            Path::new(&p1.program).starts_with(&sdir1),
            "程序应指向影子目录内"
        );
        assert_eq!(p1.work_dir, work, "工作目录（数据目录）保持实际目录");

        // 相同版本：复用既有影子（不重复复制）
        let p2 = prepare(&ctx, &app).unwrap();
        assert_eq!(p2.shadow.unwrap(), sdir1);

        // 更新实际目录文件：产生新影子目录（旧的仍可能被运行中进程使用）
        std::fs::write(&src, b"v2-longer").unwrap();
        let p3 = prepare(&ctx, &app).unwrap();
        let sdir3 = p3.shadow.unwrap();
        assert_ne!(sdir3, sdir1, "文件更新后应换用新影子目录");
        assert!(Path::new(&p3.program).is_file());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 多文件应用（.NET 目录形态）：影子复制整目录（含依赖），但不复制 Data/Log。
    #[test]
    fn shadow_multifile_copies_dependencies_and_skips_data() {
        let tmp = std::env::temp_dir().join(format!(
            "ragent-shadow-multi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let appdir = tmp.join("deploy").join("netapp");
        std::fs::create_dir_all(appdir.join("Data")).unwrap();
        std::fs::create_dir_all(appdir.join("Log")).unwrap();
        std::fs::create_dir_all(appdir.join("wwwroot")).unwrap();
        std::fs::write(appdir.join("netapp.bin"), b"v1").unwrap();
        std::fs::write(appdir.join("Dep.dll"), b"dll").unwrap();
        std::fs::write(appdir.join("netapp.runtimeconfig.json"), b"{}").unwrap();
        std::fs::write(appdir.join("Data/app.db"), b"db").unwrap();
        std::fs::write(appdir.join("Log/a.log"), b"log").unwrap();
        std::fs::write(appdir.join("wwwroot/index.html"), b"<html>").unwrap();
        std::fs::write(appdir.join("appsettings.json"), b"{\"work\":true}").unwrap();

        let mut app = AppConfig {
            name: "netapp".to_string(),
            file_name: appdir.join("netapp.bin").to_string_lossy().into_owned(),
            ..AppConfig::default()
        };
        app.working_directory = Some(appdir.to_string_lossy().into_owned());
        app.mode = "shadow".to_string();

        let global = AgentConfig::default();
        let ctx = PrepareContext {
            base: &tmp,
            global: &global,
            retry: false,
            shadow_override: None,
        };
        let p = prepare(&ctx, &app).unwrap();
        let sdir = p.shadow.clone().expect("多文件应用应建立影子目录");
        assert!(Path::new(&p.program).is_file(), "影子内主程序应存在");
        assert!(Path::new(&p.program).starts_with(&sdir));
        assert!(sdir.join("Dep.dll").is_file(), "依赖 dll 必须进影子");
        assert!(sdir.join("netapp.runtimeconfig.json").is_file());
        assert!(
            sdir.join("wwwroot/index.html").is_file(),
            "静态资源目录要复制"
        );
        assert!(!sdir.join("Data").exists(), "运行期数据不进影子");
        assert!(!sdir.join("Log").exists(), "日志不进影子");
        assert_eq!(p.work_dir, util::lexical_normalize(&appdir), "数据目录仍是原目录");

        // 工作目录改了配置 → 再次 prepare 时影子副本要同步成新配置
        std::fs::write(appdir.join("appsettings.json"), b"{\"work\":false}").unwrap();
        let p2 = prepare(&ctx, &app).unwrap();
        let sdir2 = p2.shadow.unwrap();
        assert_eq!(sdir2, sdir, "程序未变，复用同一影子目录");
        let text = std::fs::read_to_string(sdir2.join("appsettings.json")).unwrap();
        assert!(text.contains("false"), "工作目录配置应同步进影子：{text}");

        // 只换依赖 dll（主程序不变）：签名变化 → 重建影子（否则影子会停在旧依赖）
        std::fs::write(appdir.join("Dep.dll"), b"dll-v2-longer").unwrap();
        let p3 = prepare(&ctx, &app).unwrap();
        let sdir3 = p3.shadow.unwrap();
        assert_ne!(sdir3, sdir2, "依赖变化应产生新影子目录");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn find_exe_prefers_exact_name() {
        let dir = std::env::temp_dir().join(format!("ragent-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("app.dll"), b"dll").unwrap();
        std::fs::write(dir.join("readme.txt"), b"txt").unwrap();

        let mut args = String::new();
        let found = find_exe(&dir, "app", &mut args).unwrap();
        assert_eq!(found.file_name().unwrap(), "app.dll");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(windows)]
    fn find_exe_single_exe_on_windows() {
        let dir = std::env::temp_dir().join(format!("ragent-test-single-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("only.exe"), b"exe").unwrap();

        let mut args = String::new();
        let found = find_exe(&dir, "nomatch", &mut args).unwrap();
        assert_eq!(found.file_name().unwrap(), "only.exe");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 执行模板：按扩展名选解释器（与 dll→dotnet / jar→java 同一套）。
    #[test]
    fn build_program_maps_language_templates() {
        let dir = std::env::temp_dir().join(format!("ragent-prog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let py = if cfg!(windows) { "python" } else { "python3" };
        let cases: &[(&str, &str, &[&str])] = &[
            ("app.py", py, &[]),
            ("app.js", "node", &[]),
            ("app.php", "php", &[]),
            ("app.sh", "sh", &[]),
            ("app.bat", "cmd", &["/c"]),
        ];
        for (file, interp, prefix) in cases {
            let p = dir.join(file);
            std::fs::write(&p, b"x").unwrap();
            let (program, args, run) = build_program(p.clone(), "--port 1");
            assert_eq!(&program, interp, "{file}");
            let mut want: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
            want.push(p.to_string_lossy().into_owned());
            want.push("--port".to_string());
            want.push("1".to_string());
            assert_eq!(args, want, "{file}");
            assert_eq!(run.as_deref(), Some(p.as_path()));
        }

        let p = dir.join("app.ps1");
        std::fs::write(&p, b"#").unwrap();
        let (program, args, _) = build_program(p.clone(), "");
        assert!(program == "powershell" || program == "pwsh", "{program}");
        assert_eq!(args[0], "-NoProfile");
        assert_eq!(args[4], p.to_string_lossy());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 脚本入口识别：按名称命中，以及「唯一脚本」兜底（排除 install.sh 之类）。
    #[test]
    fn find_exe_finds_script_entry() {
        let dir = std::env::temp_dir().join(format!("ragent-script-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.py"), b"print(1)").unwrap();
        std::fs::write(dir.join("install.sh"), b"#!/bin/sh").unwrap();

        let mut args = String::new();
        let found = find_exe(&dir, "app", &mut args).unwrap();
        assert_eq!(found.file_name().unwrap(), "app.py");

        // 名称不匹配时：唯一脚本兜底（install.sh 属于辅助脚本被排除）
        let found = find_exe(&dir, "nomatch", &mut args).unwrap();
        assert_eq!(found.file_name().unwrap(), "app.py");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_exe_consumes_first_argument() {
        let dir = std::env::temp_dir().join(format!("ragent-test2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("cube.dll"), b"dll").unwrap();

        let mut args = "cube.dll urls=http://*:1080".to_string();
        let found = find_exe(&dir, "nothing", &mut args).unwrap();
        assert_eq!(found.file_name().unwrap(), "cube.dll");
        assert_eq!(args, "urls=http://*:1080");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_replace_overwrites() {
        let dir = std::env::temp_dir().join(format!("ragent-test3-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let src = dir.join("new.txt");
        let dst = dir.join("old.txt");
        std::fs::write(&src, b"new").unwrap();
        std::fs::write(&dst, b"old").unwrap();

        safe_replace_file(&src, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_zip_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ragent-test4-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let zip_path = dir.join("a.zip");

        {
            let file = std::fs::File::create(&zip_path).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            let options: zip::write::FileOptions<()> =
                zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
            writer.start_file("sub/hello.txt", options).unwrap();
            use std::io::Write;
            writer.write_all(b"hello").unwrap();
            writer.finish().unwrap();
        }

        let out = dir.join("out");
        let n = extract_zip(&zip_path, &out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(std::fs::read(out.join("sub/hello.txt")).unwrap(), b"hello");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
