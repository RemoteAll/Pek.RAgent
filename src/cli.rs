//! 命令行与控制台菜单。
//!
//! 命令与 C# StarAgent / NewLife.Agent 对齐（`-` 前缀可省略、大小写不敏感）：
//! - **服务级**：`-status` / `-install`（安装并启动）/ `-i`（仅安装）/ `-reinstall` /
//!   `-uninstall`（停止并卸载）/ `-u`（仅卸载）/ `-start` / `-stop` / `-restart` / `-run` / `-s`
//! - **应用级**：`-ListServices` / `-StartService <名称>` / `-StopService <名称>` / `-RestartService <名称>`
//! - **升级**：`-update [文件]`（用新版本文件升级当前程序并重启服务）；`-selftest`（升级管线内部使用）
//! - **其它**：`-ShowMachineInfo`；位置参数 zip 一次性拉起（`pek-ragent app.zip urls=http://*:8080`）
//!
//! 应用级命令通过本地控制接口（默认 127.0.0.1:5501，与 C# 版 StarAgent 错开可并存）
//! 与运行中的代理通信，与 DHDeploy 使用同一契约。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::agent::Agent;
use crate::config::AgentConfig;
use crate::deploy::{self, PrepareContext};
use crate::service::{ServiceManager, ServiceState};
use crate::sys::{self, SpawnRequest};
use crate::util;

/// 应用操作类型。
#[derive(Clone, Copy, PartialEq, Eq)]
enum AppOp {
    Start,
    Stop,
    Restart,
}

impl AppOp {
    fn action(self) -> &'static str {
        match self {
            AppOp::Start => "StartService",
            AppOp::Stop => "StopService",
            AppOp::Restart => "RestartService",
        }
    }

    fn text(self) -> &'static str {
        match self {
            AppOp::Start => "启动",
            AppOp::Stop => "停止",
            AppOp::Restart => "重启",
        }
    }
}

/// 服务操作类型。
#[derive(Clone, Copy)]
enum SvcOp {
    Start,
    Stop,
    Restart,
}

/// 入口。返回退出码。
pub fn run(args: &[String], base: &Path) -> i32 {
    // 延迟启动（升级场景，兼容 C#：-upgrade / -delay 先等 3 秒）
    if args.iter().any(|a| {
        let t = a.trim();
        t.eq_ignore_ascii_case("-upgrade") || t.eq_ignore_ascii_case("-delay")
    }) {
        util::log_info("延迟启动，等待 3 秒");
        std::thread::sleep(Duration::from_secs(3));
    }

    // -server / -project 参数保存（脚本兼容；当前版本暂不对接服务端）
    save_server_args(base, args);

    let Some(first) = args.iter().find(|a| !a.trim().is_empty()) else {
        return menu(base);
    };

    let cmd = first.trim().trim_start_matches('-').to_ascii_lowercase();
    match cmd.as_str() {
        "s" | "service" => agent_run(base, true),
        "run" | "simulate" | "console" => agent_run(base, false),
        "status" | "state" => cmd_status(base),
        "install" => cmd_install(base, true),
        "i" | "installonly" => cmd_install(base, false),
        "reinstall" => cmd_reinstall(base),
        "uninstall" => cmd_uninstall(base, true),
        "u" | "remove" => cmd_uninstall(base, false),
        "start" => cmd_svc_ctl(base, SvcOp::Start),
        "stop" => cmd_svc_ctl(base, SvcOp::Stop),
        "restart" => cmd_svc_ctl(base, SvcOp::Restart),
        "listservices" | "list" | "services" => cmd_list_apps(base),
        "startservice" => cmd_app_op_cli(base, args, AppOp::Start),
        "stopservice" => cmd_app_op_cli(base, args, AppOp::Stop),
        "restartservice" => cmd_app_op_cli(base, args, AppOp::Restart),
        "addservice" | "add" => cmd_add_service(base, args),
        "appinstall" | "installapp" => cmd_app_install(base, args),
        "showmachineinfo" | "machineinfo" | "info" => {
            println!("{}", sys::machine_info());
            0
        }
        "pluginstorekeygen" | "plugkeygen" => cmd_plugin_keygen(args),
        "pluginstoresign" | "plugsign" => cmd_plugin_sign(args),
        "pluginstorepublish" | "plugpublish" => cmd_plugin_publish(args),
        "pluginstoreremove" | "plugremove" => cmd_plugin_remove(args),
        "help" | "h" | "?" => {
            print_help();
            0
        }
        "version" | "ver" | "v" => {
            println!(
                "Pek.RAgent v{}（StarAgent 的 Rust 实现）",
                env!("CARGO_PKG_VERSION")
            );
            0
        }
        "selftest" => cmd_selftest(base),
        "update" => cmd_update(base, args),
        "ipdbstatus" | "ipdb" => cmd_ipdb_status(base),
        "ipdbrefresh" => cmd_ipdb_refresh(base),
        "netdiag" | "diag" => cmd_netdiag(base, args),
        "ensure-running" => cmd_ensure_running(base),
        _ => {
            if cmd.ends_with(".zip")
                || args
                    .iter()
                    .any(|a| a.trim().to_ascii_lowercase().ends_with(".zip"))
            {
                return zip_deploy(base, args);
            }

            println!("未知命令：{}", first);
            print_help();
            2
        }
    }
}

/// 前台/服务方式运行代理。
fn agent_run(base: &Path, service_mode: bool) -> i32 {
    // 重新加载配置（run 时以磁盘配置为准）
    let agent = Agent::boot(base);
    if service_mode {
        agent.run_service()
    } else {
        agent.run_foreground()
    }
}

// ————— 服务级命令 —————

/// 显示状态（`-status`；输出结构对齐 C# `ShowStatus`：状态块 + 附加信息 + 最近日志）。
fn cmd_status(base: &Path) -> i32 {
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);
    let state = svc.query();

    print_status_core(&cfg, &svc, state);

    // —— 以下为 Pek.RAgent 附加信息（配置/端口/子服务/日志） ——
    println!();
    println!("配置：{}", crate::config::config_path(base).display());
    println!(
        "本地端口：{}（仅本机：{}）",
        cfg.local_port,
        if cfg.local_only { "是" } else { "否" }
    );

    match fetch_services(base) {
        Some(list) => {
            let running = list.iter().filter(|e| e.2).count();
            println!("子服务：{} 个，运行中 {}", list.len(), running);
        }
        None => {
            println!(
                "子服务：{} 个（代理未运行，无法读取运行状态）",
                cfg.apps.len()
            );
        }
    }

    // 最近日志（对齐 C# 状态输出附带的日志尾）
    print_recent_logs(base, 5);

    0
}

/// 状态块（对齐 C# `ShowStatus`：服务/描述/状态/路径 + 空行 + 版本行）。
///
/// 菜单启动与 `-status` 共用（C# 无参数运行时会先输出该块再进入菜单）。
fn print_status_core(cfg: &AgentConfig, svc: &ServiceManager, state: ServiceState) {
    println!();
    // 显示名与服务名相同时只显示一个（同 C#）
    if cfg.display_name == svc.name {
        println!("服务：{}", svc.name);
    } else {
        println!("服务：{}({})", cfg.display_name, svc.name);
    }
    println!("描述：{}", cfg.description);

    // 状态：{管理器} {状态}；Windows 附加管理员/普通用户提示（unix 无此区分）
    #[cfg(windows)]
    let status = format!(
        "{}{}",
        state.text(),
        if is_elevated() {
            "（管理员）"
        } else {
            "（普通用户）"
        }
    );
    #[cfg(not(windows))]
    let status = state.text().to_string();
    println!("状态：{} {}", svc.init_name(), status);

    if state != ServiceState::NotInstalled {
        // 优先显示服务注册的实际程序路径（当前进程可能是从开发输出目录等其它位置启动的）
        let exe = svc.installed_exe().unwrap_or_else(|| svc.exe.clone());
        println!("路径：{}", exe.display());
    }

    // 版本与发布时间（对齐 C#：`{名称}\t版本：{x}\t发布：{yyyy-MM-dd HH:mm:ss}`）
    println!();
    println!(
        "Pek.RAgent\t版本：{}\t发布：{}",
        env!("CARGO_PKG_VERSION"),
        dhrust::build_time_text!("PEK_RAGENT_BUILD_UNIX")
    );
}

/// 打印最近日志尾（`-status` 附带显示，对齐 C# 状态输出中的日志行）。
fn print_recent_logs(base: &Path, count: usize) {
    let dir = base.join("Log");
    let Some(path) = dhrust::io::latest_file_by_ext(&dir, ".log") else {
        return;
    };
    let lines = dhrust::io::read_tail(&path, count);
    if lines.is_empty() {
        return;
    }

    println!();
    println!(
        "最近日志（{}）：",
        path.file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default()
    );
    for line in lines {
        println!("{line}");
    }
}

/// 安装服务。
fn cmd_install(base: &Path, start: bool) -> i32 {
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);

    println!("正在安装服务 {}（{}）...", cfg.display_name, svc.name);
    match svc.install(start) {
        Ok(()) => {
            if start {
                println!("服务安装成功，并已启动。");
            } else {
                println!("服务安装成功，可使用 -start 启动。");
            }
            0
        }
        Err(e) => {
            eprintln!("安装失败：{}", e);
            1
        }
    }
}

/// 重新安装服务。
fn cmd_reinstall(base: &Path) -> i32 {
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);

    println!("正在重新安装服务 {}...", svc.name);
    match svc.reinstall() {
        Ok(()) => {
            println!("服务重新安装成功，并已启动。");
            0
        }
        Err(e) => {
            eprintln!("重新安装失败：{}", e);
            1
        }
    }
}

/// 卸载服务。
fn cmd_uninstall(base: &Path, stop: bool) -> i32 {
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);

    println!("正在卸载服务 {}...", svc.name);
    match svc.uninstall(stop) {
        Ok(()) => {
            // 流量统计清理：删除 nftables 计数表（inet pek_stats；未启用/无表时静默）
            crate::portstat::cleanup();
            println!("服务卸载成功。");
            0
        }
        Err(e) => {
            eprintln!("卸载失败：{}", e);
            1
        }
    }
}

/// 服务启停控制。
fn cmd_svc_ctl(base: &Path, op: SvcOp) -> i32 {
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);

    let rs = match op {
        SvcOp::Start => svc.start(),
        SvcOp::Stop => svc.stop(),
        SvcOp::Restart => svc.restart(),
    };

    match rs {
        Ok(()) => {
            let text = match op {
                SvcOp::Start => "启动成功",
                SvcOp::Stop => "停止成功",
                SvcOp::Restart => "重启成功",
            };
            println!("服务{}。", text);
            0
        }
        Err(e) => {
            let text = match op {
                SvcOp::Start => "启动失败",
                SvcOp::Stop => "停止失败",
                SvcOp::Restart => "重启失败",
            };
            eprintln!("{}：{}", text, e);
            1
        }
    }
}

// ————— 程序升级 —————

/// 影子自检：供升级管线从影子位置验证新版程序可用（不启动服务、不绑定端口）。
///
/// `-NetDiag [url]`：链路自检（DNS → TCP → HTTPS 逐段计时 + 结论）。
///
/// **必须在目标节点本机跑**：境外节点访问发行源的跨境链路与开发机完全不同，
/// 在别处测出来很快不代表节点上也快。不给 `url` 时用配置里的 `AutoUpgradeUrl`。
fn cmd_netdiag(base: &Path, args: &[String]) -> i32 {
    let cfg = AgentConfig::load(base);
    let url = args
        .iter()
        .skip(1)
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && !s.starts_with('-'))
        .map(|s| s.to_string())
        .unwrap_or_else(|| cfg.auto_upgrade_url.trim().to_string());
    if url.is_empty() {
        println!("用法：pek-ragent -netdiag <https://…/catalog.json>");
        println!("（不给地址时用配置 Config/StarAgent.config 的 AutoUpgradeUrl）");
        return 2;
    }
    println!(
        "{}",
        crate::plugins::diagnose_link(&url, std::time::Duration::from_secs(120))
    );
    0
}

/// `-IpdbStatus`：查看 IP 库镜像状态（无面板的无头服务器用）。
fn cmd_ipdb_status(base: &Path) -> i32 {
    let cfg = AgentConfig::load(base);
    let enabled = crate::ipdb::enabled(&cfg);
    println!("IP 库镜像：{}", if enabled { "已启用" } else { "未启用" });
    println!("平台源    ：{}", cfg.ipdb_source_url.trim());
    println!(
        "刷新间隔  ：{} 分钟（5~1440；改配置后重启生效）",
        cfg.ipdb_refresh_minutes
    );
    println!(
        "自动注册  ：{}（开=本机以独立身份向平台取票据，首次需在「分发中心 → IP 授权」批准）",
        if cfg.ipdb_auto_enroll { "开" } else { "关" }
    );
    println!(
        "本地端口  ：{}（镜像地址 http://127.0.0.1:{}/ipdb）",
        cfg.local_port, cfg.local_port
    );
    println!("缓存目录  ：{}", crate::ipdb::components_dir(base).display());
    let snapshot = crate::ipdb::status(base);
    if let Some(files) = snapshot.get("files").and_then(|v| v.as_array()) {
        println!("缓存文件  ：{} 个", files.len());
        for f in files {
            println!(
                "  {:<40} {:>8} KB",
                f.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                f.get("sizeKB").and_then(|v| v.as_u64()).unwrap_or(0)
            );
        }
    }
    if !enabled {
        println!(
            "提示：未启用——把 Config/StarAgent.config 里的 IpdbMirrorEnabled 设为 true 后重启服务"
        );
        return 1;
    }
    0
}

/// `-IpdbRefresh`：立即刷新一次 IP 库镜像（同步执行，打印结果）。
fn cmd_ipdb_refresh(base: &Path) -> i32 {
    let cfg = AgentConfig::load(base);
    if !crate::ipdb::enabled(&cfg) {
        println!("IP 库镜像未启用：先在 Config/StarAgent.config 里把 IpdbMirrorEnabled 设为 true");
        return 1;
    }
    match crate::ipdb::refresh(base, &cfg, &crate::plugins::HttpFetcher) {
        Ok(r) => {
            println!(
                "刷新完成：目录 {} 字节，新下载 {}，复用 {}，清理 {}，告警 {}",
                r.catalog_bytes,
                r.downloaded,
                r.skipped,
                r.pruned,
                r.warnings.len()
            );
            for w in &r.warnings {
                println!("告警：{w}");
            }
            0
        }
        Err(e) => {
            println!("刷新失败：{e}（源 {}）", cfg.ipdb_source_url.trim());
            2
        }
    }
}

/// 设计原则：只做快速同步检查（配置可解析、程序目录可写），任何情况下都应立即退出，
/// 避免拖慢升级流程；退出码 0 表示通过。
fn cmd_selftest(base: &Path) -> i32 {
    // 配置可解析（兼容旧配置）
    let _ = AgentConfig::load(base);

    // 程序目录可写（升级暂存、日志等依赖）
    let probe = base.join(".selftest");
    if let Err(e) = std::fs::write(&probe, b"ok") {
        eprintln!("自检失败：程序目录不可写：{e}");
        return 1;
    }
    let _ = std::fs::remove_file(&probe);

    println!("selftest ok（v{}）", env!("CARGO_PKG_VERSION"));
    0
}

/// 用新版本文件升级当前程序并重启服务（含影子冒烟，失败时当前程序保持不变）。
///
/// 用法：`pek-ragent -update [文件路径]`；省略路径时使用暂存约定路径 `{exe}.new`。
/// 文件名与目录不限：任意可读文件均可（内部会暂存到程序目录再执行升级管线）。
fn cmd_update(base: &Path, args: &[String]) -> i32 {
    let Ok(current) = std::env::current_exe() else {
        eprintln!("无法定位当前程序文件");
        return 1;
    };
    let exe = util::lexical_normalize(&current);
    let staged = PathBuf::from(format!("{}.new", exe.display()));

    // 源文件：命令行中的第一个非选项参数（文件名/路径任意）
    let src = args
        .iter()
        .map(|a| a.trim())
        .find(|a| !a.is_empty() && !a.starts_with('-') && !a.eq_ignore_ascii_case("update"))
        .map(PathBuf::from);

    if let Some(src) = &src
        && *src != staged
            && let Err(e) = std::fs::copy(src, &staged) {
                eprintln!("读取升级文件失败：{}（{e}）", src.display());
                return 1;
            }

    if !staged.is_file() {
        eprintln!(
            "未找到升级文件：{}（用法：pek-ragent -update <文件路径>；或把新版本文件放入 Update 目录）",
            staged.display()
        );
        return 1;
    }

    // 停止服务释放旧程序文件占用（服务未安装/未运行时忽略错误）
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);
    let _ = svc.stop();

    match crate::agent::apply_upgrade(&staged, &exe, 0) {
        Ok(()) => {
            println!("升级完成：程序文件已替换，正在启动服务……");
            match svc.start() {
                Ok(()) => {
                    println!("服务已启动。");
                    0
                }
                Err(e) => {
                    eprintln!("程序已更新，但服务启动失败：{e}（可稍后执行 -start 重试）");
                    1
                }
            }
        }
        Err(e) => {
            let _ = std::fs::remove_file(&staged);
            eprintln!("升级失败（当前程序保持不变）：{e}");
            // 恢复服务运行（旧版本）
            let _ = svc.start();
            1
        }
    }
}

/// 确保系统服务处于运行状态（升级重启助手）：等待服务管理器自动拉起，超时后显式启动。
///
/// 由升级完成后的新版本进程以 `-ensure-running -upgrade` 调用（`-upgrade` 先延迟 3 秒等旧进程退出）：
/// 1. 服务未安装、或指向其他程序时不做处理；
/// 2. 等待服务管理器自动拉起（SCM 失败恢复动作有 5s/10s/30s 三档窗口；systemd 通常秒级），
///    最长等待 40 秒，一旦运行立即完成；
/// 3. 超时仍未运行则显式启动（此时恢复动作窗口已过，不会重复拉起）。
fn cmd_ensure_running(base: &Path) -> i32 {
    let cfg = AgentConfig::load(base);
    let svc = crate::service::manager(base, &cfg);

    if svc.query() == ServiceState::NotInstalled {
        util::log_info("重启助手：未安装系统服务（前台运行模式），请手动重启程序");
        println!("未安装系统服务（前台运行模式），请手动重启程序。");
        return 0;
    }

    // 服务指向其他程序（非本部署）时不操作
    let Ok(current) = std::env::current_exe() else {
        return 1;
    };
    let current = util::lexical_normalize(&current);
    match svc.installed_exe() {
        Some(path) if same_path(&path, &current) => {}
        Some(path) => {
            util::log_info(&format!(
                "重启助手：系统服务指向其他程序（{}），无需处理",
                path.display()
            ));
            println!("系统服务指向其他程序（{}），无需处理。", path.display());
            return 0;
        }
        None => {
            util::log_info("重启助手：无法确定系统服务指向的程序，跳过自动拉起（可手动执行 -start）");
            println!("无法确定系统服务指向的程序，跳过自动拉起（可手动执行 -start）。");
            return 1;
        }
    }

    // 等待服务管理器自动拉起（覆盖 SCM 5s/10s/30s 三档恢复窗口）
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if svc.query() == ServiceState::Running {
            util::log_info("重启助手：服务已由服务管理器自动拉起");
            println!("服务已由服务管理器自动拉起。");
            return 0;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    // 超时：显式启动（恢复动作窗口已过，不会重复拉起）
    match svc.start() {
        Ok(()) => {
            util::log_info("重启助手：服务已显式启动（新版本）");
            println!("服务已显式启动（新版本）。");
            0
        }
        Err(e) => {
            if svc.query() == ServiceState::Running {
                util::log_info("重启助手：服务已在运行");
                println!("服务已在运行。");
                return 0;
            }
            util::log_error(&format!("重启助手：服务自动拉起失败：{e}（请手动执行 -start 重试）"));
            eprintln!("服务自动拉起失败：{e}（请手动执行 -start 重试）");
            1
        }
    }
}

/// 路径是否指向同一程序（Windows 大小写不敏感）。
fn same_path(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

// ————— 应用级命令 —————

/// 查看子服务。
fn cmd_list_apps(base: &Path) -> i32 {
    let Some(list) = fetch_services(base) else {
        print_agent_not_running();
        return 1;
    };

    if list.is_empty() {
        println!("没有配置任何子服务。");
        return 0;
    }

    println!("所有子服务列表：");
    println!(
        "{:<5} {:<20} {:<6} {:<8} {:<8} {:<16} 启动时间",
        "序号", "服务名称", "启用", "状态", "进程Id", "进程名称"
    );
    for (i, (name, enable, running, pid, pname, start_time)) in list.iter().enumerate() {
        println!(
            "{:<7} {:<22} {:<8} {:<10} {:<10} {:<18} {}",
            i + 1,
            name,
            if *enable { "是" } else { "否" },
            if *running { "运行中" } else { "停止" },
            if *running {
                pid.to_string()
            } else {
                String::new()
            },
            pname,
            start_time
        );
    }

    0
}

/// 解析 `-AddService` 之后的位置参数。
///
/// **命令之后的空串要保留**：第 4 个参数为空串表示「显式清空启动参数」，
/// 否则安装脚本的 `-AddService <名> <程序> <目录> ""` 会被当成"没给参数"，
/// `upsert_app` 便保留旧值（历史 `--base <旧目录>` 永远清不掉，2026-12-04 现场）。
fn collect_add_service_params<'a>(args: &'a [String]) -> Vec<&'a str> {
    let mut params: Vec<&'a str> = Vec::new();
    let mut seen_cmd = false;
    for a in args {
        if !seen_cmd {
            let t = a.trim();
            if t.is_empty() {
                continue;
            }
            if t.trim_start_matches('-')
                .eq_ignore_ascii_case("addservice")
                || t.trim_start_matches('-').eq_ignore_ascii_case("add")
            {
                seen_cmd = true;
            }
            continue;
        }
        params.push(a.trim());
    }
    params
}

/// 命令行注册子服务：`-AddService <名称> <程序路径> [工作目录] [启动参数]`。
///
/// 供安装脚本（如 DHDeploy Agent 的 install.sh）调用：
/// 写入配置（启用）后，星尘在运行则立即重载并启动；否则待星尘启动时自动拉起。
fn cmd_add_service(base: &Path, args: &[String]) -> i32 {
    let params = collect_add_service_params(args);

    if params.len() < 2 || params[0].starts_with('-') || params[1].starts_with('-') {
        println!("用法：-AddService <名称> <程序路径> [工作目录] [启动参数]");
        println!("示例：pek-ragent -AddService myapp /opt/myapp/myapp /opt/myapp");
        return 2;
    }

    let name = params[0];
    let file = params[1];
    let dir = params.get(2).copied();
    let pargs = params.get(3).copied();

    let mut cfg = AgentConfig::load(base);
    let existed = cfg.find_app(name).is_some();
    // 防「误改别人的服务」：子服务按**名称**唯一（配置 / 影子目录 / StartService 都按名字），
    // 同名条目已指向另一个工作目录时**拒绝**（与面板「从目录安装」同一口径）——
    // 现场：A 项目装过 HlktechIotMqtt，B 项目又用同名注册 → 会把 A 的程序路径与目录改成 B 的，
    // 结果 A 的服务被拉到 B 去跑。同目录重装 / 升级照旧（不拦）。
    if let Some(other) = conflicting_service_dir(&cfg, base, name, dir) {
        println!("注册被拒绝：已存在同名子服务 [{name}]，工作目录是 {other}，与本次目录不同");
        println!("  子服务按名称唯一，跨目录同名会把别人的服务改成你的目录（A 项目被搬到 B 项目）。");
        println!("  处理：① 同机多套请换名称（本仓库安装脚本用 --instance <TAG> 给服务名加后缀）；");
        println!("        ② 真要搬目录：先在旧部署执行 --unregister 删掉旧条目，再用同名注册。");
        return 1;
    }
    if !cfg.upsert_app(name, file, dir, pargs) {
        println!("注册失败：服务名称与程序路径不能为空");
        return 1;
    }
    if let Err(e) = cfg.save(base) {
        println!("写入配置文件失败：{e}");
        return 1;
    }
    println!(
        "已{}子服务 [{}] → {}（启用{}）",
        if existed { "更新" } else { "注册" },
        name,
        file,
        dir.map(|d| format!("，工作目录 {d}")).unwrap_or_default()
    );

    if !probe_agent_alive(base) {
        println!("星尘未运行：配置已保存，星尘启动时会自动拉起该服务");
        return 0;
    }

    match api_get(base, "ReloadConfig", Duration::from_secs(30)) {
        Ok(_) => println!("星尘已重新加载配置"),
        Err(e) => println!("重载请求失败（{e}），星尘将在下一轮自动检测（≤30 秒）"),
    }

    cmd_app_op(base, AppOp::Start, name)
}

/// 同名子服务是否指向**另一个工作目录**（`-AddService` 的防误改守卫）。
///
/// 返回 `Some(现有工作目录)` = 要拒绝；`None` = 允许（新名称 / 同目录重装 / 本次没给目录）。
/// 目录先 `resolve` 再 `lexical_normalize`，避免 `/opt/a`、`/opt/a/`、`../a` 这类写法误判。
fn conflicting_service_dir(
    cfg: &AgentConfig,
    base: &Path,
    name: &str,
    dir: Option<&str>,
) -> Option<String> {
    let existing = cfg.find_app(name)?;
    let want = dir.map(|d| d.trim()).filter(|d| !d.is_empty())?;
    let want_path = crate::util::lexical_normalize(&crate::util::resolve(base, want));
    let cur = existing
        .working_directory
        .as_deref()
        .map(|w| crate::util::lexical_normalize(&crate::util::resolve(base, w)));
    match cur {
        Some(c) if c == want_path => None,
        Some(c) => Some(c.display().to_string()),
        // 旧条目没写工作目录（C# 迁移遗留）：确认不了是不是同一套 → 也拒绝，提示先删旧条目
        None => Some("未配置".to_string()),
    }
}

/// 从目录安装子服务：`-AppInstall <目录> [名称] [program=相对路径] [start=0]`。
///
/// 与面板「📁 从目录安装」同一实现（[`crate::apppkg::install_from_dir`]）：识别主程序、
/// 目录即工作目录、**固定影子模式**；程序已在机器上时用它（不必打包上传）。
/// `program=` 用于目录里有多个入口时手动指定；`start=0` 安装后不启动。
fn cmd_app_install(base: &Path, args: &[String]) -> i32 {
    let mut dir: Option<String> = None;
    let mut name: Option<String> = None;
    let mut program: Option<String> = None;
    let mut auto_start = true;
    for a in args.iter().skip(1) {
        let t = a.trim();
        if t.is_empty() || t.starts_with('-') {
            continue;
        }
        if let Some(v) = t.strip_prefix("program=") {
            let v = v.trim();
            if !v.is_empty() {
                program = Some(v.to_string());
            }
            continue;
        }
        if let Some(v) = t.strip_prefix("start=") {
            auto_start = !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            );
            continue;
        }
        if dir.is_none() {
            dir = Some(t.to_string());
        } else if name.is_none() {
            name = Some(t.to_string());
        }
    }
    let Some(dir) = dir else {
        println!("用法：-AppInstall <目录> [名称] [program=相对路径] [start=0]");
        println!("示例：pek-ragent -AppInstall /opt/myapp myapp");
        return 2;
    };

    let path = crate::util::resolve(base, &dir);
    let cfg = AgentConfig::load(base);
    let manager = crate::manager::AppManager::new(base, cfg);
    match crate::apppkg::install_from_dir(
        &manager,
        &path,
        name.as_deref(),
        program.as_deref(),
        false,
    ) {
        Ok(d) => {
            println!(
                "已{}子服务 [{}] → {}（工作目录 {}，影子运行）",
                if d.updated { "更新" } else { "安装" },
                d.name,
                d.program.display(),
                d.work_dir.display()
            );
            if !probe_agent_alive(base) {
                println!("星尘未运行：配置已保存，星尘启动时会自动拉起该服务");
                return 0;
            }
            match api_get(base, "ReloadConfig", Duration::from_secs(30)) {
                Ok(_) => println!("星尘已重新加载配置"),
                Err(e) => println!("重载请求失败（{e}），星尘将在下一轮自动检测（≤30 秒）"),
            }
            if auto_start {
                let _ = cmd_app_op(base, AppOp::Start, &d.name);
            }
            0
        }
        Err(e) => {
            println!("安装失败：{e}");
            1
        }
    }
}

/// 命令行应用操作：`-StartService <名称>`。
fn cmd_app_op_cli(base: &Path, args: &[String], op: AppOp) -> i32 {
    let name = args
        .iter()
        .skip(1)
        .map(|a| a.trim())
        .find(|a| !a.is_empty() && !a.starts_with('-'));

    let Some(name) = name else {
        eprintln!("请提供服务名称：-{}Service <名称>", op.text());
        return 2;
    };

    cmd_app_op(base, op, name)
}

/// 执行应用操作（经本地控制接口）。
fn cmd_app_op(base: &Path, op: AppOp, name: &str) -> i32 {
    let action = format!(
        "{}?serviceName={}",
        op.action(),
        dhrust::web::url_encode(name)
    );

    match api_get(base, &action, Duration::from_secs(60)) {
        Ok(text) => {
            let value: serde_json::Value =
                serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
            let success = value["Success"].as_bool().unwrap_or(false);
            let message = value["Message"]
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| text.clone());

            println!("{}", message);
            if success {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("调用失败：{}", e);
            print_agent_not_running();
            1
        }
    }
}

// ————— 菜单 —————

/// 控制台菜单（无参数启动）。
fn menu(base: &Path) -> i32 {
    // 启动时输出一次状态块（对齐 C#：无参数运行先 ShowStatus，再进入菜单循环）
    {
        let cfg = AgentConfig::load(base);
        let svc = crate::service::manager(base, &cfg);
        let state = svc.query();
        print_status_core(&cfg, &svc, state);
        if !cfg.server.is_empty() {
            println!("服务端：{}（当前版本暂不对接）", cfg.server);
        }
    }

    loop {
        let cfg = AgentConfig::load(base);
        let svc = crate::service::manager(base, &cfg);
        let state = svc.query();
        let installed = state != ServiceState::NotInstalled;
        let running = state == ServiceState::Running;
        // 代理运行中判定（探测本地控制接口——服务模式与前台模拟运行模式均可探测到）
        let agent_alive = probe_agent_alive(base);

        // 菜单列表（每轮重绘；服务状态信息在启动时已输出，与 C# 一致）
        println!();
        println!(" 序号 功能名称            命令行参数");
        println!(" 1、 显示状态            -status");
        if installed {
            println!(" 2、 卸载服务            -uninstall");
        } else {
            println!(" 2、 安装服务            -install");
        }
        if running {
            println!(" 3、 停止服务            -stop");
        } else {
            println!(" 3、 启动服务            -start");
        }
        println!(" 4、 重启服务            -restart");
        println!(" 5、 模拟运行            -run");
        // 子服务操作依赖运行中的代理（本地控制接口）；未运行时隐藏，避免“选中必失败”的无意义项
        if agent_alive {
            println!(" 6、 查看子服务          -ListServices");
            println!(" 7、 启动子服务          -StartService");
            println!(" 8、 停止子服务          -StopService");
            println!(" 9、 重启子服务          -RestartService");
        }
        println!(" t、 服务器信息          -ShowMachineInfo");
        println!(" 0、 退出");
        print!(" 请输入命令序号：");
        let _ = std::io::stdout().flush();

        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            // EOF（无终端 / 管道输入结束）：退出菜单，避免空输入死循环刷屏
            Ok(0) => return 0,
            Ok(_) => {}
            Err(_) => return 1,
        }

        let key = line.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }

        match key.as_str() {
            "0" | "q" | "quit" | "exit" => return 0,
            "1" => {
                cmd_status(base);
            }
            "2" => {
                if installed {
                    cmd_uninstall(base, true);
                } else {
                    cmd_install(base, true);
                }
            }
            "3" => {
                if running {
                    cmd_svc_ctl(base, SvcOp::Stop);
                } else {
                    cmd_svc_ctl(base, SvcOp::Start);
                }
            }
            "4" => {
                cmd_svc_ctl(base, SvcOp::Restart);
            }
            "5" => {
                agent_run(base, false);
            }
            "6" => {
                cmd_list_apps(base);
            }
            "7" => {
                menu_app_op(base, AppOp::Start);
            }
            "8" => {
                menu_app_op(base, AppOp::Stop);
            }
            "9" => {
                menu_app_op(base, AppOp::Restart);
            }
            "t" => {
                println!("{}", sys::machine_info());
            }
            other => println!("无效命令序号：[{}]", other),
        }
    }
}

/// 菜单内选择应用并操作。
fn menu_app_op(base: &Path, op: AppOp) {
    let Some(list) = fetch_services(base) else {
        print_agent_not_running();
        return;
    };

    if list.is_empty() {
        println!("没有配置任何子服务。");
        return;
    }

    println!("请选择要{}的服务：", op.text());
    for (i, (name, enable, running, pid, pname, _)) in list.iter().enumerate() {
        let status = if *running {
            format!("运行中 PID={} {}", pid, pname)
        } else {
            "已停止".to_string()
        };
        println!(
            " {}. {} [{}] {}",
            i + 1,
            name,
            if *enable { "启用" } else { "禁用" },
            status
        );
    }
    println!(" 0. 返回主菜单");
    print!(" 请输入服务序号或名称（0 返回）：");
    let _ = std::io::stdout().flush();

    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return;
    }
    let input = line.trim();
    if input.is_empty() || input == "0" {
        return;
    }

    let name = if let Ok(index) = input.parse::<usize>() {
        if index >= 1 && index <= list.len() {
            list[index - 1].0.clone()
        } else {
            input.to_string()
        }
    } else {
        input.to_string()
    };

    println!("准备{}服务：{}", op.text(), name);
    cmd_app_op(base, op, &name);
}

// ————— zip 一次性拉起（位置参数，等价 C# `staragent app.zip args…`） —————

/// 位置参数 zip 发布：解压到影子目录并拉起（一次性，不纳入守护）。
fn zip_deploy(base: &Path, args: &[String]) -> i32 {
    let mut name: Option<String> = None;
    let mut shadow: Option<PathBuf> = None;
    let mut zip: Option<PathBuf> = None;
    let mut passthrough: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].trim();
        if a.eq_ignore_ascii_case("-name") && i + 1 < args.len() {
            name = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
        if a.eq_ignore_ascii_case("-shadow") && i + 1 < args.len() {
            shadow = Some(PathBuf::from(args[i + 1].trim()));
            i += 2;
            continue;
        }
        if a.to_ascii_lowercase().ends_with(".zip") {
            zip = Some(PathBuf::from(a));
            i += 1;
            continue;
        }
        passthrough.push(a.to_string());
        i += 1;
    }

    let Some(zip) = zip else {
        eprintln!("未指定 zip 文件");
        return 2;
    };

    // 相对路径：先按当前目录，再按基础目录
    let zip = if zip.is_absolute() {
        zip
    } else {
        let cwd_candidate = std::env::current_dir()
            .map(|d| d.join(&zip))
            .unwrap_or_else(|_| zip.clone());
        if cwd_candidate.is_file() {
            cwd_candidate
        } else {
            base.join(&zip)
        }
    };

    if !zip.is_file() {
        eprintln!("找不到 zip 文件：{}", zip.display());
        return 2;
    }

    let app_name = name.unwrap_or_else(|| {
        zip.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app".to_string())
    });

    let mut cfg = AgentConfig::load(base);
    cfg.normalize();
    let work = zip.parent().unwrap_or(base);

    // 构造一次性应用（影子模式），复用统一部署准备
    let app_cfg = crate::config::AppConfig {
        name: app_name.clone(),
        file_name: zip
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default(),
        arguments: if passthrough.is_empty() {
            None
        } else {
            Some(passthrough.join(" "))
        },
        working_directory: Some(work.to_string_lossy().into_owned()),
        mode: "shadow".to_string(),
        enable: true,
        ..Default::default()
    };

    let ctx = PrepareContext {
        base,
        global: &cfg,
        retry: false,
        shadow_override: shadow.as_deref(),
    };

    let prepared = match deploy::prepare(&ctx, &app_cfg) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("部署失败：{}", e);
            return 1;
        }
    };

    if prepared.hosted {
        println!("{} 为托管模式，已完成解压。", app_name);
        return 0;
    }

    let request = SpawnRequest {
        program: &prepared.program,
        args: &prepared.args,
        cwd: &prepared.work_dir,
        envs: &prepared.envs,
        log_file: None,
        detached: true,
    };

    match sys::spawn(&request) {
        Ok(child) => {
            println!(
                "已启动 {} PID={}，工作目录 {}",
                app_name,
                child.id(),
                prepared.work_dir.display()
            );
            if let Some(shadow) = &prepared.shadow {
                println!("影子目录 {}", shadow.display());
            }
            0
        }
        Err(e) => {
            eprintln!("启动失败：{}", e);
            1
        }
    }
}

// ————— 辅助 —————

/// 调用本地控制接口。
///
/// 面板启用 HTTPS（`Tls=true`）时自动改用 `https://` 并跳过证书校验——
/// 本机回环自签证书，校验无意义（对端就是自己），这样菜单/`-ListServices` 不受开关影响。
fn api_get(base: &Path, action: &str, timeout: Duration) -> Result<String, String> {
    let cfg = AgentConfig::load(base);
    let ua = crate::util::user_agent();
    if cfg.tls {
        let url = format!("https://127.0.0.1:{}/{}", cfg.local_port, action);
        let options = dhrust::net::http_client::HttpClientOptions {
            timeout,
            insecure_tls: true,
            ..Default::default()
        };
        dhrust::net::http_client::blocking_request_with(
            "GET",
            &url,
            &[("User-Agent", ua.as_str())],
            None,
            Vec::new(),
            &options,
        )
        .map(|r| r.body_text())
        .map_err(|e| e.to_string())
    } else {
        let url = format!("http://127.0.0.1:{}/{}", cfg.local_port, action);
        dhrust::net::http_client::blocking_request_offthread(
            "GET",
            &url,
            &[("User-Agent", ua.as_str())],
            None,
            Vec::new(),
            timeout,
        )
        .map(|r| r.body_text())
        .map_err(|e| e.to_string())
    }
}

/// 拉取子服务列表：`(名称, 启用, 运行中, 进程Id, 进程名称, 启动时间)`。
#[allow(clippy::type_complexity)]
fn fetch_services(base: &Path) -> Option<Vec<(String, bool, bool, u32, String, String)>> {
    let text = api_get(base, "GetServices", Duration::from_secs(5)).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let services = value["Services"].as_array()?;

    let mut out = Vec::new();
    for item in services {
        out.push((
            item["Name"].as_str().unwrap_or("").to_string(),
            item["Enable"].as_bool().unwrap_or(false),
            item["Running"].as_bool().unwrap_or(false),
            item["ProcessId"].as_u64().unwrap_or(0) as u32,
            item["ProcessName"].as_str().unwrap_or("").to_string(),
            item["StartTime"].as_str().unwrap_or("").to_string(),
        ));
    }
    Some(out)
}

/// 探测代理是否运行中（本地控制接口可达）。
///
/// 代理可能以服务方式或前台模拟运行方式在跑，仅查服务状态无法覆盖后者，
/// 因此以控制接口探测为准；短超时（500ms）避免菜单卡顿（本机回环上无监听会即时失败）。
fn probe_agent_alive(base: &Path) -> bool {
    api_get(base, "Ping", Duration::from_millis(500)).is_ok()
}

/// 代理未运行时的提示。
fn print_agent_not_running() {
    println!("无法连接星尘代理（本地控制接口未响应）。");
    println!("提示：先执行 -install 安装并启动服务，或使用 -run 在前台运行。");
}

/// 保存 `-server` / `-project` 参数（脚本兼容；当前版本暂不对接服务端）。
fn save_server_args(base: &Path, args: &[String]) {
    let mut server: Option<String> = None;
    let mut project: Option<String> = None;

    for i in 0..args.len() {
        let a = args[i].trim();
        if a.eq_ignore_ascii_case("-server") && i + 1 < args.len() {
            server = Some(args[i + 1].trim().to_string());
        } else if a.eq_ignore_ascii_case("-project") && i + 1 < args.len() {
            project = Some(args[i + 1].trim().to_string());
        }
    }

    if server.is_none() && project.is_none() {
        return;
    }

    let mut cfg = AgentConfig::load(base);
    let mut changed = false;

    if let Some(s) = server
        && !s.is_empty() && cfg.server != s {
            cfg.server = s;
            changed = true;
            println!("服务端地址已保存：{}（当前版本暂不对接）", cfg.server);
        }
    if let Some(p) = project
        && !p.is_empty() && cfg.project != p {
            cfg.project = p;
            changed = true;
        }

    if changed {
        let _ = cfg.save(base);
    }
}

/// 是否管理员（仅 Windows 展示用）。
#[cfg(windows)]
fn is_elevated() -> bool {
    std::process::Command::new("net")
        .arg("session")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 生成在线插件源签名密钥对（Ed25519）。
/// 用法：`pek-ragent -PluginStoreKeygen [输出目录]` → 写出 `plugin-store.key`（私钥 hex，离线保管）
/// 与 `plugin-store.pub`（公钥 hex，填入面板「配置」→ 插件源公钥）。
fn cmd_plugin_keygen(args: &[String]) -> i32 {
    let dir_arg = args
        .iter()
        .skip(1)
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && !s.starts_with('-'));
    let dir = dir_arg
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let seed_hex = dhrust::plugin::generate_signing_key();
    let key = match dhrust::plugin::signing_key_from_hex(&seed_hex) {
        Ok(k) => k,
        Err(e) => {
            println!("生成密钥失败：{e}");
            return 1;
        }
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        println!("创建目录失败：{e}");
        return 1;
    }
    let key_path = dir.join("plugin-store.key");
    let pub_path = dir.join("plugin-store.pub");
    if let Err(e) = std::fs::write(&key_path, &seed_hex) {
        println!("写入私钥失败：{e}");
        return 1;
    }
    if let Err(e) = std::fs::write(&pub_path, dhrust::plugin::pubkey_hex(&key)) {
        println!("写入公钥失败：{e}");
        return 1;
    }
    println!("已生成 Ed25519 密钥对：");
    println!("  私钥（离线保管，切勿上传）：{}", key_path.display());
    println!("  公钥（填入面板「配置」→ 插件源公钥）：{}", pub_path.display());
    println!("发布插件：pek-ragent -PluginStorePublish <插件源目录> <插件.zip> --base-url https://xxx/ [--key 私钥文件]");
    0
}

/// 解析发布类命令参数：位置参数 + `--base-url` / `--key`（支持 `=` 形式）。
fn parse_store_args(args: &[String]) -> Result<(Vec<String>, String, String), String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut base_url = String::new();
    let mut key = String::new();
    let mut it = args.iter().skip(1).map(|s| s.trim()).filter(|s| !s.is_empty());
    while let Some(a) = it.next() {
        if a == "--base-url" {
            base_url = it.next().ok_or("--base-url 缺少参数值")?.to_string();
        } else if a == "--key" {
            key = it.next().ok_or("--key 缺少参数值")?.to_string();
        } else if let Some(v) = a.strip_prefix("--base-url=") {
            base_url = v.to_string();
        } else if let Some(v) = a.strip_prefix("--key=") {
            key = v.to_string();
        } else if a.starts_with("--") {
            return Err(format!("未知参数：{a}"));
        } else {
            positionals.push(a.to_string());
        }
    }
    Ok((positionals, base_url, key))
}

/// 发布插件到插件源目录（一步完成：校验/算哈希/更新目录/签名）。
/// 用法：`pek-ragent -PluginStorePublish <插件源目录> <插件.zip> [--base-url https://xxx/] [--key 私钥文件]`
fn cmd_plugin_publish(args: &[String]) -> i32 {
    let (positionals, base_url, key) = match parse_store_args(args) {
        Ok(v) => v,
        Err(e) => {
            println!("{e}");
            return 2;
        }
    };
    let (Some(store), Some(zip)) = (positionals.first(), positionals.get(1)) else {
        println!("用法：pek-ragent -PluginStorePublish <插件源目录> <插件.zip> [--base-url https://xxx/] [--key 私钥文件（默认 plugin-store.key）]");
        return 2;
    };
    let key = if key.is_empty() { "plugin-store.key".to_string() } else { key };
    match crate::plugins::publish_to_store(Path::new(store), Path::new(zip), &base_url, Path::new(&key)) {
        Ok(info) => {
            let ver = if info.version.is_empty() {
                "（无版本号）".to_string()
            } else {
                format!("v{}", info.version)
            };
            println!("发布完成：{} {}", info.id, ver);
            println!("  包文件：{}（SHA-256 {}）", info.file_name, info.sha256);
            println!("  下载地址：{}", info.url);
            println!("  目录与签名已更新：{}", Path::new(store).join("catalog.json").display());
            println!("把整个插件源目录同步到 HTTPS 静态空间即可发布（catalog.json + .sig + 插件包）。");
            0
        }
        Err(e) => {
            println!("发布失败：{e}");
            1
        }
    }
}

/// 从插件源目录移除插件并重新签名。
/// 用法：`pek-ragent -PluginStoreRemove <插件源目录> <插件id> [--key 私钥文件]`
fn cmd_plugin_remove(args: &[String]) -> i32 {
    let (positionals, _base_url, key) = match parse_store_args(args) {
        Ok(v) => v,
        Err(e) => {
            println!("{e}");
            return 2;
        }
    };
    let (Some(store), Some(id)) = (positionals.first(), positionals.get(1)) else {
        println!("用法：pek-ragent -PluginStoreRemove <插件源目录> <插件id> [--key 私钥文件（默认 plugin-store.key）]");
        return 2;
    };
    let key = if key.is_empty() { "plugin-store.key".to_string() } else { key };
    match crate::plugins::remove_from_store(Path::new(store), id, Path::new(&key)) {
        Ok(()) => {
            println!("已从插件源移除：{id}（目录与签名已更新，同步到 HTTPS 静态空间后生效）");
            0
        }
        Err(e) => {
            println!("移除失败：{e}");
            1
        }
    }
}

/// 对插件源目录（catalog.json）签名，产出 `catalog.json.sig`（base64，与目录文件同目录发布）。
fn cmd_plugin_sign(args: &[String]) -> i32 {
    let files: Vec<&str> = args
        .iter()
        .skip(1)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .collect();
    let Some(catalog_arg) = files.first() else {
        println!("用法：pek-ragent -PluginStoreSign <catalog.json> [私钥文件（默认 plugin-store.key）]");
        return 2;
    };
    let catalog = PathBuf::from(catalog_arg);
    let key_path = files
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("plugin-store.key"));
    match crate::plugins::sign_catalog_file(&catalog, &key_path) {
        Ok(()) => {
            println!("签名完成：{}.sig", catalog.display());
            println!("把 catalog.json 与 catalog.json.sig 一起发布到插件源目录即可（面板配置公钥后强制验签）。");
            0
        }
        Err(e) => {
            println!("{e}");
            1
        }
    }
}

/// 帮助文本。
fn print_help() {
    println!(
        r#"Pek.RAgent —— 星尘代理（StarAgent 的 Rust 实现）v{version}

用法：
  pek-ragent                        进入控制台菜单（推荐）
  pek-ragent -install [-server URL] 安装并启动系统服务
  pek-ragent -i                     仅安装系统服务
  pek-ragent -reinstall             重新安装（卸载后重装并启动）
  pek-ragent -uninstall             停止并卸载系统服务
  pek-ragent -u                     仅卸载系统服务
  pek-ragent -start | -stop | -restart
                                    启动 / 停止 / 重启系统服务
  pek-ragent -status                查看服务状态
  pek-ragent -run                   前台运行（模拟运行；回车或 Ctrl+C 退出）
  pek-ragent -s                     以服务方式运行（由系统服务管理器调用）

子服务（应用）管理：
  pek-ragent -ListServices          查看子服务列表
  pek-ragent -StartService <名称>   启动子服务
  pek-ragent -StopService <名称>    停止子服务（同时禁用，防止自动拉起）
  pek-ragent -RestartService <名称> 重启子服务
  pek-ragent -AddService <名称> <程序路径> [目录] [参数]
  pek-ragent -AppInstall <目录> [名称] [program=相对路径]  从目录安装子服务（识别主程序，影子模式）
                                    注册子服务并启用（安装脚本用；星尘在跑则立即拉起）

一次性拉起 zip（影子目录，不纳入守护）：
  pek-ragent app.zip urls=http://*:8080
  pek-ragent app.zip -name myapp -shadow /data/shadow

程序升级：
  pek-ragent -update <文件路径>      用新版本文件升级并重启服务（推荐）
  （也可将新版本文件直接放入程序目录的 Update 子目录，自动热检测升级；
     Web 面板登录后可在"程序升级"卡片直接上传，无需任何文件名约定）
  （-selftest / -ensure-running 为升级管线内部命令，由程序自动调用）

其它：
  pek-ragent -ShowMachineInfo       显示本机信息
  pek-ragent -PluginStoreKeygen [目录]
                                    生成在线插件源签名密钥对（plugin-store.key/.pub）
  pek-ragent -PluginStorePublish <插件源目录> <插件.zip> [--base-url https://xxx/] [--key 私钥]
                                    发布插件：校验/算哈希/更新目录/签名一步完成
  pek-ragent -PluginStoreRemove <插件源目录> <插件id> [--key 私钥]
                                    从插件源移除插件并重新签名
  pek-ragent -PluginStoreSign <catalog.json> [私钥文件]
                                    仅对目录签名（手动维护目录时使用）
IP 库镜像（/ipdb；供本机 Pek.ZIP 等程序免凭据取数据）：
  pek-ragent -IpdbStatus            查看镜像开关/源/授权 installId/缓存清单与最近告警
  pek-ragent -IpdbRefresh           立即刷新一次（无面板的无头服务器用；需先开 IpdbMirrorEnabled）
  pek-ragent -NetDiag [url]         链路自检：DNS / TCP / HTTPS 逐段耗时与结论
                                    （**在目标节点本机跑**；不给 url 时用配置的 AutoUpgradeUrl）
  pek-ragent -help                  显示本帮助
配置文件：Config/StarAgent.config（XML，与 C# StarAgent 同格式互通）
本地控制接口：http://127.0.0.1:5501（默认端口；RestartService / StartService / StopService 等，兼容 DHDeploy）
"#,
        version = env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_service_keeps_empty_last_arg() {
        // 4 个参数，最后一个为空串 = 显式清空启动参数（必须保留，不能当"没给"）
        let args: Vec<String> = ["-AddService", "App", "/opt/app/app", "/opt/app", ""]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let p = collect_add_service_params(&args);
        assert_eq!(p.len(), 4, "空串参数不能被丢弃：{p:?}");
        assert_eq!(p[0], "App");
        assert_eq!(p[3], "");

        // 只给 3 个参数：第 4 个不存在（保留旧值语义）
        let args: Vec<String> = ["-AddService", "App", "/opt/app/app", "/opt/app"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let p = collect_add_service_params(&args);
        assert_eq!(p.len(), 3);

        // 命令词之前的空串照旧忽略
        let args: Vec<String> = ["", "-addservice", "App", "/opt/app/app"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let p = collect_add_service_params(&args);
        assert_eq!(p, vec!["App", "/opt/app/app"]);
    }

    #[test]
    fn add_service_refuses_same_name_in_other_dir() {
        // 子服务按名称唯一：同名但工作目录不同必须拒绝（否则 A 项目的服务会被改成 B 的目录）
        let base = Path::new("/opt/star");
        let mut cfg = AgentConfig::default();
        assert!(cfg.upsert_app(
            "HlktechIotMqtt",
            "/opt/a/bin/hlktech-iot-mqtt",
            Some("/opt/a/node1"),
            None
        ));

        // 同名、别的目录 → 拒绝（并给出已有的那个目录）
        let other = conflicting_service_dir(&cfg, base, "hlktechiotmqtt", Some("/opt/b/node1"));
        assert_eq!(
            other.as_deref().map(|s| s.replace('\\', "/")),
            Some("/opt/a/node1".to_string()),
            "应拒绝并回显已有目录"
        );
        // 同名、同一目录（重装 / 升级）→ 放行
        assert!(
            conflicting_service_dir(&cfg, base, "HlktechIotMqtt", Some("/opt/a/node1")).is_none(),
            "同目录重装不能拦"
        );
        // 尾斜杠 / 相对写法等价 → 放行
        assert!(
            conflicting_service_dir(&cfg, base, "HlktechIotMqtt", Some("/opt/a/node1/")).is_none(),
            "尾斜杠不该被当成不同目录"
        );
        // 不同名称 → 放行
        assert!(conflicting_service_dir(&cfg, base, "HlktechIotMqttB", Some("/opt/b/node1")).is_none());
        // 本次没给目录（沿用旧目录语义）→ 放行
        assert!(conflicting_service_dir(&cfg, base, "HlktechIotMqtt", None).is_none());
    }

    #[test]
    fn ensure_running_skips_other_or_missing_service() {
        // 服务未安装（或指向其他程序）时应快速返回，不进入等待循环
        let dir = std::env::temp_dir().join(format!(
            "ragent-ensure-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let code = cmd_ensure_running(&dir);

        assert_eq!(code, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
