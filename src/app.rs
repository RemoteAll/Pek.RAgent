//! 应用运行时：单个应用的启动、停止、守护检查（退出检测/内存限制/文件变动）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use crate::config::{AgentConfig, AppConfig};
use crate::deploy::{self, PrepareContext};
use crate::sys::{self, Handle, SpawnRequest};
use crate::util;

/// 连续健康检查失败多少次判定为「假死」并重启。
const HEALTH_FAIL_LIMIT: u32 = 3;

/// 探活间隔：守护循环 1 秒一跳，但真正探活最多这么一次。
///
/// 探活需要发 HTTP/TCP 请求（Linux 自动发现端口还要读 `/proc`），
/// 每秒一次会把自己变成资源消耗源：10 秒一次 → 假死判定 30 秒内完成，
/// 开销降到原来的 1/10。
const HEALTH_INTERVAL: Duration = Duration::from_secs(10);

/// 应用状态快照。
#[derive(Clone, Debug)]
pub struct AppStatus {
    /// 是否运行中
    pub running: bool,
    /// 进程号
    pub pid: u32,
    /// 进程名
    pub process_name: String,
    /// 开始时间文本
    pub start_time: String,
    /// 连续健康检查失败次数（0 = 正常；未配置 HealthCheck 时恒 0）
    pub health_fails: u32,
    /// 最近一次健康检查失败原因（成功时清空）
    pub health_error: Option<String>,
    /// 最近一次健康检查通过时间（Unix 秒；0 = 未知）
    pub health_ok_at: i64,
    /// 最近一次应用心跳（Unix 秒；0 = 从未上报）
    pub last_heartbeat: i64,
}

/// 检查结果。
#[derive(Clone, Debug, Default)]
pub struct CheckOutcome {
    /// 是否需要持久化配置（任务模式自动禁用）
    pub changed: bool,
}

/// 启动结果。
#[derive(Clone, Debug, Default)]
pub struct StartResult {
    /// 本次是否成功启动（或接管）
    pub started: bool,
    /// 是否任务模式（运行一次后自动禁用，需要持久化）
    pub task: bool,
}

/// 应用运行时内部状态。
struct AppState {
    cfg: AppConfig,
    handle: Option<Handle>,
    pid: u32,
    process_name: String,
    start_time: Option<SystemTime>,
    /// 期望运行（托管模式亦为 true）
    running: bool,
    /// 托管（仅解压，外部宿主运行）
    hosted: bool,
    error_count: i32,
    fail_limit_logged: bool,
    next_start: Option<Instant>,
    work_dir: PathBuf,
    shadow: Option<PathBuf>,
    /// ReloadOnChange：文件变动快照（路径 → 最后修改秒）
    files: HashMap<PathBuf, u64>,
    files_primed: bool,
    reload_ready: Option<Instant>,
    /// 连续健康检查失败次数（假死判定）
    health_fails: u32,
    /// 最近一次健康检查失败原因
    health_error: Option<String>,
    /// 最近一次健康检查通过时间（Unix 秒）
    health_ok_at: i64,
    /// 文件活性探针：上次观测到的 (修改时间秒, 大小) 与最后变化时刻
    activity: Option<(u64, u64, i64)>,
    /// 主动心跳：最后一次上报时间（Unix 秒；0 = 尚未上报）
    last_heartbeat: i64,
    /// 上次真正探活的时刻（节流用：守护循环 1 秒一跳，探活最多 [`HEALTH_INTERVAL`] 一次）
    health_at: Option<Instant>,
}

/// 应用运行时。
pub struct AppRuntime {
    /// 应用名
    pub name: String,
    base: PathBuf,
    state: Mutex<AppState>,
}

impl AppRuntime {
    /// 实例化。
    pub fn new(base: &Path, cfg: AppConfig) -> AppRuntime {
        AppRuntime {
            name: cfg.name.clone(),
            base: base.to_path_buf(),
            state: Mutex::new(AppState {
                cfg,
                handle: None,
                pid: 0,
                process_name: String::new(),
                start_time: None,
                running: false,
                hosted: false,
                error_count: 0,
                fail_limit_logged: false,
                next_start: None,
                work_dir: PathBuf::new(),
                shadow: None,
                files: HashMap::new(),
                files_primed: false,
                reload_ready: None,
                health_fails: 0,
                health_error: None,
                health_ok_at: 0,
                activity: None,
                last_heartbeat: 0,
                health_at: None,
            }),
        }
    }

    /// 更新配置（用于配置热更新）。
    pub fn set_cfg(&self, cfg: AppConfig) {
        let mut st = self.state.lock().unwrap();
        if serde_json::to_string(&st.cfg).unwrap_or_default()
            != serde_json::to_string(&cfg).unwrap_or_default()
        {
            st.cfg = cfg;
            st.error_count = 0;
            st.fail_limit_logged = false;
            st.next_start = None;
        }
    }

    /// 配置克隆。
    pub fn cfg(&self) -> AppConfig {
        self.state.lock().unwrap().cfg.clone()
    }

    /// 状态快照。
    pub fn status(&self) -> AppStatus {
        let st = self.state.lock().unwrap();
        if !st.running {
            return AppStatus {
                running: false,
                pid: 0,
                process_name: String::new(),
                start_time: String::new(),
                health_fails: 0,
                health_error: None,
                health_ok_at: 0,
                last_heartbeat: 0,
            };
        }

        AppStatus {
            running: true,
            pid: st.pid,
            process_name: st.process_name.clone(),
            start_time: st
                .start_time
                .map(|t| {
                    let dt: chrono::DateTime<chrono::Local> = t.into();
                    dt.format("%Y-%m-%d %H:%M:%S").to_string()
                })
                .unwrap_or_default(),
            health_fails: st.health_fails,
            health_error: st.health_error.clone(),
            health_ok_at: st.health_ok_at,
            last_heartbeat: st.last_heartbeat,
        }
    }

    /// 接管已存在的进程（代理重启后继续守护，避免拉起重复实例）。
    pub fn adopt(&self, pid: u32, process_name: String) {
        let mut st = self.state.lock().unwrap();
        st.handle = Some(Handle::Adopted(pid));
        st.pid = pid;
        st.process_name = process_name;
        st.start_time = Some(SystemTime::now());
        st.running = true;
        st.hosted = false;
        st.error_count = 0;
        st.next_start = None;
        st.health_fails = 0;
        st.health_error = None;
        st.health_ok_at = 0;
        st.activity = None;
        st.last_heartbeat = 0;
        st.health_at = None;
        // 接管不经过 start()，需在此补算工作目录（文件变动监视/停止清理等依赖它；缺失会静默跳过）
        let wd = crate::deploy::work_dir(&self.base, &st.cfg);
        st.work_dir = wd;
        util::log_format(
            "接管已存在进程：应用[{}] PID={}",
            &[&self.name, &pid.to_string()],
        );
    }

    /// 启动应用。Ok(started/task) 表示启动结果；Ok(false) 表示已在运行；Err 表示失败（已记录退避）。
    pub fn start(&self, global: &AgentConfig) -> Result<StartResult, String> {
        let mut st = self.state.lock().unwrap();
        if st.running {
            return Ok(StartResult::default());
        }

        let cfg = st.cfg.clone();
        if cfg.name.trim().is_empty() {
            return Err("应用名称为空".to_string());
        }

        let retry = st.error_count > 0;
        let ctx = PrepareContext {
            base: &self.base,
            global,
            retry,
            shadow_override: None,
        };

        let prepared = match deploy::prepare(&ctx, &cfg) {
            Ok(p) => p,
            Err(e) => {
                self.record_failure(&mut st, global);
                return Err(e);
            }
        };

        st.work_dir = prepared.work_dir.clone();
        st.shadow = prepared.shadow.clone();

        util::log_format(
            "部署模式：{} RunFile={}",
            &[
                prepared.mode.as_str(),
                &prepared
                    .run_file
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            ],
        );

        // 托管模式：仅解压，外部宿主运行
        if prepared.hosted {
            st.running = true;
            st.hosted = true;
            st.pid = 0;
            st.start_time = Some(SystemTime::now());
            util::log_format("应用[{}]已托管，外部宿主运行", &[&self.name]);
            return Ok(StartResult {
                started: true,
                task: false,
            });
        }

        // 启动前防重复：影子目录共用一个可执行文件，代理重启/旧版本遗留时可能已有
        // 同路径进程在跑（它占着监听端口，新实例会因绑定失败退出，形成重启循环）。
        // 发现后直接接管其中一个，并清理多余实例；任务模式不接管（允许一次性并发）。
        if !prepared.task
            && let Some(run_file) = prepared.run_file.as_deref() {
                let shadow_base = prepared.shadow.as_deref().and_then(|p| p.parent());
                let mut found = existing_instances(run_file, &self.name, shadow_base);
                if !found.is_empty() {
                    // 优先保留已有监听端口的实例，其次保留最早启动的（通常是旧的服务实例）。
                    found.sort_by(|a, b| {
                        b.ports
                            .len()
                            .cmp(&a.ports.len())
                            .then(a.start_time.cmp(&b.start_time))
                    });
                    let keep = found.remove(0);
                    for extra in &found {
                        util::log_format(
                            "应用[{}]发现重复实例 PID={}，停止以只保留一个实例",
                            &[&self.name, &extra.pid.to_string()],
                        );
                        let _ = sys::stop_process(extra.pid, 3_000);
                    }
                    util::log_format(
                        "应用[{}]启动前发现已运行实例 PID={} 进程={}，直接接管（不再重复启动）",
                        &[&self.name, &keep.pid.to_string(), &keep.name],
                    );
                    drop(st);
                    self.adopt(keep.pid, keep.name);
                    return Ok(StartResult {
                        started: true,
                        task: false,
                    });
                }
            }

        // **始终**把子进程的 stdout/stderr 落到该子服务自己的
        // `{工作目录}/Log/app-<名称>.log`。
        // 原先只有 `Debug=true` 才捕获，其余情况 `Stdio::null()` —— 一旦子进程
        // 「spawn 成功但立刻退出」或「写不出自己的日志目录」，它自己打的告警会**全部丢失**，
        // 现场只能看到星尘这条「启动成功 PID=…」，无从判断（2026-12-04 现场）。
        //
        // 2026-12-07 调整落点：原来写 `{星尘 base}/Log`，等于把**所有子服务**的输出都堆进
        // 星尘自己的目录，长期越滚越大，且与子服务自己写的 `Log/日期.log` 分处两地
        // （用户口径：「日志不该进 RAgent 目录中，要不然那个目录的日志会变得越来越大。
        // 再怎么样都得是进自己规范的默认项目目录下 Log 目录」）。
        // 工作目录不可用（尚未创建 / 无写权限，如只读挂载或影子目录被清理）时**回退**到
        // 星尘 Log —— 有日志总比丢日志好，回退时星尘日志里仍能看到输出去哪儿了。
        // 输出量很小（启动期几行），`dhrust::sys::process::spawn` 内置 8 MiB 轮转。
        let (log_dir, fell_back) = console_log_dir(&self.base, &prepared.work_dir);
        if fell_back {
            util::log_format(
                "应用[{}] 工作目录 Log 不可用（{}），子进程输出回退到星尘 Log",
                &[
                    &self.name,
                    &prepared.work_dir.join("Log").display().to_string(),
                ],
            );
        }
        let log_file = Some(log_dir.join(format!("app-{}.log", cfg.name)));
        let _ = (cfg.debug, global.debug);

        let req = SpawnRequest {
            program: &prepared.program,
            args: &prepared.args,
            cwd: &prepared.work_dir,
            envs: &prepared.envs,
            log_file: log_file.as_deref(),
            detached: false,
        };

        let child = match sys::spawn(&req) {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("启动进程失败 {}：{}", prepared.program, e);
                self.record_failure(&mut st, global);
                return Err(msg);
            }
        };

        let pid = child.id();
        let process_name = sys::process_name(pid).unwrap_or_else(|| prepared.program.clone());
        let retry_text = if retry { "true" } else { "false" };
        let error_count_text = st.error_count.to_string();
        util::log_format(
            "启动成功：应用[{}] PID={} 进程={} 工作目录={} retry={} errorCount={}",
            &[
                &self.name,
                &pid.to_string(),
                &process_name,
                &prepared.work_dir.display().to_string(),
                retry_text,
                &error_count_text,
            ],
        );
        if let Some(shadow) = &prepared.shadow {
            util::log_format("影子目录：{}", &[&shadow.display().to_string()]);
        }

        st.handle = Some(Handle::Owned(child));
        st.pid = pid;
        st.process_name = process_name;
        st.start_time = Some(SystemTime::now());
        st.running = true;
        st.hosted = false;
        st.error_count = 0;
        st.fail_limit_logged = false;
        st.next_start = None;
        st.files.clear();
        st.files_primed = false;
        st.health_fails = 0;
        st.health_error = None;
        st.health_ok_at = 0;
        st.activity = None;
        st.last_heartbeat = 0;
        st.health_at = None;

        // OOM 分值（仅 Linux）
        if cfg.oom_score_adjust != 0 {
            sys::set_oom_score_adjust(pid, cfg.oom_score_adjust);
        }

        // 任务模式：运行一次，运行完成后不再守护（自动禁用由管理器持久化）
        let is_task = prepared.task;
        if is_task {
            util::log_format("任务模式，运行一次：应用[{}]", &[&self.name]);
            st.running = false;
            st.cfg.enable = false;
            return Ok(StartResult {
                started: true,
                task: true,
            });
        }

        // 健康检查（失败只记日志，与 C# 行为一致）
        if let Some(hc) = cfg.health_check.as_deref()
            && !hc.trim().is_empty() {
                let wait = global.start_wait;
                drop(st);
                std::thread::sleep(Duration::from_millis(wait));

                if !sys::is_alive(pid) {
                    util::log_format("健康检查失败：进程已退出（应用[{}]）", &[&self.name]);
                    let mut st = self.state.lock().unwrap();
                    st.running = false;
                    if let Some(Handle::Owned(mut c)) = st.handle.take() {
                        let _ = c.try_wait();
                    }
                    self.record_failure(&mut st, global);
                    return Err("启动后进程退出".to_string());
                }

                util::log_format("执行健康检查 {}", &[hc]);
                match health_check(hc) {
                    Ok(()) => util::log_format("健康检查通过（应用[{}]）", &[&self.name]),
                    Err(e) => util::log_format("健康检查失败（仅记录）：{}", &[&e]),
                }
            }

        Ok(StartResult {
            started: true,
            task: false,
        })
    }

    /// 记录一次失败并安排退避重试。
    fn record_failure(&self, st: &mut AppState, global: &AgentConfig) {
        st.running = false;
        st.error_count += 1;
        let delay = global.delay.max(1_000);
        st.next_start = Some(Instant::now() + Duration::from_millis(delay));
        util::log_format(
            "应用[{}]记录失败：errorCount={}，退避 {}ms，守卫周期 {}ms",
            &[
                &self.name,
                &st.error_count.to_string(),
                &delay.to_string(),
                &global.guard_period.to_string(),
            ],
        );
        if st.error_count >= global.max_fails && !st.fail_limit_logged {
            st.fail_limit_logged = true;
            util::log_format(
                "应用[{}]累计错误次数达到最大值 {}，不再自动尝试启动",
                &[&self.name, &global.max_fails.to_string()],
            );
        }
    }

    /// 停止应用（优雅 → 强制）。返回是否已退出。
    pub fn stop(&self, reason: &str) -> bool {
        let (pid, handle, work_dir, was_running, hosted, process_name) = {
            let mut st = self.state.lock().unwrap();
            let was_running = st.running;
            st.running = false;
            st.next_start = None;
            st.reload_ready = None;
            let handle = st.handle.take();
            let pid = st.pid;
            let work_dir = st.work_dir.clone();
            let hosted = st.hosted;
            let process_name = st.process_name.clone();
            st.hosted = false;
            (pid, handle, work_dir, was_running, hosted, process_name)
        };

        if !was_running && handle.is_none() {
            return true;
        }

        if hosted || (pid == 0 && handle.is_none()) {
            util::log_format("应用[{}]停止（托管模式无进程），原因：{}", &[&self.name, reason]);
            return true;
        }

        // 防呆：配置/状态错误把代理自身当成子服务时，绝不能停止自己
        if pid == std::process::id() {
            util::log_error(&format!(
                "应用[{}]停止被拒绝：PID={pid} 是星尘代理自身（请检查子服务配置）",
                self.name
            ));
            return false;
        }

        // PID 复用保护：记录的是 A 进程，但 PID 已被系统复用给 B 进程时，绝不能对 B 发信号。
        // （停止失败后旧状态可能残留；重启后 PID 复用尤其常见）
        if handle.is_none() && pid > 0 && !process_name.is_empty()
            && let Some(actual) = sys::process_name(pid)
            && !actual.eq_ignore_ascii_case(&process_name)
        {
            util::log_error(&format!(
                "应用[{}]停止：PID={pid} 已被复用为 {actual}（原进程 {process_name} 已退出），不再发送信号；按已停止处理",
                self.name
            ));
            let mut st = self.state.lock().unwrap();
            st.pid = 0;
            st.running = false;
            st.handle = None;
            return true;
        }

        util::log_format(
            "停止应用[{}] PID={}，原因：{}",
            &[&self.name, &pid.to_string(), reason],
        );

        // 僵尸进程只能由父进程 waitpid 回收；RAgent 重启后可能丢失 Child 句柄但仍是父进程。
        if handle.is_none() && pid > 0 && !sys::is_alive(pid) {
            let reaped = sys::reap_child(pid);
            if reaped {
                util::log_info(&format!(
                    "应用[{}]已退出，已回收僵尸进程 PID={pid}",
                    self.name
                ));
            }
        }

        // systemd 托管的应用：直接 kill PID 会被 systemd 立刻拉起，永远停不掉。
        // 仅当目标进程属于**另一个** systemd 单元时才走 systemctl stop；
        // 与代理同单元（普通子进程继承 cgroup）时仍按 PID 停止，绝不能停掉 StarAgentRust 自己。
        #[cfg(not(target_os = "linux"))]
        let systemd_result: Option<bool> = None;
        #[cfg(target_os = "linux")]
        let mut systemd_result: Option<bool> = None;
        #[cfg(target_os = "linux")]
        if handle.is_none() && pid > 0
            && let Some(unit) = systemd_unit_of(pid)
            && current_systemd_unit().as_deref() != Some(unit.as_str())
        {
            util::log_info(&format!(
                "应用[{}]由 systemd 单元 {unit} 托管，改用 systemctl stop（直接 kill 会被 systemd 拉起）",
                self.name
            ));
            let stopped = std::process::Command::new("systemctl")
                .args(["stop", &unit])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while sys::is_alive(pid) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let gone = !sys::is_alive(pid);
            if !(stopped && gone) {
                util::log_error(&format!(
                    "应用[{}]停止 systemd 单元 {unit} 失败（systemctl={stopped}，进程仍存活={}）；请检查 `systemctl status {unit}` 与 journalctl",
                    self.name,
                    !gone
                ));
            }
            systemd_result = Some(stopped && gone);
        }

        // 自有子进程用 Child::try_wait 回收（避免僵尸导致 is_alive 误判）；
        // 接管进程按 pid 停止
        let ok = match systemd_result {
            #[cfg(target_os = "linux")]
            Some(ok) => ok,
            _ => match handle {
                Some(Handle::Owned(mut child)) => {
                    sys::signal_graceful(pid);
                    let mut exited = wait_child(&mut child, 3_000);
                    if !exited {
                        sys::signal_force(pid);
                        exited = wait_child(&mut child, 2_000);
                    }
                    exited
                }
                _ => sys::stop_process(pid, 3_000),
            },
        };

        {
            let mut st = self.state.lock().unwrap();
            st.handle = None;
            if ok {
                st.pid = 0;
            } else {
                // 停止失败必须保留 PID（否则面板/菜单再也无法定位并重试）
                st.pid = pid;
                st.running = sys::is_alive(pid);
            }
        }

        // 停稳后清理占用期产生的临时文件（*.del 等）
        if !work_dir.as_os_str().is_empty() {
            deploy::cleanup_temp_files(&work_dir, false);
        }

        if ok {
            util::log_format("应用[{}]已退出", &[&self.name]);
        } else {
            let actual = sys::process_name(pid).unwrap_or_else(|| "?".to_string());
            util::log_error(&format!(
                "应用[{}]停止超时：PID={pid} 仍在运行（进程名={actual}，原进程名={process_name}）；已保留 PID 供重试，必要时请手动 kill -9 {pid}",
                self.name
            ));
        }

        ok
    }

    /// 周期性健康检查（假死自愈）。
    ///
    /// 进程「活着」不等于「能干活」：死锁、阻塞线程池耗尽、内部锁中毒等情况下进程仍在，
    /// 但请求一律无响应（面板此前只判 PID 存在，于是显示「运行中」而实际已假死）。
    ///
    /// - **显式配置** `HealthCheck` → 按配置探活（`http(s)://` 最准；`tcp://` 只能查端口）；
    /// - **未配置** → 自动发现该应用（含子进程树）的 TCP 监听口并探活，无需任何配置；
    /// - `HealthCheck=off|none` → 显式关闭探活；
    /// - 无监听端口的应用（纯计算/批处理）不做假死判定；
    /// - 启动后 `max(StartWait, 5s)` 宽限期内不判定（刚拉起可能尚未就绪）；
    /// - 连续 [`HEALTH_FAIL_LIMIT`] 次失败 → 视为假死：停止并安排重启（走全局 `Delay` 退避）。
    fn check_health(&self, global: &AgentConfig) {
        let (cfg, pid, started, running) = {
            let st = self.state.lock().unwrap();
            (st.cfg.clone(), st.pid, st.start_time, st.running)
        };
        if !running || pid == 0 {
            return;
        }
        let targets = health_targets(&cfg, pid, global.local_port);
        if targets.is_empty() {
            return;
        }
        // 启动宽限：刚拉起未就绪时不判失败
        let grace = Duration::from_millis(global.start_wait.max(5_000));
        if let Some(started) = started
            && started.elapsed().map(|d| d < grace).unwrap_or(false) {
                return;
            }

        // 探活节流：守护循环 1 秒一跳，探活不需每秒做（HTTP/TCP 请求 + 端口发现都要系统调用），
        // 严格按 [`HEALTH_INTERVAL`] 一次，避免 RAgent 自己成为负担。
        {
            let mut st = self.state.lock().unwrap();
            if let Some(at) = st.health_at
                && at.elapsed() < HEALTH_INTERVAL {
                    return;
                }
            st.health_at = Some(Instant::now());
        }

        let mut last_error = String::new();
        for target in &targets {
            let result = match target {
                HealthTarget::Addr(spec) => health_check(spec),
                HealthTarget::Port(port) => probe_alive(*port),
                HealthTarget::File(path, within) => self.probe_file_activity(path, *within),
                HealthTarget::Heartbeat(within) => self.probe_heartbeat(*within),
            };
            match result {
                Ok(()) => {
                    let mut st = self.state.lock().unwrap();
                    if st.health_fails != 0 || st.health_error.is_some() {
                        util::log_format("应用[{}]健康检查已恢复", &[&self.name]);
                    }
                    st.health_fails = 0;
                    st.health_error = None;
                    st.health_ok_at = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    return;
                }
                Err(e) => last_error = e,
            }
        }

        {
            let fails = {
                let mut st = self.state.lock().unwrap();
                st.health_fails = st.health_fails.saturating_add(1);
                st.health_error = Some(last_error.clone());
                st.health_fails
            };
            util::log_format(
                "应用[{}]健康检查失败（连续 {} 次）：{}",
                &[&self.name, &fails.to_string(), &last_error],
            );
            if fails >= HEALTH_FAIL_LIMIT {
                util::log_format(
                    "应用[{}]连续 {} 次健康检查失败，判定假死，准备重启",
                    &[&self.name, &fails.to_string()],
                );
                self.stop("健康检查失败（假死）");
                let mut st = self.state.lock().unwrap();
                st.health_fails = 0;
                if st.cfg.enable {
                    let delay = global.delay.max(1_000);
                    st.next_start = Some(Instant::now() + Duration::from_millis(delay));
                }
            }
        }
    }

    /// 文件活性探针：窗口内文件（日志/输出/数据库）没有任何变化 → 视为假死。
    ///
    /// 首次观测只建立基线（不判失败），之后以「窗口内是否出现过变化」为准。
    /// 适合「不监听端口、由定时任务/队列驱动」的应用。
    fn probe_file_activity(&self, path: &Path, within: i64) -> Result<(), String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("读取 {} 失败：{e}", path.display()))?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let size = meta.len();
        let now = now_unix();
        let mut st = self.state.lock().unwrap();
        match st.activity {
            Some((prev_m, prev_s, changed_at)) if prev_m == mtime && prev_s == size => {
                if now - changed_at >= within {
                    return Err(format!(
                        "{} 已 {} 秒无变化（疑似假死）",
                        path.display(),
                        now - changed_at
                    ));
                }
            }
            _ => st.activity = Some((mtime, size, now)),
        }
        Ok(())
    }

    /// 主动心跳探针（对齐 DH.NAgent / DH.NStar 的看门狗思路）。
    ///
    /// 应用在窗口内调用 `POST /star/appHeartbeat?name=<应用名>` 即视为存活。
    /// **从未上报过时不做任何判定**（应用本身不支持心跳 → 不探、不误杀）；
    /// 一旦上报过一次，之后超过窗口未上报才判假死并重启。
    fn probe_heartbeat(&self, within: i64) -> Result<(), String> {
        let st = self.state.lock().unwrap();
        let last = st.last_heartbeat;
        if last <= 0 {
            return Ok(());
        }
        let now = now_unix();
        if now - last > within {
            return Err(format!("已 {} 秒未收到心跳", now - last));
        }
        Ok(())
    }

    /// 记录一次应用心跳（`/star/appHeartbeat`）。
    pub fn mark_heartbeat(&self) {
        let mut st = self.state.lock().unwrap();
        st.last_heartbeat = now_unix();
    }

    /// 守护检查（由管理器周期调用）：退出检测、内存限制、文件变动重启。
    pub fn check(&self, global: &AgentConfig) -> CheckOutcome {
        let mut outcome = CheckOutcome::default();

        // 1) 进程退出检测
        let mut just_exited = false;
        {
            let mut st = self.state.lock().unwrap();
            if st.running {
                let pid = st.pid;
                let start_time = st.start_time;
                let error_count = st.error_count;
                if let Some(handle) = st.handle.as_mut() {
                    let handle_kind = match &*handle {
                        Handle::Owned(_) => "Owned",
                        Handle::Adopted(_) => "Adopted",
                    };
                    let exit_status = exit_status_text(handle);
                    if let Some(status) = exit_status {
                        // 诊断日志（2026-10-21）：区分“RAgent 误判退出”和“应用真实退出”。
                        // Owned 直接读取 Child::try_wait 的 ExitStatus；这里额外用独立 PID
                        // 查询复核存活，并输出实际运行时长与退出码（正常 0 / Ctrl+C / 崩溃）。
                        let alive = sys::is_alive(pid);
                        let process = sys::process_name(pid).unwrap_or_else(|| "-".to_string());
                        let run_secs = start_time
                            .and_then(|t| SystemTime::now().duration_since(t).ok())
                            .map(|d| format!("{:.3}", d.as_secs_f64()))
                            .unwrap_or_else(|| "?".to_string());
                        util::log_format(
                            "应用[{}]退出检测：handle={} pid={} is_alive={} process={} 实际运行={}s errorCount={} exit={}",
                            &[
                                &self.name,
                                handle_kind,
                                &pid.to_string(),
                                if alive { "true" } else { "false" },
                                &process,
                                &run_secs,
                                &error_count.to_string(),
                                status.as_str(),
                            ],
                        );
                        just_exited = true;
                        util::log_format(
                            "应用[{}]进程已退出（PID={}）",
                            &[&self.name, &st.pid.to_string()],
                        );
                        st.handle = None;
                        st.pid = 0;
                        st.running = false;
                        if st.cfg.enable {
                            self.record_failure(&mut st, global);
                        }
                    }
                }

                if st.running && st.error_count != 0 {
                    st.error_count = 0;
                    st.fail_limit_logged = false;
                }
            }
        }
        if just_exited {
            let work_dir = self.state.lock().unwrap().work_dir.clone();
            if !work_dir.as_os_str().is_empty() {
                deploy::cleanup_temp_files(&work_dir, false);
            }
        }

        // 2) 内存限制
        let over_memory = {
            let st = self.state.lock().unwrap();
            if st.running && st.pid > 0 && st.cfg.max_memory > 0 {
                sys::memory_mb(st.pid)
                    .map(|mb| mb > st.cfg.max_memory as u64)
                    .unwrap_or(false)
            } else {
                false
            }
        };
        if over_memory {
            let (pid, max) = {
                let st = self.state.lock().unwrap();
                (st.pid, st.cfg.max_memory)
            };
            let mb = sys::memory_mb(pid).unwrap_or_default();
            util::log_format(
                "应用[{}]内存超限 {}MB > {}MB，准备重启",
                &[&self.name, &mb.to_string(), &max.to_string()],
            );
            self.stop("内存超限");

            // stop 会清空重启计划，内存超限需重新安排（与文件变动不同，这里不等待稳定）
            let mut st = self.state.lock().unwrap();
            if st.cfg.enable {
                let delay = global.delay.max(1_000);
                st.next_start = Some(Instant::now() + Duration::from_millis(delay));
            }
        }

        // 2.5) 周期性健康检查（假死自愈：进程活着但不响应时自动重启）
        self.check_health(global);

        // 3) 计划启动（失败退避 / 文件变动重启）
        let should_start = {
            let st = self.state.lock().unwrap();
            !st.running
                && st.cfg.enable
                && !st.hosted
                && st.next_start.map(|t| t <= Instant::now()).unwrap_or(false)
                && st.error_count < global.max_fails
        };
        if should_start {
            match self.start(global) {
                Ok(r) => outcome.changed |= r.task,
                Err(e) => {
                    util::log_error(&format!("应用[{}]启动失败：{}", self.name, e));
                }
            }
        }

        outcome
    }

    /// 文件变动监视（快速周期，默认 5 秒）：变更后停止应用，稳定 `Delay` 毫秒后重启。
    ///
    /// 注意：`stop()` 会清空 `reload_ready`/`next_start`，因此停止动作完成后必须重新写入，
    /// 否则会停留在“已停止且永不重启”的状态（冒烟测试曾实测到该问题）。
    ///
    /// 返回本次是否发生了停止/重启动作（供管理器立即持久化运行状态，见 `monitor_files`）。
    pub fn monitor_reload(&self, global: &AgentConfig) -> bool {
        let reload_action = {
            let mut st = self.state.lock().unwrap();
            let mut action = 0u8; // 0 无，1 停止，2 重启
            if st.cfg.reload_on_change && !st.hosted {
                let work_dir = st.work_dir.clone();
                if !work_dir.as_os_str().is_empty() {
                    let changed = match watch_target(&work_dir, &st.cfg.file_name) {
                        Some(watch) => file_changed(&watch, &mut st.files),
                        None => false,
                    };
                    if !st.files_primed {
                        st.files_primed = true;
                    } else if changed {
                        let delay = global.delay.max(500);
                        if st.running && st.reload_ready.is_none() {
                            action = 1;
                        }
                        st.reload_ready = Some(Instant::now());
                        st.next_start = Some(Instant::now() + Duration::from_millis(delay));
                    } else if let Some(t) = st.reload_ready {
                        let delay = global.delay.max(500);
                        if t.elapsed() >= Duration::from_millis(delay) {
                            st.reload_ready = None;
                            st.next_start = None;
                            if st.cfg.enable {
                                action = 2;
                            }
                        }
                    }
                }
            }
            action
        };

        match reload_action {
            1 => {
                util::log_format("应用[{}]文件发生改变，停止后等待稳定再重启", &[&self.name]);
                self.stop("文件变动");

                // 停止动作已清空计划，重新写入就绪状态
                let mut st = self.state.lock().unwrap();
                if st.cfg.enable {
                    let delay = global.delay.max(500);
                    st.reload_ready = Some(Instant::now());
                    st.next_start = Some(Instant::now() + Duration::from_millis(delay));
                }
            }
            2 => {
                util::log_format("应用[{}]文件已稳定，重新启动", &[&self.name]);
                if let Err(e) = self.start(global) {
                    util::log_error(&format!("应用[{}]重启失败：{}", self.name, e));
                }
            }
            _ => {}
        }

        reload_action != 0
    }
}

/// 扫描系统进程，找出可执行文件路径与 `run_file` 相同的存活实例。
///
/// 影子模式共用同一路径；若上一任代理/旧版本遗留下的进程仍在跑，它就是监听端口的
/// 真正持有者。此时必须接管它，否则新实例会绑定失败并退出，形成循环。
fn existing_instances(
    run_file: &Path,
    app_name: &str,
    shadow_base: Option<&Path>,
) -> Vec<sys::ProcItem> {
    let target = std::fs::canonicalize(run_file).unwrap_or_else(|_| run_file.to_path_buf());
    let self_pid = std::process::id();
    let prefix = format!("{app_name}-");
    sys::top_processes(usize::MAX, true)
        .into_iter()
        .filter(|p| {
            p.pid != 0
                && p.pid != self_pid
                && (same_exe(&p.exe, &target)
                    || is_shadow_exe(&p.exe, shadow_base, &prefix))
        })
        .collect()
}

/// 是否为同一应用的影子目录进程（覆盖旧 MD5 影子路径，例如版本升级后遗留的租户）。
fn is_shadow_exe(proc_exe: &str, shadow_base: Option<&Path>, prefix: &str) -> bool {
    let Some(base) = shadow_base else {
        return false;
    };
    if proc_exe.trim().is_empty() {
        return false;
    }
    let path = std::fs::canonicalize(proc_exe).unwrap_or_else(|_| PathBuf::from(proc_exe));
    let base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
    // audit-allow: R4 —— 本文件是星尘影子目录的识别/还原实现处（不是把 shadow/ 当数据目录）。
    // shadow/{app}-{hash}/{exe}：父目录名以 "{app}-" 开头，祖父目录是 shadow 根。
    let Some(app_dir) = path.parent() else {
        return false;
    };
    let Some(parent) = app_dir.parent() else {
        return false;
    };
    let parent_same = {
        #[cfg(windows)]
        {
            parent
                .to_string_lossy()
                .eq_ignore_ascii_case(&base.to_string_lossy())
        }
        #[cfg(not(windows))]
        {
            parent == base
        }
    };
    if !parent_same {
        return false;
    }
    app_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase().starts_with(&prefix.to_ascii_lowercase()))
        .unwrap_or(false)
}

/// 可执行文件路径比较（Windows 大小写不敏感；先规范化再比）。
fn same_exe(proc_exe: &str, target: &Path) -> bool {
    if proc_exe.trim().is_empty() {
        return false;
    }
    let proc_path = Path::new(proc_exe);
    let a = std::fs::canonicalize(proc_path).unwrap_or_else(|_| proc_path.to_path_buf());
    let b = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    #[cfg(windows)]
    {
        a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// 退出状态文本（诊断用）：Owned 直接取 `Child::try_wait` 的 `ExitStatus`，
/// Adopted 只有 PID，无法取得退出码。
///
/// 退出码用于区分：0=正常退出、0xC000013A=Ctrl+C/控制台关闭、101=panic、
/// 0xC0000005 等=崩溃；对应 Windows `ExitStatus` 的数值。
fn exit_status_text(handle: &mut Handle) -> Option<String> {
    match handle {
        Handle::Owned(child) => match child.try_wait() {
            Ok(Some(status)) => {
                let code = status
                    .code()
                    .map(|c| format!("{c:#X}"))
                    .unwrap_or_else(|| "无".to_string());
                Some(format!("{status}（code={code}）"))
            }
            Ok(None) => None,
            Err(e) => Some(format!("try_wait 错误：{e}")),
        },
        Handle::Adopted(pid) => {
            if sys::is_alive(*pid) {
                None
            } else {
                Some("已退出（接管 PID，无退出码）".to_string())
            }
        }
    }
}

/// 等待子进程退出（轮询 `try_wait` 并回收）。
fn wait_child(child: &mut std::process::Child, timeout_ms: u64) -> bool {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return true,
        }

        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// 监视目标：配置的程序文件（`FileName`，相对工作目录或绝对路径）。
///
/// 仅监视“程序文件本身”而非整个工作目录——避免子服务写入自身数据
/// （日志/数据库/上传的部署包等）时被误判为程序更新而反复重启；
/// 同时支持无扩展名的 Linux 可执行文件（旧逻辑只认 dll/exe/zip/jar）。
fn watch_target(work_dir: &Path, file_name: &str) -> Option<PathBuf> {
    let name = file_name.trim();
    if name.is_empty() {
        return None;
    }
    let p = Path::new(name);
    let p = if p.is_absolute() {
        p.to_path_buf()
    } else {
        work_dir.join(p)
    };
    if p.is_file() { Some(p) } else { None }
}

/// 单文件“最后修改秒”快照比较（快照表由 `files` 复用，仅一个条目）。
fn file_changed(path: &Path, files: &mut HashMap<PathBuf, u64>) -> bool {
    let secs = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match files.insert(path.to_path_buf(), secs) {
        Some(prev) => prev != secs,
        None => false, // 首次见到的文件仅记录快照，不视为变化
    }
}

/// 健康探针目标。
enum HealthTarget {
    /// 显式地址（http(s):// / tcp:// / host:port）
    Addr(String),
    /// 自动发现的本机监听端口
    Port(u16),
    /// 文件活性：路径 + 判定窗口（秒）
    File(PathBuf, i64),
    /// 主动心跳：判定窗口（秒）
    Heartbeat(i64),
}

/// 默认活性窗口（秒）：文件活性 / 主动心跳多久没动静算异常。
const ACTIVITY_WINDOW_SECS: i64 = 300;

/// 当前 Unix 秒。
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 解析 `?within=秒` 后缀（缺省用默认窗口）。
fn split_within(spec: &str) -> (String, i64) {
    match spec.split_once("?within=") {
        Some((head, tail)) => (
            head.trim().to_string(),
            tail.trim().parse::<i64>().unwrap_or(ACTIVITY_WINDOW_SECS).max(10),
        ),
        None => (spec.trim().to_string(), ACTIVITY_WINDOW_SECS),
    }
}

/// 健康检查目标解析。
///
/// - `off` / `none` → 空（不探活，面板标「未探活」）；
/// - `http(s)://` / `tcp://` / `host:port` → 按配置探活；
/// - `file:<路径>[?within=秒]` → **文件活性**（日志/输出/数据库文件在窗口内有变化即存活），
///   适合「不监听端口、靠定时任务干活」的应用；
/// - `heartbeat[?within=秒]` → **主动心跳**（应用调 `POST /star/appHeartbeat?name=<应用名>`），
///   最精确，需应用配合；
/// - 空 → **自动发现**该进程（含子进程树）的 TCP 监听口（`auto:`，最多 3 个，排除 RAgent 端口）；
/// - 都没有 → 不做假死判定（避免误杀纯计算/常驻型应用）。
fn health_targets(cfg: &AppConfig, pid: u32, exclude_port: u16) -> Vec<HealthTarget> {
    let raw = cfg.health_check.as_deref().unwrap_or("").trim();
    if raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    if raw.eq_ignore_ascii_case("heartbeat") || raw.to_ascii_lowercase().starts_with("heartbeat?") {
        let (_, within) = split_within(raw);
        return vec![HealthTarget::Heartbeat(within)];
    }
    if raw.to_ascii_lowercase().starts_with("file:") {
        let (spec, within) = split_within(raw);
        let path = spec.trim_start_matches("file:").trim();
        if path.is_empty() {
            return Vec::new();
        }
        let path = PathBuf::from(path);
        let path = if path.is_absolute() {
            path
        } else if let Some(dir) = cfg.working_directory.as_deref().filter(|d| !d.trim().is_empty()) {
            PathBuf::from(dir).join(path)
        } else {
            path
        };
        return vec![HealthTarget::File(path, within)];
    }
    if !raw.is_empty() {
        return vec![HealthTarget::Addr(raw.to_string())];
    }
    // 未配置：自动发现监听端口
    let mut ports: Vec<u16> = sys::listen_ports_of(pid)
        .into_iter()
        .filter(|p| *p != exclude_port)
        .collect();
    ports.truncate(3);
    ports.into_iter().map(HealthTarget::Port).collect()
}


/// 宽松探活（自动模式）：TCP 连上后发一个最小 HTTP 请求，**2 秒内收到任何字节或对端关闭**
/// 都算存活（兼容非 HTTP 协议，避免把 gRPC/数据库等误判为死亡）；
/// 连接成功但读超时 → 判定疑似假死（accept 队列在内核里完成握手，进程不处理请求）。
///
/// 超时取 2 秒（守护线程串行，卡太久会拖慢其它应用的调度）。
fn probe_alive(port: u16) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};

    if port == 0 {
        return Err("端口无效".to_string());
    }
    let addr: SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .map_err(|e| format!("地址无效：{e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("连接 {addr} 失败：{e}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
    let mut buf = [0u8; 256];
    match stream.read(&mut buf) {
        Ok(_) => Ok(()),
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
        {
            Err("连接成功但 2 秒内无任何响应（疑似假死）".to_string())
        }
        Err(e) => Err(format!("读取失败：{e}")),
    }
}

/// 健康检查：`http://` 或 `tcp://host:port` / `host:port`。
fn health_check(spec: &str) -> Result<(), String> {
    let spec = spec.trim();

    if spec.starts_with("http://") || spec.starts_with("https://") {
        // 支持 https（dhrust::net::http_client 含 TLS）；非 2xx 亦视为"有响应=存活"（与旧行为一致）。
        // 必须用 offthread 版本：本函数也会在 tokio 连接线程内被调用（HTTP 控制接口
        // /StartService 的启动尾段健康检查），直接 blocking_get_text 会因"运行时内
        // block_on"panic → 连接无响应关闭（客户端只见 Empty reply）。
        let ua = util::user_agent();
        return dhrust::net::http_client::blocking_request_offthread(
            "GET",
            spec,
            &[("User-Agent", ua.as_str())],
            None,
            Vec::new(),
            Duration::from_millis(5_000),
        )
        .map(|_| ())
        .map_err(|e| e.to_string());
    }

    let host_port = spec.strip_prefix("tcp://").unwrap_or(spec);
    if host_port.contains(':') {
        let (host, port) = dhrust::net::split_host_port(host_port, 0);
        if port == 0 {
            return Err(format!("健康检查地址缺少端口：{}", spec));
        }
        return dhrust::net::tcp_check(&host, port, Duration::from_millis(5_000));
    }

    Err(format!("不支持的健康检查地址：{}", spec))
}

/// 目标 PID 所属的 systemd 单元（Linux；普通子进程通常继承代理自己的单元）。
#[cfg(target_os = "linux")]
fn systemd_unit_of(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    systemd_unit_from_cgroup(&text)
}

/// 当前代理进程自己的 systemd 单元（手动运行时通常为 None）。
#[cfg(target_os = "linux")]
fn current_systemd_unit() -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    systemd_unit_from_cgroup(&text)
}

/// 从 `/proc/<pid>/cgroup` 文本中提取单元名（只认 `.service`；scope/session 不算）。
#[cfg(target_os = "linux")]
fn systemd_unit_from_cgroup(text: &str) -> Option<String> {
    for line in text.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        if let Some(unit) = path.split('/').find(|s| s.ends_with(".service")) {
            return Some(unit.to_string());
        }
    }
    None
}

/// 子进程 stdout/stderr 的落点目录。
///
/// 优先子服务**自己**的 `{工作目录}/Log`：与部署规范 `<root>/{bin,Config,Log,Data,wwwroot}`
/// 一致，也和子服务自己写的 `Log/日期.log` 同处一地；建不出来（只读挂载 / 无权限 /
/// 目录尚未创建且无法创建）才回退到星尘 `Log`。返回 `(目录, 是否回退)`。
fn console_log_dir(base: &Path, work_dir: &Path) -> (PathBuf, bool) {
    let own = work_dir.join("Log");
    if std::fs::create_dir_all(&own).is_ok() {
        return (own, false);
    }
    let fallback = base.join("Log");
    let _ = std::fs::create_dir_all(&fallback);
    (fallback, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 子进程输出必须落在该子服务自己的 `{工作目录}/Log`，而不是星尘 Log。
    #[test]
    fn console_log_dir_prefers_own_work_dir() {
        let base = temp_dir("logdir-base");
        let wd = base.join("node1");
        std::fs::create_dir_all(&wd).unwrap();
        let (dir, fell_back) = console_log_dir(&base.join("star"), &wd);
        assert!(!fell_back, "工作目录可写时必须用子服务自己的 Log");
        assert_eq!(dir, wd.join("Log"));
        assert!(dir.is_dir(), "Log 目录应被自动创建");
    }

    /// 工作目录不可用时回退到星尘 Log，且回退标识为 true（调用方据此打日志）。
    #[test]
    fn console_log_dir_falls_back_when_work_dir_unusable() {
        let base = temp_dir("logdir-fallback");
        // 用一个「文件」当工作目录 → 其下不可能建出 Log 子目录
        let blocker = base.join("not-a-dir");
        std::fs::write(&blocker, b"x").unwrap();
        let (dir, fell_back) = console_log_dir(&base.join("star"), &blocker);
        assert!(fell_back, "工作目录 unusable 时必须回退");
        assert_eq!(dir, base.join("star").join("Log"));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ragent-app-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shadow_matcher_covers_old_hashes_and_ignores_other_apps() {
        let base = temp_dir("shadow-base");
        let app_dir = base.join("myapp-abc123");
        std::fs::create_dir_all(&app_dir).unwrap();
        let exe = app_dir.join("myapp.exe");
        std::fs::write(&exe, b"x").unwrap();
        let exe_text = exe.to_string_lossy().to_string();

        assert!(is_shadow_exe(&exe_text, Some(&base), "myapp-"));
        assert!(!is_shadow_exe(&exe_text, Some(&base), "other-"));
        assert!(!is_shadow_exe(&exe_text, None, "myapp-"));
    }

    #[test]
    fn same_exe_matches_current_process_binary() {
        let exe = std::env::current_exe().unwrap();
        assert!(same_exe(&exe.to_string_lossy(), &exe));
    }

    #[test]
    fn health_targets_modes() {
        let mut cfg = AppConfig {
            health_check: Some("off".to_string()),
            ..AppConfig::default()
        };
        assert!(health_targets(&cfg, 1, 5501).is_empty(), "off 应关闭探活");

        cfg.health_check = Some("http://127.0.0.1:8282/panel".to_string());
        let targets = health_targets(&cfg, 1, 5501);
        assert!(matches!(&targets[0], HealthTarget::Addr(s) if s == "http://127.0.0.1:8282/panel"));

        cfg.health_check = Some("heartbeat?within=60".to_string());
        let targets = health_targets(&cfg, 1, 5501);
        assert!(matches!(&targets[0], HealthTarget::Heartbeat(60)));

        let dir = temp_dir("targets");
        let file = dir.join("run.log");
        std::fs::write(&file, "a").unwrap();
        cfg.health_check = Some(format!("file:{}?within=30", file.display()));
        let targets = health_targets(&cfg, 1, 5501);
        assert!(matches!(&targets[0], HealthTarget::File(p, 30) if p == &file));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_alive_flags_silent_listener() {
        use std::net::TcpListener;
        // 只 listen 不 accept：内核完成握手，进程不处理请求 → 正是「假死」形态
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let err = probe_alive(port).unwrap_err();
        assert!(err.contains("疑似假死"), "{err}");
        drop(listener);
    }

    #[test]
    fn probe_alive_accepts_responder() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
            }
        });
        assert!(probe_alive(port).is_ok());
        let _ = worker.join();
    }

    #[test]
    fn file_activity_probe_detects_stall() {
        let dir = temp_dir("stall");
        let file = dir.join("out.log");
        std::fs::write(&file, "x").unwrap();
        let runtime = AppRuntime::new(&dir, AppConfig::default());
        // 首次观测只建立基线
        assert!(runtime.probe_file_activity(&file, 1).is_ok());
        std::thread::sleep(Duration::from_millis(2_200));
        // 窗口内没有变化 → 判定假死
        let err = runtime.probe_file_activity(&file, 1).unwrap_err();
        assert!(err.contains("无变化"), "{err}");
        // 文件重新有变化 → 恢复正常
        std::fs::write(&file, "xy").unwrap();
        assert!(runtime.probe_file_activity(&file, 1).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn heartbeat_probe_skips_when_never_reported() {
        let dir = temp_dir("heartbeat");
        let runtime = AppRuntime::new(&dir, AppConfig::default());
        // 从未上报 → 不判定（应用不支持心跳时不误杀）
        assert!(runtime.probe_heartbeat(1).is_ok());
        // 上报一次后正常
        runtime.mark_heartbeat();
        assert!(runtime.probe_heartbeat(60).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn systemd_unit_parsing_from_cgroup() {
        assert_eq!(
            systemd_unit_from_cgroup("0::/system.slice/dhdeploy-agent.service\n"),
            Some("dhdeploy-agent.service".to_string())
        );
        assert_eq!(
            systemd_unit_from_cgroup("0::/system.slice/StarAgentRust.service/child\n"),
            Some("StarAgentRust.service".to_string())
        );
        // scope/session 不是 systemd 服务，回退按 PID 停止
        assert_eq!(
            systemd_unit_from_cgroup("0::/user.slice/user-0.slice/session-1.scope\n"),
            None
        );
    }
}

