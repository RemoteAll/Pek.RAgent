//! IIS 面板辅助（Windows）：进程 ↔ 站点展示与公共能力再导出。
//!
//! 通用 IIS 能力（`applicationHost.config` 解析、站点/应用池/物理路径反查、
//! w3wp ↔ 应用池映射、`appcmd` 控制、**站点访问日志发现与 `sc-bytes` 启用**）
//! 全部在 `dhrust::sys::iis`（2026-10-22 首批下沉；2026-12-08 日志能力一并归位）。
//!
//! 本模块只保留 RAgent 专属的展示层：
//! - `lookup`：按进程取 IIS 工作进程（应用池 + 站点）；
//! - `display`：面板「进程 Top」里的「应用/站点」「物理路径」两列排版。
//!
//! 非 Windows / 非 IIS 环境返回空或 `None`，不影响原有进程展示。

pub use dhrust::sys::iis::IisWorker;
pub use dhrust::sys::iis::{enable_sc_bytes, site_states};
// 仅 Windows 使用（weblog 的 IIS 日志发现）；Linux 目标下不引用，避免 unused_imports 告警
#[cfg_attr(not(windows), allow(unused_imports))]
pub use dhrust::sys::iis::discover_log_sites;

/// 查询指定进程的 IIS 工作进程信息。
///
/// - 非 `w3wp` → `None`；
/// - 命令行/用户都取不到应用池 → `None`；
/// - IIS 配置缺失时仍返回应用池（`sites` 为空）。
pub fn lookup(pid: u32, process_name: &str, user: &str) -> Option<IisWorker> {
    dhrust::sys::iis::lookup_worker(pid, process_name, user)
}

/// 面板展示用：`(应用/站点短名, 物理路径)`。
///
/// - 单站点/单应用：站点名（子应用为 `站点+路径`）与物理路径；
/// - 多站点共用应用池：`首个站点 等 N 个应用`，物理路径以 `；` 连接。
pub fn display(worker: &IisWorker) -> (String, String) {
    let mut labels: Vec<String> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    for site in &worker.sites {
        let label = if site.path.is_empty() || site.path == "/" {
            site.site.clone()
        } else {
            format!("{}{}", site.site, site.path)
        };
        if !label.is_empty() && !labels.contains(&label) {
            labels.push(label);
        }
        if !site.physical_path.is_empty() && !paths.contains(&site.physical_path) {
            paths.push(site.physical_path.clone());
        }
    }
    let app = match labels.len() {
        0 => String::new(),
        1 => labels[0].clone(),
        _ => format!("{} 等 {} 个应用", labels[0], labels.len()),
    };
    (app, paths.join("；"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dhrust::sys::iis::IisSite;

    #[test]
    fn display_uses_site_name_and_joins_paths() {
        let worker = IisWorker {
            app_pool: "gicisky.net".to_string(),
            sites: vec![
                IisSite {
                    site: "gicisky.net".to_string(),
                    path: "/".to_string(),
                    physical_path: r"D:\wwwroot\gicisky.net".to_string(),
                },
                IisSite {
                    site: "gicisky.net".to_string(),
                    path: "/api".to_string(),
                    physical_path: r"D:\wwwroot\gicisky-api".to_string(),
                },
            ],
        };
        let (app, path) = display(&worker);
        assert_eq!(app, "gicisky.net 等 2 个应用");
        assert_eq!(path, r"D:\wwwroot\gicisky.net；D:\wwwroot\gicisky-api");
    }
}
