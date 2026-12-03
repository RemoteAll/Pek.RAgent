// zig-proxy：zig 参数代理（仅 loongarch64 交叉编译使用）
//
// 背景：rustc 1.100.0 起给 loongarch64-unknown-linux-musl 目标加了
//   pre_link_args "-Wl,--no-rosegment"，而 zig 0.16/0.17 的 loongarch 后端
//   driver 不认该参数（error: unsupported linker arg）。
// 本代理把除 "-Wl,--no-rosegment" 之外的参数原样转发给真 zig（PEK_ZIG_REAL），
// 沿用 rustc 1.99 及更早的行为（那时本来就不传该参数）。
//
// 用法：build-release.ps1 在 loongarch64 目标下设置
//   PEK_ZIG_REAL=<真 zig.exe>  且 CARGO_ZIGBUILD_ZIG_PATH=<本程序>

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

const FLAG: &str = "-Wl,--no-rosegment";

/// 重写 @response-file：response file 以空白分词，把该 flag 替换为空即可。
/// （rustc 在参数过长时用 @file 传参，flag 不在命令行上。）
fn rewrite_response_file(path: &Path) -> Option<PathBuf> {
    let content = std::fs::read_to_string(path).ok()?;
    if !content.contains(FLAG) {
        return None;
    }
    let filtered = content.replace(FLAG, "");
    let mut new_path = path.to_path_buf();
    let fname = path.file_name()?.to_string_lossy().into_owned();
    new_path.set_file_name(format!("{fname}.nrs"));
    std::fs::write(&new_path, filtered).ok()?;
    Some(new_path)
}

fn main() {
    let real = match std::env::var_os("PEK_ZIG_REAL") {
        Some(v) => v,
        None => {
            eprintln!("[zig-proxy] 环境变量 PEK_ZIG_REAL 未设置，无法定位真 zig.exe");
            exit(2);
        }
    };
    let skip = OsStr::new(FLAG);
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    // 诊断用：设置 PEK_PROXY_LOG=<文件路径> 时逐次记录收到的原始参数
    if let Some(log) = std::env::var_os("PEK_PROXY_LOG") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log) {
            let _ = writeln!(f, "ARGS={:?}", raw);
        }
    }
    let mut args: Vec<OsString> = Vec::with_capacity(raw.len());
    for a in raw {
        if a.as_os_str() == skip {
            continue;
        }
        if let Some(rest) = a.to_str().and_then(|s| s.strip_prefix('@')) {
            if let Some(new_path) = rewrite_response_file(Path::new(rest)) {
                args.push(OsString::from(format!("@{}", new_path.display())));
                continue;
            }
        }
        args.push(a);
    }
    match Command::new(&real).args(&args).status() {
        Ok(st) => exit(st.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("[zig-proxy] 启动 zig 失败：{e}（PEK_ZIG_REAL={:?}）", real);
            exit(2);
        }
    }
}
