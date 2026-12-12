//! Self-update command (`idis update`).
//!
//! - If `idis` is managed by `mise` (detected via executable path under `mise/installs` or
//!   `mise/shims`, or via `mise ls --json` / `mise which idis`), delegates upgrade to `mise`.
//! - Otherwise downloads the matching GitHub Release artifact, strictly verifies its SHA-256
//!   checksum against `SHA256SUMS.txt`, and atomically replaces the current binary in place.

use anyhow::{anyhow, Context, Result};
use clap::Args;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const GITHUB_REPO: &str = "MrLYC/idis";

#[derive(Debug, Clone, Args)]
pub struct UpdateArgs {
    /// Only check whether a newer release is available without modifying the binary
    #[arg(long)]
    pub check: bool,
    /// Install a specific release tag (e.g. v0.5.6) instead of the latest release
    #[arg(long)]
    pub version: Option<String>,
    /// Reinstall even if already running the target version
    #[arg(long)]
    pub force: bool,
    /// Skip mise auto-detection and replace the current binary in place directly
    #[arg(long)]
    pub no_mise: bool,
    /// Automatically migrate & restart the registered OS background service (`idis daemon migrate`) after updating
    #[arg(long)]
    pub migrate: bool,
    /// Reload the registered OS background daemon (`idis daemon reload`) after a successful update
    #[arg(long)]
    pub reload_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiseManagedInfo {
    pub mise_bin: PathBuf,
    pub tool_spec: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformAsset {
    pub artifact_dir: &'static str,
    pub archive_name: &'static str,
    pub bin_name: &'static str,
    pub is_zip: bool,
}

pub fn platform_asset_for(os: &str, arch: &str) -> Result<PlatformAsset> {
    match (os, arch) {
        ("macos", "aarch64") => Ok(PlatformAsset {
            artifact_dir: "idis-macos-arm64",
            archive_name: "idis-macos-arm64.tar.gz",
            bin_name: "idis",
            is_zip: false,
        }),
        ("macos", "x86_64") => Ok(PlatformAsset {
            artifact_dir: "idis-macos-x86_64",
            archive_name: "idis-macos-x86_64.tar.gz",
            bin_name: "idis",
            is_zip: false,
        }),
        ("linux", "x86_64") => Ok(PlatformAsset {
            artifact_dir: "idis-linux-x86_64",
            archive_name: "idis-linux-x86_64.tar.gz",
            bin_name: "idis",
            is_zip: false,
        }),
        ("linux", "aarch64") => Ok(PlatformAsset {
            artifact_dir: "idis-linux-arm64",
            archive_name: "idis-linux-arm64.tar.gz",
            bin_name: "idis",
            is_zip: false,
        }),
        ("windows", "x86_64") => Ok(PlatformAsset {
            artifact_dir: "idis-windows-x86_64",
            archive_name: "idis-windows-x86_64.zip",
            bin_name: "idis.exe",
            is_zip: true,
        }),
        _ => anyhow::bail!("当前平台 ({os}/{arch}) 暂无预编译发行包，请从源码编译更新"),
    }
}

/// Find the `mise` executable in PATH or common user install paths.
fn find_mise_cli() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { "mise.exe" } else { "mise" };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    if let Some(h) = home {
        let hp = PathBuf::from(h);
        for rel in [
            ".local/bin/mise",
            ".local/share/mise/bin/mise",
            ".cargo/bin/mise",
        ] {
            let cand = hp.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for sys in ["/opt/homebrew/bin/mise", "/usr/local/bin/mise", "/usr/bin/mise"] {
        let cand = PathBuf::from(sys);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Infer a mise tool name from an install path under `.../mise/installs/<dir>/...` or `.../mise/shims/...`.
pub fn infer_mise_tool_from_path(exe_path: &Path) -> Option<String> {
    let norm = exe_path.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if let Some(idx) = lower.find("/mise/installs/") {
        let rest = &norm[idx + "/mise/installs/".len()..];
        let tool_dir = rest.split('/').next().unwrap_or("").trim();
        if !tool_dir.is_empty() {
            return Some(decode_mise_install_dir(tool_dir));
        }
    }
    if lower.contains("/mise/shims/") {
        return Some("idis".to_string());
    }
    None
}

fn decode_mise_install_dir(dir_name: &str) -> String {
    let compact: String = dir_name
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .collect();
    if compact == "githubmrlycidis" {
        return format!("github:{GITHUB_REPO}");
    }
    if compact == "ubimrlycidis" {
        return format!("ubi:{GITHUB_REPO}");
    }
    if compact == "aquamrlycidis" {
        return format!("aqua:{GITHUB_REPO}");
    }
    if compact == "cargoidis" {
        return "cargo:idis".to_string();
    }
    dir_name.to_string()
}

fn is_idis_mise_cache_name(name: &str) -> bool {
    let compact: String = name
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .collect();
    compact == "idis" || compact.contains("mrlycidis") || compact == "cargoidis"
}

fn resolve_mise_cache_dir(mise_bin: &Path) -> Option<PathBuf> {
    if let Ok(out) = Command::new(mise_bin).args(["cache", "path"]).output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                let pb = PathBuf::from(p);
                if pb.is_dir() {
                    return Some(pb);
                }
            }
        }
    }
    if let Some(env_dir) = std::env::var_os("MISE_CACHE_DIR") {
        let pb = PathBuf::from(env_dir);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        let pb = PathBuf::from(home).join("Library/Caches/mise");
        if pb.is_dir() {
            return Some(pb);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
            let pb = PathBuf::from(xdg).join("mise");
            if pb.is_dir() {
                return Some(pb);
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let pb = PathBuf::from(home).join(".cache/mise");
            if pb.is_dir() {
                return Some(pb);
            }
        }
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let pb = PathBuf::from(local).join("mise").join("cache");
        if pb.is_dir() {
            return Some(pb);
        }
    }
    None
}

/// Remove only `idis`-specific cache entries inside `cache_dir` (including `mise`'s
/// separate `github/` HTTP response cache which ignores `MISE_FETCH_REMOTE_VERSIONS_CACHE`
/// and `mise cache clear <tool>`), leaving every other tool's cache untouched.
pub fn purge_mise_idis_cache_in_dir(cache_dir: &Path) -> usize {
    let mut removed = 0usize;
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_idis_mise_cache_name(&name) {
            let ok = if path.is_dir() {
                std::fs::remove_dir_all(&path).is_ok()
            } else {
                std::fs::remove_file(&path).is_ok()
            };
            if ok {
                removed += 1;
            }
            continue;
        }
        let low = name.to_ascii_lowercase();
        if path.is_dir()
            && matches!(
                low.as_str(),
                "github" | "ubi" | "aqua" | "http" | "urls" | "releases"
            )
        {
            if let Ok(sub_entries) = std::fs::read_dir(&path) {
                for sub in sub_entries.flatten() {
                    let sp = sub.path();
                    let sname = sub.file_name().to_string_lossy().into_owned();
                    if is_idis_mise_cache_name(&sname) {
                        let ok = if sp.is_dir() {
                            std::fs::remove_dir_all(&sp).is_ok()
                        } else {
                            std::fs::remove_file(&sp).is_ok()
                        };
                        if ok {
                            removed += 1;
                        }
                    }
                }
            }
        }
    }
    removed
}

fn purge_mise_idis_cache(mise_bin: &Path) -> usize {
    resolve_mise_cache_dir(mise_bin)
        .map(|dir| purge_mise_idis_cache_in_dir(&dir))
        .unwrap_or(0)
}

fn apply_mise_fresh_env(cmd: &mut Command) {
    cmd.env("MISE_FETCH_REMOTE_VERSIONS_CACHE", "0s")
        .env("MISE_USE_VERSIONS_HOST", "0");
}

fn resolve_mise_idis_exe(mise_bin: &Path, fallback: &Path) -> PathBuf {
    Command::new(mise_bin)
        .args(["which", "idis"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback.to_path_buf())
}

fn probe_binary_version(exe: &Path) -> Option<String> {
    Command::new(exe)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| extract_version_from_cli_output(&String::from_utf8_lossy(&o.stdout)))
}

fn query_latest_github_version() -> Option<String> {
    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let meta_str = http_get_text(&api_url).ok()?;
    let meta: serde_json::Value = serde_json::from_str(&meta_str).ok()?;
    let tag_name = meta.get("tag_name")?.as_str()?;
    let ver = tag_name.trim().trim_start_matches(['v', 'V']);
    if ver.is_empty() {
        None
    } else {
        Some(ver.to_string())
    }
}

pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    match (parse_semver(candidate), parse_semver(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => candidate.trim() != current.trim(),
    }
}

/// Parse `mise ls --json` output to find the exact registered tool spec managing `idis`
/// (matching either the executable install path or a tool key referencing `idis`).
pub fn find_mise_tool_in_ls_json(json_str: &str, exe_path: &Path) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(json_str).ok()?;
    let map = val.as_object()?;
    let exe_norm = exe_path
        .canonicalize()
        .unwrap_or_else(|_| exe_path.to_path_buf())
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();

    // 1) Exact install_path prefix match (most authoritative)
    for (tool_key, entries) in map {
        if let Some(arr) = entries.as_array() {
            for item in arr {
                if let Some(ip) = item.get("install_path").and_then(|v| v.as_str()) {
                    let ip_norm = ip.replace('\\', "/").to_ascii_lowercase();
                    if !ip_norm.is_empty() && exe_norm.starts_with(&ip_norm) {
                        return Some(tool_key.clone());
                    }
                }
            }
        }
    }
    // 2) Tool key explicitly naming idis (e.g. `github:MrLYC/idis`, `ubi:MrLYC/idis`, `idis`)
    for (tool_key, entries) in map {
        let k_low = tool_key.to_ascii_lowercase();
        let matches_idis = k_low == "idis"
            || k_low.ends_with("/idis")
            || k_low.ends_with(":idis")
            || k_low.contains("mrlyc/idis");
        if matches_idis
            && entries
                .as_array()
                .is_some_and(|a| a.iter().any(|e| e.get("installed").and_then(|v| v.as_bool()) != Some(false)))
        {
            return Some(tool_key.clone());
        }
    }
    None
}

/// Detect whether the currently running `idis` binary is managed by `mise`.
pub fn detect_mise_management(exe_path: &Path) -> Option<MiseManagedInfo> {
    let path_hint = infer_mise_tool_from_path(exe_path);
    let mise_bin = find_mise_cli()?;

    // Query `mise ls --json` to retrieve the exact tool spec (`github:MrLYC/idis`, `ubi:...`, etc.).
    let ls_tool = Command::new(&mise_bin)
        .args(["ls", "--json"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let txt = String::from_utf8_lossy(&o.stdout);
            find_mise_tool_in_ls_json(&txt, exe_path)
        });

    if let Some(hint) = path_hint {
        return Some(MiseManagedInfo {
            mise_bin,
            tool_spec: ls_tool.unwrap_or(hint),
            reason: format!("当前二进制位于 mise 目录 ({})", exe_path.display()),
        });
    }

    // Also check if `mise which idis` resolves directly to our current executable (e.g. custom MISE_DATA_DIR).
    if let Ok(out) = Command::new(&mise_bin).args(["which", "idis"]).output() {
        if out.status.success() {
            let which_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !which_str.is_empty() {
                let which_path = PathBuf::from(&which_str);
                let canon_which = which_path.canonicalize().unwrap_or(which_path);
                let canon_exe = exe_path
                    .canonicalize()
                    .unwrap_or_else(|_| exe_path.to_path_buf());
                if canon_which == canon_exe {
                    return Some(MiseManagedInfo {
                        mise_bin,
                        tool_spec: ls_tool.unwrap_or_else(|| "idis".to_string()),
                        reason: format!("`mise which idis` 指向当前二进制 ({})", canon_exe.display()),
                    });
                }
            }
        }
    }

    None
}

/// Parse semantic version triple `(major, minor, patch)` from `"v0.5.5"` or `"0.5.5"`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let core = clean.split('-').next()?;
    let mut it = core.split('.');
    let major = it.next()?.parse::<u64>().ok()?;
    let minor = it.next()?.parse::<u64>().ok()?;
    let patch = it.next()?.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Parse a `SHA256SUMS.txt` file and return the lowercase hex digest for `target_filename`.
pub fn lookup_sha256_in_sums(sums_text: &str, target_filename: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) && name == target_filename {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn validate_github_release_url(url: &str) -> Result<()> {
    let lower = url.to_ascii_lowercase();
    let allowed = lower.starts_with("https://api.github.com/")
        || lower.starts_with("https://github.com/")
        || lower.starts_with("https://objects.githubusercontent.com/")
        || lower.starts_with("https://release-assets.githubusercontent.com/");
    if !allowed {
        anyhow::bail!("拒绝访问非 GitHub HTTPS 发行地址: {url}");
    }
    Ok(())
}

fn http_get_text(url: &str) -> Result<String> {
    validate_github_release_url(url)?;
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let out = Command::new(curl)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "15",
            "--max-time",
            "60",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            &format!("User-Agent: idis/{}", env!("CARGO_PKG_VERSION")),
            url,
        ])
        .output()
        .with_context(|| format!("调用 `{curl}` 请求 {url} 失败"))?;
    if !out.status.success() {
        anyhow::bail!(
            "下载 {url} 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn http_download_file(url: &str, dest: &Path) -> Result<()> {
    validate_github_release_url(url)?;
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let out = Command::new(curl)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-H",
            &format!("User-Agent: idis/{}", env!("CARGO_PKG_VERSION")),
            "-o",
            &dest.display().to_string(),
            url,
        ])
        .output()
        .with_context(|| format!("调用 `{curl}` 下载 {url} 失败"))?;
    if !out.status.success() {
        anyhow::bail!(
            "下载 {url} 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Atomically replace `target_exe` with `new_bin` (works safely while `target_exe` is running
/// on both Unix and Windows). Uses exclusive `create_new` staging to prevent symlink TOCTOU.
pub fn replace_binary_in_place(target_exe: &Path, new_bin: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(new_bin)
        .with_context(|| format!("待替换的新二进制不存在: {}", new_bin.display()))?;
    if !meta.file_type().is_file() {
        anyhow::bail!("待替换的新二进制不是普通文件: {}", new_bin.display());
    }
    let parent = target_exe
        .parent()
        .ok_or_else(|| anyhow!("无法确定当前可执行文件所在目录: {}", target_exe.display()))?;

    let pid = std::process::id();
    let rand = crate::util::generate_random_hex(8);
    let staged = parent.join(format!(".idis-update-{pid}-{rand}.tmp"));
    let mut dst = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&staged)
        .with_context(|| {
            format!(
                "无法创建临时文件 {}（若安装在系统目录，可能需要 sudo / 管理员权限）",
                staged.display()
            )
        })?;
    let mut src = std::fs::File::open(new_bin)
        .with_context(|| format!("无法打开新二进制文件 {}", new_bin.display()))?;
    if let Err(e) = std::io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all()) {
        drop(dst);
        let _ = std::fs::remove_file(&staged);
        return Err(e).with_context(|| format!("写入临时文件 {} 失败", staged.display()));
    }
    drop(dst);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(target_exe)
            .map(|m| m.permissions().mode() | 0o111)
            .unwrap_or(0o755);
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("设置可执行权限失败: {}", staged.display()))?;

        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("/usr/bin/xattr")
                .args(["-d", "com.apple.quarantine", &staged.display().to_string()])
                .output();
        }

        if let Err(e) = std::fs::rename(&staged, target_exe) {
            let _ = std::fs::remove_file(&staged);
            return Err(e).with_context(|| format!("原子替换 {} 失败", target_exe.display()));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let backup = parent.join(format!(
            "{}.old",
            target_exe
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("idis.exe")
        ));
        if backup.exists() {
            let _ = std::fs::remove_file(&backup);
        }
        if target_exe.exists() {
            if let Err(e) = std::fs::rename(target_exe, &backup) {
                let _ = std::fs::remove_file(&staged);
                return Err(e).with_context(|| {
                    format!("重命名运行中的旧二进制 {} 失败", target_exe.display())
                });
            }
        }
        if let Err(e) = std::fs::rename(&staged, target_exe) {
            let _ = std::fs::rename(&backup, target_exe);
            let _ = std::fs::remove_file(&staged);
            return Err(e).with_context(|| format!("替换 {} 失败（已自动回滚）", target_exe.display()));
        }
        Ok(())
    }
}

fn run_mise_update(info: &MiseManagedInfo, args: &UpdateArgs, current_exe: &Path) -> Result<()> {
    println!(
        "检测到 idis 由 mise 管理（{}），将通过 mise 执行更新（工具: {}）",
        info.reason, info.tool_spec
    );
    // Clear mise's per-tool & GitHub HTTP response caches for idis so freshly published
    // GitHub releases are never masked by stale `cache/github/*.msgpack.z` entries.
    let _ = purge_mise_idis_cache(&info.mise_bin);

    let mut cmd = Command::new(&info.mise_bin);
    apply_mise_fresh_env(&mut cmd);
    if args.check {
        cmd.args(["outdated", "--bump", &info.tool_spec]);
    } else if let Some(ref ver) = args.version {
        let clean_ver = ver.trim().trim_start_matches(['v', 'V']);
        cmd.args(["use", "-g", &format!("{}@{clean_ver}", info.tool_spec)]);
    } else {
        cmd.args(["upgrade", "--bump", &info.tool_spec]);
    }
    let status = cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("执行 `{}` 失败", info.mise_bin.display()))?;
    if !status.success() && args.version.is_none() {
        // Fallback for older mise versions that may not accept `--bump`.
        let fallback_sub = if args.check { "outdated" } else { "upgrade" };
        let mut fb_cmd = Command::new(&info.mise_bin);
        apply_mise_fresh_env(&mut fb_cmd);
        let fb = fb_cmd
            .args([fallback_sub, &info.tool_spec])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| format!("执行 `{}` 失败", info.mise_bin.display()))?;
        if !fb.success() {
            anyhow::bail!("mise 更新失败（退出码 {:?}）", fb.code());
        }
    } else if !status.success() {
        anyhow::bail!("mise 更新失败（退出码 {:?}）", status.code());
    }

    // Verify whether `mise upgrade --bump` actually advanced the active binary to the latest
    // GitHub release. If mise reported "All tools are up to date" due to a `v`-prefixed version
    // pin, missing config entry, `minimum_release_age`, or backend cache quirk, explicitly pin
    // the latest GitHub release via `mise use -g <tool>@<latest_ver>`.
    if !args.check && args.version.is_none() {
        let current_ver = env!("CARGO_PKG_VERSION");
        let next_exe = resolve_mise_idis_exe(&info.mise_bin, current_exe);
        let active_ver = probe_binary_version(&next_exe).unwrap_or_else(|| current_ver.to_string());
        if let Some(latest_ver) = query_latest_github_version() {
            if version_is_newer(&latest_ver, &active_ver)
                || (args.force && active_ver == current_ver)
            {
                println!(
                    "mise upgrade 后当前激活版本仍为 v{active_ver}（GitHub 最新版 v{latest_ver}），正在通过 `mise use -g {}@{latest_ver}` 强制更新...",
                    info.tool_spec
                );
                let _ = purge_mise_idis_cache(&info.mise_bin);
                let mut use_cmd = Command::new(&info.mise_bin);
                apply_mise_fresh_env(&mut use_cmd);
                let use_status = use_cmd
                    .args(["use", "-g", &format!("{}@{latest_ver}", info.tool_spec)])
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .status()
                    .with_context(|| format!("执行 `{}` 失败", info.mise_bin.display()))?;
                if !use_status.success() {
                    anyhow::bail!(
                        "mise use -g {}@{latest_ver} 失败（退出码 {:?}）",
                        info.tool_spec,
                        use_status.code()
                    );
                }
            }
        }
    }
    Ok(())
}

fn run_post_update_daemon_action(
    new_exe: &Path,
    migrate: bool,
    reload_daemon: bool,
) -> Result<()> {
    if !migrate && !reload_daemon {
        return Ok(());
    }
    if !crate::daemon::is_daemon_installed(None) {
        println!("未检测到已注册的后台服务，跳过服务迁移/重载（可使用 `idis daemon install` 注册）");
        return Ok(());
    }
    let sub = if migrate { "migrate" } else { "reload" };
    println!(
        "正在使用新版本二进制执行 `idis daemon {sub}`（{}）...",
        new_exe.display()
    );
    let status = Command::new(new_exe)
        .args(["daemon", sub])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("调用 `{}` 执行 `daemon {sub}` 失败", new_exe.display()))?;
    if !status.success() {
        anyhow::bail!("`idis daemon {sub}` 执行失败（退出码 {:?}）", status.code());
    }
    Ok(())
}

/// Cached local update/daemon environment snapshot for the Web Admin console.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateEnvInfo {
    pub current_version: String,
    pub mise_managed: bool,
    pub mise_tool: Option<String>,
    pub daemon_installed: bool,
    pub daemon_manager: &'static str,
    pub daemon_label: &'static str,
}

/// Structured result from checking GitHub Releases for a newer `idis` version.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub mise_managed: bool,
    pub mise_tool: Option<String>,
}

/// Structured result from applying an in-place or `mise`-managed self-update.
#[derive(Debug, Clone)]
pub struct UpdateApplyResult {
    pub updated: bool,
    pub from_version: String,
    pub to_version: String,
    pub method: &'static str,
    pub next_exe: PathBuf,
    pub message: String,
}

static CACHED_MISE_INFO: OnceLock<Option<MiseManagedInfo>> = OnceLock::new();

fn detect_mise_management_cached() -> Option<MiseManagedInfo> {
    CACHED_MISE_INFO
        .get_or_init(|| {
            let exe_raw = std::env::current_exe().ok()?;
            let exe_canon = exe_raw.canonicalize().unwrap_or_else(|_| exe_raw.clone());
            detect_mise_management(&exe_canon).or_else(|| detect_mise_management(&exe_raw))
        })
        .clone()
}

/// Inspect local installation environment (mise vs standalone binary, daemon registration).
/// Uses a process-wide cache for mise detection so polling stays fast and side-effect-free.
pub fn inspect_update_env() -> UpdateEnvInfo {
    let mise = detect_mise_management_cached();
    UpdateEnvInfo {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        mise_managed: mise.is_some(),
        mise_tool: mise.map(|m| m.tool_spec),
        daemon_installed: crate::daemon::is_daemon_installed(None),
        daemon_manager: crate::daemon::daemon_manager_name(),
        daemon_label: crate::daemon::default_daemon_label(),
    }
}

/// Extract semantic version (without leading `v`) from `idis --version` output such as `"idis 0.5.6"`.
pub fn extract_version_from_cli_output(stdout: &str) -> Option<String> {
    for tok in stdout.split_whitespace() {
        let clean = tok.trim().trim_start_matches(['v', 'V']);
        if parse_semver(clean).is_some() {
            return Some(clean.to_string());
        }
    }
    None
}

/// Query GitHub Releases for the latest (or specified) version without modifying the binary.
pub fn check_latest_release_info() -> Result<UpdateCheckResult> {
    check_release_info(None)
}

fn normalize_release_tag(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        anyhow::bail!("无效的版本号: {raw:?}");
    }
    Ok(format!("v{trimmed}"))
}

fn check_release_info(target_version: Option<&str>) -> Result<UpdateCheckResult> {
    let current_ver = env!("CARGO_PKG_VERSION").to_string();
    let api_url = match target_version {
        Some(v) => {
            let tag = normalize_release_tag(v)?;
            format!("https://api.github.com/repos/{GITHUB_REPO}/releases/tags/{tag}")
        }
        None => format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest"),
    };
    let meta_str = http_get_text(&api_url)?;
    let meta: serde_json::Value =
        serde_json::from_str(&meta_str).context("解析 GitHub Release 元数据失败")?;
    let tag_name = meta
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("GitHub Release 响应缺少 tag_name"))?;
    let latest_ver = tag_name.trim_start_matches(['v', 'V']).to_string();
    let release_url = meta
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let update_available = match (parse_semver(&current_ver), parse_semver(&latest_ver)) {
        (Some(cur), Some(tgt)) => tgt > cur,
        _ => current_ver != latest_ver,
    };
    let mise = detect_mise_management_cached();
    Ok(UpdateCheckResult {
        current_version: current_ver,
        latest_version: latest_ver,
        update_available,
        release_url,
        mise_managed: mise.is_some(),
        mise_tool: mise.map(|m| m.tool_spec),
    })
}

/// Perform self-update from the Web Admin background worker, reporting progress stages via `on_stage`
/// without writing raw child stdout/stderr to the daemon console.
pub fn perform_self_update_structured<F: FnMut(&str)>(
    force: bool,
    on_stage: F,
) -> Result<UpdateApplyResult> {
    perform_self_update_structured_with_options(None, force, false, on_stage)
}

fn perform_self_update_structured_with_options<F: FnMut(&str)>(
    target_version: Option<&str>,
    force: bool,
    no_mise: bool,
    mut on_stage: F,
) -> Result<UpdateApplyResult> {
    let current_ver = env!("CARGO_PKG_VERSION").to_string();
    let exe_raw = std::env::current_exe().context("无法获取当前 idis 可执行文件路径")?;
    let exe_canon = exe_raw.canonicalize().unwrap_or_else(|_| exe_raw.clone());

    if !no_mise {
        if let Some(mise_info) = detect_mise_management_cached() {
            let target_ver_clean = target_version.map(|v| v.trim_start_matches(['v', 'V']).to_string());
            if let Some(ref tv) = target_ver_clean {
                on_stage(&format!(
                    "检测到由 mise 管理（{}），正在执行 mise use -g {}@{tv}...",
                    mise_info.tool_spec, mise_info.tool_spec
                ));
                let _ = purge_mise_idis_cache(&mise_info.mise_bin);
                let mut use_cmd = Command::new(&mise_info.mise_bin);
                apply_mise_fresh_env(&mut use_cmd);
                let use_out = use_cmd
                    .args(["use", "-g", &format!("{}@{tv}", mise_info.tool_spec)])
                    .output()
                    .with_context(|| format!("执行 `{}` 失败", mise_info.mise_bin.display()))?;
                if !use_out.status.success() {
                    let stderr = String::from_utf8_lossy(&use_out.stderr);
                    let stdout = String::from_utf8_lossy(&use_out.stdout);
                    let detail = if !stderr.trim().is_empty() {
                        stderr.trim().to_string()
                    } else {
                        stdout.trim().to_string()
                    };
                    anyhow::bail!(
                        "mise use -g {}@{tv} 失败（退出码 {:?}）{}",
                        mise_info.tool_spec,
                        use_out.status.code(),
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(": {detail}")
                        }
                    );
                }
                let next_exe = resolve_mise_idis_exe(&mise_info.mise_bin, &exe_canon);
                let probed_ver = probe_binary_version(&next_exe).unwrap_or_else(|| tv.clone());
                let changed = force || probed_ver != current_ver || next_exe != exe_canon;
                let msg = if changed {
                    format!("已通过 mise 更新：v{current_ver} -> v{probed_ver}")
                } else {
                    format!("mise 已是目标版本：v{probed_ver}")
                };
                return Ok(UpdateApplyResult {
                    updated: changed,
                    from_version: current_ver,
                    to_version: probed_ver,
                    method: "mise",
                    next_exe,
                    message: msg,
                });
            }
            on_stage(&format!(
                "检测到由 mise 管理（{}），正在清理 idis 缓存并执行 mise upgrade --bump...",
                mise_info.tool_spec
            ));
            let _ = purge_mise_idis_cache(&mise_info.mise_bin);
            let mut up_cmd = Command::new(&mise_info.mise_bin);
            apply_mise_fresh_env(&mut up_cmd);
            let mut out = up_cmd
                .args(["upgrade", "--bump", &mise_info.tool_spec])
                .output()
                .with_context(|| format!("执行 `{}` 失败", mise_info.mise_bin.display()))?;
            if !out.status.success() {
                let err_s = String::from_utf8_lossy(&out.stderr);
                if err_s.contains("unexpected argument '--bump'") || err_s.contains("unknown flag") {
                    let mut fb_cmd = Command::new(&mise_info.mise_bin);
                    apply_mise_fresh_env(&mut fb_cmd);
                    out = fb_cmd
                        .args(["upgrade", &mise_info.tool_spec])
                        .output()
                        .with_context(|| format!("执行 `{}` 失败", mise_info.mise_bin.display()))?;
                }
            }
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let detail = if !stderr.trim().is_empty() {
                    stderr.trim().to_string()
                } else {
                    stdout.trim().to_string()
                };
                anyhow::bail!(
                    "mise 升级失败（退出码 {:?}）{}",
                    out.status.code(),
                    if detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {detail}")
                    }
                );
            }
            let mut next_exe = resolve_mise_idis_exe(&mise_info.mise_bin, &exe_canon);
            let mut probed_ver =
                probe_binary_version(&next_exe).unwrap_or_else(|| current_ver.clone());
            if let Some(latest_ver) = query_latest_github_version() {
                if version_is_newer(&latest_ver, &probed_ver) || (force && probed_ver == current_ver)
                {
                    on_stage(&format!(
                        "mise upgrade 未拉取到最新版 v{latest_ver}，正在执行 mise use -g {}@{latest_ver}...",
                        mise_info.tool_spec
                    ));
                    let _ = purge_mise_idis_cache(&mise_info.mise_bin);
                    let mut use_cmd = Command::new(&mise_info.mise_bin);
                    apply_mise_fresh_env(&mut use_cmd);
                    let use_out = use_cmd
                        .args(["use", "-g", &format!("{}@{latest_ver}", mise_info.tool_spec)])
                        .output()
                        .with_context(|| format!("执行 `{}` 失败", mise_info.mise_bin.display()))?;
                    if !use_out.status.success() {
                        let stderr = String::from_utf8_lossy(&use_out.stderr);
                        let stdout = String::from_utf8_lossy(&use_out.stdout);
                        let detail = if !stderr.trim().is_empty() {
                            stderr.trim().to_string()
                        } else {
                            stdout.trim().to_string()
                        };
                        anyhow::bail!(
                            "mise use -g {}@{latest_ver} 失败（退出码 {:?}）{}",
                            mise_info.tool_spec,
                            use_out.status.code(),
                            if detail.is_empty() {
                                String::new()
                            } else {
                                format!(": {detail}")
                            }
                        );
                    }
                    next_exe = resolve_mise_idis_exe(&mise_info.mise_bin, &exe_canon);
                    probed_ver = probe_binary_version(&next_exe).unwrap_or(latest_ver);
                }
            }
            let changed = force || probed_ver != current_ver || next_exe != exe_canon;
            let msg = if changed {
                format!("已通过 mise 更新：v{current_ver} -> v{probed_ver}")
            } else {
                format!("mise 已是最新版本：v{probed_ver}")
            };
            return Ok(UpdateApplyResult {
                updated: changed,
                from_version: current_ver,
                to_version: probed_ver,
                method: "mise",
                next_exe,
                message: msg,
            });
        }
    }

    on_stage("正在查询 GitHub 发行版...");
    let asset = platform_asset_for(std::env::consts::OS, std::env::consts::ARCH)?;
    let api_url = match target_version {
        Some(v) => {
            let tag = normalize_release_tag(v)?;
            format!("https://api.github.com/repos/{GITHUB_REPO}/releases/tags/{tag}")
        }
        None => format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest"),
    };
    let meta_str = http_get_text(&api_url)?;
    let meta: serde_json::Value =
        serde_json::from_str(&meta_str).context("解析 GitHub Release 元数据失败")?;
    let tag_name = meta
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("GitHub Release 响应缺少 tag_name"))?;
    let target_ver = tag_name.trim_start_matches(['v', 'V']).to_string();

    let already_latest = match (parse_semver(&current_ver), parse_semver(&target_ver)) {
        (Some(cur), Some(tgt)) => cur >= tgt,
        _ => current_ver == target_ver,
    };
    if already_latest && !force {
        return Ok(UpdateApplyResult {
            updated: false,
            from_version: current_ver.clone(),
            to_version: target_ver,
            method: "github_release",
            next_exe: exe_canon,
            message: format!("当前已是最新版本：v{current_ver}"),
        });
    }

    let assets = meta
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("GitHub Release {tag_name} 未包含任何发行文件"))?;
    let archive_url = assets
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(asset.archive_name))
        .and_then(|a| a.get("browser_download_url").and_then(|u| u.as_str()))
        .ok_or_else(|| {
            anyhow!(
                "Release {tag_name} 中未找到匹配当前平台的发行包 {}",
                asset.archive_name
            )
        })?;
    let sums_url = assets
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some("SHA256SUMS.txt"))
        .and_then(|a| a.get("browser_download_url").and_then(|u| u.as_str()))
        .ok_or_else(|| anyhow!("Release {tag_name} 缺少 SHA256SUMS.txt 校验文件，拒绝跳过校验"))?;

    let tmp_dir = crate::util::create_private_temp_dir("idis-update")
        .context("创建安全更新临时目录失败")?;
    let result = (|| -> Result<()> {
        let archive_path = tmp_dir.join(asset.archive_name);
        on_stage(&format!("正在下载 {} ({tag_name})...", asset.archive_name));
        http_download_file(archive_url, &archive_path)?;

        on_stage("正在校验安装包 SHA-256 签名...");
        let sums_text = http_get_text(sums_url)?;
        let expected_sha = lookup_sha256_in_sums(&sums_text, asset.archive_name).ok_or_else(|| {
            anyhow!(
                "SHA256SUMS.txt 中未找到 {} 的校验记录",
                asset.archive_name
            )
        })?;
        let archive_bytes = std::fs::read(&archive_path).context("读取下载的压缩包失败")?;
        let actual_sha = crate::util::hex_lower(&crate::util::sha256(&archive_bytes));
        if actual_sha != expected_sha {
            anyhow::bail!("SHA-256 校验失败，已中止替换");
        }

        on_stage("正在解压并原子替换程序文件...");
        let extract_dir = tmp_dir.join("extract");
        std::fs::create_dir(&extract_dir)?;
        if asset.is_zip {
            let tar_ok = Command::new("tar")
                .args([
                    "-xf",
                    &archive_path.display().to_string(),
                    "-C",
                    &extract_dir.display().to_string(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !tar_ok {
                let archive_ps = archive_path.display().to_string().replace('\'', "''");
                let extract_ps = extract_dir.display().to_string().replace('\'', "''");
                let ps = Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-Command",
                        &format!(
                            "Expand-Archive -LiteralPath '{archive_ps}' -DestinationPath '{extract_ps}' -Force"
                        ),
                    ])
                    .output()
                    .context("解压 zip 失败")?;
                if !ps.status.success() {
                    anyhow::bail!("解压 {} 失败", asset.archive_name);
                }
            }
        } else {
            let tar_out = Command::new("tar")
                .args([
                    "-xzf",
                    &archive_path.display().to_string(),
                    "-C",
                    &extract_dir.display().to_string(),
                ])
                .output()
                .context("调用 tar 解压安装包失败")?;
            if !tar_out.status.success() {
                anyhow::bail!("解压 {} 失败", asset.archive_name);
            }
        }
        let extracted_bin = extract_dir.join(asset.artifact_dir).join(asset.bin_name);
        replace_binary_in_place(&exe_canon, &extracted_bin)?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result?;

    Ok(UpdateApplyResult {
        updated: true,
        from_version: current_ver.clone(),
        to_version: target_ver.clone(),
        method: "github_release",
        next_exe: exe_canon,
        message: format!("已更新：v{current_ver} -> v{target_ver}"),
    })
}

pub fn run_update_command(args: UpdateArgs) -> Result<()> {
    if args.check {
        let exe_raw = std::env::current_exe().context("无法获取当前 idis 可执行文件路径")?;
        let exe_canon = exe_raw.canonicalize().unwrap_or_else(|_| exe_raw.clone());
        if !args.no_mise {
            if let Some(mise_info) = detect_mise_management(&exe_canon)
                .or_else(|| detect_mise_management(&exe_raw))
            {
                return run_mise_update(&mise_info, &args, &exe_canon);
            }
        }
        let current_ver = env!("CARGO_PKG_VERSION");
        println!("正在查询 GitHub Release（当前版本 v{current_ver}）...");
        let chk = check_release_info(args.version.as_deref())?;
        if !chk.update_available && !args.force && args.version.is_none() {
            println!(
                "当前已是最新版本：v{current_ver}（远端最新：v{}）",
                chk.latest_version
            );
            return Ok(());
        }
        println!(
            "发现可用版本：v{}（当前：v{current_ver}）\n  目标二进制：{}\n  发布页：{}",
            chk.latest_version,
            exe_canon.display(),
            chk.release_url.as_deref().unwrap_or("-")
        );
        return Ok(());
    }

    let res = perform_self_update_structured_with_options(
        args.version.as_deref(),
        args.force,
        args.no_mise,
        |stage| println!("{stage}"),
    )?;
    println!("{}", res.message);
    if res.updated {
        println!("  目标二进制：{}", res.next_exe.display());
    }
    if args.migrate || args.reload_daemon {
        run_post_update_daemon_action(&res.next_exe, args.migrate, args.reload_daemon)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_mise_tool_from_install_and_shim_paths() {
        assert_eq!(
            infer_mise_tool_from_path(Path::new(
                "/Users/demo/.local/share/mise/installs/github-mrlyc-idis/0.5.5/idis"
            ))
            .as_deref(),
            Some("github:MrLYC/idis")
        );
        assert_eq!(
            infer_mise_tool_from_path(Path::new(
                "/Users/demo/.local/share/mise/installs/github-mr-lyc-idis/0.6.0/idis"
            ))
            .as_deref(),
            Some("github:MrLYC/idis")
        );
        assert_eq!(
            infer_mise_tool_from_path(Path::new(
                "/home/demo/.local/share/mise/installs/ubi-mrlyc-idis/0.5.5/idis"
            ))
            .as_deref(),
            Some("ubi:MrLYC/idis")
        );
        assert_eq!(
            infer_mise_tool_from_path(Path::new(
                "/home/demo/.local/share/mise/installs/ubi-mr-lyc-idis/0.6.0/idis"
            ))
            .as_deref(),
            Some("ubi:MrLYC/idis")
        );
        assert_eq!(
            infer_mise_tool_from_path(Path::new(
                "C:\\Users\\demo\\AppData\\Local\\mise\\shims\\idis.exe"
            ))
            .as_deref(),
            Some("idis")
        );
        assert_eq!(
            infer_mise_tool_from_path(Path::new("/usr/local/bin/idis")),
            None
        );
    }

    #[test]
    fn purge_mise_idis_cache_only_removes_idis_entries() {
        let dir = std::env::temp_dir().join(format!("idis-mise-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("github")).unwrap();
        std::fs::create_dir_all(dir.join("github-mr-lyc-idis")).unwrap();
        std::fs::create_dir_all(dir.join("idis")).unwrap();
        std::fs::create_dir_all(dir.join("redis")).unwrap();
        std::fs::create_dir_all(dir.join("node")).unwrap();

        let idis_gh_cache = dir
            .join("github")
            .join("https-api-github-com-mr-lyc-idis-releases-67143.msgpack.z");
        let other_gh_cache = dir
            .join("github")
            .join("https-api-github-com-jdx-mise-releases-67143.msgpack.z");
        let idis_remote = dir
            .join("github-mr-lyc-idis")
            .join("remote_versions-67143.msgpack.z");
        let idis_alias = dir.join("idis").join("remote_versions-67143.msgpack.z");
        let redis_remote = dir.join("redis").join("remote_versions-67143.msgpack.z");
        let node_remote = dir.join("node").join("remote_versions-67143.msgpack.z");

        for f in [
            &idis_gh_cache,
            &other_gh_cache,
            &idis_remote,
            &idis_alias,
            &redis_remote,
            &node_remote,
        ] {
            std::fs::write(f, b"cached").unwrap();
        }

        let removed = purge_mise_idis_cache_in_dir(&dir);
        assert_eq!(removed, 3);
        assert!(!idis_gh_cache.exists());
        assert!(!dir.join("github-mr-lyc-idis").exists());
        assert!(!dir.join("idis").exists());
        // Unrelated tools (including `redis`, which contains substring `dis`) MUST survive.
        assert!(other_gh_cache.exists());
        assert!(redis_remote.exists());
        assert!(node_remote.exists());

        assert!(version_is_newer("0.6.3", "0.6.0"));
        assert!(!version_is_newer("0.6.3", "0.6.3"));
        assert!(!version_is_newer("0.6.0", "0.6.3"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_mise_tool_in_ls_json_matches_install_path_or_key() {
        let json = r#"{
            "github:MrLYC/idis": [
                {"version": "0.5.5", "install_path": "/home/demo/.local/share/mise/installs/github-mrlyc-idis/0.5.5", "installed": true}
            ],
            "node": [
                {"version": "22.0.0", "install_path": "/home/demo/.local/share/mise/installs/node/22.0.0", "installed": true}
            ]
        }"#;
        let exe = Path::new("/home/demo/.local/share/mise/installs/github-mrlyc-idis/0.5.5/bin/idis");
        assert_eq!(
            find_mise_tool_in_ls_json(json, exe).as_deref(),
            Some("github:MrLYC/idis")
        );
    }

    #[test]
    fn sha256sums_lookup_and_semver_parse_work() {
        let sums = "\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  idis-macos-arm64.tar.gz\n\
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *idis-windows-x86_64.zip\n";
        assert_eq!(
            lookup_sha256_in_sums(sums, "idis-macos-arm64.tar.gz").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            lookup_sha256_in_sums(sums, "idis-windows-x86_64.zip").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
        assert_eq!(lookup_sha256_in_sums(sums, "missing.tar.gz"), None);

        assert_eq!(parse_semver("v0.5.5"), Some((0, 5, 5)));
        assert_eq!(parse_semver("0.5.6-rc1"), Some((0, 5, 6)));
        assert!(parse_semver("v0.5.6") > parse_semver("v0.5.5"));
        assert_eq!(extract_version_from_cli_output("idis 0.5.6\n").as_deref(), Some("0.5.6"));
        assert_eq!(extract_version_from_cli_output("idis v1.0.2").as_deref(), Some("1.0.2"));
    }

    #[test]
    fn replace_binary_in_place_atomically_swaps_contents() {
        let dir = std::env::temp_dir().join(format!("idis-update-replace-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("idis-bin");
        let fresh = dir.join("idis-new");
        std::fs::write(&target, b"old-binary-v0.5.5").unwrap();
        std::fs::write(&fresh, b"new-binary-v0.5.6").unwrap();

        replace_binary_in_place(&target, &fresh).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new-binary-v0.5.6");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_url_and_tag_validation_block_non_github_and_traversal() {
        assert!(validate_github_release_url(
            "https://api.github.com/repos/MrLYC/idis/releases/latest"
        )
        .is_ok());
        assert!(validate_github_release_url(
            "https://objects.githubusercontent.com/github-production-release-asset-123/foo"
        )
        .is_ok());
        assert!(validate_github_release_url("http://github.com/MrLYC/idis").is_err());
        assert!(validate_github_release_url("file:///etc/passwd").is_err());
        assert!(validate_github_release_url("https://evil.example.com/idis.tar.gz").is_err());

        assert_eq!(normalize_release_tag("0.6.4").unwrap(), "v0.6.4");
        assert_eq!(normalize_release_tag("v0.6.4-rc.1").unwrap(), "v0.6.4-rc.1");
        assert!(normalize_release_tag("../evil").is_err());
        assert!(normalize_release_tag("").is_err());
    }
}
