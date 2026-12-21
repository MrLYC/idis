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
const GITHUB_RELEASES_ATOM_URL: &str = "https://github.com/MrLYC/idis/releases.atom";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseNoteEntry {
    pub version: String,
    pub tag: String,
    pub title: String,
    pub published_at: String,
    pub url: String,
    pub notes: String,
}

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
    pub owner_home: Option<PathBuf>,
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

/// Strip Windows extended-length verbatim path prefixes (`\\?\` / `\\?\UNC\`) returned by
/// `std::fs::canonicalize()` so downstream Win32 APIs and external tools (`mise`, `netsh`)
/// never encounter `\\?\` paths mixed with separators or rejected by CLI parsers.
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"UNC\")) {
            return PathBuf::from(format!(r"\\{}", &rest[4..]));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn canonicalize_clean(path: &Path) -> PathBuf {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim_prefix(&resolved)
}

fn join_path_segments(base: &Path, segments: &[&str]) -> PathBuf {
    segments
        .iter()
        .fold(base.to_path_buf(), |acc, seg| acc.join(seg))
}

fn join_path_segments_for_target(base: &Path, segments: &[&str], is_windows: bool) -> PathBuf {
    if is_windows != cfg!(windows) {
        let sep = if is_windows { '\\' } else { '/' };
        let mut out = base
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_string();
        for seg in segments {
            if !out.is_empty() {
                out.push(sep);
            }
            out.push_str(seg);
        }
        PathBuf::from(out)
    } else {
        join_path_segments(base, segments)
    }
}

/// Infer the owning user's home directory from a `mise` install or shim path on either
/// Windows (`C:\Users\<user>\AppData\Local\mise\...`) or Unix (`/Users/<user>/.local/share/mise/...`).
pub fn infer_owner_home_from_mise_path(exe_path: &Path) -> Option<PathBuf> {
    let clean = strip_windows_verbatim_prefix(exe_path);
    let raw = clean.to_string_lossy();
    let norm = raw.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    for marker in ["/appdata/local/mise/", "/.local/share/mise/"] {
        if let Some(idx) = lower.find(marker) {
            let rest = &lower[idx + marker.len()..];
            if !rest.is_empty() {
                let prefix = raw[..idx].trim_end_matches(['/', '\\']);
                if !prefix.is_empty() && !(prefix.len() == 2 && prefix.ends_with(':')) {
                    return Some(PathBuf::from(prefix));
                }
            }
        }
    }
    None
}

const WINDOWS_MISE_CANDIDATE_SEGMENTS: &[&[&str]] = &[
    &["AppData", "Local", "mise", "bin", "mise.exe"],
    &["AppData", "Local", "Microsoft", "WinGet", "Links", "mise.exe"],
    &["scoop", "shims", "mise.exe"],
    &[".local", "bin", "mise.exe"],
    &[".local", "share", "mise", "bin", "mise.exe"],
    &[".cargo", "bin", "mise.exe"],
];

const UNIX_MISE_CANDIDATE_SEGMENTS: &[&[&str]] = &[
    &[".local", "bin", "mise"],
    &[".local", "share", "mise", "bin", "mise"],
    &[".cargo", "bin", "mise"],
    &[".cmdr", "bin", "mise"],
    &[".asdf", "shims", "mise"],
];

const WINDOWS_MISE_SYSTEM_PATHS: &[&str] = &[
    r"C:\ProgramData\chocolatey\bin\mise.exe",
    r"C:\Program Files\mise\bin\mise.exe",
];

const UNIX_MISE_SYSTEM_PATHS: &[&str] = &[
    "/opt/homebrew/bin/mise",
    "/usr/local/bin/mise",
    "/usr/bin/mise",
];

fn build_mise_candidate_paths(candidate_homes: &[PathBuf], is_windows: bool) -> Vec<PathBuf> {
    let rel_segments = if is_windows {
        WINDOWS_MISE_CANDIDATE_SEGMENTS
    } else {
        UNIX_MISE_CANDIDATE_SEGMENTS
    };
    let sys_paths = if is_windows {
        WINDOWS_MISE_SYSTEM_PATHS
    } else {
        UNIX_MISE_SYSTEM_PATHS
    };
    let mut out = Vec::new();
    for home in candidate_homes {
        let clean_home = strip_windows_verbatim_prefix(home);
        for segs in rel_segments {
            out.push(join_path_segments_for_target(&clean_home, segs, is_windows));
        }
    }
    for sys in sys_paths {
        out.push(PathBuf::from(sys));
    }
    out
}

fn paths_differ_for_target(a: &Path, b: Option<&Path>, is_windows: bool) -> bool {
    let Some(b) = b else {
        return true;
    };
    if is_windows {
        let na = a
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let nb = b
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        na != nb
    } else {
        a != b
    }
}

fn paths_differ(a: &Path, b: Option<&Path>) -> bool {
    paths_differ_for_target(a, b, cfg!(windows))
}

fn merge_trusted_config_paths(
    config_dir: &Path,
    existing: Option<&str>,
    is_windows: bool,
) -> String {
    let sep = if is_windows { ';' } else { ':' };
    let config_str = config_dir.to_string_lossy().to_string();
    let mut parts: Vec<String> = vec![config_str.clone()];
    if let Some(prev) = existing {
        for raw in prev.split(sep) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !parts
                .iter()
                .any(|p| !paths_differ_for_target(Path::new(p), Some(Path::new(trimmed)), is_windows))
            {
                parts.push(trimmed.to_string());
            }
        }
    }
    parts.join(&sep.to_string())
}

fn build_mise_owner_env_pairs(
    owner_home: Option<&Path>,
    current_home: Option<&Path>,
    existing_trusted: Option<&str>,
    is_windows: bool,
) -> Vec<(&'static str, String)> {
    let mut envs = Vec::new();
    let owner_clean = owner_home.map(strip_windows_verbatim_prefix);
    let current_clean = current_home.map(strip_windows_verbatim_prefix);
    let effective_home = owner_clean.as_ref().or(current_clean.as_ref());

    if let Some(owner) = owner_clean.as_ref() {
        if paths_differ_for_target(owner, current_clean.as_deref(), is_windows) {
            if is_windows {
                let local_app_data = join_path_segments_for_target(owner, &["AppData", "Local"], true);
                let roaming_app_data =
                    join_path_segments_for_target(owner, &["AppData", "Roaming"], true);
                let mise_data = join_path_segments_for_target(&local_app_data, &["mise"], true);
                let mise_cache = join_path_segments_for_target(&mise_data, &["cache"], true);
                let mise_cfg = join_path_segments_for_target(owner, &[".config", "mise"], true);
                envs.push(("USERPROFILE", owner.to_string_lossy().into_owned()));
                envs.push(("HOME", owner.to_string_lossy().into_owned()));
                envs.push(("LOCALAPPDATA", local_app_data.to_string_lossy().into_owned()));
                envs.push(("APPDATA", roaming_app_data.to_string_lossy().into_owned()));
                envs.push(("MISE_DATA_DIR", mise_data.to_string_lossy().into_owned()));
                envs.push(("MISE_STATE_DIR", mise_data.to_string_lossy().into_owned()));
                envs.push(("MISE_CACHE_DIR", mise_cache.to_string_lossy().into_owned()));
                envs.push(("MISE_CONFIG_DIR", mise_cfg.to_string_lossy().into_owned()));
            } else {
                let mise_data =
                    join_path_segments_for_target(owner, &[".local", "share", "mise"], false);
                let mise_state =
                    join_path_segments_for_target(owner, &[".local", "state", "mise"], false);
                let mise_cache = join_path_segments_for_target(owner, &[".cache", "mise"], false);
                let mise_cfg = join_path_segments_for_target(owner, &[".config", "mise"], false);
                envs.push(("HOME", owner.to_string_lossy().into_owned()));
                envs.push(("MISE_DATA_DIR", mise_data.to_string_lossy().into_owned()));
                envs.push(("MISE_STATE_DIR", mise_state.to_string_lossy().into_owned()));
                envs.push(("MISE_CACHE_DIR", mise_cache.to_string_lossy().into_owned()));
                envs.push(("MISE_CONFIG_DIR", mise_cfg.to_string_lossy().into_owned()));
            }
        }
    }

    // Always trust the owning user's global `~/.config/mise` directory and run non-interactively
    // so Windows LocalSystem / Unix service upgrades never fail with:
    // `Config files in ~/.config/mise/config.toml are not trusted`.
    if let Some(home) = effective_home {
        let cfg_dir = join_path_segments_for_target(home, &[".config", "mise"], is_windows);
        let merged = merge_trusted_config_paths(&cfg_dir, existing_trusted, is_windows);
        envs.push(("MISE_TRUSTED_CONFIG_PATHS", merged));
    }
    envs.push(("MISE_YES", "1".to_string()));
    envs
}

fn apply_mise_owner_env(cmd: &mut Command, owner_home: Option<&Path>) {
    let current_home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let existing_trusted = std::env::var("MISE_TRUSTED_CONFIG_PATHS").ok();
    for (k, v) in build_mise_owner_env_pairs(
        owner_home,
        current_home.as_deref(),
        existing_trusted.as_deref(),
        cfg!(windows),
    ) {
        cmd.env(k, v);
    }
}

/// Find the `mise` executable in PATH, current user's home, or the owning user's home inferred
/// from `exe_path` (essential when running under Windows LocalSystem service).
pub fn find_mise_cli_for_exe(exe_path: Option<&Path>) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { "mise.exe" } else { "mise" };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = strip_windows_verbatim_prefix(&dir.join(bin_name));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let mut candidate_homes: Vec<PathBuf> = Vec::new();
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let hp = strip_windows_verbatim_prefix(&PathBuf::from(h));
        if !hp.as_os_str().is_empty() {
            candidate_homes.push(hp);
        }
    }
    if let Some(owner) = exe_path.and_then(infer_owner_home_from_mise_path) {
        if !candidate_homes
            .iter()
            .any(|existing| !paths_differ(existing, Some(&owner)))
        {
            candidate_homes.push(owner);
        }
    }
    build_mise_candidate_paths(&candidate_homes, cfg!(windows))
        .into_iter()
        .find(|cand| cand.is_file())
}

/// Find the `mise` executable in PATH or common user install paths.
pub fn find_mise_cli() -> Option<PathBuf> {
    find_mise_cli_for_exe(std::env::current_exe().ok().as_deref())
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

fn collect_mise_cache_dirs(mise_bin: &Path, owner_home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |pb: PathBuf| {
        let clean = strip_windows_verbatim_prefix(&pb);
        if clean.is_dir() {
            let key = canonicalize_clean(&clean);
            if !dirs.iter().any(|d| canonicalize_clean(d) == key) {
                dirs.push(clean);
            }
        }
    };
    let mut cache_cmd = Command::new(mise_bin);
    apply_mise_owner_env(&mut cache_cmd, owner_home);
    if let Ok(out) = cache_cmd.args(["cache", "path"]).output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                push_unique(PathBuf::from(p));
            }
        }
    }
    if let Some(env_dir) = std::env::var_os("MISE_CACHE_DIR") {
        push_unique(PathBuf::from(env_dir));
    }
    if let Some(owner) = owner_home {
        if cfg!(windows) {
            push_unique(owner.join("AppData").join("Local").join("mise").join("cache"));
        } else {
            push_unique(owner.join("Library/Caches/mise"));
            push_unique(owner.join(".cache/mise"));
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        let hp = PathBuf::from(&home);
        push_unique(hp.join("Library/Caches/mise"));
        push_unique(hp.join(".cache/mise"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
            push_unique(PathBuf::from(xdg).join("mise"));
        }
        if let Some(home) = std::env::var_os("HOME") {
            push_unique(PathBuf::from(home).join(".cache/mise"));
        }
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        push_unique(PathBuf::from(local).join("mise").join("cache"));
    }
    dirs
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

fn purge_mise_idis_cache(mise_bin: &Path, owner_home: Option<&Path>) -> usize {
    collect_mise_cache_dirs(mise_bin, owner_home)
        .into_iter()
        .map(|dir| purge_mise_idis_cache_in_dir(&dir))
        .sum()
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
}

fn apply_mise_fresh_env(cmd: &mut Command, owner_home: Option<&Path>) {
    apply_mise_owner_env(cmd, owner_home);
    cmd.env("MISE_FETCH_REMOTE_VERSIONS_CACHE", "0s")
        .env("MISE_USE_VERSIONS_HOST", "0");
    if let Some(home) = owner_home
        .filter(|p| p.is_dir())
        .map(Path::to_path_buf)
        .or_else(home_dir)
    {
        cmd.current_dir(home);
    }
}

fn resolve_mise_idis_exe(
    mise_bin: &Path,
    owner_home: Option<&Path>,
    expected_version: Option<&str>,
    fallback: &Path,
) -> PathBuf {
    let mut cmd = Command::new(mise_bin);
    apply_mise_owner_env(&mut cmd, owner_home);
    if let Some(home) = owner_home
        .filter(|p| p.is_dir())
        .map(Path::to_path_buf)
        .or_else(home_dir)
    {
        cmd.current_dir(home);
    }
    if let Some(found) = cmd
        .args(["which", "idis"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| strip_windows_verbatim_prefix(Path::new(&s)))
        .filter(|p| p.is_file())
    {
        if expected_version.is_none()
            || probe_binary_version(&found).as_deref() == expected_version
        {
            return found;
        }
    }
    if let Some(ver) = expected_version {
        let bin_name = if cfg!(windows) { "idis.exe" } else { "idis" };
        // Probe sibling `<tool_dir>/<ver>/idis` relative to current install path (works even if
        // `mise which` is affected by a local mise.toml or unset shims).
        if let Some(tool_dir) = fallback.parent().and_then(|p| p.parent()) {
            for rel in [
                PathBuf::from(ver).join(bin_name),
                PathBuf::from(ver).join("bin").join(bin_name),
            ] {
                let cand = strip_windows_verbatim_prefix(&tool_dir.join(rel));
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    strip_windows_verbatim_prefix(fallback)
}

fn probe_binary_version(exe: &Path) -> Option<String> {
    Command::new(exe)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| extract_version_from_cli_output(&String::from_utf8_lossy(&o.stdout)))
}

fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_end) = input[i..].find(';') {
                let entity = &input[i + 1..i + rel_end];
                let decoded = match entity {
                    "amp" => Some("&".to_string()),
                    "lt" => Some("<".to_string()),
                    "gt" => Some(">".to_string()),
                    "quot" => Some("\"".to_string()),
                    "apos" => Some("'".to_string()),
                    "nbsp" => Some(" ".to_string()),
                    s if s.starts_with("#x") || s.starts_with("#X") => {
                        u32::from_str_radix(&s[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                    }
                    s if s.starts_with('#') => s[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string()),
                    _ => None,
                };
                if let Some(rep) = decoded {
                    out.push_str(&rep);
                    i += rel_end + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Convert a GitHub Release Atom `<content type="html">` fragment into safe plain text
/// suitable for terminal output and Preact text nodes (zero raw HTML / zero XSS surface).
pub fn html_fragment_to_plain_text(html: &str) -> String {
    const MAX_NOTES_CHARS: usize = 4000;
    let mut out = String::with_capacity(html.len().min(MAX_NOTES_CHARS));
    let mut i = 0usize;
    let bytes = html.as_bytes();
    let mut skip_until_close: Option<&'static str> = None;

    while i < bytes.len() {
        if let Some(close_tag) = skip_until_close {
            let tail_low = html[i..].to_ascii_lowercase();
            if let Some(pos) = tail_low.find(close_tag) {
                i += pos + close_tag.len();
                skip_until_close = None;
                continue;
            }
            break;
        }
        if bytes[i] == b'<' {
            if let Some(rel_end) = html[i..].find('>') {
                let raw_tag = html[i + 1..i + rel_end].trim();
                let tag_low = raw_tag.to_ascii_lowercase();
                let name = tag_low
                    .trim_start_matches('/')
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                let is_closing = tag_low.starts_with('/');
                if !is_closing && name == "script" {
                    skip_until_close = Some("</script>");
                } else if !is_closing && name == "style" {
                    skip_until_close = Some("</style>");
                } else if !is_closing && name == "li" {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str("• ");
                } else if matches!(
                    name,
                    "br" | "p" | "div" | "li" | "ul" | "ol" | "h1" | "h2" | "h3" | "h4" | "h5"
                        | "h6" | "pre" | "tr" | "blockquote" | "hr"
                ) && (is_closing || name == "br" || name == "hr")
                    && !out.ends_with('\n')
                {
                    out.push('\n');
                }
                i += rel_end + 1;
                continue;
            }
        }
        let ch = html[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    let decoded = decode_xml_entities(&out);
    let mut lines: Vec<String> = Vec::new();
    let mut prev_blank = false;
    for raw_line in decoded.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if !lines.is_empty() && !prev_blank {
                lines.push(String::new());
                prev_blank = true;
            }
        } else {
            lines.push(trimmed.to_string());
            prev_blank = false;
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let joined = lines.join("\n");
    if joined.chars().count() > MAX_NOTES_CHARS {
        let mut truncated: String = joined.chars().take(MAX_NOTES_CHARS).collect();
        truncated.push('…');
        truncated
    } else {
        joined
    }
}

fn extract_xml_tag_inner<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut search_from = 0usize;
    while let Some(rel) = block[search_from..].find(&open_prefix) {
        let start = search_from + rel;
        let after_name = start + open_prefix.len();
        let next_byte = block.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            search_from = after_name;
            continue;
        }
        let gt_rel = block[after_name..].find('>')?;
        let open_end = after_name + gt_rel;
        if block[after_name..open_end].trim_end().ends_with('/') {
            return Some("");
        }
        let content_start = open_end + 1;
        let close_rel = block[content_start..].find(&close_tag)?;
        return Some(&block[content_start..content_start + close_rel]);
    }
    None
}

fn extract_atom_entry_link(block: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = block[search_from..].find("<link") {
        let start = search_from + rel;
        let gt_rel = block[start..].find('>')?;
        let tag_str = &block[start..start + gt_rel + 1];
        if let Some(href_pos) = tag_str.find("href=\"") {
            let val_start = href_pos + "href=\"".len();
            if let Some(val_end) = tag_str[val_start..].find('"') {
                let raw_url = decode_xml_entities(&tag_str[val_start..val_start + val_end]);
                if validate_github_release_url(&raw_url).is_ok() {
                    return Some(raw_url);
                }
            }
        }
        search_from = start + gt_rel + 1;
    }
    None
}

/// Parse GitHub Releases Atom/RSS feed (`https://github.com/MrLYC/idis/releases.atom`)
/// into semver-sorted release entries with sanitized plain-text release notes.
pub fn parse_github_releases_atom(xml: &str) -> Vec<ReleaseNoteEntry> {
    let mut entries: Vec<ReleaseNoteEntry> = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_start) = xml[cursor..].find("<entry>") {
        let entry_start = cursor + rel_start + "<entry>".len();
        let Some(rel_end) = xml[entry_start..].find("</entry>") else {
            break;
        };
        let block = &xml[entry_start..entry_start + rel_end];
        cursor = entry_start + rel_end + "</entry>".len();

        let link = extract_atom_entry_link(block);
        let id_text = extract_xml_tag_inner(block, "id")
            .map(decode_xml_entities)
            .unwrap_or_default();
        let title_raw = extract_xml_tag_inner(block, "title")
            .map(decode_xml_entities)
            .unwrap_or_default();
        let updated = extract_xml_tag_inner(block, "updated")
            .map(|s| decode_xml_entities(s).trim().to_string())
            .unwrap_or_default();

        let tag_from_link = link.as_deref().and_then(|u| {
            u.rsplit_once("/releases/tag/")
                .map(|(_, t)| t.split(['?', '#']).next().unwrap_or("").trim().to_string())
                .filter(|t| !t.is_empty())
        });
        let tag_from_id = id_text
            .rsplit('/')
            .next()
            .map(|s| s.trim().to_string())
            .filter(|s| parse_semver(s).is_some());
        let tag = tag_from_link
            .or(tag_from_id)
            .unwrap_or_else(|| title_raw.trim().to_string());
        let version = tag.trim().trim_start_matches(['v', 'V']).to_string();
        if parse_semver(&version).is_none() {
            continue;
        }
        let title = if title_raw.trim().is_empty() {
            tag.clone()
        } else {
            title_raw.trim().to_string()
        };
        let url = link.unwrap_or_else(|| format!("https://github.com/{GITHUB_REPO}/releases/tag/{tag}"));
        let content_raw = extract_xml_tag_inner(block, "content").unwrap_or("");
        let decoded_html = decode_xml_entities(content_raw);
        let notes = html_fragment_to_plain_text(&decoded_html);

        entries.push(ReleaseNoteEntry {
            version,
            tag,
            title,
            published_at: updated,
            url,
            notes,
        });
    }

    entries.sort_by_key(|a| std::cmp::Reverse(parse_semver(&a.version)));
    entries
}

fn fetch_releases_from_atom() -> Result<Vec<ReleaseNoteEntry>> {
    let xml = http_get_text(GITHUB_RELEASES_ATOM_URL)?;
    let entries = parse_github_releases_atom(&xml);
    if entries.is_empty() {
        anyhow::bail!("版本检查未解析到有效版本条目");
    }
    Ok(entries)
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
    let exe_norm = canonicalize_clean(exe_path)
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

/// Resolve the effective source executable path used for `mise` detection:
/// when running inside the macOS persistent `.app` wrapper (`idis.app/Contents/MacOS/idis`),
/// follows the sibling `bundle-source.txt` breadcrumb back to the upstream `mise` binary.
pub fn resolve_effective_source_exe(exe_path: &Path) -> PathBuf {
    let resolved = crate::macos_codesign::read_bundle_source_binary(exe_path)
        .unwrap_or_else(|| exe_path.to_path_buf());
    strip_windows_verbatim_prefix(&resolved)
}

/// Detect whether the currently running `idis` binary is managed by `mise`.
pub fn detect_mise_management(exe_path: &Path) -> Option<MiseManagedInfo> {
    let effective_exe = resolve_effective_source_exe(exe_path);
    let path_hint = infer_mise_tool_from_path(&effective_exe)
        .or_else(|| infer_mise_tool_from_path(exe_path));
    let owner_home = infer_owner_home_from_mise_path(&effective_exe)
        .or_else(|| infer_owner_home_from_mise_path(exe_path));
    let mise_bin = find_mise_cli_for_exe(Some(&effective_exe)).or_else(|| {
        (effective_exe != exe_path)
            .then(|| find_mise_cli_for_exe(Some(exe_path)))
            .flatten()
    })?;

    // Query `mise ls --json` to retrieve the exact tool spec (`github:MrLYC/idis`, `ubi:...`, etc.).
    let mut ls_cmd = Command::new(&mise_bin);
    apply_mise_owner_env(&mut ls_cmd, owner_home.as_deref());
    let ls_tool = ls_cmd
        .args(["ls", "--json"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let txt = String::from_utf8_lossy(&o.stdout);
            find_mise_tool_in_ls_json(&txt, &effective_exe)
                .or_else(|| find_mise_tool_in_ls_json(&txt, exe_path))
        });

    if let Some(hint) = path_hint {
        return Some(MiseManagedInfo {
            mise_bin,
            tool_spec: ls_tool.unwrap_or(hint),
            reason: format!("当前二进制位于 mise 目录 ({})", effective_exe.display()),
            owner_home,
        });
    }

    // Also check if `mise which idis` resolves directly to our current executable (e.g. custom MISE_DATA_DIR).
    let mut which_cmd = Command::new(&mise_bin);
    apply_mise_owner_env(&mut which_cmd, owner_home.as_deref());
    if let Ok(out) = which_cmd.args(["which", "idis"]).output() {
        if out.status.success() {
            let which_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !which_str.is_empty() {
                let which_path = PathBuf::from(&which_str);
                let canon_which = canonicalize_clean(&which_path);
                let canon_exe = canonicalize_clean(&effective_exe);
                if canon_which == canon_exe {
                    return Some(MiseManagedInfo {
                        mise_bin,
                        tool_spec: ls_tool.unwrap_or_else(|| "idis".to_string()),
                        reason: format!("`mise which idis` 指向当前二进制 ({})", canon_exe.display()),
                        owner_home,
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

const EMBEDDED_RELEASE_PUBKEY_TXT: &str = include_str!("release_pubkey.txt");

pub(crate) fn parse_release_pubkey_hex(raw: &str) -> Result<Option<[u8; 32]>> {
    let cleaned: String = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if cleaned.is_empty() {
        return Ok(None);
    }
    let bytes = crate::util::decode_hex_32(&cleaned)
        .ok_or_else(|| anyhow!("内嵌发布公钥格式无效（需要 64 位十六进制 Ed25519 公钥）"))?;
    Ok(Some(bytes))
}

pub(crate) fn pinned_release_signing_pubkey() -> Result<Option<[u8; 32]>> {
    if let Some(env_hex) = option_env!("IDIS_RELEASE_PUBKEY_HEX") {
        if let Some(pk) = parse_release_pubkey_hex(env_hex)? {
            return Ok(Some(pk));
        }
    }
    parse_release_pubkey_hex(EMBEDDED_RELEASE_PUBKEY_TXT)
}

/// Parse a `SHA256SUMS.txt.sig` payload (Base64-encoded 64-byte RFC 8032 Ed25519 signature,
/// ignoring `#` comment lines and surrounding whitespace).
pub(crate) fn parse_ed25519_sig_text(sig_text: &str) -> Result<[u8; 64]> {
    use base64::Engine as _;
    let body: String = sig_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if body.is_empty() {
        anyhow::bail!("发布签名文件 SHA256SUMS.txt.sig 为空");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .context("发布签名 Base64 解码失败")?;
    let sig: [u8; 64] = decoded
        .try_into()
        .map_err(|_| anyhow!("发布签名长度无效（预期 64 字节 Ed25519 签名）"))?;
    Ok(sig)
}

pub(crate) fn verify_ed25519_signature(
    pubkey: &[u8; 32],
    message: &[u8],
    sig: &[u8; 64],
) -> Result<()> {
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey);
    key.verify(message, sig)
        .map_err(|_| anyhow!("发布签名 Ed25519 验签失败，文件可能被篡改，已中止升级"))
}

fn http_get_bytes(url: &str) -> Result<Vec<u8>> {
    validate_github_release_url(url)?;
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let accept_header = if url.ends_with(".atom") {
        "Accept: application/atom+xml, application/xml;q=0.9, */*;q=0.8"
    } else if url.ends_with(".txt") || url.ends_with(".sig") {
        "Accept: application/octet-stream, text/plain;q=0.9, */*;q=0.8"
    } else {
        "Accept: application/vnd.github+json"
    };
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
            accept_header,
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
    Ok(out.stdout)
}

fn http_get_text(url: &str) -> Result<String> {
    Ok(String::from_utf8_lossy(&http_get_bytes(url)?).into_owned())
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

/// Structured result from checking GitHub Releases (RSS/Atom primary, REST API fallback).
#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub recent_releases: Vec<ReleaseNoteEntry>,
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
            let exe_canon = canonicalize_clean(&exe_raw);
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

pub fn normalize_release_tag(raw: &str) -> Result<String> {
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

fn check_release_info_from_api(target_version: Option<&str>) -> Result<UpdateCheckResult> {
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
    let published_at = meta
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let release_notes = meta
        .get("body")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let title = meta
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| tag_name.to_string());
    let update_available = version_is_newer(&latest_ver, &current_ver);
    let entry = ReleaseNoteEntry {
        version: latest_ver.clone(),
        tag: tag_name.to_string(),
        title,
        published_at: published_at.clone().unwrap_or_default(),
        url: release_url
            .clone()
            .unwrap_or_else(|| format!("https://github.com/{GITHUB_REPO}/releases/tag/{tag_name}")),
        notes: release_notes.clone().unwrap_or_default(),
    };
    let mise = detect_mise_management_cached();
    Ok(UpdateCheckResult {
        current_version: current_ver,
        latest_version: latest_ver,
        update_available,
        release_url,
        release_notes,
        published_at,
        recent_releases: vec![entry],
        mise_managed: mise.is_some(),
        mise_tool: mise.map(|m| m.tool_spec),
    })
}

fn check_release_info(target_version: Option<&str>) -> Result<UpdateCheckResult> {
    let current_ver = env!("CARGO_PKG_VERSION").to_string();
    let mise = detect_mise_management_cached();

    if let Ok(entries) = fetch_releases_from_atom() {
        let selected = match target_version {
            Some(v) => {
                let norm = normalize_release_tag(v)?;
                let clean = norm.trim_start_matches(['v', 'V']);
                entries
                    .iter()
                    .find(|e| e.version == clean || e.tag.eq_ignore_ascii_case(&norm))
                    .cloned()
            }
            None => entries.first().cloned(),
        };
        if let Some(latest) = selected {
            let update_available = version_is_newer(&latest.version, &current_ver);
            let recent_releases: Vec<ReleaseNoteEntry> = if target_version.is_some() {
                vec![latest.clone()]
            } else {
                let newer: Vec<ReleaseNoteEntry> = entries
                    .iter()
                    .filter(|e| version_is_newer(&e.version, &current_ver))
                    .take(5)
                    .cloned()
                    .collect();
                if newer.is_empty() {
                    entries.into_iter().take(3).collect()
                } else {
                    newer
                }
            };
            return Ok(UpdateCheckResult {
                current_version: current_ver,
                latest_version: latest.version,
                update_available,
                release_url: Some(latest.url),
                release_notes: (!latest.notes.is_empty()).then_some(latest.notes),
                published_at: (!latest.published_at.is_empty()).then_some(latest.published_at),
                recent_releases,
                mise_managed: mise.is_some(),
                mise_tool: mise.map(|m| m.tool_spec),
            });
        }
    }

    // Fallback to GitHub REST API if the Atom feed is temporarily unreachable or lacks an old tag.
    check_release_info_from_api(target_version)
}

/// Perform self-update from the Web Admin background worker, reporting progress stages via `on_stage`
/// without writing raw child stdout/stderr to the daemon console.
pub fn perform_self_update_structured<F: FnMut(&str)>(
    force: bool,
    on_stage: F,
) -> Result<UpdateApplyResult> {
    perform_self_update_structured_with_options(None, force, false, on_stage)
}

/// Perform self-update targeting an explicit version (e.g. discovered from GitHub Releases RSS)
/// so `mise` installs that exact version directly without hitting its 24h stale releases cache.
pub fn perform_self_update_structured_with_version<F: FnMut(&str)>(
    target_version: Option<&str>,
    force: bool,
    on_stage: F,
) -> Result<UpdateApplyResult> {
    perform_self_update_structured_with_options(target_version, force, false, on_stage)
}

fn run_mise_use_global(mise_info: &MiseManagedInfo, resolved_ver: &str) -> Result<()> {
    let _ = purge_mise_idis_cache(&mise_info.mise_bin, mise_info.owner_home.as_deref());
    let mut use_cmd = Command::new(&mise_info.mise_bin);
    apply_mise_fresh_env(&mut use_cmd, mise_info.owner_home.as_deref());
    let use_out = use_cmd
        .args(["use", "-g", &format!("{}@{resolved_ver}", mise_info.tool_spec)])
        .output()
        .with_context(|| format!("执行 `{}` 失败", mise_info.mise_bin.display()))?;
    if !use_out.status.success() {
        let stderr = String::from_utf8_lossy(&use_out.stderr);
        let stdout = String::from_utf8_lossy(&use_out.stdout);
        let detail = [stderr.trim(), stdout.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("");
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        };
        anyhow::bail!(
            "mise use -g {}@{resolved_ver} 失败（退出码 {:?}）{suffix}",
            mise_info.tool_spec,
            use_out.status.code(),
        );
    }
    Ok(())
}

fn perform_mise_self_update<F: FnMut(&str)>(
    mise_info: &MiseManagedInfo,
    target_version: Option<&str>,
    force: bool,
    current_ver: &str,
    exe_canon: &Path,
    on_stage: &mut F,
) -> Result<UpdateApplyResult> {
    // Resolve the exact target version via GitHub Releases RSS first so we can pass
    // `<tool>@<exact_ver>` directly to `mise use -g`, completely bypassing mise's
    // 24-hour cached `/releases` list (`cache/github/*.msgpack.z`).
    let resolved_ver = match target_version {
        Some(v) => normalize_release_tag(v)?
            .trim_start_matches(['v', 'V'])
            .to_string(),
        None => {
            on_stage("正在获取最新版本号...");
            let chk = check_latest_release_info()?;
            chk.latest_version
        }
    };

    if target_version.is_none() && !force && !version_is_newer(&resolved_ver, current_ver) {
        return Ok(UpdateApplyResult {
            updated: false,
            from_version: current_ver.to_string(),
            to_version: resolved_ver,
            method: "mise",
            next_exe: exe_canon.to_path_buf(),
            message: format!("当前已是最新版本：v{current_ver}"),
        });
    }

    on_stage(&format!(
        "检测到由 mise 管理（{}），正在清理缓存并执行 mise use -g {}@{resolved_ver}...",
        mise_info.tool_spec, mise_info.tool_spec
    ));
    run_mise_use_global(mise_info, &resolved_ver)?;
    let next_exe = resolve_mise_idis_exe(
        &mise_info.mise_bin,
        mise_info.owner_home.as_deref(),
        Some(&resolved_ver),
        exe_canon,
    );
    let probed_ver = probe_binary_version(&next_exe).unwrap_or_else(|| resolved_ver.clone());
    if probed_ver != resolved_ver {
        anyhow::bail!(
            "mise 执行完成但当前激活二进制仍为 v{probed_ver}（目标 v{resolved_ver}，路径：{}），请检查当前目录是否存在锁定版本的 mise.toml",
            next_exe.display()
        );
    }
    let changed = force || probed_ver != current_ver || next_exe != exe_canon;
    if changed && crate::macos_codesign::is_persistent_codesign_configured() {
        on_stage("正在同步新版本至持久签名应用包并无感重签（保留 macOS 权限）...");
        crate::macos_codesign::ensure_macos_stable_bundle_if_configured(&next_exe, &probed_ver)?;
    }
    let msg = if changed {
        format!("已通过 mise 更新：v{current_ver} -> v{probed_ver}")
    } else {
        format!("mise 已是目标版本：v{probed_ver}")
    };
    Ok(UpdateApplyResult {
        updated: changed,
        from_version: current_ver.to_string(),
        to_version: probed_ver,
        method: "mise",
        next_exe,
        message: msg,
    })
}

pub(crate) fn validate_archive_entry_paths(listing: &str) -> Result<()> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim_end_matches(['\r', '\n']);
        if entry.is_empty() {
            continue;
        }
        count += 1;
        if entry.contains('\0') {
            anyhow::bail!("升级包包含非法空字符路径条目");
        }
        let bytes = entry.as_bytes();
        let has_drive_prefix =
            bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if entry.starts_with('/') || entry.starts_with('\\') || has_drive_prefix {
            anyhow::bail!("升级包包含非法绝对路径条目: {entry}");
        }
        if entry.split(['/', '\\']).any(|seg| seg == "..") {
            anyhow::bail!("升级包包含非法目录穿越条目: {entry}");
        }
    }
    if count == 0 {
        anyhow::bail!("升级包内容为空");
    }
    Ok(())
}

fn inspect_tar_archive_paths(archive_path: &Path, gzip: bool) -> Result<bool> {
    let flag = if gzip { "-tzf" } else { "-tf" };
    let Ok(out) = Command::new("tar")
        .args([flag, &archive_path.display().to_string()])
        .output()
    else {
        return Ok(false);
    };
    if !out.status.success() {
        return Ok(false);
    }
    let listing = String::from_utf8_lossy(&out.stdout);
    validate_archive_entry_paths(&listing)?;
    Ok(true)
}

pub(crate) fn verify_extracted_binary_containment(
    extract_dir: &Path,
    extracted_bin: &Path,
) -> Result<PathBuf> {
    let root_meta = std::fs::symlink_metadata(extract_dir).context("无法检查解压目录元数据")?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        anyhow::bail!("解压目录无效或为符号链接");
    }
    let rel = extracted_bin
        .strip_prefix(extract_dir)
        .map_err(|_| anyhow!("解压二进制路径越界"))?;
    let mut cur = extract_dir.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let meta = std::fs::symlink_metadata(&cur)
            .with_context(|| format!("解压目标缺失或不可访问: {}", cur.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("拒绝使用符号链接路径作为升级文件: {}", cur.display());
        }
    }
    let bin_meta = std::fs::symlink_metadata(extracted_bin).context("无法检查解压二进制元数据")?;
    if bin_meta.file_type().is_symlink() || !bin_meta.is_file() || bin_meta.len() == 0 {
        anyhow::bail!("解压后的二进制不是有效的非空常规文件");
    }
    let root_canon = canonicalize_clean(extract_dir);
    let bin_canon = canonicalize_clean(extracted_bin);
    if !bin_canon.starts_with(&root_canon) {
        anyhow::bail!("解压后的二进制 canonical 路径逃逸出临时目录");
    }
    Ok(bin_canon)
}

fn extract_release_archive(
    archive_path: &Path,
    extract_dir: &Path,
    asset: &PlatformAsset,
) -> Result<()> {
    if asset.is_zip {
        let tar_listed = inspect_tar_archive_paths(archive_path, false)?;
        let tar_ok = tar_listed
            && Command::new("tar")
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
        return Ok(());
    }
    if !inspect_tar_archive_paths(archive_path, true)? {
        anyhow::bail!("校验 {} 目录清单失败", asset.archive_name);
    }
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
    Ok(())
}

fn download_verify_and_replace_binary<F: FnMut(&str)>(
    asset: &PlatformAsset,
    tag_name: &str,
    archive_url: &str,
    sums_url: &str,
    sums_sig_url: Option<&str>,
    exe_canon: &Path,
    on_stage: &mut F,
) -> Result<()> {
    let tmp_dir = crate::util::create_private_temp_dir("idis-update")
        .context("创建安全更新临时目录失败")?;
    let result = (|| -> Result<()> {
        let archive_path = tmp_dir.join(asset.archive_name);
        on_stage(&format!("正在下载 {} ({tag_name})...", asset.archive_name));
        http_download_file(archive_url, &archive_path)?;

        on_stage("正在校验安装包 SHA-256 签名...");
        let sums_bytes = http_get_bytes(sums_url)?;
        if let Some(pubkey) = pinned_release_signing_pubkey()? {
            let sig_url = sums_sig_url.ok_or_else(|| {
                anyhow!("Release {tag_name} 缺少离线签名文件 SHA256SUMS.txt.sig，拒绝跳过验签")
            })?;
            on_stage("正在校验发行版 Ed25519 离线签名...");
            let sig_text = http_get_text(sig_url)?;
            let sig = parse_ed25519_sig_text(&sig_text)?;
            verify_ed25519_signature(&pubkey, &sums_bytes, &sig)?;
        } else {
            tracing::warn!(
                "当前构建未内嵌发布 Ed25519 公钥（src/release_pubkey.txt 为空），仅校验 HTTPS + SHA256SUMS.txt"
            );
        }
        let sums_text = String::from_utf8_lossy(&sums_bytes);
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
        extract_release_archive(&archive_path, &extract_dir, asset)?;
        let extracted_bin = extract_dir.join(asset.artifact_dir).join(asset.bin_name);
        let verified_bin = verify_extracted_binary_containment(&extract_dir, &extracted_bin)?;
        replace_binary_in_place(exe_canon, &verified_bin)?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result
}

fn perform_self_update_structured_with_options<F: FnMut(&str)>(
    target_version: Option<&str>,
    force: bool,
    no_mise: bool,
    mut on_stage: F,
) -> Result<UpdateApplyResult> {
    let current_ver = env!("CARGO_PKG_VERSION").to_string();
    let exe_raw = std::env::current_exe().context("无法获取当前 idis 可执行文件路径")?;
    let exe_canon = canonicalize_clean(&exe_raw);

    if !no_mise {
        if let Some(mise_info) = detect_mise_management_cached() {
            return perform_mise_self_update(
                &mise_info,
                target_version,
                force,
                &current_ver,
                &exe_canon,
                &mut on_stage,
            );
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
    let sums_sig_url = assets
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some("SHA256SUMS.txt.sig"))
        .and_then(|a| a.get("browser_download_url").and_then(|u| u.as_str()));

    download_verify_and_replace_binary(
        &asset,
        tag_name,
        archive_url,
        sums_url,
        sums_sig_url,
        &exe_canon,
        &mut on_stage,
    )?;

    if crate::macos_codesign::is_persistent_codesign_configured() {
        on_stage("正在复用持久签名身份重签应用包（保留 macOS 权限）...");
        if !crate::macos_codesign::resign_current_bundle_in_place(&target_ver)? {
            let _ = crate::macos_codesign::ensure_macos_stable_bundle_if_configured(
                &exe_canon,
                &target_ver,
            )?;
        }
    }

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
        let exe_canon = canonicalize_clean(&exe_raw);
        let current_ver = env!("CARGO_PKG_VERSION");
        println!("正在查询最新版本（当前版本 v{current_ver}）...");
        let chk = check_release_info(args.version.as_deref())?;
        if !chk.update_available && !args.force && args.version.is_none() {
            println!(
                "当前已是最新版本：v{current_ver}（远端最新：v{}）",
                chk.latest_version
            );
            return Ok(());
        }
        println!(
            "发现可用版本：v{}（当前：v{current_ver}）\n  管理方式：{}\n  目标二进制：{}\n  发布页：{}",
            chk.latest_version,
            if chk.mise_managed && !args.no_mise {
                format!("mise ({})", chk.mise_tool.as_deref().unwrap_or("idis"))
            } else {
                "单文件原地替换".to_string()
            },
            exe_canon.display(),
            chk.release_url.as_deref().unwrap_or("-")
        );
        if let Some(ref notes) = chk.release_notes {
            println!("\n更新日志 (v{}):\n{notes}", chk.latest_version);
        }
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

    #[test]
    fn parse_github_releases_atom_extracts_versions_notes_and_strips_html() {
        let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Release notes from idis</title>
  <entry>
    <id>tag:github.com,2008:Repository/1467764302/v0.6.3</id>
    <updated>2026-12-11T08:47:49Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/MrLYC/idis/releases/tag/v0.6.3"/>
    <title>v0.6.3</title>
    <content type="html">&lt;p&gt;Old release&lt;/p&gt;</content>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1467764302/v0.6.5</id>
    <updated>2026-12-12T10:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/MrLYC/idis/releases/tag/v0.6.5"/>
    <title>v0.6.5 &amp; Slim Binary</title>
    <content type="html">&lt;h2&gt;What&#39;s Changed&lt;/h2&gt;&lt;ul&gt;&lt;li&gt;Binary size -43%&lt;/li&gt;&lt;li&gt;GitHub RSS &amp;amp; mise exact version&lt;/li&gt;&lt;/ul&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;p&gt;&lt;strong&gt;Full Changelog&lt;/strong&gt;: &lt;a href=&quot;https://github.com/MrLYC/idis/compare/v0.6.4...v0.6.5&quot;&gt;v0.6.4...v0.6.5&lt;/a&gt;&lt;/p&gt;</content>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1467764302/nightly-bad</id>
    <updated>2026-12-12T11:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/MrLYC/idis/releases/tag/nightly-bad"/>
    <title>nightly</title>
    <content type="html">&lt;p&gt;Should be ignored&lt;/p&gt;</content>
  </entry>
</feed>"#;

        let entries = parse_github_releases_atom(atom);
        assert_eq!(entries.len(), 2, "non-semver tags must be skipped");
        // Sorted by semver descending even when feed order differs
        assert_eq!(entries[0].version, "0.6.5");
        assert_eq!(entries[0].tag, "v0.6.5");
        assert_eq!(entries[0].title, "v0.6.5 & Slim Binary");
        assert_eq!(entries[0].published_at, "2026-12-12T10:00:00Z");
        assert_eq!(
            entries[0].url,
            "https://github.com/MrLYC/idis/releases/tag/v0.6.5"
        );
        assert!(entries[0].notes.contains("What's Changed"));
        assert!(entries[0].notes.contains("• Binary size -43%"));
        assert!(entries[0].notes.contains("GitHub RSS & mise exact version"));
        assert!(entries[0].notes.contains("Full Changelog: v0.6.4...v0.6.5"));
        assert!(!entries[0].notes.contains("alert(1)"));
        assert!(!entries[0].notes.contains('<'));

        assert_eq!(entries[1].version, "0.6.3");
        assert_eq!(entries[1].notes, "Old release");
    }

    #[test]
    fn resolve_effective_source_exe_follows_macos_app_bundle_breadcrumb_for_mise() {
        let tmp = crate::util::create_private_temp_dir("idis-upd-bundle").unwrap();
        let mise_bin = tmp
            .join("mise")
            .join("installs")
            .join("github-mr-lyc-idis")
            .join("0.6.4")
            .join("idis");
        std::fs::create_dir_all(mise_bin.parent().unwrap()).unwrap();
        std::fs::write(&mise_bin, b"bin").unwrap();

        let bundle_dir = tmp.join("app_support").join("idis.app");
        let bundle_exe = crate::macos_codesign::sync_app_bundle_files(
            &bundle_dir,
            &mise_bin,
            "0.6.4",
            crate::macos_codesign::MACOS_BUNDLE_ID,
        )
        .unwrap();

        let effective = resolve_effective_source_exe(&bundle_exe);
        assert_eq!(
            infer_mise_tool_from_path(&effective).as_deref(),
            Some("github:MrLYC/idis")
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_unc_and_unix_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(
                r"\\?\C:\Users\alice\AppData\Local\mise\installs\github-mr-lyc-idis\0.8.2\idis.exe"
            )),
            PathBuf::from(
                r"C:\Users\alice\AppData\Local\mise\installs\github-mr-lyc-idis\0.8.2\idis.exe"
            )
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\filesrv\share\idis\idis.exe")),
            PathBuf::from(r"\\filesrv\share\idis\idis.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new("/home/alice/.local/share/mise/bin/idis")),
            PathBuf::from("/home/alice/.local/share/mise/bin/idis")
        );
    }

    #[test]
    fn infer_owner_home_from_mise_path_supports_windows_and_unix() {
        assert_eq!(
            infer_owner_home_from_mise_path(Path::new(
                r"C:\Users\example\AppData\Local\mise\installs\github-mr-lyc-idis\0.7.2\idis.exe"
            )),
            Some(PathBuf::from(r"C:\Users\example"))
        );
        assert_eq!(
            infer_owner_home_from_mise_path(Path::new(
                r"\\?\C:\Users\alice\AppData\Local\mise\installs\github-mr-lyc-idis\0.7.2\idis.exe"
            )),
            Some(PathBuf::from(r"C:\Users\alice"))
        );
        assert_eq!(
            infer_owner_home_from_mise_path(Path::new(
                r"C:\Users\example\AppData\Local\mise\shims\idis.exe"
            )),
            Some(PathBuf::from(r"C:\Users\example"))
        );
        assert_eq!(
            infer_owner_home_from_mise_path(Path::new(
                "/Users/alice/.local/share/mise/installs/github-mr-lyc-idis/0.7.2/idis"
            )),
            Some(PathBuf::from("/Users/alice"))
        );
        assert_eq!(
            infer_owner_home_from_mise_path(Path::new(
                "/home/alice/.local/share/mise/shims/idis"
            )),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(
            infer_owner_home_from_mise_path(Path::new("/usr/local/bin/idis")),
            None
        );
    }

    #[test]
    fn build_mise_candidate_paths_windows_has_no_forward_slashes_or_verbatim_prefix() {
        let candidates =
            build_mise_candidate_paths(&[PathBuf::from(r"\\?\C:\Users\alice")], true);
        assert!(!candidates.is_empty());
        for cand in &candidates {
            let s = cand.to_string_lossy();
            assert!(
                !s.contains('/'),
                "Windows mise candidate unexpectedly contained '/': {s}"
            );
            assert!(
                !s.starts_with(r"\\?\"),
                "Windows mise candidate unexpectedly retained verbatim prefix: {s}"
            );
        }
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Users\alice\AppData\Local\mise\bin\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Users\alice\AppData\Local\Microsoft\WinGet\Links\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Users\alice\scoop\shims\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Users\alice\.local\bin\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Users\alice\.local\share\mise\bin\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Users\alice\.cargo\bin\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\ProgramData\chocolatey\bin\mise.exe"
        )));
        assert!(candidates.contains(&PathBuf::from(
            r"C:\Program Files\mise\bin\mise.exe"
        )));
    }

    #[test]
    fn build_mise_owner_env_pairs_trusts_owner_config_under_windows_localsystem_and_unix() {
        let win_envs = build_mise_owner_env_pairs(
            Some(Path::new(r"\\?\C:\Users\alice")),
            Some(Path::new(r"C:\Windows\System32\config\systemprofile")),
            Some(r"C:\Tools\mise"),
            true,
        );
        let win_map: std::collections::HashMap<&str, String> = win_envs.into_iter().collect();
        assert_eq!(win_map["USERPROFILE"], r"C:\Users\alice");
        assert_eq!(win_map["LOCALAPPDATA"], r"C:\Users\alice\AppData\Local");
        assert_eq!(win_map["APPDATA"], r"C:\Users\alice\AppData\Roaming");
        assert_eq!(win_map["MISE_DATA_DIR"], r"C:\Users\alice\AppData\Local\mise");
        assert_eq!(win_map["MISE_STATE_DIR"], r"C:\Users\alice\AppData\Local\mise");
        assert_eq!(
            win_map["MISE_CACHE_DIR"],
            r"C:\Users\alice\AppData\Local\mise\cache"
        );
        assert_eq!(win_map["MISE_CONFIG_DIR"], r"C:\Users\alice\.config\mise");
        assert_eq!(
            win_map["MISE_TRUSTED_CONFIG_PATHS"],
            r"C:\Users\alice\.config\mise;C:\Tools\mise"
        );
        assert_eq!(win_map["MISE_YES"], "1");
        for val in win_map.values() {
            assert!(!val.contains('/'), "Windows mise env must not contain '/': {val}");
        }

        // Same-user invocation still trusts global ~/.config/mise without overriding HOME/DATA_DIR.
        let unix_same = build_mise_owner_env_pairs(
            Some(Path::new("/home/alice")),
            Some(Path::new("/home/alice")),
            Some("/home/alice/.config/mise:/opt/mise"),
            false,
        );
        let unix_map: std::collections::HashMap<&str, String> = unix_same.into_iter().collect();
        assert!(!unix_map.contains_key("HOME"));
        assert_eq!(
            unix_map["MISE_TRUSTED_CONFIG_PATHS"],
            "/home/alice/.config/mise:/opt/mise"
        );
        assert_eq!(unix_map["MISE_YES"], "1");
    }

    #[test]
    fn validate_archive_entry_paths_blocks_traversal_and_absolute_paths() {
        assert!(validate_archive_entry_paths("idis-pkg/idis\nidis-pkg/README.md\n").is_ok());
        assert!(validate_archive_entry_paths("").is_err());
        assert!(validate_archive_entry_paths("idis-pkg/../evil\n").is_err());
        assert!(validate_archive_entry_paths("..\\evil.exe\n").is_err());
        assert!(validate_archive_entry_paths("/etc/passwd\n").is_err());
        assert!(validate_archive_entry_paths(r"\Windows\System32\evil.dll").is_err());
        assert!(validate_archive_entry_paths(r"C:\evil.exe").is_err());
        assert!(validate_archive_entry_paths("idis-pkg/bad\0name").is_err());
    }

    #[test]
    fn verify_extracted_binary_containment_accepts_regular_and_rejects_symlink() {
        let dir = crate::util::create_private_temp_dir("idis-extract-test").unwrap();
        let pkg = dir.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        let bin = pkg.join("idis");
        std::fs::write(&bin, b"binary-bytes").unwrap();
        let ok_bin = verify_extracted_binary_containment(&dir, &bin).unwrap();
        assert_eq!(ok_bin, canonicalize_clean(&bin));

        // Empty file must fail.
        let empty = pkg.join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(verify_extracted_binary_containment(&dir, &empty).is_err());

        // Missing file must fail.
        assert!(verify_extracted_binary_containment(&dir, &pkg.join("missing")).is_err());

        #[cfg(unix)]
        {
            let outside = crate::util::create_private_temp_dir("idis-outside-test").unwrap();
            let target = outside.join("real");
            std::fs::write(&target, b"outside").unwrap();
            let sym_bin = pkg.join("sym_idis");
            std::os::unix::fs::symlink(&target, &sym_bin).unwrap();
            assert!(verify_extracted_binary_containment(&dir, &sym_bin).is_err());

            let sym_dir = dir.join("sym_pkg");
            std::os::unix::fs::symlink(&outside, &sym_dir).unwrap();
            assert!(verify_extracted_binary_containment(&dir, &sym_dir.join("real")).is_err());
            let _ = std::fs::remove_dir_all(&outside);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ed25519_release_signature_roundtrip_and_tamper_rejection() {
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let seed = [0x42u8; 32];
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let pub_txt = format!("# comment\n{}\n", crate::util::hex_lower(&pub_bytes));
        assert_eq!(parse_release_pubkey_hex(&pub_txt).unwrap(), Some(pub_bytes));
        assert_eq!(parse_release_pubkey_hex("# only comment\n  \n").unwrap(), None);
        assert!(parse_release_pubkey_hex("abcd").is_err());

        let msg = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  idis.tar.gz\n";
        let sig = kp.sign(msg);
        let sig_b64 = format!(
            "# sig comment\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(sig.as_ref())
        );
        let parsed_sig = parse_ed25519_sig_text(&sig_b64).unwrap();
        verify_ed25519_signature(&pub_bytes, msg, &parsed_sig).unwrap();

        // Tampered message must fail.
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(verify_ed25519_signature(&pub_bytes, &bad_msg, &parsed_sig).is_err());

        // Flipped signature byte must fail.
        let mut bad_sig = parsed_sig;
        bad_sig[0] ^= 0x80;
        assert!(verify_ed25519_signature(&pub_bytes, msg, &bad_sig).is_err());

        // Wrong public key must fail.
        let other_kp = Ed25519KeyPair::from_seed_unchecked(&[0x99u8; 32]).unwrap();
        let other_pub: [u8; 32] = other_kp.public_key().as_ref().try_into().unwrap();
        assert!(verify_ed25519_signature(&other_pub, msg, &parsed_sig).is_err());

        // Malformed / wrong-length sig must fail.
        assert!(parse_ed25519_sig_text("").is_err());
        assert!(parse_ed25519_sig_text("not-base64!!!").is_err());
        assert!(parse_ed25519_sig_text("AAAA").is_err());
    }
}
