//! Cross-platform background service management (`idis daemon` / `idis deamon`).
//!
//! Supports:
//! - macOS: user `launchd` LaunchAgent (`~/Library/LaunchAgents/<label>.plist`)
//! - Linux: `systemd --user` (`~/.config/systemd/user/<name>.service` + optional `.socket`)
//! - Windows: native Windows Service via `crate::platform::windows_service` / `sc.exe`

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_MACOS_LABEL: &str = "com.idis.agent";
pub const DEFAULT_LINUX_UNIT: &str = "idis";
pub const DEFAULT_WINDOWS_SERVICE: &str = "idis";

#[derive(Debug, Clone, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub action: DaemonAction,
}

#[derive(Debug, Clone, Subcommand)]
pub enum DaemonAction {
    /// Register and load the OS background service (`launchd` / `systemd --user` / Windows Service)
    #[command(alias = "register")]
    Install(DaemonInstallArgs),
    /// Stop and remove the registered OS background service
    #[command(alias = "remove")]
    Uninstall(DaemonTargetArgs),
    /// Start the registered OS background service
    Start(DaemonTargetArgs),
    /// Stop the running OS background service without uninstalling it
    Stop(DaemonTargetArgs),
    /// Show registration and live runtime status of the background service
    Status(DaemonTargetArgs),
    /// Reload service definition and restart the background service
    #[command(alias = "restart")]
    Reload(DaemonTargetArgs),
    /// Migrate an existing registered service to the current binary (strip deprecated flags, refresh env & restart)
    Migrate(DaemonMigrateArgs),
    /// (macOS) One-time setup of a persistent Code Signing identity + stable `idis.app` wrapper so TCC permissions survive upgrades
    #[command(name = "codesign-setup")]
    CodesignSetup(DaemonCodesignSetupArgs),
    /// (macOS) Inspect whether the current binary / `idis.app` uses a TCC-stable persistent code signature
    #[command(name = "codesign-status")]
    CodesignStatus,
}

#[derive(Debug, Clone, Args)]
pub struct DaemonCodesignSetupArgs {
    /// Optional existing macOS Keychain signing identity (e.g. "Developer ID Application: ..."); omit to auto-generate a local 10-year self-signed Code Signing cert
    #[arg(long)]
    pub identity: Option<String>,
    /// Recreate the local self-signed signing certificate and keychain even if one already exists
    #[arg(long)]
    pub force: bool,
    /// Trust the generated local certificate in System.keychain via `sudo security add-trusted-cert` (useful over headless SSH)
    #[arg(long)]
    pub sudo_trust: bool,
    /// Skip migrating an existing LaunchAgent plist to `idis.app`
    #[arg(long)]
    pub no_migrate: bool,
    /// LaunchAgent label to migrate if already registered (default: com.idis.agent)
    #[arg(long)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct DaemonTargetArgs {
    /// Service label / unit name (macOS default: com.idis.agent; Linux default: idis)
    #[arg(long)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct DaemonMigrateArgs {
    /// Service label / unit name (macOS default: com.idis.agent; Linux default: idis)
    #[arg(long)]
    pub label: Option<String>,
    /// Preview the migrated configuration and removed deprecated flags without modifying or restarting the service
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DaemonInstallArgs {
    /// Service label / unit name (macOS default: com.idis.agent; Linux default: idis)
    #[arg(long)]
    pub label: Option<String>,
    /// Keep idis running continuously instead of on-demand socket activation (recommended for --tls-tailscale or --wifi)
    #[arg(long)]
    pub keep_alive: bool,
    /// Print generated service configuration without writing files or calling OS service managers
    #[arg(long)]
    pub dry_run: bool,
    /// Extra arguments passed to `idis` when started by the service (e.g. `-- --web --web-bind 0.0.0.0:8787 --tls-tailscale`)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Default runtime arguments when `idis daemon install` is invoked without explicit args.
pub fn default_daemon_args(keep_alive: bool) -> Vec<String> {
    if keep_alive {
        vec![
            "--web".to_string(),
            "--no-usb".to_string(),
            "--idle-exit-secs".to_string(),
            "0".to_string(),
        ]
    } else {
        vec![
            "--web".to_string(),
            "--no-usb".to_string(),
            "--idle-exit-secs".to_string(),
            "300".to_string(),
            "--port-idle-close-secs".to_string(),
            "300".to_string(),
        ]
    }
}

/// Extract `--web-bind <HOST:PORT>` from daemon args (defaulting to `127.0.0.1:8787`).
pub fn extract_web_bind(args: &[String]) -> (String, u16) {
    let mut raw: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--web-bind" {
            if let Some(v) = args.get(i + 1) {
                raw = Some(v.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(v) = args[i].strip_prefix("--web-bind=") {
            raw = Some(v);
        }
        i += 1;
    }
    if let Some(bind) = raw {
        if let Some((host, port_s)) = bind.rsplit_once(':') {
            let clean_host = host.trim_matches(|c| c == '[' || c == ']');
            if let Ok(port) = port_s.parse::<u16>() {
                if !clean_host.is_empty() && port > 0 {
                    return (clean_host.to_string(), port);
                }
            }
        }
    }
    ("127.0.0.1".to_string(), 8787)
}

/// Return `true` only for loopback/wildcard hosts that are guaranteed bindable at boot before
/// VPN/Tailscale/Wi-Fi interfaces come up. macOS `launchd` Socket Activation lacks `IP_FREEBIND`
/// and permanently fails with `0x31` (`EADDRNOTAVAIL`) when binding specific non-loopback IPs.
pub fn is_static_socket_activation_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// Ensure `--idle-exit-secs 0` is present in daemon args so `KeepAlive` services never exit
/// periodically when idle and trigger launchd/systemd restart churn.
fn ensure_keep_alive_idle_exit_zero(args: &mut Vec<String>) {
    let mut i = 0;
    let mut found = false;
    while i < args.len() {
        if args[i] == "--idle-exit-secs" {
            if let Some(next) = args.get_mut(i + 1) {
                *next = "0".to_string();
                found = true;
                i += 2;
                continue;
            }
        } else if args[i].starts_with("--idle-exit-secs=") {
            args[i] = "--idle-exit-secs=0".to_string();
            found = true;
        }
        i += 1;
    }
    if !found {
        args.push("--idle-exit-secs".to_string());
        args.push("0".to_string());
    }
}

/// Detect whether daemon args explicitly disable idle exit (`--idle-exit-secs 0`) or enable
/// continuous services (`--wifi` / `--tls-tailscale`) where always-on mode is preferred.
pub fn should_use_keep_alive(explicit_keep_alive: bool, args: &[String]) -> bool {
    if explicit_keep_alive {
        return true;
    }
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--idle-exit-secs" {
            if args.get(i + 1).map(String::as_str) == Some("0") {
                return true;
            }
            i += 2;
            continue;
        }
        if args[i] == "--idle-exit-secs=0" {
            return true;
        }
        i += 1;
    }
    false
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Resolved socket-activation listen target for `launchd` / `systemd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDaemonSocketBind {
    pub host: String,
    pub port: u16,
    /// Original network interface name when `host` was resolved to its IP (e.g. `utun4` -> `100.64.0.1`).
    pub resolved_from_interface: Option<String>,
}

/// Returns `true` when `host` looks like a local OS network interface name (e.g. `utun4`, `en0`,
/// `lo0`, `tailscale0`, `eth0`, `wg0`) rather than an IP literal or DNS hostname.
pub fn is_likely_interface_name(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.parse::<std::net::IpAddr>().is_ok()
        || trimmed.contains('.')
        || trimmed.contains(':')
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "lo" {
        return true;
    }
    const IFACE_PREFIXES: &[&str] = &[
        "lo",
        "en",
        "eth",
        "utun",
        "tun",
        "tap",
        "wlan",
        "wlp",
        "wlo",
        "enp",
        "ens",
        "eno",
        "bridge",
        "br",
        "tailscale",
        "wg",
        "docker",
        "veth",
        "virbr",
        "awdl",
        "llw",
        "anpi",
        "ppp",
        "ipsec",
        "zt",
        "feth",
        "bond",
        "vlan",
        "wwan",
    ];
    IFACE_PREFIXES.iter().any(|prefix| {
        lower.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
        })
    })
}

fn resolve_socket_host_with<F>(
    host: &str,
    port: u16,
    resolve_iface: F,
) -> Result<ResolvedDaemonSocketBind>
where
    F: FnOnce(&str) -> Result<std::net::IpAddr>,
{
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.parse::<std::net::IpAddr>().is_ok() || trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(ResolvedDaemonSocketBind {
            host: trimmed.to_string(),
            port,
            resolved_from_interface: None,
        });
    }
    if let Ok(ip) = resolve_iface(trimmed) {
        return Ok(ResolvedDaemonSocketBind {
            host: ip.to_string(),
            port,
            resolved_from_interface: Some(trimmed.to_string()),
        });
    }
    if is_likely_interface_name(trimmed) {
        anyhow::bail!(
            "按需拉起模式 (Socket Activation) 的系统监听配置不支持直接填写网卡名 {trimmed:?}，\
             且当前无法解析该网卡的 IP 地址（网卡可能未就绪或未连接）。\
             请先确保 {trimmed} 在线后重试，或改用具体 IP 地址（如 --web-bind <IP>:{port}），\
             或添加 --keep-alive 使用常驻模式"
        );
    }
    Ok(ResolvedDaemonSocketBind {
        host: trimmed.to_string(),
        port,
        resolved_from_interface: None,
    })
}

/// Resolve the `--web-bind` host/port for OS socket activation (`launchd` `SockNodeName` /
/// `systemd` `ListenStream`), converting local interface names (such as `utun4`, `en0`, `lo0`)
/// into their current IP address while preserving the bind scope.
pub fn resolve_daemon_socket_bind(args: &[String]) -> Result<ResolvedDaemonSocketBind> {
    let (host, port) = extract_web_bind(args);
    resolve_socket_host_with(&host, port, crate::netinfo::resolve_interface_ip)
}

/// Render a macOS `launchd` LaunchAgent XML plist.
pub fn render_macos_plist(
    label: &str,
    exe_path: &Path,
    args: &[String],
    keep_alive: bool,
    log_dir: &Path,
) -> String {
    let best_effort = if keep_alive {
        None
    } else {
        resolve_daemon_socket_bind(args).ok()
    };
    render_macos_plist_with_bind(label, exe_path, args, keep_alive, log_dir, best_effort.as_ref())
}

/// Render a macOS `launchd` LaunchAgent XML plist using a pre-resolved socket activation bind.
pub fn render_macos_plist_with_bind(
    label: &str,
    exe_path: &Path,
    args: &[String],
    keep_alive: bool,
    log_dir: &Path,
    resolved_bind: Option<&ResolvedDaemonSocketBind>,
) -> String {
    let (host, port) = match resolved_bind {
        Some(b) => (b.host.clone(), b.port),
        None => extract_web_bind(args),
    };
    let sock_family = if host.contains(':') { "IPv6" } else { "IPv4" };
    let mut prog_args = String::new();
    prog_args.push_str(&format!(
        "    <string>{}</string>\n",
        xml_escape(&exe_path.display().to_string())
    ));
    for a in args {
        prog_args.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }
    let out_log = log_dir.join(format!("{label}.out.log"));
    let err_log = log_dir.join(format!("{label}.err.log"));

    let sockets_block = if keep_alive {
        String::new()
    } else {
        format!(
            "  <key>Sockets</key>\n  <dict>\n    <key>web</key>\n    <dict>\n      <key>SockNodeName</key>\n      <string>{}</string>\n      <key>SockServiceName</key>\n      <string>{}</string>\n      <key>SockType</key>\n      <string>stream</string>\n      <key>SockFamily</key>\n      <string>{}</string>\n    </dict>\n  </dict>\n\n",
            xml_escape(&host),
            port,
            sock_family
        )
    };
    let bool_tag = if keep_alive { "<true/>" } else { "<false/>" };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>

  <key>ProgramArguments</key>
  <array>
{prog_args}  </array>

  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>TERM</key>
    <string>xterm-256color</string>
  </dict>

{sockets_block}  <key>RunAtLoad</key>
  {bool_tag}
  <key>KeepAlive</key>
  {bool_tag}
  <key>ProcessType</key>
  <string>Adaptive</string>
  <key>StandardOutPath</key>
  <string>{out_log}</string>
  <key>StandardErrorPath</key>
  <string>{err_log}</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        out_log = xml_escape(&out_log.display().to_string()),
        err_log = xml_escape(&err_log.display().to_string()),
    )
}

fn systemd_quote_arg(arg: &str) -> String {
    // Strip ASCII control characters (`\r`, `\n`, `\0`) to prevent unit-directive injection,
    // and escape `$` -> `$$` + `%` -> `%%` so systemd never expands env vars or specifiers.
    let cleaned: String = arg.chars().filter(|c| !c.is_control()).collect();
    if cleaned.is_empty()
        || cleaned
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '%'))
    {
        let escaped = cleaned
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "$$")
            .replace('%', "%%");
        format!("\"{escaped}\"")
    } else {
        cleaned
    }
}

/// Render Linux `systemd --user` `.service` and optional `.socket` unit contents.
pub fn render_linux_systemd_units(
    unit_name: &str,
    exe_path: &Path,
    args: &[String],
    keep_alive: bool,
    display_env: Option<&str>,
    xauthority_env: Option<&str>,
    wayland_env: Option<&str>,
) -> (String, Option<String>) {
    let best_effort = if keep_alive {
        None
    } else {
        resolve_daemon_socket_bind(args).ok()
    };
    render_linux_systemd_units_with_bind(
        unit_name,
        exe_path,
        args,
        keep_alive,
        display_env,
        xauthority_env,
        wayland_env,
        best_effort.as_ref(),
    )
}

/// Render Linux `systemd --user` `.service` and optional `.socket` unit contents using a
/// pre-resolved socket activation bind.
#[allow(clippy::too_many_arguments)]
pub fn render_linux_systemd_units_with_bind(
    unit_name: &str,
    exe_path: &Path,
    args: &[String],
    keep_alive: bool,
    display_env: Option<&str>,
    xauthority_env: Option<&str>,
    wayland_env: Option<&str>,
    resolved_bind: Option<&ResolvedDaemonSocketBind>,
) -> (String, Option<String>) {
    let mut exec_parts = Vec::with_capacity(1 + args.len());
    exec_parts.push(systemd_quote_arg(&exe_path.display().to_string()));
    for a in args {
        exec_parts.push(systemd_quote_arg(a));
    }
    let exec_line = exec_parts.join(" ");

    let mut env_lines = String::new();
    if let Some(d) = display_env.filter(|s| !s.trim().is_empty()) {
        env_lines.push_str(&format!("Environment=DISPLAY={}\n", systemd_quote_arg(d)));
    }
    if let Some(x) = xauthority_env.filter(|s| !s.trim().is_empty()) {
        env_lines.push_str(&format!(
            "Environment=XAUTHORITY={}\n",
            systemd_quote_arg(x)
        ));
    }
    if let Some(w) = wayland_env.filter(|s| !s.trim().is_empty()) {
        env_lines.push_str(&format!(
            "Environment=WAYLAND_DISPLAY={}\n",
            systemd_quote_arg(w)
        ));
    }

    if keep_alive {
        let service = format!(
            "[Unit]\n\
             Description=idis Web Extended Screen Host\n\
             After=graphical-session.target network-online.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             {env_lines}\
             ExecStart={exec_line}\n\
             Restart=on-failure\n\
             RestartSec=3\n\
             KillSignal=SIGTERM\n\
             TimeoutStopSec=10\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n"
        );
        (service, None)
    } else {
        let (host, port) = match resolved_bind {
            Some(b) => (b.host.clone(), b.port),
            None => extract_web_bind(args),
        };
        let listen = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let service = format!(
            "[Unit]\n\
             Description=idis Web Extended Screen Host\n\
             Requires={unit_name}.socket\n\
             After={unit_name}.socket graphical-session.target network-online.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             {env_lines}\
             ExecStart={exec_line}\n\
             KillSignal=SIGTERM\n\
             TimeoutStopSec=10\n"
        );
        let socket = format!(
            "[Unit]\n\
             Description=idis Web Extended Screen Activation Socket\n\
             \n\
             [Socket]\n\
             ListenStream={listen}\n\
             FileDescriptorName=web\n\
             ReusePort=true\n\
             FreeBind=true\n\
             \n\
             [Install]\n\
             WantedBy=sockets.target\n"
        );
        (service, Some(socket))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn validate_label(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        anyhow::bail!("服务名称长度需在 1 ~ 96 个字符之间");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        anyhow::bail!("服务名称仅允许字母、数字及 . - _ 字符: {trimmed:?}");
    }
    Ok(trimmed.to_string())
}

pub fn run_daemon_command(daemon_args: DaemonArgs) -> Result<()> {
    match daemon_args.action {
        DaemonAction::Install(args) => run_install(args),
        DaemonAction::Uninstall(target) => run_uninstall(target),
        DaemonAction::Start(target) => run_start(target),
        DaemonAction::Stop(target) => run_stop(target),
        DaemonAction::Status(target) => run_status(target),
        DaemonAction::Reload(target) => run_reload(target),
        DaemonAction::Migrate(args) => run_migrate(args),
        DaemonAction::CodesignSetup(args) => run_codesign_setup(args),
        DaemonAction::CodesignStatus => run_codesign_status(),
    }
}

/// Summary of changes applied while migrating an existing OS service registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationSummary {
    pub old_exe: String,
    pub new_exe: String,
    pub removed_args: Vec<String>,
    pub kept_args: Vec<String>,
    /// Set when an invalid interface name in socket activation config was repaired to its IP.
    pub socket_bind_repaired: Option<(String, String)>,
    /// Set when a macOS launchd Socket Activation plist binding a non-loopback/VPN IP was
    /// upgraded to `KeepAlive` to prevent post-reboot `0x31 (EADDRNOTAVAIL)` failures.
    pub switched_to_keep_alive: Option<String>,
}

const KNOWN_DEPRECATED_VALUE_FLAGS: &[&str] = &[
    "--sentry-dsn",
    "--sentry-env",
    "--debug-log",
    "--trusted-devices-file",
];
const KNOWN_DEPRECATED_BOOL_FLAGS: &[&str] = &[
    "--no-sentry",
    "--trust-usb",
    "--web-independent-screen",
    "--install-service",
    "--uninstall-service",
    "--service-status",
];

/// Strip deprecated or removed CLI flags from an old service's argument list, validating the
/// result directly against the current binary's `AppConfig` clap parser so flags removed in any
/// past or future release are cleanly eliminated while valid user flags are preserved verbatim.
pub fn sanitize_migrated_cli_args(old_args: &[String]) -> (Vec<String>, Vec<String>) {
    use clap::Parser;

    let mut kept: Vec<String> = Vec::with_capacity(old_args.len());
    let mut removed: Vec<String> = Vec::new();

    // Pass 1: strip explicitly known deprecated flags (both `--flag value` and `--flag=value`).
    let mut i = 0;
    while i < old_args.len() {
        let arg = &old_args[i];
        if KNOWN_DEPRECATED_BOOL_FLAGS.contains(&arg.as_str()) {
            removed.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if KNOWN_DEPRECATED_VALUE_FLAGS.contains(&flag)
                || KNOWN_DEPRECATED_BOOL_FLAGS.contains(&flag)
            {
                removed.push(arg.clone());
                i += 1;
                continue;
            }
        }
        if KNOWN_DEPRECATED_VALUE_FLAGS.contains(&arg.as_str()) {
            removed.push(arg.clone());
            if let Some(next) = old_args.get(i + 1) {
                if !next.starts_with('-') {
                    removed.push(next.clone());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        kept.push(arg.clone());
        i += 1;
    }

    // Pass 2: iteratively validate against current `AppConfig` clap parser and prune any
    // remaining unknown flag (and its orphaned value argument if applicable).
    for _ in 0..32 {
        let mut argv = Vec::with_capacity(kept.len() + 1);
        argv.push("idis".to_string());
        argv.extend(kept.iter().cloned());
        match crate::config::AppConfig::try_parse_from(&argv) {
            Ok(_) => break,
            Err(err) => {
                let Some(bad) = extract_clap_unexpected_arg(&err) else {
                    break;
                };
                if let Some(pos) = kept.iter().position(|a| {
                    a == &bad || a.split_once('=').is_some_and(|(f, _)| f == bad)
                }) {
                    let item = kept.remove(pos);
                    let had_eq = item.contains('=');
                    removed.push(item);
                    // If `--unknown-opt` was followed by a non-flag token and removing the flag
                    // alone leaves an unexpected positional token, drop that value token too.
                    if !had_eq && pos < kept.len() && !kept[pos].starts_with('-') {
                        let mut probe = Vec::with_capacity(kept.len() + 1);
                        probe.push("idis".to_string());
                        probe.extend(kept.iter().cloned());
                        if let Err(err2) = crate::config::AppConfig::try_parse_from(&probe) {
                            if extract_clap_unexpected_arg(&err2).as_deref()
                                == Some(kept[pos].as_str())
                            {
                                let orphan = kept.remove(pos);
                                removed.push(orphan);
                            }
                        }
                    }
                } else {
                    break;
                }
            }
        }
    }

    (kept, removed)
}

fn extract_clap_unexpected_arg(err: &clap::Error) -> Option<String> {
    if !matches!(
        err.kind(),
        clap::error::ErrorKind::UnknownArgument | clap::error::ErrorKind::InvalidSubcommand
    ) {
        return None;
    }
    let rendered = err.to_string();
    for marker in [
        "unexpected argument '",
        "unexpected argument `",
        "unrecognized subcommand '",
        "unrecognized subcommand `",
    ] {
        if let Some(idx) = rendered.find(marker) {
            let rest = &rendered[idx + marker.len()..];
            let end_char = if marker.ends_with('\'') { '\'' } else { '`' };
            if let Some(end) = rest.find(end_char) {
                let tok = rest[..end].trim();
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

/// Migrate an existing macOS LaunchAgent plist (XML or binary) in memory:
/// - Replaces `ProgramArguments[0]` with `new_exe`
/// - Strips deprecated/unknown CLI flags from `ProgramArguments[1..]`
/// - Ensures `EnvironmentVariables` includes `TERM=xterm-256color` & `PATH` (for headless Tailscale CLI)
/// - Repairs `Sockets.web.SockNodeName` if it mistakenly contains a network interface name (e.g. `utun4`)
/// - Preserves `Label`, `KeepAlive`, `RunAtLoad`, `Sockets`, and log paths.
pub fn migrate_macos_plist_bytes(
    plist_bytes: &[u8],
    new_exe: &Path,
) -> Result<(String, MigrationSummary)> {
    migrate_macos_plist_bytes_with(plist_bytes, new_exe, crate::netinfo::resolve_interface_ip)
}

fn migrate_macos_plist_bytes_with<F>(
    plist_bytes: &[u8],
    new_exe: &Path,
    resolve_iface: F,
) -> Result<(String, MigrationSummary)>
where
    F: FnOnce(&str) -> Result<std::net::IpAddr>,
{
    let mut val = plist::Value::from_reader(std::io::Cursor::new(plist_bytes))
        .context("解析现有 LaunchAgent plist 失败")?;
    let dict = val
        .as_dictionary_mut()
        .ok_or_else(|| anyhow!("LaunchAgent plist 根节点不是 dictionary"))?;

    let old_prog: Vec<String> = dict
        .get("ProgramArguments")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("LaunchAgent plist 缺少 ProgramArguments"))?
        .iter()
        .filter_map(|v| v.as_string().map(str::to_string))
        .collect();
    if old_prog.is_empty() {
        anyhow::bail!("LaunchAgent plist 中 ProgramArguments 为空");
    }
    let old_exe = old_prog[0].clone();
    let old_args = &old_prog[1..];
    let (mut kept_args, removed_args) = sanitize_migrated_cli_args(old_args);

    // macOS launchd lacks FreeBind: any Socket Activation plist binding a non-loopback/non-wildcard
    // host (Tailscale/VPN IP, LAN DHCP IP, or raw interface name like `utun4`) fails permanently
    // with `0x31` (`EADDRNOTAVAIL`) on reboot whenever the interface comes up after login.
    // Automatically upgrade those plists to KeepAlive + `--idle-exit-secs 0` so `idis` starts cleanly
    // and retries binding until the interface is ready.
    let mut socket_bind_repaired = None;
    let mut switched_to_keep_alive = None;
    let default_port = extract_web_bind(&kept_args).1;
    let existing_sock_node = dict
        .get("Sockets")
        .and_then(|v| v.as_dictionary())
        .and_then(|s| s.get("web"))
        .and_then(|v| v.as_dictionary())
        .and_then(|w| w.get("SockNodeName"))
        .and_then(|v| v.as_string())
        .map(str::to_string);
    if let Some(node_name) = existing_sock_node {
        if !is_static_socket_activation_host(&node_name) {
            dict.remove("Sockets");
            dict.insert("RunAtLoad".to_string(), plist::Value::Boolean(true));
            dict.insert("KeepAlive".to_string(), plist::Value::Boolean(true));
            ensure_keep_alive_idle_exit_zero(&mut kept_args);
            switched_to_keep_alive = Some(format!(
                "SockNodeName={node_name} -> KeepAlive（避免 macOS 重启后 launchd 0x31 EADDRNOTAVAIL）"
            ));
        } else if let Some(web_sock) = dict
            .get_mut("Sockets")
            .and_then(|v| v.as_dictionary_mut())
            .and_then(|s| s.get_mut("web"))
            .and_then(|v| v.as_dictionary_mut())
        {
            let sock_port = web_sock
                .get("SockServiceName")
                .and_then(|v| v.as_string())
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            let resolved = resolve_socket_host_with(&node_name, sock_port, resolve_iface)?;
            if let Some(old_iface) = resolved.resolved_from_interface {
                let sock_family = if resolved.host.contains(':') {
                    "IPv6"
                } else {
                    "IPv4"
                };
                web_sock.insert(
                    "SockNodeName".to_string(),
                    plist::Value::String(resolved.host.clone()),
                );
                web_sock.insert(
                    "SockFamily".to_string(),
                    plist::Value::String(sock_family.to_string()),
                );
                socket_bind_repaired = Some((old_iface, resolved.host));
            }
        }
    }

    let new_exe_str = new_exe.display().to_string();
    let mut new_prog = Vec::with_capacity(1 + kept_args.len());
    new_prog.push(plist::Value::String(new_exe_str.clone()));
    for a in &kept_args {
        new_prog.push(plist::Value::String(a.clone()));
    }
    dict.insert("ProgramArguments".to_string(), plist::Value::Array(new_prog));

    // Ensure EnvironmentVariables includes TERM (prevents Tailscale.app CLIError 3 under launchd)
    // and standard PATH entries without clobbering user-defined env vars.
    if !dict.contains_key("EnvironmentVariables") {
        dict.insert(
            "EnvironmentVariables".to_string(),
            plist::Value::Dictionary(plist::Dictionary::new()),
        );
    }
    if let Some(env_dict) = dict
        .get_mut("EnvironmentVariables")
        .and_then(|v| v.as_dictionary_mut())
    {
        if !env_dict.contains_key("TERM") {
            env_dict.insert(
                "TERM".to_string(),
                plist::Value::String("xterm-256color".to_string()),
            );
        }
        if !env_dict.contains_key("PATH") {
            env_dict.insert(
                "PATH".to_string(),
                plist::Value::String(
                    "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
                ),
            );
        }
    }

    let mut xml_out = Vec::new();
    val.to_writer_xml(&mut xml_out)
        .context("序列化迁移后的 LaunchAgent plist 失败")?;
    let xml_str = String::from_utf8(xml_out).context("plist XML 非 UTF-8")?;

    Ok((
        xml_str,
        MigrationSummary {
            old_exe,
            new_exe: new_exe_str,
            removed_args,
            kept_args,
            socket_bind_repaired,
            switched_to_keep_alive,
        },
    ))
}

/// Split a shell/systemd `ExecStart=` or Windows command line into argv tokens (respecting quotes).
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                if let Some(&next) = chars.peek() {
                    if next == '"' || next == '\\' {
                        cur.push(chars.next().unwrap());
                        continue;
                    }
                }
            }
            if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Migrate an existing Linux `systemd --user` `.service` unit text to `new_exe` and cleaned args.
pub fn migrate_linux_systemd_service(
    service_text: &str,
    unit_name: &str,
    new_exe: &Path,
    has_socket: bool,
) -> Result<(String, Option<String>, MigrationSummary)> {
    migrate_linux_systemd_service_with(
        service_text,
        unit_name,
        new_exe,
        has_socket,
        crate::netinfo::resolve_interface_ip,
    )
}

fn migrate_linux_systemd_service_with<F>(
    service_text: &str,
    unit_name: &str,
    new_exe: &Path,
    has_socket: bool,
    resolve_iface: F,
) -> Result<(String, Option<String>, MigrationSummary)>
where
    F: FnOnce(&str) -> Result<std::net::IpAddr>,
{
    let mut exec_line: Option<String> = None;
    let mut display_env: Option<String> = None;
    let mut xauth_env: Option<String> = None;
    let mut wayland_env: Option<String> = None;

    for raw in service_text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("ExecStart=") {
            exec_line = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Environment=") {
            let unquoted = rest.trim().trim_matches('"');
            if let Some(v) = unquoted.strip_prefix("DISPLAY=") {
                display_env = Some(v.to_string());
            } else if let Some(v) = unquoted.strip_prefix("XAUTHORITY=") {
                xauth_env = Some(v.to_string());
            } else if let Some(v) = unquoted.strip_prefix("WAYLAND_DISPLAY=") {
                wayland_env = Some(v.to_string());
            }
        }
    }

    let exec_raw = exec_line.ok_or_else(|| anyhow!("systemd 服务文件中未找到 ExecStart="))?;
    let tokens = split_command_line(&exec_raw);
    if tokens.is_empty() {
        anyhow::bail!("systemd 服务文件中 ExecStart 为空");
    }
    let old_exe = tokens[0].clone();
    let (kept_args, removed_args) = sanitize_migrated_cli_args(&tokens[1..]);
    let keep_alive = !has_socket || should_use_keep_alive(false, &kept_args);
    let (resolved_bind, socket_bind_repaired) = if keep_alive {
        (None, None)
    } else {
        let (host, port) = extract_web_bind(&kept_args);
        let resolved = resolve_socket_host_with(&host, port, resolve_iface)?;
        let repaired = resolved
            .resolved_from_interface
            .clone()
            .map(|iface| (iface, resolved.host.clone()));
        (Some(resolved), repaired)
    };
    let (svc, sock) = render_linux_systemd_units_with_bind(
        unit_name,
        new_exe,
        &kept_args,
        keep_alive,
        display_env.as_deref(),
        xauth_env.as_deref(),
        wayland_env.as_deref(),
        resolved_bind.as_ref(),
    );
    Ok((
        svc,
        sock,
        MigrationSummary {
            old_exe,
            new_exe: new_exe.display().to_string(),
            removed_args,
            kept_args,
            socket_bind_repaired,
            switched_to_keep_alive: None,
        },
    ))
}

/// Extract `BINARY_PATH_NAME` from `sc.exe qc idis` stdout.
pub fn parse_sc_qc_binary_path(sc_qc_output: &str) -> Option<String> {
    for line in sc_qc_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("BINARY_PATH_NAME") {
            if let Some((_, val)) = rest.split_once(':') {
                let cmd = val.trim();
                if !cmd.is_empty() {
                    return Some(cmd.to_string());
                }
            }
        }
    }
    None
}

/// Discovered local daemon Web Admin connection details extracted from the installed OS service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDaemonEndpoint {
    pub url: String,
    pub admin_token: Option<String>,
    pub tls_expected: bool,
}

/// Extract Web Admin connection URL, optional `--web-admin-token`, and TLS hint from daemon args.
pub fn extract_admin_endpoint_from_args(args: &[String]) -> DiscoveredDaemonEndpoint {
    let (raw_host, port) = extract_web_bind(args);
    let trimmed = raw_host.trim().trim_matches(|c| c == '[' || c == ']');
    let connect_host = if trimmed.is_empty() || trimmed == "0.0.0.0" || trimmed == "::" {
        "127.0.0.1".to_string()
    } else if is_likely_interface_name(trimmed) {
        crate::netinfo::resolve_interface_ip(trimmed)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| "127.0.0.1".to_string())
    } else {
        trimmed.to_string()
    };

    let mut admin_token: Option<String> = None;
    let mut tls_expected = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--web-admin-token" {
            if let Some(v) = args.get(i + 1) {
                let t = v.trim();
                if !t.is_empty() {
                    admin_token = Some(t.to_string());
                }
                i += 2;
                continue;
            }
        } else if let Some(v) = a.strip_prefix("--web-admin-token=") {
            let t = v.trim();
            if !t.is_empty() {
                admin_token = Some(t.to_string());
            }
        } else if a == "--tls-tailscale"
            || a == "--tls-cert"
            || a.starts_with("--tls-cert=")
        {
            tls_expected = true;
        }
        i += 1;
    }

    let is_ip_literal = connect_host.parse::<std::net::IpAddr>().is_ok();
    let formatted_host = if connect_host.contains(':') && !connect_host.starts_with('[') {
        format!("[{connect_host}]")
    } else {
        connect_host
    };
    let scheme = if tls_expected && !is_ip_literal {
        "https"
    } else {
        "http"
    };
    DiscoveredDaemonEndpoint {
        url: format!("{scheme}://{formatted_host}:{port}"),
        admin_token,
        tls_expected,
    }
}

/// Auto-discover the local `idis` daemon's Web Admin URL and configured `--web-admin-token`
/// from the installed macOS LaunchAgent / Linux systemd user unit / Windows service.
pub fn discover_local_daemon_admin_endpoint() -> Option<DiscoveredDaemonEndpoint> {
    #[cfg(target_os = "macos")]
    {
        let path = macos_plist_path(DEFAULT_MACOS_LABEL).ok()?;
        let bytes = std::fs::read(&path).ok()?;
        let val = plist::Value::from_reader(std::io::Cursor::new(&bytes)).ok()?;
        let prog = val
            .as_dictionary()?
            .get("ProgramArguments")?
            .as_array()?;
        let args: Vec<String> = prog
            .iter()
            .skip(1)
            .filter_map(|v| v.as_string().map(str::to_string))
            .collect();
        Some(extract_admin_endpoint_from_args(&args))
    }
    #[cfg(target_os = "linux")]
    {
        let dir = linux_systemd_user_dir().ok()?;
        let content = std::fs::read_to_string(dir.join(format!("{DEFAULT_LINUX_UNIT}.service"))).ok()?;
        let exec_line = content
            .lines()
            .find_map(|l| l.trim().strip_prefix("ExecStart="))?;
        let parts = split_command_line(exec_line);
        if parts.is_empty() {
            return None;
        }
        Some(extract_admin_endpoint_from_args(&parts[1..]))
    }
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("sc.exe")
            .args(["qc", DEFAULT_WINDOWS_SERVICE])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let bin = parse_sc_qc_binary_path(&stdout)?;
        let parts = split_command_line(&bin);
        if parts.is_empty() {
            return None;
        }
        Some(extract_admin_endpoint_from_args(&parts[1..]))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

fn print_migration_summary(summary: &MigrationSummary, dry_run: bool) {
    let prefix = if dry_run { "[dry-run] " } else { "" };
    println!("{prefix}可执行文件: {} -> {}", summary.old_exe, summary.new_exe);
    if summary.removed_args.is_empty() {
        println!("{prefix}废弃参数: 无");
    } else {
        println!("{prefix}已移除废弃参数: {}", summary.removed_args.join(" "));
    }
    if let Some((ref old_iface, ref new_ip)) = summary.socket_bind_repaired {
        println!("{prefix}已修复 Socket 监听地址: {old_iface} -> {new_ip}");
    }
    if let Some(ref reason) = summary.switched_to_keep_alive {
        println!("{prefix}已切换为常驻模式: {reason}");
    }
    println!("{prefix}保留参数: {}", summary.kept_args.join(" "));
}

fn current_exe_resolved() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("无法获取当前 idis 可执行文件路径")?;
    let canon = exe.canonicalize().unwrap_or(exe);
    Ok(crate::update::strip_windows_verbatim_prefix(&canon))
}

const WINDOWS_FIREWALL_RULE_NAME: &str = "idis (Inbound)";

/// Build the `netsh advfirewall firewall` `(delete_args, add_args)` argument lists for registering
/// an inbound allow rule for `exe`. Strips any Windows `\\?\` verbatim prefix from `exe`.
pub fn build_windows_firewall_rule_args(exe: &Path) -> (Vec<String>, Vec<String>) {
    let clean_exe = crate::update::strip_windows_verbatim_prefix(exe);
    let name_arg = format!("name={WINDOWS_FIREWALL_RULE_NAME}");
    let delete_args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "delete".to_string(),
        "rule".to_string(),
        name_arg.clone(),
    ];
    let add_args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "add".to_string(),
        "rule".to_string(),
        name_arg,
        "dir=in".to_string(),
        "action=allow".to_string(),
        format!("program={}", clean_exe.display()),
        "enable=yes".to_string(),
        "profile=any".to_string(),
    ];
    (delete_args, add_args)
}

#[cfg(windows)]
fn ensure_windows_firewall_inbound_rule(exe: &Path) {
    let (delete_args, add_args) = build_windows_firewall_rule_args(exe);
    let _ = Command::new("netsh").args(&delete_args).output();
    match Command::new("netsh").args(&add_args).output() {
        Ok(out) if out.status.success() => {
            let clean_exe = crate::update::strip_windows_verbatim_prefix(exe);
            tracing::info!(
                rule = WINDOWS_FIREWALL_RULE_NAME,
                program = %clean_exe.display(),
                "Windows Firewall inbound rule configured"
            );
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            tracing::warn!(
                rule = WINDOWS_FIREWALL_RULE_NAME,
                status = ?out.status.code(),
                detail,
                "failed to configure Windows Firewall inbound rule (best-effort; continuing)"
            );
        }
        Err(err) => {
            tracing::warn!(
                rule = WINDOWS_FIREWALL_RULE_NAME,
                error = %err,
                "failed to invoke netsh for Windows Firewall inbound rule (best-effort; continuing)"
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_uid() -> Result<String> {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .context("获取当前用户 UID 失败")?;
    if !out.status.success() {
        anyhow::bail!("`id -u` 执行失败");
    }
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uid.is_empty() {
        anyhow::bail!("无法解析当前用户 UID");
    }
    Ok(uid)
}

#[cfg(target_os = "macos")]
fn macos_plist_path(label: &str) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("未设置 HOME 环境变量"))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist")))
}

#[cfg(target_os = "macos")]
fn macos_log_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join("Library").join("Logs");
        let _ = std::fs::create_dir_all(&p);
        return p;
    }
    // Avoid predictable `/tmp` log paths when `HOME` is unset.
    std::env::temp_dir().join(format!("idis-logs-{}", std::process::id()))
}

#[cfg(target_os = "macos")]
fn macos_is_loaded(domain_target: &str) -> bool {
    Command::new("/bin/launchctl")
        .args(["print", domain_target])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Unload a macOS LaunchAgent and wait for `launchd` asynchronous teardown to finish.
/// Without waiting, an immediate `launchctl bootstrap` frequently races and fails with
/// `Bootstrap failed: 5: Input/output error`.
#[cfg(target_os = "macos")]
fn macos_bootout_and_wait(domain: &str, domain_target: &str, plist_path: &Path) {
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", domain_target])
        .output();
    if macos_is_loaded(domain_target) && plist_path.exists() {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", domain, &plist_path.display().to_string()])
            .output();
    }
    for _ in 0..30 {
        if !macos_is_loaded(domain_target) {
            // Brief grace so launchd finishes releasing socket handles before re-bootstrap.
            std::thread::sleep(std::time::Duration::from_millis(150));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Enable and bootstrap a macOS LaunchAgent plist with retries against transient `launchd`
/// `Bootstrap failed: 5: Input/output error` / `37` teardown races.
#[cfg(target_os = "macos")]
fn macos_bootstrap_with_retry(
    domain: &str,
    domain_target: &str,
    plist_path: &Path,
    action_desc: &str,
) -> Result<()> {
    let _ = Command::new("/bin/launchctl")
        .args(["enable", domain_target])
        .output();
    let plist_str = plist_path.display().to_string();
    let backoffs_ms = [0u64, 250, 500, 800, 1200];
    let mut last_stderr = String::new();
    let mut last_code: Option<i32> = None;

    for (attempt, &delay_ms) in backoffs_ms.iter().enumerate() {
        if delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        let boot = Command::new("/bin/launchctl")
            .args(["bootstrap", domain, &plist_str])
            .output()
            .context("执行 launchctl bootstrap 失败")?;
        if boot.status.success() {
            return Ok(());
        }
        last_code = boot.status.code();
        last_stderr = String::from_utf8_lossy(&boot.stderr).trim().to_string();
        let transient = matches!(last_code, Some(5) | Some(37))
            || last_stderr.contains("Input/output error")
            || last_stderr.contains("already in progress");
        if transient && attempt + 1 < backoffs_ms.len() {
            // If launchd still had a lingering job registered, boot it out again before retrying.
            if macos_is_loaded(domain_target) {
                macos_bootout_and_wait(domain, domain_target, plist_path);
            }
            let _ = Command::new("/bin/launchctl")
                .args(["enable", domain_target])
                .output();
            continue;
        }
        break;
    }

    let lint_hint = Command::new("/usr/bin/plutil")
        .args(["-lint", &plist_str])
        .output()
        .ok()
        .filter(|o| !o.status.success())
        .map(|o| {
            let msg = String::from_utf8_lossy(&o.stdout);
            format!("（plutil 检查失败: {}）", msg.trim())
        })
        .unwrap_or_default();
    let ssh_hint = if matches!(last_code, Some(5)) || last_stderr.contains("Input/output error") {
        "；提示：若通过无图形会话的 SSH 执行，或旧服务尚未退出，可先运行 `idis daemon stop` 后重试，或在 macOS 本地终端执行"
    } else {
        ""
    };
    anyhow::bail!("{action_desc}: {last_stderr}{lint_hint}{ssh_hint}")
}

#[cfg(target_os = "linux")]
fn linux_systemd_user_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("systemd").join("user"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("未设置 HOME 环境变量"))?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user"))
}

#[cfg(target_os = "macos")]
fn resolve_macos_install_keep_alive(keep_alive: bool, mut args: Vec<String>) -> (bool, Vec<String>) {
    if keep_alive {
        return (true, args);
    }
    let (bind_host, _) = extract_web_bind(&args);
    if !is_static_socket_activation_host(&bind_host) {
        ensure_keep_alive_idle_exit_zero(&mut args);
        println!(
            "提示: macOS launchd 按需拉起不支持 FreeBind，绑定非回环/Tailscale 地址 ({bind_host}) 在重启后网卡未就绪时会报 0x31 (EADDRNOTAVAIL) 永久失效，已自动切换为常驻模式 (KeepAlive)"
        );
        return (true, args);
    }
    (false, args)
}

fn run_install(args: DaemonInstallArgs) -> Result<()> {
    let exe = current_exe_resolved()?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let effective_args = if args.args.is_empty() {
        default_daemon_args(args.keep_alive)
    } else {
        args.args.clone()
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let keep_alive = should_use_keep_alive(args.keep_alive, &effective_args);

    #[cfg(target_os = "macos")]
    {
        let label = validate_label(args.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        let log_dir = macos_log_dir();
        let (keep_alive, effective_args) =
            resolve_macos_install_keep_alive(keep_alive, effective_args);
        let effective_exe = if !args.dry_run {
            match crate::macos_codesign::ensure_macos_stable_bundle_if_configured(
                &exe,
                env!("CARGO_PKG_VERSION"),
            )? {
                Some(bundle_exe) => {
                    println!(
                        "已同步并复用持久签名应用包（升级免重授录屏/辅助功能权限）: {}",
                        bundle_exe.display()
                    );
                    bundle_exe
                }
                None => exe.clone(),
            }
        } else if crate::macos_codesign::is_persistent_codesign_configured() {
            crate::macos_codesign::default_app_bundle_dir()
                .map(|b| b.join("Contents").join("MacOS").join("idis"))
                .unwrap_or_else(|_| exe.clone())
        } else {
            exe.clone()
        };
        let resolved_bind = if keep_alive {
            None
        } else {
            let b = resolve_daemon_socket_bind(&effective_args)?;
            if let Some(ref iface) = b.resolved_from_interface {
                println!(
                    "提示: 按需拉起模式 (Socket Activation) 已将网卡 {iface:?} 解析为监听地址 {}:{}",
                    b.host, b.port
                );
                println!(
                    "      若该网卡为动态 VPN/Tailscale 接口且重启后可能晚于登录就绪或变更 IP，建议改用 `--keep-alive` 常驻模式"
                );
            }
            Some(b)
        };
        let xml = render_macos_plist_with_bind(
            &label,
            &effective_exe,
            &effective_args,
            keep_alive,
            &log_dir,
            resolved_bind.as_ref(),
        );
        if args.dry_run {
            println!("# Target plist: {}\n{xml}", plist_path.display());
            return Ok(());
        }
        if let Some(parent) = plist_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建 LaunchAgents 目录失败: {}", parent.display()))?;
        }
        let uid = macos_uid()?;
        let domain_target = format!("gui/{uid}/{label}");
        let domain = format!("gui/{uid}");
        // Unload previous registration cleanly and wait for launchd teardown before replacing plist.
        macos_bootout_and_wait(&domain, &domain_target, &plist_path);
        crate::util::write_file_atomic_private(&plist_path, xml.as_bytes())
            .with_context(|| format!("写入 plist 失败: {}", plist_path.display()))?;
        macos_bootstrap_with_retry(&domain, &domain_target, &plist_path, "launchctl bootstrap 失败")?;
        if keep_alive {
            let _ = Command::new("/bin/launchctl")
                .args(["kickstart", "-k", &domain_target])
                .output();
        }
        println!(
            "已注册并加载 macOS LaunchAgent「{label}」\n  配置文件: {}\n  启动模式: {}\n  可执行文件: {}",
            plist_path.display(),
            if keep_alive {
                "常驻运行 (KeepAlive)"
            } else {
                "按需拉起 (Socket Activation)"
            },
            effective_exe.display(),
        );
        if !crate::macos_codesign::is_persistent_codesign_configured() {
            println!(
                "提示: 如需后续升级免重授 macOS 录屏/辅助功能权限，可运行一次性配置: `idis daemon codesign-setup`"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(args.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let display = std::env::var("DISPLAY").ok();
        let xauth = std::env::var("XAUTHORITY").ok();
        let wayland = std::env::var("WAYLAND_DISPLAY").ok();
        let resolved_bind = if keep_alive {
            None
        } else {
            let b = resolve_daemon_socket_bind(&effective_args)?;
            if let Some(ref iface) = b.resolved_from_interface {
                println!(
                    "提示: 按需拉起模式 (Socket Activation) 已将网卡 {iface:?} 解析为监听地址 {}:{}",
                    b.host, b.port
                );
                println!(
                    "      若该网卡为动态 VPN/Tailscale 接口且重启后可能晚于登录就绪或变更 IP，建议改用 `--keep-alive` 常驻模式"
                );
            }
            Some(b)
        };
        let (svc_content, sock_content) = render_linux_systemd_units_with_bind(
            &unit,
            &exe,
            &effective_args,
            keep_alive,
            display.as_deref(),
            xauth.as_deref(),
            wayland.as_deref(),
            resolved_bind.as_ref(),
        );
        let svc_path = dir.join(format!("{unit}.service"));
        let sock_path = dir.join(format!("{unit}.socket"));
        if args.dry_run {
            println!("# Target service: {}\n{svc_content}", svc_path.display());
            if let Some(ref sock) = sock_content {
                println!("# Target socket: {}\n{sock}", sock_path.display());
            }
            return Ok(());
        }
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("创建 systemd 用户目录失败: {}", dir.display()))?;
        crate::util::write_file_atomic_private(&svc_path, svc_content.as_bytes())
            .with_context(|| format!("写入 {} 失败", svc_path.display()))?;
        if let Some(sock) = sock_content {
            crate::util::write_file_atomic_private(&sock_path, sock.as_bytes())
                .with_context(|| format!("写入 {} 失败", sock_path.display()))?;
        } else if sock_path.exists() {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", &format!("{unit}.socket")])
                .output();
            let _ = std::fs::remove_file(&sock_path);
        }
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output()
            .context("执行 systemctl --user daemon-reload 失败")?;
        if !reload.status.success() {
            anyhow::bail!(
                "systemctl --user daemon-reload 失败: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            );
        }
        let enable_unit = if keep_alive {
            format!("{unit}.service")
        } else {
            format!("{unit}.socket")
        };
        let en = Command::new("systemctl")
            .args(["--user", "enable", "--now", &enable_unit])
            .output()
            .context("执行 systemctl --user enable --now 失败")?;
        if !en.status.success() {
            anyhow::bail!(
                "systemctl --user enable --now {enable_unit} 失败: {}",
                String::from_utf8_lossy(&en.stderr).trim()
            );
        }
        println!(
            "已注册并启用 Linux systemd 用户服务「{enable_unit}」\n  服务文件: {}\n  可执行文件: {}",
            svc_path.display(),
            exe.display()
        );
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        // Pass user-supplied trailing args directly to `windows_service::install_service`
        // (which applies Windows Service defaults `--web --idle-exit-secs 0 --on-lock-web keep`).
        let (win_args, removed) = sanitize_migrated_cli_args(&args.args);
        if !removed.is_empty() {
            println!("已自动忽略废弃参数: {}", removed.join(" "));
        }
        let default_cfg = crate::user_config::default_config_path().map(|p| p.display().to_string());
        let yaml_ffmpeg = default_cfg
            .as_deref()
            .map(Path::new)
            .and_then(|p| crate::user_config::load_yaml_file(p).ok())
            .map(|u| u.ffmpeg_path)
            .filter(|s| !s.trim().is_empty());
        if args.dry_run {
            let preview = crate::platform::windows_service_args::build_service_bin_path(
                &exe.display().to_string(),
                &win_args,
                default_cfg.as_deref(),
                yaml_ffmpeg.as_deref(),
            );
            println!("# Windows Service ({DEFAULT_WINDOWS_SERVICE})\n  binPath: {preview}");
            return Ok(());
        }
        crate::platform::windows_service::install_service(
            &win_args,
            default_cfg,
            yaml_ffmpeg,
        )?;
        ensure_windows_firewall_inbound_rule(&exe);
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (exe, args);
        anyhow::bail!("当前操作系统暂不支持 `idis daemon install`")
    }
}

fn run_uninstall(target: DaemonTargetArgs) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let label = validate_label(target.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        let uid = macos_uid()?;
        let domain_target = format!("gui/{uid}/{label}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain_target])
            .output();
        let removed = if plist_path.exists() {
            std::fs::remove_file(&plist_path)
                .with_context(|| format!("删除 plist 失败: {}", plist_path.display()))?;
            true
        } else {
            false
        };
        if removed {
            println!("已卸载并移除 macOS LaunchAgent「{label}」（{}）", plist_path.display());
        } else {
            println!("macOS LaunchAgent「{label}」未找到配置文件（已尝试停止运行中的任务）");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(target.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let svc_name = format!("{unit}.service");
        let sock_name = format!("{unit}.socket");
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", &sock_name, &svc_name])
            .output();
        let svc_path = dir.join(&svc_name);
        let sock_path = dir.join(&sock_name);
        let mut removed = false;
        for p in [&svc_path, &sock_path] {
            if p.exists() {
                std::fs::remove_file(p)
                    .with_context(|| format!("删除 {} 失败", p.display()))?;
                removed = true;
            }
        }
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        if removed {
            println!("已卸载并移除 Linux systemd 用户服务「{unit}」");
        } else {
            println!("Linux systemd 用户服务「{unit}」未安装");
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = target;
        crate::platform::windows_service::uninstall_service()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = target;
        anyhow::bail!("当前操作系统暂不支持 `idis daemon uninstall`")
    }
}

#[cfg(any(target_os = "windows", test))]
fn sc_output_has_code(stdout: &str, stderr: &str, code: u32) -> bool {
    let needle = code.to_string();
    for text in [stdout, stderr] {
        for token in text.split(|c: char| !c.is_ascii_digit()) {
            if token == needle {
                return true;
            }
        }
    }
    false
}

#[cfg(any(target_os = "macos", test))]
fn parse_launchctl_socket_errors(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut in_sockets = false;
    let mut brace_depth: i32 = 0;
    let mut current_socket: Option<String> = None;

    for raw in text.lines() {
        let t = raw.trim();
        if !in_sockets {
            if t.starts_with("sockets =") && t.contains('{') {
                in_sockets = true;
                brace_depth = 1;
            }
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;
        // At depth 1 inside `sockets = { ... }`, keys look like `"web" = (` or `web = {`.
        if brace_depth == 1 {
            if let Some((lhs, _)) = t.split_once('=') {
                let name = lhs.trim().trim_matches('"');
                if !name.is_empty() && name != "error" {
                    current_socket = Some(name.to_string());
                }
            }
        }
        if let Some(rest) = t.strip_prefix("error =") {
            let val = rest.trim().trim_end_matches(';').trim();
            if !val.is_empty() && val != "0" {
                let label = current_socket.as_deref().unwrap_or("socket");
                errors.push(format!("{label}: error = {val}"));
            }
        }
        brace_depth += opens - closes;
        if brace_depth <= 0 {
            break;
        }
    }
    errors
}

fn run_start(target: DaemonTargetArgs) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let label = validate_label(target.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        if !plist_path.exists() {
            anyhow::bail!(
                "未找到 LaunchAgent 配置文件 {}，请先运行 `idis daemon install`",
                plist_path.display()
            );
        }
        let uid = macos_uid()?;
        let domain = format!("gui/{uid}");
        let domain_target = format!("gui/{uid}/{label}");
        let loaded = macos_is_loaded(&domain_target);
        if !loaded {
            macos_bootstrap_with_retry(
                &domain,
                &domain_target,
                &plist_path,
                "加载 macOS LaunchAgent 失败",
            )?;
        }
        let kick = Command::new("/bin/launchctl")
            .args(["kickstart", &domain_target])
            .output()
            .context("执行 launchctl kickstart 失败")?;
        if !kick.status.success() {
            anyhow::bail!(
                "启动 macOS LaunchAgent 失败: {}",
                String::from_utf8_lossy(&kick.stderr).trim()
            );
        }
        println!("已启动 macOS LaunchAgent「{label}」");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(target.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let svc_path = dir.join(format!("{unit}.service"));
        if !svc_path.exists() {
            anyhow::bail!(
                "未找到 systemd 服务文件 {}，请先运行 `idis daemon install`",
                svc_path.display()
            );
        }
        let sock_path = dir.join(format!("{unit}.socket"));
        if sock_path.exists() {
            let sock_unit = format!("{unit}.socket");
            let st = Command::new("systemctl")
                .args(["--user", "start", &sock_unit])
                .output()
                .context("执行 systemctl --user start (.socket) 失败")?;
            if !st.status.success() {
                anyhow::bail!(
                    "启动 Linux Socket 单元 {sock_unit} 失败: {}",
                    String::from_utf8_lossy(&st.stderr).trim()
                );
            }
        }
        let svc_unit = format!("{unit}.service");
        let st = Command::new("systemctl")
            .args(["--user", "start", &svc_unit])
            .output()
            .context("执行 systemctl --user start 失败")?;
        if !st.status.success() {
            anyhow::bail!(
                "启动 Linux 服务 {svc_unit} 失败: {}",
                String::from_utf8_lossy(&st.stderr).trim()
            );
        }
        println!("已启动 Linux systemd 用户服务「{unit}」");
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = target;
        let out = Command::new("sc.exe")
            .args(["start", DEFAULT_WINDOWS_SERVICE])
            .output()
            .context("执行 sc.exe start idis 失败")?;
        if !out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if sc_output_has_code(&stdout, &stderr, 1056) {
                println!("Windows 服务「{DEFAULT_WINDOWS_SERVICE}」已在运行中");
                return Ok(());
            }
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            anyhow::bail!("启动 Windows 服务失败（可能需要管理员权限）: {detail}");
        }
        println!("已启动 Windows 服务「{DEFAULT_WINDOWS_SERVICE}」");
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = target;
        anyhow::bail!("当前操作系统暂不支持 `idis daemon start`")
    }
}

fn run_stop(target: DaemonTargetArgs) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let label = validate_label(target.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        let uid = macos_uid()?;
        let domain = format!("gui/{uid}");
        let domain_target = format!("gui/{uid}/{label}");
        let loaded = macos_is_loaded(&domain_target);
        if !loaded {
            if !plist_path.exists() {
                anyhow::bail!(
                    "未找到 LaunchAgent 配置文件 {}，请先运行 `idis daemon install`",
                    plist_path.display()
                );
            }
            println!("macOS LaunchAgent「{label}」当前未运行（已处于停止状态）");
            return Ok(());
        }
        macos_bootout_and_wait(&domain, &domain_target, &plist_path);
        if macos_is_loaded(&domain_target) {
            anyhow::bail!("停止 macOS LaunchAgent「{label}」超时，服务仍在运行中");
        }
        println!(
            "已停止 macOS LaunchAgent「{label}」（配置已保留，可使用 `idis daemon start` 重新启动）"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(target.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let svc_path = dir.join(format!("{unit}.service"));
        if !svc_path.exists() {
            anyhow::bail!(
                "未找到 systemd 服务文件 {}，请先运行 `idis daemon install`",
                svc_path.display()
            );
        }
        let sock_path = dir.join(format!("{unit}.socket"));
        let mut units = Vec::new();
        if sock_path.exists() {
            units.push(format!("{unit}.socket"));
        }
        units.push(format!("{unit}.service"));
        let out = Command::new("systemctl")
            .arg("--user")
            .arg("stop")
            .args(&units)
            .output()
            .context("执行 systemctl --user stop 失败")?;
        if !out.status.success() {
            anyhow::bail!(
                "停止 Linux 服务「{unit}」失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        println!(
            "已停止 Linux systemd 用户服务「{unit}」（配置已保留，可使用 `idis daemon start` 重新启动）"
        );
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = target;
        let out = Command::new("sc.exe")
            .args(["stop", DEFAULT_WINDOWS_SERVICE])
            .output()
            .context("执行 sc.exe stop idis 失败")?;
        if !out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if sc_output_has_code(&stdout, &stderr, 1062) {
                println!("Windows 服务「{DEFAULT_WINDOWS_SERVICE}」当前未运行");
                return Ok(());
            }
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            anyhow::bail!("停止 Windows 服务失败（可能需要管理员权限）: {detail}");
        }
        println!("已停止 Windows 服务「{DEFAULT_WINDOWS_SERVICE}」");
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = target;
        anyhow::bail!("当前操作系统暂不支持 `idis daemon stop`")
    }
}

fn run_status(target: DaemonTargetArgs) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let label = validate_label(target.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        let uid = macos_uid()?;
        let domain_target = format!("gui/{uid}/{label}");
        println!("服务名称: {label}");
        println!(
            "配置文件: {} ({})",
            plist_path.display(),
            if plist_path.exists() { "已存在" } else { "未安装" }
        );
        let out = Command::new("/bin/launchctl")
            .args(["print", &domain_target])
            .output()
            .context("执行 launchctl print 失败")?;
        if !out.status.success() {
            println!("运行状态: 未加载 / 未运行");
            return Ok(());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut state_line = None;
        let mut pid_line = None;
        let mut path_line = None;
        for line in text.lines() {
            let t = line.trim();
            if state_line.is_none() && t.starts_with("state =") {
                state_line = Some(t.to_string());
            } else if pid_line.is_none() && t.starts_with("pid =") {
                pid_line = Some(t.to_string());
            } else if path_line.is_none() && t.starts_with("program =") {
                path_line = Some(t.to_string());
            }
        }
        println!("运行状态: 已加载 ({})", state_line.as_deref().unwrap_or("loaded"));
        if let Some(p) = pid_line {
            println!("进程信息: {p}");
        }
        if let Some(prog) = path_line {
            println!("执行程序: {prog}");
        }
        let sock_errors = parse_launchctl_socket_errors(&text);
        if !sock_errors.is_empty() {
            println!(
                "Socket 监听: 异常 ({}) — 按需唤醒已失效，请运行 `idis daemon migrate` 自动修复，或改用 `idis daemon install --keep-alive`",
                sock_errors.join(", ")
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(target.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let svc_path = dir.join(format!("{unit}.service"));
        let sock_path = dir.join(format!("{unit}.socket"));
        println!("服务名称: {unit}");
        println!(
            "服务单元: {} ({})",
            svc_path.display(),
            if svc_path.exists() { "已安装" } else { "未安装" }
        );
        if sock_path.exists() {
            println!("Socket 单元: {} (已安装)", sock_path.display());
        }
        let mut units = vec![format!("{unit}.service")];
        if sock_path.exists() {
            units.push(format!("{unit}.socket"));
        }
        let out = Command::new("systemctl")
            .arg("--user")
            .arg("status")
            .arg("--no-pager")
            .args(&units)
            .output()
            .context("执行 systemctl --user status 失败")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.trim().is_empty() {
            print!("{stdout}");
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.trim().is_empty() {
                print!("{stderr}");
            }
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = target;
        crate::platform::windows_service::query_service_status()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = target;
        anyhow::bail!("当前操作系统暂不支持 `idis daemon status`")
    }
}

fn run_reload(target: DaemonTargetArgs) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let label = validate_label(target.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        if !plist_path.exists() {
            anyhow::bail!(
                "未找到 LaunchAgent 配置文件 {}，请先运行 `idis daemon install`",
                plist_path.display()
            );
        }
        let uid = macos_uid()?;
        let domain = format!("gui/{uid}");
        let domain_target = format!("gui/{uid}/{label}");
        macos_bootout_and_wait(&domain, &domain_target, &plist_path);
        macos_bootstrap_with_retry(
            &domain,
            &domain_target,
            &plist_path,
            "重载 macOS LaunchAgent 失败",
        )?;
        let kick = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &domain_target])
            .output()
            .context("执行 launchctl kickstart 失败")?;
        if !kick.status.success() {
            anyhow::bail!(
                "重启 macOS LaunchAgent 失败: {}",
                String::from_utf8_lossy(&kick.stderr).trim()
            );
        }
        println!("已重载并重启 macOS LaunchAgent「{label}」");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(target.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let svc_path = dir.join(format!("{unit}.service"));
        if !svc_path.exists() {
            anyhow::bail!(
                "未找到 systemd 服务文件 {}，请先运行 `idis daemon install`",
                svc_path.display()
            );
        }
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output()
            .context("执行 systemctl --user daemon-reload 失败")?;
        if !reload.status.success() {
            anyhow::bail!(
                "systemctl --user daemon-reload 失败: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            );
        }
        let sock_path = dir.join(format!("{unit}.socket"));
        let target_unit = if sock_path.exists() {
            // Restart socket + service if active so new binary/config takes effect immediately.
            let _ = Command::new("systemctl")
                .args(["--user", "restart", &format!("{unit}.socket")])
                .output();
            format!("{unit}.service")
        } else {
            format!("{unit}.service")
        };
        let rest = Command::new("systemctl")
            .args(["--user", "restart", &target_unit])
            .output()
            .context("执行 systemctl --user restart 失败")?;
        if !rest.status.success() {
            anyhow::bail!(
                "重载 Linux 服务 {target_unit} 失败: {}",
                String::from_utf8_lossy(&rest.stderr).trim()
            );
        }
        println!("已重载并重启 Linux systemd 用户服务「{unit}」");
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = target;
        let _ = Command::new("sc.exe")
            .args(["stop", DEFAULT_WINDOWS_SERVICE])
            .output();
        std::thread::sleep(std::time::Duration::from_millis(800));
        let start = Command::new("sc.exe")
            .args(["start", DEFAULT_WINDOWS_SERVICE])
            .output()
            .context("执行 sc.exe start idis 失败")?;
        if !start.status.success() {
            anyhow::bail!(
                "重载 Windows 服务失败（可能需要管理员权限）: {}",
                String::from_utf8_lossy(&start.stderr).trim()
            );
        }
        println!("已重载并重启 Windows 服务「{DEFAULT_WINDOWS_SERVICE}」");
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = target;
        anyhow::bail!("当前操作系统暂不支持 `idis daemon reload`")
    }
}

/// Canonical OS service manager identifier for UI display and diagnostics.
pub fn daemon_manager_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "launchd"
    }
    #[cfg(target_os = "linux")]
    {
        "systemd"
    }
    #[cfg(target_os = "windows")]
    {
        "windows_service"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "unsupported"
    }
}

/// Default OS service label / unit name for the current platform.
pub fn default_daemon_label() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        DEFAULT_MACOS_LABEL
    }
    #[cfg(target_os = "linux")]
    {
        DEFAULT_LINUX_UNIT
    }
    #[cfg(target_os = "windows")]
    {
        DEFAULT_WINDOWS_SERVICE
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "idis"
    }
}

fn build_detached_daemon_command(exe: &Path, subcommand: &str) -> Command {
    let mut cmd = Command::new(exe);
    cmd.args(["daemon", subcommand])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

#[cfg(windows)]
fn spawn_detached_windows_daemon(exe: &Path, subcommand: &str) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    let mut cmd = build_detached_daemon_command(exe, subcommand);
    cmd.creation_flags(
        CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB,
    );
    match cmd.spawn() {
        Ok(child) => Ok(child),
        Err(err) => {
            tracing::warn!(
                error = %err,
                subcommand,
                "spawn with CREATE_BREAKAWAY_FROM_JOB failed; falling back to detached spawn without breakaway"
            );
            let mut fallback = build_detached_daemon_command(exe, subcommand);
            fallback.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
            fallback.spawn()
        }
    }
}

/// Spawn `<exe> daemon <reload|migrate>` in a detached process group so that when the OS
/// service manager stops the currently running `idis` daemon (e.g. `launchctl bootout` or
/// `systemctl --user restart`), the helper survives and finishes bootstrapping/starting the
/// updated service cleanly.
pub fn spawn_detached_daemon_subcommand(exe: &Path, subcommand: &str) -> Result<()> {
    if !matches!(subcommand, "reload" | "migrate" | "start" | "stop") {
        anyhow::bail!("不支持的后台服务操作: {subcommand}");
    }
    #[cfg(windows)]
    {
        spawn_detached_windows_daemon(exe, subcommand)
            .with_context(|| format!("启动后台服务命令 `daemon {subcommand}` 失败"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut cmd = build_detached_daemon_command(exe, subcommand);
        cmd.spawn()
            .with_context(|| format!("启动后台服务命令 `daemon {subcommand}` 失败"))?;
        Ok(())
    }
}

/// Returns `true` if a registered OS daemon exists for the default (or given) label.
pub fn is_daemon_installed(label: Option<&str>) -> bool {
    #[cfg(target_os = "macos")]
    {
        let l = label.unwrap_or(DEFAULT_MACOS_LABEL);
        macos_plist_path(l).map(|p| p.exists()).unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        let u = label.unwrap_or(DEFAULT_LINUX_UNIT);
        linux_systemd_user_dir()
            .map(|d| d.join(format!("{u}.service")).exists())
            .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = label;
        Command::new("sc.exe")
            .args(["qc", DEFAULT_WINDOWS_SERVICE])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = label;
        false
    }
}

fn run_migrate(args: DaemonMigrateArgs) -> Result<()> {
    let new_exe = current_exe_resolved()?;

    #[cfg(target_os = "macos")]
    {
        let label = validate_label(args.label.as_deref().unwrap_or(DEFAULT_MACOS_LABEL))?;
        let plist_path = macos_plist_path(&label)?;
        if !plist_path.exists() {
            anyhow::bail!(
                "未找到已注册的 macOS LaunchAgent（{}），请先使用 `idis daemon install` 注册",
                plist_path.display()
            );
        }
        let target_exe = if !args.dry_run {
            match crate::macos_codesign::ensure_macos_stable_bundle_if_configured(
                &new_exe,
                env!("CARGO_PKG_VERSION"),
            )? {
                Some(bundle_exe) => {
                    println!(
                        "已同步新版本至持久签名应用包并完成无感重签: {}",
                        bundle_exe.display()
                    );
                    bundle_exe
                }
                None => new_exe.clone(),
            }
        } else if crate::macos_codesign::is_persistent_codesign_configured() {
            crate::macos_codesign::default_app_bundle_dir()
                .map(|b| b.join("Contents").join("MacOS").join("idis"))
                .unwrap_or_else(|_| new_exe.clone())
        } else {
            new_exe.clone()
        };
        let raw = std::fs::read(&plist_path)
            .with_context(|| format!("读取 {} 失败", plist_path.display()))?;
        let (migrated_xml, summary) = migrate_macos_plist_bytes(&raw, &target_exe)?;
        print_migration_summary(&summary, args.dry_run);
        if args.dry_run {
            println!("# Migrated plist ({}):\n{migrated_xml}", plist_path.display());
            return Ok(());
        }
        let uid = macos_uid()?;
        let domain = format!("gui/{uid}");
        let domain_target = format!("gui/{uid}/{label}");
        macos_bootout_and_wait(&domain, &domain_target, &plist_path);
        std::fs::write(&plist_path, &migrated_xml)
            .with_context(|| format!("写入迁移后的 plist 失败: {}", plist_path.display()))?;
        macos_bootstrap_with_retry(
            &domain,
            &domain_target,
            &plist_path,
            "迁移后加载 macOS LaunchAgent 失败",
        )?;
        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &domain_target])
            .output();
        println!("已完成 macOS LaunchAgent「{label}」迁移并重启");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let unit = validate_label(args.label.as_deref().unwrap_or(DEFAULT_LINUX_UNIT))?;
        let dir = linux_systemd_user_dir()?;
        let svc_path = dir.join(format!("{unit}.service"));
        let sock_path = dir.join(format!("{unit}.socket"));
        if !svc_path.exists() {
            anyhow::bail!(
                "未找到已注册的 Linux systemd 服务（{}），请先使用 `idis daemon install` 注册",
                svc_path.display()
            );
        }
        let old_text = std::fs::read_to_string(&svc_path)
            .with_context(|| format!("读取 {} 失败", svc_path.display()))?;
        let (new_svc, new_sock, summary) =
            migrate_linux_systemd_service(&old_text, &unit, &new_exe, sock_path.exists())?;
        print_migration_summary(&summary, args.dry_run);
        if args.dry_run {
            println!("# Migrated service ({}):\n{new_svc}", svc_path.display());
            if let Some(ref s) = new_sock {
                println!("# Migrated socket ({}):\n{s}", sock_path.display());
            }
            return Ok(());
        }
        std::fs::write(&svc_path, new_svc)
            .with_context(|| format!("写入 {} 失败", svc_path.display()))?;
        if let Some(sock) = new_sock {
            std::fs::write(&sock_path, sock)
                .with_context(|| format!("写入 {} 失败", sock_path.display()))?;
        } else if sock_path.exists() {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", &format!("{unit}.socket")])
                .output();
            let _ = std::fs::remove_file(&sock_path);
        }
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output()
            .context("执行 systemctl --user daemon-reload 失败")?;
        if !reload.status.success() {
            anyhow::bail!(
                "systemctl --user daemon-reload 失败: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            );
        }
        if sock_path.exists() {
            let _ = Command::new("systemctl")
                .args(["--user", "restart", &format!("{unit}.socket")])
                .output();
        }
        let rest = Command::new("systemctl")
            .args(["--user", "restart", &format!("{unit}.service")])
            .output()
            .context("执行 systemctl --user restart 失败")?;
        if !rest.status.success() {
            anyhow::bail!(
                "迁移后重启 Linux 服务失败: {}",
                String::from_utf8_lossy(&rest.stderr).trim()
            );
        }
        println!("已完成 Linux systemd 用户服务「{unit}」迁移并重启");
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let qc = Command::new("sc.exe")
            .args(["qc", DEFAULT_WINDOWS_SERVICE])
            .output()
            .context("执行 sc.exe qc idis 失败")?;
        if !qc.status.success() {
            anyhow::bail!(
                "未找到已注册的 Windows 服务「{DEFAULT_WINDOWS_SERVICE}」，请先使用 `idis daemon install` 注册"
            );
        }
        let qc_text = String::from_utf8_lossy(&qc.stdout);
        let bin_line = parse_sc_qc_binary_path(&qc_text)
            .ok_or_else(|| anyhow!("无法解析现有 Windows 服务的 BINARY_PATH_NAME"))?;
        let tokens = split_command_line(&bin_line);
        if tokens.is_empty() {
            anyhow::bail!("现有 Windows 服务的 BINARY_PATH_NAME 为空");
        }
        let old_exe = tokens[0].clone();
        let filtered_old: Vec<String> = tokens[1..]
            .iter()
            .filter(|a| a.as_str() != "--windows-service")
            .cloned()
            .collect();
        let (kept_args, removed_args) = sanitize_migrated_cli_args(&filtered_old);
        let summary = MigrationSummary {
            old_exe,
            new_exe: new_exe.display().to_string(),
            removed_args,
            kept_args: kept_args.clone(),
            socket_bind_repaired: None,
            switched_to_keep_alive: None,
        };
        print_migration_summary(&summary, args.dry_run);
        let default_cfg = crate::user_config::default_config_path().map(|p| p.display().to_string());
        let yaml_ffmpeg = default_cfg
            .as_deref()
            .map(Path::new)
            .and_then(|p| crate::user_config::load_yaml_file(p).ok())
            .map(|u| u.ffmpeg_path)
            .filter(|s| !s.trim().is_empty());
        if args.dry_run {
            let preview = crate::platform::windows_service_args::build_service_bin_path(
                &new_exe.display().to_string(),
                &kept_args,
                default_cfg.as_deref(),
                yaml_ffmpeg.as_deref(),
            );
            println!("# Migrated Windows Service binPath:\n  {preview}");
            return Ok(());
        }
        crate::platform::windows_service::install_service(
            &kept_args,
            default_cfg,
            yaml_ffmpeg,
        )?;
        ensure_windows_firewall_inbound_rule(&new_exe);
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (args, new_exe);
        anyhow::bail!("当前操作系统暂不支持 `idis daemon migrate`")
    }
}

fn run_codesign_setup(args: DaemonCodesignSetupArgs) -> Result<()> {
    let exe = current_exe_resolved()?;
    let res = crate::macos_codesign::setup_macos_codesign(
        &exe,
        args.identity.as_deref(),
        args.force,
        args.sudo_trust,
    )?;

    println!("macOS 升级免重授权限（持久签名）配置完成：");
    println!("  应用包路径: {}", res.bundle_dir.display());
    println!("  应用包程序: {}", res.bundle_exe.display());
    println!("  签名身份  : {}", res.identity);
    if res.created_new_cert {
        println!("  证书状态  : 已新建 10 年期本地代码签名证书并配置无弹窗签名钥匙串");
    }
    if let Some(ref cert) = res.cert_path {
        println!(
            "  公钥证书  : {} ({})",
            cert.display(),
            if res.cert_trusted {
                "已受系统代码签名信任"
            } else {
                "待手动信任（见下方提示）"
            }
        );
    }
    if let Some(ref dr) = res.designated_requirement {
        println!(
            "  签名锚点  : {} ({})",
            dr,
            if res.tcc_stable {
                "TCC 跨版本稳定（无 cdhash）"
            } else {
                "警告：仍含易变哈希，请检查证书"
            }
        );
    }
    if let Some(ref hint) = res.trust_hint {
        println!("\n[关键步骤：写入 macOS 系统信任域（必需）]");
        println!("  macOS 录屏与辅助功能权限由系统级 tccd (root) 校验，仅写入用户钥匙串无法免重授权。");
        println!("  请执行以下命令将本地证书写入 System.keychain（或重新运行 `idis daemon codesign-setup --sudo-trust`）：");
        println!("  {hint}");
    }

    if !args.no_migrate && is_daemon_installed(args.label.as_deref()) {
        println!("\n检测到已注册的 LaunchAgent，正在自动迁移至持久签名应用包并重启...");
        run_migrate(DaemonMigrateArgs {
            label: args.label,
            dry_run: false,
        })?;
    }

    println!("\n[最后一步（仅需操作这一次）]");
    println!("  若此前已给旧版/未信任签名的 idis 授过权，建议先清理旧 TCC 记录避免残留旧哈希：");
    println!("  tccutil reset ScreenCapture {} && tccutil reset Accessibility {}", crate::macos_codesign::MACOS_BUNDLE_ID, crate::macos_codesign::MACOS_BUNDLE_ID);
    println!("  然后打开「系统设置 → 隐私与安全性」：");
    println!("  1) 在「屏幕录制」中勾选 `idis`（或点击 `+` 选择 {}）", res.bundle_dir.display());
    println!("  2) 在「辅助功能」中勾选 `idis`（如需网页/iPad 控屏）");
    println!("  此后无论是通过网页管理端一键升级，还是运行 `idis update --migrate --reload-daemon`，");
    println!("  都会自动复用同一系统信任证书与 Bundle ID，不再要求重新授权。");
    Ok(())
}

fn run_codesign_status() -> Result<()> {
    let st = crate::macos_codesign::inspect_codesign_status();
    if !st.supported {
        println!("当前平台（{}）无需 macOS TCC 代码签名配置。", std::env::consts::OS);
        return Ok(());
    }
    println!("macOS 升级免重授权限状态：");
    println!("  状态摘要  : {}", st.summary);
    println!("  持久签名  : {}", if st.configured { "已配置" } else { "未配置" });
    println!(
        "  运行载体  : {}",
        if st.running_in_bundle {
            "稳定应用包 (idis.app)"
        } else {
            "裸命令行可执行文件"
        }
    );
    println!(
        "  TCC 稳定性: {}",
        if st.tcc_stable {
            "稳定（升级后无需重新授权）"
        } else {
            "不稳定（升级后可能需重授录屏/辅助功能权限）"
        }
    );
    if let Some(ref id) = st.identity {
        println!("  签名身份  : {id}");
    }
    if let Some(ref bp) = st.bundle_path {
        println!("  应用包目录: {bp}");
    }
    if let Some(ref dr) = st.designated_requirement {
        println!("  签名锚点  : {dr}");
    }
    if !st.tcc_stable {
        if st.configured {
            println!(
                "\n提示: 请运行 `idis daemon codesign-setup --sudo-trust` 将证书写入系统信任域并迁移服务。"
            );
        } else {
            println!("\n提示: 运行 `idis daemon codesign-setup --sudo-trust` 即可一键开启升级免重授权。");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_web_bind_handles_ipv4_ipv6_and_equals() {
        assert_eq!(extract_web_bind(&[]), ("127.0.0.1".to_string(), 8787));
        assert_eq!(
            extract_web_bind(&["--web".into(), "--web-bind".into(), "0.0.0.0:9090".into()]),
            ("0.0.0.0".to_string(), 9090)
        );
        assert_eq!(
            extract_web_bind(&["--web-bind=[::1]:8888".into()]),
            ("::1".to_string(), 8888)
        );
    }

    #[test]
    fn macos_plist_renders_socket_activation_and_keep_alive_modes() {
        let exe = Path::new("/usr/local/bin/idis");
        let log_dir = Path::new("/tmp");
        let args = vec![
            "--web".to_string(),
            "--web-bind".to_string(),
            "127.0.0.1:8787".to_string(),
            "--tls-tailscale".to_string(),
        ];

        let sock_plist = render_macos_plist("com.idis.agent", exe, &args, false, log_dir);
        assert!(sock_plist.contains("<key>Sockets</key>"));
        assert!(sock_plist.contains("<string>8787</string>"));
        assert!(sock_plist.contains("<key>TERM</key>"));
        assert!(sock_plist.contains("<string>xterm-256color</string>"));
        assert!(sock_plist.contains("<key>RunAtLoad</key>\n  <false/>"));

        let ka_plist = render_macos_plist("com.idis.agent", exe, &args, true, log_dir);
        assert!(!ka_plist.contains("<key>Sockets</key>"));
        assert!(ka_plist.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(ka_plist.contains("<string>--tls-tailscale</string>"));
    }

    #[test]
    fn linux_systemd_units_render_socket_and_keep_alive_modes() {
        let exe = Path::new("/usr/local/bin/idis");
        let args = vec!["--web".to_string(), "--web-bind".to_string(), "127.0.0.1:8787".to_string()];

        let (svc, sock) = render_linux_systemd_units("idis", exe, &args, false, Some(":0"), None, None);
        assert!(svc.contains("Requires=idis.socket"));
        assert!(svc.contains("Environment=DISPLAY=:0"));
        let sock = sock.expect("socket unit expected in on-demand mode");
        assert!(sock.contains("ListenStream=127.0.0.1:8787"));
        assert!(sock.contains("FileDescriptorName=web"));

        let (ka_svc, ka_sock) = render_linux_systemd_units("idis", exe, &args, true, None, None, None);
        assert!(ka_sock.is_none());
        assert!(ka_svc.contains("Restart=on-failure"));
        assert!(ka_svc.contains("WantedBy=default.target"));
    }

    #[test]
    fn validate_label_rejects_traversal_and_shell_chars() {
        assert!(validate_label("com.idis.agent").is_ok());
        assert!(validate_label("../evil").is_err());
        assert!(validate_label("bad;rm -rf /").is_err());
        assert!(validate_label("").is_err());
    }

    #[test]
    fn sanitize_migrated_cli_args_strips_deprecated_and_unknown_flags() {
        let old = vec![
            "--web".to_string(),
            "--sentry-dsn".to_string(),
            "https://example.invalid/123".to_string(),
            "--sentry-env=production".to_string(),
            "--no-sentry".to_string(),
            "--debug-log".to_string(),
            "/tmp/old-trace.jsonl".to_string(),
            "--legacy-removed-flag".to_string(),
            "stale-val".to_string(),
            "--trusted-devices-file".to_string(),
            "/tmp/old-trust.txt".to_string(),
            "--trust-usb".to_string(),
            "--web-independent-screen".to_string(),
            "--install-service".to_string(),
            "--web-bind".to_string(),
            "0.0.0.0:8787".to_string(),
            "--tls-tailscale".to_string(),
        ];
        let (kept, removed) = sanitize_migrated_cli_args(&old);
        assert_eq!(
            kept,
            vec!["--web", "--web-bind", "0.0.0.0:8787", "--tls-tailscale"]
        );
        assert!(removed.contains(&"--sentry-dsn".to_string()));
        assert!(removed.contains(&"--sentry-env=production".to_string()));
        assert!(removed.contains(&"--no-sentry".to_string()));
        assert!(removed.contains(&"--debug-log".to_string()));
        assert!(removed.contains(&"/tmp/old-trace.jsonl".to_string()));
        assert!(removed.contains(&"--legacy-removed-flag".to_string()));
        assert!(removed.contains(&"stale-val".to_string()));
        assert!(removed.contains(&"--trusted-devices-file".to_string()));
        assert!(removed.contains(&"/tmp/old-trust.txt".to_string()));
        assert!(removed.contains(&"--trust-usb".to_string()));
        assert!(removed.contains(&"--web-independent-screen".to_string()));
        assert!(removed.contains(&"--install-service".to_string()));
    }

    #[test]
    fn migrate_macos_plist_updates_exe_strips_deprecated_and_injects_term() {
        let old_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.idis.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/old/path/idis</string>
    <string>--web</string>
    <string>--sentry-dsn</string>
    <string>https://old.invalid/1</string>
    <string>--tls-tailscale</string>
  </array>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>"#;
        let (xml, summary) =
            migrate_macos_plist_bytes(old_plist.as_bytes(), Path::new("/new/path/idis")).unwrap();
        assert_eq!(summary.old_exe, "/old/path/idis");
        assert_eq!(summary.new_exe, "/new/path/idis");
        assert_eq!(summary.kept_args, vec!["--web", "--tls-tailscale"]);
        assert!(summary.removed_args.contains(&"--sentry-dsn".to_string()));
        assert!(xml.contains("/new/path/idis"));
        assert!(!xml.contains("sentry-dsn"));
        assert!(xml.contains("xterm-256color"));
    }

    #[test]
    fn migrate_linux_service_and_windows_sc_qc_parsing_work() {
        let old_svc = "\
[Unit]\n\
Description=idis\n\
[Service]\n\
Environment=DISPLAY=:1\n\
ExecStart=\"/opt/old/idis\" --web --sentry-env prod --web-bind 127.0.0.1:9000\n";
        let (svc, sock, summary) =
            migrate_linux_systemd_service(old_svc, "idis", Path::new("/opt/new/idis"), true)
                .unwrap();
        assert_eq!(summary.old_exe, "/opt/old/idis");
        assert_eq!(summary.kept_args, vec!["--web", "--web-bind", "127.0.0.1:9000"]);
        assert!(svc.contains("/opt/new/idis"));
        assert!(!svc.contains("sentry-env"));
        assert!(svc.contains("Environment=DISPLAY=:1"));
        assert!(sock.unwrap().contains("ListenStream=127.0.0.1:9000"));

        let qc = "\
[SC] QueryServiceConfig SUCCESS\n\
        SERVICE_NAME: idis\n\
        BINARY_PATH_NAME   : \"C:\\Program Files\\idis\\idis.exe\" --windows-service --web --sentry-dsn foo\n";
        let parsed = parse_sc_qc_binary_path(qc).unwrap();
        let toks = split_command_line(&parsed);
        assert_eq!(toks[0], r"C:\Program Files\idis\idis.exe");
        assert_eq!(toks[1], "--windows-service");
    }

    #[test]
    fn interface_name_detection_and_socket_bind_resolution() {
        for iface in ["utun4", "en0", "lo", "lo0", "tailscale0", "wg0", "enp3s0", "br-a1b2"] {
            assert!(is_likely_interface_name(iface), "{iface} should be detected as interface name");
        }
        for non_iface in ["127.0.0.1", "0.0.0.0", "::1", "localhost", "my-host.local", "enterprise", ""] {
            assert!(
                !is_likely_interface_name(non_iface),
                "{non_iface} must not be detected as interface name"
            );
        }

        // IP and localhost pass through untouched without calling resolver.
        let ip_res = resolve_socket_host_with("127.0.0.1", 8787, |_| unreachable!()).unwrap();
        assert_eq!(ip_res.host, "127.0.0.1");
        assert_eq!(ip_res.resolved_from_interface, None);

        let lh_res = resolve_socket_host_with("localhost", 8787, |_| unreachable!()).unwrap();
        assert_eq!(lh_res.host, "localhost");
        assert_eq!(lh_res.resolved_from_interface, None);

        // Mocked utun4 resolves to IPv4 for launchd/systemd while keeping CLI args intact.
        let resolved_v4 =
            resolve_socket_host_with("utun4", 8787, |_| Ok("100.64.0.1".parse().unwrap())).unwrap();
        assert_eq!(resolved_v4.host, "100.64.0.1");
        assert_eq!(resolved_v4.resolved_from_interface.as_deref(), Some("utun4"));

        let args = vec![
            "--web".to_string(),
            "--web-bind".to_string(),
            "utun4:8787".to_string(),
        ];
        let plist = render_macos_plist_with_bind(
            "com.idis.agent",
            Path::new("/usr/local/bin/idis"),
            &args,
            false,
            Path::new("/tmp"),
            Some(&resolved_v4),
        );
        assert!(plist.contains("<key>SockNodeName</key>\n      <string>100.64.0.1</string>"));
        assert!(plist.contains("<key>SockFamily</key>\n      <string>IPv4</string>"));
        assert!(plist.contains("<string>utun4:8787</string>"));

        let (_svc, sock) = render_linux_systemd_units_with_bind(
            "idis",
            Path::new("/usr/local/bin/idis"),
            &args,
            false,
            None,
            None,
            None,
            Some(&resolved_v4),
        );
        assert!(sock.unwrap().contains("ListenStream=100.64.0.1:8787"));

        // IPv6 interface resolution sets SockFamily=IPv6 and brackets ListenStream.
        let resolved_v6 =
            resolve_socket_host_with("utun4", 8787, |_| Ok("fd00::1".parse().unwrap())).unwrap();
        let plist_v6 = render_macos_plist_with_bind(
            "com.idis.agent",
            Path::new("/usr/local/bin/idis"),
            &args,
            false,
            Path::new("/tmp"),
            Some(&resolved_v6),
        );
        assert!(plist_v6.contains("<key>SockNodeName</key>\n      <string>fd00::1</string>"));
        assert!(plist_v6.contains("<key>SockFamily</key>\n      <string>IPv6</string>"));
        let (_svc6, sock6) = render_linux_systemd_units_with_bind(
            "idis",
            Path::new("/usr/local/bin/idis"),
            &args,
            false,
            None,
            None,
            None,
            Some(&resolved_v6),
        );
        assert!(sock6.unwrap().contains("ListenStream=[fd00::1]:8787"));

        // Unresolvable interface name fails with actionable guidance instead of writing broken plist.
        let err = resolve_socket_host_with("utun9", 8787, |_| anyhow::bail!("no such interface"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("utun9") && err.contains("--keep-alive"));
    }

    #[test]
    fn migrate_repairs_interface_name_in_macos_plist_and_linux_socket() {
        let broken_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.idis.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/old/path/idis</string>
    <string>--web</string>
    <string>--web-bind</string>
    <string>utun4:8787</string>
  </array>
  <key>Sockets</key>
  <dict>
    <key>web</key>
    <dict>
      <key>SockNodeName</key>
      <string>utun4</string>
      <key>SockServiceName</key>
      <string>8787</string>
      <key>SockType</key>
      <string>stream</string>
      <key>SockFamily</key>
      <string>IPv4</string>
    </dict>
  </dict>
  <key>RunAtLoad</key>
  <false/>
  <key>KeepAlive</key>
  <false/>
</dict>
</plist>"#;

        // macOS launchd lacks FreeBind: migrating a plist with `SockNodeName=utun4` (or any
        // non-loopback/Tailscale IP) must upgrade it to KeepAlive + `--idle-exit-secs 0` instead
        // of leaving a Socket Activation binding that permanently breaks with 0x31 on reboot.
        let (xml, summary) = migrate_macos_plist_bytes_with(
            broken_plist.as_bytes(),
            Path::new("/new/path/idis"),
            |_| anyhow::bail!("offline interface must not block KeepAlive upgrade"),
        )
        .unwrap();
        assert!(summary.switched_to_keep_alive.is_some());
        assert!(!xml.contains("<key>Sockets</key>"));
        assert!(xml.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(xml.contains("<string>--idle-exit-secs</string>"));
        assert!(xml.contains("<string>0</string>"));
        assert!(xml.contains("<string>utun4:8787</string>"));

        // Static Tailscale IP in macOS LaunchAgent Sockets must also migrate to KeepAlive,
        // while loopback `127.0.0.1` Socket Activation remains intact.
        let tailscale_ip_plist = broken_plist.replace("<string>utun4</string>", "<string>100.64.0.1</string>");
        let (ts_xml, ts_summary) =
            migrate_macos_plist_bytes(tailscale_ip_plist.as_bytes(), Path::new("/new/path/idis"))
                .unwrap();
        assert!(ts_summary.switched_to_keep_alive.is_some());
        assert!(!ts_xml.contains("<key>Sockets</key>"));
        assert!(ts_xml.contains("<key>KeepAlive</key>\n\t<true/>"));

        let loopback_plist = broken_plist
            .replace("<string>utun4</string>", "<string>127.0.0.1</string>")
            .replace("<string>utun4:8787</string>", "<string>127.0.0.1:8787</string>");
        let (lo_xml, lo_summary) =
            migrate_macos_plist_bytes(loopback_plist.as_bytes(), Path::new("/new/path/idis"))
                .unwrap();
        assert!(lo_summary.switched_to_keep_alive.is_none());
        assert!(lo_xml.contains("<key>Sockets</key>"));
        assert!(lo_xml.contains("<string>127.0.0.1</string>"));

        let old_svc = "\
[Unit]\n\
Description=idis\n\
[Service]\n\
ExecStart=\"/opt/old/idis\" --web --web-bind tailscale0:8787\n";
        let (_svc, sock, lsum) = migrate_linux_systemd_service_with(
            old_svc,
            "idis",
            Path::new("/opt/new/idis"),
            true,
            |iface| {
                assert_eq!(iface, "tailscale0");
                Ok("100.64.0.2".parse().unwrap())
            },
        )
        .unwrap();
        assert_eq!(
            lsum.socket_bind_repaired,
            Some(("tailscale0".to_string(), "100.64.0.2".to_string()))
        );
        let sock_str = sock.unwrap();
        assert!(sock_str.contains("ListenStream=100.64.0.2:8787"));
        assert!(sock_str.contains("FreeBind=true"));
    }

    #[test]
    fn parse_launchctl_socket_errors_and_sc_codes_work() {
        let broken_print = r#"
gui/501/com.idis.agent = {
    state = not running
    sockets = {
        "web" = (
            {
                active = 0
                error = 3
            }
        )
    }
}
"#;
        assert_eq!(
            parse_launchctl_socket_errors(broken_print),
            vec!["web: error = 3".to_string()]
        );

        let healthy_print = r#"
gui/501/com.idis.agent = {
    state = running
    sockets = {
        "web" = (
            {
                active = 1
                error = 0
            }
        )
    }
}
"#;
        assert!(parse_launchctl_socket_errors(healthy_print).is_empty());

        assert!(sc_output_has_code("[SC] StartService FAILED 1056:\nAn instance is running.", "", 1056));
        assert!(sc_output_has_code("", "[SC] ControlService FAILED 1062:", 1062));
        assert!(!sc_output_has_code("[SC] StartService FAILED 10560:", "", 1056));
    }

    #[test]
    fn systemd_quote_arg_escapes_dollar_and_strips_newlines() {
        assert_eq!(systemd_quote_arg("pass$HOME"), "\"pass$$HOME\"");
        assert_eq!(
            systemd_quote_arg("tok\nExecStart=/bin/sh"),
            "tokExecStart=/bin/sh"
        );
        assert_eq!(systemd_quote_arg("a \"b\" $1\r\n"), "\"a \\\"b\\\" $$1\"");
    }

    #[test]
    fn build_windows_firewall_rule_args_strips_verbatim_prefix_and_builds_exact_netsh_args() {
        let (delete_args, add_args) = build_windows_firewall_rule_args(Path::new(
            r"\\?\C:\Users\alice\AppData\Local\mise\installs\github-mr-lyc-idis\0.8.2\idis.exe",
        ));
        assert_eq!(
            delete_args,
            vec![
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=idis (Inbound)",
            ]
        );
        assert_eq!(
            add_args,
            vec![
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=idis (Inbound)",
                "dir=in",
                "action=allow",
                r"program=C:\Users\alice\AppData\Local\mise\installs\github-mr-lyc-idis\0.8.2\idis.exe",
                "enable=yes",
                "profile=any",
            ]
        );
    }
}
