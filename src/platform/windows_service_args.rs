//! Cross-platform Windows service command-line quoting & argument-forwarding helpers.
//! Compiled on all platforms so unit tests verify argument quoting, flag stripping, and
//! default service option injection on Linux/macOS CI as well as Windows.

/// Quote a single argument according to Microsoft C/C++ `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            // Double all preceding backslashes plus one backslash to escape the quote.
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    // Double trailing backslashes so they don't escape the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Format an executable path + argument vector into a Win32 command line string.
pub fn format_windows_command_line(exe_path: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_windows_arg(exe_path));
    for a in args {
        parts.push(quote_windows_arg(a));
    }
    parts.join(" ")
}

fn has_flag(args: &[String], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    args.iter().any(|a| a == flag || a.starts_with(&prefix))
}

/// Build the Windows Service `binPath` argument list from the raw CLI args passed to
/// `idis --install-service ...`.
///
/// Behavior:
/// - Strips one-shot service management & internal worker flags
/// - Prepends `--windows-service`
/// - Ensures `--config <abs_path>` is present when resolved so `NT AUTHORITY\SYSTEM`
///   reads the installing user's `idis.yaml` (trusted devices, ffmpeg_path, settings)
/// - Ensures `--ffmpeg-path <abs_path>` is present when not passed and resolved from PATH
/// - Ensures `--idle-exit-secs 0` unless explicitly specified (services stay resident)
/// - Ensures `--on-lock-web keep` unless `--on-lock-web` or `--on-lock` was specified
///   (so the LocalSystem service streams the Winlogon lock screen for remote unlock)
/// - Ensures `--web` if any `--web-*` option was provided without `--web`
pub fn build_service_bin_args(
    raw_args: &[String],
    resolved_config_path: Option<&str>,
    resolved_ffmpeg_path: Option<&str>,
) -> Vec<String> {
    let mut forwarded = Vec::with_capacity(raw_args.len() + 10);
    let mut i = 0usize;
    while i < raw_args.len() {
        let a = &raw_args[i];
        if matches!(
            a.as_str(),
            "--install-service"
                | "--uninstall-service"
                | "--service-status"
                | "--windows-service"
                | "--windows-service-worker"
        ) {
            i += 1;
            continue;
        }
        if a == "--windows-service-stop-event" {
            i += 2;
            continue;
        }
        if a.starts_with("--windows-service-stop-event=") {
            i += 1;
            continue;
        }
        forwarded.push(a.clone());
        i += 1;
    }

    let has_web_subflag = forwarded.iter().any(|a| {
        a == "--web-bind"
            || a.starts_with("--web-bind=")
            || a == "--web-admin-token"
            || a.starts_with("--web-admin-token=")
            || a == "--web-view-token"
            || a.starts_with("--web-view-token=")
            || a == "--max-web-viewers"
            || a.starts_with("--max-web-viewers=")
    });
    if has_web_subflag && !has_flag(&forwarded, "--web") {
        forwarded.push("--web".to_string());
    }

    if !has_flag(&forwarded, "--config") {
        if let Some(cfg_path) = resolved_config_path.map(str::trim).filter(|s| !s.is_empty()) {
            forwarded.push("--config".to_string());
            forwarded.push(cfg_path.to_string());
        }
    }

    if !has_flag(&forwarded, "--ffmpeg-path") {
        if let Some(ff) = resolved_ffmpeg_path.map(str::trim).filter(|s| !s.is_empty()) {
            forwarded.push("--ffmpeg-path".to_string());
            forwarded.push(ff.to_string());
        }
    }

    if !has_flag(&forwarded, "--idle-exit-secs") {
        forwarded.push("--idle-exit-secs".to_string());
        forwarded.push("0".to_string());
    }

    if !has_flag(&forwarded, "--on-lock-web") && !has_flag(&forwarded, "--on-lock") {
        forwarded.push("--on-lock-web".to_string());
        forwarded.push("keep".to_string());
    }

    let mut out = Vec::with_capacity(forwarded.len() + 1);
    out.push("--windows-service".to_string());
    out.extend(forwarded);
    out
}

/// Build the full SCM `binPath` string (`"<exe>" --windows-service ...`).
pub fn build_service_bin_path(
    exe_path: &str,
    raw_args: &[String],
    resolved_config_path: Option<&str>,
    resolved_ffmpeg_path: Option<&str>,
) -> String {
    let args = build_service_bin_args(raw_args, resolved_config_path, resolved_ffmpeg_path);
    format_windows_command_line(exe_path, &args)
}

/// Transform Session 0 supervisor args into Session N worker args (`--windows-service-worker`
/// + `--windows-service-stop-event <event_name>`).
pub fn build_service_worker_args(supervisor_args: &[String], stop_event_name: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(supervisor_args.len() + 4);
    out.push("--windows-service-worker".to_string());
    if !stop_event_name.trim().is_empty() {
        out.push("--windows-service-stop-event".to_string());
        out.push(stop_event_name.to_string());
    }
    let mut i = 0usize;
    while i < supervisor_args.len() {
        let a = &supervisor_args[i];
        if matches!(
            a.as_str(),
            "--windows-service"
                | "--windows-service-worker"
                | "--install-service"
                | "--uninstall-service"
                | "--service-status"
        ) {
            i += 1;
            continue;
        }
        if a == "--windows-service-stop-event" {
            i += 2;
            continue;
        }
        if a.starts_with("--windows-service-stop-event=") {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_windows_arg_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("--web"), "--web");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\idis\idis.exe"),
            r#""C:\Program Files\idis\idis.exe""#
        );
        assert_eq!(
            quote_windows_arg(r#"C:\dir\"quoted"\"#),
            r#""C:\dir\\\"quoted\"\\""#
        );
        assert_eq!(quote_windows_arg(""), r#""""#);
    }

    #[test]
    fn build_service_bin_path_forwards_flags_and_injects_service_defaults() {
        let raw = vec![
            "--install-service".to_string(),
            "--web-bind".to_string(),
            "0.0.0.0:8787".to_string(),
            "--web-admin-token".to_string(),
            "my-secret-token".to_string(),
        ];
        let cmd = build_service_bin_path(
            r"C:\Tools\My App\idis.exe",
            &raw,
            Some(r"C:\Users\alice\.config\idis.yaml"),
            Some(r"C:\Users\alice\ffmpeg\bin\ffmpeg.exe"),
        );
        assert!(cmd.starts_with(r#""C:\Tools\My App\idis.exe" --windows-service "#));
        assert!(!cmd.contains("--install-service"));
        assert!(cmd.contains("--web-bind 0.0.0.0:8787"));
        assert!(cmd.contains("--web-admin-token my-secret-token"));
        assert!(cmd.contains(" --web "));
        assert!(cmd.contains(r"--config C:\Users\alice\.config\idis.yaml"));
        assert!(cmd.contains(r"--ffmpeg-path C:\Users\alice\ffmpeg\bin\ffmpeg.exe"));
        assert!(cmd.contains("--idle-exit-secs 0"));
        assert!(cmd.contains("--on-lock-web keep"));
    }

    #[test]
    fn build_service_bin_args_respects_explicit_user_overrides() {
        let raw = vec![
            "--install-service".to_string(),
            "--web".to_string(),
            "--on-lock-web=pause".to_string(),
            "--idle-exit-secs=600".to_string(),
            "--config".to_string(),
            r"C:\ProgramData\idis\custom.yaml".to_string(),
            "--ffmpeg-path".to_string(),
            r"C:\ffmpeg\ffmpeg.exe".to_string(),
        ];
        let args = build_service_bin_args(
            &raw,
            Some(r"C:\Users\alice\.config\idis.yaml"),
            Some(r"C:\other\ffmpeg.exe"),
        );
        assert_eq!(args.iter().filter(|a| a.starts_with("--on-lock")).count(), 1);
        assert!(args.contains(&"--on-lock-web=pause".to_string()));
        assert_eq!(
            args.iter().filter(|a| a.starts_with("--idle-exit-secs")).count(),
            1
        );
        assert!(args.contains(&"--idle-exit-secs=600".to_string()));
        assert!(args.contains(&r"C:\ProgramData\idis\custom.yaml".to_string()));
        assert!(!args.contains(&r"C:\Users\alice\.config\idis.yaml".to_string()));
        assert!(args.contains(&r"C:\ffmpeg\ffmpeg.exe".to_string()));
        assert!(!args.contains(&r"C:\other\ffmpeg.exe".to_string()));
    }

    #[test]
    fn build_service_worker_args_replaces_supervisor_flag() {
        let sup = vec![
            "--windows-service".to_string(),
            "--web".to_string(),
            "--on-lock-web".to_string(),
            "keep".to_string(),
        ];
        let worker = build_service_worker_args(&sup, r"Global\idis_svc_stop_1");
        assert_eq!(
            worker,
            vec![
                "--windows-service-worker",
                "--windows-service-stop-event",
                r"Global\idis_svc_stop_1",
                "--web",
                "--on-lock-web",
                "keep",
            ]
        );
    }
}
