//! macOS upgrade-safe persistent code signing & `.app` bundle wrapper.
//!
//! Why macOS TCC (Screen Recording & Accessibility) normally resets on every upgrade:
//! 1. Bare executables (e.g. `~/.local/share/mise/installs/.../0.6.4/idis`) are recorded in
//!    `TCC.db` with `client_type = 1` (absolute file path). When upgraded to `0.6.5/idis`,
//!    the path changes so TCC treats it as an unknown binary.
//! 2. Ad-hoc signed binaries (`codesign -s -`) embed a `cdhash` in their Designated
//!    Requirement (`csreq`). Every rebuild changes `cdhash`, invalidating TCC grants even
//!    when System Settings still shows the toggle checked.
//!
//! How this module solves both permanently (zero-cost local self-signed cert OR custom Apple
//! Developer ID):
//! - Wraps the daemon binary into a stable `.app` bundle at
//!   `~/Library/Application Support/idis/idis.app` (`CFBundleIdentifier = com.mrlyc.idis`,
//!   `client_type = 0` in `TCC.db`) and records the upstream binary path (such as a `mise`
//!   install) in a sibling breadcrumb file `bundle-source.txt` outside the sealed bundle.
//! - Creates a dedicated per-user Keychain (`~/Library/Keychains/idis-codesign.keychain-db`)
//!   with a 10-year self-signed Code Signing certificate (`CN=idis Local Code Signing`) and
//!   configures `set-key-partition-list -S apple-tool:,apple:` so future background upgrades
//!   (CLI or Web Admin UI) unlock and re-sign `idis.app` completely unattended with ZERO
//!   Keychain GUI prompts, preserving an identical `csreq` (`identifier "com.mrlyc.idis"
//!   and certificate root = H"<sha1>"`, no `cdhash`) across every version.

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Stable macOS Bundle Identifier used by `idis.app` for TCC (`client_type = 0`).
pub const MACOS_BUNDLE_ID: &str = "com.mrlyc.idis";
/// Default Common Name for the locally generated persistent self-signed Code Signing certificate.
pub const DEFAULT_LOCAL_CERT_NAME: &str = "idis Local Code Signing";
/// Environment variable allowing an explicit Apple Developer ID or local keychain signing identity.
pub const ENV_CODESIGN_IDENTITY: &str = "IDIS_CODESIGN_IDENTITY";

/// Classification of the active macOS code signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodesignMode {
    AppleDeveloperId,
    LocalSelfSigned,
    AdHoc,
    UnsupportedPlatform,
}

/// Summary exposed to CLI (`idis daemon codesign-status`) and Web Admin (`/api/admin/system/status`).
#[derive(Debug, Clone, Serialize)]
pub struct MacosCodesignStatus {
    pub supported: bool,
    pub configured: bool,
    pub running_in_bundle: bool,
    pub tcc_stable: bool,
    pub mode: CodesignMode,
    pub identity: Option<String>,
    pub bundle_path: Option<String>,
    pub designated_requirement: Option<String>,
    pub summary: String,
}

/// Result returned by `idis daemon codesign-setup`.
#[derive(Debug, Clone)]
pub struct CodesignSetupResult {
    pub bundle_dir: PathBuf,
    pub bundle_exe: PathBuf,
    pub identity: String,
    pub cert_path: Option<PathBuf>,
    pub cert_trusted: bool,
    pub trust_hint: Option<String>,
    pub designated_requirement: Option<String>,
    pub tcc_stable: bool,
    pub created_new_cert: bool,
}

/// Escape text for XML plist values.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Render minimal `Contents/Info.plist` for `idis.app`.
pub fn render_app_info_plist(version: &str, bundle_id: &str) -> String {
    let ver = xml_escape(version.trim());
    let bid = xml_escape(bundle_id.trim());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>idis</string>
  <key>CFBundleExecutable</key>
  <string>idis</string>
  <key>CFBundleIdentifier</key>
  <string>{bid}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>idis</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>{ver}</string>
  <key>CFBundleVersion</key>
  <string>{ver}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.3</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSScreenCaptureUsageDescription</key>
  <string>idis needs Screen Recording permission to stream displays and windows to iPad and Web viewers.</string>
</dict>
</plist>
"#
    )
}

/// Render an OpenSSL configuration file compatible with both macOS LibreSSL and OpenSSL 3.x
/// for generating a 10-year self-signed Code Signing certificate.
pub fn render_openssl_codesign_config(cert_cn: &str) -> String {
    let safe_cn: String = cert_cn
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n'))
        .collect();
    format!(
        r#"[req]
distinguished_name = dn
x509_extensions = v3_codesign
prompt = no

[dn]
CN = {safe_cn}
O = idis Local Trust

[v3_codesign]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
"#
    )
}

/// Parse `openssl x509 -noout -fingerprint -sha1` output into a 40-char lowercase hex string.
pub fn parse_openssl_sha1_fingerprint(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let Some((_, rhs)) = line.split_once('=') else {
            continue;
        };
        let hex: String = rhs
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if hex.len() == 40 {
            return Some(hex);
        }
    }
    None
}

/// Render an explicit, version-invariant macOS Designated Requirement pinned to `bundle_id`
/// and the local self-signed certificate's SHA-1 fingerprint (never a volatile `cdhash`).
pub fn render_explicit_local_requirement(bundle_id: &str, cert_sha1_hex: &str) -> String {
    format!(
        "designated => identifier \"{}\" and certificate root = H\"{}\"",
        bundle_id.trim(),
        cert_sha1_hex.trim().to_ascii_lowercase()
    )
}

/// True when a `Policy OID` line of `security dump-trust-settings` denotes the code-signing
/// policy. macOS renders it in several equivalent forms (`codeSign`, `Apple Code Signing`,
/// `1.2.840.113635.100.1.61`), so compare on a space/underscore/dash-stripped lowercase form.
fn policy_line_is_code_signing(line: &str) -> bool {
    // Raw code-signing policy OID (1.2.840.113635.100.1.61) as printed by some macOS builds.
    if line.contains("1.2.840.113635.100.1.61") {
        return true;
    }
    let compact: String = line
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, ' ' | '_' | '-' | '\t'))
        .collect();
    compact.contains("codesign") || compact.contains("codesigning")
}

/// Check whether `security dump-trust-settings -d` (macOS System/Admin trust domain, which root
/// `tccd` consults for Screen Recording & Accessibility) contains a non-denied code-signing trust
/// entry for `cert_cn`.
pub fn dump_trust_settings_has_codesign_root(dump: &str, cert_cn: &str) -> bool {
    let target_cn = cert_cn.trim();
    if target_cn.is_empty() {
        return false;
    }
    let mut in_target = false;
    let mut has_any_setting = false;
    let mut saw_deny = false;
    let mut saw_policy = false;
    let mut saw_codesign_policy = false;
    for raw_line in dump.lines() {
        let line = raw_line.trim();
        if line.starts_with("Cert ") && line.contains(':') {
            if in_target {
                if has_any_setting && !saw_deny && (!saw_policy || saw_codesign_policy) {
                    return true;
                }
                in_target = false;
            }
            if let Some((_, name)) = line.split_once(':') {
                if name.trim() == target_cn {
                    in_target = true;
                    has_any_setting = false;
                    saw_deny = false;
                    saw_policy = false;
                    saw_codesign_policy = false;
                }
            }
            continue;
        }
        if !in_target {
            continue;
        }
        if line.starts_with("Trust Setting ") {
            has_any_setting = true;
        } else if line.contains("kSecTrustSettingsResultDeny") {
            saw_deny = true;
        } else if line.starts_with("Policy OID") {
            saw_policy = true;
            if policy_line_is_code_signing(line) {
                saw_codesign_policy = true;
            }
        }
    }
    in_target && has_any_setting && !saw_deny && (!saw_policy || saw_codesign_policy)
}

/// Extract the `designated => ...` line from `codesign -d -r-` output.
pub fn parse_designated_requirement(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("designated =>") {
            let req = rest.trim();
            if !req.is_empty() {
                return Some(req.to_string());
            }
        }
    }
    None
}

/// Return `true` when a macOS Designated Requirement is stable across version upgrades:
/// - MUST NOT bind to a volatile `cdhash`
/// - MUST bind to the expected Bundle Identifier
/// - MUST anchor to a cryptographic certificate (`certificate leaf`, `certificate root`, or `anchor apple`)
pub fn is_requirement_tcc_stable(req: &str, expected_bundle_id: &str) -> bool {
    let low = req.to_ascii_lowercase();
    if low.contains("cdhash") {
        return false;
    }
    let expected_ident = format!("identifier \"{}\"", expected_bundle_id.to_ascii_lowercase());
    if !low.contains(&expected_ident) {
        return false;
    }
    low.contains("certificate root")
        || low.contains("certificate leaf")
        || low.contains("anchor apple")
}

/// Classify the active signing mode from a parsed Designated Requirement.
pub fn classify_codesign_mode(req: Option<&str>) -> CodesignMode {
    let Some(r) = req else {
        return CodesignMode::AdHoc;
    };
    let low = r.to_ascii_lowercase();
    if low.contains("cdhash") {
        return CodesignMode::AdHoc;
    }
    if low.contains("anchor apple") {
        return CodesignMode::AppleDeveloperId;
    }
    if low.contains("certificate root") || low.contains("certificate leaf") {
        return CodesignMode::LocalSelfSigned;
    }
    CodesignMode::AdHoc
}

/// If `exe_path` resides inside `<bundle>.app/Contents/MacOS/<bin>`, return `<bundle>.app`.
pub fn is_inside_app_bundle(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    let bundle_name = bundle_dir.file_name()?.to_str()?;
    if !bundle_name.ends_with(".app") {
        return None;
    }
    Some(bundle_dir.to_path_buf())
}

/// Path to the sibling breadcrumb file recording the original source binary (e.g. a `mise` install)
/// outside `idis.app` so updating the breadcrumb never invalidates the bundle's `CodeResources`.
pub fn bundle_source_breadcrumb_path(bundle_dir: &Path) -> Option<PathBuf> {
    Some(bundle_dir.parent()?.join("bundle-source.txt"))
}

/// Given an executable path inside `idis.app/Contents/MacOS/idis`, read the recorded upstream
/// source binary path (if present and non-empty).
pub fn read_bundle_source_binary(exe_path: &Path) -> Option<PathBuf> {
    let bundle_dir = is_inside_app_bundle(exe_path)?;
    let crumb = bundle_source_breadcrumb_path(&bundle_dir)?;
    let raw = std::fs::read_to_string(crumb).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

/// Synchronize `source_exe` and `Info.plist` into `bundle_dir` using atomic staging + rename
/// so a running Mach-O binary is never truncated in-place (avoiding `SIGBUS` / Apple Silicon
/// `CS_INVALID` kills). Also updates sibling `bundle-source.txt` when `source_exe` is external
/// to `bundle_dir`.
pub fn sync_app_bundle_files(
    bundle_dir: &Path,
    source_exe: &Path,
    version: &str,
    bundle_id: &str,
) -> Result<PathBuf> {
    let contents_dir = bundle_dir.join("Contents");
    let macos_dir = contents_dir.join("MacOS");
    std::fs::create_dir_all(&macos_dir)
        .with_context(|| format!("创建应用包目录失败: {}", macos_dir.display()))?;

    let target_exe = macos_dir.join("idis");
    let stage_exe = macos_dir.join(format!(".idis.stage.{}", std::process::id()));
    std::fs::copy(source_exe, &stage_exe).with_context(|| {
        format!(
            "复制可执行文件到应用包失败: {} -> {}",
            source_exe.display(),
            stage_exe.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stage_exe, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("设置可执行权限失败: {}", stage_exe.display()))?;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/xattr")
            .args(["-d", "com.apple.quarantine", &stage_exe.to_string_lossy()])
            .output();
    }
    if let Err(e) = std::fs::rename(&stage_exe, &target_exe) {
        let _ = std::fs::remove_file(&stage_exe);
        return Err(e).with_context(|| {
            format!(
                "原子替换应用包二进制失败: {} -> {}",
                stage_exe.display(),
                target_exe.display()
            )
        });
    }

    let plist_path = contents_dir.join("Info.plist");
    let plist_xml = render_app_info_plist(version, bundle_id);
    std::fs::write(&plist_path, plist_xml.as_bytes())
        .with_context(|| format!("写入 Info.plist 失败: {}", plist_path.display()))?;

    // Record upstream binary path outside the signed `.app` bundle when syncing from an external
    // path (such as a `mise` install directory).
    let canon_source = source_exe
        .canonicalize()
        .unwrap_or_else(|_| source_exe.to_path_buf());
    let canon_bundle = bundle_dir
        .canonicalize()
        .unwrap_or_else(|_| bundle_dir.to_path_buf());
    if !canon_source.starts_with(&canon_bundle) {
        if let Some(crumb) = bundle_source_breadcrumb_path(bundle_dir) {
            let _ = std::fs::write(&crumb, format!("{}\n", canon_source.display()));
        }
    }

    Ok(target_exe)
}

/// Default `~/Library/Application Support/idis` directory for macOS support artifacts.
pub fn macos_support_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("无法确定当前用户 HOME 目录"))?;
    Ok(home.join("Library").join("Application Support").join("idis"))
}

/// Default stable `.app` bundle path: `~/Library/Application Support/idis/idis.app`.
pub fn default_app_bundle_dir() -> Result<PathBuf> {
    Ok(macos_support_dir()?.join("idis.app"))
}

/// Dedicated per-user signing keychain path: `~/Library/Keychains/idis-codesign.keychain-db`.
pub fn dedicated_keychain_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("无法确定当前用户 HOME 目录"))?;
    Ok(home
        .join("Library")
        .join("Keychains")
        .join("idis-codesign.keychain-db"))
}

/// Path to the `0600` passphrase file for the dedicated signing keychain.
pub fn dedicated_keychain_pass_path() -> Result<PathBuf> {
    Ok(macos_support_dir()?.join("codesign.pass"))
}

/// Path to the exported public `.crt` certificate for local trust & inspection.
pub fn local_cert_path() -> Result<PathBuf> {
    Ok(macos_support_dir()?.join("codesign.crt"))
}

/// Optional custom signing identity config file (used when `--identity` is supplied).
pub fn custom_identity_path() -> Result<PathBuf> {
    Ok(macos_support_dir()?.join("codesign-identity.txt"))
}

/// Read configured custom signing identity (env `IDIS_CODESIGN_IDENTITY` or `codesign-identity.txt`).
pub fn configured_custom_identity() -> Option<String> {
    if let Ok(v) = std::env::var(ENV_CODESIGN_IDENTITY) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let path = custom_identity_path().ok()?;
    let raw = std::fs::read_to_string(path).ok()?;
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Return `true` if persistent macOS code signing has been configured on this host.
pub fn is_persistent_codesign_configured() -> bool {
    if configured_custom_identity().is_some() {
        return true;
    }
    match (dedicated_keychain_path(), dedicated_keychain_pass_path()) {
        (Ok(kc), Ok(pass)) => kc.exists() && pass.exists(),
        _ => false,
    }
}

/// Format a single `/usr/bin/security -i` stdin command line so passphrases never appear in `argv`/`ps`.
/// Rejects control characters (`\r`, `\n`, `\0`) to prevent interactive command injection.
pub fn format_security_interactive_line(args: &[&str]) -> Result<String> {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
        if arg.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            anyhow::bail!("security 交互命令参数包含非法控制字符");
        }
        if idx > 0 {
            out.push(' ');
        }
        let needs_quote = arg.is_empty()
            || arg
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
        if needs_quote {
            out.push('"');
            for ch in arg.chars() {
                if matches!(ch, '"' | '\\') {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(arg);
        }
    }
    out.push('\n');
    Ok(out)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn security_interactive_succeeded(exit_ok: bool, stderr: &str) -> bool {
    exit_ok
        && !stderr
            .lines()
            .any(|l| l.trim_start().starts_with("security:"))
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn run_cmd_capture(program: &str, args: &[&str]) -> Result<(bool, String, String)> {
        let out = Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("执行命令失败: {program}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        Ok((out.status.success(), stdout, stderr))
    }

    fn run_cmd_with_stdin(
        program: &str,
        args: &[&str],
        stdin_bytes: &[u8],
    ) -> Result<(bool, String, String)> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("启动命令失败: {program}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .with_context(|| format!("写入标准输入失败: {program}"))?;
        }
        let out = child
            .wait_with_output()
            .with_context(|| format!("等待命令退出失败: {program}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        Ok((out.status.success(), stdout, stderr))
    }

    fn run_security_interactive(subcmd_args: &[&str]) -> Result<(bool, String, String)> {
        let line = format_security_interactive_line(subcmd_args)?;
        let (ok, stdout, stderr) =
            run_cmd_with_stdin("/usr/bin/security", &["-i"], line.as_bytes())?;
        Ok((security_interactive_succeeded(ok, &stderr), stdout, stderr))
    }

    fn cmd_err_detail(stdout: &str, stderr: &str) -> String {
        let e = stderr.trim();
        let o = stdout.trim();
        if !e.is_empty() {
            e.to_string()
        } else if !o.is_empty() {
            o.to_string()
        } else {
            "unknown error".to_string()
        }
    }

    fn unlock_dedicated_keychain(kc: &Path, pass: &str) -> Result<()> {
        let kc_s = kc.to_string_lossy();
        let (ok, stdout, stderr) = run_security_interactive(&["unlock-keychain", "-p", pass, &kc_s])?;
        if !ok {
            anyhow::bail!(
                "解锁签名钥匙串失败 ({}): {}",
                kc.display(),
                cmd_err_detail(&stdout, &stderr)
            );
        }
        Ok(())
    }

    fn identity_exists_in_keychain(identity: &str, keychain: Option<&Path>) -> bool {
        let mut args = vec!["find-identity", "-v", "-p", "codesigning"];
        let kc_str;
        if let Some(kc) = keychain {
            kc_str = kc.to_string_lossy().to_string();
            args.push(&kc_str);
        }
        if let Ok((ok, stdout, _)) = run_cmd_capture("/usr/bin/security", &args) {
            if ok && stdout.contains(identity) {
                return true;
            }
        }
        // Fallback without `-v` in case trust settings are pending user approval
        let mut args_nov = vec!["find-identity", "-p", "codesigning"];
        let kc_str2;
        if let Some(kc) = keychain {
            kc_str2 = kc.to_string_lossy().to_string();
            args_nov.push(&kc_str2);
        }
        run_cmd_capture("/usr/bin/security", &args_nov)
            .map(|(ok, stdout, _)| ok && stdout.contains(identity))
            .unwrap_or(false)
    }

    fn is_cert_trusted_for_codesign(cert_path: &Path) -> bool {
        let cert_s = cert_path.to_string_lossy();
        run_cmd_capture(
            "/usr/bin/security",
            &["verify-cert", "-c", &cert_s, "-p", "codeSign"],
        )
        .map(|(ok, _, _)| ok)
        .unwrap_or(false)
    }

    fn read_cert_sha1_fingerprint(cert_path: &Path) -> Option<String> {
        let cert_s = cert_path.to_string_lossy();
        let (ok, stdout, stderr) = run_cmd_capture(
            "openssl",
            &["x509", "-noout", "-fingerprint", "-sha1", "-in", &cert_s],
        )
        .ok()?;
        if !ok {
            return None;
        }
        parse_openssl_sha1_fingerprint(&stdout).or_else(|| parse_openssl_sha1_fingerprint(&stderr))
    }

    /// System-wide TCC services (`kTCCServiceScreenCapture`, `kTCCServiceAccessibility`) are
    /// evaluated by root `tccd`, which only trusts roots in the Admin/System trust domain (`-d` /
    /// `/Library/Keychains/System.keychain`), NOT per-user login keychain trust overrides.
    fn is_cert_trusted_in_system_domain(cert_path: &Path) -> bool {
        if !cert_path.exists() {
            return false;
        }
        let Ok((ok, stdout, _)) =
            run_cmd_capture("/usr/bin/security", &["dump-trust-settings", "-d"])
        else {
            return false;
        };
        ok && dump_trust_settings_has_codesign_root(&stdout, DEFAULT_LOCAL_CERT_NAME)
            && is_cert_trusted_for_codesign(cert_path)
    }

    /// Read the Designated Requirement of a signed bundle or Mach-O binary.
    pub fn read_designated_requirement(target: &Path) -> Option<String> {
        let target_s = target.to_string_lossy();
        let (ok, stdout, stderr) =
            run_cmd_capture("/usr/bin/codesign", &["-d", "-r-", &target_s]).ok()?;
        if !ok {
            return None;
        }
        parse_designated_requirement(&stdout).or_else(|| parse_designated_requirement(&stderr))
    }

    fn generate_p12_compatible(
        key_path: &Path,
        cert_path: &Path,
        p12_path: &Path,
        p12_pass: &str,
    ) -> Result<()> {
        let key_s = key_path.to_string_lossy();
        let cert_s = cert_path.to_string_lossy();
        let p12_s = p12_path.to_string_lossy();
        let pass_stdin = format!("{p12_pass}\n");

        // OpenSSL 3 requires `-legacy` for macOS Security.framework PKCS#12 import, while
        // macOS built-in LibreSSL rejects `-legacy` and already uses legacy PBE by default.
        let (ok_legacy, _, _) = run_cmd_with_stdin(
            "openssl",
            &[
                "pkcs12", "-export", "-legacy", "-in", &cert_s, "-inkey", &key_s, "-out", &p12_s,
                "-passout", "stdin",
            ],
            pass_stdin.as_bytes(),
        )?;
        if ok_legacy {
            return Ok(());
        }
        let (ok_std, stdout, stderr) = run_cmd_with_stdin(
            "openssl",
            &[
                "pkcs12", "-export", "-in", &cert_s, "-inkey", &key_s, "-out", &p12_s, "-passout",
                "stdin",
            ],
            pass_stdin.as_bytes(),
        )?;
        if !ok_std {
            anyhow::bail!(
                "生成 PKCS#12 证书包失败: {}",
                cmd_err_detail(&stdout, &stderr)
            );
        }
        Ok(())
    }

    fn create_local_self_signed_keychain(
        kc: &Path,
        pass_path: &Path,
        cert_dst: &Path,
        force_regen: bool,
    ) -> Result<(String, bool)> {
        if !force_regen && kc.exists() && pass_path.exists() {
            let pass = std::fs::read_to_string(pass_path)
                .with_context(|| format!("读取签名钥匙串口令失败: {}", pass_path.display()))?
                .trim()
                .to_string();
            if !pass.is_empty()
                && unlock_dedicated_keychain(kc, &pass).is_ok()
                && identity_exists_in_keychain(DEFAULT_LOCAL_CERT_NAME, Some(kc))
            {
                return Ok((pass, false));
            }
        }

        if let Some(parent) = kc.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = pass_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Remove stale keychain before recreating cleanly
        if kc.exists() {
            let kc_s = kc.to_string_lossy();
            let _ = run_cmd_capture("/usr/bin/security", &["delete-keychain", &kc_s]);
            let _ = std::fs::remove_file(kc);
        }

        let kc_pass = crate::util::generate_random_hex(32);
        let p12_pass = crate::util::generate_random_hex(24);
        crate::util::write_file_atomic_private(pass_path, format!("{kc_pass}\n").as_bytes())
            .with_context(|| format!("写入签名钥匙串口令失败: {}", pass_path.display()))?;

        let kc_s = kc.to_string_lossy();
        let (ok_create, stdout, stderr) =
            run_security_interactive(&["create-keychain", "-p", &kc_pass, &kc_s])?;
        if !ok_create {
            anyhow::bail!(
                "创建独立签名钥匙串失败: {}",
                cmd_err_detail(&stdout, &stderr)
            );
        }
        // Disable auto-lock & sleep-lock on our dedicated signing keychain so background upgrades
        // never fail when the Mac wakes or sits idle.
        let _ = run_cmd_capture("/usr/bin/security", &["set-keychain-settings", &kc_s]);
        unlock_dedicated_keychain(kc, &kc_pass)?;

        let tmp = crate::util::create_private_temp_dir("idis-codesign")?;
        let gen_res = (|| -> Result<()> {
            let cnf_path = tmp.join("openssl.cnf");
            let key_path = tmp.join("codesign.key");
            let crt_path = tmp.join("codesign.crt");
            let p12_path = tmp.join("codesign.p12");

            std::fs::write(&cnf_path, render_openssl_codesign_config(DEFAULT_LOCAL_CERT_NAME))?;
            let cnf_s = cnf_path.to_string_lossy();
            let key_s = key_path.to_string_lossy();
            let crt_s = crt_path.to_string_lossy();

            let (ok_req, stdout, stderr) = run_cmd_capture(
                "openssl",
                &[
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-days",
                    "3650",
                    "-nodes",
                    "-config",
                    &cnf_s,
                    "-extensions",
                    "v3_codesign",
                    "-keyout",
                    &key_s,
                    "-out",
                    &crt_s,
                ],
            )?;
            if !ok_req {
                anyhow::bail!(
                    "openssl 生成本地代码签名证书失败: {}",
                    cmd_err_detail(&stdout, &stderr)
                );
            }

            generate_p12_compatible(&key_path, &crt_path, &p12_path, &p12_pass)?;

            let p12_s = p12_path.to_string_lossy();
            let (ok_imp, stdout, stderr) = run_security_interactive(&[
                "import",
                &p12_s,
                "-k",
                &kc_s,
                "-P",
                &p12_pass,
                "-T",
                "/usr/bin/codesign",
                "-A",
            ])?;
            if !ok_imp {
                anyhow::bail!(
                    "导入签名证书到钥匙串失败: {}",
                    cmd_err_detail(&stdout, &stderr)
                );
            }

            // Allow Apple's codesign binary to access this signing key without GUI dialogs.
            let (ok_part, stdout, stderr) = run_security_interactive(&[
                "set-key-partition-list",
                "-S",
                "apple-tool:,apple:",
                "-s",
                "-k",
                &kc_pass,
                &kc_s,
            ])?;
            if !ok_part {
                anyhow::bail!(
                    "配置无弹窗签名权限 (set-key-partition-list) 失败: {}",
                    cmd_err_detail(&stdout, &stderr)
                );
            }

            std::fs::copy(&crt_path, cert_dst)
                .with_context(|| format!("导出公钥证书失败: {}", cert_dst.display()))?;
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&tmp);
        gen_res?;

        Ok((kc_pass, true))
    }

    fn trust_local_cert(cert_path: &Path, use_sudo: bool) -> (bool, Option<String>) {
        if is_cert_trusted_in_system_domain(cert_path) {
            return (true, None);
        }
        let cert_s = cert_path.to_string_lossy();
        let sudo_cmd = format!(
            "sudo security add-trusted-cert -d -r trustAsRoot -p codeSign -k /Library/Keychains/System.keychain \"{}\"",
            cert_path.display()
        );
        if use_sudo {
            let status = Command::new("/usr/bin/sudo")
                .args([
                    "/usr/bin/security",
                    "add-trusted-cert",
                    "-d",
                    "-r",
                    "trustAsRoot",
                    "-p",
                    "codeSign",
                    "-k",
                    "/Library/Keychains/System.keychain",
                    &cert_s,
                ])
                .status();
            if status.map(|s| s.success()).unwrap_or(false)
                && is_cert_trusted_in_system_domain(cert_path)
            {
                return (true, None);
            }
            return (false, Some(sudo_cmd));
        }
        // Do NOT claim success via user-only trust settings: macOS root `tccd` (Screen Recording &
        // Accessibility) ignores per-user trust overrides and requires `/Library/Keychains/System.keychain` (`-d`).
        (false, Some(sudo_cmd))
    }

    /// Sign `bundle_dir` using either the configured custom identity (e.g. Apple Developer ID)
    /// or the dedicated local self-signed keychain.
    pub fn sign_app_bundle(bundle_dir: &Path) -> Result<(String, Option<String>)> {
        let bundle_s = bundle_dir.to_string_lossy();
        let custom = configured_custom_identity();
        let (identity, keychain_arg, is_apple_dev_id, explicit_req) = if let Some(id) = custom {
            let dev_id = id.to_ascii_lowercase().contains("developer id");
            (id, None, dev_id, None)
        } else {
            let kc = dedicated_keychain_path()?;
            let pass_path = dedicated_keychain_pass_path()?;
            let pass = std::fs::read_to_string(&pass_path)
                .with_context(|| format!("读取签名钥匙串口令失败: {}", pass_path.display()))?
                .trim()
                .to_string();
            unlock_dedicated_keychain(&kc, &pass)?;
            let req = local_cert_path()
                .ok()
                .and_then(|p| read_cert_sha1_fingerprint(&p))
                .map(|sha1| render_explicit_local_requirement(MACOS_BUNDLE_ID, &sha1));
            (DEFAULT_LOCAL_CERT_NAME.to_string(), Some(kc), false, req)
        };

        let mut args: Vec<String> = vec![
            "--force".into(),
            "--deep".into(),
            "--sign".into(),
            identity.clone(),
            "--identifier".into(),
            MACOS_BUNDLE_ID.into(),
        ];
        if let Some(ref kc) = keychain_arg {
            args.push("--keychain".into());
            args.push(kc.to_string_lossy().to_string());
        }
        if let Some(ref req_expr) = explicit_req {
            args.push("-r".into());
            args.push(format!("={req_expr}"));
        }
        if is_apple_dev_id {
            args.push("--options".into());
            args.push("runtime".into());
            args.push("--timestamp".into());
        } else {
            args.push("--timestamp=none".into());
        }
        args.push(bundle_s.to_string());

        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (ok, stdout, stderr) = run_cmd_capture("/usr/bin/codesign", &arg_refs)?;
        if !ok {
            anyhow::bail!(
                "codesign 签名 {} 失败: {}",
                bundle_dir.display(),
                cmd_err_detail(&stdout, &stderr)
            );
        }

        let (ok_ver, ver_out, ver_err) =
            run_cmd_capture("/usr/bin/codesign", &["--verify", "--deep", "--strict", &bundle_s])?;
        if !ok_ver {
            anyhow::bail!(
                "codesign 签名校验失败 ({}): {}",
                bundle_dir.display(),
                cmd_err_detail(&ver_out, &ver_err)
            );
        }

        // Refresh LaunchServices metadata for the updated bundle (best-effort).
        let _ = run_cmd_capture(
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
            &["-f", &bundle_s],
        );

        let req = read_designated_requirement(bundle_dir);
        Ok((identity, req))
    }

    pub fn setup_macos_codesign(
        source_exe: &Path,
        identity_override: Option<&str>,
        force_regen: bool,
        sudo_trust: bool,
    ) -> Result<CodesignSetupResult> {
        let support_dir = macos_support_dir()?;
        std::fs::create_dir_all(&support_dir)?;
        let bundle_dir = default_app_bundle_dir()?;
        let custom_file = custom_identity_path()?;

        let (cert_path, cert_trusted, trust_hint, created_new_cert) =
            if let Some(custom_id) = identity_override.map(str::trim).filter(|s| !s.is_empty()) {
                if !identity_exists_in_keychain(custom_id, None) {
                    anyhow::bail!(
                        "在 macOS 钥匙串中未找到代码签名身份「{custom_id}」，请先通过 `security find-identity -v -p codesigning` 确认名称"
                    );
                }
                std::fs::write(&custom_file, format!("{custom_id}\n"))?;
                (None, true, None, false)
            } else {
                if force_regen && custom_file.exists() {
                    let _ = std::fs::remove_file(&custom_file);
                }
                let kc = dedicated_keychain_path()?;
                let pass_path = dedicated_keychain_pass_path()?;
                let cert_dst = local_cert_path()?;
                let (_pass, created) =
                    create_local_self_signed_keychain(&kc, &pass_path, &cert_dst, force_regen)?;
                let (trusted, hint) = trust_local_cert(&cert_dst, sudo_trust);
                (Some(cert_dst), trusted, hint, created)
            };

        let bundle_exe = sync_app_bundle_files(
            &bundle_dir,
            source_exe,
            env!("CARGO_PKG_VERSION"),
            MACOS_BUNDLE_ID,
        )?;
        let (identity, req) = sign_app_bundle(&bundle_dir)?;
        let tcc_stable = req
            .as_deref()
            .is_some_and(|r| is_requirement_tcc_stable(r, MACOS_BUNDLE_ID));

        Ok(CodesignSetupResult {
            bundle_dir,
            bundle_exe,
            identity,
            cert_path,
            cert_trusted,
            trust_hint,
            designated_requirement: req,
            tcc_stable,
            created_new_cert,
        })
    }

    pub fn ensure_macos_stable_bundle_if_configured(
        source_exe: &Path,
        version: &str,
    ) -> Result<Option<PathBuf>> {
        if !is_persistent_codesign_configured() {
            return Ok(None);
        }
        let bundle_dir = default_app_bundle_dir()?;
        let bundle_exe = sync_app_bundle_files(&bundle_dir, source_exe, version, MACOS_BUNDLE_ID)?;
        let (_identity, req) = sign_app_bundle(&bundle_dir)?;
        if let Some(ref r) = req {
            if !is_requirement_tcc_stable(r, MACOS_BUNDLE_ID) {
                anyhow::bail!(
                    "签名后 Designated Requirement 仍不稳定（可能含 cdhash），请运行 `idis daemon codesign-setup --force` 修复: {r}"
                );
            }
        }
        Ok(Some(bundle_exe))
    }

    pub fn resign_current_bundle_in_place(version: &str) -> Result<bool> {
        let exe = std::env::current_exe().context("无法获取当前可执行文件路径")?;
        let exe_canon = exe.canonicalize().unwrap_or(exe);
        let Some(bundle_dir) = is_inside_app_bundle(&exe_canon) else {
            return Ok(false);
        };
        if !is_persistent_codesign_configured() {
            return Ok(false);
        }
        let plist_path = bundle_dir.join("Contents").join("Info.plist");
        let _ = std::fs::write(
            &plist_path,
            render_app_info_plist(version, MACOS_BUNDLE_ID).as_bytes(),
        );
        sign_app_bundle(&bundle_dir)?;
        Ok(true)
    }

    pub fn inspect_codesign_status() -> MacosCodesignStatus {
        let exe = std::env::current_exe()
            .ok()
            .map(|p| p.canonicalize().unwrap_or(p));
        let running_bundle = exe.as_deref().and_then(is_inside_app_bundle);
        let configured = is_persistent_codesign_configured();
        let target_for_probe = running_bundle
            .clone()
            .or_else(|| default_app_bundle_dir().ok().filter(|p| p.exists()))
            .or(exe);
        let req = target_for_probe
            .as_deref()
            .and_then(read_designated_requirement);
        let mode = classify_codesign_mode(req.as_deref());
        let req_stable = req
            .as_deref()
            .is_some_and(|r| is_requirement_tcc_stable(r, MACOS_BUNDLE_ID));
        let local_system_trusted = if mode == CodesignMode::LocalSelfSigned && configured_custom_identity().is_none() {
            local_cert_path()
                .ok()
                .is_some_and(|p| is_cert_trusted_in_system_domain(&p))
        } else {
            true
        };
        let tcc_stable = running_bundle.is_some() && req_stable && local_system_trusted;
        let identity = configured_custom_identity().or_else(|| {
            if configured {
                Some(DEFAULT_LOCAL_CERT_NAME.to_string())
            } else {
                None
            }
        });
        let summary = if tcc_stable {
            match mode {
                CodesignMode::AppleDeveloperId => "升级免重授权 · Developer ID 持久签名".to_string(),
                _ => "升级免重授权 · 系统信任本地持久签名 (idis.app)".to_string(),
            }
        } else if configured && running_bundle.is_some() && req_stable && !local_system_trusted {
            "本地证书未写入系统信任域（升级后仍需重授权，请执行 idis daemon codesign-setup --sudo-trust）".to_string()
        } else if configured && running_bundle.is_none() {
            "已配置持久签名（需运行 idis daemon migrate 切换至 idis.app）".to_string()
        } else {
            "临时签名（升级后可能需重授录屏/辅助功能权限）".to_string()
        };

        MacosCodesignStatus {
            supported: true,
            configured,
            running_in_bundle: running_bundle.is_some(),
            tcc_stable,
            mode,
            identity,
            bundle_path: default_app_bundle_dir()
                .ok()
                .map(|p| p.display().to_string()),
            designated_requirement: req,
            summary,
        }
    }
}

#[cfg(target_os = "macos")]
pub use imp::{
    ensure_macos_stable_bundle_if_configured, inspect_codesign_status,
    resign_current_bundle_in_place, setup_macos_codesign,
};

#[cfg(not(target_os = "macos"))]
pub fn setup_macos_codesign(
    _source_exe: &Path,
    _identity_override: Option<&str>,
    _force_regen: bool,
    _sudo_trust: bool,
) -> Result<CodesignSetupResult> {
    anyhow::bail!("`idis daemon codesign-setup` 仅适用于 macOS 平台")
}

#[cfg(not(target_os = "macos"))]
pub fn ensure_macos_stable_bundle_if_configured(
    _source_exe: &Path,
    _version: &str,
) -> Result<Option<PathBuf>> {
    Ok(None)
}

#[cfg(not(target_os = "macos"))]
pub fn resign_current_bundle_in_place(_version: &str) -> Result<bool> {
    Ok(false)
}

#[cfg(not(target_os = "macos"))]
pub fn inspect_codesign_status() -> MacosCodesignStatus {
    MacosCodesignStatus {
        supported: false,
        configured: false,
        running_in_bundle: false,
        tcc_stable: false,
        mode: CodesignMode::UnsupportedPlatform,
        identity: None,
        bundle_path: None,
        designated_requirement: None,
        summary: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_plist_and_openssl_config_render_cleanly() {
        let plist = render_app_info_plist("0.6.5", MACOS_BUNDLE_ID);
        assert!(plist.contains("<string>com.mrlyc.idis</string>"));
        assert!(plist.contains("<string>0.6.5</string>"));
        assert!(plist.contains("<key>LSUIElement</key>"));
        assert!(plist.contains("<key>NSScreenCaptureUsageDescription</key>"));

        let cnf = render_openssl_codesign_config("idis Local Code Signing\nEvil");
        assert!(cnf.contains("CN = idis Local Code SigningEvil"));
        assert!(cnf.contains("extendedKeyUsage = critical, codeSigning"));
        assert!(cnf.contains("keyUsage = critical, digitalSignature"));
    }

    #[test]
    fn designated_requirement_parsing_and_tcc_stability_checks() {
        let local_out = "Executable=/Users/test/Library/Application Support/idis/idis.app/Contents/MacOS/idis\ndesignated => identifier \"com.mrlyc.idis\" and certificate root = H\"0123456789abcdef0123456789abcdef01234567\"\n";
        let parsed = parse_designated_requirement(local_out).expect("parse local DR");
        assert!(is_requirement_tcc_stable(&parsed, MACOS_BUNDLE_ID));
        assert_eq!(
            classify_codesign_mode(Some(&parsed)),
            CodesignMode::LocalSelfSigned
        );

        let dev_id_out = "designated => anchor apple generic and identifier \"com.mrlyc.idis\" and (certificate leaf[field.1.2.840.113635.100.6.1.9] or certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"ABCDE12345\")\n";
        let dev_parsed = parse_designated_requirement(dev_id_out).expect("parse dev DR");
        assert!(is_requirement_tcc_stable(&dev_parsed, MACOS_BUNDLE_ID));
        assert_eq!(
            classify_codesign_mode(Some(&dev_parsed)),
            CodesignMode::AppleDeveloperId
        );

        let adhoc_out = "designated => cdhash H\"deadbeefcafebabe0123456789abcdef01234567\"\n";
        let adhoc_parsed = parse_designated_requirement(adhoc_out).expect("parse adhoc DR");
        assert!(!is_requirement_tcc_stable(&adhoc_parsed, MACOS_BUNDLE_ID));
        assert_eq!(classify_codesign_mode(Some(&adhoc_parsed)), CodesignMode::AdHoc);

        // Wrong bundle ID must NOT be considered stable
        let wrong_id = "identifier \"com.other.app\" and certificate root = H\"0123456789abcdef\"";
        assert!(!is_requirement_tcc_stable(wrong_id, MACOS_BUNDLE_ID));

        let sha1 = parse_openssl_sha1_fingerprint(
            "SHA1 Fingerprint=01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67\n",
        )
        .expect("parse sha1");
        assert_eq!(sha1, "0123456789abcdef0123456789abcdef01234567");
        let explicit_dr = render_explicit_local_requirement(MACOS_BUNDLE_ID, &sha1);
        assert!(is_requirement_tcc_stable(&explicit_dr, MACOS_BUNDLE_ID));

        let dump_ok = r#"SecTrustSettingsCopyCertificates: found 1 certs
Cert 0: idis Local Code Signing
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : Apple Code Signing
      Result Type           : kSecTrustSettingsResultTrustRoot
"#;
        assert!(dump_trust_settings_has_codesign_root(
            dump_ok,
            DEFAULT_LOCAL_CERT_NAME
        ));
        let dump_denied = r#"Cert 0: idis Local Code Signing
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : Apple Code Signing
      Result Type           : kSecTrustSettingsResultDeny
"#;
        assert!(!dump_trust_settings_has_codesign_root(
            dump_denied,
            DEFAULT_LOCAL_CERT_NAME
        ));
        let dump_wrong_policy = r#"Cert 0: idis Local Code Signing
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : SSL
      Result Type           : kSecTrustSettingsResultTrustRoot
"#;
        assert!(!dump_trust_settings_has_codesign_root(
            dump_wrong_policy,
            DEFAULT_LOCAL_CERT_NAME
        ));
    }

    #[test]
    fn dump_trust_settings_accepts_real_macos_codesign_renderings() {
        // `security add-trusted-cert -p codeSign` renders the policy as `codeSign` (no space),
        // which the legacy "code sign" substring check missed -> persistent false negative.
        let dump_compact = r#"Trust Settings for Admin Domain:
Number of trusted certs: 1
Cert 0: idis Local Code Signing
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : codeSign
      Allowed Error         : CSSMERR_TP_CERT_EXPIRED
      Result Type           : kSecTrustSettingsResultTrustAsRoot
"#;
        assert!(dump_trust_settings_has_codesign_root(
            dump_compact,
            DEFAULT_LOCAL_CERT_NAME
        ));

        // Some macOS builds render the raw code-signing policy OID.
        let dump_oid = r#"Cert 0: idis Local Code Signing
   Trust Setting 0:
      Policy OID            : 1.2.840.113635.100.1.61
      Result Type           : kSecTrustSettingsResultTrustRoot
"#;
        assert!(dump_trust_settings_has_codesign_root(
            dump_oid,
            DEFAULT_LOCAL_CERT_NAME
        ));

        // Untargeted cert must not match, and a Deny on the target cert stays negative.
        let dump_other_cert = r#"Cert 0: Some Other Root
   Trust Setting 0:
      Policy OID            : codeSign
      Result Type           : kSecTrustSettingsResultTrustRoot
Cert 1: idis Local Code Signing
   Trust Setting 0:
      Policy OID            : codeSign
      Result Type           : kSecTrustSettingsResultDeny
"#;
        assert!(!dump_trust_settings_has_codesign_root(
            dump_other_cert,
            DEFAULT_LOCAL_CERT_NAME
        ));
    }

    #[test]
    fn app_bundle_sync_stages_atomically_and_records_source_breadcrumb() {
        let tmp = crate::util::create_private_temp_dir("idis-bundle-test").unwrap();
        let fake_mise_bin = tmp.join("mise-install").join("0.6.5").join("idis");
        std::fs::create_dir_all(fake_mise_bin.parent().unwrap()).unwrap();
        std::fs::write(&fake_mise_bin, b"#!/bin/sh\necho idis-v0.6.5\n").unwrap();

        let bundle_dir = tmp.join("support").join("idis.app");
        let bundle_exe =
            sync_app_bundle_files(&bundle_dir, &fake_mise_bin, "0.6.5", MACOS_BUNDLE_ID).unwrap();

        assert_eq!(
            is_inside_app_bundle(&bundle_exe).as_deref(),
            Some(bundle_dir.as_path())
        );
        assert!(bundle_exe.exists());
        assert_eq!(
            std::fs::read(&bundle_exe).unwrap(),
            b"#!/bin/sh\necho idis-v0.6.5\n"
        );
        let plist = std::fs::read_to_string(bundle_dir.join("Contents/Info.plist")).unwrap();
        assert!(plist.contains("<string>0.6.5</string>"));

        let recovered_src = read_bundle_source_binary(&bundle_exe).expect("breadcrumb");
        assert_eq!(
            recovered_src,
            fake_mise_bin.canonicalize().unwrap()
        );

        // Re-syncing from inside the bundle itself must NOT overwrite the external source breadcrumb
        let _ = sync_app_bundle_files(&bundle_dir, &bundle_exe, "0.6.6", MACOS_BUNDLE_ID).unwrap();
        let still_mise = read_bundle_source_binary(&bundle_exe).expect("breadcrumb preserved");
        assert_eq!(still_mise, fake_mise_bin.canonicalize().unwrap());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn format_security_interactive_line_quotes_paths_and_rejects_newlines() {
        let line = format_security_interactive_line(&[
            "unlock-keychain",
            "-p",
            "pa\"ss\\word 1",
            "/Users/alice/Application Support/idis/idis-codesign.keychain-db",
        ])
        .unwrap();
        assert_eq!(
            line,
            "unlock-keychain -p \"pa\\\"ss\\\\word 1\" \"/Users/alice/Application Support/idis/idis-codesign.keychain-db\"\n"
        );
        assert!(format_security_interactive_line(&["unlock-keychain", "bad\nline"]).is_err());
        assert!(format_security_interactive_line(&["unlock-keychain", "bad\rline"]).is_err());
        assert!(format_security_interactive_line(&["unlock-keychain", "bad\0byte"]).is_err());
        assert!(security_interactive_succeeded(true, ""));
        assert!(!security_interactive_succeeded(false, ""));
        assert!(!security_interactive_succeeded(
            true,
            "security: SecKeychainUnlock: The user name or passphrase you entered is not correct."
        ));
    }
}
