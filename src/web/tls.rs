//! Optional zero-Tokio synchronous TLS (HTTPS / WSS) and Tailscale automatic certificate support.
//!
//! - `--tls-cert <PEM> --tls-key <PEM>`: load any user-provided certificate & private key.
//! - `--tls-tailscale`: auto-discover the host's Tailscale MagicDNS domain (`tailscale status --json`),
//!   provision/renew a valid Let's Encrypt certificate via `tailscale cert`, and serve HTTPS + WSS.
//! - Unlocks browser Secure Context capabilities over LAN/Tailscale: Screen WakeLock,
//!   Document Picture-in-Picture, native Clipboard API, and WebCodecs.

use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConnection;
use serde::Serialize;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

static INSTALL_CRYPTO_PROVIDER: Once = Once::new();

pub(crate) fn ensure_crypto_provider() {
    INSTALL_CRYPTO_PROVIDER.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Sanitized TLS metadata exposed via `/api/admin/state` (`connection`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct TlsStatusInfo {
    pub enabled: bool,
    /// `"none"`, `"custom"`, or `"tailscale"`.
    pub mode: String,
    /// Verified HTTPS hostname when provisioned via Tailscale MagicDNS (e.g. `host.tailnet.ts.net`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
}

/// Resolved TLS configuration shared by both Admin and dynamic Viewer listeners.
#[derive(Clone)]
pub struct TlsRuntime {
    pub server_config: Arc<rustls::ServerConfig>,
    pub status: TlsStatusInfo,
}

/// Inputs used to resolve optional TLS at Web server startup.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub tailscale: bool,
    pub cache_dir: PathBuf,
}

impl TlsOptions {
    pub fn is_requested(&self) -> bool {
        self.tailscale || self.cert_path.is_some() || self.key_path.is_some()
    }
}

/// Load a PEM certificate chain and private key from disk into a `rustls::ServerConfig`.
pub fn load_tls_from_files(
    cert_path: &Path,
    key_path: &Path,
    mode: &str,
    dns_name: Option<String>,
) -> Result<TlsRuntime> {
    ensure_crypto_provider();
    let cert_file = File::open(cert_path)
        .with_context(|| format!("无法打开 TLS 证书文件: {}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("解析 TLS 证书 PEM 失败: {}", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("TLS 证书文件中未找到有效证书: {}", cert_path.display());
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("无法打开 TLS 私钥文件: {}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("解析 TLS 私钥 PEM 失败: {}", key_path.display()))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "TLS 私钥文件中未找到有效私钥 (PKCS#8 / RSA / EC): {}",
                key_path.display()
            )
        })?;

    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("构建 TLS ServerConfig 失败（请检查证书与私钥是否匹配）")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(TlsRuntime {
        server_config: Arc::new(cfg),
        status: TlsStatusInfo {
            enabled: true,
            mode: mode.to_string(),
            dns_name,
        },
    })
}

/// Load a PEM certificate chain and private key from in-memory bytes (used in tests).
pub fn load_tls_from_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
    mode: &str,
    dns_name: Option<String>,
) -> Result<TlsRuntime> {
    ensure_crypto_provider();
    let mut cert_reader = BufReader::new(Cursor::new(cert_pem));
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse in-memory TLS cert PEM")?;
    let mut key_reader = BufReader::new(Cursor::new(key_pem));
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("failed to parse in-memory TLS key PEM")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in PEM"))?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build in-memory TLS ServerConfig")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsRuntime {
        server_config: Arc::new(cfg),
        status: TlsStatusInfo {
            enabled: true,
            mode: mode.to_string(),
            dns_name,
        },
    })
}

fn find_tailscale_cli() -> Option<PathBuf> {
    if let Ok(out) = Command::new("tailscale").arg("version").output() {
        if out.status.success() {
            return Some(PathBuf::from("tailscale"));
        }
    }
    #[cfg(target_os = "macos")]
    let candidates = [
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
    ];
    #[cfg(target_os = "windows")]
    let candidates = [
        r"C:\Program Files\Tailscale\tailscale.exe",
        r"C:\Program Files (x86)\Tailscale\tailscale.exe",
    ];
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let candidates = ["/usr/bin/tailscale", "/usr/local/bin/tailscale"];

    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Parse the Tailscale MagicDNS certificate domain from `tailscale status --json` output.
pub(crate) fn parse_tailscale_cert_domain(status_json: &str) -> Result<String> {
    let v: serde_json::Value =
        serde_json::from_str(status_json).context("解析 tailscale status --json 失败")?;
    if let Some(domains) = v.get("CertDomains").and_then(|d| d.as_array()) {
        for d in domains {
            if let Some(s) = d.as_str() {
                let clean = s.trim().trim_end_matches('.');
                if !clean.is_empty() {
                    return Ok(clean.to_string());
                }
            }
        }
    }
    if let Some(self_dns) = v
        .get("Self")
        .and_then(|s| s.get("DNSName"))
        .and_then(|d| d.as_str())
    {
        let clean = self_dns.trim().trim_end_matches('.');
        if !clean.is_empty() {
            return Ok(clean.to_string());
        }
    }
    anyhow::bail!(
        "未在 Tailscale 状态中找到可用的 HTTPS 域名。请确认本机已登录 Tailscale，并在 Tailscale 管理后台（DNS 页面）开启 MagicDNS 与 HTTPS Certificates。"
    )
}

fn tailscale_command_with_env_check(ts_bin: &Path, has_term: bool) -> Command {
    let mut cmd = Command::new(ts_bin);
    // macOS `/Applications/Tailscale.app/Contents/MacOS/Tailscale` is a dual GUI/CLI binary:
    // when invoked under launchd / LaunchAgent (no TTY, no TERM/TERM_PROGRAM), it attempts GUI
    // launch and exits with empty stdout + `Tailscale.CLIError error 3`. Injecting TERM forces
    // headless CLI mode cleanly across all launch contexts.
    if !has_term {
        cmd.env("TERM", "xterm-256color");
    }
    cmd
}

fn tailscale_command(ts_bin: &Path) -> Command {
    let has_term = std::env::var_os("TERM").is_some_and(|v| !v.is_empty())
        || std::env::var_os("TERM_PROGRAM").is_some_and(|v| !v.is_empty());
    tailscale_command_with_env_check(ts_bin, has_term)
}

/// Automatically discover the host's Tailscale DNS domain and provision/renew its Let's Encrypt cert.
pub fn provision_tailscale_tls(cache_dir: &Path) -> Result<TlsRuntime> {
    let ts_bin = find_tailscale_cli().ok_or_else(|| {
        anyhow::anyhow!(
            "未找到 tailscale 命令行工具（已检查 PATH 及默认安装路径），请先安装并登录 Tailscale"
        )
    })?;
    let status_out = tailscale_command(&ts_bin)
        .args(["status", "--json"])
        .output()
        .with_context(|| format!("执行 `{} status --json` 失败", ts_bin.display()))?;
    if !status_out.status.success() {
        let stderr = String::from_utf8_lossy(&status_out.stderr);
        anyhow::bail!(
            "Tailscale 未就绪或未登录（`tailscale status --json` 失败）: {}",
            stderr.trim()
        );
    }
    let status_json = String::from_utf8_lossy(&status_out.stdout);
    let dns_name = parse_tailscale_cert_domain(&status_json).map_err(|e| {
        let stderr = String::from_utf8_lossy(&status_out.stderr);
        let err_trim = stderr.trim();
        if err_trim.is_empty() {
            e
        } else {
            anyhow::anyhow!("{e} (stderr: {err_trim})")
        }
    })?;

    std::fs::create_dir_all(cache_dir)
        .with_context(|| format!("无法创建 TLS 证书缓存目录: {}", cache_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(cache_dir, std::fs::Permissions::from_mode(0o700));
    }

    let safe_name: String = dns_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cert_path = cache_dir.join(format!("{safe_name}.crt"));
    let key_path = cache_dir.join(format!("{safe_name}.key"));

    let cert_out = tailscale_command(&ts_bin)
        .arg("cert")
        .arg("--cert-file")
        .arg(&cert_path)
        .arg("--key-file")
        .arg(&key_path)
        .arg(&dns_name)
        .output()
        .with_context(|| format!("执行 `{} cert` 申请 Tailscale HTTPS 证书失败", ts_bin.display()))?;
    if !cert_out.status.success() {
        let stderr = String::from_utf8_lossy(&cert_out.stderr);
        anyhow::bail!(
            "申请 Tailscale HTTPS 证书失败（请确认 Tailscale 后台已开启 HTTPS Certificates，或当前用户有权限调用 `tailscale cert`）: {}",
            stderr.trim()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    load_tls_from_files(&cert_path, &key_path, "tailscale", Some(dns_name))
}

/// Resolve optional TLS runtime from CLI / YAML options.
pub fn resolve_tls_runtime(opts: &TlsOptions) -> Result<Option<TlsRuntime>> {
    match (&opts.cert_path, &opts.key_path) {
        (Some(cert), Some(key)) => Ok(Some(load_tls_from_files(cert, key, "custom", None)?)),
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("--tls-cert 与 --tls-key 必须同时提供")
        }
        (None, None) if opts.tailscale => Ok(Some(provision_tailscale_tls(&opts.cache_dir)?)),
        (None, None) => Ok(None),
    }
}

/// Result of accepting a TCP connection on an HTTP or HTTPS listener.
pub(super) enum AcceptOutcome {
    Ready(WebStream),
    /// Plain HTTP bytes arrived on a TLS-enabled listener; caller handles smart HTTPS redirect or dual-mode HTTP fallback.
    PlainHttpOnHttpsPort(TcpStream),
}

pub(super) struct TlsConn {
    tcp: TcpStream,
    write_tcp: Arc<Mutex<TcpStream>>,
    conn: Arc<Mutex<ServerConnection>>,
}

/// Unified synchronous stream for HTTP/WS over plain TCP or `rustls` TLS.
pub(super) enum WebStream {
    Plain(TcpStream),
    Tls(TlsConn),
}

/// Read half for a WebSocket stream (never holds the `ServerConnection` mutex across blocking TCP reads).
pub(super) enum WebReadHalf {
    Plain(TcpStream),
    Tls {
        tcp: TcpStream,
        write_tcp: Arc<Mutex<TcpStream>>,
        conn: Arc<Mutex<ServerConnection>>,
        raw_buf: Vec<u8>,
    },
}

/// Write half for a WebSocket stream (never holds the `ServerConnection` mutex across blocking TCP writes;
/// serializes TLS record extraction + socket writes via `write_tcp` so AEAD sequence numbers stay ordered).
pub(super) enum WebWriteHalf {
    Plain(TcpStream),
    Tls {
        write_tcp: Arc<Mutex<TcpStream>>,
        conn: Arc<Mutex<ServerConnection>>,
    },
}

/// Encrypt and flush arbitrarily large plaintext slices over `rustls` while NEVER holding
/// `conn`'s mutex across blocking TCP writes, serializing outbound TLS record writes via
/// `write_tcp` (strict lock order: `write_tcp` -> `conn`) so concurrent reader KeyUpdate/CloseNotify
/// flushes and writer data frames can never interleave or reorder TLS AEAD records on the wire.
fn write_tls_slices_serialized(
    write_tcp: &Mutex<TcpStream>,
    conn: &Mutex<ServerConnection>,
    slices: &[&[u8]],
    deadline: Instant,
) -> io::Result<()> {
    let mut tcp = write_tcp
        .lock()
        .map_err(|_| io::Error::other("tls write socket mutex poisoned"))?;
    let mut out = Vec::with_capacity(16 * 1024);
    for &slice in slices {
        let mut rem = slice;
        while !rem.is_empty() {
            out.clear();
            let written = {
                let mut guard = conn
                    .lock()
                    .map_err(|_| io::Error::other("tls mutex poisoned"))?;
                let n = guard.writer().write(rem)?;
                while guard.wants_write() {
                    guard.write_tls(&mut out)?;
                }
                n
            };
            if !out.is_empty() {
                crate::protocol::framing::write_tcp_vectored_with_deadline(
                    &mut tcp,
                    &[&out],
                    deadline,
                )?;
            }
            if written == 0 {
                if out.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls writer made no progress while flushing buffer",
                    ));
                }
                continue;
            }
            rem = &rem[written..];
        }
    }
    flush_tls_outbound_holding(&mut tcp, conn, deadline)
}

fn flush_tls_outbound_holding(
    tcp: &mut TcpStream,
    conn: &Mutex<ServerConnection>,
    deadline: Instant,
) -> io::Result<()> {
    let mut out = Vec::new();
    {
        let mut guard = conn
            .lock()
            .map_err(|_| io::Error::other("tls mutex poisoned"))?;
        while guard.wants_write() {
            guard.write_tls(&mut out)?;
        }
    }
    if !out.is_empty() {
        crate::protocol::framing::write_tcp_vectored_with_deadline(tcp, &[&out], deadline)?;
    }
    Ok(())
}

fn flush_tls_outbound_serialized(
    write_tcp: &Mutex<TcpStream>,
    conn: &Mutex<ServerConnection>,
    deadline: Instant,
) -> io::Result<()> {
    let mut tcp = write_tcp
        .lock()
        .map_err(|_| io::Error::other("tls write socket mutex poisoned"))?;
    flush_tls_outbound_holding(&mut tcp, conn, deadline)
}

impl WebStream {
    pub(super) fn accept(
        mut tcp: TcpStream,
        tls: Option<&Arc<rustls::ServerConfig>>,
        handshake_deadline: Instant,
    ) -> Result<AcceptOutcome> {
        let Some(cfg) = tls else {
            return Ok(AcceptOutcome::Ready(WebStream::Plain(tcp)));
        };
        let rem = handshake_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            anyhow::bail!("TLS handshake deadline exceeded");
        }
        let _ = tcp.set_read_timeout(Some(rem));
        let mut first = [0u8; 1];
        let n = loop {
            match tcp.peek(&mut first) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        };
        if n == 0 {
            anyhow::bail!("connection closed before TLS ClientHello");
        }
        // TLS record content type 0x16 = Handshake (ClientHello). Plain ASCII HTTP starts with 'G'/'P'/'H'/'O'/'D'.
        if first[0] != 0x16 {
            return Ok(AcceptOutcome::PlainHttpOnHttpsPort(tcp));
        }

        let mut conn = ServerConnection::new(cfg.clone()).context("create rustls ServerConnection")?;
        let mut raw = [0u8; 4096];
        while conn.is_handshaking() {
            let rem = handshake_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                anyhow::bail!("TLS handshake timed out");
            }
            if conn.wants_write() {
                let mut out = Vec::new();
                while conn.wants_write() {
                    conn.write_tls(&mut out)?;
                }
                if !out.is_empty() {
                    crate::protocol::framing::write_tcp_vectored_with_deadline(
                        &mut tcp,
                        &[&out],
                        handshake_deadline,
                    )?;
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let _ = tcp.set_read_timeout(Some(rem));
                let read_n = loop {
                    match tcp.read(&mut raw) {
                        Ok(k) => break k,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                };
                if read_n == 0 {
                    anyhow::bail!("EOF during TLS handshake");
                }
                let mut cur = Cursor::new(&raw[..read_n]);
                while (cur.position() as usize) < read_n {
                    let consumed = conn.read_tls(&mut cur)?;
                    if consumed == 0 {
                        anyhow::bail!("TLS handshake buffer stalled (read_tls returned 0)");
                    }
                    conn.process_new_packets()
                        .context("TLS handshake packet error")?;
                }
            }
        }
        // Flush final ServerFinished / NewSessionTicket records if queued.
        if conn.wants_write() {
            let mut out = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut out)?;
            }
            if !out.is_empty() {
                crate::protocol::framing::write_tcp_vectored_with_deadline(
                    &mut tcp,
                    &[&out],
                    handshake_deadline,
                )?;
            }
        }
        let write_tcp = Arc::new(Mutex::new(tcp.try_clone()?));
        Ok(AcceptOutcome::Ready(WebStream::Tls(TlsConn {
            tcp,
            write_tcp,
            conn: Arc::new(Mutex::new(conn)),
        })))
    }

    pub(super) fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            WebStream::Plain(tcp) => tcp.set_read_timeout(dur),
            WebStream::Tls(t) => t.tcp.set_read_timeout(dur),
        }
    }

    pub(super) fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            WebStream::Plain(tcp) => tcp.set_write_timeout(dur),
            WebStream::Tls(t) => t.tcp.set_write_timeout(dur),
        }
    }

    pub(super) fn is_tls(&self) -> bool {
        matches!(self, WebStream::Tls(_))
    }

    pub(super) fn raw_tcp(&self) -> &TcpStream {
        match self {
            WebStream::Plain(tcp) => tcp,
            WebStream::Tls(t) => &t.tcp,
        }
    }

    pub(super) fn shutdown_both(&self) {
        match self {
            WebStream::Plain(tcp) => {
                let _ = tcp.shutdown(Shutdown::Both);
            }
            WebStream::Tls(t) => {
                let _ = t.tcp.shutdown(Shutdown::Both);
            }
        }
    }

    pub(super) fn write_vectored_with_deadline(
        &mut self,
        slices: &[&[u8]],
        deadline: Instant,
    ) -> io::Result<()> {
        match self {
            WebStream::Plain(tcp) => {
                crate::protocol::framing::write_tcp_vectored_with_deadline(tcp, slices, deadline)
            }
            WebStream::Tls(t) => write_tls_slices_serialized(&t.write_tcp, &t.conn, slices, deadline),
        }
    }

    /// Split into independent full-duplex reader + writer + raw shutdown socket for WebSocket streaming.
    pub(super) fn into_ws_split(self) -> io::Result<(WebReadHalf, WebWriteHalf, TcpStream)> {
        match self {
            WebStream::Plain(tcp) => {
                let r = tcp.try_clone()?;
                let w = tcp.try_clone()?;
                Ok((WebReadHalf::Plain(r), WebWriteHalf::Plain(w), tcp))
            }
            WebStream::Tls(t) => {
                let r_tcp = t.tcp.try_clone()?;
                let r = WebReadHalf::Tls {
                    tcp: r_tcp,
                    write_tcp: t.write_tcp.clone(),
                    conn: t.conn.clone(),
                    raw_buf: vec![0u8; 8192],
                };
                let w = WebWriteHalf::Tls {
                    write_tcp: t.write_tcp,
                    conn: t.conn,
                };
                Ok((r, w, t.tcp))
            }
        }
    }
}

impl Read for WebStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            WebStream::Plain(tcp) => tcp.read(buf),
            WebStream::Tls(t) => read_tls_unlocked(&mut t.tcp, &t.write_tcp, &t.conn, buf, None),
        }
    }
}

impl Write for WebStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.write_vectored_with_deadline(&[buf], Instant::now() + Duration::from_secs(5))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            WebStream::Plain(tcp) => tcp.flush(),
            WebStream::Tls(t) => flush_tls_outbound_serialized(
                &t.write_tcp,
                &t.conn,
                Instant::now() + Duration::from_secs(5),
            ),
        }
    }
}

impl WebReadHalf {
    pub(super) fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            WebReadHalf::Plain(tcp) => tcp.set_read_timeout(dur),
            WebReadHalf::Tls { tcp, .. } => tcp.set_read_timeout(dur),
        }
    }
}

impl Read for WebReadHalf {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            WebReadHalf::Plain(tcp) => tcp.read(buf),
            WebReadHalf::Tls {
                tcp,
                write_tcp,
                conn,
                raw_buf,
            } => read_tls_unlocked(tcp, write_tcp, conn, buf, Some(raw_buf.as_mut_slice())),
        }
    }
}

impl WebWriteHalf {
    pub(super) fn write_vectored_with_deadline(
        &mut self,
        slices: &[&[u8]],
        deadline: Instant,
    ) -> io::Result<()> {
        match self {
            WebWriteHalf::Plain(tcp) => {
                crate::protocol::framing::write_tcp_vectored_with_deadline(tcp, slices, deadline)
            }
            WebWriteHalf::Tls { write_tcp, conn } => {
                write_tls_slices_serialized(write_tcp, conn, slices, deadline)
            }
        }
    }
}

/// Read decrypted plaintext from `conn` while NEVER holding `conn`'s mutex across blocking `tcp.read()`.
fn read_tls_unlocked(
    tcp: &mut TcpStream,
    write_tcp: &Mutex<TcpStream>,
    conn: &Mutex<ServerConnection>,
    buf: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let mut stack_buf = [0u8; 4096];
    let raw = scratch.unwrap_or(&mut stack_buf);
    loop {
        // 1) Drain any already-decrypted plaintext buffered inside rustls.
        {
            let mut guard = conn
                .lock()
                .map_err(|_| io::Error::other("tls mutex poisoned"))?;
            match guard.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => return Ok(0),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        // 2) Perform blocking TCP read WITHOUT holding the TLS mutex.
        let n = loop {
            match tcp.read(raw) {
                Ok(k) => break k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if n == 0 {
            return Ok(0);
        }
        // 3) Feed ciphertext into rustls; if TLS alerts/KeyUpdate records are queued, flush via
        //    `write_tcp` (strict lock order: drop `conn` first, then lock `write_tcp` -> `conn`).
        let needs_flush = {
            let mut guard = conn
                .lock()
                .map_err(|_| io::Error::other("tls mutex poisoned"))?;
            let mut cur = Cursor::new(&raw[..n]);
            while (cur.position() as usize) < n {
                let consumed = guard.read_tls(&mut cur)?;
                if consumed == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls: inbound buffer stalled (read_tls returned 0)",
                    ));
                }
                guard
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("tls: {e}")))?;
            }
            guard.wants_write()
        };
        if needs_flush {
            let _ = flush_tls_outbound_serialized(
                write_tcp,
                conn,
                Instant::now() + Duration::from_secs(2),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tailscale_cert_domain_prefers_cert_domains_and_trims_dot() {
        let j1 = r#"{"CertDomains":["demo-host.tail1234.ts.net"],"Self":{"DNSName":"demo-host.tail1234.ts.net."}}"#;
        assert_eq!(parse_tailscale_cert_domain(j1).unwrap(), "demo-host.tail1234.ts.net");

        let j2 = r#"{"CertDomains":[],"Self":{"DNSName":"fallback-host.tail9999.ts.net."}}"#;
        assert_eq!(parse_tailscale_cert_domain(j2).unwrap(), "fallback-host.tail9999.ts.net");

        let j3 = r#"{"CertDomains":[],"Self":{"DNSName":""}}"#;
        assert!(parse_tailscale_cert_domain(j3).is_err());
    }

    #[test]
    fn tailscale_command_injects_term_when_missing() {
        let cmd_no_term = tailscale_command_with_env_check(Path::new("/usr/bin/tailscale"), false);
        let envs: Vec<_> = cmd_no_term.get_envs().collect();
        assert!(
            envs.iter().any(|(k, v)| *k == "TERM" && *v == Some(std::ffi::OsStr::new("xterm-256color"))),
            "LaunchAgent headless mode must inject TERM=xterm-256color, got: {envs:?}"
        );
        let cmd_with_term = tailscale_command_with_env_check(Path::new("/usr/bin/tailscale"), true);
        assert!(
            cmd_with_term.get_envs().next().is_none(),
            "existing TERM/TERM_PROGRAM should not be overridden"
        );
    }
}
