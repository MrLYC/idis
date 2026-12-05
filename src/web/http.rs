use super::tls::{WebReadHalf, WebStream, WebWriteHalf};
use super::{HTTP_REQUEST_DEADLINE, MAX_HTTP_REQUEST_BYTES, MAX_WS_CONTROL_PAYLOAD};
use anyhow::Result;
use base64::Engine as _;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(super) struct HttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: Option<String>,
    pub(super) headers: HashMap<String, String>,
    pub(super) body: Vec<u8>,
}

/// Read a single `\n`-terminated line directly from `reader` without over-reading past `\n`
/// (preserving any pipelined WebSocket upgrade frames coalesced after `\r\n\r\n`).
fn read_line_unbuffered<R: Read>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
    mut before_read: impl FnMut(Instant) -> Result<()>,
) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        before_read(deadline)?;
        match reader.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(_) => {
                if buf.len() + 1 > max_bytes {
                    anyhow::bail!("HTTP header line exceeds limit");
                }
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("non-UTF-8 HTTP header"))
}

pub(super) fn read_http_request_web(stream: &mut WebStream) -> Result<Option<HttpRequest>> {
    let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
    let mut reader = WebDeadlineReader { stream, deadline };
    read_http_request_from(&mut reader, deadline, |_| Ok(()))
}

struct WebDeadlineReader<'a> {
    stream: &'a mut WebStream,
    deadline: Instant,
}

impl Read for WebDeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP request deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(rem))?;
        self.stream.read(buf)
    }
}

pub(super) fn read_http_request_with_deadline(
    stream: &TcpStream,
    deadline: Instant,
) -> Result<Option<HttpRequest>> {
    let mut s = stream.try_clone()?;
    read_http_request_from(&mut s, deadline, |dl| {
        let rem = dl.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            anyhow::bail!("HTTP request deadline exceeded");
        }
        stream.set_read_timeout(Some(rem))?;
        Ok(())
    })
}

pub(super) fn read_http_request(stream: &TcpStream) -> Result<Option<HttpRequest>> {
    read_http_request_with_deadline(stream, Instant::now() + HTTP_REQUEST_DEADLINE)
}

pub(super) fn read_http_request_from<R: Read>(
    reader: &mut R,
    deadline: Instant,
    mut before_read: impl FnMut(Instant) -> Result<()>,
) -> Result<Option<HttpRequest>> {
    let mut remaining = MAX_HTTP_REQUEST_BYTES;
    let Some(request_line) = read_line_unbuffered(reader, remaining, deadline, &mut before_read)?
    else {
        return Ok(None);
    };
    remaining = remaining.saturating_sub(request_line.len());
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        anyhow::bail!("malformed HTTP request line");
    }
    let method = parts[0].to_uppercase();
    let raw_target = parts[1];
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_target.to_string(), None),
    };

    let mut headers = HashMap::new();
    let mut saw_header_end = false;
    loop {
        if remaining == 0 {
            anyhow::bail!("HTTP headers too large");
        }
        let Some(line) = read_line_unbuffered(reader, remaining, deadline, &mut before_read)?
        else {
            break;
        };
        remaining = remaining.saturating_sub(line.len());
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            saw_header_end = true;
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            anyhow::bail!("malformed HTTP header line");
        };
        let key = k.trim().to_ascii_lowercase();
        if key == "transfer-encoding" {
            anyhow::bail!("Transfer-Encoding is not supported");
        }
        // Reject duplicate security-sensitive headers (RFC 9112 §3.2 / §6.3)
        if matches!(
            key.as_str(),
            "host"
                | "content-length"
                | "origin"
                | "sec-fetch-site"
                | "sec-fetch-mode"
                | "sec-fetch-dest"
                | "content-type"
                | "sec-websocket-key"
                | "upgrade"
                | "connection"
        ) && headers.contains_key(&key)
        {
            anyhow::bail!("duplicate security-sensitive HTTP header: {key}");
        }
        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(v.trim());
                })
                .or_insert_with(|| v.trim().to_string());
        } else {
            headers.insert(key, v.trim().to_string());
        }
    }
    if !saw_header_end {
        anyhow::bail!("incomplete HTTP headers (premature EOF)");
    }

    let content_len = match headers.get("content-length") {
        None => 0usize,
        Some(v) => v
            .trim()
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("malformed Content-Length header"))?,
    };
    if content_len > MAX_HTTP_REQUEST_BYTES {
        anyhow::bail!("HTTP body too large ({content_len} bytes)");
    }
    let mut body = vec![0u8; content_len];
    let mut filled = 0usize;
    while filled < content_len {
        before_read(deadline)?;
        match reader.read(&mut body[filled..]) {
            Ok(0) => anyhow::bail!("premature EOF reading HTTP body"),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode_query_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn parse_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

pub(super) fn parse_cookies(headers: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(cookie_hdr) = headers.get("cookie") {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    out
}

pub(super) fn is_loopback_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Strictly validate `Host` & proxy headers for loopback passwordless mode to defeat DNS Rebinding
/// and accidental reverse-proxy exposure.
pub(super) fn is_safe_loopback_host(headers: &HashMap<String, String>, listen_port: u16) -> bool {
    if headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("forwarded")
        || headers.contains_key("x-real-ip")
        || headers.contains_key("via")
        || headers.contains_key("cf-connecting-ip")
    {
        return false;
    }
    let Some(raw_host) = headers.get("host").map(|s| s.trim()) else {
        return false;
    };
    let (host_part, port_opt) = if let Some(rest) = raw_host.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return false;
        };
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        if !after.is_empty() && port.is_none() {
            return false;
        }
        (h, port)
    } else if let Some((h, p)) = raw_host.rsplit_once(':') {
        let Ok(port) = p.parse::<u16>() else {
            return false;
        };
        (h, Some(port))
    } else {
        (raw_host, None)
    };

    let trimmed_host = host_part.trim_end_matches('.');
    let valid_host = trimmed_host.eq_ignore_ascii_case("localhost")
        || trimmed_host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    let valid_port = match port_opt {
        Some(p) => p == listen_port,
        None => listen_port == 80,
    };
    valid_host && valid_port
}

fn normalize_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (h, p) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if after.is_empty() {
            default_port
        } else {
            after.strip_prefix(':')?.parse::<u16>().ok()?
        };
        (host, port)
    } else if let Some((host, port_str)) = s.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        (host, port)
    } else {
        (s, default_port)
    };
    Some((h.to_ascii_lowercase(), p))
}

/// Basic CSRF / CSWSH guard: if an `Origin` header is present, its host[:port] must match `Host`
/// (normalizing default ports `:80` for `http` and `:443` for `https`).
pub(super) fn origin_matches_host(headers: &HashMap<String, String>) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let v = sfs.trim().to_ascii_lowercase();
        if v != "same-origin" && v != "none" {
            return false;
        }
    }
    let Some(origin) = headers.get("origin") else {
        return true;
    };
    let Some(host) = headers.get("host") else {
        return false;
    };
    let origin_trim = origin.trim();
    let lower = origin_trim.to_ascii_lowercase();
    let (default_port, rest) = if lower.starts_with("https://") {
        (443u16, &origin_trim[8..])
    } else if lower.starts_with("http://") {
        (80u16, &origin_trim[7..])
    } else {
        return false;
    };
    let origin_host = rest.split('/').next().unwrap_or("");
    if origin_host.contains('@') || origin_host.contains('?') || origin_host.contains('#') {
        return false;
    }
    // `idis` serves plain HTTP, so `Host` defaults to port 80 when no explicit port is given
    // (rejects `Origin: https://localhost` against plain-HTTP `Host: localhost`).
    match (
        normalize_host_port(origin_host, default_port),
        normalize_host_port(host, 80),
    ) {
        (Some(o), Some(h)) => o == h,
        _ => false,
    }
}

pub(super) fn is_json_content_type(headers: &HashMap<String, String>) -> bool {
    headers
        .get("content-type")
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

pub(super) fn send_response(
    stream: &mut WebStream,
    status: &str,
    content_type: &str,
    extra_headers: &[String],
    body: &[u8],
) -> Result<()> {
    send_response_with_csp(
        stream,
        status,
        content_type,
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        extra_headers,
        body,
    )
}

/// Build a strict same-host CSP `connect-src` directive from the request `Host` header
/// (eliminating wildcard `ws: wss:` exfiltration while keeping same-host WebSockets working
/// on older WebKit engines where `'self'` alone excludes `ws:`/`wss:`).
pub(super) fn csp_connect_src_for_host(headers: &HashMap<String, String>) -> String {
    if let Some(raw_host) = headers.get("host") {
        let h = raw_host.trim();
        // Exclude bracketed IPv6 literals because CSP host-source grammar does not accept `[` / `]`;
        // `'self'` already permits same-origin WebSockets on modern browsers.
        let safe = !h.is_empty()
            && h.len() <= 255
            && !h.contains('[')
            && !h.contains(']')
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
        if safe {
            return format!("'self' ws://{h} wss://{h}");
        }
    }
    "'self'".to_string()
}

/// Build a strict same-host CSP `frame-src` directive so Document PiP iframes on the Admin console
/// can embed the ephemeral cross-port Viewer listener (`http://<host>:<viewer_port>/view?popup=1`)
/// without permitting arbitrary third-party frames.
pub(super) fn csp_frame_src_for_host(headers: &HashMap<String, String>) -> String {
    if let Some(raw_host) = headers.get("host") {
        let h = raw_host.trim();
        let host_only = h.split(':').next().unwrap_or("").trim();
        let safe = !host_only.is_empty()
            && host_only.len() <= 253
            && !h.contains('[')
            && !h.contains(']')
            && host_only
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        if safe {
            return format!("'self' http://{host_only}:* https://{host_only}:*");
        }
    }
    "'self'".to_string()
}

pub(super) fn send_svg_response(stream: &mut WebStream, body: &[u8]) -> Result<()> {
    send_response_with_csp(
        stream,
        "200 OK",
        "image/svg+xml; charset=utf-8",
        "default-src 'none'; script-src 'none'; style-src 'none'; img-src 'none'; object-src 'none'; sandbox; frame-ancestors 'none'; base-uri 'none'",
        &[],
        body,
    )
}

pub(super) fn send_admin_html_response(
    stream: &mut WebStream,
    body: &[u8],
    connect_src: &str,
    frame_src: &str,
) -> Result<()> {
    let csp = format!(
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src {connect_src}; frame-src {frame_src}; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    send_response_with_csp(stream, "200 OK", "text/html; charset=utf-8", &csp, &[], body)
}

pub(super) fn send_viewer_html_response(
    stream: &mut WebStream,
    extra_headers: &[String],
    body: &[u8],
    frame_ancestors: Option<&str>,
    connect_src: &str,
) -> Result<()> {
    let ancestors = frame_ancestors.unwrap_or("'none'");
    let csp = format!(
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self' blob:; connect-src {connect_src}; object-src 'none'; form-action 'self'; frame-ancestors {ancestors}; base-uri 'none'"
    );
    send_response_with_csp_and_framing(
        stream,
        "200 OK",
        "text/html; charset=utf-8",
        &csp,
        frame_ancestors.is_none(),
        extra_headers,
        body,
    )
}

fn send_response_with_csp(
    stream: &mut WebStream,
    status: &str,
    content_type: &str,
    csp: &str,
    extra_headers: &[String],
    body: &[u8],
) -> Result<()> {
    send_response_with_csp_and_framing(stream, status, content_type, csp, true, extra_headers, body)
}

fn send_response_with_csp_and_framing(
    stream: &mut WebStream,
    status: &str,
    content_type: &str,
    csp: &str,
    deny_framing: bool,
    extra_headers: &[String],
    body: &[u8],
) -> Result<()> {
    let xfo = if deny_framing {
        "X-Frame-Options: DENY\r\n"
    } else {
        ""
    };
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         {xfo}\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {csp}\r\n",
        body.len()
    );
    for h in extra_headers {
        hdr.push_str(h);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_vectored_with_deadline(
        &[hdr.as_bytes(), body],
        Instant::now() + HTTP_REQUEST_DEADLINE,
    )?;
    Ok(())
}

pub(super) fn send_json<T: Serialize>(
    stream: &mut WebStream,
    status: &str,
    extra_headers: &[String],
    value: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        extra_headers,
        &bytes,
    )
}


fn encode_ws_server_header(opcode: u8, len: usize) -> ([u8; 10], usize) {
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | (opcode & 0x0F);
    if len < 126 {
        hdr[1] = len as u8;
        (hdr, 2)
    } else if len <= u16::MAX as usize {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        (hdr, 4)
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(len as u64).to_be_bytes());
        (hdr, 10)
    }
}

/// Write a single unmasked server->client RFC 6455 WebSocket frame with an explicit wall-clock deadline.
pub(super) fn write_ws_frame_with_deadline<W: Write>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let (hdr, hdr_len) = encode_ws_server_header(opcode, payload.len());
    crate::protocol::framing::write_all_vectored_with_deadline(
        writer,
        &[&hdr[..hdr_len], payload],
        deadline,
    )
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{e:#}")))
}

pub(super) fn write_ws_frame_web_deadline(
    writer: &mut WebWriteHalf,
    opcode: u8,
    payload: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let (hdr, hdr_len) = encode_ws_server_header(opcode, payload.len());
    writer.write_vectored_with_deadline(&[&hdr[..hdr_len], payload], deadline)
}

pub(super) fn read_ws_control_frame_web_deadline(
    reader: &mut WebReadHalf,
    idle_timeout: std::time::Duration,
    frame_deadline: std::time::Duration,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let _ = reader.set_read_timeout(Some(idle_timeout));
    let mut hdr = [0u8; 2];
    loop {
        match reader.read(&mut hdr[0..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let deadline = Instant::now() + frame_deadline;
    let mut wrapped = WebHalfDeadlineReader { reader, deadline };
    let res = read_ws_control_frame_after_first_byte(&mut wrapped, hdr[0]);
    let _ = reader.set_read_timeout(Some(idle_timeout));
    res
}

struct WebHalfDeadlineReader<'a> {
    reader: &'a mut WebReadHalf,
    deadline: Instant,
}

impl Read for WebHalfDeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "websocket client frame read deadline exceeded",
            ));
        }
        self.reader.set_read_timeout(Some(rem))?;
        self.reader.read(buf)
    }
}

fn read_ws_control_frame_after_first_byte<R: Read>(
    reader: &mut R,
    first_byte: u8,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut second = [0u8; 1];
    read_exact_with_deadline(reader, &mut second, None, &mut |_| Ok(())).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("incomplete websocket frame header: {e}"),
        )
    })?;
    let fin = (first_byte & 0x80) != 0;
    let rsv = first_byte & 0x70;
    let opcode = first_byte & 0x0F;
    let masked = (second[0] & 0x80) != 0;
    if rsv != 0 || !masked || (opcode >= 0x8 && !fin) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid RFC 6455 client websocket frame flags",
        ));
    }
    let mut len = (second[0] & 0x7F) as u64;
    if len == 126 {
        let mut ext = [0u8; 2];
        read_exact_with_deadline(reader, &mut ext, None, &mut |_| Ok(())).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("ws ext16: {e}"))
        })?;
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        read_exact_with_deadline(reader, &mut ext, None, &mut |_| Ok(())).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("ws ext64: {e}"))
        })?;
        len = u64::from_be_bytes(ext);
    }
    let max_len = if opcode >= 0x8 {
        MAX_WS_CONTROL_PAYLOAD
    } else {
        96 * 1024
    };
    if len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket client frame too large",
        ));
    }
    let mut mask_key = [0u8; 4];
    if masked {
        read_exact_with_deadline(reader, &mut mask_key, None, &mut |_| Ok(())).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("ws mask: {e}"))
        })?;
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        read_exact_with_deadline(reader, &mut payload, None, &mut |_| Ok(())).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("ws payload: {e}"),
            )
        })?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask_key[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

/// Write a single unmasked server->client RFC 6455 WebSocket frame to a `TcpStream` under a strict
/// wall-clock deadline (shrinking `SO_SNDTIMEO` per syscall and shutting down on error to avoid desync).
pub(super) fn write_ws_frame_tcp_deadline(
    stream: &mut TcpStream,
    opcode: u8,
    payload: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let (hdr, hdr_len) = encode_ws_server_header(opcode, payload.len());
    crate::protocol::framing::write_tcp_vectored_with_deadline(
        stream,
        &[&hdr[..hdr_len], payload],
        deadline,
    )
}

/// Read a single client->server RFC 6455 frame.
/// Only returns `WouldBlock`/`TimedOut` when 0 bytes of the header have been consumed so a
/// mid-frame timeout never leaves residual bytes and desynchronizes the WebSocket stream.
pub(super) fn read_ws_control_frame<R: Read>(reader: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    read_ws_control_frame_inner(reader, None, |_| Ok(()))
}

/// Socket-aware variant of [`read_ws_control_frame`] enforcing a hard per-frame wall-clock
/// `frame_deadline` once byte 0 arrives (defeats 1-byte trickle Slowloris on WebSocket readers).
pub(super) fn read_ws_control_frame_deadline(
    stream: &mut TcpStream,
    idle_timeout: std::time::Duration,
    frame_deadline: std::time::Duration,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let _ = stream.set_read_timeout(Some(idle_timeout));
    let mut clone = stream.try_clone()?;
    let res = read_ws_control_frame_inner(&mut clone, Some(frame_deadline), |dl| {
        let rem = dl.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "websocket client frame read deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(rem))
    });
    let _ = stream.set_read_timeout(Some(idle_timeout));
    res
}

fn read_exact_with_deadline<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Option<Instant>,
    before_read: &mut impl FnMut(Instant) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if let Some(dl) = deadline {
            before_read(dl)?;
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-websocket frame",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_ws_control_frame_inner<R: Read>(
    reader: &mut R,
    frame_timeout: Option<std::time::Duration>,
    mut before_read: impl FnMut(Instant) -> std::io::Result<()>,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    loop {
        match reader.read(&mut hdr[0..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let deadline = frame_timeout.map(|d| Instant::now() + d);
    if let Err(e) = read_exact_with_deadline(reader, &mut hdr[1..2], deadline, &mut before_read) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("incomplete websocket frame header: {e}"),
        ));
    }
    let fin = (hdr[0] & 0x80) != 0;
    let rsv = hdr[0] & 0x70;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    if rsv != 0 || !masked || (opcode >= 0x8 && !fin) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid RFC 6455 client websocket frame flags",
        ));
    }
    let mut len = (hdr[1] & 0x7F) as u64;
    if len == 126 {
        let mut ext = [0u8; 2];
        read_exact_with_deadline(reader, &mut ext, deadline, &mut before_read).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("ws ext16: {e}"))
        })?;
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        read_exact_with_deadline(reader, &mut ext, deadline, &mut before_read).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("ws ext64: {e}"))
        })?;
        len = u64::from_be_bytes(ext);
    }
    // RFC 6455 §5.5: all control frames (opcode >= 0x8) MUST have a payload <= 125 bytes.
    let max_len = if opcode >= 0x8 {
        MAX_WS_CONTROL_PAYLOAD
    } else {
        96 * 1024
    };
    if len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket client frame too large",
        ));
    }
    let mut mask_key = [0u8; 4];
    if masked {
        read_exact_with_deadline(reader, &mut mask_key, deadline, &mut before_read).map_err(
            |e| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("ws mask: {e}")),
        )?;
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        read_exact_with_deadline(reader, &mut payload, deadline, &mut before_read).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("ws payload: {e}"),
            )
        })?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask_key[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

/// Compute RFC 6455 `Sec-WebSocket-Accept = base64(SHA-1(key + GUID))`.
pub(super) fn compute_ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + 36);
    input.extend_from_slice(key.trim().as_bytes());
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_digest(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Minimal pure-Rust RFC 3174 SHA-1 implementation (used exclusively for RFC 6455 WebSocket handshake).
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = msg.as_chunks::<64>();
    for chunk in blocks {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Cryptographically secure random lowercase hex string of `num_bytes * 2` characters.
pub fn generate_random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if getrandom::getrandom(&mut buf).is_err() {
        // Extremely unlikely fallback using monotonic time + process ID
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ (std::process::id() as u128);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((seed >> ((i % 16) * 8)) & 0xFF) as u8;
        }
    }
    let mut s = String::with_capacity(num_bytes * 2);
    for b in buf {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Constant-time string equality check for auth tokens.
pub(super) fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    let max_len = ab.len().max(bb.len());
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}
