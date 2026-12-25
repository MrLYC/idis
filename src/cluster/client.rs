//! Minimal direct HTTP/HTTPS JSON client for peer-to-peer cluster RPC (bypasses system proxy).

use super::{sign_peer_rpc, unix_now};
use crate::user_config::PairedPeerConfig;
use crate::util::generate_random_hex;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
struct PeerNoCertVerify;

impl rustls::client::danger::ServerCertVerifier for PeerNoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn parse_endpoint(raw: &str) -> Result<(bool, String, u16)> {
    let s = raw.trim().trim_end_matches('/');
    let (https, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(anyhow!("无效的节点地址（需以 http:// 或 https:// 开头）: {s}"));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let default_port = if https { 443 } else { 80 };
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (host, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| anyhow!("无效的 IPv6 地址: {authority}"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().context("端口无效")?
        } else {
            default_port
        };
        Ok((https, host.to_string(), port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().context("端口无效")?;
        Ok((https, h.to_string(), port))
    } else {
        Ok((https, authority.to_string(), default_port))
    }
}

fn build_peer_tls_config(allow_insecure: bool) -> Result<Arc<rustls::ClientConfig>> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow!("TLS 初始化失败: {e}"))?;
    if allow_insecure {
        return Ok(Arc::new(
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PeerNoCertVerify))
                .with_no_client_auth(),
        ));
    }
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    for candidate in [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ] {
        if let Ok(iter) = rustls::pki_types::CertificateDer::pem_file_iter(candidate) {
            for cert in iter.flatten() {
                let _ = roots.add(cert);
            }
        }
    }
    Ok(Arc::new(
        builder.with_root_certificates(roots).with_no_client_auth(),
    ))
}

fn parse_http_json_response(raw: &[u8]) -> Result<(u16, Value)> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("节点响应缺少 HTTP 头部"))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_bytes = &raw[sep + 4..];
    let val = if body_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body_bytes).unwrap_or_else(|_| {
            json!({ "raw": String::from_utf8_lossy(body_bytes).trim().to_string() })
        })
    };
    Ok((status, val))
}

pub fn post_peer_json(
    endpoint: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body_bytes: &[u8],
    allow_insecure_tls: bool,
) -> Result<(u16, Value)> {
    let (https, host, port) = parse_endpoint(endpoint)?;
    let addrs = format!("{host}:{port}")
        .to_socket_addrs()
        .with_context(|| format!("无法解析节点地址 {host}:{port}"))?;
    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(2500)) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        anyhow!(
            "连接节点 {endpoint} 失败: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )
    })?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(4)));
    let host_hdr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = Vec::with_capacity(256 + body_bytes.len());
    write!(
        &mut req,
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_bytes.len()
    )?;
    for (k, v) in extra_headers {
        write!(&mut req, "{k}: {v}\r\n")?;
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body_bytes);

    let mut resp = Vec::new();
    if https {
        let tls_cfg = build_peer_tls_config(allow_insecure_tls)?;
        let sname = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("无效 TLS 主机名: {host}"))?;
        let conn = rustls::ClientConnection::new(tls_cfg, sname)?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        s.write_all(&req)?;
        s.flush().ok();
        let _ = Read::by_ref(&mut s).take(256 * 1024).read_to_end(&mut resp);
    } else {
        let mut s = tcp;
        s.write_all(&req)?;
        s.flush().ok();
        let _ = Read::by_ref(&mut s).take(256 * 1024).read_to_end(&mut resp);
    }
    parse_http_json_response(&resp)
}

pub fn call_peer_rpc(
    peer: &PairedPeerConfig,
    local_node_id: &str,
    method: &str,
    params: Value,
    allow_insecure_tls: bool,
) -> Result<Value> {
    if peer.endpoints.is_empty() {
        return Err(anyhow!("节点 {} 没有可用地址", peer.name));
    }
    let body = serde_json::to_vec(&json!({
        "method": method,
        "params": params,
    }))?;
    let ts = unix_now();
    let ts_str = ts.to_string();
    let nonce = generate_random_hex(12);
    let sig = sign_peer_rpc(&peer.peer_key, local_node_id, ts, &nonce, &body);
    let headers = [
        ("X-Idis-Node", local_node_id),
        ("X-Idis-Ts", ts_str.as_str()),
        ("X-Idis-Nonce", nonce.as_str()),
        ("X-Idis-Sig", sig.as_str()),
    ];
    let mut last_err = None;
    for ep in &peer.endpoints {
        match post_peer_json(ep, "/api/peer/rpc", &headers, &body, allow_insecure_tls) {
            Ok((200, val)) => return Ok(val),
            Ok((status, val)) => {
                let msg = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("rpc error");
                last_err = Some(anyhow!("{ep} 返回 HTTP {status}: {msg}"));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("节点 {} RPC 调用失败", peer.name)))
}
