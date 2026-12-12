//! Runtime debug toggle (`--debug` / `POST /api/admin/debug`), in-memory structured trace ring,
//! and privacy-sanitizing helpers for logs and exported diagnostic bundles.
//!
//! Records a bounded 200-entry sanitized timeline in memory (zero disk writes) and provides
//! PII/network redaction utilities shared by Web logs and `/api/admin/debug/bundle`.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECENT_EVENTS: usize = 200;

type LogLevelToggler = Arc<dyn Fn(bool) + Send + Sync>;

static DEBUG_LOG_ENABLED: AtomicBool = AtomicBool::new(false);
static LOG_LEVEL_TOGGLER: OnceLock<LogLevelToggler> = OnceLock::new();
static RECENT_EVENTS: OnceLock<Mutex<VecDeque<Value>>> = OnceLock::new();

fn recent_events_buf() -> &'static Mutex<VecDeque<Value>> {
    RECENT_EVENTS.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)))
}

/// Register the live `tracing_subscriber::reload` callback so Web Admin can hot-toggle DEBUG logs.
pub fn register_log_level_toggler(cb: Arc<dyn Fn(bool) + Send + Sync>) {
    let _ = LOG_LEVEL_TOGGLER.set(cb);
}

/// Enable or disable debug-level tracing for structured diagnostic events (`--debug`).
pub fn set_debug_logging(enabled: bool) {
    DEBUG_LOG_ENABLED.store(enabled, Ordering::Release);
}

/// Hot-toggle runtime debug mode (updates tracing `reload::Layer` filters + structured tracing).
pub fn set_runtime_debug_enabled(enabled: bool) {
    DEBUG_LOG_ENABLED.store(enabled, Ordering::Release);
    if let Some(cb) = LOG_LEVEL_TOGGLER.get() {
        cb(enabled);
    }
    if enabled {
        crate::platform::enable_platform_diagnostics();
    }
}

/// Return a snapshot of up to the 200 most recent sanitized in-memory structured trace events.
pub fn recent_events() -> Vec<Value> {
    recent_events_buf()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

/// Returns `true` if runtime DEBUG logging is enabled (`--debug` or `POST /api/admin/debug`).
pub fn is_debug_logging_enabled() -> bool {
    DEBUG_LOG_ENABLED.load(Ordering::Acquire)
}

pub fn is_enabled() -> bool {
    DEBUG_LOG_ENABLED.load(Ordering::Acquire)
}

/// Record a structured debug event:
/// - Appends sanitized event to the 200-entry in-memory ring buffer (always available for `/api/admin/debug/bundle`).
/// - Emits a standard `tracing::debug!` log entry when `--debug` or runtime debug is active.
pub fn record(category: &str, event: &str, data: Value) {
    let clean_data = sanitize_json_value(data);
    if category != "log" {
        let ts_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Ok(mut buf) = recent_events_buf().lock() {
            if buf.len() >= MAX_RECENT_EVENTS {
                buf.pop_front();
            }
            buf.push_back(json!({
                "ts_unix_ms": ts_unix_ms,
                "cat": category,
                "event": event,
                "data": clean_data,
            }));
        }
    }
    if category != "log" && DEBUG_LOG_ENABLED.load(Ordering::Acquire) {
        tracing::debug!(target: "idis::debug", "[{category}] {event}: {clean_data}");
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "token"
            | "cookie"
            | "set-cookie"
            | "authorization"
            | "password"
            | "secret"
            | "uid"
            | "fingerprint"
            | "mac"
            | "peer_mac"
            | "name"
            | "screen_label"
            | "session_id"
            | "idis_admin"
            | "idis_view"
            | "idis_vid"
            | "idis_preview"
            | "idisplay_admin"
            | "idisplay_view"
            | "idisplay_vid"
    ) || k.ends_with("_token")
        || k.ends_with("token")
        || k.ends_with("_secret")
        || k.ends_with("_password")
}

fn sanitize_json_with_parent(val: Value, parent_key: Option<&str>, redact_network: bool) -> Value {
    let in_preset_list = matches!(parent_key, Some("presets" | "builtin_presets"));
    match val {
        Value::String(s) => {
            let s1 = sanitize_log_message(&s);
            Value::String(if redact_network {
                redact_bundle_network_text(&s1)
            } else {
                s1
            })
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|item| sanitize_json_with_parent(item, parent_key, redact_network))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_k = sanitize_log_message(&k);
                let preserve_preset_name =
                    in_preset_list && clean_k.eq_ignore_ascii_case("name");
                let clean_v = if redact_network && is_bundle_network_key(&clean_k) {
                    Value::String("<redacted>".to_string())
                } else if is_sensitive_json_key(&clean_k) && !preserve_preset_name {
                    match v {
                        Value::Bool(_) | Value::Null => v,
                        _ => Value::String("<redacted>".to_string()),
                    }
                } else {
                    sanitize_json_with_parent(v, Some(clean_k.as_str()), redact_network)
                };
                out.insert(clean_k, clean_v);
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Recursively sanitize all keys and strings in a JSON payload (redacting sensitive key values,
/// tokens, cookies, paths, MACs, and stripping control/ANSI escape characters).
pub fn sanitize_json_value(val: Value) -> Value {
    sanitize_json_with_parent(val, None, false)
}

/// Redact PII (MAC addresses, UIDs, device names, tokens, Unix & Windows home usernames)
/// from raw tracing strings before displaying them in Web logs or exporting diagnostic bundles.
pub fn sanitize_log_message(input: &str) -> String {
    if input.contains("Generated random Web Admin token") {
        return "Generated random Web Admin token: <redacted>".to_string();
    }

    // 1) Redact Unix (`/Users/<user>`, `/home/<user>`) and Windows (`\Users\<user>`) home paths
    //    using earliest-match order and bounded username spans (never truncating past whitespace).
    let mut path_redacted = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let lower = rest.to_ascii_lowercase();
        let candidates = [
            lower.find("/users/").map(|i| (i, 7usize, '/')),
            lower.find("/home/").map(|i| (i, 6usize, '/')),
            lower.find("\\users\\").map(|i| (i, 7usize, '\\')),
        ];
        let Some((idx, plen, sep)) = candidates.into_iter().flatten().min_by_key(|c| c.0) else {
            path_redacted.push_str(rest);
            break;
        };
        // Strip preceding drive letter like `C:` for `\Users\`
        let keep_end = if sep == '\\'
            && idx >= 2
            && rest.as_bytes()[idx - 1] == b':'
            && rest.as_bytes()[idx - 2].is_ascii_alphabetic()
        {
            idx - 2
        } else {
            idx
        };
        path_redacted.push_str(&rest[..keep_end]);
        path_redacted.push('~');
        let after_prefix = &rest[idx + plen..];
        // On Windows (`\Users\John Doe\...`), usernames may contain spaces, so stop at path
        // separators or quotes first rather than splitting mid-username at whitespace.
        let user_end = if sep == '\\' {
            after_prefix
                .find(['\\', '/', '"', '\'', ')', ','])
                .unwrap_or_else(|| {
                    after_prefix
                        .find(|c: char| c.is_whitespace())
                        .unwrap_or(after_prefix.len())
                })
        } else {
            after_prefix
                .find(|c: char| {
                    c == '/' || c == '\\' || c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ',')
                })
                .unwrap_or(after_prefix.len())
        };
        rest = &after_prefix[user_end..];
    }

    // 2) Case-insensitive, quote-aware redaction of `uid=`, `mac=`, `name=`, `token=` fields.
    let bytes = path_redacted.as_bytes();
    let lower_bytes = path_redacted.to_ascii_lowercase();
    let lb = lower_bytes.as_bytes();
    let mut kv_redacted = String::with_capacity(path_redacted.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let at_boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
        let matched_key = if at_boundary {
            if lb[i..].starts_with(b"uid=") {
                Some(("uid=", 4usize))
            } else if lb[i..].starts_with(b"mac=") {
                Some(("mac=", 4usize))
            } else if lb[i..].starts_with(b"fp=") {
                Some(("fp=", 3usize))
            } else if lb[i..].starts_with(b"fingerprint=") {
                Some(("fingerprint=", 12usize))
            } else if lb[i..].starts_with(b"name=") {
                Some(("name=", 5usize))
            } else if lb[i..].starts_with(b"view_token=") {
                Some(("view_token=", 11usize))
            } else if lb[i..].starts_with(b"admin_token=") {
                Some(("admin_token=", 12usize))
            } else if lb[i..].starts_with(b"idis_admin=") {
                Some(("idis_admin=", 11usize))
            } else if lb[i..].starts_with(b"idis_view=") {
                Some(("idis_view=", 10usize))
            } else if lb[i..].starts_with(b"idis_vid=") {
                Some(("idis_vid=", 9usize))
            } else if lb[i..].starts_with(b"idis_preview=") {
                Some(("idis_preview=", 13usize))
            } else if lb[i..].starts_with(b"idisplay_admin=") {
                Some(("idisplay_admin=", 15usize))
            } else if lb[i..].starts_with(b"idisplay_view=") {
                Some(("idisplay_view=", 14usize))
            } else if lb[i..].starts_with(b"idisplay_vid=") {
                Some(("idisplay_vid=", 13usize))
            } else if lb[i..].starts_with(b"cookie=") {
                Some(("cookie=", 7usize))
            } else if lb[i..].starts_with(b"ticket=") {
                Some(("ticket=", 7usize))
            } else if lb[i..].starts_with(b"token=") {
                Some(("token=", 6usize))
            } else if lb[i..].starts_with(b"password=") {
                Some(("password=", 9usize))
            } else if lb[i..].starts_with(b"secret=") {
                Some(("secret=", 7usize))
            } else if lb[i..].starts_with(b"authorization=") {
                Some(("authorization=", 14usize))
            } else if lb[i..].starts_with(b"bearer ") {
                Some(("bearer ", 7usize))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((key, klen)) = matched_key {
            let val_start = i + klen;
            let (val_end, keep_as_is) = if val_start < bytes.len() && bytes[val_start] == b'"' {
                // Quoted string value: consume until matching unescaped quote
                let mut j = val_start + 1;
                while j < bytes.len() {
                    if bytes[j] == b'\\' && j + 1 < bytes.len() && bytes[j + 1].is_ascii() {
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                (j, false)
            } else {
                let mut j = val_start;
                while j < bytes.len()
                    && !bytes[j].is_ascii_whitespace()
                    && !matches!(bytes[j], b',' | b')' | b']' | b'&' | b';')
                {
                    j += 1;
                }
                let val = &path_redacted[val_start..j];
                let benign = val.is_empty()
                    || val == "<none>"
                    || val == "<unknown>"
                    || val == "<unavailable>"
                    || (key.ends_with("token=") && matches!(val, "true" | "false" | "none"));
                (j, benign)
            };
            if keep_as_is {
                kv_redacted.push_str(&path_redacted[i..val_end]);
            } else {
                kv_redacted.push_str(&path_redacted[i..val_start]);
                kv_redacted.push_str("<redacted>");
            }
            i = val_end;
        } else {
            let ch = path_redacted[i..].chars().next().unwrap();
            kv_redacted.push(ch);
            i += ch.len_utf8();
        }
    }

    // 3) Scan for remaining bare colon/hyphen-separated MAC addresses and `fp:<hex>` fingerprints,
    //    and strip ANSI/control chars.
    let mac_redacted = redact_bare_colon_macs(&kv_redacted);
    let fp_redacted = redact_bare_fp_tokens(&mac_redacted);
    fp_redacted
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect()
}

fn redact_bare_fp_tokens(s: &str) -> String {
    let b = s.as_bytes();
    let lower = s.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < b.len() {
        let prev_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if prev_ok && lb[i..].starts_with(b"fp:") {
            let mut j = i + 3;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - (i + 3) >= 12 {
                out.push_str("fp:<redacted>");
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_bare_colon_macs(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < b.len() {
        let prev_ok = i == 0 || !b[i - 1].is_ascii_hexdigit();
        if prev_ok && i + 11 <= b.len() && b[i].is_ascii_hexdigit() {
            // Match 6 hex octets (1-2 hex digits each) separated by uniform ':' or '-'
            let mut sep: Option<u8> = None;
            let mut pos = i;
            let mut octets = 0usize;
            let mut valid = true;
            while octets < 6 && pos < b.len() {
                let start = pos;
                while pos < b.len() && pos - start < 2 && b[pos].is_ascii_hexdigit() {
                    pos += 1;
                }
                if pos == start {
                    valid = false;
                    break;
                }
                octets += 1;
                if octets < 6 {
                    if pos >= b.len() {
                        valid = false;
                        break;
                    }
                    let ch = b[pos];
                    if ch != b':' && ch != b'-' {
                        valid = false;
                        break;
                    }
                    if let Some(expected) = sep {
                        if ch != expected {
                            valid = false;
                            break;
                        }
                    } else {
                        sep = Some(ch);
                    }
                    pos += 1;
                }
            }
            if valid && octets == 6 {
                let next_ok = pos == b.len() || (!b[pos].is_ascii_hexdigit() && Some(b[pos]) != sep);
                if next_ok {
                    if let Ok(cand) = std::str::from_utf8(&b[i..pos]) {
                        let sep_ch = sep.unwrap_or(b':') as char;
                        let parts: Vec<&str> = cand.split(sep_ch).collect();
                        if parts.len() == 6
                            && parts
                                .iter()
                                .all(|p| !p.is_empty() && p.len() <= 2 && u8::from_str_radix(p, 16).is_ok())
                        {
                            out.push_str("<mac>");
                            i = pos;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Redact IPv4 addresses and Bonjour hostnames in exported diagnostic bundle text so
/// shared bug reports do not leak LAN/Tailscale/Docker IPs or `COMPUTERNAME`.
pub fn redact_bundle_network_text(input: &str) -> String {
    // 1) Redact Bonjour `as "<hostname>"`
    let mut host_clean = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("as \"") {
        host_clean.push_str(&rest[..pos + 4]);
        let after = &rest[pos + 4..];
        if let Some(end_q) = after.find('"') {
            host_clean.push_str("<host>\"");
            rest = &after[end_q + 1..];
        } else {
            host_clean.push_str(after);
            rest = "";
            break;
        }
    }
    host_clean.push_str(rest);

    // 2) Redact IPv4 literals (keep 0.0.0.0 and 127.0.0.1 intact for diagnostic clarity)
    let bytes = host_clean.as_bytes();
    let mut out = String::with_capacity(host_clean.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.');
        if prev_ok && bytes[i].is_ascii_digit() {
            let mut j = i;
            let mut dots = 0u8;
            let mut ok = true;
            let mut octets = [0u16; 4];
            let mut part_len = 0u8;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                if bytes[j] == b'.' {
                    if part_len == 0 || dots >= 3 {
                        ok = false;
                        break;
                    }
                    dots += 1;
                    part_len = 0;
                } else {
                    if part_len >= 3 {
                        ok = false;
                        break;
                    }
                    octets[dots as usize] = octets[dots as usize] * 10 + (bytes[j] - b'0') as u16;
                    if octets[dots as usize] > 255 {
                        ok = false;
                        break;
                    }
                    part_len += 1;
                }
                j += 1;
            }
            let next_ok = j >= bytes.len() || (!bytes[j].is_ascii_alphanumeric() && bytes[j] != b'.');
            if ok && dots == 3 && part_len > 0 && next_ok {
                let candidate = &host_clean[i..j];
                if candidate == "0.0.0.0" || candidate == "127.0.0.1" {
                    out.push_str(candidate);
                } else {
                    out.push_str("<ip>");
                }
                i = j;
                continue;
            }
        }
        let ch = host_clean[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    redact_ipv6_literals(&out)
}

fn redact_ipv6_literals(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let prev_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b':');
            if prev_ok {
                let mut j = i;
                let mut colons = 0usize;
                while j < bytes.len() && (bytes[j].is_ascii_hexdigit() || bytes[j] == b':') {
                    if bytes[j] == b':' {
                        colons += 1;
                    }
                    j += 1;
                }
                if colons >= 2 && j - i >= 3 {
                    let cand = &s[i..j];
                    if cand == "::1" || cand == "::" {
                        out.push_str(cand);
                        i = j;
                        continue;
                    }
                    if cand.parse::<std::net::Ipv6Addr>().is_ok() {
                        out.push_str("<ipv6>");
                        i = j;
                        continue;
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_bundle_network_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "key"
            | "peer"
            | "addr"
            | "host_name"
            | "lan_ips"
            | "primary_ip"
            | "web_bind"
            | "web_admin_urls"
            | "web_viewer_urls"
            | "web_viewer_token_urls"
            | "wifi_endpoints"
    )
}

/// Sanitize a JSON diagnostic bundle for safe external sharing (removes PII, tokens, cookies,
/// home usernames, raw LAN/VPN IPv4 addresses, and Bonjour hostnames) in a single pass.
pub fn sanitize_bundle_json(val: Value) -> Value {
    sanitize_json_with_parent(val, None, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_recent_events_and_sanitizes_pii() {
        record("test", "hello", json!({"n": 42, "token": "secret-tok"}));
        let events = recent_events();
        let last = events
            .iter()
            .rev()
            .find(|e| e["cat"] == "test" && e["event"] == "hello")
            .expect("recorded test event should be present in recent_events");
        assert_eq!(last["data"]["n"], 42);
        assert_eq!(last["data"]["token"], "<redacted>");

        let sanitized = sanitize_log_message(
            r#"Handshake from /home/bob/x and C:\Users\Alice\idis (name="My Tablet", uid="0000 0001", fp=fp:11223344556677889900aabb, fingerprint=fp:aabbccddeeff001122334455, idis_vid=deadbeef01234567, peer=aa:bb:cc:dd:ee:ff) /view?token=secret123 view_token=false"#,
        );
        assert!(!sanitized.contains("bob"));
        assert!(!sanitized.contains("Alice"));
        assert!(!sanitized.contains("My Tablet"));
        assert!(!sanitized.contains("0000 0001"));
        assert!(!sanitized.contains("11223344556677889900aabb"));
        assert!(!sanitized.contains("aabbccddeeff001122334455"));
        assert!(!sanitized.contains("deadbeef01234567"));
        assert!(!sanitized.contains("aa:bb:cc:dd:ee:ff"));
        assert!(!sanitized.contains("secret123"));
        assert!(sanitized.contains("~/x"));
        assert!(sanitized.contains("~\\idis"));
        assert!(sanitized.contains("view_token=false"));

        // Windows usernames with spaces & idis_preview cookie redaction
        let win_space = sanitize_log_message(
            r#"Config C:\Users\John Doe\.config\idis.yaml cookie idis_preview=abcdef0123456789"#,
        );
        assert!(!win_space.contains("John"));
        assert!(!win_space.contains("Doe"));
        assert!(!win_space.contains("abcdef0123456789"));
        assert!(win_space.contains("~\\.config\\idis.yaml"));

        // Exported diagnostic bundle must redact LAN/VPN IPs and Bonjour hostnames while keeping 0.0.0.0/127.0.0.1
        let bundle = sanitize_bundle_json(json!({
            "sessions": [{"key": "10.0.0.10", "name": "My iPad"}],
            "recent_logs": [
                "Web Admin Console listening on http://100.64.0.10:8787/",
                "Bonjour: _MSM_Video_Control_Service._tcp. as \"EXAMPLE-HOST\" on 0.0.0.0:51848"
            ],
            "lan_ips": ["10.0.0.20", "172.16.0.1"]
        }));
        let bstr = bundle.to_string();
        assert!(!bstr.contains("10.0.0.10"));
        assert!(!bstr.contains("100.64.0.10"));
        assert!(!bstr.contains("172.16.0.1"));
        assert!(!bstr.contains("EXAMPLE-HOST"));
        assert!(bstr.contains("0.0.0.0:51848"));
        assert!(bstr.contains("<ip>:8787"));
        assert!(bstr.contains("as \\\"<host>\\\""));

        // Regression test: multi-byte UTF-8 (Chinese device names & emojis) must never panic in MAC scanner
        let cjk = sanitize_log_message(
            r#"[198.51.100.77] Handshake from name="测试设备" (uid="00000000-0001", mac=<none>, 🎉) aa:bb:cc:dd:ee:ff"#,
        );
        assert!(!cjk.contains("测试设备"));
        assert!(!cjk.contains("00000000-0001"));
        assert!(!cjk.contains("aa:bb:cc:dd:ee:ff"));
        assert!(cjk.contains("<mac>"));
        assert!(cjk.contains("🎉"));

        // Preset profile names are preserved consistently with `active_preset`, while client
        // device names inside `sessions` and `trusted_devices` remain redacted.
        let bundle = sanitize_json_value(json!({
            "active_preset": "iPad Air WIFI",
            "presets": [{ "name": "iPad Air WIFI" }],
            "trusted_devices": [{ "name": "Alice's iPad", "mac": "aa:bb:cc:dd:ee:ff" }],
            "sessions": [{ "name": "Alice's iPad" }],
        }));
        assert_eq!(bundle["active_preset"], "iPad Air WIFI");
        assert_eq!(bundle["presets"][0]["name"], "iPad Air WIFI");
        assert_eq!(bundle["trusted_devices"][0]["name"], "<redacted>");
        assert_eq!(bundle["trusted_devices"][0]["mac"], "<redacted>");
        assert_eq!(bundle["sessions"][0]["name"], "<redacted>");

        // Regression test: password=/secret=/authorization=/Bearer tokens must be redacted
        let creds = sanitize_log_message(
            "login failed password=supersecret secret=xyz123 authorization=BasicAAA Bearer eyJhbGciOi",
        );
        assert!(!creds.contains("supersecret"));
        assert!(!creds.contains("xyz123"));
        assert!(!creds.contains("BasicAAA"));
        assert!(!creds.contains("eyJhbGciOi"));
    }
}
