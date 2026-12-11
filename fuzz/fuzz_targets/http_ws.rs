#![no_main]

use idis::metrics::canonical_listen_ip;
use idis::web::fuzz_hooks::{
    fuzz_verify_signed_admin_cookie, origin_matches_host, parse_http_bytes, parse_ws_client_frame,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 128 * 1024 {
        return;
    }
    if let Ok(Some((_, _, headers, _))) = parse_http_bytes(data) {
        let _ = origin_matches_host(&headers);
        if let Some(cookie) = headers.get("cookie") {
            let _ = fuzz_verify_signed_admin_cookie(cookie.as_bytes());
        }
    }
    let _ = parse_ws_client_frame(data);
    let _ = fuzz_verify_signed_admin_cookie(data);
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(ip) = s.trim().parse::<std::net::IpAddr>() {
            let _ = canonical_listen_ip(ip);
        }
    }
});
