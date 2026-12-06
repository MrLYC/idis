#![no_main]

use idis::diagnostics::{parse_macos_ips_report, parse_scrubbed_rust_backtrace};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let raw = String::from_utf8_lossy(data);
    if let Some(rec) = parse_macos_ips_report(&raw, 1_700_000_000) {
        assert!(rec.backtrace.len() <= 15);
    }
    let frames = parse_scrubbed_rust_backtrace(&raw);
    assert!(frames.len() <= 20);
});
