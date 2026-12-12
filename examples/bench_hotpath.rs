//! Zero-dependency hot-path micro-benchmark for verifying `opt-level = "z"` vs `3`
//! throughput on video framing (`fmp4::WebFmp4Muxer::mux_frame_ws`), SHA-256 / HMAC-SHA256,
//! and causal diagnostics analysis.
//!
//! Run with:
//!   cargo run --release --locked --example bench_hotpath

use idis::fmp4::Fmp4Muxer;
use idis::platform::mock::SYNTHETIC_H264_ANNEX_B;
use idis::util::{hmac_sha256, sha256};
use std::hint::black_box;
use std::time::Instant;

fn run_bench<F: FnMut() -> usize>(name: &str, iters: usize, mut f: F) {
    // Warmup
    for _ in 0..(iters / 10).max(10) {
        black_box(f());
    }
    let start = Instant::now();
    let mut total_bytes = 0usize;
    for _ in 0..iters {
        total_bytes = total_bytes.wrapping_add(black_box(f()));
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_secs_f64() * 1e9 / iters as f64;
    let ops_per_sec = iters as f64 / elapsed.as_secs_f64();
    let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "{name:<36} {:>9.1} ns/op | {:>10.0} ops/s | {:>7.1} MiB/s",
        ns_per_op, ops_per_sec, mb_per_sec
    );
}

fn main() {
    println!("idis hot-path micro-benchmarks (synthetic 1080p60-scale payloads)");
    println!("{:-<84}", "");

    // Realistic ~48 KiB H.264 Annex-B keyframe payload (synthetic SPS/PPS/IDR + padded slice)
    let mut big_idr = SYNTHETIC_H264_ANNEX_B.to_vec();
    big_idr.resize(48 * 1024, 0x5A);

    let mut muxer_small = Fmp4Muxer::new(60);
    run_bench("fmp4::mux_frame_ws (synthetic IDR)", 50_000, || {
        let out = muxer_small
            .mux_frame_ws(1920, 1080, SYNTHETIC_H264_ANNEX_B)
            .expect("mux_frame_ws");
        out.media_ws_frame.len()
    });

    let mut muxer_big = Fmp4Muxer::new(60);
    run_bench("fmp4::mux_frame_ws (48 KiB frame)", 20_000, || {
        let out = muxer_big
            .mux_frame_ws(1920, 1080, &big_idr)
            .expect("mux_frame_ws 48k");
        out.media_ws_frame.len()
    });

    let sha_buf = vec![0xABu8; 64 * 1024];
    run_bench("util::sha256 (64 KiB block)", 5_000, || {
        let d = sha256(&sha_buf);
        black_box(d[0] as usize) + sha_buf.len()
    });

    let key = [0x42u8; 32];
    let cookie_payload = b"v1.0123456789abcdef0123456789abcdef.1750000000.1752592000";
    run_bench("util::hmac_sha256 (admin cookie)", 100_000, || {
        let d = hmac_sha256(&key, cookie_payload);
        black_box(d[0] as usize) + cookie_payload.len()
    });
}
