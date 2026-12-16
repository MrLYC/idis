//! Property tests for pure, safety-critical logic: wire parsing, ABR math, port-range validation.
use idis::abr::{tier_spec, AbrTargets};
use idis::protocol::keyed_archive::unarchive;
use idis::protocol::messages::{decode_input_event, MessagePacket};
use idis::protocol::video::{build_video_packet, parse_video_header};
use idis::user_config::{
    auth_fail_backoff_secs, normalize_dynamic_port_range, parse_dynamic_port_range, MAX_AUTH_BAN_SECS,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn pbkdf2_never_panics(pw in proptest::collection::vec(any::<u8>(), 0..100),
        salt in proptest::collection::vec(any::<u8>(), 0..40), iters in 0u32..8) {
        let _ = idis::util::pbkdf2_hmac_sha256(&pw, &salt, iters);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn video_header_roundtrip(w in any::<u32>(), h in any::<u32>(), bpr in any::<u32>(),
        comp in any::<u8>(), ver in 0u32..8, payload in proptest::collection::vec(any::<u8>(), 0..256)) {
        let pkt = build_video_packet(w, h, bpr, comp, ver, &payload);
        let p = parse_video_header(&pkt).expect("self-built packet must parse");
        prop_assert_eq!((p.width, p.height, p.compression), (w, h, comp));
        prop_assert_eq!(p.bytes_per_row, if ver >= 5 { Some(bpr) } else { None });
        prop_assert_eq!(&pkt[p.payload_offset..], &payload[..]);
    }

    #[test]
    fn video_header_never_panics_and_offset_in_bounds(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Some(p) = parse_video_header(&bytes) {
            prop_assert!(p.payload_offset <= bytes.len());
            prop_assert!(p.header_len >= 13);
        }
    }

    #[test]
    fn unarchive_and_message_decode_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = unarchive(&bytes);
        let _ = MessagePacket::decode(&bytes);
        let _ = decode_input_event(&bytes);
    }

    #[test]
    fn abr_targets_bounded_for_sane_inputs(tier in any::<u8>(), fps in 0u32..100_000, br in 0u32..100_000, edge in 0u32..100_000) {
        let t = AbrTargets::compute(tier, fps, br, edge);
        prop_assert!((5..=120).contains(&t.fps));
        prop_assert!((2..=60).contains(&t.bitrate_mbps));
        prop_assert!(t.max_pixel_edge >= 640 && t.max_pixel_edge.is_multiple_of(2));
        prop_assert!(t.max_pixel_edge <= (edge.max(640) & !1));
        prop_assert_eq!(t.tier, tier_spec(tier).tier);
    }

    /// Extreme inputs (e.g. hostile/garbled config) must not panic (debug) or wrap (release).
    #[test]
    fn abr_targets_extreme_inputs_do_not_panic(tier in any::<u8>(), fps in any::<u32>(), br in any::<u32>(), edge in any::<u32>()) {
        let t = AbrTargets::compute(tier, fps, br, edge);
        prop_assert!((2..=60).contains(&t.bitrate_mbps));
        prop_assert!((5..=120).contains(&t.fps));
    }

    #[test]
    fn port_range_accepts_iff_valid(min in any::<u16>(), max in any::<u16>()) {
        let ok = min >= 1024 && max >= min && (max as u32 - min as u32 + 1) >= 3;
        prop_assert_eq!(normalize_dynamic_port_range(min, max).is_ok(), ok);
        if ok {
            prop_assert_eq!(parse_dynamic_port_range(&format!("{min}-{max}")).unwrap(), (min, max));
        }
    }

    #[test]
    fn port_range_parse_never_panics(s in ".{0,24}") {
        let _ = parse_dynamic_port_range(&s);
    }

    #[test]
    fn auth_fail_backoff_bounded_and_monotonic(cooldown in any::<u64>(), max_attempts in any::<u64>(), strike in any::<u32>()) {
        let ban = auth_fail_backoff_secs(cooldown, max_attempts, strike);
        prop_assert!((1..=MAX_AUTH_BAN_SECS).contains(&ban));
        let next = auth_fail_backoff_secs(cooldown, max_attempts, strike.saturating_add(1));
        prop_assert!(next >= ban && next <= MAX_AUTH_BAN_SECS);
        let base = cooldown.max(1).saturating_mul(max_attempts.max(1));
        if strike <= 1 {
            prop_assert_eq!(ban, base.min(MAX_AUTH_BAN_SECS));
        } else if ban < MAX_AUTH_BAN_SECS {
            prop_assert_eq!(next, ((u128::from(base)).saturating_mul(1u128 << (strike.min(64) - 1)).min(u128::from(MAX_AUTH_BAN_SECS))) as u64);
        }
    }
}
