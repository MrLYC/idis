use super::{
    percent_encode_uri, push_evidence, scrub_text, ClientDiagnosticEvent, DiagnosticEvidence,
    DiagnosticNodeResult, DiagnosticSymptom, RuntimeDiagnosticInput, SessionTelemetryInput,
    Severity, TuningChange, TuningRecommendation, GITHUB_NEW_ISSUE_BASE, GRAPH_EDGES, GRAPH_NODES,
    MAX_ISSUE_BODY_CHARS, RECENT_WINDOW_SECS,
};
use crate::log_events::LogCode;
use crate::web::LogEntry;
use serde_json::Value;
use std::collections::HashMap;

type EvidenceMap = HashMap<&'static str, Vec<DiagnosticEvidence>>;

fn nonzero_or(val: u32, default: u32) -> u32 {
    if val > 0 {
        val
    } else {
        default
    }
}

struct TuningBaseline {
    fps: u32,
    bitrate: u32,
    hidpi: u32,
    max_edge: u32,
}

impl TuningBaseline {
    fn from_runtime(rt: &RuntimeDiagnosticInput) -> Self {
        Self {
            fps: nonzero_or(rt.cfg_fps, 30),
            bitrate: nonzero_or(rt.cfg_bitrate_mbps, 16),
            hidpi: nonzero_or(rt.cfg_hidpi, 1),
            max_edge: rt.cfg_max_pixel_edge,
        }
    }
}

struct ResolutionMetrics<'a> {
    sess: &'a SessionTelemetryInput,
    area_ratio: f64,
    nat_max_edge: u32,
    coded_max_edge: u32,
    aspect_diff: f64,
    oversampled: bool,
    aspect_bad: bool,
}

struct WifiTimeoutStats {
    total_hits: usize,
    recent_hits: usize,
    max_observed_secs: u32,
    has_legacy_untagged: bool,
}

fn snap_nice_bitrate(mbps: u32) -> u32 {
    const STEPS: &[u32] = &[2, 4, 6, 8, 10, 12, 16, 20, 24, 30, 40, 50, 60];
    *STEPS
        .iter()
        .rev()
        .find(|&&s| s <= mbps)
        .unwrap_or(&2)
}

fn snap_nice_fps(fps: u32) -> u32 {
    const STEPS: &[u32] = &[15, 20, 24, 30, 45, 60];
    *STEPS
        .iter()
        .rev()
        .find(|&&s| s <= fps)
        .unwrap_or(&15)
}

/// Compute `(total_frames, drop_ratio, drop_tier)` from session telemetry without treating
/// tiny lifetime drop ratios on long-running sessions (e.g. 148 drops / 54,000 frames = 0.27%)
/// as active congestion.
pub(super) fn compute_drop_congestion(rt: &RuntimeDiagnosticInput) -> (u64, f64, u32) {
    let total_sent: u64 = rt.ipad_sessions.iter().map(|s| s.frames_sent).sum();
    let total_frames = total_sent.saturating_add(rt.total_dropped_frames);
    let drop_ratio = if total_sent > 0 && total_frames >= 20 {
        rt.total_dropped_frames as f64 / total_frames as f64
    } else {
        0.0
    };
    let drop_tier = if total_sent > 0 {
        if drop_ratio >= 0.25 && rt.total_dropped_frames >= 10 {
            3u32
        } else if drop_ratio >= 0.12 && rt.total_dropped_frames >= 10 {
            2u32
        } else if drop_ratio >= 0.05 && rt.total_dropped_frames >= 15 {
            1u32
        } else {
            0u32
        }
    } else if rt.total_dropped_frames >= 30 {
        // Fallback when zero frames were delivered (totally stalled stream or synthetic inputs).
        1u32
    } else {
        0u32
    };
    (total_frames, drop_ratio, drop_tier)
}

fn parse_tag_u64(msg: &str, prefix: &str) -> Option<u64> {
    let idx = msg.find(prefix)?;
    let rest = &msg[idx + prefix.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

/// Parse the Wi-Fi write timeout threshold (in seconds) from an `IDIS-3107` (`WifiVideoSendFailed`)
/// log message. Returns:
/// - `Some(n)` (`n > 0`) when the message is a write-timeout disconnect with an explicit timeout
///   (`deadline exceeded (Mms)` and/or `SO_SNDTIMEO=Ns`). When both are present (e.g.
///   `deadline exceeded (8001ms, SO_SNDTIMEO=7s)` where `SO_SNDTIMEO` is set to `timeout - 1`),
///   takes the maximum so the actual configured deadline is preserved.
/// - `Some(0)` when the message is a legacy write-timeout disconnect (`Resource temporarily
///   unavailable`, `os error 35`, `os error 11`, `timed out`, `WouldBlock`, `TimedOut`) without an
///   explicit threshold tag.
/// - `None` when the message is a non-timeout disconnect (e.g. `Broken pipe`, `Connection reset`).
pub(crate) fn parse_wifi_send_timeout_evidence(msg: &str) -> Option<u32> {
    let deadline_secs = parse_tag_u64(msg, "deadline exceeded (")
        .map(|ms| ((ms.saturating_add(500)) / 1000).clamp(1, 30) as u32);
    let sndtimeo_secs = parse_tag_u64(msg, "SO_SNDTIMEO=")
        .filter(|&s| s > 0)
        .map(|s| s.clamp(1, 30) as u32);
    if let Some(max_secs) = match (deadline_secs, sndtimeo_secs) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    } {
        return Some(max_secs);
    }
    let lower = msg.to_ascii_lowercase();
    const TIMEOUT_MARKERS: &[&str] = &[
        "write timeout",
        "deadline exceeded",
        "timed out",
        "resource temporarily unavailable",
        "os error 35",
        "os error 11",
        "wouldblock",
    ];
    TIMEOUT_MARKERS
        .iter()
        .any(|m| lower.contains(m))
        .then_some(0)
}

fn compute_resolution_metrics(rt: &RuntimeDiagnosticInput) -> Option<ResolutionMetrics<'_>> {
    let sess = rt
        .ipad_sessions
        .iter()
        .filter(|s| {
            s.native_width >= 320
                && s.native_height >= 240
                && s.coded_width > 0
                && s.coded_height > 0
        })
        .max_by(|a, b| {
            let ra = (a.coded_width as f64 * a.coded_height as f64)
                / (a.native_width as f64 * a.native_height as f64).max(1.0);
            let rb = (b.coded_width as f64 * b.coded_height as f64)
                / (b.native_width as f64 * b.native_height as f64).max(1.0);
            ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
        })?;

    let nat_area = (sess.native_width as f64) * (sess.native_height as f64);
    let coded_area = (sess.coded_width as f64) * (sess.coded_height as f64);
    let area_ratio = coded_area / nat_area.max(1.0);
    let nat_max_edge = sess.native_width.max(sess.native_height);
    let coded_max_edge = sess.coded_width.max(sess.coded_height);

    let nat_aspect = sess.native_width.max(sess.native_height) as f64
        / sess.native_width.min(sess.native_height).max(1) as f64;
    let coded_aspect = sess.coded_width.max(sess.coded_height) as f64
        / sess.coded_width.min(sess.coded_height).max(1) as f64;
    let aspect_diff = ((coded_aspect / nat_aspect) - 1.0).abs();

    let oversampled = area_ratio > 1.35 || (coded_max_edge as f64) > (nat_max_edge as f64) * 1.15;
    let aspect_bad = rt.cfg_width > 0 && rt.cfg_height > 0 && aspect_diff > 0.12;

    Some(ResolutionMetrics {
        sess,
        area_ratio,
        nat_max_edge,
        coded_max_edge,
        aspect_diff,
        oversampled,
        aspect_bad,
    })
}

fn recommend_resolution_mismatch(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    cfg: &TuningBaseline,
    evidence_map: &mut EvidenceMap,
) -> Option<TuningRecommendation> {
    let m = compute_resolution_metrics(rt)?;
    if !m.oversampled && !m.aspect_bad {
        return None;
    }

    let mut changes = Vec::new();
    let mut patch = serde_json::Map::new();
    let ideal_edge = m.nat_max_edge.clamp(1024, 2560) & !1;

    if m.aspect_bad {
        patch.insert("width".into(), serde_json::json!(0));
        patch.insert("height".into(), serde_json::json!(0));
        changes.push(TuningChange {
            key: "width".into(),
            label: "iPad 逻辑分辨率".into(),
            current: format!("{}×{}", rt.cfg_width, rt.cfg_height),
            recommended: "自动匹配原设备比例 (0×0)".into(),
            reason: format!(
                "当前画面宽高比与设备原生 {}×{} 偏差 {:.0}%，易产生黑边并浪费编码像素",
                m.sess.native_width,
                m.sess.native_height,
                m.aspect_diff * 100.0
            ),
        });
    }

    if m.oversampled {
        if cfg.hidpi > 1 && (m.area_ratio >= 2.0 || symptom == DiagnosticSymptom::LagStutter) {
            patch.insert("hidpi".into(), serde_json::json!(1));
            changes.push(TuningChange {
                key: "hidpi".into(),
                label: "HiDPI 缩放倍率".into(),
                current: format!(
                    "{}x (编码 {}×{})",
                    cfg.hidpi, m.sess.coded_width, m.sess.coded_height
                ),
                recommended: "1x".into(),
                reason: format!(
                    "当前编码像素量为设备物理屏幕 ({}×{}) 的 {:.1} 倍，超出部分会被设备二次缩回，白耗编解码与带宽",
                    m.sess.native_width, m.sess.native_height, m.area_ratio
                ),
            });
        }
        if cfg.max_edge == 0 || cfg.max_edge > ideal_edge {
            patch.insert("max_pixel_edge".into(), serde_json::json!(ideal_edge));
            changes.push(TuningChange {
                key: "max_pixel_edge".into(),
                label: "最大编码边长上限".into(),
                current: if cfg.max_edge == 0 {
                    format!("无限制 (当前最长边 {}px)", m.coded_max_edge)
                } else {
                    format!("{}px", cfg.max_edge)
                },
                recommended: format!("{ideal_edge}px"),
                reason: format!(
                    "对齐设备原生最长边 ({}px)，避免高分辨率超采样拖慢编码与解码",
                    m.nat_max_edge
                ),
            });
        }
    }

    if changes.is_empty() {
        return None;
    }

    let sev = if m.area_ratio >= 2.0 || symptom == DiagnosticSymptom::LagStutter {
        Severity::Warn
    } else {
        Severity::Info
    };
    let summary_txt = format!(
        "当前编码分辨率 {}×{} 为设备原生 {}×{} 的 {:.1} 倍{}，建议收紧分辨率与像素上限",
        m.sess.coded_width,
        m.sess.coded_height,
        m.sess.native_width,
        m.sess.native_height,
        m.area_ratio,
        if m.aspect_bad { "且宽高比不匹配" } else { "" }
    );
    push_evidence(
        evidence_map,
        "virtual_display",
        DiagnosticEvidence {
            kind: "live_state",
            severity: sev,
            event_id: None,
            summary: "检测到分辨率设置超出设备物理尺寸或比例不匹配".into(),
            detail: summary_txt.clone(),
            remediation: "点击上方「一键应用建议配置」将编码像素对齐设备原生尺寸。".into(),
            source_hint: "src/diagnostics.rs".into(),
            count: 1,
        },
    );
    Some(TuningRecommendation {
        category: "resolution_mismatch".into(),
        title: "分辨率与设备尺寸优化建议".into(),
        summary: summary_txt,
        changes,
        settings_patch: Value::Object(patch),
    })
}

fn compute_effective_target_fps(
    s: &SessionTelemetryInput,
    cfg_fps: u32,
    low_power: bool,
    low_power_policy: Option<&crate::user_config::LowPowerConfig>,
) -> u32 {
    if s.target_fps > 0 {
        s.target_fps
    } else if s.unfocused_fps_halved {
        (cfg_fps / 2).max(1)
    } else if low_power {
        match low_power_policy {
            Some(p) if p.override_video => p.fps.clamp(1, cfg_fps.max(1)),
            Some(_) => cfg_fps,
            None => cfg_fps.clamp(1, 15),
        }
    } else {
        cfg_fps
    }
}

fn is_slow_decoder_session(
    s: &SessionTelemetryInput,
    cfg_fps: u32,
    low_power: bool,
    low_power_policy: Option<&crate::user_config::LowPowerConfig>,
) -> bool {
    let rtt = s.rtt_ms.unwrap_or(0);
    let effective_target_fps = compute_effective_target_fps(s, cfg_fps, low_power, low_power_policy);
    // Avoid treating normal 1-frame pipelining on a 2-slot window as saturation.
    let in_flight_saturated = if s.max_in_flight <= 2 {
        s.in_flight >= s.max_in_flight
    } else {
        s.in_flight >= s.max_in_flight.saturating_sub(1)
    };
    let meaningful_drops = s.dropped_frames >= 5
        && (s.frames_sent == 0 || s.dropped_frames.saturating_mul(100) >= s.frames_sent);
    // Compare actual_fps against effective_target_fps (accounts for low-power & unfocused halving)
    // and require real RTT buildup or meaningful drop ratio (not a handful of lifetime drops).
    let low_fps_saturated = s.actual_fps > 0.5
        && effective_target_fps >= 15
        && s.actual_fps < (effective_target_fps as f32) * 0.65
        && s.max_in_flight > 0
        && s.in_flight > 0
        && in_flight_saturated
        && (rtt >= 60 || meaningful_drops);
    let usb_high_rtt = s.transport == "usb" && rtt >= 100;
    let low_bw_high_rtt = rtt >= 130 && s.actual_bitrate_kbps > 0 && s.actual_bitrate_kbps <= 6500;
    usb_high_rtt || low_bw_high_rtt || low_fps_saturated
}

fn recommend_client_decode_slow(
    rt: &RuntimeDiagnosticInput,
    cfg: &TuningBaseline,
    evidence_map: &mut EvidenceMap,
) -> Option<TuningRecommendation> {
    let slow_sess = rt
        .ipad_sessions
        .iter()
        .find(|s| is_slow_decoder_session(s, cfg.fps, rt.low_power, rt.low_power_policy.as_ref()))?;
    let rtt = slow_sess.rtt_ms.unwrap_or(0);
    let mut changes = Vec::new();
    let mut patch = serde_json::Map::new();

    let nat_max = slow_sess.native_width.max(slow_sess.native_height);
    // Keep 2048px (1:1 Retina alignment for 2048x1536 iPads) unless decode RTT is severe (>=180ms);
    // shrinking 2048px -> 1920px saves only ~12% pixels while causing blurry non-integer scaling.
    let decode_edge = if rtt >= 180 { 1600 } else { 2048 };
    let target_edge = if nat_max > 0 {
        nat_max.min(decode_edge).max(1024) & !1
    } else {
        decode_edge
    };
    if cfg.hidpi > 1 {
        patch.insert("hidpi".into(), serde_json::json!(1));
        changes.push(TuningChange {
            key: "hidpi".into(),
            label: "HiDPI 缩放倍率".into(),
            current: format!("{}x", cfg.hidpi),
            recommended: "1x".into(),
            reason: "关闭 2× Retina 超采可立减 75% 客户端 H.264 宏块解码压力".into(),
        });
    }
    if cfg.max_edge == 0 || cfg.max_edge > target_edge {
        patch.insert("max_pixel_edge".into(), serde_json::json!(target_edge));
        changes.push(TuningChange {
            key: "max_pixel_edge".into(),
            label: "最大编码边长上限".into(),
            current: if cfg.max_edge == 0 {
                "无限制".into()
            } else {
                format!("{}px", cfg.max_edge)
            },
            recommended: format!("{target_edge}px"),
            reason: format!("限制单帧解码像素上限至 {target_edge}px，缓解客户端解码排队"),
        });
    }
    let target_fps = if rtt >= 160 { 24 } else { 30 };
    if target_fps < cfg.fps {
        patch.insert("fps".into(), serde_json::json!(target_fps));
        changes.push(TuningChange {
            key: "fps".into(),
            label: "目标帧率".into(),
            current: format!("{} fps (实测 {:.1} fps)", cfg.fps, slow_sess.actual_fps),
            recommended: format!("{target_fps} fps"),
            reason: "降低每秒解码帧数，避免旧设备或高负载场景持续积压卡顿".into(),
        });
    }
    if !rt.cfg_auto_max_in_flight {
        patch.insert("auto_max_in_flight".into(), serde_json::json!(true));
        changes.push(TuningChange {
            key: "auto_max_in_flight".into(),
            label: "在途帧流控".into(),
            current: format!("固定 {}", rt.cfg_max_in_flight),
            recommended: "自动 (Auto)".into(),
            reason: "由系统按解码 RTT 动态收紧在途帧窗口，防止画面越拖越卡".into(),
        });
    }

    if changes.is_empty() {
        return None;
    }

    let summary_txt = format!(
        "检测到客户端解码或系统整体响应偏慢（通道 {} · RTT {}ms · 实测 {:.1}fps · 在途 {}/{}），单降码率效果有限，建议同步降低解码像素与帧率",
        slow_sess.transport.to_uppercase(),
        rtt,
        slow_sess.actual_fps,
        slow_sess.in_flight,
        slow_sess.max_in_flight
    );
    let node = if slow_sess.transport == "usb" {
        "usb_transport"
    } else {
        "wifi_transport"
    };
    push_evidence(
        evidence_map,
        node,
        DiagnosticEvidence {
            kind: "live_state",
            severity: Severity::Warn,
            event_id: None,
            summary: format!("检测到客户端解码偏慢或系统整体卡顿（RTT {rtt}ms）"),
            detail: summary_txt.clone(),
            remediation: "点击上方「一键应用建议配置」降低单帧像素上限与帧率以减轻解码压力。".into(),
            source_hint: "src/diagnostics.rs".into(),
            count: 1,
        },
    );
    Some(TuningRecommendation {
        category: "client_decode_slow".into(),
        title: "客户端解码偏慢 / 整体卡顿降载建议".into(),
        summary: summary_txt,
        changes,
        settings_patch: Value::Object(patch),
    })
}

fn compute_network_congestion_tier(rt: &RuntimeDiagnosticInput) -> (f64, u32, u32) {
    let (_total_frames, drop_ratio, drop_tier) = compute_drop_congestion(rt);
    let max_wifi_rtt = rt
        .ipad_sessions
        .iter()
        .filter(|s| s.transport != "usb")
        .filter_map(|s| s.rtt_ms)
        .max()
        .unwrap_or(0);
    let rtt_tier = if max_wifi_rtt >= 220 {
        2u32
    } else if max_wifi_rtt >= 130 {
        1u32
    } else {
        0u32
    };
    let eff_tier = rt.max_abr_tier.max(drop_tier).max(rtt_tier).min(4);
    (drop_ratio, max_wifi_rtt, eff_tier)
}

fn append_severe_congestion_changes(
    cfg: &TuningBaseline,
    patch: &mut serde_json::Map<String, Value>,
    changes: &mut Vec<TuningChange>,
) {
    if cfg.hidpi > 1 {
        patch.insert("hidpi".into(), serde_json::json!(1));
        changes.push(TuningChange {
            key: "hidpi".into(),
            label: "HiDPI 缩放倍率".into(),
            current: format!("{}x", cfg.hidpi),
            recommended: "1x".into(),
            reason: "重度弱网下关闭 2× 超采可大幅减少单帧体积".into(),
        });
    }
    if cfg.max_edge == 0 || cfg.max_edge > 1600 {
        patch.insert("max_pixel_edge".into(), serde_json::json!(1600));
        changes.push(TuningChange {
            key: "max_pixel_edge".into(),
            label: "最大编码边长上限".into(),
            current: if cfg.max_edge == 0 {
                "无限制".into()
            } else {
                format!("{}px", cfg.max_edge)
            },
            recommended: "1600px".into(),
            reason: "重度拥塞时收敛分辨率上限，优先保证画面连续不卡死".into(),
        });
    }
}

fn format_network_congestion_summary(
    rt: &RuntimeDiagnosticInput,
    eff_tier: u32,
    drop_ratio: f64,
    max_wifi_rtt: u32,
) -> String {
    let tier_label = if eff_tier == rt.max_abr_tier {
        format!("ABR 档位 T{eff_tier}")
    } else {
        format!("ABR 档位 T{} · 拥塞等级 T{eff_tier}", rt.max_abr_tier)
    };
    format!(
        "检测到传输拥塞（{tier_label} · 丢帧 {} 帧{}{}），已基于当前吞吐计算安全目标参数",
        rt.total_dropped_frames,
        if drop_ratio >= 0.01 {
            format!(" / {:.1}%", drop_ratio * 100.0)
        } else {
            String::new()
        },
        if max_wifi_rtt > 0 {
            format!(" · RTT {max_wifi_rtt}ms")
        } else {
            String::new()
        }
    )
}

fn recommend_network_congestion(
    rt: &RuntimeDiagnosticInput,
    cfg: &TuningBaseline,
) -> Option<TuningRecommendation> {
    let (drop_ratio, max_wifi_rtt, eff_tier) = compute_network_congestion_tier(rt);
    if eff_tier == 0 {
        return None;
    }

    let mut changes = Vec::new();
    let mut patch = serde_json::Map::new();
    let abr_t =
        crate::abr::AbrTargets::compute(eff_tier as u8, cfg.fps, cfg.bitrate, cfg.max_edge);

    let measured_kbps = rt
        .ipad_sessions
        .iter()
        .filter(|s| s.transport != "usb" && s.actual_bitrate_kbps >= 1500)
        .map(|s| s.actual_bitrate_kbps)
        .min();
    let raw_rec_br = if let Some(kbps) = measured_kbps {
        let safe_from_measured = ((kbps as f64 / 1000.0) * 0.80).round().clamp(2.0, 60.0) as u32;
        abr_t.bitrate_mbps.min(safe_from_measured)
    } else {
        abr_t.bitrate_mbps
    };
    let rec_bitrate =
        snap_nice_bitrate(raw_rec_br.clamp(2, cfg.bitrate.saturating_sub(2).max(2)));
    if rec_bitrate < cfg.bitrate {
        patch.insert("bitrate_mbps".into(), serde_json::json!(rec_bitrate));
        changes.push(TuningChange {
            key: "bitrate_mbps".into(),
            label: "iPad 目标码率".into(),
            current: format!("{} Mbps", cfg.bitrate),
            recommended: format!("{rec_bitrate} Mbps"),
            reason: format!(
                "按当前拥塞档位 T{eff_tier}{} 计算的安全稳态码率，减少局域网排队丢帧",
                measured_kbps
                    .map(|k| format!(" 与实测吞吐 {:.1} Mbps×80%", k as f64 / 1000.0))
                    .unwrap_or_default()
            ),
        });
    }

    if eff_tier >= 2 || drop_ratio >= 0.12 {
        let rec_fps = snap_nice_fps(abr_t.fps.min(if cfg.fps >= 60 { 30 } else { 24 }));
        if rec_fps < cfg.fps {
            patch.insert("fps".into(), serde_json::json!(rec_fps));
            changes.push(TuningChange {
                key: "fps".into(),
                label: "iPad 目标帧率".into(),
                current: format!("{} fps", cfg.fps),
                recommended: format!("{rec_fps} fps"),
                reason: format!(
                    "丢帧率 {:.1}% / 拥塞档位 T{eff_tier}，降低帧率可显著降低突发带宽尖峰",
                    drop_ratio * 100.0
                ),
            });
        }
    }

    if !rt.cfg_adaptive_quality && rt.cfg_fps > 0 {
        patch.insert("adaptive_quality".into(), serde_json::json!(true));
        changes.push(TuningChange {
            key: "adaptive_quality".into(),
            label: "自适应画质 (ABR)".into(),
            current: "关闭".into(),
            recommended: "开启".into(),
            reason: "弱网波动时可无闪屏平滑降码率保流畅，网络恢复后自动回升".into(),
        });
    }

    if !rt.cfg_auto_max_in_flight && rt.cfg_max_in_flight > 3 {
        patch.insert("auto_max_in_flight".into(), serde_json::json!(true));
        changes.push(TuningChange {
            key: "auto_max_in_flight".into(),
            label: "在途帧流控".into(),
            current: format!("固定 {}", rt.cfg_max_in_flight),
            recommended: "自动 (Auto)".into(),
            reason: "固定高在途帧在弱网下会放大缓冲膨胀延迟，改为自动流控可即时止损".into(),
        });
    }

    if eff_tier >= 3 {
        append_severe_congestion_changes(cfg, &mut patch, &mut changes);
    }

    if changes.is_empty() {
        return None;
    }

    Some(TuningRecommendation {
        category: "network_congestion".into(),
        title: "iPad 弱网拥塞定量调优建议".into(),
        summary: format_network_congestion_summary(rt, eff_tier, drop_ratio, max_wifi_rtt),
        changes,
        settings_patch: Value::Object(patch),
    })
}

pub(super) fn is_admin_trace_event(ev: &Value) -> bool {
    let Some(data) = ev.get("data") else {
        return false;
    };
    let detail = data.get("detail");
    let page = data
        .get("page")
        .or_else(|| detail.and_then(|d| d.get("page")))
        .and_then(Value::as_str)
        .unwrap_or("");
    if page.eq_ignore_ascii_case("viewer") {
        return false;
    }
    let src = data
        .get("source")
        .or_else(|| detail.and_then(|d| d.get("source")))
        .and_then(Value::as_str)
        .unwrap_or("");
    if src.eq_ignore_ascii_case("admin_ui") {
        return true;
    }
    let summary = data
        .get("summary")
        .or_else(|| detail.and_then(|d| d.get("summary")))
        .and_then(Value::as_str)
        .unwrap_or("");
    summary.contains("管理端")
}

pub(super) fn is_admin_client_event(cev: &ClientDiagnosticEvent) -> bool {
    let sum_low = cev.summary.to_ascii_lowercase();
    let det_low = cev.detail.to_ascii_lowercase();
    cev.summary.contains("管理端")
        || cev.detail.contains("管理端")
        || sum_low.contains("admin_ui")
        || det_low.contains("admin_ui")
        || det_low.contains("source=admin")
        || det_low.contains("role=admin")
}

fn detect_browser_decode_pressure(
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
    recent_cutoff_ms: u64,
) -> (bool, bool) {
    let mut has_browser_mem_pressure = false;
    let mut recent_mse_stalls: usize = 0;
    let has_admin_ce = !client_events.is_empty();
    for ev in trace_events {
        let ts_ms = ev.get("ts_unix_ms").and_then(Value::as_u64).unwrap_or(0);
        if ts_ms > 0 && ts_ms < recent_cutoff_ms {
            continue;
        }
        let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
        let is_admin_mirror = ev
            .get("data")
            .and_then(|d| d.get("source"))
            .and_then(Value::as_str)
            == Some("admin_ui");
        if has_admin_ce && is_admin_mirror {
            continue;
        }
        if name == "quota_exceeded" || (name == "tab_crash" && !is_admin_trace_event(ev)) {
            has_browser_mem_pressure = true;
        } else if name == "mse_stall" {
            recent_mse_stalls += 1;
        }
    }
    for cev in client_events.iter().rev().take(40) {
        if cev.ts_ms > 0 && cev.ts_ms < recent_cutoff_ms {
            continue;
        }
        if cev.kind == "quota_exceeded"
            || (cev.kind == "tab_crash" && !is_admin_client_event(cev))
        {
            has_browser_mem_pressure = true;
        } else if cev.kind == "mse_stall" {
            recent_mse_stalls += 1;
        }
    }
    (has_browser_mem_pressure, recent_mse_stalls >= 3)
}

fn recommend_browser_decode_pressure(
    rt: &RuntimeDiagnosticInput,
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
    recent_cutoff_ms: u64,
) -> Option<TuningRecommendation> {
    let (has_browser_mem_pressure, has_browser_decode_stall) =
        detect_browser_decode_pressure(trace_events, client_events, recent_cutoff_ms);
    if !has_browser_mem_pressure && !has_browser_decode_stall {
        return None;
    }

    let w_fps = nonzero_or(rt.cfg_web_fps, 30);
    let w_br = nonzero_or(rt.cfg_web_bitrate_mbps, 16);
    let w_hidpi = nonzero_or(rt.cfg_web_hidpi, 1);
    let w_edge = rt.cfg_web_max_pixel_edge;

    let mut changes = Vec::new();
    let mut patch = serde_json::Map::new();

    let rec_w_br = snap_nice_bitrate(if has_browser_mem_pressure { 6 } else { 8 });
    if rec_w_br < w_br {
        patch.insert("web_bitrate_mbps".into(), serde_json::json!(rec_w_br));
        changes.push(TuningChange {
            key: "web_bitrate_mbps".into(),
            label: "网页副屏码率".into(),
            current: format!("{w_br} Mbps"),
            recommended: format!("{rec_w_br} Mbps"),
            reason: if has_browser_mem_pressure {
                "降低浏览器 MSE 缓冲占用，减少 QuotaExceeded 与内存溢出重载".into()
            } else {
                "降低浏览器单帧码率与缓冲占用，减少持续解码卡顿".into()
            },
        });
    }
    let rec_w_fps = if has_browser_mem_pressure { 24 } else { 30 };
    if rec_w_fps < w_fps {
        patch.insert("web_fps".into(), serde_json::json!(rec_w_fps));
        changes.push(TuningChange {
            key: "web_fps".into(),
            label: "网页副屏帧率".into(),
            current: format!("{w_fps} fps"),
            recommended: format!("{rec_w_fps} fps"),
            reason: if has_browser_decode_stall {
                "降低浏览器解码帧率，缓解持续解码停滞（mse_stall）".into()
            } else {
                "降低浏览器解码吞吐与内存缓冲压力".into()
            },
        });
    }
    if w_hidpi > 1 {
        patch.insert("web_hidpi".into(), serde_json::json!(1));
        changes.push(TuningChange {
            key: "web_hidpi".into(),
            label: "网页副屏 HiDPI".into(),
            current: format!("{w_hidpi}x"),
            recommended: "1x".into(),
            reason: "关闭网页 2× 超采可显著降低浏览器显存/解码内存占用".into(),
        });
    }
    let target_w_edge = if has_browser_mem_pressure { 1600 } else { 1920 };
    if w_edge == 0 || w_edge > target_w_edge {
        patch.insert("web_max_pixel_edge".into(), serde_json::json!(target_w_edge));
        changes.push(TuningChange {
            key: "web_max_pixel_edge".into(),
            label: "网页最大编码边长".into(),
            current: if w_edge == 0 {
                "无限制".into()
            } else {
                format!("{w_edge}px")
            },
            recommended: format!("{target_w_edge}px"),
            reason: "限制网页解码分辨率上限，避免移动端 Safari/Chrome 内存崩溃".into(),
        });
    }

    if changes.is_empty() {
        return None;
    }

    Some(TuningRecommendation {
        category: "browser_decode_pressure".into(),
        title: "浏览器解码 / 内存压力优化建议".into(),
        summary: if has_browser_mem_pressure {
            "检测到浏览器缓冲区超限或标签页崩溃重载，建议降低网页副屏码率与分辨率上限".into()
        } else {
            "检测到浏览器 MSE 解码停滞（mse_stall），建议适度下调网页副屏帧率与码率".into()
        },
        changes,
        settings_patch: Value::Object(patch),
    })
}

fn scan_wifi_timeout_logs(logs: &[LogEntry], recent_cutoff_secs: u64) -> WifiTimeoutStats {
    let mut stats = WifiTimeoutStats {
        total_hits: 0,
        recent_hits: 0,
        max_observed_secs: 0,
        has_legacy_untagged: false,
    };
    for entry in logs {
        let code = entry
            .event_id
            .as_deref()
            .and_then(LogCode::from_code_str)
            .or_else(|| LogCode::extract_from_message(&entry.message));
        if code != Some(LogCode::WifiVideoSendFailed) {
            continue;
        }
        let Some(obs_secs) = parse_wifi_send_timeout_evidence(&entry.message) else {
            continue;
        };
        stats.total_hits += 1;
        if entry.ts == 0 || entry.ts >= recent_cutoff_secs {
            stats.recent_hits += 1;
        }
        if obs_secs > 0 {
            stats.max_observed_secs = stats.max_observed_secs.max(obs_secs);
        } else {
            stats.has_legacy_untagged = true;
        }
    }
    stats
}

fn recommend_wifi_send_timeout(
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    recent_cutoff_secs: u64,
    evidence_map: &mut EvidenceMap,
) -> Option<TuningRecommendation> {
    // Strictly bound by `LogCode::WifiVideoSendFailed` (`IDIS-3107`) — never raw substring scan.
    let cur_wifi_timeout = if rt.cfg_wifi_send_timeout_secs > 0 {
        rt.cfg_wifi_send_timeout_secs.clamp(
            crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS as u32,
            crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS as u32,
        )
    } else {
        crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS as u32
    };
    let stats = scan_wifi_timeout_logs(logs, recent_cutoff_secs);
    if stats.total_hits == 0 {
        return None;
    }

    // Effective timeout threshold that failed: if all matched logs were legacy untagged
    // `EAGAIN / os error 35` messages, treat the failed threshold as `DEFAULT_WIFI_SEND_TIMEOUT_SECS`
    // (8s) so adjusting to >=12s converges cleanly in 1 click without re-triggering.
    let failed_threshold = if stats.max_observed_secs > 0 {
        stats.max_observed_secs
    } else if stats.has_legacy_untagged {
        crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS as u32
    } else {
        cur_wifi_timeout
    };

    // Recommend stepping up only if the user has NOT already raised `wifi_send_timeout_secs`
    // above the threshold that actually timed out (guarantees 1-click convergence).
    if cur_wifi_timeout > failed_threshold || cur_wifi_timeout >= 20 {
        return None;
    }

    let rec_timeout: u32 = if cur_wifi_timeout < 12 {
        12
    } else if cur_wifi_timeout < 15 {
        15
    } else {
        20
    };
    if stats.recent_hits == 0 {
        // Even if the disconnect happened >15 minutes ago (still in log ring buffer),
        // surface a clear actionable warning until the user raises the timeout threshold.
        push_evidence(
            evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: Some("IDIS-3107".into()),
                summary: format!(
                    "本轮运行期间发生 {} 次 Wi-Fi 帧写出超时断连（当前阈值 {cur_wifi_timeout}s）",
                    stats.total_hits
                ),
                detail: format!(
                    "单帧写出阻塞超过 {failed_threshold}s 后触发断连保护，当前「Wi-Fi 写超时断连容忍」仍为 {cur_wifi_timeout}s，遇到同类无线抖动仍可能断连。"
                ),
                remediation: format!(
                    "点击上方「一键应用建议配置」或在「全局配置 → Wi-Fi 写超时断连容忍」调高至 {rec_timeout} 秒（即时生效）。"
                ),
                source_hint: "src/session/data_channel.rs".into(),
                count: stats.total_hits,
            },
        );
    }
    let mut patch = serde_json::Map::new();
    patch.insert("wifi_send_timeout_secs".into(), serde_json::json!(rec_timeout));
    Some(TuningRecommendation {
        category: "wifi_send_timeout".into(),
        title: "Wi-Fi 瞬断写超时断连容忍调优建议".into(),
        summary: format!(
            "检测到 {} 次 Wi-Fi 单帧写出超时断连（IDIS-3107，当前阈值 {cur_wifi_timeout}s），建议适当放宽写超时以吸收 5~10 秒级 Wi-Fi 漫游或休眠抖动",
            stats.total_hits
        ),
        changes: vec![TuningChange {
            key: "wifi_send_timeout_secs".into(),
            label: "Wi-Fi 写超时断连容忍".into(),
            current: format!("{cur_wifi_timeout}s"),
            recommended: format!("{rec_timeout}s"),
            reason: format!(
                "将单帧 TCP 写出超时（SO_SNDTIMEO）从 {cur_wifi_timeout}s 放宽至 {rec_timeout}s，减少短时 Wi-Fi 抖动触发主动踢断（修改后立即对当前连接生效）"
            ),
        }],
        settings_patch: Value::Object(patch),
    })
}

/// Compute concrete, actionable configuration recommendations from live iPad/Web telemetry:
/// 1. Resolution / HiDPI oversampling or aspect-ratio mismatch vs physical device panel
/// 2. Client hardware decoder / overall system stutter (pixel throughput bottleneck)
/// 3. Wi-Fi network congestion (ABR tier, drop ratio, RTT, measured throughput)
/// 4. Browser MSE decode / memory pressure (`mse_stall`, `quota_exceeded`, `tab_crash`)
/// 5. Wi-Fi video frame write-timeout disconnects (`IDIS-3107` -> `wifi_send_timeout_secs`)
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_tuning_recommendations(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
    recent_cutoff_secs: u64,
    recent_cutoff_ms: u64,
    evidence_map: &mut EvidenceMap,
) -> Vec<TuningRecommendation> {
    let cfg = TuningBaseline::from_runtime(rt);
    let mut recs = Vec::new();
    recs.extend(recommend_resolution_mismatch(symptom, rt, &cfg, evidence_map));
    recs.extend(recommend_client_decode_slow(rt, &cfg, evidence_map));
    recs.extend(recommend_network_congestion(rt, &cfg));
    recs.extend(recommend_browser_decode_pressure(
        rt,
        trace_events,
        client_events,
        recent_cutoff_ms,
    ));
    recs.extend(recommend_wifi_send_timeout(
        rt,
        logs,
        recent_cutoff_secs,
        evidence_map,
    ));
    recs
}

pub(super) fn edge_dominates(from_sev: Severity, from_rank: u8, to_sev: Severity, to_rank: u8) -> bool {
    from_sev >= Severity::Warn
        && to_sev >= Severity::Warn
        && (from_sev > to_sev || (from_sev == to_sev && from_rank < to_rank))
}

pub(super) fn compute_causal_attribution(
    node_status: &HashMap<&'static str, Severity>,
) -> HashMap<&'static str, Vec<&'static str>> {
    let rank_lookup: HashMap<&'static str, u8> =
        GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
    let mut caused_by_map: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
    for edge in GRAPH_EDGES {
        let from_sev = node_status.get(edge.from).copied().unwrap_or(Severity::Ok);
        let to_sev = node_status.get(edge.to).copied().unwrap_or(Severity::Ok);
        let from_rank = rank_lookup.get(edge.from).copied().unwrap_or(u8::MAX);
        let to_rank = rank_lookup.get(edge.to).copied().unwrap_or(u8::MAX);
        if edge_dominates(from_sev, from_rank, to_sev, to_rank) {
            caused_by_map.entry(edge.to).or_default().push(edge.from);
        }
    }
    caused_by_map
}

pub(super) fn classify_browser_fault(kind: &str) -> (Severity, &'static str, &'static str, &'static str) {
    match kind {
        "mse_unsupported" => (
            Severity::Error,
            "浏览器不支持 MSE/fMP4 视频播放",
            "请更换最新版 Chrome / Edge / Safari 浏览器打开观看页。",
            "src/web/viewer.html",
        ),
        "codec_unsupported" => (
            Severity::Error,
            "浏览器不支持当前 H.264 编码配置",
            "尝试升级浏览器或切换画质档位后重新连接。",
            "src/web/viewer.html",
        ),
        "mse_error" | "sourcebuffer_error" => (
            Severity::Error,
            "浏览器 MSE 解码器 / SourceBuffer 报错",
            "点击观看页「重连画面」或刷新页面；若持续出现请提交 Issue。",
            "src/web/viewer.html",
        ),
        "mse_stall" => (
            Severity::Warn,
            "浏览器 MSE 播放出现缓冲断层、时钟漂移或解码停滞",
            "常见于静止桌面或弱网丢帧；播放器已自动尝试跳帧追平，若仍卡顿请点「重连画面」。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "quota_exceeded" => (
            Severity::Warn,
            "浏览器视频解码缓冲区触达配额上限（已自动尝试清理恢复）",
            "降低网页画质/码率或刷新标签页释放浏览器内存。",
            "src/web/viewer.html",
        ),
        "pip_error" => (
            Severity::Warn,
            "画中画 (PiP) 弹出或推流切换失败",
            "确认浏览器允许画中画且处于非省电状态，或改用「预览窗」打开。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "pip_black_frame" => (
            Severity::Warn,
            "画中画浮窗已打开但无解码画面或解码长期停滞",
            "确认目标窗口未最小化且有画面刷新；可点击顶部「关闭画中画」后重开或改用「预览窗」。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "pip_close_failed" => (
            Severity::Warn,
            "关闭画中画时浏览器退出超时或拒绝，已触发强制拆除",
            "若系统画中画浮窗仍残留在桌面，可点击浮窗右上角 × 或刷新当前标签页。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "ws_error" => (
            Severity::Warn,
            "浏览器 WebSocket 视频流连接异常断开",
            "检查局域网连通性与观看口令是否变更，点击「重连画面」恢复。",
            "src/web/viewer.html",
        ),
        "p2p_ice_failed" => (
            Severity::Warn,
            "浏览器 WebRTC P2P 连接建立失败（已自动回退直连）",
            "局域网可能屏蔽了 P2P，可在「全局配置」关闭 P2P。",
            "src/web/viewer.html",
        ),
        "api_error" => (
            Severity::Warn,
            "管理端 API 请求返回错误或网络中断",
            "检查主机 idis 进程是否在线、登录态是否有效后重试。",
            "web-ui/src/api.ts",
        ),
        "js_error" => (
            Severity::Error,
            "前端页面出现 JavaScript 运行时异常",
            "刷新页面重试，并建议点击「一键提 GitHub Issue」反馈堆栈摘要。",
            "web-ui/src/App.tsx",
        ),
        "tab_crash" => (
            Severity::Error,
            "检测到浏览器标签页上次疑似崩溃或内存溢出被系统重载",
            "常见于移动端 Safari / Chrome 长时间观看高码率画面触发内存上限，建议适当降低网页分辨率或码率后重试。",
            "src/web/viewer.html",
        ),
        _ => (
            Severity::Warn,
            "浏览器端上报异常事件",
            "尝试刷新页面或点击「重连画面」，若持续复现请反馈给开发者。",
            "src/web/viewer.html",
        ),
    }
}

pub(super) fn classify_browser_fault_for_role(
    kind: &str,
    is_admin: bool,
) -> (Severity, &'static str, &'static str, &'static str) {
    if is_admin && kind == "tab_crash" {
        return (
            Severity::Warn,
            "管理端标签页曾异常退出或重载",
            "刷新页面即可恢复；如频繁出现，建议适当增大仪表盘刷新周期或关闭多余后台标签页。",
            "web-ui/src/utils/clientDiagnostics.ts",
        );
    }
    classify_browser_fault(kind)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_feedback_and_issue_url(
    symptom: DiagnosticSymptom,
    overall_status: Severity,
    summary: &str,
    rt: &RuntimeDiagnosticInput,
    nodes: &[DiagnosticNodeResult],
    root_cause_ids: &[String],
    downstream_ids: &[String],
    recommended_tuning: &[TuningRecommendation],
    log_count: usize,
    event_count: usize,
    client_event_count: usize,
) -> (String, String, String) {
    let node_by_id: HashMap<&str, &DiagnosticNodeResult> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let top_root_label = root_cause_ids
        .first()
        .and_then(|id| node_by_id.get(id.as_str()))
        .map(|n| n.label.as_str());

    let issue_title = match top_root_label {
        Some(lbl) => format!(
            "[自检反馈] {} — 疑似根因：{} (v{})",
            symptom.label_zh(),
            lbl,
            rt.version
        ),
        None => format!("[问题反馈] {} (v{})", symptom.label_zh(), rt.version),
    };

    let mut md = String::new();
    md.push_str("### 问题现象\n");
    md.push_str(&format!("- 反馈分类：{}\n", symptom.label_zh()));
    md.push_str(&format!(
        "- 自检结论：[{}] {}\n",
        overall_status.zh_label(),
        summary
    ));
    md.push_str("- 补充描述：（请在此简述你刚才的操作步骤与看到的现象）\n\n");

    md.push_str("### 环境信息（已自动脱敏）\n");
    md.push_str(&format!(
        "- 版本与平台：`idis v{}` · `{}/{}` · 运行 `{}s`\n",
        rt.version, rt.os, rt.arch, rt.uptime_secs
    ));
    md.push_str(&format!(
        "- 运行态：iPad 在线 `{}` · 网页观众 `{}/{}` · 省电 `{}` · 远程控屏 `{}` · 锁屏 `{}`\n",
        rt.active_ipad_sessions,
        rt.active_web_viewers,
        rt.max_web_viewers,
        if rt.low_power { "开" } else { "关" },
        if rt.allow_input { "开" } else { "关" },
        if rt.host_screen_locked { "是" } else { "否" },
    ));
    md.push_str(&format!(
        "- 分析范围：近期 {} 秒（扫描日志 {} 条 / 运行事件 {} 条 / 前端事件 {} 条）\n\n",
        RECENT_WINDOW_SECS, log_count, event_count, client_event_count
    ));

    if !root_cause_ids.is_empty() {
        md.push_str("### 疑似根因定位\n");
        for id in root_cause_ids.iter().take(4) {
            if let Some(n) = node_by_id.get(id.as_str()) {
                md.push_str(&format!(
                    "- **{}**（{}）\n",
                    n.label,
                    n.status.zh_label(),
                ));
                for ev in n.evidence.iter().take(3) {
                    md.push_str(&format!(
                        "  - [{}×{}] {} — `{}`\n",
                        ev.severity.zh_label(),
                        ev.count,
                        ev.summary,
                        truncate_chars(&scrub_text(&ev.detail), 120)
                    ));
                }
            }
        }
        md.push('\n');
    }

    if !downstream_ids.is_empty() {
        md.push_str("### 连带受影响模块\n");
        for id in downstream_ids.iter().take(4) {
            if let Some(n) = node_by_id.get(id.as_str()) {
                let causes: Vec<&str> = n
                    .caused_by
                    .iter()
                    .filter_map(|cid| node_by_id.get(cid.as_str()).map(|x| x.label.as_str()))
                    .collect();
                md.push_str(&format!(
                    "- **{}**（由 `{}` 引发）\n",
                    n.label,
                    causes.join("` / `"),
                ));
            }
        }
        md.push('\n');
    }

    if !recommended_tuning.is_empty() {
        md.push_str("### 自检定量调优建议\n");
        for rec in recommended_tuning.iter().take(4) {
            md.push_str(&format!("- **{}**：{}\n", rec.title, rec.summary));
            for ch in rec.changes.iter().take(4) {
                md.push_str(&format!(
                    "  - {}：`{}` → `{}`（{}）\n",
                    ch.label, ch.current, ch.recommended, ch.reason
                ));
            }
        }
        md.push('\n');
    }

    if let Some(ref crash) = rt.last_crash {
        if !crash.backtrace.is_empty() {
            let kind_title = if crash.kind == "macos_ips" {
                format!(
                    "macOS 原生崩溃 ({})",
                    crash.signal.as_deref().unwrap_or("signal")
                )
            } else {
                "Rust Panic".to_string()
            };
            md.push_str(&format!("### 最近崩溃调用栈（{kind_title} · 已脱敏）\n```text\n"));
            for frame in crash.backtrace.iter().take(10) {
                md.push_str(&truncate_chars(&scrub_text(frame), 130));
                md.push('\n');
            }
            md.push_str("```\n\n");
        }
    }

    md.push_str("> 本报告由 idis 内置自检图谱生成，已自动脱敏网络地址、口令与本机路径。\n");

    let clean_md = scrub_text(&md);
    let url_body = if clean_md.chars().count() > MAX_ISSUE_BODY_CHARS {
        let mut trimmed = truncate_chars(&clean_md, MAX_ISSUE_BODY_CHARS);
        trimmed.push_str("\n\n...(正文已截断，完整报告已自动复制到剪贴板，可直接粘贴补充)");
        trimmed
    } else {
        clean_md.clone()
    };

    let labels = if overall_status >= Severity::Warn {
        "bug,diagnostics"
    } else {
        "question,diagnostics"
    };
    let issue_url = format!(
        "{GITHUB_NEW_ISSUE_BASE}?title={}&labels={}&body={}",
        percent_encode_uri(&issue_title),
        percent_encode_uri(labels),
        percent_encode_uri(&url_body),
    );

    (issue_title, clean_md, issue_url)
}

pub(super) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

