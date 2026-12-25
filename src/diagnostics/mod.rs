//! Code-derived log knowledge graph & causal self-check analyzer.
//!
//! Combines strong-typed runtime state probes (permissions, lock state, config corruption,
//! capture errors, ABR/P2P/input telemetry) with time-windowed log & structured debug-trace
//! pattern matching across 13 orthogonal fault domains and directed causal propagation edges.
//!
//! All output excerpts and pre-filled GitHub Issue reports are strictly scrubbed through
//! `crate::debug_trace` sanitizers to guarantee zero PII leakage.

use crate::debug_trace::{redact_bundle_network_text, sanitize_log_message};
use crate::log_events::LogCode;
use crate::web::LogEntry;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const GITHUB_NEW_ISSUE_BASE: &str = "https://github.com/MrLYC/idis/issues/new";
pub(super) const RECENT_WINDOW_SECS: u64 = 300;
pub(super) const CRASH_RECENT_WINDOW_SECS: u64 = 7 * 24 * 3600;
const MAX_EVIDENCE_PER_NODE: usize = 6;
pub(super) const MAX_ISSUE_BODY_CHARS: usize = 3600;

/// Canonical list of browser-side critical fault event names accepted by `/api/debug/event`
/// even when `--debug` is off so frontend MSE/PiP/JS crashes are captured automatically.
/// Guarded by `critical_browser_faults_bidirectional_parity_with_frontend` unit test.
pub const CRITICAL_BROWSER_FAULTS: &[&str] = &[
    "mse_unsupported",
    "codec_unsupported",
    "mse_error",
    "mse_stall",
    "sourcebuffer_error",
    "quota_exceeded",
    "pip_error",
    "pip_black_frame",
    "pip_close_failed",
    "ws_error",
    "js_error",
    "tab_crash",
    "p2p_ice_failed",
    "api_error",
];

pub fn is_critical_browser_fault(event_name: &str) -> bool {
    CRITICAL_BROWSER_FAULTS.contains(&event_name)
}


mod crash;
mod graph;
mod tuning;
#[cfg(test)]
mod tests;

pub use crash::*;
pub use graph::*;
pub(crate) use tuning::parse_wifi_send_timeout_evidence;
use tuning::{
    build_feedback_and_issue_url, classify_browser_fault_for_role, compute_causal_attribution,
    compute_drop_congestion, compute_tuning_recommendations, edge_dominates, is_admin_client_event,
    is_admin_trace_event, truncate_chars,
};

fn scrub_text(input: &str) -> String {
    let s1 = sanitize_log_message(input);
    redact_bundle_network_text(&s1)
}

pub(super) fn percent_encode_uri(input: &str) -> String {
    crate::web::percent_encode_query_val(input)
}

pub(super) fn push_evidence(
    map: &mut HashMap<&'static str, Vec<DiagnosticEvidence>>,
    node_id: &'static str,
    ev: DiagnosticEvidence,
) {
    let list = map.entry(node_id).or_default();
    if let Some(existing) = list
        .iter_mut()
        .find(|x| x.kind == ev.kind && x.summary == ev.summary)
    {
        existing.count += ev.count;
        if ev.severity > existing.severity {
            existing.severity = ev.severity;
        }
        return;
    }
    if list.len() < MAX_EVIDENCE_PER_NODE {
        list.push(ev);
    }
}

/// Run the knowledge-graph self-check analyzer over runtime state, recent logs, and debug events.
pub fn analyze(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
) -> DiagnosticReport {
    analyze_with_client_events(symptom, rt, logs, trace_events, &[])
}

pub fn analyze_with_client_events(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
) -> DiagnosticReport {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    analyze_at_with_client_events(now_secs, symptom, rt, logs, trace_events, client_events)
}

pub fn analyze_at(
    now_secs: u64,
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
) -> DiagnosticReport {
    analyze_at_with_client_events(now_secs, symptom, rt, logs, trace_events, &[])
}

type EvidenceMap = HashMap<&'static str, Vec<DiagnosticEvidence>>;

struct CodeEvidenceStyle {
    kind_recent: &'static str,
    kind_hist: &'static str,
    hist_suffix: &'static str,
}

fn probe_permissions(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if rt.screen_recording_required && !rt.screen_recording_granted {
        push_evidence(
            evidence_map,
            "permissions",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "未授予 macOS「屏幕录制」权限".into(),
                detail: "当前进程无屏幕录制授权，无法采集桌面或应用窗口画面。".into(),
                remediation: "前往系统设置 → 隐私与安全性 → 屏幕录制，启用 idis 后重启应用。".into(),
                source_hint: "src/platform/macos.rs".into(),
                count: 1,
            },
        );
    }
    if rt.accessibility_required
        && !rt.accessibility_granted
        && (rt.allow_input || symptom == DiagnosticSymptom::InputFailed)
    {
        push_evidence(
            evidence_map,
            "permissions",
            DiagnosticEvidence {
                kind: "live_state",
                severity: if rt.allow_input { Severity::Warn } else { Severity::Info },
                event_id: None,
                summary: "未授予 macOS「辅助功能」权限".into(),
                detail: "远程鼠标点击、键盘输入与边缘手势会被系统静默丢弃。".into(),
                remediation: "前往系统设置 → 隐私与安全性 → 辅助功能，启用 idis（立即生效）。".into(),
                source_hint: "src/platform/macos.rs".into(),
                count: 1,
            },
        );
    }
    if let Some(ref summary) = rt.macos_codesign_summary {
        if !rt.macos_tcc_stable {
            // Missing System-domain trust for the optional self-signed upgrade cert only forces
            // a re-grant of TCC permissions after upgrades. When the effective TCC grants are
            // currently healthy this is a convenience gap, NOT a permission-gate root cause —
            // keep it Info so it cannot hoist `permissions` (系统权限门禁) into root_cause_ids
            // and mask real problems. Escalate to Warn only when permissions are actually
            // missing, where unstable signing is a plausible contributing cause.
            let tcc_healthy = rt.screen_recording_granted
                && (!rt.accessibility_required || rt.accessibility_granted);
            let (sev, msg_sum, rem) = if rt.macos_codesign_configured {
                if tcc_healthy {
                    (
                        Severity::Info,
                        "macOS 升级免重授权未完全生效",
                        "当前屏幕录制 / 辅助功能授权均正常，此项仅影响升级后免重授权；如需彻底生效，可在 Mac 终端执行 `idis daemon codesign-setup --sudo-trust` 写入系统信任域，并运行 `idis daemon migrate` 确保从 idis.app 启动。",
                    )
                } else {
                    (
                        Severity::Warn,
                        "macOS 升级免重授权未完全生效",
                        "请在 Mac 终端执行 `idis daemon codesign-setup --sudo-trust` 写入系统信任域，并运行 `idis daemon migrate` 确保从 idis.app 启动。",
                    )
                }
            } else {
                (
                    Severity::Info,
                    "当前为临时签名（升级后可能需重授 macOS 权限）",
                    "如需升级免重授权，可在 Mac 终端执行 `idis daemon codesign-setup --sudo-trust`。",
                )
            };
            push_evidence(
                evidence_map,
                "permissions",
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: sev,
                    event_id: None,
                    summary: msg_sum.into(),
                    detail: scrub_text(summary),
                    remediation: rem.into(),
                    source_hint: "src/macos_codesign.rs".into(),
                    count: 1,
                },
            );
        }
    }
}

fn probe_display_and_sidecar(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if !rt.inactive_virtual_display_names.is_empty()
        && matches!(
            symptom,
            DiagnosticSymptom::Auto | DiagnosticSymptom::WindowOrVd | DiagnosticSymptom::BlackScreen
        )
    {
        let names = truncate_chars(&scrub_text(&rt.inactive_virtual_display_names.join("、")), 80);
        let sev = if symptom == DiagnosticSymptom::WindowOrVd && rt.active_virtual_displays == 0 {
            Severity::Warn
        } else {
            Severity::Info
        };
        push_evidence(
            evidence_map,
            "virtual_display",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                event_id: None,
                summary: format!(
                    "存在 {} 个处于「停用」状态的独立虚拟屏（不会出现在系统显示器排列中）",
                    rt.inactive_virtual_display_names.len()
                ),
                detail: format!("未激活虚拟屏：{names}。停用状态下不会向操作系统注册显示器。"),
                remediation: "前往「画面与共享 → 独立虚拟屏」点击「激活」，即可注册显示器并在系统「显示器 → 排列」中看到。".into(),
                source_hint: "src/session/window_routing.rs".into(),
                count: rt.inactive_virtual_display_names.len(),
            },
        );
    }
    if rt.sidecar_touch_enabled
        && rt.sidecar_tap_ready == Some(false)
        && (rt.active_ipad_sessions > 0 || symptom == DiagnosticSymptom::InputFailed)
    {
        push_evidence(
            evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "macOS 触控隐藏光标（Sidecar）事件监听未就绪".into(),
                detail: "CGEventTap 未创建或已被系统挂起，iPad 触控时可能无法隐藏光标或动鼠无法回到主屏原位。".into(),
                remediation: "确认系统「辅助功能」已勾选 idis，并在「全局配置」重新开关触控隐藏光标或重启服务。".into(),
                source_hint: "macos/bridge_input_sidecar.inc.m".into(),
                count: 1,
            },
        );
    }
}

fn probe_capture_crash_and_config(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if let Some(ref code) = rt.last_capture_error_code {
        let is_denied = code == "screen_recording_denied";
        let is_macos = rt.os == "macos";
        let target_node = if is_denied {
            "permissions"
        } else if is_macos {
            "capture_macos"
        } else {
            "capture_ffmpeg"
        };
        let detail = scrub_text(rt.last_capture_error_msg.as_deref().unwrap_or(code));
        push_evidence(
            evidence_map,
            target_node,
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: format!("最近一次屏幕采集报错 ({code})"),
                detail,
                remediation: if is_denied {
                    "请先授予系统屏幕录制权限后重连。".into()
                } else {
                    "检查目标屏幕是否在线或尝试切换为镜像主屏后重连。".into()
                },
                source_hint: if is_macos {
                    "macos/bridge.m".into()
                } else {
                    "src/platform/ffmpeg_capture.rs".into()
                },
                count: 1,
            },
        );
    }
    if rt.win_no_active_display {
        let sev = if symptom == DiagnosticSymptom::BlackScreen {
            Severity::Error
        } else {
            Severity::Warn
        };
        push_evidence(
            evidence_map,
            "capture_ffmpeg",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                event_id: None,
                summary: "Windows 未检测到活跃显示器输出（主机可能处于无头或显示器休眠状态）".into(),
                detail: "DXGI 枚举输出失败（Failed to enumerate DXGI output），回退到 GDI 抓屏可能只能输出纯黑画面。".into(),
                remediation: "请唤醒/接通显示器、插入 HDMI/DP 虚拟欺骗器，或安装 Windows 虚拟显示器驱动后重检。".into(),
                source_hint: "src/platform/windows.rs".into(),
                count: 1,
            },
        );
    } else if rt.capture_degraded && rt.last_capture_error_code.is_none() {
        push_evidence(
            evidence_map,
            "capture_ffmpeg",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "画面采集已降级为 GDI gdigrab（DXGI ddagrab 不可用）".into(),
                detail: "当前主机未能启用高性能 DXGI Desktop Duplication，已自动回退到 GDI 采集，帧率或 CPU 占用可能受影响。".into(),
                remediation: "检查显卡驱动、确认未处于无头/RDP 虚拟会话，并确认本地 FFmpeg 包含 ddagrab 滤镜。".into(),
                source_hint: "src/platform/windows.rs".into(),
                count: 1,
            },
        );
    }
    if let Some(ref crash) = rt.last_crash {
        let target_node = classify_crash_node(crash);
        let crash_label = if crash.kind == "macos_ips" {
            let sig = crash.signal.as_deref().unwrap_or("原生异常");
            format!(
                "检测到上次运行发生原生进程崩溃 ({sig} @ {})",
                scrub_text(&crash.location)
            )
        } else {
            format!(
                "检测到上次运行发生进程崩溃 (panic @ {})",
                scrub_text(&crash.location)
            )
        };
        let detail_with_frame = if let Some(top_frame) = crash.backtrace.first() {
            format!(
                "{} | 栈顶: {}",
                scrub_text(&crash.message),
                scrub_text(top_frame)
            )
        } else {
            scrub_text(&crash.message)
        };
        push_evidence(
            evidence_map,
            target_node,
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: crash_label,
                detail: truncate_chars(&detail_with_frame, 200),
                remediation: "建议点击「一键提 GitHub Issue」将脱敏崩溃定位与调用栈反馈给开发者，反馈后可清除此崩溃标记。".into(),
                source_hint: scrub_text(&crash.location),
                count: 1,
            },
        );
    }
    if rt.config_corrupt {
        let detail = scrub_text(
            rt.config_parse_error
                .as_deref()
                .unwrap_or("配置文件语法解析失败，当前已进入只读保护"),
        );
        push_evidence(
            evidence_map,
            "config_lifecycle",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "配置文件 idis.yaml 语法损坏（只读保护中）".into(),
                detail,
                remediation: "在「全局配置 → 配置文件」中修正 YAML 语法，或点击「强制重建默认配置」。".into(),
                source_hint: "src/session/mod.rs".into(),
                count: 1,
            },
        );
    }
    probe_low_power_state(symptom, rt, evidence_map);
}

fn effective_low_power_policy(rt: &RuntimeDiagnosticInput) -> crate::user_config::LowPowerConfig {
    rt.low_power_policy.clone().unwrap_or_default()
}

fn low_power_symptom_severity(
    symptom: DiagnosticSymptom,
    lp: &crate::user_config::LowPowerConfig,
) -> Severity {
    let warns = match symptom {
        DiagnosticSymptom::CannotConnect => lp.pause_web_sharing || lp.trusted_devices_only,
        DiagnosticSymptom::BlackScreen => lp.pause_web_sharing,
        DiagnosticSymptom::LagStutter => lp.override_video || lp.disable_p2p,
        _ => false,
    };
    if warns {
        Severity::Warn
    } else {
        Severity::Info
    }
}

fn build_low_power_detail(lp: &crate::user_config::LowPowerConfig) -> String {
    let mut parts = Vec::new();
    if lp.pause_web_sharing {
        parts.push("暂停对外网页观看".to_string());
    }
    if lp.disable_p2p {
        parts.push("关闭 P2P".to_string());
    }
    if lp.override_video {
        parts.push(format!("限制 iPad 为 {}fps / {}Mbps", lp.fps, lp.bitrate_mbps));
    }
    if lp.trusted_devices_only {
        parts.push("仅允许已信任设备自动接入".to_string());
    }
    if lp.allow_display_sleep {
        parts.push("允许显示器休眠".to_string());
    }
    if lp.hardware_power_efficiency {
        parts.push("硬件节能编码".to_string());
    }
    if parts.is_empty() {
        "已启用节能轮询与低功耗策略。".to_string()
    } else {
        format!("当前生效策略：{}。", parts.join("、"))
    }
}

fn probe_low_power_state(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if !rt.low_power {
        return;
    }
    let lp = effective_low_power_policy(rt);
    push_evidence(
        evidence_map,
        "config_lifecycle",
        DiagnosticEvidence {
            kind: "live_state",
            severity: low_power_symptom_severity(symptom, &lp),
            event_id: None,
            summary: "极简省电模式当前已开启".into(),
            detail: build_low_power_detail(&lp),
            remediation: "如需恢复完整功能或高帧率画质，点击顶部状态条「省电模式」关闭，或在「全局配置 → 省电策略」中调整。".into(),
            source_hint: "src/session/config_store.rs".into(),
            count: 1,
        },
    );
}

fn probe_auth_and_wifi_lan(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if rt.host_screen_locked {
        let (sev, summary) = if rt.host_lock_enforced {
            (Severity::Warn, "主机当前已锁屏，锁屏保护策略已生效")
        } else {
            (Severity::Info, "主机当前已锁屏（策略延迟计时中）")
        };
        push_evidence(
            evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                event_id: None,
                summary: summary.into(),
                detail: "锁屏期间投屏可能会暂停或断开，并拦截远程输入。".into(),
                remediation: "解锁主机屏幕后自动恢复，或在「全局配置 → 锁屏后策略」中调整。".into(),
                source_hint: "src/session/lock_policy.rs".into(),
                count: 1,
            },
        );
    }
    if rt.web_admin_non_loopback && !rt.tls_enabled {
        push_evidence(
            evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "Web 管理端监听在非回环地址且未启用 TLS（明文 HTTP）".into(),
                detail: "口令不再明文发送，但流量与会话 Cookie 仍未加密，建议启用 TLS，同网段设备可嗅探。".into(),
                remediation: "口令不再明文发送，但流量与会话 Cookie 仍未加密，建议启用 TLS：请使用 --tls-tailscale 或仅在可信网络使用，或将 --web-bind 改回 127.0.0.1。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    }
    if rt.pending_approvals_count > 0 {
        push_evidence(
            evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!("有 {} 个设备/浏览器正在等待管理员审批", rt.pending_approvals_count),
                detail: "未点允许前，等待端会停留在等待审批页而看不到画面。".into(),
                remediation: "点击页面顶部待审批横幅中的「本次允许」或「允许并信任」。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: rt.pending_approvals_count,
            },
        );
    }
    if !rt.wifi_enabled && !rt.low_power && symptom == DiagnosticSymptom::CannotConnect {
        push_evidence(
            evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "iPad Wi-Fi 无线连接当前未开启（或已空闲自动关闭）".into(),
                detail: "主机当前未监听 iPad Wi-Fi 端口，iPad 无法通过局域网搜索或连接此电脑；若开启了空闲自动关闭端口，长时间无连接会自动暂停监听。".into(),
                remediation: "前往「实时中控 → 连接入口」重新开启无线连接；如需常开，可在「全局配置」将空闲自动关闭端口设为「永不关闭」。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    }
    if rt.wifi_enabled && rt.lan_ip_count == 0 {
        push_evidence(
            evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "iPad Wi-Fi 已开启但未检测到局域网 IPv4 地址".into(),
                detail: "电脑可能未接入局域网 Wi-Fi，其他设备无法通过局域网地址连入。".into(),
                remediation: "检查电脑 Wi-Fi/有线网络连接，确保与 iPad 处于同一局域网。".into(),
                source_hint: "src/netinfo.rs".into(),
                count: 1,
            },
        );
    }
}

fn probe_windows_firewall(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    let relevant =
        rt.wifi_enabled || rt.max_web_viewers > 0 || symptom == DiagnosticSymptom::CannotConnect;
    if !rt.windows_firewall_status.is_blocking() || !relevant {
        return;
    }
    let summary = match rt.windows_firewall_status {
        crate::platform::WindowsFirewallInboundStatus::ExplicitlyBlocked => {
            "Windows 防火墙存在明确拦截规则，已阻断当前 idis.exe 入站连接"
        }
        _ => "Windows 防火墙未放行当前路径的 idis.exe 入站连接",
    };
    push_evidence(
        evidence_map,
        "wifi_transport",
        DiagnosticEvidence {
            kind: "live_state",
            severity: Severity::Error,
            event_id: None,
            summary: summary.into(),
            detail: "Bonjour/mDNS（UDP 5353）可能仍能搜到本机，但当前运行的 idis.exe 路径缺少入站 TCP 放行规则（常见于 mise 升级到新版本目录后），iPad Wi-Fi 或局域网网页副屏会被系统静默拦截并卡在「连接中」。".into(),
            remediation: "请以管理员权限执行 `idis daemon migrate`（会自动刷新 Windows 防火墙放行规则），或手动运行：`netsh advfirewall firewall add rule name=\"idis (Inbound)\" dir=in action=allow program=\"<当前idis.exe路径>\" enable=yes profile=any`。".into(),
            source_hint: "src/platform/windows.rs".into(),
            count: 1,
        },
    );
}

fn resolved_dynamic_port_range(rt: &RuntimeDiagnosticInput) -> (u16, u16) {
    let min_p = if rt.dynamic_port_min > 0 {
        rt.dynamic_port_min
    } else {
        crate::user_config::DEFAULT_DYNAMIC_PORT_MIN
    };
    let max_p = if rt.dynamic_port_max >= min_p {
        rt.dynamic_port_max
    } else {
        crate::user_config::DEFAULT_DYNAMIC_PORT_MAX.max(min_p)
    };
    (min_p, max_p)
}

fn probe_linux_firewall(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    use crate::platform::LinuxFirewallInboundStatus as Lfw;
    let relevant =
        rt.wifi_enabled || rt.max_web_viewers > 0 || symptom == DiagnosticSymptom::CannotConnect;
    if !relevant || matches!(rt.linux_firewall_status, Lfw::NotApplicable | Lfw::Allowed) {
        return;
    }
    let has_lan_passthrough =
        rt.active_ipad_sessions > rt.active_usb_sessions || rt.active_web_viewers > 0;
    let (pmin, pmax) = resolved_dynamic_port_range(rt);
    match rt.linux_firewall_status {
        Lfw::UfwConfirmedBlocked => push_evidence(
            evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: format!(
                    "Linux UFW 防火墙默认拦截入站且未放行随机 TCP 端口范围 {pmin}-{pmax}"
                ),
                detail: "mDNS（UDP 5353）可能仍可发现本机，但 iPad Wi-Fi 与网页副屏随机 TCP 端口会被 UFW 静默丢弃导致一直卡在「连接中」。".into(),
                remediation: format!(
                    "执行 `sudo ufw allow {pmin}:{pmax}/tcp` 放行 idis 动态端口范围（若修改了端口范围请同步放行新范围）。"
                ),
                source_hint: "src/platform/linux.rs".into(),
                count: 1,
            },
        ),
        Lfw::UfwUnverifiedDefaultDrop if !has_lan_passthrough => {
            let sev = if symptom == DiagnosticSymptom::CannotConnect {
                Severity::Warn
            } else {
                Severity::Info
            };
            push_evidence(
                evidence_map,
                "wifi_transport",
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: sev,
                    event_id: None,
                    summary: "检测到 Linux UFW 已启用且默认策略为 DROP（非 root 无法读取已放行规则）".into(),
                    detail: format!(
                        "若尚未放行动态 TCP 端口范围 {pmin}-{pmax}，iPad Wi-Fi 或局域网网页副屏会被防火墙拦截并卡在「连接中」。"
                    ),
                    remediation: format!(
                        "执行 `sudo ufw status` 核对规则，若未放行请运行：`sudo ufw allow {pmin}:{pmax}/tcp`。"
                    ),
                    source_hint: "src/platform/linux.rs".into(),
                    count: 1,
                },
            );
        }
        Lfw::FirewalldActive if !has_lan_passthrough => {
            let sev = if symptom == DiagnosticSymptom::CannotConnect {
                Severity::Warn
            } else {
                Severity::Info
            };
            push_evidence(
                evidence_map,
                "wifi_transport",
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: sev,
                    event_id: None,
                    summary: "检测到 Linux firewalld 正在运行（需确认已放行随机 TCP 端口范围）".into(),
                    detail: format!(
                        "若 firewalld 未放行 TCP 端口 {pmin}-{pmax}，iPad Wi-Fi 与局域网网页副屏可能无法建立连接。"
                    ),
                    remediation: format!(
                        "执行 `sudo firewall-cmd --permanent --add-port={pmin}-{pmax}/tcp && sudo firewall-cmd --reload` 放行端口。"
                    ),
                    source_hint: "src/platform/linux.rs".into(),
                    count: 1,
                },
            );
        }
        _ => {}
    }
}

fn probe_linux_capture_env(rt: &RuntimeDiagnosticInput, evidence_map: &mut EvidenceMap) {
    let env = rt.linux_capture_env;
    if !env.checked {
        return;
    }
    if !env.ffmpeg_available {
        push_evidence(
            evidence_map,
            "capture_ffmpeg",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "未检测到可用的 ffmpeg 可执行文件".into(),
                detail: "Linux 画面采集与 H.264 编码依赖 ffmpeg，当前配置路径与系统 PATH 中均未找到可执行文件。".into(),
                remediation: "请安装 FFmpeg（如 `sudo apt install ffmpeg`）或通过 `--ffmpeg` 指定正确的可执行路径。".into(),
                source_hint: "src/platform/linux.rs".into(),
                count: 1,
            },
        );
    }
    if env.display_missing {
        push_evidence(
            evidence_map,
            "capture_ffmpeg",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "未检测到 X11 DISPLAY 环境变量，Linux 画面采集无法启动".into(),
                detail: "进程运行环境缺少 DISPLAY（常见于无桌面会话的 SSH 或未注入环境的 systemd 服务），x11grab 将无法连接 X Server。".into(),
                remediation: "在桌面会话中启动，或为 systemd 服务配置 `DISPLAY=:0` 与对应用户的 `XAUTHORITY`。".into(),
                source_hint: "src/platform/linux.rs".into(),
                count: 1,
            },
        );
    }
    if env.is_wayland {
        push_evidence(
            evidence_map,
            "capture_ffmpeg",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "当前检测到 Wayland 桌面会话，x11grab 可能出现黑屏或无法采集".into(),
                detail: "Linux x11grab 依赖 Xorg/X11 显示服务，在纯 Wayland 会话下可能只能采到黑屏或 XWayland 窗口。".into(),
                remediation: "建议在系统登录界面切换至 Xorg / X11 会话以获得完整的画面采集与键鼠控制支持。".into(),
                source_hint: "src/platform/linux.rs".into(),
                count: 1,
            },
        );
    }
}

fn usb_usbmuxd_os_hint(os: &str) -> &'static str {
    match os {
        "windows" => "Windows 请安装并启动 Apple Mobile Device Service（Apple Devices / iTunes），确保 127.0.0.1:27015 监听正常。",
        "linux" => "Linux 请确认 `usbmuxd` 服务已安装并运行（`sudo systemctl status usbmuxd`）。",
        _ => "macOS 请确认系统 `usbmuxd` 服务正常并尝试重新插拔 USB 数据线。",
    }
}

fn is_uninstalled_usbmuxd_on_non_macos(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
) -> bool {
    rt.os != "macos"
        && rt.active_usb_sessions == 0
        && rt.usb_attached_devices == 0
        && rt.usb_detach_events == 0
        && rt.usb_connect_refused == 0
        && rt.usb_connect_io_errors == 0
        && rt.usb_disconnect_errors == 0
        && symptom != DiagnosticSymptom::CannotConnect
}

pub(crate) const USB_RECONNECT_WARN_THRESHOLD: u64 = 20;

fn probe_usb_transport(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if !rt.usb_enabled {
        return;
    }
    if !rt.usb_usbmuxd_up
        && (rt.usb_usbmuxd_reconnects > 0
            || (rt.uptime_secs >= 5 && symptom == DiagnosticSymptom::CannotConnect))
    {
        let never_seen_usb_on_non_macos = is_uninstalled_usbmuxd_on_non_macos(symptom, rt);
        let (severity, summary, remediation) = if never_seen_usb_on_non_macos {
            (
                Severity::Info,
                "未检测到本地 usbmuxd 服务（未安装 Apple USB 驱动）".to_string(),
                "如仅使用网页副屏或 Wi-Fi 投屏可忽略此提示，或启动时添加 --no-usb 关闭监听；若需有线连接 iPad，请安装并启动 Apple Mobile Device Service / usbmuxd。".to_string(),
            )
        } else {
            (
                Severity::Warn,
                "USB 有线监听服务（usbmuxd）当前离线".to_string(),
                if rt.usb_usbmuxd_reconnects >= USB_RECONNECT_WARN_THRESHOLD {
                    format!(
                        "已连续重连失败 {} 次仍未连上 usbmuxd。{} 如不需要有线连接可在启动参数添加 --no-usb。",
                        rt.usb_usbmuxd_reconnects,
                        usb_usbmuxd_os_hint(rt.os.as_str())
                    )
                } else {
                    usb_usbmuxd_os_hint(rt.os.as_str()).to_string()
                },
            )
        };
        push_evidence(
            evidence_map,
            "usb_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity,
                event_id: None,
                summary,
                detail: format!(
                    "已启用 USB 模式但未能连接到 usbmuxd（累计重连尝试 {} 次）。",
                    rt.usb_usbmuxd_reconnects
                ),
                remediation,
                source_hint: "src/transport/usbmux.rs".into(),
                count: rt.usb_usbmuxd_reconnects.max(1) as usize,
            },
        );
    }
    if rt.usb_usbmuxd_up
        && rt.usb_attached_devices > 0
        && rt.active_usb_sessions == 0
        && rt.usb_connect_refused >= 3
    {
        let sev = if symptom == DiagnosticSymptom::CannotConnect {
            Severity::Warn
        } else {
            Severity::Info
        };
        push_evidence(
            evidence_map,
            "usb_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                event_id: None,
                summary: format!(
                    "已检测到 {} 台 USB 设备接入，但 iPad 客户端尚未就绪（端口 2345 拒连 {} 次）",
                    rt.usb_attached_devices, rt.usb_connect_refused
                ),
                detail: "物理数据线与 usbmuxd 均正常，但 iPad 端未监听 PeerTalk 2345 端口。".into(),
                remediation: "请解锁 iPad、点按「信任此电脑」并打开 iPad 投屏客户端 App。".into(),
                source_hint: "src/transport/usbmux.rs".into(),
                count: rt.usb_connect_refused as usize,
            },
        );
    }
    if rt.usb_detach_events >= 3 {
        push_evidence(
            evidence_map,
            "usb_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!(
                    "USB 物理链路频繁闪断（累计拔出/断开 {} 次）",
                    rt.usb_detach_events
                ),
                detail: "短时间内检测到多次 USB 设备 Detached，通常由数据线老化、转接头接触不良或扩展坞供电不足引起。".into(),
                remediation: "更换支持高速数据传输的 USB-C/Lightning 线缆，并尽量直连电脑主板接口。".into(),
                source_hint: "src/transport/usbmux.rs".into(),
                count: rt.usb_detach_events as usize,
            },
        );
    }
    if rt.usb_connect_io_errors >= 3 || rt.usb_disconnect_errors >= 2 {
        push_evidence(
            evidence_map,
            "usb_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!(
                    "USB 通道出现多次读写或建连错误（建连 IO 错 {} 次，异常断开 {} 次）",
                    rt.usb_connect_io_errors, rt.usb_disconnect_errors
                ),
                detail: "PeerTalk 数据流在传输或握手期间发生读写超时/重置，可能导致画面卡顿或掉线。".into(),
                remediation: "检查 USB 线缆与主机接口稳定性，必要时重插数据线或重启 usbmuxd。".into(),
                source_hint: "src/transport/usbmux.rs".into(),
                count: (rt.usb_connect_io_errors + rt.usb_disconnect_errors) as usize,
            },
        );
    }
}

fn probe_web_stream(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if rt.low_power && effective_low_power_policy(rt).pause_web_sharing {
        return;
    }
    if rt.view_token_enabled && rt.max_web_viewers > 0 && !rt.viewer_listener_active {
        push_evidence(
            evidence_map,
            "web_stream",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "对外浏览器观看已启用但观看端口未在监听".into(),
                detail: format!("上限={} · 口令=已设置 · 端口监听=关", rt.max_web_viewers),
                remediation: "前往「在线连接」尝试先暂停再恢复观看，或重启 idis 重新绑定端口。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    } else if (!rt.view_token_enabled || rt.max_web_viewers == 0 || !rt.viewer_listener_active)
        && symptom == DiagnosticSymptom::CannotConnect
    {
        push_evidence(
            evidence_map,
            "web_stream",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "对外浏览器观看当前未开启或已暂停".into(),
                detail: format!(
                    "口令={} · 上限={} · 端口监听={}",
                    if rt.view_token_enabled { "已设置" } else { "未设置" },
                    rt.max_web_viewers,
                    if rt.viewer_listener_active { "开" } else { "关" }
                ),
                remediation: "前往「在线连接」点击「开启观看 / 恢复观看」即可重新生成扫码链接。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    }
}

fn probe_congestion_and_pause(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    let (total_frames, drop_ratio, drop_tier) = compute_drop_congestion(rt);
    if rt.max_abr_tier > 0 || drop_tier > 0 {
        let usb_only = rt.active_usb_sessions > 0
            && rt.active_ipad_sessions > 0
            && rt.active_usb_sessions >= rt.active_ipad_sessions;
        let (node_id, detail, remediation) = if usb_only {
            (
                "usb_transport",
                "USB 通道出现编码/解码排队或线缆带宽受限，触发了自适应降档与丢帧。",
                "检查 USB 数据线与主机接口速率，或在「全局配置」适当调低分辨率/码率以减轻 iPad 解码压力。",
            )
        } else {
            (
                "wifi_transport",
                "局域网带宽波动或 RTT 升高会触发降档与丢帧。",
                "靠近路由器、切至 5GHz Wi-Fi 或改用 USB 数据线直连，也可适当调低码率。",
            )
        };
        let summary = if total_frames >= 20 && drop_ratio >= 0.01 {
            format!(
                "检测到传输拥塞信号（ABR 档位 T{} · 累计丢帧 {} / {:.1}%）",
                rt.max_abr_tier,
                rt.total_dropped_frames,
                drop_ratio * 100.0
            )
        } else {
            format!(
                "检测到传输拥塞信号（ABR 档位 T{} · 累计丢帧 {}）",
                rt.max_abr_tier, rt.total_dropped_frames
            )
        };
        push_evidence(
            evidence_map,
            node_id,
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary,
                detail: detail.into(),
                remediation: remediation.into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: 1,
            },
        );
    }
    if rt.any_session_paused && symptom == DiagnosticSymptom::BlackScreen {
        push_evidence(
            evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Info,
                event_id: None,
                summary: "当前存在处于「已暂停」状态的 iPad 投屏会话".into(),
                detail: "可能由边缘手势暂停或主机锁屏暂停触发。".into(),
                remediation: "通过边缘手势恢复投屏，或断开后重连。".into(),
                source_hint: "src/session/flow_control.rs".into(),
                count: 1,
            },
        );
    }
}

fn probe_input_gestures(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if rt.input_dropped_no_permission > 0 && !rt.accessibility_granted {
        push_evidence(
            evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!(
                    "已有 {} 次远程输入因缺少系统权限被丢弃",
                    rt.input_dropped_no_permission
                ),
                detail: "主机收到了远程点击/按键，但无法注入到操作系统。".into(),
                remediation: "请授予系统「辅助功能」权限。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: rt.input_dropped_no_permission as usize,
            },
        );
    }
    if !rt.allow_input && (rt.input_dropped_view_only > 0 || symptom == DiagnosticSymptom::InputFailed)
    {
        let sev = if symptom == DiagnosticSymptom::InputFailed {
            Severity::Warn
        } else {
            Severity::Info
        };
        push_evidence(
            evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                event_id: None,
                summary: "全局「远程控屏」总开关当前为关闭状态（仅观看）".into(),
                detail: format!(
                    "当前处于仅观看模式（已忽略只读输入 {} 次）。",
                    rt.input_dropped_view_only
                ),
                remediation: "点击顶部状态条「远程控屏」开启总开关，并在「在线连接」为对应观众点「允许控屏」。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: 1,
            },
        );
    }
    if rt.input_decode_errors > 0 {
        push_evidence(
            evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!("发生 {} 次远程输入数据包解码失败", rt.input_decode_errors),
                detail: "请反馈日志与客户端版本给开发者排查协议兼容问题。".into(),
                remediation: "尝试重连设备，若持续出现请点击下方按钮提交 Issue。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: rt.input_decode_errors as usize,
            },
        );
    }
}

fn probe_p2p_and_screenshot(rt: &RuntimeDiagnosticInput, evidence_map: &mut EvidenceMap) {
    if rt.p2p_enabled
        && (rt.p2p_fallback_viewers > 0
            || (rt.p2p_total_viewers >= 2 && rt.p2p_inactive_reason.is_some()))
    {
        let reason = rt
            .p2p_inactive_reason
            .as_deref()
            .unwrap_or("部分观众已回退直连");
        let transient_p2p_state = rt.p2p_fallback_viewers == 0
            && matches!(
                reason,
                "WebRTC 握手中" | "等待周期重平衡" | "无可用前台/中继节点"
            );
        push_evidence(
            evidence_map,
            "p2p_relay",
            DiagnosticEvidence {
                kind: "live_state",
                severity: if transient_p2p_state {
                    Severity::Info
                } else {
                    Severity::Warn
                },
                event_id: None,
                summary: format!("局域网 P2P 接力未完全激活或发生回退（{reason}）"),
                detail: format!(
                    "在线 {} 位观众中，{} 位曾发生 P2P 回退直连。",
                    rt.p2p_total_viewers, rt.p2p_fallback_viewers
                ),
                remediation: "已自动回退 WS 直连保底；如局域网屏蔽 WebRTC，可在「全局配置」关闭 P2P。".into(),
                source_hint: "src/web/p2p.rs".into(),
                count: rt.p2p_fallback_viewers.max(1),
            },
        );
    }
    if let Some(ref err) = rt.auto_screenshot_error {
        if !err.trim().is_empty() {
            push_evidence(
                evidence_map,
                "config_lifecycle",
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: Severity::Warn,
                    event_id: None,
                    summary: "持续截屏最近一次执行报错".into(),
                    detail: scrub_text(err),
                    remediation: "检查「全局配置 → 截屏保存路径」写入权限及目标屏幕是否在线。".into(),
                    source_hint: "src/session/auto_screenshot.rs".into(),
                    count: 1,
                },
            );
        }
    }
}

fn probe_hotkeys_mask_and_annotations(
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    if !rt.global_hotkey_failures.is_empty() {
        let sample: Vec<String> = rt
            .global_hotkey_failures
            .iter()
            .take(8)
            .map(|k| scrub_text(k))
            .collect();
        push_evidence(
            evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!(
                    "有 {} 条全局快捷键注册失败（可能与系统或其他应用冲突）",
                    rt.global_hotkey_failures.len()
                ),
                detail: format!("注册失败的按键组合：{}", sample.join("、")),
                remediation: "请在「操控手势 → 快捷键管理」中为冲突的快捷键更换按键组合，或停用不需要的条目。".into(),
                source_hint: "src/session/web_screen/mod.rs".into(),
                count: rt.global_hotkey_failures.len(),
            },
        );
    }
    if rt.window_mask_active_rules > 0 && !rt.window_mask_overlay_supported {
        push_evidence(
            evidence_map,
            "window_share",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "当前平台不支持原生窗口遮罩层，已启用的窗口遮罩规则无法实时生效".into(),
                detail: format!(
                    "已配置 {} 条生效中的遮罩规则（当前匹配 {} 个窗口），但系统不支持原生窗口遮罩叠加层。",
                    rt.window_mask_active_rules, rt.window_mask_matched_windows
                ),
                remediation: "实时原生窗口遮罩目前仅支持 macOS；在当前平台请优先使用单窗口共享或提前隐藏敏感窗口。".into(),
                source_hint: "src/session/web_screen/mod.rs".into(),
                count: rt.window_mask_active_rules,
            },
        );
    }
    if rt.annotation_pending_requests > 0 {
        push_evidence(
            evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Info,
                event_id: None,
                summary: format!(
                    "有 {} 位观众正在等待屏幕涂鸦权限审批",
                    rt.annotation_pending_requests
                ),
                detail: "管理员开启「涂鸦需审批」后，观众需获得放行才能在共享画面上标注。".into(),
                remediation: "前往「在线连接」或页面顶部审批横幅，点击「允许涂鸦」或「拒绝」。".into(),
                source_hint: "src/session/annotation.rs".into(),
                count: rt.annotation_pending_requests,
            },
        );
    }
}

fn collect_live_runtime_probes(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
) {
    probe_permissions(symptom, rt, evidence_map);
    probe_display_and_sidecar(symptom, rt, evidence_map);
    probe_capture_crash_and_config(symptom, rt, evidence_map);
    probe_linux_capture_env(rt, evidence_map);
    probe_auth_and_wifi_lan(symptom, rt, evidence_map);
    probe_windows_firewall(symptom, rt, evidence_map);
    probe_linux_firewall(symptom, rt, evidence_map);
    probe_usb_transport(symptom, rt, evidence_map);
    probe_web_stream(symptom, rt, evidence_map);
    probe_congestion_and_pause(symptom, rt, evidence_map);
    probe_input_gestures(symptom, rt, evidence_map);
    probe_p2p_and_screenshot(rt, evidence_map);
    probe_hotkeys_mask_and_annotations(rt, evidence_map);
}

// Live-state recovery overrides: when real-time OS/session probes prove a previous transient
// fault has already recovered, downgrade stale logs inside the 5-minute window to `Info`
// so users see a green/healthy state immediately after fixing the problem.
fn is_recovered_by_live_state(rt: &RuntimeDiagnosticInput, code: LogCode) -> bool {
    match code {
        LogCode::ScreenRecordingDenied
        | LogCode::MacScPermissionDenied
        | LogCode::MacScProbeDenied => rt.screen_recording_required && rt.screen_recording_granted,
        LogCode::AccessibilityNotGranted | LogCode::RemoteInputDroppedNoPermission => {
            rt.accessibility_required && rt.accessibility_granted
        }
        LogCode::UsbUsbmuxdUnavailable => {
            rt.usb_enabled && rt.usb_usbmuxd_up && rt.active_usb_sessions > 0
        }
        LogCode::WifiServerStartFailed => {
            rt.wifi_enabled && rt.active_ipad_sessions > rt.active_usb_sessions
        }
        LogCode::WebViewerListenerBindFailed => {
            rt.viewer_listener_active && rt.active_web_viewers > 0
        }
        _ => false,
    }
}

fn push_code_evidence(
    rt: &RuntimeDiagnosticInput,
    evidence_map: &mut EvidenceMap,
    code: LogCode,
    is_recent: bool,
    style: &CodeEvidenceStyle,
    detail: String,
) {
    let mut stack = vec![code];
    while let Some(c) = stack.pop() {
        let Some(diag) = c.diagnostic() else {
            continue;
        };
        let recovered = is_recent && is_recovered_by_live_state(rt, c);
        let effective_sev = if is_recent && !recovered {
            diag.severity
        } else {
            // Historical (>5 min ago) or already-recovered fault: keep as low-noise Info.
            Severity::Info
        };
        push_evidence(
            evidence_map,
            diag.node_id,
            DiagnosticEvidence {
                kind: if is_recent {
                    style.kind_recent
                } else {
                    style.kind_hist
                },
                severity: effective_sev,
                event_id: Some(c.as_str().to_string()),
                summary: if recovered {
                    format!("{}（已恢复）", diag.summary)
                } else if is_recent {
                    diag.summary.to_string()
                } else {
                    format!("{}{}", diag.summary, style.hist_suffix)
                },
                detail: detail.clone(),
                remediation: diag.remediation.to_string(),
                source_hint: diag.source_hint.to_string(),
                count: 1,
            },
        );
        if let Some(extra) = diag.also_implicates {
            stack.push(extra);
        }
    }
}

fn ingest_log_entries(
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    recent_cutoff: u64,
    evidence_map: &mut EvidenceMap,
) {
    let style = CodeEvidenceStyle {
        kind_recent: "recent_log",
        kind_hist: "history_log",
        hist_suffix: "（历史记录）",
    };
    for entry in logs {
        let Some(code) = entry
            .event_id
            .as_deref()
            .and_then(LogCode::from_code_str)
            .or_else(|| LogCode::extract_from_message(&entry.message))
        else {
            continue;
        };
        let is_recent = entry.ts == 0 || entry.ts >= recent_cutoff;
        let clean_detail = truncate_chars(&scrub_text(&entry.message), 160);
        push_code_evidence(rt, evidence_map, code, is_recent, &style, clean_detail);
    }
    fold_redundant_history_logs(evidence_map);
}

fn fold_redundant_history_logs(evidence_map: &mut EvidenceMap) {
    // When the same structured `event_id` (e.g. `IDIS-1204`) occurred both before and inside the
    // recent 5-minute window, drop the redundant `history_log` duplicate so each event shows once.
    for evs in evidence_map.values_mut() {
        let recent_ids: HashSet<String> = evs
            .iter()
            .filter(|ev| ev.kind == "recent_log")
            .filter_map(|ev| ev.event_id.clone())
            .collect();
        if recent_ids.is_empty() {
            continue;
        }
        evs.retain(|ev| {
            !(ev.kind == "history_log"
                && ev
                    .event_id
                    .as_deref()
                    .is_some_and(|id| recent_ids.contains(id)))
        });
    }
}

fn latest_web_stream_healthy_ms(trace_events: &[Value]) -> u64 {
    trace_events
        .iter()
        .filter(|ev| {
            ev.get("cat").and_then(Value::as_str) == Some("lifecycle")
                && ev.get("event").and_then(Value::as_str) == Some("web_viewer_stream_healthy")
        })
        .filter_map(|ev| ev.get("ts_unix_ms").and_then(Value::as_u64))
        .max()
        .unwrap_or(0)
}

fn is_recovered_ws_error(name: &str, ts_ms: u64, latest_healthy_ms: u64) -> bool {
    name == "ws_error" && ts_ms > 0 && latest_healthy_ms > ts_ms
}

fn is_admin_ui_mirror(ev: &Value) -> bool {
    ev.get("data")
        .and_then(|d| d.get("source"))
        .and_then(Value::as_str)
        == Some("admin_ui")
}

fn count_recent_mse_stalls(
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
    recent_cutoff_ms: u64,
) -> usize {
    // Count recent `mse_stall` events across trace + client rings (deduped against mirrored admin
    // events) so a single self-healed stall never escalates to a red root-cause alarm.
    let has_admin_client_events = !client_events.is_empty();
    let trace_stalls = trace_events
        .iter()
        .filter(|ev| {
            let ts_ms = ev.get("ts_unix_ms").and_then(Value::as_u64).unwrap_or(0);
            let is_recent = ts_ms == 0 || ts_ms >= recent_cutoff_ms;
            let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
            is_recent && name == "mse_stall" && !(has_admin_client_events && is_admin_ui_mirror(ev))
        })
        .count();
    let client_stalls = client_events
        .iter()
        .rev()
        .take(40)
        .filter(|cev| {
            let is_recent = cev.ts_ms == 0 || cev.ts_ms >= recent_cutoff_ms;
            is_recent && cev.kind == "mse_stall"
        })
        .count();
    trace_stalls + client_stalls
}

fn browser_fault_target_node(fault_kind: &str) -> &'static str {
    match fault_kind {
        "p2p_ice_failed" => "p2p_relay",
        _ => "browser_player",
    }
}

fn ingest_trace_events(
    rt: &RuntimeDiagnosticInput,
    trace_events: &[Value],
    recent_cutoff_ms: u64,
    has_admin_client_events: bool,
    recent_mse_stall_count: usize,
    latest_healthy_ms: u64,
    evidence_map: &mut EvidenceMap,
) {
    let style = CodeEvidenceStyle {
        kind_recent: "trace_event",
        kind_hist: "trace_event",
        hist_suffix: "（历史事件）",
    };
    for ev in trace_events {
        let ts_ms = ev.get("ts_unix_ms").and_then(Value::as_u64).unwrap_or(0);
        let is_recent = ts_ms == 0 || ts_ms >= recent_cutoff_ms;
        let cat = ev.get("cat").and_then(Value::as_str).unwrap_or("");
        let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
        let data_str = ev.get("data").map(|v| v.to_string()).unwrap_or_default();
        if cat == "browser_fault" || is_critical_browser_fault(name) {
            if has_admin_client_events && is_admin_ui_mirror(ev) {
                // Already submitted in `client_events` by the live Admin tab — avoid double counting.
                continue;
            }
            let (sev, sum, rem, hint) =
                classify_browser_fault_for_role(name, is_admin_trace_event(ev));
            let ws_recovered = is_recent && is_recovered_ws_error(name, ts_ms, latest_healthy_ms);
            let effective_sev = if !is_recent
                || ws_recovered
                || (name == "mse_stall" && recent_mse_stall_count < 3)
            {
                Severity::Info
            } else {
                sev
            };
            push_evidence(
                evidence_map,
                browser_fault_target_node(name),
                DiagnosticEvidence {
                    kind: "trace_event",
                    severity: effective_sev,
                    event_id: None,
                    summary: if ws_recovered {
                        format!("{sum}（已恢复）")
                    } else if is_recent {
                        sum.to_string()
                    } else {
                        format!("{sum}（历史事件）")
                    },
                    detail: truncate_chars(&scrub_text(&format!("[browser] {name}: {data_str}")), 160),
                    remediation: rem.to_string(),
                    source_hint: hint.to_string(),
                    count: 1,
                },
            );
            continue;
        }
        let Some(code) = ev
            .get("data")
            .and_then(|d| d.get("event_id"))
            .and_then(Value::as_str)
            .and_then(LogCode::from_code_str)
            .or_else(|| LogCode::from_macos_trace_event(name))
        else {
            continue;
        };
        let clean_detail = truncate_chars(&scrub_text(&format!("[{cat}] {name}: {data_str}")), 160);
        push_code_evidence(rt, evidence_map, code, is_recent, &style, clean_detail);
    }
}

fn is_transient_admin_poll_fetch(cev: &ClientDiagnosticEvent, clean_sum: &str) -> bool {
    // Transient polling `Failed to fetch` on `/api/admin/state` (e.g. daemon restart, sleep/wake,
    // or tab reload) is already recovered by the time this analyze request succeeds — keep as Info
    // instead of blaming `browser_player` as a root cause.
    cev.kind == "api_error"
        && clean_sum.contains("API 网络中断")
        && (clean_sum.contains("/api/admin/state") || clean_sum.contains("/api/auth/status"))
        && (cev.detail.contains("Failed to fetch")
            || cev.detail.contains("Load failed")
            || cev.detail.contains("无法连接"))
}

fn ingest_client_events(
    client_events: &[ClientDiagnosticEvent],
    recent_cutoff_ms: u64,
    recent_mse_stall_count: usize,
    latest_healthy_ms: u64,
    evidence_map: &mut EvidenceMap,
) {
    // Read newest 40 events (frontend ring appends newest at tail).
    for cev in client_events.iter().rev().take(40) {
        let is_recent = cev.ts_ms == 0 || cev.ts_ms >= recent_cutoff_ms;
        let is_admin = is_admin_client_event(cev);
        let (sev, default_sum, rem, hint) = classify_browser_fault_for_role(&cev.kind, is_admin);
        let clean_sum = if cev.summary.trim().is_empty() || (is_admin && cev.kind == "tab_crash") {
            default_sum.to_string()
        } else {
            truncate_chars(&scrub_text(cev.summary.trim()), 100)
        };
        let ws_recovered = is_recent && is_recovered_ws_error(&cev.kind, cev.ts_ms, latest_healthy_ms);
        let effective_sev = if !is_recent
            || ws_recovered
            || is_transient_admin_poll_fetch(cev, &clean_sum)
            || (cev.kind == "mse_stall" && recent_mse_stall_count < 3)
        {
            Severity::Info
        } else {
            sev
        };
        push_evidence(
            evidence_map,
            browser_fault_target_node(&cev.kind),
            DiagnosticEvidence {
                kind: "client_event",
                severity: effective_sev,
                event_id: None,
                summary: if ws_recovered {
                    format!("{clean_sum}（已恢复）")
                } else if is_recent {
                    clean_sum
                } else {
                    format!("{clean_sum}（历史记录）")
                },
                detail: truncate_chars(&scrub_text(&cev.detail), 160),
                remediation: rem.to_string(),
                source_hint: hint.to_string(),
                count: 1,
            },
        );
    }
}

fn score_diagnostic_nodes(
    evidence_map: &EvidenceMap,
    focus_set: &HashSet<&str>,
) -> (HashMap<&'static str, Severity>, HashMap<&'static str, u32>) {
    let mut node_status: HashMap<&'static str, Severity> = HashMap::new();
    let mut node_score: HashMap<&'static str, u32> = HashMap::new();

    for spec in GRAPH_NODES {
        let evs = evidence_map.get(spec.id).map(Vec::as_slice).unwrap_or(&[]);
        let mut max_sev = Severity::Ok;
        let mut score = 0u32;
        for e in evs {
            if e.severity > max_sev {
                max_sev = e.severity;
            }
            score = score.saturating_add(e.severity.weight().saturating_mul((e.count.min(5)) as u32));
        }
        if focus_set.contains(spec.id) && max_sev >= Severity::Warn {
            score = score.saturating_add(15);
        }
        node_status.insert(spec.id, max_sev);
        node_score.insert(spec.id, score);
    }

    (node_status, node_score)
}

fn build_node_results(
    mut evidence_map: EvidenceMap,
    node_status: &HashMap<&'static str, Severity>,
    node_score: &HashMap<&'static str, u32>,
    caused_by_map: &HashMap<&'static str, Vec<&'static str>>,
    focus_set: &HashSet<&str>,
) -> (Vec<DiagnosticNodeResult>, Vec<String>, Vec<String>) {
    let mut nodes: Vec<DiagnosticNodeResult> = Vec::with_capacity(GRAPH_NODES.len());
    let mut root_cause_ids = Vec::new();
    let mut downstream_ids = Vec::new();

    for spec in GRAPH_NODES {
        let status = node_status.get(spec.id).copied().unwrap_or(Severity::Ok);
        let score = node_score.get(spec.id).copied().unwrap_or(0);
        let mut evs = evidence_map.remove(spec.id).unwrap_or_default();
        evs.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| b.count.cmp(&a.count)));
        let caused_by: Vec<String> = caused_by_map
            .get(spec.id)
            .map(|v| v.iter().map(|s| (*s).to_string()).collect())
            .unwrap_or_default();
        let role = if status >= Severity::Warn {
            if caused_by.is_empty() {
                root_cause_ids.push(spec.id.to_string());
                "root_cause".to_string()
            } else {
                downstream_ids.push(spec.id.to_string());
                "downstream".to_string()
            }
        } else if status == Severity::Info {
            "historical".to_string()
        } else {
            "healthy".to_string()
        };
        let remediation = evs
            .first()
            .map(|e| e.remediation.clone())
            .unwrap_or_else(|| spec.default_hint.to_string());

        nodes.push(DiagnosticNodeResult {
            id: spec.id.to_string(),
            label: spec.label.to_string(),
            short_label: spec.short_label.to_string(),
            layer: spec.layer,
            status,
            role,
            score,
            symptom_relevant: focus_set.is_empty() || focus_set.contains(spec.id),
            caused_by,
            source_files: spec.source_files.iter().map(|s| (*s).to_string()).collect(),
            remediation,
            evidence: evs,
        });
    }

    // Sort root_cause_ids & downstream_ids by score descending for deterministic ranking
    let score_lookup: HashMap<String, u32> = nodes.iter().map(|n| (n.id.clone(), n.score)).collect();
    root_cause_ids.sort_by(|a, b| {
        score_lookup
            .get(b)
            .copied()
            .unwrap_or(0)
            .cmp(&score_lookup.get(a).copied().unwrap_or(0))
    });
    downstream_ids.sort_by(|a, b| {
        score_lookup
            .get(b)
            .copied()
            .unwrap_or(0)
            .cmp(&score_lookup.get(a).copied().unwrap_or(0))
    });

    (nodes, root_cause_ids, downstream_ids)
}

fn build_edge_results(node_status: &HashMap<&'static str, Severity>) -> Vec<DiagnosticEdgeResult> {
    let rank_lookup: HashMap<&'static str, u8> =
        GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
    GRAPH_EDGES
        .iter()
        .map(|e| {
            let from_sev = node_status.get(e.from).copied().unwrap_or(Severity::Ok);
            let to_sev = node_status.get(e.to).copied().unwrap_or(Severity::Ok);
            let from_rank = rank_lookup.get(e.from).copied().unwrap_or(u8::MAX);
            let to_rank = rank_lookup.get(e.to).copied().unwrap_or(u8::MAX);
            DiagnosticEdgeResult {
                from: e.from.to_string(),
                to: e.to.to_string(),
                reason: e.reason.to_string(),
                active: edge_dominates(from_sev, from_rank, to_sev, to_rank),
            }
        })
        .collect()
}

fn build_report_summary(
    overall_status: Severity,
    root_cause_ids: &[String],
    downstream_ids: &[String],
) -> String {
    let label_map: BTreeMap<&str, &str> = GRAPH_NODES.iter().map(|n| (n.id, n.label)).collect();
    if !root_cause_ids.is_empty() {
        let top_labels: Vec<&str> = root_cause_ids
            .iter()
            .take(2)
            .filter_map(|id| label_map.get(id.as_str()).copied())
            .collect();
        if downstream_ids.is_empty() {
            format!(
                "定位到 {} 处疑似根因：{}",
                root_cause_ids.len(),
                top_labels.join("、")
            )
        } else {
            format!(
                "定位到 {} 处疑似根因（{}），并连带影响 {} 个下游模块",
                root_cause_ids.len(),
                top_labels.join("、"),
                downstream_ids.len()
            )
        }
    } else if overall_status == Severity::Info {
        "当前运行状态正常，仅检测到少量常规状态提示或早期历史记录".to_string()
    } else {
        "未在当前运行态与近期日志中检测到异常（若问题刚发生，建议开启「调试日志」复现后再点击分析）"
            .to_string()
    }
}

pub fn analyze_at_with_client_events(
    now_secs: u64,
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
) -> DiagnosticReport {
    let mut evidence_map: EvidenceMap = HashMap::new();

    // 1. Strong-typed live runtime probes
    collect_live_runtime_probes(symptom, rt, &mut evidence_map);

    // 2. Time-windowed log buffer scan (strict IDIS-XXXX event ID binding + recovered-log suppression)
    let recent_cutoff = now_secs.saturating_sub(RECENT_WINDOW_SECS);
    ingest_log_entries(rt, logs, recent_cutoff, &mut evidence_map);

    // 3. Structured debug trace & browser fault events scan
    let recent_cutoff_ms = recent_cutoff.saturating_mul(1000);
    let recent_mse_stall_count =
        count_recent_mse_stalls(trace_events, client_events, recent_cutoff_ms);
    let latest_healthy_ms = latest_web_stream_healthy_ms(trace_events);
    ingest_trace_events(
        rt,
        trace_events,
        recent_cutoff_ms,
        !client_events.is_empty(),
        recent_mse_stall_count,
        latest_healthy_ms,
        &mut evidence_map,
    );
    ingest_client_events(
        client_events,
        recent_cutoff_ms,
        recent_mse_stall_count,
        latest_healthy_ms,
        &mut evidence_map,
    );

    // 3c. Quantitative resolution, decode & network tuning advisor
    let recommended_tuning = compute_tuning_recommendations(
        symptom,
        rt,
        logs,
        trace_events,
        client_events,
        recent_cutoff,
        recent_cutoff_ms,
        &mut evidence_map,
    );

    // 4. Node scoring, causal root-cause attribution & report assembly
    let focus_set: HashSet<&str> = symptom.focus_nodes().iter().copied().collect();
    let (node_status, node_score) = score_diagnostic_nodes(&evidence_map, &focus_set);
    // Determine causal attribution using strict total-order dominance on (Severity, -topo_rank):
    // guarantees the active dominance graph is ALWAYS a strict DAG (zero mutual-suppression cycles),
    // so any non-empty set of >= Warn nodes ALWAYS yields >= 1 root_cause (verified by TLA+).
    let caused_by_map = compute_causal_attribution(&node_status);
    let (nodes, root_cause_ids, downstream_ids) = build_node_results(
        evidence_map,
        &node_status,
        &node_score,
        &caused_by_map,
        &focus_set,
    );
    let edges = build_edge_results(&node_status);
    let overall_status = nodes
        .iter()
        .map(|n| n.status)
        .max()
        .unwrap_or(Severity::Ok);
    let summary = build_report_summary(overall_status, &root_cause_ids, &downstream_ids);

    let (issue_title, feedback_markdown, issue_url) = build_feedback_and_issue_url(
        symptom,
        overall_status,
        &summary,
        rt,
        &nodes,
        &root_cause_ids,
        &downstream_ids,
        &recommended_tuning,
        logs.len(),
        trace_events.len(),
        client_events.len(),
    );

    DiagnosticReport {
        generated_at: now_secs,
        symptom,
        symptom_label: symptom.label_zh().to_string(),
        overall_status,
        summary,
        root_cause_ids,
        downstream_ids,
        nodes,
        edges,
        analyzed_log_count: logs.len(),
        analyzed_event_count: trace_events.len(),
        analyzed_client_event_count: client_events.len(),
        has_crash_record: rt.last_crash.is_some(),
        recent_window_secs: RECENT_WINDOW_SECS,
        recommended_tuning,
        feedback_markdown,
        issue_title,
        issue_url,
    }
}

