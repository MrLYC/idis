//! Code-derived log knowledge graph & causal self-check analyzer.
//!
//! Combines strong-typed runtime state probes (permissions, lock state, config corruption,
//! capture errors, ABR/P2P/input telemetry) with time-windowed log & structured debug-trace
//! pattern matching across 13 orthogonal fault domains and directed causal propagation edges.
//!
//! All output excerpts and pre-filled GitHub Issue reports are strictly scrubbed through
//! `crate::debug_trace` sanitizers to guarantee zero PII leakage.

use crate::debug_trace::{redact_bundle_network_text, sanitize_log_message};
use crate::web::LogEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const GITHUB_NEW_ISSUE_BASE: &str = "https://github.com/MrLYC/idis/issues/new";
const RECENT_WINDOW_SECS: u64 = 300;
const CRASH_RECENT_WINDOW_SECS: u64 = 7 * 24 * 3600;
const MAX_EVIDENCE_PER_NODE: usize = 6;
const MAX_ISSUE_BODY_CHARS: usize = 3600;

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
    "p2p_ice_failed",
    "api_error",
];

pub fn is_critical_browser_fault(event_name: &str) -> bool {
    CRITICAL_BROWSER_FAULTS.contains(&event_name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashRecord {
    pub ts: u64,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub location: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientDiagnosticEvent {
    #[serde(default)]
    pub ts_ms: u64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub detail: String,
}

/// Default local path for privacy-sanitized panic crash record (`~/.config/idis-last-crash.log`).
pub fn default_crash_log_path() -> PathBuf {
    crate::user_config::default_config_path()
        .as_deref()
        .and_then(|p| crash_log_path_for(Some(p)))
        .unwrap_or_else(|| std::env::temp_dir().join("idis-last-crash.log"))
}

/// Resolve crash log path alongside the active `idis.yaml` config file (returns `None` in memory-only mode).
pub fn crash_log_path_for(config_path: Option<&Path>) -> Option<PathBuf> {
    config_path
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join("idis-last-crash.log"))
}

pub fn write_crash_record_to(path: &Path, location: &str, message: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rec = CrashRecord {
        ts,
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        location: truncate_chars(&scrub_text(location), 160),
        message: truncate_chars(&scrub_text(message), 400),
    };
    let Ok(json) = serde_json::to_string_pretty(&rec) else {
        return;
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
        {
            let _ = f.write_all(json.as_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(path, json);
    }
}

/// Install a local-only, privacy-sanitized panic hook replacing remote Sentry crash uploads.
pub fn install_panic_hook(path: PathBuf) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        write_crash_record_to(&path, &loc, &msg);
        prev(info);
    }));
}

pub fn read_last_crash_record(path: &Path) -> Option<CrashRecord> {
    let raw = std::fs::read_to_string(path).ok()?;
    let rec: CrashRecord = serde_json::from_str(&raw).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if rec.ts > 0 && now.saturating_sub(rec.ts) > CRASH_RECENT_WINDOW_SECS {
        return None;
    }
    Some(rec)
}

pub fn clear_last_crash_record(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Error,
}

impl Severity {
    fn weight(self) -> u32 {
        match self {
            Severity::Ok => 0,
            Severity::Info => 1,
            Severity::Warn => 10,
            Severity::Error => 30,
        }
    }

    fn zh_label(self) -> &'static str {
        match self {
            Severity::Ok => "正常",
            Severity::Info => "提示",
            Severity::Warn => "警告",
            Severity::Error => "异常",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSymptom {
    #[default]
    Auto,
    BlackScreen,
    LagStutter,
    CannotConnect,
    InputFailed,
    WindowOrVd,
}

impl DiagnosticSymptom {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "black_screen" | "black" | "no_video" => Self::BlackScreen,
            "lag_stutter" | "lag" | "stutter" | "freeze" => Self::LagStutter,
            "cannot_connect" | "connect" | "qr" | "network" => Self::CannotConnect,
            "input_failed" | "input" | "control" | "gesture" => Self::InputFailed,
            "window_or_vd" | "window" | "vd" | "virtual_display" => Self::WindowOrVd,
            _ => Self::Auto,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Auto => "一键全面自检",
            Self::BlackScreen => "黑屏或无画面",
            Self::LagStutter => "画面卡顿 / 掉帧 / 花屏",
            Self::CannotConnect => "无法连接 / 扫码打不开",
            Self::InputFailed => "无法控屏 / 点击或手势无效",
            Self::WindowOrVd => "单窗口或虚拟屏异常",
        }
    }

    fn focus_nodes(self) -> &'static [&'static str] {
        match self {
            Self::Auto => &[],
            Self::BlackScreen => &[
                "permissions",
                "capture_macos",
                "capture_ffmpeg",
                "virtual_display",
                "window_share",
                "auth_lock",
                "web_stream",
                "browser_player",
            ],
            Self::LagStutter => &[
                "wifi_transport",
                "capture_macos",
                "capture_ffmpeg",
                "p2p_relay",
                "web_stream",
                "browser_player",
                "config_lifecycle",
            ],
            Self::CannotConnect => &[
                "auth_lock",
                "wifi_transport",
                "usb_transport",
                "web_stream",
                "browser_player",
                "config_lifecycle",
            ],
            Self::InputFailed => &[
                "permissions",
                "input_gestures",
                "virtual_display",
                "auth_lock",
                "browser_player",
            ],
            Self::WindowOrVd => &[
                "window_share",
                "virtual_display",
                "permissions",
                "capture_macos",
                "web_stream",
                "browser_player",
            ],
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NodeSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub short_label: &'static str,
    /// Layout column: 0 = Foundations/Policy, 1 = Capture/Screens, 2 = Transport/Distribution/Input
    pub layer: u8,
    /// Unique strict topological tie-break rank (0..N-1) so equal-severity causal dominance
    /// induces a strict partial order (DAG) even when `GRAPH_EDGES` contains feedback cycles.
    /// Formally verified by `docs/tla/DiagnosticsCausalGraph.tla`.
    pub topo_rank: u8,
    pub source_files: &'static [&'static str],
    pub default_hint: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct EdgeSpec {
    pub from: &'static str,
    pub to: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct LogPatternRule {
    node_id: &'static str,
    pattern: &'static str,
    severity: Severity,
    summary: &'static str,
    remediation: &'static str,
    source_hint: &'static str,
}

pub const GRAPH_NODES: &[NodeSpec] = &[
    NodeSpec {
        id: "permissions",
        label: "系统权限门禁",
        short_label: "系统权限",
        layer: 0,
        topo_rank: 1,
        source_files: &["src/platform/macos.rs", "macos/bridge.m", "src/session/data_channel.rs"],
        default_hint: "检查系统「屏幕录制」与「辅助功能」授权并在授权后重启或重检。",
    },
    NodeSpec {
        id: "config_lifecycle",
        label: "配置持久化与省电周期",
        short_label: "配置/周期",
        layer: 0,
        topo_rank: 0,
        source_files: &["src/session/config_store.rs", "src/user_config.rs", "src/main.rs"],
        default_hint: "检查 ~/.config/idis.yaml 语法是否损坏，或是否开启了极简省电模式。",
    },
    NodeSpec {
        id: "auth_lock",
        label: "审批、鉴权与主机锁屏",
        short_label: "审批/锁屏",
        layer: 0,
        topo_rank: 2,
        source_files: &["src/session/lock_policy.rs", "src/trust.rs", "src/web/routes.rs"],
        default_hint: "确认主机是否锁屏触发了锁屏策略、是否有待审批请求，或观看口令已变更。",
    },
    NodeSpec {
        id: "virtual_display",
        label: "虚拟屏与分辨率拓扑",
        short_label: "虚拟屏拓扑",
        layer: 1,
        topo_rank: 3,
        source_files: &["macos/bridge.m", "src/session/window_routing.rs", "src/session/handshake.rs"],
        default_hint: "在系统显示器设置中核对虚拟屏排列与缩放，必要时重建虚拟屏或重置画质。",
    },
    NodeSpec {
        id: "window_share",
        label: "单窗口采集与屏幕路由",
        short_label: "单窗/路由",
        layer: 1,
        topo_rank: 4,
        source_files: &["macos/bridge.m", "src/session/web_screen.rs", "src/session/flow_control.rs"],
        default_hint: "确保共享的应用窗口未被关闭或最小化，刷新窗口列表后重新选择。",
    },
    NodeSpec {
        id: "capture_macos",
        label: "macOS 原生采集与编码",
        short_label: "macOS 采集",
        layer: 1,
        topo_rank: 5,
        source_files: &["macos/bridge.m", "src/platform/macos.rs", "src/session/data_channel.rs"],
        default_hint: "ScreenCaptureKit / VideoToolbox 异常时可先确认录屏权限，再尝试重连画面或重启 idis。",
    },
    NodeSpec {
        id: "capture_ffmpeg",
        label: "FFmpeg / 跨平台采集",
        short_label: "FFmpeg采集",
        layer: 1,
        topo_rank: 6,
        source_files: &[
            "src/platform/ffmpeg_capture.rs",
            "src/platform/windows.rs",
            "src/platform/linux.rs",
            "src/session/auto_screenshot.rs",
        ],
        default_hint: "检查 FFmpeg 可执行路径、Windows 显卡驱动/DXGI 状态或 Linux X11 会话环境。",
    },
    NodeSpec {
        id: "usb_transport",
        label: "USB / usbmuxd 隧道",
        short_label: "USB 通道",
        layer: 2,
        topo_rank: 7,
        source_files: &["src/transport/usbmux.rs", "src/session/handshake.rs"],
        default_hint: "检查数据线与 iPad 信任弹窗；Windows 需安装 Apple 移动设备驱动 (usbmuxd)。",
    },
    NodeSpec {
        id: "wifi_transport",
        label: "Wi-Fi / Bonjour 与 ABR",
        short_label: "Wi-Fi/ABR",
        layer: 2,
        topo_rank: 8,
        source_files: &["src/transport/wifi.rs", "src/platform/mdns.rs", "src/session/data_channel.rs"],
        default_hint: "确认主机与设备在同一局域网、系统防火墙未拦截数据端口，并核对弱网丢帧情况。",
    },
    NodeSpec {
        id: "web_stream",
        label: "网页端口、WS 与视频流",
        short_label: "网页画面流",
        layer: 2,
        topo_rank: 9,
        source_files: &["src/web/mod.rs", "src/web/ws_stream.rs", "src/session/web_screen.rs"],
        default_hint: "核对「连接与总览」中浏览器观看是否已开启，局域网设备能否访问随机观看端口。",
    },
    NodeSpec {
        id: "p2p_relay",
        label: "局域网 WebRTC P2P 接力",
        short_label: "P2P 接力",
        layer: 2,
        topo_rank: 11,
        source_files: &["src/web/p2p.rs", "src/web/ws_stream.rs"],
        default_hint: "P2P 接力异常时会自动回退到 WS 直连；如频繁卡顿可在「显示与手势 → 进阶调优」中关闭 P2P。",
    },
    NodeSpec {
        id: "input_gestures",
        label: "远程键鼠控屏与手势",
        short_label: "控屏/手势",
        layer: 2,
        topo_rank: 10,
        source_files: &["src/session/data_channel.rs", "src/session/web_screen.rs", "src/session/gestures.rs"],
        default_hint: "确认全局「远程控屏」已开启、对应观众已授予控屏权且系统辅助功能权限已放行。",
    },
    NodeSpec {
        id: "browser_player",
        label: "浏览器渲染 / MSE / PiP",
        short_label: "浏览器/MSE",
        layer: 2,
        topo_rank: 12,
        source_files: &[
            "src/web/viewer.html",
            "web-ui/src/player/directPipController.mjs",
            "web-ui/src/player/fmp4Core.mjs",
            "web-ui/src/App.tsx",
        ],
        default_hint: "如浏览器解码或画中画异常，尝试刷新页面、更换 Chrome/Safari 或点击「重连画面」。",
    },
];

pub const GRAPH_EDGES: &[EdgeSpec] = &[
    EdgeSpec { from: "permissions", to: "capture_macos", reason: "缺少录屏权限会直接阻断 macOS 采集" },
    EdgeSpec { from: "permissions", to: "input_gestures", reason: "缺少辅助功能权限会导致键鼠注入被系统丢弃" },
    EdgeSpec { from: "config_lifecycle", to: "permissions", reason: "配置损坏或省电模式会影响权限提示与运行策略" },
    EdgeSpec { from: "config_lifecycle", to: "virtual_display", reason: "分辨率/HiDPI 配置变更会触发虚拟屏重配" },
    EdgeSpec { from: "config_lifecycle", to: "auth_lock", reason: "YAML 损坏进入只读保护后信任与策略变更无法落盘" },
    EdgeSpec { from: "config_lifecycle", to: "capture_ffmpeg", reason: "FFmpeg 路径配置错误会导致跨平台采集启动失败" },
    EdgeSpec { from: "auth_lock", to: "capture_macos", reason: "主机锁屏策略会暂停或停止采集" },
    EdgeSpec { from: "auth_lock", to: "capture_ffmpeg", reason: "主机锁屏或桌面切换会中断 FFmpeg 采集" },
    EdgeSpec { from: "auth_lock", to: "wifi_transport", reason: "锁屏断开或未通过审批会拒绝 Wi-Fi 会话" },
    EdgeSpec { from: "auth_lock", to: "web_stream", reason: "口令失效、锁屏断开或未审批会关闭网页流" },
    EdgeSpec { from: "virtual_display", to: "capture_macos", reason: "虚拟屏创建失败或拓扑漂移会引发采集空帧/重建" },
    EdgeSpec { from: "virtual_display", to: "input_gestures", reason: "虚拟屏边界异常会导致远程点击坐标错位" },
    EdgeSpec { from: "virtual_display", to: "web_stream", reason: "虚拟屏销毁会停止对应的按需网页流" },
    EdgeSpec { from: "window_share", to: "web_stream", reason: "共享窗口关闭或不可见会导致网页单窗画面中断" },
    EdgeSpec { from: "capture_macos", to: "wifi_transport", reason: "上游采集/编码终止会导致 iPad 推流中断" },
    EdgeSpec { from: "capture_macos", to: "usb_transport", reason: "上游采集/编码终止会导致 USB 推流中断" },
    EdgeSpec { from: "capture_macos", to: "web_stream", reason: "上游采集/编码异常会导致网页端黑屏或断流" },
    EdgeSpec { from: "capture_ffmpeg", to: "wifi_transport", reason: "FFmpeg 异常退出会关闭 iPad 帧通道" },
    EdgeSpec { from: "capture_ffmpeg", to: "web_stream", reason: "FFmpeg 异常退出会导致网页端无画面" },
    EdgeSpec { from: "wifi_transport", to: "capture_macos", reason: "网络拥塞触发 ABR 动态降档调整采集编码" },
    EdgeSpec { from: "usb_transport", to: "virtual_display", reason: "USB iPad 断连会触发虚拟屏释放与回退" },
    EdgeSpec { from: "web_stream", to: "p2p_relay", reason: "网页连接切屏或心跳超时会使 P2P 子树回退" },
    EdgeSpec { from: "p2p_relay", to: "web_stream", reason: "P2P 回退直连会增加主机网页带宽负载" },
    EdgeSpec { from: "input_gestures", to: "p2p_relay", reason: "进入远程主控的观众会退出 P2P 改走低延迟直连" },
    EdgeSpec { from: "web_stream", to: "browser_player", reason: "网页视频流中断或异常关闭会导致浏览器播放器报错" },
    EdgeSpec { from: "p2p_relay", to: "browser_player", reason: "P2P 接力卡顿或握手异常会触发播放器切换重连" },
    EdgeSpec { from: "capture_macos", to: "browser_player", reason: "上游编码参数异常或缺失关键帧会引发浏览器 MSE 解码报错" },
];

/// Verbatim log/event signature rules derived directly from `src/**/*.rs` and `macos/bridge.m`.
/// Guarded by `all_log_signature_patterns_exist_in_codebase` unit test against silent rule drift.
const LOG_RULES: &[LogPatternRule] = &[
    // 1. Permissions
    LogPatternRule {
        node_id: "permissions",
        pattern: "macOS Screen Recording permission is NOT granted",
        severity: Severity::Error,
        summary: "检测到缺少 macOS「屏幕录制」权限",
        remediation: "前往系统设置 → 隐私与安全性 → 屏幕录制，勾选 idis 后重新连接。",
        source_hint: "src/platform/macos.rs",
    },
    LogPatternRule {
        node_id: "permissions",
        pattern: "sc_permission_denied",
        severity: Severity::Error,
        summary: "ScreenCaptureKit 拒绝采集（未授予屏幕录制权限）",
        remediation: "在 macOS「屏幕录制」权限列表中开启 idis 并重启应用。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "permissions",
        pattern: "sc_probe_denied",
        severity: Severity::Error,
        summary: "录屏权限探测被系统拒绝",
        remediation: "请确认已授权 macOS「屏幕录制」权限。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "permissions",
        pattern: "OS Accessibility permission is NOT granted",
        severity: Severity::Warn,
        summary: "缺少 macOS「辅助功能」权限，远程键鼠控制将被系统忽略",
        remediation: "前往系统设置 → 隐私与安全性 → 辅助功能，勾选 idis（无需重启）。",
        source_hint: "src/session/data_channel.rs",
    },
    // 2. macOS native capture & VideoToolbox
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "sc_start_timeout",
        severity: Severity::Error,
        summary: "macOS ScreenCaptureKit 启动超时",
        remediation: "检查系统录屏权限或 WindowServer 响应状态，尝试重连或重启 idis。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "sc_restart_stopped",
        severity: Severity::Error,
        summary: "macOS 采集重启重试耗尽并已停止",
        remediation: "可能因权限撤销、显示器消失或系统休眠导致，请重新建立连接。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "vt_rebuild_failed",
        severity: Severity::Error,
        summary: "VideoToolbox 硬件 H.264 编码器重建失败",
        remediation: "尝试降低分辨率/帧率或重新连接画面，如持续复现请反馈给开发者。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "vt_encode_err",
        severity: Severity::Warn,
        summary: "VideoToolbox 单帧编码报错",
        remediation: "偶发错误会自动恢复；若持续出现请降低分辨率或码率后重试。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "sc_first_frame_watchdog",
        severity: Severity::Warn,
        summary: "macOS 采集首帧超时并触发阶梯恢复",
        remediation: "常见于目标屏幕静止或后台最小化，移动鼠标/切到前台通常可恢复出帧。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "Target window is off-screen or minimized",
        severity: Severity::Warn,
        summary: "所选 macOS 单窗口已最小化或位于其他桌面，采集无画面",
        remediation: "在 Mac 上将该窗口恢复到当前桌面并切回前台，或改选其他在前台显示的窗口。",
        source_hint: "src/web/ws_stream.rs",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "failed to start display capture/encoder:",
        severity: Severity::Error,
        summary: "显示器采集与编码管线启动失败",
        remediation: "查看上方权限或虚拟屏根因提示，确认目标显示器有效后重试。",
        source_hint: "src/session/data_channel.rs",
    },
    LogPatternRule {
        node_id: "capture_macos",
        pattern: "capture frame channel closed unexpectedly",
        severity: Severity::Warn,
        summary: "采集帧通道意外关闭，推流连接随之断开",
        remediation: "通常由上游采集或编码退出引起，请结合权限/虚拟屏日志定位。",
        source_hint: "src/session/data_channel.rs",
    },
    // 3. FFmpeg / Win & Linux
    LogPatternRule {
        node_id: "capture_ffmpeg",
        pattern: "FFmpeg capture process exited unexpectedly",
        severity: Severity::Error,
        summary: "FFmpeg 采集进程意外退出",
        remediation: "检查「全局配置 → 进阶参数」中的 FFmpeg 路径、显卡驱动及系统权限。",
        source_hint: "src/platform/ffmpeg_capture.rs",
    },
    LogPatternRule {
        node_id: "capture_ffmpeg",
        pattern: "Windows ddagrab probe timed out",
        severity: Severity::Warn,
        summary: "Windows DXGI (ddagrab) 采集探测超时",
        remediation: "系统将尝试降级到 gdigrab；建议检查显卡驱动或多显卡切换设置。",
        source_hint: "src/platform/windows.rs",
    },
    LogPatternRule {
        node_id: "capture_ffmpeg",
        pattern: "falling back to gdigrab",
        severity: Severity::Warn,
        summary: "Windows 采集已降级为 GDI (gdigrab) 模式",
        remediation: "GDI 帧率与性能低于 DXGI，如画面偏卡可检查显卡输出与锁屏服务权限。",
        source_hint: "src/platform/windows.rs",
    },
    LogPatternRule {
        node_id: "capture_ffmpeg",
        pattern: "X11 connection unavailable",
        severity: Severity::Warn,
        summary: "Linux X11 连接不可用（可能处于纯 Wayland 会话）",
        remediation: "确认已启用 XWayland 或切换至 X11 会话以获取完整屏幕采集能力。",
        source_hint: "src/platform/linux.rs",
    },
    LogPatternRule {
        node_id: "capture_ffmpeg",
        pattern: "Continuous screenshot capture failed",
        severity: Severity::Warn,
        summary: "持续截屏单次抓帧失败",
        remediation: "确认目标屏幕仍在线且截屏保存目录具备写入权限。",
        source_hint: "src/session/auto_screenshot.rs",
    },
    // 4. Virtual display & topology
    LogPatternRule {
        node_id: "virtual_display",
        pattern: "vd_create_failed",
        severity: Severity::Error,
        summary: "macOS 虚拟显示器创建失败",
        remediation: "检查是否超出系统虚拟屏上限，或尝试销毁闲置虚拟屏后重试。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "virtual_display",
        pattern: "standalone_vd_create_failed",
        severity: Severity::Error,
        summary: "独立临时虚拟屏创建失败",
        remediation: "检查系统虚拟屏额度或尝试改用常见分辨率（如 1280×720）。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "virtual_display",
        pattern: "vd_terminated",
        severity: Severity::Warn,
        summary: "系统终止了已创建的虚拟显示器",
        remediation: "通常发生在系统休眠或分辨率切换期间，重新连接即可自动重建。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "virtual_display",
        pattern: "sc_virtual_display_missing",
        severity: Severity::Warn,
        summary: "ScreenCaptureKit 暂未发现目标虚拟屏",
        remediation: "等待系统拓扑刷新或重新切换屏幕来源。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "virtual_display",
        pattern: "vd_scale_mismatch",
        severity: Severity::Warn,
        summary: "虚拟屏缩放比例与预期不一致（已触发自愈）",
        remediation: "如画面比例异常，可在「显示与手势」重新应用分辨率与 HiDPI。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "virtual_display",
        pattern: "Live video reconfigure failed:",
        severity: Severity::Warn,
        summary: "动态热更新屏幕分辨率或画质失败",
        remediation: "尝试断开后重连，或切换为标准分辨率档位。",
        source_hint: "src/session/config_store.rs",
    },
    // 5. Window share & routing
    LogPatternRule {
        node_id: "window_share",
        pattern: "sc_window_missing",
        severity: Severity::Warn,
        summary: "共享的目标应用窗口已消失或不可采集",
        remediation: "请将目标窗口切回当前桌面，或在「画面与共享」刷新窗口列表重选。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "window_share",
        pattern: "sc_window_gone_in_stream",
        severity: Severity::Warn,
        summary: "单窗口采集过程中目标窗口被关闭或移出桌面",
        remediation: "重新打开该窗口并在「画面与共享」中再次推送。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "window_share",
        pattern: "sc_window_resize_upd_err",
        severity: Severity::Warn,
        summary: "单窗口缩放后动态更新采集尺寸报错",
        remediation: "停止拖动窗口等待画面自动重建，若仍异常可重新点选该窗口。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "window_share",
        pattern: "Failed to resume custom Web capture",
        severity: Severity::Warn,
        summary: "解锁或切换后恢复自定义网页屏幕采集失败",
        remediation: "在「在线连接」中重新为观众选择目标屏幕或窗口。",
        source_hint: "src/session/web_screen.rs",
    },
    // 6. USB / usbmux
    LogPatternRule {
        node_id: "usb_transport",
        pattern: "USB PeerTalk pre-auth deadline exceeded",
        severity: Severity::Warn,
        summary: "USB PeerTalk 握手前认证超时",
        remediation: "重新插拔数据线并在 iPad 端重新打开客户端。",
        source_hint: "src/transport/usbmux.rs",
    },
    LogPatternRule {
        node_id: "usb_transport",
        pattern: "USB telemetry packet error:",
        severity: Severity::Warn,
        summary: "USB 控制通道数据包读取异常",
        remediation: "检查 USB 线缆稳定性或更换主机接口。",
        source_hint: "src/transport/usbmux.rs",
    },
    LogPatternRule {
        node_id: "usb_transport",
        pattern: "USB connection rejected: max connection limit reached",
        severity: Severity::Warn,
        summary: "USB 连接被拒：已达到最大扩展屏连接数上限",
        remediation: "在「全局配置」中调大「iPad 扩展屏上限」，或先断开闲置设备。",
        source_hint: "src/transport/usbmux.rs",
    },
    // 7. Wi-Fi / Bonjour / ABR
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "Failed to start Wi-Fi server:",
        severity: Severity::Error,
        summary: "Wi-Fi 监听端口启动失败（可能端口已被占用）",
        remediation: "检查端口是否冲突或更换 --wifi-port 启动参数。",
        source_hint: "src/main.rs",
    },
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "did not connect within 15s",
        severity: Severity::Error,
        summary: "Wi-Fi 控制通道已认证，但数据端口 15 秒内未连上（典型防火墙拦截）",
        remediation: "在系统防火墙/安全软件中放行 idis 的 Wi-Fi 数据端口，并确认无隔离 VLAN。",
        source_hint: "src/session/handshake.rs",
    },
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "Client ping/activity timeout",
        severity: Severity::Warn,
        summary: "设备心跳超时，会话已被自动回收",
        remediation: "检查 Wi-Fi 信号稳定性或 iPad 是否熄屏挂起。",
        source_hint: "src/session/handshake.rs",
    },
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "falling back to Telemetry cursor",
        severity: Severity::Info,
        summary: "UDP 光标通道发送失败，已自动降级通过 TCP 同步光标",
        remediation: "通常不影响使用；若需 120Hz 独立光标请放行局域网 UDP 流量。",
        source_hint: "src/session/data_channel.rs",
    },
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "Bonjour advertisement unavailable:",
        severity: Severity::Warn,
        summary: "局域网 Bonjour/mDNS 自动发现广播不可用",
        remediation: "不影响手动连接，可直接扫码或手动输入「连接与总览」中的 Wi-Fi IP 地址。",
        source_hint: "src/transport/wifi.rs",
    },
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "bonjour_publish_err",
        severity: Severity::Warn,
        summary: "macOS Bonjour 服务发布报错",
        remediation: "可忽略并直接使用二维码或手动输入局域网 IP 连接。",
        source_hint: "macos/bridge.m",
    },
    LogPatternRule {
        node_id: "wifi_transport",
        pattern: "ABR stream quality update failed",
        severity: Severity::Warn,
        summary: "弱网自适应 (ABR) 调整编码画质时报错",
        remediation: "网络抖动恢复后会自动重试，如持续卡顿可手动调低码率。",
        source_hint: "src/session/data_channel.rs",
    },
    // 8. Auth & Lock policy
    LogPatternRule {
        node_id: "auth_lock",
        pattern: "Failed admin login attempt",
        severity: Severity::Warn,
        summary: "管理后台出现失败的口令登录尝试",
        remediation: "核对管理员口令是否正确，注意连续输错会触发临时限流。",
        source_hint: "src/web/routes.rs",
    },
    LogPatternRule {
        node_id: "auth_lock",
        pattern: "Failed viewer passcode attempt",
        severity: Severity::Warn,
        summary: "网页观看端出现口令错误",
        remediation: "重新扫码或在「连接与总览」核对最新观看口令。",
        source_hint: "src/web/routes.rs",
    },
    LogPatternRule {
        node_id: "auth_lock",
        pattern: "Rejecting incoming handshake while host screen is locked",
        severity: Severity::Warn,
        summary: "主机处于锁屏状态，新连接已按锁屏策略被拒绝",
        remediation: "解锁主机屏幕后重连，或在「全局配置 → 锁屏后策略」中调整行为。",
        source_hint: "src/session/handshake.rs",
    },
    LogPatternRule {
        node_id: "auth_lock",
        pattern: "Host screen locked",
        severity: Severity::Info,
        summary: "检测到主机锁屏并联动触发了锁屏保护策略",
        remediation: "解锁主机后画面将按策略自动恢复（若设为断开则需重连）。",
        source_hint: "src/session/lock_policy.rs",
    },
    // 9. Web stream / WS
    LogPatternRule {
        node_id: "web_stream",
        pattern: "Failed to bind dynamic Web Viewer listener",
        severity: Severity::Error,
        summary: "独立网页观看端口绑定失败",
        remediation: "检查系统网络接口或端口权限限制，尝试重启 idis。",
        source_hint: "src/web/mod.rs",
    },
    LogPatternRule {
        node_id: "web_stream",
        pattern: "no Pong received for >45s",
        severity: Severity::Warn,
        summary: "浏览器 WebSocket 超过 45 秒无心跳响应，连接已自动关闭",
        remediation: "常见于手机熄屏、后台挂起或网络中断，切回前台点「重连画面」即可。",
        source_hint: "src/web/ws_stream.rs",
    },
    LogPatternRule {
        node_id: "web_stream",
        pattern: "Standalone capture backend terminated unexpectedly",
        severity: Severity::Error,
        summary: "独立网页副屏采集后端意外终止",
        remediation: "结合上方系统权限或虚拟屏告警排查，并尝试点击「重连画面」。",
        source_hint: "src/session/web_screen.rs",
    },
    LogPatternRule {
        node_id: "web_stream",
        pattern: "Rejected WebSocket viewer stream:",
        severity: Severity::Warn,
        summary: "网页视频流握手被服务端拒绝",
        remediation: "检查观看人数是否已满、是否处于省电模式或登录态是否已过期。",
        source_hint: "src/web/ws_stream.rs",
    },
    LogPatternRule {
        node_id: "web_stream",
        pattern: "received zero video frames after 3s",
        severity: Severity::Warn,
        summary: "网页视频流建连后 3 秒仍未收到首帧（静默零帧）",
        remediation: "检查目标窗口是否最小化、系统录屏权限是否生效，或点击重连/切换画面源。",
        source_hint: "src/web/ws_stream.rs",
    },
    LogPatternRule {
        node_id: "web_stream",
        pattern: "TLS initialization failed",
        severity: Severity::Warn,
        summary: "HTTPS / Tailscale 证书初始化失败，已自动回退为 HTTP",
        remediation: "检查 Tailscale 管理后台（DNS 页面）是否已开启 MagicDNS 与 HTTPS Certificates，或确认 --tls-cert 与 --tls-key 证书私钥匹配。",
        source_hint: "src/web/tls.rs",
    },
    // 10. P2P relay
    LogPatternRule {
        node_id: "p2p_relay",
        pattern: "fell back to WS direct",
        severity: Severity::Warn,
        summary: "浏览器 WebRTC P2P 接力已回退至 WS 直连",
        remediation: "通常由局域网隔离、mDNS 受限或中继节点切后台导致，已自动降级保底播放。",
        source_hint: "src/web/p2p.rs",
    },
    LogPatternRule {
        node_id: "p2p_relay",
        pattern: "outbound signaling channel saturated/closed",
        severity: Severity::Warn,
        summary: "P2P 信令通道拥塞或已关闭",
        remediation: "如多人观看频繁掉线，可在「显示与手势 → 进阶调优」中关闭 P2P 改用直连。",
        source_hint: "src/web/p2p.rs",
    },
    // 11. Input & Gestures
    LogPatternRule {
        node_id: "input_gestures",
        pattern: "Dropping incoming remote input",
        severity: Severity::Warn,
        summary: "收到远程输入事件但因缺少权限被丢弃",
        remediation: "请授予系统「辅助功能」权限，并确认顶部「远程控屏」已开启。",
        source_hint: "src/session/data_channel.rs",
    },
    LogPatternRule {
        node_id: "input_gestures",
        pattern: "Failed to decode input packet on Data channel",
        severity: Severity::Warn,
        summary: "远程输入数据包解码失败",
        remediation: "可能为客户端协议不兼容或网络异常，请反馈此日志给开发者。",
        source_hint: "src/session/data_channel.rs",
    },
    LogPatternRule {
        node_id: "input_gestures",
        pattern: "inject_mouse_zero_bounds",
        severity: Severity::Warn,
        summary: "注入鼠标时目标显示器边界为空（坐标无法映射）",
        remediation: "虚拟屏可能正处于重建或已被销毁，请重新选择显示屏幕。",
        source_hint: "macos/bridge.m",
    },
    // 12. Config & Lifecycle
    LogPatternRule {
        node_id: "config_lifecycle",
        pattern: "entering read-only fallback mode",
        severity: Severity::Error,
        summary: "启动时 ~/.config/idis.yaml 解析失败，已进入只读保护模式",
        remediation: "前往「全局配置 → 配置文件」修复 YAML 语法或点击「强制重建默认配置」。",
        source_hint: "src/session/mod.rs",
    },
    LogPatternRule {
        node_id: "config_lifecycle",
        pattern: "Skipping automatic write to",
        severity: Severity::Warn,
        summary: "因配置文件损坏，当前修改未能自动写入磁盘",
        remediation: "修复配置文件语法后重新保存即可恢复自动持久化。",
        source_hint: "src/session/config_store.rs",
    },
    LogPatternRule {
        node_id: "config_lifecycle",
        pattern: "Failed to persist config to",
        severity: Severity::Warn,
        summary: "写入配置文件到磁盘失败",
        remediation: "检查 ~/.config/idis.yaml 所在目录权限与磁盘剩余空间。",
        source_hint: "src/session/config_store.rs",
    },
];

/// Live runtime state snapshot fed into the diagnostic analyzer.
#[derive(Debug, Clone, Default)]
pub struct RuntimeDiagnosticInput {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub screen_recording_required: bool,
    pub screen_recording_granted: bool,
    pub accessibility_required: bool,
    pub accessibility_granted: bool,
    pub last_capture_error_code: Option<String>,
    pub last_capture_error_msg: Option<String>,
    pub config_corrupt: bool,
    pub config_parse_error: Option<String>,
    pub low_power: bool,
    pub allow_input: bool,
    pub host_screen_locked: bool,
    pub host_lock_enforced: bool,
    pub view_token_enabled: bool,
    pub max_web_viewers: usize,
    pub active_web_viewers: usize,
    pub viewer_listener_active: bool,
    pub wifi_enabled: bool,
    pub lan_ip_count: usize,
    pub pending_approvals_count: usize,
    pub active_ipad_sessions: usize,
    pub max_abr_tier: u32,
    pub total_dropped_frames: u64,
    pub any_session_paused: bool,
    pub input_dropped_no_permission: u64,
    pub input_dropped_view_only: u64,
    pub input_decode_errors: u64,
    pub p2p_enabled: bool,
    pub p2p_total_viewers: usize,
    pub p2p_fallback_viewers: usize,
    pub p2p_inactive_reason: Option<String>,
    pub auto_screenshot_error: Option<String>,
    pub last_crash: Option<CrashRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEvidence {
    pub kind: &'static str, // "live_state" | "recent_log" | "history_log" | "trace_event"
    pub severity: Severity,
    pub summary: String,
    pub detail: String,
    pub remediation: String,
    pub source_hint: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticNodeResult {
    pub id: String,
    pub label: String,
    pub short_label: String,
    pub layer: u8,
    pub status: Severity,
    /// "root_cause" | "downstream" | "historical" | "healthy"
    pub role: String,
    pub score: u32,
    pub symptom_relevant: bool,
    pub caused_by: Vec<String>,
    pub source_files: Vec<String>,
    pub remediation: String,
    pub evidence: Vec<DiagnosticEvidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEdgeResult {
    pub from: String,
    pub to: String,
    pub reason: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticReport {
    pub generated_at: u64,
    pub symptom: DiagnosticSymptom,
    pub symptom_label: String,
    pub overall_status: Severity,
    pub summary: String,
    pub root_cause_ids: Vec<String>,
    pub downstream_ids: Vec<String>,
    pub nodes: Vec<DiagnosticNodeResult>,
    pub edges: Vec<DiagnosticEdgeResult>,
    pub analyzed_log_count: usize,
    pub analyzed_event_count: usize,
    pub analyzed_client_event_count: usize,
    pub has_crash_record: bool,
    pub recent_window_secs: u64,
    pub feedback_markdown: String,
    pub issue_title: String,
    pub issue_url: String,
}

fn scrub_text(input: &str) -> String {
    let s1 = sanitize_log_message(input);
    let s2 = redact_bundle_network_text(&s1);
    redact_home_paths(&s2)
}

fn redact_home_paths(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in ["/Users/", "/home/", "C:\\Users\\"] {
        while let Some(pos) = out.find(prefix) {
            let after = pos + prefix.len();
            let rest = &out[after..];
            let sep_len = rest
                .find(|c: char| c == '/' || c == '\\' || c.is_whitespace() || c == '"' || c == '\'' || c == ')')
                .unwrap_or(rest.len());
            if sep_len == 0 || &rest[..sep_len] == "<redacted>" {
                break;
            }
            let replacement = format!("{prefix}<redacted>");
            out.replace_range(pos..after + sep_len, &replacement);
        }
    }
    out
}

fn percent_encode_uri(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn push_evidence(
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

pub fn analyze_at_with_client_events(
    now_secs: u64,
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
) -> DiagnosticReport {
    let mut evidence_map: HashMap<&'static str, Vec<DiagnosticEvidence>> = HashMap::new();

    // ==================== 1. Strong-typed Live Runtime Probes ====================
    if rt.screen_recording_required && !rt.screen_recording_granted {
        push_evidence(
            &mut evidence_map,
            "permissions",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                summary: "未授予 macOS「屏幕录制」权限".into(),
                detail: "当前进程无屏幕录制授权，无法采集桌面或应用窗口画面。".into(),
                remediation: "前往系统设置 → 隐私与安全性 → 屏幕录制，启用 idis 后重启应用。".into(),
                source_hint: "src/platform/macos.rs".into(),
                count: 1,
            },
        );
    }
    if rt.accessibility_required && !rt.accessibility_granted && (rt.allow_input || symptom == DiagnosticSymptom::InputFailed) {
        push_evidence(
            &mut evidence_map,
            "permissions",
            DiagnosticEvidence {
                kind: "live_state",
                severity: if rt.allow_input { Severity::Warn } else { Severity::Info },
                summary: "未授予 macOS「辅助功能」权限".into(),
                detail: "远程鼠标点击、键盘输入与边缘手势会被系统静默丢弃。".into(),
                remediation: "前往系统设置 → 隐私与安全性 → 辅助功能，启用 idis（立即生效）。".into(),
                source_hint: "src/platform/macos.rs".into(),
                count: 1,
            },
        );
    }
    if let Some(ref code) = rt.last_capture_error_code {
        let target_node = if code == "screen_recording_denied" {
            "permissions"
        } else if rt.os == "macos" {
            "capture_macos"
        } else {
            "capture_ffmpeg"
        };
        let detail = scrub_text(rt.last_capture_error_msg.as_deref().unwrap_or(code));
        push_evidence(
            &mut evidence_map,
            target_node,
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                summary: format!("最近一次屏幕采集报错 ({code})"),
                detail,
                remediation: if code == "screen_recording_denied" {
                    "请先授予系统屏幕录制权限后重连。".into()
                } else {
                    "检查目标屏幕是否在线或尝试切换为镜像主屏后重连。".into()
                },
                source_hint: if rt.os == "macos" {
                    "macos/bridge.m".into()
                } else {
                    "src/platform/ffmpeg_capture.rs".into()
                },
                count: 1,
            },
        );
    }
    if let Some(ref crash) = rt.last_crash {
        push_evidence(
            &mut evidence_map,
            "config_lifecycle",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                summary: format!("检测到上次运行发生进程崩溃 (panic @ {})", scrub_text(&crash.location)),
                detail: truncate_chars(&scrub_text(&crash.message), 160),
                remediation: "建议点击「一键提 GitHub Issue」将脱敏崩溃定位信息反馈给开发者，反馈后可清除此崩溃标记。".into(),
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
            &mut evidence_map,
            "config_lifecycle",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                summary: "配置文件 idis.yaml 语法损坏（只读保护中）".into(),
                detail,
                remediation: "在「全局配置 → 配置文件」中修正 YAML 语法，或点击「强制重建默认配置」。".into(),
                source_hint: "src/session/mod.rs".into(),
                count: 1,
            },
        );
    }
    if rt.low_power {
        let sev = if matches!(
            symptom,
            DiagnosticSymptom::CannotConnect
                | DiagnosticSymptom::BlackScreen
                | DiagnosticSymptom::LagStutter
        ) {
            Severity::Warn
        } else {
            Severity::Info
        };
        push_evidence(
            &mut evidence_map,
            "config_lifecycle",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                summary: "极简省电模式当前已开启".into(),
                detail: "省电模式会暂停所有对外网页观看、关闭 P2P 并限制 iPad 为 15fps / 4Mbps。".into(),
                remediation: "如需恢复网页观看或高帧率画质，点击顶部状态条「省电模式」关闭。".into(),
                source_hint: "src/session/config_store.rs".into(),
                count: 1,
            },
        );
    }
    if rt.host_screen_locked {
        push_evidence(
            &mut evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: if rt.host_lock_enforced { Severity::Warn } else { Severity::Info },
                summary: if rt.host_lock_enforced {
                    "主机当前已锁屏，锁屏保护策略已生效".into()
                } else {
                    "主机当前已锁屏（策略延迟计时中）".into()
                },
                detail: "锁屏期间投屏可能会暂停或断开，并拦截远程输入。".into(),
                remediation: "解锁主机屏幕后自动恢复，或在「全局配置 → 锁屏后策略」中调整。".into(),
                source_hint: "src/session/lock_policy.rs".into(),
                count: 1,
            },
        );
    }
    if rt.pending_approvals_count > 0 {
        push_evidence(
            &mut evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: format!("有 {} 个设备/浏览器正在等待管理员审批", rt.pending_approvals_count),
                detail: "未点允许前，等待端会停留在等待审批页而看不到画面。".into(),
                remediation: "点击页面顶部待审批横幅中的「本次允许」或「允许并信任」。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: rt.pending_approvals_count,
            },
        );
    }
    if rt.wifi_enabled && rt.lan_ip_count == 0 {
        push_evidence(
            &mut evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: "iPad Wi-Fi 已开启但未检测到局域网 IPv4 地址".into(),
                detail: "电脑可能未接入局域网 Wi-Fi，其他设备无法通过局域网地址连入。".into(),
                remediation: "检查电脑 Wi-Fi/有线网络连接，确保与 iPad 处于同一局域网。".into(),
                source_hint: "src/netinfo.rs".into(),
                count: 1,
            },
        );
    }
    if !rt.low_power && rt.view_token_enabled && rt.max_web_viewers > 0 && !rt.viewer_listener_active {
        push_evidence(
            &mut evidence_map,
            "web_stream",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                summary: "对外浏览器观看已启用但观看端口未在监听".into(),
                detail: format!("上限={} · 口令=已设置 · 端口监听=关", rt.max_web_viewers),
                remediation: "前往「连接与总览」尝试先暂停再恢复观看，或重启 idis 重新绑定端口。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    } else if !rt.low_power
        && (!rt.view_token_enabled || rt.max_web_viewers == 0 || !rt.viewer_listener_active)
        && symptom == DiagnosticSymptom::CannotConnect
    {
        push_evidence(
            &mut evidence_map,
            "web_stream",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: "对外浏览器观看当前未开启或已暂停".into(),
                detail: format!(
                    "口令={} · 上限={} · 端口监听={}",
                    if rt.view_token_enabled { "已设置" } else { "未设置" },
                    rt.max_web_viewers,
                    if rt.viewer_listener_active { "开" } else { "关" }
                ),
                remediation: "前往「连接与总览」点击「开启观看 / 恢复观看」即可重新生成扫码链接。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    }
    if rt.max_abr_tier > 0 || rt.total_dropped_frames >= 30 {
        push_evidence(
            &mut evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: format!(
                    "检测到传输拥塞信号（ABR 档位 T{} · 累计丢帧 {}）",
                    rt.max_abr_tier, rt.total_dropped_frames
                ),
                detail: "局域网带宽波动或 RTT 升高会触发降档与丢帧。".into(),
                remediation: "靠近路由器、切至 5GHz Wi-Fi 或改用 USB 数据线直连，也可适当调低码率。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: 1,
            },
        );
    }
    if rt.any_session_paused && symptom == DiagnosticSymptom::BlackScreen {
        push_evidence(
            &mut evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Info,
                summary: "当前存在处于「已暂停」状态的 iPad 投屏会话".into(),
                detail: "可能由边缘手势暂停或主机锁屏暂停触发。".into(),
                remediation: "通过边缘手势恢复投屏，或断开后重连。".into(),
                source_hint: "src/session/flow_control.rs".into(),
                count: 1,
            },
        );
    }
    if rt.input_dropped_no_permission > 0 {
        push_evidence(
            &mut evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: format!("已有 {} 次远程输入因缺少系统权限被丢弃", rt.input_dropped_no_permission),
                detail: "主机收到了远程点击/按键，但无法注入到操作系统。".into(),
                remediation: "请授予系统「辅助功能」权限。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: rt.input_dropped_no_permission as usize,
            },
        );
    }
    if !rt.allow_input && (rt.input_dropped_view_only > 0 || symptom == DiagnosticSymptom::InputFailed) {
        push_evidence(
            &mut evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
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
            &mut evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: format!("发生 {} 次远程输入数据包解码失败", rt.input_decode_errors),
                detail: "请反馈日志与客户端版本给开发者排查协议兼容问题。".into(),
                remediation: "尝试重连设备，若持续出现请点击下方按钮提交 Issue。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: rt.input_decode_errors as usize,
            },
        );
    }
    if rt.p2p_enabled && (rt.p2p_fallback_viewers > 0 || (rt.p2p_total_viewers >= 2 && rt.p2p_inactive_reason.is_some())) {
        let reason = rt
            .p2p_inactive_reason
            .as_deref()
            .unwrap_or("部分观众已回退直连");
        push_evidence(
            &mut evidence_map,
            "p2p_relay",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                summary: format!("局域网 P2P 接力未完全激活或发生回退（{reason}）"),
                detail: format!(
                    "在线 {} 位观众中，{} 位曾发生 P2P 回退直连。",
                    rt.p2p_total_viewers, rt.p2p_fallback_viewers
                ),
                remediation: "已自动回退 WS 直连保底；如局域网屏蔽 WebRTC，可在「显示与手势 → 进阶调优」关闭 P2P。".into(),
                source_hint: "src/web/p2p.rs".into(),
                count: rt.p2p_fallback_viewers.max(1),
            },
        );
    }
    if let Some(ref err) = rt.auto_screenshot_error {
        if !err.trim().is_empty() {
            push_evidence(
                &mut evidence_map,
                "capture_ffmpeg",
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: Severity::Warn,
                    summary: "持续截屏最近一次执行报错".into(),
                    detail: scrub_text(err),
                    remediation: "检查「全局配置 → 截屏保存路径」写入权限及目标屏幕是否在线。".into(),
                    source_hint: "src/session/auto_screenshot.rs".into(),
                    count: 1,
                },
            );
        }
    }

    // ==================== 2. Time-Windowed Log Buffer Scan ====================
    let recent_cutoff = now_secs.saturating_sub(RECENT_WINDOW_SECS);
    for entry in logs {
        let is_recent = entry.ts == 0 || entry.ts >= recent_cutoff;
        let combined = format!("{} {}", entry.target, entry.message);
        for rule in LOG_RULES {
            if combined.contains(rule.pattern) {
                let effective_sev = if is_recent {
                    rule.severity
                } else {
                    // Historical log (>5 min ago): keep as low-noise reference, never trigger false red alert!
                    Severity::Info
                };
                push_evidence(
                    &mut evidence_map,
                    rule.node_id,
                    DiagnosticEvidence {
                        kind: if is_recent { "recent_log" } else { "history_log" },
                        severity: effective_sev,
                        summary: if is_recent {
                            rule.summary.to_string()
                        } else {
                            format!("{}（历史记录）", rule.summary)
                        },
                        detail: truncate_chars(&scrub_text(&entry.message), 160),
                        remediation: rule.remediation.to_string(),
                        source_hint: rule.source_hint.to_string(),
                        count: 1,
                    },
                );
            }
        }
    }

    // ==================== 3. Structured Debug Trace & Browser Fault Events Scan ====================
    let recent_cutoff_ms = recent_cutoff.saturating_mul(1000);
    for ev in trace_events {
        let ts_ms = ev.get("ts_unix_ms").and_then(Value::as_u64).unwrap_or(0);
        let is_recent = ts_ms == 0 || ts_ms >= recent_cutoff_ms;
        let cat = ev.get("cat").and_then(Value::as_str).unwrap_or("");
        let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
        let data_str = ev.get("data").map(|v| v.to_string()).unwrap_or_default();
        if cat == "browser_fault" || is_critical_browser_fault(name) {
            let (sev, sum, rem, hint) = classify_browser_fault(name);
            let effective_sev = if is_recent { sev } else { Severity::Info };
            push_evidence(
                &mut evidence_map,
                "browser_player",
                DiagnosticEvidence {
                    kind: "trace_event",
                    severity: effective_sev,
                    summary: if is_recent {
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
        let hay = format!("[{cat}] {name} {data_str}");
        for rule in LOG_RULES {
            if hay.contains(rule.pattern) {
                let effective_sev = if is_recent { rule.severity } else { Severity::Info };
                push_evidence(
                    &mut evidence_map,
                    rule.node_id,
                    DiagnosticEvidence {
                        kind: "trace_event",
                        severity: effective_sev,
                        summary: if is_recent {
                            rule.summary.to_string()
                        } else {
                            format!("{}（历史事件）", rule.summary)
                        },
                        detail: truncate_chars(&scrub_text(&format!("[{cat}] {name}: {data_str}")), 160),
                        remediation: rule.remediation.to_string(),
                        source_hint: rule.source_hint.to_string(),
                        count: 1,
                    },
                );
            }
        }
    }

    // ==================== 3b. Admin Browser Client-Side Diagnostic Events ====================
    for cev in client_events.iter().take(40) {
        let is_recent = cev.ts_ms == 0 || cev.ts_ms >= recent_cutoff_ms;
        let (sev, default_sum, rem, hint) = classify_browser_fault(&cev.kind);
        let effective_sev = if is_recent { sev } else { Severity::Info };
        let clean_sum = if cev.summary.trim().is_empty() {
            default_sum.to_string()
        } else {
            truncate_chars(&scrub_text(cev.summary.trim()), 100)
        };
        push_evidence(
            &mut evidence_map,
            "browser_player",
            DiagnosticEvidence {
                kind: "client_event",
                severity: effective_sev,
                summary: if is_recent {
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

    // ==================== 4. Node Scoring & Causal Root-Cause Attribution ====================
    let focus_set: HashSet<&str> = symptom.focus_nodes().iter().copied().collect();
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

    // Determine causal attribution using strict total-order dominance on (Severity, -topo_rank):
    // guarantees the active dominance graph is ALWAYS a strict DAG (zero mutual-suppression cycles),
    // so any non-empty set of >= Warn nodes ALWAYS yields >= 1 root_cause (verified by TLA+).
    let caused_by_map = compute_causal_attribution(&node_status);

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

    let rank_lookup: HashMap<&'static str, u8> =
        GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
    let edges: Vec<DiagnosticEdgeResult> = GRAPH_EDGES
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
        .collect();

    let overall_status = nodes
        .iter()
        .map(|n| n.status)
        .max()
        .unwrap_or(Severity::Ok);

    let label_map: BTreeMap<&str, &str> = GRAPH_NODES.iter().map(|n| (n.id, n.label)).collect();
    let summary = if !root_cause_ids.is_empty() {
        let top_labels: Vec<&str> = root_cause_ids
            .iter()
            .take(2)
            .filter_map(|id| label_map.get(id.as_str()).copied())
            .collect();
        if downstream_ids.is_empty() {
            format!("定位到 {} 处疑似根因：{}", root_cause_ids.len(), top_labels.join("、"))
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
    };

    let (issue_title, feedback_markdown, issue_url) = build_feedback_and_issue_url(
        symptom,
        overall_status,
        &summary,
        rt,
        &nodes,
        &root_cause_ids,
        &downstream_ids,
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
        feedback_markdown,
        issue_title,
        issue_url,
    }
}

fn edge_dominates(from_sev: Severity, from_rank: u8, to_sev: Severity, to_rank: u8) -> bool {
    from_sev >= Severity::Warn
        && to_sev >= Severity::Warn
        && (from_sev > to_sev || (from_sev == to_sev && from_rank < to_rank))
}

fn compute_causal_attribution(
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

fn classify_browser_fault(kind: &str) -> (Severity, &'static str, &'static str, &'static str) {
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
            "局域网可能屏蔽了 P2P，可在「显示与手势 → 进阶调优」关闭 P2P。",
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
        _ => (
            Severity::Warn,
            "浏览器端上报异常事件",
            "尝试刷新页面或点击「重连画面」，若持续复现请反馈给开发者。",
            "src/web/viewer.html",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_feedback_and_issue_url(
    symptom: DiagnosticSymptom,
    overall_status: Severity,
    summary: &str,
    rt: &RuntimeDiagnosticInput,
    nodes: &[DiagnosticNodeResult],
    root_cause_ids: &[String],
    downstream_ids: &[String],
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
                    "- **{}**（{} · 涉及代码：`{}`）\n",
                    n.label,
                    n.status.zh_label(),
                    n.source_files.join("`, `")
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
                    "- **{}**（由 `{}` 引发 · 涉及代码：`{}`）\n",
                    n.label,
                    causes.join("` / `"),
                    n.source_files.join("`, `")
                ));
            }
        }
        md.push('\n');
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

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knowledge_graph_integrity_is_valid() {
        let mut ids = HashSet::new();
        for n in GRAPH_NODES {
            assert!(ids.insert(n.id), "duplicate node id: {}", n.id);
            assert!(!n.source_files.is_empty(), "node {} missing source_files", n.id);
            assert!(n.layer <= 2, "node {} layer must be 0..=2", n.id);
        }
        for e in GRAPH_EDGES {
            assert!(ids.contains(e.from), "dangling edge.from: {}", e.from);
            assert!(ids.contains(e.to), "dangling edge.to: {}", e.to);
            assert_ne!(e.from, e.to, "self-loop edge on {}", e.from);
        }
        for r in LOG_RULES {
            assert!(ids.contains(r.node_id), "rule points to unknown node: {}", r.node_id);
            assert!(!r.pattern.is_empty(), "empty rule pattern");
        }
    }

    #[test]
    fn all_log_signature_patterns_exist_in_codebase() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut corpus = String::new();
        fn collect(dir: &Path, out: &mut String) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        collect(&p, out);
                    } else if p.extension().and_then(|e| e.to_str()) == Some("rs")
                        && p.file_name().and_then(|n| n.to_str()) != Some("diagnostics.rs")
                    {
                        if let Ok(text) = std::fs::read_to_string(&p) {
                            out.push_str(&text);
                            out.push('\n');
                        }
                    }
                }
            }
        }
        collect(&root.join("src"), &mut corpus);
        if let Ok(m) = std::fs::read_to_string(root.join("macos/bridge.m")) {
            corpus.push_str(&m);
        }
        for rule in LOG_RULES {
            assert!(
                corpus.contains(rule.pattern),
                "DRIFT GUARD FAILED: log signature {:?} (node={}, hint={}) no longer exists in src/ or macos/bridge.m!",
                rule.pattern,
                rule.node_id,
                rule.source_hint
            );
        }
    }

    #[test]
    fn causal_attribution_separates_root_cause_from_downstream() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.3".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: false,
            ..Default::default()
        };
        let logs = vec![
            LogEntry {
                ts: now - 10,
                level: "ERROR".into(),
                target: "idis::session::data_channel".into(),
                message: "failed to start display capture/encoder: denied".into(),
            },
            LogEntry {
                ts: now - 5,
                level: "WARN".into(),
                target: "idis::session::web_screen".into(),
                message: "Standalone capture backend terminated unexpectedly".into(),
            },
        ];
        let report = analyze_at(now, DiagnosticSymptom::BlackScreen, &rt, &logs, &[]);
        assert_eq!(report.overall_status, Severity::Error);
        assert!(
            report.root_cause_ids.contains(&"permissions".to_string()),
            "permissions must be identified as root cause: {:?}",
            report.root_cause_ids
        );
        assert!(
            report.downstream_ids.contains(&"capture_macos".to_string()),
            "capture_macos must be attributed as downstream of permissions: {:?}",
            report.downstream_ids
        );
        assert!(
            report.downstream_ids.contains(&"web_stream".to_string()),
            "web_stream must be attributed as downstream of capture_macos: {:?}",
            report.downstream_ids
        );
        assert!(report.issue_url.starts_with(GITHUB_NEW_ISSUE_BASE));
        assert!(report.feedback_markdown.contains("系统权限门禁"));
    }

    #[test]
    fn stale_logs_beyond_window_do_not_trigger_false_red_alert() {
        let now = 1_700_005_000u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.3".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            ..Default::default()
        };
        let old_logs = vec![LogEntry {
            ts: now - 1800, // 30 minutes ago
            level: "ERROR".into(),
            target: "idis::platform::ffmpeg_capture".into(),
            message: "FFmpeg capture process exited unexpectedly".into(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &old_logs, &[]);
        assert_eq!(report.overall_status, Severity::Info);
        assert!(report.root_cause_ids.is_empty());
    }

    #[test]
    fn feedback_report_and_issue_url_scrub_all_pii() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.3".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            config_corrupt: true,
            config_parse_error: Some(
                "failed to parse /Users/alice/secret.yaml with token=supersecret99 from 192.168.1.42".into(),
            ),
            ..Default::default()
        };
        let logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::web::routes".into(),
            message: "Failed viewer passcode attempt from 100.88.12.34 fp:aabbccddeeff0011".into(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &logs, &[]);
        for secret in ["alice", "supersecret99", "192.168.1.42", "100.88.12.34", "aabbccddeeff0011"] {
            assert!(
                !report.feedback_markdown.contains(secret),
                "feedback_markdown leaked PII `{secret}`:\n{}",
                report.feedback_markdown
            );
            assert!(
                !report.issue_url.contains(secret),
                "issue_url leaked PII `{secret}`"
            );
        }
    }

    #[test]
    fn browser_player_causal_attribution_distinguishes_root_cause_and_downstream() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            ..Default::default()
        };

        // Case 1: Standalone browser MSE error -> browser_player is root_cause
        let client_events = vec![ClientDiagnosticEvent {
            ts_ms: (now - 3) * 1000,
            kind: "mse_error".into(),
            summary: "MSE SourceBuffer appendBuffer 失败".into(),
            detail: "QuotaExceededError on /Users/alice/app".into(),
        }];
        let r1 = analyze_at_with_client_events(
            now,
            DiagnosticSymptom::BlackScreen,
            &rt,
            &[],
            &[],
            &client_events,
        );
        assert_eq!(r1.nodes.len(), 13);
        assert_eq!(r1.analyzed_client_event_count, 1);
        assert!(
            r1.root_cause_ids.contains(&"browser_player".to_string()),
            "standalone browser fault must be root_cause: {:?}",
            r1.root_cause_ids
        );
        assert!(!r1.feedback_markdown.contains("alice"));

        // Case 2: Backend web_stream error + viewer trace mse_error -> web_stream is root_cause, browser_player is downstream
        let backend_logs = vec![LogEntry {
            ts: now - 4,
            level: "ERROR".into(),
            target: "idis::web::mod".into(),
            message: "Web viewer listener failed to bind".into(),
        }];
        let trace_events = vec![serde_json::json!({
            "ts_unix_ms": (now - 2) * 1000,
            "cat": "browser_fault",
            "event": "ws_error",
            "data": {"code": 1006}
        })];
        let r2 = analyze_at_with_client_events(
            now,
            DiagnosticSymptom::CannotConnect,
            &rt,
            &backend_logs,
            &trace_events,
            &[],
        );
        assert!(
            r2.root_cause_ids.contains(&"web_stream".to_string()),
            "web_stream should be root cause: {:?}",
            r2.root_cause_ids
        );
        assert!(
            r2.downstream_ids.contains(&"browser_player".to_string()),
            "browser_player should be downstream of web_stream: {:?}",
            r2.downstream_ids
        );
    }

    #[test]
    fn crash_record_round_trip_and_pii_redaction() {
        let dir = std::env::temp_dir().join(format!(
            "idis-crash-test-{}",
            std::process::id()
        ));
        let path = dir.join("last-crash.log");
        let _ = std::fs::remove_file(&path);

        write_crash_record_to(
            &path,
            "/Users/bob/src/session/mod.rs:42",
            "panic in /Users/bob/project token=secret123 192.168.1.99",
        );
        let loaded = read_last_crash_record(&path).expect("crash record should load");
        assert!(!loaded.message.contains("bob"));
        assert!(!loaded.message.contains("secret123"));
        assert!(!loaded.message.contains("192.168.1.99"));
        assert!(!loaded.location.contains("bob"));
        assert!(loaded.location.contains("src/session/mod.rs:42"));

        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            last_crash: Some(loaded),
            ..Default::default()
        };
        let report = analyze_at(1_700_000_500, DiagnosticSymptom::Auto, &rt, &[], &[]);
        assert!(report.has_crash_record);
        assert_eq!(report.overall_status, Severity::Error);
        assert!(report.root_cause_ids.contains(&"config_lifecycle".to_string()));
        assert!(report.feedback_markdown.contains("进程崩溃"));

        clear_last_crash_record(&path);
        assert!(read_last_crash_record(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_node_source_files_and_unique_topo_ranks_exist() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut ranks = HashSet::new();
        for n in GRAPH_NODES {
            assert!(
                ranks.insert(n.topo_rank),
                "duplicate topo_rank {} on node {}",
                n.topo_rank,
                n.id
            );
            assert!(
                (n.topo_rank as usize) < GRAPH_NODES.len(),
                "topo_rank {} out of bounds for node {}",
                n.topo_rank,
                n.id
            );
            for rel in n.source_files {
                let p = root.join(rel);
                assert!(
                    p.exists(),
                    "DRIFT GUARD FAILED: node {} references non-existent source file `{}`",
                    n.id,
                    rel
                );
            }
        }
        assert_eq!(ranks.len(), GRAPH_NODES.len());
    }

    #[test]
    fn critical_browser_faults_bidirectional_parity_with_frontend() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = [
            "src/web/viewer.html",
            "web-ui/src/utils/clientDiagnostics.ts",
            "web-ui/src/api.ts",
            "web-ui/src/utils/directPip.ts",
        ];
        let mut emitted = HashSet::new();
        for rel in files {
            let content = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            for marker in ["reportViewerFault('", "recordClientFault('"] {
                let mut rest = content.as_str();
                while let Some(idx) = rest.find(marker) {
                    let after = &rest[idx + marker.len()..];
                    if let Some(end) = after.find('\'') {
                        emitted.insert(after[..end].to_string());
                        rest = &after[end + 1..];
                    } else {
                        break;
                    }
                }
            }
        }
        let backend: HashSet<String> = CRITICAL_BROWSER_FAULTS.iter().map(|s| (*s).to_string()).collect();
        for f in &backend {
            assert!(
                emitted.contains(f),
                "DRIFT GUARD FAILED: backend CRITICAL_BROWSER_FAULTS entry `{f}` is never emitted by frontend"
            );
        }
        for f in &emitted {
            assert!(
                backend.contains(f),
                "DRIFT GUARD FAILED: frontend emits `{f}` which is missing from CRITICAL_BROWSER_FAULTS"
            );
        }
    }

    #[test]
    fn tla_diagnostics_spec_matches_rust_graph_topology() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tla = std::fs::read_to_string(root.join("docs/tla/DiagnosticsCausalGraph.tla"))
            .expect("docs/tla/DiagnosticsCausalGraph.tla must exist");

        // 1) Verify every node id & exact topo_rank matches TLA+ Nodes & TopoRank.
        let mut tla_edge_count = 0usize;
        for line in tla.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("<<\"") && trimmed.contains("\", \"") {
                tla_edge_count += 1;
            }
        }
        assert_eq!(
            tla_edge_count,
            GRAPH_EDGES.len(),
            "TLA+ Edges cardinality ({tla_edge_count}) diverged from GRAPH_EDGES ({})",
            GRAPH_EDGES.len()
        );
        for n in GRAPH_NODES {
            let node_lit = format!("\"{}\"", n.id);
            assert!(
                tla.contains(&node_lit),
                "TLA+ DiagnosticsCausalGraph.tla missing node `{}`",
                n.id
            );
            let rank_pattern = format!("|-> {}", n.topo_rank);
            let has_rank_line = tla.lines().any(|l| {
                let t = l.trim();
                t.starts_with(n.id) && t.contains(&rank_pattern)
            });
            assert!(
                has_rank_line,
                "TLA+ DiagnosticsCausalGraph.tla TopoRank mismatch for `{}` (expected {})",
                n.id,
                n.topo_rank
            );
        }
        for e in GRAPH_EDGES {
            let edge_lit = format!("<<\"{}\", \"{}\">>", e.from, e.to);
            assert!(
                tla.contains(&edge_lit),
                "TLA+ DiagnosticsCausalGraph.tla missing edge {edge_lit}"
            );
        }
    }

    #[test]
    fn same_layer_cycle_and_exhaustive_attribution_invariants() {
        // 1) Explicit regression test for the same-layer mutual cycle `web_stream <-> p2p_relay`
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            p2p_enabled: true,
            p2p_total_viewers: 2,
            p2p_fallback_viewers: 1,
            ..Default::default()
        };
        let warn_logs = vec![LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis::web::ws_stream".into(),
            message: "Viewer WS timeout: no Pong received for >45s".into(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::LagStutter, &rt, &warn_logs, &[]);
        assert_eq!(report.overall_status, Severity::Warn);
        assert_eq!(
            report.root_cause_ids,
            vec!["web_stream".to_string()],
            "equal-severity web_stream<->p2p_relay cycle must elect web_stream as root cause, never empty!"
        );
        assert_eq!(report.downstream_ids, vec!["p2p_relay".to_string()]);
        assert!(
            report.summary.contains("定位到 1 处疑似根因"),
            "summary must reflect located fault: {}",
            report.summary
        );

        // 2) Exhaustive invariant check over ALL 2^13 = 8,192 (Ok/Warn) subsets of all 13 nodes
        let rank_lookup: HashMap<&'static str, u8> =
            GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
        for mask in 1u32..(1u32 << GRAPH_NODES.len()) {
            let mut status = HashMap::with_capacity(GRAPH_NODES.len());
            for (i, n) in GRAPH_NODES.iter().enumerate() {
                let s = if (mask & (1 << i)) != 0 { Severity::Warn } else { Severity::Ok };
                status.insert(n.id, s);
            }
            let caused_by = compute_causal_attribution(&status);
            let roots: Vec<&str> = GRAPH_NODES
                .iter()
                .filter(|n| status[n.id] >= Severity::Warn && !caused_by.contains_key(n.id))
                .map(|n| n.id)
                .collect();
            assert!(!roots.is_empty(), "mask={mask:#x} had abnormal nodes but empty root_cause_ids!");
            // Verify strict dominance asymmetry
            for (to, froms) in &caused_by {
                for from in froms {
                    assert!(
                        !caused_by.get(from).is_some_and(|v| v.contains(to)),
                        "mutual dominance cycle between {from} and {to} at mask={mask:#x}"
                    );
                }
            }
        }

        // 3) Exhaustive mixed-severity (Ok/Warn/Error = 3^6 = 729) over the entire cyclic core
        let cyclic_core = [
            "virtual_display",
            "capture_macos",
            "usb_transport",
            "wifi_transport",
            "web_stream",
            "p2p_relay",
        ];
        let sevs = [Severity::Ok, Severity::Warn, Severity::Error];
        for mut code in 1usize..729usize {
            let mut status: HashMap<&'static str, Severity> =
                GRAPH_NODES.iter().map(|n| (n.id, Severity::Ok)).collect();
            for node in cyclic_core {
                status.insert(node, sevs[code % 3]);
                code /= 3;
            }
            let caused_by = compute_causal_attribution(&status);
            let roots: Vec<&str> = GRAPH_NODES
                .iter()
                .filter(|n| status[n.id] >= Severity::Warn && !caused_by.contains_key(n.id))
                .map(|n| n.id)
                .collect();
            assert!(!roots.is_empty(), "mixed-severity cyclic core produced empty root causes!");
            for (to, froms) in &caused_by {
                for from in froms {
                    assert!(edge_dominates(status[from], rank_lookup[from], status[to], rank_lookup[to]));
                    assert!(!edge_dominates(status[to], rank_lookup[to], status[from], rank_lookup[from]));
                }
            }
        }
    }

    #[test]
    fn offscreen_window_log_triggers_capture_macos_root_cause() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            ..Default::default()
        };
        let logs = vec![LogEntry {
            ts: now - 5,
            level: "WARN".to_string(),
            target: "idis::web::ws_stream".to_string(),
            message: "[web-screen:window:42] Target window is off-screen or minimized (on_screen=false) — macOS ScreenCaptureKit cannot deliver frames until restored".to_string(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &logs, &[]);
        assert_eq!(report.overall_status, Severity::Warn);
        assert!(
            report.root_cause_ids.contains(&"capture_macos".to_string()),
            "expected capture_macos root cause, got: {:?}",
            report.root_cause_ids
        );
    }

    #[test]
    fn gray_failure_probes_surface_in_self_check() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            ..Default::default()
        };
        // 1) Universal backend 3s zero-frame WARN -> web_stream root cause
        let zero_logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::web::ws_stream".into(),
            message: "[web-stream] WebSocket viewer #7 received zero video frames after 3s (target=standalone)".into(),
        }];
        let r1 = analyze_at(now, DiagnosticSymptom::Auto, &rt, &zero_logs, &[]);
        assert_eq!(r1.overall_status, Severity::Warn);
        assert!(
            r1.root_cause_ids.contains(&"web_stream".to_string()),
            "expected web_stream root cause for 3s zero-frame WARN, got: {:?}",
            r1.root_cause_ids
        );

        // 2) Frontend gray-failure probes (pip_black_frame, pip_close_failed, mse_stall) -> browser_player root cause
        for kind in ["pip_black_frame", "pip_close_failed", "mse_stall"] {
            let ce = vec![ClientDiagnosticEvent {
                ts_ms: (now - 1) * 1000,
                kind: kind.into(),
                summary: format!("probe {kind}"),
                detail: "synthetic".into(),
            }];
            let r = analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &[], &ce);
            assert_eq!(r.overall_status, Severity::Warn, "kind={kind} must elevate status to Warn");
            assert!(
                r.root_cause_ids.contains(&"browser_player".to_string()),
                "kind={kind} must surface browser_player root cause, got: {:?}",
                r.root_cause_ids
            );
        }

        // 3) TLS/Tailscale cert init failure log -> web_stream root cause
        let tls_logs = vec![LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis".into(),
            message: "TLS initialization failed (falling back to plain HTTP): tailscale cert failed".into(),
        }];
        let r_tls = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &tls_logs, &[]);
        assert_eq!(r_tls.overall_status, Severity::Warn);
        assert!(
            r_tls.root_cause_ids.contains(&"web_stream".to_string()),
            "TLS init failure must surface web_stream root cause, got: {:?}",
            r_tls.root_cause_ids
        );
    }
}
