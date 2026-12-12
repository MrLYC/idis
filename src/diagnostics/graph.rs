use super::CrashRecord;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Error,
}

impl Severity {
    pub(super) fn weight(self) -> u32 {
        match self {
            Severity::Ok => 0,
            Severity::Info => 1,
            Severity::Warn => 10,
            Severity::Error => 30,
        }
    }

    pub(super) fn zh_label(self) -> &'static str {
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

    pub(super) fn focus_nodes(self) -> &'static [&'static str] {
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
                "opendisplay_transport",
            ],
            Self::LagStutter => &[
                "wifi_transport",
                "capture_macos",
                "capture_ffmpeg",
                "p2p_relay",
                "web_stream",
                "browser_player",
                "config_lifecycle",
                "opendisplay_transport",
            ],
            Self::CannotConnect => &[
                "auth_lock",
                "wifi_transport",
                "usb_transport",
                "web_stream",
                "browser_player",
                "config_lifecycle",
                "opendisplay_transport",
            ],
            Self::InputFailed => &[
                "permissions",
                "input_gestures",
                "virtual_display",
                "auth_lock",
                "browser_player",
                "opendisplay_transport",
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

pub const GRAPH_NODES: &[NodeSpec] = &[
    NodeSpec {
        id: "permissions",
        label: "系统权限门禁",
        short_label: "系统权限",
        layer: 0,
        topo_rank: 1,
        source_files: &["src/platform/macos.rs", "macos/bridge.m", "src/session/data_channel.rs"],
        default_hint: "检查系统「屏幕录制」与「辅助功能」授权并在授权后重启或重检；macOS 可运行 `idis daemon codesign-setup` 启用持久签名以实现升级免重授权。",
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
        source_files: &["src/session/lock_policy.rs", "src/trust.rs", "src/web/routes/mod.rs"],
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
        source_files: &["macos/bridge.m", "src/session/web_screen/mod.rs", "src/session/flow_control.rs"],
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
        source_files: &["src/web/mod.rs", "src/web/ws_stream.rs", "src/session/web_screen/mod.rs"],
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
        source_files: &["src/session/data_channel.rs", "src/session/web_screen/mod.rs", "src/session/gestures.rs"],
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
    NodeSpec {
        id: "opendisplay_transport",
        label: "OpenDisplay 接收端通道 (pv 3)",
        short_label: "OpenDisplay",
        layer: 2,
        topo_rank: 13,
        source_files: &[
            "src/protocol/opendisplay.rs",
            "src/transport/opendisplay.rs",
            "src/transport/usbmux.rs",
        ],
        default_hint: "核对接收端是否开启 OpenDisplay（TCP 9000 / 可选 UDP 9001），局域网 mDNS 或 USB 连接是否畅通。",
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
    EdgeSpec { from: "config_lifecycle", to: "opendisplay_transport", reason: "OpenDisplay 编解码或开关配置变更会影响拨号与推流策略" },
    EdgeSpec { from: "auth_lock", to: "opendisplay_transport", reason: "主机锁屏断开策略会暂停或终止 OpenDisplay 会话" },
    EdgeSpec { from: "virtual_display", to: "opendisplay_transport", reason: "虚拟屏创建或重建异常会影响 OpenDisplay 画面输出" },
    EdgeSpec { from: "capture_macos", to: "opendisplay_transport", reason: "macOS 采集或 HEVC/H.264 编码异常会导致 OpenDisplay 降级或断流" },
    EdgeSpec { from: "capture_ffmpeg", to: "opendisplay_transport", reason: "FFmpeg 采集异常退出会中断 OpenDisplay 推流" },
    EdgeSpec { from: "usb_transport", to: "opendisplay_transport", reason: "usbmuxd 异常会阻断 OpenDisplay USB 9000 隧道连接" },
    EdgeSpec { from: "opendisplay_transport", to: "virtual_display", reason: "OpenDisplay 旋转重协商或断连会触发虚拟屏重建与释放" },
    EdgeSpec { from: "opendisplay_transport", to: "input_gestures", reason: "OpenDisplay 触控或 Apple Pencil 事件经此通道注入主机" },
];

/// Per-session live streaming & display geometry telemetry fed into the tuning advisor.
#[derive(Debug, Clone, Default)]
pub struct SessionTelemetryInput {
    pub transport: String,
    pub native_width: u32,
    pub native_height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub coded_width: u32,
    pub coded_height: u32,
    pub hidpi: u32,
    pub frames_sent: u64,
    pub dropped_frames: u64,
    pub actual_fps: f32,
    pub actual_bitrate_kbps: u32,
    pub in_flight: u32,
    pub max_in_flight: u32,
    pub auto_max_in_flight: bool,
    pub abr_tier: u32,
    pub rtt_ms: Option<u32>,
}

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
    pub usb_enabled: bool,
    pub usb_usbmuxd_up: bool,
    pub usb_usbmuxd_reconnects: u64,
    pub usb_attached_devices: usize,
    pub usb_detach_events: u64,
    pub usb_connect_refused: u64,
    pub usb_connect_io_errors: u64,
    pub usb_disconnect_errors: u64,
    pub active_usb_sessions: usize,
    pub opendisplay_enabled: bool,
    pub opendisplay_active_sessions: usize,
    pub opendisplay_discovered_devices: usize,
    pub opendisplay_dial_failures: u64,
    pub opendisplay_silence_timeouts: u64,
    pub opendisplay_hevc_fallbacks: u64,
    pub opendisplay_udp_cursor_fallbacks: u64,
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
    // Current configured video & flow-control baselines (0 = unspecified/default in unit tests)
    pub cfg_width: u32,
    pub cfg_height: u32,
    pub cfg_fps: u32,
    pub cfg_bitrate_mbps: u32,
    pub cfg_hidpi: u32,
    pub cfg_max_pixel_edge: u32,
    pub cfg_adaptive_quality: bool,
    pub cfg_auto_max_in_flight: bool,
    pub cfg_max_in_flight: u32,
    pub cfg_web_width: u32,
    pub cfg_web_height: u32,
    pub cfg_web_fps: u32,
    pub cfg_web_bitrate_mbps: u32,
    pub cfg_web_hidpi: u32,
    pub cfg_web_max_pixel_edge: u32,
    pub cfg_wifi_send_timeout_secs: u32,
    pub ipad_sessions: Vec<SessionTelemetryInput>,
}

/// Single quantitative parameter change suggested by the self-check tuning advisor.
#[derive(Debug, Clone, Serialize)]
pub struct TuningChange {
    pub key: String,
    pub label: String,
    pub current: String,
    pub recommended: String,
    pub reason: String,
}

/// Actionable configuration tuning bundle computed from real telemetry (network, resolution, decode).
#[derive(Debug, Clone, Serialize)]
pub struct TuningRecommendation {
    /// `"resolution_mismatch"` | `"client_decode_slow"` | `"network_congestion"` | `"browser_decode_pressure"` | `"wifi_send_timeout"`
    pub category: String,
    pub title: String,
    pub summary: String,
    pub changes: Vec<TuningChange>,
    /// Ready-to-POST JSON patch for `POST /api/admin/settings`.
    pub settings_patch: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEvidence {
    pub kind: &'static str, // "live_state" | "recent_log" | "history_log" | "trace_event"
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_tuning: Vec<TuningRecommendation>,
    pub feedback_markdown: String,
    pub issue_title: String,
    pub issue_url: String,
}

