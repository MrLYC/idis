//! Centralized typed log event catalog (`IDIS-XXXX`) with compile-time sensitive/public
//! argument separation and direct causal-graph binding for `crate::diagnostics`.
//!
//! Design (Plan B — Tiered Catalog):
//! - Critical diagnostic events (all 38 Rust fault/policy rules + 17 macOS native trace keys)
//!   and high-PII audit events are maintained here as a single source of truth.
//! - Routine internal `debug!`/`info!` logs remain lightweight native `tracing` calls.
//! - Template arguments are explicitly typed as [`Public`], [`Sensitive`], or [`Scrubbed`]:
//!   `Sensitive` and `Scrubbed` intentionally do NOT implement `fmt::Display`, making it a
//!   compile-time error to interpolate them unredacted into a shared template.
//! - [`emit`] renders the local message to `tracing` (clean terminal output with `[IDIS-XXXX]`)
//!   while passing `(LogCode, sanitized_message)` synchronously via a panic-safe thread-local
//!   guard to [`crate::web::LogBufferLayer`], so Web console logs and `diagnostics::analyze`
//!   bind directly by `event_id` instead of fragile substring matching.

use crate::debug_trace::{redact_bundle_network_text, sanitize_log_message};
use crate::diagnostics::Severity;
use std::cell::RefCell;
use std::fmt;

/// Rendering target for a typed log event template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderMode {
    /// Local host terminal (preserves peer IP / local paths for the machine owner).
    Local,
    /// Shared surfaces (Web Admin log buffer, self-check evidence, exported bundles).
    Sanitized,
}

/// Why a handshake was declined by access policy (IDIS-1206).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeDeclineReason {
    QuotaFull,
    LowPowerTrustedOnly,
    NoConfirm,
    Denied,
}

impl fmt::Display for HandshakeDeclineReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::QuotaFull => "quota_full",
            Self::LowPowerTrustedOnly => "low_power_trusted_only",
            Self::NoConfirm => "no_confirm",
            Self::Denied => "denied",
        })
    }
}

/// Non-sensitive diagnostic parameter (rendered verbatim in both local and sanitized output).
#[derive(Debug, Clone, Copy)]
pub struct Public<T>(pub T);

impl<T: fmt::Display> fmt::Display for Public<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Strictly sensitive parameter (peer IP/addr, session key, filesystem path, device name, UID,
/// fingerprint, token). Intentionally does NOT implement `fmt::Display` so it can never be
/// interpolated verbatim by accident; renders as `<redacted>` in sanitized output.
#[derive(Clone, Copy)]
pub struct Sensitive<T>(pub T);

/// Dynamic diagnostic string (such as an `anyhow::Error` or target descriptor) that must keep
/// error codes/causes visible while scrubbing embedded paths, tokens, MACs, and IPs in
/// sanitized output. Intentionally does NOT implement `fmt::Display`.
#[derive(Clone, Copy)]
pub struct Scrubbed<T>(pub T);

/// Unified argument renderer distinguishing public vs sensitive parameters at the type level.
pub trait LogArg {
    fn render_arg(&self, mode: RenderMode) -> String;
}

impl<T: fmt::Display> LogArg for Public<T> {
    fn render_arg(&self, _mode: RenderMode) -> String {
        self.0.to_string()
    }
}

impl<T: fmt::Display> LogArg for Sensitive<T> {
    fn render_arg(&self, mode: RenderMode) -> String {
        match mode {
            RenderMode::Local => self.0.to_string(),
            RenderMode::Sanitized => "<redacted>".to_string(),
        }
    }
}

impl<T: fmt::Display> LogArg for Scrubbed<T> {
    fn render_arg(&self, mode: RenderMode) -> String {
        let raw = self.0.to_string();
        match mode {
            RenderMode::Local => raw,
            RenderMode::Sanitized => redact_bundle_network_text(&sanitize_log_message(&raw)),
        }
    }
}

/// Tracing verbosity level for a cataloged [`LogEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

/// Stable unique event identifiers (`IDIS-XXXX`) grouped by fault/audit domain:
/// - `10xx`: Permissions (`permissions`)
/// - `11xx`: Config & lifecycle (`config_lifecycle`)
/// - `12xx`: Auth & lock policy (`auth_lock`)
/// - `20xx`: Virtual display & topology (`virtual_display`)
/// - `21xx`: Window share & routing (`window_share`)
/// - `22xx`: macOS native capture & VideoToolbox (`capture_macos`)
/// - `23xx`: FFmpeg / Windows / Linux capture (`capture_ffmpeg`)
/// - `30xx`: USB / usbmuxd transport (`usb_transport`)
/// - `31xx`: Wi-Fi / Bonjour / ABR (`wifi_transport`)
/// - `32xx`: Web viewer / WS / TLS (`web_stream`)
/// - `33xx`: WebRTC P2P relay (`p2p_relay`)
/// - `34xx`: Remote input & gestures (`input_gestures`)
/// - `40xx`: High-PII security/session audit events (non-fault)
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogCode {
    // 10xx — Permissions
    ScreenRecordingDenied = 1001,
    AccessibilityNotGranted = 1002,
    MacScPermissionDenied = 1011,
    MacScProbeDenied = 1012,

    // 11xx — Config & Lifecycle
    ConfigReadOnlyFallback = 1101,
    ConfigSkipAutoWrite = 1102,
    ConfigPersistFailed = 1103,
    PowerPolicyUnpluggedPortsClosed = 1104,
    PowerPolicyChargingPortsOpened = 1105,

    // 12xx — Auth & Lock Policy
    AdminLoginFailed = 1201,
    ViewerPasscodeFailed = 1202,
    HandshakeRejectedHostLocked = 1203,
    HostScreenLocked = 1204,
    AuthRateLimited = 1205,
    HandshakeDeclinedByPolicy = 1206,
    /// Head pending approval (untrusted iPad / Web viewer connect) resolved via global hotkey.
    PendingApprovalResolvedByHotkey = 1207,

    // 20xx — Virtual Display & Topology
    LiveVideoReconfigureFailed = 2001,
    MacVdCreateFailed = 2011,
    MacStandaloneVdCreateFailed = 2012,
    MacVdTerminated = 2013,
    MacScVirtualDisplayMissing = 2014,
    MacVdScaleMismatch = 2015,

    // 21xx — Window Share & Routing
    CustomWebCaptureResumeFailed = 2101,
    WindowMaskBlockedShare = 2104,
    WindowMaskOverlayUnavailable = 2105,
    MacScWindowMissing = 2111,
    MacScWindowGoneInStream = 2112,
    MacScWindowResizeUpdErr = 2113,

    // 22xx — macOS Capture & VideoToolbox
    WindowOffscreenOrMinimized = 2201,
    DisplayCaptureStartFailed = 2202,
    CaptureFrameChannelClosed = 2203,
    MacScStartTimeout = 2211,
    MacScRestartStopped = 2212,
    MacVtRebuildFailed = 2213,
    MacVtEncodeErr = 2214,
    MacScFirstFrameWatchdog = 2215,

    // 23xx — FFmpeg / Windows / Linux Capture
    FfmpegProcessExited = 2301,
    WinDdagrabProbeTimeout = 2302,
    WinDdagrabFallbackGdigrab = 2303,
    LinuxX11Unavailable = 2304,
    AutoScreenshotCaptureFailed = 2305,
    WinNoActiveDisplay = 2306,

    // 30xx — USB / usbmuxd
    UsbPreAuthDeadlineExceeded = 3001,
    UsbTelemetryPacketError = 3002,
    UsbMaxConnectionsReached = 3003,
    UsbVideoSendFailed = 3004,
    UsbUsbmuxdUnavailable = 3005,
    UsbPeerTalkReadError = 3006,

    // 31xx — Wi-Fi / Bonjour / ABR
    WifiServerStartFailed = 3101,
    WifiDataPortTimeout = 3102,
    ClientActivityTimeout = 3103,
    UdpCursorFallbackTelemetry = 3104,
    BonjourAdvertisementUnavailable = 3105,
    AbrQualityUpdateFailed = 3106,
    WifiVideoSendFailed = 3107,
    MacBonjourPublishErr = 3111,

    // 32xx — Web Stream / WS / TLS
    WebViewerListenerBindFailed = 3201,
    WebWsPongTimeout = 3202,
    StandaloneCaptureTerminated = 3203,
    WebWsStreamRejected = 3204,
    WebWsZeroFramesAfter3s = 3205,
    TlsInitFallbackHttp = 3206,

    // 33xx — P2P Relay
    P2pFallbackWsDirect = 3301,
    P2pSignalingSaturated = 3302,

    // 34xx — Remote Input & Gestures
    RemoteInputDroppedNoPermission = 3401,
    RemoteInputDecodeFailed = 3402,
    GlobalHotkeyRegisterFailed = 3405,
    MacInjectMouseZeroBounds = 3411,

    // 40xx — High-PII Audit Events (non-fault)
    HandshakeReceived = 4001,
}

/// Causal knowledge-graph metadata bound directly to a [`LogCode`].
#[derive(Debug, Clone, Copy)]
pub struct DiagnosticBinding {
    pub node_id: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
    pub remediation: &'static str,
    pub source_hint: &'static str,
    /// Optional secondary code implicated simultaneously by the same event.
    pub also_implicates: Option<LogCode>,
}

/// Static catalog entry for a [`LogCode`].
#[derive(Debug, Clone, Copy)]
pub struct LogCodeMeta {
    pub code: LogCode,
    pub id: &'static str,
    /// Expected Rust `LogEvent::<Variant>` name (for coverage guard test); `None` for macOS-only trace codes.
    pub rust_variant: Option<&'static str>,
    /// Native `macos/bridge.m` trace event key (when emitted from Objective-C).
    pub macos_trace_key: Option<&'static str>,
    pub diagnostic: Option<DiagnosticBinding>,
}

macro_rules! diag {
    ($node:expr, $sev:expr, $sum:expr, $rem:expr, $src:expr) => {
        Some(DiagnosticBinding {
            node_id: $node,
            severity: $sev,
            summary: $sum,
            remediation: $rem,
            source_hint: $src,
            also_implicates: None,
        })
    };
    ($node:expr, $sev:expr, $sum:expr, $rem:expr, $src:expr, also: $extra:expr) => {
        Some(DiagnosticBinding {
            node_id: $node,
            severity: $sev,
            summary: $sum,
            remediation: $rem,
            source_hint: $src,
            also_implicates: Some($extra),
        })
    };
}

/// Complete static catalog of all `IDIS-XXXX` events.
pub const CATALOG: &[LogCodeMeta] = &[
    // ==================== 10xx: Permissions ====================
    LogCodeMeta {
        code: LogCode::ScreenRecordingDenied,
        id: "IDIS-1001",
        rust_variant: Some("ScreenRecordingDenied"),
        macos_trace_key: None,
        diagnostic: diag!(
            "permissions",
            Severity::Error,
            "检测到缺少 macOS「屏幕录制」权限",
            "前往系统设置 → 隐私与安全性 → 屏幕录制，勾选 idis 后重新连接。",
            "src/platform/macos.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::AccessibilityNotGranted,
        id: "IDIS-1002",
        rust_variant: Some("AccessibilityNotGranted"),
        macos_trace_key: None,
        diagnostic: diag!(
            "permissions",
            Severity::Warn,
            "缺少 macOS「辅助功能」权限，远程键鼠控制将被系统忽略",
            "前往系统设置 → 隐私与安全性 → 辅助功能，勾选 idis（无需重启）。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScPermissionDenied,
        id: "IDIS-1011",
        rust_variant: None,
        macos_trace_key: Some("sc_permission_denied"),
        diagnostic: diag!(
            "permissions",
            Severity::Error,
            "ScreenCaptureKit 拒绝采集（未授予屏幕录制权限）",
            "在 macOS「屏幕录制」权限列表中开启 idis 并重启应用。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScProbeDenied,
        id: "IDIS-1012",
        rust_variant: None,
        macos_trace_key: Some("sc_probe_denied"),
        diagnostic: diag!(
            "permissions",
            Severity::Error,
            "录屏权限探测被系统拒绝",
            "请确认已授权 macOS「屏幕录制」权限。",
            "macos/bridge.m"
        ),
    },
    // ==================== 11xx: Config & Lifecycle ====================
    LogCodeMeta {
        code: LogCode::ConfigReadOnlyFallback,
        id: "IDIS-1101",
        rust_variant: Some("ConfigReadOnlyFallback"),
        macos_trace_key: None,
        diagnostic: diag!(
            "config_lifecycle",
            Severity::Error,
            "启动时 ~/.config/idis.yaml 解析失败，已进入只读保护模式",
            "前往「全局配置 → 配置文件」修复 YAML 语法或点击「强制重建默认配置」。",
            "src/session/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::ConfigSkipAutoWrite,
        id: "IDIS-1102",
        rust_variant: Some("ConfigSkipAutoWrite"),
        macos_trace_key: None,
        diagnostic: diag!(
            "config_lifecycle",
            Severity::Warn,
            "因配置文件损坏，当前修改未能自动写入磁盘",
            "修复配置文件语法后重新保存即可恢复自动持久化。",
            "src/session/config_store.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::ConfigPersistFailed,
        id: "IDIS-1103",
        rust_variant: Some("ConfigPersistFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "config_lifecycle",
            Severity::Warn,
            "写入配置文件到磁盘失败",
            "检查 ~/.config/idis.yaml 所在目录权限与磁盘剩余空间。",
            "src/session/config_store.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::PowerPolicyUnpluggedPortsClosed,
        id: "IDIS-1104",
        rust_variant: Some("PowerPolicyUnpluggedPortsClosed"),
        macos_trace_key: None,
        diagnostic: None,
    },
    LogCodeMeta {
        code: LogCode::PowerPolicyChargingPortsOpened,
        id: "IDIS-1105",
        rust_variant: Some("PowerPolicyChargingPortsOpened"),
        macos_trace_key: None,
        diagnostic: None,
    },
    // ==================== 12xx: Auth & Lock Policy ====================
    LogCodeMeta {
        code: LogCode::AdminLoginFailed,
        id: "IDIS-1201",
        rust_variant: Some("AdminLoginFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Warn,
            "管理后台出现失败的口令登录尝试",
            "核对管理员口令是否正确，注意连续输错会触发临时限流。",
            "src/web/routes/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::ViewerPasscodeFailed,
        id: "IDIS-1202",
        rust_variant: Some("ViewerPasscodeFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Warn,
            "网页观看端出现口令错误",
            "重新扫码或在「在线连接」核对最新观看口令。",
            "src/web/routes/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::HandshakeRejectedHostLocked,
        id: "IDIS-1203",
        rust_variant: Some("HandshakeRejectedHostLocked"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Warn,
            "主机处于锁屏状态，新连接已按锁屏策略被拒绝",
            "解锁主机屏幕后重连，或在「全局配置 → 锁屏后策略」中调整行为。",
            "src/session/handshake.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::HostScreenLocked,
        id: "IDIS-1204",
        rust_variant: Some("HostScreenLocked"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Info,
            "检测到主机锁屏并联动触发了锁屏保护策略",
            "解锁主机后画面将按策略自动恢复（若设为断开则需重连）。",
            "src/session/lock_policy.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::AuthRateLimited,
        id: "IDIS-1205",
        rust_variant: Some("AuthRateLimited"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Error,
            "检测到连续口令错误并已触发 429 防爆破限流",
            "若非本人操作，请检查 --web-bind 是否暴露在不可信网络，及时更换管理员或观看口令并收紧监听地址。",
            "src/web/routes/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::HandshakeDeclinedByPolicy,
        id: "IDIS-1206",
        rust_variant: Some("HandshakeDeclinedByPolicy"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Warn,
            "iPad 连接请求被访问策略拒绝（未信任设备 / 并发屏幕数已满 / 低电量仅信任设备 / 免确认模式）",
            "若是低电量模式 + 仅信任设备策略拒绝了未信任 iPad，请先在「全局配置」中信任该设备或关闭低电量限制；若是屏幕数已满，请提高 max_extended_screens 或断开其他设备。",
            "src/session/handshake.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::PendingApprovalResolvedByHotkey,
        id: "IDIS-1207",
        rust_variant: Some("PendingApprovalResolvedByHotkey"),
        macos_trace_key: None,
        diagnostic: diag!(
            "auth_lock",
            Severity::Info,
            "队首待审批连接已通过全局快捷键处理（允许一次 / 拒绝）",
            "快捷键审批仅影响队首请求且允许一次不会写入信任库；如需永久信任请在网页后台手动处理。",
            "src/session/mod.rs"
        ),
    },
    // ==================== 20xx: Virtual Display & Topology ====================
    LogCodeMeta {
        code: LogCode::LiveVideoReconfigureFailed,
        id: "IDIS-2001",
        rust_variant: Some("LiveVideoReconfigureFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "virtual_display",
            Severity::Warn,
            "动态热更新屏幕分辨率或画质失败",
            "尝试断开后重连，或切换为标准分辨率档位。",
            "src/session/config_store.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacVdCreateFailed,
        id: "IDIS-2011",
        rust_variant: None,
        macos_trace_key: Some("vd_create_failed"),
        diagnostic: diag!(
            "virtual_display",
            Severity::Error,
            "macOS 虚拟显示器创建失败",
            "检查是否超出系统虚拟屏上限，或尝试销毁闲置虚拟屏后重试。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacStandaloneVdCreateFailed,
        id: "IDIS-2012",
        rust_variant: None,
        macos_trace_key: Some("standalone_vd_create_failed"),
        diagnostic: diag!(
            "virtual_display",
            Severity::Error,
            "独立临时虚拟屏创建失败",
            "检查系统虚拟屏额度或尝试改用常见分辨率（如 1280×720）。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacVdTerminated,
        id: "IDIS-2013",
        rust_variant: None,
        macos_trace_key: Some("vd_terminated"),
        diagnostic: diag!(
            "virtual_display",
            Severity::Warn,
            "系统终止了已创建的虚拟显示器",
            "通常发生在系统休眠或分辨率切换期间，重新连接即可自动重建。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScVirtualDisplayMissing,
        id: "IDIS-2014",
        rust_variant: None,
        macos_trace_key: Some("sc_virtual_display_missing"),
        diagnostic: diag!(
            "virtual_display",
            Severity::Warn,
            "ScreenCaptureKit 暂未发现目标虚拟屏",
            "等待系统拓扑刷新或重新切换屏幕来源。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacVdScaleMismatch,
        id: "IDIS-2015",
        rust_variant: None,
        macos_trace_key: Some("vd_scale_mismatch"),
        diagnostic: diag!(
            "virtual_display",
            Severity::Warn,
            "虚拟屏缩放比例与预期不一致（已触发自愈）",
            "如画面比例异常，可在「全局配置」重新应用分辨率与 HiDPI。",
            "macos/bridge.m"
        ),
    },
    // ==================== 21xx: Window Share & Routing ====================
    LogCodeMeta {
        code: LogCode::CustomWebCaptureResumeFailed,
        id: "IDIS-2101",
        rust_variant: Some("CustomWebCaptureResumeFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "window_share",
            Severity::Warn,
            "解锁或切换后恢复自定义网页屏幕采集失败",
            "在「在线连接」中重新为观众选择目标屏幕或窗口。",
            "src/session/web_screen/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WindowMaskBlockedShare,
        id: "IDIS-2104",
        rust_variant: Some("WindowMaskBlockedShare"),
        macos_trace_key: None,
        diagnostic: diag!(
            "window_share",
            Severity::Warn,
            "窗口遮罩策略已拦截敏感窗口共享",
            "目标窗口命中「窗口遮罩」规则；如需单独共享请调整或停用对应遮罩规则组。",
            "src/session/web_screen/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WindowMaskOverlayUnavailable,
        id: "IDIS-2105",
        rust_variant: Some("WindowMaskOverlayUnavailable"),
        macos_trace_key: None,
        diagnostic: diag!(
            "window_share",
            Severity::Warn,
            "当前平台或环境不支持原生窗口遮罩层",
            "仅 macOS 支持实时原生窗口遮罩；请确认系统权限完整，或改用单窗口共享以保护敏感内容。",
            "src/session/web_screen/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScWindowMissing,
        id: "IDIS-2111",
        rust_variant: None,
        macos_trace_key: Some("sc_window_missing"),
        diagnostic: diag!(
            "window_share",
            Severity::Warn,
            "共享的目标应用窗口已消失或不可采集",
            "请将目标窗口切回当前桌面，或在「画面与共享」刷新窗口列表重选。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScWindowGoneInStream,
        id: "IDIS-2112",
        rust_variant: None,
        macos_trace_key: Some("sc_window_gone_in_stream"),
        diagnostic: diag!(
            "window_share",
            Severity::Warn,
            "应用窗口采集过程中目标窗口被关闭或移出桌面",
            "重新打开该窗口并在「画面与共享」中再次推送。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScWindowResizeUpdErr,
        id: "IDIS-2113",
        rust_variant: None,
        macos_trace_key: Some("sc_window_resize_upd_err"),
        diagnostic: diag!(
            "window_share",
            Severity::Warn,
            "单窗口缩放后动态更新采集尺寸报错",
            "停止拖动窗口等待画面自动重建，若仍异常可重新点选该窗口。",
            "macos/bridge.m"
        ),
    },
    // ==================== 22xx: macOS Native Capture & VideoToolbox ====================
    LogCodeMeta {
        code: LogCode::WindowOffscreenOrMinimized,
        id: "IDIS-2201",
        rust_variant: Some("WindowOffscreenOrMinimized"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_macos",
            Severity::Warn,
            "所选 macOS 单窗口已最小化或位于其他桌面，采集无画面",
            "在 Mac 上将该窗口恢复到当前桌面并切回前台，或改选其他在前台显示的窗口。",
            "src/web/ws_stream.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::DisplayCaptureStartFailed,
        id: "IDIS-2202",
        rust_variant: Some("DisplayCaptureStartFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_macos",
            Severity::Error,
            "显示器采集与编码管线启动失败",
            "查看上方权限或虚拟屏根因提示，确认目标显示器有效后重试。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::CaptureFrameChannelClosed,
        id: "IDIS-2203",
        rust_variant: Some("CaptureFrameChannelClosed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_macos",
            Severity::Warn,
            "采集帧通道意外关闭，推流连接随之断开",
            "通常由上游采集或编码退出引起，请结合权限/虚拟屏日志定位。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScStartTimeout,
        id: "IDIS-2211",
        rust_variant: None,
        macos_trace_key: Some("sc_start_timeout"),
        diagnostic: diag!(
            "capture_macos",
            Severity::Error,
            "macOS ScreenCaptureKit 启动超时",
            "检查系统录屏权限或 WindowServer 响应状态，尝试重连或重启 idis。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScRestartStopped,
        id: "IDIS-2212",
        rust_variant: None,
        macos_trace_key: Some("sc_restart_stopped"),
        diagnostic: diag!(
            "capture_macos",
            Severity::Error,
            "macOS 采集重启重试耗尽并已停止",
            "可能因权限撤销、显示器消失或系统休眠导致，请重新建立连接。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacVtRebuildFailed,
        id: "IDIS-2213",
        rust_variant: None,
        macos_trace_key: Some("vt_rebuild_failed"),
        diagnostic: diag!(
            "capture_macos",
            Severity::Error,
            "VideoToolbox 硬件 H.264 编码器重建失败",
            "尝试降低分辨率/帧率或重新连接画面，如持续复现请反馈给开发者。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacVtEncodeErr,
        id: "IDIS-2214",
        rust_variant: None,
        macos_trace_key: Some("vt_encode_err"),
        diagnostic: diag!(
            "capture_macos",
            Severity::Warn,
            "VideoToolbox 单帧编码报错",
            "偶发错误会自动恢复；若持续出现请降低分辨率或码率后重试。",
            "macos/bridge.m"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacScFirstFrameWatchdog,
        id: "IDIS-2215",
        rust_variant: None,
        macos_trace_key: Some("sc_first_frame_watchdog"),
        diagnostic: diag!(
            "capture_macos",
            Severity::Warn,
            "macOS 采集首帧超时并触发阶梯恢复",
            "常见于目标屏幕静止或后台最小化，移动鼠标/切到前台通常可恢复出帧。",
            "macos/bridge.m"
        ),
    },
    // ==================== 23xx: FFmpeg / Windows / Linux Capture ====================
    LogCodeMeta {
        code: LogCode::FfmpegProcessExited,
        id: "IDIS-2301",
        rust_variant: Some("FfmpegProcessExited"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_ffmpeg",
            Severity::Error,
            "FFmpeg 采集进程意外退出",
            "检查「全局配置 → 进阶参数」中的 FFmpeg 路径、显卡驱动及系统权限。",
            "src/platform/ffmpeg_capture.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WinDdagrabProbeTimeout,
        id: "IDIS-2302",
        rust_variant: Some("WinDdagrabProbeTimeout"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_ffmpeg",
            Severity::Warn,
            "Windows DXGI (ddagrab) 采集探测超时",
            "系统将尝试降级到 gdigrab；建议检查显卡驱动或多显卡切换设置。",
            "src/platform/windows.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WinDdagrabFallbackGdigrab,
        id: "IDIS-2303",
        rust_variant: Some("WinDdagrabFallbackGdigrab"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_ffmpeg",
            Severity::Warn,
            "Windows 采集已降级为 GDI (gdigrab) 模式",
            "GDI 帧率与性能低于 DXGI，如画面偏卡可检查显卡输出与锁屏服务权限。",
            "src/platform/windows.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::LinuxX11Unavailable,
        id: "IDIS-2304",
        rust_variant: Some("LinuxX11Unavailable"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_ffmpeg",
            Severity::Warn,
            "Linux X11 连接不可用（可能处于纯 Wayland 会话）",
            "确认已启用 XWayland 或切换至 X11 会话以获取完整屏幕采集能力。",
            "src/platform/linux.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::AutoScreenshotCaptureFailed,
        id: "IDIS-2305",
        rust_variant: Some("AutoScreenshotCaptureFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_ffmpeg",
            Severity::Warn,
            "持续截屏单次抓帧失败",
            "确认目标屏幕仍在线且截屏保存目录具备写入权限。",
            "src/session/auto_screenshot.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WinNoActiveDisplay,
        id: "IDIS-2306",
        rust_variant: Some("WinNoActiveDisplay"),
        macos_trace_key: None,
        diagnostic: diag!(
            "capture_ffmpeg",
            Severity::Warn,
            "Windows 未检测到活跃显示器输出（DXGI 枚举失败）",
            "检测到主机可能无外接显示器或显示器已休眠/断电，GDI 抓屏可能输出纯黑画面；请唤醒/接通显示器、插入 HDMI/DP 虚拟欺骗器，或安装 Windows 虚拟显示器驱动。",
            "src/platform/windows.rs"
        ),
    },
    // ==================== 30xx: USB / usbmuxd ====================
    LogCodeMeta {
        code: LogCode::UsbPreAuthDeadlineExceeded,
        id: "IDIS-3001",
        rust_variant: Some("UsbPreAuthDeadlineExceeded"),
        macos_trace_key: None,
        diagnostic: diag!(
            "usb_transport",
            Severity::Warn,
            "USB PeerTalk 握手前认证超时",
            "重新插拔数据线并在 iPad 端重新打开客户端。",
            "src/transport/usbmux.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::UsbTelemetryPacketError,
        id: "IDIS-3002",
        rust_variant: Some("UsbTelemetryPacketError"),
        macos_trace_key: None,
        diagnostic: diag!(
            "usb_transport",
            Severity::Warn,
            "USB 控制通道数据包读取异常",
            "检查 USB 线缆稳定性或更换主机接口。",
            "src/transport/usbmux.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::UsbMaxConnectionsReached,
        id: "IDIS-3003",
        rust_variant: Some("UsbMaxConnectionsReached"),
        macos_trace_key: None,
        diagnostic: diag!(
            "usb_transport",
            Severity::Warn,
            "USB 连接被拒：已达到最大扩展屏连接数上限",
            "在「全局配置」中调大「iPad 扩展屏上限」，或先断开闲置设备。",
            "src/transport/usbmux.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::UsbVideoSendFailed,
        id: "IDIS-3004",
        rust_variant: Some("UsbVideoSendFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "usb_transport",
            Severity::Warn,
            "USB 视频帧写出超时或中断，会话已主动断开重连",
            "检查 USB 数据线接触与供电稳定性，若频繁出现可尝试更换接口或数据线。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::UsbUsbmuxdUnavailable,
        id: "IDIS-3005",
        rust_variant: Some("UsbUsbmuxdUnavailable"),
        macos_trace_key: None,
        diagnostic: diag!(
            "usb_transport",
            Severity::Warn,
            "无法连接本地 usbmuxd（USB 有线监听离线）",
            "macOS 请确认系统 usbmuxd 正常；Windows 请安装/启动 Apple Mobile Device Service (Apple Devices / iTunes)；Linux 请启动 usbmuxd 服务。",
            "src/transport/usbmux.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::UsbPeerTalkReadError,
        id: "IDIS-3006",
        rust_variant: Some("UsbPeerTalkReadError"),
        macos_trace_key: None,
        diagnostic: diag!(
            "usb_transport",
            Severity::Warn,
            "USB PeerTalk 连接读取异常断开",
            "检查 USB 数据线或转接头接触是否松动，尽量直连主机 USB 接口避免无源扩展坞。",
            "src/transport/usbmux.rs"
        ),
    },
    // ==================== 31xx: Wi-Fi / Bonjour / ABR ====================
    LogCodeMeta {
        code: LogCode::WifiServerStartFailed,
        id: "IDIS-3101",
        rust_variant: Some("WifiServerStartFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Error,
            "Wi-Fi 监听端口启动失败（可能端口已被占用）",
            "检查端口是否冲突或更换 --wifi-port 启动参数。",
            "src/main.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WifiDataPortTimeout,
        id: "IDIS-3102",
        rust_variant: Some("WifiDataPortTimeout"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Error,
            "Wi-Fi 控制通道已认证，但数据端口 15 秒内未连上（典型防火墙拦截）",
            "在系统防火墙/安全软件中放行 idis 的 Wi-Fi 数据端口，并确认无隔离 VLAN。",
            "src/session/handshake.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::ClientActivityTimeout,
        id: "IDIS-3103",
        rust_variant: Some("ClientActivityTimeout"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Warn,
            "设备心跳超时，会话已被自动回收",
            "检查 Wi-Fi 信号稳定性或 iPad 是否熄屏挂起。",
            "src/session/handshake.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::UdpCursorFallbackTelemetry,
        id: "IDIS-3104",
        rust_variant: Some("UdpCursorFallbackTelemetry"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Info,
            "UDP 光标通道发送失败，已自动降级通过 TCP 同步光标",
            "通常不影响使用；若需 120Hz 独立光标请放行局域网 UDP 流量。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::BonjourAdvertisementUnavailable,
        id: "IDIS-3105",
        rust_variant: Some("BonjourAdvertisementUnavailable"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Warn,
            "局域网 Bonjour/mDNS 自动发现广播不可用",
            "不影响手动连接，可直接扫码或手动输入「在线连接」中的 Wi-Fi IP 地址。",
            "src/transport/wifi.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::AbrQualityUpdateFailed,
        id: "IDIS-3106",
        rust_variant: Some("AbrQualityUpdateFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Warn,
            "弱网自适应 (ABR) 调整编码画质时报错",
            "网络抖动恢复后会自动重试，如持续卡顿可手动调低码率。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WifiVideoSendFailed,
        id: "IDIS-3107",
        rust_variant: Some("WifiVideoSendFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "wifi_transport",
            Severity::Warn,
            "Wi-Fi 视频帧写出超时或中断，会话已主动断开以防半帧死链",
            "检查局域网 Wi-Fi 信号波动或 iPad 息屏/省电休眠；可在「全局配置 → Wi-Fi 写超时断连容忍」调高超时阈值（或点击下方一键调优），必要时切至 5GHz、降低码率或改用 USB 直连。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacBonjourPublishErr,
        id: "IDIS-3111",
        rust_variant: None,
        macos_trace_key: Some("bonjour_publish_err"),
        diagnostic: diag!(
            "wifi_transport",
            Severity::Warn,
            "macOS Bonjour 服务发布报错",
            "可忽略并直接使用二维码或手动输入局域网 IP 连接。",
            "macos/bridge.m"
        ),
    },
    // ==================== 32xx: Web Stream / WS / TLS ====================
    LogCodeMeta {
        code: LogCode::WebViewerListenerBindFailed,
        id: "IDIS-3201",
        rust_variant: Some("WebViewerListenerBindFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "web_stream",
            Severity::Error,
            "独立网页观看端口绑定失败",
            "检查系统网络接口或端口权限限制，尝试重启 idis。",
            "src/web/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WebWsPongTimeout,
        id: "IDIS-3202",
        rust_variant: Some("WebWsPongTimeout"),
        macos_trace_key: None,
        diagnostic: diag!(
            "web_stream",
            Severity::Warn,
            "浏览器 WebSocket 超过 45 秒无心跳响应，连接已自动关闭",
            "常见于手机熄屏、后台挂起或网络中断，切回前台点「重连画面」即可。",
            "src/web/ws_stream.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::StandaloneCaptureTerminated,
        id: "IDIS-3203",
        rust_variant: Some("StandaloneCaptureTerminated"),
        macos_trace_key: None,
        diagnostic: diag!(
            "web_stream",
            Severity::Error,
            "独立网页副屏采集后端意外终止",
            "结合上方系统权限或虚拟屏告警排查，并尝试点击「重连画面」。",
            "src/session/web_screen/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WebWsStreamRejected,
        id: "IDIS-3204",
        rust_variant: Some("WebWsStreamRejected"),
        macos_trace_key: None,
        diagnostic: diag!(
            "web_stream",
            Severity::Warn,
            "网页视频流握手被服务端拒绝",
            "检查观看人数是否已满、是否处于省电模式或登录态是否已过期。",
            "src/web/ws_stream.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::WebWsZeroFramesAfter3s,
        id: "IDIS-3205",
        rust_variant: Some("WebWsZeroFramesAfter3s"),
        macos_trace_key: None,
        diagnostic: diag!(
            "web_stream",
            Severity::Warn,
            "网页视频流建连后 3 秒仍未收到首帧（静默零帧）",
            "检查目标窗口是否最小化、系统录屏权限是否生效，或点击重连/切换画面源。",
            "src/web/ws_stream.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::TlsInitFallbackHttp,
        id: "IDIS-3206",
        rust_variant: Some("TlsInitFallbackHttp"),
        macos_trace_key: None,
        diagnostic: diag!(
            "web_stream",
            Severity::Warn,
            "HTTPS / Tailscale 证书初始化失败，已自动回退为 HTTP",
            "检查 Tailscale 管理后台（DNS 页面）是否已开启 MagicDNS 与 HTTPS Certificates，或确认 --tls-cert 与 --tls-key 证书私钥匹配。",
            "src/web/tls.rs"
        ),
    },
    // ==================== 33xx: P2P Relay ====================
    LogCodeMeta {
        code: LogCode::P2pFallbackWsDirect,
        id: "IDIS-3301",
        rust_variant: Some("P2pFallbackWsDirect"),
        macos_trace_key: None,
        diagnostic: diag!(
            "p2p_relay",
            Severity::Warn,
            "浏览器 WebRTC P2P 接力已回退至 WS 直连",
            "通常由局域网隔离、mDNS 受限或中继节点切后台导致，已自动降级保底播放。",
            "src/web/p2p.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::P2pSignalingSaturated,
        id: "IDIS-3302",
        rust_variant: Some("P2pSignalingSaturated"),
        macos_trace_key: None,
        diagnostic: diag!(
            "p2p_relay",
            Severity::Warn,
            "P2P 信令通道拥塞或已关闭",
            "如多人观看频繁掉线，可在「全局配置」中关闭 P2P 改用直连。",
            "src/web/p2p.rs"
        ),
    },
    // ==================== 34xx: Remote Input & Gestures ====================
    LogCodeMeta {
        code: LogCode::RemoteInputDroppedNoPermission,
        id: "IDIS-3401",
        rust_variant: Some("RemoteInputDroppedNoPermission"),
        macos_trace_key: None,
        diagnostic: diag!(
            "input_gestures",
            Severity::Warn,
            "收到远程输入事件但因缺少权限被丢弃",
            "请授予系统「辅助功能」权限，并确认顶部「远程控屏」已开启。",
            "src/session/data_channel.rs",
            also: LogCode::AccessibilityNotGranted
        ),
    },
    LogCodeMeta {
        code: LogCode::RemoteInputDecodeFailed,
        id: "IDIS-3402",
        rust_variant: Some("RemoteInputDecodeFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "input_gestures",
            Severity::Warn,
            "远程输入数据包解码失败",
            "可能为客户端协议不兼容或网络异常，请反馈此日志给开发者。",
            "src/session/data_channel.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::GlobalHotkeyRegisterFailed,
        id: "IDIS-3405",
        rust_variant: Some("GlobalHotkeyRegisterFailed"),
        macos_trace_key: None,
        diagnostic: diag!(
            "input_gestures",
            Severity::Warn,
            "全局快捷键注册失败（可能与系统或其他应用快捷键冲突）",
            "请在「操控手势 → 快捷键管理」中为冲突的快捷键更换按键组合。",
            "src/session/web_screen/mod.rs"
        ),
    },
    LogCodeMeta {
        code: LogCode::MacInjectMouseZeroBounds,
        id: "IDIS-3411",
        rust_variant: None,
        macos_trace_key: Some("inject_mouse_zero_bounds"),
        diagnostic: diag!(
            "input_gestures",
            Severity::Warn,
            "注入鼠标时目标显示器边界为空（坐标无法映射）",
            "虚拟屏可能正处于重建或已被销毁，请重新选择显示屏幕。",
            "macos/bridge.m"
        ),
    },
    // ==================== 40xx: High-PII Audit Events ====================
    LogCodeMeta {
        code: LogCode::HandshakeReceived,
        id: "IDIS-4001",
        rust_variant: Some("HandshakeReceived"),
        macos_trace_key: None,
        diagnostic: None,
    },
];

impl LogCode {
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn meta(self) -> &'static LogCodeMeta {
        CATALOG
            .iter()
            .find(|m| m.code == self)
            .expect("every LogCode variant must exist in CATALOG")
    }

    pub fn as_str(self) -> &'static str {
        self.meta().id
    }

    pub fn diagnostic(self) -> Option<&'static DiagnosticBinding> {
        self.meta().diagnostic.as_ref()
    }

    /// Lookup by canonical code string such as `"IDIS-1201"`.
    pub fn from_code_str(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        CATALOG.iter().find(|m| m.id == trimmed).map(|m| m.code)
    }

    /// Lookup by native `macos/bridge.m` trace event key (e.g., `"sc_permission_denied"`).
    pub fn from_macos_trace_event(name: &str) -> Option<Self> {
        CATALOG
            .iter()
            .find(|m| m.macos_trace_key == Some(name))
            .map(|m| m.code)
    }

    /// Extract the first embedded `[IDIS-XXXX]` tag from a rendered log line, if present.
    pub fn extract_from_message(msg: &str) -> Option<Self> {
        let bytes = msg.as_bytes();
        let mut i = 0;
        while i + 11 <= bytes.len() {
            if &bytes[i..i + 6] == b"[IDIS-"
                && bytes[i + 6..i + 10].iter().all(|b| b.is_ascii_digit())
                && bytes[i + 10] == b']'
            {
                if let Some(code) = Self::from_code_str(&msg[i + 1..i + 10]) {
                    return Some(code);
                }
            }
            i += 1;
        }
        None
    }
}

/// Typed structured log event templates.
///
/// Every variant binds to a unique [`LogCode`], declares whether each argument is [`Public`],
/// [`Sensitive`], or [`Scrubbed`], and renders both local-terminal and sanitized-shared forms
/// from a single template definition.
pub enum LogEvent<'a> {
    // 10xx
    ScreenRecordingDenied,
    AccessibilityNotGranted {
        context: Public<&'a str>,
    },

    // 11xx
    ConfigReadOnlyFallback {
        path: Sensitive<&'a str>,
        err: Scrubbed<&'a str>,
    },
    ConfigSkipAutoWrite {
        path: Sensitive<&'a str>,
    },
    ConfigPersistFailed {
        path: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    PowerPolicyUnpluggedPortsClosed {
        ipad_wifi: Public<bool>,
        web_sharing: Public<bool>,
    },
    PowerPolicyChargingPortsOpened {
        ipad_wifi: Public<bool>,
        web_sharing: Public<bool>,
    },

    // 12xx
    AdminLoginFailed {
        peer: Sensitive<&'a dyn fmt::Display>,
    },
    ViewerPasscodeFailed {
        peer: Sensitive<&'a dyn fmt::Display>,
    },
    HandshakeRejectedHostLocked {
        session: Sensitive<&'a str>,
    },
    HostScreenLocked {
        ipad_policy: Public<&'a str>,
        web_policy: Public<&'a str>,
        grace_delay_secs: Public<u64>,
    },
    HandshakeDeclinedByPolicy {
        peer: Sensitive<&'a dyn fmt::Display>,
        reason: Public<HandshakeDeclineReason>,
    },
    AuthRateLimited {
        peer: Sensitive<&'a dyn fmt::Display>,
        listen_ip: Sensitive<&'a dyn fmt::Display>,
        scope: Public<&'a str>,
        entry: Public<&'a str>,
    },
    PendingApprovalResolvedByHotkey {
        kind: Public<&'a str>,
        name: Sensitive<&'a str>,
        decision: Public<&'a str>,
    },

    // 20xx
    LiveVideoReconfigureFailed {
        session: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },

    // 21xx
    CustomWebCaptureResumeFailed {
        target_id: Scrubbed<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    WindowMaskBlockedShare {
        target: Public<String>,
        reason: Public<String>,
    },
    WindowMaskOverlayUnavailable {
        reason: Public<String>,
    },

    // 22xx
    WindowOffscreenOrMinimized {
        target: Public<&'a str>,
    },
    DisplayCaptureStartFailed {
        session: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    CaptureFrameChannelClosed {
        session: Sensitive<&'a str>,
        detail: Scrubbed<&'a str>,
    },

    // 23xx
    FfmpegProcessExited,
    WinDdagrabProbeTimeout {
        output_idx: Public<u32>,
    },
    WinDdagrabFallbackGdigrab {
        output_idx: Public<u32>,
    },
    LinuxX11Unavailable,
    AutoScreenshotCaptureFailed {
        screen_id: Public<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    WinNoActiveDisplay {
        output_idx: Public<u32>,
    },

    // 30xx
    UsbPreAuthDeadlineExceeded {
        session: Sensitive<&'a str>,
    },
    UsbTelemetryPacketError {
        session: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    UsbMaxConnectionsReached {
        session: Sensitive<&'a str>,
    },
    UsbVideoSendFailed {
        session: Sensitive<&'a str>,
        sent_frames: Public<u64>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    UsbUsbmuxdUnavailable {
        addr: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    UsbPeerTalkReadError {
        session: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },

    // 31xx
    WifiServerStartFailed {
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    WifiDataPortTimeout {
        session: Sensitive<&'a str>,
        data_port: Public<u16>,
    },
    ClientActivityTimeout {
        session: Sensitive<&'a str>,
        timeout_secs: Public<u64>,
    },
    UdpCursorFallbackTelemetry {
        session: Sensitive<&'a str>,
        reason: Scrubbed<&'a str>,
        is_client_request: Public<bool>,
    },
    BonjourAdvertisementUnavailable {
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    AbrQualityUpdateFailed {
        scope: Sensitive<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    WifiVideoSendFailed {
        session: Sensitive<&'a str>,
        sent_frames: Public<u64>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },

    // 32xx
    WebViewerListenerBindFailed {
        bind_addr: Public<&'a dyn fmt::Display>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    WebWsPongTimeout {
        peer: Sensitive<&'a dyn fmt::Display>,
        viewer_id: Public<u64>,
    },
    StandaloneCaptureTerminated {
        detail: Scrubbed<&'a str>,
    },
    WebWsStreamRejected {
        peer: Sensitive<&'a dyn fmt::Display>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    WebWsZeroFramesAfter3s {
        viewer_id: Public<u64>,
        target: Public<&'a str>,
    },
    TlsInitFallbackHttp {
        err: Scrubbed<&'a dyn fmt::Display>,
    },

    // 33xx
    P2pFallbackWsDirect {
        viewer_id: Public<u64>,
        prev_parent_id: Public<u64>,
        reason: Public<&'a str>,
    },
    P2pSignalingSaturated {
        err: Scrubbed<&'a dyn fmt::Display>,
    },

    // 34xx
    RemoteInputDroppedNoPermission {
        session: Sensitive<&'a str>,
    },
    RemoteInputDecodeFailed {
        session: Sensitive<&'a str>,
        len: Public<usize>,
        head_hex: Public<&'a str>,
        err: Scrubbed<&'a dyn fmt::Display>,
    },
    GlobalHotkeyRegisterFailed {
        keys: Public<String>,
        action: Public<String>,
        reason: Scrubbed<String>,
    },

    // 40xx — High-PII Audit
    HandshakeReceived {
        session: Sensitive<&'a str>,
        device_name: Sensitive<&'a str>,
        fingerprint: Sensitive<&'a str>,
        uid: Sensitive<&'a str>,
        model: Public<&'a str>,
        os_version: Public<&'a str>,
        app_version: Public<&'a str>,
        proto: Public<u32>,
        width: Public<u32>,
        height: Public<u32>,
        eff_width: Public<u32>,
        eff_height: Public<u32>,
        telemetry_cursor: Public<bool>,
    },
}

impl LogEvent<'_> {
    pub fn code(&self) -> LogCode {
        self.code_sys_auth()
            .or_else(|| self.code_capture())
            .or_else(|| self.code_usb())
            .or_else(|| self.code_wifi())
            .or_else(|| self.code_web_p2p_input_audit())
            .expect("all LogEvent variants must map to a LogCode")
    }

    fn code_sys_auth(&self) -> Option<LogCode> {
        Some(match self {
            Self::ScreenRecordingDenied => LogCode::ScreenRecordingDenied,
            Self::AccessibilityNotGranted { .. } => LogCode::AccessibilityNotGranted,
            Self::ConfigReadOnlyFallback { .. } => LogCode::ConfigReadOnlyFallback,
            Self::ConfigSkipAutoWrite { .. } => LogCode::ConfigSkipAutoWrite,
            Self::ConfigPersistFailed { .. } => LogCode::ConfigPersistFailed,
            Self::PowerPolicyUnpluggedPortsClosed { .. } => {
                LogCode::PowerPolicyUnpluggedPortsClosed
            }
            Self::PowerPolicyChargingPortsOpened { .. } => LogCode::PowerPolicyChargingPortsOpened,
            Self::AdminLoginFailed { .. } => LogCode::AdminLoginFailed,
            Self::ViewerPasscodeFailed { .. } => LogCode::ViewerPasscodeFailed,
            Self::HandshakeRejectedHostLocked { .. } => LogCode::HandshakeRejectedHostLocked,
            Self::HostScreenLocked { .. } => LogCode::HostScreenLocked,
            Self::AuthRateLimited { .. } => LogCode::AuthRateLimited,
            Self::HandshakeDeclinedByPolicy { .. } => LogCode::HandshakeDeclinedByPolicy,
            Self::PendingApprovalResolvedByHotkey { .. } => LogCode::PendingApprovalResolvedByHotkey,
            _ => return None,
        })
    }

    fn code_capture(&self) -> Option<LogCode> {
        Some(match self {
            Self::LiveVideoReconfigureFailed { .. } => LogCode::LiveVideoReconfigureFailed,
            Self::CustomWebCaptureResumeFailed { .. } => LogCode::CustomWebCaptureResumeFailed,
            Self::WindowMaskBlockedShare { .. } => LogCode::WindowMaskBlockedShare,
            Self::WindowMaskOverlayUnavailable { .. } => LogCode::WindowMaskOverlayUnavailable,
            Self::WindowOffscreenOrMinimized { .. } => LogCode::WindowOffscreenOrMinimized,
            Self::DisplayCaptureStartFailed { .. } => LogCode::DisplayCaptureStartFailed,
            Self::CaptureFrameChannelClosed { .. } => LogCode::CaptureFrameChannelClosed,
            Self::FfmpegProcessExited => LogCode::FfmpegProcessExited,
            Self::WinDdagrabProbeTimeout { .. } => LogCode::WinDdagrabProbeTimeout,
            Self::WinDdagrabFallbackGdigrab { .. } => LogCode::WinDdagrabFallbackGdigrab,
            Self::LinuxX11Unavailable => LogCode::LinuxX11Unavailable,
            Self::AutoScreenshotCaptureFailed { .. } => LogCode::AutoScreenshotCaptureFailed,
            Self::WinNoActiveDisplay { .. } => LogCode::WinNoActiveDisplay,
            _ => return None,
        })
    }

    fn code_usb(&self) -> Option<LogCode> {
        Some(match self {
            Self::UsbPreAuthDeadlineExceeded { .. } => LogCode::UsbPreAuthDeadlineExceeded,
            Self::UsbTelemetryPacketError { .. } => LogCode::UsbTelemetryPacketError,
            Self::UsbMaxConnectionsReached { .. } => LogCode::UsbMaxConnectionsReached,
            Self::UsbVideoSendFailed { .. } => LogCode::UsbVideoSendFailed,
            Self::UsbUsbmuxdUnavailable { .. } => LogCode::UsbUsbmuxdUnavailable,
            Self::UsbPeerTalkReadError { .. } => LogCode::UsbPeerTalkReadError,
            _ => return None,
        })
    }

    fn code_wifi(&self) -> Option<LogCode> {
        Some(match self {
            Self::WifiServerStartFailed { .. } => LogCode::WifiServerStartFailed,
            Self::WifiDataPortTimeout { .. } => LogCode::WifiDataPortTimeout,
            Self::ClientActivityTimeout { .. } => LogCode::ClientActivityTimeout,
            Self::UdpCursorFallbackTelemetry { .. } => LogCode::UdpCursorFallbackTelemetry,
            Self::BonjourAdvertisementUnavailable { .. } => LogCode::BonjourAdvertisementUnavailable,
            Self::AbrQualityUpdateFailed { .. } => LogCode::AbrQualityUpdateFailed,
            Self::WifiVideoSendFailed { .. } => LogCode::WifiVideoSendFailed,
            _ => return None,
        })
    }

    fn code_web_p2p_input_audit(&self) -> Option<LogCode> {
        Some(match self {
            Self::WebViewerListenerBindFailed { .. } => LogCode::WebViewerListenerBindFailed,
            Self::WebWsPongTimeout { .. } => LogCode::WebWsPongTimeout,
            Self::StandaloneCaptureTerminated { .. } => LogCode::StandaloneCaptureTerminated,
            Self::WebWsStreamRejected { .. } => LogCode::WebWsStreamRejected,
            Self::WebWsZeroFramesAfter3s { .. } => LogCode::WebWsZeroFramesAfter3s,
            Self::TlsInitFallbackHttp { .. } => LogCode::TlsInitFallbackHttp,
            Self::P2pFallbackWsDirect { .. } => LogCode::P2pFallbackWsDirect,
            Self::P2pSignalingSaturated { .. } => LogCode::P2pSignalingSaturated,
            Self::RemoteInputDroppedNoPermission { .. } => LogCode::RemoteInputDroppedNoPermission,
            Self::RemoteInputDecodeFailed { .. } => LogCode::RemoteInputDecodeFailed,
            Self::GlobalHotkeyRegisterFailed { .. } => LogCode::GlobalHotkeyRegisterFailed,
            Self::HandshakeReceived { .. } => LogCode::HandshakeReceived,
            _ => return None,
        })
    }

    pub fn level(&self) -> LogLevel {
        match self {
            Self::DisplayCaptureStartFailed { .. } | Self::WifiServerStartFailed { .. } => {
                LogLevel::Error
            }
            Self::HostScreenLocked { .. }
            | Self::PowerPolicyUnpluggedPortsClosed { .. }
            | Self::PowerPolicyChargingPortsOpened { .. }
            | Self::WinDdagrabProbeTimeout { .. }
            | Self::WinDdagrabFallbackGdigrab { .. }
            | Self::P2pFallbackWsDirect { .. }
            | Self::HandshakeReceived { .. }
            | Self::PendingApprovalResolvedByHotkey { .. } => LogLevel::Info,
            Self::UdpCursorFallbackTelemetry {
                is_client_request: Public(true),
                ..
            } => LogLevel::Debug,
            _ => LogLevel::Warn,
        }
    }

    /// Render the message template for the given [`RenderMode`] with canonical `[IDIS-XXXX]` prefix.
    pub fn render(&self, mode: RenderMode) -> String {
        let code = self.code().as_str();
        let body = self
            .render_sys_auth(mode)
            .or_else(|| self.render_capture(mode))
            .or_else(|| self.render_usb(mode))
            .or_else(|| self.render_wifi(mode))
            .or_else(|| self.render_web_p2p_input_audit(mode))
            .expect("all LogEvent variants must render a message body");
        format!("[{code}] {body}")
    }

    fn render_sys_auth(&self, mode: RenderMode) -> Option<String> {
        Some(match self {
            Self::ScreenRecordingDenied => {
                "macOS Screen Recording permission is NOT granted — open System Settings -> Privacy & Security -> Screen Recording, enable your Terminal app or `idis` (after upgrading, toggle off & on), then restart `idis`.".to_string()
            }
            Self::AccessibilityNotGranted { context } => format!(
                "{}, but OS Accessibility permission is NOT granted — remote mouse/keyboard input will be ignored until granted in System Settings -> Privacy & Security -> Accessibility (add your Terminal app / idis).",
                context.render_arg(mode)
            ),
            Self::ConfigReadOnlyFallback { path, err } => format!(
                "Failed to parse config file {}: {}; entering read-only fallback mode to protect existing file from being overwritten",
                path.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::ConfigSkipAutoWrite { path } => format!(
                "Skipping automatic write to {} because the existing file failed to parse at startup (fix it and reload, or explicitly save valid YAML in Web Admin)",
                path.render_arg(mode)
            ),
            Self::ConfigPersistFailed { path, err } => format!(
                "Failed to persist config to {}: {}",
                path.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::PowerPolicyUnpluggedPortsClosed {
                ipad_wifi,
                web_sharing,
            } => format!(
                "Host switched to battery power — auto-closed ports (ipad_wifi={}, web_sharing={})",
                ipad_wifi.render_arg(mode),
                web_sharing.render_arg(mode)
            ),
            Self::PowerPolicyChargingPortsOpened {
                ipad_wifi,
                web_sharing,
            } => format!(
                "Host connected to AC power / charging — auto-opened ports (ipad_wifi={}, web_sharing={})",
                ipad_wifi.render_arg(mode),
                web_sharing.render_arg(mode)
            ),
            Self::AdminLoginFailed { peer } => format!(
                "[web {}] Failed admin login attempt",
                peer.render_arg(mode)
            ),
            Self::ViewerPasscodeFailed { peer } => format!(
                "[web {}] Failed viewer passcode attempt",
                peer.render_arg(mode)
            ),
            Self::HandshakeRejectedHostLocked { session } => format!(
                "[{}] Rejecting incoming handshake while host screen is locked (on_lock_ipad=disconnect)",
                session.render_arg(mode)
            ),
            Self::HostScreenLocked {
                ipad_policy,
                web_policy,
                grace_delay_secs,
            } => {
                if grace_delay_secs.0 == 0 {
                    format!(
                        "Host screen locked — applying lock policies (ipad={}, web={})",
                        ipad_policy.render_arg(mode),
                        web_policy.render_arg(mode)
                    )
                } else {
                    format!(
                        "Host screen locked — will apply lock policies (ipad={}, web={}) after {}s grace delay unless unlocked",
                        ipad_policy.render_arg(mode),
                        web_policy.render_arg(mode),
                        grace_delay_secs.render_arg(mode)
                    )
                }
            }
            Self::HandshakeDeclinedByPolicy { peer, reason } => format!(
                "[{}] Handshake declined by access policy (reason={})",
                peer.render_arg(mode),
                reason.render_arg(mode)
            ),
            Self::AuthRateLimited {
                peer,
                listen_ip,
                scope,
                entry,
            } => format!(
                "[web {} -> {}] Rate-limited brute-force authentication attempt (scope={}, entry={})",
                peer.render_arg(mode),
                listen_ip.render_arg(mode),
                scope.render_arg(mode),
                entry.render_arg(mode)
            ),
            Self::PendingApprovalResolvedByHotkey {
                kind,
                name,
                decision,
            } => format!(
                "Head pending approval resolved via global hotkey (kind={}, name={}, decision={})",
                kind.render_arg(mode),
                name.render_arg(mode),
                decision.render_arg(mode)
            ),
            _ => return None,
        })
    }

    fn render_capture(&self, mode: RenderMode) -> Option<String> {
        Some(match self {
            Self::LiveVideoReconfigureFailed { session, err } => format!(
                "[{}] Live video reconfigure failed: {}",
                session.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::CustomWebCaptureResumeFailed { target_id, err } => format!(
                "Failed to resume custom Web capture for '{}' after unlock: {}",
                target_id.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::WindowMaskBlockedShare { target, reason } => format!(
                "[window-mask] Blocked window share for target={}: {}",
                target.render_arg(mode),
                reason.render_arg(mode)
            ),
            Self::WindowMaskOverlayUnavailable { reason } => format!(
                "[window-mask] Native window mask overlay unavailable: {}",
                reason.render_arg(mode)
            ),
            Self::WindowOffscreenOrMinimized { target } => format!(
                "[web-screen:{}] Target window is off-screen or minimized (on_screen=false) — macOS ScreenCaptureKit cannot deliver frames until restored",
                target.render_arg(mode)
            ),
            Self::DisplayCaptureStartFailed { session, err } => format!(
                "[{}] failed to start display capture/encoder: {}",
                session.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::CaptureFrameChannelClosed { session, detail } => format!(
                "[{}] capture frame channel closed unexpectedly — closing data socket ({})",
                session.render_arg(mode),
                detail.render_arg(mode)
            ),
            Self::FfmpegProcessExited => {
                "FFmpeg capture process exited unexpectedly — closing frame stream".to_string()
            }
            Self::WinDdagrabProbeTimeout { output_idx } => format!(
                "Windows ddagrab probe timed out (2500ms) for output_idx={}",
                output_idx.render_arg(mode)
            ),
            Self::WinDdagrabFallbackGdigrab { output_idx } => format!(
                "Windows ddagrab unavailable for output_idx={}, falling back to gdigrab",
                output_idx.render_arg(mode)
            ),
            Self::LinuxX11Unavailable => {
                "X11 connection unavailable (Wayland without XWayland?); defaulting to 1920x1080 capture".to_string()
            }
            Self::AutoScreenshotCaptureFailed { screen_id, err } => format!(
                "Continuous screenshot capture failed ({}): {}",
                screen_id.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::WinNoActiveDisplay { output_idx } => format!(
                "Windows DXGI found no active display output (output_idx={}) — host may be headless or monitor sleeping",
                output_idx.render_arg(mode)
            ),
            _ => return None,
        })
    }

    fn render_usb(&self, mode: RenderMode) -> Option<String> {
        Some(match self {
            Self::UsbPreAuthDeadlineExceeded { session } => format!(
                "[{}] USB PeerTalk pre-auth deadline exceeded; closing",
                session.render_arg(mode)
            ),
            Self::UsbTelemetryPacketError { session, err } => format!(
                "[{}] USB telemetry packet error: {}",
                session.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::UsbMaxConnectionsReached { session } => format!(
                "[{}] USB connection rejected: max connection limit reached",
                session.render_arg(mode)
            ),
            Self::UsbVideoSendFailed {
                session,
                sent_frames,
                err,
            } => format!(
                "[{}] USB video send failed after {} frames: {}",
                session.render_arg(mode),
                sent_frames.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::UsbUsbmuxdUnavailable { addr, err } => format!(
                "usbmuxd ({}) unavailable: {}",
                addr.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::UsbPeerTalkReadError { session, err } => format!(
                "[{}] USB PeerTalk read error: {}",
                session.render_arg(mode),
                err.render_arg(mode)
            ),
            _ => return None,
        })
    }

    fn render_wifi(&self, mode: RenderMode) -> Option<String> {
        Some(match self {
            Self::WifiServerStartFailed { err } => format!(
                "Failed to start Wi-Fi server: {}",
                err.render_arg(mode)
            ),
            Self::WifiDataPortTimeout { session, data_port } => format!(
                "[{}] Telemetry authorized but Wi-Fi data TCP port {} did not connect within 15s (check firewall/NAT) — closing half-connected session",
                session.render_arg(mode),
                data_port.render_arg(mode)
            ),
            Self::ClientActivityTimeout {
                session,
                timeout_secs,
            } => format!(
                "[{}] Client ping/activity timeout ({}s) — closing session and releasing virtual display",
                session.render_arg(mode),
                timeout_secs.render_arg(mode)
            ),
            Self::UdpCursorFallbackTelemetry {
                session,
                reason,
                is_client_request,
            } => {
                if is_client_request.0 {
                    format!(
                        "[{}] Client requested DisableUDPCursor — falling back to Telemetry cursor",
                        session.render_arg(mode)
                    )
                } else {
                    format!(
                        "[{}] UDP cursor send failed ({}); falling back to Telemetry cursor",
                        session.render_arg(mode),
                        reason.render_arg(mode)
                    )
                }
            }
            Self::BonjourAdvertisementUnavailable { err } => format!(
                "Bonjour advertisement unavailable: {}",
                err.render_arg(mode)
            ),
            Self::AbrQualityUpdateFailed { scope, err } => format!(
                "[{}] ABR stream quality update failed (will retry): {}",
                scope.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::WifiVideoSendFailed {
                session,
                sent_frames,
                err,
            } => format!(
                "[{}] Wi-Fi video send failed after {} frames: {}",
                session.render_arg(mode),
                sent_frames.render_arg(mode),
                err.render_arg(mode)
            ),
            _ => return None,
        })
    }

    fn render_web_p2p_input_audit(&self, mode: RenderMode) -> Option<String> {
        Some(match self {
            Self::WebViewerListenerBindFailed { bind_addr, err } => format!(
                "Failed to bind dynamic Web Viewer listener on {}: {}",
                bind_addr.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::WebWsPongTimeout { peer, viewer_id } => format!(
                "[web {}] Closing half-open/frozen WebSocket (viewer_id={}): no Pong received for >45s",
                peer.render_arg(mode),
                viewer_id.render_arg(mode)
            ),
            Self::StandaloneCaptureTerminated { detail } => format!(
                "[web-stream] Standalone capture backend terminated unexpectedly — clearing stale handle ({})",
                detail.render_arg(mode)
            ),
            Self::WebWsStreamRejected { peer, err } => format!(
                "[web {}] Rejected WebSocket viewer stream: {}",
                peer.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::WebWsZeroFramesAfter3s { viewer_id, target } => format!(
                "[web-stream] WebSocket viewer #{} received zero video frames after 3s (target={})",
                viewer_id.render_arg(mode),
                target.render_arg(mode)
            ),
            Self::TlsInitFallbackHttp { err } => format!(
                "TLS initialization failed (falling back to plain HTTP): {}",
                err.render_arg(mode)
            ),
            Self::P2pFallbackWsDirect {
                viewer_id,
                prev_parent_id,
                reason,
            } => format!(
                "[p2p] viewer #{} fell back to WS direct (prev parent #{}, reason={})",
                viewer_id.render_arg(mode),
                prev_parent_id.render_arg(mode),
                reason.render_arg(mode)
            ),
            Self::P2pSignalingSaturated { err } => format!(
                "[p2p] outbound signaling channel saturated/closed: {}",
                err.render_arg(mode)
            ),
            Self::RemoteInputDroppedNoPermission { session } => format!(
                "[{}] Dropping incoming remote input because OS Accessibility permission is NOT granted (if you upgraded idis or switched to launchd, remove and re-add idis in System Settings -> Privacy & Security -> Accessibility)",
                session.render_arg(mode)
            ),
            Self::RemoteInputDecodeFailed {
                session,
                len,
                head_hex,
                err,
            } => format!(
                "[{}] Failed to decode input packet on Data channel (len={}, head={}): {}",
                session.render_arg(mode),
                len.render_arg(mode),
                head_hex.render_arg(mode),
                err.render_arg(mode)
            ),
            Self::GlobalHotkeyRegisterFailed {
                keys,
                action,
                reason,
            } => format!(
                "[hotkey] Failed to register global hotkey '{}' ({}): {}",
                keys.render_arg(mode),
                action.render_arg(mode),
                reason.render_arg(mode)
            ),
            Self::HandshakeReceived {
                session,
                device_name,
                fingerprint,
                uid,
                model,
                os_version,
                app_version,
                proto,
                width,
                height,
                eff_width,
                eff_height,
                telemetry_cursor,
            } => format!(
                "[{}] Handshake from name={} (fp={}, uid={}, {}, iOS {}, app v{}), proto={}, res={}x{} (effective {}x{}), telemetryCursor={}",
                session.render_arg(mode),
                device_name.render_arg(mode),
                fingerprint.render_arg(mode),
                uid.render_arg(mode),
                model.render_arg(mode),
                os_version.render_arg(mode),
                app_version.render_arg(mode),
                proto.render_arg(mode),
                width.render_arg(mode),
                height.render_arg(mode),
                eff_width.render_arg(mode),
                eff_height.render_arg(mode),
                telemetry_cursor.render_arg(mode),
            ),
            _ => return None,
        })
    }
}

struct ActiveEmit {
    code: LogCode,
    sanitized_message: String,
}

thread_local! {
    static ACTIVE_EMIT: RefCell<Option<ActiveEmit>> = const { RefCell::new(None) };
}

struct EmitGuard(Option<ActiveEmit>);

impl EmitGuard {
    fn push(code: LogCode, sanitized_message: String) -> Self {
        let prev = ACTIVE_EMIT.with(|cell| {
            cell.borrow_mut().replace(ActiveEmit {
                code,
                sanitized_message,
            })
        });
        Self(prev)
    }
}

impl Drop for EmitGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        ACTIVE_EMIT.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

/// Read the active cataloged event metadata during synchronous `tracing::Event` dispatch
/// (consumed by [`crate::web::LogBufferLayer`]).
pub fn current_emitted_event() -> Option<(LogCode, String)> {
    ACTIVE_EMIT.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|a| (a.code, a.sanitized_message.clone()))
    })
}

/// Emit a cataloged [`LogEvent`] to `tracing` (local form) and synchronously attach its
/// `(LogCode, sanitized_message)` for [`crate::web::LogBufferLayer`].
pub fn emit(event: LogEvent<'_>) {
    let code = event.code();
    let local_msg = event.render(RenderMode::Local);
    let safe_msg = event.render(RenderMode::Sanitized);
    let _guard = EmitGuard::push(code, safe_msg);
    match event.level() {
        LogLevel::Error => tracing::error!(target: "idis::events", "{local_msg}"),
        LogLevel::Warn => tracing::warn!(target: "idis::events", "{local_msg}"),
        LogLevel::Info => tracing::info!(target: "idis::events", "{local_msg}"),
        LogLevel::Debug => tracing::debug!(target: "idis::events", "{local_msg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::GRAPH_NODES;
    use crate::web::{LogBuffer, LogBufferLayer};
    use std::collections::HashSet;
    use std::path::Path;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn catalog_ids_are_unique_and_bound_to_valid_graph_nodes() {
        let valid_nodes: HashSet<&str> = GRAPH_NODES.iter().map(|n| n.id).collect();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut seen_u16 = HashSet::new();
        let mut seen_ids = HashSet::new();
        let mut seen_mac_keys = HashSet::new();

        for entry in CATALOG {
            assert!(
                seen_u16.insert(entry.code.as_u16()),
                "duplicate numeric LogCode {}",
                entry.code.as_u16()
            );
            assert!(seen_ids.insert(entry.id), "duplicate id {}", entry.id);
            assert_eq!(
                entry.id,
                format!("IDIS-{:04}", entry.code.as_u16()),
                "id string must match numeric LogCode"
            );
            assert_eq!(LogCode::from_code_str(entry.id), Some(entry.code));
            assert_eq!(
                LogCode::extract_from_message(&format!("[{}] test msg", entry.id)),
                Some(entry.code)
            );
            if let Some(mk) = entry.macos_trace_key {
                assert!(seen_mac_keys.insert(mk), "duplicate macos_trace_key {mk}");
                assert_eq!(LogCode::from_macos_trace_event(mk), Some(entry.code));
            }
            if let Some(diag) = &entry.diagnostic {
                assert!(
                    valid_nodes.contains(diag.node_id),
                    "code {} points to unknown node {}",
                    entry.id,
                    diag.node_id
                );
                assert!(!diag.summary.is_empty());
                assert!(!diag.remediation.is_empty());
                assert!(
                    root.join(diag.source_hint).exists(),
                    "code {} source_hint `{}` does not exist",
                    entry.id,
                    diag.source_hint
                );
            }
        }
    }

    #[test]
    #[cfg(not(miri))] // Static 90k-LOC filesystem scanner; zero unsafe code, always verified by native CI
    fn all_catalog_events_are_emitted_in_codebase() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut rust_corpus = String::new();
        fn collect(dir: &Path, out: &mut String) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if p.file_name().and_then(|n| n.to_str()) != Some("diagnostics") {
                            collect(&p, out);
                        }
                    } else if p.extension().and_then(|e| e.to_str()) == Some("rs")
                        && !matches!(
                            p.file_name().and_then(|n| n.to_str()),
                            Some("log_events.rs")
                        )
                    {
                        if let Ok(text) = std::fs::read_to_string(&p) {
                            out.push_str(&text);
                            out.push('\n');
                        }
                    }
                }
            }
        }
        collect(&root.join("src"), &mut rust_corpus);
        let mut bridge_m = String::new();
        if let Ok(entries) = std::fs::read_dir(root.join("macos")) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("m") {
                    if let Ok(text) = std::fs::read_to_string(&p) {
                        bridge_m.push_str(&text);
                        bridge_m.push('\n');
                    }
                }
            }
        }

        for entry in CATALOG {
            if let Some(variant) = entry.rust_variant {
                let needle = format!("LogEvent::{variant}");
                assert!(
                    rust_corpus.contains(&needle),
                    "DRIFT GUARD FAILED: catalog event `{}` (`{needle}`) is never emitted in src/",
                    entry.id
                );
            }
            if let Some(mac_key) = entry.macos_trace_key {
                assert!(
                    bridge_m.contains(mac_key),
                    "DRIFT GUARD FAILED: macOS trace code `{}` (`{mac_key}`) no longer exists in macos/bridge.m",
                    entry.id
                );
            }
        }
    }

    #[test]
    fn sensitive_vs_public_rendering_and_log_buffer_binding() {
        let buf = LogBuffer::new();
        let sub = tracing_subscriber::registry().with(LogBufferLayer::new(buf.clone()));
        let err = anyhow::anyhow!("failed on /Users/alice/idis.yaml from 192.168.1.77");

        tracing::subscriber::with_default(sub, || {
            emit(LogEvent::AdminLoginFailed {
                peer: Sensitive(&"100.88.12.34:54321"),
            });
            emit(LogEvent::ConfigPersistFailed {
                path: Sensitive("/Users/alice/.config/idis.yaml"),
                err: Scrubbed(&err),
            });
            emit(LogEvent::HandshakeReceived {
                session: Sensitive("192.168.1.9:51848"),
                device_name: Sensitive("Alice's iPad"),
                fingerprint: Sensitive("fp:11223344556677889900aabb"),
                uid: Sensitive("0000-0001-secret"),
                model: Public("iPad14,1"),
                os_version: Public("18.2"),
                app_version: Public("3.1"),
                proto: Public(5),
                width: Public(2360),
                height: Public(1640),
                eff_width: Public(1180),
                eff_height: Public(820),
                telemetry_cursor: Public(true),
            });
        });

        let entries = buf.snapshot();
        assert_eq!(entries.len(), 3);

        // 1) AdminLoginFailed: event_id bound, Sensitive peer redacted
        assert_eq!(entries[0].event_id.as_deref(), Some("IDIS-1201"));
        assert!(entries[0].message.starts_with("[IDIS-1201]"));
        assert!(!entries[0].message.contains("100.88.12.34"));
        assert!(entries[0].message.contains("<redacted>"));

        // 2) ConfigPersistFailed: Sensitive path redacted, Scrubbed error scrubbed of PII while keeping cause
        assert_eq!(entries[1].event_id.as_deref(), Some("IDIS-1103"));
        assert!(!entries[1].message.contains("alice"));
        assert!(!entries[1].message.contains("192.168.1.77"));
        assert!(entries[1].message.contains("failed on"));

        // 3) HandshakeReceived: Sensitive fields redacted, Public fields preserved verbatim
        assert_eq!(entries[2].event_id.as_deref(), Some("IDIS-4001"));
        for secret in ["192.168.1.9", "Alice's iPad", "11223344556677889900aabb", "0000-0001-secret"] {
            assert!(!entries[2].message.contains(secret), "leaked `{secret}` in {}", entries[2].message);
        }
        for pub_val in ["iPad14,1", "iOS 18.2", "app v3.1", "2360x1640", "1180x820", "telemetryCursor=true"] {
            assert!(entries[2].message.contains(pub_val), "missing public `{pub_val}` in {}", entries[2].message);
        }

        // Local rendering retains full detail for local terminal owner
        let local = LogEvent::AdminLoginFailed {
            peer: Sensitive(&"100.88.12.34:54321"),
        }
        .render(RenderMode::Local);
        assert!(local.contains("[IDIS-1201]"));
        assert!(local.contains("100.88.12.34:54321"));

        // AuthRateLimited redacts both peer and listen_ip in shared view while keeping scope/entry
        let rl_redacted = LogEvent::AuthRateLimited {
            peer: Sensitive(&"198.51.100.42:50001"),
            listen_ip: Sensitive(&"192.0.2.10"),
            scope: Public("admin"),
            entry: Public("login"),
        }
        .render(RenderMode::Sanitized);
        assert!(rl_redacted.contains("[IDIS-1205]"));
        assert!(!rl_redacted.contains("198.51.100.42"));
        assert!(!rl_redacted.contains("192.0.2.10"));
        assert!(rl_redacted.contains("scope=admin, entry=login"));

        let rl_local = LogEvent::AuthRateLimited {
            peer: Sensitive(&"198.51.100.42:50001"),
            listen_ip: Sensitive(&"192.0.2.10"),
            scope: Public("admin"),
            entry: Public("login"),
        }
        .render(RenderMode::Local);
        assert!(rl_local.contains("198.51.100.42:50001"));
        assert!(rl_local.contains("192.0.2.10"));

        let hd = LogEvent::HandshakeDeclinedByPolicy {
            peer: Sensitive(&"198.51.100.42:50001"),
            reason: Public(HandshakeDeclineReason::LowPowerTrustedOnly),
        };
        assert_eq!(hd.code(), LogCode::HandshakeDeclinedByPolicy);
        assert_eq!(hd.level(), LogLevel::Warn);
        let hd_s = hd.render(RenderMode::Sanitized);
        assert!(hd_s.contains("[IDIS-1206]"));
        assert!(hd_s.contains("reason=low_power_trusted_only"));
        assert!(!hd_s.contains("198.51.100.42"));
        assert!(hd.render(RenderMode::Local).contains("198.51.100.42:50001"));

        // New v0.8.2 events: GlobalHotkeyRegisterFailed (IDIS-3405), WindowMaskBlockedShare (IDIS-2104),
        // WindowMaskOverlayUnavailable (IDIS-2105)
        let hk_ev = LogEvent::GlobalHotkeyRegisterFailed {
            keys: Public("ctrl+alt+a".to_string()),
            action: Public("toggle_host_draw".to_string()),
            reason: Scrubbed("conflict with /Users/alice/app on 192.168.1.50".to_string()),
        };
        assert_eq!(hk_ev.code(), LogCode::GlobalHotkeyRegisterFailed);
        assert_eq!(hk_ev.level(), LogLevel::Warn);
        let hk_sanitized = hk_ev.render(RenderMode::Sanitized);
        assert!(hk_sanitized.starts_with("[IDIS-3405] "));
        assert!(hk_sanitized.contains("ctrl+alt+a"));
        assert!(hk_sanitized.contains("toggle_host_draw"));
        assert!(!hk_sanitized.contains("alice"));
        assert!(!hk_sanitized.contains("192.168.1.50"));

        let mask_blocked = LogEvent::WindowMaskBlockedShare {
            target: Public("window:42".to_string()),
            reason: Public("matched mask group".to_string()),
        };
        assert_eq!(mask_blocked.code(), LogCode::WindowMaskBlockedShare);
        assert!(mask_blocked
            .render(RenderMode::Sanitized)
            .starts_with("[IDIS-2104] "));

        let mask_unavail = LogEvent::WindowMaskOverlayUnavailable {
            reason: Public("unsupported platform".to_string()),
        };
        assert_eq!(mask_unavail.code(), LogCode::WindowMaskOverlayUnavailable);
        assert!(mask_unavail
            .render(RenderMode::Sanitized)
            .starts_with("[IDIS-2105] "));
    }
}
