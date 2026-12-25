use anyhow::Result;
use clap::Parser;
use idis::config::AppConfig;
use idis::debug_trace;
use idis::netinfo::{self, HostConnectionInfo};
use idis::platform::{self, default_backend};
use idis::proxy;
use idis::qr::QrCode;
use idis::session::SessionRegistry;
use idis::transport::{usbmux, wifi};
use idis::web::{self, LogBuffer, LogBufferLayer};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::str::FromStr;
use tracing::{error, info, warn};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

#[inline(never)]
fn parse_cli_config() -> AppConfig {
    AppConfig::parse()
}

const WAKE_LOG_WINDOW: Duration = Duration::from_secs(300);
const WAKE_LOG_QUIET: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WakeLogSummary {
    count: u32,
    min_wall_dt: Duration,
    max_wall_dt: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WakeLogAction {
    None,
    EmitFirst,
    EmitSummaryThenFirst(WakeLogSummary),
}

struct WakeLogWindow {
    started_at: std::time::Instant,
    last_at: std::time::Instant,
    summary: WakeLogSummary,
}

#[derive(Default)]
struct SleepWakeLogCoalescer {
    active: Option<WakeLogWindow>,
}

impl SleepWakeLogCoalescer {
    fn new() -> Self {
        Self::default()
    }

    fn start_window(&mut self, now: std::time::Instant, wall_dt: Duration) {
        self.active = Some(WakeLogWindow {
            started_at: now,
            last_at: now,
            summary: WakeLogSummary {
                count: 1,
                min_wall_dt: wall_dt,
                max_wall_dt: wall_dt,
            },
        });
    }

    fn record_transition(
        &mut self,
        now: std::time::Instant,
        wall_dt: Duration,
    ) -> WakeLogAction {
        let expired = self
            .active
            .as_ref()
            .is_some_and(|w| now.saturating_duration_since(w.started_at) >= WAKE_LOG_WINDOW);
        if expired {
            let summary = self.active.take().map(|w| w.summary);
            self.start_window(now, wall_dt);
            if let Some(prev) = summary {
                return WakeLogAction::EmitSummaryThenFirst(prev);
            }
        }
        if let Some(ref mut w) = self.active {
            w.last_at = now;
            w.summary.count = w.summary.count.saturating_add(1);
            w.summary.min_wall_dt = w.summary.min_wall_dt.min(wall_dt);
            w.summary.max_wall_dt = w.summary.max_wall_dt.max(wall_dt);
            WakeLogAction::None
        } else {
            self.start_window(now, wall_dt);
            WakeLogAction::EmitFirst
        }
    }

    fn poll(&mut self, now: std::time::Instant) -> Option<WakeLogSummary> {
        let should_flush = self.active.as_ref().is_some_and(|w| {
            now.saturating_duration_since(w.last_at) >= WAKE_LOG_QUIET
                || now.saturating_duration_since(w.started_at) >= WAKE_LOG_WINDOW
        });
        if should_flush {
            self.active.take().map(|w| w.summary)
        } else {
            None
        }
    }
}

struct MainLoopTimers {
    last_reap: std::time::Instant,
    last_lock_check: std::time::Instant,
    last_tick_mono: std::time::Instant,
    last_tick_wall: std::time::SystemTime,
    was_idle: bool,
    wake_log: SleepWakeLogCoalescer,
}

impl MainLoopTimers {
    fn new() -> Self {
        let now_mono = std::time::Instant::now();
        Self {
            last_reap: now_mono,
            last_lock_check: now_mono,
            last_tick_mono: now_mono,
            last_tick_wall: std::time::SystemTime::now(),
            was_idle: true,
            wake_log: SleepWakeLogCoalescer::new(),
        }
    }
}

fn emit_wake_summary(summary: WakeLogSummary) {
    info!(
        "System sleep/wake coalesced summary: {} transitions (wall_dt min={}s, max={}s)",
        summary.count,
        summary.min_wall_dt.as_secs(),
        summary.max_wall_dt.as_secs()
    );
}

fn log_sleep_wake_transition(timers: &mut MainLoopTimers, wall_dt: Duration, mono_dt: Duration) {
    let now = std::time::Instant::now();
    match timers.wake_log.record_transition(now, wall_dt) {
        WakeLogAction::None => {}
        WakeLogAction::EmitFirst => {
            info!(
                "System sleep/wake transition detected (wall_dt={}s, mono_dt={}s) — refreshing session grace window",
                wall_dt.as_secs(),
                mono_dt.as_secs()
            );
        }
        WakeLogAction::EmitSummaryThenFirst(summary) => {
            emit_wake_summary(summary);
            info!(
                "System sleep/wake transition detected (wall_dt={}s, mono_dt={}s) — refreshing session grace window",
                wall_dt.as_secs(),
                mono_dt.as_secs()
            );
        }
    }
    if let Some(summary) = timers.wake_log.poll(now) {
        emit_wake_summary(summary);
    }
}

fn maybe_run_macos_display_mode_helper() {
    // Fast-path internal helper on macOS: select exact CGDisplayMode from a fresh process before
    // any CoreGraphics/Tokio/logging initialization so CGDisplayCopyAllDisplayModes sees virtual
    // display HiDPI modes reliably.
    #[cfg(target_os = "macos")]
    {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() == Some("--internal-macos-set-display-mode") {
            let parse_u32 = |a: Option<String>| a.and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            let display_id = parse_u32(args.next());
            let logical_w = parse_u32(args.next());
            let logical_h = parse_u32(args.next());
            let pixel_w = parse_u32(args.next());
            let pixel_h = parse_u32(args.next());
            let rc = platform::macos::run_set_display_mode_helper(
                display_id,
                logical_w,
                logical_h,
                pixel_w,
                pixel_h,
            );
            std::process::exit(rc);
        }
    }
}

fn run_cli_subcommand(cmd: idis::config::CliCommand) -> Result<()> {
    match cmd {
        idis::config::CliCommand::Daemon(daemon_args) => {
            idis::daemon::run_daemon_command(*daemon_args)
        }
        idis::config::CliCommand::Update(update_args) => {
            idis::update::run_update_command(*update_args)
        }
        idis::config::CliCommand::Status(status_args) => idis::cli_ctl::run_status(*status_args),
        idis::config::CliCommand::Ipad(ipad_args) => idis::cli_ctl::run_ipad(*ipad_args),
        idis::config::CliCommand::Web(web_args) => idis::cli_ctl::run_web(*web_args),
        idis::config::CliCommand::Qr(qr_args) => idis::cli_ctl::run_qr(*qr_args),
    }
}

fn run_windows_service_supervisor(raw_cli_args: Vec<String>) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        platform::windows_service::run_service_supervisor(raw_cli_args)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = raw_cli_args;
        anyhow::bail!("`--windows-service` 仅支持 Windows 平台");
    }
}

fn install_crash_panic_hook(config: &AppConfig) {
    let crash_path = match config.config_file.as_deref().map(str::trim) {
        Some(p) if p.is_empty() || p.eq_ignore_ascii_case("none") => None,
        Some(p) => idis::diagnostics::crash_log_path_for(Some(std::path::Path::new(p)))
            .or_else(|| Some(idis::diagnostics::default_crash_log_path())),
        None => Some(idis::diagnostics::default_crash_log_path()),
    };
    if let Some(cp) = crash_path {
        idis::diagnostics::install_panic_hook(cp);
    }
}

fn init_logging(debug: bool) -> LogBuffer {
    if debug {
        debug_trace::set_debug_logging(true);
    }

    let log_buffer = LogBuffer::new();
    // When `--debug` is set (or toggled live via `POST /api/admin/debug`), switch both terminal
    // (when `RUST_LOG` is unset) and Web console log levels to DEBUG dynamically via `reload::Layer`.
    let parse_targets = |spec: &str, fallback: &str| -> Targets {
        Targets::from_str(spec)
            .or_else(|_| Targets::from_str(fallback))
            .unwrap_or_default()
    };
    let has_rust_log_env = std::env::var_os("RUST_LOG").is_some();
    let env_filter = std::env::var("RUST_LOG")
        .ok()
        .and_then(|spec| Targets::from_str(&spec).ok())
        .unwrap_or_else(|| {
            if debug {
                parse_targets("info,idis=debug", "info")
            } else {
                parse_targets("warn", "warn")
            }
        });
    let web_log_filter = if debug {
        parse_targets("info,idis=debug", "info")
    } else {
        parse_targets("info", "info")
    };
    let (fmt_filter_layer, fmt_reload) = tracing_subscriber::reload::Layer::new(env_filter);
    let (web_filter_layer, web_reload) = tracing_subscriber::reload::Layer::new(web_log_filter);
    debug_trace::register_log_level_toggler(Arc::new(move |enabled: bool| {
        if !has_rust_log_env {
            let next_fmt = if enabled {
                Targets::from_str("info,idis=debug").unwrap_or_default()
            } else {
                Targets::from_str("warn").unwrap_or_default()
            };
            let _ = fmt_reload.reload(next_fmt);
        }
        let next_web = if enabled {
            Targets::from_str("info,idis=debug").unwrap_or_default()
        } else {
            Targets::from_str("info").unwrap_or_default()
        };
        let _ = web_reload.reload(next_web);
    }));
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_filter(fmt_filter_layer))
        .with(LogBufferLayer::new(log_buffer.clone()).with_filter(web_filter_layer));
    subscriber.init();

    if debug {
        idis::platform::enable_platform_diagnostics();
        info!("DEBUG log level enabled in terminal and Web console");
    }
    log_buffer
}

fn install_shutdown_handlers(
    config: &AppConfig,
    registry: &Arc<SessionRegistry>,
    stop: &Arc<AtomicBool>,
) -> Result<()> {
    {
        let stop_sig = stop.clone();
        let reg_sig = registry.clone();
        let ctrlc_hits = std::sync::atomic::AtomicUsize::new(0);
        ctrlc::set_handler(move || {
            let n = ctrlc_hits.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 2 {
                std::process::exit(130);
            }
            stop_sig.store(true, Ordering::SeqCst);
            reg_sig.notify_lifecycle_wakeup();
            eprintln!("\nShutting down... (press Ctrl-C again to force quit)");
            info!("Received Ctrl-C, shutting down... (press Ctrl-C again to force quit)");
        })?;
    }
    {
        let stop_term = stop.clone();
        let reg_term = registry.clone();
        idis::transport::install_sigterm_handler(Arc::new(move || {
            info!("Received SIGTERM (service manager stop), shutting down gracefully...");
            stop_term.store(true, Ordering::SeqCst);
            reg_term.notify_lifecycle_wakeup();
        }));
    }
    #[cfg(target_os = "windows")]
    if let Some(ref ev_name) = config.windows_service_stop_event {
        let reg_ev = registry.clone();
        platform::windows_service::register_worker_stop_event(
            ev_name,
            stop.clone(),
            Arc::new(move || reg_ev.notify_lifecycle_wakeup()),
        );
    }
    #[cfg(not(target_os = "windows"))]
    let _ = config;
    Ok(())
}

fn log_activated_sockets(activated: &idis::transport::socket_activation::ActivatedSockets) {
    let Some(src) = activated.source else {
        return;
    };
    let fmt_listener = |l: &Option<std::net::TcpListener>| {
        l.as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.to_string())
            .unwrap_or_else(|| "none".to_string())
    };
    info!(
        "OS socket activation active via {src} (web={}, wifi_telemetry={}, wifi_data={})",
        fmt_listener(&activated.web),
        fmt_listener(&activated.wifi_telemetry),
        fmt_listener(&activated.wifi_data),
    );
}

fn build_web_tls_runtime(
    config: &AppConfig,
    registry: &SessionRegistry,
) -> Option<web::tls::TlsRuntime> {
    let yaml_cfg = registry.export_user_config();
    let eff_tls_cert = config
        .tls_cert
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| (!yaml_cfg.tls_cert.trim().is_empty()).then_some(yaml_cfg.tls_cert.trim()))
        .map(std::path::PathBuf::from);
    let eff_tls_key = config
        .tls_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| (!yaml_cfg.tls_key.trim().is_empty()).then_some(yaml_cfg.tls_key.trim()))
        .map(std::path::PathBuf::from);
    let eff_tls_tailscale = config.tls_tailscale || yaml_cfg.tls_tailscale;
    let tls_cache_dir = registry
        .config_path()
        .and_then(|p| p.parent().map(|d| d.join("tls")))
        .unwrap_or_else(|| std::env::temp_dir().join("idis-tls"));
    let tls_opts = web::tls::TlsOptions {
        cert_path: eff_tls_cert,
        key_path: eff_tls_key,
        tailscale: eff_tls_tailscale,
        cache_dir: tls_cache_dir,
    };
    if !tls_opts.is_requested() {
        return None;
    }
    match web::tls::resolve_tls_runtime(&tls_opts) {
        Ok(rt) => rt,
        Err(e) => {
            let err_msg = format!("{e:#}");
            idis::log_events::emit(idis::log_events::LogEvent::TlsInitFallbackHttp {
                err: idis::log_events::Scrubbed(&err_msg),
            });
            None
        }
    }
}

fn log_web_admin_token_status(h: &web::WebServerHandle, local_host: &str) {
    match (&h.admin_token, h.admin_token_generated) {
        (Some(tok), true) => {
            // Print one-time generated token directly to stdout, bypassing tracing/LogBuffer/Sentry.
            println!(
                "Generated random Web Admin token for LAN/remote access (one-time display): {tok}"
            );
            info!(
                "Generated random Web Admin token for LAN/remote access (local http://{}:{}/ is passwordless by default; pass --web-admin-token to require login everywhere)",
                local_host, h.addr.port()
            );
        }
        (Some(tok), false) => {
            if !h.addr.ip().is_loopback()
                && (tok.len() < 8 || tok.bytes().all(|b| b.is_ascii_digit()))
            {
                warn!(
                    "Web Admin token on non-loopback bind ({}) is short or digits-only (len={}); consider using a >=12-char alphanumeric token",
                    h.addr,
                    tok.len()
                );
            }
            if h.addr.ip().is_loopback() {
                info!("Web Admin token configured via --web-admin-token / IDIS_WEB_ADMIN_TOKEN");
            } else if h.addr.ip().is_unspecified() {
                info!(
                    "Web Admin token configured via --web-admin-token / IDIS_WEB_ADMIN_TOKEN for LAN/remote access (local http://{}:{}/ is passwordless)",
                    local_host, h.addr.port()
                );
            } else {
                info!(
                    "Web Admin token configured via --web-admin-token / IDIS_WEB_ADMIN_TOKEN for http://{}/",
                    h.addr
                );
            }
        }
        (None, _) => {
            info!(
                "Web Admin password is empty by default on loopback bind ({}); pass --web-admin-token to require login",
                h.addr
            );
        }
    }
}

fn log_web_server_started(h: &web::WebServerHandle, config: &AppConfig) {
    let tls_st = h.tls_status();
    let scheme = if tls_st.enabled { "https" } else { "http" };
    let local_host = if h.addr.is_ipv6() { "[::1]" } else { "127.0.0.1" };
    if let Some(ref dns) = tls_st.dns_name {
        info!(
            "Web Admin Console HTTPS ({}) listening on https://{}:{}/",
            tls_st.mode,
            dns,
            h.addr.port()
        );
    }
    if h.addr.ip().is_unspecified() {
        info!(
            "Web Admin Console listening on {scheme}://{}/ (Local: {scheme}://{}:{}/)",
            h.addr, local_host, h.addr.port()
        );
    } else {
        info!("Web Admin Console listening on {scheme}://{}/", h.addr);
    }
    if let Some(vaddr) = h.viewer_addr() {
        info!(
            "Web Extended-Screen Viewer listening on {scheme}://{vaddr}/view (0.0.0.0 random port)"
        );
    } else {
        info!("Web Extended-Screen Viewer port is closed (opens automatically on 0.0.0.0:<random> when Web viewing is enabled)");
    }
    log_web_admin_token_status(h, local_host);
    if config
        .web_view_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some()
    {
        info!("Web extended-screen viewer enabled via --web-view-token");
    } else {
        info!("Web extended-screen viewer passcode is disabled by default (set via --web-view-token or in Web Admin Console)");
    }
}

fn start_web_server_if_enabled(
    enable_web: bool,
    config: &AppConfig,
    registry: &Arc<SessionRegistry>,
    log_buffer: &LogBuffer,
    stop: &Arc<AtomicBool>,
    activated: &mut idis::transport::socket_activation::ActivatedSockets,
) -> Result<Option<web::WebServerHandle>> {
    if !enable_web {
        return Ok(None);
    }
    let tls_runtime = build_web_tls_runtime(config, registry);
    match web::start_web_server_with_options(
        &config.web_bind,
        config.web_admin_token.clone(),
        config.web_view_token.clone(),
        registry.clone(),
        log_buffer.clone(),
        stop.clone(),
        activated.web.take(),
        tls_runtime,
    ) {
        Ok(h) => {
            log_web_server_started(&h, config);
            Ok(Some(h))
        }
        Err(e) => {
            error!("Failed to start Web control server: {e:#}");
            Err(e.context("explicitly requested --web listener failed to bind"))
        }
    }
}

fn create_wifi_controller(
    web_handle: Option<&web::WebServerHandle>,
    config: &AppConfig,
    backend: &Arc<dyn platform::DisplayBackend>,
    registry: &Arc<SessionRegistry>,
    stop: &Arc<AtomicBool>,
) -> Arc<wifi::WifiServerController> {
    if let Some(wh) = web_handle {
        return wh.wifi_controller();
    }
    let ctrl = Arc::new(wifi::WifiServerController::new(
        config.clone(),
        backend.clone(),
        registry.clone(),
        stop.clone(),
    ));
    let ctrl_pwr = ctrl.clone();
    let stop_pwr = stop.clone();
    registry.set_power_wifi_toggle_handler(Arc::new(move |open| {
        if open {
            if stop_pwr.load(Ordering::Acquire) || ctrl_pwr.is_running() {
                return false;
            }
            ctrl_pwr.start().is_ok()
        } else if ctrl_pwr.is_running() {
            ctrl_pwr.stop()
        } else {
            false
        }
    }));
    let ctrl_hk = ctrl.clone();
    let stop_hk = stop.clone();
    registry.set_wifi_port_toggle_handler(Arc::new(move || {
        if ctrl_hk.is_running() {
            ctrl_hk.stop();
            return Ok(None);
        }
        if stop_hk.load(Ordering::Acquire) {
            return Err("服务正在关闭，无法开启 iPad 无线端口".to_string());
        }
        ctrl_hk
            .start()
            .map(|(tel_addr, _)| Some(tel_addr.port()))
            .map_err(|e| format!("开启 iPad 无线端口失败: {e:#}"))
    }));
    ctrl
}

fn start_wifi_if_enabled(
    enable_wifi: bool,
    wifi_ctrl: &wifi::WifiServerController,
    activated: &mut idis::transport::socket_activation::ActivatedSockets,
    web_handle: &mut Option<web::WebServerHandle>,
) -> Result<()> {
    if !enable_wifi {
        info!("Wi-Fi listener disabled by default (USB-only mode; pass --wifi or toggle in Web Admin to enable LAN Wi-Fi)");
        return Ok(());
    }
    if let Err(e) = wifi_ctrl.start_with_prebound(
        activated.wifi_telemetry.take(),
        activated.wifi_data.take(),
    ) {
        let err_msg = format!("{e:#}");
        idis::log_events::emit(idis::log_events::LogEvent::WifiServerStartFailed {
            err: idis::log_events::Scrubbed(&err_msg),
        });
        if let Some(mut wh) = web_handle.take() {
            wh.stop();
        }
        return Err(e.context("explicitly requested --wifi listener failed to bind"));
    }
    Ok(())
}

fn build_host_connection_info(
    wifi_ctrl: &wifi::WifiServerController,
    web_handle: Option<&web::WebServerHandle>,
    registry: &SessionRegistry,
) -> HostConnectionInfo {
    let lan_ips = netinfo::detect_lan_ipv4s();
    let wifi_addrs_now = wifi_ctrl.addrs();
    let mut conn_info = HostConnectionInfo::build_with_viewer(
        lan_ips,
        wifi_addrs_now.map(|(tel, _)| tel.ip()),
        wifi_addrs_now.map(|(tel, data)| (tel.port(), data.port())),
        web_handle.map(|h| h.addr),
        web_handle.and_then(|h| h.viewer_addr()),
    );
    if let Some(wh) = web_handle {
        let ts = wh.tls_status();
        conn_info.apply_tls(
            ts.enabled,
            ts.dns_name.as_deref(),
            registry.is_tls_allow_http(),
            Some(wh.addr.port()),
            wh.viewer_addr().map(|a| a.port()),
        );
    }
    conn_info
}

fn record_startup_debug_trace(
    config: &AppConfig,
    registry: &SessionRegistry,
    resolved_proxy: &proxy::ResolvedProxy,
    enable_wifi: bool,
    enable_web: bool,
    conn_info: &HostConnectionInfo,
) {
    let eff_video = registry.video_settings();
    debug_trace::record(
        "lifecycle",
        "startup",
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "mode": format!("{:?}", config.mode),
            "quality": format!("{:?}", eff_video.quality),
            "width": eff_video.width,
            "height": eff_video.height,
            "hidpi": eff_video.hidpi,
            "integer_scale": eff_video.integer_scale,
            "max_pixel_edge": eff_video.max_pixel_edge,
            "fps": eff_video.fps,
            "bitrate_mbps": eff_video.bitrate_mbps,
            "wifi": enable_wifi,
            "usb": !config.no_usb,
            "web": enable_web,
            "web_bind": config.web_bind,
            "web_independent_screen": registry.is_web_independent_screen(),
            "web_screen_mode": registry.web_screen_mode(),
            "web_require_approval": registry.is_web_require_approval(),
            "allow_input": registry.is_input_allowed(),
            "low_power": registry.is_low_power(),
            "lock_action_ipad": registry.lock_action_ipad(),
            "lock_action_web": registry.lock_action_web(),
            "lock_delay_secs": registry.lock_delay_secs(),
            "config_path": registry.config_path().map(|p| p.display().to_string()),
            "client_cursor": registry.is_client_cursor(),
            "half_fps_when_unfocused": eff_video.half_fps_when_unfocused,
            "max_extended_screens": registry.max_extended_screens(),
            "max_web_viewers": registry.max_web_viewers(),
            "auto_max_in_flight": registry.is_auto_max_in_flight(),
            "max_in_flight": registry.max_in_flight(),
            "ping_timeout_secs": config.ping_timeout_secs,
            "idle_exit_secs": config.idle_exit_secs,
            "proxy": resolved_proxy.summary(),
            "connection": conn_info,
        }),
    );
}

fn log_startup_summary(
    config: &AppConfig,
    backend: &Arc<dyn platform::DisplayBackend>,
    registry: &SessionRegistry,
    resolved_proxy: &proxy::ResolvedProxy,
    enable_wifi: bool,
    enable_web: bool,
) {
    let eff_video = registry.video_settings();
    let eff_allow_input = registry.is_input_allowed();
    info!(
        "idis running on {} (mode={:?}, wifi={}, usb={}, web={}, web_independent_screen={}, input={}, fps={}, bitrate={}Mbps, hidpi={}x, integer_scale={}, cursor={}, proxy={}, max_extended_screens={}, max_web_viewers={}, idle_exit_secs={}, trusted_store={}). Press Ctrl-C to quit.",
        std::env::consts::OS,
        config.mode,
        enable_wifi,
        !config.no_usb,
        enable_web,
        registry.is_web_independent_screen(),
        if eff_allow_input { "enabled" } else { "view-only" },
        eff_video.fps,
        eff_video.bitrate_mbps,
        eff_video.hidpi,
        eff_video.integer_scale,
        if registry.is_client_cursor() { "client-telemetry" } else { "composited" },
        resolved_proxy.summary(),
        if registry.max_extended_screens() == 0 {
            "unlimited".to_string()
        } else {
            registry.max_extended_screens().to_string()
        },
        registry.max_web_viewers(),
        if config.idle_exit_secs == 0 {
            "disabled".to_string()
        } else {
            format!("{}s", config.idle_exit_secs)
        },
        registry
            .config_path()
            .map(|p| p.display().to_string())
            .or_else(|| {
                registry
                    .trust_store()
                    .path()
                    .map(|p| p.display().to_string())
            })
            .unwrap_or_else(|| "<memory-only>".to_string())
    );
    let caps = backend.capabilities();
    if eff_allow_input && caps.accessibility_permission_required && !caps.accessibility_granted {
        idis::log_events::emit(idis::log_events::LogEvent::AccessibilityNotGranted {
            context: idis::log_events::Public("Remote input is enabled (CLI or ~/.config/idis.yaml)"),
        });
    }
}

fn compute_idle_wait_and_tick(
    config: &AppConfig,
    registry: &SessionRegistry,
    wifi_ctrl: &wifi::WifiServerController,
    cli_only_mode: bool,
    stop: &AtomicBool,
) -> Option<Option<Duration>> {
    // Fire any due disconnect auto-lock even while idle with 0 connections!
    registry.tick_auto_lock_on_disconnect();
    let auto_lock_wait = registry.pending_auto_lock_remaining();
    // Zero-wakeup idle standby on Linux/Windows; on macOS keep a lightweight 1s main-thread
    // RunLoop/AppKit heartbeat so WindowServer never marks the process as "Not Responding".
    // In CLI-only mode (without --web watchdog), enforce iPad Wi-Fi port idle auto-close here too.
    let wifi_port_wait = if cli_only_mode {
        let port_limit = registry.port_idle_close_secs();
        if port_limit > 0 {
            wifi_ctrl.tick_idle_close(port_limit);
            wifi_ctrl.remaining_idle_close(port_limit)
        } else {
            None
        }
    } else {
        None
    };
    let power_policy_wait = if cli_only_mode {
        let pwr_cfg = registry.power_policy();
        if pwr_cfg.enabled && (pwr_cfg.toggle_ipad_wifi || pwr_cfg.auto_low_power) {
            registry.tick_power_policy();
            Some(if registry.is_power_events_active() {
                Duration::from_secs(60)
            } else {
                Duration::from_secs(2)
            })
        } else {
            None
        }
    } else {
        None
    };
    let idle_exit_wait = if config.idle_exit_secs > 0 {
        let limit = Duration::from_secs(config.idle_exit_secs);
        if let Some(idle) = registry.idle_duration() {
            if idle >= limit {
                info!(
                    "No screen connection or web access for {}s (limit={}s) — auto-exiting.",
                    idle.as_secs(),
                    config.idle_exit_secs
                );
                stop.store(true, Ordering::SeqCst);
                return None;
            }
            Some(limit.saturating_sub(idle))
        } else {
            Some(Duration::from_secs(1))
        }
    } else {
        None
    };
    let macos_runloop_wait = if cfg!(target_os = "macos") {
        if registry.has_global_hotkeys_configured() {
            Some(Duration::from_millis(120))
        } else {
            Some(Duration::from_secs(1))
        }
    } else {
        None
    };
    let max_wait = [
        idle_exit_wait,
        wifi_port_wait,
        power_policy_wait,
        auto_lock_wait,
        macos_runloop_wait,
    ]
    .into_iter()
    .flatten()
    .min();
    Some(max_wait)
}

fn handle_idle_wakeup(
    registry: &SessionRegistry,
    pre_mono: std::time::Instant,
    pre_wall: std::time::SystemTime,
    timers: &mut MainLoopTimers,
) {
    let idle_mono_dt = pre_mono.elapsed();
    let idle_wall_dt = std::time::SystemTime::now()
        .duration_since(pre_wall)
        .unwrap_or_default();
    if idle_wall_dt >= idle_mono_dt.saturating_add(Duration::from_secs(5)) {
        log_sleep_wake_transition(timers, idle_wall_dt, idle_mono_dt);
        registry.on_system_wake();
    } else if let Some(summary) = timers.wake_log.poll(std::time::Instant::now()) {
        emit_wake_summary(summary);
    }
    timers.last_tick_mono = std::time::Instant::now();
    timers.last_tick_wall = std::time::SystemTime::now();
}

fn transition_from_idle_if_needed(registry: &SessionRegistry, timers: &mut MainLoopTimers) {
    if !timers.was_idle {
        return;
    }
    timers.was_idle = false;
    platform::pump_main_runloop();
    // Synchronize host screen-lock state immediately when transitioning out of idle standby.
    // If the host is already locked while waking from idle, enforce immediately (no grace window).
    let cur_locked = platform::is_host_screen_locked();
    if cur_locked != registry.is_host_screen_locked() {
        registry.on_host_screen_lock_changed_with_grace(cur_locked, false);
    } else if cur_locked {
        registry.refresh_host_lock_state_now(true);
    }
    let now_mono = std::time::Instant::now();
    timers.last_lock_check = now_mono;
    timers.last_reap = now_mono;
    timers.last_tick_mono = now_mono;
    timers.last_tick_wall = std::time::SystemTime::now();
}

fn compute_active_tick_wait(registry: &SessionRegistry) -> Duration {
    let loop_sleep = Duration::from_millis(registry.polling_config().main_loop_ms);
    if cfg!(target_os = "macos") {
        if registry.is_host_annotation_drawing() {
            Duration::from_millis(8)
        } else if registry.has_global_hotkeys_configured() {
            loop_sleep.min(Duration::from_millis(120))
        } else {
            loop_sleep.min(Duration::from_secs(1))
        }
    } else {
        loop_sleep
    }
}

fn poll_host_screen_lock(registry: &SessionRegistry, timers: &mut MainLoopTimers) {
    // Poll host screen lock/unlock transitions once per second (avoids unnecessary WindowServer IPC).
    // Compare directly against `registry.is_host_screen_locked()` so external unlock resets (e.g.
    // fresh handshake) never desynchronize a stale local bool.
    if timers.last_lock_check.elapsed() < Duration::from_secs(1) {
        return;
    }
    timers.last_lock_check = std::time::Instant::now();
    let cur_locked = platform::is_host_screen_locked();
    if cur_locked != registry.is_host_screen_locked() {
        registry.on_host_screen_lock_changed(cur_locked);
    } else if cur_locked {
        registry.tick_host_lock_policy();
    }
}

fn reap_and_check_idle_exit(
    config: &AppConfig,
    registry: &SessionRegistry,
    wifi_ctrl: &wifi::WifiServerController,
    cli_only_mode: bool,
    stop: &AtomicBool,
    timers: &mut MainLoopTimers,
) {
    if timers.last_reap.elapsed() < Duration::from_secs(2) {
        return;
    }
    registry.reap_timed_out_sessions();
    if cli_only_mode {
        let port_limit = registry.port_idle_close_secs();
        if port_limit > 0 {
            wifi_ctrl.tick_idle_close(port_limit);
        }
        let pwr_cfg = registry.power_policy();
        if pwr_cfg.enabled && (pwr_cfg.toggle_ipad_wifi || pwr_cfg.auto_low_power) {
            registry.tick_power_policy();
        }
    }
    // Also enforce `--idle-exit-secs` here so an idle pre-handshake USB iPad (which
    // keeps `has_any_sessions_or_viewers() == true` while `idle_duration()` still ticks)
    // cannot perpetually defeat idle auto-exit.
    if config.idle_exit_secs > 0 {
        if let Some(idle) = registry.idle_duration() {
            if idle >= Duration::from_secs(config.idle_exit_secs) {
                info!(
                    "No screen connection or web access for {}s (limit={}s) — auto-exiting.",
                    idle.as_secs(),
                    config.idle_exit_secs
                );
                stop.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
    timers.last_reap = std::time::Instant::now();
}

fn run_active_tick(
    config: &AppConfig,
    registry: &SessionRegistry,
    wifi_ctrl: &wifi::WifiServerController,
    cli_only_mode: bool,
    stop: &AtomicBool,
    timers: &mut MainLoopTimers,
) {
    transition_from_idle_if_needed(registry, timers);

    let tick_wait = compute_active_tick_wait(registry);
    registry.wait_active_tick(stop, tick_wait);
    platform::pump_main_runloop();
    registry.tick_pending_standalone_web_resume();
    registry.tick_auto_lock_on_disconnect();
    // Detect host sleep/wake via monotonic jump (Windows/Dark Wake) or wall-vs-monotonic jump
    // (macOS/Linux deep sleep) and grant a clean post-wake grace period before reaping/idle-exit.
    let mono_dt = timers.last_tick_mono.elapsed();
    let now_wall = std::time::SystemTime::now();
    let wall_dt = now_wall
        .duration_since(timers.last_tick_wall)
        .unwrap_or_default();
    if mono_dt >= Duration::from_secs(5)
        || wall_dt >= mono_dt.saturating_add(Duration::from_secs(5))
    {
        log_sleep_wake_transition(timers, wall_dt, mono_dt);
        registry.on_system_wake();
        timers.last_reap = std::time::Instant::now();
    } else if let Some(summary) = timers.wake_log.poll(std::time::Instant::now()) {
        emit_wake_summary(summary);
    }
    timers.last_tick_mono = std::time::Instant::now();
    timers.last_tick_wall = now_wall;

    poll_host_screen_lock(registry, timers);
    reap_and_check_idle_exit(config, registry, wifi_ctrl, cli_only_mode, stop, timers);
}

fn shutdown_services(
    mut web_handle: Option<web::WebServerHandle>,
    wifi_ctrl: &wifi::WifiServerController,
    mut usb_handle: Option<usbmux::UsbmuxWatcherHandle>,
    registry: &SessionRegistry,
) {
    // Stop all listeners/acceptors FIRST so no new connections, sessions, virtual displays,
    // or config writes can be initiated while `registry.close_all()` tears down active state.
    if let Some(mut h) = web_handle.take() {
        h.stop();
    }
    wifi_ctrl.stop();
    if let Some(mut h) = usb_handle.take() {
        h.stop();
    }
    registry.close_all();
    debug_trace::record("lifecycle", "shutdown", serde_json::json!({}));
    info!("Shutdown complete.");
}

fn main() -> Result<()> {
    maybe_run_macos_display_mode_helper();
    platform::init_process_runtime();
    let raw_cli_args: Vec<String> = std::env::args().skip(1).collect();
    let config = parse_cli_config();
    if let Some(cmd) = config.command {
        return run_cli_subcommand(cmd);
    }
    if config.windows_service {
        return run_windows_service_supervisor(raw_cli_args);
    }
    #[cfg(target_os = "windows")]
    if config.windows_service_worker {
        platform::windows_service::enable_service_worker_mode();
    }
    // Apply proxy policy AND adopt OS-activated sockets BEFORE spawning any threads
    // so `std::env::remove_var` (proxy & systemd LISTEN_* vars) runs strictly single-threaded.
    let resolved_proxy =
        proxy::resolve_and_apply_proxy_policy(config.proxy.as_deref(), config.use_system_proxy);
    let mut activated =
        idis::transport::socket_activation::take_activated_sockets(config.web, config.wifi);
    let enable_web = config.web || activated.web.is_some();
    let enable_wifi = config.wifi || activated.has_wifi();
    install_crash_panic_hook(&config);
    let log_buffer = init_logging(config.debug);

    let backend = default_backend(config.mock);
    if !config.mock {
        if let Some(env_warn) = platform::startup_environment_warning() {
            eprintln!("\n[警告] {env_warn}\n");
            warn!("{env_warn}");
        }
    }
    // Initialize macOS faceless AppKit/RunLoop state on the main thread before worker threads
    // touch CoreGraphics / ScreenCaptureKit / NSCursor so Activity Monitor never flags "Not Responding".
    platform::pump_main_runloop();
    let registry = Arc::new(SessionRegistry::new(config.clone(), backend.clone()));
    SessionRegistry::attach_global_hotkey_dispatcher(&registry);
    SessionRegistry::attach_display_wake_hook(&registry);

    let stop = Arc::new(AtomicBool::new(false));
    install_shutdown_handlers(&config, &registry, &stop)?;
    log_activated_sockets(&activated);

    if !enable_wifi && config.no_usb && !enable_web {
        anyhow::bail!(
            "No transport enabled: Wi-Fi and Web are disabled by default and --no-usb was passed. Pass --wifi, --web, or omit --no-usb for USB."
        );
    }

    let mut web_handle = start_web_server_if_enabled(
        enable_web,
        &config,
        &registry,
        &log_buffer,
        &stop,
        &mut activated,
    )?;
    let wifi_ctrl =
        create_wifi_controller(web_handle.as_ref(), &config, &backend, &registry, &stop);
    start_wifi_if_enabled(enable_wifi, &wifi_ctrl, &mut activated, &mut web_handle)?;

    if web_handle.is_none() && !wifi_ctrl.is_running() && config.no_usb {
        anyhow::bail!("All requested transports failed to start; exiting.");
    }

    let conn_info = build_host_connection_info(&wifi_ctrl, web_handle.as_ref(), &registry);
    record_startup_debug_trace(
        &config,
        &registry,
        &resolved_proxy,
        enable_wifi,
        enable_web,
        &conn_info,
    );
    print_connection_guide(
        &conn_info,
        &config,
        &registry,
        web_handle.as_ref().map(|h| h.addr),
        config.web_view_token.as_deref(),
        config.qr,
    );

    let usb_handle = (!config.no_usb).then(|| {
        usbmux::start_usbmux_watcher(
            config.usbmuxd_addr.clone(),
            registry.clone(),
            stop.clone(),
        )
    });
    log_startup_summary(
        &config,
        &backend,
        &registry,
        &resolved_proxy,
        enable_wifi,
        enable_web,
    );

    let mut timers = MainLoopTimers::new();
    if platform::is_host_screen_locked() {
        registry.on_host_screen_lock_changed_with_grace(true, false);
    }
    platform::reclaim_idle_memory();
    while !stop.load(Ordering::SeqCst) {
        if !registry.has_any_sessions_or_viewers() && !registry.is_host_annotation_drawing() {
            let entering_idle = !timers.was_idle;
            timers.was_idle = true;
            if entering_idle {
                registry.reclaim_idle_buffers();
                platform::pump_main_runloop();
            }
            let Some(max_wait) = compute_idle_wait_and_tick(
                &config,
                &registry,
                &wifi_ctrl,
                web_handle.is_none(),
                &stop,
            ) else {
                break;
            };
            let pre_mono = std::time::Instant::now();
            let pre_wall = std::time::SystemTime::now();
            registry.wait_idle(&stop, max_wait);
            platform::pump_main_runloop();
            handle_idle_wakeup(&registry, pre_mono, pre_wall, &mut timers);
            continue;
        }
        run_active_tick(
            &config,
            &registry,
            &wifi_ctrl,
            web_handle.is_none(),
            &stop,
            &mut timers,
        );
    }

    shutdown_services(web_handle, &wifi_ctrl, usb_handle, &registry);
    Ok(())
}

fn print_connection_guide(
    conn: &HostConnectionInfo,
    config: &AppConfig,
    registry: &SessionRegistry,
    web_addr: Option<std::net::SocketAddr>,
    view_token: Option<&str>,
    show_qr: bool,
) {
    let lock_ipad = registry.lock_action_ipad();
    let lock_web = registry.lock_action_web();
    let lock_desc = if lock_ipad == lock_web {
        format!("{lock_ipad:?}")
    } else {
        format!("iPad={lock_ipad:?}/Web={lock_web:?}")
    };
    println!(
        "idis v{} running (USB: {}, Wi-Fi: {}, Web: {}, mode: {:?}, on-lock: {}{}{})",
        env!("CARGO_PKG_VERSION"),
        if !config.no_usb { "ON" } else { "OFF" },
        if conn.wifi_enabled { "ON" } else { "OFF" },
        if web_addr.is_some() { "ON" } else { "OFF" },
        config.mode,
        lock_desc,
        if registry.is_input_allowed() { ", input: ON" } else { "" },
        if registry.is_low_power() { ", low-power: ON" } else { "" },
    );

    if !conn.lan_ips.is_empty() {
        info!("Detected host LAN IP(s): {}", conn.lan_ips.join(", "));
    } else {
        info!("No non-loopback LAN IPv4 detected (localhost/USB only).");
    }

    if conn.wifi_enabled {
        let data_port = conn.wifi_data_port.unwrap_or(0);
        println!(
            "Wi-Fi iPad : {} (data port={data_port})",
            conn.wifi_endpoints.join(" | ")
        );
        info!(
            "Wi-Fi iPad manual IP:port => {} (data port={data_port}, auto-sent after Handshake)",
            conn.wifi_endpoints.join(" | ")
        );
    }

    if !conn.web_admin_urls.is_empty() {
        if let Some(addr) = web_addr {
            if addr.ip().is_unspecified() {
                let local_host = if addr.is_ipv6() { "[::1]" } else { "127.0.0.1" };
                println!(
                    "Web Admin  : http://{}:{}/ (免密本机) | LAN: {}",
                    local_host,
                    addr.port(),
                    conn.web_admin_urls.join(" | ")
                );
            } else {
                println!("Web Admin  : {}", conn.web_admin_urls.join(" | "));
            }
        } else {
            println!("Web Admin  : {}", conn.web_admin_urls.join(" | "));
        }
        if conn.web_viewer_listening && !conn.web_viewer_urls.is_empty() {
            let viewer_display: Vec<String> = match view_token.map(str::trim).filter(|s| !s.is_empty()) {
                Some(tok) => {
                    let enc = web::percent_encode_query_val(tok);
                    conn.web_viewer_urls
                        .iter()
                        .map(|u| format!("{u}#token={enc}"))
                        .collect()
                }
                None => conn.web_viewer_urls.clone(),
            };
            let vport = conn.web_viewer_port.unwrap_or(0);
            println!(
                "Web Viewer : {} (独立随机端口 0.0.0.0:{vport})",
                viewer_display.join(" | ")
            );
            info!(
                "Web Extended-Screen Viewer URL => {} (bind=0.0.0.0:{vport})",
                conn.web_viewer_urls.join(" | ")
            );
        } else {
            println!("Web Viewer : 已关闭（在管理后台开启网页副屏并设置口令后，自动监听 0.0.0.0 随机端口）");
            info!("Web Extended-Screen Viewer port is closed until Web viewing is enabled");
        }
        info!("Web Admin Console URL => {}", conn.web_admin_urls.join(" | "));
    }

    if config.debug {
        println!("(DEBUG 日志级别已开启；按 Ctrl-C 退出)");
    } else if web_addr.is_some() {
        println!("(终端仅输出 WARN/ERROR，完整 INFO 日志见 Web 后台或设置 RUST_LOG=info；按 Ctrl-C 退出)");
    } else {
        println!("(终端仅输出 WARN/ERROR，完整日志请加 --debug 或设置 RUST_LOG=info；按 Ctrl-C 退出)");
    }

    if !show_qr {
        return;
    }

    let mut printed_any = false;
    if let Some(viewer_url) = conn.primary_web_viewer_url() {
        let qr_url = match view_token.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tok) => format!("{viewer_url}#token={}", web::percent_encode_query_val(tok)),
            None => viewer_url.to_string(),
        };
        if let Ok(qr) = QrCode::encode(&qr_url) {
            println!("\n=== 网页副屏观看二维码 (Web Viewer) ===");
            println!("URL: {qr_url}");
            print!("{}", qr.to_terminal_string());
            printed_any = true;
        }
    }

    if let Some(wifi_ep) = conn.primary_wifi_endpoint() {
        if let Ok(qr) = QrCode::encode(wifi_ep) {
            println!("\n=== iPad Wi-Fi 连接地址二维码 (Telemetry IP:Port) ===");
            println!("IP:Port: {wifi_ep}");
            print!("{}", qr.to_terminal_string());
            printed_any = true;
        }
    }

    if !printed_any {
        println!("\n[QR] 当前为纯 USB 模式，未启用 --wifi 或 --web，无需 IP 连接二维码。");
    }
}

#[cfg(test)]
mod sleep_wake_log_tests {
    use super::*;

    #[test]
    fn sleep_wake_coalescer_emits_first_immediately_and_summarizes_repeats() {
        let t0 = std::time::Instant::now();
        let mut coalescer = SleepWakeLogCoalescer::new();
        assert_eq!(
            coalescer.record_transition(t0, Duration::from_secs(42)),
            WakeLogAction::EmitFirst
        );
        assert_eq!(coalescer.poll(t0 + Duration::from_secs(10)), None);

        for (offset, wall) in [(60, 65), (120, 61), (180, 70)] {
            assert_eq!(
                coalescer.record_transition(t0 + Duration::from_secs(offset), Duration::from_secs(wall)),
                WakeLogAction::None
            );
        }
        assert_eq!(coalescer.poll(t0 + Duration::from_secs(250)), None);
        let summary = coalescer.poll(t0 + Duration::from_secs(300)).expect("quiet summary");
        assert_eq!(summary.count, 4);
        assert_eq!(summary.min_wall_dt, Duration::from_secs(42));
        assert_eq!(summary.max_wall_dt, Duration::from_secs(70));
        assert_eq!(coalescer.poll(t0 + Duration::from_secs(400)), None);
    }

    #[test]
    fn sleep_wake_coalescer_rolls_window_and_resets_after_quiet() {
        let t0 = std::time::Instant::now();
        let mut coalescer = SleepWakeLogCoalescer::new();
        assert_eq!(
            coalescer.record_transition(t0, Duration::from_secs(10)),
            WakeLogAction::EmitFirst
        );
        assert_eq!(
            coalescer.record_transition(t0 + Duration::from_secs(30), Duration::from_secs(20)),
            WakeLogAction::None
        );
        let action = coalescer.record_transition(t0 + Duration::from_secs(300), Duration::from_secs(15));
        assert_eq!(
            action,
            WakeLogAction::EmitSummaryThenFirst(WakeLogSummary {
                count: 2,
                min_wall_dt: Duration::from_secs(10),
                max_wall_dt: Duration::from_secs(20),
            })
        );
        let summary = coalescer
            .poll(t0 + Duration::from_secs(420))
            .expect("second window summary");
        assert_eq!(summary.count, 1);
        assert_eq!(coalescer.poll(t0 + Duration::from_secs(500)), None);
        assert_eq!(
            coalescer.record_transition(t0 + Duration::from_secs(600), Duration::from_secs(33)),
            WakeLogAction::EmitFirst
        );
    }
}
