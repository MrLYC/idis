import crypto from 'node:crypto';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildLiveFragment, getStreamFixture } from './fmp4-fixture.mjs';

function writeWsFrame(socket, opcode, payloadBuf) {
  if (socket.destroyed || !socket.writable) return false;
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.alloc(2);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = len;
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  try {
    socket.write(Buffer.concat([hdr, payload]));
    return true;
  } catch {
    return false;
  }
}

function sendWsTaggedBin(socket, kind, payloadBuf) {
  const frame = Buffer.allocUnsafe(1 + payloadBuf.length);
  frame[0] = kind;
  payloadBuf.copy(frame, 1);
  return writeWsFrame(socket, 0x2, frame);
}

function createWsClientParser(onMessage) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        off = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      const mask = masked ? buf.subarray(off, off + 4) : null;
      const raw = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
      buf = buf.subarray(off + maskLen + len);
      if (mask) {
        for (let i = 0; i < raw.length; i++) raw[i] ^= mask[i & 3];
      }
      onMessage(opcode, raw);
    }
  };
}

const MOCK_LOGIN_PASSCODE = 'mock-pass';
const MOCK_LOGIN_SALT = '000102030405060708090a0b0c0d0e0f';
const MOCK_LOGIN_ITERS = 20000;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');

export function createInitialMockState() {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    authed: true,
    host: {
      os: 'macos',
      arch: 'aarch64',
      version: '0.4.3',
      uptime_secs: 420,
      mode: 'extend',
      config_path: '/mock/.config/idis.yaml',
      trust_path: '/mock/.config/idis-trust.json',
      config_corrupt: false,
      config_parse_error: null,
      debug_enabled: false,
      debug_logging_enabled: false,
      debug_trace_active: false,
      supports_hidpi: true,
      supports_virtual_display: true,
      supports_live_abr: true,
      supports_independent_web_screen: true,
      supports_window_capture: true,
      host_locked: false,
      capabilities: {
        screen_recording_permission_required: false,
        screen_recording_granted: true,
        accessibility_permission_required: true,
        accessibility_granted: false,
        sidecar_touch: true,
      },
      last_capture_error: null,
    },
    settings: {
      allow_input: true,
      allow_annotations: true,
      annotation_require_approval: false,
      web_control_toggle_hotkey: 'ctrl+esc',
      exit_annotation_hotkey: 'esc',
      hotkey_record_cancel_key: 'esc',
      low_power: false,
      host_hud: { show_osd: true, show_share_badge: true, show_click_ripples: true },
      privacy_blur_enabled: true,
      privacy_blurred_windows: [],
      window_mask_label: '🔒',
      window_mask_style: 'frosted',
      window_mask_color: '#141C2E',
      window_mask_groups: [],
      ipad_screen_mode: 'extend',
      ipad_mirror_screen: 'main',
      max_extended_screens: 2,
      max_web_viewers: 4,
      max_in_flight: 4,
      auto_max_in_flight: true,
      client_cursor: false,
      sidecar_touch: true,
      web_client_cursor: true,
      web_screen_mode: 'follow_ipad',
      web_mirror_screen: 'main',
      web_independent_screen: false,
      web_require_approval: true,
      p2p_relay_enabled: true,
      lock_action_ipad: 'pause',
      lock_action_web: 'pause',
      lock_delay_secs: 10,
      auto_lock_on_disconnect_secs: 0,
      port_idle_close_secs: 0,
      dynamic_port_min: 53434,
      dynamic_port_max: 59898,
      wifi_send_timeout_secs: 8,
      power_policy: { enabled: false, toggle_ipad_wifi: false, toggle_web_sharing: false },
      trust_ttl_hours: 72,
      trust_cleanup_mins: 120,
      admin_cookie_ttl_hours: 720,
      wifi_send_timeout_secs: 8,
      tls_allow_http: false,
      ffmpeg_path: '',
      screenshot_dir: '/mock/screenshots',
      wifi_enabled: true,
      view_token_enabled: true,
      view_token: 'demo123',
    },
    video: {
      width: 0,
      height: 0,
      fps: 60,
      bitrate_mbps: 16,
      hidpi: 2,
      max_pixel_edge: 0,
      integer_scale: false,
      adaptive_quality: true,
      abr_sensitivity: 'balanced',
      half_fps_when_unfocused: false,
      web_width: 0,
      web_height: 0,
      web_fps: 30,
      web_bitrate_mbps: 8,
      web_hidpi: 1,
      web_max_pixel_edge: 1920,
    },
    polling: {
      main_loop_ms: 250,
      cursor_poll_ms: 8,
      usb_retry_ms: 1000,
      admin_poll_ms: 1200,
    },
    connection: {
      web_port: 8787,
      viewer_port: 8788,
      wifi_tcp_port: 5027,
      wifi_udp_port: 5028,
      lan_ips: ['192.0.2.10'],
      web_urls: ['http://192.0.2.10:8788/view'],
      wifi_enabled: true,
      viewer_listener_active: true,
      web_viewer_idle_remaining_secs: 0,
      wifi_idle_remaining_secs: 0,
      view_token_enabled: true,
      view_token: 'demo123',
      web_require_approval: true,
    },
    web_screen: {
      mode: 'follow_ipad',
      independent: false,
      supported: true,
      active: false,
      source: 'ipad',
      width: 2048,
      height: 1536,
      logical_width: 1024,
      logical_height: 768,
      hidpi: 2,
    },
    web_p2p: {
      enabled: true,
      p2p_viewers: 0,
      direct_viewers: 1,
      total_viewers: 1,
      bandwidth_saved_pct: 0,
      mux_hits: 0,
      mux_misses: 0,
      inactive_reason: null,
    },
    annotations: {
      enabled: true,
      require_approval: false,
      exit_hotkey: 'esc',
      native_overlay_supported: true,
      host_hotkeys_supported: true,
      host_brush_color: '#C85C5C',
      host_brush_laser: false,
      host_draw: null,
      screens: [],
      total_strokes: 0,
      palette: ['#C85C5C', '#5286B8', '#689373', '#C49A48', '#8F76AA', '#4E9A96'],
      palette_names: ['茜红', '霁蓝', '竹青', '秋香', '紫棠', '天青'],
    },
    screens: [
      { id: 'main', kind: 'main', name: '电脑主屏幕', width: 1440, height: 900, x: 0, y: 0, display_id: 1, is_main: true },
      { id: 'display:2', kind: 'display', name: '外接显示器 1', width: 2560, height: 1440, x: -2560, y: 0, display_id: 2, is_main: false },
    ],
    virtual_displays: [
      { id: 5, name: '隐藏屏A', width: 800, height: 600, serial_num: 0x49448005, display_id: 501, active: true },
    ],
    windows: [
      { id: 777, app: 'Safari', title: 'Docs', width: 800, height: 600, on_screen: true },
      { id: 778, app: 'Notes', title: 'Memo', width: 420, height: 320, on_screen: false },
    ],
    sessions: [],
    web_viewers: [
      {
        id: 42,
        peer: '192.0.2.50:55123',
        fingerprint: 'fp:aabbccddeeff001122334455',
        label: 'Safari / macOS',
        connected_secs: 18,
        target_screen: 'window:777',
        screen_label: '窗口 · Safari - Docs',
        can_control: false,
        annotation_strokes: 2,
        is_preview_only: false,
        p2p_active: false,
        p2p_parent_id: null,
        p2p_children: 0,
        p2p_supported: true,
        p2p_can_relay: true,
        p2p_fallback_reason: null,
      },
      {
        id: 88,
        peer: '127.0.0.1:55199',
        fingerprint: 'fp:preview0000000000000001',
        label: 'Preview',
        connected_secs: 9,
        target_screen: 'window:777',
        screen_label: '窗口 · Safari - Docs',
        can_control: false,
        is_preview_only: true,
        p2p_active: false,
        p2p_parent_id: null,
        p2p_children: 0,
        p2p_supported: true,
        p2p_can_relay: false,
        p2p_fallback_reason: null,
      },
    ],
    pending_approvals: [],
    active_preset: '我的自定义预设',
    presets: [
      {
        name: '我的自定义预设',
        ipad: { fps: 60, bitrate_mbps: 16, hidpi: 2 },
        max_web_viewers: 4,
        polling: { main_loop_ms: 100, cursor_poll_ms: 20, usb_retry_ms: 1000, admin_poll_ms: 1200 },
        low_power: false,
        allow_input: true,
      },
    ],
    builtin_presets: [
      {
        name: '内置均衡',
        ipad: { fps: 30, bitrate_mbps: 8, hidpi: 1 },
        max_web_viewers: 0,
        polling: { main_loop_ms: 100, cursor_poll_ms: 20, usb_retry_ms: 1000, admin_poll_ms: 2000 },
        low_power: false,
        allow_input: false,
      },
    ],
    trusted_devices: [
      {
        fingerprint: 'fp:11223344556677889900aabb',
        name: 'My iPad',
        model: 'iPad',
        is_web: false,
        auto_web_control: false,
        connected: false,
        active_connections: 0,
        trusted_at: nowSec - 86400 * 3,
        last_seen_at: nowSec - 86400 * 2,
        last_connected_at: nowSec - 86400 * 2,
        expires_at: nowSec + 86400,
      },
      {
        fingerprint: 'fp:ffeeddccbbaa998877665544',
        name: 'Chrome / macOS',
        model: 'Web Browser',
        is_web: true,
        auto_web_control: true,
        connected: true,
        active_connections: 1,
        trusted_at: nowSec - 3600,
        last_seen_at: nowSec,
        last_connected_at: nowSec - 120,
        expires_at: nowSec + 86400 * 3,
      },
    ],
    gestures: {
      enabled: true,
      edge_zone_pct: 5,
      min_swipe_pct: 4,
      move_cursor_on_hotkey: true,
      left_top_swipe_right: { kind: 'hotkey', keys: 'ctrl+left', move_cursor_to_ipad: true },
      left_bottom_swipe_right: { kind: 'screenshot' },
      right_top_swipe_left: { kind: 'hotkey', keys: 'ctrl+right', move_cursor_to_ipad: true },
      right_bottom_swipe_left: { kind: 'disconnect' },
    },
    auto_screenshot: {
      running: false,
      mode: 'on_change',
      screen_id: 'main',
      interval_secs: 5,
      min_change_percent: 0,
      last_change_percent: null,
      duration_secs: 0,
      max_count: 100,
      stop_on_lock: true,
      stop_on_screen_gone: true,
      captured_count: 0,
      skipped_unchanged: 0,
      last_error: null,
      last_saved_path: null,
    },
    power_status: {
      supported: true,
      has_battery: true,
      source: 'ac_power',
      is_charging: true,
      battery_percent: 85,
      last_action: null,
      last_transition_unix: null,
    },
    cli_config: {
      has_explicit_admin_token: false,
      web_bind: '127.0.0.1:8787',
      wifi_port: 5027,
      trust_ttl_hours: 72,
      trust_cleanup_mins: 120,
      admin_cookie_ttl_hours: 720,
      wifi_send_timeout_secs: 8,
      tls_allow_http: false,
    },
    logs: [
      { ts: nowSec - 15, level: 'INFO', target: 'idis::web', message: 'Mock server ready' },
      { ts: nowSec - 10, level: 'WARN', target: 'idis::wifi', message: 'Wi-Fi RTT jitter detected (42ms)' },
      { ts: nowSec - 5, level: 'ERROR', target: 'idis::capture', message: 'Transient frame timeout recovered' },
    ],
    yaml_text: 'allow_input: true\ntrust_ttl_hours: 72\n',
  };
}

export async function startMockAdminServer() {
  const state = createInitialMockState();
  state.hasCrashRecord = false;
  const requests = [];
  const browserFaults = [];
  let failNextApiPath = null;
  let failNextPipWs = false;
  let pollCount = 0;
  let metricsScrapeCount = 0;

  const readJson = (req) => new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        resolve({});
      }
    });
  });

  const sendJson = (res, status, obj) => {
    const body = JSON.stringify(obj);
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(body);
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const p = url.pathname;
    if (req.method === 'GET' && (p === '/' || p === '/admin')) {
      const html = fs.readFileSync(path.join(repoRoot, 'src', 'web', 'admin.html'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }
    if (req.method === 'GET' && p === '/view') {
      const html = fs.readFileSync(path.join(repoRoot, 'src', 'web', 'viewer.html'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }
    if (req.method === 'GET' && p === '/api/auth/status') {
      return sendJson(res, 200, {
        admin_logged_in: state.authed,
        admin_auth_required: !state.authed,
        viewer_logged_in: true,
        viewer_enabled: true,
        viewer_is_preview: false,
        viewer_approved: true,
        max_web_viewers: state.settings.max_web_viewers,
        web_screen_mode: state.settings.web_screen_mode,
        supports_independent_web_screen: state.host.supports_independent_web_screen,
        debug_enabled: state.host.debug_enabled,
        debug_logging_enabled: state.host.debug_logging_enabled,
      });
    }
    if (req.method === 'GET' && p === '/metrics') {
      metricsScrapeCount += 1;
      const ipadFrames = 1200 + metricsScrapeCount * 120;
      const webFrames = 600 + metricsScrapeCount * 60;
      const muxHits = 90 + metricsScrapeCount * 10;
      const metricsText = [
        '# HELP idis_uptime_seconds Process uptime in seconds.',
        '# TYPE idis_uptime_seconds gauge',
        `idis_uptime_seconds ${state.host.uptime_secs + metricsScrapeCount * 2}`,
        '# HELP idis_process_resident_memory_bytes Resident memory size in bytes.',
        '# TYPE idis_process_resident_memory_bytes gauge',
        `idis_process_resident_memory_bytes ${64 * 1024 * 1024 + metricsScrapeCount * 512 * 1024}`,
        '# HELP idis_process_open_fds Number of open file descriptors.',
        '# TYPE idis_process_open_fds gauge',
        'idis_process_open_fds 42',
        '# HELP idis_process_threads Number of OS threads.',
        '# TYPE idis_process_threads gauge',
        'idis_process_threads 14',
        '# HELP idis_ipad_sessions Active authorized iPad sessions by transport.',
        '# TYPE idis_ipad_sessions gauge',
        'idis_ipad_sessions{transport="usb"} 1',
        'idis_ipad_sessions{transport="wifi"} 1',
        '# HELP idis_usb_enabled Whether the USB wired iPad watcher is enabled (1=enabled, 0=--no-usb).',
        '# TYPE idis_usb_enabled gauge',
        'idis_usb_enabled 1',
        '# HELP idis_usb_usbmuxd_up Whether the local usbmuxd listen stream is connected (1=up, 0=down).',
        '# TYPE idis_usb_usbmuxd_up gauge',
        'idis_usb_usbmuxd_up 1',
        '# HELP idis_usb_attached_devices Number of Apple USB devices currently attached via usbmuxd.',
        '# TYPE idis_usb_attached_devices gauge',
        'idis_usb_attached_devices 1',
        '# HELP idis_usb_usbmuxd_reconnects_total Process-lifetime usbmuxd listen-loop reconnect retries.',
        '# TYPE idis_usb_usbmuxd_reconnects_total counter',
        'idis_usb_usbmuxd_reconnects_total 0',
        '# HELP idis_usb_device_events_total Process-lifetime USB device attach/detach events.',
        '# TYPE idis_usb_device_events_total counter',
        'idis_usb_device_events_total{event="attached"} 2',
        'idis_usb_device_events_total{event="detached"} 1',
        '# HELP idis_usb_connect_attempts_total Process-lifetime USB PeerTalk port 2345 connection attempts by outcome.',
        '# TYPE idis_usb_connect_attempts_total counter',
        'idis_usb_connect_attempts_total{outcome="ok"} 1',
        'idis_usb_connect_attempts_total{outcome="refused"} 2',
        'idis_usb_connect_attempts_total{outcome="io_error"} 0',
        '# HELP idis_usb_disconnects_total Process-lifetime USB PeerTalk session disconnects by reason.',
        '# TYPE idis_usb_disconnects_total counter',
        'idis_usb_disconnects_total{reason="eof"} 1',
        'idis_usb_disconnects_total{reason="read_error"} 0',
        'idis_usb_disconnects_total{reason="write_error"} 0',
        'idis_usb_disconnects_total{reason="preauth_timeout"} 0',
        'idis_usb_disconnects_total{reason="detached"} 1',
        '# HELP idis_wifi_disconnects_total Process-lifetime Wi-Fi iPad session disconnects by reason.',
        '# TYPE idis_wifi_disconnects_total counter',
        'idis_wifi_disconnects_total{reason="send_timeout"} 0',
        'idis_wifi_disconnects_total{reason="write_error"} 0',
        'idis_wifi_disconnects_total{reason="data_eof"} 1',
        'idis_wifi_disconnects_total{reason="telemetry_eof"} 1',
        '# HELP idis_abr_downgrades_total Process-lifetime adaptive bitrate (ABR) tier step-downs.',
        '# TYPE idis_abr_downgrades_total counter',
        'idis_abr_downgrades_total 0',
        '# HELP idis_wifi_stall_recoveries_total Process-lifetime automatic Wi-Fi stream stall recoveries.',
        '# TYPE idis_wifi_stall_recoveries_total counter',
        'idis_wifi_stall_recoveries_total 0',
        '# HELP idis_web_viewers Active Web secondary-screen viewers.',
        '# TYPE idis_web_viewers gauge',
        `idis_web_viewers ${state.web_viewers.length}`,
        '# HELP idis_virtual_displays Active virtual displays.',
        '# TYPE idis_virtual_displays gauge',
        `idis_virtual_displays ${state.virtual_displays.length}`,
        '# HELP idis_host_locked Whether host screen is locked (1=locked).',
        '# TYPE idis_host_locked gauge',
        'idis_host_locked 0',
        '# HELP idis_low_power_enabled Whether low-power mode is active.',
        '# TYPE idis_low_power_enabled gauge',
        `idis_low_power_enabled ${state.settings.low_power ? 1 : 0}`,
        '# HELP idis_capture_error_active Whether host capture currently reports an error.',
        '# TYPE idis_capture_error_active gauge',
        'idis_capture_error_active 0',
        '# HELP idis_capture_degraded Whether host capture is running in a degraded fallback path.',
        '# TYPE idis_capture_degraded gauge',
        `idis_capture_degraded ${state.captureDegraded ? 1 : 0}`,
        '# HELP idis_has_crash_record Whether an undismissed crash report is present.',
        '# TYPE idis_has_crash_record gauge',
        `idis_has_crash_record ${state.hasCrashRecord ? 1 : 0}`,
        '# HELP idis_windows_firewall_blocked Whether Windows Defender Firewall blocks idis.exe.',
        '# TYPE idis_windows_firewall_blocked gauge',
        `idis_windows_firewall_blocked ${state.windowsFirewallBlocked ? 1 : 0}`,
        '# HELP idis_host_firewall_blocked Whether host OS firewall is confirmed blocking inbound TCP.',
        '# TYPE idis_host_firewall_blocked gauge',
        `idis_host_firewall_blocked ${state.hostFirewallBlocked || state.windowsFirewallBlocked ? 1 : 0}`,
        '# HELP idis_host_firewall_unverified Whether Linux host firewall is active with unverified rules.',
        '# TYPE idis_host_firewall_unverified gauge',
        `idis_host_firewall_unverified ${state.hostFirewallUnverified ? 1 : 0}`,
        '# HELP idis_wifi_enabled Whether iPad Wi-Fi listener is enabled.',
        '# TYPE idis_wifi_enabled gauge',
        `idis_wifi_enabled ${state.connection.wifi_enabled ? 1 : 0}`,
        '# HELP idis_web_viewer_listening Whether dedicated Web viewer TCP port is open.',
        '# TYPE idis_web_viewer_listening gauge',
        `idis_web_viewer_listening ${state.connection.web_viewer_listening ? 1 : 0}`,
        '# HELP idis_frames_sent_total Process-lifetime monotonic total frames sent by channel.',
        '# TYPE idis_frames_sent_total counter',
        `idis_frames_sent_total{channel="ipad"} ${ipadFrames}`,
        `idis_frames_sent_total{channel="web"} ${webFrames}`,
        '# HELP idis_frames_dropped_total Process-lifetime monotonic total frames dropped by channel.',
        '# TYPE idis_frames_dropped_total counter',
        'idis_frames_dropped_total{channel="ipad"} 3',
        '# HELP idis_session_min_actual_fps Minimum observed FPS across active iPad sessions.',
        '# TYPE idis_session_min_actual_fps gauge',
        'idis_session_min_actual_fps 59.40',
        '# HELP idis_session_max_rtt_ms Maximum EWMA RTT across active iPad sessions.',
        '# TYPE idis_session_max_rtt_ms gauge',
        'idis_session_max_rtt_ms 18',
        '# HELP idis_session_max_in_flight Maximum in-flight frames across active sessions.',
        '# TYPE idis_session_max_in_flight gauge',
        'idis_session_max_in_flight 2',
        '# HELP idis_session_max_abr_tier Highest active ABR downgrade tier.',
        '# TYPE idis_session_max_abr_tier gauge',
        'idis_session_max_abr_tier 0',
        '# HELP idis_p2p_fallback_viewers Viewers that fell back from WebRTC P2P to direct WS.',
        '# TYPE idis_p2p_fallback_viewers gauge',
        'idis_p2p_fallback_viewers 0',
        '# HELP idis_mux_cache_hits_total Process-lifetime monotonic shared fMP4 mux cache hits.',
        '# TYPE idis_mux_cache_hits_total counter',
        `idis_mux_cache_hits_total ${muxHits}`,
        '# HELP idis_mux_cache_misses_total Process-lifetime monotonic shared fMP4 mux cache misses.',
        '# TYPE idis_mux_cache_misses_total counter',
        'idis_mux_cache_misses_total 10',
        '# HELP idis_input_dropped_total Dropped remote input events by reason.',
        '# TYPE idis_input_dropped_total counter',
        'idis_input_dropped_total{reason="no_permission"} 0',
        'idis_input_dropped_total{reason="view_only"} 2',
        '# HELP idis_input_decode_errors_total Remote input decode failures.',
        '# TYPE idis_input_decode_errors_total counter',
        'idis_input_decode_errors_total 0',
        '# HELP idis_browser_fault_events_recent Critical browser faults currently in recent ring.',
        '# TYPE idis_browser_fault_events_recent gauge',
        `idis_browser_fault_events_recent ${browserFaults.length}`,
        '# HELP idis_browser_faults_total Process-lifetime monotonic browser faults by kind.',
        '# TYPE idis_browser_faults_total counter',
        `idis_browser_faults_total{kind="mse_error"} ${browserFaults.filter((f) => f.event === 'mse_error').length}`,
        '# HELP idis_diagnostics_runs_total Process-lifetime self-check runs by overall status.',
        '# TYPE idis_diagnostics_runs_total counter',
        'idis_diagnostics_runs_total{overall="ok"} 2',
        '# HELP idis_diagnostics_tuning_actions_total Process-lifetime user apply/undo actions.',
        '# TYPE idis_diagnostics_tuning_actions_total counter',
        'idis_diagnostics_tuning_actions_total{category="network_congestion",action="apply"} 1',
        'idis_diagnostics_tuning_actions_total{category="network_congestion",action="undo"} 0',
        '# HELP idis_auth_attempts_total Process-lifetime authentication attempts.',
        '# TYPE idis_auth_attempts_total counter',
        'idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="success"} 4',
        'idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="invalid_token"} 1',
        '# HELP idis_auth_invalid_cookie_total Process-lifetime rejected session cookies.',
        '# TYPE idis_auth_invalid_cookie_total counter',
        'idis_auth_invalid_cookie_total{listen_ip="127.0.0.1",scope="admin"} 0',
        '# HELP idis_auth_rate_limited_ips Number of source IPs currently blocked by 429.',
        '# TYPE idis_auth_rate_limited_ips gauge',
        'idis_auth_rate_limited_ips{listen_ip="127.0.0.1",scope="admin"} 0',
        '# HELP idis_frame_ack_rtt_ms Distribution of iPad frame-to-ACK RTT in ms.',
        '# TYPE idis_frame_ack_rtt_ms histogram',
        'idis_frame_ack_rtt_ms_bucket{le="10"} 40',
        'idis_frame_ack_rtt_ms_bucket{le="20"} 90',
        'idis_frame_ack_rtt_ms_bucket{le="40"} 98',
        'idis_frame_ack_rtt_ms_bucket{le="+Inf"} 100',
        'idis_frame_ack_rtt_ms_sum 1350.000',
        'idis_frame_ack_rtt_ms_count 100',
        '# HELP idis_frame_interval_ms Distribution of inter-frame delivery intervals (ms).',
        '# TYPE idis_frame_interval_ms histogram',
        'idis_frame_interval_ms_bucket{channel="ipad",le="18"} 85',
        'idis_frame_interval_ms_bucket{channel="ipad",le="36"} 98',
        'idis_frame_interval_ms_bucket{channel="ipad",le="+Inf"} 100',
        'idis_frame_interval_ms_sum 1680.000',
        'idis_frame_interval_ms_count{channel="ipad"} 100',
        'idis_frame_interval_ms_bucket{channel="web",le="36"} 45',
        'idis_frame_interval_ms_bucket{channel="web",le="+Inf"} 50',
        'idis_frame_interval_ms_sum 1650.000',
        'idis_frame_interval_ms_count{channel="web"} 50',
        '# HELP idis_frame_bytes Distribution of encoded H.264 frame payload size in bytes.',
        '# TYPE idis_frame_bytes histogram',
        'idis_frame_bytes_bucket{kind="idr",le="131072"} 10',
        'idis_frame_bytes_bucket{kind="idr",le="+Inf"} 10',
        'idis_frame_bytes_sum{kind="idr"} 655360.000',
        'idis_frame_bytes_count{kind="idr"} 10',
        'idis_frame_bytes_bucket{kind="delta",le="32768"} 100',
        'idis_frame_bytes_bucket{kind="delta",le="+Inf"} 100',
        'idis_frame_bytes_sum{kind="delta"} 1638400.000',
        'idis_frame_bytes_count{kind="delta"} 100',
        '# HELP idis_frame_write_duration_ms Distribution of frame write latency (ms).',
        '# TYPE idis_frame_write_duration_ms histogram',
        'idis_frame_write_duration_ms_bucket{channel="ipad",le="2"} 95',
        'idis_frame_write_duration_ms_bucket{channel="ipad",le="+Inf"} 100',
        'idis_frame_write_duration_ms_sum{channel="ipad"} 110.000',
        'idis_frame_write_duration_ms_count{channel="ipad"} 100',
        'idis_frame_write_duration_ms_bucket{channel="web",le="2"} 48',
        'idis_frame_write_duration_ms_bucket{channel="web",le="+Inf"} 50',
        'idis_frame_write_duration_ms_sum{channel="web"} 45.000',
        'idis_frame_write_duration_ms_count{channel="web"} 50',
        '# HELP idis_main_runloop_tick_ms Distribution of main-thread RunLoop pump duration (ms).',
        '# TYPE idis_main_runloop_tick_ms histogram',
        'idis_main_runloop_tick_ms_bucket{le="5"} 98',
        'idis_main_runloop_tick_ms_bucket{le="15"} 100',
        'idis_main_runloop_tick_ms_bucket{le="+Inf"} 100',
        'idis_main_runloop_tick_ms_sum 120.000',
        'idis_main_runloop_tick_ms_count 100',
        '# HELP idis_annotations_active_strokes Currently active screen annotation strokes across all displays.',
        '# TYPE idis_annotations_active_strokes gauge',
        'idis_annotations_active_strokes 2',
        '# HELP idis_annotations_strokes_total Process-lifetime screen annotation strokes created.',
        '# TYPE idis_annotations_strokes_total counter',
        'idis_annotations_strokes_total 15',
        '# HELP idis_annotations_rejected_total Process-lifetime screen annotation attempts rejected.',
        '# TYPE idis_annotations_rejected_total counter',
        'idis_annotations_rejected_total 0',
        '# HELP idis_window_mask_enabled Whether window masking is globally enabled.',
        '# TYPE idis_window_mask_enabled gauge',
        `idis_window_mask_enabled ${state.settings.privacy_blur_enabled ? 1 : 0}`,
        '# HELP idis_window_mask_groups_active Number of enabled window mask rule groups.',
        '# TYPE idis_window_mask_groups_active gauge',
        `idis_window_mask_groups_active ${(state.settings.window_mask_groups || []).filter((g) => g.enabled).length}`,
        '# HELP idis_window_mask_targets Total target rules across enabled window mask groups.',
        '# TYPE idis_window_mask_targets gauge',
        `idis_window_mask_targets ${(state.settings.window_mask_groups || []).filter((g) => g.enabled).reduce((n, g) => n + (g.targets?.length || 0), 0)}`,
        '# HELP idis_window_mask_blocked_shares_total Process-lifetime single-window shares blocked by window mask rules.',
        '# TYPE idis_window_mask_blocked_shares_total counter',
        'idis_window_mask_blocked_shares_total 1',
        '# HELP idis_global_hotkeys_registered Number of currently registered host global hotkeys.',
        '# TYPE idis_global_hotkeys_registered gauge',
        'idis_global_hotkeys_registered 3',
        '# HELP idis_global_hotkeys_failed Number of host global hotkeys that failed to register.',
        '# TYPE idis_global_hotkeys_failed gauge',
        'idis_global_hotkeys_failed 0',
        '# HELP idis_global_hotkeys_triggered_total Process-lifetime host global hotkey activations.',
        '# TYPE idis_global_hotkeys_triggered_total counter',
        'idis_global_hotkeys_triggered_total 5',
        '# HELP idis_edge_gestures_triggered_total Process-lifetime iPad edge gestures triggered by trajectory kind.',
        '# TYPE idis_edge_gestures_triggered_total counter',
        'idis_edge_gestures_triggered_total{kind="straight"} 7',
        'idis_edge_gestures_triggered_total{kind="bent"} 3',
        '',
      ].join('\n');
      res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
      res.end(metricsText);
      return;
    }
    if (req.method === 'GET' && p === '/api/admin/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-store',
        Connection: 'keep-alive',
      });
      res.write('retry: 3000\nevent: ready\ndata: {"seq":1,"pending":0}\n\n');
      const keepalive = setInterval(() => {
        if (!res.writableEnded) res.write(': ping\n\n');
      }, 15000);
      keepalive.unref();
      req.on('close', () => clearInterval(keepalive));
      return;
    }
    if (req.method === 'GET' && p === '/api/admin/state') {
      pollCount += 1;
      return sendJson(res, 200, state);
    }
    if (req.method === 'GET' && p === '/api/admin/windows') {
      return sendJson(res, 200, { supported: state.host.supports_window_capture, windows: state.windows });
    }
    if (req.method === 'GET' && p === '/api/admin/system/status') {
      return sendJson(res, 200, {
        op_state: 'idle',
        message: '',
        last_error: null,
        current_version: state.host.version,
        latest_version: null,
        update_available: false,
        release_url: null,
        mise_managed: false,
        mise_tool: null,
        daemon_installed: true,
        daemon_manager: 'launchd',
        daemon_label: 'com.idis.agent',
        checked_at: null,
        updated_at: Math.floor(Date.now() / 1000),
      });
    }
    if (req.method === 'GET' && p === '/api/admin/config') {
      return sendJson(res, 200, {
        path: state.host.config_path,
        persisted: true,
        config_corrupt: false,
        raw_disk_yaml: null,
        parse_error: null,
        yaml: state.yaml_text,
      });
    }
    if (req.method === 'GET' && p === '/api/admin/qr') {
      const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="120" viewBox="0 0 10 10"><rect width="10" height="10" fill="#fff"/></svg>';
      if (url.searchParams.get('format') === 'svg') {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
        res.end(svg);
        return;
      }
      return sendJson(res, 200, { ok: true, svg });
    }

    const body = req.method === 'POST' ? await readJson(req) : {};
    requests.push({ method: req.method, path: p, body });

    if (req.method === 'POST' && p === '/api/admin/system/check-update') {
      return sendJson(res, 200, {
        ok: true,
        status: {
          op_state: 'idle',
          message: `发现新版本 v0.5.6（当前 v${state.host.version}）`,
          last_error: null,
          current_version: state.host.version,
          latest_version: '0.5.6',
          update_available: true,
          release_url: 'https://github.com/MrLYC/idis/releases/tag/v0.5.6',
          release_notes: '• 优化 mise 精确版本更新\n• 新增控制端版本更新日志展示',
          published_at: '2026-12-12T10:00:00Z',
          recent_releases: [
            {
              version: '0.5.6',
              tag: 'v0.5.6',
              title: 'v0.5.6',
              published_at: '2026-12-12T10:00:00Z',
              url: 'https://github.com/MrLYC/idis/releases/tag/v0.5.6',
              notes: '• 优化 mise 精确版本更新\n• 新增控制端版本更新日志展示',
            },
          ],
          mise_managed: false,
          mise_tool: null,
          daemon_installed: true,
          daemon_manager: 'launchd',
          daemon_label: 'com.idis.agent',
          checked_at: Math.floor(Date.now() / 1000),
          updated_at: Math.floor(Date.now() / 1000),
        },
      });
    }
    if (req.method === 'POST' && p === '/api/admin/system/update') {
      return sendJson(res, 200, {
        ok: true,
        mock: true,
        status: {
          op_state: 'done',
          message: '模拟模式：升级任务已受理',
          last_error: null,
          current_version: state.host.version,
          latest_version: '0.5.6',
          update_available: false,
          release_url: null,
          mise_managed: false,
          mise_tool: null,
          daemon_installed: true,
          daemon_manager: 'launchd',
          daemon_label: 'com.idis.agent',
          checked_at: Math.floor(Date.now() / 1000),
          updated_at: Math.floor(Date.now() / 1000),
        },
      });
    }
    if (req.method === 'POST' && p === '/api/admin/daemon/restart') {
      return sendJson(res, 200, {
        ok: true,
        mock: true,
        restarting: true,
        message: '模拟模式：已受理守护进程重启请求',
        status: {
          op_state: 'restarting',
          message: '模拟模式：已受理守护进程重启请求',
          last_error: null,
          current_version: state.host.version,
          latest_version: null,
          update_available: false,
          release_url: null,
          mise_managed: false,
          mise_tool: null,
          daemon_installed: true,
          daemon_manager: 'launchd',
          daemon_label: 'com.idis.agent',
          checked_at: null,
          updated_at: Math.floor(Date.now() / 1000),
        },
      });
    }
    if (failNextApiPath && p === failNextApiPath) {
      failNextApiPath = null;
      return sendJson(res, 500, { error: 'injected_backend_500' });
    }
    if (p === '/api/debug/event') {
      if (body && typeof body.event === 'string') {
        browserFaults.push({ ts_ms: Date.now(), event: body.event, data: body.data || {} });
      }
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && p === '/api/admin/windows/activate') {
      const wid = Number(body?.window_id || 0);
      const target = state.windows.find((w) => w.id === wid);
      if (!target) return sendJson(res, 400, { error: 'window not found' });
      target.on_screen = true;
      return sendJson(res, 200, { ok: true, windows: state.windows });
    }

    if (req.method === 'POST' && p === '/api/admin/qr') {
      const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="120" viewBox="0 0 10 10"><rect width="10" height="10" fill="#fff"/></svg>';
      return sendJson(res, 200, { ok: true, svg });
    }

    if (p === '/api/admin/diagnostics/analyze') {
      const symptom = typeof body.symptom === 'string' ? body.symptom : 'auto';
      const clientEvents = Array.isArray(body.client_events) ? body.client_events : [];
      const browserEvs = [
        ...browserFaults.map((bf) => ({
          kind: 'trace_event',
          severity: bf.event === 'codec_unsupported' || bf.event === 'mse_error' || bf.event === 'js_error' ? 'error' : 'warn',
          summary: `浏览器上报 ${bf.event}`,
          detail: JSON.stringify(bf.data),
          remediation: '请刷新页面或提交 Issue。',
          source_hint: 'src/web/viewer.html',
          count: 1,
        })),
        ...clientEvents.map((ce) => ({
          kind: 'client_event',
          severity: ce.kind === 'js_error' ? 'error' : 'warn',
          summary: ce.summary || ce.kind,
          detail: ce.detail || '',
          remediation: '请刷新页面或提交 Issue。',
          source_hint: 'web-ui/src/utils/clientDiagnostics.ts',
          count: 1,
        })),
      ];
      const browserHasErr = browserEvs.some((e) => e.severity === 'error');
      const browserStatus = browserHasErr ? 'error' : (browserEvs.length > 0 ? 'warn' : 'ok');
      const crashActive = !!state.hasCrashRecord;

      const nodes = [
        { id: 'permissions', label: '系统权限门禁', short_label: '系统权限', layer: 0, status: 'warn', role: 'root_cause', score: 25, symptom_relevant: true, caused_by: [], source_files: ['src/platform/macos.rs', 'macos/bridge.m'], remediation: '前往系统设置开启辅助功能授权。', evidence: [{ kind: 'live_state', severity: 'warn', summary: '未授予 macOS「辅助功能」权限', detail: '远程键鼠输入将被系统丢弃', remediation: '前往系统设置开启辅助功能授权。', source_hint: 'src/platform/macos.rs', count: 1 }] },
        { id: 'config_lifecycle', label: '配置持久化与省电周期', short_label: '配置/周期', layer: 0, status: crashActive ? 'error' : 'ok', role: crashActive ? 'root_cause' : 'healthy', score: crashActive ? 45 : 0, symptom_relevant: true, caused_by: [], source_files: ['src/session/config_store.rs'], remediation: crashActive ? '请反馈崩溃日志后清除崩溃标记。' : '配置正常。', evidence: crashActive ? [{ kind: 'live_state', severity: 'error', summary: '检测到上次运行发生进程崩溃', detail: 'panic @ src/main.rs:10', remediation: '清除崩溃标记', source_hint: 'src/main.rs', count: 1 }] : [] },
        { id: 'auth_lock', label: '审批、鉴权与主机锁屏', short_label: '审批/锁屏', layer: 0, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['src/session/lock_policy.rs'], remediation: '锁屏策略正常。', evidence: [] },
        { id: 'virtual_display', label: '虚拟屏与分辨率拓扑', short_label: '虚拟屏拓扑', layer: 1, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['macos/bridge.m'], remediation: '虚拟屏正常。', evidence: [] },
        { id: 'window_share', label: '单窗口采集与屏幕路由', short_label: '单窗/路由', layer: 1, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['src/session/web_screen.rs'], remediation: '单窗口正常。', evidence: [] },
        { id: 'capture_macos', label: 'macOS 原生采集与编码', short_label: 'macOS 采集', layer: 1, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['macos/bridge.m'], remediation: '采集正常。', evidence: [] },
        { id: 'capture_ffmpeg', label: 'FFmpeg / 跨平台采集', short_label: 'FFmpeg采集', layer: 1, status: 'ok', role: 'healthy', score: 0, symptom_relevant: false, caused_by: [], source_files: ['src/platform/ffmpeg_capture.rs'], remediation: '无需使用。', evidence: [] },
        { id: 'usb_transport', label: 'USB / usbmuxd 隧道', short_label: 'USB 通道', layer: 2, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['src/transport/usbmux.rs'], remediation: 'USB 正常。', evidence: [] },
        { id: 'wifi_transport', label: 'Wi-Fi / Bonjour 与 ABR', short_label: 'Wi-Fi/ABR', layer: 2, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['src/transport/wifi.rs'], remediation: 'Wi-Fi 正常。', evidence: [] },
        { id: 'web_stream', label: '网页端口、WS 与视频流', short_label: '网页画面流', layer: 2, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['src/web/ws_stream.rs'], remediation: '网页流正常。', evidence: [] },
        { id: 'p2p_relay', label: '局域网 WebRTC P2P 接力', short_label: 'P2P 接力', layer: 2, status: 'ok', role: 'healthy', score: 0, symptom_relevant: true, caused_by: [], source_files: ['src/web/p2p.rs'], remediation: 'P2P 正常。', evidence: [] },
        { id: 'input_gestures', label: '远程键鼠控屏与手势', short_label: '控屏/手势', layer: 2, status: 'warn', role: 'downstream', score: 10, symptom_relevant: true, caused_by: ['permissions'], source_files: ['src/session/data_channel.rs'], remediation: '请先授予系统辅助功能权限。', evidence: [{ kind: 'live_state', severity: 'warn', summary: '远程输入因缺少权限被丢弃', detail: 'dropped_no_permission=2', remediation: '授予辅助功能权限', source_hint: 'src/session/data_channel.rs', count: 2 }] },
        { id: 'browser_player', label: '浏览器渲染 / MSE / PiP', short_label: '浏览器播放', layer: 2, status: browserStatus, role: browserEvs.length > 0 ? 'root_cause' : 'healthy', score: browserHasErr ? 45 : (browserEvs.length > 0 ? 20 : 0), symptom_relevant: true, caused_by: [], source_files: ['src/web/viewer.html', 'web-ui/src/player/directPipController.mjs'], remediation: browserEvs.length > 0 ? '尝试刷新或重连画面。' : '浏览器播放正常。', evidence: browserEvs },
      ];
      const rootCauseIds = nodes.filter((n) => n.role === 'root_cause').map((n) => n.id);
      const overallStatus = nodes.some((n) => n.status === 'error') ? 'error' : 'warn';
      const edges = [
        { from: 'permissions', to: 'capture_macos', reason: '缺少录屏权限会阻断采集', active: false },
        { from: 'permissions', to: 'input_gestures', reason: '缺少辅助功能权限会丢弃键鼠输入', active: true },
        { from: 'capture_macos', to: 'web_stream', reason: '采集异常会导致网页断流', active: false },
        { from: 'web_stream', to: 'browser_player', reason: '服务端流中断会引发浏览器播放报错', active: false },
      ];
      const hasTabCrash =
        browserFaults.some((bf) => bf.event === 'tab_crash' || bf.event === 'quota_exceeded') ||
        clientEvents.some((ce) => ce.kind === 'tab_crash' || ce.kind === 'quota_exceeded');
      const recommendedTuning = [];
      if (hasTabCrash && (state.video.web_bitrate_mbps > 8 || state.video.web_max_pixel_edge === 0 || state.video.web_max_pixel_edge > 1600)) {
        recommendedTuning.push({
          category: 'browser_decode_pressure',
          title: '浏览器解码 / 内存压力优化建议',
          summary: '检测到浏览器缓冲区超限或标签页崩溃重载，建议降低网页副屏码率与分辨率上限',
          changes: [
            { key: 'web_bitrate_mbps', label: '网页副屏码率', current: `${state.video.web_bitrate_mbps} Mbps`, recommended: '8 Mbps', reason: '降低浏览器 MSE 缓冲占用' },
            { key: 'web_max_pixel_edge', label: '网页最大编码边长', current: state.video.web_max_pixel_edge ? `${state.video.web_max_pixel_edge}px` : '无限制', recommended: '1600px', reason: '避免移动端内存溢出崩溃' },
          ],
          settings_patch: { web_bitrate_mbps: 8, web_max_pixel_edge: 1600 },
        });
      }
      const md = `### 问题现象\n- 反馈分类：${symptom}\n- 疑似根因：${rootCauseIds.join(', ')}\n`;
      const title = `[自检反馈] ${symptom} — 疑似根因：${rootCauseIds[0]} (v0.5.4)`;
      return sendJson(res, 200, {
        generated_at: Math.floor(Date.now() / 1000),
        symptom,
        symptom_label: symptom,
        overall_status: overallStatus,
        summary: `定位到 ${rootCauseIds.length} 处疑似根因，并连带影响 1 个下游模块`,
        root_cause_ids: rootCauseIds,
        downstream_ids: ['input_gestures'],
        nodes,
        edges,
        analyzed_log_count: 1,
        analyzed_event_count: browserFaults.length,
        analyzed_client_event_count: clientEvents.length,
        has_crash_record: crashActive,
        recent_window_secs: 300,
        recommended_tuning: recommendedTuning,
        feedback_markdown: md,
        issue_title: title,
        issue_url: `https://github.com/MrLYC/idis/issues/new?title=${encodeURIComponent(title)}&labels=bug%2Cdiagnostics&body=${encodeURIComponent(md)}`,
      });
    }
    if (p === '/api/admin/diagnostics/clear-crash') {
      state.hasCrashRecord = false;
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/admin/login/challenge') {
      const nonce = crypto.randomBytes(16).toString('hex');
      state.loginNonces = state.loginNonces || new Set();
      state.loginNonces.add(nonce);
      return sendJson(res, 200, { nonce, salt: MOCK_LOGIN_SALT, iterations: MOCK_LOGIN_ITERS });
    }
    if (p === '/api/admin/login') {
      if ('token' in body || typeof body.nonce !== 'string' || typeof body.proof !== 'string') {
        return sendJson(res, 400, { error: 'invalid json' });
      }
      if (!state.loginNonces?.delete(body.nonce)) {
        return sendJson(res, 401, { error: '登录挑战已失效' });
      }
      const key = crypto.pbkdf2Sync(MOCK_LOGIN_PASSCODE, Buffer.from(MOCK_LOGIN_SALT, 'hex'), MOCK_LOGIN_ITERS, 32, 'sha256');
      const want = crypto.createHmac('sha256', key).update(body.nonce).digest('hex');
      if (want !== body.proof) return sendJson(res, 401, { error: '口令错误' });
      state.authed = true;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/logout') {
      state.authed = false;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/settings') {
      // Strictly mirror real Rust UpdateSettingsReq validation so contract mismatches fail fast!
      if (body.disable_view_token !== true && body.rotate_view_token !== true && typeof body.view_token === 'string') {
        if (body.view_token.trim().length < 4) {
          return sendJson(res, 400, { error: '观看口令长度至少 4 位' });
        }
      }
      if ('polling' in body) {
        return sendJson(res, 400, { error: 'polling must use flat main_loop_ms/cursor_poll_ms/usb_retry_ms/admin_poll_ms fields' });
      }
      if (body.gestures && typeof body.gestures === 'object') {
        const validKinds = new Set([
          'none', 'toggle_pause', 'disconnect', 'toggle_input', 'toggle_low_power',
          'cycle_preset', 'apply_preset', 'request_keyframe', 'screenshot',
          'toggle_auto_screenshot', 'lock_host', 'close_web_sharing',
          'hotkey', 'right_click', 'scroll',
        ]);
        for (const slotKey of ['left_top_swipe_right', 'left_bottom_swipe_right', 'right_top_swipe_left', 'right_bottom_swipe_left']) {
          const slot = body.gestures[slotKey];
          if (slot && (!validKinds.has(slot.kind) || (slot.kind === 'hotkey' && typeof slot.keys !== 'string'))) {
            return sendJson(res, 400, { error: 'invalid json' });
          }
        }
      }
      if ('admin_cookie_ttl_hours' in body) {
        const h = Number(body.admin_cookie_ttl_hours);
        if (!Number.isInteger(h) || h < 1 || h > 8760) {
          return sendJson(res, 400, { error: '管理员登录 Cookie 有效期需在 1 ~ 8760 小时之间' });
        }
        state.settings.admin_cookie_ttl_hours = h;
      }
      if ('dynamic_port_min' in body) {
        const mn = Number(body.dynamic_port_min);
        state.settings.dynamic_port_min = mn;
        state.cli_config.dynamic_port_min = mn;
      }
      if ('dynamic_port_max' in body) {
        const mx = Number(body.dynamic_port_max);
        state.settings.dynamic_port_max = mx;
        state.cli_config.dynamic_port_max = mx;
      }
      if ('wifi_send_timeout_secs' in body) {
        const w = Number(body.wifi_send_timeout_secs);
        if (!Number.isInteger(w) || w < 3 || w > 30) {
          return sendJson(res, 400, { error: 'Wi-Fi 写超时断连容忍需在 3 ~ 30 秒之间' });
        }
        state.settings.wifi_send_timeout_secs = w;
        state.cli_config.wifi_send_timeout_secs = w;
      }
      if ('power_policy' in body && body.power_policy && typeof body.power_policy === 'object') {
        const pp = body.power_policy;
        state.settings.power_policy = {
          enabled: !!pp.enabled,
          toggle_ipad_wifi: !!pp.toggle_ipad_wifi,
          toggle_web_sharing: !!pp.toggle_web_sharing,
        };
      }
      if ('tls_allow_http' in body) {
        state.settings.tls_allow_http = !!body.tls_allow_http;
        state.cli_config.tls_allow_http = !!body.tls_allow_http;
      }
      if ('ipad_screen_mode' in body && body.ipad_screen_mode !== 'extend' && body.ipad_screen_mode !== 'main') {
        return sendJson(res, 400, { error: 'invalid json' });
      }
      if (body.pause_web_viewers === true && !('max_web_viewers' in body)) {
        state.settings.max_web_viewers = 0;
        state.connection.web_viewer_listening = false;
        state.connection.viewer_listener_active = false;
      } else if (body.auto_open_web_viewers === true && !('max_web_viewers' in body) && state.settings.max_web_viewers === 0) {
        state.settings.max_web_viewers = 4;
        state.connection.web_viewer_listening = true;
        state.connection.viewer_listener_active = true;
      }
      if (body.disable_view_token === true) {
        state.settings.view_token_enabled = false;
        state.settings.view_token = null;
        state.connection.viewer_listener_active = false;
        state.connection.web_viewer_listening = false;
      } else if (body.rotate_view_token === true) {
        state.settings.view_token_enabled = true;
        state.settings.view_token = 'rotated88';
        state.connection.viewer_listener_active = true;
        state.connection.web_viewer_listening = true;
      } else if (typeof body.view_token === 'string') {
        state.settings.view_token_enabled = true;
        state.settings.view_token = body.view_token.trim();
        state.connection.viewer_listener_active = true;
        state.connection.web_viewer_listening = true;
      }
      if ('wifi_enabled' in body) {
        state.settings.wifi_enabled = !!body.wifi_enabled;
        state.connection.wifi_enabled = !!body.wifi_enabled;
      }
      for (const [k, v] of Object.entries(body)) {
        if (k === 'view_token' || k === 'disable_view_token' || k === 'rotate_view_token') continue;
        if (k in state.settings) state.settings[k] = v;
        if (k in state.video) state.video[k] = v;
        if (k in state.polling) state.polling[k] = v;
        if (k === 'gestures' && v && typeof v === 'object') Object.assign(state.gestures, v);
      }
      if ('trust_ttl_hours' in body) {
        const now = Math.floor(Date.now() / 1000);
        const ttl = Number(body.trust_ttl_hours) * 3600;
        if (ttl === 0) {
          state.trusted_devices.forEach((d) => { d.expires_at = null; });
        } else {
          state.trusted_devices = state.trusted_devices.filter(
            (d) => d.connected || (now - (d.last_seen_at || 0)) <= ttl
          );
          state.trusted_devices.forEach((d) => { d.expires_at = (d.connected ? now : d.last_seen_at) + ttl; });
        }
      }
      return sendJson(res, 200, { ok: true, max_web_viewers: state.settings.max_web_viewers, settings: state.settings, video: state.video });
    }
    if (p === '/api/admin/viewers/annotate') {
      const v = state.web_viewers.find((x) => x.id === body.id);
      if (!v) return sendJson(res, 404, { error: 'viewer not found' });
      const act = String(body.action || '');
      if (act === 'grant') {
        v.can_annotate = true;
        v.annotation_requested = false;
      } else {
        v.can_annotate = false;
        v.annotation_requested = false;
      }
      return sendJson(res, 200, { ok: true, id: v.id, action: act });
    }
    if (p === '/api/admin/presets/rename') {
      const target = state.presets.find((x) => x.name === body.old_name);
      if (!target) return sendJson(res, 404, { error: 'preset not found' });
      target.name = body.new_name;
      if (state.active_preset === body.old_name) state.active_preset = body.new_name;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/presets/save') {
      const idx = state.presets.findIndex((x) => x.name === body.name);
      const item = {
        name: body.name,
        ipad: { fps: state.video.fps, bitrate_mbps: state.video.bitrate_mbps, hidpi: state.video.hidpi },
        max_web_viewers: state.settings.max_web_viewers,
        polling: { ...state.polling },
        low_power: state.settings.low_power,
        allow_input: state.settings.allow_input,
      };
      if (idx >= 0) {
        if (body.overwrite === false) return sendJson(res, 409, { error: `预设名称已存在：${body.name}` });
        state.presets[idx] = item;
      } else {
        state.presets.push(item);
      }
      state.active_preset = body.name;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/presets/apply') {
      state.active_preset = body.name;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/presets/delete') {
      state.presets = state.presets.filter((x) => x.name !== body.name);
      if (state.active_preset === body.name) state.active_preset = '';
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/trusted/rename') {
      const dev = state.trusted_devices.find((d) => d.fingerprint === body.fingerprint);
      if (!dev) return sendJson(res, 404, { error: 'not found' });
      dev.name = body.name;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/trusted/revoke') {
      state.trusted_devices = state.trusted_devices.filter((d) => d.fingerprint !== body.fingerprint);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/trusted/add') {
      const now = Math.floor(Date.now() / 1000);
      state.trusted_devices.push({
        fingerprint: body.fingerprint,
        name: body.name || 'New Device',
        model: 'iPad',
        is_web: false,
        auto_web_control: false,
        connected: false,
        active_connections: 0,
        trusted_at: now,
        last_seen_at: now,
        last_connected_at: 0,
        expires_at: state.settings.trust_ttl_hours ? now + state.settings.trust_ttl_hours * 3600 : null,
      });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/trusted/auto-control') {
      const dev = state.trusted_devices.find((d) => d.fingerprint === body.fingerprint);
      if (dev) dev.auto_web_control = !!body.enabled;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/virtual-displays') {
      const id = Math.max(0, ...state.virtual_displays.map((v) => v.id)) + 1;
      const active = body.active !== false;
      state.virtual_displays.push({
        id,
        name: body.name || `隐藏屏 ${id}`,
        width: body.width || 1280,
        height: body.height || 720,
        serial_num: 0x49448000 + id,
        display_id: active ? 500 + id : 0,
        active,
      });
      return sendJson(res, 200, { ok: true, id });
    }
    if (p === '/api/admin/virtual-displays/toggle') {
      const vd = state.virtual_displays.find((v) => v.id === body.id);
      if (!vd) return sendJson(res, 400, { error: 'virtual display not found' });
      vd.active = !!body.active;
      vd.display_id = vd.active ? (500 + vd.id) : 0;
      return sendJson(res, 200, { ok: true, virtual_display: vd, virtual_displays: state.virtual_displays });
    }
    if (p === '/api/admin/virtual-displays/rename') {
      const vd = state.virtual_displays.find((v) => v.id === body.id);
      if (vd) vd.name = body.name;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/virtual-displays/remove') {
      state.virtual_displays = state.virtual_displays.filter((v) => v.id !== body.id);
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/displays/identify') {
      return sendJson(res, 200, { ok: true, count: 1 + state.virtual_displays.length, displays: [] });
    }
    if (p === '/api/admin/annotations/host-draw') {
      const a = state.annotations;
      if (typeof body.color === 'string' && body.color) a.host_brush_color = body.color;
      if (typeof body.laser === 'boolean') a.host_brush_laser = body.laser;
      if (typeof body.enabled === 'boolean') {
        if (body.enabled) {
          a.host_draw = {
            screen_id: body.screen_id || 'main',
            display_id: 1,
            color: a.host_brush_color,
            width: typeof body.width === 'number' ? body.width : 4.5,
            laser: a.host_brush_laser,
          };
        } else {
          a.host_draw = null;
        }
      } else if (a.host_draw) {
        a.host_draw.color = a.host_brush_color;
        a.host_draw.laser = a.host_brush_laser;
      }
      return sendJson(res, 200, { ok: true, annotations: a });
    }
    if (p === '/api/admin/annotations/clear') {
      if (typeof body.viewer_id === 'number') {
        const v = state.web_viewers.find((x) => x.id === body.viewer_id);
        if (v) v.annotation_strokes = 0;
      } else if (typeof body.session_key === 'string') {
        const sess = state.sessions.find((x) => x.key === body.session_key);
        if (sess) sess.annotation_strokes = 0;
      } else {
        state.web_viewers.forEach((v) => { v.annotation_strokes = 0; });
        state.sessions.forEach((sess) => { sess.annotation_strokes = 0; });
        state.annotations.total_strokes = 0;
      }
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/windows/privacy-blur') {
      const set = new Set(state.settings.privacy_blurred_windows || []);
      if (body.clear_all) set.clear();
      if (typeof body.enabled === 'boolean') state.settings.privacy_blur_enabled = body.enabled;
      if (typeof body.label === 'string') state.settings.window_mask_label = body.label;
      if (typeof body.style === 'string' && ['frosted', 'frosted_light', 'frosted_heavy', 'solid'].includes(body.style)) {
        state.settings.window_mask_style = body.style;
      }
      if (typeof body.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(body.color.trim())) {
        state.settings.window_mask_color = body.color.trim().toUpperCase();
      }
      if (Array.isArray(body.groups)) state.settings.window_mask_groups = body.groups;
      if (typeof body.toggle_group_id === 'string') {
        const grp = (state.settings.window_mask_groups || []).find((g) => g.id === body.toggle_group_id);
        if (grp) {
          grp.enabled = typeof body.group_enabled === 'boolean' ? body.group_enabled : !grp.enabled;
        }
      }
      if (typeof body.window_id === 'number') {
        if (body.blurred === false) set.delete(body.window_id);
        else set.add(body.window_id);
      }
      state.settings.privacy_blurred_windows = Array.from(set).sort((a, b) => a - b);
      const activeGroups = (state.settings.window_mask_groups || []).filter((g) => g.enabled);
      const matchesGroup = (w) => activeGroups.some((g) => (g.targets || []).some((t) => {
        const sameApp = String(t.app || '').trim().toLowerCase() === String(w.app || '').trim().toLowerCase();
        if (!sameApp) return false;
        const tgtTitle = String(t.title || '').trim().toLowerCase();
        return !tgtTitle || tgtTitle === String(w.title || '').trim().toLowerCase();
      }));
      state.windows.forEach((w) => {
        w.privacy_blurred = set.has(w.id) || matchesGroup(w);
      });
      return sendJson(res, 200, {
        ok: true,
        privacy_blur_enabled: state.settings.privacy_blur_enabled,
        privacy_blurred_windows: state.settings.privacy_blurred_windows,
        window_mask_label: state.settings.window_mask_label,
        window_mask_style: state.settings.window_mask_style,
        window_mask_color: state.settings.window_mask_color,
        window_mask_groups: state.settings.window_mask_groups,
        windows: state.windows,
        evicted_viewers: 0,
      });
    }
    if (p === '/api/admin/screens/browse') {
      return sendJson(res, 200, {
        ok: true,
        viewer_port: server.address().port,
        screen_id: body.screen_id || null,
        screen_label: body.screen_id ? `预览 · ${body.screen_id}` : '网页副屏默认画面',
        width: 1280,
        height: 720,
        path: body.screen_id ? `/view?popup=1&screen=${encodeURIComponent(body.screen_id)}` : '/view?popup=1',
      });
    }
    if (p === '/api/admin/viewers/screen') {
      const v = state.web_viewers.find((x) => x.id === body.id);
      if (v) v.target_screen = body.screen_id || null;
      return sendJson(res, 200, { ok: true, target_screen: body.screen_id || null, web_viewers: state.web_viewers });
    }
    if (p === '/api/admin/viewers/control') {
      const v = state.web_viewers.find((x) => x.id === body.id);
      if (v) v.can_control = !!body.grant;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/viewers/disconnect') {
      state.web_viewers = body.id ? state.web_viewers.filter((x) => x.id !== body.id) : [];
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/auto-screenshot/start') {
      Object.assign(state.auto_screenshot, body, { running: true });
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/auto-screenshot/stop') {
      state.auto_screenshot.running = false;
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/config') {
      if (typeof body.yaml !== 'string') {
        return sendJson(res, 400, { error: 'invalid json' });
      }
      state.yaml_text = body.yaml;
      return sendJson(res, 200, { ok: true, path: state.host.config_path, yaml: state.yaml_text });
    }
    if (p === '/api/admin/permissions/request') {
      if (typeof body.kind !== 'string' || !body.kind) {
        return sendJson(res, 400, { error: 'invalid json' });
      }
      return sendJson(res, 200, { ok: true, message: `已处理权限请求: ${body.kind}`, capabilities: state.host.capabilities });
    }
    return sendJson(res, 200, { ok: true });
  });

  const openSockets = new Set();
  const wsSessions = new Set();
  let epochCounter = 1;

  const startLiveSession = (socket, pathname, screenId) => {
    let curScreen = screenId || 'default';
    let fix = getStreamFixture(curScreen);
    let seqNum = 1;
    let decodeTime = 0;
    let fragIdx = 0;
    const frameDur = Math.round(fix.timescale / 15); // 1024 ticks @ 15360Hz = 1/15s

    const sendInitAndIdr = (reset = true) => {
      fix = getStreamFixture(curScreen);
      const epoch = ++epochCounter;
      const label = curScreen === 'default' ? '网页副屏默认画面' : `画面 · ${curScreen}`;
      writeWsFrame(
        socket,
        0x1,
        Buffer.from(
          JSON.stringify({
            type: 'init',
            codec: fix.codec,
            width: fix.width,
            height: fix.height,
            epoch,
            reset,
            screen_label: label,
          }),
          'utf8',
        ),
      );
      sendWsTaggedBin(socket, 1, fix.init);
      if (reset) {
        seqNum = 1;
        decodeTime = 0;
        fragIdx = 0;
      }
      const idr = buildLiveFragment(fix.frags[0], seqNum++, decodeTime);
      decodeTime += frameDur;
      fragIdx = 1 % fix.frags.length;
      sendWsTaggedBin(socket, 2, idr);
    };

    const sendNextFrame = (forceIdr = false) => {
      if (socket.destroyed) return;
      const isIdr = forceIdr || fragIdx === 0;
      const tpl = isIdr ? fix.frags[0] : fix.frags[fragIdx];
      const frag = buildLiveFragment(tpl, seqNum++, decodeTime);
      decodeTime += frameDur;
      fragIdx = isIdr ? (1 % fix.frags.length) : ((fragIdx + 1) % fix.frags.length);
      sendWsTaggedBin(socket, isIdr ? 2 : 3, frag);
    };

    sendInitAndIdr(true);
    const timer = setInterval(() => sendNextFrame(false), 66);

    const session = {
      socket,
      pathname,
      switchScreen: (nextScreen) => {
        curScreen = nextScreen || 'default';
        sendInitAndIdr(true);
      },
      sendIdr: () => sendNextFrame(true),
      stop: () => clearInterval(timer),
    };
    wsSessions.add(session);

    socket.on(
      'data',
      createWsClientParser((opcode, raw) => {
        if (opcode === 0x8) {
          // Client Close frame -> echo close & destroy cleanly
          writeWsFrame(socket, 0x8, Buffer.alloc(0));
          socket.end();
          return;
        }
        if (opcode === 0x9) {
          writeWsFrame(socket, 0xa, raw);
          return;
        }
        if (opcode === 0x1) {
          try {
            const msg = JSON.parse(raw.toString('utf8'));
            if (msg.type === 'need_idr') session.sendIdr();
          } catch {
            // ignore non-json
          }
        }
      }),
    );

    const cleanup = () => {
      clearInterval(timer);
      wsSessions.delete(session);
      openSockets.delete(socket);
    };
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  };

  server.on('upgrade', (req, socket) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const key = req.headers['sec-websocket-key'];
    if (!key || (u.pathname !== '/ws/stream' && u.pathname !== '/api/admin/screens/ws')) {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    if (u.pathname === '/api/admin/screens/ws' && failNextPipWs) {
      failNextPipWs = false;
      socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    openSockets.add(socket);
    startLiveSession(socket, u.pathname, u.searchParams.get('screen'));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    state,
    requests,
    browserFaults,
    getPollCount: () => pollCount,
    injectNextApiError: (path) => { failNextApiPath = path; },
    failNextPipWs: () => { failNextPipWs = true; },
    pushUnsupportedCodecToViewers: () => {
      for (const s of wsSessions) {
        if (s.pathname === '/ws/stream') {
          writeWsFrame(
            s.socket,
            0x1,
            Buffer.from(JSON.stringify({ type: 'init', codec: 'avc1.deadbeef', width: 320, height: 180, epoch: ++epochCounter, reset: true }), 'utf8'),
          );
        }
      }
    },
    getOpenWsCount: (pathname) =>
      Array.from(wsSessions).filter((s) => !pathname || s.pathname === pathname).length,
    pushScreenSwitchToViewers: (screenId) => {
      for (const s of wsSessions) {
        if (s.pathname === '/ws/stream') s.switchScreen(screenId);
      }
    },
    pushControlGrantToViewers: (granted) => {
      for (const s of wsSessions) {
        if (s.pathname === '/ws/stream') {
          writeWsFrame(
            s.socket,
            0x1,
            Buffer.from(JSON.stringify({ type: 'control_state', granted: !!granted, can_self_toggle: false, can_send_sas: false }), 'utf8'),
          );
        }
      }
    },
    pushControlHotkeyToViewers: (spec) => {
      for (const s of wsSessions) {
        if (s.pathname === '/ws/stream') {
          writeWsFrame(
            s.socket,
            0x1,
            Buffer.from(JSON.stringify({ type: 'annotation_state', enabled: true, can_annotate: true, control_toggle_hotkey: spec, strokes: [] }), 'utf8'),
          );
        }
      }
    },
    dropViewerSockets: () => {
      for (const s of Array.from(wsSessions)) {
        if (s.pathname === '/ws/stream') s.socket.destroy();
      }
    },
    close: () => {
      for (const s of Array.from(wsSessions)) s.stop();
      for (const s of openSockets) s.destroy();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}
