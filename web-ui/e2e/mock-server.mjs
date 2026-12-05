import crypto from 'node:crypto';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
      },
      last_capture_error: null,
    },
    settings: {
      allow_input: true,
      low_power: false,
      ipad_screen_mode: 'extend',
      max_extended_screens: 2,
      max_web_viewers: 4,
      max_in_flight: 4,
      auto_max_in_flight: true,
      client_cursor: false,
      web_screen_mode: 'follow_ipad',
      web_independent_screen: false,
      web_require_approval: true,
      p2p_relay_enabled: true,
      lock_action_ipad: 'pause',
      lock_action_web: 'pause',
      lock_delay_secs: 10,
      auto_lock_on_disconnect_secs: 0,
      port_idle_close_secs: 0,
      trust_ttl_hours: 72,
      trust_cleanup_mins: 120,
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
    screens: [
      { id: 'main', kind: 'main', name: '电脑主屏幕', width: 1440, height: 900, x: 0, y: 0, display_id: 1, is_main: true },
      { id: 'display:2', kind: 'display', name: '外接显示器 1', width: 2560, height: 1440, x: -2560, y: 0, display_id: 2, is_main: false },
    ],
    virtual_displays: [
      { id: 5, name: '隐藏屏A', width: 800, height: 600, display_id: 501 },
    ],
    windows: [
      { id: 777, app: 'Safari', title: 'Docs', width: 800, height: 600, on_screen: true },
      { id: 778, app: 'Notes', title: 'Memo', width: 420, height: 320, on_screen: true },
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
      duration_secs: 0,
      max_count: 100,
      stop_on_lock: true,
      stop_on_screen_gone: true,
      captured_count: 0,
      skipped_unchanged: 0,
      last_error: null,
      last_saved_path: null,
    },
    cli_config: {
      has_explicit_admin_token: false,
      web_bind: '127.0.0.1:8787',
      wifi_port: 5027,
      trust_ttl_hours: 72,
      trust_cleanup_mins: 120,
    },
    logs: [
      { ts: nowSec - 5, level: 'INFO', target: 'idis::web', message: 'Mock server ready' },
    ],
    yaml_text: 'allow_input: true\ntrust_ttl_hours: 72\n',
  };
}

export async function startMockAdminServer() {
  const state = createInitialMockState();
  const requests = [];
  let pollCount = 0;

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
    if (req.method === 'GET' && p === '/api/admin/state') {
      pollCount += 1;
      return sendJson(res, 200, state);
    }
    if (req.method === 'GET' && p === '/api/admin/windows') {
      return sendJson(res, 200, { supported: state.host.supports_window_capture, windows: state.windows });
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

    if (req.method === 'POST' && p === '/api/admin/qr') {
      const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="120" viewBox="0 0 10 10"><rect width="10" height="10" fill="#fff"/></svg>';
      return sendJson(res, 200, { ok: true, svg });
    }

    if (p === '/api/admin/login') {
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
      state.virtual_displays.push({
        id,
        name: body.name || `隐藏屏 ${id}`,
        width: body.width || 1280,
        height: body.height || 720,
        display_id: 500 + id,
      });
      return sendJson(res, 200, { ok: true, id });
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
  server.on('upgrade', (req, socket) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const key = req.headers['sec-websocket-key'];
    if (!key || (u.pathname !== '/ws/stream' && u.pathname !== '/api/admin/screens/ws')) {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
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
    socket.on('close', () => openSockets.delete(socket));
    socket.on('error', () => openSockets.delete(socket));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    state,
    requests,
    getPollCount: () => pollCount,
    close: () => {
      for (const s of openSockets) s.destroy();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}
