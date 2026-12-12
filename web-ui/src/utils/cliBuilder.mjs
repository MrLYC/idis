export function buildCliCommand(d, opts = {}) {
  const includeToken = !!opts.includeToken;
  const showAll = !!opts.showAll;
  const multiline = !!opts.multiline;
  const c = d.cli_config || {};
  const s = d.settings || {};
  const v = d.video || {};
  const isWin = d.host && d.host.os === 'windows';
  const bin = isWin ? 'idis.exe' : 'idis';

  const quote = (val) => {
    const str = String(val);
    if (/^[a-zA-Z0-9_./:@=+-]+$/.test(str)) return str;
    if (isWin) return `"${str.replace(/"/g, '\\"')}"`;
    return `'${str.replace(/'/g, `'\\''`)}'`;
  };

  const parts = [bin];
  const pushFlag = (flag, val) => {
    if (val === undefined) parts.push(flag);
    else parts.push(`${flag} ${quote(val)}`);
  };

  if (c.mode && (showAll || c.mode !== 'extend')) pushFlag('--mode', c.mode);
  if (c.wifi) pushFlag('--wifi');
  if (c.no_usb) pushFlag('--no-usb');
  if (c.wifi && c.no_bonjour) pushFlag('--no-bonjour');
  if (c.wifi && c.bind_addr && (showAll || c.bind_addr !== '0.0.0.0')) pushFlag('--bind-addr', c.bind_addr);
  if (c.wifi && c.telemetry_port) pushFlag('--telemetry-port', c.telemetry_port);
  if (c.wifi && c.data_port) pushFlag('--data-port', c.data_port);
  if (c.host_name) pushFlag('--host-name', c.host_name);
  if (c.display_id) pushFlag('--display-id', c.display_id);

  if (v.width > 0 && v.height > 0) {
    pushFlag('--width', v.width);
    pushFlag('--height', v.height);
  }
  if (v.fps && (showAll || v.fps !== 30)) pushFlag('--fps', v.fps);
  if (v.bitrate_mbps && (showAll || v.bitrate_mbps !== 16)) pushFlag('--bitrate-mbps', v.bitrate_mbps);
  if (v.hidpi >= 2 || (showAll && v.hidpi)) pushFlag('--hidpi', v.hidpi >= 2 ? 2 : 1);
  if (v.integer_scale) pushFlag('--integer-scale');
  if (v.max_pixel_edge > 0) pushFlag('--max-pixel-edge', v.max_pixel_edge);
  const supportsLiveAbr = !(d.host && d.host.capabilities && d.host.capabilities.live_abr_quality === false);
  if (supportsLiveAbr) {
    if (v.adaptive_quality === false) {
      pushFlag('--no-adaptive-quality');
    } else if (v.abr_sensitivity && (showAll || v.abr_sensitivity !== 'balanced')) {
      pushFlag('--abr-sensitivity', v.abr_sensitivity);
    }
    if (v.half_fps_when_unfocused) pushFlag('--half-fps-unfocused');
  }

  if (s.allow_input) pushFlag('--allow-input');
  if (s.client_cursor || c.client_cursor) pushFlag('--client-cursor');
  if (s.sidecar_touch === false || c.sidecar_touch === false) {
    pushFlag('--no-sidecar-touch');
  } else if (showAll) {
    pushFlag('--sidecar-touch');
  }
  if (s.max_extended_screens !== undefined && (showAll || s.max_extended_screens !== 2)) {
    pushFlag('--max-extended-screens', s.max_extended_screens);
  }
  if (s.max_web_viewers !== undefined && (showAll || s.max_web_viewers !== 0)) {
    pushFlag('--max-web-viewers', s.max_web_viewers);
  }
  if (s.auto_max_in_flight === false) {
    pushFlag('--max-in-flight', s.max_in_flight);
  } else if (showAll) {
    pushFlag('--max-in-flight', 'auto');
  }
  if (s.lock_action_ipad && s.lock_action_web) {
    if (s.lock_action_ipad === s.lock_action_web) {
      if (showAll || s.lock_action_ipad !== 'pause') {
        pushFlag('--on-lock', s.lock_action_ipad);
      }
    } else {
      pushFlag('--on-lock-ipad', s.lock_action_ipad);
      pushFlag('--on-lock-web', s.lock_action_web);
    }
  }
  const anyLockAction =
    (s.lock_action_ipad && s.lock_action_ipad !== 'keep') ||
    (s.lock_action_web && s.lock_action_web !== 'keep');
  if (anyLockAction && s.lock_delay_secs !== undefined && (showAll || s.lock_delay_secs !== 10)) {
    pushFlag('--on-lock-delay-secs', s.lock_delay_secs);
  }
  if (s.auto_lock_on_disconnect_secs !== undefined && (showAll || s.auto_lock_on_disconnect_secs !== 0)) {
    pushFlag('--auto-lock-on-disconnect-secs', s.auto_lock_on_disconnect_secs);
  }
  if (c.ping_timeout_secs !== undefined && (showAll || c.ping_timeout_secs !== 20)) {
    pushFlag('--ping-timeout-secs', c.ping_timeout_secs);
  }
  if (c.idle_exit_secs !== undefined && (showAll || c.idle_exit_secs !== 300)) {
    pushFlag('--idle-exit-secs', c.idle_exit_secs);
  }
  const portIdleSecs = s.port_idle_close_secs !== undefined ? s.port_idle_close_secs : c.port_idle_close_secs;
  if (portIdleSecs !== undefined && (showAll || portIdleSecs !== 300)) {
    pushFlag('--port-idle-close-secs', portIdleSecs);
  }
  const wifiSendTimeoutSecs =
    s.wifi_send_timeout_secs !== undefined ? s.wifi_send_timeout_secs : c.wifi_send_timeout_secs;
  if (wifiSendTimeoutSecs !== undefined && (showAll || wifiSendTimeoutSecs !== 8)) {
    pushFlag('--wifi-send-timeout-secs', wifiSendTimeoutSecs);
  }
  if (c.require_usb_confirm) pushFlag('--require-usb-confirm');
  if (s.low_power || c.low_power) pushFlag('--low-power');
  if (c.auto_accept) pushFlag('--auto-accept');
  if (c.no_confirm) pushFlag('--no-confirm');
  for (const ip of c.allow_ips || []) pushFlag('--allow-ip', ip);
  for (const fp of c.allow_fingerprints || []) pushFlag('--allow-fingerprint', fp);

  pushFlag('--web');
  if (c.web_bind && (showAll || c.web_bind !== '127.0.0.1:8787')) {
    pushFlag('--web-bind', c.web_bind);
  }
  if (includeToken && s.view_token_enabled && s.view_token) {
    pushFlag('--web-view-token', s.view_token);
  }
  if (s.web_screen_mode === 'main') {
    pushFlag('--web-screen-mode', 'main');
  } else if (s.web_screen_mode === 'independent' || s.web_independent_screen) {
    pushFlag('--web-screen-mode', 'independent');
  }
  if (s.web_require_approval) pushFlag('--web-require-approval');
  if (s.web_client_cursor || c.web_client_cursor) pushFlag('--web-client-cursor');
  const tTtl = s.trust_ttl_hours !== undefined ? s.trust_ttl_hours : c.trust_ttl_hours;
  if (tTtl !== undefined && (showAll || tTtl !== 72)) pushFlag('--trust-ttl-hours', tTtl);
  const tClean = s.trust_cleanup_mins !== undefined ? s.trust_cleanup_mins : c.trust_cleanup_mins;
  if (tClean !== undefined && (showAll || tClean !== 120)) pushFlag('--trust-cleanup-mins', tClean);
  const adminCookieTtl = s.admin_cookie_ttl_hours !== undefined ? s.admin_cookie_ttl_hours : c.admin_cookie_ttl_hours;
  if (adminCookieTtl !== undefined && (showAll || adminCookieTtl !== 720)) {
    pushFlag('--admin-cookie-ttl-hours', adminCookieTtl);
  }
  if (s.tls_allow_http || c.tls_allow_http) pushFlag('--tls-allow-http');
  if (c.web_width !== undefined && (showAll || c.web_width !== 1280)) pushFlag('--web-width', c.web_width);
  if (c.web_height !== undefined && (showAll || c.web_height !== 720)) pushFlag('--web-height', c.web_height);
  if (c.web_fps && (showAll || c.web_fps !== 30)) pushFlag('--web-fps', c.web_fps);
  if (c.web_bitrate_mbps && (showAll || c.web_bitrate_mbps !== 16)) pushFlag('--web-bitrate-mbps', c.web_bitrate_mbps);
  if ((c.web_hidpi ?? 0) >= 2 || (showAll && c.web_hidpi)) pushFlag('--web-hidpi', (c.web_hidpi ?? 1) >= 2 ? 2 : 1);
  if ((c.web_max_pixel_edge ?? 0) > 0) pushFlag('--web-max-pixel-edge', c.web_max_pixel_edge);

  const effFfmpeg = s.ffmpeg_path && s.ffmpeg_path !== 'ffmpeg' ? s.ffmpeg_path : c.ffmpeg_path;
  if (effFfmpeg && (showAll || effFfmpeg !== 'ffmpeg')) pushFlag('--ffmpeg-path', effFfmpeg);
  if (s.screenshot_dir) pushFlag('--screenshot-dir', s.screenshot_dir);
  if (c.use_system_proxy) pushFlag('--use-system-proxy');
  if (c.all_intra) pushFlag('--all-intra');
  if (c.qr) pushFlag('--qr');
  if (c.debug) pushFlag('--debug');

  return multiline ? parts.join(isWin ? ' `\n  ' : ' \\\n  ') : parts.join(' ');
}
