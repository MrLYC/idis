function quoteCliArg(val, isWin) {
  const str = String(val);
  if (/^[a-zA-Z0-9_./:@=+-]+$/.test(str)) return str;
  if (isWin) return `"${str.replace(/"/g, '\\"')}"`;
  return `'${str.replace(/'/g, `'\\''`)}'`;
}

function pushIfNotDefault(ctx, flag, val, defaultVal) {
  if (val !== undefined && (ctx.showAll || val !== defaultVal)) {
    ctx.pushFlag(flag, val);
  }
}

function pushTruthyIfNotDefault(ctx, flag, val, defaultVal) {
  if (val && (ctx.showAll || val !== defaultVal)) {
    ctx.pushFlag(flag, val);
  }
}

function pickSetting(sVal, cVal) {
  return sVal !== undefined ? sVal : cVal;
}

function appendTransportAndDisplayFlags(ctx) {
  const { c } = ctx;
  pushTruthyIfNotDefault(ctx, '--mode', c.mode, 'extend');
  if (c.wifi) ctx.pushFlag('--wifi');
  if (c.no_usb) ctx.pushFlag('--no-usb');
  if (c.wifi) {
    if (c.no_bonjour) ctx.pushFlag('--no-bonjour');
    pushTruthyIfNotDefault(ctx, '--bind-addr', c.bind_addr, '0.0.0.0');
    if (c.telemetry_port) ctx.pushFlag('--telemetry-port', c.telemetry_port);
    if (c.data_port) ctx.pushFlag('--data-port', c.data_port);
  }
  if (c.host_name) ctx.pushFlag('--host-name', c.host_name);
  if (c.display_id) ctx.pushFlag('--display-id', c.display_id);
}

function appendVideoFlags(ctx) {
  const { d, v } = ctx;
  if (v.width > 0 && v.height > 0) {
    ctx.pushFlag('--width', v.width);
    ctx.pushFlag('--height', v.height);
  }
  pushTruthyIfNotDefault(ctx, '--fps', v.fps, 30);
  pushTruthyIfNotDefault(ctx, '--bitrate-mbps', v.bitrate_mbps, 16);
  if (v.hidpi >= 2 || (ctx.showAll && v.hidpi)) ctx.pushFlag('--hidpi', v.hidpi >= 2 ? 2 : 1);
  if (v.integer_scale) ctx.pushFlag('--integer-scale');
  if (v.max_pixel_edge > 0) ctx.pushFlag('--max-pixel-edge', v.max_pixel_edge);
  const supportsLiveAbr = !(d.host && d.host.capabilities && d.host.capabilities.live_abr_quality === false);
  if (supportsLiveAbr) {
    if (v.adaptive_quality === false) {
      ctx.pushFlag('--no-adaptive-quality');
    } else {
      pushTruthyIfNotDefault(ctx, '--abr-sensitivity', v.abr_sensitivity, 'balanced');
    }
    if (v.half_fps_when_unfocused) ctx.pushFlag('--half-fps-unfocused');
  }
}

function appendInputAndSessionFlags(ctx) {
  const { c, s } = ctx;
  if (s.allow_input) ctx.pushFlag('--allow-input');
  if (s.client_cursor || c.client_cursor) ctx.pushFlag('--client-cursor');
  if (s.sidecar_touch === false || c.sidecar_touch === false) {
    ctx.pushFlag('--no-sidecar-touch');
  } else if (ctx.showAll) {
    ctx.pushFlag('--sidecar-touch');
  }
  pushIfNotDefault(ctx, '--max-extended-screens', s.max_extended_screens, 2);
  pushIfNotDefault(ctx, '--max-web-viewers', s.max_web_viewers, 0);
  if (s.auto_max_in_flight === false) {
    ctx.pushFlag('--max-in-flight', s.max_in_flight);
  } else if (ctx.showAll) {
    ctx.pushFlag('--max-in-flight', 'auto');
  }
}

function appendLockAndTimeoutFlags(ctx) {
  const { c, s } = ctx;
  if (s.lock_action_ipad && s.lock_action_web) {
    if (s.lock_action_ipad === s.lock_action_web) {
      if (ctx.showAll || s.lock_action_ipad !== 'pause') {
        ctx.pushFlag('--on-lock', s.lock_action_ipad);
      }
    } else {
      ctx.pushFlag('--on-lock-ipad', s.lock_action_ipad);
      ctx.pushFlag('--on-lock-web', s.lock_action_web);
    }
  }
  const anyLockAction =
    (s.lock_action_ipad && s.lock_action_ipad !== 'keep') ||
    (s.lock_action_web && s.lock_action_web !== 'keep');
  if (anyLockAction) {
    pushIfNotDefault(ctx, '--on-lock-delay-secs', s.lock_delay_secs, 10);
  }
  pushIfNotDefault(ctx, '--auto-lock-on-disconnect-secs', s.auto_lock_on_disconnect_secs, 0);
  pushIfNotDefault(ctx, '--ping-timeout-secs', c.ping_timeout_secs, 20);
  pushIfNotDefault(ctx, '--idle-exit-secs', c.idle_exit_secs, 300);
  pushIfNotDefault(ctx, '--port-idle-close-secs', pickSetting(s.port_idle_close_secs, c.port_idle_close_secs), 300);
  const dpMin = pickSetting(s.dynamic_port_min, c.dynamic_port_min) ?? 53434;
  const dpMax = pickSetting(s.dynamic_port_max, c.dynamic_port_max) ?? 59898;
  if (dpMin !== 53434 || dpMax !== 59898) {
    ctx.pushFlag('--dynamic-port-range', `${dpMin}-${dpMax}`);
  }
  pushIfNotDefault(ctx, '--wifi-send-timeout-secs', pickSetting(s.wifi_send_timeout_secs, c.wifi_send_timeout_secs), 8);
}

function appendSecurityAndAccessFlags(ctx) {
  const { c, s } = ctx;
  if (c.require_usb_confirm) ctx.pushFlag('--require-usb-confirm');
  if (s.low_power || c.low_power) ctx.pushFlag('--low-power');
  if (c.auto_accept) ctx.pushFlag('--auto-accept');
  if (c.no_confirm) ctx.pushFlag('--no-confirm');
  for (const ip of c.allow_ips || []) ctx.pushFlag('--allow-ip', ip);
  for (const fp of c.allow_fingerprints || []) ctx.pushFlag('--allow-fingerprint', fp);
}

function appendWebServerFlags(ctx) {
  const { c, s } = ctx;
  ctx.pushFlag('--web');
  pushTruthyIfNotDefault(ctx, '--web-bind', c.web_bind, '127.0.0.1:8787');
  if (ctx.includeToken && s.view_token_enabled && s.view_token) {
    ctx.pushFlag('--web-view-token', s.view_token);
  }
  if (s.web_screen_mode === 'main') {
    ctx.pushFlag('--web-screen-mode', 'main');
  } else if (s.web_screen_mode === 'independent' || s.web_independent_screen) {
    ctx.pushFlag('--web-screen-mode', 'independent');
  }
  if (s.web_require_approval) ctx.pushFlag('--web-require-approval');
  if (s.web_client_cursor === false || c.no_web_client_cursor) {
    ctx.pushFlag('--no-web-client-cursor');
  } else if (ctx.showAll && (s.web_client_cursor !== false || c.web_client_cursor)) {
    ctx.pushFlag('--web-client-cursor');
  }
  pushIfNotDefault(ctx, '--trust-ttl-hours', pickSetting(s.trust_ttl_hours, c.trust_ttl_hours), 72);
  pushIfNotDefault(ctx, '--trust-cleanup-mins', pickSetting(s.trust_cleanup_mins, c.trust_cleanup_mins), 120);
  pushIfNotDefault(ctx, '--admin-cookie-ttl-hours', pickSetting(s.admin_cookie_ttl_hours, c.admin_cookie_ttl_hours), 720);
  if (s.tls_allow_http || c.tls_allow_http) ctx.pushFlag('--tls-allow-http');
}

function appendWebVideoAndMiscFlags(ctx) {
  const { c, s } = ctx;
  pushIfNotDefault(ctx, '--web-width', c.web_width, 1280);
  pushIfNotDefault(ctx, '--web-height', c.web_height, 720);
  pushTruthyIfNotDefault(ctx, '--web-fps', c.web_fps, 30);
  pushTruthyIfNotDefault(ctx, '--web-bitrate-mbps', c.web_bitrate_mbps, 16);
  if ((c.web_hidpi ?? 0) >= 2 || (ctx.showAll && c.web_hidpi)) {
    ctx.pushFlag('--web-hidpi', (c.web_hidpi ?? 1) >= 2 ? 2 : 1);
  }
  if ((c.web_max_pixel_edge ?? 0) > 0) ctx.pushFlag('--web-max-pixel-edge', c.web_max_pixel_edge);

  const effFfmpeg = s.ffmpeg_path && s.ffmpeg_path !== 'ffmpeg' ? s.ffmpeg_path : c.ffmpeg_path;
  pushTruthyIfNotDefault(ctx, '--ffmpeg-path', effFfmpeg, 'ffmpeg');
  if (s.screenshot_dir) ctx.pushFlag('--screenshot-dir', s.screenshot_dir);
  if (c.use_system_proxy) ctx.pushFlag('--use-system-proxy');
  if (c.all_intra) ctx.pushFlag('--all-intra');
  if (c.qr) ctx.pushFlag('--qr');
  if (c.debug) ctx.pushFlag('--debug');
}

export function buildCliCommand(d, opts = {}) {
  const isWin = !!(d.host && d.host.os === 'windows');
  const parts = [isWin ? 'idis.exe' : 'idis'];
  const ctx = {
    d,
    c: d.cli_config || {},
    s: d.settings || {},
    v: d.video || {},
    includeToken: !!opts.includeToken,
    showAll: !!opts.showAll,
    pushFlag(flag, val) {
      if (val === undefined) parts.push(flag);
      else parts.push(`${flag} ${quoteCliArg(val, isWin)}`);
    },
  };

  appendTransportAndDisplayFlags(ctx);
  appendVideoFlags(ctx);
  appendInputAndSessionFlags(ctx);
  appendLockAndTimeoutFlags(ctx);
  appendSecurityAndAccessFlags(ctx);
  appendWebServerFlags(ctx);
  appendWebVideoAndMiscFlags(ctx);

  const multiline = !!opts.multiline;
  return multiline ? parts.join(isWin ? ' `\n  ' : ' \\\n  ') : parts.join(' ');
}
