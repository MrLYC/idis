import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type {
  AdminSettings,
  AdminState,
  HostCapabilities,
  HostHudConfig,
  HostPowerStatusSnapshot,
  LockAction,
  LowPowerConfig,
  PowerPolicyConfig,
} from '../types';
import { fmtIdleCountdown } from '../utils/format';

interface GlobalConfigCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

interface GlobalConfigDraft {
  portIdleSecs: string;
  dynamicPortMin: string;
  dynamicPortMax: string;
  wifiSendTimeoutSecs: string;
  adminCookieTtlHours: string;
  authFailCooldownSecs: string;
  authFailMaxAttempts: string;
  maxExt: string;
  ffmpegPath: string;
  shotDir: string;
  lockDelay: string;
  autoLock: string;
  pollMain: string;
  pollCursor: string;
  pollUsb: string;
  pollAdmin: string;
  hostHudShowOsd: boolean;
  hostHudShowShareBadge: boolean;
  hostHudShowClickRipples: boolean;
}

interface ParsedGlobalConfigValues {
  portIdle: number;
  dynamicPortMin: number;
  dynamicPortMax: number;
  wifiSendTimeout: number;
  adminCookieTtl: number;
  authFailCooldown: number;
  authFailMaxAttempts: number;
  maxExt: number;
  lockDelay: number;
  autoLock: number;
  main: number;
  cursor: number;
  usb: number;
  admin: number;
}

interface LowPowerDraft {
  pauseWebSharing: boolean;
  disableP2p: boolean;
  pauseAutoScreenshot: boolean;
  trustedDevicesOnly: boolean;
  allowDisplaySleep: boolean;
  hardwarePowerEfficiency: boolean;
  idleCursorBackoff: boolean;
  applyLowPowerPolling: boolean;
  overrideVideo: boolean;
  fps: string;
  bitrateMbps: string;
  hidpi: string;
  maxPixelEdge: string;
  pollMain: string;
  pollCursor: string;
  pollUsb: string;
  pollAdmin: string;
}

const IDLE_PRESETS = [
  { value: 0, label: '关闭' },
  { value: 300, label: '5 分钟' },
  { value: 900, label: '15 分钟' },
  { value: 1800, label: '30 分钟' },
  { value: 3600, label: '1 小时' },
];

const WIFI_SEND_TIMEOUT_PRESETS = [
  { value: 5, label: '5 秒' },
  { value: 8, label: '8 秒', okStyle: true },
  { value: 12, label: '12 秒' },
  { value: 15, label: '15 秒' },
  { value: 20, label: '20 秒' },
];

const ADMIN_COOKIE_TTL_PRESETS = [
  { value: 12, label: '12 小时' },
  { value: 168, label: '7 天' },
  { value: 720, label: '30 天', okStyle: true },
  { value: 2160, label: '90 天' },
  { value: 8760, label: '1 年' },
];

const AUTH_FAIL_COOLDOWN_PRESETS = [
  { value: 30, label: '30 秒' },
  { value: 60, label: '60 秒', okStyle: true },
  { value: 120, label: '2 分钟' },
  { value: 300, label: '5 分钟' },
];

const AUTH_FAIL_MAX_ATTEMPTS_PRESETS = [
  { value: 5, label: '5 次' },
  { value: 8, label: '8 次', okStyle: true },
  { value: 10, label: '10 次' },
  { value: 20, label: '20 次' },
];

const POLLING_PRESETS = [
  { key: 'responsive', label: '极速响应', main: 100, cursor: 8, usb: 500, admin: 1000 },
  { key: 'balanced', label: '默认均衡', main: 250, cursor: 8, usb: 1000, admin: 2000 },
  { key: 'eco', label: '省电低频', main: 500, cursor: 50, usb: 3000, admin: 5000 },
] as const;

const DEFAULT_LOW_POWER_POLICY: LowPowerConfig = {
  pause_web_sharing: true,
  disable_p2p: true,
  pause_auto_screenshot: true,
  trusted_devices_only: true,
  allow_display_sleep: true,
  hardware_power_efficiency: true,
  idle_cursor_backoff: true,
  apply_low_power_polling: true,
  override_video: true,
  fps: 15,
  bitrate_mbps: 4,
  hidpi: 1,
  max_pixel_edge: 1920,
  polling: { main_loop_ms: 500, cursor_poll_ms: 50, usb_retry_ms: 3000, admin_poll_ms: 5000 },
};

const DEFAULT_DYNAMIC_PORT_MIN = 53434;
const DEFAULT_DYNAMIC_PORT_MAX = 59898;

function findActiveNumericChip(raw: string, presets: { value: number }[]): number {
  const parsed = Number(raw);
  return Number.isInteger(parsed) && presets.some((pr) => pr.value === parsed) ? parsed : -1;
}

function buildGlobalServerDraft(state: AdminState): GlobalConfigDraft {
  const s = state.settings;
  const c = state.connection || {};
  const p = state.polling || s.polling || { main_loop_ms: 250, cursor_poll_ms: 8, usb_retry_ms: 1000, admin_poll_ms: 2000 };
  const hud = s.host_hud;
  return {
    portIdleSecs: String(s.port_idle_close_secs ?? c.port_idle_close_secs ?? 0),
    dynamicPortMin: String(s.dynamic_port_min ?? DEFAULT_DYNAMIC_PORT_MIN),
    dynamicPortMax: String(s.dynamic_port_max ?? DEFAULT_DYNAMIC_PORT_MAX),
    wifiSendTimeoutSecs: String(s.wifi_send_timeout_secs ?? 8),
    adminCookieTtlHours: String(s.admin_cookie_ttl_hours ?? 720),
    authFailCooldownSecs: String(s.auth_fail_cooldown_secs ?? 60),
    authFailMaxAttempts: String(s.auth_fail_max_attempts ?? 8),
    maxExt: String(s.max_extended_screens ?? 2),
    ffmpegPath: s.ffmpeg_path || '',
    shotDir: s.screenshot_dir || '',
    lockDelay: String(s.lock_delay_secs ?? 10),
    autoLock: String(s.auto_lock_on_disconnect_secs ?? 0),
    pollMain: String(p.main_loop_ms ?? 250),
    pollCursor: String(p.cursor_poll_ms ?? 8),
    pollUsb: String(p.usb_retry_ms ?? 1000),
    pollAdmin: String(p.admin_poll_ms ?? 2000),
    hostHudShowOsd: hud?.show_osd ?? true,
    hostHudShowShareBadge: hud?.show_share_badge ?? true,
    hostHudShowClickRipples: hud?.show_click_ripples ?? true,
  };
}

function resolveLowPowerConfig(lp: LowPowerConfig | undefined): LowPowerConfig {
  const def = DEFAULT_LOW_POWER_POLICY;
  return {
    pause_web_sharing: lp?.pause_web_sharing ?? def.pause_web_sharing,
    disable_p2p: lp?.disable_p2p ?? def.disable_p2p,
    pause_auto_screenshot: lp?.pause_auto_screenshot ?? def.pause_auto_screenshot,
    trusted_devices_only: lp?.trusted_devices_only ?? def.trusted_devices_only,
    allow_display_sleep: lp?.allow_display_sleep ?? def.allow_display_sleep,
    hardware_power_efficiency: lp?.hardware_power_efficiency ?? def.hardware_power_efficiency,
    idle_cursor_backoff: lp?.idle_cursor_backoff ?? def.idle_cursor_backoff,
    apply_low_power_polling: lp?.apply_low_power_polling ?? def.apply_low_power_polling,
    override_video: lp?.override_video ?? def.override_video,
    fps: lp?.fps ?? def.fps,
    bitrate_mbps: lp?.bitrate_mbps ?? def.bitrate_mbps,
    hidpi: lp?.hidpi ?? def.hidpi,
    max_pixel_edge: lp?.max_pixel_edge ?? def.max_pixel_edge,
    polling: {
      main_loop_ms: lp?.polling?.main_loop_ms ?? def.polling.main_loop_ms,
      cursor_poll_ms: lp?.polling?.cursor_poll_ms ?? def.polling.cursor_poll_ms,
      usb_retry_ms: lp?.polling?.usb_retry_ms ?? def.polling.usb_retry_ms,
      admin_poll_ms: lp?.polling?.admin_poll_ms ?? def.polling.admin_poll_ms,
    },
  };
}

function lowPowerConfigToDraft(cfg: LowPowerConfig): LowPowerDraft {
  return {
    pauseWebSharing: cfg.pause_web_sharing,
    disableP2p: cfg.disable_p2p,
    pauseAutoScreenshot: cfg.pause_auto_screenshot,
    trustedDevicesOnly: cfg.trusted_devices_only,
    allowDisplaySleep: cfg.allow_display_sleep,
    hardwarePowerEfficiency: cfg.hardware_power_efficiency,
    idleCursorBackoff: cfg.idle_cursor_backoff,
    applyLowPowerPolling: cfg.apply_low_power_polling,
    overrideVideo: cfg.override_video,
    fps: String(cfg.fps),
    bitrateMbps: String(cfg.bitrate_mbps),
    hidpi: String(cfg.hidpi),
    maxPixelEdge: String(cfg.max_pixel_edge),
    pollMain: String(cfg.polling.main_loop_ms),
    pollCursor: String(cfg.polling.cursor_poll_ms),
    pollUsb: String(cfg.polling.usb_retry_ms),
    pollAdmin: String(cfg.polling.admin_poll_ms),
  };
}

function validateAndBuildLowPowerConfig(
  lpDraft: LowPowerDraft,
): { ok: true; config: LowPowerConfig } | { ok: false; error: string } {
  const fps = Number(lpDraft.fps);
  const br = Number(lpDraft.bitrateMbps);
  const hidpi = Number(lpDraft.hidpi);
  const edge = Number(lpDraft.maxPixelEdge);
  const pm = Number(lpDraft.pollMain);
  const pc = Number(lpDraft.pollCursor);
  const pu = Number(lpDraft.pollUsb);
  const pa = Number(lpDraft.pollAdmin);
  if (!Number.isFinite(fps) || fps < 5 || fps > 60) {
    return { ok: false, error: '省电帧率需在 5 ~ 60 之间' };
  }
  if (!Number.isFinite(br) || br < 2 || br > 30) {
    return { ok: false, error: '省电码率需在 2 ~ 30 Mbps 之间' };
  }
  if (!Number.isFinite(edge) || (edge !== 0 && (edge < 640 || edge > 3840))) {
    return { ok: false, error: '省电长边像素上限需为 0（不限）或 640 ~ 3840' };
  }
  if (
    !Number.isFinite(pm) || pm < 100 || pm > 5000 ||
    !Number.isFinite(pc) || pc < 8 || pc > 200 ||
    !Number.isFinite(pu) || pu < 250 || pu > 30000 ||
    !Number.isFinite(pa) || pa < 500 || pa > 30000
  ) {
    return { ok: false, error: '省电轮询间隔超出允许范围' };
  }
  return {
    ok: true,
    config: {
      pause_web_sharing: lpDraft.pauseWebSharing,
      disable_p2p: lpDraft.disableP2p,
      pause_auto_screenshot: lpDraft.pauseAutoScreenshot,
      trusted_devices_only: lpDraft.trustedDevicesOnly,
      allow_display_sleep: lpDraft.allowDisplaySleep,
      hardware_power_efficiency: lpDraft.hardwarePowerEfficiency,
      idle_cursor_backoff: lpDraft.idleCursorBackoff,
      apply_low_power_polling: lpDraft.applyLowPowerPolling,
      override_video: lpDraft.overrideVideo,
      fps: Math.round(fps),
      bitrate_mbps: Math.round(br),
      hidpi: hidpi >= 2 ? 2 : 1,
      max_pixel_edge: edge === 0 ? 0 : Math.round(edge) & ~1,
      polling: {
        main_loop_ms: Math.round(pm),
        cursor_poll_ms: Math.round(pc),
        usb_retry_ms: Math.round(pu),
        admin_poll_ms: Math.round(pa),
      },
    },
  };
}

function validateIntRange(val: number, min: number, max: number): boolean {
  return Number.isInteger(val) && val >= min && val <= max;
}

function validateGlobalPolling(main: number, cursor: number, usb: number, admin: number): boolean {
  return (
    validateIntRange(main, 100, 5000) &&
    validateIntRange(cursor, 8, 200) &&
    validateIntRange(usb, 250, 30000) &&
    validateIntRange(admin, 500, 30000)
  );
}

function validateDynamicPortBounds(minPort: number, maxPort: number): string | null {
  if (!validateIntRange(minPort, 1024, 65535) || !validateIntRange(maxPort, 1024, 65535)) {
    return '随机端口范围需在 1024 ~ 65535 之间';
  }
  if (maxPort < minPort || maxPort - minPort + 1 < 3) {
    return '随机端口范围至少需要包含 3 个端口（起始值 ≤ 结束值 - 2）';
  }
  return null;
}

function validateGlobalConfigDraft(
  draft: GlobalConfigDraft,
): { ok: true; values: ParsedGlobalConfigValues } | { ok: false; error: string } {
  const portIdle = Number(draft.portIdleSecs);
  const dynamicPortMin = Number(draft.dynamicPortMin);
  const dynamicPortMax = Number(draft.dynamicPortMax);
  const wifiSendTimeout = Number(draft.wifiSendTimeoutSecs);
  const adminCookieTtl = Number(draft.adminCookieTtlHours);
  const authFailCooldown = Number(draft.authFailCooldownSecs);
  const authFailMaxAttempts = Number(draft.authFailMaxAttempts);
  const maxExt = Number(draft.maxExt);
  const lockDelay = Number(draft.lockDelay);
  const autoLock = Number(draft.autoLock);
  const main = Number(draft.pollMain);
  const cursor = Number(draft.pollCursor);
  const usb = Number(draft.pollUsb);
  const admin = Number(draft.pollAdmin);

  if (!validateIntRange(portIdle, 0, 86400)) {
    return { ok: false, error: '端口空闲自动关闭需在 0 ~ 86400 秒之间' };
  }
  const portRangeErr = validateDynamicPortBounds(dynamicPortMin, dynamicPortMax);
  if (portRangeErr) {
    return { ok: false, error: portRangeErr };
  }
  if (!validateIntRange(wifiSendTimeout, 3, 30)) {
    return { ok: false, error: 'Wi-Fi 写超时断连容忍需在 3 ~ 30 秒之间' };
  }
  if (!validateIntRange(adminCookieTtl, 1, 8760)) {
    return { ok: false, error: '管理员登录有效期需在 1 ~ 8760 小时（1 小时 ~ 1 年）之间' };
  }
  if (!validateIntRange(authFailCooldown, 1, 3600)) {
    return { ok: false, error: '口令错误冷却时间需在 1 ~ 3600 秒之间' };
  }
  if (!validateIntRange(authFailMaxAttempts, 1, 100)) {
    return { ok: false, error: '口令错误上限需在 1 ~ 100 次之间' };
  }
  if (!validateIntRange(maxExt, 0, 32)) {
    return { ok: false, error: '扩展屏上限需在 0 ~ 32 之间' };
  }
  if (!validateIntRange(lockDelay, 0, 3600)) {
    return { ok: false, error: '锁屏延迟执行需在 0 ~ 3600 秒之间' };
  }
  if (!validateIntRange(autoLock, 0, 3600)) {
    return { ok: false, error: '退出自动锁屏需在 0 ~ 3600 秒之间' };
  }
  if (!validateGlobalPolling(main, cursor, usb, admin)) {
    return { ok: false, error: '轮询参数超出允许范围' };
  }
  return {
    ok: true,
    values: {
      portIdle,
      dynamicPortMin,
      dynamicPortMax,
      wifiSendTimeout,
      adminCookieTtl,
      authFailCooldown,
      authFailMaxAttempts,
      maxExt,
      lockDelay,
      autoLock,
      main,
      cursor,
      usb,
      admin,
    },
  };
}

function buildHostHudPatch(
  draft: GlobalConfigDraft,
  serverDraft: GlobalConfigDraft,
): HostHudConfig | null {
  const changed =
    draft.hostHudShowOsd !== serverDraft.hostHudShowOsd ||
    draft.hostHudShowShareBadge !== serverDraft.hostHudShowShareBadge ||
    draft.hostHudShowClickRipples !== serverDraft.hostHudShowClickRipples;
  if (!changed) return null;
  return {
    show_osd: draft.hostHudShowOsd,
    show_share_badge: draft.hostHudShowShareBadge,
    show_click_ripples: draft.hostHudShowClickRipples,
  };
}

function buildGlobalConfigPayload(
  draft: GlobalConfigDraft,
  serverDraft: GlobalConfigDraft,
  v: ParsedGlobalConfigValues,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  if (v.portIdle !== Number(serverDraft.portIdleSecs)) payload.port_idle_close_secs = v.portIdle;
  if (
    v.dynamicPortMin !== Number(serverDraft.dynamicPortMin) ||
    v.dynamicPortMax !== Number(serverDraft.dynamicPortMax)
  ) {
    payload.dynamic_port_min = v.dynamicPortMin;
    payload.dynamic_port_max = v.dynamicPortMax;
  }
  if (v.wifiSendTimeout !== Number(serverDraft.wifiSendTimeoutSecs)) {
    payload.wifi_send_timeout_secs = v.wifiSendTimeout;
  }
  if (v.adminCookieTtl !== Number(serverDraft.adminCookieTtlHours)) {
    payload.admin_cookie_ttl_hours = v.adminCookieTtl;
  }
  if (v.authFailCooldown !== Number(serverDraft.authFailCooldownSecs)) {
    payload.auth_fail_cooldown_secs = v.authFailCooldown;
  }
  if (v.authFailMaxAttempts !== Number(serverDraft.authFailMaxAttempts)) {
    payload.auth_fail_max_attempts = v.authFailMaxAttempts;
  }
  if (v.maxExt !== Number(serverDraft.maxExt)) payload.max_extended_screens = v.maxExt;
  if (draft.ffmpegPath.trim() !== serverDraft.ffmpegPath.trim()) payload.ffmpeg_path = draft.ffmpegPath.trim();
  if (draft.shotDir.trim() !== serverDraft.shotDir.trim()) payload.screenshot_dir = draft.shotDir.trim();
  if (v.lockDelay !== Number(serverDraft.lockDelay)) payload.lock_delay_secs = v.lockDelay;
  if (v.autoLock !== Number(serverDraft.autoLock)) payload.auto_lock_on_disconnect_secs = v.autoLock;
  if (
    v.main !== Number(serverDraft.pollMain) ||
    v.cursor !== Number(serverDraft.pollCursor) ||
    v.usb !== Number(serverDraft.pollUsb) ||
    v.admin !== Number(serverDraft.pollAdmin)
  ) {
    payload.main_loop_ms = v.main;
    payload.cursor_poll_ms = v.cursor;
    payload.usb_retry_ms = v.usb;
    payload.admin_poll_ms = v.admin;
  }
  const hudPatch = buildHostHudPatch(draft, serverDraft);
  if (hudPatch) payload.host_hud = hudPatch;
  return payload;
}

function getInputDiagHint(caps: HostCapabilities, s: AdminSettings): string {
  // macOS missing Accessibility permission is already shown in the global top banner.
  if (caps.input_injection === false) {
    return '当前主机平台暂不支持远程键鼠输入注入（仅支持观看）。';
  }
  if (
    !(caps.accessibility_permission_required && !caps.accessibility_granted) &&
    s.input_stats &&
    (s.input_stats.dropped_no_permission || 0) > 0
  ) {
    return `已丢弃 ${s.input_stats.dropped_no_permission} 次无权限输入事件，请检查系统辅助功能授权。`;
  }
  return '';
}

function getPowerSourceBadgeInfo(powerStatus: HostPowerStatusSnapshot): { cls: string; text: string } {
  const pct = typeof powerStatus.battery_percent === 'number' ? powerStatus.battery_percent : null;
  if (!powerStatus.supported) {
    return { cls: 'info', text: '暂不支持电源检测' };
  }
  if (powerStatus.source === 'battery') {
    return { cls: 'warn', text: `电池供电${pct !== null ? ` · ${pct}%` : ''}` };
  }
  if (!powerStatus.has_battery) {
    return { cls: 'info', text: '外接电源（无电池）' };
  }
  if (powerStatus.is_charging) {
    return { cls: 'ok', text: `外接电源 · 充电中${pct !== null ? ` ${pct}%` : ''}` };
  }
  return { cls: 'ok', text: `外接电源${pct !== null ? ` · ${pct}%` : ''}` };
}

function formatPollPresetLabel(activePollPreset: string | undefined): string {
  if (activePollPreset === 'responsive') return '极速响应';
  if (activePollPreset === 'eco') return '省电低频';
  if (activePollPreset === 'balanced') return '默认均衡';
  return '自定义轮询';
}

interface ConnectionSecurityGroupProps {
  state: AdminState;
  draft: GlobalConfigDraft;
  patchDraft: (partial: Partial<GlobalConfigDraft>) => void;
  onSave: () => void;
  onRefresh: () => Promise<void>;
}

function ConnectionSecurityGroup({
  state,
  draft,
  patchDraft,
  onSave,
  onRefresh,
}: ConnectionSecurityGroupProps) {
  const showToast = useToast();
  const s = state.settings;
  const c = state.connection || {};
  const activeCookieTtlChip = findActiveNumericChip(draft.adminCookieTtlHours, ADMIN_COOKIE_TTL_PRESETS);
  const activeAuthFailCooldownChip = findActiveNumericChip(draft.authFailCooldownSecs, AUTH_FAIL_COOLDOWN_PRESETS);
  const activeAuthFailMaxChip = findActiveNumericChip(draft.authFailMaxAttempts, AUTH_FAIL_MAX_ATTEMPTS_PRESETS);
  const activeIdleChip = findActiveNumericChip(draft.portIdleSecs, IDLE_PRESETS);
  const activeWifiTimeoutChip = findActiveNumericChip(draft.wifiSendTimeoutSecs, WIFI_SEND_TIMEOUT_PRESETS);

  const toggleTlsAllowHttp = async () => {
    const next = !s.tls_allow_http;
    const r = await apiPost('/api/admin/settings', { tls_allow_http: next });
    if (!r.ok) { showToast(r.data?.error || '切换明文 HTTP 设置失败', 'err'); return; }
    showToast(next ? '已允许管理端使用明文 HTTP（IP / 自定义域名）' : '已关闭管理端明文 HTTP（自动跳转 HTTPS）', 'ok');
    await onRefresh();
  };

  const revokeOtherAdminSessions = async () => {
    const r = await apiPost('/api/admin/settings', { revoke_all_admin_sessions: true });
    if (!r.ok) { showToast(r.data?.error || '注销其他浏览器失败', 'err'); return; }
    showToast('已强制其他已登录浏览器退出，需重新输入口令', 'ok');
    await onRefresh();
  };

  return (
    <div class="config-group" id="globalConnSecuritySection">
      <div class="config-group-head">
        <span class="config-group-title">连接与访问安全</span>
        <ConfirmButton
          label="注销其他浏览器"
          confirmLabel="确认使其他已登录浏览器失效？"
          className="warn"
          style={{ padding: '2px 8px', fontSize: '11px' }}
          onConfirm={revokeOtherAdminSessions}
        />
      </div>

      {c.tls_enabled && (
        <div class="config-item">
          <div class="row">
            <span style={{ fontSize: '12px' }}>管理端允许 HTTP：</span>
            <span id="tlsAllowHttpBadge" class={`badge ${s.tls_allow_http ? 'warn' : 'ok'}`}>
              {s.tls_allow_http ? '已允许' : '仅 HTTPS'}
            </span>
            <button type="button" id="toggleTlsAllowHttpBtn" style={{ padding: '3px 9px', fontSize: '12px' }} onClick={() => void toggleTlsAllowHttp()}>
              {s.tls_allow_http ? '关闭' : '开启'}
            </button>
          </div>
          <div id="tlsAllowHttpHint" class="config-hint">
            {c.tls_dns_name
              ? `默认关闭（IP 访问自动跳转 https://${c.tls_dns_name}）；开启后允许 IP 或自定义域名经明文 HTTP 访问管理端。`
              : '默认关闭（明文 HTTP 自动跳转 HTTPS）；开启后允许同端口回退明文 HTTP。'}
          </div>
        </div>
      )}

      <div class="config-item">
        <span class="config-sub-label">保持登录时长（重启后免重新登录）</span>
        <div class="row" style={{ gap: '6px' }}>
          <SkuChips
            id="adminCookieTtlChips"
            options={ADMIN_COOKIE_TTL_PRESETS}
            selected={activeCookieTtlChip}
            onSelect={(v) => patchDraft({ adminCookieTtlHours: String(v) })}
          />
          <input
            id="adminCookieTtlInput"
            type="number"
            min={1}
            max={8760}
            style={{ width: '74px', minWidth: '72px', padding: '4px 8px', fontSize: '12px' }}
            title="管理员本地签名 Cookie 有效期（小时），1 ~ 8760（1 年）"
            value={draft.adminCookieTtlHours}
            onInput={(e) => patchDraft({ adminCookieTtlHours: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>小时</span>
        </div>
      </div>

      <div class="config-item">
        <span class="config-sub-label">口令错误冷却时间（统计窗口）</span>
        <div class="row" style={{ gap: '6px' }}>
          <SkuChips
            id="authFailCooldownChips"
            options={AUTH_FAIL_COOLDOWN_PRESETS}
            selected={activeAuthFailCooldownChip}
            onSelect={(v) => patchDraft({ authFailCooldownSecs: String(v) })}
          />
          <input
            id="authFailCooldownInput"
            type="number"
            min={1}
            max={3600}
            style={{ width: '74px', minWidth: '72px', padding: '4px 8px', fontSize: '12px' }}
            title="统计口令错误次数的滑动时间窗口（秒），1 ~ 3600"
            value={draft.authFailCooldownSecs}
            onInput={(e) => patchDraft({ authFailCooldownSecs: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
        </div>
      </div>

      <div class="config-item">
        <span class="config-sub-label">口令错误上限（触发临时封禁）</span>
        <div class="row" style={{ gap: '6px' }}>
          <SkuChips
            id="authFailMaxAttemptsChips"
            options={AUTH_FAIL_MAX_ATTEMPTS_PRESETS}
            selected={activeAuthFailMaxChip}
            onSelect={(v) => patchDraft({ authFailMaxAttempts: String(v) })}
          />
          <input
            id="authFailMaxAttemptsInput"
            type="number"
            min={1}
            max={100}
            style={{ width: '74px', minWidth: '72px', padding: '4px 8px', fontSize: '12px' }}
            title="冷却窗口内允许的口令错误次数上限，1 ~ 100"
            value={draft.authFailMaxAttempts}
            onInput={(e) => patchDraft({ authFailMaxAttempts: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>次</span>
        </div>
        <div class="config-hint">
          窗口内口令错误达到上限后，该来源 IP 将被临时封禁并跳转至 https://example.com；连续触发时封禁时长按 60 秒 × 错误上限 × 2^(次数-1) 指数退避（最长 24 小时），登录成功后重置。
        </div>
      </div>

      <div class="config-item">
        <span class="config-sub-label">无连接超时自动关闭对外端口</span>
        <div class="row" style={{ gap: '6px' }}>
          <SkuChips
            id="portIdleChips"
            options={IDLE_PRESETS}
            selected={activeIdleChip}
            onSelect={(v) => patchDraft({ portIdleSecs: String(v) })}
          />
          <input
            id="portIdleCloseInput"
            type="number"
            min={0}
            max={86400}
            style={{ width: '74px', minWidth: '72px', padding: '4px 8px', fontSize: '12px' }}
            title="无活跃连接超时秒数，0 表示不自动关闭"
            value={draft.portIdleSecs}
            onInput={(e) => patchDraft({ portIdleSecs: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
        </div>
      </div>

      <div class="config-item">
        <div class="row" style={{ justifyContent: 'space-between', gap: '6px' }}>
          <span class="config-sub-label">iPad 与网页随机端口范围</span>
          {(draft.dynamicPortMin !== String(DEFAULT_DYNAMIC_PORT_MIN) ||
            draft.dynamicPortMax !== String(DEFAULT_DYNAMIC_PORT_MAX)) && (
            <button
              type="button"
              id="btnResetDynamicPortRange"
              style={{ padding: '2px 7px', fontSize: '11px' }}
              onClick={() =>
                patchDraft({
                  dynamicPortMin: String(DEFAULT_DYNAMIC_PORT_MIN),
                  dynamicPortMax: String(DEFAULT_DYNAMIC_PORT_MAX),
                })
              }
            >
              恢复默认
            </button>
          )}
        </div>
        <div class="row" style={{ gap: '6px', alignItems: 'center' }}>
          <input
            id="dynamicPortMinInput"
            type="number"
            min={1024}
            max={65533}
            style={{ width: '88px', minWidth: '84px', padding: '4px 8px', fontSize: '12px' }}
            title="随机端口起始值（1024 ~ 65533）"
            value={draft.dynamicPortMin}
            onInput={(e) => patchDraft({ dynamicPortMin: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>–</span>
          <input
            id="dynamicPortMaxInput"
            type="number"
            min={1026}
            max={65535}
            style={{ width: '88px', minWidth: '84px', padding: '4px 8px', fontSize: '12px' }}
            title="随机端口结束值（至少大于起始值 2）"
            value={draft.dynamicPortMax}
            onInput={(e) => patchDraft({ dynamicPortMax: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>默认 53434–59898</span>
        </div>
        <div class="config-hint">
          iPad Wi-Fi 与外部网页副屏均在此范围内随机分配 TCP 端口（至少 3 个端口），方便系统防火墙按段放行；保存后空闲端口自动重绑。
        </div>
      </div>

      <div class="config-item">
        <span class="config-sub-label">Wi-Fi 写超时断连容忍（防瞬断踢下线）</span>
        <div class="row" style={{ gap: '6px' }}>
          <SkuChips
            id="wifiSendTimeoutChips"
            options={WIFI_SEND_TIMEOUT_PRESETS}
            selected={activeWifiTimeoutChip}
            onSelect={(v) => patchDraft({ wifiSendTimeoutSecs: String(v) })}
          />
          <input
            id="wifiSendTimeoutInput"
            type="number"
            min={3}
            max={30}
            style={{ width: '68px', minWidth: '64px', padding: '4px 8px', fontSize: '12px' }}
            title="Wi-Fi iPad 单帧 TCP 写出超时（SO_SNDTIMEO），3 ~ 30 秒，立即生效于活跃连接"
            value={draft.wifiSendTimeoutSecs}
            onInput={(e) => patchDraft({ wifiSendTimeoutSecs: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
        </div>
        <div class="config-hint">
          单帧写出阻塞超过该阈值时主动断开重连以防半帧卡死；偶发网络抖动断连可适当调高（即时生效）。
        </div>
      </div>
    </div>
  );
}

interface PowerPolicySectionProps {
  settings: AdminSettings;
  powerStatus: HostPowerStatusSnapshot | undefined;
  onRefresh: () => Promise<void>;
}

function PowerPolicySection({ settings, powerStatus, onRefresh }: PowerPolicySectionProps) {
  const showToast = useToast();
  const [powerBusy, setPowerBusy] = useState(false);

  const powerPolicy: PowerPolicyConfig = {
    enabled: !!settings.power_policy?.enabled,
    toggle_ipad_wifi: !!settings.power_policy?.toggle_ipad_wifi,
    toggle_web_sharing: !!settings.power_policy?.toggle_web_sharing,
    auto_low_power: !!settings.power_policy?.auto_low_power,
  };

  const savePowerPolicy = async (next: PowerPolicyConfig, msg: string) => {
    if (powerBusy) return;
    setPowerBusy(true);
    try {
      const r = await apiPost('/api/admin/settings', { power_policy: next });
      if (!r.ok) {
        showToast(r.data?.error || '更新电源联动失败', 'err');
        return;
      }
      showToast(msg, 'ok');
      await onRefresh();
    } finally {
      setPowerBusy(false);
    }
  };

  const badge = powerStatus ? getPowerSourceBadgeInfo(powerStatus) : null;
  const isAcOnlyDesktop = powerStatus?.supported === true && powerStatus?.has_battery === false;
  const subOptionOpacity = powerPolicy.enabled ? 1 : 0.65;

  return (
    <div id="powerPolicySection" class="config-item">
      <div class="row" style={{ justifyContent: 'space-between', gap: '6px' }}>
        <span class="config-sub-label">电源状态联动（拔电省电/关端口 · 充电恢复）</span>
        {badge && (
          <span id="powerSourceBadge" class={`badge ${badge.cls}`}>
            {badge.text}
          </span>
        )}
      </div>
      {isAcOnlyDesktop ? (
        <div id="powerPolicyNoBatteryHint" style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '2px' }}>
          当前主机为交流供电台式机（无电池），无需配置拔电/充电自动切换策略
        </div>
      ) : (
        <>
          <div class="row" style={{ gap: '12px', flexWrap: 'wrap' }}>
            <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
              <input
                id="powerPolicyEnabledChk"
                type="checkbox"
                disabled={powerBusy}
                checked={powerPolicy.enabled}
                onChange={(e) => {
                  const checked = (e.currentTarget as HTMLInputElement).checked;
                  const autoBoth =
                    checked &&
                    !powerPolicy.toggle_ipad_wifi &&
                    !powerPolicy.toggle_web_sharing &&
                    !powerPolicy.auto_low_power;
                  void savePowerPolicy(
                    {
                      enabled: checked,
                      toggle_ipad_wifi: autoBoth ? true : powerPolicy.toggle_ipad_wifi,
                      toggle_web_sharing: autoBoth ? true : powerPolicy.toggle_web_sharing,
                      auto_low_power: !!powerPolicy.auto_low_power,
                    },
                    checked ? '已开启电源状态联动' : '已关闭电源状态联动',
                  );
                }}
              />
              <strong>开启电源联动</strong>
            </label>
            <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer', opacity: subOptionOpacity }}>
              <input
                id="powerPolicyIpadChk"
                type="checkbox"
                disabled={powerBusy}
                checked={powerPolicy.toggle_ipad_wifi}
                onChange={(e) => {
                  const checked = (e.currentTarget as HTMLInputElement).checked;
                  void savePowerPolicy(
                    { ...powerPolicy, toggle_ipad_wifi: checked },
                    checked ? '已开启 iPad Wi-Fi 端口电源联动' : '已取消 iPad Wi-Fi 端口电源联动',
                  );
                }}
              />
              <span>iPad Wi-Fi 端口</span>
            </label>
            <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer', opacity: subOptionOpacity }}>
              <input
                id="powerPolicyWebChk"
                type="checkbox"
                disabled={powerBusy}
                checked={powerPolicy.toggle_web_sharing}
                onChange={(e) => {
                  const checked = (e.currentTarget as HTMLInputElement).checked;
                  void savePowerPolicy(
                    { ...powerPolicy, toggle_web_sharing: checked },
                    checked ? '已开启网页分享端口电源联动' : '已取消网页分享端口电源联动',
                  );
                }}
              />
              <span>网页分享端口</span>
            </label>
            <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer', opacity: subOptionOpacity }}>
              <input
                id="powerPolicyLowPowerChk"
                type="checkbox"
                disabled={powerBusy}
                checked={!!powerPolicy.auto_low_power}
                onChange={(e) => {
                  const checked = (e.currentTarget as HTMLInputElement).checked;
                  void savePowerPolicy(
                    { ...powerPolicy, auto_low_power: checked },
                    checked ? '已开启拔电自动进入省电模式' : '已取消拔电自动省电联动',
                  );
                }}
              />
              <span>自动省电模式</span>
            </label>
          </div>
          <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
            拔掉电源时自动关闭勾选的端口或进入省电模式，插电充电时自动恢复；仅在电源切换瞬间触发，不干扰平时手动开关。
            {powerStatus?.last_action ? ` 最近联动：${powerStatus.last_action}。` : ''}
          </div>
        </>
      )}
    </div>
  );
}

interface LowPowerPolicyTogglesProps {
  lpDraft: LowPowerDraft;
  lpBusy: boolean;
  isMac: boolean;
  patchLpDraft: (partial: Partial<LowPowerDraft>) => void;
}

function LowPowerPolicyToggles({ lpDraft, lpBusy, isMac, patchLpDraft }: LowPowerPolicyTogglesProps) {
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '6px 12px', marginBottom: '8px' }}>
      <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          id="lpPauseWebChk"
          type="checkbox"
          disabled={lpBusy}
          checked={lpDraft.pauseWebSharing}
          onChange={(e) => patchLpDraft({ pauseWebSharing: (e.currentTarget as HTMLInputElement).checked })}
        />
        <span>暂停外部网页观看与预览窗</span>
      </label>
      <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          id="lpDisableP2pChk"
          type="checkbox"
          disabled={lpBusy}
          checked={lpDraft.disableP2p}
          onChange={(e) => patchLpDraft({ disableP2p: (e.currentTarget as HTMLInputElement).checked })}
        />
        <span>关闭局域网 WebRTC P2P 接力</span>
      </label>
      <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          id="lpPauseAutoShotChk"
          type="checkbox"
          disabled={lpBusy}
          checked={lpDraft.pauseAutoScreenshot}
          onChange={(e) => patchLpDraft({ pauseAutoScreenshot: (e.currentTarget as HTMLInputElement).checked })}
        />
        <span>暂停持续截屏（含后台抓图）</span>
      </label>
      <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          id="lpTrustedOnlyChk"
          type="checkbox"
          disabled={lpBusy}
          checked={lpDraft.trustedDevicesOnly}
          onChange={(e) => patchLpDraft({ trustedDevicesOnly: (e.currentTarget as HTMLInputElement).checked })}
        />
        <span>仅允许已授信设备免审批直连</span>
      </label>
      <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          id="lpAllowSleepChk"
          type="checkbox"
          disabled={lpBusy}
          checked={lpDraft.allowDisplaySleep}
          onChange={(e) => patchLpDraft({ allowDisplaySleep: (e.currentTarget as HTMLInputElement).checked })}
        />
        <span>允许主机自动息屏（释放防息屏锁）</span>
      </label>
      {isMac && (
        <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
          <input
            id="lpHwEffChk"
            type="checkbox"
            disabled={lpBusy}
            checked={lpDraft.hardwarePowerEfficiency}
            onChange={(e) => patchLpDraft({ hardwarePowerEfficiency: (e.currentTarget as HTMLInputElement).checked })}
          />
          <span>硬件编码省电优先（VideoToolbox）</span>
        </label>
      )}
      <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          id="lpCursorBackoffChk"
          type="checkbox"
          disabled={lpBusy}
          checked={lpDraft.idleCursorBackoff}
          onChange={(e) => patchLpDraft({ idleCursorBackoff: (e.currentTarget as HTMLInputElement).checked })}
        />
        <span>鼠标静止 2s 后光标轮询退避至 5Hz</span>
      </label>
    </div>
  );
}

interface LowPowerPolicyOverridesProps {
  lpDraft: LowPowerDraft;
  lpBusy: boolean;
  lpDirty: boolean;
  patchLpDraft: (partial: Partial<LowPowerDraft>) => void;
  onSave: () => void;
  onReset: () => void;
}

function LowPowerPolicyOverrides({
  lpDraft,
  lpBusy,
  lpDirty,
  patchLpDraft,
  onSave,
  onReset,
}: LowPowerPolicyOverridesProps) {
  const videoDisabled = lpBusy || !lpDraft.overrideVideo;
  const pollDisabled = lpBusy || !lpDraft.applyLowPowerPolling;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', padding: '8px 10px', borderRadius: '8px', background: 'rgba(148,163,184,.08)' }}>
      <div class="row" style={{ gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
        <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer', minWidth: '150px' }}>
          <input
            id="lpOverrideVideoChk"
            type="checkbox"
            disabled={lpBusy}
            checked={lpDraft.overrideVideo}
            onChange={(e) => patchLpDraft({ overrideVideo: (e.currentTarget as HTMLInputElement).checked })}
          />
          <strong>覆盖 iPad 画质上限</strong>
        </label>
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>帧率</span>
        <input
          id="lpFpsInput"
          type="number"
          min={5}
          max={60}
          disabled={videoDisabled}
          style={{ width: '58px', padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.fps}
          onInput={(e) => patchLpDraft({ fps: (e.currentTarget as HTMLInputElement).value })}
        />
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>fps · 码率</span>
        <input
          id="lpBitrateInput"
          type="number"
          min={2}
          max={30}
          disabled={videoDisabled}
          style={{ width: '56px', padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.bitrateMbps}
          onInput={(e) => patchLpDraft({ bitrateMbps: (e.currentTarget as HTMLInputElement).value })}
        />
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>Mbps · 缩放</span>
        <select
          id="lpHidpiSelect"
          disabled={videoDisabled}
          style={{ padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.hidpi}
          onChange={(e) => patchLpDraft({ hidpi: (e.currentTarget as HTMLSelectElement).value })}
        >
          <option value="1">1x</option>
          <option value="2">2x</option>
        </select>
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>· 长边上限</span>
        <input
          id="lpMaxEdgeInput"
          type="number"
          min={0}
          max={3840}
          step={2}
          disabled={videoDisabled}
          style={{ width: '72px', padding: '3px 6px', fontSize: '12px' }}
          title="0 表示沿用原配置，否则封顶在 640 ~ 3840 像素"
          value={lpDraft.maxPixelEdge}
          onInput={(e) => patchLpDraft({ maxPixelEdge: (e.currentTarget as HTMLInputElement).value })}
        />
        <span style={{ fontSize: '11px', color: 'var(--muted)' }}>px (0=不限)</span>
      </div>

      <div class="row" style={{ gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
        <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer', minWidth: '150px' }}>
          <input
            id="lpApplyPollingChk"
            type="checkbox"
            disabled={lpBusy}
            checked={lpDraft.applyLowPowerPolling}
            onChange={(e) => patchLpDraft({ applyLowPowerPolling: (e.currentTarget as HTMLInputElement).checked })}
          />
          <strong>覆盖省电轮询 (ms)</strong>
        </label>
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>主循环</span>
        <input
          id="lpPollMainInput"
          type="number"
          min={100}
          max={5000}
          disabled={pollDisabled}
          style={{ width: '64px', padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.pollMain}
          onInput={(e) => patchLpDraft({ pollMain: (e.currentTarget as HTMLInputElement).value })}
        />
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>光标</span>
        <input
          id="lpPollCursorInput"
          type="number"
          min={8}
          max={200}
          disabled={pollDisabled}
          style={{ width: '58px', padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.pollCursor}
          onInput={(e) => patchLpDraft({ pollCursor: (e.currentTarget as HTMLInputElement).value })}
        />
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>USB</span>
        <input
          id="lpPollUsbInput"
          type="number"
          min={250}
          max={30000}
          disabled={pollDisabled}
          style={{ width: '68px', padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.pollUsb}
          onInput={(e) => patchLpDraft({ pollUsb: (e.currentTarget as HTMLInputElement).value })}
        />
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>管理端</span>
        <input
          id="lpPollAdminInput"
          type="number"
          min={500}
          max={30000}
          disabled={pollDisabled}
          style={{ width: '68px', padding: '3px 6px', fontSize: '12px' }}
          value={lpDraft.pollAdmin}
          onInput={(e) => patchLpDraft({ pollAdmin: (e.currentTarget as HTMLInputElement).value })}
        />
      </div>

      <div class="row" style={{ gap: '8px', marginTop: '2px' }}>
        <button
          type="button"
          id="btnSaveLowPowerPolicy"
          class="primary"
          style={{ padding: '4px 12px', fontSize: '12px' }}
          disabled={lpBusy || !lpDirty}
          onClick={onSave}
        >
          {lpBusy ? '保存中…' : '保存省电策略'}
        </button>
        <button
          type="button"
          id="btnResetLowPowerPolicy"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          disabled={lpBusy}
          onClick={onReset}
        >
          恢复默认
        </button>
      </div>
    </div>
  );
}

interface LowPowerPolicySectionProps {
  settings: AdminSettings;
  syncGen: number;
  isMac: boolean;
  onRefresh: () => Promise<void>;
}

function LowPowerPolicySection({ settings, syncGen, isMac, onRefresh }: LowPowerPolicySectionProps) {
  const showToast = useToast();
  const [lpBusy, setLpBusy] = useState(false);

  const serverLpDraft = lowPowerConfigToDraft(resolveLowPowerConfig(settings.low_power_policy));
  const {
    draft: lpDraft,
    dirty: lpDirty,
    patchDraft: patchLpDraft,
    markSaved: markLpSaved,
  } = useServerDraft(serverLpDraft, syncGen);

  const saveLowPowerPolicy = async (target?: LowPowerConfig, toastText?: string) => {
    if (lpBusy) return;
    let next: LowPowerConfig;
    if (target) {
      next = target;
    } else {
      const check = validateAndBuildLowPowerConfig(lpDraft);
      if (!check.ok) {
        showToast(check.error, 'err');
        return;
      }
      next = check.config;
    }
    setLpBusy(true);
    try {
      const r = await apiPost('/api/admin/settings', { low_power_policy: next });
      if (!r.ok) {
        showToast(r.data?.error || '保存省电策略失败', 'err');
        return;
      }
      markLpSaved(lowPowerConfigToDraft(next));
      showToast(
        toastText || (settings.low_power ? '省电策略已保存并实时生效' : '省电策略已保存（开启省电模式时生效）'),
        'ok',
      );
      await onRefresh();
    } finally {
      setLpBusy(false);
    }
  };

  return (
    <div class="config-group" id="lowPowerPolicySection">
      <div class="config-group-head">
        <span class="config-group-title">省电模式策略</span>
        <span class={`badge ${settings.low_power ? 'ok' : 'info'}`}>
          {settings.low_power ? '省电中 · 修改即时生效' : '待机 · 开启省电时生效'}
        </span>
      </div>
      <div class="config-hint" style={{ marginTop: '-2px' }}>
        仅在开启「省电模式」时生效，正常模式保持全速编码与完整交互。
      </div>

      <LowPowerPolicyToggles lpDraft={lpDraft} lpBusy={lpBusy} isMac={isMac} patchLpDraft={patchLpDraft} />

      <LowPowerPolicyOverrides
        lpDraft={lpDraft}
        lpBusy={lpBusy}
        lpDirty={lpDirty}
        patchLpDraft={patchLpDraft}
        onSave={() => void saveLowPowerPolicy()}
        onReset={() => void saveLowPowerPolicy(DEFAULT_LOW_POWER_POLICY, '已恢复默认省电策略')}
      />
    </div>
  );
}

interface LockAndPowerGroupProps {
  state: AdminState;
  draft: GlobalConfigDraft;
  patchDraft: (partial: Partial<GlobalConfigDraft>) => void;
  onSave: () => void;
  onRefresh: () => Promise<void>;
}

function LockAndPowerGroup({
  state,
  draft,
  patchDraft,
  onSave,
  onRefresh,
}: LockAndPowerGroupProps) {
  const showToast = useToast();
  const s = state.settings;
  const caps = state.host.capabilities || {};
  const lockIpad = (s.lock_action_ipad || 'pause') as LockAction;
  const lockWeb = (s.lock_action_web || 'pause') as LockAction;

  const saveLockActions = async (ipad: LockAction, web: LockAction, selectEl?: HTMLSelectElement, prevVal?: string) => {
    const r = await apiPost('/api/admin/settings', { lock_action_ipad: ipad, lock_action_web: web });
    if (!r.ok) {
      if (selectEl && prevVal !== undefined) selectEl.value = prevVal;
      showToast(r.data?.error || '更新锁屏策略失败', 'err');
      return;
    }
    showToast('锁屏策略已更新', 'ok');
    await onRefresh();
  };

  return (
    <div class="config-group" id="lockPolicyStat">
      <div class="config-group-head">
        <span class="config-group-title">锁屏与离席保护</span>
      </div>

      <div class="config-item">
        {caps.screen_lock_detection === false && (
          <div id="lockPolicyUnsupportedHint" style={{ color: 'var(--warn)', fontSize: '12px' }}>
            当前系统暂不支持自动检测锁屏状态。
          </div>
        )}
        <div
          id="lockPolicyControls"
          class={caps.screen_lock_detection === false ? 'hidden' : undefined}
          style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}
        >
          <div class="row">
            <span style={{ fontSize: '12px', minWidth: '84px' }}>锁屏时 iPad：</span>
            <select
              id="lockActionIpadSel"
              style={{ flex: 1, minWidth: '175px', padding: '5px 8px', fontSize: '12px' }}
              value={lockIpad}
              onChange={(e) => {
                const el = e.currentTarget as HTMLSelectElement;
                void saveLockActions(el.value as LockAction, lockWeb, el, lockIpad);
              }}
            >
              <option value="pause">暂停投屏，解锁恢复</option>
              <option value="disconnect">断开连接并释放虚拟屏</option>
              <option value="keep">保持不变</option>
            </select>
          </div>
          <div class="row">
            <span style={{ fontSize: '12px', minWidth: '84px' }}>锁屏时网页：</span>
            <select
              id="lockActionWebSel"
              style={{ flex: 1, minWidth: '175px', padding: '5px 8px', fontSize: '12px' }}
              value={lockWeb}
              onChange={(e) => {
                const el = e.currentTarget as HTMLSelectElement;
                void saveLockActions(lockIpad, el.value as LockAction, el, lockWeb);
              }}
            >
              <option value="pause">暂停推流，解锁恢复</option>
              <option value="disconnect">断开观众并释放独立屏</option>
              <option value="keep">保持不变</option>
            </select>
          </div>
          {(lockIpad !== 'keep' || lockWeb !== 'keep') && (
            <div class="row" id="lockDelayWrap">
              <span style={{ fontSize: '12px', minWidth: '84px' }}>延迟执行：</span>
              <input
                id="lockDelayInput"
                type="number"
                min={0}
                max={3600}
                style={{ width: '68px', minWidth: '68px', padding: '4px 8px', fontSize: '12px' }}
                title="锁屏后延迟多少秒执行，0 为立即"
                value={draft.lockDelay}
                onInput={(e) => patchDraft({ lockDelay: (e.currentTarget as HTMLInputElement).value })}
                onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
              />
              <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒（0 立即执行）</span>
            </div>
          )}
        </div>
      </div>

      <div class="config-item">
        <div class="row">
          <span style={{ fontSize: '12px' }}>全部退出后自动锁屏：</span>
          <input
            id="autoLockDisconnectInput"
            type="number"
            min={0}
            max={3600}
            style={{ width: '68px', minWidth: '68px', padding: '4px 8px', fontSize: '12px' }}
            title="网页键鼠模式和 iPad 全部退出后延迟多少秒自动锁屏，0 为关闭"
            value={draft.autoLock}
            onInput={(e) => patchDraft({ autoLock: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒（0 关闭）</span>
          {typeof s.auto_lock_remaining_secs === 'number' && s.auto_lock_remaining_secs > 0 && (
            <span class="badge warn" id="autoLockCountdownBadge">
              将在 {s.auto_lock_remaining_secs}s 后锁屏
            </span>
          )}
        </div>
      </div>

      <PowerPolicySection settings={s} powerStatus={state.power_status} onRefresh={onRefresh} />
    </div>
  );
}

interface HostHudSectionProps {
  draft: GlobalConfigDraft;
  patchDraft: (partial: Partial<GlobalConfigDraft>) => void;
}

function HostHudSection({ draft, patchDraft }: HostHudSectionProps) {
  return (
    <div id="hostHudSection" class="config-group" style={{ marginBottom: '12px' }}>
      <div class="config-group-head">
        <span class="config-group-title">本机提示与视觉反馈</span>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '8px 16px' }}>
        <label class="row" style={{ gap: '6px', fontSize: '12px', cursor: 'pointer', alignItems: 'center' }}>
          <input
            id="hostHudOsdChk"
            type="checkbox"
            checked={draft.hostHudShowOsd}
            onChange={(e) => patchDraft({ hostHudShowOsd: (e.currentTarget as HTMLInputElement).checked })}
          />
          <span>操作回执 OSD（快捷键、边缘折滑、涂鸦申请，仅本机可见）</span>
        </label>
        <label class="row" style={{ gap: '6px', fontSize: '12px', cursor: 'pointer', alignItems: 'center' }}>
          <input
            id="hostHudShareBadgeChk"
            type="checkbox"
            checked={draft.hostHudShowShareBadge}
            onChange={(e) => patchDraft({ hostHudShowShareBadge: (e.currentTarget as HTMLInputElement).checked })}
          />
          <span>共享状态角标（有观众观看或键鼠控制时角落提醒）</span>
        </label>
        <label class="row" style={{ gap: '6px', fontSize: '12px', cursor: 'pointer', alignItems: 'center' }}>
          <input
            id="hostHudClickRipplesChk"
            type="checkbox"
            checked={draft.hostHudShowClickRipples}
            onChange={(e) => patchDraft({ hostHudShowClickRipples: (e.currentTarget as HTMLInputElement).checked })}
          />
          <span>键鼠点击涟漪（远程点击显示涟漪，省电自动关闭）</span>
        </label>
      </div>
    </div>
  );
}

interface RuntimeAndPathsGroupProps {
  state: AdminState;
  isMac: boolean;
  caps: HostCapabilities;
  draft: GlobalConfigDraft;
  patchDraft: (partial: Partial<GlobalConfigDraft>) => void;
  onSave: () => void;
}

function RuntimeAndPathsGroup({
  state,
  isMac,
  caps,
  draft,
  patchDraft,
  onSave,
}: RuntimeAndPathsGroupProps) {
  const s = state.settings;
  const inputDiagHint = getInputDiagHint(caps, s);
  const todayStr = new Date().toISOString().slice(0, 10);
  const effectiveShotBase = draft.shotDir.trim() || s.default_screenshot_dir || '~/Pictures/idis';
  const activePollPreset = POLLING_PRESETS.find(
    (pr) =>
      String(pr.main) === draft.pollMain &&
      String(pr.cursor) === draft.pollCursor &&
      String(pr.usb) === draft.pollUsb &&
      String(pr.admin) === draft.pollAdmin,
  )?.key;

  return (
    <div class="config-group" id="globalRuntimeEnvSection">
      <div class="config-group-head">
        <span class="config-group-title">扩展、路径与运行轮询</span>
        <span class="badge info">{formatPollPresetLabel(activePollPreset)}</span>
      </div>

      {inputDiagHint && (
        <div id="inputDiagHint" style={{ color: 'var(--warn)', fontSize: '12px' }}>
          {inputDiagHint}
        </div>
      )}

      <div class="config-item">
        <div class="row">
          <span style={{ fontSize: '12px', minWidth: '96px' }}>iPad 扩展屏上限：</span>
          <input
            id="maxExtInput"
            type="number"
            min={0}
            max={32}
            style={{ width: '74px', minWidth: '74px', padding: '4px 8px', fontSize: '12px' }}
            value={draft.maxExt}
            onInput={(e) => patchDraft({ maxExt: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>0 表示不限</span>
        </div>

        <div class="row">
          <span style={{ fontSize: '12px', minWidth: '96px' }}>截屏保存路径：</span>
          <input
            id="globalScreenshotDirInput"
            type="text"
            placeholder={s.default_screenshot_dir || '留空使用系统默认图片目录'}
            style={{ width: '190px', minWidth: '120px', flex: 1, padding: '4px 8px', fontSize: '12px' }}
            value={draft.shotDir}
            onInput={(e) => patchDraft({ shotDir: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
          />
        </div>
        <div id="globalScreenshotDirHint" class="config-hint">
          保存示例：<code>{`${effectiveShotBase}/idis-${todayStr}`}</code>
        </div>

        {!isMac && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '4px' }}>
            <div class="row">
              <span style={{ fontSize: '12px', minWidth: '96px' }}>FFmpeg 路径：</span>
              <input
                id="ffmpegPathInput"
                type="text"
                placeholder="ffmpeg（留空自动查找）"
                style={{ width: '190px', minWidth: '120px', flex: 1, padding: '4px 8px', fontSize: '12px' }}
                value={draft.ffmpegPath}
                onInput={(e) => patchDraft({ ffmpegPath: (e.currentTarget as HTMLInputElement).value })}
                onKeyDown={(e) => { if (e.key === 'Enter') onSave(); }}
              />
            </div>
            {caps.ffmpeg_resolved_path && (
              <div class="config-hint">
                当前解析：<code>{String(caps.ffmpeg_resolved_path)}</code>
              </div>
            )}
          </div>
        )}
      </div>

      <div class="config-item">
        <span class="config-sub-label">活跃轮询频率</span>
        <div class="row" style={{ gap: '8px' }}>
          <SkuChips
            id="pollingPresetChips"
            options={POLLING_PRESETS.map((pr) => ({ value: pr.key, label: pr.label }))}
            selected={activePollPreset}
            onSelect={(k) => {
              const pr = POLLING_PRESETS.find((x) => x.key === k);
              if (pr) {
                patchDraft({
                  pollMain: String(pr.main),
                  pollCursor: String(pr.cursor),
                  pollUsb: String(pr.usb),
                  pollAdmin: String(pr.admin),
                });
              }
            }}
          />
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(140px, 1fr))', gap: '6px 12px', marginTop: '2px' }}>
          <label class="row" style={{ gap: '4px', fontSize: '12px', justifyContent: 'space-between' }}>
            <span style={{ color: 'var(--muted)' }}>主循环</span>
            <span class="row" style={{ gap: '4px' }}>
              <input
                id="pollMainLoopInput"
                type="number"
                min={100}
                max={5000}
                style={{ width: '68px', minWidth: '64px', padding: '3px 6px', fontSize: '12px' }}
                value={draft.pollMain}
                onInput={(e) => patchDraft({ pollMain: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </span>
          </label>
          <label class="row" style={{ gap: '4px', fontSize: '12px', justifyContent: 'space-between' }}>
            <span style={{ color: 'var(--muted)' }}>光标采样</span>
            <span class="row" style={{ gap: '4px' }}>
              <input
                id="pollCursorInput"
                type="number"
                min={8}
                max={200}
                style={{ width: '68px', minWidth: '64px', padding: '3px 6px', fontSize: '12px' }}
                value={draft.pollCursor}
                onInput={(e) => patchDraft({ pollCursor: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </span>
          </label>
          <label class="row" style={{ gap: '4px', fontSize: '12px', justifyContent: 'space-between' }}>
            <span style={{ color: 'var(--muted)' }}>USB 重试</span>
            <span class="row" style={{ gap: '4px' }}>
              <input
                id="pollUsbRetryInput"
                type="number"
                min={250}
                max={30000}
                style={{ width: '68px', minWidth: '64px', padding: '3px 6px', fontSize: '12px' }}
                value={draft.pollUsb}
                onInput={(e) => patchDraft({ pollUsb: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </span>
          </label>
          <label class="row" style={{ gap: '4px', fontSize: '12px', justifyContent: 'space-between' }}>
            <span style={{ color: 'var(--muted)' }}>后台刷新</span>
            <span class="row" style={{ gap: '4px' }}>
              <input
                id="pollAdminInput"
                type="number"
                min={500}
                max={30000}
                style={{ width: '68px', minWidth: '64px', padding: '3px 6px', fontSize: '12px' }}
                value={draft.pollAdmin}
                onInput={(e) => patchDraft({ pollAdmin: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </span>
          </label>
        </div>
      </div>
    </div>
  );
}

export function GlobalConfigCard({ state, syncGen = 0, onRefresh }: GlobalConfigCardProps) {
  const showToast = useToast();
  const [saving, setSaving] = useState(false);
  const s = state.settings;
  const caps = state.host.capabilities || {};
  const isMac = state.host.os === 'macos';
  const nativeOverlaySupported = Boolean(state.annotations?.native_overlay_supported ?? isMac);
  const serverDraft = buildGlobalServerDraft(state);

  // Single unified draft for all editable fields in Global Config (eliminates 6 scattered Save buttons!)
  const { draft, dirty, patchDraft, reset, markSaved } = useServerDraft(serverDraft, syncGen);

  const saveAllGlobalConfig = async () => {
    if (saving) return;
    const check = validateGlobalConfigDraft(draft);
    if (!check.ok) {
      showToast(check.error, 'err');
      return;
    }

    const v = check.values;
    const payload = buildGlobalConfigPayload(draft, serverDraft, v);
    if (Object.keys(payload).length === 0) {
      markSaved(draft);
      showToast('全局配置未发生变化', 'ok');
      return;
    }

    setSaving(true);
    try {
      const r = await apiPost('/api/admin/settings', payload);
      if (!r.ok) {
        showToast(r.data?.error || '保存全局配置失败', 'err');
        return;
      }
      markSaved({
        ...draft,
        portIdleSecs: String(v.portIdle),
        dynamicPortMin: String(v.dynamicPortMin),
        dynamicPortMax: String(v.dynamicPortMax),
        wifiSendTimeoutSecs: String(v.wifiSendTimeout),
        adminCookieTtlHours: String(v.adminCookieTtl),
        authFailCooldownSecs: String(v.authFailCooldown),
        authFailMaxAttempts: String(v.authFailMaxAttempts),
        maxExt: String(v.maxExt),
        ffmpegPath: draft.ffmpegPath.trim(),
        shotDir: draft.shotDir.trim(),
        lockDelay: String(v.lockDelay),
        autoLock: String(v.autoLock),
        pollMain: String(v.main),
        pollCursor: String(v.cursor),
        pollUsb: String(v.usb),
        pollAdmin: String(v.admin),
      });
      const extra = payload.port_idle_close_secs !== undefined
        ? `（空闲关闭：${v.portIdle === 0 ? '已关闭' : fmtIdleCountdown(v.portIdle)}）`
        : '';
      const lowPowerNote =
        s.low_power && (s.low_power_policy?.apply_low_power_polling ?? true) && payload.main_loop_ms !== undefined
          ? '（当前为省电模式，轮询配置将在退出省电后生效）'
          : '';
      showToast(`全局配置已保存${extra}${lowPowerNote}`, 'ok');
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  return (
    <CollapsibleCard
      id="globalConfigCard"
      title={
        <>
          <span>全局配置</span>
          {dirty && <span class="badge warn" id="globalDirtyBadge">待保存</span>}
        </>
      }
      actions={
        s.host_screen_locked ? (
          <span id="hostLockBadge" class={`badge ${s.host_lock_enforced ? 'err' : 'warn'}`}>
            {s.host_lock_enforced ? '主机已锁屏 · 策略已生效' : '主机已锁屏（延迟计时中）'}
          </span>
        ) : undefined
      }
    >
      {/* Host-Only HUD Preferences (prominently placed at top when native overlay is supported) */}
      {nativeOverlaySupported && <HostHudSection draft={draft} patchDraft={patchDraft} />}

      {/* Scenario-grouped 2x2 configuration layout (no collapsed Advanced section) */}
      <div class="grid global-config-grid">
        <ConnectionSecurityGroup
          state={state}
          draft={draft}
          patchDraft={patchDraft}
          onSave={() => void saveAllGlobalConfig()}
          onRefresh={onRefresh}
        />

        <LockAndPowerGroup
          state={state}
          draft={draft}
          patchDraft={patchDraft}
          onSave={() => void saveAllGlobalConfig()}
          onRefresh={onRefresh}
        />

        <RuntimeAndPathsGroup
          state={state}
          isMac={isMac}
          caps={caps}
          draft={draft}
          patchDraft={patchDraft}
          onSave={() => void saveAllGlobalConfig()}
        />

        <LowPowerPolicySection
          settings={s}
          syncGen={syncGen}
          isMac={isMac}
          onRefresh={onRefresh}
        />
      </div>

      {/* Single unified Save / Discard footer for GlobalConfigCard */}
      <div class="sku-actions" style={{ marginTop: '12px' }}>
        <span class="sku-preview">
          {dirty ? '有未保存的全局配置修改' : '上方开关与下拉即时生效，数值与路径修改点右侧按钮统一保存'}
        </span>
        <span class="row">
          <button
            type="button"
            id="btnSaveGlobalConfig"
            class={`primary${dirty ? ' pulse' : ''}`}
            disabled={saving}
            onClick={() => void saveAllGlobalConfig()}
          >
            {saving ? '保存中…' : '保存全局配置'}
          </button>
          <button type="button" id="btnDiscardGlobalConfig" disabled={!dirty} onClick={reset}>
            放弃修改
          </button>
        </span>
      </div>
    </CollapsibleCard>
  );
}
