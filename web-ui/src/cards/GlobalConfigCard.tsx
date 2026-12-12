import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, LockAction, PowerPolicyConfig } from '../types';
import { fmtIdleCountdown } from '../utils/format';

interface GlobalConfigCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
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

const POLLING_PRESETS = [
  { key: 'responsive', label: '极速响应', main: 100, cursor: 8, usb: 500, admin: 1000 },
  { key: 'balanced', label: '默认均衡', main: 250, cursor: 8, usb: 1000, admin: 2000 },
  { key: 'eco', label: '省电低频', main: 500, cursor: 50, usb: 3000, admin: 5000 },
] as const;

export function GlobalConfigCard({ state, syncGen = 0, onRefresh }: GlobalConfigCardProps) {
  const showToast = useToast();
  const [saving, setSaving] = useState(false);
  const [powerBusy, setPowerBusy] = useState(false);
  const s = state.settings;
  const c = state.connection || {};
  const caps = state.host.capabilities || {};
  const isMac = state.host.os === 'macos';
  const p = state.polling || s.polling || { main_loop_ms: 250, cursor_poll_ms: 8, usb_retry_ms: 1000, admin_poll_ms: 2000 };

  const serverDraft = {
    portIdleSecs: String(s.port_idle_close_secs ?? c.port_idle_close_secs ?? 0),
    wifiSendTimeoutSecs: String(s.wifi_send_timeout_secs ?? 8),
    adminCookieTtlHours: String(s.admin_cookie_ttl_hours ?? 720),
    maxExt: String(s.max_extended_screens ?? 2),
    ffmpegPath: s.ffmpeg_path || '',
    shotDir: s.screenshot_dir || '',
    lockDelay: String(s.lock_delay_secs ?? 10),
    autoLock: String(s.auto_lock_on_disconnect_secs ?? 0),
    pollMain: String(p.main_loop_ms ?? 250),
    pollCursor: String(p.cursor_poll_ms ?? 8),
    pollUsb: String(p.usb_retry_ms ?? 1000),
    pollAdmin: String(p.admin_poll_ms ?? 2000),
  };

  // Single unified draft for all editable fields in Global Config (eliminates 6 scattered Save buttons!)
  const { draft, dirty, patchDraft, reset, markSaved } = useServerDraft(serverDraft, syncGen);

  const parsedIdleSecs = Number(draft.portIdleSecs);
  const activeIdleChip = Number.isInteger(parsedIdleSecs) && IDLE_PRESETS.some((pr) => pr.value === parsedIdleSecs)
    ? parsedIdleSecs
    : -1;

  const parsedWifiTimeoutSecs = Number(draft.wifiSendTimeoutSecs);
  const activeWifiTimeoutChip =
    Number.isInteger(parsedWifiTimeoutSecs) &&
    WIFI_SEND_TIMEOUT_PRESETS.some((pr) => pr.value === parsedWifiTimeoutSecs)
      ? parsedWifiTimeoutSecs
      : -1;

  const parsedCookieTtlHours = Number(draft.adminCookieTtlHours);
  const activeCookieTtlChip =
    Number.isInteger(parsedCookieTtlHours) &&
    ADMIN_COOKIE_TTL_PRESETS.some((pr) => pr.value === parsedCookieTtlHours)
      ? parsedCookieTtlHours
      : -1;

  const activePollPreset = POLLING_PRESETS.find(
    (pr) =>
      String(pr.main) === draft.pollMain &&
      String(pr.cursor) === draft.pollCursor &&
      String(pr.usb) === draft.pollUsb &&
      String(pr.admin) === draft.pollAdmin,
  )?.key;

  const toggleTlsAllowHttp = async () => {
    const next = !s.tls_allow_http;
    const r = await apiPost('/api/admin/settings', { tls_allow_http: next });
    if (!r.ok) { showToast(r.data?.error || '切换明文 HTTP 设置失败', 'err'); return; }
    showToast(next ? '已允许管理端使用明文 HTTP（IP / 自定义域名）' : '已关闭管理端明文 HTTP（自动跳转 HTTPS）', 'ok');
    await onRefresh();
  };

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

  const powerPolicy: PowerPolicyConfig = {
    enabled: !!s.power_policy?.enabled,
    toggle_ipad_wifi: !!s.power_policy?.toggle_ipad_wifi,
    toggle_web_sharing: !!s.power_policy?.toggle_web_sharing,
  };
  const powerStatus = state.power_status;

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

  const revokeOtherAdminSessions = async () => {
    const r = await apiPost('/api/admin/settings', { revoke_all_admin_sessions: true });
    if (!r.ok) { showToast(r.data?.error || '注销其他浏览器失败', 'err'); return; }
    showToast('已强制其他已登录浏览器退出，需重新输入口令', 'ok');
    await onRefresh();
  };

  const saveAllGlobalConfig = async () => {
    if (saving) return;
    const portIdle = Number(draft.portIdleSecs);
    const wifiSendTimeout = Number(draft.wifiSendTimeoutSecs);
    const adminCookieTtl = Number(draft.adminCookieTtlHours);
    const maxExt = Number(draft.maxExt);
    const lockDelay = Number(draft.lockDelay);
    const autoLock = Number(draft.autoLock);
    const main = Number(draft.pollMain);
    const cursor = Number(draft.pollCursor);
    const usb = Number(draft.pollUsb);
    const admin = Number(draft.pollAdmin);

    if (!Number.isInteger(portIdle) || portIdle < 0 || portIdle > 86400) {
      showToast('端口空闲自动关闭需在 0 ~ 86400 秒之间', 'err');
      return;
    }
    if (!Number.isInteger(wifiSendTimeout) || wifiSendTimeout < 3 || wifiSendTimeout > 30) {
      showToast('Wi-Fi 写超时断连容忍需在 3 ~ 30 秒之间', 'err');
      return;
    }
    if (!Number.isInteger(adminCookieTtl) || adminCookieTtl < 1 || adminCookieTtl > 8760) {
      showToast('管理员登录有效期需在 1 ~ 8760 小时（1 小时 ~ 1 年）之间', 'err');
      return;
    }
    if (!Number.isInteger(maxExt) || maxExt < 0 || maxExt > 32) {
      showToast('扩展屏上限需在 0 ~ 32 之间', 'err');
      return;
    }
    if (!Number.isInteger(lockDelay) || lockDelay < 0 || lockDelay > 3600) {
      showToast('锁屏延迟执行需在 0 ~ 3600 秒之间', 'err');
      return;
    }
    if (!Number.isInteger(autoLock) || autoLock < 0 || autoLock > 3600) {
      showToast('退出自动锁屏需在 0 ~ 3600 秒之间', 'err');
      return;
    }
    if (
      !Number.isInteger(main) || main < 100 || main > 5000 ||
      !Number.isInteger(cursor) || cursor < 8 || cursor > 200 ||
      !Number.isInteger(usb) || usb < 250 || usb > 30000 ||
      !Number.isInteger(admin) || admin < 500 || admin > 30000
    ) {
      showToast('轮询参数超出允许范围', 'err');
      return;
    }

    const payload: Record<string, unknown> = {};
    if (portIdle !== Number(serverDraft.portIdleSecs)) payload.port_idle_close_secs = portIdle;
    if (wifiSendTimeout !== Number(serverDraft.wifiSendTimeoutSecs)) {
      payload.wifi_send_timeout_secs = wifiSendTimeout;
    }
    if (adminCookieTtl !== Number(serverDraft.adminCookieTtlHours)) {
      payload.admin_cookie_ttl_hours = adminCookieTtl;
    }
    if (maxExt !== Number(serverDraft.maxExt)) payload.max_extended_screens = maxExt;
    if (draft.ffmpegPath.trim() !== serverDraft.ffmpegPath.trim()) payload.ffmpeg_path = draft.ffmpegPath.trim();
    if (draft.shotDir.trim() !== serverDraft.shotDir.trim()) payload.screenshot_dir = draft.shotDir.trim();
    if (lockDelay !== Number(serverDraft.lockDelay)) payload.lock_delay_secs = lockDelay;
    if (autoLock !== Number(serverDraft.autoLock)) payload.auto_lock_on_disconnect_secs = autoLock;
    if (
      main !== Number(serverDraft.pollMain) ||
      cursor !== Number(serverDraft.pollCursor) ||
      usb !== Number(serverDraft.pollUsb) ||
      admin !== Number(serverDraft.pollAdmin)
    ) {
      payload.main_loop_ms = main;
      payload.cursor_poll_ms = cursor;
      payload.usb_retry_ms = usb;
      payload.admin_poll_ms = admin;
    }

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
        portIdleSecs: String(portIdle),
        wifiSendTimeoutSecs: String(wifiSendTimeout),
        adminCookieTtlHours: String(adminCookieTtl),
        maxExt: String(maxExt),
        ffmpegPath: draft.ffmpegPath.trim(),
        shotDir: draft.shotDir.trim(),
        lockDelay: String(lockDelay),
        autoLock: String(autoLock),
        pollMain: String(main),
        pollCursor: String(cursor),
        pollUsb: String(usb),
        pollAdmin: String(admin),
      });
      const extra = payload.port_idle_close_secs !== undefined
        ? `（空闲关闭：${portIdle === 0 ? '已关闭' : fmtIdleCountdown(portIdle)}）`
        : '';
      const lowPowerNote = s.low_power && payload.main_loop_ms !== undefined
        ? '（当前为省电模式，轮询配置将在退出省电后生效）'
        : '';
      showToast(`全局配置已保存${extra}${lowPowerNote}`, 'ok');
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const lockIpad = (s.lock_action_ipad || 'pause') as LockAction;
  const lockWeb = (s.lock_action_web || 'pause') as LockAction;
  const inputDiagHint = (() => {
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
  })();
  const todayStr = new Date().toISOString().slice(0, 10);
  const effectiveShotBase = draft.shotDir.trim() || s.default_screenshot_dir || '~/Pictures/idis';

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

      <div class="grid">
        {/* Column 1: Paths, limits & session */}
        <div class="stat">
          <div class="label">扩展屏与会话设置</div>
          {inputDiagHint && (
            <div id="inputDiagHint" style={{ color: 'var(--warn)', fontSize: '12px', marginTop: '6px' }}>
              {inputDiagHint}
            </div>
          )}
          {c.tls_enabled && (
            <>
              <div class="row" style={{ marginTop: '10px' }}>
                <span>管理端允许 HTTP：</span>
                <span id="tlsAllowHttpBadge" class={`badge ${s.tls_allow_http ? 'warn' : 'ok'}`}>
                  {s.tls_allow_http ? '已允许' : '仅 HTTPS'}
                </span>
                <button type="button" id="toggleTlsAllowHttpBtn" onClick={() => void toggleTlsAllowHttp()}>
                  {s.tls_allow_http ? '关闭' : '开启'}
                </button>
              </div>
              <div id="tlsAllowHttpHint" style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
                {c.tls_dns_name
                  ? `默认关闭（用 IP 访问管理端将自动跳转 https://${c.tls_dns_name}）；开启后允许用 IP 或自定义域名经明文 HTTP 访问，局域网网页观看端口默认支持明文 HTTP。`
                  : '默认关闭（明文 HTTP 访问将自动跳转 HTTPS）；开启后允许同端口回退明文 HTTP。'}
              </div>
            </>
          )}

          <div class="row" style={{ marginTop: '12px' }}>
            <span>iPad 扩展屏上限：</span>
            <input
              id="maxExtInput"
              type="number"
              min={0}
              max={32}
              style={{ width: '74px', minWidth: '74px' }}
              value={draft.maxExt}
              onInput={(e) => patchDraft({ maxExt: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
            />
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>0 表示不限</span>
          </div>

          <div class="row" style={{ marginTop: '10px' }}>
            <span>截屏保存路径：</span>
            <input
              id="globalScreenshotDirInput"
              type="text"
              placeholder={s.default_screenshot_dir || '留空使用系统默认图片目录'}
              style={{ width: '190px', minWidth: '120px', flex: 1 }}
              value={draft.shotDir}
              onInput={(e) => patchDraft({ shotDir: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
            />
          </div>
          <div id="globalScreenshotDirHint" style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '4px' }}>
            保存示例：<code>{`${effectiveShotBase}/idis-${todayStr}`}</code>
          </div>

          <div style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px dashed var(--border)' }}>
            <div class="row" style={{ justifyContent: 'space-between', marginBottom: '6px' }}>
              <span class="label">保持登录时长（重启后免重新登录）</span>
              <ConfirmButton
                label="注销其他浏览器"
                confirmLabel="确认使其他已登录浏览器失效？"
                className="warn"
                style={{ padding: '2px 8px', fontSize: '11px' }}
                onConfirm={revokeOtherAdminSessions}
              />
            </div>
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
                onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
              />
              <span style={{ color: 'var(--muted)', fontSize: '12px' }}>小时</span>
            </div>
            <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
              重启服务或空闲唤醒后仍保持登录；修改管理员口令或点击右上角退出登录会立即失效。
            </div>
          </div>
        </div>

        {/* Column 2: Lock & Idle Auto-Close Policy */}
        <div class="stat" id="lockPolicyStat">
          <div class="label">锁屏与端口空闲安全策略</div>
          {caps.screen_lock_detection === false && (
            <div id="lockPolicyUnsupportedHint" style={{ color: 'var(--warn)', fontSize: '12px', marginTop: '6px' }}>
              当前系统暂不支持自动检测锁屏状态。
            </div>
          )}
          <div id="lockPolicyControls" class={caps.screen_lock_detection === false ? 'hidden' : undefined}>
            <div class="row" style={{ marginTop: '10px' }}>
              <span>锁屏时 iPad：</span>
              <select
                id="lockActionIpadSel"
                style={{ minWidth: '175px' }}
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
            <div class="row" style={{ marginTop: '8px' }}>
              <span>锁屏时网页：</span>
              <select
                id="lockActionWebSel"
                style={{ minWidth: '175px' }}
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
              <div class="row" id="lockDelayWrap" style={{ marginTop: '8px' }}>
                <span>延迟执行：</span>
                <input
                  id="lockDelayInput"
                  type="number"
                  min={0}
                  max={3600}
                  style={{ width: '68px', minWidth: '68px' }}
                  title="锁屏后延迟多少秒执行，0 为立即"
                  value={draft.lockDelay}
                  onInput={(e) => patchDraft({ lockDelay: (e.currentTarget as HTMLInputElement).value })}
                  onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
                />
                <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒（0 立即执行）</span>
              </div>
            )}
          </div>
          <div class="row" style={{ marginTop: '8px', paddingTop: '8px', borderTop: '1px dashed var(--border)' }}>
            <span>全部退出后自动锁屏：</span>
            <input
              id="autoLockDisconnectInput"
              type="number"
              min={0}
              max={3600}
              style={{ width: '68px', minWidth: '68px' }}
              title="网页主控和 iPad 全部退出后延迟多少秒自动锁屏，0 为关闭"
              value={draft.autoLock}
              onInput={(e) => patchDraft({ autoLock: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
            />
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒（0 关闭）</span>
            {typeof s.auto_lock_remaining_secs === 'number' && s.auto_lock_remaining_secs > 0 && (
              <span class="badge warn" id="autoLockCountdownBadge">
                将在 {s.auto_lock_remaining_secs}s 后锁屏
              </span>
            )}
          </div>

          <div style={{ marginTop: '10px', paddingTop: '10px', borderTop: '1px dashed var(--border)' }}>
            <div class="label" style={{ marginBottom: '6px' }}>无连接超时自动关闭对外端口</div>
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
                onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
              />
              <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
            </div>
          </div>

          <div style={{ marginTop: '10px', paddingTop: '10px', borderTop: '1px dashed var(--border)' }}>
            <div class="label" style={{ marginBottom: '6px' }}>Wi-Fi 写超时断连容忍（防瞬断踢下线）</div>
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
                onKeyDown={(e) => { if (e.key === 'Enter') void saveAllGlobalConfig(); }}
              />
              <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
            </div>
            <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
              单帧写出阻塞超过该阈值时主动断开重连以防半帧卡死；若偶发 5~10 秒 Wi-Fi 抖动断连可适当调高（即时生效）。
            </div>
          </div>

          <div
            id="powerPolicySection"
            style={{ marginTop: '10px', paddingTop: '10px', borderTop: '1px dashed var(--border)' }}
          >
            <div class="row" style={{ justifyContent: 'space-between', marginBottom: '6px', gap: '6px' }}>
              <span class="label">电源状态联动（拔掉电源关端口 · 充电开端口）</span>
              {powerStatus && (
                <span
                  id="powerSourceBadge"
                  class={`badge ${
                    !powerStatus.supported
                      ? 'info'
                      : powerStatus.source === 'battery'
                        ? 'warn'
                        : powerStatus.has_battery
                          ? 'ok'
                          : 'info'
                  }`}
                >
                  {!powerStatus.supported
                    ? '暂不支持电源检测'
                    : powerStatus.source === 'battery'
                      ? `电池供电${typeof powerStatus.battery_percent === 'number' ? ` · ${powerStatus.battery_percent}%` : ''}`
                      : !powerStatus.has_battery
                        ? '外接电源（无电池）'
                        : powerStatus.is_charging
                          ? `外接电源 · 充电中${typeof powerStatus.battery_percent === 'number' ? ` ${powerStatus.battery_percent}%` : ''}`
                          : `外接电源${typeof powerStatus.battery_percent === 'number' ? ` · ${powerStatus.battery_percent}%` : ''}`}
                </span>
              )}
            </div>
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
                      checked && !powerPolicy.toggle_ipad_wifi && !powerPolicy.toggle_web_sharing;
                    void savePowerPolicy(
                      {
                        enabled: checked,
                        toggle_ipad_wifi: autoBoth ? true : powerPolicy.toggle_ipad_wifi,
                        toggle_web_sharing: autoBoth ? true : powerPolicy.toggle_web_sharing,
                      },
                      checked ? '已开启电源状态联动' : '已关闭电源状态联动',
                    );
                  }}
                />
                <strong>开启电源联动</strong>
              </label>
              <label
                class="row"
                style={{
                  gap: '5px',
                  fontSize: '12px',
                  cursor: 'pointer',
                  opacity: powerPolicy.enabled ? 1 : 0.65,
                }}
              >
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
              <label
                class="row"
                style={{
                  gap: '5px',
                  fontSize: '12px',
                  cursor: 'pointer',
                  opacity: powerPolicy.enabled ? 1 : 0.65,
                }}
              >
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
            </div>
            <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
              拔掉电源时自动关闭勾选的端口，重新插电开始充电时自动打开；仅在电源切换瞬间触发，不干扰平时手动开关。
              {powerStatus?.last_action ? ` 最近联动：${powerStatus.last_action}。` : ''}
            </div>
          </div>
        </div>
      </div>

      {/* Collapsible Advanced / Expert Settings (Active Polling + FFmpeg Path) */}
      <details class="adv-section" id="globalAdvSection" style={{ marginTop: '12px' }}>
        <summary>
          <span>进阶参数（活跃轮询策略{!isMac ? ' / FFmpeg 路径' : ''}）</span>
          <span style={{ fontWeight: 400, fontSize: '11px' }}>
            {activePollPreset === 'responsive'
              ? '极速响应'
              : activePollPreset === 'eco'
                ? '省电低频'
                : activePollPreset === 'balanced'
                  ? '默认均衡'
                  : '自定义轮询'}
          </span>
        </summary>
        <div class="adv-section-body">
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
          <div class="row" style={{ gap: '12px' }}>
            <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
              <span>主循环：</span>
              <input
                id="pollMainLoopInput"
                type="number"
                min={100}
                max={5000}
                style={{ width: '74px', minWidth: '72px' }}
                value={draft.pollMain}
                onInput={(e) => patchDraft({ pollMain: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </label>
            <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
              <span>光标采样：</span>
              <input
                id="pollCursorInput"
                type="number"
                min={8}
                max={200}
                style={{ width: '74px', minWidth: '72px' }}
                value={draft.pollCursor}
                onInput={(e) => patchDraft({ pollCursor: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </label>
            <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
              <span>USB 重试：</span>
              <input
                id="pollUsbRetryInput"
                type="number"
                min={250}
                max={30000}
                style={{ width: '74px', minWidth: '72px' }}
                value={draft.pollUsb}
                onInput={(e) => patchDraft({ pollUsb: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </label>
            <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
              <span>后台刷新：</span>
              <input
                id="pollAdminInput"
                type="number"
                min={500}
                max={30000}
                style={{ width: '74px', minWidth: '72px' }}
                value={draft.pollAdmin}
                onInput={(e) => patchDraft({ pollAdmin: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ color: 'var(--muted)' }}>ms</span>
            </label>
          </div>
          {!isMac && (
            <div class="row" style={{ gap: '8px' }}>
              <span style={{ fontSize: '12px' }}>FFmpeg 路径：</span>
              <input
                id="ffmpegPathInput"
                type="text"
                placeholder="ffmpeg（留空自动查找）"
                style={{ width: '220px', minWidth: '140px', flex: 1 }}
                value={draft.ffmpegPath}
                onInput={(e) => patchDraft({ ffmpegPath: (e.currentTarget as HTMLInputElement).value })}
              />
              {caps.ffmpeg_resolved_path && (
                <span style={{ color: 'var(--muted)', fontSize: '11px' }}>
                  当前：<code>{String(caps.ffmpeg_resolved_path)}</code>
                </span>
              )}
            </div>
          )}
        </div>
      </details>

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
