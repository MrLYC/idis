import { apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, LockAction } from '../types';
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
  const s = state.settings;
  const c = state.connection || {};
  const caps = state.host.capabilities || {};
  const isMac = state.host.os === 'macos';
  const p = state.polling || s.polling || { main_loop_ms: 250, cursor_poll_ms: 8, usb_retry_ms: 1000, admin_poll_ms: 2000 };

  const serverDraft = {
    portIdleSecs: String(s.port_idle_close_secs ?? c.port_idle_close_secs ?? 0),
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

  const toggleAllowInput = async () => {
    const next = !s.allow_input;
    const r = await apiPost('/api/admin/settings', { allow_input: next });
    if (!r.ok) { showToast(r.data?.error || '切换远程控屏失败', 'err'); return; }
    showToast(next ? '已允许远程键鼠控屏' : '已切换为仅观看模式', 'ok');
    await onRefresh();
  };

  const toggleLowPower = async () => {
    const next = !s.low_power;
    const r = await apiPost('/api/admin/settings', { low_power: next });
    if (!r.ok) { showToast(r.data?.error || '切换省电模式失败', 'err'); return; }
    showToast(next ? '已开启极简省电模式' : '已关闭省电模式', 'ok');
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

  const resetPollingDefaults = async () => {
    const r = await apiPost('/api/admin/settings', { reset_polling: true });
    if (!r.ok) { showToast(r.data?.error || '重置轮询策略失败', 'err'); return; }
    markSaved({
      ...draft,
      pollMain: '250',
      pollCursor: '8',
      pollUsb: '1000',
      pollAdmin: '2000',
    });
    showToast('已恢复默认轮询策略', 'ok');
    await onRefresh();
  };

  const revokeOtherAdminSessions = async () => {
    const r = await apiPost('/api/admin/settings', { revoke_all_admin_sessions: true });
    if (!r.ok) { showToast(r.data?.error || '注销其他浏览器失败', 'err'); return; }
    showToast('已轮换签名密钥，其他已登录浏览器需重新输入口令', 'ok');
    await onRefresh();
  };

  const saveAllGlobalConfig = async () => {
    const portIdle = Number(draft.portIdleSecs);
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

    const r = await apiPost('/api/admin/settings', payload);
    if (!r.ok) {
      showToast(r.data?.error || '保存全局配置失败', 'err');
      return;
    }
    markSaved({
      ...draft,
      portIdleSecs: String(portIdle),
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
    showToast(`全局配置已保存并生效${extra}`, 'ok');
    await onRefresh();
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
    <div class="card" id="globalConfigCard">
      <h2>
        <span class="row">
          <span>全局配置</span>
          {dirty && <span class="badge warn" id="globalDirtyBadge">待保存</span>}
        </span>
        {s.host_screen_locked && (
          <span id="hostLockBadge" class={`badge ${s.host_lock_enforced ? 'err' : 'warn'}`}>
            {s.host_lock_enforced ? '主机已锁屏 · 策略已生效' : '主机已锁屏（延迟计时中）'}
          </span>
        )}
      </h2>

      <div class="grid">
        {/* Column 1: Permissions, power & limits */}
        <div class="stat">
          <div class="label">权限与运行模式</div>
          <div class="row" style={{ marginTop: '10px' }}>
            <span>远程键鼠控屏：</span>
            <span id="inputBadge" class={`badge ${s.allow_input ? 'warn' : 'ok'}`}>
              {s.allow_input ? '已允许' : '仅观看'}
            </span>
            <button type="button" id="toggleInputBtn" onClick={() => void toggleAllowInput()}>
              {s.allow_input ? '关闭' : '开启'}
            </button>
          </div>
          {inputDiagHint && (
            <div id="inputDiagHint" style={{ color: 'var(--warn)', fontSize: '12px', marginTop: '4px' }}>
              {inputDiagHint}
            </div>
          )}
          <div class="row" style={{ marginTop: '10px' }}>
            <span>极简省电模式：</span>
            <span id="lowPowerBadge" class={`badge ${s.low_power ? 'ok' : 'info'}`}>
              {s.low_power ? '已开启' : '关闭'}
            </span>
            <button type="button" id="toggleLowPowerBtn" onClick={() => void toggleLowPower()}>
              {s.low_power ? '关闭' : '开启'}
            </button>
          </div>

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
              <span class="label">管理后台登录有效期（跨重启 / 按需唤醒免登录）</span>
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
              使用本地持久签名密钥签发 HttpOnly Cookie；重启或空闲唤醒后仍保持登录，修改管理员口令或点右上角退出会立即失效。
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
            <ConfirmButton
              label="恢复默认轮询"
              confirmLabel="确认恢复默认？"
              className="warn"
              style={{ padding: '4px 10px', fontSize: '12px' }}
              onConfirm={resetPollingDefaults}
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
            onClick={() => void saveAllGlobalConfig()}
          >
            保存全局配置
          </button>
          <button type="button" id="btnDiscardGlobalConfig" disabled={!dirty} onClick={reset}>
            放弃修改
          </button>
        </span>
      </div>
    </div>
  );
}
