import { apiPost } from '../api';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, LockAction } from '../types';

interface GlobalConfigCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const POLLING_PRESETS = [
  { key: 'responsive', label: '极速响应', main: 100, cursor: 8, usb: 500, admin: 1000 },
  { key: 'balanced', label: '默认均衡', main: 250, cursor: 8, usb: 1000, admin: 2000 },
  { key: 'eco', label: '省电低频', main: 500, cursor: 50, usb: 3000, admin: 5000 },
] as const;

export function GlobalConfigCard({ state, syncGen = 0, onRefresh }: GlobalConfigCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const caps = state.host.capabilities || {};
  const p = state.polling || s.polling || { main_loop_ms: 250, cursor_poll_ms: 8, usb_retry_ms: 1000, admin_poll_ms: 2000 };

  const extDraft = useServerDraft({ maxExt: String(s.max_extended_screens ?? 2) }, syncGen);
  const ffmpegDraft = useServerDraft({ path: s.ffmpeg_path || '' }, syncGen);
  const shotDirDraft = useServerDraft({ dir: s.screenshot_dir || '' }, syncGen);
  const lockDelayDraft = useServerDraft({ delay: String(s.lock_delay_secs ?? 10) }, syncGen);
  const autoLockDraft = useServerDraft({ autoLock: String(s.auto_lock_on_disconnect_secs ?? 0) }, syncGen);
  const pollDraft = useServerDraft({
    main: String(p.main_loop_ms ?? 250),
    cursor: String(p.cursor_poll_ms ?? 8),
    usb: String(p.usb_retry_ms ?? 1000),
    admin: String(p.admin_poll_ms ?? 2000),
  }, syncGen);

  const activePollPreset = POLLING_PRESETS.find(
    (pr) =>
      String(pr.main) === pollDraft.draft.main &&
      String(pr.cursor) === pollDraft.draft.cursor &&
      String(pr.usb) === pollDraft.draft.usb &&
      String(pr.admin) === pollDraft.draft.admin,
  )?.key;

  const toggleAllowInput = async () => {
    const next = !s.allow_input;
    const r = await apiPost('/api/admin/settings', { allow_input: next });
    if (!r.ok) { showToast(r.data?.error || '切换远程输入失败', 'err'); return; }
    showToast(next ? '已允许远程键鼠输入' : '已切换为仅显示模式', 'ok');
    await onRefresh();
  };

  const toggleLowPower = async () => {
    const next = !s.low_power;
    const r = await apiPost('/api/admin/settings', { low_power: next });
    if (!r.ok) { showToast(r.data?.error || '切换低电量模式失败', 'err'); return; }
    showToast(next ? '已开启低电量省电模式' : '已关闭低电量模式', 'ok');
    await onRefresh();
  };

  const saveMaxExt = async () => {
    const val = Number(extDraft.draft.maxExt);
    if (!Number.isInteger(val) || val < 0 || val > 32) {
      showToast('扩展屏上限需在 0 ~ 32 之间', 'err');
      return;
    }
    const r = await apiPost('/api/admin/settings', { max_extended_screens: val });
    if (!r.ok) { showToast(r.data?.error || '更新扩展屏上限失败', 'err'); return; }
    extDraft.markSaved({ maxExt: String(val) });
    showToast(`扩展屏上限已更新为 ${val === 0 ? '不限' : val}`, 'ok');
    await onRefresh();
  };

  const saveFfmpeg = async () => {
    const val = ffmpegDraft.draft.path.trim();
    const r = await apiPost('/api/admin/settings', { ffmpeg_path: val });
    if (!r.ok) { showToast(r.data?.error || '更新 FFmpeg 路径失败', 'err'); return; }
    ffmpegDraft.markSaved({ path: val });
    showToast('FFmpeg 路径已保存', 'ok');
    await onRefresh();
  };

  const saveScreenshotDir = async () => {
    const val = shotDirDraft.draft.dir.trim();
    const r = await apiPost('/api/admin/settings', { screenshot_dir: val });
    if (!r.ok) { showToast(r.data?.error || '更新截屏路径失败', 'err'); return; }
    shotDirDraft.markSaved({ dir: val });
    showToast(val ? `截屏保存路径已设为 ${val}` : '已恢复系统默认截屏目录', 'ok');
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

  const saveLockDelay = async () => {
    const val = Number(lockDelayDraft.draft.delay);
    if (!Number.isInteger(val) || val < 0 || val > 3600) {
      showToast('延迟执行秒数需在 0 ~ 3600 之间', 'err');
      return;
    }
    const r = await apiPost('/api/admin/settings', { lock_delay_secs: val });
    if (!r.ok) { showToast(r.data?.error || '保存延迟秒数失败', 'err'); return; }
    lockDelayDraft.markSaved({ delay: String(val) });
    showToast(val === 0 ? '锁屏策略已设为立即执行' : `锁屏延迟执行已设为 ${val} 秒`, 'ok');
    await onRefresh();
  };

  const saveAutoLock = async () => {
    const val = Number(autoLockDraft.draft.autoLock);
    if (!Number.isInteger(val) || val < 0 || val > 3600) {
      showToast('退出自动锁屏需在 0 ~ 3600 秒之间', 'err');
      return;
    }
    const r = await apiPost('/api/admin/settings', { auto_lock_on_disconnect_secs: val });
    if (!r.ok) { showToast(r.data?.error || '保存退出自动锁屏失败', 'err'); return; }
    autoLockDraft.markSaved({ autoLock: String(val) });
    showToast(val === 0 ? '已关闭退出自动锁屏' : `退出自动锁屏已设为 ${val} 秒`, 'ok');
    await onRefresh();
  };

  const resetPollingDefaults = async () => {
    const r = await apiPost('/api/admin/settings', { reset_polling: true });
    if (!r.ok) { showToast(r.data?.error || '重置轮询策略失败', 'err'); return; }
    pollDraft.markSaved({ main: '250', cursor: '8', usb: '1000', admin: '2000' });
    showToast('已恢复默认轮询策略', 'ok');
    await onRefresh();
  };

  const savePolling = async (override?: { main: number; cursor: number; usb: number; admin: number }) => {
    const main = override ? override.main : Number(pollDraft.draft.main);
    const cursor = override ? override.cursor : Number(pollDraft.draft.cursor);
    const usb = override ? override.usb : Number(pollDraft.draft.usb);
    const admin = override ? override.admin : Number(pollDraft.draft.admin);
    if (
      !Number.isInteger(main) || main < 100 || main > 5000 ||
      !Number.isInteger(cursor) || cursor < 8 || cursor > 200 ||
      !Number.isInteger(usb) || usb < 250 || usb > 30000 ||
      !Number.isInteger(admin) || admin < 500 || admin > 30000
    ) {
      showToast('轮询参数超出允许范围', 'err');
      return;
    }
    const r = await apiPost('/api/admin/settings', {
      main_loop_ms: main,
      cursor_poll_ms: cursor,
      usb_retry_ms: usb,
      admin_poll_ms: admin,
    });
    if (!r.ok) { showToast(r.data?.error || '保存轮询策略失败', 'err'); return; }
    pollDraft.markSaved({
      main: String(main),
      cursor: String(cursor),
      usb: String(usb),
      admin: String(admin),
    });
    showToast('活跃轮询策略已更新', 'ok');
    await onRefresh();
  };

  const lockIpad = (s.lock_action_ipad || 'pause') as LockAction;
  const lockWeb = (s.lock_action_web || 'pause') as LockAction;
  const inputDiagHint = (() => {
    if (caps.accessibility_permission_required && !caps.accessibility_granted) {
      return '⚠ 尚未授予 macOS「辅助功能」权限，远程触控与键鼠输入将被系统忽略（请在顶部横幅授权）。';
    }
    if (caps.input_injection === false) {
      return '当前主机平台暂不支持远程键鼠输入注入（仅支持观看）。';
    }
    if (s.input_stats && (s.input_stats.dropped_no_permission || 0) > 0) {
      return `已丢弃 ${s.input_stats.dropped_no_permission} 次无权限输入事件，请检查系统辅助功能授权。`;
    }
    return '';
  })();
  const todayStr = new Date().toISOString().slice(0, 10);
  const effectiveShotBase = shotDirDraft.draft.dir.trim() || s.default_screenshot_dir || '~/Pictures/idis';

  return (
    <div class="card" id="globalConfigCard">
      <h2>
        <span>全局配置</span>
        {s.host_screen_locked && (
          <span id="hostLockBadge" class={`badge ${s.host_lock_enforced ? 'err' : 'warn'}`}>
            {s.host_lock_enforced ? '主机已锁屏 · 策略已生效' : '主机已锁屏（延迟计时中）'}
          </span>
        )}
      </h2>
      <div class="grid">
        {/* Column 1: Permissions, paths & modes */}
        <div class="stat">
          <div class="label">权限、路径与运行模式</div>
          <div class="row" style={{ marginTop: '10px' }}>
            <span>远程键鼠输入：</span>
            <span id="inputBadge" class={`badge ${s.allow_input ? 'warn' : 'ok'}`}>
              {s.allow_input ? '允许控制' : '仅显示'}
            </span>
            <button type="button" id="toggleInputBtn" onClick={() => void toggleAllowInput()}>切换</button>
          </div>
          {inputDiagHint && (
            <div id="inputDiagHint" style={{ color: 'var(--warn)', fontSize: '12px', marginTop: '4px' }}>
              {inputDiagHint}
            </div>
          )}
          {s.input_stats && (s.input_stats.received || 0) > 0 && (
            <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
              输入统计：收到 {s.input_stats.received ?? 0} · 注入 {s.input_stats.injected ?? 0}
              {(s.input_stats.dropped_no_permission || 0) > 0 && ` · 无权限丢弃 ${s.input_stats.dropped_no_permission}`}
              {(s.input_stats.gestures_triggered || 0) > 0 && ` · 手势 ${s.input_stats.gestures_triggered}`}
            </div>
          )}
          <div class="row" style={{ marginTop: '10px' }}>
            <span>低电量模式：</span>
            <span id="lowPowerBadge" class={`badge ${s.low_power ? 'ok' : 'info'}`}>
              {s.low_power ? '开启' : '关闭'}
            </span>
            <button type="button" id="toggleLowPowerBtn" onClick={() => void toggleLowPower()}>切换</button>
          </div>
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '6px' }}>
            开启后仅允许已受信设备自动连接，关闭网页观看与 P2P，切换 4M/15fps 省电规格并降低后台轮询
          </div>
          <div class="row" style={{ marginTop: '10px' }}>
            <span>扩展屏上限：</span>
            <input
              id="maxExtInput"
              type="number"
              min={0}
              max={32}
              style={{ width: '74px', minWidth: '74px' }}
              value={extDraft.draft.maxExt}
              onInput={(e) => extDraft.patchDraft({ maxExt: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void saveMaxExt(); }}
            />
            <button type="button" class={extDraft.dirty ? 'primary' : undefined} onClick={() => void saveMaxExt()}>保存</button>
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>0 表示不限</span>
          </div>
          <div class="row" style={{ marginTop: '10px' }}>
            <span>FFmpeg 路径：</span>
            <input
              id="ffmpegPathInput"
              type="text"
              placeholder="ffmpeg（留空从 PATH 查找）"
              style={{ width: '190px', minWidth: '120px', flex: 1 }}
              value={ffmpegDraft.draft.path}
              onInput={(e) => ffmpegDraft.patchDraft({ path: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void saveFfmpeg(); }}
            />
            <button type="button" class={ffmpegDraft.dirty ? 'primary' : undefined} onClick={() => void saveFfmpeg()}>保存</button>
          </div>
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '4px' }}>
            Linux / Windows 采集与编码可执行文件路径（留空默认 ffmpeg，新建连接时生效）
            {state.host.capabilities?.ffmpeg_resolved_path && (
              <> · 当前解析：<code>{String(state.host.capabilities.ffmpeg_resolved_path)}</code></>
            )}
          </div>
          <div class="row" style={{ marginTop: '10px' }}>
            <span>截屏保存路径：</span>
            <input
              id="globalScreenshotDirInput"
              type="text"
              placeholder={s.default_screenshot_dir || '留空使用系统默认图片目录'}
              style={{ width: '190px', minWidth: '120px', flex: 1 }}
              value={shotDirDraft.draft.dir}
              onInput={(e) => shotDirDraft.patchDraft({ dir: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void saveScreenshotDir(); }}
            />
            <button type="button" class={shotDirDraft.dirty ? 'primary' : undefined} onClick={() => void saveScreenshotDir()}>保存</button>
          </div>
          <div id="globalScreenshotDirHint" style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '4px' }}>
            手势截屏与持续截屏共用此路径，保存示例：<code>{`${effectiveShotBase}/idis-${todayStr}`}</code>
          </div>
        </div>

        {/* Column 2: Lock Policy */}
        <div class="stat" id="lockPolicyStat">
          <div class="label">锁屏后策略</div>
          {state.host.capabilities?.screen_lock_detection === false && (
            <div id="lockPolicyUnsupportedHint" style={{ color: 'var(--warn)', fontSize: '12px', marginTop: '6px' }}>
              当前系统环境暂不支持自动检测锁屏状态（以下锁屏联动策略不会自动触发）。
            </div>
          )}
          <div id="lockPolicyControls" class={caps.screen_lock_detection === false ? 'hidden' : undefined}>
            <div class="row" style={{ marginTop: '10px' }}>
              <span>iPad：</span>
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
              <span>网页端：</span>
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
                  value={lockDelayDraft.draft.delay}
                  onInput={(e) => lockDelayDraft.patchDraft({ delay: (e.currentTarget as HTMLInputElement).value })}
                  onKeyDown={(e) => { if (e.key === 'Enter') void saveLockDelay(); }}
                />
                <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
                <button type="button" class={lockDelayDraft.dirty ? 'primary' : undefined} onClick={() => void saveLockDelay()}>保存</button>
              </div>
            )}
            <div class="row" style={{ marginTop: '8px', paddingTop: '8px', borderTop: '1px dashed var(--border)' }}>
              <span title="网页主控端和 iPad 全部退出后，延迟指定秒数自动锁定主机屏幕（0 表示关闭）">退出自动锁屏：</span>
              <input
                id="autoLockDisconnectInput"
                type="number"
                min={0}
                max={3600}
                style={{ width: '68px', minWidth: '68px' }}
                title="网页主控和 iPad 全部退出后延迟多少秒自动锁屏，0 为关闭"
                value={autoLockDraft.draft.autoLock}
                onInput={(e) => autoLockDraft.patchDraft({ autoLock: (e.currentTarget as HTMLInputElement).value })}
                onKeyDown={(e) => { if (e.key === 'Enter') void saveAutoLock(); }}
              />
              <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
              <button type="button" class={autoLockDraft.dirty ? 'primary' : undefined} onClick={() => void saveAutoLock()}>保存</button>
              {typeof s.auto_lock_remaining_secs === 'number' && s.auto_lock_remaining_secs > 0 && (
                <span class="badge warn" id="autoLockCountdownBadge">
                  将在 {s.auto_lock_remaining_secs}s 后锁屏
                </span>
              )}
            </div>
            <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '4px' }}>
              网页主控与 iPad 均退出后延迟自动锁屏（0 为关闭，重新连接即取消）
            </div>
          </div>
        </div>

        {/* Column 3: Active Polling */}
        <div class="stat">
          <div class="label">活跃轮询策略</div>
          <div class="row" style={{ marginTop: '8px' }}>
            <SkuChips
              id="pollingPresetChips"
              options={POLLING_PRESETS.map((pr) => ({ value: pr.key, label: pr.label }))}
              selected={activePollPreset}
              onSelect={(k) => {
                const pr = POLLING_PRESETS.find((x) => x.key === k);
                if (pr) {
                  pollDraft.setDraft({
                    main: String(pr.main),
                    cursor: String(pr.cursor),
                    usb: String(pr.usb),
                    admin: String(pr.admin),
                  });
                }
              }}
            />
            <button
              type="button"
              onClick={() => void resetPollingDefaults()}
            >
              重置默认
            </button>
          </div>
          <div class="row" style={{ marginTop: '8px' }}>
            <span style={{ minWidth: '92px' }}>主循环检查：</span>
            <input
              id="pollMainLoopInput"
              type="number"
              min={100}
              max={5000}
              style={{ width: '76px', minWidth: '74px' }}
              value={pollDraft.draft.main}
              onInput={(e) => pollDraft.patchDraft({ main: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void savePolling(); }}
            />
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>ms</span>
          </div>
          <div class="row" style={{ marginTop: '6px' }}>
            <span style={{ minWidth: '92px' }}>远程光标采样：</span>
            <input
              id="pollCursorInput"
              type="number"
              min={8}
              max={200}
              style={{ width: '76px', minWidth: '74px' }}
              value={pollDraft.draft.cursor}
              onInput={(e) => pollDraft.patchDraft({ cursor: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void savePolling(); }}
            />
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>ms</span>
          </div>
          <div class="row" style={{ marginTop: '6px' }}>
            <span style={{ minWidth: '92px' }}>USB 重试：</span>
            <input
              id="pollUsbRetryInput"
              type="number"
              min={250}
              max={30000}
              style={{ width: '76px', minWidth: '74px' }}
              value={pollDraft.draft.usb}
              onInput={(e) => pollDraft.patchDraft({ usb: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void savePolling(); }}
            />
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>ms</span>
          </div>
          <div class="row" style={{ marginTop: '6px' }}>
            <span style={{ minWidth: '92px' }}>网页后台刷新：</span>
            <input
              id="pollAdminInput"
              type="number"
              min={500}
              max={30000}
              style={{ width: '76px', minWidth: '74px' }}
              value={pollDraft.draft.admin}
              onInput={(e) => pollDraft.patchDraft({ admin: (e.currentTarget as HTMLInputElement).value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void savePolling(); }}
            />
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>ms</span>
            <button type="button" class={`primary${pollDraft.dirty ? ' pulse' : ''}`} onClick={() => void savePolling()}>保存</button>
          </div>
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '6px' }}>
            仅在有活跃连接或打开后台时生效；零连接待机自动进入零唤醒深睡。
          </div>
        </div>
      </div>
    </div>
  );
}
