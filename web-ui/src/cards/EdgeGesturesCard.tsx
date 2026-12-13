import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, GestureActionKind, GesturesConfig, GestureSlotConfig } from '../types';

interface EdgeGesturesCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const DEFAULT_GESTURES: GesturesConfig = {
  enabled: false,
  edge_zone_pct: 8,
  min_swipe_pct: 6,
  move_cursor_on_hotkey: false,
  left_top_swipe_right: { kind: 'hotkey', keys: 'ctrl+left' },
  left_bottom_swipe_right: { kind: 'hotkey', keys: 'cmd+tab' },
  right_top_swipe_left: { kind: 'toggle_pause' },
  right_bottom_swipe_left: { kind: 'toggle_input' },
};

const EDGE_ZONE_PRESETS = [
  { value: 5, label: '5% 窄' },
  { value: 8, label: '8% 推荐' },
  { value: 12, label: '12% 宽松' },
  { value: 15, label: '15% 宽' },
];

const MIN_SWIPE_PRESETS = [
  { value: 4, label: '4% 轻滑' },
  { value: 6, label: '6% 推荐' },
  { value: 10, label: '10% 防误触' },
  { value: 15, label: '15% 长滑' },
];

type SlotKey =
  | 'left_top_swipe_right'
  | 'left_bottom_swipe_right'
  | 'right_top_swipe_left'
  | 'right_bottom_swipe_left';

const SLOTS: { key: SlotKey; edge: 'left' | 'right'; label: string }[] = [
  { key: 'left_top_swipe_right', edge: 'left', label: '左上' },
  { key: 'right_top_swipe_left', edge: 'right', label: '右上' },
  { key: 'left_bottom_swipe_right', edge: 'left', label: '左下' },
  { key: 'right_bottom_swipe_left', edge: 'right', label: '右下' },
];

const QUICK_HOTKEYS_MAC = [
  { keys: 'ctrl+left', label: '左桌面' },
  { keys: 'ctrl+right', label: '右桌面' },
  { keys: 'ctrl+up', label: '调度中心' },
  { keys: 'cmd+tab', label: '切应用' },
  { keys: 'cmd+space', label: '聚焦搜索' },
];

const QUICK_HOTKEYS_NON_MAC = [
  { keys: 'alt+tab', label: '切应用' },
  { keys: 'ctrl+alt+left', label: '左桌面' },
  { keys: 'ctrl+alt+right', label: '右桌面' },
  { keys: 'ctrl+c', label: '复制' },
  { keys: 'ctrl+v', label: '粘贴' },
];

function sanitizeSlotAction(cfg: GestureSlotConfig | undefined): GestureSlotConfig {
  const kind = cfg?.kind || 'none';
  if (kind === 'hotkey') {
    return {
      kind: 'hotkey',
      keys: (cfg?.keys || 'ctrl+left').trim(),
      ...(typeof cfg?.move_cursor_to_ipad === 'boolean'
        ? { move_cursor_to_ipad: cfg.move_cursor_to_ipad }
        : {}),
    };
  }
  if (kind === 'toggle_auto_screenshot') {
    return {
      kind: 'toggle_auto_screenshot',
      use_ipad_screen: cfg?.use_ipad_screen !== false,
    };
  }
  if (kind === 'apply_preset') {
    return {
      kind: 'apply_preset',
      preset: (cfg?.preset || '').trim(),
    };
  }
  if (kind === 'scroll') {
    const delta = Number(cfg?.delta);
    return {
      kind: 'scroll',
      delta: Number.isFinite(delta) && delta !== 0 ? Math.max(-1000, Math.min(1000, Math.round(delta))) : -180,
    };
  }
  return { kind };
}

export function EdgeGesturesCard({ state, syncGen = 0, onRefresh }: EdgeGesturesCardProps) {
  const showToast = useToast();
  const serverGestures: GesturesConfig = state.settings.gestures || state.gestures || DEFAULT_GESTURES;
  const { draft, dirty, setDraft, patchDraft, reset, markSaved } = useServerDraft<GesturesConfig>(serverGestures, syncGen);
  const [deltaInputs, setDeltaInputs] = useState<Partial<Record<SlotKey, string>>>({});
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });

  const presetNames = Array.from(
    new Set([
      ...(state.presets || []).map((p) => p.name),
      ...(state.builtin_presets || []).map((p) => p.name),
    ]),
  );

  const updateSlot = (key: SlotKey, patch: Partial<GestureSlotConfig>) => {
    setDraft((prev) => ({
      ...prev,
      [key]: { ...prev[key], ...patch },
    }));
  };

  const changeSlotKind = (key: SlotKey, nextKind: GestureActionKind) => {
    setDraft((prev) => {
      const cur = prev[key] || { kind: 'none' };
      const presetFallback = presetNames[0] || '日常均衡';
      let next: GestureSlotConfig = { kind: nextKind };
      if (nextKind === 'hotkey') {
        next = {
          kind: 'hotkey',
          keys: cur.keys || 'ctrl+left',
          ...(typeof cur.move_cursor_to_ipad === 'boolean'
            ? { move_cursor_to_ipad: cur.move_cursor_to_ipad }
            : {}),
        };
      } else if (nextKind === 'toggle_auto_screenshot') {
        next = { kind: 'toggle_auto_screenshot', use_ipad_screen: cur.use_ipad_screen !== false };
      } else if (nextKind === 'apply_preset') {
        next = { kind: 'apply_preset', preset: cur.preset || presetFallback };
      } else if (nextKind === 'scroll') {
        next = { kind: 'scroll', delta: cur.delta || -180 };
      }
      return { ...prev, [key]: next };
    });
  };

  const apply = async () => {
    const resolved: GesturesConfig = { ...draft };
    for (const s of SLOTS) {
      const rawStr = deltaInputs[s.key];
      if (resolved[s.key]?.kind === 'scroll' && rawStr !== undefined) {
        const parsed = Number(rawStr);
        if (!Number.isFinite(parsed) || parsed === 0 || parsed < -1000 || parsed > 1000) {
          setMsg({ text: `${s.label} 滚轮幅度需为 -1000 ~ 1000 之间的非零整数`, kind: 'err' });
          return;
        }
        resolved[s.key] = { ...resolved[s.key], delta: Math.round(parsed) };
      }
    }
    const payload: GesturesConfig = {
      ...resolved,
      left_top_swipe_right: sanitizeSlotAction(resolved.left_top_swipe_right),
      left_bottom_swipe_right: sanitizeSlotAction(resolved.left_bottom_swipe_right),
      right_top_swipe_left: sanitizeSlotAction(resolved.right_top_swipe_left),
      right_bottom_swipe_left: sanitizeSlotAction(resolved.right_bottom_swipe_left),
    };
    const r = await apiPost('/api/admin/settings', { gestures: payload });
    if (!r.ok) {
      const err = r.data?.error || '保存边缘手势失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setDeltaInputs({});
    markSaved(payload);
    setMsg({ text: 'iPad 边缘手势已保存并生效', kind: 'ok' });
    showToast('iPad 边缘手势已应用', 'ok');
    await onRefresh();
  };

  const resetToDefaults = async () => {
    const r = await apiPost('/api/admin/settings', { gestures: DEFAULT_GESTURES });
    if (!r.ok) {
      const err = r.data?.error || '恢复边缘手势默认失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setDeltaInputs({});
    markSaved(DEFAULT_GESTURES);
    setMsg({ text: '已恢复边缘手势默认设置', kind: 'ok' });
    showToast('已恢复边缘手势默认设置', 'ok');
    await onRefresh();
  };

  const toggleEnabledInstant = async (nextEnabled: boolean) => {
    const prevEnabled = draft.enabled;
    patchDraft({ enabled: nextEnabled });
    const r = await apiPost('/api/admin/settings', {
      gestures: {
        ...serverGestures,
        enabled: nextEnabled,
        left_top_swipe_right: sanitizeSlotAction(serverGestures.left_top_swipe_right),
        left_bottom_swipe_right: sanitizeSlotAction(serverGestures.left_bottom_swipe_right),
        right_top_swipe_left: sanitizeSlotAction(serverGestures.right_top_swipe_left),
        right_bottom_swipe_left: sanitizeSlotAction(serverGestures.right_bottom_swipe_left),
      },
    });
    if (!r.ok) {
      patchDraft({ enabled: prevEnabled });
      showToast(r.data?.error || '切换边缘手势开关失败', 'err');
      return;
    }
    showToast(nextEnabled ? '已开启 iPad 边缘手势' : '已关闭 iPad 边缘手势', 'ok');
    await onRefresh();
  };

  const quickHotkeys = state.host.os === 'macos' ? QUICK_HOTKEYS_MAC : QUICK_HOTKEYS_NON_MAC;

  const lastG = state.settings.last_gesture;
  const edgeZoneSel = EDGE_ZONE_PRESETS.some((p) => p.value === draft.edge_zone_pct) ? draft.edge_zone_pct : -1;
  const minSwipeSel = MIN_SWIPE_PRESETS.some((p) => p.value === draft.min_swipe_pct) ? draft.min_swipe_pct : -1;

  return (
    <CollapsibleCard
      id="gesturesCard"
      title="iPad 边缘手势"
      actions={
        <>
          {dirty && <span class="badge warn" id="gestureDirtyBadge">待应用</span>}
          <span class={`badge ${serverGestures.enabled ? 'ok' : 'info'}`} id="gestureStatusBadge">
            {serverGestures.enabled ? '已开启' : '未开启'}
          </span>
        </>
      }
    >
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">开关</div>
          <div class="sku-body">
            <SkuChips
              id="gestureEnabledChips"
              options={[
                { value: 'off', label: '关闭' },
                { value: 'on', label: '开启', okStyle: true },
              ]}
              selected={draft.enabled ? 'on' : 'off'}
              onSelect={(v) => void toggleEnabledInstant(v === 'on')}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">热区宽度</div>
          <div class="sku-body">
            <SkuChips
              id="gestureEdgeZoneChips"
              options={EDGE_ZONE_PRESETS}
              selected={edgeZoneSel}
              onSelect={(v) => patchDraft({ edge_zone_pct: Number(v) })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">最短滑动距离</div>
          <div class="sku-body">
            <SkuChips
              id="gestureMinSwipeChips"
              options={MIN_SWIPE_PRESETS}
              selected={minSwipeSel}
              onSelect={(v) => patchDraft({ min_swipe_pct: Number(v) })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">触发快捷键前光标</div>
          <div class="sku-body">
            <SkuChips
              id="gestureMoveCursorChips"
              options={[
                { value: 'off', label: '保持原位' },
                { value: 'on', label: '移到 iPad 屏幕', okStyle: true },
              ]}
              selected={draft.move_cursor_on_hotkey ? 'on' : 'off'}
              onSelect={(v) => patchDraft({ move_cursor_on_hotkey: v === 'on' })}
            />
          </div>
        </div>

        {/* 4-zone grid: directional swipe hints ONLY in .gesture-screen-bar header (AGENTS.md invariant!) */}
        <div class="gesture-screen-frame" style={draft.enabled ? undefined : { opacity: 0.78 }}>
          <div class="gesture-screen-bar">
            <span style={{ color: '#79c0ff' }}>▌ 左侧边缘（向右短滑 →）</span>
            <span class="bar-center">iPad 屏幕四区（上 / 下半屏）</span>
            <span style={{ color: '#7ee787' }}>（← 向左短滑）右侧边缘 ▐</span>
          </div>
          <div class="gesture-grid" id="gestureSlotsGrid">
            {SLOTS.map((slot) => {
              const cfg = draft[slot.key] || { kind: 'none' };
              const effMove = typeof cfg.move_cursor_to_ipad === 'boolean'
                ? cfg.move_cursor_to_ipad
                : !!draft.move_cursor_on_hotkey;
              const slotPresetOpts = cfg.preset && !presetNames.includes(cfg.preset)
                ? [cfg.preset, ...presetNames]
                : (presetNames.length ? presetNames : ['日常均衡']);
              return (
                <div key={slot.key} class={`gesture-slot edge-${slot.edge}`}>
                  <div class="gesture-slot-head">
                    <span class={`gesture-pos-tag ${slot.edge}`}>{slot.label}</span>
                  </div>
                  <select
                    style={{
                      width: '100%',
                      padding: '6px 10px',
                      fontSize: '13px',
                    }}
                    value={cfg.kind}
                    onChange={(e) =>
                      changeSlotKind(slot.key, (e.currentTarget as HTMLSelectElement).value as GestureActionKind)
                    }
                  >
                    <option value="none">无动作</option>
                    <option value="toggle_pause">暂停或恢复投屏</option>
                    <option value="disconnect">彻底断开投屏</option>
                    <option value="toggle_input">开关远程控屏</option>
                    <option value="toggle_low_power">开关省电模式</option>
                    <option value="cycle_preset">循环切换预设</option>
                    <option value="apply_preset">应用指定预设</option>
                    <option value="request_keyframe">立即刷新画面</option>
                    <option value="screenshot">截屏并保存</option>
                    <option value="toggle_auto_screenshot">开关持续截屏</option>
                    <option value="lock_host">锁定电脑屏幕</option>
                    <option value="close_web_sharing">暂停网页观看</option>
                    <option value="toggle_annotation">切换本屏涂鸦</option>
                    <option value="clear_annotations">清空本屏涂鸦</option>
                    <option value="hotkey">触发自定义快捷键</option>
                    <option value="right_click">模拟鼠标右键</option>
                    <option value="scroll">垂直滚轮滚动</option>
                  </select>
                  {cfg.kind === 'hotkey' && (
                    <>
                      <div class="gesture-extra">
                        <input
                          type="text"
                          placeholder="例如 ctrl+left、cmd+tab、space"
                          style={{ flex: 1, minWidth: '150px', padding: '5px 8px', fontSize: '12px' }}
                          value={cfg.keys || ''}
                          onInput={(e) => updateSlot(slot.key, { keys: (e.currentTarget as HTMLInputElement).value })}
                        />
                      </div>
                      <div class="gesture-extra">
                        {quickHotkeys.map((hk) => {
                          const sel = (cfg.keys || '').trim().toLowerCase() === hk.keys;
                          return (
                            <button
                              key={hk.keys}
                              type="button"
                              class={`gesture-quick-chip${sel ? ' selected' : ''}`}
                              aria-pressed={sel ? 'true' : 'false'}
                              onClick={() => updateSlot(slot.key, { keys: hk.keys })}
                            >
                              {hk.label}
                            </button>
                          );
                        })}
                      </div>
                      <div class="gesture-extra" style={{ alignItems: 'center', gap: '6px', marginTop: '2px' }}>
                        <span style={{ fontSize: '11px', color: 'var(--muted)' }}>触发前鼠标：</span>
                        <button
                          type="button"
                          class={`gesture-quick-chip${!effMove ? ' selected' : ''}`}
                          aria-pressed={!effMove ? 'true' : 'false'}
                          onClick={() => updateSlot(slot.key, { move_cursor_to_ipad: false })}
                        >
                          保持原位
                        </button>
                        <button
                          type="button"
                          class={`gesture-quick-chip${effMove ? ' selected-ok' : ''}`}
                          aria-pressed={effMove ? 'true' : 'false'}
                          onClick={() => updateSlot(slot.key, { move_cursor_to_ipad: true })}
                        >
                          移到 iPad 屏幕
                        </button>
                      </div>
                    </>
                  )}
                  {cfg.kind === 'apply_preset' && (
                    <div class="gesture-extra">
                      <select
                        style={{ flex: 1, padding: '6px 10px', fontSize: '12px' }}
                        value={cfg.preset || slotPresetOpts[0]}
                        onChange={(e) => updateSlot(slot.key, { preset: (e.currentTarget as HTMLSelectElement).value })}
                      >
                        {slotPresetOpts.map((name) => (
                          <option key={name} value={name}>{name}</option>
                        ))}
                      </select>
                    </div>
                  )}
                  {cfg.kind === 'scroll' && (() => {
                    const rawDelta = deltaInputs[slot.key] ?? String(cfg.delta ?? -180);
                    const numDelta = Number(rawDelta);
                    const effDelta = Number.isFinite(numDelta) && numDelta !== 0 ? numDelta : (cfg.delta ?? -180);
                    const dirSign = effDelta > 0 ? 1 : -1;
                    const mag = Math.abs(effDelta);
                    return (
                      <div class="gesture-extra">
                        <button
                          type="button"
                          class={`gesture-quick-chip${effDelta > 0 ? ' selected' : ''}`}
                          aria-pressed={effDelta > 0 ? 'true' : 'false'}
                          onClick={() => {
                            const next = Math.max(20, mag || 180);
                            setDeltaInputs((prev) => ({ ...prev, [slot.key]: String(next) }));
                            updateSlot(slot.key, { delta: next });
                          }}
                        >
                          向上滚
                        </button>
                        <button
                          type="button"
                          class={`gesture-quick-chip${effDelta < 0 ? ' selected' : ''}`}
                          aria-pressed={effDelta < 0 ? 'true' : 'false'}
                          onClick={() => {
                            const next = -Math.max(20, mag || 180);
                            setDeltaInputs((prev) => ({ ...prev, [slot.key]: String(next) }));
                            updateSlot(slot.key, { delta: next });
                          }}
                        >
                          向下滚
                        </button>
                        {([
                          { label: '轻', val: 100 },
                          { label: '中', val: 180 },
                          { label: '快', val: 360 },
                        ] as const).map((sp) => (
                          <button
                            key={sp.label}
                            type="button"
                            class={`gesture-quick-chip${mag === sp.val ? ' selected-ok' : ''}`}
                            aria-pressed={mag === sp.val ? 'true' : 'false'}
                            onClick={() => {
                              const next = dirSign * sp.val;
                              setDeltaInputs((prev) => ({ ...prev, [slot.key]: String(next) }));
                              updateSlot(slot.key, { delta: next });
                            }}
                          >
                            {sp.label}
                          </button>
                        ))}
                        <input
                          type="number"
                          min={-1000}
                          max={1000}
                          step={20}
                          style={{ width: '78px', padding: '4px 6px', fontSize: '12px' }}
                          title="滚轮幅度（正数向上，负数向下）"
                          value={rawDelta}
                          onInput={(e) => {
                            const str = (e.currentTarget as HTMLInputElement).value;
                            setDeltaInputs((prev) => ({ ...prev, [slot.key]: str }));
                            const n = Number(str);
                            if (Number.isFinite(n) && n !== 0) {
                              updateSlot(slot.key, { delta: Math.round(n) });
                            }
                          }}
                        />
                      </div>
                    );
                  })()}
                  {cfg.kind === 'toggle_auto_screenshot' && (
                    <div class="gesture-extra" style={{ alignItems: 'center', gap: '6px', marginTop: '2px' }}>
                      <label
                        style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12px', cursor: 'pointer', color: 'var(--text)' }}
                        title="勾选后直接截取当前 iPad 屏幕；取消则使用「持续截屏」卡片中配置的目标屏幕"
                      >
                        <input
                          type="checkbox"
                          checked={cfg.use_ipad_screen !== false}
                          onChange={(e) => updateSlot(slot.key, { use_ipad_screen: (e.currentTarget as HTMLInputElement).checked })}
                        />
                        <span>截取当前 iPad 屏</span>
                      </label>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div class="sku-actions">
          <span class="sku-preview" id="gestureLastTrigger">
            {lastG
              ? `最近触发：${lastG.slot_label || lastG.slot} → ${lastG.action}${lastG.blocked_reason ? `（已拦截：${lastG.blocked_reason}）` : (lastG.detail ? ` (${lastG.detail})` : '')}`
              : '最近触发：暂无'}
          </span>
          <span class="row">
            <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyGestures" onClick={() => void apply()}>
              应用设置
            </button>
            <button
              type="button"
              id="btnDiscardGestures"
              disabled={!dirty}
              onClick={() => { setDeltaInputs({}); reset(); }}
            >
              放弃修改
            </button>
            <ConfirmButton
              label="恢复默认"
              confirmLabel="确认恢复默认？"
              className="warn"
              onConfirm={resetToDefaults}
            />
          </span>
        </div>
      </div>
      {msg.text && <div id="gestureMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}
