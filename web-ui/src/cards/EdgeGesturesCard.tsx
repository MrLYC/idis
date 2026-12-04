import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, GestureActionKind, GesturesConfig, GestureSlotConfig } from '../types';

interface EdgeGesturesCardProps {
  state: AdminState;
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

type SlotKey =
  | 'left_top_swipe_right'
  | 'left_bottom_swipe_right'
  | 'right_top_swipe_left'
  | 'right_bottom_swipe_left';

const SLOTS: { key: SlotKey; edge: 'left' | 'right'; posTag: string; title: string }[] = [
  { key: 'left_top_swipe_right', edge: 'left', posTag: '左上', title: '角' },
  { key: 'right_top_swipe_left', edge: 'right', posTag: '右上', title: '角' },
  { key: 'left_bottom_swipe_right', edge: 'left', posTag: '左下', title: '角' },
  { key: 'right_bottom_swipe_left', edge: 'right', posTag: '右下', title: '角' },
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
      delta: Number.isFinite(delta) && delta !== 0 ? Math.max(-1000, Math.min(1000, Math.round(delta))) : -120,
    };
  }
  return { kind };
}

const QUICK_HOTKEYS = [
  { keys: 'ctrl+left', label: '左桌面' },
  { keys: 'ctrl+right', label: '右桌面' },
  { keys: 'ctrl+up', label: '调度中心' },
  { keys: 'cmd+tab', label: '切应用' },
];

export function EdgeGesturesCard({ state, onRefresh }: EdgeGesturesCardProps) {
  const showToast = useToast();
  const serverGestures: GesturesConfig = state.settings.gestures || state.gestures || DEFAULT_GESTURES;
  const { draft, dirty, setDraft, patchDraft, reset, markSaved } = useServerDraft<GesturesConfig>(serverGestures);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });

  const updateSlot = (key: SlotKey, patch: Partial<GestureSlotConfig>) => {
    setDraft((prev) => ({
      ...prev,
      [key]: { ...prev[key], ...patch },
    }));
  };

  const changeSlotKind = (key: SlotKey, nextKind: GestureActionKind) => {
    setDraft((prev) => {
      const cur = prev[key] || { kind: 'none' };
      const presetFallback = state.presets?.[0]?.name || state.builtin_presets?.[0]?.name || '日常均衡';
      let next: GestureSlotConfig = { kind: nextKind };
      if (nextKind === 'hotkey') {
        next = { kind: 'hotkey', keys: cur.keys || 'ctrl+left', move_cursor_to_ipad: cur.move_cursor_to_ipad ?? true };
      } else if (nextKind === 'toggle_auto_screenshot') {
        next = { kind: 'toggle_auto_screenshot', use_ipad_screen: cur.use_ipad_screen !== false };
      } else if (nextKind === 'apply_preset') {
        next = { kind: 'apply_preset', preset: cur.preset || presetFallback };
      } else if (nextKind === 'scroll') {
        next = { kind: 'scroll', delta: cur.delta || -120 };
      }
      return { ...prev, [key]: next };
    });
  };

  const apply = async () => {
    const payload: GesturesConfig = {
      ...draft,
      left_top_swipe_right: sanitizeSlotAction(draft.left_top_swipe_right),
      left_bottom_swipe_right: sanitizeSlotAction(draft.left_bottom_swipe_right),
      right_top_swipe_left: sanitizeSlotAction(draft.right_top_swipe_left),
      right_bottom_swipe_left: sanitizeSlotAction(draft.right_bottom_swipe_left),
    };
    const r = await apiPost('/api/admin/settings', { gestures: payload });
    if (!r.ok) {
      const err = r.data?.error || '保存边缘手势失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    markSaved(payload);
    setMsg({ text: 'iPad 边缘手势已保存并生效', kind: 'ok' });
    showToast('iPad 边缘手势已应用', 'ok');
    await onRefresh();
  };

  const lastG = state.settings.last_gesture;

  return (
    <div class="card" id="gesturesCard">
      <h2>
        <span>iPad 边缘手势</span>
        <span class="row">
          {dirty && <span class="badge warn">待应用</span>}
          <span class={`badge ${serverGestures.enabled ? 'ok' : 'info'}`}>
            {serverGestures.enabled ? '已开启' : '未开启'}
          </span>
        </span>
      </h2>
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">手势开关</div>
          <div class="sku-body">
            <SkuChips
              id="gestureEnabledChips"
              options={[
                { value: 'off', label: '关闭' },
                { value: 'on', label: '开启边缘手势', okStyle: true },
              ]}
              selected={draft.enabled ? 'on' : 'off'}
              onSelect={(v) => patchDraft({ enabled: v === 'on' })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">灵敏度参数</div>
          <div class="sku-body">
            <div class="row" style={{ gap: '10px' }}>
              <label style={{ fontSize: '12px', color: 'var(--muted)' }}>
                边缘热区(%)：
                <input
                  type="number"
                  min={2}
                  max={25}
                  style={{ width: '64px', minWidth: '60px', marginLeft: '4px' }}
                  value={draft.edge_zone_pct}
                  onInput={(e) => patchDraft({ edge_zone_pct: Number((e.currentTarget as HTMLInputElement).value) || 5 })}
                />
              </label>
              <label style={{ fontSize: '12px', color: 'var(--muted)' }}>
                最短滑距(%)：
                <input
                  type="number"
                  min={2}
                  max={30}
                  style={{ width: '64px', minWidth: '60px', marginLeft: '4px' }}
                  value={draft.min_swipe_pct}
                  onInput={(e) => patchDraft({ min_swipe_pct: Number((e.currentTarget as HTMLInputElement).value) || 4 })}
                />
              </label>
            </div>
          </div>
        </div>

        {/* 4-corner grid: directional swipe hints ONLY in .gesture-screen-bar header (AGENTS.md invariant!) */}
        <div class="gesture-screen-frame">
          <div class="gesture-screen-bar">
            <span>向右短滑 →</span>
            <span class="bar-center">iPad 屏幕四角手势映射</span>
            <span>← 向左短滑</span>
          </div>
          <div class="gesture-grid">
            {SLOTS.map((slot) => {
              const cfg = draft[slot.key] || { kind: 'none' };
              return (
                <div key={slot.key} class={`gesture-slot edge-${slot.edge}`}>
                  <div class="gesture-slot-head">
                    <span>
                      <span class={`gesture-pos-tag ${slot.edge}`}>{slot.posTag}</span>
                      {slot.title}
                    </span>
                    <select
                      style={{ padding: '4px 8px', fontSize: '12px', minWidth: '130px' }}
                      value={cfg.kind}
                      onChange={(e) =>
                        changeSlotKind(slot.key, (e.currentTarget as HTMLSelectElement).value as GestureActionKind)
                      }
                    >
                      <option value="none">无动作</option>
                      <option value="hotkey">触发快捷键</option>
                      <option value="toggle_pause">暂停/恢复投屏</option>
                      <option value="toggle_input">开关远程触控</option>
                      <option value="toggle_low_power">开关省电模式</option>
                      <option value="cycle_preset">循环切换预设</option>
                      <option value="apply_preset">应用指定预设</option>
                      <option value="request_keyframe">刷新关键帧</option>
                      <option value="screenshot">截屏保存</option>
                      <option value="toggle_auto_screenshot">开关持续截屏</option>
                      <option value="right_click">模拟鼠标右键</option>
                      <option value="scroll">鼠标滚轮滚动</option>
                      <option value="lock_host">锁定主机屏幕</option>
                      <option value="disconnect">断开 iPad 连接</option>
                      <option value="close_web_sharing">关闭网页副屏共享</option>
                    </select>
                  </div>
                  {cfg.kind === 'hotkey' && (
                    <div class="gesture-extra">
                      <input
                        type="text"
                        placeholder="如 ctrl+left"
                        style={{ width: '120px', minWidth: '100px', padding: '4px 8px', fontSize: '12px' }}
                        value={cfg.keys || ''}
                        onInput={(e) => updateSlot(slot.key, { keys: (e.currentTarget as HTMLInputElement).value })}
                      />
                      {QUICK_HOTKEYS.map((hk) => {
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
                      <button
                        type="button"
                        class={`gesture-quick-chip${cfg.move_cursor_to_ipad !== false ? ' selected-ok' : ''}`}
                        aria-pressed={cfg.move_cursor_to_ipad !== false ? 'true' : 'false'}
                        title="触发快捷键前将光标移至 iPad 副屏（用于切换副屏桌面空间）"
                        onClick={() => updateSlot(slot.key, { move_cursor_to_ipad: cfg.move_cursor_to_ipad === false })}
                      >
                        移光标至 iPad
                      </button>
                    </div>
                  )}
                  {cfg.kind === 'apply_preset' && (
                    <div class="gesture-extra">
                      <input
                        type="text"
                        placeholder="预设名称"
                        style={{ width: '150px', minWidth: '120px', padding: '4px 8px', fontSize: '12px' }}
                        value={cfg.preset || ''}
                        onInput={(e) => updateSlot(slot.key, { preset: (e.currentTarget as HTMLInputElement).value })}
                      />
                    </div>
                  )}
                  {cfg.kind === 'scroll' && (
                    <div class="gesture-extra">
                      <label style={{ fontSize: '12px', color: 'var(--muted)' }}>
                        滚轮值：
                        <input
                          type="number"
                          min={-1000}
                          max={1000}
                          style={{ width: '80px', minWidth: '72px', padding: '4px 8px', fontSize: '12px', marginLeft: '4px' }}
                          value={cfg.delta ?? -120}
                          onInput={(e) => updateSlot(slot.key, { delta: Number((e.currentTarget as HTMLInputElement).value) || -120 })}
                        />
                      </label>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div class="sku-actions">
          <span class="sku-preview">
            {lastG
              ? `最近触发：${lastG.slot_label || lastG.slot} → ${lastG.action}${lastG.blocked_reason ? `（已拦截：${lastG.blocked_reason}）` : (lastG.detail ? ` (${lastG.detail})` : '')}`
              : '在 iPad 屏幕左右边缘向内短滑即可触发对应动作'}
          </span>
          <span class="row">
            <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyGestures" onClick={() => void apply()}>
              应用设置
            </button>
            {dirty && (
              <button type="button" id="btnDiscardGestures" onClick={reset}>放弃修改</button>
            )}
            <button type="button" class="warn" onClick={() => setDraft({ ...DEFAULT_GESTURES, enabled: true })}>
              恢复默认
            </button>
          </span>
        </div>
      </div>
      {msg.text && <div id="gestureMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </div>
  );
}
