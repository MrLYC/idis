import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, GestureActionKind, GesturesConfig, GestureSlotConfig, LastGestureInfo } from '../types';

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
  left_top_swipe_right_up: { kind: 'none' },
  left_top_swipe_right_down: { kind: 'none' },
  left_bottom_swipe_right: { kind: 'hotkey', keys: 'cmd+tab' },
  left_bottom_swipe_right_up: { kind: 'none' },
  left_bottom_swipe_right_down: { kind: 'none' },
  right_top_swipe_left: { kind: 'toggle_pause' },
  right_top_swipe_left_up: { kind: 'none' },
  right_top_swipe_left_down: { kind: 'none' },
  right_bottom_swipe_left: { kind: 'toggle_input' },
  right_bottom_swipe_left_up: { kind: 'none' },
  right_bottom_swipe_left_down: { kind: 'none' },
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

type StraightSlotKey =
  | 'left_top_swipe_right'
  | 'left_bottom_swipe_right'
  | 'right_top_swipe_left'
  | 'right_bottom_swipe_left';

type BentSlotKey =
  | 'left_top_swipe_right_up'
  | 'left_top_swipe_right_down'
  | 'left_bottom_swipe_right_up'
  | 'left_bottom_swipe_right_down'
  | 'right_top_swipe_left_up'
  | 'right_top_swipe_left_down'
  | 'right_bottom_swipe_left_up'
  | 'right_bottom_swipe_left_down';

type AnySlotKey = StraightSlotKey | BentSlotKey;

interface SlotMeta {
  key: StraightSlotKey;
  upKey: BentSlotKey;
  downKey: BentSlotKey;
  edge: 'left' | 'right';
  label: string;
}

interface QuickHotkeyOption {
  keys: string;
  label: string;
}

const SLOTS: SlotMeta[] = [
  {
    key: 'left_top_swipe_right',
    upKey: 'left_top_swipe_right_up',
    downKey: 'left_top_swipe_right_down',
    edge: 'left',
    label: '左上',
  },
  {
    key: 'right_top_swipe_left',
    upKey: 'right_top_swipe_left_up',
    downKey: 'right_top_swipe_left_down',
    edge: 'right',
    label: '右上',
  },
  {
    key: 'left_bottom_swipe_right',
    upKey: 'left_bottom_swipe_right_up',
    downKey: 'left_bottom_swipe_right_down',
    edge: 'left',
    label: '左下',
  },
  {
    key: 'right_bottom_swipe_left',
    upKey: 'right_bottom_swipe_left_up',
    downKey: 'right_bottom_swipe_left_down',
    edge: 'right',
    label: '右下',
  },
];

const ALL_SLOT_ENTRIES: { key: AnySlotKey; label: string }[] = SLOTS.flatMap((s) => [
  { key: s.key, label: s.label },
  { key: s.upKey, label: `${s.label}上折` },
  { key: s.downKey, label: `${s.label}下折` },
]);

const QUICK_HOTKEYS_MAC: QuickHotkeyOption[] = [
  { keys: 'ctrl+left', label: '左桌面' },
  { keys: 'ctrl+right', label: '右桌面' },
  { keys: 'ctrl+up', label: '调度中心' },
  { keys: 'cmd+tab', label: '切应用' },
  { keys: 'cmd+space', label: '聚焦搜索' },
];

const QUICK_HOTKEYS_NON_MAC: QuickHotkeyOption[] = [
  { keys: 'alt+tab', label: '切应用' },
  { keys: 'ctrl+alt+left', label: '左桌面' },
  { keys: 'ctrl+alt+right', label: '右桌面' },
  { keys: 'ctrl+c', label: '复制' },
  { keys: 'ctrl+v', label: '粘贴' },
];

const SCROLL_SPEED_PRESETS = [
  { label: '轻', val: 100 },
  { label: '中', val: 180 },
  { label: '快', val: 360 },
] as const;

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

function sanitizeGesturesConfig(cfg: GesturesConfig): GesturesConfig {
  return {
    enabled: !!cfg.enabled,
    edge_zone_pct: cfg.edge_zone_pct ?? DEFAULT_GESTURES.edge_zone_pct,
    min_swipe_pct: cfg.min_swipe_pct ?? DEFAULT_GESTURES.min_swipe_pct,
    move_cursor_on_hotkey: !!cfg.move_cursor_on_hotkey,
    left_top_swipe_right: sanitizeSlotAction(cfg.left_top_swipe_right),
    left_top_swipe_right_up: sanitizeSlotAction(cfg.left_top_swipe_right_up),
    left_top_swipe_right_down: sanitizeSlotAction(cfg.left_top_swipe_right_down),
    left_bottom_swipe_right: sanitizeSlotAction(cfg.left_bottom_swipe_right),
    left_bottom_swipe_right_up: sanitizeSlotAction(cfg.left_bottom_swipe_right_up),
    left_bottom_swipe_right_down: sanitizeSlotAction(cfg.left_bottom_swipe_right_down),
    right_top_swipe_left: sanitizeSlotAction(cfg.right_top_swipe_left),
    right_top_swipe_left_up: sanitizeSlotAction(cfg.right_top_swipe_left_up),
    right_top_swipe_left_down: sanitizeSlotAction(cfg.right_top_swipe_left_down),
    right_bottom_swipe_left: sanitizeSlotAction(cfg.right_bottom_swipe_left),
    right_bottom_swipe_left_up: sanitizeSlotAction(cfg.right_bottom_swipe_left_up),
    right_bottom_swipe_left_down: sanitizeSlotAction(cfg.right_bottom_swipe_left_down),
  };
}

function buildNextSlotConfig(
  cur: GestureSlotConfig,
  nextKind: GestureActionKind,
  presetFallback: string,
): GestureSlotConfig {
  if (nextKind === 'hotkey') {
    return {
      kind: 'hotkey',
      keys: cur.keys || 'ctrl+left',
      ...(typeof cur.move_cursor_to_ipad === 'boolean'
        ? { move_cursor_to_ipad: cur.move_cursor_to_ipad }
        : {}),
    };
  }
  if (nextKind === 'toggle_auto_screenshot') {
    return { kind: 'toggle_auto_screenshot', use_ipad_screen: cur.use_ipad_screen !== false };
  }
  if (nextKind === 'apply_preset') {
    return { kind: 'apply_preset', preset: cur.preset || presetFallback };
  }
  if (nextKind === 'scroll') {
    return { kind: 'scroll', delta: cur.delta || -180 };
  }
  return { kind: nextKind };
}

type ResolveGesturesResult =
  | { ok: true; payload: GesturesConfig }
  | { ok: false; error: string };

function resolveGesturesForApply(
  draft: GesturesConfig,
  deltaInputs: Partial<Record<AnySlotKey, string>>,
): ResolveGesturesResult {
  const resolved: GesturesConfig = { ...draft };
  for (const s of ALL_SLOT_ENTRIES) {
    const rawStr = deltaInputs[s.key];
    const slotCfg = resolved[s.key];
    if (slotCfg?.kind === 'scroll' && rawStr !== undefined) {
      const parsed = Number(rawStr);
      if (!Number.isFinite(parsed) || parsed === 0 || parsed < -1000 || parsed > 1000) {
        return { ok: false, error: `${s.label} 滚轮幅度需为 -1000 ~ 1000 之间的非零整数` };
      }
      resolved[s.key] = { ...slotCfg, delta: Math.round(parsed) };
    }
  }
  return { ok: true, payload: sanitizeGesturesConfig(resolved) };
}

function formatLastGestureText(lastG: LastGestureInfo | null | undefined): string {
  if (!lastG) return '最近触发：暂无';
  const suffix = lastG.blocked_reason
    ? `（已拦截：${lastG.blocked_reason}）`
    : (lastG.detail ? ` (${lastG.detail})` : '');
  return `最近触发：${lastG.slot_label || lastG.slot} → ${lastG.action}${suffix}`;
}

function GestureActionOptions() {
  return (
    <>
      <option value="none">无动作</option>
      <option value="toggle_pause">暂停或恢复投屏</option>
      <option value="disconnect">彻底断开投屏</option>
      <option value="toggle_input">开关键鼠模式</option>
      <option value="toggle_low_power">开关省电模式</option>
      <option value="cycle_preset">循环切换预设</option>
      <option value="apply_preset">应用指定预设</option>
      <option value="request_keyframe">立即刷新画面</option>
      <option value="screenshot">截屏并保存</option>
      <option value="toggle_auto_screenshot">开关持续截屏</option>
      <option value="lock_host">锁定电脑屏幕</option>
      <option value="close_web_sharing">暂停网页观看</option>
      <option value="toggle_annotation">切换屏幕涂鸦</option>
      <option value="clear_annotations">清空屏幕涂鸦</option>
      <option value="hotkey">触发自定义快捷键</option>
      <option value="right_click">模拟鼠标右键</option>
      <option value="scroll">垂直滚轮滚动</option>
    </>
  );
}

function GestureGeneralRows({
  draft,
  edgeZoneSel,
  minSwipeSel,
  onToggleEnabled,
  onPatchDraft,
}: {
  draft: GesturesConfig;
  edgeZoneSel: number;
  minSwipeSel: number;
  onToggleEnabled: (nextEnabled: boolean) => Promise<void>;
  onPatchDraft: (patch: Partial<GesturesConfig>) => void;
}) {
  return (
    <>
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
            onSelect={(v) => void onToggleEnabled(v === 'on')}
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
            onSelect={(v) => onPatchDraft({ edge_zone_pct: Number(v) })}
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
            onSelect={(v) => onPatchDraft({ min_swipe_pct: Number(v) })}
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
            onSelect={(v) => onPatchDraft({ move_cursor_on_hotkey: v === 'on' })}
          />
        </div>
      </div>
    </>
  );
}

function GestureHotkeyEditor({
  cfg,
  effMove,
  quickHotkeys,
  onUpdate,
}: {
  cfg: GestureSlotConfig;
  effMove: boolean;
  quickHotkeys: QuickHotkeyOption[];
  onUpdate: (patch: Partial<GestureSlotConfig>) => void;
}) {
  return (
    <>
      <div class="gesture-extra">
        <input
          type="text"
          placeholder="例如 ctrl+left、cmd+tab、space"
          style={{ flex: 1, minWidth: '150px', padding: '5px 8px', fontSize: '12px' }}
          value={cfg.keys || ''}
          onInput={(e) => onUpdate({ keys: (e.currentTarget as HTMLInputElement).value })}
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
              onClick={() => onUpdate({ keys: hk.keys })}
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
          onClick={() => onUpdate({ move_cursor_to_ipad: false })}
        >
          保持原位
        </button>
        <button
          type="button"
          class={`gesture-quick-chip${effMove ? ' selected-ok' : ''}`}
          aria-pressed={effMove ? 'true' : 'false'}
          onClick={() => onUpdate({ move_cursor_to_ipad: true })}
        >
          移到 iPad 屏幕
        </button>
      </div>
    </>
  );
}

function GestureScrollEditor({
  cfg,
  rawDeltaInput,
  onDeltaInputChange,
  onUpdateDelta,
}: {
  cfg: GestureSlotConfig;
  rawDeltaInput: string | undefined;
  onDeltaInputChange: (val: string) => void;
  onUpdateDelta: (delta: number) => void;
}) {
  const rawDelta = rawDeltaInput ?? String(cfg.delta ?? -180);
  const numDelta = Number(rawDelta);
  const effDelta = Number.isFinite(numDelta) && numDelta !== 0 ? numDelta : (cfg.delta ?? -180);
  const dirSign = effDelta > 0 ? 1 : -1;
  const mag = Math.abs(effDelta);

  const applyDelta = (next: number) => {
    onDeltaInputChange(String(next));
    onUpdateDelta(next);
  };

  return (
    <div class="gesture-extra">
      <button
        type="button"
        class={`gesture-quick-chip${effDelta > 0 ? ' selected' : ''}`}
        aria-pressed={effDelta > 0 ? 'true' : 'false'}
        onClick={() => applyDelta(Math.max(20, mag || 180))}
      >
        向上滚
      </button>
      <button
        type="button"
        class={`gesture-quick-chip${effDelta < 0 ? ' selected' : ''}`}
        aria-pressed={effDelta < 0 ? 'true' : 'false'}
        onClick={() => applyDelta(-Math.max(20, mag || 180))}
      >
        向下滚
      </button>
      {SCROLL_SPEED_PRESETS.map((sp) => (
        <button
          key={sp.label}
          type="button"
          class={`gesture-quick-chip${mag === sp.val ? ' selected-ok' : ''}`}
          aria-pressed={mag === sp.val ? 'true' : 'false'}
          onClick={() => applyDelta(dirSign * sp.val)}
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
          onDeltaInputChange(str);
          const n = Number(str);
          if (Number.isFinite(n) && n !== 0) {
            onUpdateDelta(Math.round(n));
          }
        }}
      />
    </div>
  );
}

function GestureSlotParamControls({
  cfg,
  globalMoveCursor,
  presetNames,
  quickHotkeys,
  rawDeltaInput,
  onUpdate,
  onDeltaInputChange,
}: {
  cfg: GestureSlotConfig;
  globalMoveCursor: boolean;
  presetNames: string[];
  quickHotkeys: QuickHotkeyOption[];
  rawDeltaInput: string | undefined;
  onUpdate: (patch: Partial<GestureSlotConfig>) => void;
  onDeltaInputChange: (val: string) => void;
}) {
  if (cfg.kind === 'hotkey') {
    const effMove = typeof cfg.move_cursor_to_ipad === 'boolean'
      ? cfg.move_cursor_to_ipad
      : globalMoveCursor;
    return (
      <GestureHotkeyEditor
        cfg={cfg}
        effMove={effMove}
        quickHotkeys={quickHotkeys}
        onUpdate={onUpdate}
      />
    );
  }
  if (cfg.kind === 'apply_preset') {
    const slotPresetOpts = cfg.preset && !presetNames.includes(cfg.preset)
      ? [cfg.preset, ...presetNames]
      : (presetNames.length ? presetNames : ['日常均衡']);
    return (
      <div class="gesture-extra">
        <select
          style={{ flex: 1, padding: '6px 10px', fontSize: '12px' }}
          value={cfg.preset || slotPresetOpts[0]}
          onChange={(e) => onUpdate({ preset: (e.currentTarget as HTMLSelectElement).value })}
        >
          {slotPresetOpts.map((name) => (
            <option key={name} value={name}>{name}</option>
          ))}
        </select>
      </div>
    );
  }
  if (cfg.kind === 'scroll') {
    return (
      <GestureScrollEditor
        cfg={cfg}
        rawDeltaInput={rawDeltaInput}
        onDeltaInputChange={onDeltaInputChange}
        onUpdateDelta={(delta) => onUpdate({ delta })}
      />
    );
  }
  if (cfg.kind === 'toggle_auto_screenshot') {
    return (
      <div class="gesture-extra" style={{ alignItems: 'center', gap: '6px', marginTop: '2px' }}>
        <label
          style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12px', cursor: 'pointer', color: 'var(--text)' }}
          title="勾选后直接截取当前 iPad 屏幕；取消则使用「持续截屏」卡片中配置的目标屏幕"
        >
          <input
            type="checkbox"
            checked={cfg.use_ipad_screen !== false}
            onChange={(e) => onUpdate({ use_ipad_screen: (e.currentTarget as HTMLInputElement).checked })}
          />
          <span>截取当前 iPad 屏</span>
        </label>
      </div>
    );
  }
  return null;
}

function BentGestureRow({
  slotKey,
  badgeLabel,
  cfg,
  globalMoveCursor,
  presetNames,
  quickHotkeys,
  rawDeltaInput,
  onKindChange,
  onUpdate,
  onDeltaInputChange,
}: {
  slotKey: BentSlotKey;
  badgeLabel: string;
  cfg: GestureSlotConfig;
  globalMoveCursor: boolean;
  presetNames: string[];
  quickHotkeys: QuickHotkeyOption[];
  rawDeltaInput: string | undefined;
  onKindChange: (nextKind: GestureActionKind) => void;
  onUpdate: (patch: Partial<GestureSlotConfig>) => void;
  onDeltaInputChange: (val: string) => void;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }} data-gesture-slot={slotKey}>
      <div class="row" style={{ gap: '6px', flexWrap: 'nowrap', alignItems: 'center' }}>
        <span
          style={{
            fontSize: '11px',
            fontWeight: 600,
            color: cfg.kind !== 'none' ? 'var(--text)' : 'var(--muted)',
            whiteSpace: 'nowrap',
            minWidth: '42px',
          }}
        >
          {badgeLabel}
        </span>
        <select
          aria-label={`${badgeLabel}动作`}
          style={{ flex: 1, minWidth: 0, padding: '4px 8px', fontSize: '12px' }}
          value={cfg.kind}
          onChange={(e) => onKindChange((e.currentTarget as HTMLSelectElement).value as GestureActionKind)}
        >
          <GestureActionOptions />
        </select>
      </div>
      <GestureSlotParamControls
        cfg={cfg}
        globalMoveCursor={globalMoveCursor}
        presetNames={presetNames}
        quickHotkeys={quickHotkeys}
        rawDeltaInput={rawDeltaInput}
        onUpdate={onUpdate}
        onDeltaInputChange={onDeltaInputChange}
      />
    </div>
  );
}

function GestureSlotCard({
  slot,
  cfg,
  upCfg,
  downCfg,
  globalMoveCursor,
  presetNames,
  quickHotkeys,
  deltaInputs,
  onKindChange,
  onUpdate,
  onDeltaInputChange,
}: {
  slot: SlotMeta;
  cfg: GestureSlotConfig;
  upCfg: GestureSlotConfig;
  downCfg: GestureSlotConfig;
  globalMoveCursor: boolean;
  presetNames: string[];
  quickHotkeys: QuickHotkeyOption[];
  deltaInputs: Partial<Record<AnySlotKey, string>>;
  onKindChange: (key: AnySlotKey, nextKind: GestureActionKind) => void;
  onUpdate: (key: AnySlotKey, patch: Partial<GestureSlotConfig>) => void;
  onDeltaInputChange: (key: AnySlotKey, val: string) => void;
}) {
  const [bentExpanded, setBentExpanded] = useState(false);
  const hasBent = upCfg.kind !== 'none' || downCfg.kind !== 'none';
  const showBent = hasBent || bentExpanded;
  const upLabel = slot.edge === 'left' ? '↱ 上折' : '↰ 上折';
  const downLabel = slot.edge === 'left' ? '↴ 下折' : '↲ 下折';

  return (
    <div class={`gesture-slot edge-${slot.edge}`}>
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
        onChange={(e) => onKindChange(slot.key, (e.currentTarget as HTMLSelectElement).value as GestureActionKind)}
      >
        <GestureActionOptions />
      </select>
      <GestureSlotParamControls
        cfg={cfg}
        globalMoveCursor={globalMoveCursor}
        presetNames={presetNames}
        quickHotkeys={quickHotkeys}
        rawDeltaInput={deltaInputs[slot.key]}
        onUpdate={(patch) => onUpdate(slot.key, patch)}
        onDeltaInputChange={(val) => onDeltaInputChange(slot.key, val)}
      />

      {!showBent ? (
        <button
          type="button"
          class="gesture-bent-toggle"
          style={{
            width: '100%',
            textAlign: 'left',
            padding: '4px 8px',
            fontSize: '11px',
            color: 'var(--muted)',
            background: 'rgba(148,163,184,0.06)',
            border: '1px dashed var(--border)',
            borderRadius: '6px',
            cursor: 'pointer',
          }}
          onClick={() => setBentExpanded(true)}
        >
          ▸ 折滑（未配置 · 点击展开）
        </button>
      ) : (
        <div
          class="gesture-bent-panel"
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '6px',
            paddingTop: '6px',
            borderTop: '1px dashed var(--border)',
          }}
        >
          <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: '11px', color: 'var(--muted)' }}>▾ 边缘折滑</span>
            {!hasBent && (
              <button
                type="button"
                style={{ padding: '1px 6px', fontSize: '11px', color: 'var(--muted)' }}
                onClick={() => setBentExpanded(false)}
              >
                收起
              </button>
            )}
          </div>
          <BentGestureRow
            slotKey={slot.upKey}
            badgeLabel={upLabel}
            cfg={upCfg}
            globalMoveCursor={globalMoveCursor}
            presetNames={presetNames}
            quickHotkeys={quickHotkeys}
            rawDeltaInput={deltaInputs[slot.upKey]}
            onKindChange={(nextKind) => onKindChange(slot.upKey, nextKind)}
            onUpdate={(patch) => onUpdate(slot.upKey, patch)}
            onDeltaInputChange={(val) => onDeltaInputChange(slot.upKey, val)}
          />
          <BentGestureRow
            slotKey={slot.downKey}
            badgeLabel={downLabel}
            cfg={downCfg}
            globalMoveCursor={globalMoveCursor}
            presetNames={presetNames}
            quickHotkeys={quickHotkeys}
            rawDeltaInput={deltaInputs[slot.downKey]}
            onKindChange={(nextKind) => onKindChange(slot.downKey, nextKind)}
            onUpdate={(patch) => onUpdate(slot.downKey, patch)}
            onDeltaInputChange={(val) => onDeltaInputChange(slot.downKey, val)}
          />
        </div>
      )}
    </div>
  );
}

function EdgeGesturesActionsBar({
  lastGesture,
  dirty,
  onApply,
  onDiscard,
  onResetDefaults,
}: {
  lastGesture: LastGestureInfo | null | undefined;
  dirty: boolean;
  onApply: () => Promise<void>;
  onDiscard: () => void;
  onResetDefaults: () => Promise<void>;
}) {
  return (
    <div class="sku-actions">
      <span class="sku-preview" id="gestureLastTrigger">
        {formatLastGestureText(lastGesture)}
      </span>
      <span class="row">
        <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyGestures" onClick={() => void onApply()}>
          应用设置
        </button>
        <button
          type="button"
          id="btnDiscardGestures"
          disabled={!dirty}
          onClick={onDiscard}
        >
          放弃修改
        </button>
        <ConfirmButton
          label="恢复默认"
          confirmLabel="确认恢复默认？"
          className="warn"
          onConfirm={onResetDefaults}
        />
      </span>
    </div>
  );
}

export function EdgeGesturesCard({ state, syncGen = 0, onRefresh }: EdgeGesturesCardProps) {
  const showToast = useToast();
  const rawServerGestures: GesturesConfig = state.settings.gestures || state.gestures || DEFAULT_GESTURES;
  const serverGestures = sanitizeGesturesConfig(rawServerGestures);
  const { draft, dirty, setDraft, patchDraft, reset, markSaved } = useServerDraft<GesturesConfig>(serverGestures, syncGen);
  const [deltaInputs, setDeltaInputs] = useState<Partial<Record<AnySlotKey, string>>>({});
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });

  const presetNames = Array.from(
    new Set([
      ...(state.presets || []).map((p) => p.name),
      ...(state.builtin_presets || []).map((p) => p.name),
    ]),
  );

  const updateSlot = (key: AnySlotKey, patch: Partial<GestureSlotConfig>) => {
    setDraft((prev) => ({
      ...prev,
      [key]: { ...(prev[key] || { kind: 'none' }), ...patch },
    }));
  };

  const changeSlotKind = (key: AnySlotKey, nextKind: GestureActionKind) => {
    setDraft((prev) => ({
      ...prev,
      [key]: buildNextSlotConfig(prev[key] || { kind: 'none' }, nextKind, presetNames[0] || '日常均衡'),
    }));
  };

  const apply = async () => {
    const resolved = resolveGesturesForApply(draft, deltaInputs);
    if (!resolved.ok) {
      setMsg({ text: resolved.error, kind: 'err' });
      return;
    }
    const r = await apiPost('/api/admin/settings', { gestures: resolved.payload });
    if (!r.ok) {
      const err = r.data?.error || '保存边缘手势失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setDeltaInputs({});
    markSaved(resolved.payload);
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
      gestures: sanitizeGesturesConfig({ ...serverGestures, enabled: nextEnabled }),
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
        <GestureGeneralRows
          draft={draft}
          edgeZoneSel={edgeZoneSel}
          minSwipeSel={minSwipeSel}
          onToggleEnabled={toggleEnabledInstant}
          onPatchDraft={patchDraft}
        />

        {/* 4-zone grid: directional swipe hints ONLY in .gesture-screen-bar header (AGENTS.md invariant!) */}
        <div class="gesture-screen-frame" style={draft.enabled ? undefined : { opacity: 0.78 }}>
          <div class="gesture-screen-bar">
            <span style={{ color: '#79c0ff' }}>▌ 左侧边缘（向右短滑 →）</span>
            <span class="bar-center">iPad 屏幕四区（上 / 下半屏 · 支持边缘折滑）</span>
            <span style={{ color: '#7ee787' }}>（← 向左短滑）右侧边缘 ▐</span>
          </div>
          <div class="gesture-grid" id="gestureSlotsGrid">
            {SLOTS.map((slot) => (
              <GestureSlotCard
                key={slot.key}
                slot={slot}
                cfg={draft[slot.key] || { kind: 'none' }}
                upCfg={draft[slot.upKey] || { kind: 'none' }}
                downCfg={draft[slot.downKey] || { kind: 'none' }}
                globalMoveCursor={!!draft.move_cursor_on_hotkey}
                presetNames={presetNames}
                quickHotkeys={quickHotkeys}
                deltaInputs={deltaInputs}
                onKindChange={changeSlotKind}
                onUpdate={updateSlot}
                onDeltaInputChange={(key, val) => setDeltaInputs((prev) => ({ ...prev, [key]: val }))}
              />
            ))}
          </div>
        </div>

        <EdgeGesturesActionsBar
          lastGesture={state.settings.last_gesture}
          dirty={dirty}
          onApply={apply}
          onDiscard={() => { setDeltaInputs({}); reset(); }}
          onResetDefaults={resetToDefaults}
        />
      </div>
      {msg.text && <div id="gestureMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}
