import { useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { PipToggleButton } from '../components/PipToggleButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type { AdminState, ShareableWindowInfo, WindowMaskGroup, WindowMaskStyle, WindowMaskTarget } from '../types';
import { formatWindowOptionLabel, openScreenPreviewPopup, truncateGraphemeSafe } from '../utils/format';

interface WindowShareCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

interface ScreenChoice {
  id: string;
  name: string;
}

type PipStatusKind = 'ok' | 'err' | 'warn' | 'info';

const PRIVACY_BLOCK_TOOLTIP = '该窗口已开启窗口遮罩保护，禁止单窗口共享';
const DEFAULT_WINDOW_MASK_STYLE: WindowMaskStyle = 'frosted';
const DEFAULT_WINDOW_MASK_COLOR = '#141C2E';

const WINDOW_MASK_STYLE_OPTIONS: { value: WindowMaskStyle; label: string; title: string }[] = [
  { value: 'frosted', label: '标准磨砂', title: '适度模糊搭配柔和底色，清晰辨识遮挡区域' },
  { value: 'frosted_light', label: '浅色磨砂', title: '轻度通透磨砂，画面过渡更柔和' },
  { value: 'frosted_heavy', label: '重度磨砂', title: '高强度深度磨砂，强力隐匿敏感内容' },
  { value: 'solid', label: '纯色遮挡', title: '完全不透明纯色覆盖，零画面透出' },
];

const WINDOW_MASK_COLOR_PRESETS: { hex: string; name: string }[] = [
  { hex: '#141C2E', name: '深墨蓝' },
  { hex: '#111318', name: '碳黑' },
  { hex: '#E6EDF3', name: '霜白' },
  { hex: '#3A3D42', name: '暖灰' },
  { hex: '#1B3A4B', name: '黛青' },
  { hex: '#2D1E3E', name: '绛紫' },
];

function resolveMaskStyle(raw: WindowMaskStyle | undefined): WindowMaskStyle {
  if (raw === 'frosted_light' || raw === 'frosted_heavy' || raw === 'solid') return raw;
  return DEFAULT_WINDOW_MASK_STYLE;
}

function normalizeMaskHex(raw: string | undefined): string {
  const s = (raw || '').trim();
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s.toUpperCase() : DEFAULT_WINDOW_MASK_COLOR;
}

interface PrivacyBlurResponse {
  ok?: boolean;
  error?: string;
  evicted_viewers?: number | unknown[];
  evicted_viewer_count?: number;
  evicted_count?: number;
  evicted?: number;
  windows?: ShareableWindowInfo[];
}

function extractEvictedViewerCount(data: PrivacyBlurResponse | undefined): number {
  if (!data) return 0;
  if (typeof data.evicted_viewers === 'number') return data.evicted_viewers;
  if (Array.isArray(data.evicted_viewers)) return data.evicted_viewers.length;
  if (typeof data.evicted_viewer_count === 'number') return data.evicted_viewer_count;
  if (typeof data.evicted_count === 'number') return data.evicted_count;
  if (typeof data.evicted === 'number') return data.evicted;
  return 0;
}

function computePrivacyBlurState(
  state: AdminState,
  windows: ShareableWindowInfo[],
  selWin: ShareableWindowInfo | null,
) {
  const privacyBlurEnabled = state.settings.privacy_blur_enabled !== false;
  const blurredIds = new Set<number>(state.settings.privacy_blurred_windows || []);
  for (const w of windows) {
    if (w.privacy_blurred) blurredIds.add(w.id);
  }
  const isSelBlurred = !!selWin && (blurredIds.has(selWin.id) || !!selWin.privacy_blurred);
  const isSelProtected = privacyBlurEnabled && isSelBlurred;
  return { privacyBlurEnabled, blurredIds, isSelBlurred, isSelProtected };
}

function computeViewerTargets(state: AdminState, includePreview: boolean) {
  const allViewers = state.web_viewers || [];
  const remoteIds = allViewers.filter((v) => !v.is_preview_only).map((v) => v.id);
  const previewIds = allViewers.filter((v) => !!v.is_preview_only).map((v) => v.id);
  const windowViewerIds = allViewers.filter((v) => (v.target_screen || '').startsWith('window:')).map((v) => v.id);
  const hasControllingTarget = allViewers.some((v) => !v.is_preview_only && v.can_control);
  const hasBoth = remoteIds.length > 0 && previewIds.length > 0;
  const pushTargetIds = remoteIds.length > 0
    ? (hasBoth && includePreview ? [...remoteIds, ...previewIds] : remoteIds)
    : previewIds;
  return { remoteIds, previewIds, windowViewerIds, hasControllingTarget, hasBoth, pushTargetIds };
}

function buildActiveScreenChoices(state: AdminState): ScreenChoice[] {
  const screenChoices = (state.screens || []).filter((sc) => sc.kind !== 'window');
  return [
    ...screenChoices,
    ...(state.virtual_displays || [])
      .filter((vd) => vd.active && !screenChoices.some((sc) => sc.id === `vd:${vd.id}`))
      .map((vd) => ({ id: `vd:${vd.id}`, name: `虚拟屏 · ${vd.name}` })),
  ];
}

function sortShareableWindows(windows: ShareableWindowInfo[]): ShareableWindowInfo[] {
  return [...windows].sort((a, b) => {
    const aOn = a.on_screen === false ? 1 : 0;
    const bOn = b.on_screen === false ? 1 : 0;
    return aOn - bOn;
  });
}

function buildPushTargetDesc(
  remoteCount: number,
  previewCount: number,
  hasBoth: boolean,
  includePreview: boolean,
): string {
  if (remoteCount === 0) return `${previewCount} 个在线预览窗`;
  if (hasBoth && includePreview) {
    return `${remoteCount} 位在线网页观众及 ${previewCount} 个本地预览窗`;
  }
  return `${remoteCount} 位在线网页观众`;
}

function buildWindowPreviewText(
  selWin: ShareableWindowInfo | null,
  closedNotice: boolean,
  pushTargetCount: number,
  maxWebViewers: number,
  isSelProtected: boolean,
): string {
  if (!selWin) {
    return closedNotice ? '所选窗口已关闭，请重新点选上方窗口' : '请点选上方窗口';
  }
  let suffix = '';
  if (isSelProtected) {
    suffix = '（已开启窗口遮罩保护，禁止单窗口共享）';
  } else if (selWin.on_screen === false) {
    suffix = '（该窗口已最小化或在其他桌面，请先切到前台否则可能黑屏）';
  } else if (pushTargetCount === 0) {
    suffix = maxWebViewers === 0
      ? '（暂无在线观众，当前观看上限为 0，可点「画中画」「预览窗」或调大上限）'
      : '（暂无在线网页观众，可先点「画中画」「预览窗」或让浏览器连入）';
  }
  return `已选：${formatWindowOptionLabel(selWin)} · 仅观看${suffix}`;
}

interface PushButtonMeta {
  text: string;
  title: string;
}

function buildPushButtonMeta(
  remoteCount: number,
  previewCount: number,
  hasBoth: boolean,
  maxWebViewers: number,
): PushButtonMeta {
  if (remoteCount > 0) {
    return {
      text: `推送给网页 (${remoteCount})`,
      title: hasBoth
        ? '将所选窗口推送给当前在线网页观众（勾选「同步本地预览窗」可同时核对预览画面）'
        : '将所选窗口推送给当前所有在线网页观众（仅观看模式）',
    };
  }
  if (previewCount > 0) {
    return {
      text: `推送给预览窗 (${previewCount})`,
      title: '当前无外部网页观众，点击可将所选窗口直接切换至已打开的预览窗',
    };
  }
  return {
    text: '推送给网页',
    title: maxWebViewers === 0
      ? '当前无在线观众（网页观看上限为 0，可先点「画中画」「预览窗」，或在「实时中控」开启观看）'
      : '当前暂无在线网页观众（可先点「画中画」「预览窗」或让浏览器连入）',
  };
}

interface ViewerAssignResult {
  okCount: number;
  lastErr: string;
}

async function assignViewersScreen(
  viewerIds: number[],
  screenId: string | null,
): Promise<ViewerAssignResult> {
  let okCount = 0;
  let lastErr = '';
  for (const vid of viewerIds) {
    const r = await apiPost('/api/admin/viewers/screen', { id: vid, screen_id: screenId });
    if (r.ok) okCount++;
    else lastErr = r.data?.error || '切换失败';
  }
  return { okCount, lastErr };
}

function WindowMaskAppearanceBar({
  maskStyle,
  maskColor,
  busy,
  onSelectStyle,
  onSelectColor,
}: {
  maskStyle: WindowMaskStyle;
  maskColor: string;
  busy: boolean;
  onSelectStyle: (style: WindowMaskStyle) => Promise<void>;
  onSelectColor: (color: string) => Promise<void>;
}) {
  return (
    <div
      class="row"
      style={{ marginTop: '6px', gap: '12px', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}
    >
      <div class="row" style={{ gap: '6px', flexWrap: 'wrap', alignItems: 'center' }}>
        <span style={{ color: 'var(--muted)', fontSize: '12px', whiteSpace: 'nowrap' }}>遮罩效果：</span>
        <SkuChips
          id="windowMaskStyleChips"
          options={WINDOW_MASK_STYLE_OPTIONS}
          selected={maskStyle}
          disabled={busy}
          onSelect={(val) => void onSelectStyle(val)}
        />
      </div>
      <div class="row" style={{ gap: '6px', flexWrap: 'wrap', alignItems: 'center' }}>
        <span style={{ color: 'var(--muted)', fontSize: '12px', whiteSpace: 'nowrap' }}>遮罩颜色：</span>
        <span id="windowMaskColorSwatches" class="row" style={{ gap: '5px', alignItems: 'center' }}>
          {WINDOW_MASK_COLOR_PRESETS.map((preset) => {
            const active = maskColor === preset.hex;
            return (
              <button
                key={preset.hex}
                type="button"
                class="mask-color-swatch"
                data-mask-color={preset.hex}
                aria-label={preset.name}
                aria-pressed={active ? 'true' : 'false'}
                title={preset.name}
                disabled={busy}
                style={{ background: preset.hex }}
                onClick={() => void onSelectColor(preset.hex)}
              />
            );
          })}
          <input
            id="windowMaskColorPicker"
            type="color"
            class="mask-color-picker"
            aria-label="自定义遮罩颜色"
            title={`自定义遮罩颜色（当前 ${maskColor}）`}
            disabled={busy}
            value={maskColor.toLowerCase()}
            onChange={(e) => void onSelectColor((e.currentTarget as HTMLInputElement).value)}
          />
        </span>
      </div>
    </div>
  );
}

function PrivacyBlurSummaryBar({
  blurredCount,
  privacyBlurEnabled,
  maskStyle,
  maskColor,
  busy,
  onSelectStyle,
  onSelectColor,
  onToggleGlobal,
}: {
  blurredCount: number;
  privacyBlurEnabled: boolean;
  maskStyle: WindowMaskStyle;
  maskColor: string;
  busy: boolean;
  onSelectStyle: (style: WindowMaskStyle) => Promise<void>;
  onSelectColor: (color: string) => Promise<void>;
  onToggleGlobal: () => Promise<void>;
}) {
  const active = privacyBlurEnabled && blurredCount > 0;
  return (
    <div style={{ marginBottom: '8px' }}>
      <div
        class="row"
        style={{ gap: '8px', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}
      >
        <div class="row" style={{ gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
          <span id="privacyBlurBadge" class={`badge ${active ? 'warn' : 'info'}`}>
            窗口遮罩：{blurredCount} 个窗口
          </span>
          {blurredCount > 0 && !privacyBlurEnabled && (
            <span class="badge info">已暂停</span>
          )}
          {(blurredCount > 0 || !privacyBlurEnabled) && (
            <button
              type="button"
              id="btnTogglePrivacyBlur"
              class={privacyBlurEnabled ? undefined : 'ok'}
              style={{ padding: '3px 10px', fontSize: '12px' }}
              disabled={busy}
              title={
                privacyBlurEnabled
                  ? '暂停所有已标记窗口的窗口遮罩保护'
                  : '恢复已标记窗口的窗口遮罩保护（将自动撤回对应单窗口观众）'
              }
              onClick={() => void onToggleGlobal()}
            >
              {privacyBlurEnabled ? '暂停遮罩' : '开启遮罩'}
            </button>
          )}
        </div>
      </div>
      <WindowMaskAppearanceBar
        maskStyle={maskStyle}
        maskColor={maskColor}
        busy={busy}
        onSelectStyle={onSelectStyle}
        onSelectColor={onSelectColor}
      />
    </div>
  );
}

function WindowChipList({
  windows,
  selectedId,
  blurredIds,
  privacyBlurEnabled,
  onSelect,
}: {
  windows: ShareableWindowInfo[];
  selectedId: number;
  blurredIds: Set<number>;
  privacyBlurEnabled: boolean;
  onSelect: (id: number) => void;
}) {
  return (
    <div class="win-chips" id="shareWindowChips">
      {windows.length === 0 ? (
        <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
          当前未检测到可共享的应用窗口，请点击「刷新窗口列表」
        </span>
      ) : (
        windows.map((w) => {
          const sel = w.id === selectedId;
          const isBlurred = blurredIds.has(w.id) || !!w.privacy_blurred;
          const app = String(w.app || '').trim();
          const rawTitle = String(w.title || '').trim();
          const shortTitle = truncateGraphemeSafe(rawTitle, 28);
          const label = shortTitle && shortTitle.toLowerCase() !== app.toLowerCase()
            ? `${app} · ${shortTitle}`
            : (app || `窗口 #${w.id}`);
          const blurHint = isBlurred
            ? (privacyBlurEnabled ? ' · 已开启窗口遮罩' : ' · 窗口遮罩（已暂停）')
            : '';
          return (
            <button
              key={w.id}
              type="button"
              class={`win-chip${sel ? ' selected' : ''}`}
              aria-pressed={sel ? 'true' : 'false'}
              data-win-id={w.id}
              data-privacy-blurred={isBlurred ? '1' : undefined}
              title={`${app}${rawTitle ? ` - ${rawTitle}` : ''} (${w.width}×${w.height})${blurHint}`}
              onClick={() => onSelect(w.id)}
            >
              {isBlurred && (
                <span class="badge warn" style={{ marginRight: '4px', fontSize: '10px' }}>遮罩</span>
              )}
              <bdi>{label}</bdi>{' '}
              <span style={{ color: 'var(--muted)', fontSize: '11px' }}>{w.width}×{w.height}</span>
              {w.on_screen === false && (
                <span class="badge warn" style={{ marginLeft: '4px', fontSize: '10px' }}>已最小化/其他桌面</span>
              )}
            </button>
          );
        })
      )}
    </div>
  );
}

function WindowShareActionsBar({
  selWin,
  previewText,
  hasBoth,
  includePreview,
  onIncludePreviewChange,
  activeScreenChoices,
  effectiveActivateTarget,
  onActivateTargetChange,
  onActivate,
  isSelBlurred,
  isSelProtected,
  blurBusy,
  onToggleWindowBlur,
  lowPower,
  onPipStatus,
  onBrowse,
  pushBtnText,
  pushBtnTitle,
  hasControllingTarget,
  pushDisabled,
  onPush,
}: {
  selWin: ShareableWindowInfo | null;
  previewText: string;
  hasBoth: boolean;
  includePreview: boolean;
  onIncludePreviewChange: (checked: boolean) => void;
  activeScreenChoices: ScreenChoice[];
  effectiveActivateTarget: string;
  onActivateTargetChange: (val: string) => void;
  onActivate: () => Promise<void>;
  isSelBlurred: boolean;
  isSelProtected: boolean;
  blurBusy: boolean;
  onToggleWindowBlur: () => Promise<void>;
  lowPower: boolean;
  onPipStatus: (text: string, kind: PipStatusKind) => void;
  onBrowse: () => Promise<void>;
  pushBtnText: string;
  pushBtnTitle: string;
  hasControllingTarget: boolean;
  pushDisabled: boolean;
  onPush: () => Promise<void>;
}) {
  const browseTitle = isSelProtected
    ? PRIVACY_BLOCK_TOOLTIP
    : (lowPower ? '省电模式下已暂停本地预览' : '在本机打开可缩放/全屏的独立预览窗口');

  return (
    <div class="sku-actions" style={{ marginTop: '10px' }}>
      <span class="sku-preview" id="selectedWindowPreview">{previewText}</span>
      <span class="row">
        <label
          id="pushIncludePreviewWrap"
          class={hasBoth ? undefined : 'hidden'}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '4px',
            fontSize: '12px',
            color: 'var(--muted)',
            cursor: 'pointer',
            userSelect: 'none',
          }}
          title="推送给远程网页观众时，同步切换已打开的本地预览窗，方便核对观众实际看到的画面"
        >
          <input
            type="checkbox"
            id="chkPushIncludePreview"
            checked={includePreview}
            onChange={(e) => onIncludePreviewChange((e.currentTarget as HTMLInputElement).checked)}
          />
          同步本地预览窗
        </label>
        <span class="row" style={{ gap: '4px' }}>
          <select
            id="windowActivateScreenSelect"
            aria-label="选择唤起窗口的目标屏幕"
            title="选择将窗口唤起到的目标屏幕（默认保持在当前屏幕，也可移至主屏或虚拟屏）"
            disabled={!selWin}
            value={effectiveActivateTarget}
            style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '170px' }}
            onChange={(e) => onActivateTargetChange((e.currentTarget as HTMLSelectElement).value)}
          >
            <option value="current">当前屏幕</option>
            {activeScreenChoices.map((sc) => (
              <option key={sc.id} value={sc.id}>
                {sc.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            id="btnActivateWindow"
            class={selWin && selWin.on_screen === false ? 'warn' : undefined}
            disabled={!selWin}
            title="将所选窗口唤起到指定屏幕并置顶，避免画面黑屏或静止"
            onClick={() => void onActivate()}
          >
            唤起
          </button>
          <button
            type="button"
            id="btnToggleWindowPrivacyBlur"
            class={isSelBlurred ? 'warn' : undefined}
            disabled={!selWin || blurBusy}
            title={
              isSelBlurred
                ? '取消所选窗口的窗口遮罩保护，恢复正常可见与共享'
                : '对所选窗口开启窗口遮罩保护，向观众隐藏画面并禁止单窗口共享'
            }
            onClick={() => void onToggleWindowBlur()}
          >
            {isSelBlurred ? '取消遮罩' : '开启遮罩'}
          </button>
        </span>
        {isSelProtected ? (
          <button
            type="button"
            id="btnPipWindow"
            disabled
            title={PRIVACY_BLOCK_TOOLTIP}
          >
            画中画
          </button>
        ) : (
          <PipToggleButton
            id="btnPipWindow"
            screenId={selWin ? `window:${selWin.id}` : '__none__'}
            title={selWin ? formatWindowOptionLabel(selWin) : '所选窗口'}
            variant="secondary"
            disabled={!selWin || lowPower}
            onStatus={onPipStatus}
          />
        )}
        <button
          type="button"
          id="btnBrowseWindow"
          disabled={!selWin || lowPower || isSelProtected}
          title={browseTitle}
          onClick={() => void onBrowse()}
        >
          预览窗
        </button>
        <ConfirmButton
          id="btnPushWindowToViewers"
          label={pushBtnText}
          confirmLabel={hasControllingTarget ? '确认推送（将收回控屏）？' : '确认推送该窗口？'}
          className="ok"
          disabled={pushDisabled || isSelProtected}
          title={isSelProtected ? PRIVACY_BLOCK_TOOLTIP : pushBtnTitle}
          onConfirm={onPush}
        />
      </span>
    </div>
  );
}

type ActivateWindowResult =
  | { ok: false; err: string }
  | { ok: true; windows?: ShareableWindowInfo[]; destLabel: string; winLabel: string };

async function activateWindowRequest(
  selWin: ShareableWindowInfo,
  effectiveActivateTarget: string,
  activeScreenChoices: ScreenChoice[],
): Promise<ActivateWindowResult> {
  const explicitTarget = effectiveActivateTarget && effectiveActivateTarget !== 'current'
    ? effectiveActivateTarget
    : '';
  const targetObj = explicitTarget
    ? activeScreenChoices.find((sc) => sc.id === explicitTarget)
    : null;
  const payload: { window_id: number; target_screen?: string } = explicitTarget
    ? { window_id: selWin.id, target_screen: explicitTarget }
    : { window_id: selWin.id };
  const r = await apiPost<{ ok?: boolean; windows?: ShareableWindowInfo[]; error?: string }>(
    '/api/admin/windows/activate',
    payload,
  );
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '唤起窗口失败' };
  }
  return {
    ok: true,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
    destLabel: targetObj ? targetObj.name : '当前屏幕',
    winLabel: formatWindowOptionLabel(selWin),
  };
}

type RefreshWindowsResult =
  | { ok: false; err: string }
  | { ok: true; list: ShareableWindowInfo[] };

type PrivacyBlurActionResult =
  | { ok: false; err: string }
  | { ok: true; text: string; windows?: ShareableWindowInfo[] };

async function postPrivacyBlurToggle(nextEnabled: boolean): Promise<PrivacyBlurActionResult> {
  const r = await apiPost<PrivacyBlurResponse>('/api/admin/windows/privacy-blur', { enabled: nextEnabled });
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '切换窗口遮罩状态失败' };
  }
  const evicted = extractEvictedViewerCount(r.data);
  const evictedSuffix = evicted > 0 ? `（已自动撤回 ${evicted} 位单窗口观众）` : '';
  const text = nextEnabled ? `已开启窗口遮罩${evictedSuffix}` : '已暂停窗口遮罩';
  return {
    ok: true,
    text,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
  };
}

async function postWindowPrivacyBlur(
  selWin: ShareableWindowInfo,
  nextBlurred: boolean,
): Promise<PrivacyBlurActionResult> {
  const r = await apiPost<PrivacyBlurResponse>('/api/admin/windows/privacy-blur', {
    window_id: selWin.id,
    blurred: nextBlurred,
  });
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '更新窗口遮罩失败' };
  }
  const winLabel = formatWindowOptionLabel(selWin);
  const evicted = extractEvictedViewerCount(r.data);
  const evictedSuffix = evicted > 0 ? `（已自动撤回 ${evicted} 位单窗口观众）` : '';
  const text = nextBlurred
    ? `已对「${winLabel}」开启窗口遮罩保护${evictedSuffix}`
    : `已取消「${winLabel}」的窗口遮罩保护`;
  return {
    ok: true,
    text,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
  };
}

async function postWindowMaskStyle(style: WindowMaskStyle): Promise<PrivacyBlurActionResult> {
  const r = await apiPost<PrivacyBlurResponse>('/api/admin/windows/privacy-blur', { style });
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '更新遮罩效果失败' };
  }
  const label = WINDOW_MASK_STYLE_OPTIONS.find((opt) => opt.value === style)?.label || style;
  return {
    ok: true,
    text: `已将窗口遮罩效果切换为「${label}」`,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
  };
}

async function postWindowMaskColor(color: string): Promise<PrivacyBlurActionResult> {
  const normalized = normalizeMaskHex(color);
  const r = await apiPost<PrivacyBlurResponse>('/api/admin/windows/privacy-blur', { color: normalized });
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '更新遮罩颜色失败' };
  }
  const preset = WINDOW_MASK_COLOR_PRESETS.find((p) => p.hex === normalized);
  const desc = preset ? `${preset.name} (${normalized})` : normalized;
  return {
    ok: true,
    text: `已将窗口遮罩颜色设为 ${desc}`,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
  };
}

async function postWindowMaskGroups(
  groups: WindowMaskGroup[],
  okText: string,
): Promise<PrivacyBlurActionResult> {
  const r = await apiPost<PrivacyBlurResponse>('/api/admin/windows/privacy-blur', { groups });
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '保存窗口遮罩分组失败' };
  }
  const evicted = extractEvictedViewerCount(r.data);
  const evictedSuffix = evicted > 0 ? `（已自动撤回 ${evicted} 位单窗口观众）` : '';
  return {
    ok: true,
    text: `${okText}${evictedSuffix}`,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
  };
}

async function postToggleWindowMaskGroup(
  group: WindowMaskGroup,
  nextEnabled: boolean,
  ensureMasterEnabled = false,
): Promise<PrivacyBlurActionResult> {
  const payload: Record<string, unknown> = {
    toggle_group_id: group.id,
    group_enabled: nextEnabled,
  };
  if (ensureMasterEnabled && nextEnabled) {
    payload.enabled = true;
  }
  const r = await apiPost<PrivacyBlurResponse>('/api/admin/windows/privacy-blur', payload);
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '切换遮罩分组状态失败' };
  }
  const evicted = extractEvictedViewerCount(r.data);
  const evictedSuffix = evicted > 0 ? `（已自动撤回 ${evicted} 位单窗口观众）` : '';
  const text = nextEnabled
    ? `已开启遮罩分组「${group.name}」${evictedSuffix}`
    : `已停用遮罩分组「${group.name}」`;
  return {
    ok: true,
    text,
    windows: Array.isArray(r.data?.windows) ? r.data.windows : undefined,
  };
}

function maskTargetKey(t: WindowMaskTarget): string {
  return `${t.app.trim().toLowerCase()}::${(t.title || '').trim().toLowerCase()}`;
}

function formatMaskTargetLabel(t: WindowMaskTarget): string {
  const app = t.app.trim();
  const title = (t.title || '').trim();
  return title ? `${app} · ${truncateGraphemeSafe(title, 20)}` : `${app}（整类应用）`;
}

function dedupeMaskTargets(targets: WindowMaskTarget[]): WindowMaskTarget[] {
  const seen = new Set<string>();
  const out: WindowMaskTarget[] = [];
  for (const t of targets) {
    const app = t.app.trim();
    if (!app) continue;
    const title = t.title ? t.title.trim() : '';
    const item: WindowMaskTarget = title ? { app, title } : { app, title: null };
    const k = maskTargetKey(item);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(item);
  }
  return out;
}

interface MaskGroupEditorState {
  editingId: string | null;
  name: string;
  appOnly: boolean;
  selectedWinIds: number[];
  preservedTargets: WindowMaskTarget[];
}

function buildInitialEditorState(
  group: WindowMaskGroup | null,
  windows: ShareableWindowInfo[],
): MaskGroupEditorState {
  if (!group) {
    return { editingId: null, name: '', appOnly: false, selectedWinIds: [], preservedTargets: [] };
  }
  const allAppOnly = group.targets.length > 0 && group.targets.every((t) => !t.title);
  const selectedWinIds: number[] = [];
  const matchedKeys = new Set<string>();
  for (const w of windows) {
    const match = group.targets.find((t) => {
      const sameApp = t.app.trim().toLowerCase() === w.app.trim().toLowerCase();
      if (!sameApp) return false;
      return !t.title || t.title.trim().toLowerCase() === w.title.trim().toLowerCase();
    });
    if (match) {
      selectedWinIds.push(w.id);
      matchedKeys.add(maskTargetKey(match));
    }
  }
  const preservedTargets = group.targets.filter((t) => !matchedKeys.has(maskTargetKey(t)));
  return {
    editingId: group.id,
    name: group.name,
    appOnly: allAppOnly,
    selectedWinIds,
    preservedTargets,
  };
}

function WindowMaskGroupEditor({
  editor,
  windows,
  busy,
  onChange,
  onSave,
  onCancel,
}: {
  editor: MaskGroupEditorState;
  windows: ShareableWindowInfo[];
  busy: boolean;
  onChange: (patch: Partial<MaskGroupEditorState>) => void;
  onSave: () => Promise<void>;
  onCancel: () => void;
}) {
  const toggleWin = (winId: number, checked: boolean) => {
    const next = checked
      ? [...editor.selectedWinIds.filter((id) => id !== winId), winId]
      : editor.selectedWinIds.filter((id) => id !== winId);
    onChange({ selectedWinIds: next });
  };

  const removePreserved = (idx: number) => {
    onChange({ preservedTargets: editor.preservedTargets.filter((_, i) => i !== idx) });
  };

  return (
    <div
      id="windowMaskGroupEditor"
      style={{
        marginTop: '8px',
        padding: '10px',
        borderRadius: '8px',
        border: '1px solid var(--border)',
        background: 'var(--panel-alt, rgba(148,163,184,.06))',
      }}
    >
      <div class="row" style={{ gap: '8px', flexWrap: 'wrap', marginBottom: '8px' }}>
        <input
          id="maskGroupNameInput"
          type="text"
          maxLength={40}
          placeholder="分组名称，如 聊天与邮件"
          style={{ width: '170px', padding: '4px 8px', fontSize: '12px' }}
          value={editor.name}
          onInput={(e) => onChange({ name: (e.currentTarget as HTMLInputElement).value })}
        />
        <label class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
          <input
            id="maskGroupAppOnlyChk"
            type="checkbox"
            checked={editor.appOnly}
            onChange={(e) => onChange({ appOnly: (e.currentTarget as HTMLInputElement).checked })}
          />
          <span>仅按应用名匹配整类窗口</span>
        </label>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 12px', marginBottom: '8px' }}>
        {windows.length === 0 ? (
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>当前无已打开的可选窗口</span>
        ) : (
          windows.map((w) => {
            const checked = editor.selectedWinIds.includes(w.id);
            return (
              <label key={w.id} class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  data-mask-win-id={w.id}
                  checked={checked}
                  onChange={(e) => toggleWin(w.id, (e.currentTarget as HTMLInputElement).checked)}
                />
                <span>{formatWindowOptionLabel(w)}</span>
              </label>
            );
          })
        )}
      </div>

      {editor.preservedTargets.length > 0 && (
        <div class="row" style={{ gap: '6px', flexWrap: 'wrap', marginBottom: '8px' }}>
          <span style={{ color: 'var(--muted)', fontSize: '11px' }}>未打开的已保存目标：</span>
          {editor.preservedTargets.map((t, idx) => (
            <span key={maskTargetKey(t)} class="badge info" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
              {formatMaskTargetLabel(t)}
              <button
                type="button"
                style={{ padding: '0 4px', fontSize: '10px', lineHeight: 1.2 }}
                onClick={() => removePreserved(idx)}
              >
                移除
              </button>
            </span>
          ))}
        </div>
      )}

      <div class="row" style={{ gap: '6px' }}>
        <button
          type="button"
          id="btnSaveMaskGroup"
          class="primary"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          disabled={busy}
          onClick={() => void onSave()}
        >
          保存分组
        </button>
        <button
          type="button"
          id="btnCancelMaskGroup"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={onCancel}
        >
          取消
        </button>
      </div>
    </div>
  );
}

function WindowMaskGroupRow({
  group,
  busy,
  onToggle,
  onEdit,
  onDelete,
}: {
  group: WindowMaskGroup;
  busy: boolean;
  onToggle: () => Promise<void>;
  onEdit: () => void;
  onDelete: () => Promise<void>;
}) {
  const previewTargets = group.targets.slice(0, 3).map(formatMaskTargetLabel).join('、');
  const moreSuffix = group.targets.length > 3 ? ` 等 ${group.targets.length} 项` : '';
  return (
    <div
      class="row"
      data-mask-group-id={group.id}
      style={{
        justifyContent: 'space-between',
        gap: '8px',
        padding: '6px 8px',
        borderRadius: '6px',
        border: '1px solid var(--border)',
        flexWrap: 'wrap',
      }}
    >
      <div class="row" style={{ gap: '6px', flexWrap: 'wrap', alignItems: 'center' }}>
        <strong style={{ fontSize: '12px' }}>{group.name}</strong>
        <span class={`badge ${group.enabled ? 'warn' : 'info'}`}>
          {group.enabled ? '已启用' : '已停用'}
        </span>
        <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
          {group.targets.length} 个窗口/应用
          {previewTargets ? `（${previewTargets}${moreSuffix}）` : ''}
        </span>
      </div>
      <div class="row-actions">
        <button
          type="button"
          data-mask-group-toggle={group.id}
          class={group.enabled ? 'warn' : 'ok'}
          style={{ padding: '3px 8px', fontSize: '12px' }}
          disabled={busy}
          onClick={() => void onToggle()}
        >
          {group.enabled ? '停用' : '开启'}
        </button>
        <button
          type="button"
          style={{ padding: '3px 8px', fontSize: '12px' }}
          disabled={busy}
          onClick={onEdit}
        >
          编辑
        </button>
        <button
          type="button"
          class="danger"
          style={{ padding: '3px 8px', fontSize: '12px' }}
          disabled={busy}
          onClick={() => void onDelete()}
        >
          删除
        </button>
      </div>
    </div>
  );
}

function WindowMaskGroupsSection({
  groups,
  windows,
  busy,
  onSaveGroups,
  onToggleGroup,
  onWarn,
}: {
  groups: WindowMaskGroup[];
  windows: ShareableWindowInfo[];
  busy: boolean;
  onSaveGroups: (nextGroups: WindowMaskGroup[], okText: string) => Promise<boolean>;
  onToggleGroup: (group: WindowMaskGroup, nextEnabled: boolean) => Promise<void>;
  onWarn: (msg: string) => void;
}) {
  const [editor, setEditor] = useState<MaskGroupEditorState | null>(null);
  const enabledCount = groups.filter((g) => g.enabled).length;

  const handleSaveEditor = async () => {
    if (!editor) return;
    const name = editor.name.trim();
    if (!name) {
      onWarn('请输入遮罩分组名称');
      return;
    }
    const picked: WindowMaskTarget[] = editor.selectedWinIds
      .map((id) => windows.find((w) => w.id === id))
      .filter((w): w is ShareableWindowInfo => !!w)
      .map((w) => ({ app: w.app, title: editor.appOnly ? null : (w.title || null) }));
    const targets = dedupeMaskTargets([...picked, ...editor.preservedTargets]);
    if (targets.length === 0) {
      onWarn('请至少勾选一个要遮罩的窗口');
      return;
    }
    const existing = editor.editingId ? groups.find((g) => g.id === editor.editingId) : null;
    const nextGroup: WindowMaskGroup = {
      id: existing ? existing.id : `grp-${Date.now().toString(36)}`,
      name,
      enabled: existing ? existing.enabled : true,
      label: null,
      targets,
    };
    const nextGroups = existing
      ? groups.map((g) => (g.id === existing.id ? nextGroup : g))
      : [...groups, nextGroup];
    const ok = await onSaveGroups(
      nextGroups,
      existing ? `已更新遮罩分组「${name}」` : `已新建并启用遮罩分组「${name}」`,
    );
    if (ok) setEditor(null);
  };

  return (
    <div
      id="windowMaskGroupsSection"
      style={{
        marginTop: '12px',
        paddingTop: '10px',
        borderTop: '1px dashed var(--border)',
      }}
    >
      <div class="row" style={{ justifyContent: 'space-between', gap: '8px', marginBottom: '6px', flexWrap: 'wrap' }}>
        <div class="row" style={{ gap: '8px' }}>
          <strong style={{ fontSize: '12px' }}>遮罩分组</strong>
          <span class={`badge ${enabledCount > 0 ? 'warn' : 'info'}`}>
            {groups.length > 0 ? `已启用 ${enabledCount}/${groups.length} 组` : '0 组'}
          </span>
        </div>
        <button
          type="button"
          id="btnNewWindowMaskGroup"
          style={{ padding: '3px 10px', fontSize: '12px' }}
          disabled={busy}
          onClick={() => setEditor(buildInitialEditorState(null, windows))}
        >
          新建分组
        </button>
      </div>

      {groups.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          {groups.map((g) => (
            <WindowMaskGroupRow
              key={g.id}
              group={g}
              busy={busy}
              onToggle={() => onToggleGroup(g, !g.enabled)}
              onEdit={() => setEditor(buildInitialEditorState(g, windows))}
              onDelete={async () => {
                await onSaveGroups(
                  groups.filter((x) => x.id !== g.id),
                  `已删除遮罩分组「${g.name}」`,
                );
              }}
            />
          ))}
        </div>
      )}

      {editor && (
        <WindowMaskGroupEditor
          editor={editor}
          windows={windows}
          busy={busy}
          onChange={(patch) => setEditor((prev) => (prev ? { ...prev, ...patch } : prev))}
          onSave={handleSaveEditor}
          onCancel={() => setEditor(null)}
        />
      )}
    </div>
  );
}

async function fetchShareableWindows(): Promise<RefreshWindowsResult> {
  const r = await api<{ supported?: boolean; windows?: ShareableWindowInfo[] }>('/api/admin/windows');
  if (!r.ok || !r.data) {
    return { ok: false, err: r.data?.error || '刷新窗口列表失败' };
  }
  return { ok: true, list: r.data.windows || [] };
}

function WindowShareHeaderActions({
  windowViewerCount,
  onRestore,
  onRefreshWindows,
}: {
  windowViewerCount: number;
  onRestore: () => Promise<void>;
  onRefreshWindows: () => Promise<void>;
}) {
  return (
    <>
      {windowViewerCount > 0 && (
        <button
          type="button"
          id="btnRestoreWindowViewers"
          class="warn"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={() => void onRestore()}
        >
          恢复默认屏幕 ({windowViewerCount})
        </button>
      )}
      <button type="button" onClick={() => void onRefreshWindows()}>刷新窗口列表</button>
    </>
  );
}

function isLowPowerWebPaused(settings: AdminState['settings']): boolean {
  return !!(settings.low_power && (settings.low_power_policy?.pause_web_sharing ?? true));
}

function resolveActivateTarget(target: string, choices: ScreenChoice[]): string {
  return target && target !== 'current' && choices.some((sc) => sc.id === target) ? target : 'current';
}

function usePrivacyBlurActions({
  privacyBlurEnabled,
  selWin,
  isSelBlurred,
  setWindows,
  setMsg,
  showErr,
  showToast,
  onRefresh,
}: {
  privacyBlurEnabled: boolean;
  selWin: ShareableWindowInfo | null;
  isSelBlurred: boolean;
  setWindows: (list: ShareableWindowInfo[]) => void;
  setMsg: (next: { text: string; kind: '' | 'ok' | 'err' | 'warn' }) => void;
  showErr: (err: string) => void;
  showToast: (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void;
  onRefresh: () => Promise<void>;
}) {
  const [blurBusy, setBlurBusy] = useState(false);

  const runAction = async (fn: () => Promise<PrivacyBlurActionResult>): Promise<boolean> => {
    if (blurBusy) return false;
    setBlurBusy(true);
    try {
      const res = await fn();
      if (!res.ok) {
        showErr(res.err);
        return false;
      }
      if (res.windows) setWindows(res.windows);
      setMsg({ text: res.text, kind: 'ok' });
      showToast(res.text, 'ok');
      await onRefresh();
      return true;
    } finally {
      setBlurBusy(false);
    }
  };

  return {
    blurBusy,
    toggleGlobalPrivacyBlur: () => runAction(() => postPrivacyBlurToggle(!privacyBlurEnabled)),
    toggleSelectedWindowPrivacyBlur: async () => {
      if (!selWin) return;
      await runAction(() => postWindowPrivacyBlur(selWin, !isSelBlurred));
    },
    setWindowMaskStyle: async (style: WindowMaskStyle) => {
      await runAction(() => postWindowMaskStyle(style));
    },
    setWindowMaskColor: async (color: string) => {
      await runAction(() => postWindowMaskColor(color));
    },
    saveWindowMaskGroups: (groups: WindowMaskGroup[], okText: string) =>
      runAction(() => postWindowMaskGroups(groups, okText)),
    toggleWindowMaskGroup: async (group: WindowMaskGroup, nextEnabled: boolean) => {
      await runAction(() => postToggleWindowMaskGroup(group, nextEnabled));
    },
  };
}

export function WindowShareCard({ state, onRefresh }: WindowShareCardProps) {
  const showToast = useToast();
  const supported = !!state.host.supports_window_capture;
  const [windows, setWindows] = useState<ShareableWindowInfo[]>(state.windows || []);
  const [selectedId, setSelectedId] = useState(0);
  const selectedIdRef = useRef(0);
  selectedIdRef.current = selectedId;
  const [closedNotice, setClosedNotice] = useState(false);
  const [includePreview, setIncludePreview] = useState(true);
  const [activateTargetScreen, setActivateTargetScreen] = useState('current');
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });
  const serverMaskStyle = resolveMaskStyle(state.settings.window_mask_style);
  const serverMaskColor = normalizeMaskHex(state.settings.window_mask_color);

  useEffect(() => {
    const list = state.windows || [];
    setWindows(list);
    // Privacy invariant: if the selected window closes between polls, NEVER auto-select list[0]!
    // Use selectedIdRef so clicking a newly refreshed window never re-runs this effect against stale state.windows.
    const curSel = selectedIdRef.current;
    if (curSel && !list.some((w) => w.id === curSel)) {
      setSelectedId(0);
      setClosedNotice(true);
      setMsg({ text: '所选窗口已关闭，已取消选中，请重新点选要共享的窗口。', kind: 'warn' });
    }
  }, [state.windows]);

  const showErr = (err: string) => {
    setMsg({ text: err, kind: 'err' });
    showToast(err, 'err');
  };

  const selWin = windows.find((w) => w.id === selectedId) || null;
  const { privacyBlurEnabled, blurredIds, isSelBlurred, isSelProtected } = computePrivacyBlurState(
    state,
    windows,
    selWin,
  );
  const {
    blurBusy,
    toggleGlobalPrivacyBlur,
    toggleSelectedWindowPrivacyBlur,
    setWindowMaskStyle,
    setWindowMaskColor,
    saveWindowMaskGroups,
    toggleWindowMaskGroup,
  } = usePrivacyBlurActions({
    privacyBlurEnabled,
    selWin,
    isSelBlurred,
    setWindows,
    setMsg,
    showErr,
    showToast,
    onRefresh,
  });

  if (!supported) return null;

  const { remoteIds, previewIds, windowViewerIds, hasControllingTarget, hasBoth, pushTargetIds } =
    computeViewerTargets(state, includePreview);
  const maxWebViewers = state.settings.max_web_viewers ?? 0;
  const lowPower = isLowPowerWebPaused(state.settings);
  const activeScreenChoices = buildActiveScreenChoices(state);
  const effectiveActivateTarget = resolveActivateTarget(activateTargetScreen, activeScreenChoices);

  const handlePipStatus = (text: string, kind: PipStatusKind) => {
    setMsg({ text, kind: kind === 'info' ? '' : kind });
    if (kind !== 'ok') showToast(text, kind);
  };

  const refreshWindows = async () => {
    const res = await fetchShareableWindows();
    if (!res.ok) {
      showErr(res.err);
      return;
    }
    setWindows(res.list);
    if (selectedIdRef.current && !res.list.some((w) => w.id === selectedIdRef.current)) {
      setSelectedId(0);
      setClosedNotice(true);
    }
    setMsg({ text: `已刷新窗口列表（共 ${res.list.length} 个可共享窗口）。`, kind: 'ok' });
    showToast('窗口列表已刷新', 'ok');
  };

  const requireShareableSelection = (): ShareableWindowInfo | null => {
    if (!selWin) {
      showToast('请先选择一个窗口', 'warn');
      return null;
    }
    if (isSelProtected) {
      showToast(PRIVACY_BLOCK_TOOLTIP, 'warn');
      return null;
    }
    return selWin;
  };

  const browseSelected = async () => {
    const target = requireShareableSelection();
    if (!target) return;
    await openScreenPreviewPopup(`window:${target.id}`, target.width, target.height, formatWindowOptionLabel(target), (text, kind) => {
      setMsg({ text, kind: kind === 'info' ? '' : kind });
      showToast(text, kind);
    });
  };

  const activateSelected = async () => {
    if (!selWin) {
      showToast('请先选择一个窗口', 'warn');
      return;
    }
    const res = await activateWindowRequest(selWin, effectiveActivateTarget, activeScreenChoices);
    if (!res.ok) {
      showErr(res.err);
      return;
    }
    if (res.windows) setWindows(res.windows);
    setMsg({ text: `已将「${res.winLabel}」唤起到 ${res.destLabel}。`, kind: 'ok' });
    showToast(`窗口已唤起到 ${res.destLabel}`, 'ok');
    await onRefresh();
  };

  const pushToViewers = async () => {
    const target = requireShareableSelection();
    if (!target) return;
    if (pushTargetIds.length === 0) {
      showToast('当前没有在线网页观众', 'warn');
      return;
    }
    const targetDesc = buildPushTargetDesc(remoteIds.length, previewIds.length, hasBoth, includePreview);
    const { okCount, lastErr } = await assignViewersScreen(pushTargetIds, `window:${target.id}`);
    if (okCount > 0) {
      const txt = `已推送至 ${targetDesc}：「${formatWindowOptionLabel(target)}」（仅观看模式）。`;
      setMsg({ text: txt, kind: 'ok' });
      showToast(txt, 'ok');
    } else {
      showErr(lastErr || '推送单窗口失败');
    }
    await onRefresh();
  };

  const restoreDefaultForWindowViewers = async () => {
    if (windowViewerIds.length === 0) return;
    const { okCount } = await assignViewersScreen(windowViewerIds, null);
    if (okCount > 0) {
      const txt = `已为 ${okCount} 位观众恢复默认网页画面`;
      setMsg({ text: txt, kind: 'ok' });
      showToast(txt, 'ok');
    } else {
      showErr('恢复默认画面失败，请刷新确认观众状态');
    }
    await onRefresh();
  };

  const previewText = buildWindowPreviewText(
    selWin,
    closedNotice,
    pushTargetIds.length,
    maxWebViewers,
    isSelProtected,
  );
  const pushMeta = buildPushButtonMeta(remoteIds.length, previewIds.length, hasBoth, maxWebViewers);
  const sortedWindows = sortShareableWindows(windows);

  return (
    <CollapsibleCard
      id="windowShareCard"
      title={
        <>
          <span>应用窗口</span>
          <span id="shareWindowCountBadge" class="badge info">{windows.length} 个窗口</span>
        </>
      }
      actions={
        <WindowShareHeaderActions
          windowViewerCount={windowViewerIds.length}
          onRestore={restoreDefaultForWindowViewers}
          onRefreshWindows={refreshWindows}
        />
      }
    >
      <PrivacyBlurSummaryBar
        blurredCount={blurredIds.size}
        privacyBlurEnabled={privacyBlurEnabled}
        maskStyle={serverMaskStyle}
        maskColor={serverMaskColor}
        busy={blurBusy}
        onSelectStyle={setWindowMaskStyle}
        onSelectColor={setWindowMaskColor}
        onToggleGlobal={async () => {
          await toggleGlobalPrivacyBlur();
        }}
      />
      <WindowChipList
        windows={sortedWindows}
        selectedId={selectedId}
        blurredIds={blurredIds}
        privacyBlurEnabled={privacyBlurEnabled}
        onSelect={(id) => {
          setSelectedId(id);
          setClosedNotice(false);
        }}
      />
      <WindowShareActionsBar
        selWin={selWin}
        previewText={previewText}
        hasBoth={hasBoth}
        includePreview={includePreview}
        onIncludePreviewChange={setIncludePreview}
        activeScreenChoices={activeScreenChoices}
        effectiveActivateTarget={effectiveActivateTarget}
        onActivateTargetChange={setActivateTargetScreen}
        onActivate={activateSelected}
        isSelBlurred={isSelBlurred}
        isSelProtected={isSelProtected}
        blurBusy={blurBusy}
        onToggleWindowBlur={toggleSelectedWindowPrivacyBlur}
        lowPower={lowPower}
        onPipStatus={handlePipStatus}
        onBrowse={browseSelected}
        pushBtnText={pushMeta.text}
        pushBtnTitle={pushMeta.title}
        hasControllingTarget={hasControllingTarget}
        pushDisabled={!selWin || pushTargetIds.length === 0}
        onPush={pushToViewers}
      />
      <WindowMaskGroupsSection
        groups={state.settings.window_mask_groups || []}
        windows={sortedWindows}
        busy={blurBusy}
        onSaveGroups={saveWindowMaskGroups}
        onToggleGroup={toggleWindowMaskGroup}
        onWarn={(text) => showToast(text, 'warn')}
      />
      {msg.text && <div id="windowShareMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}

interface OverviewWindowMaskGroupsCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
  onOpenConfig: () => void;
}

export function OverviewWindowMaskGroupsCard({
  state,
  onRefresh,
  onOpenConfig,
}: OverviewWindowMaskGroupsCardProps) {
  const showToast = useToast();
  const [busy, setBusy] = useState(false);

  if (!state.host.supports_window_capture) {
    return null;
  }

  const maskEnabled = state.settings.privacy_blur_enabled !== false;
  const groups = state.settings.window_mask_groups || [];
  const activeCount = maskEnabled ? groups.filter((g) => g.enabled).length : 0;
  const badgeCls = !maskEnabled ? 'warn' : activeCount > 0 ? 'ok' : 'info';
  const badgeText = !maskEnabled
    ? '总开关已关'
    : activeCount > 0
      ? `已启用 ${activeCount}/${groups.length} 组`
      : groups.length > 0
        ? `已配置 ${groups.length} 组`
        : '未配置分组';

  const toggleMaster = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const res = await postPrivacyBlurToggle(!maskEnabled);
      if (!res.ok) {
        showToast(res.err, 'err');
        return;
      }
      showToast(res.text, 'ok');
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const toggleGroup = async (group: WindowMaskGroup) => {
    if (busy) return;
    setBusy(true);
    try {
      const nextEnabled = !(maskEnabled && group.enabled);
      const res = await postToggleWindowMaskGroup(group, nextEnabled, !maskEnabled);
      if (!res.ok) {
        showToast(res.err, 'err');
        return;
      }
      showToast(res.text, 'ok');
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="card" id="overviewWindowMaskCard">
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
        <div class="row" style={{ gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <strong style={{ fontSize: '14px' }}>窗口遮罩分组</strong>
          <span class={`badge ${badgeCls}`} id="overviewWindowMaskBadge">{badgeText}</span>
          {groups.length === 0 && (
            <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
              暂未配置分组，点右侧「配置」添加需要一键遮罩的窗口
            </span>
          )}
        </div>
        <div class="row" style={{ gap: '6px' }}>
          {groups.length > 0 && (
            <button
              type="button"
              id="btnOverviewWindowMaskMaster"
              class={maskEnabled ? 'warn' : 'ok'}
              disabled={busy}
              onClick={() => void toggleMaster()}
            >
              {maskEnabled ? '暂停遮罩' : '开启遮罩'}
            </button>
          )}
          <button type="button" id="btnOverviewWindowMaskConfig" onClick={onOpenConfig}>
            配置
          </button>
        </div>
      </div>
      {groups.length > 0 && (
        <div class="sku-chips" id="overviewWindowMaskGroupsChips" style={{ marginTop: '8px' }}>
          {groups.map((group) => {
            const active = maskEnabled && group.enabled;
            const preview = group.targets.slice(0, 3).map(formatMaskTargetLabel).join('、');
            const tip = `${group.name}（${group.targets.length} 项${preview ? `：${preview}` : ''}）— 点击${active ? '停用' : '开启'}`;
            return (
              <button
                key={group.id}
                type="button"
                class={`sku-chip${active ? ' selected-ok' : ''}`}
                data-overview-mask-group={group.id}
                aria-pressed={active ? 'true' : 'false'}
                title={tip}
                disabled={busy}
                onClick={() => void toggleGroup(group)}
              >
                {group.name}（{group.targets.length}）
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
