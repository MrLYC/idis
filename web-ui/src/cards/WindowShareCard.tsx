import { useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { PipToggleButton } from '../components/PipToggleButton';
import { useToast } from '../components/Toast';
import type { AdminState, ShareableWindowInfo } from '../types';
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
): string {
  if (!selWin) {
    return closedNotice ? '所选窗口已关闭，请重新点选上方窗口' : '请点选上方窗口';
  }
  let suffix = '';
  if (selWin.on_screen === false) {
    suffix = '（⚠ 该窗口已最小化或在其他桌面，请先切到前台否则可能黑屏）';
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
      text: `推送给在线网页观众 (${remoteCount})`,
      title: hasBoth
        ? '将所选窗口推送给当前在线网页观众（勾选「同步本地预览窗」可同时核对预览画面）'
        : '将所选窗口推送给当前所有在线网页观众（仅观看模式）',
    };
  }
  if (previewCount > 0) {
    return {
      text: `推送给在线预览窗 (${previewCount})`,
      title: '当前无外部网页观众，点击可将所选窗口直接切换至已打开的预览窗',
    };
  }
  return {
    text: '推送给在线网页观众',
    title: maxWebViewers === 0
      ? '当前无在线观众（网页观看上限为 0，可先点「画中画」「预览窗」，或在「连接与总览」开启观看）'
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

function WindowChipList({
  windows,
  selectedId,
  onSelect,
}: {
  windows: ShareableWindowInfo[];
  selectedId: number;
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
          const app = String(w.app || '').trim();
          const rawTitle = String(w.title || '').trim();
          const shortTitle = truncateGraphemeSafe(rawTitle, 28);
          const label = shortTitle && shortTitle.toLowerCase() !== app.toLowerCase()
            ? `${app} · ${shortTitle}`
            : (app || `窗口 #${w.id}`);
          return (
            <button
              key={w.id}
              type="button"
              class={`win-chip${sel ? ' selected' : ''}`}
              aria-pressed={sel ? 'true' : 'false'}
              data-win-id={w.id}
              title={`${app}${rawTitle ? ` - ${rawTitle}` : ''} (${w.width}×${w.height})`}
              onClick={() => onSelect(w.id)}
            >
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
  lowPower: boolean;
  onPipStatus: (text: string, kind: PipStatusKind) => void;
  onBrowse: () => Promise<void>;
  pushBtnText: string;
  pushBtnTitle: string;
  hasControllingTarget: boolean;
  pushDisabled: boolean;
  onPush: () => Promise<void>;
}) {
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
            唤起到屏幕
          </button>
        </span>
        <PipToggleButton
          id="btnPipWindow"
          screenId={selWin ? `window:${selWin.id}` : '__none__'}
          title={selWin ? formatWindowOptionLabel(selWin) : '所选窗口'}
          variant="secondary"
          disabled={!selWin || lowPower}
          onStatus={onPipStatus}
        />
        <button
          type="button"
          id="btnBrowseWindow"
          disabled={!selWin || lowPower}
          title={lowPower ? '省电模式下已暂停本地预览' : '在本机打开可缩放/全屏的独立预览窗口'}
          onClick={() => void onBrowse()}
        >
          预览窗
        </button>
        <ConfirmButton
          id="btnPushWindowToViewers"
          label={pushBtnText}
          confirmLabel={hasControllingTarget ? '确认推送（将收回控屏）？' : '确认推送该窗口？'}
          className="ok"
          disabled={pushDisabled}
          title={pushBtnTitle}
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

  if (!supported) return null;

  const { remoteIds, previewIds, windowViewerIds, hasControllingTarget, hasBoth, pushTargetIds } =
    computeViewerTargets(state, includePreview);
  const maxWebViewers = state.settings.max_web_viewers ?? 0;
  const lowPower = isLowPowerWebPaused(state.settings);
  const selWin = windows.find((w) => w.id === selectedId) || null;
  const activeScreenChoices = buildActiveScreenChoices(state);
  const effectiveActivateTarget = resolveActivateTarget(activateTargetScreen, activeScreenChoices);

  const showErr = (err: string) => {
    setMsg({ text: err, kind: 'err' });
    showToast(err, 'err');
  };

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

  const browseSelected = async () => {
    if (!selWin) {
      showToast('请先选择一个窗口', 'warn');
      return;
    }
    await openScreenPreviewPopup(`window:${selWin.id}`, selWin.width, selWin.height, formatWindowOptionLabel(selWin), (text, kind) => {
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
    if (!selWin) {
      showToast('请先选择一个窗口', 'warn');
      return;
    }
    if (pushTargetIds.length === 0) {
      showToast('当前没有在线网页观众', 'warn');
      return;
    }
    const targetDesc = buildPushTargetDesc(remoteIds.length, previewIds.length, hasBoth, includePreview);
    const { okCount, lastErr } = await assignViewersScreen(pushTargetIds, `window:${selWin.id}`);
    if (okCount > 0) {
      const txt = `已推送至 ${targetDesc}：「${formatWindowOptionLabel(selWin)}」（仅观看模式）。`;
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

  const previewText = buildWindowPreviewText(selWin, closedNotice, pushTargetIds.length, maxWebViewers);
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
      <WindowChipList
        windows={sortedWindows}
        selectedId={selectedId}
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
        lowPower={lowPower}
        onPipStatus={handlePipStatus}
        onBrowse={browseSelected}
        pushBtnText={pushMeta.text}
        pushBtnTitle={pushMeta.title}
        hasControllingTarget={hasControllingTarget}
        pushDisabled={!selWin || pushTargetIds.length === 0}
        onPush={pushToViewers}
      />
      {msg.text && <div id="windowShareMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}
