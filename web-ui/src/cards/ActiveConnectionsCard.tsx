import { useEffect, useRef, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { RowActionMenu, type RowActionItem } from '../components/RowActionMenu';
import { ScreenSelect } from '../components/ScreenSelect';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type {
  AdminSettings,
  AdminState,
  AnnotationAdminSnapshot,
  GlobalHotkeyEntry,
  ScreenOption,
  SessionInfo,
  ShareableWindowInfo,
  WebP2pSummary,
  WebScreenSnapshot,
  WebViewerInfo,
} from '../types';
import {
  isDirectVideoPipSupported,
  toggleDirectScreenPip,
  useDirectPipState,
  type DirectPipState,
} from '../utils/directPip';
import { openScreenPreviewPopup } from '../utils/format';
import { buildGroupedScreenOptions, resolveScreenDims, type ScreenOptionGroup } from '../utils/screenOptions';

interface ActiveConnectionsCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

type AnnotPermissionMode = 'approval' | 'free';
type ViewerAnnotateAction = 'grant' | 'deny' | 'revoke';

const ANNOT_MODE_OPTIONS: { value: AnnotPermissionMode; label: string; okStyle?: boolean }[] = [
  { value: 'approval', label: '需审批' },
  { value: 'free', label: '自由涂鸦', okStyle: true },
];

const HOTKEY_DISPLAY_MAP: Record<string, string> = {
  esc: 'Esc',
  escape: 'Esc',
  ctrl: 'Ctrl',
  control: 'Ctrl',
  alt: 'Alt',
  option: 'Alt',
  shift: 'Shift',
  cmd: 'Cmd',
  meta: 'Cmd',
  super: 'Cmd',
};

function formatExitHotkeyLabel(raw: string | undefined): string {
  const spec = (raw || 'esc').trim();
  if (!spec) return 'Esc';
  return spec
    .split('+')
    .map((part) => {
      const p = part.trim().toLowerCase();
      if (!p) return '';
      if (HOTKEY_DISPLAY_MAP[p]) return HOTKEY_DISPLAY_MAP[p];
      if (/^f([1-9]|1[0-2])$/.test(p)) return p.toUpperCase();
      return p.length === 1 ? p.toUpperCase() : p[0].toUpperCase() + p.slice(1);
    })
    .filter(Boolean)
    .join('+');
}

const DEFAULT_ANNOT_PALETTE = [
  '#C85C5C',
  '#5286B8',
  '#5CA684',
  '#C79E54',
  '#9170B8',
  '#C26E8E',
  '#54A8AB',
  '#C77B54',
  '#94AC59',
  '#6E7BB8',
];
const DEFAULT_ANNOT_PALETTE_NAMES = [
  '茜红',
  '霁蓝',
  '竹青',
  '缃黄',
  '丁香',
  '海棠',
  '天青',
  '赭石',
  '苔绿',
  '花青',
];

const ANNOT_HOTKEY_KINDS = new Set([
  'toggle_host_draw',
  'toggle_annotations_enabled',
  'clear_all_annotations',
  'toggle_annotation',
  'clear_annotations',
]);

function formatAnnotColorLabel(
  hex: string | null | undefined,
  palette: string[],
  paletteNames: string[],
): string {
  if (!hex) return '';
  const idx = palette.findIndex((c) => c.toUpperCase() === hex.toUpperCase());
  const name = idx >= 0 ? paletteNames[idx] : '';
  return name ? `${name} (${hex})` : hex;
}

function resolveIpadPreviewScreen(
  sess: SessionInfo,
  screens: ScreenOption[],
  windows: ShareableWindowInfo[],
  ipadMirrorScreen: string | undefined,
): { screenId: string; width: number; height: number; label: string } {
  const selfFp = (sess.fingerprint || '').trim().toLowerCase();
  const selfName = (sess.name || '').trim().toLowerCase();
  const ownIpadScreen = screens.find((sc) => {
    if (sc.kind !== 'ipad') return false;
    const scFp = (sc.device_fingerprint || '').trim().toLowerCase();
    if (selfFp && scFp && selfFp === scFp) return true;
    return !selfFp && !!selfName && sc.id.toLowerCase() === `ipad:${selfName}`;
  });
  if (ownIpadScreen) {
    return {
      screenId: ownIpadScreen.id,
      width: ownIpadScreen.width || sess.width || 1280,
      height: ownIpadScreen.height || sess.height || 960,
      label: `iPad · ${sess.name || 'iPad'}`,
    };
  }
  const target = (sess.target_screen || '').trim();
  const sid = target && target !== 'extend' ? target : (ipadMirrorScreen || 'main');
  const info = resolveScreenDims(sid, screens, windows, sess.width || 1280, sess.height || 720);
  return { screenId: sid, width: info.width, height: info.height, label: info.label };
}

function computeP2pCompactSummary(s: AdminSettings, p2p: WebP2pSummary): { cls: string; text: string; detail: string } {
  const muxTotal = (p2p.mux_hits || 0) + (p2p.mux_misses || 0);
  const muxDetail = muxTotal > 0 ? `共享封装省 ${Math.round(((p2p.mux_hits || 0) * 100) / muxTotal)}%` : '';
  const muxSuffix = muxDetail ? ` · ${muxDetail}` : '';
  if (s.p2p_relay_enabled === false) {
    return { cls: 'badge', text: '直连传输', detail: `P2P 已关闭 · 纯 WS 直推${muxSuffix}` };
  }
  if ((p2p.p2p_viewers || 0) > 0) {
    return {
      cls: 'badge ok',
      text: `多人加速中 · 省 ${p2p.bandwidth_saved_pct}%`,
      detail: `P2P 接力中 · 主机直推 ${p2p.direct_viewers}/${p2p.total_viewers} 路${muxSuffix}`,
    };
  }
  if ((p2p.total_viewers || 0) >= 2 && p2p.inactive_reason) {
    return {
      cls: 'badge warn',
      text: '直连传输',
      detail: `P2P 未激活（${p2p.inactive_reason}）${muxSuffix}`,
    };
  }
  return {
    cls: 'badge info',
    text: '多人自动加速',
    detail: `≥2 人观看同一画面时自动局域网接力${muxSuffix}`,
  };
}

function formatViewerNetDetail(v: WebViewerInfo): string {
  if (v.target_screen) return '独立画面流';
  if (v.p2p_active && (v.p2p_children || 0) > 0) {
    return `P2P 接力（← #${v.p2p_parent_id} · 中继 ${v.p2p_children} 人）`;
  }
  if (v.p2p_active) return `P2P 加速（← #${v.p2p_parent_id}）`;
  if ((v.p2p_children || 0) > 0) return `直连根 · 中继 ${v.p2p_children} 人`;
  if (v.p2p_parent_id) return `P2P 握手中（→ #${v.p2p_parent_id}）`;
  if (v.p2p_fallback_reason) return `直连（${v.p2p_fallback_reason}）`;
  return '直连';
}

function SessionStatusBadge({ sess }: { sess: SessionInfo }) {
  if (sess.awaiting_confirm) return <span class="badge warn">待审批</span>;
  if (sess.stream_paused || sess.paused) return <span class="badge warn">已暂停</span>;
  if (sess.streaming) return <span class="badge ok">投屏中</span>;
  return <span class="badge info">已连接</span>;
}

function ViewerStatusBadge({ v, isSingleWin }: { v: WebViewerInfo; isSingleWin: boolean }) {
  if (v.can_control) return <span class="badge ok">键鼠模式</span>;
  if (v.is_preview_only) return <span class="badge info">本机预览</span>;
  if (isSingleWin) return <span class="badge info">单窗仅观看</span>;
  return <span class="badge">仅观看</span>;
}

function SessionTransportDetails({ sess }: { sess: SessionInfo }) {
  const rttMs = sess.abr?.rtt_ms ?? sess.rtt_ms;
  const abrTier = sess.abr?.tier ?? sess.abr_tier ?? 0;
  return (
    <details class="tech-disclosure" style={{ marginTop: '3px' }}>
      <summary>ⓘ 传输详情</summary>
      <div style={{ marginTop: '3px' }}>
        在途 {sess.in_flight ?? 0}/{sess.max_in_flight ?? '-'} · 丢帧 {sess.dropped_frames ?? 0} · 空闲 {sess.idle_secs ?? 0}s
        {typeof rttMs === 'number' ? ` · RTT ${Math.round(rttMs)}ms` : ''}
        {sess.is_pixel_exact ? ' · 点对点' : ''}
        {sess.abr?.unfocused_fps_halved ? ' · 失焦降半帧' : ''}
        {abrTier > 0 ? ` · ABR T${abrTier}` : ''}
        {sess.fingerprint && <> · <code>{sess.fingerprint}</code></>}
      </div>
    </details>
  );
}

const DIRECT_PIP_SUPPORTED = isDirectVideoPipSupported();

function buildPipRowAction(
  pip: DirectPipState,
  screenId: string | null,
  title: string,
  disabled: boolean,
  onToast: (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void,
): RowActionItem {
  if (!DIRECT_PIP_SUPPORTED) {
    return {
      id: 'pip',
      label: '画中画预览',
      disabled: true,
      title: '当前浏览器不支持系统画中画（可改用预览窗）',
      onSelect: () => {},
    };
  }
  const key = screenId && screenId.trim() ? screenId.trim() : 'default';
  const active = pip.activeScreenId === key;
  const busy = pip.busyScreenId === key;
  const ready = pip.readyScreenId === key;
  const anyBusy = !!pip.busyScreenId;
  const label = active || busy ? '停止画中画' : ready ? '弹出画中画' : '画中画预览';
  const tip = busy
    ? '画中画正在连接首帧，点击可立即取消'
    : active
      ? '关闭系统画中画浮窗（关闭后自动停止推流）'
      : ready
        ? '画面已就绪，点击弹出系统画中画浮窗'
        : '弹出系统置顶画中画浮窗：仅画面、只读观看';
  return {
    id: 'pip',
    label,
    active: active || busy,
    disabled: (disabled && !active && !busy) || (anyBusy && !busy && !active),
    title: tip,
    onSelect: () => {
      void toggleDirectScreenPip(screenId, title, onToast);
    },
  };
}

function buildClearAnnotRowAction(
  strokes: number | undefined,
  subjectLabel: string,
  onClear: () => void,
): RowActionItem {
  const count = strokes || 0;
  return {
    id: 'clear-annot',
    label: '清除涂鸦',
    badge: count > 0 ? String(count) : undefined,
    disabled: count <= 0,
    title: count > 0 ? `清除${subjectLabel}在所有屏幕上的 ${count} 条涂鸦笔迹` : `${subjectLabel}当前暂无涂鸦`,
    onSelect: onClear,
  };
}

interface IpadSessionRowProps {
  sess: SessionInfo;
  screens: ScreenOption[];
  windows: ShareableWindowInfo[];
  ipadMirrorScreen: string | undefined;
  supportsVd: boolean;
  lowPower: boolean;
  annotPalette: string[];
  annotPaletteNames: string[];
  pip: DirectPipState;
  onAssignScreen: (key: string, val: string, el: HTMLSelectElement, prevVal: string) => void;
  onToggleDraw: (sess: SessionInfo) => void;
  onClearAnnotations: (sess: SessionInfo) => void;
  onDisconnect: (key: string) => void;
  onToast: (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void;
}

function IpadSessionRow({
  sess,
  screens,
  windows,
  ipadMirrorScreen,
  supportsVd,
  lowPower,
  annotPalette,
  annotPaletteNames,
  pip,
  onAssignScreen,
  onToggleDraw,
  onClearAnnotations,
  onDisconnect,
  onToast,
}: IpadSessionRowProps) {
  const curTarget = sess.target_screen || '';
  const rowIpadGroups = buildGroupedScreenOptions({
    mode: 'ipad_session',
    screens,
    supportsVirtualDisplay: supportsVd,
    excludeSelfIpadFp: sess.fingerprint || '',
    excludeSelfIpadName: sess.name || '',
  });
  const ipadPreview = resolveIpadPreviewScreen(sess, screens, windows, ipadMirrorScreen);
  const resTxt = sess.width && sess.height
    ? `${sess.width}×${sess.height}${sess.hidpi ? ` (${sess.hidpi}x)` : ''}`
    : '-';
  const menuItems: RowActionItem[] = [
    buildPipRowAction(pip, ipadPreview.screenId, ipadPreview.label, lowPower || !sess.streaming, onToast),
    {
      id: 'preview',
      label: '预览窗',
      disabled: lowPower || !sess.streaming,
      title: lowPower ? '省电模式下已暂停本地预览' : `在本机打开独立预览窗口：${ipadPreview.label}`,
      onSelect: () => void openScreenPreviewPopup(ipadPreview.screenId, ipadPreview.width, ipadPreview.height, ipadPreview.label, onToast),
    },
    buildClearAnnotRowAction(sess.annotation_strokes, '该设备', () => onClearAnnotations(sess)),
    {
      id: 'disconnect',
      label: '断开连接',
      danger: true,
      dividerBefore: true,
      onSelect: () => onDisconnect(sess.key),
    },
  ];

  return (
    <tr data-session-key={sess.key}>
      <td>
        <div>
          {sess.annotation_color && (
            <span
              title={`iPad 专属涂鸦色：${formatAnnotColorLabel(sess.annotation_color, annotPalette, annotPaletteNames)}`}
              style={{
                display: 'inline-block',
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                background: sess.annotation_color,
                border: '1px solid rgba(15,23,42,.35)',
                marginRight: '6px',
                verticalAlign: 'middle',
              }}
            />
          )}
          <strong>{sess.name || 'iPad'}</strong>
          {sess.annotation_draw_mode && (
            <span class="badge warn" style={{ marginLeft: '6px', fontSize: '10px' }}>涂鸦中</span>
          )}
          {(sess.annotation_strokes || 0) > 0 && (
            <span
              class="badge info"
              style={{ marginLeft: '6px', fontSize: '10px' }}
              title={`该设备当前有 ${sess.annotation_strokes} 条涂鸦笔迹`}
            >
              {sess.annotation_strokes} 笔
            </span>
          )}
        </div>
        {sess.model && <div style={{ color: 'var(--muted)', fontSize: '11px' }}>{sess.model}</div>}
      </td>
      <td>
        <span class="badge info">{sess.transport}</span>
        <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '2px' }}>
          <code>{sess.key}</code>
        </div>
      </td>
      <td>
        <ScreenSelect
          value={curTarget}
          groups={rowIpadGroups}
          fallbackLabel={sess.screen_label || curTarget}
          style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '210px' }}
          onChange={(val, el) => onAssignScreen(sess.key, val, el, curTarget)}
        />
      </td>
      <td>
        <div class="row" style={{ gap: '5px' }}>
          <SessionStatusBadge sess={sess} />
          <span style={{ fontSize: '12px' }}>{resTxt}</span>
          {typeof sess.actual_fps === 'number' && sess.actual_fps > 0 && (
            <span style={{ color: 'var(--muted)', fontSize: '11px' }}>
              {Math.round(sess.actual_fps)}fps
              {typeof sess.actual_bitrate_kbps === 'number' && sess.actual_bitrate_kbps > 0
                ? ` · ${(sess.actual_bitrate_kbps / 1000).toFixed(1)}M`
                : ''}
            </span>
          )}
        </div>
        <SessionTransportDetails sess={sess} />
      </td>
      <td>
        <div class="row-actions">
          <button
            type="button"
            class={sess.annotation_draw_mode ? 'warn' : undefined}
            disabled={!sess.authorized}
            title={
              !sess.authorized
                ? '设备尚未完成握手授权'
                : sess.annotation_draw_mode
                  ? '点击退出 iPad 直画涂鸦模式'
                  : '开启后在 iPad 上直接涂鸦（不移动电脑光标）'
            }
            onClick={() => onToggleDraw(sess)}
          >
            {sess.annotation_draw_mode ? '退出涂鸦' : '涂鸦'}
          </button>
          <RowActionMenu ariaLabel={`${sess.name || 'iPad'} 更多操作`} items={menuItems} />
        </div>
      </td>
    </tr>
  );
}

interface IpadSessionsSectionProps {
  sessions: SessionInfo[];
  screens: ScreenOption[];
  windows: ShareableWindowInfo[];
  ipadMirrorScreen: string | undefined;
  supportsVd: boolean;
  lowPower: boolean;
  annotPalette: string[];
  annotPaletteNames: string[];
  onRefresh: () => Promise<void>;
}

function IpadSessionsSection({
  sessions,
  screens,
  windows,
  ipadMirrorScreen,
  supportsVd,
  lowPower,
  annotPalette,
  annotPaletteNames,
  onRefresh,
}: IpadSessionsSectionProps) {
  const showToast = useToast();
  const pip = useDirectPipState();

  const disconnectSession = async (key: string) => {
    const r = await apiPost('/api/admin/sessions/disconnect', { key });
    if (!r.ok) {
      showToast(r.data?.error || '断开会话失败', 'err');
      return;
    }
    showToast(key === '*' ? '已断开全部远程设备' : '已断开设备连接', 'ok');
    await onRefresh();
  };

  const assignIpadScreen = async (key: string, screenId: string, selectEl?: HTMLSelectElement, prevVal?: string) => {
    const r = await apiPost('/api/admin/sessions/screen', { key, screen_id: screenId || null });
    if (!r.ok) {
      if (selectEl && prevVal !== undefined) selectEl.value = prevVal;
      showToast(r.data?.error || '切换设备屏幕失败', 'err');
      return;
    }
    showToast('已切换设备显示屏幕', 'ok');
    await onRefresh();
  };

  const toggleIpadDraw = async (sess: SessionInfo) => {
    const next = !sess.annotation_draw_mode;
    const r = await apiPost('/api/admin/annotations/ipad-draw', { key: sess.key, enabled: next });
    if (!r.ok) { showToast(r.data?.error || '切换 iPad 涂鸦模式失败', 'err'); return; }
    showToast(
      next
        ? `已开启 ${sess.name || 'iPad'} 直画涂鸦（不移动电脑光标）`
        : `已退出 ${sess.name || 'iPad'} 涂鸦模式`,
      'ok',
    );
    await onRefresh();
  };

  const clearIpadAnnotations = async (sess: SessionInfo) => {
    const r = await apiPost('/api/admin/annotations/clear', { session_key: sess.key });
    if (!r.ok) {
      showToast(r.data?.error || '清除设备涂鸦失败', 'err');
      return;
    }
    showToast(`已清除 ${sess.name || 'iPad'} 的屏幕涂鸦`, 'ok');
    await onRefresh();
  };

  return (
    <>
      <div class="conn-section-hd" style={{ marginTop: '4px' }}>
        <span>设备</span>
        {sessions.length > 0 && (
          <ConfirmButton
            label="全部断开"
            confirmLabel="确认断开全部设备？"
            onConfirm={() => disconnectSession('*')}
          />
        )}
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>设备</th>
              <th>连接方式</th>
              <th>显示屏幕</th>
              <th>画面与状态</th>
              <th style={{ textAlign: 'right' }}>操作</th>
            </tr>
          </thead>
          <tbody id="sessionsBody">
            {sessions.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ color: 'var(--muted)' }}>暂无已连接的 iPad 设备</td>
              </tr>
            ) : (
              sessions.map((sess) => (
                <IpadSessionRow
                  key={sess.key}
                  sess={sess}
                  screens={screens}
                  windows={windows}
                  ipadMirrorScreen={ipadMirrorScreen}
                  supportsVd={supportsVd}
                  lowPower={lowPower}
                  annotPalette={annotPalette}
                  annotPaletteNames={annotPaletteNames}
                  pip={pip}
                  onAssignScreen={(key, val, el, prevVal) => void assignIpadScreen(key, val, el, prevVal)}
                  onToggleDraw={(item) => void toggleIpadDraw(item)}
                  onClearAnnotations={(item) => void clearIpadAnnotations(item)}
                  onDisconnect={(key) => void disconnectSession(key)}
                  onToast={(t, k) => showToast(t, k)}
                />
              ))
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}

function resolveRemoteViewerPopupDims(
  v: WebViewerInfo,
  webScreen: WebScreenSnapshot | undefined,
  windows: ShareableWindowInfo[],
): { sid: string | null; width: number; height: number } {
  const sid = (v.target_screen || '').trim();
  let width = webScreen?.logical_width || webScreen?.width || 1280;
  let height = webScreen?.logical_height || webScreen?.height || 720;
  if (sid.startsWith('window:')) {
    const wid = Number(sid.slice('window:'.length));
    const found = windows.find((win) => win.id === wid);
    if (found) {
      width = found.width || width;
      height = found.height || height;
    }
  }
  return { sid: sid || null, width, height };
}

function buildViewerControlToast(
  id: number,
  grant: boolean,
  hostCaps: AdminState['host']['capabilities'],
): { text: string; kind: 'ok' | 'warn' } {
  const missingA11y = grant
    && hostCaps?.accessibility_permission_required
    && !hostCaps?.accessibility_granted;
  if (!grant) {
    return { text: `已收回观众 #${id} 键鼠模式权限`, kind: 'ok' };
  }
  return {
    text: missingA11y
      ? `已授予观众 #${id} 键鼠模式权限（⚠ 请先授予 macOS 辅助功能权限否则点击无效）`
      : `已授予观众 #${id} 键鼠模式权限`,
    kind: missingA11y ? 'warn' : 'ok',
  };
}

interface WebViewerRowActionsProps {
  v: WebViewerInfo;
  curTarget: string;
  isSingleWin: boolean;
  previewLabel: string;
  lowPower: boolean;
  inputInjectionDisabled: boolean;
  allowAnnotations: boolean;
  annotationRequireApproval: boolean;
  pip: DirectPipState;
  onBrowseViewer: (v: WebViewerInfo) => void;
  onToggleControl: (id: number, grant: boolean) => void;
  onViewerAnnotate: (id: number, action: ViewerAnnotateAction) => void;
  onClearAnnotations: (v: WebViewerInfo) => void;
  onKickViewer: (id: number) => void;
  onToast: (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void;
}

function buildViewerMenuItems({
  v,
  curTarget,
  isSingleWin,
  previewLabel,
  lowPower,
  inputInjectionDisabled,
  allowAnnotations,
  annotationRequireApproval,
  pip,
  onBrowseViewer,
  onToggleControl,
  onViewerAnnotate,
  onClearAnnotations,
  onKickViewer,
  onToast,
}: WebViewerRowActionsProps): RowActionItem[] {
  const items: RowActionItem[] = [];
  if (!v.is_preview_only) {
    items.push(buildPipRowAction(pip, curTarget || null, v.screen_label || previewLabel, lowPower, onToast));
    items.push({
      id: 'preview',
      label: '预览窗',
      disabled: lowPower,
      title: '在本机小窗核对这位观众当前看到的画面',
      onSelect: () => onBrowseViewer(v),
    });
    if (v.annotation_requested && !isSingleWin) {
      items.push({
        id: 'toggle-control',
        label: v.can_control ? '收回键鼠' : '授予键鼠',
        active: !!v.can_control,
        disabled: !v.can_control && (lowPower || inputInjectionDisabled),
        onSelect: () => onToggleControl(v.id, !v.can_control),
      });
    }
    if (allowAnnotations && annotationRequireApproval && !v.can_control && !v.annotation_requested) {
      items.push({
        id: 'toggle-annotate',
        label: v.can_annotate ? '收回涂鸦' : '允许涂鸦',
        active: !!v.can_annotate,
        title: v.can_annotate ? '收回该观众的涂鸦权限' : '允许该观众在屏幕上涂鸦',
        onSelect: () => onViewerAnnotate(v.id, v.can_annotate ? 'revoke' : 'grant'),
      });
    }
    items.push(buildClearAnnotRowAction(v.annotation_strokes, '该观众', () => onClearAnnotations(v)));
  }
  items.push({
    id: 'disconnect',
    label: '断开连接',
    danger: true,
    dividerBefore: true,
    onSelect: () => onKickViewer(v.id),
  });
  return items;
}

function WebViewerRowActions(props: WebViewerRowActionsProps) {
  const { v, isSingleWin, lowPower, inputInjectionDisabled, onToggleControl, onViewerAnnotate } = props;
  const controlTitle = lowPower
    ? '省电模式下禁止授予键鼠模式'
    : inputInjectionDisabled
      ? '当前主机平台暂不支持远程键鼠输入注入'
      : undefined;
  const menuItems = buildViewerMenuItems(props);

  return (
    <div class="row-actions">
      {!v.is_preview_only && v.annotation_requested ? (
        <>
          <button
            type="button"
            class="primary btn-approve-annotate"
            title="批准该观众在屏幕上涂鸦"
            onClick={() => onViewerAnnotate(v.id, 'grant')}
          >
            批准涂鸦
          </button>
          <button
            type="button"
            class="warn btn-deny-annotate"
            title="拒绝该观众的涂鸦申请"
            onClick={() => onViewerAnnotate(v.id, 'deny')}
          >
            拒绝
          </button>
        </>
      ) : !v.is_preview_only && !isSingleWin ? (
        <button
          type="button"
          class={`${v.can_control ? 'warn' : 'primary'} btn-toggle-control`}
          disabled={!v.can_control && (lowPower || inputInjectionDisabled)}
          title={controlTitle}
          onClick={() => onToggleControl(v.id, !v.can_control)}
        >
          {v.can_control ? '收回键鼠' : '授予键鼠'}
        </button>
      ) : null}
      <RowActionMenu ariaLabel={`${v.label || `观众 #${v.id}`} 更多操作`} items={menuItems} />
    </div>
  );
}

interface WebViewerRowProps {
  v: WebViewerInfo;
  screens: ScreenOption[];
  windows: ShareableWindowInfo[];
  webScreen: WebScreenSnapshot | undefined;
  viewerScreenGroups: ScreenOptionGroup[];
  lowPower: boolean;
  inputInjectionDisabled: boolean;
  allowAnnotations: boolean;
  annotationRequireApproval: boolean;
  annotPalette: string[];
  annotPaletteNames: string[];
  pip: DirectPipState;
  onAssignScreen: (id: number, val: string, el: HTMLSelectElement, prevVal: string) => void;
  onBrowseViewer: (v: WebViewerInfo) => void;
  onToggleControl: (id: number, grant: boolean) => void;
  onViewerAnnotate: (id: number, action: ViewerAnnotateAction) => void;
  onClearAnnotations: (v: WebViewerInfo) => void;
  onKickViewer: (id: number) => void;
  onToast: (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void;
}

function WebViewerRow({
  v,
  screens,
  windows,
  webScreen,
  viewerScreenGroups,
  lowPower,
  inputInjectionDisabled,
  allowAnnotations,
  annotationRequireApproval,
  annotPalette,
  annotPaletteNames,
  pip,
  onAssignScreen,
  onBrowseViewer,
  onToggleControl,
  onViewerAnnotate,
  onClearAnnotations,
  onKickViewer,
  onToast,
}: WebViewerRowProps) {
  const curTarget = v.target_screen || '';
  const isSingleWin = curTarget.startsWith('window:');
  const viewerPreview = resolveScreenDims(
    curTarget || null,
    screens,
    windows,
    webScreen?.logical_width || webScreen?.width || 1280,
    webScreen?.logical_height || webScreen?.height || 720,
  );
  const netDetail = formatViewerNetDetail(v);

  return (
    <tr data-viewer-id={v.id}>
      <td>
        <div>
          {v.annotation_color && !v.is_preview_only && (
            <span
              title={`专属涂鸦色：${formatAnnotColorLabel(v.annotation_color, annotPalette, annotPaletteNames)}`}
              style={{
                display: 'inline-block',
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                background: v.annotation_color,
                border: '1px solid rgba(15,23,42,.35)',
                marginRight: '6px',
                verticalAlign: 'middle',
              }}
            />
          )}
          <strong>{v.label || `浏览器 #${v.id}`}</strong>{' '}
          <span style={{ color: 'var(--muted)', fontSize: '11px' }}>#{v.id}</span>
          {!v.is_preview_only && (v.annotation_strokes || 0) > 0 && (
            <span
              class="badge info"
              style={{ marginLeft: '6px', fontSize: '10px' }}
              title={`该观众当前有 ${v.annotation_strokes} 条涂鸦笔迹`}
            >
              {v.annotation_strokes} 笔
            </span>
          )}
        </div>
        <div style={{ color: 'var(--muted)', fontSize: '11px' }}>
          <code>{v.peer}</code> · 已连 <span data-viewer-conn={v.id}>{v.connected_secs}s</span>
        </div>
      </td>
      <td>
        <ScreenSelect
          className="viewer-screen-select"
          dataAttrs={{ 'data-id': v.id }}
          value={curTarget}
          groups={viewerScreenGroups}
          fallbackLabel={v.screen_label || curTarget}
          style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '210px' }}
          onChange={(val, el) => onAssignScreen(v.id, val, el, curTarget)}
        />
      </td>
      <td>
        <div class="row" style={{ gap: '4px' }}>
          <ViewerStatusBadge v={v} isSingleWin={isSingleWin} />
          {v.annotation_requested && <span class="badge warn">请求涂鸦</span>}
          {!v.annotation_requested && allowAnnotations && annotationRequireApproval && v.can_annotate && (
            <span class="badge ok">可涂鸦</span>
          )}
          {v.p2p_active && <span class="badge ok">P2P</span>}
        </div>
        <details class="tech-disclosure" style={{ marginTop: '2px' }}>
          <summary>ⓘ 传输详情</summary>
          <div style={{ marginTop: '2px' }}>
            {netDetail}
            {v.fingerprint && <> · <code>{v.fingerprint}</code></>}
          </div>
        </details>
      </td>
      <td>
        <WebViewerRowActions
          v={v}
          curTarget={curTarget}
          isSingleWin={isSingleWin}
          previewLabel={viewerPreview.label}
          lowPower={lowPower}
          inputInjectionDisabled={inputInjectionDisabled}
          allowAnnotations={allowAnnotations}
          annotationRequireApproval={annotationRequireApproval}
          pip={pip}
          onBrowseViewer={onBrowseViewer}
          onToggleControl={onToggleControl}
          onViewerAnnotate={onViewerAnnotate}
          onClearAnnotations={onClearAnnotations}
          onKickViewer={onKickViewer}
          onToast={onToast}
        />
      </td>
    </tr>
  );
}

interface WebViewersSectionProps {
  viewers: WebViewerInfo[];
  screens: ScreenOption[];
  windows: ShareableWindowInfo[];
  webScreen: WebScreenSnapshot | undefined;
  viewerScreenGroups: ScreenOptionGroup[];
  lowPower: boolean;
  hostCaps: AdminState['host']['capabilities'];
  allowAnnotations: boolean;
  annotationRequireApproval: boolean;
  annotPalette: string[];
  annotPaletteNames: string[];
  onRefresh: () => Promise<void>;
}

function WebViewersSection({
  viewers,
  screens,
  windows,
  webScreen,
  viewerScreenGroups,
  lowPower,
  hostCaps,
  allowAnnotations,
  annotationRequireApproval,
  annotPalette,
  annotPaletteNames,
  onRefresh,
}: WebViewersSectionProps) {
  const showToast = useToast();
  const pip = useDirectPipState();

  const kickViewer = async (id: number | null) => {
    const r = await apiPost('/api/admin/viewers/disconnect', { id });
    if (!r.ok) {
      showToast(r.data?.error || '断开网页观众失败', 'err');
      return;
    }
    showToast(id === null ? '已断开全部网页观众' : `已踢出网页观众 #${id}`, 'ok');
    await onRefresh();
  };

  const assignViewerScreen = async (id: number, screenId: string, selectEl?: HTMLSelectElement, prevVal?: string) => {
    const r = await apiPost('/api/admin/viewers/screen', { id, screen_id: screenId || null });
    if (!r.ok) {
      if (selectEl && prevVal !== undefined) selectEl.value = prevVal;
      showToast(r.data?.error || '切换观众屏幕失败', 'err');
      return;
    }
    showToast(`已切换观众 #${id} 观看画面`, 'ok');
    await onRefresh();
  };

  const toggleViewerControl = async (id: number, grant: boolean) => {
    const r = await apiPost('/api/admin/viewers/control', { id, grant });
    if (!r.ok) {
      showToast(r.data?.error || '切换键鼠模式失败', 'err');
      return;
    }
    const toast = buildViewerControlToast(id, grant, hostCaps);
    showToast(toast.text, toast.kind);
    await onRefresh();
  };

  const updateViewerAnnotate = async (id: number, action: ViewerAnnotateAction) => {
    const r = await apiPost('/api/admin/viewers/annotate', { id, action });
    if (!r.ok) {
      showToast(r.data?.error || '更新观众涂鸦权限失败', 'err');
      return;
    }
    const msg =
      action === 'grant'
        ? `已允许观众 #${id} 在屏幕上涂鸦`
        : action === 'deny'
          ? `已拒绝观众 #${id} 的涂鸦申请`
          : `已收回观众 #${id} 的涂鸦权限`;
    showToast(msg, 'ok');
    await onRefresh();
  };

  const browseRemoteViewer = async (v: WebViewerInfo) => {
    const { sid, width, height } = resolveRemoteViewerPopupDims(v, webScreen, windows);
    await openScreenPreviewPopup(sid, width, height, v.screen_label || '远程观众画面', (t, k) => showToast(t, k));
  };

  const clearViewerAnnotations = async (v: WebViewerInfo) => {
    const r = await apiPost('/api/admin/annotations/clear', { viewer_id: v.id });
    if (!r.ok) {
      showToast(r.data?.error || '清除观众涂鸦失败', 'err');
      return;
    }
    showToast(`已清除观众 #${v.id} 的屏幕涂鸦`, 'ok');
    await onRefresh();
  };

  return (
    <>
      <div class="conn-section-hd">
        <span>网页</span>
        {viewers.length > 0 && (
          <ConfirmButton
            label="全部断开"
            confirmLabel="确认踢出全部网页观众？"
            onConfirm={() => kickViewer(null)}
          />
        )}
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>观众</th>
              <th>观看画面</th>
              <th>状态</th>
              <th style={{ textAlign: 'right' }}>操作</th>
            </tr>
          </thead>
          <tbody id="viewersBody">
            {viewers.length === 0 ? (
              <tr>
                <td colSpan={4} style={{ color: 'var(--muted)' }}>暂无在线网页观众</td>
              </tr>
            ) : (
              viewers.map((v) => (
                <WebViewerRow
                  key={v.id}
                  v={v}
                  screens={screens}
                  windows={windows}
                  webScreen={webScreen}
                  viewerScreenGroups={viewerScreenGroups}
                  lowPower={lowPower}
                  inputInjectionDisabled={hostCaps?.input_injection === false}
                  allowAnnotations={allowAnnotations}
                  annotationRequireApproval={annotationRequireApproval}
                  annotPalette={annotPalette}
                  annotPaletteNames={annotPaletteNames}
                  pip={pip}
                  onAssignScreen={(id, val, el, prevVal) => void assignViewerScreen(id, val, el, prevVal)}
                  onBrowseViewer={(item) => void browseRemoteViewer(item)}
                  onToggleControl={(id, grant) => void toggleViewerControl(id, grant)}
                  onViewerAnnotate={(id, action) => void updateViewerAnnotate(id, action)}
                  onClearAnnotations={(item) => void clearViewerAnnotations(item)}
                  onKickViewer={(id) => void kickViewer(id)}
                  onToast={(t, k) => showToast(t, k)}
                />
              ))
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}

interface AnnotationColorSwatchesProps {
  palette: string[];
  paletteNames: string[];
  selectedColor: string;
  onSelect: (hex: string) => void;
}

function AnnotationColorSwatches({ palette, paletteNames, selectedColor, onSelect }: AnnotationColorSwatchesProps) {
  return (
    <span class="row" style={{ gap: '4px', flexWrap: 'wrap' }}>
      {palette.map((hex: string, idx: number) => {
        const cnName = paletteNames[idx] || '';
        const colorLabel = cnName || hex;
        const active = selectedColor === hex;
        return (
          <button
            key={hex}
            type="button"
            aria-label={colorLabel}
            aria-pressed={active ? 'true' : 'false'}
            title={colorLabel}
            onClick={() => onSelect(hex)}
            style={{
              width: '18px',
              height: '18px',
              minWidth: '18px',
              padding: 0,
              borderRadius: '50%',
              background: hex,
              border: active ? '2px solid var(--text)' : '1px solid var(--border)',
              transform: active ? 'scale(1.15)' : undefined,
            }}
          />
        );
      })}
    </span>
  );
}

function AnnotationsControlHeader({
  annotMode,
  totalStrokes,
  activeHostDrawScreenId,
  exitHotkeyLabel,
  onSelectMode,
}: {
  annotMode: AnnotPermissionMode | null;
  totalStrokes: number;
  activeHostDrawScreenId: string | null;
  exitHotkeyLabel: string;
  onSelectMode: (mode: AnnotPermissionMode) => void;
}) {
  const statusCls = annotMode === 'free' ? 'ok' : annotMode === 'approval' ? 'warn' : 'info';
  const statusText =
    annotMode === 'free' ? '自由涂鸦' : annotMode === 'approval' ? '需审批' : '已暂停';

  return (
    <div class="row" style={{ justifyContent: 'space-between', gap: '8px', marginBottom: '8px', flexWrap: 'wrap' }}>
      <div class="row" style={{ gap: '8px' }}>
        <span class="subcard-title" style={{ margin: 0 }}>屏幕涂鸦</span>
        <span class={`badge ${statusCls}`}>{statusText}</span>
        {totalStrokes > 0 && (
          <span class="badge info">当前笔迹 {totalStrokes} 条</span>
        )}
        {activeHostDrawScreenId && (
          <span class="badge warn">
            本机涂鸦中 ({activeHostDrawScreenId}) · {exitHotkeyLabel} 暂停
          </span>
        )}
      </div>
      <SkuChips
        id="annotModeChips"
        options={ANNOT_MODE_OPTIONS}
        selected={annotMode}
        onSelect={onSelectMode}
      />
    </div>
  );
}

interface AnnotationsControlSectionProps {
  allowAnnotations: boolean;
  annotationRequireApproval: boolean;
  exitHotkeyLabel: string;
  annotations: AnnotationAdminSnapshot | undefined;
  screens: ScreenOption[];
  annotPalette: string[];
  annotPaletteNames: string[];
  activeAnnotHotkeys: GlobalHotkeyEntry[];
  onRefresh: () => Promise<void>;
}

function useHostBrushSync(
  annotations: AnnotationAdminSnapshot | undefined,
  annotScreen: string,
  onRefresh: () => Promise<void>,
) {
  const showToast = useToast();
  const [annotColor, setAnnotColor] = useState(
    () => annotations?.host_draw?.color || annotations?.host_brush_color || '#C85C5C',
  );
  const [annotLaser, setAnnotLaser] = useState(
    () => Boolean(annotations?.host_draw?.laser ?? annotations?.host_brush_laser ?? false),
  );
  const brushSyncSeqRef = useRef(0);

  const serverBrushColor = annotations?.host_draw?.color || annotations?.host_brush_color;
  const serverBrushLaser = annotations?.host_draw?.laser ?? annotations?.host_brush_laser;
  useEffect(() => {
    if (serverBrushColor) setAnnotColor(serverBrushColor);
  }, [serverBrushColor]);
  useEffect(() => {
    if (typeof serverBrushLaser === 'boolean') setAnnotLaser(serverBrushLaser);
  }, [serverBrushLaser]);

  const syncHostBrush = async (nextColor: string, nextLaser: boolean) => {
    const seq = ++brushSyncSeqRef.current;
    const r = await apiPost('/api/admin/annotations/host-draw', {
      screen_id: annotations?.host_draw?.screen_id || annotScreen,
      color: nextColor,
      laser: nextLaser,
    });
    if (seq !== brushSyncSeqRef.current) return;
    if (!r.ok) {
      showToast(r.data?.error || '更新本机画笔样式失败', 'err');
      return;
    }
    await onRefresh();
  };

  return {
    annotColor,
    annotLaser,
    selectHostColor: (hex: string) => {
      setAnnotColor(hex);
      void syncHostBrush(hex, annotLaser);
    },
    toggleHostLaser: (checked: boolean) => {
      setAnnotLaser(checked);
      void syncHostBrush(annotColor, checked);
    },
  };
}

function AnnotationsControlSection({
  allowAnnotations,
  annotationRequireApproval,
  exitHotkeyLabel,
  annotations,
  screens,
  annotPalette,
  annotPaletteNames,
  activeAnnotHotkeys,
  onRefresh,
}: AnnotationsControlSectionProps) {
  const showToast = useToast();
  const [annotScreen, setAnnotScreen] = useState('main');
  const [annotBusy, setAnnotBusy] = useState(false);
  const { annotColor, annotLaser, selectHostColor, toggleHostLaser } = useHostBrushSync(
    annotations,
    annotScreen,
    onRefresh,
  );

  const annotMode: AnnotPermissionMode | null = !allowAnnotations
    ? null
    : annotationRequireApproval
      ? 'approval'
      : 'free';

  const selectAnnotMode = async (mode: AnnotPermissionMode) => {
    const payload = {
      allow_annotations: true,
      annotation_require_approval: mode === 'approval',
    };
    const r = await apiPost('/api/admin/settings', payload);
    if (!r.ok) {
      showToast(r.data?.error || '切换屏幕涂鸦权限失败', 'err');
      return;
    }
    const msg = mode === 'approval' ? '已设为观众涂鸦需审批' : '已设为观众可自由涂鸦';
    showToast(msg, 'ok');
    await onRefresh();
  };

  const toggleHostDraw = async (forceEnabled?: boolean) => {
    if (annotBusy) return;
    const isDrawingHere = annotations?.host_draw?.screen_id === annotScreen;
    const nextEnabled = forceEnabled !== undefined ? forceEnabled : !isDrawingHere;
    setAnnotBusy(true);
    try {
      const r = await apiPost('/api/admin/annotations/host-draw', {
        screen_id: annotScreen,
        enabled: nextEnabled,
        color: annotColor,
        laser: annotLaser,
      });
      if (!r.ok) {
        showToast(r.data?.error || '切换本机涂鸦失败', 'err');
        return;
      }
      showToast(
        nextEnabled ? `已开启本机屏幕涂鸦（按 ${exitHotkeyLabel} 可随时暂停）` : '已暂停本机屏幕涂鸦',
        'ok',
      );
      await onRefresh();
    } finally {
      setAnnotBusy(false);
    }
  };

  const undoScreenAnnotation = async () => {
    const r = await apiPost('/api/admin/annotations/undo', { screen_id: annotScreen });
    if (!r.ok) { showToast(r.data?.error || '撤销失败', 'err'); return; }
    await onRefresh();
  };

  const clearScreenAnnotations = async (allScreens: boolean) => {
    const r = await apiPost('/api/admin/annotations/clear', allScreens ? {} : { screen_id: annotScreen });
    if (!r.ok) { showToast(r.data?.error || '清屏失败', 'err'); return; }
    showToast(allScreens ? '已退出涂鸦并清空全部屏幕笔迹' : '已清空该屏幕涂鸦', 'ok');
    await onRefresh();
  };

  const annotTargetScreens = screens.filter((sc) => sc.kind !== 'window');
  const activeHostDraw = annotations?.host_draw || null;

  return (
    <div
      id="annotationControlSection"
      style={{
        marginTop: '14px',
        paddingTop: '12px',
        borderTop: '1px dashed var(--border)',
      }}
    >
      <AnnotationsControlHeader
        annotMode={annotMode}
        totalStrokes={annotations?.total_strokes ?? 0}
        activeHostDrawScreenId={activeHostDraw?.screen_id ?? null}
        exitHotkeyLabel={exitHotkeyLabel}
        onSelectMode={(mode) => void selectAnnotMode(mode)}
      />
      <div class="row" style={{ gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
        <select
          id="annotHostScreenSelect"
          aria-label="选择涂鸦目标屏幕"
          style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '220px' }}
          value={annotScreen}
          onChange={(e) => setAnnotScreen((e.currentTarget as HTMLSelectElement).value)}
        >
          {annotTargetScreens.length === 0 ? (
            <option value="main">电脑主屏幕</option>
          ) : (
            annotTargetScreens.map((sc) => (
              <option key={sc.id} value={sc.id}>
                {sc.name}
              </option>
            ))
          )}
        </select>
        <AnnotationColorSwatches
          palette={annotPalette}
          paletteNames={annotPaletteNames}
          selectedColor={annotColor}
          onSelect={selectHostColor}
        />
        <label class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
          <input
            id="annotHostLaserChk"
            type="checkbox"
            checked={annotLaser}
            onChange={(e) => toggleHostLaser((e.currentTarget as HTMLInputElement).checked)}
          />
          <span>激光笔</span>
        </label>
        {annotations?.native_overlay_supported && (
          <button
            type="button"
            id="btnToggleHostDraw"
            class={activeHostDraw?.screen_id === annotScreen ? 'warn' : 'primary'}
            style={{ padding: '4px 10px', fontSize: '12px' }}
            disabled={annotBusy}
            title={
              activeHostDraw?.screen_id === annotScreen
                ? '暂停本机鼠标绘制（保留屏幕上已有笔迹，恢复正常点击；也可用右键菜单、中键或快捷键暂停）'
                : '在本机屏幕上直接涂鸦（右键菜单、中键或快捷键可暂停并保留笔迹）'
            }
            onClick={() => void toggleHostDraw()}
          >
            {activeHostDraw?.screen_id === annotScreen ? '暂停涂鸦' : '涂鸦'}
          </button>
        )}
        <button
          type="button"
          id="btnAnnotAdminUndo"
          title="撤销当前屏幕上一笔涂鸦"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={() => void undoScreenAnnotation()}
        >
          撤销
        </button>
        <button
          type="button"
          id="btnAnnotAdminClear"
          title="清空当前屏幕涂鸦（不退出涂鸦模式）"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={() => void clearScreenAnnotations(false)}
        >
          清屏
        </button>
        <button
          type="button"
          id="btnAnnotAdminClearAll"
          title="退出涂鸦模式并清空全部屏幕涂鸦"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={() => void clearScreenAnnotations(true)}
        >
          退出
        </button>
      </div>
      {activeAnnotHotkeys.length > 0 && (
        <div style={{ color: 'var(--muted)', fontSize: '11px', marginTop: '6px' }}>
          当前涂鸦快捷键：
          {activeAnnotHotkeys.map((h, i) => (
            <span key={h.id}>
              {i > 0 ? ' · ' : ''}
              <code>{h.keys}</code>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function ActiveConnectionsCard({ state, onRefresh }: ActiveConnectionsCardProps) {
  const s = state.settings;
  const sessions = state.sessions || [];
  const viewers = state.web_viewers || [];
  const p2p = state.web_p2p || {};
  const screens = state.screens || [];
  const windows = state.windows || [];
  const annotations = state.annotations;
  const annotPalette = annotations?.palette?.length ? annotations.palette : DEFAULT_ANNOT_PALETTE;
  const annotPaletteNames = annotations?.palette_names?.length
    ? annotations.palette_names
    : DEFAULT_ANNOT_PALETTE_NAMES;
  const activeAnnotHotkeys = (s.global_hotkeys || []).filter(
    (h) => h.enabled && h.keys && ANNOT_HOTKEY_KINDS.has(h.action.kind),
  );
  const lowPower = !!(s.low_power && (s.low_power_policy?.pause_web_sharing ?? true));
  const supportsIndep = !!state.host.supports_independent_web_screen;
  const supportsVd = state.host.supports_virtual_display !== false && state.host.capabilities?.virtual_display !== false;
  const allowAnnotations = s.allow_annotations ?? annotations?.enabled ?? true;
  const annotationRequireApproval = !!(s.annotation_require_approval ?? annotations?.require_approval);
  const exitHotkeyLabel = formatExitHotkeyLabel(annotations?.exit_hotkey || s.exit_annotation_hotkey);

  const viewerScreenGroups = buildGroupedScreenOptions({
    mode: 'web_viewer',
    screens,
    windows,
    supportsIndependent: supportsIndep,
  });

  const p2pCompact = computeP2pCompactSummary(s, p2p);
  const activeExt = s.active_extended_screens ?? sessions.filter((x) => x.authorized).length;
  const maxExt = s.max_extended_screens ?? 2;
  const activeWeb = s.active_web_viewers ?? viewers.filter((v) => !v.is_preview_only).length;
  const maxWeb = s.max_web_viewers ?? 0;

  return (
    <CollapsibleCard
      title={
        <>
          <span>在线连接</span>
          <span id="extScreensBadge" class="badge info">
            iPad {activeExt}/{maxExt === 0 ? '不限' : maxExt}
          </span>
          <span id="webViewersBadge" class={`badge ${maxWeb > 0 ? 'ok' : 'warn'}`}>
            网页观众 {activeWeb}/{maxWeb}
          </span>
          <span id="p2pSummaryBadge" class={p2pCompact.cls} title={p2pCompact.detail}>
            {p2pCompact.text}
          </span>
        </>
      }
    >
      <IpadSessionsSection
        sessions={sessions}
        screens={screens}
        windows={windows}
        ipadMirrorScreen={s.ipad_mirror_screen}
        supportsVd={supportsVd}
        lowPower={lowPower}
        annotPalette={annotPalette}
        annotPaletteNames={annotPaletteNames}
        onRefresh={onRefresh}
      />

      <WebViewersSection
        viewers={viewers}
        screens={screens}
        windows={windows}
        webScreen={state.web_screen}
        viewerScreenGroups={viewerScreenGroups}
        lowPower={lowPower}
        hostCaps={state.host.capabilities}
        allowAnnotations={allowAnnotations}
        annotationRequireApproval={annotationRequireApproval}
        annotPalette={annotPalette}
        annotPaletteNames={annotPaletteNames}
        onRefresh={onRefresh}
      />

      {/* Screen Annotations Control Bar */}
      <AnnotationsControlSection
        allowAnnotations={allowAnnotations}
        annotationRequireApproval={annotationRequireApproval}
        exitHotkeyLabel={exitHotkeyLabel}
        annotations={annotations}
        screens={screens}
        annotPalette={annotPalette}
        annotPaletteNames={annotPaletteNames}
        activeAnnotHotkeys={activeAnnotHotkeys}
        onRefresh={onRefresh}
      />
    </CollapsibleCard>
  );
}
