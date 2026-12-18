import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { PipToggleButton } from '../components/PipToggleButton';
import { ScreenSelect } from '../components/ScreenSelect';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminSettings, AdminState, ScreenOption, ShareableWindowInfo, WebScreenMode } from '../types';
import { openScreenPreviewPopup } from '../utils/format';
import { buildGroupedScreenOptions, resolveScreenDims, type ScreenOptionGroup } from '../utils/screenOptions';

interface WebScreenCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

interface WebScreenDraft {
  screenMode: WebScreenMode;
  mirrorScreen: string;
  requireApproval: boolean;
  limitKey: string;
  maxViewers: string;
  qualKey: string;
  webFps: string;
  webBitrate: string;
  resKey: string;
  webW: string;
  webH: string;
  webHidpi: number;
  edgeKey: string;
  webEdge: string;
  p2pEnabled: boolean;
  webClientCursor: boolean;
}

interface ParsedWebDraftValues {
  maxViewers: number;
  webFps: number;
  webBitrate: number;
  w: number;
  h: number;
  edge: number;
}

const VIEWER_LIMIT_PRESETS = [
  { value: '1', label: '1 人' },
  { value: '2', label: '2 人' },
  { value: '4', label: '4 人' },
  { value: '8', label: '8 人' },
  { value: 'custom', label: '自定义' },
];

const WEB_QUALITY_PRESETS = [
  { value: '15:4', label: '省流 (15fps · 4M)', fps: 15, mbps: 4 },
  { value: '30:8', label: '均衡 (30fps · 8M)', fps: 30, mbps: 8 },
  { value: '30:16', label: '高清 (30fps · 16M)', fps: 30, mbps: 16 },
  { value: '60:24', label: '高帧 (60fps · 24M)', fps: 60, mbps: 24 },
  { value: 'custom', label: '自定义', fps: 0, mbps: 0 },
];

const WEB_RES_PRESETS = [
  { value: '0x0', label: '自动' },
  { value: '1280x720', label: '1280×720' },
  { value: '1440x900', label: '1440×900' },
  { value: '1920x1080', label: '1920×1080' },
  { value: 'custom', label: '自定义' },
];

const WEB_EDGE_PRESETS = [
  { value: '0', label: '不限' },
  { value: '1280', label: '1280px' },
  { value: '1920', label: '1920px' },
  { value: '2560', label: '2560px' },
  { value: 'custom', label: '自定义' },
];

function limitKeyOf(n: number): string {
  if (n <= 0) return 'paused';
  return VIEWER_LIMIT_PRESETS.some((p) => p.value === String(n)) ? String(n) : 'custom';
}

function qualKeyOf(fps: number, mbps: number): string {
  return WEB_QUALITY_PRESETS.some((p) => p.value === `${fps}:${mbps}`) ? `${fps}:${mbps}` : 'custom';
}

function resKeyOf(w: number, h: number): string {
  return WEB_RES_PRESETS.some((p) => p.value === `${w}x${h}`) ? `${w}x${h}` : 'custom';
}

function edgeKeyOf(e: number): string {
  return WEB_EDGE_PRESETS.some((p) => p.value === String(e || 0)) ? String(e || 0) : 'custom';
}

function buildWebServerDraft(state: AdminState, supportsHidpi: boolean): WebScreenDraft {
  const s = state.settings;
  const v = state.video;
  return {
    screenMode: (s.web_screen_mode || (s.web_independent_screen ? 'independent' : 'follow_ipad')) as WebScreenMode,
    mirrorScreen: s.web_mirror_screen || 'main',
    requireApproval: s.web_require_approval !== false,
    limitKey: limitKeyOf(s.max_web_viewers ?? 0),
    maxViewers: String(s.max_web_viewers ?? 0),
    qualKey: qualKeyOf(v.web_fps, v.web_bitrate_mbps),
    webFps: String(v.web_fps || 30),
    webBitrate: String(v.web_bitrate_mbps || 8),
    resKey: resKeyOf(v.web_width, v.web_height),
    webW: String(v.web_width || 1280),
    webH: String(v.web_height || 720),
    webHidpi: supportsHidpi ? (v.web_hidpi >= 2 ? 2 : 1) : 1,
    edgeKey: edgeKeyOf(v.web_max_pixel_edge),
    webEdge: String(v.web_max_pixel_edge || 1920),
    p2pEnabled: s.p2p_relay_enabled !== false,
    webClientCursor: s.web_client_cursor !== false,
  };
}

function validateWebDraft(
  draft: WebScreenDraft,
): { ok: true; values: ParsedWebDraftValues } | { ok: false; error: string } {
  const maxViewers = Number(draft.maxViewers);
  const webFps = Number(draft.webFps);
  const webBitrate = Number(draft.webBitrate);
  const w = draft.resKey === '0x0' ? 0 : Number(draft.webW);
  const h = draft.resKey === '0x0' ? 0 : Number(draft.webH);
  const edge = draft.edgeKey === '0' ? 0 : Number(draft.webEdge);

  if (draft.limitKey !== 'paused' && (!Number.isInteger(maxViewers) || maxViewers < 1 || maxViewers > 128)) {
    return { ok: false, error: '观看人数上限需在 1 ~ 128 之间（暂停观看请使用「连接与总览」开关）' };
  }
  if (!Number.isInteger(webFps) || webFps < 5 || webFps > 120) {
    return { ok: false, error: '网页帧率 FPS 需在 5 ~ 120 之间' };
  }
  if (!Number.isInteger(webBitrate) || webBitrate < 2 || webBitrate > 60) {
    return { ok: false, error: '网页码率需在 2 ~ 60 Mbps 之间' };
  }
  if ((w !== 0 || h !== 0) && (!Number.isInteger(w) || !Number.isInteger(h) || w < 320 || w > 3840 || h < 240 || h > 2160)) {
    return { ok: false, error: '网页分辨率需为 0（自动）或 320×240 ~ 3840×2160' };
  }
  if (edge !== 0 && (!Number.isInteger(edge) || edge < 640 || edge > 3840)) {
    return { ok: false, error: '推流长边上限需为 0 或 640 ~ 3840 px' };
  }
  return { ok: true, values: { maxViewers, webFps, webBitrate, w, h, edge } };
}

function buildWebSettingsPayload(
  draft: WebScreenDraft,
  serverDraft: WebScreenDraft,
  values: ParsedWebDraftValues,
): Record<string, unknown> {
  const { maxViewers, webFps, webBitrate, w, h, edge } = values;
  // Diff-patch only changed fields so unrelated fields (e.g. idle-closed max_web_viewers or CLI overrides) stay untouched.
  const payload: Record<string, unknown> = {};
  if (draft.screenMode !== serverDraft.screenMode) payload.web_screen_mode = draft.screenMode;
  if (draft.mirrorScreen !== serverDraft.mirrorScreen) payload.web_mirror_screen = draft.mirrorScreen;
  if (draft.requireApproval !== serverDraft.requireApproval) payload.web_require_approval = draft.requireApproval;
  if (maxViewers !== Number(serverDraft.maxViewers)) payload.max_web_viewers = maxViewers;
  if (webFps !== Number(serverDraft.webFps)) payload.web_fps = webFps;
  if (webBitrate !== Number(serverDraft.webBitrate)) payload.web_bitrate_mbps = webBitrate;
  const srvW = serverDraft.resKey === '0x0' ? 0 : Number(serverDraft.webW);
  const srvH = serverDraft.resKey === '0x0' ? 0 : Number(serverDraft.webH);
  if (w !== srvW || h !== srvH) {
    payload.web_width = w;
    payload.web_height = h;
  }
  if (draft.webHidpi !== serverDraft.webHidpi) payload.web_hidpi = draft.webHidpi;
  const srvEdge = serverDraft.edgeKey === '0' ? 0 : Number(serverDraft.webEdge);
  if (edge !== srvEdge) payload.web_max_pixel_edge = edge;
  if (draft.p2pEnabled !== serverDraft.p2pEnabled) payload.p2p_relay_enabled = draft.p2pEnabled;
  if (draft.webClientCursor !== serverDraft.webClientCursor) payload.web_client_cursor = draft.webClientCursor;
  return payload;
}

function isWebLowPowerClamped(s: AdminSettings, payload: Record<string, unknown>): boolean {
  const lpWebPaused = !!(s.low_power && (s.low_power_policy?.pause_web_sharing ?? true));
  const lpP2pOff = !!(s.low_power && (s.low_power_policy?.disable_p2p ?? true));
  return (
    (lpWebPaused && payload.max_web_viewers !== undefined) ||
    (lpP2pOff && payload.p2p_relay_enabled !== undefined)
  );
}

function formatWebDraftModeLabel(draft: WebScreenDraft, screens: ScreenOption[], windows: ShareableWindowInfo[]): string {
  if (draft.screenMode === 'independent') return '独立网页副屏';
  if (draft.screenMode === 'main') return `镜像 · ${resolveScreenDims(draft.mirrorScreen, screens, windows).label}`;
  return '跟随 iPad 屏幕';
}

function formatWebModeBadgeLabel(serverDraft: WebScreenDraft): string {
  if (serverDraft.screenMode === 'independent') return '独立网页副屏';
  if (serverDraft.screenMode === 'main') return serverDraft.mirrorScreen === 'main' ? '镜像主屏' : '镜像指定屏';
  return '跟随 iPad';
}

interface WebQuickPreviewActionsProps {
  dirty: boolean;
  modeBadgeLabel: string;
  quickPreviewTarget: string;
  quickPreviewGroups: ScreenOptionGroup[];
  previewTargetLabel: string;
  previewDisabled: boolean;
  onSelectTarget: (val: string) => void;
  onPipStatus: (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void;
  onBrowsePreview: () => void;
}

function WebQuickPreviewActions({
  dirty,
  modeBadgeLabel,
  quickPreviewTarget,
  quickPreviewGroups,
  previewTargetLabel,
  previewDisabled,
  onSelectTarget,
  onPipStatus,
  onBrowsePreview,
}: WebQuickPreviewActionsProps) {
  return (
    <>
      {dirty && <span class="badge warn" id="webDirtyBadge">待应用</span>}
      <span class="badge info" id="webScreenModeBadge">{modeBadgeLabel}</span>
      <span style={{ color: 'var(--muted)', fontSize: '12px' }}>快速预览：</span>
      <ScreenSelect
        id="webQuickPreviewSelect"
        value={quickPreviewTarget}
        groups={quickPreviewGroups}
        ariaLabel="选择要预览或画中画的屏幕"
        title="选择任意屏幕或窗口，配合右侧「画中画」/「预览窗」即时查看"
        style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '175px' }}
        onChange={onSelectTarget}
      />
      <PipToggleButton
        id="btnPipDefaultWebScreen"
        screenId={quickPreviewTarget || null}
        title={previewTargetLabel}
        compact
        disabled={previewDisabled}
        onStatus={onPipStatus}
      />
      <button
        type="button"
        id="btnPreviewDefaultWebScreen"
        disabled={previewDisabled}
        style={{ padding: '4px 10px', fontSize: '12px' }}
        title={
          previewDisabled
            ? '省电模式下已暂停本地预览'
            : `在本机打开可缩放/全屏的预览窗口：${previewTargetLabel}`
        }
        onClick={onBrowsePreview}
      >
        预览窗
      </button>
    </>
  );
}

interface WebBasicSettingsRowsProps {
  draft: WebScreenDraft;
  screens: ScreenOption[];
  supportsIndep: boolean;
  supportsHidpi: boolean;
  maxWebViewers: number;
  patchDraft: (partial: Partial<WebScreenDraft>) => void;
}

function WebBasicSettingsRows({
  draft,
  screens,
  supportsIndep,
  supportsHidpi,
  maxWebViewers,
  patchDraft,
}: WebBasicSettingsRowsProps) {
  return (
    <>
      <div class="sku-row">
        <div class="sku-label">屏幕来源</div>
        <div class="sku-body">
          <SkuChips
            id="webModeChips"
            options={[
              { value: 'follow_ipad', label: '跟随 iPad 屏幕' },
              { value: 'independent', label: '独立网页副屏', disabled: !supportsIndep },
              { value: 'main', label: '镜像指定屏幕' },
            ]}
            selected={draft.screenMode}
            onSelect={(val) => patchDraft({ screenMode: val as WebScreenMode })}
          />
          {draft.screenMode === 'main' && (
            <div class="sku-custom">
              <label for="webMirrorScreenSelect" style={{ fontSize: '12px', color: 'var(--muted)' }}>
                镜像目标：
              </label>
              <ScreenSelect
                id="webMirrorScreenSelect"
                value={draft.mirrorScreen}
                groups={buildGroupedScreenOptions({
                  mode: 'web_mirror_default',
                  screens,
                })}
                style={{ padding: '5px 8px', fontSize: '12px', maxWidth: '240px' }}
                onChange={(val) => patchDraft({ mirrorScreen: val || 'main' })}
              />
            </div>
          )}
          {maxWebViewers === 0 && (
            <div id="webScreenModeHint" style={{ color: 'var(--muted)', fontSize: '12px' }}>
              对外观看已暂停，此处可提前预配。
            </div>
          )}
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">观众准入审批</div>
        <div class="sku-body">
          <SkuChips
            id="webApprovalChips"
            options={[
              { value: 'require', label: '新浏览器需管理员审批（推荐）', okStyle: true },
              { value: 'open', label: '凭口令直接进入' },
            ]}
            selected={draft.requireApproval ? 'require' : 'open'}
            onSelect={(val) => patchDraft({ requireApproval: val === 'require' })}
          />
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">观看人数上限</div>
        <div class="sku-body">
          <SkuChips
            id="webViewerLimitChips"
            options={VIEWER_LIMIT_PRESETS}
            selected={draft.limitKey}
            onSelect={(val) => {
              if (val === 'custom') patchDraft({ limitKey: 'custom', maxViewers: Number(draft.maxViewers) > 0 ? draft.maxViewers : '4' });
              else patchDraft({ limitKey: String(val), maxViewers: String(val) });
            }}
          />
          {draft.limitKey === 'custom' && (
            <div class="sku-custom">
              <input
                id="webCustomViewerLimit"
                type="number"
                min={1}
                max={128}
                style={{ width: '84px', minWidth: '78px' }}
                value={draft.maxViewers}
                onInput={(e) => patchDraft({ maxViewers: (e.currentTarget as HTMLInputElement).value })}
              />
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>人</span>
            </div>
          )}
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">画质预设</div>
        <div class="sku-body">
          <SkuChips
            id="webQualityChips"
            options={WEB_QUALITY_PRESETS.map((q) => ({ value: q.value, label: q.label }))}
            selected={draft.qualKey}
            onSelect={(val) => {
              const found = WEB_QUALITY_PRESETS.find((q) => q.value === val);
              if (found && found.value !== 'custom') {
                patchDraft({ qualKey: found.value, webFps: String(found.fps), webBitrate: String(found.mbps) });
              } else {
                patchDraft({ qualKey: 'custom' });
              }
            }}
          />
          {draft.qualKey === 'custom' && (
            <div class="sku-custom">
              <label style={{ fontSize: '12px', color: 'var(--muted)' }}>FPS：</label>
              <input
                type="number"
                min={5}
                max={120}
                style={{ width: '74px', minWidth: '70px' }}
                value={draft.webFps}
                onInput={(e) => patchDraft({ webFps: (e.currentTarget as HTMLInputElement).value })}
              />
              <label style={{ fontSize: '12px', color: 'var(--muted)' }}>码率 Mbps：</label>
              <input
                type="number"
                min={2}
                max={60}
                style={{ width: '74px', minWidth: '70px' }}
                value={draft.webBitrate}
                onInput={(e) => patchDraft({ webBitrate: (e.currentTarget as HTMLInputElement).value })}
              />
            </div>
          )}
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">分辨率</div>
        <div class="sku-body">
          <SkuChips
            id="webResChips"
            options={WEB_RES_PRESETS}
            selected={draft.resKey}
            onSelect={(val) => {
              if (val === '0x0') patchDraft({ resKey: '0x0', webW: '0', webH: '0' });
              else if (val === 'custom') patchDraft({ resKey: 'custom', webW: draft.webW === '0' ? '1280' : draft.webW, webH: draft.webH === '0' ? '720' : draft.webH });
              else {
                const [w, h] = String(val).split('x');
                patchDraft({ resKey: String(val), webW: w, webH: h });
              }
            }}
          />
          {draft.resKey === 'custom' && (
            <div class="sku-custom">
              <input
                type="number"
                min={320}
                max={3840}
                step={2}
                style={{ width: '86px', minWidth: '80px' }}
                value={draft.webW}
                onInput={(e) => patchDraft({ webW: (e.currentTarget as HTMLInputElement).value })}
              />
              <span>×</span>
              <input
                type="number"
                min={240}
                max={2160}
                step={2}
                style={{ width: '86px', minWidth: '80px' }}
                value={draft.webH}
                onInput={(e) => patchDraft({ webH: (e.currentTarget as HTMLInputElement).value })}
              />
            </div>
          )}
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">Retina HiDPI</div>
        <div class="sku-body">
          <SkuChips
            id="webHidpiChips"
            options={[
              { value: 1, label: '1x 标准' },
              { value: 2, label: '2x Retina', disabled: !supportsHidpi },
            ]}
            selected={draft.webHidpi}
            onSelect={(val) => patchDraft({ webHidpi: Number(val) })}
          />
        </div>
      </div>
    </>
  );
}

interface WebAdvancedSettingsSectionProps {
  draft: WebScreenDraft;
  patchDraft: (partial: Partial<WebScreenDraft>) => void;
}

function WebAdvancedSettingsSection({ draft, patchDraft }: WebAdvancedSettingsSectionProps) {
  return (
    <details class="adv-section">
      <summary>
        <span>进阶画质与传输调优</span>
        <span style={{ fontWeight: 400, fontSize: '11px' }}>
          长边上限 {draft.edgeKey === '0' ? '不限' : `${draft.webEdge}px`} · {draft.p2pEnabled ? '多人 P2P 加速' : '纯直连'} · {draft.webClientCursor ? '客户端独立光标' : '画面内嵌鼠标'}
        </span>
      </summary>
      <div class="adv-section-body">
        <div class="sku-row">
          <div class="sku-label">推流长边上限</div>
          <div class="sku-body">
            <SkuChips
              id="webEdgeChips"
              options={WEB_EDGE_PRESETS}
              selected={draft.edgeKey}
              onSelect={(val) => {
                if (val === 'custom') patchDraft({ edgeKey: 'custom', webEdge: draft.webEdge === '0' ? '1920' : draft.webEdge });
                else patchDraft({ edgeKey: String(val), webEdge: String(val) });
              }}
            />
            {draft.edgeKey === 'custom' && (
              <div class="sku-custom">
                <input
                  type="number"
                  min={640}
                  max={3840}
                  step={2}
                  style={{ width: '100px', minWidth: '90px' }}
                  value={draft.webEdge}
                  onInput={(e) => patchDraft({ webEdge: (e.currentTarget as HTMLInputElement).value })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>px</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">多人局域网加速</div>
          <div class="sku-body">
            <SkuChips
              id="webP2pChips"
              options={[
                { value: 'on', label: '自动开启（推荐）', okStyle: true },
                { value: 'off', label: '关闭' },
              ]}
              selected={draft.p2pEnabled ? 'on' : 'off'}
              onSelect={(val) => patchDraft({ p2pEnabled: val === 'on' })}
            />
            <div class="sku-note">
              ≥2 位局域网观众同时观看时自动开启浏览器间 P2P 接力以节省主机上行；关闭则始终由主机直推。
            </div>
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">鼠标光标模式</div>
          <div class="sku-body">
            <SkuChips
              id="webCursorChips"
              options={[
                { value: 'client', label: '客户端独立绘制（默认）', okStyle: true },
                { value: 'host', label: '服务端画面内嵌' },
              ]}
              selected={draft.webClientCursor ? 'client' : 'host'}
              onSelect={(val) => patchDraft({ webClientCursor: val === 'client' })}
            />
            <div class="sku-note">
              {draft.screenMode === 'follow_ipad'
                ? '当前为「跟随 iPad 屏幕」，有 iPad 在线时将沿用 iPad 卡片的光标模式；单窗口共享固定使用服务端画面内嵌。独立虚拟屏、独立网页副屏与 iPad 扩展屏一律强制服务端画面内嵌光标，避免双光标冲突。'
                : '客户端独立绘制仅隐藏服务端视频内的鼠标光标，直接使用客户端设备自身的光标（不额外叠加绘制）；进入视频画中画或单窗口共享时自动回退为服务端画面内嵌。独立虚拟屏、独立网页副屏与 iPad 扩展屏一律强制服务端画面内嵌光标，避免双光标冲突。'}
            </div>
          </div>
        </div>
      </div>
    </details>
  );
}

interface WebScreenFooterProps {
  draft: WebScreenDraft;
  draftModeLabel: string;
  dirty: boolean;
  onApply: () => void;
  onDiscard: () => void;
  onResetDefaults: () => Promise<void>;
}

function WebScreenFooter({
  draft,
  draftModeLabel,
  dirty,
  onApply,
  onDiscard,
  onResetDefaults,
}: WebScreenFooterProps) {
  return (
    <div class="sku-actions">
      <span class="sku-preview" id="webDraftPreview">
        {draftModeLabel} · {Number(draft.maxViewers) > 0 ? `最多 ${draft.maxViewers} 人` : '对外已暂停'} · {draft.webFps}fps / {draft.webBitrate}Mbps
      </span>
      <span class="row">
        <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyWeb" onClick={onApply}>
          应用设置
        </button>
        <button type="button" id="btnDiscardWeb" disabled={!dirty} onClick={onDiscard}>
          放弃修改
        </button>
        <ConfirmButton
          label="重置画质"
          confirmLabel="确认重置网页画质？"
          className="warn"
          title="恢复网页副屏默认画质与来源（不会关闭当前外部观看）"
          onConfirm={onResetDefaults}
        />
      </span>
    </div>
  );
}

export function WebScreenCard({ state, syncGen = 0, onRefresh }: WebScreenCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const supportsIndep = !!state.host.supports_independent_web_screen;
  const supportsHidpi = state.host.supports_hidpi !== false;
  const serverDraft = buildWebServerDraft(state, supportsHidpi);

  const { draft, dirty, patchDraft, reset, markSaved } = useServerDraft(serverDraft, syncGen);
  const [quickPreviewTarget, setQuickPreviewTarget] = useState('');
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });

  const apply = async () => {
    const check = validateWebDraft(draft);
    if (!check.ok) {
      setMsg({ text: check.error, kind: 'err' });
      return;
    }

    const payload = buildWebSettingsPayload(draft, serverDraft, check.values);
    if (Object.keys(payload).length === 0) {
      markSaved(draft);
      setMsg({ text: '当前设置未发生变化', kind: 'ok' });
      return;
    }

    const r = await apiPost('/api/admin/settings', payload);
    if (!r.ok) {
      const err = r.data?.error || '应用网页副屏设置失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    markSaved(draft);
    const lowPowerClamped = isWebLowPowerClamped(s, payload);
    const okMsg = lowPowerClamped
      ? '设置已保存（当前处于省电模式，对外观看与 P2P 将在退出省电后生效）'
      : '网页副屏设置已保存并生效';
    setMsg({ text: okMsg, kind: lowPowerClamped ? 'warn' : 'ok' });
    showToast(lowPowerClamped ? okMsg : '网页副屏设置已应用', lowPowerClamped ? 'info' : 'ok');
    await onRefresh();
  };

  const screens = state.screens || [];
  const windows = state.windows || [];
  const previewTargetInfo = resolveScreenDims(
    quickPreviewTarget,
    screens,
    windows,
    state.web_screen?.logical_width || state.web_screen?.width || 1280,
    state.web_screen?.logical_height || state.web_screen?.height || 720,
  );

  const browseSelectedPreview = async () => {
    await openScreenPreviewPopup(
      quickPreviewTarget || null,
      previewTargetInfo.width,
      previewTargetInfo.height,
      previewTargetInfo.label,
      (text, kind) => {
        setMsg({ text, kind: kind === 'info' ? '' : kind });
        showToast(text, kind);
      },
    );
  };

  const resetDefaults = async () => {
    const r = await apiPost('/api/admin/settings', { reset_web_video: true });
    if (!r.ok) {
      const err = r.data?.error || '重置网页副屏设置失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    reset();
    setMsg({ text: '网页副屏设置已重置为默认', kind: 'ok' });
    showToast('网页副屏设置已重置为默认', 'ok');
    await onRefresh();
  };

  const draftModeLabel = formatWebDraftModeLabel(draft, screens, windows);
  const modeBadgeLabel = formatWebModeBadgeLabel(serverDraft);
  const previewDisabled = !!(s.low_power && (s.low_power_policy?.pause_web_sharing ?? true));
  const quickPreviewGroups = buildGroupedScreenOptions({
    mode: 'preview_target',
    screens,
    windows,
    supportsIndependent: supportsIndep,
  });

  return (
    <CollapsibleCard
      title="网页副屏"
      actions={
        <WebQuickPreviewActions
          dirty={dirty}
          modeBadgeLabel={modeBadgeLabel}
          quickPreviewTarget={quickPreviewTarget}
          quickPreviewGroups={quickPreviewGroups}
          previewTargetLabel={previewTargetInfo.label}
          previewDisabled={previewDisabled}
          onSelectTarget={(val) => setQuickPreviewTarget(val)}
          onPipStatus={(text, kind) => {
            setMsg({ text, kind: kind === 'info' ? '' : kind });
            if (kind === 'warn' || kind === 'err' || kind === 'info') showToast(text, kind);
          }}
          onBrowsePreview={() => void browseSelectedPreview()}
        />
      }
    >
      <div class="sku-form">
        <WebBasicSettingsRows
          draft={draft}
          screens={screens}
          supportsIndep={supportsIndep}
          supportsHidpi={supportsHidpi}
          maxWebViewers={s.max_web_viewers}
          patchDraft={patchDraft}
        />

        <WebAdvancedSettingsSection draft={draft} patchDraft={patchDraft} />

        <WebScreenFooter
          draft={draft}
          draftModeLabel={draftModeLabel}
          dirty={dirty}
          onApply={() => void apply()}
          onDiscard={reset}
          onResetDefaults={resetDefaults}
        />
      </div>
      {msg.text && <div id="webScreenModeMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}
