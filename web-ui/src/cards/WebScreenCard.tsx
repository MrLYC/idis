import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { PipToggleButton } from '../components/PipToggleButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, WebScreenMode } from '../types';
import { openScreenPreviewPopup } from '../utils/format';

interface WebScreenCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

const VIEWER_LIMIT_PRESETS = [
  { value: '0', label: '0（禁止外部观看）' },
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

export function WebScreenCard({ state, onRefresh }: WebScreenCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const v = state.video;
  const supportsIndep = !!state.host.supports_independent_web_screen;
  const supportsHidpi = state.host.supports_hidpi !== false;

  const limitKeyOf = (n: number) => (VIEWER_LIMIT_PRESETS.some((p) => p.value === String(n)) ? String(n) : 'custom');
  const qualKeyOf = (fps: number, mbps: number) =>
    WEB_QUALITY_PRESETS.some((p) => p.value === `${fps}:${mbps}`) ? `${fps}:${mbps}` : 'custom';
  const resKeyOf = (w: number, h: number) =>
    WEB_RES_PRESETS.some((p) => p.value === `${w}x${h}`) ? `${w}x${h}` : 'custom';
  const edgeKeyOf = (e: number) =>
    WEB_EDGE_PRESETS.some((p) => p.value === String(e || 0)) ? String(e || 0) : 'custom';

  const serverDraft = {
    screenMode: (s.web_screen_mode || (s.web_independent_screen ? 'independent' : 'follow_ipad')) as WebScreenMode,
    requireApproval: s.web_require_approval !== false,
    limitKey: limitKeyOf(s.max_web_viewers ?? 0),
    maxViewers: s.max_web_viewers ?? 0,
    qualKey: qualKeyOf(v.web_fps, v.web_bitrate_mbps),
    webFps: v.web_fps || 30,
    webBitrate: v.web_bitrate_mbps || 8,
    resKey: resKeyOf(v.web_width, v.web_height),
    webW: v.web_width || 1280,
    webH: v.web_height || 720,
    webHidpi: supportsHidpi ? (v.web_hidpi >= 2 ? 2 : 1) : 1,
    edgeKey: edgeKeyOf(v.web_max_pixel_edge),
    webEdge: v.web_max_pixel_edge || 1920,
    p2pEnabled: s.p2p_relay_enabled !== false,
  };

  const { draft, dirty, patchDraft, reset, markSaved } = useServerDraft(serverDraft);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });

  const apply = async () => {
    const w = draft.resKey === '0x0' ? 0 : draft.webW;
    const h = draft.resKey === '0x0' ? 0 : draft.webH;
    const edge = draft.edgeKey === '0' ? 0 : draft.webEdge;
    const r = await apiPost('/api/admin/settings', {
      web_screen_mode: draft.screenMode,
      web_require_approval: draft.requireApproval,
      max_web_viewers: draft.maxViewers,
      web_fps: draft.webFps,
      web_bitrate_mbps: draft.webBitrate,
      web_width: w,
      web_height: h,
      web_hidpi: draft.webHidpi,
      web_max_pixel_edge: edge,
      p2p_relay_enabled: draft.p2pEnabled,
    });
    if (!r.ok) {
      const err = r.data?.error || '应用网页副屏设置失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    markSaved(draft);
    setMsg({ text: '网页副屏设置已保存并生效', kind: 'ok' });
    showToast('网页副屏设置已应用', 'ok');
    await onRefresh();
  };

  const browseDefault = async () => {
    const ws = state.web_screen;
    const w = ws?.logical_width || ws?.width || 1280;
    const h = ws?.logical_height || ws?.height || 720;
    await openScreenPreviewPopup(null, w, h, '网页副屏默认画面', (text, kind) => {
      setMsg({ text, kind: kind === 'info' ? '' : kind });
      showToast(text, kind);
    });
  };

  const modeBadgeLabel =
    serverDraft.screenMode === 'independent'
      ? '独立网页副屏'
      : serverDraft.screenMode === 'main'
        ? '镜像主屏'
        : '跟随 iPad';

  return (
    <div class="card">
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
        <h2 style={{ margin: 0 }}>网页副屏</h2>
        <span class="row">
          {dirty && <span class="badge warn" id="webDirtyBadge">待应用</span>}
          <span class="badge info" id="webScreenModeBadge">{modeBadgeLabel}</span>
          <PipToggleButton
            id="btnPipDefaultWebScreen"
            screenId={null}
            title="网页副屏默认画面"
            compact
            onStatus={(text, kind) => {
              setMsg({ text, kind: kind === 'info' ? '' : kind });
              if (kind === 'warn' || kind === 'err' || kind === 'info') showToast(text, kind);
            }}
          />
          <button
            type="button"
            id="btnPreviewDefaultWebScreen"
            style={{ padding: '4px 10px', fontSize: '12px' }}
            title="打开可缩放/全屏/控屏的预览观看页，核对远程网页观众默认看到的画面"
            onClick={() => void browseDefault()}
          >
            预览窗
          </button>
        </span>
      </div>
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">屏幕来源</div>
          <div class="sku-body">
            <SkuChips
              id="webModeChips"
              options={[
                { value: 'follow_ipad', label: '跟随 iPad 屏幕' },
                { value: 'independent', label: '独立网页副屏', disabled: !supportsIndep },
                { value: 'main', label: '镜像电脑主屏' },
              ]}
              selected={draft.screenMode}
              onSelect={(val) => patchDraft({ screenMode: val as WebScreenMode })}
            />
            <div id="webScreenModeHint" style={{ color: 'var(--muted)', fontSize: '12px' }}>
              {s.max_web_viewers === 0
                ? '当前外部网页观看上限为 0（仅管理员「本地预览」可用），调大下方观看上限即可允许外部浏览器连入。'
                : '外部网页观众默认观看此屏幕来源，也可在「活跃连接」中为单名观众切换任意屏幕或窗口。'}
            </div>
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
                if (val === 'custom') patchDraft({ limitKey: 'custom' });
                else patchDraft({ limitKey: String(val), maxViewers: Number(val) });
              }}
            />
            {draft.limitKey === 'custom' && (
              <div class="sku-custom">
                <input
                  id="webCustomViewerLimit"
                  type="number"
                  min={0}
                  max={128}
                  style={{ width: '84px', minWidth: '78px' }}
                  value={draft.maxViewers}
                  onInput={(e) => patchDraft({ maxViewers: Number((e.currentTarget as HTMLInputElement).value) || 0 })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>人，0 为禁止观看</span>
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
                  patchDraft({ qualKey: found.value, webFps: found.fps, webBitrate: found.mbps });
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
                  onInput={(e) => patchDraft({ webFps: Number((e.currentTarget as HTMLInputElement).value) || 30 })}
                />
                <label style={{ fontSize: '12px', color: 'var(--muted)' }}>码率 Mbps：</label>
                <input
                  type="number"
                  min={2}
                  max={60}
                  style={{ width: '74px', minWidth: '70px' }}
                  value={draft.webBitrate}
                  onInput={(e) => patchDraft({ webBitrate: Number((e.currentTarget as HTMLInputElement).value) || 8 })}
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
                if (val === '0x0') patchDraft({ resKey: '0x0', webW: 0, webH: 0 });
                else if (val === 'custom') patchDraft({ resKey: 'custom', webW: draft.webW || 1280, webH: draft.webH || 720 });
                else {
                  const [w, h] = String(val).split('x').map(Number);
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
                  onInput={(e) => patchDraft({ webW: Number((e.currentTarget as HTMLInputElement).value) || 1280 })}
                />
                <span>×</span>
                <input
                  type="number"
                  min={240}
                  max={2160}
                  step={2}
                  style={{ width: '86px', minWidth: '80px' }}
                  value={draft.webH}
                  onInput={(e) => patchDraft({ webH: Number((e.currentTarget as HTMLInputElement).value) || 720 })}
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

        <div class="sku-row">
          <div class="sku-label">推流长边上限</div>
          <div class="sku-body">
            <SkuChips
              id="webEdgeChips"
              options={WEB_EDGE_PRESETS}
              selected={draft.edgeKey}
              onSelect={(val) => {
                if (val === 'custom') patchDraft({ edgeKey: 'custom', webEdge: draft.webEdge || 1920 });
                else patchDraft({ edgeKey: String(val), webEdge: Number(val) });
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
                  onInput={(e) => patchDraft({ webEdge: Number((e.currentTarget as HTMLInputElement).value) || 1920 })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>px</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">局域网 P2P 加速</div>
          <div class="sku-body">
            <SkuChips
              id="webP2pChips"
              options={[
                { value: 'on', label: '开启自动接力（≥2 人省上行）', okStyle: true },
                { value: 'off', label: '关闭（纯 WS 直推）' },
              ]}
              selected={draft.p2pEnabled ? 'on' : 'off'}
              onSelect={(val) => patchDraft({ p2pEnabled: val === 'on' })}
            />
          </div>
        </div>

        <div class="sku-actions">
          <span class="sku-preview" id="webDraftPreview">
            {draft.screenMode} · 最多 {draft.maxViewers} 人 · {draft.webFps}fps / {draft.webBitrate}Mbps
          </span>
          <span class="row">
            <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyWeb" onClick={() => void apply()}>
              应用设置
            </button>
            {dirty && (
              <button type="button" id="btnDiscardWeb" onClick={reset}>放弃修改</button>
            )}
            <button
              type="button"
              class="warn"
              onClick={() =>
                patchDraft({
                  screenMode: 'follow_ipad',
                  requireApproval: true,
                  limitKey: '0',
                  maxViewers: 0,
                  qualKey: '30:8',
                  webFps: 30,
                  webBitrate: 8,
                  resKey: '0x0',
                  webW: 0,
                  webH: 0,
                  webHidpi: 1,
                  edgeKey: '1920',
                  webEdge: 1920,
                  p2pEnabled: true,
                })
              }
            >
              重置默认
            </button>
          </span>
        </div>
      </div>
      {msg.text && <div id="webScreenModeMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </div>
  );
}
