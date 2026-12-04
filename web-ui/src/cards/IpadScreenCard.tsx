import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AbrSensitivity, AdminState, IpadScreenMode } from '../types';

interface IpadScreenCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

const IPAD_RES_PRESETS = [
  { value: '0x0', label: '自动（匹配 iPad）' },
  { value: '1024x768', label: '1024×768' },
  { value: '1194x834', label: '1194×834' },
  { value: '1366x1024', label: '1366×1024' },
  { value: '1920x1080', label: '1920×1080' },
  { value: 'custom', label: '自定义' },
];

const IPAD_QUALITY_PRESETS = [
  { value: '15:4', label: '省电 (15fps · 4M)', fps: 15, mbps: 4 },
  { value: '30:8', label: '均衡 (30fps · 8M)', fps: 30, mbps: 8 },
  { value: '30:16', label: '高清 (30fps · 16M)', fps: 30, mbps: 16 },
  { value: '60:24', label: '流畅 (60fps · 24M)', fps: 60, mbps: 24 },
  { value: 'custom', label: '自定义', fps: 0, mbps: 0 },
];

const EDGE_PRESETS = [
  { value: '0', label: '不限（原生）' },
  { value: '1600', label: '1600px' },
  { value: '1920', label: '1920px' },
  { value: '2560', label: '2560px' },
  { value: 'custom', label: '自定义' },
];

export function IpadScreenCard({ state, onRefresh }: IpadScreenCardProps) {
  const showToast = useToast();
  const v = state.video;
  const s = state.settings;
  const supportsHidpi = state.host.supports_hidpi !== false;
  const supportsVd = state.host.supports_virtual_display !== false;
  const supportsLiveAbr = state.host.capabilities?.live_abr_quality !== false;

  const resKeyOf = (w: number, h: number) => {
    const k = `${w}x${h}`;
    return IPAD_RES_PRESETS.some((p) => p.value === k) ? k : 'custom';
  };
  const qualKeyOf = (fps: number, mbps: number) => {
    const k = `${fps}:${mbps}`;
    return IPAD_QUALITY_PRESETS.some((p) => p.value === k) ? k : 'custom';
  };
  const edgeKeyOf = (e: number) => {
    const k = String(e || 0);
    return EDGE_PRESETS.some((p) => p.value === k) ? k : 'custom';
  };

  const serverObj = {
    screenMode: (s.ipad_screen_mode || 'extend') as IpadScreenMode,
    resKey: resKeyOf(v.width, v.height),
    width: v.width || 1024,
    height: v.height || 768,
    qualKey: qualKeyOf(v.fps, v.bitrate_mbps),
    fps: v.fps || 30,
    bitrate: v.bitrate_mbps || 16,
    hidpi: supportsHidpi ? (v.hidpi >= 2 ? 2 : 1) : 1,
    integerScale: !!v.integer_scale,
    edgeKey: edgeKeyOf(v.max_pixel_edge),
    maxPixelEdge: v.max_pixel_edge || 1920,
    adaptiveQuality: !!v.adaptive_quality,
    abrSensitivity: (v.abr_sensitivity || 'balanced') as AbrSensitivity,
    halfFpsUnfocused: !!v.half_fps_when_unfocused,
    clientCursor: !!s.client_cursor,
    autoInFlight: s.auto_max_in_flight !== false,
    maxInFlight: s.max_in_flight || 4,
  };

  const { draft, dirty, patchDraft, reset, markSaved } = useServerDraft(serverObj);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });

  const hasWifiNoUdpCursor =
    draft.clientCursor &&
    (state.sessions || []).some((sess) => sess.transport === 'wifi' && sess.streaming && !sess.udp_cursor);

  const applySettings = async () => {
    const w = draft.resKey === '0x0' ? 0 : draft.width;
    const h = draft.resKey === '0x0' ? 0 : draft.height;
    const edge = draft.edgeKey === '0' ? 0 : draft.maxPixelEdge;
    if (w > 0 && (w < 320 || w > 3840 || h < 240 || h > 2160)) {
      setMsg({ text: '自定义分辨率需在 320×240 ~ 3840×2160 之间', kind: 'err' });
      return;
    }
    const payload = {
      ipad_screen_mode: draft.screenMode,
      width: w,
      height: h,
      fps: draft.fps,
      bitrate_mbps: draft.bitrate,
      hidpi: draft.hidpi,
      integer_scale: draft.integerScale,
      max_pixel_edge: edge,
      adaptive_quality: draft.adaptiveQuality,
      abr_sensitivity: draft.abrSensitivity,
      half_fps_when_unfocused: draft.halfFpsUnfocused,
      client_cursor: draft.clientCursor,
      auto_max_in_flight: draft.autoInFlight,
      max_in_flight: draft.maxInFlight,
    };
    const r = await apiPost('/api/admin/settings', payload);
    if (!r.ok) {
      const err = r.data?.error || '应用 iPad 设置失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    markSaved(draft);
    setMsg({ text: 'iPad 扩展屏设置已生效', kind: 'ok' });
    showToast('iPad 扩展屏设置已应用', 'ok');
    await onRefresh();
  };

  const resetDefaults = () => {
    patchDraft({
      screenMode: supportsVd ? 'extend' : 'mirror',
      resKey: '0x0',
      width: 0,
      height: 0,
      qualKey: '30:16',
      fps: 30,
      bitrate: 16,
      hidpi: supportsHidpi ? 2 : 1,
      integerScale: false,
      edgeKey: '0',
      maxPixelEdge: 0,
      adaptiveQuality: true,
      abrSensitivity: 'balanced',
      halfFpsUnfocused: false,
      clientCursor: false,
      autoInFlight: true,
      maxInFlight: 4,
    });
  };

  const summaryRes = v.width && v.height ? `${v.width}×${v.height}` : '自动';
  const summaryTxt = `${summaryRes} · ${v.fps}fps · ${v.bitrate_mbps}Mbps · ${v.hidpi}x${v.max_pixel_edge ? ` · 推流≤${v.max_pixel_edge}px` : ''}${s.auto_max_in_flight !== false ? ' · 在途自动' : ` · 在途${s.max_in_flight}`}${v.adaptive_quality && supportsLiveAbr ? ' · ABR' : ''}`;

  return (
    <div class="card">
      <h2>
        <span>iPad 扩展屏</span>
        <span class="row">
          {dirty && <span class="badge warn" id="ipadDirtyBadge">待应用</span>}
          <span class="badge info" id="videoSummaryBadge">{summaryTxt}</span>
        </span>
      </h2>
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">显示模式</div>
          <div class="sku-body">
            <SkuChips
              id="ipadModeChips"
              options={[
                { value: 'extend', label: '独立扩展屏', disabled: !supportsVd },
                { value: 'mirror', label: '镜像主屏' },
              ]}
              selected={draft.screenMode}
              onSelect={(val) => patchDraft({ screenMode: val as IpadScreenMode })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">逻辑分辨率</div>
          <div class="sku-body">
            <SkuChips
              id="ipadResChips"
              options={IPAD_RES_PRESETS}
              selected={draft.resKey}
              onSelect={(val) => {
                if (val === '0x0') patchDraft({ resKey: '0x0', width: 0, height: 0 });
                else if (val === 'custom') patchDraft({ resKey: 'custom', width: draft.width || 1024, height: draft.height || 768 });
                else {
                  const [w, h] = String(val).split('x').map(Number);
                  patchDraft({ resKey: String(val), width: w, height: h });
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
                  style={{ width: '84px', minWidth: '78px' }}
                  value={draft.width}
                  onInput={(e) => patchDraft({ width: Number((e.currentTarget as HTMLInputElement).value) || 0 })}
                />
                <span>×</span>
                <input
                  type="number"
                  min={240}
                  max={2160}
                  step={2}
                  style={{ width: '84px', minWidth: '78px' }}
                  value={draft.height}
                  onInput={(e) => patchDraft({ height: Number((e.currentTarget as HTMLInputElement).value) || 0 })}
                />
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">帧率 / 码率</div>
          <div class="sku-body">
            <SkuChips
              id="ipadQualityChips"
              options={IPAD_QUALITY_PRESETS.map((q) => ({ value: q.value, label: q.label }))}
              selected={draft.qualKey}
              onSelect={(val) => {
                const found = IPAD_QUALITY_PRESETS.find((q) => q.value === val);
                if (found && found.value !== 'custom') {
                  patchDraft({ qualKey: found.value, fps: found.fps, bitrate: found.mbps });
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
                  style={{ width: '72px', minWidth: '68px' }}
                  value={draft.fps}
                  onInput={(e) => patchDraft({ fps: Number((e.currentTarget as HTMLInputElement).value) || 30 })}
                />
                <label style={{ fontSize: '12px', color: 'var(--muted)' }}>码率 Mbps：</label>
                <input
                  type="number"
                  min={2}
                  max={60}
                  style={{ width: '72px', minWidth: '68px' }}
                  value={draft.bitrate}
                  onInput={(e) => patchDraft({ bitrate: Number((e.currentTarget as HTMLInputElement).value) || 8 })}
                />
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">Retina HiDPI</div>
          <div class="sku-body">
            <SkuChips
              id="ipadHidpiChips"
              options={[
                { value: 1, label: '1x 标准' },
                { value: 2, label: '2x Retina 锐利', disabled: !supportsHidpi },
              ]}
              selected={draft.hidpi}
              onSelect={(val) => patchDraft({ hidpi: Number(val) })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">推流长边上限</div>
          <div class="sku-body">
            <SkuChips
              id="ipadEdgeChips"
              options={EDGE_PRESETS}
              selected={draft.edgeKey}
              onSelect={(val) => {
                if (val === 'custom') patchDraft({ edgeKey: 'custom', maxPixelEdge: draft.maxPixelEdge || 1920 });
                else patchDraft({ edgeKey: String(val), maxPixelEdge: Number(val) });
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
                  value={draft.maxPixelEdge}
                  onInput={(e) => patchDraft({ maxPixelEdge: Number((e.currentTarget as HTMLInputElement).value) || 1920 })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>px</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">弱网 ABR / 失焦</div>
          <div class="sku-body">
            <div class="row" style={{ gap: '8px' }}>
              <SkuChips
                id="ipadAbrChips"
                disabled={!supportsLiveAbr}
                options={[
                  { value: 'off', label: '关闭 ABR' },
                  { value: 'conservative', label: '保守 ABR', okStyle: true },
                  { value: 'balanced', label: '均衡 ABR', okStyle: true },
                  { value: 'aggressive', label: '激进 ABR', okStyle: true },
                ]}
                selected={draft.adaptiveQuality ? draft.abrSensitivity : 'off'}
                onSelect={(val) => {
                  if (val === 'off') patchDraft({ adaptiveQuality: false });
                  else patchDraft({ adaptiveQuality: true, abrSensitivity: val as AbrSensitivity });
                }}
              />
              <SkuChips
                id="ipadFocusChips"
                disabled={!supportsLiveAbr}
                options={[
                  { value: 'off', label: '失焦保持原帧率' },
                  { value: 'on', label: '失焦自动降半帧', okStyle: true },
                ]}
                selected={draft.halfFpsUnfocused ? 'on' : 'off'}
                onSelect={(val) => patchDraft({ halfFpsUnfocused: val === 'on' })}
              />
            </div>
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">在途缓冲 / 光标</div>
          <div class="sku-body">
            <div class="row" style={{ gap: '8px' }}>
              <SkuChips
                id="ipadInFlightChips"
                options={[
                  { value: 'auto', label: '在途自动调控', okStyle: true },
                  { value: '2', label: '固定 2 帧（最低延迟）' },
                  { value: '3', label: '固定 3 帧' },
                  { value: '4', label: '固定 4 帧' },
                ]}
                selected={draft.autoInFlight ? 'auto' : String(draft.maxInFlight)}
                onSelect={(val) => {
                  if (val === 'auto') patchDraft({ autoInFlight: true });
                  else patchDraft({ autoInFlight: false, maxInFlight: Number(val) });
                }}
              />
              <SkuChips
                id="ipadCursorChips"
                options={[
                  { value: 'host', label: '画面内嵌鼠标' },
                  { value: 'client', label: '客户端独立光标', okStyle: true },
                ]}
                selected={draft.clientCursor ? 'client' : 'host'}
                onSelect={(val) => patchDraft({ clientCursor: val === 'client' })}
              />
            </div>
            {hasWifiNoUdpCursor && (
              <div id="ipadCursorWarn" class="sku-note">
                当前 Wi-Fi 会话未建立 UDP 光标通道，已自动降级通过 Telemetry TCP 同步光标位置。
              </div>
            )}
          </div>
        </div>

        <div class="sku-actions">
          <span class="sku-preview">
            {draft.screenMode === 'mirror' ? '镜像主屏' : '独立扩展屏'} · {draft.resKey === '0x0' ? '自动分辨率' : `${draft.width}×${draft.height}`} · {draft.fps}fps / {draft.bitrate}Mbps · {draft.hidpi}x
          </span>
          <span class="row">
            <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyIpad" onClick={() => void applySettings()}>
              应用设置
            </button>
            {dirty && (
              <button type="button" id="btnDiscardIpad" onClick={reset}>放弃修改</button>
            )}
            <button type="button" class="warn" onClick={resetDefaults}>重置默认</button>
          </span>
        </div>
      </div>
      {msg.text && <div id="videoMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </div>
  );
}
