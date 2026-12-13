import { useMemo, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { ScreenSelect } from '../components/ScreenSelect';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type {
  AbrSensitivity,
  AdminSettings,
  AdminState,
  IpadScreenMode,
  ScreenOption,
  SessionInfo,
  VideoSettings,
} from '../types';
import { buildGroupedScreenOptions, resolveScreenDims } from '../utils/screenOptions';

interface IpadScreenCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

interface ResPresetOption {
  value: string;
  label: string;
}

interface IpadScreenDraft {
  screenMode: IpadScreenMode;
  mirrorScreen: string;
  resKey: string;
  width: string;
  height: string;
  qualKey: string;
  fps: string;
  bitrate: string;
  hidpi: number;
  integerScale: boolean;
  edgeKey: string;
  maxPixelEdge: string;
  adaptiveQuality: boolean;
  abrSensitivity: AbrSensitivity;
  halfFpsUnfocused: boolean;
  clientCursor: boolean;
  sidecarTouch: boolean;
  inFlightKey: string;
  autoInFlight: boolean;
  maxInFlight: string;
}

interface ParsedIpadDraftValues {
  w: number;
  h: number;
  fps: number;
  bitrate: number;
  edge: number;
  mif: number;
}

const BASE_IPAD_RES_PRESETS: ResPresetOption[] = [
  { value: '0x0', label: '自动（匹配 iPad）' },
  { value: '1024x768', label: '1024×768' },
  { value: '1194x834', label: '1194×834' },
  { value: '1366x1024', label: '1366×1024' },
  { value: '1920x1080', label: '1920×1080' },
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

const IN_FLIGHT_PRESETS = [
  { value: 'auto', label: '自动缓冲（推荐）', okStyle: true },
  { value: '0', label: '不限' },
  { value: '2', label: '固定 2 帧（最低延迟）' },
  { value: '3', label: '固定 3 帧' },
  { value: '4', label: '固定 4 帧' },
  { value: 'custom', label: '自定义' },
];

function buildIpadResPresets(sessions: SessionInfo[] | undefined): ResPresetOption[] {
  const opts = [...BASE_IPAD_RES_PRESETS];
  const seen = new Set(opts.map((o) => o.value));
  for (const sess of sessions || []) {
    const nw = sess.native_width || 0;
    const nh = sess.native_height || 0;
    if (nw >= 320 && nh >= 240) {
      const key = `${nw}x${nh}`;
      if (!seen.has(key)) {
        seen.add(key);
        opts.push({ value: key, label: `${nw}×${nh} (${sess.name || '已连 iPad'} 原生)` });
      }
    }
  }
  opts.push({ value: 'custom', label: '自定义' });
  return opts;
}

function resKeyOf(resPresets: ResPresetOption[], w: number, h: number): string {
  const k = `${w}x${h}`;
  return resPresets.some((p) => p.value === k) ? k : 'custom';
}

function qualKeyOf(fps: number, mbps: number): string {
  const k = `${fps}:${mbps}`;
  return IPAD_QUALITY_PRESETS.some((p) => p.value === k) ? k : 'custom';
}

function edgeKeyOf(e: number): string {
  const k = String(e || 0);
  return EDGE_PRESETS.some((p) => p.value === k) ? k : 'custom';
}

function inFlightKeyOf(auto: boolean, mif: number): string {
  if (auto) return 'auto';
  const k = String(mif);
  return IN_FLIGHT_PRESETS.some((p) => p.value === k) ? k : 'custom';
}

function buildIpadServerDraft(
  state: AdminState,
  resPresets: ResPresetOption[],
  supportsHidpi: boolean,
): IpadScreenDraft {
  const v = state.video;
  const s = state.settings;
  const srvMaxInFlight = s.max_in_flight ?? 4;
  const srvAutoInFlight = s.auto_max_in_flight !== false;

  return {
    screenMode: (s.ipad_screen_mode || 'extend') as IpadScreenMode,
    mirrorScreen: s.ipad_mirror_screen || 'main',
    resKey: resKeyOf(resPresets, v.width, v.height),
    width: String(v.width || 1024),
    height: String(v.height || 768),
    qualKey: qualKeyOf(v.fps, v.bitrate_mbps),
    fps: String(v.fps || 30),
    bitrate: String(v.bitrate_mbps || 16),
    hidpi: supportsHidpi ? (v.hidpi >= 2 ? 2 : 1) : 1,
    integerScale: !!v.integer_scale,
    edgeKey: edgeKeyOf(v.max_pixel_edge),
    maxPixelEdge: String(v.max_pixel_edge || 1920),
    adaptiveQuality: !!v.adaptive_quality,
    abrSensitivity: (v.abr_sensitivity || 'balanced') as AbrSensitivity,
    halfFpsUnfocused: !!v.half_fps_when_unfocused,
    clientCursor: !!s.client_cursor,
    sidecarTouch: s.sidecar_touch !== false,
    inFlightKey: inFlightKeyOf(srvAutoInFlight, srvMaxInFlight),
    autoInFlight: srvAutoInFlight,
    maxInFlight: String(srvMaxInFlight),
  };
}

function validateIpadDraft(
  draft: IpadScreenDraft,
): { ok: true; values: ParsedIpadDraftValues } | { ok: false; error: string } {
  const w = draft.resKey === '0x0' ? 0 : Number(draft.width);
  const h = draft.resKey === '0x0' ? 0 : Number(draft.height);
  const fps = Number(draft.fps);
  const bitrate = Number(draft.bitrate);
  const edge = draft.edgeKey === '0' ? 0 : Number(draft.maxPixelEdge);
  const mif = Number(draft.maxInFlight);

  if (w !== 0 || h !== 0) {
    if (!Number.isInteger(w) || !Number.isInteger(h) || w < 320 || w > 3840 || h < 240 || h > 2160) {
      return { ok: false, error: '自定义分辨率需在 320×240 ~ 3840×2160 之间' };
    }
  }
  if (!Number.isInteger(fps) || fps < 5 || fps > 120) {
    return { ok: false, error: 'FPS 需在 5 ~ 120 之间' };
  }
  if (!Number.isInteger(bitrate) || bitrate < 2 || bitrate > 60) {
    return { ok: false, error: '码率需在 2 ~ 60 Mbps 之间' };
  }
  if (edge !== 0 && (!Number.isInteger(edge) || edge < 640 || edge > 3840)) {
    return { ok: false, error: '推流长边上限需为 0 或 640 ~ 3840 px' };
  }
  if (!draft.autoInFlight && (!Number.isInteger(mif) || mif < 0 || mif > 12)) {
    return { ok: false, error: '在途缓冲帧数需在 0 ~ 12 之间' };
  }
  return { ok: true, values: { w, h, fps, bitrate, edge, mif } };
}

function buildIpadSettingsPayload(
  draft: IpadScreenDraft,
  serverObj: IpadScreenDraft,
  values: ParsedIpadDraftValues,
): Record<string, unknown> {
  const { w, h, fps, bitrate, edge, mif } = values;
  // Diff-patch only changed fields so temporary CLI flags / Eco caps aren't dirtied (CFG-1 / CFG-4).
  const payload: Record<string, unknown> = {};
  if (draft.screenMode !== serverObj.screenMode) payload.ipad_screen_mode = draft.screenMode;
  if (draft.mirrorScreen !== serverObj.mirrorScreen) payload.ipad_mirror_screen = draft.mirrorScreen;
  const srvW = serverObj.resKey === '0x0' ? 0 : Number(serverObj.width);
  const srvH = serverObj.resKey === '0x0' ? 0 : Number(serverObj.height);
  if (w !== srvW || h !== srvH) {
    payload.width = w;
    payload.height = h;
  }
  if (fps !== Number(serverObj.fps)) payload.fps = fps;
  if (bitrate !== Number(serverObj.bitrate)) payload.bitrate_mbps = bitrate;
  if (draft.hidpi !== serverObj.hidpi) payload.hidpi = draft.hidpi;
  if (draft.integerScale !== serverObj.integerScale) payload.integer_scale = draft.integerScale;
  const srvEdge = serverObj.edgeKey === '0' ? 0 : Number(serverObj.maxPixelEdge);
  if (edge !== srvEdge) payload.max_pixel_edge = edge;
  if (draft.adaptiveQuality !== serverObj.adaptiveQuality) payload.adaptive_quality = draft.adaptiveQuality;
  if (draft.abrSensitivity !== serverObj.abrSensitivity) payload.abr_sensitivity = draft.abrSensitivity;
  if (draft.halfFpsUnfocused !== serverObj.halfFpsUnfocused) payload.half_fps_when_unfocused = draft.halfFpsUnfocused;
  if (draft.clientCursor !== serverObj.clientCursor) payload.client_cursor = draft.clientCursor;
  if (draft.sidecarTouch !== serverObj.sidecarTouch) payload.sidecar_touch = draft.sidecarTouch;
  if (draft.autoInFlight !== serverObj.autoInFlight) {
    payload.auto_max_in_flight = draft.autoInFlight;
    if (!draft.autoInFlight) payload.max_in_flight = mif;
  } else if (!draft.autoInFlight && mif !== Number(serverObj.maxInFlight)) {
    payload.max_in_flight = mif;
  }
  return payload;
}

function isIpadLowPowerClamped(s: AdminSettings, payload: Record<string, unknown>): boolean {
  return (
    !!(s.low_power && (s.low_power_policy?.override_video ?? true)) &&
    (payload.fps !== undefined ||
      payload.bitrate_mbps !== undefined ||
      payload.hidpi !== undefined ||
      payload.max_pixel_edge !== undefined)
  );
}

function formatIpadSummary(v: VideoSettings, s: AdminSettings, supportsLiveAbr: boolean): string {
  const summaryRes = v.width && v.height ? `${v.width}×${v.height}` : '自动';
  const edgePart = v.max_pixel_edge ? ` · 推流≤${v.max_pixel_edge}px` : '';
  const inFlightPart = s.auto_max_in_flight !== false ? ' · 在途自动' : ` · 在途${s.max_in_flight}`;
  const abrPart = v.adaptive_quality && supportsLiveAbr ? ' · ABR' : '';
  return `${summaryRes} · ${v.fps}fps · ${v.bitrate_mbps}Mbps · ${v.hidpi}x${edgePart}${inFlightPart}${abrPart}`;
}

interface IpadBasicSettingsRowsProps {
  draft: IpadScreenDraft;
  screens: ScreenOption[];
  resPresets: ResPresetOption[];
  supportsVd: boolean;
  supportsHidpi: boolean;
  patchDraft: (partial: Partial<IpadScreenDraft>) => void;
}

function IpadBasicSettingsRows({
  draft,
  screens,
  resPresets,
  supportsVd,
  supportsHidpi,
  patchDraft,
}: IpadBasicSettingsRowsProps) {
  return (
    <>
      <div class="sku-row">
        <div class="sku-label">显示模式</div>
        <div class="sku-body">
          <SkuChips
            id="ipadModeChips"
            options={[
              { value: 'extend', label: '独立扩展屏', disabled: !supportsVd },
              { value: 'main', label: '镜像指定屏幕' },
            ]}
            selected={draft.screenMode}
            onSelect={(val) => patchDraft({ screenMode: val as IpadScreenMode })}
          />
          {draft.screenMode === 'main' && (
            <div class="sku-custom">
              <label for="ipadMirrorScreenSelect" style={{ fontSize: '12px', color: 'var(--muted)' }}>
                镜像目标：
              </label>
              <ScreenSelect
                id="ipadMirrorScreenSelect"
                value={draft.mirrorScreen}
                groups={buildGroupedScreenOptions({
                  mode: 'ipad_mirror_default',
                  screens,
                })}
                style={{ padding: '5px 8px', fontSize: '12px', maxWidth: '240px' }}
                onChange={(val) => patchDraft({ mirrorScreen: val || 'main' })}
              />
            </div>
          )}
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">逻辑分辨率</div>
        <div class="sku-body">
          <SkuChips
            id="ipadResChips"
            options={resPresets}
            selected={draft.resKey}
            onSelect={(val) => {
              if (val === '0x0') patchDraft({ resKey: '0x0', width: '0', height: '0' });
              else if (val === 'custom') patchDraft({ resKey: 'custom', width: draft.width === '0' ? '1024' : draft.width, height: draft.height === '0' ? '768' : draft.height });
              else {
                const [w, h] = String(val).split('x');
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
                onInput={(e) => patchDraft({ width: (e.currentTarget as HTMLInputElement).value })}
              />
              <span>×</span>
              <input
                type="number"
                min={240}
                max={2160}
                step={2}
                style={{ width: '84px', minWidth: '78px' }}
                value={draft.height}
                onInput={(e) => patchDraft({ height: (e.currentTarget as HTMLInputElement).value })}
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
                patchDraft({ qualKey: found.value, fps: String(found.fps), bitrate: String(found.mbps) });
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
                onInput={(e) => patchDraft({ fps: (e.currentTarget as HTMLInputElement).value })}
              />
              <label style={{ fontSize: '12px', color: 'var(--muted)' }}>码率 Mbps：</label>
              <input
                type="number"
                min={2}
                max={60}
                style={{ width: '72px', minWidth: '68px' }}
                value={draft.bitrate}
                onInput={(e) => patchDraft({ bitrate: (e.currentTarget as HTMLInputElement).value })}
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
    </>
  );
}

interface IpadAdvancedSettingsSectionProps {
  draft: IpadScreenDraft;
  supportsLiveAbr: boolean;
  supportsSidecarTouch: boolean;
  hasWifiNoUdpCursor: boolean;
  patchDraft: (partial: Partial<IpadScreenDraft>) => void;
}

function IpadAdvancedSettingsSection({
  draft,
  supportsLiveAbr,
  supportsSidecarTouch,
  hasWifiNoUdpCursor,
  patchDraft,
}: IpadAdvancedSettingsSectionProps) {
  return (
    <details class="adv-section">
      <summary>
        <span>进阶画质与传输调优</span>
        <span style={{ fontWeight: 400, fontSize: '11px' }}>
          {draft.integerScale ? '整数对齐' : '常规缩放'} · {draft.adaptiveQuality ? '弱网自适应开' : '固定画质'} · {draft.autoInFlight ? '自动缓冲' : `缓冲 ${draft.maxInFlight} 帧`}{supportsSidecarTouch ? (draft.sidecarTouch ? ' · 触控隐藏光标开' : ' · 触控隐藏光标关') : ''}
        </span>
      </summary>
      <div class="adv-section-body">
        <div class="sku-row">
          <div class="sku-label">像素缩放对齐</div>
          <div class="sku-body">
            <SkuChips
              id="ipadIntScaleChips"
              options={[
                { value: 'off', label: '常规缩放' },
                { value: 'on', label: '整数像素对齐', okStyle: true },
              ]}
              selected={draft.integerScale ? 'on' : 'off'}
              onSelect={(val) => patchDraft({ integerScale: val === 'on' })}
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
                if (val === 'custom') patchDraft({ edgeKey: 'custom', maxPixelEdge: draft.maxPixelEdge === '0' ? '1920' : draft.maxPixelEdge });
                else patchDraft({ edgeKey: String(val), maxPixelEdge: String(val) });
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
                  onInput={(e) => patchDraft({ maxPixelEdge: (e.currentTarget as HTMLInputElement).value })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>px</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">弱网自适应</div>
          <div class="sku-body">
            <SkuChips
              id="ipadAbrChips"
              disabled={!supportsLiveAbr}
              options={[
                { value: 'off', label: '关闭自适应' },
                { value: 'conservative', label: '保守自适应', okStyle: true },
                { value: 'balanced', label: '均衡自适应', okStyle: true },
                { value: 'aggressive', label: '激进自适应', okStyle: true },
              ]}
              selected={draft.adaptiveQuality ? draft.abrSensitivity : 'off'}
              onSelect={(val) => {
                if (val === 'off') patchDraft({ adaptiveQuality: false });
                else patchDraft({ adaptiveQuality: true, abrSensitivity: val as AbrSensitivity });
              }}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">失焦降帧</div>
          <div class="sku-body">
            <SkuChips
              id="ipadFocusChips"
              disabled={!supportsLiveAbr}
              options={[
                { value: 'off', label: '保持原帧率' },
                { value: 'on', label: '自动降半帧', okStyle: true },
              ]}
              selected={draft.halfFpsUnfocused ? 'on' : 'off'}
              onSelect={(val) => patchDraft({ halfFpsUnfocused: val === 'on' })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">传输缓冲帧数</div>
          <div class="sku-body">
            <div class="row" style={{ gap: '8px' }}>
              <SkuChips
                id="ipadInFlightChips"
                options={IN_FLIGHT_PRESETS}
                selected={draft.inFlightKey}
                onSelect={(val) => {
                  if (val === 'auto') patchDraft({ inFlightKey: 'auto', autoInFlight: true });
                  else if (val === 'custom') patchDraft({ inFlightKey: 'custom', autoInFlight: false });
                  else patchDraft({ inFlightKey: String(val), autoInFlight: false, maxInFlight: String(val) });
                }}
              />
              {draft.inFlightKey === 'custom' && (
                <div class="sku-custom" style={{ marginTop: 0 }}>
                  <input
                    type="number"
                    min={0}
                    max={12}
                    style={{ width: '68px', minWidth: '64px' }}
                    value={draft.maxInFlight}
                    onInput={(e) => patchDraft({ autoInFlight: false, maxInFlight: (e.currentTarget as HTMLInputElement).value })}
                  />
                  <span style={{ fontSize: '12px', color: 'var(--muted)' }}>帧</span>
                </div>
              )}
            </div>
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">鼠标光标模式</div>
          <div class="sku-body">
            <SkuChips
              id="ipadCursorChips"
              options={[
                { value: 'host', label: '服务端画面内嵌' },
                { value: 'client', label: '客户端独立绘制', okStyle: true },
              ]}
              selected={draft.clientCursor ? 'client' : 'host'}
              onSelect={(val) => patchDraft({ clientCursor: val === 'client' })}
            />
            {hasWifiNoUdpCursor && (
              <div id="ipadCursorWarn" class="sku-note">
                当前 Wi-Fi 连接未建立独立光标通道，已自动降级同步光标位置。
              </div>
            )}
          </div>
        </div>

        {supportsSidecarTouch && (
          <div class="sku-row">
            <div class="sku-label">触控隐藏光标</div>
            <div class="sku-body">
              <SkuChips
                id="ipadSidecarTouchChips"
                options={[
                  { value: 'on', label: '开启', okStyle: true },
                  { value: 'off', label: '关闭' },
                ]}
                selected={draft.sidecarTouch ? 'on' : 'off'}
                onSelect={(val) => patchDraft({ sidecarTouch: val === 'on' })}
              />
              <div class="sku-note">
                开启后，在 iPad 触控或触发手势时隐藏光标，移动 Mac 鼠标时回到原屏原位（仅 macOS，需辅助功能权限）。
              </div>
            </div>
          </div>
        )}
      </div>
    </details>
  );
}

export function IpadScreenCard({ state, syncGen = 0, onRefresh }: IpadScreenCardProps) {
  const showToast = useToast();
  const v = state.video;
  const s = state.settings;
  const supportsHidpi = state.host.supports_hidpi !== false;
  const supportsVd = (state.host.capabilities?.virtual_display ?? state.host.supports_virtual_display) !== false;
  const supportsLiveAbr = state.host.capabilities?.live_abr_quality !== false;
  const supportsSidecarTouch = state.host.capabilities?.sidecar_touch === true;

  const resPresets = useMemo(() => buildIpadResPresets(state.sessions), [state.sessions]);
  const serverObj = buildIpadServerDraft(state, resPresets, supportsHidpi);

  const { draft, dirty, patchDraft, reset, markSaved } = useServerDraft(serverObj, syncGen);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });

  const hasWifiNoUdpCursor =
    draft.clientCursor &&
    (state.sessions || []).some((sess) => sess.transport === 'wifi' && sess.streaming && !sess.udp_cursor);

  const applySettings = async () => {
    const check = validateIpadDraft(draft);
    if (!check.ok) {
      setMsg({ text: check.error, kind: 'err' });
      return;
    }

    const payload = buildIpadSettingsPayload(draft, serverObj, check.values);
    if (Object.keys(payload).length === 0) {
      markSaved(draft);
      setMsg({ text: '当前设置未发生变化', kind: 'ok' });
      return;
    }

    const r = await apiPost('/api/admin/settings', payload);
    if (!r.ok) {
      const err = r.data?.error || '应用 iPad 设置失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    markSaved(draft);
    const lowPowerClamped = isIpadLowPowerClamped(s, payload);
    const okMsg = lowPowerClamped
      ? '设置已保存（当前处于省电模式，画质规格将在退出省电后生效）'
      : 'iPad 扩展屏设置已生效';
    setMsg({ text: okMsg, kind: lowPowerClamped ? 'warn' : 'ok' });
    showToast(lowPowerClamped ? okMsg : 'iPad 扩展屏设置已应用', lowPowerClamped ? 'info' : 'ok');
    await onRefresh();
  };

  const resetDefaults = async () => {
    const r = await apiPost('/api/admin/settings', { reset_video: true });
    if (!r.ok) {
      const err = r.data?.error || '重置 iPad 设置失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    reset();
    setMsg({ text: 'iPad 扩展屏设置已重置为默认', kind: 'ok' });
    showToast('iPad 扩展屏设置已重置为默认', 'ok');
    await onRefresh();
  };

  const summaryTxt = formatIpadSummary(v, s, supportsLiveAbr);

  return (
    <CollapsibleCard
      title="iPad 扩展屏"
      actions={
        <>
          {dirty && <span class="badge warn" id="ipadDirtyBadge">待应用</span>}
          <span class="badge info" id="videoSummaryBadge">{summaryTxt}</span>
        </>
      }
    >
      <div class="sku-form">
        <IpadBasicSettingsRows
          draft={draft}
          screens={state.screens || []}
          resPresets={resPresets}
          supportsVd={supportsVd}
          supportsHidpi={supportsHidpi}
          patchDraft={patchDraft}
        />

        <IpadAdvancedSettingsSection
          draft={draft}
          supportsLiveAbr={supportsLiveAbr}
          supportsSidecarTouch={supportsSidecarTouch}
          hasWifiNoUdpCursor={hasWifiNoUdpCursor}
          patchDraft={patchDraft}
        />

        <div class="sku-actions">
          <span class="sku-preview">
            {draft.screenMode === 'main'
              ? `镜像 · ${resolveScreenDims(draft.mirrorScreen, state.screens || [], state.windows || []).label}`
              : '独立扩展屏'} · {draft.resKey === '0x0' ? '自动分辨率' : `${draft.width}×${draft.height}`} · {draft.fps}fps / {draft.bitrate}Mbps · {draft.hidpi}x
          </span>
          <span class="row">
            <button type="button" class={`primary${dirty ? ' pulse' : ''}`} id="btnApplyIpad" onClick={() => void applySettings()}>
              应用设置
            </button>
            <button type="button" id="btnDiscardIpad" disabled={!dirty} onClick={reset}>
              放弃修改
            </button>
            <ConfirmButton
              label="重置默认"
              confirmLabel="确认重置并清除设备偏好？"
              className="warn"
              title="恢复 iPad 扩展屏默认设置，并清空各受信设备保存的独立画质偏好"
              onConfirm={resetDefaults}
            />
          </span>
        </div>
      </div>
      {msg.text && <div id="videoMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}
