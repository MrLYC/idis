import type { JSX } from 'preact';
import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type { AdminState } from '../types';
import { copyText, fmtUptime } from '../utils/format';
import {
  computeCounterRates,
  computeHistogramStats,
  getSamples,
  getScalar,
  parsePrometheusText,
  sumMetric,
  type CounterRates,
  type HistogramStats,
  type ParsedPrometheus,
} from '../utils/prometheusParser.mjs';

interface MetricsDashboardCardProps {
  state: AdminState;
  active: boolean;
}

interface ScrapeSnapshot {
  tsMs: number;
  rawText: string;
  parsed: ParsedPrometheus;
}

interface HistoryPoint {
  tsMs: number;
  rssMb: number | null;
  ipadFps: number;
  webFps: number;
  maxRttMs: number;
}

interface AuthMetricRow {
  listenIp: string;
  scope: string;
  success: number;
  invalidToken: number;
  rateLimited: number;
  invalidCookie: number;
  blockedIps: number;
}

const POLL_OPTIONS = [
  { value: '10000', label: '10 秒' },
  { value: '30000', label: '30 秒' },
  { value: '60000', label: '60 秒' },
  { value: '0', label: '暂停' },
];

const MAX_HISTORY_POINTS = 30;

function fmtBytesMiB(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return '-';
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function fmtBytesKB(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return '-';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

function fmtMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '-';
  if (ms >= 100) return `${Math.round(ms)} ms`;
  return `${ms.toFixed(1)} ms`;
}

function fmtRate(rate: number | null, unit = 'fps'): string {
  if (rate === null || !Number.isFinite(rate)) return '采样中…';
  return `${rate.toFixed(1)} ${unit}`;
}

function fmtInt(v: number | null): string {
  if (v === null || !Number.isFinite(v)) return '-';
  return Math.round(v).toLocaleString();
}

function fmtTimeHms(tsMs: number | undefined): string {
  if (tsMs === undefined || !Number.isFinite(tsMs)) return '';
  return new Date(tsMs).toLocaleTimeString('zh-CN', { hour12: false });
}

function fmtRssMiB(mb: number): string {
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GiB`;
  return `${mb.toFixed(1)} MiB`;
}

function extractCoreMetrics(
  parsed: ParsedPrometheus,
  hostUptimeSecs: number,
  fallbackWifiEnabled: boolean,
  fallbackWebListening: boolean,
) {
  const wifiMetric = getScalar(parsed, 'idis_wifi_enabled');
  const webMetric = getScalar(parsed, 'idis_web_viewer_listening');
  return {
    uptime: getScalar(parsed, 'idis_uptime_seconds') ?? hostUptimeSecs,
    rssBytes: getScalar(parsed, 'idis_process_resident_memory_bytes'),
    openFds: getScalar(parsed, 'idis_process_open_fds'),
    threads: getScalar(parsed, 'idis_process_threads'),
    ipadUsb: getScalar(parsed, 'idis_ipad_sessions', { transport: 'usb' }) ?? 0,
    ipadWifi: getScalar(parsed, 'idis_ipad_sessions', { transport: 'wifi' }) ?? 0,
    webViewers: getScalar(parsed, 'idis_web_viewers') ?? 0,
    virtualDisplays: getScalar(parsed, 'idis_virtual_displays') ?? 0,
    p2pFallback: getScalar(parsed, 'idis_p2p_fallback_viewers') ?? 0,
    hostLocked: (getScalar(parsed, 'idis_host_locked') ?? 0) >= 1,
    lowPower: (getScalar(parsed, 'idis_low_power_enabled') ?? 0) >= 1,
    captureErr: (getScalar(parsed, 'idis_capture_error_active') ?? 0) >= 1,
    captureDegraded: (getScalar(parsed, 'idis_capture_degraded') ?? 0) >= 1,
    hasCrash: (getScalar(parsed, 'idis_has_crash_record') ?? 0) >= 1,
    hostFirewallBlocked:
      (getScalar(parsed, 'idis_host_firewall_blocked') ??
        getScalar(parsed, 'idis_windows_firewall_blocked') ??
        0) >= 1,
    hostFirewallUnverified: (getScalar(parsed, 'idis_host_firewall_unverified') ?? 0) >= 1,
    wifiEnabled: wifiMetric !== null ? wifiMetric >= 1 : fallbackWifiEnabled,
    webViewerListening: webMetric !== null ? webMetric >= 1 : fallbackWebListening,
  };
}

function extractStreamMetrics(parsed: ParsedPrometheus) {
  const histograms = [
    { id: 'ack_rtt', label: 'iPad ACK 往返延迟', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_ack_rtt_ms') },
    { id: 'int_ipad', label: 'iPad 帧间隔抖动', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_interval_ms', { channel: 'ipad' }) },
    { id: 'int_web', label: '网页副屏帧间隔', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_interval_ms', { channel: 'web' }) },
    { id: 'wr_ipad', label: 'iPad 发送写入耗时', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_write_duration_ms', { channel: 'ipad' }) },
    { id: 'wr_web', label: '网页发送写入耗时', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_write_duration_ms', { channel: 'web' }) },
    { id: 'runloop', label: '主线程 RunLoop 耗时', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_main_runloop_tick_ms') },
  ];
  return {
    ipadSent: getScalar(parsed, 'idis_frames_sent_total', { channel: 'ipad' }) ?? 0,
    webSent: getScalar(parsed, 'idis_frames_sent_total', { channel: 'web' }) ?? 0,
    ipadDropped: getScalar(parsed, 'idis_frames_dropped_total', { channel: 'ipad' }) ?? 0,
    minFps: getScalar(parsed, 'idis_session_min_actual_fps') ?? 0,
    maxRtt: getScalar(parsed, 'idis_session_max_rtt_ms') ?? 0,
    maxInFlight: getScalar(parsed, 'idis_session_max_in_flight') ?? 0,
    maxAbrTier: getScalar(parsed, 'idis_session_max_abr_tier') ?? 0,
    wifiStallRecoveries: getScalar(parsed, 'idis_wifi_stall_recoveries_total') ?? 0,
    abrDowngrades: getScalar(parsed, 'idis_abr_downgrades_total') ?? 0,
    wifiSendTimeouts: getScalar(parsed, 'idis_wifi_disconnects_total', { reason: 'send_timeout' }) ?? 0,
    muxHits: getScalar(parsed, 'idis_mux_cache_hits_total') ?? 0,
    muxMisses: getScalar(parsed, 'idis_mux_cache_misses_total') ?? 0,
    idrBytes: computeHistogramStats(parsed, 'idis_frame_bytes', { kind: 'idr' }),
    deltaBytes: computeHistogramStats(parsed, 'idis_frame_bytes', { kind: 'delta' }),
    histograms,
  };
}

function extractAuthMetrics(parsed: ParsedPrometheus) {
  // Group authentication & brute-force defense counters by (listen_ip, scope)
  const authMap = new Map<string, AuthMetricRow>();
  const ensureAuthRow = (listenIp: string, scope: string) => {
    const key = `${listenIp}|${scope}`;
    let row = authMap.get(key);
    if (!row) {
      row = { listenIp, scope, success: 0, invalidToken: 0, rateLimited: 0, invalidCookie: 0, blockedIps: 0 };
      authMap.set(key, row);
    }
    return row;
  };
  for (const s of getSamples(parsed, 'idis_auth_attempts_total')) {
    const row = ensureAuthRow(s.labels.listen_ip || '-', s.labels.scope || '-');
    if (s.labels.outcome === 'success') row.success += s.value;
    else if (s.labels.outcome === 'invalid_token') row.invalidToken += s.value;
    else if (s.labels.outcome === 'rate_limited') row.rateLimited += s.value;
  }
  for (const s of getSamples(parsed, 'idis_auth_invalid_cookie_total')) {
    const row = ensureAuthRow(s.labels.listen_ip || '-', s.labels.scope || '-');
    row.invalidCookie += s.value;
  }
  for (const s of getSamples(parsed, 'idis_auth_rate_limited_ips')) {
    if (s.value > 0) {
      const row = ensureAuthRow(s.labels.listen_ip || '-', s.labels.scope || '-');
      row.blockedIps += s.value;
    }
  }
  const authRows = Array.from(authMap.values()).sort(
    (a, b) => (b.blockedIps + b.rateLimited + b.invalidToken) - (a.blockedIps + a.rateLimited + a.invalidToken),
  );
  return {
    authRows,
    totalAuthInvalid: authRows.reduce((acc, r) => acc + r.invalidToken, 0),
    totalAuthRateLimited: authRows.reduce((acc, r) => acc + r.rateLimited, 0),
    totalBlockedIps: authRows.reduce((acc, r) => acc + r.blockedIps, 0),
  };
}

function extractFaultAndDiagMetrics(parsed: ParsedPrometheus) {
  const browserFaultRecent = getScalar(parsed, 'idis_browser_fault_events_recent') ?? 0;
  const browserFaultKinds = getSamples(parsed, 'idis_browser_faults_total')
    .filter((s) => s.value > 0)
    .map((s) => ({ kind: s.labels.kind || 'other', count: s.value }))
    .sort((a, b) => b.count - a.count);
  const browserFaultTotal = browserFaultKinds.reduce((acc, x) => acc + x.count, 0);
  return {
    browserFaultRecent,
    browserFaultKinds,
    browserFaultTotal,
    inputDropNoPerm: getScalar(parsed, 'idis_input_dropped_total', { reason: 'no_permission' }) ?? 0,
    inputDropViewOnly: getScalar(parsed, 'idis_input_dropped_total', { reason: 'view_only' }) ?? 0,
    inputDecodeErr: getScalar(parsed, 'idis_input_decode_errors_total') ?? 0,
    diagRunsTotal: sumMetric(parsed, 'idis_diagnostics_runs_total'),
    diagAppliedTotal: sumMetric(parsed, 'idis_diagnostics_tuning_actions_total', { action: 'apply' }),
    diagUndoneTotal: sumMetric(parsed, 'idis_diagnostics_tuning_actions_total', { action: 'undo' }),
  };
}

function extractUsbMetrics(parsed: ParsedPrometheus, hostUsb: boolean | undefined) {
  const usbEnabled = (getScalar(parsed, 'idis_usb_enabled') ?? (hostUsb !== false ? 1 : 0)) >= 1;
  const usbUsbmuxdUp = (getScalar(parsed, 'idis_usb_usbmuxd_up') ?? 0) >= 1;
  const usbAttached = getScalar(parsed, 'idis_usb_attached_devices') ?? 0;
  const usbReconnects = getScalar(parsed, 'idis_usb_usbmuxd_reconnects_total') ?? 0;
  const usbAttachEvents = getScalar(parsed, 'idis_usb_device_events_total', { event: 'attached' }) ?? 0;
  const usbDetachEvents = getScalar(parsed, 'idis_usb_device_events_total', { event: 'detached' }) ?? 0;
  const usbConnOk = getScalar(parsed, 'idis_usb_connect_attempts_total', { outcome: 'ok' }) ?? 0;
  const usbConnRefused = getScalar(parsed, 'idis_usb_connect_attempts_total', { outcome: 'refused' }) ?? 0;
  const usbConnIoErr = getScalar(parsed, 'idis_usb_connect_attempts_total', { outcome: 'io_error' }) ?? 0;
  const usbDiscEof = getScalar(parsed, 'idis_usb_disconnects_total', { reason: 'eof' }) ?? 0;
  const usbDiscReadErr = getScalar(parsed, 'idis_usb_disconnects_total', { reason: 'read_error' }) ?? 0;
  const usbDiscWriteErr = getScalar(parsed, 'idis_usb_disconnects_total', { reason: 'write_error' }) ?? 0;
  const usbDiscPreauth = getScalar(parsed, 'idis_usb_disconnects_total', { reason: 'preauth_timeout' }) ?? 0;
  const usbDiscDetached = getScalar(parsed, 'idis_usb_disconnects_total', { reason: 'detached' }) ?? 0;
  const usbErrorTotal = usbConnIoErr + usbDiscReadErr + usbDiscWriteErr + usbDiscPreauth;
  return {
    usbEnabled,
    usbUsbmuxdUp,
    usbAttached,
    usbReconnects,
    usbAttachEvents,
    usbDetachEvents,
    usbConnOk,
    usbConnRefused,
    usbConnIoErr,
    usbDiscEof,
    usbDiscReadErr,
    usbDiscWriteErr,
    usbDiscPreauth,
    usbDiscDetached,
    usbErrorTotal,
  };
}

function extractFeatureMetrics(parsed: ParsedPrometheus) {
  const annotActive = getScalar(parsed, 'idis_annotations_active_strokes');
  const annotTotal = getScalar(parsed, 'idis_annotations_strokes_total');
  const annotRejected = getScalar(parsed, 'idis_annotations_rejected_total');
  const maskEnabled = getScalar(parsed, 'idis_window_mask_enabled');
  const maskGroupsActive = getScalar(parsed, 'idis_window_mask_groups_active');
  const maskTargets = getScalar(parsed, 'idis_window_mask_targets');
  const maskBlocked = getScalar(parsed, 'idis_window_mask_blocked_shares_total');
  const hkRegistered = getScalar(parsed, 'idis_global_hotkeys_registered');
  const hkFailed = getScalar(parsed, 'idis_global_hotkeys_failed');
  const hkTriggered = getScalar(parsed, 'idis_global_hotkeys_triggered_total');
  const gestStraight = getScalar(parsed, 'idis_edge_gestures_triggered_total', { kind: 'straight' });
  const gestBent = getScalar(parsed, 'idis_edge_gestures_triggered_total', { kind: 'bent' });
  const hasFeatureMetrics = [
    annotActive,
    annotTotal,
    maskGroupsActive,
    maskBlocked,
    hkRegistered,
    hkTriggered,
    gestStraight,
    gestBent,
  ].some((v) => v !== null);
  return {
    hasFeatureMetrics,
    annotActive: annotActive ?? 0,
    annotTotal: annotTotal ?? 0,
    annotRejected: annotRejected ?? 0,
    maskEnabled: (maskEnabled ?? 1) >= 1,
    maskGroupsActive: maskGroupsActive ?? 0,
    maskTargets: maskTargets ?? 0,
    maskBlocked: maskBlocked ?? 0,
    hkRegistered: hkRegistered ?? 0,
    hkFailed: hkFailed ?? 0,
    hkTriggered: hkTriggered ?? 0,
    gestStraight: gestStraight ?? 0,
    gestBent: gestBent ?? 0,
  };
}

function buildMetricsKpis(
  parsed: ParsedPrometheus,
  hostUptimeSecs: number,
  hostUsb: boolean | undefined,
  fallbackWifiEnabled: boolean,
  fallbackWebListening: boolean,
) {
  return {
    ...extractCoreMetrics(parsed, hostUptimeSecs, fallbackWifiEnabled, fallbackWebListening),
    ...extractStreamMetrics(parsed),
    ...extractAuthMetrics(parsed),
    ...extractFaultAndDiagMetrics(parsed),
    ...extractUsbMetrics(parsed, hostUsb),
    ...extractFeatureMetrics(parsed),
  };
}

type MetricsKpis = ReturnType<typeof buildMetricsKpis>;

function getUsbBadgeVariant(kpis: MetricsKpis): string {
  if (!kpis.usbEnabled) return '';
  if (!kpis.usbUsbmuxdUp) return 'warn';
  if (kpis.usbErrorTotal > 0 || kpis.usbDetachEvents >= 3) return 'warn';
  return 'ok';
}

interface SparkPoint {
  x: number;
  y: number;
  value: number;
}

interface SparklineProps {
  values: number[];
  timestamps?: number[];
  unit: string;
  label: string;
  formatValue?: (v: number) => string;
  color?: string;
  height?: number;
}

function computeSparklinePoints(values: number[], height: number): SparkPoint[] {
  if (values.length === 0) return [];
  if (values.length === 1) {
    return [{ x: 60, y: height / 2, value: values[0] }];
  }
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min > 1e-6 ? max - min : Math.max(1, max);
  return values.map((v, idx) => {
    const x = (idx / (values.length - 1)) * 120;
    const norm = max === min ? 0.5 : (v - min) / span;
    const y = height - 3 - norm * (height - 6);
    return { x, y, value: v };
  });
}

function getSparklineTipAlign(pctX: number): 'left' | 'center' | 'right' {
  if (pctX <= 28) return 'left';
  if (pctX >= 72) return 'right';
  return 'center';
}

function resolveSparklineIndex(clientX: number, rect: DOMRect, count: number): number | null {
  if (count <= 0 || rect.width <= 0) return null;
  if (count === 1) return 0;
  const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
  return Math.round(ratio * (count - 1));
}

function stepSparklineIndex(key: string, cur: number | null, count: number): number | null | undefined {
  if (count <= 0) return undefined;
  if (key === 'ArrowLeft') return Math.max(0, (cur ?? count - 1) - 1);
  if (key === 'ArrowRight') return Math.min(count - 1, (cur ?? 0) + 1);
  if (key === 'Escape') return null;
  return undefined;
}

function SparklineHoverOverlay({
  pt,
  height,
  color,
  label,
  formattedVal,
  timeText,
}: {
  pt: SparkPoint;
  height: number;
  color: string;
  label: string;
  formattedVal: string;
  timeText: string;
}) {
  const pctX = (pt.x / 120) * 100;
  const pctY = (pt.y / height) * 100;
  const tipAlign = getSparklineTipAlign(pctX);
  return (
    <>
      <span
        class="metrics-sparkline-dot"
        style={{
          left: `${pctX.toFixed(2)}%`,
          top: `${pctY.toFixed(2)}%`,
          background: color,
        }}
        aria-hidden="true"
      />
      <div
        class={`metrics-hover-tip align-${tipAlign}`}
        role="tooltip"
        style={tipAlign === 'center' ? { left: `${pctX.toFixed(2)}%` } : undefined}
      >
        <span class="metrics-hover-tip-main">{`${label}：${formattedVal}`}</span>
        {timeText && <span class="metrics-hover-tip-sub">{timeText}</span>}
      </div>
    </>
  );
}

function Sparkline({
  values,
  timestamps,
  unit,
  label,
  formatValue,
  color = '#2f81f7',
  height = 26,
}: SparklineProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const points = useMemo(() => computeSparklinePoints(values, height), [values, height]);

  const safeIdx = hoverIdx !== null && hoverIdx >= 0 && hoverIdx < points.length ? hoverIdx : null;
  const activePt = safeIdx !== null ? points[safeIdx] : null;
  const linePts = points.length >= 2 ? points.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ') : '';
  const areaPts = linePts ? `0,${height} ${linePts} 120,${height}` : '';

  const handlePointer = (e: JSX.TargetedMouseEvent<HTMLDivElement>) => {
    const idx = resolveSparklineIndex(e.clientX, e.currentTarget.getBoundingClientRect(), points.length);
    if (idx !== null) setHoverIdx(idx);
  };

  const handleKeyDown = (e: JSX.TargetedKeyboardEvent<HTMLDivElement>) => {
    const next = stepSparklineIndex(e.key, hoverIdx, points.length);
    if (next === undefined) return;
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') e.preventDefault();
    setHoverIdx(next);
  };

  const formattedVal = activePt
    ? (formatValue ? formatValue(activePt.value) : `${activePt.value.toFixed(1)} ${unit}`)
    : '';
  const activeTs = safeIdx !== null ? fmtTimeHms(timestamps?.[safeIdx]) : '';

  return (
    <div
      class="metrics-sparkline-wrap"
      tabIndex={points.length > 0 ? 0 : undefined}
      role="img"
      aria-label={`${label}趋势图`}
      onMouseEnter={handlePointer}
      onMouseMove={handlePointer}
      onMouseLeave={() => setHoverIdx(null)}
      onFocus={() => {
        if (points.length > 0) setHoverIdx(points.length - 1);
      }}
      onBlur={() => setHoverIdx(null)}
      onKeyDown={handleKeyDown}
    >
      <svg
        class="metrics-sparkline"
        style={{ height: `${height}px` }}
        viewBox={`0 0 120 ${height}`}
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        {points.length < 2 ? (
          <line
            x1="0"
            y1={height - 4}
            x2="120"
            y2={height - 4}
            stroke="rgba(139,148,158,0.28)"
            stroke-dasharray="3 3"
            stroke-width="1"
            vector-effect="non-scaling-stroke"
          />
        ) : (
          <>
            <polygon points={areaPts} fill={color} fill-opacity="0.14" />
            <polyline
              points={linePts}
              fill="none"
              stroke={color}
              stroke-width="1.6"
              stroke-linejoin="round"
              stroke-linecap="round"
              vector-effect="non-scaling-stroke"
            />
          </>
        )}
        {activePt && (
          <line
            x1={activePt.x.toFixed(1)}
            y1="1"
            x2={activePt.x.toFixed(1)}
            y2={height - 1}
            stroke={color}
            stroke-opacity="0.78"
            stroke-dasharray="2 2"
            stroke-width="1"
            vector-effect="non-scaling-stroke"
          />
        )}
      </svg>
      {activePt && (
        <SparklineHoverOverlay
          pt={activePt}
          height={height}
          color={color}
          label={label}
          formattedVal={formattedVal}
          timeText={activeTs}
        />
      )}
    </div>
  );
}

interface HistogramBarItem {
  label: string;
  count: number;
  ratio: number;
  heightPct: number;
  isTail: boolean;
  shareText: string;
  rangeText: string;
  titleText: string;
}

function buildHistogramBars(stats: HistogramStats, unit: string): HistogramBarItem[] {
  if (stats.count <= 0) return [];
  const raw: { label: string; count: number; ratio: number; fromPct: number; toPct: number }[] = [];
  let prevCum = 0;
  for (const b of stats.buckets) {
    raw.push({
      label: `≤${b.le}${unit}`,
      count: b.count,
      ratio: b.ratio,
      fromPct: (prevCum / stats.count) * 100,
      toPct: (b.cumulative / stats.count) * 100,
    });
    prevCum = b.cumulative;
  }
  if (stats.overflowCount > 0) {
    const lastLe = stats.buckets[stats.buckets.length - 1]?.le ?? '';
    raw.push({
      label: `>${lastLe}${unit}`,
      count: stats.overflowCount,
      ratio: stats.overflowCount / stats.count,
      fromPct: (prevCum / stats.count) * 100,
      toPct: 100,
    });
  }
  const maxRatio = Math.max(0.01, ...raw.map((b) => b.ratio));
  return raw.map((b, i) => {
    const heightPct = Math.max(b.count > 0 ? 14 : 4, Math.round((b.ratio / maxRatio) * 100));
    const isTail = i >= Math.max(1, raw.length - 2) && b.count > 0;
    const shareText = `${(b.ratio * 100).toFixed(1)}%`;
    const rangeText =
      b.count > 0
        ? `P${b.fromPct.toFixed(1)}–P${b.toPct.toFixed(1)} · 累计 P${b.toPct.toFixed(1)}`
        : `累计 P${b.toPct.toFixed(1)}`;
    const titleText = `${b.label}：${fmtInt(b.count)} 次（占比 ${shareText}）· ${rangeText}`;
    return {
      label: b.label,
      count: b.count,
      ratio: b.ratio,
      heightPct,
      isTail,
      shareText,
      rangeText,
      titleText,
    };
  });
}

function getHistogramTipAlign(index: number, total: number): 'left' | 'center' | 'right' {
  if (index >= Math.max(0, total - 2)) return 'right';
  if (index < 2) return 'left';
  return 'center';
}

function HistogramMiniBar({ stats, unit }: { stats: HistogramStats; unit: string }) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const bars = useMemo(() => buildHistogramBars(stats, unit), [stats, unit]);

  if (bars.length === 0) {
    return <span style={{ color: 'var(--muted)', fontSize: '11px' }}>暂无样本</span>;
  }

  const safeIdx = hoverIdx !== null && hoverIdx >= 0 && hoverIdx < bars.length ? hoverIdx : null;
  const activeBar = safeIdx !== null ? bars[safeIdx] : null;
  const tipAlign = safeIdx !== null ? getHistogramTipAlign(safeIdx, bars.length) : 'center';
  const tipLeftPct = safeIdx !== null ? (((safeIdx + 0.5) / bars.length) * 100).toFixed(2) : '50';

  return (
    <div
      class={`hist-mini-bars${activeBar ? ' has-hover' : ''}`}
      onMouseLeave={() => setHoverIdx(null)}
    >
      {bars.map((b, i) => (
        <span
          key={b.label}
          class={`hist-bar-slot${safeIdx === i ? ' active' : ''}`}
          tabIndex={0}
          role="button"
          data-bucket-label={b.label}
          aria-label={b.titleText}
          title={b.titleText}
          onMouseEnter={() => setHoverIdx(i)}
          onFocus={() => setHoverIdx(i)}
          onBlur={() => setHoverIdx((cur) => (cur === i ? null : cur))}
        >
          <span
            class={`hist-bar-col${b.isTail ? ' tail' : ''}${b.count === 0 ? ' empty' : ''}`}
            style={{ height: `${b.heightPct}%` }}
          />
        </span>
      ))}
      {activeBar && (
        <div
          class={`metrics-hover-tip align-${tipAlign}`}
          role="tooltip"
          style={tipAlign === 'center' ? { left: `${tipLeftPct}%` } : undefined}
        >
          <span class="metrics-hover-tip-main">
            {activeBar.label} · {fmtInt(activeBar.count)} 次 ({activeBar.shareText})
          </span>
          <span class="metrics-hover-tip-sub">{activeBar.rangeText}</span>
        </div>
      )}
    </div>
  );
}

function MetricsStatusStrip({ kpis }: { kpis: MetricsKpis }) {
  const usbBadgeCls = getUsbBadgeVariant(kpis);
  const usbLabel = !kpis.usbEnabled
    ? '已关闭'
    : !kpis.usbUsbmuxdUp
      ? 'usbmuxd 离线'
      : `在线 (${fmtInt(kpis.usbAttached)} 设备)`;
  const captureBadgeCls = kpis.captureErr ? 'err' : kpis.captureDegraded ? 'warn' : 'ok';
  const captureLabel = kpis.captureErr ? '异常' : kpis.captureDegraded ? '降级 (gdigrab)' : '正常';
  const fwBadgeCls = kpis.hostFirewallBlocked ? 'err' : kpis.hostFirewallUnverified ? 'warn' : 'ok';
  const fwLabel = kpis.hostFirewallBlocked
    ? '已拦截'
    : kpis.hostFirewallUnverified
      ? '待确认放行'
      : '正常';

  return (
    <>
      <div class="metrics-status-strip" id="metricsStatusStrip">
        <span id="metricsCaptureStatusBadge" class={`badge ${captureBadgeCls}`}>
          采集：{captureLabel}
        </span>
        <span id="metricsFirewallStatusBadge" class={`badge ${fwBadgeCls}`}>
          防火墙：{fwLabel}
        </span>
        <span id="metricsWifiStatusBadge" class={`badge ${kpis.wifiEnabled ? 'ok' : ''}`}>
          Wi-Fi：{kpis.wifiEnabled ? '监听中' : '未开启'}
        </span>
        <span id="metricsWebListenerBadge" class={`badge ${kpis.webViewerListening ? 'ok' : ''}`}>
          网页副屏：{kpis.webViewerListening ? '监听中' : '未开启'}
        </span>
        <span class={`badge ${kpis.hasCrash ? 'err' : 'ok'}`}>
          崩溃记录：{kpis.hasCrash ? '存在未处理崩溃' : '无'}
        </span>
        <span class={`badge ${kpis.hostLocked ? 'warn' : 'info'}`}>
          主机锁屏：{kpis.hostLocked ? '已锁屏' : '已解锁'}
        </span>
        <span class={`badge ${kpis.lowPower ? 'warn' : 'info'}`}>
          省电模式：{kpis.lowPower ? '开启' : '关闭'}
        </span>
        <span class={`badge ${kpis.totalBlockedIps > 0 ? 'err' : kpis.totalAuthInvalid > 0 ? 'warn' : 'ok'}`}>
          防爆破拦截：{kpis.totalBlockedIps > 0 ? `${kpis.totalBlockedIps} IP 限流中` : '正常'}
        </span>
        <span id="metricsUsbStatusBadge" class={`badge ${usbBadgeCls}`}>
          USB：{usbLabel}
        </span>
        <span class="badge info">已运行 {fmtUptime(kpis.uptime)}</span>
      </div>
      {kpis.hostFirewallBlocked && (
        <div class="msg err" id="metricsFirewallAlert" style={{ marginTop: '8px' }}>
          检测到本机防火墙拦截入站 TCP 连接，iPad Wi-Fi 与局域网网页副屏可能卡在「连接中」；请查看下方「一键诊断」获取对应平台的放行命令。
        </div>
      )}
    </>
  );
}

function MetricsKpiGrid({
  kpis,
  rates,
  rssSeries,
  rssTsSeries,
  tsSeries,
  ipadFpsSeries,
  webFpsSeries,
}: {
  kpis: MetricsKpis;
  rates: CounterRates | null;
  rssSeries: number[];
  rssTsSeries: number[];
  tsSeries: number[];
  ipadFpsSeries: number[];
  webFpsSeries: number[];
}) {
  const muxRateText =
    rates?.muxHitRatePct !== null && rates?.muxHitRatePct !== undefined
      ? `${rates.muxHitRatePct.toFixed(0)}%`
      : '-';

  return (
    <div class="metrics-kpi-grid" id="metricsKpiGrid">
      <div class="stat metrics-kpi" id="metricKpiRss">
        <div class="metrics-kpi-head">
          <span class="label">进程内存 (RSS)</span>
          <span class="metrics-kpi-sub">
            FD {kpis.openFds !== null ? fmtInt(kpis.openFds) : '-'}
            {kpis.threads !== null ? ` · ${fmtInt(kpis.threads)} 线程` : ''}
          </span>
        </div>
        <div class="metrics-kpi-val">{fmtBytesMiB(kpis.rssBytes)}</div>
        <Sparkline
          values={rssSeries}
          timestamps={rssTsSeries}
          unit="MiB"
          label="进程内存"
          formatValue={fmtRssMiB}
          color="#2f81f7"
        />
      </div>

      <div class="stat metrics-kpi" id="metricKpiSessions">
        <div class="metrics-kpi-head">
          <span class="label">活跃连接与虚拟屏</span>
          <span class="metrics-kpi-sub">P2P 回退 {kpis.p2pFallback}</span>
        </div>
        <div class="metrics-kpi-val">
          iPad {kpis.ipadUsb + kpis.ipadWifi} · 网页 {kpis.webViewers}
        </div>
        <div class="metrics-kpi-foot">
          USB {kpis.ipadUsb} / Wi-Fi {kpis.ipadWifi} · 虚拟屏 {kpis.virtualDisplays}
        </div>
      </div>

      <div class="stat metrics-kpi" id="metricKpiIpadStream">
        <div class="metrics-kpi-head">
          <span class="label">iPad 实时推流</span>
          <span class="metrics-kpi-sub">累计 {fmtInt(kpis.ipadSent)} 帧</span>
        </div>
        <div class="metrics-kpi-val">{fmtRate(rates?.ipadFpsRate ?? null)}</div>
        <Sparkline
          values={ipadFpsSeries}
          timestamps={tsSeries}
          unit="fps"
          label="iPad 推流"
          color="#3fb950"
        />
        <div class="metrics-kpi-foot">
          最低 {kpis.minFps.toFixed(1)} fps · RTT {kpis.maxRtt} ms · 丢帧 {fmtInt(kpis.ipadDropped)} · ABR T{kpis.maxAbrTier}
          {kpis.wifiStallRecoveries > 0 ? ` · Wi-Fi 自愈 ${fmtInt(kpis.wifiStallRecoveries)}` : ''}
        </div>
      </div>

      <div class="stat metrics-kpi" id="metricKpiWebStream">
        <div class="metrics-kpi-head">
          <span class="label">网页副屏实时推流</span>
          <span class="metrics-kpi-sub">累计 {fmtInt(kpis.webSent)} 帧</span>
        </div>
        <div class="metrics-kpi-val">{fmtRate(rates?.webFpsRate ?? null)}</div>
        <Sparkline
          values={webFpsSeries}
          timestamps={tsSeries}
          unit="fps"
          label="网页推流"
          color="#a371f7"
        />
        <div class="metrics-kpi-foot">
          fMP4 复用命中 {muxRateText}
          {' · '}IDR {fmtBytesKB(kpis.idrBytes.avg)} / P {fmtBytesKB(kpis.deltaBytes.avg)}
        </div>
      </div>
    </div>
  );
}

function MetricsHistogramPanel({ kpis }: { kpis: MetricsKpis }) {
  return (
    <div class="sub-panel" style={{ marginTop: '12px' }}>
      <div class="metrics-section-head">
        <strong>延迟与帧抖动分位分布</strong>
        <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
          在途帧峰值 {kpis.maxInFlight} · 仅展示当前进程累计分布
        </span>
      </div>
      <div class="table-wrap metrics-hist-table-wrap">
        <table id="metricsHistogramTable">
          <thead>
            <tr>
              <th>指标</th>
              <th>样本数</th>
              <th>均值</th>
              <th>P50</th>
              <th>P95</th>
              <th>P99</th>
              <th>桶分布</th>
            </tr>
          </thead>
          <tbody>
            {kpis.histograms.map((h) => (
              <tr key={h.id} data-metric-hist={h.id}>
                <td>{h.label}</td>
                <td>{fmtInt(h.stats.count)}</td>
                <td>{fmtMs(h.stats.avg)}</td>
                <td>{fmtMs(h.stats.p50)}</td>
                <td style={{ color: (h.stats.p95 ?? 0) > 120 ? 'var(--warn)' : undefined }}>
                  {fmtMs(h.stats.p95)}
                </td>
                <td style={{ color: (h.stats.p99 ?? 0) > 250 ? 'var(--danger)' : undefined }}>
                  {fmtMs(h.stats.p99)}
                </td>
                <td class="hist-cell">
                  <HistogramMiniBar stats={h.stats} unit={h.unit} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function MetricsSecurityAndFaultsSection({ kpis }: { kpis: MetricsKpis }) {
  return (
    <div class="metrics-two-col">
      <div class="sub-panel" style={{ marginTop: 0 }}>
        <div class="metrics-section-head">
          <strong>认证与防爆破监控</strong>
          <span class={`badge ${kpis.totalAuthRateLimited > 0 ? 'err' : kpis.totalAuthInvalid > 0 ? 'warn' : 'ok'}`}>
            错误 {fmtInt(kpis.totalAuthInvalid)} · 429 {fmtInt(kpis.totalAuthRateLimited)}
          </span>
        </div>
        {kpis.authRows.length === 0 ? (
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '8px' }}>
            当前进程暂无登录认证或限流记录。
          </div>
        ) : (
          <div class="table-wrap" style={{ marginTop: '8px' }}>
            <table id="metricsAuthTable" style={{ minWidth: '320px' }}>
              <thead>
                <tr>
                  <th>监听 IP</th>
                  <th>入口</th>
                  <th>成功</th>
                  <th>口令错</th>
                  <th>429</th>
                  <th>失效 Cookie</th>
                </tr>
              </thead>
              <tbody>
                {kpis.authRows.map((row) => (
                  <tr key={`${row.listenIp}-${row.scope}`}>
                    <td><code>{row.listenIp}</code></td>
                    <td>{row.scope === 'admin' ? '管理端' : '观看端'}</td>
                    <td>{fmtInt(row.success)}</td>
                    <td style={{ color: row.invalidToken > 0 ? 'var(--warn)' : undefined }}>
                      {fmtInt(row.invalidToken)}
                    </td>
                    <td style={{ color: row.rateLimited > 0 || row.blockedIps > 0 ? 'var(--danger)' : undefined }}>
                      {fmtInt(row.rateLimited)}
                      {row.blockedIps > 0 && ` (${row.blockedIps} IP)`}
                    </td>
                    <td>{fmtInt(row.invalidCookie)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div class="sub-panel" style={{ marginTop: 0 }}>
        <div class="metrics-section-head">
          <strong>异常、输入拦截与自检统计</strong>
          <span class={`badge ${kpis.browserFaultTotal > 0 || kpis.inputDecodeErr > 0 ? 'warn' : 'ok'}`}>
            浏览器故障 {fmtInt(kpis.browserFaultTotal)}
          </span>
        </div>
        <div class="metrics-fault-list" style={{ marginTop: '8px' }}>
          <div class="metrics-fault-row">
            <span>近期浏览器异常环</span>
            <strong>{fmtInt(kpis.browserFaultRecent)}</strong>
          </div>
          {kpis.browserFaultKinds.length > 0 && (
            <div class="row" style={{ gap: '4px', margin: '2px 0 4px' }}>
              {kpis.browserFaultKinds.map((fk) => (
                <span key={fk.kind} class="badge warn">
                  {fk.kind}: {fmtInt(fk.count)}
                </span>
              ))}
            </div>
          )}
          <div class="metrics-fault-row">
            <span>输入拦截（无权限 / 仅观看 / 解码错）</span>
            <strong>
              {fmtInt(kpis.inputDropNoPerm)} / {fmtInt(kpis.inputDropViewOnly)} / {fmtInt(kpis.inputDecodeErr)}
            </strong>
          </div>
          <div class="metrics-fault-row">
            <span>fMP4 复用缓存（命中 / 未命中）</span>
            <strong>{fmtInt(kpis.muxHits)} / {fmtInt(kpis.muxMisses)}</strong>
          </div>
          <div class="metrics-fault-row" id="metricsWifiStallRow">
            <span>Wi-Fi 卡顿自愈 / ABR 降档 / 发送超时</span>
            <strong style={{ color: kpis.wifiStallRecoveries > 0 || kpis.wifiSendTimeouts > 0 ? 'var(--warn)' : undefined }}>
              {fmtInt(kpis.wifiStallRecoveries)} / {fmtInt(kpis.abrDowngrades)} / {fmtInt(kpis.wifiSendTimeouts)}
            </strong>
          </div>
          <div class="metrics-fault-row">
            <span>自检执行 / 调优采纳 / 撤回</span>
            <strong>
              {fmtInt(kpis.diagRunsTotal)} / {fmtInt(kpis.diagAppliedTotal)} / {fmtInt(kpis.diagUndoneTotal)}
            </strong>
          </div>
        </div>
      </div>
    </div>
  );
}

function MetricsFeaturesPanel({ kpis }: { kpis: MetricsKpis }) {
  if (!kpis.hasFeatureMetrics) return null;
  return (
    <div class="sub-panel" id="metricsFeaturesPanel" style={{ marginTop: '12px' }}>
      <div class="metrics-section-head">
        <strong>交互功能自监控</strong>
        <span class={`badge ${kpis.hkFailed > 0 ? 'warn' : 'info'}`}>
          {kpis.maskEnabled ? '遮罩就绪' : '遮罩暂停'}
        </span>
      </div>
      <div class="metrics-fault-list" style={{ marginTop: '8px' }}>
        <div class="metrics-fault-row">
          <span>屏幕涂鸦笔迹 / 累计</span>
          <strong>
            {fmtInt(kpis.annotActive)} / {fmtInt(kpis.annotTotal)}
            {kpis.annotRejected > 0 ? `（拦截 ${fmtInt(kpis.annotRejected)}）` : ''}
          </strong>
        </div>
        <div class="metrics-fault-row">
          <span>窗口遮罩组 / 拦截</span>
          <strong>
            {fmtInt(kpis.maskGroupsActive)} 组（{fmtInt(kpis.maskTargets)} 目标） / {fmtInt(kpis.maskBlocked)}
          </strong>
        </div>
        <div class="metrics-fault-row">
          <span>全局快捷键已注册 / 触发</span>
          <strong style={{ color: kpis.hkFailed > 0 ? 'var(--warn)' : undefined }}>
            {fmtInt(kpis.hkRegistered)} / {fmtInt(kpis.hkTriggered)}
            {kpis.hkFailed > 0 ? `（失败 ${fmtInt(kpis.hkFailed)}）` : ''}
          </strong>
        </div>
        <div class="metrics-fault-row">
          <span>边缘直滑 / 折滑触发</span>
          <strong>
            {fmtInt(kpis.gestStraight)} / {fmtInt(kpis.gestBent)}
          </strong>
        </div>
      </div>
    </div>
  );
}

function MetricsUsbPanel({ kpis }: { kpis: MetricsKpis }) {
  const usbBadgeCls = getUsbBadgeVariant(kpis);
  const usbHeaderText = !kpis.usbEnabled
    ? 'USB 监听未启用 (--no-usb)'
    : !kpis.usbUsbmuxdUp
      ? `usbmuxd 离线 · 重连 ${fmtInt(kpis.usbReconnects)} 次`
      : `usbmuxd 在线 · 接入 ${fmtInt(kpis.usbAttached)} 台 · 异常 ${fmtInt(kpis.usbErrorTotal)}`;
  const hasDiscErr = kpis.usbDiscReadErr + kpis.usbDiscWriteErr + kpis.usbDiscPreauth > 0;

  return (
    <div class="sub-panel" id="metricsUsbPanel" style={{ marginTop: '12px' }}>
      <div class="metrics-section-head">
        <strong>USB 有线通道与 usbmuxd 监控</strong>
        <span class={`badge ${usbBadgeCls}`}>{usbHeaderText}</span>
      </div>
      <div class="metrics-fault-list" style={{ marginTop: '8px' }}>
        <div class="metrics-fault-row">
          <span>物理设备插拔（当前接入 / 累计接入 / 累计拔出）</span>
          <strong style={{ color: kpis.usbDetachEvents >= 3 ? 'var(--warn)' : undefined }}>
            {fmtInt(kpis.usbAttached)} / {fmtInt(kpis.usbAttachEvents)} / {fmtInt(kpis.usbDetachEvents)}
          </strong>
        </div>
        <div class="metrics-fault-row">
          <span>PeerTalk 2345 建连（成功 / 未开 App 拒连 / IO 错）</span>
          <strong style={{ color: kpis.usbConnIoErr > 0 ? 'var(--warn)' : undefined }}>
            {fmtInt(kpis.usbConnOk)} / {fmtInt(kpis.usbConnRefused)} / {fmtInt(kpis.usbConnIoErr)}
          </strong>
        </div>
        <div class="metrics-fault-row">
          <span>会话断开分布（EOF / 读错 / 写错 / 握手超时 / 拔出）</span>
          <strong style={{ color: hasDiscErr ? 'var(--warn)' : undefined }}>
            {fmtInt(kpis.usbDiscEof)} / {fmtInt(kpis.usbDiscReadErr)} / {fmtInt(kpis.usbDiscWriteErr)} / {fmtInt(kpis.usbDiscPreauth)} / {fmtInt(kpis.usbDiscDetached)}
          </strong>
        </div>
        <div class="metrics-fault-row">
          <span>usbmuxd 监听重连累计</span>
          <strong>{fmtInt(kpis.usbReconnects)}</strong>
        </div>
      </div>
    </div>
  );
}

function appendHistoryPoint(
  prev: HistoryPoint[],
  tsMs: number,
  parsed: ParsedPrometheus,
  nextRates: CounterRates,
): HistoryPoint[] {
  const rssBytes = getScalar(parsed, 'idis_process_resident_memory_bytes');
  const maxRtt = getScalar(parsed, 'idis_session_max_rtt_ms') ?? 0;
  const nextPt: HistoryPoint = {
    tsMs,
    rssMb: rssBytes !== null ? rssBytes / (1024 * 1024) : null,
    ipadFps: nextRates.ipadFpsRate ?? 0,
    webFps: nextRates.webFpsRate ?? 0,
    maxRttMs: maxRtt,
  };
  const merged = [...prev, nextPt];
  return merged.length > MAX_HISTORY_POINTS ? merged.slice(merged.length - MAX_HISTORY_POINTS) : merged;
}

async function fetchMetricsSnapshot(): Promise<{ ok: true; snapshot: ScrapeSnapshot } | { ok: false; error: string }> {
  try {
    const res = await fetch('/metrics', {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!res.ok) {
      return {
        ok: false,
        error: res.status === 401 ? '管理登录已过期，请刷新页面重新登录' : `拉取 /metrics 失败 (HTTP ${res.status})`,
      };
    }
    const rawText = await res.text();
    const parsed = parsePrometheusText(rawText);
    return { ok: true, snapshot: { tsMs: Date.now(), rawText, parsed } };
  } catch {
    return { ok: false, error: '无法连接 /metrics 接口，请检查主机服务是否在线' };
  }
}

function useMetricsPolling(
  active: boolean,
  pollMs: string,
  hasPrevSnap: () => boolean,
  scrapeMetrics: () => Promise<void>,
) {
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    let timer: number | null = null;
    const interval = Number(pollMs);
    const hasInterval = Number.isFinite(interval) && interval > 0;

    const scheduleNext = (delayMs: number) => {
      if (cancelled) return;
      timer = window.setTimeout(async () => {
        if (!cancelled && !document.hidden) {
          await scrapeMetrics();
        }
        if (!cancelled && hasInterval) {
          scheduleNext(interval);
        }
      }, delayMs);
    };

    const hadPrev = hasPrevSnap();
    void scrapeMetrics().then(() => {
      if (cancelled) return;
      // Compute initial FPS delta rates quickly (~1.2s) instead of leaving "采样中…" for 30s/60s.
      if (!hadPrev) {
        scheduleNext(1200);
      } else if (hasInterval) {
        scheduleNext(interval);
      }
    });

    const onVis = () => {
      if (!document.hidden && !cancelled) void scrapeMetrics();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [active, pollMs, hasPrevSnap, scrapeMetrics]);
}

function MetricsCardHeaderTitle({
  errMsg,
  paused,
  snapshot,
}: {
  errMsg: string;
  paused: boolean;
  snapshot: ScrapeSnapshot | null;
}) {
  const updatedLabel = snapshot
    ? new Date(snapshot.tsMs).toLocaleTimeString('zh-CN', { hour12: false })
    : '等待采样';
  const badgeClass = errMsg ? 'err' : paused ? 'warn' : snapshot ? 'ok' : 'info';
  const badgeText = errMsg ? '采集失败' : paused ? '已暂停' : snapshot ? `已更新 · ${updatedLabel}` : '采样中';

  return (
    <>
      <span>系统概览</span>
      <span id="metricsLiveBadge" class={`badge ${badgeClass}`}>
        {badgeText}
      </span>
      {snapshot && (
        <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
          {snapshot.parsed.familyCount} 组指标 / {snapshot.parsed.sampleCount} 序列
        </span>
      )}
    </>
  );
}

function RawMetricsDrawer({ rawText, onCopy }: { rawText: string; onCopy: () => void }) {
  return (
    <details class="adv-section" id="rawMetricsDrawer" style={{ marginTop: '12px' }}>
      <summary>
        <span>查看原始 Prometheus 指标文本（<code>GET /metrics</code>）</span>
        <button
          type="button"
          style={{ padding: '3px 9px', fontSize: '12px' }}
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            onCopy();
          }}
        >
          复制原始文本
        </button>
      </summary>
      <pre class="log-box" id="rawMetricsPre" style={{ margin: 0 }}>{rawText}</pre>
    </details>
  );
}

export function MetricsDashboardCard({ state, active }: MetricsDashboardCardProps) {
  const showToast = useToast();
  const [pollMs, setPollMs] = useState<string>('30000');
  const [snapshot, setSnapshot] = useState<ScrapeSnapshot | null>(null);
  const [rates, setRates] = useState<CounterRates | null>(null);
  const [history, setHistory] = useState<HistoryPoint[]>([]);
  const [loading, setLoading] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const prevSnapRef = useRef<ScrapeSnapshot | null>(null);
  const busyRef = useRef(false);

  const hasPrevSnap = useCallback(() => prevSnapRef.current !== null, []);

  const scrapeMetrics = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setLoading(true);
    try {
      const result = await fetchMetricsSnapshot();
      if (!result.ok) {
        setErrMsg(result.error);
        return;
      }
      const curr = result.snapshot;
      const nextRates = computeCounterRates(prevSnapRef.current, curr);
      prevSnapRef.current = curr;

      setErrMsg('');
      setSnapshot(curr);
      setRates(nextRates);
      setHistory((prev) => appendHistoryPoint(prev, curr.tsMs, curr.parsed, nextRates));
    } finally {
      busyRef.current = false;
      setLoading(false);
    }
  }, []);

  useMetricsPolling(active, pollMs, hasPrevSnap, scrapeMetrics);

  const parsed = snapshot?.parsed ?? null;

  const kpis = useMemo(
    () =>
      parsed
        ? buildMetricsKpis(
            parsed,
            state.host.uptime_secs,
            state.host.usb,
            Boolean(state.connection.wifi_enabled),
            Boolean(state.connection.web_viewer_listening),
          )
        : null,
    [
      parsed,
      state.host.uptime_secs,
      state.host.usb,
      state.connection.wifi_enabled,
      state.connection.web_viewer_listening,
    ],
  );

  const rssPoints = useMemo(
    () => history.filter((p): p is HistoryPoint & { rssMb: number } => p.rssMb !== null),
    [history],
  );
  const rssSeries = useMemo(() => rssPoints.map((p) => p.rssMb), [rssPoints]);
  const rssTsSeries = useMemo(() => rssPoints.map((p) => p.tsMs), [rssPoints]);
  const tsSeries = useMemo(() => history.map((p) => p.tsMs), [history]);
  const ipadFpsSeries = useMemo(() => history.map((p) => p.ipadFps), [history]);
  const webFpsSeries = useMemo(() => history.map((p) => p.webFps), [history]);

  const paused = pollMs === '0';
  const rawText = snapshot?.rawText || '';

  return (
    <CollapsibleCard
      id="metricsDashboardCard"
      title={<MetricsCardHeaderTitle errMsg={errMsg} paused={paused} snapshot={snapshot} />}
      actions={
        <>
          <SkuChips
            id="metricsPollChips"
            options={POLL_OPTIONS}
            selected={pollMs}
            onSelect={(v) => setPollMs(v)}
          />
          <button
            type="button"
            id="btnRefreshMetrics"
            class="primary"
            style={{ padding: '5px 10px', fontSize: '12px' }}
            disabled={loading}
            onClick={() => void scrapeMetrics()}
          >
            {loading ? '采样中…' : '立即刷新'}
          </button>
        </>
      }
    >

      {errMsg && <div class="msg err" id="metricsErrMsg">{errMsg}</div>}

      {!kpis ? (
        <div style={{ color: 'var(--muted)', fontSize: '13px', padding: '12px 0' }}>
          正在从 <code>/metrics</code> 实时解析 Prometheus 运行指标…
        </div>
      ) : (
        <>
          {/* Health & Runtime Status Strip */}
          <MetricsStatusStrip kpis={kpis} />

          {/* Primary KPI Grid */}
          <MetricsKpiGrid
            kpis={kpis}
            rates={rates}
            rssSeries={rssSeries}
            rssTsSeries={rssTsSeries}
            tsSeries={tsSeries}
            ipadFpsSeries={ipadFpsSeries}
            webFpsSeries={webFpsSeries}
          />

          {/* Latency & Frame-Interval Histograms Table */}
          <MetricsHistogramPanel kpis={kpis} />

          {/* Security / Brute-Force & Fault Counters */}
          <MetricsSecurityAndFaultsSection kpis={kpis} />

          {/* Feature Self-Monitoring Counters */}
          <MetricsFeaturesPanel kpis={kpis} />

          {/* USB / usbmuxd Wired Channel Telemetry */}
          <MetricsUsbPanel kpis={kpis} />

          {/* Collapsible Raw Prometheus Text */}
          <RawMetricsDrawer
            rawText={rawText}
            onCopy={() => copyText(rawText, () => showToast('已复制原始 /metrics 指标文本', 'ok'))}
          />
        </>
      )}
    </CollapsibleCard>
  );
}
