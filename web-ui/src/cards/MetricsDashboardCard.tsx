import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type { AdminState } from '../types';
import { copyText, fmtUptime } from '../utils/format';
import { SystemLifecyclePanel } from './HostStatusCard';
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
  onRefresh: () => Promise<void>;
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

const POLL_OPTIONS = [
  { value: '2000', label: '2s 实时' },
  { value: '5000', label: '5s 均衡' },
  { value: '10000', label: '10s 省电' },
  { value: '0', label: '暂停刷新' },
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

function Sparkline({
  values,
  color = '#2f81f7',
  height = 26,
}: {
  values: number[];
  color?: string;
  height?: number;
}) {
  if (values.length < 2) {
    return (
      <svg class="metrics-sparkline" viewBox={`0 0 120 ${height}`} preserveAspectRatio="none" aria-hidden="true">
        <line x1="0" y1={height - 4} x2="120" y2={height - 4} stroke="rgba(139,148,158,0.28)" stroke-dasharray="3 3" stroke-width="1" />
      </svg>
    );
  }
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min > 1e-6 ? max - min : Math.max(1, max);
  const pts = values.map((v, idx) => {
    const x = (idx / Math.max(1, values.length - 1)) * 120;
    const norm = max === min ? 0.5 : (v - min) / span;
    const y = height - 3 - norm * (height - 6);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const areaPts = `0,${height} ${pts.join(' ')} 120,${height}`;
  return (
    <svg class="metrics-sparkline" viewBox={`0 0 120 ${height}`} preserveAspectRatio="none" aria-hidden="true">
      <polygon points={areaPts} fill={color} fill-opacity="0.14" />
      <polyline points={pts.join(' ')} fill="none" stroke={color} stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" />
    </svg>
  );
}

function HistogramMiniBar({ stats, unit }: { stats: HistogramStats; unit: string }) {
  if (stats.count <= 0) {
    return <span style={{ color: 'var(--muted)', fontSize: '11px' }}>暂无样本</span>;
  }
  const bars = [
    ...stats.buckets.map((b) => ({
      label: `≤${b.le}${unit}`,
      count: b.count,
      ratio: b.ratio,
    })),
    ...(stats.overflowCount > 0
      ? [{ label: `>${stats.buckets[stats.buckets.length - 1]?.le ?? ''}${unit}`, count: stats.overflowCount, ratio: stats.overflowCount / stats.count }]
      : []),
  ];
  const maxRatio = Math.max(0.01, ...bars.map((b) => b.ratio));
  return (
    <div class="hist-mini-bars" title={bars.filter((b) => b.count > 0).map((b) => `${b.label}: ${b.count}`).join(' | ')}>
      {bars.map((b, i) => {
        const pct = Math.max(b.count > 0 ? 12 : 3, Math.round((b.ratio / maxRatio) * 100));
        const isTail = i >= Math.max(1, bars.length - 2) && b.count > 0;
        return (
          <span
            key={b.label}
            class={`hist-bar-col${isTail ? ' tail' : ''}${b.count === 0 ? ' empty' : ''}`}
            style={{ height: `${pct}%` }}
            title={`${b.label}: ${b.count} (${(b.ratio * 100).toFixed(1)}%)`}
          />
        );
      })}
    </div>
  );
}

export function MetricsDashboardCard({ state, active, onRefresh }: MetricsDashboardCardProps) {
  const showToast = useToast();
  const [pollMs, setPollMs] = useState<string>('2000');
  const [snapshot, setSnapshot] = useState<ScrapeSnapshot | null>(null);
  const [rates, setRates] = useState<CounterRates | null>(null);
  const [history, setHistory] = useState<HistoryPoint[]>([]);
  const [loading, setLoading] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const prevSnapRef = useRef<ScrapeSnapshot | null>(null);
  const busyRef = useRef(false);

  const scrapeMetrics = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setLoading(true);
    try {
      const res = await fetch('/metrics', {
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!res.ok) {
        setErrMsg(res.status === 401 ? '管理登录已过期，请刷新页面重新登录' : `拉取 /metrics 失败 (HTTP ${res.status})`);
        return;
      }
      const rawText = await res.text();
      const parsed = parsePrometheusText(rawText);
      const tsMs = Date.now();
      const curr: ScrapeSnapshot = { tsMs, rawText, parsed };
      const nextRates = computeCounterRates(prevSnapRef.current, curr);
      prevSnapRef.current = curr;

      const rssBytes = getScalar(parsed, 'idis_process_resident_memory_bytes');
      const maxRtt = getScalar(parsed, 'idis_session_max_rtt_ms') ?? 0;

      setErrMsg('');
      setSnapshot(curr);
      setRates(nextRates);
      setHistory((prev) => {
        const nextPt: HistoryPoint = {
          tsMs,
          rssMb: rssBytes !== null ? rssBytes / (1024 * 1024) : null,
          ipadFps: nextRates.ipadFpsRate ?? 0,
          webFps: nextRates.webFpsRate ?? 0,
          maxRttMs: maxRtt,
        };
        const merged = [...prev, nextPt];
        return merged.length > MAX_HISTORY_POINTS ? merged.slice(merged.length - MAX_HISTORY_POINTS) : merged;
      });
    } catch {
      setErrMsg('无法连接 /metrics 接口，请检查主机服务是否在线');
    } finally {
      busyRef.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!active) return;
    void scrapeMetrics();
    const interval = Number(pollMs);
    if (!Number.isFinite(interval) || interval <= 0) return;

    let cancelled = false;
    let timer: number | null = null;
    const schedule = () => {
      if (cancelled) return;
      timer = window.setTimeout(async () => {
        if (!cancelled && !document.hidden) {
          await scrapeMetrics();
        }
        schedule();
      }, interval);
    };
    schedule();
    const onVis = () => {
      if (!document.hidden && !cancelled) void scrapeMetrics();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [active, pollMs, scrapeMetrics]);

  const parsed = snapshot?.parsed ?? null;

  const kpis = useMemo(() => {
    if (!parsed) return null;
    const uptime = getScalar(parsed, 'idis_uptime_seconds') ?? state.host.uptime_secs;
    const rssBytes = getScalar(parsed, 'idis_process_resident_memory_bytes');
    const openFds = getScalar(parsed, 'idis_process_open_fds');
    const threads = getScalar(parsed, 'idis_process_threads');
    const ipadUsb = getScalar(parsed, 'idis_ipad_sessions', { transport: 'usb' }) ?? 0;
    const ipadWifi = getScalar(parsed, 'idis_ipad_sessions', { transport: 'wifi' }) ?? 0;
    const webViewers = getScalar(parsed, 'idis_web_viewers') ?? 0;
    const virtualDisplays = getScalar(parsed, 'idis_virtual_displays') ?? 0;
    const p2pFallback = getScalar(parsed, 'idis_p2p_fallback_viewers') ?? 0;

    const hostLocked = (getScalar(parsed, 'idis_host_locked') ?? 0) >= 1;
    const lowPower = (getScalar(parsed, 'idis_low_power_enabled') ?? 0) >= 1;
    const captureErr = (getScalar(parsed, 'idis_capture_error_active') ?? 0) >= 1;
    const hasCrash = (getScalar(parsed, 'idis_has_crash_record') ?? 0) >= 1;

    const ipadSent = getScalar(parsed, 'idis_frames_sent_total', { channel: 'ipad' }) ?? 0;
    const webSent = getScalar(parsed, 'idis_frames_sent_total', { channel: 'web' }) ?? 0;
    const ipadDropped = getScalar(parsed, 'idis_frames_dropped_total', { channel: 'ipad' }) ?? 0;
    const minFps = getScalar(parsed, 'idis_session_min_actual_fps') ?? 0;
    const maxRtt = getScalar(parsed, 'idis_session_max_rtt_ms') ?? 0;
    const maxInFlight = getScalar(parsed, 'idis_session_max_in_flight') ?? 0;
    const maxAbrTier = getScalar(parsed, 'idis_session_max_abr_tier') ?? 0;

    const muxHits = getScalar(parsed, 'idis_mux_cache_hits_total') ?? 0;
    const muxMisses = getScalar(parsed, 'idis_mux_cache_misses_total') ?? 0;

    const idrBytes = computeHistogramStats(parsed, 'idis_frame_bytes', { kind: 'idr' });
    const deltaBytes = computeHistogramStats(parsed, 'idis_frame_bytes', { kind: 'delta' });

    const histograms = [
      { id: 'ack_rtt', label: 'iPad ACK 往返延迟', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_ack_rtt_ms') },
      { id: 'int_ipad', label: 'iPad 帧间隔抖动', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_interval_ms', { channel: 'ipad' }) },
      { id: 'int_web', label: '网页副屏帧间隔', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_interval_ms', { channel: 'web' }) },
      { id: 'wr_ipad', label: 'iPad 发送写入耗时', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_write_duration_ms', { channel: 'ipad' }) },
      { id: 'wr_web', label: '网页发送写入耗时', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_frame_write_duration_ms', { channel: 'web' }) },
      { id: 'runloop', label: '主线程 RunLoop 耗时', unit: 'ms', stats: computeHistogramStats(parsed, 'idis_main_runloop_tick_ms') },
    ];

    // Group authentication & brute-force defense counters by (listen_ip, scope)
    const authMap = new Map<string, {
      listenIp: string;
      scope: string;
      success: number;
      invalidToken: number;
      rateLimited: number;
      invalidCookie: number;
      blockedIps: number;
    }>();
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
    const totalAuthInvalid = authRows.reduce((acc, r) => acc + r.invalidToken, 0);
    const totalAuthRateLimited = authRows.reduce((acc, r) => acc + r.rateLimited, 0);
    const totalBlockedIps = authRows.reduce((acc, r) => acc + r.blockedIps, 0);

    const browserFaultRecent = getScalar(parsed, 'idis_browser_fault_events_recent') ?? 0;
    const browserFaultKinds = getSamples(parsed, 'idis_browser_faults_total')
      .filter((s) => s.value > 0)
      .map((s) => ({ kind: s.labels.kind || 'other', count: s.value }))
      .sort((a, b) => b.count - a.count);
    const browserFaultTotal = browserFaultKinds.reduce((acc, x) => acc + x.count, 0);

    const inputDropNoPerm = getScalar(parsed, 'idis_input_dropped_total', { reason: 'no_permission' }) ?? 0;
    const inputDropViewOnly = getScalar(parsed, 'idis_input_dropped_total', { reason: 'view_only' }) ?? 0;
    const inputDecodeErr = getScalar(parsed, 'idis_input_decode_errors_total') ?? 0;

    const diagRunsTotal = sumMetric(parsed, 'idis_diagnostics_runs_total');
    const diagAppliedTotal = sumMetric(parsed, 'idis_diagnostics_tuning_actions_total', { action: 'apply' });
    const diagUndoneTotal = sumMetric(parsed, 'idis_diagnostics_tuning_actions_total', { action: 'undo' });

    const usbEnabled = (getScalar(parsed, 'idis_usb_enabled') ?? (state.host.usb !== false ? 1 : 0)) >= 1;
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

    const odEnabled = (getScalar(parsed, 'idis_opendisplay_enabled') ?? (state.opendisplay?.enabled ? 1 : 0)) >= 1;
    const odDiscovered = getScalar(parsed, 'idis_opendisplay_discovered_devices') ?? 0;
    const odWifiSessions = getScalar(parsed, 'idis_opendisplay_active_sessions', { transport: 'wifi' }) ?? 0;
    const odUsbSessions = getScalar(parsed, 'idis_opendisplay_active_sessions', { transport: 'usb' }) ?? 0;
    const odActiveTotal = odWifiSessions + odUsbSessions;
    const odDialOk = getScalar(parsed, 'idis_opendisplay_dial_attempts_total', { outcome: 'ok' }) ?? 0;
    const odDialRefused = getScalar(parsed, 'idis_opendisplay_dial_attempts_total', { outcome: 'refused' }) ?? 0;
    const odDialTimeout = getScalar(parsed, 'idis_opendisplay_dial_attempts_total', { outcome: 'timeout' }) ?? 0;
    const odDialIoErr = getScalar(parsed, 'idis_opendisplay_dial_attempts_total', { outcome: 'io_error' }) ?? 0;
    const odDialFailures = odDialRefused + odDialTimeout + odDialIoErr;
    const odFramesH264 = getScalar(parsed, 'idis_opendisplay_frames_sent_total', { codec: 'h264' }) ?? 0;
    const odFramesHevc = getScalar(parsed, 'idis_opendisplay_frames_sent_total', { codec: 'hevc' }) ?? 0;
    const odKeyframes = getScalar(parsed, 'idis_opendisplay_keyframes_sent_total') ?? 0;
    const odHevcFallbacks = getScalar(parsed, 'idis_opendisplay_hevc_fallbacks_total') ?? 0;
    const odUdpProbing = getScalar(parsed, 'idis_opendisplay_udp_cursor_packets_total', { state: 'probing' }) ?? 0;
    const odUdpConfirmed = getScalar(parsed, 'idis_opendisplay_udp_cursor_packets_total', { state: 'confirmed' }) ?? 0;
    const odUdpFallbacks = getScalar(parsed, 'idis_opendisplay_udp_cursor_fallbacks_total') ?? 0;
    const odPencilEvents = getScalar(parsed, 'idis_opendisplay_pencil_events_total') ?? 0;
    const odDiscSilence = getScalar(parsed, 'idis_opendisplay_disconnects_total', { reason: 'silence_timeout' }) ?? 0;
    const odDiscProto = getScalar(parsed, 'idis_opendisplay_disconnects_total', { reason: 'protocol_error' }) ?? 0;
    const odDiscIo = getScalar(parsed, 'idis_opendisplay_disconnects_total', { reason: 'io_error' }) ?? 0;
    const odDiscClean =
      (getScalar(parsed, 'idis_opendisplay_disconnects_total', { reason: 'closing' }) ?? 0) +
      (getScalar(parsed, 'idis_opendisplay_disconnects_total', { reason: 'sleeping' }) ?? 0) +
      (getScalar(parsed, 'idis_opendisplay_disconnects_total', { reason: 'user' }) ?? 0);
    const odErrorTotal = odDialFailures + odDiscSilence + odDiscProto + odDiscIo;

    return {
      uptime,
      rssBytes,
      openFds,
      threads,
      ipadUsb,
      ipadWifi,
      webViewers,
      virtualDisplays,
      p2pFallback,
      hostLocked,
      lowPower,
      captureErr,
      hasCrash,
      ipadSent,
      webSent,
      ipadDropped,
      minFps,
      maxRtt,
      maxInFlight,
      maxAbrTier,
      muxHits,
      muxMisses,
      idrBytes,
      deltaBytes,
      histograms,
      authRows,
      totalAuthInvalid,
      totalAuthRateLimited,
      totalBlockedIps,
      browserFaultRecent,
      browserFaultKinds,
      browserFaultTotal,
      inputDropNoPerm,
      inputDropViewOnly,
      inputDecodeErr,
      diagRunsTotal,
      diagAppliedTotal,
      diagUndoneTotal,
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
      odEnabled,
      odDiscovered,
      odWifiSessions,
      odUsbSessions,
      odActiveTotal,
      odDialOk,
      odDialRefused,
      odDialTimeout,
      odDialIoErr,
      odDialFailures,
      odFramesH264,
      odFramesHevc,
      odKeyframes,
      odHevcFallbacks,
      odUdpProbing,
      odUdpConfirmed,
      odUdpFallbacks,
      odPencilEvents,
      odDiscSilence,
      odDiscProto,
      odDiscIo,
      odDiscClean,
      odErrorTotal,
    };
  }, [parsed, state.host.uptime_secs, state.host.usb, state.opendisplay?.enabled]);

  const rssSeries = useMemo(
    () => history.map((p) => p.rssMb).filter((v): v is number => v !== null),
    [history],
  );
  const ipadFpsSeries = useMemo(() => history.map((p) => p.ipadFps), [history]);
  const webFpsSeries = useMemo(() => history.map((p) => p.webFps), [history]);

  const updatedLabel = snapshot
    ? new Date(snapshot.tsMs).toLocaleTimeString('zh-CN', { hour12: false })
    : '等待采样';
  const paused = pollMs === '0';

  return (
    <div class="card" id="metricsDashboardCard">
      <h2>
        <span class="row" style={{ gap: '8px' }}>
          <span>系统概览与实时仪表盘</span>
          <span
            id="metricsLiveBadge"
            class={`badge ${errMsg ? 'err' : paused ? 'warn' : snapshot ? 'ok' : 'info'}`}
          >
            {errMsg ? '采集失败' : paused ? '已暂停' : snapshot ? `实时 · ${updatedLabel}` : '采样中'}
          </span>
          {snapshot && (
            <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
              {snapshot.parsed.familyCount} 组指标 / {snapshot.parsed.sampleCount} 序列
            </span>
          )}
        </span>
        <span class="row" style={{ gap: '6px' }}>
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
        </span>
      </h2>

      {/* Integrated Host Identity, Version Upgrade & Daemon Service Controls */}
      <SystemLifecyclePanel state={state} onRefresh={onRefresh} />

      {errMsg && <div class="msg err" id="metricsErrMsg">{errMsg}</div>}

      {!kpis ? (
        <div style={{ color: 'var(--muted)', fontSize: '13px', padding: '12px 0' }}>
          正在从 <code>/metrics</code> 实时解析 Prometheus 运行指标…
        </div>
      ) : (
        <>
          {/* Health & Runtime Status Strip */}
          <div class="metrics-status-strip" id="metricsStatusStrip">
            <span class={`badge ${kpis.captureErr ? 'err' : 'ok'}`}>
              采集：{kpis.captureErr ? '异常' : '正常'}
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
            <span
              id="metricsUsbStatusBadge"
              class={`badge ${
                !kpis.usbEnabled
                  ? ''
                  : !kpis.usbUsbmuxdUp
                    ? 'warn'
                    : kpis.usbErrorTotal > 0 || kpis.usbDetachEvents >= 3
                      ? 'warn'
                      : 'ok'
              }`}
            >
              USB：{!kpis.usbEnabled
                ? '已关闭'
                : !kpis.usbUsbmuxdUp
                  ? 'usbmuxd 离线'
                  : `在线 (${fmtInt(kpis.usbAttached)} 设备)`}
            </span>
            <span
              id="metricsOpenDisplayStatusBadge"
              class={`badge ${
                !kpis.odEnabled
                  ? ''
                  : kpis.odErrorTotal > 0
                    ? 'warn'
                    : kpis.odActiveTotal > 0
                      ? 'ok'
                      : 'info'
              }`}
            >
              OpenDisplay：{!kpis.odEnabled
                ? '未启用'
                : kpis.odActiveTotal > 0
                  ? `活跃 ${fmtInt(kpis.odActiveTotal)}`
                  : `发现 ${fmtInt(kpis.odDiscovered)}`}
            </span>
            <span class="badge info">已运行 {fmtUptime(kpis.uptime)}</span>
          </div>

          {/* Primary KPI Grid */}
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
              <Sparkline values={rssSeries} color="#2f81f7" />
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
              <Sparkline values={ipadFpsSeries} color="#3fb950" />
              <div class="metrics-kpi-foot">
                最低 {kpis.minFps.toFixed(1)} fps · RTT {kpis.maxRtt} ms · 丢帧 {fmtInt(kpis.ipadDropped)} · ABR T{kpis.maxAbrTier}
              </div>
            </div>

            <div class="stat metrics-kpi" id="metricKpiWebStream">
              <div class="metrics-kpi-head">
                <span class="label">网页副屏实时推流</span>
                <span class="metrics-kpi-sub">累计 {fmtInt(kpis.webSent)} 帧</span>
              </div>
              <div class="metrics-kpi-val">{fmtRate(rates?.webFpsRate ?? null)}</div>
              <Sparkline values={webFpsSeries} color="#a371f7" />
              <div class="metrics-kpi-foot">
                fMP4 复用命中 {rates?.muxHitRatePct !== null && rates?.muxHitRatePct !== undefined ? `${rates.muxHitRatePct.toFixed(0)}%` : '-'}
                {' · '}IDR {fmtBytesKB(kpis.idrBytes.avg)} / P {fmtBytesKB(kpis.deltaBytes.avg)}
              </div>
            </div>
          </div>

          {/* Latency & Frame-Interval Histograms Table */}
          <div class="sub-panel" style={{ marginTop: '12px' }}>
            <div class="metrics-section-head">
              <strong>延迟与帧抖动分位分布（实时直方图解析）</strong>
              <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
                在途帧峰值 {kpis.maxInFlight} · 仅展示当前进程累计分布
              </span>
            </div>
            <div class="table-wrap" style={{ marginTop: '8px' }}>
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
                      <td>
                        <HistogramMiniBar stats={h.stats} unit={h.unit} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Security / Brute-Force & Fault Counters */}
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
                <div class="metrics-fault-row">
                  <span>自检执行 / 调优采纳 / 撤回</span>
                  <strong>
                    {fmtInt(kpis.diagRunsTotal)} / {fmtInt(kpis.diagAppliedTotal)} / {fmtInt(kpis.diagUndoneTotal)}
                  </strong>
                </div>
              </div>
            </div>
          </div>

          {/* USB / usbmuxd Wired Channel Telemetry */}
          <div class="sub-panel" id="metricsUsbPanel" style={{ marginTop: '12px' }}>
            <div class="metrics-section-head">
              <strong>USB 有线通道与 usbmuxd 监控</strong>
              <span
                class={`badge ${
                  !kpis.usbEnabled
                    ? ''
                    : !kpis.usbUsbmuxdUp
                      ? 'warn'
                      : kpis.usbErrorTotal > 0 || kpis.usbDetachEvents >= 3
                        ? 'warn'
                        : 'ok'
                }`}
              >
                {!kpis.usbEnabled
                  ? 'USB 监听未启用 (--no-usb)'
                  : !kpis.usbUsbmuxdUp
                    ? `usbmuxd 离线 · 重连 ${fmtInt(kpis.usbReconnects)} 次`
                    : `usbmuxd 在线 · 接入 ${fmtInt(kpis.usbAttached)} 台 · 异常 ${fmtInt(kpis.usbErrorTotal)}`}
              </span>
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
                <strong style={{ color: kpis.usbDiscReadErr + kpis.usbDiscWriteErr + kpis.usbDiscPreauth > 0 ? 'var(--warn)' : undefined }}>
                  {fmtInt(kpis.usbDiscEof)} / {fmtInt(kpis.usbDiscReadErr)} / {fmtInt(kpis.usbDiscWriteErr)} / {fmtInt(kpis.usbDiscPreauth)} / {fmtInt(kpis.usbDiscDetached)}
                </strong>
              </div>
              <div class="metrics-fault-row">
                <span>usbmuxd 监听重连累计</span>
                <strong>{fmtInt(kpis.usbReconnects)}</strong>
              </div>
            </div>
          </div>

          {/* OpenDisplay (pv 3) Transport, Codec & UDP Cursor Telemetry */}
          <div class="sub-panel" id="metricsOpenDisplayPanel" style={{ marginTop: '12px' }}>
            <div class="metrics-section-head">
              <strong>OpenDisplay (pv 3) 协议、编解码与 UDP 光标监控</strong>
              <span
                class={`badge ${
                  !kpis.odEnabled
                    ? ''
                    : kpis.odErrorTotal > 0
                      ? 'warn'
                      : kpis.odActiveTotal > 0
                        ? 'ok'
                        : 'info'
                }`}
              >
                {!kpis.odEnabled
                  ? '兼容模式未启用'
                  : `活跃 ${fmtInt(kpis.odActiveTotal)}（Wi-Fi ${fmtInt(kpis.odWifiSessions)} / USB ${fmtInt(kpis.odUsbSessions)}）· 发现 ${fmtInt(kpis.odDiscovered)}`}
              </span>
            </div>
            <div class="metrics-fault-list" style={{ marginTop: '8px' }}>
              <div class="metrics-fault-row">
                <span>主动拨号统计（成功 / 拒连 / 超时 / IO 错）</span>
                <strong style={{ color: kpis.odDialFailures > 0 ? 'var(--warn)' : undefined }}>
                  {fmtInt(kpis.odDialOk)} / {fmtInt(kpis.odDialRefused)} / {fmtInt(kpis.odDialTimeout)} / {fmtInt(kpis.odDialIoErr)}
                </strong>
              </div>
              <div class="metrics-fault-row">
                <span>推流编码统计（H.264 / HEVC / 关键帧 / HEVC 回退）</span>
                <strong>
                  {fmtInt(kpis.odFramesH264)} / {fmtInt(kpis.odFramesHevc)} / {fmtInt(kpis.odKeyframes)} / {fmtInt(kpis.odHevcFallbacks)}
                </strong>
              </div>
              <div class="metrics-fault-row">
                <span>UDP 9001 光标旁路（已确认包 / 探测包 / 回退 TCP）· Pencil 事件</span>
                <strong style={{ color: kpis.odUdpFallbacks > 0 ? 'var(--warn)' : undefined }}>
                  {fmtInt(kpis.odUdpConfirmed)} / {fmtInt(kpis.odUdpProbing)} / {fmtInt(kpis.odUdpFallbacks)} · {fmtInt(kpis.odPencilEvents)}
                </strong>
              </div>
              <div class="metrics-fault-row">
                <span>会话断开分布（正常 / 静默超时 / 协议错 / IO 错）</span>
                <strong style={{ color: kpis.odDiscSilence + kpis.odDiscProto + kpis.odDiscIo > 0 ? 'var(--warn)' : undefined }}>
                  {fmtInt(kpis.odDiscClean)} / {fmtInt(kpis.odDiscSilence)} / {fmtInt(kpis.odDiscProto)} / {fmtInt(kpis.odDiscIo)}
                </strong>
              </div>
            </div>
          </div>

          {/* Collapsible Raw Prometheus Text */}
          <details class="adv-section" id="rawMetricsDrawer" style={{ marginTop: '12px' }}>
            <summary>
              <span>查看原始 Prometheus 指标文本（<code>GET /metrics</code>）</span>
              <button
                type="button"
                style={{ padding: '3px 9px', fontSize: '12px' }}
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  copyText(snapshot?.rawText || '', () => showToast('已复制原始 /metrics 指标文本', 'ok'));
                }}
              >
                复制原始文本
              </button>
            </summary>
            <pre class="log-box" id="rawMetricsPre" style={{ margin: 0 }}>{snapshot?.rawText || ''}</pre>
          </details>
        </>
      )}
    </div>
  );
}
