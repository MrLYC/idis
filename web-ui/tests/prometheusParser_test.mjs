import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  computeCounterRates,
  computeHistogramStats,
  getSamples,
  getScalar,
  histogramQuantile,
  parsePrometheusText,
  sumMetric,
} from '../src/utils/prometheusParser.mjs';

const SAMPLE_METRICS = `# HELP idis_uptime_seconds Process uptime in seconds.
# TYPE idis_uptime_seconds gauge
idis_uptime_seconds 420
# HELP idis_process_resident_memory_bytes Resident memory size in bytes.
# TYPE idis_process_resident_memory_bytes gauge
idis_process_resident_memory_bytes 67108864
# HELP idis_ipad_sessions Active authorized iPad sessions by transport.
# TYPE idis_ipad_sessions gauge
idis_ipad_sessions{transport="usb"} 1
idis_ipad_sessions{transport="wifi"} 2
# HELP idis_frames_sent_total Process-lifetime monotonic total frames sent by channel.
# TYPE idis_frames_sent_total counter
idis_frames_sent_total{channel="ipad"} 1200
idis_frames_sent_total{channel="web"} 600
# HELP idis_frames_dropped_total Process-lifetime monotonic total frames dropped by channel.
# TYPE idis_frames_dropped_total counter
idis_frames_dropped_total{channel="ipad"} 12
# HELP idis_mux_cache_hits_total Process-lifetime monotonic shared fMP4 mux cache hits.
# TYPE idis_mux_cache_hits_total counter
idis_mux_cache_hits_total 90
# HELP idis_mux_cache_misses_total Process-lifetime monotonic shared fMP4 mux cache misses.
# TYPE idis_mux_cache_misses_total counter
idis_mux_cache_misses_total 10
# HELP idis_auth_attempts_total Process-lifetime authentication attempts.
# TYPE idis_auth_attempts_total counter
idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="success"} 3
idis_auth_attempts_total{listen_ip="127.0.0.1",scope="admin",entry="login",outcome="invalid_token"} 5
idis_auth_attempts_total{listen_ip="100.64.0.1",scope="viewer",entry="login",outcome="rate_limited"} 2
# HELP idis_frame_ack_rtt_ms Distribution of iPad frame-to-ACK RTT in ms.
# TYPE idis_frame_ack_rtt_ms histogram
idis_frame_ack_rtt_ms_bucket{le="5"} 10
idis_frame_ack_rtt_ms_bucket{le="10"} 50
idis_frame_ack_rtt_ms_bucket{le="20"} 90
idis_frame_ack_rtt_ms_bucket{le="40"} 98
idis_frame_ack_rtt_ms_bucket{le="+Inf"} 100
idis_frame_ack_rtt_ms_sum 1250.5
idis_frame_ack_rtt_ms_count 100
# HELP idis_frame_interval_ms Distribution of inter-frame intervals.
# TYPE idis_frame_interval_ms histogram
idis_frame_interval_ms_bucket{channel="ipad",le="18"} 80
idis_frame_interval_ms_bucket{channel="ipad",le="36"} 95
idis_frame_interval_ms_bucket{channel="ipad",le="+Inf"} 100
idis_frame_interval_ms_sum 1750
idis_frame_interval_ms_count{channel="ipad"} 100
idis_frame_interval_ms_bucket{channel="web",le="36"} 10
idis_frame_interval_ms_bucket{channel="web",le="+Inf"} 10
idis_frame_interval_ms_sum 320
idis_frame_interval_ms_count{channel="web"} 10
`;

describe('prometheusParser', () => {
  it('parses gauges, counters, multi-label series and histograms cleanly', () => {
    const parsed = parsePrometheusText(SAMPLE_METRICS);
    assert.equal(getScalar(parsed, 'idis_uptime_seconds'), 420);
    assert.equal(getScalar(parsed, 'idis_process_resident_memory_bytes'), 67108864);
    assert.equal(getScalar(parsed, 'idis_ipad_sessions', { transport: 'usb' }), 1);
    assert.equal(getScalar(parsed, 'idis_ipad_sessions', { transport: 'wifi' }), 2);
    assert.equal(sumMetric(parsed, 'idis_ipad_sessions'), 3);
    assert.equal(getScalar(parsed, 'idis_nonexistent'), null);

    const authRows = getSamples(parsed, 'idis_auth_attempts_total');
    assert.equal(authRows.length, 3);
    assert.equal(sumMetric(parsed, 'idis_auth_attempts_total', { outcome: 'invalid_token' }), 5);
    assert.equal(sumMetric(parsed, 'idis_auth_attempts_total', { outcome: 'rate_limited' }), 2);
  });

  it('computes linearly interpolated P50/P95/P99 and overflow bins for histograms', () => {
    const parsed = parsePrometheusText(SAMPLE_METRICS);
    const rtt = computeHistogramStats(parsed, 'idis_frame_ack_rtt_ms');
    assert.equal(rtt.count, 100);
    assert.equal(rtt.avg, 12.505);
    // rank 50 hits exact cumulative 50 at le=10 -> 10ms
    assert.equal(rtt.p50, 10);
    // rank 95 is 5/8 through [20, 40] -> 20 + 20 * 5/8 = 32.5ms
    assert.equal(rtt.p95, 32.5);
    // rank 99 falls in +Inf overflow -> highest finite bound 40ms
    assert.equal(rtt.p99, 40);
    assert.equal(rtt.overflowCount, 2);
    assert.equal(rtt.buckets.length, 4);

    // Labeled histogram slicing
    const webInt = computeHistogramStats(parsed, 'idis_frame_interval_ms', { channel: 'web' });
    assert.equal(webInt.count, 10);
    assert.equal(webInt.p50, 18);
    assert.equal(histogramQuantile([], 0, 0.95), null);
  });

  it('computes per-second counter delta rates and guards against daemon restart counter resets', () => {
    const p1 = parsePrometheusText(SAMPLE_METRICS);
    const p2Text = SAMPLE_METRICS
      .replace('idis_frames_sent_total{channel="ipad"} 1200', 'idis_frames_sent_total{channel="ipad"} 1320')
      .replace('idis_frames_sent_total{channel="web"} 600', 'idis_frames_sent_total{channel="web"} 660')
      .replace('idis_frames_dropped_total{channel="ipad"} 12', 'idis_frames_dropped_total{channel="ipad"} 14')
      .replace('idis_mux_cache_hits_total 90', 'idis_mux_cache_hits_total 110')
      .replace('idis_mux_cache_misses_total 10', 'idis_mux_cache_misses_total 10');
    const p2 = parsePrometheusText(p2Text);

    const rates = computeCounterRates({ tsMs: 1000, parsed: p1 }, { tsMs: 3000, parsed: p2 });
    assert.equal(rates.elapsedSec, 2);
    assert.equal(rates.ipadFpsRate, 60);
    assert.equal(rates.webFpsRate, 30);
    assert.equal(rates.ipadDropRate, 1);
    assert.equal(rates.muxHitRatePct, 100);

    // Daemon restart resets counters back to smaller numbers -> must clamp to 0, never negative
    const resetRates = computeCounterRates({ tsMs: 3000, parsed: p2 }, { tsMs: 5000, parsed: p1 });
    assert.equal(resetRates.ipadFpsRate, 0);
    assert.equal(resetRates.webFpsRate, 0);
    assert.equal(resetRates.ipadDropRate, 0);
  });
});
