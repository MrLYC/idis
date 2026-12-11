export interface PrometheusSample {
  name: string;
  labels: Record<string, string>;
  value: number;
}

export interface PrometheusFamily {
  name: string;
  help: string;
  type: string;
  samples: PrometheusSample[];
}

export interface ParsedPrometheus {
  families: Record<string, PrometheusFamily>;
  familyCount: number;
  sampleCount: number;
}

export interface HistogramBin {
  le: number;
  count: number;
  cumulative: number;
  ratio: number;
}

export interface HistogramStats {
  count: number;
  sum: number;
  avg: number | null;
  p50: number | null;
  p95: number | null;
  p99: number | null;
  buckets: HistogramBin[];
  overflowCount: number;
}

export interface CounterRates {
  elapsedSec: number;
  ipadFpsRate: number | null;
  webFpsRate: number | null;
  ipadDropRate: number | null;
  muxHitRatePct: number | null;
}

export function parsePrometheusText(text: string): ParsedPrometheus;
export function getSamples(
  parsed: ParsedPrometheus,
  metricName: string,
  filter?: Record<string, string>,
): PrometheusSample[];
export function getScalar(
  parsed: ParsedPrometheus,
  metricName: string,
  filter?: Record<string, string>,
): number | null;
export function sumMetric(
  parsed: ParsedPrometheus,
  metricName: string,
  filter?: Record<string, string>,
): number;
export function histogramQuantile(
  buckets: Array<{ le: number; cumulative: number }>,
  totalCount: number,
  q: number,
): number | null;
export function computeHistogramStats(
  parsed: ParsedPrometheus,
  baseName: string,
  filter?: Record<string, string>,
): HistogramStats;
export function computeCounterRates(
  prev: { tsMs: number; parsed: ParsedPrometheus } | null,
  curr: { tsMs: number; parsed: ParsedPrometheus },
): CounterRates;
