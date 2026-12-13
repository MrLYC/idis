/**
 * Zero-dependency Prometheus 0.0.4 text exposition parser, histogram quantile
 * estimator (P50/P95/P99), and monotonic counter rate calculator.
 */

/**
 * Unescape Prometheus label value sequences (`\\`, `\"`, `\n`).
 * @param {string} raw
 * @returns {string}
 */
function unescapeLabelValue(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n') {
        out += '\n';
        i++;
        continue;
      }
      if (next === '"' || next === '\\') {
        out += next;
        i++;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

/**
 * Advance past spaces/tabs (and optionally commas).
 * @param {string} str
 * @param {number} startIdx
 * @param {boolean} includeComma
 * @returns {number}
 */
function skipLabelDelimiters(str, startIdx, includeComma) {
  let i = startIdx;
  const n = str.length;
  while (i < n) {
    const ch = str[i];
    if (ch !== ' ' && ch !== '\t' && (!includeComma || ch !== ',')) break;
    i++;
  }
  return i;
}

/**
 * Read a double-quoted Prometheus label value starting right after the opening `"`.
 * @param {string} body
 * @param {number} startIdx
 * @returns {{ raw: string, nextIdx: number }}
 */
function readQuotedLabelValue(body, startIdx) {
  const n = body.length;
  let i = startIdx;
  while (i < n) {
    if (body[i] === '\\' && i + 1 < n) {
      i += 2;
      continue;
    }
    if (body[i] === '"') break;
    i++;
  }
  const raw = body.slice(startIdx, i);
  if (i < n && body[i] === '"') i++;
  return { raw, nextIdx: i };
}

/**
 * Parse `{k="v",k2="v2"}` label body into a plain object.
 * @param {string} body
 * @returns {Record<string, string>}
 */
function parseLabels(body) {
  /** @type {Record<string, string>} */
  const labels = {};
  let i = 0;
  const n = body.length;
  while (i < n) {
    i = skipLabelDelimiters(body, i, true);
    if (i >= n) break;
    const keyStart = i;
    while (i < n && body[i] !== '=' && body[i] !== ',' && body[i] !== ' ') i++;
    const key = body.slice(keyStart, i).trim();
    i = skipLabelDelimiters(body, i, false);
    if (i >= n || body[i] !== '=') break;
    i = skipLabelDelimiters(body, i + 1, false);
    if (i >= n || body[i] !== '"') break;
    const { raw, nextIdx } = readQuotedLabelValue(body, i + 1);
    i = nextIdx;
    if (key) labels[key] = unescapeLabelValue(raw);
  }
  return labels;
}

/**
 * Parse a Prometheus numeric value (`+Inf`, `-Inf`, `NaN`, or finite float).
 * @param {string} token
 * @returns {number}
 */
function parsePromNumber(token) {
  if (token === '+Inf' || token === 'Inf') return Number.POSITIVE_INFINITY;
  if (token === '-Inf') return Number.NEGATIVE_INFINITY;
  if (token === 'NaN') return Number.NaN;
  const v = Number(token);
  return Number.isNaN(v) ? Number.NaN : v;
}

/**
 * Ensure a metric family entry exists in `families`.
 * @param {Record<string, { name: string, help: string, type: string, samples: Array<{ name: string, labels: Record<string, string>, value: number }> }>} families
 * @param {string} name
 */
function ensureMetricFamily(families, name) {
  if (!families[name]) {
    families[name] = { name, help: '', type: 'untyped', samples: [] };
  }
  return families[name];
}

/**
 * Apply `# HELP` or `# TYPE` metadata lines to `families`.
 * @param {Record<string, { name: string, help: string, type: string, samples: Array<{ name: string, labels: Record<string, string>, value: number }> }>} families
 * @param {string} line
 */
function parseCommentLine(families, line) {
  const mHelp = line.match(/^#\s+HELP\s+([A-Za-z_:][A-Za-z0-9_:]*)\s+(.*)$/);
  if (mHelp) {
    ensureMetricFamily(families, mHelp[1]).help = mHelp[2].trim();
    return;
  }
  const mType = line.match(/^#\s+TYPE\s+([A-Za-z_:][A-Za-z0-9_:]*)\s+([a-zA-Z]+)$/);
  if (mType) {
    ensureMetricFamily(families, mType[1]).type = mType[2].toLowerCase();
  }
}

/**
 * Scan `{...}` label block starting at `openBraceIdx`, respecting quoted escapes.
 * @param {string} line
 * @param {number} openBraceIdx
 * @returns {{ labels: Record<string, string>, nextIdx: number }}
 */
function scanLabelBlock(line, openBraceIdx) {
  let idx = openBraceIdx + 1; // skip '{'
  const lblStart = idx;
  let inQuote = false;
  while (idx < line.length) {
    const ch = line[idx];
    if (inQuote) {
      if (ch === '\\' && idx + 1 < line.length) {
        idx += 2;
        continue;
      }
      if (ch === '"') inQuote = false;
    } else if (ch === '"') {
      inQuote = true;
    } else if (ch === '}') {
      break;
    }
    idx++;
  }
  const labels = parseLabels(line.slice(lblStart, idx));
  if (idx < line.length && line[idx] === '}') idx++;
  return { labels, nextIdx: idx };
}

/**
 * Parse a non-comment Prometheus sample line (`metric_name[{labels}] value [timestamp]`).
 * @param {string} line
 * @returns {{ name: string, labels: Record<string, string>, value: number } | null}
 */
function parseSampleLine(line) {
  let idx = 0;
  while (idx < line.length && line[idx] !== '{' && line[idx] !== ' ' && line[idx] !== '\t') idx++;
  const name = line.slice(0, idx);
  if (!name) return null;

  /** @type {Record<string, string>} */
  let labels = {};
  if (idx < line.length && line[idx] === '{') {
    const parsedBlock = scanLabelBlock(line, idx);
    labels = parsedBlock.labels;
    idx = parsedBlock.nextIdx;
  }

  const rest = line.slice(idx).trim();
  if (!rest) return null;
  const valueToken = rest.split(/\s+/)[0];
  const value = parsePromNumber(valueToken);
  if (Number.isNaN(value)) return null;
  return { name, labels, value };
}

/**
 * Associate histogram `_bucket`/`_sum`/`_count` samples with their base family when known.
 * @param {Record<string, { name: string, help: string, type: string, samples: Array<{ name: string, labels: Record<string, string>, value: number }> }>} families
 * @param {string} sampleName
 * @returns {string}
 */
function resolveSampleFamilyName(families, sampleName) {
  if (families[sampleName]) return sampleName;
  for (const suffix of ['_bucket', '_sum', '_count']) {
    if (!sampleName.endsWith(suffix)) continue;
    const base = sampleName.slice(0, -suffix.length);
    if (families[base] && families[base].type === 'histogram') {
      return base;
    }
  }
  return sampleName;
}

/**
 * Parse raw Prometheus 0.0.4 text exposition into structured metric families.
 * @param {string} text
 */
export function parsePrometheusText(text) {
  /** @type {Record<string, { name: string, help: string, type: string, samples: Array<{ name: string, labels: Record<string, string>, value: number }> }>} */
  const families = {};
  /** @type {Array<{ name: string, labels: Record<string, string>, value: number }>} */
  const allSamples = [];

  const lines = String(text || '').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      parseCommentLine(families, line);
      continue;
    }
    const sample = parseSampleLine(line);
    if (!sample) continue;
    const familyName = resolveSampleFamilyName(families, sample.name);
    ensureMetricFamily(families, familyName).samples.push(sample);
    allSamples.push(sample);
  }

  return {
    families,
    familyCount: Object.keys(families).length,
    sampleCount: allSamples.length,
  };
}

/**
 * Check whether sample labels match all key/value pairs in `filter`.
 * @param {Record<string, string>} labels
 * @param {Record<string, string> | undefined} filter
 * @returns {boolean}
 */
function matchesFilter(labels, filter) {
  if (!filter) return true;
  for (const [k, v] of Object.entries(filter)) {
    if (labels[k] !== v) return false;
  }
  return true;
}

/**
 * Return matching samples for a metric name (exact sample name match).
 * @param {ReturnType<typeof parsePrometheusText>} parsed
 * @param {string} metricName
 * @param {Record<string, string>} [filter]
 */
export function getSamples(parsed, metricName, filter) {
  if (!parsed || !parsed.families) return [];
  const fam = parsed.families[metricName];
  if (!fam) return [];
  return fam.samples.filter((s) => s.name === metricName && matchesFilter(s.labels, filter));
}

/**
 * Return the first matching numeric scalar value, or `null` if missing.
 * @param {ReturnType<typeof parsePrometheusText>} parsed
 * @param {string} metricName
 * @param {Record<string, string>} [filter]
 * @returns {number | null}
 */
export function getScalar(parsed, metricName, filter) {
  const list = getSamples(parsed, metricName, filter);
  return list.length > 0 ? list[0].value : null;
}

/**
 * Sum all matching samples for a metric name.
 * @param {ReturnType<typeof parsePrometheusText>} parsed
 * @param {string} metricName
 * @param {Record<string, string>} [filter]
 * @returns {number}
 */
export function sumMetric(parsed, metricName, filter) {
  let total = 0;
  for (const s of getSamples(parsed, metricName, filter)) {
    if (Number.isFinite(s.value)) total += s.value;
  }
  return total;
}

/**
 * Standard Prometheus `histogram_quantile(q, buckets)` linear interpolation.
 * `buckets` must be sorted ascending by finite `le` upper bound and store cumulative counts.
 * @param {Array<{ le: number, cumulative: number }>} buckets
 * @param {number} totalCount
 * @param {number} q  Quantile in [0, 1]
 * @returns {number | null}
 */
export function histogramQuantile(buckets, totalCount, q) {
  if (!Number.isFinite(totalCount) || totalCount <= 0 || buckets.length === 0) return null;
  const clampedQ = Math.max(0, Math.min(1, q));
  const rank = clampedQ * totalCount;
  let prevBound = 0;
  let prevCount = 0;
  for (const b of buckets) {
    if (b.cumulative >= rank) {
      const bucketCount = b.cumulative - prevCount;
      if (bucketCount <= 0) return b.le;
      const frac = Math.max(0, Math.min(1, (rank - prevCount) / bucketCount));
      return prevBound + (b.le - prevBound) * frac;
    }
    prevBound = b.le;
    prevCount = b.cumulative;
  }
  // Falls in the +Inf overflow bucket: return highest finite upper bound (Prometheus convention)
  return buckets[buckets.length - 1].le;
}

/**
 * Compute count, average, P50/P95/P99, and per-bucket non-cumulative distribution for a histogram.
 * @param {ReturnType<typeof parsePrometheusText>} parsed
 * @param {string} baseName
 * @param {Record<string, string>} [filter]
 */
export function computeHistogramStats(parsed, baseName, filter) {
  const fam = parsed?.families?.[baseName];
  if (!fam) {
    return {
      count: 0,
      sum: 0,
      avg: null,
      p50: null,
      p95: null,
      p99: null,
      buckets: [],
      overflowCount: 0,
    };
  }
  const bucketName = `${baseName}_bucket`;
  const sumName = `${baseName}_sum`;
  const countName = `${baseName}_count`;

  /** @type {Array<{ le: number, cumulative: number }>} */
  const finiteBuckets = [];
  let infCount = null;
  let explicitCount = null;
  let sum = 0;

  for (const s of fam.samples) {
    if (s.name === bucketName) {
      if (!matchesFilter(s.labels, filter)) continue;
      const leRaw = s.labels.le;
      if (leRaw === undefined) continue;
      const le = parsePromNumber(leRaw);
      if (le === Number.POSITIVE_INFINITY) {
        infCount = s.value;
      } else if (Number.isFinite(le)) {
        finiteBuckets.push({ le, cumulative: s.value });
      }
    } else if (s.name === sumName && matchesFilter(s.labels, filter)) {
      sum = s.value;
    } else if (s.name === countName && matchesFilter(s.labels, filter)) {
      explicitCount = s.value;
    }
  }

  finiteBuckets.sort((a, b) => a.le - b.le);
  const count = explicitCount ?? infCount ?? (finiteBuckets.length > 0 ? finiteBuckets[finiteBuckets.length - 1].cumulative : 0);

  /** @type {Array<{ le: number, count: number, cumulative: number, ratio: number }>} */
  const bins = [];
  let prev = 0;
  for (const b of finiteBuckets) {
    const delta = Math.max(0, b.cumulative - prev);
    bins.push({
      le: b.le,
      count: delta,
      cumulative: b.cumulative,
      ratio: count > 0 ? delta / count : 0,
    });
    prev = b.cumulative;
  }
  const overflowCount = Math.max(0, count - prev);

  return {
    count,
    sum,
    avg: count > 0 ? sum / count : null,
    p50: histogramQuantile(finiteBuckets, count, 0.5),
    p95: histogramQuantile(finiteBuckets, count, 0.95),
    p99: histogramQuantile(finiteBuckets, count, 0.99),
    buckets: bins,
    overflowCount,
  };
}

/**
 * Compute per-second delta rates between two consecutive parsed scrapes.
 * Safely clamps negative deltas (e.g. after daemon restart) to 0.
 * @param {{ tsMs: number, parsed: ReturnType<typeof parsePrometheusText> } | null} prev
 * @param {{ tsMs: number, parsed: ReturnType<typeof parsePrometheusText> }} curr
 */
export function computeCounterRates(prev, curr) {
  const zero = {
    elapsedSec: 0,
    ipadFpsRate: null,
    webFpsRate: null,
    ipadDropRate: null,
    muxHitRatePct: null,
  };
  const currHits = getScalar(curr.parsed, 'idis_mux_cache_hits_total') ?? 0;
  const currMisses = getScalar(curr.parsed, 'idis_mux_cache_misses_total') ?? 0;
  const currMuxTotal = currHits + currMisses;
  const totalMuxPct = currMuxTotal > 0 ? (currHits / currMuxTotal) * 100 : null;

  if (!prev || curr.tsMs <= prev.tsMs) {
    return { ...zero, muxHitRatePct: totalMuxPct };
  }
  const dt = (curr.tsMs - prev.tsMs) / 1000;
  if (dt < 0.2) {
    return { ...zero, muxHitRatePct: totalMuxPct };
  }
  const rateOf = (name, filter) => {
    const c = getScalar(curr.parsed, name, filter);
    const p = getScalar(prev.parsed, name, filter);
    if (c === null || p === null) return null;
    const diff = c - p;
    return diff >= 0 ? diff / dt : 0;
  };
  const prevHits = getScalar(prev.parsed, 'idis_mux_cache_hits_total') ?? 0;
  const prevMisses = getScalar(prev.parsed, 'idis_mux_cache_misses_total') ?? 0;
  const dHits = Math.max(0, currHits - prevHits);
  const dMisses = Math.max(0, currMisses - prevMisses);
  const muxHitRatePct = (dHits + dMisses) > 0 ? (dHits / (dHits + dMisses)) * 100 : totalMuxPct;

  return {
    elapsedSec: dt,
    ipadFpsRate: rateOf('idis_frames_sent_total', { channel: 'ipad' }),
    webFpsRate: rateOf('idis_frames_sent_total', { channel: 'web' }),
    ipadDropRate: rateOf('idis_frames_dropped_total', { channel: 'ipad' }),
    muxHitRatePct,
  };
}
