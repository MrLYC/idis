import type { ClientDiagnosticEvent } from '../types';

const MAX_CLIENT_EVENTS = 50;
const DEDUP_WINDOW_MS = 2000;
const SERVER_MIRROR_COOLDOWN_MS = 5000;
const STORAGE_KEY = 'idis_client_diag_v1';
const CRASH_SENTINEL_KEY = 'idis_admin_alive_v1';
const CRASH_SENTINEL_MIN_AGE_MS = 15_000;
const CRASH_SENTINEL_MAX_AGE_MS = 5 * 60 * 1000;
const PERSIST_TTL_MS = 5 * 60 * 1000;

const ring: ClientDiagnosticEvent[] = [];
const lastRecordedByKey: Record<string, number> = Object.create(null);
const serverLastSent: Record<string, number> = Object.create(null);
let hydrated = false;
let installed = false;
let pageUnloading = false;

export function isPageUnloading(): boolean {
  return pageUnloading;
}

function pruneExpired(now = Date.now()): boolean {
  const cutoff = now - PERSIST_TTL_MS;
  let removed = false;
  while (ring.length > 0 && ring[0].ts_ms < cutoff) {
    ring.shift();
    removed = true;
  }
  return removed;
}

function isBenignJsNoise(msg: string, filename = ''): boolean {
  const low = msg.toLowerCase();
  if (low.includes('resizeobserver loop')) return true;
  if (low === 'script error.' && !filename) return true;
  if (low.includes('aborterror') || low.includes('the user aborted a request')) return true;
  const fLow = filename.toLowerCase();
  if (
    fLow.startsWith('chrome-extension://') ||
    fLow.startsWith('moz-extension://') ||
    fLow.startsWith('safari-web-extension://')
  ) {
    return true;
  }
  return false;
}

function hydrateFromSession(): void {
  if (hydrated) return;
  hydrated = true;
  if (typeof sessionStorage === 'undefined') return;
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return;
    const cutoff = Date.now() - PERSIST_TTL_MS;
    for (const item of parsed) {
      if (
        item &&
        typeof item === 'object' &&
        typeof item.ts_ms === 'number' &&
        item.ts_ms >= cutoff &&
        typeof item.kind === 'string'
      ) {
        ring.push({
          ts_ms: item.ts_ms,
          kind: cleanText(item.kind, 40) || 'js_error',
          summary: cleanText(String(item.summary || ''), 100),
          detail: cleanText(String(item.detail || ''), 240),
        });
      }
    }
    if (ring.length > MAX_CLIENT_EVENTS) {
      ring.splice(0, ring.length - MAX_CLIENT_EVENTS);
    }
  } catch {
    // ignore private-mode or corrupt sessionStorage
  }
}

function persistToSession(): void {
  if (typeof sessionStorage === 'undefined') return;
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(ring));
  } catch {
    // ignore quota or private-mode error
  }
}

function cleanText(raw: string, maxLen: number): string {
  const s = String(raw || '')
    .replace(/https?:\/\/[^/\s"')]+/gi, '<origin>')
    .replace(/[?&](?:t|token|view_token|admin_token)=[^&\s#]+/gi, '')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<ip>')
    .replace(/(?:\/Users\/|\/home\/|C:\\Users\\)[^/\\\s"')]+/g, '<home>')
    .replace(/\s+/g, ' ')
    .trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

/** Extract up to 3 compact, PII-scrubbed stack frames from an Error object for diagnostics. */
export function extractCompactStack(err: unknown): string {
  if (!(err instanceof Error) || typeof err.stack !== 'string') return '';
  const lines = err.stack
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  // Skip first line if it just repeats `Error: <message>`
  const start = lines.length > 1 && !lines[0].startsWith('at ') && !lines[0].includes('@') ? 1 : 0;
  const top = lines.slice(start, start + 3).join(' <- ');
  return cleanText(top, 160);
}

function mirrorFaultToServer(kind: string, summary: string, detail: string): void {
  if (typeof fetch !== 'function') return;
  const now = Date.now();
  if (serverLastSent[kind] && now - serverLastSent[kind] < SERVER_MIRROR_COOLDOWN_MS) return;
  serverLastSent[kind] = now;
  try {
    fetch('/api/debug/event', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event: kind,
        data: { source: 'admin_ui', summary, detail },
      }),
      keepalive: true,
    }).catch(() => {});
  } catch {
    // never throw from diagnostic mirror
  }
}

export function recordClientFault(kind: string, summary: string, detail = ''): void {
  if (pageUnloading) return;
  hydrateFromSession();
  const now = Date.now();
  pruneExpired(now);
  const cleanKind = cleanText(kind, 40) || 'js_error';
  const cleanSummary = cleanText(summary, 100);
  const cleanDetail = cleanText(detail, 240);

  const dedupKey = `${cleanKind}\0${cleanSummary}`;
  const dedupWindow = cleanKind === 'mse_stall' || cleanKind === 'ws_error' ? 30_000 : DEDUP_WINDOW_MS;
  const prevAt = lastRecordedByKey[dedupKey] || 0;
  if (prevAt > 0 && now - prevAt < dedupWindow) {
    return;
  }
  lastRecordedByKey[dedupKey] = now;

  ring.push({
    ts_ms: now,
    kind: cleanKind,
    summary: cleanSummary,
    detail: cleanDetail,
  });
  if (ring.length > MAX_CLIENT_EVENTS) {
    ring.splice(0, ring.length - MAX_CLIENT_EVENTS);
  }
  persistToSession();

  // Mirror critical JS/render/tab/PiP/MSE/WS faults to the backend diagnostic ring so faults
  // survive white-screens or closed tabs and remain visible in self-check even when --debug is off.
  if (
    cleanKind === 'js_error' ||
    cleanKind === 'tab_crash' ||
    cleanKind === 'pip_error' ||
    cleanKind === 'pip_black_frame' ||
    cleanKind === 'pip_close_failed' ||
    cleanKind === 'mse_stall' ||
    cleanKind === 'mse_error' ||
    cleanKind === 'sourcebuffer_error' ||
    cleanKind === 'quota_exceeded' ||
    cleanKind === 'ws_error'
  ) {
    mirrorFaultToServer(cleanKind, cleanSummary, cleanDetail);
  }
}

export function clearClientFaultsByPrefix(kind: string, summaryPrefix: string): void {
  hydrateFromSession();
  const before = ring.length;
  for (let i = ring.length - 1; i >= 0; i--) {
    if (ring[i].kind === kind && ring[i].summary.startsWith(summaryPrefix)) {
      ring.splice(i, 1);
    }
  }
  if (ring.length !== before) {
    persistToSession();
  }
}

export function getClientDiagnosticEvents(): ClientDiagnosticEvent[] {
  hydrateFromSession();
  if (pruneExpired()) {
    persistToSession();
  }
  return ring.slice();
}

export function clearClientDiagnosticEvents(): void {
  hydrated = true;
  ring.length = 0;
  if (typeof sessionStorage !== 'undefined') {
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  }
}

function isReloadNavigation(): boolean {
  try {
    if (typeof performance === 'undefined' || typeof performance.getEntriesByType !== 'function') {
      return false;
    }
    const nav = performance.getEntriesByType('navigation')?.[0] as PerformanceNavigationTiming | undefined;
    return nav?.type === 'reload';
  } catch {
    return false;
  }
}

function checkCrashSentinel(): void {
  const prevRaw = sessionStorage.getItem(CRASH_SENTINEL_KEY);
  if (!prevRaw || window.opener) return;
  const prevTs = Number(prevRaw);
  const ageMs = Number.isFinite(prevTs) ? Date.now() - prevTs : 0;
  if (!isReloadNavigation() && ageMs >= CRASH_SENTINEL_MIN_AGE_MS && ageMs <= CRASH_SENTINEL_MAX_AGE_MS) {
    recordClientFault(
      'tab_crash',
      '管理端标签页上次疑似异常崩溃或内存溢出重载',
      `prev_alive_age=${Math.round(ageMs / 1000)}s`,
    );
  }
}

export function installClientDiagnostics(): void {
  if (installed || typeof window === 'undefined') return;
  installed = true;

  window.addEventListener('error', (ev: ErrorEvent) => {
    const msg = ev.message || (ev.error instanceof Error ? ev.error.message : '未知前端脚本错误');
    if (isBenignJsNoise(msg, ev.filename || '')) return;
    const loc = ev.filename ? `${ev.filename.split('/').pop() || ''}:${ev.lineno || 0}:${ev.colno || 0}` : '';
    const stack = extractCompactStack(ev.error);
    const detail = [msg, loc ? `(${loc})` : '', stack ? `| ${stack}` : ''].filter(Boolean).join(' ');
    recordClientFault('js_error', '管理端页面出现 JavaScript 异常', detail);
  });

  window.addEventListener('unhandledrejection', (ev: PromiseRejectionEvent) => {
    const reason = ev.reason;
    const msg = reason instanceof Error
      ? reason.message
      : typeof reason === 'string'
        ? reason
        : '未捕获的异步 Promise 异常';
    if ((reason instanceof Error && reason.name === 'AbortError') || isBenignJsNoise(msg)) return;
    const stack = extractCompactStack(reason);
    const detail = stack ? `${msg} | ${stack}` : msg;
    recordClientFault('js_error', '管理端出现未处理的异步异常', detail);
  });

  window.addEventListener('beforeunload', () => {
    pageUnloading = true;
  });
  window.addEventListener('pagehide', () => {
    pageUnloading = true;
  });
  window.addEventListener('pageshow', () => {
    pageUnloading = false;
  });

  // Session-crash sentinel: normal close/reload clears the key on pagehide/beforeunload,
  // and closing the whole browser wipes sessionStorage. A leftover key on a non-reload
  // navigation older than 15s indicates the previous tab renderer crashed or was OOM-reloaded.
  if (typeof sessionStorage !== 'undefined') {
    try {
      checkCrashSentinel();
      const touchSentinel = () => {
        if (typeof document !== 'undefined' && document.hidden) return;
        try {
          sessionStorage.setItem(CRASH_SENTINEL_KEY, String(Date.now()));
        } catch {
          // ignore
        }
      };
      const clearSentinel = () => {
        try {
          sessionStorage.removeItem(CRASH_SENTINEL_KEY);
        } catch {
          // ignore
        }
      };
      touchSentinel();
      window.setInterval(touchSentinel, 15_000);
      document.addEventListener('visibilitychange', () => {
        if (document.hidden) clearSentinel();
        else touchSentinel();
      });
      window.addEventListener('pageshow', touchSentinel);
      window.addEventListener('pagehide', clearSentinel);
      window.addEventListener('beforeunload', clearSentinel);
    } catch {
      // ignore private-mode sessionStorage errors
    }
  }
}
