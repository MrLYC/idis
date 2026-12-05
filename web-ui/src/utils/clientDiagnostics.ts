import type { ClientDiagnosticEvent } from '../types';

const MAX_CLIENT_EVENTS = 50;
const DEDUP_WINDOW_MS = 2000;
const STORAGE_KEY = 'idis_client_diag_v1';
const PERSIST_TTL_MS = 10 * 60 * 1000;

const ring: ClientDiagnosticEvent[] = [];
let hydrated = false;
let installed = false;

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
          detail: cleanText(String(item.detail || ''), 180),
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
    .replace(/[?&](?:t|token|view_token|admin_token)=[^&\s#]+/gi, '')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<ip>')
    .replace(/(?:\/Users\/|\/home\/|C:\\Users\\)[^/\\\s"')]+/g, '<home>')
    .replace(/\s+/g, ' ')
    .trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

export function recordClientFault(kind: string, summary: string, detail = ''): void {
  hydrateFromSession();
  const now = Date.now();
  const cleanKind = cleanText(kind, 40) || 'js_error';
  const cleanSummary = cleanText(summary, 100);
  const cleanDetail = cleanText(detail, 180);

  const last = ring.length > 0 ? ring[ring.length - 1] : null;
  if (
    last &&
    last.kind === cleanKind &&
    last.summary === cleanSummary &&
    now - last.ts_ms < DEDUP_WINDOW_MS
  ) {
    last.ts_ms = now;
    persistToSession();
    return;
  }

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
}

export function getClientDiagnosticEvents(): ClientDiagnosticEvent[] {
  hydrateFromSession();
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

export function installClientDiagnostics(): void {
  if (installed || typeof window === 'undefined') return;
  installed = true;

  window.addEventListener('error', (ev: ErrorEvent) => {
    const msg = ev.message || (ev.error instanceof Error ? ev.error.message : '未知前端脚本错误');
    const loc = ev.filename ? `${ev.filename.split('/').pop() || ''}:${ev.lineno || 0}` : '';
    recordClientFault('js_error', '管理端页面出现 JavaScript 异常', loc ? `${msg} (${loc})` : msg);
  });

  window.addEventListener('unhandledrejection', (ev: PromiseRejectionEvent) => {
    const reason = ev.reason;
    const msg = reason instanceof Error
      ? reason.message
      : typeof reason === 'string'
        ? reason
        : '未捕获的异步 Promise 异常';
    recordClientFault('js_error', '管理端出现未处理的异步异常', msg);
  });
}
