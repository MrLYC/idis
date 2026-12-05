import type { ClientDiagnosticEvent } from '../types';

const MAX_CLIENT_EVENTS = 50;
const DEDUP_WINDOW_MS = 2000;

const ring: ClientDiagnosticEvent[] = [];
let installed = false;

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
}

export function getClientDiagnosticEvents(): ClientDiagnosticEvent[] {
  return ring.slice();
}

export function clearClientDiagnosticEvents(): void {
  ring.length = 0;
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
