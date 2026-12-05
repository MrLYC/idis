import { recordClientFault } from './utils/clientDiagnostics';

export interface ApiResult<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  networkError: boolean;
  data: T & { error?: string };
}

function shouldRecordApiError(url: string, status: number): boolean {
  const path = url.split('?')[0];
  if (path === '/api/debug/event') return false;
  // Normal unauthenticated login checks return 401/403 — do not pollute diagnostics.
  if (
    (status === 401 || status === 403) &&
    (path === '/api/admin/state' || path === '/api/auth/status' || path === '/api/admin/login')
  ) {
    return false;
  }
  return true;
}

export async function api<T = Record<string, unknown>>(
  url: string,
  opts: RequestInit = {},
): Promise<ApiResult<T>> {
  const path = url.split('?')[0];
  try {
    const res = await fetch(url, {
      ...opts,
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...(opts.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok && shouldRecordApiError(url, res.status)) {
      const errText = typeof (data as { error?: unknown }).error === 'string'
        ? (data as { error: string }).error
        : res.statusText || '';
      recordClientFault('api_error', `API ${res.status}: ${path}`, errText);
    }
    return { ok: res.ok, status: res.status, networkError: false, data };
  } catch (err) {
    if (path !== '/api/debug/event') {
      const msg = err instanceof Error ? err.message : '无法连接服务器';
      recordClientFault('api_error', `API 网络中断: ${path}`, msg);
    }
    return {
      ok: false,
      status: 0,
      networkError: true,
      data: { error: '无法连接服务器' } as T & { error?: string },
    };
  }
}

export async function apiPost<T = Record<string, unknown>>(
  url: string,
  body: unknown = {},
): Promise<ApiResult<T>> {
  return api<T>(url, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function debugTrace(enabled: boolean, event: string, data: Record<string, unknown> = {}): void {
  if (!enabled) return;
  try {
    fetch('/api/debug/event', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event, data }),
      keepalive: true,
    }).catch(() => {});
  } catch {
    // ignore trace errors
  }
}
