import {
  clearClientFaultsByPrefix,
  isPageUnloading,
  recordClientFault,
} from './utils/clientDiagnostics';

export interface ApiResult<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  networkError: boolean;
  data: T & { error?: string };
}

const pollNetworkFailures: Record<string, number> = Object.create(null);

function isBackgroundPollPath(path: string): boolean {
  return path === '/api/admin/state' || path === '/api/auth/status';
}

function shouldRecordApiError(url: string, status: number): boolean {
  const path = url.split('?')[0];
  if (path === '/api/debug/event') return false;
  // Record server errors (5xx) and request timeouts (408); do not pollute diagnostics with normal
  // 401/403 auth checks or 4xx user-input validation responses.
  return status >= 500 || status === 408;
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
    if (res.ok) {
      if (pollNetworkFailures[path]) {
        pollNetworkFailures[path] = 0;
      }
      // Once connectivity recovers, evict stale transient network-drop notices for this endpoint.
      clearClientFaultsByPrefix('api_error', `API 网络中断: ${path}`);
    } else if (shouldRecordApiError(url, res.status)) {
      const errText = typeof (data as { error?: unknown }).error === 'string'
        ? (data as { error: string }).error
        : res.statusText || '';
      recordClientFault('api_error', `API ${res.status}: ${path}`, errText);
    }
    return { ok: res.ok, status: res.status, networkError: false, data };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    const hidden = typeof document !== 'undefined' && document.hidden;
    const offline = typeof navigator !== 'undefined' && navigator.onLine === false;
    if (path !== '/api/debug/event' && !isAbort && !isPageUnloading() && !hidden && !offline) {
      const msg = err instanceof Error ? err.message : '无法连接服务器';
      if (isBackgroundPollPath(path)) {
        pollNetworkFailures[path] = (pollNetworkFailures[path] || 0) + 1;
        // Require >=3 consecutive poll failures before flagging a background network outage,
        // avoiding false alarms on daemon restart, sleep/wake, or brief Wi-Fi hiccups.
        if (pollNetworkFailures[path] >= 3) {
          recordClientFault('api_error', `API 网络中断: ${path}`, msg);
        }
      } else {
        recordClientFault('api_error', `API 网络中断: ${path}`, msg);
      }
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
