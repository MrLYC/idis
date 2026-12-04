export interface ApiResult<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  networkError: boolean;
  data: T & { error?: string };
}

export async function api<T = Record<string, unknown>>(
  url: string,
  opts: RequestInit = {},
): Promise<ApiResult<T>> {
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
    return { ok: res.ok, status: res.status, networkError: false, data };
  } catch {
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
