import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { computeLoginProof } from '../lib/loginProof';

interface LoginCardProps {
  onLoggedIn: () => Promise<void>;
}

const SAFE_NEXT_PATH_RE = /^\/view(\?[A-Za-z0-9=&:_%.-]*)?$/;

function resolveSafeNextPath(): string | null {
  if (typeof window === 'undefined') return null;
  const raw = new URLSearchParams(window.location.search).get('next');
  if (!raw || !SAFE_NEXT_PATH_RE.test(raw)) return null;
  return raw;
}

interface LoginOutcome {
  ok: boolean;
  data?: { error?: string } | null;
}

async function loginWithProof(passcode: string): Promise<LoginOutcome> {
  const c = await apiPost<{ nonce: string; salt: string; iterations: number; error?: string }>(
    '/api/admin/login/challenge',
    {},
  );
  if (!c.ok || !c.data?.nonce) {
    return { ok: false, data: { error: c.data?.error || '获取登录挑战失败，请稍后重试' } };
  }
  const { nonce, salt, iterations } = c.data;
  let proof: string;
  try {
    proof = await computeLoginProof(passcode, salt, nonce, iterations);
  } catch {
    return { ok: false, data: { error: '登录挑战无效' } };
  }
  return apiPost('/api/admin/login', { nonce, proof });
}

export function LoginCard({ onLoggedIn }: LoginCardProps) {
  const [token, setToken] = useState('');
  const [msg, setMsg] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async () => {
    if (submitting) return;
    setSubmitting(true);
    setMsg('');
    try {
      const r = await loginWithProof(token);
      if (r.ok) {
        setToken('');
        const nextPath = resolveSafeNextPath();
        if (nextPath) {
          window.location.replace(nextPath);
          return;
        }
        await onLoggedIn();
      } else {
        setMsg(r.data?.error || '登录失败');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section id="secAdminLogin" class="login-wrap">
      <div class="card">
        <h2>管理员登录</h2>
        <p style={{ color: 'var(--muted)', marginTop: 0 }}>
          请输入主机启动时显示的管理员口令（或自定义的管理员密码）。登录成功后将在本地签发持久认证 Cookie，服务重启或按需唤醒后仍自动保持登录，有效期可在「全局配置」中调整。
        </p>
        <div class="row">
          <input
            id="adminTokenInput"
            type="password"
            placeholder="管理员口令"
            style={{ flex: 1 }}
            value={token}
            disabled={submitting}
            onInput={(e) => setToken((e.currentTarget as HTMLInputElement).value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void submit();
            }}
          />
          <button type="button" class="primary" disabled={submitting} onClick={() => void submit()}>
            {submitting ? '登录中…' : '登录'}
          </button>
        </div>
        {msg && <div id="adminLoginMsg" class="msg err">{msg}</div>}
      </div>
    </section>
  );
}
