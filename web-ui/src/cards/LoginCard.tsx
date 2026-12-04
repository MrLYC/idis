import { useState } from 'preact/hooks';
import { apiPost } from '../api';

interface LoginCardProps {
  onLoggedIn: () => Promise<void>;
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
      const r = await apiPost('/api/admin/login', { token });
      if (r.ok) {
        setToken('');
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
          请输入启动参数 <code>--web-admin-token</code> 指定的口令（或启动日志中自动生成的随机管理员口令）。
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
            登录
          </button>
        </div>
        {msg && <div id="adminLoginMsg" class="msg err">{msg}</div>}
      </div>
    </section>
  );
}
