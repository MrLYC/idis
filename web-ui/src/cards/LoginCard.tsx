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
            登录
          </button>
        </div>
        {msg && <div id="adminLoginMsg" class="msg err">{msg}</div>}
      </div>
    </section>
  );
}
