import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { api } from './api';
import { ActiveConnectionsCard } from './cards/ActiveConnectionsCard';
import { AutoScreenshotCard } from './cards/AutoScreenshotCard';
import { BannersAndPending } from './cards/BannersAndPending';
import { CliYamlLogsCards } from './cards/CliYamlLogsCards';
import { EdgeGesturesCard } from './cards/EdgeGesturesCard';
import { GlobalConfigCard } from './cards/GlobalConfigCard';
import { HostStatusCard } from './cards/HostStatusCard';
import { IpadScreenCard } from './cards/IpadScreenCard';
import { LoginCard } from './cards/LoginCard';
import { PortsAndQrCard } from './cards/PortsAndQrCard';
import { PresetsCard } from './cards/PresetsCard';
import { TrustedDevicesCard } from './cards/TrustedDevicesCard';
import { VirtualDisplaysCard } from './cards/VirtualDisplaysCard';
import { WebScreenCard } from './cards/WebScreenCard';
import { WindowShareCard } from './cards/WindowShareCard';
import { ToastProvider } from './components/Toast';
import type { AdminState, AuthStatus } from './types';
import { closeDirectPip } from './utils/directPip';

function AdminAppInner() {
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [authError, setAuthError] = useState<string>('');
  const [state, setState] = useState<AdminState | null>(null);
  const [configCardOpen, setConfigCardOpen] = useState(false);
  const [syncGen, setSyncGen] = useState(0);
  const pollMsRef = useRef(2000);
  const refreshBusyRef = useRef(false);
  const refreshQueuedRef = useRef(false);
  const lastStateJsonRef = useRef('');
  const authGenRef = useRef(0);

  const bumpSyncGen = useCallback(() => {
    setSyncGen((g) => g + 1);
  }, []);

  const refreshAdmin = useCallback(async () => {
    if (refreshBusyRef.current) {
      // Queue one follow-up refresh so post-mutation onRefresh() is never silently dropped.
      refreshQueuedRef.current = true;
      return;
    }
    refreshBusyRef.current = true;
    const reqGen = authGenRef.current;
    try {
      const r = await api<AdminState>('/api/admin/state');
      if (authGenRef.current !== reqGen) return;
      if (r.status === 401) {
        authGenRef.current += 1;
        lastStateJsonRef.current = '';
        void closeDirectPip();
        setAuth((prev) => ({ ...(prev || { admin_auth_required: true }), admin_logged_in: false }));
        setState(null);
        return;
      }
      if (r.ok && r.data && r.data.host) {
        const serialized = JSON.stringify(r.data);
        if (serialized !== lastStateJsonRef.current) {
          lastStateJsonRef.current = serialized;
          setState(r.data);
        }
        const ms = Number(r.data.polling?.admin_poll_ms || r.data.settings?.polling?.admin_poll_ms || 2000);
        if (Number.isFinite(ms) && ms >= 500 && ms <= 30000) {
          pollMsRef.current = ms;
        }
      }
    } finally {
      refreshBusyRef.current = false;
      if (refreshQueuedRef.current && authGenRef.current === reqGen) {
        refreshQueuedRef.current = false;
        void refreshAdmin();
      }
    }
  }, []);

  const checkAuth = useCallback(async () => {
    const r = await api<AuthStatus>('/api/auth/status');
    if (r.ok && r.data) {
      setAuthError('');
      setAuth(r.data);
      if (r.data.admin_logged_in) {
        await refreshAdmin();
      }
    } else {
      setAuthError(r.data?.error || '无法连接到主机控制端，正在等待恢复...');
    }
  }, [refreshAdmin]);

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  useEffect(() => {
    if (auth !== null || !authError) return;
    const t = window.setTimeout(() => { void checkAuth(); }, 3000);
    return () => window.clearTimeout(t);
  }, [auth, authError, checkAuth]);

  useEffect(() => {
    if (!auth?.admin_logged_in) return;
    let cancelled = false;
    let timerId: number | null = null;

    const schedule = () => {
      if (cancelled) return;
      timerId = window.setTimeout(async () => {
        if (!document.hidden && !cancelled) {
          await refreshAdmin();
        }
        schedule();
      }, pollMsRef.current);
    };

    schedule();
    const onVis = () => {
      if (!document.hidden) void refreshAdmin();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      cancelled = true;
      if (timerId !== null) window.clearTimeout(timerId);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [auth?.admin_logged_in, refreshAdmin]);

  const debugOn = !!(state?.host.debug_logging_enabled ?? state?.host.debug_enabled ?? auth?.debug_logging_enabled);
  const serviceMode = !!(
    state?.host.capabilities?.secure_desktop_capture
    ?? state?.host.capabilities?.windows_service_mode
  );
  const viewerPort = state?.connection?.web_viewer_port || state?.connection?.viewer_port;
  const viewerPublicReady = !!(
    state?.settings?.view_token_enabled
    && (state?.settings?.max_web_viewers ?? 0) > 0
    && !state?.settings?.low_power
    && viewerPort
  );
  const viewerHref = viewerPublicReady
    ? `${location.protocol}//${location.hostname}:${viewerPort}/view${state?.settings?.view_token ? `#token=${encodeURIComponent(state.settings.view_token)}` : ''}`
    : undefined;

  return (
    <>
      <header>
        <div class="brand">
          <h1 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>idis</h1>
          <span class="badge info" id="hdrVersion">
            {state ? `v${state.host.version}` : 'Web 控制端'}
          </span>
          {serviceMode && (
            <span
              class="badge ok"
              id="hdrServiceBadge"
              title="Windows LocalSystem 系统服务模式：支持锁屏 Winlogon / UAC 界面观看与远程解锁"
            >
              系统服务 · 锁屏解锁
            </span>
          )}
          {debugOn && (
            <span class="badge warn" id="hdrDebugBadge" title="DEBUG 日志级别已开启">
              DEBUG 日志
            </span>
          )}
        </div>
        <div class="tabs">
          <button type="button" class="tab active" id="tabAdmin">管理后台</button>
          {viewerHref && (
            <a
              class="tab"
              id="tabView"
              href={viewerHref}
              target="_blank"
              rel="noopener noreferrer"
              style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
            >
              网页副屏观看 ↗
            </a>
          )}
        </div>
      </header>

      <main>
        {auth === null ? (
          <div class="card" style={{ color: 'var(--muted)' }}>
            {authError ? (
              <div class="row" style={{ justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--warn)' }}>{authError}</span>
                <button type="button" class="primary" onClick={() => void checkAuth()}>立即重试</button>
              </div>
            ) : (
              '正在连接主机控制端...'
            )}
          </div>
        ) : !auth.admin_logged_in ? (
          <LoginCard onLoggedIn={checkAuth} />
        ) : !state ? (
          <div class="card" style={{ color: 'var(--muted)' }}>正在加载主机状态...</div>
        ) : (
          <section id="secAdminDash">
            <BannersAndPending
              state={state}
              onRefresh={refreshAdmin}
              onOpenConfigCard={() => {
                setConfigCardOpen(true);
                document.getElementById('configCard')?.scrollIntoView({ behavior: 'smooth' });
              }}
            />
            <HostStatusCard
              state={state}
              showLogout={!!auth.admin_auth_required}
              onRefresh={refreshAdmin}
              onLoggedOut={() => {
                authGenRef.current += 1;
                lastStateJsonRef.current = '';
                void closeDirectPip();
                setState(null);
                setAuth((prev) => ({ ...(prev || { admin_auth_required: true }), admin_logged_in: false }));
              }}
            />
            <PortsAndQrCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            <ActiveConnectionsCard state={state} onRefresh={refreshAdmin} />
            <PresetsCard state={state} onRefresh={async () => { bumpSyncGen(); await refreshAdmin(); }} />
            <GlobalConfigCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            <IpadScreenCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            <EdgeGesturesCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            <WebScreenCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            <VirtualDisplaysCard state={state} onRefresh={refreshAdmin} />
            <WindowShareCard state={state} onRefresh={refreshAdmin} />
            <AutoScreenshotCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            <CliYamlLogsCards
              state={state}
              configCardOpen={configCardOpen}
              onConfigCardToggle={setConfigCardOpen}
              onRefresh={async () => { bumpSyncGen(); await refreshAdmin(); }}
            />
            <TrustedDevicesCard state={state} onRefresh={refreshAdmin} />
          </section>
        )}
      </main>
    </>
  );
}

export function App() {
  return (
    <ToastProvider>
      <AdminAppInner />
    </ToastProvider>
  );
}
