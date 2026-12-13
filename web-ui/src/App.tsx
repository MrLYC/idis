import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from './api';
import { ActiveConnectionsCard } from './cards/ActiveConnectionsCard';
import { AutoScreenshotCard } from './cards/AutoScreenshotCard';
import { BannersAndPending } from './cards/BannersAndPending';
import { CliYamlLogsCards } from './cards/CliYamlLogsCards';
import { DiagnosticsCard } from './cards/DiagnosticsCard';
import { EdgeGesturesCard } from './cards/EdgeGesturesCard';
import { HotkeysCard } from './cards/HotkeysCard';
import { GlobalConfigCard } from './cards/GlobalConfigCard';
import { IpadScreenCard } from './cards/IpadScreenCard';
import { LoginCard } from './cards/LoginCard';
import { LogsCard } from './cards/LogsCard';
import { MetricsDashboardCard } from './cards/MetricsDashboardCard';
import { PortsAndQrCard } from './cards/PortsAndQrCard';
import { PresetsCard } from './cards/PresetsCard';
import { TrustedDevicesCard } from './cards/TrustedDevicesCard';
import { VirtualDisplaysCard } from './cards/VirtualDisplaysCard';
import { WebScreenCard } from './cards/WebScreenCard';
import { WindowShareCard } from './cards/WindowShareCard';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ToastProvider, useToast } from './components/Toast';
import type { AdminState, AuthStatus } from './types';
import { closeDirectPip, useDirectPipState } from './utils/directPip';
import { fmtUptime, openScreenPreviewPopup } from './utils/format';

type WorkspaceTab = 'overview' | 'screens' | 'display' | 'status' | 'system';

const WORKSPACE_TABS: { id: WorkspaceTab; label: string }[] = [
  { id: 'overview', label: '连接与总览' },
  { id: 'screens', label: '画面与共享' },
  { id: 'display', label: '显示与手势' },
  { id: 'status', label: '系统状态' },
  { id: 'system', label: '全局配置' },
];

function parseInitialTab(): WorkspaceTab {
  if (typeof location === 'undefined') return 'overview';
  const m = location.hash.match(/tab=(overview|screens|display|status|system)/);
  return (m ? m[1] : 'overview') as WorkspaceTab;
}

function AdminAppInner() {
  const showToast = useToast();
  const pip = useDirectPipState();
  const hasGlobalPip = !!(pip.activeScreenId || pip.busyScreenId || pip.readyScreenId);
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [authError, setAuthError] = useState<string>('');
  const [state, setState] = useState<AdminState | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>(parseInitialTab);
  const [configCardOpen, setConfigCardOpen] = useState(true);
  const [diagRunTrigger, setDiagRunTrigger] = useState(0);
  const [syncGen, setSyncGen] = useState(0);
  const pollMsRef = useRef(2000);
  const refreshBusyRef = useRef(false);
  const refreshQueuedRef = useRef(false);
  const lastStateJsonRef = useRef('');
  const authGenRef = useRef(0);

  const selectTab = useCallback((tab: WorkspaceTab) => {
    setActiveTab(tab);
    if (typeof history !== 'undefined' && typeof location !== 'undefined') {
      const nextHash = `#tab=${tab}`;
      if (location.hash !== nextHash) {
        try { history.replaceState(null, '', nextHash); } catch { /* ignore */ }
      }
    }
  }, []);

  const bumpSyncGen = useCallback(() => {
    setSyncGen((g) => g + 1);
  }, []);

  const refreshAdmin = useCallback(async () => {
    if (refreshBusyRef.current) {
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
        const pollMs = Number(r.data.polling?.admin_poll_ms || r.data.settings?.polling?.admin_poll_ms || 2000);
        if (Number.isFinite(pollMs) && pollMs >= 500 && pollMs <= 30000) {
          pollMsRef.current = pollMs;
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
    const timer = window.setTimeout(() => {
      void checkAuth();
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [auth, authError, checkAuth]);

  useEffect(() => {
    if (!auth?.admin_logged_in) return;
    let cancelled = false;
    let timer: number | null = null;
    let sseConnected = false;
    let sseRefreshTimer: number | null = null;
    let es: EventSource | null = null;

    const schedule = () => {
      if (cancelled) return;
      // When SSE real-time push is active and default/relaxed polling (>=2s) is configured,
      // stretch fallback telemetry polling to 10s (keeps live FPS/bitrate fresh with 5x fewer
      // idle requests); honor explicit sub-2s high-frequency telemetry intervals and drop right
      // back to pollMsRef if SSE disconnects.
      const delay =
        sseConnected && pollMsRef.current >= 2000
          ? Math.max(pollMsRef.current, 10_000)
          : pollMsRef.current;
      timer = window.setTimeout(async () => {
        if (!document.hidden && !cancelled) {
          await refreshAdmin();
        }
        schedule();
      }, delay);
    };

    if (typeof EventSource !== 'undefined') {
      try {
        es = new EventSource('/api/admin/events');
        es.onopen = () => {
          sseConnected = true;
        };
        es.addEventListener('state', () => {
          if (cancelled || document.hidden) return;
          if (sseRefreshTimer !== null) return;
          sseRefreshTimer = window.setTimeout(() => {
            sseRefreshTimer = null;
            if (!cancelled && !document.hidden) {
              void refreshAdmin();
            }
          }, 80);
        });
        es.onerror = () => {
          sseConnected = false;
        };
      } catch {
        sseConnected = false;
      }
    }

    schedule();
    const onVis = () => {
      if (!document.hidden) void refreshAdmin();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
      if (sseRefreshTimer !== null) window.clearTimeout(sseRefreshTimer);
      if (es) {
        try { es.close(); } catch { /* ignore */ }
      }
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [auth?.admin_logged_in, refreshAdmin]);

  const debugOn = !!(state?.host.debug_logging_enabled ?? state?.host.debug_enabled ?? auth?.debug_logging_enabled);
  const serviceMode = !!(state?.host.capabilities?.secure_desktop_capture ?? state?.host.capabilities?.windows_service_mode);
  const viewerPort = state?.connection?.web_viewer_port || state?.connection?.viewer_port;
  const lowPowerWebPaused = !!(
    state?.settings?.low_power &&
    (state?.settings?.low_power_policy?.pause_web_sharing ?? true)
  );
  const viewerActive = !!(
    state?.settings?.view_token_enabled &&
    (state?.settings?.max_web_viewers ?? 0) > 0 &&
    !lowPowerWebPaused &&
    viewerPort
  );
  const viewerHref = viewerActive
    ? `${location.protocol}//${location.hostname}:${viewerPort}/view${state?.settings?.view_token ? `#token=${encodeURIComponent(state.settings.view_token)}` : ''}`
    : undefined;

  const openLocalPreview = async () => {
    if (lowPowerWebPaused) {
      showToast('当前处于省电模式（已配置暂停网页分享），退出省电或在全局配置中放行后可预览', 'warn');
      return;
    }
    const ws = state?.web_screen;
    await openScreenPreviewPopup(null, ws?.logical_width || ws?.width || 1280, ws?.logical_height || ws?.height || 720, '本机预览画面', (t, k) => showToast(t, k));
  };

  const quickToggleInput = async () => {
    if (!state) return;
    const next = !state.settings.allow_input;
    const r = await apiPost('/api/admin/settings', { allow_input: next });
    if (!r.ok) { showToast(r.data?.error || '切换远程控屏失败', 'err'); return; }
    showToast(next ? '已允许远程键鼠控屏' : '已切换为仅观看模式', 'ok');
    await refreshAdmin();
  };

  const quickToggleLowPower = async () => {
    if (!state) return;
    const next = !state.settings.low_power;
    const r = await apiPost('/api/admin/settings', { low_power: next });
    if (!r.ok) { showToast(r.data?.error || '切换省电模式失败', 'err'); return; }
    showToast(next ? '已开启极简省电模式' : '已关闭省电模式', 'ok');
    await refreshAdmin();
  };

  const handleLoggedOut = () => {
    authGenRef.current += 1;
    lastStateJsonRef.current = '';
    void closeDirectPip();
    setState(null);
    setAuth((prev) => ({ ...(prev || { admin_auth_required: true }), admin_logged_in: false }));
  };

  const openSelfCheck = () => {
    selectTab('status');
    setDiagRunTrigger((n) => n + 1);
    requestAnimationFrame(() => {
      document.getElementById('diagnosticsCard')?.scrollIntoView({ behavior: 'smooth' });
    });
  };

  const openHotkeysManager = () => {
    selectTab('display');
    requestAnimationFrame(() => {
      document.getElementById('hotkeysCard')?.scrollIntoView({ behavior: 'smooth' });
    });
  };

  const quickLogout = async () => {
    await apiPost('/api/admin/logout', {});
    handleLoggedOut();
  };

  const authSessions = (state?.sessions || []).filter((x) => x.authorized).length;
  const onlineViewers = (state?.web_viewers || []).length;
  const vdCount = (state?.virtual_displays || []).length;
  const winCount = (state?.windows || []).length;

  return (
    <>
      <header>
        <div class="brand">
          <h1 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>idis</h1>
          <span class="badge info" id="hdrVersion">
            {state ? `v${state.host.version}` : 'Web 控制端'}
          </span>
          {state?.connection?.tls_enabled && (
            <span
              class="badge ok"
              id="hdrTlsBadge"
              title={
                state.connection.tls_mode === 'tailscale'
                  ? `已启用 Tailscale 自动 HTTPS 证书${state.connection.tls_dns_name ? ` (${state.connection.tls_dns_name})` : ''}：支持 WakeLock 防熄屏、独立 Document PiP 与剪贴板 API`
                  : '已启用 HTTPS / WSS 加密传输：支持 WakeLock 防熄屏、独立 Document PiP 与剪贴板 API'
              }
            >
              {state.connection.tls_mode === 'tailscale' ? 'HTTPS · Tailscale' : 'HTTPS · TLS'}
            </span>
          )}
          {serviceMode && (
            <span class="badge ok" id="hdrServiceBadge" title="Windows 系统服务模式：支持锁屏界面观看与远程解锁">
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
          {state && (
            viewerHref ? (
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
            ) : (
              <button
                type="button"
                class="tab"
                id="tabLocalPreview"
                disabled={lowPowerWebPaused}
                title={lowPowerWebPaused ? '省电模式下已暂停本地预览（可在全局配置中调整）' : '在本机小窗预览默认网页副屏画面（不对外开放端口）'}
                onClick={() => void openLocalPreview()}
              >
                本机预览 ↗
              </button>
            )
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
            {/* Slim persistent status & 1-click quick controls bar */}
            <div class="slim-status-bar" id="slimStatusBar">
              <div class="row" style={{ gap: '8px' }}>
                <span style={{ color: 'var(--text)', fontWeight: 600 }}>
                  {state.host.host_name || `${state.host.os}/${state.host.arch}`}
                </span>
                <span class="badge info">iPad {authSessions}</span>
                <span class={`badge ${onlineViewers > 0 ? 'ok' : 'info'}`}>网页 {onlineViewers}</span>
                <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
                  已运行 {fmtUptime(state.host.uptime_secs)}
                </span>
              </div>
              <div class="row" style={{ gap: '6px' }}>
                {hasGlobalPip && (
                  <button
                    type="button"
                    id="btnGlobalClosePip"
                    class="pip-on"
                    style={{ padding: '4px 10px', fontSize: '12px', fontWeight: 600 }}
                    title={`立即关闭当前画中画${pip.label ? `（${pip.label}）` : ''}并停止推流`}
                    onClick={() => {
                      void closeDirectPip().then(() => showToast('画中画已关闭', 'info'));
                    }}
                  >
                    {pip.busyScreenId && !pip.activeScreenId ? '✕ 取消画中画' : '✕ 关闭画中画'}
                  </button>
                )}
                <button
                  type="button"
                  id="quickToggleInputBtn"
                  class={`switch-btn ${state.settings.allow_input ? 'warn' : ''}`}
                  title="全局允许或禁止远程键鼠控制"
                  onClick={() => void quickToggleInput()}
                >
                  <span class="switch-dot" />
                  远程控屏：{state.settings.allow_input ? '开' : '关'}
                </button>
                <button
                  type="button"
                  id="quickToggleLowPowerBtn"
                  class={`switch-btn ${state.settings.low_power ? 'on ok' : ''}`}
                  title="极简省电模式：暂停外部网页观看并切至 15fps 省电规格"
                  onClick={() => void quickToggleLowPower()}
                >
                  <span class="switch-dot" />
                  省电模式：{state.settings.low_power ? '开' : '关'}
                </button>
                <button
                  type="button"
                  id="btnQuickSelfCheck"
                  style={{ padding: '4px 9px', fontSize: '12px' }}
                  title="打开故障因果图谱并执行一键异常自检"
                  onClick={openSelfCheck}
                >
                  🩺 异常自检
                </button>
                <button type="button" style={{ padding: '4px 9px', fontSize: '12px' }} onClick={() => void refreshAdmin()}>
                  刷新
                </button>
                {auth.admin_auth_required && (
                  <button type="button" style={{ padding: '4px 9px', fontSize: '12px' }} onClick={() => void quickLogout()}>
                    退出登录
                  </button>
                )}
              </div>
            </div>

            {/* Pinned banners & pending approvals stay visible across all tabs */}
            <BannersAndPending
              state={state}
              onRefresh={refreshAdmin}
              onOpenConfigCard={() => {
                selectTab('system');
                setConfigCardOpen(true);
                requestAnimationFrame(() => {
                  document.getElementById('configCard')?.scrollIntoView({ behavior: 'smooth' });
                });
              }}
            />

            {/* 5 Task-Oriented Workspace Tabs */}
            <nav class="workspace-tabs" id="workspaceTabs" role="tablist" aria-label="功能分区">
              {WORKSPACE_TABS.map((t) => {
                const isAct = activeTab === t.id;
                const hasStatusAlert = t.id === 'status' && !!(state.host.last_capture_error || state.host.config_corrupt);
                const badgeText = t.id === 'overview' && (authSessions + onlineViewers) > 0
                  ? `${authSessions + onlineViewers}`
                  : t.id === 'screens' && (vdCount + winCount) > 0
                    ? `${vdCount + winCount}`
                    : hasStatusAlert
                      ? '异常'
                      : '';
                return (
                  <button
                    key={t.id}
                    type="button"
                    role="tab"
                    id={`wsTab-${t.id}`}
                    data-tab={t.id}
                    class={`workspace-tab${isAct ? ' active' : ''}`}
                    aria-selected={isAct ? 'true' : 'false'}
                    onClick={() => selectTab(t.id)}
                  >
                    <span>{t.label}</span>
                    {badgeText && <span class={`badge ${hasStatusAlert ? 'err' : 'info'}`}>{badgeText}</span>}
                  </button>
                );
              })}
            </nav>

            {/* Tab 1: Connections & Overview */}
            <div role="tabpanel" id="panel-overview" hidden={activeTab !== 'overview'}>
              <PortsAndQrCard state={state} onRefresh={refreshAdmin} />
              <ActiveConnectionsCard state={state} onRefresh={refreshAdmin} onOpenHotkeys={openHotkeysManager} />
            </div>

            {/* Tab 2: Screens & Sharing (Window Share + Virtual Displays + Auto Screenshot) */}
            <div role="tabpanel" id="panel-screens" hidden={activeTab !== 'screens'}>
              <WindowShareCard state={state} onRefresh={refreshAdmin} />
              <VirtualDisplaysCard state={state} onRefresh={refreshAdmin} />
              <AutoScreenshotCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            </div>

            {/* Tab 3: Display & Gestures (Presets + iPad + Web Screen + Edge Gestures) */}
            <div role="tabpanel" id="panel-display" hidden={activeTab !== 'display'}>
              <PresetsCard
                state={state}
                onRefresh={async () => {
                  await refreshAdmin();
                  bumpSyncGen();
                }}
              />
              <IpadScreenCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
              <WebScreenCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
              <EdgeGesturesCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
              <HotkeysCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
            </div>

            {/* Tab 4: System Status (Host Overview & Lifecycle + Live Metrics + Self-Check + Live Logs) */}
            <div role="tabpanel" id="panel-status" hidden={activeTab !== 'status'}>
              <MetricsDashboardCard state={state} active={activeTab === 'status'} onRefresh={refreshAdmin} />
              <DiagnosticsCard
                state={state}
                autoRunTrigger={diagRunTrigger}
                onSettingsApplied={async () => {
                  await refreshAdmin();
                  bumpSyncGen();
                }}
              />
              <LogsCard state={state} onRefresh={refreshAdmin} />
            </div>

            {/* Tab 5: Global Config & Trust Policy */}
            <div role="tabpanel" id="panel-system" hidden={activeTab !== 'system'}>
              <GlobalConfigCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
              <TrustedDevicesCard state={state} syncGen={syncGen} onRefresh={refreshAdmin} />
              <CliYamlLogsCards
                state={state}
                active={activeTab === 'system'}
                configCardOpen={configCardOpen}
                onConfigCardToggle={setConfigCardOpen}
                onRefresh={async () => {
                  await refreshAdmin();
                  bumpSyncGen();
                }}
              />
            </div>
          </section>
        )}
      </main>
    </>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <AdminAppInner />
      </ToastProvider>
    </ErrorBoundary>
  );
}
