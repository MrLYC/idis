import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from './api';
import { ActiveConnectionsCard } from './cards/ActiveConnectionsCard';
import { AutoScreenshotCard, OverviewAutoScreenshotCard } from './cards/AutoScreenshotCard';
import { BannersAndPending } from './cards/BannersAndPending';
import { CliYamlLogsCards } from './cards/CliYamlLogsCards';
import { ClusterCard } from './cards/ClusterCard';
import { DiagnosticsCard } from './cards/DiagnosticsCard';
import { EdgeGesturesCard } from './cards/EdgeGesturesCard';
import { HotkeysCard } from './cards/HotkeysCard';
import { GlobalConfigCard } from './cards/GlobalConfigCard';
import { SystemLifecyclePanel } from './cards/HostStatusCard';
import { IpadScreenCard } from './cards/IpadScreenCard';
import { LoginCard } from './cards/LoginCard';
import { LogsCard } from './cards/LogsCard';
import { MetricsDashboardCard } from './cards/MetricsDashboardCard';
import { PortsAndQrCard } from './cards/PortsAndQrCard';
import { PresetsCard } from './cards/PresetsCard';
import { TrustedDevicesCard } from './cards/TrustedDevicesCard';
import { VirtualDisplaysCard } from './cards/VirtualDisplaysCard';
import { WebScreenCard } from './cards/WebScreenCard';
import { OverviewWindowMaskGroupsCard, WindowShareCard } from './cards/WindowShareCard';
import { CollapsibleCard } from './components/CollapsibleCard';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ToastProvider, useToast } from './components/Toast';
import type { AdminState, AuthStatus } from './types';
import { closeDirectPip, useDirectPipState } from './utils/directPip';
import { fmtUptime } from './utils/format';
import { memoStateCard } from './utils/stateMemo';

// ---------------------------------------------------------------------------
// Memoized card wrappers: each card only re-renders when the state slices it
// displays change VALUE. Live streaming counters (fps/bitrate/frames/uptime/
// idle countdowns) change almost every poll tick; without value-memoization
// every poll re-renders the entire dashboard (400-row log list, window/device
// tables, SVG charts) — the dominant source of Admin tab renderer CPU/GPU load.
// ---------------------------------------------------------------------------

const MemoLogsCard = memoStateCard(LogsCard, (s) => [
  s.logs,
  s.host.debug_logging_enabled,
  s.host.debug_enabled,
]);

const MemoTrustedDevicesCard = memoStateCard(TrustedDevicesCard, (s) => [
  s.trusted_devices,
  [s.settings.trust_ttl_hours, s.settings.trust_cleanup_mins],
  [s.host.trusted_store, s.host.trust_path],
]);

const MemoWindowShareCard = memoStateCard(WindowShareCard, (s) => [
  s.windows,
  s.settings,
  s.screens,
  s.virtual_displays,
  s.web_viewers,
  s.host.supports_window_capture,
]);

const MemoOverviewWindowMaskGroupsCard = memoStateCard(OverviewWindowMaskGroupsCard, (s) => [
  s.settings.window_mask_groups,
  s.settings.privacy_blur_enabled,
  s.host.supports_window_capture,
]);

const MemoVirtualDisplaysCard = memoStateCard(VirtualDisplaysCard, (s) => [
  s.virtual_displays,
  // Project volatile per-poll session counters down to the stable fields the card renders.
  (s.sessions || []).map((x) => [x.id, x.target_screen]),
  s.settings.low_power,
  s.settings.low_power_policy,
  s.web_viewers,
  s.annotations,
  [s.host.os, s.host.capabilities, s.host.supports_virtual_display],
]);

const MemoPresetsCard = memoStateCard(PresetsCard, (s) => [
  s.presets,
  s.builtin_presets,
  s.active_preset,
]);

const MemoIpadScreenCard = memoStateCard(IpadScreenCard, (s) => [
  s.settings,
  s.video,
  s.screens,
  s.windows,
  (s.sessions || []).map((x) => [
    x.id,
    x.fingerprint,
    x.name,
    x.transport,
    x.streaming,
    x.udp_cursor,
    x.native_width,
    x.native_height,
    x.hidpi,
  ]),
  [s.host.supports_hidpi, s.host.capabilities],
]);

const MemoWebScreenCard = memoStateCard(WebScreenCard, (s) => [
  s.web_screen,
  s.web_viewers,
  s.screens,
  s.windows,
  s.video,
  s.settings,
  [s.host.supports_hidpi, s.host.supports_independent_web_screen],
]);

const MemoEdgeGesturesCard = memoStateCard(EdgeGesturesCard, (s) => [
  s.settings,
  s.presets,
  s.builtin_presets,
  s.host.os,
]);

const MemoHotkeysCard = memoStateCard(HotkeysCard, (s) => [
  s.settings,
  s.presets,
  s.annotations,
  s.cluster?.peers,
  s.host.os,
]);

const MemoClusterCard = memoStateCard(ClusterCard, (s) => [
  s.cluster,
  s.host.os,
]);

const MemoAutoScreenshotCard = memoStateCard(AutoScreenshotCard, (s) => [
  s.auto_screenshot,
  s.screens,
  s.settings,
  s.host.capabilities,
]);

const MemoOverviewAutoScreenshotCard = memoStateCard(OverviewAutoScreenshotCard, (s) => [
  s.auto_screenshot,
]);

const MemoGlobalConfigCard = memoStateCard(GlobalConfigCard, (s) => [
  s.settings,
  s.cli_config,
  s.polling,
  [s.connection.port_idle_close_secs, s.connection.tls_enabled],
  s.power_status,
  s.annotations,
  [s.host.os, s.host.capabilities],
]);

const MemoSystemLifecyclePanel = memoStateCard(SystemLifecyclePanel, (s) => [
  s.settings,
  [s.host.version, s.host.host_name, s.host.os, s.host.arch, s.host.usb],
]);

const MemoCliYamlLogsCards = memoStateCard(CliYamlLogsCards, (s) => [
  s.cli_config,
  [s.host.config_corrupt, s.host.config_path],
]);

const MemoDiagnosticsCard = memoStateCard(DiagnosticsCard, (s) => [
  s.settings,
  s.video,
]);

const MemoBannersAndPending = memoStateCard(BannersAndPending, (s) => [
  s.pending_approvals,
  s.cluster?.pending_pair_requests,
  s.web_viewers,
  s.settings.allow_input,
  [
    s.host.capabilities,
    s.host.config_corrupt,
    s.host.executable_path,
    s.host.last_capture_error,
    s.host.os,
  ],
]);

const MemoMetricsDashboardCard = memoStateCard(MetricsDashboardCard, (s) => [
  s.host.uptime_secs,
  s.host.usb,
  s.connection.wifi_enabled,
  s.connection.web_viewer_listening,
]);

type WorkspaceTab = 'overview' | 'screens' | 'display' | 'status' | 'system';

const WORKSPACE_TABS: { id: WorkspaceTab; label: string }[] = [
  { id: 'overview', label: '实时中控' },
  { id: 'screens', label: '屏幕管理' },
  { id: 'display', label: '操控手势' },
  { id: 'status', label: '系统状态' },
  { id: 'system', label: '全局配置' },
];

function parseInitialTab(): WorkspaceTab {
  if (typeof location === 'undefined') return 'overview';
  const m = location.hash.match(/tab=(overview|screens|display|status|system)/);
  return (m ? m[1] : 'overview') as WorkspaceTab;
}

type ShowToast = ReturnType<typeof useToast>;
type DirectPipState = ReturnType<typeof useDirectPipState>;

function useAdminStateSync(
  adminLoggedIn: boolean,
  pollMsRef: { current: number },
  refreshAdmin: () => Promise<void>,
) {
  useEffect(() => {
    if (!adminLoggedIn) return;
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
  }, [adminLoggedIn, pollMsRef, refreshAdmin]);
}

function deriveHeaderStatus(state: AdminState | null, auth: AuthStatus | null) {
  const debugOn = !!(state?.host.debug_logging_enabled ?? state?.host.debug_enabled ?? auth?.debug_logging_enabled);
  const serviceMode = !!(state?.host.capabilities?.secure_desktop_capture ?? state?.host.capabilities?.windows_service_mode);
  const lowPowerWebPaused = !!(
    state?.settings?.low_power &&
    (state?.settings?.low_power_policy?.pause_web_sharing ?? true)
  );
  return { debugOn, serviceMode, lowPowerWebPaused };
}

async function toggleAdminSetting(
  payload: Record<string, unknown>,
  okMsg: string,
  errMsg: string,
  showToast: ShowToast,
  refreshAdmin: () => Promise<void>,
) {
  const r = await apiPost('/api/admin/settings', payload);
  if (!r.ok) {
    showToast(r.data?.error || errMsg, 'err');
    return;
  }
  showToast(okMsg, 'ok');
  await refreshAdmin();
}

function AppHeader({
  state,
  debugOn,
  serviceMode,
  lowPowerWebPaused,
}: {
  state: AdminState | null;
  debugOn: boolean;
  serviceMode: boolean;
  lowPowerWebPaused: boolean;
}) {
  return (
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
          lowPowerWebPaused ? (
            <button
              type="button"
              class="tab"
              id="tabView"
              disabled
              aria-disabled="true"
              title="当前处于省电模式（已配置暂停网页副屏），退出省电或在全局配置中放行后可打开"
            >
              本机预览
            </button>
          ) : (
            <a
              class="tab"
              id="tabView"
              href="/view"
              target="_blank"
              rel="noopener noreferrer"
              title="打开网页副屏并设为主控（自动按 iPad 设备 → 网页主控 → 网页观众 → 主屏幕 顺序选择画面）"
              style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
            >
              本机预览
            </a>
          )
        )}
      </div>
    </header>
  );
}

function SlimStatusBar({
  state,
  auth,
  authSessions,
  onlineViewers,
  pip,
  hasGlobalPip,
  onClosePip,
  onToggleInput,
  onToggleLowPower,
  onOpenSelfCheck,
  onRefresh,
  onLogout,
}: {
  state: AdminState;
  auth: AuthStatus;
  authSessions: number;
  onlineViewers: number;
  pip: DirectPipState;
  hasGlobalPip: boolean;
  onClosePip: () => void;
  onToggleInput: () => Promise<void>;
  onToggleLowPower: () => Promise<void>;
  onOpenSelfCheck: () => void;
  onRefresh: () => Promise<void>;
  onLogout: () => Promise<void>;
}) {
  return (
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
            onClick={onClosePip}
          >
            {pip.busyScreenId && !pip.activeScreenId ? '取消画中画' : '关闭画中画'}
          </button>
        )}
        <button
          type="button"
          id="quickToggleInputBtn"
          class={`switch-btn ${state.settings.allow_input ? 'warn' : ''}`}
          title="全局允许或禁止远程键鼠控制"
          onClick={() => void onToggleInput()}
        >
          <span class="switch-dot" />
          键鼠控制：{state.settings.allow_input ? '开' : '关'}
        </button>
        <button
          type="button"
          id="quickToggleLowPowerBtn"
          class={`switch-btn ${state.settings.low_power ? 'on ok' : ''}`}
          title="极简省电模式：暂停外部网页观看并切至 15fps 省电规格"
          onClick={() => void onToggleLowPower()}
        >
          <span class="switch-dot" />
          省电模式：{state.settings.low_power ? '开' : '关'}
        </button>
        <button
          type="button"
          id="btnQuickSelfCheck"
          style={{ padding: '4px 9px', fontSize: '12px' }}
          title="打开故障因果图谱并执行一键异常自检"
          onClick={onOpenSelfCheck}
        >
          异常自检
        </button>
        <button type="button" style={{ padding: '4px 9px', fontSize: '12px' }} onClick={() => void onRefresh()}>
          刷新
        </button>
        {auth.admin_auth_required && (
          <button type="button" style={{ padding: '4px 9px', fontSize: '12px' }} onClick={() => void onLogout()}>
            退出登录
          </button>
        )}
      </div>
    </div>
  );
}

function WorkspaceTabNav({
  activeTab,
  state,
  authSessions,
  onlineViewers,
  vdCount,
  winCount,
  onSelectTab,
}: {
  activeTab: WorkspaceTab;
  state: AdminState;
  authSessions: number;
  onlineViewers: number;
  vdCount: number;
  winCount: number;
  onSelectTab: (tab: WorkspaceTab) => void;
}) {
  return (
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
            onClick={() => onSelectTab(t.id)}
          >
            <span>{t.label}</span>
            {badgeText && <span class={`badge ${hasStatusAlert ? 'err' : 'info'}`}>{badgeText}</span>}
          </button>
        );
      })}
    </nav>
  );
}

function WorkspacePanels({
  activeTab,
  state,
  syncGen,
  diagRunTrigger,
  configCardOpen,
  onConfigCardToggle,
  onRefresh,
  onRefreshAndSync,
  onOpenDisplayTab,
  onOpenScreensTab,
}: {
  activeTab: WorkspaceTab;
  state: AdminState;
  syncGen: number;
  diagRunTrigger: number;
  configCardOpen: boolean;
  onConfigCardToggle: (open: boolean) => void;
  onRefresh: () => Promise<void>;
  onRefreshAndSync: () => Promise<void>;
  onOpenDisplayTab: () => void;
  onOpenScreensTab: () => void;
}) {
  return (
    <>
      {/* Tab 1: Connections Overview */}
      <div role="tabpanel" id="panel-overview" hidden={activeTab !== 'overview'}>
        <PortsAndQrCard state={state} onRefresh={onRefresh} />
        <ActiveConnectionsCard state={state} onRefresh={onRefresh} />
        <MemoOverviewAutoScreenshotCard state={state} onRefresh={onRefresh} onOpenConfig={onOpenDisplayTab} />
        <MemoOverviewWindowMaskGroupsCard
          state={state}
          onRefresh={onRefresh}
          onOpenConfig={onOpenScreensTab}
        />
      </div>

      {/* Tab 2: Screen Management */}
      <div role="tabpanel" id="panel-screens" hidden={activeTab !== 'screens'}>
        <MemoPresetsCard state={state} onRefresh={onRefreshAndSync} />
        <MemoIpadScreenCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
        <MemoWebScreenCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
        <MemoVirtualDisplaysCard state={state} onRefresh={onRefresh} />
        <MemoWindowShareCard state={state} onRefresh={onRefresh} />
        <MemoClusterCard state={state} onRefresh={onRefresh} />
      </div>

      {/* Tab 3: Control & Gestures */}
      <div role="tabpanel" id="panel-display" hidden={activeTab !== 'display'}>
        <MemoEdgeGesturesCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
        <MemoHotkeysCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
        <MemoAutoScreenshotCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
      </div>

      {/* Tab 4: System Status (Live Metrics + Self-Check + Live Logs) */}
      <div role="tabpanel" id="panel-status" hidden={activeTab !== 'status'}>
        <MemoMetricsDashboardCard state={state} active={activeTab === 'status'} />
        <MemoDiagnosticsCard state={state} autoRunTrigger={diagRunTrigger} onSettingsApplied={onRefreshAndSync} />
        <MemoLogsCard state={state} onRefresh={onRefresh} />
      </div>

      {/* Tab 5: Global Config, Version/Daemon Lifecycle & Trust Policy */}
      <div role="tabpanel" id="panel-system" hidden={activeTab !== 'system'}>
        <MemoGlobalConfigCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
        <CollapsibleCard id="systemLifecycleCard" title="版本与后台服务">
          <MemoSystemLifecyclePanel state={state} onRefresh={onRefresh} />
        </CollapsibleCard>
        <MemoTrustedDevicesCard state={state} syncGen={syncGen} onRefresh={onRefresh} />
        <MemoCliYamlLogsCards
          state={state}
          active={activeTab === 'system'}
          configCardOpen={configCardOpen}
          onConfigCardToggle={onConfigCardToggle}
          onRefresh={onRefreshAndSync}
        />
      </div>
    </>
  );
}

function syncTabHash(tab: WorkspaceTab) {
  if (typeof history !== 'undefined' && typeof location !== 'undefined') {
    const nextHash = `#tab=${tab}`;
    if (location.hash !== nextHash) {
      try { history.replaceState(null, '', nextHash); } catch { /* ignore */ }
    }
  }
}

function computeDashboardCounts(state: AdminState | null) {
  return {
    authSessions: (state?.sessions || []).filter((x) => x.authorized).length,
    onlineViewers: (state?.web_viewers || []).length,
    vdCount: (state?.virtual_displays || []).length,
    winCount: (state?.windows || []).length,
  };
}

interface RefreshAdminRefs {
  authGenRef: { current: number };
  lastStateJsonRef: { current: string };
  pollMsRef: { current: number };
  setAuth: (updater: (prev: AuthStatus | null) => AuthStatus | null) => void;
  setState: (s: AdminState | null) => void;
}

async function fetchAdminStateOnce(reqGen: number, refs: RefreshAdminRefs) {
  const r = await api<AdminState>('/api/admin/state');
  if (refs.authGenRef.current !== reqGen) return;
  if (r.status === 401) {
    refs.authGenRef.current += 1;
    refs.lastStateJsonRef.current = '';
    void closeDirectPip();
    refs.setAuth((prev) => ({ ...(prev || { admin_auth_required: true }), admin_logged_in: false }));
    refs.setState(null);
    return;
  }
  if (r.ok && r.data && r.data.host) {
    const serialized = JSON.stringify(r.data);
    if (serialized !== refs.lastStateJsonRef.current) {
      refs.lastStateJsonRef.current = serialized;
      refs.setState(r.data);
    }
    const pollMs = Number(r.data.polling?.admin_poll_ms || r.data.settings?.polling?.admin_poll_ms || 2000);
    if (Number.isFinite(pollMs) && pollMs >= 500 && pollMs <= 30000) {
      refs.pollMsRef.current = pollMs;
    }
  }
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
    syncTabHash(tab);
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
      await fetchAdminStateOnce(reqGen, {
        authGenRef,
        lastStateJsonRef,
        pollMsRef,
        setAuth,
        setState,
      });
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

  useAdminStateSync(!!auth?.admin_logged_in, pollMsRef, refreshAdmin);

  const { debugOn, serviceMode, lowPowerWebPaused } = deriveHeaderStatus(state, auth);

  const quickToggleInput = async () => {
    if (!state) return;
    const next = !state.settings.allow_input;
    await toggleAdminSetting(
      { allow_input: next },
      next ? '已允许远程键鼠控制' : '已切换为仅观看模式',
      '切换键鼠控制失败',
      showToast,
      refreshAdmin,
    );
  };

  const quickToggleLowPower = async () => {
    if (!state) return;
    const next = !state.settings.low_power;
    await toggleAdminSetting(
      { low_power: next },
      next ? '已开启极简省电模式' : '已关闭省电模式',
      '切换省电模式失败',
      showToast,
      refreshAdmin,
    );
  };

  const handleLoggedOut = () => {
    authGenRef.current += 1;
    lastStateJsonRef.current = '';
    void closeDirectPip();
    setState(null);
    setAuth((prev) => ({ ...(prev || { admin_auth_required: true }), admin_logged_in: false }));
  };

  const openSelfCheck = useCallback(() => {
    selectTab('status');
    setDiagRunTrigger((n) => n + 1);
    requestAnimationFrame(() => {
      document.getElementById('diagnosticsCard')?.scrollIntoView({ behavior: 'smooth' });
    });
  }, [selectTab]);

  const openConfigCard = useCallback(() => {
    selectTab('system');
    setConfigCardOpen(true);
    requestAnimationFrame(() => {
      document.getElementById('configCard')?.scrollIntoView({ behavior: 'smooth' });
    });
  }, [selectTab]);

  const openDisplayTab = useCallback(() => selectTab('display'), [selectTab]);
  const openScreensTab = useCallback(() => selectTab('screens'), [selectTab]);

  const refreshAndSync = useCallback(async () => {
    await refreshAdmin();
    bumpSyncGen();
  }, [refreshAdmin, bumpSyncGen]);

  const quickLogout = async () => {
    await apiPost('/api/admin/logout', {});
    handleLoggedOut();
  };

  const { authSessions, onlineViewers, vdCount, winCount } = computeDashboardCounts(state);

  return (
    <>
      <AppHeader
        state={state}
        debugOn={debugOn}
        serviceMode={serviceMode}
        lowPowerWebPaused={lowPowerWebPaused}
      />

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
            <SlimStatusBar
              state={state}
              auth={auth}
              authSessions={authSessions}
              onlineViewers={onlineViewers}
              pip={pip}
              hasGlobalPip={hasGlobalPip}
              onClosePip={() => {
                void closeDirectPip().then(() => showToast('画中画已关闭', 'info'));
              }}
              onToggleInput={quickToggleInput}
              onToggleLowPower={quickToggleLowPower}
              onOpenSelfCheck={openSelfCheck}
              onRefresh={refreshAdmin}
              onLogout={quickLogout}
            />

            {/* Pinned banners & pending approvals stay visible across all tabs */}
            <MemoBannersAndPending
              state={state}
              onRefresh={refreshAdmin}
              onOpenConfigCard={openConfigCard}
            />

            {/* 5 Task-Oriented Workspace Tabs */}
            <WorkspaceTabNav
              activeTab={activeTab}
              state={state}
              authSessions={authSessions}
              onlineViewers={onlineViewers}
              vdCount={vdCount}
              winCount={winCount}
              onSelectTab={selectTab}
            />

            <WorkspacePanels
              activeTab={activeTab}
              state={state}
              syncGen={syncGen}
              diagRunTrigger={diagRunTrigger}
              configCardOpen={configCardOpen}
              onConfigCardToggle={setConfigCardOpen}
              onRefresh={refreshAdmin}
              onRefreshAndSync={refreshAndSync}
              onOpenDisplayTab={openDisplayTab}
              onOpenScreensTab={openScreensTab}
            />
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
