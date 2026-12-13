import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { useToast } from '../components/Toast';
import type { AdminState, ReleaseNoteEntry, SystemOpStatus } from '../types';

interface SystemLifecyclePanelProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

function daemonManagerLabel(mgr: string): string {
  if (mgr === 'launchd') return 'macOS launchd';
  if (mgr === 'systemd') return 'Linux systemd';
  if (mgr === 'windows_service') return 'Windows 服务';
  return mgr || '后台服务';
}

interface BannerState {
  text: string;
  kind: '' | 'ok' | 'warn' | 'err';
}

type ShowToast = ReturnType<typeof useToast>;

interface PollContext {
  expectRestart: boolean;
  sawOfflineRef: { current: boolean };
  startedRestartAtRef: { current: number };
  prevVersionRef: { current: string };
  stopPolling: () => void;
  setSysStatus: (s: SystemOpStatus) => void;
  setWaitingReconnect: (v: boolean) => void;
  setLocalBanner: (b: BannerState) => void;
  showToast: ShowToast;
  onRefresh: () => Promise<void>;
}

async function handlePollResponse(next: SystemOpStatus, elapsed: number, ctx: PollContext) {
  ctx.setSysStatus(next);

  if (next.op_state === 'updating') {
    ctx.setLocalBanner({ text: next.message || '正在升级...', kind: 'warn' });
    return;
  }
  if (next.op_state === 'restarting') {
    ctx.setWaitingReconnect(true);
    ctx.setLocalBanner({
      text: next.message || '正在重启守护进程，等待服务重新上线...',
      kind: 'warn',
    });
    if (elapsed > 30_000) {
      ctx.stopPolling();
      ctx.setWaitingReconnect(false);
      ctx.setLocalBanner({ text: '等待重启超时，请点击顶部「刷新」确认服务状态', kind: 'warn' });
    }
    return;
  }
  if (next.op_state === 'error') {
    ctx.stopPolling();
    ctx.setWaitingReconnect(false);
    const errMsg = next.last_error || next.message || '操作失败';
    ctx.setLocalBanner({ text: errMsg, kind: 'err' });
    ctx.showToast(errMsg, 'err');
    return;
  }
  if (next.op_state === 'done') {
    ctx.stopPolling();
    ctx.setWaitingReconnect(false);
    ctx.setLocalBanner({ text: next.message || '操作已完成', kind: 'ok' });
    ctx.showToast(next.message || '操作已完成', 'ok');
    await ctx.onRefresh();
    return;
  }
  if (
    ctx.sawOfflineRef.current ||
    next.current_version !== ctx.prevVersionRef.current ||
    (ctx.expectRestart && elapsed >= 1500)
  ) {
    ctx.stopPolling();
    ctx.setWaitingReconnect(false);
    const okMsg =
      next.current_version !== ctx.prevVersionRef.current
        ? `守护进程已重启并升级至 v${next.current_version}`
        : '守护进程已重启并重新上线';
    ctx.setLocalBanner({ text: okMsg, kind: 'ok' });
    ctx.showToast(okMsg, 'ok');
    await ctx.onRefresh();
  }
}

async function pollSystemStatusTick(ctx: PollContext) {
  const elapsed = Date.now() - ctx.startedRestartAtRef.current;
  try {
    const res = await fetch('/api/admin/system/status', {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!res.ok) {
      ctx.sawOfflineRef.current = true;
      return;
    }
    const next = (await res.json()) as SystemOpStatus;
    await handlePollResponse(next, elapsed, ctx);
  } catch {
    ctx.sawOfflineRef.current = true;
    ctx.setWaitingReconnect(true);
    ctx.setLocalBanner({ text: '守护进程正在重启，等待服务重新上线...', kind: 'warn' });
    if (elapsed > 45_000) {
      ctx.stopPolling();
      ctx.setWaitingReconnect(false);
      ctx.setLocalBanner({ text: '守护进程重启等待超时，请稍后手动刷新页面', kind: 'err' });
    }
  }
}

async function executeCheckForUpdates(
  hostVersion: string,
  setCheckingUpdate: (v: boolean) => void,
  setLocalBanner: (b: BannerState) => void,
  setSysStatus: (s: SystemOpStatus) => void,
  setNotesExpanded: (v: boolean) => void,
  showToast: ShowToast,
) {
  setCheckingUpdate(true);
  setLocalBanner({ text: '正在检查最新版本...', kind: '' });
  try {
    const r = await apiPost<{ status?: SystemOpStatus }>('/api/admin/system/check-update', {});
    if (r.data?.status) {
      setSysStatus(r.data.status);
    }
    if (!r.ok) {
      const err = r.data?.error || '检查更新失败';
      setLocalBanner({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    const st = r.data?.status;
    if (st?.update_available && st.latest_version) {
      setNotesExpanded(true);
      const msg = `发现新版本 v${st.latest_version}（当前 v${st.current_version}）`;
      setLocalBanner({ text: msg, kind: 'warn' });
      showToast(msg, 'info');
    } else {
      const msg = st?.message || `当前已是最新版本：v${hostVersion}`;
      setLocalBanner({ text: msg, kind: 'ok' });
      showToast(msg, 'ok');
    }
  } finally {
    setCheckingUpdate(false);
  }
}

async function executeSelfUpdate(
  sysStatus: SystemOpStatus | null,
  setSubmittingOp: (v: boolean) => void,
  setLocalBanner: (b: BannerState) => void,
  setSysStatus: (s: SystemOpStatus) => void,
  showToast: ShowToast,
  onRefresh: () => Promise<void>,
  startStatusPolling: (expectRestart: boolean) => void,
) {
  setSubmittingOp(true);
  const targetVersion =
    sysStatus?.update_available && sysStatus?.latest_version
      ? sysStatus.latest_version
      : undefined;
  setLocalBanner({
    text: targetVersion ? `正在启动升级任务（目标 v${targetVersion}）...` : '正在启动升级任务...',
    kind: 'warn',
  });
  try {
    const r = await apiPost<{ status?: SystemOpStatus; mock?: boolean }>('/api/admin/system/update', {
      migrate: true,
      restart: true,
      force: false,
      ...(targetVersion ? { version: targetVersion } : {}),
    });
    if (r.data?.status) {
      setSysStatus(r.data.status);
    }
    if (!r.ok) {
      const err = r.data?.error || '启动升级失败';
      setLocalBanner({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    const st = r.data?.status;
    if (st?.op_state === 'done') {
      setLocalBanner({ text: st.message || '升级任务已完成', kind: 'ok' });
      showToast(st.message || '升级任务已完成', 'ok');
      await onRefresh();
      return;
    }
    showToast('已开始后台升级，请勿关闭电源', 'info');
    startStatusPolling(false);
  } finally {
    setSubmittingOp(false);
  }
}

async function executeRestartDaemon(
  setSubmittingOp: (v: boolean) => void,
  setLocalBanner: (b: BannerState) => void,
  setSysStatus: (s: SystemOpStatus) => void,
  showToast: ShowToast,
  startStatusPolling: (expectRestart: boolean) => void,
) {
  setSubmittingOp(true);
  setLocalBanner({ text: '正在发送后台服务重启指令...', kind: 'warn' });
  try {
    const r = await apiPost<{ status?: SystemOpStatus; message?: string; mock?: boolean }>(
      '/api/admin/daemon/restart',
      { migrate: false },
    );
    if (r.data?.status) {
      setSysStatus(r.data.status);
    }
    if (!r.ok) {
      const err = r.data?.error || '重启后台服务失败';
      setLocalBanner({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    const msg = r.data?.message || '正在重启后台服务，管理页面将在数秒后自动重连...';
    setLocalBanner({ text: msg, kind: 'warn' });
    showToast(msg, 'info');
    if (!r.data?.mock) {
      startStatusPolling(true);
    }
  } finally {
    setSubmittingOp(false);
  }
}

function resolveHostSummary(h: AdminState['host'], s: AdminState['settings']) {
  const modeLabel = s.ipad_screen_mode === 'main'
    ? (s.ipad_mirror_screen && s.ipad_mirror_screen !== 'main' ? '镜像指定屏幕' : '镜像主屏')
    : '独立扩展屏';
  const transports = [h.usb !== false ? 'USB' : '', s.wifi_enabled ? 'Wi-Fi' : '']
    .filter(Boolean)
    .join(' + ') || '仅网页';
  return { modeLabel, transports };
}

function resolveReleaseEntries(sysStatus: SystemOpStatus | null): ReleaseNoteEntry[] {
  if (sysStatus?.recent_releases && sysStatus.recent_releases.length > 0) {
    return sysStatus.recent_releases;
  }
  if (sysStatus?.release_notes && sysStatus.latest_version) {
    return [
      {
        version: sysStatus.latest_version,
        tag: `v${sysStatus.latest_version}`,
        title: `v${sysStatus.latest_version}`,
        published_at: sysStatus.published_at || '',
        url: sysStatus.release_url || '',
        notes: sysStatus.release_notes,
      },
    ];
  }
  return [];
}

function resolveBanner(localBanner: BannerState, sysStatus: SystemOpStatus | null) {
  const bannerText =
    localBanner.text ||
    (sysStatus?.op_state === 'updating' || sysStatus?.op_state === 'restarting' ? sysStatus.message : '');
  const bannerKind =
    localBanner.kind ||
    (sysStatus?.op_state === 'error' ? 'err' : sysStatus?.op_state === 'done' ? 'ok' : '');
  return { bannerText, bannerKind };
}

function HostIdentityBadges({
  h,
  transports,
  modeLabel,
  sysStatus,
  daemonInstalled,
  updateAvail,
}: {
  h: AdminState['host'];
  transports: string;
  modeLabel: string;
  sysStatus: SystemOpStatus | null;
  daemonInstalled: boolean;
  updateAvail: boolean;
}) {
  return (
    <div class="row" style={{ gap: '6px', flexWrap: 'wrap' }}>
      <strong style={{ fontSize: '13px' }}>
        v{h.version} · {h.os}/{h.arch}
      </strong>
      {h.host_name && (
        <span style={{ color: 'var(--muted)', fontSize: '12px' }}>{h.host_name}</span>
      )}
      <span class="badge info">{transports} · {modeLabel}</span>
      {sysStatus && (
        <span class={`badge ${sysStatus.mise_managed ? 'info' : ''}`}>
          {sysStatus.mise_managed
            ? `mise 管理${sysStatus.mise_tool ? ` (${sysStatus.mise_tool})` : ''}`
            : '单文件运行'}
        </span>
      )}
      {sysStatus && (
        <span class={`badge ${daemonInstalled ? 'ok' : ''}`}>
          {daemonInstalled
            ? `后台服务 · ${daemonManagerLabel(sysStatus.daemon_manager)}`
            : '未注册后台服务'}
        </span>
      )}
      {sysStatus && typeof sysStatus.macos_tcc_stable === 'boolean' && (
        <span
          class={`badge ${sysStatus.macos_tcc_stable ? 'ok' : 'warn'}`}
          title={
            sysStatus.macos_codesign_summary ||
            (sysStatus.macos_tcc_stable
              ? '已通过稳定应用包 (idis.app) + 系统信任持久签名运行，升级后自动保留录屏/辅助功能权限'
              : '在终端运行 `idis daemon codesign-setup --sudo-trust` 即可开启升级免重授权限')
          }
        >
          {sysStatus.macos_tcc_stable
            ? '升级免重授权'
            : '升级需重授权'}
        </span>
      )}
      {updateAvail && (
        <span class="badge warn">发现新版本 v{sysStatus?.latest_version}</span>
      )}
      {sysStatus && !updateAvail && sysStatus.latest_version && (
        <span class="badge ok">已是最新 v{sysStatus.current_version}</span>
      )}
    </div>
  );
}

function LifecycleActionButtons({
  sysStatus,
  opBusy,
  checkingUpdate,
  waitingReconnect,
  daemonInstalled,
  updateAvail,
  hasReleaseNotes,
  notesExpanded,
  onCheckUpdate,
  onToggleNotes,
  onRunUpdate,
  onRestartDaemon,
}: {
  sysStatus: SystemOpStatus | null;
  opBusy: boolean;
  checkingUpdate: boolean;
  waitingReconnect: boolean;
  daemonInstalled: boolean;
  updateAvail: boolean;
  hasReleaseNotes: boolean;
  notesExpanded: boolean;
  onCheckUpdate: () => Promise<void>;
  onToggleNotes: () => void;
  onRunUpdate: () => Promise<void>;
  onRestartDaemon: () => Promise<void>;
}) {
  return (
    <div class="row" style={{ gap: '6px', flexWrap: 'wrap' }}>
      <button
        type="button"
        id="btnCheckUpdate"
        style={{ padding: '4px 10px', fontSize: '12px' }}
        disabled={opBusy}
        onClick={() => void onCheckUpdate()}
      >
        {checkingUpdate ? '检查中...' : '检查更新'}
      </button>
      {hasReleaseNotes && (
        <button
          type="button"
          id="btnToggleReleaseNotes"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={onToggleNotes}
        >
          {notesExpanded ? '收起更新日志' : updateAvail ? '查看新版本日志' : '更新日志'}
        </button>
      )}
      <ConfirmButton
        id="btnRunUpdate"
        label={
          sysStatus?.op_state === 'updating'
            ? '升级中...'
            : updateAvail
              ? `一键升级至 v${sysStatus?.latest_version}`
              : '升级版本'
        }
        confirmLabel={daemonInstalled ? '确认升级并重启服务？' : '确认立即升级？'}
        className={updateAvail ? 'primary' : ''}
        style={{ padding: '4px 10px', fontSize: '12px' }}
        disabled={opBusy}
        title={
          sysStatus?.mise_managed
            ? '通过 mise 升级 idis；如已注册守护进程将自动迁移并重启'
            : '下载 GitHub Release 并校验 SHA-256 原地替换；如已注册守护进程将自动迁移并重启'
        }
        onConfirm={onRunUpdate}
      />
      <ConfirmButton
        id="btnRestartDaemon"
        label={waitingReconnect || sysStatus?.op_state === 'restarting' ? '重启中...' : '重启守护进程'}
        confirmLabel="确认重启守护进程？"
        className="warn"
        style={{ padding: '4px 10px', fontSize: '12px' }}
        disabled={opBusy || !daemonInstalled}
        title={
          daemonInstalled
            ? `重载并重启后台守护进程（${sysStatus?.daemon_label || 'idis'}）`
            : '未检测到已注册的后台守护进程，请先在终端运行 `idis daemon install` 注册'
        }
        onConfirm={onRestartDaemon}
      />
    </div>
  );
}

function ReleaseNotesPanel({
  releaseEntries,
  updateAvail,
  releaseUrl,
}: {
  releaseEntries: ReleaseNoteEntry[];
  updateAvail: boolean;
  releaseUrl?: string | null;
}) {
  return (
    <div
      id="releaseNotesPanel"
      style={{
        marginTop: '8px',
        padding: '10px 12px',
        borderRadius: '8px',
        background: 'var(--bg-soft, rgba(148,163,184,0.08))',
        border: '1px solid var(--border)',
        maxHeight: '240px',
        overflowY: 'auto',
        fontSize: '12px',
      }}
    >
      <div class="row" style={{ justifyContent: 'space-between', marginBottom: '6px', gap: '8px' }}>
        <strong style={{ fontSize: '12px' }}>
          {updateAvail
            ? '待更新版本日志'
            : '最近版本更新日志'}
        </strong>
        {releaseUrl && (
          <a
            href={releaseUrl}
            target="_blank"
            rel="noopener noreferrer"
            style={{ fontSize: '11px', color: 'var(--accent)' }}
          >
            在 GitHub 查看完整发布页 ↗
          </a>
        )}
      </div>
      {releaseEntries.map((entry) => (
        <div
          key={entry.tag || entry.version}
          style={{
            paddingTop: '6px',
            marginTop: '6px',
            borderTop: '1px solid var(--border)',
          }}
        >
          <div class="row" style={{ justifyContent: 'space-between', gap: '8px', marginBottom: '4px' }}>
            <strong>{entry.title || `v${entry.version}`}</strong>
            {entry.published_at && (
              <span style={{ color: 'var(--muted)', fontSize: '11px' }}>
                {entry.published_at.slice(0, 10)}
              </span>
            )}
          </div>
          <div
            style={{
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
              color: 'var(--muted)',
              lineHeight: 1.5,
            }}
          >
            {entry.notes || '（该版本未填写详细变更说明）'}
          </div>
        </div>
      ))}
    </div>
  );
}

/**
 * Compact host identity + version upgrade & daemon lifecycle panel embedded inside
 * MetricsDashboardCard on the System Status tab.
 */
export function SystemLifecyclePanel({ state, onRefresh }: SystemLifecyclePanelProps) {
  const showToast = useToast();
  const h = state.host;
  const s = state.settings;

  const [sysStatus, setSysStatus] = useState<SystemOpStatus | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [submittingOp, setSubmittingOp] = useState(false);
  const [waitingReconnect, setWaitingReconnect] = useState(false);
  const [notesExpanded, setNotesExpanded] = useState(false);
  const [localBanner, setLocalBanner] = useState<BannerState>({ text: '', kind: '' });
  const pollTimerRef = useRef<number | null>(null);
  const sawOfflineRef = useRef(false);
  const startedRestartAtRef = useRef(0);
  const prevVersionRef = useRef(h.version);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const loadSystemStatus = useCallback(async () => {
    const r = await api<SystemOpStatus>('/api/admin/system/status');
    if (r.ok && r.data && typeof r.data.current_version === 'string') {
      setSysStatus(r.data);
    }
  }, []);

  useEffect(() => {
    void loadSystemStatus();
    return () => stopPolling();
  }, [loadSystemStatus, stopPolling]);

  const startStatusPolling = useCallback(
    (expectRestart: boolean) => {
      stopPolling();
      sawOfflineRef.current = false;
      startedRestartAtRef.current = Date.now();
      prevVersionRef.current = h.version;
      if (expectRestart) {
        setWaitingReconnect(true);
      }

      const ctx: PollContext = {
        expectRestart,
        sawOfflineRef,
        startedRestartAtRef,
        prevVersionRef,
        stopPolling,
        setSysStatus,
        setWaitingReconnect,
        setLocalBanner,
        showToast,
        onRefresh,
      };
      pollTimerRef.current = window.setInterval(() => {
        void pollSystemStatusTick(ctx);
      }, 1200);
    },
    [h.version, onRefresh, showToast, stopPolling],
  );

  const checkForUpdates = () =>
    executeCheckForUpdates(h.version, setCheckingUpdate, setLocalBanner, setSysStatus, setNotesExpanded, showToast);

  const runSelfUpdate = async () => {
    if (submittingOp) return;
    await executeSelfUpdate(
      sysStatus,
      setSubmittingOp,
      setLocalBanner,
      setSysStatus,
      showToast,
      onRefresh,
      startStatusPolling,
    );
  };

  const restartDaemon = async () => {
    if (submittingOp) return;
    await executeRestartDaemon(setSubmittingOp, setLocalBanner, setSysStatus, showToast, startStatusPolling);
  };

  const { modeLabel, transports } = resolveHostSummary(h, s);
  const opBusy =
    checkingUpdate ||
    submittingOp ||
    waitingReconnect ||
    sysStatus?.op_state === 'updating' ||
    sysStatus?.op_state === 'restarting';
  const daemonInstalled = !!sysStatus?.daemon_installed;
  const updateAvail = !!sysStatus?.update_available && !!sysStatus?.latest_version;
  const releaseEntries = resolveReleaseEntries(sysStatus);
  const hasReleaseNotes = releaseEntries.length > 0;
  const { bannerText, bannerKind } = resolveBanner(localBanner, sysStatus);

  return (
    <div class="sub-panel" id="systemLifecycleBox" style={{ marginTop: 0, marginBottom: '12px' }}>
      <div class="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
        <HostIdentityBadges
          h={h}
          transports={transports}
          modeLabel={modeLabel}
          sysStatus={sysStatus}
          daemonInstalled={daemonInstalled}
          updateAvail={updateAvail}
        />
        <LifecycleActionButtons
          sysStatus={sysStatus}
          opBusy={opBusy}
          checkingUpdate={checkingUpdate}
          waitingReconnect={waitingReconnect}
          daemonInstalled={daemonInstalled}
          updateAvail={updateAvail}
          hasReleaseNotes={hasReleaseNotes}
          notesExpanded={notesExpanded}
          onCheckUpdate={checkForUpdates}
          onToggleNotes={() => setNotesExpanded((v) => !v)}
          onRunUpdate={runSelfUpdate}
          onRestartDaemon={restartDaemon}
        />
      </div>
      {bannerText && (
        <div id="systemOpMsg" class={`msg ${bannerKind}`} style={{ marginTop: '6px' }}>
          {bannerText}
        </div>
      )}
      {hasReleaseNotes && notesExpanded && (
        <ReleaseNotesPanel
          releaseEntries={releaseEntries}
          updateAvail={updateAvail}
          releaseUrl={sysStatus?.release_url}
        />
      )}
    </div>
  );
}
