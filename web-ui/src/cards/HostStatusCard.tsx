import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { useToast } from '../components/Toast';
import type { AdminState, SystemOpStatus } from '../types';
import { fmtUptime } from '../utils/format';

interface HostStatusCardProps {
  state: AdminState;
  showLogout?: boolean;
  onRefresh: () => Promise<void>;
  onLoggedOut?: () => void;
}

function daemonManagerLabel(mgr: string): string {
  if (mgr === 'launchd') return 'macOS launchd';
  if (mgr === 'systemd') return 'Linux systemd';
  if (mgr === 'windows_service') return 'Windows 服务';
  return mgr || '后台服务';
}

export function HostStatusCard({ state, onRefresh }: HostStatusCardProps) {
  const showToast = useToast();
  const h = state.host;
  const s = state.settings;
  const debugOn = !!(h.debug_logging_enabled ?? h.debug_enabled);

  const [sysStatus, setSysStatus] = useState<SystemOpStatus | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [submittingOp, setSubmittingOp] = useState(false);
  const [waitingReconnect, setWaitingReconnect] = useState(false);
  const [localBanner, setLocalBanner] = useState<{ text: string; kind: '' | 'ok' | 'warn' | 'err' }>({
    text: '',
    kind: '',
  });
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

      pollTimerRef.current = window.setInterval(() => {
        void (async () => {
          const elapsed = Date.now() - startedRestartAtRef.current;
          try {
            const res = await fetch('/api/admin/system/status', {
              credentials: 'same-origin',
              cache: 'no-store',
            });
            if (!res.ok) {
              sawOfflineRef.current = true;
              return;
            }
            const next = (await res.json()) as SystemOpStatus;
            setSysStatus(next);

            if (next.op_state === 'updating') {
              setLocalBanner({ text: next.message || '正在升级...', kind: 'warn' });
              return;
            }
            if (next.op_state === 'restarting') {
              setWaitingReconnect(true);
              setLocalBanner({
                text: next.message || '正在重启守护进程，等待服务重新上线...',
                kind: 'warn',
              });
              // Safety cap: if restart never disconnects within 30s (e.g. mock or slow launchctl), stop spinning.
              if (elapsed > 30_000) {
                stopPolling();
                setWaitingReconnect(false);
                setLocalBanner({ text: '等待重启超时，请点击顶部「刷新」确认服务状态', kind: 'warn' });
              }
              return;
            }
            if (next.op_state === 'error') {
              stopPolling();
              setWaitingReconnect(false);
              const errMsg = next.last_error || next.message || '操作失败';
              setLocalBanner({ text: errMsg, kind: 'err' });
              showToast(errMsg, 'err');
              return;
            }
            if (next.op_state === 'done') {
              stopPolling();
              setWaitingReconnect(false);
              setLocalBanner({ text: next.message || '操作已完成', kind: 'ok' });
              showToast(next.message || '操作已完成', 'ok');
              await onRefresh();
              return;
            }
            // Service came back up cleanly as a fresh process (`op_state === 'idle'`).
            if (
              sawOfflineRef.current ||
              next.current_version !== prevVersionRef.current ||
              (expectRestart && elapsed >= 1500)
            ) {
              stopPolling();
              setWaitingReconnect(false);
              const okMsg =
                next.current_version !== prevVersionRef.current
                  ? `守护进程已重启并升级至 v${next.current_version}`
                  : '守护进程已重启并重新上线';
              setLocalBanner({ text: okMsg, kind: 'ok' });
              showToast(okMsg, 'ok');
              await onRefresh();
            }
          } catch {
            // Expected while the daemon stops and boots back up.
            sawOfflineRef.current = true;
            setWaitingReconnect(true);
            setLocalBanner({ text: '守护进程正在重启，等待服务重新上线...', kind: 'warn' });
            if (elapsed > 45_000) {
              stopPolling();
              setWaitingReconnect(false);
              setLocalBanner({ text: '守护进程重启等待超时，请稍后手动刷新页面', kind: 'err' });
            }
          }
        })();
      }, 1200);
    },
    [h.version, onRefresh, showToast, stopPolling],
  );

  const checkForUpdates = async () => {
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
        const msg = `发现新版本 v${st.latest_version}（当前 v${st.current_version}）`;
        setLocalBanner({ text: msg, kind: 'warn' });
        showToast(msg, 'info');
      } else {
        const msg = st?.message || `当前已是最新版本：v${h.version}`;
        setLocalBanner({ text: msg, kind: 'ok' });
        showToast(msg, 'ok');
      }
    } finally {
      setCheckingUpdate(false);
    }
  };

  const runSelfUpdate = async () => {
    if (submittingOp) return;
    setSubmittingOp(true);
    setLocalBanner({ text: '正在启动升级任务...', kind: 'warn' });
    try {
      const r = await apiPost<{ status?: SystemOpStatus; mock?: boolean }>('/api/admin/system/update', {
        migrate: true,
        restart: true,
        force: false,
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
  };

  const restartDaemon = async () => {
    if (submittingOp) return;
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
  };

  const toggleDebug = async () => {
    const next = !debugOn;
    const r = await apiPost('/api/admin/debug', { enabled: next });
    if (!r.ok) {
      showToast(r.data?.error || '切换调试日志失败', 'err');
      return;
    }
    showToast(next ? '已开启运行时 DEBUG 调试日志' : '已关闭运行时 DEBUG 调试日志', 'ok');
    await onRefresh();
  };

  const downloadDebugBundle = async () => {
    const r = await api('/api/admin/debug/bundle');
    if (!r.ok) {
      showToast(r.data?.error || '导出诊断包失败', 'err');
      return;
    }
    const blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `idis-debug-bundle-${Math.floor(Date.now() / 1000)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('已导出诊断包 JSON', 'ok');
  };

  const authSessions = (state.sessions || []).filter((x) => x.authorized).length;
  const onlineViewers = (state.web_viewers || []).length;
  const modeLabel = s.ipad_screen_mode === 'main'
    ? (s.ipad_mirror_screen && s.ipad_mirror_screen !== 'main' ? '镜像指定屏幕' : '镜像主屏')
    : '独立扩展屏';
  const transports = [h.usb !== false ? 'USB' : '', s.wifi_enabled ? 'Wi-Fi' : '']
    .filter(Boolean)
    .join(' + ') || '仅网页';

  const opBusy =
    checkingUpdate ||
    submittingOp ||
    waitingReconnect ||
    sysStatus?.op_state === 'updating' ||
    sysStatus?.op_state === 'restarting';
  const daemonInstalled = !!sysStatus?.daemon_installed;
  const updateAvail = !!sysStatus?.update_available && !!sysStatus?.latest_version;
  const bannerText = localBanner.text || (sysStatus?.op_state === 'updating' || sysStatus?.op_state === 'restarting' ? sysStatus.message : '');
  const bannerKind = localBanner.kind || (sysStatus?.op_state === 'error' ? 'err' : sysStatus?.op_state === 'done' ? 'ok' : '');

  return (
    <div class="card" id="hostStatusCard">
      <h2>
        <span>系统信息与诊断</span>
        <div class="row">
          <button
            type="button"
            id="btnToggleDebug"
            class={`switch-btn ${debugOn ? 'warn' : ''}`}
            onClick={() => void toggleDebug()}
          >
            <span class="switch-dot" />
            调试日志：{debugOn ? '开' : '关'}
          </button>
          <button type="button" onClick={() => void downloadDebugBundle()}>导出原始诊断 JSON</button>
        </div>
      </h2>
      <div class="grid" id="hostStats">
        <div class="stat">
          <div class="label">版本 / 平台</div>
          <div class="val">
            v{h.version} · {h.os}/{h.arch}
            {h.host_name && <div style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>{h.host_name}</div>}
          </div>
        </div>
        <div class="stat">
          <div class="label">接入通道 / iPad 模式</div>
          <div class="val">
            {transports} · {modeLabel}
            <div style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
              {s.low_power ? '省电模式运行中' : '正常运行'}
            </div>
          </div>
        </div>
        <div class="stat">
          <div class="label">实时连接</div>
          <div class="val">
            iPad {authSessions} 台 · 网页 {onlineViewers} 位
            <div style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
              远程控屏：{s.allow_input ? '已开启' : '仅观看'}
            </div>
          </div>
        </div>
        <div class="stat">
          <div class="label">已运行时长</div>
          <div class="val">
            {fmtUptime(h.uptime_secs)}
            <div style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
              轮询间隔 {state.polling?.admin_poll_ms || 2000}ms
            </div>
          </div>
        </div>
      </div>

      <div
        id="systemLifecycleBox"
        style={{
          marginTop: '12px',
          paddingTop: '12px',
          borderTop: '1px solid var(--border)',
          display: 'flex',
          flexDirection: 'column',
          gap: '8px',
        }}
      >
        <div class="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
          <div class="row" style={{ gap: '6px', flexWrap: 'wrap' }}>
            <strong style={{ fontSize: '13px' }}>版本升级与后台服务</strong>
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
                  ? `后台服务已注册 · ${daemonManagerLabel(sysStatus.daemon_manager)}`
                  : '未注册后台服务'}
              </span>
            )}
            {updateAvail && (
              <span class="badge warn">发现新版本 v{sysStatus?.latest_version}</span>
            )}
            {sysStatus && !updateAvail && sysStatus.latest_version && (
              <span class="badge ok">已是最新 v{sysStatus.current_version}</span>
            )}
          </div>
          <div class="row" style={{ gap: '6px', flexWrap: 'wrap' }}>
            <button
              type="button"
              id="btnCheckUpdate"
              disabled={opBusy}
              onClick={() => void checkForUpdates()}
            >
              {checkingUpdate ? '检查中...' : '检查更新'}
            </button>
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
              disabled={opBusy}
              title={
                sysStatus?.mise_managed
                  ? '通过 mise 升级 idis；如已注册守护进程将自动迁移并重启'
                  : '下载 GitHub Release 并校验 SHA-256 原地替换；如已注册守护进程将自动迁移并重启'
              }
              onConfirm={runSelfUpdate}
            />
            <ConfirmButton
              id="btnRestartDaemon"
              label={waitingReconnect || sysStatus?.op_state === 'restarting' ? '重启中...' : '重启守护进程'}
              confirmLabel="确认重启守护进程？"
              className="warn"
              disabled={opBusy || !daemonInstalled}
              title={
                daemonInstalled
                  ? `重载并重启后台守护进程（${sysStatus?.daemon_label || 'idis'}）`
                  : '未检测到已注册的后台守护进程，请先在终端运行 `idis daemon install` 注册'
              }
              onConfirm={restartDaemon}
            />
          </div>
        </div>
        {bannerText && (
          <div
            id="systemOpMsg"
            class={`msg ${bannerKind}`}
            style={{ marginTop: 0 }}
          >
            {bannerText}
          </div>
        )}
      </div>
    </div>
  );
}
