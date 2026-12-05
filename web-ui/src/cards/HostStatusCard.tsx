import { api, apiPost } from '../api';
import { useToast } from '../components/Toast';
import type { AdminState } from '../types';
import { fmtUptime } from '../utils/format';

interface HostStatusCardProps {
  state: AdminState;
  showLogout: boolean;
  onRefresh: () => Promise<void>;
  onLoggedOut: () => void;
}

export function HostStatusCard({ state, showLogout, onRefresh, onLoggedOut }: HostStatusCardProps) {
  const showToast = useToast();
  const h = state.host;
  const s = state.settings;
  const debugOn = !!(h.debug_logging_enabled ?? h.debug_enabled);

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

  const adminLogout = async () => {
    await apiPost('/api/admin/logout', {});
    onLoggedOut();
  };

  const authSessions = (state.sessions || []).filter((x) => x.authorized).length;
  const onlineViewers = (state.web_viewers || []).length;
  const modeLabel = s.ipad_screen_mode === 'main' ? '镜像主屏' : '独立扩展屏';
  const transports = [h.usb !== false ? 'USB' : '', s.wifi_enabled ? 'Wi-Fi' : '']
    .filter(Boolean)
    .join(' + ') || '仅网页';

  return (
    <div class="card" id="hostStatusCard">
      <h2>
        <span>系统信息与诊断</span>
        <div class="row">
          <button
            type="button"
            id="btnToggleDebug"
            class={debugOn ? 'warn' : undefined}
            onClick={() => void toggleDebug()}
          >
            调试日志: {debugOn ? '开' : '关'}
          </button>
          <button type="button" onClick={() => void downloadDebugBundle()}>导出诊断包</button>
          <button type="button" onClick={() => void onRefresh()}>立即刷新</button>
          {showLogout && (
            <button type="button" id="btnAdminLogout" onClick={() => void adminLogout()}>退出登录</button>
          )}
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
              {s.low_power ? '极简省电模式运行中' : '正常运行'}
            </div>
          </div>
        </div>
        <div class="stat">
          <div class="label">实时连接</div>
          <div class="val">
            iPad {authSessions} 台 · 网页 {onlineViewers} 位
            <div style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
              输入控制：{s.allow_input ? '已开启' : '仅显示'}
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
    </div>
  );
}
