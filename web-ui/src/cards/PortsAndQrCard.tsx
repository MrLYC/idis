import { useMemo, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState } from '../types';
import { copyText, fmtIdleCountdown } from '../utils/format';

interface PortsAndQrCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

const IDLE_PRESETS = [
  { value: 0, label: '关闭' },
  { value: 300, label: '5 分钟' },
  { value: 900, label: '15 分钟' },
  { value: 1800, label: '30 分钟' },
];

export function PortsAndQrCard({ state, onRefresh }: PortsAndQrCardProps) {
  const showToast = useToast();
  const c = state.connection || {};
  const s = state.settings;

  const idleDraft = useServerDraft({
    secs: String(s.port_idle_close_secs ?? c.port_idle_close_secs ?? 0),
  });
  const [newToken, setNewToken] = useState('');
  const [tokenMsg, setTokenMsg] = useState<{ text: string; kind: 'ok' | 'err' | '' }>({ text: '', kind: '' });
  const [includeTokenInQr, setIncludeTokenInQr] = useState(true);
  const [selectedWebIdx, setSelectedWebIdx] = useState(0);
  const [selectedWifiIdx, setSelectedWifiIdx] = useState(0);

  const parsedIdleSecs = Number(idleDraft.draft.secs);
  const activeIdleChip = Number.isInteger(parsedIdleSecs) && IDLE_PRESETS.some((p) => p.value === parsedIdleSecs)
    ? parsedIdleSecs
    : -1;

  const savePortIdleClose = async () => {
    const val = Number(idleDraft.draft.secs);
    if (!Number.isInteger(val) || val < 0 || val > 86400) {
      showToast('端口空闲自动关闭需在 0 ~ 86400 秒之间', 'err');
      return;
    }
    const r = await apiPost('/api/admin/settings', { port_idle_close_secs: val });
    if (!r.ok) {
      showToast(r.data?.error || '保存端口空闲自动关闭失败', 'err');
      return;
    }
    idleDraft.markSaved({ secs: String(val) });
    showToast(val === 0 ? '已关闭端口空闲自动关闭' : `端口空闲自动关闭已设为 ${fmtIdleCountdown(val)}`, 'ok');
    await onRefresh();
  };

  const setViewToken = async () => {
    const tok = newToken.trim();
    if (tok.length < 4) {
      setTokenMsg({ text: '观看口令长度至少 4 位', kind: 'err' });
      return;
    }
    const r = await apiPost('/api/admin/settings', { view_token: tok });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '保存口令失败', kind: 'err' });
      return;
    }
    setNewToken('');
    setTokenMsg({ text: '观看口令已更新', kind: 'ok' });
    showToast('网页观看口令已更新', 'ok');
    await onRefresh();
  };

  const rotateViewToken = async () => {
    const r = await apiPost<{ view_token?: string }>('/api/admin/settings', { rotate_view_token: true });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '随机生成口令失败', kind: 'err' });
      return;
    }
    setTokenMsg({ text: '已生成新的随机观看口令', kind: 'ok' });
    showToast('已生成新的随机观看口令', 'ok');
    await onRefresh();
  };

  const disableViewToken = async () => {
    const r = await apiPost('/api/admin/settings', { disable_view_token: true });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '关闭观看口令失败', kind: 'err' });
      return;
    }
    setTokenMsg({ text: '已关闭网页观看口令', kind: 'ok' });
    showToast('已关闭网页观看口令', 'warn');
    await onRefresh();
  };

  const toggleWifi = async () => {
    const next = !c.wifi_enabled;
    const r = await apiPost('/api/admin/settings', { wifi_enabled: next });
    if (!r.ok) {
      showToast(r.data?.error || '切换 Wi-Fi 端口失败', 'err');
      return;
    }
    showToast(next ? '已开启 iPad Wi-Fi 监听端口' : '已关闭 iPad Wi-Fi 监听端口', 'ok');
    await onRefresh();
  };

  const webBaseUrls = useMemo(() => {
    const raw = (includeTokenInQr && s.view_token_enabled && c.web_viewer_token_urls?.length)
      ? c.web_viewer_token_urls
      : (c.web_viewer_urls || c.web_urls || []);
    const hostPort = c.web_viewer_port || c.viewer_port;
    const curHost = typeof location !== 'undefined' ? location.hostname : '';
    const list = [...raw];
    if (hostPort && curHost && curHost !== '127.0.0.1' && curHost !== 'localhost') {
      const qs = includeTokenInQr && s.view_token_enabled && s.view_token
        ? `?token=${encodeURIComponent(s.view_token)}`
        : '';
      const domainUrl = `${location.protocol}//${curHost}:${hostPort}/view${qs}`;
      if (!list.includes(domainUrl)) list.unshift(domainUrl);
    }
    return list;
  }, [c.web_viewer_token_urls, c.web_viewer_urls, c.web_urls, c.web_viewer_port, c.viewer_port, includeTokenInQr, s.view_token_enabled, s.view_token]);

  const activeWebUrl = webBaseUrls[Math.min(selectedWebIdx, Math.max(0, webBaseUrls.length - 1))] || '';
  const wifiEndpoints = useMemo(() => {
    const raw = c.wifi_endpoints || [];
    if (raw.length > 0) return raw;
    const tp = c.wifi_telemetry_port || c.wifi_tcp_port;
    const dp = c.wifi_data_port || c.wifi_udp_port;
    return (c.lan_ips || []).map((ip) => (tp && dp ? `${ip}:${tp}/${dp}` : ip));
  }, [c.wifi_endpoints, c.wifi_telemetry_port, c.wifi_tcp_port, c.wifi_data_port, c.wifi_udp_port, c.lan_ips]);
  const activeWifiEp = wifiEndpoints[Math.min(selectedWifiIdx, Math.max(0, wifiEndpoints.length - 1))] || '';

  const lanIps = c.lan_ips || [];
  const webIdleRem = Number(c.web_viewer_idle_remaining_secs || 0);
  const wifiIdleRem = Number(c.wifi_idle_remaining_secs || 0);

  return (
    <div class="card">
      <h2>
        <span>接入端口与连接二维码</span>
        <span style={{ color: 'var(--muted)', fontSize: '12px' }} id="lanIpsSummary">
          {lanIps.length > 0 ? `局域网 IP：${lanIps.join(' · ')}` : '仅本机回环'}
        </span>
      </h2>

      <div
        class="row"
        style={{
          justifyContent: 'space-between',
          gap: '8px',
          padding: '8px 12px',
          marginBottom: '10px',
          border: '1px solid var(--border)',
          borderRadius: '10px',
          background: 'rgba(15,23,42,0.45)',
        }}
      >
        <div class="row" style={{ gap: '8px' }}>
          <span style={{ fontSize: '12px', color: 'var(--text)', fontWeight: 600 }}>端口空闲自动关闭</span>
          <SkuChips
            id="portIdleChips"
            options={IDLE_PRESETS}
            selected={activeIdleChip}
            onSelect={(v) => idleDraft.patchDraft({ secs: String(v) })}
          />
          <input
            id="portIdleCloseInput"
            type="number"
            min={0}
            max={86400}
            style={{ width: '76px', minWidth: '74px', padding: '4px 8px', fontSize: '12px' }}
            value={idleDraft.draft.secs}
            title="网页副屏与 iPad Wi-Fi 端口无连接超时秒数，0 表示不自动关闭"
            onInput={(e) => idleDraft.patchDraft({ secs: (e.currentTarget as HTMLInputElement).value })}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void savePortIdleClose();
            }}
          />
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
          <button
            type="button"
            class={`primary${idleDraft.dirty ? ' pulse' : ''}`}
            style={{ padding: '4px 10px', fontSize: '12px' }}
            onClick={() => void savePortIdleClose()}
          >
            保存
          </button>
          {idleDraft.dirty && (
            <button type="button" style={{ padding: '4px 8px', fontSize: '12px' }} onClick={idleDraft.reset}>
              放弃
            </button>
          )}
        </div>
        <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
          无活跃连接超时后自动关闭网页与 iPad Wi-Fi 监听端口（0 = 不自动关闭）
        </span>
      </div>

      <div class="conn-grid">
        {/* Web Viewer Card */}
        <div class="conn-card" id="viewerConnCard">
          <div class="conn-meta">
            <div class="conn-head">
              <div class="row" style={{ gap: '6px' }}>
                <span class="conn-title">网页观看口令</span>
                <span id="viewTokenBadge" class={`badge ${s.view_token_enabled ? 'ok' : 'err'}`}>
                  {s.view_token_enabled ? `已开启 (${s.view_token || '已隐藏'})` : '未配置'}
                </span>
                {webIdleRem > 0 && (
                  <span class="badge warn" title="无观看连接将自动关闭端口">
                    空闲倒计时 {fmtIdleCountdown(webIdleRem)}
                  </span>
                )}
              </div>
            </div>

            <div id="viewerLinksBox">
              {activeWebUrl ? (
                <>
                  {webBaseUrls.length > 1 && (
                    <div class="row" style={{ marginBottom: '6px' }}>
                      <select
                        value={String(selectedWebIdx)}
                        style={{ fontSize: '12px', padding: '4px 8px', maxWidth: '100%' }}
                        onChange={(e) => setSelectedWebIdx(Number((e.currentTarget as HTMLSelectElement).value))}
                      >
                        {webBaseUrls.map((u, idx) => (
                          <option key={u} value={String(idx)}>{u}</option>
                        ))}
                      </select>
                    </div>
                  )}
                  <div class="conn-ep">
                    <code>{activeWebUrl}</code>
                    <button
                      type="button"
                      style={{ padding: '4px 8px', fontSize: '12px' }}
                      onClick={() => copyText(activeWebUrl, () => showToast('已复制网页观看链接', 'ok'))}
                    >
                      复制
                    </button>
                    <a class="btn-link" href={activeWebUrl} target="_blank" rel="noopener" style={{ padding: '4px 8px', fontSize: '12px' }}>
                      打开 ↗
                    </a>
                  </div>
                  {s.view_token_enabled && (
                    <label style={{ fontSize: '12px', color: 'var(--muted)', display: 'inline-flex', alignItems: 'center', gap: '4px', cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={includeTokenInQr}
                        onChange={(e) => setIncludeTokenInQr((e.currentTarget as HTMLInputElement).checked)}
                      />
                      链接与二维码附带免输口令参数
                    </label>
                  )}
                </>
              ) : (
                <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
                  {s.max_web_viewers === 0
                    ? '当前网页观看上限为 0（仅管理员本地预览可用）。调大上限并配置口令后将自动生成观看链接。'
                    : '尚未配置观看口令或观看端口未开启。'}
                </div>
              )}
            </div>

            <div class="conn-subbox">
              <div class="row" style={{ gap: '6px' }}>
                <input
                  id="newViewToken"
                  type="text"
                  placeholder="自定义口令（至少 4 位）"
                  style={{ minWidth: '130px', flex: 1, padding: '5px 8px', fontSize: '12px' }}
                  value={newToken}
                  onInput={(e) => setNewToken((e.currentTarget as HTMLInputElement).value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void setViewToken();
                  }}
                />
                <button type="button" class="primary" style={{ padding: '5px 9px', fontSize: '12px' }} onClick={() => void setViewToken()}>
                  保存口令
                </button>
                <button type="button" class="ok" style={{ padding: '5px 9px', fontSize: '12px' }} onClick={() => void rotateViewToken()}>
                  随机生成
                </button>
                {s.view_token_enabled && (
                  <ConfirmButton
                    label="关闭观看"
                    confirmLabel="确认关闭观看？"
                    onConfirm={disableViewToken}
                  />
                )}
              </div>
              {tokenMsg.text && <div id="viewTokenMsg" class={`msg ${tokenMsg.kind}`} style={{ marginTop: 0 }}>{tokenMsg.text}</div>}
            </div>
          </div>

          <div id="viewerQrSlot" class="qr-col">
            {activeWebUrl ? (
              <>
                <div class="qr-box">
                  <img
                    src={`/api/admin/qr?format=svg&text=${encodeURIComponent(activeWebUrl)}`}
                    alt="网页观看二维码"
                    style={{ width: '100%', height: '100%' }}
                  />
                </div>
                <div class="qr-caption">手机/平板扫码观看网页副屏</div>
              </>
            ) : (
              <div class="qr-box empty">
                <span>未启用网页观看</span>
              </div>
            )}
          </div>
        </div>

        {/* iPad Wi-Fi Card */}
        <div class="conn-card" id="wifiConnCard">
          <div class="conn-meta">
            <div class="conn-head">
              <div class="row" style={{ gap: '6px' }}>
                <span class="conn-title">iPad Wi-Fi 无线投屏</span>
                <span class={`badge ${c.wifi_enabled ? 'ok' : 'warn'}`}>
                  {c.wifi_enabled ? '监听中' : '已关闭'}
                </span>
                {wifiIdleRem > 0 && (
                  <span class="badge warn">空闲倒计时 {fmtIdleCountdown(wifiIdleRem)}</span>
                )}
              </div>
              <button
                type="button"
                class={c.wifi_enabled ? 'warn' : 'ok'}
                style={{ padding: '4px 10px', fontSize: '12px' }}
                onClick={() => void toggleWifi()}
              >
                {c.wifi_enabled ? '关闭 Wi-Fi 端口' : '开启 Wi-Fi 端口'}
              </button>
            </div>

            {c.wifi_enabled && activeWifiEp ? (
              <>
                {wifiEndpoints.length > 1 && (
                  <div class="row">
                    <select
                      value={String(selectedWifiIdx)}
                      style={{ fontSize: '12px', padding: '4px 8px', maxWidth: '100%' }}
                      onChange={(e) => setSelectedWifiIdx(Number((e.currentTarget as HTMLSelectElement).value))}
                    >
                      {wifiEndpoints.map((ep, idx) => (
                        <option key={ep} value={String(idx)}>{ep}</option>
                      ))}
                    </select>
                  </div>
                )}
                <div class="conn-ep">
                  <code>{activeWifiEp}</code>
                  <button
                    type="button"
                    style={{ padding: '4px 8px', fontSize: '12px' }}
                    onClick={() => copyText(activeWifiEp, () => showToast('已复制 Wi-Fi 地址', 'ok'))}
                  >
                    复制
                  </button>
                </div>
                <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
                  支持 iPad 客户端局域网自动发现（Bonjour/mDNS）或手动填入上方地址直连。
                </div>
              </>
            ) : (
              <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
                Wi-Fi 监听当前已关闭（USB 有线连接仍随时可用）。如需无线连 iPad，请点击右上角开启。
              </div>
            )}
          </div>

          <div class="qr-col">
            {c.wifi_enabled && activeWifiEp ? (
              <>
                <div class="qr-box">
                  <img
                    src={`/api/admin/qr?format=svg&text=${encodeURIComponent(activeWifiEp)}`}
                    alt="iPad Wi-Fi 连接二维码"
                    style={{ width: '100%', height: '100%' }}
                  />
                </div>
                <div class="qr-caption">Wi-Fi 地址二维码</div>
              </>
            ) : (
              <div class="qr-box empty">
                <span>Wi-Fi 未开启</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
