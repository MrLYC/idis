import { useEffect, useMemo, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState } from '../types';
import { copyText, fmtIdleCountdown } from '../utils/format';

interface PortsAndQrCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const IDLE_PRESETS = [
  { value: 0, label: '关闭' },
  { value: 300, label: '5 分钟' },
  { value: 900, label: '15 分钟' },
  { value: 1800, label: '30 分钟' },
  { value: 3600, label: '1 小时' },
];

/**
 * Renders a QR code as an `<img>` without leaking secrets in GET URL query strings:
 * uses server-supplied inline SVG when available, otherwise fetches via `POST /api/admin/qr`.
 */
function QrImage({ text, preRenderedSvg, alt }: { text: string; preRenderedSvg?: string | null; alt: string }) {
  const [fetchedSvg, setFetchedSvg] = useState<string>('');
  const [fetchedFor, setFetchedFor] = useState<string>('');

  useEffect(() => {
    if (!text || preRenderedSvg) return;
    if (fetchedFor === text && fetchedSvg) return;
    let cancelled = false;
    void apiPost<{ svg?: string }>('/api/admin/qr', { text }).then((r) => {
      if (!cancelled && r.ok && r.data?.svg) {
        setFetchedSvg(r.data.svg);
        setFetchedFor(text);
      }
    });
    return () => { cancelled = true; };
  }, [text, preRenderedSvg, fetchedFor, fetchedSvg]);

  const svg = preRenderedSvg || (fetchedFor === text ? fetchedSvg : '');
  if (!svg) {
    return (
      <div style={{ fontSize: '11px', color: 'var(--muted)', textAlign: 'center' }}>
        生成二维码中...
      </div>
    );
  }
  return (
    <img
      src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`}
      alt={alt}
      style={{ width: '100%', height: '100%' }}
    />
  );
}

export function PortsAndQrCard({ state, syncGen = 0, onRefresh }: PortsAndQrCardProps) {
  const showToast = useToast();
  const c = state.connection || {};
  const s = state.settings;

  const idleDraft = useServerDraft({
    secs: String(s.port_idle_close_secs ?? c.port_idle_close_secs ?? 0),
  }, syncGen);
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
    const autoOpen = !s.low_power && s.max_web_viewers === 0;
    const payload: Record<string, unknown> = { view_token: tok };
    if (autoOpen) payload.auto_open_web_viewers = true;
    const r = await apiPost<{ max_web_viewers?: number }>('/api/admin/settings', payload);
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '保存口令失败', kind: 'err' });
      return;
    }
    setNewToken('');
    const openedNow = autoOpen && (r.data?.max_web_viewers ?? 0) > 0;
    const msg = openedNow
      ? `观看口令已更新（已自动开启随机端口，上限 ${r.data?.max_web_viewers} 人）`
      : '观看口令已更新';
    setTokenMsg({ text: msg, kind: 'ok' });
    showToast(msg, 'ok');
    await onRefresh();
  };

  const rotateViewToken = async () => {
    if (s.low_power) {
      showToast('当前处于低电量模式，退出低电量模式后即可开启网页观看', 'warn');
      return;
    }
    const autoOpen = s.max_web_viewers === 0;
    const payload: Record<string, unknown> = { rotate_view_token: true };
    if (autoOpen) payload.auto_open_web_viewers = true;
    const r = await apiPost<{ view_token?: string; max_web_viewers?: number }>('/api/admin/settings', payload);
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '随机生成口令失败', kind: 'err' });
      return;
    }
    const openedNow = autoOpen && (r.data?.max_web_viewers ?? 0) > 0;
    const msg = openedNow
      ? `已生成随机观看口令（已自动开启随机端口，上限 ${r.data?.max_web_viewers} 人）`
      : '已生成新的随机观看口令';
    setTokenMsg({ text: msg, kind: 'ok' });
    showToast(msg, 'ok');
    await onRefresh();
  };

  const enableWebViewingQuick = async () => {
    if (s.low_power) {
      showToast('当前处于低电量模式，退出低电量模式后即可开启网页观看', 'warn');
      return;
    }
    const payload: Record<string, unknown> = { auto_open_web_viewers: true };
    if (!s.view_token_enabled) payload.rotate_view_token = true;
    const r = await apiPost<{ max_web_viewers?: number }>('/api/admin/settings', payload);
    if (!r.ok) {
      showToast(r.data?.error || '开启网页观看失败', 'err');
      return;
    }
    const limit = r.data?.max_web_viewers ?? 1;
    showToast(
      s.view_token_enabled ? `已恢复外部网页观看（上限 ${limit} 人）` : `已允许网页观看并自动生成口令（上限 ${limit} 人）`,
      'ok',
    );
    await onRefresh();
  };

  const closeWebPortOnly = async () => {
    const r = await apiPost('/api/admin/settings', { max_web_viewers: 0 });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '关闭观看端口失败', kind: 'err' });
      return;
    }
    setTokenMsg({ text: '已停止对外网页观看端口（已保留观看口令）', kind: 'ok' });
    showToast('已关闭网页观看端口', 'warn');
    await onRefresh();
  };

  const disableViewToken = async () => {
    const r = await apiPost('/api/admin/settings', { disable_view_token: true });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '关闭观看口令失败', kind: 'err' });
      return;
    }
    setTokenMsg({ text: '已关闭网页观看口令并停止对外观看端口', kind: 'ok' });
    showToast('已关闭网页观看口令', 'warn');
    await onRefresh();
  };

  const toggleWifi = async (forceNext?: boolean) => {
    const next = typeof forceNext === 'boolean' ? forceNext : !c.wifi_enabled;
    const r = await apiPost('/api/admin/settings', { wifi_enabled: next });
    if (!r.ok) {
      showToast(r.data?.error || '切换 Wi-Fi 端口失败', 'err');
      return;
    }
    showToast(next ? '已开启 iPad Wi-Fi 监听端口' : '已关闭 iPad Wi-Fi 监听端口', 'ok');
    await onRefresh();
  };

  // Strictly gate public viewer URLs and QR codes on an active viewer passcode + non-zero limit
  // so local preview-only popups never expose a broken public QR code when passcode is disabled.
  const hasPublicWebToken = !!(s.view_token_enabled && s.view_token);
  const webViewDisabled = s.low_power || s.max_web_viewers === 0;
  const viewerListening = !!(c.web_viewer_listening ?? c.viewer_listener_active);
  const showPublicWebQr = hasPublicWebToken && !webViewDisabled && viewerListening;

  const webBaseUrls = useMemo(() => {
    if (!showPublicWebQr) return [];
    const raw = (includeTokenInQr && c.web_viewer_token_urls?.length)
      ? c.web_viewer_token_urls
      : (c.web_viewer_urls || c.web_urls || []);
    const hostPort = c.web_viewer_port || c.viewer_port;
    const curHost = typeof location !== 'undefined' ? location.hostname : '';
    const isLoopback = !curHost || curHost === '127.0.0.1' || curHost === 'localhost' || curHost === '::1' || curHost === '[::1]';
    const list = [...raw];
    if (hostPort && !isLoopback) {
      const formattedHost = curHost.includes(':') && !curHost.startsWith('[') ? `[${curHost}]` : curHost;
      const frag = includeTokenInQr && s.view_token
        ? `#token=${encodeURIComponent(s.view_token)}`
        : '';
      const domainUrl = `${location.protocol}//${formattedHost}:${hostPort}/view${frag}`;
      if (!list.includes(domainUrl)) list.unshift(domainUrl);
    }
    return list;
  }, [
    showPublicWebQr,
    c.web_viewer_token_urls,
    c.web_viewer_urls,
    c.web_urls,
    c.web_viewer_port,
    c.viewer_port,
    includeTokenInQr,
    s.view_token,
  ]);

  const activeWebUrl = webBaseUrls[Math.min(selectedWebIdx, Math.max(0, webBaseUrls.length - 1))] || '';
  const matchedWebSvg = (() => {
    if (!activeWebUrl) return null;
    if (includeTokenInQr && c.web_viewer_token_urls?.[0] === activeWebUrl && c.web_viewer_token_qr_svg) {
      return c.web_viewer_token_qr_svg;
    }
    if (!includeTokenInQr && c.web_viewer_urls?.[0] === activeWebUrl && c.web_viewer_qr_svg) {
      return c.web_viewer_qr_svg;
    }
    return null;
  })();

  const wifiEndpoints = useMemo(() => {
    const raw = c.wifi_endpoints || [];
    if (raw.length > 0) return raw;
    const tp = c.wifi_telemetry_port || c.wifi_tcp_port;
    const dp = c.wifi_data_port || c.wifi_udp_port;
    return (c.lan_ips || []).map((ip) => (tp && dp ? `${ip}:${tp}/${dp}` : ip));
  }, [c.wifi_endpoints, c.wifi_telemetry_port, c.wifi_tcp_port, c.wifi_data_port, c.wifi_udp_port, c.lan_ips]);
  const activeWifiEp = wifiEndpoints[Math.min(selectedWifiIdx, Math.max(0, wifiEndpoints.length - 1))] || '';
  const matchedWifiSvg = activeWifiEp && wifiEndpoints[0] === activeWifiEp ? (c.wifi_qr_svg || null) : null;

  const lanIps = c.lan_ips || [];
  const webIdleRem = Number(c.web_viewer_idle_remaining_secs || 0);
  const wifiIdleRem = Number(c.wifi_idle_remaining_secs || 0);
  const portBindTxt = c.web_viewer_bind || (c.web_viewer_port ? `0.0.0.0:${c.web_viewer_port}` : '');

  const onQuickWebAction = () => {
    if (hasPublicWebToken && s.max_web_viewers === 0) {
      void enableWebViewingQuick();
    } else {
      void rotateViewToken();
    }
  };

  return (
    <div class="card">
      <h2>
        <span>接入端口与连接二维码</span>
        <span style={{ color: 'var(--muted)', fontSize: '12px' }} id="lanIpsSummary">
          {lanIps.length > 0 ? `本机局域网 IP：${lanIps.join(' / ')}` : '未检测到局域网 IPv4（仅本机/USB）'}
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
                  {s.view_token_enabled ? `已开启 · ${s.view_token || '已隐藏'}` : '未配置'}
                </span>
                {viewerListening && portBindTxt && (
                  <span class="badge ok" title="与管理端严格端口隔离">
                    {hasPublicWebToken && !webViewDisabled ? `观看端口 ${portBindTxt}` : `本地预览端口 ${portBindTxt}`}
                  </span>
                )}
                {viewerListening && webIdleRem > 0 && (
                  <span class="badge info" title="当前无观看连接，超时将自动关闭端口">
                    空闲 {fmtIdleCountdown(webIdleRem)} 后关闭
                  </span>
                )}
              </div>
              <div class="row" style={{ gap: '6px' }}>
                {showPublicWebQr && (
                  <ConfirmButton
                    label="关闭端口"
                    confirmLabel="确认关闭端口？"
                    className="warn"
                    style={{ padding: '4px 9px', fontSize: '12px' }}
                    onConfirm={closeWebPortOnly}
                  />
                )}
                {hasPublicWebToken && (
                  <ConfirmButton
                    label="关闭观看"
                    confirmLabel="确认关闭观看？"
                    style={{ padding: '4px 9px', fontSize: '12px' }}
                    onConfirm={disableViewToken}
                  />
                )}
              </div>
            </div>

            {webViewDisabled && (
              <div
                style={{
                  background: 'rgba(245,158,11,0.12)',
                  border: '1px solid rgba(245,158,11,0.35)',
                  borderRadius: '8px',
                  padding: '7px 10px',
                  fontSize: '12px',
                  color: 'var(--warn)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '8px',
                  flexWrap: 'wrap',
                }}
              >
                <span>
                  {s.low_power
                    ? '当前处于低电量模式，外部网页观看已暂停（退出低电量模式后自动恢复）。'
                    : '网页观看上限为 0（仅本地预览可用，设置口令或点右侧快捷入口会自动恢复开放）。'}
                </span>
                {!s.low_power && (
                  <button
                    type="button"
                    class="ok"
                    style={{ padding: '4px 10px', fontSize: '12px' }}
                    onClick={() => void enableWebViewingQuick()}
                  >
                    一键允许观看
                  </button>
                )}
              </div>
            )}

            <div id="viewerLinksBox">
              {showPublicWebQr && activeWebUrl ? (
                <>
                  {webBaseUrls.length > 1 && (
                    <div class="row" style={{ marginBottom: '6px' }}>
                      <span style={{ color: 'var(--muted)', fontSize: '12px' }}>显示地址：</span>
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
                      class="ok"
                      style={{ padding: '4px 9px', fontSize: '12px' }}
                      onClick={() => copyText(activeWebUrl, () => showToast('已复制网页观看链接', 'ok'))}
                    >
                      复制链接
                    </button>
                    <a class="btn-link" href={activeWebUrl} target="_blank" rel="noopener noreferrer" style={{ padding: '4px 9px', fontSize: '12px' }}>
                      打开 ↗
                    </a>
                  </div>
                </>
              ) : (
                <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
                  {hasPublicWebToken && s.max_web_viewers === 0
                    ? '观看口令已保留，点击「一键允许观看」或右侧快捷入口即可重新开启随机端口。'
                    : '设置观看口令或点击右侧「一键生成」后，将自动开启独立观看端口并生成扫码直达二维码。'}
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
              </div>
              {tokenMsg.text && <div id="viewTokenMsg" class={`msg ${tokenMsg.kind}`} style={{ marginTop: 0 }}>{tokenMsg.text}</div>}
            </div>
          </div>

          <div id="viewerQrSlot" class="qr-col">
            {showPublicWebQr && activeWebUrl ? (
              <>
                <div class="qr-box" title={includeTokenInQr ? '扫码免输口令直接观看网页副屏' : '扫码打开网页观看端（需手动输入口令）'}>
                  <QrImage text={activeWebUrl} preRenderedSvg={matchedWebSvg} alt="网页观看二维码" />
                </div>
                <div class="qr-caption">
                  {includeTokenInQr ? '扫码直达观看（免输口令）' : '扫码打开 /view（需输口令）'}
                </div>
                <button
                  type="button"
                  style={{ fontSize: '11px', padding: '4px 8px' }}
                  onClick={() => setIncludeTokenInQr((v) => !v)}
                >
                  {includeTokenInQr ? '隐藏二维码口令' : '恢复免密二维码'}
                </button>
              </>
            ) : s.low_power ? (
              <div class="qr-box empty">
                <span>低电量模式已暂停<br />独立观看端口已关闭</span>
              </div>
            ) : (
              <div
                class="qr-box empty qr-box-action"
                onClick={onQuickWebAction}
                title={hasPublicWebToken && s.max_web_viewers === 0 ? '点击重新开启随机观看端口并显示二维码' : '点击一键生成观看口令并开启随机观看端口'}
              >
                <span>
                  {hasPublicWebToken && s.max_web_viewers === 0
                    ? (<>端口已空闲关闭<br />点击一键恢复观看端口</>)
                    : (<>配置观看口令后<br />开启随机端口并生成二维码</>)}
                </span>
                <button
                  type="button"
                  id="btnQuickGenWebQr"
                  class="ok"
                  style={{ fontSize: '12px', padding: '5px 10px' }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onQuickWebAction();
                  }}
                >
                  {hasPublicWebToken && s.max_web_viewers === 0 ? '一键开启' : '一键生成'}
                </button>
              </div>
            )}
          </div>
        </div>

        {/* iPad Wi-Fi Card */}
        <div class="conn-card" id="wifiConnCard">
          <div class="conn-meta">
            <div class="conn-head">
              <div class="row" style={{ gap: '6px' }}>
                <span class="conn-title">iPad Wi-Fi 接入端口</span>
                <span class={`badge ${c.wifi_enabled ? 'ok' : 'warn'}`}>
                  {c.wifi_enabled ? '端口已开启' : '端口已关闭'}
                </span>
                {c.wifi_enabled && wifiIdleRem > 0 && (
                  <span class="badge info">空闲 {fmtIdleCountdown(wifiIdleRem)} 后关闭</span>
                )}
              </div>
              <button
                type="button"
                class={c.wifi_enabled ? 'danger' : 'ok'}
                style={{ padding: '4px 10px', fontSize: '12px' }}
                onClick={() => void toggleWifi()}
              >
                {c.wifi_enabled ? '关闭端口' : '开启 Wi-Fi 端口'}
              </button>
            </div>

            {c.wifi_enabled && activeWifiEp ? (
              <>
                {wifiEndpoints.length > 1 && (
                  <div class="row">
                    <span style={{ color: 'var(--muted)', fontSize: '12px' }}>显示地址：</span>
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
                    class="ok"
                    style={{ padding: '4px 9px', fontSize: '12px' }}
                    onClick={() => copyText(activeWifiEp, () => showToast('已复制 Wi-Fi 地址', 'ok'))}
                  >
                    复制地址
                  </button>
                </div>
                <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
                  在兼容客户端中选择 Bonjour 主机或填入上方地址（数据端口 <code>{c.wifi_data_port || '-'}</code> 自动下发）。
                </div>
              </>
            ) : c.wifi_enabled ? (
              <div style={{ color: 'var(--warn)', fontSize: '12px' }}>
                Wi-Fi 监听端口已开启（数据端口 <code>{c.wifi_data_port || '-'}</code>），但当前未检测到可用局域网 IPv4 地址。
              </div>
            ) : (
              <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
                当前仅使用 USB 数据线连接；开启后支持局域网 Wi-Fi 接入并自动生成连接二维码（超时空闲将自动关闭）。
              </div>
            )}
          </div>

          <div class="qr-col">
            {c.wifi_enabled && activeWifiEp ? (
              <>
                <div class="qr-box">
                  <QrImage text={activeWifiEp} preRenderedSvg={matchedWifiSvg} alt="iPad Wi-Fi 连接二维码" />
                </div>
                <div class="qr-caption">iPad Wi-Fi 连接码</div>
              </>
            ) : c.wifi_enabled ? (
              <div class="qr-box empty">
                <span>Wi-Fi 端口已开启<br />未检测到局域网 IPv4</span>
              </div>
            ) : (
              <div
                class="qr-box empty qr-box-action"
                onClick={() => void toggleWifi(true)}
                title="点击开启 iPad Wi-Fi 端口并生成局域网连接二维码"
              >
                <span>开启 Wi-Fi 端口后<br />生成局域网连接二维码</span>
                <button
                  type="button"
                  id="btnQuickEnableWifiQr"
                  class="ok"
                  style={{ fontSize: '12px', padding: '5px 10px' }}
                  onClick={(e) => {
                    e.stopPropagation();
                    void toggleWifi(true);
                  }}
                >
                  一键生成
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
