import { useEffect, useMemo, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { useToast } from '../components/Toast';
import type { AdminState } from '../types';
import { copyText, fmtIdleCountdown } from '../utils/format';

interface PortsAndQrCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

/**
 * Renders a QR code as an `<img>` without leaking secrets in GET URL query strings:
 * uses server-supplied inline SVG when available, otherwise fetches via `POST /api/admin/qr`.
 */
function QrImage({ text, preRenderedSvg, alt }: { text: string; preRenderedSvg?: string | null; alt: string }) {
  const [fetchedSvg, setFetchedSvg] = useState<string>('');
  const [fetchedFor, setFetchedFor] = useState<string>('');
  const [failed, setFailed] = useState(false);
  const [retryGen, setRetryGen] = useState(0);

  useEffect(() => {
    if (!text || preRenderedSvg) return;
    if (fetchedFor === text && fetchedSvg) return;
    let cancelled = false;
    setFailed(false);
    void apiPost<{ svg?: string }>('/api/admin/qr', { text }).then((r) => {
      if (cancelled) return;
      if (r.ok && r.data?.svg) {
        setFetchedSvg(r.data.svg);
        setFetchedFor(text);
        setFailed(false);
      } else {
        setFailed(true);
      }
    });
    return () => { cancelled = true; };
  }, [text, preRenderedSvg, fetchedFor, fetchedSvg, retryGen]);

  const svg = preRenderedSvg || (fetchedFor === text ? fetchedSvg : '');
  if (!svg) {
    return (
      <div style={{ fontSize: '11px', color: 'var(--muted)', textAlign: 'center', display: 'flex', flexDirection: 'column', gap: '6px', alignItems: 'center' }}>
        <span>{failed ? '二维码生成失败' : '生成二维码中…'}</span>
        {failed && (
          <button type="button" style={{ fontSize: '11px', padding: '2px 8px' }} onClick={() => setRetryGen((g) => g + 1)}>
            重试
          </button>
        )}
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

interface TokenMsg {
  text: string;
  kind: 'ok' | 'err' | '';
}

type ShowToast = ReturnType<typeof useToast>;

function buildWebBaseUrls(
  showPublicWebQr: boolean,
  c: NonNullable<AdminState['connection']>,
  includeTokenInQr: boolean,
  viewToken?: string | null,
): string[] {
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
    const frag = includeTokenInQr && viewToken
      ? `#token=${encodeURIComponent(viewToken)}`
      : '';
    const domainUrl = `${location.protocol}//${formattedHost}:${hostPort}/view${frag}`;
    if (!list.includes(domainUrl)) list.unshift(domainUrl);
  }
  return list;
}

function matchWebQrSvg(
  activeWebUrl: string,
  includeTokenInQr: boolean,
  c: NonNullable<AdminState['connection']>,
): string | null {
  if (!activeWebUrl) return null;
  if (includeTokenInQr && c.web_viewer_token_urls?.[0] === activeWebUrl && c.web_viewer_token_qr_svg) {
    return c.web_viewer_token_qr_svg;
  }
  if (!includeTokenInQr && c.web_viewer_urls?.[0] === activeWebUrl && c.web_viewer_qr_svg) {
    return c.web_viewer_qr_svg;
  }
  return null;
}

function buildWifiEndpoints(c: NonNullable<AdminState['connection']>): string[] {
  const raw = c.wifi_endpoints || [];
  if (raw.length > 0) return raw;
  const tp = c.wifi_telemetry_port || c.wifi_tcp_port;
  const dp = c.wifi_data_port || c.wifi_udp_port;
  return (c.lan_ips || []).map((ip) => (tp && dp ? `${ip}:${tp}/${dp}` : ip));
}

function getWebStatusBadge(showPublicWebQr: boolean, lpWebPaused: boolean, hasPublicWebToken: boolean) {
  if (showPublicWebQr) return { cls: 'badge ok', text: '对外开放中' };
  if (lpWebPaused) return { cls: 'badge warn', text: '省电已暂停' };
  if (hasPublicWebToken) return { cls: 'badge warn', text: '已暂停 · 口令保留' };
  return { cls: 'badge err', text: '未开启' };
}

async function submitSetViewToken(
  newToken: string,
  lpWebPaused: boolean,
  maxWebViewers: number,
  setNewToken: (v: string) => void,
  setTokenMsg: (m: TokenMsg) => void,
  showToast: ShowToast,
  onRefresh: () => Promise<void>,
) {
  const tok = newToken.trim();
  if (tok.length < 4) {
    setTokenMsg({ text: '观看口令长度至少 4 位', kind: 'err' });
    return;
  }
  const autoOpen = !lpWebPaused && maxWebViewers === 0;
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
    ? `观看口令已更新并开放连接（上限 ${r.data?.max_web_viewers} 人）`
    : '观看口令已更新（已刷新旧会话）';
  setTokenMsg({ text: msg, kind: 'ok' });
  showToast(msg, 'ok');
  await onRefresh();
}

async function submitRotateViewToken(
  lpWebPaused: boolean,
  maxWebViewers: number,
  setTokenMsg: (m: TokenMsg) => void,
  showToast: ShowToast,
  onRefresh: () => Promise<void>,
) {
  if (lpWebPaused) {
    showToast('当前处于省电模式（已暂停网页分享），退出省电或在全局配置中调整后即可开启', 'warn');
    return;
  }
  const autoOpen = maxWebViewers === 0;
  const payload: Record<string, unknown> = { rotate_view_token: true };
  if (autoOpen) payload.auto_open_web_viewers = true;
  const r = await apiPost<{ view_token?: string; max_web_viewers?: number }>('/api/admin/settings', payload);
  if (!r.ok) {
    setTokenMsg({ text: r.data?.error || '生成口令失败', kind: 'err' });
    return;
  }
  const openedNow = autoOpen && (r.data?.max_web_viewers ?? 0) > 0;
  const msg = openedNow
    ? `已开启网页副屏并生成新口令（上限 ${r.data?.max_web_viewers} 人）`
    : '已更换新口令（旧口令已失效）';
  setTokenMsg({ text: msg, kind: 'ok' });
  showToast(msg, 'ok');
  await onRefresh();
}

async function submitEnableWebViewingQuick(
  lpWebPaused: boolean,
  viewTokenEnabled: boolean,
  showToast: ShowToast,
  onRefresh: () => Promise<void>,
) {
  if (lpWebPaused) {
    showToast('当前处于省电模式（已暂停网页分享），退出省电或在全局配置中调整后即可开启', 'warn');
    return;
  }
  const payload: Record<string, unknown> = { auto_open_web_viewers: true };
  if (!viewTokenEnabled) payload.rotate_view_token = true;
  const r = await apiPost<{ max_web_viewers?: number }>('/api/admin/settings', payload);
  if (!r.ok) {
    showToast(r.data?.error || '开启网页副屏失败', 'err');
    return;
  }
  const limit = r.data?.max_web_viewers ?? 1;
  showToast(
    viewTokenEnabled ? `已恢复网页副屏（沿用原口令，上限 ${limit} 人）` : `已开启网页副屏并生成口令（上限 ${limit} 人）`,
    'ok',
  );
  await onRefresh();
}

function WebViewerLinksBox({
  showPublicWebQr,
  lpWebPaused,
  hasPublicWebToken,
  webBaseUrls,
  selectedWebIdx,
  activeWebUrl,
  onSelectWebIdx,
  onCopyUrl,
}: {
  showPublicWebQr: boolean;
  lpWebPaused: boolean;
  hasPublicWebToken: boolean;
  webBaseUrls: string[];
  selectedWebIdx: number;
  activeWebUrl: string;
  onSelectWebIdx: (idx: number) => void;
  onCopyUrl: (url: string) => void;
}) {
  return (
    <div id="viewerLinksBox">
      {showPublicWebQr && activeWebUrl ? (
        webBaseUrls.length > 1 ? (
          <div class="conn-ep">
            <span style={{ color: 'var(--muted)', fontSize: '12px', whiteSpace: 'nowrap' }}>选择网络：</span>
            <select
              aria-label="选择网络"
              value={String(selectedWebIdx)}
              style={{ flex: 1, minWidth: '160px', maxWidth: '100%', fontSize: '12px', padding: '4px 8px' }}
              onChange={(e) => onSelectWebIdx(Number((e.currentTarget as HTMLSelectElement).value))}
            >
              {webBaseUrls.map((u, idx) => (
                <option key={u} value={String(idx)}>{u}</option>
              ))}
            </select>
            <button
              type="button"
              class="ok"
              style={{ padding: '4px 9px', fontSize: '12px', whiteSpace: 'nowrap' }}
              onClick={() => onCopyUrl(activeWebUrl)}
            >
              复制链接
            </button>
            <a
              class="btn-link"
              href={activeWebUrl}
              target="_blank"
              rel="noopener noreferrer"
              style={{ padding: '4px 9px', fontSize: '12px', whiteSpace: 'nowrap' }}
            >
              打开 ↗
            </a>
          </div>
        ) : (
          <div class="conn-ep">
            <code>{activeWebUrl}</code>
            <button
              type="button"
              class="ok"
              style={{ padding: '4px 9px', fontSize: '12px', whiteSpace: 'nowrap' }}
              onClick={() => onCopyUrl(activeWebUrl)}
            >
              复制链接
            </button>
            <a
              class="btn-link"
              href={activeWebUrl}
              target="_blank"
              rel="noopener noreferrer"
              style={{ padding: '4px 9px', fontSize: '12px', whiteSpace: 'nowrap' }}
            >
              打开 ↗
            </a>
          </div>
        )
      ) : (
        <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
          {lpWebPaused
            ? '省电模式已暂停外部网页副屏；退出省电或在全局配置放行后即可恢复。'
            : hasPublicWebToken
              ? '当前已暂停对外开放，原口令已保留；点「恢复观看」即可重新生成扫码链接。'
              : '点击「开启观看」或在下方自定义口令，即可用手机或电脑浏览器扫码看屏。'}
        </div>
      )}
    </div>
  );
}

function WebViewerTokenBox({
  hasPublicWebToken,
  viewToken,
  newToken,
  tokenMsg,
  onNewTokenInput,
  onSetViewToken,
  onRotateViewToken,
  onDisableViewToken,
}: {
  hasPublicWebToken: boolean;
  viewToken?: string | null;
  newToken: string;
  tokenMsg: TokenMsg;
  onNewTokenInput: (val: string) => void;
  onSetViewToken: () => Promise<void>;
  onRotateViewToken: () => Promise<void>;
  onDisableViewToken: () => Promise<void>;
}) {
  return (
    <div class="conn-subbox">
      <div class="row" style={{ justifyContent: 'space-between', gap: '6px' }}>
        <span style={{ fontSize: '12px', color: 'var(--muted)' }}>
          观看口令：{hasPublicWebToken ? <code>{viewToken}</code> : '未设置'}
        </span>
        {hasPublicWebToken && (
          <ConfirmButton
            id="btnClearWebToken"
            label="清空口令"
            confirmLabel="确认清空口令？"
            className="danger"
            title="彻底销毁口令并作废所有已登录的网页会话"
            style={{ padding: '2px 8px', fontSize: '11px' }}
            onConfirm={onDisableViewToken}
          />
        )}
      </div>
      <div class="row" style={{ gap: '6px' }}>
        <input
          id="newViewToken"
          type="text"
          placeholder="输入自定义口令（至少 4 位）"
          style={{ minWidth: '130px', flex: 1, padding: '5px 8px', fontSize: '12px' }}
          value={newToken}
          onInput={(e) => onNewTokenInput((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void onSetViewToken();
          }}
        />
        <button type="button" class="primary" style={{ padding: '5px 9px', fontSize: '12px' }} onClick={() => void onSetViewToken()}>
          保存口令
        </button>
        <button type="button" class="ok" style={{ padding: '5px 9px', fontSize: '12px' }} onClick={() => void onRotateViewToken()}>
          换新口令
        </button>
      </div>
      {tokenMsg.text && <div id="viewTokenMsg" class={`msg ${tokenMsg.kind}`} style={{ marginTop: 0 }}>{tokenMsg.text}</div>}
    </div>
  );
}

function WebViewerQrSlot({
  showPublicWebQr,
  activeWebUrl,
  includeTokenInQr,
  matchedWebSvg,
  lpWebPaused,
  hasPublicWebToken,
  webUrlCount,
  webUrlIdx,
  onCycleWebUrl,
  onToggleIncludeToken,
  onExitLowPower,
  onQuickWebAction,
}: {
  showPublicWebQr: boolean;
  activeWebUrl: string;
  includeTokenInQr: boolean;
  matchedWebSvg: string | null;
  lpWebPaused: boolean;
  hasPublicWebToken: boolean;
  webUrlCount: number;
  webUrlIdx: number;
  onCycleWebUrl: () => void;
  onToggleIncludeToken: () => void;
  onExitLowPower: () => Promise<void>;
  onQuickWebAction: () => void;
}) {
  const canCycle = webUrlCount > 1;
  const qrTitle = canCycle
    ? `点击切换下一个 IP 地址（当前 ${webUrlIdx + 1}/${webUrlCount}）`
    : (includeTokenInQr ? '扫码免输口令直接观看网页副屏' : '扫码打开观看页（需手动输入口令）');
  const qrCaption = canCycle
    ? `点击二维码切换 IP（${webUrlIdx + 1}/${webUrlCount}）`
    : (includeTokenInQr ? '扫码免密直达观看' : '扫码打开（需输入口令）');
  return (
    <div id="viewerQrSlot" class="qr-col">
      {showPublicWebQr && activeWebUrl ? (
        <>
          {canCycle ? (
            <button
              type="button"
              id="btnCycleWebQr"
              class="qr-box qr-box-switchable"
              title={qrTitle}
              aria-label={qrTitle}
              onClick={onCycleWebUrl}
            >
              <QrImage text={activeWebUrl} preRenderedSvg={matchedWebSvg} alt="网页观看二维码" />
            </button>
          ) : (
            <div class="qr-box" title={qrTitle}>
              <QrImage text={activeWebUrl} preRenderedSvg={matchedWebSvg} alt="网页观看二维码" />
            </div>
          )}
          <div class="qr-caption">{qrCaption}</div>
          <button
            type="button"
            style={{ fontSize: '11px', padding: '4px 8px' }}
            onClick={onToggleIncludeToken}
          >
            {includeTokenInQr ? '隐藏二维码口令' : '恢复免密二维码'}
          </button>
        </>
      ) : lpWebPaused ? (
        <button
          type="button"
          id="btnQuickExitLowPowerWebQr"
          class="qr-box empty qr-box-action"
          onClick={() => void onExitLowPower()}
          title="点击退出省电模式以恢复外部网页副屏"
        >
          <span>省电模式已暂停<br />点击退出省电</span>
        </button>
      ) : (
        <button
          type="button"
          id="btnQuickGenWebQr"
          class="qr-box empty qr-box-action"
          onClick={onQuickWebAction}
          title={hasPublicWebToken
            ? '点击一键恢复网页副屏端口并显示二维码'
            : '点击一键生成观看口令并开启网页副屏二维码'}
        >
          <span>
            {hasPublicWebToken
              ? (<>对外观看已暂停<br />点击一键恢复二维码</>)
              : (<>未开启网页副屏<br />点击一键生成二维码</>)}
          </span>
        </button>
      )}
    </div>
  );
}

function WebViewerCardHeader({
  webStatusBadge,
  showPublicWebQr,
  webIdleRem,
  lpWebPaused,
  hasPublicWebToken,
  onExitLowPower,
  onPauseWebViewing,
  onQuickWebAction,
}: {
  webStatusBadge: { cls: string; text: string };
  showPublicWebQr: boolean;
  webIdleRem: number;
  lpWebPaused: boolean;
  hasPublicWebToken: boolean;
  onExitLowPower: () => Promise<void>;
  onPauseWebViewing: () => Promise<void>;
  onQuickWebAction: () => void;
}) {
  return (
    <div class="conn-head">
      <div class="row" style={{ gap: '6px' }}>
        <span class="conn-title">网页副屏</span>
        <span id="viewTokenBadge" class={webStatusBadge.cls}>{webStatusBadge.text}</span>
        {showPublicWebQr && webIdleRem > 0 && (
          <span class="badge info" title="当前无观看连接，超时将自动暂停">
            空闲 {fmtIdleCountdown(webIdleRem)} 后暂停
          </span>
        )}
      </div>
      <div class="row" style={{ gap: '6px' }}>
        {lpWebPaused ? (
          <button
            type="button"
            class="ok"
            style={{ padding: '4px 10px', fontSize: '12px' }}
            onClick={() => void onExitLowPower()}
          >
            退出省电
          </button>
        ) : showPublicWebQr ? (
          <ConfirmButton
            id="btnPauseWebShare"
            label="暂停观看"
            confirmLabel="确认暂停观看？"
            className="warn"
            title="立即断开外部网页观众并关闭端口，但保留当前口令以便下次一键恢复"
            style={{ padding: '4px 10px', fontSize: '12px' }}
            onConfirm={onPauseWebViewing}
          />
        ) : (
          <button
            type="button"
            id="btnEnableWebShare"
            class="ok"
            style={{ padding: '4px 10px', fontSize: '12px' }}
            onClick={onQuickWebAction}
          >
            {hasPublicWebToken ? '恢复观看' : '开启观看'}
          </button>
        )}
      </div>
    </div>
  );
}

function WebViewerCard({ state, onRefresh }: PortsAndQrCardProps) {
  const showToast = useToast();
  const c = state.connection || {};
  const s = state.settings;

  const [newToken, setNewToken] = useState('');
  const [tokenMsg, setTokenMsg] = useState<TokenMsg>({ text: '', kind: '' });
  const [includeTokenInQr, setIncludeTokenInQr] = useState(true);
  const [selectedWebIdx, setSelectedWebIdx] = useState(0);

  const hasPublicWebToken = !!(s.view_token_enabled && s.view_token);
  const lpWebPaused = !!(s.low_power && (s.low_power_policy?.pause_web_sharing ?? true));
  const webViewDisabled = lpWebPaused || s.max_web_viewers === 0;
  const viewerListening = !!(c.web_viewer_listening ?? c.viewer_listener_active);
  const showPublicWebQr = hasPublicWebToken && !webViewDisabled && viewerListening;

  const setViewToken = () =>
    submitSetViewToken(newToken, lpWebPaused, s.max_web_viewers, setNewToken, setTokenMsg, showToast, onRefresh);

  const rotateViewToken = () =>
    submitRotateViewToken(lpWebPaused, s.max_web_viewers, setTokenMsg, showToast, onRefresh);

  // Runtime-only pause: closes external viewer port & kicks regular viewers while preserving
  // both the passcode AND persisted max_web_viewers baseline in idis.yaml (CFG-3 + SEC-4).
  const pauseWebViewing = async () => {
    const r = await apiPost('/api/admin/settings', { pause_web_viewers: true });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '暂停网页副屏失败', kind: 'err' });
      return;
    }
    setTokenMsg({ text: '已暂停对外网页副屏（原口令已保留，下次一键恢复）', kind: 'ok' });
    showToast('已暂停网页副屏（口令已保留）', 'warn');
    await onRefresh();
  };

  const disableViewToken = async () => {
    const r = await apiPost('/api/admin/settings', { disable_view_token: true });
    if (!r.ok) {
      setTokenMsg({ text: r.data?.error || '清空口令失败', kind: 'err' });
      return;
    }
    setTokenMsg({ text: '已清空口令并作废所有已登录网页会话', kind: 'ok' });
    showToast('已清空观看口令', 'warn');
    await onRefresh();
  };

  const exitLowPower = async () => {
    const r = await apiPost('/api/admin/settings', { low_power: false });
    if (!r.ok) {
      showToast(r.data?.error || '退出省电模式失败', 'err');
      return;
    }
    showToast('已退出省电模式', 'ok');
    await onRefresh();
  };

  const webBaseUrls = useMemo(
    () => buildWebBaseUrls(showPublicWebQr, c, includeTokenInQr, s.view_token),
    [
      showPublicWebQr,
      c.web_viewer_token_urls,
      c.web_viewer_urls,
      c.web_urls,
      c.web_viewer_port,
      c.viewer_port,
      includeTokenInQr,
      s.view_token,
    ],
  );

  const clampedWebIdx = Math.min(selectedWebIdx, Math.max(0, webBaseUrls.length - 1));
  const activeWebUrl = webBaseUrls[clampedWebIdx] || '';
  const matchedWebSvg = matchWebQrSvg(activeWebUrl, includeTokenInQr, c);
  const webIdleRem = Number(c.web_viewer_idle_remaining_secs || 0);
  const webStatusBadge = getWebStatusBadge(showPublicWebQr, lpWebPaused, hasPublicWebToken);

  const onCycleWebUrl = () => {
    if (webBaseUrls.length <= 1) return;
    const next = (clampedWebIdx + 1) % webBaseUrls.length;
    setSelectedWebIdx(next);
    showToast(`已切换网页副屏地址（${next + 1}/${webBaseUrls.length}）`, 'info');
  };

  const onQuickWebAction = () => {
    if (hasPublicWebToken && s.max_web_viewers === 0) {
      void submitEnableWebViewingQuick(lpWebPaused, !!s.view_token_enabled, showToast, onRefresh);
    } else {
      void rotateViewToken();
    }
  };

  return (
    <div class="conn-card" id="viewerConnCard">
      <div class="conn-meta">
        <WebViewerCardHeader
          webStatusBadge={webStatusBadge}
          showPublicWebQr={showPublicWebQr}
          webIdleRem={webIdleRem}
          lpWebPaused={lpWebPaused}
          hasPublicWebToken={hasPublicWebToken}
          onExitLowPower={exitLowPower}
          onPauseWebViewing={pauseWebViewing}
          onQuickWebAction={onQuickWebAction}
        />

        <WebViewerLinksBox
          showPublicWebQr={showPublicWebQr}
          lpWebPaused={lpWebPaused}
          hasPublicWebToken={hasPublicWebToken}
          webBaseUrls={webBaseUrls}
          selectedWebIdx={clampedWebIdx}
          activeWebUrl={activeWebUrl}
          onSelectWebIdx={setSelectedWebIdx}
          onCopyUrl={(url) => copyText(url, () => showToast('已复制网页观看链接', 'ok'))}
        />

        <WebViewerTokenBox
          hasPublicWebToken={hasPublicWebToken}
          viewToken={s.view_token}
          newToken={newToken}
          tokenMsg={tokenMsg}
          onNewTokenInput={setNewToken}
          onSetViewToken={setViewToken}
          onRotateViewToken={rotateViewToken}
          onDisableViewToken={disableViewToken}
        />
      </div>

      <WebViewerQrSlot
        showPublicWebQr={showPublicWebQr}
        activeWebUrl={activeWebUrl}
        includeTokenInQr={includeTokenInQr}
        matchedWebSvg={matchedWebSvg}
        lpWebPaused={lpWebPaused}
        hasPublicWebToken={hasPublicWebToken}
        webUrlCount={webBaseUrls.length}
        webUrlIdx={clampedWebIdx}
        onCycleWebUrl={onCycleWebUrl}
        onToggleIncludeToken={() => setIncludeTokenInQr((v) => !v)}
        onExitLowPower={exitLowPower}
        onQuickWebAction={onQuickWebAction}
      />
    </div>
  );
}

function WifiConnCard({ state, onRefresh }: PortsAndQrCardProps) {
  const showToast = useToast();
  const c = state.connection || {};
  const [selectedWifiIdx, setSelectedWifiIdx] = useState(0);

  const toggleWifi = async (forceNext?: boolean) => {
    const next = typeof forceNext === 'boolean' ? forceNext : !c.wifi_enabled;
    const r = await apiPost('/api/admin/settings', { wifi_enabled: next });
    if (!r.ok) {
      showToast(r.data?.error || '切换 iPad Wi-Fi 失败', 'err');
      return;
    }
    showToast(next ? '已开启 iPad Wi-Fi 连接' : '已关闭 iPad Wi-Fi 连接', 'ok');
    await onRefresh();
  };

  const wifiEndpoints = useMemo(
    () => buildWifiEndpoints(c),
    [c.wifi_endpoints, c.wifi_telemetry_port, c.wifi_tcp_port, c.wifi_data_port, c.wifi_udp_port, c.lan_ips],
  );
  const clampedWifiIdx = Math.min(selectedWifiIdx, Math.max(0, wifiEndpoints.length - 1));
  const activeWifiEp = wifiEndpoints[clampedWifiIdx] || '';
  const matchedWifiSvg = activeWifiEp && wifiEndpoints[0] === activeWifiEp ? (c.wifi_qr_svg || null) : null;
  const wifiIdleRem = Number(c.wifi_idle_remaining_secs || 0);
  const canCycleWifi = wifiEndpoints.length > 1;
  const onCycleWifiEp = () => {
    if (wifiEndpoints.length <= 1) return;
    const next = (clampedWifiIdx + 1) % wifiEndpoints.length;
    setSelectedWifiIdx(next);
    showToast(`已切换无线设备地址（${next + 1}/${wifiEndpoints.length}）`, 'info');
  };

  return (
    <div class="conn-card" id="wifiConnCard">
      <div class="conn-meta">
        <div class="conn-head">
          <div class="row" style={{ gap: '6px' }}>
            <span class="conn-title">无线设备</span>
            <span class={`badge ${c.wifi_enabled ? 'ok' : 'info'}`}>
              {c.wifi_enabled ? '已开启' : '仅 USB'}
            </span>
            {c.wifi_enabled && wifiIdleRem > 0 && (
              <span class="badge info">空闲 {fmtIdleCountdown(wifiIdleRem)} 后关闭</span>
            )}
          </div>
          {c.wifi_enabled ? (
            <ConfirmButton
              id="btnDisableWifi"
              label="关闭 Wi-Fi"
              confirmLabel="确认关闭 Wi-Fi？"
              className="danger"
              style={{ padding: '4px 10px', fontSize: '12px' }}
              onConfirm={() => toggleWifi(false)}
            />
          ) : (
            <button
              type="button"
              id="btnEnableWifi"
              class="ok"
              style={{ padding: '4px 10px', fontSize: '12px' }}
              onClick={() => void toggleWifi(true)}
            >
              开启 Wi-Fi
            </button>
          )}
        </div>

        {c.wifi_enabled && activeWifiEp ? (
          <>
            {wifiEndpoints.length > 1 ? (
              <div class="conn-ep">
                <span style={{ color: 'var(--muted)', fontSize: '12px', whiteSpace: 'nowrap' }}>选择网络：</span>
                <select
                  aria-label="选择无线网络"
                  value={String(clampedWifiIdx)}
                  style={{ flex: 1, minWidth: '160px', maxWidth: '100%', fontSize: '12px', padding: '4px 8px' }}
                  onChange={(e) => setSelectedWifiIdx(Number((e.currentTarget as HTMLSelectElement).value))}
                >
                  {wifiEndpoints.map((ep, idx) => (
                    <option key={ep} value={String(idx)}>{ep}</option>
                  ))}
                </select>
                <button
                  type="button"
                  class="ok"
                  style={{ padding: '4px 9px', fontSize: '12px', whiteSpace: 'nowrap' }}
                  onClick={() => copyText(activeWifiEp, () => showToast('已复制 Wi-Fi 地址', 'ok'))}
                >
                  复制地址
                </button>
              </div>
            ) : (
              <div class="conn-ep">
                <code>{activeWifiEp}</code>
                <button
                  type="button"
                  class="ok"
                  style={{ padding: '4px 9px', fontSize: '12px', whiteSpace: 'nowrap' }}
                  onClick={() => copyText(activeWifiEp, () => showToast('已复制 Wi-Fi 地址', 'ok'))}
                >
                  复制地址
                </button>
              </div>
            )}
            <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
              在 iPad 端选择发现的本机名称，或扫码 / 填入上方地址连接。
            </div>
          </>
        ) : c.wifi_enabled ? (
          <div style={{ color: 'var(--warn)', fontSize: '12px' }}>
            Wi-Fi 连接已开启，但当前未检测到可用局域网 IP，请检查电脑是否已连入同一 Wi-Fi。
          </div>
        ) : (
          <div style={{ color: 'var(--muted)', fontSize: '12px' }}>
            插入 USB 数据线即可直连 iPad；如需局域网无线连接，点击右侧二维码区或「开启 Wi-Fi」生成连接码。
          </div>
        )}
      </div>

      <div id="wifiQrSlot" class="qr-col">
        {c.wifi_enabled && activeWifiEp ? (
          <>
            {canCycleWifi ? (
              <button
                type="button"
                id="btnCycleWifiQr"
                class="qr-box qr-box-switchable"
                title={`点击切换下一个 IP 地址（当前 ${clampedWifiIdx + 1}/${wifiEndpoints.length}）`}
                aria-label={`点击切换下一个无线 IP 地址（当前 ${clampedWifiIdx + 1}/${wifiEndpoints.length}）`}
                onClick={onCycleWifiEp}
              >
                <QrImage text={activeWifiEp} preRenderedSvg={matchedWifiSvg} alt="iPad Wi-Fi 连接二维码" />
              </button>
            ) : (
              <div class="qr-box">
                <QrImage text={activeWifiEp} preRenderedSvg={matchedWifiSvg} alt="iPad Wi-Fi 连接二维码" />
              </div>
            )}
            <div class="qr-caption">
              {canCycleWifi ? `点击二维码切换 IP（${clampedWifiIdx + 1}/${wifiEndpoints.length}）` : 'iPad Wi-Fi 连接码'}
            </div>
          </>
        ) : c.wifi_enabled ? (
          <div class="qr-box empty">
            <span>Wi-Fi 已开启<br />未检测到局域网 IP</span>
          </div>
        ) : (
          <button
            type="button"
            id="btnQuickEnableWifiQr"
            class="qr-box empty qr-box-action"
            onClick={() => void toggleWifi(true)}
            title="点击一键开启无线连接并生成连接二维码"
          >
            <span>当前仅 USB 直连<br />点击一键开启 Wi-Fi</span>
          </button>
        )}
      </div>
    </div>
  );
}

export function PortsAndQrCard({ state, onRefresh }: PortsAndQrCardProps) {
  const lanIps = state.connection?.lan_ips || [];

  return (
    <CollapsibleCard
      title="连接入口"
      actions={
        <span style={{ color: 'var(--muted)', fontSize: '12px' }} id="lanIpsSummary">
          {lanIps.length > 0 ? `局域网地址：${lanIps.join(' / ')}` : '仅本机与 USB 可用（未检测到局域网 IP）'}
        </span>
      }
    >
      <div class="conn-grid">
        {/* Web Viewer Card */}
        <WebViewerCard state={state} onRefresh={onRefresh} />
        {/* iPad Wi-Fi Card */}
        <WifiConnCard state={state} onRefresh={onRefresh} />
      </div>
    </CollapsibleCard>
  );
}
