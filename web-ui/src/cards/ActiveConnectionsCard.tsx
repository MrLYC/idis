import { apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { useToast } from '../components/Toast';
import type { AdminState, SessionInfo, WebViewerInfo } from '../types';
import { buildViewerScreenOptions, openScreenPreviewPopup } from '../utils/format';

interface ActiveConnectionsCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

export function ActiveConnectionsCard({ state, onRefresh }: ActiveConnectionsCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const sessions = state.sessions || [];
  const viewers = state.web_viewers || [];
  const p2p = state.web_p2p || {};
  const screens = state.screens || [];
  const windows = state.windows || [];

  const screenOpts = buildViewerScreenOptions(
    screens,
    !!state.host.supports_independent_web_screen,
    windows,
  );
  const buildIpadScreenOptions = (sess: SessionInfo) => {
    const selfFp = (sess.fingerprint || '').trim().toLowerCase();
    const selfName = (sess.name || '').trim().toLowerCase();
    const opts: { value: string; label: string }[] = [
      { value: '', label: '默认（跟随全局 iPad 模式）' },
      { value: 'extend', label: '独立扩展屏' },
    ];
    for (const sc of screens) {
      if (sc.id === 'independent') continue;
      if (sc.kind === 'ipad') {
        const scFp = (sc.device_fingerprint || '').trim().toLowerCase();
        if (selfFp && scFp && selfFp === scFp) continue;
        if (!selfFp && selfName && sc.id.toLowerCase() === `ipad:${selfName}`) continue;
      }
      opts.push({
        value: sc.id,
        label: `${sc.kind === 'virtual' ? '虚拟屏 · ' : ''}${sc.name || sc.id}${sc.width && sc.height ? ` (${sc.width}×${sc.height})` : ''}`,
      });
    }
    return opts;
  };

  const disconnectSession = async (key: string) => {
    const r = await apiPost('/api/admin/sessions/disconnect', { key });
    if (!r.ok) {
      showToast(r.data?.error || '断开会话失败', 'err');
      return;
    }
    showToast(key === '*' ? '已断开全部远程设备' : '已断开设备连接', 'ok');
    await onRefresh();
  };

  const assignIpadScreen = async (key: string, screenId: string, selectEl?: HTMLSelectElement, prevVal?: string) => {
    const r = await apiPost('/api/admin/sessions/screen', { key, screen_id: screenId || null });
    if (!r.ok) {
      if (selectEl && prevVal !== undefined) selectEl.value = prevVal;
      showToast(r.data?.error || '切换设备屏幕失败', 'err');
      return;
    }
    showToast('已切换远程设备目标屏幕', 'ok');
    await onRefresh();
  };

  const kickViewer = async (id: number | null) => {
    const r = await apiPost('/api/admin/viewers/disconnect', { id });
    if (!r.ok) {
      showToast(r.data?.error || '断开网页观众失败', 'err');
      return;
    }
    showToast(id === null ? '已断开全部网页观众' : `已踢出网页观众 #${id}`, 'ok');
    await onRefresh();
  };

  const assignViewerScreen = async (id: number, screenId: string, selectEl?: HTMLSelectElement, prevVal?: string) => {
    const r = await apiPost('/api/admin/viewers/screen', { id, screen_id: screenId || null });
    if (!r.ok) {
      if (selectEl && prevVal !== undefined) selectEl.value = prevVal;
      showToast(r.data?.error || '切换观众屏幕失败', 'err');
      return;
    }
    showToast(`已切换观众 #${id} 观看屏幕`, 'ok');
    await onRefresh();
  };

  const toggleViewerControl = async (id: number, grant: boolean) => {
    const r = await apiPost('/api/admin/viewers/control', { id, grant });
    if (!r.ok) {
      showToast(r.data?.error || '切换主控权失败', 'err');
      return;
    }
    const missingA11y = grant
      && state.host.capabilities?.accessibility_permission_required
      && !state.host.capabilities?.accessibility_granted;
    showToast(
      grant
        ? (missingA11y
          ? `已授予观众 #${id} 主控权（⚠ 请先授予 macOS 辅助功能权限否则点击无效）`
          : `已授予观众 #${id} 远程键鼠主控权`)
        : `已收回观众 #${id} 主控权`,
      missingA11y ? 'warn' : 'ok',
    );
    await onRefresh();
  };

  const browseRemoteViewer = async (v: WebViewerInfo) => {
    const sid = (v.target_screen || '').trim();
    const ws = state.web_screen;
    let w = ws?.logical_width || ws?.width || 1280;
    let h = ws?.logical_height || ws?.height || 720;
    if (sid.startsWith('window:')) {
      const wid = Number(sid.slice('window:'.length));
      const found = windows.find((win) => win.id === wid);
      if (found) {
        w = found.width || w;
        h = found.height || h;
      }
    }
    await openScreenPreviewPopup(sid || null, w, h, v.screen_label || '远程观众画面', (t, k) => showToast(t, k));
  };

  const p2pBadge = (() => {
    const muxTotal = (p2p.mux_hits || 0) + (p2p.mux_misses || 0);
    const hitTxt = muxTotal > 0 ? ` · 共享封装省 ${Math.round(((p2p.mux_hits || 0) * 100) / muxTotal)}%` : '';
    if (s.p2p_relay_enabled === false) return { cls: 'badge warn', text: `P2P 已关闭 · 纯 WS 零拷贝${hitTxt}` };
    if ((p2p.p2p_viewers || 0) > 0) {
      return {
        cls: 'badge ok',
        text: `P2P 加速中 · 主机直推 ${p2p.direct_viewers}/${p2p.total_viewers} 路 · 省 ${p2p.bandwidth_saved_pct}% 上行`,
      };
    }
    if ((p2p.total_viewers || 0) >= 2 && p2p.inactive_reason) {
      return { cls: 'badge warn', text: `P2P 未激活（${p2p.inactive_reason}）${hitTxt}` };
    }
    return { cls: 'badge info', text: `P2P 已就绪 · ≥2 人自动接力${hitTxt}` };
  })();

  const activeExt = s.active_extended_screens ?? sessions.filter((x) => x.authorized).length;
  const maxExt = s.max_extended_screens ?? 2;
  const activeWeb = s.active_web_viewers ?? viewers.filter((v) => !v.is_preview_only).length;
  const maxWeb = s.max_web_viewers ?? 0;

  return (
    <div class="card">
      <h2>
        <span class="row">
          <span>活跃连接</span>
          <span id="extScreensBadge" class="badge info">
            扩展屏 {activeExt}/{maxExt === 0 ? '不限' : maxExt}
          </span>
          <span id="webViewersBadge" class={`badge ${maxWeb > 0 ? 'ok' : 'warn'}`}>
            网页观众 {activeWeb}/{maxWeb}
          </span>
          <span id="p2pSummaryBadge" class={p2pBadge.cls}>{p2pBadge.text}</span>
        </span>
      </h2>

      <div class="conn-section-hd" style={{ marginTop: '4px' }}>
        <span>远程设备</span>
        <ConfirmButton
          label="断开全部设备"
          confirmLabel="确认断开全部设备？"
          onConfirm={() => disconnectSession('*')}
        />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>设备</th>
              <th>通道</th>
              <th>地址 / 指纹</th>
              <th>显示屏幕</th>
              <th>分辨率 / HiDPI</th>
              <th>状态</th>
              <th>在途/丢帧</th>
              <th>空闲</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody id="sessionsBody">
            {sessions.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ color: 'var(--muted)' }}>暂无已连接的远程设备</td>
              </tr>
            ) : (
              sessions.map((sess: SessionInfo) => {
                const curTarget = sess.target_screen || '';
                const rowIpadOpts = buildIpadScreenOptions(sess);
                if (curTarget && !rowIpadOpts.some((o) => o.value === curTarget)) {
                  rowIpadOpts.push({ value: curTarget, label: sess.screen_label || curTarget });
                }
                const resTxt = sess.width && sess.height
                  ? `${sess.width}×${sess.height}${sess.hidpi ? ` (${sess.hidpi}x)` : ''}`
                  : '-';
                const logTxt = sess.logical_width && sess.logical_height
                  && (sess.logical_width !== sess.width || sess.logical_height !== sess.height)
                  ? `逻辑 ${sess.logical_width}×${sess.logical_height}`
                  : '';
                const rttMs = sess.abr?.rtt_ms ?? sess.rtt_ms;
                const abrTier = sess.abr?.tier ?? sess.abr_tier ?? 0;
                const statusBadge = sess.awaiting_confirm
                  ? <span class="badge warn">待审批</span>
                  : (sess.stream_paused || sess.paused)
                    ? <span class="badge warn">已暂停</span>
                    : sess.streaming
                      ? <span class="badge ok">投屏中</span>
                      : <span class="badge info">已连接</span>;
                return (
                  <tr key={sess.key}>
                    <td>
                      <strong>{sess.name || 'iPad'}</strong>
                      {sess.model && <div style={{ color: 'var(--muted)', fontSize: '11px' }}>{sess.model}</div>}
                    </td>
                    <td><span class="badge info">{sess.transport}</span></td>
                    <td>
                      <code>{sess.key}</code>
                      {sess.fingerprint && (
                        <div style={{ color: 'var(--muted)', fontSize: '11px' }}>
                          <code>{sess.fingerprint}</code>
                        </div>
                      )}
                    </td>
                    <td>
                      <select
                        value={curTarget}
                        style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '170px' }}
                        onChange={(e) => {
                          const el = e.currentTarget as HTMLSelectElement;
                          void assignIpadScreen(sess.key, el.value, el, curTarget);
                        }}
                      >
                        {rowIpadOpts.map((o) => (
                          <option key={o.value} value={o.value}>{o.label}</option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <div>
                        {resTxt}
                        {sess.is_pixel_exact && <span class="badge ok" style={{ marginLeft: '4px', fontSize: '10px' }}>点对点</span>}
                      </div>
                      {logTxt && <div style={{ color: 'var(--muted)', fontSize: '11px' }}>{logTxt}</div>}
                      {typeof sess.actual_fps === 'number' && sess.actual_fps > 0 && (
                        <div style={{ color: 'var(--muted)', fontSize: '11px' }}>
                          {Math.round(sess.actual_fps)}fps
                          {typeof sess.actual_bitrate_kbps === 'number' && sess.actual_bitrate_kbps > 0
                            ? ` · ${(sess.actual_bitrate_kbps / 1000).toFixed(1)}Mbps`
                            : ''}
                          {sess.abr?.unfocused_fps_halved ? ' · 失焦降半帧' : ''}
                          {abrTier > 0 ? ` · ABR T${abrTier}` : ''}
                        </div>
                      )}
                    </td>
                    <td>{statusBadge}</td>
                    <td>
                      {sess.in_flight ?? 0}/{sess.max_in_flight ?? '-'} · 丢 {sess.dropped_frames ?? 0}
                      {typeof rttMs === 'number' && (
                        <div style={{ color: 'var(--muted)', fontSize: '11px' }}>RTT {Math.round(rttMs)}ms</div>
                      )}
                    </td>
                    <td>{sess.idle_secs ?? 0}s</td>
                    <td>
                      <button type="button" class="danger" onClick={() => void disconnectSession(sess.key)}>
                        断开
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <div class="conn-section-hd">
        <span>在线网页观众</span>
        <ConfirmButton
          label="断开全部网页观众"
          confirmLabel="确认踢出全部网页观众？"
          onConfirm={() => kickViewer(null)}
        />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Viewer ID</th>
              <th>来源地址</th>
              <th>观看屏幕</th>
              <th>传输模式</th>
              <th>已连接</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody id="viewersBody">
            {viewers.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ color: 'var(--muted)' }}>暂无在线网页观众</td>
              </tr>
            ) : (
              viewers.map((v: WebViewerInfo) => {
                const curTarget = v.target_screen || '';
                const isSingleWin = curTarget.startsWith('window:');
                const rowOpts = [...screenOpts];
                if (curTarget && !rowOpts.some((o) => o.value === curTarget)) {
                  rowOpts.push({ value: curTarget, label: v.screen_label || curTarget });
                }
                const p2pTag = v.target_screen
                  ? <span class="badge info">独立屏幕流 (WS)</span>
                  : v.p2p_active && (v.p2p_children || 0) > 0
                    ? <span class="badge ok">P2P 接力 (← #{v.p2p_parent_id} · 中继 {v.p2p_children} 人)</span>
                    : v.p2p_active
                      ? <span class="badge ok">P2P 加速 (← #{v.p2p_parent_id})</span>
                      : (v.p2p_children || 0) > 0
                        ? <span class="badge info">直连根 · 中继 {v.p2p_children} 人</span>
                        : v.p2p_parent_id
                          ? <span class="badge warn">P2P 握手中 (→ #{v.p2p_parent_id})</span>
                          : v.p2p_fallback_reason
                            ? <span class="badge warn">WS 直连 ({v.p2p_fallback_reason})</span>
                            : <span class="badge info">WS 直连</span>;

                return (
                  <tr key={v.id}>
                    <td>
                      #{v.id}
                      {v.can_control ? (
                        <> <span class="badge ok">主控中</span></>
                      ) : v.is_preview_only ? (
                        <> <span class="badge">预览</span></>
                      ) : isSingleWin ? (
                        <> <span class="badge info">单窗仅观看</span></>
                      ) : null}
                    </td>
                    <td>
                      <code>{v.peer}</code>
                      {(v.label || v.fingerprint) && (
                        <div style={{ color: 'var(--muted)', fontSize: '11px' }}>
                          {v.label || ''}{v.fingerprint && <> · <code>{v.fingerprint}</code></>}
                        </div>
                      )}
                    </td>
                    <td>
                      <select
                        class="viewer-screen-select"
                        data-id={v.id}
                        value={curTarget}
                        style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '190px' }}
                        onChange={(e) => {
                          const el = e.currentTarget as HTMLSelectElement;
                          void assignViewerScreen(v.id, el.value, el, curTarget);
                        }}
                      >
                        {rowOpts.map((o) => (
                          <option key={o.value} value={o.value}>{o.label}</option>
                        ))}
                      </select>
                    </td>
                    <td>{p2pTag}</td>
                    <td data-viewer-conn={v.id}>{v.connected_secs}s</td>
                    <td>
                      <div class="row">
                        {!v.is_preview_only && (
                          <button
                            type="button"
                            class="btn-preview-viewer"
                            title="在本地小窗预览这位远程观众当前看到的画面"
                            onClick={() => void browseRemoteViewer(v)}
                          >
                            预览
                          </button>
                        )}
                        {!v.is_preview_only && !isSingleWin && (
                          <button
                            type="button"
                            class={`${v.can_control ? 'warn' : 'primary'} btn-toggle-control`}
                            onClick={() => void toggleViewerControl(v.id, !v.can_control)}
                          >
                            {v.can_control ? '收回主控' : '设为主控'}
                          </button>
                        )}
                        <button
                          type="button"
                          class="danger btn-kick-viewer"
                          onClick={() => void kickViewer(v.id)}
                        >
                          踢出
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
