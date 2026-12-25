import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { type ChipOption, SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type {
  AdminState,
  ClusterState,
  DiscoveredPeer,
  OutgoingPairAttempt,
  PairedPeerInfo,
  PeerMessageRecord,
} from '../types';

interface ClusterCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

const VCP_INPUT_CHIPS: ChipOption<number>[] = [
  { value: 0, label: '未设置' },
  { value: 15, label: 'DP1' },
  { value: 16, label: 'DP2' },
  { value: 17, label: 'HDMI1' },
  { value: 18, label: 'HDMI2' },
  { value: 27, label: 'USB-C' },
];

interface ClusterConfigDraft {
  enabled: boolean;
  discovery_enabled: boolean;
  allow_insecure_peer_tls: boolean;
  local_input_code: number;
  monitor_match: string;
  auto_claim_on_wake: boolean;
  auto_claim_on_unlock: boolean;
  auto_claim_peer_id: string;
}

function pairStatusLabel(status: string): { text: string; cls: string } {
  if (status === 'pending') return { text: '等待审批', cls: 'warn' };
  if (status === 'approved') return { text: '已配对', cls: 'ok' };
  if (status === 'denied') return { text: '已拒绝', cls: 'err' };
  if (status === 'timeout' || status === 'expired') return { text: '已超时', cls: 'warn' };
  return { text: status || '未知', cls: 'info' };
}

function formatPeerOs(os: string): string {
  if (os === 'macos') return 'macOS';
  if (os === 'windows') return 'Windows';
  if (os === 'linux') return 'Linux';
  return os || '未知系统';
}

function ClusterLocalSection({
  cluster,
  draft,
  dirty,
  saving,
  busy,
  onPatch,
  onSave,
  onClaim,
  onRefreshPeers,
}: {
  cluster: ClusterState;
  draft: ClusterConfigDraft;
  dirty: boolean;
  saving: boolean;
  busy: boolean;
  onPatch: (p: Partial<ClusterConfigDraft>) => void;
  onSave: () => Promise<void>;
  onClaim: () => Promise<void>;
  onRefreshPeers: () => Promise<void>;
}) {
  return (
    <div class="sub-panel" style={{ marginTop: 0 }}>
      <div class="row" style={{ justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
        <div class="row" style={{ gap: '12px', flexWrap: 'wrap' }}>
          <label class="row" style={{ gap: '6px', cursor: 'pointer', fontSize: '13px' }}>
            <input
              id="clusterEnabledChk"
              type="checkbox"
              checked={draft.enabled}
              onChange={(e) => onPatch({ enabled: (e.currentTarget as HTMLInputElement).checked })}
            />
            <strong>启用局域网集群</strong>
          </label>
          <label class="row" style={{ gap: '6px', cursor: 'pointer', fontSize: '12px' }}>
            <input
              id="clusterDiscoveryChk"
              type="checkbox"
              checked={draft.discovery_enabled}
              onChange={(e) => onPatch({ discovery_enabled: (e.currentTarget as HTMLInputElement).checked })}
            />
            <span>mDNS 自动发现</span>
          </label>
          <label class="row" style={{ gap: '6px', cursor: 'pointer', fontSize: '12px' }}>
            <input
              id="clusterInsecureTlsChk"
              type="checkbox"
              checked={draft.allow_insecure_peer_tls}
              onChange={(e) => onPatch({ allow_insecure_peer_tls: (e.currentTarget as HTMLInputElement).checked })}
            />
            <span>允许自签名 TLS</span>
          </label>
        </div>
        <div class="row" style={{ gap: '6px' }}>
          <button
            type="button"
            id="btnClusterRefreshPeers"
            disabled={busy}
            onClick={() => void onRefreshPeers()}
          >
            刷新状态
          </button>
          <button
            type="button"
            id="btnClusterSaveConfig"
            class={dirty ? 'primary' : undefined}
            disabled={saving || !dirty}
            onClick={() => void onSave()}
          >
            {saving ? '保存中…' : '保存集群设置'}
          </button>
        </div>
      </div>

      <div style={{ marginTop: '10px', fontSize: '12px', color: 'var(--muted)' }}>
        <span>本机节点 ID：</span>
        <code>{cluster.node_id || '开启后自动生成'}</code>
        {cluster.local_monitors.length > 0 ? (
          <span style={{ marginLeft: '10px' }}>
            识别到物理显示器：{cluster.local_monitors.map((m) => `${m.name} (${m.current_input_label || '未知'})`).join('、')}
          </span>
        ) : (
          <span style={{ marginLeft: '10px' }}>未检测到支持本机 DDC/CI 的外接显示器（可通过已配对主机代为切屏）</span>
        )}
      </div>

      <div style={{ marginTop: '12px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
        <div class="row" style={{ gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '12px', color: 'var(--muted)', minWidth: '88px' }}>本机输入源：</span>
          <SkuChips
            id="clusterLocalInputChips"
            options={VCP_INPUT_CHIPS}
            selected={draft.local_input_code}
            onSelect={(val) => onPatch({ local_input_code: val })}
          />
        </div>

        <div class="row" style={{ gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
          <label class="row" style={{ gap: '6px', fontSize: '12px' }}>
            <span style={{ color: 'var(--muted)' }}>显示器匹配关键词</span>
            <input
              id="clusterMonitorMatchInput"
              type="text"
              placeholder="留空匹配首台显示器"
              style={{ width: '160px', padding: '4px 8px', fontSize: '12px' }}
              value={draft.monitor_match}
              onInput={(e) => onPatch({ monitor_match: (e.currentTarget as HTMLInputElement).value })}
            />
          </label>
          <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
            <input
              id="clusterAutoClaimWakeChk"
              type="checkbox"
              checked={draft.auto_claim_on_wake}
              onChange={(e) => onPatch({ auto_claim_on_wake: (e.currentTarget as HTMLInputElement).checked })}
            />
            <span>亮屏/唤醒时自动抢回</span>
          </label>
          <label class="row" style={{ gap: '5px', fontSize: '12px', cursor: 'pointer' }}>
            <input
              id="clusterAutoClaimUnlockChk"
              type="checkbox"
              checked={draft.auto_claim_on_unlock}
              onChange={(e) => onPatch({ auto_claim_on_unlock: (e.currentTarget as HTMLInputElement).checked })}
            />
            <span>解锁时自动抢回</span>
          </label>
          <label class="row" style={{ gap: '6px', fontSize: '12px' }}>
            <span style={{ color: 'var(--muted)' }}>优先协作节点</span>
            <select
              id="clusterAutoClaimPeerSelect"
              style={{ padding: '4px 8px', fontSize: '12px' }}
              value={draft.auto_claim_peer_id}
              onChange={(e) => onPatch({ auto_claim_peer_id: (e.currentTarget as HTMLSelectElement).value })}
            >
              <option value="">全部已配对节点</option>
              {cluster.peers.map((p) => (
                <option key={p.node_id} value={p.node_id}>{p.name}</option>
              ))}
            </select>
          </label>
          <button
            type="button"
            id="btnClusterClaimNow"
            class="primary"
            disabled={busy || draft.local_input_code === 0}
            onClick={() => void onClaim()}
          >
            立即抢回本机
          </button>
        </div>
      </div>
    </div>
  );
}

function ClusterDiscoverySection({
  discovered,
  outgoing,
  manualUrl,
  busy,
  onManualUrlChange,
  onPairStart,
}: {
  discovered: DiscoveredPeer[];
  outgoing: OutgoingPairAttempt[];
  manualUrl: string;
  busy: boolean;
  onManualUrlChange: (v: string) => void;
  onPairStart: (endpoint: string, targetName?: string) => Promise<void>;
}) {
  return (
    <div class="sub-panel" style={{ marginTop: '12px' }}>
      <div class="row" style={{ justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap', marginBottom: '8px' }}>
        <strong style={{ fontSize: '13px' }}>发现节点与手动配对</strong>
        <div class="row" style={{ gap: '6px', flexWrap: 'wrap' }}>
          <input
            id="clusterManualEndpointInput"
            type="text"
            placeholder="http://192.168.1.x:8787"
            style={{ width: '210px', padding: '4px 8px', fontSize: '12px' }}
            value={manualUrl}
            onInput={(e) => onManualUrlChange((e.currentTarget as HTMLInputElement).value)}
          />
          <button
            type="button"
            id="btnClusterManualPair"
            disabled={busy || !manualUrl.trim()}
            onClick={() => void onPairStart(manualUrl.trim())}
          >
            发起配对
          </button>
        </div>
      </div>

      {discovered.length === 0 ? (
        <div style={{ fontSize: '12px', color: 'var(--muted)' }}>
          暂未发现局域网内其他待配对 idis 节点（请确认双方已启用局域网集群与 mDNS，或使用上方地址手动配对）。
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          {discovered.map((d) => (
            <div
              key={d.node_id}
              class="row"
              style={{
                justifyContent: 'space-between',
                padding: '6px 10px',
                border: '1px solid var(--border)',
                borderRadius: '8px',
              }}
            >
              <div style={{ fontSize: '12px' }}>
                <strong>{d.name}</strong>{' '}
                <span class="badge info">{formatPeerOs(d.os)}</span>{' '}
                {d.ddc_supported && <span class="badge ok">支持 DDC</span>}
                <div style={{ color: 'var(--muted)', marginTop: '2px' }}>
                  <code>{d.endpoints[0] || '-'}</code> · v{d.version || '?'}
                </div>
              </div>
              <button
                type="button"
                class="primary"
                disabled={busy || !d.endpoints[0]}
                onClick={() => void onPairStart(d.endpoints[0], d.name)}
              >
                发起配对
              </button>
            </div>
          ))}
        </div>
      )}

      {outgoing.length > 0 && (
        <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
          {outgoing.slice(0, 3).map((item) => {
            const st = pairStatusLabel(item.status);
            return (
              <div key={item.request_id} class="row" style={{ gap: '8px', fontSize: '12px' }}>
                <span class={`badge ${st.cls}`}>{st.text}</span>
                <code>{item.target_name || item.target_endpoint}</code>
                <span style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                  核验码 <strong>{item.verify_code}</strong>
                </span>
                {item.detail && <span style={{ color: 'var(--muted)' }}>{item.detail}</span>}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function PairedPeerRow({
  peer,
  busy,
  onUpdateInput,
  onSwitch,
  onNotify,
  onRemove,
}: {
  peer: PairedPeerInfo;
  busy: boolean;
  onUpdateInput: (nodeId: string, code: number) => Promise<void>;
  onSwitch: (peer: PairedPeerInfo) => Promise<void>;
  onNotify: (nodeId: string, msg: string) => Promise<void>;
  onRemove: (peer: PairedPeerInfo) => Promise<void>;
}) {
  const [msg, setMsg] = useState('');
  const sendMsg = async () => {
    const clean = msg.trim();
    if (!clean) return;
    await onNotify(peer.node_id, clean);
    setMsg('');
  };
  return (
    <tr>
      <td>
        <div>
          <strong>{peer.name}</strong>{' '}
          <span class={`badge ${peer.online ? 'ok' : 'info'}`}>{peer.online ? '在线' : '离线'}</span>{' '}
          {peer.host_locked && <span class="badge warn">已锁屏</span>}
        </div>
        <div style={{ fontSize: '12px', color: 'var(--muted)' }}>
          {formatPeerOs(peer.os)} · <code>{peer.endpoints[0] || '-'}</code>
        </div>
      </td>
      <td style={{ fontSize: '12px', color: 'var(--muted)' }}>
        {peer.monitors.length > 0
          ? peer.monitors.map((m) => `${m.name} (${m.current_input_label})`).join('、')
          : (peer.last_error || '未上报显示器')}
      </td>
      <td>
        <select
          aria-label={`选择 ${peer.name} 的显示器输入源`}
          style={{ padding: '4px 8px', fontSize: '12px' }}
          value={String(peer.input_code)}
          disabled={busy}
          onChange={(e) => void onUpdateInput(peer.node_id, Number((e.currentTarget as HTMLSelectElement).value))}
        >
          {VCP_INPUT_CHIPS.map((opt) => (
            <option key={opt.value} value={String(opt.value)}>{opt.label}</option>
          ))}
        </select>
      </td>
      <td>
        <div class="row" style={{ gap: '4px', flexWrap: 'nowrap' }}>
          <input
            type="text"
            placeholder="发送提示消息…"
            style={{ width: '120px', padding: '3px 6px', fontSize: '12px' }}
            value={msg}
            onInput={(e) => setMsg((e.currentTarget as HTMLInputElement).value)}
          />
          <button
            type="button"
            style={{ padding: '3px 7px', fontSize: '12px' }}
            disabled={busy || !msg.trim()}
            onClick={() => void sendMsg()}
          >
            发送
          </button>
        </div>
      </td>
      <td style={{ textAlign: 'right' }}>
        <div class="row-actions">
          <button
            type="button"
            class="primary"
            style={{ padding: '3px 8px', fontSize: '12px' }}
            disabled={busy || peer.input_code === 0}
            onClick={() => void onSwitch(peer)}
          >
            切到此主机
          </button>
          <button
            type="button"
            class="danger"
            style={{ padding: '3px 8px', fontSize: '12px' }}
            disabled={busy}
            onClick={() => void onRemove(peer)}
          >
            解除配对
          </button>
        </div>
      </td>
    </tr>
  );
}

function ClusterRecentMessages({ messages }: { messages: PeerMessageRecord[] }) {
  if (messages.length === 0) return null;
  return (
    <div style={{ marginTop: '10px', fontSize: '12px' }}>
      <strong style={{ color: 'var(--muted)' }}>最近收到的节点消息：</strong>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '4px' }}>
        {messages.slice(0, 5).map((m) => (
          <div key={m.id} style={{ color: 'var(--muted)' }}>
            <span class="badge info">{m.from_name}</span>{' '}
            {m.title && <strong>{m.title}：</strong>}
            <span>{m.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function buildClusterConfigDraft(cluster?: ClusterState): ClusterConfigDraft {
  return {
    enabled: !!cluster?.enabled,
    discovery_enabled: cluster?.discovery_enabled ?? true,
    allow_insecure_peer_tls: cluster?.allow_insecure_peer_tls ?? true,
    local_input_code: cluster?.local_input_code ?? 0,
    monitor_match: cluster?.monitor_match ?? '',
    auto_claim_on_wake: !!cluster?.auto_claim_on_wake,
    auto_claim_on_unlock: !!cluster?.auto_claim_on_unlock,
    auto_claim_peer_id: cluster?.auto_claim_peer_id ?? '',
  };
}

function PairedPeersSection({
  cluster,
  busy,
  onUpdateInput,
  onSwitch,
  onNotify,
  onRemove,
}: {
  cluster: ClusterState;
  busy: boolean;
  onUpdateInput: (nodeId: string, code: number) => Promise<void>;
  onSwitch: (peer: PairedPeerInfo) => Promise<void>;
  onNotify: (nodeId: string, message: string) => Promise<void>;
  onRemove: (peer: PairedPeerInfo) => Promise<void>;
}) {
  return (
    <div class="sub-panel" style={{ marginTop: '12px' }}>
      <strong style={{ fontSize: '13px', display: 'block', marginBottom: '8px' }}>
        已配对主机（{cluster.peers.length}）
      </strong>
      {cluster.peers.length === 0 ? (
        <div style={{ fontSize: '12px', color: 'var(--muted)' }}>
          尚未配对任何集群主机。配对并设置各主机输入源后，可在唤醒、解锁或通过全局快捷键一键切换共享显示器。
        </div>
      ) : (
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>节点</th>
                <th>显示器</th>
                <th style={{ width: '110px' }}>输入源</th>
                <th style={{ width: '190px' }}>发送消息</th>
                <th style={{ textAlign: 'right', width: '175px' }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {cluster.peers.map((peer) => (
                <PairedPeerRow
                  key={peer.node_id}
                  peer={peer}
                  busy={busy}
                  onUpdateInput={onUpdateInput}
                  onSwitch={onSwitch}
                  onNotify={onNotify}
                  onRemove={onRemove}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {cluster.last_display_switch && (
        <div style={{ marginTop: '8px', fontSize: '12px', color: 'var(--muted)' }}>
          最近切屏：<span class={`badge ${cluster.last_display_switch.ok ? 'ok' : 'warn'}`}>
            {cluster.last_display_switch.ok ? '成功' : '失败'}
          </span>{' '}
          {cluster.last_display_switch.detail}
        </div>
      )}
      <ClusterRecentMessages messages={cluster.recent_messages} />
    </div>
  );
}

function useClusterActions(
  onRefresh: () => Promise<void>,
  showToast: ReturnType<typeof useToast>,
  setBusy: (v: boolean) => void,
) {
  const runAction = async (fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
    } finally {
      setBusy(false);
    }
  };
  const postWithToast = async (
    url: string,
    body: Record<string, unknown>,
    okMsg: string,
    errMsg: string,
    refresh = true,
  ) => {
    const r = await apiPost<{ message?: string }>(url, body);
    showToast(r.ok ? (r.data?.message || okMsg) : (r.data?.error || errMsg), r.ok ? 'ok' : 'err');
    if (refresh) await onRefresh();
  };
  return {
    claimNow: (code: number) => runAction(() =>
      postWithToast('/api/admin/cluster/display/claim', { input_code: code }, '已将显示器切回本机', '抢回显示器失败'),
    ),
    refreshPeers: () => runAction(() =>
      postWithToast('/api/admin/cluster/peers/refresh', {}, '已刷新集群节点状态', '刷新失败'),
    ),
    pairStart: (endpoint: string, targetName: string, clearInput: () => void) => runAction(async () => {
      const r = await apiPost<{ pair?: { verify_code?: string } }>('/api/admin/cluster/pair/start', {
        endpoint,
        target_name: targetName,
      });
      if (!r.ok) {
        showToast(r.data?.error || '发起配对失败', 'err');
        return;
      }
      showToast(`已发送配对请求（核验码 ${r.data?.pair?.verify_code || ''}），请在对方管理页审批`, 'ok');
      clearInput();
      await onRefresh();
    }),
    updatePeerInput: (nodeId: string, code: number) => runAction(() =>
      postWithToast('/api/admin/cluster/peers/update', { node_id: nodeId, input_code: code }, '已更新节点输入源', '更新失败'),
    ),
    switchToPeer: (peer: PairedPeerInfo) => runAction(() =>
      postWithToast(
        '/api/admin/cluster/display/switch',
        { peer_id: peer.node_id, input_code: peer.input_code },
        `已切至 ${peer.name}`,
        '切屏失败',
      ),
    ),
    notifyPeer: (nodeId: string, message: string) => runAction(() =>
      postWithToast('/api/admin/cluster/notify', { peer_id: nodeId, title: '集群消息', message }, '消息已发送', '发送失败', false),
    ),
    removePeer: (peer: PairedPeerInfo) => runAction(() =>
      postWithToast('/api/admin/cluster/peers/remove', { node_id: peer.node_id }, `已解除与 ${peer.name} 的配对`, '解除配对失败'),
    ),
  };
}

export function ClusterCard({ state, onRefresh }: ClusterCardProps) {
  const showToast = useToast();
  const cluster = state.cluster;
  const [manualUrl, setManualUrl] = useState('');
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState(false);
  const { draft, dirty, patchDraft, markSaved } = useServerDraft(buildClusterConfigDraft(cluster), 0);
  const actions = useClusterActions(onRefresh, showToast, setBusy);

  if (!cluster) return null;

  const saveConfig = async () => {
    setSaving(true);
    try {
      const r = await apiPost('/api/admin/cluster/config', draft);
      if (!r.ok) {
        showToast(r.data?.error || '保存集群设置失败', 'err');
        return;
      }
      markSaved(draft);
      showToast('已保存集群设置', 'ok');
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  return (
    <CollapsibleCard
      id="clusterCard"
      title={
        <>
          <span>局域网集群与多主机切屏</span>
          <span class={`badge ${cluster.enabled ? 'ok' : 'info'}`}>
            {cluster.enabled ? `已启用 · ${cluster.peers.length} 节点` : '未启用'}
          </span>
          {dirty && <span class="badge warn">未保存</span>}
        </>
      }
    >
      <ClusterLocalSection
        cluster={cluster}
        draft={draft}
        dirty={dirty}
        saving={saving}
        busy={busy}
        onPatch={patchDraft}
        onSave={saveConfig}
        onClaim={() => actions.claimNow(draft.local_input_code)}
        onRefreshPeers={actions.refreshPeers}
      />

      <ClusterDiscoverySection
        discovered={cluster.discovered_peers}
        outgoing={cluster.outgoing_pairs}
        manualUrl={manualUrl}
        busy={busy}
        onManualUrlChange={setManualUrl}
        onPairStart={(ep, name = '') => actions.pairStart(ep, name, () => setManualUrl(''))}
      />

      <PairedPeersSection
        cluster={cluster}
        busy={busy}
        onUpdateInput={actions.updatePeerInput}
        onSwitch={actions.switchToPeer}
        onNotify={actions.notifyPeer}
        onRemove={actions.removePeer}
      />
    </CollapsibleCard>
  );
}
