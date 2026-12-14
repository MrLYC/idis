import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { InlineRename } from '../components/InlineRename';
import { RowActionMenu, type RowActionItem } from '../components/RowActionMenu';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, TrustedDevice } from '../types';
import { formatLocalDateTime } from '../utils/format';

interface TrustedDevicesCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const TRUST_TTL_PRESETS = [
  { value: '24', label: '1天 (24h)' },
  { value: '72', label: '3天 (72h)' },
  { value: '168', label: '7天 (168h)' },
  { value: '720', label: '30天 (720h)' },
  { value: '0', label: '永不过期', okStyle: true },
  { value: 'custom', label: '自定义' },
];

type ShowToast = ReturnType<typeof useToast>;

interface TrustPolicyDraft {
  ttlKey: string;
  ttlHours: string;
  cleanupMins: string;
}

interface PolicyMsgState {
  text: string;
  kind: '' | 'ok' | 'err' | 'warn';
}

interface TrustMsgState {
  text: string;
  kind: '' | 'ok' | 'err';
}

function ttlKeyOf(hours: number): string {
  return TRUST_TTL_PRESETS.some((p) => p.value === String(hours)) ? String(hours) : 'custom';
}

function validateTrustPolicy(rawHours: number, rawMins: number): string | null {
  if (!Number.isInteger(rawHours) || rawHours < 0 || rawHours > 8760) {
    return '受信有效期需为 0 ~ 8760 之间的整数小时';
  }
  if (!Number.isInteger(rawMins) || rawMins < 0 || rawMins > 10080) {
    return '检查间隔需为 0 ~ 10080 之间的整数分钟';
  }
  return null;
}

function confirmDestructiveShrink(rawHours: number, prevHours: number, devices: TrustedDevice[]): boolean {
  const isShortening = rawHours > 0 && (prevHours === 0 || rawHours < prevHours);
  if (!isShortening) return true;
  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSecs = rawHours * 3600;
  const wouldPrune = devices.filter(
    (d) => !d.connected && (nowSec - Number(d.last_seen_at || d.last_connected_at || d.trusted_at || 0)) > ttlSecs,
  );
  if (wouldPrune.length > 0 && typeof window.confirm === 'function') {
    return window.confirm(
      `将受信有效期缩短为 ${rawHours} 小时后，当前已有 ${wouldPrune.length} 台离线受信设备超过该时长，保存后会被立即永久清理，确认继续吗？`,
    );
  }
  return true;
}

function formatTrustPolicySummary(rawHours: number, rawMins: number): string {
  const ttlDesc = rawHours === 0 ? '永不过期' : `${rawHours} 小时（在线/重连自动续期）`;
  const cleanDesc = rawHours === 0 ? '无需定时清理' : (rawMins === 0 ? '关闭定时检查' : `每 ${rawMins} 分钟检查`);
  return `受信策略已保存：${ttlDesc} · ${cleanDesc}`;
}

function formatDevPrefs(t: TrustedDevice): string {
  const parts: string[] = [];
  if (t.width != null && t.height != null) parts.push(t.width > 0 ? `${t.width}×${t.height}` : '自动分辨率');
  if (t.fps != null) parts.push(`${t.fps}fps`);
  if (t.bitrate_mbps != null) parts.push(`${t.bitrate_mbps}M`);
  if (t.hidpi != null) parts.push(`${t.hidpi}x`);
  if (t.max_pixel_edge != null) parts.push(t.max_pixel_edge > 0 ? `上限${t.max_pixel_edge}px` : '自动像素');
  if (t.adaptive_quality != null) parts.push(t.adaptive_quality ? 'ABR开' : 'ABR关');
  return parts.join(' · ');
}

async function postTrustedAction(
  endpoint: string,
  body: Record<string, unknown>,
  okMsg: string,
  errMsg: string,
  showToast: ShowToast,
  onRefresh: () => Promise<void>,
) {
  const r = await apiPost(endpoint, body);
  if (!r.ok) {
    showToast(r.data?.error || errMsg, 'err');
    return;
  }
  showToast(okMsg, 'ok');
  await onRefresh();
}

function LastConnectedCell({ device: t, nowSec }: { device: TrustedDevice; nowSec: number }) {
  const ts = Number(t.last_connected_at || t.last_seen_at || 0);
  const exact = formatLocalDateTime(ts);
  if (t.connected) {
    return (
      <>
        <span style={{ color: 'var(--ok)', fontWeight: 600, fontSize: '12px' }}>当前在线</span>
        {exact && <div style={{ color: 'var(--muted)', fontSize: '11px' }} title={exact}>{exact}</div>}
      </>
    );
  }
  if (!ts || !exact) return <span style={{ color: 'var(--muted)', fontSize: '12px' }}>暂无记录</span>;
  const diff = Math.max(0, nowSec - ts);
  const rel = diff < 60
    ? '刚刚'
    : diff < 3600
      ? `${Math.floor(diff / 60)} 分钟前`
      : diff < 86400
        ? `${Math.floor(diff / 3600)} 小时前`
        : `${Math.floor(diff / 86400)} 天前`;
  return (
    <>
      <span style={{ fontSize: '12px' }} title={exact}>{rel}</span>
      <div style={{ color: 'var(--muted)', fontSize: '11px' }}>{exact}</div>
    </>
  );
}

function ExpiryCell({ device: t, nowSec }: { device: TrustedDevice; nowSec: number }) {
  if (!t.expires_at) return <span class="badge ok">永不过期</span>;
  const rem = Math.max(0, Number(t.expires_at) - nowSec);
  if (rem <= 0) return <span class="badge warn">已到期(待清理)</span>;
  const days = Math.floor(rem / 86400);
  const hrs = Math.floor((rem % 86400) / 3600);
  const mins = Math.floor((rem % 3600) / 60);
  const remTxt = days > 0 ? `${days}天${hrs}小时` : (hrs > 0 ? `${hrs}小时${mins}分` : `${Math.max(1, mins)}分钟`);
  return (
    <span
      class={`badge ${rem < 21600 ? 'warn' : 'info'}`}
      title="在线或有效期内再次连接将重置为全局有效期"
    >
      剩余 {remTxt}
    </span>
  );
}

function TrustPolicyPanel({
  draft,
  dirty,
  isForever,
  policyMsg,
  onPatchDraft,
  onReset,
  onSave,
}: {
  draft: TrustPolicyDraft;
  dirty: boolean;
  isForever: boolean;
  policyMsg: PolicyMsgState;
  onPatchDraft: (patch: Partial<TrustPolicyDraft>) => void;
  onReset: () => void;
  onSave: () => Promise<void>;
}) {
  return (
    <div class="trust-policy-panel">
      <div class="sku-form" style={{ gap: '8px' }}>
        <div class="sku-row">
          <div class="sku-label">受信有效期</div>
          <div class="sku-body">
            <SkuChips
              id="trustTtlChips"
              options={TRUST_TTL_PRESETS}
              selected={draft.ttlKey}
              onSelect={(val) => {
                if (val === 'custom') {
                  onPatchDraft({ ttlKey: 'custom' });
                } else {
                  onPatchDraft({ ttlKey: String(val), ttlHours: String(val) });
                }
              }}
            />
            {draft.ttlKey === 'custom' && (
              <div class="sku-custom">
                <input
                  id="trustTtlInput"
                  type="number"
                  min={0}
                  max={8760}
                  style={{ width: '88px', padding: '4px 8px', fontSize: '12px' }}
                  value={draft.ttlHours}
                  onInput={(e) => onPatchDraft({ ttlHours: (e.currentTarget as HTMLInputElement).value })}
                  onKeyDown={(e) => { if (e.key === 'Enter') void onSave(); }}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>小时（0 = 永不过期，上限 8760）</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">过期检查间隔</div>
          <div class="sku-body">
            <div class="row" style={{ gap: '8px' }}>
              <input
                id="trustCleanupInput"
                type="number"
                min={0}
                max={10080}
                disabled={isForever}
                style={{ width: '84px', padding: '4px 8px', fontSize: '12px' }}
                value={draft.cleanupMins}
                onInput={(e) => onPatchDraft({ cleanupMins: (e.currentTarget as HTMLInputElement).value })}
                onKeyDown={(e) => { if (e.key === 'Enter') void onSave(); }}
              />
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>
                {isForever
                  ? '当前为「永不过期」，无需定时清理'
                  : '分钟（0 = 关闭定时检查，仅在启动或新连接时检查）'}
              </span>
            </div>
          </div>
        </div>

        <div class="sku-actions" style={{ marginTop: 0, paddingTop: '8px' }}>
          <span class="sku-preview">
            全局统一生效：在线或有效期内重连自动续期，超期离线设备将被清理（缩短有效期时若影响离线设备会先弹出确认）
          </span>
          <span class="row">
            {dirty && <span class="badge warn">待保存</span>}
            <button
              type="button"
              id="btnSaveTrustPolicy"
              class={`primary${dirty ? ' pulse' : ''}`}
              style={{ padding: '5px 12px', fontSize: '12px' }}
              onClick={() => void onSave()}
            >
              保存策略
            </button>
            {dirty && (
              <button
                type="button"
                style={{ padding: '5px 10px', fontSize: '12px' }}
                onClick={onReset}
              >
                放弃
              </button>
            )}
          </span>
        </div>
        {policyMsg.text && <div class={`msg ${policyMsg.kind}`} style={{ marginTop: 0 }}>{policyMsg.text}</div>}
      </div>
    </div>
  );
}

function AddTrustedForm({
  addFp,
  addName,
  trustMsg,
  onFpInput,
  onNameInput,
  onAdd,
}: {
  addFp: string;
  addName: string;
  trustMsg: TrustMsgState;
  onFpInput: (val: string) => void;
  onNameInput: (val: string) => void;
  onAdd: () => Promise<void>;
}) {
  return (
    <>
      <div class="row" style={{ marginBottom: '12px' }}>
        <input
          id="addFingerprint"
          type="text"
          placeholder="设备指纹，如 fp:a1b2c3d4e5f60718293a4b5c"
          value={addFp}
          onInput={(e) => onFpInput((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => { if (e.key === 'Enter') void onAdd(); }}
        />
        <input
          id="addName"
          type="text"
          placeholder="备注名称，如 My iPad"
          value={addName}
          onInput={(e) => onNameInput((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => { if (e.key === 'Enter') void onAdd(); }}
        />
        <button type="button" class="ok" onClick={() => void onAdd()}>添加受信设备</button>
      </div>
      {trustMsg.text && <div id="trustMsg" class={`msg ${trustMsg.kind}`}>{trustMsg.text}</div>}
    </>
  );
}

function TrustedDeviceRow({
  device: t,
  nowSec,
  onRename,
  onToggleAutoCtrl,
  onClearPrefs,
  onRevoke,
}: {
  device: TrustedDevice;
  nowSec: number;
  onRename: (fp: string, nextName: string) => Promise<boolean>;
  onToggleAutoCtrl: (fp: string, enabled: boolean) => Promise<void>;
  onClearPrefs: (fp: string) => Promise<void>;
  onRevoke: (fp: string) => Promise<void>;
}) {
  const prefTxt = formatDevPrefs(t);
  const isWeb = t.is_web === true || String(t.model || '').toLowerCase() === 'web browser';
  const isAutoCtrl = isWeb && !!t.auto_web_control;
  const menuItems: RowActionItem[] = [];
  if (isWeb) {
    menuItems.push({
      id: 'toggle-auto-ctrl',
      label: isAutoCtrl ? '取消固定主控' : '设为固定主控',
      active: isAutoCtrl,
      title: '开启后该授信网页设备连接即自动获得主控，并可在观看页面开关控制权',
      onSelect: () => onToggleAutoCtrl(t.fingerprint, !isAutoCtrl),
    });
  }
  if (prefTxt) {
    menuItems.push({
      id: 'clear-prefs',
      label: '重置偏好',
      title: '重置该设备的独立偏好，恢复跟随全局设置',
      onSelect: () => onClearPrefs(t.fingerprint),
    });
  }
  menuItems.push({
    id: 'revoke',
    label: '移除授信',
    confirmLabel: '确认移除？',
    danger: true,
    dividerBefore: true,
    onSelect: () => onRevoke(t.fingerprint),
  });
  return (
    <tr data-trusted-fp={t.fingerprint}>
      <td class="col-nowrap">
        {t.connected ? (
          <span class="badge ok">
            {(t.active_connections || 1) > 1 ? `接入中 ×${t.active_connections}` : '接入中'}
          </span>
        ) : (
          <span class="badge" style={{ background: 'rgba(139,148,158,.16)', color: 'var(--muted)' }}>
            离线
          </span>
        )}
      </td>
      <InlineRename
        value={t.name}
        editable={true}
        maxLength={64}
        as="td"
        cellClassName="trusted-name-cell"
        tooltip={`设备指纹：${t.fingerprint}（双击或按 Enter 改名）`}
        inputAttr="data-trusted-rename-input"
        slotClassName="trusted-name-trigger"
        dataAttrs={{ 'data-fp': t.fingerprint, 'data-name': t.name }}
        onSave={(next) => onRename(t.fingerprint, next)}
      />
      <td class="col-nowrap">{t.model}</td>
      <td class="col-nowrap"><LastConnectedCell device={t} nowSec={nowSec} /></td>
      <td class="col-nowrap"><ExpiryCell device={t} nowSec={nowSec} /></td>
      <td>
        {isAutoCtrl && (
          <>
            <span class="badge ok" title="网页连接时自动授予主控权，且可在观看页自由开关控制权">
              固定主控
            </span>{' '}
          </>
        )}
        {prefTxt ? (
          <span class="badge warn" title="连接时会优先套用该设备的独立偏好">{prefTxt}</span>
        ) : !isAutoCtrl ? (
          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>跟随全局</span>
        ) : null}
      </td>
      <td class="col-nowrap" style={{ textAlign: 'right' }}>
        <div class="trusted-actions">
          <RowActionMenu ariaLabel={`${t.name} 更多操作`} items={menuItems} />
        </div>
      </td>
    </tr>
  );
}

export function TrustedDevicesCard({ state, syncGen = 0, onRefresh }: TrustedDevicesCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const devices = state.trusted_devices || [];

  const serverPolicy: TrustPolicyDraft = {
    ttlKey: ttlKeyOf(s.trust_ttl_hours ?? 72),
    ttlHours: String(s.trust_ttl_hours ?? 72),
    cleanupMins: String(s.trust_cleanup_mins ?? 120),
  };

  // Unified draft hook: 2s background polling NEVER overwrites unsaved edits!
  const policyDraft = useServerDraft(serverPolicy, syncGen);
  const [policyMsg, setPolicyMsg] = useState<PolicyMsgState>({ text: '', kind: '' });

  const [addFp, setAddFp] = useState('');
  const [addName, setAddName] = useState('');
  const [trustMsg, setTrustMsg] = useState<TrustMsgState>({ text: '', kind: '' });

  const isForever =
    policyDraft.draft.ttlKey === '0' ||
    (policyDraft.draft.ttlKey === 'custom' && Number(policyDraft.draft.ttlHours) === 0);

  const saveTrustPolicy = async () => {
    const rawHours = policyDraft.draft.ttlKey === 'custom'
      ? Number(policyDraft.draft.ttlHours)
      : Number(policyDraft.draft.ttlKey);
    const rawMins = Number(policyDraft.draft.cleanupMins);
    const validationErr = validateTrustPolicy(rawHours, rawMins);
    if (validationErr) {
      setPolicyMsg({ text: validationErr, kind: 'err' });
      showToast(validationErr, 'err');
      return;
    }

    // Destructive shrink guard: warn before immediately pruning expired offline trusted devices!
    if (!confirmDestructiveShrink(rawHours, s.trust_ttl_hours ?? 72, devices)) {
      return;
    }

    const r = await apiPost('/api/admin/settings', {
      trust_ttl_hours: rawHours,
      trust_cleanup_mins: rawMins,
    });
    if (!r.ok) {
      const err = r.data?.error || '保存受信有效期失败';
      setPolicyMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    policyDraft.markSaved({
      ttlKey: ttlKeyOf(rawHours),
      ttlHours: String(rawHours),
      cleanupMins: String(rawMins),
    });
    const summary = formatTrustPolicySummary(rawHours, rawMins);
    setPolicyMsg({ text: summary, kind: 'ok' });
    showToast(summary, 'ok');
    await onRefresh();
  };

  const addTrusted = async () => {
    const fp = addFp.trim();
    const nm = addName.trim();
    if (!fp) {
      setTrustMsg({ text: '请输入设备指纹', kind: 'err' });
      return;
    }
    const r = await apiPost('/api/admin/trusted/add', { fingerprint: fp, name: nm || fp });
    if (!r.ok) {
      const err = r.data?.error || '添加受信设备失败';
      setTrustMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setAddFp('');
    setAddName('');
    setTrustMsg({ text: '已添加受信设备', kind: 'ok' });
    showToast('已添加受信设备', 'ok');
    await onRefresh();
  };

  const renameTrusted = async (fp: string, nextName: string): Promise<boolean> => {
    const trimmed = nextName.trim();
    if (!trimmed) {
      showToast('设备名称不能为空', 'warn');
      return false;
    }
    const r = await apiPost('/api/admin/trusted/rename', { fingerprint: fp, name: trimmed });
    if (!r.ok) {
      showToast(r.data?.error || '受信设备改名失败', 'err');
      return false;
    }
    showToast(`已将受信设备改名为「${trimmed}」`, 'ok');
    await onRefresh();
    return true;
  };

  const toggleAutoCtrl = (fp: string, enabled: boolean) =>
    postTrustedAction(
      '/api/admin/trusted/auto-control',
      { fingerprint: fp, enabled },
      enabled ? '已设为固定主控网页设备' : '已取消固定主控',
      '更新固定主控失败',
      showToast,
      onRefresh,
    );

  const clearPrefs = (fp: string) =>
    postTrustedAction(
      '/api/admin/trusted/clear-prefs',
      { fingerprint: fp },
      '已重置该设备的独立偏好',
      '重置偏好失败',
      showToast,
      onRefresh,
    );

  const revokeTrusted = (fp: string) =>
    postTrustedAction(
      '/api/admin/trusted/revoke',
      { fingerprint: fp },
      '已撤销该设备信任',
      '撤销信任失败',
      showToast,
      onRefresh,
    );

  const onlineCount = devices.filter((t) => !!t.connected).length;
  const nowSec = Math.floor(Date.now() / 1000);

  return (
    <CollapsibleCard
      title={
        <>
          <span>受信设备</span>
          <span id="trustedCountBadge" class={`badge ${onlineCount > 0 ? 'ok' : 'info'}`}>
            {onlineCount > 0 ? `${devices.length}（${onlineCount} 接入中）` : String(devices.length)}
          </span>
        </>
      }
      actions={
        <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }} id="trustFilePath">
          {state.host.trusted_store || state.host.trust_path || ''}
        </span>
      }
    >
      {/* Redesigned Trust Policy Panel: .sku-chips + explicit Save + anti-clobber + shrink confirmation */}
      <TrustPolicyPanel
        draft={policyDraft.draft}
        dirty={policyDraft.dirty}
        isForever={isForever}
        policyMsg={policyMsg}
        onPatchDraft={policyDraft.patchDraft}
        onReset={policyDraft.reset}
        onSave={saveTrustPolicy}
      />

      <AddTrustedForm
        addFp={addFp}
        addName={addName}
        trustMsg={trustMsg}
        onFpInput={setAddFp}
        onNameInput={setAddName}
        onAdd={addTrusted}
      />

      <div class="table-wrap">
        <table class="trusted-table">
          <thead>
            <tr>
              <th>状态</th>
              <th>名称</th>
              <th>型号</th>
              <th>最后接入</th>
              <th>有效期</th>
              <th>独立偏好</th>
              <th style={{ textAlign: 'right' }}>操作</th>
            </tr>
          </thead>
          <tbody id="trustedBody">
            {devices.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ color: 'var(--muted)' }}>暂无受信设备</td>
              </tr>
            ) : (
              devices.map((t) => (
                <TrustedDeviceRow
                  key={t.fingerprint}
                  device={t}
                  nowSec={nowSec}
                  onRename={renameTrusted}
                  onToggleAutoCtrl={toggleAutoCtrl}
                  onClearPrefs={clearPrefs}
                  onRevoke={revokeTrusted}
                />
              ))
            )}
          </tbody>
        </table>
      </div>
    </CollapsibleCard>
  );
}
