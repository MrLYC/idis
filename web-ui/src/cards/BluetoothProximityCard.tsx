import { useEffect, useRef, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type {
  AdminState,
  BluetoothDeviceCandidate,
  BluetoothProbeMode,
  BluetoothProximityBinding,
  BluetoothProximityConfig,
} from '../types';

interface BluetoothProximityCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const MODE_OPTIONS: { value: BluetoothProbeMode; label: string; okStyle?: boolean }[] = [
  { value: 'hybrid', label: '混合（平时 BLE · 测距用经典蓝牙）', okStyle: true },
  { value: 'ble', label: '仅 BLE' },
  { value: 'classic', label: '仅经典蓝牙' },
];

const POLL_PRESETS = [
  { value: 3, label: '3 秒' },
  { value: 5, label: '5 秒', okStyle: true },
  { value: 10, label: '10 秒' },
  { value: 15, label: '15 秒' },
];

const DROP_PRESETS = [
  { value: 25, label: '减弱 25%' },
  { value: 35, label: '减弱 35%', okStyle: true },
  { value: 50, label: '减弱 50%' },
  { value: 65, label: '减弱 65%' },
];

function defaultBinding(idx: number): BluetoothProximityBinding {
  return {
    id: `bt-${idx + 1}`,
    enabled: true,
    device_fingerprint: null,
    label: '',
    ble_id: null,
    classic_mac: null,
    mode: 'hybrid',
    poll_interval_secs: 5,
    baseline_rssi_dbm: -50,
    away_drop_pct: 35,
    return_drop_pct: 20,
    away_confirm_count: 3,
    return_confirm_count: 2,
    reopen_wifi_on_return: true,
  };
}

function normalizeServerConfig(raw?: BluetoothProximityConfig): BluetoothProximityConfig {
  if (!raw) return { enabled: false, bindings: [] };
  return {
    enabled: !!raw.enabled,
    bindings: (raw.bindings || []).map((b, i) => ({
      ...defaultBinding(i),
      ...b,
      ble_id: b.ble_id || null,
      classic_mac: b.classic_mac || null,
      device_fingerprint: b.device_fingerprint || null,
    })),
  };
}

function presenceBadge(state?: string) {
  if (state === 'nearby') return { cls: 'badge ok', text: '附近' };
  if (state === 'away') return { cls: 'badge warn', text: '已远离' };
  return { cls: 'badge info', text: '等待检测' };
}

function sourceLabel(src?: string) {
  if (src === 'ble') return 'BLE';
  if (src === 'classic') return '经典蓝牙';
  if (src === 'missing') return '无信号';
  return '空闲';
}

export function BluetoothProximityCard({
  state,
  syncGen = 0,
  onRefresh,
}: BluetoothProximityCardProps) {
  const showToast = useToast();
  const serverCfg = normalizeServerConfig(state.settings.bluetooth_proximity);
  const serverJson = JSON.stringify(serverCfg);
  const status = state.bluetooth_proximity;
  const supported = status?.supported ?? !!state.host.capabilities?.bluetooth_proximity;
  const permission = status?.permission || (supported ? 'not_determined' : 'unsupported');

  const [draft, setDraft] = useState<BluetoothProximityConfig>(serverCfg);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [scanTargetIdx, setScanTargetIdx] = useState<number>(0);
  const [candidates, setCandidates] = useState<BluetoothDeviceCandidate[]>([]);
  const lastSyncRef = useRef({ serverJson, syncGen });

  useEffect(() => {
    const syncChanged = syncGen !== lastSyncRef.current.syncGen;
    const serverChanged = serverJson !== lastSyncRef.current.serverJson;
    if (syncChanged || (serverChanged && !dirty)) {
      lastSyncRef.current = { serverJson, syncGen };
      setDraft(normalizeServerConfig(state.settings.bluetooth_proximity));
      setDirty(false);
    }
  }, [serverJson, syncGen, dirty, state.settings.bluetooth_proximity]);

  const ipadDevices = (state.trusted_devices || []).filter((d) => !d.is_web);
  const statusMap = new Map((status?.bindings || []).map((b) => [b.id, b]));

  const updateDraft = (updater: (prev: BluetoothProximityConfig) => BluetoothProximityConfig) => {
    setDraft((prev) => updater(prev));
    setDirty(true);
  };

  const updateBinding = (idx: number, patch: Partial<BluetoothProximityBinding>) => {
    updateDraft((prev) => ({
      ...prev,
      bindings: prev.bindings.map((b, i) => (i === idx ? { ...b, ...patch } : b)),
    }));
  };

  const addBinding = () => {
    updateDraft((prev) => {
      const next = defaultBinding(prev.bindings.length);
      if (ipadDevices.length === 1) {
        next.device_fingerprint = ipadDevices[0].fingerprint;
        next.label = ipadDevices[0].name || '';
      }
      return { ...prev, bindings: [...prev.bindings, next] };
    });
  };

  const removeBinding = (idx: number) => {
    updateDraft((prev) => ({
      ...prev,
      bindings: prev.bindings.filter((_, i) => i !== idx),
    }));
  };

  const handleToggleEnabled = async () => {
    const nextEnabled = !draft.enabled;
    const nextCfg: BluetoothProximityConfig = {
      enabled: nextEnabled,
      bindings:
        nextEnabled && draft.bindings.length === 0
          ? [defaultBinding(0)]
          : draft.bindings,
    };
    setSaving(true);
    try {
      const r = await apiPost('/api/admin/settings', { bluetooth_proximity: nextCfg });
      if (!r.ok) {
        showToast(r.data?.error || '切换蓝牙接近感应失败', 'err');
        return;
      }
      setDraft(nextCfg);
      setDirty(false);
      showToast(nextEnabled ? '已开启蓝牙接近感应' : '已关闭蓝牙接近感应', 'ok');
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async () => {
    if (saving) return;
    setSaving(true);
    try {
      const r = await apiPost('/api/admin/settings', { bluetooth_proximity: draft });
      if (!r.ok) {
        showToast(r.data?.error || '保存蓝牙接近配置失败', 'err');
        return;
      }
      setDirty(false);
      showToast('蓝牙接近感应配置已保存并立即生效', 'ok');
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const handleScan = async (targetIdx: number) => {
    setScanTargetIdx(targetIdx);
    setScanning(true);
    try {
      const r = await apiPost<{
        ok?: boolean;
        devices?: BluetoothDeviceCandidate[];
        permission?: string;
        error?: string;
      }>('/api/admin/bluetooth/scan', {});
      if (!r.ok) {
        showToast(r.data?.error || '扫描蓝牙设备失败', 'err');
        return;
      }
      const list = r.data?.devices || [];
      setCandidates(list);
      if (list.length === 0) {
        showToast(
          r.data?.permission === 'denied'
            ? '缺少蓝牙权限：请在系统设置 → 隐私与安全性 → 蓝牙中勾选 idis'
            : '暂未发现附近 BLE 或已配对经典蓝牙设备，请确认 iPad 蓝牙已开启',
          'warn',
        );
      } else {
        showToast(`发现 ${list.length} 个蓝牙设备，点击即可绑定`, 'ok');
      }
    } finally {
      setScanning(false);
    }
  };

  const applyCandidate = (cand: BluetoothDeviceCandidate) => {
    const idx = Math.min(scanTargetIdx, Math.max(0, draft.bindings.length - 1));
    if (draft.bindings.length === 0) {
      const fresh = defaultBinding(0);
      if (cand.ble_id) fresh.ble_id = cand.ble_id;
      if (cand.classic_mac) fresh.classic_mac = cand.classic_mac;
      if (cand.name) fresh.label = cand.name;
      if (typeof cand.rssi_dbm === 'number') fresh.baseline_rssi_dbm = Math.max(-95, Math.min(-20, cand.rssi_dbm));
      updateDraft((prev) => ({ ...prev, bindings: [fresh] }));
      return;
    }
    const patch: Partial<BluetoothProximityBinding> = {};
    if (cand.ble_id) patch.ble_id = cand.ble_id;
    if (cand.classic_mac) patch.classic_mac = cand.classic_mac;
    if (!draft.bindings[idx].label && cand.name) patch.label = cand.name;
    updateBinding(idx, patch);
    showToast(`已填入 ${cand.name}（${cand.kind === 'classic' ? '经典蓝牙 MAC' : 'BLE UUID'}）`, 'ok');
  };

  const handleProbe = async (idx: number, setAsBaseline: boolean) => {
    const b = draft.bindings[idx];
    if (!b) return;
    setProbingId(b.id);
    try {
      const r = await apiPost<{
        ok?: boolean;
        rssi_dbm?: number | null;
        strength_pct?: number | null;
        source?: string;
        message?: string;
        error?: string;
      }>('/api/admin/bluetooth/probe', {
        binding_id: b.id,
        mode: b.mode,
        ble_id: b.ble_id || null,
        classic_mac: b.classic_mac || null,
      });
      if (!r.ok) {
        showToast(r.data?.error || '蓝牙测距失败', 'err');
        return;
      }
      if (r.data?.ok && typeof r.data.rssi_dbm === 'number') {
        if (setAsBaseline) {
          const clamped = Math.max(-95, Math.min(-20, r.data.rssi_dbm));
          updateBinding(idx, { baseline_rssi_dbm: clamped });
          showToast(`已校准基准值：${clamped} dBm（强度 ${r.data.strength_pct ?? 0}%）`, 'ok');
        } else {
          showToast(r.data.message || `当前信号 ${r.data.rssi_dbm} dBm`, 'ok');
        }
        await onRefresh();
      } else {
        showToast(r.data?.message || '未探测到设备信号', 'warn');
      }
    } finally {
      setProbingId(null);
    }
  };

  return (
    <div class="card" id="bluetoothProximityCard">
      <h2>
        <span class="row">
          <span>蓝牙接近感应（远离自动断连 · 靠近重开）</span>
          <span
            id="btProximityStatusBadge"
            class={`badge ${draft.enabled ? 'ok' : 'info'}`}
          >
            {draft.enabled ? '已开启' : '未开启'}
          </span>
          {!supported && <span class="badge warn">当前系统暂不支持</span>}
          {supported && permission === 'denied' && (
            <span class="badge err" id="btPermDeniedBadge">
              缺少蓝牙权限
            </span>
          )}
          {dirty && <span class="badge warn">待保存</span>}
        </span>
        <span class="row">
          <button
            type="button"
            id="btnToggleBtProximity"
            class={draft.enabled ? 'warn' : 'ok'}
            disabled={saving || !supported}
            onClick={() => void handleToggleEnabled()}
          >
            {draft.enabled ? '关闭检测' : '开启检测'}
          </button>
          <button
            type="button"
            id="btnAddBtBinding"
            disabled={!supported || draft.bindings.length >= 16}
            onClick={addBinding}
          >
            + 绑定 iPad
          </button>
        </span>
      </h2>

      <div style={{ color: 'var(--muted)', fontSize: '12px', marginBottom: '10px' }}>
        平时默认以低功耗 <strong>BLE 被动监听</strong>为主，仅在信号接近阈值或需确认距离时按需触发
        <strong>经典蓝牙（固定 MAC）</strong>短时测距。判定远离时<strong>仅断开当前 iPad 会话（不拉黑、不拒绝重连）</strong>；重新靠近时若 Wi-Fi 投屏端口已关闭，会自动重开等待重连。
      </div>

      {candidates.length > 0 && (
        <div class="sub-panel" id="btScanCandidatesPanel" style={{ marginBottom: '10px' }}>
          <div class="row" style={{ justifyContent: 'space-between', marginBottom: '6px' }}>
            <span class="label">
              附近 / 已配对蓝牙设备（点击填入绑定 #{scanTargetIdx + 1}）
            </span>
            <button
              type="button"
              style={{ padding: '2px 8px', fontSize: '11px' }}
              onClick={() => setCandidates([])}
            >
              收起列表
            </button>
          </div>
          <div class="win-chips" id="btCandidateList">
            {candidates.map((cand, ci) => (
              <button
                key={`${cand.kind}-${cand.ble_id || cand.classic_mac || ci}`}
                type="button"
                class="win-chip"
                onClick={() => applyCandidate(cand)}
                title={cand.classic_mac || cand.ble_id || ''}
              >
                <span>{cand.name}</span>
                <span class="badge info" style={{ marginLeft: '4px', fontSize: '10px' }}>
                  {cand.kind === 'classic' ? '经典' : 'BLE'}
                </span>
                {typeof cand.rssi_dbm === 'number' && (
                  <span style={{ color: 'var(--muted)', fontSize: '11px', marginLeft: '4px' }}>
                    {cand.rssi_dbm} dBm
                  </span>
                )}
              </button>
            ))}
          </div>
        </div>
      )}

      {draft.bindings.length === 0 ? (
        <div class="sub-panel" style={{ color: 'var(--muted)', fontSize: '12px' }}>
          尚未绑定 iPad 蓝牙设备。点击右上角「+ 绑定 iPad」添加经典蓝牙 MAC（iPad 设置 → 通用 → 关于本机 → 蓝牙）或扫描绑定 BLE 设备。
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          {draft.bindings.map((b, idx) => {
            const live = statusMap.get(b.id);
            const badge = presenceBadge(live?.state);
            const activePollChip = POLL_PRESETS.some((p) => p.value === b.poll_interval_secs)
              ? b.poll_interval_secs
              : -1;
            const activeDropChip = DROP_PRESETS.some((p) => p.value === b.away_drop_pct)
              ? b.away_drop_pct
              : -1;

            return (
              <div class="sub-panel" key={b.id} data-bt-binding-id={b.id}>
                <div class="row" style={{ justifyContent: 'space-between', marginBottom: '8px', flexWrap: 'wrap', gap: '6px' }}>
                  <span class="row" style={{ gap: '6px' }}>
                    <input
                      type="checkbox"
                      checked={b.enabled}
                      onChange={(e) =>
                        updateBinding(idx, { enabled: (e.currentTarget as HTMLInputElement).checked })
                      }
                    />
                    <strong>绑定 #{idx + 1}</strong>
                    <span class={badge.cls}>{badge.text}</span>
                    {live && (
                      <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
                        {live.current_rssi_dbm !== null && live.current_rssi_dbm !== undefined
                          ? `${live.current_rssi_dbm} dBm（强度 ${live.current_strength_pct ?? 0}% · 衰减 ${live.drop_pct ?? 0}% · ${sourceLabel(live.last_source)}）`
                          : `来源：${sourceLabel(live.last_source)}`}
                      </span>
                    )}
                  </span>
                  <span class="row" style={{ gap: '6px' }}>
                    <button
                      type="button"
                      disabled={scanning || !supported}
                      onClick={() => void handleScan(idx)}
                    >
                      {scanning && scanTargetIdx === idx ? '扫描中…' : '扫描附近蓝牙'}
                    </button>
                    <button
                      type="button"
                      disabled={probingId === b.id || !supported}
                      onClick={() => void handleProbe(idx, false)}
                    >
                      {probingId === b.id ? '测距中…' : '立即测距'}
                    </button>
                    <button
                      type="button"
                      class="ok"
                      disabled={probingId === b.id || !supported}
                      onClick={() => void handleProbe(idx, true)}
                    >
                      设为当前基准
                    </button>
                    <button
                      type="button"
                      class="danger"
                      onClick={() => removeBinding(idx)}
                    >
                      删除
                    </button>
                  </span>
                </div>

                <div class="row" style={{ gap: '10px', flexWrap: 'wrap', marginBottom: '8px' }}>
                  <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                    <span>目标 iPad：</span>
                    <select
                      value={b.device_fingerprint || ''}
                      onChange={(e) => {
                        const fp = (e.currentTarget as HTMLSelectElement).value || null;
                        const matched = ipadDevices.find((d) => d.fingerprint === fp);
                        updateBinding(idx, {
                          device_fingerprint: fp,
                          label: matched?.name || b.label,
                        });
                      }}
                    >
                      <option value="">所有在线 iPad</option>
                      {ipadDevices.map((d) => (
                        <option key={d.fingerprint} value={d.fingerprint}>
                          {d.name || d.fingerprint}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                    <span>备注：</span>
                    <input
                      type="text"
                      placeholder="例如：我的 iPad Air"
                      style={{ width: '130px' }}
                      value={b.label}
                      onInput={(e) =>
                        updateBinding(idx, { label: (e.currentTarget as HTMLInputElement).value })
                      }
                    />
                  </label>
                </div>

                <div class="row" style={{ gap: '8px', flexWrap: 'wrap', marginBottom: '8px' }}>
                  <span style={{ fontSize: '12px' }}>探测策略：</span>
                  <SkuChips
                    id={`btModeChips_${idx}`}
                    options={MODE_OPTIONS}
                    selected={b.mode}
                    onSelect={(v) => updateBinding(idx, { mode: v as BluetoothProbeMode })}
                  />
                </div>

                <div class="row" style={{ gap: '10px', flexWrap: 'wrap', marginBottom: '8px' }}>
                  <label class="row" style={{ gap: '4px', fontSize: '12px', flex: '1 1 240px' }}>
                    <span>经典蓝牙 MAC：</span>
                    <input
                      id={idx === 0 ? 'btClassicMacInput' : undefined}
                      type="text"
                      placeholder="AA:BB:CC:DD:EE:FF（关于本机 → 蓝牙）"
                      style={{ flex: 1, minWidth: '170px' }}
                      value={b.classic_mac || ''}
                      onInput={(e) =>
                        updateBinding(idx, {
                          classic_mac: (e.currentTarget as HTMLInputElement).value || null,
                        })
                      }
                    />
                  </label>
                  <label class="row" style={{ gap: '4px', fontSize: '12px', flex: '1 1 240px' }}>
                    <span>BLE UUID：</span>
                    <input
                      id={idx === 0 ? 'btBleIdInput' : undefined}
                      type="text"
                      placeholder="点击「扫描附近蓝牙」自动填入"
                      style={{ flex: 1, minWidth: '170px' }}
                      value={b.ble_id || ''}
                      onInput={(e) =>
                        updateBinding(idx, {
                          ble_id: (e.currentTarget as HTMLInputElement).value || null,
                        })
                      }
                    />
                  </label>
                </div>

                <div class="row" style={{ gap: '8px', flexWrap: 'wrap', marginBottom: '8px' }}>
                  <span style={{ fontSize: '12px' }}>检测频率：</span>
                  <SkuChips
                    id={`btPollChips_${idx}`}
                    options={POLL_PRESETS}
                    selected={activePollChip}
                    onSelect={(v) => updateBinding(idx, { poll_interval_secs: Number(v) })}
                  />
                  <input
                    id={idx === 0 ? 'btPollIntervalInput' : undefined}
                    type="number"
                    min={2}
                    max={60}
                    style={{ width: '64px', minWidth: '60px', padding: '4px 6px', fontSize: '12px' }}
                    value={b.poll_interval_secs}
                    onInput={(e) =>
                      updateBinding(idx, {
                        poll_interval_secs: Number((e.currentTarget as HTMLInputElement).value) || 5,
                      })
                    }
                  />
                  <span style={{ color: 'var(--muted)', fontSize: '12px' }}>秒</span>
                </div>

                <div class="row" style={{ gap: '8px', flexWrap: 'wrap', marginBottom: '8px' }}>
                  <span style={{ fontSize: '12px' }}>远离阈值：</span>
                  <SkuChips
                    id={`btDropChips_${idx}`}
                    options={DROP_PRESETS}
                    selected={activeDropChip}
                    onSelect={(v) => {
                      const away = Number(v);
                      updateBinding(idx, {
                        away_drop_pct: away,
                        return_drop_pct: Math.min(b.return_drop_pct, Math.max(5, away - 15)),
                      });
                    }}
                  />
                  <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                    <span>基准值：</span>
                    <input
                      id={idx === 0 ? 'btBaselineRssiInput' : undefined}
                      type="number"
                      min={-95}
                      max={-20}
                      style={{ width: '68px', minWidth: '64px', padding: '4px 6px', fontSize: '12px' }}
                      value={b.baseline_rssi_dbm}
                      onInput={(e) =>
                        updateBinding(idx, {
                          baseline_rssi_dbm: Number((e.currentTarget as HTMLInputElement).value) || -50,
                        })
                      }
                    />
                    <span style={{ color: 'var(--muted)' }}>dBm</span>
                  </label>
                  <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                    <span>远离减弱：</span>
                    <input
                      id={idx === 0 ? 'btAwayDropInput' : undefined}
                      type="number"
                      min={10}
                      max={90}
                      style={{ width: '58px', minWidth: '54px', padding: '4px 6px', fontSize: '12px' }}
                      value={b.away_drop_pct}
                      onInput={(e) =>
                        updateBinding(idx, {
                          away_drop_pct: Number((e.currentTarget as HTMLInputElement).value) || 35,
                        })
                      }
                    />
                    <span style={{ color: 'var(--muted)' }}>%</span>
                  </label>
                  <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                    <span>靠近恢复：≤</span>
                    <input
                      type="number"
                      min={0}
                      max={85}
                      style={{ width: '58px', minWidth: '54px', padding: '4px 6px', fontSize: '12px' }}
                      value={b.return_drop_pct}
                      onInput={(e) =>
                        updateBinding(idx, {
                          return_drop_pct: Number((e.currentTarget as HTMLInputElement).value) || 20,
                        })
                      }
                    />
                    <span style={{ color: 'var(--muted)' }}>%</span>
                  </label>
                  <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                    <span>连续确认：</span>
                    <input
                      type="number"
                      min={1}
                      max={10}
                      style={{ width: '52px', minWidth: '48px', padding: '4px 6px', fontSize: '12px' }}
                      value={b.away_confirm_count}
                      onInput={(e) =>
                        updateBinding(idx, {
                          away_confirm_count: Number((e.currentTarget as HTMLInputElement).value) || 3,
                        })
                      }
                    />
                    <span style={{ color: 'var(--muted)' }}>次</span>
                  </label>
                </div>

                <label class="row" style={{ gap: '6px', fontSize: '12px', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={b.reopen_wifi_on_return}
                    onChange={(e) =>
                      updateBinding(idx, {
                        reopen_wifi_on_return: (e.currentTarget as HTMLInputElement).checked,
                      })
                    }
                  />
                  <span>重新靠近时，若 iPad Wi-Fi 投屏端口已关闭，自动重新打开以允许 iPad 自动重连</span>
                </label>
              </div>
            );
          })}
        </div>
      )}

      <div class="sku-actions" style={{ marginTop: '10px' }}>
        <span class="sku-preview">
          {dirty ? '有未保存的蓝牙接近配置' : '支持 BLE + 经典蓝牙混合测距，断连后随时允许手动或自动重连'}
        </span>
        <span class="row">
          <button
            type="button"
            id="btnSaveBtProximity"
            class={`primary${dirty ? ' pulse' : ''}`}
            disabled={saving || !dirty}
            onClick={() => void handleSave()}
          >
            {saving ? '保存中…' : '保存蓝牙配置'}
          </button>
          <button
            type="button"
            disabled={!dirty}
            onClick={() => {
              setDraft(serverCfg);
              setDirty(false);
            }}
          >
            放弃修改
          </button>
        </span>
      </div>
    </div>
  );
}
