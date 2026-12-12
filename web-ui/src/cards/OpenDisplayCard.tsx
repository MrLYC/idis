import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type { AdminState } from '../types';
import { fmtUptime } from '../utils/format';

interface OpenDisplayCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

const CODEC_OPTIONS = [
  { value: 'auto', label: '自动 HEVC / H.264', okStyle: true },
  { value: 'h264', label: '仅 H.264' },
];

const UDP_CURSOR_OPTIONS = [
  { value: 'udp', label: 'UDP 9001 光标旁路', okStyle: true },
  { value: 'tcp', label: '仅 TCP 光标' },
];

function udpStateLabel(s: string): { text: string; cls: string } {
  if (s === 'confirmed') return { text: 'UDP 光标已确认', cls: 'ok' };
  if (s === 'probing') return { text: 'UDP 光标探测中', cls: 'info' };
  if (s === 'fallback_tcp') return { text: 'UDP 回退 TCP', cls: 'warn' };
  return { text: 'TCP 光标', cls: '' };
}

export function OpenDisplayCard({ state, onRefresh }: OpenDisplayCardProps) {
  const showToast = useToast();
  const od = state.opendisplay;
  const [targetDraft, setTargetDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [dialing, setDialing] = useState(false);

  const enabled = !!od?.enabled;
  const preferHevc = od?.prefer_hevc !== false;
  const udpCursorEnabled = od?.udp_cursor_enabled !== false;
  const hwHevc = !!od?.hardware_hevc_supported;
  const sessions = od?.sessions || [];
  const discovered = od?.discovered || [];
  const usbDevices = od?.usb_devices || [];

  const updateSettings = async (patch: Record<string, boolean>, msg: string) => {
    setBusy(true);
    try {
      const r = await apiPost('/api/admin/settings', patch);
      if (r.ok) {
        showToast(msg);
        await onRefresh();
      } else {
        showToast(r.data?.error || '更新 OpenDisplay 设置失败', 'err');
      }
    } finally {
      setBusy(false);
    }
  };

  const connectTarget = async (target: string) => {
    const trimmed = target.trim();
    if (!trimmed) {
      showToast('请输入接收端 IP 或 IP:9000', 'err');
      return;
    }
    setBusy(true);
    setDialing(true);
    try {
      const r = await apiPost('/api/admin/opendisplay/connect', { target: trimmed });
      if (r.ok) {
        showToast(`已发起连接 (${trimmed})，等待接收端握手…`);
        setTargetDraft('');
        await onRefresh();
      } else {
        showToast(r.data?.error || '连接 OpenDisplay 失败', 'err');
      }
    } finally {
      setDialing(false);
      setBusy(false);
    }
  };

  const connectUsb = async (deviceId: number) => {
    setBusy(true);
    try {
      const r = await apiPost('/api/admin/opendisplay/connect', { usb_device_id: deviceId });
      if (r.ok) {
        showToast(`已通过 USB (9000) 连接设备 #${deviceId}`);
        await onRefresh();
      } else {
        showToast(r.data?.error || 'USB 连接 OpenDisplay 失败', 'err');
      }
    } finally {
      setBusy(false);
    }
  };

  const disconnectSession = async (id?: number) => {
    setBusy(true);
    try {
      const body = id !== undefined ? { id } : { all: true };
      const r = await apiPost('/api/admin/opendisplay/disconnect', body);
      if (r.ok) {
        showToast(id !== undefined ? `已断开 OpenDisplay #${id}` : '已断开全部 OpenDisplay 会话');
        await onRefresh();
      } else {
        showToast(r.data?.error || '断开失败', 'err');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="card" id="openDisplayCard">
      <h2>
        <span class="row" style={{ gap: '8px' }}>
          <span>OpenDisplay 接收端兼容 (pv 3)</span>
          <span id="odStatusBadge" class={`badge ${sessions.length > 0 ? 'ok' : enabled ? 'info' : ''}`}>
            {sessions.length > 0
              ? `已连接 ${sessions.length}`
              : enabled
                ? od?.discovery_active
                  ? '发现中'
                  : '已启用 · 手动/USB'
                : '未启用'}
          </span>
          {hwHevc && <span class="badge ok">硬件 HEVC 5K</span>}
        </span>
        {enabled && sessions.length > 0 ? (
          <ConfirmButton
            id="btnToggleOpenDisplay"
            className="danger"
            disabled={busy}
            label="关闭兼容"
            confirmLabel={`确认关闭并断开 ${sessions.length} 个会话？`}
            onConfirm={() =>
              void updateSettings(
                { opendisplay_enabled: false },
                '已关闭 OpenDisplay 兼容与活跃会话',
              )
            }
          />
        ) : (
          <button
            type="button"
            id="btnToggleOpenDisplay"
            class={enabled ? 'danger' : 'primary'}
            disabled={busy}
            onClick={() =>
              void updateSettings(
                { opendisplay_enabled: !enabled },
                enabled ? '已关闭 OpenDisplay 兼容' : '已开启 OpenDisplay 兼容',
              )
            }
          >
            {enabled ? '关闭兼容' : '开启兼容'}
          </button>
        )}
      </h2>

      <div class="hint" style={{ marginBottom: '10px' }}>
        主动拨号连接运行 OpenDisplay 的 iPad / iPhone / Mac 接收端（TCP 9000 / Apple USB 9000），支持硬件 HEVC 5K、UDP 9001 光标旁路与 Apple Pencil 压感。
        {enabled && !od?.discovery_active && ' 当前平台暂未启用局域网自动发现，请直接输入接收端 IP 或使用 USB 连接。'}
        {!state.settings.allow_input && ' 当前全局为「仅观看」，触控与 Apple Pencil 输入将被拦截，请先在顶部开启远程控屏。'}
      </div>

      <div class="row" style={{ gap: '14px', flexWrap: 'wrap', marginBottom: '10px' }}>
        <div class="row" style={{ gap: '6px' }}>
          <span class="label">编码策略</span>
          <SkuChips
            id="odCodecChips"
            options={CODEC_OPTIONS}
            selected={preferHevc ? 'auto' : 'h264'}
            disabled={busy}
            onSelect={(val) =>
              void updateSettings(
                { opendisplay_prefer_hevc: val === 'auto' },
                val === 'auto' ? '已设为优先硬件 HEVC（自动回退 H.264）' : '已设为仅 H.264 编码',
              )
            }
          />
        </div>
        <div class="row" style={{ gap: '6px' }}>
          <span class="label">光标通道</span>
          <SkuChips
            id="odUdpCursorChips"
            options={UDP_CURSOR_OPTIONS}
            selected={udpCursorEnabled ? 'udp' : 'tcp'}
            disabled={busy}
            onSelect={(val) =>
              void updateSettings(
                { opendisplay_udp_cursor: val === 'udp' },
                val === 'udp' ? '已开启 UDP 9001 光标旁路（未确认自动回退 TCP）' : '已设为仅 TCP 光标传输',
              )
            }
          />
        </div>
      </div>

      {/* Manual dial form */}
      <div class="row" style={{ gap: '8px', marginBottom: '10px', flexWrap: 'wrap' }}>
        <input
          id="odTargetInput"
          type="text"
          value={targetDraft}
          disabled={busy}
          placeholder="输入接收端 IP（默认端口 9000）"
          style={{ flex: '1 1 220px', maxWidth: '340px' }}
          onInput={(e) => setTargetDraft((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              if (!busy) void connectTarget(targetDraft);
            }
          }}
        />
        <button
          type="button"
          id="btnOdConnect"
          class="primary"
          disabled={busy || !targetDraft.trim()}
          onClick={() => void connectTarget(targetDraft)}
        >
          {dialing ? '拨号中…' : '主动拨号连接'}
        </button>
        {sessions.length > 0 && (
          <ConfirmButton
            id="btnOdDisconnectAll"
            className="danger"
            disabled={busy}
            label="断开全部"
            confirmLabel="确认断开全部？"
            onConfirm={() => void disconnectSession()}
          />
        )}
      </div>

      {/* Active OpenDisplay sessions */}
      {sessions.length > 0 && (
        <div class="sub-panel" id="odSessionsList" style={{ marginTop: '8px' }}>
          <div class="metrics-section-head" style={{ marginBottom: '6px' }}>
            <strong>活跃 OpenDisplay 会话</strong>
          </div>
          {sessions.map((s) => {
            const udp = udpStateLabel(s.udp_cursor_state);
            return (
              <div key={s.id} class="row" style={{ justifyContent: 'space-between', padding: '6px 0', borderTop: '1px solid var(--border)', gap: '8px', flexWrap: 'wrap' }}>
                <div class="row" style={{ gap: '6px', flexWrap: 'wrap' }}>
                  <strong>{s.device_name}</strong>
                  <span class="badge info">{s.transport === 'usb' ? 'USB 9000' : 'Wi-Fi'}</span>
                  <span class={`badge ${s.codec === 'hevc' ? 'ok' : 'info'}`}>{s.codec.toUpperCase()}</span>
                  <span class="badge">{s.width}×{s.height}@{s.fps}fps</span>
                  <span class={`badge ${udp.cls}`}>{udp.text}</span>
                  <span style={{ color: 'var(--muted)', fontSize: '12px' }}>
                    pv{s.receiver_pv} · {s.frames_sent} 帧
                    {s.pencil_events > 0 ? ` · Pencil ${s.pencil_events}` : ''}
                    {s.rtt_ms != null ? ` · RTT ${s.rtt_ms}ms` : ''}
                    {` · ${fmtUptime(s.connected_secs)}`}
                  </span>
                </div>
                <button
                  type="button"
                  class="danger"
                  disabled={busy}
                  onClick={() => void disconnectSession(s.id)}
                >
                  断开
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/* Discovered LAN & USB candidates */}
      {(discovered.length > 0 || usbDevices.length > 0) && (
        <div class="sub-panel" id="odCandidatesList" style={{ marginTop: '8px' }}>
          <div class="metrics-section-head" style={{ marginBottom: '6px' }}>
            <strong>可用接收端设备（局域网 mDNS / Apple USB）</strong>
          </div>
          {discovered.map((d) => (
            <div key={d.fullname} class="row" style={{ justifyContent: 'space-between', padding: '5px 0', borderTop: '1px solid var(--border)', gap: '8px' }}>
              <div class="row" style={{ gap: '6px' }}>
                <strong>{d.name}</strong>
                <span class="badge info">Wi-Fi · pv{d.pv}</span>
                <code style={{ fontSize: '12px' }}>{d.host}:{d.port}</code>
              </div>
              <button
                type="button"
                class="primary"
                disabled={busy}
                onClick={() => void connectTarget(`${d.host}:${d.port}`)}
              >
                连接
              </button>
            </div>
          ))}
          {usbDevices.map((u) => (
            <div key={u.device_id} class="row" style={{ justifyContent: 'space-between', padding: '5px 0', borderTop: '1px solid var(--border)', gap: '8px' }}>
              <div class="row" style={{ gap: '6px' }}>
                <strong>{u.label}</strong>
                <span class="badge info">USB usbmuxd:9000</span>
              </div>
              <button
                type="button"
                class="primary"
                disabled={busy}
                onClick={() => void connectUsb(u.device_id)}
              >
                USB 连接
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
