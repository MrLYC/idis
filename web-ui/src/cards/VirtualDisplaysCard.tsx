import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { InlineRename } from '../components/InlineRename';
import { PipToggleButton } from '../components/PipToggleButton';
import { useToast } from '../components/Toast';
import type { AdminState, VirtualDisplayInfo } from '../types';
import { openScreenPreviewPopup } from '../utils/format';

interface VirtualDisplaysCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

export function VirtualDisplaysCard({ state, onRefresh }: VirtualDisplaysCardProps) {
  const showToast = useToast();
  const supportsVd = state.host.supports_virtual_display !== false && state.host.capabilities?.virtual_display !== false;
  const lowPower = !!state.settings.low_power;
  const vds = state.virtual_displays || [];
  const sessions = state.sessions || [];
  const remoteViewers = (state.web_viewers || []).filter((vw) => !vw.is_preview_only);

  const [name, setName] = useState('');
  const [sizeOpt, setSizeOpt] = useState('0x0');
  const [customW, setCustomW] = useState('640');
  const [customH, setCustomH] = useState('360');
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });

  const createVd = async () => {
    let reqW = 0;
    let reqH = 0;
    if (sizeOpt === 'custom') {
      const rw = parseInt(customW, 10);
      const rh = parseInt(customH, 10);
      if (!Number.isFinite(rw) || !Number.isFinite(rh) || rw < 320 || rh < 240 || rw > 3840 || rh > 2160) {
        const err = '自定义分辨率需在 320×240 至 3840×2160 之间。';
        setMsg({ text: err, kind: 'err' });
        showToast(err, 'err');
        return;
      }
      reqW = rw - (rw % 2);
      reqH = rh - (rh % 2);
    } else {
      const [ws, hs] = sizeOpt.split('x');
      reqW = Number(ws) || 0;
      reqH = Number(hs) || 0;
    }
    const r = await apiPost('/api/admin/virtual-displays', {
      name: name.trim() || '隐藏屏',
      width: reqW,
      height: reqH,
    });
    if (!r.ok) {
      const err = r.data?.error || '创建虚拟屏失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setName('');
    setMsg({ text: '临时虚拟屏已创建。', kind: 'ok' });
    showToast('已创建临时虚拟屏', 'ok');
    await onRefresh();
  };

  const renameVd = async (id: number, nextName: string): Promise<boolean> => {
    const trimmed = nextName.trim();
    if (!trimmed) {
      showToast('虚拟屏名称不能为空', 'warn');
      return false;
    }
    const r = await apiPost('/api/admin/virtual-displays/rename', { id, name: trimmed });
    if (!r.ok) {
      const err = r.data?.error || '虚拟屏改名失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return false;
    }
    setMsg({ text: `临时虚拟屏已改名为「${trimmed}」。`, kind: 'ok' });
    showToast(`虚拟屏已改名为「${trimmed}」`, 'ok');
    await onRefresh();
    return true;
  };

  const removeVd = async (id: number) => {
    const r = await apiPost('/api/admin/virtual-displays/remove', { id });
    if (!r.ok) {
      const err = r.data?.error || '销毁虚拟屏失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setMsg({ text: '临时虚拟屏已销毁。', kind: 'ok' });
    showToast('已销毁临时虚拟屏', 'ok');
    await onRefresh();
  };

  const browseVd = async (vd: VirtualDisplayInfo) => {
    await openScreenPreviewPopup(`vd:${vd.id}`, vd.width, vd.height, vd.name || `虚拟屏 #${vd.id}`, (text, kind) => {
      setMsg({ text, kind: kind === 'info' ? '' : kind });
      showToast(text, kind);
    });
  };

  const pushVdToViewers = async (vd: VirtualDisplayInfo) => {
    if (remoteViewers.length === 0) {
      showToast('当前没有在线网页观众', 'warn');
      return;
    }
    const sid = `vd:${vd.id}`;
    let okCount = 0;
    for (const vw of remoteViewers) {
      const r = await apiPost('/api/admin/viewers/screen', { id: vw.id, screen_id: sid });
      if (r.ok) okCount++;
    }
    if (okCount > 0) {
      const txt = `已将虚拟屏「${vd.name}」推送给 ${okCount} 位在线网页观众`;
      setMsg({ text: txt, kind: 'ok' });
      showToast(txt, 'ok');
    }
    await onRefresh();
  };

  return (
    <div class="card" id="virtualDisplayCard">
      <h2>
        <span class="row">
          <span>独立虚拟屏</span>
          <span id="vdCountBadge" class={`badge ${vds.length > 0 ? 'ok' : 'info'}`}>
            {vds.length} 块虚拟屏
          </span>
        </span>
        <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
          临时按需创建，可单独用画中画/预览窗查看或分配给 iPad / 网页观众
        </span>
      </h2>

      <div style={{ borderTop: '1px solid var(--border)', paddingTop: '10px' }}>
        <div class="row" style={{ marginBottom: '8px' }}>
          <input
            id="newVdName"
            type="text"
            placeholder="名称，如 隐藏屏"
            style={{ width: '160px' }}
            disabled={!supportsVd}
            value={name}
            onInput={(e) => setName((e.currentTarget as HTMLInputElement).value)}
            onKeyDown={(e) => { if (e.key === 'Enter') void createVd(); }}
          />
          <select
            id="newVdSize"
            disabled={!supportsVd}
            value={sizeOpt}
            style={{ padding: '6px 10px', fontSize: '13px' }}
            onChange={(e) => setSizeOpt((e.currentTarget as HTMLSelectElement).value)}
          >
            <option value="0x0">自动 · 主屏分辨率</option>
            <option value="480x320">480×320（超小窗）</option>
            <option value="640x360">640×360（小窗 16:9）</option>
            <option value="640x480">640×480（小窗 4:3）</option>
            <option value="800x480">800×480（紧凑宽屏）</option>
            <option value="800x600">800×600（紧凑 4:3）</option>
            <option value="1024x768">1024×768</option>
            <option value="1280x720">1280×720</option>
            <option value="1440x900">1440×900</option>
            <option value="1920x1080">1920×1080</option>
            <option value="custom">自定义分辨率（320×240 起）</option>
          </select>
          {sizeOpt === 'custom' && (
            <span id="newVdCustomDims" class="row" style={{ gap: '4px' }}>
              <input
                id="newVdWidth"
                type="number"
                min={320}
                max={3840}
                step={2}
                value={customW}
                style={{ width: '76px', minWidth: '70px' }}
                placeholder="宽"
                onInput={(e) => setCustomW((e.currentTarget as HTMLInputElement).value)}
              />
              <span style={{ color: 'var(--muted)' }}>×</span>
              <input
                id="newVdHeight"
                type="number"
                min={240}
                max={2160}
                step={2}
                value={customH}
                style={{ width: '76px', minWidth: '70px' }}
                placeholder="高"
                onInput={(e) => setCustomH((e.currentTarget as HTMLInputElement).value)}
              />
            </span>
          )}
          <button type="button" class="ok" id="btnCreateVd" disabled={!supportsVd} onClick={() => void createVd()}>
            新建虚拟屏
          </button>
        </div>

        <div id="vdListBox" style={{ fontSize: '12px', color: 'var(--muted)' }}>
          {vds.length === 0 ? (
            <span>
              {supportsVd
                ? '暂无临时虚拟屏，可点击上方「新建虚拟屏」创建。'
                : '当前平台不支持原生虚拟屏创建（如需扩展屏可外接显示器或安装系统级虚拟显示驱动）。'}
            </span>
          ) : (
            vds.map((v) => {
              const vdScreenId = `vd:${v.id}`;
              const usedByIpads = sessions.filter((x) => x.target_screen === vdScreenId).length;
              const usedByWeb = (state.web_viewers || []).filter((x) => x.target_screen === vdScreenId).length;
              return (
              <div
                key={v.id}
                class="row"
                data-vd-row={v.id}
                style={{
                  justifyContent: 'space-between',
                  padding: '6px 8px',
                  border: '1px solid var(--border)',
                  borderRadius: '6px',
                  marginBottom: '6px',
                  color: 'var(--text)',
                }}
              >
                <span>
                  <InlineRename
                    value={v.name}
                    editable={true}
                    maxLength={48}
                    inputAttr="data-vd-rename-input"
                    slotClassName="vd-name-slot"
                    dataAttrs={{ 'data-vd-id': v.id, 'data-vd-name': v.name }}
                    onSave={(next) => renameVd(v.id, next)}
                  />{' '}
                  <span class="badge info">{v.width}×{v.height}</span>{' '}
                  {(usedByIpads > 0 || usedByWeb > 0) && (
                    <span class="badge ok">
                      正在观看：{usedByIpads > 0 ? `${usedByIpads} iPad` : ''}{usedByIpads > 0 && usedByWeb > 0 ? ' · ' : ''}{usedByWeb > 0 ? `${usedByWeb} 网页` : ''}
                    </span>
                  )}
                </span>
                <span class="row">
                  <PipToggleButton
                    screenId={vdScreenId}
                    title={v.name || `虚拟屏 #${v.id}`}
                    disabled={lowPower}
                    onStatus={(text, kind) => {
                      setMsg({ text, kind: kind === 'info' ? '' : kind });
                      if (kind === 'warn' || kind === 'err' || kind === 'info') showToast(text, kind);
                    }}
                  />
                  <button
                    type="button"
                    disabled={lowPower}
                    title={lowPower ? '省电模式下已暂停本地预览' : '在本机打开独立预览窗口'}
                    onClick={() => void browseVd(v)}
                  >
                    预览窗
                  </button>
                  {remoteViewers.length > 0 && (
                    <button
                      type="button"
                      class="ok"
                      title="将此虚拟屏推送给当前所有在线网页观众"
                      onClick={() => void pushVdToViewers(v)}
                    >
                      推给网页 ({remoteViewers.length})
                    </button>
                  )}
                  <ConfirmButton
                    label="销毁"
                    confirmLabel="确认销毁？"
                    onConfirm={() => removeVd(v.id)}
                  />
                </span>
              </div>
              );
            })
          )}
        </div>
        {msg.text && <div id="vdActionMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
      </div>
    </div>
  );
}
