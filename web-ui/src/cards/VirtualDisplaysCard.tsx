import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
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
  const lowPower = !!(state.settings.low_power && (state.settings.low_power_policy?.pause_web_sharing ?? true));
  const vds = state.virtual_displays || [];
  const sessions = state.sessions || [];
  const remoteViewers = (state.web_viewers || []).filter((vw) => !vw.is_preview_only);

  const [name, setName] = useState('');
  const [sizeOpt, setSizeOpt] = useState('0x0');
  const [customW, setCustomW] = useState('640');
  const [customH, setCustomH] = useState('360');
  const [busyId, setBusyId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });
  const activeCount = vds.filter((v) => v.active !== false).length;

  const createVd = async () => {
    if (creating) return;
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
    setCreating(true);
    try {
      const r = await apiPost('/api/admin/virtual-displays', {
        name: name.trim() || `虚拟屏 ${vds.length + 1}`,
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
      setMsg({ text: '独立虚拟屏已创建并激活。', kind: 'ok' });
      showToast('已创建并激活独立虚拟屏', 'ok');
      await onRefresh();
    } finally {
      setCreating(false);
    }
  };

  const toggleVd = async (vd: VirtualDisplayInfo, nextActive: boolean) => {
    setBusyId(vd.id);
    try {
      const r = await apiPost('/api/admin/virtual-displays/toggle', { id: vd.id, active: nextActive });
      if (!r.ok) {
        const err = r.data?.error || (nextActive ? '激活虚拟屏失败' : '停用虚拟屏失败');
        setMsg({ text: err, kind: 'err' });
        showToast(err, 'err');
        return;
      }
      const txt = nextActive
        ? `虚拟屏「${vd.name}」已激活（macOS 会按原显示器标识自动恢复排列与窗口）。`
        : `虚拟屏「${vd.name}」已停用（已保留配置与显示器标识，可随时重新激活）。`;
      setMsg({ text: txt, kind: 'ok' });
      showToast(nextActive ? `已激活「${vd.name}」` : `已停用「${vd.name}」`, 'ok');
      await onRefresh();
    } finally {
      setBusyId(null);
    }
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
    setMsg({ text: `独立虚拟屏已改名为「${trimmed}」。`, kind: 'ok' });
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
    setMsg({ text: '独立虚拟屏已永久销毁。', kind: 'ok' });
    showToast('已销毁独立虚拟屏', 'ok');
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
    } else {
      const err = `推送虚拟屏「${vd.name}」失败，请刷新确认观众是否在线`;
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
    }
    await onRefresh();
  };

  return (
    <CollapsibleCard
      id="virtualDisplayCard"
      title={
        <>
          <span>独立虚拟屏</span>
          <span id="vdCountBadge" class={`badge ${activeCount > 0 ? 'ok' : 'info'}`}>
            {vds.length === 0
              ? '0 块'
              : activeCount === vds.length
                ? `${vds.length} 块`
                : `${activeCount}/${vds.length} 已激活`}
          </span>
        </>
      }
    >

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
          <button type="button" class="ok" id="btnCreateVd" disabled={!supportsVd || creating} onClick={() => void createVd()}>
            {creating ? '创建中…' : '新建虚拟屏'}
          </button>
        </div>

        <div id="vdListBox" style={{ fontSize: '12px', color: 'var(--muted)' }}>
          {vds.length === 0 ? (
            <span>
              {supportsVd
                ? '暂无独立虚拟屏，可点击上方「新建虚拟屏」创建；不需要时可先点「停用」保留窗口布局，后续再一键「激活」。'
                : '当前平台不支持原生虚拟屏创建（如需扩展屏可外接显示器或安装系统级虚拟显示驱动）。'}
            </span>
          ) : (
            vds.map((v) => {
              const isActive = v.active !== false;
              const isBusy = busyId === v.id;
              const vdScreenId = `vd:${v.id}`;
              const usedByIpads = isActive ? sessions.filter((x) => x.target_screen === vdScreenId).length : 0;
              const usedByWeb = isActive ? (state.web_viewers || []).filter((x) => x.target_screen === vdScreenId).length : 0;
              return (
              <div
                key={v.id}
                class="row"
                data-vd-row={v.id}
                data-vd-active={isActive ? '1' : '0'}
                style={{
                  justifyContent: 'space-between',
                  padding: '6px 8px',
                  border: '1px solid var(--border)',
                  borderRadius: '6px',
                  marginBottom: '6px',
                  color: 'var(--text)',
                  opacity: isActive ? 1 : 0.78,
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
                  <span class={`badge ${isActive ? 'ok' : ''}`}>
                    {isActive ? '已激活' : '未激活'}
                  </span>{' '}
                  {(usedByIpads > 0 || usedByWeb > 0) && (
                    <span class="badge ok">
                      正在观看：{usedByIpads > 0 ? `${usedByIpads} iPad` : ''}{usedByIpads > 0 && usedByWeb > 0 ? ' · ' : ''}{usedByWeb > 0 ? `${usedByWeb} 网页` : ''}
                    </span>
                  )}
                </span>
                <span class="row">
                  <button
                    type="button"
                    class={isActive ? undefined : 'ok'}
                    data-vd-toggle={v.id}
                    disabled={isBusy || (!isActive && !supportsVd)}
                    title={
                      isActive
                        ? '暂时停用并隐藏该虚拟屏（保留显示器标识，再次激活时 macOS 自动恢复排列与窗口位置）'
                        : '按原显示器标识重新激活此虚拟屏，macOS 自动恢复原排列与窗口位置'
                    }
                    onClick={() => void toggleVd(v, !isActive)}
                  >
                    {isBusy ? '处理中…' : (isActive ? '停用' : '激活')}
                  </button>
                  <PipToggleButton
                    screenId={vdScreenId}
                    title={v.name || `虚拟屏 #${v.id}`}
                    disabled={lowPower || !isActive}
                    onStatus={(text, kind) => {
                      setMsg({ text, kind: kind === 'info' ? '' : kind });
                      if (kind === 'warn' || kind === 'err' || kind === 'info') showToast(text, kind);
                    }}
                  />
                  <button
                    type="button"
                    disabled={lowPower || !isActive}
                    title={
                      !isActive
                        ? '请先激活此虚拟屏'
                        : lowPower
                          ? '省电模式下已暂停本地预览'
                          : '在本机打开独立预览窗口'
                    }
                    onClick={() => void browseVd(v)}
                  >
                    预览窗
                  </button>
                  {isActive && remoteViewers.length > 0 && (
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
        {vds.length > 0 && (
          <div style={{ fontSize: '11.5px', color: 'var(--muted)', marginTop: '4px' }}>
            提示：临时不用时可点「停用」隐藏屏幕并保留配置与显示器标识；再次点「激活」时，macOS 会按同一显示器自动恢复屏幕排列与窗口状态。
          </div>
        )}
        {msg.text && <div id="vdActionMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
      </div>
    </CollapsibleCard>
  );
}
