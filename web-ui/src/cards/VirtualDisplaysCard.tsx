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

type PipStatusKind = 'ok' | 'err' | 'warn' | 'info';

type VdDimensionsResult =
  | { ok: true; width: number; height: number }
  | { ok: false; error: string };

function resolveVdDimensions(
  sizeOpt: string,
  customW: string,
  customH: string,
): VdDimensionsResult {
  if (sizeOpt === 'custom') {
    const rw = parseInt(customW, 10);
    const rh = parseInt(customH, 10);
    if (!Number.isFinite(rw) || !Number.isFinite(rh) || rw < 320 || rh < 240 || rw > 3840 || rh > 2160) {
      return { ok: false, error: '自定义分辨率需在 320×240 至 3840×2160 之间。' };
    }
    return { ok: true, width: rw - (rw % 2), height: rh - (rh % 2) };
  }
  const [ws, hs] = sizeOpt.split('x');
  return { ok: true, width: Number(ws) || 0, height: Number(hs) || 0 };
}

function formatVdCountBadge(total: number, activeCount: number): string {
  if (total === 0) return '0 块';
  if (activeCount === total) return `${total} 块`;
  return `${activeCount}/${total} 已激活`;
}

function formatVdWatchingText(usedByIpads: number, usedByWeb: number): string {
  const ipadPart = usedByIpads > 0 ? `${usedByIpads} iPad` : '';
  const sep = usedByIpads > 0 && usedByWeb > 0 ? ' · ' : '';
  const webPart = usedByWeb > 0 ? `${usedByWeb} 网页` : '';
  return `正在观看：${ipadPart}${sep}${webPart}`;
}

function getVdBrowseTitle(isActive: boolean, lowPower: boolean): string {
  if (!isActive) return '请先激活此虚拟屏';
  if (lowPower) return '省电模式下已暂停本地预览';
  return '在本机打开独立预览窗口';
}

function CreateVirtualDisplayForm({
  supportsVd,
  creating,
  name,
  sizeOpt,
  customW,
  customH,
  onNameChange,
  onSizeOptChange,
  onCustomWChange,
  onCustomHChange,
  onCreate,
}: {
  supportsVd: boolean;
  creating: boolean;
  name: string;
  sizeOpt: string;
  customW: string;
  customH: string;
  onNameChange: (val: string) => void;
  onSizeOptChange: (val: string) => void;
  onCustomWChange: (val: string) => void;
  onCustomHChange: (val: string) => void;
  onCreate: () => Promise<void>;
}) {
  return (
    <div class="row" style={{ marginBottom: '8px' }}>
      <input
        id="newVdName"
        type="text"
        placeholder="名称，如 隐藏屏"
        style={{ width: '160px' }}
        disabled={!supportsVd}
        value={name}
        onInput={(e) => onNameChange((e.currentTarget as HTMLInputElement).value)}
        onKeyDown={(e) => { if (e.key === 'Enter') void onCreate(); }}
      />
      <select
        id="newVdSize"
        disabled={!supportsVd}
        value={sizeOpt}
        style={{ padding: '6px 10px', fontSize: '13px' }}
        onChange={(e) => onSizeOptChange((e.currentTarget as HTMLSelectElement).value)}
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
            onInput={(e) => onCustomWChange((e.currentTarget as HTMLInputElement).value)}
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
            onInput={(e) => onCustomHChange((e.currentTarget as HTMLInputElement).value)}
          />
        </span>
      )}
      <button type="button" class="ok" id="btnCreateVd" disabled={!supportsVd || creating} onClick={() => void onCreate()}>
        {creating ? '创建中…' : '新建虚拟屏'}
      </button>
    </div>
  );
}

function VirtualDisplayRow({
  vd: v,
  supportsVd,
  lowPower,
  isBusy,
  usedByIpads,
  usedByWeb,
  remoteViewerCount,
  onToggle,
  onRename,
  onBrowse,
  onPushToViewers,
  onRemove,
  onPipStatus,
}: {
  vd: VirtualDisplayInfo;
  supportsVd: boolean;
  lowPower: boolean;
  isBusy: boolean;
  usedByIpads: number;
  usedByWeb: number;
  remoteViewerCount: number;
  onToggle: (vd: VirtualDisplayInfo, nextActive: boolean) => Promise<void>;
  onRename: (id: number, nextName: string) => Promise<boolean>;
  onBrowse: (vd: VirtualDisplayInfo) => Promise<void>;
  onPushToViewers: (vd: VirtualDisplayInfo) => Promise<void>;
  onRemove: (id: number) => Promise<void>;
  onPipStatus: (text: string, kind: PipStatusKind) => void;
}) {
  const isActive = v.active !== false;
  const vdScreenId = `vd:${v.id}`;

  return (
    <div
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
          onSave={(next) => onRename(v.id, next)}
        />{' '}
        <span class="badge info">{v.width}×{v.height}</span>{' '}
        <span class={`badge ${isActive ? 'ok' : ''}`}>
          {isActive ? '已激活' : '未激活'}
        </span>{' '}
        {(usedByIpads > 0 || usedByWeb > 0) && (
          <span class="badge ok">
            {formatVdWatchingText(usedByIpads, usedByWeb)}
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
          onClick={() => void onToggle(v, !isActive)}
        >
          {isBusy ? '处理中…' : (isActive ? '停用' : '激活')}
        </button>
        <PipToggleButton
          screenId={vdScreenId}
          title={v.name || `虚拟屏 #${v.id}`}
          disabled={lowPower || !isActive}
          onStatus={onPipStatus}
        />
        <button
          type="button"
          disabled={lowPower || !isActive}
          title={getVdBrowseTitle(isActive, lowPower)}
          onClick={() => void onBrowse(v)}
        >
          预览窗
        </button>
        {isActive && remoteViewerCount > 0 && (
          <button
            type="button"
            class="ok"
            title="将此虚拟屏推送给当前所有在线网页观众"
            onClick={() => void onPushToViewers(v)}
          >
            推给网页 ({remoteViewerCount})
          </button>
        )}
        <ConfirmButton
          label="销毁"
          confirmLabel="确认销毁？"
          onConfirm={() => onRemove(v.id)}
        />
      </span>
    </div>
  );
}

function VirtualDisplaysList({
  vds,
  supportsVd,
  lowPower,
  busyId,
  sessions,
  webViewers,
  remoteViewerCount,
  onToggle,
  onRename,
  onBrowse,
  onPushToViewers,
  onRemove,
  onPipStatus,
}: {
  vds: VirtualDisplayInfo[];
  supportsVd: boolean;
  lowPower: boolean;
  busyId: number | null;
  sessions: AdminState['sessions'];
  webViewers: AdminState['web_viewers'];
  remoteViewerCount: number;
  onToggle: (vd: VirtualDisplayInfo, nextActive: boolean) => Promise<void>;
  onRename: (id: number, nextName: string) => Promise<boolean>;
  onBrowse: (vd: VirtualDisplayInfo) => Promise<void>;
  onPushToViewers: (vd: VirtualDisplayInfo) => Promise<void>;
  onRemove: (id: number) => Promise<void>;
  onPipStatus: (text: string, kind: PipStatusKind) => void;
}) {
  return (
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
          const vdScreenId = `vd:${v.id}`;
          const usedByIpads = isActive ? sessions.filter((x) => x.target_screen === vdScreenId).length : 0;
          const usedByWeb = isActive ? webViewers.filter((x) => x.target_screen === vdScreenId).length : 0;
          return (
            <VirtualDisplayRow
              key={v.id}
              vd={v}
              supportsVd={supportsVd}
              lowPower={lowPower}
              isBusy={busyId === v.id}
              usedByIpads={usedByIpads}
              usedByWeb={usedByWeb}
              remoteViewerCount={remoteViewerCount}
              onToggle={onToggle}
              onRename={onRename}
              onBrowse={onBrowse}
              onPushToViewers={onPushToViewers}
              onRemove={onRemove}
              onPipStatus={onPipStatus}
            />
          );
        })
      )}
    </div>
  );
}

interface VdToggleResult {
  ok: boolean;
  msg: string;
  toast: string;
}

async function toggleVdRequest(vd: VirtualDisplayInfo, nextActive: boolean): Promise<VdToggleResult> {
  const r = await apiPost('/api/admin/virtual-displays/toggle', { id: vd.id, active: nextActive });
  if (!r.ok) {
    const err = r.data?.error || (nextActive ? '激活虚拟屏失败' : '停用虚拟屏失败');
    return { ok: false, msg: err, toast: err };
  }
  const msg = nextActive
    ? `虚拟屏「${vd.name}」已激活（macOS 会按原显示器标识自动恢复排列与窗口）。`
    : `虚拟屏「${vd.name}」已停用（已保留配置与显示器标识，可随时重新激活）。`;
  const toast = nextActive ? `已激活「${vd.name}」` : `已停用「${vd.name}」`;
  return { ok: true, msg, toast };
}

async function sendScreenToViewers(viewerIds: number[], screenId: string): Promise<number> {
  let okCount = 0;
  for (const id of viewerIds) {
    const r = await apiPost('/api/admin/viewers/screen', { id, screen_id: screenId });
    if (r.ok) okCount++;
  }
  return okCount;
}

function computeVdSupportFlags(state: AdminState) {
  const supportsVd = state.host.supports_virtual_display !== false && state.host.capabilities?.virtual_display !== false;
  const lowPower = !!(state.settings.low_power && (state.settings.low_power_policy?.pause_web_sharing ?? true));
  const nativeOverlaySupported = Boolean(state.annotations?.native_overlay_supported ?? (state.host.os === 'macos'));
  return { supportsVd, lowPower, nativeOverlaySupported };
}

export function VirtualDisplaysCard({ state, onRefresh }: VirtualDisplaysCardProps) {
  const showToast = useToast();
  const { supportsVd, lowPower, nativeOverlaySupported } = computeVdSupportFlags(state);
  const vds = state.virtual_displays || [];
  const sessions = state.sessions || [];
  const webViewers = state.web_viewers || [];
  const remoteViewers = webViewers.filter((vw) => !vw.is_preview_only);

  const [name, setName] = useState('');
  const [sizeOpt, setSizeOpt] = useState('0x0');
  const [customW, setCustomW] = useState('640');
  const [customH, setCustomH] = useState('360');
  const [busyId, setBusyId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const [identifying, setIdentifying] = useState(false);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' | 'warn' }>({ text: '', kind: '' });
  const activeCount = vds.filter((v) => v.active !== false).length;

  const showErr = (err: string) => {
    setMsg({ text: err, kind: 'err' });
    showToast(err, 'err');
  };

  const handlePipStatus = (text: string, kind: PipStatusKind) => {
    setMsg({ text, kind: kind === 'info' ? '' : kind });
    if (kind !== 'ok') showToast(text, kind);
  };

  const createVd = async () => {
    if (creating) return;
    const dims = resolveVdDimensions(sizeOpt, customW, customH);
    if (!dims.ok) {
      showErr(dims.error);
      return;
    }
    setCreating(true);
    try {
      const r = await apiPost('/api/admin/virtual-displays', {
        name: name.trim() || `虚拟屏 ${vds.length + 1}`,
        width: dims.width,
        height: dims.height,
      });
      if (!r.ok) {
        showErr(r.data?.error || '创建虚拟屏失败');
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
      const res = await toggleVdRequest(vd, nextActive);
      if (!res.ok) {
        showErr(res.msg);
        return;
      }
      setMsg({ text: res.msg, kind: 'ok' });
      showToast(res.toast, 'ok');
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
      showErr(r.data?.error || '虚拟屏改名失败');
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
      showErr(r.data?.error || '销毁虚拟屏失败');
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
    const okCount = await sendScreenToViewers(remoteViewers.map((vw) => vw.id), `vd:${vd.id}`);
    if (okCount > 0) {
      const txt = `已将虚拟屏「${vd.name}」推送给 ${okCount} 位在线网页观众`;
      setMsg({ text: txt, kind: 'ok' });
      showToast(txt, 'ok');
    } else {
      showErr(`推送虚拟屏「${vd.name}」失败，请刷新确认观众是否在线`);
    }
    await onRefresh();
  };

  const identifyDisplays = async () => {
    if (identifying) return;
    setIdentifying(true);
    try {
      const r = await apiPost('/api/admin/displays/identify', {});
      if (!r.ok) {
        showErr(r.data?.error || '触发屏幕识别失败');
        return;
      }
      const txt = '已在所有屏幕显示识别标号（2.5 秒）';
      setMsg({ text: txt, kind: 'ok' });
      showToast(txt, 'ok');
    } finally {
      setIdentifying(false);
    }
  };

  return (
    <CollapsibleCard
      id="virtualDisplayCard"
      title={
        <>
          <span>独立虚拟屏</span>
          <span id="vdCountBadge" class={`badge ${activeCount > 0 ? 'ok' : 'info'}`}>
            {formatVdCountBadge(vds.length, activeCount)}
          </span>
        </>
      }
      actions={
        nativeOverlaySupported ? (
          <button
            type="button"
            id="btnIdentifyDisplays"
            disabled={identifying}
            title="在所有物理屏与虚拟屏上叠加显示屏幕编号与名称（2.5 秒后自动消失）"
            onClick={() => void identifyDisplays()}
          >
            {identifying ? '识别中…' : '识别屏幕'}
          </button>
        ) : undefined
      }
    >
      <div style={{ borderTop: '1px solid var(--border)', paddingTop: '10px' }}>
        <CreateVirtualDisplayForm
          supportsVd={supportsVd}
          creating={creating}
          name={name}
          sizeOpt={sizeOpt}
          customW={customW}
          customH={customH}
          onNameChange={setName}
          onSizeOptChange={setSizeOpt}
          onCustomWChange={setCustomW}
          onCustomHChange={setCustomH}
          onCreate={createVd}
        />

        <VirtualDisplaysList
          vds={vds}
          supportsVd={supportsVd}
          lowPower={lowPower}
          busyId={busyId}
          sessions={sessions}
          webViewers={webViewers}
          remoteViewerCount={remoteViewers.length}
          onToggle={toggleVd}
          onRename={renameVd}
          onBrowse={browseVd}
          onPushToViewers={pushVdToViewers}
          onRemove={removeVd}
          onPipStatus={handlePipStatus}
        />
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
