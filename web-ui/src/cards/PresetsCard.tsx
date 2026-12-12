import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { InlineRename } from '../components/InlineRename';
import { useToast } from '../components/Toast';
import type { AdminState, ConfigPreset } from '../types';

interface PresetsCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

export function PresetsCard({ state, onRefresh }: PresetsCardProps) {
  const showToast = useToast();
  const [newName, setNewName] = useState('');

  const customList = state.presets || [];
  const customNames = new Set(customList.map((p) => p.name));
  const merged: (ConfigPreset & { _custom: boolean })[] = [
    ...customList.map((p) => ({ ...p, _custom: true })),
    ...(state.builtin_presets || [])
      .filter((p) => !customNames.has(p.name))
      .map((p) => ({ ...p, _custom: false })),
  ];

  const applyPreset = async (name: string) => {
    const r = await apiPost('/api/admin/presets/apply', { name });
    if (!r.ok) {
      showToast(r.data?.error || '应用预设失败', 'err');
      return;
    }
    showToast(`已应用配置预设「${name}」`, 'ok');
    await onRefresh();
  };

  const savePreset = async (name: string, overwrite: boolean) => {
    const trimmed = name.trim();
    if (!trimmed) {
      showToast('请输入预设名称', 'warn');
      return;
    }
    const r = await apiPost('/api/admin/presets/save', { name: trimmed, overwrite });
    if (!r.ok) {
      showToast(r.data?.error || '保存预设失败', 'err');
      return;
    }
    if (!overwrite) setNewName('');
    showToast(overwrite ? `已更新预设「${trimmed}」` : `已保存预设「${trimmed}」`, 'ok');
    await onRefresh();
  };

  const renamePreset = async (oldName: string, nextName: string): Promise<boolean> => {
    const trimmed = nextName.trim();
    if (!trimmed) {
      showToast('预设名称不能为空', 'warn');
      return false;
    }
    const r = await apiPost('/api/admin/presets/rename', { old_name: oldName, new_name: trimmed });
    if (!r.ok) {
      showToast(r.data?.error || '预设改名失败', 'err');
      return false;
    }
    showToast(`预设已改名为「${trimmed}」`, 'ok');
    await onRefresh();
    return true;
  };

  const deletePreset = async (name: string) => {
    const r = await apiPost('/api/admin/presets/delete', { name });
    if (!r.ok) {
      showToast(r.data?.error || '删除预设失败', 'err');
      return;
    }
    showToast(`已删除预设「${name}」`, 'ok');
    await onRefresh();
  };

  return (
    <CollapsibleCard
      title="配置预设"
      actions={
        <span id="activePresetBadge" class={`badge ${state.active_preset ? 'ok' : 'info'}`}>
          {state.active_preset || '未选择'}
        </span>
      }
    >
      <div id="presetsGrid" class="grid" style={{ marginBottom: '12px' }}>
        {merged.map((p) => {
          const isActive = state.active_preset === p.name;
          const ipadTxt = `${p.ipad.fps}fps / ${p.ipad.bitrate_mbps}M · ${p.ipad.hidpi}x`;
          const webTxt = p.max_web_viewers === 0 ? '网页暂停' : `网页最多 ${p.max_web_viewers} 人`;
          const pollTier = p.polling.main_loop_ms <= 120
            ? '响应优先'
            : p.polling.main_loop_ms >= 400
              ? '省电低频'
              : '日常均衡';
          return (
            <div
              key={`${p._custom ? 'c' : 'b'}:${p.name}`}
              class="stat"
              data-preset-card={p.name}
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: '8px',
                borderColor: isActive ? 'var(--ok)' : undefined,
              }}
            >
              <div>
                <div class="row" style={{ justifyContent: 'space-between', gap: '6px', alignItems: 'flex-start' }}>
                  <InlineRename
                    value={p.name}
                    editable={p._custom}
                    maxLength={64}
                    inputAttr="data-preset-rename-input"
                    slotClassName="preset-name-slot"
                    dataAttrs={p._custom ? { 'data-name': p.name } : {}}
                    onSave={(next) => renamePreset(p.name, next)}
                  />
                  <span class="row" style={{ gap: '4px' }}>
                    <span class={`badge ${p._custom ? 'info' : ''}`}>{p._custom ? '自定义' : '内置'}</span>
                    {p.low_power && <span class="badge ok">低电量</span>}
                    {p.allow_input && <span class="badge warn">允许输入</span>}
                    {isActive && <span class="badge ok">已生效</span>}
                  </span>
                </div>
                <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '6px', lineHeight: 1.5 }}>
                  iPad {ipadTxt} · {webTxt} · {pollTier}
                </div>
              </div>
              <div class="preset-actions">
                <button
                  type="button"
                  class={`${isActive ? 'ok' : 'primary'} btn-apply-preset`}
                  onClick={() => void applyPreset(p.name)}
                >
                  应用
                </button>
                {p._custom && (
                  <ConfirmButton
                    label="更新"
                    confirmLabel="确认覆盖？"
                    className="warn"
                    title="用当前已生效配置覆盖此预设"
                    onConfirm={() => savePreset(p.name, true)}
                  />
                )}
                {p._custom && (
                  <ConfirmButton
                    label="删除"
                    confirmLabel="确认删除？"
                    onConfirm={() => deletePreset(p.name)}
                  />
                )}
              </div>
            </div>
          );
        })}
      </div>
      <div class="row">
        <input
          id="presetNameInput"
          type="text"
          maxLength={64}
          placeholder="输入新预设名称，例如：会议投屏"
          style={{ flex: 1, minWidth: '180px' }}
          value={newName}
          onInput={(e) => setNewName((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void savePreset(newName, false);
          }}
        />
        <button type="button" class="primary" onClick={() => void savePreset(newName, false)}>
          另存当前配置为预设
        </button>
      </div>
    </CollapsibleCard>
  );
}
