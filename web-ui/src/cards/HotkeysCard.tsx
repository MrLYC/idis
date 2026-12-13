import { useEffect, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { useToast } from '../components/Toast';
import type {
  AdminState,
  GlobalHotkeyAction,
  GlobalHotkeyActionKind,
  GlobalHotkeyEntry,
  LastHotkeyInfo,
} from '../types';

interface HotkeysCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const DEFAULT_HOTKEYS: GlobalHotkeyEntry[] = [
  { id: 'annot-draw', enabled: true, keys: 'ctrl+alt+a', action: { kind: 'toggle_host_draw' } },
  { id: 'annot-toggle', enabled: true, keys: 'ctrl+alt+p', action: { kind: 'toggle_annotations_enabled' } },
  { id: 'annot-clear', enabled: true, keys: 'ctrl+alt+x', action: { kind: 'clear_all_annotations' } },
];

const SPECIAL_KEY_MAP: Record<string, string> = {
  ArrowLeft: 'left',
  ArrowRight: 'right',
  ArrowUp: 'up',
  ArrowDown: 'down',
  Backspace: 'backspace',
  Delete: 'delete',
  Enter: 'return',
  Tab: 'tab',
  ' ': 'space',
  Home: 'home',
  End: 'end',
  PageUp: 'pageup',
  PageDown: 'pagedown',
};

function keyEventToCanonicalCombo(e: KeyboardEvent): string | null {
  const mods: string[] = [];
  if (e.ctrlKey) mods.push('ctrl');
  if (e.altKey) mods.push('alt');
  if (e.shiftKey) mods.push('shift');
  if (e.metaKey) mods.push('cmd');
  if (mods.length === 0) return null;

  const k = e.key;
  if (k === 'Control' || k === 'Alt' || k === 'Shift' || k === 'Meta') return null;

  let main = SPECIAL_KEY_MAP[k] || '';
  if (!main && e.code.startsWith('Key') && e.code.length === 4) {
    main = e.code.slice(3).toLowerCase();
  } else if (!main && e.code.startsWith('Digit') && e.code.length === 6) {
    main = e.code.slice(5);
  } else if (!main && k.length === 1 && /^[a-z0-9\-=[\];',./\\`]$/i.test(k)) {
    main = k.toLowerCase();
  }
  if (!main) return null;
  return `${mods.join('+')}+${main}`;
}

function defaultActionForKind(kind: GlobalHotkeyActionKind, firstPreset: string): GlobalHotkeyAction {
  if (kind === 'apply_preset') return { kind, preset: firstPreset };
  if (kind === 'toggle_auto_screenshot') return { kind, use_ipad_screen: true };
  if (kind === 'hotkey') return { kind, keys: 'ctrl+left', move_cursor_to_ipad: false };
  if (kind === 'scroll') return { kind, delta: -120 };
  return { kind };
}

function cloneHotkeys(list: GlobalHotkeyEntry[]): GlobalHotkeyEntry[] {
  return list.map((item) => ({
    ...item,
    action: { ...item.action },
  }));
}

export function HotkeysCard({ state, syncGen = 0, onRefresh }: HotkeysCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const serverHotkeys = s.global_hotkeys || DEFAULT_HOTKEYS;
  const supported = !!(s.global_hotkeys_supported ?? state.annotations?.host_hotkeys_supported);
  const lastHk = s.last_hotkey || null;
  const presets = state.presets || [];
  const firstPreset = presets[0]?.name || '日常均衡';

  const [draft, setDraft] = useState<GlobalHotkeyEntry[]>(() => cloneHotkeys(serverHotkeys));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [recordingIdx, setRecordingIdx] = useState<number | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  const serverSig = JSON.stringify(serverHotkeys);
  useEffect(() => {
    if (!dirty) {
      setDraft(cloneHotkeys(serverHotkeys));
    }
  }, [serverSig, syncGen, dirty]);

  useEffect(() => {
    if (recordingIdx === null) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === 'Escape' && !e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey) {
        setRecordingIdx(null);
        return;
      }
      const combo = keyEventToCanonicalCombo(e);
      if (!combo) return;
      setDraft((prev) =>
        prev.map((item, idx) => (idx === recordingIdx ? { ...item, keys: combo } : item)),
      );
      setDirty(true);
      setRecordingIdx(null);
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [recordingIdx]);

  const updateRow = (idx: number, patch: Partial<GlobalHotkeyEntry>) => {
    setDraft((prev) => prev.map((item, i) => (i === idx ? { ...item, ...patch } : item)));
    setDirty(true);
  };

  const updateAction = (idx: number, patch: Partial<GlobalHotkeyAction>) => {
    setDraft((prev) =>
      prev.map((item, i) =>
        i === idx ? { ...item, action: { ...item.action, ...patch } } : item,
      ),
    );
    setDirty(true);
  };

  const changeKind = (idx: number, kind: GlobalHotkeyActionKind) => {
    updateRow(idx, { action: defaultActionForKind(kind, firstPreset) });
  };

  const addRow = () => {
    if (draft.length >= 32) {
      showToast('最多支持配置 32 条全局快捷键', 'warn');
      return;
    }
    const nextId = `hk-${Date.now().toString(36).slice(-5)}-${draft.length + 1}`;
    setDraft((prev) => [
      ...prev,
      { id: nextId, enabled: true, keys: '', action: { kind: 'screenshot' } },
    ]);
    setDirty(true);
  };

  const removeRow = (idx: number) => {
    if (recordingIdx === idx) setRecordingIdx(null);
    setDraft((prev) => prev.filter((_, i) => i !== idx));
    setDirty(true);
  };

  const resetDefaults = () => {
    setRecordingIdx(null);
    setDraft(cloneHotkeys(DEFAULT_HOTKEYS));
    setDirty(true);
  };

  const saveHotkeys = async () => {
    if (saving) return;
    setSaving(true);
    try {
      const r = await apiPost('/api/admin/settings', { global_hotkeys: draft });
      if (!r.ok) {
        showToast(r.data?.error || '保存快捷键失败', 'err');
        return;
      }
      setDirty(false);
      setRecordingIdx(null);
      showToast('已保存并生效全部全局快捷键', 'ok');
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const testRow = async (entry: GlobalHotkeyEntry) => {
    const isSaved = serverHotkeys.some((h) => h.id === entry.id);
    if (dirty || !isSaved) {
      showToast('请先点击「保存快捷键」再测试触发', 'warn');
      return;
    }
    setTestingId(entry.id);
    try {
      const r = await apiPost('/api/admin/hotkeys/trigger', { id: entry.id });
      const snap = r.data?.last_hotkey as LastHotkeyInfo | undefined;
      if (!r.ok) {
        showToast(r.data?.error || '触发失败', 'err');
        return;
      }
      if (snap?.blocked_reason) {
        showToast(`未能执行：${snap.blocked_reason}`, 'warn');
      } else {
        showToast(snap?.detail || `已触发：${snap?.action || entry.keys}`, 'ok');
      }
      await onRefresh();
    } finally {
      setTestingId(null);
    }
  };

  const enabledCount = draft.filter((h) => h.enabled && h.keys.trim()).length;

  return (
    <CollapsibleCard
      id="hotkeysCard"
      title={
        <>
          <span>快捷键管理</span>
          <span class={`badge ${enabledCount > 0 ? 'ok' : 'info'}`}>
            已启用 {enabledCount}/{draft.length}
          </span>
          <span class={`badge ${supported ? 'ok' : 'warn'}`}>
            {supported ? '系统全局热键可用' : '当前平台仅支持页内测试'}
          </span>
          {dirty && <span class="badge warn">未保存</span>}
        </>
      }
    >
      <p style={{ color: 'var(--muted)', fontSize: '12px', marginTop: 0, marginBottom: '10px' }}>
        统一管理所有电脑端全局快捷键，支持一键触发屏幕涂鸦与 iPad 边缘手势的全部动作（涂鸦控制、投屏启停、预设切换、截屏、持续截屏、锁屏、暂停网页观看、远程控屏开关等）。快捷键须包含修饰键（如 <code>ctrl+alt+a</code>、<code>cmd+shift+s</code>），点击「录制」可直接按键盘录入。
      </p>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style={{ width: '48px' }}>启用</th>
              <th style={{ width: '220px' }}>快捷键组合</th>
              <th>触发动作与参数</th>
              <th style={{ textAlign: 'right', width: '130px' }}>操作</th>
            </tr>
          </thead>
          <tbody id="hotkeysTableBody">
            {draft.length === 0 ? (
              <tr>
                <td colSpan={4} style={{ color: 'var(--muted)' }}>
                  暂未配置任何全局快捷键，点击下方「+ 新增快捷键」添加
                </td>
              </tr>
            ) : (
              draft.map((item, idx) => {
                const isRec = recordingIdx === idx;
                const act = item.action;
                return (
                  <tr key={item.id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`启用快捷键 ${item.keys || idx + 1}`}
                        checked={item.enabled}
                        onChange={(e) => updateRow(idx, { enabled: (e.currentTarget as HTMLInputElement).checked })}
                      />
                    </td>
                    <td>
                      <div class="row" style={{ gap: '4px', flexWrap: 'nowrap' }}>
                        <input
                          type="text"
                          value={isRec ? '' : item.keys}
                          placeholder={isRec ? '请按下组合键…(Esc取消)' : '如 ctrl+alt+a'}
                          readOnly={isRec}
                          style={{
                            width: '136px',
                            padding: '4px 7px',
                            fontSize: '12px',
                            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                            borderColor: isRec ? 'var(--accent)' : undefined,
                          }}
                          onInput={(e) => updateRow(idx, { keys: (e.currentTarget as HTMLInputElement).value })}
                        />
                        <button
                          type="button"
                          class={isRec ? 'primary' : undefined}
                          style={{ padding: '4px 8px', fontSize: '12px' }}
                          onClick={() => setRecordingIdx(isRec ? null : idx)}
                        >
                          {isRec ? '取消' : '录制'}
                        </button>
                      </div>
                    </td>
                    <td>
                      <div class="row" style={{ gap: '6px', flexWrap: 'wrap', alignItems: 'center' }}>
                        <select
                          aria-label={`选择第 ${idx + 1} 条快捷键动作`}
                          style={{ padding: '4px 8px', fontSize: '12px', maxWidth: '210px' }}
                          value={act.kind}
                          onChange={(e) =>
                            changeKind(idx, (e.currentTarget as HTMLSelectElement).value as GlobalHotkeyActionKind)
                          }
                        >
                          <optgroup label="屏幕涂鸦标记">
                            <option value="toggle_host_draw">启用/暂停本机屏幕涂鸦</option>
                            <option value="toggle_annotations_enabled">全局启用/暂停涂鸦功能</option>
                            <option value="clear_all_annotations">清理全部屏幕涂鸦</option>
                            <option value="toggle_annotation">切换 iPad 涂鸦模式</option>
                            <option value="clear_annotations">清空当前屏涂鸦</option>
                          </optgroup>
                          <optgroup label="投屏与设备控制（边缘手势动作）">
                            <option value="toggle_pause">暂停或恢复 iPad 投屏</option>
                            <option value="disconnect">彻底断开 iPad 投屏</option>
                            <option value="toggle_input">开关远程控屏</option>
                            <option value="toggle_low_power">开关省电模式</option>
                            <option value="cycle_preset">循环切换预设</option>
                            <option value="apply_preset">应用指定预设</option>
                            <option value="request_keyframe">立即刷新画面</option>
                            <option value="screenshot">截屏并保存</option>
                            <option value="toggle_auto_screenshot">开关持续截屏</option>
                            <option value="lock_host">锁定电脑屏幕</option>
                            <option value="close_web_sharing">暂停网页观看</option>
                          </optgroup>
                          <optgroup label="键鼠转发（需开启远程控屏）">
                            <option value="hotkey">转发自定义快捷键</option>
                            <option value="right_click">模拟鼠标右键</option>
                            <option value="scroll">垂直滚轮滚动</option>
                          </optgroup>
                        </select>

                        {act.kind === 'apply_preset' && (
                          <select
                            style={{ padding: '4px 8px', fontSize: '12px' }}
                            value={act.preset || firstPreset}
                            onChange={(e) => updateAction(idx, { preset: (e.currentTarget as HTMLSelectElement).value })}
                          >
                            {presets.length === 0 ? (
                              <option value="日常均衡">日常均衡</option>
                            ) : (
                              presets.map((p) => (
                                <option key={p.name} value={p.name}>
                                  {p.name}
                                </option>
                              ))
                            )}
                          </select>
                        )}

                        {act.kind === 'toggle_auto_screenshot' && (
                          <label class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
                            <input
                              type="checkbox"
                              checked={act.use_ipad_screen ?? true}
                              onChange={(e) =>
                                updateAction(idx, {
                                  use_ipad_screen: (e.currentTarget as HTMLInputElement).checked,
                                })
                              }
                            />
                            <span>优先截 iPad 屏</span>
                          </label>
                        )}

                        {act.kind === 'hotkey' && (
                          <>
                            <input
                              type="text"
                              placeholder="目标按键，如 ctrl+left"
                              style={{ width: '120px', padding: '4px 7px', fontSize: '12px' }}
                              value={act.keys || ''}
                              onInput={(e) =>
                                updateAction(idx, { keys: (e.currentTarget as HTMLInputElement).value })
                              }
                            />
                            <label class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={!!act.move_cursor_to_ipad}
                                onChange={(e) =>
                                  updateAction(idx, {
                                    move_cursor_to_ipad: (e.currentTarget as HTMLInputElement).checked,
                                  })
                                }
                              />
                              <span>移鼠标到 iPad</span>
                            </label>
                          </>
                        )}

                        {act.kind === 'scroll' && (
                          <label class="row" style={{ gap: '4px', fontSize: '12px' }}>
                            <span>滚动量</span>
                            <input
                              type="number"
                              min={-1000}
                              max={1000}
                              step={60}
                              style={{ width: '76px', padding: '4px 6px', fontSize: '12px' }}
                              value={act.delta ?? -120}
                              onInput={(e) =>
                                updateAction(idx, {
                                  delta: Number((e.currentTarget as HTMLInputElement).value) || -120,
                                })
                              }
                            />
                          </label>
                        )}
                      </div>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div class="row-actions">
                        <button
                          type="button"
                          disabled={testingId === item.id}
                          style={{ padding: '4px 8px', fontSize: '12px' }}
                          onClick={() => void testRow(item)}
                        >
                          {testingId === item.id ? '触发中' : '测试'}
                        </button>
                        <button
                          type="button"
                          class="danger"
                          style={{ padding: '4px 8px', fontSize: '12px' }}
                          onClick={() => removeRow(idx)}
                        >
                          删除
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

      <div class="row" style={{ justifyContent: 'space-between', marginTop: '10px', gap: '8px', flexWrap: 'wrap' }}>
        <div class="row" style={{ gap: '8px' }}>
          <button type="button" id="btnAddGlobalHotkey" onClick={addRow}>
            + 新增快捷键
          </button>
          <button type="button" id="btnResetGlobalHotkeys" onClick={resetDefaults}>
            恢复默认
          </button>
        </div>
        <button
          type="button"
          id="btnSaveGlobalHotkeys"
          class={dirty ? 'primary' : undefined}
          disabled={saving}
          onClick={() => void saveHotkeys()}
        >
          {saving ? '保存中…' : '保存快捷键'}
        </button>
      </div>

      {lastHk && (
        <div
          id="lastHotkeyBanner"
          style={{
            marginTop: '10px',
            padding: '6px 10px',
            borderRadius: '8px',
            border: '1px solid var(--border)',
            fontSize: '12px',
            color: 'var(--muted)',
          }}
        >
          <span>最近触发：</span>
          <code>{lastHk.keys || lastHk.id}</code>
          <span> → </span>
          <strong>{lastHk.action}</strong>
          {lastHk.blocked_reason ? (
            <span class="badge warn" style={{ marginLeft: '6px' }}>{lastHk.blocked_reason}</span>
          ) : lastHk.detail ? (
            <span class="badge ok" style={{ marginLeft: '6px' }}>{lastHk.detail}</span>
          ) : null}
        </div>
      )}
    </CollapsibleCard>
  );
}
