import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type {
  AdminState,
  ConfigPreset,
  GlobalHotkeyAction,
  GlobalHotkeyActionKind,
  GlobalHotkeyEntry,
  LastHotkeyInfo,
  PairedPeerInfo,
} from '../types';

interface HotkeysCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

const DEFAULT_WEB_CONTROL_HOTKEY = 'ctrl+esc';
const DEFAULT_EXIT_ANNOTATION_HOTKEY = 'esc';
const DEFAULT_RECORD_CANCEL_HOTKEY = 'esc';

const DEFAULT_HOTKEYS: GlobalHotkeyEntry[] = [
  { id: 'annot-draw', enabled: true, keys: 'ctrl+alt+a', action: { kind: 'toggle_host_draw' } },
  { id: 'annot-toggle', enabled: true, keys: 'ctrl+alt+p', action: { kind: 'toggle_annotations_enabled' } },
  { id: 'annot-clear', enabled: true, keys: 'ctrl+alt+x', action: { kind: 'clear_all_annotations' } },
];

const SPECIAL_KEY_MAP: Record<string, string> = {
  Escape: 'esc',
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

const MODIFIER_KEYS = new Set(['Control', 'Alt', 'Shift', 'Meta']);

type BuiltinHotkeyField = 'webControlToggle' | 'exitAnnotation' | 'recordCancel';

interface BuiltinHotkeysDraft {
  webControlToggle: string;
  exitAnnotation: string;
  recordCancel: string;
}

type RecordingTarget =
  | { kind: 'builtin'; field: BuiltinHotkeyField }
  | { kind: 'global'; idx: number }
  | null;

interface KeyComboOptions {
  allowSingleKey?: boolean;
  allowFnWithoutMod?: boolean;
}

const TEXT_MODIFIER_ALIASES: Record<string, 'ctrl' | 'alt' | 'shift' | 'cmd'> = {
  ctrl: 'ctrl',
  control: 'ctrl',
  alt: 'alt',
  opt: 'alt',
  option: 'alt',
  shift: 'shift',
  cmd: 'cmd',
  command: 'cmd',
  meta: 'cmd',
  super: 'cmd',
  win: 'cmd',
};

const TEXT_KEY_ALIASES: Record<string, string> = {
  escape: 'esc',
  enter: 'return',
  bs: 'backspace',
  del: 'delete',
  forwarddelete: 'delete',
  arrowup: 'up',
  arrowdown: 'down',
  arrowleft: 'left',
  arrowright: 'right',
  pgup: 'pageup',
  pgdn: 'pagedown',
};

function canonicalizeHotkeyText(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return '';
  const modSet = new Set<'ctrl' | 'alt' | 'shift' | 'cmd'>();
  let main = '';
  for (const part of trimmed.split('+')) {
    const token = part.trim();
    if (!token) continue;
    const mod = TEXT_MODIFIER_ALIASES[token];
    if (mod) {
      modSet.add(mod);
    } else {
      main = TEXT_KEY_ALIASES[token] || token;
    }
  }
  if (!main) return trimmed;
  const ordered = (['ctrl', 'alt', 'shift', 'cmd'] as const).filter((m) => modSet.has(m));
  return ordered.length > 0 ? `${ordered.join('+')}+${main}` : main;
}

function resolveMainKey(e: KeyboardEvent): string {
  const k = e.key;
  if (SPECIAL_KEY_MAP[k]) return SPECIAL_KEY_MAP[k];
  if (/^F([1-9]|1[0-2])$/i.test(k)) return k.toLowerCase();
  if (/^F([1-9]|1[0-2])$/i.test(e.code)) return e.code.toLowerCase();
  if (e.code.startsWith('Key') && e.code.length === 4) {
    return e.code.slice(3).toLowerCase();
  }
  if (e.code.startsWith('Digit') && e.code.length === 6) {
    return e.code.slice(5);
  }
  if (k.length === 1 && /^[a-z0-9\-=[\];',./\\`]$/i.test(k)) {
    return k.toLowerCase();
  }
  return '';
}

function keyEventToCanonicalCombo(e: KeyboardEvent, opts: KeyComboOptions = {}): string | null {
  if (MODIFIER_KEYS.has(e.key)) return null;

  const mods: string[] = [];
  if (e.ctrlKey) mods.push('ctrl');
  if (e.altKey) mods.push('alt');
  if (e.shiftKey) mods.push('shift');
  if (e.metaKey) mods.push('cmd');

  const main = resolveMainKey(e);
  if (!main) return null;

  if (mods.length === 0) {
    if (opts.allowSingleKey) return main;
    if (opts.allowFnWithoutMod && /^f([1-9]|1[0-2])$/.test(main)) return main;
    return null;
  }
  return `${mods.join('+')}+${main}`;
}

const HOTKEY_ACTION_LABELS: Record<GlobalHotkeyActionKind, string> = {
  toggle_host_draw: '启用/暂停本机屏幕涂鸦',
  toggle_annotations_enabled: '全局启用/暂停屏幕涂鸦',
  clear_all_annotations: '清理全部屏幕涂鸦',
  toggle_annotation: '切换 iPad 涂鸦模式',
  clear_annotations: '清空当前屏涂鸦',
  toggle_pause: '暂停或恢复 iPad 投屏',
  disconnect: '彻底断开 iPad 投屏',
  toggle_input: '开关键鼠模式',
  toggle_low_power: '开关省电模式',
  cycle_preset: '循环切换预设',
  apply_preset: '应用指定预设',
  request_keyframe: '立即刷新画面',
  screenshot: '截屏并保存',
  toggle_auto_screenshot: '开关持续截屏',
  lock_host: '锁定电脑屏幕',
  close_web_sharing: '暂停网页观看',
  toggle_privacy_blur: '开关窗口遮罩',
  identify_displays: '识别所有屏幕',
  show_screen_status: '查看全局屏幕状态',
  show_web_qr: '主屏显示网页连接二维码',
  toggle_wifi_port: '开关 iPad 无线端口',
  claim_display: '将共享显示器切回本机',
  switch_display_to_peer: '将共享显示器切到集群主机',
  cycle_display_host: '在集群主机间循环切屏',
  approve_pending_once: '允许队首待审批（一次）',
  deny_pending_request: '拒绝队首待审批',
  undo_last_annotation: '撤销当前屏上一笔涂鸦',
  toggle_pause_web_viewers: '暂停 / 恢复网页观众接入',
  revoke_active_web_controller: '收回当前网页主控权',
  hotkey: '转发自定义快捷键',
  right_click: '模拟鼠标右键',
  scroll: '垂直滚轮滚动',
};

function describeAction(action: GlobalHotkeyAction | string): string {
  if (typeof action === 'string') {
    return HOTKEY_ACTION_LABELS[action as GlobalHotkeyActionKind] || action;
  }
  const base = HOTKEY_ACTION_LABELS[action.kind] || action.kind;
  if (action.kind === 'apply_preset' && action.preset) return `${base}（${action.preset}）`;
  if (action.kind === 'hotkey' && action.keys) return `${base}（${action.keys}）`;
  if (action.kind === 'claim_display' && action.input_code) return `${base}（VCP ${action.input_code}）`;
  if (action.kind === 'switch_display_to_peer' && action.peer_id) return `${base}（${action.peer_id.slice(0, 8)}）`;
  return base;
}

function defaultActionForKind(kind: GlobalHotkeyActionKind, firstPreset: string): GlobalHotkeyAction {
  if (kind === 'apply_preset') return { kind, preset: firstPreset };
  if (kind === 'toggle_auto_screenshot') return { kind, use_ipad_screen: true };
  if (kind === 'hotkey') return { kind, keys: 'ctrl+left', move_cursor_to_ipad: false };
  if (kind === 'scroll') return { kind, delta: -120 };
  if (kind === 'claim_display') return { kind, input_code: 0 };
  if (kind === 'switch_display_to_peer') return { kind, peer_id: '', input_code: 0 };
  return { kind };
}

function cloneHotkeys(list: GlobalHotkeyEntry[]): GlobalHotkeyEntry[] {
  return list.map((item) => ({
    ...item,
    action: { ...item.action },
  }));
}

interface BuiltinHotkeysSectionProps {
  draft: BuiltinHotkeysDraft;
  dirty: boolean;
  saving: boolean;
  nativeOverlaySupported: boolean;
  recordingField: BuiltinHotkeyField | null;
  recordCancelKey: string;
  onPatch: (partial: Partial<BuiltinHotkeysDraft>) => void;
  onToggleRecord: (field: BuiltinHotkeyField) => void;
  onSave: () => Promise<void>;
}

function BuiltinHotkeysSection({
  draft,
  dirty,
  saving,
  nativeOverlaySupported,
  recordingField,
  recordCancelKey,
  onPatch,
  onToggleRecord,
  onSave,
}: BuiltinHotkeysSectionProps) {
  const isRecWeb = recordingField === 'webControlToggle';
  const isRecAnnot = recordingField === 'exitAnnotation';
  const isRecCancel = recordingField === 'recordCancel';
  const stopHint = recordCancelKey ? `${recordCancelKey}停止` : '点击取消';

  return (
    <div
      id="builtinHotkeysSection"
      class="sub-panel"
      style={{ marginTop: 0, marginBottom: '12px' }}
    >
      <div class="row" style={{ justifyContent: 'space-between', gap: '8px', marginBottom: '8px', flexWrap: 'wrap' }}>
        <div class="row" style={{ gap: '8px' }}>
          <strong style={{ fontSize: '13px' }}>交互快捷键（内置）</strong>
          {dirty && <span class="badge warn">未保存</span>}
        </div>
        <button
          type="button"
          id="btnSaveBuiltinHotkeys"
          class={dirty ? 'primary' : undefined}
          style={{ padding: '4px 10px', fontSize: '12px' }}
          disabled={saving || !dirty}
          onClick={() => void onSave()}
        >
          {saving ? '保存中…' : '保存内置快捷键'}
        </button>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style={{ width: '210px' }}>内置交互</th>
              <th style={{ width: '260px' }}>快捷键组合</th>
              <th>说明</th>
              <th style={{ textAlign: 'right', width: '120px' }}>快捷操作</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>
                <strong>退出 / 切换网页键鼠模式</strong>
              </td>
              <td>
                <div class="row" style={{ gap: '4px', flexWrap: 'nowrap' }}>
                  <input
                    id="webControlHotkeyInput"
                    type="text"
                    value={isRecWeb ? '' : draft.webControlToggle}
                    placeholder={isRecWeb ? `请按组合键或 F1–F12…(${stopHint})` : '留空禁用（默认 ctrl+esc）'}
                    readOnly={isRecWeb}
                    style={{
                      width: '156px',
                      padding: '4px 7px',
                      fontSize: '12px',
                      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                      borderColor: isRecWeb ? 'var(--accent)' : undefined,
                    }}
                    onInput={(e) => onPatch({ webControlToggle: (e.currentTarget as HTMLInputElement).value })}
                  />
                  <button
                    type="button"
                    id="btnRecordWebControlHotkey"
                    class={isRecWeb ? 'primary' : undefined}
                    style={{ padding: '4px 8px', fontSize: '12px', whiteSpace: 'nowrap' }}
                    onClick={() => onToggleRecord('webControlToggle')}
                  >
                    {isRecWeb ? '取消录入' : '录制'}
                  </button>
                </div>
              </td>
              <td style={{ color: 'var(--muted)', fontSize: '12px' }}>
                网页观看端进入或退出键鼠模式，须含修饰键（如 <code>ctrl+esc</code>）或 <code>F1–F12</code>，留空禁用
              </td>
              <td style={{ textAlign: 'right' }}>
                <div class="row-actions">
                  <button
                    type="button"
                    id="btnClearWebControlHotkey"
                    style={{ padding: '3px 7px', fontSize: '12px' }}
                    onClick={() => onPatch({ webControlToggle: '' })}
                  >
                    清空
                  </button>
                  <button
                    type="button"
                    id="btnResetWebControlHotkey"
                    style={{ padding: '3px 7px', fontSize: '12px' }}
                    onClick={() => onPatch({ webControlToggle: DEFAULT_WEB_CONTROL_HOTKEY })}
                  >
                    默认
                  </button>
                </div>
              </td>
            </tr>
            {nativeOverlaySupported && (
              <tr>
                <td>
                  <strong>退出本机屏幕涂鸦</strong>
                </td>
                <td>
                  <div class="row" style={{ gap: '4px', flexWrap: 'nowrap' }}>
                    <input
                      id="exitAnnotationHotkeyInput"
                      type="text"
                      value={isRecAnnot ? '' : draft.exitAnnotation}
                      placeholder={isRecAnnot ? `请按单键或组合键…(${stopHint})` : '默认 esc'}
                      readOnly={isRecAnnot}
                      style={{
                        width: '156px',
                        padding: '4px 7px',
                        fontSize: '12px',
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                        borderColor: isRecAnnot ? 'var(--accent)' : undefined,
                      }}
                      onInput={(e) => onPatch({ exitAnnotation: (e.currentTarget as HTMLInputElement).value })}
                    />
                    <button
                      type="button"
                      id="btnRecordExitAnnotationHotkey"
                      class={isRecAnnot ? 'primary' : undefined}
                      style={{ padding: '4px 8px', fontSize: '12px', whiteSpace: 'nowrap' }}
                      onClick={() => onToggleRecord('exitAnnotation')}
                    >
                      {isRecAnnot ? '取消录入' : '录制'}
                    </button>
                  </div>
                </td>
                <td style={{ color: 'var(--muted)', fontSize: '12px' }}>
                  本机直画涂鸦时快速退出，支持单键（如 <code>esc</code>）或组合键（默认 <code>esc</code>）
                </td>
                <td style={{ textAlign: 'right' }}>
                  <div class="row-actions">
                    <button
                      type="button"
                      id="btnResetExitAnnotationHotkey"
                      style={{ padding: '3px 7px', fontSize: '12px' }}
                      onClick={() => onPatch({ exitAnnotation: DEFAULT_EXIT_ANNOTATION_HOTKEY })}
                    >
                      默认
                    </button>
                  </div>
                </td>
              </tr>
            )}
            <tr>
              <td>
                <strong>停止快捷键录制</strong>
              </td>
              <td>
                <div class="row" style={{ gap: '4px', flexWrap: 'nowrap' }}>
                  <input
                    id="hotkeyRecordCancelInput"
                    type="text"
                    value={isRecCancel ? '' : draft.recordCancel}
                    placeholder={isRecCancel ? '请按任意单键或组合键…(点击取消)' : '留空禁用（默认 esc）'}
                    readOnly={isRecCancel}
                    style={{
                      width: '156px',
                      padding: '4px 7px',
                      fontSize: '12px',
                      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                      borderColor: isRecCancel ? 'var(--accent)' : undefined,
                    }}
                    onInput={(e) => onPatch({ recordCancel: (e.currentTarget as HTMLInputElement).value })}
                  />
                  <button
                    type="button"
                    id="btnRecordCancelHotkey"
                    class={isRecCancel ? 'primary' : undefined}
                    style={{ padding: '4px 8px', fontSize: '12px', whiteSpace: 'nowrap' }}
                    onClick={() => onToggleRecord('recordCancel')}
                  >
                    {isRecCancel ? '取消录入' : '录制'}
                  </button>
                </div>
              </td>
              <td style={{ color: 'var(--muted)', fontSize: '12px' }}>
                录制任意快捷键（含内置与全局）时按该键停止录入，支持任意单键（如 <code>esc</code>、<code>f1–f12</code>）或组合键，留空后仅点按钮取消
              </td>
              <td style={{ textAlign: 'right' }}>
                <div class="row-actions">
                  <button
                    type="button"
                    id="btnClearRecordCancelHotkey"
                    style={{ padding: '3px 7px', fontSize: '12px' }}
                    onClick={() => onPatch({ recordCancel: '' })}
                  >
                    清空
                  </button>
                  <button
                    type="button"
                    id="btnResetRecordCancelHotkey"
                    style={{ padding: '3px 7px', fontSize: '12px' }}
                    onClick={() => onPatch({ recordCancel: DEFAULT_RECORD_CANCEL_HOTKEY })}
                  >
                    默认
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}

const HOTKEY_VCP_INPUT_OPTIONS = [
  { value: 0, label: '使用默认输入源' },
  { value: 15, label: 'DP1' },
  { value: 16, label: 'DP2' },
  { value: 17, label: 'HDMI1' },
  { value: 18, label: 'HDMI2' },
  { value: 27, label: 'USB-C' },
];

function HotkeyActionParams({
  act,
  presets,
  firstPreset,
  peers,
  onUpdateAction,
}: {
  act: GlobalHotkeyAction;
  presets: ConfigPreset[];
  firstPreset: string;
  peers: PairedPeerInfo[];
  onUpdateAction: (patch: Partial<GlobalHotkeyAction>) => void;
}) {
  if (act.kind === 'claim_display') {
    return (
      <select
        style={{ padding: '4px 8px', fontSize: '12px' }}
        value={String(act.input_code ?? 0)}
        onChange={(e) => onUpdateAction({ input_code: Number((e.currentTarget as HTMLSelectElement).value) || 0 })}
      >
        {HOTKEY_VCP_INPUT_OPTIONS.map((opt) => (
          <option key={opt.value} value={String(opt.value)}>{opt.label}</option>
        ))}
      </select>
    );
  }
  if (act.kind === 'switch_display_to_peer') {
    return (
      <>
        <select
          style={{ padding: '4px 8px', fontSize: '12px' }}
          value={act.peer_id || ''}
          onChange={(e) => onUpdateAction({ peer_id: (e.currentTarget as HTMLSelectElement).value })}
        >
          <option value="">首个可用节点</option>
          {peers.map((p) => (
            <option key={p.node_id} value={p.node_id}>{p.name}</option>
          ))}
        </select>
        <select
          style={{ padding: '4px 8px', fontSize: '12px' }}
          value={String(act.input_code ?? 0)}
          onChange={(e) => onUpdateAction({ input_code: Number((e.currentTarget as HTMLSelectElement).value) || 0 })}
        >
          {HOTKEY_VCP_INPUT_OPTIONS.map((opt) => (
            <option key={opt.value} value={String(opt.value)}>{opt.label}</option>
          ))}
        </select>
      </>
    );
  }
  if (act.kind === 'apply_preset') {
    return (
      <select
        style={{ padding: '4px 8px', fontSize: '12px' }}
        value={act.preset || firstPreset}
        onChange={(e) => onUpdateAction({ preset: (e.currentTarget as HTMLSelectElement).value })}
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
    );
  }
  if (act.kind === 'toggle_auto_screenshot') {
    return (
      <label class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={act.use_ipad_screen ?? true}
          onChange={(e) =>
            onUpdateAction({ use_ipad_screen: (e.currentTarget as HTMLInputElement).checked })
          }
        />
        <span>优先截 iPad 屏</span>
      </label>
    );
  }
  if (act.kind === 'hotkey') {
    return (
      <>
        <input
          type="text"
          placeholder="目标按键，如 ctrl+left"
          style={{ width: '120px', padding: '4px 7px', fontSize: '12px' }}
          value={act.keys || ''}
          onInput={(e) => onUpdateAction({ keys: (e.currentTarget as HTMLInputElement).value })}
        />
        <label class="row" style={{ gap: '4px', fontSize: '12px', cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={!!act.move_cursor_to_ipad}
            onChange={(e) =>
              onUpdateAction({ move_cursor_to_ipad: (e.currentTarget as HTMLInputElement).checked })
            }
          />
          <span>移鼠标到 iPad</span>
        </label>
      </>
    );
  }
  if (act.kind === 'scroll') {
    return (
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
            onUpdateAction({ delta: Number((e.currentTarget as HTMLInputElement).value) || -120 })
          }
        />
      </label>
    );
  }
  return null;
}

interface GlobalHotkeyRowProps {
  item: GlobalHotkeyEntry;
  idx: number;
  isRec: boolean;
  recordCancelKey: string;
  isTesting: boolean;
  presets: ConfigPreset[];
  firstPreset: string;
  peers: PairedPeerInfo[];
  onToggleRecord: () => void;
  onUpdateRow: (patch: Partial<GlobalHotkeyEntry>) => void;
  onUpdateAction: (patch: Partial<GlobalHotkeyAction>) => void;
  onChangeKind: (kind: GlobalHotkeyActionKind) => void;
  onTest: () => void;
  onRemove: () => void;
}

function GlobalHotkeyRow({
  item,
  idx,
  isRec,
  recordCancelKey,
  isTesting,
  presets,
  firstPreset,
  peers,
  onToggleRecord,
  onUpdateRow,
  onUpdateAction,
  onChangeKind,
  onTest,
  onRemove,
}: GlobalHotkeyRowProps) {
  return (
    <tr>
      <td>
        <input
          type="checkbox"
          aria-label={`启用快捷键 ${item.keys || idx + 1}`}
          checked={item.enabled}
          onChange={(e) => onUpdateRow({ enabled: (e.currentTarget as HTMLInputElement).checked })}
        />
      </td>
      <td>
        <div class="row" style={{ gap: '4px', flexWrap: 'nowrap' }}>
          <input
            type="text"
            value={isRec ? '' : item.keys}
            placeholder={
              isRec
                ? (recordCancelKey ? `请按组合键或 F1–F12…(${recordCancelKey}停止)` : '请按组合键或 F1–F12…(点击取消)')
                : '如 ctrl+alt+a 或 f1'
            }
            readOnly={isRec}
            style={{
              width: '136px',
              padding: '4px 7px',
              fontSize: '12px',
              fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
              borderColor: isRec ? 'var(--accent)' : undefined,
            }}
            onInput={(e) => onUpdateRow({ keys: (e.currentTarget as HTMLInputElement).value })}
          />
          <button
            type="button"
            class={isRec ? 'primary' : undefined}
            style={{ padding: '4px 8px', fontSize: '12px' }}
            onClick={onToggleRecord}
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
            value={item.action.kind}
            onChange={(e) => onChangeKind((e.currentTarget as HTMLSelectElement).value as GlobalHotkeyActionKind)}
          >
            <optgroup label="屏幕涂鸦">
              <option value="toggle_host_draw">启用/暂停本机屏幕涂鸦</option>
              <option value="toggle_annotations_enabled">全局启用/暂停屏幕涂鸦</option>
              <option value="clear_all_annotations">清理全部屏幕涂鸦</option>
              <option value="toggle_annotation">切换 iPad 涂鸦模式</option>
              <option value="clear_annotations">清空当前屏涂鸦</option>
            </optgroup>
            <optgroup label="投屏与设备控制（边缘手势动作）">
              <option value="toggle_pause">暂停或恢复 iPad 投屏</option>
              <option value="disconnect">彻底断开 iPad 投屏</option>
              <option value="toggle_input">开关键鼠模式</option>
              <option value="toggle_low_power">开关省电模式</option>
              <option value="cycle_preset">循环切换预设</option>
              <option value="apply_preset">应用指定预设</option>
              <option value="request_keyframe">立即刷新画面</option>
              <option value="screenshot">截屏并保存</option>
              <option value="toggle_auto_screenshot">开关持续截屏</option>
              <option value="lock_host">锁定电脑屏幕</option>
              <option value="close_web_sharing">暂停网页观看</option>
              <option value="toggle_pause_web_viewers">暂停 / 恢复网页观众接入</option>
              <option value="revoke_active_web_controller">收回当前网页主控权</option>
              <option value="toggle_privacy_blur">开关窗口遮罩</option>
              <option value="identify_displays">识别所有屏幕</option>
              <option value="show_screen_status">查看全局屏幕状态</option>
              <option value="show_web_qr">主屏显示网页连接二维码</option>
              <option value="toggle_wifi_port">开关 iPad 无线端口</option>
            </optgroup>
            <optgroup label="集群与多主机切屏">
              <option value="claim_display">将共享显示器切回本机</option>
              <option value="switch_display_to_peer">将共享显示器切到集群主机</option>
              <option value="cycle_display_host">在集群主机间循环切屏</option>
            </optgroup>
            <optgroup label="审批与涂鸦（默认未绑定）">
              <option value="approve_pending_once">允许队首待审批（一次）</option>
              <option value="deny_pending_request">拒绝队首待审批</option>
              <option value="undo_last_annotation">撤销当前屏上一笔涂鸦</option>
            </optgroup>
            <optgroup label="键鼠转发（需开启键鼠模式）">
              <option value="hotkey">转发自定义快捷键</option>
              <option value="right_click">模拟鼠标右键</option>
              <option value="scroll">垂直滚轮滚动</option>
            </optgroup>
          </select>

          <HotkeyActionParams
            act={item.action}
            presets={presets}
            firstPreset={firstPreset}
            peers={peers}
            onUpdateAction={onUpdateAction}
          />
        </div>
      </td>
      <td style={{ textAlign: 'right' }}>
        <div class="row-actions">
          <button
            type="button"
            disabled={isTesting}
            style={{ padding: '4px 8px', fontSize: '12px' }}
            onClick={onTest}
          >
            {isTesting ? '触发中' : '测试'}
          </button>
          <button
            type="button"
            class="danger"
            style={{ padding: '4px 8px', fontSize: '12px' }}
            onClick={onRemove}
          >
            删除
          </button>
        </div>
      </td>
    </tr>
  );
}

function useHotkeyRecorder(
  recordingTarget: RecordingTarget,
  recordCancelKey: string,
  onBuiltinRecorded: (field: BuiltinHotkeyField, combo: string) => void,
  onGlobalRecorded: (idx: number, combo: string) => void,
  onCancel: () => void,
  onWarn: (msg: string) => void,
) {
  const latestRef = useRef({
    recordingTarget,
    recordCancelKey,
    onBuiltinRecorded,
    onGlobalRecorded,
    onCancel,
    onWarn,
  });
  latestRef.current = {
    recordingTarget,
    recordCancelKey,
    onBuiltinRecorded,
    onGlobalRecorded,
    onCancel,
    onWarn,
  };
  const isRecording = recordingTarget !== null;

  useLayoutEffect(() => {
    if (!isRecording) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const cur = latestRef.current;
      const target = cur.recordingTarget;
      if (!target) return;
      e.preventDefault();
      e.stopPropagation();

      const cancelNorm = canonicalizeHotkeyText(cur.recordCancelKey);
      const stopTip = cancelNorm ? `按 ${cancelNorm} 或点击「取消录入」停止录制` : '点击「取消录入」停止录制';
      const isEditingCancelKey = target.kind === 'builtin' && target.field === 'recordCancel';

      if (!isEditingCancelKey && cancelNorm) {
        const pressedAny = keyEventToCanonicalCombo(e, { allowSingleKey: true });
        if (pressedAny === cancelNorm) {
          cur.onCancel();
          return;
        }
      }

      if (target.kind === 'global') {
        const combo = keyEventToCanonicalCombo(e, { allowFnWithoutMod: true });
        if (!combo) {
          if (!MODIFIER_KEYS.has(e.key)) {
            cur.onWarn(`全局快捷键须包含修饰键（如 ctrl+alt+a）或使用 F1–F12；${stopTip}`);
          }
          return;
        }
        cur.onGlobalRecorded(target.idx, combo);
        return;
      }

      const opts: KeyComboOptions =
        target.field === 'exitAnnotation' || target.field === 'recordCancel'
          ? { allowSingleKey: true }
          : { allowFnWithoutMod: true };
      const combo = keyEventToCanonicalCombo(e, opts);
      if (!combo) {
        if (target.field === 'webControlToggle' && !MODIFIER_KEYS.has(e.key)) {
          cur.onWarn(`退出网页键鼠模式须包含修饰键（如 ctrl+esc）或使用 F1–F12；${stopTip}`);
        }
        return;
      }
      cur.onBuiltinRecorded(target.field, combo);
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [isRecording]);
}

export function HotkeysCard({ state, syncGen = 0, onRefresh }: HotkeysCardProps) {
  const showToast = useToast();
  const s = state.settings;
  const serverHotkeys = s.global_hotkeys || DEFAULT_HOTKEYS;
  const supported = !!(s.global_hotkeys_supported ?? state.annotations?.host_hotkeys_supported);
  const nativeOverlaySupported = Boolean(state.annotations?.native_overlay_supported ?? (state.host.os === 'macos'));
  const lastHk = s.last_hotkey || null;
  const presets = state.presets || [];
  const firstPreset = presets[0]?.name || '日常均衡';

  const serverBuiltin: BuiltinHotkeysDraft = {
    webControlToggle: s.web_control_toggle_hotkey ?? DEFAULT_WEB_CONTROL_HOTKEY,
    exitAnnotation: s.exit_annotation_hotkey || state.annotations?.exit_hotkey || DEFAULT_EXIT_ANNOTATION_HOTKEY,
    recordCancel: s.hotkey_record_cancel_key ?? DEFAULT_RECORD_CANCEL_HOTKEY,
  };
  const {
    draft: builtinDraft,
    dirty: builtinDirty,
    patchDraft: patchBuiltinDraft,
    markSaved: markBuiltinSaved,
  } = useServerDraft(serverBuiltin, syncGen);

  const [draft, setDraft] = useState<GlobalHotkeyEntry[]>(() => cloneHotkeys(serverHotkeys));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savingBuiltin, setSavingBuiltin] = useState(false);
  const [recordingTarget, setRecordingTarget] = useState<RecordingTarget>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  const serverSig = JSON.stringify(serverHotkeys);
  useEffect(() => {
    if (!dirty) {
      setDraft(cloneHotkeys(serverHotkeys));
    }
  }, [serverSig, syncGen, dirty]);

  const activeRecordCancelKey = canonicalizeHotkeyText(builtinDraft.recordCancel);

  useHotkeyRecorder(
    recordingTarget,
    activeRecordCancelKey,
    (field, combo) => {
      patchBuiltinDraft({ [field]: combo });
      setRecordingTarget(null);
    },
    (idx, combo) => {
      setDraft((prev) => prev.map((item, i) => (i === idx ? { ...item, keys: combo } : item)));
      setDirty(true);
      setRecordingTarget(null);
    },
    () => setRecordingTarget(null),
    (msg) => showToast(msg, 'warn'),
  );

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
    if (recordingTarget?.kind === 'global' && recordingTarget.idx === idx) {
      setRecordingTarget(null);
    }
    setDraft((prev) => prev.filter((_, i) => i !== idx));
    setDirty(true);
  };

  const resetDefaults = () => {
    setRecordingTarget(null);
    setDraft(cloneHotkeys(DEFAULT_HOTKEYS));
    setDirty(true);
  };

  const saveBuiltinHotkeys = async () => {
    if (savingBuiltin) return;
    setSavingBuiltin(true);
    try {
      const nextWeb = builtinDraft.webControlToggle.trim();
      const nextAnnot = builtinDraft.exitAnnotation.trim() || DEFAULT_EXIT_ANNOTATION_HOTKEY;
      const nextCancel = builtinDraft.recordCancel.trim().toLowerCase();
      const r = await apiPost('/api/admin/settings', {
        web_control_toggle_hotkey: nextWeb,
        exit_annotation_hotkey: nextAnnot,
        hotkey_record_cancel_key: nextCancel,
      });
      if (!r.ok) {
        showToast(r.data?.error || '保存内置快捷键失败', 'err');
        return;
      }
      markBuiltinSaved({
        webControlToggle: nextWeb,
        exitAnnotation: nextAnnot,
        recordCancel: nextCancel,
      });
      setRecordingTarget(null);
      showToast('已保存内置交互快捷键', 'ok');
      await onRefresh();
    } finally {
      setSavingBuiltin(false);
    }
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
      setRecordingTarget(null);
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
  const recordingBuiltinField = recordingTarget?.kind === 'builtin' ? recordingTarget.field : null;

  return (
    <CollapsibleCard
      id="hotkeysCard"
      title={
        <>
          <span>快捷键管理</span>
          {supported && (
            <span class={`badge ${enabledCount > 0 ? 'ok' : 'info'}`}>
              已启用 {enabledCount}/{draft.length}
            </span>
          )}
          <span class={`badge ${supported ? 'ok' : 'info'}`}>
            {supported ? '系统全局热键可用' : '仅内置交互快捷键'}
          </span>
          {((supported && dirty) || builtinDirty) && <span class="badge warn">未保存</span>}
        </>
      }
    >
      <BuiltinHotkeysSection
        draft={builtinDraft}
        dirty={builtinDirty}
        saving={savingBuiltin}
        nativeOverlaySupported={nativeOverlaySupported}
        recordingField={recordingBuiltinField}
        recordCancelKey={activeRecordCancelKey}
        onPatch={patchBuiltinDraft}
        onToggleRecord={(field) =>
          setRecordingTarget(
            recordingBuiltinField === field ? null : { kind: 'builtin', field },
          )
        }
        onSave={saveBuiltinHotkeys}
      />

      {!supported ? (
        <div id="globalHotkeysUnsupportedNote" style={{ color: 'var(--muted)', fontSize: '12px' }}>
          当前系统暂不支持电脑端全局快捷键注册，上方内置交互快捷键可正常使用。
        </div>
      ) : (
        <>
          <p style={{ color: 'var(--muted)', fontSize: '12px', marginTop: 0, marginBottom: '10px' }}>
            统一管理电脑端全局快捷键，支持一键触发屏幕涂鸦与 iPad 边缘手势的全部动作（涂鸦控制、投屏启停、预设切换、截屏、持续截屏、锁屏、暂停网页观看、键鼠模式开关等）。快捷键须包含修饰键（如 <code>ctrl+alt+a</code>、<code>cmd+shift+s</code>）或使用 <code>F1–F12</code>，点击「录制」可直接按键盘录入。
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
                    const isRec = recordingTarget?.kind === 'global' && recordingTarget.idx === idx;
                    return (
                      <GlobalHotkeyRow
                        key={item.id}
                        item={item}
                        idx={idx}
                        isRec={isRec}
                        recordCancelKey={activeRecordCancelKey}
                        isTesting={testingId === item.id}
                        presets={presets}
                        firstPreset={firstPreset}
                        peers={state.cluster?.peers || []}
                        onToggleRecord={() =>
                          setRecordingTarget(isRec ? null : { kind: 'global', idx })
                        }
                        onUpdateRow={(patch) => updateRow(idx, patch)}
                        onUpdateAction={(patch) => updateAction(idx, patch)}
                        onChangeKind={(kind) =>
                          updateRow(idx, { action: defaultActionForKind(kind, firstPreset) })
                        }
                        onTest={() => void testRow(item)}
                        onRemove={() => removeRow(idx)}
                      />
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
              <strong>{describeAction(lastHk.action)}</strong>
              {lastHk.blocked_reason ? (
                <span class="badge warn" style={{ marginLeft: '6px' }}>{lastHk.blocked_reason}</span>
              ) : lastHk.detail ? (
                <span class="badge ok" style={{ marginLeft: '6px' }}>{lastHk.detail}</span>
              ) : null}
            </div>
          )}
        </>
      )}
    </CollapsibleCard>
  );
}
