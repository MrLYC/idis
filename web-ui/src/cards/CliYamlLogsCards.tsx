import type { RefObject } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { ConfirmButton } from '../components/ConfirmButton';
import { useToast } from '../components/Toast';
import type { AdminState } from '../types';
import { buildCliCommand } from '../utils/cliBuilder.mjs';
import { copyText } from '../utils/format';

interface CliYamlLogsCardsProps {
  state: AdminState;
  active?: boolean;
  configCardOpen: boolean;
  onConfigCardToggle: (open: boolean) => void;
  onRefresh: () => Promise<void>;
}

interface ConfigApiPayload {
  yaml?: string;
  content?: string;
  config_corrupt?: boolean;
  raw_disk_yaml?: string | null;
  parse_error?: string | null;
}

type YamlMsg = { text: string; kind: '' | 'ok' | 'err' };

type LoadYamlApiResult =
  | { ok: false; err: string }
  | { ok: true; text: string; msg: YamlMsg | null; toast: string | null };

async function loadConfigYamlFromApi(
  notify: boolean,
  source: 'sync' | 'reload',
): Promise<LoadYamlApiResult> {
  const r = await api<ConfigApiPayload>('/api/admin/config');
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '读取配置文件失败' };
  }
  const text = extractLoadedYaml(r.data);
  if (r.data?.config_corrupt && r.data?.parse_error) {
    return { ok: true, text, msg: { text: `YAML 解析失败：${r.data.parse_error}`, kind: 'err' }, toast: null };
  }
  if (notify) {
    const okTxt = source === 'reload' ? '已从磁盘重新加载配置文件' : '已同步当前生效配置';
    const toast = source === 'reload' ? '已从磁盘重载配置' : '已同步当前生效配置';
    return { ok: true, text, msg: { text: okTxt, kind: 'ok' }, toast };
  }
  return { ok: true, text, msg: null, toast: null };
}

function confirmDiscardYamlChanges(yamlDirty: boolean, promptText: string): boolean {
  if (yamlDirty && typeof window.confirm === 'function') {
    return window.confirm(promptText);
  }
  return true;
}

function extractLoadedYaml(data: ConfigApiPayload | undefined): string {
  if (data?.config_corrupt && data.raw_disk_yaml) {
    return data.raw_disk_yaml;
  }
  return data?.yaml ?? data?.content ?? '';
}

function triggerYamlFileDownload(yamlText: string): void {
  const blob = new Blob([yamlText], { type: 'text/yaml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'idis.yaml';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function handleYamlEditorKeyDown(
  e: KeyboardEvent,
  yamlText: string,
  onUpdate: (next: string) => void,
): void {
  if (e.key !== 'Tab') return;
  e.preventDefault();
  const ta = e.currentTarget as HTMLTextAreaElement;
  const start = ta.selectionStart ?? 0;
  const end = ta.selectionEnd ?? 0;
  const next = `${yamlText.slice(0, start)}  ${yamlText.slice(end)}`;
  onUpdate(next);
  requestAnimationFrame(() => {
    ta.selectionStart = start + 2;
    ta.selectionEnd = start + 2;
  });
}

function CliCommandCard({ state }: { state: AdminState }) {
  const showToast = useToast();
  const [includeToken, setIncludeToken] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [multiline, setMultiline] = useState(true);
  const cliCmd = buildCliCommand(state, { includeToken, showAll, multiline });

  return (
    <CollapsibleCard
      title="当前动态配置启动命令"
      actions={
        <span class="row" style={{ gap: '8px', fontSize: '12px', fontWeight: 400 }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', color: 'var(--muted)' }} onClick={(e) => e.stopPropagation()}>
            <input type="checkbox" checked={includeToken} onChange={(e) => setIncludeToken((e.currentTarget as HTMLInputElement).checked)} />
            包含观看口令
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', color: 'var(--muted)' }} onClick={(e) => e.stopPropagation()}>
            <input type="checkbox" checked={showAll} onChange={(e) => setShowAll((e.currentTarget as HTMLInputElement).checked)} />
            展开默认值
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', color: 'var(--muted)' }} onClick={(e) => e.stopPropagation()}>
            <input type="checkbox" checked={multiline} onChange={(e) => setMultiline((e.currentTarget as HTMLInputElement).checked)} />
            多行格式
          </label>
          <button
            type="button"
            class="primary"
            style={{ padding: '4px 10px', fontSize: '12px' }}
            onClick={(e) => {
              e.stopPropagation();
              copyText(cliCmd, () => showToast('已复制启动命令到剪贴板', 'ok'));
            }}
          >
            复制启动命令
          </button>
        </span>
      }
    >
      <pre class="log-box" id="cliCmdBox" style={{ margin: 0 }}>{cliCmd}</pre>
      <div id="cliCmdHint" style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '6px' }}>
        根据当前页面已生效的动态配置实时生成（已省略默认值，可勾选「展开默认值」查看完整参数）。
        {state.cli_config?.has_explicit_admin_token && ' 注：当前使用了自定义 --web-admin-token，出于安全未自动输出明文。'}
      </div>
    </CollapsibleCard>
  );
}

function ConfigYamlToolbar({
  yamlDirty,
  configCorrupt,
  fileInputRef,
  onSave,
  onSync,
  onReload,
  onDownload,
  onReset,
  onImportFile,
}: {
  yamlDirty: boolean;
  configCorrupt: boolean;
  fileInputRef: RefObject<HTMLInputElement>;
  onSave: () => Promise<void>;
  onSync: () => Promise<void>;
  onReload: () => Promise<void>;
  onDownload: () => void;
  onReset: (keepTrusted: boolean) => Promise<void>;
  onImportFile: (e: Event) => Promise<void>;
}) {
  return (
    <div class="row" style={{ justifyContent: 'space-between', marginBottom: '8px' }}>
      <span class="row">
        <button type="button" class={`primary${yamlDirty ? ' pulse' : ''}`} onClick={() => void onSave()}>
          保存并应用
        </button>
        <button type="button" onClick={() => void onSync()}>同步当前配置</button>
        <button type="button" onClick={() => void onReload()}>从磁盘重载</button>
        <button type="button" onClick={onDownload}>导出 YAML</button>
        <button type="button" onClick={() => fileInputRef.current?.click()}>导入 YAML</button>
        <ConfirmButton
          label="重置偏好"
          confirmLabel="确认重置偏好？"
          className="warn"
          onConfirm={() => onReset(true)}
        />
        {configCorrupt && (
          <ConfirmButton
            label="强制重建默认配置"
            confirmLabel="确认覆盖损坏文件？"
            className="danger"
            onConfirm={() => onReset(false)}
          />
        )}
        <input
          ref={fileInputRef}
          id="configImportInput"
          type="file"
          accept=".yaml,.yml,text/yaml,text/plain"
          class="hidden"
          onChange={(e) => void onImportFile(e)}
        />
      </span>
    </div>
  );
}

type ResetYamlResult =
  | { ok: false; err: string }
  | { ok: true; msgText: string; toastText: string };

async function resetConfigYamlRequest(keepTrusted: boolean): Promise<ResetYamlResult> {
  const r = await apiPost('/api/admin/config/reset', { keep_trusted: keepTrusted });
  if (!r.ok) {
    return { ok: false, err: r.data?.error || '重置偏好失败' };
  }
  return {
    ok: true,
    msgText: keepTrusted ? '已重置为默认配置（已保留受信设备）' : '已重置全部配置并清空受信设备',
    toastText: keepTrusted ? '已重置配置文件' : '已重置全部配置',
  };
}

function ConfigYamlCard({
  state,
  active,
  configCardOpen,
  onConfigCardToggle,
  onRefresh,
}: {
  state: AdminState;
  active: boolean;
  configCardOpen: boolean;
  onConfigCardToggle: (open: boolean) => void;
  onRefresh: () => Promise<void>;
}) {
  const showToast = useToast();
  const [yamlText, setYamlText] = useState('');
  const [yamlLoaded, setYamlLoaded] = useState(false);
  const [yamlDirty, setYamlDirty] = useState(false);
  const [yamlMsg, setYamlMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });
  const fileInputRef = useRef<HTMLInputElement>(null);

  const reportError = (err: string, notify = true) => {
    setYamlMsg({ text: err, kind: 'err' });
    if (notify) showToast(err, 'err');
  };

  const loadConfigYaml = async (notify: boolean, source: 'sync' | 'reload' = 'sync') => {
    const res = await loadConfigYamlFromApi(notify, source);
    if (!res.ok) {
      reportError(res.err, notify);
      return;
    }
    setYamlText(res.text);
    setYamlLoaded(true);
    setYamlDirty(false);
    if (res.msg) setYamlMsg(res.msg);
    if (res.toast) showToast(res.toast, 'ok');
  };

  const syncCurrentYaml = async () => {
    if (!confirmDiscardYamlChanges(yamlDirty, '当前编辑器有未保存修改，确定放弃并同步当前生效配置吗？')) return;
    await loadConfigYaml(true, 'sync');
  };

  useEffect(() => {
    if (active && configCardOpen && !yamlLoaded) {
      void loadConfigYaml(false);
    }
  }, [active, configCardOpen, yamlLoaded]);

  const saveConfigYaml = async () => {
    const r = await apiPost<{ yaml?: string }>('/api/admin/config', { yaml: yamlText });
    if (!r.ok) {
      reportError(r.data?.error || '保存配置文件失败');
      return;
    }
    if (typeof r.data?.yaml === 'string') {
      setYamlText(r.data.yaml);
    }
    setYamlDirty(false);
    setYamlMsg({ text: '配置文件已保存并生效', kind: 'ok' });
    showToast('配置文件已保存并生效', 'ok');
    await onRefresh();
  };

  const reloadFromDisk = async () => {
    if (!confirmDiscardYamlChanges(yamlDirty, '当前编辑器有未保存修改，确定放弃并从磁盘重载吗？')) return;
    const r = await apiPost('/api/admin/config/reload', {});
    if (!r.ok) {
      reportError(r.data?.error || '从磁盘重载失败');
      return;
    }
    await loadConfigYaml(true, 'reload');
    await onRefresh();
  };

  const resetConfig = async (keepTrusted = true) => {
    const res = await resetConfigYamlRequest(keepTrusted);
    if (!res.ok) {
      reportError(res.err);
      return;
    }
    await loadConfigYaml(false);
    setYamlMsg({ text: res.msgText, kind: 'ok' });
    showToast(res.toastText, 'ok');
    await onRefresh();
  };

  const downloadYaml = () => {
    if (!yamlText.trim()) {
      showToast('配置内容为空，请先同步或加载配置', 'warn');
      return;
    }
    triggerYamlFileDownload(yamlText);
  };

  const handleImportFile = async (e: Event) => {
    const file = (e.currentTarget as HTMLInputElement).files?.[0];
    if (!file) return;
    const text = await file.text();
    setYamlText(text);
    setYamlDirty(true);
    setYamlMsg({ text: `已导入 ${file.name}，点击「保存并应用」生效`, kind: 'ok' });
    (e.currentTarget as HTMLInputElement).value = '';
  };

  return (
    <CollapsibleCard
      id="configCard"
      open={configCardOpen}
      onToggle={(isOpen) => {
        onConfigCardToggle(isOpen);
        if (isOpen && !yamlLoaded) void loadConfigYaml(false);
      }}
      title={
        <>
          <span>配置文件</span>
          {yamlDirty && <span class="badge warn">未保存</span>}
        </>
      }
      actions={
        <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
          {state.host.config_path || '~/.config/idis.yaml'}
        </span>
      }
    >
      <ConfigYamlToolbar
        yamlDirty={yamlDirty}
        configCorrupt={!!state.host.config_corrupt}
        fileInputRef={fileInputRef}
        onSave={saveConfigYaml}
        onSync={syncCurrentYaml}
        onReload={reloadFromDisk}
        onDownload={downloadYaml}
        onReset={resetConfig}
        onImportFile={handleImportFile}
      />
      <textarea
        id="configYamlEditor"
        spellcheck={false}
        style={{
          width: '100%',
          minHeight: '280px',
          background: '#010409',
          color: 'var(--text)',
          border: '1px solid var(--border)',
          borderRadius: '6px',
          padding: '10px',
          fontFamily: 'ui-monospace,SFMono-Regular,Menlo,monospace',
          fontSize: '12px',
          lineHeight: 1.5,
          resize: 'vertical',
        }}
        placeholder="展开后自动加载 ~/.config/idis.yaml"
        value={yamlText}
        onInput={(e) => {
          setYamlText((e.currentTarget as HTMLTextAreaElement).value);
          setYamlDirty(true);
        }}
        onKeyDown={(e) =>
          handleYamlEditorKeyDown(e, yamlText, (next) => {
            setYamlText(next);
            setYamlDirty(true);
          })
        }
      />
      {yamlMsg.text && <div id="configYamlMsg" class={`msg ${yamlMsg.kind}`}>{yamlMsg.text}</div>}
    </CollapsibleCard>
  );
}

export function CliYamlLogsCards({
  state,
  active = true,
  configCardOpen,
  onConfigCardToggle,
  onRefresh,
}: CliYamlLogsCardsProps) {
  return (
    <>
      <CliCommandCard state={state} />
      <ConfigYamlCard
        state={state}
        active={active}
        configCardOpen={configCardOpen}
        onConfigCardToggle={onConfigCardToggle}
        onRefresh={onRefresh}
      />
    </>
  );
}
