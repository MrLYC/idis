import { useEffect, useRef, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { ConfirmButton } from '../components/ConfirmButton';
import { useToast } from '../components/Toast';
import type { AdminState, LogEntry } from '../types';
import { buildCliCommand } from '../utils/cliBuilder.mjs';
import { copyText, formatLocalDateTime } from '../utils/format';

interface CliYamlLogsCardsProps {
  state: AdminState;
  configCardOpen: boolean;
  onConfigCardToggle: (open: boolean) => void;
  onRefresh: () => Promise<void>;
}

export function CliYamlLogsCards({
  state,
  configCardOpen,
  onConfigCardToggle,
  onRefresh,
}: CliYamlLogsCardsProps) {
  const showToast = useToast();
  const [includeToken, setIncludeToken] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [multiline, setMultiline] = useState(true);

  const [yamlText, setYamlText] = useState('');
  const [yamlLoaded, setYamlLoaded] = useState(false);
  const [yamlDirty, setYamlDirty] = useState(false);
  const [yamlMsg, setYamlMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });
  const fileInputRef = useRef<HTMLInputElement>(null);
  const logBoxRef = useRef<HTMLDivElement>(null);

  const cliCmd = buildCliCommand(state, { includeToken, showAll, multiline });

  const loadConfigYaml = async (notify: boolean, source: 'sync' | 'reload' = 'sync') => {
    const r = await api<{
      yaml?: string;
      content?: string;
      config_corrupt?: boolean;
      raw_disk_yaml?: string | null;
      parse_error?: string | null;
    }>('/api/admin/config');
    if (!r.ok) {
      const err = r.data?.error || '读取配置文件失败';
      setYamlMsg({ text: err, kind: 'err' });
      if (notify) showToast(err, 'err');
      return;
    }
    const text = (r.data?.config_corrupt && r.data?.raw_disk_yaml)
      ? r.data.raw_disk_yaml
      : (r.data?.yaml ?? r.data?.content ?? '');
    setYamlText(text);
    setYamlLoaded(true);
    setYamlDirty(false);
    if (r.data?.config_corrupt && r.data?.parse_error) {
      setYamlMsg({ text: `YAML 解析失败：${r.data.parse_error}`, kind: 'err' });
    } else if (notify) {
      const okTxt = source === 'reload' ? '已从磁盘重新加载配置文件' : '已同步当前生效配置';
      setYamlMsg({ text: okTxt, kind: 'ok' });
      showToast(source === 'reload' ? '已从磁盘重载配置' : '已同步当前生效配置', 'ok');
    }
  };

  const syncCurrentYaml = async () => {
    if (yamlDirty && typeof window.confirm === 'function') {
      if (!window.confirm('当前编辑器有未保存修改，确定放弃并同步当前生效配置吗？')) return;
    }
    await loadConfigYaml(true, 'sync');
  };

  useEffect(() => {
    if (configCardOpen && !yamlLoaded) {
      void loadConfigYaml(false);
    }
  }, [configCardOpen, yamlLoaded]);

  const saveConfigYaml = async () => {
    const r = await apiPost<{ yaml?: string }>('/api/admin/config', { yaml: yamlText });
    if (!r.ok) {
      const err = r.data?.error || '保存配置文件失败';
      setYamlMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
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
    if (yamlDirty && typeof window.confirm === 'function') {
      if (!window.confirm('当前编辑器有未保存修改，确定放弃并从磁盘重载吗？')) return;
    }
    const r = await apiPost('/api/admin/config/reload', {});
    if (!r.ok) {
      const err = r.data?.error || '从磁盘重载失败';
      setYamlMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    await loadConfigYaml(true, 'reload');
    await onRefresh();
  };

  const resetConfig = async (keepTrusted = true) => {
    const r = await apiPost('/api/admin/config/reset', { keep_trusted: keepTrusted });
    if (!r.ok) {
      const err = r.data?.error || '重置偏好失败';
      setYamlMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    await loadConfigYaml(false);
    setYamlMsg({ text: keepTrusted ? '已重置为默认配置（已保留受信设备）' : '已重置全部配置并清空受信设备', kind: 'ok' });
    showToast(keepTrusted ? '已重置配置文件' : '已重置全部配置', 'ok');
    await onRefresh();
  };

  const downloadYaml = () => {
    if (!yamlText.trim()) {
      showToast('配置内容为空，请先同步或加载配置', 'warn');
      return;
    }
    const blob = new Blob([yamlText], { type: 'text/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'idis.yaml';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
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

  const logs = state.logs || [];
  useEffect(() => {
    const el = logBoxRef.current;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
    if (nearBottom) {
      el.scrollTop = el.scrollHeight;
    }
  }, [logs.length]);
  const formatLogLine = (entry: LogEntry | string): string => {
    if (typeof entry === 'string') return entry;
    const ts = entry.time || (entry.ts ? formatLocalDateTime(entry.ts) : '');
    return `[${ts}] ${entry.level || 'INFO'} ${entry.target || ''}: ${entry.message || ''}`;
  };

  return (
    <>
      <details class="card">
        <summary>
          <span class="summary-title">当前动态配置启动命令</span>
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
        </summary>
        <pre class="log-box" id="cliCmdBox" style={{ margin: 0 }}>{cliCmd}</pre>
        <div id="cliCmdHint" style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '6px' }}>
          根据当前页面已生效的动态配置实时生成（已省略默认值，可勾选「展开默认值」查看完整参数）。
          {state.cli_config?.has_explicit_admin_token && ' 注：当前使用了自定义 --web-admin-token，出于安全未自动输出明文。'}
        </div>
      </details>

      <details
        class="card"
        id="configCard"
        open={configCardOpen}
        onToggle={(e) => {
          const isOpen = (e.currentTarget as HTMLDetailsElement).open;
          onConfigCardToggle(isOpen);
          if (isOpen && !yamlLoaded) void loadConfigYaml(false);
        }}
      >
        <summary>
          <span class="summary-title">
            配置文件{' '}
            {yamlDirty && <span class="badge warn">未保存</span>}
          </span>
          <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
            {state.host.config_path || '~/.config/idis.yaml'}
          </span>
        </summary>
        <div class="row" style={{ justifyContent: 'space-between', marginBottom: '8px' }}>
          <span class="row">
            <button type="button" class={`primary${yamlDirty ? ' pulse' : ''}`} onClick={() => void saveConfigYaml()}>
              保存并应用
            </button>
            <button type="button" onClick={() => void syncCurrentYaml()}>同步当前配置</button>
            <button type="button" onClick={() => void reloadFromDisk()}>从磁盘重载</button>
            <button type="button" onClick={downloadYaml}>导出 YAML</button>
            <button type="button" onClick={() => fileInputRef.current?.click()}>导入 YAML</button>
            <ConfirmButton
              label="重置偏好"
              confirmLabel="确认重置偏好？"
              className="warn"
              onConfirm={() => resetConfig(true)}
            />
            {state.host.config_corrupt && (
              <ConfirmButton
                label="强制重建默认配置"
                confirmLabel="确认覆盖损坏文件？"
                className="danger"
                onConfirm={() => resetConfig(false)}
              />
            )}
            <input
              ref={fileInputRef}
              id="configImportInput"
              type="file"
              accept=".yaml,.yml,text/yaml,text/plain"
              class="hidden"
              onChange={(e) => void handleImportFile(e)}
            />
          </span>
        </div>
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
          onKeyDown={(e) => {
            if (e.key === 'Tab') {
              e.preventDefault();
              const ta = e.currentTarget as HTMLTextAreaElement;
              const start = ta.selectionStart ?? 0;
              const end = ta.selectionEnd ?? 0;
              const next = `${yamlText.slice(0, start)}  ${yamlText.slice(end)}`;
              setYamlText(next);
              setYamlDirty(true);
              requestAnimationFrame(() => {
                ta.selectionStart = start + 2;
                ta.selectionEnd = start + 2;
              });
            }
          }}
        />
        {yamlMsg.text && <div id="configYamlMsg" class={`msg ${yamlMsg.kind}`}>{yamlMsg.text}</div>}
      </details>

      <details class="card">
        <summary>
          <span class="summary-title">
            近期日志 <span id="logCountBadge" class="badge info">{logs.length}</span>
          </span>
          <span style={{ color: 'var(--muted)', fontSize: '12px', fontWeight: 400 }}>
            点击展开查看实时运行日志
          </span>
        </summary>
        <div class="log-box" id="logBox" ref={logBoxRef}>
          {logs.length === 0 ? '暂无日志' : logs.map(formatLogLine).join('\n')}
        </div>
      </details>
    </>
  );
}
