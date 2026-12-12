import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type { AdminState, LogEntry } from '../types';
import { copyText, formatLocalDateTime } from '../utils/format';

interface LogsCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

type LogLevelFilter = 'ALL' | 'ERROR' | 'WARN' | 'INFO' | 'DEBUG';

interface NormalizedLog {
  idx: number;
  level: 'ERROR' | 'WARN' | 'INFO' | 'DEBUG';
  text: string;
}

function normalizeLog(entry: LogEntry | string, idx: number): NormalizedLog {
  if (typeof entry === 'string') {
    const upper = entry.toUpperCase();
    const level: NormalizedLog['level'] = upper.includes(' ERROR ')
      ? 'ERROR'
      : upper.includes(' WARN ')
        ? 'WARN'
        : upper.includes(' DEBUG ') || upper.includes(' TRACE ')
          ? 'DEBUG'
          : 'INFO';
    return { idx, level, text: entry };
  }
  const ts = entry.time || (entry.ts ? formatLocalDateTime(entry.ts) : '');
  const rawLevel = String(entry.level || 'INFO').toUpperCase();
  const level: NormalizedLog['level'] = rawLevel.startsWith('ERR')
    ? 'ERROR'
    : rawLevel.startsWith('WARN')
      ? 'WARN'
      : rawLevel.startsWith('DEB') || rawLevel.startsWith('TRA')
        ? 'DEBUG'
        : 'INFO';
  return {
    idx,
    level,
    text: `[${ts}] ${rawLevel} ${entry.target || ''}: ${entry.message || ''}`,
  };
}

export function LogsCard({ state, onRefresh }: LogsCardProps) {
  const showToast = useToast();
  const [levelFilter, setLevelFilter] = useState<LogLevelFilter>('ALL');
  const [keyword, setKeyword] = useState('');
  const [autoScroll, setAutoScroll] = useState(true);
  const [togglingDebug, setTogglingDebug] = useState(false);
  const logBoxRef = useRef<HTMLDivElement>(null);

  const rawLogs = state.logs || [];
  const normalized = useMemo(
    () => rawLogs.map((entry, idx) => normalizeLog(entry, idx)),
    [rawLogs],
  );

  const levelCounts = useMemo(() => {
    const counts = { ERROR: 0, WARN: 0, INFO: 0, DEBUG: 0 };
    for (const item of normalized) {
      counts[item.level] += 1;
    }
    return counts;
  }, [normalized]);

  const filtered = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return normalized.filter((item) => {
      if (levelFilter !== 'ALL' && item.level !== levelFilter) return false;
      if (q && !item.text.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [normalized, levelFilter, keyword]);

  useEffect(() => {
    if (!autoScroll) return;
    const el = logBoxRef.current;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
    if (nearBottom) {
      el.scrollTop = el.scrollHeight;
    }
  }, [filtered.length, autoScroll]);

  const levelOptions = useMemo(() => ([
    { value: 'ALL', label: `全部 (${normalized.length})` },
    { value: 'ERROR', label: `ERROR${levelCounts.ERROR ? ` (${levelCounts.ERROR})` : ''}` },
    { value: 'WARN', label: `WARN${levelCounts.WARN ? ` (${levelCounts.WARN})` : ''}` },
    { value: 'INFO', label: `INFO${levelCounts.INFO ? ` (${levelCounts.INFO})` : ''}` },
    { value: 'DEBUG', label: `DEBUG${levelCounts.DEBUG ? ` (${levelCounts.DEBUG})` : ''}` },
  ]), [normalized.length, levelCounts]);

  const debugOn = !!(state.host.debug_logging_enabled ?? state.host.debug_enabled);

  const toggleDebug = async () => {
    if (togglingDebug) return;
    setTogglingDebug(true);
    try {
      const next = !debugOn;
      const r = await apiPost('/api/admin/debug', { enabled: next });
      if (!r.ok) {
        showToast(r.data?.error || '切换调试日志失败', 'err');
        return;
      }
      showToast(next ? '已开启运行时 DEBUG 调试日志' : '已关闭运行时 DEBUG 调试日志', 'ok');
      await onRefresh();
    } finally {
      setTogglingDebug(false);
    }
  };

  return (
    <CollapsibleCard
      id="logsCard"
      title={
        <>
          <span>日志记录</span>
          <span id="logCountBadge" class="badge info">
            {filtered.length === normalized.length
              ? `${normalized.length}`
              : `${filtered.length} / ${normalized.length}`}
          </span>
        </>
      }
      actions={
        <>
          <button
            type="button"
            id="btnToggleDebug"
            class={`switch-btn ${debugOn ? 'warn' : ''}`}
            disabled={togglingDebug}
            onClick={() => void toggleDebug()}
          >
            <span class="switch-dot" />
            调试日志：{debugOn ? '开' : '关'}
          </button>
          <label
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
              color: 'var(--muted)',
              fontSize: '12px',
              fontWeight: 400,
              cursor: 'pointer',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <input
              type="checkbox"
              id="logAutoScrollToggle"
              checked={autoScroll}
              onChange={(e) => setAutoScroll((e.currentTarget as HTMLInputElement).checked)}
            />
            自动滚动
          </label>
          <button
            type="button"
            id="btnCopyLogs"
            style={{ padding: '4px 10px', fontSize: '12px' }}
            onClick={() => {
              if (filtered.length === 0) {
                showToast('当前没有可复制的日志', 'warn');
                return;
              }
              copyText(
                filtered.map((x) => x.text).join('\n'),
                () => showToast(`已复制 ${filtered.length} 条日志到剪贴板`, 'ok'),
              );
            }}
          >
            复制日志
          </button>
        </>
      }
    >

      <div class="row" style={{ justifyContent: 'space-between', marginBottom: '10px', gap: '8px' }}>
        <SkuChips
          id="logLevelChips"
          options={levelOptions}
          selected={levelFilter}
          onSelect={(v) => setLevelFilter(v as LogLevelFilter)}
        />
        <span class="row" style={{ gap: '6px', flex: '1 1 200px', justifyContent: 'flex-end' }}>
          <input
            id="logSearchInput"
            type="text"
            value={keyword}
            placeholder="按模块或关键字过滤日志…"
            style={{ flex: '1 1 180px', maxWidth: '300px', padding: '5px 9px', fontSize: '12px' }}
            onInput={(e) => setKeyword((e.currentTarget as HTMLInputElement).value)}
          />
          {keyword && (
            <button
              type="button"
              style={{ padding: '5px 8px', fontSize: '12px' }}
              onClick={() => setKeyword('')}
            >
              清空
            </button>
          )}
        </span>
      </div>

      <div class="log-box log-box-tall" id="logBox" ref={logBoxRef}>
        {filtered.length === 0 ? (
          <span style={{ color: 'var(--muted)' }}>
            {normalized.length === 0 ? '暂无日志' : '无匹配当前筛选条件的日志'}
          </span>
        ) : (
          filtered.map((item) => (
            <div key={item.idx} class={`log-line log-lvl-${item.level.toLowerCase()}`}>
              {item.text}
            </div>
          ))
        )}
      </div>
    </CollapsibleCard>
  );
}
