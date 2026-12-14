import { useCallback, useEffect, useMemo, useState } from 'preact/hooks';
import { api, apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import type {
  AdminState,
  DiagnosticNodeResult,
  DiagnosticReport,
  DiagnosticSymptom,
  TuningRecommendation,
} from '../types';
import { copyText } from '../utils/format';
import { getClientDiagnosticEvents } from '../utils/clientDiagnostics';

interface DiagnosticsCardProps {
  state?: AdminState;
  /** Monotonic trigger bumped when user clicks top-bar "🩺 异常自检" to auto-run analysis. */
  autoRunTrigger?: number;
  onSettingsApplied?: () => Promise<void>;
}

interface AppliedTuningRecord {
  title: string;
  category: string;
  appliedAt: number;
  undoPatch: Record<string, unknown>;
  beforeStatus: string;
  beforeMaxRtt: number | null;
  beforeDropped: number;
  beforeMinFps: number | null;
}

function summarizeLiveTelemetry(state?: AdminState) {
  const sessions = state?.sessions || [];
  let maxRtt: number | null = null;
  let totalDropped = 0;
  let minFps: number | null = null;
  for (const s of sessions) {
    if (!s.authorized) continue;
    totalDropped += s.dropped_frames || 0;
    const rtt = s.abr?.rtt_ms ?? null;
    if (rtt !== null && (maxRtt === null || rtt > maxRtt)) maxRtt = rtt;
    const fps = s.actual_fps ?? 0;
    if (fps > 0 && (minFps === null || fps < minFps)) minFps = fps;
  }
  return { maxRtt, totalDropped, minFps };
}

function captureUndoPatch(patch: Record<string, unknown>, state?: AdminState): Record<string, unknown> {
  const undo: Record<string, unknown> = {};
  if (!state) return undo;
  const settingsMap = state.settings as unknown as Record<string, unknown>;
  const videoMap = state.video as unknown as Record<string, unknown>;
  for (const key of Object.keys(patch)) {
    if (key in settingsMap && settingsMap[key] !== undefined) {
      undo[key] = settingsMap[key];
    } else if (key in videoMap && videoMap[key] !== undefined) {
      undo[key] = videoMap[key];
    }
  }
  return undo;
}

const SYMPTOM_OPTIONS: { value: DiagnosticSymptom; label: string }[] = [
  { value: 'auto', label: '一键全面自检' },
  { value: 'black_screen', label: '黑屏 / 无画面' },
  { value: 'lag_stutter', label: '卡顿 / 掉帧' },
  { value: 'cannot_connect', label: '连不上 / 扫码失败' },
  { value: 'input_failed', label: '无法控屏 / 手势无效' },
  { value: 'window_or_vd', label: '单窗口 / 虚拟屏' },
];

const LAYER_TITLES = ['基础 · 权限与策略', '屏幕 · 采集与虚拟屏', '通道 · 分发与控制'];
const NODE_W = 196;
const NODE_H = 44;
const COL_X = [24, 326, 628];
const SVG_W = 848;

function nodeColors(n: DiagnosticNodeResult) {
  if (n.status === 'error') {
    return { fill: 'rgba(248, 81, 73, 0.16)', stroke: '#f85149', dot: '#f85149', text: '#ffdcd7' };
  }
  if (n.status === 'warn') {
    return { fill: 'rgba(210, 153, 34, 0.16)', stroke: '#d29922', dot: '#d29922', text: '#f8e3a1' };
  }
  if (n.status === 'info') {
    return { fill: 'rgba(47, 129, 247, 0.12)', stroke: '#2f81f7', dot: '#79c0ff', text: '#c9d1d9' };
  }
  return { fill: '#161b22', stroke: '#30363d', dot: '#3fb950', text: '#c9d1d9' };
}

function roleBadge(role: DiagnosticNodeResult['role']) {
  if (role === 'root_cause') return { cls: 'badge err', text: '根因嫌疑' };
  if (role === 'downstream') return { cls: 'badge warn', text: '连带受影响' };
  if (role === 'historical') return { cls: 'badge info', text: '常规/历史提示' };
  return { cls: 'badge ok', text: '正常' };
}

type ShowToast = ReturnType<typeof useToast>;
type GraphNodePos = { x: number; y: number; cx: number; cy: number };
type GraphLayout = { pos: Record<string, GraphNodePos>; svgH: number };

function isDiagNodeApplicable(n: DiagnosticNodeResult, state?: AdminState): boolean {
  if (n.status !== 'ok' || (n.evidence && n.evidence.length > 0)) return true;
  const os = (state?.host?.os || '').toLowerCase();
  if (!os) return true;
  if (n.id === 'capture_macos' && os !== 'macos') return false;
  if (n.id === 'capture_ffmpeg' && os === 'macos') return false;
  if (
    n.id === 'virtual_display' &&
    state?.host?.supports_virtual_display === false &&
    state?.host?.capabilities?.virtual_display === false
  ) {
    return false;
  }
  return true;
}

function computeGraphLayout(
  report: DiagnosticReport | null,
  visibleNodes: DiagnosticNodeResult[],
): GraphLayout | null {
  if (!report) return null;
  const cols: DiagnosticNodeResult[][] = [[], [], []];
  for (const n of visibleNodes) {
    const colIdx = Math.max(0, Math.min(2, n.layer));
    cols[colIdx].push(n);
  }
  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const topPad = 34;
  const rowGap = 14;
  const svgH = topPad + maxRows * NODE_H + (maxRows - 1) * rowGap + 18;
  const pos: Record<string, GraphNodePos> = {};
  cols.forEach((col, cIdx) => {
    const colTotalH = col.length * NODE_H + Math.max(0, col.length - 1) * rowGap;
    const startY = topPad + Math.max(0, Math.round((svgH - topPad - 18 - colTotalH) / 2));
    col.forEach((n, rIdx) => {
      const x = COL_X[cIdx];
      const y = startY + rIdx * (NODE_H + rowGap);
      pos[n.id] = { x, y, cx: x + NODE_W / 2, cy: y + NODE_H / 2 };
    });
  });
  return { pos, svgH };
}

function computeDisplayScopes(
  report: DiagnosticReport | null,
  selectedNodeId: string,
  nodeMap: Map<string, DiagnosticNodeResult>,
): DiagnosticNodeResult[] {
  if (!report) return [];
  const abnormal = report.nodes
    .filter((n) => n.status === 'error' || n.status === 'warn' || n.status === 'info')
    .sort((a, b) => {
      const rank = (r: string) => (r === 'root_cause' ? 3 : r === 'downstream' ? 2 : 1);
      return rank(b.role) - rank(a.role) || b.score - a.score;
    });
  if (selectedNodeId) {
    const sel = nodeMap.get(selectedNodeId);
    if (sel) {
      return [sel, ...abnormal.filter((n) => n.id !== sel.id)];
    }
  }
  return abnormal;
}

function getOverallBadge(report: DiagnosticReport | null) {
  if (!report) return null;
  if (report.overall_status === 'error') return { cls: 'badge err', text: '发现异常' };
  if (report.overall_status === 'warn') return { cls: 'badge warn', text: '存在警告' };
  return { cls: 'badge ok', text: '运行正常' };
}

function computeTuningDeltaParts(
  lastApplied: AppliedTuningRecord,
  report: DiagnosticReport,
  state?: AdminState,
): string[] {
  const liveNow = summarizeLiveTelemetry(state);
  const deltaParts: string[] = [];
  if (lastApplied.beforeMaxRtt !== null && liveNow.maxRtt !== null) {
    deltaParts.push(`RTT ${lastApplied.beforeMaxRtt}ms → ${liveNow.maxRtt}ms`);
  }
  if (lastApplied.beforeMinFps !== null && liveNow.minFps !== null) {
    deltaParts.push(`实测帧率 ${lastApplied.beforeMinFps.toFixed(1)} → ${liveNow.minFps.toFixed(1)} fps`);
  }
  const statusLabels: Record<string, string> = {
    ok: '运行正常',
    info: '常规提示',
    warn: '存在风险',
    error: '发现异常',
  };
  if (lastApplied.beforeStatus !== report.overall_status) {
    deltaParts.push(
      `自检状态 ${statusLabels[lastApplied.beforeStatus] || lastApplied.beforeStatus} → ${statusLabels[report.overall_status] || report.overall_status}`,
    );
  }
  return deltaParts;
}

async function triggerDebugBundleDownload(showToast: ShowToast) {
  const r = await api('/api/admin/debug/bundle');
  if (!r.ok) {
    showToast(r.data?.error || '导出诊断包失败', 'err');
    return;
  }
  const blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `idis-debug-bundle-${Math.floor(Date.now() / 1000)}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  showToast('已导出原始诊断包 JSON', 'ok');
}

async function applyTuningRecommendation(
  rec: TuningRecommendation,
  state: AdminState | undefined,
  report: DiagnosticReport | null,
  symptom: DiagnosticSymptom,
  setApplyingCat: (c: string | null) => void,
  setLastApplied: (r: AppliedTuningRecord | null) => void,
  showToast: ShowToast,
  onSettingsApplied: (() => Promise<void>) | undefined,
  runAnalysis: (s: DiagnosticSymptom) => Promise<void>,
) {
  if (!rec.settings_patch || Object.keys(rec.settings_patch).length === 0) return;
  const undoPatch = captureUndoPatch(rec.settings_patch, state);
  const liveBefore = summarizeLiveTelemetry(state);
  const beforeStatus = report?.overall_status || 'warn';
  setApplyingCat(rec.category);
  try {
    const r = await apiPost('/api/admin/settings', {
      ...rec.settings_patch,
      tuning_action: 'apply',
      tuning_category: rec.category,
    });
    if (!r.ok) {
      showToast(r.data.error || '应用建议配置失败', 'err');
      return;
    }
    setLastApplied({
      title: rec.title,
      category: rec.category,
      appliedAt: Date.now(),
      undoPatch,
      beforeStatus,
      beforeMaxRtt: liveBefore.maxRtt,
      beforeDropped: liveBefore.totalDropped,
      beforeMinFps: liveBefore.minFps,
    });
    showToast(`已应用「${rec.title}」并热生效，不满意可随时撤销`, 'ok');
    if (onSettingsApplied) {
      await onSettingsApplied();
    }
    await runAnalysis(symptom);
  } finally {
    setApplyingCat(null);
  }
}

async function undoLastTuning(
  lastApplied: AppliedTuningRecord | null,
  symptom: DiagnosticSymptom,
  setUndoing: (v: boolean) => void,
  setLastApplied: (r: AppliedTuningRecord | null) => void,
  showToast: ShowToast,
  onSettingsApplied: (() => Promise<void>) | undefined,
  runAnalysis: (s: DiagnosticSymptom) => Promise<void>,
) {
  if (!lastApplied || Object.keys(lastApplied.undoPatch).length === 0) return;
  setUndoing(true);
  try {
    const r = await apiPost('/api/admin/settings', {
      ...lastApplied.undoPatch,
      tuning_action: 'undo',
      tuning_category: lastApplied.category,
    });
    if (!r.ok) {
      showToast(r.data.error || '撤销上次调优失败', 'err');
      return;
    }
    showToast(`已撤销「${lastApplied.title}」并恢复原配置`, 'ok');
    setLastApplied(null);
    if (onSettingsApplied) {
      await onSettingsApplied();
    }
    await runAnalysis(symptom);
  } finally {
    setUndoing(false);
  }
}

function DiagSummaryPanel({
  report,
  onClearCrash,
  onCopyReport,
  onOpenIssue,
}: {
  report: DiagnosticReport;
  onClearCrash: () => Promise<void>;
  onCopyReport: () => void;
  onOpenIssue: () => void;
}) {
  return (
    <div
      class="sub-panel"
      style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '10px',
        marginTop: 0,
      }}
    >
      <div style={{ flex: '1 1 280px', minWidth: 0 }}>
        <div id="diagSummaryText" style={{ fontWeight: 600, fontSize: '13.5px' }}>
          {report.summary}
        </div>
        <div style={{ color: 'var(--muted)', fontSize: '11.5px', marginTop: '2px' }}>
          已扫描 {report.analyzed_log_count} 条日志 / {report.analyzed_event_count} 条运行事件 / {report.analyzed_client_event_count ?? 0} 条前端事件（近 {Math.round(report.recent_window_secs / 60)} 分钟活跃窗口）· 点击下方图谱节点可查看详情
        </div>
      </div>
      <div class="row" style={{ gap: '8px' }}>
        {report.has_crash_record && (
          <button
            type="button"
            id="btnClearCrashRecord"
            class="danger"
            title="反馈问题后可清除本地崩溃标记"
            onClick={() => void onClearCrash()}
          >
            清除崩溃标记
          </button>
        )}
        <button
          type="button"
          id="btnCopyDiagReport"
          onClick={onCopyReport}
        >
          复制反馈报告
        </button>
        <button
          type="button"
          id="btnOpenDiagIssue"
          class="ok"
          title="自动预填标题、标签与脱敏报告并打开 GitHub Issue 页面"
          onClick={onOpenIssue}
        >
          一键提 GitHub Issue ↗
        </button>
      </div>
    </div>
  );
}

function TuningUndoBar({
  lastApplied,
  report,
  state,
  undoing,
  applyingCat,
  onUndo,
  onDismiss,
}: {
  lastApplied: AppliedTuningRecord;
  report: DiagnosticReport;
  state?: AdminState;
  undoing: boolean;
  applyingCat: string | null;
  onUndo: () => Promise<void>;
  onDismiss: () => void;
}) {
  const deltaParts = computeTuningDeltaParts(lastApplied, report, state);
  const hasUndo = Object.keys(lastApplied.undoPatch).length > 0;
  return (
    <div
      id="diagTuningUndoBar"
      class="sub-panel"
      style={{
        marginTop: '10px',
        borderColor: 'rgba(63, 185, 80, 0.5)',
        background: 'rgba(63, 185, 80, 0.08)',
      }}
    >
      <div class="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ flex: '1 1 240px', minWidth: 0, fontSize: '12px' }}>
          <strong style={{ color: 'var(--ok)' }}>已应用「{lastApplied.title}」</strong>
          <div style={{ color: 'var(--muted)', marginTop: '2px' }}>
            {deltaParts.length > 0
              ? `实时对比：${deltaParts.join(' · ')}（可继续观察 15 秒或随时撤销）`
              : '配置已热生效并持久化；若画面不符合预期，可随时一键恢复原参数。'}
          </div>
        </div>
        <div class="row" style={{ gap: '6px' }}>
          {hasUndo && (
            <button
              type="button"
              id="btnUndoTuning"
              disabled={undoing || applyingCat !== null}
              onClick={() => void onUndo()}
            >
              {undoing ? '恢复中…' : '↩ 撤销上次调优'}
            </button>
          )}
          <button
            type="button"
            onClick={onDismiss}
          >
            关闭提示
          </button>
        </div>
      </div>
    </div>
  );
}

function TuningRecommendationsBox({
  recommendations,
  applyingCat,
  onApply,
}: {
  recommendations: TuningRecommendation[];
  applyingCat: string | null;
  onApply: (rec: TuningRecommendation) => Promise<void>;
}) {
  return (
    <div id="diagTuningBox" style={{ marginTop: '10px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
      {recommendations.map((rec) => (
        <div
          key={rec.category}
          class="sub-panel"
          style={{
            marginTop: 0,
            borderColor: 'rgba(210, 153, 34, 0.55)',
            background: 'rgba(210, 153, 34, 0.06)',
          }}
        >
          <div class="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
            <div style={{ flex: '1 1 260px', minWidth: 0 }}>
              <div style={{ fontWeight: 600, fontSize: '13px' }}>{rec.title}</div>
              <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '2px' }}>
                {rec.summary}
              </div>
            </div>
            <button
              type="button"
              class="primary"
              id={`btnApplyTuning-${rec.category}`}
              disabled={applyingCat !== null}
              onClick={() => void onApply(rec)}
            >
              {applyingCat === rec.category ? '应用中…' : '一键应用建议配置'}
            </button>
          </div>
          <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '12px' }}>
            {rec.changes.map((ch) => (
              <div key={ch.key} style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'baseline' }}>
                <span class="badge warn">{ch.label}</span>
                <span>
                  <code style={{ color: 'var(--muted)' }}>{ch.current}</code>
                  {' → '}
                  <strong style={{ color: 'var(--ok)' }}>{ch.recommended}</strong>
                </span>
                <span style={{ color: 'var(--muted)' }}>（{ch.reason}）</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

function DiagGraphEdge({
  edge: e,
  pos,
  selectedNodeId,
}: {
  edge: DiagnosticReport['edges'][number];
  pos: Record<string, GraphNodePos>;
  selectedNodeId: string;
}) {
  const p1 = pos[e.from];
  const p2 = pos[e.to];
  if (!p1 || !p2) return null;
  const sameCol = Math.abs(p1.x - p2.x) < 10;
  let d: string;
  if (sameCol) {
    const sideX = p1.x + NODE_W + 14;
    d = `M ${p1.x + NODE_W} ${p1.cy} C ${sideX} ${p1.cy}, ${sideX} ${p2.cy}, ${p2.x + NODE_W} ${p2.cy}`;
  } else {
    const goingRight = p2.x > p1.x;
    const x1 = goingRight ? p1.x + NODE_W : p1.x;
    const x2 = goingRight ? p2.x : p2.x + NODE_W;
    const mx = (x1 + x2) / 2;
    d = `M ${x1} ${p1.cy} C ${mx} ${p1.cy}, ${mx} ${p2.cy}, ${x2} ${p2.cy}`;
  }
  const touchesSelected = selectedNodeId && (e.from === selectedNodeId || e.to === selectedNodeId);
  const stroke = e.active
    ? '#f85149'
    : touchesSelected
      ? '#58a6ff'
      : 'rgba(139,148,158,0.25)';
  const sw = e.active ? 2.2 : touchesSelected ? 1.6 : 1;
  const marker = e.active
    ? 'url(#diagArrowActive)'
    : touchesSelected
      ? 'url(#diagArrowFocus)'
      : 'url(#diagArrowMuted)';
  return (
    <path
      d={d}
      fill="none"
      stroke={stroke}
      stroke-width={sw}
      stroke-dasharray={e.active ? undefined : (touchesSelected ? '4 2' : undefined)}
      marker-end={marker}
    >
      <title>{e.reason}</title>
    </path>
  );
}

function DiagGraphNode({
  node: n,
  pos: p,
  isSelected,
  onToggle,
}: {
  node: DiagnosticNodeResult;
  pos: GraphNodePos;
  isSelected: boolean;
  onToggle: (id: string) => void;
}) {
  const c = nodeColors(n);
  const isRoot = n.role === 'root_cause';
  const dimmed = !n.symptom_relevant && n.status === 'ok' && !isSelected;
  return (
    <g
      class="diag-node-g"
      data-diag-node={n.id}
      opacity={dimmed ? 0.55 : 1}
      onClick={() => onToggle(n.id)}
    >
      {isRoot && (
        <rect
          x={p.x - 3}
          y={p.y - 3}
          width={NODE_W + 6}
          height={NODE_H + 6}
          rx={10}
          fill="none"
          stroke={c.stroke}
          stroke-width="1.5"
          stroke-opacity="0.55"
        />
      )}
      <rect
        class="diag-node-box"
        x={p.x}
        y={p.y}
        width={NODE_W}
        height={NODE_H}
        rx={8}
        fill={c.fill}
        stroke={isSelected ? '#58a6ff' : c.stroke}
        stroke-width={isSelected ? 2.4 : 1.3}
      />
      <circle cx={p.x + 14} cy={p.cy} r={4.5} fill={c.dot} />
      <text
        x={p.x + 26}
        y={p.cy + 4}
        fill={c.text}
        font-size="12.5"
        font-weight={isRoot || isSelected ? '700' : '500'}
      >
        {n.short_label}
      </text>
      {isRoot && (
        <text
          x={p.x + NODE_W - 10}
          y={p.cy + 4}
          text-anchor="end"
          fill="#ff7b72"
          font-size="10.5"
          font-weight="700"
        >
          根因
        </text>
      )}
      {n.role === 'downstream' && (
        <text
          x={p.x + NODE_W - 10}
          y={p.cy + 4}
          text-anchor="end"
          fill="#f8e3a1"
          font-size="10.5"
          font-weight="600"
        >
          受影响
        </text>
      )}
      <title>{`${n.label}（点击查看诊断详情）`}</title>
    </g>
  );
}

function DiagCausalGraph({
  report,
  graphLayout,
  selectedNodeId,
  onToggleNode,
}: {
  report: DiagnosticReport;
  graphLayout: GraphLayout;
  selectedNodeId: string;
  onToggleNode: (id: string) => void;
}) {
  return (
    <div class="diag-graph-wrap">
      <svg
        id="diagGraphSvg"
        class="diag-graph-svg"
        viewBox={`0 0 ${SVG_W} ${graphLayout.svgH}`}
        role="img"
        aria-label="子系统故障因果图谱"
      >
        <defs>
          <marker id="diagArrowMuted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
            <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="rgba(139,148,158,0.45)" />
          </marker>
          <marker id="diagArrowActive" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#f85149" />
          </marker>
          <marker id="diagArrowFocus" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
            <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#58a6ff" />
          </marker>
        </defs>

        {/* Column headers */}
        {LAYER_TITLES.map((title, idx) => (
          <text
            key={title}
            x={COL_X[idx] + NODE_W / 2}
            y={18}
            text-anchor="middle"
            fill="#8b949e"
            font-size="11.5"
            font-weight="600"
          >
            {title}
          </text>
        ))}

        {/* Causal edges */}
        {report.edges.map((e) => (
          <DiagGraphEdge
            key={`${e.from}->${e.to}`}
            edge={e}
            pos={graphLayout.pos}
            selectedNodeId={selectedNodeId}
          />
        ))}

        {/* Subsystem nodes */}
        {report.nodes.map((n) => {
          const p = graphLayout.pos[n.id];
          if (!p) return null;
          return (
            <DiagGraphNode
              key={n.id}
              node={n}
              pos={p}
              isSelected={selectedNodeId === n.id}
              onToggle={onToggleNode}
            />
          );
        })}
      </svg>
    </div>
  );
}

function DiagScopeList({
  visibleNodeCount,
  displayScopes,
  nodeMap,
  selectedNodeId,
}: {
  visibleNodeCount: number;
  displayScopes: DiagnosticNodeResult[];
  nodeMap: Map<string, DiagnosticNodeResult>;
  selectedNodeId: string;
}) {
  return (
    <div id="diagScopeList" style={{ marginTop: '10px' }}>
      {displayScopes.length === 0 ? (
        <div class="diag-scope-item sev-ok" style={{ fontSize: '12.5px', color: 'var(--muted)' }}>
          所有 {visibleNodeCount} 个子系统（含浏览器渲染端）当前均无异常告警；如果问题刚才发生但未捕获，可先在下方「系统信息与诊断」打开「调试日志」，复现问题后再点「重新分析」或直接点「一键提 GitHub Issue」。
        </div>
      ) : (
        displayScopes.map((n) => {
          const rb = roleBadge(n.role);
          const causeLabels = n.caused_by
            .map((cid) => nodeMap.get(cid)?.label || cid)
            .join(' / ');
          return (
            <div
              key={n.id}
              class={`diag-scope-item sev-${n.status}`}
              data-scope-node={n.id}
              style={selectedNodeId === n.id ? { borderColor: 'var(--accent)' } : undefined}
            >
              <div class="row" style={{ gap: '6px' }}>
                <strong>{n.label}</strong>
                <span class={rb.cls}>{rb.text}</span>
                {causeLabels && (
                  <span class="badge info">← 由 {causeLabels} 引发</span>
                )}
              </div>
              <div style={{ fontSize: '12.5px', marginTop: '6px', color: 'var(--text)' }}>
                建议排查：{n.remediation}
              </div>
              {n.evidence.length > 0 && (
                <ul class="diag-evidence-list">
                  {n.evidence.map((ev, idx) => (
                    <li key={`${ev.summary}-${idx}`}>
                      <strong>{ev.summary}</strong>
                      {ev.count > 1 && ` (×${ev.count})`}
                      {ev.detail && <> — <code>{ev.detail}</code></>}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })
      )}
    </div>
  );
}

export function DiagnosticsCard({ state, autoRunTrigger = 0, onSettingsApplied }: DiagnosticsCardProps) {
  const showToast = useToast();
  const [symptom, setSymptom] = useState<DiagnosticSymptom>('auto');
  const [loading, setLoading] = useState(false);
  const [applyingCat, setApplyingCat] = useState<string | null>(null);
  const [undoing, setUndoing] = useState(false);
  const [lastApplied, setLastApplied] = useState<AppliedTuningRecord | null>(null);
  const [report, setReport] = useState<DiagnosticReport | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const [errMsg, setErrMsg] = useState('');

  const runAnalysis = useCallback(async (targetSymptom: DiagnosticSymptom) => {
    setLoading(true);
    setErrMsg('');
    try {
      const r = await apiPost<DiagnosticReport>('/api/admin/diagnostics/analyze', {
        symptom: targetSymptom,
        client_events: getClientDiagnosticEvents(),
      });
      if (!r.ok || !r.data) {
        const msg = (r.data as { error?: string } | null)?.error || '执行自检分析失败';
        setErrMsg(msg);
        showToast(msg, 'err');
        return;
      }
      setReport(r.data);
      const firstHit = r.data.root_cause_ids[0] || r.data.downstream_ids[0] || '';
      setSelectedNodeId(firstHit);
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    if (autoRunTrigger > 0) {
      void runAnalysis(symptom);
    }
  }, [autoRunTrigger]);

  const visibleNodes = useMemo(
    () => (report ? report.nodes.filter((n) => isDiagNodeApplicable(n, state)) : []),
    [report, state],
  );

  // Compute deterministic 3-column DAG node coordinates
  const graphLayout = useMemo(() => computeGraphLayout(report, visibleNodes), [report, visibleNodes]);

  const nodeMap = useMemo(() => {
    const m = new Map<string, DiagnosticNodeResult>();
    if (report) {
      for (const n of report.nodes) m.set(n.id, n);
    }
    return m;
  }, [report]);

  const displayScopes = useMemo(
    () => computeDisplayScopes(report, selectedNodeId, nodeMap),
    [report, selectedNodeId, nodeMap],
  );

  const handleOpenIssue = () => {
    if (!report) return;
    copyText(report.feedback_markdown, () => {
      showToast('已打开 GitHub Issue 页面，并同步复制完整脱敏报告到剪贴板', 'ok');
    });
    const w = window.open(report.issue_url, '_blank', 'noopener,noreferrer');
    if (w) {
      try { w.opener = null; } catch { /* ignore */ }
    }
  };

  const handleClearCrash = async () => {
    const r = await apiPost('/api/admin/diagnostics/clear-crash', {});
    if (!r.ok) {
      showToast(r.data.error || '清除崩溃标记失败', 'err');
      return;
    }
    showToast('已清除上次崩溃记录', 'ok');
    await runAnalysis(symptom);
  };

  const handleApplyTuning = (rec: TuningRecommendation) =>
    applyTuningRecommendation(
      rec,
      state,
      report,
      symptom,
      setApplyingCat,
      setLastApplied,
      showToast,
      onSettingsApplied,
      runAnalysis,
    );

  const handleUndoTuning = () =>
    undoLastTuning(
      lastApplied,
      symptom,
      setUndoing,
      setLastApplied,
      showToast,
      onSettingsApplied,
      runAnalysis,
    );

  const overallBadge = getOverallBadge(report);
  const downloadDebugBundle = () => triggerDebugBundleDownload(showToast);

  return (
    <CollapsibleCard
      id="diagnosticsCard"
      title={
        <>
          <span>故障自检与因果图谱</span>
          {overallBadge && <span id="diagOverallBadge" class={overallBadge.cls}>{overallBadge.text}</span>}
        </>
      }
      actions={
        <>
          <button
            type="button"
            id="btnDownloadDebugBundle"
            style={{ padding: '5px 10px', fontSize: '12px' }}
            onClick={() => void downloadDebugBundle()}
          >
            导出原始诊断 JSON
          </button>
          <button
            type="button"
            id="btnRunDiagnostics"
            class="primary"
            style={{ padding: '5px 12px', fontSize: '12px' }}
            disabled={loading}
            onClick={() => void runAnalysis(symptom)}
          >
            {loading ? '分析中…' : (report ? '重新分析' : '立即分析')}
          </button>
        </>
      }
    >
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">遇到的问题</div>
          <div class="sku-body">
            <SkuChips
              id="diagSymptomChips"
              options={SYMPTOM_OPTIONS}
              selected={symptom}
              onSelect={(v) => {
                const next = v as DiagnosticSymptom;
                setSymptom(next);
                if (report) void runAnalysis(next);
              }}
            />
          </div>
        </div>
      </div>

      {errMsg && <div class="msg err">{errMsg}</div>}

      {report && graphLayout && (
        <div id="diagResultArea" style={{ marginTop: '12px' }}>
          {/* Overall Summary & One-Click Issue / Copy Actions */}
          <DiagSummaryPanel
            report={report}
            onClearCrash={handleClearCrash}
            onCopyReport={() => copyText(report.feedback_markdown, () => showToast('已复制脱敏诊断报告到剪贴板', 'ok'))}
            onOpenIssue={handleOpenIssue}
          />

          {/* Before/After Effect Feedback & One-Click Undo for Last Applied Tuning */}
          {lastApplied && (
            <TuningUndoBar
              lastApplied={lastApplied}
              report={report}
              state={state}
              undoing={undoing}
              applyingCat={applyingCat}
              onUndo={handleUndoTuning}
              onDismiss={() => setLastApplied(null)}
            />
          )}

          {/* Quantitative Resolution / Decode / Network Tuning Recommendations */}
          {report.recommended_tuning && report.recommended_tuning.length > 0 && (
            <TuningRecommendationsBox
              recommendations={report.recommended_tuning}
              applyingCat={applyingCat}
              onApply={handleApplyTuning}
            />
          )}

          {/* Interactive 3-Layer SVG Causal Knowledge Graph */}
          <DiagCausalGraph
            report={report}
            graphLayout={graphLayout}
            selectedNodeId={selectedNodeId}
            onToggleNode={(id) => setSelectedNodeId((cur) => (cur === id ? '' : id))}
          />

          {/* Ranked Scope Details */}
          <DiagScopeList
            visibleNodeCount={visibleNodes.length}
            displayScopes={displayScopes}
            nodeMap={nodeMap}
            selectedNodeId={selectedNodeId}
          />

          {/* Transparent sanitized report preview */}
          <details class="adv-section" style={{ marginTop: '10px' }}>
            <summary>
              <span>预览将提交给开发者的脱敏反馈正文</span>
              <span style={{ fontWeight: 400, fontSize: '11px' }}>已隐藏 IP、口令、用户名与隐私窗口标题</span>
            </summary>
            <pre class="log-box" id="diagMarkdownPreview" style={{ margin: 0, maxHeight: '200px' }}>
              {report.feedback_markdown}
            </pre>
          </details>
        </div>
      )}
    </CollapsibleCard>
  );
}
