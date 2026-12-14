import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { CollapsibleCard } from '../components/CollapsibleCard';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState, AutoScreenshotStatus, ScreenOption } from '../types';
import { formatScreenTargetLabel } from '../utils/screenOptions';

interface AutoScreenshotCardProps {
  state: AdminState;
  syncGen?: number;
  onRefresh: () => Promise<void>;
}

interface PresetOption {
  value: string;
  label: string;
  okStyle?: boolean;
}

interface AutoShotDraft {
  screenId: string;
  mode: 'interval' | 'on_change';
  ivKey: string;
  intervalSecs: string;
  thrKey: string;
  minChangePercent: string;
  durKey: string;
  durationSecs: string;
  cntKey: string;
  maxCount: string;
  stopOnLock: boolean;
  stopOnScreenGone: boolean;
}

const DEFAULT_AUTO_SHOT: AutoScreenshotStatus = {
  running: false,
  mode: 'on_change',
  screen_id: 'main',
  interval_secs: 5,
  min_change_percent: 0,
  last_change_percent: null,
  duration_secs: 0,
  max_count: 0,
  stop_on_lock: true,
  stop_on_screen_gone: true,
};

const INTERVAL_PRESETS: PresetOption[] = [
  { value: '2', label: '2 秒' },
  { value: '5', label: '5 秒' },
  { value: '10', label: '10 秒' },
  { value: '30', label: '30 秒' },
  { value: '60', label: '1 分钟' },
  { value: 'custom', label: '自定义' },
];

const THRESHOLD_PRESETS: PresetOption[] = [
  { value: '0', label: '0% · 任何变化' },
  { value: '1', label: '1% · 忽略光标/时钟', okStyle: true },
  { value: '3', label: '3% · 轻微变化' },
  { value: '5', label: '5% · 明显变化' },
  { value: '10', label: '10% · 大幅切屏' },
  { value: 'custom', label: '自定义' },
];

const DURATION_PRESETS: PresetOption[] = [
  { value: '0', label: '不限时长' },
  { value: '600', label: '10 分钟' },
  { value: '1800', label: '30 分钟' },
  { value: '3600', label: '1 小时' },
  { value: 'custom', label: '自定义' },
];

const COUNT_PRESETS: PresetOption[] = [
  { value: '0', label: '不限张数' },
  { value: '100', label: '100 张' },
  { value: '500', label: '500 张' },
  { value: '1000', label: '1000 张' },
  { value: 'custom', label: '自定义' },
];

const STOP_REASON_ZH: Record<string, string> = {
  manual: '手动停止',
  gesture_toggle: 'iPad 手势停止',
  restarted: '已重启任务',
  host_locked: '主机锁屏已自动停止',
  host_screen_locked: '主机锁屏已自动停止',
  screen_gone: '目标屏幕已断开',
  target_screen_removed: '目标屏幕已断开',
  duration_reached: '已达最长运行时间',
  duration_elapsed: '已达最长运行时间',
  max_count_reached: '已达最多保存张数',
  safety_limit_reached: '已达安全保存上限',
  shutdown: '服务已停止',
};

function presetKeyOf(presets: PresetOption[], v: number): string {
  return presets.some((p) => p.value === String(v)) ? String(v) : 'custom';
}

function buildScreenOptions(screens: ScreenOption[]): { value: string; label: string }[] {
  return [
    ...(screens.length === 0 ? [{ value: 'main', label: '电脑主屏幕' }] : []),
    ...screens.map((sc) => ({
      value: sc.id,
      label: formatScreenTargetLabel(sc),
    })),
  ];
}

function buildAutoShotServerDraft(a: AutoScreenshotStatus): AutoShotDraft {
  const serverThr = Math.max(0, Math.min(100, Math.round(Number(a.min_change_percent ?? 0) || 0)));
  const iv = a.interval_secs || 5;
  const dur = a.duration_secs || 0;
  const cnt = a.max_count || 0;
  return {
    screenId: a.screen_id || 'main',
    mode: a.mode || 'on_change',
    ivKey: presetKeyOf(INTERVAL_PRESETS, iv),
    intervalSecs: String(iv),
    thrKey: presetKeyOf(THRESHOLD_PRESETS, serverThr),
    minChangePercent: String(serverThr),
    durKey: presetKeyOf(DURATION_PRESETS, dur),
    durationSecs: String(dur),
    cntKey: presetKeyOf(COUNT_PRESETS, cnt),
    maxCount: String(cnt),
    stopOnLock: a.stop_on_lock !== false,
    stopOnScreenGone: a.stop_on_screen_gone !== false,
  };
}

type AutoShotValidationResult =
  | { ok: true; payload: Record<string, unknown> }
  | { ok: false; error: string };

function validateAutoShotStart(draft: AutoShotDraft): AutoShotValidationResult {
  const iv = Number(draft.intervalSecs);
  const thr = Number(draft.minChangePercent);
  const dur = Number(draft.durationSecs);
  const cnt = Number(draft.maxCount);
  if (!Number.isInteger(iv) || iv < 1 || iv > 3600) {
    return { ok: false, error: '截屏间隔需在 1 ~ 3600 秒之间' };
  }
  if (!Number.isInteger(thr) || thr < 0 || thr > 100) {
    return { ok: false, error: '最小变化阈值需在 0 ~ 100% 之间' };
  }
  if (!Number.isInteger(dur) || dur < 0 || dur > 86400) {
    return { ok: false, error: '最长运行时间需在 0 ~ 86400 秒之间' };
  }
  if (!Number.isInteger(cnt) || cnt < 0 || cnt > 10000) {
    return { ok: false, error: '最多保存张数需在 0 ~ 10000 之间' };
  }
  return {
    ok: true,
    payload: {
      screen_id: draft.screenId,
      mode: draft.mode,
      interval_secs: iv,
      min_change_percent: thr,
      duration_secs: dur,
      max_count: cnt,
      stop_on_lock: draft.stopOnLock,
      stop_on_screen_gone: draft.stopOnScreenGone,
    },
  };
}

function formatRunningAutoShotPreview(a: AutoScreenshotStatus): string {
  const saved = a.captured_count ?? a.saved_count ?? 0;
  const skipped = a.skipped_unchanged ?? 0;
  const thrPart = a.mode === 'on_change' && (a.min_change_percent ?? 0) > 0
    ? ` · 阈值 ≥${a.min_change_percent}%`
    : '';
  const changePart = typeof a.last_change_percent === 'number'
    ? `（最近变化 ${a.last_change_percent.toFixed(1)}%）`
    : '';
  const waitPart = a.waiting_for_change ? ' · 画面静止等待变化' : '';
  const remPart = typeof a.remaining_secs === 'number' ? ` · 剩余 ${a.remaining_secs}s` : '';
  const lastFile = a.last_saved_path || a.last_file;
  const filePart = lastFile ? ` · 最近：${lastFile}` : '';
  return `已保存 ${saved} 张 · 去重跳过 ${skipped} 次${thrPart}${changePart}${waitPart}${remPart}${filePart}`;
}

function formatIdleAutoShotPreview(
  a: AutoScreenshotStatus,
  settings: AdminState['settings'],
  stopReasonText: string,
): string {
  const reasonPart = stopReasonText ? `${stopReasonText} · ` : '';
  const dir = a.output_dir || settings.screenshot_dir || settings.default_screenshot_dir || '系统默认图片目录';
  const lastFile = a.last_saved_path || a.last_file;
  const filePart = lastFile ? ` · 上次保存：${lastFile}` : '';
  return `${reasonPart}保存目录：${dir}${filePart}`;
}

function formatAutoShotPreview(
  a: AutoScreenshotStatus,
  settings: AdminState['settings'],
  stopReasonText: string,
): string {
  if (a.last_error) return `最近异常：${a.last_error}`;
  if (a.running) return formatRunningAutoShotPreview(a);
  return formatIdleAutoShotPreview(a, settings, stopReasonText);
}

function PresetNumberRow({
  rowId,
  label,
  chipsId,
  options,
  selectedKey,
  customValue,
  disabled,
  inputId,
  min,
  max,
  inputWidth,
  unitText,
  noteText,
  onSelect,
  onCustomInput,
}: {
  rowId?: string;
  label: string;
  chipsId: string;
  options: PresetOption[];
  selectedKey: string;
  customValue: string;
  disabled: boolean;
  inputId?: string;
  min: number;
  max: number;
  inputWidth: string;
  unitText: string;
  noteText?: string;
  onSelect: (val: string) => void;
  onCustomInput: (val: string) => void;
}) {
  return (
    <div class="sku-row" id={rowId}>
      <div class="sku-label">{label}</div>
      <div class="sku-body">
        <SkuChips
          id={chipsId}
          disabled={disabled}
          options={options}
          selected={selectedKey}
          onSelect={(val) => onSelect(String(val))}
        />
        {selectedKey === 'custom' && (
          <div class="sku-custom">
            <input
              id={inputId}
              type="number"
              min={min}
              max={max}
              disabled={disabled}
              style={{ width: inputWidth }}
              value={customValue}
              onInput={(e) => onCustomInput((e.currentTarget as HTMLInputElement).value)}
            />
            <span style={{ fontSize: '12px', color: 'var(--muted)' }}>{unitText}</span>
          </div>
        )}
        {noteText && (
          <div style={{ fontSize: '12px', color: 'var(--muted)', marginTop: '4px' }}>
            {noteText}
          </div>
        )}
      </div>
    </div>
  );
}

function AutoShotStopPolicyRows({
  draft,
  locked,
  screenLockDetectionUnsupported,
  onPatchDraft,
}: {
  draft: AutoShotDraft;
  locked: boolean;
  screenLockDetectionUnsupported: boolean;
  onPatchDraft: (patch: Partial<AutoShotDraft>) => void;
}) {
  return (
    <>
      <div class="sku-row">
        <div class="sku-label">主机锁屏时</div>
        <div class="sku-body">
          <SkuChips
            id="autoShotStopLockChips"
            disabled={locked}
            options={[
              { value: 'on', label: '自动停止', okStyle: true },
              { value: 'off', label: '继续截屏' },
            ]}
            selected={draft.stopOnLock ? 'on' : 'off'}
            onSelect={(val) => onPatchDraft({ stopOnLock: val === 'on' })}
          />
          {screenLockDetectionUnsupported && (
            <div class="sku-note">当前系统不支持自动检测系统手动锁屏，仅通过 idis 锁屏时会触发。</div>
          )}
        </div>
      </div>

      <div class="sku-row">
        <div class="sku-label">目标屏断开时</div>
        <div class="sku-body">
          <SkuChips
            id="autoShotStopGoneChips"
            disabled={locked}
            options={[
              { value: 'on', label: '自动停止', okStyle: true },
              { value: 'off', label: '等待重连' },
            ]}
            selected={draft.stopOnScreenGone ? 'on' : 'off'}
            onSelect={(val) => onPatchDraft({ stopOnScreenGone: val === 'on' })}
          />
        </div>
      </div>
    </>
  );
}

function AutoShotHeaderActions({
  a,
  stopReasonText,
}: {
  a: AutoScreenshotStatus;
  stopReasonText: string;
}) {
  const statusBadgeText = a.running
    ? `运行中 · 已保存 ${a.captured_count ?? a.saved_count ?? 0} 张`
    : (stopReasonText ? `已停止（${stopReasonText}）` : '未运行');
  return (
    <>
      {a.running && a.waiting_for_change && (
        <span class="badge info">静止等待变化</span>
      )}
      <span id="autoShotStatusBadge" class={`badge ${a.running ? 'ok' : 'info'}`}>
        {statusBadgeText}
      </span>
    </>
  );
}

export function AutoScreenshotCard({ state, syncGen = 0, onRefresh }: AutoScreenshotCardProps) {
  const showToast = useToast();
  const a = state.auto_screenshot || DEFAULT_AUTO_SHOT;
  const screenOpts = buildScreenOptions(state.screens || []);
  const serverDraft = buildAutoShotServerDraft(a);
  const { draft, patchDraft, markSaved } = useServerDraft(serverDraft, syncGen);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });

  const startCapture = async () => {
    const validated = validateAutoShotStart(draft);
    if (!validated.ok) {
      setMsg({ text: validated.error, kind: 'err' });
      return;
    }
    const r = await apiPost('/api/admin/auto-screenshot/start', validated.payload);
    if (!r.ok) {
      const err = r.data?.error || '启动持续截屏失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    markSaved(draft);
    setMsg({ text: '持续截屏已启动', kind: 'ok' });
    showToast('已启动持续截屏', 'ok');
    await onRefresh();
  };

  const stopCapture = async () => {
    const r = await apiPost('/api/admin/auto-screenshot/stop', {});
    if (!r.ok) {
      const err = r.data?.error || '停止持续截屏失败';
      setMsg({ text: err, kind: 'err' });
      showToast(err, 'err');
      return;
    }
    setMsg({ text: '持续截屏已停止', kind: 'ok' });
    showToast('已停止持续截屏', 'ok');
    await onRefresh();
  };

  const stopReasonText = a.stop_reason ? (STOP_REASON_ZH[a.stop_reason] || a.stop_reason) : '';
  const locked = !!a.running;
  const previewText = formatAutoShotPreview(a, state.settings, stopReasonText);

  return (
    <CollapsibleCard
      id="autoScreenshotCard"
      title="持续截屏"
      actions={<AutoShotHeaderActions a={a} stopReasonText={stopReasonText} />}
    >
      {locked && (
        <div style={{ color: 'var(--warn)', fontSize: '12px', marginBottom: '10px' }}>
          任务运行中，参数已锁定；如需修改请先点击下方「停止持续截屏」。
        </div>
      )}
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">目标屏幕</div>
          <div class="sku-body">
            <SkuChips
              id="autoShotScreenChips"
              disabled={locked}
              options={screenOpts}
              selected={draft.screenId}
              onSelect={(val) => patchDraft({ screenId: String(val) })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">触发策略</div>
          <div class="sku-body">
            <SkuChips
              id="autoShotModeChips"
              disabled={locked}
              options={[
                { value: 'on_change', label: '画面变化时保存（去重）', okStyle: true },
                { value: 'interval', label: '固定定时保存' },
              ]}
              selected={draft.mode}
              onSelect={(val) => patchDraft({ mode: val as 'interval' | 'on_change' })}
            />
          </div>
        </div>

        {draft.mode === 'on_change' && (
          <PresetNumberRow
            rowId="autoShotThresholdRow"
            label="最小变化阈值"
            chipsId="autoShotThresholdChips"
            options={THRESHOLD_PRESETS}
            selectedKey={draft.thrKey}
            customValue={draft.minChangePercent}
            disabled={locked}
            inputId="autoShotThresholdInput"
            min={0}
            max={100}
            inputWidth="84px"
            unitText="%（0=任何像素变化都保存）"
            noteText="对比上一张已保存图片，变化比例低于阈值时自动跳过，避免存下时钟/光标等重复截屏。"
            onSelect={(val) =>
              patchDraft(val === 'custom' ? { thrKey: 'custom' } : { thrKey: val, minChangePercent: val })
            }
            onCustomInput={(val) => patchDraft({ minChangePercent: val })}
          />
        )}

        <PresetNumberRow
          label="检测 / 截屏间隔"
          chipsId="autoShotIntervalChips"
          options={INTERVAL_PRESETS}
          selectedKey={draft.ivKey}
          customValue={draft.intervalSecs}
          disabled={locked}
          min={1}
          max={3600}
          inputWidth="84px"
          unitText="秒"
          onSelect={(val) =>
            patchDraft(val === 'custom' ? { ivKey: 'custom' } : { ivKey: val, intervalSecs: val })
          }
          onCustomInput={(val) => patchDraft({ intervalSecs: val })}
        />

        <PresetNumberRow
          label="最长运行时间"
          chipsId="autoShotDurationChips"
          options={DURATION_PRESETS}
          selectedKey={draft.durKey}
          customValue={draft.durationSecs}
          disabled={locked}
          min={0}
          max={86400}
          inputWidth="84px"
          unitText="秒（0=不限）"
          onSelect={(val) =>
            patchDraft(val === 'custom' ? { durKey: 'custom' } : { durKey: val, durationSecs: val })
          }
          onCustomInput={(val) => patchDraft({ durationSecs: val })}
        />

        <PresetNumberRow
          label="最多保存张数"
          chipsId="autoShotCountChips"
          options={COUNT_PRESETS}
          selectedKey={draft.cntKey}
          customValue={draft.maxCount}
          disabled={locked}
          min={0}
          max={10000}
          inputWidth="90px"
          unitText="张（0=不限，上限 10000）"
          onSelect={(val) =>
            patchDraft(val === 'custom' ? { cntKey: 'custom' } : { cntKey: val, maxCount: val })
          }
          onCustomInput={(val) => patchDraft({ maxCount: val })}
        />

        <AutoShotStopPolicyRows
          draft={draft}
          locked={locked}
          screenLockDetectionUnsupported={state.host.capabilities?.screen_lock_detection === false}
          onPatchDraft={patchDraft}
        />

        <div class="sku-actions">
          <span class="sku-preview">{previewText}</span>
          <span class="row">
            {a.running ? (
              <button type="button" class="danger" id="btnStopAutoShot" onClick={() => void stopCapture()}>
                停止持续截屏
              </button>
            ) : (
              <button type="button" class="ok" id="btnStartAutoShot" onClick={() => void startCapture()}>
                开始持续截屏
              </button>
            )}
          </span>
        </div>
      </div>
      {msg.text && <div id="autoShotMsg" class={`msg ${msg.kind}`}>{msg.text}</div>}
    </CollapsibleCard>
  );
}

interface OverviewAutoScreenshotCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
  onOpenConfig: () => void;
}

function buildOverviewAutoShotMeta(a: AutoScreenshotStatus, screens: ScreenOption[]): string {
  const sid = a.screen_id || 'main';
  const matched = screens.find((s) => s.id === sid);
  const screenLabel = matched ? formatScreenTargetLabel(matched) : sid === 'main' ? '电脑主屏幕' : sid;
  const modeLabel = a.mode === 'interval' ? '定时轮询' : '画面变化触发';
  const saved = a.saved_count ?? a.captured_count ?? 0;
  const parts = [screenLabel, `${modeLabel} · 每 ${a.interval_secs || 5} 秒`];
  if (a.running || saved > 0) parts.push(`已保存 ${saved} 张`);
  if (a.running && typeof a.remaining_secs === 'number' && a.remaining_secs > 0) {
    parts.push(`剩余 ${a.remaining_secs} 秒`);
  } else if (!a.running && a.stop_reason) {
    parts.push(`上次结束：${STOP_REASON_ZH[a.stop_reason] || a.stop_reason}`);
  }
  return parts.join(' · ');
}

export function OverviewAutoScreenshotCard({
  state,
  onRefresh,
  onOpenConfig,
}: OverviewAutoScreenshotCardProps) {
  const showToast = useToast();
  const [busy, setBusy] = useState(false);
  const a = state.auto_screenshot || DEFAULT_AUTO_SHOT;
  const screens = state.screens || [];
  const metaText = buildOverviewAutoShotMeta(a, screens);
  const badgeCls = a.running ? 'ok' : a.last_error ? 'err' : 'info';
  const badgeText = a.running ? '运行中' : a.last_error ? '异常' : '未运行';

  const toggleRun = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const r = a.running
        ? await apiPost('/api/admin/auto-screenshot/stop', {})
        : await apiPost('/api/admin/auto-screenshot/start', {
            screen_id: a.screen_id || 'main',
            mode: a.mode || 'on_change',
            interval_secs: a.interval_secs || 5,
            min_change_percent: a.min_change_percent ?? 0,
            duration_secs: a.duration_secs || 0,
            max_count: a.max_count || 0,
            stop_on_lock: a.stop_on_lock !== false,
            stop_on_screen_gone: a.stop_on_screen_gone !== false,
          });
      if (!r.ok) {
        showToast(r.data?.error || (a.running ? '停止持续截屏失败' : '启动持续截屏失败'), 'err');
        return;
      }
      showToast(a.running ? '已停止持续截屏' : '已启动持续截屏', 'ok');
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="card" id="overviewAutoScreenshotCard">
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
        <div class="row" style={{ gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <strong style={{ fontSize: '14px' }}>持续截屏</strong>
          <span class={`badge ${badgeCls}`} id="overviewAutoShotBadge">{badgeText}</span>
          <span style={{ color: 'var(--muted)', fontSize: '12px' }} id="overviewAutoShotMeta">
            {metaText}
          </span>
          {a.last_error && (
            <span style={{ color: 'var(--danger)', fontSize: '12px' }}>{a.last_error}</span>
          )}
        </div>
        <div class="row" style={{ gap: '6px' }}>
          <button
            type="button"
            class={a.running ? 'danger' : 'ok'}
            id="btnOverviewAutoShotToggle"
            disabled={busy}
            onClick={() => void toggleRun()}
          >
            {a.running ? '停止' : '开始'}
          </button>
          <button type="button" id="btnOverviewAutoShotConfig" onClick={onOpenConfig}>
            配置
          </button>
        </div>
      </div>
    </div>
  );
}
