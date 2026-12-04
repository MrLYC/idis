import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { SkuChips } from '../components/SkuChips';
import { useToast } from '../components/Toast';
import { useServerDraft } from '../hooks/useServerDraft';
import type { AdminState } from '../types';

interface AutoScreenshotCardProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
}

const INTERVAL_PRESETS = [
  { value: '2', label: '2 秒' },
  { value: '5', label: '5 秒' },
  { value: '10', label: '10 秒' },
  { value: '30', label: '30 秒' },
  { value: '60', label: '1 分钟' },
  { value: 'custom', label: '自定义' },
];

const DURATION_PRESETS = [
  { value: '0', label: '不限时长' },
  { value: '600', label: '10 分钟' },
  { value: '1800', label: '30 分钟' },
  { value: '3600', label: '1 小时' },
  { value: 'custom', label: '自定义' },
];

const COUNT_PRESETS = [
  { value: '0', label: '不限张数' },
  { value: '100', label: '100 张' },
  { value: '500', label: '500 张' },
  { value: '1000', label: '1000 张' },
  { value: 'custom', label: '自定义' },
];

export function AutoScreenshotCard({ state, onRefresh }: AutoScreenshotCardProps) {
  const showToast = useToast();
  const a = state.auto_screenshot || {
    running: false,
    mode: 'on_change' as const,
    screen_id: 'main',
    interval_secs: 5,
    duration_secs: 0,
    max_count: 1000,
    stop_on_lock: true,
    stop_on_screen_gone: true,
  };
  const screens = state.screens || [];
  const screenOpts = [
    ...(screens.length === 0 ? [{ value: 'main', label: '电脑主屏幕' }] : []),
    ...screens.map((sc) => ({
      value: sc.id,
      label: `${sc.name || sc.id}${sc.width && sc.height ? ` (${sc.width}×${sc.height})` : ''}`,
    })),
  ];

  const ivKeyOf = (v: number) => (INTERVAL_PRESETS.some((p) => p.value === String(v)) ? String(v) : 'custom');
  const durKeyOf = (v: number) => (DURATION_PRESETS.some((p) => p.value === String(v)) ? String(v) : 'custom');
  const cntKeyOf = (v: number) => (COUNT_PRESETS.some((p) => p.value === String(v)) ? String(v) : 'custom');

  const serverDraft = {
    screenId: a.screen_id || 'main',
    mode: a.mode || 'on_change',
    ivKey: ivKeyOf(a.interval_secs || 5),
    intervalSecs: a.interval_secs || 5,
    durKey: durKeyOf(a.duration_secs || 0),
    durationSecs: a.duration_secs || 0,
    cntKey: cntKeyOf(a.max_count || 0),
    maxCount: a.max_count || 0,
    stopOnLock: a.stop_on_lock !== false,
    stopOnScreenGone: a.stop_on_screen_gone !== false,
  };

  const { draft, patchDraft, markSaved } = useServerDraft(serverDraft);
  const [msg, setMsg] = useState<{ text: string; kind: '' | 'ok' | 'err' }>({ text: '', kind: '' });

  const startCapture = async () => {
    const r = await apiPost('/api/admin/auto-screenshot/start', {
      screen_id: draft.screenId,
      mode: draft.mode,
      interval_secs: Math.max(1, Number(draft.intervalSecs) || 5),
      duration_secs: Math.max(0, Number(draft.durationSecs) || 0),
      max_count: Math.max(0, Number(draft.maxCount) || 0),
      stop_on_lock: draft.stopOnLock,
      stop_on_screen_gone: draft.stopOnScreenGone,
    });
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

  return (
    <div class="card" id="autoScreenshotCard">
      <h2>
        <span>持续截屏</span>
        <span id="autoShotStatusBadge" class={`badge ${a.running ? 'ok' : 'info'}`}>
          {a.running ? `运行中 · 已保存 ${a.captured_count ?? a.saved_count ?? 0} 张` : '未运行'}
        </span>
      </h2>
      <div class="sku-form">
        <div class="sku-row">
          <div class="sku-label">目标屏幕</div>
          <div class="sku-body">
            <SkuChips
              id="autoShotScreenChips"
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
              options={[
                { value: 'on_change', label: '画面变化时保存（去重）', okStyle: true },
                { value: 'interval', label: '固定定时保存' },
              ]}
              selected={draft.mode}
              onSelect={(val) => patchDraft({ mode: val as 'interval' | 'on_change' })}
            />
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">检测 / 截屏间隔</div>
          <div class="sku-body">
            <SkuChips
              id="autoShotIntervalChips"
              options={INTERVAL_PRESETS}
              selected={draft.ivKey}
              onSelect={(val) => {
                if (val === 'custom') patchDraft({ ivKey: 'custom' });
                else patchDraft({ ivKey: String(val), intervalSecs: Number(val) });
              }}
            />
            {draft.ivKey === 'custom' && (
              <div class="sku-custom">
                <input
                  type="number"
                  min={1}
                  max={3600}
                  style={{ width: '84px' }}
                  value={draft.intervalSecs}
                  onInput={(e) => patchDraft({ intervalSecs: Number((e.currentTarget as HTMLInputElement).value) || 5 })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>秒</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">最长运行时间</div>
          <div class="sku-body">
            <SkuChips
              id="autoShotDurationChips"
              options={DURATION_PRESETS}
              selected={draft.durKey}
              onSelect={(val) => {
                if (val === 'custom') patchDraft({ durKey: 'custom' });
                else patchDraft({ durKey: String(val), durationSecs: Number(val) });
              }}
            />
            {draft.durKey === 'custom' && (
              <div class="sku-custom">
                <input
                  type="number"
                  min={0}
                  max={86400}
                  style={{ width: '84px' }}
                  value={draft.durationSecs}
                  onInput={(e) => patchDraft({ durationSecs: Number((e.currentTarget as HTMLInputElement).value) || 0 })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>秒（0=不限）</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">最多保存张数</div>
          <div class="sku-body">
            <SkuChips
              id="autoShotCountChips"
              options={COUNT_PRESETS}
              selected={draft.cntKey}
              onSelect={(val) => {
                if (val === 'custom') patchDraft({ cntKey: 'custom' });
                else patchDraft({ cntKey: String(val), maxCount: Number(val) });
              }}
            />
            {draft.cntKey === 'custom' && (
              <div class="sku-custom">
                <input
                  type="number"
                  min={0}
                  max={100000}
                  style={{ width: '90px' }}
                  value={draft.maxCount}
                  onInput={(e) => patchDraft({ maxCount: Number((e.currentTarget as HTMLInputElement).value) || 0 })}
                />
                <span style={{ fontSize: '12px', color: 'var(--muted)' }}>张（0=不限）</span>
              </div>
            )}
          </div>
        </div>

        <div class="sku-row">
          <div class="sku-label">自动停止条件</div>
          <div class="sku-body">
            <div class="row" style={{ gap: '8px' }}>
              <SkuChips
                id="autoShotStopLockChips"
                options={[
                  { value: 'on', label: '主机锁屏自动停止', okStyle: true },
                  { value: 'off', label: '锁屏继续' },
                ]}
                selected={draft.stopOnLock ? 'on' : 'off'}
                onSelect={(val) => patchDraft({ stopOnLock: val === 'on' })}
              />
              <SkuChips
                id="autoShotStopGoneChips"
                options={[
                  { value: 'on', label: '目标屏断开自动停止', okStyle: true },
                  { value: 'off', label: '断开等待重连' },
                ]}
                selected={draft.stopOnScreenGone ? 'on' : 'off'}
                onSelect={(val) => patchDraft({ stopOnScreenGone: val === 'on' })}
              />
            </div>
          </div>
        </div>

        <div class="sku-actions">
          <span class="sku-preview">
            {a.last_error
              ? `最近异常：${a.last_error}`
              : a.running
                ? `已保存 ${a.captured_count ?? a.saved_count ?? 0} 张 · 去重跳过 ${a.skipped_unchanged ?? 0} 次`
                : `保存目录：${a.output_dir || state.settings.screenshot_dir || state.settings.default_screenshot_dir || '系统默认图片目录'}`}
          </span>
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
    </div>
  );
}
