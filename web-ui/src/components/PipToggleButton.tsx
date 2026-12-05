import { isDirectVideoPipSupported, toggleDirectScreenPip, useDirectPipState } from '../utils/directPip';

type StatusKind = 'ok' | 'err' | 'warn' | 'info';

interface PipToggleButtonProps {
  /** Screen id (`window:<id>`, `vd:<id>`) or `null` for the default Web screen. */
  screenId: string | null;
  /** Human readable screen label used for status messages. */
  title: string;
  id?: string;
  compact?: boolean;
  variant?: 'primary' | 'secondary';
  disabled?: boolean;
  onStatus?: (text: string, kind: StatusKind) => void;
}

const SUPPORTED = isDirectVideoPipSupported();

/**
 * Unified one-click system Video PiP toggle shared by every card so labels, disabled states and
 * aria-pressed stay consistent: 画中画 → 启动中… → (弹出画中画) → 关闭画中画.
 */
export function PipToggleButton({
  screenId,
  title,
  id,
  compact,
  variant = 'primary',
  disabled,
  onStatus,
}: PipToggleButtonProps) {
  const pip = useDirectPipState();
  const key = screenId && screenId.trim() ? screenId.trim() : 'default';
  const active = pip.activeScreenId === key;
  const busy = pip.busyScreenId === key;
  const ready = pip.readyScreenId === key;
  const anyBusy = !!pip.busyScreenId;
  const style = compact ? { padding: '4px 10px', fontSize: '12px' } : undefined;

  if (!SUPPORTED) {
    return (
      <button
        type="button"
        id={id}
        style={style}
        disabled
        title="当前浏览器不支持系统画中画（可改用小窗预览）"
      >
        画中画
      </button>
    );
  }

  const label = busy ? '取消启动…' : active ? '关闭画中画' : ready ? '弹出画中画' : '画中画';
  const tip = busy
    ? '画中画正在连接首帧，点击可立即取消'
    : active
      ? '关闭系统画中画浮窗（关闭后自动停止推流）'
      : ready
        ? '画面已就绪，点击弹出系统画中画浮窗'
        : '弹出系统置顶画中画浮窗：仅画面、只读观看，关闭浮窗即自动停止推流';

  const baseCls = variant === 'secondary' ? '' : 'primary';
  return (
    <button
      type="button"
      id={id}
      class={active || busy ? 'pip-on' : ready ? `${baseCls || 'primary'} pip-ready`.trim() : baseCls || undefined}
      style={style}
      aria-pressed={active ? 'true' : 'false'}
      aria-busy={busy ? 'true' : undefined}
      disabled={(disabled && !active && !busy) || (anyBusy && !busy && !active)}
      title={tip}
      onClick={() => {
        // Must stay synchronous up to toggleDirectScreenPip(): the ready-state branch calls
        // requestPictureInPicture() inside this click's transient user activation.
        void toggleDirectScreenPip(screenId, title, onStatus);
      }}
    >
      {label}
    </button>
  );
}
