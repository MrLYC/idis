import type { JSX } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';

interface ConfirmButtonProps {
  id?: string;
  label: string;
  confirmLabel: string;
  busyLabel?: string;
  className?: string;
  disabled?: boolean;
  title?: string;
  style?: JSX.CSSProperties;
  onConfirm: () => void | Promise<void>;
}

/** Two-step armed confirmation button (auto-disarms after 3.5s) with async busy guard. */
export function ConfirmButton({
  id,
  label,
  confirmLabel,
  busyLabel = '处理中…',
  className = 'danger',
  disabled = false,
  title,
  style,
  onConfirm,
}: ConfirmButtonProps) {
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const handleClick = async () => {
    if (busy || disabled) return;
    if (!armed) {
      setArmed(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        setArmed(false);
        timerRef.current = null;
      }, 3500);
      return;
    }
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setArmed(false);
    setBusy(true);
    try {
      await onConfirm();
    } finally {
      setBusy(false);
    }
  };

  // Never downgrade a red danger button to yellow warn when armed; always escalate danger emphasis.
  const armedClass = className === 'danger' ? 'danger armed-confirm' : 'danger armed-confirm';

  return (
    <button
      id={id}
      type="button"
      class={armed ? armedClass : className}
      disabled={disabled || busy}
      title={title}
      style={style}
      data-armed={armed ? '1' : undefined}
      onClick={() => void handleClick()}
    >
      {busy ? busyLabel : armed ? confirmLabel : label}
    </button>
  );
}
