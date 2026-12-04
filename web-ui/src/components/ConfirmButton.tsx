import { useEffect, useRef, useState } from 'preact/hooks';

interface ConfirmButtonProps {
  label: string;
  confirmLabel: string;
  className?: string;
  disabled?: boolean;
  title?: string;
  onConfirm: () => void | Promise<void>;
}

/** Two-step armed confirmation button (auto-disarms after 3.5s) for destructive actions. */
export function ConfirmButton({
  label,
  confirmLabel,
  className = 'danger',
  disabled = false,
  title,
  onConfirm,
}: ConfirmButtonProps) {
  const [armed, setArmed] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const handleClick = () => {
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
    void onConfirm();
  };

  return (
    <button
      type="button"
      class={armed ? 'danger' : className}
      disabled={disabled}
      title={title}
      data-armed={armed ? '1' : undefined}
      onClick={handleClick}
    >
      {armed ? confirmLabel : label}
    </button>
  );
}
