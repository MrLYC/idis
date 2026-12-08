import type { JSX } from 'preact';
import type { ScreenOptionGroup } from '../utils/screenOptions';

interface ScreenSelectProps {
  id?: string;
  className?: string;
  value: string;
  groups: ScreenOptionGroup[];
  fallbackLabel?: string;
  disabled?: boolean;
  title?: string;
  ariaLabel?: string;
  style?: JSX.CSSProperties;
  dataAttrs?: Record<string, string | number>;
  onChange: (nextValue: string, el: HTMLSelectElement) => void;
}

export function ScreenSelect({
  id,
  className,
  value,
  groups,
  fallbackLabel,
  disabled,
  title,
  ariaLabel,
  style,
  dataAttrs,
  onChange,
}: ScreenSelectProps) {
  const hasValue = groups.some((g) => g.options.some((o) => o.value === value));

  return (
    <select
      id={id}
      class={className}
      value={value}
      disabled={disabled}
      title={title}
      aria-label={ariaLabel}
      style={style}
      {...(dataAttrs || {})}
      onChange={(e) => {
        const el = e.currentTarget as HTMLSelectElement;
        onChange(el.value, el);
      }}
    >
      {groups.map((grp) => (
        <optgroup key={grp.label} label={grp.label}>
          {grp.options.map((o) => (
            <option key={o.value} value={o.value} disabled={o.disabled}>
              {o.label}
            </option>
          ))}
        </optgroup>
      ))}
      {!hasValue && value && (
        <option value={value}>{fallbackLabel || value}</option>
      )}
    </select>
  );
}
