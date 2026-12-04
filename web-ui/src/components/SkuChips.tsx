export interface ChipOption<T extends string | number = string> {
  value: T;
  label: string;
  title?: string;
  disabled?: boolean;
  okStyle?: boolean;
}

interface SkuChipsProps<T extends string | number> {
  id?: string;
  options: ChipOption<T>[];
  selected: T | null | undefined;
  onSelect: (value: T) => void;
  disabled?: boolean;
  className?: string;
}

/**
 * Single source of truth for all selectable option chip groups (enforces AGENTS.md invariants:
 * always mounted inside `.sku-chips`, always binds `.selected` / `.selected-ok` + `aria-pressed`).
 */
export function SkuChips<T extends string | number>({
  id,
  options,
  selected,
  onSelect,
  disabled = false,
  className = '',
}: SkuChipsProps<T>) {
  return (
    <div id={id} class={`sku-chips${className ? ` ${className}` : ''}`}>
      {options.map((opt) => {
        const isSelected = selected === opt.value;
        const selCls = isSelected ? (opt.okStyle ? ' selected-ok' : ' selected') : '';
        return (
          <button
            key={String(opt.value)}
            type="button"
            class={`sku-chip${selCls}`}
            aria-pressed={isSelected ? 'true' : 'false'}
            disabled={disabled || !!opt.disabled}
            title={opt.title}
            onClick={() => onSelect(opt.value)}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
