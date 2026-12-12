import type { ComponentChildren } from 'preact';

interface CollapsibleCardProps {
  id?: string;
  className?: string;
  title: ComponentChildren;
  actions?: ComponentChildren;
  open?: boolean;
  defaultOpen?: boolean;
  onToggle?: (open: boolean) => void;
  children: ComponentChildren;
}

/**
 * Unified collapsible card container used across all workspace tabs.
 * Defaults to expanded (`open`) so no section is hidden on first view, while allowing
 * users to fold any card header without interactive header controls toggling collapse state.
 */
export function CollapsibleCard({
  id,
  className = '',
  title,
  actions,
  open,
  defaultOpen = true,
  onToggle,
  children,
}: CollapsibleCardProps) {
  const handleSummaryClick = (e: MouseEvent) => {
    const target = e.target as HTMLElement | null;
    // Prevent <button> or .sku-chip clicks inside <summary> from collapsing <details>,
    // while keeping native activation intact for <input>, <select>, <label>, and <a>.
    if (target?.closest('button, .sku-chip')) {
      e.preventDefault();
    }
  };

  return (
    <details
      id={id}
      class={`card${className ? ` ${className}` : ''}`}
      open={open !== undefined ? open : defaultOpen}
      onToggle={
        onToggle
          ? (e) => onToggle((e.currentTarget as HTMLDetailsElement).open)
          : undefined
      }
    >
      <summary onClick={handleSummaryClick}>
        <span class="summary-title">{title}</span>
        {actions && <span class="summary-actions">{actions}</span>}
      </summary>
      {children}
    </details>
  );
}
