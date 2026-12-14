import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';

export interface RowActionItem {
  id: string;
  label: string;
  title?: string;
  badge?: string;
  danger?: boolean;
  active?: boolean;
  disabled?: boolean;
  confirmLabel?: string;
  dividerBefore?: boolean;
  onSelect: () => void | Promise<void>;
}

interface RowActionMenuProps {
  items: RowActionItem[];
  ariaLabel?: string;
  disabled?: boolean;
}

function computeMenuPosition(
  triggerRect: DOMRect,
  menuWidth: number,
  menuHeight: number,
): { top: number; left: number } {
  const pad = 8;
  const gap = 4;
  const vw = window.innerWidth;
  const vh = window.innerHeight;

  let left = triggerRect.right - menuWidth;
  if (left + menuWidth > vw - pad) left = vw - pad - menuWidth;
  if (left < pad) left = pad;

  const fitsBelow = triggerRect.bottom + gap + menuHeight <= vh - pad;
  const fitsAbove = triggerRect.top - gap - menuHeight >= pad;
  const top = fitsBelow
    ? triggerRect.bottom + gap
    : fitsAbove
      ? triggerRect.top - gap - menuHeight
      : Math.max(pad, vh - pad - menuHeight);

  return { top: Math.round(top), left: Math.round(left) };
}

function buildItemClass(item: RowActionItem, armed: boolean): string {
  const cls = ['row-menu-item'];
  if (item.danger) cls.push('danger');
  if (item.active && !item.danger) cls.push('active');
  if (armed) cls.push('armed-confirm');
  return cls.join(' ');
}

export function RowActionMenu({ items, ariaLabel, disabled = false }: RowActionMenuProps) {
  const [open, setOpen] = useState(false);
  const [armedId, setArmedId] = useState<string | null>(null);
  const [pos, setPos] = useState<{ top: number; left: number }>({ top: 0, left: 0 });
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const armTimerRef = useRef<number | null>(null);

  const clearArmTimer = () => {
    if (armTimerRef.current !== null) {
      window.clearTimeout(armTimerRef.current);
      armTimerRef.current = null;
    }
  };

  const closeMenu = () => {
    clearArmTimer();
    setArmedId(null);
    setOpen(false);
  };

  useEffect(() => () => clearArmTimer(), []);

  useLayoutEffect(() => {
    if (!open || !triggerRef.current || !menuRef.current) return;
    const tr = triggerRef.current.getBoundingClientRect();
    const mr = menuRef.current.getBoundingClientRect();
    setPos(computeMenuPosition(tr, mr.width, mr.height));
  }, [open, items.length]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (!target) return;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) return;
      closeMenu();
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeMenu();
        triggerRef.current?.focus();
      }
    };
    const onViewportMove = (e: Event) => {
      const target = e.target as Node | null;
      if (target && menuRef.current?.contains(target)) return;
      const tr = triggerRef.current?.getBoundingClientRect();
      const mr = menuRef.current?.getBoundingClientRect();
      if (!tr || !mr || tr.bottom < 0 || tr.top > window.innerHeight) {
        closeMenu();
        return;
      }
      setPos(computeMenuPosition(tr, mr.width, mr.height));
    };
    document.addEventListener('pointerdown', onPointerDown, true);
    document.addEventListener('keydown', onKeyDown);
    window.addEventListener('resize', onViewportMove);
    window.addEventListener('scroll', onViewportMove, true);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown, true);
      document.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('resize', onViewportMove);
      window.removeEventListener('scroll', onViewportMove, true);
    };
  }, [open]);

  const toggleOpen = () => {
    if (disabled || items.length === 0) return;
    if (open) {
      closeMenu();
      return;
    }
    const tr = triggerRef.current?.getBoundingClientRect();
    if (tr) {
      setPos(computeMenuPosition(tr, 176, items.length * 34 + 12));
    }
    setOpen(true);
  };

  const handleSelect = (item: RowActionItem) => {
    if (item.disabled) return;
    if (item.confirmLabel && armedId !== item.id) {
      clearArmTimer();
      setArmedId(item.id);
      armTimerRef.current = window.setTimeout(() => {
        setArmedId(null);
        armTimerRef.current = null;
      }, 4000);
      return;
    }
    closeMenu();
    void item.onSelect();
  };

  return (
    <span class="row-menu-wrap">
      <button
        ref={triggerRef}
        type="button"
        class="row-menu-trigger"
        aria-haspopup="menu"
        aria-expanded={open ? 'true' : 'false'}
        aria-label={ariaLabel || '更多操作'}
        title="更多操作"
        disabled={disabled || items.length === 0}
        onClick={toggleOpen}
      >
        <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
          <circle cx="3" cy="8" r="1.4" />
          <circle cx="8" cy="8" r="1.4" />
          <circle cx="13" cy="8" r="1.4" />
        </svg>
      </button>
      {open && (
        <div
          ref={menuRef}
          class="row-menu-popup"
          role="menu"
          style={{ top: `${pos.top}px`, left: `${pos.left}px` }}
        >
          {items.map((item, idx) => {
            const armed = armedId === item.id && !!item.confirmLabel;
            return (
              <div key={item.id}>
                {idx > 0 && item.dividerBefore && <div class="row-menu-divider" role="separator" />}
                <button
                  type="button"
                  role="menuitem"
                  class={buildItemClass(item, armed)}
                  data-action-id={item.id}
                  data-armed={armed ? '1' : undefined}
                  disabled={item.disabled}
                  title={item.title}
                  onClick={() => handleSelect(item)}
                >
                  <span>{armed ? item.confirmLabel : item.label}</span>
                  {!armed && item.badge && <span class="row-menu-badge">{item.badge}</span>}
                </button>
              </div>
            );
          })}
        </div>
      )}
    </span>
  );
}
