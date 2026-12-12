import { useEffect, useRef, useState } from 'preact/hooks';

interface InlineRenameProps {
  value: string;
  editable?: boolean;
  maxLength?: number;
  inputAttr: string;
  slotClassName?: string;
  cellClassName?: string;
  tooltip?: string;
  dataAttrs?: Record<string, string | number>;
  as?: 'strong' | 'span' | 'td';
  onSave: (newName: string) => Promise<boolean>;
}

/**
 * Unified double-click-to-rename primitive across Presets, Trusted Devices, and Virtual Displays.
 * Never renders a separate "改名" button; handles Enter / Escape / CJK IME composition cleanly.
 */
export function InlineRename({
  value,
  editable = true,
  maxLength = 64,
  inputAttr,
  slotClassName = '',
  cellClassName = '',
  tooltip,
  dataAttrs = {},
  as = 'strong',
  onSave,
}: InlineRenameProps) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);
  const [saving, setSaving] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (editing && inputRef.current) {
      try {
        window.getSelection?.()?.removeAllRanges?.();
      } catch {
        // ignore
      }
      inputRef.current.focus();
      inputRef.current.select();
    }
  }, [editing]);

  const startEdit = () => {
    if (!editable || editing) return;
    setDraft(value);
    setEditing(true);
  };

  const cancel = () => {
    if (saving) return;
    setEditing(false);
    setDraft(value);
  };

  const submit = async () => {
    if (saving) return;
    const trimmed = draft.trim();
    if (!trimmed || trimmed === value.trim()) {
      if (!trimmed) {
        await onSave(trimmed);
        return;
      }
      setEditing(false);
      return;
    }
    setSaving(true);
    try {
      const ok = await onSave(trimmed);
      if (ok) setEditing(false);
    } finally {
      setSaving(false);
    }
  };

  const extraProps: Record<string, unknown> = { ...dataAttrs };
  if (editing) {
    const inpAttrObj: Record<string, string> = { [inputAttr]: '1' };
    const editor = (
      <span class="inline-rename-row" data-inline-rename-host="1">
        <input
          ref={inputRef}
          type="text"
          maxLength={maxLength}
          value={draft}
          disabled={saving}
          {...inpAttrObj}
          onInput={(e) => setDraft((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={(e) => {
            if (e.isComposing || e.keyCode === 229) return;
            if (e.key === 'Enter') {
              e.preventDefault();
              void submit();
            } else if (e.key === 'Escape') {
              e.preventDefault();
              cancel();
            }
          }}
        />
        <button type="button" class="primary" disabled={saving} onClick={() => void submit()}>
          保存
        </button>
        <button type="button" disabled={saving} onClick={cancel}>
          取消
        </button>
      </span>
    );
    if (as === 'td') {
      return <td class={cellClassName} {...extraProps}>{editor}</td>;
    }
    return editor;
  }

  const cls = `${slotClassName}${editable ? ' editable-name' : ''}`.trim();
  const title = tooltip ?? (editable ? '双击或按 Enter 改名' : undefined);
  const kbdProps = editable
    ? {
        tabIndex: 0,
        role: 'button' as const,
        'aria-label': `${value}（双击或按 Enter 改名）`,
        onKeyDown: (e: KeyboardEvent) => {
          if (e.key === 'Enter' || e.key === 'F2') {
            e.preventDefault();
            startEdit();
          }
        },
      }
    : {};
  if (as === 'td') {
    return (
      <td class={cellClassName} title={title} onDblClick={startEdit} {...extraProps}>
        <span class={cls} {...kbdProps}>{value}</span>
      </td>
    );
  }
  if (as === 'span') {
    return (
      <span class={cls} title={title} onDblClick={startEdit} {...kbdProps} {...extraProps}>
        {value}
      </span>
    );
  }
  return (
    <strong class={cls} title={title} onDblClick={startEdit} {...kbdProps} {...extraProps}>
      {value}
    </strong>
  );
}
