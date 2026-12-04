import { createContext } from 'preact';
import { useCallback, useContext, useRef, useState } from 'preact/hooks';
import type { ComponentChildren } from 'preact';

export type ToastKind = 'info' | 'ok' | 'warn' | 'err';

interface ToastItem {
  id: number;
  text: string;
  kind: ToastKind;
}

type ShowToastFn = (text: string, kind?: ToastKind) => void;

const ToastContext = createContext<ShowToastFn>(() => {});

export function ToastProvider({ children }: { children: ComponentChildren }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(1);

  const showToast = useCallback<ShowToastFn>((text, kind = 'info') => {
    if (!text) return;
    const id = nextId.current++;
    setItems((prev) => [...prev.slice(-2), { id, text, kind }]);
    window.setTimeout(() => {
      setItems((prev) => prev.filter((item) => item.id !== id));
    }, 2800);
  }, []);

  return (
    <ToastContext.Provider value={showToast}>
      {children}
      <div class="toast-stack" id="toastStack" aria-live="polite">
        {items.map((item) => (
          <div key={item.id} class={`toast ${item.kind}`}>
            {item.text}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ShowToastFn {
  return useContext(ToastContext);
}
