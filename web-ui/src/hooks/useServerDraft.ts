import { useCallback, useEffect, useRef, useState } from 'preact/hooks';

export interface ServerDraft<T> {
  draft: T;
  dirty: boolean;
  setDraft: (updater: T | ((prev: T) => T)) => void;
  patchDraft: (partial: Partial<T>) => void;
  reset: () => void;
  markSaved: (nextServer?: T) => void;
}

/**
 * Unified server-synced form draft hook.
 * Eliminates all `document.activeElement !== inp` polling clobber bugs:
 * - While `dirty === false`, background polls keep `draft` seamlessly synchronized with `serverValue`.
 * - Once the user edits any field (`dirty === true`), background polls NEVER overwrite `draft`
 *   even after the user blurs the input or moves focus to another control / Save button.
 * - `markSaved()` or `reset()` clears `dirty` cleanly.
 */
export function useServerDraft<T>(serverValue: T): ServerDraft<T> {
  const [draft, setDraftState] = useState<T>(serverValue);
  const [dirty, setDirty] = useState(false);
  const serverSig = JSON.stringify(serverValue);
  const lastSyncedSig = useRef(serverSig);

  useEffect(() => {
    if (!dirty && serverSig !== lastSyncedSig.current) {
      lastSyncedSig.current = serverSig;
      setDraftState(serverValue);
    }
  }, [dirty, serverSig]);

  const setDraft = useCallback((updater: T | ((prev: T) => T)) => {
    setDirty(true);
    setDraftState(updater);
  }, []);

  const patchDraft = useCallback((partial: Partial<T>) => {
    setDirty(true);
    setDraftState((prev) => ({ ...prev, ...partial }));
  }, []);

  const reset = useCallback(() => {
    lastSyncedSig.current = serverSig;
    setDirty(false);
    setDraftState(serverValue);
  }, [serverSig, serverValue]);

  const markSaved = useCallback((nextServer?: T) => {
    if (nextServer !== undefined) {
      lastSyncedSig.current = JSON.stringify(nextServer);
      setDraftState(nextServer);
    } else {
      lastSyncedSig.current = serverSig;
    }
    setDirty(false);
  }, [serverSig]);

  return { draft, dirty, setDraft, patchDraft, reset, markSaved };
}
