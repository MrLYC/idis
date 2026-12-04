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
 * - While `dirty === false`, incoming server updates synchronize `draft` seamlessly.
 * - After `markSaved(saved)`, keeps `draft = saved` without reverting back to the stale pre-refresh
 *   `serverValue` on the immediate render; only resyncs once `serverValue` actually changes again
 *   or when `resetGen` increments (e.g. preset apply / YAML save / reload / reset).
 * - Automatically clears `dirty` if the user edits `draft` back to match `serverValue`.
 */
export function useServerDraft<T>(serverValue: T, resetGen = 0): ServerDraft<T> {
  const [draft, setDraftState] = useState<T>(serverValue);
  const [dirty, setDirty] = useState(false);
  const serverSig = JSON.stringify(serverValue);
  const prevServerSigRef = useRef(serverSig);
  const prevResetGenRef = useRef(resetGen);

  useEffect(() => {
    const genChanged = resetGen !== prevResetGenRef.current;
    const serverChanged = serverSig !== prevServerSigRef.current;
    prevResetGenRef.current = resetGen;
    prevServerSigRef.current = serverSig;

    if (genChanged) {
      setDirty(false);
      setDraftState(serverValue);
      return;
    }
    if (!dirty && serverChanged) {
      setDraftState(serverValue);
    }
  }, [dirty, serverSig, resetGen]);

  const setDraft = useCallback((updater: T | ((prev: T) => T)) => {
    setDraftState((prev) => {
      const next = typeof updater === 'function' ? (updater as (p: T) => T)(prev) : updater;
      setDirty(JSON.stringify(next) !== serverSig);
      return next;
    });
  }, [serverSig]);

  const patchDraft = useCallback((partial: Partial<T>) => {
    setDraftState((prev) => {
      const next = { ...prev, ...partial };
      setDirty(JSON.stringify(next) !== serverSig);
      return next;
    });
  }, [serverSig]);

  const reset = useCallback(() => {
    prevServerSigRef.current = serverSig;
    setDirty(false);
    setDraftState(serverValue);
  }, [serverSig, serverValue]);

  const markSaved = useCallback((nextServer?: T) => {
    prevServerSigRef.current = serverSig;
    if (nextServer !== undefined) {
      setDraftState(nextServer);
    }
    setDirty(false);
  }, [serverSig]);

  return { draft, dirty, setDraft, patchDraft, reset, markSaved };
}
