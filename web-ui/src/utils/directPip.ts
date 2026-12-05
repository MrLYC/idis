import { useEffect, useState } from 'preact/hooks';
import {
  createDirectPipController,
  type DirectPipState,
  type DirectPipStatusCb,
} from '../player/directPipController.mjs';
import { recordClientFault } from './clientDiagnostics';

export type { DirectPipState };

const defaultController = createDirectPipController();

export function getDirectPipState(): DirectPipState {
  return defaultController.getState();
}

export function useDirectPipState(): DirectPipState {
  const [snap, setSnap] = useState<DirectPipState>(defaultController.getState());
  useEffect(() => {
    const unsub = defaultController.subscribe(() => setSnap(defaultController.getState()));
    // Re-sync immediately: an emit may have fired between render and this effect.
    setSnap(defaultController.getState());
    return unsub;
  }, []);
  return snap;
}

export function isDirectVideoPipSupported(): boolean {
  return defaultController.isDirectVideoPipSupported();
}

export function toggleDirectScreenPip(
  screenId: string | null,
  titleFallback: string,
  onStatus?: DirectPipStatusCb,
): Promise<void> {
  const wrappedStatus: DirectPipStatusCb = (text, kind) => {
    // directPipController reports failure states (decode/SourceBuffer/WS/unsupported) with 'warn' or 'err'.
    if (kind === 'err' || kind === 'warn') {
      recordClientFault('pip_error', '管理端画中画启动或推流失败', text);
    }
    onStatus?.(text, kind);
  };
  return defaultController.toggleDirectScreenPip(screenId, titleFallback, wrappedStatus);
}

export function closeDirectPip(): Promise<void> {
  return defaultController.closeDirectPip();
}
