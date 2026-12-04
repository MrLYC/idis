import { useEffect, useState } from 'preact/hooks';
import {
  createDirectPipController,
  type DirectPipState,
  type DirectPipStatusCb,
} from '../player/directPipController.mjs';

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
  return defaultController.toggleDirectScreenPip(screenId, titleFallback, onStatus);
}

export function closeDirectPip(): Promise<void> {
  return defaultController.closeDirectPip();
}
