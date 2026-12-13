import { useEffect, useState } from 'preact/hooks';
import {
  createDirectPipController,
  type DirectPipState,
  type DirectPipStatusCb,
} from '../player/directPipController.mjs';
import { recordClientFault } from './clientDiagnostics';

export type { DirectPipState };

const defaultController = createDirectPipController({
  onFault: (kind: string, summary: string, detail = '') => {
    if (kind === 'pip_black_frame') {
      recordClientFault('pip_black_frame', summary, detail);
    } else if (kind === 'pip_close_failed') {
      recordClientFault('pip_close_failed', summary, detail);
    } else if (kind === 'mse_stall') {
      recordClientFault('mse_stall', summary, detail);
    } else if (kind === 'mse_error') {
      recordClientFault('mse_error', summary, detail);
    } else if (kind === 'sourcebuffer_error') {
      recordClientFault('sourcebuffer_error', summary, detail);
    } else if (kind === 'quota_exceeded') {
      recordClientFault('quota_exceeded', summary, detail);
    } else if (kind === 'ws_error') {
      recordClientFault('ws_error', summary, detail);
    } else {
      recordClientFault('pip_error', summary, detail);
    }
  },
});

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
    // Report genuine PiP startup/WS/stream errors, while ignoring expected lifecycle/UX notices
    // (host screen lock, gesture expiry prompt, unsupported browser, minimized window hint).
    const benignNotice = /(已锁屏|请再点一次|请点击|暂不支持|已最小化|其他桌面|已暂停)/.test(text);
    if (kind === 'err' || (kind === 'warn' && !benignNotice)) {
      recordClientFault('pip_error', '管理端画中画启动或推流失败', text);
    }
    onStatus?.(text, kind);
  };
  return defaultController.toggleDirectScreenPip(screenId, titleFallback, wrappedStatus);
}

export function closeDirectPip(): Promise<void> {
  return defaultController.closeDirectPip();
}
