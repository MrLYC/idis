export interface DirectPipState {
  activeScreenId: string | null;
  busyScreenId: string | null;
  readyScreenId: string | null;
  label: string;
}

export type DirectPipStatusKind = 'ok' | 'err' | 'warn' | 'info';
export type DirectPipStatusCb = (text: string, kind: DirectPipStatusKind) => void;

export interface DirectPipController {
  getState(): DirectPipState;
  subscribe(fn: () => void): () => void;
  isDirectVideoPipSupported(): boolean;
  toggleDirectScreenPip(
    screenId: string | null,
    titleFallback: string,
    onStatus?: DirectPipStatusCb,
  ): Promise<void>;
  closeDirectPip(): Promise<void>;
}

export function createDirectPipController(deps?: Record<string, unknown>): DirectPipController;
