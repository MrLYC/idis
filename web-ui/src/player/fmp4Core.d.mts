export interface MediaQueueItem {
  kind: number;
  payload: Uint8Array;
}

export interface InitMetaInput {
  codec: string;
  width?: number;
  height?: number;
  epoch?: number;
  reset?: boolean;
}

export interface InitDecisionState {
  hasMediaSource: boolean;
  pipOpen: boolean;
  codec: string | null;
  dims: string | null;
  epoch: number | null;
  needsTimelineReset: boolean;
}

export interface InitDecision {
  action: 'reset_ms' | 'soft_reset_sb' | 'in_band_resize' | 'noop';
  dimsKey: string;
  nextEpoch: number | null;
}

export interface ChasePlanInput {
  start: number;
  end: number;
  lastRangeStart?: number;
  currentTime: number;
  playbackRate?: number;
  lastIdrBufferedTime?: number;
  idrStartTimes?: number[];
  paused?: boolean;
  userPaused?: boolean;
  forceSeek?: boolean;
}

export interface ChasePlan {
  nextRate: number;
  seekTo: number | null;
  needIdr: boolean;
  shouldPlay: boolean;
  evictRange: [number, number] | null;
}

export interface EnqueueResult {
  queue: MediaQueueItem[];
  awaitingIdr: boolean;
  needIdr: boolean;
  dropped: boolean;
}

export interface QuotaRecoveryPlan {
  queue: MediaQueueItem[];
  awaitingIdr: boolean;
  needIdr: boolean;
  removeRange: [number, number] | null;
}

export function codecFamily(codec: string | null | undefined): string;
export function decideInitAction(meta: InitMetaInput, cur: InitDecisionState): InitDecision;
export function computeChasePlan(input: ChasePlanInput): ChasePlan;
export function enqueueMediaSegment(
  queue: MediaQueueItem[],
  kind: number,
  payload: Uint8Array,
  awaitingIdr: boolean,
  maxMediaBacklog?: number,
): EnqueueResult;
export function planQuotaRecovery(
  queue: MediaQueueItem[],
  failedItem: MediaQueueItem | null,
  bufferedStart: number | null,
  bufferedEnd: number | null,
  currentTime: number,
): QuotaRecoveryPlan;
