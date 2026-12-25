// Pure, zero-DOM fMP4 / MSE player policy functions shared across admin direct PiP and tests.

export function codecFamily(codec) {
  return String(codec || '').split('.')[0].toLowerCase();
}

/**
 * Returns true if two codec strings belong to the same H.264 profile (differing only in `level_idc`,
 * e.g. `avc1.4d401f` <-> `avc1.4d4028` when VideoToolbox `Main_AutoLevel` resizes a window).
 * Same-profile level changes can append a new `ftyp+moov` in-band without `changeType()` / `remove()`.
 */
export function isSameProfileLevelOnlyChange(prevCodec, nextCodec) {
  if (!prevCodec || !nextCodec || prevCodec === nextCodec) return false;
  const a = String(prevCodec).toLowerCase();
  const b = String(nextCodec).toLowerCase();
  if (/^avc1\.[0-9a-f]{6}$/.test(a) && /^avc1\.[0-9a-f]{6}$/.test(b)) {
    return a.slice(0, 9) === b.slice(0, 9);
  }
  return false;
}

/**
 * Decide how to react to a server `init` JSON metadata message.
 * @returns {{ action: 'reset_ms' | 'soft_reset_sb' | 'in_band_resize' | 'noop', dimsKey: string, nextEpoch: number | null }}
 */
export function decideInitAction(meta, cur) {
  const dimsKey = `${meta.width || 0}x${meta.height || 0}`;
  const hasNewEpoch = typeof meta.epoch === 'number';
  const epochChanged = hasNewEpoch && cur.epoch !== null && meta.epoch !== cur.epoch;
  const nextEpoch = hasNewEpoch ? meta.epoch : cur.epoch;
  const levelOnlyChange = isSameProfileLevelOnlyChange(cur.codec, meta.codec);
  const codecChanged = cur.codec !== meta.codec && !levelOnlyChange;
  const dimsChanged = cur.dims !== dimsKey;
  const timelineReset = !!cur.needsTimelineReset || epochChanged || !!meta.reset;

  if (!cur.hasMediaSource) {
    return { action: 'reset_ms', dimsKey, nextEpoch };
  }
  if (cur.pipOpen) {
    if (timelineReset || codecChanged) {
      return { action: 'soft_reset_sb', dimsKey, nextEpoch };
    }
    if (dimsChanged || levelOnlyChange) {
      return { action: 'in_band_resize', dimsKey, nextEpoch };
    }
    return { action: 'noop', dimsKey, nextEpoch };
  }
  if (codecChanged || timelineReset || dimsChanged || levelOnlyChange) {
    return { action: 'reset_ms', dimsKey, nextEpoch };
  }
  return { action: 'noop', dimsKey, nextEpoch };
}

function findActiveGopStart(idrStartTimes, effTime) {
  for (let i = idrStartTimes.length - 1; i >= 0; i--) {
    if (idrStartTimes[i] <= effTime + 0.05) return idrStartTimes[i];
  }
  return null;
}

function computeHistoryEvictEnd(start, end, effTime, lastIdrBufferedTime, idrStartTimes) {
  if (Array.isArray(idrStartTimes) && idrStartTimes.length > 0) {
    const activeGopStart = findActiveGopStart(idrStartTimes, effTime);
    if (activeGopStart !== null && activeGopStart > start + 0.25) {
      return Math.min(effTime - 1.2, activeGopStart - 0.15);
    }
    return end - start > 30.0 ? effTime - 1.2 : 0;
  }
  if (lastIdrBufferedTime > start + 0.1 && lastIdrBufferedTime <= effTime) {
    return Math.min(effTime - 1.2, lastIdrBufferedTime - 0.05);
  }
  return lastIdrBufferedTime === 0 || end - start > 30.0 ? effTime - 1.2 : 0;
}

function computeEvictRange(start, effRangeStart, end, effTime, lastIdrBufferedTime, idrStartTimes) {
  if (effRangeStart > start + 0.5 && effTime >= effRangeStart) {
    const gapEvictEnd = Math.min(effRangeStart - 0.05, effTime - 0.05);
    return gapEvictEnd > start + 0.1 ? [start, gapEvictEnd] : null;
  }
  if (end - start <= 9.5 || effTime - start <= 3.0) {
    return null;
  }
  const removeEnd = computeHistoryEvictEnd(start, end, effTime, lastIdrBufferedTime, idrStartTimes);
  return removeEnd > start + 0.5 ? [start, removeEnd] : null;
}

/**
 * Compute live-edge chase rate / hard seek, playback resume, and IDR-aligned history eviction.
 */
export function computeChasePlan({
  start,
  end,
  lastRangeStart = start,
  currentTime,
  playbackRate = 1.0,
  lastIdrBufferedTime = 0,
  idrStartTimes,
  paused = false,
  userPaused = false,
  forceSeek = false,
}) {
  const effRangeStart = typeof lastRangeStart === 'number' && lastRangeStart >= start ? lastRangeStart : start;
  const lag = end - currentTime;
  let nextRate = playbackRate;
  let seekTo = null;
  let needIdr = false;

  // `forceSeek` handles the `(end, end + 0.12]` dead zone right after a soft reset on a static screen
  // where `tfdt=0` has only one IDR frame (`[0, 0.033]`) and `currentTime` was e.g. `0.15s`.
  // `currentTime < effRangeStart` jumps cleanly across multi-range MSE gaps (e.g. `[[0, 0.22], [0.95, 1.15]]`)
  // instead of stalling inside an empty hole between ranges; `currentTime > end + 0.12` clamps static-screen
  // clock runaway on macOS ScreenCaptureKit before the compositor blanks out.
  if (forceSeek || currentTime < effRangeStart || currentTime > end + 0.12 || lag > 1.0) {
    nextRate = 1.0;
    seekTo = Math.max(effRangeStart, end - 0.05);
    if (lag > 1.0) needIdr = true;
  } else if (lag > 0.45) {
    nextRate = 1.25;
  } else if (lag > 0.25) {
    nextRate = 1.12;
  } else if (lag > 0.12) {
    nextRate = 1.05;
  } else if (lag <= 0.10) {
    nextRate = 1.0;
  }

  const effTime = seekTo !== null ? seekTo : currentTime;
  const evictRange = computeEvictRange(
    start,
    effRangeStart,
    end,
    effTime,
    lastIdrBufferedTime,
    idrStartTimes,
  );

  return {
    nextRate,
    seekTo,
    needIdr,
    shouldPlay: paused && !userPaused,
    evictRange,
  };
}

/**
 * Enqueue a binary segment (kind 1 = init, 2 = IDR, 3 = P-frame) with IDR gating and backlog cap.
 */
export function enqueueMediaSegment(queue, kind, payload, awaitingIdr, maxMediaBacklog = 16) {
  if (kind === 1) {
    return {
      queue: [...queue, { kind: 1, payload }],
      awaitingIdr,
      needIdr: false,
      dropped: false,
    };
  }
  if (kind !== 2 && kind !== 3) {
    return { queue, awaitingIdr, needIdr: false, dropped: true };
  }
  if (kind === 3 && awaitingIdr) {
    return { queue, awaitingIdr: true, needIdr: true, dropped: true };
  }
  let nextQueue = queue;
  let nextAwaiting = awaitingIdr;
  if (kind === 2) {
    const prevMediaBacklog = queue.reduce((n, item) => n + (item.kind === 1 ? 0 : 1), 0);
    const hasQueuedInit = queue.some((item) => item.kind === 1);
    nextAwaiting = false;
    // Flush stale queued media frames only when recovering from an IDR wait, crossing an init
    // segment, or draining a >=4 frame backlog; keep 1-3 contiguous P-frames queued during normal
    // TCP bursts so incoming IDRs never punch a single-frame gap into `video.buffered`.
    if (awaitingIdr || hasQueuedInit || prevMediaBacklog >= 4) {
      nextQueue = queue.filter((item) => item.kind === 1);
    }
  }
  const mediaBacklog = nextQueue.reduce((n, item) => n + (item.kind === 1 ? 0 : 1), 0);
  if (mediaBacklog >= maxMediaBacklog) {
    return {
      queue: nextQueue.filter((item) => item.kind === 1),
      awaitingIdr: true,
      needIdr: true,
      dropped: true,
    };
  }
  return {
    queue: [...nextQueue, { kind, payload }],
    awaitingIdr: nextAwaiting,
    needIdr: false,
    dropped: false,
  };
}

/**
 * Recover from SourceBuffer `QuotaExceededError`: preserve init segments, drop media backlog,
 * request a fresh IDR, and evict only history safely behind the current playback position.
 */
export function planQuotaRecovery(queue, failedItem, bufferedStart, bufferedEnd, currentTime) {
  const nextQueue = queue.filter((item) => item.kind === 1);
  if (failedItem && failedItem.kind === 1) {
    nextQueue.unshift(failedItem);
  }
  let removeRange = null;
  if (
    typeof bufferedStart === 'number' &&
    typeof bufferedEnd === 'number' &&
    bufferedEnd > bufferedStart
  ) {
    const removeEnd = Math.min(bufferedEnd - 0.5, currentTime - 0.2);
    if (removeEnd > bufferedStart + 0.1) {
      removeRange = [bufferedStart, removeEnd];
    }
  }
  return {
    queue: nextQueue,
    awaitingIdr: true,
    needIdr: true,
    removeRange,
  };
}
