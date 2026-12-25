import {
  codecFamily,
  computeChasePlan,
  decideInitAction,
  enqueueMediaSegment,
  planQuotaRecovery,
} from './fmp4Core.mjs';

const FIRST_FRAME_TIMEOUT_MS = 6000;
const READY_IDLE_TIMEOUT_MS = 20000;
const WS_SILENCE_TIMEOUT_MS = 45000;
const RECOVERY_HINT = '可改用预览窗';

function normalizeKey(screenId) {
  const s = (screenId || '').trim();
  return !s || s.toLowerCase() === 'default' ? 'default' : s;
}

function mimeFor(codec) {
  return `video/mp4; codecs="${codec}"`;
}

function resolvePipGlobals(deps) {
  const win = deps.window || (typeof window !== 'undefined' ? window : null);
  const doc = deps.document || (typeof document !== 'undefined' ? document : null);
  const nav = deps.navigator || (typeof navigator !== 'undefined' ? navigator : null);
  const urlApi = deps.URL || (typeof URL !== 'undefined' ? URL : null);
  const WsCtor = deps.WebSocket || (typeof WebSocket !== 'undefined' ? WebSocket : null);
  const nowFn = deps.now || (() => Date.now());
  const setTimer = deps.setTimeout || ((fn, ms) => win.setTimeout(fn, ms));
  const clearTimer = deps.clearTimeout || ((id) => win.clearTimeout(id));
  const getLocation = deps.getLocation || (() => win.location);
  return { win, doc, nav, urlApi, WsCtor, nowFn, setTimer, clearTimer, getLocation };
}

function createPipContext(deps) {
  const globals = resolvePipGlobals(deps);
  return {
    deps,
    ...globals,
    firstFrameTimeoutMs: deps.firstFrameTimeoutMs ?? FIRST_FRAME_TIMEOUT_MS,
    readyIdleTimeoutMs: deps.readyIdleTimeoutMs ?? READY_IDLE_TIMEOUT_MS,
    webkitVerifyMs: deps.webkitVerifyMs ?? 600,
    onFault: typeof deps.onFault === 'function' ? deps.onFault : null,

    listeners: new Set(),
    state: { activeScreenId: null, busyScreenId: null, readyScreenId: null, label: '' },

    videoEl: null,
    ws: null,
    mediaSource: null,
    sourceBuffer: null,
    sbQueue: [],
    pendingInit: null,
    currentCodec: null,
    currentDims: null,
    currentEpoch: null,
    awaitingIdr: true,
    lastAppendedKind: 0,
    lastIdrBufferedTime: 0,
    idrStartTimes: [],
    pendingIdrStartHint: 0,
    pendingIdrPrevRanges: 0,
    lastNeedIdrAt: 0,
    streamGen: 0,
    pendingAttempt: null,
    pendingScreenKey: null,
    pendingLabel: '',
    switchingScreen: false,
    userClosedDuringSwitch: false,
    needsTimelineReset: false,
    deferredSoftResetCodec: null,
    pendingSeekAfterReset: false,
    userPaused: false,
    readyExpiryTimer: 0,
    wsWatchdogTimer: 0,
    liveGuardTimer: 0,
    lastWsActivityAt: 0,
    lastStallFaultAt: 0,
    lastBlackFrameFaultAt: 0,
    mediaAppendsSincePip: 0,
    noFrameTicks: 0,
    frozenDecodeTicks: 0,
    lastObservedDecoded: -1,
    lastObservedAppends: 0,
    statusCb: null,
    pageHideBound: false,
  };
}

function emitFault(ctx, kind, summary, detail = '') {
  if (!ctx.onFault) return;
  try {
    ctx.onFault(kind, summary, detail);
  } catch {
    // ignore fault reporter error
  }
}

function emitState(ctx, next) {
  ctx.state = { ...ctx.state, ...next };
  for (const fn of ctx.listeners) fn();
}

function resetUiState(ctx) {
  emitState(ctx, { activeScreenId: null, busyScreenId: null, readyScreenId: null, label: '' });
}

function getMediaSourceCtor(ctx) {
  if (ctx.deps.MediaSource !== undefined) return ctx.deps.MediaSource;
  if (!ctx.win) return undefined;
  return ctx.win.MediaSource || ctx.win.ManagedMediaSource;
}

function isDirectVideoPipSupported(ctx) {
  if (!ctx.doc) return false;
  if (!getMediaSourceCtor(ctx)) return false;
  const htmlVideo = ctx.deps.HTMLVideoElement || (typeof HTMLVideoElement !== 'undefined' ? HTMLVideoElement : null);
  if (!htmlVideo) return false;
  if (ctx.doc.pictureInPictureEnabled !== false && typeof htmlVideo.prototype?.requestPictureInPicture === 'function') {
    return true;
  }
  return typeof htmlVideo.prototype?.webkitSupportsPresentationMode === 'function';
}

function isPipActiveOnVideo(ctx, v) {
  if (!v || !ctx.doc) return false;
  if (ctx.doc.pictureInPictureElement === v) return true;
  return v.webkitPresentationMode === 'picture-in-picture';
}

function hasDecodedFrame(v) {
  if (!v) return false;
  if (v.readyState < 2) return false;
  return v.videoWidth === undefined || v.videoWidth > 0;
}

function clearLiveGuard(ctx) {
  if (ctx.liveGuardTimer) {
    ctx.clearTimer(ctx.liveGuardTimer);
    ctx.liveGuardTimer = 0;
  }
  ctx.noFrameTicks = 0;
  ctx.frozenDecodeTicks = 0;
  ctx.lastObservedDecoded = -1;
  ctx.lastObservedAppends = 0;
}

function checkDecodedFrameProgress(ctx, v, now) {
  const q = typeof v.getVideoPlaybackQuality === 'function' ? v.getVideoPlaybackQuality() : null;
  const decoded = q && typeof q.totalVideoFrames === 'number' ? q.totalVideoFrames : -1;
  if (decoded < 0) return;
  if (ctx.mediaAppendsSincePip > ctx.lastObservedAppends + 4 && decoded === ctx.lastObservedDecoded) {
    ctx.frozenDecodeTicks++;
    if (ctx.frozenDecodeTicks >= 4 && now - ctx.lastBlackFrameFaultAt >= 10000) {
      ctx.lastBlackFrameFaultAt = now;
      emitFault(
        ctx,
        'pip_black_frame',
        '画中画持续收到视频帧但解码停滞',
        `decoded=${decoded} appends=${ctx.mediaAppendsSincePip}`,
      );
      sendNeedIdr(ctx);
    }
  } else {
    ctx.frozenDecodeTicks = 0;
  }
  ctx.lastObservedDecoded = decoded;
  ctx.lastObservedAppends = ctx.mediaAppendsSincePip;
}

function checkLiveGuardHealth(ctx, v) {
  trimAndChaseLive(ctx, v);
  const now = ctx.nowFn();
  if (!hasDecodedFrame(v)) {
    ctx.noFrameTicks++;
    if (ctx.noFrameTicks >= 3 && now - ctx.lastBlackFrameFaultAt >= 10000) {
      ctx.lastBlackFrameFaultAt = now;
      emitFault(
        ctx,
        'pip_black_frame',
        '画中画已弹出但无可用解码帧',
        `readyState=${v.readyState} videoWidth=${v.videoWidth ?? 'n/a'}`,
      );
      sendNeedIdr(ctx);
    }
    return;
  }
  ctx.noFrameTicks = 0;
  checkDecodedFrameProgress(ctx, v, now);
}

function armLiveGuard(ctx, v, gen) {
  clearLiveGuard(ctx);
  if (!v) return;
  const scheduleTick = () => {
    ctx.liveGuardTimer = ctx.setTimer(() => {
      ctx.liveGuardTimer = 0;
      if (ctx.streamGen !== gen || !ctx.ws || ctx.videoEl !== v) return;
      if (!ctx.userPaused && isPipActiveOnVideo(ctx, v)) {
        checkLiveGuardHealth(ctx, v);
      }
      if (isPipActiveOnVideo(ctx, v)) {
        scheduleTick();
      }
    }, 500);
  };
  scheduleTick();
}

function clearReadyExpiry(ctx) {
  if (ctx.readyExpiryTimer) {
    ctx.clearTimer(ctx.readyExpiryTimer);
    ctx.readyExpiryTimer = 0;
  }
}

function clearWsWatchdog(ctx) {
  if (ctx.wsWatchdogTimer) {
    ctx.clearTimer(ctx.wsWatchdogTimer);
    ctx.wsWatchdogTimer = 0;
  }
}

function armWsWatchdog(ctx, gen, myWs) {
  clearWsWatchdog(ctx);
  ctx.lastWsActivityAt = ctx.nowFn();
  ctx.wsWatchdogTimer = ctx.setTimer(() => {
    ctx.wsWatchdogTimer = 0;
    if (ctx.streamGen !== gen || ctx.ws !== myWs) return;
    if (ctx.nowFn() - ctx.lastWsActivityAt >= WS_SILENCE_TIMEOUT_MS) {
      void failAndClose(ctx, '画中画视频流长时间无响应，已自动关闭，请重新打开');
    } else {
      armWsWatchdog(ctx, gen, myWs);
    }
  }, WS_SILENCE_TIMEOUT_MS);
}

function cancelPending(ctx) {
  const p = ctx.pendingAttempt;
  ctx.pendingAttempt = null;
  if (p) {
    ctx.clearTimer(p.timer);
    p.settle({ ok: false, cancelled: true });
  }
}

function settlePending(ctx, gen, result) {
  const p = ctx.pendingAttempt;
  if (!p || p.gen !== gen) return;
  ctx.pendingAttempt = null;
  ctx.clearTimer(p.timer);
  p.settle(result);
}

function closeWsOnly(ctx) {
  cancelPending(ctx);
  clearWsWatchdog(ctx);
  clearLiveGuard(ctx);
  ctx.streamGen++;
  const oldWs = ctx.ws;
  ctx.ws = null;
  if (oldWs) {
    try {
      oldWs.onopen = null;
      oldWs.onmessage = null;
      oldWs.onerror = null;
      oldWs.onclose = null;
      if (oldWs.readyState === 1 || oldWs.readyState === 0) {
        oldWs.close(1000, 'pip_closed');
      }
    } catch {
      // ignore close error
    }
  }
}

function detachMediaSource(ctx) {
  ctx.sbQueue = [];
  ctx.pendingInit = null;
  ctx.sourceBuffer = null;
  ctx.mediaSource = null;
  ctx.lastAppendedKind = 0;
  ctx.lastIdrBufferedTime = 0;
  ctx.idrStartTimes = [];
  ctx.pendingIdrStartHint = 0;
  ctx.pendingIdrPrevRanges = 0;
  // Do NOT call `prevMs.removeSourceBuffer()` or `prevMs.endOfStream()` synchronously:
  // on macOS Chromium (especially inside VideoOverlayWindowMac / PWA app shims), forcing
  // synchronous SourceBuffer removal while VideoToolbox or PiP NSWindow is mid-teardown
  // can trigger a GPU/Browser process crash. Let src reassignment / deferred clear detach it.
  if (ctx.videoEl && ctx.videoEl._msUrl && ctx.urlApi) {
    const oldUrl = ctx.videoEl._msUrl;
    ctx.videoEl._msUrl = null;
    ctx.setTimer(() => {
      try { ctx.urlApi.revokeObjectURL(oldUrl); } catch { /* ignore */ }
    }, 250);
  }
}

function stopDirectStream(ctx, clearSrc, deferSrcClear = false) {
  closeWsOnly(ctx);
  clearReadyExpiry(ctx);
  detachMediaSource(ctx);
  ctx.currentCodec = null;
  ctx.currentDims = null;
  ctx.currentEpoch = null;
  ctx.awaitingIdr = true;
  ctx.needsTimelineReset = false;
  ctx.deferredSoftResetCodec = null;
  ctx.pendingSeekAfterReset = false;
  ctx.userPaused = false;
  if (!clearSrc || !ctx.videoEl) return;

  const v = ctx.videoEl;
  const clearNow = () => {
    // Only clear if a newer stream hasn't already attached to this video element.
    if (ctx.ws || ctx.mediaSource) return;
    try {
      v.pause();
      v.removeAttribute('src');
      v.load();
    } catch {
      // ignore
    }
  };
  if (deferSrcClear) {
    try { v.pause(); } catch { /* ignore */ }
    // Wait for AppKit / VideoOverlayWindowMac to complete leavepictureinpicture teardown
    // before resetting the media pipeline.
    ctx.setTimer(clearNow, 80);
  } else {
    clearNow();
  }
}

async function exitDocumentPip(ctx) {
  try {
    let timedOut = false;
    await Promise.race([
      ctx.doc.exitPictureInPicture(),
      new Promise((resolve) => {
        ctx.setTimer(() => {
          timedOut = true;
          resolve();
        }, 800);
      }),
    ]);
    if (timedOut && ctx.doc.pictureInPictureElement) {
      return 'exitPictureInPicture_timeout';
    }
    return null;
  } catch (e) {
    return String(e?.message || e || 'exitPictureInPicture_error');
  }
}

async function exitWebkitPip(ctx, v) {
  try {
    await Promise.race([
      new Promise((resolve) => {
        const onMode = () => {
          if (v.webkitPresentationMode !== 'picture-in-picture') {
            v.removeEventListener?.('webkitpresentationmodechanged', onMode);
            resolve();
          }
        };
        v.addEventListener?.('webkitpresentationmodechanged', onMode);
        v.webkitSetPresentationMode('inline');
        if (v.webkitPresentationMode !== 'picture-in-picture') {
          v.removeEventListener?.('webkitpresentationmodechanged', onMode);
          resolve();
        }
      }),
      new Promise((resolve) => {
        ctx.setTimer(resolve, 1500);
      }),
    ]);
    return null;
  } catch (e) {
    return String(e?.message || e || 'webkit_exit_error');
  }
}

async function exitPipIfActive(ctx, v) {
  const hasDocPip = !!(ctx.doc && ctx.doc.pictureInPictureElement && typeof ctx.doc.exitPictureInPicture === 'function');
  const hasWebkitPip = !!(
    v &&
    v.webkitPresentationMode === 'picture-in-picture' &&
    typeof v.webkitSetPresentationMode === 'function'
  );
  if (!hasDocPip && !hasWebkitPip) return null;
  let exitErr = hasDocPip ? await exitDocumentPip(ctx) : null;
  if (
    v &&
    v.webkitPresentationMode === 'picture-in-picture' &&
    typeof v.webkitSetPresentationMode === 'function'
  ) {
    const webkitErr = await exitWebkitPip(ctx, v);
    exitErr = exitErr || webkitErr;
  }
  return exitErr;
}

async function closeDirectPip(ctx) {
  const v = ctx.videoEl;
  const wasInPip = isPipActiveOnVideo(ctx, v) || !!(ctx.doc && ctx.doc.pictureInPictureElement);
  ctx.switchingScreen = false;
  ctx.userClosedDuringSwitch = false;
  ctx.pendingScreenKey = null;
  ctx.pendingLabel = '';
  const exitErr = await exitPipIfActive(ctx, v);
  const stillStuckInPip = !!(v && isPipActiveOnVideo(ctx, v)) || !!(ctx.doc && ctx.doc.pictureInPictureElement);
  if (exitErr || stillStuckInPip) {
    emitFault(
      ctx,
      'pip_close_failed',
      '关闭画中画时浏览器退出失败或超时，已触发强制拆除',
      exitErr || 'pip_still_active_after_exit',
    );
  }
  // If the browser refused to exit PiP cleanly, tear down src & detach synchronously so
  // the OS PiP window cannot remain wedged open. Otherwise keep the safe deferred clear.
  stopDirectStream(ctx, true, wasInPip && !stillStuckInPip);
  if (stillStuckInPip && v) {
    try {
      v.remove?.();
    } catch {
      // ignore
    }
    if (ctx.videoEl === v) ctx.videoEl = null;
  }
  resetUiState(ctx);
}

function sendWsJson(ctx, obj) {
  if (ctx.ws && ctx.ws.readyState === 1) {
    try { ctx.ws.send(JSON.stringify(obj)); } catch { /* ignore */ }
  }
}

function sendNeedIdr(ctx) {
  const now = ctx.nowFn();
  if (now - ctx.lastNeedIdrAt < 400) return;
  ctx.lastNeedIdrAt = now;
  sendWsJson(ctx, { type: 'need_idr' });
}

function onPipClosedByUser(ctx) {
  if (ctx.switchingScreen) {
    ctx.userClosedDuringSwitch = true;
    return;
  }
  stopDirectStream(ctx, true, true);
  ctx.pendingScreenKey = null;
  ctx.pendingLabel = '';
  resetUiState(ctx);
}

async function failAndClose(ctx, reason) {
  const cb = ctx.statusCb;
  await closeDirectPip(ctx);
  cb?.(reason, 'warn');
}

function handleVideoEnteredPip(ctx, v) {
  ctx.mediaAppendsSincePip = 0;
  emitState(ctx, {
    activeScreenId: ctx.pendingScreenKey || ctx.state.activeScreenId,
    readyScreenId: null,
    label: ctx.pendingLabel || ctx.state.label,
  });
  ctx.pendingSeekAfterReset = true;
  trimAndChaseLive(ctx, v);
  if (v.paused && !ctx.userPaused) v.play().catch(() => {});
  sendNeedIdr(ctx);
  if (ctx.ws) armLiveGuard(ctx, v, ctx.streamGen);
}

function bindVideoPipEvents(ctx, v) {
  const onEnteredPip = () => handleVideoEnteredPip(ctx, v);
  const onLeavePip = () => onPipClosedByUser(ctx);
  v.addEventListener('enterpictureinpicture', onEnteredPip);
  v.addEventListener('leavepictureinpicture', onLeavePip);
  v.addEventListener('webkitpresentationmodechanged', () => {
    if (v.webkitPresentationMode === 'picture-in-picture') {
      onEnteredPip();
    } else if (ctx.state.activeScreenId) {
      onLeavePip();
    }
  });
}

function bindVideoPlaybackEvents(ctx, v) {
  const onPlaybackStall = () => {
    if (!ctx.ws || ctx.userPaused) return;
    trimAndChaseLive(ctx, v);
  };
  v.addEventListener('waiting', onPlaybackStall);
  v.addEventListener('stalled', onPlaybackStall);
  v.addEventListener('pause', () => {
    if (!isPipActiveOnVideo(ctx, v) || !ctx.ws) return;
    ctx.userPaused = true;
    sendWsJson(ctx, { type: 'viewer_visibility', visible: false });
  });
  v.addEventListener('play', () => {
    if (!ctx.userPaused) return;
    ctx.userPaused = false;
    ctx.awaitingIdr = true;
    sendWsJson(ctx, { type: 'viewer_visibility', visible: true });
    ctx.lastNeedIdrAt = 0;
    sendNeedIdr(ctx);
  });
  v.addEventListener('error', () => {
    if (!ctx.mediaSource) return;
    if (!ctx.state.activeScreenId && !ctx.state.busyScreenId && !ctx.state.readyScreenId) return;
    const code = v.error?.code ?? 'unknown';
    const msg = v.error?.message || '';
    emitFault(ctx, 'mse_error', '画中画视频解码器报错', `code=${code}${msg ? ` msg=${msg}` : ''}`);
    void failAndClose(ctx, '画中画画面解码异常，已自动关闭，请重新打开');
  });
}

function ensureVideoElement(ctx) {
  if (ctx.videoEl && ctx.videoEl.isConnected) return ctx.videoEl;
  const v = ctx.doc.createElement('video');
  v.id = 'adminDirectPipVideo';
  v.autoplay = true;
  v.muted = true;
  v.playsInline = true;
  v.setAttribute?.('aria-hidden', 'true');
  try { v.disableRemotePlayback = true; } catch { /* ignore */ }
  if (v.style) {
    // Keep z-index >= 0 and non-degenerate 16x16 dimensions so macOS Chrome/Safari
    // occlusion tracking never culls the video compositor layer before PiP attaches.
    v.style.cssText = 'position:fixed;right:0;bottom:0;width:16px;height:16px;opacity:0.01;pointer-events:none;z-index:0;';
  }
  bindVideoPipEvents(ctx, v);
  bindVideoPlaybackEvents(ctx, v);
  ctx.doc.body.appendChild(v);
  ctx.videoEl = v;
  if (!ctx.pageHideBound && ctx.win && typeof ctx.win.addEventListener === 'function') {
    ctx.pageHideBound = true;
    ctx.win.addEventListener('pagehide', () => {
      stopDirectStream(ctx, false);
      ctx.pendingScreenKey = null;
      ctx.pendingLabel = '';
      resetUiState(ctx);
    });
  }
  return v;
}

function maybeEmitGapStallFault(ctx, v, forceSeek, lastRangeStart, end) {
  // Static desktops naturally let <video>.currentTime drift past buffered.end while no frames
  // arrive (event-driven capture); silently chase it without spamming `mse_stall`. Only report
  // `mse_stall` on genuine multi-range buffer gaps while foreground playback is active.
  const hasGapStall =
    !forceSeek &&
    !ctx.userPaused &&
    !ctx.switchingScreen &&
    !v.paused &&
    !v.seeking &&
    v.buffered.length > 1 &&
    v.currentTime < lastRangeStart;
  if (!hasGapStall) return;
  const now = ctx.nowFn();
  if (ctx.lastStallFaultAt === 0 || now - ctx.lastStallFaultAt >= 30000) {
    ctx.lastStallFaultAt = now;
    emitFault(
      ctx,
      'mse_stall',
      '画中画缓冲出现多段空洞，已自动跳帧恢复',
      `ranges=${v.buffered.length} ct=${Number(v.currentTime).toFixed(2)} rangeStart=${Number(lastRangeStart).toFixed(2)} end=${Number(end).toFixed(2)}`,
    );
  }
}

function trimAndChaseLive(ctx, v) {
  if (!ctx.sourceBuffer || ctx.sourceBuffer.updating || !v.buffered || v.buffered.length === 0) return;
  const forceSeek = ctx.pendingSeekAfterReset;
  const lastIdx = v.buffered.length - 1;
  const start = v.buffered.start(0);
  const lastRangeStart = v.buffered.start(lastIdx);
  const end = v.buffered.end(lastIdx);
  maybeEmitGapStallFault(ctx, v, forceSeek, lastRangeStart, end);

  const plan = computeChasePlan({
    start,
    end,
    lastRangeStart,
    currentTime: v.currentTime,
    playbackRate: v.playbackRate || 1.0,
    lastIdrBufferedTime: ctx.lastIdrBufferedTime,
    idrStartTimes: ctx.idrStartTimes,
    paused: !!v.paused,
    userPaused: ctx.userPaused,
    forceSeek,
  });
  if (forceSeek) ctx.pendingSeekAfterReset = false;
  if (v.playbackRate !== plan.nextRate) v.playbackRate = plan.nextRate;
  if (plan.seekTo !== null) v.currentTime = plan.seekTo;
  if (plan.needIdr) sendNeedIdr(ctx);
  if (plan.shouldPlay) v.play().catch(() => {});
  if (plan.evictRange) {
    try { ctx.sourceBuffer.remove(plan.evictRange[0], plan.evictRange[1]); } catch { /* ignore */ }
  }
}

function handleQuotaExceeded(ctx, next) {
  emitFault(
    ctx,
    'quota_exceeded',
    '画中画 MSE 解码缓冲达到浏览器配额上限，已尝试自动清理恢复',
    `queue=${ctx.sbQueue.length} kind=${next?.kind ?? 'n/a'}`,
  );
  const v = ctx.videoEl;
  const hasBuf = !!(v && v.buffered && v.buffered.length > 0);
  const plan = planQuotaRecovery(
    ctx.sbQueue,
    next,
    hasBuf ? v.buffered.start(0) : null,
    hasBuf ? v.buffered.end(v.buffered.length - 1) : null,
    v ? v.currentTime : 0,
  );
  ctx.sbQueue = plan.queue;
  ctx.awaitingIdr = plan.awaitingIdr;
  if (plan.needIdr) sendNeedIdr(ctx);
  let evicted = false;
  if (plan.removeRange && ctx.sourceBuffer && !ctx.sourceBuffer.updating) {
    try {
      ctx.sourceBuffer.remove(plan.removeRange[0], plan.removeRange[1]);
      evicted = true;
    } catch {
      evicted = false;
    }
  }
  if (!evicted) {
    if (!ctx.currentCodec || !softResetSourceBuffer(ctx, ctx.currentCodec, true)) {
      void failAndClose(ctx, '画中画解码缓冲配额已满，已自动关闭，请重新打开');
    }
  }
}

function pumpQueue(ctx) {
  if (!ctx.sourceBuffer || ctx.sourceBuffer.updating || ctx.sbQueue.length === 0) return;
  const next = ctx.sbQueue.shift();
  try {
    ctx.lastAppendedKind = next.kind;
    if (next.kind === 2) {
      const v = ctx.videoEl;
      const len = v && v.buffered ? v.buffered.length : 0;
      ctx.pendingIdrPrevRanges = len;
      ctx.pendingIdrStartHint = len > 0 ? v.buffered.end(len - 1) : 0;
    }
    ctx.sourceBuffer.appendBuffer(next.payload);
  } catch (e) {
    ctx.lastAppendedKind = 0;
    const name = e?.name;
    if (name === 'QuotaExceededError') {
      handleQuotaExceeded(ctx, next);
    } else {
      void failAndClose(ctx, `画中画缓冲异常（${name || 'append failed'}），已自动关闭，请重新打开`);
    }
  }
}

function softResetSourceBuffer(ctx, codec, preserveQueue = false) {
  const sb = ctx.sourceBuffer;
  const ms = ctx.mediaSource;
  if (!sb || !ms || ms.readyState !== 'open') return false;
  if (!preserveQueue) {
    ctx.sbQueue = [];
    ctx.pendingInit = null;
  }
  if (sb.updating) {
    // Never call sb.abort() mid-appendBuffer: wait cleanly for updateend to avoid
    // ChunkDemuxer / VideoToolbox races on macOS Chromium.
    ctx.deferredSoftResetCodec = codec;
    return true;
  }
  try {
    if (codec !== ctx.currentCodec) {
      if (typeof sb.changeType === 'function') {
        sb.changeType(mimeFor(codec));
      } else if (codecFamily(codec) !== codecFamily(ctx.currentCodec)) {
        return false;
      } else {
        sb.abort();
      }
    } else {
      sb.abort();
    }
    const b = sb.buffered;
    if (b && b.length > 0) {
      sb.remove(0, b.end(b.length - 1) + 1);
    }
    ctx.currentCodec = codec;
    ctx.lastAppendedKind = 0;
    ctx.lastIdrBufferedTime = 0;
    ctx.idrStartTimes = [];
    ctx.pendingIdrStartHint = 0;
    ctx.pendingIdrPrevRanges = 0;
    ctx.pendingSeekAfterReset = true;
    return true;
  } catch {
    return false;
  }
}

function attachSourceBufferListeners(ctx, v, mySb) {
  mySb.addEventListener('updateend', () => {
    if (ctx.sourceBuffer !== mySb) return;
    if (ctx.deferredSoftResetCodec) {
      const codec = ctx.deferredSoftResetCodec;
      ctx.deferredSoftResetCodec = null;
      if (!softResetSourceBuffer(ctx, codec, true)) {
        void failAndClose(ctx, '画中画无法无缝切换到新画面，已自动关闭，请重新打开');
        return;
      }
      pumpQueue(ctx);
      return;
    }
    const finishedKind = ctx.lastAppendedKind;
    if (finishedKind === 2 || finishedKind === 3) {
      ctx.mediaAppendsSincePip++;
    }
    if (finishedKind === 2 && v.buffered && v.buffered.length > 0) {
      const bLen = v.buffered.length;
      const idrStart = (bLen > ctx.pendingIdrPrevRanges || ctx.pendingIdrPrevRanges === 0)
        ? v.buffered.start(bLen - 1)
        : ctx.pendingIdrStartHint;
      const bufStart = v.buffered.start(0);
      const nextStarts = ctx.idrStartTimes.filter((t) => t >= bufStart - 0.5 && Math.abs(t - idrStart) > 0.01);
      nextStarts.push(idrStart);
      if (nextStarts.length > 64) nextStarts.splice(0, nextStarts.length - 64);
      ctx.idrStartTimes = nextStarts;
      ctx.lastIdrBufferedTime = v.buffered.end(bLen - 1);
    }
    ctx.lastAppendedKind = 0;
    trimAndChaseLive(ctx, v);
    if (finishedKind === 2 && ctx.pendingAttempt && !ctx.deferredSoftResetCodec && isPipActiveOnVideo(ctx, v)) {
      settlePending(ctx, ctx.streamGen, { ok: true });
    }
    pumpQueue(ctx);
  });
  mySb.addEventListener('error', () => {
    if (ctx.sourceBuffer !== mySb) return;
    emitFault(ctx, 'sourcebuffer_error', '画中画 SourceBuffer 写入解码异常', `codec=${ctx.currentCodec || 'n/a'}`);
    void failAndClose(ctx, '画中画缓冲解码异常，已自动关闭，请重新打开');
  });
}

function resetDirectMediaSource(ctx, v, codec) {
  detachMediaSource(ctx);
  ctx.currentCodec = codec;
  const MS = getMediaSourceCtor(ctx);
  if (!MS) return false;
  const mime = mimeFor(codec);
  if (!MS.isTypeSupported(mime)) return false;
  const myMs = new MS();
  ctx.mediaSource = myMs;
  const objUrl = ctx.urlApi.createObjectURL(myMs);
  v._msUrl = objUrl;
  v.src = objUrl;
  myMs.addEventListener('sourceopen', () => {
    if (ctx.mediaSource !== myMs || ctx.sourceBuffer || (myMs.sourceBuffers && myMs.sourceBuffers.length > 0)) return;
    try {
      const mySb = myMs.addSourceBuffer(mime);
      ctx.sourceBuffer = mySb;
      mySb.mode = 'segments';
      attachSourceBufferListeners(ctx, v, mySb);
      if (ctx.pendingInit) {
        ctx.sbQueue.unshift({ kind: 1, payload: ctx.pendingInit });
        ctx.pendingInit = null;
      }
      pumpQueue(ctx);
    } catch {
      void failAndClose(ctx, '画中画初始化解码器失败，已自动关闭');
    }
  }, { once: true });
  v.play().catch(() => {});
  return true;
}

function handleInitMeta(ctx, v, gen, meta) {
  if (meta.screen_label) ctx.pendingLabel = meta.screen_label;
  const pipOpen = isPipActiveOnVideo(ctx, v);
  const hasUsableMs = pipOpen
    ? (!!ctx.mediaSource && ctx.mediaSource.readyState === 'open' && !!ctx.sourceBuffer)
    : !!ctx.mediaSource;
  const decision = decideInitAction(meta, {
    hasMediaSource: hasUsableMs,
    pipOpen,
    codec: ctx.currentCodec,
    dims: ctx.currentDims,
    epoch: ctx.currentEpoch,
    needsTimelineReset: ctx.needsTimelineReset,
  });
  ctx.currentEpoch = decision.nextEpoch;

  if (decision.action === 'soft_reset_sb') {
    if (softResetSourceBuffer(ctx, meta.codec)) {
      ctx.needsTimelineReset = false;
      ctx.awaitingIdr = true;
      ctx.currentDims = decision.dimsKey;
      return;
    }
    settlePending(ctx, gen, { ok: false, reason: '画中画无法无缝切换到新画面，请关闭后重新打开' });
    void failAndClose(ctx, '画中画无法无缝切换到新画面，已自动关闭，请重新打开');
    return;
  }
  if (decision.action === 'in_band_resize') {
    ctx.currentCodec = meta.codec;
    ctx.awaitingIdr = true;
    ctx.currentDims = decision.dimsKey;
    return;
  }
  if (decision.action === 'reset_ms') {
    ctx.needsTimelineReset = false;
    ctx.awaitingIdr = true;
    ctx.currentDims = decision.dimsKey;
    if (!resetDirectMediaSource(ctx, v, meta.codec)) {
      const reason = `当前浏览器不支持解码 ${meta.codec}，${RECOVERY_HINT}`;
      if (ctx.pendingAttempt && ctx.pendingAttempt.gen === gen) {
        settlePending(ctx, gen, { ok: false, reason });
      } else {
        void failAndClose(ctx, reason);
      }
    }
  }
}

function handleBinary(ctx, bytes) {
  if (bytes.length < 2) return;
  const kind = bytes[0];
  const payload = bytes.subarray(1);
  if (kind === 1 && !ctx.sourceBuffer) {
    ctx.pendingInit = payload;
    return;
  }
  if ((kind === 2 || kind === 3) && ctx.userPaused) return;
  const res = enqueueMediaSegment(ctx.sbQueue, kind, payload, ctx.awaitingIdr, 16);
  ctx.sbQueue = res.queue;
  ctx.awaitingIdr = res.awaitingIdr;
  if (res.needIdr) sendNeedIdr(ctx);
  if (!res.dropped) pumpQueue(ctx);
}

function enterPipNow(ctx, v) {
  try {
    if (typeof v.requestPictureInPicture === 'function' && ctx.doc.pictureInPictureEnabled !== false) {
      if (v.paused) v.play().catch(() => {});
      return v
        .requestPictureInPicture()
        .then(() => true)
        .catch(() => false);
    }
    if (
      typeof v.webkitSupportsPresentationMode === 'function' &&
      v.webkitSupportsPresentationMode('picture-in-picture') &&
      typeof v.webkitSetPresentationMode === 'function'
    ) {
      if (v.paused) v.play().catch(() => {});
      v.webkitSetPresentationMode('picture-in-picture');
      return new Promise((resolve) => {
        const deadline = ctx.setTimer(() => {
          v.removeEventListener('webkitpresentationmodechanged', onChange);
          resolve(v.webkitPresentationMode === 'picture-in-picture');
        }, ctx.webkitVerifyMs);
        function onChange() {
          if (v.webkitPresentationMode === 'picture-in-picture') {
            ctx.clearTimer(deadline);
            v.removeEventListener('webkitpresentationmodechanged', onChange);
            resolve(true);
          }
        }
        v.addEventListener('webkitpresentationmodechanged', onChange);
      });
    }
  } catch {
    // fall through
  }
  return Promise.resolve(false);
}

function hasTransientActivation(ctx) {
  const ua = ctx.nav?.userActivation;
  return !ua || ua.isActive;
}

function enterReadyState(ctx, screenKey, label) {
  clearReadyExpiry(ctx);
  emitState(ctx, { busyScreenId: null, readyScreenId: screenKey, activeScreenId: null, label });
  ctx.readyExpiryTimer = ctx.setTimer(() => {
    ctx.readyExpiryTimer = 0;
    if (ctx.state.readyScreenId === screenKey && !isPipActiveOnVideo(ctx, ctx.videoEl)) {
      stopDirectStream(ctx, true);
      ctx.pendingScreenKey = null;
      ctx.pendingLabel = '';
      resetUiState(ctx);
    }
  }, ctx.readyIdleTimeoutMs);
}

function handleWsTextMessage(ctx, v, myGen, rawData, onStatus) {
  let meta;
  try { meta = JSON.parse(rawData); } catch { return; }
  if (meta.type === 'init' && meta.codec) {
    handleInitMeta(ctx, v, myGen, meta);
  } else if (meta.type === 'host_lock' && meta.locked) {
    void failAndClose(ctx, '主机已锁屏，画中画预览已暂停并自动关闭');
  } else if (meta.type === 'capture_hint' && meta.message) {
    if (ctx.pendingAttempt && ctx.pendingAttempt.gen === myGen) {
      settlePending(ctx, myGen, { ok: false, reason: String(meta.message) });
    } else {
      onStatus?.(String(meta.message), 'warn');
    }
  }
}

function handleWsBinaryMessage(ctx, v, myGen, data) {
  const bytes = new Uint8Array(data);
  const wasAwaiting = ctx.awaitingIdr;
  handleBinary(ctx, bytes);
  if (wasAwaiting && !ctx.awaitingIdr && !ctx.deferredSoftResetCodec && isPipActiveOnVideo(ctx, v)) {
    settlePending(ctx, myGen, { ok: true });
  }
}

function formatWsCloseReason(code) {
  if (code === 4002) return '主机已锁屏，画中画已自动关闭';
  if (code === 4001) return '管理员已断开该画面流，画中画已自动关闭';
  return '画中画视频流已断开（目标窗口可能已关闭）';
}

function handleWsClose(ctx, myGen, myWs, ev, onStatus) {
  if (ctx.streamGen !== myGen) return;
  if (ctx.ws === myWs) ctx.ws = null;
  clearWsWatchdog(ctx);
  const closeReason = formatWsCloseReason(ev?.code);
  if (ctx.pendingAttempt && ctx.pendingAttempt.gen === myGen) {
    settlePending(ctx, myGen, { ok: false, reason: closeReason });
    return;
  }
  if (!ctx.state.activeScreenId && !ctx.state.readyScreenId && !ctx.state.busyScreenId) return;
  if (ev?.code !== 1000 && ev?.code !== 4001 && ev?.code !== 4002) {
    emitFault(
      ctx,
      'ws_error',
      '画中画视频流连接异常中断',
      `code=${ev?.code ?? 'n/a'}${ev?.reason ? ` reason=${ev.reason}` : ''}`,
    );
  }
  const label = ctx.pendingLabel || ctx.state.label;
  const msg = ev?.code === 4002 || ev?.code === 4001
    ? closeReason
    : `「${label}」画面已结束，画中画已自动关闭。`;
  void closeDirectPip(ctx).then(() => onStatus?.(msg, 'info'));
}

function startStream(ctx, v, screenKey, onStatus) {
  const myGen = ++ctx.streamGen;
  const result = new Promise((resolve) => {
    const timer = ctx.setTimer(() => {
      settlePending(ctx, myGen, { ok: false, reason: `等待画面首帧超时，请重试或${RECOVERY_HINT}` });
    }, ctx.firstFrameTimeoutMs);
    ctx.pendingAttempt = { gen: myGen, timer, settle: resolve };
  });

  const onFrameReady = () => {
    if (ctx.streamGen !== myGen) return;
    if (!hasDecodedFrame(v)) return;
    settlePending(ctx, myGen, { ok: true });
  };
  v.addEventListener('loadeddata', onFrameReady);
  v.addEventListener('canplay', onFrameReady);
  v.addEventListener('playing', onFrameReady);
  v.addEventListener('resize', onFrameReady);

  const loc = ctx.getLocation();
  const wsProto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  const qs = screenKey === 'default' ? '' : `?screen=${encodeURIComponent(screenKey)}`;
  const myWs = new ctx.WsCtor(`${wsProto}//${loc.host}/api/admin/screens/ws${qs}`);
  myWs.binaryType = 'arraybuffer';
  ctx.ws = myWs;
  armWsWatchdog(ctx, myGen, myWs);

  myWs.onmessage = (ev) => {
    if (ctx.streamGen !== myGen || ctx.ws !== myWs) return;
    ctx.lastWsActivityAt = ctx.nowFn();
    if (typeof ev.data === 'string') {
      handleWsTextMessage(ctx, v, myGen, ev.data, onStatus);
    } else {
      handleWsBinaryMessage(ctx, v, myGen, ev.data);
    }
  };
  myWs.onerror = () => {
    if (ctx.streamGen !== myGen) return;
    settlePending(ctx, myGen, { ok: false, reason: '画中画视频流连接失败（请确认目标窗口未关闭且主机未锁屏/省电）' });
  };
  myWs.onclose = (ev) => handleWsClose(ctx, myGen, myWs, ev, onStatus);

  return result.finally(() => {
    v.removeEventListener('loadeddata', onFrameReady);
    v.removeEventListener('canplay', onFrameReady);
    v.removeEventListener('playing', onFrameReady);
    v.removeEventListener('resize', onFrameReady);
  });
}

function isReadyScreenMatch(ctx, screenKey) {
  const v0 = ctx.videoEl;
  return !!(
    ctx.state.readyScreenId === screenKey &&
    !ctx.state.busyScreenId &&
    v0 &&
    hasDecodedFrame(v0) &&
    ctx.ws &&
    ctx.ws.readyState === 1
  );
}

async function activateReadyScreen(ctx, screenKey, titleFallback, onStatus) {
  const v0 = ctx.videoEl;
  const readyGen = ctx.streamGen;
  clearReadyExpiry(ctx);
  emitState(ctx, { busyScreenId: screenKey, readyScreenId: null });
  const ok = await enterPipNow(ctx, v0);
  if (ctx.streamGen !== readyGen || !ctx.ws || ctx.ws.readyState !== 1) return;
  if (ok) {
    ctx.pendingScreenKey = screenKey;
    emitState(ctx, { activeScreenId: screenKey, readyScreenId: null, busyScreenId: null });
    onStatus?.(`已弹出「${ctx.pendingLabel || titleFallback}」画中画`, 'ok');
  } else {
    enterReadyState(ctx, screenKey, ctx.pendingLabel || titleFallback);
    onStatus?.('浏览器仍拒绝弹出画中画，请稍后再点一次', 'warn');
  }
}

function classifyTogglePrecheck(ctx, screenKey) {
  // If the user clicks a currently busy button (or an active button while switching),
  // immediately cancel & close instead of trapping them behind a disabled button.
  if (ctx.state.busyScreenId === screenKey || (ctx.state.activeScreenId === screenKey && ctx.state.busyScreenId)) {
    return 'cancel';
  }
  // Unconditionally close when the UI says this screen's PiP is active, even if the browser's
  // pictureInPictureElement / webkitPresentationMode state drifted out of sync.
  if (ctx.state.activeScreenId === screenKey) return 'close';
  if (ctx.state.busyScreenId) return 'busy';
  if (!isDirectVideoPipSupported(ctx)) return 'unsupported';
  return null;
}

async function runTogglePrecheck(ctx, action, onStatus) {
  if (action === 'cancel') {
    await closeDirectPip(ctx);
    onStatus?.('已取消画中画', 'info');
  } else if (action === 'close') {
    await closeDirectPip(ctx);
    onStatus?.('画中画已关闭', 'info');
  } else if (action === 'busy') {
    onStatus?.('画中画正在启动，请稍候（或点顶部「取消画中画」）', 'info');
  } else if (action === 'unsupported') {
    onStatus?.(`当前浏览器不支持系统画中画，${RECOVERY_HINT}`, 'warn');
  }
}

function prepareVideoForStream(ctx, v) {
  const alreadyInPip = isPipActiveOnVideo(ctx, v);
  clearReadyExpiry(ctx);
  if (alreadyInPip) {
    closeWsOnly(ctx);
    ctx.sbQueue = [];
    ctx.pendingInit = null;
    ctx.awaitingIdr = true;
    ctx.needsTimelineReset = true;
    ctx.switchingScreen = true;
    ctx.userClosedDuringSwitch = false;
    ctx.userPaused = false;
  } else {
    // Do not synchronously run `v.removeAttribute('src'); v.load()` when immediately starting a
    // replacement stream: let `resetDirectMediaSource` assign the new ObjectURL cleanly.
    stopDirectStream(ctx, false);
  }
}

async function finishStreamStart(ctx, v, screenKey, titleFallback, myGen, res, onStatus) {
  const wasSwitching = ctx.switchingScreen;
  ctx.switchingScreen = false;

  if (wasSwitching && ctx.userClosedDuringSwitch) {
    ctx.userClosedDuringSwitch = false;
    await closeDirectPip(ctx);
    onStatus?.('画中画已关闭', 'info');
    return;
  }

  if (!res.ok) {
    if (isPipActiveOnVideo(ctx, v)) {
      await closeDirectPip(ctx);
    } else {
      stopDirectStream(ctx, true);
      ctx.pendingScreenKey = null;
      ctx.pendingLabel = '';
      resetUiState(ctx);
    }
    onStatus?.(res.reason || `打开画中画失败，${RECOVERY_HINT}`, 'warn');
    return;
  }

  const label = ctx.pendingLabel || titleFallback;
  if (isPipActiveOnVideo(ctx, v)) {
    emitState(ctx, { activeScreenId: screenKey, busyScreenId: null, readyScreenId: null, label });
    onStatus?.(`画中画已切换至「${label}」`, 'ok');
    return;
  }

  if (hasTransientActivation(ctx)) {
    const ok = await enterPipNow(ctx, v);
    if (ctx.streamGen !== myGen || !ctx.ws || ctx.ws.readyState !== 1) return;
    if (ok) {
      emitState(ctx, { activeScreenId: screenKey, busyScreenId: null, readyScreenId: null, label });
      onStatus?.(`已弹出「${label}」画中画`, 'ok');
      return;
    }
  }
  enterReadyState(ctx, screenKey, label);
  onStatus?.(`「${label}」画面已就绪，请再点一次「弹出画中画」`, 'info');
}

async function toggleDirectScreenPip(ctx, screenId, titleFallback, onStatus) {
  ctx.statusCb = onStatus || null;
  const screenKey = normalizeKey(screenId);

  if (isReadyScreenMatch(ctx, screenKey)) {
    await activateReadyScreen(ctx, screenKey, titleFallback, onStatus);
    return;
  }
  const precheck = classifyTogglePrecheck(ctx, screenKey);
  if (precheck) {
    await runTogglePrecheck(ctx, precheck, onStatus);
    return;
  }

  const v = ensureVideoElement(ctx);
  prepareVideoForStream(ctx, v);
  ctx.pendingScreenKey = screenKey;
  ctx.pendingLabel = titleFallback;
  emitState(ctx, { busyScreenId: screenKey, readyScreenId: null, label: titleFallback });

  const myGen = ctx.streamGen + 1;
  const res = await startStream(ctx, v, screenKey, onStatus);
  if (res.cancelled || ctx.streamGen !== myGen) return;

  await finishStreamStart(ctx, v, screenKey, titleFallback, myGen, res, onStatus);
}

/**
 * Injectable controller for Admin one-click Video Picture-in-Picture.
 * Separates browser globals from the state machine so every race/fallback path is unit-testable.
 */
export function createDirectPipController(deps = {}) {
  const ctx = createPipContext(deps);
  return {
    getState: () => ctx.state,
    subscribe(fn) {
      ctx.listeners.add(fn);
      return () => { ctx.listeners.delete(fn); };
    },
    isDirectVideoPipSupported: () => isDirectVideoPipSupported(ctx),
    toggleDirectScreenPip: (screenId, titleFallback, onStatus) =>
      toggleDirectScreenPip(ctx, screenId, titleFallback, onStatus),
    closeDirectPip: () => closeDirectPip(ctx),
    _debug: () => ({
      videoEl: ctx.videoEl,
      ws: ctx.ws,
      mediaSource: ctx.mediaSource,
      sourceBuffer: ctx.sourceBuffer,
      sbQueue: ctx.sbQueue,
      awaitingIdr: ctx.awaitingIdr,
      switchingScreen: ctx.switchingScreen,
    }),
  };
}
