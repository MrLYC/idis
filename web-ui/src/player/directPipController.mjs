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

/**
 * Injectable controller for Admin one-click Video Picture-in-Picture.
 * Separates browser globals from the state machine so every race/fallback path is unit-testable.
 */
export function createDirectPipController(deps = {}) {
  const win = deps.window || (typeof window !== 'undefined' ? window : null);
  const doc = deps.document || (typeof document !== 'undefined' ? document : null);
  const nav = deps.navigator || (typeof navigator !== 'undefined' ? navigator : null);
  const urlApi = deps.URL || (typeof URL !== 'undefined' ? URL : null);
  const WsCtor = deps.WebSocket || (typeof WebSocket !== 'undefined' ? WebSocket : null);
  const nowFn = deps.now || (() => Date.now());
  const setTimer = deps.setTimeout || ((fn, ms) => win.setTimeout(fn, ms));
  const clearTimer = deps.clearTimeout || ((id) => win.clearTimeout(id));
  const getLocation = deps.getLocation || (() => win.location);
  const firstFrameTimeoutMs = deps.firstFrameTimeoutMs ?? FIRST_FRAME_TIMEOUT_MS;
  const readyIdleTimeoutMs = deps.readyIdleTimeoutMs ?? READY_IDLE_TIMEOUT_MS;
  const webkitVerifyMs = deps.webkitVerifyMs ?? 600;
  const onFault = typeof deps.onFault === 'function' ? deps.onFault : null;

  const listeners = new Set();
  let state = { activeScreenId: null, busyScreenId: null, readyScreenId: null, label: '' };

  let videoEl = null;
  let ws = null;
  let mediaSource = null;
  let sourceBuffer = null;
  let sbQueue = [];
  let pendingInit = null;
  let currentCodec = null;
  let currentDims = null;
  let currentEpoch = null;
  let awaitingIdr = true;
  let lastAppendedKind = 0;
  let lastIdrBufferedTime = 0;
  let lastNeedIdrAt = 0;
  let streamGen = 0;
  let pendingAttempt = null;
  let pendingScreenKey = null;
  let pendingLabel = '';
  let switchingScreen = false;
  let userClosedDuringSwitch = false;
  let needsTimelineReset = false;
  let deferredSoftResetCodec = null;
  let pendingSeekAfterReset = false;
  let userPaused = false;
  let readyExpiryTimer = 0;
  let wsWatchdogTimer = 0;
  let liveGuardTimer = 0;
  let lastWsActivityAt = 0;
  let lastStallFaultAt = 0;
  let lastBlackFrameFaultAt = 0;
  let mediaAppendsSincePip = 0;
  let noFrameTicks = 0;
  let frozenDecodeTicks = 0;
  let lastObservedDecoded = -1;
  let lastObservedAppends = 0;
  let statusCb = null;
  let pageHideBound = false;

  function emitFault(kind, summary, detail = '') {
    if (!onFault) return;
    try {
      onFault(kind, summary, detail);
    } catch {
      // ignore fault reporter error
    }
  }

  function emitState(next) {
    state = { ...state, ...next };
    for (const fn of listeners) fn();
  }

  function resetUiState() {
    emitState({ activeScreenId: null, busyScreenId: null, readyScreenId: null, label: '' });
  }

  function getMediaSourceCtor() {
    if (deps.MediaSource !== undefined) return deps.MediaSource;
    if (!win) return undefined;
    return win.MediaSource || win.ManagedMediaSource;
  }

  function isDirectVideoPipSupported() {
    if (!doc) return false;
    if (!getMediaSourceCtor()) return false;
    const htmlVideo = deps.HTMLVideoElement || (typeof HTMLVideoElement !== 'undefined' ? HTMLVideoElement : null);
    if (!htmlVideo) return false;
    if (doc.pictureInPictureEnabled !== false && typeof htmlVideo.prototype?.requestPictureInPicture === 'function') {
      return true;
    }
    return typeof htmlVideo.prototype?.webkitSupportsPresentationMode === 'function';
  }

  function isPipActiveOnVideo(v) {
    if (!v || !doc) return false;
    if (doc.pictureInPictureElement === v) return true;
    return v.webkitPresentationMode === 'picture-in-picture';
  }

  function hasDecodedFrame(v) {
    if (!v) return false;
    if (v.readyState < 2) return false;
    return v.videoWidth === undefined || v.videoWidth > 0;
  }

  function clearLiveGuard() {
    if (liveGuardTimer) {
      clearTimer(liveGuardTimer);
      liveGuardTimer = 0;
    }
    noFrameTicks = 0;
    frozenDecodeTicks = 0;
    lastObservedDecoded = -1;
    lastObservedAppends = 0;
  }

  function armLiveGuard(v, gen) {
    clearLiveGuard();
    if (!v) return;
    const scheduleTick = () => {
      liveGuardTimer = setTimer(() => {
        liveGuardTimer = 0;
        if (streamGen !== gen || !ws || videoEl !== v) return;
        if (!userPaused && isPipActiveOnVideo(v)) {
          trimAndChaseLive(v);
          const now = nowFn();
          if (!hasDecodedFrame(v)) {
            noFrameTicks++;
            if (noFrameTicks >= 3 && now - lastBlackFrameFaultAt >= 10000) {
              lastBlackFrameFaultAt = now;
              emitFault(
                'pip_black_frame',
                '画中画已弹出但无可用解码帧',
                `readyState=${v.readyState} videoWidth=${v.videoWidth ?? 'n/a'}`,
              );
              sendNeedIdr();
            }
          } else {
            noFrameTicks = 0;
            const q = typeof v.getVideoPlaybackQuality === 'function' ? v.getVideoPlaybackQuality() : null;
            const decoded = q && typeof q.totalVideoFrames === 'number' ? q.totalVideoFrames : -1;
            if (decoded >= 0) {
              if (mediaAppendsSincePip > lastObservedAppends + 4 && decoded === lastObservedDecoded) {
                frozenDecodeTicks++;
                if (frozenDecodeTicks >= 4 && now - lastBlackFrameFaultAt >= 10000) {
                  lastBlackFrameFaultAt = now;
                  emitFault(
                    'pip_black_frame',
                    '画中画持续收到视频帧但解码停滞',
                    `decoded=${decoded} appends=${mediaAppendsSincePip}`,
                  );
                  sendNeedIdr();
                }
              } else {
                frozenDecodeTicks = 0;
              }
              lastObservedDecoded = decoded;
              lastObservedAppends = mediaAppendsSincePip;
            }
          }
        }
        if (isPipActiveOnVideo(v)) {
          scheduleTick();
        }
      }, 500);
    };
    scheduleTick();
  }

  function clearReadyExpiry() {
    if (readyExpiryTimer) {
      clearTimer(readyExpiryTimer);
      readyExpiryTimer = 0;
    }
  }

  function clearWsWatchdog() {
    if (wsWatchdogTimer) {
      clearTimer(wsWatchdogTimer);
      wsWatchdogTimer = 0;
    }
  }

  function armWsWatchdog(gen, myWs) {
    clearWsWatchdog();
    lastWsActivityAt = nowFn();
    wsWatchdogTimer = setTimer(() => {
      wsWatchdogTimer = 0;
      if (streamGen !== gen || ws !== myWs) return;
      if (nowFn() - lastWsActivityAt >= WS_SILENCE_TIMEOUT_MS) {
        void failAndClose('画中画视频流长时间无响应，已自动关闭，请重新打开');
      } else {
        armWsWatchdog(gen, myWs);
      }
    }, WS_SILENCE_TIMEOUT_MS);
  }

  function cancelPending() {
    const p = pendingAttempt;
    pendingAttempt = null;
    if (p) {
      clearTimer(p.timer);
      p.settle({ ok: false, cancelled: true });
    }
  }

  function settlePending(gen, result) {
    const p = pendingAttempt;
    if (!p || p.gen !== gen) return;
    pendingAttempt = null;
    clearTimer(p.timer);
    p.settle(result);
  }

  function closeWsOnly() {
    cancelPending();
    clearWsWatchdog();
    clearLiveGuard();
    streamGen++;
    const oldWs = ws;
    ws = null;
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

  function detachMediaSource() {
    sbQueue = [];
    pendingInit = null;
    sourceBuffer = null;
    mediaSource = null;
    lastAppendedKind = 0;
    lastIdrBufferedTime = 0;
    // Do NOT call `prevMs.removeSourceBuffer()` or `prevMs.endOfStream()` synchronously:
    // on macOS Chromium (especially inside VideoOverlayWindowMac / PWA app shims), forcing
    // synchronous SourceBuffer removal while VideoToolbox or PiP NSWindow is mid-teardown
    // can trigger a GPU/Browser process crash. Let src reassignment / deferred clear detach it.
    if (videoEl && videoEl._msUrl && urlApi) {
      const oldUrl = videoEl._msUrl;
      videoEl._msUrl = null;
      setTimer(() => {
        try { urlApi.revokeObjectURL(oldUrl); } catch { /* ignore */ }
      }, 250);
    }
  }

  function stopDirectStream(clearSrc, deferSrcClear = false) {
    closeWsOnly();
    clearReadyExpiry();
    detachMediaSource();
    currentCodec = null;
    currentDims = null;
    currentEpoch = null;
    awaitingIdr = true;
    needsTimelineReset = false;
    deferredSoftResetCodec = null;
    pendingSeekAfterReset = false;
    userPaused = false;
    if (clearSrc && videoEl) {
      const v = videoEl;
      const clearNow = () => {
        // Only clear if a newer stream hasn't already attached to this video element.
        if (ws || mediaSource) return;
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
        setTimer(clearNow, 80);
      } else {
        clearNow();
      }
    }
  }

  async function exitPipIfActive(v) {
    const hasDocPip = !!(doc && doc.pictureInPictureElement && typeof doc.exitPictureInPicture === 'function');
    const hasWebkitPip = !!(
      v &&
      v.webkitPresentationMode === 'picture-in-picture' &&
      typeof v.webkitSetPresentationMode === 'function'
    );
    if (!hasDocPip && !hasWebkitPip) return null;
    let exitErr = null;
    if (hasDocPip) {
      try {
        let timedOut = false;
        await Promise.race([
          doc.exitPictureInPicture(),
          new Promise((resolve) => {
            setTimer(() => {
              timedOut = true;
              resolve();
            }, 800);
          }),
        ]);
        if (timedOut && doc.pictureInPictureElement) {
          exitErr = 'exitPictureInPicture_timeout';
        }
      } catch (e) {
        exitErr = String(e?.message || e || 'exitPictureInPicture_error');
      }
    }
    if (
      v &&
      v.webkitPresentationMode === 'picture-in-picture' &&
      typeof v.webkitSetPresentationMode === 'function'
    ) {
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
            setTimer(resolve, 1500);
          }),
        ]);
      } catch (e) {
        exitErr = exitErr || String(e?.message || e || 'webkit_exit_error');
      }
    }
    return exitErr;
  }

  async function closeDirectPip() {
    const v = videoEl;
    const wasInPip = isPipActiveOnVideo(v) || !!(doc && doc.pictureInPictureElement);
    switchingScreen = false;
    userClosedDuringSwitch = false;
    pendingScreenKey = null;
    pendingLabel = '';
    const exitErr = await exitPipIfActive(v);
    const stillStuckInPip = !!(v && isPipActiveOnVideo(v)) || !!(doc && doc.pictureInPictureElement);
    if (exitErr || stillStuckInPip) {
      emitFault(
        'pip_close_failed',
        '关闭画中画时浏览器退出失败或超时，已触发强制拆除',
        exitErr || 'pip_still_active_after_exit',
      );
    }
    // If the browser refused to exit PiP cleanly, tear down src & detach synchronously so
    // the OS PiP window cannot remain wedged open. Otherwise keep the safe deferred clear.
    stopDirectStream(true, wasInPip && !stillStuckInPip);
    if (stillStuckInPip && v) {
      try {
        v.remove?.();
      } catch {
        // ignore
      }
      if (videoEl === v) videoEl = null;
    }
    resetUiState();
  }

  function sendWsJson(obj) {
    if (ws && ws.readyState === 1) {
      try { ws.send(JSON.stringify(obj)); } catch { /* ignore */ }
    }
  }

  function sendNeedIdr() {
    const now = nowFn();
    if (now - lastNeedIdrAt < 400) return;
    lastNeedIdrAt = now;
    sendWsJson({ type: 'need_idr' });
  }

  function onPipClosedByUser() {
    if (switchingScreen) {
      userClosedDuringSwitch = true;
      return;
    }
    stopDirectStream(true, true);
    pendingScreenKey = null;
    pendingLabel = '';
    resetUiState();
  }

  async function failAndClose(reason) {
    const cb = statusCb;
    await closeDirectPip();
    cb?.(reason, 'warn');
  }

  function ensureVideoElement() {
    if (videoEl && videoEl.isConnected) return videoEl;
    const v = doc.createElement('video');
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
    const onEnteredPip = () => {
      mediaAppendsSincePip = 0;
      emitState({ activeScreenId: pendingScreenKey || state.activeScreenId, readyScreenId: null, label: pendingLabel || state.label });
      pendingSeekAfterReset = true;
      trimAndChaseLive(v);
      if (v.paused && !userPaused) v.play().catch(() => {});
      sendNeedIdr();
      if (ws) armLiveGuard(v, streamGen);
    };
    v.addEventListener('enterpictureinpicture', onEnteredPip);
    v.addEventListener('leavepictureinpicture', onPipClosedByUser);
    v.addEventListener('webkitpresentationmodechanged', () => {
      if (v.webkitPresentationMode === 'picture-in-picture') {
        onEnteredPip();
      } else if (state.activeScreenId) {
        onPipClosedByUser();
      }
    });
    const onPlaybackStall = () => {
      if (!ws || userPaused) return;
      trimAndChaseLive(v);
    };
    v.addEventListener('waiting', onPlaybackStall);
    v.addEventListener('stalled', onPlaybackStall);
    v.addEventListener('pause', () => {
      if (!isPipActiveOnVideo(v) || !ws) return;
      userPaused = true;
      sendWsJson({ type: 'viewer_visibility', visible: false });
    });
    v.addEventListener('play', () => {
      if (!userPaused) return;
      userPaused = false;
      awaitingIdr = true;
      sendWsJson({ type: 'viewer_visibility', visible: true });
      lastNeedIdrAt = 0;
      sendNeedIdr();
    });
    v.addEventListener('error', () => {
      if (!mediaSource) return;
      if (!state.activeScreenId && !state.busyScreenId && !state.readyScreenId) return;
      const code = v.error?.code ?? 'unknown';
      const msg = v.error?.message || '';
      emitFault('mse_error', '画中画视频解码器报错', `code=${code}${msg ? ` msg=${msg}` : ''}`);
      void failAndClose('画中画画面解码异常，已自动关闭，请重新打开');
    });
    doc.body.appendChild(v);
    videoEl = v;
    if (!pageHideBound && win && typeof win.addEventListener === 'function') {
      pageHideBound = true;
      win.addEventListener('pagehide', () => {
        stopDirectStream(false);
        pendingScreenKey = null;
        pendingLabel = '';
        resetUiState();
      });
    }
    return v;
  }

  function trimAndChaseLive(v) {
    if (!sourceBuffer || sourceBuffer.updating || !v.buffered || v.buffered.length === 0) return;
    const forceSeek = pendingSeekAfterReset;
    const lastIdx = v.buffered.length - 1;
    const start = v.buffered.start(0);
    const lastRangeStart = v.buffered.start(lastIdx);
    const end = v.buffered.end(lastIdx);
    // Static desktops naturally let <video>.currentTime drift past buffered.end while no frames
    // arrive (event-driven capture); silently chase it without spamming `mse_stall`. Only report
    // `mse_stall` on genuine multi-range buffer gaps while foreground playback is active.
    const hasGapStall =
      !forceSeek &&
      !userPaused &&
      !switchingScreen &&
      !v.paused &&
      !v.seeking &&
      v.buffered.length > 1 &&
      v.currentTime < lastRangeStart;
    if (hasGapStall) {
      const now = nowFn();
      if (lastStallFaultAt === 0 || now - lastStallFaultAt >= 30000) {
        lastStallFaultAt = now;
        emitFault(
          'mse_stall',
          '画中画缓冲出现多段空洞，已自动跳帧恢复',
          `ranges=${v.buffered.length} ct=${Number(v.currentTime).toFixed(2)} rangeStart=${Number(lastRangeStart).toFixed(2)} end=${Number(end).toFixed(2)}`,
        );
      }
    }
    const plan = computeChasePlan({
      start,
      end,
      lastRangeStart,
      currentTime: v.currentTime,
      playbackRate: v.playbackRate || 1.0,
      lastIdrBufferedTime,
      paused: !!v.paused,
      userPaused,
      forceSeek,
    });
    if (forceSeek) pendingSeekAfterReset = false;
    if (v.playbackRate !== plan.nextRate) v.playbackRate = plan.nextRate;
    if (plan.seekTo !== null) v.currentTime = plan.seekTo;
    if (plan.needIdr) sendNeedIdr();
    if (plan.shouldPlay) v.play().catch(() => {});
    if (plan.evictRange) {
      try { sourceBuffer.remove(plan.evictRange[0], plan.evictRange[1]); } catch { /* ignore */ }
    }
  }

  function handleQuotaExceeded(next) {
    emitFault(
      'quota_exceeded',
      '画中画 MSE 解码缓冲达到浏览器配额上限，已尝试自动清理恢复',
      `queue=${sbQueue.length} kind=${next?.kind ?? 'n/a'}`,
    );
    const v = videoEl;
    const hasBuf = !!(v && v.buffered && v.buffered.length > 0);
    const plan = planQuotaRecovery(
      sbQueue,
      next,
      hasBuf ? v.buffered.start(0) : null,
      hasBuf ? v.buffered.end(v.buffered.length - 1) : null,
      v ? v.currentTime : 0,
    );
    sbQueue = plan.queue;
    awaitingIdr = plan.awaitingIdr;
    if (plan.needIdr) sendNeedIdr();
    let evicted = false;
    if (plan.removeRange && sourceBuffer && !sourceBuffer.updating) {
      try {
        sourceBuffer.remove(plan.removeRange[0], plan.removeRange[1]);
        evicted = true;
      } catch {
        evicted = false;
      }
    }
    if (!evicted) {
      if (!currentCodec || !softResetSourceBuffer(currentCodec, true)) {
        void failAndClose('画中画解码缓冲配额已满，已自动关闭，请重新打开');
      }
    }
  }

  function pumpQueue() {
    if (!sourceBuffer || sourceBuffer.updating || sbQueue.length === 0) return;
    const next = sbQueue.shift();
    try {
      lastAppendedKind = next.kind;
      sourceBuffer.appendBuffer(next.payload);
    } catch (e) {
      lastAppendedKind = 0;
      const name = e?.name;
      if (name === 'QuotaExceededError') {
        handleQuotaExceeded(next);
      } else {
        void failAndClose(`画中画缓冲异常（${name || 'append failed'}），已自动关闭，请重新打开`);
      }
    }
  }

  function softResetSourceBuffer(codec, preserveQueue = false) {
    const sb = sourceBuffer;
    const ms = mediaSource;
    if (!sb || !ms || ms.readyState !== 'open') return false;
    if (!preserveQueue) {
      sbQueue = [];
      pendingInit = null;
    }
    if (sb.updating) {
      // Never call sb.abort() mid-appendBuffer: wait cleanly for updateend to avoid
      // ChunkDemuxer / VideoToolbox races on macOS Chromium.
      deferredSoftResetCodec = codec;
      return true;
    }
    try {
      if (codec !== currentCodec) {
        if (typeof sb.changeType === 'function') {
          sb.changeType(mimeFor(codec));
        } else if (codecFamily(codec) !== codecFamily(currentCodec)) {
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
      currentCodec = codec;
      lastAppendedKind = 0;
      lastIdrBufferedTime = 0;
      pendingSeekAfterReset = true;
      return true;
    } catch {
      return false;
    }
  }

  function attachSourceBufferListeners(v, mySb) {
    mySb.addEventListener('updateend', () => {
      if (sourceBuffer !== mySb) return;
      if (deferredSoftResetCodec) {
        const codec = deferredSoftResetCodec;
        deferredSoftResetCodec = null;
        if (!softResetSourceBuffer(codec, true)) {
          void failAndClose('画中画无法无缝切换到新画面，已自动关闭，请重新打开');
          return;
        }
        pumpQueue();
        return;
      }
      const finishedKind = lastAppendedKind;
      if (finishedKind === 2 || finishedKind === 3) {
        mediaAppendsSincePip++;
      }
      if (finishedKind === 2 && v.buffered && v.buffered.length > 0) {
        lastIdrBufferedTime = v.buffered.end(v.buffered.length - 1);
      }
      lastAppendedKind = 0;
      trimAndChaseLive(v);
      if (finishedKind === 2 && pendingAttempt && !deferredSoftResetCodec && isPipActiveOnVideo(v)) {
        settlePending(streamGen, { ok: true });
      }
      pumpQueue();
    });
    mySb.addEventListener('error', () => {
      if (sourceBuffer !== mySb) return;
      emitFault('sourcebuffer_error', '画中画 SourceBuffer 写入解码异常', `codec=${currentCodec || 'n/a'}`);
      void failAndClose('画中画缓冲解码异常，已自动关闭，请重新打开');
    });
  }

  function resetDirectMediaSource(v, codec) {
    detachMediaSource();
    currentCodec = codec;
    const MS = getMediaSourceCtor();
    if (!MS) return false;
    const mime = mimeFor(codec);
    if (!MS.isTypeSupported(mime)) return false;
    const myMs = new MS();
    mediaSource = myMs;
    const objUrl = urlApi.createObjectURL(myMs);
    v._msUrl = objUrl;
    v.src = objUrl;
    myMs.addEventListener('sourceopen', () => {
      if (mediaSource !== myMs || sourceBuffer || (myMs.sourceBuffers && myMs.sourceBuffers.length > 0)) return;
      try {
        const mySb = myMs.addSourceBuffer(mime);
        sourceBuffer = mySb;
        mySb.mode = 'segments';
        attachSourceBufferListeners(v, mySb);
        if (pendingInit) {
          sbQueue.unshift({ kind: 1, payload: pendingInit });
          pendingInit = null;
        }
        pumpQueue();
      } catch {
        void failAndClose('画中画初始化解码器失败，已自动关闭');
      }
    }, { once: true });
    v.play().catch(() => {});
    return true;
  }

  function handleInitMeta(v, gen, meta) {
    if (meta.screen_label) pendingLabel = meta.screen_label;
    const pipOpen = isPipActiveOnVideo(v);
    const hasUsableMs = pipOpen
      ? (!!mediaSource && mediaSource.readyState === 'open' && !!sourceBuffer)
      : !!mediaSource;
    const decision = decideInitAction(meta, {
      hasMediaSource: hasUsableMs,
      pipOpen,
      codec: currentCodec,
      dims: currentDims,
      epoch: currentEpoch,
      needsTimelineReset,
    });
    currentEpoch = decision.nextEpoch;

    if (decision.action === 'soft_reset_sb') {
      if (softResetSourceBuffer(meta.codec)) {
        needsTimelineReset = false;
        awaitingIdr = true;
        currentDims = decision.dimsKey;
        return;
      }
      settlePending(gen, { ok: false, reason: '画中画无法无缝切换到新画面，请关闭后重新打开' });
      void failAndClose('画中画无法无缝切换到新画面，已自动关闭，请重新打开');
      return;
    }
    if (decision.action === 'in_band_resize') {
      currentCodec = meta.codec;
      awaitingIdr = true;
      currentDims = decision.dimsKey;
      return;
    }
    if (decision.action === 'reset_ms') {
      needsTimelineReset = false;
      awaitingIdr = true;
      currentDims = decision.dimsKey;
      if (!resetDirectMediaSource(v, meta.codec)) {
        const reason = `当前浏览器不支持解码 ${meta.codec}，${RECOVERY_HINT}`;
        if (pendingAttempt && pendingAttempt.gen === gen) {
          settlePending(gen, { ok: false, reason });
        } else {
          void failAndClose(reason);
        }
      }
    }
  }

  function handleBinary(bytes) {
    if (bytes.length < 2) return;
    const kind = bytes[0];
    const payload = bytes.subarray(1);
    if (kind === 1 && !sourceBuffer) {
      pendingInit = payload;
      return;
    }
    if ((kind === 2 || kind === 3) && userPaused) return;
    const res = enqueueMediaSegment(sbQueue, kind, payload, awaitingIdr, 16);
    sbQueue = res.queue;
    awaitingIdr = res.awaitingIdr;
    if (res.needIdr) sendNeedIdr();
    if (!res.dropped) pumpQueue();
  }

  function enterPipNow(v) {
    try {
      if (typeof v.requestPictureInPicture === 'function' && doc.pictureInPictureEnabled !== false) {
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
          const deadline = setTimer(() => {
            v.removeEventListener('webkitpresentationmodechanged', onChange);
            resolve(v.webkitPresentationMode === 'picture-in-picture');
          }, webkitVerifyMs);
          function onChange() {
            if (v.webkitPresentationMode === 'picture-in-picture') {
              clearTimer(deadline);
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

  function hasTransientActivation() {
    const ua = nav?.userActivation;
    return !ua || ua.isActive;
  }

  function enterReadyState(screenKey, label) {
    clearReadyExpiry();
    emitState({ busyScreenId: null, readyScreenId: screenKey, activeScreenId: null, label });
    readyExpiryTimer = setTimer(() => {
      readyExpiryTimer = 0;
      if (state.readyScreenId === screenKey && !isPipActiveOnVideo(videoEl)) {
        stopDirectStream(true);
        pendingScreenKey = null;
        pendingLabel = '';
        resetUiState();
      }
    }, readyIdleTimeoutMs);
  }

  function startStream(v, screenKey, onStatus) {
    const myGen = ++streamGen;
    const result = new Promise((resolve) => {
      const timer = setTimer(() => {
        settlePending(myGen, { ok: false, reason: `等待画面首帧超时，请重试或${RECOVERY_HINT}` });
      }, firstFrameTimeoutMs);
      pendingAttempt = { gen: myGen, timer, settle: resolve };
    });

    const onFrameReady = () => {
      if (streamGen !== myGen) return;
      if (!hasDecodedFrame(v)) return;
      settlePending(myGen, { ok: true });
    };
    v.addEventListener('loadeddata', onFrameReady);
    v.addEventListener('canplay', onFrameReady);
    v.addEventListener('playing', onFrameReady);
    v.addEventListener('resize', onFrameReady);

    const loc = getLocation();
    const wsProto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
    const qs = screenKey === 'default' ? '' : `?screen=${encodeURIComponent(screenKey)}`;
    const myWs = new WsCtor(`${wsProto}//${loc.host}/api/admin/screens/ws${qs}`);
    myWs.binaryType = 'arraybuffer';
    ws = myWs;
    armWsWatchdog(myGen, myWs);

    myWs.onmessage = (ev) => {
      if (streamGen !== myGen || ws !== myWs) return;
      lastWsActivityAt = nowFn();
      if (typeof ev.data === 'string') {
        let meta;
        try { meta = JSON.parse(ev.data); } catch { return; }
        if (meta.type === 'init' && meta.codec) {
          handleInitMeta(v, myGen, meta);
        } else if (meta.type === 'host_lock' && meta.locked) {
          void failAndClose('主机已锁屏，画中画预览已暂停并自动关闭');
        } else if (meta.type === 'capture_hint' && meta.message) {
          if (pendingAttempt && pendingAttempt.gen === myGen) {
            settlePending(myGen, { ok: false, reason: String(meta.message) });
          } else {
            onStatus?.(String(meta.message), 'warn');
          }
        }
        return;
      }
      const bytes = new Uint8Array(ev.data);
      const wasAwaiting = awaitingIdr;
      handleBinary(bytes);
      if (wasAwaiting && !awaitingIdr && !deferredSoftResetCodec && isPipActiveOnVideo(v)) {
        settlePending(myGen, { ok: true });
      }
    };
    myWs.onerror = () => {
      if (streamGen !== myGen) return;
      settlePending(myGen, { ok: false, reason: '画中画视频流连接失败（请确认目标窗口未关闭且主机未锁屏/省电）' });
    };
    myWs.onclose = (ev) => {
      if (streamGen !== myGen) return;
      if (ws === myWs) ws = null;
      clearWsWatchdog();
      const closeReason = ev?.code === 4002
        ? '主机已锁屏，画中画已自动关闭'
        : ev?.code === 4001
          ? '管理员已断开该画面流，画中画已自动关闭'
          : '画中画视频流已断开（目标窗口可能已关闭）';
      if (pendingAttempt && pendingAttempt.gen === myGen) {
        settlePending(myGen, { ok: false, reason: closeReason });
        return;
      }
      if (state.activeScreenId || state.readyScreenId || state.busyScreenId) {
        if (ev?.code !== 1000 && ev?.code !== 4001 && ev?.code !== 4002) {
          emitFault(
            'ws_error',
            '画中画视频流连接异常中断',
            `code=${ev?.code ?? 'n/a'}${ev?.reason ? ` reason=${ev.reason}` : ''}`,
          );
        }
        const label = pendingLabel || state.label;
        const msg = ev?.code === 4002 || ev?.code === 4001
          ? closeReason
          : `「${label}」画面已结束，画中画已自动关闭。`;
        void closeDirectPip().then(() => onStatus?.(msg, 'info'));
      }
    };

    return result.finally(() => {
      v.removeEventListener('loadeddata', onFrameReady);
      v.removeEventListener('canplay', onFrameReady);
      v.removeEventListener('playing', onFrameReady);
      v.removeEventListener('resize', onFrameReady);
    });
  }

  async function toggleDirectScreenPip(screenId, titleFallback, onStatus) {
    statusCb = onStatus || null;
    const screenKey = normalizeKey(screenId);
    const v0 = videoEl;

    if (state.readyScreenId === screenKey && !state.busyScreenId && v0 && hasDecodedFrame(v0) && ws && ws.readyState === 1) {
      const readyGen = streamGen;
      clearReadyExpiry();
      emitState({ busyScreenId: screenKey, readyScreenId: null });
      const ok = await enterPipNow(v0);
      if (streamGen !== readyGen || !ws || ws.readyState !== 1) return;
      if (ok) {
        pendingScreenKey = screenKey;
        emitState({ activeScreenId: screenKey, readyScreenId: null, busyScreenId: null });
        onStatus?.(`已弹出「${pendingLabel || titleFallback}」画中画`, 'ok');
      } else {
        enterReadyState(screenKey, pendingLabel || titleFallback);
        onStatus?.('浏览器仍拒绝弹出画中画，请稍后再点一次', 'warn');
      }
      return;
    }

    // If the user clicks a currently busy button (or an active button while switching),
    // immediately cancel & close instead of trapping them behind a disabled button.
    if (state.busyScreenId === screenKey || (state.activeScreenId === screenKey && state.busyScreenId)) {
      await closeDirectPip();
      onStatus?.('已取消画中画', 'info');
      return;
    }

    // Unconditionally close when the UI says this screen's PiP is active, even if the browser's
    // pictureInPictureElement / webkitPresentationMode state drifted out of sync.
    if (state.activeScreenId === screenKey) {
      await closeDirectPip();
      onStatus?.('画中画已关闭', 'info');
      return;
    }

    if (state.busyScreenId) {
      onStatus?.('画中画正在启动，请稍候（或点顶部「取消画中画」）', 'info');
      return;
    }

    if (!isDirectVideoPipSupported()) {
      onStatus?.(`当前浏览器不支持系统画中画，${RECOVERY_HINT}`, 'warn');
      return;
    }

    const v = ensureVideoElement();
    const alreadyInPip = isPipActiveOnVideo(v);
    clearReadyExpiry();
    if (alreadyInPip) {
      closeWsOnly();
      sbQueue = [];
      pendingInit = null;
      awaitingIdr = true;
      needsTimelineReset = true;
      switchingScreen = true;
      userClosedDuringSwitch = false;
      userPaused = false;
    } else {
      // Do not synchronously run `v.removeAttribute('src'); v.load()` when immediately starting a
      // replacement stream: let `resetDirectMediaSource` assign the new ObjectURL cleanly.
      stopDirectStream(false);
    }
    pendingScreenKey = screenKey;
    pendingLabel = titleFallback;
    emitState({ busyScreenId: screenKey, readyScreenId: null, label: titleFallback });

    const myGen = streamGen + 1;
    const res = await startStream(v, screenKey, onStatus);
    if (res.cancelled || streamGen !== myGen) return;
    const wasSwitching = switchingScreen;
    switchingScreen = false;

    if (wasSwitching && userClosedDuringSwitch) {
      userClosedDuringSwitch = false;
      await closeDirectPip();
      onStatus?.('画中画已关闭', 'info');
      return;
    }

    if (!res.ok) {
      if (isPipActiveOnVideo(v)) {
        await closeDirectPip();
      } else {
        stopDirectStream(true);
        pendingScreenKey = null;
        pendingLabel = '';
        resetUiState();
      }
      onStatus?.(res.reason || `打开画中画失败，${RECOVERY_HINT}`, 'warn');
      return;
    }

    const label = pendingLabel || titleFallback;
    if (isPipActiveOnVideo(v)) {
      emitState({ activeScreenId: screenKey, busyScreenId: null, readyScreenId: null, label });
      onStatus?.(`画中画已切换至「${label}」`, 'ok');
      return;
    }

    if (hasTransientActivation()) {
      const ok = await enterPipNow(v);
      if (streamGen !== myGen || !ws || ws.readyState !== 1) return;
      if (ok) {
        emitState({ activeScreenId: screenKey, busyScreenId: null, readyScreenId: null, label });
        onStatus?.(`已弹出「${label}」画中画`, 'ok');
        return;
      }
    }
    enterReadyState(screenKey, label);
    onStatus?.(`「${label}」画面已就绪，请再点一次「弹出画中画」`, 'info');
  }

  return {
    getState: () => state,
    subscribe(fn) {
      listeners.add(fn);
      return () => { listeners.delete(fn); };
    },
    isDirectVideoPipSupported,
    toggleDirectScreenPip,
    closeDirectPip,
    _debug: () => ({ videoEl, ws, mediaSource, sourceBuffer, sbQueue, awaitingIdr, switchingScreen }),
  };
}
