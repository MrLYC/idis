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
  let lastWsActivityAt = 0;
  let statusCb = null;
  let pageHideBound = false;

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
    if (!v || !isPipActiveOnVideo(v)) return;
    try {
      if (doc.pictureInPictureElement === v && typeof doc.exitPictureInPicture === 'function') {
        await doc.exitPictureInPicture();
      } else if (v.webkitPresentationMode === 'picture-in-picture' && typeof v.webkitSetPresentationMode === 'function') {
        v.webkitSetPresentationMode('inline');
      }
    } catch {
      // ignore exit error
    }
  }

  async function closeDirectPip() {
    const v = videoEl;
    const wasInPip = isPipActiveOnVideo(v);
    switchingScreen = false;
    userClosedDuringSwitch = false;
    pendingScreenKey = null;
    pendingLabel = '';
    await exitPipIfActive(v);
    stopDirectStream(true, wasInPip);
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
      v.style.cssText = 'position:fixed;right:0;bottom:0;width:2px;height:2px;opacity:0.01;pointer-events:none;z-index:-1;';
    }
    v.addEventListener('enterpictureinpicture', () => {
      emitState({ activeScreenId: pendingScreenKey || state.activeScreenId, readyScreenId: null, label: pendingLabel || state.label });
    });
    v.addEventListener('leavepictureinpicture', onPipClosedByUser);
    v.addEventListener('webkitpresentationmodechanged', () => {
      if (v.webkitPresentationMode === 'picture-in-picture') {
        emitState({ activeScreenId: pendingScreenKey || state.activeScreenId, readyScreenId: null, label: pendingLabel || state.label });
      } else if (state.activeScreenId) {
        onPipClosedByUser();
      }
    });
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
    const plan = computeChasePlan({
      start: v.buffered.start(0),
      end: v.buffered.end(v.buffered.length - 1),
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
      settlePending(myGen, { ok: true });
    };
    v.addEventListener('loadeddata', onFrameReady, { once: true });
    v.addEventListener('canplay', onFrameReady, { once: true });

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
    });
  }

  async function toggleDirectScreenPip(screenId, titleFallback, onStatus) {
    statusCb = onStatus || null;
    const screenKey = normalizeKey(screenId);
    const v0 = videoEl;

    if (state.readyScreenId === screenKey && !state.busyScreenId && v0 && v0.readyState >= 1 && ws && ws.readyState === 1) {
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

    if (state.activeScreenId === screenKey && isPipActiveOnVideo(v0)) {
      await closeDirectPip();
      onStatus?.('画中画已关闭', 'info');
      return;
    }

    if (state.busyScreenId) {
      onStatus?.('画中画正在启动，请稍候', 'info');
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
