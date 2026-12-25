// ==================== MSE fMP4 EXTENDED SCREEN VIEWER ====================
function setStageOverlay(visible, title = '', sub = '', showReconnectBtn = false) {
  const ov = document.getElementById('stageOverlay');
  if (!ov) return;
  ov.classList.toggle('hidden', !visible);
  if (visible) {
    const t = document.getElementById('stageOverlayTitle');
    const s = document.getElementById('stageOverlaySub');
    const b = document.getElementById('stageOverlayBtn');
    if (t) t.textContent = title;
    if (s) s.textContent = sub;
    if (b) b.classList.toggle('hidden', !showReconnectBtn);
  }
}

function setStreamStatus(text, cls) {
  for (const id of ['streamStatus', 'fsStreamStatus']) {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = text;
      el.className = id === 'fsStreamStatus' ? 'badge fs-status-pill ' + cls : 'badge ' + cls;
      if (id === 'fsStreamStatus') el.title = text;
    }
  }
  if (cls === 'ok' && text === '实时画面中') {
    setStageOverlay(false);
  } else {
    const needBtn = cls === 'err' || manualReconnectRequired || text.includes('断开') || text.includes('已满') || text.includes('重连');
    const sub = text.includes('锁屏')
      ? ((manualReconnectRequired || text.includes('断开'))
        ? '当前策略为锁屏自动断开，主机解锁后请点击下方按钮重新连接'
        : '解锁主机后将自动恢复画面，无需刷新页面')
      : (text.includes('连接') ? '支持鼠标滚轮 / 双指缩放与拖拽浏览（只读模式）' : '');
    setStageOverlay(true, text, sub, needBtn);
  }
}

function scheduleReconnect(prefix, minDelayMs = 0) {
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (isViewerHidden()) {
    setStreamStatus(`${prefix}，切回前台后将自动重连`, 'warn');
    return;
  }
  const base = Math.min(15000, Math.max(minDelayMs, 1000 * Math.pow(2, Math.min(reconnectAttempt, 4))));
  const delay = Math.round(base + Math.random() * 500);
  reconnectAttempt += 1;
  const secs = Math.max(1, Math.round(delay / 1000));
  setStreamStatus(`${prefix}，${secs} 秒后自动重连...`, 'err');
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    if (currentTab === 'view' && !isViewerHidden()) {
      checkAuth();
    }
  }, delay);
}

function tryRecoverMediaSource(reason) {
  const now = Date.now();
  if (now - mseErrorWindowStart > 15000) {
    mseErrorWindowStart = now;
    mseErrorCount = 0;
  }
  mseErrorCount += 1;
  if (mseRecoverTimer) { clearTimeout(mseRecoverTimer); mseRecoverTimer = null; }
  if (mseErrorCount > 5) {
    sourceBuffer = null;
    sbQueue = [];
    setStreamStatus('解码反复异常，请点击「重连画面」或降低画质', 'err');
    return;
  }
  if (currentTab === 'view' && authStatus.viewer_logged_in) {
    const backoffMs = Math.min(2000, 300 * Math.pow(2, mseErrorCount - 1));
    sourceBuffer = null;
    sbQueue = [];
    mseRecoverPending = true;
    setStreamStatus(`${reason}，正在自动恢复 (${mseErrorCount}/5)...`, 'warn');
    mseRecoverTimer = setTimeout(() => {
      mseRecoverTimer = null;
      if (currentTab === 'view' && authStatus.viewer_logged_in && !isViewerHidden() && !manualReconnectRequired) {
        mseRecoverPending = false;
        // Reconnect WS so server starts a fresh tfdt=0 timeline and immediately seeds a cached IDR
        // (avoids black screen on static desktops after MSE eviction/wake).
        reconnectStream(true);
      }
    }, backoffMs);
  }
}

function exitVideoPipSafe(video) {
  if (!isVideoPipActive()) return;
  try {
    if (document.pictureInPictureElement && typeof document.exitPictureInPicture === 'function') {
      document.exitPictureInPicture().catch(() => {});
    }
    if (video && video.webkitPresentationMode === 'picture-in-picture' && typeof video.webkitSetPresentationMode === 'function') {
      video.webkitSetPresentationMode('inline');
    }
  } catch (_) {}
}

function isSameProfileLevelOnlyChange(prevCodec, nextCodec) {
  if (!prevCodec || !nextCodec || prevCodec === nextCodec) return false;
  const a = String(prevCodec).toLowerCase();
  const b = String(nextCodec).toLowerCase();
  return /^avc1\.[0-9a-f]{6}$/.test(a) && /^avc1\.[0-9a-f]{6}$/.test(b) && a.slice(0, 9) === b.slice(0, 9);
}

function softResetViewerSourceBuffer(codec, preserveQueue = false) {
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
    const mime = `video/mp4; codecs="${codec}"`;
    if (codec !== currentCodec) {
      if (typeof sb.changeType === 'function') {
        sb.changeType(mime);
      } else if ((codec || '').split('.')[0].toLowerCase() !== (currentCodec || '').split('.')[0].toLowerCase()) {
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
    idrStartTimes = [];
    pendingIdrStartHint = 0;
    pendingIdrPrevRanges = 0;
    pendingSeekAfterReset = true;
    mseRecoverPending = false;
    return true;
  } catch (_) {
    return false;
  }
}

function attachResetMediaSourceVideoHandlers(video, myMs) {
  video.onplaying = () => {
    if (mediaSource !== myMs) return;
    mseErrorCount = 0;
    if (ws && ws.readyState === WebSocket.OPEN) {
      setStreamStatus('实时画面中', 'ok');
    }
  };
  video.onerror = () => {
    if (mediaSource !== myMs) return;
    const errCode = video.error ? video.error.code : null;
    const errPayload = {
      code: errCode,
      message: video.error ? video.error.message : null,
      codec: currentCodec,
      dims: currentDims,
    };
    debugTrace('video_error', errPayload);
    // Ignore MEDIA_ERR_ABORTED (code === 1) and hidden-tab/unload GPU decoder teardown.
    if (errCode !== 1 && !viewerPageUnloading && !isViewerHidden()) {
      reportViewerFault('mse_error', errPayload);
    }
    tryRecoverMediaSource('解码异常');
  };
}

function onViewerSourceBufferUpdateEnd(mySb, video) {
  if (sourceBuffer !== mySb) return;
  if (deferredSoftResetCodec) {
    const nextCodec = deferredSoftResetCodec;
    deferredSoftResetCodec = null;
    if (!softResetViewerSourceBuffer(nextCodec, true)) {
      resetMediaSource(nextCodec, lastInitPayload);
      requestStreamIdr();
      return;
    }
    pumpQueue();
    return;
  }
  if (lastAppendedKind === 2 && video && video.buffered.length > 0) {
    const bLen = video.buffered.length;
    const idrStart = (bLen > pendingIdrPrevRanges || pendingIdrPrevRanges === 0)
      ? video.buffered.start(bLen - 1)
      : pendingIdrStartHint;
    const bufStart = video.buffered.start(0);
    idrStartTimes = idrStartTimes.filter((t) => t >= bufStart - 0.5 && Math.abs(t - idrStart) > 0.01);
    idrStartTimes.push(idrStart);
    if (idrStartTimes.length > 64) idrStartTimes.splice(0, idrStartTimes.length - 64);
    lastIdrBufferedTime = video.buffered.end(bLen - 1);
  }
  lastAppendedKind = 0;
  trimAndChaseLive(video);
  pumpQueue();
}

function onResetMediaSourceOpen(myMs, video, mime, codec) {
  if (mediaSource !== myMs || sourceBuffer || (myMs.sourceBuffers && myMs.sourceBuffers.length > 0)) return;
  debugTrace('mse_sourceopen', { codec, dims: currentDims });
  try {
    const mySb = myMs.addSourceBuffer(mime);
    sourceBuffer = mySb;
    mySb.mode = 'segments';
    mySb.addEventListener('error', () => {
      if (sourceBuffer !== mySb) return;
      debugTrace('mse_sb_error', { codec: currentCodec, dims: currentDims });
      reportViewerFault('sourcebuffer_error', { codec: currentCodec, dims: currentDims });
      tryRecoverMediaSource('缓冲异常');
    });
    mySb.addEventListener('updateend', () => onViewerSourceBufferUpdateEnd(mySb, video));
    if (pendingInit) {
      sbQueue.unshift({ kind: 1, payload: pendingInit });
      pendingInit = null;
    }
    pumpQueue();
  } catch (e) {
    setStreamStatus('MSE 初始化失败: ' + e.message, 'err');
    reportViewerFault('mse_error', { stage: 'sourceopen', msg: String(e && e.message || e).slice(0, 100) });
  }
}

function resetMediaSource(codec, initToReplay = null) {
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  // Never swap `video.src` while Video PiP is active (macOS Chromium VideoOverlayWindowMac crash guard).
  exitVideoPipSafe(video);
  sbQueue = [];
  sourceBuffer = null;
  mediaSource = null;
  deferredSoftResetCodec = null;
  pendingSeekAfterReset = false;
  mseRecoverPending = false;
  lastAppendedKind = 0;
  lastIdrBufferedTime = 0;
  idrStartTimes = [];
  pendingIdrStartHint = 0;
  pendingIdrPrevRanges = 0;
  currentCodec = codec;
  pendingInit = initToReplay || null;

  const MS = window.MediaSource || window.ManagedMediaSource;
  if (!MS) {
    setStreamStatus('当前浏览器不支持 MSE/fMP4 播放', 'err');
    reportViewerFault('mse_unsupported', { stage: 'reset' });
    return;
  }
  const mime = `video/mp4; codecs="${codec}"`;
  if (!MS.isTypeSupported(mime)) {
    setStreamStatus('浏览器不支持编解码器 ' + codec, 'err');
    reportViewerFault('codec_unsupported', { codec });
    return;
  }

  // Defer revoking the previous ObjectURL and avoid synchronous `removeSourceBuffer()` /
  // `endOfStream()` calls right before reassigning `video.src`, preventing macOS Chromium
  // VideoToolbox / VideoOverlayWindowMac teardown races.
  if (video._msUrl) {
    const oldUrl = video._msUrl;
    video._msUrl = null;
    setTimeout(() => { try { URL.revokeObjectURL(oldUrl); } catch (_) {} }, 250);
  }
  const myMs = new MS();
  mediaSource = myMs;
  // Required by Apple ManagedMediaSource on iOS 17+/iPadOS 17+ Safari before assigning src,
  // otherwise `sourceopen` never fires and the screen stays black.
  try { video.disableRemotePlayback = true; } catch (_) {}
  const objUrl = URL.createObjectURL(myMs);
  video._msUrl = objUrl;
  video.src = objUrl;
  attachResetMediaSourceVideoHandlers(video, myMs);
  myMs.addEventListener('sourceopen', () => onResetMediaSourceOpen(myMs, video, mime, codec), { once: true });
  video.play().catch(() => {});
}

function requestStreamIdr() {
  const now = Date.now();
  if (now - lastNeedIdrAt < 400) return;
  lastNeedIdrAt = now;
  sendWsJson({ type: 'need_idr' });
}

function snapshotPendingIdrStart(kind) {
  if (kind !== 2) return;
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  const len = video?.buffered?.length ?? 0;
  pendingIdrPrevRanges = len;
  pendingIdrStartHint = len > 0 ? video.buffered.end(len - 1) : 0;
}

function pumpQueue() {
  if (!sourceBuffer || sourceBuffer.updating || sbQueue.length === 0) return;
  const next = sbQueue.shift();
  try {
    lastAppendedKind = next.kind;
    snapshotPendingIdrStart(next.kind);
    sourceBuffer.appendBuffer(next.payload);
  } catch (e) {
    lastAppendedKind = 0;
    if (e.name === 'QuotaExceededError') {
      reportViewerFault('quota_exceeded', { queue_len: sbQueue.length, dims: currentDims });
      // Preserve init segment (including `next` itself if it was an init segment) when evicting media backlog.
      if (next.kind === 1) {
        sbQueue.unshift(next);
      }
      sbQueue = sbQueue.filter(item => item.kind === 1);
      mseAwaitingIdr = true;
      requestStreamIdr();
      const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
      let evicted = false;
      if (video && video.buffered.length > 0) {
        const start = video.buffered.start(0);
        const end = video.buffered.end(video.buffered.length - 1);
        const removeEnd = video.currentTime > start + 0.3
          ? Math.min(end - 0.5, video.currentTime - 0.2)
          : (end - start > 1.0 ? end - 0.5 : 0);
        if (removeEnd > start + 0.1) {
          try {
            sourceBuffer.remove(start, removeEnd);
            evicted = true;
          } catch (_) {}
        }
      }
      if (!evicted) {
        tryRecoverMediaSource('解码缓冲配额已满');
      }
    } else if (currentCodec) {
      const benignClose =
        (e && (e.name === 'InvalidStateError' || e.name === 'AbortError')) &&
        (!mediaSource || mediaSource.readyState !== 'open' || viewerPageUnloading);
      if (!benignClose && !isViewerHidden()) {
        reportViewerFault('sourcebuffer_error', { name: e.name, msg: String(e && e.message || '').slice(0, 100) });
      }
      // Route through the 5-retry circuit breaker instead of resetting unconditionally.
      tryRecoverMediaSource('解码缓冲异常');
    }
  }
}

function reportMultiRangeMseStallIfNeeded(video, forceSeek, lastRangeStart, end) {
  // Note: `video.currentTime > end + 0.12` is completely normal on static macOS ScreenCaptureKit
  // desktops (no frames sent while <video> clock advances) and is silently clamped below — never
  // report it as `mse_stall`. Only report sustained multi-range gaps during active foreground playback.
  if (
    !forceSeek &&
    !isViewerHidden() &&
    !pipUserPaused &&
    !p2pHostLocked &&
    !video.paused &&
    !video.seeking &&
    video.readyState >= 2 &&
    video.buffered.length > 1 &&
    video.currentTime < lastRangeStart
  ) {
    reportViewerFault('mse_stall', {
      ranges: video.buffered.length,
      ct: Number(video.currentTime.toFixed(2)),
      range_start: Number(lastRangeStart.toFixed(2)),
      end: Number(end.toFixed(2)),
    });
  }
}

function updateLivePlaybackCatchup(video, forceSeek, lastRangeStart, end, lag) {
  // 4-stage smooth live catch-up: use gentle playbackRate ramps up to 1.0s so mobile/Android
  // MediaCodec never stutters on hard seeks mid-GOP; hard-seek immediately across multi-range
  // gaps (currentTime < lastRangeStart), static-screen clock runaway (> end + 0.12), >1.0s lag, or soft-reset.
  if (forceSeek || video.currentTime < lastRangeStart || video.currentTime > end + 0.12 || lag > 1.0) {
    video.playbackRate = 1.0;
    video.currentTime = Math.max(lastRangeStart, end - 0.05);
    if (lag > 1.0) requestStreamIdr();
  } else if (lag > 0.45) {
    if (video.playbackRate !== 1.25) video.playbackRate = 1.25;
  } else if (lag > 0.25) {
    if (video.playbackRate !== 1.12) video.playbackRate = 1.12;
  } else if (lag > 0.12) {
    if (video.playbackRate !== 1.05) video.playbackRate = 1.05;
  } else if (lag <= 0.10 && video.playbackRate !== 1.0) {
    video.playbackRate = 1.0;
  }
}

function pickActiveGopStart(ct) {
  for (let i = idrStartTimes.length - 1; i >= 0; i--) {
    if (idrStartTimes[i] <= ct + 0.05) return idrStartTimes[i];
  }
  return null;
}

function evictStaleMediaBuffer(video, start, lastRangeStart, end) {
  // Evict dead pre-gap ranges first; otherwise evict old history strictly BEFORE the active
  // GOP's IDR start timestamp so 15fps/2s/8s GOP IPPP streams never orphan active P-frames.
  if (lastRangeStart > start + 0.5 && video.currentTime >= lastRangeStart) {
    const gapEvictEnd = Math.min(lastRangeStart - 0.05, video.currentTime - 0.05);
    if (gapEvictEnd > start + 0.1) {
      try { sourceBuffer.remove(start, gapEvictEnd); } catch (_) {}
    }
    return;
  }
  if (end - start <= 9.5 || video.currentTime - start <= 3.0) return;
  let removeEnd = 0;
  if (idrStartTimes.length > 0) {
    const activeGopStart = pickActiveGopStart(video.currentTime);
    if (activeGopStart !== null && activeGopStart > start + 0.25) {
      removeEnd = Math.min(video.currentTime - 1.2, activeGopStart - 0.15);
    } else if (end - start > 30.0) {
      removeEnd = video.currentTime - 1.2;
    }
  } else if (lastIdrBufferedTime > start + 0.1 && lastIdrBufferedTime <= video.currentTime) {
    removeEnd = Math.min(video.currentTime - 1.2, lastIdrBufferedTime - 0.05);
  } else if (lastIdrBufferedTime === 0 || end - start > 30.0) {
    removeEnd = video.currentTime - 1.2;
  }
  if (removeEnd > start + 0.5) {
    try { sourceBuffer.remove(start, removeEnd); } catch (_) {}
  }
}

function trimAndChaseLive(video) {
  if (!sourceBuffer || sourceBuffer.updating) return;
  if (video.buffered.length === 0) return;
  const start = video.buffered.start(0);
  const lastIdx = video.buffered.length - 1;
  const lastRangeStart = video.buffered.start(lastIdx);
  const end = video.buffered.end(lastIdx);
  const lag = end - video.currentTime;
  const forceSeek = pendingSeekAfterReset;
  if (forceSeek) pendingSeekAfterReset = false;
  reportMultiRangeMseStallIfNeeded(video, forceSeek, lastRangeStart, end);
  updateLivePlaybackCatchup(video, forceSeek, lastRangeStart, end, lag);
  if (video.paused && !isViewerHidden() && !pipUserPaused) {
    video.play().catch(() => {});
  }
  evictStaleMediaBuffer(video, start, lastRangeStart, end);
}

