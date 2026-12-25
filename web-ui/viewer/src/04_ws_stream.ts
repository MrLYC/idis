function applyStreamInitTargetScreen(meta) {
  if (!('target_screen' in meta)) return;
  const nextTarget = meta.target_screen || '';
  if (nextTarget === currentTargetScreen) return;
  currentTargetScreen = nextTarget;
  syncViewerUrlTargetScreen(nextTarget);
  syncViewerScreenSelectValues();
  updateControlUi();
}

function isOpenPipMediaSourceReady() {
  return isVideoPipActive()
    && !!mediaSource
    && mediaSource.readyState === 'open'
    && !!sourceBuffer;
}

function reconcilePipStreamInitMediaSource(meta, dimsKey, needsTimelineReset, codecChanged, dimsChanged, levelOnlyChange) {
  // While Video PiP is active, NEVER swap `video.src` (which can crash Chromium's macOS PiP
  // compositor): reuse the attached MediaSource in-band for resizes / H.264 level changes and
  // soft-reset the SourceBuffer (`abort` + `remove` + fresh init segment) for reconnects / switches.
  if (needsTimelineReset || codecChanged) {
    activeStreamNeedsFreshMs = false;
    mseAwaitingIdr = true;
    currentDims = dimsKey;
    if (!softResetViewerSourceBuffer(meta.codec)) {
      resetMediaSource(meta.codec, lastInitPayload);
      requestStreamIdr();
    }
  } else if (dimsChanged || levelOnlyChange) {
    currentCodec = meta.codec;
    mseAwaitingIdr = true;
    currentDims = dimsKey;
  }
}

function reconcileStreamInitMediaSource(meta, fromP2p) {
  const dimsKey = `${meta.width}x${meta.height}`;
  const epochChanged = typeof meta.epoch === 'number' && currentEpoch !== null && meta.epoch !== currentEpoch;
  const levelOnlyChange = isSameProfileLevelOnlyChange(currentCodec, meta.codec);
  const codecChanged = currentCodec !== meta.codec && !levelOnlyChange;
  const dimsChanged = currentDims !== dimsKey;
  const explicitReset = !fromP2p && !!meta.reset && !p2pActive;
  const needsTimelineReset = activeStreamNeedsFreshMs || epochChanged || explicitReset;
  const hasOpenPipMs = isOpenPipMediaSourceReady();
  if (typeof meta.epoch === 'number') {
    currentEpoch = meta.epoch;
  }
  if (hasOpenPipMs) {
    reconcilePipStreamInitMediaSource(meta, dimsKey, needsTimelineReset, codecChanged, dimsChanged, levelOnlyChange);
  } else if (needsTimelineReset || !mediaSource || codecChanged || dimsChanged || levelOnlyChange) {
    activeStreamNeedsFreshMs = false;
    mseAwaitingIdr = true;
    currentDims = dimsKey;
    resetMediaSource(meta.codec);
  }
}

function handleStreamInitMeta(meta, rawJson, fromP2p) {
  const video = document.getElementById('screenVideo');
  if (video && !p2pHostLocked) video.style.opacity = '1';
  const metaText = `${meta.width}×${meta.height} @ ${meta.fps}fps (${meta.codec})`;
  document.getElementById('streamMeta').textContent = metaText;
  const fsMeta = document.getElementById('fsStreamMeta');
  if (fsMeta) fsMeta.textContent = metaText;
  if (meta.source || meta.screen_label) {
    setStreamSourceBadge(meta.source, meta.independent, meta.screen_label);
  }
  if (typeof meta.control_toggle_hotkey === 'string') {
    applyServerControlToggleHotkey(meta.control_toggle_hotkey);
  }
  applyStreamInitTargetScreen(meta);
  if (!p2pHostLocked) setStreamStatus('实时画面中', 'ok');
  lastStreamMetaJson = rawJson;
  relayToP2pChildren(3, new TextEncoder().encode(rawJson));
  reconcileStreamInitMediaSource(meta, fromP2p);
}

function handleStreamSourceMeta(meta, rawJson) {
  if (meta.source || meta.screen_label) {
    setStreamSourceBadge(meta.source, meta.independent, meta.screen_label);
  }
  if ('target_screen' in meta) {
    const nextTarget = meta.target_screen || '';
    if (nextTarget !== currentTargetScreen) {
      currentTargetScreen = nextTarget;
      syncViewerUrlTargetScreen(nextTarget);
      syncViewerScreenSelectValues();
      updateControlUi();
      activeStreamNeedsFreshMs = true;
      mseAwaitingIdr = true;
      if (nextTarget) {
        closeP2pParent(null);
        for (const cid of Array.from(p2pChildren.keys())) closeP2pChild(cid);
      }
      setStreamStatus(`正在切换至 ${meta.screen_label || '目标屏幕'}...`, 'info');
    }
  }
  relayToP2pChildren(3, new TextEncoder().encode(rawJson));
}

function handleStreamMeta(meta, rawJson, fromP2p) {
  if (!fromP2p && p2pActive) return;
  if (meta.type === 'init') {
    handleStreamInitMeta(meta, rawJson, fromP2p);
  } else if (meta.type === 'source') {
    handleStreamSourceMeta(meta, rawJson);
  }
}

function handleStreamBinary(kind, payload, fromP2p) {
  // Drop overlapping WS direct frames once P2P relay is confirmed active (prevents duplicate
  // segments being appended into SourceBuffer during WS -> P2P handoff).
  if (!fromP2p && p2pActive) return;
  if (kind === 1) {
    lastInitPayload = payload;
    relayToP2pChildren(1, payload);
    if (!sourceBuffer) {
      pendingInit = payload;
    } else {
      // Keep init segment strictly ordered; never drop init segments during backlog trimming.
      sbQueue.push({ kind: 1, payload });
      pumpQueue();
    }
  } else if (kind === 2 || kind === 3) {
    const isIdr = kind === 2;
    const wasAwaitingIdr = mseAwaitingIdr;
    if (!isIdr && mseAwaitingIdr) {
      requestStreamIdr();
      return;
    }
    if (isIdr) {
      mseAwaitingIdr = false;
      lastMediaPayload = payload;
      relayToP2pChildren(2, payload);
    } else {
      relayToP2pChildren(5, payload);
    }
    if (pipUserPaused) {
      return;
    }
    if (isIdr) {
      const queuedMedia = sbQueue.reduce((n, item) => n + (item.kind !== 1 ? 1 : 0), 0);
      const hasQueuedInit = sbQueue.some(item => item.kind === 1);
      // Only flush stale media frames when recovering from an IDR wait, crossing an init
      // segment, or draining a >=4 frame backlog; keep 1-3 contiguous P-frames during normal bursts.
      if (wasAwaitingIdr || hasQueuedInit || queuedMedia >= 4) {
        sbQueue = sbQueue.filter(item => item.kind === 1);
      }
    }
    // Only drop older media frames, NEVER drop queued init segments (kind === 1).
    // Allow up to 16 queued frames (~530ms at 30fps) so normal mobile Wi-Fi TCP bursts never wipe
    // consecutive IPPP P-frames and stall waiting for a round-trip IDR.
    const mediaCount = sbQueue.reduce((n, item) => n + (item.kind !== 1 ? 1 : 0), 0);
    if (mediaCount > 16) {
      sbQueue = sbQueue.filter(item => item.kind === 1);
      if (!isIdr) {
        mseAwaitingIdr = true;
        requestStreamIdr();
        return;
      }
    }
    sbQueue.push({ kind, payload });
    pumpQueue();
  }
  void fromP2p;
}

function scheduleStreamHiddenTabPause(myWs) {
  if (tabHidePauseTimer) clearTimeout(tabHidePauseTimer);
  tabHidePauseTimer = setTimeout(() => {
    tabHidePauseTimer = null;
    if (isViewerHidden() && ws === myWs && myWs.readyState === WebSocket.OPEN && p2pChildren.size === 0) {
      tabVisibilitySentHidden = true;
      sendWsJson({ type: 'viewer_visibility', visible: false });
    }
  }, 3000);
}

function startStreamWsWatchdog(myWs) {
  if (wsWatchdogTimer) clearInterval(wsWatchdogTimer);
  wsWatchdogTimer = setInterval(() => {
    if (ws !== myWs || isViewerHidden()) return;
    if (myWs.readyState === WebSocket.OPEN && Date.now() - lastServerActivityAt > 45000) {
      debugTrace('ws_watchdog_timeout', { silent_ms: Date.now() - lastServerActivityAt });
      reconnectStream();
    }
  }, 5000);
}

function startStreamDebugStatsTimer() {
  if (debugStatsTimer) clearInterval(debugStatsTimer);
  if (!(authStatus.debug_trace_active ?? authStatus.debug_enabled)) return;
  debugStatsTimer = setInterval(() => {
    const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
    if (!video) return;
    const bufEnd = video.buffered.length ? video.buffered.end(video.buffered.length - 1) : 0;
    debugTrace('viewer_stats', {
      video_w: video.videoWidth,
      video_h: video.videoHeight,
      ready_state: video.readyState,
      paused: video.paused,
      current_time: Number(video.currentTime.toFixed(2)),
      buffered_end: Number(bufEnd.toFixed(2)),
      queue_len: sbQueue.length,
      fullscreen: isPageFullscreen(),
      p2p_active: p2pActive,
      p2p_children: p2pChildren.size,
    });
  }, 5000);
}

function onStreamWsOpen(myWs) {
  if (ws !== myWs) return;
  reconnectAttempt = 0;
  lastServerActivityAt = Date.now();
  setStreamStatus('已连接，等待画面...', 'info');
  debugTrace('ws_open', { screen: currentTargetScreen || 'default' });
  // Announce WebRTC P2P capability so server can build a shallow LAN relay tree for >=2 viewers.
  const relayPrio = getP2pRelayPriority();
  sendWsJson({
    type: 'p2p_hello',
    supported: typeof RTCPeerConnection === 'function',
    can_relay: relayPrio > 0,
    relay_priority: relayPrio,
  });
  if (isVideoPipActive()) {
    sendWsJson({ type: 'viewer_pip', active: true });
  }
  if (canSwitchViewerScreen()) {
    requestViewerScreenList(true);
  }
  // If the viewer tab was backgrounded while waiting for Admin approval, schedule the standard
  // 3s hidden-tab pause so the host doesn't stream 1080p into an invisible tab indefinitely.
  if (isViewerHidden()) {
    scheduleStreamHiddenTabPause(myWs);
  } else {
    void requestViewerWakeLock();
  }
  startStreamWsWatchdog(myWs);
  startStreamDebugStatsTimer();
}

function handleStreamP2pControlMeta(meta) {
  switch (meta.type) {
    case 'p2p_welcome':
      p2pHubEnabled = !!meta.enabled;
      return true;
    case 'p2p_add_child':
      startP2pParentForChild(meta.child_id);
      return true;
    case 'p2p_remove_child':
      closeP2pChild(meta.child_id);
      return true;
    case 'p2p_assign_parent':
      prepareP2pChildForParent(meta.parent_id);
      return true;
    case 'p2p_parent_lost':
      closeP2pParent(null);
      return true;
    case 'p2p_reset':
      closeP2pParent(null);
      for (const cid of Array.from(p2pChildren.keys())) closeP2pChild(cid);
      return true;
    case 'p2p_signal':
      handleP2pSignal(meta.from, meta.signal);
      return true;
    default:
      return false;
  }
}

function handleStreamControlStateMeta(meta) {
  const prevGranted = remoteControlGranted;
  remoteControlGranted = !!meta.granted;
  if (typeof meta.can_self_toggle_control === 'boolean') {
    canSelfToggleControl = meta.can_self_toggle_control;
  }
  if (typeof meta.can_send_sas === 'boolean') {
    hostCanSendSas = meta.can_send_sas;
  }
  if (typeof meta.control_toggle_hotkey === 'string') {
    applyServerControlToggleHotkey(meta.control_toggle_hotkey);
  }
  if (remoteControlGranted) {
    if (typeof annotActive !== 'undefined' && annotActive) {
      closeAnnotateMode();
    }
    remoteControlActive = true;
    sendViewerCursorModePref();
    if (!prevGranted) {
      resetViewZoom();
      showToast(
        canSelfToggleControl
          ? '已进入键鼠模式（固定键鼠设备，可随时在工具栏切换）'
          : '管理员已授予临时键鼠权限：已进入键鼠模式',
        'ok'
      );
    }
  } else {
    remoteControlActive = false;
    ctrlPointerDown = false;
    if (prevGranted && !(typeof isAnnotateModeActive === 'function' && isAnnotateModeActive())) {
      showToast(
        canSelfToggleControl
          ? '已退出键鼠模式，切回观看模式（可随时重新进入）'
          : '键鼠权限已收回，已切回观看模式',
        'warn'
      );
    }
  }
  updateControlUi();
}

function handleStreamSwitchScreenAck(meta) {
  if (!meta.ok) {
    showToast(meta.error || '切换当前画面失败', 'err');
    syncViewerScreenSelectValues();
    return;
  }
  const nextTarget = meta.target_screen || '';
  currentTargetScreen = nextTarget;
  syncViewerUrlTargetScreen(nextTarget);
  syncViewerScreenSelectValues();
}

function handleStreamClipboardDataMeta(meta) {
  if (!meta.ok) {
    showToast(meta.error || '读取主机剪贴板失败', 'warn');
    return;
  }
  const txt = String(meta.text || '');
  const area = document.getElementById('clipboardTextArea') as HTMLTextAreaElement | null;
  if (area) area.value = txt;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
    navigator.clipboard.writeText(txt)
      .then(() => showToast('已读取主机剪贴板并复制到本机', 'ok'))
      .catch(() => showToast('已读取主机剪贴板，请点「复制本机」', 'info'));
  } else {
    showToast('已读取主机剪贴板，请点「复制本机」', 'info');
  }
}

function handleStreamHostLockMeta(meta) {
  p2pHostLocked = !!meta.locked;
  mseAwaitingIdr = true;
  const video = document.getElementById('screenVideo');
  if (meta.locked) {
    lastMediaPayload = null;
    if (video) video.style.opacity = '0';
    resetRemoteCursorState();
    setStreamStatus('主机已锁屏，投屏已暂停（解锁后自动恢复）', 'warn');
    return;
  }
  if (video) video.style.opacity = '1';
  syncRemoteCursorLocalHide();
  if (video && (video as HTMLVideoElement).readyState >= 2) {
    setStreamStatus('实时画面中', 'ok');
  } else {
    setStreamStatus('主机已解锁，正在恢复画面...', 'ok');
  }
}

function handleStreamOtherControlMeta(meta) {
  if (typeof meta.control_toggle_hotkey === 'string') {
    applyServerControlToggleHotkey(meta.control_toggle_hotkey);
  }
  switch (meta.type) {
    case 'control_state':
      handleStreamControlStateMeta(meta);
      return true;
    case 'cursor_mode':
      setClientCursorMode(!!meta.enabled, !!meta.forced);
      return true;
    case 'annotation_state':
      handleAnnotationState(meta);
      return true;
    case 'screens_list':
      handleViewerScreensList(meta);
      return true;
    case 'switch_screen_ack':
      handleStreamSwitchScreenAck(meta);
      return true;
    case 'clipboard_data':
      handleStreamClipboardDataMeta(meta);
      return true;
    case 'clipboard_ack':
      showToast(meta.ok ? '已写入主机剪贴板' : (meta.error || '写入主机剪贴板失败'), meta.ok ? 'ok' : 'warn');
      return true;
    case 'host_lock':
      handleStreamHostLockMeta(meta);
      return true;
    default:
      if (meta.type === 'capture_hint' && meta.message) {
        setStreamStatus(String(meta.message), 'warn');
        showToast(String(meta.message), 'warn');
        return true;
      }
      return false;
  }
}

function onStreamWsMessage(streamSession, ev) {
  if (ws !== streamSession.ws) return;
  lastServerActivityAt = Date.now();
  if (typeof ev.data === 'string') {
    try {
      const meta = JSON.parse(ev.data);
      if (meta.type === 'hb') return;
      if (handleStreamP2pControlMeta(meta)) return;
      if (handleStreamOtherControlMeta(meta)) return;
      streamSession.gotFrame = true;
      handleStreamMeta(meta, ev.data, false);
    } catch (_) {}
    return;
  }
  const bytes = new Uint8Array(ev.data);
  if (bytes.length < 2) return;
  const binKind = bytes[0];
  if (binKind === 4 || binKind === 5) return;
  streamSession.gotFrame = true;
  handleStreamBinary(binKind, bytes.subarray(1), false);
}

function clearStreamWsTimers() {
  if (debugStatsTimer) { clearInterval(debugStatsTimer); debugStatsTimer = null; }
  if (wsWatchdogTimer) { clearInterval(wsWatchdogTimer); wsWatchdogTimer = null; }
  if (mseRecoverTimer) { clearTimeout(mseRecoverTimer); mseRecoverTimer = null; }
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (tabHidePauseTimer) { clearTimeout(tabHidePauseTimer); tabHidePauseTimer = null; }
}

async function handleStreamWsClose4001(myGen) {
  // Check whether the disconnect was due to auth/approval revocation or an explicit admin kick.
  // Never auto-reconnect an explicitly kicked viewer whose auth is still valid (BUG-C2-1).
  const r = await api('/api/auth/status');
  if (streamGen !== myGen) return;
  if (r.ok && (!r.data.viewer_logged_in || (r.data.web_require_approval && r.data.viewer_approved === false))) {
    manualReconnectRequired = false;
    // When revoked by the admin while streaming, do NOT immediately re-enqueue a new pending
    // approval loop — require explicit user click on "重新申请审批".
    if (r.data.web_require_approval && r.data.viewer_approved === false) {
      viewerApprovalDenied = true;
    }
    checkAuth();
    return;
  }
  manualReconnectRequired = true;
  if (r.ok && r.data.max_web_viewers === 0) {
    setStreamStatus(
      '主机当前未开放网页观看（观看上限为 0），请在管理后台开启或调大网页观看人数上限后点击「重连画面」',
      'warn'
    );
    return;
  }
  setStreamStatus('已被管理员断开，点击「重连画面」重试', 'warn');
}

async function handleStreamWsPreFrameClose(myGen) {
  const r = await api('/api/auth/status');
  if (streamGen !== myGen) return true;
  if (!r.ok) return false;
  if (!r.data.viewer_logged_in || (r.data.web_require_approval && r.data.viewer_approved === false)) {
    checkAuth();
    return true;
  }
  if (r.data.host_lock_disconnect_blocked) {
    manualReconnectRequired = true;
    setStreamStatus('主机已锁屏，已自动断开投屏（解锁后点击「重连画面」）', 'warn');
    return true;
  }
  if (r.data.max_web_viewers === 0) {
    manualReconnectRequired = true;
    setStreamStatus(
      '主机当前未开放网页观看（观看上限为 0），请在管理后台开启或调大网页观看人数上限后点击「重连画面」',
      'warn'
    );
    return true;
  }
  if (r.data.max_web_viewers > 0 && r.data.active_web_viewers >= r.data.max_web_viewers) {
    setStreamStatus(
      `网页观众人数已满 (${r.data.active_web_viewers}/${r.data.max_web_viewers})，请稍后重试或在管理后台调大观看人数上限`,
      'warn'
    );
    if (!isViewerHidden() && !manualReconnectRequired) {
      if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (!isViewerHidden() && !manualReconnectRequired) checkAuth();
      }, 5000);
    }
    return true;
  }
  return false;
}

function maybeReportWsCloseFault(ev, gotFrame) {
  const normalClose = ev.code === 1000 || ev.code === 1001;
  const offline = typeof navigator !== 'undefined' && navigator.onLine === false;
  if (!normalClose && !viewerPageUnloading && !isViewerHidden() && !offline) {
    reportViewerFault('ws_error', { code: ev.code, got_frame: gotFrame });
  }
}

async function onStreamWsClose(streamSession, ev) {
  if (ws !== streamSession.ws || streamGen !== streamSession.gen) return;
  ws = null;
  remoteControlGranted = false;
  remoteControlActive = false;
  ctrlPointerDown = false;
  teardownP2p();
  resetRemoteCursorState();
  if (typeof resetAnnotSessionState === 'function') resetAnnotSessionState();
  updateControlUi();
  clearStreamWsTimers();
  if (ev && ev.code === 4002) {
    manualReconnectRequired = true;
    const video = document.getElementById('screenVideo');
    if (video) video.style.opacity = '0';
    setStreamStatus('主机已锁屏，已自动断开投屏（解锁后点击「重连画面」）', 'warn');
    return;
  }
  if (ev && ev.code === 4001) {
    await handleStreamWsClose4001(streamSession.gen);
    return;
  }
  if (currentTab === 'view' && authStatus.viewer_logged_in) {
    if (!streamSession.gotFrame && await handleStreamWsPreFrameClose(streamSession.gen)) {
      return;
    }
    if (streamGen !== streamSession.gen) return;
    maybeReportWsCloseFault(ev, streamSession.gotFrame);
    scheduleReconnect('连接已断开');
  }
}

function startStream() {
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (wsWatchdogTimer) { clearInterval(wsWatchdogTimer); wsWatchdogTimer = null; }
  teardownP2p();

  const MS = window.MediaSource || window.ManagedMediaSource;
  if (!MS) {
    setStreamStatus('当前浏览器不支持 MSE/fMP4 视频流，请使用新版 Chrome / Safari / Edge 浏览器', 'err');
    reportViewerFault('mse_unsupported', { stage: 'connect' });
    return;
  }

  setStreamStatus('连接网页副屏流中...', 'warn');
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  activeStreamNeedsFreshMs = true;
  const myGen = ++streamGen;
  const wsQs = currentTargetScreen ? `?screen=${encodeURIComponent(currentTargetScreen)}` : '';
  const myWs = new WebSocket(`${proto}//${location.host}/ws/stream${wsQs}`);
  ws = myWs;
  myWs.binaryType = 'arraybuffer';
  const streamSession = { ws: myWs, gen: myGen, gotFrame: false };

  myWs.onopen = () => onStreamWsOpen(myWs);
  myWs.onmessage = (ev) => onStreamWsMessage(streamSession, ev);
  myWs.onclose = (ev) => onStreamWsClose(streamSession, ev);
}

function stopStream(preserveMseCounter = false) {
  streamGen++;
  releaseViewerWakeLock();
  teardownP2p();
  remoteControlGranted = false;
  remoteControlActive = false;
  canSelfToggleControl = false;
  hostCanSendSas = false;
  ctrlPointerDown = false;
  if (typeof resetAnnotSessionState === 'function') resetAnnotSessionState();
  updateControlUi();
  setStreamSourceBadge('', null);
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (tabHidePauseTimer) { clearTimeout(tabHidePauseTimer); tabHidePauseTimer = null; }
  tabVisibilitySentHidden = false;
  pipUserPaused = false;
  pipPausedSent = false;
  pendingSeekAfterReset = false;
  deferredSoftResetCodec = null;
  if (debugStatsTimer) { clearInterval(debugStatsTimer); debugStatsTimer = null; }
  if (wsWatchdogTimer) { clearInterval(wsWatchdogTimer); wsWatchdogTimer = null; }
  if (mseRecoverTimer) { clearTimeout(mseRecoverTimer); mseRecoverTimer = null; }
  if (!preserveMseCounter) {
    mseErrorCount = 0;
    mseErrorWindowStart = 0;
  }
  if (ws) {
    const oldWs = ws;
    ws = null;
    oldWs.onopen = null;
    oldWs.onmessage = null;
    oldWs.onclose = null;
    oldWs.onerror = null;
    try { oldWs.close(); } catch (_) {}
  }
  sbQueue = [];
  lastInitPayload = null;
  pendingInit = null;
  sourceBuffer = null;
  mediaSource = null;
  currentCodec = null;
  currentDims = '';
  currentEpoch = null;
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (video) {
    const wasInPip = isVideoPipActive();
    exitVideoPipSafe(video);
    if (video._msUrl) {
      const oldUrl = video._msUrl;
      video._msUrl = null;
      setTimeout(() => { try { URL.revokeObjectURL(oldUrl); } catch (_) {} }, 250);
    }
    const clearVideoSrc = () => {
      if (mediaSource) return;
      try {
        video.pause();
        video.removeAttribute('src');
        video.load();
      } catch (_) {}
    };
    if (wasInPip) {
      try { video.pause(); } catch (_) {}
      setTimeout(clearVideoSrc, 80);
    } else {
      clearVideoSrc();
    }
    video.style.opacity = '1';
  }
  resetViewZoom();
}

let lastReconnectClickAt = 0;
function reconnectStream(preserveMseCounter = false) {
  if (typeof closeFsMoreMenu === 'function') closeFsMoreMenu();
  const now = Date.now();
  if (!preserveMseCounter && now - lastReconnectClickAt < 500) return;
  lastReconnectClickAt = now;
  manualReconnectRequired = false;
  reconnectAttempt = 0;
  stopStream(preserveMseCounter);
  checkAuth();
}

function syncFitButtonUi() {
  const stage = document.getElementById('viewerStage');
  const isFill = !!(stage && stage.classList.contains('fill'));
  const label = isFill ? '铺满画面' : '适应画面';
  const iconSym = isFill ? 'vi-minimize' : 'vi-maximize';
  const title = isFill
    ? '当前已放大铺满画面（可拖动查看），点击恢复 100% 适应画面'
    : '当前 100% 适应画面，点击放大至铺满画面（可拖动查看）';
  for (const [id, iconId, labelId] of [
    ['btnToggleFit', 'btnToggleFitIcon', 'btnToggleFitLabel'],
    ['fsBtnToggleFit', 'fsBtnToggleFitIcon', 'fsBtnToggleFitLabel'],
  ]) {
    const btn = document.getElementById(id);
    if (!btn) continue;
    setIconUse(iconId, iconSym);
    setBtnLabel(id, labelId, label);
    btn.title = title;
    btn.setAttribute('aria-label', label);
    btn.setAttribute('aria-pressed', isFill ? 'true' : 'false');
    btn.classList.toggle('primary', isFill);
  }
}

function toggleFit() {
  if (typeof closeFsMoreMenu === 'function') closeFsMoreMenu();
  if (isRemoteControlActive()) return;
  const stage = document.getElementById('viewerStage');
  if (!stage) return;
  const nextFill = !stage.classList.contains('fill');
  if (nextFill) {
    stage.classList.add('fill');
    const sc = applyFillZoom(true);
    syncFitButtonUi();
    if (sc > 1.005) {
      showToast(`已放大至 ${Math.round(sc * 100)}% 铺满画面（可拖动查看）`, 'info');
    } else {
      showToast('当前画面比例已铺满窗口（100%）', 'info');
    }
  } else {
    resetViewZoom();
    showToast('已恢复 100% 适应画面', 'info');
  }
}

