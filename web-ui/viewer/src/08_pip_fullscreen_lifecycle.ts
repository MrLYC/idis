let viewerWakeLock = null;
async function requestViewerWakeLock() {
  try {
    if (document.hidden || !navigator.wakeLock || typeof navigator.wakeLock.request !== 'function') return;
    if (viewerWakeLock && !viewerWakeLock.released) return;
    viewerWakeLock = await navigator.wakeLock.request('screen');
    viewerWakeLock.addEventListener('release', () => { viewerWakeLock = null; });
  } catch (_) {
    viewerWakeLock = null;
  }
}
function releaseViewerWakeLock() {
  try {
    if (viewerWakeLock) {
      const s = viewerWakeLock;
      viewerWakeLock = null;
      s.release().catch(() => {});
    }
  } catch (_) {}
}

function updateVideoPipButtons(active) {
  const label = active ? '退出画中画' : '画中画';
  for (const id of ['btnVideoPip', 'fsBtnVideoPip']) {
    const el = document.getElementById(id) as HTMLButtonElement | null;
    if (!el) continue;
    if (isDocPipFrame) {
      el.style.display = 'none';
      el.disabled = true;
      continue;
    }
    el.textContent = id === 'fsBtnVideoPip' ? '⧉' : label;
    el.title = active ? '点击退出视频画中画' : '弹出无边框置顶画中画小窗';
    el.setAttribute('aria-label', label);
    el.setAttribute('aria-pressed', active ? 'true' : 'false');
    if (id === 'fsBtnVideoPip') el.classList.toggle('primary', active);
  }
}

async function exitStandardVideoPip() {
  if (!document.pictureInPictureElement || typeof document.exitPictureInPicture !== 'function') {
    return '';
  }
  let timedOut = false;
  try {
    await Promise.race([
      document.exitPictureInPicture(),
      new Promise<void>((resolve) => setTimeout(() => { timedOut = true; resolve(); }, 800)),
    ]);
    if (timedOut && document.pictureInPictureElement) {
      return 'exitPictureInPicture_timeout';
    }
    return '';
  } catch (err) {
    return String(err && err.message || err || 'exit_error');
  }
}

function exitWebkitVideoPip(video) {
  if (video.webkitPresentationMode !== 'picture-in-picture' || typeof video.webkitSetPresentationMode !== 'function') {
    return '';
  }
  try {
    video.webkitSetPresentationMode('inline');
    return '';
  } catch (err) {
    return String(err && err.message || err || 'webkit_exit_error');
  }
}

async function exitActiveVideoPip(video) {
  let exitErr = await exitStandardVideoPip();
  const webkitErr = exitWebkitVideoPip(video);
  if (!exitErr && webkitErr) exitErr = webkitErr;
  if (exitErr || isVideoPipActive()) {
    reportViewerFault('pip_close_failed', { reason: (exitErr || 'pip_still_active').slice(0, 100) });
  }
  updateVideoPipButtons(isVideoPipActive());
  syncViewerVisibilityState();
}

async function enterVideoPip(video) {
  if (video.readyState < 2 || !video.videoWidth) {
    showToast('画面尚未就绪，请等待首帧显示后再打开画中画', 'warn');
    return;
  }
  if (typeof video.requestPictureInPicture === 'function' && document.pictureInPictureEnabled !== false) {
    if (video.paused && !pipUserPaused) video.play().catch(() => {});
    await video.requestPictureInPicture();
    updateVideoPipButtons(true);
    syncViewerVisibilityState();
    return;
  }
  if (typeof video.webkitSupportsPresentationMode === 'function' && video.webkitSupportsPresentationMode('picture-in-picture')) {
    if (video.paused && !pipUserPaused) video.play().catch(() => {});
    video.webkitSetPresentationMode('picture-in-picture');
    updateVideoPipButtons(true);
    syncViewerVisibilityState();
    return;
  }
  showToast('当前浏览器暂不支持视频画中画，请等待画面加载完成或使用 Chrome / Edge / Safari', 'warn');
}

async function toggleVideoPip() {
  if (isDocPipFrame) {
    showToast('当前已在独立置顶预览窗中，无需再嵌套画中画', 'info');
    return;
  }
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (!video) return;
  try {
    // Check BOTH standard and WebKit PiP states BEFORE entering, so Safari never gets stuck
    // trying to re-enter PiP when `webkitPresentationMode === 'picture-in-picture'`.
    if (document.pictureInPictureElement || video.webkitPresentationMode === 'picture-in-picture') {
      await exitActiveVideoPip(video);
      return;
    }
    await enterVideoPip(video);
  } catch (e) {
    reportViewerFault('pip_error', { msg: String(e && e.message || e).slice(0, 100) });
    showToast('打开画中画失败（请先等待画面出现后再试）', 'warn');
  }
}

(() => {
  updateVideoPipButtons(false);
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (video && video.addEventListener) {
    video.addEventListener('enterpictureinpicture', () => {
      updateVideoPipButtons(true);
      sendWsJson({ type: 'viewer_pip', active: true });
      pendingSeekAfterReset = true;
      trimAndChaseLive(video);
      requestStreamIdr();
      syncViewerVisibilityState();
      setTimeout(() => {
        if (isVideoPipActive() && !pipUserPaused && (video.readyState < 2 || !video.videoWidth)) {
          reportViewerFault('pip_black_frame', { rs: video.readyState, w: video.videoWidth });
          requestStreamIdr();
        }
      }, 2000);
    });
    video.addEventListener('leavepictureinpicture', () => {
      pipUserPaused = false;
      if (pipPausedSent && !isViewerHidden()) {
        pipPausedSent = false;
        mseAwaitingIdr = true;
        sendWsJson({ type: 'viewer_visibility', visible: true });
        requestStreamIdr();
      }
      updateVideoPipButtons(false);
      sendWsJson({ type: 'viewer_pip', active: false });
      syncViewerVisibilityState();
    });
    video.addEventListener('webkitpresentationmodechanged', () => {
      const active = video.webkitPresentationMode === 'picture-in-picture';
      sendWsJson({ type: 'viewer_pip', active });
      if (active) {
        pendingSeekAfterReset = true;
        trimAndChaseLive(video);
        requestStreamIdr();
      } else {
        pipUserPaused = false;
        if (pipPausedSent && !isViewerHidden()) {
          pipPausedSent = false;
          mseAwaitingIdr = true;
          sendWsJson({ type: 'viewer_visibility', visible: true });
          requestStreamIdr();
        }
      }
      updateVideoPipButtons(active);
      syncViewerVisibilityState();
    });
    video.addEventListener('pause', () => {
      if (!isVideoPipActive() || !ws || ws.readyState !== WebSocket.OPEN) return;
      pipUserPaused = true;
      if (p2pChildren.size === 0) {
        pipPausedSent = true;
        sendWsJson({ type: 'viewer_visibility', visible: false });
      }
    });
    video.addEventListener('play', () => {
      if (!pipUserPaused) return;
      pipUserPaused = false;
      if (pipPausedSent) {
        pipPausedSent = false;
        if (!isViewerHidden() && !tabVisibilitySentHidden) {
          mseAwaitingIdr = true;
          sendWsJson({ type: 'viewer_visibility', visible: true });
          requestStreamIdr();
        }
      }
    });
  }
  if (document.body.classList.contains('popup-mode')) {
    updateFullscreenButton();
    wakeFsHud(true);
  }
})();

let nativeFsUpgradeHandler: ((ev: Event) => void) | null = null;

function disarmNativeFullscreenUpgrade() {
  if (!nativeFsUpgradeHandler) return;
  window.removeEventListener('pointerdown', nativeFsUpgradeHandler, true);
  window.removeEventListener('keydown', nativeFsUpgradeHandler, true);
  nativeFsUpgradeHandler = null;
}

function isFullscreenUpgradeSkipEvent(ev: Event): boolean {
  if (ev.type === 'keydown') {
    const key = (ev as KeyboardEvent).key;
    return key === 'Escape' || key === 'f' || key === 'F';
  }
  const el = ev.target as HTMLElement | null;
  if (!el || typeof el.closest !== 'function') return false;
  return !!el.closest('#fsBtnFullscreen, #btnFullscreen, [onclick*="viewerLogout"], #fsBtnVideoPip');
}

function armNativeFullscreenUpgrade() {
  if (nativeFsUpgradeHandler) return;
  if (!document.body.classList.contains('page-fullscreen')) return;
  if (document.fullscreenElement || document.webkitFullscreenElement) return;
  const handler = (ev: Event) => {
    disarmNativeFullscreenUpgrade();
    if (!document.body.classList.contains('page-fullscreen')) return;
    if (document.fullscreenElement || document.webkitFullscreenElement) return;
    if (isFullscreenUpgradeSkipEvent(ev)) return;
    const root = document.documentElement;
    if (root.requestFullscreen) {
      root.requestFullscreen().catch(() => {});
    } else if (root.webkitRequestFullscreen) {
      try { root.webkitRequestFullscreen(); } catch (_) {}
    }
  };
  nativeFsUpgradeHandler = handler;
  window.addEventListener('pointerdown', handler, true);
  window.addEventListener('keydown', handler, true);
  showToast('已进入网页全屏，点击画面任意处可进入系统全屏', 'info');
}

function applyPageFullscreenLayout() {
  document.body.classList.add('page-fullscreen');
  updateFullscreenButton();
  wakeFsHud(true);
  syncFsHudCustomPosition();
  setTimeout(() => { syncFillScaleIfActive(); syncFsHudCustomPosition(); }, 60);
}

function triggerAutoFullscreenOnEntry() {
  if (isDocPipFrame) return;
  debugTrace('fullscreen_auto_entry', {});
  applyPageFullscreenLayout();
  const root = document.documentElement;
  if (!root || (!root.requestFullscreen && !root.webkitRequestFullscreen)) return;
  if (document.fullscreenElement || document.webkitFullscreenElement) return;
  const fallbackArm = () => {
    if (document.body.classList.contains('page-fullscreen')
      && !document.fullscreenElement
      && !document.webkitFullscreenElement) {
      armNativeFullscreenUpgrade();
    }
  };
  try {
    const req = root.requestFullscreen
      ? root.requestFullscreen()
      : root.webkitRequestFullscreen();
    if (req && typeof (req as Promise<void>).then === 'function') {
      (req as Promise<void>).then(fallbackArm, fallbackArm);
    } else {
      setTimeout(fallbackArm, 80);
    }
  } catch (_) {
    fallbackArm();
  }
}

function enterPageFullscreen() {
  disarmNativeFullscreenUpgrade();
  debugTrace('fullscreen_enter', {});
  applyPageFullscreenLayout();
  const root = document.documentElement;
  if (root.requestFullscreen) {
    root.requestFullscreen().catch(() => {});
  } else if (root.webkitRequestFullscreen) {
    try { root.webkitRequestFullscreen(); } catch (_) {}
  }
}

function exitPageFullscreen() {
  disarmNativeFullscreenUpgrade();
  document.body.classList.remove('page-fullscreen');
  if (fsHudTimer) { clearTimeout(fsHudTimer); fsHudTimer = null; }
  const hud = document.getElementById('fsHud');
  const pull = document.getElementById('fsHudPull');
  if (hud) {
    hud.classList.remove('idle');
    hud.classList.remove('hud-dragging');
    clearFsHudInlinePosition(hud);
  }
  if (pull) {
    pull.classList.remove('hud-dragging');
    clearFsHudInlinePosition(pull);
  }
  fsHudDragState = null;
  updateFullscreenButton();
  if (document.body.classList.contains('popup-mode')) wakeFsHud(true);
  setTimeout(syncFillScaleIfActive, 60);
  if (document.fullscreenElement && document.exitFullscreen) {
    document.exitFullscreen().catch(() => {});
  } else if (document.webkitFullscreenElement && document.webkitExitFullscreen) {
    try { document.webkitExitFullscreen(); } catch (_) {}
  }
}

function togglePageFullscreen() {
  if (isPageFullscreen()) {
    exitPageFullscreen();
  } else {
    enterPageFullscreen();
  }
}

let lastEscapeKeyAt = 0;

function onNativeFullscreenChange() {
  const nativeFs = !!(document.fullscreenElement || document.webkitFullscreenElement);
  if (!nativeFs && document.body.classList.contains('page-fullscreen')) {
    // On mobile browsers (Android Chrome / Safari / iPadOS), dragging the soft keyboard dock
    // or focusing its input often forces the browser to drop native Fullscreen API. Keep CSS
    // page-fullscreen intact while the soft keyboard dock is open or was just interacted with,
    // UNLESS the user explicitly pressed Escape to exit fullscreen.
    const explicitEscExit = (Date.now() - lastEscapeKeyAt) < 800;
    const preserveMobileFs = !explicitEscExit && (
      mobileKeyboardOpen
      || mobileKbdDragState !== null
      || (Date.now() - lastMobileKbdInteractAt < 1800)
    );
    if (!preserveMobileFs) {
      document.body.classList.remove('page-fullscreen');
      if (fsHudTimer) { clearTimeout(fsHudTimer); fsHudTimer = null; }
      const hud = document.getElementById('fsHud');
      const pull = document.getElementById('fsHudPull');
      if (hud) {
        hud.classList.remove('idle');
        hud.classList.remove('hud-dragging');
        clearFsHudInlinePosition(hud);
      }
      if (pull) {
        pull.classList.remove('hud-dragging');
        clearFsHudInlinePosition(pull);
      }
      fsHudDragState = null;
    } else {
      positionMobileKeyboardDock();
    }
  } else if (nativeFs && currentTab === 'view' && authStatus.viewer_logged_in) {
    disarmNativeFullscreenUpgrade();
    document.body.classList.add('page-fullscreen');
    wakeFsHud(true);
  }
  updateFullscreenButton();
  setTimeout(applyViewTransform, 60);
}

document.addEventListener('fullscreenchange', onNativeFullscreenChange);
document.addEventListener('webkitfullscreenchange', onNativeFullscreenChange);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !matchesControlToggleHotkey(e)) {
    lastEscapeKeyAt = Date.now();
  }
  if (currentTab !== 'view' || !authStatus.viewer_logged_in) return;
  const stageEl = document.getElementById('secViewStage');
  if (stageEl && stageEl.classList.contains('hidden')) return;
  const tgt = e.target as HTMLElement | null;
  const tag = (tgt && tgt.tagName || '').toLowerCase();
  if ((remoteControlGranted || canSelfToggleControl) && matchesControlToggleHotkey(e)) {
    e.preventDefault();
    e.stopPropagation();
    const wasActive = isRemoteControlActive();
    toggleRemoteControlActive();
    if (!canSelfToggleControl) {
      const label = formatControlHotkey(controlToggleHotkey);
      showToast(
        wasActive
          ? `已切回观看模式（按 ${label} 切回键鼠模式）`
          : `已切换至键鼠模式（按 ${label} 切回观看模式）`,
        'info'
      );
    }
    return;
  }
  if (tag === 'input' || tag === 'textarea' || tag === 'select') {
    if (e.key === 'Escape' && tgt && tgt.id === 'mobileKbdInput' && isPageFullscreen() && !isRemoteControlActive()) {
      e.preventDefault();
      closeMobileKeyboard();
      exitPageFullscreen();
    }
    return;
  }
  if (isRemoteControlActive()) {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Shift' || e.key === 'Control' || e.key === 'Alt' || e.key === 'Meta' || e.key === 'CapsLock') return;
    const specialCode = mapBrowserSpecialKeyCode(e.key);
    const mods = (e.shiftKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.altKey ? 4 : 0) | (e.metaKey ? 8 : 0);
    const hasNonShiftMod = !!(e.ctrlKey || e.altKey || e.metaKey);
    if (specialCode !== null) {
      e.preventDefault();
      if (mods) {
        sendWsJson({ type: 'input', kind: 'key_mod', key_code: specialCode, modifiers: mods });
      } else {
        sendWsJson({ type: 'input', kind: 'key_special', key_code: specialCode });
      }
      return;
    }
    if (hasNonShiftMod && e.key && e.key.length === 1) {
      e.preventDefault();
      sendWsJson({ type: 'input', kind: 'key_mod', ch: e.key.charCodeAt(0), modifiers: mods });
      return;
    }
    if (!hasNonShiftMod && e.key && e.key.length === 1) {
      e.preventDefault();
      sendWsJson({ type: 'input', kind: 'key_text', text: e.key });
      return;
    }
    return;
  }
  if (e.key === 'Escape' && isPageFullscreen()) {
    exitPageFullscreen();
  } else if ((e.key === 'f' || e.key === 'F') && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    togglePageFullscreen();
  } else if ((e.key === '+' || e.key === '=') && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    stepViewZoom(0.25);
  } else if ((e.key === '-' || e.key === '_') && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    stepViewZoom(-0.25);
  } else if (e.key === '0' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    resetViewZoom();
  }
});

function onViewerForegroundOrOnline() {
  if (isViewerHidden() || currentTab !== 'view') return;
  if (manualReconnectRequired) return;
  if (!authStatus.viewer_logged_in) {
    checkAuth();
    return;
  }
  const stale = !ws
    || ws.readyState !== WebSocket.OPEN
    || mseRecoverPending
    || (Date.now() - lastServerActivityAt > 20000);
  if (stale) {
    mseRecoverPending = false;
    reconnectAttempt = 0;
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    if (ws && ws.readyState === WebSocket.OPEN) {
      reconnectStream(true);
    } else {
      checkAuth();
    }
    return;
  }
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (video) {
    trimAndChaseLive(video);
    if (video.paused && !pipUserPaused) {
      video.play().catch(() => {});
    }
  }
}

function syncViewerVisibilityState() {
  if (ws && ws.readyState === WebSocket.OPEN && typeof RTCPeerConnection === 'function') {
    const relayPrio = getP2pRelayPriority();
    sendWsJson({ type: 'p2p_caps', can_relay: relayPrio > 0, relay_priority: relayPrio });
  }
  if (isViewerHidden()) {
    if (tabHidePauseTimer) clearTimeout(tabHidePauseTimer);
    tabHidePauseTimer = setTimeout(() => {
      tabHidePauseTimer = null;
      // Pause server push for background tabs (unless actively in Video PiP or relaying to P2P children).
      if (isViewerHidden() && ws && ws.readyState === WebSocket.OPEN && p2pChildren.size === 0) {
        tabVisibilitySentHidden = true;
        sendWsJson({ type: 'viewer_visibility', visible: false });
      }
    }, 3000);
  } else {
    if (tabHidePauseTimer) {
      clearTimeout(tabHidePauseTimer);
      tabHidePauseTimer = null;
    }
    if (tabVisibilitySentHidden) {
      tabVisibilitySentHidden = false;
      if (!pipUserPaused) {
        mseAwaitingIdr = true;
        sendWsJson({ type: 'viewer_visibility', visible: true });
        requestStreamIdr();
      }
    }
    onViewerForegroundOrOnline();
    if (ws && ws.readyState === WebSocket.OPEN) {
      void requestViewerWakeLock();
    }
  }
}

document.addEventListener('visibilitychange', syncViewerVisibilityState);
window.addEventListener('online', onViewerForegroundOrOnline);
window.addEventListener('pageshow', onViewerForegroundOrOnline);
window.addEventListener('pagehide', () => {
  disarmNativeFullscreenUpgrade();
  releaseViewerWakeLock();
  teardownP2p();
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (tabHidePauseTimer) { clearTimeout(tabHidePauseTimer); tabHidePauseTimer = null; }
  if (debugStatsTimer) { clearInterval(debugStatsTimer); debugStatsTimer = null; }
  if (wsWatchdogTimer) { clearInterval(wsWatchdogTimer); wsWatchdogTimer = null; }
  if (mseRecoverTimer) { clearTimeout(mseRecoverTimer); mseRecoverTimer = null; }
  if (ws) {
    const oldWs = ws;
    ws = null;
    try {
      oldWs.onopen = null;
      oldWs.onmessage = null;
      oldWs.onclose = null;
      oldWs.onerror = null;
      oldWs.close(1000, 'pagehide');
    } catch (_) {}
  }
});

(async () => {
  let hashLoginError = null;
  if (pendingHashToken) {
    const tok = pendingHashToken;
    pendingHashToken = null;
    const r = await api('/api/view/login', {
      method: 'POST',
      body: JSON.stringify({ token: tok }),
    });
    if (!r.ok) {
      hashLoginError = r.data?.error || '分享链接中的观看口令无效或已过期，请重新扫码或输入口令';
    }
  }
  await checkAuth();
  if (hashLoginError && !authStatus.viewer_logged_in) {
    const errEl = document.getElementById('viewLoginMsg');
    if (errEl) {
      errEl.textContent = hashLoginError;
      errEl.className = 'msg err';
    }
    showToast(hashLoginError, 'warn');
  }
})();
