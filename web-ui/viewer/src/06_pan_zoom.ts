function getRenderedVideoSize(stage, video) {
  const sw = stage.clientWidth || 1;
  const sh = stage.clientHeight || 1;
  const vw = video ? (video.videoWidth || 0) : 0;
  const vh = video ? (video.videoHeight || 0) : 0;
  if (!vw || !vh) {
    return { w: video ? (video.clientWidth || sw) : sw, h: video ? (video.clientHeight || sh) : sh };
  }
  const boxW = video.clientWidth || sw;
  const boxH = video.clientHeight || sh;
  const videoRatio = vw / vh;
  const boxRatio = boxW / boxH;
  if (videoRatio < boxRatio) {
    return { w: boxH * videoRatio, h: boxH };
  }
  return { w: boxW, h: boxW / videoRatio };
}

let lastFillCoverScale = 1;

function computeFillCoverScale(stage, video) {
  if (!stage || !video) return 1;
  const sw = stage.clientWidth || 1;
  const sh = stage.clientHeight || 1;
  const rendered = getRenderedVideoSize(stage, video);
  if (!rendered || rendered.w <= 1 || rendered.h <= 1) return 1;
  const rawScale = Math.max(sw / rendered.w, sh / rendered.h);
  if (!Number.isFinite(rawScale) || rawScale <= 1.001) return 1;
  return Math.max(VIEW_MIN_SCALE, Math.min(VIEW_MAX_SCALE, rawScale));
}

function applyFillZoom(resetPan = true) {
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo');
  if (!stage || !video || isRemoteControlActive()) return 1;
  const coverScale = computeFillCoverScale(stage, video);
  lastFillCoverScale = coverScale;
  viewScale = coverScale;
  if (resetPan) {
    viewTx = 0;
    viewTy = 0;
  }
  mouseDragging = false;
  touchMode = 'none';
  applyViewTransform();
  return coverScale;
}

function syncFillScaleIfActive() {
  const stage = document.getElementById('viewerStage');
  if (!stage || !stage.classList.contains('fill') || isRemoteControlActive()) {
    applyViewTransform();
    return;
  }
  // If user is still tracking the auto-computed fill scale (or hasn't zoomed yet), re-fit on resize.
  if (viewScale <= 1.001 || Math.abs(viewScale - lastFillCoverScale) < 0.03) {
    applyFillZoom(false);
  } else {
    applyViewTransform();
  }
}

function clampViewTransform() {
  if (viewScale <= VIEW_MIN_SCALE + 0.001) {
    viewScale = 1;
    viewTx = 0;
    viewTy = 0;
    return;
  }
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo');
  if (!stage || !video) return;
  const sw = stage.clientWidth || 1;
  const sh = stage.clientHeight || 1;
  const rendered = getRenderedVideoSize(stage, video);
  const maxX = Math.max(0, (rendered.w * viewScale - sw) / 2);
  const maxY = Math.max(0, (rendered.h * viewScale - sh) / 2);
  viewTx = Math.max(-maxX, Math.min(maxX, viewTx));
  viewTy = Math.max(-maxY, Math.min(maxY, viewTy));
}

let viewTransformRaf = 0;
let lastRenderedZoomPct = '';

function scheduleViewTransform() {
  if (viewTransformRaf) return;
  viewTransformRaf = requestAnimationFrame(() => {
    viewTransformRaf = 0;
    applyViewTransform();
  });
}

function applyViewTransform() {
  clampViewTransform();
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo');
  if (video) {
    const nextTransform = viewScale <= 1.001
      ? ''
      : `translate3d(${viewTx.toFixed(2)}px, ${viewTy.toFixed(2)}px, 0) scale(${viewScale.toFixed(4)})`;
    if (video.style.transform !== nextTransform) {
      video.style.transform = nextTransform;
    }
  }
  const zoomed = viewScale > 1.001;
  if (stage) {
    if (stage.classList.contains('zoomed') !== zoomed) {
      stage.classList.toggle('zoomed', zoomed);
    }
    if (!zoomed && stage.classList.contains('dragging')) stage.classList.remove('dragging');
  }
  for (const zid of ['viewerZoomGroup', 'fsZoomGroup']) {
    const zg = document.getElementById(zid);
    if (zg) zg.classList.toggle('is-zoomed', zoomed);
  }
  const pct = `${Math.round(viewScale * 100)}%`;
  if (pct !== lastRenderedZoomPct) {
    lastRenderedZoomPct = pct;
    for (const id of ['btnZoomReset', 'fsBtnZoomReset']) {
      const el = document.getElementById(id);
      if (el) el.textContent = pct;
    }
  }
  syncRemoteCursorLocalHide();
  if (typeof syncAnnotCanvasLayout === 'function') syncAnnotCanvasLayout();
}

function resetViewZoom() {
  viewScale = 1;
  viewTx = 0;
  viewTy = 0;
  lastFillCoverScale = 1;
  mouseDragging = false;
  touchMode = 'none';
  const stage = document.getElementById('viewerStage');
  if (stage && stage.classList.contains('fill')) {
    stage.classList.remove('fill');
    syncFitButtonUi();
  }
  applyViewTransform();
}

function zoomViewAt(nextScale, clientX, clientY) {
  if (isRemoteControlActive()) return;
  const stage = document.getElementById('viewerStage');
  const clamped = Math.max(VIEW_MIN_SCALE, Math.min(VIEW_MAX_SCALE, nextScale));
  if (stage && clientX != null && clientY != null && viewScale > 0) {
    const rect = stage.getBoundingClientRect();
    const px = clientX - (rect.left + rect.width / 2);
    const py = clientY - (rect.top + rect.height / 2);
    const ratio = clamped / viewScale;
    viewTx = px - (px - viewTx) * ratio;
    viewTy = py - (py - viewTy) * ratio;
  }
  viewScale = clamped;
  if (stage && clamped <= VIEW_MIN_SCALE + 0.001 && stage.classList.contains('fill')) {
    stage.classList.remove('fill');
    lastFillCoverScale = 1;
    syncFitButtonUi();
  }
  applyViewTransform();
}

function stepViewZoom(delta) {
  if (isRemoteControlActive()) return;
  const stage = document.getElementById('viewerStage');
  if (!stage) return;
  const rect = stage.getBoundingClientRect();
  zoomViewAt(viewScale + delta, rect.left + rect.width / 2, rect.top + rect.height / 2);
}

const panZoomCtrlTouchState = {
  startX: 0,
  startY: 0,
  startPt: null as any,
  lastPt: null as any,
  dragging: false,
  rightClicked: false,
  longPressTimer: null as any,
  scrollStartDist: 0,
  scrollStartMidX: 0,
  scrollStartMidY: 0,
  scrollPrevMidX: 0,
  scrollPrevMidY: 0,
  scrollAccX: 0,
  scrollAccY: 0,
  scrollLastSentAt: 0,
  scrollDidScroll: false,
  lastZoomLockHintAt: 0,
};

function isStageOverlayTarget(target) {
  return !!(target && target.closest && target.closest('#fsHud, #fsHudPull, #mobileKbdDock, #clipboardDock, #annotBar, #stageOverlay'));
}

function sendRemoteWheelFromEvent(e) {
  const pt = clientToNormalizedVideo(e.clientX, e.clientY, true);
  let dx = e.deltaX || 0;
  let dy = e.deltaY || 0;
  if (e.deltaMode === 1) { dx *= 24; dy *= 24; }
  else if (e.deltaMode === 2) { dx *= 120; dy *= 120; }
  sendWsJson({
    type: 'input',
    kind: 'wheel',
    x: pt ? pt.x : undefined,
    y: pt ? pt.y : undefined,
    dx: Math.max(-120, Math.min(120, -dx * 0.25)),
    dy: Math.max(-120, Math.min(120, -dy * 0.25)),
  });
}

function onStageWheelPanZoom(e) {
  if (isStageOverlayTarget(e.target)) return;
  e.preventDefault();
  wakeFsHud(e);
  if (isRemoteControlActive()) {
    sendRemoteWheelFromEvent(e);
    return;
  }
  let dy = e.deltaY;
  if (e.deltaMode === 1) dy *= 32;
  else if (e.deltaMode === 2) dy *= 240;
  const sensitivity = e.ctrlKey ? 0.012 : 0.0022;
  const factor = Math.exp(-dy * sensitivity);
  zoomViewAt(viewScale * factor, e.clientX, e.clientY);
}

function blockStageNativeGesture(e) {
  if (isStageOverlayTarget(e.target)) return;
  e.preventDefault();
}

function handleStageMouseDownRemoteControl(e) {
  if (e.button !== 0 && e.button !== 2) return;
  const pt = clientToNormalizedVideo(e.clientX, e.clientY, false);
  if (!pt) return;
  ctrlLastPtX = pt.x;
  ctrlLastPtY = pt.y;
  pointerInsideVideoContent = true;
  syncRemoteCursorLocalHide();
  e.preventDefault();
  for (const tid of ['remoteTextInput', 'mobileKbdInput']) {
    const txtEl = document.getElementById(tid);
    if (txtEl && document.activeElement === txtEl) txtEl.blur();
  }
  if (e.button === 0) ctrlPointerDown = true;
  sendWsJson({
    type: 'input',
    kind: 'down',
    x: pt.x,
    y: pt.y,
    right_click: e.button === 2,
  });
}

function onStageMouseDownPanZoom(stage, e) {
  if (isStageOverlayTarget(e.target)) return;
  if (isVideoPipActive()) return;
  if (Date.now() - lastTouchControlAt < 650) return;
  if (isRemoteControlActive()) {
    handleStageMouseDownRemoteControl(e);
    return;
  }
  if (typeof isAnnotateModeActive === 'function' && isAnnotateModeActive()) {
    return;
  }
  if (e.button !== 0 || viewScale <= 1.001) return;
  e.preventDefault();
  mouseDragging = true;
  mouseDragMoved = false;
  mouseStartX = e.clientX;
  mouseStartY = e.clientY;
  mouseOrigTx = viewTx;
  mouseOrigTy = viewTy;
  stage.classList.add('dragging');
}

function onStageMouseMovePanZoom(e) {
  if (Date.now() - lastTouchControlAt < 650) return;
  if (isVideoPipActive()) return;
  if (!isRemoteControlActive() || ctrlPointerDown) return;
  if (isStageOverlayTarget(e.target)) {
    if (pointerInsideVideoContent) {
      pointerInsideVideoContent = false;
      syncRemoteCursorLocalHide();
    }
    return;
  }
  const pt = clientToNormalizedVideo(e.clientX, e.clientY, false);
  const nextInside = !!pt;
  if (nextInside !== pointerInsideVideoContent) {
    pointerInsideVideoContent = nextInside;
    syncRemoteCursorLocalHide();
  }
  if (!pt) return;
  ctrlLastPtX = pt.x;
  ctrlLastPtY = pt.y;
  const now = Date.now();
  if (now - ctrlLastMoveSentAt < 25) return;
  ctrlLastMoveSentAt = now;
  sendWsJson({ type: 'input', kind: 'move', x: pt.x, y: pt.y });
}

function onWindowMouseMovePanZoom(e) {
  if (Date.now() - lastTouchControlAt < 650) return;
  if (ctrlPointerDown && isRemoteControlActive()) {
    const now = Date.now();
    if (now - ctrlLastMoveSentAt < 16) return;
    const pt = clientToNormalizedVideo(e.clientX, e.clientY, true);
    if (!pt) return;
    ctrlLastPtX = pt.x;
    ctrlLastPtY = pt.y;
    ctrlLastMoveSentAt = now;
    sendWsJson({ type: 'input', kind: 'drag', x: pt.x, y: pt.y });
    return;
  }
  if (!mouseDragging) return;
  const dx = e.clientX - mouseStartX;
  const dy = e.clientY - mouseStartY;
  if (Math.hypot(dx, dy) > 3) mouseDragMoved = true;
  viewTx = mouseOrigTx + dx;
  viewTy = mouseOrigTy + dy;
  scheduleViewTransform();
}

function onWindowMouseUpOrBlurPanZoom(stage, e) {
  if (ctrlPointerDown && (Date.now() - lastTouchControlAt >= 650 || (e && e.type === 'blur'))) {
    ctrlPointerDown = false;
    if (isRemoteControlActive()) {
      const pt = (e && typeof e.clientX === 'number')
        ? clientToNormalizedVideo(e.clientX, e.clientY, true)
        : null;
      sendWsJson({
        type: 'input',
        kind: 'up',
        x: pt ? pt.x : ctrlLastPtX,
        y: pt ? pt.y : ctrlLastPtY,
      });
    }
  }
  if (!mouseDragging) return;
  mouseDragging = false;
  stage.classList.remove('dragging');
}

function onStageClickPanZoom(e) {
  if (isStageOverlayTarget(e.target)) return;
  if (mouseDragMoved) {
    mouseDragMoved = false;
    return;
  }
  wakeFsHud(e);
}

function onStageDblClickPanZoom(e) {
  if (isStageOverlayTarget(e.target)) return;
  if (isRemoteControlActive() || (typeof isAnnotateModeActive === 'function' && isAnnotateModeActive())) {
    e.preventDefault();
    return;
  }
  if (viewScale > 1.001) {
    resetViewZoom();
  } else {
    togglePageFullscreen();
  }
}

function resetPanZoomCtrlScrollState() {
  panZoomCtrlTouchState.scrollStartDist = 0;
  panZoomCtrlTouchState.scrollStartMidX = 0;
  panZoomCtrlTouchState.scrollStartMidY = 0;
  panZoomCtrlTouchState.scrollPrevMidX = 0;
  panZoomCtrlTouchState.scrollPrevMidY = 0;
  panZoomCtrlTouchState.scrollAccX = 0;
  panZoomCtrlTouchState.scrollAccY = 0;
  panZoomCtrlTouchState.scrollDidScroll = false;
}

function initPanZoomCtrlScrollFromTouches(t0, t1) {
  const midX = (t0.clientX + t1.clientX) / 2;
  const midY = (t0.clientY + t1.clientY) / 2;
  const dist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
  panZoomCtrlTouchState.scrollStartDist = dist;
  panZoomCtrlTouchState.scrollStartMidX = midX;
  panZoomCtrlTouchState.scrollStartMidY = midY;
  panZoomCtrlTouchState.scrollPrevMidX = midX;
  panZoomCtrlTouchState.scrollPrevMidY = midY;
  panZoomCtrlTouchState.scrollAccX = 0;
  panZoomCtrlTouchState.scrollAccY = 0;
  panZoomCtrlTouchState.scrollDidScroll = false;
}

function clearPanZoomTouchLongPress() {
  if (panZoomCtrlTouchState.longPressTimer) {
    clearTimeout(panZoomCtrlTouchState.longPressTimer);
    panZoomCtrlTouchState.longPressTimer = null;
  }
}

function cancelPanZoomTouchCtrlDrag() {
  clearPanZoomTouchLongPress();
  if (panZoomCtrlTouchState.dragging) {
    panZoomCtrlTouchState.dragging = false;
    ctrlPointerDown = false;
    if (isRemoteControlActive() && panZoomCtrlTouchState.lastPt) {
      sendWsJson({ type: 'input', kind: 'up', x: panZoomCtrlTouchState.lastPt.x, y: panZoomCtrlTouchState.lastPt.y });
    }
  }
  panZoomCtrlTouchState.startPt = null;
  panZoomCtrlTouchState.lastPt = null;
  panZoomCtrlTouchState.rightClicked = false;
}

function startPanZoomTouchLongPress(lpX, lpY) {
  clearPanZoomTouchLongPress();
  panZoomCtrlTouchState.longPressTimer = setTimeout(() => {
    panZoomCtrlTouchState.longPressTimer = null;
    if (touchMode !== 'ctrl' || panZoomCtrlTouchState.dragging || !panZoomCtrlTouchState.startPt || !isRemoteControlActive()) return;
    panZoomCtrlTouchState.rightClicked = true;
    lastTouchControlAt = Date.now();
    sendWsJson({
      type: 'input',
      kind: 'down',
      x: panZoomCtrlTouchState.startPt.x,
      y: panZoomCtrlTouchState.startPt.y,
      right_click: true,
    });
    showTapRipple(lpX, lpY, true);
    if (navigator && typeof navigator.vibrate === 'function') {
      try { navigator.vibrate(15); } catch (_) {}
    }
  }, 520);
}

function handleStageTouchStartRemoteControl(e) {
  if (e.touches.length === 2) {
    // Two-finger gesture while controlling: translate parallel swipe into remote wheel scroll,
    // while keeping page pinch-zoom strictly blocked at 100%.
    e.preventDefault();
    cancelPanZoomTouchCtrlDrag();
    lastTouchControlAt = Date.now();
    touchMode = 'ctrl_scroll';
    initPanZoomCtrlScrollFromTouches(e.touches[0], e.touches[1]);
    return;
  }
  if (e.touches.length >= 3) {
    e.preventDefault();
    cancelPanZoomTouchCtrlDrag();
    resetPanZoomCtrlScrollState();
    touchMode = 'ctrl_multi_blocked';
    return;
  }
  if (touchMode === 'ctrl_scroll' || touchMode === 'ctrl_multi_blocked') {
    e.preventDefault();
    return;
  }
  if (e.touches.length !== 1) {
    touchMode = 'none';
    return;
  }
  const t = e.touches[0];
  const pt = clientToNormalizedVideo(t.clientX, t.clientY, false);
  lastTouchControlAt = Date.now();
  if (!pt) {
    touchMode = 'none';
    return;
  }
  e.preventDefault();
  touchMode = 'ctrl';
  panZoomCtrlTouchState.startX = t.clientX;
  panZoomCtrlTouchState.startY = t.clientY;
  panZoomCtrlTouchState.startPt = pt;
  panZoomCtrlTouchState.lastPt = pt;
  panZoomCtrlTouchState.dragging = false;
  panZoomCtrlTouchState.rightClicked = false;
  sendWsJson({ type: 'input', kind: 'move', x: pt.x, y: pt.y });
  startPanZoomTouchLongPress(t.clientX, t.clientY);
}

function onStageTouchStartPanZoom(e) {
  if (isStageOverlayTarget(e.target)) return;
  wakeFsHud(e);
  if (isRemoteControlActive()) {
    handleStageTouchStartRemoteControl(e);
    return;
  }
  if (e.touches.length === 2) {
    e.preventDefault();
    cancelPanZoomTouchCtrlDrag();
    const t0 = e.touches[0], t1 = e.touches[1];
    touchMode = 'pinch';
    pinchPrevDist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
    pinchPrevMidX = (t0.clientX + t1.clientX) / 2;
    pinchPrevMidY = (t0.clientY + t1.clientY) / 2;
    return;
  }
  const annotating = typeof isAnnotateModeActive === 'function' && isAnnotateModeActive();
  if (e.touches.length === 1 && viewScale > 1.001 && !annotating) {
    e.preventDefault();
    touchMode = 'pan';
    touchPrevX = e.touches[0].clientX;
    touchPrevY = e.touches[0].clientY;
  } else {
    touchMode = 'none';
  }
}

function handleStageTouchMoveCtrlScroll(e) {
  e.preventDefault();
  const t0 = e.touches[0], t1 = e.touches[1];
  if (touchMode !== 'ctrl_scroll') {
    cancelPanZoomTouchCtrlDrag();
    touchMode = 'ctrl_scroll';
    initPanZoomCtrlScrollFromTouches(t0, t1);
    return;
  }
  const midX = (t0.clientX + t1.clientX) / 2;
  const midY = (t0.clientY + t1.clientY) / 2;
  const dist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
  const stepDx = midX - panZoomCtrlTouchState.scrollPrevMidX;
  const stepDy = midY - panZoomCtrlTouchState.scrollPrevMidY;
  panZoomCtrlTouchState.scrollPrevMidX = midX;
  panZoomCtrlTouchState.scrollPrevMidY = midY;
  const totalMidMove = Math.hypot(midX - panZoomCtrlTouchState.scrollStartMidX, midY - panZoomCtrlTouchState.scrollStartMidY);
  const totalDistDelta = Math.abs(dist - panZoomCtrlTouchState.scrollStartDist);
  // Pure pinch gesture (fingers spreading/pinching with minimal parallel translation):
  // keep page zoom strictly locked at 100% and only hint when user clearly tries to zoom.
  if (!panZoomCtrlTouchState.scrollDidScroll && totalDistDelta > 44 && totalDistDelta > totalMidMove * 1.8) {
    const now = Date.now();
    if (now - panZoomCtrlTouchState.lastZoomLockHintAt > 4000) {
      panZoomCtrlTouchState.lastZoomLockHintAt = now;
      showToast('键鼠模式中双指滑动用于翻页；如需放大画面，请先切回「观看模式」', 'info');
    }
    return;
  }
  panZoomCtrlTouchState.scrollAccX += stepDx;
  panZoomCtrlTouchState.scrollAccY += stepDy;
  if (!panZoomCtrlTouchState.scrollDidScroll && Math.hypot(panZoomCtrlTouchState.scrollAccX, panZoomCtrlTouchState.scrollAccY) < 4) {
    return;
  }
  const now = Date.now();
  if (panZoomCtrlTouchState.scrollDidScroll && now - panZoomCtrlTouchState.scrollLastSentAt < 16) {
    return;
  }
  const pt = clientToNormalizedVideo(midX, midY, true);
  const sendDx = Math.max(-120, Math.min(120, panZoomCtrlTouchState.scrollAccX * 0.65));
  const sendDy = Math.max(-120, Math.min(120, panZoomCtrlTouchState.scrollAccY * 0.65));
  panZoomCtrlTouchState.scrollAccX = 0;
  panZoomCtrlTouchState.scrollAccY = 0;
  panZoomCtrlTouchState.scrollLastSentAt = now;
  panZoomCtrlTouchState.scrollDidScroll = true;
  lastTouchControlAt = now;
  if (Math.abs(sendDx) >= 0.5 || Math.abs(sendDy) >= 0.5) {
    sendWsJson({
      type: 'input',
      kind: 'wheel',
      x: pt ? pt.x : undefined,
      y: pt ? pt.y : undefined,
      dx: sendDx,
      dy: sendDy,
    });
  }
}

function handleStageTouchMoveCtrlSingle(e) {
  e.preventDefault();
  lastTouchControlAt = Date.now();
  const t = e.touches[0];
  const pt = clientToNormalizedVideo(t.clientX, t.clientY, true);
  if (!pt || panZoomCtrlTouchState.rightClicked) return;
  panZoomCtrlTouchState.lastPt = pt;
  if (!panZoomCtrlTouchState.dragging) {
    if (Math.hypot(t.clientX - panZoomCtrlTouchState.startX, t.clientY - panZoomCtrlTouchState.startY) <= 8) return;
    clearPanZoomTouchLongPress();
    panZoomCtrlTouchState.dragging = true;
    ctrlPointerDown = true;
    const downPt = panZoomCtrlTouchState.startPt || pt;
    sendWsJson({ type: 'input', kind: 'down', x: downPt.x, y: downPt.y, right_click: false });
  }
  const now = Date.now();
  if (now - ctrlLastMoveSentAt < 16) return;
  ctrlLastMoveSentAt = now;
  sendWsJson({ type: 'input', kind: 'drag', x: pt.x, y: pt.y });
}

function handleStageTouchMoveRemoteControl(e) {
  if (e.touches.length === 2 && (touchMode === 'ctrl_scroll' || touchMode === 'ctrl')) {
    handleStageTouchMoveCtrlScroll(e);
    return;
  }
  if (e.touches.length >= 2 || touchMode === 'ctrl_scroll' || touchMode === 'ctrl_multi_blocked') {
    e.preventDefault();
    if (touchMode === 'ctrl') cancelPanZoomTouchCtrlDrag();
    if (e.touches.length >= 3) {
      resetPanZoomCtrlScrollState();
      touchMode = 'ctrl_multi_blocked';
    }
    return;
  }
  if (e.touches.length === 1 && touchMode === 'ctrl') {
    handleStageTouchMoveCtrlSingle(e);
  }
}

function handleStageTouchMoveView(e) {
  if (e.touches.length === 2) {
    e.preventDefault();
    if (touchMode === 'ctrl') cancelPanZoomTouchCtrlDrag();
    const t0 = e.touches[0], t1 = e.touches[1];
    const dist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
    const midX = (t0.clientX + t1.clientX) / 2;
    const midY = (t0.clientY + t1.clientY) / 2;
    if (touchMode !== 'pinch') {
      touchMode = 'pinch';
      pinchPrevDist = dist;
      pinchPrevMidX = midX;
      pinchPrevMidY = midY;
      return;
    }
    viewTx += (midX - pinchPrevMidX);
    viewTy += (midY - pinchPrevMidY);
    zoomViewAt(viewScale * (dist / pinchPrevDist), midX, midY);
    pinchPrevDist = dist;
    pinchPrevMidX = midX;
    pinchPrevMidY = midY;
  } else if (
    e.touches.length === 1
    && touchMode === 'pan'
    && viewScale > 1.001
    && !(typeof isAnnotateModeActive === 'function' && isAnnotateModeActive())
  ) {
    e.preventDefault();
    const x = e.touches[0].clientX;
    const y = e.touches[0].clientY;
    viewTx += (x - touchPrevX);
    viewTy += (y - touchPrevY);
    touchPrevX = x;
    touchPrevY = y;
    scheduleViewTransform();
  }
}

function onStageTouchMovePanZoom(e) {
  if (isStageOverlayTarget(e.target)) return;
  if (isRemoteControlActive()) {
    handleStageTouchMoveRemoteControl(e);
    return;
  }
  handleStageTouchMoveView(e);
}

function handleStageTouchEndCtrl(e) {
  if (e.touches.length !== 0) return;
  lastTouchControlAt = Date.now();
  if (panZoomCtrlTouchState.rightClicked) {
    // Right-click already emitted on long-press
  } else if (panZoomCtrlTouchState.dragging) {
    ctrlPointerDown = false;
    if (isRemoteControlActive() && panZoomCtrlTouchState.lastPt) {
      sendWsJson({ type: 'input', kind: 'up', x: panZoomCtrlTouchState.lastPt.x, y: panZoomCtrlTouchState.lastPt.y });
    }
  } else if (e.type === 'touchend' && isRemoteControlActive() && panZoomCtrlTouchState.startPt) {
    const ct = (e.changedTouches && e.changedTouches[0]) ? e.changedTouches[0] : null;
    const tapPt = (ct ? clientToNormalizedVideo(ct.clientX, ct.clientY, false) : null) || panZoomCtrlTouchState.startPt;
    sendWsJson({ type: 'input', kind: 'down', x: tapPt.x, y: tapPt.y, right_click: false });
    sendWsJson({ type: 'input', kind: 'up', x: tapPt.x, y: tapPt.y });
    if (ct) showTapRipple(ct.clientX, ct.clientY, false);
  }
  panZoomCtrlTouchState.startPt = null;
  panZoomCtrlTouchState.lastPt = null;
  panZoomCtrlTouchState.dragging = false;
  panZoomCtrlTouchState.rightClicked = false;
  touchMode = 'none';
}

function handleStageTouchEndView(e) {
  const annotating = typeof isAnnotateModeActive === 'function' && isAnnotateModeActive();
  if (e.touches.length === 2) {
    const t0 = e.touches[0], t1 = e.touches[1];
    touchMode = 'pinch';
    pinchPrevDist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
    pinchPrevMidX = (t0.clientX + t1.clientX) / 2;
    pinchPrevMidY = (t0.clientY + t1.clientY) / 2;
  } else if (e.touches.length === 1 && viewScale > 1.001 && !annotating) {
    // Smooth handoff from 2-finger pinch to 1-finger drag without jump
    touchMode = 'pan';
    touchPrevX = e.touches[0].clientX;
    touchPrevY = e.touches[0].clientY;
  } else if (e.touches.length === 0 || annotating) {
    touchMode = 'none';
  }
}

function onStageTouchEndOrCancelPanZoom(e) {
  clearPanZoomTouchLongPress();
  if (touchMode === 'ctrl_scroll' || touchMode === 'ctrl_multi_blocked') {
    if (e.touches.length === 0) {
      resetPanZoomCtrlScrollState();
      touchMode = 'none';
    }
    return;
  }
  if (touchMode === 'ctrl') {
    handleStageTouchEndCtrl(e);
    return;
  }
  if (isRemoteControlActive()) {
    if (e.touches.length === 0) touchMode = 'none';
    return;
  }
  handleStageTouchEndView(e);
}

function initViewerPanZoom() {
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo');
  if (!stage || stage._panZoomBound) return;
  stage._panZoomBound = true;

  if (video) {
    video.addEventListener('loadedmetadata', () => syncFillScaleIfActive());
    video.addEventListener('resize', () => syncFillScaleIfActive());
  }

  // Mouse wheel & trackpad pinch zoom (centered on cursor)
  stage.addEventListener('contextmenu', (e) => {
    const annotating = typeof isAnnotateModeActive === 'function' && isAnnotateModeActive();
    if (!isStageOverlayTarget(e.target) && (isRemoteControlActive() || annotating)) {
      e.preventDefault();
    }
  });
  stage.addEventListener('wheel', onStageWheelPanZoom, { passive: false });

  // Prevent Safari native page pinch-zoom on viewer stage
  stage.addEventListener('gesturestart', blockStageNativeGesture, { passive: false });
  stage.addEventListener('gesturechange', blockStageNativeGesture, { passive: false });
  stage.addEventListener('gestureend', blockStageNativeGesture, { passive: false });

  // Mouse remote-control (when controller) or click-and-drag pan (when zoomed in read-only)
  stage.addEventListener('mousedown', (e) => onStageMouseDownPanZoom(stage, e));
  stage.addEventListener('mousemove', onStageMouseMovePanZoom);
  stage.addEventListener('mouseleave', () => {
    if (pointerInsideVideoContent) {
      pointerInsideVideoContent = false;
      syncRemoteCursorLocalHide();
    }
  });
  window.addEventListener('mousemove', onWindowMouseMovePanZoom);
  const endMouseDrag = (e) => onWindowMouseUpOrBlurPanZoom(stage, e);
  window.addEventListener('mouseup', endMouseDrag);
  window.addEventListener('blur', endMouseDrag);

  stage.addEventListener('click', onStageClickPanZoom);
  // Double-click: skip fullscreen/zoom toggle while controlling so remote double-clicks work normally
  stage.addEventListener('dblclick', onStageDblClickPanZoom);

  // Touch: remote-control mode and page zoom/pan gestures are strictly mutually exclusive.
  // When controlling, 1-finger tap/drag/long-press-right-click controls the host, and 2-finger
  // parallel swipe sends remote wheel scroll events (pure pinch zoom remains blocked at 100%);
  // page pinch-zoom & pan are only active after exiting/pausing control.
  stage.addEventListener('touchstart', onStageTouchStartPanZoom, { passive: false });
  stage.addEventListener('touchmove', onStageTouchMovePanZoom, { passive: false });
  stage.addEventListener('touchend', onStageTouchEndOrCancelPanZoom);
  stage.addEventListener('touchcancel', onStageTouchEndOrCancelPanZoom);
  window.addEventListener('resize', () => syncFillScaleIfActive());
}
initViewerPanZoom();

