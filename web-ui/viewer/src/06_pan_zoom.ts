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
  if (stage) {
    const zoomed = viewScale > 1.001;
    if (stage.classList.contains('zoomed') !== zoomed) {
      stage.classList.toggle('zoomed', zoomed);
    }
    if (!zoomed && stage.classList.contains('dragging')) stage.classList.remove('dragging');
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

function initViewerPanZoom() {
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo');
  if (!stage || stage._panZoomBound) return;
  stage._panZoomBound = true;

  if (video) {
    video.addEventListener('loadedmetadata', () => syncFillScaleIfActive());
    video.addEventListener('resize', () => syncFillScaleIfActive());
  }

  const isStageOverlayTarget = (target) => !!(target && target.closest && target.closest('#fsHud, #fsHudPull, #mobileKbdDock, #clipboardDock, #controlHotkeyPopover, #stageOverlay'));

  // Mouse wheel & trackpad pinch zoom (centered on cursor)
  stage.addEventListener('contextmenu', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    if (isRemoteControlActive()) {
      e.preventDefault();
    }
  });

  stage.addEventListener('wheel', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    e.preventDefault();
    wakeFsHud(e);
    if (isRemoteControlActive()) {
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
      return;
    }
    let dy = e.deltaY;
    if (e.deltaMode === 1) dy *= 32;
    else if (e.deltaMode === 2) dy *= 240;
    const sensitivity = e.ctrlKey ? 0.012 : 0.0022;
    const factor = Math.exp(-dy * sensitivity);
    zoomViewAt(viewScale * factor, e.clientX, e.clientY);
  }, { passive: false });

  // Prevent Safari native page pinch-zoom on viewer stage
  const blockGesture = (e) => {
    if (isStageOverlayTarget(e.target)) return;
    e.preventDefault();
  };
  stage.addEventListener('gesturestart', blockGesture, { passive: false });
  stage.addEventListener('gesturechange', blockGesture, { passive: false });
  stage.addEventListener('gestureend', blockGesture, { passive: false });

  // Mouse remote-control (when controller) or click-and-drag pan (when zoomed in read-only)
  stage.addEventListener('mousedown', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    if (isVideoPipActive()) return;
    if (Date.now() - lastTouchControlAt < 650) return;
    if (isRemoteControlActive()) {
      if (e.button === 0 || e.button === 2) {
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
      return;
    }
    if (e.button !== 0) return;
    if (viewScale <= 1.001) return;
    e.preventDefault();
    mouseDragging = true;
    mouseDragMoved = false;
    mouseStartX = e.clientX;
    mouseStartY = e.clientY;
    mouseOrigTx = viewTx;
    mouseOrigTy = viewTy;
    stage.classList.add('dragging');
  });

  stage.addEventListener('mousemove', (e) => {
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
  });

  stage.addEventListener('mouseleave', () => {
    if (pointerInsideVideoContent) {
      pointerInsideVideoContent = false;
      syncRemoteCursorLocalHide();
    }
  });

  window.addEventListener('mousemove', (e) => {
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
  });

  const endMouseDrag = (e) => {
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
  };
  window.addEventListener('mouseup', endMouseDrag);
  window.addEventListener('blur', endMouseDrag);

  stage.addEventListener('click', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    if (mouseDragMoved) {
      mouseDragMoved = false;
      return;
    }
    wakeFsHud(e);
  });

  // Double-click: skip fullscreen/zoom toggle while controlling so remote double-clicks work normally
  stage.addEventListener('dblclick', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    if (isRemoteControlActive()) {
      e.preventDefault();
      return;
    }
    if (viewScale > 1.001) {
      resetViewZoom();
    } else {
      togglePageFullscreen();
    }
  });

  // Touch: remote-control mode and page zoom/pan gestures are strictly mutually exclusive.
  // When controlling, 1-finger tap/drag/long-press-right-click controls the host, and 2-finger
  // parallel swipe sends remote wheel scroll events (pure pinch zoom remains blocked at 100%);
  // page pinch-zoom & pan are only active after exiting/pausing control.
  let touchCtrlStartX = 0;
  let touchCtrlStartY = 0;
  let touchCtrlStartPt = null;
  let touchCtrlLastPt = null;
  let touchCtrlDragging = false;
  let touchCtrlRightClicked = false;
  let touchLongPressTimer = null;
  let ctrlScrollStartDist = 0;
  let ctrlScrollStartMidX = 0;
  let ctrlScrollStartMidY = 0;
  let ctrlScrollPrevMidX = 0;
  let ctrlScrollPrevMidY = 0;
  let ctrlScrollAccX = 0;
  let ctrlScrollAccY = 0;
  let ctrlScrollLastSentAt = 0;
  let ctrlScrollDidScroll = false;
  const resetCtrlScrollState = () => {
    ctrlScrollStartDist = 0;
    ctrlScrollStartMidX = 0;
    ctrlScrollStartMidY = 0;
    ctrlScrollPrevMidX = 0;
    ctrlScrollPrevMidY = 0;
    ctrlScrollAccX = 0;
    ctrlScrollAccY = 0;
    ctrlScrollDidScroll = false;
  };
  const initCtrlScrollFromTouches = (t0, t1) => {
    const midX = (t0.clientX + t1.clientX) / 2;
    const midY = (t0.clientY + t1.clientY) / 2;
    const dist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
    ctrlScrollStartDist = dist;
    ctrlScrollStartMidX = midX;
    ctrlScrollStartMidY = midY;
    ctrlScrollPrevMidX = midX;
    ctrlScrollPrevMidY = midY;
    ctrlScrollAccX = 0;
    ctrlScrollAccY = 0;
    ctrlScrollDidScroll = false;
  };
  const clearTouchLongPress = () => {
    if (touchLongPressTimer) {
      clearTimeout(touchLongPressTimer);
      touchLongPressTimer = null;
    }
  };
  const cancelTouchCtrlDrag = () => {
    clearTouchLongPress();
    if (touchCtrlDragging) {
      touchCtrlDragging = false;
      ctrlPointerDown = false;
      if (isRemoteControlActive() && touchCtrlLastPt) {
        sendWsJson({ type: 'input', kind: 'up', x: touchCtrlLastPt.x, y: touchCtrlLastPt.y });
      }
    }
    touchCtrlStartPt = null;
    touchCtrlLastPt = null;
    touchCtrlRightClicked = false;
  };

  let lastZoomLockHintAt = 0;
  stage.addEventListener('touchstart', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    wakeFsHud(e);
    if (isRemoteControlActive()) {
      if (e.touches.length === 2) {
        // Two-finger gesture while controlling: translate parallel swipe into remote wheel scroll,
        // while keeping page pinch-zoom strictly blocked at 100%.
        e.preventDefault();
        cancelTouchCtrlDrag();
        lastTouchControlAt = Date.now();
        touchMode = 'ctrl_scroll';
        initCtrlScrollFromTouches(e.touches[0], e.touches[1]);
        return;
      }
      if (e.touches.length >= 3) {
        e.preventDefault();
        cancelTouchCtrlDrag();
        resetCtrlScrollState();
        touchMode = 'ctrl_multi_blocked';
        return;
      }
      if (touchMode === 'ctrl_scroll' || touchMode === 'ctrl_multi_blocked') {
        e.preventDefault();
        return;
      }
      if (e.touches.length === 1) {
        const t = e.touches[0];
        const pt = clientToNormalizedVideo(t.clientX, t.clientY, false);
        lastTouchControlAt = Date.now();
        if (!pt) {
          touchMode = 'none';
          return;
        }
        e.preventDefault();
        touchMode = 'ctrl';
        touchCtrlStartX = t.clientX;
        touchCtrlStartY = t.clientY;
        touchCtrlStartPt = pt;
        touchCtrlLastPt = pt;
        touchCtrlDragging = false;
        touchCtrlRightClicked = false;
        sendWsJson({ type: 'input', kind: 'move', x: pt.x, y: pt.y });
        clearTouchLongPress();
        const lpX = t.clientX, lpY = t.clientY;
        touchLongPressTimer = setTimeout(() => {
          touchLongPressTimer = null;
          if (touchMode !== 'ctrl' || touchCtrlDragging || !touchCtrlStartPt || !isRemoteControlActive()) return;
          touchCtrlRightClicked = true;
          lastTouchControlAt = Date.now();
          sendWsJson({
            type: 'input',
            kind: 'down',
            x: touchCtrlStartPt.x,
            y: touchCtrlStartPt.y,
            right_click: true,
          });
          showTapRipple(lpX, lpY, true);
          if (navigator && typeof navigator.vibrate === 'function') {
            try { navigator.vibrate(15); } catch (_) {}
          }
        }, 520);
        return;
      }
      touchMode = 'none';
      return;
    }
    if (e.touches.length === 2) {
      e.preventDefault();
      cancelTouchCtrlDrag();
      const t0 = e.touches[0], t1 = e.touches[1];
      touchMode = 'pinch';
      pinchPrevDist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
      pinchPrevMidX = (t0.clientX + t1.clientX) / 2;
      pinchPrevMidY = (t0.clientY + t1.clientY) / 2;
      return;
    }
    if (e.touches.length === 1 && viewScale > 1.001) {
      e.preventDefault();
      touchMode = 'pan';
      touchPrevX = e.touches[0].clientX;
      touchPrevY = e.touches[0].clientY;
    } else {
      touchMode = 'none';
    }
  }, { passive: false });

  stage.addEventListener('touchmove', (e) => {
    if (isStageOverlayTarget(e.target)) return;
    if (isRemoteControlActive()) {
      if (e.touches.length === 2 && (touchMode === 'ctrl_scroll' || touchMode === 'ctrl')) {
        e.preventDefault();
        const t0 = e.touches[0], t1 = e.touches[1];
        if (touchMode !== 'ctrl_scroll') {
          cancelTouchCtrlDrag();
          touchMode = 'ctrl_scroll';
          initCtrlScrollFromTouches(t0, t1);
          return;
        }
        const midX = (t0.clientX + t1.clientX) / 2;
        const midY = (t0.clientY + t1.clientY) / 2;
        const dist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
        const stepDx = midX - ctrlScrollPrevMidX;
        const stepDy = midY - ctrlScrollPrevMidY;
        ctrlScrollPrevMidX = midX;
        ctrlScrollPrevMidY = midY;
        const totalMidMove = Math.hypot(midX - ctrlScrollStartMidX, midY - ctrlScrollStartMidY);
        const totalDistDelta = Math.abs(dist - ctrlScrollStartDist);
        // Pure pinch gesture (fingers spreading/pinching with minimal parallel translation):
        // keep page zoom strictly locked at 100% and only hint when user clearly tries to zoom.
        if (!ctrlScrollDidScroll && totalDistDelta > 44 && totalDistDelta > totalMidMove * 1.8) {
          const now = Date.now();
          if (now - lastZoomLockHintAt > 4000) {
            lastZoomLockHintAt = now;
            showToast('控屏中双指滑动用于翻页；如需放大画面，请先切回「缩放浏览」', 'info');
          }
          return;
        }
        ctrlScrollAccX += stepDx;
        ctrlScrollAccY += stepDy;
        if (!ctrlScrollDidScroll && Math.hypot(ctrlScrollAccX, ctrlScrollAccY) < 4) {
          return;
        }
        const now = Date.now();
        if (ctrlScrollDidScroll && now - ctrlScrollLastSentAt < 16) {
          return;
        }
        const pt = clientToNormalizedVideo(midX, midY, true);
        const sendDx = Math.max(-120, Math.min(120, ctrlScrollAccX * 0.65));
        const sendDy = Math.max(-120, Math.min(120, ctrlScrollAccY * 0.65));
        ctrlScrollAccX = 0;
        ctrlScrollAccY = 0;
        ctrlScrollLastSentAt = now;
        ctrlScrollDidScroll = true;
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
        return;
      }
      if (e.touches.length >= 2 || touchMode === 'ctrl_scroll' || touchMode === 'ctrl_multi_blocked') {
        e.preventDefault();
        if (touchMode === 'ctrl') cancelTouchCtrlDrag();
        if (e.touches.length >= 3) {
          resetCtrlScrollState();
          touchMode = 'ctrl_multi_blocked';
        }
        return;
      }
      if (e.touches.length === 1 && touchMode === 'ctrl') {
        e.preventDefault();
        lastTouchControlAt = Date.now();
        const t = e.touches[0];
        const pt = clientToNormalizedVideo(t.clientX, t.clientY, true);
        if (!pt || touchCtrlRightClicked) return;
        touchCtrlLastPt = pt;
        if (!touchCtrlDragging) {
          if (Math.hypot(t.clientX - touchCtrlStartX, t.clientY - touchCtrlStartY) <= 8) return;
          clearTouchLongPress();
          touchCtrlDragging = true;
          ctrlPointerDown = true;
          const downPt = touchCtrlStartPt || pt;
          sendWsJson({ type: 'input', kind: 'down', x: downPt.x, y: downPt.y, right_click: false });
        }
        const now = Date.now();
        if (now - ctrlLastMoveSentAt < 16) return;
        ctrlLastMoveSentAt = now;
        sendWsJson({ type: 'input', kind: 'drag', x: pt.x, y: pt.y });
      }
      return;
    }
    if (e.touches.length === 2) {
      e.preventDefault();
      if (touchMode === 'ctrl') cancelTouchCtrlDrag();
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
    } else if (e.touches.length === 1 && touchMode === 'pan' && viewScale > 1.001) {
      e.preventDefault();
      const x = e.touches[0].clientX;
      const y = e.touches[0].clientY;
      viewTx += (x - touchPrevX);
      viewTy += (y - touchPrevY);
      touchPrevX = x;
      touchPrevY = y;
      scheduleViewTransform();
    }
  }, { passive: false });

  const onTouchEndOrCancel = (e) => {
    clearTouchLongPress();
    if (touchMode === 'ctrl_scroll' || touchMode === 'ctrl_multi_blocked') {
      if (e.touches.length === 0) {
        resetCtrlScrollState();
        touchMode = 'none';
      }
      return;
    }
    if (touchMode === 'ctrl') {
      if (e.touches.length === 0) {
        lastTouchControlAt = Date.now();
        if (touchCtrlRightClicked) {
          // Right-click already emitted on long-press
        } else if (touchCtrlDragging) {
          ctrlPointerDown = false;
          if (isRemoteControlActive() && touchCtrlLastPt) {
            sendWsJson({ type: 'input', kind: 'up', x: touchCtrlLastPt.x, y: touchCtrlLastPt.y });
          }
        } else if (e.type === 'touchend' && isRemoteControlActive() && touchCtrlStartPt) {
          const ct = (e.changedTouches && e.changedTouches[0]) ? e.changedTouches[0] : null;
          const tapPt = (ct ? clientToNormalizedVideo(ct.clientX, ct.clientY, false) : null) || touchCtrlStartPt;
          sendWsJson({ type: 'input', kind: 'down', x: tapPt.x, y: tapPt.y, right_click: false });
          sendWsJson({ type: 'input', kind: 'up', x: tapPt.x, y: tapPt.y });
          if (ct) showTapRipple(ct.clientX, ct.clientY, false);
        }
        touchCtrlStartPt = null;
        touchCtrlLastPt = null;
        touchCtrlDragging = false;
        touchCtrlRightClicked = false;
        touchMode = 'none';
      }
      return;
    }
    if (isRemoteControlActive()) {
      if (e.touches.length === 0) touchMode = 'none';
      return;
    }
    if (e.touches.length === 2) {
      const t0 = e.touches[0], t1 = e.touches[1];
      touchMode = 'pinch';
      pinchPrevDist = Math.max(1, Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY));
      pinchPrevMidX = (t0.clientX + t1.clientX) / 2;
      pinchPrevMidY = (t0.clientY + t1.clientY) / 2;
    } else if (e.touches.length === 1 && viewScale > 1.001) {
      // Smooth handoff from 2-finger pinch to 1-finger drag without jump
      touchMode = 'pan';
      touchPrevX = e.touches[0].clientX;
      touchPrevY = e.touches[0].clientY;
    } else if (e.touches.length === 0) {
      touchMode = 'none';
    }
  };
  stage.addEventListener('touchend', onTouchEndOrCancel);
  stage.addEventListener('touchcancel', onTouchEndOrCancel);
  window.addEventListener('resize', () => syncFillScaleIfActive());
}
initViewerPanZoom();

