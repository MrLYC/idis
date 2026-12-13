function isFloatingHudMode() {
  return document.body.classList.contains('page-fullscreen')
    || document.body.classList.contains('popup-mode')
    || !!(document.fullscreenElement || document.webkitFullscreenElement);
}

function isPageFullscreen() {
  return document.body.classList.contains('page-fullscreen')
    || !!(document.fullscreenElement || document.webkitFullscreenElement);
}

let fsHudHovered = false;
let lastPullDragEndAt = 0;

function loadFsHudCustomPosition() {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(FS_HUD_POS_STORAGE_KEY) : null;
    if (!raw) return;
    const p = JSON.parse(raw);
    if (!p || typeof p.ry !== 'number' || !Number.isFinite(p.ry)) return;
    const ry = Math.max(0, Math.min(1, p.ry));
    if (p.side === 'left' || p.side === 'right') {
      fsHudCustomPos = { side: p.side, ry };
    } else if (typeof p.rx === 'number' && Number.isFinite(p.rx)) {
      fsHudCustomPos = { side: p.rx < 0.5 ? 'left' : 'right', ry };
    }
  } catch (_) {}
}

function saveFsHudCustomPosition() {
  try {
    if (typeof localStorage === 'undefined') return;
    if (!fsHudCustomPos) {
      localStorage.removeItem(FS_HUD_POS_STORAGE_KEY);
    } else {
      localStorage.setItem(
        FS_HUD_POS_STORAGE_KEY,
        JSON.stringify({ side: fsHudCustomPos.side, ry: Number(fsHudCustomPos.ry.toFixed(4)) })
      );
    }
  } catch (_) {}
}

function getFloatingHudViewportRect() {
  const vv = (typeof window !== 'undefined' && window.visualViewport) ? window.visualViewport : null;
  const left = (vv && typeof vv.offsetLeft === 'number' && Number.isFinite(vv.offsetLeft)) ? vv.offsetLeft : 0;
  const top = (vv && typeof vv.offsetTop === 'number' && Number.isFinite(vv.offsetTop)) ? vv.offsetTop : 0;
  const width = (vv && vv.width > 0)
    ? vv.width
    : ((typeof window !== 'undefined' && window.innerWidth) ? window.innerWidth : 1280);
  const height = (vv && vv.height > 0)
    ? vv.height
    : ((typeof window !== 'undefined' && window.innerHeight) ? window.innerHeight : 800);
  return { left, top, width, height };
}

function clearFsHudInlinePosition(hud) {
  if (!hud) return;
  hud.style.left = '';
  hud.style.top = '';
  hud.style.right = '';
  hud.style.bottom = '';
  hud.classList.remove('hud-custom-pos');
  hud.classList.remove('hud-side-left');
  hud.classList.remove('hud-side-right');
}

function applyNormalizedPosToFloatingEl(el, fallbackW, fallbackH) {
  if (!el || !fsHudCustomPos) return;
  const vp = getFloatingHudViewportRect();
  const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: fallbackW, height: fallbackH };
  const elW = Math.max(24, rect.width || fallbackW);
  const elH = Math.max(20, rect.height || fallbackH);
  const pad = 8;
  const minLeft = vp.left + pad;
  const minTop = vp.top + pad;
  const maxLeft = Math.max(minLeft, vp.left + vp.width - elW - pad);
  const maxTop = Math.max(minTop, vp.top + vp.height - elH - pad);
  const left = Math.round(fsHudCustomPos.side === 'left' ? minLeft : maxLeft);
  const top = Math.round(minTop + (maxTop - minTop) * fsHudCustomPos.ry);
  el.classList.remove('hud-bottom');
  el.classList.add('hud-custom-pos');
  el.classList.toggle('hud-side-left', fsHudCustomPos.side === 'left');
  el.classList.toggle('hud-side-right', fsHudCustomPos.side === 'right');
  el.style.left = `${left}px`;
  el.style.top = `${top}px`;
  el.style.right = 'auto';
  el.style.bottom = 'auto';
}

function syncFsHudCustomPosition() {
  const hud = document.getElementById('fsHud');
  const pull = document.getElementById('fsHudPull');
  if (!hud && !pull) return;
  if (!isFloatingHudMode() || !fsHudCustomPos) {
    clearFsHudInlinePosition(hud);
    clearFsHudInlinePosition(pull);
    syncFsHudDockAvoidance();
    return;
  }
  applyNormalizedPosToFloatingEl(hud, 320, 40);
  applyNormalizedPosToFloatingEl(pull, 28, 22);
}

function resetFsHudPosition() {
  fsHudCustomPos = null;
  saveFsHudCustomPosition();
  syncFsHudCustomPosition();
  showToast('已恢复控制栏默认右侧位置', 'info');
}

function computeSnappedFsHudPos(el, desiredLeft, desiredTop, fallbackW, fallbackH, pointerClientX?: number) {
  const vp = getFloatingHudViewportRect();
  const rect = el && el.getBoundingClientRect ? el.getBoundingClientRect() : { width: fallbackW, height: fallbackH };
  const elW = Math.max(24, rect.width || fallbackW);
  const elH = Math.max(20, rect.height || fallbackH);
  const pad = 8;
  const minLeft = vp.left + pad;
  const minTop = vp.top + pad;
  const maxLeft = Math.max(minLeft, vp.left + vp.width - elW - pad);
  const maxTop = Math.max(minTop, vp.top + vp.height - elH - pad);
  const clampedLeft = Math.max(minLeft, Math.min(maxLeft, desiredLeft));
  const clampedTop = Math.max(minTop, Math.min(maxTop, desiredTop));
  const vpMidX = vp.left + vp.width / 2;
  const refX = (maxLeft - minLeft < 48 && typeof pointerClientX === 'number' && Number.isFinite(pointerClientX))
    ? pointerClientX
    : (clampedLeft + elW / 2);
  const side: 'left' | 'right' = refX < vpMidX ? 'left' : 'right';
  const ry = maxTop > minTop ? Math.max(0, Math.min(1, (clampedTop - minTop) / (maxTop - minTop))) : 0;
  return { clampedLeft, clampedTop, side, ry };
}

function moveFsHudElementFreePx(el, desiredLeft, desiredTop, fallbackW, fallbackH) {
  if (!el) return null;
  const metrics = computeSnappedFsHudPos(el, desiredLeft, desiredTop, fallbackW, fallbackH);
  el.classList.remove('hud-bottom');
  el.classList.add('hud-custom-pos');
  el.style.left = `${Math.round(metrics.clampedLeft)}px`;
  el.style.top = `${Math.round(metrics.clampedTop)}px`;
  el.style.right = 'auto';
  el.style.bottom = 'auto';
  return metrics;
}

function setFsHudPositionPx(desiredLeft, desiredTop, pointerClientX?: number) {
  const hud = document.getElementById('fsHud');
  if (!hud) return;
  const metrics = computeSnappedFsHudPos(hud, desiredLeft, desiredTop, 320, 40, pointerClientX);
  fsHudCustomPos = { side: metrics.side, ry: metrics.ry };
  syncFsHudCustomPosition();
}

function canStartFsHudDrag(handle, target) {
  if (!isFloatingHudMode()) return false;
  if (handle && (target === handle || (handle.contains && handle.contains(target)))) return true;
  if (!target || !target.closest) return false;
  return !target.closest('button, input, select, textarea, a');
}

function startFsHudDrag(hud, el, kind, clientX, clientY, pointerId) {
  const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : { left: 16, top: 14 };
  el.classList.remove('hud-bottom');
  fsHudDragState = {
    el,
    kind,
    pointerId,
    startX: clientX,
    startY: clientY,
    startLeft: rect.left,
    startTop: rect.top,
    lastLeft: rect.left,
    lastTop: rect.top,
    lastClientX: clientX,
    moved: false,
  };
  el.classList.add('hud-dragging');
  if (kind === 'hud') {
    hud.classList.remove('idle');
    if (fsHudTimer) {
      clearTimeout(fsHudTimer);
      fsHudTimer = null;
    }
  }
}

function moveFsHudDrag(clientX, clientY) {
  if (!fsHudDragState) return;
  const dx = clientX - fsHudDragState.startX;
  const dy = clientY - fsHudDragState.startY;
  const threshold = fsHudDragState.kind === 'pull' ? 5 : 3;
  if (!fsHudDragState.moved && Math.hypot(dx, dy) < threshold) return;
  fsHudDragState.moved = true;
  fsHudDragState.lastClientX = clientX;
  const desiredLeft = fsHudDragState.startLeft + dx;
  const desiredTop = fsHudDragState.startTop + dy;
  const fallbackW = fsHudDragState.kind === 'pull' ? 28 : 320;
  const fallbackH = fsHudDragState.kind === 'pull' ? 22 : 40;
  const metrics = moveFsHudElementFreePx(fsHudDragState.el, desiredLeft, desiredTop, fallbackW, fallbackH);
  if (metrics) {
    fsHudDragState.lastLeft = metrics.clampedLeft;
    fsHudDragState.lastTop = metrics.clampedTop;
  }
}

function endFsHudDrag(isCancel) {
  if (!fsHudDragState) return;
  const state = fsHudDragState;
  fsHudDragState = null;
  if (state.el) state.el.classList.remove('hud-dragging');
  if (state.moved) {
    const fallbackW = state.kind === 'pull' ? 28 : 320;
    const fallbackH = state.kind === 'pull' ? 22 : 40;
    const snapped = computeSnappedFsHudPos(
      state.el,
      state.lastLeft,
      state.lastTop,
      fallbackW,
      fallbackH,
      state.lastClientX,
    );
    fsHudCustomPos = { side: snapped.side, ry: snapped.ry };
    saveFsHudCustomPosition();
    syncFsHudCustomPosition();
    if (state.kind === 'pull') lastPullDragEndAt = Date.now();
  } else if (!isCancel && state.kind === 'pull') {
    lastPullDragEndAt = Date.now();
    wakeFsHud(true);
    syncFsHudCustomPosition();
    return;
  }
  if (state.kind === 'hud' && isFloatingHudMode() && !fsHudHovered) {
    wakeFsHud(true);
  }
}

function isFsHudDragPointerMatch(e) {
  if (!fsHudDragState) return false;
  return fsHudDragState.pointerId === undefined
    || e.pointerId === undefined
    || fsHudDragState.pointerId === e.pointerId;
}

function bindFsHudHoverAndHandleEvents(hud, handle) {
  hud.addEventListener('pointerenter', () => {
    fsHudHovered = true;
    if (fsHudTimer) {
      clearTimeout(fsHudTimer);
      fsHudTimer = null;
    }
  });
  hud.addEventListener('pointerleave', () => {
    fsHudHovered = false;
    if (isFloatingHudMode() && !fsHudDragState && !hud.classList.contains('idle')) {
      wakeFsHud(true);
    }
  });
  if (handle) {
    handle.addEventListener('dblclick', (e) => {
      e.preventDefault();
      e.stopPropagation();
      resetFsHudPosition();
    });
  }
  hud.addEventListener('pointerdown', (e) => {
    if (e.button !== undefined && e.button !== 0 && e.pointerType === 'mouse') return;
    if (!canStartFsHudDrag(handle, e.target)) return;
    e.preventDefault();
    e.stopPropagation();
    startFsHudDrag(hud, hud, 'hud', e.clientX, e.clientY, e.pointerId);
    if (hud.setPointerCapture && e.pointerId !== undefined) {
      try { hud.setPointerCapture(e.pointerId); } catch (_) {}
    }
  });
  hud.addEventListener('lostpointercapture', () => {
    // Do NOT leave fsHudDragState stuck if browser cancels capture mid-drag;
    // window-level pointermove/pointerup still tracks active drags cleanly.
  });
}

function bindFsHudPullEvents(hud, pull) {
  if (!pull || !pull.addEventListener) return;
  pull.addEventListener('pointerdown', (e) => {
    if (e.button !== undefined && e.button !== 0 && e.pointerType === 'mouse') return;
    if (!isFloatingHudMode()) return;
    e.preventDefault();
    e.stopPropagation();
    startFsHudDrag(hud, pull, 'pull', e.clientX, e.clientY, e.pointerId);
    if (pull.setPointerCapture && e.pointerId !== undefined) {
      try { pull.setPointerCapture(e.pointerId); } catch (_) {}
    }
  });
  pull.addEventListener('mousedown', (e) => {
    e.stopPropagation();
  });
  pull.addEventListener('click', (e) => {
    e.stopPropagation();
    // Keyboard / synthetic click fallback when pointerdown/up did not already handle tap
    if (Date.now() - lastPullDragEndAt < 350) return;
    wakeFsHud(true);
    syncFsHudCustomPosition();
  });
  pull.addEventListener('dblclick', (e) => {
    e.preventDefault();
    e.stopPropagation();
    resetFsHudPosition();
  });
  pull.addEventListener('touchstart', (e) => {
    if (fsHudDragState || !e.touches || e.touches.length !== 1) return;
    if (!isFloatingHudMode()) return;
    e.preventDefault();
    e.stopPropagation();
    startFsHudDrag(hud, pull, 'pull', e.touches[0].clientX, e.touches[0].clientY, 'touch');
  }, { passive: false });
}

function bindFsHudWindowPointerEvents() {
  window.addEventListener('pointermove', (e) => {
    if (!isFsHudDragPointerMatch(e)) return;
    e.preventDefault();
    moveFsHudDrag(e.clientX, e.clientY);
  }, { passive: false });
  window.addEventListener('pointerup', (e) => {
    if (!isFsHudDragPointerMatch(e)) return;
    const dragEl = fsHudDragState.el;
    if (dragEl && dragEl.releasePointerCapture && e.pointerId !== undefined) {
      try { dragEl.releasePointerCapture(e.pointerId); } catch (_) {}
    }
    endFsHudDrag(false);
  });
  window.addEventListener('pointercancel', (e) => {
    if (!isFsHudDragPointerMatch(e)) return;
    endFsHudDrag(true);
  });
  window.addEventListener('blur', () => endFsHudDrag(true));
  window.addEventListener('resize', syncFsHudCustomPosition);
  if (window.visualViewport && typeof window.visualViewport.addEventListener === 'function') {
    window.visualViewport.addEventListener('resize', syncFsHudCustomPosition);
    window.visualViewport.addEventListener('scroll', syncFsHudCustomPosition);
  }
}

function bindFsHudTouchFallbackEvents(hud, handle) {
  // Fallback for browsers/WebViews where touch events fire without Pointer Events capture
  hud.addEventListener('touchstart', (e) => {
    if (fsHudDragState || !e.touches || e.touches.length !== 1) return;
    if (!canStartFsHudDrag(handle, e.target)) return;
    e.preventDefault();
    e.stopPropagation();
    startFsHudDrag(hud, hud, 'hud', e.touches[0].clientX, e.touches[0].clientY, 'touch');
  }, { passive: false });
  window.addEventListener('touchmove', (e) => {
    if (!fsHudDragState || fsHudDragState.pointerId !== 'touch' || !e.touches || !e.touches.length) return;
    e.preventDefault();
    moveFsHudDrag(e.touches[0].clientX, e.touches[0].clientY);
  }, { passive: false });
  window.addEventListener('touchend', () => {
    if (fsHudDragState && fsHudDragState.pointerId === 'touch') endFsHudDrag(false);
  });
  window.addEventListener('touchcancel', () => {
    if (fsHudDragState && fsHudDragState.pointerId === 'touch') endFsHudDrag(true);
  });
}

(function initFsHudHoverAndDrag() {
  loadFsHudCustomPosition();
  const hud = document.getElementById('fsHud');
  const handle = document.getElementById('fsHudDragHandle');
  const pull = document.getElementById('fsHudPull');
  if (!hud || !hud.addEventListener) return;
  bindFsHudHoverAndHandleEvents(hud, handle);
  bindFsHudPullEvents(hud, pull);
  if (typeof window !== 'undefined' && window.addEventListener) {
    bindFsHudWindowPointerEvents();
    bindFsHudTouchFallbackEvents(hud, handle);
  }
})();

function normalizeControlHotkey(raw) {
  if (raw === null) return null;
  if (!raw || typeof raw !== 'object') return { ...DEFAULT_CTRL_TOGGLE_HOTKEY };
  const code = typeof raw.code === 'string' ? raw.code.trim() : '';
  const key = typeof raw.key === 'string' ? raw.key.trim() : '';
  if (!code && !key) return null;
  const ctrl = !!raw.ctrl;
  const shift = !!raw.shift;
  const alt = !!raw.alt;
  const meta = !!raw.meta;
  const isFn = /^F([1-9]|1[0-2])$/i.test(code || key);
  if (!isFn && !ctrl && !alt && !meta) return { ...DEFAULT_CTRL_TOGGLE_HOTKEY };
  return { ctrl, shift, alt, meta, code, key: key || code };
}

function loadControlToggleHotkey() {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(CTRL_TOGGLE_HOTKEY_STORAGE_KEY) : null;
    if (raw === null) return;
    const parsed = JSON.parse(raw);
    controlToggleHotkey = normalizeControlHotkey(parsed);
  } catch (_) {}
}

function saveControlToggleHotkey() {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(CTRL_TOGGLE_HOTKEY_STORAGE_KEY, JSON.stringify(controlToggleHotkey));
    }
  } catch (_) {}
}

function formatControlHotkey(hk) {
  if (!hk) return '';
  const parts = [];
  if (hk.ctrl) parts.push('Ctrl');
  if (hk.alt) parts.push('Alt');
  if (hk.shift) parts.push('Shift');
  if (hk.meta) parts.push('Cmd');
  let mainKey = hk.key || hk.code || '';
  if (/^Key([A-Z])$/.test(hk.code || '')) mainKey = hk.code.slice(3);
  else if (/^Digit([0-9])$/.test(hk.code || '')) mainKey = hk.code.slice(5);
  else if (hk.code === 'Backquote') mainKey = '`';
  else if (hk.code === 'Space') mainKey = 'Space';
  else if (mainKey.length === 1) mainKey = mainKey.toUpperCase();
  parts.push(mainKey);
  return parts.join('+');
}

function matchesControlToggleHotkey(e) {
  if (!controlToggleHotkey) return false;
  if (e.isComposing || e.keyCode === 229) return false;
  if (!!e.ctrlKey !== !!controlToggleHotkey.ctrl) return false;
  if (!!e.shiftKey !== !!controlToggleHotkey.shift) return false;
  if (!!e.altKey !== !!controlToggleHotkey.alt) return false;
  if (!!e.metaKey !== !!controlToggleHotkey.meta) return false;
  if (controlToggleHotkey.code && e.code && e.code === controlToggleHotkey.code) return true;
  if (controlToggleHotkey.key && e.key && String(e.key).toUpperCase() === String(controlToggleHotkey.key).toUpperCase()) return true;
  return false;
}

function updateControlHotkeyPopoverUi() {
  const disp = document.getElementById('controlHotkeyDisplay');
  const recBtn = document.getElementById('btnRecordControlHotkey');
  const hint = document.getElementById('controlHotkeyHint');
  const label = formatControlHotkey(controlToggleHotkey);
  if (disp) disp.textContent = label || '已关闭';
  if (recBtn) {
    recBtn.className = controlHotkeyRecording ? 'warn' : 'primary';
    recBtn.textContent = controlHotkeyRecording ? '请按下新的快捷键组合…（Esc 取消）' : '点击录入新快捷键';
  }
  if (hint && !controlHotkeyRecording) {
    hint.textContent = '支持 Ctrl/Alt/Cmd 组合键或 F1–F12，全屏与主控模式下均会优先本地拦截生效。';
  }
}

function toggleControlHotkeyPopover() {
  const pop = document.getElementById('controlHotkeyPopover');
  if (!pop) return;
  const opening = pop.classList.contains('hidden');
  if (opening) closeClipboardDock();
  pop.classList.toggle('hidden', !opening);
  controlHotkeyRecording = false;
  updateControlHotkeyPopoverUi();
  if (opening) wakeFsHud(true);
}

function closeControlHotkeyPopover() {
  controlHotkeyRecording = false;
  const pop = document.getElementById('controlHotkeyPopover');
  if (pop) pop.classList.add('hidden');
  updateControlHotkeyPopoverUi();
}

function toggleControlHotkeyRecording() {
  controlHotkeyRecording = !controlHotkeyRecording;
  updateControlHotkeyPopoverUi();
}

function setControlToggleHotkey(nextHk, msgText) {
  controlToggleHotkey = normalizeControlHotkey(nextHk);
  controlHotkeyRecording = false;
  saveControlToggleHotkey();
  updateControlHotkeyPopoverUi();
  updateControlUi();
  if (msgText) showToast(msgText, 'ok');
}

function applyControlHotkeyPreset(preset) {
  if (preset === 'ctrl_shift_m') {
    setControlToggleHotkey({ ctrl: true, shift: true, alt: false, meta: false, code: 'KeyM', key: 'M' }, '切控快捷键已设为 Ctrl+Shift+M');
  } else if (preset === 'alt_shift_c') {
    setControlToggleHotkey({ ctrl: false, shift: true, alt: true, meta: false, code: 'KeyC', key: 'C' }, '切控快捷键已设为 Alt+Shift+C');
  } else if (preset === 'f8') {
    setControlToggleHotkey({ ctrl: false, shift: false, alt: false, meta: false, code: 'F8', key: 'F8' }, '切控快捷键已设为 F8');
  } else if (preset === 'none') {
    setControlToggleHotkey(null, '已关闭主控/观看切换快捷键');
  }
}

loadControlToggleHotkey();
loadControlLocalCursorPref();
updateControlHotkeyPopoverUi();
syncLocalCursorToggleUi();

function isWakeFsHudBlockedByPull(evOrForce) {
  if (evOrForce === true) return false;
  if (fsHudDragState && fsHudDragState.kind === 'pull') return true;
  if (Date.now() - lastPullDragEndAt < 500) return true;
  return !!(evOrForce && evOrForce.target && evOrForce.target.closest && evOrForce.target.closest('#fsHudPull'));
}

function isWakeFsHudEdgeAllowedInControl(evOrForce) {
  let cx = null;
  if (evOrForce && typeof evOrForce.clientX === 'number') {
    cx = evOrForce.clientX;
  } else if (evOrForce && evOrForce.touches && evOrForce.touches[0] && typeof evOrForce.touches[0].clientX === 'number') {
    cx = evOrForce.touches[0].clientX;
  }
  if (cx === null) return false;
  const dockedSide = fsHudCustomPos ? fsHudCustomPos.side : 'right';
  if (dockedSide === 'left') {
    return cx <= 20;
  }
  const vp = getFloatingHudViewportRect();
  return cx >= vp.left + vp.width - 20;
}

function wakeFsHud(evOrForce) {
  if (!isFloatingHudMode()) return;
  const hud = document.getElementById('fsHud');
  if (!hud) return;
  // Never expand #fsHud while the user is grabbing/dragging the collapsed #fsHudPull icon
  // (moving the pointer across #viewerStage would otherwise hide #fsHudPull mid-drag).
  if (isWakeFsHudBlockedByPull(evOrForce)) return;
  // While remote control is active, normal pointer/touch events on the remote desktop must NOT
  // pop up the floating HUD over the screen area (only docked left/right edge hover <= 20px or
  // explicit pull-tab / force wakes it), eliminating accidental clicks on fullscreen/screen controls.
  if (evOrForce !== true && isRemoteControlActive() && !isWakeFsHudEdgeAllowedInControl(evOrForce)) {
    return;
  }
  hud.classList.remove('idle');
  if (fsHudTimer) clearTimeout(fsHudTimer);
  if (fsHudHovered || fsHudDragState) return;
  fsHudTimer = setTimeout(() => {
    if (isFloatingHudMode() && !fsHudHovered && !fsHudDragState) {
      hud.classList.add('idle');
      syncFsHudCustomPosition();
    }
  }, 2500);
}

function updateFullscreenButton() {
  const fs = isPageFullscreen();
  const inCtrl = isRemoteControlActive();
  const exitLabel = inCtrl ? '退出全屏' : '退出全屏 (Esc)';
  const enterLabel = inCtrl ? '网页全屏' : '网页全屏 (F)';
  const btn = document.getElementById('btnFullscreen');
  if (btn) {
    btn.textContent = fs ? exitLabel : enterLabel;
    btn.setAttribute('aria-pressed', fs ? 'true' : 'false');
  }
  const fsBtn = document.getElementById('fsBtnFullscreen');
  if (fsBtn) {
    fsBtn.textContent = fs ? exitLabel : enterLabel;
    fsBtn.setAttribute('aria-pressed', fs ? 'true' : 'false');
  }
}

function toggleClipboardDock() {
  if (!isRemoteControlActive()) {
    showToast('剪贴板同步仅限当前主控观众使用', 'warn');
    return;
  }
  const dock = document.getElementById('clipboardDock');
  if (!dock) return;
  const opening = dock.classList.contains('hidden');
  if (opening) closeControlHotkeyPopover();
  dock.classList.toggle('hidden', !opening);
  if (opening) {
    const area = document.getElementById('clipboardTextArea');
    if (area) area.focus();
  }
}

function closeClipboardDock() {
  const dock = document.getElementById('clipboardDock');
  if (dock) dock.classList.add('hidden');
}

function pullHostClipboard() {
  if (!isRemoteControlActive()) {
    showToast('剪贴板同步仅限当前主控观众使用', 'warn');
    return;
  }
  sendWsJson({ type: 'clipboard_read' });
}

async function pushHostClipboard() {
  if (!isRemoteControlActive()) {
    showToast('剪贴板同步仅限当前主控观众使用', 'warn');
    return;
  }
  const area = document.getElementById('clipboardTextArea') as HTMLTextAreaElement | null;
  let text = area ? area.value : '';
  if (!text) {
    if (navigator.clipboard && typeof navigator.clipboard.readText === 'function' && window.isSecureContext) {
      try {
        text = await navigator.clipboard.readText();
        if (area && text) area.value = text;
      } catch (_) {}
    } else {
      showToast('当前为 HTTP 连接，浏览器禁止自动读取剪贴板，请先在上方输入框粘贴后再点写入', 'warn');
      if (area) area.focus();
      return;
    }
  }
  if (!text) {
    showToast('剪贴板内容为空，请先在上方输入框粘贴文本后再写入主机', 'warn');
    if (area) area.focus();
    return;
  }
  if (new TextEncoder().encode(text).length > 64 * 1024) {
    showToast('剪贴板文本超出 64 KiB 上限', 'warn');
    return;
  }
  sendWsJson({ type: 'clipboard_write', text });
}

function copyClipboardBoxToLocal() {
  const area = document.getElementById('clipboardTextArea') as HTMLTextAreaElement | null;
  if (!area) return;
  const text = area.value || '';
  if (!text) {
    showToast('文本框为空，请先点「读取主机」获取剪贴板内容', 'info');
    return;
  }
  const fallbackCopy = () => {
    area.select();
    try {
      const ok = document.execCommand('copy');
      showToast(ok ? '已复制到本机剪贴板' : '浏览器阻止自动复制，请按 Ctrl/Cmd+C 手动复制', ok ? 'ok' : 'warn');
    } catch (_) {
      showToast('请长按或按 Ctrl/Cmd+C 手动复制', 'info');
    }
  };
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
    navigator.clipboard.writeText(text)
      .then(() => showToast('已复制到本机剪贴板', 'ok'))
      .catch(fallbackCopy);
  } else {
    fallbackCopy();
  }
}

// Screen WakeLock (auto-active under HTTPS / Tailscale cert / localhost to prevent mobile/iPad sleep)
