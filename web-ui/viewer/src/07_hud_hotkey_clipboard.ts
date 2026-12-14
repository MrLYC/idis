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
  return !target.closest('button, input, select, textarea, a, #fsMoreMenu, .annot-swatches');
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
  window.addEventListener('resize', () => {
    closeFsMoreMenu();
    syncFsHudCustomPosition();
  });
  if (window.visualViewport && typeof window.visualViewport.addEventListener === 'function') {
    window.visualViewport.addEventListener('resize', syncFsHudCustomPosition);
    window.visualViewport.addEventListener('scroll', syncFsHudCustomPosition);
  }
  document.addEventListener('click', (e) => {
    if (!fsMoreMenuOpen) return;
    const t = (e && e.target) as HTMLElement | null;
    if (t && t.closest && t.closest('#fsMoreMenu, #fsBtnMore')) return;
    closeFsMoreMenu();
  });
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

const SERVER_HOTKEY_SPECIAL_MAP: Record<string, { code: string; key: string }> = {
  esc: { code: 'Escape', key: 'Escape' },
  escape: { code: 'Escape', key: 'Escape' },
  return: { code: 'Enter', key: 'Enter' },
  enter: { code: 'Enter', key: 'Enter' },
  tab: { code: 'Tab', key: 'Tab' },
  space: { code: 'Space', key: ' ' },
  backspace: { code: 'Backspace', key: 'Backspace' },
  bs: { code: 'Backspace', key: 'Backspace' },
  delete: { code: 'Delete', key: 'Delete' },
  del: { code: 'Delete', key: 'Delete' },
  forwarddelete: { code: 'Delete', key: 'Delete' },
  up: { code: 'ArrowUp', key: 'ArrowUp' },
  arrowup: { code: 'ArrowUp', key: 'ArrowUp' },
  down: { code: 'ArrowDown', key: 'ArrowDown' },
  arrowdown: { code: 'ArrowDown', key: 'ArrowDown' },
  left: { code: 'ArrowLeft', key: 'ArrowLeft' },
  arrowleft: { code: 'ArrowLeft', key: 'ArrowLeft' },
  right: { code: 'ArrowRight', key: 'ArrowRight' },
  arrowright: { code: 'ArrowRight', key: 'ArrowRight' },
  home: { code: 'Home', key: 'Home' },
  end: { code: 'End', key: 'End' },
  pageup: { code: 'PageUp', key: 'PageUp' },
  pgup: { code: 'PageUp', key: 'PageUp' },
  pagedown: { code: 'PageDown', key: 'PageDown' },
  pgdn: { code: 'PageDown', key: 'PageDown' },
};

const SERVER_HOTKEY_PUNCT_MAP: Record<string, string> = {
  '`': 'Backquote',
  '-': 'Minus',
  '=': 'Equal',
  '[': 'BracketLeft',
  ']': 'BracketRight',
  ';': 'Semicolon',
  '\'': 'Quote',
  ',': 'Comma',
  '.': 'Period',
  '/': 'Slash',
  '\\': 'Backslash',
};

let lastAppliedServerControlHotkey: string | null = null;

function parseServerHotkeyPrimaryKey(token: string): { code: string; key: string } | null {
  if (SERVER_HOTKEY_SPECIAL_MAP[token]) {
    return SERVER_HOTKEY_SPECIAL_MAP[token];
  }
  const fnMatch = /^f([1-9]|1[0-2])$/.exec(token);
  if (fnMatch) {
    const fn = `F${fnMatch[1]}`;
    return { code: fn, key: fn };
  }
  if (/^[a-z]$/.test(token)) {
    const up = token.toUpperCase();
    return { code: `Key${up}`, key: up };
  }
  if (/^[0-9]$/.test(token)) {
    return { code: `Digit${token}`, key: token };
  }
  if (SERVER_HOTKEY_PUNCT_MAP[token]) {
    return { code: SERVER_HOTKEY_PUNCT_MAP[token], key: token };
  }
  return null;
}

const SERVER_HOTKEY_MODIFIER_MAP: Record<string, 'ctrl' | 'alt' | 'shift' | 'meta'> = {
  ctrl: 'ctrl',
  control: 'ctrl',
  alt: 'alt',
  opt: 'alt',
  option: 'alt',
  shift: 'shift',
  cmd: 'meta',
  command: 'meta',
  meta: 'meta',
  super: 'meta',
  win: 'meta',
};

function parseServerHotkeySpec(spec: string) {
  const trimmed = spec.trim();
  if (!trimmed || /^(none|off|disabled)$/i.test(trimmed)) return null;
  const mods = { ctrl: false, shift: false, alt: false, meta: false };
  let primary: { code: string; key: string } | null = null;
  for (const rawPart of trimmed.split('+')) {
    const p = rawPart.trim().toLowerCase();
    if (!p) continue;
    const modKey = SERVER_HOTKEY_MODIFIER_MAP[p];
    if (modKey) {
      mods[modKey] = true;
      continue;
    }
    primary = parseServerHotkeyPrimaryKey(p);
  }
  if (!primary) return null;
  return normalizeControlHotkey({ ...mods, code: primary.code, key: primary.key });
}

function applyServerControlToggleHotkey(spec: unknown) {
  if (typeof spec !== 'string') return;
  const trimmed = spec.trim();
  if (lastAppliedServerControlHotkey === trimmed) return;
  lastAppliedServerControlHotkey = trimmed;
  if (!trimmed || /^(none|off|disabled)$/i.test(trimmed)) {
    controlToggleHotkey = null;
  } else {
    const parsed = parseServerHotkeySpec(trimmed);
    if (parsed) controlToggleHotkey = parsed;
  }
  updateControlUi();
}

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

function formatControlHotkeyMainKey(hk) {
  const code = hk.code || '';
  const key = hk.key || code;
  if (code === 'Escape' || /^esc(ape)?$/i.test(key)) return 'Esc';
  if (/^Key([A-Z])$/.test(code)) return code.slice(3);
  if (/^Digit([0-9])$/.test(code)) return code.slice(5);
  if (code === 'Backquote') return '`';
  if (code === 'Space') return 'Space';
  if (/^Arrow(Up|Down|Left|Right)$/.test(code)) return code.slice(5);
  return key.length === 1 ? key.toUpperCase() : key;
}

function formatControlHotkey(hk) {
  if (!hk) return '';
  const parts = [];
  if (hk.ctrl) parts.push('Ctrl');
  if (hk.alt) parts.push('Alt');
  if (hk.shift) parts.push('Shift');
  if (hk.meta) parts.push('Cmd');
  parts.push(formatControlHotkeyMainKey(hk));
  return parts.join('+');
}

function matchesControlHotkeyKey(e, hk) {
  if (hk.code && e.code && e.code === hk.code) return true;
  const evKey = String(e.key || '');
  const hkKey = String(hk.key || '');
  if (hkKey === 'Escape' && (evKey === 'Escape' || evKey === 'Esc')) return true;
  return !!(hkKey && evKey && evKey.toUpperCase() === hkKey.toUpperCase());
}

function matchesControlToggleHotkey(e) {
  if (!controlToggleHotkey || e.isComposing || e.keyCode === 229) return false;
  if (!!e.ctrlKey !== !!controlToggleHotkey.ctrl) return false;
  if (!!e.shiftKey !== !!controlToggleHotkey.shift) return false;
  if (!!e.altKey !== !!controlToggleHotkey.alt) return false;
  if (!!e.metaKey !== !!controlToggleHotkey.meta) return false;
  return matchesControlHotkeyKey(e, controlToggleHotkey);
}

// Compatibility stubs for host-managed read-only hotkey badge (08_pip_fullscreen_lifecycle.ts references)
function updateControlHotkeyPopoverUi() {}

function closeControlHotkeyPopover() {
  controlHotkeyRecording = false;
}

function setControlToggleHotkey(nextHk, msgText) {
  controlToggleHotkey = normalizeControlHotkey(nextHk);
  controlHotkeyRecording = false;
  updateControlUi();
  if (msgText) showToast(msgText, 'ok');
}

loadControlLocalCursorPref();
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

let fsMoreMenuOpen = false;

function closeFsMoreMenu() {
  const menu = document.getElementById('fsMoreMenu');
  const btn = document.getElementById('fsBtnMore');
  const overflow = document.getElementById('fsOverflowItems');
  const mainRow = document.getElementById('fsHudMain');
  fsMoreMenuOpen = false;
  if (menu) {
    menu.classList.add('hidden');
    menu.classList.remove('open-up');
  }
  if (btn) btn.setAttribute('aria-expanded', 'false');
  if (overflow && mainRow && overflow.parentNode !== mainRow) {
    if (btn && btn.parentNode === mainRow && typeof mainRow.insertBefore === 'function') {
      mainRow.insertBefore(overflow, btn);
    } else if (typeof mainRow.appendChild === 'function') {
      mainRow.appendChild(overflow);
    }
  }
}

function toggleFsMoreMenu() {
  if (fsMoreMenuOpen) {
    closeFsMoreMenu();
    wakeFsHud(true);
    return;
  }
  const menu = document.getElementById('fsMoreMenu');
  const btn = document.getElementById('fsBtnMore');
  const overflow = document.getElementById('fsOverflowItems');
  const hud = document.getElementById('fsHud');
  if (!menu || !btn || !overflow) return;
  fsMoreMenuOpen = true;
  if (typeof menu.appendChild === 'function' && overflow.parentNode !== menu) {
    menu.appendChild(overflow);
  }
  menu.classList.remove('hidden');
  const vp = getFloatingHudViewportRect();
  const rect = hud && hud.getBoundingClientRect ? hud.getBoundingClientRect() : null;
  const openUp = !!(hud && hud.classList.contains('hud-bottom'))
    || !!(rect && rect.bottom > vp.top + vp.height - 190);
  menu.classList.toggle('open-up', openUp);
  btn.setAttribute('aria-expanded', 'true');
  if (fsHudTimer) {
    clearTimeout(fsHudTimer);
    fsHudTimer = null;
  }
}

function collapseFsHud() {
  closeFsMoreMenu();
  const hud = document.getElementById('fsHud');
  if (!hud || !isFloatingHudMode()) return;
  if (fsHudTimer) {
    clearTimeout(fsHudTimer);
    fsHudTimer = null;
  }
  hud.classList.add('idle');
  syncFsHudCustomPosition();
}

function syncAnnotBarHost() {
  const bar = document.getElementById('annotBar');
  if (!bar) return;
  const inFloating = isFloatingHudMode();
  const target = document.getElementById(inFloating ? 'fsHud' : 'viewerToolbar');
  if (target && typeof target.appendChild === 'function' && bar.parentNode !== target) {
    target.appendChild(bar);
  }
  bar.classList.toggle('annot-bar-hud', inFloating);
  bar.classList.toggle('annot-bar-toolbar', !inFloating);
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
  const annotating = document.body.classList.contains('annotate-active');
  if (fsHudHovered || fsHudDragState || fsMoreMenuOpen || annotating) return;
  fsHudTimer = setTimeout(() => {
    const stillAnnotating = document.body.classList.contains('annotate-active');
    if (isFloatingHudMode() && !fsHudHovered && !fsHudDragState && !fsMoreMenuOpen && !stillAnnotating) {
      closeFsMoreMenu();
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
  const nextLabel = fs ? exitLabel : enterLabel;
  const nextIcon = fs ? 'vi-shrink' : 'vi-expand';
  const btn = document.getElementById('btnFullscreen');
  if (btn) {
    setIconUse('btnFullscreenIcon', nextIcon);
    setBtnLabel('btnFullscreen', 'btnFullscreenLabel', nextLabel);
    btn.setAttribute('aria-label', nextLabel);
    btn.setAttribute('aria-pressed', fs ? 'true' : 'false');
  }
  const fsBtn = document.getElementById('fsBtnFullscreen');
  if (fsBtn) {
    setIconUse('fsBtnFullscreenIcon', nextIcon);
    setBtnLabel('fsBtnFullscreen', 'fsBtnFullscreenLabel', nextLabel);
    fsBtn.setAttribute('aria-label', nextLabel);
    fsBtn.setAttribute('aria-pressed', fs ? 'true' : 'false');
  }
}

function toggleClipboardDock() {
  if (!isRemoteControlActive()) {
    showToast('剪贴板同步仅限键鼠模式下使用', 'warn');
    return;
  }
  const dock = document.getElementById('clipboardDock');
  if (!dock) return;
  const opening = dock.classList.contains('hidden');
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
    showToast('剪贴板同步仅限键鼠模式下使用', 'warn');
    return;
  }
  sendWsJson({ type: 'clipboard_read' });
}

async function pushHostClipboard() {
  if (!isRemoteControlActive()) {
    showToast('剪贴板同步仅限键鼠模式下使用', 'warn');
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
