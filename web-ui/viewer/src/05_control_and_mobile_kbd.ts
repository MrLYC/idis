// ==================== READ-ONLY VIEWER PAN & ZOOM ====================
const VIEW_MIN_SCALE = 1;
const VIEW_MAX_SCALE = 6;
let viewScale = 1;
let viewTx = 0;
let viewTy = 0;
let mouseDragging = false;
let mouseDragMoved = false;
let mouseStartX = 0;
let mouseStartY = 0;
let mouseOrigTx = 0;
let mouseOrigTy = 0;
let touchMode = 'none'; // 'none' | 'pan' | 'pinch'
let touchPrevX = 0;
let touchPrevY = 0;
let pinchPrevDist = 0;
let pinchPrevMidX = 0;
let pinchPrevMidY = 0;
let hostCanSendSas = false;
let canSelfToggleControl = false;
const FS_HUD_POS_STORAGE_KEY = 'idis_fs_hud_pos_v1';
let fsHudCustomPos: { side: 'left' | 'right'; ry: number } | null = null; // snapped left/right edge + vertical ratio 0..1
let fsHudDragState = null;
const CTRL_TOGGLE_HOTKEY_STORAGE_KEY = 'idis_ctrl_toggle_hotkey_v1';
const CTRL_SHOW_LOCAL_CURSOR_STORAGE_KEY = 'idis_ctrl_show_local_cursor_v1';
const DEFAULT_CTRL_TOGGLE_HOTKEY = { ctrl: true, shift: false, alt: false, meta: false, code: 'Escape', key: 'Escape' };
let controlToggleHotkey: { ctrl: boolean; shift: boolean; alt: boolean; meta: boolean; code: string; key: string } | null = { ...DEFAULT_CTRL_TOGGLE_HOTKEY };
let controlHotkeyRecording = false;
let showLocalCursorInControl = true;
let serverCursorForced = false;
let pointerInsideVideoContent = true;
let ctrlLastPtX = 0.5;
let ctrlLastPtY = 0.5;

function loadControlLocalCursorPref() {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(CTRL_SHOW_LOCAL_CURSOR_STORAGE_KEY) : null;
    showLocalCursorInControl = raw !== '0';
  } catch (_) {
    showLocalCursorInControl = true;
  }
}

function sendViewerCursorModePref() {
  if (!ws || ws.readyState !== WebSocket.OPEN || !remoteControlGranted) return;
  sendWsJson({
    type: 'viewer_cursor_mode',
    mode: showLocalCursorInControl ? 'client' : 'server',
  });
}

function syncLocalCursorToggleUi() {
  const activeCtrl = isRemoteControlActive();
  const useClient = showLocalCursorInControl || serverCursorForced;
  const label = serverCursorForced ? '鼠标：服务端渲染' : (useClient ? '鼠标：客户端' : '鼠标：服务端');
  const title = serverCursorForced
    ? '当前为虚拟屏幕：已强制使用服务端画面内嵌光标（避免双光标冲突或光标不可见）'
    : (useClient
      ? '当前显示客户端（本机浏览器）鼠标；点击切换为「显示服务端鼠标」'
      : '当前显示服务端（被控主机）鼠标；点击切换为「显示客户端鼠标」');
  const iconSym = useClient ? 'vi-pointer' : 'vi-monitor';
  const btn = document.getElementById('btnToggleLocalCursor') as HTMLButtonElement | null;
  if (btn) {
    setIconUse('btnToggleLocalCursorIcon', iconSym);
    setBtnLabel('btnToggleLocalCursor', 'btnToggleLocalCursorLabel', label);
    btn.title = title;
    btn.disabled = serverCursorForced;
    btn.setAttribute('aria-label', label);
    btn.setAttribute('aria-pressed', useClient ? 'true' : 'false');
    btn.className = `desktop-cursor-only btn-ico-label${useClient ? ' primary' : ''}`;
  }
  const fsBtn = document.getElementById('fsBtnToggleLocalCursor') as HTMLButtonElement | null;
  if (fsBtn) {
    setIconUse('fsBtnToggleLocalCursorIcon', iconSym);
    fsBtn.title = title;
    fsBtn.disabled = serverCursorForced;
    fsBtn.setAttribute('aria-label', label);
    fsBtn.setAttribute('aria-pressed', useClient ? 'true' : 'false');
    fsBtn.className = `desktop-cursor-only fs-icon-btn${useClient ? ' primary' : ''}${activeCtrl ? '' : ' hidden'}`;
  }
}

function toggleControlLocalCursor() {
  if (serverCursorForced) {
    showToast('虚拟屏幕已强制使用服务端画面内嵌光标，避免双光标冲突', 'info');
    return;
  }
  showLocalCursorInControl = !showLocalCursorInControl;
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(CTRL_SHOW_LOCAL_CURSOR_STORAGE_KEY, showLocalCursorInControl ? '1' : '0');
    }
  } catch (_) {}
  syncLocalCursorToggleUi();
  sendViewerCursorModePref();
  syncRemoteCursorLocalHide();
  showToast(
    showLocalCursorInControl
      ? '已切换为「显示客户端鼠标」'
      : '已切换为「显示服务端鼠标」',
    'info',
  );
}

function isRemoteControlActive() {
  return !!(remoteControlGranted && remoteControlActive && ws && ws.readyState === WebSocket.OPEN);
}

function syncControlHotkeyBadges(canToggleCtrl, hkLabel) {
  const show = !!(canToggleCtrl && hkLabel);
  const title = show
    ? `键鼠模式切换快捷键：${hkLabel}（可在管理后台「操控手势 → 快捷键管理」中修改）`
    : '可在管理后台「操控手势 → 快捷键管理」中修改';
  const badge = document.getElementById('controlHotkeyBadge');
  if (badge) {
    badge.classList.toggle('hidden', !show);
    if (show) {
      badge.textContent = `${hkLabel} 切换键鼠`;
      badge.title = title;
    }
  }
  const fsBadge = document.getElementById('fsControlHotkeyBadge');
  if (fsBadge) {
    fsBadge.classList.toggle('hidden', !show);
    if (show) {
      fsBadge.textContent = hkLabel;
      fsBadge.title = title;
    }
  }
}

function syncHostDrawNoticeUi(activeCtrl) {
  const notice = document.getElementById('hostDrawNotice');
  if (!notice) return;
  const pausedByHostDraw = !!(activeCtrl && typeof annotHostDrawActive !== 'undefined' && annotHostDrawActive);
  notice.classList.toggle('hidden', !pausedByHostDraw);
}

function syncControlModeBadge(badge, activeCtrl) {
  if (!badge) return;
  if (activeCtrl) {
    const pausedByHostDraw = typeof annotHostDrawActive !== 'undefined' && annotHostDrawActive;
    badge.className = pausedByHostDraw ? 'badge warn' : 'badge ok';
    badge.textContent = pausedByHostDraw
      ? '主机本机涂鸦中，键鼠输入已暂挂'
      : '键鼠模式中（缩放已锁定）';
    badge.title = pausedByHostDraw
      ? '主机正在本机涂鸦，远程键鼠输入已临时暂挂；主机退出涂鸦后自动恢复'
      : '单指点击/拖动操作主机，长按右键，双指滑动翻页；退出键鼠模式后可缩放画面';
    return;
  }
  if (typeof isAnnotateModeActive === 'function' && isAnnotateModeActive()) {
    badge.className = 'badge info';
    badge.textContent = '涂鸦模式中（双指缩放 · 双击撤销 · 右键清自己）';
    badge.title = '单指/左键绘制涂鸦，双指捏合缩放与移动，双击快速撤销上一笔，右键清空自己涂鸦';
    return;
  }
  if (remoteControlGranted) {
    badge.className = 'badge warn';
    badge.textContent = '观看模式（可放大/拖拽 · 可切回键鼠）';
    badge.title = '支持滚轮或双指缩放与拖拽；点击「进入键鼠模式」可恢复操作主机';
    return;
  }
  const isSingleWin = String(currentTargetScreen || '').startsWith('window:');
  badge.className = 'badge info';
  badge.textContent = isSingleWin
    ? '观看模式 · 单窗口共享（支持缩放/拖拽）'
    : (canSelfToggleControl
      ? '观看模式 · 可随时进入键鼠模式'
      : '观看模式 · 滚轮/双指缩放 · 拖拽');
  badge.title = '当前为观看模式；支持滚轮或双指缩放与拖拽';
}

function syncControlStageAndZoomVisibility(stage, activeCtrl) {
  if (activeCtrl) {
    pointerInsideVideoContent = true;
    if (viewScale > 1.001) resetViewZoom();
    if (stage && stage.classList.contains('fill')) {
      stage.classList.remove('fill');
      syncFitButtonUi();
    }
  }
  for (const zid of ['viewerZoomGroup', 'fsZoomGroup', 'btnToggleFit', 'fsBtnToggleFit']) {
    const zg = document.getElementById(zid);
    if (zg) zg.classList.toggle('hidden', activeCtrl);
  }
}

function applyGrantedControlToggleButtons(activeCtrl, hkTitleSuffix) {
  const btnPause = document.getElementById('btnToggleControlPause');
  if (btnPause) {
    const showExit = canSelfToggleControl || activeCtrl;
    const label = showExit ? '退出键鼠' : '键鼠模式';
    btnPause.className = `btn-ico-label ${showExit ? 'warn' : 'ok'}`;
    setIconUse('btnToggleControlIcon', showExit ? 'vi-eye' : 'vi-pointer');
    setBtnLabel('btnToggleControlPause', 'btnToggleControlLabel', label);
    btnPause.setAttribute('aria-label', showExit ? '退出键鼠模式' : '进入键鼠模式');
    btnPause.title = canSelfToggleControl
      ? `退出键鼠模式并切回观看模式（解锁页面缩放与拖拽）${hkTitleSuffix}`
      : (activeCtrl
        ? `退出键鼠模式以切回观看模式（解锁双指/滚轮缩放）${hkTitleSuffix}`
        : `进入键鼠模式（自动退出涂鸦并还原 100% 缩放）${hkTitleSuffix}`);
  }
  const fsBtnCtrl = document.getElementById('fsBtnToggleControl');
  if (fsBtnCtrl) {
    fsBtnCtrl.className = `fs-icon-btn ${activeCtrl ? 'warn' : 'ok'}`;
    setIconUse('fsBtnToggleControlIcon', activeCtrl ? 'vi-eye' : 'vi-pointer');
    fsBtnCtrl.title = `${activeCtrl ? '退出键鼠模式（切回观看模式）' : '进入键鼠模式'}${hkTitleSuffix}`;
    fsBtnCtrl.setAttribute('aria-label', activeCtrl ? '退出键鼠模式' : '进入键鼠模式');
  }
}

function applyGrantedControlUi(stage, badge, activeCtrl, hkTitleSuffix) {
  applyGrantedControlToggleButtons(activeCtrl, hkTitleSuffix);
  for (const id of ['fsBtnMobileKeyboard', 'fsBtnClipboardSync', 'controlQuickKeys']) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('hidden', !activeCtrl);
  }
  const hideSas = !(activeCtrl && hostCanSendSas);
  for (const id of ['btnSendSas', 'fsBtnSendSas', 'mobileBtnSendSas']) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('hidden', hideSas);
  }
  if (!activeCtrl && mobileKeyboardOpen) closeMobileKeyboard();
  if (!activeCtrl) closeClipboardDock();
  syncControlModeBadge(badge, activeCtrl);
  if (stage) stage.style.cursor = activeCtrl ? 'default' : '';
}

function applyRevokedControlUi(stage, badge, hkTitleSuffix) {
  const btnPause = document.getElementById('btnToggleControlPause');
  if (btnPause) {
    if (canSelfToggleControl) {
      btnPause.className = 'btn-ico-label ok';
      setIconUse('btnToggleControlIcon', 'vi-pointer');
      setBtnLabel('btnToggleControlPause', 'btnToggleControlLabel', '键鼠模式');
      btnPause.setAttribute('aria-label', '进入键鼠模式');
      btnPause.title = `开启固定键鼠权限并进入键鼠模式${hkTitleSuffix}`;
    } else {
      btnPause.className = 'btn-ico-label hidden';
    }
  }
  const fsBtnCtrl = document.getElementById('fsBtnToggleControl');
  if (fsBtnCtrl) {
    if (canSelfToggleControl) {
      fsBtnCtrl.className = 'fs-icon-btn ok';
      setIconUse('fsBtnToggleControlIcon', 'vi-pointer');
      fsBtnCtrl.title = `开启固定键鼠权限并进入键鼠模式${hkTitleSuffix}`;
      fsBtnCtrl.setAttribute('aria-label', '进入键鼠模式');
    } else {
      fsBtnCtrl.className = 'fs-icon-btn hidden';
    }
  }
  for (const id of ['fsBtnMobileKeyboard', 'fsBtnClipboardSync', 'controlQuickKeys', 'btnSendSas', 'fsBtnSendSas', 'mobileBtnSendSas']) {
    const el = document.getElementById(id);
    if (el) el.classList.add('hidden');
  }
  if (mobileKeyboardOpen) closeMobileKeyboard();
  closeClipboardDock();
  syncControlModeBadge(badge, false);
  if (stage) stage.style.cursor = '';
}

function updateControlUi() {
  const badge = document.getElementById('controlModeBadge');
  const stage = document.getElementById('viewerStage');
  const activeCtrl = isRemoteControlActive();
  const canToggleCtrl = !!(remoteControlGranted || canSelfToggleControl);
  const hkLabel = formatControlHotkey(controlToggleHotkey);
  const hkTitleSuffix = hkLabel ? `（快捷键 ${hkLabel}）` : '';
  document.body.classList.toggle('remote-control-active', activeCtrl);
  syncControlHotkeyBadges(canToggleCtrl, hkLabel);
  syncHostDrawNoticeUi(activeCtrl);
  syncFsHudCustomPosition();
  syncControlStageAndZoomVisibility(stage, activeCtrl);
  if (remoteControlGranted) {
    applyGrantedControlUi(stage, badge, activeCtrl, hkTitleSuffix);
  } else {
    applyRevokedControlUi(stage, badge, hkTitleSuffix);
  }
  updateFullscreenButton();
  syncLocalCursorToggleUi();
  syncRemoteCursorLocalHide();
}

let clientCursorEnabled = false;

function syncRemoteCursorLocalHide() {
  const stage = document.getElementById('viewerStage');
  if (!stage) return;
  // When client-side cursor mode is active, the host video already hides the server cursor,
  // so keep the client device's own native cursor visible.
  const hideLocal = isRemoteControlActive()
    && !showLocalCursorInControl
    && !serverCursorForced
    && !clientCursorEnabled
    && !p2pHostLocked
    && pointerInsideVideoContent;
  stage.classList.toggle('client-cursor-hide-local', hideLocal);
}

function setClientCursorMode(enabled: boolean, forced = false) {
  clientCursorEnabled = !!enabled;
  if (!!forced !== serverCursorForced) {
    serverCursorForced = !!forced;
    syncLocalCursorToggleUi();
  }
  syncRemoteCursorLocalHide();
}

function resetRemoteCursorState() {
  clientCursorEnabled = false;
  if (serverCursorForced) {
    serverCursorForced = false;
    syncLocalCursorToggleUi();
  }
  syncRemoteCursorLocalHide();
}

const MOBILE_KBD_POS_STORAGE_KEY = 'idis_mobile_kbd_pos_v1';
let mobileKbdMode = 'bottom'; // 'bottom' | 'top' | 'custom'
let mobileKbdCustomRatio = 0.5;
let mobileKbdDragState = null;
let lastMobileKbdInteractAt = 0;

function markMobileKeyboardInteraction() {
  lastMobileKbdInteractAt = Date.now();
}

function loadMobileKeyboardPosition() {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(MOBILE_KBD_POS_STORAGE_KEY) : null;
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed && (parsed.mode === 'top' || parsed.mode === 'bottom' || parsed.mode === 'custom')) {
      mobileKbdMode = parsed.mode;
    }
    if (parsed && typeof parsed.ratio === 'number' && Number.isFinite(parsed.ratio)) {
      mobileKbdCustomRatio = Math.max(0, Math.min(1, parsed.ratio));
    }
  } catch (_) {}
}

function saveMobileKeyboardPosition() {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(
        MOBILE_KBD_POS_STORAGE_KEY,
        JSON.stringify({ mode: mobileKbdMode, ratio: Number(mobileKbdCustomRatio.toFixed(4)) })
      );
    }
  } catch (_) {}
}

function getMobileKeyboardViewportMetrics() {
  const winH = (typeof window !== 'undefined' && window.innerHeight) ? window.innerHeight : 800;
  if (typeof window !== 'undefined' && window.visualViewport) {
    const vv = window.visualViewport;
    const top = Math.max(0, Number(vv.offsetTop) || 0);
    const height = Math.max(120, Number(vv.height) || winH);
    const bottomOffset = Math.max(0, winH - height - top);
    return { top, height, bottomOffset };
  }
  return { top: 0, height: winH, bottomOffset: 0 };
}

function updateMobileKeyboardPosButton() {
  const btn = document.getElementById('btnMobileKbdPos');
  if (!btn) return;
  const inUpperHalf = mobileKbdMode === 'top' || (mobileKbdMode === 'custom' && mobileKbdCustomRatio < 0.5);
  setIconUse('btnMobileKbdPosIcon', inUpperHalf ? 'vi-arrow-down' : 'vi-arrow-up');
  setBtnLabel('btnMobileKbdPos', 'btnMobileKbdPosLabel', inUpperHalf ? '移至底部' : '移至顶部');
}

function syncFsHudDockAvoidance() {
  const hud = document.getElementById('fsHud');
  const pull = document.getElementById('fsHudPull');
  if (!hud) return;
  const dockAtTop = mobileKeyboardOpen
    && !fsHudCustomPos
    && (mobileKbdMode === 'top' || (mobileKbdMode === 'custom' && mobileKbdCustomRatio < 0.45));
  hud.classList.toggle('hud-bottom', dockAtTop);
  if (pull) pull.classList.toggle('hud-bottom', dockAtTop);
  document.body.classList.toggle(
    'mobile-kbd-top',
    mobileKeyboardOpen && (mobileKbdMode === 'top' || (mobileKbdMode === 'custom' && mobileKbdCustomRatio < 0.2)),
  );
}

function positionMobileKeyboardDock() {
  const dock = document.getElementById('mobileKbdDock');
  if (!dock || dock.classList.contains('hidden')) {
    syncFsHudDockAvoidance();
    return;
  }
  const vp = getMobileKeyboardViewportMetrics();
  dock.classList.toggle('dock-top', mobileKbdMode === 'top');
  dock.classList.toggle('dock-floating', mobileKbdMode === 'custom');
  if (mobileKbdMode === 'top') {
    dock.style.top = `${Math.round(vp.top)}px`;
    dock.style.bottom = 'auto';
  } else if (mobileKbdMode === 'custom') {
    const rect = dock.getBoundingClientRect ? dock.getBoundingClientRect() : { height: 112 };
    const dockH = Math.max(72, Math.min(rect.height || 112, vp.height - 12));
    const minTop = vp.top + 6;
    const maxTop = Math.max(minTop, vp.top + vp.height - dockH - 6);
    const targetTop = minTop + (maxTop - minTop) * mobileKbdCustomRatio;
    dock.style.top = `${Math.round(Math.max(minTop, Math.min(maxTop, targetTop)))}px`;
    dock.style.bottom = 'auto';
  } else {
    dock.style.top = 'auto';
    dock.style.bottom = `${Math.round(vp.bottomOffset)}px`;
  }
  updateMobileKeyboardPosButton();
  syncFsHudDockAvoidance();
}

function setMobileKeyboardMode(mode: string, customRatio?: number) {
  if (mode === 'top' || mode === 'bottom' || mode === 'custom') {
    mobileKbdMode = mode;
  }
  if (typeof customRatio === 'number' && Number.isFinite(customRatio)) {
    mobileKbdCustomRatio = Math.max(0, Math.min(1, customRatio));
  }
  saveMobileKeyboardPosition();
  positionMobileKeyboardDock();
}

function toggleMobileKeyboardPosition() {
  markMobileKeyboardInteraction();
  const inUpperHalf = mobileKbdMode === 'top' || (mobileKbdMode === 'custom' && mobileKbdCustomRatio < 0.5);
  setMobileKeyboardMode(inUpperHalf ? 'bottom' : 'top');
  keepMobileKbdFocus();
}

function setMobileKeyboardCustomTop(desiredTopPx, snapEdges = false) {
  const dock = document.getElementById('mobileKbdDock');
  if (!dock) return;
  const vp = getMobileKeyboardViewportMetrics();
  const rect = dock.getBoundingClientRect ? dock.getBoundingClientRect() : { height: 112 };
  const dockH = Math.max(72, Math.min(rect.height || 112, vp.height - 12));
  const minTop = vp.top + 6;
  const maxTop = Math.max(minTop, vp.top + vp.height - dockH - 6);
  const clamped = Math.max(minTop, Math.min(maxTop, desiredTopPx));
  if (snapEdges && maxTop > minTop + 48) {
    if (clamped <= minTop + 20) {
      setMobileKeyboardMode('top');
      return;
    }
    if (clamped >= maxTop - 20) {
      setMobileKeyboardMode('bottom');
      return;
    }
  }
  const ratio = maxTop > minTop ? (clamped - minTop) / (maxTop - minTop) : 0.5;
  setMobileKeyboardMode('custom', ratio);
}

function stopMobileKbdEvent(e, prevent = true) {
  if (!e) return;
  if (prevent && e.preventDefault) e.preventDefault();
  if (e.stopPropagation) e.stopPropagation();
}

function isMobileKbdDragPointerMatch(e) {
  return !!(
    mobileKbdDragState
    && (mobileKbdDragState.pointerId === undefined || e.pointerId === mobileKbdDragState.pointerId)
  );
}

function startMobileKbdDockDrag(dock, clientY, pointerId) {
  markMobileKeyboardInteraction();
  const rect = dock.getBoundingClientRect ? dock.getBoundingClientRect() : { top: 0, height: 112 };
  const inp = document.getElementById('mobileKbdInput');
  mobileKbdDragState = {
    pointerId,
    offsetY: clientY - (Number(rect.top) || 0),
    lastTop: Number(rect.top) || 0,
    wasInputFocused: !!(inp && document.activeElement === inp),
  };
  dock.classList.add('dragging');
}

function moveMobileKbdDockDrag(clientY) {
  if (!mobileKbdDragState) return;
  markMobileKeyboardInteraction();
  const nextTop = clientY - mobileKbdDragState.offsetY;
  mobileKbdDragState.lastTop = nextTop;
  setMobileKeyboardCustomTop(nextTop, false);
}

function endMobileKbdDockDrag(dock) {
  if (!mobileKbdDragState) return;
  markMobileKeyboardInteraction();
  const finalTop = mobileKbdDragState.lastTop;
  const restoreFocus = mobileKbdDragState.wasInputFocused;
  mobileKbdDragState = null;
  dock.classList.remove('dragging');
  setMobileKeyboardCustomTop(finalTop, true);
  if (restoreFocus) keepMobileKbdFocus();
}

function bindMobileKbdPointerEvents(handle, dock) {
  handle.addEventListener('pointerdown', (e) => {
    if (e.button !== undefined && e.button !== 0 && e.pointerType === 'mouse') return;
    stopMobileKbdEvent(e, true);
    if (handle.setPointerCapture && e.pointerId !== undefined) {
      try { handle.setPointerCapture(e.pointerId); } catch (_) {}
    }
    startMobileKbdDockDrag(dock, e.clientY, e.pointerId);
  });
  window.addEventListener('pointermove', (e) => {
    if (!isMobileKbdDragPointerMatch(e)) return;
    stopMobileKbdEvent(e, true);
    moveMobileKbdDockDrag(e.clientY);
  });
  window.addEventListener('pointerup', (e) => {
    if (!isMobileKbdDragPointerMatch(e)) return;
    stopMobileKbdEvent(e, true);
    endMobileKbdDockDrag(dock);
  });
  window.addEventListener('pointercancel', (e) => {
    if (!mobileKbdDragState) return;
    stopMobileKbdEvent(e, false);
    endMobileKbdDockDrag(dock);
  });
  window.addEventListener('blur', () => {
    if (mobileKbdDragState) endMobileKbdDockDrag(dock);
  });
}

function bindMobileKbdTouchEvents(handle, dock) {
  // Fallback for browsers where touch events fire without pointer capture
  handle.addEventListener('touchstart', (e) => {
    if (mobileKbdDragState || !e.touches || !e.touches.length) return;
    stopMobileKbdEvent(e, true);
    startMobileKbdDockDrag(dock, e.touches[0].clientY, 'touch');
  }, { passive: false });
  handle.addEventListener('touchmove', (e) => {
    if (!mobileKbdDragState || mobileKbdDragState.pointerId !== 'touch' || !e.touches || !e.touches.length) return;
    stopMobileKbdEvent(e, true);
    moveMobileKbdDockDrag(e.touches[0].clientY);
  }, { passive: false });
  handle.addEventListener('touchend', (e) => {
    if (mobileKbdDragState && mobileKbdDragState.pointerId === 'touch') {
      stopMobileKbdEvent(e, true);
      endMobileKbdDockDrag(dock);
    }
  }, { passive: false });
  handle.addEventListener('touchcancel', (e) => {
    if (mobileKbdDragState && mobileKbdDragState.pointerId === 'touch') {
      stopMobileKbdEvent(e, false);
      endMobileKbdDockDrag(dock);
    }
  });
}

function bindMobileKeyboardDrag() {
  const handle = document.getElementById('mobileKbdDragHandle');
  const dock = document.getElementById('mobileKbdDock');
  if (!handle || !dock || !handle.addEventListener) return;
  bindMobileKbdPointerEvents(handle, dock);
  bindMobileKbdTouchEvents(handle, dock);
}

loadMobileKeyboardPosition();
bindMobileKeyboardDrag();

function syncMobileKeyboardButtons() {
  for (const id of ['btnMobileKeyboard', 'fsBtnMobileKeyboard']) {
    const b = document.getElementById(id);
    if (!b) continue;
    b.setAttribute('aria-pressed', mobileKeyboardOpen ? 'true' : 'false');
    b.classList.toggle('primary', mobileKeyboardOpen);
  }
}

function openMobileKeyboard() {
  if (!isRemoteControlActive()) return;
  const dock = document.getElementById('mobileKbdDock');
  const inp = document.getElementById('mobileKbdInput');
  if (!dock || !inp) return;
  markMobileKeyboardInteraction();
  mobileKeyboardOpen = true;
  dock.classList.remove('hidden');
  syncMobileKeyboardButtons();
  positionMobileKeyboardDock();
  try {
    inp.focus({ preventScroll: true });
  } catch (_) {
    try { inp.focus(); } catch (_) {}
  }
  wakeFsHud(true);
}

function closeMobileKeyboard() {
  markMobileKeyboardInteraction();
  mobileKeyboardOpen = false;
  mobileKbdDragState = null;
  syncMobileKeyboardButtons();
  const dock = document.getElementById('mobileKbdDock');
  const inp = document.getElementById('mobileKbdInput');
  if (inp && document.activeElement === inp) {
    try { inp.blur(); } catch (_) {}
  }
  if (dock) {
    dock.classList.remove('dragging');
    dock.classList.add('hidden');
  }
  document.body.classList.remove('mobile-kbd-top');
  syncFsHudDockAvoidance();
}

function toggleMobileKeyboard() {
  if (mobileKeyboardOpen) {
    closeMobileKeyboard();
  } else {
    openMobileKeyboard();
  }
}

if (typeof window !== 'undefined' && window.visualViewport) {
  window.visualViewport.addEventListener('resize', positionMobileKeyboardDock);
  window.visualViewport.addEventListener('scroll', positionMobileKeyboardDock);
}
if (typeof window !== 'undefined' && window.addEventListener) {
  window.addEventListener('resize', positionMobileKeyboardDock);
}

function toggleRemoteControlActive() {
  if (canSelfToggleControl) {
    const nextEnabled = !remoteControlGranted;
    if (nextEnabled && typeof annotActive !== 'undefined' && annotActive) {
      closeAnnotateMode();
    }
    if (remoteControlGranted && ctrlPointerDown) {
      ctrlPointerDown = false;
      sendWsJson({ type: 'input', kind: 'up', x: ctrlLastPtX, y: ctrlLastPtY });
    }
    sendWsJson({ type: 'set_control', enabled: nextEnabled });
    return;
  }
  if (!remoteControlGranted) return;
  remoteControlActive = !remoteControlActive;
  if (remoteControlActive) {
    if (typeof annotActive !== 'undefined' && annotActive) {
      closeAnnotateMode();
    }
    resetViewZoom();
  } else if (ctrlPointerDown) {
    ctrlPointerDown = false;
    sendWsJson({ type: 'input', kind: 'up', x: ctrlLastPtX, y: ctrlLastPtY });
  }
  updateControlUi();
}

function keepMobileKbdFocus() {
  if (!mobileKeyboardOpen) return;
  const el = document.getElementById('mobileKbdInput');
  if (el && document.activeElement !== el) {
    try { el.focus({ preventScroll: true }); } catch (_) {}
  }
}

function sendQuickKeySpecial(keyCode) {
  if (!isRemoteControlActive()) return;
  sendWsJson({ type: 'input', kind: 'key_special', key_code: keyCode });
  keepMobileKbdFocus();
}

function sendQuickKeyText(text) {
  if (!isRemoteControlActive() || !text) return;
  sendWsJson({ type: 'input', kind: 'key_text', text: String(text).slice(0, 64) });
  keepMobileKbdFocus();
}

function sendHostSas() {
  if (!isRemoteControlActive() || !hostCanSendSas) return;
  sendWsJson({ type: 'send_sas' });
  showToast('已向主机发送 Ctrl+Alt+Del (SAS)', 'info');
}

function sendRemoteTextInput(inputId = 'remoteTextInput', keepFocus = false) {
  if (!isRemoteControlActive()) return;
  const el = document.getElementById(inputId) as HTMLInputElement | null;
  if (!el) return;
  const txt = el.value;
  if (!txt) {
    if (keepFocus) {
      sendQuickKeySpecial(0x24);
      try { el.focus({ preventScroll: true }); } catch (_) {}
    }
    return;
  }
  const chars = Array.from(txt);
  const maxTotal = 1024;
  const capped = chars.length > maxTotal ? chars.slice(0, maxTotal) : chars;
  for (let i = 0; i < capped.length; i += 64) {
    sendWsJson({ type: 'input', kind: 'key_text', text: capped.slice(i, i + 64).join('') });
  }
  if (chars.length > maxTotal) {
    showToast(`单次最多发送 ${maxTotal} 个字符，已截断超出部分`, 'warn');
  }
  el.value = '';
  if (keepFocus) {
    try { el.focus({ preventScroll: true }); } catch (_) {}
  }
}

let lastMobileSubmitAt = 0;

function submitRemoteTextInputDedup(inputId, keepFocus) {
  const now = Date.now();
  if (now - lastMobileSubmitAt < 80) return;
  lastMobileSubmitAt = now;
  sendRemoteTextInput(inputId, keepFocus);
}

function onRemoteTextKeydown(e, inputId) {
  if (matchesControlToggleHotkey(e)) return;
  if (!isRemoteControlActive()) return;
  const el = document.getElementById(inputId) as HTMLInputElement | null;
  if (e.isComposing || e.keyCode === 229) return;
  if (e.key === 'Enter') {
    e.preventDefault();
    if (el && el.value) {
      submitRemoteTextInputDedup(inputId, inputId === 'mobileKbdInput');
    } else {
      lastMobileSubmitAt = Date.now();
      sendQuickKeySpecial(0x24);
    }
    return;
  }
  if (e.key === 'Backspace' && el && !el.value) {
    e.preventDefault();
    lastEmptyBackspaceAt = Date.now();
    sendQuickKeySpecial(0x33);
    return;
  }
  if (e.key === 'Tab') {
    e.preventDefault();
    sendQuickKeySpecial(0x30);
    return;
  }
  if (e.key === 'Escape') {
    e.preventDefault();
    sendQuickKeySpecial(0x35);
  }
}

function onRemoteTextBeforeInput(e, inputId) {
  if (!isRemoteControlActive()) return;
  const el = document.getElementById(inputId) as HTMLInputElement | null;
  if (e.inputType === 'deleteContentBackward' && el && !el.value) {
    const now = Date.now();
    if (now - lastEmptyBackspaceAt > 40) {
      lastEmptyBackspaceAt = now;
      sendQuickKeySpecial(0x33);
    }
  } else if (e.inputType === 'insertLineBreak' || e.inputType === 'insertParagraph') {
    e.preventDefault();
    submitRemoteTextInputDedup(inputId, inputId === 'mobileKbdInput');
  }
}

function showTapRipple(clientX, clientY, isRightClick = false) {
  const stage = document.getElementById('viewerStage');
  const ripple = document.getElementById('tapRipple');
  if (!stage || !ripple) return;
  const sRect = stage.getBoundingClientRect();
  ripple.style.left = `${(clientX - sRect.left).toFixed(1)}px`;
  ripple.style.top = `${(clientY - sRect.top).toFixed(1)}px`;
  ripple.classList.toggle('right', !!isRightClick);
  ripple.classList.remove('show');
  void ripple.offsetWidth;
  ripple.classList.add('show');
}

function clientToNormalizedVideo(clientX, clientY, clampOutside) {
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (!stage || !video) return null;
  const vRect = video.getBoundingClientRect();
  if (!vRect || vRect.width <= 1 || vRect.height <= 1) return null;
  const vw = video.videoWidth || 0;
  const vh = video.videoHeight || 0;
  let rw = vRect.width;
  let rh = vRect.height;
  if (vw > 0 && vh > 0) {
    const videoRatio = vw / vh;
    const boxRatio = vRect.width / vRect.height;
    if (videoRatio < boxRatio) {
      rw = vRect.height * videoRatio;
      rh = vRect.height;
    } else {
      rw = vRect.width;
      rh = vRect.width / videoRatio;
    }
  }
  if (rw <= 1 || rh <= 1) return null;
  const left = vRect.left + (vRect.width - rw) / 2;
  const top = vRect.top + (vRect.height - rh) / 2;
  const nx = (clientX - left) / rw;
  const ny = (clientY - top) / rh;
  if (!clampOutside && (nx < 0 || nx > 1 || ny < 0 || ny > 1)) return null;
  return {
    x: Math.max(0, Math.min(1, nx)),
    y: Math.max(0, Math.min(1, ny)),
  };
}

const BROWSER_SPECIAL_KEY_MAP: Record<string, number> = {
  Backspace: 0x33,
  Enter: 0x24,
  Tab: 0x30,
  Escape: 0x35,
  Delete: 0x75,
  ArrowUp: 0x7E,
  ArrowDown: 0x7D,
  ArrowLeft: 0x7B,
  ArrowRight: 0x7C,
  Home: 0x73,
  End: 0x77,
  PageUp: 0x74,
  PageDown: 0x79,
  F1: 0x7A,
  F2: 0x78,
  F3: 0x63,
  F4: 0x76,
  F5: 0x60,
  F6: 0x61,
  F7: 0x62,
  F8: 0x64,
  F9: 0x65,
  F10: 0x6D,
  F11: 0x67,
  F12: 0x6F,
};

function mapBrowserSpecialKeyCode(key: string) {
  return BROWSER_SPECIAL_KEY_MAP[key] ?? null;
}

