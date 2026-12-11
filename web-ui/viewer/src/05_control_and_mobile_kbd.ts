// ==================== READ-ONLY VIEWER PAN & ZOOM ====================
const VIEW_MIN_SCALE = 1;
const VIEW_MAX_SCALE = 5;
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
let fsHudCustomPos = null; // { rx: 0..1, ry: 0..1 } normalized viewport coordinates
let fsHudDragState = null;
const CTRL_TOGGLE_HOTKEY_STORAGE_KEY = 'idis_ctrl_toggle_hotkey_v1';
const CTRL_SHOW_LOCAL_CURSOR_STORAGE_KEY = 'idis_ctrl_show_local_cursor_v1';
const DEFAULT_CTRL_TOGGLE_HOTKEY = { ctrl: true, shift: true, alt: false, meta: false, code: 'KeyM', key: 'M' };
let controlToggleHotkey = { ...DEFAULT_CTRL_TOGGLE_HOTKEY };
let controlHotkeyRecording = false;
let showLocalCursorInControl = false;
let pointerInsideVideoContent = true;
let ctrlLastPtX = 0.5;
let ctrlLastPtY = 0.5;

function loadControlLocalCursorPref() {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(CTRL_SHOW_LOCAL_CURSOR_STORAGE_KEY) : null;
    showLocalCursorInControl = raw === '1';
  } catch (_) {
    showLocalCursorInControl = false;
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
  const label = showLocalCursorInControl ? '鼠标：客户端' : '鼠标：服务端';
  const title = showLocalCursorInControl
    ? '当前显示客户端（本机浏览器）鼠标；点击切换为「显示服务端鼠标」'
    : '当前显示服务端（被控主机）鼠标；点击切换为「显示客户端鼠标」';
  const btn = document.getElementById('btnToggleLocalCursor');
  if (btn) {
    btn.textContent = label;
    btn.title = title;
    btn.setAttribute('aria-pressed', showLocalCursorInControl ? 'true' : 'false');
    btn.className = `desktop-cursor-only${showLocalCursorInControl ? ' primary' : ''}`;
  }
  const fsBtn = document.getElementById('fsBtnToggleLocalCursor');
  if (fsBtn) {
    fsBtn.textContent = showLocalCursorInControl ? '🖱' : '🖥';
    fsBtn.title = title;
    fsBtn.setAttribute('aria-label', label);
    fsBtn.setAttribute('aria-pressed', showLocalCursorInControl ? 'true' : 'false');
    fsBtn.className = `desktop-cursor-only fs-icon-btn${showLocalCursorInControl ? ' primary' : ''}${activeCtrl ? '' : ' hidden'}`;
  }
}

function toggleControlLocalCursor() {
  showLocalCursorInControl = !showLocalCursorInControl;
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(CTRL_SHOW_LOCAL_CURSOR_STORAGE_KEY, showLocalCursorInControl ? '1' : '0');
    }
  } catch (_) {}
  syncLocalCursorToggleUi();
  sendViewerCursorModePref();
  renderRemoteCursor();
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

function updateControlUi() {
  const badge = document.getElementById('controlModeBadge');
  const btnPause = document.getElementById('btnToggleControlPause');
  const quick = document.getElementById('controlQuickKeys');
  const btnSas = document.getElementById('btnSendSas');
  const fsBtnSas = document.getElementById('fsBtnSendSas');
  const mobileBtnSas = document.getElementById('mobileBtnSendSas');
  const fsBtnCtrl = document.getElementById('fsBtnToggleControl');
  const btnHotkeyCfg = document.getElementById('btnControlHotkeyCfg');
  const fsBtnHotkeyCfg = document.getElementById('fsBtnControlHotkeyCfg');
  const fsBtnKbd = document.getElementById('fsBtnMobileKeyboard');
  const fsBtnClip = document.getElementById('fsBtnClipboardSync');
  const stage = document.getElementById('viewerStage');
  const activeCtrl = isRemoteControlActive();
  const canToggleCtrl = !!(remoteControlGranted || canSelfToggleControl);
  const hkLabel = formatControlHotkey(controlToggleHotkey);
  const hkTitleSuffix = hkLabel ? `（快捷键 ${hkLabel}）` : '';
  document.body.classList.toggle('remote-control-active', activeCtrl);
  if (btnHotkeyCfg) {
    btnHotkeyCfg.classList.toggle('hidden', !canToggleCtrl);
    btnHotkeyCfg.textContent = '切控快捷键';
    btnHotkeyCfg.title = hkLabel
      ? `当前主控/观看切换快捷键：${hkLabel}（点击修改）`
      : '点击配置主控/观看快速切换快捷键';
  }
  if (fsBtnHotkeyCfg) {
    fsBtnHotkeyCfg.classList.toggle('hidden', !canToggleCtrl);
    fsBtnHotkeyCfg.textContent = '⌘';
    fsBtnHotkeyCfg.title = hkLabel
      ? `当前主控/观看切换快捷键：${hkLabel}（点击修改）`
      : '点击配置主控/观看快速切换快捷键';
    fsBtnHotkeyCfg.setAttribute('aria-label', '切控快捷键');
  }
  if (!canToggleCtrl) closeControlHotkeyPopover();
  syncFsHudCustomPosition();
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
  if (remoteControlGranted) {
    if (btnPause) {
      btnPause.classList.remove('hidden');
      if (canSelfToggleControl) {
        btnPause.className = 'warn';
        btnPause.textContent = '👁 切回缩放浏览';
        btnPause.title = `关闭远程控屏并解锁页面缩放与拖拽${hkTitleSuffix}`;
      } else {
        btnPause.className = activeCtrl ? 'warn' : 'ok';
        btnPause.textContent = activeCtrl ? '👁 切回缩放浏览' : '🖱 切至远程控屏';
        btnPause.title = activeCtrl
          ? `暂停远程控屏以使用双指/滚轮缩放${hkTitleSuffix}`
          : `进入远程控屏（将自动还原 100% 缩放）${hkTitleSuffix}`;
      }
    }
    if (fsBtnCtrl) {
      fsBtnCtrl.classList.remove('hidden');
      fsBtnCtrl.className = `fs-icon-btn ${activeCtrl ? 'warn' : 'ok'}`;
      fsBtnCtrl.textContent = activeCtrl ? '👁' : '🖱';
      fsBtnCtrl.title = `${activeCtrl ? '切回缩放浏览模式' : '切至远程控屏模式'}${hkTitleSuffix}`;
      fsBtnCtrl.setAttribute('aria-label', activeCtrl ? '切回缩放浏览模式' : '切至远程控屏模式');
    }
    if (fsBtnKbd) fsBtnKbd.classList.toggle('hidden', !activeCtrl);
    if (fsBtnClip) fsBtnClip.classList.toggle('hidden', !activeCtrl);
    if (quick) quick.classList.toggle('hidden', !activeCtrl);
    if (btnSas) btnSas.classList.toggle('hidden', !(activeCtrl && hostCanSendSas));
    if (fsBtnSas) fsBtnSas.classList.toggle('hidden', !(activeCtrl && hostCanSendSas));
    if (mobileBtnSas) mobileBtnSas.classList.toggle('hidden', !(activeCtrl && hostCanSendSas));
    if (!activeCtrl && mobileKeyboardOpen) closeMobileKeyboard();
    if (!activeCtrl) closeClipboardDock();
    if (badge) {
      badge.className = activeCtrl ? 'badge ok' : 'badge warn';
      badge.textContent = activeCtrl
        ? '远程控屏中（缩放已锁定）'
        : '缩放浏览中（可放大/拖拽）';
      badge.title = activeCtrl
        ? '单指点击/拖动操作主机，长按右键，双指滑动翻页；点击「切回缩放浏览」可放大画面'
        : '支持滚轮或双指缩放与拖拽；点击「切至远程控屏」可恢复操作主机';
    }
    if (stage) stage.style.cursor = activeCtrl ? 'default' : '';
  } else {
    if (btnPause) {
      if (canSelfToggleControl) {
        btnPause.classList.remove('hidden');
        btnPause.className = 'ok';
        btnPause.textContent = '🖱 切至远程控屏';
        btnPause.title = `开启固定主控权限并进入远程控屏${hkTitleSuffix}`;
      } else {
        btnPause.classList.add('hidden');
        btnPause.className = 'hidden';
      }
    }
    if (fsBtnCtrl) {
      if (canSelfToggleControl) {
        fsBtnCtrl.classList.remove('hidden');
        fsBtnCtrl.className = 'fs-icon-btn ok';
        fsBtnCtrl.textContent = '🖱';
        fsBtnCtrl.title = `开启固定主控权限并进入远程控屏${hkTitleSuffix}`;
        fsBtnCtrl.setAttribute('aria-label', '切至远程控屏模式');
      } else {
        fsBtnCtrl.classList.add('hidden');
        fsBtnCtrl.className = 'hidden';
      }
    }
    if (fsBtnKbd) fsBtnKbd.classList.add('hidden');
    if (fsBtnClip) fsBtnClip.classList.add('hidden');
    if (quick) quick.classList.add('hidden');
    if (btnSas) btnSas.classList.add('hidden');
    if (fsBtnSas) fsBtnSas.classList.add('hidden');
    if (mobileBtnSas) mobileBtnSas.classList.add('hidden');
    if (mobileKeyboardOpen) closeMobileKeyboard();
    closeClipboardDock();
    if (badge) {
      const isSingleWin = String(currentTargetScreen || '').startsWith('window:');
      badge.className = 'badge info';
      badge.textContent = isSingleWin
        ? '单窗口共享 · 仅观看（支持缩放/拖拽）'
        : (canSelfToggleControl
          ? '缩放浏览中 · 可随时开启控屏'
          : '仅观看 · 支持缩放/拖拽');
    }
    if (stage) stage.style.cursor = '';
  }
  updateFullscreenButton();
  syncLocalCursorToggleUi();
  syncRemoteCursorLocalHide();
}

const FALLBACK_CURSOR_SVG_URI =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">' +
    '<path d="M2 2 L2 19 L6.8 14.5 L10.2 21.5 L12.8 20.2 L9.4 13.3 L15.8 13.3 Z" fill="#ffffff" stroke="#0b0f14" stroke-width="1.6" stroke-linejoin="round"/></svg>'
  );

let clientCursorEnabled = false;
let remoteCursorVisible = false;
let remoteCursorX = 0;
let remoteCursorY = 0;
let remoteCursorVw = 0;
let remoteCursorVh = 0;
let remoteCursorPngUrl: string | null = null;
let remoteCursorPngRefW = 0;
let remoteCursorPngRefH = 0;
let remoteCursorPngNatW = 0;
let remoteCursorPngNatH = 0;

function syncRemoteCursorLocalHide() {
  const stage = document.getElementById('viewerStage');
  if (!stage) return;
  const hideLocal = isRemoteControlActive() && !showLocalCursorInControl && !p2pHostLocked && pointerInsideVideoContent;
  stage.classList.toggle('client-cursor-hide-local', hideLocal);
}

function renderRemoteCursor() {
  const overlay = document.getElementById('remoteCursorOverlay') as HTMLImageElement | null;
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (!overlay || !stage || !video) return;
  if (
    !clientCursorEnabled
    || !remoteCursorVisible
    || remoteCursorVw <= 0
    || remoteCursorVh <= 0
    || p2pHostLocked
    || (isRemoteControlActive() && showLocalCursorInControl)
  ) {
    overlay.classList.add('hidden');
    syncRemoteCursorLocalHide();
    return;
  }
  const sRect = stage.getBoundingClientRect();
  const vRect = video.getBoundingClientRect();
  if (!vRect || vRect.width <= 1 || vRect.height <= 1) {
    overlay.classList.add('hidden');
    syncRemoteCursorLocalHide();
    return;
  }
  const vw = video.videoWidth || remoteCursorVw;
  const vh = video.videoHeight || remoteCursorVh;
  let rw = vRect.width;
  let rh = vRect.height;
  if (vw > 0 && vh > 0) {
    const videoRatio = vw / vh;
    const boxRatio = vRect.width / vRect.height;
    const isCover = stage.classList.contains('fill');
    if (isCover ? (videoRatio > boxRatio) : (videoRatio < boxRatio)) {
      rw = vRect.height * videoRatio;
      rh = vRect.height;
    } else {
      rw = vRect.width;
      rh = vRect.width / videoRatio;
    }
  }
  if (rw <= 1 || rh <= 1) {
    overlay.classList.add('hidden');
    syncRemoteCursorLocalHide();
    return;
  }
  const left = (vRect.left - sRect.left) + (vRect.width - rw) / 2;
  const top = (vRect.top - sRect.top) + (vRect.height - rh) / 2;
  const px = left + (remoteCursorX / remoteCursorVw) * rw;
  const py = top + (remoteCursorY / remoteCursorVh) * rh;
  let drawW = 22;
  let drawH = 22;
  if (remoteCursorPngUrl && remoteCursorPngNatW > 0 && remoteCursorPngNatH > 0 && remoteCursorPngRefW > 0 && remoteCursorPngRefH > 0) {
    drawW = Math.max(10, Math.min(128, (remoteCursorPngNatW / remoteCursorPngRefW) * rw));
    drawH = Math.max(10, Math.min(128, (remoteCursorPngNatH / remoteCursorPngRefH) * rh));
  }
  if (!overlay.getAttribute('src')) {
    overlay.src = remoteCursorPngUrl || FALLBACK_CURSOR_SVG_URI;
  }
  overlay.style.width = `${drawW.toFixed(1)}px`;
  overlay.style.height = `${drawH.toFixed(1)}px`;
  overlay.style.transform = `translate3d(${px.toFixed(1)}px, ${py.toFixed(1)}px, 0)`;
  overlay.classList.remove('hidden');
  syncRemoteCursorLocalHide();
}

function revokeRemoteCursorPng() {
  if (remoteCursorPngUrl) {
    try { URL.revokeObjectURL(remoteCursorPngUrl); } catch (_) {}
    remoteCursorPngUrl = null;
  }
  remoteCursorPngRefW = 0;
  remoteCursorPngRefH = 0;
  remoteCursorPngNatW = 0;
  remoteCursorPngNatH = 0;
}

function setClientCursorMode(enabled: boolean) {
  clientCursorEnabled = !!enabled;
  if (!clientCursorEnabled) {
    remoteCursorVisible = false;
    revokeRemoteCursorPng();
    const overlay = document.getElementById('remoteCursorOverlay') as HTMLImageElement | null;
    if (overlay) {
      overlay.classList.add('hidden');
      overlay.removeAttribute('src');
    }
  }
  renderRemoteCursor();
}

function resetRemoteCursorState() {
  clientCursorEnabled = false;
  remoteCursorVisible = false;
  remoteCursorX = 0;
  remoteCursorY = 0;
  remoteCursorVw = 0;
  remoteCursorVh = 0;
  revokeRemoteCursorPng();
  const overlay = document.getElementById('remoteCursorOverlay') as HTMLImageElement | null;
  if (overlay) {
    overlay.classList.add('hidden');
    overlay.removeAttribute('src');
  }
  syncRemoteCursorLocalHide();
}

function handleRemoteCursorPosPacket(payload: Uint8Array) {
  if (!payload || payload.length < 9) return;
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  remoteCursorVisible = payload[0] !== 0;
  remoteCursorX = view.getUint16(1, false);
  remoteCursorY = view.getUint16(3, false);
  remoteCursorVw = view.getUint16(5, false);
  remoteCursorVh = view.getUint16(7, false);
  clientCursorEnabled = true;
  const overlay = document.getElementById('remoteCursorOverlay') as HTMLImageElement | null;
  if (overlay && !remoteCursorPngUrl && overlay.getAttribute('src') !== FALLBACK_CURSOR_SVG_URI) {
    overlay.src = FALLBACK_CURSOR_SVG_URI;
  }
  renderRemoteCursor();
}

function handleRemoteCursorPngPacket(payload: Uint8Array) {
  if (!payload || payload.length <= 4) return;
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const refW = view.getUint16(0, false);
  const refH = view.getUint16(2, false);
  const pngBytes = payload.subarray(4);
  if (refW <= 0 || refH <= 0 || pngBytes.length === 0) return;
  clientCursorEnabled = true;
  revokeRemoteCursorPng();
  remoteCursorPngRefW = refW;
  remoteCursorPngRefH = refH;
  const overlay = document.getElementById('remoteCursorOverlay') as HTMLImageElement | null;
  if (!overlay || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function' || typeof Blob === 'undefined') {
    return;
  }
  const url = URL.createObjectURL(new Blob([new Uint8Array(pngBytes)], { type: 'image/png' }));
  remoteCursorPngUrl = url;
  overlay.onload = () => {
    if (remoteCursorPngUrl !== url) return;
    remoteCursorPngNatW = overlay.naturalWidth || 0;
    remoteCursorPngNatH = overlay.naturalHeight || 0;
    renderRemoteCursor();
  };
  overlay.src = url;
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
  btn.textContent = inUpperHalf ? '⬇ 移至底部' : '⬆ 移至顶部';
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

function bindMobileKeyboardDrag() {
  const handle = document.getElementById('mobileKbdDragHandle');
  const dock = document.getElementById('mobileKbdDock');
  if (!handle || !dock || !handle.addEventListener) return;

  const startDrag = (clientY, pointerId) => {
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
  };
  const moveDrag = (clientY) => {
    if (!mobileKbdDragState) return;
    markMobileKeyboardInteraction();
    const nextTop = clientY - mobileKbdDragState.offsetY;
    mobileKbdDragState.lastTop = nextTop;
    setMobileKeyboardCustomTop(nextTop, false);
  };
  const endDrag = () => {
    if (!mobileKbdDragState) return;
    markMobileKeyboardInteraction();
    const finalTop = mobileKbdDragState.lastTop;
    const restoreFocus = mobileKbdDragState.wasInputFocused;
    mobileKbdDragState = null;
    dock.classList.remove('dragging');
    setMobileKeyboardCustomTop(finalTop, true);
    if (restoreFocus) keepMobileKbdFocus();
  };

  handle.addEventListener('pointerdown', (e) => {
    if (e.button !== undefined && e.button !== 0 && e.pointerType === 'mouse') return;
    if (e.preventDefault) e.preventDefault();
    if (e.stopPropagation) e.stopPropagation();
    if (handle.setPointerCapture && e.pointerId !== undefined) {
      try { handle.setPointerCapture(e.pointerId); } catch (_) {}
    }
    startDrag(e.clientY, e.pointerId);
  });
  window.addEventListener('pointermove', (e) => {
    if (!mobileKbdDragState || (mobileKbdDragState.pointerId !== undefined && e.pointerId !== mobileKbdDragState.pointerId)) return;
    if (e.preventDefault) e.preventDefault();
    if (e.stopPropagation) e.stopPropagation();
    moveDrag(e.clientY);
  });
  window.addEventListener('pointerup', (e) => {
    if (!mobileKbdDragState || (mobileKbdDragState.pointerId !== undefined && e.pointerId !== mobileKbdDragState.pointerId)) return;
    if (e.preventDefault) e.preventDefault();
    if (e.stopPropagation) e.stopPropagation();
    endDrag();
  });
  window.addEventListener('pointercancel', (e) => {
    if (!mobileKbdDragState) return;
    if (e && e.stopPropagation) e.stopPropagation();
    endDrag();
  });
  window.addEventListener('blur', () => {
    if (mobileKbdDragState) endDrag();
  });

  // Fallback for browsers where touch events fire without pointer capture
  handle.addEventListener('touchstart', (e) => {
    if (mobileKbdDragState || !e.touches || !e.touches.length) return;
    if (e.preventDefault) e.preventDefault();
    if (e.stopPropagation) e.stopPropagation();
    startDrag(e.touches[0].clientY, 'touch');
  }, { passive: false });
  handle.addEventListener('touchmove', (e) => {
    if (!mobileKbdDragState || mobileKbdDragState.pointerId !== 'touch' || !e.touches || !e.touches.length) return;
    if (e.preventDefault) e.preventDefault();
    if (e.stopPropagation) e.stopPropagation();
    moveDrag(e.touches[0].clientY);
  }, { passive: false });
  handle.addEventListener('touchend', (e) => {
    if (mobileKbdDragState && mobileKbdDragState.pointerId === 'touch') {
      if (e && e.preventDefault) e.preventDefault();
      if (e && e.stopPropagation) e.stopPropagation();
      endDrag();
    }
  }, { passive: false });
  handle.addEventListener('touchcancel', (e) => {
    if (mobileKbdDragState && mobileKbdDragState.pointerId === 'touch') {
      if (e && e.stopPropagation) e.stopPropagation();
      endDrag();
    }
  });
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
    if (remoteControlGranted && ctrlPointerDown) {
      ctrlPointerDown = false;
      sendWsJson({ type: 'input', kind: 'up', x: ctrlLastPtX, y: ctrlLastPtY });
    }
    sendWsJson({ type: 'set_control', enabled: !remoteControlGranted });
    return;
  }
  if (!remoteControlGranted) return;
  remoteControlActive = !remoteControlActive;
  if (remoteControlActive) {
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
    const isCover = stage.classList.contains('fill');
    if (isCover ? (videoRatio > boxRatio) : (videoRatio < boxRatio)) {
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

function mapBrowserSpecialKeyCode(key) {
  switch (key) {
    case 'Backspace': return 0x33;
    case 'Enter': return 0x24;
    case 'Tab': return 0x30;
    case 'Escape': return 0x35;
    case 'Delete': return 0x75;
    case 'ArrowUp': return 0x7E;
    case 'ArrowDown': return 0x7D;
    case 'ArrowLeft': return 0x7B;
    case 'ArrowRight': return 0x7C;
    case 'Home': return 0x73;
    case 'End': return 0x77;
    case 'PageUp': return 0x74;
    case 'PageDown': return 0x79;
    default: return null;
  }
}

