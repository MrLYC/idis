// Bidirectional multi-viewer screen annotation canvas & floating toolbar.
// - Each viewer automatically receives a unique signature color from the host (`my_color`).
// - When `native_overlay === true` (macOS), strokes are drawn on the host's native display overlay
//   (captured in the H.264 stream so iPad & all viewers see them), while the local canvas provides
//   0ms optimistic preview of the active in-flight stroke and smoothly hands off after pointerup.
// - When `native_overlay === false` (Linux/Windows/window-share fallback), the local canvas renders
//   all multi-viewer strokes from `annotation_state` directly.

interface ViewerAnnotStroke {
  id: number;
  author_id: number;
  author_label: string;
  color: string;
  width: number;
  laser: boolean;
  points: [number, number][];
  updated_ms: number;
  finished: boolean;
}

interface LocalActiveStroke {
  color: string;
  width: number;
  laser: boolean;
  points: [number, number][];
}

interface LocalHandoffStroke extends LocalActiveStroke {
  finishedAt: number;
  serverAckAt: number;
  videoFramesAfterAck: number;
  fadeStartAt: number;
}

type VideoWithFrameCallback = HTMLVideoElement & {
  requestVideoFrameCallback?: (cb: () => void) => number;
  cancelVideoFrameCallback?: (handle: number) => void;
};

const ANNOT_MAX_HANDOFF_STROKES = 16;
const ANNOT_HANDOFF_VIDEO_FRAMES = 2;
const ANNOT_HANDOFF_ACK_FALLBACK_MS = 360;
const ANNOT_HANDOFF_SAFETY_TIMEOUT_MS = 900;
const ANNOT_HANDOFF_FADE_MS = 90;

const ANNOT_DEFAULT_PALETTE = [
  '#C85C5C',
  '#5286B8',
  '#5CA684',
  '#C79E54',
  '#9170B8',
  '#C26E8E',
  '#54A8AB',
  '#C77B54',
  '#94AC59',
  '#6E7BB8',
];
const ANNOT_DEFAULT_PALETTE_NAMES = [
  '茜红',
  '霁蓝',
  '竹青',
  '缃黄',
  '丁香',
  '海棠',
  '天青',
  '赭石',
  '苔绿',
  '花青',
];

let annotEnabled = true;
let annotRequireApproval = false;
let annotCanAnnotate = true;
let annotRequested = false;
let annotCanClearAll = false;
let annotHostDrawActive = false;
let annotNativeOverlay = false;
let annotActive = false;
let annotLaser = false;
let annotMyColor = '#5286B8';
let annotAssignedColor = '#5286B8';
let annotColorUserPicked = false;
let annotWidth = 4.0;
let annotPalette: string[] = [...ANNOT_DEFAULT_PALETTE];
let annotPaletteNames: string[] = [...ANNOT_DEFAULT_PALETTE_NAMES];
let annotServerStrokes: ViewerAnnotStroke[] = [];
let annotMyAuthorId: number | null = null;

function getAnnotColorName(hex: string): string {
  const idx = annotPalette.findIndex((c) => c.toUpperCase() === hex.toUpperCase());
  return idx >= 0 && annotPaletteNames[idx] ? annotPaletteNames[idx] : hex;
}

// Local optimistic in-flight stroke (for 0ms tactile feedback) + bounded post-finish handoff queue
let annotDrawing = false;
let annotActivePointerId: number | null = null;
let annotActiveStroke: LocalActiveStroke | null = null;
let annotHandoffStrokes: LocalHandoffStroke[] = [];
let annotVideoFrameCbId: number | null = null;
let annotVideoFrameCbVideo: VideoWithFrameCallback | null = null;
let annotPendingMovePts: [number, number][] = [];
let annotMoveRaf = 0;
let annotRenderRaf = 0;
let annotHandlersBound = false;
let annotPendingDown: {
  pointerId: number;
  pointerType: string;
  clientX: number;
  clientY: number;
  normPt: [number, number];
  downAt: number;
} | null = null;
let annotStrokeStartedAt = 0;
let annotLastTap: { time: number; clientX: number; clientY: number } | null = null;
const annotActiveTouchIds = new Set<number>();
let annotPinching = false;

function isAnnotateModeActive() {
  return !!(annotActive && annotEnabled && annotCanAnnotate && ws && ws.readyState === WebSocket.OPEN);
}

function getVideoScreenBox(): { left: number; top: number; width: number; height: number } | null {
  const stage = document.getElementById('viewerStage');
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (!stage || !video) return null;
  const sRect = stage.getBoundingClientRect();
  const vRect = video.getBoundingClientRect();
  const vw = video.videoWidth || 0;
  const vh = video.videoHeight || 0;
  if (vRect.width < 2 || vRect.height < 2) return null;
  let contentW = vRect.width;
  let contentH = vRect.height;
  let offsetX = vRect.left - sRect.left;
  let offsetY = vRect.top - sRect.top;
  if (vw > 0 && vh > 0) {
    const videoRatio = vw / vh;
    const boxRatio = vRect.width / vRect.height;
    if (videoRatio < boxRatio) {
      contentW = vRect.height * videoRatio;
      offsetX += (vRect.width - contentW) * 0.5;
    } else {
      contentH = vRect.width / videoRatio;
      offsetY += (vRect.height - contentH) * 0.5;
    }
  }
  return { left: offsetX, top: offsetY, width: contentW, height: contentH };
}

function syncAnnotCanvasLayout() {
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  if (!canvas) return;
  const box = getVideoScreenBox();
  if (!box || box.width < 4 || box.height < 4) return;
  canvas.style.left = `${box.left.toFixed(1)}px`;
  canvas.style.top = `${box.top.toFixed(1)}px`;
  canvas.style.width = `${box.width.toFixed(1)}px`;
  canvas.style.height = `${box.height.toFixed(1)}px`;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const maxDim = 4096;
  const rawW = Math.max(1, Math.round(box.width * dpr));
  const rawH = Math.max(1, Math.round(box.height * dpr));
  const downScale = Math.min(1, maxDim / Math.max(rawW, rawH));
  const targetW = Math.max(1, Math.round(rawW * downScale));
  const targetH = Math.max(1, Math.round(rawH * downScale));
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  scheduleAnnotRender();
}

function syncAnnotTriggerButtons(active: boolean) {
  const btn = document.getElementById('btnAnnotate');
  const labelEl = document.getElementById('annotBtnLabel');
  const fsBtn = document.getElementById('fsBtnAnnotate');
  const needsApproval = annotRequireApproval && !annotCanAnnotate;
  const pendingApproval = needsApproval && annotRequested;
  const labelText = pendingApproval
    ? '等待审批…'
    : (needsApproval ? '申请涂鸦' : (active ? '退出涂鸦' : '涂鸦'));
  const titleText = pendingApproval
    ? '已发送涂鸦申请，等待主机管理员批准'
    : (needsApproval
      ? '主机已开启涂鸦审批，点击向管理员申请涂鸦权限'
      : (active ? '点击退出涂鸦模式（切回观看模式）' : '进入涂鸦模式（支持双指缩放、双击撤销、右键清自己）'));
  if (btn) {
    btn.classList.toggle('hidden', !annotEnabled);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.classList.toggle('primary', active);
    btn.classList.toggle('warn', pendingApproval);
    btn.title = titleText;
  }
  if (labelEl) {
    labelEl.textContent = labelText;
  }
  if (fsBtn) {
    fsBtn.classList.toggle('hidden', !annotEnabled);
    fsBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    fsBtn.classList.toggle('primary', active);
    fsBtn.classList.toggle('warn', pendingApproval);
    fsBtn.title = titleText;
    fsBtn.setAttribute('aria-label', labelText);
  }
}

function syncAnnotLaserButtonUi() {
  const laserBtn = document.getElementById('btnAnnotLaser');
  if (!laserBtn) return;
  const label = annotLaser ? '激光笔' : '画笔';
  laserBtn.setAttribute('aria-pressed', annotLaser ? 'true' : 'false');
  laserBtn.classList.toggle('primary', annotLaser);
  laserBtn.setAttribute('aria-label', label);
  setIconUse('btnAnnotLaserIcon', annotLaser ? 'vi-sparkles' : 'vi-pen');
  setBtnLabel('btnAnnotLaser', 'btnAnnotLaserLabel', label);
}

function updateAnnotUi() {
  const active = isAnnotateModeActive();
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  const bar = document.getElementById('annotBar');
  const clearAllBtn = document.getElementById('btnAnnotClearAll');
  const dot = document.getElementById('annotMyColorDot');
  const fsDot = document.getElementById('fsAnnotMyColorDot');
  const pullDot = document.getElementById('fsPullAnnotDot');
  const pull = document.getElementById('fsHudPull');

  document.body.classList.toggle('annotate-active', active);
  if (typeof syncAnnotBarHost === 'function') syncAnnotBarHost();
  if (canvas) {
    canvas.classList.toggle('drawing', active);
  }
  if (bar) {
    bar.classList.toggle('hidden', !active);
  }
  syncAnnotTriggerButtons(active);
  if (clearAllBtn) {
    clearAllBtn.classList.toggle('hidden', !annotCanClearAll);
  }
  for (const d of [dot, fsDot, pullDot]) {
    if (d) (d as HTMLElement).style.background = annotMyColor;
  }
  if (pull && pull.style && typeof pull.style.setProperty === 'function') {
    pull.style.setProperty('--annot-color', annotMyColor);
  }
  syncAnnotLaserButtonUi();
  renderAnnotSwatches();
  if (isFloatingHudMode()) {
    syncFsHudCustomPosition();
  }
}

function renderAnnotSwatches() {
  const wrap = document.getElementById('annotSwatches');
  if (!wrap) return;
  const colors = annotPalette.slice(0, 10);
  const sig = `${colors.join(',')}|${annotMyColor}|${annotAssignedColor}`;
  if (wrap.getAttribute('data-sig') === sig) return;
  wrap.setAttribute('data-sig', sig);
  wrap.textContent = '';
  for (let i = 0; i < colors.length; i++) {
    const hex = colors[i];
    const cnName = annotPaletteNames[i] || '';
    const colorLabel = cnName || hex;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `annot-swatch${hex.toUpperCase() === annotMyColor.toUpperCase() ? ' selected' : ''}`;
    b.title = hex.toUpperCase() === annotAssignedColor.toUpperCase() ? `${colorLabel}（默认）` : colorLabel;
    b.setAttribute('aria-label', colorLabel);
    const core = document.createElement('span');
    core.className = 'annot-swatch-core';
    core.style.background = hex;
    b.appendChild(core);
    b.onclick = (e) => {
      e.stopPropagation();
      setAnnotateColor(hex);
    };
    wrap.appendChild(b);
  }
}

function resolveAnnotRequestedFlag(meta: Record<string, any>, canAnnotate: boolean): boolean {
  if (typeof meta.annotation_requested === 'boolean') return meta.annotation_requested;
  if (typeof meta.annotate_requested === 'boolean') return meta.annotate_requested;
  if (typeof meta.requested === 'boolean') return meta.requested;
  return canAnnotate ? false : annotRequested;
}

function enterAnnotateModeOnApproval() {
  annotRequested = false;
  if (isRemoteControlActive()) {
    toggleRemoteControlActive();
    remoteControlActive = false;
  }
  annotActive = true;
  bindAnnotCanvasEvents();
  syncAnnotCanvasLayout();
  updateControlUi();
  showToast('管理员已批准，已进入涂鸦模式', 'ok');
}

function syncAnnotStatePermissions(meta: Record<string, any>) {
  const prevCanAnnotate = annotCanAnnotate;
  const wasRequested = annotRequested;
  annotEnabled = meta.enabled !== false;
  annotRequireApproval = !!meta.require_approval;
  annotCanAnnotate = typeof meta.can_annotate === 'boolean' ? meta.can_annotate : !annotRequireApproval;
  annotRequested = resolveAnnotRequestedFlag(meta, annotCanAnnotate);
  annotCanClearAll = typeof meta.can_clear_all === 'boolean' ? meta.can_clear_all : false;
  if (!annotEnabled && annotActive) {
    closeAnnotateMode();
    showToast('主机已关闭观众涂鸦标注', 'info');
  } else if (annotRequireApproval && !annotCanAnnotate && annotActive) {
    closeAnnotateMode();
    showToast('涂鸦权限已被收回，已切回观看模式', 'warn');
  } else if (annotEnabled && annotRequireApproval && !prevCanAnnotate && annotCanAnnotate && wasRequested) {
    enterAnnotateModeOnApproval();
  }
}

function stopAnnotVideoFrameWatch() {
  if (annotVideoFrameCbId !== null && annotVideoFrameCbVideo) {
    try {
      annotVideoFrameCbVideo.cancelVideoFrameCallback?.(annotVideoFrameCbId);
    } catch {}
  }
  annotVideoFrameCbId = null;
  annotVideoFrameCbVideo = null;
}

function hasPendingVideoFrameHandoff(): boolean {
  return annotNativeOverlay && annotHandoffStrokes.some(
    (s) => s.serverAckAt > 0 && s.fadeStartAt === 0 && s.videoFramesAfterAck < ANNOT_HANDOFF_VIDEO_FRAMES,
  );
}

function onAnnotVideoFramePresented() {
  annotVideoFrameCbId = null;
  annotVideoFrameCbVideo = null;
  for (const stroke of annotHandoffStrokes) {
    if (stroke.serverAckAt > 0 && stroke.fadeStartAt === 0) {
      stroke.videoFramesAfterAck += 1;
    }
  }
  if (hasPendingVideoFrameHandoff()) {
    ensureAnnotVideoFrameWatch();
  }
  scheduleAnnotRender();
}

function ensureAnnotVideoFrameWatch() {
  if (annotVideoFrameCbId !== null || !hasPendingVideoFrameHandoff()) return;
  const video = document.getElementById('screenVideo') as VideoWithFrameCallback | null;
  if (!video || typeof video.requestVideoFrameCallback !== 'function') return;
  annotVideoFrameCbVideo = video;
  annotVideoFrameCbId = video.requestVideoFrameCallback(onAnnotVideoFramePresented);
}

function isAnnotPointNear(a: [number, number], b: [number, number], eps = 0.02): boolean {
  return Math.abs(a[0] - b[0]) <= eps && Math.abs(a[1] - b[1]) <= eps;
}

function doesServerStrokeMatchHandoff(st: ViewerAnnotStroke, local: LocalHandoffStroke): boolean {
  if (!st.finished) return false;
  if (annotMyAuthorId !== null && st.author_id !== annotMyAuthorId) return false;
  if (st.color.toUpperCase() !== local.color.toUpperCase() || !!st.laser !== !!local.laser) return false;
  if (!st.points || st.points.length === 0 || local.points.length === 0) return false;
  if (!isAnnotPointNear(st.points[0], local.points[0])) return false;
  if (local.points.length < 512) {
    return isAnnotPointNear(st.points[st.points.length - 1], local.points[local.points.length - 1]);
  }
  return true;
}

function isHandoffAckedByServer(
  stroke: LocalHandoffStroke,
  now: number,
  hasMyUnfinished: boolean,
): boolean {
  if (annotServerStrokes.some((st) => doesServerStrokeMatchHandoff(st, stroke))) {
    return true;
  }
  if (hasMyUnfinished) return false;
  return stroke.finishedAt <= now;
}

function reconcileAnnotHandoffOnServerState(now: number) {
  if (annotHandoffStrokes.length === 0) return;
  const hasMyUnfinished = annotMyAuthorId !== null
    && annotServerStrokes.some((st) => st.author_id === annotMyAuthorId && !st.finished);
  if (!annotNativeOverlay) {
    annotHandoffStrokes = annotHandoffStrokes.filter(
      (stroke) => !isHandoffAckedByServer(stroke, now, hasMyUnfinished),
    );
    if (annotHandoffStrokes.length === 0) {
      stopAnnotVideoFrameWatch();
    }
    return;
  }
  for (const stroke of annotHandoffStrokes) {
    if (stroke.serverAckAt === 0 && isHandoffAckedByServer(stroke, now, hasMyUnfinished)) {
      stroke.serverAckAt = now;
    }
  }
  ensureAnnotVideoFrameWatch();
}

function handleAnnotationState(meta: Record<string, any>) {
  const prevHostDraw = annotHostDrawActive;
  annotNativeOverlay = !!meta.native_overlay;
  annotHostDrawActive = !!(meta.host_draw_active ?? meta.host_drawing);
  if (typeof meta.my_author_id === 'number' && Number.isFinite(meta.my_author_id)) {
    annotMyAuthorId = meta.my_author_id;
  }
  if (typeof meta.control_toggle_hotkey === 'string') {
    applyServerControlToggleHotkey(meta.control_toggle_hotkey);
  }
  syncAnnotStatePermissions(meta);
  if (typeof meta.my_color === 'string' && /^#[0-9a-fA-F]{6}$/.test(meta.my_color)) {
    annotAssignedColor = meta.my_color.toUpperCase();
    if (!annotColorUserPicked) {
      annotMyColor = annotAssignedColor;
    }
  }
  if (Array.isArray(meta.palette) && meta.palette.length > 0) {
    annotPalette = meta.palette.filter((c: unknown) => typeof c === 'string') as string[];
  }
  if (Array.isArray(meta.palette_names) && meta.palette_names.length > 0) {
    annotPaletteNames = meta.palette_names.filter((c: unknown) => typeof c === 'string') as string[];
  }
  annotServerStrokes = Array.isArray(meta.strokes) ? meta.strokes : [];
  reconcileAnnotHandoffOnServerState(Date.now());
  bindAnnotCanvasEvents();
  syncAnnotCanvasLayout();
  updateAnnotUi();
  if (prevHostDraw !== annotHostDrawActive) {
    updateControlUi();
  }
  scheduleAnnotRender();
}

function resetAnnotSessionState() {
  annotActive = false;
  annotDrawing = false;
  annotActivePointerId = null;
  annotPendingDown = null;
  annotActiveStroke = null;
  annotHandoffStrokes = [];
  annotMyAuthorId = null;
  stopAnnotVideoFrameWatch();
  annotPendingMovePts = [];
  annotLastTap = null;
  annotActiveTouchIds.clear();
  annotPinching = false;
  annotRequested = false;
  annotHostDrawActive = false;
  updateAnnotUi();
  scheduleAnnotRender();
}

function toggleAnnotateMode() {
  if (!annotEnabled) {
    showToast('主机当前未开放观众涂鸦标注', 'warn');
    return;
  }
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    showToast('画面尚未连接，连接后即可涂鸦', 'warn');
    return;
  }
  if (annotRequireApproval && !annotCanAnnotate) {
    if (annotRequested) {
      showToast('已向管理员发送涂鸦申请，等待批准…', 'info');
      return;
    }
    annotRequested = true;
    sendAnnotWs({ type: 'annotate_request' });
    updateAnnotUi();
    showToast('已向管理员发送涂鸦申请，等待批准…', 'info');
    return;
  }
  if (!annotActive) {
    // Strictly mutually exclusive with 键鼠模式: exit/pause remote control first.
    if (isRemoteControlActive()) {
      toggleRemoteControlActive();
      remoteControlActive = false;
    }
    annotActive = true;
    bindAnnotCanvasEvents();
    syncAnnotCanvasLayout();
    showToast(`已进入涂鸦模式（专属色：${getAnnotColorName(annotMyColor)} · 双击撤销 · 右键清自己）`, 'ok');
  } else {
    closeAnnotateMode();
    return;
  }
  updateAnnotUi();
  updateControlUi();
  if (isFloatingHudMode()) wakeFsHud(true);
  scheduleAnnotRender();
}

function closeAnnotateMode() {
  if (annotDrawing) {
    finishLocalAnnotStroke();
  }
  annotActive = false;
  annotDrawing = false;
  annotActivePointerId = null;
  annotPendingDown = null;
  annotLastTap = null;
  annotActiveTouchIds.clear();
  annotPinching = false;
  updateAnnotUi();
  updateControlUi();
  if (isFloatingHudMode()) wakeFsHud(true);
  scheduleAnnotRender();
}

function toggleAnnotateLaser() {
  annotLaser = !annotLaser;
  updateAnnotUi();
  showToast(annotLaser ? '已切至激光笔（画完自动淡出）' : '已切至持久画笔', 'info');
}

function setAnnotateColor(hex: string) {
  if (!/^#[0-9a-fA-F]{6}$/.test(hex)) return;
  annotMyColor = hex.toUpperCase();
  annotColorUserPicked = true;
  updateAnnotUi();
}

function sendAnnotWs(payload: Record<string, unknown>) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    ws.send(JSON.stringify(payload));
  } catch {}
}

function undoMyAnnotation(showHint = false) {
  annotActiveStroke = null;
  if (annotHandoffStrokes.length > 0) {
    annotHandoffStrokes.pop();
    if (annotHandoffStrokes.length === 0) {
      stopAnnotVideoFrameWatch();
    }
  }
  sendAnnotWs({ type: 'annotate_undo' });
  if (showHint) showToast('已撤销上一笔涂鸦', 'info');
  scheduleAnnotRender();
}

function clearAnnotations(scope: 'self' | 'mine' | 'all' = 'self') {
  const isAll = scope === 'all';
  if (isAll && !annotCanClearAll) {
    showToast('仅主控或管理员可清空全部涂鸦', 'warn');
    return;
  }
  annotActiveStroke = null;
  annotHandoffStrokes = [];
  stopAnnotVideoFrameWatch();
  sendAnnotWs({ type: 'annotate_clear', scope: isAll ? 'all' : 'self' });
  showToast(isAll ? '已清空当前屏幕全部涂鸦' : '已清空我的涂鸦', 'ok');
  scheduleAnnotRender();
}

function flushPendingAnnotMove() {
  annotMoveRaf = 0;
  if (!annotPendingMovePts.length) return;
  const pts = annotPendingMovePts.splice(0, 64);
  sendAnnotWs({ type: 'annotate_move', points: pts });
  if (annotPendingMovePts.length > 0) {
    annotMoveRaf = requestAnimationFrame(flushPendingAnnotMove);
  }
}

function canvasClientToNorm(clientX: number, clientY: number): [number, number] | null {
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  if (!canvas) return null;
  const r = canvas.getBoundingClientRect();
  if (r.width < 2 || r.height < 2) return null;
  const nx = Math.max(0, Math.min(1, (clientX - r.left) / r.width));
  const ny = Math.max(0, Math.min(1, (clientY - r.top) / r.height));
  return [Number(nx.toFixed(4)), Number(ny.toFixed(4))];
}

function finishLocalAnnotStroke() {
  if (!annotDrawing) return;
  annotDrawing = false;
  annotActivePointerId = null;
  while (annotPendingMovePts.length > 0) {
    const pts = annotPendingMovePts.splice(0, 64);
    sendAnnotWs({ type: 'annotate_move', points: pts });
  }
  sendAnnotWs({ type: 'annotate_end' });
  if (annotActiveStroke) {
    annotHandoffStrokes.push({
      color: annotActiveStroke.color,
      width: annotActiveStroke.width,
      laser: annotActiveStroke.laser,
      points: annotActiveStroke.points,
      finishedAt: Date.now(),
      serverAckAt: 0,
      videoFramesAfterAck: 0,
      fadeStartAt: 0,
    });
    while (annotHandoffStrokes.length > ANNOT_MAX_HANDOFF_STROKES) {
      annotHandoffStrokes.shift();
    }
    annotActiveStroke = null;
  }
  scheduleAnnotRender();
}

function collapseFsHudForAnnotStroke() {
  if (!isFloatingHudMode()) return;
  const hud = document.getElementById('fsHud');
  if (hud && !hud.classList.contains('idle') && typeof collapseFsHud === 'function') {
    collapseFsHud();
  }
}

function startLocalAnnotStroke(
  canvas: HTMLCanvasElement,
  down: { pointerId: number; normPt: [number, number] },
  firstMovePt: [number, number],
) {
  collapseFsHudForAnnotStroke();
  annotDrawing = true;
  annotActivePointerId = down.pointerId;
  annotStrokeStartedAt = Date.now();
  annotPendingMovePts = [];
  annotActiveStroke = {
    color: annotMyColor,
    width: annotWidth,
    laser: annotLaser,
    points: [down.normPt, firstMovePt],
  };
  try { canvas.setPointerCapture(down.pointerId); } catch {}
  sendAnnotWs({
    type: 'annotate_start',
    color: annotMyColor,
    width: annotWidth,
    laser: annotLaser,
    x: down.normPt[0],
    y: down.normPt[1],
  });
  annotPendingMovePts.push(firstMovePt);
  if (!annotMoveRaf) {
    annotMoveRaf = requestAnimationFrame(flushPendingAnnotMove);
  }
  scheduleAnnotRender();
}

function cancelAnnotForPinch(canvas: HTMLCanvasElement) {
  annotPendingDown = null;
  annotLastTap = null;
  if (!annotDrawing) return;
  if (annotActivePointerId !== null) {
    try { canvas.releasePointerCapture(annotActivePointerId); } catch {}
  }
  const strokeAge = Date.now() - annotStrokeStartedAt;
  finishLocalAnnotStroke();
  if (strokeAge < 200) {
    annotActiveStroke = null;
    if (annotHandoffStrokes.length > 0) {
      annotHandoffStrokes.pop();
      if (annotHandoffStrokes.length === 0) {
        stopAnnotVideoFrameWatch();
      }
    }
    sendAnnotWs({ type: 'annotate_undo' });
    scheduleAnnotRender();
  }
}

function handleAnnotTapRelease(e: PointerEvent, pending: { clientX: number; clientY: number; downAt: number }) {
  if (e.type !== 'pointerup') return;
  const now = Date.now();
  const duration = now - pending.downAt;
  const moveDist = Math.hypot(e.clientX - pending.clientX, e.clientY - pending.clientY);
  if (duration >= 280 || moveDist >= 10) {
    annotLastTap = null;
    return;
  }
  if (
    annotLastTap
    && (now - annotLastTap.time) <= 320
    && Math.hypot(e.clientX - annotLastTap.clientX, e.clientY - annotLastTap.clientY) <= 18
  ) {
    annotLastTap = null;
    e.preventDefault();
    e.stopPropagation();
    undoMyAnnotation(true);
    return;
  }
  annotLastTap = { time: now, clientX: e.clientX, clientY: e.clientY };
}

function onAnnotCanvasPointerDown(canvas: HTMLCanvasElement, e: PointerEvent) {
  if (!isAnnotateModeActive()) return;
  if (e.pointerType === 'mouse' && e.button === 2) {
    e.preventDefault();
    e.stopPropagation();
    return;
  }
  if (e.pointerType === 'touch') {
    annotActiveTouchIds.add(e.pointerId);
    if (annotActiveTouchIds.size >= 2) {
      annotPinching = true;
      cancelAnnotForPinch(canvas);
      return;
    }
    if (annotPinching) return;
  }
  if (e.pointerType === 'mouse' && e.button !== 0) return;
  const pt = canvasClientToNorm(e.clientX, e.clientY);
  if (!pt) return;
  e.preventDefault();
  e.stopPropagation();
  annotPendingDown = {
    pointerId: e.pointerId,
    pointerType: e.pointerType,
    clientX: e.clientX,
    clientY: e.clientY,
    normPt: pt,
    downAt: Date.now(),
  };
  collapseFsHudForAnnotStroke();
}

function maybePromotePendingAnnotStroke(canvas: HTMLCanvasElement, e: PointerEvent): boolean {
  if (!annotPendingDown || annotPendingDown.pointerId !== e.pointerId || annotDrawing) return false;
  const threshold = annotPendingDown.pointerType === 'touch' ? 5 : 3;
  const dist = Math.hypot(e.clientX - annotPendingDown.clientX, e.clientY - annotPendingDown.clientY);
  if (dist < threshold) return true;
  const pt = canvasClientToNorm(e.clientX, e.clientY);
  if (!pt) return true;
  e.preventDefault();
  e.stopPropagation();
  const down = annotPendingDown;
  annotPendingDown = null;
  annotLastTap = null;
  startLocalAnnotStroke(canvas, down, pt);
  return true;
}

function onAnnotCanvasPointerMove(canvas: HTMLCanvasElement, e: PointerEvent) {
  if (!isAnnotateModeActive() || annotPinching) return;
  if (maybePromotePendingAnnotStroke(canvas, e)) return;
  if (!annotDrawing) return;
  if (annotActivePointerId !== null && e.pointerId !== annotActivePointerId) return;
  e.preventDefault();
  e.stopPropagation();
  const pt = canvasClientToNorm(e.clientX, e.clientY);
  if (!pt || !annotActiveStroke) return;
  const prev = annotActiveStroke.points[annotActiveStroke.points.length - 1];
  if (prev && Math.abs(prev[0] - pt[0]) < 0.001 && Math.abs(prev[1] - pt[1]) < 0.001) return;
  if (annotActiveStroke.points.length < 512) {
    annotActiveStroke.points.push(pt);
  }
  annotPendingMovePts.push(pt);
  if (!annotMoveRaf) {
    annotMoveRaf = requestAnimationFrame(flushPendingAnnotMove);
  }
  scheduleAnnotRender();
}

function onAnnotCanvasPointerEnd(canvas: HTMLCanvasElement, e: PointerEvent) {
  if (e.pointerType === 'touch') {
    annotActiveTouchIds.delete(e.pointerId);
  }
  if (annotPinching) {
    if (annotActiveTouchIds.size === 0) annotPinching = false;
    annotPendingDown = null;
    return;
  }
  if (annotPendingDown && annotPendingDown.pointerId === e.pointerId && !annotDrawing) {
    const pending = annotPendingDown;
    annotPendingDown = null;
    handleAnnotTapRelease(e, pending);
    return;
  }
  if (!annotDrawing) return;
  if (annotActivePointerId !== null && e.pointerId !== annotActivePointerId) return;
  e.preventDefault();
  e.stopPropagation();
  try { canvas.releasePointerCapture(e.pointerId); } catch {}
  annotLastTap = null;
  finishLocalAnnotStroke();
}

function bindAnnotCanvasEvents() {
  if (annotHandlersBound) return;
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  if (!canvas) return;
  annotHandlersBound = true;

  canvas.addEventListener('pointerdown', (e: PointerEvent) => onAnnotCanvasPointerDown(canvas, e));
  canvas.addEventListener('pointermove', (e: PointerEvent) => onAnnotCanvasPointerMove(canvas, e));
  const onEnd = (e: PointerEvent) => onAnnotCanvasPointerEnd(canvas, e);
  canvas.addEventListener('pointerup', onEnd);
  canvas.addEventListener('pointercancel', onEnd);
  canvas.addEventListener('contextmenu', (e: MouseEvent) => {
    if (!isAnnotateModeActive()) return;
    e.preventDefault();
    e.stopPropagation();
    clearAnnotations('self');
  });
  // Allow 2-finger pinch/pan touch events to bubble cleanly to #viewerStage while keeping
  // multi-touch state synchronized (even if one finger lands outside the canvas).
  canvas.addEventListener('touchstart', (e: TouchEvent) => {
    if (isAnnotateModeActive() && e.touches.length >= 2) {
      annotPinching = true;
      cancelAnnotForPinch(canvas);
    }
  }, { passive: true });
  const syncTouchPinchCleanup = (e: TouchEvent) => {
    if (e.touches.length === 0) {
      annotActiveTouchIds.clear();
      annotPinching = false;
    }
  };
  canvas.addEventListener('touchend', syncTouchPinchCleanup);
  canvas.addEventListener('touchcancel', syncTouchPinchCleanup);

  window.addEventListener('resize', () => syncAnnotCanvasLayout());
}

function drawSmoothStrokeOnCanvas(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  pts: [number, number][],
  color: string,
  widthPx: number,
  alpha: number,
) {
  if (!pts || pts.length === 0 || alpha <= 0.01) return;
  const scaleFactor = Math.max(0.75, Math.min(2.2, h / 1080));
  const strokeW = Math.max(1.5, widthPx) * scaleFactor;

  ctx.save();
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  ctx.beginPath();
  const x0 = pts[0][0] * w;
  const y0 = pts[0][1] * h;
  ctx.moveTo(x0, y0);
  if (pts.length === 1) {
    ctx.lineTo(x0 + 0.5, y0 + 0.5);
  } else {
    let px = x0;
    let py = y0;
    for (let i = 1; i < pts.length; i++) {
      const cx = pts[i][0] * w;
      const cy = pts[i][1] * h;
      ctx.quadraticCurveTo(px, py, (px + cx) * 0.5, (py + cy) * 0.5);
      px = cx;
      py = cy;
    }
    ctx.lineTo(px, py);
  }
  // Contrast halo
  ctx.globalAlpha = 0.42 * alpha;
  ctx.strokeStyle = '#000000';
  ctx.lineWidth = strokeW + 2.5;
  ctx.stroke();

  ctx.globalAlpha = alpha;
  ctx.strokeStyle = color;
  ctx.lineWidth = strokeW;
  ctx.stroke();
  ctx.restore();
}

function scheduleAnnotRender() {
  if (annotRenderRaf) return;
  annotRenderRaf = requestAnimationFrame(renderAnnotCanvas);
}

function renderServerAnnotStrokes(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  now: number,
): boolean {
  let needNextFrame = false;
  for (const st of annotServerStrokes) {
    let alpha = 1;
    if (st.laser && st.finished) {
      const age = Math.max(0, now - st.updated_ms);
      if (age >= 2800) continue;
      if (age > 1500) {
        alpha = Math.max(0, 1 - (age - 1500) / 1300);
      }
      needNextFrame = true;
    }
    drawSmoothStrokeOnCanvas(ctx, w, h, st.points, st.color, st.width, alpha);
  }
  return needNextFrame;
}

function isHandoffStrokeReadyToFade(stroke: LocalHandoffStroke, now: number): boolean {
  if (now - stroke.finishedAt >= ANNOT_HANDOFF_SAFETY_TIMEOUT_MS) {
    return true;
  }
  if (!annotNativeOverlay || stroke.serverAckAt <= 0) {
    return false;
  }
  return stroke.videoFramesAfterAck >= ANNOT_HANDOFF_VIDEO_FRAMES
    || (now - stroke.serverAckAt) >= ANNOT_HANDOFF_ACK_FALLBACK_MS;
}

function computeHandoffStrokeAlpha(stroke: LocalHandoffStroke, now: number): number {
  if (stroke.fadeStartAt === 0 && isHandoffStrokeReadyToFade(stroke, now)) {
    stroke.fadeStartAt = now;
  }
  if (stroke.fadeStartAt === 0) {
    return 1;
  }
  const fadeElapsed = now - stroke.fadeStartAt;
  if (fadeElapsed >= ANNOT_HANDOFF_FADE_MS) {
    return 0;
  }
  return Math.max(0, 1 - fadeElapsed / ANNOT_HANDOFF_FADE_MS);
}

function renderHandoffAnnotStrokes(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  now: number,
): boolean {
  if (annotHandoffStrokes.length === 0) return false;
  const remaining: LocalHandoffStroke[] = [];
  for (const stroke of annotHandoffStrokes) {
    const alpha = computeHandoffStrokeAlpha(stroke, now);
    if (alpha > 0) {
      drawSmoothStrokeOnCanvas(ctx, w, h, stroke.points, stroke.color, stroke.width, alpha);
      remaining.push(stroke);
    }
  }
  annotHandoffStrokes = remaining;
  if (annotHandoffStrokes.length === 0) {
    stopAnnotVideoFrameWatch();
    return false;
  }
  return true;
}

function renderAnnotCanvas() {
  annotRenderRaf = 0;
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  if (!canvas || typeof canvas.getContext !== 'function') return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const now = Date.now();
  let needNextFrame = false;

  // When host does NOT render a native display overlay (Windows/Linux/single-window),
  // render all shared multi-viewer strokes on the local canvas.
  if (!annotNativeOverlay) {
    needNextFrame = renderServerAnnotStrokes(ctx, w, h, now) || needNextFrame;
  }

  // Render recently finished strokes held in the handoff queue until the video stream
  // (on native-overlay hosts) or server stroke state catches up, then cross-fade smoothly.
  needNextFrame = renderHandoffAnnotStrokes(ctx, w, h, now) || needNextFrame;

  // Always render the viewer's own active optimistic stroke for 0ms tactile latency.
  if (annotActiveStroke) {
    drawSmoothStrokeOnCanvas(
      ctx,
      w,
      h,
      annotActiveStroke.points,
      annotActiveStroke.color,
      annotActiveStroke.width,
      1,
    );
  }

  if (needNextFrame) {
    scheduleAnnotRender();
  }
}
