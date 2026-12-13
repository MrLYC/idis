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

function getAnnotColorName(hex: string): string {
  const idx = annotPalette.findIndex((c) => c.toUpperCase() === hex.toUpperCase());
  return idx >= 0 && annotPaletteNames[idx] ? annotPaletteNames[idx] : hex;
}

// Local optimistic in-flight stroke (for 0ms tactile feedback) + short post-finish handoff buffer
let annotDrawing = false;
let annotActivePointerId: number | null = null;
let annotLocalStroke: { color: string; width: number; laser: boolean; points: [number, number][]; finishedAt: number } | null = null;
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
    ? '已申请涂鸦…'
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

function updateAnnotUi() {
  const active = isAnnotateModeActive();
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  const bar = document.getElementById('annotBar');
  const laserBtn = document.getElementById('btnAnnotLaser');
  const clearAllBtn = document.getElementById('btnAnnotClearAll');
  const dot = document.getElementById('annotMyColorDot');
  const fsDot = document.getElementById('fsAnnotMyColorDot');

  document.body.classList.toggle('annotate-active', active);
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
  for (const d of [dot, fsDot]) {
    if (d) (d as HTMLElement).style.background = annotMyColor;
  }
  if (laserBtn) {
    laserBtn.setAttribute('aria-pressed', annotLaser ? 'true' : 'false');
    laserBtn.classList.toggle('primary', annotLaser);
    laserBtn.textContent = annotLaser ? '✦ 激光笔' : '✏ 画笔';
  }
  renderAnnotSwatches();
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
    const desc = cnName ? `${cnName} (${hex})` : hex;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `annot-swatch${hex.toUpperCase() === annotMyColor.toUpperCase() ? ' selected' : ''}`;
    b.style.background = hex;
    b.title = hex.toUpperCase() === annotAssignedColor.toUpperCase() ? `你的专属色：${desc}` : `切换颜色：${desc}`;
    b.setAttribute('aria-label', `画笔颜色 ${desc}`);
    b.onclick = (e) => {
      e.stopPropagation();
      setAnnotateColor(hex);
    };
    wrap.appendChild(b);
  }
}

function syncAnnotStatePermissions(meta: Record<string, any>) {
  const prevCanAnnotate = annotCanAnnotate;
  const wasRequested = annotRequested;
  annotEnabled = meta.enabled !== false;
  annotRequireApproval = !!meta.require_approval;
  annotCanAnnotate = typeof meta.can_annotate === 'boolean' ? meta.can_annotate : !annotRequireApproval;
  if (typeof meta.annotate_requested === 'boolean') {
    annotRequested = meta.annotate_requested;
  } else if (typeof meta.requested === 'boolean') {
    annotRequested = meta.requested;
  } else if (annotCanAnnotate) {
    annotRequested = false;
  }
  annotCanClearAll = typeof meta.can_clear_all === 'boolean' ? meta.can_clear_all : false;
  if (!annotEnabled && annotActive) {
    closeAnnotateMode();
    showToast('主机已关闭观众涂鸦标注', 'info');
  } else if (annotRequireApproval && !annotCanAnnotate && annotActive) {
    closeAnnotateMode();
    showToast('涂鸦权限已被收回，已切回观看模式', 'warn');
  } else if (annotRequireApproval && !prevCanAnnotate && annotCanAnnotate && wasRequested) {
    annotRequested = false;
    showToast('主机已批准你的涂鸦申请，点击「涂鸦」即可开始标注', 'ok');
  }
}

function handleAnnotationState(meta: Record<string, any>) {
  const prevHostDraw = annotHostDrawActive;
  annotNativeOverlay = !!meta.native_overlay;
  annotHostDrawActive = !!(meta.host_draw_active ?? meta.host_drawing);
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
  annotLocalStroke = null;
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
      showToast('已申请涂鸦，正在等待主机管理员批准…', 'info');
      return;
    }
    annotRequested = true;
    sendAnnotWs({ type: 'annotate_request' });
    updateAnnotUi();
    showToast('已向主机发送涂鸦申请，等待管理员批准…', 'info');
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
  annotLocalStroke = null;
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
  annotLocalStroke = null;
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
  if (annotPendingMovePts.length > 0) {
    const pts = annotPendingMovePts.splice(0, 64);
    sendAnnotWs({ type: 'annotate_move', points: pts });
  }
  sendAnnotWs({ type: 'annotate_end' });
  if (annotLocalStroke) {
    annotLocalStroke.finishedAt = Date.now();
  }
  scheduleAnnotRender();
}

function startLocalAnnotStroke(
  canvas: HTMLCanvasElement,
  down: { pointerId: number; normPt: [number, number] },
  firstMovePt: [number, number],
) {
  annotDrawing = true;
  annotActivePointerId = down.pointerId;
  annotStrokeStartedAt = Date.now();
  annotPendingMovePts = [];
  annotLocalStroke = {
    color: annotMyColor,
    width: annotWidth,
    laser: annotLaser,
    points: [down.normPt, firstMovePt],
    finishedAt: 0,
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
    annotLocalStroke = null;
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
  if (!pt || !annotLocalStroke) return;
  const prev = annotLocalStroke.points[annotLocalStroke.points.length - 1];
  if (prev && Math.abs(prev[0] - pt[0]) < 0.001 && Math.abs(prev[1] - pt[1]) < 0.001) return;
  if (annotLocalStroke.points.length < 512) {
    annotLocalStroke.points.push(pt);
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
  }

  // Always render the viewer's own active optimistic stroke for 0ms latency;
  // after pointerup on native-overlay hosts, fade out quickly (~180ms) to hand off to the video stream.
  if (annotLocalStroke) {
    let alpha = 1;
    if (annotLocalStroke.finishedAt > 0) {
      const elapsed = now - annotLocalStroke.finishedAt;
      const handoffMs = annotNativeOverlay ? 180 : 80;
      if (elapsed >= handoffMs) {
        annotLocalStroke = null;
      } else {
        alpha = Math.max(0, 1 - elapsed / handoffMs);
        needNextFrame = true;
      }
    }
    if (annotLocalStroke) {
      drawSmoothStrokeOnCanvas(
        ctx,
        w,
        h,
        annotLocalStroke.points,
        annotLocalStroke.color,
        annotLocalStroke.width,
        alpha,
      );
    }
  }

  if (needNextFrame) {
    scheduleAnnotRender();
  }
}
