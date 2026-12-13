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

function isAnnotateModeActive() {
  return !!(annotActive && annotEnabled && ws && ws.readyState === WebSocket.OPEN);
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
  const targetW = Math.max(1, Math.round(box.width * dpr));
  const targetH = Math.max(1, Math.round(box.height * dpr));
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  scheduleAnnotRender();
}

function updateAnnotUi() {
  const active = isAnnotateModeActive();
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  const bar = document.getElementById('annotBar');
  const btn = document.getElementById('btnAnnotate');
  const fsBtn = document.getElementById('fsBtnAnnotate');
  const laserBtn = document.getElementById('btnAnnotLaser');
  const dot = document.getElementById('annotMyColorDot');
  const fsDot = document.getElementById('fsAnnotMyColorDot');

  document.body.classList.toggle('annotate-active', active);
  if (canvas) {
    canvas.classList.toggle('drawing', active);
  }
  if (bar) {
    bar.classList.toggle('hidden', !active);
  }
  for (const el of [btn, fsBtn]) {
    if (!el) continue;
    el.classList.toggle('hidden', !annotEnabled);
    el.setAttribute('aria-pressed', active ? 'true' : 'false');
    el.classList.toggle('primary', active);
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

function handleAnnotationState(meta: Record<string, any>) {
  annotEnabled = meta.enabled !== false;
  annotNativeOverlay = !!meta.native_overlay;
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
  if (!annotEnabled && annotActive) {
    annotActive = false;
    annotDrawing = false;
    annotLocalStroke = null;
    showToast('主机已关闭观众涂鸦标注', 'info');
  }
  bindAnnotCanvasEvents();
  syncAnnotCanvasLayout();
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
  if (!annotActive) {
    // Mutually exclusive with remote mouse control so single finger draws cleanly.
    if (isRemoteControlActive()) {
      remoteControlActive = false;
      updateControlUi();
    }
    annotActive = true;
    bindAnnotCanvasEvents();
    syncAnnotCanvasLayout();
    showToast(`已开启屏幕涂鸦（专属色：${getAnnotColorName(annotMyColor)}）`, 'ok');
  } else {
    closeAnnotateMode();
    return;
  }
  updateAnnotUi();
  scheduleAnnotRender();
}

function closeAnnotateMode() {
  if (annotDrawing) {
    finishLocalAnnotStroke();
  }
  annotActive = false;
  annotDrawing = false;
  annotActivePointerId = null;
  updateAnnotUi();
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

function undoMyAnnotation() {
  annotLocalStroke = null;
  sendAnnotWs({ type: 'annotate_undo' });
  scheduleAnnotRender();
}

function clearAnnotations(scope: 'mine' | 'all' = 'mine') {
  annotLocalStroke = null;
  sendAnnotWs({ type: 'annotate_clear', scope });
  showToast(scope === 'all' ? '已清空当前屏幕全部涂鸦' : '已清空我的涂鸦', 'ok');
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

function bindAnnotCanvasEvents() {
  if (annotHandlersBound) return;
  const canvas = document.getElementById('annotCanvas') as HTMLCanvasElement | null;
  if (!canvas) return;
  annotHandlersBound = true;

  canvas.addEventListener('pointerdown', (e: PointerEvent) => {
    if (!isAnnotateModeActive()) return;
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    e.preventDefault();
    e.stopPropagation();
    const pt = canvasClientToNorm(e.clientX, e.clientY);
    if (!pt) return;
    annotDrawing = true;
    annotActivePointerId = e.pointerId;
    annotPendingMovePts = [];
    annotLocalStroke = {
      color: annotMyColor,
      width: annotWidth,
      laser: annotLaser,
      points: [pt],
      finishedAt: 0,
    };
    try { canvas.setPointerCapture(e.pointerId); } catch {}
    sendAnnotWs({
      type: 'annotate_start',
      color: annotMyColor,
      width: annotWidth,
      laser: annotLaser,
      x: pt[0],
      y: pt[1],
    });
    scheduleAnnotRender();
  });

  canvas.addEventListener('pointermove', (e: PointerEvent) => {
    if (!annotDrawing || !isAnnotateModeActive()) return;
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
  });

  const onEnd = (e: PointerEvent) => {
    if (!annotDrawing) return;
    if (annotActivePointerId !== null && e.pointerId !== annotActivePointerId) return;
    e.preventDefault();
    e.stopPropagation();
    try { canvas.releasePointerCapture(e.pointerId); } catch {}
    finishLocalAnnotStroke();
  };
  canvas.addEventListener('pointerup', onEnd);
  canvas.addEventListener('pointercancel', onEnd);
  // Stop touch events from leaking to #viewerStage pan/zoom handlers while annotating
  const stopTouchIfAnnot = (e: TouchEvent) => {
    if (isAnnotateModeActive()) {
      e.preventDefault();
      e.stopPropagation();
    }
  };
  canvas.addEventListener('touchstart', stopTouchIfAnnot, { passive: false });
  canvas.addEventListener('touchmove', stopTouchIfAnnot, { passive: false });
  canvas.addEventListener('touchend', stopTouchIfAnnot, { passive: false });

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
