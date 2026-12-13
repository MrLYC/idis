import { apiPost } from '../api';
import type { ShareableWindowInfo } from '../types';

export function fmtUptime(s: number): string {
  const sec = Math.max(0, Math.floor(s || 0));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const r = sec % 60;
  return h ? `${h}h ${m}m ${r}s` : (m ? `${m}m ${r}s` : `${r}s`);
}

export function fmtIdleCountdown(secs: number): string {
  const n = Math.max(0, Math.floor(Number(secs) || 0));
  if (n < 60) return `${n} 秒`;
  const m = Math.floor(n / 60);
  const s = n % 60;
  return s > 0 ? `${m} 分 ${s} 秒` : `${m} 分钟`;
}

export function formatLocalDateTime(unixSec?: number | null): string {
  const ts = Number(unixSec || 0);
  if (!Number.isFinite(ts) || ts <= 0) return '';
  const dt = new Date(ts * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())}`;
}

export function truncateGraphemeSafe(str: string, maxChars: number): string {
  const s = String(str || '');
  if (!s || maxChars <= 0) return '';
  if (typeof Intl !== 'undefined' && typeof (Intl as unknown as { Segmenter?: unknown }).Segmenter === 'function') {
    const Seg = (Intl as unknown as { Segmenter: new (loc?: string, opts?: { granularity: string }) => { segment: (t: string) => Iterable<{ segment: string }> } }).Segmenter;
    const segs = Array.from(new Seg(undefined, { granularity: 'grapheme' }).segment(s), (x) => x.segment);
    if (segs.length <= maxChars) return s;
    return segs.slice(0, maxChars).join('') + '…';
  }
  const cps = Array.from(s);
  if (cps.length <= maxChars) return s;
  return cps.slice(0, maxChars).join('') + '…';
}

export function formatWindowOptionLabel(w: ShareableWindowInfo): string {
  const app = String(w.app || '').trim();
  const title = truncateGraphemeSafe(String(w.title || '').trim(), 28);
  const dims = `${Number(w.width) || 0}×${Number(w.height) || 0}`;
  const base = title && title.toLowerCase() !== app.toLowerCase()
    ? `${app} · ${title}`
    : (app || `窗口 #${w.id}`);
  return `${base} (${dims})`;
}

export function computeVdPopupDims(width: number, height: number): { popupW: number; popupH: number } {
  const rawW = Math.max(320, Number(width) || 1280);
  const rawH = Math.max(240, Number(height) || 720);
  const maxW = 920;
  const maxH = 600;
  const scale = Math.min(1, maxW / rawW, maxH / rawH, rawW >= 1200 ? 0.65 : 1);
  const popupW = Math.min(Math.max(Math.round(rawW * scale), 360), maxW);
  const popupH = Math.min(Math.max(Math.round(rawH * scale), 240), maxH);
  return { popupW, popupH };
}

export function copyText(text: string, onDone: () => void): void {
  if (!text) return;
  const fallback = () => {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try {
      document.execCommand('copy');
      onDone();
    } catch {
      // ignore
    }
    document.body.removeChild(ta);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(onDone).catch(fallback);
  } else {
    fallback();
  }
}

type PreviewStatusCallback = (text: string, kind: 'ok' | 'err' | 'warn' | 'info') => void;

interface DocPipPreviewHandle {
  win: Window | null;
  iframe: HTMLIFrameElement | null;
  requested: boolean;
  isClosedEarly: () => boolean;
}

async function tryOpenDocPipPreview(
  popupW: number,
  popupH: number,
  titleFallback: string,
): Promise<DocPipPreviewHandle> {
  let closedEarly = false;
  const empty: DocPipPreviewHandle = {
    win: null,
    iframe: null,
    requested: false,
    isClosedEarly: () => closedEarly,
  };
  const docPip = (window as unknown as {
    documentPictureInPicture?: { requestWindow?: (opts: { width: number; height: number }) => Promise<Window> };
  }).documentPictureInPicture;
  if (!docPip || typeof docPip.requestWindow !== 'function') return empty;

  try {
    const pipWin = await docPip.requestWindow({ width: popupW, height: popupH });
    if (!pipWin || !pipWin.document) return empty;
    let pipIframe: HTMLIFrameElement | null = null;
    pipWin.addEventListener('pagehide', () => {
      closedEarly = true;
      try {
        if (pipIframe) pipIframe.src = 'about:blank';
      } catch {
        // ignore teardown error
      }
    }, { once: true });
    pipWin.document.title = `idis · ${titleFallback}`;
    pipWin.document.body.style.cssText = 'margin:0;padding:0;background:#000;overflow:hidden;width:100vw;height:100vh;';
    pipIframe = pipWin.document.createElement('iframe');
    pipIframe.style.cssText = 'border:0;width:100vw;height:100vh;display:block;background:#000;';
    // Never grant nested picture-in-picture inside a Document PiP iframe (prevents Chromium PiP crash).
    pipIframe.setAttribute('allow', 'fullscreen');
    pipIframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
    pipWin.document.body.appendChild(pipIframe);
    return {
      win: pipWin,
      iframe: pipIframe,
      requested: true,
      isClosedEarly: () => closedEarly,
    };
  } catch {
    return empty;
  }
}

function openClassicPreviewPopup(screenId: string | null, popupW: number, popupH: number): Window | null {
  const scrW = typeof screen !== 'undefined' && screen.availWidth ? screen.availWidth : 1280;
  const scrH = typeof screen !== 'undefined' && screen.availHeight ? screen.availHeight : 800;
  const left = Math.max(0, Math.round((scrW - popupW) / 2));
  const top = Math.max(0, Math.round((scrH - popupH) / 2));
  const popupKey = screenId ? String(screenId).replace(/[^a-zA-Z0-9_]/g, '_') : 'default';
  // Use a unique window name so opening a new preview (or retrying after a transient API failure)
  // never clobbers an already-open cross-origin preview window with `about:blank`.
  const uniquePopupName = `idis_preview_${popupKey}_${Date.now().toString(36)}`;
  return window.open(
    'about:blank',
    uniquePopupName,
    `popup=yes,width=${popupW},height=${popupH},left=${left},top=${top},menubar=no,toolbar=no,location=no,status=no,personalbar=no,directories=no,scrollbars=no,resizable=yes`,
  );
}

function attachPreviewToDocPip(
  pip: DocPipPreviewHandle,
  url: string,
  label: string,
  onStatus?: PreviewStatusCallback,
): void {
  if (!pip.win || pip.win.closed || pip.isClosedEarly() || !pip.iframe) {
    onStatus?.('已取消打开预览小窗。', 'info');
    return;
  }
  try {
    pip.win.document.title = `idis · ${label}`;
    const sep = url.includes('?') ? '&' : '?';
    pip.iframe.src = `${url}${sep}doc_pip=1`;
    onStatus?.(`已打开「${label}」独立置顶预览窗。`, 'ok');
  } catch {
    onStatus?.('预览小窗已关闭，请重新打开。', 'info');
  }
}

function attachPreviewToPopup(
  popup: Window | null,
  url: string,
  label: string,
  onStatus?: PreviewStatusCallback,
): void {
  if (!popup || popup.closed) {
    onStatus?.('已取消打开预览窗。', 'info');
    return;
  }
  // Sever window.opener while still same-origin about:blank (defense against reverse tabnabbing).
  try {
    popup.opener = null;
  } catch {
    // ignore
  }
  popup.location.href = url;
  popup.focus?.();
  onStatus?.(`已打开「${label}」预览窗（也可在窗口内点击「画中画」弹出无边框浮窗）。`, 'ok');
}

function openFallbackPreviewTab(url: string, label: string, onStatus?: PreviewStatusCallback): void {
  const tab = window.open(url, '_blank', 'noopener,noreferrer');
  if (tab) {
    onStatus?.(`已打开「${label}」预览页。`, 'ok');
  } else {
    onStatus?.('浏览器拦截了弹窗，请允许本站点弹窗后重试。', 'warn');
  }
}

export async function openScreenPreviewPopup(
  screenId: string | null,
  width: number,
  height: number,
  titleFallback: string,
  onStatus?: PreviewStatusCallback,
): Promise<void> {
  const { popupW, popupH } = computeVdPopupDims(width, height);
  const pip = await tryOpenDocPipPreview(popupW, popupH, titleFallback);
  const popup = pip.win ? null : openClassicPreviewPopup(screenId, popupW, popupH);
  const popupRequested = !!popup;

  const r = await apiPost<{ viewer_port?: number; path?: string; screen_label?: string }>(
    '/api/admin/screens/browse',
    { screen_id: screenId || null },
  );
  if (!r.ok || !r.data || !r.data.viewer_port || !r.data.path) {
    if (pip.win && !pip.win.closed) pip.win.close();
    if (popup && !popup.closed) popup.close();
    onStatus?.(r.data?.error || '打开浏览小窗失败', 'err');
    return;
  }

  const url = `${location.protocol}//${location.hostname}:${r.data.viewer_port}${r.data.path}`;
  const label = r.data.screen_label || titleFallback;
  if (pip.requested) {
    attachPreviewToDocPip(pip, url, label, onStatus);
  } else if (popupRequested) {
    attachPreviewToPopup(popup, url, label, onStatus);
  } else {
    openFallbackPreviewTab(url, label, onStatus);
  }
}
