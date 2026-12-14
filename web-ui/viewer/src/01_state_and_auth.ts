let currentTab = 'view';
let authStatus: ViewerAuthStatus = { admin_logged_in: false, viewer_logged_in: false, viewer_enabled: false };
let lastWebScreenMode = 'follow_ipad';
let supportsWebIndependent = false;
let viewerApprovalInFlight = false;
let remoteControlGranted = false;
let remoteControlActive = false;
let ctrlPointerDown = false;
let ctrlLastMoveSentAt = 0;
let lastTouchControlAt = 0;
let lastEmptyBackspaceAt = 0;
let mobileKeyboardOpen = false;
let viewerApprovalDenied = false;
let viewerApprovalAbort = null;
let ws = null;
let streamGen = 0;
let manualReconnectRequired = false;
let currentEpoch = null;
let mediaSource = null;
let sourceBuffer = null;
let sbQueue = [];
let lastInitPayload = null;
let pendingInit = null;
let currentCodec = null;
let currentDims = '';
let reconnectTimer = null;
let reconnectAttempt = 0;
let wsWatchdogTimer = null;
let lastServerActivityAt = 0;
let mseRecoverTimer = null;
let fsHudTimer = null;
let debugStatsTimer = null;
let mseErrorWindowStart = 0;
let mseErrorCount = 0;
let mseAwaitingIdr = true;
let mseRecoverPending = false;
let deferredSoftResetCodec = null;
let pendingSeekAfterReset = false;
let pipUserPaused = false;
let pipPausedSent = false;
let lastNeedIdrAt = 0;
let lastAppendedKind = 0;
let lastIdrBufferedTime = 0;
let tabHidePauseTimer = null;
let tabVisibilitySentHidden = false;
let urlTokenFailed = false;
const initSearchParams = new URLSearchParams(location.search);
const isPopupMode = initSearchParams.get('popup') === '1';
const isDocPipFrame = initSearchParams.get('doc_pip') === '1';
let pendingAutoFullscreen = initSearchParams.get('fs') === '1';
let currentTargetScreen = initSearchParams.get('screen') || '';
if (isPopupMode) {
  document.body.classList.add('popup-mode');
}
// Support fragment `#token=...` auto-login so long-lived viewer passcodes stay out of URL query / proxy logs.
let pendingHashToken = null;
if (location.hash && location.hash.length > 1) {
  const hp = new URLSearchParams(location.hash.slice(1));
  const ht = (hp.get('token') || '').trim();
  if (ht) {
    pendingHashToken = ht;
    const cleanUrl = location.pathname + location.search;
    try { history.replaceState(null, '', cleanUrl || '/view'); } catch (_) {}
  }
}
if (initSearchParams.has('token')) {
  urlTokenFailed = true;
  history.replaceState(null, '', '/view');
} else if (initSearchParams.has('ticket') || initSearchParams.has('fs')) {
  const keep = new URLSearchParams();
  if (isPopupMode) keep.set('popup', '1');
  if (initSearchParams.get('doc_pip') === '1') keep.set('doc_pip', '1');
  if (currentTargetScreen) keep.set('screen', currentTargetScreen);
  const qs = keep.toString();
  history.replaceState(null, '', qs ? `/view?${qs}` : '/view');
}
function isVideoPipActive() {
  const video = document.getElementById('screenVideo') as HTMLVideoElement | null;
  if (document.pictureInPictureElement && (!video || document.pictureInPictureElement === video)) {
    return true;
  }
  if (video && video.webkitPresentationMode === 'picture-in-picture') {
    return true;
  }
  return false;
}
function isViewerHidden() {
  return document.hidden && !isVideoPipActive();
}
function debugTrace(event, data = {}) {
  if (!authStatus || !(authStatus.debug_trace_active ?? authStatus.debug_enabled)) return;
  try {
    fetch('/api/debug/event', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event, data }),
      keepalive: true,
    }).catch(() => {});
  } catch (_) {}
}

// Always-on lightweight critical fault reporter for the built-in self-check graph
// (rate-limited per fault type; backend stores only sanitized in-memory ring).
const viewerFaultLastSent = Object.create(null);
let viewerPageUnloading = false;
window.addEventListener('beforeunload', () => { viewerPageUnloading = true; });
window.addEventListener('pagehide', () => { viewerPageUnloading = true; });
window.addEventListener('pageshow', () => { viewerPageUnloading = false; });

function isBenignViewerJsNoise(msg, filename = '') {
  const low = String(msg || '').toLowerCase();
  if (low.includes('resizeobserver loop') || low.includes('aborterror')) return true;
  if (low === 'script error.' && !filename) return true;
  const fLow = String(filename || '').toLowerCase();
  return fLow.startsWith('chrome-extension://') || fLow.startsWith('moz-extension://') || fLow.startsWith('safari-web-extension://');
}

function reportViewerFault(event, data = {}) {
  if (viewerPageUnloading) return;
  if (!authStatus || (!authStatus.viewer_logged_in && !authStatus.admin_logged_in)) return;
  const now = Date.now();
  const cooldownMs = (event === 'mse_stall' || event === 'ws_error' || event === 'p2p_ice_failed') ? 30000 : 5000;
  if (viewerFaultLastSent[event] && now - viewerFaultLastSent[event] < cooldownMs) return;
  viewerFaultLastSent[event] = now;
  try {
    fetch('/api/debug/event', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event, data }),
      keepalive: true,
    }).catch(() => {});
  } catch (_) {}
}
function extractCompactViewerStack(err) {
  if (!err || typeof err.stack !== 'string') return '';
  const lines = err.stack.split('\n').map(l => l.trim()).filter(Boolean);
  const start = lines.length > 1 && !lines[0].startsWith('at ') && !lines[0].includes('@') ? 1 : 0;
  return lines.slice(start, start + 3).join(' <- ')
    .replace(/https?:\/\/[^/\s"')]+/gi, '<origin>')
    .replace(/[?&](?:t|token|view_token|admin_token)=[^&\s#]+/gi, '')
    .slice(0, 160);
}
window.addEventListener('error', (ev) => {
  const msg = String(ev && (ev.message || (ev.error && ev.error.message)) || 'script_error').slice(0, 120);
  if (isBenignViewerJsNoise(msg, ev && ev.filename ? ev.filename : '')) return;
  const stack = extractCompactViewerStack(ev && ev.error);
  reportViewerFault('js_error', { msg, line: ev && ev.lineno ? ev.lineno : 0, ...(stack ? { stack } : {}) });
});
window.addEventListener('unhandledrejection', (ev) => {
  const r = ev && ev.reason;
  const msg = String(r && r.message ? r.message : r || 'unhandled_rejection').slice(0, 120);
  if ((r && r.name === 'AbortError') || isBenignViewerJsNoise(msg)) return;
  const stack = extractCompactViewerStack(r);
  reportViewerFault('js_error', { msg, kind: 'unhandledrejection', ...(stack ? { stack } : {}) });
});

// Session-crash sentinel for mobile Safari OOM reloads & Chrome renderer crashes (`Aw, Snap!`):
// normal refresh/close removes the key on pagehide/beforeunload; whole-browser exit wipes
// sessionStorage. A leftover key on load means the previous tab died abnormally and reloaded.
const VIEWER_CRASH_SENTINEL_KEY = 'idis_viewer_alive_v1';
let pendingViewerTabCrash = null;
(function initViewerCrashSentinel() {
  if (typeof sessionStorage === 'undefined') return;
  try {
    const prevRaw = sessionStorage.getItem(VIEWER_CRASH_SENTINEL_KEY);
    if (prevRaw) {
      const prevTs = Number(prevRaw);
      const ageMs = Number.isFinite(prevTs) ? Date.now() - prevTs : 0;
      if (ageMs >= 0 && ageMs <= 30 * 60 * 1000) {
        pendingViewerTabCrash = { page: 'viewer', age_secs: Math.round(ageMs / 1000) };
      }
    }
    const touch = () => { try { sessionStorage.setItem(VIEWER_CRASH_SENTINEL_KEY, String(Date.now())); } catch (_) {} };
    const clear = () => { try { sessionStorage.removeItem(VIEWER_CRASH_SENTINEL_KEY); } catch (_) {} };
    touch();
    setInterval(touch, 15000);
    window.addEventListener('pageshow', touch);
    window.addEventListener('pagehide', clear);
    window.addEventListener('beforeunload', clear);
  } catch (_) {}
})();

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function api(url: string, opts: RequestInit = {}) {
  try {
    const res = await fetch(url, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, networkError: false, data };
  } catch (e) {
    return { ok: false, status: 0, networkError: true, data: { error: '无法连接服务器' } };
  }
}

function syncViewerUrlTargetScreen(nextTarget) {
  try {
    if (typeof history === 'undefined' || typeof history.replaceState !== 'function') return;
    const params = new URLSearchParams(location.search || '');
    if (nextTarget) params.set('screen', nextTarget);
    else params.delete('screen');
    const qs = params.toString();
    const basePath = location.pathname || '/view';
    history.replaceState(null, '', qs ? `${basePath}?${qs}` : basePath);
  } catch (_) {}
}

async function checkAuth() {
  const r = await api('/api/auth/status');
  if (r.networkError) {
    scheduleReconnect('无法连接主机');
    return;
  }
  reconnectAttempt = 0;
  if (r.ok) {
    authStatus = r.data;
    if (pendingViewerTabCrash && (authStatus.viewer_logged_in || authStatus.admin_logged_in)) {
      reportViewerFault('tab_crash', pendingViewerTabCrash);
      pendingViewerTabCrash = null;
    }
    if (typeof authStatus.web_screen_mode === 'string') {
      lastWebScreenMode = authStatus.web_screen_mode;
    }
    if (typeof authStatus.supports_independent_web_screen === 'boolean') {
      supportsWebIndependent = authStatus.supports_independent_web_screen;
    }
    if (authStatus.viewer_is_preview && 'viewer_target_screen' in authStatus) {
      currentTargetScreen = authStatus.viewer_target_screen || '';
      syncViewerUrlTargetScreen(currentTargetScreen);
    } else if (authStatus.viewer_target_screen && !currentTargetScreen) {
      currentTargetScreen = authStatus.viewer_target_screen;
    }
    if (authStatus.viewer_screen_label) {
      setStreamSourceBadge(currentTargetScreen || 'virtual', false, authStatus.viewer_screen_label);
    }
  }
  const dbgBadge = document.getElementById('hdrDebugBadge');
  if (dbgBadge) {
    dbgBadge.classList.toggle('hidden', !(authStatus.debug_logging_enabled ?? authStatus.debug_enabled));
  }
  renderView();
}
function showToast(text, kind = 'info') {
  const stack = document.getElementById('toastStack');
  if (!stack || !text) return;
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = text;
  stack.appendChild(el);
  while (stack.children.length > 3) stack.removeChild(stack.firstChild);
  setTimeout(() => {
    el.style.transition = 'opacity .2s';
    el.style.opacity = '0';
    setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, 220);
  }, 2600);
}


function renderView() {
  document.body.classList.toggle('viewer-mode', !!authStatus.viewer_logged_in);
  const tabAdmin = document.getElementById('tabAdmin');
  if (tabAdmin) {
    tabAdmin.classList.toggle('hidden', !authStatus.admin_logged_in);
  }
  document.getElementById('secViewLogin').classList.add('hidden');
  document.getElementById('secViewApproval').classList.add('hidden');
  document.getElementById('secViewStage').classList.add('hidden');
  if (authStatus.viewer_logged_in) {
    urlTokenFailed = false;
    if (authStatus.web_require_approval && authStatus.viewer_approved === false) {
      exitPageFullscreen();
      stopStream();
      document.getElementById('secViewApproval').classList.remove('hidden');
      const lbl = document.getElementById('approvalClientLabel');
      const fp = document.getElementById('approvalClientFp');
      if (lbl) lbl.textContent = authStatus.viewer_label || 'Web Browser';
      if (fp) fp.textContent = authStatus.viewer_fingerprint || '-';
      if (!viewerApprovalInFlight && !viewerApprovalDenied) {
        requestViewerApproval(false);
      } else if (viewerApprovalDenied && !viewerApprovalInFlight) {
        const msg = document.getElementById('viewApprovalMsg');
        if (msg) {
          msg.className = 'msg warn';
          msg.textContent = '访问权限已被管理员取消或拒绝，请点击下方「重新申请审批」。';
        }
      }
      return;
    }
    viewerApprovalDenied = false;
    document.getElementById('secViewStage').classList.remove('hidden');
    updateViewerModeButton();
    if (authStatus.host_lock_disconnect_blocked) {
      manualReconnectRequired = true;
      stopStream();
      setStreamStatus('主机已锁屏，已自动断开投屏（解锁后点击「重连画面」）', 'warn');
      return;
    }
    startStream();
    if (pendingAutoFullscreen) {
      pendingAutoFullscreen = false;
      triggerAutoFullscreenOnEntry();
    }
  } else {
    viewerApprovalDenied = false;
    exitPageFullscreen();
    stopStream();
    document.getElementById('secViewLogin').classList.remove('hidden');
    const msg = document.getElementById('viewLoginMsg');
    if (!authStatus.viewer_enabled) {
      msg.className = 'msg err';
      msg.textContent = '管理员尚未开启网页副屏，请在管理后台「连接概览」中开启观看并生成口令。';
    } else if (urlTokenFailed) {
      urlTokenFailed = false;
      msg.className = 'msg err';
      msg.textContent = 'URL 参数中的观看口令无效，请重新输入观看口令。';
    } else if (msg.textContent.includes('尚未开启')) {
      msg.textContent = '';
    }
  }
}
let viewerLoginInFlight = false;
async function viewerLogin() {
  if (viewerLoginInFlight) return;
  viewerLoginInFlight = true;
  manualReconnectRequired = false;
  const passEl = document.getElementById('viewPassInput') as HTMLInputElement;
  const submitBtn = document.getElementById('btnViewerLoginSubmit') as HTMLButtonElement | null;
  const token = passEl.value;
  const msg = document.getElementById('viewLoginMsg');
  if (passEl) passEl.disabled = true;
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = '验证中…';
  }
  try {
    const r = await api('/api/view/login', { method: 'POST', body: JSON.stringify({ token }) });
    if (r.ok) {
      passEl.value = '';
      msg.textContent = '';
      await checkAuth();
    } else {
      msg.className = 'msg err';
      msg.textContent = r.data.error || '口令验证失败';
    }
  } finally {
    viewerLoginInFlight = false;
    if (passEl) passEl.disabled = false;
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = '进入观看';
    }
  }
}

async function requestViewerApproval(manual?: boolean) {
  if (viewerApprovalInFlight) return;
  viewerApprovalInFlight = true;
  if (manual) viewerApprovalDenied = false;
  const msg = document.getElementById('viewApprovalMsg');
  const btn = document.getElementById('btnRetryApproval') as HTMLButtonElement | null;
  if (btn) btn.disabled = true;
  if (msg) {
    msg.className = 'msg';
    msg.textContent = '已发送审批请求，等待主机管理员确认（最长 60 秒）...';
  }
  if (viewerApprovalAbort) {
    try { viewerApprovalAbort.abort(); } catch (_) {}
  }
  const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
  viewerApprovalAbort = ctrl;
  try {
    const r = await api('/api/view/request-approval', {
      method: 'POST',
      body: '{}',
      ...(ctrl ? { signal: ctrl.signal } : {}),
    });
    if (viewerApprovalAbort !== ctrl) return;
    if (r.status === 401) {
      viewerApprovalDenied = false;
      await checkAuth();
      return;
    }
    if (r.ok && r.data && r.data.approved) {
      viewerApprovalDenied = false;
      manualReconnectRequired = false;
      if (msg) {
        msg.className = 'msg ok';
        msg.textContent = r.data.decision === 'allow_and_trust'
          ? '已获管理员批准并加入受信列表，正在进入画面...'
          : '已获管理员本次允许，正在进入画面...';
      }
      await checkAuth();
    } else {
      viewerApprovalDenied = true;
      if (msg) {
        msg.className = 'msg err';
        msg.textContent = (r.data && r.data.error) || '审批未通过，请点击下方按钮重试。';
      }
    }
  } finally {
    if (viewerApprovalAbort === ctrl) {
      viewerApprovalAbort = null;
      viewerApprovalInFlight = false;
      if (btn) btn.disabled = false;
    }
  }
}

async function viewerLogout() {
  manualReconnectRequired = false;
  if (viewerApprovalAbort) {
    try { viewerApprovalAbort.abort(); } catch (_) {}
    viewerApprovalAbort = null;
  }
  viewerApprovalInFlight = false;
  const retryBtn = document.getElementById('btnRetryApproval') as HTMLButtonElement | null;
  if (retryBtn) retryBtn.disabled = false;
  exitPageFullscreen();
  stopStream();
  await api('/api/view/logout', { method: 'POST', body: '{}' });
  if (authStatus.admin_logged_in) {
    location.href = '/';
    return;
  }
  await checkAuth();
}


let viewerAvailableScreens: any[] = [];
let viewerAvailableWindows: any[] = [];
let viewerSupportsIndependent = false;
let lastScreenListReqAt = 0;

function canSwitchViewerScreen() {
  return !!(authStatus && (authStatus.can_switch_screen || authStatus.admin_logged_in || authStatus.viewer_is_preview));
}

function formatViewerScreenOptionLabel(sc: any) {
  const dims = sc && sc.width && sc.height ? ` (${sc.width}×${sc.height})` : '';
  const name = (sc && (sc.name || sc.id)) || '';
  if (sc.kind === 'main' || sc.id === 'main') return `电脑主屏幕${dims}`;
  if (sc.kind === 'display') return `外接屏 · ${name}${dims}`;
  if (sc.kind === 'virtual') return `虚拟屏 · ${name}${dims}`;
  if (sc.kind === 'ipad') return `iPad · ${name}${dims}`;
  if (sc.kind === 'web' || sc.id === 'independent') return `独立网页副屏${dims}`;
  return `${name}${dims}`;
}

function formatViewerWindowOptionLabel(w: any) {
  const app = String((w && w.app) || '').trim();
  const rawTitle = String((w && w.title) || '').trim();
  const title = rawTitle.length > 26 ? `${rawTitle.slice(0, 26)}…` : rawTitle;
  const dims = `${Number(w && w.width) || 0}×${Number(w && w.height) || 0}`;
  const base = title && title.toLowerCase() !== app.toLowerCase()
    ? `${app} · ${title}`
    : (app || `窗口 #${w.id}`);
  return `窗口 · ${base} (${dims})`;
}

function requestViewerScreenList(force = false) {
  if (!canSwitchViewerScreen()) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  const now = Date.now();
  if (!force && now - lastScreenListReqAt < 1200) return;
  lastScreenListReqAt = now;
  sendWsJson({ type: 'list_screens' });
}

function syncViewerScreenSelectValues() {
  const cur = currentTargetScreen || '';
  for (const id of ['viewerScreenSelect', 'fsViewerScreenSelect']) {
    const sel = document.getElementById(id) as HTMLSelectElement | null;
    if (!sel) continue;
    if (sel.value !== cur) {
      sel.value = cur;
    }
  }
}

function renderViewerScreenSelects() {
  const show = canSwitchViewerScreen();
  const cur = currentTargetScreen || '';
  const screens = Array.isArray(viewerAvailableScreens) ? viewerAvailableScreens.filter((s) => s && s.id) : [];
  const windows = Array.isArray(viewerAvailableWindows) ? viewerAvailableWindows.filter((w) => w && w.id) : [];
  const indepScreen = screens.find((s) => s.id === 'independent' || s.kind === 'web');
  const physicalOpts: { value: string; label: string }[] = [];
  const virtualOpts: { value: string; label: string }[] = [];
  let hasMain = false;

  for (const sc of screens) {
    if (sc.id === 'independent' || sc.kind === 'web') continue;
    if (sc.kind === 'main' || sc.id === 'main') {
      hasMain = true;
      physicalOpts.push({ value: 'main', label: formatViewerScreenOptionLabel(sc) });
    } else if (sc.kind === 'display') {
      physicalOpts.push({ value: sc.id, label: formatViewerScreenOptionLabel(sc) });
    } else {
      virtualOpts.push({ value: sc.id, label: formatViewerScreenOptionLabel(sc) });
    }
  }
  if (!hasMain) {
    physicalOpts.unshift({ value: 'main', label: '电脑主屏幕' });
  }

  const defOpts: { value: string; label: string }[] = [{ value: '', label: '默认（跟随全局网页模式）' }];
  if (viewerSupportsIndependent || supportsWebIndependent || indepScreen) {
    defOpts.push({
      value: 'independent',
      label: indepScreen ? formatViewerScreenOptionLabel(indepScreen) : '独立网页副屏',
    });
  }

  const groups: { label: string; options: { value: string; label: string }[] }[] = [
    { label: '全局默认 / 扩展屏', options: defOpts },
  ];
  if (physicalOpts.length > 0) groups.push({ label: '镜像物理屏幕', options: physicalOpts });
  if (virtualOpts.length > 0) groups.push({ label: '镜像虚拟屏 / 设备屏', options: virtualOpts });
  if (windows.length > 0) {
    groups.push({
      label: '单窗口共享（仅观看）',
      options: windows.map((w) => ({ value: `window:${w.id}`, label: formatViewerWindowOptionLabel(w) })),
    });
  }
  const hasCur = !cur || groups.some((g) => g.options.some((o) => o.value === cur));

  const nextSig = groups.map((g) => `${g.label}:${g.options.map((o) => `${o.value}=${o.label}`).join(',')}`).join('|');
  for (const id of ['viewerScreenSelect', 'fsViewerScreenSelect']) {
    const sel = document.getElementById(id) as HTMLSelectElement | null;
    if (!sel) continue;
    sel.classList.toggle('hidden', !show);
    if (!show) continue;
    if (sel.dataset.optSig === nextSig && sel.childNodes && sel.childNodes.length > 0) {
      sel.value = cur;
      continue;
    }
    sel.dataset.optSig = nextSig;
    sel.textContent = '';
    for (const grp of groups) {
      const og = document.createElement('optgroup');
      og.label = grp.label;
      for (const opt of grp.options) {
        const o = document.createElement('option');
        o.value = opt.value;
        o.textContent = opt.label;
        og.appendChild(o);
      }
      sel.appendChild(og);
    }
    if (!hasCur && cur) {
      const fallback = document.createElement('option');
      fallback.value = cur;
      fallback.textContent = (authStatus && authStatus.viewer_screen_label) || cur;
      sel.appendChild(fallback);
    }
    sel.value = cur;
  }
}

function handleViewerScreensList(meta: any) {
  viewerAvailableScreens = Array.isArray(meta.screens) ? meta.screens : [];
  viewerAvailableWindows = Array.isArray(meta.windows) ? meta.windows : [];
  if (typeof meta.supports_independent === 'boolean') {
    viewerSupportsIndependent = meta.supports_independent;
  }
  renderViewerScreenSelects();
}

function updateViewerModeButton() {
  renderViewerScreenSelects();
}

function onViewerScreenSelectChange(sel: HTMLSelectElement) {
  if (!sel || !canSwitchViewerScreen()) return;
  const nextScreen = String(sel.value || '').trim();
  try { sel.blur(); } catch (_) {}
  if (nextScreen === (currentTargetScreen || '')) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    showToast('当前未连接到主机，无法切换画面', 'warn');
    syncViewerScreenSelectValues();
    return;
  }
  debugTrace('viewer_switch_screen', { screen_id: nextScreen || 'default' });
  sendWsJson({ type: 'switch_screen', screen_id: nextScreen || null });
}

function setStreamSourceBadge(source: string, independent?: boolean, customLabel?: string) {
  if (!customLabel) {
    if (source === 'main') {
      lastWebScreenMode = 'main';
      updateViewerModeButton();
    } else if (typeof independent === 'boolean') {
      lastWebScreenMode = independent ? 'independent' : 'follow_ipad';
      updateViewerModeButton();
    }
  }
  const label = customLabel
    || (source === 'main'
      ? '电脑主屏幕'
      : (source === 'standalone'
          ? '独立网页副屏'
          : (source === 'ipad' ? '跟随 iPad 屏幕' : '')));
  if (label) {
    document.title = `${label} · idis 网页副屏`;
  }
  const cls = (customLabel || source === 'main' || source === 'standalone') ? 'ok' : 'info';
  for (const id of ['streamSourceBadge', 'fsStreamSourceBadge']) {
    const el = document.getElementById(id);
    if (!el) continue;
    if (!label) {
      el.classList.add('hidden');
    } else {
      el.textContent = label;
      el.className = 'badge ' + cls;
    }
  }
}


