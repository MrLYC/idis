#!/usr/bin/env node
// Zero-dependency behavioral test harness for src/web/admin.html and src/web/viewer.html.
// Runs extracted <script> blocks inside isolated Node vm contexts with lightweight DOM,
// fetch, WebSocket, and MediaSource mocks so real frontend state-machine bugs are caught in CI.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const repoRoot = process.cwd();
const adminHtml = fs.readFileSync(path.join(repoRoot, 'src/web/admin.html'), 'utf8');
const viewerHtml = fs.readFileSync(path.join(repoRoot, 'src/web/viewer.html'), 'utf8');

function extractScripts(html) {
  return [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
}

function extractElementIds(html) {
  const ids = new Set();
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
    ids.add(m[1]);
  }
  return ids;
}

function makeMockElement(id = '') {
  const classes = new Set();
  const attrs = new Map();
  const listeners = new Map();
  return {
    id,
    tagName: 'DIV',
    value: '',
    checked: false,
    disabled: false,
    innerHTML: '',
    src: '',
    style: {},
    dataset: {},
    clientWidth: 1280,
    clientHeight: 720,
    videoWidth: 1280,
    videoHeight: 720,
    readyState: 4,
    buffered: { length: 0, start: () => 0, end: () => 0 },
    currentTime: 0,
    paused: false,
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) classes.add(c);
        else classes.delete(c);
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: (k) => attrs.get(k) ?? null,
    removeAttribute: (k) => attrs.delete(k),
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    removeEventListener: () => {},
    querySelector: () => null,
    querySelectorAll: () => [],
    closest: () => null,
    children: [],
    get firstChild() {
      return this.children[0] || null;
    },
    _text: '',
    get textContent() {
      return this._text;
    },
    set textContent(v) {
      this._text = String(v ?? '');
      if (this._text === '') this.children.length = 0;
    },
    appendChild(c) {
      if (c && c.parentNode && Array.isArray(c.parentNode.children)) {
        const prevIdx = c.parentNode.children.indexOf(c);
        if (prevIdx >= 0) c.parentNode.children.splice(prevIdx, 1);
      }
      this.children.push(c);
      if (c && typeof c === 'object') c.parentNode = this;
      return c;
    },
    removeChild(c) {
      const idx = this.children.indexOf(c);
      if (idx >= 0) this.children.splice(idx, 1);
      if (c && typeof c === 'object' && c.parentNode === this) c.parentNode = null;
      return c;
    },
    focus: () => {},
    play: () => Promise.resolve(),
    pause: () => {},
    scrollIntoView: () => {},
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 1280, height: 720 }),
    _classes: classes,
    _listeners: listeners,
  };
}

function createDomEnv(html, { fetchImpl, wsHook, search = '', hash = '', asyncMse = false } = {}) {
  const htmlIds = extractElementIds(html);
  const elements = new Map();
  for (const id of htmlIds) {
    elements.set(id, makeMockElement(id));
  }
  const htmlMarkup = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '');
  for (const m of htmlMarkup.matchAll(/<input\b([^>]*)>/gi)) {
    const attrs = m[1];
    const idm = attrs.match(/\bid="([^"]+)"/);
    if (!idm) continue;
    const el = elements.get(idm[1]);
    if (!el) continue;
    const vm = attrs.match(/\bvalue="([^"]*)"/);
    if (vm) el.value = vm[1];
    if (/\bchecked\b/.test(attrs)) el.checked = true;
  }
  const docListeners = new Map();
  const winListeners = new Map();
  const timers = [];
  const wsInstances = [];
  const sourceBuffers = [];

  class MockWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.binaryType = 'blob';
      this.sent = [];
      wsInstances.push(this);
      if (wsHook) wsHook(this);
    }
    send(d) {
      this.sent.push(d);
    }
    close(code = 1000) {
      this.readyState = 3;
      if (this.onclose) this.onclose({ code });
    }
  }

  const mediaSources = [];

  class MockSourceBuffer {
    constructor() {
      this.updating = false;
      this.appended = [];
      this.aborted = 0;
      this.removed = [];
      this.listeners = new Map();
      this.buffered = { length: 0, start: () => 0, end: () => 0 };
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    abort() {
      this.aborted++;
      this.updating = false;
    }
    appendBuffer(buf) {
      this.appended.push(new Uint8Array(buf));
      if (asyncMse) {
        this.updating = true;
        return;
      }
      const fns = this.listeners.get('updateend') || [];
      fns.forEach((f) => f());
    }
    flushUpdateEnd() {
      this.updating = false;
      const fns = this.listeners.get('updateend') || [];
      fns.forEach((f) => f());
    }
    remove(s, e) {
      this.removed.push([s, e]);
    }
  }

  class MockMediaSource {
    static isTypeSupported() {
      return true;
    }
    constructor() {
      this.readyState = asyncMse ? 'closed' : 'open';
      this.sourceBuffers = [];
      this.listeners = new Map();
      mediaSources.push(this);
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
      if (ev === 'sourceopen' && !asyncMse) fn();
    }
    open() {
      this.readyState = 'open';
      const fns = this.listeners.get('sourceopen') || [];
      fns.forEach((f) => f());
    }
    addSourceBuffer() {
      const sb = new MockSourceBuffer();
      this.sourceBuffers.push(sb);
      sourceBuffers.push(sb);
      return sb;
    }
    removeSourceBuffer(sb) {
      this.removedBuffers = (this.removedBuffers || 0) + 1;
      const idx = this.sourceBuffers.indexOf(sb);
      if (idx >= 0) this.sourceBuffers.splice(idx, 1);
    }
    endOfStream() {
      this.ended = true;
      this.readyState = 'ended';
    }
  }

  const document = {
    hidden: false,
    visibilityState: 'visible',
    fullscreenElement: null,
    webkitFullscreenElement: null,
    body: makeMockElement('body'),
    documentElement: makeMockElement('html'),
    getElementById: (id) => {
      if (!elements.has(id)) {
        elements.set(id, makeMockElement(id));
      }
      return elements.get(id);
    },
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => {
      const el = makeMockElement('');
      el.tagName = tag.toUpperCase();
      return el;
    },
    addEventListener: (ev, fn) => {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    exitFullscreen: () => Promise.resolve(),
  };

  const storage = new Map();
  const sandbox = {
    console,
    Math,
    Date,
    JSON,
    Map,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Promise,
    Uint8Array,
    DataView,
    ArrayBuffer,
    TextDecoder,
    TextEncoder,
    AbortController,
    URLSearchParams,
    btoa,
    atob,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    parseFloat,
    isNaN,
    isFinite,
    document,
    location: {
      protocol: 'http:',
      host: '127.0.0.1:8787',
      pathname: '/',
      search,
      hash,
      href: `http://127.0.0.1:8787/${search}${hash}`,
    },
    history: { replaceState: () => {} },
    navigator: {
      clipboard: { writeText: () => Promise.resolve() },
      userAgent: 'Mozilla/5.0 Chrome/130.0.0.0',
    },
    localStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    URL: {
      createObjectURL: () => 'blob:mock-url',
      revokeObjectURL: () => {},
    },
    Blob: class MockBlob {},
    WebSocket: MockWebSocket,
    MediaSource: MockMediaSource,
    RTCPeerConnection: undefined,
    fetch: fetchImpl || (async () => ({ ok: true, status: 200, json: async () => ({}) })),
    setTimeout: (fn, ms) => {
      const id = timers.length + 1;
      timers.push({ id, fn, ms, cleared: false });
      return id;
    },
    clearTimeout: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    setInterval: (fn, ms) => {
      const id = timers.length + 1;
      timers.push({ id, fn, ms, cleared: false, interval: true });
      return id;
    },
    clearInterval: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    requestAnimationFrame: (fn) => fn(),
    addEventListener: (ev, fn) => {
      if (!winListeners.has(ev)) winListeners.set(ev, []);
      winListeners.get(ev).push(fn);
    },
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.top = sandbox;
  sandbox.self = sandbox;

  const ctx = vm.createContext(sandbox);
  for (const script of extractScripts(html)) {
    vm.runInContext(script, ctx);
  }
  return { ctx, elements, htmlIds, docListeners, winListeners, wsInstances, sourceBuffers, mediaSources, timers };
}

// =========================================================================
// 1. Static DOM ID & Inline Handler Reference Integrity (Both HTML Files)
// =========================================================================
{
  // viewer.html (vanilla JS): verify DOM IDs & inline handlers
  const ids = extractElementIds(viewerHtml);
  const scripts = extractScripts(viewerHtml).join('\n');
  const missingIds = [];
  for (const m of scripts.matchAll(/getElementById\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    if (!ids.has(m[1])) missingIds.push(m[1]);
  }
  assert.deepEqual(missingIds, [], `viewer.html references missing DOM IDs: ${missingIds.join(', ')}`);

  const env = createDomEnv(viewerHtml, {
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ admin_logged_in: false, viewer_logged_in: false, viewer_enabled: false }),
    }),
  });
  const missingFns = [];
  for (const m of viewerHtml.matchAll(/\bon(?:click|change|input|submit)="([a-zA-Z_$][\w$]*)\s*\(/g)) {
    const fnName = m[1];
    if (typeof env.ctx[fnName] !== 'function') missingFns.push(fnName);
  }
  assert.deepEqual(missingFns, [], `viewer.html inline handlers reference undefined fns: ${missingFns.join(', ')}`);

  // admin.html (Preact + TypeScript single-file bundle): verify root mount, zero inline on*=, zero CDN
  const adminMarkup = adminHtml.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '');
  assert.ok(adminMarkup.includes('<div id="app">'), 'admin.html must contain Preact #app mount root');
  assert.ok(!/\son[a-z]+\s*=/i.test(adminMarkup), 'admin.html markup must have zero inline on*= handlers');
  assert.ok(!/<script[^>]+src=["']https?:/i.test(adminHtml) && !/<link[^>]+href=["']https?:/i.test(adminHtml),
    'admin.html must have zero external CDN dependencies');
}
console.log('PASS [1/6]: Static DOM ID, Preact single-file integrity & zero-CDN check (admin.html + viewer.html)');

// =========================================================================
// 2. viewer.html Behavioral Tests (BUG-C5, MSE DPB gate, visibility, keydown)
// =========================================================================
{
  let authReply = {
    admin_logged_in: false,
    viewer_logged_in: true,
    viewer_enabled: true,
    web_require_approval: true,
    viewer_approved: true,
    viewer_fingerprint: 'fp:11223344556677889900aabb',
    viewer_label: 'Chrome / macOS',
    max_web_viewers: 2,
    active_web_viewers: 0,
    max_screen_connections: 1,
    total_screen_connections: 1,
    web_screen_mode: 'main',
    supports_independent_web_screen: true,
  };
  const env = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return { ok: true, status: 200, json: async () => authReply };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });

  // Start stream -> receive init JSON -> P-frame BEFORE IDR must be dropped (VID-1)!
  await env.ctx.checkAuth();
  assert.equal(env.wsInstances.length >= 1, true, 'approved viewer must open WebSocket');
  const activeWs = env.wsInstances[env.wsInstances.length - 1];
  activeWs.onmessage({
    data: JSON.stringify({
      type: 'init',
      codec: 'avc1.42c01e',
      width: 1280,
      height: 720,
      source: 'main',
      reset: true,
    }),
  });
  // Verify main-screen source badge renders correctly
  assert.ok(
    env.elements.get('streamSourceBadge').textContent.includes('电脑主屏幕'),
    'source=main must display 电脑主屏幕 badge'
  );

  // Inject fMP4 init segment (kind=0x01), then P-frame (kind=0x03) BEFORE any IDR (kind=0x02)
  activeWs.onmessage({ data: new Uint8Array([0x01, 0, 0, 0, 1, 0x66, 0x74, 0x79, 0x70]).buffer });
  const sb = env.sourceBuffers[env.sourceBuffers.length - 1];
  assert.ok(sb, 'SourceBuffer must be created on init');
  const beforeCount = sb.appended.length;
  activeWs.onmessage({ data: new Uint8Array([0x03, 0, 0, 0, 1, 0x6d, 0x6f, 0x6f, 0x66]).buffer });
  assert.equal(sb.appended.length, beforeCount, 'MSE gate must drop P-frame (kind=3) while awaiting IDR');

  // Now inject IDR (kind=0x02) -> MUST be appended, then subsequent P-frame MUST pass
  activeWs.onmessage({ data: new Uint8Array([0x02, 0, 0, 0, 1, 0x6d, 0x6f, 0x6f, 0x66]).buffer });
  activeWs.onmessage({ data: new Uint8Array([0x03, 0, 0, 0, 2, 0x6d, 0x6f, 0x6f, 0x66]).buffer });
  assert.equal(sb.appended.length, beforeCount + 2, 'IDR and following P-frame must append cleanly');

  // BUG-C5 regression: Admin revokes viewer -> WS closes with 4001 -> checkAuth() transitions to #secViewApproval!
  authReply = { ...authReply, viewer_approved: false };
  await activeWs.onclose({ code: 4001 });
  // Let async checkAuth settle
  await new Promise((r) => setImmediate(r));
  assert.equal(
    env.elements.get('secViewApproval').classList.contains('hidden'),
    false,
    '4001 close when viewer_approved=false must show #secViewApproval'
  );
  assert.equal(
    env.elements.get('secViewStage').classList.contains('hidden'),
    true,
    '4001 close when viewer_approved=false must hide #secViewStage'
  );

  // BUG-C5 regression: keydown 'f' while #secViewApproval is visible must NOT enter fullscreen
  let defaultPrevented = false;
  for (const fn of env.docListeners.get('keydown') || []) {
    fn({ key: 'f', target: { tagName: 'BODY' }, preventDefault: () => { defaultPrevented = true; } });
  }
  assert.equal(defaultPrevented, false, 'F shortcut must be ignored while approval screen is shown');

  // BUG-C5 regression: !gotFrame when max_screen_connections=1, total_screen_connections=1,
  // max_web_viewers=2, active_web_viewers=1 MUST NOT show false "扩展屏连接数已满"!
  authReply = {
    ...authReply,
    viewer_approved: true,
    max_web_viewers: 2,
    active_web_viewers: 1,
    max_screen_connections: 1,
    total_screen_connections: 1,
  };
  await env.ctx.checkAuth();
  const ws2 = env.wsInstances[env.wsInstances.length - 1];
  await ws2.onclose({ code: 1006 });
  await new Promise((r) => setImmediate(r));
  // BUG-C2-1 regression: Admin kicks an STILL-APPROVED viewer with 4001 -> must NOT auto-reconnect!
  authReply = { ...authReply, viewer_logged_in: true, viewer_approved: true, max_web_viewers: 2 };
  await env.ctx.checkAuth();
  const wsBeforeKick = env.wsInstances.length;
  const wsKicked = env.wsInstances[env.wsInstances.length - 1];
  await wsKicked.onclose({ code: 4001 });
  await new Promise((r) => setImmediate(r));
  assert.equal(
    env.wsInstances.length,
    wsBeforeKick,
    'BUG-C2-1 regression: 4001 kick on valid session must NOT auto-reconnect'
  );
  assert.ok(
    env.elements.get('streamStatus').textContent.includes('已被管理员断开'),
    'kicked viewer must see admin-disconnected status'
  );

  // P2-C3 regression: After 4001 admin kick (manualReconnectRequired=true), tab-switch / online
  // events (onViewerForegroundOrOnline) MUST NOT auto-reconnect! Only explicit reconnectStream() clears it.
  const wsAfterKick = env.wsInstances.length;
  env.ctx.onViewerForegroundOrOnline();
  await new Promise((r) => setImmediate(r));
  assert.equal(
    env.wsInstances.length,
    wsAfterKick,
    'P2-C3 regression: tab-switch foreground event must NOT auto-reconnect an admin-kicked viewer'
  );
  env.ctx.reconnectStream();
  await new Promise((r) => setImmediate(r));
  assert.equal(
    env.wsInstances.length,
    wsAfterKick + 1,
    'explicit reconnectStream() must clear manualReconnectRequired latch and reconnect'
  );

  // Video PiP regression tests:
  // 1) Switching macOS Space / backgrounding tab while Video PiP is active MUST keep stream active
  //    (never send `viewer_visibility: false`), and leaving PiP while hidden MUST pause after 3s.
  // 2) Same-codec resolution changes while Video PiP is active MUST reuse the existing MediaSource /
  //    SourceBuffer instead of replacing `video.src` (prevents Chromium PiP compositor crash).
  // 3) Inside a Document PiP iframe (`?popup=1&doc_pip=1`), nested Video PiP buttons MUST be hidden
  //    and `toggleVideoPip()` MUST refuse to invoke `requestPictureInPicture()`.
  {
    const envPip = createDomEnv(viewerHtml, {
      search: '?popup=1&screen=window:59410',
      fetchImpl: async (url) => {
        if (url === '/api/auth/status') {
          return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    await envPip.ctx.checkAuth();
    const wsPip = envPip.wsInstances[envPip.wsInstances.length - 1];
    wsPip.onmessage({
      data: JSON.stringify({
        type: 'init',
        codec: 'avc1.42c01e',
        width: 836,
        height: 586,
        source: 'window:59410',
        target_screen: 'window:59410',
        epoch: 1,
        reset: true,
      }),
    });
    const sbBeforeResize = envPip.sourceBuffers.length;
    const videoEl = envPip.elements.get('screenVideo');
    envPip.ctx.document.pictureInPictureElement = videoEl;
    envPip.ctx.document.hidden = true;

    // Trigger visibilitychange while in Video PiP -> must NOT schedule viewer_visibility:false
    assert.equal(envPip.ctx.isVideoPipActive(), true, 'Video PiP must be detected as active');
    assert.equal(envPip.ctx.isViewerHidden(), false, 'Tab switch / Space switch during Video PiP must NOT treat viewer as hidden');
    for (const fn of envPip.docListeners.get('visibilitychange') || []) fn();
    for (const t of envPip.timers) {
      if (!t.cleared && !t.interval && t.ms === 3000) t.fn();
    }
    const pausedMsgs = wsPip.sent.filter((s) => typeof s === 'string' && s.includes('"viewer_visibility"') && s.includes('false'));
    assert.equal(pausedMsgs.length, 0, 'Video PiP active during document.hidden MUST NOT send viewer_visibility:false');

    // Same-codec resolution update while Video PiP is active -> MUST reuse existing SourceBuffer (no video.src swap)
    wsPip.onmessage({
      data: JSON.stringify({
        type: 'init',
        codec: 'avc1.42c01e',
        width: 1672,
        height: 1172,
        source: 'window:59410',
        target_screen: 'window:59410',
        epoch: 1,
        reset: false,
      }),
    });
    assert.equal(
      envPip.sourceBuffers.length,
      sbBeforeResize,
      'Same-codec resolution change during active Video PiP must reuse MediaSource/SourceBuffer instead of swapping video.src'
    );

    // Full-path in-PiP screen switch / reset: must soft-reset SourceBuffer via abort() instead of swapping video.src!
    const sbPip = envPip.sourceBuffers[envPip.sourceBuffers.length - 1];
    const abortsBefore = sbPip.aborted;
    wsPip.onmessage({
      data: JSON.stringify({
        type: 'init',
        codec: 'avc1.42c01e',
        width: 1024,
        height: 730,
        source: 'window:65151',
        target_screen: 'window:65151',
        epoch: 2,
        reset: true,
      }),
    });
    assert.equal(
      envPip.sourceBuffers.length,
      sbBeforeResize,
      'Epoch/reset switch during active Video PiP must reuse attached MediaSource instead of replacing video.src'
    );
    assert.ok(sbPip.aborted > abortsBefore, 'Full-path in-PiP timeline reset must call sb.abort()');

    // Exiting Video PiP while document is still hidden -> viewer becomes hidden and pauses after 3s
    envPip.ctx.document.pictureInPictureElement = null;
    assert.equal(envPip.ctx.isViewerHidden(), true, 'Exiting Video PiP while document.hidden must mark viewer hidden');
    envPip.ctx.syncViewerVisibilityState();
    for (const t of envPip.timers) {
      if (!t.cleared && !t.interval && t.ms === 3000) t.fn();
    }
    const pausedAfterLeave = wsPip.sent.filter((s) => typeof s === 'string' && s.includes('"viewer_visibility"') && s.includes('false'));
    assert.equal(pausedAfterLeave.length, 1, 'Leaving Video PiP while hidden must send viewer_visibility:false after 3s');

    // Document PiP iframe guard: nested Video PiP buttons must be hidden & blocked
    const envDocPip = createDomEnv(viewerHtml, {
      search: '?popup=1&doc_pip=1',
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ admin_logged_in: false, viewer_logged_in: false, viewer_enabled: false }),
      }),
    });
    assert.equal(envDocPip.elements.get('btnVideoPip').style.display, 'none', 'Document PiP iframe must hide #btnVideoPip');
    assert.equal(envDocPip.elements.get('fsBtnVideoPip').style.display, 'none', 'Document PiP iframe must hide #fsBtnVideoPip');
    let nestedPipCalled = false;
    envDocPip.elements.get('screenVideo').requestPictureInPicture = async () => { nestedPipCalled = true; };
    await envDocPip.ctx.toggleVideoPip();
    assert.equal(nestedPipCalled, false, 'toggleVideoPip() inside Document PiP iframe must never invoke requestPictureInPicture()');

    // Async MSE timing test: init segment arriving BEFORE sourceopen + backpressure while updating=true
    const envAsync = createDomEnv(viewerHtml, {
      asyncMse: true,
      fetchImpl: async (url) => {
        if (url === '/api/auth/status') {
          return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    await envAsync.ctx.checkAuth();
    const wsAsync = envAsync.wsInstances[envAsync.wsInstances.length - 1];
    wsAsync.onmessage({
      data: JSON.stringify({ type: 'init', codec: 'avc1.42c01e', width: 1280, height: 720, source: 'main', reset: true }),
    });
    wsAsync.onmessage({ data: new Uint8Array([0x01, 0x66, 0x74, 0x79, 0x70]).buffer });
    assert.equal(envAsync.sourceBuffers.length, 0, 'SourceBuffer must not exist before async sourceopen');
    envAsync.mediaSources[envAsync.mediaSources.length - 1].open();
    assert.equal(envAsync.sourceBuffers.length, 1, 'SourceBuffer created on async sourceopen');
    const asyncSb = envAsync.sourceBuffers[0];
    assert.equal(asyncSb.appended.length, 1, 'pendingInit must be appended immediately on sourceopen');
    assert.equal(asyncSb.updating, true, 'async SourceBuffer must stay updating until updateend');
    wsAsync.onmessage({ data: new Uint8Array([0x02, 0x6d, 0x6f, 0x6f, 0x66]).buffer });
    assert.equal(asyncSb.appended.length, 1, 'IDR must wait in sbQueue while SourceBuffer is updating');
    asyncSb.flushUpdateEnd();
    assert.equal(asyncSb.appended.length, 2, 'queued IDR must append on updateend');

    // Background decode-error recovery: tryRecoverMediaSource while hidden sets mseRecoverPending ->
    // returning to foreground (onViewerForegroundOrOnline) MUST reconnect instead of staying black!
    envAsync.ctx.document.hidden = true;
    const wsBeforeBgErr = envAsync.wsInstances.length;
    envAsync.ctx.tryRecoverMediaSource('bg-decode-err');
    for (const t of envAsync.timers) {
      if (!t.cleared && !t.interval && t.ms <= 2000) t.fn();
    }
    assert.equal(envAsync.wsInstances.length, wsBeforeBgErr, 'hidden tab must defer recovery reconnect');
    envAsync.ctx.document.hidden = false;
    envAsync.ctx.onViewerForegroundOrOnline();
    await new Promise((r) => setImmediate(r));
    assert.equal(envAsync.wsInstances.length, wsBeforeBgErr + 1, 'foreground return with mseRecoverPending must reconnect');

    // Fragment `#token=...` auto-login strips hash and POSTs /api/view/login without URL query leak
    let postedHashToken = null;
    createDomEnv(viewerHtml, {
      hash: '#token=frag-pass-999',
      fetchImpl: async (url, opts) => {
        if (url === '/api/view/login') {
          postedHashToken = JSON.parse(opts.body).token;
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        return { ok: true, status: 200, json: async () => ({ admin_logged_in: false, viewer_logged_in: false, viewer_enabled: true }) };
      },
    });
    await new Promise((r) => setImmediate(r));
    assert.equal(postedHashToken, 'frag-pass-999', '#token= fragment must POST /api/view/login');

    // Web client-cursor mode: hides server cursor in video and keeps client's own native cursor
    // visible without rendering a broken bitmap overlay; server-cursor mode hides local cursor
    // in remote control by default to avoid double cursors.
    const envCur = createDomEnv(viewerHtml, {
      fetchImpl: async (url) => {
        if (url === '/api/auth/status') {
          return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    const curStage = envCur.elements.get('viewerStage');
    const curVideo = envCur.elements.get('screenVideo');
    assert.ok(
      !viewerHtml.includes('id="remoteCursorOverlay"'),
      'viewer.html must not embed dead #remoteCursorOverlay img element'
    );
    curStage.clientWidth = 1000;
    curStage.clientHeight = 600;
    curVideo.clientWidth = 1000;
    curVideo.clientHeight = 600;
    curStage.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 600 });
    curVideo.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 600 });
    curVideo.videoWidth = 1000;
    curVideo.videoHeight = 500; // letterboxed: rw=1000, rh=500, cover scale=1.2
    await envCur.ctx.checkAuth();
    const wsCur = envCur.wsInstances[envCur.wsInstances.length - 1];

    // Simulate cursor_mode=true -> read-only keeps native local cursor visible
    wsCur.onmessage({ data: JSON.stringify({ type: 'cursor_mode', enabled: true }) });
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'read-only mode must keep local browser cursor visible');

    // Grant remote control while cursor_mode=true -> server cursor is hidden in video,
    // so client's own native cursor MUST stay visible (never hidden with cursor:none)
    wsCur.onmessage({ data: JSON.stringify({ type: 'control_state', granted: true }) });
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'client-cursor mode must keep client native cursor visible');
    assert.equal(envCur.elements.get('btnToggleLocalCursor').getAttribute('aria-pressed'), 'true', 'Web control must default to client cursor');

    // Disabling cursor_mode (server renders cursor in video) while local preference is still client ->
    // local cursor remains visible until user toggles to server cursor mode
    wsCur.onmessage({ data: JSON.stringify({ type: 'cursor_mode', enabled: false }) });
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'default client-cursor preference keeps local browser cursor visible');

    // User can explicitly toggle to server cursor (hides local browser cursor) & back to client cursor (persisted in localStorage)
    envCur.ctx.toggleControlLocalCursor();
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), true, 'toggleControlLocalCursor(server) must hide local browser cursor');
    assert.equal(envCur.ctx.localStorage.getItem('idis_ctrl_show_local_cursor_v1'), '0');
    envCur.ctx.toggleControlLocalCursor();
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'toggleControlLocalCursor(client) must re-show local browser cursor');
    assert.equal(envCur.ctx.localStorage.getItem('idis_ctrl_show_local_cursor_v1'), '1');

    // Switch to server cursor then exit remote control -> exiting remote control restores local browser cursor immediately
    envCur.ctx.toggleControlLocalCursor();
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), true);
    wsCur.onmessage({ data: JSON.stringify({ type: 'control_state', granted: false }) });
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'exiting remote control must restore local browser cursor');

    // Virtual display forces server-rendered cursor (forced=true): local cursor stays visible even when
    // the user previously preferred hiding the local cursor, and the toggle is locked with a clear label.
    wsCur.onmessage({ data: JSON.stringify({ type: 'control_state', granted: true }) });
    wsCur.onmessage({ data: JSON.stringify({ type: 'cursor_mode', enabled: false, forced: true }) });
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'virtual display forced server cursor must keep local cursor visible');
    assert.equal(envCur.elements.get('btnToggleLocalCursor').disabled, true, 'cursor toggle disabled while virtual display forces server cursor');
    assert.ok(envCur.elements.get('btnToggleLocalCursorLabel').textContent.includes('服务端渲染'), 'label must indicate forced server rendering');
    envCur.ctx.toggleControlLocalCursor();
    assert.equal(envCur.ctx.localStorage.getItem('idis_ctrl_show_local_cursor_v1'), '0', 'forced virtual display must not overwrite saved cursor pref');
    wsCur.onmessage({ data: JSON.stringify({ type: 'cursor_mode', enabled: true, forced: false }) });
    assert.equal(envCur.elements.get('btnToggleLocalCursor').disabled, false, 'returning to physical display re-enables cursor toggle');
    assert.equal(curStage.classList.contains('client-cursor-hide-local'), false, 'physical display restores saved client cursor pref');
    wsCur.onmessage({ data: JSON.stringify({ type: 'control_state', granted: false }) });

    // Fit vs Fill must operate via zoom scale (object-fit: contain + scale) so Fill mode is pannable!
    assert.equal(
      viewerHtml.includes('.viewer-stage.fill video { object-fit: cover'),
      false,
      'viewer.html must NOT use un-pannable CSS object-fit: cover for fill mode'
    );
    envCur.ctx.toggleFit();
    assert.equal(curStage.classList.contains('fill'), true, 'toggleFit() enters fill mode');
    assert.equal(curStage.classList.contains('zoomed'), true, 'fill mode with mismatched aspect ratio must zoom > 100%');
    assert.equal(envCur.elements.get('btnZoomReset').textContent, '120%', 'fill mode cover scale must match 600/500 = 120%');
    assert.ok(curVideo.style.transform.includes('scale(1.2000)'), `fill mode must apply transform scale, got ${curVideo.style.transform}`);
    envCur.ctx.toggleFit();
    assert.equal(curStage.classList.contains('fill'), false, 'second toggleFit() returns to fit mode');
    assert.equal(curStage.classList.contains('zoomed'), false, 'fit mode resets zoom to 100%');
    assert.equal(envCur.elements.get('btnZoomReset').textContent, '100%');
    assert.equal(curVideo.style.transform, '');

    // Floating HUD & collapsed pull pill must dock to left/right edge (never top-center notch area)
    // and auto-snap to nearest left/right edge when repositioned.
    assert.equal(
      /\.fs-hud-pull\s*\{[^}]*left:\s*50%/.test(viewerHtml),
      false,
      '.fs-hud-pull must NOT be pinned to top-center (left: 50%) where phone notches block it'
    );
    const curHud = envCur.elements.get('fsHud');
    const curPull = envCur.elements.get('fsHudPull');
    curHud.getBoundingClientRect = () => ({ left: 952, top: 160, width: 320, height: 40 });
    curPull.getBoundingClientRect = () => ({ left: 1244, top: 160, width: 28, height: 22 });
    envCur.ctx.enterPageFullscreen();
    envCur.ctx.setFsHudPositionPx(120, 260);
    assert.equal(curHud.style.left, '8px', 'dragging HUD to left half must snap to left edge');
    assert.equal(curPull.style.left, '8px', 'collapsed pull pill must snap to matching left edge');
    assert.equal(curHud.classList.contains('hud-side-left'), true);
    envCur.ctx.setFsHudPositionPx(820, 400);
    assert.equal(curHud.style.left, `${1280 - 320 - 8}px`, 'dragging HUD to right half must snap to right edge');
    assert.equal(curPull.style.left, `${1280 - 28 - 8}px`, 'collapsed pull pill must snap to matching right edge');
    assert.equal(curHud.classList.contains('hud-side-right'), true);
    envCur.ctx.resetFsHudPosition();
    assert.equal(curHud.style.left, '');
    assert.equal(curHud.classList.contains('hud-side-right'), false);
    envCur.ctx.exitPageFullscreen();

    // Unified viewer screen switcher: hidden for regular viewer, visible for preview/admin,
    // deduplicates `independent`, and sends per-viewer `switch_screen` over WS (NEVER mutates global settings)
    assert.equal(
      envCur.elements.get('viewerScreenSelect').classList.contains('hidden'),
      true,
      'regular viewer must keep #viewerScreenSelect hidden'
    );
    let globalSettingsCalled = false;
    const envPvSw = createDomEnv(viewerHtml, {
      fetchImpl: async (url) => {
        if (url === '/api/admin/settings') globalSettingsCalled = true;
        if (url === '/api/auth/status') {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ...authReply,
              viewer_logged_in: true,
              viewer_approved: true,
              viewer_is_preview: true,
              can_switch_screen: true,
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    await envPvSw.ctx.checkAuth();
    const wsPvSw = envPvSw.wsInstances[envPvSw.wsInstances.length - 1];
    wsPvSw.onopen();
    assert.ok(
      wsPvSw.sent.some((s) => typeof s === 'string' && s.includes('"list_screens"')),
      'preview/admin viewer must request list_screens on WS open'
    );
    wsPvSw.onmessage({
      data: JSON.stringify({
        type: 'screens_list',
        supports_independent: true,
        screens: [
          { id: 'main', kind: 'main', name: '电脑主屏幕', width: 1920, height: 1080 },
          { id: 'independent', kind: 'web', name: '独立网页副屏', width: 1280, height: 720 },
          { id: 'display:2', kind: 'display', name: 'Studio Display', width: 2560, height: 1440 },
          { id: 'vd:1', kind: 'virtual', name: '隐藏屏', width: 1280, height: 720 },
        ],
        windows: [{ id: 88, app: 'Safari', title: 'Docs', width: 1000, height: 700 }],
      }),
    });
    const pvSel = envPvSw.elements.get('viewerScreenSelect');
    assert.equal(pvSel.classList.contains('hidden'), false, 'preview viewer must show #viewerScreenSelect');
    const allOptVals = [];
    for (const og of pvSel.children) {
      for (const opt of og.children) allOptVals.push(opt.value);
    }
    assert.equal(
      allOptVals.filter((v) => v === 'independent').length,
      1,
      'viewer screen selector must NEVER duplicate `independent`'
    );
    assert.ok(allOptVals.includes('display:2') && allOptVals.includes('vd:1') && allOptVals.includes('window:88'));
    pvSel.value = 'display:2';
    envPvSw.ctx.onViewerScreenSelectChange(pvSel);
    assert.ok(
      wsPvSw.sent.some((s) => typeof s === 'string' && s.includes('"switch_screen"') && s.includes('"display:2"')),
      'changing #viewerScreenSelect must send per-viewer WS switch_screen'
    );
    assert.equal(globalSettingsCalled, false, 'viewer screen switch must NEVER mutate global /api/admin/settings');
  }

  // P2-C5 regression: Pending mseRecoverTimer MUST be cancelled by terminal 4001/4002 close
  // and must NEVER override manualReconnectRequired!
  const envMseKick = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envMseKick.ctx.checkAuth();
  const wsMse = envMseKick.wsInstances[envMseKick.wsInstances.length - 1];
  const timersBeforeMse = envMseKick.timers.length;
  envMseKick.ctx.tryRecoverMediaSource('test-err');
  const recoverTimer = envMseKick.timers.slice(timersBeforeMse).find((t) => !t.cleared && !t.interval);
  assert.ok(recoverTimer, 'tryRecoverMediaSource must arm mseRecoverTimer');
  const wsCountBefore4002 = envMseKick.wsInstances.length;
  await wsMse.onclose({ code: 4002 });
  assert.equal(recoverTimer.cleared, true, 'P2-C5: 4002 lock close must cancel pending mseRecoverTimer');
  // Even if callback somehow fires late, manualReconnectRequired guard must prevent reconnect
  recoverTimer.fn();
  await new Promise((r) => setImmediate(r));
  assert.equal(envMseKick.wsInstances.length, wsCountBefore4002, 'P2-C5: late mseRecoverTimer must not override 4002');

  // P2-C1 regression: Opening /view while host_lock_disconnect_blocked=true must latch manualReconnectRequired
  // with ZERO WebSocket connect or reconnect timer loop!
  const envLocked = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ...authReply,
            viewer_logged_in: true,
            viewer_approved: true,
            host_lock_disconnect_blocked: true,
          }),
        };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envLocked.ctx.checkAuth();
  assert.equal(envLocked.wsInstances.length, 0, 'P2-C1: locked host must not open looping WS');
  assert.ok(
    envLocked.elements.get('streamStatus').textContent.includes('主机已锁屏'),
    'P2-C1: locked host must show lock-disconnect message'
  );

  // P1-B2 regression: P2P child receiving relayed init with SAME width/height/codec but BUMPED epoch
  // MUST reset MediaSource (preventing tfdt=0 self-deletion freeze)!
  const envP2pEpoch = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envP2pEpoch.ctx.checkAuth();
  const wsEp = envP2pEpoch.wsInstances[envP2pEpoch.wsInstances.length - 1];
  wsEp.onmessage({
    data: JSON.stringify({ type: 'init', codec: 'avc1.42c01e', width: 1280, height: 720, source: 'ipad', epoch: 1, reset: true }),
  });
  const sbBeforeEpoch = envP2pEpoch.sourceBuffers.length;
  vm.runInContext('p2pActive = true;', envP2pEpoch.ctx);
  // Relayed P2P init (fromP2p = true) with identical 1280x720 + avc1.42c01e, but epoch: 2!
  const init2Json = JSON.stringify({ type: 'init', codec: 'avc1.42c01e', width: 1280, height: 720, source: 'main', epoch: 2, reset: true });
  envP2pEpoch.ctx.handleStreamMeta(JSON.parse(init2Json), init2Json, true);
  assert.equal(
    envP2pEpoch.sourceBuffers.length,
    sbBeforeEpoch + 1,
    'P1-B2: P2P child must reset MediaSource on same-dims/same-codec epoch change'
  );

  // Iter-6 P1-B2 regression: host_lock { locked: true } must clear lastMediaPayload so seedP2pChild
  // NEVER relays a stale pre-lock IDR via msgType=6!
  vm.runInContext('lastMediaPayload = new Uint8Array([0x02, 1, 2, 3]);', envP2pEpoch.ctx);
  wsEp.onmessage({ data: JSON.stringify({ type: 'host_lock', locked: true }) });
  assert.equal(
    vm.runInContext('lastMediaPayload === null', envP2pEpoch.ctx),
    true,
    'Iter-6 P1-B2: host_lock(true) must clear lastMediaPayload to prevent P2P pre-lock frame leak'
  );

  // Iter-6 P2-C1 regression: Aborting requestViewerApproval via viewerLogout() followed immediately
  // by a second approval request MUST NOT have its in-flight flag / button clobbered by the first finally!
  let resolveAppr1 = null;
  let apprCalls = 0;
  let apprAborted = false;
  const envApprAbort = createDomEnv(viewerHtml, {
    fetchImpl: async (url, opts) => {
      if (url === '/api/auth/status') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ...authReply,
            viewer_logged_in: true,
            web_require_approval: true,
            viewer_approved: false,
          }),
        };
      }
      if (url === '/api/view/request-approval') {
        apprCalls += 1;
        if (apprCalls === 1) {
          if (opts?.signal) opts.signal.addEventListener('abort', () => { apprAborted = true; });
          return new Promise((res) => { resolveAppr1 = res; });
        }
        return new Promise(() => {});
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envApprAbort.ctx.checkAuth();
  assert.equal(apprCalls, 1);
  // Logout aborts ctrl1 and resets viewerApprovalInFlight immediately
  const logoutP = envApprAbort.ctx.viewerLogout();
  assert.equal(apprAborted, true, 'Iter-6 P2-C1: viewerLogout must abort pending AbortController');
  await logoutP;
  // User immediately re-triggers approval (ctrl2 in flight) BEFORE ctrl1 promise settles
  const p2 = envApprAbort.ctx.requestViewerApproval(true);
  assert.equal(vm.runInContext('viewerApprovalInFlight', envApprAbort.ctx), true);
  // Now resolve stale ctrl1: its finally MUST NOT clobber ctrl2's viewerApprovalInFlight / btn.disabled!
  resolveAppr1({ ok: false, status: 401, json: async () => ({ error: 'aborted' }) });
  await new Promise((r) => setImmediate(r));
  assert.equal(
    vm.runInContext('viewerApprovalInFlight', envApprAbort.ctx),
    true,
    'Iter-6 P2-C1: stale aborted approval finally must NOT clobber newer approval in-flight state'
  );
  assert.equal(
    envApprAbort.elements.get('btnRetryApproval').disabled,
    true,
    'Iter-6 P2-C1: stale aborted approval finally must NOT re-enable retry button during active approval'
  );
  void p2;

  // Iter-7 P2-C4 regression: When /api/view/request-approval returns 401 Unauthorized (e.g. token rotated
  // or session revoked while waiting), viewer.html MUST call checkAuth() and return to secViewLogin!
  let auth401LoggedIn = true;
  const envAppr401 = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ...authReply,
            viewer_logged_in: auth401LoggedIn,
            web_require_approval: true,
            viewer_approved: false,
          }),
        };
      }
      if (url === '/api/view/request-approval') {
        auth401LoggedIn = false;
        return { ok: false, status: 401, json: async () => ({ ok: false, error: '会话已失效，请重新登录' }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envAppr401.ctx.checkAuth();
  await new Promise((r) => setImmediate(r));
  assert.equal(
    envAppr401.elements.get('secViewLogin').classList.contains('hidden'),
    false,
    'Iter-7 P2-C4: 401 from /api/view/request-approval must transition back to secViewLogin'
  );
  assert.equal(
    envAppr401.elements.get('secViewApproval').classList.contains('hidden'),
    true,
    'Iter-7 P2-C4: secViewApproval must be hidden after 401 transition to secViewLogin'
  );

  // P1-C1 regression: Stale async 4001 onclose resolving AFTER user already called reconnectStream()
  // must NOT clobber the newer WS session or latch manualReconnectRequired!
  let resolveSlowAuth = null;
  const envRace = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        if (resolveSlowAuth === 'armed') {
          return new Promise((res) => {
            resolveSlowAuth = () => res({ ok: true, status: 200, json: async () => authReply });
          });
        }
        return { ok: true, status: 200, json: async () => authReply };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envRace.ctx.checkAuth();
  const staleWs = envRace.wsInstances[envRace.wsInstances.length - 1];
  resolveSlowAuth = 'armed';
  const closePromise = staleWs.onclose({ code: 4001 });
  // While staleWs.onclose is suspended on `await api('/api/auth/status')`, user reconnects!
  const finishSlow = resolveSlowAuth;
  resolveSlowAuth = null;
  envRace.ctx.reconnectStream();
  await new Promise((r) => setImmediate(r));
  const newWsCount = envRace.wsInstances.length;
  // Now let the stale onclose fetch resolve: it MUST see streamGen !== myGen and exit cleanly!
  finishSlow();
  await closePromise;
  assert.equal(envRace.wsInstances.length, newWsCount, 'stale 4001 must not affect newer WS');
  assert.ok(
    !envRace.elements.get('streamStatus').textContent.includes('已被管理员断开'),
    'P1-C1 regression: stale 4001 async onclose must NOT overwrite status of fresh stream'
  );

  // GAP-C: visibilitychange 3s pause/resume + skip pause when relaying to P2P children
  const envVis = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envVis.ctx.checkAuth();
  const wsVis = envVis.wsInstances[envVis.wsInstances.length - 1];
  wsVis.onopen();
  wsVis.sent.length = 0;
  envVis.ctx.document.hidden = true;
  for (const fn of envVis.docListeners.get('visibilitychange') || []) fn();
  const hideTimer = envVis.timers.find((t) => !t.cleared && t.ms === 3000);
  assert.ok(hideTimer, 'hiding tab must arm 3000ms pause timer');
  hideTimer.fn();
  assert.ok(
    wsVis.sent.some((m) => typeof m === 'string' && m.includes('"viewer_visibility"') && m.includes('false')),
    '3s hidden timer must send viewer_visibility=false'
  );
  // Returning to foreground sends viewer_visibility=true + need_idr
  wsVis.sent.length = 0;
  envVis.ctx.document.hidden = false;
  for (const fn of envVis.docListeners.get('visibilitychange') || []) fn();
  assert.ok(
    wsVis.sent.some((m) => typeof m === 'string' && m.includes('"viewer_visibility"') && m.includes('true')),
    'showing tab must send viewer_visibility=true'
  );
  assert.ok(
    wsVis.sent.some((m) => typeof m === 'string' && m.includes('"need_idr"')),
    'showing tab after hidden pause must request fresh IDR'
  );
  // If viewer is actively relaying to a P2P child, hiding tab must NOT pause server push!
  vm.runInContext('p2pChildren.set(99, { pc: null, dc: null });', envVis.ctx);
  wsVis.sent.length = 0;
  envVis.ctx.document.hidden = true;
  for (const fn of envVis.docListeners.get('visibilitychange') || []) fn();
  const hideTimerRelay = [...envVis.timers].reverse().find((t) => !t.cleared && t.ms === 3000);
  if (hideTimerRelay) hideTimerRelay.fn();
  assert.equal(
    wsVis.sent.some((m) => typeof m === 'string' && m.includes('"viewer_visibility"') && m.includes('false')),
    false,
    'P2P relay parent must NOT send viewer_visibility=false while serving P2P children'
  );

  // GAP-C: P2P 3-chunk binary reassembly (onP2pDataMessage) + p2p_parent_lost fallback
  wsVis.onmessage({
    data: JSON.stringify({ type: 'init', codec: 'avc1.42c01e', width: 1280, height: 720, source: 'main', reset: true }),
  });
  wsVis.onmessage({ data: new Uint8Array([0x01, 0, 0, 0, 1, 0x66, 0x74, 0x79, 0x70]).buffer });
  const sbP2p = envVis.sourceBuffers[envVis.sourceBuffers.length - 1];
  const beforeP2p = sbP2p.appended.length;
  // Build 3 chunks for msgType=2 (IDR), seq=7 with 9-byte header: [msgType(1B), seq(u32BE), chunkIdx(u16BE), chunkCount(u16BE)]
  const makeP2pChunk = (seq, idx, total, body) => {
    const buf = new Uint8Array(9 + body.length);
    buf[0] = 2;
    buf[1] = (seq >>> 24) & 0xff;
    buf[2] = (seq >>> 16) & 0xff;
    buf[3] = (seq >>> 8) & 0xff;
    buf[4] = seq & 0xff;
    buf[5] = (idx >> 8) & 0xff;
    buf[6] = idx & 0xff;
    buf[7] = (total >> 8) & 0xff;
    buf[8] = total & 0xff;
    buf.set(body, 9);
    return buf.buffer;
  };
  // Arm P2P parent assignment (`p2pParentId = 42`) so 3-chunk IDR promotes `p2pActive = true`
  vm.runInContext('p2pParentId = 42;', envVis.ctx);
  envVis.ctx.onP2pDataMessage(makeP2pChunk(7, 0, 3, [1, 2, 3]), 42);
  envVis.ctx.onP2pDataMessage(makeP2pChunk(7, 1, 3, [4, 5, 6]), 42);
  assert.equal(sbP2p.appended.length, beforeP2p, 'incomplete 2/3 P2P frame must not append yet');
  envVis.ctx.onP2pDataMessage(makeP2pChunk(7, 2, 3, [7, 8, 9]), 42);
  assert.equal(sbP2p.appended.length, beforeP2p + 1, 'completed 3/3 P2P IDR frame must reassemble and append');
  assert.deepEqual([...sbP2p.appended[sbP2p.appended.length - 1]], [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  assert.ok(
    wsVis.sent.some((m) => typeof m === 'string' && m.includes('"p2p_active"') && m.includes('42')),
    'completed P2P IDR from assigned parent must announce p2p_active over WS'
  );
  // p2p_parent_lost must re-arm mseAwaitingIdr so a stale WS P-frame is dropped!
  wsVis.onmessage({ data: JSON.stringify({ type: 'p2p_parent_lost' }) });
  const afterLostCount = sbP2p.appended.length;
  wsVis.onmessage({ data: new Uint8Array([0x03, 9, 9, 9]).buffer });
  assert.equal(sbP2p.appended.length, afterLostCount, 'p2p_parent_lost must re-arm mseAwaitingIdr and drop P-frame');

  // QuotaExceededError recovery (fresh isolated env): kind===1 init segment preserved & need_idr sent
  const envQ = createDomEnv(viewerHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/auth/status') {
        return { ok: true, status: 200, json: async () => ({ ...authReply, viewer_logged_in: true, viewer_approved: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envQ.ctx.checkAuth();
  const wsQuota = envQ.wsInstances[envQ.wsInstances.length - 1];
  wsQuota.onmessage({
    data: JSON.stringify({ type: 'init', codec: 'avc1.42c01e', width: 1280, height: 720, source: 'main', reset: true }),
  });
  const sbQuota = envQ.sourceBuffers[envQ.sourceBuffers.length - 1];
  let removeCalled = false;
  envQ.elements.get('screenVideo').buffered = { length: 1, start: () => 0, end: () => 5.0 };
  sbQuota.remove = () => { removeCalled = true; };
  let threwOnce = false;
  const origAppend = sbQuota.appendBuffer.bind(sbQuota);
  sbQuota.appendBuffer = (buf) => {
    if (!threwOnce) {
      threwOnce = true;
      const e = new Error('quota');
      e.name = 'QuotaExceededError';
      throw e;
    }
    return origAppend(buf);
  };
  wsQuota.onmessage({ data: new Uint8Array([0x01, 0, 0, 0, 1, 0x66, 0x74, 0x79, 0x70]).buffer });
  assert.equal(removeCalled, true, 'QuotaExceededError must trim SourceBuffer');
  assert.ok(
    wsQuota.sent.some((m) => typeof m === 'string' && m.includes('need_idr')),
    'QuotaExceededError must request fresh IDR'
  );

  // Mobile touch remote-control coordinate accuracy + soft keyboard dock tests
  wsQuota.onmessage({
    data: JSON.stringify({ type: 'control_state', granted: true, can_self_toggle_control: true, can_send_sas: false }),
  });
  const stageEl = envQ.elements.get('viewerStage');
  const videoEl = envQ.elements.get('screenVideo');
  // Simulate video shifted inside stage (e.g. mobile portrait flexbox letterbox + scroll offset)
  videoEl.videoWidth = 1920;
  videoEl.videoHeight = 1080;
  videoEl.getBoundingClientRect = () => ({ left: 20, top: 100, width: 320, height: 320 });
  // Inside 320x320 box with 16:9 contain video: rw=320, rh=180, top=100+(320-180)/2=170.
  // Tapping (180, 260) is exact center (0.5, 0.5)!
  const ptCenter = envQ.ctx.clientToNormalizedVideo(180, 260, false);
  assert.ok(ptCenter && Math.abs(ptCenter.x - 0.5) < 0.001 && Math.abs(ptCenter.y - 0.5) < 0.001,
    `clientToNormalizedVideo must map video.getBoundingClientRect() + contain letterbox accurately; got ${JSON.stringify(ptCenter)}`);
  wsQuota.sent.length = 0;
  const tsListeners = stageEl._listeners.get('touchstart') || [];
  const teListeners = stageEl._listeners.get('touchend') || [];
  for (const fn of tsListeners) {
    fn({ target: stageEl, touches: [{ clientX: 180, clientY: 260 }], preventDefault: () => {} });
  }
  for (const fn of teListeners) {
    fn({ type: 'touchend', target: stageEl, touches: [], changedTouches: [{ clientX: 180, clientY: 260 }], preventDefault: () => {} });
  }
  assert.ok(
    wsQuota.sent.some((m) => typeof m === 'string' && m.includes('"kind":"down"') && m.includes('"x":0.5'))
      && wsQuota.sent.some((m) => typeof m === 'string' && m.includes('"kind":"up"') && m.includes('"x":0.5')),
    `Mobile 1-finger tap while controlling must send accurate down+up at (0.5, 0.5); sent=${JSON.stringify(wsQuota.sent)}`
  );
  // Mobile keyboard dock summon + movable/top-bottom toggle + fullscreen preservation on drag + text send + empty Backspace
  envQ.ctx.enterPageFullscreen();
  assert.equal(envQ.ctx.document.body.classList.contains('page-fullscreen'), true, 'enterPageFullscreen must set body.page-fullscreen');
  envQ.ctx.toggleMobileKeyboard();
  const kbdDock = envQ.elements.get('mobileKbdDock');
  assert.equal(kbdDock.classList.contains('hidden'), false, 'toggleMobileKeyboard must open mobileKbdDock');
  assert.equal(kbdDock.classList.contains('dock-top'), false, 'mobileKbdDock starts docked at bottom by default');
  assert.equal(envQ.elements.get('btnMobileKbdPos').textContent, '移至顶部', 'bottom-docked keyboard must offer 移至顶部');
  assert.equal(envQ.elements.get('btnMobileKbdPosIcon').getAttribute('href'), '#vi-arrow-up', 'bottom-docked keyboard must use arrow-up SVG icon');
  envQ.ctx.toggleMobileKeyboardPosition();
  assert.equal(kbdDock.classList.contains('dock-top'), true, 'toggleMobileKeyboardPosition must switch mobileKbdDock to top');
  assert.equal(kbdDock.style.bottom, 'auto', 'top-docked mobileKbdDock must release bottom anchor');
  assert.equal(envQ.elements.get('btnMobileKbdPos').textContent, '移至底部', 'top-docked keyboard must offer 移至底部');
  assert.equal(envQ.elements.get('btnMobileKbdPosIcon').getAttribute('href'), '#vi-arrow-down', 'top-docked keyboard must use arrow-down SVG icon');
  // UX-3 (TLA+ HudAndKbdDockNeverOverlap): top-docked keyboard moves #fsHud to bottom so dock never covers HUD
  assert.equal(envQ.elements.get('fsHud').classList.contains('hud-bottom'), true, 'top-docked mobileKbdDock must move fsHud to bottom');
  // Custom mid-screen drag must switch to floating mode, clamp safely, and preserve page-fullscreen even if native fullscreen drops
  envQ.ctx.setMobileKeyboardCustomTop(320, false);
  assert.equal(kbdDock.classList.contains('dock-floating'), true, 'dragging mid-screen must place mobileKbdDock in floating mode');
  assert.equal(kbdDock.classList.contains('dock-top'), false, 'floating mobileKbdDock must not have dock-top class');
  envQ.ctx.onNativeFullscreenChange();
  assert.equal(
    envQ.ctx.document.body.classList.contains('page-fullscreen'),
    true,
    'browser native fullscreen drop while mobileKbdDock is open/dragged MUST preserve body.page-fullscreen'
  );
  // Edge snap near top snaps cleanly back to top dock; toggling again returns to bottom
  envQ.ctx.setMobileKeyboardCustomTop(4, true);
  assert.equal(kbdDock.classList.contains('dock-top'), true, 'dragging near top edge must snap to dock-top');
  assert.equal(envQ.elements.get('fsHud').classList.contains('hud-bottom'), true, 'snapping dock to top must keep fsHud at bottom');
  envQ.ctx.toggleMobileKeyboardPosition();
  assert.equal(kbdDock.classList.contains('dock-top'), false, 'toggling from dock-top must return to bottom dock');
  assert.equal(kbdDock.classList.contains('dock-floating'), false, 'bottom dock must clear dock-floating');
  assert.equal(envQ.elements.get('fsHud').classList.contains('hud-bottom'), false, 'bottom dock must restore fsHud to top');
  // UX-4 (TLA+ EscHintMatchesLocalExitBehavior): while controlling, #fsBtnFullscreen must NOT mislead with "(Esc)"
  assert.equal(envQ.ctx.document.body.classList.contains('remote-control-active'), true, 'body must have remote-control-active class while controlling');
  assert.equal(envQ.elements.get('fsBtnFullscreen').textContent, '退出全屏', 'fsBtnFullscreen must hide (Esc) hint while remote control forwards Esc');
  // Mutual exclusion: while remote control is active, zoom & fit controls are hidden, pinch/step/dblclick/fit are blocked,
  // and mid-screen pointer events do NOT pop up #fsHud over the remote desktop.
  assert.equal(envQ.elements.get('viewerZoomGroup').classList.contains('hidden'), true, 'viewerZoomGroup must hide while controlling');
  assert.equal(envQ.elements.get('fsZoomGroup').classList.contains('hidden'), true, 'fsZoomGroup must hide while controlling');
  assert.equal(envQ.elements.get('btnToggleFit').classList.contains('hidden'), true, 'btnToggleFit must hide while controlling');
  assert.equal(envQ.elements.get('fsBtnToggleFit').classList.contains('hidden'), true, 'fsBtnToggleFit must hide while controlling');
  envQ.ctx.stepViewZoom(0.5);
  assert.equal(envQ.elements.get('btnZoomReset').textContent, '100%', 'stepViewZoom must be blocked while controlling');
  envQ.ctx.toggleFit();
  assert.equal(stageEl.classList.contains('fill'), false, 'toggleFit must be blocked while controlling');
  const fsHudEl = envQ.elements.get('fsHud');
  fsHudEl.classList.add('idle');
  envQ.ctx.wakeFsHud({ clientX: 600, clientY: 220 });
  assert.equal(fsHudEl.classList.contains('idle'), true, 'mid-screen pointer move while controlling must NOT wake fsHud');
  envQ.ctx.wakeFsHud({ clientX: 1270, clientY: 220 });
  assert.equal(fsHudEl.classList.contains('idle'), false, 'docked right-edge hover must wake fsHud');
  const dblListeners = stageEl._listeners.get('dblclick') || [];
  for (const fn of dblListeners) {
    fn({ target: stageEl, preventDefault: () => {} });
  }
  assert.equal(envQ.ctx.document.body.classList.contains('page-fullscreen'), true, 'dblclick while controlling must NOT exit fullscreen');
  assert.equal(typeof envQ.ctx.toggleVideoPip, 'function', 'viewer.html must expose toggleVideoPip for native PiP mini window');
  assert.ok(envQ.elements.has('btnVideoPip') && envQ.elements.has('fsBtnVideoPip'), 'viewer.html must include video PiP buttons');
  const tmListeners = stageEl._listeners.get('touchmove') || [];
  // 2-finger parallel swipe while controlling MUST send remote wheel scroll events (NOT zoom-lock toast, NOT page zoom, NOT accidental click!)
  wsQuota.sent.length = 0;
  const toastStackEl = envQ.elements.get('toastStack');
  const prevToastCount = toastStackEl ? toastStackEl.children.length : 0;
  for (const fn of tsListeners) {
    fn({ target: stageEl, touches: [{ clientX: 140, clientY: 260 }, { clientX: 220, clientY: 260 }], preventDefault: () => {} });
  }
  for (const fn of tmListeners) {
    fn({ target: stageEl, touches: [{ clientX: 140, clientY: 180 }, { clientX: 220, clientY: 180 }], preventDefault: () => {} });
  }
  for (const fn of teListeners) {
    fn({ type: 'touchend', target: stageEl, touches: [], changedTouches: [{ clientX: 220, clientY: 180 }], preventDefault: () => {} });
  }
  const scrollSent = wsQuota.sent.map((s) => JSON.parse(s));
  const wheelMsg = scrollSent.find((m) => m.type === 'input' && m.kind === 'wheel');
  assert.ok(wheelMsg && wheelMsg.dy < 0, `2-finger upward swipe in control mode must send negative dy wheel scroll: ${JSON.stringify(scrollSent)}`);
  assert.equal(scrollSent.some((m) => m.type === 'input' && (m.kind === 'down' || m.kind === 'up')), false, '2-finger scroll must not emit spurious tap click');
  assert.equal(envQ.elements.get('btnZoomReset').textContent, '100%', '2-finger scroll in control mode must keep page zoom locked at 100%');
  if (toastStackEl) {
    assert.equal(toastStackEl.children.length, prevToastCount, '2-finger parallel scroll in control mode must NOT show zoom-lock toast');
  }
  // Pure 2-finger pinch (spreading apart with 0 midpoint translation) MUST stay blocked at 100% and NOT send wheel
  wsQuota.sent.length = 0;
  for (const fn of tsListeners) {
    fn({ target: stageEl, touches: [{ clientX: 100, clientY: 200 }, { clientX: 200, clientY: 200 }], preventDefault: () => {} });
  }
  for (const fn of tmListeners) {
    fn({ target: stageEl, touches: [{ clientX: 50, clientY: 200 }, { clientX: 250, clientY: 200 }], preventDefault: () => {} });
  }
  for (const fn of teListeners) {
    fn({ type: 'touchend', target: stageEl, touches: [], changedTouches: [{ clientX: 250, clientY: 200 }], preventDefault: () => {} });
  }
  assert.equal(envQ.elements.get('btnZoomReset').textContent, '100%', '2-finger pinch zoom must be mutually exclusive with remote control');
  assert.equal(wsQuota.sent.map((s) => JSON.parse(s)).some((m) => m.type === 'input' && m.kind === 'wheel'), false, 'pure 2-finger pinch must not send bogus wheel scroll');
  // Collapsed #fsHudPull must be minimal icon-only (no "控制栏" text)
  assert.ok(
    viewerHtml.includes('id="fsHudPull"') && !viewerHtml.includes('⋯ 控制栏'),
    'collapsed #fsHudPull must be minimal icon-only without "控制栏" text'
  );
  // Pause/exit remote control -> page zoom/fit controls & 2-finger pinch immediately become available
  wsQuota.onmessage({ data: JSON.stringify({ type: 'control_state', granted: false, can_self_toggle: true }) });
  assert.equal(envQ.ctx.document.body.classList.contains('remote-control-active'), false, 'body must clear remote-control-active when control is exited');
  assert.equal(envQ.elements.get('fsBtnFullscreen').textContent, '退出全屏 (Esc)', 'fsBtnFullscreen must restore (Esc) hint when control is exited');
  assert.equal(envQ.elements.get('viewerZoomGroup').classList.contains('hidden'), false, 'viewerZoomGroup must reappear when control is exited');
  assert.equal(envQ.elements.get('btnToggleFit').classList.contains('hidden'), false, 'btnToggleFit must reappear when control is exited');
  // Fullscreen annotation mode: mid-screen pointer/touch events must NOT wake collapsed #fsHud,
  // while explicit #fsHudPull / wakeFsHud(true) wakes it cleanly.
  envQ.ctx.document.body.classList.add('annotate-active');
  envQ.ctx.collapseFsHud();
  assert.equal(fsHudEl.classList.contains('idle'), true, 'collapseFsHud must collapse #fsHud to idle during fullscreen annotate-active mode');
  envQ.ctx.wakeFsHud({ clientX: 600, clientY: 220 });
  assert.equal(fsHudEl.classList.contains('idle'), true, 'mid-screen pointer event in fullscreen annotate-active mode must NOT wake collapsed #fsHud');
  envQ.ctx.wakeFsHud({ touches: [{ clientX: 600, clientY: 220 }] });
  assert.equal(fsHudEl.classList.contains('idle'), true, 'mid-screen touch event in fullscreen annotate-active mode must NOT wake collapsed #fsHud');
  envQ.ctx.wakeFsHud(true);
  assert.equal(fsHudEl.classList.contains('idle'), false, 'explicit #fsHudPull / wakeFsHud(true) must wake #fsHud cleanly in fullscreen annotate-active mode');
  envQ.ctx.document.body.classList.remove('annotate-active');
  for (const fn of tsListeners) {
    fn({ target: stageEl, touches: [{ clientX: 100, clientY: 200 }, { clientX: 200, clientY: 200 }], preventDefault: () => {} });
  }
  for (const fn of tmListeners) {
    fn({ target: stageEl, touches: [{ clientX: 50, clientY: 200 }, { clientX: 250, clientY: 200 }], preventDefault: () => {} });
  }
  for (const fn of teListeners) {
    fn({ type: 'touchend', target: stageEl, touches: [], changedTouches: [{ clientX: 250, clientY: 200 }], preventDefault: () => {} });
  }
  assert.notEqual(envQ.elements.get('btnZoomReset').textContent, '100%', '2-finger pinch zoom must work after exiting/pausing remote control');
  // Re-entering remote control auto-resets zoom back to 100% and hides zoom controls cleanly
  wsQuota.onmessage({ data: JSON.stringify({ type: 'control_state', granted: true, can_self_toggle: true }) });
  assert.equal(envQ.elements.get('btnZoomReset').textContent, '100%', 're-entering remote control must reset page zoom to 100%');
  assert.equal(envQ.elements.get('viewerZoomGroup').classList.contains('hidden'), true, 'viewerZoomGroup must hide again when re-entering control');
  envQ.ctx.toggleMobileKeyboard();
  const kbdInp = envQ.elements.get('mobileKbdInput');
  kbdInp.value = '你好';
  wsQuota.sent.length = 0;
  envQ.ctx.sendRemoteTextInput('mobileKbdInput', true);
  assert.ok(
    wsQuota.sent.some((m) => typeof m === 'string' && m.includes('"kind":"key_text"') && m.includes('你好')),
    'sendRemoteTextInput must emit key_text from mobileKbdInput'
  );
  assert.equal(kbdInp.value, '', 'mobileKbdInput must clear after sending');
  wsQuota.sent.length = 0;
  envQ.ctx.onRemoteTextKeydown({ key: 'Backspace', isComposing: false, keyCode: 8, preventDefault: () => {} }, 'mobileKbdInput');
  assert.ok(
    wsQuota.sent.some((m) => typeof m === 'string' && m.includes('"kind":"key_special"') && m.includes('"key_code":51')),
    'Backspace on empty mobileKbdInput must forward remote Backspace (0x33)'
  );
  // Single-window share (macOS view-only) must render explicit read-only badge & leave zoom/pan active
  wsQuota.onmessage({
    data: JSON.stringify({ type: 'init', codec: 'avc1.42c01e', width: 800, height: 600, source: 'custom', target_screen: 'window:777', reset: true }),
  });
  wsQuota.onmessage({
    data: JSON.stringify({ type: 'control_state', granted: false, can_self_toggle: false }),
  });
  assert.equal(
    envQ.elements.get('controlModeBadge').textContent,
    '观看模式 · 单窗口共享（支持缩放/拖拽）',
    'viewer.html must display single-window view-only badge when target_screen is window:<id>'
  );
  // UX-F3 regression: explicit Escape keydown allows exiting page-fullscreen even while mobileKbdDock was open;
  // and .fs-hud-pull sits above .mobile-kbd-dock (z-index > 10002), while popup-mode hides verbose HUD badges.
  envQ.ctx.enterPageFullscreen();
  const keyListeners = envQ.docListeners.get('keydown') || [];
  for (const fn of keyListeners) {
    fn({ key: 'Escape', target: { tagName: 'DIV' }, preventDefault() {} });
  }
  envQ.ctx.onNativeFullscreenChange();
  assert.equal(
    envQ.ctx.document.body.classList.contains('page-fullscreen'),
    false,
    'UX-F3 regression: explicit Escape must exit page-fullscreen cleanly without getting trapped'
  );
  assert.ok(
    /z-index:\s*10003/.test(viewerHtml)
      && viewerHtml.includes('body.popup-mode #fsStreamMeta'),
    'UX-F3/F6 regression: fs-hud-pull must sit above mobile-kbd-dock and popup-mode must compact HUD'
  );
  // Unified viewer dock + zero-emoji monochrome SVG + mobile viewport-fit=cover guardrails
  assert.ok(
    viewerHtml.includes('viewport-fit=cover'),
    'viewer.html must include viewport-fit=cover for mobile notch/safe-area ergonomics'
  );
  const viewerMarkupOnly = viewerHtml.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '').replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
  const badViewerControlBtns = [...viewerMarkupOnly.matchAll(/<button\b[^>]*>([\s\S]*?)<\/button>/gi)]
    .map((m) => m[1].replace(/<[^>]+>/g, '').trim())
    .filter((txt) => /[\p{Extended_Pictographic}⤢⤡⧉↻↩✕⋮⋯⌫⏎⬆⬇←↑↓→]/u.test(txt));
  assert.deepEqual(
    badViewerControlBtns,
    [],
    `viewer.html <button> controls must contain ZERO emojis or legacy dingbats, found: ${JSON.stringify(badViewerControlBtns)}`
  );
  // #annotBar must be hosted inside #viewerToolbar in normal mode and move seamlessly into #fsHud in fullscreen
  envQ.ctx.exitPageFullscreen();
  const annotBarEl = envQ.elements.get('annotBar');
  const viewerToolbarEl = envQ.elements.get('viewerToolbar');
  assert.equal(annotBarEl.parentNode, viewerToolbarEl, 'normal mode must host #annotBar inside #viewerToolbar');
  assert.equal(annotBarEl.classList.contains('annot-bar-toolbar'), true);
  envQ.ctx.enterPageFullscreen();
  assert.equal(annotBarEl.parentNode, fsHudEl, 'fullscreen mode must host #annotBar seamlessly inside #fsHud');
  assert.equal(annotBarEl.classList.contains('annot-bar-hud'), true);
  envQ.ctx.exitPageFullscreen();
  assert.equal(annotBarEl.parentNode, viewerToolbarEl, 'exiting fullscreen must return #annotBar into #viewerToolbar');
}
console.log('PASS [2/6]: viewer.html approval, 4001 non-reconnect, QuotaExceededError, MSE IDR gate, movable kbd & keydown guard');

// =========================================================================
// 3 & 4. Preact Web UI (web-ui/src) Architectural Redlines & Copy Discipline
//        (Full real-Chromium behavioral tests live in web-ui/e2e/run.mjs)
// =========================================================================
{
  const walkTs = (dir) => {
    const out = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walkTs(full));
      else if (/\.(ts|tsx)$/.test(ent.name)) out.push(full);
    }
    return out;
  };
  const webUiSrcDir = path.join(repoRoot, 'web-ui', 'src');
  const tsFiles = walkTs(webUiSrcDir);
  assert.ok(tsFiles.length >= 15, `expected modular Preact TSX sources under web-ui/src, found ${tsFiles.length}`);

  for (const file of tsFiles) {
    const rel = path.relative(repoRoot, file);
    const rawCode = fs.readFileSync(file, 'utf8');
    const code = rawCode.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    // Rule A: ZERO document.activeElement !== polling clobber hacks (use useServerDraft instead!)
    assert.ok(!/document\.activeElement\s*!==/.test(code),
      `${rel} must NOT use fragile document.activeElement !== poll guards; use useServerDraft()`);
    // Rule B: ZERO raw .innerHTML or dangerouslySetInnerHTML XSS surfaces
    assert.ok(!/\.innerHTML\s*=|dangerouslySetInnerHTML/.test(code),
      `${rel} must NOT assign .innerHTML or dangerouslySetInnerHTML`);
    // Rule C: ZERO standalone 改名 buttons (all renameable names use double-click InlineRename)
    assert.ok(!/btn-rename-(?:preset|trusted|vd)/.test(code),
      `${rel} must NOT render standalone 改名 buttons — use double-click InlineRename`);
    // Rule D: Every .sku-chip button must come exclusively from SkuChips.tsx
    if (!rel.endsWith('SkuChips.tsx')) {
      assert.ok(!/class=["'`][^"'`]*\bsku-chip\b/.test(code),
        `${rel} must render selectable chips via <SkuChips /> instead of raw .sku-chip markup`);
    }
    // Rule E: UI copy discipline (AGENTS.md)
    assert.ok(!code.includes('网页扩展屏') && !code.includes('安全与策略') && !code.includes('定时 / 变化持续截屏'),
      `${rel} violated AGENTS.md UI copy discipline`);
  }

  // Verify SkuChips.tsx enforces .selected / .selected-ok + aria-pressed
  const skuChipsCode = fs.readFileSync(path.join(webUiSrcDir, 'components', 'SkuChips.tsx'), 'utf8');
  assert.ok(skuChipsCode.includes('selected-ok') && skuChipsCode.includes('aria-pressed'),
    'SkuChips.tsx must bind .selected/.selected-ok and aria-pressed');

  // Verify TrustedDevicesCard.tsx uses useServerDraft + shrink confirmation + SkuChips
  const trustedCode = fs.readFileSync(path.join(webUiSrcDir, 'cards', 'TrustedDevicesCard.tsx'), 'utf8');
  assert.ok(trustedCode.includes('useServerDraft') && trustedCode.includes('trustTtlChips') && trustedCode.includes('window.confirm'),
    'TrustedDevicesCard.tsx must use useServerDraft, SkuChips (#trustTtlChips) and destructive-shrink confirmation');

  // Verify EdgeGesturesCard.tsx keeps directional swipe hints ONLY in .gesture-screen-bar
  const gestureCode = fs.readFileSync(path.join(webUiSrcDir, 'cards', 'EdgeGesturesCard.tsx'), 'utf8');
  assert.ok(gestureCode.includes('gesture-screen-bar') && gestureCode.includes('向右短滑 →') && gestureCode.includes('← 向左短滑'),
    'EdgeGesturesCard.tsx must keep directional swipe hints in .gesture-screen-bar');
}
console.log('PASS [3/6]: Preact web-ui/src redlines (0 activeElement hacks, 0 innerHTML, 0 rename btns, single SkuChips)');
console.log('PASS [4/6]: Trust policy draft/confirm, copy discipline & gesture bar invariants verified');

// =========================================================================
// 5. Static Objective-C Selector Integrity Check on macos/bridge.m (BUG-B2-1 Guard)
// =========================================================================
{
  const rawBridgeSrc = fs.readFileSync(path.join(repoRoot, 'macos/bridge.m'), 'utf8');
  const bridgeSrc = rawBridgeSrc.replace(/^#include\s+"(bridge_[^"]+\.inc\.m)"\s*$/gm, (_, inc) =>
    fs.readFileSync(path.join(repoRoot, 'macos', inc), 'utf8')
  );
  const definedSelectors = new Set();
  // Collect every `- (ret)selPart1:(T)a selPart2:(T)b` method definition (including multi-line headers) & @property accessor
  const propSetters = new Set();
  const nonVoidMethods = new Set();
  for (const m of bridgeSrc.matchAll(/^[+-]\s*\(([^)]+)\)\s*([^{;]+)/gm)) {
    const retType = m[1].trim();
    const sig = m[2].trim();
    let sel = '';
    if (sig.includes(':')) {
      const parts = [...sig.matchAll(/([A-Za-z_]\w*)\s*:/g)].map((x) => x[1] + ':');
      if (parts.length > 0) sel = parts.join('');
    } else {
      sel = sig.split(/\s+/)[0] || '';
    }
    if (sel) {
      definedSelectors.add(sel);
      if (retType !== 'void') nonVoidMethods.add(sel);
    }
  }
  for (const m of bridgeSrc.matchAll(/@property\s*\([^)]*\)\s*[^;]*?\*?(\w+)\s*;/g)) {
    const p = m[1];
    const setter = 'set' + p[0].toUpperCase() + p.slice(1) + ':';
    definedSelectors.add(p);
    definedSelectors.add(setter);
    propSetters.add(setter);
  }
  const setterCollisions = [...propSetters].filter((s) => nonVoidMethods.has(s));
  assert.deepEqual(
    setterCollisions,
    [],
    `macos/bridge.m has non-void method(s) colliding with @property void setter(s): ${setterCollisions.join(', ')}`
  );
  // NSObject / standard Foundation / AppKit / ScreenCaptureKit / CoreGraphics inherited selectors
  for (const std of [
    'init', 'dealloc', 'class', 'description', 'respondsToSelector:',
    'new', 'alloc', 'copy', 'mutableCopy', 'retain', 'release', 'autorelease',
    'displayID', 'settings', 'applySettings:',
    'convertPoint:fromView:', 'setNeedsDisplay:', 'addCursorRect:cursor:',
  ]) {
    definedSelectors.add(std);
  }
  // Check every internal receiver message send (`self`, `strongSelf`, `ctrl`, `strongCtrl`, `laterCtrl`, `vd`, `self.virtualDisplay`)
  const missingSelectors = [];
  for (const m of bridgeSrc.matchAll(
    /\[\s*(?:self|strongSelf|ctrl|strongCtrl|laterCtrl|vd|self\.virtualDisplay)\s+([A-Za-z_]\w*(?::[^\[\];]*?)?)\s*\]/g
  )) {
    const body = m[1].trim();
    let sel;
    if (body.includes(':')) {
      // Extract selector labels (identifiers immediately before `:`, skipping ternary `? a : b`)
      const cleaned = body.replace(/@"[^"]*"/g, '""').replace(/\([^()]*\)/g, '()');
      const parts = [...cleaned.matchAll(/(?:^|\s)([A-Za-z_]\w*)\s*:/g)].map((x) => x[1] + ':');
      sel = parts.join('');
    } else {
      sel = body.split(/\s+/)[0];
    }
    if (sel && !definedSelectors.has(sel)) {
      missingSelectors.push(sel);
    }
  }
  assert.deepEqual(
    missingSelectors,
    [],
    `macos/bridge.m sends undeclared Objective-C selector(s) to internal receivers: ${missingSelectors.join(', ')}`
  );
  // Iter-7 P2-B1 static guard: every CGVirtualDisplay terminationHandler must verify `_paused` and `displayObj != display`
  const termHandlers = [...bridgeSrc.matchAll(/terminationHandler:\^\(id display, NSError \* _Nullable error\) \{[\s\S]*?\}\];/g)];
  assert.equal(termHandlers.length, 2, 'expected 2 CGVirtualDisplay terminationHandler blocks in macos/bridge.m');
  for (const m of termHandlers) {
    assert.ok(m[0].includes('_paused'), 'Iter-7 P2-B1: terminationHandler must ignore callbacks while _paused');
    assert.ok(m[0].includes('displayObj != display'), 'Iter-7 P2-B1: terminationHandler must verify display identity');
  }
  // Guard: updateShowCursor: must restart SCStream instead of relying on SCStream updateConfiguration: (macOS ScreenCaptureKit ignores showsCursor toggles in updateConfiguration:)
  const updateShowCursorMatch = bridgeSrc.match(/- \(BOOL\)updateShowCursor:\(BOOL\)show \{[\s\S]*?\n\}/);
  assert.ok(updateShowCursorMatch, 'updateShowCursor: method must exist in macos/bridge.m');
  const updateShowCursorCode = updateShowCursorMatch[0].replace(/\/\/[^\n]*/g, '');
  assert.ok(
    updateShowCursorCode.includes('stopScreenCaptureKitLocked') && updateShowCursorCode.includes('startScreenCaptureKitLockedWithWidth:'),
    'updateShowCursor: must restart SCStream to apply showsCursor reliably on macOS'
  );
  assert.ok(
    !updateShowCursorCode.includes('updateConfiguration:'),
    'updateShowCursor: must not rely on SCStream updateConfiguration: for showsCursor'
  );
  // Guard: virtual display mode selection must fall back to child helper when CGDisplayCopyAllDisplayModes returns NULL,
  // compute orientation-aware sizeInMillimeters, and log SCStreamFrameInfoScaleFactor for HiDPI diagnostics.
  assert.ok(
    bridgeSrc.includes('id_spawn_set_display_mode_helper') && bridgeSrc.includes('--internal-macos-set-display-mode'),
    'macos/bridge.m must fall back to child display-mode helper when in-process CGDisplayCopyAllDisplayModes returns NULL'
  );
  assert.ok(
    bridgeSrc.includes('SCStreamFrameInfoScaleFactor') && bridgeSrc.includes('scaleFactor=%.2f'),
    'macos/bridge.m sc_frame_geometry must inspect and log SCStreamFrameInfoScaleFactor'
  );
  assert.ok(
    !bridgeSrc.includes('CGSizeMake(197.0, 148.0)'),
    'macos/bridge.m must compute orientation-aware sizeInMillimeters instead of hardcoded landscape 197x148mm'
  );
  // Guard: standalone ephemeral virtual display & topology resolution-drift protection must remain wired cleanly
  for (const sym of [
    'id_macos_virtual_display_create',
    'id_macos_virtual_display_destroy',
    'productID:0x5B12u',
    'id_mark_virtual_display_topology_change',
    'id_in_virtual_display_topology_guard_window',
    'id_reassert_active_virtual_displays_after_topology_change',
    'id_macos_move_cursor_to_display',
    'id_extra_flags_for_keycode',
    'kCGEventFlagMaskSecondaryFn',
    'kCGHIDEventTap',
    'kCGEventFlagsChanged',
  ]) {
    assert.ok(
      bridgeSrc.includes(sym),
      `macos/bridge.m missing required virtual display / topology / hotkey symbol: ${sym}`
    );
  }
  assert.ok(
    !bridgeSrc.includes('id_macos_list_windows_json') && !bridgeSrc.includes('id_macos_move_window'),
    'macos/bridge.m must not keep removed window-routing C bridge symbols'
  );
  // Guard: no duplicate exported C bridge function definitions (`id_macos_*`)
  const cFuncCounts = new Map();
  for (const m of bridgeSrc.matchAll(/^(?:void|int32_t|uint32_t|void\s*\*)\s*\*?\s*(id_macos_\w+)\s*\(/gm)) {
    const fn = m[1];
    cFuncCounts.set(fn, (cFuncCounts.get(fn) || 0) + 1);
  }
  const dupCFuncs = [...cFuncCounts.entries()].filter(([, n]) => n > 1).map(([k]) => k);
  assert.deepEqual(
    dupCFuncs,
    [],
    `macos/bridge.m has duplicate exported C function definition(s): ${dupCFuncs.join(', ')}`
  );
  // Guard: sub-60fps VSync phase-slip helper & 8s IPPP keyframe cadence must remain intact
  assert.ok(
    bridgeSrc.includes('id_sc_min_frame_interval(uint32_t fps)')
      && bridgeSrc.includes('MAX(30, fpsVal * 8)'),
    'macos/bridge.m must preserve VSync headroom helper and 8s IPPP keyframe interval'
  );

  // Guard (A1 low-power idle system sleep): active captures must hold PreventUserIdleSystemSleep
  // even when allow_display_sleep is enabled, and release ALL IOPM assertions on pause/stop.
  assert.ok(
    bridgeSrc.includes('kIOPMAssertionTypePreventUserIdleSystemSleep')
      && bridgeSrc.includes('systemSleepAssertionID'),
    'macos bridge must hold kIOPMAssertionTypePreventUserIdleSystemSleep during active streaming captures'
  );
  const acquireAssertionMatch = bridgeSrc.match(/static void id_acquire_capture_sleep_assertion\([^)]*\) \{[\s\S]*?\n\}\n/);
  const releaseAssertionsMatch = bridgeSrc.match(/static void id_release_capture_sleep_assertions\([^)]*\) \{[\s\S]*?\n\}\n/);
  const pauseCaptureMatch = bridgeSrc.match(/static void id_capture_pause_locked\([^)]*\) \{[\s\S]*?\n\}\n/);
  assert.ok(
    acquireAssertionMatch
      && acquireAssertionMatch[0].includes('kIOPMAssertionTypePreventUserIdleSystemSleep')
      && acquireAssertionMatch[0].includes('kIOPMAssertionTypePreventUserIdleDisplaySleep')
      && releaseAssertionsMatch
      && releaseAssertionsMatch[0].includes('ctrl.sleepAssertionID')
      && releaseAssertionsMatch[0].includes('ctrl.systemSleepAssertionID')
      && pauseCaptureMatch
      && pauseCaptureMatch[0].includes('id_release_capture_sleep_assertions(ctrl);'),
    'macos bridge must acquire system+display assertions on active capture and release both on pause/stop'
  );

  // Guard (v0.3.8/v0.3.9 regressions):
  // 1) Never pre-block ScreenCaptureKit on buggy CGPreflightScreenCaptureAccess() (false-negatives on macOS 14/15 CLI)
  const startScMatch = bridgeSrc.match(/- \(BOOL\)startScreenCaptureKitLockedWithWidth:[\s\S]*?\n\}\n\n- \(BOOL\)ensureVirtualDisplayOnlineForceRecreate:/);
  assert.ok(startScMatch, 'startScreenCaptureKitLockedWithWidth: method must exist in macos/bridge.m');
  const startScCode = startScMatch[0].replace(/\/\/[^\n]*/g, '');
  assert.ok(
    !startScCode.includes('CGPreflightScreenCaptureAccess'),
    'startScreenCaptureKitLockedWithWidth: must NEVER gate on CGPreflightScreenCaptureAccess() (false-negative on macOS 14/15 CLI)'
  );
  assert.ok(
    startScCode.includes('error.code == -3801') && startScCode.includes('gLastScreenCaptureDenied'),
    'startScreenCaptureKitLockedWithWidth: must detect real SCStreamErrorUserDeclined (-3801)'
  );
  assert.ok(
    startScCode.includes('sc_virtual_display_placeholder')
      && startScCode.includes('buildSCStreamConfigWithWidth:')
      && bridgeSrc.includes('kCVPixelFormatType_32BGRA')
      && startScCode.includes('startCoreGraphicsFallbackLockedWithFilter:'),
    'startScreenCaptureKitLockedWithWidth: must filter Intel 1x1 placeholders and keep 3-tier capture fallback'
  );
  assert.ok(
    startScCode.includes('scheduleCaptureRestartAfterMs:120 targetW:0 targetH:0 attempt:0'),
    'sc_first_frame_watchdog must escalate with attempt:0 so it never recreates online CGVirtualDisplay or flickers main screen'
  );

  // 2) Never re-apply CGVirtualDisplay mode when display is already online at matching geometry (prevents Intel main-screen flicker)
  const ensureVdMatch = bridgeSrc.match(/- \(BOOL\)ensureVirtualDisplayOnlineForceRecreate:\(BOOL\)forceRecreate \{[\s\S]*?\n\}\n\n- \(void\)scheduleCaptureRestartAfterMs:/);
  assert.ok(ensureVdMatch, 'ensureVirtualDisplayOnlineForceRecreate: method must exist');
  assert.ok(
    ensureVdMatch[0].includes('sameDims && self.virtualDisplay.hiDPI == self.hiDPI')
      && ensureVdMatch[0].includes('return YES;'),
    'ensureVirtualDisplayOnlineForceRecreate: must skip applyWidth:height: when display is already online at requested size/HiDPI'
  );

  // 3) Restart scheduler must have a hard retry bound and stop immediately on Screen Recording denial
  const restartMatch = bridgeSrc.match(/- \(void\)scheduleCaptureRestartAfterMs:\(int64_t\)delayMs targetW:\(uint32_t\)targetW targetH:\(uint32_t\)targetH attempt:\(int\)attempt \{[\s\S]*?\n\}\n\n- \(void\)scheduleCaptureRestartAfterMs:\(int64_t\)delayMs targetW:/);
  assert.ok(restartMatch, 'scheduleCaptureRestartAfterMs: must exist');
  assert.ok(
    restartMatch[0].includes('gLastScreenCaptureDenied') && restartMatch[0].includes('attempt >= 6'),
    'scheduleCaptureRestartAfterMs: must stop on permission denial and cap retries to prevent infinite flicker loops'
  );

  // 4) updateStreamFps: must declare effMaxEdge before calling fit_capture_to_sc_frame (prevents macOS clang compile break)
  const updateFpsMatch = bridgeSrc.match(/- \(BOOL\)updateStreamFps:[\s\S]*?\n\}\n\n- \(BOOL\)updateShowCursor:/);
  assert.ok(updateFpsMatch, 'updateStreamFps: must exist');
  assert.ok(
    updateFpsMatch[0].includes('__block uint32_t effMaxEdge')
      && updateFpsMatch[0].includes('fit_capture_to_sc_frame(&cfgW, &cfgH, cachedScFrame, self.hiDPI, effMaxEdge)'),
    'updateStreamFps: must declare __block uint32_t effMaxEdge before calling fit_capture_to_sc_frame'
  );

  // 5) Permission probe/request & padding-heal symbols must remain wired
  for (const sym of [
    'id_macos_probe_screen_capture_permission',
    'id_macos_request_permission',
    'id_macos_lock_screen',
    'id_macos_capture_display_bounds',
    'fit_capture_to_sc_frame',
    'sc_padding_heal',
    'CGDisplayStreamCreateWithDispatchQueue',
    'SCScreenshotManager',
  ]) {
    assert.ok(bridgeSrc.includes(sym), `macos/bridge.m missing required reliability symbol: ${sym}`);
  }

  // 6) Cross-platform Windows clippy guard: Unix-only canal write helpers in wifi.rs must stay #[cfg(not(windows))]
  const wifiSrc = fs.readFileSync(path.join(repoRoot, 'src/transport/wifi.rs'), 'utf8');
  assert.ok(
    /#\[cfg\(not\(windows\)\)\]\s*\nuse crate::protocol::framing::write_canal_tcp_parts(?:_with_deadline)?;/.test(wifiSrc),
    'src/transport/wifi.rs must gate write_canal_tcp_parts_with_deadline under #[cfg(not(windows))] to keep Windows clippy clean'
  );
  // 6b) macOS Sidecar edge-gesture post-Spaces cursor-hide guardrails
  assert.ok(
    bridgeSrc.includes('id_macos_finish_sidecar_hotkey')
      && bridgeSrc.includes('gSidecarWarpSuppressUntilNs')
      && bridgeSrc.includes('id_sidecar_schedule_hide_reassert'),
    'macos/bridge.m must include post-hotkey cursor-hide re-assert & post-warp echo suppression guards'
  );

  // 7) macOS main RunLoop & WindowServer anti-freeze guardrail (prevents Activity Monitor "Not Responding")
  assert.ok(
    bridgeSrc.includes('NSApplicationActivationPolicyProhibited')
      && bridgeSrc.includes('finishLaunching')
      && bridgeSrc.includes('nextEventMatchingMask:NSEventMaskAny')
      && bridgeSrc.includes('CGSessionCopyCurrentDictionary')
      && bridgeSrc.includes('[NSThread isMainThread]')
      && bridgeSrc.includes('CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.0, true)'),
    'macos/bridge.m id_macos_pump_main_runloop must register faceless Prohibited policy and drain AppKit + CFRunLoop events safely'
  );
  const mainRsSrc = fs.readFileSync(path.join(repoRoot, 'src/main.rs'), 'utf8');
  assert.ok(
    mainRsSrc.includes('macos_runloop_wait')
      && /if !registry\.has_any_sessions_or_viewers\(\)[\s\S]*?platform::pump_main_runloop\(\);[\s\S]*?registry\.wait_idle\(&stop, max_wait\);\s*platform::pump_main_runloop\(\);/.test(mainRsSrc),
    'src/main.rs must pump platform::pump_main_runloop() during idle standby with a bounded macOS wait interval'
  );

  // 8) macOS single-window capture (ScreenCaptureKit desktop-independent window + 200ms resize freeze/reconfigure)
  for (const sym of [
    'initWithDesktopIndependentWindow:',
    'id_macos_list_shareable_windows',
    'id_macos_capture_start_window',
    'id_query_window_bounds',
    'windowResizeTimer',
    '_windowResizePending',
  ]) {
    assert.ok(bridgeSrc.includes(sym), `macos/bridge.m missing required single-window capture symbol: ${sym}`);
  }
  // A2 guardrail: windowResizeTimer MUST be cancelled inside dispatch_sync(self.queue, ...) in -stop
  // (never unlocked on the caller thread before self.queue is drained).
  const captureStopMatch = bridgeSrc.match(/id_unregister_active_virtual_controller\(IDCaptureController \*ctrl\);\s*- \(void\)stop \{[\s\S]*?dispatch_sync\(self\.queue, \^\{[\s\S]*?\[self destroyEncoders\];[\s\S]*?\}\);/);
  assert.ok(captureStopMatch, 'IDCaptureController -stop with dispatch_sync(self.queue) teardown must exist');
  const captureStopCode = captureStopMatch[0].replace(/\/\/[^\n]*/g, '');
  const [beforeQueueDrain, queueDrainBlock] = captureStopCode.split('dispatch_sync(self.queue, ^{');
  assert.ok(
    !beforeQueueDrain.includes('windowResizeTimer') && queueDrainBlock.includes('dispatch_source_cancel(self.windowResizeTimer)'),
    'A2 regression: windowResizeTimer must ONLY be cancelled inside dispatch_sync(self.queue) in -stop to prevent cross-thread over-release'
  );
  // A6/A7/A8/B1 guardrails in macos/bridge.m
  assert.ok(
    bridgeSrc.includes('atomic_load_explicit(&strongWatch->_windowResizePending, memory_order_acquire)')
      && bridgeSrc.includes('atomic_store_explicit(&strongSelf->_captureTier, 0, memory_order_release);'),
    'A6 regression: first-frame watchdog must skip while _windowResizePending and resize settle must reset _captureTier to 0'
  );
  assert.ok(
    bridgeSrc.includes('uint32_t minPixW = self.windowID != 0 ? 128u : 320u;')
      && bridgeSrc.includes('id_macos_get_shareable_window')
      && bridgeSrc.includes('kCGWindowListOptionIncludingWindow')
      && bridgeSrc.includes('notifyCaptureEndedLocked')
      && bridgeSrc.includes('sc_window_closed_on_stop')
      && bridgeSrc.includes('sc_window_gone_in_stream'),
    'A7/A8/B1 regression: small-window ABR floor, exact window lookup, and window-closed terminal notification must exist in macos/bridge.m'
  );
  // B2/B3/B4 guardrails in macos/bridge.m
  assert.ok(
    bridgeSrc.includes('applyWindowResizeWidth:')
      && bridgeSrc.includes('forceRebuild:(BOOL)forceRebuild')
      && bridgeSrc.includes('id_compute_window_capture_pixels(')
      && bridgeSrc.includes('id_configure_sc_capture_resolution(')
      && bridgeSrc.includes('[cfg setValue:@(2) forKey:@"captureResolution"];')
      && bridgeSrc.includes('windowScaleRebuildPending')
      && bridgeSrc.includes('sc_window_resize_rebuild')
      && bridgeSrc.includes('sc_window_resize_applied')
      && bridgeSrc.includes('sc_window_resize_max_freeze')
      && bridgeSrc.includes('windowFreezeStartNs')
      && bridgeSrc.includes('lastWindowReconfigNs')
      && bridgeSrc.includes('id_window_backing_scale')
      && bridgeSrc.includes('lastWindowScaleFactor')
      && bridgeSrc.includes('lastWindowContentRect')
      && bridgeSrc.includes('uint32_t encMinW = self.windowID != 0 ? 128u : 320u;')
      && bridgeSrc.includes('self.modeCheckCounter % 30 == 0'),
    'B2/B3/B4 + 1/4-frame regression: unified single-window scaling, matched captureResolution, scale-change stream rebuild, and single-window padding heal must exist in macos/bridge.m'
  );
  // 9) macOS idle memory & overlay backing-store guardrails (destroy panels on idle, tight HUD bounds, 8-bit sRGB, malloc pressure relief)
  assert.ok(
    bridgeSrc.includes('id_overlay_configure_8bit_srgb')
      && bridgeSrc.includes('[NSColorSpace sRGBColorSpace]')
      && bridgeSrc.includes('kCAContentsFormatRGBA8Uint')
      && bridgeSrc.includes('id_annotation_destroy_panel')
      && bridgeSrc.includes('id_host_hud_destroy_panel')
      && bridgeSrc.includes('[panel close];')
      && bridgeSrc.includes('id_host_hud_content_bounds_flipped')
      && bridgeSrc.includes('id_host_hud_cocoa_panel_frame')
      && bridgeSrc.includes('id_host_hud_draw_qr_card')
      && bridgeSrc.includes('id_host_hud_qr_card_rect')
      && bridgeSrc.includes('id_macos_reclaim_idle_memory')
      && bridgeSrc.includes('malloc_zone_pressure_relief(NULL, 0)'),
    'macos/bridge.m must destroy idle overlay panels, size IDHostHudPanel to active HUD bounds, pin overlays to 8-bit sRGB (RGBA8Uint), and call malloc_zone_pressure_relief(NULL, 0)'
  );
  assert.ok(
    !bridgeSrc.includes('id_annotation_reset_and_hide_panel')
      && !bridgeSrc.includes('id_host_hud_reset_and_hide_panel'),
    'macos/bridge.m must not keep legacy orderOut-only overlay hide helpers that leak full-screen IOSurface backing stores'
  );
  assert.ok(
    mainRsSrc.includes('registry.reclaim_idle_buffers()')
      && mainRsSrc.includes('platform::reclaim_idle_memory()'),
    'src/main.rs must reclaim idle buffers and allocator pages on active->idle transitions'
  );
  // Document PiP iframe & popup security guardrails in web-ui/src/utils/format.ts
  const formatTsSrc = fs.readFileSync(path.join(repoRoot, 'web-ui/src/utils/format.ts'), 'utf8');
  assert.ok(
    !formatTsSrc.includes('fullscreen; picture-in-picture')
      && formatTsSrc.includes("pipIframe.setAttribute('allow', 'fullscreen')")
      && formatTsSrc.includes("pipIframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms')")
      && formatTsSrc.includes('popup.opener = null')
      && formatTsSrc.includes("'noopener,noreferrer'")
      && formatTsSrc.includes('doc_pip=1'),
    'web-ui/src/utils/format.ts must disable nested picture-in-picture, sandbox Document PiP iframe, clear popup.opener, and pass doc_pip=1'
  );
  // macOS continuous screenshot guardrail:
  // 1) Never pass POSIX `--` to `/usr/sbin/screencapture` (macOS screencapture exits 0 without writing PNG!)
  // 2) Keep native in-process `id_macos_display_screenshot_png` (SCScreenshotManager / CGDisplayCreateImage)
  // 3) Refine timer must retain `lastPixelBuffer` instead of nulling it out (keeps live static-screen shots instant).
  const macosRsSrc = fs.readFileSync(path.join(repoRoot, 'src/platform/macos.rs'), 'utf8');
  assert.ok(
    !macosRsSrc.includes('cmd.arg("--").arg(dest)')
      && macosRsSrc.includes('id_macos_display_screenshot_png')
      && macosRsSrc.includes('format!("-R{x},{y},{w},{h}")'),
    'src/platform/macos.rs must prefer id_macos_display_screenshot_png and NEVER pass `--` to macOS /usr/sbin/screencapture'
  );
  assert.ok(
    bridgeSrc.includes('int32_t id_macos_display_screenshot_png(')
      && bridgeSrc.includes('__attribute__((objc_precise_lifetime)) id retainedPb = strongSelf.lastPixelBuffer;')
      && !bridgeSrc.includes('strongSelf.lastPixelBuffer = nil;')
      && bridgeSrc.includes('IDCGWindowListCreateImageFn')
      && bridgeSrc.includes('IDAXUIElementGetWindowFn')
      && bridgeSrc.includes('_AXUIElementGetWindow')
      && bridgeSrc.includes('window_sc_screenshot')
      && bridgeSrc.includes('window_cg_image')
      && bridgeSrc.includes('frameSt.integerValue == 3'),
    'macos/bridge.m must provide id_macos_display_screenshot_png, cross-Space single-window fallback, and _AXUIElementGetWindow activation'
  );
  // viewer.html fullscreen non-controller HUD drag & configurable control-toggle hotkey guardrails
  assert.ok(
    viewerHtml.includes('id="fsHudDragHandle"')
      && viewerHtml.includes('idis_fs_hud_pos_v1')
      && viewerHtml.includes('id="controlHotkeyBadge"')
      && viewerHtml.includes('applyServerControlToggleHotkey')
      && viewerHtml.includes('matchesControlToggleHotkey')
      && viewerHtml.includes('id="btnToggleLocalCursor"')
      && viewerHtml.includes('id="fsBtnToggleLocalCursor"')
      && viewerHtml.includes('idis_ctrl_show_local_cursor_v1')
      && viewerHtml.includes('toggleControlLocalCursor'),
    'viewer.html must support non-controller fullscreen HUD dragging, configurable control/view toggle shortcut, and default-hidden local cursor toggle during remote control'
  );
  // Sidecar-style iPad touch safety invariants in macos/bridge.m:
  // dedicated CGEventTap thread (never main RunLoop), injected event tagging, atexit & timeout restore, and SetsCursorInBackground via dlsym.
  assert.ok(
    bridgeSrc.includes('kIDInjectedEventMagic')
      && bridgeSrc.includes('id_macos_set_sidecar_touch_enabled')
      && bridgeSrc.includes('id_macos_set_sidecar_tap_active')
      && bridgeSrc.includes('gSidecarTapDemand')
      && bridgeSrc.includes('id_macos_restore_sidecar_cursor')
      && bridgeSrc.includes('atexit(id_sidecar_atexit_restore)')
      && bridgeSrc.includes('kCGEventTapDisabledByTimeout')
      && bridgeSrc.includes('SetsCursorInBackground')
      && bridgeSrc.includes('id_sidecar_tap_thread_main')
      && bridgeSrc.includes('id_sidecar_show_cursor_locked'),
    'macos/bridge.m must preserve Sidecar-style touch dedicated CGEventTap thread, idle demand-gating, and zero-stuck-cursor safety invariants'
  );
  const beginTouchMatch = bridgeSrc.match(/static uint64_t id_sidecar_begin_touch_if_needed\([\s\S]*?\n\}\n/);
  const hideCursorMatch = bridgeSrc.match(/static void id_sidecar_hide_cursor_locked\(void\) \{[\s\S]*?\n\}\n/);
  const parkOriginMatch = bridgeSrc.match(/static void id_sidecar_schedule_park_at_origin\([\s\S]*?\n\}\n/);
  const inactivePointerMatch = bridgeSrc.match(/static void id_sidecar_record_inactive_pointer_event\([\s\S]*?\n\}\n/);
  const suppressEchoMatch = bridgeSrc.match(/static BOOL id_sidecar_should_suppress_post_warp_echo\([\s\S]*?\n\}\n/);
  const prepareCursorMatch = bridgeSrc.match(/static void id_prepare_cursor_for_mouse_action\([\s\S]*?\n\}\n/);
  const injectMouseMatch = bridgeSrc.match(/void id_macos_inject_mouse\([\s\S]*?\n\}\n/);
  const injectRightClickMatch = bridgeSrc.match(/static void id_inject_mouse_right_click\([\s\S]*?\n\}\n/);
  const parkDelayMatch = injectMouseMatch && injectMouseMatch[0].match(/id_sidecar_complete_post\([^\n]*,\s*(\d+)\s*\);/);
  const rightClickDelayMatch = injectRightClickMatch && injectRightClickMatch[0].match(/id_sidecar_complete_post\([^\n]*,\s*(\d+)\s*\);/);
  assert.ok(
    bridgeSrc.includes('id_sidecar_plan_touch')
      && beginTouchMatch
      && beginTouchMatch[0].includes('hasCur, curLoc,')
      && bridgeSrc.includes('plan.hideCursor = !id_sidecar_point_in_bounds(targetBounds, livePt);')
      && hideCursorMatch
      && hideCursorMatch[0].includes('if (gSidecarRestoreWithoutHide)')
      && parkOriginMatch
      && parkOriginMatch[0].includes('atomic_store_explicit(&gSidecarActive, NO, memory_order_release);')
      && inactivePointerMatch
      && inactivePointerMatch[0].includes('gSidecarRestoreOrigin.x + dx')
      && inactivePointerMatch[0].includes('echoDist > 48.0')
      && inactivePointerMatch[0].includes('echoDist > deltaMag * 0.35')
      && !inactivePointerMatch[0].includes('deltaMag < 80.0')
      && !inactivePointerMatch[0].includes('if (type == kCGEventMouseMoved && gSidecarRestoreGuardUntilNs != 0)')
      && suppressEchoMatch
      && !suppressEchoMatch[0].includes('deltaMag < 18.0')
      && prepareCursorMatch
      && prepareCursorMatch[0].includes('kCGEventMouseMoved')
      && !prepareCursorMatch[0].includes('if (!useSidecar)')
      && bridgeSrc.includes('CGEventSourceSetLocalEventsSuppressionInterval')
      && parkDelayMatch && Number(parkDelayMatch[1]) >= 150
      && rightClickDelayMatch && Number(rightClickDelayMatch[1]) >= 150,
    'macos/bridge_input_sidecar.inc.m must anchor to the live cursor, suppress stale echoes at all velocities, avoid 250ms warp suppression, always emit MouseMoved before click, and delay park-back >= 150ms'
  );
  assert.ok(
    adminHtml.includes('ipadSidecarTouchChips'),
    'admin.html must mount the Sidecar-style touch SkuChips toggle'
  );
  const portsQrSrc = fs.readFileSync(path.join(repoRoot, 'web-ui/src/cards/PortsAndQrCard.tsx'), 'utf8');
  assert.ok(
    portsQrSrc.includes('id="btnQuickGenWebQr"')
      && portsQrSrc.includes('id="btnQuickExitLowPowerWebQr"')
      && portsQrSrc.includes('id="btnQuickEnableWifiQr"')
      && portsQrSrc.includes('id="btnCycleWebQr"')
      && portsQrSrc.includes('id="btnCycleWifiQr"')
      && portsQrSrc.includes('qr-box empty qr-box-action')
      && portsQrSrc.includes('qr-box qr-box-switchable'),
    'PortsAndQrCard.tsx must keep clickable one-tap placeholders and click-to-cycle IP QR boxes for both Web and Wi-Fi'
  );
}
console.log('PASS [5/6]: macos/bridge.m static Objective-C selector & main RunLoop anti-freeze guardrails verified');

// =========================================================================
// 6. Repository Hard Constraints: Zero Static Orphan .sku-chip & Highlight Contract
// =========================================================================
{
  const stripScripts = (html) => html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '');
  for (const [name, html] of [['admin.html', adminHtml], ['viewer.html', viewerHtml]]) {
    const markupOnly = stripScripts(html);
    // Rule 1: ZERO hand-written static <button class="...sku-chip..."> in HTML markup!
    const orphanChips = [...markupOnly.matchAll(/<button[^>]*class="[^"]*\bsku-chip\b[^"]*"[^>]*>/gi)];
    assert.equal(
      orphanChips.length,
      0,
      `${name} must NOT contain static orphan .sku-chip buttons in HTML (mount inside <div class="sku-chips" id="...Chips"></div> and render via JS with .selected/.selected-ok): found ${orphanChips.map(m => m[0]).join(', ')}`
    );
    // Rule 2: Every JS-rendered .sku-chip button MUST conditionally bind .selected or .selected-ok (and NEVER .active)
    const scriptsOnly = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]).join('\n');
    const jsChipTemplates = [...scriptsOnly.matchAll(/<button[^>]*class="[^"]*\bsku-chip\b[^"]*"[^>]*>/gi)];
    for (const m of jsChipTemplates) {
      const tag = m[0];
      assert.ok(
        tag.includes('selected'),
        `${name} JS-rendered .sku-chip template MUST bind .selected / .selected-ok highlight class: ${tag}`
      );
      assert.ok(
        !/['"\s]active['"\s]/.test(tag),
        `${name} .sku-chip must NEVER use undefined .active class: ${tag}`
      );
    }
    // Rule 3: CSS MUST define distinct .sku-chip.selected and .sku-chip.selected-ok highlight rules (on pages using .sku-chip)
    if (name === 'admin.html' || html.includes('sku-chip')) {
      assert.ok(
        /\.sku-chip\.selected\s*\{[^}]*background:[^}]*border-color:[^}]*color:/s.test(html)
          && /\.sku-chip\.selected-ok\s*\{[^}]*background:[^}]*border-color:[^}]*color:/s.test(html),
        `${name} CSS must define distinct background, border-color, and color for .sku-chip.selected and .sku-chip.selected-ok`
      );
    }
    // Rule 3b: Dynamic .win-chip options (single-window picker) must obey the same zero-orphan + .selected highlight contract
    const orphanWinChips = [...markupOnly.matchAll(/<button[^>]*class="[^"]*\bwin-chip\b[^"]*"[^>]*>/gi)];
    assert.equal(orphanWinChips.length, 0, `${name} must NOT contain static orphan .win-chip buttons in HTML`);
    const jsWinChipTemplates = [...scriptsOnly.matchAll(/<button[^>]*class="[^"]*\bwin-chip\b[^"]*"[^>]*>/gi)];
    for (const m of jsWinChipTemplates) {
      const tag = m[0];
      assert.ok(
        tag.includes('selected') && tag.includes('aria-pressed'),
        `${name} JS-rendered .win-chip template MUST bind .selected highlight and aria-pressed: ${tag}`
      );
    }
    if (name === 'admin.html') {
      assert.ok(
        /\.win-chip\.selected\s*\{[^}]*background:[^}]*border-color:[^}]*color:/s.test(html),
        'admin.html CSS must define distinct background, border-color, and color for .win-chip.selected'
      );
    }
  }
  // Rule 4: AGENTS.md must exist at repository root to codify hard constraints
  const agentsMd = fs.readFileSync(path.join(repoRoot, 'AGENTS.md'), 'utf8');
  assert.ok(
    agentsMd.includes('No static orphan `.sku-chip`') && agentsMd.includes('id_macos_pump_main_runloop'),
    'AGENTS.md must document both Web UI .sku-chip and macOS RunLoop hard constraints'
  );
}
console.log('PASS [6/6]: Repository hard constraints (.sku-chip zero-orphan, highlight CSS/JS & AGENTS.md) verified');
