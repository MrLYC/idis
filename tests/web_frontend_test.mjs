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
    textContent: '',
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
    firstChild: null,
    appendChild: (c) => c,
    removeChild: (c) => c,
    focus: () => {},
    play: () => Promise.resolve(),
    pause: () => {},
    scrollIntoView: () => {},
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 1280, height: 720 }),
    _classes: classes,
    _listeners: listeners,
  };
}

function createDomEnv(html, { fetchImpl, wsHook } = {}) {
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

  class MockSourceBuffer {
    constructor() {
      this.updating = false;
      this.appended = [];
      this.listeners = new Map();
      this.buffered = { length: 0, start: () => 0, end: () => 0 };
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    appendBuffer(buf) {
      this.appended.push(new Uint8Array(buf));
      const fns = this.listeners.get('updateend') || [];
      fns.forEach((f) => f());
    }
    remove() {}
  }

  class MockMediaSource {
    static isTypeSupported() {
      return true;
    }
    constructor() {
      this.readyState = 'open';
      this.sourceBuffers = [];
      this.listeners = new Map();
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
      if (ev === 'sourceopen') fn();
    }
    addSourceBuffer() {
      const sb = new MockSourceBuffer();
      this.sourceBuffers.push(sb);
      sourceBuffers.push(sb);
      return sb;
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
      search: '',
      href: 'http://127.0.0.1:8787/',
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

  const ctx = vm.createContext(sandbox);
  for (const script of extractScripts(html)) {
    vm.runInContext(script, ctx);
  }
  return { ctx, elements, htmlIds, docListeners, winListeners, wsInstances, sourceBuffers, timers };
}

// =========================================================================
// 1. Static DOM ID & Inline Handler Reference Integrity (Both HTML Files)
// =========================================================================
for (const [name, html] of [
  ['admin.html', adminHtml],
  ['viewer.html', viewerHtml],
]) {
  const ids = extractElementIds(html);
  const scripts = extractScripts(html).join('\n');
  const missingIds = [];
  for (const m of scripts.matchAll(/getElementById\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    if (!ids.has(m[1])) missingIds.push(m[1]);
  }
  assert.deepEqual(missingIds, [], `${name} references missing DOM IDs: ${missingIds.join(', ')}`);

  // Verify every inline onclick="fn(...)" / onchange="fn(...)" references a defined function
  const env = createDomEnv(html, {
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ admin_logged_in: false, viewer_logged_in: false, viewer_enabled: false }),
    }),
  });
  const missingFns = [];
  for (const m of html.matchAll(/\bon(?:click|change|input|submit)="([a-zA-Z_$][\w$]*)\s*\(/g)) {
    const fnName = m[1];
    if (typeof env.ctx[fnName] !== 'function') missingFns.push(fnName);
  }
  assert.deepEqual(missingFns, [], `${name} inline handlers reference undefined fns: ${missingFns.join(', ')}`);
}
console.log('PASS [1/6]: Static DOM ID & inline handler integrity (admin.html + viewer.html)');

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
  assert.equal(envQ.elements.get('btnMobileKbdPos').textContent, '⬆ 移至顶部', 'bottom-docked keyboard must offer ⬆ 移至顶部');
  envQ.ctx.toggleMobileKeyboardPosition();
  assert.equal(kbdDock.classList.contains('dock-top'), true, 'toggleMobileKeyboardPosition must switch mobileKbdDock to top');
  assert.equal(kbdDock.style.bottom, 'auto', 'top-docked mobileKbdDock must release bottom anchor');
  assert.equal(envQ.elements.get('btnMobileKbdPos').textContent, '⬇ 移至底部', 'top-docked keyboard must offer ⬇ 移至底部');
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
  envQ.ctx.toggleMobileKeyboardPosition();
  assert.equal(kbdDock.classList.contains('dock-top'), false, 'toggling from dock-top must return to bottom dock');
  assert.equal(kbdDock.classList.contains('dock-floating'), false, 'bottom dock must clear dock-floating');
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
  envQ.ctx.wakeFsHud({ clientY: 220 });
  assert.equal(fsHudEl.classList.contains('idle'), true, 'mid-screen pointer move while controlling must NOT wake fsHud');
  envQ.ctx.wakeFsHud({ clientY: 18 });
  assert.equal(fsHudEl.classList.contains('idle'), false, 'top-edge hover (clientY <= 44) must wake fsHud');
  const dblListeners = stageEl._listeners.get('dblclick') || [];
  for (const fn of dblListeners) {
    fn({ target: stageEl, preventDefault: () => {} });
  }
  assert.equal(envQ.ctx.document.body.classList.contains('page-fullscreen'), true, 'dblclick while controlling must NOT exit fullscreen');
  assert.equal(typeof envQ.ctx.toggleVideoPip, 'function', 'viewer.html must expose toggleVideoPip for native PiP mini window');
  assert.ok(envQ.elements.has('btnVideoPip') && envQ.elements.has('fsBtnVideoPip'), 'viewer.html must include video PiP buttons');
  const tmListeners = stageEl._listeners.get('touchmove') || [];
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
  // Pause/exit remote control -> page zoom/fit controls & 2-finger pinch immediately become available
  wsQuota.onmessage({ data: JSON.stringify({ type: 'control_state', granted: false, can_self_toggle: true }) });
  assert.equal(envQ.elements.get('viewerZoomGroup').classList.contains('hidden'), false, 'viewerZoomGroup must reappear when control is exited');
  assert.equal(envQ.elements.get('btnToggleFit').classList.contains('hidden'), false, 'btnToggleFit must reappear when control is exited');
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
    '单窗口共享 · 仅观看（支持缩放/拖拽）',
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
    viewerHtml.includes('z-index: 10003')
      && viewerHtml.includes('body.popup-mode #fsStreamMeta'),
    'UX-F3/F6 regression: fs-hud-pull must sit above mobile-kbd-dock and popup-mode must compact HUD'
  );
}
console.log('PASS [2/6]: viewer.html approval, 4001 non-reconnect, QuotaExceededError, MSE IDR gate, movable kbd & keydown guard');

// =========================================================================
// 3. admin.html Behavioral Tests (BUG-C7 pendingByAddr, XSS esc, low_power toast)
// =========================================================================
{
  let fakeAdminState = null;
  const lowPowerTokenBodies = [];
  const env = createDomEnv(adminHtml, {
    fetchImpl: async (url, opts) => {
      if (url === '/api/admin/state') {
        return { ok: true, status: 200, json: async () => fakeAdminState };
      }
      if (url === '/api/admin/settings' && opts?.method === 'POST') {
        lowPowerTokenBodies.push(JSON.parse(opts.body));
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            view_token: 'tok12345',
            generated_view_token: 'gen99999',
            low_power: true,
            p2p_relay_enabled: false,
            max_web_viewers: 0, // low_power clamped to 0!
          }),
        };
      }
      return { ok: true, status: 200, json: async () => ({ admin_logged_in: true }) };
    },
  });

  // XSS escaping test
  assert.equal(
    env.ctx.esc('<img src=x onerror="alert(1)">&\''),
    '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;&#39;'
  );

  // BUG-C7 regression: pendingByAddr must NOT let a Web pending approval overwrite an iPad approval on the same IP!
  fakeAdminState = {
    host: {
      host_name: 'TestMac',
      os: 'macos',
      arch: 'aarch64',
      version: '0.3.1',
      mode: 'Extend',
      wifi: true,
      usb: true,
      uptime_secs: 42,
      supports_hidpi: true,
      supports_independent_web_screen: true,
      capabilities: {
        hidpi: true,
        virtual_display: true,
        screen_lock_detection: true,
        live_abr_quality: true,
        true_capture_pause: true,
        accessibility_permission_required: false,
        accessibility_granted: true,
      },
      process: { pid: 1234, cpu_pct: 1.5, rss_bytes: 20 * 1024 * 1024, host_cpu_pct: 10, host_mem_used_bytes: 1e9, host_mem_total_bytes: 16e9 },
    },
    connection: {
      lan_ips: ['192.168.1.10'],
      primary_ip: '192.168.1.10',
      wifi_enabled: true,
      wifi_telemetry_port: 5026,
      wifi_data_port: 5027,
      wifi_endpoints: ['192.168.1.10:5026'],
      web_bind: '127.0.0.1:8787',
      web_localhost_only: true,
      web_admin_urls: ['http://127.0.0.1:8787/'],
      web_viewer_bind: null,
      web_viewer_port: null,
      web_viewer_listening: false,
      web_viewer_urls: [],
      web_viewer_token_urls: [],
    },
    video: {
      width: 0, height: 0, fps: 30, bitrate_mbps: 16, hidpi: 1, integer_scale: false,
      max_pixel_edge: 0, adaptive_quality: true, half_fps_when_unfocused: true, quality: 'balanced',
      web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1,
      web_max_pixel_edge: 0, web_quality: 'balanced',
    },
    settings: {
      allow_input: false,
      client_cursor: true,
      input_stats: { injected_total: 0, dropped_disabled: 0, dropped_locked: 0 },
      max_extended_screens: 2,
      active_extended_screens: 0,
      max_web_viewers: 0,
      active_web_viewers: 0,
      auto_max_in_flight: true,
      max_in_flight: 2,
      view_token_enabled: false,
      web_independent_screen: false,
      web_screen_mode: 'main',
      web_require_approval: true,
      lock_action_ipad: 'pause',
      lock_action_web: 'disconnect',
      lock_delay_secs: 10,
      host_screen_locked: false,
      host_lock_enforced: false,
      p2p_relay_enabled: true,
      low_power: true,
      polling: { main_loop_ms: 250, cursor_poll_ms: 33, usb_retry_ms: 2000, admin_poll_ms: 4000 },
    },
    web_screen: { mode: 'main', independent: false, supported: true, active: false, source: 'idle', width: 1280, height: 720, logical_width: 1280, logical_height: 720, hidpi: 1 },
    web_p2p: { enabled: false, active_relays: 0, relayed_viewers: 0, max_depth: 0, peers: [] },
    cli_config: {
      mode: 'extend', wifi: true, no_usb: false, no_bonjour: false, bind_addr: '0.0.0.0',
      telemetry_port: 5026, data_port: 5027, host_name: 'TestMac', display_id: 0,
      client_cursor: true, half_fps_when_unfocused: true, web_screen_mode: 'main', web_require_approval: true,
      ping_timeout_secs: 20, idle_exit_secs: 300, trust_usb: false, require_usb_confirm: false,
      low_power: true, auto_accept: false, no_confirm: false, web_bind: '0.0.0.0:8787',
      web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1,
      web_max_pixel_edge: 0, qr: false, debug: false, all_intra: false, allow_ips: [], allow_fingerprints: [],
    },
    sessions: [
      {
        id: 1, key: '192.168.1.50', name: 'My iPad', model: 'iPad Air', transport: 'Wi-Fi',
        fingerprint: 'fp:aaaaaaaaaaaaaaaaaaaaaaaa', authorized: false, awaiting_confirm: true, streaming: false,
        logical_width: 1024, logical_height: 768, width: 1024, height: 768, hidpi: 1, is_pixel_exact: true,
        in_flight: 0, max_in_flight: 2, dropped_frames: 0, auto_max_in_flight: true,
        abr: { enabled: true, tier: 0, scale_pct: 100, target_fps: 30, target_bitrate_mbps: 16, rtt_ms: null, unfocused_fps_halved: true },
      },
    ],
    web_viewers: [],
    pending_approvals: [
      { id: 101, addr: '192.168.1.50', fingerprint: 'fp:aaaaaaaaaaaaaaaaaaaaaaaa', name: 'My iPad', model: 'iPad Air', is_usb: false, is_web: false, waiting_secs: 3 },
      { id: 202, addr: '192.168.1.50', fingerprint: 'fp:bbbbbbbbbbbbbbbbbbbbbbbb', name: 'Chrome / macOS', model: 'Web Browser', is_usb: false, is_web: true, waiting_secs: 1 },
    ],
    trusted_devices: [],
    active_preset: null,
    presets: [],
    builtin_presets: [],
    logs: [],
  };

  await env.ctx.checkAuth();
  await env.ctx.refreshAdmin();
  // Iter-10 P2-C1 regression: On the VERY FIRST refreshAdmin() with low_power=true,
  // renderConnectionGuide() must already show the low-power pause notice (NOT enableWebViewingQuick)
  // AND show the split viewer port as closed (never suggesting --web-bind 0.0.0.0:8787)!
  const lpLinksHtml = env.elements.get('viewerLinksBox').innerHTML;
  assert.ok(
    lpLinksHtml.includes('当前处于低电量模式') && !lpLinksHtml.includes('enableWebViewingQuick()'),
    `Iter-10 P2-C1: initial refreshAdmin(low_power=true) must show low-power pause notice; got: ${lpLinksHtml}`
  );
  assert.ok(
    lpLinksHtml.includes('扩展屏端口已关闭') && !lpLinksHtml.includes('--web-bind 0.0.0.0:8787'),
    `Split-port UI must show closed viewer port without --web-bind warning; got: ${lpLinksHtml}`
  );
  // Flipping low_power -> false must immediately show enableWebViewingQuick() on the very next refreshAdmin()!
  fakeAdminState.settings.low_power = false;
  await env.ctx.refreshAdmin();
  const normalLinksHtml = env.elements.get('viewerLinksBox').innerHTML;
  assert.ok(
    normalLinksHtml.includes('enableWebViewingQuick()') && !normalLinksHtml.includes('当前处于低电量模式'),
    `Iter-10 P2-C1: refreshAdmin(low_power=false) must immediately restore quick-enable button; got: ${normalLinksHtml}`
  );
  // When Viewer port opens on a random 0.0.0.0:<port>, renderConnectionGuide must show the port badge, close button, countdown & isolated notice!
  fakeAdminState.settings.max_web_viewers = 2;
  fakeAdminState.settings.port_idle_close_secs = 300;
  fakeAdminState.connection.web_viewer_listening = true;
  fakeAdminState.connection.web_viewer_port = 54321;
  fakeAdminState.connection.web_viewer_bind = '0.0.0.0:54321';
  fakeAdminState.connection.web_viewer_urls = ['http://192.168.1.10:54321/view'];
  fakeAdminState.connection.web_viewer_token_urls = ['http://192.168.1.10:54321/view?token=abc12345'];
  fakeAdminState.connection.web_viewer_idle_remaining_secs = 90;
  fakeAdminState.connection.wifi_enabled = true;
  fakeAdminState.connection.wifi_idle_remaining_secs = 125;
  await env.ctx.refreshAdmin();
  const openLinksHtml = env.elements.get('viewerLinksBox').innerHTML;
  assert.ok(
    openLinksHtml.includes('扩展屏端口已开启')
      && openLinksHtml.includes('0.0.0.0:54321')
      && openLinksHtml.includes('192.168.1.10:54321/view?token=abc12345')
      && openLinksHtml.includes('closeWebViewerPort()')
      && openLinksHtml.includes('空闲 1分30秒 后关闭'),
    `Split-port UI must show open random 0.0.0.0:<port> viewer address, close button & idle countdown; got: ${openLinksHtml}`
  );
  const wifiOpenHtml = env.elements.get('wifiConnCard').innerHTML;
  assert.ok(
    wifiOpenHtml.includes('toggleWifiPort(false)') && wifiOpenHtml.includes('空闲 2分5秒 后关闭'),
    `Wi-Fi card must render close switch & idle countdown when enabled; got: ${wifiOpenHtml}`
  );
  fakeAdminState.connection.wifi_enabled = false;
  fakeAdminState.connection.wifi_idle_remaining_secs = null;
  await env.ctx.refreshAdmin();
  const wifiClosedHtml = env.elements.get('wifiConnCard').innerHTML;
  assert.ok(
    wifiClosedHtml.includes('toggleWifiPort(true)')
      && wifiClosedHtml.includes('开启 Wi-Fi 端口')
      && wifiClosedHtml.includes('一键生成'),
    `Wi-Fi card must render dynamic enable switch & symmetric QR quick-generate button when closed; got: ${wifiClosedHtml}`
  );

  // Anti-flicker + domain-first selection regression:
  // 1) Ticking idle countdowns must NOT rewrite viewerLinksBox/wifiConnCard innerHTML!
  // 2) Non-IP domain in window.location.hostname must be prioritized FIRST for both Web & iPad Wi-Fi!
  fakeAdminState.connection.wifi_enabled = true;
  fakeAdminState.connection.wifi_endpoints = ['192.168.1.10:51234', '10.0.0.5:51234'];
  fakeAdminState.connection.lan_ips = ['192.168.1.10', '10.0.0.5'];
  fakeAdminState.connection.wifi_idle_remaining_secs = 120;
  fakeAdminState.connection.web_viewer_idle_remaining_secs = 90;
  env.ctx.window.location = { ...env.ctx.location, hostname: 'studio-host.example.lan' };
  vm.runInContext('selectedWebHost = ""; selectedWifiHost = ""; lastConnSig = "";', env.ctx);
  await env.ctx.refreshAdmin();
  const domainWebHtml = env.elements.get('viewerLinksBox').innerHTML;
  const domainWifiHtml = env.elements.get('wifiConnCard').innerHTML;
  assert.ok(
    domainWebHtml.includes('http://studio-host.example.lan:54321/view?token=abc12345')
      && domainWifiHtml.includes('studio-host.example.lan:51234'),
    `Domain hostname must be prioritized first for both Web & iPad Wi-Fi; web=${domainWebHtml} wifi=${domainWifiHtml}`
  );
  const linksEl = env.elements.get('viewerLinksBox');
  const wifiEl = env.elements.get('wifiConnCard');
  const sentinelLinks = linksEl.innerHTML;
  const sentinelWifi = wifiEl.innerHTML;
  fakeAdminState.connection.web_viewer_idle_remaining_secs = 88;
  fakeAdminState.connection.wifi_idle_remaining_secs = 118;
  await env.ctx.refreshAdmin();
  assert.equal(linksEl.innerHTML, sentinelLinks, 'Ticking web idle countdown must NOT rebuild viewerLinksBox innerHTML');
  assert.equal(wifiEl.innerHTML, sentinelWifi, 'Ticking wifi idle countdown must NOT rebuild wifiConnCard innerHTML');
  env.ctx.window.location = env.ctx.location;

  // Trusted devices UI: iPad must NOT show 设为固定主控, Web Browser MUST show it, and BOTH use double-click rename (NO standalone 改名 button)!
  fakeAdminState.trusted_devices = [
    { fingerprint: 'fp:11223344556677889900aabb', name: 'My iPad', model: 'iPad', is_web: false, auto_web_control: false, trusted_at: 1000, last_seen_at: 1000 },
    { fingerprint: 'fp:ffeeddccbbaa998877665544', name: 'Chrome / iOS', model: 'Web Browser', is_web: true, auto_web_control: true, trusted_at: 1000, last_seen_at: 1000 },
  ];
  await env.ctx.refreshAdmin();
  const trustedHtml = env.elements.get('trustedBody').innerHTML;
  const ipadRowMatch = trustedHtml.match(/<tr data-trusted-fp="fp:11223344556677889900aabb">[\s\S]*?<\/tr>/);
  const webRowMatch = trustedHtml.match(/<tr data-trusted-fp="fp:ffeeddccbbaa998877665544">[\s\S]*?<\/tr>/);
  assert.ok(ipadRowMatch && !ipadRowMatch[0].includes('btn-toggle-auto-ctrl') && !ipadRowMatch[0].includes('btn-rename-trusted') && ipadRowMatch[0].includes('trusted-name-trigger') && ipadRowMatch[0].includes('title="双击改名"'),
    `iPad trusted row must hide fixed-controller button and use double-click rename without 改名 button; got: ${ipadRowMatch && ipadRowMatch[0]}`);
  assert.ok(webRowMatch && webRowMatch[0].includes('btn-toggle-auto-ctrl') && !webRowMatch[0].includes('btn-rename-trusted') && webRowMatch[0].includes('trusted-name-trigger') && webRowMatch[0].includes('title="双击改名"'),
    `Web trusted row must show fixed-controller button and use double-click rename without 改名 button; got: ${webRowMatch && webRowMatch[0]}`);
  // Double-click inline rename invariant across ALL 3 renameable panels (trusted, presets, virtual displays):
  // zero standalone `btn-rename-*` buttons anywhere in admin.html!
  assert.ok(!adminHtml.includes('btn-rename-preset') && !adminHtml.includes('btn-rename-trusted') && !adminHtml.includes('btn-rename-vd'),
    'admin.html must not render standalone 改名 buttons — all rename triggers must be double-click on the name');
  assert.ok(adminHtml.includes('.preset-actions') && adminHtml.includes('flex-wrap: nowrap'),
    'preset card action row must use non-wrapping .preset-actions layout');
  fakeAdminState.presets = [
    { name: 'My Custom', ipad: { fps: 60, bitrate_mbps: 16, hidpi: 2 }, max_web_viewers: 2, polling: { main_loop_ms: 100, cursor_poll_ms: 20, usb_retry_ms: 1000, admin_poll_ms: 2000 }, low_power: false, allow_input: true },
  ];
  fakeAdminState.builtin_presets = [
    { name: 'BuiltIn Default', ipad: { fps: 30, bitrate_mbps: 8, hidpi: 1 }, max_web_viewers: 0, polling: { main_loop_ms: 100, cursor_poll_ms: 20, usb_retry_ms: 1000, admin_poll_ms: 2000 }, low_power: false, allow_input: false },
  ];
  fakeAdminState.virtual_displays = [
    { id: 5, name: '隐藏屏A', width: 800, height: 600, display_id: 501 },
  ];
  await env.ctx.refreshAdmin();
  const presetsHtml = env.elements.get('presetsGrid').innerHTML;
  assert.ok(presetsHtml.includes('class="preset-name-slot editable-name" data-name="My Custom" title="双击改名"'),
    `custom preset name must be double-click editable: ${presetsHtml}`);
  assert.ok(presetsHtml.includes('class="preset-name-slot">BuiltIn Default</strong>'),
    `built-in preset name must remain non-editable: ${presetsHtml}`);
  assert.ok(presetsHtml.includes('class="preset-actions"') && !presetsHtml.includes('btn-rename-preset'),
    `preset card must use compact .preset-actions without standalone 改名 button: ${presetsHtml}`);
  const vdHtml = env.elements.get('vdListBox').innerHTML;
  assert.ok(vdHtml.includes('class="vd-name-slot editable-name" data-vd-id="5" data-vd-name="隐藏屏A" title="双击改名"') && !vdHtml.includes('btn-rename-vd'),
    `virtual display row must use double-click rename without standalone 改名 button: ${vdHtml}`);
  fakeAdminState.presets = [];
  fakeAdminState.builtin_presets = [];
  fakeAdminState.virtual_displays = [];
  fakeAdminState.trusted_devices = [];
  // Dynamic Telemetry-TCP cursor warning regression: must react to streaming/udp_cursor transitions
  // even when ipadSig is unchanged or videoFormDirty === true.
  const savedSessionsForCursorTest = fakeAdminState.sessions;
  const savedClientCursorForTest = fakeAdminState.settings.client_cursor;
  fakeAdminState.settings.client_cursor = true;
  fakeAdminState.sessions = [{
    id: 1, key: '10.11.59.205', name: 'iPad', model: 'iPad', transport: 'wifi',
    authorized: true, awaiting_confirm: false, streaming: false,
    logical_width: 1024, logical_height: 768, width: 2048, height: 1536,
    native_width: 2048, native_height: 1536, hidpi: 2, is_pixel_exact: true,
    in_flight: 0, max_in_flight: 4, dropped_frames: 0, auto_max_in_flight: true,
    udp_cursor: false,
  }];
  await env.ctx.refreshAdmin();
  assert.ok(
    env.elements.get('ipadCursorWarn').classList.contains('hidden'),
    'ipadCursorWarn must stay hidden before streaming starts'
  );
  // Flip streaming -> true (ipadSig unchanged): warning must appear immediately!
  fakeAdminState.sessions[0].streaming = true;
  await env.ctx.refreshAdmin();
  assert.ok(
    !env.elements.get('ipadCursorWarn').classList.contains('hidden')
      && env.elements.get('ipadCursorWarn').textContent.includes('Telemetry TCP'),
    'ipadCursorWarn must show when Wi-Fi streaming session lacks UDP cursor'
  );
  // Even while videoFormDirty === true, switching udp_cursor -> true must hide warning immediately!
  env.ctx.setVideoDirty(true);
  fakeAdminState.sessions[0].udp_cursor = true;
  await env.ctx.refreshAdmin();
  assert.ok(
    env.elements.get('ipadCursorWarn').classList.contains('hidden'),
    'ipadCursorWarn must hide when session has UDP cursor even while form is dirty'
  );
  env.ctx.setVideoDirty(false);
  fakeAdminState.settings.client_cursor = savedClientCursorForTest;
  fakeAdminState.sessions = savedSessionsForCursorTest;
  // Restore low_power=true + closed viewer port for subsequent low-power tests below
  fakeAdminState.settings.low_power = true;
  fakeAdminState.settings.max_web_viewers = 0;
  fakeAdminState.connection.wifi_enabled = true;
  fakeAdminState.connection.web_viewer_listening = false;
  fakeAdminState.connection.web_viewer_port = null;
  fakeAdminState.connection.web_viewer_bind = null;
  fakeAdminState.connection.web_viewer_urls = [];
  fakeAdminState.connection.web_viewer_token_urls = [];
  fakeAdminState.connection.web_viewer_idle_remaining_secs = null;
  await env.ctx.refreshAdmin();
  const sessionsHtml = env.elements.get('sessionsBody').innerHTML;
  assert.ok(sessionsHtml.includes('data-id="101"'), `iPad row must wire to iPad pending ID 101; got: ${sessionsHtml}`);
  assert.ok(!sessionsHtml.includes('data-id="202"'), 'Web pending ID 202 must NEVER hijack same-IP iPad row');
  assert.ok(sessionsHtml.includes('失焦降帧'), 'session row must render unfocused half-FPS badge');

  // BUG-C7 + Iter-8 P2-C1 regression: setViewToken/rotateViewToken under low_power MUST NOT inject
  // max_web_viewers: 1 (which would clobber low_power_snapshot & disk baseline!) or falsely claim limit=1.
  lowPowerTokenBodies.length = 0;
  env.elements.get('newViewToken').value = 'tok12345';
  await env.ctx.setViewToken();
  assert.equal(
    'max_web_viewers' in lowPowerTokenBodies[0],
    false,
    `Iter-8 P2-C1: setViewToken under low_power must NOT inject max_web_viewers; got ${JSON.stringify(lowPowerTokenBodies[0])}`
  );
  assert.ok(
    !env.elements.get('viewTokenMsg').innerHTML.includes('已自动将网页观看上限设为 1'),
    'setViewToken must not lie about max_web_viewers=1 when low_power clamped it to 0'
  );
  await env.ctx.rotateViewToken();
  assert.equal(
    'max_web_viewers' in lowPowerTokenBodies[1],
    false,
    `Iter-8 P2-C1: rotateViewToken under low_power must NOT inject max_web_viewers; got ${JSON.stringify(lowPowerTokenBodies[1])}`
  );
  assert.ok(
    !env.elements.get('viewTokenMsg').innerHTML.includes('已自动将网页观看上限设为 1'),
    'rotateViewToken must not lie about max_web_viewers=1 when low_power clamped it to 0'
  );

  // Iter-9 P2-C2 regression: enableWebViewingQuick() & toggleP2pRelay() under low_power MUST NOT
  // show false-positive "enabled" toasts when backend keeps runtime clamped!
  const lpToasts = [];
  env.elements.get('toastStack').appendChild = (el) => { lpToasts.push(el.textContent); return el; };
  await env.ctx.enableWebViewingQuick();
  assert.ok(
    lpToasts.some((t) => t.includes('低电量模式')),
    `Iter-9 P2-C2: enableWebViewingQuick under low_power must note deferred low-power state; toasts=${JSON.stringify(lpToasts)}`
  );
  assert.ok(
    !lpToasts.some((t) => t.includes('已允许网页观看（观看上限设为 1）')),
    'Iter-9 P2-C2: enableWebViewingQuick must NOT emit false-positive enabled toast under low_power'
  );
  lpToasts.length = 0;
  vm.runInContext('lastP2pRelayEnabled = false;', env.ctx);
  await env.ctx.toggleP2pRelay();
  assert.ok(
    lpToasts.some((t) => t.includes('低电量模式')),
    `Iter-9 P2-C2: toggleP2pRelay under low_power must note deferred low-power state; toasts=${JSON.stringify(lpToasts)}`
  );
  assert.ok(
    !lpToasts.some((t) => t.includes('已开启局域网 P2P 加速')),
    'Iter-9 P2-C2: toggleP2pRelay must NOT emit false-positive enabled toast under low_power'
  );

  // GAP-C: confirmDanger 2-step arm / confirm / auto-disarm
  const dangerBtn = makeMockElement('dangerTestBtn');
  dangerBtn.textContent = '断开全部';
  let dangerFired = 0;
  env.ctx.confirmDanger(dangerBtn, '确认断开？', () => { dangerFired++; });
  assert.equal(dangerFired, 0, '1st click must arm, not execute');
  assert.equal(dangerBtn.textContent, '确认断开？');
  env.ctx.confirmDanger(dangerBtn, '确认断开？', () => { dangerFired++; });
  assert.equal(dangerFired, 1, '2nd click while armed must execute callback');
  assert.equal(dangerBtn.textContent, '断开全部', '2nd click must restore original label');
  // Re-arm and let auto-disarm timer fire
  const timerCountBefore = env.timers.length;
  env.ctx.confirmDanger(dangerBtn, '确认断开？', () => { dangerFired++; });
  assert.equal(dangerBtn.textContent, '确认断开？');
  const disarmTimer = env.timers.slice(timerCountBefore).find((t) => !t.cleared && !t.interval);
  assert.ok(disarmTimer, 'confirmDanger must schedule auto-disarm timer');
  disarmTimer.fn();
  assert.equal(dangerBtn.textContent, '断开全部', 'auto-disarm timer must restore original label');
  assert.equal(dangerFired, 1, 'auto-disarm must NOT execute callback');

  // P2-C7 regression: applyConfigPreset must clear dirty SKU badges via setVideoDirty(false)/setWebDirty(false)
  env.ctx.setVideoDirty(true);
  env.ctx.setWebDirty(true);
  assert.equal(env.elements.get('videoDirtyBadge').classList.contains('hidden'), false);
  await env.ctx.applyConfigPreset('极简省电');
  assert.equal(
    env.elements.get('videoDirtyBadge').classList.contains('hidden'),
    true,
    'P2-C7: applyConfigPreset must clear videoDirtyBadge UI state'
  );
  assert.equal(
    env.elements.get('webDirtyBadge').classList.contains('hidden'),
    true,
    'P2-C7: applyConfigPreset must clear webDirtyBadge UI state'
  );

  // P1-C3 + Iter-6 P2-C2 regression: applyIpadSkuSettings & applyWebSkuSettings must send ONLY changed
  // fields (diff-patch), immediately update server baseline for back-to-back toggles before refreshAdmin()
  // settles, AND saveConfigYaml/loadConfigYaml(true)/resetConfigYaml must clear dirty flags!
  const capturedSettingsBodies = [];
  let liveVideo = { ...fakeAdminState.video };
  let liveSettings = { ...fakeAdminState.settings };
  const envDiff = createDomEnv(adminHtml, {
    fetchImpl: async (url, opts) => {
      if (url === '/api/admin/state') {
        return { ok: true, status: 200, json: async () => ({ ...fakeAdminState, video: liveVideo, settings: liveSettings }) };
      }
      if (url === '/api/admin/settings' && opts?.method === 'POST') {
        const body = JSON.parse(opts.body);
        capturedSettingsBodies.push(body);
        if (typeof body.client_cursor === 'boolean') liveSettings = { ...liveSettings, client_cursor: body.client_cursor };
        if (typeof body.web_require_approval === 'boolean') liveSettings = { ...liveSettings, web_require_approval: body.web_require_approval };
        return { ok: true, status: 200, json: async () => ({ ok: true, ...liveSettings, video: liveVideo }) };
      }
      if (url === '/api/admin/config' || url === '/api/admin/config/reload' || url === '/api/admin/config/reset') {
        return { ok: true, status: 200, json: async () => ({ ok: true, yaml: 'allow_input: false\n', path: '/tmp/idis.yaml' }) };
      }
      if (url === '/api/admin/pending/decide') {
        return { ok: true, status: 200, json: async () => ({ ok: false }) };
      }
      return { ok: true, status: 200, json: async () => ({ admin_logged_in: true }) };
    },
  });
  await envDiff.ctx.checkAuth();
  await envDiff.ctx.refreshAdmin();
  // Flip ONLY clientCursor on ipadDraft -> payload must contain ONLY { client_cursor: false } (NOT fps/bitrate/hidpi!)
  vm.runInContext('ipadDraft.clientCursor = !ipadDraft.clientCursor;', envDiff.ctx);
  await envDiff.ctx.applyIpadSkuSettings();
  assert.deepEqual(
    capturedSettingsBodies[0],
    { client_cursor: false },
    `P1-C3: applyIpadSkuSettings must send diff-patch only; got ${JSON.stringify(capturedSettingsBodies[0])}`
  );
  // Iter-6 P2-C2: Immediately flip clientCursor back to true BEFORE waiting for refreshAdmin() -> MUST send { client_cursor: true }!
  vm.runInContext('ipadDraft.clientCursor = true; setVideoDirty(true);', envDiff.ctx);
  await envDiff.ctx.applyIpadSkuSettings();
  assert.deepEqual(
    capturedSettingsBodies[1],
    { client_cursor: true },
    `Iter-6 P2-C2: back-to-back applyIpadSkuSettings must use updated baseline; got ${JSON.stringify(capturedSettingsBodies[1])}`
  );
  // Flip ONLY requireApproval on webDraft -> payload must contain ONLY { web_require_approval: false }!
  vm.runInContext('webDraft.requireApproval = !webDraft.requireApproval;', envDiff.ctx);
  await envDiff.ctx.applyWebSkuSettings();
  assert.deepEqual(
    capturedSettingsBodies[2],
    { web_require_approval: false },
    `P1-C3: applyWebSkuSettings must send diff-patch only; got ${JSON.stringify(capturedSettingsBodies[2])}`
  );
  // Iter-6 P2-C2: saveConfigYaml(), loadConfigYaml(true), and resetConfigYaml() must clear video/web dirty flags!
  envDiff.ctx.setVideoDirty(true);
  envDiff.ctx.setWebDirty(true);
  await envDiff.ctx.saveConfigYaml();
  assert.equal(envDiff.elements.get('videoDirtyBadge').classList.contains('hidden'), true, 'Iter-6 P2-C2: saveConfigYaml clears videoFormDirty');
  assert.equal(envDiff.elements.get('webDirtyBadge').classList.contains('hidden'), true, 'Iter-6 P2-C2: saveConfigYaml clears webFormDirty');
  envDiff.ctx.setVideoDirty(true);
  envDiff.ctx.setWebDirty(true);
  await envDiff.ctx.loadConfigYaml(true, true);
  assert.equal(envDiff.elements.get('videoDirtyBadge').classList.contains('hidden'), true, 'Iter-6 P2-C2: loadConfigYaml(reload) clears videoFormDirty');
  assert.equal(envDiff.elements.get('webDirtyBadge').classList.contains('hidden'), true, 'Iter-6 P2-C2: loadConfigYaml(reload) clears webFormDirty');
  envDiff.ctx.setVideoDirty(true);
  envDiff.ctx.setWebDirty(true);
  await envDiff.ctx.resetConfigYaml();
  assert.equal(envDiff.elements.get('videoDirtyBadge').classList.contains('hidden'), true, 'Iter-6 P2-C2: resetConfigYaml clears videoFormDirty');
  assert.equal(envDiff.elements.get('webDirtyBadge').classList.contains('hidden'), true, 'Iter-6 P2-C2: resetConfigYaml clears webFormDirty');

  // P2-C3 regression: decidePending() when backend returns HTTP 200 { ok: false } must NOT show green success toast!
  const toastTexts = [];
  envDiff.elements.get('toastStack').appendChild = (el) => { toastTexts.push(el.textContent); return el; };
  await envDiff.ctx.decidePending(999, 'allow_once');
  assert.ok(
    toastTexts.some((t) => t.includes('已过期') || t.includes('已断开')),
    `P2-C3: decidePending({ok:false}) must warn about expired/disconnected slot; toasts=${JSON.stringify(toastTexts)}`
  );
  assert.ok(
    !toastTexts.some((t) => t.includes('已放行连接请求')),
    'P2-C3: decidePending({ok:false}) must NOT display false-positive success toast'
  );

  // Guard: SKU option chip labels must stay concise with zero parenthetical filler like (默认)/(低延迟)
  const chipLabelMatches = [...adminHtml.matchAll(/label:\s*'([^']+)'/g)].map((m) => m[1]);
  const noisyLabels = chipLabelMatches.filter((l) => /[（(]/.test(l));
  assert.deepEqual(
    noisyLabels,
    [],
    `admin.html option labels must not contain parenthetical descriptions: ${JSON.stringify(noisyLabels)}`
  );

  // Guard: Guided macOS Screen Recording permission banner & capture error banner isolation + one-click API
  const permRequests = [];
  let permStatePayload = {
    host: {
      host_name: 'MacTest',
      os: 'macos',
      arch: 'aarch64',
      version: '0.3.9',
      mode: 'Extend',
      fps: 30,
      bitrate_mbps: 16,
      wifi: true,
      usb: true,
      uptime_secs: 10,
      executable_path: '/opt/homebrew/bin/idis',
      capabilities: {
        hidpi: true,
        virtual_display: true,
        screen_lock_detection: true,
        live_abr_quality: true,
        true_capture_pause: true,
        accessibility_permission_required: true,
        accessibility_granted: false,
        screen_recording_permission_required: true,
        screen_recording_granted: false,
      },
      last_capture_error: {
        code: 'screen_recording_denied',
        source: 'ipad',
        message: 'macOS 拒绝了屏幕录制权限',
        ts_unix: 1,
      },
    },
    connection: { lan_ips: ['127.0.0.1'], web_admin_urls: ['http://127.0.0.1:8787/'], web_viewer_urls: [], wifi_endpoints: [] },
    settings: {
      allow_input: true,
      client_cursor: false,
      input_stats: {},
      wifi_enabled: true,
      max_extended_screens: 2,
      active_extended_screens: 0,
      max_web_viewers: 1,
      active_web_viewers: 0,
      auto_max_in_flight: true,
      max_in_flight: 2,
      view_token_enabled: false,
      web_screen_mode: 'follow_ipad',
      web_require_approval: false,
      lock_action_ipad: 'pause',
      lock_action_web: 'pause',
      lock_delay_secs: 10,
      low_power: false,
      polling: { main_loop_ms: 250, cursor_poll_ms: 8, usb_retry_ms: 1000, admin_poll_ms: 2000 },
    },
    video: { width: 0, height: 0, fps: 30, bitrate_mbps: 16, hidpi: 1, max_pixel_edge: 0, adaptive_quality: true, abr_sensitivity: 'balanced', web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1, web_max_pixel_edge: 0 },
    cli_config: {},
    sessions: [],
    pending_approvals: [],
    trusted_devices: [],
    web_viewers: [
      { id: 42, peer: '192.168.1.50:55123', label: 'Safari', connected_secs: 15, target_screen: 'vd:1', screen_label: '虚拟屏 · 预览屏' },
    ],
    screens: [
      { id: 'main', display_id: 1, name: '主屏幕', kind: 'main', width: 1728, height: 1117, virtual_id: null },
      { id: 'vd:1', display_id: 234, name: '预览屏', kind: 'virtual', width: 1280, height: 720, virtual_id: 1 },
    ],
    virtual_displays: [
      { id: 1, display_id: 234, name: '预览屏', width: 1280, height: 720, uptime_secs: 5 },
    ],
    presets: [],
    builtin_presets: [],
    logs: [],
  };
  const pushWindowRequests = [];
  const envPerm = createDomEnv(adminHtml, {
    fetchImpl: async (url, opts) => {
      if (url === '/api/auth/status') {
        return { ok: true, status: 200, json: async () => ({ admin_logged_in: true, viewer_logged_in: false, viewer_enabled: false }) };
      }
      if (url === '/api/admin/state') {
        return { ok: true, status: 200, json: async () => permStatePayload };
      }
      if (url === '/api/admin/permissions/request') {
        permRequests.push(JSON.parse(opts.body));
        return { ok: true, status: 200, json: async () => ({ ok: true, message: '已在主机上打开系统设置' }) };
      }
      if (url === '/api/admin/viewers/screen') {
        pushWindowRequests.push(JSON.parse(opts.body));
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  await envPerm.ctx.checkAuth();
  await envPerm.ctx.refreshAdmin();
  assert.equal(envPerm.elements.get('screenRecordingWarnBanner').classList.contains('hidden'), false, 'missing Screen Recording permission must show guided banner');
  assert.equal(envPerm.elements.get('screenRecExePath').textContent, '/opt/homebrew/bin/idis', 'banner must display host executable_path');
  assert.equal(envPerm.elements.get('captureErrorBanner').classList.contains('hidden'), true, 'screen_recording_denied must not show duplicate generic captureErrorBanner');
  assert.equal(envPerm.elements.get('accessibilityWarnBanner').classList.contains('hidden'), false, 'missing Accessibility with allow_input=true must show guided banner');

  await envPerm.ctx.requestOsPermission('screen_recording');
  assert.deepEqual(permRequests[0], { kind: 'screen_recording' }, 'requestOsPermission must POST { kind } to /api/admin/permissions/request');

  // Switch to granted + generic capture_failed -> generic banner shows exact message, permission banner hides
  permStatePayload.host.capabilities.screen_recording_granted = true;
  permStatePayload.host.last_capture_error = { code: 'capture_failed', source: 'web', message: '虚拟屏尚未就绪', ts_unix: 2 };
  await envPerm.ctx.refreshAdmin();
  assert.equal(envPerm.elements.get('screenRecordingWarnBanner').classList.contains('hidden'), true, 'granted permission must hide screenRecordingWarnBanner');
  assert.equal(envPerm.elements.get('captureErrorBanner').classList.contains('hidden'), false, 'capture_failed must show captureErrorBanner');
  assert.equal(envPerm.elements.get('captureErrorDetail').textContent, '虚拟屏尚未就绪');

  // Guard: iPad edge gesture chips must use .selected / .selected-ok (NOT undefined .active) so selected state highlights
  assert.ok(
    !/sku-chip\$\{[^}]*['"] active['"]/.test(adminHtml),
    'admin.html must never assign undefined .active class to .sku-chip (use .selected / .selected-ok)'
  );
  assert.ok(
    envPerm.elements.get('gestureEnabledChips').innerHTML.includes('sku-chip selected'),
    'gestureEnabledChips must render .selected / .selected-ok highlight class'
  );
  assert.ok(
    envPerm.elements.get('gestureEdgeZoneChips').innerHTML.includes('sku-chip selected'),
    'gestureEdgeZoneChips must render .selected highlight class'
  );
  assert.ok(
    envPerm.elements.get('gestureMinSwipeChips').innerHTML.includes('sku-chip selected'),
    'gestureMinSwipeChips must render .selected highlight class'
  );
  assert.ok(
    envPerm.elements.get('ipadScreenModeChips').innerHTML.includes('优先扩展屏')
      && envPerm.elements.get('ipadScreenModeChips').innerHTML.includes('共享主屏')
      && envPerm.elements.get('ipadScreenModeChips').innerHTML.includes('sku-chip selected-ok'),
    'ipadScreenModeChips must render 优先扩展屏 / 共享主屏 toggle with highlight'
  );
  assert.ok(
    envPerm.elements.get('gestureMoveCursorChips').innerHTML.includes('sku-chip selected')
      && envPerm.elements.get('gestureMoveCursorChips').innerHTML.includes('保持原位')
      && envPerm.elements.get('gestureMoveCursorChips').innerHTML.includes('切到当前 iPad 屏'),
    'gestureMoveCursorChips must render 保持原位 / 切到当前 iPad 屏 toggle with highlight'
  );
  assert.ok(
    envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('gesture-quick-chip selected'),
    'gestureSlotsGrid must highlight matching hotkey quick chip with .selected'
  );
  assert.ok(
    envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('value="lock_host"')
      && envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('value="close_web_sharing"'),
    'gestureSlotsGrid must expose lock_host and close_web_sharing gesture action options'
  );

  // Guard: 网页副屏 rename, window routing removal, virtual display Browse button, and per-viewer screen selector
  assert.ok(!adminHtml.includes('网页扩展屏'), 'admin.html must use 网页副屏 instead of 网页扩展屏');
  assert.ok(!adminHtml.includes('窗口归位'), 'admin.html must not contain removed 窗口归位 UI');
  assert.ok(!viewerHtml.includes('网页扩展屏'), 'viewer.html must use 网页副屏 instead of 网页扩展屏');
  assert.ok(
    envPerm.elements.get('vdListBox').innerHTML.includes('data-vd-id="1"')
      && envPerm.elements.get('vdListBox').innerHTML.includes('browseVirtualDisplay(')
      && envPerm.elements.get('vdListBox').innerHTML.includes('浏览'),
    'vdListBox must render a 浏览 button calling browseVirtualDisplay for each virtual display'
  );
  // Guard: small virtual display resolutions, chromeless Document PiP / minimal popup sizing, and trusted device online + last_connected_at display
  assert.ok(
    adminHtml.includes('value="480x320"')
      && adminHtml.includes('value="640x360"')
      && adminHtml.includes('value="custom"')
      && adminHtml.includes('id="newVdWidth"')
      && adminHtml.includes('id="newVdHeight"')
      && adminHtml.includes('documentPictureInPicture')
      && adminHtml.includes('menubar=no,toolbar=no,location=no,status=no'),
    'admin.html must support small virtual display presets/custom dimensions and Document PiP / minimal chromeless popup'
  );
  const smallPopupDims = envPerm.ctx.computeVdPopupDims(480, 320);
  assert.equal(smallPopupDims.popupW, 480, 'small 480x320 virtual display must open at crisp 480 width');
  assert.equal(smallPopupDims.popupH, 320, 'small 480x320 virtual display must open at crisp 320 height');
  assert.ok(
    adminHtml.includes('<th>状态</th>') && adminHtml.includes('<th>最后接入</th>'),
    'trusted devices table must display 状态 and 最后接入 columns'
  );
  assert.ok(
    envPerm.elements.get('viewersBody').innerHTML.includes('viewer-screen-select')
      && envPerm.elements.get('viewersBody').innerHTML.includes('data-id="42"')
      && envPerm.elements.get('viewersBody').innerHTML.includes('value="vd:1" selected')
      && envPerm.elements.get('viewersBody').innerHTML.includes('跟随默认')
      && typeof envPerm.ctx.assignViewerScreen === 'function',
    'viewersBody must render per-viewer screen selector wired to assignViewerScreen'
  );
  // Guard: iPad edge gesture 4-corner slots must NOT repeat directional swipe hints (parent header only),
  // and toggle_auto_screenshot must expose the configurable `use_ipad_screen` checkbox defaulting to checked (true).
  assert.ok(
    adminHtml.includes('左侧边缘（向右短滑 →）') && adminHtml.includes('（← 向左短滑）右侧边缘'),
    'admin.html parent .gesture-screen-bar must retain directional swipe hints'
  );
  assert.ok(
    !envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('向右短滑')
      && !envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('向左短滑')
      && !envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('gesture-slot-dir'),
    'individual edge gesture corner slots must NOT repeat 向右短滑/向左短滑 directional hints'
  );
  // Universal Hard Constraint: EVERY <div class="sku-chips" id="..."> container in admin.html
  // MUST be rendered by JS with >=2 .sku-chip buttons and >=1 highlighted (.selected / .selected-ok) chip!
  const allChipContainerIds = [...adminHtml.matchAll(/<div[^>]*class="[^"]*\bsku-chips\b[^"]*"[^>]*id="([^"]+)"/g)].map(m => m[1]);
  assert.ok(allChipContainerIds.length >= 22, `expected >=22 .sku-chips containers in admin.html, found ${allChipContainerIds.length}`);
  for (const cid of allChipContainerIds) {
    const el = envPerm.elements.get(cid);
    assert.ok(el, `missing DOM container #${cid}`);
    const html = el.innerHTML || '';
    const chipCount = (html.match(/class="sku-chip\b/g) || []).length;
    assert.ok(chipCount >= 2, `#${cid} must render >=2 .sku-chip options, got ${chipCount}`);
    assert.ok(
      /class="sku-chip\s+(?:selected|selected-ok)\b/.test(html),
      `#${cid} MUST highlight its selected option with .selected or .selected-ok (html=${html.slice(0, 200)})`
    );
  }
  // Verify toggle_auto_screenshot default checked checkbox renders cleanly when selected in a gesture slot
  const autoShotActDefault = envPerm.ctx.defaultActionForKind('toggle_auto_screenshot');
  assert.equal(autoShotActDefault.kind, 'toggle_auto_screenshot');
  assert.equal(
    autoShotActDefault.use_ipad_screen,
    true,
    'defaultActionForKind(toggle_auto_screenshot) must default use_ipad_screen to true'
  );
  envPerm.ctx.syncGesturesFromServer({
    presets: [],
    builtin_presets: [],
    settings: {
      gestures: {
        enabled: true,
        left_top_swipe_right: { kind: 'toggle_auto_screenshot' },
        left_bottom_swipe_right: { kind: 'toggle_auto_screenshot', use_ipad_screen: false },
      },
    },
  });
  assert.ok(
    envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('data-gesture-autoshot-ipad="left_top_swipe_right" checked'),
    'toggle_auto_screenshot slot must render checked use_ipad_screen checkbox by default'
  );
  assert.ok(
    envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('data-gesture-autoshot-ipad="left_bottom_swipe_right"')
      && !envPerm.elements.get('gestureSlotsGrid').innerHTML.includes('data-gesture-autoshot-ipad="left_bottom_swipe_right" checked'),
    'toggle_auto_screenshot slot must reflect unchecked use_ipad_screen=false'
  );

  // macOS single-window share UI: NEVER auto-select list[0], .win-chip.selected highlight + aria-pressed,
  // poll preservation, closed-window clear (privacy guard), push confirmation dialog & view-only viewer badge
  permStatePayload.host.supports_window_capture = true;
  permStatePayload.windows = [
    { id: 777, app: 'Safari', title: 'Docs', width: 800, height: 600, on_screen: true },
    { id: 778, app: 'Notes', title: 'Memo', width: 420, height: 320, on_screen: true },
  ];
  permStatePayload.web_viewers = [
    { id: 42, peer: '192.168.1.50:55123', label: 'Safari', connected_secs: 15, target_screen: 'window:777', screen_label: '窗口 · Safari - Docs' },
  ];
  await envPerm.ctx.refreshAdmin();
  assert.equal(
    envPerm.elements.get('windowShareCard').classList.contains('hidden'),
    false,
    'windowShareCard must be visible when host.supports_window_capture is true'
  );
  const winChipsInitial = envPerm.elements.get('shareWindowChips').innerHTML;
  assert.ok(
    !winChipsInitial.includes('class="win-chip selected"')
      && winChipsInitial.includes('class="win-chip " aria-pressed="false" data-win-id="777"')
      && winChipsInitial.includes('class="win-chip " aria-pressed="false" data-win-id="778"'),
    `shareWindowChips must NOT silently auto-select list[0] before user clicks (got: ${winChipsInitial})`
  );
  assert.equal(envPerm.elements.get('btnBrowseWindow').disabled, true, 'browse button must stay disabled until user selects a window');
  assert.equal(envPerm.elements.get('btnPushWindowToViewers').disabled, true, 'push button must stay disabled until user selects a window');

  envPerm.ctx.selectShareWindow(778);
  const winChipsAfterClick = envPerm.elements.get('shareWindowChips').innerHTML;
  assert.ok(
    winChipsAfterClick.includes('class="win-chip selected" aria-pressed="true" data-win-id="778"')
      && !winChipsAfterClick.includes('class="win-chip selected" aria-pressed="true" data-win-id="777"'),
    `selectShareWindow(778) must move .selected + aria-pressed highlight to window 778 (got: ${winChipsAfterClick})`
  );
  assert.equal(envPerm.elements.get('btnBrowseWindow').disabled, false, 'browse button must enable once a window is selected');
  assert.equal(envPerm.elements.get('btnPushWindowToViewers').disabled, false, 'push button must enable once a window is selected');

  await envPerm.ctx.refreshAdmin();
  const winChipsAfterPoll = envPerm.elements.get('shareWindowChips').innerHTML;
  assert.ok(
    winChipsAfterPoll.includes('class="win-chip selected" aria-pressed="true" data-win-id="778"'),
    'background refreshAdmin poll must preserve selected .win-chip highlight on window 778'
  );

  // Privacy regression (A1): if the selected window closes between polls, NEVER auto-switch to list[0]
  permStatePayload.windows = [
    { id: 999, app: '1Password', title: 'Vault', width: 640, height: 480, on_screen: true },
    { id: 777, app: 'Safari', title: 'Docs', width: 800, height: 600, on_screen: true },
  ];
  await envPerm.ctx.refreshAdmin();
  const winChipsAfterClose = envPerm.elements.get('shareWindowChips').innerHTML;
  assert.ok(
    !winChipsAfterClose.includes('class="win-chip selected"'),
    `closing selected window 778 MUST clear selection and NEVER auto-select 1Password (999): ${winChipsAfterClose}`
  );
  assert.ok(
    envPerm.elements.get('selectedWindowPreview').textContent.includes('所选窗口已关闭'),
    'closing selected window must inform user in selectedWindowPreview'
  );
  assert.equal(envPerm.elements.get('btnPushWindowToViewers').disabled, true, 'push button must disable when selected window closes');

  // Push confirmation dialog (A1): cancel must send 0 requests; confirm must name the window and POST
  envPerm.ctx.selectShareWindow(777);
  const confirmPrompts = [];
  envPerm.ctx.window.confirm = (msg) => { confirmPrompts.push(msg); return false; };
  pushWindowRequests.length = 0;
  await envPerm.ctx.assignSelectedWindowToViewers();
  assert.equal(confirmPrompts.length, 1, 'assignSelectedWindowToViewers must prompt confirmation');
  assert.ok(confirmPrompts[0].includes('Safari'), `confirm dialog must name target window (got: ${confirmPrompts[0]})`);
  assert.equal(pushWindowRequests.length, 0, 'cancelling confirm dialog must NOT push window to viewers');
  envPerm.ctx.window.confirm = (msg) => { confirmPrompts.push(msg); return true; };
  await envPerm.ctx.assignSelectedWindowToViewers();
  assert.equal(pushWindowRequests.length, 1, 'confirming dialog must POST /api/admin/viewers/screen');
  assert.deepEqual(pushWindowRequests[0], { id: 42, screen_id: 'window:777' });

  // Preview-only fallback for push button: when max_web_viewers == 0 and only preview viewers are online,
  // push button must stay ENABLED targeting those preview windows (and explain why when 0 viewers are online).
  permStatePayload.settings.max_web_viewers = 0;
  permStatePayload.web_viewers = [
    { id: 88, peer: '192.168.1.50:55199', label: 'Preview', connected_secs: 8, is_preview_only: true, target_screen: 'window:777', screen_label: '窗口 · Safari - Docs' },
  ];
  await envPerm.ctx.refreshAdmin();
  assert.equal(envPerm.elements.get('btnPushWindowToViewers').disabled, false, 'push button must enable when only preview viewer is online');
  assert.ok(envPerm.elements.get('btnPushWindowToViewers').textContent.includes('推送给在线预览窗 (1)'),
    `push button should indicate preview window target: ${envPerm.elements.get('btnPushWindowToViewers').textContent}`);
  pushWindowRequests.length = 0;
  await envPerm.ctx.assignSelectedWindowToViewers();
  assert.deepEqual(pushWindowRequests, [{ id: 88, screen_id: 'window:777' }]);

  permStatePayload.web_viewers = [];
  await envPerm.ctx.refreshAdmin();
  assert.equal(envPerm.elements.get('btnPushWindowToViewers').disabled, true, 'push button must disable when 0 viewers are online');
  assert.ok(envPerm.elements.get('selectedWindowPreview').textContent.includes('观看上限为 0'),
    `selectedWindowPreview must explain why push button is disabled when max_web_viewers == 0: ${envPerm.elements.get('selectedWindowPreview').textContent}`);
  permStatePayload.settings.max_web_viewers = 4;
  permStatePayload.web_viewers = [
    { id: 42, peer: '192.168.1.50:55123', label: 'Safari', connected_secs: 15, target_screen: 'window:777', screen_label: '窗口 · Safari - Docs' },
    { id: 88, peer: '192.168.1.50:55199', label: 'Preview', connected_secs: 8, is_preview_only: true, target_screen: 'window:777', screen_label: '窗口 · Safari - Docs' },
  ];
  await envPerm.ctx.refreshAdmin();
  const viewersBothHtml = envPerm.elements.get('viewersBody').innerHTML;
  assert.ok(viewersBothHtml.includes('btn-preview-viewer'),
    `remote viewer row must expose local 预览 button to verify what remote viewer sees: ${viewersBothHtml}`);
  assert.equal((viewersBothHtml.match(/btn-preview-viewer/g) || []).length, 1,
    'only non-preview remote viewer rows should show 预览 button');
  assert.ok(!envPerm.elements.get('pushIncludePreviewWrap').classList.contains('hidden'),
    'when both remote viewers and local preview windows are online, 同步本地预览窗 toggle must be visible');
  envPerm.elements.get('chkPushIncludePreview').checked = true;
  pushWindowRequests.length = 0;
  await envPerm.ctx.assignSelectedWindowToViewers();
  assert.deepEqual(pushWindowRequests, [
    { id: 42, screen_id: 'window:777' },
    { id: 88, screen_id: 'window:777' },
  ], 'push with 同步本地预览窗 checked must update both remote viewers and local preview windows');
  envPerm.elements.get('chkPushIncludePreview').checked = false;
  pushWindowRequests.length = 0;
  await envPerm.ctx.assignSelectedWindowToViewers();
  assert.deepEqual(pushWindowRequests, [
    { id: 42, screen_id: 'window:777' },
  ], 'push with 同步本地预览窗 unchecked must update only remote viewers');
  permStatePayload.web_viewers = [
    { id: 42, peer: '192.168.1.50:55123', label: 'Safari', connected_secs: 15, target_screen: 'window:777', screen_label: '窗口 · Safari - Docs' },
  ];
  await envPerm.ctx.refreshAdmin();
  assert.ok(envPerm.elements.get('pushIncludePreviewWrap').classList.contains('hidden'),
    '同步本地预览窗 toggle must hide when no local preview window is open');

  // Trusted-devices polling anti-flicker regression (A3): online device timestamp ticks must NOT rebuild #trustedBody every 2s
  permStatePayload.trusted_devices = [
    {
      fingerprint: 'fp-online-1',
      name: 'My Mac Browser',
      model: 'Web Browser',
      connected: true,
      active_connections: 1,
      last_connected_at: 1700000100,
      last_seen_at: 1700000100,
      trusted_at: 1699990000,
      expires_at: 1700086500,
      is_web: true,
      auto_web_control: false,
    },
  ];
  await envPerm.ctx.refreshAdmin();
  const trustedBodyEl = envPerm.elements.get('trustedBody');
  const trustedHtmlBefore = trustedBodyEl.innerHTML;
  let trustedHtmlWrites = 0;
  let trustedHtmlBacking = trustedHtmlBefore;
  Object.defineProperty(trustedBodyEl, 'innerHTML', {
    configurable: true,
    get() { return trustedHtmlBacking; },
    set(v) { trustedHtmlWrites += 1; trustedHtmlBacking = String(v); },
  });
  permStatePayload.trusted_devices[0].last_connected_at = 1700000102;
  permStatePayload.trusted_devices[0].last_seen_at = 1700000102;
  await envPerm.ctx.refreshAdmin();
  assert.equal(
    trustedHtmlWrites,
    0,
    'A3 regression: polling while a trusted device is online must NOT rebuild #trustedBody every 2s'
  );

  // A11 regression: trusted device with no connection history (last_connected_at=0, last_seen_at=0) must show 暂无记录 (not trusted_at)
  delete trustedBodyEl.innerHTML;
  permStatePayload.trusted_devices = [
    {
      fingerprint: 'fp-never-seen',
      name: 'Fresh Device',
      model: 'Web Browser',
      connected: false,
      active_connections: 0,
      last_connected_at: 0,
      last_seen_at: 0,
      trusted_at: 1699990000,
      expires_at: 1700086500,
      is_web: true,
      auto_web_control: false,
    },
  ];
  await envPerm.ctx.refreshAdmin();
  assert.ok(
    envPerm.elements.get('trustedBody').innerHTML.includes('暂无记录')
      && !envPerm.elements.get('trustedBody').innerHTML.includes('2023-'),
    'A11 regression: last_connected_at=0 must show 暂无记录 rather than falling back to trusted_at'
  );

  // A12 regression: emoji-safe truncation & <bdi> isolation in window chips
  const emojiTitle = '🚀'.repeat(30);
  const truncEmoji = envPerm.ctx.truncateGraphemeSafe(emojiTitle, 28);
  assert.ok(
    truncEmoji.endsWith('…') && truncEmoji.isWellFormed() && Array.from(truncEmoji).length === 29,
    'A12 regression: truncateGraphemeSafe must never split emoji surrogate pairs'
  );
  assert.ok(
    envPerm.elements.get('shareWindowChips').innerHTML.includes('<bdi>'),
    'A12 regression: .win-chip label must be wrapped in <bdi> for RTL safety'
  );

  // A10 regression: openScreenPreviewPopup handles blocked popup & early-closed PiP window without false success or surprise tab
  let openCalls = [];
  const origWinOpen = envPerm.ctx.window.open;
  const origPip = envPerm.ctx.window.documentPictureInPicture;
  const msgMock = { className: '', textContent: '' };
  envPerm.ctx.window.documentPictureInPicture = null;
  envPerm.ctx.window.open = (...args) => { openCalls.push(args); return null; };
  // Mock /api/admin/screens/browse in a lightweight isolated env
  const envPop = createDomEnv(adminHtml, {
    fetchImpl: async (url) => {
      if (url === '/api/admin/screens/browse') {
        return { ok: true, status: 200, json: async () => ({ viewer_port: 8788, path: '/view?popup=1&screen=main&ticket=t1', screen_label: '主屏幕' }) };
      }
      return { ok: true, status: 200, json: async () => permStatePayload };
    },
  });
  let popOpenCount = 0;
  envPop.ctx.window.documentPictureInPicture = null;
  envPop.ctx.window.open = () => { popOpenCount += 1; return null; };
  await envPop.ctx.openScreenPreviewPopup('main', 640, 480, msgMock, '主屏幕');
  assert.ok(
    msgMock.textContent.includes('拦截了弹窗') && msgMock.className.includes('warn'),
    `A10 regression: blocked window.open must warn user instead of reporting success (got: ${msgMock.textContent})`
  );
  // Early-closed Document PiP window must cancel cleanly and NOT spawn a surprise fallback tab
  let surpriseTabOpens = 0;
  envPop.ctx.window.open = () => { surpriseTabOpens += 1; return {}; };
  envPop.ctx.window.documentPictureInPicture = {
    requestWindow: async () => ({
      closed: true,
      document: {
        title: '',
        body: { style: {}, appendChild() {} },
        createElement: () => ({ style: {}, setAttribute() {} }),
      },
      addEventListener() {},
      close() {},
    }),
  };
  await envPop.ctx.openScreenPreviewPopup('main', 640, 480, msgMock, '主屏幕');
  assert.equal(surpriseTabOpens, 0, 'A10 regression: early-closed PiP window must NOT fall through to a surprise window.open tab');
  assert.ok(msgMock.textContent.includes('已取消'), `A10 regression: early-closed PiP must report cancel (got: ${msgMock.textContent})`);
  envPerm.ctx.window.open = origWinOpen;
  envPerm.ctx.window.documentPictureInPicture = origPip;
  void openCalls;
  void popOpenCount;

  const viewersWindowHtml = envPerm.elements.get('viewersBody').innerHTML;
  assert.ok(
    viewersWindowHtml.includes('单窗仅观看')
      && !viewersWindowHtml.includes('设为主控')
      && viewersWindowHtml.includes('value="window:777" selected'),
    `viewersBody must show 单窗仅观看 badge and omit 设为主控 for window:777 viewers (got: ${viewersWindowHtml})`
  );
  // UX-F5 regression: volatile window title changes must NOT rebuild #viewersBody or steal focus from #shareWindowChips
  const viewersBodyEl = envPerm.elements.get('viewersBody');
  let viewersWrites = 0;
  let viewersBacking = viewersBodyEl.innerHTML;
  Object.defineProperty(viewersBodyEl, 'innerHTML', {
    configurable: true,
    get() { return viewersBacking; },
    set(v) { viewersWrites += 1; viewersBacking = String(v); },
  });
  permStatePayload.windows = [
    { id: 999, app: '1Password', title: 'Vault - Updated Tab 2', width: 640, height: 480, on_screen: true },
    { id: 777, app: 'Safari', title: 'Docs - Live Clock 09:55', width: 800, height: 600, on_screen: true },
  ];
  await envPerm.ctx.refreshAdmin();
  assert.equal(
    viewersWrites,
    0,
    'UX-F5 regression: volatile window title change in screenOpts must NOT rebuild #viewersBody'
  );
  delete viewersBodyEl.innerHTML;
}
console.log('PASS [3/6]: admin.html pendingByAddr isolation, XSS escaping, exhaustive .sku-chips highlights & gestures');

// =========================================================================
// 4. Verify CLI command builder flags match Rust AppConfig CLI grammar
// =========================================================================
{
  const env = createDomEnv(adminHtml, {
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({}) }),
  });
  const cli = env.ctx.buildCliCommand({
    cli_config: {
      mode: 'extend', wifi: true, no_usb: false, no_bonjour: false, bind_addr: '0.0.0.0',
      telemetry_port: 5026, data_port: 5027, host_name: 'Mac', display_id: 0,
      client_cursor: true, half_fps_when_unfocused: true, web_screen_mode: 'main', web_require_approval: true,
      ping_timeout_secs: 20, idle_exit_secs: 300, trust_usb: false, require_usb_confirm: false,
      low_power: false, auto_accept: false, no_confirm: false, web_bind: '0.0.0.0:8787',
      web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1,
      web_max_pixel_edge: 0, ffmpeg_path: '/opt/custom/bin/ffmpeg', qr: false, debug: false, all_intra: false, allow_ips: [], allow_fingerprints: [],
    },
    video: {
      width: 0, height: 0, fps: 30, bitrate_mbps: 16, hidpi: 1, integer_scale: false,
      max_pixel_edge: 0, adaptive_quality: true, abr_sensitivity: 'conservative', half_fps_when_unfocused: true,
      web_width: 1280, web_height: 720, web_fps: 30, web_bitrate_mbps: 16, web_hidpi: 1, web_max_pixel_edge: 0,
    },
    settings: {
      allow_input: true, client_cursor: true, max_extended_screens: 2, max_web_viewers: 4,
      auto_max_in_flight: true, max_in_flight: 2, web_screen_mode: 'main', web_require_approval: true,
      lock_action_ipad: 'pause', lock_action_web: 'disconnect', lock_delay_secs: 10, low_power: false,
      ffmpeg_path: '/opt/custom/bin/ffmpeg',
      screenshot_dir: '/tmp/idis-shots',
    },
  });
  assert.ok(cli.includes('--client-cursor'), `expected --client-cursor in: ${cli}`);
  assert.ok(cli.includes('--half-fps-unfocused'), `expected --half-fps-unfocused in: ${cli}`);
  assert.ok(cli.includes('--abr-sensitivity conservative'), `expected --abr-sensitivity conservative in: ${cli}`);
  assert.ok(cli.includes('--web-screen-mode main'), `expected --web-screen-mode main in: ${cli}`);
  assert.ok(cli.includes('--web-require-approval'), `expected --web-require-approval in: ${cli}`);
  assert.ok(cli.includes('--ffmpeg-path /opt/custom/bin/ffmpeg'), `expected --ffmpeg-path in: ${cli}`);
  assert.ok(cli.includes('--screenshot-dir /tmp/idis-shots'), `expected --screenshot-dir in: ${cli}`);
  assert.ok(typeof env.ctx.saveFfmpegPath === 'function' && env.elements.has('ffmpegPathInput'), 'admin.html must expose ffmpegPathInput and saveFfmpegPath');
  assert.ok(typeof env.ctx.saveScreenshotDir === 'function' && env.elements.has('globalScreenshotDirInput'), 'admin.html must expose globalScreenshotDirInput and saveScreenshotDir');
  assert.ok(adminHtml.includes('<span>全局配置</span>'), 'admin.html must rename 安全与策略 to 全局配置');
  assert.ok(!adminHtml.includes('<span>安全与策略</span>'), 'admin.html must not leave legacy 安全与策略 card title');
  assert.ok(typeof env.ctx.buildIpadScreenOptions === 'function' && typeof env.ctx.setIpadSessionScreen === 'function', 'admin.html must expose iPad mirror screen selector helpers');
  const ipadOpts = env.ctx.buildIpadScreenOptions([
    { id: 'main', kind: 'main', name: '电脑主屏幕', display_id: 1, width: 1440, height: 900 },
    { id: 'display:2', kind: 'display', name: '外接显示器', display_id: 2, width: 1920, height: 1080 },
    { id: 'vd:1', kind: 'virtual', name: '工作屏', display_id: 101, width: 1280, height: 720 },
    { id: 'ipad:self-fp', kind: 'ipad', name: 'My iPad', display_id: 102, width: 1024, height: 768 },
    { id: 'ipad:other-fp', kind: 'ipad', name: 'Second iPad', display_id: 103, width: 1024, height: 768 },
    { id: 'independent', kind: 'web', name: '独立网页副屏', display_id: 104, width: 1280, height: 720 },
  ], { fingerprint: 'SELF-FP', name: 'My iPad', key: '10.0.0.9' }, true);
  assert.ok(ipadOpts.some(o => o.value === 'extend'), 'iPad screen options must include extend');
  assert.ok(ipadOpts.some(o => o.value === 'main'), 'iPad screen options must include main');
  assert.ok(ipadOpts.some(o => o.value === 'display:2'), 'iPad screen options must include external display');
  assert.ok(ipadOpts.some(o => o.value === 'vd:1'), 'iPad screen options must include standalone virtual display');
  assert.ok(ipadOpts.some(o => o.value === 'ipad:other-fp'), 'iPad screen options must include other iPad');
  assert.ok(!ipadOpts.some(o => o.value === 'ipad:self-fp'), 'iPad screen options must exclude self case-insensitively');
  assert.ok(ipadOpts.some(o => o.value === 'independent'), 'iPad screen options must include active independent web screen');
  assert.ok(!env.ctx.buildIpadScreenOptions([{ id: 'main', kind: 'main', name: '电脑主屏幕', display_id: 1 }], 'self-fp', true).some(o => o.value === 'independent'), 'iPad screen options must not offer inactive independent web screen');
  assert.ok(typeof env.ctx.mountInlineRename === 'function', 'admin.html must centralize inline rename in mountInlineRename');
  assert.ok(adminHtml.includes('id="autoShotMaxCountInput" type="number" min="0" max="10000"'), 'autoShotMaxCountInput max must match backend 10000 cap');
  assert.ok(adminHtml.includes('<span>持续截屏</span>'), 'admin.html must title the card 持续截屏');
  assert.ok(!adminHtml.includes('定时 / 变化持续截屏'), 'admin.html must not contain legacy title 定时 / 变化持续截屏');
  assert.ok(typeof env.ctx.startAutoScreenshot === 'function' && typeof env.ctx.stopAutoScreenshot === 'function' && env.elements.has('autoScreenshotCard'), 'admin.html must expose continuous screenshot card and controls');
  assert.ok(adminHtml.includes("kind: 'toggle_auto_screenshot'"), 'GESTURE_ACTION_OPTIONS must include toggle_auto_screenshot');
  // Verify autoShotIntervalChips & autoShotDurationChips highlight on default load, chip click, manual edit & poll
  assert.ok(
    env.elements.get('autoShotIntervalChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-interval="5"'),
    'autoShotIntervalChips must highlight default 5 秒 on load'
  );
  assert.ok(
    env.elements.get('autoShotDurationChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-duration="0"'),
    'autoShotDurationChips must highlight default 不限 on load'
  );
  env.ctx.setAutoShotInterval(30);
  assert.ok(
    env.elements.get('autoShotIntervalChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-interval="30"')
      && !env.elements.get('autoShotIntervalChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-interval="5"'),
    'setAutoShotInterval(30) must move .selected highlight to 30 秒'
  );
  env.ctx.setAutoShotDuration(1800);
  assert.ok(
    env.elements.get('autoShotDurationChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-duration="1800"'),
    'setAutoShotDuration(1800) must move .selected highlight to 30 分钟'
  );
  // Manual custom input (not matching preset) clears preset highlight; matching preset restores it
  env.elements.get('autoShotIntervalInput').value = '17';
  env.ctx.onAutoShotFormEdit();
  assert.ok(
    !env.elements.get('autoShotIntervalChips').innerHTML.includes('sku-chip selected'),
    'non-preset manual interval must clear .selected from preset chips'
  );
  env.elements.get('autoShotIntervalInput').value = '10';
  env.ctx.onAutoShotFormEdit();
  assert.ok(
    env.elements.get('autoShotIntervalChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-interval="10"'),
    'matching manual interval (10) must highlight 10 秒 chip'
  );
  // Verify renderAutoScreenshot updates badge, summary & synced chip highlights cleanly
  env.ctx.renderAutoScreenshot({
    host: { supports_independent_web_screen: true },
    screens: [
      { id: 'main', kind: 'main', name: '电脑主屏幕', display_id: 1, width: 1440, height: 900 },
      { id: 'vd:1', kind: 'virtual', name: '工作屏', display_id: 101, width: 1280, height: 720 },
    ],
    auto_screenshot: {
      running: true,
      screen_id: 'vd:1',
      screen_label: '虚拟屏 · 工作屏',
      mode: 'on_change',
      interval_secs: 5,
      duration_secs: 300,
      remaining_secs: 240,
      max_count: 20,
      stop_on_lock: true,
      stop_on_screen_gone: true,
      captured_count: 3,
      skipped_unchanged: 7,
      waiting_for_change: true,
      last_saved_path: '/tmp/idis-shots/idis-2026-12-02/auto_vd_1_120000_000.png',
    },
  });
  assert.equal(env.elements.get('autoShotStatusBadge').textContent, '等待画面变化');
  assert.ok(env.elements.get('autoShotSummary').textContent.includes('已保存 3 张'));
  assert.ok(env.elements.get('autoShotSummary').textContent.includes('跳过静止 7 次'));
  assert.ok(
    env.elements.get('autoShotIntervalChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-interval="5"'),
    'renderAutoScreenshot must keep 5 秒 chip highlighted for running task'
  );
  assert.ok(
    env.elements.get('autoShotDurationChips').innerHTML.includes('class="sku-chip selected" aria-pressed="true" data-auto-duration="300"'),
    'renderAutoScreenshot must keep 5 分钟 chip highlighted for running task'
  );
}
console.log('PASS [4/6]: admin.html CLI builder & continuous screenshot chip sync verified');

// =========================================================================
// 5. Static Objective-C Selector Integrity Check on macos/bridge.m (BUG-B2-1 Guard)
// =========================================================================
{
  const bridgeSrc = fs.readFileSync(path.join(repoRoot, 'macos/bridge.m'), 'utf8');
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
      && startScCode.includes('kCVPixelFormatType_32BGRA')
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
    /#\[cfg\(not\(windows\)\)\]\s*\nuse crate::protocol::framing::\{write_canal_block, write_canal_parts\};/.test(wifiSrc),
    'src/transport/wifi.rs must gate write_canal_block/write_canal_parts under #[cfg(not(windows))] to keep Windows clippy clean'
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
      && bridgeSrc.includes('sc_window_resize_applied')
      && bridgeSrc.includes('sc_window_resize_max_freeze')
      && bridgeSrc.includes('windowFreezeStartNs')
      && bridgeSrc.includes('lastWindowReconfigNs')
      && bridgeSrc.includes('id_window_backing_scale')
      && bridgeSrc.includes('lastWindowScaleFactor')
      && bridgeSrc.includes('lastWindowContentRect')
      && bridgeSrc.includes('self.modeCheckCounter % 30 == 0'),
    'B2/B3/B4 regression: lightweight updateConfiguration resize, max-freeze cap, Retina backing scale, and 1Hz/contentRect detection must exist in macos/bridge.m'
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
      && bridgeSrc.includes('CVPixelBufferRetain(strongSelf.lastPixelBuffer)'),
    'macos/bridge.m must provide id_macos_display_screenshot_png and preserve lastPixelBuffer across refineTimer'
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
    // Rule 3: CSS MUST define distinct .sku-chip.selected and .sku-chip.selected-ok highlight rules
    assert.ok(
      /\.sku-chip\.selected\s*\{[^}]*background:[^}]*border-color:[^}]*color:/s.test(html)
        && /\.sku-chip\.selected-ok\s*\{[^}]*background:[^}]*border-color:[^}]*color:/s.test(html),
      `${name} CSS must define distinct background, border-color, and color for .sku-chip.selected and .sku-chip.selected-ok`
    );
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
