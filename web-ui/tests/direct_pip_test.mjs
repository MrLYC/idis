import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createDirectPipController } from '../src/player/directPipController.mjs';

function makeHarness({ activationActive = true, pipSupported = true, asyncSourceOpen = false, onFault = null } = {}) {
  const wsList = [];
  const msList = [];
  const timers = new Map();
  let nextTimerId = 1;
  let nowMs = 1000;
  let videoEl = null;

  class FakeSourceBuffer {
    constructor() {
      this.mode = 'segments';
      this.updating = false;
      this.appended = [];
      this.removed = [];
      this.aborted = 0;
      this.buffered = { length: 1, start: () => 0, end: () => 1.0 };
      this.listeners = new Map();
      this.throwOnAppend = null;
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    emit(ev) {
      for (const fn of this.listeners.get(ev) || []) fn();
    }
    abort() {
      this.aborted++;
      this.updating = false;
    }
    remove(s, e) {
      this.removed.push([s, e]);
    }
    appendBuffer(buf) {
      if (this.throwOnAppend) {
        const err = this.throwOnAppend;
        this.throwOnAppend = null;
        throw err;
      }
      this.appended.push(buf);
      this.emit('updateend');
    }
  }

  class FakeMediaSource {
    static isTypeSupported(mime) {
      return mime.includes('avc1');
    }
    constructor() {
      this.readyState = asyncSourceOpen ? 'closed' : 'open';
      this.sbs = [];
      this.ended = false;
      this.listeners = new Map();
      msList.push(this);
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
      if (ev === 'sourceopen' && !asyncSourceOpen) fn();
    }
    open() {
      this.readyState = 'open';
      for (const fn of this.listeners.get('sourceopen') || []) fn();
    }
    addSourceBuffer() {
      const sb = new FakeSourceBuffer();
      this.sbs.push(sb);
      return sb;
    }
    removeSourceBuffer(sb) {
      const idx = this.sbs.indexOf(sb);
      if (idx >= 0) this.sbs.splice(idx, 1);
    }
    endOfStream() {
      this.ended = true;
      this.readyState = 'ended';
    }
  }

  class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      this.closed = false;
      wsList.push(this);
    }
    send(msg) {
      this.sent.push(msg);
    }
    close() {
      this.closed = true;
      this.readyState = 3;
    }
  }

  const doc = {
    pictureInPictureEnabled: pipSupported,
    pictureInPictureElement: null,
    exitPictureInPicture: async () => {
      const prev = doc.pictureInPictureElement;
      doc.pictureInPictureElement = null;
      if (prev) prev.emit('leavepictureinpicture');
    },
    body: {
      appendChild(el) {
        el.isConnected = true;
        videoEl = el;
      },
    },
    createElement() {
      const listeners = new Map();
      const el = {
        id: '',
        isConnected: false,
        readyState: 2,
        paused: false,
        currentTime: 0.5,
        playbackRate: 1.0,
        buffered: { length: 1, start: () => 0, end: () => 0.6 },
        style: {},
        src: '',
        srcAssignments: 0,
        setAttribute() {},
        removeAttribute(k) {
          if (k === 'src') this._src = '';
        },
        load() {},
        play: () => Promise.resolve(),
        pause() {
          this.paused = true;
        },
        addEventListener(ev, fn, opts) {
          if (!listeners.has(ev)) listeners.set(ev, []);
          listeners.get(ev).push({ fn, once: !!opts?.once });
        },
        removeEventListener(ev, fn) {
          const arr = listeners.get(ev);
          if (!arr) return;
          listeners.set(ev, arr.filter((x) => x.fn !== fn));
        },
        emit(ev) {
          const arr = [...(listeners.get(ev) || [])];
          for (const item of arr) {
            if (item.once) this.removeEventListener(ev, item.fn);
            item.fn();
          }
        },
        requestPictureInPicture: pipSupported
          ? async () => {
              doc.pictureInPictureElement = el;
              el.emit('enterpictureinpicture');
            }
          : undefined,
      };
      Object.defineProperty(el, 'src', {
        get() { return this._src || ''; },
        set(val) {
          this._src = val;
          this.srcAssignments++;
        },
      });
      return el;
    },
  };

  class FakeHTMLVideoElement {}
  if (pipSupported) {
    FakeHTMLVideoElement.prototype.requestPictureInPicture = () => Promise.resolve();
  }

  let uaActive = activationActive;
  const winListeners = new Map();
  const ctrl = createDirectPipController({
    document: doc,
    window: {
      addEventListener(ev, fn) {
        if (!winListeners.has(ev)) winListeners.set(ev, []);
        winListeners.get(ev).push(fn);
      },
    },
    navigator: {
      userActivation: { get isActive() { return uaActive; } },
    },
    URL: {
      createObjectURL: () => `blob:ms-${msList.length}`,
      revokeObjectURL: () => {},
    },
    WebSocket: FakeWebSocket,
    MediaSource: FakeMediaSource,
    HTMLVideoElement: FakeHTMLVideoElement,
    getLocation: () => ({ protocol: 'http:', host: '127.0.0.1:8787' }),
    setTimeout: (fn, ms) => {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout: (id) => {
      timers.delete(id);
    },
    now: () => nowMs,
    onFault,
  });

  return {
    ctrl,
    doc,
    wsList,
    msList,
    timers,
    getVideo: () => videoEl,
    setActivation: (v) => { uaActive = v; },
    advanceNow: (delta) => { nowMs += delta; },
    flushTimers: (msFilter) => {
      for (const [id, t] of [...timers.entries()]) {
        if (msFilter === undefined || t.ms === msFilter) {
          timers.delete(id);
          t.fn();
        }
      }
    },
  };
}

function sendInitAndIdr(ws, screen, width = 1024, height = 730, reset = true) {
  ws.onmessage({
    data: JSON.stringify({
      type: 'init',
      codec: 'avc1.42c01f',
      width,
      height,
      epoch: 1,
      reset,
      screen_label: screen,
    }),
  });
  ws.onmessage({ data: new Uint8Array([1, 0x66, 0x74, 0x79, 0x70]).buffer });
  ws.onmessage({ data: new Uint8Array([2, 0x6d, 0x6f, 0x6f, 0x66]).buffer });
}

describe('directPipController', () => {
  it('enters ready state when user gesture expires (Safari/slow link) and pops PiP synchronously on 2nd click', async () => {
    const h = makeHarness({ activationActive: false });
    const statuses = [];
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor', (t, k) => statuses.push([k, t]));
    const ws = h.wsList[0];
    assert.ok(ws.url.endsWith('/api/admin/screens/ws?screen=window%3A10'));
    sendInitAndIdr(ws, 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;

    assert.equal(h.ctrl.getState().readyScreenId, 'window:10');
    assert.equal(h.ctrl.getState().activeScreenId, null);
    assert.equal(ws.closed, false, 'stream must remain warm for the synchronous 2nd click');

    // Second click enters PiP synchronously without opening a new WebSocket
    h.setActivation(true);
    await h.ctrl.toggleDirectScreenPip('window:10', 'Editor', (t, k) => statuses.push([k, t]));
    assert.equal(h.wsList.length, 1);
    assert.equal(h.ctrl.getState().activeScreenId, 'window:10');
    assert.equal(h.ctrl.getState().readyScreenId, null);
  });

  it('reuses attached MediaSource when switching screens inside active PiP (zero video.src swap)', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;

    assert.equal(h.ctrl.getState().activeScreenId, 'window:10');
    const srcAssignsBefore = h.getVideo().srcAssignments;
    const msCountBefore = h.msList.length;

    const p2 = h.ctrl.toggleDirectScreenPip('window:20', 'Terminal');
    assert.equal(h.wsList[0].closed, true);
    sendInitAndIdr(h.wsList[1], 'Terminal', 836, 586, true);
    await p2;

    assert.equal(h.ctrl.getState().activeScreenId, 'window:20');
    assert.equal(h.msList.length, msCountBefore, 'must reuse existing MediaSource during PiP screen switch');
    assert.equal(h.getVideo().srcAssignments, srcAssignsBefore, 'must NEVER swap video.src while PiP is open');
    assert.ok(h.msList[0].sbs[0].aborted >= 1, 'must soft-reset SourceBuffer via abort()');
  });

  it('respects user closing PiP during an in-flight screen switch (never reopens PiP)', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;

    const p2 = h.ctrl.toggleDirectScreenPip('window:20', 'Terminal');
    // User closes PiP window BEFORE new screen's first IDR arrives
    h.doc.pictureInPictureElement = null;
    h.getVideo().emit('leavepictureinpicture');
    sendInitAndIdr(h.wsList[1], 'Terminal', 836, 586, true);
    h.getVideo().emit('loadeddata');
    await p2;

    assert.equal(h.doc.pictureInPictureElement, null, 'PiP must stay closed after user closed it mid-switch');
    assert.equal(h.ctrl.getState().activeScreenId, null);
    assert.equal(h.wsList[1].closed, true);
  });

  it('recovers from QuotaExceededError by requesting fresh IDR and preserves init', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;

    const sb = h.msList[0].sbs[0];
    const quotaErr = new Error('full');
    quotaErr.name = 'QuotaExceededError';
    sb.throwOnAppend = quotaErr;
    h.wsList[0].onmessage({ data: new Uint8Array([3, 0x6d, 0x6f, 0x6f, 0x66]).buffer });

    assert.equal(h.ctrl._debug().awaitingIdr, true, 'QuotaExceededError must re-arm awaitingIdr');
    assert.ok(h.wsList[0].sent.some((s) => s.includes('need_idr')), 'QuotaExceededError must send need_idr');
  });

  it('auto-closes PiP and stops stream on SourceBuffer error', async () => {
    const h = makeHarness({ activationActive: true });
    const msgs = [];
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor', (t, k) => msgs.push([k, t]));
    sendInitAndIdr(h.wsList[0], 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;

    h.msList[0].sbs[0].emit('error');
    await new Promise((r) => setImmediate(r));
    assert.equal(h.ctrl.getState().activeScreenId, null);
    assert.equal(h.wsList[0].closed, true);
    assert.ok(msgs.some(([k]) => k === 'warn'));
  });

  it('reports unsupported cleanly on browsers without Video PiP (e.g. Firefox)', async () => {
    const h = makeHarness({ pipSupported: false });
    assert.equal(h.ctrl.isDirectVideoPipSupported(), false);
    const msgs = [];
    await h.ctrl.toggleDirectScreenPip('window:10', 'Editor', (t, k) => msgs.push([k, t]));
    assert.equal(h.wsList.length, 0);
    assert.ok(msgs.some(([k, t]) => k === 'warn' && t.includes('不支持')));
  });

  it('settles mid-PiP screen switch on a static window even when sb.updating defers softReset', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;

    // Simulate SourceBuffer mid-append (updating=true) right when user switches to a static window
    const sb = h.msList[0].sbs[0];
    sb.updating = true;
    const msgs = [];
    const p2 = h.ctrl.toggleDirectScreenPip('window:20', 'StaticDoc', (t, k) => msgs.push([k, t]));
    // Static window sends init + its ONLY IDR while sb.updating is still true
    sendInitAndIdr(h.wsList[1], 'StaticDoc', 480, 270, true);
    // Previous append finishes -> deferredSoftReset runs -> queued init + IDR append & finish
    sb.updating = false;
    sb.emit('updateend');
    await p2;

    assert.equal(h.ctrl.getState().activeScreenId, 'window:20');
    assert.equal(h.doc.pictureInPictureElement, h.getVideo());
    assert.ok(msgs.some(([k, t]) => k === 'ok' && t.includes('已切换至')));
  });

  it('unconditionally closes when UI activeScreenId matches even if browser PiP element desynced', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    h.getVideo().emit('loadeddata');
    await p1;
    assert.equal(h.ctrl.getState().activeScreenId, 'window:10');

    // Simulate browser PiP state desync (pictureInPictureElement cleared without leave event)
    h.doc.pictureInPictureElement = null;
    const msgs = [];
    await h.ctrl.toggleDirectScreenPip('window:10', 'Editor', (t, k) => msgs.push([k, t]));
    assert.equal(h.wsList.length, 1, 'clicking 关闭画中画 must NEVER open a new WS');
    assert.equal(h.wsList[0].closed, true);
    assert.equal(h.ctrl.getState().activeScreenId, null);
    assert.ok(msgs.some(([, t]) => t.includes('已关闭')));
  });

  it('cancels immediately when clicking a busy screen button instead of locking out for 6s', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:99', 'OffscreenWin');
    assert.equal(h.ctrl.getState().busyScreenId, 'window:99');
    const msgs = [];
    await h.ctrl.toggleDirectScreenPip('window:99', 'OffscreenWin', (t, k) => msgs.push([k, t]));
    await p1;
    assert.equal(h.ctrl.getState().busyScreenId, null);
    assert.equal(h.ctrl.getState().activeScreenId, null);
    assert.equal(h.wsList[0].closed, true);
    assert.ok(msgs.some(([, t]) => t.includes('已取消')));
  });

  it('surfaces backend capture_hint immediately instead of waiting for 6s timeout', async () => {
    const h = makeHarness({ activationActive: true });
    const msgs = [];
    const p1 = h.ctrl.toggleDirectScreenPip('window:42', 'HiddenWin', (t, k) => msgs.push([k, t]));
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: 'capture_hint',
        code: 'window_offscreen',
        message: '目标窗口已最小化或位于其他桌面，macOS 无法采集隐藏窗口画面，请先在 Mac 上切回前台',
      }),
    });
    await p1;
    assert.equal(h.ctrl.getState().busyScreenId, null);
    assert.equal(h.ctrl.getState().activeScreenId, null);
    assert.equal(h.wsList[0].closed, true);
    assert.ok(msgs.some(([k, t]) => k === 'warn' && t.includes('最小化')));
  });

  it('waits for non-zero videoWidth before entering PiP and exits both standard + webkit PiP', async () => {
    const h = makeHarness({ activationActive: true });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    const v = h.getVideo();
    v.videoWidth = 0;
    v.webkitPresentationMode = 'inline';
    v.webkitSetPresentationMode = (m) => { v.webkitPresentationMode = m; };
    sendInitAndIdr(h.wsList[0], 'Editor');
    v.emit('loadeddata');
    // Should still be busy because videoWidth === 0 (no decoded frame yet)
    assert.equal(h.ctrl.getState().busyScreenId, 'window:10');
    v.videoWidth = 1024;
    v.emit('resize');
    await p1;
    assert.equal(h.ctrl.getState().activeScreenId, 'window:10');

    // Simulate Safari dual API where both pictureInPictureElement and webkitPresentationMode are set
    v.webkitPresentationMode = 'picture-in-picture';
    await h.ctrl.closeDirectPip();
    assert.equal(h.doc.pictureInPictureElement, null);
    assert.equal(v.webkitPresentationMode, 'inline');
  });

  it('reports pip_close_failed, mse_stall, and pip_black_frame to self-check onFault probe', async () => {
    const faults = [];
    const h = makeHarness({
      activationActive: true,
      onFault: (kind, summary, detail) => faults.push({ kind, summary, detail }),
    });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    const v = h.getVideo();
    v.videoWidth = 1024;
    v.emit('loadeddata');
    await p1;

    // 1) Multi-range MSE gap triggers mse_stall probe
    h.advanceNow(6000);
    v.buffered = {
      length: 2,
      start: (i) => (i === 0 ? 0 : 0.95),
      end: (i) => (i === 0 ? 0.21 : 1.15),
    };
    v.currentTime = 0.21;
    h.wsList[0].onmessage({ data: new Uint8Array([3, 0x6d, 0x6f, 0x6f, 0x66]).buffer });
    assert.ok(faults.some((f) => f.kind === 'mse_stall'), 'must emit mse_stall on multi-range gap');

    // 2) Active PiP with 0px decoded frame across 3 live-guard ticks (1.5s) triggers pip_black_frame
    h.advanceNow(11000);
    v.videoWidth = 0;
    v.readyState = 1;
    h.flushTimers(500);
    h.flushTimers(500);
    h.flushTimers(500);
    assert.ok(faults.some((f) => f.kind === 'pip_black_frame'), 'must emit pip_black_frame when active PiP has no decoded frame');

    // 3) Wedged exitPictureInPicture that throws & leaves PiP active triggers pip_close_failed + force-detach
    let removed = false;
    v.remove = () => { removed = true; };
    h.doc.exitPictureInPicture = async () => { throw new Error('blocked_exit'); };
    await h.ctrl.closeDirectPip();
    assert.ok(faults.some((f) => f.kind === 'pip_close_failed'), 'must emit pip_close_failed when exit fails');
    assert.equal(removed, true, 'must forcibly detach wedged video element when exit fails');
  });

  it('reports quota_exceeded, sourcebuffer_error, mse_error, and abnormal ws_error to onFault', async () => {
    const faults = [];
    const h = makeHarness({
      activationActive: true,
      onFault: (kind, summary, detail) => faults.push({ kind, summary, detail }),
    });
    const p1 = h.ctrl.toggleDirectScreenPip('window:10', 'Editor');
    sendInitAndIdr(h.wsList[0], 'Editor');
    const v = h.getVideo();
    v.videoWidth = 1024;
    v.emit('loadeddata');
    await p1;

    // 1) QuotaExceededError
    const sb = h.msList[0].sbs[0];
    sb.throwOnAppend = Object.assign(new Error('quota'), { name: 'QuotaExceededError' });
    h.wsList[0].onmessage({ data: new Uint8Array([3, 1, 2, 3]).buffer });
    assert.ok(faults.some((f) => f.kind === 'quota_exceeded'), 'must emit quota_exceeded');

    // 2) Abnormal WS close (1006)
    h.wsList[0].onclose({ code: 1006, reason: '' });
    await new Promise((r) => setImmediate(r));
    assert.ok(
      faults.some((f) => f.kind === 'ws_error' && f.detail.includes('code=1006')),
      'must emit ws_error with close code on abnormal WS drop',
    );

    // 3) SourceBuffer error -> sourcebuffer_error
    const p2 = h.ctrl.toggleDirectScreenPip('window:11', 'Notes');
    sendInitAndIdr(h.wsList[1], 'Notes');
    v.videoWidth = 800;
    v.emit('loadeddata');
    await p2;
    h.msList[1].sbs[0].emit('error');
    await new Promise((r) => setImmediate(r));
    assert.ok(faults.some((f) => f.kind === 'sourcebuffer_error'), 'must emit sourcebuffer_error');

    // 4) Video element error -> mse_error
    const p3 = h.ctrl.toggleDirectScreenPip('window:12', 'Browser');
    sendInitAndIdr(h.wsList[2], 'Browser');
    v.videoWidth = 800;
    v.emit('loadeddata');
    await p3;
    v.error = { code: 3, message: 'MEDIA_ERR_DECODE' };
    v.emit('error');
    await new Promise((r) => setImmediate(r));
    assert.ok(
      faults.some((f) => f.kind === 'mse_error' && f.detail.includes('code=3')),
      'must emit mse_error with video error code',
    );
  });
});
