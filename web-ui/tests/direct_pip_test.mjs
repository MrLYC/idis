import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createDirectPipController } from '../src/player/directPipController.mjs';

function makeHarness({ activationActive = true, pipSupported = true, asyncSourceOpen = false } = {}) {
  const wsList = [];
  const msList = [];
  const timers = new Map();
  let nextTimerId = 1;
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
    now: () => 1000,
  });

  return {
    ctrl,
    doc,
    wsList,
    msList,
    timers,
    getVideo: () => videoEl,
    setActivation: (v) => { uaActive = v; },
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
});
