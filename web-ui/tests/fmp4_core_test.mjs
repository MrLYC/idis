import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  codecFamily,
  computeChasePlan,
  decideInitAction,
  enqueueMediaSegment,
  planQuotaRecovery,
} from '../src/player/fmp4Core.mjs';

describe('fmp4Core', () => {
  it('decideInitAction reuses MediaSource in-band for resize and soft-resets on screen switch while PiP is open', () => {
    const base = {
      hasMediaSource: true,
      pipOpen: true,
      codec: 'avc1.42c01f',
      dims: '1024x730',
      epoch: 1,
      needsTimelineReset: false,
    };
    assert.equal(
      decideInitAction({ codec: 'avc1.42c01f', width: 2048, height: 1460, epoch: 1, reset: false }, base).action,
      'in_band_resize',
    );
    assert.equal(
      decideInitAction({ codec: 'avc1.42c01f', width: 836, height: 586, epoch: 2, reset: true }, base).action,
      'soft_reset_sb',
    );
    assert.equal(
      decideInitAction({ codec: 'avc1.42c028', width: 1920, height: 1080, epoch: 1, reset: false }, base).action,
      'in_band_resize',
    );
    assert.equal(
      decideInitAction({ codec: 'avc1.640028', width: 1024, height: 730, epoch: 1, reset: false }, base).action,
      'soft_reset_sb',
    );
    assert.equal(
      decideInitAction({ codec: 'avc1.42c01f', width: 1024, height: 730, epoch: 1, reset: false }, { ...base, pipOpen: false, needsTimelineReset: true }).action,
      'reset_ms',
    );
  });

  it('computeChasePlan handles live catchup, soft-reset tfdt=0 jump, user pause, and IDR-aligned eviction', () => {
    const jump = computeChasePlan({ start: 0, end: 0.2, currentTime: 4.5, paused: false, userPaused: false });
    assert.equal(jump.nextRate, 1.0);
    assert.ok(jump.seekTo !== null && jump.seekTo <= 0.2);

    const staticResetJump = computeChasePlan({
      start: 0,
      end: 0.033,
      currentTime: 0.18,
      paused: false,
      userPaused: false,
      forceSeek: true,
    });
    assert.equal(staticResetJump.seekTo, 0);

    const pausedByUser = computeChasePlan({ start: 0, end: 1.0, currentTime: 0.95, paused: true, userPaused: true });
    assert.equal(pausedByUser.shouldPlay, false);

    const autoResume = computeChasePlan({ start: 0, end: 1.0, currentTime: 0.95, paused: true, userPaused: false });
    assert.equal(autoResume.shouldPlay, true);

    const evict = computeChasePlan({
      start: 0,
      end: 12.0,
      currentTime: 11.9,
      lastIdrBufferedTime: 10.0,
    });
    assert.deepEqual(evict.evictRange, [0, 9.95]);

    // Multi-range MSE gap (`[[0, 0.217], [0.954, 1.154]]`): must jump across the dead gap immediately
    // and schedule eviction of the stale pre-gap range instead of stalling at 0.217.
    const gapJump = computeChasePlan({
      start: 0,
      lastRangeStart: 0.954,
      end: 1.154,
      currentTime: 0.217,
      paused: false,
      userPaused: false,
    });
    assert.equal(gapJump.nextRate, 1.0);
    assert.ok(gapJump.seekTo !== null && gapJump.seekTo >= 0.954 && gapJump.seekTo <= 1.154);
    assert.ok(Array.isArray(gapJump.evictRange) && gapJump.evictRange[0] === 0 && gapJump.evictRange[1] < 0.954);

    // Static macOS ScreenCaptureKit runaway: currentTime drifted +0.22s past a single-frame buffer.
    const staticDrift = computeChasePlan({
      start: 0,
      lastRangeStart: 0,
      end: 0.033,
      currentTime: 0.25,
      paused: false,
      userPaused: false,
    });
    assert.equal(staticDrift.seekTo, 0);
  });

  it('enqueueMediaSegment gates P-frames until IDR, preserves init segments, and caps backlog', () => {
    const init = new Uint8Array([1, 2]);
    const idr = new Uint8Array([3, 4]);
    const p = new Uint8Array([5, 6]);

    let r = enqueueMediaSegment([], 3, p, true, 16);
    assert.equal(r.dropped, true);
    assert.equal(r.needIdr, true);
    assert.equal(r.awaitingIdr, true);

    r = enqueueMediaSegment([{ kind: 1, payload: init }, { kind: 3, payload: p }], 2, idr, true, 16);
    assert.equal(r.awaitingIdr, false);
    assert.deepEqual(r.queue.map((x) => x.kind), [1, 2]);

    const fullQueue = [{ kind: 1, payload: init }, ...Array.from({ length: 16 }, () => ({ kind: 3, payload: p }))];
    r = enqueueMediaSegment(fullQueue, 3, p, false, 16);
    assert.equal(r.dropped, true);
    assert.equal(r.awaitingIdr, true);
    assert.equal(r.needIdr, true);
    assert.deepEqual(r.queue.map((x) => x.kind), [1]);

    // Contiguous IDR while NOT awaiting IDR with a small 1-3 P-frame burst preserves P-frames.
    r = enqueueMediaSegment([{ kind: 3, payload: p }], 2, idr, false, 16);
    assert.equal(r.dropped, false);
    assert.deepEqual(r.queue.map((x) => x.kind), [3, 2]);

    // Large backlog (>=4) still flushes stale media frames on IDR arrival.
    const burst4 = Array.from({ length: 4 }, () => ({ kind: 3, payload: p }));
    r = enqueueMediaSegment(burst4, 2, idr, false, 16);
    assert.deepEqual(r.queue.map((x) => x.kind), [2]);
  });

  it('computeChasePlan evicts strictly before active GOP IDR start at 15fps', () => {
    const evict15 = computeChasePlan({
      start: 0,
      end: 19.08,
      currentTime: 18.19,
      idrStartTimes: [0, 2, 4, 6, 8, 10, 12, 14, 16.98, 18.98],
    });
    assert.ok(Array.isArray(evict15.evictRange), 'must evict old history before active GOP');
    assert.equal(evict15.evictRange[0], 0);
    assert.ok(
      evict15.evictRange[1] < 16.98,
      `eviction must stop strictly before active GOP start 16.98, got ${evict15.evictRange[1]}`,
    );

    // Single huge GOP under 30s must NOT evict inside the active GOP.
    const singleGop = computeChasePlan({
      start: 0,
      end: 11.1,
      currentTime: 11.0,
      idrStartTimes: [0],
    });
    assert.equal(singleGop.evictRange, null);
  });

  it('planQuotaRecovery preserves failed init segment and never evicts active playback position', () => {
    const init = { kind: 1, payload: new Uint8Array([1]) };
    const p = { kind: 3, payload: new Uint8Array([2]) };
    const plan = planQuotaRecovery([p, init], init, 0, 5.0, 4.8);
    assert.equal(plan.awaitingIdr, true);
    assert.equal(plan.needIdr, true);
    assert.deepEqual(plan.queue.map((x) => x.kind), [1, 1]);
    assert.deepEqual(plan.removeRange, [0, 4.5]);
  });

  it('codecFamily extracts codec prefix', () => {
    assert.equal(codecFamily('avc1.640028'), 'avc1');
    assert.equal(codecFamily('hvc1.1.6.L93.B0'), 'hvc1');
  });
});
