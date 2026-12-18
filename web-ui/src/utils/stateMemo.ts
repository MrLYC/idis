import { memo } from 'preact/compat';
import type { FunctionComponent } from 'preact';
import type { AdminState } from '../types';

/**
 * Wrap an Admin dashboard card so it only re-renders when the state slices it actually
 * consumes change VALUE — not identity. `/api/admin/state` re-parses to a fresh object graph
 * on every poll, and streaming counters (fps / bitrate / frames_sent / uptime / idle
 * countdowns) change nearly every tick, so an unmemoized card re-renders its whole subtree
 * every poll even when nothing it displays changed. That DOM/SVG churn is what kept the
 * Chrome renderer at ~20% CPU on a live host.
 *
 * `pick` returns the slices the wrapped component reads (projections are fine — e.g.
 * volatile `sessions` counters can be projected down to the few stable fields a card needs).
 * Slices are compared by JSON value; all non-`state` props are compared by identity, so
 * callers must pass stable callbacks (`useCallback`) for memoization to be effective.
 */
export function memoStateCard<P extends { state?: AdminState }>(
  C: FunctionComponent<P>,
  pick: (s: AdminState) => unknown[],
): FunctionComponent<P> {
  // AdminApp always passes a loaded `state`; the optional-`state` card prop types (e.g.
  // DiagnosticsCard) still satisfy the constraint via this narrow cast.
  const slicesOf = (p: P) => pick((p as { state: AdminState }).state);
  return memo(
    C,
    (prev: P, next: P) => {
      const prevSlices = slicesOf(prev);
      const nextSlices = slicesOf(next);
      if (prevSlices.length !== nextSlices.length) return false;
      for (let i = 0; i < prevSlices.length; i += 1) {
        if (JSON.stringify(prevSlices[i]) !== JSON.stringify(nextSlices[i])) return false;
      }
      const prevKeys = Object.keys(prev) as (keyof P)[];
      const nextKeys = new Set(Object.keys(next) as (keyof P)[]);
      if (prevKeys.length !== nextKeys.size) return false;
      for (const k of prevKeys) {
        if (k === 'state') continue;
        if (!nextKeys.has(k) || prev[k] !== next[k]) return false;
      }
      return true;
    },
  );
}
