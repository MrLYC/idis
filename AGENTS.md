# idis Repository Engineering Constraints

These non-negotiable engineering constraints apply to all code changes in this repository and are enforced by automated CI checks (`tests/web_frontend_test.mjs`, `tests/docs_pages_test.mjs`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked --all-targets`).

## 1. Web UI Selectable Options & Highlight Invariants (`src/web/admin.html`, `src/web/viewer.html`)

- **No static orphan `.sku-chip` buttons in HTML**: Every selectable option chip group MUST be mounted inside a `<div class="sku-chips" id="...Chips"></div>` container and rendered by JavaScript so selected state is always synchronized from a single source of truth. Never hand-write loose `<button class="sku-chip" ...>` elements directly in HTML markup.
- **Explicit `.selected` / `.selected-ok` highlight + `aria-pressed`**:
  - Every `.sku-chip` template MUST conditionally bind `.selected` or `.selected-ok` (NEVER `.active`, which is undefined for `.sku-chip`) and update whenever the user clicks a chip, edits a paired `<input>`, or receives a server state refresh.
  - `.sku-chip.selected` and `.sku-chip.selected-ok` MUST retain distinct `background`, `border-color`, and `color` styling compared to unselected `.sku-chip`.
- **Polling anti-flicker & focus preservation**: Background polling (`refreshAdmin`) MUST NOT clear `.selected` chip highlights, destroy open `<select>` dropdowns, or overwrite focused `<input>` drafts.
- **UI copy & layout discipline**:
  - Use 「网页副屏」（not「网页扩展屏」）,「全局配置」（not「安全与策略」）, and「持续截屏」（not「定时 / 变化持续截屏」）.
  - In the iPad edge-gesture 4-corner grid, keep directional swipe hints (`向右短滑 →` / `← 向左短滑`) ONLY in the parent `.gesture-screen-bar` header — never repeat them inside individual corner slots.
- **Mobile Viewer Soft Keyboard (`#mobileKbdDock`) & Control/Page-Gesture Mutual Exclusion**:
  - `#mobileKbdDock` MUST NOT be permanently locked to the bottom edge; it must remain movable (vertical drag + one-tap top/bottom dock toggle), stay clamped within `window.visualViewport`, stop all pointer/touch/click/dblclick propagation, and MUST preserve `body.page-fullscreen` if mobile browsers drop native Fullscreen API during keyboard focus or drag.
  - Remote control mode (`isRemoteControlActive() === true`) and page zoom/pan gestures (2-finger pinch, 1-finger pan, wheel zoom, zoom buttons) MUST be strictly mutually exclusive: entering control resets zoom to 100% and disables all page zoom/pan gestures until control is paused/exited.

## 2. macOS Main Thread & WindowServer Responsiveness (`macos/bridge.m`, `src/main.rs`)

- **Never starve the macOS main RunLoop**: Because `idis` links AppKit/CoreGraphics (`NSCursor`, `NSWorkspace`, `CGVirtualDisplay`, `ScreenCaptureKit`), blocking the macOS main thread indefinitely on a Rust `Condvar` causes Activity Monitor / WindowServer (`CGSEventIsAppUnresponsive`) to mark `idis` as **"Not Responding (无响应)"** even when all worker threads work normally.
- **Required invariants**:
  1. `macos/bridge.m` `id_macos_pump_main_runloop()` MUST initialize `NSApplication` on the main thread with `NSApplicationActivationPolicyProhibited` + `finishLaunching` (strictly guarded by `[NSThread isMainThread]` and `CGSessionCopyCurrentDictionary() != NULL` for headless SSH/CI safety), drain `[NSApp nextEventMatchingMask:NSEventMaskAny untilDate:nil inMode:NSDefaultRunLoopMode dequeue:YES]`, and drain `CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.0, true)`.
  2. `src/main.rs` MUST call `platform::pump_main_runloop()` on the main thread at startup before spawning worker threads, on every active tick (capped to ≤1s on macOS), and during idle standby (capped to ≤1s on macOS).

## 3. Security, Privacy & Cross-Platform Discipline

- **Zero PII in repository**: Never commit real hostnames, LAN/Tailscale IPs, usernames, tokens, or personal paths anywhere in source, tests, or `docs/`.
- **Cross-platform paths in tests**: Never hardcode Unix-only absolute paths (like `/tmp/...`) in cross-platform path validation tests (`normalize_screenshot_dir` requires `Path::is_absolute()`, which is `false` for `/tmp/...` on Windows).

## 4. Structured Log Event Catalog & Diagnostics Graph (`src/log_events.rs`, `src/diagnostics.rs`)

- **Tiered catalog admission criteria**: Add a new `LogCode` + `LogEvent` variant in `src/log_events.rs` (emitted via `log_events::emit(...)`) whenever a log meets ANY of the following:
  1. **Self-check / diagnostics graph signal**: Any fault, degradation, or policy event consumed by `src/diagnostics.rs` (diagnostics strictly binds by `event_id` / `[IDIS-XXXX]` or `macos_trace_key`; NEVER re-introduce legacy substring matching).
  2. **Sensitive parameters**: Any critical/audit log carrying peer IP/address, session key, device name, UID, fingerprint, token, or local filesystem paths — wrap arguments explicitly in `Sensitive<T>` (strict `<redacted>` in shared views) or `Scrubbed<T>` (preserves error cause while redacting embedded PII), and `Public<T>` for non-sensitive fields.
  3. **User-facing stable error code**: Any error users or docs may reference by `IDIS-XXXX`.
  - Routine internal `debug!`/`info!` lifecycle logs stay lightweight native `tracing` calls.
- **Numbering bands**: `10xx` permissions, `11xx` config/lifecycle, `12xx` auth/lock, `20xx` virtual display, `21xx` window share, `22xx` macOS capture/VT, `23xx` FFmpeg/Win/Linux capture, `30xx` USB, `31xx` Wi-Fi/Bonjour/ABR, `32xx` Web/WS/TLS, `33xx` P2P, `34xx` input/gestures, `40xx` high-PII audit events.

## 5. Multi-Layer Testing & Verification Matrix

Every feature or bug fix MUST be verified across all applicable testing layers (never rely solely on unit tests for cross-component / self-check / protocol flows):

1. **Static Analysis & Type Checking**:
   - Rust lint (zero warnings): `cargo clippy --locked --all-targets -- -D warnings`
   - Frontend TypeScript: `npm --prefix web-ui run typecheck`
   - Static frontend/macOS/AGENTS guardrails: `node tests/web_frontend_test.mjs`
2. **Rust Unit & Exhaustive Invariant Tests** (`cargo test --locked --lib`):
   - Property tests for pure parsing/arithmetic (`cargo test --locked --test property_invariants`): proptest invariants for video header/keyed-archive/message decoding (never panic, round-trip), ABR targets (bounded for extreme inputs) and port-range validation. New pure byte-parsing or arithmetic helpers SHOULD add a property here.
   - Covers protocol framing, ABR math, config/daemon/update logic, `LogCode` drift/uniqueness/redaction guards (`src/log_events.rs`), 8,192-subset causal-graph DAG invariants, TLA+ topology parity, Rust panic backtrace + macOS `.ips` crash parsing, and quantitative tuning formulas (`src/diagnostics.rs`).
3. **Real Protocol & Simulated Client End-to-End Tests** (`cargo test --locked --test protocol_e2e`):
   - Uses real TCP/TLS/WebSocket servers and **simulated Wi-Fi/USB iPad clients** (real handshakes, H.264 streaming, delayed `FrameReceived` ACKs, live ABR step-down, trust/approval/lock policies, and the full `simulated iPad -> diagnostics analyze -> recommended_tuning -> POST /api/admin/settings -> re-analyze` closed loop).
4. **Web Frontend Unit, Playwright E2E & Real-Binary Full-Stack E2E**:
   - Headless player/fMP4 state-machine unit tests: `npm --prefix web-ui run test:unit`
   - Real Chromium browser E2E against mock contract server (`web-ui/e2e/run.mjs`): `npm --prefix web-ui run test:e2e` (covers 4-tab layout, `.sku-chip` computed styles, real MSE/PiP playback, fault injection, `tab_crash` crash sentinel, self-check one-click tuning apply, and system upgrade/daemon restart UI).
   - True full-stack E2E (`tests/full_stack_browser_e2e.mjs`): spawns the real compiled `idis` Rust binary + real Chromium (`IDIS_BIN=<path> node tests/full_stack_browser_e2e.mjs`), verifying live Admin/Viewer port separation, real YAML persistence, real crash backtrace attribution + PII scrubbing + disk cleanup, real `tab_crash` -> quantitative tuning apply -> YAML persistence convergence, and Preact `ErrorBoundary` recovery.
5. **Documentation & Interactive Pages Verification**:
   - `node tests/docs_pages_test.mjs` (zero CDN, light-mode WCAG AA contrast, `AGENTS.md` copy lint, `IdisSim` ABR/P2P/diagnostics invariants, zero PII).
   - `node tests/docs_pages_e2e.mjs` (real Chromium Playwright E2E verifying desktop 1280px side-by-side split workbench, all 5 guided missions live sync, mobile 390px sticky collapsible stage, 0 overflow, 0 external requests, 0 console/page errors).
6. **Formal Verification & Chaos Fuzzing (required when touching state machines, causal graph, or protocol concurrency)**:
   - TLA+ TLC models in `docs/tla/` (verified in CI workflow)
   - Extreme chaos/fuzz harness: `cargo test --locked --test fuzz_extreme_chaos`
   - Kani model checking (`cargo kani`, `#[cfg(kani)] mod kani_proofs`; recommended, run weekly in `.github/workflows/kani.yml`, not part of pre-push): bounded exhaustive proofs for total/bounded arithmetic (ABR targets, port-range rule, LAN ranking) and byte scanners (Annex-B, video header). Keep harnesses on message-free pure functions (avoid `Vec`/`anyhow` formatting) and small buffers.
   - Dependency audit (`cargo audit`, weekly in `.github/workflows/audit.yml`, policy in `.cargo/audit.toml`): vulnerabilities fail the job; keep `Cargo.lock` free of RustSec advisories.

**Self-check & client-fault coverage rule**: Any new diagnostic rule, crash/browser fault probe, or tuning recommendation MUST add BOTH (a) a Rust unit test in `src/diagnostics.rs` / `src/log_events.rs` AND (b) an end-to-end closed-loop test via simulated client in `tests/protocol_e2e.rs` and/or real Chromium in `web-ui/e2e/run.mjs`.

**Mandatory pre-push verification command set**:
```bash
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib
cargo test --locked --test property_invariants
cargo test --locked --test protocol_e2e
npm --prefix web-ui run typecheck
npm --prefix web-ui run test:unit
npm --prefix web-ui run test:e2e
node tests/web_frontend_test.mjs
node tests/docs_pages_test.mjs
node tests/docs_pages_e2e.mjs
```
