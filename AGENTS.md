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
- **Mandatory pre-push verification**:
  ```bash
  cargo clippy --locked --all-targets -- -D warnings
  cargo test --locked --lib
  cargo test --locked --test protocol_e2e
  node tests/web_frontend_test.mjs
  node tests/docs_pages_test.mjs
  ```
