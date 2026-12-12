# idis

[![codecov](https://codecov.io/gh/MrLYC/idis/graph/badge.svg)](https://codecov.io/gh/MrLYC/idis)

[简体中文](README.md) | [English](README.en.md) | [Interactive Design Showcase](https://mrlyc.github.io/idis/)

Cross-platform **Web Secondary Screen** and **macOS Virtual Display** host for macOS, Linux, and Windows.  
Turn any browser on your local network (tablet, laptop, phone, secondary PC) into a low-latency secondary display — **zero client installation required** — with optional compatibility for legacy USB/Wi-Fi display clients.

---

## Key Features

- **Zero-Install Web Secondary Screen & Mirror Any Display (Web + iPad)**
  - Hardware-accelerated H.264 capture with MSE fMP4 streaming for Chrome, Safari, Edge, and iOS 17+ (`ManagedMediaSource`). Scan a QR code or enter a passcode to go fullscreen immediately.
  - **Mirror any screen on both Web & iPad**: beyond independent virtual displays (macOS), live-switch each connected Web viewer or iPad session to mirror any host screen — primary display, external physical monitors, standalone virtual displays, another iPad, or the independent Web display — without dropping the active iPad socket. Includes Auto resolution, Retina HiDPI, flicker-free constant-resolution ABR, jitter-aware flow control, and hostname-first multi-NIC address selectors with symmetric one-click QR generation.
  - **Mobile remote control & anti-misoperation**: pixel-accurate touch coordinate mapping, tap/drag/long-press right-click, movable top/bottom soft-keyboard dock (`⌨️ Keyboard`), and controller-only clipboard sync; remote control and pinch-zoom are strictly mutually exclusive (entering control resets zoom to 100%, pausing control re-enables zoom).
  - Built-in **LAN WebRTC P2P Relay**: when multiple browsers watch simultaneously, viewers automatically form a shallow LAN relay tree to offload host bandwidth, with seamless WebSocket fallback.
- **Scheduled & Change-Triggered Continuous Screenshots**
  - Continuously capture any display (primary, external physical monitor, standalone virtual display, iPad screen, or independent Web screen) either on a **fixed interval** or in **on-change mode** (captures at the configured interval while changing, pauses automatically when static until pixel content or stream keyframes update — zero duplicate PNGs).
  - Supports automatic stop conditions: manual stop, max duration, max frame count, target screen removed/disconnected, or host screen locked — plus one-swipe toggling via the iPad edge gesture **Toggle Continuous Screenshot**.
  - Unified global screenshot save directory (`--screenshot-dir` / **Global Config** card in Admin Console) shared by gesture screenshots and continuous capture (`idis-YYYY-MM-DD/`).
- **Strict Admin / Viewer Port Isolation & Idle Auto-Close**
  - The Web Admin Console defaults to loopback-only (`127.0.0.1:8787`, passwordless locally) and strictly rejects viewer/streaming endpoints.
  - Enabling Web viewing with a passcode dynamically opens an isolated random port on `0.0.0.0` strictly for viewer traffic; disabling viewing, entering low-power mode, or exceeding the idle timeout (`--port-idle-close-secs`, default `300s`) closes the external port immediately.
  - Optional legacy Wi-Fi compatibility ports also support dynamic runtime toggling, symmetric one-click QR generation, and idle auto-close from the Admin Console.
- **Ephemeral Virtual Displays (macOS), Inline Renaming & Popup Preview**
  - On macOS, spin up to 4 **zero-encode** temporary virtual displays directly from the Admin Console without attaching any external monitor or viewer (automatically destroyed on exit). Standalone virtual displays, custom presets, and trusted devices all support inline renaming.
  - Click **Browse** on any virtual display to open a floating popup preview powered by the Web Secondary Screen stream (captures on-demand and stops encoding immediately when closed).
- **Deep-Sleep Friendly & Low-Power Ready**
  - Event-driven **zero-wakeup standby** when idle (never blocks OS deep sleep); pauses capture and encoding automatically when tabs are backgrounded or the host locks.
  - Reversible **low-power mode**, configurable **lock-screen policies** (pause / disconnect / keep with grace delay, plus **auto-lock on disconnect** `--auto-lock-on-disconnect-secs` after the last Web controller & iPad leave), 4 built-in + custom YAML presets, and `launchd` / `systemd` Socket Activation templates.
- **Secure by Default & Lightweight Device Approval**
  - No external ports open by default, view-only by default (remote input opt-in), direct connections by default (no ambient proxy), and zero telemetry unless explicitly configured.
  - Optional LAN viewer approval lets you allow once, trust, pin a trusted Web device as a **fixed remote controller** (auto-grants control on reconnect with an in-toolbar ON/OFF toggle), or revoke devices directly from the Admin Console or terminal.
- **Optional Legacy Display Client Compatibility**
  - Optionally interoperates with legacy USB (`usbmuxd`) and LAN Wi-Fi display clients. See [Legacy Client Compatibility](docs/legacy-clients.md).
- **Platform Scope**
  - **macOS** is the primary full-featured platform (native `CGVirtualDisplay`, cross-Space single-window share + PiP, VideoToolbox hardware encoding, macOS `.ips` crash localization, `launchd` daemon management, upgrade-safe persistent code signing via `idis.app`, and RSS-backed one-click self-update).
  - **Linux (X11) & Windows (10 / 11)** provide solid baseline screen mirroring, Web Secondary Screen, remote control, self-check diagnostics, and background service hosting via FFmpeg capture.

---

## Quickstart

### 1. Download or Build

- Download a prebuilt archive from [GitHub Releases](https://github.com/MrLYC/idis/releases) (`macos-arm64`, `macos-x86_64`, `linux-x86_64`, `linux-arm64`, `windows-x86_64`), or build from source:
  ```bash
  cargo build --release --locked
  ```

### 2. Start the Web Extended Screen

```bash
idis --web
```

1. Open **`http://127.0.0.1:8787/`** locally to access the Admin Console.
2. Generate or enter a viewing passcode in the **Ports & QR** panel.
3. `idis` automatically opens a dynamic `0.0.0.0:<random>` Viewer port and renders LAN quick-connect links & QR codes.
4. Scan the QR code (or open the URL) from any browser on your LAN and press `F` or double-click for fullscreen.

Or launch with a passcode and terminal QR code in one command:

```bash
idis --web --max-web-viewers 2 --web-view-token "your-passcode" --qr
```

### 3. Platform Prerequisites

- **macOS (12.3+)**: Grant **Screen Recording** permission (and **Accessibility** if enabling optional remote input injection) in *System Settings → Privacy & Security*. To preserve these TCC permissions across `idis update` / Web Admin upgrades without re-granting, run `idis daemon codesign-setup` once to enable the locally signed `idis.app` wrapper (`com.mrlyc.idis`).
- **Linux / Windows**: Ensure `ffmpeg` is in `PATH` (or pass `--ffmpeg-path` / set it in the Web Admin Console).
  - **Windows interactive vs. service mode**: Standalone `idis.exe` must run inside a **local interactive desktop** (launching from SSH / Session 0 triggers an automatic terminal & Web Admin warning). For SSH deployment, auto-start at boot, and **viewing/unlocking the Windows Lock Screen (Winlogon) & UAC prompts remotely** (with `Ctrl+Alt+Del` SAS support), install as a `LocalSystem` service from an elevated PowerShell: `idis.exe daemon install -- --web --web-bind 0.0.0.0:8787`.

---

## Documentation

Full guides are available under `docs/` (currently written in Simplified Chinese):

- [Web Secondary Screen Guide](docs/web-extended-screen.md)
- [macOS Virtual Displays Guide](docs/virtual-displays.md)
- [Configuration & CLI Reference](docs/configuration.md)
- [Background Hosting & Zero-Wakeup Standby](docs/background-hosting.md)
- [Legacy Client Compatibility (Optional)](docs/legacy-clients.md)
- [Architecture & Formal Invariants (TLA+)](docs/architecture.md)
- [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md)

---

## Disclaimers & License

- **Undocumented macOS APIs**: Virtual display creation (`CGVirtualDisplay`) on macOS is resolved dynamically at runtime with graceful fallbacks. This tool is intended for standalone local/CLI use and is not designed for Mac App Store distribution.
- **Trademarks & Non-Affiliation**: `idis` is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Apple Inc., SHAPE GmbH, or any other trademark holder. All third-party trademarks belong to their respective owners and are mentioned solely for interoperability context.
- **License**: Released under the [MIT License](LICENSE). Third-party crate notices included in compiled binaries are listed in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
