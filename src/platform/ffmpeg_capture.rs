use crate::config::CaptureRect;
use crate::platform::{clamp_pixel_dimensions, EncodedFrame, FrameSender, IPAD_MAX_PIXEL_EDGE};
use crate::protocol::annexb::AnnexBSplitter;
use anyhow::{anyhow, Context, Result};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use tracing::{debug, info, warn};

/// Exact active content rectangle inside the encoded output frame `(out_w, out_h)` when
/// aspect-ratio-preserving letterboxing/pillarboxing is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentViewport {
    pub out_w: u32,
    pub out_h: u32,
    pub pad_x: u32,
    pub pad_y: u32,
    pub content_w: u32,
    pub content_h: u32,
}

impl ContentViewport {
    pub fn full(out_w: u32, out_h: u32) -> Self {
        Self {
            out_w,
            out_h,
            pad_x: 0,
            pad_y: 0,
            content_w: out_w,
            content_h: out_h,
        }
    }

    pub fn has_padding(&self) -> bool {
        self.pad_x > 0
            || self.pad_y > 0
            || self.content_w != self.out_w
            || self.content_h != self.out_h
    }
}

/// Compute an even-aligned letterbox/pillarbox content viewport inside `(out_w, out_h)` that
/// preserves `(src_w, src_h)` aspect ratio without stretching. If the aspect ratios already match
/// within 2 pixels, returns the full frame with zero padding overhead.
pub fn compute_letterbox_viewport(
    src_w: u32,
    src_h: u32,
    out_w: u32,
    out_h: u32,
) -> ContentViewport {
    let out_w = out_w.max(2) & !1;
    let out_h = out_h.max(2) & !1;
    if src_w == 0 || src_h == 0 {
        return ContentViewport::full(out_w, out_h);
    }
    let scale = (out_w as f64 / src_w as f64).min(out_h as f64 / src_h as f64);
    let mut cw = ((src_w as f64 * scale).round() as u32).clamp(2, out_w) & !1;
    let mut ch = ((src_h as f64 * scale).round() as u32).clamp(2, out_h) & !1;
    if out_w.saturating_sub(cw) <= 2 && out_h.saturating_sub(ch) <= 2 {
        return ContentViewport::full(out_w, out_h);
    }
    cw = cw.max(2);
    ch = ch.max(2);
    let pad_x = ((out_w - cw) / 2) & !1;
    let pad_y = ((out_h - ch) / 2) & !1;
    ContentViewport {
        out_w,
        out_h,
        pad_x,
        pad_y,
        content_w: cw,
        content_h: ch,
    }
}

/// Specification for launching an FFmpeg screen-capture + H.264 Annex-B encoding pipeline.
#[derive(Debug, Clone)]
pub struct FfmpegPipelineSpec {
    pub ffmpeg_path: String,
    pub input_args: Vec<String>,
    /// Optional video filter stage prepended before scaling/pixel-format conversion
    /// (e.g. `"hwdownload,format=bgra"` for Windows DXGI `ddagrab`).
    pub video_filter_prefix: Option<String>,
    /// Optional aspect-ratio-preserving content viewport; when `Some` with non-zero padding,
    /// scales into `(content_w, content_h)` and pads with black bars to `(out_w, out_h)`.
    pub content_viewport: Option<ContentViewport>,
    pub out_width: u32,
    pub out_height: u32,
    pub max_pixel_edge: u32,
    pub fps: u32,
    pub bitrate_mbps: u32,
    pub encoder: String,
    pub all_intra: bool,
}

/// Build FFmpeg input arguments for Windows DXGI Desktop Duplication (`ddagrab` via `lavfi`).
#[allow(dead_code)]
pub fn build_windows_ddagrab_input_args(
    output_idx: u32,
    fps: u32,
    show_cursor: bool,
) -> Vec<String> {
    let draw_mouse = if show_cursor { 1 } else { 0 };
    vec![
        "-f".to_string(),
        "lavfi".to_string(),
        "-i".to_string(),
        format!(
            "ddagrab=output_idx={output_idx}:framerate={}:draw_mouse={draw_mouse}:output_fmt=bgra",
            fps.max(1)
        ),
    ]
}

/// Parse probed frame dimensions `(width, height)` from FFmpeg `ddagrab` `-loglevel info` stderr
/// (matches `Stream #0:0: Video: ... 2560x1440 ...` or `w:2560 h:1440`) so multi-monitor Windows hosts
/// can verify a DXGI `output_idx` matches the target monitor geometry.
#[allow(dead_code)]
pub fn parse_ddagrab_probed_dimensions(stderr: &str) -> Option<(u32, u32)> {
    for line in stderr.lines() {
        if !line.contains("Video:") {
            continue;
        }
        for tok in line.split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '(' | ')')) {
            if let Some((ws, hs)) = tok.split_once('x') {
                if !ws.is_empty()
                    && !hs.is_empty()
                    && ws.bytes().all(|b| b.is_ascii_digit())
                    && hs.bytes().all(|b| b.is_ascii_digit())
                {
                    if let (Ok(w), Ok(h)) = (ws.parse::<u32>(), hs.parse::<u32>()) {
                        if (320..=16384).contains(&w) && (240..=16384).contains(&h) {
                            return Some((w, h));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Build FFmpeg input arguments for Windows GDI capture (`gdigrab` fallback / custom crop rect).
#[allow(dead_code)]
pub fn build_windows_gdigrab_input_args(
    src_rect: CaptureRect,
    fps: u32,
    show_cursor: bool,
) -> Vec<String> {
    vec![
        "-f".to_string(),
        "gdigrab".to_string(),
        "-draw_mouse".to_string(),
        if show_cursor { "1" } else { "0" }.to_string(),
        "-framerate".to_string(),
        fps.max(1).to_string(),
        "-offset_x".to_string(),
        src_rect.x.to_string(),
        "-offset_y".to_string(),
        src_rect.y.to_string(),
        "-video_size".to_string(),
        format!("{}x{}", src_rect.width, src_rect.height),
        "-i".to_string(),
        "desktop".to_string(),
    ]
}

enum SpawnedFfmpegChild {
    Std(Child),
    #[cfg(target_os = "windows")]
    WinDesktop(crate::platform::windows_service::WinDesktopChild),
}

impl SpawnedFfmpegChild {
    fn kill_and_wait(&mut self) {
        match self {
            Self::Std(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            #[cfg(target_os = "windows")]
            Self::WinDesktop(c) => {
                c.kill();
                c.wait();
            }
        }
    }
}

pub struct FfmpegProcess {
    child: SpawnedFfmpegChild,
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    last_stderr: Arc<Mutex<Option<String>>>,
    reader_thread: Option<thread::JoinHandle<()>>,
}

impl FfmpegPipelineSpec {
    /// Construct the deterministic FFmpeg CLI argument vector (pure helper for cross-platform unit tests).
    pub fn build_args(&self) -> (Vec<String>, u32, u32) {
        let mut args: Vec<String> = vec![
            "-hide_banner".to_string(),
            "-loglevel".to_string(),
            "error".to_string(),
            "-nostdin".to_string(),
        ];
        args.extend(self.input_args.iter().cloned());

        let max_edge = if self.max_pixel_edge >= 320 {
            self.max_pixel_edge
        } else {
            IPAD_MAX_PIXEL_EDGE
        };
        let (w, h) = clamp_pixel_dimensions(self.out_width, self.out_height, max_edge);
        let bitrate = format!("{}M", self.bitrate_mbps.max(2));
        let bufsize = format!("{}M", (self.bitrate_mbps.max(2) * 2));

        let scale_stage = match self.content_viewport {
            Some(vp) if vp.out_w == w && vp.out_h == h && vp.has_padding() => format!(
                "scale={}:{}:flags=lanczos:out_color_matrix=bt709,pad={w}:{h}:{}:{}:color=black",
                vp.content_w, vp.content_h, vp.pad_x, vp.pad_y
            ),
            _ => format!("scale={w}:{h}:flags=lanczos:out_color_matrix=bt709"),
        };

        let base_vf = if self.encoder == "h264_vaapi" {
            format!("{scale_stage},format=nv12,hwupload")
        } else if matches!(
            self.encoder.as_str(),
            "h264_nvenc" | "h264_qsv" | "h264_amf"
        ) {
            format!("{scale_stage},format=nv12")
        } else {
            format!("{scale_stage},format=yuv420p")
        };
        let vf = match self
            .video_filter_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(prefix) => format!("{prefix},{base_vf}"),
            None => base_vf,
        };
        args.extend([
            "-vf".to_string(),
            vf,
            "-colorspace".to_string(),
            "bt709".to_string(),
            "-color_primaries".to_string(),
            "bt709".to_string(),
            "-color_trc".to_string(),
            "bt709".to_string(),
            "-c:v".to_string(),
            self.encoder.clone(),
        ]);

        let gop = if self.all_intra {
            1u32
        } else {
            self.fps.max(1).saturating_mul(2).clamp(15, 120)
        };
        let gop_str = gop.to_string();
        if self.encoder == "libx264" {
            let crf = if self.bitrate_mbps >= 30 {
                "14"
            } else if self.bitrate_mbps >= 20 {
                "17"
            } else if self.bitrate_mbps >= 12 {
                "19"
            } else {
                "23"
            };
            // Force single-slice Main-profile yuv420p (`sliced-threads=0:slices=1`) so legacy iOS
            // VideoToolbox hardware decoders (e.g. iOS 12 iPad) never fail with a solid green screen
            // caused by `-tune zerolatency`'s multi-slice `sliced-threads=1` mode, while capping
            // `threads=2` + zero lookahead to keep latency low.
            let x264_params = format!(
                "threads=2:sliced-threads=0:slices=1:rc-lookahead=0:sync-lookahead=0:bframes=0:ref=1:mbtree=0:repeat-headers=1:annexb=1:keyint={gop}:min-keyint={gop}:scenecut=0"
            );
            args.extend([
                "-pix_fmt".to_string(),
                "yuv420p".to_string(),
                "-preset".to_string(),
                "superfast".to_string(),
                "-tune".to_string(),
                "zerolatency".to_string(),
                "-profile:v".to_string(),
                "main".to_string(),
                "-g".to_string(),
                gop_str.clone(),
                "-keyint_min".to_string(),
                gop_str,
                "-bf".to_string(),
                "0".to_string(),
                "-crf".to_string(),
                crf.to_string(),
                "-x264-params".to_string(),
                x264_params,
            ]);
        } else if self.encoder == "h264_nvenc" {
            // Ultra-low-latency single-slice Main profile for NVIDIA NVENC (compatible with iOS 12 VideoToolbox).
            args.extend([
                "-preset".to_string(),
                "p1".to_string(),
                "-tune".to_string(),
                "ull".to_string(),
                "-zerolatency".to_string(),
                "1".to_string(),
                "-rc".to_string(),
                "cbr".to_string(),
                "-profile:v".to_string(),
                "main".to_string(),
                "-refs".to_string(),
                "1".to_string(),
                "-g".to_string(),
                gop_str,
                "-bf".to_string(),
                "0".to_string(),
                "-b:v".to_string(),
                bitrate.clone(),
                "-bsf:v".to_string(),
                "dump_extra".to_string(),
            ]);
        } else if self.encoder == "h264_qsv" {
            args.extend([
                "-preset".to_string(),
                "veryfast".to_string(),
                "-low_power".to_string(),
                "1".to_string(),
                "-async_depth".to_string(),
                "1".to_string(),
                "-profile:v".to_string(),
                "main".to_string(),
                "-g".to_string(),
                gop_str,
                "-bf".to_string(),
                "0".to_string(),
                "-b:v".to_string(),
                bitrate.clone(),
                "-bsf:v".to_string(),
                "dump_extra".to_string(),
            ]);
        } else if self.encoder == "h264_amf" {
            args.extend([
                "-usage".to_string(),
                "ultralowlatency".to_string(),
                "-quality".to_string(),
                "speed".to_string(),
                "-profile:v".to_string(),
                "main".to_string(),
                "-g".to_string(),
                gop_str,
                "-bf".to_string(),
                "0".to_string(),
                "-b:v".to_string(),
                bitrate.clone(),
                "-bsf:v".to_string(),
                "dump_extra".to_string(),
            ]);
        } else {
            args.extend([
                "-profile:v".to_string(),
                "main".to_string(),
                "-g".to_string(),
                gop_str,
                "-bf".to_string(),
                "0".to_string(),
                "-b:v".to_string(),
                bitrate.clone(),
                "-bsf:v".to_string(),
                "dump_extra".to_string(),
            ]);
        }

        args.extend([
            "-maxrate".to_string(),
            bitrate,
            "-bufsize".to_string(),
            bufsize,
            "-r".to_string(),
            self.fps.max(1).to_string(),
            "-f".to_string(),
            "h264".to_string(),
            "pipe:1".to_string(),
        ]);
        (args, w, h)
    }
}

type SpawnedFfmpegPipes = (
    SpawnedFfmpegChild,
    Box<dyn Read + Send>,
    Option<Box<dyn Read + Send>>,
);

struct FfmpegReaderCtx {
    stdout: Box<dyn Read + Send>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    tx: FrameSender,
    width: u32,
    height: u32,
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    last_stderr: Arc<Mutex<Option<String>>>,
    ffmpeg_path: String,
    suppress_close_on_exit: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

fn spawn_std_ffmpeg_child(
    spec: &FfmpegPipelineSpec,
    args: &[String],
    w: u32,
    h: u32,
) -> Result<SpawnedFfmpegPipes> {
    let mut cmd = Command::new(&spec.ffmpeg_path);
    crate::proxy::strip_proxy_env_on_command(&mut cmd);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    info!(
        "Spawning FFmpeg capture ({} -> {}x{} @ {}fps, encoder={})",
        spec.ffmpeg_path, w, h, spec.fps, spec.encoder
    );
    let mut std_child = cmd.spawn().with_context(|| {
        format!(
            "failed to launch {:?} — please install FFmpeg (Linux: `sudo apt install ffmpeg`, Windows: `winget install Gyan.FFmpeg`)",
            spec.ffmpeg_path
        )
    })?;
    let out = std_child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("failed to capture ffmpeg stdout"))?;
    let err = std_child
        .stderr
        .take()
        .map(|f| Box::new(f) as Box<dyn Read + Send>);
    Ok((
        SpawnedFfmpegChild::Std(std_child),
        Box::new(out) as Box<dyn Read + Send>,
        err,
    ))
}

fn spawn_ffmpeg_child(
    spec: &FfmpegPipelineSpec,
    args: &[String],
    w: u32,
    h: u32,
    win_desktop: Option<&str>,
) -> Result<SpawnedFfmpegPipes> {
    #[cfg(target_os = "windows")]
    if let Some(desk) = win_desktop.map(str::trim).filter(|s| !s.is_empty()) {
        info!(
            "Spawning FFmpeg capture on desktop {:?} ({} -> {}x{} @ {}fps, encoder={})",
            desk, spec.ffmpeg_path, w, h, spec.fps, spec.encoder
        );
        let mut win_child = crate::platform::windows_service::spawn_process_on_desktop(
            &spec.ffmpeg_path,
            args,
            desk,
        )
        .with_context(|| {
            format!(
                "failed to launch {:?} on Windows desktop {:?}",
                spec.ffmpeg_path, desk
            )
        })?;
        let out = win_child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("failed to capture ffmpeg stdout on desktop {desk}"))?;
        let err = win_child
            .stderr
            .take()
            .map(|f| Box::new(f) as Box<dyn Read + Send>);
        return Ok((
            SpawnedFfmpegChild::WinDesktop(win_child),
            Box::new(out) as Box<dyn Read + Send>,
            err,
        ));
    }
    #[cfg(not(target_os = "windows"))]
    let _ = win_desktop;

    spawn_std_ffmpeg_child(spec, args, w, h)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FfmpegStderrLogLevel {
    Debug,
    Info,
    Warn,
}

fn classify_ffmpeg_stderr_level(
    trimmed: &str,
    stopped_intentionally: bool,
    suppressed_lock_exit: bool,
) -> FfmpegStderrLogLevel {
    if stopped_intentionally {
        return FfmpegStderrLogLevel::Debug;
    }
    if suppressed_lock_exit
        && (trimmed.contains("887a0026")
            || trimmed.contains("DXGI_ERROR_ACCESS_LOST")
            || trimmed.contains("AcquireNextFrame failed")
            || trimmed.contains("Failed to capture image (error 5)"))
    {
        return FfmpegStderrLogLevel::Info;
    }
    FfmpegStderrLogLevel::Warn
}

fn spawn_stderr_drain_thread(
    mut err_pipe: Box<dyn Read + Send>,
    last_stderr_bg: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
    suppress_close_on_exit: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        // Bound retained stderr to 8 KiB while draining the pipe so noisy FFmpeg stderr
        // can never OOM `idis` or backpressure/SIGPIPE the encoder subprocess.
        const MAX_STDERR_BYTES: usize = 8192;
        let mut kept = Vec::new();
        let mut total = 0usize;
        let mut scratch = [0u8; 4096];
        loop {
            match err_pipe.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if kept.len() < MAX_STDERR_BYTES {
                        let take = n.min(MAX_STDERR_BYTES - kept.len());
                        kept.extend_from_slice(&scratch[..take]);
                        let snapshot = String::from_utf8_lossy(&kept).trim().to_string();
                        if !snapshot.is_empty() {
                            if let Ok(mut g) = last_stderr_bg.lock() {
                                *g = Some(snapshot);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let msg = String::from_utf8_lossy(&kept);
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            if let Ok(mut g) = last_stderr_bg.lock() {
                *g = Some(trimmed.to_string());
            }
            let stopped_intentionally = stop.load(Ordering::Acquire);
            let suppressed_lock_exit =
                !stopped_intentionally && suppress_close_on_exit.as_ref().is_some_and(|f| f());
            match classify_ffmpeg_stderr_level(trimmed, stopped_intentionally, suppressed_lock_exit)
            {
                FfmpegStderrLogLevel::Debug => {
                    if total > MAX_STDERR_BYTES {
                        debug!("ffmpeg stderr (truncated to {MAX_STDERR_BYTES}B of {total}B): {trimmed}");
                    } else {
                        debug!("ffmpeg stderr: {trimmed}");
                    }
                }
                FfmpegStderrLogLevel::Info => {
                    if total > MAX_STDERR_BYTES {
                        info!("ffmpeg stderr (expected lock transition, truncated to {MAX_STDERR_BYTES}B of {total}B): {trimmed}");
                    } else {
                        info!("ffmpeg stderr (expected lock transition): {trimmed}");
                    }
                }
                FfmpegStderrLogLevel::Warn => {
                    if total > MAX_STDERR_BYTES {
                        warn!("ffmpeg stderr (truncated to {MAX_STDERR_BYTES}B of {total}B): {trimmed}");
                    } else {
                        warn!("ffmpeg stderr: {trimmed}");
                    }
                }
            }
        }
    })
}

fn handle_unexpected_ffmpeg_exit(
    suppress_close_on_exit: &Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    last_stderr_reader: &Arc<Mutex<Option<String>>>,
    ffmpeg_path_log: &str,
    tx: &FrameSender,
) {
    if suppress_close_on_exit.as_ref().is_some_and(|f| f()) {
        info!("FFmpeg capture exited while host screen is locked — keeping frame stream alive until unlock");
        return;
    }
    if let Ok(mut g) = last_stderr_reader.lock() {
        match g.as_deref() {
            Some(err) if err.contains("Failed to capture image (error 5)") => {
                *g = Some(format!(
                    "Windows 拒绝抓屏访问 (error 5)：请确认主机未锁屏、远程桌面未断开，且 idis 运行在当前登录用户的交互式桌面中（非 Session 0 后台服务）。原始输出：{err}"
                ));
            }
            None => {
                *g = Some(format!(
                    "FFmpeg ({ffmpeg_path_log}) 无报错输出即退出：请检查 FFmpeg 路径是否为可直接运行的完整可执行文件（避免缺失 DLL 或 shim 失败），并确认运行在交互式桌面会话中"
                ));
            }
            _ => {}
        }
    }
    crate::log_events::emit(crate::log_events::LogEvent::FfmpegProcessExited);
    tx.close();
}

fn run_ffmpeg_reader_loop(mut ctx: FfmpegReaderCtx) {
    let mut splitter = AnnexBSplitter::new();
    let mut buf = [0u8; 65536];
    let mut seen_first_idr = false;
    while !ctx.stop.load(Ordering::SeqCst) {
        match ctx.stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for (au, is_kf) in splitter.push_tagged(&buf[..n]) {
                    if !seen_first_idr {
                        if !(is_kf && crate::protocol::annexb::is_self_contained_idr(&au)) {
                            continue;
                        }
                        seen_first_idr = true;
                    }
                    if !ctx.tx.send_latest(EncodedFrame {
                        width: ctx.width,
                        height: ctx.height,
                        bytes_per_row: ctx.width * 4,
                        annex_b: au,
                        is_keyframe: is_kf,
                    }) {
                        ctx.exited.store(true, Ordering::Release);
                        return;
                    }
                }
            }
            Err(e) => {
                debug!("ffmpeg stdout read ended: {e}");
                break;
            }
        }
    }
    // Wait for `stderr_thread` to flush the final error lines BEFORE closing `tx` so
    // `last_runtime_error()` never races with stdout EOF on fast startup failures.
    if let Some(st_h) = ctx.stderr_thread {
        let _ = st_h.join();
    }
    ctx.exited.store(true, Ordering::Release);
    // Live FFmpeg screen capture never reaches a clean natural EOF unless stopped or
    // externally killed/crashed — do NOT flush `splitter.finish()`, which would emit a
    // truncated mid-write partial NAL (e.g. half an IDR slice) into `tx`.
    if !ctx.stop.load(Ordering::SeqCst) {
        handle_unexpected_ffmpeg_exit(
            &ctx.suppress_close_on_exit,
            &ctx.last_stderr,
            &ctx.ffmpeg_path,
            &ctx.tx,
        );
    }
}

impl FfmpegProcess {
    pub fn spawn(spec: &FfmpegPipelineSpec, tx: FrameSender) -> Result<Self> {
        Self::spawn_with_exit_guard(spec, tx, None)
    }

    /// Spawn FFmpeg with an optional predicate consulted on unexpected EOF. When
    /// `suppress_close_on_exit` returns `true` (e.g. Windows Winlogon secure desktop lock),
    /// the frame channel `tx` is kept open instead of tearing down active client sessions.
    pub fn spawn_with_exit_guard(
        spec: &FfmpegPipelineSpec,
        tx: FrameSender,
        suppress_close_on_exit: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<Self> {
        Self::spawn_with_exit_guard_on_desktop(spec, tx, suppress_close_on_exit, None)
    }

    /// Spawn FFmpeg, optionally targeting a specific Win32 desktop (`"Default"` / `"Winlogon"`)
    /// when running in Windows `LocalSystem` service worker mode.
    pub fn spawn_with_exit_guard_on_desktop(
        spec: &FfmpegPipelineSpec,
        tx: FrameSender,
        suppress_close_on_exit: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        win_desktop: Option<&str>,
    ) -> Result<Self> {
        let (args, w, h) = spec.build_args();
        let (child, stdout, stderr) = spawn_ffmpeg_child(spec, &args, w, h, win_desktop)?;
        let last_stderr = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let stderr_thread = stderr.map(|err_pipe| {
            spawn_stderr_drain_thread(
                err_pipe,
                last_stderr.clone(),
                stop.clone(),
                suppress_close_on_exit.clone(),
            )
        });
        let reader_ctx = FfmpegReaderCtx {
            stdout,
            stderr_thread,
            tx,
            width: w,
            height: h,
            stop: stop.clone(),
            exited: exited.clone(),
            last_stderr: last_stderr.clone(),
            ffmpeg_path: spec.ffmpeg_path.clone(),
            suppress_close_on_exit,
        };
        let reader_thread = thread::spawn(move || run_ffmpeg_reader_loop(reader_ctx));

        Ok(Self {
            child,
            stop,
            exited,
            last_stderr,
            reader_thread: Some(reader_thread),
        })
    }

    #[allow(dead_code)]
    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    pub fn last_stderr(&self) -> Option<String> {
        self.last_stderr.lock().ok().and_then(|g| g.clone())
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.child.kill_and_wait();
        if let Some(t) = self.reader_thread.take() {
            let _ = t.join();
        }
        self.exited.store(true, Ordering::Release);
    }
}

impl Drop for FfmpegProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffmpeg_args_builder_handles_all_intra_ippp_vaapi_and_nvenc() {
        let base = FfmpegPipelineSpec {
            ffmpeg_path: "ffmpeg".to_string(),
            input_args: vec!["-draw_mouse".to_string(), "0".to_string()],
            video_filter_prefix: None,
            content_viewport: None,
            out_width: 1920,
            out_height: 1080,
            max_pixel_edge: 0,
            fps: 30,
            bitrate_mbps: 20,
            encoder: "libx264".to_string(),
            all_intra: true,
        };
        let (args_ai, w, h) = base.build_args();
        assert_eq!((w, h), (1920, 1080));
        assert!(args_ai.windows(2).any(|w| w == ["-pix_fmt", "yuv420p"]));
        assert!(args_ai
            .iter()
            .any(|a| a.contains("sliced-threads=0:slices=1") && a.contains("keyint=1:min-keyint=1")));
        assert!(args_ai.windows(2).any(|w| w == ["-draw_mouse", "0"]));

        let mut ippp = base.clone();
        ippp.all_intra = false;
        let (args_ippp, _, _) = ippp.build_args();
        assert!(args_ippp
            .iter()
            .any(|a| a.contains("sliced-threads=0:slices=1") && a.contains("keyint=60:min-keyint=60")));

        let mut vaapi = ippp.clone();
        vaapi.encoder = "h264_vaapi".to_string();
        let (args_v, _, _) = vaapi.build_args();
        assert!(args_v.iter().any(|a| a.contains("hwupload")));
        assert!(args_v.windows(2).any(|w| w == ["-bsf:v", "dump_extra"]));

        // Windows ddagrab + hardware encoder (NVENC/QSV/AMF) uses output_fmt=bgra + hwdownload,format=bgra -> scale -> nv12
        let ddagrab_nvenc = FfmpegPipelineSpec {
            ffmpeg_path: "ffmpeg".to_string(),
            input_args: build_windows_ddagrab_input_args(0, 60, true),
            video_filter_prefix: Some("hwdownload,format=bgra".to_string()),
            content_viewport: None,
            out_width: 1920,
            out_height: 1080,
            max_pixel_edge: 3840,
            fps: 60,
            bitrate_mbps: 24,
            encoder: "h264_nvenc".to_string(),
            all_intra: false,
        };
        let (args_dda, _, _) = ddagrab_nvenc.build_args();
        assert!(args_dda.windows(2).any(|w| {
            w == [
                "-i",
                "ddagrab=output_idx=0:framerate=60:draw_mouse=1:output_fmt=bgra",
            ]
        }));
        assert!(args_dda.iter().any(|a| a.starts_with("hwdownload,format=bgra,scale=1920:1080:") && a.ends_with(",format=nv12")));

        // Windows gdigrab fallback preserves offset/size and uses yuv420p for libx264
        let gdi_args = build_windows_gdigrab_input_args(
            CaptureRect {
                x: 1920,
                y: 0,
                width: 1280,
                height: 720,
            },
            30,
            false,
        );
        assert!(gdi_args.windows(2).any(|w| w == ["-offset_x", "1920"]));
        assert!(gdi_args.windows(2).any(|w| w == ["-video_size", "1280x720"]));
        assert!(gdi_args.windows(2).any(|w| w == ["-draw_mouse", "0"]));
    }

    #[test]
    fn letterbox_viewport_preserves_aspect_ratio_without_stretch() {
        // 16:9 monitor (2560x1440) -> 4:3 iPad (2048x1536): 2048x1152 centered with 192px top/bottom bars
        let vp = compute_letterbox_viewport(2560, 1440, 2048, 1536);
        assert_eq!(vp.content_w, 2048);
        assert_eq!(vp.content_h, 1152);
        assert_eq!(vp.pad_x, 0);
        assert_eq!(vp.pad_y, 192);
        assert!(vp.has_padding());

        // Matching 16:9 (2560x1440 -> 1920x1080): zero padding
        let vp_same = compute_letterbox_viewport(2560, 1440, 1920, 1080);
        assert!(!vp_same.has_padding());
        assert_eq!((vp_same.content_w, vp_same.content_h), (1920, 1080));

        let spec = FfmpegPipelineSpec {
            ffmpeg_path: "ffmpeg".to_string(),
            input_args: build_windows_ddagrab_input_args(0, 30, true),
            video_filter_prefix: Some("hwdownload,format=bgra".to_string()),
            content_viewport: Some(vp),
            out_width: 2048,
            out_height: 1536,
            max_pixel_edge: 2048,
            fps: 30,
            bitrate_mbps: 16,
            encoder: "libx264".to_string(),
            all_intra: false,
        };
        let (args, w, h) = spec.build_args();
        assert_eq!((w, h), (2048, 1536));
        assert!(args.iter().any(|a| {
            a.contains("scale=2048:1152:flags=lanczos:out_color_matrix=bt709,pad=2048:1536:0:192:color=black")
        }));

        // Verify GPU hardware encoder ultra-low-latency tuning flags (NVENC / QSV / AMF)
        let mut nv = spec.clone();
        nv.encoder = "h264_nvenc".to_string();
        let (nv_args, _, _) = nv.build_args();
        assert!(nv_args.windows(2).any(|w| w == ["-tune", "ull"]));
        assert!(nv_args.windows(2).any(|w| w == ["-zerolatency", "1"]));

        let mut qsv = spec.clone();
        qsv.encoder = "h264_qsv".to_string();
        let (qsv_args, _, _) = qsv.build_args();
        assert!(qsv_args.windows(2).any(|w| w == ["-async_depth", "1"]));

        let mut amf = spec.clone();
        amf.encoder = "h264_amf".to_string();
        let (amf_args, _, _) = amf.build_args();
        assert!(amf_args.windows(2).any(|w| w == ["-usage", "ultralowlatency"]));

        // Verify ddagrab dimension parser for Windows multi-monitor output verification
        let sample_stderr = "Input #0, lavfi, from 'ddagrab=output_idx=1':\n  Stream #0:0: Video: wrapped_avframe, d3d11(tv, bgra), 2048x1536 [SAR 1:1 DAR 4:3], 15 tbr\n";
        assert_eq!(parse_ddagrab_probed_dimensions(sample_stderr), Some((2048, 1536)));
        assert_eq!(parse_ddagrab_probed_dimensions("no video stream here"), None);
    }

    #[test]
    fn classify_ffmpeg_stderr_level_downgrades_expected_stop_and_lock_transition_noise() {
        assert_eq!(
            classify_ffmpeg_stderr_level(
                "Error submitting a packet to the muxer: Invalid argument",
                true,
                false
            ),
            FfmpegStderrLogLevel::Debug
        );
        assert_eq!(
            classify_ffmpeg_stderr_level("AcquireNextFrame failed: 887a0026", false, true),
            FfmpegStderrLogLevel::Info
        );
        assert_eq!(
            classify_ffmpeg_stderr_level("Failed to capture image (error 5)", false, true),
            FfmpegStderrLogLevel::Info
        );
        assert_eq!(
            classify_ffmpeg_stderr_level("Failed to capture image (error 5)", false, false),
            FfmpegStderrLogLevel::Warn
        );
        assert_eq!(
            classify_ffmpeg_stderr_level("Unknown encoder h264_foo", false, true),
            FfmpegStderrLogLevel::Warn
        );
    }
}
