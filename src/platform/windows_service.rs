//! Native Windows `LocalSystem` service supervisor, Session-0-to-Console launcher,
//! Winlogon secure desktop capture/input helpers, and Software SAS (`Ctrl+Alt+Del`) support.
//!
//! Architecture:
//! 1. Session 0 (`--windows-service`): Managed by Windows SCM (`StartServiceCtrlDispatcherW`).
//!    Tracks `WTSGetActiveConsoleSessionId()` and launches the worker (`--windows-service-worker`)
//!    inside the active console session (e.g. Session 1) using a duplicated `LocalSystem` token
//!    attached to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` job object.
//! 2. Session N (`--windows-service-worker`): Full `idis` host running as `NT AUTHORITY\SYSTEM`
//!    inside the interactive console session (`WinSta0`). Can enumerate real physical monitors,
//!    capture both `WinSta0\Default` (DXGI `ddagrab` / GDI `gdigrab`) and `WinSta0\Winlogon`
//!    (Windows lock screen / login screen / UAC via `CreateProcessW` + `lpDesktop`), inject
//!    input into both desktops via `OpenInputDesktop` + `SetThreadDesktop` + `SendInput`,
//!    and trigger `Ctrl+Alt+Del` via `sas.dll!SendSAS(FALSE)`.

use crate::platform::windows_service_args::{
    build_service_bin_path, build_service_worker_args, format_windows_command_line,
};
use anyhow::{anyhow, bail, Context, Result};
use std::cell::Cell;
use std::ffi::c_void;
use std::fs::File;
use std::mem::{size_of, zeroed};
use std::os::windows::io::FromRawHandle;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info};

use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, SetHandleInformation, ERROR_ACCESS_DENIED,
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    SECURITY_ATTRIBUTES, TOKEN_ALL_ACCESS,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Power::{
    SetThreadExecutionState, ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    StartServiceW, QUERY_SERVICE_CONFIGW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SERVICE_ACCEPT_SESSIONCHANGE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW,
    OpenInputDesktop, SetThreadDesktop, UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetCurrentProcessId,
    GetCurrentThreadId, GetExitCodeProcess, OpenEventW, OpenProcessToken, ResetEvent, SetEvent,
    TerminateProcess, WaitForMultipleObjects, WaitForSingleObject, CREATE_NO_WINDOW, INFINITE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

pub const SERVICE_NAME: &str = "idis";
const SERVICE_DISPLAY_NAME: &str = "idis Extended Screen & Remote Host";
const SERVICE_DESCRIPTION_TEXT: &str =
    "idis Web extended display & remote control host with Windows lock screen (Winlogon) and UAC support.";
const SAS_POLICY_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const SAS_POLICY_VALUE: &str = "SoftwareSASGeneration";
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const DESKTOP_READOBJECTS: u32 = 0x0001;
const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
const DESKTOP_ALL_ACCESS_MASK: u32 = 0x01FF;
const DELETE_ACCESS: u32 = 0x0001_0000;
const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;

static SERVICE_WORKER_MODE: AtomicBool = AtomicBool::new(false);

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

pub fn enable_service_worker_mode() {
    SERVICE_WORKER_MODE.store(true, Ordering::Release);
}

pub fn is_service_worker_mode() -> bool {
    SERVICE_WORKER_MODE.load(Ordering::Acquire)
}

/// Returns the Windows Terminal Services session ID of the current process (`0` = Session 0).
pub fn current_session_id() -> u32 {
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    if ok != 0 {
        sid
    } else {
        0
    }
}

pub fn is_session_zero() -> bool {
    current_session_id() == 0
}

/// Return the Win32 Window Station name of the current process (e.g. `"WinSta0"` for an
/// interactive desktop, or `"Service-0x0-..."` for non-interactive SSH/service/task sessions).
pub fn process_window_station_name() -> Option<String> {
    let hwinsta = unsafe { GetProcessWindowStation() };
    if hwinsta.is_null() {
        return None;
    }
    query_desktop_name(hwinsta as isize)
}

/// Returns `true` when the current process is attached to a non-interactive Windows session
/// (Session 0 or a non-`WinSta0` window station such as OpenSSH / non-interactive scheduled task).
/// In this state, DXGI (`ddagrab`) and GDI (`gdigrab`) cannot access the user's visible desktop.
pub fn is_non_interactive_desktop() -> bool {
    if is_session_zero() {
        return true;
    }
    match process_window_station_name() {
        Some(name) => !name.eq_ignore_ascii_case("WinSta0"),
        None => true,
    }
}

/// Build a clear startup/runtime diagnostic warning when running on Windows without `idis daemon install`
/// inside a non-interactive desktop session (Session 0 or non-`WinSta0`).
pub fn non_interactive_desktop_warning() -> Option<String> {
    if is_service_worker_mode() || !is_non_interactive_desktop() {
        return None;
    }
    let sid = current_session_id();
    let winsta = process_window_station_name().unwrap_or_else(|| "unknown".to_string());
    Some(format!(
        "检测到 idis 运行在 Windows 非交互会话中（Session {sid}，WindowStation={winsta}，常见于 SSH 远程终端或后台计划任务）。未安装系统服务时，idis 必须在本地可交互桌面（Session >= 1 / WinSta0）运行，否则无法抓取屏幕（仅见 1024x768 且报 error 5）。解决方式：(1) 推荐以管理员运行 `idis daemon install -- --web --web-bind 0.0.0.0:8787` 安装系统服务（支持 SSH 远程管理与锁屏/UAC 解锁）；(2) 或在本地已登录的 Windows 桌面终端中直接启动 idis。"
    ))
}

pub fn active_console_session_id() -> Option<u32> {
    let sid = unsafe { WTSGetActiveConsoleSessionId() };
    if sid == INVALID_SESSION_ID {
        None
    } else {
        Some(sid)
    }
}

fn query_desktop_name(h_desk: isize) -> Option<String> {
    if h_desk == 0 {
        return None;
    }
    let mut buf = [0u16; 128];
    let mut needed: u32 = 0;
    let ok = unsafe {
        GetUserObjectInformationW(
            h_desk as *mut c_void,
            UOI_NAME,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * size_of::<u16>()) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..nul]))
}

/// Inspect the name of the current session's active input desktop (`"Default"`, `"Winlogon"`,
/// `"Screen-saver"`, etc.).
///
/// - In normal user mode on a locked desktop or UAC prompt, `OpenInputDesktop` fails with
///   `ERROR_ACCESS_DENIED` and this returns `None`.
/// - In `LocalSystem` service worker mode inside Session >= 1, `OpenInputDesktop` succeeds on
///   both `"Default"` and `"Winlogon"` and returns the exact desktop name.
pub fn active_input_desktop_name() -> Option<String> {
    let h = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if h.is_null() {
        return None;
    }
    let name = query_desktop_name(h as isize);
    unsafe {
        CloseDesktop(h);
    }
    name
}

/// Returns `true` when the active console desktop is locked / on a secure desktop (`Winlogon`,
/// `Screen-saver`, UAC) rather than `"Default"`.
///
/// Never returns a false positive when trapped in Session 0 (which is handled separately as a
/// permission/environment warning).
pub fn is_console_desktop_locked() -> bool {
    if is_non_interactive_desktop() {
        return false;
    }
    match active_input_desktop_name() {
        Some(name) => !name.eq_ignore_ascii_case("Default"),
        None => {
            // In Session >= 1, `OpenInputDesktop` failing means the user switched to a secure
            // desktop (Winlogon lock screen / UAC) or the session has no interactive desktop.
            true
        }
    }
}

thread_local! {
    static THREAD_ATTACHED_DESKTOP: Cell<isize> = const { Cell::new(0) };
}

/// Attach the calling thread (must have no HWNDs/hooks!) to the session's active input desktop
/// (`Default` or `Winlogon`) so Win32 `SendInput`, `GetCursorPos`, `EnumDisplayMonitors`, and
/// `GetSystemMetrics` target the currently visible desktop.
///
/// Returns `Ok(desktop_name)` on success.
pub fn attach_current_thread_to_input_desktop() -> Result<String> {
    let h_input = unsafe {
        let h = OpenInputDesktop(0, 0, MAXIMUM_ALLOWED);
        if !h.is_null() {
            h
        } else {
            OpenInputDesktop(0, 0, DESKTOP_ALL_ACCESS_MASK | DESKTOP_SWITCHDESKTOP)
        }
    };
    if h_input.is_null() {
        let err = unsafe { GetLastError() };
        bail!("OpenInputDesktop failed (win32 error {err})");
    }
    let input_name = query_desktop_name(h_input as isize).unwrap_or_else(|| "Default".to_string());
    let h_cur = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    let cur_name = query_desktop_name(h_cur as isize);
    if cur_name
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case(&input_name))
    {
        unsafe {
            CloseDesktop(h_input);
        }
        return Ok(input_name);
    }

    let ok = unsafe { SetThreadDesktop(h_input) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseDesktop(h_input);
        }
        bail!("SetThreadDesktop({input_name}) failed (win32 error {err})");
    }
    THREAD_ATTACHED_DESKTOP.with(|slot| {
        let prev = slot.replace(h_input as isize);
        if prev != 0 && prev != h_input as isize {
            unsafe {
                CloseDesktop(prev as _);
            }
        }
    });
    Ok(input_name)
}

struct KeepAwakeController {
    state: Arc<(Mutex<crate::platform::KeepAwakeRegistry>, Condvar)>,
}

fn keep_awake_controller() -> &'static KeepAwakeController {
    static CTRL: OnceLock<KeepAwakeController> = OnceLock::new();
    CTRL.get_or_init(|| {
        let state = Arc::new((
            Mutex::new(crate::platform::KeepAwakeRegistry::new()),
            Condvar::new(),
        ));
        let worker_state = state.clone();
        let _ = std::thread::Builder::new()
            .name("win-keep-awake".to_string())
            .spawn(move || run_win_keep_awake_thread(worker_state));
        KeepAwakeController { state }
    })
}

fn apply_win_keep_awake_mode(mode: crate::platform::WinKeepAwakeMode) {
    let flags = match mode {
        crate::platform::WinKeepAwakeMode::Off => ES_CONTINUOUS,
        crate::platform::WinKeepAwakeMode::SystemOnly => ES_CONTINUOUS | ES_SYSTEM_REQUIRED,
        crate::platform::WinKeepAwakeMode::DisplayAndSystem => {
            ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED
        }
    };
    unsafe {
        SetThreadExecutionState(flags);
    }
}

fn run_win_keep_awake_thread(state: Arc<(Mutex<crate::platform::KeepAwakeRegistry>, Condvar)>) {
    let (lock, cvar) = &*state;
    let mut last_applied = crate::platform::WinKeepAwakeMode::Off;
    loop {
        let Ok(guard) = lock.lock() else {
            break;
        };
        let mode = guard.mode();
        if mode != last_applied {
            drop(guard);
            apply_win_keep_awake_mode(mode);
            last_applied = mode;
            continue;
        }
        if mode == crate::platform::WinKeepAwakeMode::Off {
            if cvar.wait(guard).is_err() {
                break;
            }
        } else {
            let (guard, timeout_res) = match cvar.wait_timeout(guard, Duration::from_secs(30)) {
                Ok(v) => v,
                Err(_) => break,
            };
            let refresh = timeout_res.timed_out();
            let cur = guard.mode();
            drop(guard);
            if refresh && cur != crate::platform::WinKeepAwakeMode::Off {
                apply_win_keep_awake_mode(cur);
                last_applied = cur;
            }
        }
    }
    apply_win_keep_awake_mode(crate::platform::WinKeepAwakeMode::Off);
}

/// Allocate a unique keep-awake stream token owned by the single `win-keep-awake` thread.
pub fn alloc_keep_awake_token() -> u64 {
    let ctrl = keep_awake_controller();
    let mut guard = ctrl.state.0.lock().unwrap();
    guard.alloc()
}

/// Update keep-awake state for a capture stream (`active`, `allow_display_sleep`).
pub fn update_keep_awake(token: u64, active: bool, allow_display_sleep: bool) {
    let ctrl = keep_awake_controller();
    let mut guard = ctrl.state.0.lock().unwrap();
    let _ = guard.update(token, active, allow_display_sleep);
    ctrl.state.1.notify_all();
}

/// Release a capture stream's keep-awake token so `SetThreadExecutionState` is always cleared.
pub fn release_keep_awake(token: u64) {
    let ctrl = keep_awake_controller();
    let mut guard = ctrl.state.0.lock().unwrap();
    let _ = guard.release(token);
    ctrl.state.1.notify_all();
}

/// Child process spawned directly on a specific Win32 desktop (`winsta0\\default` or
/// `winsta0\\winlogon`) with captured `stdout` and `stderr` pipes.
pub struct WinDesktopChild {
    process_handle: HANDLE,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}

// SAFETY: `HANDLE` for a Win32 process object is valid across threads in the same process;
// `WinDesktopChild` owns it exclusively and closes it once on `Drop`.
unsafe impl Send for WinDesktopChild {}

impl WinDesktopChild {
    pub fn kill(&mut self) {
        if !self.process_handle.is_null() && self.process_handle != INVALID_HANDLE_VALUE {
            unsafe {
                TerminateProcess(self.process_handle, 1);
            }
        }
    }

    pub fn wait(&mut self) {
        if !self.process_handle.is_null() && self.process_handle != INVALID_HANDLE_VALUE {
            unsafe {
                WaitForSingleObject(self.process_handle, 5000);
            }
        }
    }

    /// Close stdio pipes, wait up to `timeout_ms` for exit (terminating on timeout), and return exit code.
    pub fn wait_with_timeout(&mut self, timeout_ms: u32) -> Result<u32> {
        // Drop pipe handles first so the child cannot block on a full 4KB pipe buffer.
        self.stdout.take();
        self.stderr.take();
        if self.process_handle.is_null() || self.process_handle == INVALID_HANDLE_VALUE {
            return Err(anyhow!("子进程句柄无效"));
        }
        let wait_res = unsafe { WaitForSingleObject(self.process_handle, timeout_ms) };
        if wait_res != WAIT_OBJECT_0 {
            self.kill();
            unsafe {
                WaitForSingleObject(self.process_handle, 2000);
            }
            if wait_res == WAIT_TIMEOUT {
                return Err(anyhow!("子进程在 {timeout_ms}ms 内未退出（已终止）"));
            }
            return Err(anyhow!("等待子进程退出失败: wait_res={wait_res}"));
        }
        let mut exit_code: u32 = 1;
        let ok = unsafe { GetExitCodeProcess(self.process_handle, &mut exit_code) };
        if ok == 0 {
            return Err(anyhow!("查询子进程退出码失败"));
        }
        Ok(exit_code)
    }
}

impl Drop for WinDesktopChild {
    fn drop(&mut self) {
        if !self.process_handle.is_null() && self.process_handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.process_handle);
            }
            self.process_handle = null_mut();
        }
    }
}

/// Spawn `exe` with `args` directly on the specified Win32 desktop (e.g. `"winsta0\\winlogon"`
/// or `"winsta0\\default"`), capturing `stdout` and `stderr` as standard `std::fs::File` handles.
pub fn spawn_process_on_desktop(
    exe: &str,
    args: &[String],
    desktop_name: &str,
) -> Result<WinDesktopChild> {
    let sa_inherit = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };

    let mut stdout_r: HANDLE = null_mut();
    let mut stdout_w: HANDLE = null_mut();
    if unsafe { CreatePipe(&mut stdout_r, &mut stdout_w, &sa_inherit, 0) } == 0 {
        bail!("CreatePipe(stdout) failed (win32 error {})", unsafe {
            GetLastError()
        });
    }
    let _ = unsafe { SetHandleInformation(stdout_r, HANDLE_FLAG_INHERIT, 0) };

    let mut stderr_r: HANDLE = null_mut();
    let mut stderr_w: HANDLE = null_mut();
    if unsafe { CreatePipe(&mut stderr_r, &mut stderr_w, &sa_inherit, 0) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(stdout_r);
            CloseHandle(stdout_w);
        }
        bail!("CreatePipe(stderr) failed (win32 error {err})");
    }
    let _ = unsafe { SetHandleInformation(stderr_r, HANDLE_FLAG_INHERIT, 0) };

    let nul_w = to_wide("NUL");
    let nul_in = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa_inherit,
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };

    let full_desktop = if desktop_name.contains('\\') {
        desktop_name.to_string()
    } else {
        format!(r"winsta0\{desktop_name}")
    };
    let mut desktop_w = to_wide(&full_desktop);
    let mut cmdline_w = to_wide(&format_windows_command_line(exe, args));

    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop_w.as_mut_ptr();
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = if nul_in == INVALID_HANDLE_VALUE {
        null_mut()
    } else {
        nul_in
    };
    si.hStdOutput = stdout_w;
    si.hStdError = stderr_w;

    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let ok = unsafe {
        CreateProcessW(
            null(),
            cmdline_w.as_mut_ptr(),
            null(),
            null(),
            1, // inherit stdout/stderr/stdin handles
            CREATE_NO_WINDOW,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };

    unsafe {
        if !nul_in.is_null() && nul_in != INVALID_HANDLE_VALUE {
            CloseHandle(nul_in);
        }
        CloseHandle(stdout_w);
        CloseHandle(stderr_w);
    }

    if ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(stdout_r);
            CloseHandle(stderr_r);
        }
        bail!(
            "CreateProcessW({exe:?} on desktop {full_desktop:?}) failed (win32 error {err})"
        );
    }

    unsafe {
        CloseHandle(pi.hThread);
    }

    let stdout_file = unsafe { File::from_raw_handle(stdout_r as _) };
    let stderr_file = unsafe { File::from_raw_handle(stderr_r as _) };
    Ok(WinDesktopChild {
        process_handle: pi.hProcess,
        stdout: Some(stdout_file),
        stderr: Some(stderr_file),
    })
}

/// Lock the active Windows console workstation.
/// - In normal interactive user mode, calls `user32!LockWorkStation()` directly.
/// - In `LocalSystem` service worker mode (`SYSTEM` token), falls back to launching
///   `rundll32.exe user32.dll,LockWorkStation` under the logged-on console user's token
///   (`WTSQueryUserToken` + `CreateProcessAsUserW`), because `LockWorkStation()` requires
///   the interactive user's token/desktop.
pub fn lock_console_workstation() -> Result<()> {
    #[link(name = "user32")]
    extern "system" {
        fn LockWorkStation() -> i32;
    }
    if unsafe { LockWorkStation() } != 0 {
        return Ok(());
    }
    if !is_service_worker_mode() {
        let err = unsafe { GetLastError() };
        bail!("Windows LockWorkStation 调用失败（win32 error {err}）");
    }
    let Some(sid) = active_console_session_id() else {
        bail!("当前无活跃控制台会话，无法锁屏");
    };
    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut HANDLE) -> i32;
    }
    let mut user_token: HANDLE = null_mut();
    if unsafe { WTSQueryUserToken(sid, &mut user_token) } == 0 {
        let err = unsafe { GetLastError() };
        bail!("WTSQueryUserToken(session={sid}) 失败（win32 error {err}）");
    }
    let mut cmdline_w = to_wide("rundll32.exe user32.dll,LockWorkStation");
    let mut desktop_w = to_wide(r"winsta0\default");
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop_w.as_mut_ptr();
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let ok = unsafe {
        CreateProcessAsUserW(
            user_token,
            null(),
            cmdline_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    unsafe {
        CloseHandle(user_token);
    }
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!("系统服务触发锁屏失败（CreateProcessAsUserW err={err}）");
    }
    unsafe {
        WaitForSingleObject(pi.hProcess, 3_000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    info!("Locked active Windows console session {sid} from LocalSystem service worker");
    Ok(())
}

/// Send the Windows Secure Attention Sequence (`Ctrl+Alt+Del`) via `sas.dll!SendSAS(FALSE)`.
/// Requires running as `NT AUTHORITY\SYSTEM` service with `SoftwareSASGeneration` bit 0 set.
pub fn send_sas() -> Result<()> {
    let dll_w = to_wide("sas.dll");
    let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if hmod.is_null() {
        let err = unsafe { GetLastError() };
        bail!("无法加载 sas.dll（win32 error {err}）");
    }
    let proc = unsafe { GetProcAddress(hmod, c"SendSAS".as_ptr() as *const u8) };
    let Some(func_ptr) = proc else {
        unsafe {
            FreeLibrary(hmod);
        }
        bail!("sas.dll 中未找到 SendSAS 入口");
    };
    type SendSasFn = unsafe extern "system" fn(i32);
    let send_sas_fn: SendSasFn = unsafe { std::mem::transmute(func_ptr) };
    // `AsUser = FALSE (0)` because the worker runs with the LocalSystem service token.
    unsafe {
        send_sas_fn(0);
        FreeLibrary(hmod);
    }
    info!("Sent Windows Secure Attention Sequence (Ctrl+Alt+Del via sas.dll!SendSAS)");
    Ok(())
}

/// Query `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration`.
pub fn read_software_sas_generation() -> Option<u32> {
    let subkey_w = to_wide(SAS_POLICY_SUBKEY);
    let val_w = to_wide(SAS_POLICY_VALUE);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc != 0 {
        return None;
    }
    let mut val: u32 = 0;
    let mut val_size: u32 = size_of::<u32>() as u32;
    let mut val_type: u32 = 0;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut val_type,
            &mut val as *mut u32 as *mut u8,
            &mut val_size,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if qrc == 0 && val_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

/// Ensure bit 0 (`1` = services) is enabled on `SoftwareSASGeneration` so `SendSAS(FALSE)` works
/// on the Winlogon lock screen without disturbing bit 1 (`2` = Ease of Access).
pub fn ensure_software_sas_registry() -> Result<u32> {
    let subkey_w = to_wide(SAS_POLICY_SUBKEY);
    let val_w = to_wide(SAS_POLICY_VALUE);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if rc != 0 {
        bail!("打开注册表 SoftwareSASGeneration 失败（错误码 {rc}）");
    }
    let mut cur: u32 = 0;
    let mut cur_size: u32 = size_of::<u32>() as u32;
    let mut val_type: u32 = 0;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut val_type,
            &mut cur as *mut u32 as *mut u8,
            &mut cur_size,
        )
    };
    let next = if qrc == 0 && val_type == REG_DWORD {
        cur | 1
    } else {
        1
    };
    let src = unsafe {
        RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_DWORD,
            &next as *const u32 as *const u8,
            size_of::<u32>() as u32,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if src != 0 {
        bail!("写入注册表 SoftwareSASGeneration={next} 失败（错误码 {src}）");
    }
    Ok(next)
}

/// Listen in a background thread for the named Win32 stop event created by the Session 0
/// supervisor so SCM STOP / session switches shut down the worker cleanly.
pub fn register_worker_stop_event(
    event_name: &str,
    stop: Arc<AtomicBool>,
    wakeup: Arc<dyn Fn() + Send + Sync>,
) {
    let name = event_name.trim().to_string();
    if name.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("win-svc-stop-wait".to_string())
        .spawn(move || {
            let name_w = to_wide(&name);
            let h = unsafe { OpenEventW(SYNCHRONIZE, 0, name_w.as_ptr()) };
            if h.is_null() {
                debug!(
                    "Windows service stop event {name:?} could not be opened (err={})",
                    unsafe { GetLastError() }
                );
                return;
            }
            let rc = unsafe { WaitForSingleObject(h, INFINITE) };
            unsafe {
                CloseHandle(h);
            }
            if rc == WAIT_OBJECT_0 {
                info!("Received Windows service supervisor stop signal — shutting down worker gracefully");
                stop.store(true, Ordering::SeqCst);
                wakeup();
            }
        });
}

fn format_scm_error(action: &str, err: u32) -> anyhow::Error {
    if err == ERROR_ACCESS_DENIED {
        anyhow!(
            "{action}失败：权限不足（ERROR_ACCESS_DENIED）。请右键「以管理员身份运行」PowerShell / 终端后重试。"
        )
    } else {
        anyhow!("{action}失败（Win32 错误码 {err}）")
    }
}

fn wait_service_state(h_svc: SC_HANDLE, desired: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut status: SERVICE_STATUS = unsafe { zeroed() };
    while Instant::now() < deadline {
        if unsafe { QueryServiceStatus(h_svc, &mut status) } != 0
            && status.dwCurrentState == desired
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

fn stop_service_if_running(h_svc: SC_HANDLE) {
    let mut status: SERVICE_STATUS = unsafe { zeroed() };
    if unsafe { QueryServiceStatus(h_svc, &mut status) } != 0
        && status.dwCurrentState != SERVICE_STOPPED
    {
        let _ = unsafe { ControlService(h_svc, SERVICE_CONTROL_STOP, &mut status) };
        let _ = wait_service_state(h_svc, SERVICE_STOPPED, Duration::from_secs(10));
    }
}

fn resolve_executable_in_path(name: &str) -> Option<String> {
    let p = std::path::Path::new(name);
    if p.is_absolute() && p.exists() {
        return Some(p.display().to_string());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
        if p.extension().is_none() {
            let exe_cand = dir.join(format!("{name}.exe"));
            if exe_cand.is_file() {
                return Some(exe_cand.display().to_string());
            }
        }
    }
    None
}

/// Install (or update) and start the `idis` Windows `LocalSystem` service.
pub fn install_service(
    raw_args: &[String],
    default_config_path: Option<String>,
    default_ffmpeg_path: Option<String>,
) -> Result<()> {
    let exe = std::env::current_exe()
        .context("无法获取当前 idis.exe 可执行文件路径")?
        .display()
        .to_string();

    let resolved_ffmpeg = default_ffmpeg_path
        .and_then(|f| {
            let trimmed = f.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("ffmpeg") {
                resolve_executable_in_path("ffmpeg")
            } else {
                resolve_executable_in_path(trimmed).or_else(|| Some(trimmed.to_string()))
            }
        })
        .or_else(|| resolve_executable_in_path("ffmpeg"));

    let bin_path = build_service_bin_path(
        &exe,
        raw_args,
        default_config_path.as_deref(),
        resolved_ffmpeg.as_deref(),
    );

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        return Err(format_scm_error(
            "打开 Windows 服务管理器",
            unsafe { GetLastError() },
        ));
    }

    let svc_name_w = to_wide(SERVICE_NAME);
    let display_name_w = to_wide(SERVICE_DISPLAY_NAME);
    let bin_path_w = to_wide(&bin_path);

    let mut updated_existing = false;
    let h_svc = unsafe {
        CreateServiceW(
            scm,
            svc_name_w.as_ptr(),
            display_name_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_path_w.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(), // NT AUTHORITY\LocalSystem
            null(),
        )
    };
    let h_svc = if h_svc.is_null() {
        let err = unsafe { GetLastError() };
        if err != ERROR_SERVICE_EXISTS {
            unsafe {
                CloseServiceHandle(scm);
            }
            return Err(format_scm_error("创建 idis 系统服务", err));
        }
        updated_existing = true;
        let existing = unsafe { OpenServiceW(scm, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        if existing.is_null() {
            let oerr = unsafe { GetLastError() };
            unsafe {
                CloseServiceHandle(scm);
            }
            return Err(format_scm_error("打开已有 idis 系统服务", oerr));
        }
        stop_service_if_running(existing);
        let ok = unsafe {
            ChangeServiceConfigW(
                existing,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_path_w.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                display_name_w.as_ptr(),
            )
        };
        if ok == 0 {
            let cerr = unsafe { GetLastError() };
            unsafe {
                CloseServiceHandle(existing);
                CloseServiceHandle(scm);
            }
            return Err(format_scm_error("更新 idis 系统服务配置", cerr));
        }
        existing
    } else {
        h_svc
    };

    // Set service description & automatic restart recovery actions.
    let mut desc_w = to_wide(SERVICE_DESCRIPTION_TEXT);
    let mut desc = SERVICE_DESCRIPTIONW {
        lpDescription: desc_w.as_mut_ptr(),
    };
    unsafe {
        ChangeServiceConfig2W(
            h_svc,
            SERVICE_CONFIG_DESCRIPTION,
            &mut desc as *mut _ as *const c_void,
        );
    }
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 3_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
    ];
    let mut failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    unsafe {
        ChangeServiceConfig2W(
            h_svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &mut failure as *mut _ as *const c_void,
        );
    }

    let sas_status = match ensure_software_sas_registry() {
        Ok(val) => format!("已启用 (SoftwareSASGeneration={val})"),
        Err(e) => format!("未自动启用（{e}，不影响普通密码输入，但 Ctrl+Alt+Del 按钮可能受限）"),
    };

    let start_ok = unsafe { StartServiceW(h_svc, 0, null()) };
    let start_err = if start_ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    let running = start_ok != 0 && wait_service_state(h_svc, SERVICE_RUNNING, Duration::from_secs(8));

    unsafe {
        CloseServiceHandle(h_svc);
        CloseServiceHandle(scm);
    }

    if start_ok == 0 {
        return Err(format_scm_error("启动 idis 系统服务", start_err));
    }

    println!(
        "idis Windows 系统服务{}并{}！",
        if updated_existing { "已更新" } else { "已安装" },
        if running { "正在运行" } else { "已触发启动" }
    );
    println!("  服务名称   : {SERVICE_NAME} ({SERVICE_DISPLAY_NAME})");
    println!("  运行账号   : NT AUTHORITY\\SYSTEM（支持锁屏 Winlogon / UAC 远程查看与解锁）");
    println!("  启动命令   : {bin_path}");
    println!("  Ctrl+Alt+Del: {sas_status}");
    println!("  查看状态   : idis --service-status");
    println!("  卸载服务   : idis daemon uninstall（需管理员权限）");
    Ok(())
}

/// Stop and remove the `idis` Windows `LocalSystem` service.
pub fn uninstall_service() -> Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        return Err(format_scm_error(
            "打开 Windows 服务管理器",
            unsafe { GetLastError() },
        ));
    }
    let svc_name_w = to_wide(SERVICE_NAME);
    let h_svc = unsafe {
        OpenServiceW(
            scm,
            svc_name_w.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS,
        )
    };
    if h_svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseServiceHandle(scm);
        }
        if err == ERROR_SERVICE_DOES_NOT_EXIST {
            println!("idis Windows 系统服务未安装，无需卸载。");
            return Ok(());
        }
        return Err(format_scm_error("打开 idis 系统服务", err));
    }

    stop_service_if_running(h_svc);
    let ok = unsafe { DeleteService(h_svc) };
    let err = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    unsafe {
        CloseServiceHandle(h_svc);
        CloseServiceHandle(scm);
    }
    if ok == 0 {
        return Err(format_scm_error("删除 idis 系统服务", err));
    }
    println!("idis Windows 系统服务已停止并卸载。");
    Ok(())
}

/// Print read-only status of the `idis` Windows service, active console session, and SAS policy.
pub fn query_service_status() -> Result<()> {
    let cur_sid = current_session_id();
    let active_sid = active_console_session_id()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "无".to_string());
    let desk = active_input_desktop_name().unwrap_or_else(|| "不可访问/锁屏或Session 0".to_string());
    let sas_val = read_software_sas_generation();

    println!("当前进程会话 : Session {cur_sid}");
    println!("活跃控制台   : Session {active_sid} (当前桌面: {desk})");
    println!(
        "Ctrl+Alt+Del : {}",
        match sas_val {
            Some(v) if (v & 1) != 0 => format!("已启用 (SoftwareSASGeneration={v})"),
            Some(v) => format!("未启用服务权限 (SoftwareSASGeneration={v})"),
            None => "未配置 (需安装服务或设置 SoftwareSASGeneration=1)".to_string(),
        }
    );

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(format_scm_error(
            "连接 Windows 服务管理器",
            unsafe { GetLastError() },
        ));
    }
    let svc_name_w = to_wide(SERVICE_NAME);
    let h_svc = unsafe {
        OpenServiceW(
            scm,
            svc_name_w.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    };
    if h_svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseServiceHandle(scm);
        }
        if err == ERROR_SERVICE_DOES_NOT_EXIST {
            println!("系统服务状态 : 未安装（管理员终端执行 `idis daemon install -- --web --web-bind 0.0.0.0:8787` 可安装）");
            return Ok(());
        }
        return Err(format_scm_error("查询 idis 系统服务", err));
    }

    let mut status: SERVICE_STATUS = unsafe { zeroed() };
    let state_str = if unsafe { QueryServiceStatus(h_svc, &mut status) } != 0 {
        match status.dwCurrentState {
            SERVICE_RUNNING => "运行中 (RUNNING)",
            SERVICE_START_PENDING => "启动中 (START_PENDING)",
            SERVICE_STOP_PENDING => "停止中 (STOP_PENDING)",
            SERVICE_STOPPED => "已停止 (STOPPED)",
            other => {
                println!("系统服务状态 : 未知状态 ({other})");
                ""
            }
        }
    } else {
        "查询失败"
    };
    if !state_str.is_empty() {
        println!("系统服务状态 : {state_str}");
    }

    let mut needed: u32 = 0;
    unsafe {
        QueryServiceConfigW(h_svc, null_mut(), 0, &mut needed);
    }
    if needed > 0 {
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            QueryServiceConfigW(
                h_svc,
                buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
                needed,
                &mut needed,
            )
        };
        if ok != 0 {
            let cfg = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
            let bin = wide_ptr_to_string(cfg.lpBinaryPathName);
            let account = wide_ptr_to_string(cfg.lpServiceStartName);
            println!("服务账号     : {account}");
            println!("启动命令     : {bin}");
        }
    }

    unsafe {
        CloseServiceHandle(h_svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

// ============================================================================
// Session 0 SCM Supervisor (`--windows-service`)
// ============================================================================

struct SupervisorGlobals {
    status_handle: AtomicIsize,
    stop_event: AtomicIsize,
    session_event: AtomicIsize,
    raw_args: OnceLock<Vec<String>>,
}

static SUPERVISOR: SupervisorGlobals = SupervisorGlobals {
    status_handle: AtomicIsize::new(0),
    stop_event: AtomicIsize::new(0),
    session_event: AtomicIsize::new(0),
    raw_args: OnceLock::new(),
};

fn report_scm_status(state: u32, exit_code: u32, wait_hint_ms: u32) {
    let h = SUPERVISOR.status_handle.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
    if h.is_null() {
        return;
    }
    let controls_accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        SetServiceStatus(h, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_scm_status(SERVICE_STOP_PENDING, 0, 5_000);
            let ev = SUPERVISOR.stop_event.load(Ordering::Acquire) as HANDLE;
            if !ev.is_null() {
                SetEvent(ev);
            }
            0
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            let ev = SUPERVISOR.session_event.load(Ordering::Acquire) as HANDLE;
            if !ev.is_null() {
                SetEvent(ev);
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 0,
    }
}

struct WorkerChild {
    process: HANDLE,
    stop_event: HANDLE,
    session_id: u32,
    started_at: Instant,
}

impl WorkerChild {
    fn stop_gracefully(mut self) {
        if !self.stop_event.is_null() {
            unsafe {
                SetEvent(self.stop_event);
            }
        }
        if !self.process.is_null() {
            let rc = unsafe { WaitForSingleObject(self.process, 4_000) };
            if rc != WAIT_OBJECT_0 {
                unsafe {
                    TerminateProcess(self.process, 1);
                    WaitForSingleObject(self.process, 2_000);
                }
            }
            unsafe {
                CloseHandle(self.process);
            }
            self.process = null_mut();
        }
        if !self.stop_event.is_null() {
            unsafe {
                CloseHandle(self.stop_event);
            }
            self.stop_event = null_mut();
        }
    }
}

impl Drop for WorkerChild {
    fn drop(&mut self) {
        if !self.process.is_null() {
            unsafe {
                CloseHandle(self.process);
            }
            self.process = null_mut();
        }
        if !self.stop_event.is_null() {
            unsafe {
                CloseHandle(self.stop_event);
            }
            self.stop_event = null_mut();
        }
    }
}

fn create_kill_on_close_job() -> HANDLE {
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return null_mut();
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    info.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
    }
    job
}

fn spawn_system_worker_in_session(
    session_id: u32,
    exe_path: &str,
    supervisor_args: &[String],
    job: HANDLE,
) -> Result<WorkerChild> {
    static NEXT_GEN: AtomicU64 = AtomicU64::new(1);
    let gen = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
    let pid = unsafe { GetCurrentProcessId() };
    let stop_event_name = format!(r"Global\idis_svc_stop_{pid}_{gen}");
    let stop_event_w = to_wide(&stop_event_name);
    let worker_stop_ev = unsafe { CreateEventW(null(), 1, 0, stop_event_w.as_ptr()) };
    if worker_stop_ev.is_null() {
        bail!("CreateEventW({stop_event_name}) failed (err={})", unsafe {
            GetLastError()
        });
    }

    let mut cur_token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut cur_token) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(worker_stop_ev);
        }
        bail!("OpenProcessToken failed (err={err})");
    }

    let mut dup_token: HANDLE = null_mut();
    let dup_ok = unsafe {
        DuplicateTokenEx(
            cur_token,
            MAXIMUM_ALLOWED,
            null(),
            SecurityIdentification,
            TokenPrimary,
            &mut dup_token,
        )
    };
    unsafe {
        CloseHandle(cur_token);
    }
    if dup_ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(worker_stop_ev);
        }
        bail!("DuplicateTokenEx failed (err={err})");
    }

    let set_ok = unsafe {
        SetTokenInformation(
            dup_token,
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        )
    };
    if set_ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(dup_token);
            CloseHandle(worker_stop_ev);
        }
        bail!("SetTokenInformation(TokenSessionId={session_id}) failed (err={err})");
    }

    let worker_args = build_service_worker_args(supervisor_args, &stop_event_name);
    let mut cmdline_w = to_wide(&format_windows_command_line(exe_path, &worker_args));
    let mut desktop_w = to_wide(r"winsta0\default");

    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop_w.as_mut_ptr();

    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let create_ok = unsafe {
        CreateProcessAsUserW(
            dup_token,
            null(),
            cmdline_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    unsafe {
        CloseHandle(dup_token);
    }
    if create_ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(worker_stop_ev);
        }
        bail!("CreateProcessAsUserW(session={session_id}) failed (err={err})");
    }

    if !job.is_null() {
        unsafe {
            AssignProcessToJobObject(job, pi.hProcess);
        }
    }
    unsafe {
        CloseHandle(pi.hThread);
    }

    Ok(WorkerChild {
        process: pi.hProcess,
        stop_event: worker_stop_ev,
        session_id,
        started_at: Instant::now(),
    })
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let svc_name_w = to_wide(SERVICE_NAME);
    let h_status =
        RegisterServiceCtrlHandlerExW(svc_name_w.as_ptr(), Some(service_ctrl_handler), null_mut());
    if h_status.is_null() {
        return;
    }
    SUPERVISOR
        .status_handle
        .store(h_status as isize, Ordering::Release);
    report_scm_status(SERVICE_START_PENDING, 0, 5_000);

    let stop_ev = CreateEventW(null(), 1, 0, null());
    let sess_ev = CreateEventW(null(), 1, 0, null());
    SUPERVISOR
        .stop_event
        .store(stop_ev as isize, Ordering::Release);
    SUPERVISOR
        .session_event
        .store(sess_ev as isize, Ordering::Release);

    let job = create_kill_on_close_job();
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "idis.exe".to_string());
    let supervisor_args = SUPERVISOR.raw_args.get().cloned().unwrap_or_default();

    report_scm_status(SERVICE_RUNNING, 0, 0);

    let mut worker: Option<WorkerChild> = None;
    let mut backoff_ms: u64 = 1_000;

    loop {
        if WaitForSingleObject(stop_ev, 0) == WAIT_OBJECT_0 {
            break;
        }
        let _ = ResetEvent(sess_ev);

        let target_sid = active_console_session_id();

        // If console session switched, cleanly stop the worker in the old session.
        if let Some(ref w) = worker {
            if target_sid != Some(w.session_id) {
                if let Some(old) = worker.take() {
                    old.stop_gracefully();
                }
                backoff_ms = 1_000;
            }
        }

        // Spawn worker in the active console session when none is running.
        if worker.is_none() {
            if let Some(sid) = target_sid {
                match spawn_system_worker_in_session(sid, &exe_path, &supervisor_args, job) {
                    Ok(child) => {
                        worker = Some(child);
                    }
                    Err(_) => {
                        let wait_handles = [stop_ev, sess_ev];
                        let rc = WaitForMultipleObjects(
                            wait_handles.len() as u32,
                            wait_handles.as_ptr(),
                            0,
                            backoff_ms as u32,
                        );
                        if rc == WAIT_OBJECT_0 {
                            break;
                        }
                        backoff_ms = (backoff_ms * 2).min(5_000);
                        continue;
                    }
                }
            } else {
                let wait_handles = [stop_ev, sess_ev];
                let rc = WaitForMultipleObjects(
                    wait_handles.len() as u32,
                    wait_handles.as_ptr(),
                    0,
                    500,
                );
                if rc == WAIT_OBJECT_0 {
                    break;
                }
                continue;
            }
        }

        if let Some(ref w) = worker {
            let handles = [stop_ev, sess_ev, w.process];
            let rc = WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, 1_000);
            if rc == WAIT_OBJECT_0 {
                break;
            } else if rc == WAIT_OBJECT_0 + 2 {
                // Worker exited on its own.
                let ran_long = w.started_at.elapsed() >= Duration::from_secs(30);
                worker = None;
                backoff_ms = if ran_long {
                    1_000
                } else {
                    (backoff_ms * 2).min(5_000)
                };
                let wait_handles = [stop_ev, sess_ev];
                let wrc = WaitForMultipleObjects(
                    wait_handles.len() as u32,
                    wait_handles.as_ptr(),
                    0,
                    backoff_ms as u32,
                );
                if wrc == WAIT_OBJECT_0 {
                    break;
                }
            } else if rc == WAIT_TIMEOUT || rc == WAIT_OBJECT_0 + 1 {
                // Re-check console session ID on next iteration.
            }
        }
    }

    if let Some(w) = worker.take() {
        w.stop_gracefully();
    }
    if !job.is_null() {
        CloseHandle(job);
    }
    if !stop_ev.is_null() {
        CloseHandle(stop_ev);
    }
    if !sess_ev.is_null() {
        CloseHandle(sess_ev);
    }
    report_scm_status(SERVICE_STOPPED, 0, 0);
}

/// Entrypoint invoked when `idis.exe` is started by Windows SCM with `--windows-service`.
pub fn run_service_supervisor(raw_args: Vec<String>) -> Result<()> {
    let _ = SUPERVISOR.raw_args.set(raw_args);
    let mut svc_name_w = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: svc_name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            bail!(
                "`--windows-service` 仅供 Windows 服务管理器 (SCM) 启动。请以管理员身份运行 `idis daemon install -- ...` 安装并启动服务。"
            );
        }
        bail!("StartServiceCtrlDispatcherW 失败（Win32 错误码 {err}）");
    }
    Ok(())
}
