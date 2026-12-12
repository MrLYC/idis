use super::default_true_opt;
use crate::web::http::send_json;
use crate::web::tls::WebStream;
use crate::web::{unix_now_secs, WebState};
use anyhow::Result;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{info, warn};

pub(super) fn handle_admin_system_check_update(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
) -> Result<()> {
    {
        let mut g = state.system_op.lock().unwrap();
        if matches!(g.op_state.as_str(), "updating" | "restarting") {
            return send_json(
                stream,
                "409 Conflict",
                &[],
                &serde_json::json!({ "error": "当前已有升级或重启任务正在进行，请稍候" }),
            );
        }
        g.op_state = "checking".to_string();
        g.message = "正在查询最新版本...".to_string();
        g.last_error = None;
        g.updated_at = unix_now_secs();
    }

    if state.registry.config().mock {
        let mut g = state.system_op.lock().unwrap();
        let cur = env!("CARGO_PKG_VERSION").to_string();
        g.op_state = "idle".to_string();
        g.latest_version = Some(cur.clone());
        g.update_available = false;
        g.message = format!("当前已是最新版本：v{cur}");
        g.checked_at = Some(unix_now_secs());
        g.updated_at = unix_now_secs();
        let snap = g.clone();
        drop(g);
        return send_json(
            stream,
            "200 OK",
            &[],
            &serde_json::json!({ "ok": true, "status": snap }),
        );
    }

    info!("[web {peer}] Admin triggered update check");
    match crate::update::check_latest_release_info() {
        Ok(res) => {
            let now = unix_now_secs();
            let mut g = state.system_op.lock().unwrap();
            g.op_state = "idle".to_string();
            g.current_version = res.current_version.clone();
            g.latest_version = Some(res.latest_version.clone());
            g.update_available = res.update_available;
            g.release_url = res.release_url.clone();
            g.release_notes = res.release_notes.clone();
            g.published_at = res.published_at.clone();
            g.recent_releases = res.recent_releases.clone();
            g.mise_managed = res.mise_managed;
            g.mise_tool = res.mise_tool.clone();
            g.daemon_installed = crate::daemon::is_daemon_installed(None);
            g.last_error = None;
            g.checked_at = Some(now);
            g.updated_at = now;
            g.message = if res.update_available {
                format!(
                    "发现新版本 v{}（当前 v{}）",
                    res.latest_version, res.current_version
                )
            } else {
                format!("当前已是最新版本：v{}", res.current_version)
            };
            let snap = g.clone();
            drop(g);
            send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": true, "status": snap }),
            )
        }
        Err(e) => {
            let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
            let now = unix_now_secs();
            let mut g = state.system_op.lock().unwrap();
            g.op_state = "error".to_string();
            g.last_error = Some(clean_err.clone());
            g.message = format!("检查更新失败：{clean_err}");
            g.updated_at = now;
            let snap = g.clone();
            drop(g);
            send_json(
                stream,
                "502 Bad Gateway",
                &[],
                &serde_json::json!({ "error": clean_err, "status": snap }),
            )
        }
    }
}

pub(super) fn handle_admin_system_update(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize, Default)]
    struct SystemUpdateReq {
        #[serde(default = "default_true_opt")]
        migrate: bool,
        #[serde(default = "default_true_opt")]
        restart: bool,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        version: Option<String>,
    }
    let req: SystemUpdateReq = if body.is_empty() {
        SystemUpdateReq {
            migrate: true,
            restart: true,
            force: false,
            version: None,
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            }
        }
    };

    let explicit_version = match req.version.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => match crate::update::normalize_release_tag(v) {
            Ok(norm) => Some(norm.trim_start_matches(['v', 'V']).to_string()),
            Err(e) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": format!("{e:#}") }),
                );
            }
        },
        None => None,
    };

    let (snap, target_version_to_install) = {
        let mut g = state.system_op.lock().unwrap();
        if matches!(g.op_state.as_str(), "updating" | "restarting") {
            return send_json(
                stream,
                "409 Conflict",
                &[],
                &serde_json::json!({ "error": "当前已有升级或重启任务正在进行，请稍候" }),
            );
        }
        let now = unix_now_secs();
        let resolved_target = explicit_version
            .clone()
            .or_else(|| g.update_available.then(|| g.latest_version.clone()).flatten());
        if state.registry.config().mock {
            g.op_state = "done".to_string();
            g.message = format!(
                "模拟模式：升级任务已受理（当前 v{}，目标 {}，migrate={}, restart={}）",
                g.current_version,
                resolved_target
                    .as_deref()
                    .map(|v| format!("v{v}"))
                    .unwrap_or_else(|| "latest".to_string()),
                req.migrate,
                req.restart
            );
            g.last_error = None;
            g.updated_at = now;
            let snap = g.clone();
            drop(g);
            return send_json(
                stream,
                "200 OK",
                &[],
                &serde_json::json!({ "ok": true, "mock": true, "status": snap }),
            );
        }
        g.op_state = "updating".to_string();
        g.message = match resolved_target.as_deref() {
            Some(v) => format!("正在启动升级任务（目标 v{v}）..."),
            None => "正在启动升级任务...".to_string(),
        };
        g.last_error = None;
        g.daemon_installed = crate::daemon::is_daemon_installed(None);
        g.updated_at = now;
        (g.clone(), resolved_target)
    };

    info!(
        "[web {peer}] Admin triggered self-update (target={:?}, migrate={}, restart={}, force={})",
        target_version_to_install, req.migrate, req.restart, req.force
    );

    let st_bg = state.clone();
    std::thread::Builder::new()
        .name("idis-web-update".to_string())
        .spawn(move || {
            let st_stage = st_bg.clone();
            let res = crate::update::perform_self_update_structured_with_version(
                target_version_to_install.as_deref(),
                req.force,
                move |stage| {
                    if let Ok(mut g) = st_stage.system_op.lock() {
                        g.op_state = "updating".to_string();
                        g.message = stage.to_string();
                        g.updated_at = unix_now_secs();
                    }
                },
            );
            match res {
                Ok(apply) => {
                    let daemon_installed = crate::daemon::is_daemon_installed(None);
                    let should_restart = apply.updated && req.restart && daemon_installed;
                    if let Ok(mut g) = st_bg.system_op.lock() {
                        g.latest_version = Some(apply.to_version.clone());
                        g.update_available = false;
                        g.daemon_installed = daemon_installed;
                        g.last_error = None;
                        g.updated_at = unix_now_secs();
                        if should_restart {
                            g.op_state = "restarting".to_string();
                            g.message = format!(
                                "{}，正在{}守护进程，管理页面将自动重连...",
                                apply.message,
                                if req.migrate { "迁移并重启" } else { "重启" }
                            );
                        } else if apply.updated {
                            g.op_state = "done".to_string();
                            g.message = format!(
                                "{}（未检测到已注册的后台守护进程，请手动重启当前 idis 进程生效）",
                                apply.message
                            );
                        } else {
                            g.op_state = "done".to_string();
                            g.message = apply.message.clone();
                        }
                    }
                    if should_restart {
                        // Give the frontend poll enough time to observe `"restarting"` before
                        // the detached helper stops/restarts the daemon.
                        std::thread::sleep(std::time::Duration::from_millis(700));
                        let sub = if req.migrate { "migrate" } else { "reload" };
                        if let Err(e) =
                            crate::daemon::spawn_detached_daemon_subcommand(&apply.next_exe, sub)
                        {
                            let clean_err =
                                crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
                            warn!("Post-update detached daemon {sub} spawn failed: {clean_err}");
                            if let Ok(mut g) = st_bg.system_op.lock() {
                                g.op_state = "error".to_string();
                                g.last_error = Some(clean_err.clone());
                                g.message = format!("升级已完成但自动重启守护进程失败：{clean_err}");
                                g.updated_at = unix_now_secs();
                            }
                        }
                    }
                }
                Err(e) => {
                    let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
                    warn!("Web Admin self-update failed: {clean_err}");
                    if let Ok(mut g) = st_bg.system_op.lock() {
                        g.op_state = "error".to_string();
                        g.last_error = Some(clean_err.clone());
                        g.message = format!("升级失败：{clean_err}");
                        g.updated_at = unix_now_secs();
                    }
                }
            }
        })
        .ok();

    send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({ "ok": true, "status": snap }),
    )
}

pub(super) fn handle_admin_daemon_restart(
    stream: &mut WebStream,
    peer: SocketAddr,
    state: &Arc<WebState>,
    body: &[u8],
) -> Result<()> {
    #[derive(Deserialize, Default)]
    struct DaemonRestartReq {
        #[serde(default)]
        migrate: bool,
    }
    let req: DaemonRestartReq = if body.is_empty() {
        DaemonRestartReq::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return send_json(
                    stream,
                    "400 Bad Request",
                    &[],
                    &serde_json::json!({ "error": "invalid json" }),
                );
            }
        }
    };

    if state.registry.config().mock {
        let mut g = state.system_op.lock().unwrap();
        g.op_state = "restarting".to_string();
        g.message = "模拟模式：已受理守护进程重启请求".to_string();
        g.last_error = None;
        g.updated_at = unix_now_secs();
        let snap = g.clone();
        drop(g);
        return send_json(
            stream,
            "200 OK",
            &[],
            &serde_json::json!({
                "ok": true,
                "mock": true,
                "restarting": true,
                "message": snap.message,
                "status": snap,
            }),
        );
    }

    if !crate::daemon::is_daemon_installed(None) {
        return send_json(
            stream,
            "400 Bad Request",
            &[],
            &serde_json::json!({
                "error": "未检测到已注册的后台守护进程，请先在终端运行 `idis daemon install` 注册"
            }),
        );
    }

    let snap = {
        let mut g = state.system_op.lock().unwrap();
        if matches!(g.op_state.as_str(), "updating" | "restarting") {
            return send_json(
                stream,
                "409 Conflict",
                &[],
                &serde_json::json!({ "error": "当前已有升级或重启任务正在进行，请稍候" }),
            );
        }
        g.op_state = "restarting".to_string();
        g.daemon_installed = true;
        g.last_error = None;
        g.message = if req.migrate {
            "正在迁移并重启后台守护进程，管理页面将在数秒后自动重连...".to_string()
        } else {
            "正在重启后台守护进程，管理页面将在数秒后自动重连...".to_string()
        };
        g.updated_at = unix_now_secs();
        g.clone()
    };

    let exe = match std::env::current_exe() {
        Ok(p) => p.canonicalize().unwrap_or(p),
        Err(e) => {
            let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
            if let Ok(mut g) = state.system_op.lock() {
                g.op_state = "error".to_string();
                g.last_error = Some(clean_err.clone());
                g.message = format!("无法获取当前程序路径：{clean_err}");
                g.updated_at = unix_now_secs();
            }
            return send_json(
                stream,
                "500 Internal Server Error",
                &[],
                &serde_json::json!({ "error": clean_err }),
            );
        }
    };

    info!(
        "[web {peer}] Admin triggered daemon restart (migrate={})",
        req.migrate
    );
    let resp = send_json(
        stream,
        "200 OK",
        &[],
        &serde_json::json!({
            "ok": true,
            "restarting": true,
            "message": snap.message,
            "status": snap,
        }),
    );

    let st_bg = state.clone();
    let sub = if req.migrate { "migrate" } else { "reload" };
    std::thread::Builder::new()
        .name("idis-web-daemon-restart".to_string())
        .spawn(move || {
            // Delay briefly so the HTTP 200 response finishes flushing to the browser before
            // the OS service manager sends SIGTERM to this daemon process.
            std::thread::sleep(std::time::Duration::from_millis(450));
            if let Err(e) = crate::daemon::spawn_detached_daemon_subcommand(&exe, sub) {
                let clean_err = crate::debug_trace::sanitize_log_message(&format!("{e:#}"));
                warn!("Detached daemon {sub} spawn failed: {clean_err}");
                if let Ok(mut g) = st_bg.system_op.lock() {
                    g.op_state = "error".to_string();
                    g.last_error = Some(clean_err.clone());
                    g.message = format!("重启守护进程失败：{clean_err}");
                    g.updated_at = unix_now_secs();
                }
            }
        })
        .ok();

    resp
}

