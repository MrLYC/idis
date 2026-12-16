//! Terminal management CLI (`idis status`, `idis ipad`, `idis web`, `idis qr`) that talks to a
//! running `idis` Web Admin server over HTTP/HTTPS (auto-discovering local daemon bind/token when
//! `--url` / `--token` are omitted) and renders scannable Unicode QR codes right in the terminal.

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Clap argument definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Args, Default)]
pub struct ControlConnArgs {
    /// Target idis Admin URL (e.g. http://127.0.0.1:8787 or https://host.ts.net:8787).
    /// Auto-discovered from the installed local daemon service when omitted.
    #[arg(long, env = "IDIS_URL", global = true)]
    pub url: Option<String>,

    /// Admin passcode / token for authentication.
    /// Auto-discovered from the installed local daemon service when omitted.
    #[arg(long, env = "IDIS_ADMIN_TOKEN", global = true)]
    pub token: Option<String>,

    /// Skip TLS certificate verification when connecting to self-signed / IP HTTPS endpoints.
    #[arg(short = 'k', long, global = true)]
    pub insecure: bool,

    /// Optional custom CA certificate PEM path for strict HTTPS verification.
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,

    /// Print raw JSON output (for scripts and automation).
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    #[command(flatten)]
    pub conn: ControlConnArgs,
}

#[derive(Debug, Clone, Args)]
pub struct IpadArgs {
    #[command(subcommand)]
    pub action: Option<IpadAction>,

    #[command(flatten)]
    pub conn: ControlConnArgs,
}

#[derive(Debug, Clone, Subcommand)]
pub enum IpadAction {
    /// Show iPad Wi-Fi listener state, endpoints, mode, and connected iPad sessions
    Status,
    /// Open iPad Wi-Fi sharing listener (telemetry + data + Bonjour)
    On {
        /// Also print the terminal QR code immediately after opening
        #[arg(long)]
        qr: bool,
    },
    /// Close iPad Wi-Fi sharing listener and disconnect active Wi-Fi iPad sessions
    Off,
    /// Print scannable iPad Wi-Fi connection QR code in the terminal
    Qr {
        /// Automatically open the iPad Wi-Fi listener if it is currently closed
        #[arg(long)]
        auto_open: bool,
    },
    /// Switch iPad default display mode (extend or main)
    Mode {
        #[arg(value_enum)]
        mode: IpadModeArg,
    },
    /// Enable or disable remote touch / keyboard input
    Input {
        #[arg(value_enum)]
        state: ToggleArg,
    },
    /// Disconnect a specific iPad session key, or all sessions when omitted / "all"
    Kick {
        /// Session key (omit or pass "all" / "*" to disconnect all sessions)
        key: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum IpadModeArg {
    Extend,
    Main,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ToggleArg {
    On,
    Off,
}

#[derive(Debug, Clone, Args)]
pub struct WebArgs {
    #[command(subcommand)]
    pub action: Option<WebAction>,

    #[command(flatten)]
    pub conn: ControlConnArgs,
}

#[derive(Debug, Clone, Subcommand)]
pub enum WebAction {
    /// Show Web sharing port, passcode, share URLs, and connected viewers
    Status,
    /// Open Web sharing viewer port (auto-generates a passcode if none is set)
    On {
        /// Override maximum concurrent Web viewers (1..=128)
        #[arg(long)]
        max_viewers: Option<usize>,
        /// Set a specific viewer passcode (>= 4 chars)
        #[arg(long = "view-token")]
        view_token: Option<String>,
        /// Rotate to a freshly generated random viewer passcode
        #[arg(long)]
        rotate: bool,
        /// Also print the scannable terminal QR code immediately after opening
        #[arg(long)]
        qr: bool,
        /// Omit the #token= passcode fragment from the printed QR code
        #[arg(long)]
        no_token: bool,
        /// Exit Low-Power Mode automatically if it is currently pausing Web sharing
        #[arg(long)]
        exit_low_power: bool,
    },
    /// Close Web sharing viewer port and disconnect active viewers (keeps passcode & YAML baseline)
    Off,
    /// Print scannable Web sharing QR code in the terminal
    Qr {
        /// Omit the #token= passcode fragment from the QR code (require manual passcode entry)
        #[arg(long)]
        no_token: bool,
        /// Automatically open Web sharing if it is currently closed
        #[arg(long)]
        auto_open: bool,
        /// Exit Low-Power Mode automatically when used with --auto-open
        #[arg(long)]
        exit_low_power: bool,
    },
    /// View, set, rotate, or disable the Web viewer passcode
    Token {
        /// New passcode (>= 4 chars). Omit to inspect current passcode.
        value: Option<String>,
        /// Generate a new random 8-char passcode
        #[arg(long)]
        rotate: bool,
        /// Disable the viewer passcode (also closes the external viewer port)
        #[arg(long)]
        disable: bool,
    },
    /// Switch Web screen mode (follow, independent, or main)
    Mode {
        #[arg(value_enum)]
        mode: WebModeArg,
    },
    /// Disconnect a specific Web viewer by ID, or all viewers when omitted / "all"
    Kick {
        /// Viewer ID (omit or pass "all" to kick all viewers)
        id: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum WebModeArg {
    Follow,
    Independent,
    Main,
}

#[derive(Debug, Clone, Args)]
pub struct QrArgs {
    /// Target QR type: web (default), ipad, admin, or all
    #[arg(value_enum, default_value_t = QrTarget::Web)]
    pub target: QrTarget,

    /// Omit the #token= passcode fragment from Web sharing QR codes
    #[arg(long)]
    pub no_token: bool,

    /// Automatically open closed Web / iPad Wi-Fi sharing ports before printing QR
    #[arg(long)]
    pub auto_open: bool,

    /// Exit Low-Power Mode automatically when --auto-open is blocked by Low-Power Mode
    #[arg(long)]
    pub exit_low_power: bool,

    #[command(flatten)]
    pub conn: ControlConnArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum QrTarget {
    Web,
    Ipad,
    Admin,
    All,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

pub fn run_status(args: StatusArgs) -> Result<()> {
    let mut client = AdminClient::connect(&args.conn)?;
    let state = client.get_state()?;
    if args.conn.json {
        println!("{}", serde_json::to_string_pretty(&state)?);
        return Ok(());
    }
    print_full_status(&client.base_url(), &state);
    Ok(())
}

fn run_ipad_on(client: &mut AdminClient, as_json: bool, qr: bool) -> Result<()> {
    let resp = client.post_json("/api/admin/settings", &json!({ "wifi_enabled": true }))?;
    let state = client.get_state()?;
    if !state["connection"]["wifi_enabled"].as_bool().unwrap_or(false) {
        if !as_json {
            print_ipad_status(&state);
        }
        anyhow::bail!("iPad Wi-Fi 投屏端口未能成功开启，请检查服务日志或动态端口范围配置");
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "settings_response": resp,
                "ipad": extract_ipad_json(&state),
            }))?
        );
    } else {
        println!("已开启 iPad Wi-Fi 投屏端口");
        print_ipad_status(&state);
        if qr {
            println!();
            print_ipad_qr(&state)?;
        }
    }
    Ok(())
}

pub fn run_ipad(args: IpadArgs) -> Result<()> {
    let mut client = AdminClient::connect(&args.conn)?;
    let action = args.action.unwrap_or(IpadAction::Status);
    match action {
        IpadAction::Status => {
            let state = client.get_state()?;
            if args.conn.json {
                println!("{}", serde_json::to_string_pretty(&extract_ipad_json(&state))?);
            } else {
                print_ipad_status(&state);
            }
        }
        IpadAction::On { qr } => run_ipad_on(&mut client, args.conn.json, qr)?,
        IpadAction::Off => {
            let resp = client.post_json("/api/admin/settings", &json!({ "wifi_enabled": false }))?;
            if args.conn.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("已关闭 iPad Wi-Fi 投屏端口（并断开在线 Wi-Fi 会话）");
            }
        }
        IpadAction::Qr { auto_open } => {
            let mut state = client.get_state()?;
            let wifi_on = state["connection"]["wifi_enabled"].as_bool().unwrap_or(false);
            if !wifi_on && auto_open {
                let _ = client.post_json("/api/admin/settings", &json!({ "wifi_enabled": true }))?;
                state = client.get_state()?;
            }
            if args.conn.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "wifi_enabled": state["connection"]["wifi_enabled"],
                        "wifi_endpoints": state["connection"]["wifi_endpoints"],
                    }))?
                );
            } else {
                print_ipad_qr(&state)?;
            }
        }
        IpadAction::Mode { mode } => {
            let mode_str = match mode {
                IpadModeArg::Extend => "extend",
                IpadModeArg::Main => "main",
            };
            let resp = client.post_json(
                "/api/admin/settings",
                &json!({ "ipad_screen_mode": mode_str }),
            )?;
            if args.conn.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let label = if mode_str == "extend" {
                    "扩展副屏 (extend)"
                } else {
                    "镜像主屏 (main)"
                };
                println!("已切换 iPad 默认屏幕模式：{label}");
            }
        }
        IpadAction::Input { state: toggle } => {
            let allow = matches!(toggle, ToggleArg::On);
            let resp = client.post_json("/api/admin/settings", &json!({ "allow_input": allow }))?;
            if args.conn.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "已{}远程触控与键鼠输入",
                    if allow { "开启" } else { "关闭" }
                );
            }
        }
        IpadAction::Kick { key } => {
            let target_key = match key.as_deref().map(str::trim) {
                None | Some("") | Some("all") | Some("*") => "*".to_string(),
                Some(k) => k.to_string(),
            };
            let resp = client.post_json(
                "/api/admin/sessions/disconnect",
                &json!({ "key": target_key }),
            )?;
            if args.conn.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if target_key == "*" {
                println!("已断开全部在线 iPad 会话");
            } else {
                println!("已断开 iPad 会话：{target_key}");
            }
        }
    }
    Ok(())
}

pub fn run_web(args: WebArgs) -> Result<()> {
    let mut client = AdminClient::connect(&args.conn)?;
    let action = args.action.unwrap_or(WebAction::Status);
    let as_json = args.conn.json;
    match action {
        WebAction::Status => {
            let state = client.get_state()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&extract_web_json(&state))?);
            } else {
                print_web_status(&state);
            }
        }
        WebAction::On {
            max_viewers,
            view_token,
            rotate,
            qr,
            no_token,
            exit_low_power,
        } => run_web_on(
            &mut client,
            as_json,
            max_viewers,
            view_token,
            rotate,
            qr,
            no_token,
            exit_low_power,
        )?,
        WebAction::Off => {
            let resp = client.post_json(
                "/api/admin/settings",
                &json!({ "pause_web_viewers": true }),
            )?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("已关闭网页分享端口（已断开在线观众，观看口令与人数配置已保留）");
            }
        }
        WebAction::Qr {
            no_token,
            auto_open,
            exit_low_power,
        } => run_web_qr(&mut client, as_json, no_token, auto_open, exit_low_power)?,
        WebAction::Token {
            value,
            rotate,
            disable,
        } => run_web_token(&mut client, as_json, value, rotate, disable)?,
        WebAction::Mode { mode } => run_web_mode(&mut client, as_json, mode)?,
        WebAction::Kick { id } => run_web_kick(&mut client, as_json, id)?,
    }
    Ok(())
}

fn is_low_power_web_paused(state: &Value) -> bool {
    let lp = state["settings"]["low_power"].as_bool().unwrap_or(false);
    let pause_web = state["settings"]["low_power_policy"]["pause_web_sharing"]
        .as_bool()
        .unwrap_or(true);
    lp && pause_web
}

fn bail_low_power_web_paused(qr_hint: bool) -> Result<()> {
    let cmd = if qr_hint {
        "idis web on --exit-low-power --qr"
    } else {
        "idis web on --exit-low-power"
    };
    anyhow::bail!(
        "当前处于省电模式（已暂停对外网页分享），无法开启网页分享端口。可运行 `{cmd}` 退出省电模式并开启，或在管理页关闭省电模式 / 取消「暂停网页分享」策略"
    )
}

fn ensure_web_listener_open(state: &Value, as_json: bool, qr_hint: bool) -> Result<()> {
    if state["connection"]["web_viewer_listening"]
        .as_bool()
        .unwrap_or(false)
    {
        return Ok(());
    }
    if !as_json {
        print_web_status(state);
    }
    if is_low_power_web_paused(state) {
        return bail_low_power_web_paused(qr_hint);
    }
    if state["settings"]["view_token"].as_str().is_none() {
        anyhow::bail!("网页分享端口未能开启：当前未设置观看口令（可追加 `--rotate` 自动生成）");
    }
    anyhow::bail!("网页分享端口未能成功监听，请检查服务日志或动态端口范围配置")
}

#[allow(clippy::too_many_arguments)]
fn run_web_on(
    client: &mut AdminClient,
    as_json: bool,
    max_viewers: Option<usize>,
    view_token: Option<String>,
    rotate: bool,
    qr: bool,
    no_token: bool,
    exit_low_power: bool,
) -> Result<()> {
    let cur_state = client.get_state()?;
    if !exit_low_power && is_low_power_web_paused(&cur_state) {
        if !as_json {
            print_web_status(&cur_state);
        }
        return bail_low_power_web_paused(qr);
    }
    let mut body = serde_json::Map::new();
    if exit_low_power && cur_state["settings"]["low_power"].as_bool().unwrap_or(false) {
        body.insert("low_power".to_string(), json!(false));
    }
    if let Some(n) = max_viewers {
        body.insert("max_web_viewers".to_string(), json!(n.clamp(1, 128)));
    } else {
        body.insert("auto_open_web_viewers".to_string(), json!(true));
    }
    if let Some(tok) = view_token {
        let t = tok.trim();
        if t.len() < 4 {
            anyhow::bail!("观看口令长度至少 4 位");
        }
        body.insert("view_token".to_string(), json!(t));
    } else if rotate || cur_state["settings"]["view_token"].as_str().is_none() {
        body.insert("rotate_view_token".to_string(), json!(true));
    }
    let resp = client.post_json("/api/admin/settings", &Value::Object(body))?;
    let state = client.get_state()?;
    ensure_web_listener_open(&state, as_json, qr)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "settings_response": resp,
                "web": extract_web_json(&state),
            }))?
        );
    } else {
        println!("已开启网页分享端口");
        print_web_status(&state);
        if qr {
            println!();
            print_web_qr(&state, !no_token)?;
        }
    }
    Ok(())
}

fn auto_open_web_for_qr(
    client: &mut AdminClient,
    state: &Value,
    exit_low_power: bool,
) -> Result<Value> {
    if !exit_low_power && is_low_power_web_paused(state) {
        bail_low_power_web_paused(true)?;
    }
    let mut body = serde_json::Map::new();
    if exit_low_power && state["settings"]["low_power"].as_bool().unwrap_or(false) {
        body.insert("low_power".to_string(), json!(false));
    }
    body.insert("auto_open_web_viewers".to_string(), json!(true));
    if state["settings"]["view_token"].as_str().is_none() {
        body.insert("rotate_view_token".to_string(), json!(true));
    }
    let _ = client.post_json("/api/admin/settings", &Value::Object(body))?;
    client.get_state()
}

fn run_web_qr(
    client: &mut AdminClient,
    as_json: bool,
    no_token: bool,
    auto_open: bool,
    exit_low_power: bool,
) -> Result<()> {
    let mut state = client.get_state()?;
    let listening = state["connection"]["web_viewer_listening"]
        .as_bool()
        .unwrap_or(false);
    if !listening && auto_open {
        state = auto_open_web_for_qr(client, &state, exit_low_power)?;
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "web_viewer_listening": state["connection"]["web_viewer_listening"],
                "view_token": state["settings"]["view_token"],
                "web_viewer_urls": state["connection"]["web_viewer_urls"],
                "web_viewer_token_urls": state["connection"]["web_viewer_token_urls"],
            }))?
        );
    } else {
        print_web_qr(&state, !no_token)?;
    }
    Ok(())
}

fn run_web_token(
    client: &mut AdminClient,
    as_json: bool,
    value: Option<String>,
    rotate: bool,
    disable: bool,
) -> Result<()> {
    if disable {
        let resp = client.post_json(
            "/api/admin/settings",
            &json!({ "disable_view_token": true }),
        )?;
        if as_json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        } else {
            println!("已清空并禁用网页观看口令（网页分享端口已关闭）");
        }
    } else if rotate {
        let resp = client.post_json(
            "/api/admin/settings",
            &json!({ "rotate_view_token": true }),
        )?;
        if as_json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        } else {
            let tok = resp["view_token"].as_str().unwrap_or("<unknown>");
            println!("已重置网页观看口令：{tok}");
        }
    } else if let Some(val) = value {
        let t = val.trim();
        if t.len() < 4 {
            anyhow::bail!("观看口令长度至少 4 位");
        }
        let resp = client.post_json("/api/admin/settings", &json!({ "view_token": t }))?;
        if as_json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        } else {
            println!("已更新网页观看口令：{t}");
        }
    } else {
        let state = client.get_state()?;
        let tok = state["settings"]["view_token"].as_str();
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "view_token_enabled": tok.is_some(),
                    "view_token": tok,
                }))?
            );
        } else if let Some(t) = tok {
            println!("当前网页观看口令：{t}");
        } else {
            println!("当前未设置网页观看口令（可运行 `idis web token --rotate` 生成）");
        }
    }
    Ok(())
}

fn run_web_mode(client: &mut AdminClient, as_json: bool, mode: WebModeArg) -> Result<()> {
    let mode_str = match mode {
        WebModeArg::Follow => "follow_ipad",
        WebModeArg::Independent => "independent",
        WebModeArg::Main => "main",
    };
    let resp = client.post_json(
        "/api/admin/settings",
        &json!({ "web_screen_mode": mode_str }),
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        let label = match mode {
            WebModeArg::Follow => "跟随 iPad 画面 (follow_ipad)",
            WebModeArg::Independent => "独立扩展屏 (independent)",
            WebModeArg::Main => "镜像主屏 (main)",
        };
        println!("已切换网页副屏模式：{label}");
    }
    Ok(())
}

fn run_web_kick(client: &mut AdminClient, as_json: bool, id: Option<String>) -> Result<()> {
    let body = match id.as_deref().map(str::trim) {
        None | Some("") | Some("all") | Some("*") => json!({}),
        Some(raw) => {
            let parsed: u64 = raw
                .parse()
                .with_context(|| format!("无效的网页观众 ID: {raw:?}（请输入数字 ID 或 all）"))?;
            json!({ "id": parsed })
        }
    };
    let resp = client.post_json("/api/admin/viewers/disconnect", &body)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if body.get("id").is_some() {
        println!("已断开网页观众 #{}", body["id"]);
    } else {
        println!("已断开全部在线网页观众");
    }
    Ok(())
}

pub fn run_qr(args: QrArgs) -> Result<()> {
    let mut client = AdminClient::connect(&args.conn)?;
    let mut state = client.get_state()?;

    if args.auto_open {
        let mut need_refresh = false;
        if matches!(args.target, QrTarget::Web | QrTarget::All)
            && !state["connection"]["web_viewer_listening"]
                .as_bool()
                .unwrap_or(false)
        {
            if args.exit_low_power || !is_low_power_web_paused(&state) {
                state = auto_open_web_for_qr(&mut client, &state, args.exit_low_power)?;
            } else if args.target == QrTarget::Web {
                bail_low_power_web_paused(true)?;
            }
        }
        if matches!(args.target, QrTarget::Ipad | QrTarget::All)
            && !state["connection"]["wifi_enabled"]
                .as_bool()
                .unwrap_or(false)
        {
            let _ = client.post_json("/api/admin/settings", &json!({ "wifi_enabled": true }))?;
            need_refresh = true;
        }
        if need_refresh {
            state = client.get_state()?;
        }
    }

    if args.conn.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "target": format!("{:?}", args.target).to_lowercase(),
                "web_viewer_listening": state["connection"]["web_viewer_listening"],
                "web_viewer_urls": state["connection"]["web_viewer_urls"],
                "web_viewer_token_urls": state["connection"]["web_viewer_token_urls"],
                "view_token": state["settings"]["view_token"],
                "wifi_enabled": state["connection"]["wifi_enabled"],
                "wifi_endpoints": state["connection"]["wifi_endpoints"],
                "web_admin_urls": state["connection"]["web_admin_urls"],
            }))?
        );
        return Ok(());
    }

    match args.target {
        QrTarget::Web => print_web_qr(&state, !args.no_token),
        QrTarget::Ipad => print_ipad_qr(&state),
        QrTarget::Admin => print_admin_qr(&client.base_url(), &state),
        QrTarget::All => {
            let mut printed = 0usize;
            if state["connection"]["web_viewer_listening"]
                .as_bool()
                .unwrap_or(false)
            {
                print_web_qr(&state, !args.no_token)?;
                printed += 1;
            } else if is_low_power_web_paused(&state) {
                println!("网页分享端口因「省电模式」已暂停（可用 `idis web on --exit-low-power --qr` 退出省电模式并生成二维码）");
            } else {
                println!("网页分享端口未开启（可用 `idis qr web --auto-open` 自动开启并打印二维码）");
            }
            if state["connection"]["wifi_enabled"]
                .as_bool()
                .unwrap_or(false)
            {
                if printed > 0 {
                    println!();
                }
                print_ipad_qr(&state)?;
                printed += 1;
            } else {
                println!("iPad Wi-Fi 端口未开启（可用 `idis qr ipad --auto-open` 自动开启并打印二维码）");
            }
            if printed == 0 {
                println!();
                print_admin_qr(&client.base_url(), &state)?;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Formatting & Terminal QR rendering
// ---------------------------------------------------------------------------

fn extract_ipad_json(state: &Value) -> Value {
    json!({
        "wifi_enabled": state["connection"]["wifi_enabled"],
        "wifi_endpoints": state["connection"]["wifi_endpoints"],
        "ipad_screen_mode": state["settings"]["ipad_screen_mode"],
        "allow_input": state["settings"]["allow_input"],
        "sessions": state["sessions"],
    })
}

fn extract_web_json(state: &Value) -> Value {
    json!({
        "web_viewer_listening": state["connection"]["web_viewer_listening"],
        "web_viewer_port": state["connection"]["web_viewer_port"],
        "web_viewer_urls": state["connection"]["web_viewer_urls"],
        "web_viewer_token_urls": state["connection"]["web_viewer_token_urls"],
        "max_web_viewers": state["settings"]["max_web_viewers"],
        "view_token": state["settings"]["view_token"],
        "web_screen_mode": state["settings"]["web_screen_mode"],
        "web_viewers": state["web_viewers"],
    })
}

fn print_full_status(admin_url: &str, state: &Value) {
    let host_name = state["host"]["host_name"].as_str().unwrap_or("idis");
    let os = state["host"]["os"].as_str().unwrap_or("-");
    let version = state["host"]["version"].as_str().unwrap_or("-");
    let tls_enabled = state["connection"]["tls_enabled"].as_bool().unwrap_or(false);
    let tls_mode = state["connection"]["tls_mode"].as_str().unwrap_or("none");

    println!("=== idis 主机状态 ===");
    println!("  主机:   {host_name} ({os}, v{version})");
    println!(
        "  控制端: {admin_url}{}",
        if tls_enabled {
            format!(" [HTTPS/{tls_mode}]")
        } else {
            String::new()
        }
    );
    if let Some(ps) = state.get("power_status").filter(|v| v.is_object()) {
        if ps["supported"].as_bool().unwrap_or(false) {
            let src = match ps["source"].as_str().unwrap_or("unknown") {
                "ac_power" => {
                    if ps["is_charging"].as_bool().unwrap_or(false) {
                        "外接电源（充电中）"
                    } else {
                        "外接电源"
                    }
                }
                "battery" => "电池供电",
                _ => "未知",
            };
            let pct = ps["battery_percent"]
                .as_u64()
                .map(|p| format!(" {p}%"))
                .unwrap_or_default();
            let pp = &state["settings"]["power_policy"];
            let pp_desc = if pp["enabled"].as_bool().unwrap_or(false) {
                format!(
                    "已开启 (iPad={}, 网页={}, 省电={})",
                    if pp["toggle_ipad_wifi"].as_bool().unwrap_or(false) {
                        "联动"
                    } else {
                        "关"
                    },
                    if pp["toggle_web_sharing"].as_bool().unwrap_or(false) {
                        "联动"
                    } else {
                        "关"
                    },
                    if pp["auto_low_power"].as_bool().unwrap_or(false) {
                        "联动"
                    } else {
                        "关"
                    }
                )
            } else {
                "未开启".to_string()
            };
            println!("  电源:   {src}{pct} | 电源联动: {pp_desc}");
        }
    }
    if state["settings"]["low_power"].as_bool().unwrap_or(false) {
        let pause_web = state["settings"]["low_power_policy"]["pause_web_sharing"]
            .as_bool()
            .unwrap_or(true);
        println!(
            "  省电模式: 已开启{}",
            if pause_web { "（已暂停对外网页分享）" } else { "" }
        );
    }
    println!();
    print_ipad_status(state);
    println!();
    print_web_status(state);

    if let Some(pending) = state["pending_approvals"].as_array() {
        if !pending.is_empty() {
            println!();
            println!("=== 待审批连接 ({}) ===", pending.len());
            for p in pending {
                let id = p["id"].as_u64().unwrap_or(0);
                let kind = p["kind"].as_str().unwrap_or("unknown");
                let name = p["name"].as_str().unwrap_or("-");
                let addr = p["addr"].as_str().unwrap_or("-");
                println!("  - #{id} [{kind}] {name} ({addr})");
            }
        }
    }
}

fn print_ipad_status(state: &Value) {
    let wifi_on = state["connection"]["wifi_enabled"].as_bool().unwrap_or(false);
    let mode = state["settings"]["ipad_screen_mode"]
        .as_str()
        .unwrap_or("extend");
    let allow_input = state["settings"]["allow_input"].as_bool().unwrap_or(false);
    let endpoints = json_str_list(&state["connection"]["wifi_endpoints"]);
    let sessions = state["sessions"].as_array();
    let sess_count = sessions.map(|s| s.len()).unwrap_or(0);

    println!("=== iPad 投屏 ===");
    println!(
        "  Wi-Fi 端口: {} | 模式: {} | 远程输入: {}",
        if wifi_on { "已开启" } else { "已关闭" },
        mode,
        if allow_input { "允许" } else { "仅观看" }
    );
    if !endpoints.is_empty() {
        println!("  Wi-Fi 地址: {}", endpoints.join(", "));
    }
    println!("  在线 iPad:  {sess_count}");
    if let Some(list) = sessions {
        for s in list {
            let key = s["key"].as_str().unwrap_or("-");
            let name = s["name"].as_str().unwrap_or("iPad");
            let tr = s["transport"].as_str().unwrap_or("-");
            let w = s["width"].as_u64().unwrap_or(0);
            let h = s["height"].as_u64().unwrap_or(0);
            let fps = s["fps"].as_f64().unwrap_or(0.0);
            println!("    - [{key}] {name} ({tr}, {w}x{h} @ {fps:.1}fps)");
        }
    }
}

fn print_web_status(state: &Value) {
    let listening = state["connection"]["web_viewer_listening"]
        .as_bool()
        .unwrap_or(false);
    let max_v = state["settings"]["max_web_viewers"].as_u64().unwrap_or(0);
    let mode = state["settings"]["web_screen_mode"]
        .as_str()
        .unwrap_or("follow_ipad");
    let tok = state["settings"]["view_token"].as_str();
    let urls = json_str_list(&state["connection"]["web_viewer_urls"]);
    let viewers = state["web_viewers"].as_array();
    let viewer_count = viewers.map(|v| v.len()).unwrap_or(0);

    let port_status = if listening {
        "已开启"
    } else if is_low_power_web_paused(state) {
        "已关闭（省电模式已暂停）"
    } else {
        "已关闭"
    };
    println!("=== 网页分享 ===");
    println!(
        "  分享端口:   {} | 上限: {} 人 | 模式: {}",
        port_status,
        max_v,
        mode
    );
    println!(
        "  观看口令:   {}",
        tok.unwrap_or("未设置（需开启或执行 idis web token --rotate）")
    );
    if !urls.is_empty() {
        println!("  分享地址:   {}", urls[0]);
        for extra in urls.iter().skip(1) {
            println!("              {extra}");
        }
    }
    println!("  在线观众:   {viewer_count}");
    if let Some(list) = viewers {
        for v in list {
            let id = v["id"].as_u64().unwrap_or(0);
            let name = v["name"].as_str().unwrap_or("浏览器");
            let screen = v["screen_label"].as_str().unwrap_or("默认");
            let ctrl = if v["controlling"].as_bool().unwrap_or(false) {
                " [主控]"
            } else {
                ""
            };
            println!("    - #{id} {name} -> {screen}{ctrl}");
        }
    }
}

fn print_web_qr(state: &Value, include_token: bool) -> Result<()> {
    let listening = state["connection"]["web_viewer_listening"]
        .as_bool()
        .unwrap_or(false);
    let token_urls = json_str_list(&state["connection"]["web_viewer_token_urls"]);
    let plain_urls = json_str_list(&state["connection"]["web_viewer_urls"]);
    let tok = state["settings"]["view_token"].as_str();

    if !listening {
        if is_low_power_web_paused(state) {
            return bail_low_power_web_paused(true);
        }
        anyhow::bail!(
            "网页分享端口当前未开启。可运行 `idis web on --qr` 或 `idis qr web --auto-open` 自动开启并生成二维码"
        );
    }
    if plain_urls.is_empty() && token_urls.is_empty() {
        anyhow::bail!("网页分享端口已监听，但未检测到可用局域网地址");
    }

    let primary = if include_token && !token_urls.is_empty() {
        &token_urls[0]
    } else if !plain_urls.is_empty() {
        &plain_urls[0]
    } else {
        &token_urls[0]
    };

    println!(
        "=== 网页分享扫码连接{} ===",
        if include_token && !token_urls.is_empty() {
            "（扫码直连，免输口令）"
        } else {
            "（不含口令，需手动输入口令）"
        }
    );
    println!("URL:  {primary}");
    if let Some(t) = tok {
        println!("口令: {t}");
    }
    print_terminal_qr(primary)?;
    if plain_urls.len() > 1 {
        println!("其他可用地址:");
        for u in plain_urls.iter().skip(1) {
            println!("  - {u}");
        }
    }
    Ok(())
}

fn print_ipad_qr(state: &Value) -> Result<()> {
    let wifi_on = state["connection"]["wifi_enabled"].as_bool().unwrap_or(false);
    let endpoints = json_str_list(&state["connection"]["wifi_endpoints"]);
    if !wifi_on || endpoints.is_empty() {
        anyhow::bail!(
            "iPad Wi-Fi 投屏端口当前未开启。可运行 `idis ipad on --qr` 或 `idis qr ipad --auto-open` 自动开启并生成二维码"
        );
    }
    let primary = &endpoints[0];
    println!("=== iPad Wi-Fi 连接二维码 ===");
    println!("地址: {primary}");
    print_terminal_qr(primary)?;
    if endpoints.len() > 1 {
        println!("其他可用地址: {}", endpoints[1..].join(", "));
    }
    Ok(())
}

fn print_admin_qr(admin_url: &str, state: &Value) -> Result<()> {
    let admin_urls = json_str_list(&state["connection"]["web_admin_urls"]);
    let primary = admin_urls
        .first()
        .map(String::as_str)
        .unwrap_or(admin_url);
    println!("=== 管理控制端二维码 ===");
    println!("URL: {primary}");
    print_terminal_qr(primary)?;
    Ok(())
}

fn print_terminal_qr(payload: &str) -> Result<()> {
    let qr = crate::qr::QrCode::encode(payload)
        .with_context(|| format!("生成终端二维码失败（内容长度 {} 字节）", payload.len()))?;
    println!("{}", qr.to_terminal_string());
    Ok(())
}

fn json_str_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Zero-dependency HTTP/1.1 + rustls HTTPS Admin client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    base_path: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            (false, trimmed)
        };
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            anyhow::bail!("无效的控制端地址: {raw:?}");
        }
        let (host, port) = if authority.starts_with('[') {
            let end = authority
                .find(']')
                .ok_or_else(|| anyhow!("无效的 IPv6 地址: {raw:?}"))?;
            let h = authority[1..end].to_string();
            let after = &authority[end + 1..];
            let p = if let Some(ps) = after.strip_prefix(':') {
                ps.parse::<u16>()
                    .with_context(|| format!("无效端口号: {ps:?}"))?
            } else if https {
                443
            } else {
                80
            };
            (h, p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            let p = ps
                .parse::<u16>()
                .with_context(|| format!("无效端口号: {ps:?}"))?;
            (h.to_string(), p)
        } else {
            (authority.to_string(), if https { 443 } else { 80 })
        };
        if host.is_empty() {
            anyhow::bail!("控制端地址缺少主机名: {raw:?}");
        }
        Ok(Self {
            https,
            host,
            port,
            base_path: path_part.trim_end_matches('/').to_string(),
        })
    }

    fn host_header(&self) -> String {
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if (self.https && self.port == 443) || (!self.https && self.port == 80) {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }

    fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.host_header()
        )
    }

    fn socket_addrs(&self) -> Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .with_context(|| format!("无法解析控制端地址 {}:{}", self.host, self.port))?
            .collect();
        if addrs.is_empty() {
            anyhow::bail!("控制端地址未解析到任何 IP: {}:{}", self.host, self.port);
        }
        Ok(addrs)
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Debug)]
struct NoCertVerify;

impl rustls::client::danger::ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn build_tls_client_config(
    insecure: bool,
    ca_cert: Option<&PathBuf>,
) -> Result<Arc<rustls::ClientConfig>> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow!("初始化 TLS 协议版本失败: {e}"))?;

    if insecure {
        return Ok(Arc::new(
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerify))
                .with_no_client_auth(),
        ));
    }

    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded_any = false;
    if let Some(path) = ca_cert {
        let iter = rustls::pki_types::CertificateDer::pem_file_iter(path)
            .with_context(|| format!("读取自定义 CA 证书失败: {}", path.display()))?;
        for cert in iter {
            let der = cert.context("解析自定义 CA PEM 证书失败")?;
            if roots.add(der).is_ok() {
                loaded_any = true;
            }
        }
    } else {
        for candidate in [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
        ] {
            if let Ok(iter) = rustls::pki_types::CertificateDer::pem_file_iter(candidate) {
                for cert in iter.flatten() {
                    if roots.add(cert).is_ok() {
                        loaded_any = true;
                    }
                }
                if loaded_any {
                    break;
                }
            }
        }
    }

    if !loaded_any {
        anyhow::bail!(
            "当前系统未找到 CA 根证书文件；请使用 `--ca-cert <PEM路径>` 或 `--insecure / -k` 连接 HTTPS 控制端"
        );
    }

    Ok(Arc::new(
        builder.with_root_certificates(roots).with_no_client_auth(),
    ))
}

struct AdminClient {
    target: ParsedUrl,
    token: Option<String>,
    cookie: Option<String>,
    insecure: bool,
    ca_cert: Option<PathBuf>,
}

impl AdminClient {
    fn connect(args: &ControlConnArgs) -> Result<Self> {
        let discovered = if args.url.is_none() || args.token.is_none() {
            crate::daemon::discover_local_daemon_admin_endpoint()
        } else {
            None
        };
        let raw_url = args
            .url
            .clone()
            .or_else(|| discovered.as_ref().map(|d| d.url.clone()))
            .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());
        let token = args
            .token
            .clone()
            .or_else(|| discovered.as_ref().and_then(|d| d.admin_token.clone()));

        let target = ParsedUrl::parse(&raw_url)?;
        let mut client = Self {
            target,
            token,
            cookie: None,
            insecure: args.insecure,
            ca_cert: args.ca_cert.clone(),
        };
        client.authenticate_if_needed()?;
        Ok(client)
    }

    fn base_url(&self) -> String {
        self.target.origin()
    }

    fn authenticate_if_needed(&mut self) -> Result<()> {
        let resp = self.request("GET", "/api/auth/status", None)?;
        if resp.status != 200 {
            anyhow::bail!(
                "控制端返回异常状态 HTTP {} ({})",
                resp.status,
                self.base_url()
            );
        }
        let status_json: Value = serde_json::from_slice(&resp.body)
            .context("解析 /api/auth/status 响应失败（请确认目标是 idis 控制端）")?;
        if status_json["admin_logged_in"].as_bool().unwrap_or(false)
            || !status_json["admin_auth_required"]
                .as_bool()
                .unwrap_or(true)
        {
            return Ok(());
        }
        let Some(ref tok) = self.token.clone() else {
            anyhow::bail!(
                "控制端需要管理员口令认证：请传入 `--token <口令>` 或设置环境变量 `IDIS_ADMIN_TOKEN`"
            );
        };
        let ch_resp = self.request("POST", "/api/admin/login/challenge", Some(b"{}"))?;
        if ch_resp.status != 200 {
            anyhow::bail!("获取登录挑战失败：HTTP {}", ch_resp.status);
        }
        let ch: Value = serde_json::from_slice(&ch_resp.body).context("解析登录挑战失败")?;
        let (Some(nonce), Some(salt), Some(iters)) = (
            ch["nonce"].as_str(),
            ch["salt"].as_str(),
            ch["iterations"].as_u64(),
        ) else {
            anyhow::bail!("登录挑战响应格式无效（控制端版本不兼容？）");
        };
        let iters = u32::try_from(iters).unwrap_or(0);
        if !(1..=1_000_000).contains(&iters) {
            anyhow::bail!("登录挑战迭代次数异常");
        }
        let proof = crate::util::compute_login_proof(tok, salt, nonce, iters);
        let login_body = serde_json::to_vec(&json!({ "nonce": nonce, "proof": proof }))?;
        let login_resp = self.request("POST", "/api/admin/login", Some(&login_body))?;
        if login_resp.status != 200 {
            let msg = serde_json::from_slice::<Value>(&login_resp.body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| format!("HTTP {}", login_resp.status));
            anyhow::bail!("管理员登录失败：{msg}");
        }
        let cookie = login_resp
            .set_cookies()
            .into_iter()
            .find_map(|raw| {
                raw.split(';')
                    .next()
                    .map(str::trim)
                    .filter(|kv| kv.starts_with("idis_admin="))
                    .map(str::to_string)
            })
            .ok_or_else(|| anyhow!("登录响应未包含 idis_admin Cookie"))?;
        self.cookie = Some(cookie);
        Ok(())
    }

    fn get_state(&mut self) -> Result<Value> {
        let resp = self.request("GET", "/api/admin/state", None)?;
        Self::decode_json_response("/api/admin/state", &resp)
    }

    fn post_json(&mut self, path: &str, payload: &Value) -> Result<Value> {
        let bytes = serde_json::to_vec(payload)?;
        let resp = self.request("POST", path, Some(&bytes))?;
        Self::decode_json_response(path, &resp)
    }

    fn decode_json_response(path: &str, resp: &HttpResponse) -> Result<Value> {
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(|_| {
            json!({ "error": String::from_utf8_lossy(&resp.body).trim().to_string() })
        });
        if (200..300).contains(&resp.status) {
            Ok(parsed)
        } else {
            let err_msg = parsed["error"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("HTTP {}", resp.status));
            anyhow::bail!("请求 {path} 失败: {err_msg}");
        }
    }

    fn request(&mut self, method: &str, path: &str, body: Option<&[u8]>) -> Result<HttpResponse> {
        let mut current_path = path.to_string();
        for _hop in 0..4 {
            let resp = match self.send_once(method, &current_path, body) {
                Ok(r) => r,
                Err(first_err) if !self.target.https => {
                    // If the target port only speaks TLS (e.g. strict HTTPS without HTTP fallback),
                    // retry seamlessly over HTTPS once.
                    let prev_https = self.target.https;
                    self.target.https = true;
                    match self.send_once(method, &current_path, body) {
                        Ok(r) => r,
                        Err(_) => {
                            self.target.https = prev_https;
                            return Err(first_err);
                        }
                    }
                }
                Err(e) => return Err(e),
            };

            if matches!(resp.status, 301 | 302 | 307 | 308) {
                if let Some(loc) = resp.header("location") {
                    if loc.starts_with("http://") || loc.starts_with("https://") {
                        let next_url = ParsedUrl::parse(loc)?;
                        // Never downgrade HTTPS -> HTTP (prevents plaintext credential/cookie leak).
                        if self.target.https && !next_url.https {
                            anyhow::bail!("拒绝不安全的 HTTPS -> HTTP 重定向: {loc}");
                        }
                        let same_host = next_url.host.eq_ignore_ascii_case(&self.target.host)
                            && next_url.port == self.target.port;
                        // Allow HTTP -> HTTPS upgrade to same host (or local Tailscale DNS on same port)
                        // without replaying credentials to unrelated external hosts.
                        let is_upgrade_same_port =
                            !self.target.https && next_url.https && next_url.port == self.target.port;
                        if !same_host && !is_upgrade_same_port {
                            anyhow::bail!(
                                "拒绝跨主机重定向 ({} -> {})，防止凭据泄漏",
                                self.base_url(),
                                loc
                            );
                        }
                        if !same_host {
                            // Upgrading from raw IP to Tailscale DNS: clear any old host cookie before following.
                            self.cookie = None;
                        }
                        self.target = ParsedUrl {
                            https: next_url.https,
                            host: next_url.host,
                            port: next_url.port,
                            base_path: String::new(),
                        };
                        if !next_url.base_path.is_empty() {
                            current_path = next_url.base_path;
                        }
                        continue;
                    } else if loc.starts_with('/') {
                        current_path = loc.to_string();
                        continue;
                    }
                }
            }
            return Ok(resp);
        }
        anyhow::bail!("重定向次数过多 ({})", self.base_url())
    }

    fn send_once(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<HttpResponse> {
        let addrs = self.target.socket_addrs()?;
        let mut last_err = None;
        let mut tcp_opt = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
                Ok(s) => {
                    tcp_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp_opt.ok_or_else(|| {
            let detail = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connection failed".to_string());
            anyhow!(
                "无法连接到 idis 控制端 {}（{}）。请确认 idis 正在运行（可运行 `idis daemon start` 或通过 `--url` 指定地址）",
                self.base_url(),
                detail
            )
        })?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(8)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

        let full_path = if self.target.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{}", self.target.base_path, path)
        };
        let host_hdr = self.target.host_header();
        let origin = self.target.origin();

        let mut req_buf = Vec::with_capacity(256 + body.map_or(0, |b| b.len()));
        write!(
            &mut req_buf,
            "{method} {full_path} HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: {origin}\r\nAccept: application/json\r\nConnection: close\r\n"
        )?;
        if let Some(ref cookie) = self.cookie {
            write!(&mut req_buf, "Cookie: {cookie}\r\n")?;
        }
        if let Some(b) = body {
            write!(
                &mut req_buf,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            )?;
        }
        req_buf.extend_from_slice(b"\r\n");
        if let Some(b) = body {
            req_buf.extend_from_slice(b);
        }

        const MAX_CLI_HTTP_RESP_BYTES: usize = 8 * 1024 * 1024;
        let raw_resp = if self.target.https {
            let tls_cfg = build_tls_client_config(self.insecure, self.ca_cert.as_ref())?;
            let server_name = rustls::pki_types::ServerName::try_from(self.target.host.clone())
                .map_err(|_| anyhow!("无效的 TLS 服务器名称: {:?}", self.target.host))?;
            let conn = rustls::ClientConnection::new(tls_cfg, server_name)
                .context("创建 TLS 客户端连接失败")?;
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            stream.write_all(&req_buf).context("发送 HTTPS 请求失败")?;
            stream.flush().ok();
            let mut out = Vec::new();
            match std::io::Read::by_ref(&mut stream)
                .take((MAX_CLI_HTTP_RESP_BYTES + 1) as u64)
                .read_to_end(&mut out)
            {
                Ok(_) => {}
                Err(e) if !out.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                Err(e) => return Err(e).context("读取 HTTPS 响应失败"),
            }
            if out.len() > MAX_CLI_HTTP_RESP_BYTES {
                anyhow::bail!("控制端 HTTPS 响应超过 8 MiB 安全上限");
            }
            out
        } else {
            let mut stream = tcp;
            stream.write_all(&req_buf).context("发送 HTTP 请求失败")?;
            stream.flush().ok();
            let mut out = Vec::new();
            std::io::Read::by_ref(&mut stream)
                .take((MAX_CLI_HTTP_RESP_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .context("读取 HTTP 响应失败")?;
            if out.len() > MAX_CLI_HTTP_RESP_BYTES {
                anyhow::bail!("控制端 HTTP 响应超过 8 MiB 安全上限");
            }
            out
        };

        parse_http_response(&raw_resp)
    }
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("控制端返回了非标准 HTTP 响应"))?;
    let head_str = std::str::from_utf8(&raw[..sep]).context("HTTP 响应头不是有效的 UTF-8")?;
    let mut lines = head_str.lines();
    let status_line = lines.next().ok_or_else(|| anyhow!("空的 HTTP 响应"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("无法解析 HTTP 状态行: {status_line:?}"))?;
    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }
    let body_raw = &raw[sep + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[pos..pos + rel])
            .context("chunked 长度不是有效的 UTF-8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(size_str, 16)
            .with_context(|| format!("无效的 chunked 长度: {size_str:?}"))?;
        pos += rel + 2;
        if len == 0 {
            break;
        }
        let Some(end) = pos.checked_add(len) else {
            anyhow::bail!("chunked 长度溢出");
        };
        if end > input.len() {
            anyhow::bail!("chunked 响应体被截断");
        }
        out.extend_from_slice(&input[pos..end]);
        pos = end;
        if input.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_url_handles_http_https_ipv6_and_default_ports() {
        let u1 = ParsedUrl::parse("http://127.0.0.1:8787/").unwrap();
        assert!(!u1.https);
        assert_eq!(u1.host, "127.0.0.1");
        assert_eq!(u1.port, 8787);
        assert_eq!(u1.origin(), "http://127.0.0.1:8787");

        let u2 = ParsedUrl::parse("https://demo.ts.net").unwrap();
        assert!(u2.https);
        assert_eq!(u2.host, "demo.ts.net");
        assert_eq!(u2.port, 443);
        assert_eq!(u2.origin(), "https://demo.ts.net");

        let u3 = ParsedUrl::parse("http://[::1]:9090").unwrap();
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 9090);
        assert_eq!(u3.host_header(), "[::1]:9090");
    }

    #[test]
    fn http_response_parser_decodes_plain_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: idis_admin=abc; HttpOnly\r\n\r\n{\"ok\":true}";
        let r = parse_http_response(plain).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.set_cookies(), vec!["idis_admin=abc; HttpOnly"]);
        assert_eq!(r.body, br#"{"ok":true}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"ok\":\r\n5\r\ntrue}\r\n0\r\n\r\n";
        let rc = parse_http_response(chunked).unwrap();
        assert_eq!(rc.body, br#"{"ok":true}"#);

        // Overflowing chunk length must fail cleanly without panicking or wrapping
        let overflow_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n";
        assert!(parse_http_response(overflow_chunked).is_err());
    }

    #[test]
    fn daemon_endpoint_extraction_handles_bind_token_and_tls() {
        let args: Vec<String> = [
            "--web",
            "--web-bind",
            "0.0.0.0:9797",
            "--web-admin-token",
            "secret99",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let ep = crate::daemon::extract_admin_endpoint_from_args(&args);
        assert_eq!(ep.url, "http://127.0.0.1:9797");
        assert_eq!(ep.admin_token.as_deref(), Some("secret99"));
        assert!(!ep.tls_expected);

        let tls_args: Vec<String> = [
            "--web",
            "--web-bind",
            "demo.example.net:8787",
            "--tls-tailscale",
            "--web-admin-token=tok42",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let ep2 = crate::daemon::extract_admin_endpoint_from_args(&tls_args);
        assert_eq!(ep2.url, "https://demo.example.net:8787");
        assert_eq!(ep2.admin_token.as_deref(), Some("tok42"));
        assert!(ep2.tls_expected);
    }
}
