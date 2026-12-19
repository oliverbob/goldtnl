//! Built-in dashboard server (ngrok-style, loopback by default).
//!
//!   GET  /              dashboard UI (embedded, no external assets)
//!   GET  /api/flow      login flow: "totp" or "password+totp"
//!   POST /api/login     stage 1: username+password (password+totp flow)
//!   POST /api/2fa       stage 2: TOTP code -> session cookie
//!   GET  /api/state     JSON snapshot: tunnels, requests, events, status
//!   POST /api/reconnect ask the engine to drop and re-establish the session
//!   GET  /api/profile   {user, mode, twofa, flow}
//!   POST /api/mode      {mode: "safe"|"power"} persisted locally
//!   POST /api/self_expose {port} live-add a public tunnel (power mode only)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{header, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::config::SecurityConfig;
use crate::state::{ControlCommand, SharedState};

const UI_HTML: &str = include_str!("ui.html");
const FAVICON: &[u8] = include_bytes!("favicon.png");

/// Auth state shared by the dashboard server.
pub struct AuthCtx {
    pub cfg: crate::config::SecurityConfig,
    /// pre-auth tokens (password stage passed, awaiting TOTP) -> expiry ts
    pending: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    /// (secret, expiry) for an in-progress 2FA enrollment
    pending_totp: std::sync::Mutex<Option<(String, u64)>>,
}

impl AuthCtx {
    pub fn new(cfg: crate::config::SecurityConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            pending: std::sync::Mutex::new(std::collections::HashMap::new()),
            pending_totp: std::sync::Mutex::new(None),
        })
    }

    /// Config merged with the first-run auth file (if any).
    pub fn effective(&self) -> crate::config::SecurityConfig {
        let mut c = self.cfg.clone();
        if let Some(f) = crate::config::AuthFile::load() {
            if !f.username.is_empty() {
                c.username = f.username;
            }
            if !f.password_sha256.is_empty() {
                c.password_sha256 = f.password_sha256;
            }
            if !f.totp_secret.is_empty() {
                c.totp_secret = f.totp_secret;
            }
        }
        if let Some(d) = crate::db::load_cred() {
            if !d.username.is_empty() {
                c.username = d.username;
            }
            if !d.password_sha256.is_empty() {
                c.password_sha256 = d.password_sha256;
            }
            if !d.totp_secret.is_empty() {
                c.totp_secret = d.totp_secret;
            }
        }
        c
    }

    pub fn twofa_on(&self) -> bool {
        !self.effective().totp_secret.is_empty()
    }

    fn password_ok(&self, user: &str, pass: &str) -> bool {
        let cfg = self.effective();
        if cfg.username.is_empty() || user != cfg.username {
            return false;
        }
        if !cfg.password_sha256.is_empty() {
            let mut h = Sha256::new();
            h.update(pass.as_bytes());
            let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            return hex_eq(&hex, &cfg.password_sha256);
        }
        !cfg.password.is_empty() && pass == cfg.password
    }

    fn issue_pre(&self) -> String {
        let mut h = Sha256::new();
        h.update(format!(
            "{}-{}-{}",
            std::process::id(),
            now_nanos(),
            (std::process::id() as u128) ^ now_nanos()
        ));
        let token: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone(), now_secs() + 120);
        token
    }

    fn take_pre(&self, token: &str) -> bool {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, e| *e >= now_secs());
        p.contains_key(token)
    }
}
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn hex_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

pub fn whoami() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "user".into())
}

pub fn session_token_pub() -> String {
    session_token()
}

fn session_token() -> String {
    let mut h = Sha256::new();
    h.update(format!("{}-{}-{}", std::process::id(), now_nanos(), whoami()));
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn mode_file() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    std::path::Path::new(&home).join(".config/gntl-tunnel.mode")
}

fn current_mode() -> String {
    std::fs::read_to_string(mode_file())
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|m| m == "safe" || m == "power")
        .unwrap_or_else(|| "safe".into())
}

/// Dashboard server: loopback HTTP API + embedded UI.
pub async fn serve(
    listen: SocketAddr,
    state: Arc<SharedState>,
    ctx: Arc<AuthCtx>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding dashboard on {listen}"))?;
    let session_token = session_token();
    state.log(
        "info",
        &format!(
            "dashboard: http://{listen}{}",
            if ctx.twofa_on() { " (2FA on)" } else { "" }
        ),
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        let ctx = ctx.clone();
        let token = session_token.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let state = state.clone();
                let ctx = ctx.clone();
                let token = token.clone();
                async move { Ok::<_, hyper::Error>(handle(req, state, ctx, token).await) }
            });
            if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                // Client hangups are normal; anything else is worth a log line.
                if !e.to_string().contains("ended without sending") {
                    tracing_like_debug(&format!("dashboard connection error: {e}"));
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    req: Request<Incoming>,
    state: Arc<SharedState>,
    ctx: Arc<AuthCtx>,
    token: String,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    let ungated = matches!(
        (method.clone(), path.as_str()),
        (Method::GET, "/")
            | (Method::GET, "/favicon.ico")
            | (Method::GET, "/api/flow")
            | (Method::POST, "/api/login")
            | (Method::POST, "/api/2fa")
            | (Method::POST, "/api/setup")
    );

    if !ungated && ctx.twofa_on() {
        let ok = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|c| c.split(';').any(|p| p.trim() == format!("gbl_auth={token}")))
            .unwrap_or(false);
        if !ok {
            return respond_json(StatusCode::UNAUTHORIZED, br#"{"auth_required":true}"#);
        }
    }

    match (method, path.as_str()) {
        (Method::GET, "/") => respond(
            StatusCode::OK,
            "text/html; charset=utf-8",
            UI_HTML.as_bytes().to_vec(),
        ),
        (Method::GET, "/favicon.ico") => respond(StatusCode::OK, "image/png", FAVICON.to_vec()),
        (Method::GET, "/api/flow") => {
            let eff = ctx.effective();
            let flow = if eff.username.is_empty() && eff.totp_secret.is_empty() {
                "setup"
            } else if eff.username.is_empty() {
                "totp"
            } else if eff.totp_secret.is_empty() {
                "password"
            } else {
                "password+totp"
            };
            respond_json(StatusCode::OK, &format!(r#"{{"flow":"{flow}"}}"#).into_bytes())
        }
        (Method::POST, "/api/setup") => {
            let eff = ctx.effective();
            if !eff.username.is_empty()
                || !eff.totp_secret.is_empty()
                || crate::config::AuthFile::load().is_some()
            {
                return respond_json(
                    StatusCode::FORBIDDEN,
                    br#"{"ok":false,"error":"setup already done"}"#,
                );
            }
            let body = read_body(req).await;
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let user = v.get("username").and_then(|x| x.as_str()).unwrap_or("");
            let pass = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
            if v.get("confirm").and_then(|x| x.as_str()).unwrap_or("") != pass {
                return respond_json(StatusCode::BAD_REQUEST, br#"{"ok":false,"error":"passwords differ"}"#);
            }
            if pass.len() < 8 {
                return respond_json(StatusCode::BAD_REQUEST, br#"{"ok":false,"error":"password too short (min 8)"}"#);
            }
            let mut h = sha2::Sha256::new();
            h.update(pass.as_bytes());
            let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            crate::db::save_cred(user, &hex, "");
            let file = crate::config::AuthFile {
                username: user.to_string(),
                password_sha256: hex.clone(),
                totp_secret: String::new(),
            };
            if file.save().is_err() {
                return respond_json(StatusCode::INTERNAL_SERVER_ERROR, br#"{"ok":false,"error":"cannot save auth file"}"#);
            }
            let mut resp = respond_json(StatusCode::OK, br#"{"ok":true}"#);
            resp.headers_mut().insert(
                header::SET_COOKIE,
                header::HeaderValue::from_str(&format!(
                    "gbl_auth={token}; Path=/; HttpOnly; SameSite=Strict"
                ))
                .unwrap(),
            );
            resp
        }
        (Method::POST, "/api/login") => {
            let body = read_body(req).await;
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let user = v.get("username").and_then(|x| x.as_str()).unwrap_or("");
            let pass = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
            if !ctx.password_ok(user, pass) {
                return respond_json(StatusCode::UNAUTHORIZED, br#"{"ok":false}"#);
            }
            let pre = ctx.issue_pre();
            let stage = if ctx.effective().totp_secret.is_empty() { "done" } else { "2fa" };
            let mut resp = respond_json(StatusCode::OK, &format!(r#"{{"ok":true,"stage":"{stage}"}}"#).into_bytes());
            resp.headers_mut().insert(
                header::SET_COOKIE,
                header::HeaderValue::from_str(&format!(
                    "gbl_pre={pre}; Path=/; HttpOnly; SameSite=Strict; Max-Age=120"
                ))
                .unwrap(),
            );
            resp
        }
        (Method::POST, "/api/2fa/enroll") => {
            if ctx.twofa_on() {
                return respond_json(
                    StatusCode::CONFLICT,
                    br#"{"ok":false,"error":"2FA already enrolled"}"#,
                );
            }
            use std::io::Read;
            let mut bytes = [0u8; 20];
            match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)) {
                Ok(_) => {}
                Err(_) => return respond_json(StatusCode::INTERNAL_SERVER_ERROR, br#"{"ok":false}"#),
            }
            let secret = crate::totp::base32_encode(&bytes);
            *ctx.pending_totp.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((secret.clone(), now_secs() + 300));
            let uri = format!("otpauth://totp/gntl-tunnel?secret={secret}&issuer=gnltunnel");
            respond_json(StatusCode::OK, &format!(r#"{{"ok":true,"secret":"{secret}","uri":"{uri}"}}"#).into_bytes())
        }
        (Method::POST, "/api/2fa/enroll_confirm") => {
            let pend = ctx.pending_totp.lock().unwrap_or_else(|e| e.into_inner()).take();
            let Some((secret, exp)) = pend else {
                return respond_json(StatusCode::UNAUTHORIZED, br#"{"ok":false,"error":"no enrollment in progress"}"#);
            };
            if exp < now_secs() {
                return respond_json(StatusCode::UNAUTHORIZED, br#"{"ok":false,"error":"enrollment expired"}"#);
            }
            let body = read_body(req).await;
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("");
            if !crate::totp::verify(&secret, &code) {
                return respond_json(StatusCode::UNAUTHORIZED, br#"{"ok":false,"error":"bad code"}"#);
            }
            let existing = crate::db::load_cred();
            let (u, p) = existing.map(|c| (c.username, c.password_sha256)).unwrap_or_default();
            crate::db::save_cred(&u, &p, &secret);
            respond_json(StatusCode::OK, br#"{"ok":true}"#)
        }
        (Method::POST, "/api/2fa") => {
            let need_pre = !ctx.effective().username.is_empty();
            let pre_ok = !need_pre
                || req
                .headers()
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .map(|c| {
                    c.split(';')
                        .filter_map(|p| p.trim().split_once('='))
                        .any(|(k, val)| k == "gbl_pre" && ctx.take_pre(val))
                })
                .unwrap_or(false);
            if !pre_ok {
                return respond_json(
                    StatusCode::UNAUTHORIZED,
                    br#"{"ok":false,"error":"password stage expired"}"#,
                );
            }
            let body = read_body(req).await;
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("");
            let secret = ctx.effective().totp_secret;
            if !secret.is_empty() && !crate::totp::verify(&secret, code) {
                return respond_json(StatusCode::UNAUTHORIZED, br#"{"ok":false}"#);
            }
            let mut resp = respond_json(StatusCode::OK, br#"{"ok":true}"#);
            resp.headers_mut().insert(
                header::SET_COOKIE,
                header::HeaderValue::from_str(&format!(
                    "gbl_auth={token}; Path=/; HttpOnly; SameSite=Strict"
                ))
                .unwrap(),
            );
            resp
        }
        (Method::GET, "/api/history") => {
            let reqs = crate::db::recent_requests(100);
            let evs = crate::db::recent_events(100);
            let body = serde_json::json!({ "requests": reqs, "events": evs });
            respond(StatusCode::OK, "application/json", serde_json::to_vec(&body).unwrap_or_default())
        }
        (Method::GET, "/api/state") => {
            let body = serde_json::to_vec(&state.snapshot()).unwrap_or_else(|_| b"{}".to_vec());
            respond(StatusCode::OK, "application/json", body)
        }
        (Method::POST, "/api/reconnect") => {
            state.send_control(ControlCommand::Reconnect);
            respond_json(StatusCode::ACCEPTED, br#"{"ok":true}"#)
        }
        (Method::GET, "/api/profile") => {
            let e = ctx.effective();
            let flow = if e.username.is_empty() && e.totp_secret.is_empty() {
                "setup"
            } else if e.username.is_empty() {
                "totp"
            } else if e.totp_secret.is_empty() {
                "password"
            } else {
                "password+totp"
            };
            let body = serde_json::json!({
                "user": whoami(),
                "mode": current_mode(),
                "twofa": ctx.twofa_on(),
                "flow": flow,
            });
            respond_json(StatusCode::OK, &serde_json::to_vec(&body).unwrap())
        }
        (Method::POST, "/api/mode") => {
            let body = read_body(req).await;
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or("safe");
            if mode != "safe" && mode != "power" {
                return respond_json(StatusCode::BAD_REQUEST, br#"{"ok":false}"#);
            }
            if let Some(parent) = mode_file().parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(mode_file(), mode);
            state.log("info", &format!("dashboard mode set to {mode}"));
            respond_json(StatusCode::OK, br#"{"ok":true}"#)
        }
        (Method::POST, "/api/self_expose") => {
            // Self-expose is the one action that always requires authentication:
            // with no [security] configured there is no session to prove with,
            // so it is refused outright.
            if !ctx.twofa_on() {
                return respond_json(
                    StatusCode::FORBIDDEN,
                    br#"{"ok":false,"error":"self-expose requires 2FA: set [security] totp_secret (plus username/password) in tunnel.toml"}"#,
                );
            }
            if current_mode() != "power" {
                return respond_json(
                    StatusCode::FORBIDDEN,
                    br#"{"ok":false,"error":"switch to power mode first"}"#,
                );
            }
            let body = read_body(req).await;
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            // Step-up: with 2FA enabled, exposing requires a fresh code.
            if ctx.twofa_on() {
                let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("");
                let secret = ctx.effective().totp_secret;
                if code.is_empty() || !crate::totp::verify(&secret, code) {
                    return respond_json(
                        StatusCode::FORBIDDEN,
                        br#"{"ok":false,"error":"current 2FA code required"}"#,
                    );
                }
            }
            let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(0);
            if port == 0 || port > 65535 {
                return respond_json(StatusCode::BAD_REQUEST, br#"{"ok":false,"error":"bad port"}"#);
            }
            let subdomain = format!("{}-self", whoami());
            crate::db::add_tunnel(&subdomain, &format!("127.0.0.1:{port}"), &format!("{subdomain}-http"));
            state.send_control(ControlCommand::AddTunnel {
                subdomain: subdomain.clone(),
                local: format!("127.0.0.1:{port}"),
            });
            respond_json(
                StatusCode::OK,
                &format!(r#"{{"ok":true,"subdomain":"{subdomain}"}}"#).into_bytes(),
            )
        }
        _ => respond(StatusCode::NOT_FOUND, "text/plain", b"not found".to_vec()),
    }
}

async fn read_body(req: Request<Incoming>) -> Vec<u8> {
    req.into_body()
        .collect()
        .await
        .map(|b| b.to_bytes().to_vec())
        .unwrap_or_default()
}

fn respond(status: StatusCode, ctype: &str, body: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .body(Full::from(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::from(Bytes::from_static(b"internal error"))))
}

fn respond_json(status: StatusCode, body: &[u8]) -> Response<Full<Bytes>> {
    respond(status, "application/json", body.to_vec())
}

fn tracing_like_debug(msg: &str) {
    eprintln!("{msg}");
}
