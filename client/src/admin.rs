//! Built-in dashboard server (ngrok-style, loopback by default).
//!
//!   GET  /              dashboard UI (embedded, no external assets)
//!   GET  /api/state     JSON snapshot: tunnels, requests, events, status
//!   POST /api/reconnect ask the engine to drop and re-establish the session

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::state::{ControlCommand, SharedState};

const UI_HTML: &str = include_str!("ui.html");

pub async fn serve(listen: SocketAddr, state: Arc<SharedState>) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding dashboard on {listen}"))?;
    state.log("info", &format!("dashboard: http://{listen}"));
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let state = state.clone();
                async move { Ok::<_, hyper::Error>(handle(req, state).await) }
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

async fn handle(req: Request<Incoming>, state: Arc<SharedState>) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => respond(
            StatusCode::OK,
            "text/html; charset=utf-8",
            UI_HTML.as_bytes().to_vec(),
        ),
        (&Method::GET, "/api/state") => {
            let body = serde_json::to_vec(&state.snapshot()).unwrap_or_else(|_| b"{}".to_vec());
            respond(StatusCode::OK, "application/json", body)
        }
        (&Method::POST, "/api/reconnect") => {
            state.send_control(ControlCommand::Reconnect);
            respond(StatusCode::ACCEPTED, "application/json", br#"{"ok":true}"#.to_vec())
        }
        _ => respond(StatusCode::NOT_FOUND, "text/plain", b"not found".to_vec()),
    }
}

fn respond(status: StatusCode, ctype: &str, body: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .body(Full::from(Bytes::from(body)))
        .unwrap_or_else(|_| {
            Response::new(Full::from(Bytes::from_static(b"internal error")))
        })
}

fn tracing_like_debug(msg: &str) {
    eprintln!("{msg}");
}