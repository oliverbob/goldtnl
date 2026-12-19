//! sophia-tunnel — expose local services through an frp-compatible tunnel.
//!
//! A from-scratch Rust client for the frp protocol (frpc 0.67.0 wire
//! compatible): it logs into frps with the shared token, registers HTTP
//! proxies by subdomain, and bridges incoming requests to local services.
//! Built to replace the gntl/frpc setup for exposing the sophia harness:
//!
//!   ./run.sh --proxy 2020   →   https://sophia.silverqueen.pro → 127.0.0.1:2020
//!
//! Usage:
//!   sophia-tunnel [--config tunnel.toml] [--local 127.0.0.1:PORT]
//!
//! `--local` overrides the first tunnel's local endpoint (run.sh passes the
//! --proxy port so the config and the flag never drift apart).

mod admin;
mod db;
mod term;
mod totp;
mod config;
mod crypto;
mod engine;
mod state;
mod tls;
mod wire;
mod workconn;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use config::TunnelConfig;
use tokio::sync::mpsc;

use crate::engine::Engine;
use crate::state::{ControlCommand, SharedState};

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = rt.block_on(run()) {
        eprintln!("sophia-tunnel: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    // ---- args
    let mut config_path = std::path::PathBuf::from("tunnel.toml");
    let mut local_override: Option<String> = None;
    let mut server_override: Option<String> = None;
    let mut token_override: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = args.next().context("--config needs a path")?.into(),
            "--local" => local_override = Some(args.next().context("--local needs host:port")?),
            "--server" => server_override = Some(args.next().context("--server needs host[:port]")?),
            "--token" => token_override = Some(args.next().context("--token needs a value")?),
            "-h" | "--help" => {
                println!("usage: sophia-tunnel [--config tunnel.toml] [--local HOST:PORT] [--server HOST[:PORT]] [--token TOKEN]");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }

    // ---- config
    let mut cfg = config::Config::load(&config_path)?;
    if let Some(v) = server_override {
        cfg.server = v;
    }
    if let Some(v) = token_override {
        cfg.token = v;
    }
    if let Some(v) = local_override {
        if let Some(t) = cfg.tunnels.first_mut() {
            t.local = v;
        }
    }
    cfg.validate()?;

    let summary: Vec<String> = cfg
        .tunnels
        .iter()
        .filter(|t| t.enabled)
        .map(|t| format!("{} -> {}", t.subdomain, t.local))
        .collect();
    eprintln!(
        "sophia-tunnel: server={} tunnels=[{}]",
        cfg.server_addr(),
        summary.join(", ")
    );

    // ---- shared state + control channel
    // Tunnels live in the local SQLite store; first run migrates them from
    // the TOML config.
    let to_rows = |rows: Vec<(String, String, String, bool)>| -> Vec<TunnelConfig> {
        rows.into_iter()
            .map(|(sub, local, proxy, enabled)| TunnelConfig {
                subdomain: sub,
                local,
                name: Some(proxy),
                key: None,
                host_header_rewrite: None,
                port: None,
                enabled,
            })
            .collect()
    };
    let mut tunnels = to_rows(db::load_tunnels());
    if tunnels.is_empty() && !cfg.tunnels.is_empty() {
        for t in &cfg.tunnels {
            db::add_tunnel(&t.subdomain, &t.local, &t.proxy_name());
        }
        tunnels = to_rows(db::load_tunnels());
    }
    let (control_tx, control_rx) = mpsc::unbounded_channel::<ControlCommand>();
    let state = Arc::new(SharedState::new(&tunnels, control_tx, cfg.server_addr()));

    // ---- dashboard (ngrok-style admin server, loopback by default)
    if cfg.admin.enabled {
        let listen: SocketAddr = cfg
            .admin
            .listen
            .parse()
            .with_context(|| format!("admin.listen '{}' must be host:port", cfg.admin.listen))?;
        let st = state.clone();
        let token = admin::session_token_pub();
        let token_term = token.clone();
        let ctx = admin::AuthCtx::new(cfg.security.clone());
        let st2 = st.clone();
        tokio::spawn(async move {
            if let Err(e) = admin::serve(listen, st2, ctx).await {
                eprintln!("sophia-tunnel: dashboard stopped: {e:#}");
            }
        });
        let term_addr = SocketAddr::new(listen.ip(), listen.port() + 1);
        tokio::spawn(async move {
            if let Err(e) = term::serve(term_addr, token_term).await {
                eprintln!("sophia-tunnel: terminal stopped: {e:#}");
            }
        });
    }

    // ---- engine (runs forever: session + reconnect loop)
    let mut engine = Engine::new(cfg, state, control_rx, tunnels);
    engine.run().await;
    Ok(())
}