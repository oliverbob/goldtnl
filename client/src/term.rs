//! Loopback web terminal: WebSocket <-> PTY, bridged for the dashboard's
//! console tab. Same trust boundary as the dashboard itself (loopback only).

use std::net::SocketAddr;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

pub async fn serve(listen: SocketAddr, auth_token: String) -> Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding terminal ws on {listen}"))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let token = auth_token.clone();
        tokio::spawn(async move {
            if let Err(e) = session(stream, token).await {
                eprintln!("terminal session: {e:#}");
            }
        });
    }
}

async fn session(stream: TcpStream, token: String) -> Result<()> {
    // The dashboard's 2FA cookie must be presented on the WS handshake too.
    let ws: WebSocketStream<tokio::net::TcpStream> =
        tokio_tungstenite::accept_hdr_async(stream, move |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
            let ok = req
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .map(|c| c.split(';').any(|p| p.trim() == format!("gbl_auth={token}")))
                .unwrap_or(false);
            if ok {
                Ok(resp)
            } else {
                Err(tokio_tungstenite::tungstenite::handshake::server::Response::builder()
                    .status(401)
                    .body(None::<String>)
                    .unwrap())
            }
        })
        .await?;
    let (ws_sink, mut ws_stream) = ws.split();

    let pty = native_pty_system();
    let pair = pty
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .context("openpty")?;
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".into());
    let mut child = pair_slave_spawn(&pair, &shell)?;
    let mut reader = pair.master.try_clone_reader().context("pty reader")?;

    // PTY output -> websocket (forwarder owns the sink)
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut buf = [0u8; 16384];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);
    let forwarder = tokio::spawn(async move {
        let mut sink = ws_sink;
        loop {
            tokio::select! {
                chunk = rx.recv() => match chunk {
                    Some(c) => {
                        if sink.send(Message::Binary(c.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                _ = close_rx.changed() => break,
            }
        }
    });

    // websocket -> PTY input / resize control
    let mut writer = pair.master.take_writer().context("pty writer")?;
    use std::io::Write;
    while let Some(msg) = ws_stream.next().await {
        match msg? {
            Message::Binary(b) => {
                if writer.write_all(&b).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
            Message::Text(t) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                    if v.get("type").and_then(|x| x.as_str()) == Some("resize") {
                        let cols = v.get("cols").and_then(|x| x.as_u64()).unwrap_or(80) as u16;
                        let rows = v.get("rows").and_then(|x| x.as_u64()).unwrap_or(24) as u16;
                        let _ = pair.master.resize(PtySize {
                            rows,
                            cols,
                            pixel_width: 0,
                            pixel_height: 0,
                        });
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    let _ = close_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_millis(300), forwarder).await;
    let _ = child.wait();
    Ok(())
}

fn pair_slave_spawn(
    pair: &portable_pty::PtyPair,
    shell: &str,
) -> Result<Box<dyn portable_pty::Child + Send>> {
    let mut cmd = CommandBuilder::new(shell);
    cmd.env("TERM", "xterm-256color");
    Ok(pair.slave.spawn_command(cmd)?)
}