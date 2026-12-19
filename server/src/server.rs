//! sophia-frps: our own frp-compatible server.
//!
//! Speaks the same wire protocol the sophia-tunnel client (and stock frpc)
//! implements, so both ends are ours and the behavior is fully specified
//! here. See PROTOCOL.md for the wire-format reference.
//!
//!   TCP (+TLS) -> yamux session -> stream #1 = control channel
//!     plaintext Login/LoginResp, then AES-128-CFB framed messages
//!     (NewProxy / Ping / Pong / ReqWorkConn / NewProxyResp)
//!   work connections: client opens a fresh yamux stream on ReqWorkConn,
//!     sends NewWorkConn{run_id}, we answer StartWorkConn{proxy_name},
//!     then the stream is a raw byte pipe for one HTTP exchange.
//!
//! Security notes:
//!   * token required; privilege_key must equal md5(token+timestamp)
//!   * login timestamps rejected when skewed > 900s
//!   * no secrets are ever logged
//!   * vhost routes only registered subdomains; anything else gets 502

use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use futures::StreamExt;
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};

use crate::crypto::{self, CryptoReader, CryptoWriter};
use crate::wire::*;

pub const VERSION: &str = "0.67.0-sophia-frps";
const MAX_SKEW_SECS: i64 = 900;
const WORK_TIMEOUT: Duration = Duration::from_secs(10);
const RESP_IDLE: Duration = Duration::from_secs(20);

pub struct Config {
    pub bind_addr: String,
    pub bind_port: u16,
    pub vhost_port: u16,
    /// Address tcp-mode proxies bind (default 127.0.0.1; expose deliberately).
    pub proxy_bind: String,
    pub token: String,
}

type Stream = tokio_yamux::StreamHandle;

struct WorkRequest {
    proxy_name: String,
    reply: oneshot::Sender<Result<Stream>>,
}

struct Entry {
    proxy_name: String,
    run_id: String,
    work_tx: mpsc::UnboundedSender<WorkRequest>,
}

#[derive(Default)]
struct Registry {
    entries: HashMap<String, Arc<Entry>>,
}

impl Registry {
    fn get(&self, sub: &str) -> Option<Arc<Entry>> {
        self.entries.get(sub).cloned()
    }
}

pub async fn run(cfg: Config, tls: Option<Arc<tokio_rustls::TlsAcceptor>>) -> Result<()> {
    let registry = Arc::new(std::sync::Mutex::new(Registry::default()));

    let vreg = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = vhost_serve(cfg.vhost_port, vreg).await {
            eprintln!("[sophia-frps] vhost listener error: {e:#}");
        }
    });

    let listener = TcpListener::bind((cfg.bind_addr.as_str(), cfg.bind_port)).await?;
    eprintln!(
        "[sophia-frps] listening on {}:{} (vhost :{}, tls={})",
        cfg.bind_addr,
        cfg.bind_port,
        cfg.vhost_port,
        tls.is_some()
    );
    let proxy_bind = cfg.proxy_bind.clone();
    loop {
        let (tcp, peer) = listener.accept().await?;
        let reg = registry.clone();
        let tls = tls.clone();
        let token = cfg.token.clone();
        let pb = proxy_bind.clone();
        tokio::spawn(async move {
            match tls {
                Some(acc) => {
                    let tls_stream = match acc.accept(tcp).await {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("[sophia-frps] tls accept from {peer}: {e}");
                            return;
                        }
                    };
                    if let Err(e) = handle_conn(tls_stream, token, reg, pb).await {
                        eprintln!("[sophia-frps] connection from {peer}: {e:#}");
                    }
                }
                None => {
                    if let Err(e) = handle_conn(tcp, token, reg, pb).await {
                        eprintln!("[sophia-frps] connection from {peer}: {e:#}");
                    }
                }
            }
        });
    }
}
/// One client connection: yamux session, control stream, dispatch loop.
async fn handle_conn<S>(
    stream: S,
    token: String,
    registry: Arc<std::sync::Mutex<Registry>>,
    proxy_bind: String,
) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
{
    let mut mux = tokio_yamux::Session::new_server(stream, default_mux_cfg());
    let (hub_tx, mut hub_rx) = mpsc::channel::<Stream>(32);
    tokio::spawn(async move {
        loop {
            match mux.next().await {
                Some(Ok(s)) => {
                    if hub_tx.send(s).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    });

    // First stream is the control channel.
    let mut ctl = hub_rx.recv().await.context("no control stream")?;

    // ---- plaintext Login / LoginResp ----
    let (typ, val) = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut ctl))
        .await
        .context("timed out reading Login")??;
    if typ != TYPE_LOGIN {
        bail!("expected Login, got {:?}", typ as char);
    }
    let login: Login = serde_json::from_value(val).context("parsing Login")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    if (now - login.timestamp).abs() > MAX_SKEW_SECS {
        bail!("login timestamp skew");
    }
    if login.privilege_key != crypto::auth_key(&token, login.timestamp) {
        bail!("privilege key mismatch");
    }
    let run_id = format!("{:016x}", rand_u64());
    let resp = serde_json::json!({
        "version": VERSION,
        "run_id": run_id,
        "error": "",
    });
    write_frame(&mut ctl, TYPE_LOGIN_RESP, &resp).await?;
    eprintln!("[sophia-frps] login ok, run_id={run_id}");

    // ---- encrypted control channel ----
    let key = crypto::derive_control_key(&token);
    let (ctl_read, ctl_write) = tokio::io::split(ctl);
    let mut reader = CryptoReader::new(ctl_read, key);
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let mut w = CryptoWriter::new(ctl_write, key);
        while let Some(frame) = ctl_rx.recv().await {
            if w.write_msg(&frame).await.is_err() {
                break;
            }
        }
    });

    // Work-connection dispatcher: owns the hub, answers work requests.
    let ctl_tx_for_dispatch = ctl_tx.clone();
    let (wt_tx, wt_rx) = mpsc::unbounded_channel::<WorkRequest>();
    tokio::spawn(async move {
        dispatch_loop(wt_rx, hub_rx, ctl_tx_for_dispatch).await;
    });

    // ---- control reader loop ----
    let mut my_subdomains: Vec<String> = Vec::new();
    let (alive_tx, mut alive_rx) = tokio::sync::watch::channel(true);
    loop {
        let mut head = [0u8; 9];
        if reader.read_exact(&mut head).await.is_err() {
            break;
        }
        let typ = head[0];
        let len = i64::from_be_bytes(head[1..9].try_into().unwrap());
        if !(0..=MAX_FRAME_LEN).contains(&len) {
            bail!("bad frame length {len}");
        }
        let mut body = vec![0u8; len as usize];
        if len > 0 {
            reader.read_exact(&mut body).await?;
        }
        match typ {
            TYPE_NEW_PROXY => {
                let np: NewProxy = serde_json::from_slice(&body)?;
                let entry = Arc::new(Entry {
                    proxy_name: np.proxy_name.clone(),
                    run_id: run_id.clone(),
                    work_tx: wt_tx.clone(),
                });
                if let Some(p) = np.port {
                    // tcp mode: dedicated server port, raw splice to client.
                    eprintln!("[sophia-frps] proxy '{}' tcp on {proxy_bind}:{p}", np.proxy_name);
                    let pb = proxy_bind.clone();
                    let entry = entry.clone();
                    let rx = alive_rx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = tcp_proxy(pb, p, entry, rx).await {
                            eprintln!("[sophia-frps] tcp proxy {p}: {e:#}");
                        }
                    });
                } else {
                    let sub = np.subdomain.clone().unwrap_or_default();
                    eprintln!("[sophia-frps] proxy '{}' registered as {sub}", np.proxy_name);
                    {
                        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
                        reg.entries.insert(sub.clone(), entry);
                    }
                    my_subdomains.push(sub);
                }
                let resp = serde_json::json!({"proxy_name": np.proxy_name, "error": ""});
                let _ = ctl_tx.send(encode_msg(TYPE_NEW_PROXY_RESP, &resp)?);
            }
            TYPE_PING => {
                let _ = ctl_tx.send(encode_msg(TYPE_PONG, &serde_json::json!({}))?);
            }
            other => {
                eprintln!("[sophia-frps] ignoring control frame {:?}", other as char);
            }
        }
    }

    // Session over: unregister our proxies and stop tcp listeners.
    let _ = alive_tx.send(false);
    {
        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
        for sub in &my_subdomains {
            if let Some(e) = reg.entries.get(sub) {
                if e.run_id == run_id {
                    reg.entries.remove(sub);
                }
            }
        }
    }
    eprintln!("[sophia-frps] session {run_id} closed");
    Ok(())
}

fn default_mux_cfg() -> tokio_yamux::Config {
    let mut cfg = tokio_yamux::Config::default();
    cfg.max_stream_window_size = 6 * 1024 * 1024;
    cfg
}

/// Wait for work requests; each one triggers a ReqWorkConn on the control
/// channel and harvests the fresh yamux stream the client opens.
async fn dispatch_loop(
    mut wt_rx: mpsc::UnboundedReceiver<WorkRequest>,
    mut hub_rx: mpsc::Receiver<Stream>,
    ctl_tx: mpsc::UnboundedSender<Vec<u8>>,
) {
    while let Some(req) = wt_rx.recv().await {
        let frame = match encode_msg(TYPE_REQ_WORK_CONN, &serde_json::json!({})) {
            Ok(f) => f,
            Err(e) => {
                let _ = req.reply.send(Err(e));
                continue;
            }
        };
        if ctl_tx.send(frame).is_err() {
            let _ = req.reply.send(Err(anyhow::anyhow!("control gone")));
            continue;
        }
        let mut stream = match tokio::time::timeout(WORK_TIMEOUT, hub_rx.recv()).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                let _ = req.reply.send(Err(anyhow::anyhow!("mux gone")));
                continue;
            }
            Err(_) => {
                let _ = req.reply.send(Err(anyhow::anyhow!("work stream timeout")));
                continue;
            }
        };
        // Client identifies the new stream with NewWorkConn{run_id}.
        let ok = match tokio::time::timeout(WORK_TIMEOUT, read_frame(&mut stream)).await {
            Ok(Ok((TYPE_NEW_WORK_CONN, val))) => {
                #[derive(Deserialize)]
                struct NW {
                    run_id: String,
                }
                serde_json::from_value::<NW>(val)
                    .map(|m| !m.run_id.is_empty())
                    .unwrap_or(false)
            }
            _ => false,
        };
        if !ok {
            let _ = req.reply.send(Err(anyhow::anyhow!("bad NewWorkConn")));
            continue;
        }
        let start = serde_json::json!({
            "proxy_name": req.proxy_name,
            "src_addr": "",
            "src_port": 0,
            "dst_addr": "",
            "dst_port": 0,
            "error": "",
        });
        if let Ok(frame) = encode_msg(TYPE_START_WORK_CONN, &start) {
            if stream.write_all(&frame).await.is_err() {
                let _ = req.reply.send(Err(anyhow::anyhow!("start write failed")));
                continue;
            }
        }
        let _ = req.reply.send(Ok(stream));
    }
}

fn rand_u64() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    RandomState::new().build_hasher().finish()
}

// ------------------------------------------------------------------ vhost

async fn vhost_serve(port: u16, registry: Arc<std::sync::Mutex<Registry>>) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    loop {
        let (mut sock, peer) = listener.accept().await?;
        let reg = registry.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_http(sock, &reg).await {
                eprintln!("[sophia-frps] vhost {peer}: {e:#}");
            }
        });
    }
}

async fn handle_http(mut sock: TcpStream, registry: &Arc<std::sync::Mutex<Registry>>) -> Result<()> {
    // Read request head (up to the blank line), cap 64 KiB.
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    loop {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            bail!("client closed before head complete");
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 65536 {
            break;
        }
    }
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("no head terminator")?;
    let head_end = split + 4;
    let head_str = String::from_utf8_lossy(&head[..split]).into_owned();
    let mut body = head[head_end..].to_vec();

    let mut host = String::new();
    let mut content_length: usize = 0;
    for line in head_str.lines().skip(1) {
        let (name, value) = line.split_once(':').context("bad header line")?;
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = value.trim().to_string(),
            "content-length" => content_length = value.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    let sub = host
        .split(':')
        .next()
        .unwrap_or("")
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let entry = registry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&sub);
    let Some(entry) = entry else {
        write_response(&mut sock, 502, "no tunnel for this host").await;
        return Ok(());
    };

    // Fetch a work stream for this proxy.
    let (tx, rx) = oneshot::channel();
    if entry
        .work_tx
        .send(WorkRequest {
            proxy_name: entry.proxy_name.clone(),
            reply: tx,
        })
        .is_err()
    {
        write_response(&mut sock, 502, "tunnel session gone").await;
        return Ok(());
    }
    let mut stream = match tokio::time::timeout(Duration::from_secs(15), rx).await {
        Ok(Ok(Ok(s))) => s,
        _ => {
            write_response(&mut sock, 502, "work stream unavailable").await;
            return Ok(());
        }
    };

    // Forward head + body bytes we already have, then the rest of the body.
    let mut forward = head[..head_end].to_vec();
    forward.extend_from_slice(&body);
    if body.len() < content_length {
        let mut need = content_length - body.len();
        while need > 0 {
            let n = tokio::time::timeout(Duration::from_secs(30), sock.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            if n == 0 {
                break;
            }
            let take = n.min(need);
            forward.extend_from_slice(&buf[..take]);
            need -= take;
        }
    }
    stream.write_all(&forward).await?;
    stream.flush().await.ok();

    // Pump the response back until the stream goes quiet or the client hangs up.
    let mut rbuf = vec![0u8; 32 * 1024];
    loop {
        match tokio::time::timeout(RESP_IDLE, stream.read(&mut rbuf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                if sock.write_all(&rbuf[..n]).await.is_err() {
                    break;
                }
                sock.flush().await.ok();
            }
            _ => break,
        }
    }
    let _ = stream.shutdown().await;
    let _ = sock.shutdown().await;
    Ok(())
}

async fn write_response(sock: &mut TcpStream, code: u16, msg: &str) {
    let body = format!("{{\"error\":{msg:?}}}");
    let reason = if code == 502 { "Bad Gateway" } else { "Error" };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
}

/// Tcp-mode proxy: bind `port`, and for each inbound connection open a work
/// connection to the tunnel session and splice bytes both ways.
async fn tcp_proxy(
    bind_addr: String,
    port: u16,
    entry: Arc<Entry>,
    mut alive: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind((bind_addr.as_str(), port)).await?;
    loop {
        tokio::select! {
            _ = alive.changed() => {
                if !*alive.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (conn, peer) = accepted?;
                let entry = entry.clone();
                tokio::spawn(async move {
                    if let Err(e) = tcp_conn(conn, peer, entry).await {
                        eprintln!("[sophia-frps] tcp {peer}: {e:#}");
                    }
                });
            }
        }
    }
}

async fn tcp_conn(mut conn: tokio::net::TcpStream, peer: std::net::SocketAddr, entry: Arc<Entry>) -> Result<()> {
    let (tx, rx) = oneshot::channel();
    entry.work_tx.send(WorkRequest {
        proxy_name: entry.proxy_name.clone(),
        reply: tx,
    })?;
    let mut stream = match tokio::time::timeout(Duration::from_secs(15), rx).await {
        Ok(Ok(Ok(s))) => s,
        _ => bail!("work stream unavailable for {peer}"),
    };
    let (mut cr, mut cw) = tokio::io::split(conn);
    let (mut sr, mut sw) = tokio::io::split(stream);
    let t1 = tokio::spawn(async move { tokio::io::copy(&mut cr, &mut sw).await });
    let t2 = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut cw).await });
    let _ = tokio::try_join!(t1, t2);
    Ok(())
}
