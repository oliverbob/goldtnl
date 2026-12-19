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

struct ParsedReq {
    /// Raw request head including the terminating blank line.
    raw: Vec<u8>,
    /// Body bytes still expected from the browser (Content-Length).
    body_left: usize,
    subdomain: String,
    keep_alive: bool,
    /// Client accepts gzip responses.
    accept_gzip: bool,
    /// Client accepts brotli responses.
    accept_br: bool,
    /// Client accepts deflate responses (older Safari/iOS).
    accept_deflate: bool,
}

/// Read one request head. Ok(None) on clean EOF / oversize garbage.
async fn read_request_head(sock: &mut TcpStream) -> Result<Option<ParsedReq>> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = p + 4;
            break;
        }
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 65536 {
            return Ok(None);
        }
    }

    let mut body_left = 0usize;
    let mut keep_alive = true;
    let mut accept_gzip = false;
    let mut accept_br = false;
    let mut accept_deflate = false;
    let mut sub = String::new();
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    for (i, line) in head.lines().enumerate() {
        if i == 0 {
            continue;
        }
        let (name, value) = match line.split_once(':') {
            Some(x) => x,
            None => continue,
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => {
                sub = value
                    .trim()
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
            }
            "content-length" => body_left = value.trim().parse().unwrap_or(0),
            "accept-encoding" => {
                let ae = value.to_ascii_lowercase();
                let q0 = |name: &str| {
                    for part in ae.split(',') {
                        let (n, params) = part.split_once(';').unwrap_or((part, ""));
                        if n.trim() == name && !params.contains("q=0") {
                            return true;
                        }
                    }
                    false
                };
                accept_gzip = q0("gzip");
                accept_br = q0("br");
                accept_deflate = q0("deflate");
            }
            "connection" => {
                if value.trim().eq_ignore_ascii_case("close") {
                    keep_alive = false;
                }
            }
            _ => {}
        }
    }
    let surplus = buf.len() - head_end;
    body_left = body_left.saturating_sub(surplus);
    Ok(Some(ParsedReq {
        raw: buf[..head_end].to_vec(),
        body_left,
        subdomain: sub,
        keep_alive,
        accept_gzip,
        accept_br,
        accept_deflate,
    }))
}

fn compressible(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("javascript")
        || ct.contains("xml")
        || ct.contains("svg")
        || ct.contains("css")
        || ct.contains("markdown")
}

/// Pump one upstream response back to the browser, gzipping text bodies when
/// the client accepts it. Returns whether the connection may be reused.
async fn pump_response(
    stream: &mut Stream,
    sock: &mut TcpStream,
    accept_gzip: bool,
    accept_br: bool,
    accept_deflate: bool,
) -> Result<bool> {
    let mut pending: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut chunk = [0u8; 32 * 1024];
    loop {
        if pending.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(false);
        }
        pending.extend_from_slice(&chunk[..n]);
        if pending.len() > 4 * 1024 * 1024 {
            return Ok(false);
        }
    }
    let head_end = pending
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("head terminator vanished")?
        + 4;
    let head = String::from_utf8_lossy(&pending[..head_end]).into_owned();

    let mut lines = head.lines();
    let status = lines.next().unwrap_or("");
    let http11 = status.contains("HTTP/1.1");
    let is_101 = status.contains("101");
    let mut pending_clen: Option<usize> = None;
    let mut chunked = false;
    let mut already_encoded = false;
    let mut conn_close = false;
    let mut ctype = String::new();
    for l in lines {
        let (n, v) = match l.split_once(':') {
            Some(x) => x,
            None => continue,
        };
        let (n, v) = (n.trim().to_ascii_lowercase(), v.trim().to_string());
        match n.as_str() {
            "content-length" => {
                if let Ok(c) = v.parse::<usize>() {
                    pending_clen = Some(c);
                }
            }
            "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
            "content-encoding" => already_encoded = true,
            "content-type" => ctype = v.trim().to_string(),
            "connection" => conn_close = v.to_ascii_lowercase().contains("close"),
            _ => {}
        }
    }

    // WebSocket upgrade: hand the connection over raw in both directions.
    if is_101 {
        sock.write_all(&pending[..head_end]).await?;
        let (mut sr, mut sw) = tokio::io::split(stream);
        let (mut cr, mut cw) = tokio::io::split(sock);
        let a = tokio::io::copy(&mut sr, &mut cw);
        let b = tokio::io::copy(&mut cr, &mut sw);
        tokio::pin!(a, b);
        tokio::select! {
            _ = a => {}
            _ = b => {}
        }
        return Ok(false);
    }

    // Collect the body (framed), capped; big bodies skip compression.
    const CAP: usize = 16 * 1024 * 1024;
    let mut body: Vec<u8> = Vec::with_capacity(pending_clen.unwrap_or(4096).min(CAP));
    let mut too_big = false;
    let mut rest = pending[head_end..].to_vec();

    if chunked {
        loop {
            let pos = match rest.windows(2).position(|w| w == b"\r\n") {
                Some(p) => p,
                None => {
                    let need = rest.len() + 4096;
                    while rest.len() < need {
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 {
                            break;
                        }
                        rest.extend_from_slice(&chunk[..n]);
                    }
                    continue;
                }
            };
            let line = String::from_utf8_lossy(&rest[..pos]).trim().to_string();
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
                .unwrap_or(0);
            if size == 0 {
                break;
            }
            let need = pos + 2 + size + 2;
            while rest.len() < need {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                rest.extend_from_slice(&chunk[..n]);
            }
            body.extend_from_slice(&rest[pos + 2..pos + 2 + size]);
            rest = rest[pos + 2 + size + 2..].to_vec();
            if body.len() > CAP {
                too_big = true;
                break;
            }
        }
    } else if let Some(clen) = pending_clen {
        if !rest.is_empty() {
            let take = rest.len().min(clen);
            body.extend_from_slice(&rest[..take]);
            rest = rest[take..].to_vec();
        }
        while body.len() < clen {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n.min(clen - body.len())]);
            if body.len() > CAP {
                too_big = true;
                break;
            }
        }
    } else {
        body.extend_from_slice(&rest);
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > CAP {
                too_big = true;
                break;
            }
        }
    }

    // Decide compression: brotli preferred, gzip fallback, only when the
    // client accepts it and the body is compressible.
    let compressible_body = !is_101
        && !already_encoded
        && !too_big
        && body.len() >= 512
        && compressible(&ctype);
    let want_br = compressible_body && accept_br;
    let want_gz = compressible_body && !want_br && accept_gzip;
    let want_def = compressible_body && !want_br && !want_gz && accept_deflate;
    if want_br || want_gz || want_def {
        use std::io::Write as _;
        let (encoding, compressed): (&str, Vec<u8>) = if want_br {
            let mut w =
                brotli::CompressorWriter::new(Vec::with_capacity(body.len() / 3), 4096, 5, 22);
            w.write_all(&body)?;
            ("br", w.into_inner())
        } else if want_gz {
            let mut gz = flate2::write::GzEncoder::new(
                Vec::with_capacity(body.len() / 4),
                flate2::Compression::default(),
            );
            gz.write_all(&body)?;
            ("gzip", gz.finish()?)
        } else {
            let mut df = flate2::write::DeflateEncoder::new(
                Vec::with_capacity(body.len() / 3),
                flate2::Compression::default(),
            );
            df.write_all(&body)?;
            ("deflate", df.finish()?)
        };
        let mut new_head = Vec::with_capacity(head_end + 64);
        for line in head.lines() {
            if line.is_empty() {
                continue;
            }
            let ll = line.to_ascii_lowercase();
            if ll.starts_with("content-length:") || ll.starts_with("transfer-encoding:") {
                continue;
            }
            new_head.extend_from_slice(line.as_bytes());
            new_head.extend_from_slice(b"\r\n");
        }
        new_head.extend_from_slice(format!("content-encoding: {encoding}\r\n").as_bytes());
        new_head.extend_from_slice(format!("content-length: {}\r\n\r\n", compressed.len()).as_bytes());
        sock.write_all(&new_head).await?;
        sock.write_all(&compressed).await?;
        return Ok(http11 && !conn_close);
    }

    // Upstream may have been chunked; we hold the whole body, so reframe
    // with an explicit content-length instead of forwarding the raw
    // transfer-encoding header.
    let mut out_head = Vec::with_capacity(head_end + 32);
    let mut first = true;
    for line in head.lines() {
        if line.is_empty() {
            continue;
        }
        if first {
            first = false;
        } else {
            let ll = line.to_ascii_lowercase();
            if ll.starts_with("transfer-encoding:") {
                continue;
            }
        }
        out_head.extend_from_slice(line.as_bytes());
        out_head.extend_from_slice(b"\r\n");
    }
    out_head.extend_from_slice(format!("content-length: {}\r\n\r\n", body.len()).as_bytes());
    sock.write_all(&out_head).await?;
    sock.write_all(&body).await?;
    Ok(http11 && !conn_close)
}

async fn handle_http(mut sock: TcpStream, registry: &Arc<std::sync::Mutex<Registry>>) -> Result<()> {
    // One vhost connection may carry several keep-alive requests; the work
    // stream is a raw pipe, so it is reused across them like a pooled
    // reverse-proxy upstream connection.
    let mut work: Option<Stream> = None;
    loop {
        let head = match tokio::time::timeout(Duration::from_secs(120), read_request_head(&mut sock)).await {
            Ok(Ok(Some(h))) => h,
            _ => break,
        };
        let entry = registry.lock().unwrap_or_else(|e| e.into_inner()).get(&head.subdomain);
        let Some(entry) = entry else {
            serve_not_active(&mut sock, 404).await;
            return Ok(());
        };
        if work.is_none() {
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
            work = match tokio::time::timeout(Duration::from_secs(15), rx).await {
                Ok(Ok(Ok(s))) => Some(s),
                _ => {
                    serve_not_active(&mut sock, 502).await;
                    return Ok(());
                }
            };
        }
        let stream = work.as_mut().expect("work stream");
        stream.write_all(&head.raw).await?;
        let mut left = head.body_left;
        while left > 0 {
            let mut buf = [0u8; 32 * 1024];
            let n = tokio::time::timeout(Duration::from_secs(30), sock.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            if n == 0 {
                break;
            }
            let take = n.min(left);
            stream.write_all(&buf[..take]).await?;
            left -= take;
        }
        let keep = match tokio::time::timeout(Duration::from_secs(120), pump_response(stream, &mut sock, head.accept_gzip, head.accept_br, head.accept_deflate)).await {
            Ok(Ok(k)) => k,
            _ => false,
        };
        if !keep || !head.keep_alive {
            break;
        }
    }
    let _ = sock.shutdown().await;
    Ok(())
}

/// frp parity: when no tunnel is connected for the host, serve the same
/// "Site not active" page frps serves via its custom404Page.
async fn serve_not_active(sock: &mut TcpStream, status: u16) {
    let body: Vec<u8> = std::fs::read("/var/www/frp/404.html").unwrap_or_else(|_| {
        b"<!doctype html><html><head><title>Site not active</title></head><body><h1>Site not active</h1><p>No tunnel is connected for this subdomain.</p></body></html>"
            .to_vec()
    });
    let reason = if status == 404 { "Not Found" } else { "Bad Gateway" };
    let head = format!(
        "HTTP/1.1 {status} {reason}
content-type: text/html; charset=utf-8
content-length: {}
connection: close

",
        body.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(&body).await;
    let _ = sock.shutdown().await;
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
