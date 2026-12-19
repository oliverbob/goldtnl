//! Work-connection handling: one per tunneled HTTP request/response exchange.
//!
//! Flow (mirrors frpc's control.handleReqWorkConn + BaseProxy.HandleTCPWorkConnection):
//!   1. frps sends `ReqWorkConn` on the control stream.
//!   2. We open a fresh multiplexed stream and send `NewWorkConn{run_id}`.
//!   3. frps answers with `StartWorkConn{proxy_name, ...}` once a real request
//!      arrives for that proxy.
//!   4. From then on the stream is a raw byte pipe: frps writes the HTTP
//!      request, the local service writes the response. We splice both ways and
//!      tap the first lines of each for the dashboard.
//!
//! The stream is generic so the yamux `StreamHandle` plugs in directly.

use std::time::Duration;

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::TunnelConfig;
use crate::state::{ReqRecord, SharedState};
use crate::wire::{self, TYPE_NEW_WORK_CONN, TYPE_START_WORK_CONN};

pub struct WorkDeps {
    /// proxy name -> tunnel config (for local endpoint lookup).
    pub tunnels: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, TunnelConfig>>>,
    pub state: std::sync::Arc<SharedState>,
}

/// Handle one `ReqWorkConn`: handshake on `stream`, then bridge it to the
/// tunnel's local service.
pub async fn serve<S>(stream: S, deps: std::sync::Arc<WorkDeps>, run_id: String)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
{
    if let Err(e) = serve_inner(stream, &deps, run_id).await {
        deps.state
            .log("warn", &format!("work connection failed: {e:#}"));
    }
}

async fn serve_inner<S>(mut stream: S, deps: &WorkDeps, run_id: String) -> anyhow::Result<()>
where
    S: AsyncIo + 'static,
{
    // Identify the new stream to frps.
    let frame = wire::encode_msg(TYPE_NEW_WORK_CONN, &wire::NewWorkConn { run_id })?;
    stream.write_all(&frame).await?;

    // Wait for frps to hand us a real request. frpc blocks here indefinitely;
    // so do we (the stream dies with the session otherwise).
    let (typ, value) = wire::read_frame(&mut stream).await?;
    if typ != TYPE_START_WORK_CONN {
        anyhow::bail!("expected StartWorkConn, got frame type {:?}", typ as char);
    }
    let start: wire::StartWorkConn = serde_json::from_value(value)?;
    if !start.error.is_empty() {
        anyhow::bail!("frps rejected work connection: {}", start.error);
    }

    let tunnel = deps
        .tunnels
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&start.proxy_name)
        .with_context(|| format!("no tunnel configured for proxy '{}'", start.proxy_name))?
        .clone();

    // Dial the local service (frpc uses a 10s timeout).
    let local = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&tunnel.local))
        .await
        .context("timeout dialing local service")?
        .with_context(|| format!("dialing local service {}", tunnel.local))?;

    bridge(local, stream, &tunnel, &deps.state).await;
    Ok(())
}

/// Alias keeping the bounds list short.
pub trait AsyncIo: tokio::io::AsyncReadExt + tokio::io::AsyncWriteExt + Unpin + Send {}
impl<T: tokio::io::AsyncReadExt + tokio::io::AsyncWriteExt + Unpin + Send> AsyncIo for T {}

/// Splice work stream <-> local service, tapping HTTP metadata for the
/// dashboard. One request/response exchange per work stream (frps closes it
/// afterwards); if frps ever keeps it alive we simply keep splicing.
async fn bridge<S>(local: TcpStream, work: S, tunnel: &TunnelConfig, state: &SharedState)
where
    S: AsyncIo + 'static,
{
    let started = std::time::Instant::now();
    let tap = std::sync::Arc::new(std::sync::Mutex::new(Tap::default()));

    let (mut work_read, mut work_write) = tokio::io::split(work);
    let (mut local_read, mut local_write) = tokio::io::split(local);

    // Request direction: frps writes, the local service reads.
    let tap1 = tap.clone();
    let req_task = tokio::spawn(async move {
        let mut req_bytes = 0u64;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match work_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    req_bytes += n as u64;
                    {
                        let mut t = tap1.lock().unwrap_or_else(|e| e.into_inner());
                        t.note_request(&buf[..n]);
                    }
                    if local_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        // frps is done with us; give the local service a clean EOF.
        let _ = local_write.shutdown().await;
        req_bytes
    });

    // Response direction: the local service writes, frps reads.
    let tap2 = tap.clone();
    let resp_task = tokio::spawn(async move {
        let mut resp_bytes = 0u64;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match local_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    resp_bytes += n as u64;
                    {
                        let mut t = tap2.lock().unwrap_or_else(|e| e.into_inner());
                        t.note_response(&buf[..n]);
                    }
                    if work_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        // Response complete (or dead): tell frps so it can finish the exchange.
        let _ = work_write.shutdown().await;
        resp_bytes
    });

    let req_bytes = req_task.await.unwrap_or(0);
    let resp_bytes = resp_task.await.unwrap_or(0);

    let (method, target, status) = {
        let t = tap.lock().unwrap_or_else(|e| e.into_inner());
        (
            t.method.clone().unwrap_or_else(|| "-".into()),
            t.target.clone().unwrap_or_else(|| "-".into()),
            t.status.unwrap_or(0),
        )
    };
    let rec = ReqRecord {
        ts: crate::state::now(),
        tunnel: tunnel.subdomain.clone(),
        method,
        target,
        status,
        duration_ms: started.elapsed().as_millis() as u64,
        req_bytes,
        resp_bytes,
    };
    state.record_request(rec, &tunnel.proxy_name());
}

/// First-line sniffing for the request tap. Only the first chunk of each
/// direction is parsed; everything after is counted but not interpreted.
#[derive(Default)]
struct Tap {
    method: Option<String>,
    target: Option<String>,
    status: Option<u16>,
}

impl Tap {
    fn note_request(&mut self, chunk: &[u8]) {
        if self.method.is_some() || chunk.is_empty() {
            return;
        }
        // Request line: METHOD SP TARGET SP HTTP/x.y
        let head = match chunk.iter().position(|&b| b == b'\r' || b == b'\n') {
            Some(p) => &chunk[..p],
            None => return, // line not complete yet; retry on next chunk
        };
        let mut parts = head.split(|&b| b == b' ');
        if let (Some(m), Some(t)) = (parts.next(), parts.next()) {
            let m = String::from_utf8_lossy(m).trim().to_string();
            let tgt = String::from_utf8_lossy(t).trim().to_string();
            if m.len() <= 10 && m.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
                self.method = Some(m);
                self.target = Some(tgt);
            }
        }
    }

    fn note_response(&mut self, chunk: &[u8]) {
        if self.status.is_some() || chunk.is_empty() {
            return;
        }
        // Status line: HTTP/x.y STATUS REASON
        let head = match chunk.iter().position(|&b| b == b'\r' || b == b'\n') {
            Some(p) => &chunk[..p],
            None => return,
        };
        let mut parts = head.split(|&b| b == b' ');
        if let (Some(v), Some(code)) = (parts.next(), parts.next()) {
            if v.starts_with(b"HTTP/") {
                if let Ok(c) = std::str::from_utf8(code) {
                    if let Ok(num) = c.parse::<u16>() {
                        self.status = Some(num);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_parses_request_and_status_lines() {
        let mut tap = Tap::default();
        tap.note_request(b"GET /v1/models HTTP/1.1\r\nHost: x\r\n");
        assert_eq!(tap.method.as_deref(), Some("GET"));
        assert_eq!(tap.target.as_deref(), Some("/v1/models"));
        tap.note_response(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n");
        assert_eq!(tap.status, Some(401));
    }

    #[test]
    fn tap_ignores_partial_and_non_http() {
        let mut tap = Tap::default();
        tap.note_request(b"GET / incom");
        assert!(tap.method.is_none());
        tap.note_request(b"\x16\x03\x01"); // TLS hello, not HTTP
        assert!(tap.method.is_none());
    }
}