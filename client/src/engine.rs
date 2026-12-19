//! frp control session over a yamux-multiplexed TLS connection.
//!
//! Wire details mirrored from frpc 0.67.0 (see wire.rs / crypto.rs):
//!   - frps with `transport.tcpMux = true` (silverqueen.pro runs this) wraps
//!     every incoming connection in a yamux session; each yamux stream is one
//!     frp "connection" dispatched to the Login/NewWorkConn handler.
//!   - stream #1 is the control channel: plaintext Login/LoginResp, then an
//!     AES-128-CFB encrypted message channel (NewProxy, ReqWorkConn, Ping, ...).
//!   - each `ReqWorkConn` opens a fresh yamux stream: NewWorkConn{run_id},
//!     then StartWorkConn, then raw bytes (workconn.rs).
//!   - Ping every heartbeat_interval; session dies after heartbeat_timeout
//!     without a Pong (frps drops idle controls otherwise).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::StreamExt;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use crate::config::{Config, TunnelConfig};
use crate::crypto::{self, CryptoReader, CryptoWriter};
use crate::state::{self, ControlCommand, SharedState};
use crate::tls;
use crate::wire::{self, *};
use crate::workconn;

/// Wire-compatibility version reported to frps. Matches the frpc build that
/// silverqueen.pro is known to serve (0.67.0).
pub const FRP_VERSION: &str = "0.67.0";

/// frp/fmux stream window (frp sets MaxStreamWindowSize = 6 MiB).
const MUX_WINDOW: u32 = 6 * 1024 * 1024;

pub struct Engine {
    cfg: Config,
    /// Tunnels to serve: from the local SQLite store, migrated from TOML on
    /// first run.
    tunnels: Vec<TunnelConfig>,
    state: Arc<SharedState>,
    control_rx: mpsc::UnboundedReceiver<ControlCommand>,
    /// Run id from the last successful login; frpc reuses it on reconnect so
    /// frps can take over the previous session.
    run_id: Option<String>,
    /// Set when the dashboard asked for a reconnect: skip the backoff sleep.
    manual_reconnect: bool,
}

impl Engine {
    pub fn new(
        cfg: Config,
        state: Arc<SharedState>,
        control_rx: mpsc::UnboundedReceiver<ControlCommand>,
        tunnels: Vec<TunnelConfig>,
    ) -> Self {
        Self {
            cfg,
            tunnels,
            state,
            control_rx,
            run_id: None,
            manual_reconnect: false,
        }
    }

    /// Run forever: session -> reconnect loop with frpc-style backoff.
    pub async fn run(&mut self) {
        let mut attempt: u32 = 0;
        loop {
            match self.run_session().await {
                // Fully logged in: reset the backoff for next time.
                Ok(true) => attempt = 0,
                Ok(false) => {}
                Err(e) => {
                    self.state.log("warn", &format!("session error: {e:#}"));
                }
            }
            self.state.mark_unregistered();
            self.state.set_connected(false);
            self.state.note_reconnect();

            attempt += 1;
            let manual = std::mem::replace(&mut self.manual_reconnect, false);
            let delay = if manual {
                Duration::ZERO
            } else {
                backoff(attempt)
            };
            self.state.log(
                "info",
                &format!(
                    "reconnecting in {:.1}s (attempt {attempt})",
                    delay.as_secs_f64()
                ),
            );
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }

    /// One control session. Ok(true) = logged in and served until it ended.
    async fn run_session(&mut self) -> Result<bool> {
        let server = self.cfg.server_addr();
        let state = self.state.clone();

        // 1. Connect (TLS, like gntl's frpc: transport.tls.enable = true).
        let tls_stream = tls::connect(
            server.clone(),
            &self.cfg.tls,
            Duration::from_secs(self.cfg.transport.connect_timeout),
        )
        .await?;

        // 2. yamux client session: frps wraps every connection in yamux and
        //    treats each stream as one frp "connection".
        let mut mux_config = tokio_yamux::Config::default();
        mux_config.max_stream_window_size = MUX_WINDOW;
        let session = tokio_yamux::Session::new_client(tls_stream, mux_config);
        let mut control = session.control();

        // 3. Drive the session in the background. frps never opens streams
        //    toward the client, but keep the loop for correctness.
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let driver_state = state.clone();
        let driver = tokio::spawn(async move {
            tokio::pin!(session);
            loop {
                tokio::select! {
                    item = session.next() => {
                        match item {
                            Some(Ok(stream)) => {
                                driver_state.log("warn", "frps opened an unexpected stream; dropping");
                                drop(stream);
                            }
                            Some(Err(e)) => {
                                driver_state.log("warn", &format!("mux session error: {e}"));
                                break;
                            }
                            None => break,
                        }
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
        });

        // 4. Control stream: log in on it (plaintext frames, like frpc).
        let mut ctl_stream = control.open_stream().await?;
        let ts = state::now();
        let login = Login {
            version: FRP_VERSION.into(),
            hostname: hostname(),
            os: "linux".into(),
            arch: arch().to_string(),
            user: None,
            privilege_key: crypto::auth_key(&self.cfg.token, ts),
            timestamp: ts,
            run_id: self.run_id.clone(),
            client_id: None,
            metas: None,
            pool_count: self.cfg.transport.pool_count,
        };
        wire::write_frame(&mut ctl_stream, TYPE_LOGIN, &serde_json::to_value(&login)?)
            .await
            .context("sending Login")?;

        let (typ, val) = tokio::time::timeout(
            Duration::from_secs(10),
            wire::read_frame(&mut ctl_stream),
        )
        .await
        .context("timed out waiting for LoginResp")?
        .context("reading LoginResp")?;
        if typ != TYPE_LOGIN_RESP {
            anyhow::bail!("expected LoginResp, got frame type {:?}", typ as char);
        }
        let resp: LoginResp = serde_json::from_value(val).context("parsing LoginResp")?;
        if !resp.error.is_empty() {
            anyhow::bail!("login rejected: {}", resp.error);
        }
        state.log("info", &format!("frps version: {}", resp.version));
        let run_id = resp.run_id.clone();
        self.run_id = Some(run_id.clone());
        state.set_run_id(run_id.clone());
        state.set_connected(true);
        state.set_last_error(String::new());
        state.log("info", &format!("login to server success, run id [{run_id}]"));
        let logged_in = true;

        // DEBUG: dump raw bytes after LoginResp when requested.
        if std::env::var("SOPHIA_TUNNEL_RAW_DUMP").is_ok() {
            let mut raw = vec![0u8; 96];
            let mut n = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
            while n < 96 && tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(deadline - tokio::time::Instant::now(), ctl_stream.read(&mut raw[n..])).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(k)) => n += k,
                    _ => break,
                }
            }
            state.log("info", &format!("RAW DUMP after LoginResp ({n} bytes): {}", hex(&raw[..n])));
            anyhow::bail!("raw dump mode");
        }

        // 5. Switch the control stream to the encrypted control channel
        //    (golib AES-128-CFB), like frpc does after login.
        let key = crypto::derive_control_key(&self.cfg.token);
        let (ctl_read, ctl_write) = tokio::io::split(ctl_stream);
        let mut reader = CryptoReader::new(ctl_read, key);

        let (frame_tx, frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut writer = tokio::spawn(async move {
            let mut w = CryptoWriter::new(ctl_write, key);
            let mut rx = frame_rx;
            while let Some(bytes) = rx.recv().await {
                if w.write_msg(&bytes).await.is_err() {
                    break;
                }
            }
        });

        // 6. Register every enabled tunnel.
        let mut tunnels_by_name: HashMap<String, TunnelConfig> = HashMap::new();
        for t in &self.tunnels {
            if !t.enabled {
                continue;
            }
            let mut metas = None;
            if let Some(k) = &t.key {
                let mut m = HashMap::new();
                m.insert("ginto_key".to_string(), k.clone());
                metas = Some(m);
            }
            let np = NewProxy {
                proxy_name: t.proxy_name(),
                proxy_type: if t.port.is_some() { "tcp" } else { "http" }.into(),
                metas,
                subdomain: if t.port.is_some() { None } else { Some(t.subdomain.clone()) },
                host_header_rewrite: t.host_header_rewrite.clone(),
                port: t.port,
            };
            let frame = wire::encode_msg(TYPE_NEW_PROXY, &np).context("encoding NewProxy")?;
            tunnels_by_name.insert(t.proxy_name(), t.clone());
            if frame_tx.send(frame).is_err() {
                anyhow::bail!("control writer task is gone");
            }
        }

        // 7. Heartbeat: Ping every interval; abort the session when the
        //    server stops answering (frps drops idle controls otherwise).
        let last_pong = Arc::new(AtomicU64::new(state::now() as u64));
        let abort = Arc::new(tokio::sync::Notify::new());
        let hb = {
            let tx = frame_tx.clone();
            let pong = last_pong.clone();
            let ab = abort.clone();
            let st = state.clone();
            let interval = Duration::from_secs(self.cfg.transport.heartbeat_interval.max(1));
            let timeout_s = self.cfg.transport.heartbeat_timeout;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                loop {
                    tick.tick().await;
                    let ping = match wire::encode_msg(TYPE_PING, &serde_json::json!({})) {
                        Ok(f) => f,
                        Err(_) => break,
                    };
                    if tx.send(ping).is_err() {
                        break;
                    }
                    let elapsed = (state::now() as u64).saturating_sub(pong.load(Ordering::Relaxed));
                    if elapsed > timeout_s {
                        st.log("warn", "heartbeat timeout — no Pong from server");
                        ab.notify_waiters();
                        break;
                    }
                }
            })
        };

        let tunnels = Arc::new(std::sync::Mutex::new(tunnels_by_name));
        let deps = Arc::new(workconn::WorkDeps {
            tunnels: tunnels.clone(),
            state: state.clone(),
        });

        // 8. Message loop on the encrypted control stream.
        let abort_fut = abort.notified();
        tokio::pin!(abort_fut);

        'session: loop {
            tokio::select! {
                r = read_frame_crypted(&mut reader) => {
                    let (typ, val) = match r {
                        Ok(x) => x,
                        Err(e) => {
                            state.log("warn", &format!("control read error: {e}"));
                            break 'session;
                        }
                    };
                    match typ {
                        TYPE_REQ_WORK_CONN => {
                            let d = deps.clone();
                            let rid = run_id.clone();
                            match control.open_stream().await {
                                Ok(stream) => {
                                    tokio::spawn(async move {
                                        workconn::serve(stream, d, rid).await
                                    });
                                }
                                Err(e) => {
                                    state.log("warn", &format!("open work stream failed: {e}"));
                                }
                            }
                        }
                        TYPE_PONG => {
                            last_pong.store(state::now() as u64, Ordering::Relaxed);
                            if let Ok(p) = serde_json::from_value::<Pong>(val) {
                                if !p.error.is_empty() {
                                    state.log("warn", &format!("pong error: {}", p.error));
                                    break 'session;
                                }
                            }
                        }
                        TYPE_PING => {
                            // Server pinged us; answer with an empty Pong.
                            if let Ok(f) = wire::encode_msg(TYPE_PONG, &serde_json::json!({})) {
                                let _ = frame_tx.send(f);
                            }
                        }
                        TYPE_NEW_PROXY_RESP => {
                            if let Ok(r) = serde_json::from_value::<NewProxyResp>(val) {
                                if r.error.is_empty() {
                                    state.mark_registered(&r.proxy_name, "");
                                    state.log("info", &format!("proxy '{}' registered", r.proxy_name));
                                } else {
                                    state.mark_registered(&r.proxy_name, &r.error);
                                    state.log("error", &format!("proxy '{}' registration failed: {}", r.proxy_name, r.error));
                                }
                            }
                        }
                        other => {
                            state.log("debug", &format!("unhandled frame type {:?}", other as char));
                        }
                    }
                }
                _ = &mut abort_fut => {
                    state.log("info", "session aborted (heartbeat timeout)");
                    break 'session;
                }
                cmd = self.control_rx.recv() => {
                    match cmd {
                        Some(ControlCommand::Reconnect) => {
                            state.log("info", "reconnect requested via dashboard");
                            self.manual_reconnect = true;
                            break 'session;
                        }
                        Some(ControlCommand::AddTunnel { subdomain, local }) => {
                            let proxy_name = format!("{subdomain}-http");
                            let cfg = crate::config::TunnelConfig {
                                subdomain: subdomain.clone(),
                                local: local.clone(),
                                name: Some(proxy_name.clone()),
                                key: None,
                                host_header_rewrite: None,
                                port: None,
                                enabled: true,
                            };
                            tunnels
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .insert(proxy_name.clone(), cfg);
                            let np = NewProxy {
                                proxy_name: proxy_name.clone(),
                                proxy_type: "http".into(),
                                metas: None,
                                subdomain: Some(subdomain.clone()),
                                host_header_rewrite: None,
                                port: None,
                            };
                            if let Ok(frame) = wire::encode_msg(TYPE_NEW_PROXY, &np) {
                                if frame_tx.send(frame).is_err() {
                                    state.log("error", "self-expose: control writer gone");
                                } else {
                                    state.log("info", &format!("self-exposed {subdomain} -> {local}"));
                                }
                            }
                        }
                        None => break 'session,
                    }
                }
                _ = &mut writer => {
                    state.log("warn", "control writer task died");
                    break 'session;
                }
            }
        }

        // 9. Tear the session down: stop the writer, heartbeat, and driver.
        drop(frame_tx);
        hb.abort();
        let _ = tokio::time::timeout(Duration::from_millis(500), writer).await;
        drop(shutdown_tx);
        let _ = tokio::time::timeout(Duration::from_millis(500), driver).await;
        Ok(logged_in)
    }
}

/// Read one frame from the encrypted control channel.
async fn read_frame_crypted<R: tokio::io::AsyncReadExt + Unpin>(
    r: &mut CryptoReader<R>,
) -> Result<(u8, serde_json::Value)> {
    let mut head = [0u8; 9];
    r.read_exact(&mut head).await?;
    let typ = head[0];
    let len = i64::from_be_bytes(head[1..9].try_into().unwrap());
    anyhow::ensure!(
        (0..=wire::MAX_FRAME_LEN).contains(&len),
        "frame length {len} out of range"
    );
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        r.read_exact(&mut buf).await?;
    }
    let value = if buf.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&buf)?
    };
    Ok((typ, value))
}

/// frpc-style reconnect backoff: three fast retries, then exponential to 20s.
fn backoff(attempt: u32) -> Duration {
    if attempt <= 3 {
        return Duration::from_millis(200);
    }
    let exp = (attempt - 3).min(5);
    let base = Duration::from_secs(1u64 << (exp - 1));
    let jitter_ms = (state::now() as u64 % 200).min(base.as_millis() as u64 / 10);
    base + Duration::from_millis(jitter_ms)
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".to_string())
}

fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(backoff(1), Duration::from_millis(200));
        assert!(backoff(10) <= Duration::from_secs(21));
    }
}

#[cfg(test)]
mod handshake_test {
    //! Mimics the engine's exact flow against an in-process fake frps:
    //! yamux session -> Login/LoginResp (plaintext) -> AES-CFB control channel
    //! -> ReqWorkConn frames. If this passes, the client-side flow is sound.
    use super::*;
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn yamux_plus_crypto_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "testtoken";
        let key = crypto::derive_control_key(token);

        // ---- fake frps ----
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mux = tokio_yamux::Session::new_server(tcp, Default::default());
            // Keep polling the session (like the engine's driver task) while
            // the handler reads/writes the stream.
            let (tx, mut rx) = tokio::sync::mpsc::channel::<tokio_yamux::StreamHandle>(4);
            let driver = tokio::spawn(async move {
                let mut mux = mux;
                loop {
                    match mux.next().await {
                        Some(Ok(s)) => {
                            if tx.send(s).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
            let mut stream = rx.recv().await.expect("no stream");
            // Login (plaintext frame)
            eprintln!("[srv] stream accepted, reading login");
            let (typ, val) = wire::read_frame(&mut stream).await.unwrap();
            eprintln!("[srv] login read: type={}", typ as char);
            assert_eq!(typ, TYPE_LOGIN);
            assert!(val.get("privilege_key").is_some());
            // LoginResp (plaintext)
            let resp = serde_json::json!({"version": "0.67.0", "run_id": "testrun123", "error": ""});
            wire::write_frame(&mut stream, TYPE_LOGIN_RESP, &resp).await.unwrap();
            eprintln!("[srv] loginresp written");
            // Control channel: [IV][CFB frames]
            let (sr, sw) = tokio::io::split(stream);
            let mut reader = CryptoReader::new(sr, key);
            let mut writer = CryptoWriter::new(sw, key);
            for _ in 0..3 {
                let frame = wire::encode_msg(TYPE_REQ_WORK_CONN, &serde_json::json!({})).unwrap();
                writer.write_msg(&frame).await.unwrap();
            }
            // Expect the client's NewProxy frame, decrypted.
            let mut head = [0u8; 9];
            reader.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], TYPE_NEW_PROXY, "client NewProxy type byte");
            let len = i64::from_be_bytes(head[1..].try_into().unwrap());
            let mut body = vec![0u8; len as usize];
            reader.read_exact(&mut body).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["proxy_name"], "sophia-http");
            assert_eq!(v["subdomain"], "sophia");
        });

        // ---- client (mirrors Engine::run_session) ----
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mux = tokio_yamux::Session::new_client(tcp, Default::default());
        let mut control = mux.control();

        // Drive the session exactly like the engine's driver task does.
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let driver = tokio::spawn(async move {
            tokio::pin!(mux);
            loop {
                tokio::select! {
                    item = mux.next() => {
                        match item {
                            Some(Ok(stream)) => drop(stream),
                            _ => break,
                        }
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
        });

        let mut ctl = control.open_stream().await.unwrap();
        eprintln!("[cli] stream opened");

        let ts = 1797700000i64;
        let login = Login {
            version: FRP_VERSION.into(),
            hostname: "test".into(),
            os: "linux".into(),
            arch: "amd64".into(),
            user: None,
            privilege_key: crypto::auth_key(token, ts),
            timestamp: ts,
            run_id: None,
            client_id: None,
            metas: None,
            pool_count: 3,
        };
        wire::write_frame(&mut ctl, TYPE_LOGIN, &serde_json::to_value(&login).unwrap())
            .await
            .unwrap();
        eprintln!("[cli] login written");
        let (typ, val) =
            tokio::time::timeout(Duration::from_secs(5), wire::read_frame(&mut ctl))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(typ, TYPE_LOGIN_RESP);
        let resp: LoginResp = serde_json::from_value(val).unwrap();
        assert_eq!(resp.run_id, "testrun123");

        let (cr, cw) = tokio::io::split(ctl);
        let mut reader = CryptoReader::new(cr, key);
        let mut writer = CryptoWriter::new(cw, key);

        // Read the three ReqWorkConn frames.
        for i in 0..3 {
            let mut head = [0u8; 9];
            reader.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], TYPE_REQ_WORK_CONN, "frame {i} type");
            let len = i64::from_be_bytes(head[1..].try_into().unwrap());
            assert_eq!(len, 2);
            let mut body = vec![0u8; len as usize];
            reader.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"{}");
        }

        // Send a NewProxy frame through the encrypted writer.
        let np = NewProxy {
            proxy_name: "sophia-http".into(),
            proxy_type: "http".into(),
            metas: None,
            subdomain: Some("sophia".into()),
            host_header_rewrite: None,
        };
        let frame = wire::encode_msg(TYPE_NEW_PROXY, &np).unwrap();
        writer.write_msg(&frame).await.unwrap();

        drop(shutdown_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), driver).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await.unwrap();
    }
}


#[cfg(test)]
mod split_integrity_test {
    //! Does a tokio-yamux StreamHandle preserve byte integrity when the peer
    //! sends frames back-to-back and we read them one at a time? Mimics the
    //! control flow: LoginResp frame, then [IV][ct] frames right behind it.
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn stream_integrity_across_backtoback_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mux = tokio_yamux::Session::new_server(tcp, Default::default());
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let mut mux = mux;
                while let Some(item) = mux.next().await {
                    if let Ok(s) = item {
                        if tx.send(s).await.is_err() {
                            break;
                        }
                    }
                }
            });
            let mut stream = rx.recv().await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            let a: Vec<u8> = (0..57).map(|i| (i % 251) as u8).collect();
            let b: Vec<u8> = (100..116).map(|i| i as u8).collect();
            let c: Vec<u8> = (200..233).map(|i| i as u8).collect();
            stream.write_all(&a).await.unwrap();
            stream.write_all(&b).await.unwrap();
            stream.write_all(&c).await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mux = tokio_yamux::Session::new_client(tcp, Default::default());
        let mut control = mux.control();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let mut mux = mux;
            loop {
                tokio::select! {
                    item = mux.next() => {
                        match item {
                            Some(Ok(s)) => drop(s),
                            _ => break,
                        }
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
        });
        let mut stream = control.open_stream().await.unwrap();
        stream.write_all(b"hello").await.unwrap();

        let mut a = vec![0u8; 57];
        stream.read_exact(&mut a).await.unwrap();
        let expect_a: Vec<u8> = (0..57).map(|i| (i % 251) as u8).collect();
        assert_eq!(a, expect_a, "frame A corrupted");

        let mut b = vec![0u8; 16];
        stream.read_exact(&mut b).await.unwrap();
        let expect_b: Vec<u8> = (100..116).map(|i| i as u8).collect();
        assert_eq!(b, expect_b, "frame B corrupted");

        let mut c = vec![0u8; 33];
        stream.read_exact(&mut c).await.unwrap();
        let expect_c: Vec<u8> = (200..233).map(|i| i as u8).collect();
        assert_eq!(c, expect_c, "frame C corrupted");

        drop(shutdown_tx);
    }
}
