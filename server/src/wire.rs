//! frp control/work wire protocol (frpc 0.67.0 compatible).
//!
//! Frame layout (fatedier/golib msg/json):
//!   [1 byte type][8 bytes big-endian int64 length][JSON payload]
//!
//! Type bytes (frp pkg/msg/msg.go):
//!   'o' Login        '1' LoginResp      'p' NewProxy      '2' NewProxyResp
//!   'c' CloseProxy   'w' NewWorkConn   'r' ReqWorkConn   's' StartWorkConn
//!   'h' Ping         '4' Pong          'v' NewVisitorConn '3' NewVisitorConnResp

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncRead, AsyncWriteExt};

pub const TYPE_LOGIN: u8 = b'o';
pub const TYPE_LOGIN_RESP: u8 = b'1';
pub const TYPE_NEW_PROXY: u8 = b'p';
pub const TYPE_NEW_PROXY_RESP: u8 = b'2';
pub const TYPE_NEW_WORK_CONN: u8 = b'w';
pub const TYPE_REQ_WORK_CONN: u8 = b'r';
pub const TYPE_START_WORK_CONN: u8 = b's';
pub const TYPE_PING: u8 = b'h';
pub const TYPE_PONG: u8 = b'4';

/// Sanity cap on a frame payload; frp's own reader caps at 10 KiB but we are
/// strictly more permissive and only ever parse small control messages.
pub const MAX_FRAME_LEN: i64 = 4 * 1024 * 1024;

// ---------------------------------------------------------------- messages

#[derive(Debug, Serialize, Deserialize)]
pub struct Login {
    pub version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub privilege_key: String,
    pub timestamp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metas: Option<std::collections::HashMap<String, String>>,
    #[serde(skip_serializing_if = "is_zero")]
    pub pool_count: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // protocol struct: fields exist for completeness
pub struct LoginResp {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NewProxy {
    pub proxy_name: String,
    pub proxy_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metas: Option<std::collections::HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdomain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_header_rewrite: Option<String>,
    /// Dedicated server-side TCP port (tcp mode). None = HTTP vhost.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // protocol struct: fields exist for completeness
pub struct NewProxyResp {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub remote_addr: String,
    #[serde(default)]
    pub error: String,
}

/// Client -> server on a fresh work connection. Only `run_id` is needed for
/// token auth without extra scopes (which is what silverqueen.pro uses).
#[derive(Debug, Serialize)]
pub struct NewWorkConn {
    pub run_id: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // protocol struct: fields exist for completeness
pub struct StartWorkConn {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub src_addr: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_addr: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Deserialize)]
pub struct Pong {
    #[serde(default)]
    pub error: String,
}

// ---------------------------------------------------------------- framing

pub fn encode_frame(typ: u8, value: &serde_json::Value) -> anyhow::Result<Vec<u8>> {
    let json = serde_json::to_vec(value)?;
    anyhow::ensure!(
        (json.len() as i64) <= MAX_FRAME_LEN,
        "frame too large: {} bytes",
        json.len()
    );
    let mut out = Vec::with_capacity(json.len() + 9);
    out.push(typ);
    out.extend_from_slice(&(json.len() as i64).to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Encode a frame directly from a Serialize struct (omits empty fields).
pub fn encode_msg<T: Serialize>(typ: u8, msg: &T) -> anyhow::Result<Vec<u8>> {
    encode_frame(typ, &serde_json::to_value(msg)?)
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<(u8, Value)> {
    let mut head = [0u8; 9];
    r.read_exact(&mut head).await?;
    let typ = head[0];
    let len = i64::from_be_bytes(head_len_bytes(&head[1..]));
    anyhow::ensure!(
        (0..=MAX_FRAME_LEN).contains(&len),
        "frame length {len} out of range"
    );
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        r.read_exact(&mut buf).await?;
    }
    let value = if buf.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&buf)?
    };
    Ok((typ, value))
}

fn head_len_bytes(b: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&b[..8]);
    out
}

/// Read one frame from an already-connected stream (plaintext, pre-crypto).
pub async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, typ: u8, value: &serde_json::Value) -> anyhow::Result<()> {
    let frame = encode_frame(typ, value)?;
    w.write_all(&frame).await?;
    w.flush().await.ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let v = serde_json::json!({"run_id": "abc", "n": 3});
        let frame = encode_frame(TYPE_NEW_WORK_CONN, &v).unwrap();
        assert_eq!(frame[0], b'w');
        let len = i64::from_be_bytes(frame[1..9].try_into().unwrap());
        assert_eq!(len as usize, frame.len() - 9);

        let mut cur = std::io::Cursor::new(frame.clone());
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let (typ, out) = rt.block_on(read_frame(&mut cur)).unwrap();
        assert_eq!(typ, b'w');
        assert_eq!(out, v);
    }

    #[test]
    fn login_serialization_omits_empty() {
        let login = Login {
            version: "0.67.0".into(),
            hostname: "h".into(),
            os: "linux".into(),
            arch: "amd64".into(),
            user: None,
            privilege_key: "k".into(),
            timestamp: 1,
            run_id: None,
            client_id: None,
            metas: None,
            pool_count: 0,
        };
        let v = serde_json::to_value(&login).unwrap();
        assert!(v.get("user").is_none());
        assert!(v.get("run_id").is_none());
        assert!(v.get("pool_count").is_none());
        assert_eq!(v["privilege_key"], "k");
    }
}