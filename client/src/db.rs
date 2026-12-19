//! Local SQLite store: request + event history that survives restarts.
//! File: $GNTL_DB or ~/.local/share/gntl-tunnel/gntl.db

use rusqlite::{params, Connection};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

fn db_path() -> PathBuf {
    if let Ok(p) = std::env::var("GNTL_DB") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/share/gntl-tunnel/gntl.db")
}

static CONN_GET_OR_INIT: OnceLock<Mutex<Connection>> = OnceLock::new();

fn connection() -> &'static Mutex<Connection> {
    CONN_GET_OR_INIT.get_or_init(|| {
        let p = db_path();
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let c = Connection::open(p).expect("open sqlite db");
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS requests(
                id INTEGER PRIMARY KEY, ts INTEGER, tunnel TEXT, method TEXT,
                path TEXT, status INTEGER, ms INTEGER, req_bytes INTEGER, resp_bytes INTEGER);
             CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, ts INTEGER, level TEXT, msg TEXT);
             CREATE INDEX IF NOT EXISTS idx_req_ts ON requests(ts);
             CREATE INDEX IF NOT EXISTS idx_ev_ts ON events(ts);
             CREATE TABLE IF NOT EXISTS credentials(
                 id INTEGER PRIMARY KEY CHECK(id=1),
                 username TEXT, password_sha256 TEXT, totp_secret TEXT);
             CREATE TABLE IF NOT EXISTS tunnels(
                 id INTEGER PRIMARY KEY, subdomain TEXT UNIQUE, local TEXT,
                 proxy_name TEXT, enabled INTEGER);",
        )
        .expect("sqlite schema");
        Mutex::new(c)
    })
}

#[allow(dead_code)]
pub fn insert_request(
    ts: i64,
    tunnel: &str,
    method: &str,
    path: &str,
    status: u16,
    ms: u64,
    req_bytes: u64,
    resp_bytes: u64,
) {
    if let Ok(c) = connection().lock() {
        let _ = c.execute(
            "INSERT INTO requests(ts,tunnel,method,path,status,ms,req_bytes,resp_bytes) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![ts, tunnel, method, path, status as i64, ms as i64, req_bytes as i64, resp_bytes as i64],
        );
    }
}

#[allow(dead_code)]
pub fn insert_event(ts: i64, level: &str, msg: &str) {
    if let Ok(c) = connection().lock() {
        let _ = c.execute(
            "INSERT INTO events(ts,level,msg) VALUES (?1,?2,?3)",
            params![ts, level, msg],
        );
    }
}

#[allow(dead_code)]
pub fn recent_requests(limit: u32) -> Vec<serde_json::Value> {
    let Ok(c) = connection().lock() else {
        return Vec::new();
    };
    let mut stmt = match c.prepare(
        "SELECT ts,tunnel,method,path,status,ms,req_bytes,resp_bytes FROM requests ORDER BY id DESC LIMIT ?1",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(params![limit as i64], |row| {
        Ok(serde_json::json!({
            "ts": row.get::<_, i64>(0)?,
            "tunnel": row.get::<_, String>(1)?,
            "method": row.get::<_, String>(2)?,
            "target": row.get::<_, String>(3)?,
            "status": row.get::<_, i64>(4)?,
            "duration_ms": row.get::<_, i64>(5)?,
            "req_bytes": row.get::<_, i64>(6)?,
            "resp_bytes": row.get::<_, i64>(7)?,
        }))
    })
    .map(|rows| rows.filter_map(|r| r.ok()).collect())
    .unwrap_or_default()
}

#[allow(dead_code)]
pub fn recent_events(limit: u32) -> Vec<serde_json::Value> {
    let Ok(c) = connection().lock() else {
        return Vec::new();
    };
    let mut stmt = match c.prepare("SELECT ts,level,msg FROM events ORDER BY id DESC LIMIT ?1") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(params![limit as i64], |row| {
        Ok(serde_json::json!({
            "ts": row.get::<_, i64>(0)?,
            "level": row.get::<_, String>(1)?,
            "msg": row.get::<_, String>(2)?,
        }))
    })
    .map(|rows| rows.filter_map(|r| r.ok()).collect())
    .unwrap_or_default()
}
/// Dashboard credentials row.
#[derive(Clone)]
pub struct Cred {
    pub username: String,
    pub password_sha256: String,
    pub totp_secret: String,
}

pub fn load_cred() -> Option<Cred> {
    let c = connection().lock().ok()?;
    c.query_row(
        "SELECT username,password_sha256,totp_secret FROM credentials WHERE id=1",
        [],
        |row| {
            Ok(Cred {
                username: row.get(0)?,
                password_sha256: row.get(1)?,
                totp_secret: row.get(2)?,
            })
        },
    )
    .ok()
}

pub fn save_cred(username: &str, password_sha256: &str, totp_secret: &str) {
    if let Ok(c) = connection().lock() {
        let _ = c.execute(
            "INSERT OR REPLACE INTO credentials(id,username,password_sha256,totp_secret) VALUES (1,?1,?2,?3)",
            params![username, password_sha256, totp_secret],
        );
    }
}

pub fn load_tunnels() -> Vec<(String, String, String, bool)> {
    let Ok(c) = connection().lock() else { return Vec::new() };
    let mut stmt = match c.prepare("SELECT subdomain,local,proxy_name,enabled FROM tunnels ORDER BY id") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)? != 0,
        ))
    })
    .map(|rows| rows.filter_map(|r| r.ok()).collect())
    .unwrap_or_default()
}

pub fn add_tunnel(subdomain: &str, local: &str, proxy_name: &str) {
    if let Ok(c) = connection().lock() {
        let _ = c.execute(
            "INSERT OR REPLACE INTO tunnels(subdomain,local,proxy_name,enabled) VALUES (?1,?2,?3,1)",
            params![subdomain, local, proxy_name],
        );
    }
}

pub fn remove_tunnel(subdomain: &str) {
    if let Ok(c) = connection().lock() {
        let _ = c.execute("DELETE FROM tunnels WHERE subdomain=?1", params![subdomain]);
    }
}
