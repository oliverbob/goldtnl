//! TOML configuration for sophia-tunnel.
//!
//! Deliberately Caddyfile-simple: a server, a token, and one `[[tunnels]]`
//! block per exposed service.
//!
//! ```toml
//! server = "silverqueen.pro:7000"
//! token  = "..."
//!
//! [[tunnels]]
//! subdomain = "sophia"
//! local     = "127.0.0.1:2020"
//! key       = "gtnl-..."   # account key, published as ginto_key metadata
//! ```

use std::path::Path;

use anyhow::{Context, Result};use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// frps address: "host" or "host:port" (port defaults to 7000, like frp).
    pub server: String,
    /// frps auth token (the same one frpc's `[auth] token` uses).
    pub token: String,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub transport: TransportConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,

    /// Dashboard security (2FA etc).
    #[serde(default)]
    pub security: SecurityConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Wrap control/work connections in TLS. frpc only does this when
    /// configured; silverqueen.pro's frps expects TLS on :7000, so default on.
    #[serde(default = "yes")]
    pub enable: bool,
    /// Verify the frps certificate. frps presents a self-signed random cert by
    /// default and frpc skips verification when no CA file is configured, so
    /// this defaults off. To verify: set `verify = true` plus a `ca_file`.
    #[serde(default)]
    pub verify: bool,
    /// PEM bundle used when `verify = true`.
    #[serde(default)]
    pub ca_file: String,
    /// SNI / certificate name; defaults to the server host.
    #[serde(default)]
    pub server_name: String,
    /// Strong TLS: hex SHA-256 of the server certificate DER (the server
    /// prints it at startup). When set, the handshake only accepts that
    /// exact certificate — pinning beats CAs for a two-party system.
    #[serde(default)]
    pub pin_sha256: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            verify: false,
            ca_file: String::new(),
            server_name: String::new(),
            pin_sha256: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    /// Seconds between heartbeats (frpc/gntl convention: 30).
    #[serde(default = "def_heartbeat_interval")]
    pub heartbeat_interval: u64,
    /// Seconds without a Pong before the session is considered dead (90).
    #[serde(default = "def_heartbeat_timeout")]
    pub heartbeat_timeout: u64,
    /// Work connections frps may keep pooled (frpc default 5; gntl used 3).
    #[serde(default = "def_pool_count")]
    pub pool_count: u32,
    /// TCP/TLS connect timeout, seconds.
    #[serde(default = "def_connect_timeout")]
    pub connect_timeout: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: def_heartbeat_interval(),
            heartbeat_timeout: def_heartbeat_timeout(),
            pool_count: def_pool_count(),
            connect_timeout: def_connect_timeout(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Serve the dashboard (ngrok-style, on loopback by default).
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "def_admin_listen")]
    pub listen: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: def_admin_listen(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Public subdomain: https://<subdomain>.<frps vhost domain>.
    /// Omit in tcp mode (when `port` is set).
    #[serde(default)]
    pub subdomain: String,
    /// Local endpoint to expose, "host:port".
    pub local: String,
    /// Proxy name on frps. Defaults to "<subdomain>-http" (gntl's convention).
    #[serde(default)]
    pub name: Option<String>,
    /// Account key (gtnl-...), published as the `ginto_key` proxy metadata so
    /// the silverqueen.pro edge/binding machinery recognizes the tunnel.
    #[serde(default)]
    pub key: Option<String>,
    /// Host header frps rewrites to before forwarding (optional).
    #[serde(default)]
    pub host_header_rewrite: Option<String>,
    /// Optional dedicated server-side TCP port (tcp mode, like frp's
    /// remote_port): the server binds this port and forwards raw bytes to
    /// `local` over the tunnel. Use for ssh, databases, anything non-HTTP.
    /// When unset the tunnel is served as an HTTP vhost subdomain.
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl TunnelConfig {
    pub fn proxy_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| {
            if self.port.is_some() {
                format!("tcp-{}", self.port.unwrap_or(0))
            } else {
                format!("{}-http", self.subdomain)
            }
        })
    }
}

fn yes() -> bool {
    true
}
fn def_heartbeat_interval() -> u64 {
    30
}
fn def_heartbeat_timeout() -> u64 {
    90
}
fn def_pool_count() -> u32 {
    3
}
fn def_connect_timeout() -> u64 {
    10
}
fn def_admin_listen() -> String {
    "127.0.0.1:4041".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config = toml::from_str(&text)
            .with_context(|| format!("parsing config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(!self.server.trim().is_empty(), "config: `server` is required");
        anyhow::ensure!(!self.token.trim().is_empty(), "config: `token` is required");
        anyhow::ensure!(!self.tunnels.is_empty(), "config: at least one [[tunnels]] entry is required");
        let mut seen_names = std::collections::HashSet::new();
        let mut seen_subs = std::collections::HashSet::new();
        for t in &self.tunnels {
            anyhow::ensure!(
                t.port.is_some() || !t.subdomain.trim().is_empty(),
                "config: tunnel with empty subdomain (set `subdomain` or a tcp `port`)"
            );
            anyhow::ensure!(
                t.local.contains(':'),
                "config: tunnel `{}`: `local` must be host:port",
                t.subdomain
            );
            anyhow::ensure!(
                seen_names.insert(t.proxy_name()),
                "config: duplicate proxy name `{}`",
                t.proxy_name()
            );
            if t.port.is_none() {
                anyhow::ensure!(
                    seen_subs.insert(t.subdomain.clone()),
                    "config: duplicate subdomain `{}`",
                    t.subdomain
                );
            }
        }
        Ok(())
    }

    /// "host" or "host:port" -> always "host:port" (frp's default port 7000).
    pub fn server_addr(&self) -> String {
        let s = self.server.trim();
        if s.contains(':') {
            s.to_string()
        } else {
            format!("{s}:7000")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let cfg: Config = toml::from_str(
            r#"
server = "silverqueen.pro"
token = "abc"

[[tunnels]]
subdomain = "sophia"
local = "127.0.0.1:2020"
"#,
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.server_addr(), "silverqueen.pro:7000");
        assert_eq!(cfg.tunnels[0].proxy_name(), "sophia-http");
        assert!(cfg.tls.enable);
        assert!(!cfg.tls.verify);
        assert_eq!(cfg.transport.heartbeat_interval, 30);
    }

    #[test]
    fn rejects_duplicate_subdomains() {
        let cfg: Config = toml::from_str(
            r#"
server = "h:1"
token = "t"
[[tunnels]]
subdomain = "a"
local = "127.0.0.1:1"
[[tunnels]]
subdomain = "a"
local = "127.0.0.1:2"
"#,
        )
        .unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_missing_local_port() {
        let cfg: Config = toml::from_str(
            r#"
server = "h"
token = "t"
[[tunnels]]
subdomain = "a"
local = "2020"
"#,
        )
        .unwrap();
        assert!(cfg.validate().is_err());
    }
}
#[derive(Debug, Deserialize, Clone, Default)]
pub struct SecurityConfig {
    /// Base32 TOTP secret; when set, the dashboard requires a 2FA code.
    #[serde(default)]
    pub totp_secret: String,
    /// Dashboard username; when set, stage 1 (username+password) is required
    /// before the TOTP stage.
    #[serde(default)]
    pub username: String,
    /// Plaintext password (config file is user-private). Prefer password_sha256.
    #[serde(default)]
    pub password: String,
    /// SHA-256 hex of the password; takes precedence over `password`.
    #[serde(default)]
    pub password_sha256: String,
}

/// First-run credentials, stored separately from tunnel.toml so the setup
/// flow can create them without touching the user's tunnel config.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AuthFile {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_sha256: String,
    #[serde(default)]
    pub totp_secret: String,
}

impl AuthFile {
    pub fn path() -> std::path::PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        std::path::Path::new(&home).join(".config/gntl-tunnel.auth")
    }
    pub fn load() -> Option<Self> {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| toml::from_str::<Self>(&s).ok())
    }
    pub fn save(&self) -> std::io::Result<()> {
        let p = Self::path();
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&p, toml::to_string_pretty(self).unwrap_or_default())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}
