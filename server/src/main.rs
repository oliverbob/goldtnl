//! sophia-frps — our own frp-compatible tunnel server.
//!
//! Usage: sophia-frps [--config frps.toml]
//!
//! Config (TOML):
//!   bind_addr = "127.0.0.1"
//!   bind_port = 7500
//!   vhost_port = 7501
//!   token = "..."

mod crypto;
mod server;
mod wire;

use anyhow::{Context, Result};

#[derive(serde::Deserialize)]
struct FileCfg {
    #[serde(default = "def_addr")]
    bind_addr: String,
    bind_port: u16,
    #[serde(default = "def_vhost")]
    vhost_port: u16,
    #[serde(default = "def_proxy_bind")]
    proxy_bind: String,
    token: String,
}

fn def_proxy_bind() -> String {
    "127.0.0.1".into()
}

fn def_addr() -> String {
    "127.0.0.1".into()
}
fn def_vhost() -> u16 {
    7501
}

fn main() -> Result<()> {
    // rustls needs an explicit provider when several crypto backends are in
    // the dependency graph (tokio-rustls + direct rustls use).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut config_path = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => {
                config_path = Some(
                    args.next()
                        .context("--config needs a value")?,
                );
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    let path = config_path.unwrap_or_else(|| "frps.toml".into());
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {path}"))?;
    let fc: FileCfg = toml::from_str(&raw).with_context(|| format!("parsing {path}"))?;

    // Self-signed cert so stock TLS clients (verify-off, like frpc) connect.
    // Strong mode: pin the cert SHA-256 printed here in the client config.
    let (tls, cert_fingerprint) = build_tls()?;

    let cfg = server::Config {
        bind_addr: fc.bind_addr,
        bind_port: fc.bind_port,
        vhost_port: fc.vhost_port,
        proxy_bind: fc.proxy_bind,
        token: fc.token,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(server::run(cfg, tls))
}

fn build_tls() -> Result<(
    Option<std::sync::Arc<tokio_rustls::TlsAcceptor>>,
    Option<String>,
)> {
    let certified = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "silverqueen.pro".to_string(),
    ])?;
    let cert_der =
        rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key_pem = certified.key_pair.serialize_der();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pem)
        .map_err(|e| anyhow::anyhow!("private key der: {e}"))?;
    let fingerprint = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(cert_der.as_ref());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    eprintln!("[gntl-server] tls cert sha256 (pin this in clients): {fingerprint}");
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)?;
    Ok((Some(std::sync::Arc::new(tokio_rustls::TlsAcceptor::from(
        std::sync::Arc::new(cfg),
    ))), Some(fingerprint)))
}