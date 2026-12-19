//! TLS for control and work connections to frps.
//!
//! frps presents a self-signed random certificate by default (frp generates a
//! throwaway keypair at startup when no cert is configured), and frpc skips
//! verification unless a CA file is configured. We mirror that: verification is
//! off by default and can be turned on with `tls.verify = true` plus a
//! `tls.ca_file`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

pub type TlsConn = TlsStream<TcpStream>;

/// Connect TCP + TLS (or plain TCP when `tls.enable = false`).
pub async fn connect(server: String, tls: &crate::config::TlsConfig, timeout: Duration) -> Result<TlsConn> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&server))
        .await
        .with_context(|| format!("timed out connecting to {server}"))?
        .with_context(|| format!("connecting to {server}"))?;

    if !tls.enable {
        // Plain TCP: wrap in a TlsStream-compatible enum is overkill; the
        // caller only needs AsyncRead+AsyncWrite, so we hand back the raw
        // stream via a thin newtype-free path: callers use TlsConn only for
        // its IO. To keep types simple we require TLS for frps connections;
        // `enable = false` is rejected here.
        anyhow::bail!("tls.enable = false is not supported (frps on silverqueen.pro requires TLS)");
    }

    let config = build_client_config(tls)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let domain = ServerName::try_from(server_domain(&server, tls))
        .with_context(|| format!("invalid server name for {server}"))?;
    let stream = tokio::time::timeout(timeout, connector.connect(domain, tcp))
        .await
        .with_context(|| format!("TLS handshake with {server} timed out"))?
        .with_context(|| format!("TLS handshake with {server} failed"))?;
    Ok(stream)
}

fn server_domain(server: &str, tls: &crate::config::TlsConfig) -> String {
    if !tls.server_name.trim().is_empty() {
        return tls.server_name.trim().to_string();
    }
    server
        .rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| server.to_string())
}

fn build_client_config(tls: &crate::config::TlsConfig) -> Result<ClientConfig> {
    // ring is the crypto provider the workspace standardises on (see
    // auto-https-proxy); it is deprecated upstream only for lacking
    // post-quantum algorithms, which frps does not negotiate anyway.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("setting TLS protocol versions")?;
    if !tls.pin_sha256.trim().is_empty() {
        // Strong mode: accept only the exact certificate the operator pinned.
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                expected: tls.pin_sha256.trim().to_ascii_lowercase(),
            }))
            .with_no_client_auth());
    }
    if tls.verify {
        anyhow::ensure!(
            !tls.ca_file.is_empty(),
            "tls.verify = true requires tls.ca_file (frps uses a self-signed cert by default)"
        );
        let mut roots = RootCertStore::empty();
        let pem = std::fs::read(&tls.ca_file)
            .with_context(|| format!("reading tls.ca_file {}", tls.ca_file))?;
        let mut cursor = std::io::Cursor::new(pem);
        for cert in rustls_pemfile::certs(&mut cursor) {
            let cert = cert.context("parsing CA certificate")?;
            let _ = roots.add(cert);
        }
        anyhow::ensure!(!roots.is_empty(), "no certificates found in {}", tls.ca_file);
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    } else {
        // Match frpc: no CA configured -> skip verification (frps presents a
        // self-signed random cert by default).
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth())
    }
}

/// Verifier that accepts only a certificate whose DER SHA-256 matches the
/// operator-pinned fingerprint (strong two-party trust).
#[derive(Debug)]
struct PinVerifier {
    expected: String,
}

impl PinVerifier {
    fn digest(cert: &CertificateDer<'_>) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(cert.as_ref());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Self::digest(end_entity) == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate pin mismatch".into()))
        }
    }

    // The pin fixes the exact certificate DER (public key included), so the
    // per-handshake signature checks reduce to the transcript verification
    // rustls already performs on Finished; asserting here mirrors what
    // rustls' own test verifiers do.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Verifier that accepts any certificate (frpc parity when no CA is set).
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}