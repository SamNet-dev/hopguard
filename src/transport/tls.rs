use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{client::TlsStream, TlsConnector};

static CLIENT_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = default_provider().install_default();
}

#[derive(Debug)]
struct PskVerifiedCertVerifier(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for PskVerifiedCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Channel-bound inside TLS via SHA-256(peer_cert_der) fed into mutual PSK HMAC.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[allow(deprecated)]
pub fn build_server_tls_config(sni: &str) -> Result<(ServerConfig, [u8; 32])> {
    install_crypto_provider();
    let certified = rcgen::generate_simple_self_signed(vec![sni.to_string()])
        .context("failed generating self-signed certificate")?;
    let cert_bytes = certified.cert.der().to_vec();
    let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    let cert_der = CertificateDer::from(cert_bytes);
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    let cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .context("failed setting TLS versions")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .context("failed building rustls ServerConfig")?;
    Ok((cfg, cert_hash))
}

#[allow(deprecated)]
pub fn get_client_tls_config() -> Arc<ClientConfig> {
    CLIENT_TLS_CONFIG
        .get_or_init(|| {
            install_crypto_provider();
            let provider = Arc::new(default_provider());
            let algos = provider.signature_verification_algorithms;
            let verifier = Arc::new(PskVerifiedCertVerifier(algos));
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("valid default TLS versions")
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            Arc::new(cfg)
        })
        .clone()
}

pub async fn connect_tls<S>(stream: S, sni: &str) -> Result<(TlsStream<S>, [u8; 32])>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let connector = TlsConnector::from(get_client_tls_config());
    let server_name = ServerName::try_from(sni.to_string()).context("invalid SNI server name")?;
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .context("TLS handshake failed")?;
    let cert_hash = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| -> [u8; 32] { Sha256::digest(cert.as_ref()).into() })
        .context("missing peer TLS certificate for channel binding")?;
    Ok((tls_stream, cert_hash))
}
