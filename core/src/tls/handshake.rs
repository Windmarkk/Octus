//! `tokio-rustls` tabanlı TLS 1.2 / 1.3 el sıkışması ve ham sertifika zinciri yakalama.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, ProtocolVersion, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::TlsError;
use crate::error::CoreError;
use crate::ratelimit::Throttle;

/// Saf Rust + sıfır CMake/OpenSSL bağımlılığı için bilinçli olarak `ring` seçildi.
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    ring::default_provider()
}

#[derive(Debug)]
struct InspectCertVerifier {
    captured: Arc<Mutex<Option<Vec<CertificateDer<'static>>>>>,
    schemes: Vec<SignatureScheme>,
}

impl InspectCertVerifier {
    fn new(captured: Arc<Mutex<Option<Vec<CertificateDer<'static>>>>>) -> Self {
        let schemes = ring_provider()
            .signature_verification_algorithms
            .supported_schemes();
        Self { captured, schemes }
    }
}

impl ServerCertVerifier for InspectCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.clone().into_owned());
        for cert in intermediates {
            chain.push(cert.clone().into_owned());
        }
        if let Ok(mut guard) = self.captured.lock() {
            *guard = Some(chain);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[derive(Debug)]
pub struct HandshakeData {
    pub version: String,
    pub cipher: String,
    pub weak_cipher: bool,
    pub alpn: Option<String>,
    pub certs: Vec<CertificateDer<'static>>,
}

#[derive(Debug)]
pub enum HandshakeOutcome {
    Audited(HandshakeData),
    NonTls,
    Unreachable,
}

fn format_version(v: Option<ProtocolVersion>) -> String {
    match v {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".into(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".into(),
        Some(ProtocolVersion::TLSv1_1) => "TLSv1.1".into(),
        Some(ProtocolVersion::TLSv1_0) => "TLSv1.0".into(),
        Some(other) => format!("{other:?}"),
        None => "unknown".into(),
    }
}

/// Zayıf şifre takımı kontrolü (NULL, EXPORT, RC4, 3DES, DES, ANON, MD5, CBC veya PFS'siz statik RSA).
pub fn is_weak_cipher(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    for pat in ["NULL", "EXPORT", "RC4", "3DES", "_DES_", "ANON", "MD5", "_CBC_"] {
        if upper.contains(pat) {
            return true;
        }
    }
    upper.starts_with("TLS_RSA_WITH_")
}

pub async fn connect(
    addr: SocketAddr,
    sni: Option<&str>,
    throttle: &Throttle,
) -> Result<HandshakeOutcome, CoreError> {
    let _permit = throttle.acquire().await?;
    let limit = throttle.timeout();
    let Ok(Ok(stream)) = timeout(limit, TcpStream::connect(addr)).await else {
        return Ok(HandshakeOutcome::Unreachable);
    };

    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(InspectCertVerifier::new(Arc::clone(&captured)));
    let provider = Arc::new(ring_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let server_name = match sni {
        Some(host) => ServerName::try_from(host.to_string())
            .map_err(|_| TlsError::Config(format!("geçersiz SNI: '{host}'")))?,
        None => ServerName::IpAddress(addr.ip().into()),
    };

    let connector = TlsConnector::from(Arc::new(cfg));
    let Ok(Ok(tls_stream)) = timeout(limit, connector.connect(server_name, stream)).await else {
        return Ok(HandshakeOutcome::NonTls);
    };

    let (_, conn) = tls_stream.get_ref();
    let version = format_version(conn.protocol_version());
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "unknown".into());
    let weak_cipher = is_weak_cipher(&cipher);
    let alpn = conn
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned());
    let certs = captured
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .unwrap_or_default();

    Ok(HandshakeOutcome::Audited(HandshakeData {
        version,
        cipher,
        weak_cipher,
        alpn,
        certs,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cipher_strength_classification() {
        assert!(is_weak_cipher("TLS_RSA_WITH_RC4_128_SHA"));
        assert!(is_weak_cipher("TLS_RSA_WITH_3DES_EDE_CBC_SHA"));
        assert!(is_weak_cipher("TLS_RSA_WITH_AES_128_CBC_SHA"));
        assert!(is_weak_cipher("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"));
        assert!(!is_weak_cipher("TLS13_AES_256_GCM_SHA384"));
        assert!(!is_weak_cipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
    }
}
