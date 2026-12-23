//! TLS inspection: handshake, negotiated version/cipher and the server's
//! certificate chain.
//!
//! The handshake always completes so the certificate can be inspected, but
//! the *real* trust decision of the operating system's certificate store is
//! recorded (`TlsInfo::trust`). Only an optional `GET /` is sent afterwards.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;

use super::starttls::Endpoint;

/// Why the OS does not trust the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum TrustProblem {
    /// Not issued by a trusted CA (typical for self-signed device certificates).
    UnknownIssuer,
    Expired,
    NotYetValid,
    /// Valid, but not for the name/IP we connected to.
    NameMismatch,
    Revoked,
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub subject: String,
    pub common_name: Option<String>,
    pub issuer: String,
    /// DNS names and IP addresses from the Subject Alternative Name extension.
    pub subject_alt_names: Vec<String>,
    pub not_before_ms: f64,
    pub not_after_ms: f64,
    /// Days until expiry (negative = already expired).
    pub days_left: i32,
    pub expired: bool,
    pub self_signed: bool,
    pub signature_algorithm: String,
    /// e.g. "RSA 2048" or "EC 256".
    pub public_key: String,
    pub serial: String,
    pub sha256_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TlsInfo {
    /// "TLS 1.3" / "TLS 1.2".
    pub version: String,
    pub cipher_suite: String,
    pub chain_length: u32,
    pub certificate: Option<CertificateInfo>,
    /// `None` = trusted by the operating system.
    pub trust_problem: Option<TrustProblem>,
    /// Outdated protocol versions the server also accepts ("TLS 1.0",
    /// "TLS 1.1", "SSL 3.0"), found by the legacy ClientHello probe.
    #[serde(default)]
    pub legacy_versions: Vec<String>,
    /// Weak cipher suites the server accepts (RC4, DES, 3DES, EXPORT, NULL).
    #[serde(default)]
    pub weak_ciphers: Vec<String>,
}

fn trust_problem(err: &rustls::Error) -> TrustProblem {
    match err {
        rustls::Error::InvalidCertificate(cert) => match cert {
            CertificateError::UnknownIssuer => TrustProblem::UnknownIssuer,
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                TrustProblem::Expired
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                TrustProblem::NotYetValid
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                TrustProblem::NameMismatch
            }
            CertificateError::Revoked => TrustProblem::Revoked,
            _ => TrustProblem::Other,
        },
        _ => TrustProblem::Other,
    }
}

/// Records the platform verifier's verdict but lets the handshake finish.
#[derive(Debug)]
struct InspectingVerifier {
    inner: rustls_platform_verifier::Verifier,
    provider: Arc<CryptoProvider>,
    verdict: Mutex<Option<TrustProblem>>,
}

impl ServerCertVerifier for InspectingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .err()
            .map(|e| trust_problem(&e));
        if let Ok(mut slot) = self.verdict.lock() {
            *slot = verdict;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Operating systems word "not trusted" differently: macOS reports a
/// self-signed certificate as a generic error, Windows as an unknown issuer.
/// A self-signed certificate with a generic verdict is an unknown issuer.
pub fn normalize_trust(
    problem: Option<TrustProblem>,
    certificate: Option<&CertificateInfo>,
) -> Option<TrustProblem> {
    match problem {
        Some(TrustProblem::Other) if certificate.is_some_and(|c| c.self_signed) => {
            Some(TrustProblem::UnknownIssuer)
        }
        other => other,
    }
}

/// The OS certificate store's verdict on a chain we obtained without rustls
/// (legacy handshake): `None` = trusted.
pub async fn verify_chain(
    chain: Vec<Vec<u8>>,
    server_name: Option<String>,
    ip: std::net::IpAddr,
) -> Option<TrustProblem> {
    // The platform verifier may block (OS APIs, revocation checks).
    tokio::task::spawn_blocking(move || {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let Ok(verifier) = rustls_platform_verifier::Verifier::new(provider) else {
            return Some(TrustProblem::Other);
        };
        let mut certs = chain.into_iter().map(CertificateDer::from);
        let end_entity = certs.next()?;
        let intermediates: Vec<CertificateDer<'static>> = certs.collect();
        let name = match server_name.and_then(|n| ServerName::try_from(n).ok()) {
            Some(name) => name,
            None => ServerName::IpAddress(ip.into()),
        };
        verifier
            .verify_server_cert(&end_entity, &intermediates, &name, &[], UnixTime::now())
            .err()
            .map(|e| trust_problem(&e))
    })
    .await
    .unwrap_or(Some(TrustProblem::Other))
}

fn now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0)
}

/// Parse the interesting fields of a DER certificate.
pub fn parse_certificate(der: &[u8]) -> Option<CertificateInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let not_before_ms = cert.validity().not_before.timestamp() as f64 * 1000.0;
    let not_after_ms = cert.validity().not_after.timestamp() as f64 * 1000.0;
    let now = now_ms();
    let days_left = ((not_after_ms - now) / 86_400_000.0).floor() as i32;

    let subject_alt_names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some((*dns).to_owned()),
                    GeneralName::IPAddress(bytes) => match bytes.len() {
                        4 => <[u8; 4]>::try_from(*bytes)
                            .ok()
                            .map(|b| std::net::Ipv4Addr::from(b).to_string()),
                        16 => <[u8; 16]>::try_from(*bytes)
                            .ok()
                            .map(|b| std::net::Ipv6Addr::from(b).to_string()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let public_key = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
        Ok(PublicKey::EC(ec)) => format!("EC {}", ec.key_size()),
        Ok(PublicKey::DSA(_)) => "DSA".to_owned(),
        _ => "unknown".to_owned(),
    };
    let signature_algorithm = x509_parser::objects::oid2sn(
        &cert.signature_algorithm.algorithm,
        x509_parser::objects::oid_registry(),
    )
    .map(str::to_owned)
    .unwrap_or_else(|_| cert.signature_algorithm.algorithm.to_id_string());

    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let sha256_fingerprint = digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Some(CertificateInfo {
        subject: cert.subject().to_string(),
        common_name: cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned),
        issuer: cert.issuer().to_string(),
        subject_alt_names,
        not_before_ms,
        not_after_ms,
        days_left,
        expired: not_after_ms < now,
        self_signed: cert.subject() == cert.issuer(),
        signature_algorithm,
        public_key,
        serial: cert.raw_serial_as_string(),
        sha256_fingerprint,
    })
}

/// Connect to `endpoint` (with STARTTLS where needed) and complete a TLS
/// handshake. `server_name` is used for SNI and name checks; without it the
/// IP address is used.
pub async fn handshake(
    endpoint: Endpoint,
    server_name: Option<&str>,
    timeout: Duration,
) -> Option<(TlsInfo, TlsStream<TcpStream>)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(InspectingVerifier {
        inner: rustls_platform_verifier::Verifier::new(provider.clone()).ok()?,
        provider: provider.clone(),
        verdict: Mutex::new(None),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();

    let name = match server_name.and_then(|n| ServerName::try_from(n.to_owned()).ok()) {
        Some(name) => name,
        None => ServerName::IpAddress(endpoint.addr.ip().into()),
    };
    let connector = TlsConnector::from(Arc::new(config));
    let stream = tokio::time::timeout(timeout, async {
        let tcp = endpoint.connect().await?;
        connector.connect(name, tcp).await.ok()
    })
    .await
    .ok()??;

    let (_, conn) = stream.get_ref();
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_owned(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_owned(),
        Some(other) => format!("{other:?}"),
        None => "unknown".to_owned(),
    };
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_default();
    let chain = conn.peer_certificates().unwrap_or_default();
    let certificate = chain.first().and_then(|der| parse_certificate(der));
    let trust_problem = normalize_trust(
        verifier.verdict.lock().ok().and_then(|v| *v),
        certificate.as_ref(),
    );

    let info = TlsInfo {
        version,
        cipher_suite,
        chain_length: u32::try_from(chain.len()).unwrap_or(u32::MAX),
        certificate,
        trust_problem,
        legacy_versions: Vec::new(),
        weak_ciphers: Vec::new(),
    };
    Some((info, stream))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::SocketAddr;

    use rcgen::{CertificateParams, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::PrivateKeyDer;

    use super::*;
    use crate::portscan::starttls::tests::{Script, speak};

    /// Local TLS server with a fresh self-signed certificate for
    /// `netscope.test`; answers every request with a small HTTP response.
    pub(crate) async fn tls_server(http_response: &'static str) -> SocketAddr {
        starttls_server(None, Duration::ZERO, http_response).await
    }

    /// The same behind a plain-text dialog (greeting, script, last command)
    /// that starts after `delay`.
    pub(crate) async fn starttls_server(
        plain: Option<(&'static str, Script, &'static str)>,
        delay: Duration,
        response: &'static str,
    ) -> SocketAddr {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["netscope.test".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "netscope.test");
        let cert = params.self_signed(&key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    if let Some((greeting, script, then_tls)) = plain
                        && !speak(&mut tcp, greeting, script, then_tls).await
                    {
                        return;
                    }
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 1024];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls.write_all(response.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn inspects_a_self_signed_certificate() {
        let addr = tls_server("HTTP/1.1 200 OK\r\n\r\n").await;
        let (info, _stream) = handshake(addr.into(), Some("netscope.test"), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(info.version.starts_with("TLS 1."));
        assert!(!info.cipher_suite.is_empty());
        assert_eq!(info.chain_length, 1);
        assert_eq!(info.trust_problem, Some(TrustProblem::UnknownIssuer));

        let cert = info.certificate.unwrap();
        assert_eq!(cert.common_name.as_deref(), Some("netscope.test"));
        assert!(cert.self_signed);
        assert!(!cert.expired);
        assert!(cert.days_left > 300);
        assert_eq!(cert.subject_alt_names, vec!["netscope.test".to_string()]);
        assert!(cert.public_key.starts_with("EC") || cert.public_key.starts_with("RSA"));
        assert_eq!(cert.sha256_fingerprint.len(), 32 * 3 - 1);
    }

    #[tokio::test]
    async fn plain_tcp_server_is_not_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            }
        });
        assert!(
            handshake(addr.into(), None, Duration::from_secs(2))
                .await
                .is_none()
        );
    }

    #[test]
    fn generic_verdict_on_self_signed_means_unknown_issuer() {
        let der = rcgen::CertificateParams::new(vec!["x.test".to_string()])
            .unwrap()
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap();
        let cert = parse_certificate(der.der()).unwrap();
        assert!(cert.self_signed);
        assert_eq!(
            normalize_trust(Some(TrustProblem::Other), Some(&cert)),
            Some(TrustProblem::UnknownIssuer)
        );
        assert_eq!(
            normalize_trust(Some(TrustProblem::Expired), Some(&cert)),
            Some(TrustProblem::Expired)
        );
        assert_eq!(
            normalize_trust(Some(TrustProblem::Other), None),
            Some(TrustProblem::Other)
        );
        assert_eq!(normalize_trust(None, Some(&cert)), None);
    }

    #[test]
    fn maps_rustls_errors_to_trust_problems() {
        let e = rustls::Error::InvalidCertificate(CertificateError::Expired);
        assert_eq!(trust_problem(&e), TrustProblem::Expired);
        let e = rustls::Error::InvalidCertificate(CertificateError::NotValidForName);
        assert_eq!(trust_problem(&e), TrustProblem::NameMismatch);
        assert_eq!(
            trust_problem(&rustls::Error::HandshakeNotComplete),
            TrustProblem::Other
        );
    }
}
