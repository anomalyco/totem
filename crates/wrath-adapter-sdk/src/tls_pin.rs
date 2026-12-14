//! Pinned-certificate TLS verifier for local IoT bridges.
//!
//! Many real LAN smart-home bridges (e.g. Philips Hue Bridge v2, Lutron Caseta
//! SmartBridge 2) present self-signed certificates that either set
//! `BasicConstraints: CA:TRUE` on the TLS leaf (`CaUsedAsEndEntity`) or omit an
//! IP Subject Alternative Name when addressed by LAN IP.
//!
//! [`PinnedBridgeCertVerifier`] first runs standard `WebPkiServerVerifier`
//! validation against the pinned root store; if that rejects an embedded-bridge
//! quirk, it accepts **only** an exact DER byte match against an operator-pinned
//! certificate, and verifies the TLS 1.2 / TLS 1.3 handshake signature directly
//! against that certificate's `SubjectPublicKeyInfo` using `ring` so the peer
//! must still prove possession of the pinned certificate's private key.

use std::sync::Arc;

use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::error::{SdkError, SdkResult};

/// Verifies a local bridge certificate via standard WebPKI against `roots`, falling
/// back strictly to exact DER pinning against `pinned_ders` for self-signed LAN
/// bridge certificates that fail WebPKI's CA-as-end-entity or IP-SAN rules.
#[derive(Debug)]
pub struct PinnedBridgeCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pinned_ders: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
}

impl PinnedBridgeCertVerifier {
    /// Builds a verifier over `roots` that additionally accepts an exact DER match for one of
    /// `pinned_ders`, for a local bridge whose self-signed certificate fails WebPKI.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Tls`] if the WebPKI verifier cannot be constructed.
    pub fn new(
        roots: RootCertStore,
        pinned_ders: Vec<CertificateDer<'static>>,
        provider: Arc<CryptoProvider>,
    ) -> SdkResult<Self> {
        let inner = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| SdkError::Tls(format!("failed to construct pinned cert verifier: {e}")))?;
        Ok(Self {
            inner,
            pinned_ders,
            provider,
        })
    }

    fn matches_pinned_der(&self, candidate: &[u8]) -> bool {
        self.pinned_ders.iter().any(|pinned| {
            let expected = pinned.as_ref();
            if expected.len() != candidate.len() {
                return false;
            }
            let mut diff = 0u8;
            for (&a, &b) in expected.iter().zip(candidate.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        })
    }
}

impl ServerCertVerifier for PinnedBridgeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(ok) => Ok(ok),
            Err(err) => {
                if self.matches_pinned_der(end_entity.as_ref()) {
                    Ok(ServerCertVerified::assertion())
                } else {
                    tracing::warn!(
                        peer_len = end_entity.as_ref().len(),
                        pinned_count = self.pinned_ders.len(),
                        error = %err,
                        "pinned bridge cert verifier rejected non-matching end_entity"
                    );
                    Err(err)
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) if self.matches_pinned_der(cert.as_ref()) => {
                verify_pinned_spki_signature(cert.as_ref(), dss.scheme, message, dss.signature())
                    .map_err(|reason| {
                        tracing::warn!(
                            scheme = ?dss.scheme,
                            reason,
                            "pinned SPKI TLS 1.2 signature fallback failed"
                        );
                        err
                    })
            }
            Err(err) => Err(err),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) if self.matches_pinned_der(cert.as_ref()) => {
                // RFC 8446 Section 4.4.3 CertificateVerify signed content.
                let mut content = Vec::with_capacity(64 + 34 + message.len());
                content.extend_from_slice(&[0x20u8; 64]);
                content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                content.extend_from_slice(message);
                verify_pinned_spki_signature(cert.as_ref(), dss.scheme, &content, dss.signature())
                    .map_err(|_| err)
            }
            Err(err) => Err(err),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What a connection refused by [`FingerprintPinVerifier`] says, in plain words.
pub const CERTIFICATE_CHANGED: &str =
    "the device presented a different certificate from the one the hub saved when it was added";

/// Lower-case hexadecimal SHA-256 of a DER certificate: the pin a hub saves on first use.
pub fn certificate_fingerprint(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `text` is a certificate fingerprint as [`certificate_fingerprint`] writes it.
pub fn is_certificate_fingerprint(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Accepts only the one certificate whose fingerprint was saved on first use, and still checks
/// that the device proves it holds that certificate's key. Anything else is refused with
/// [`CERTIFICATE_CHANGED`], and [`FingerprintPinVerifier::mismatch_seen`] turns true so the
/// caller can say so plainly.
#[derive(Debug)]
pub struct FingerprintPinVerifier {
    fingerprint: String,
    provider: Arc<CryptoProvider>,
    mismatch: Arc<std::sync::atomic::AtomicBool>,
}

impl FingerprintPinVerifier {
    /// A verifier pinned to `fingerprint` (see [`certificate_fingerprint`]).
    ///
    /// # Errors
    ///
    /// [`SdkError::Tls`] when `fingerprint` is not one.
    pub fn new(fingerprint: &str, provider: Arc<CryptoProvider>) -> SdkResult<Self> {
        let fingerprint = fingerprint.trim().to_ascii_lowercase();
        if !is_certificate_fingerprint(&fingerprint) {
            return Err(SdkError::Tls(
                "a saved certificate pin must be 64 hexadecimal characters".to_string(),
            ));
        }
        Ok(Self {
            fingerprint,
            provider,
            mismatch: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Set once a device presented any other certificate.
    pub fn mismatch_seen(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.mismatch)
    }

    fn matches(&self, der: &[u8]) -> bool {
        let seen = certificate_fingerprint(der);
        let mut diff = 0u8;
        for (a, b) in seen.bytes().zip(self.fingerprint.bytes()) {
            diff |= a ^ b;
        }
        diff == 0 && seen.len() == self.fingerprint.len()
    }
}

impl ServerCertVerifier for FingerprintPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if self.matches(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            self.mismatch
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Err(TlsError::General(CERTIFICATE_CHANGED.to_string()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) if self.matches(cert.as_ref()) => {
                verify_pinned_spki_signature(cert.as_ref(), dss.scheme, message, dss.signature())
                    .map_err(|_| err)
            }
            Err(err) => Err(err),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) if self.matches(cert.as_ref()) => {
                let mut content = Vec::with_capacity(64 + 34 + message.len());
                content.extend_from_slice(&[0x20u8; 64]);
                content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                content.extend_from_slice(message);
                verify_pinned_spki_signature(cert.as_ref(), dss.scheme, &content, dss.signature())
                    .map_err(|_| err)
            }
            Err(err) => Err(err),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn verify_pinned_spki_signature(
    cert_der: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    sig: &[u8],
) -> Result<HandshakeSignatureValid, &'static str> {
    let spki_key = extract_spki_public_key_bytes(cert_der).ok_or("spki_extract_failed")?;
    let alg: &'static dyn VerificationAlgorithm = match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &signature::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ED25519 => &signature::ED25519,
        _ => return Err("unsupported_scheme"),
    };
    UnparsedPublicKey::new(alg, spki_key)
        .verify(message, sig)
        .map_err(|_| "ring_verify_failed")?;
    Ok(HandshakeSignatureValid::assertion())
}

/// Minimal strict DER TLV reader returning `(tag, value_slice, remainder)`.
fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Extracts the raw `subjectPublicKey` BIT STRING payload bytes from a DER X.509 certificate.
fn extract_spki_public_key_bytes(cert_der: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (0x30, cert_body, _) = read_der_tlv(cert_der)? else {
        return None;
    };
    // tbsCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
    let (0x30, mut tbs, _) = read_der_tlv(cert_body)? else {
        return None;
    };
    // Optional explicit [0] version tag (0xA0)
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // subjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (0x30, spki_body, _) = read_der_tlv(tbs)? else {
        return None;
    };
    let (_, _, rest) = read_der_tlv(spki_body)?;
    let (0x03, bit_string, _) = read_der_tlv(rest)? else {
        return None;
    };
    // First byte of BIT STRING is unused-bit count; must be 0 for X.509 public keys.
    let (&unused_bits, key_bytes) = bit_string.split_first()?;
    if unused_bits != 0 {
        return None;
    }
    Some(key_bytes)
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_fingerprint_is_the_lowercase_sha256_of_the_certificate() {
        let fingerprint = certificate_fingerprint(b"abc");
        assert_eq!(
            fingerprint,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_certificate_fingerprint(&fingerprint));
        assert!(!is_certificate_fingerprint(&fingerprint.to_ascii_uppercase()));
        assert!(!is_certificate_fingerprint("abc"));
    }

    #[test]
    fn only_the_saved_certificate_is_accepted() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            FingerprintPinVerifier::new(&certificate_fingerprint(b"printer-one"), provider).unwrap();
        let name = ServerName::try_from("printer.local").unwrap();
        let now = UnixTime::now();
        let one = CertificateDer::from(b"printer-one".to_vec());
        let other = CertificateDer::from(b"printer-two".to_vec());
        assert!(verifier.verify_server_cert(&one, &[], &name, &[], now).is_ok());
        assert!(!verifier.mismatch_seen().load(std::sync::atomic::Ordering::SeqCst));
        let refused = verifier.verify_server_cert(&other, &[], &name, &[], now).unwrap_err();
        assert_eq!(refused, TlsError::General(CERTIFICATE_CHANGED.to_string()));
        assert!(verifier.mismatch_seen().load(std::sync::atomic::Ordering::SeqCst));
        assert!(FingerprintPinVerifier::new("not-a-pin", Arc::new(rustls::crypto::ring::default_provider())).is_err());
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn extracts_spki_bytes_from_ca_self_signed_cert() {
        let mut params = rcgen::CertificateParams::new(vec!["bridge.local".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let spki = extract_spki_public_key_bytes(cert.der().as_ref())
            .expect("should extract SPKI public key bytes");
        assert!(!spki.is_empty());
    }

    #[tokio::test]
    async fn tls12_handshake_succeeds_against_ca_as_end_entity_pinned_bridge_cert() {
        let mut params = rcgen::CertificateParams::new(vec!["SmartBridge1234".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem().into_bytes();
        let cert_der = cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            tls.write_all(b"ok").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let tls_cfg = crate::tcp_json::TlsConnectorConfig::new(addr.to_string(), "SmartBridge1234")
            .pin_only_custom_ca(cert_pem);
        let connector = crate::tcp_json::TlsConnector::new(tls_cfg).unwrap();
        let mut stream = crate::tcp_json::StreamConnector::connect(&connector)
            .await
            .expect("TLS 1.2 handshake with pinned CA:TRUE bridge cert must succeed");
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        srv.await.unwrap();
    }
}
