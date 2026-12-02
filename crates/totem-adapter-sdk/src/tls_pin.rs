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
pub(crate) struct PinnedBridgeCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pinned_ders: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
}

impl PinnedBridgeCertVerifier {
    pub(crate) fn new(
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

fn verify_pinned_spki_signature(
    cert_der: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    sig: &[u8],
) -> Result<HandshakeSignatureValid, ()> {
    let spki_key = extract_spki_public_key_bytes(cert_der).ok_or(())?;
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
        _ => return Err(()),
    };
    UnparsedPublicKey::new(alg, spki_key)
        .verify(message, sig)
        .map_err(|_| ())?;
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
    use super::*;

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
}
