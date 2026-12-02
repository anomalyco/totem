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
//! certificate, while still verifying TLS 1.2 / TLS 1.3 handshake signatures so
//! the peer must prove possession of the pinned certificate's private key.

use std::sync::Arc;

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
        verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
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
