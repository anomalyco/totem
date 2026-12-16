use std::{path::Path as FsPath, sync::Arc};
use wrath_adapter_sdk::tls_pin::PinnedBridgeCertVerifier;
/// Builds the broker TLS configuration from a pinned CA PEM or the explicit insecure opt-out.
///
/// A pinned certificate uses [`PinnedBridgeCertVerifier`], which runs standard WebPKI against
/// the pinned root and falls back only to an exact DER match for the printer's self-signed
/// certificate. Accepting any certificate is reachable only through `tls_insecure = true`.
/// The printer's TLS settings, and for a certificate pinned on first use, the flag its
/// verifier raises when the printer shows any other certificate.
pub(super) type BrokerTls = (
    Arc<rustls::ClientConfig>,
    Option<Arc<std::sync::atomic::AtomicBool>>,
);

pub(super) fn broker_tls_config(
    insecure: bool,
    pinned_ca_pem_path: Option<&FsPath>,
    pinned_cert_sha256: Option<&str>,
) -> Result<BrokerTls, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?;
    if let Some(pin) = pinned_cert_sha256 {
        let verifier =
            wrath_adapter_sdk::tls_pin::FingerprintPinVerifier::new(pin, Arc::clone(&provider))
                .map_err(|err| err.to_string())?;
        let changed = verifier.mismatch_seen();
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        return Ok((Arc::new(config), Some(changed)));
    }
    let config = if let Some(path) = pinned_ca_pem_path {
        let pem = std::fs::read(path)
            .map_err(|err| format!("could not read pinned CA PEM '{}': {err}", path.display()))?;
        let mut cursor = std::io::Cursor::new(pem.as_slice());
        let pinned_ders: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| format!("could not parse pinned CA PEM: {err}"))?;
        if pinned_ders.is_empty() {
            return Err("pinned CA PEM contained zero certificates".to_string());
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in &pinned_ders {
            roots
                .add(cert.clone())
                .map_err(|err| format!("could not add pinned CA certificate: {err}"))?;
        }
        let verifier = PinnedBridgeCertVerifier::new(roots, pinned_ders, provider)
            .map_err(|err| err.to_string())?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    } else if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertificate { provider }))
            .with_no_client_auth()
    } else {
        return Err(
            "TLS requires pinned_ca_pem_path or the explicit opt-out tls_insecure = true"
                .to_string(),
        );
    };
    Ok((Arc::new(config), None))
}

/// A certificate verifier that accepts the printer's self-signed certificate.
#[derive(Debug)]
struct AcceptAnyServerCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) fn console(item: &serde_json::Value) -> Result<rustls::ClientConfig, String> {
    let pem = item["pinned_ca_pem"]
        .as_str()
        .ok_or("UniFi console certificate is not pinned")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    let certs = rustls_pemfile::certs(&mut pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    for cert in &certs {
        roots.add(cert.clone()).map_err(|e| e.to_string())?;
    }
    let verifier =
        PinnedBridgeCertVerifier::new(roots, certs, provider.clone()).map_err(|e| e.to_string())?;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}
