//! Trust on first use for devices whose maker's certificate authority the hub has no copy of.
//!
//! When such a device (a Bambu Lab printer or UniFi console) is added from the app, the hub connects to it once,
//! on the home network, and saves the certificate or its SHA-256 fingerprint with the device's
//! settings. From then on only that certificate is accepted
//! (`wrath_adapter_sdk::tls_pin::FingerprintPinVerifier`); a device that shows another one is
//! refused with a plain message. Changing a device's other settings keeps its pin; a device
//! added again (or at a new address) is learned again.

use std::io::Cursor;
use std::time::Duration;

use async_trait::async_trait;
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::tcp_json::{capture_presented_certificate, TlsConnectorConfig};
use wrath_adapter_sdk::tls_pin::certificate_fingerprint;

/// How long the one learning handshake may take.
const LEARN_TIMEOUT: Duration = Duration::from_secs(5);

/// Learns the fingerprint of the certificate a device presents.
#[async_trait]
pub trait CertificateLearner: Send + Sync {
    /// The SHA-256 fingerprint of the certificate the device at `host:port` presents, reached
    /// only within `allowed_cidrs`. The error is for logs, not for people.
    async fn learn(&self, host: &str, port: u16, allowed_cidrs: &[String]) -> Result<String, String> {
        let pem = self.learn_pem(host, port, allowed_cidrs).await?;
        let der = rustls_pemfile::certs(&mut Cursor::new(pem))
            .next()
            .ok_or("the device presented no certificate")?
            .map_err(|err| err.to_string())?;
        Ok(certificate_fingerprint(der.as_ref()))
    }

    /// Capture the leaf certificate without sending an application request.
    async fn learn_pem(&self, _host: &str, _port: u16, _allowed_cidrs: &[String]) -> Result<String, String> {
        Err("certificate capture unavailable".into())
    }
}

/// Connects to the device once and reads its certificate.
pub struct RealCertificateLearner;

#[async_trait]
impl CertificateLearner for RealCertificateLearner {
    async fn learn_pem(&self, host: &str, port: u16, allowed_cidrs: &[String]) -> Result<String, String> {
        let addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let config = TlsConnectorConfig::new(addr, host)
            .with_timeout(LEARN_TIMEOUT)
            .with_egress_policy(EgressPolicy::local_only(allowed_cidrs.iter().cloned()));
        let pem = capture_presented_certificate(&config).await.map_err(|err| err.to_string())?;
        String::from_utf8(pem).map_err(|err| err.to_string())
    }
}

/// A device's saved pin: `(host, serial, fingerprint)`.
pub type SavedPin = (String, String, String);

/// The pin already saved for the device at `host` with `serial`, if any. A device moved to a
/// new address, or a different device at the old one, is learned again.
pub fn saved_pin<'a>(saved: &'a [SavedPin], host: &str, serial: &str) -> Option<&'a str> {
    saved
        .iter()
        .find(|(saved_host, saved_serial, _)| {
            saved_host.trim() == host.trim() && saved_serial.trim() == serial.trim()
        })
        .map(|(_, _, pin)| pin.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_is_kept_only_for_the_same_printer_at_the_same_address() {
        let saved = vec![(
            "192.168.1.96".to_string(),
            "01S00A000000001".to_string(),
            "ab".repeat(32),
        )];
        assert_eq!(saved_pin(&saved, "192.168.1.96", "01S00A000000001"), Some("ab".repeat(32).as_str()));
        assert_eq!(saved_pin(&saved, "192.168.1.97", "01S00A000000001"), None);
        assert_eq!(saved_pin(&saved, "192.168.1.96", "01S00A000000002"), None);
        assert_eq!(saved_pin(&[], "192.168.1.96", "01S00A000000001"), None);
    }
}
