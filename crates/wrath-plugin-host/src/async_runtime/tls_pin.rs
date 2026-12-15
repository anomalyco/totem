//! Self-signed LAN endpoints. Learn the SPKI on a TLS-only connection, then
//! require that key on the actual HTTP connection. The vault broker has no
//! custom verifier hook, so inspection rejects pins with vault credentials.

use super::{error, V};
use crate::script_spec::Tls;
use crate::KvStore;
use reqwest::{Client, Method, Url};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wrath_adapter_vault::{EgressRequest, EgressResponse};

#[derive(Debug)]
struct Pin {
    expected: Option<String>,
    provider: Arc<CryptoProvider>,
}

fn fingerprint(cert: &CertificateDer<'_>) -> Result<String, Error> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|_| Error::General("invalid certificate".into()))?;
    Ok(format!("{:x}", Sha256::digest(parsed.public_key().raw)))
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let key = fingerprint(cert)?;
        if self.expected.as_ref().is_some_and(|pin| pin != &key) {
            return Err(Error::General("device key changed".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn config(expected: Option<String>) -> ClientConfig {
    let provider = Arc::new(ring::default_provider());
    ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring TLS")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin { expected, provider }))
        .with_no_client_auth()
}

async fn learn(url: &Url) -> Result<String, V> {
    let failed = || error("TLS handshake failed");
    let host = url.host_str().ok_or_else(failed)?;
    let ip = host.parse::<std::net::Ipv4Addr>().map_err(|_| failed())?;
    let tcp = TcpStream::connect((ip, url.port_or_known_default().ok_or_else(failed)?))
        .await
        .map_err(|_| failed())?;
    let tls = TlsConnector::from(Arc::new(config(None)))
        .connect(ServerName::IpAddress(ip.into()), tcp)
        .await
        .map_err(|_| failed())?;
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(failed)?;
    fingerprint(cert).map_err(|_| failed())
}

pub(super) async fn fetch(
    policy: &Tls,
    kv: &mut KvStore,
    req: EgressRequest,
) -> Result<EgressResponse, V> {
    let fail = || error("pinned HTTPS failed");
    let url = Url::parse(&req.url).map_err(|_| fail())?;
    let key = format!("tls:{}", url.origin().ascii_serialization());
    let pin = if let Some(pin) = &policy.spki_sha256 {
        pin.clone()
    } else if let Some(saved) = kv.get(&key) {
        std::str::from_utf8(saved).map_err(|_| fail())?.to_owned()
    } else {
        let pin = learn(&url).await?;
        kv.put(&key, pin.as_bytes()).map_err(|_| fail())?;
        pin
    };
    if policy.tofu && !kv.persisted(&key) {
        return Err(error("could not persist TLS pin"));
    }
    let client = Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(config(Some(pin)))
        .build()
        .map_err(|_| fail())?;
    let mut request = client.request(
        Method::from_bytes(req.method.as_bytes()).map_err(|_| fail())?,
        url,
    );
    for (name, value) in req.headers {
        request = request.header(name, value);
    }
    let mut response = request
        .body(req.body.unwrap_or_default())
        .send()
        .await
        .map_err(|_| fail())?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned())))
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| fail())? {
        if body.len() + chunk.len() > super::http::MAX_BODY {
            return Err(error("response too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(EgressResponse {
        status,
        headers,
        body,
    })
}
