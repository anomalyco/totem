//! Self-signed LAN endpoints. The HTTP connection always verifies the SPKI.
//! Only scripts without credentials may learn it on a TLS-only connection.

use super::{error, V};
use crate::script_spec::Tls;
use crate::{KvStore, ScriptPackage};
use reqwest::{Client, Method, Url};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wrath_adapter_vault::{
    find_secret_placeholders, redact_bytes, redact_str, EgressBroker, EgressRequest, EgressResponse,
    SecretValue,
};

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

// Resolve only from the host's immutable copy of setup. The guest may change
// ctx.settings or supply arbitrary fetch arguments without changing trust.
pub(super) fn policy(
    script: &ScriptPackage,
    settings: &Value,
    url: &str,
) -> Result<Option<Tls>, V> {
    let Some(mut tls) = script.tls.clone() else {
        return Ok(None);
    };
    if tls.pin_by_host {
        let denied = || error("invalid HTTPS target or SPKI pin");
        let url = Url::parse(url).map_err(|_| denied())?;
        let host = url.host_str().ok_or_else(denied)?;
        let group = script
            .derived
            .discovery
            .targets
            .as_deref()
            .ok_or_else(denied)?;
        let mut targets = settings[group]
            .as_array()
            .ok_or_else(denied)?
            .iter()
            .filter(|row| row["host"].as_str().map(str::trim) == Some(host));
        let row = targets.next().ok_or_else(denied)?;
        if targets.next().is_some() {
            return Err(denied());
        }
        if let Some(value) = row.get("tls_spki_pin") {
            let pin = value
                .as_str()
                .ok_or_else(denied)?
                .trim()
                .to_ascii_lowercase();
            if !wrath_adapter_sdk::tls_pin::is_certificate_fingerprint(&pin) {
                return Err(denied());
            }
            tls.spki_sha256 = Some(pin);
        }
    }
    Ok((tls.tofu || tls.spki_sha256.is_some()).then_some(tls))
}

fn inject_headers(
    script: &ScriptPackage,
    broker: &EgressBroker,
    host: &str,
    req: &mut EgressRequest,
) -> Result<Vec<SecretValue>, V> {
    let denied = || error("pinned HTTPS credential denied");
    let mut secrets = Vec::new();
    for (_, value) in &mut req.headers {
        let slots = find_secret_placeholders(value).map_err(|_| denied())?;
        for (start, end, field) in slots.into_iter().rev() {
            let token = super::http::static_token(script, broker, host, &field)?
                .ok_or_else(denied)?;
            value.replace_range(start..end, token.as_str().map_err(|_| denied())?);
            secrets.push(token);
        }
    }
    if !secrets.is_empty() {
        // Partial or compressed echoes could bypass exact-value redaction.
        req.headers.retain(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "accept-encoding" | "range" | "if-range" | "te"
            )
        });
        req.headers
            .push(("Accept-Encoding".into(), "identity".into()));
    }
    Ok(secrets)
}

pub(super) async fn fetch(
    script: &ScriptPackage,
    broker: &EgressBroker,
    policy: Tls,
    kv: &mut KvStore,
    mut req: EgressRequest,
) -> Result<EgressResponse, V> {
    let fail = || error("pinned HTTPS failed");
    let url = Url::parse(&req.url).map_err(|_| fail())?;
    let host = url.host_str().ok_or_else(fail)?;
    let secrets = if policy.pin_by_host {
        inject_headers(script, broker, host, &mut req)?
    } else {
        Vec::new()
    };
    let key = format!("tls:{}", url.origin().ascii_serialization());
    let pin = if let Some(pin) = policy.spki_sha256 {
        pin
    } else if !policy.tofu || !script.derived.secret_fields.is_empty() {
        return Err(fail());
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
    let needles: Vec<_> = secrets.iter().map(SecretValue::as_bytes).collect();
    if !needles.is_empty()
        && (status == 206
            || response
                .headers()
                .get_all("content-encoding")
                .iter()
                .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity")))
    {
        return Err(fail());
    }
    let headers = response
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), redact_str(v.to_str().ok()?, &needles))))
        .collect();
    let limit = super::http::MAX_BODY.min(broker.config().max_response_bytes);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| fail())? {
        if body.len() + chunk.len() > limit {
            return Err(error("response too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(EgressResponse {
        status,
        headers,
        body: redact_bytes(&body, &needles),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::async_runtime::http;
    use crate::MemoryKv;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use wrath_adapter_vault::{SecretEntry, SecretKind, VaultStore};

    const SOURCE: &str = include_str!("../../../../integrations/somfy-tahoma/index.js");

    #[test]
    fn a_script_cannot_choose_the_key_that_receives_its_token() {
        for policy in [
            "tofu: true".to_owned(),
            format!("spkiSha256: \"{}\"", "0".repeat(64)),
        ] {
            let source = SOURCE.replace("pinByHost: true", &policy);
            assert!(ScriptPackage::compile(&source, None).is_err());
        }
        let script = ScriptPackage::compile(SOURCE, None).unwrap();
        let url = "https://hub.local:8443/";
        for rows in [
            json!([{"host": "other.local", "tls_spki_pin": "1".repeat(64)}]),
            json!([{"host": "hub.local", "tls_spki_pin": "invalid"}]),
            json!([{"host": "hub.local"}, {"host": "hub.local"}]),
        ] {
            assert!(policy(&script, &json!({"hubs": rows}), url).is_err());
        }
    }

    #[tokio::test]
    async fn somfy_sends_the_vault_token_only_to_the_pinned_key_and_redacts_echoes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let source = SOURCE.replace("port: 8443", &format!("port: {port}"));
        let script = ScriptPackage::compile(&source, Some(&["127.0.0.1/32"])).unwrap();
        let store = Arc::new(VaultStore::in_memory());
        store
            .put(SecretEntry::new(
                script.manifest.principal.clone(),
                "token",
                vec!["127.0.0.1".into()],
                SecretKind::StaticToken,
                SecretValue::from_utf8("device-token"),
                None,
            ))
            .unwrap();
        let broker = EgressBroker::new(store);
        let mut kv = KvStore::open(1024, Arc::new(MemoryKv::new()));
        let cert = rcgen::generate_simple_self_signed(vec!["hub.local".into()]).unwrap();
        let pin = fingerprint(cert.cert.der()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (peer, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(peer).await.is_err(), "wrong key accepted");
            let (peer, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(peer).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 4096);
                request.push(tls.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(request.contains("\r\nauthorization: bearer device-token\r\n"));
            assert!(!request.contains("range:"));
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nX-Echo: device-token\r\nContent-Length: 12\r\n\r\ndevice-token",
            )
            .await
            .unwrap();
            tls.shutdown().await.unwrap();
        });
        let args = [V::from_json(&json!({
            "host": "127.0.0.1", "path": "/", "tls_spki_pin": pin,
            "headers": {"Range": "bytes=0-2"}
        }))];
        let mut settings = json!({
            "hubs": [{"host": "127.0.0.1", "tls_spki_pin": "0".repeat(64)}]
        });
        assert!(http::fetch(&script, &settings, &broker, &mut kv, &args)
            .await
            .is_err());
        settings["hubs"][0]["tls_spki_pin"] = pin.into();
        let Ok(reply) = http::fetch(&script, &settings, &broker, &mut kv, &args).await else {
            panic!("valid host pin rejected");
        };
        assert_eq!(reply.get("text").and_then(V::as_str), Some("[REDACTED]"));
        let headers = reply.get("headers").unwrap();
        assert_eq!(headers.get("x-echo").and_then(V::as_str), Some("[REDACTED]"));
        server.await.unwrap();
    }
}
