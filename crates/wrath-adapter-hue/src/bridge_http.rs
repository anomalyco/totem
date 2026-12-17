//! Runtime HTTP/SSE transport for [`crate::HueAdapter`].
//!
//! Uses [`wrath_adapter_sdk::HttpClient`] directly whenever no leaf `tls_spki_pin` is
//! configured, and switches to a hardened local-only `reqwest` client with a custom `rustls`
//! [`ServerCertVerifier`] whenever `tls_spki_pin` is configured (alone or combined with
//! `pinned_ca_pem`) so SPKI pinning is enforced on every REST call and SSE connection.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT};
use reqwest::Method;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::watch;
use wrath_adapter_sdk::http::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT,
};
use wrath_adapter_sdk::tls_pin::PinnedBridgeCertVerifier;
use wrath_adapter_sdk::{
    EgressPolicy, HttpClient, HttpClientConfig, SdkError, SdkResult, SseConfig, SseDecoder,
    SseEvent,
};

use crate::adapter::{HueAdapterConfig, HUE_APP_KEY_HEADER};
use crate::pairing::{
    build_pinned_bridge_cert_verifier, constant_time_str_eq, format_reqwest_error,
    parse_x509_cert_info, spki_pin_from_spki_der, spki_pin_matches_cert, validate_spki_pin,
    verify_spki_signature, LocalEgressResolver,
};

/// Runtime HTTP/SSE client used by [`crate::HueAdapter`].
#[derive(Clone)]
pub(crate) enum BridgeHttpClient {
    Sdk(HttpClient),
    SpkiPinned(SpkiPinnedHttpClient),
}

impl BridgeHttpClient {
    /// Builds the runtime client for `config`, enforcing `pinned_ca_pem`, `tls_spki_pin`, or both.
    pub(crate) fn build(config: &HueAdapterConfig) -> SdkResult<Self> {
        let egress = EgressPolicy::local_only(config.allowed_cidrs.clone());
        if let Some(ref pin) = config.tls_spki_pin {
            let expected_pin = validate_spki_pin(pin)?;
            let client = SpkiPinnedHttpClient::new(
                egress,
                &config.application_key,
                expected_pin,
                config.pinned_ca_pem.as_deref(),
            )?;
            return Ok(Self::SpkiPinned(client));
        }

        let mut http_cfg = HttpClientConfig::new(egress)
            .default_header(HUE_APP_KEY_HEADER, &config.application_key)?;
        if let Some(ref pem) = config.pinned_ca_pem {
            http_cfg = http_cfg.pin_local_ca_pem(pem.clone())?;
        }
        Ok(Self::Sdk(HttpClient::new(http_cfg)?))
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(&self, url: &str) -> SdkResult<T> {
        match self {
            Self::Sdk(client) => client.get_json(url).await,
            Self::SpkiPinned(client) => client.request_json::<(), T>(Method::GET, url, None).await,
        }
    }

    pub(crate) async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> SdkResult<T> {
        match self {
            Self::Sdk(client) => client.put_json(url, body).await,
            Self::SpkiPinned(client) => client.request_json(Method::PUT, url, Some(body)).await,
        }
    }

    pub(crate) async fn stream_sse<F, Fut>(
        &self,
        url: &str,
        config: SseConfig,
        shutdown: watch::Receiver<bool>,
        on_event: F,
    ) -> SdkResult<()>
    where
        F: FnMut(SseEvent) -> Fut + Send,
        Fut: Future<Output = SdkResult<()>> + Send,
    {
        match self {
            Self::Sdk(client) => client.stream_sse(url, config, shutdown, on_event).await,
            Self::SpkiPinned(client) => client.stream_sse(url, config, shutdown, on_event).await,
        }
    }
}

/// Custom `rustls` certificate verifier that enforces a `sha256/<base64>` leaf SPKI pin,
/// optionally layered on top of a [`PinnedBridgeCertVerifier`] from `pinned_ca_pem`.
#[derive(Debug)]
struct RuntimeSpkiCertVerifier {
    expected_pin: String,
    pinned_ca: Option<Arc<PinnedBridgeCertVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for RuntimeSpkiCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let info = parse_x509_cert_info(end_entity.as_ref())
            .ok_or(TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if let Some(ref inner) = self.pinned_ca {
            let _ = inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )?;
        }
        let spki_pin = spki_pin_from_spki_der(&info.spki_der);
        if !constant_time_str_eq(&spki_pin, &self.expected_pin) {
            return Err(TlsError::General(format!(
                "Hue bridge TLS SPKI pin mismatch: expected {}, bridge presented {spki_pin}",
                self.expected_pin
            )));
        }
        Ok(ServerCertVerified::assertion())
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
            Err(err) if spki_pin_matches_cert(cert.as_ref(), &self.expected_pin) => {
                verify_spki_signature(cert.as_ref(), dss.scheme, message, dss.signature())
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
            Err(err) if spki_pin_matches_cert(cert.as_ref(), &self.expected_pin) => {
                // RFC 8446 Section 4.4.3 CertificateVerify signed content.
                let mut content = Vec::with_capacity(64 + 34 + message.len());
                content.extend_from_slice(&[0x20u8; 64]);
                content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                content.extend_from_slice(message);
                verify_spki_signature(cert.as_ref(), dss.scheme, &content, dss.signature())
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

/// Hardened local-only HTTP/SSE client enforcing `tls_spki_pin` (and optional `pinned_ca_pem`).
#[derive(Clone)]
pub(crate) struct SpkiPinnedHttpClient {
    rest: reqwest::Client,
    stream: reqwest::Client,
    policy: Arc<EgressPolicy>,
    max_response_bytes: usize,
}

impl SpkiPinnedHttpClient {
    fn new(
        egress: EgressPolicy,
        application_key: &str,
        expected_pin: String,
        pinned_ca_pem: Option<&[u8]>,
    ) -> SdkResult<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let pinned_ca = pinned_ca_pem
            .map(|pem| build_pinned_bridge_cert_verifier(pem, Arc::clone(&provider)).map(Arc::new))
            .transpose()?;
        let verifier = Arc::new(RuntimeSpkiCertVerifier {
            expected_pin,
            pinned_ca,
            provider: Arc::clone(&provider),
        });

        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| SdkError::Tls(format!("TLS protocol version setup failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut default_headers = HeaderMap::new();
        let header_name = HeaderName::from_bytes(HUE_APP_KEY_HEADER.as_bytes())
            .map_err(|e| SdkError::Protocol(format!("invalid header name: {e}")))?;
        let mut header_val = HeaderValue::from_str(application_key)
            .map_err(|e| SdkError::Protocol(format!("invalid header value: {e}")))?;
        header_val.set_sensitive(true);
        default_headers.insert(header_name, header_val);

        let policy = Arc::new(egress);
        let rest = build_spki_reqwest_client(
            Arc::clone(&policy),
            default_headers.clone(),
            tls_config.clone(),
            Some(DEFAULT_REQUEST_TIMEOUT),
        )?;
        let stream = build_spki_reqwest_client(
            Arc::clone(&policy),
            default_headers,
            tls_config,
            None,
        )?;

        Ok(Self {
            rest,
            stream,
            policy,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        })
    }

    async fn request_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<&B>,
    ) -> SdkResult<T> {
        let validated = self.policy.validate_url(url).await?;
        let mut req = self.rest.request(method, validated);
        if let Some(payload) = body {
            req = req.json(payload);
        }
        let response = req
            .send()
            .await
            .map_err(|err| format_reqwest_error("http request failed", err))?;

        let status = response.status();
        let bytes = read_capped_body(response, self.max_response_bytes).await?;
        if !status.is_success() || status.as_u16() == 206 {
            let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_string();
            return Err(SdkError::HttpStatus {
                status: status.as_u16(),
                detail: preview,
            });
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn stream_sse<F, Fut>(
        &self,
        url: &str,
        config: SseConfig,
        mut shutdown: watch::Receiver<bool>,
        mut on_event: F,
    ) -> SdkResult<()>
    where
        F: FnMut(SseEvent) -> Fut + Send,
        Fut: Future<Output = SdkResult<()>> + Send,
    {
        let mut backoff = config.initial_backoff;
        let mut last_event_id: Option<String> = None;
        let report = |outcome: Result<(), String>| {
            if let Some(report) = config.connection_report.as_ref() {
                report(outcome);
            }
        };

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }

            let validated = match self.policy.validate_url(url).await {
                Ok(u) => u,
                Err(err @ SdkError::EgressDenied(_)) | Err(err @ SdkError::InvalidUrl(_)) => {
                    return Err(err);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "SSE target validation failed; retrying with backoff"
                    );
                    report(Err(err.to_string()));
                    if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                        return Ok(());
                    }
                    backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
                    continue;
                }
            };

            let mut req = self
                .stream
                .get(validated)
                .header(ACCEPT, "text/event-stream");
            if !config.headers.is_empty() {
                req = req.headers(config.headers.clone());
            }
            if let Some(ref id) = last_event_id {
                if let Ok(val) = HeaderValue::from_str(id) {
                    req = req.header("Last-Event-ID", val);
                }
            }

            let send_fut = req.send();
            let mut response = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                res = send_fut => {
                    match res {
                        Ok(resp) if resp.status().is_success() => {
                            backoff = config.initial_backoff;
                            report(Ok(()));
                            resp
                        }
                        Ok(resp) => {
                            tracing::warn!(
                                status = resp.status().as_u16(),
                                "SSE endpoint returned non-success status; reconnecting"
                            );
                            report(Err(format!(
                                "the device answered with HTTP status {}",
                                resp.status().as_u16()
                            )));
                            if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                                return Ok(());
                            }
                            backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
                            continue;
                        }
                        Err(err) => {
                            let safe = format_reqwest_error("SSE connect failed", err);
                            tracing::warn!(error = %safe, "SSE connect error; reconnecting");
                            report(Err(safe.to_string()));
                            if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                                return Ok(());
                            }
                            backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
                            continue;
                        }
                    }
                }
            };

            let mut decoder = SseDecoder::new(config.max_line_bytes, config.max_event_bytes);

            'stream: loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    maybe_chunk = response.chunk() => {
                        match maybe_chunk {
                            Ok(Some(chunk)) => {
                                for item in decoder.push_bytes(&chunk) {
                                    match item {
                                        Ok(ev) => {
                                            if let Some(ref id) = ev.id {
                                                last_event_id = Some(id.clone());
                                            }
                                            if let Some(retry_ms) = ev.retry_ms {
                                                let hint = Duration::from_millis(retry_ms.max(50));
                                                backoff = hint.min(config.max_backoff);
                                            }
                                            on_event(ev).await?;
                                        }
                                        Err(parse_err) => {
                                            tracing::warn!(error = %parse_err, "SSE decode error; reconnecting");
                                            break 'stream;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                let safe = format_reqwest_error("SSE stream read error", err);
                                tracing::warn!(error = %safe, "SSE stream interrupted; reconnecting");
                                report(Err(safe.to_string()));
                                break 'stream;
                            }
                            Ok(None) => {
                                for ev in decoder.finish().into_iter().flatten() {
                                    if let Some(ref id) = ev.id {
                                        last_event_id = Some(id.clone());
                                    }
                                    on_event(ev).await?;
                                }
                                report(Err("the device closed the connection".to_string()));
                                break 'stream;
                            }
                        }
                    }
                }
            }

            if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                return Ok(());
            }
            backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
        }
    }
}

fn build_spki_reqwest_client(
    policy: Arc<EgressPolicy>,
    default_headers: HeaderMap,
    tls_config: rustls::ClientConfig,
    request_timeout: Option<Duration>,
) -> SdkResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .default_headers(default_headers)
        .dns_resolver(Arc::new(LocalEgressResolver::new(policy)))
        .use_preconfigured_tls(tls_config);

    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }

    builder
        .build()
        .map_err(|err| format_reqwest_error("failed to construct Hue HTTP client", err))
}

async fn read_capped_body(mut response: reqwest::Response, max_bytes: usize) -> SdkResult<Vec<u8>> {
    let mut hinted_len = 0usize;
    if let Some(content_len) = response.content_length() {
        let len_usize = usize::try_from(content_len).unwrap_or(usize::MAX);
        if len_usize > max_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: max_bytes,
                actual: Some(len_usize),
            });
        }
        hinted_len = len_usize;
    }

    const MAX_PREALLOC_BYTES: usize = 64 * 1024;
    let mut buf = Vec::with_capacity(hinted_len.min(MAX_PREALLOC_BYTES));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format_reqwest_error("failed reading response body", err))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: max_bytes,
                actual: Some(next_len),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn wait_backoff_or_shutdown(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
    }
}

fn next_backoff(current: Duration, max: Duration, multiplier: u32) -> Duration {
    current.saturating_mul(multiplier.max(1)).min(max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::pairing::spki_pin_from_cert_der;

    fn ca_self_signed_bridge_cert(cn: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key_pair = rcgen::KeyPair::generate().expect("generate key");
        let cert = params.self_signed(&key_pair).expect("self-sign cert");
        (
            cert.der().to_vec(),
            cert.pem().into_bytes(),
            key_pair.serialize_der(),
        )
    }

    async fn start_one_shot_https_json_server(
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        body: &'static str,
    ) -> String {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cert = CertificateDer::from(cert_der);
        let key = rustls_pki_types::PrivateKeyDer::try_from(key_der).expect("key der");
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        format!("https://{addr}")
    }

    #[tokio::test]
    async fn spki_pinned_client_accepts_matching_pin_and_rejects_wrong_pin() {
        let (cert_der, cert_pem, key_der) = ca_self_signed_bridge_cert("001788fffe123456");
        let valid_pin = spki_pin_from_cert_der(&cert_der).expect("compute spki pin");
        let wrong_pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode([0x5au8; 32])
        );
        let base_url =
            start_one_shot_https_json_server(cert_der, key_der, r#"{"ok":true}"#).await;

        // SPKI pin alone must succeed against a CA:TRUE no-IP-SAN self-signed bridge cert.
        let pin_only = BridgeHttpClient::build(
            &HueAdapterConfig::new(base_url.clone(), "test-key").with_tls_spki_pin(valid_pin.clone()),
        )
        .expect("build SPKI-only client");
        let ok: serde_json::Value = pin_only
            .get_json(&format!("{base_url}/clip/v2/resource/light"))
            .await
            .expect("matching SPKI pin must succeed");
        assert_eq!(ok["ok"], serde_json::json!(true));

        // SPKI pin alone with a mismatched pin must fail with SdkError::Tls.
        let wrong_only = BridgeHttpClient::build(
            &HueAdapterConfig::new(base_url.clone(), "test-key").with_tls_spki_pin(wrong_pin.clone()),
        )
        .expect("build wrong-pin client");
        let err = wrong_only
            .get_json::<serde_json::Value>(&format!("{base_url}/clip/v2/resource/light"))
            .await
            .expect_err("wrong SPKI pin must fail TLS handshake");
        assert!(matches!(err, SdkError::Tls(_)), "expected Tls, got {err:?}");
        assert!(
            err.to_string().contains("SPKI pin mismatch"),
            "expected SPKI mismatch detail, got: {err}"
        );

        // Both pinned_ca_pem and valid tls_spki_pin must succeed.
        let both_ok = BridgeHttpClient::build(
            &HueAdapterConfig::new(base_url.clone(), "test-key")
                .with_pinned_ca_pem(cert_pem.clone())
                .with_tls_spki_pin(valid_pin),
        )
        .expect("build CA+SPKI client");
        let ok2: serde_json::Value = both_ok
            .get_json(&format!("{base_url}/clip/v2/resource/light"))
            .await
            .expect("matching CA PEM + SPKI pin must succeed");
        assert_eq!(ok2["ok"], serde_json::json!(true));

        // Valid pinned_ca_pem combined with a mismatched tls_spki_pin must STILL fail closed.
        let ca_plus_wrong_pin = BridgeHttpClient::build(
            &HueAdapterConfig::new(base_url.clone(), "test-key")
                .with_pinned_ca_pem(cert_pem)
                .with_tls_spki_pin(wrong_pin),
        )
        .expect("build CA+wrong-SPKI client");
        let err = ca_plus_wrong_pin
            .get_json::<serde_json::Value>(&format!("{base_url}/clip/v2/resource/light"))
            .await
            .expect_err("mismatched SPKI pin must not be ignored when pinned_ca_pem is set");
        assert!(matches!(err, SdkError::Tls(_)), "expected Tls, got {err:?}");
        assert!(
            err.to_string().contains("SPKI pin mismatch"),
            "expected SPKI mismatch detail, got: {err}"
        );
    }
}
