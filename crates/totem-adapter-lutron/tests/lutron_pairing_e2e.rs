//! End-to-end tests for clean-room Lutron Caseta LAP pairing (`src/pairing.rs`).
//!
//! The mock bridge is a real narrow implementation of the LAP ceremony: it emits a status frame
//! without a permission grant, then a `PhysicalAccess` grant, parses the Adapter's genuine PKCS#10
//! CSR, signs it with an in-test root CA, and answers with a `CreateResponse`. The bundle that
//! comes back is then used against a real `tokio-rustls` mutual-TLS LEAP server that requires a
//! client certificate chained to the same root CA, proving the issued material works.

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use totem_adapter_lutron::{
    build_lutron_tls_adapter, build_lutron_tls_connector, lap_tls_config, pair_lutron_bridge,
    pair_lutron_bridge_with_connector, pair_lutron_bridge_with_connector_with_shutdown,
    LapPairingConfig, LutronConfig, DEFAULT_LAP_PAIRING_TIMEOUT, DEFAULT_LAP_PORT,
    LAP_PAIR_CLIENT_TAG, LAP_PAIR_URL, MAX_LAP_LINE_BYTES, MAX_LAP_MAX_LINE_BYTES,
};
use totem_adapter_sdk::tcp_json::{
    read_capped_line, write_json_line, DuplexConnector, StreamConnector, TlsConnector,
    TlsConnectorConfig,
};
use totem_adapter_sdk::SdkError;

const PING_URL: &str = "/server/1/status/ping";
const TEST_FRAME_BYTES: usize = 8192;

/// In-test bridge root CA: the trust anchor for both LAP and LEAP TLS.
struct MockBridgeCa {
    cert: rcgen::Certificate,
    key: KeyPair,
    pem: String,
    der: CertificateDer<'static>,
}

fn mock_bridge_ca() -> MockBridgeCa {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate mock root CA key");
    let mut params = CertificateParams::new(Vec::new()).expect("mock root CA params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Totem Mock Bridge Root CA");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&key).expect("self-sign mock root CA");
    let pem = cert.pem();
    let der = cert.der().clone();
    MockBridgeCa {
        cert,
        key,
        pem,
        der,
    }
}

struct MockLeapServerCert {
    cert_der: CertificateDer<'static>,
    key: KeyPair,
}

fn mock_leap_server_cert(ca: &MockBridgeCa) -> MockLeapServerCert {
    let key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate mock LEAP server key");
    let mut params = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("mock LEAP server params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "localhost");
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params
        .signed_by(&key, &ca.cert, &ca.key)
        .expect("bridge signs the mock LEAP server certificate");
    MockLeapServerCert {
        cert_der: cert.der().clone(),
        key,
    }
}

#[derive(Clone, Copy)]
enum MockLapMode {
    /// Grant physical access, sign the real CSR, return a usable certificate.
    Pair,
    /// Emit status frames but never grant physical access.
    NeverGrant,
    /// Grant access, then reject the CSR with an `ExceptionResponse`.
    Reject,
    /// Grant access, then return a PEM that is not a certificate.
    CorruptCertificate,
    /// Grant access, then smuggle a private key PEM block inside `Certificate`.
    LeakedPrivateKey,
}

fn spawn_mock_lap(
    mode: MockLapMode,
    ca: Arc<MockBridgeCa>,
) -> (DuplexConnector, Arc<Mutex<Vec<Value>>>) {
    let (connector, mut server_rx) = DuplexConnector::new(64 * 1024);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&requests);

    tokio::spawn(async move {
        while let Some(stream) = server_rx.recv().await {
            let ca = Arc::clone(&ca);
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                let _ = serve_lap(stream, mode, &ca, &shared).await;
            });
        }
    });

    (connector, requests)
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Value) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(frame).expect("serialize mock LAP frame");
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

fn status_frame(permissions: Value) -> Value {
    json!({
        "CommuniqueType": "UpdateResponse",
        "Header": { "Url": "/pairingstatus", "StatusCode": "200 OK" },
        "Body": { "Status": { "Permissions": permissions } }
    })
}

async fn serve_lap(
    stream: tokio::io::DuplexStream,
    mode: MockLapMode,
    ca: &MockBridgeCa,
    requests: &Mutex<Vec<Value>>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    write_frame(&mut write_half, &status_frame(json!([]))).await?;

    if matches!(mode, MockLapMode::NeverGrant) {
        // Hold the session open: the Adapter must hit its own timeout, not an EOF.
        let mut sink = [0u8; 64];
        let _ = reader.read(&mut sink).await;
        return Ok(());
    }

    write_frame(&mut write_half, &status_frame(json!(["PhysicalAccess"]))).await?;

    let mut line = String::new();
    let request = loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let Ok(frame) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        if frame["CommuniqueType"] == "CreateRequest" && frame["Header"]["Url"] == LAP_PAIR_URL {
            break frame;
        }
    };
    requests.lock().push(request.clone());

    let reply = match mode {
        MockLapMode::Reject => json!({
            "CommuniqueType": "ExceptionResponse",
            "Header": {
                "Url": LAP_PAIR_URL,
                "ClientTag": LAP_PAIR_CLIENT_TAG,
                "StatusCode": "403 Forbidden"
            },
            "Body": { "Message": "pairing is not available" }
        }),
        MockLapMode::CorruptCertificate => json!({
            "CommuniqueType": "CreateResponse",
            "Header": {
                "Url": LAP_PAIR_URL,
                "ClientTag": LAP_PAIR_CLIENT_TAG,
                "StatusCode": "200 OK"
            },
            "Body": {
                "SigningResult": {
                    "Certificate": "this-is-not-a-certificate",
                    "RootCertificate": ca.pem
                }
            }
        }),
        MockLapMode::Pair | MockLapMode::NeverGrant | MockLapMode::LeakedPrivateKey => {
            let csr_pem = request["Body"]["Parameters"]["CSR"]
                .as_str()
                .unwrap_or_default();
            let rcgen::CertificateSigningRequestParams {
                mut params,
                public_key,
            } = rcgen::CertificateSigningRequestParams::from_pem(csr_pem)
                .expect("mock bridge parses the Adapter CSR");
            params.is_ca = IsCa::ExplicitNoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let client_cert = params
                .signed_by(&public_key, &ca.cert, &ca.key)
                .expect("mock bridge signs the client certificate");
            // A hostile or compromised bridge may try to smuggle extra PEM blocks into fields
            // that are supposed to hold only a certificate.
            let certificate = if matches!(mode, MockLapMode::LeakedPrivateKey) {
                format!("{}\n{}", client_cert.pem(), ca.key.serialize_pem())
            } else {
                client_cert.pem()
            };
            json!({
                "CommuniqueType": "CreateResponse",
                "Header": {
                    "Url": LAP_PAIR_URL,
                    "ClientTag": LAP_PAIR_CLIENT_TAG,
                    "StatusCode": "200 OK"
                },
                "Body": {
                    "SigningResult": {
                        "Certificate": certificate,
                        "RootCertificate": ca.pem
                    }
                }
            })
        }
    };

    write_frame(&mut write_half, &reply).await
}

/// Spawns a real `tokio-rustls` LEAP server that requires a client certificate signed by `ca`.
async fn spawn_mutual_tls_leap_server(
    ca: &MockBridgeCa,
) -> (u16, oneshot::Receiver<Option<Vec<u8>>>) {
    let server_cert = mock_leap_server_cert(ca);
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca.der.clone())
        .expect("add the mock bridge root CA");

    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .expect("build a client certificate verifier");

    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key.serialize_der())),
        )
        .expect("mock LEAP mutual-TLS server config");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback port");
    let addr = listener.local_addr().expect("listener address");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let (peer_tx, peer_rx) = oneshot::channel::<Option<Vec<u8>>>();

    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let tls = match acceptor.accept(tcp).await {
            Ok(tls) => tls,
            Err(_) => {
                let _ = peer_tx.send(None);
                return;
            }
        };

        let peer = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first().map(|der| der.to_vec()));
        let _ = peer_tx.send(peer);

        let (read_half, mut write_half) = tokio::io::split(tls);
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let read = reader.read_line(&mut line).await.unwrap_or(0);
        if read > 0 {
            let reply = json!({
                "CommuniqueType": "ReadResponse",
                "Header": {
                    "Url": PING_URL,
                    "ClientTag": "ping-1",
                    "StatusCode": "200 OK"
                },
                "Body": { "PingResponse": { "LEAPVersion": 1.132 } }
            });
            let mut bytes = serde_json::to_vec(&reply).expect("serialize ping reply");
            bytes.push(b'\n');
            let _ = write_half.write_all(&bytes).await;
            let _ = write_half.flush().await;
        }
    });

    (addr.port(), peer_rx)
}

#[tokio::test]
async fn full_lap_pairing_yields_a_bundle_that_completes_real_mutual_tls() {
    let ca = Arc::new(mock_bridge_ca());
    let (connector, requests) = spawn_mock_lap(MockLapMode::Pair, Arc::clone(&ca));

    let config = LapPairingConfig::new()
        .with_display_name("totem-test")
        .with_device_uid("test-device-uid-0001")
        .with_timeout(Duration::from_secs(5));

    let bundle = pair_lutron_bridge_with_connector(&connector, config)
        .await
        .expect("LAP pairing succeeds against the mock bridge");

    // The pairing request carries the configured identity and a real PKCS#10 CSR.
    let seen = requests.lock().clone();
    assert_eq!(seen.len(), 1, "exactly one pairing request is sent");
    let request = &seen[0];
    assert_eq!(request["CommuniqueType"], "CreateRequest");
    assert_eq!(request["Header"]["Url"], LAP_PAIR_URL);
    assert_eq!(request["Header"]["ClientTag"], LAP_PAIR_CLIENT_TAG);
    assert_eq!(request["Header"]["RequestType"], "Execute");
    assert_eq!(request["Body"]["CommandType"], "CSR");
    assert_eq!(request["Body"]["Parameters"]["DisplayName"], "totem-test");
    assert_eq!(
        request["Body"]["Parameters"]["DeviceUID"],
        "test-device-uid-0001"
    );

    let csr_pem = request["Body"]["Parameters"]["CSR"]
        .as_str()
        .expect("CSR is a string");
    assert!(csr_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    rcgen::CertificateSigningRequestParams::from_pem(csr_pem)
        .expect("the CSR is a well-formed, self-signed PKCS#10 request");

    // The bundle holds the bridge root CA, the issued client certificate, and its key.
    assert_eq!(bundle.bridge_ca_pem, ca.pem.as_bytes());
    assert!(
        String::from_utf8_lossy(&bundle.client_cert_pem).starts_with("-----BEGIN CERTIFICATE-----")
    );
    assert!(String::from_utf8_lossy(&bundle.client_key_pem).contains("PRIVATE KEY"));

    // Debug must never leak the private key material.
    let debug = format!("{bundle:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(!debug.contains(&*String::from_utf8_lossy(&bundle.client_key_pem)));

    // The LEAP `TlsConnectorConfig` the bundle hands to call sites must redact the client key on
    // its own `Debug` too: that value is what adapters hold and may log.
    let leap_debug = format!("{:?}", bundle.to_leap_tls_config("127.0.0.1", "localhost"));
    assert!(
        leap_debug.contains("[REDACTED]"),
        "the LEAP TLS config Debug must carry the redaction marker: {leap_debug}"
    );
    assert!(
        !leap_debug.contains("PRIVATE KEY"),
        "the LEAP TLS config Debug must not contain PEM key armour: {leap_debug}"
    );
    assert!(
        !leap_debug.contains(&*String::from_utf8_lossy(&bundle.client_key_pem)),
        "the LEAP TLS config Debug must not contain private key bytes"
    );

    // The bundle builds a validated LEAP client for port 8081 without dialing.
    bundle
        .validate_leap_tls("192.168.1.20", "bridge.local")
        .expect("the bundle builds a LEAP TLS connector");

    // Prove the issued material really authenticates: real TLS handshake with client auth,
    // then a LEAP keepalive ping round-trip over the established session.
    let (port, peer_rx) = spawn_mutual_tls_leap_server(&ca).await;
    let leap_connector =
        TlsConnector::new(bundle.to_leap_tls_config_with_port("127.0.0.1", port, "localhost"))
            .expect("the bundle builds a LEAP TLS connector");

    let mut stream = leap_connector
        .connect()
        .await
        .expect("mutual TLS handshake succeeds against the mock LEAP server");
    write_json_line(
        &mut stream,
        &json!({
            "CommuniqueType": "ReadRequest",
            "Header": { "Url": PING_URL, "ClientTag": "ping-1" }
        }),
        TEST_FRAME_BYTES,
    )
    .await
    .expect("write the LEAP ping");

    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let line = read_capped_line(&mut reader, &mut buf, TEST_FRAME_BYTES)
        .await
        .expect("read the LEAP ping response")
        .expect("the server answered the ping");
    let reply: Value = serde_json::from_str(&line).expect("ping response is JSON");
    assert_eq!(reply["CommuniqueType"], "ReadResponse");
    assert_eq!(reply["Header"]["ClientTag"], "ping-1");

    let peer = peer_rx
        .await
        .expect("the mock LEAP server reported the handshake")
        .expect("the server verified a client certificate");
    let mut cursor = Cursor::new(bundle.client_cert_pem.as_slice());
    let expected = rustls_pemfile::certs(&mut cursor)
        .next()
        .expect("the bundle holds a client certificate")
        .expect("the client certificate parses");
    assert_eq!(
        peer.as_slice(),
        &expected[..],
        "the server saw exactly the certificate the bridge issued"
    );
}

#[tokio::test]
async fn pairing_times_out_when_the_button_is_never_pressed() {
    let ca = Arc::new(mock_bridge_ca());
    let (connector, _requests) = spawn_mock_lap(MockLapMode::NeverGrant, ca);

    let config = LapPairingConfig::new().with_timeout(Duration::from_millis(250));
    let err = pair_lutron_bridge_with_connector(&connector, config)
        .await
        .expect_err("pairing must time out without a physical-access grant");

    assert!(
        matches!(err, SdkError::Timeout(_)),
        "expected SdkError::Timeout, got {err:?}"
    );
}

#[tokio::test]
async fn pairing_rejects_an_exception_response_from_the_bridge() {
    let ca = Arc::new(mock_bridge_ca());
    let (connector, requests) = spawn_mock_lap(MockLapMode::Reject, ca);

    let config = LapPairingConfig::new().with_timeout(Duration::from_secs(5));
    let err = pair_lutron_bridge_with_connector(&connector, config)
        .await
        .expect_err("a rejected pairing request must not yield a bundle");

    match err {
        SdkError::Handler { code, ref message } => {
            assert_eq!(code, "lap_pairing_rejected");
            assert!(
                message.contains("403 Forbidden") || message.contains("rejected"),
                "unexpected rejection message: {message}"
            );
        }
        other => panic!("expected lap_pairing_rejected, got {other:?}"),
    }
    assert_eq!(requests.lock().len(), 1);
}

#[tokio::test]
async fn pairing_rejects_a_corrupt_certificate_pem() {
    let ca = Arc::new(mock_bridge_ca());
    let (connector, _requests) = spawn_mock_lap(MockLapMode::CorruptCertificate, ca);

    let config = LapPairingConfig::new().with_timeout(Duration::from_secs(5));
    let err = pair_lutron_bridge_with_connector(&connector, config)
        .await
        .expect_err("a corrupt PEM must not yield a bundle");

    assert!(
        matches!(err, SdkError::Tls(_)),
        "expected SdkError::Tls, got {err:?}"
    );
}

#[tokio::test]
async fn pairing_rejects_a_bridge_pem_that_smuggles_a_private_key() {
    let ca = Arc::new(mock_bridge_ca());
    let (connector, _requests) = spawn_mock_lap(MockLapMode::LeakedPrivateKey, ca);

    let config = LapPairingConfig::new().with_timeout(Duration::from_secs(5));
    let err = pair_lutron_bridge_with_connector(&connector, config)
        .await
        .expect_err("a PEM bundle with a private key block must not be accepted");

    match err {
        SdkError::Tls(message) => {
            assert!(
                message.contains("non-certificate block"),
                "unexpected PEM rejection message: {message}"
            );
            assert!(
                !message.contains("PRIVATE KEY"),
                "the rejection must not echo key armour: {message}"
            );
        }
        other => panic!("expected SdkError::Tls, got {other:?}"),
    }
}

#[tokio::test]
async fn pairing_rejects_wildcard_and_public_egress_cidrs() {
    let ca = mock_bridge_ca();
    let config = LapPairingConfig::new().with_timeout(Duration::from_millis(200));

    for cidr in [
        "0.0.0.0/0",
        "::/0",
        "8.8.8.0/24",
        "203.0.113.0/24",
        "10.0.0.0/7",
        "172.32.0.0/16",
        "169.254.0.0/16",
    ] {
        let cidrs = [cidr.to_string()];
        let err = pair_lutron_bridge(
            "127.0.0.1",
            "localhost",
            ca.pem.clone(),
            None,
            &cidrs,
            config.clone(),
        )
        .await
        .expect_err("non-private allowed_cidrs must be rejected before any dial");
        assert!(
            matches!(err, SdkError::EgressDenied(_)),
            "CIDR {cidr} must be rejected as non-private, got {err:?}"
        );
    }

    // A strictly private CIDR list is accepted (the loopback dial itself is not asserted here).
    let loopback_cidrs = ["127.0.0.0/8".to_string()];
    let attempt = pair_lutron_bridge(
        "127.0.0.1",
        "localhost",
        ca.pem.clone(),
        None,
        &loopback_cidrs,
        config,
    )
    .await;
    assert!(
        !matches!(attempt, Err(SdkError::EgressDenied(_))),
        "a strictly private CIDR must pass policy validation, got {attempt:?}"
    );
}

#[tokio::test]
async fn shutdown_written_as_false_does_not_cancel_pairing() {
    let ca = Arc::new(mock_bridge_ca());
    let (connector, _requests) = spawn_mock_lap(MockLapMode::NeverGrant, ca);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let config = LapPairingConfig::new().with_timeout(Duration::from_millis(300));

    // A sender writing `false` wakes `changed()` but must not be read as a cancellation.
    shutdown_tx
        .send(false)
        .expect("the watch channel still has a receiver");

    let err = pair_lutron_bridge_with_connector_with_shutdown(&connector, config, &mut shutdown_rx)
        .await
        .expect_err("no physical-access grant must still time out");

    assert!(
        matches!(err, SdkError::Timeout(_)),
        "a false shutdown write must not cancel the ceremony, got {err:?}"
    );

    // ...while a real `true` does cancel promptly.
    let (connector, _requests) =
        spawn_mock_lap(MockLapMode::NeverGrant, Arc::new(mock_bridge_ca()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(true);
    let err = pair_lutron_bridge_with_connector_with_shutdown(
        &connector,
        LapPairingConfig::new().with_timeout(Duration::from_secs(30)),
        &mut shutdown_rx,
    )
    .await
    .expect_err("shutdown must cancel pairing");
    assert!(
        matches!(err, SdkError::Disconnected(_)),
        "expected a shutdown cancellation, got {err:?}"
    );
    drop(shutdown_tx);
}

#[tokio::test]
async fn tls_adapter_denies_public_and_metadata_dials_via_its_egress_policy() {
    let ca = mock_bridge_ca();
    let config = LutronConfig::default();

    for host in [
        "8.8.8.8",
        "203.0.113.9",
        "169.254.169.254",
        "100.100.100.200",
    ] {
        let tls_config = TlsConnectorConfig::new(format!("{host}:8081"), "bridge.local")
            .pin_only_custom_ca(ca.pem.clone());

        // Building the adapter succeeds: the policy is enforced on the dial, not at build time.
        build_lutron_tls_adapter(config.clone(), tls_config.clone())
            .expect("the TLS adapter builds for an unreachable host");

        let connector = build_lutron_tls_connector(&config, tls_config)
            .expect("the egress-hardened connector builds");
        let err = connector
            .connect()
            .await
            .expect_err("the enforced EgressPolicy must refuse a public dial");
        assert!(
            matches!(err, SdkError::EgressDenied(_)),
            "host {host} must be denied by the adapter's egress policy, got {err:?}"
        );
    }
}

#[tokio::test]
async fn pairing_refuses_public_and_cloud_metadata_hosts() {
    let ca = mock_bridge_ca();
    let cidrs = LutronConfig::default().egress_cidrs;
    let config = LapPairingConfig::new().with_timeout(Duration::from_millis(500));

    for host in [
        "169.254.169.254",
        "100.100.100.200",
        "8.8.8.8",
        "203.0.113.9",
    ] {
        let err = pair_lutron_bridge(
            host,
            "localhost",
            ca.pem.clone(),
            None,
            &cidrs,
            config.clone(),
        )
        .await
        .expect_err("the SSRF guard must refuse non-local LAP hosts");
        assert!(
            matches!(err, SdkError::EgressDenied(_)),
            "host {host} must be denied before dialing, got {err:?}"
        );
    }

    // Loopback passes the guard, so the failure (if any) is a dial failure, never egress denial.
    let loopback = pair_lutron_bridge(
        "127.0.0.1",
        "localhost",
        ca.pem.clone(),
        None,
        &cidrs,
        config,
    )
    .await;
    assert!(
        !matches!(loopback, Err(SdkError::EgressDenied(_))),
        "loopback must pass the local-only guard, got {loopback:?}"
    );
}

#[test]
fn pairing_config_and_lap_tls_defaults_are_safe() {
    let defaults = LapPairingConfig::default();
    assert_eq!(defaults.display_name, "totem");
    assert!(!defaults.device_uid.is_empty());
    assert_eq!(defaults.timeout, DEFAULT_LAP_PAIRING_TIMEOUT);
    assert_eq!(defaults.max_line_bytes, MAX_LAP_LINE_BYTES);
    defaults.validate().expect("defaults are valid");

    assert!(LapPairingConfig::new()
        .with_display_name("")
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_display_name("x".repeat(65))
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_display_name("tot\nem")
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_device_uid("")
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_device_uid("u".repeat(129))
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_timeout(Duration::ZERO)
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_max_line_bytes(1023)
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_max_line_bytes(1024)
        .validate()
        .is_ok());
    assert!(LapPairingConfig::new()
        .with_max_line_bytes(MAX_LAP_MAX_LINE_BYTES + 1)
        .validate()
        .is_err());
    assert!(LapPairingConfig::new()
        .with_max_line_bytes(MAX_LAP_MAX_LINE_BYTES)
        .validate()
        .is_ok());

    // Every default config mints a distinct device UID.
    assert_ne!(
        LapPairingConfig::new().device_uid,
        LapPairingConfig::new().device_uid
    );

    // LAP TLS pins the bridge CA only; public roots are never trusted.
    let tls = lap_tls_config(
        "192.168.1.10",
        "bridge.local",
        b"pinned-ca-pem".to_vec(),
        None,
        None,
    );
    assert_eq!(tls.addr, format!("192.168.1.10:{DEFAULT_LAP_PORT}"));
    assert!(!tls.use_webpki_roots);
    assert_eq!(tls.extra_ca_pems.len(), 1);
    assert!(tls.client_cert_pem.is_none());
    assert!(tls.client_key_pem.is_none());
}
