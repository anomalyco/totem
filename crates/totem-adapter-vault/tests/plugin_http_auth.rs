//! A plugin's HTTP auth and secrets, performed by the broker on the hub (decision 0015):
//! RFC 7616 digest (SHA-256, MD5 for older devices), basic and bearer; `secret://` as a whole
//! query value; an unset optional secret left out; no secret over plain `http` unless the
//! manifest says `cleartext`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use parking_lot::Mutex;
use tokio::net::TcpListener;
use totem_adapter_vault::egress::{
    digest_response, parse_digest_challenge, EgressOptions, HttpAuth,
};
use totem_adapter_vault::{
    EgressBroker, EgressRequest, SecretEntry, SecretKind, SecretValue, VaultError, VaultStore,
};
use totem_core::{
    AdapterManifest, EgressRule, Path, PrincipalId, PrincipalKind, SandboxCapability, SecretMode,
    SubscriberClass,
};

const PASSWORD: &str = "correct horse battery";

fn manifest(secrets: &[&str]) -> AdapterManifest {
    let mut sandbox = vec![SandboxCapability::Egress(EgressRule::LocalOnly {
        cidrs: vec!["127.0.0.0/8".to_string()],
    })];
    for name in secrets {
        sandbox.push(SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: format!("secret://{name}"),
        }));
    }
    AdapterManifest {
        name: "plugin".to_string(),
        version: "0.1.0".to_string(),
        principal: PrincipalId::new("/adapters/plugin").unwrap(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/plugin").unwrap(),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: Vec::new(),
        bus_grants: Vec::new(),
        sandbox,
    }
}

fn broker_with(secrets: &[(&str, &str)]) -> EgressBroker {
    let store = Arc::new(VaultStore::in_memory());
    for (name, value) in secrets {
        store
            .put(SecretEntry::new(
                PrincipalId::new("/adapters/plugin").unwrap(),
                *name,
                vec!["127.0.0.1".to_string()],
                SecretKind::StaticToken,
                SecretValue::from_utf8(*value),
                None,
            ))
            .unwrap();
    }
    EgressBroker::new(store)
}

fn get_request(url: String, headers: Vec<(&str, &str)>) -> EgressRequest {
    EgressRequest {
        method: "GET".to_string(),
        url,
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: None,
        timeout_ms: Some(2_000),
    }
}

/// One request a fake device saw: its Authorization header, its query and every header.
type SeenRequest = (Option<String>, HashMap<String, String>, Vec<String>);

/// What one fake device saw.
#[derive(Default)]
struct Seen {
    requests: Vec<SeenRequest>,
}

#[derive(Clone)]
struct Device {
    seen: Arc<Mutex<Seen>>,
    challenge: &'static str,
}

fn header_dump(headers: &HeaderMap) -> Vec<String> {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap_or("")))
        .collect()
}

/// A device that demands digest auth with `challenge`, and checks the answer against
/// `PASSWORD`.
async fn digest_device(
    State(device): State<Device>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    device
        .seen
        .lock()
        .requests
        .push((auth.clone(), query, header_dump(&headers)));
    let Some(auth) = auth else {
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", device.challenge)],
            "",
        )
            .into_response();
    };
    let params: HashMap<String, String> = auth
        .trim_start_matches("Digest ")
        .split(", ")
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.trim_matches('"').to_string()))
        .collect();
    let challenge = parse_digest_challenge(device.challenge).unwrap();
    let expected = digest_response(
        &challenge,
        "GET",
        &params["uri"],
        &params["username"],
        PASSWORD,
        params.get("nc").map(String::as_str).unwrap_or(""),
        params.get("cnonce").map(String::as_str).unwrap_or(""),
    )
    .unwrap();
    if params["response"] == expected && params["username"] == "admin" {
        (StatusCode::OK, "{\"ok\":true}").into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "bad digest").into_response()
    }
}

/// A device that answers 200 with what it was sent.
async fn echo_device(
    State(device): State<Device>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = format!("{query:?}");
    device
        .seen
        .lock()
        .requests
        .push((auth, query, header_dump(&headers)));
    (StatusCode::OK, body).into_response()
}

async fn spawn(device: Device, digest: bool) -> std::net::SocketAddr {
    let router = if digest {
        Router::new().route("/rpc/Shelly.GetStatus", get(digest_device))
    } else {
        Router::new().route("/list", get(echo_device))
    }
    .with_state(device);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

fn device(challenge: &'static str) -> Device {
    Device {
        seen: Arc::new(Mutex::new(Seen::default())),
        challenge,
    }
}

fn digest_auth() -> Option<HttpAuth> {
    Some(HttpAuth::Digest {
        user: "admin".to_string(),
        secret: "secret://password".to_string(),
    })
}

#[tokio::test]
async fn digest_sha256_answers_the_challenge_with_a_password_read_on_the_hub() {
    let dev = device(
        "Digest qop=\"auth\", realm=\"shellyplus1-a8032ab1\", nonce=\"60dc59c6\", algorithm=SHA-256",
    );
    let addr = spawn(dev.clone(), true).await;
    let broker = broker_with(&[("password", PASSWORD)]);
    let response = broker
        .execute_with(
            &manifest(&["password"]),
            get_request(format!("http://{addr}/rpc/Shelly.GetStatus"), vec![]),
            &EgressOptions::plugin(digest_auth(), false),
        )
        .await
        .expect("digest is answered");
    assert_eq!(
        response.status,
        200,
        "{:?}",
        String::from_utf8_lossy(&response.body)
    );

    let seen = dev.seen.lock();
    assert_eq!(seen.requests.len(), 2, "one challenge, one answer");
    assert!(
        seen.requests[0].0.is_none(),
        "the first request carries no auth"
    );
    let answer = seen.requests[1].0.as_deref().unwrap();
    assert!(answer.contains("algorithm=SHA-256"), "{answer}");
    for (_, _, headers) in &seen.requests {
        assert!(!headers.iter().any(|h| h.contains(PASSWORD)), "{headers:?}");
    }
}

#[tokio::test]
async fn digest_falls_back_to_md5_for_an_older_device() {
    let dev = device("Digest realm=\"old\", nonce=\"abc123\", qop=\"auth\"");
    let addr = spawn(dev.clone(), true).await;
    let broker = broker_with(&[("password", PASSWORD)]);
    let response = broker
        .execute_with(
            &manifest(&["password"]),
            get_request(format!("http://{addr}/rpc/Shelly.GetStatus"), vec![]),
            &EgressOptions::plugin(digest_auth(), false),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(dev.seen.lock().requests[1]
        .0
        .as_deref()
        .unwrap()
        .contains("algorithm=MD5"));
}

#[tokio::test]
async fn an_unset_password_skips_digest_and_the_401_comes_back() {
    let dev = device("Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256, qop=\"auth\"");
    let addr = spawn(dev.clone(), true).await;
    let broker = broker_with(&[]);
    let response = broker
        .execute_with(
            &manifest(&["password"]),
            get_request(format!("http://{addr}/rpc/Shelly.GetStatus"), vec![]),
            &EgressOptions::plugin(digest_auth(), false),
        )
        .await
        .expect("no password is not an error, the device's 401 is the answer");
    assert_eq!(response.status, 401);
    assert_eq!(
        dev.seen.lock().requests.len(),
        1,
        "no answer to the challenge"
    );
}

#[tokio::test]
async fn a_host_the_request_was_redirected_to_gets_no_digest_answer() {
    // A second listener on another port: another origin, still inside the manifest's range.
    let other = device("Digest realm=\"r\", nonce=\"chosen\", algorithm=SHA-256, qop=\"auth\"");
    let other_addr = spawn(other.clone(), true).await;
    let location = format!("http://{other_addr}/rpc/Shelly.GetStatus");
    let router = Router::new().route(
        "/rpc/Shelly.GetStatus",
        get(move || {
            let location = location.clone();
            async move { (StatusCode::FOUND, [("location", location)], "").into_response() }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let broker = broker_with(&[("password", PASSWORD)]);
    let response = broker
        .execute_with(
            &manifest(&["password"]),
            get_request(format!("http://{addr}/rpc/Shelly.GetStatus"), vec![]),
            &EgressOptions::plugin(digest_auth(), false),
        )
        .await
        .expect("the redirected host's 401 comes back as the answer");
    assert_eq!(response.status, 401);
    let seen = other.seen.lock();
    assert_eq!(seen.requests.len(), 1, "no answer to the challenge");
    assert!(seen.requests[0].0.is_none(), "{:?}", seen.requests[0].0);
}

#[tokio::test]
async fn a_query_secret_is_injected_on_the_hub_and_redacted_from_the_reply() {
    let dev = device("");
    let addr = spawn(dev.clone(), false).await;
    let broker = broker_with(&[("token", "nuki-token-123")]);
    let response = broker
        .execute_with(
            &manifest(&["token"]),
            get_request(
                format!("http://{addr}/list?token=secret://token&x=1"),
                vec![],
            ),
            &EgressOptions::plugin(None, true),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let seen = dev.seen.lock();
    assert_eq!(
        seen.requests[0].1.get("token").map(String::as_str),
        Some("nuki-token-123")
    );
    assert_eq!(seen.requests[0].1.get("x").map(String::as_str), Some("1"));
    let body = String::from_utf8_lossy(&response.body);
    assert!(!body.contains("nuki-token-123"), "{body}");
    assert!(body.contains("[REDACTED]"), "{body}");
}

#[tokio::test]
async fn a_percent_encoded_query_placeholder_is_still_injected() {
    let dev = device("");
    let addr = spawn(dev.clone(), false).await;
    let broker = broker_with(&[("token", "nuki-token-123")]);
    broker
        .execute_with(
            &manifest(&["token"]),
            get_request(
                format!("http://{addr}/list?token=secret%3A%2F%2Ftoken"),
                vec![],
            ),
            &EgressOptions::plugin(None, true),
        )
        .await
        .unwrap();
    assert_eq!(
        dev.seen.lock().requests[0]
            .1
            .get("token")
            .map(String::as_str),
        Some("nuki-token-123")
    );
}

#[tokio::test]
async fn an_unset_query_secret_removes_its_pair() {
    let dev = device("");
    let addr = spawn(dev.clone(), false).await;
    let broker = broker_with(&[]);
    broker
        .execute_with(
            &manifest(&["token"]),
            get_request(
                format!("http://{addr}/list?token=secret://token&x=1"),
                vec![("X-Api-Key", "secret://token")],
            ),
            &EgressOptions::plugin(None, true),
        )
        .await
        .unwrap();
    let seen = dev.seen.lock();
    assert!(
        !seen.requests[0].1.contains_key("token"),
        "{:?}",
        seen.requests[0].1
    );
    assert_eq!(seen.requests[0].1.get("x").map(String::as_str), Some("1"));
    assert!(
        !seen.requests[0]
            .2
            .iter()
            .any(|h| h.starts_with("x-api-key")),
        "the header naming an unset secret is removed: {:?}",
        seen.requests[0].2
    );
}

#[tokio::test]
async fn a_secret_crosses_plain_http_only_when_the_manifest_says_cleartext() {
    let dev = device("");
    let addr = spawn(dev.clone(), false).await;
    let broker = broker_with(&[("token", "nuki-token-123"), ("password", PASSWORD)]);
    let refusals = [
        (
            format!("http://{addr}/list?token=secret://token"),
            vec![],
            None,
        ),
        (
            format!("http://{addr}/list"),
            vec![("X-Token", "secret://token")],
            None,
        ),
        (
            format!("http://{addr}/list"),
            vec![],
            Some(HttpAuth::Basic {
                user: "admin".to_string(),
                secret: "password".to_string(),
            }),
        ),
        (
            format!("http://{addr}/list"),
            vec![],
            Some(HttpAuth::Bearer {
                secret: "token".to_string(),
            }),
        ),
    ];
    for (url, headers, auth) in refusals {
        let err = broker
            .execute_with(
                &manifest(&["token", "password"]),
                get_request(url.clone(), headers),
                &EgressOptions::plugin(auth, false),
            )
            .await
            .expect_err("plain http with a secret and no cleartext is refused");
        match err {
            VaultError::InvalidUrl { reason, .. } => {
                assert!(reason.contains("cleartext"), "{reason}")
            }
            other => panic!("{url}: {other:?}"),
        }
    }
    assert!(
        dev.seen.lock().requests.is_empty(),
        "nothing reached the device"
    );

    // The guest's own Authorization is dropped: the host owns auth.
    broker
        .execute_with(
            &manifest(&["token", "password"]),
            get_request(
                format!("http://{addr}/list"),
                vec![("Authorization", "Basic forged")],
            ),
            &EgressOptions::plugin(
                Some(HttpAuth::Basic {
                    user: "admin".to_string(),
                    secret: "password".to_string(),
                }),
                true,
            ),
        )
        .await
        .unwrap();
    broker
        .execute_with(
            &manifest(&["token", "password"]),
            get_request(format!("http://{addr}/list"), vec![]),
            &EgressOptions::plugin(
                Some(HttpAuth::Bearer {
                    secret: "secret://token".to_string(),
                }),
                true,
            ),
        )
        .await
        .unwrap();
    let seen = dev.seen.lock();
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("admin:{PASSWORD}"));
    assert_eq!(
        seen.requests[0].0.as_deref(),
        Some(format!("Basic {basic}").as_str())
    );
    assert_eq!(seen.requests[1].0.as_deref(), Some("Bearer nuki-token-123"));
}

#[tokio::test]
async fn a_secret_must_be_a_whole_query_value() {
    let broker = broker_with(&[("token", "t")]);
    for url in [
        "http://127.0.0.1:9/list?token=abc-secret://token",
        "http://127.0.0.1:9/list?secret://token=1",
    ] {
        let err = broker
            .execute_with(
                &manifest(&["token"]),
                get_request(url.to_string(), vec![]),
                &EgressOptions::plugin(None, true),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, VaultError::InvalidPlaceholder(_)),
            "{url}: {err:?}"
        );
    }
}

#[tokio::test]
async fn the_original_rules_still_refuse_a_missing_secret() {
    let broker = broker_with(&[]);
    let err = broker
        .execute(
            &manifest(&["token"]),
            get_request(
                "http://127.0.0.1:9/list".to_string(),
                vec![("X-Token", "secret://token")],
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, VaultError::SecretNotFound { .. }), "{err:?}");
}
