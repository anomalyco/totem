//! Integration tests for the shipped `HttpOAuthRefresher`.
//!
//! Both wire shapes are exercised against a real local HTTP server bound to an ephemeral
//! loopback port: the JSON-brokered refresh and the RFC 6749 form-urlencoded refresh grant.
//! Nothing here contacts a real token endpoint.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use wrath_adapter_vault::{
    EgressBroker, HttpOAuthRefresher, InMemoryVault, OAuthCredential, OAuthRefresher, SecretValue,
    VaultStore,
};

/// What one mock token endpoint saw and what it should answer.
#[derive(Clone, Default)]
struct TokenServer {
    seen: Arc<Mutex<Vec<(String, String)>>>,
    access_token: Arc<Mutex<String>>,
    expires_in: Arc<Mutex<Option<u64>>>,
    rotated_refresh: Arc<Mutex<Option<String>>>,
}

impl TokenServer {
    fn with_answer(access_token: &str, expires_in: Option<u64>, rotated: Option<&str>) -> Self {
        let server = Self::default();
        *server.access_token.lock().unwrap() = access_token.to_string();
        *server.expires_in.lock().unwrap() = expires_in;
        *server.rotated_refresh.lock().unwrap() = rotated.map(str::to_string);
        server
    }

    fn last(&self) -> Option<(String, String)> {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last()
            .cloned()
    }
}

async fn token_endpoint(
    State(server): State<TokenServer>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, StatusCode> {
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    server
        .seen
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((content_type, body));

    let access_token = server
        .access_token
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let mut payload = json!({ "access_token": access_token, "token_type": "Bearer" });
    if let Some(seconds) = *server
        .expires_in
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        payload["expires_in"] = json!(seconds);
    }
    if let Some(rotated) = server
        .rotated_refresh
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        payload["refresh_token"] = json!(rotated);
    }
    Ok(Json(payload))
}

async fn spawn_token_server(server: TokenServer) -> String {
    let app = Router::new()
        .route("/oauth2/token", post(token_endpoint))
        .with_state(server);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock token server should bind a loopback port");
    let addr = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock token server should serve");
    });
    format!("http://{addr}/oauth2/token")
}

fn credential(token_url: &str) -> OAuthCredential {
    OAuthCredential {
        token_auth: Default::default(),
        pkce_bootstrap: None,
        token_url: token_url.to_string(),
        client_id: String::new(),
        client_secret: None,
        access_token: SecretValue::from_utf8("stale-access"),
        refresh_token: Some(SecretValue::from_utf8("refresh-0")),
        scopes: Vec::new(),
        allowed_hosts: vec!["127.0.0.1".to_string()],
        expires_at: Some(Utc::now() - ChronoDuration::hours(1)),
    }
}

#[tokio::test]
async fn json_brokered_refresh_posts_the_refresh_token_as_json() {
    let server = TokenServer::with_answer("fresh-access", Some(120), Some("refresh-1"));
    let token_url = spawn_token_server(server.clone()).await;

    let refreshed = HttpOAuthRefresher::new()
        .refresh(&credential(&token_url))
        .await
        .expect("the JSON-brokered refresh succeeds");

    assert_eq!(
        refreshed.access_token.as_str().expect("utf-8 token"),
        "fresh-access"
    );
    assert_eq!(
        refreshed
            .refresh_token
            .as_ref()
            .expect("rotated refresh token")
            .as_str()
            .expect("utf-8 token"),
        "refresh-1"
    );
    let expires_at = refreshed.expires_at.expect("expiry is always reported");
    let remaining = expires_at - Utc::now();
    assert!(
        remaining > ChronoDuration::seconds(100) && remaining <= ChronoDuration::seconds(121),
        "expires_in should be honoured, got {remaining}"
    );

    let (content_type, body) = server.last().expect("the endpoint saw the request");
    assert!(
        content_type.starts_with("application/json"),
        "JSON-brokered refresh must use application/json, got {content_type}"
    );
    let payload: Value = serde_json::from_str(&body).expect("the body is JSON");
    assert_eq!(payload, json!({ "refresh_token": "refresh-0" }));
}

#[tokio::test]
async fn form_refresh_uses_the_rfc_6749_grant_and_defaults_a_missing_expiry() {
    let server = TokenServer::with_answer("fresh-access", None, None);
    let token_url = spawn_token_server(server.clone()).await;

    let mut cred = credential(&token_url);
    cred.client_id = "partner-client".to_string();
    cred.client_secret = Some(SecretValue::from_utf8("partner-secret"));

    let refreshed = HttpOAuthRefresher::new()
        .refresh(&cred)
        .await
        .expect("the form-encoded refresh succeeds");

    assert_eq!(
        refreshed.access_token.as_str().expect("utf-8 token"),
        "fresh-access"
    );
    assert!(refreshed.refresh_token.is_none());
    let expires_at = refreshed.expires_at.expect("default expiry is reported");
    let remaining = expires_at - Utc::now();
    assert!(
        remaining > ChronoDuration::seconds(2990) && remaining <= ChronoDuration::seconds(3001),
        "a missing expires_in defaults to 3000s, got {remaining}"
    );

    let (content_type, body) = server.last().expect("the endpoint saw the request");
    assert!(
        content_type.starts_with("application/x-www-form-urlencoded"),
        "RFC 6749 refresh must be form-encoded, got {content_type}"
    );
    for expected in [
        "grant_type=refresh_token",
        "refresh_token=refresh-0",
        "client_id=partner-client",
        "client_secret=partner-secret",
    ] {
        assert!(
            body.contains(expected),
            "form body must contain {expected}: {body}"
        );
    }
}

#[tokio::test]
async fn non_https_non_loopback_and_missing_refresh_tokens_fail_closed() {
    let refresher = HttpOAuthRefresher::new();

    for token_url in [
        "http://example.com/oauth2/token",
        "http://127.0.0.1.evil.example/token",
        "ftp://127.0.0.1/token",
        "not a url",
    ] {
        let error = match refresher.refresh(&credential(token_url)).await {
            Ok(_) => panic!("a non-https, non-loopback endpoint must be refused"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("token_url"),
            "unexpected error for {token_url}: {error}"
        );
    }

    let url = spawn_token_server(TokenServer::with_answer("unused", Some(60), None)).await;
    let mut no_refresh = credential(&url);
    no_refresh.refresh_token = None;
    let error = match refresher.refresh(&no_refresh).await {
        Ok(_) => panic!("a credential without a refresh token cannot refresh"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("refresh token"), "{error}");
}

#[tokio::test]
async fn egress_broker_with_http_oauth_refreshes_a_sealed_credential() {
    let server = TokenServer::with_answer("broker-fresh", Some(3600), Some("broker-rotated"));
    let token_url = spawn_token_server(server).await;

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let broker = EgressBroker::with_http_oauth(Arc::clone(&store));
    let principal = wrath_core::PrincipalId::new("/adapters/test").expect("principal");

    broker
        .oauth()
        .store_credential(principal.clone(), "oauth_main", credential(&token_url))
        .expect("the credential seals");

    let entry = broker
        .oauth()
        .resolve_if_oauth(&principal, "oauth_main")
        .await
        .expect("the broker refreshes")
        .expect("an OAuth entry exists");
    assert_eq!(
        entry.value.as_str().expect("utf-8 token"),
        "broker-fresh",
        "the broker must seal and return the refreshed access token"
    );

    // The sealed bundle carries the rotated refresh token, never the old one.
    let bundle = store
        .get(&principal, "__oauth_bundle:oauth_main")
        .expect("vault read")
        .expect("the sealed bundle exists");
    let bundle: Value = serde_json::from_slice(bundle.value.as_bytes()).expect("bundle is JSON");
    assert_eq!(
        bundle["refresh_token_b64"],
        json!("YnJva2VyLXJvdGF0ZWQ="),
        "the rotated refresh token is sealed"
    );
}

#[tokio::test]
async fn short_lived_access_token_is_reused_across_brokers() {
    let server = TokenServer::with_answer("brief-access", Some(20), None);
    let url = spawn_token_server(server.clone()).await;
    let store = Arc::new(VaultStore::in_memory());
    let principal = wrath_core::PrincipalId::new("/adapters/test").unwrap();
    let broker = EgressBroker::with_http_oauth(store.clone());
    broker
        .oauth()
        .register(principal.clone(), "access", credential(&url))
        .unwrap();
    for _ in 0..2 {
        let next = EgressBroker::with_http_oauth(store.clone());
        let entry = next
            .oauth()
            .resolve_if_oauth(&principal, "access")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.value.as_str().unwrap(), "brief-access");
    }
    assert_eq!(server.seen.lock().unwrap().len(), 1);
}
