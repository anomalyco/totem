//! End-to-end verification and Fable 5.2 security regression tests for `wrath-adapter-vault`:
//! - Argon2id + ChaCha20-Poly1305 encrypted-at-rest local vault + AAD tamper protection
//! - OAuth token broker persistence across restarts + concurrent refresh serialization
//! - Removable `VaultAdapter` on `wrath-core` `EventBus` & `Supervisor` + metadata-only audit events
//! - SSRF / DNS-rebinding / RFC1918 / loopback / link-local / metadata / embedded-IPv4 IPv6 blocking
//! - Cross-host redirect header stripping
//! - Compressed / Range / TRACE redaction-bypass hardening & response-echo secret redaction
//! - Secret expiration (`expires_at`), `HmacSigningKey` kind separation, timeout clamping
//! - No-TPM persistent `RadioKey` vs ephemeral `CloudToken` Argon2id backup export/import

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde_json::json;
use sha2::Sha256;
use tokio::net::TcpListener;
use wrath_adapter_vault::{
    extract_embedded_ipv4, is_restricted_ip, schema_secret_list_request,
    schema_secret_list_response, schema_secret_revoked, schema_secret_stored, schema_vault_audit,
    BackupKdfParams, BackupScope, EgressBroker, EgressBrokerConfig, EgressRequest,
    EncryptedBackupEnvelope, EncryptedFileVault, OAuthBroker, OAuthCredential, OAuthRefresher,
    RefreshedToken, SecretEntry, SecretKind, SecretValue, StaticDnsResolver, VaultAdapter,
    VaultBackend, VaultError, VaultListResponse, VaultStore, BACKUP_FORMAT_VERSION,
    BACKUP_KDF_ARGON2ID, VAULT_FORMAT_VERSION,
};
use wrath_core::{
    AdapterManifest, BusAction, DeliveryClass, EgressRule, Event, EventBus, Grant, GrantEffect,
    GrantTarget, Origin, Path, PrincipalId, PrincipalKind, Route, RouteFilter, SandboxCapability,
    SchemaPattern, SecretMode, SubscriberClass, Supervisor,
};

type HmacSha256 = Hmac<Sha256>;

fn test_manifest(principal: &str, sandbox: Vec<SandboxCapability>) -> AdapterManifest {
    AdapterManifest {
        name: "test-adapter".to_string(),
        version: "0.1.0".to_string(),
        principal: PrincipalId::new(principal).unwrap(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new(principal).unwrap(),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: Vec::new(),
        bus_grants: Vec::new(),
        sandbox,
    }
}

fn fast_argon2_params() -> BackupKdfParams {
    BackupKdfParams {
        memory_kib: 4096,
        iterations: 2,
        parallelism: 1,
    }
}

async fn spawn_axum(router: Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

#[test]
fn encrypted_file_vault_uses_argon2id_header_seals_aead_and_detects_aad_tamper() {
    let dir = std::env::temp_dir().join(format!("wrath-vault-test-{}", uuid::Uuid::now_v7()));
    let vault_path = dir.join("vault.json");
    let master = b"correct-horse-battery-staple-master-passphrase";
    let secret_plaintext = "tok_live_top_secret_987654321";

    let adapter_id = PrincipalId::new("/adapters/weather").unwrap();
    let entry = SecretEntry::new(
        adapter_id.clone(),
        "api_key",
        vec!["api.weather.example".to_string()],
        SecretKind::StaticToken,
        SecretValue::from_utf8(secret_plaintext),
        None,
    );

    // Debug output must never leak secret bytes.
    let debug_str = format!("{:?}", entry.value);
    assert_eq!(debug_str, "SecretValue([REDACTED])");
    assert!(!debug_str.contains(secret_plaintext));

    {
        let store =
            VaultStore::encrypted_file_with_params(&vault_path, master, fast_argon2_params())
                .unwrap();
        store.put(entry).unwrap();

        // Raw file on disk must have Argon2id header and ZERO plaintext secret bytes.
        let disk_contents = std::fs::read_to_string(&vault_path).unwrap();
        assert!(!disk_contents.contains(secret_plaintext));
        let disk_json: serde_json::Value = serde_json::from_str(&disk_contents).unwrap();
        assert_eq!(disk_json["version"], VAULT_FORMAT_VERSION);
        assert_eq!(disk_json["kdf"], BACKUP_KDF_ARGON2ID);
        assert_eq!(disk_json["kdf_params"]["memory_kib"], 4096);
        assert_eq!(disk_json["kdf_params"]["iterations"], 2);
        assert!(disk_json["salt_b64"].as_str().is_some_and(|s| !s.is_empty()));
    }

    // Reopen with the same master passphrase (reads Argon2id params from file header).
    {
        let store = VaultStore::encrypted_file(&vault_path, master).unwrap();
        let unsealed = store.get(&adapter_id, "api_key").unwrap().unwrap();
        assert_eq!(unsealed.value.as_str().unwrap(), secret_plaintext);
        assert_eq!(
            unsealed.metadata.allowed_hosts,
            vec!["api.weather.example".to_string()]
        );
    }

    // Reopen with a different passphrase -> refused before anything is read.
    {
        let err = VaultStore::encrypted_file(&vault_path, b"wrong-passphrase")
            .err()
            .expect("a wrong passphrase is refused at open");
        assert!(matches!(err, VaultError::WrongKey { .. }));
    }

    // Tamper with `allowed_hosts` on disk -> AAD check must reject decryption.
    {
        let raw = std::fs::read_to_string(&vault_path).unwrap();
        let tampered = raw.replace("api.weather.example", "evil.attacker.example");
        std::fs::write(&vault_path, tampered).unwrap();

        let vault = EncryptedFileVault::open_or_create(&vault_path, master).unwrap();
        let err = vault
            .get(&wrath_adapter_vault::SecretKey::new(adapter_id, "api_key"))
            .unwrap_err();
        assert!(matches!(err, VaultError::Crypto(_)));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

struct CountingRefresher {
    calls: AtomicUsize,
}

#[async_trait]
impl OAuthRefresher for CountingRefresher {
    async fn refresh(&self, credential: &OAuthCredential) -> Result<RefreshedToken, VaultError> {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let count = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let old_refresh = credential
            .refresh_token
            .as_ref()
            .expect("refresh token present")
            .as_str()
            .unwrap();
        Ok(RefreshedToken {
            access_token: SecretValue::from_utf8(format!("access_rotated_{count}")),
            refresh_token: Some(SecretValue::from_utf8(format!("{old_refresh}_next_{count}"))),
            expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
        })
    }
}

#[tokio::test]
async fn early_oauth_401_retries_once_and_invalidates_every_rejected_token() {
    for (method, always_refuse, expected_status, attempts) in [
        ("GET", false, 200, 2),
        ("HEAD", true, 401, 2),
        ("GET", true, 401, 2),
        ("POST", false, 200, 2),
        ("POST", true, 401, 2),
        ("PUT", false, 200, 2),
        ("PATCH", false, 200, 2),
        ("DELETE", false, 200, 2),
        ("OPTIONS", false, 401, 1),
    ] {
        let payload = if method == "POST" { r#"{"action":"start"}"# } else { "" };
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let addr = spawn_axum(Router::new().route(
            "/",
            axum::routing::any(move |received: axum::http::Method, headers: HeaderMap, body: String| {
                let attempt = seen.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_eq!(received, method);
                    assert_eq!(body, payload);
                    if attempt == 0 {
                        assert_eq!(headers["authorization"], "Bearer revoked");
                        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                    }
                    assert_eq!(headers["authorization"], "Bearer access_rotated_1");
                    let status = if always_refuse { StatusCode::UNAUTHORIZED } else { StatusCode::OK };
                    let echo = "revoked access_rotated_1";
                    (status, [("x-echo", echo)], echo).into_response()
                }
            }),
        ))
        .await;
        let manifest = test_manifest(
            "/adapters/test",
            vec![
                SandboxCapability::Egress(EgressRule::LocalOnly {
                    cidrs: vec!["127.0.0.1/32".into()],
                }),
                SandboxCapability::Secret(SecretMode::OpaqueHandle {
                    handle: "secret://access".into(),
                }),
            ],
        );
        let store = Arc::new(VaultStore::in_memory());
        let refresher = Arc::new(CountingRefresher {
            calls: AtomicUsize::new(0),
        });
        let oauth = Arc::new(OAuthBroker::new(store.clone(), refresher.clone()));
        oauth
            .register(
                manifest.principal.clone(),
                "access",
                OAuthCredential {
                    token_auth: Default::default(),
                    pkce_bootstrap: None,
                    token_url: "https://auth.example.test/token".into(),
                    client_id: "client".into(),
                    client_secret: None,
                    access_token: SecretValue::from_utf8("revoked"),
                    refresh_token: Some(SecretValue::from_utf8("refresh")),
                    scopes: vec![],
                    allowed_hosts: vec!["127.0.0.1".into()],
                    expires_at: None,
                },
            )
            .unwrap();
        let dns = Arc::new(StaticDnsResolver::new());
        dns.insert("127.0.0.1", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let broker =
            EgressBroker::with_components(store, oauth.clone(), dns, EgressBrokerConfig::default());
        let response = broker
            .execute(
                &manifest,
                EgressRequest {
                    method: method.into(),
                    url: format!("http://{addr}/"),
                    headers: vec![("Authorization".into(), "Bearer secret://access".into())],
                    body: (!payload.is_empty()).then(|| payload.as_bytes().to_vec()),
                    timeout_ms: Some(2000),
                },
            )
            .await
            .unwrap();
        assert_eq!(response.status, expected_status, "{method}");
        if attempts == 2 {
            let redacted = "[REDACTED] [REDACTED]";
            assert!(response.headers.iter().any(|(key, value)| key == "x-echo" && value == redacted));
            if method != "HEAD" {
                assert_eq!(response.body, redacted.as_bytes());
            }
        }
        assert_eq!(requests.load(Ordering::SeqCst), attempts);
        assert_eq!(refresher.calls.load(Ordering::SeqCst), attempts - 1);
        oauth
            .resolve_if_oauth(&manifest.principal, "access")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            refresher.calls.load(Ordering::SeqCst),
            attempts - 1 + usize::from(expected_status == 401)
        );
    }
}

#[tokio::test]
async fn oauth_broker_persists_sealed_bundle_across_restarts_and_serializes_refreshes() {
    let dir = std::env::temp_dir().join(format!("wrath-oauth-test-{}", uuid::Uuid::now_v7()));
    let vault_path = dir.join("vault.json");
    let master = b"oauth-vault-passphrase";
    let adapter_id = PrincipalId::new("/adapters/cloud-sync").unwrap();

    // 1. Register expired OAuth credential in encrypted file vault, then drop broker & store.
    {
        let store = Arc::new(
            VaultStore::encrypted_file_with_params(&vault_path, master, fast_argon2_params())
                .unwrap(),
        );
        let oauth = OAuthBroker::disabled(Arc::clone(&store));
        oauth
            .register(
                adapter_id.clone(),
                "oauth_main",
                OAuthCredential {
                    token_auth: Default::default(),
                    pkce_bootstrap: None,
                    token_url: "https://auth.example.test/token".to_string(),
                    client_id: "client-1".to_string(),
                    client_secret: Some(SecretValue::from_utf8("client-secret")),
                    access_token: SecretValue::from_utf8("expired_access"),
                    refresh_token: Some(SecretValue::from_utf8("refresh_v1")),
                    scopes: vec!["read".to_string()],
                    allowed_hosts: vec!["api.example.test".to_string()],
                    expires_at: Some(Utc::now() - ChronoDuration::seconds(5)),
                },
            )
            .unwrap();

        // Internal OAuth bundle must NOT leak into list_metadata.
        let meta = store.list_metadata(Some(&adapter_id)).unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].secret_name, "oauth_main");

        for (scope, count) in [
            (BackupScope::All, 2),
            (
                BackupScope::Adapter {
                    adapter_id: adapter_id.clone(),
                },
                2,
            ),
            (
                BackupScope::Adapter {
                    adapter_id: PrincipalId::new("/adapters/other").unwrap(),
                },
                0,
            ),
            (BackupScope::RadioKeysOnly, 0),
        ] {
            let backup = store
                .export_encrypted_backup_with_params(master, scope, fast_argon2_params())
                .unwrap();
            assert_eq!(backup.record_count, count);
            let restored = Arc::new(VaultStore::in_memory());
            restored.import_encrypted_backup(&backup, master).unwrap();
            assert_eq!(restored.list_metadata(None).unwrap().len(), count / 2);
            let restored_oauth = OAuthBroker::disabled(restored);
            let bundle = restored_oauth
                .load_persisted_bundle(&adapter_id, "oauth_main")
                .unwrap();
            if count == 0 {
                assert!(bundle.is_none());
            } else {
                let bundle = bundle.unwrap();
                assert_eq!(
                    bundle.refresh_token.as_ref().unwrap().as_str().unwrap(),
                    "refresh_v1"
                );
                assert_eq!(
                    bundle.client_secret.as_ref().unwrap().as_str().unwrap(),
                    "client-secret"
                );
            }
        }
    }

    // 2. Reopen vault from disk with a brand-new OAuthBroker (simulating restart) and fire 8 concurrent resolves.
    {
        let reopened_store = Arc::new(VaultStore::encrypted_file(&vault_path, master).unwrap());
        let refresher = Arc::new(CountingRefresher {
            calls: AtomicUsize::new(0),
        });
        let reopened_oauth = Arc::new(OAuthBroker::new(
            Arc::clone(&reopened_store),
            refresher.clone(),
        ));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let broker = Arc::clone(&reopened_oauth);
            let id = adapter_id.clone();
            handles.push(tokio::spawn(async move {
                broker
                    .resolve_if_oauth(&id, "oauth_main")
                    .await
                    .unwrap()
                    .unwrap()
            }));
        }

        for handle in handles {
            let entry = handle.await.unwrap();
            assert_eq!(entry.value.as_str().unwrap(), "access_rotated_1");
        }
        assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);

        let other = Arc::new(VaultStore::encrypted_file(&vault_path, master).unwrap());
        let sign_in = reopened_oauth
            .load_persisted_bundle(&adapter_id, "oauth_main")
            .unwrap()
            .unwrap();
        let result = reopened_oauth.edit(&adapter_id, "new", |existing| {
            assert!(existing.is_none());
            OAuthBroker::disabled(other.clone())
                .register(adapter_id.clone(), "new", sign_in.clone())
                .unwrap();
            Ok::<_, ()>(sign_in)
        });
        assert!(result.is_err(), "a concurrent sign-in won the empty slot");
        assert!(other.delete(&adapter_id, "new").unwrap());

        // A separate writer deletes the grant between reading it for an edit
        // and committing that edit. The stale edit must not restore it.
        let result = reopened_oauth.edit(&adapter_id, "oauth_main", |existing| {
            assert!(other.delete(&adapter_id, "oauth_main").unwrap());
            Ok::<_, ()>(existing.unwrap())
        });
        assert!(result.is_err());
        assert!(!other.delete(&adapter_id, "oauth_main").unwrap());
        assert!(reopened_oauth
            .load_persisted_bundle(&adapter_id, "oauth_main")
            .unwrap()
            .is_none());
        assert!(reopened_store
            .get(&adapter_id, "oauth_main")
            .unwrap()
            .is_none());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn removable_vault_adapter_lists_metadata_and_emits_metadata_only_audit_events() {
    let bus = EventBus::new("bus-vault-test");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let vault_adapter = Arc::new(VaultAdapter::in_memory());

    let vault_path = Path::new("/adapters/vault").unwrap();
    let auditor = PrincipalId::new("/adapters/auditor").unwrap();
    bus.grants()
        .add_grant(
            Grant::new(
                auditor.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(vault_path.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
        )
        .unwrap();
    let audit_sub = bus.subscribe(Route::observer(
        auditor,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(vault_path.clone()),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Reliable { capacity: 32 },
    ));

    supervisor
        .start_root_adapter(Arc::clone(&vault_adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    // Wait briefly for the adapter task to register its schemas, Thing, audit sink & Route.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let caller = PrincipalId::new("/adapters/caller").unwrap();
    let secret_bytes = "never_emit_this_secret_on_bus";
    vault_adapter
        .store()
        .put(SecretEntry::new(
            caller.clone(),
            "api_key",
            vec!["api.example.test".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(secret_bytes),
            None,
        ))
        .unwrap();

    // Verify `vault.secret.stored@1` audit event was emitted with ZERO secret bytes.
    let stored_ev = tokio::time::timeout(Duration::from_secs(1), audit_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_ev.event.schema, schema_secret_stored());
    assert!(!stored_ev.event.payload.to_string().contains(secret_bytes));
    assert_eq!(stored_ev.event.payload["secret_name"], "api_key");
    if let Some(ack) = stored_ev.ack {
        ack.ack();
    }

    // Trigger an egress denial -> verify `vault.audit@1` emitted with outcome = "deny".
    let caller_manifest = test_manifest(
        "/adapters/caller",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    let _ = vault_adapter
        .broker()
        .execute(
            &caller_manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: "http://blocked.example.test/".to_string(),
                headers: vec![],
                body: None,
                timeout_ms: Some(1000),
            },
        )
        .await;

    let audit_ev = tokio::time::timeout(Duration::from_secs(1), audit_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(audit_ev.event.schema, schema_vault_audit());
    assert_eq!(audit_ev.event.payload["action"], "egress");
    assert_eq!(audit_ev.event.payload["outcome"], "deny");
    assert!(!audit_ev.event.payload.to_string().contains(secret_bytes));
    if let Some(ack) = audit_ev.ack {
        ack.ack();
    }

    // Grant caller permission to Request `vault.secret.list.request@1` and Receive response (C5).
    let vault_thing_id = bus.paths().resolve(&vault_path).expect("vault registered");
    bus.grants()
        .add_grant(Grant::new(
            caller.clone(),
            BusAction::Request,
            GrantTarget::ExactPath(vault_path.clone()),
            SchemaPattern::Exact(schema_secret_list_request()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            caller.clone(),
            BusAction::Receive,
            GrantTarget::ExactPath(vault_path.clone()),
            SchemaPattern::Exact(schema_secret_list_response()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let req = Event::request(
        vault_thing_id,
        vault_path,
        schema_secret_list_request(),
        json!({}),
        2000,
        caller.clone(),
        Origin::Adapter,
    );
    let resp = bus.request(req).await.unwrap();
    let resp_json = resp.payload.to_string();
    assert!(!resp_json.contains(secret_bytes));

    let parsed: VaultListResponse = serde_json::from_value(resp.payload).unwrap();
    assert_eq!(parsed.secrets.len(), 1);
    assert_eq!(parsed.secrets[0].secret_name, "api_key");
    assert_eq!(parsed.secrets[0].allowed_hosts, vec!["api.example.test"]);

    // Revoke secret -> verify `vault.secret.revoked@1` emitted.
    assert!(vault_adapter.store().delete(&caller, "api_key").unwrap());
    let mut saw_revoked = false;
    for _ in 0..4 {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), audit_sub.recv()).await
        {
            if let Some(ack) = ev.ack {
                ack.ack();
            }
            if ev.event.schema == schema_secret_revoked() {
                assert_eq!(ev.event.payload["secret_name"], "api_key");
                saw_revoked = true;
                break;
            }
        }
    }
    assert!(saw_revoked, "expected vault.secret.revoked@1 audit event");

    // Removing the vault adapter succeeds cleanly without breaking the core.
    assert!(supervisor.stop_adapter(&PrincipalId::new("/adapters/vault").unwrap()));
}

#[tokio::test]
async fn ssrf_dns_rebinding_and_embedded_ipv4_ipv6_prefixes_blocked() {
    // Verify embedded-IPv4 extraction helper directly.
    assert_eq!(
        extract_embedded_ipv4("64:ff9b::127.0.0.1".parse().unwrap()),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        extract_embedded_ipv4("64:ff9b:1::10.0.0.1".parse().unwrap()),
        Some(Ipv4Addr::new(10, 0, 0, 1))
    );
    assert_eq!(
        extract_embedded_ipv4("2002:7f00:0001::1".parse().unwrap()),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        extract_embedded_ipv4("::127.0.0.1".parse().unwrap()),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );
    // Teredo 2001:0000::/32 encodes ~127.0.0.1 == 0x80ff_fffe in the last 32 bits.
    assert_eq!(
        extract_embedded_ipv4("2001:0000:4136:e378:8000:63bf:80ff:fffe".parse().unwrap()),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );

    // Comprehensive restricted IP coverage including NAT64, 6to4, Teredo, IPv4-compat, non-2000::/3.
    let blocked_ips: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fd12:3456::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        IpAddr::V6("::127.0.0.1".parse().unwrap()),
        IpAddr::V6("64:ff9b::127.0.0.1".parse().unwrap()),
        IpAddr::V6("64:ff9b::169.254.169.254".parse().unwrap()),
        IpAddr::V6("64:ff9b:1::10.0.0.1".parse().unwrap()),
        IpAddr::V6("2002:7f00:0001::1".parse().unwrap()),
        IpAddr::V6("2002:a9fe:a9fe::1".parse().unwrap()),
        IpAddr::V6("2001:0000:4136:e378:8000:63bf:80ff:fffe".parse().unwrap()),
        IpAddr::V6("2001:db8::1".parse().unwrap()),
    ];
    for ip in blocked_ips {
        assert!(is_restricted_ip(ip), "expected {ip} to be restricted");
    }

    assert!(!is_restricted_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(!is_restricted_ip(
        "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
    ));

    // End-to-end EgressBroker DNS-rebinding & NAT64/6to4/Teredo SSRF blocking.
    let store = Arc::new(VaultStore::in_memory());
    let oauth = Arc::new(OAuthBroker::disabled(Arc::clone(&store)));
    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert("rebind-loopback.example.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    dns.insert(
        "rebind-metadata.example.test",
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    dns.insert(
        "rebind-nat64.example.test",
        vec![IpAddr::V6("64:ff9b::169.254.169.254".parse().unwrap())],
    );
    dns.insert(
        "rebind-6to4.example.test",
        vec![IpAddr::V6("2002:7f00:0001::1".parse().unwrap())],
    );
    dns.insert(
        "rebind-teredo.example.test",
        vec![IpAddr::V6(
            "2001:0000:4136:e378:8000:63bf:80ff:fffe".parse().unwrap(),
        )],
    );

    let broker = EgressBroker::with_components(
        Arc::clone(&store),
        oauth,
        dns,
        EgressBrokerConfig::default(),
    );

    let manifest = test_manifest(
        "/adapters/cloud-client",
        vec![SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec![
                "rebind-loopback.example.test".to_string(),
                "rebind-metadata.example.test".to_string(),
                "rebind-nat64.example.test".to_string(),
                "rebind-6to4.example.test".to_string(),
                "rebind-teredo.example.test".to_string(),
            ],
        })],
    );

    for rebind_url in [
        "http://rebind-loopback.example.test/api",
        "http://rebind-metadata.example.test/latest/meta-data/",
        "http://rebind-nat64.example.test/latest/meta-data/",
        "http://rebind-6to4.example.test/admin",
        "http://rebind-teredo.example.test/admin",
    ] {
        let err = broker
            .execute(
                &manifest,
                EgressRequest {
                    method: "GET".to_string(),
                    url: rebind_url.to_string(),
                    headers: vec![],
                    body: None,
                    timeout_ms: Some(1000),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, VaultError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {rebind_url}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn compressed_range_and_trace_redaction_bypass_blocked_on_secret_injected_requests() {
    type CapturedHeaders = Arc<Mutex<HashMap<String, String>>>;
    let seen_headers: CapturedHeaders = Arc::new(Mutex::new(HashMap::new()));
    let state = Arc::clone(&seen_headers);

    let router = Router::new()
        .route(
            "/inspect",
            get(
                |State(captured): State<CapturedHeaders>, headers: HeaderMap| async move {
                    let mut guard = captured.lock();
                    for (k, v) in &headers {
                        guard.insert(
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_string(),
                        );
                    }
                    (StatusCode::OK, "ok")
                },
            ),
        )
        .route(
            "/gzip-response",
            get(|| async move {
                (
                    StatusCode::OK,
                    [(
                        axum::http::header::CONTENT_ENCODING,
                        HeaderValue::from_static("gzip"),
                    )],
                    vec![0x1f, 0x8b, 0x08, 0x00],
                )
            }),
        )
        .with_state(state);
    let addr = spawn_axum(router).await;

    let store = Arc::new(VaultStore::in_memory());
    let adapter_id = PrincipalId::new("/adapters/redaction-hardening").unwrap();
    store
        .put(SecretEntry::new(
            adapter_id.clone(),
            "api_key",
            vec!["api.strict.test".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("strict_secret_value_12345"),
            None,
        ))
        .unwrap();

    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert("api.strict.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let broker = EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig::default(),
    );

    let manifest = test_manifest(
        "/adapters/redaction-hardening",
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["api.strict.test".to_string()],
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://api_key".to_string(),
            }),
        ],
    );

    // 1. TRACE method rejected when secret is injected.
    let trace_err = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "TRACE".to_string(),
                url: format!("http://api.strict.test:{}/inspect", addr.port()),
                headers: vec![("Authorization".to_string(), "Bearer secret://api_key".to_string())],
                body: None,
                timeout_ms: Some(2000),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(trace_err, VaultError::InvalidMethod(_)));

    // 2. Range / If-Range / TE / Accept-Encoding stripped; Accept-Encoding: identity forced.
    let resp = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://api.strict.test:{}/inspect", addr.port()),
                headers: vec![
                    ("Authorization".to_string(), "Bearer secret://api_key".to_string()),
                    ("Accept-Encoding".to_string(), "gzip, deflate, br".to_string()),
                    ("Range".to_string(), "bytes=0-15".to_string()),
                    ("If-Range".to_string(), "\"etag\"".to_string()),
                    ("TE".to_string(), "trailers".to_string()),
                ],
                body: None,
                timeout_ms: Some(2000),
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    {
        let captured = seen_headers.lock();
        assert_eq!(
            captured.get("accept-encoding").map(String::as_str),
            Some("identity")
        );
        assert!(!captured.contains_key("range"));
        assert!(!captured.contains_key("if-range"));
        assert!(!captured.contains_key("te"));
    }

    // 3. Upstream returning non-identity Content-Encoding: gzip MUST fail closed!
    let enc_err = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://api.strict.test:{}/gzip-response", addr.port()),
                headers: vec![("Authorization".to_string(), "Bearer secret://api_key".to_string())],
                body: None,
                timeout_ms: Some(2000),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(enc_err, VaultError::UnsupportedResponseEncoding { ref encoding } if encoding == "gzip"),
        "expected UnsupportedResponseEncoding(gzip), got {enc_err:?}"
    );
}

#[tokio::test]
async fn cross_host_redirect_strips_injected_authorization_and_secret_headers() {
    type CapturedHeaders = Arc<Mutex<HashMap<String, String>>>;

    let origin_received: CapturedHeaders = Arc::new(Mutex::new(HashMap::new()));
    let target_received: CapturedHeaders = Arc::new(Mutex::new(HashMap::new()));

    let target_state = Arc::clone(&target_received);
    let target_router = Router::new()
        .route(
            "/landing",
            get(
                |State(captured): State<CapturedHeaders>, headers: HeaderMap| async move {
                    let mut guard = captured.lock();
                    for (k, v) in &headers {
                        guard.insert(
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_string(),
                        );
                    }
                    (StatusCode::OK, "landed")
                },
            ),
        )
        .with_state(target_state);
    let target_addr = spawn_axum(target_router).await;

    let origin_state = (Arc::clone(&origin_received), target_addr.port());
    let origin_router = Router::new()
        .route(
            "/start",
            get(
                |State((captured, target_port)): State<(CapturedHeaders, u16)>,
                 headers: HeaderMap| async move {
                    {
                        let mut guard = captured.lock();
                        for (k, v) in &headers {
                            guard.insert(
                                k.as_str().to_ascii_lowercase(),
                                v.to_str().unwrap_or("").to_string(),
                            );
                        }
                    }
                    let location = format!("http://target.example.test:{target_port}/landing");
                    (
                        StatusCode::FOUND,
                        [(
                            axum::http::header::LOCATION,
                            HeaderValue::from_str(&location).unwrap(),
                        )],
                        "redirecting",
                    )
                        .into_response()
                },
            ),
        )
        .with_state(origin_state);
    let origin_addr = spawn_axum(origin_router).await;

    let store = Arc::new(VaultStore::in_memory());
    let adapter_id = PrincipalId::new("/adapters/redirect-test").unwrap();
    let api_secret = "ultra_secret_bearer_token_42";
    store
        .put(SecretEntry::new(
            adapter_id.clone(),
            "api_key",
            vec!["origin.example.test".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(api_secret),
            None,
        ))
        .unwrap();

    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert("origin.example.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    dns.insert("target.example.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let broker = EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig::default(),
    );

    let manifest = test_manifest(
        "/adapters/redirect-test",
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec![
                    "origin.example.test".to_string(),
                    "target.example.test".to_string(),
                ],
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://api_key".to_string(),
            }),
        ],
    );

    let resp = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://origin.example.test:{}/start", origin_addr.port()),
                headers: vec![
                    ("Authorization".to_string(), "Bearer secret://api_key".to_string()),
                    ("X-Custom-Token".to_string(), "secret://api_key".to_string()),
                    ("X-Safe-Header".to_string(), "keep-me".to_string()),
                ],
                body: None,
                timeout_ms: Some(3000),
            },
        )
        .await
        .unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"landed");

    let orig = origin_received.lock();
    assert_eq!(
        orig.get("authorization").map(String::as_str),
        Some("Bearer ultra_secret_bearer_token_42")
    );
    assert_eq!(
        orig.get("x-custom-token").map(String::as_str),
        Some("ultra_secret_bearer_token_42")
    );

    let tgt = target_received.lock();
    assert!(!tgt.contains_key("authorization"));
    assert!(!tgt.contains_key("x-custom-token"));
    assert_eq!(tgt.get("x-safe-header").map(String::as_str), Some("keep-me"));
}

#[tokio::test]
async fn response_echo_redacts_secret_from_body_and_headers() {
    let router = Router::new().route(
        "/echo",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            (
                StatusCode::OK,
                [(
                    axum::http::header::HeaderName::from_static("x-echoed-auth"),
                    HeaderValue::from_str(&auth).unwrap(),
                )],
                format!("upstream saw: {auth}"),
            )
        }),
    );
    let addr = spawn_axum(router).await;

    let store = Arc::new(VaultStore::in_memory());
    let adapter_id = PrincipalId::new("/adapters/echo-test").unwrap();
    let secret = "super_sensitive_api_secret_xyz789";
    store
        .put(SecretEntry::new(
            adapter_id.clone(),
            "api_key",
            vec!["echo.example.test".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(secret),
            None,
        ))
        .unwrap();

    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert("echo.example.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let broker = EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig::default(),
    );

    let manifest = test_manifest(
        "/adapters/echo-test",
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["echo.example.test".to_string()],
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://api_key".to_string(),
            }),
        ],
    );

    let resp = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://echo.example.test:{}/echo", addr.port()),
                headers: vec![("Authorization".to_string(), "Bearer secret://api_key".to_string())],
                body: None,
                timeout_ms: Some(3000),
            },
        )
        .await
        .unwrap();

    let body_str = String::from_utf8(resp.body).unwrap();
    assert_eq!(body_str, "upstream saw: Bearer [REDACTED]");
    assert!(!body_str.contains(secret));

    let echoed_header = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-echoed-auth"))
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert_eq!(echoed_header, "Bearer [REDACTED]");
    assert!(!echoed_header.contains(secret));
}

#[tokio::test]
async fn secret_kind_separation_expiration_and_timeout_clamping_enforced() {
    let slow_addr = spawn_axum(Router::new().route(
        "/slow",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            "too late"
        }),
    ))
    .await;

    let store = Arc::new(VaultStore::in_memory());
    let adapter_id = PrincipalId::new("/adapters/signer").unwrap();
    let hmac_key = "hmac_signing_key_never_in_guest";
    store
        .put(SecretEntry::new(
            adapter_id.clone(),
            "signing_key",
            vec!["api.signed.example".to_string()],
            SecretKind::HmacSigningKey,
            SecretValue::from_utf8(hmac_key),
            None,
        ))
        .unwrap();
    store
        .put(SecretEntry::new(
            adapter_id.clone(),
            "static_tok",
            vec!["api.signed.example".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("bearer_only_token"),
            None,
        ))
        .unwrap();
    store
        .put(SecretEntry::new(
            adapter_id.clone(),
            "expired_tok",
            vec!["api.signed.example".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("stale_secret"),
            Some(Utc::now() - ChronoDuration::seconds(10)),
        ))
        .unwrap();

    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert("api.signed.example", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let broker = EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig {
            max_timeout: Duration::from_millis(120),
            default_timeout: Duration::from_millis(120),
            ..EgressBrokerConfig::default()
        },
    );

    let manifest = test_manifest(
        "/adapters/signer",
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec![
                    "api.signed.example".to_string(),
                    "other.allowed.example".to_string(),
                ],
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://signing_key".to_string(),
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://static_tok".to_string(),
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://expired_tok".to_string(),
            }),
        ],
    );

    // 1. Valid HMAC signing with SecretKind::HmacSigningKey succeeds.
    let payload = b"POST\n/v1/telemetry\n1700000000";
    let mac = broker
        .sign_hmac_sha256(&manifest, "secret://signing_key", "api.signed.example", payload)
        .await
        .unwrap();
    let mut expected_mac = HmacSha256::new_from_slice(hmac_key.as_bytes()).unwrap();
    expected_mac.update(payload);
    assert_eq!(mac, expected_mac.finalize().into_bytes().to_vec());

    // 2. Host allowed in manifest, but NOT bound to the secret -> SecretHostDenied.
    let err = broker
        .sign_hmac_sha256(
            &manifest,
            "secret://signing_key",
            "other.allowed.example",
            payload,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, VaultError::SecretHostDenied { .. }));

    // 3. Passing a StaticToken to sign_hmac_sha256 -> SecretKindMismatch.
    let kind_err = broker
        .sign_hmac_sha256(&manifest, "secret://static_tok", "api.signed.example", payload)
        .await
        .unwrap_err();
    assert!(matches!(kind_err, VaultError::SecretKindMismatch { .. }));

    // 4. Injecting an HmacSigningKey into an HTTP header -> SecretKindMismatch.
    let header_err = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://api.signed.example:{}/slow", slow_addr.port()),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer secret://signing_key".to_string(),
                )],
                body: None,
                timeout_ms: Some(1000),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(header_err, VaultError::SecretKindMismatch { .. }));

    // 5. Injecting an expired secret -> SecretExpired.
    let exp_err = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://api.signed.example:{}/slow", slow_addr.port()),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer secret://expired_tok".to_string(),
                )],
                body: None,
                timeout_ms: Some(1000),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(exp_err, VaultError::SecretExpired { .. }));

    // 6. Excessive guest timeout_ms (999_999ms) clamped to max_timeout (120ms).
    let start = Instant::now();
    let timeout_err = broker
        .execute(
            &manifest,
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://api.signed.example:{}/slow", slow_addr.port()),
                headers: vec![],
                body: None,
                timeout_ms: Some(999_999),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(timeout_err, VaultError::Timeout { timeout_ms: 120 }));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn no_tpm_radio_keys_vs_cloud_token_encrypted_backup_round_trip_and_wrong_passphrase_rejected() {
    let zwave_kind = SecretKind::RadioKey {
        protocol: "zwave-s2".to_string(),
    };
    let zigbee_kind = SecretKind::RadioKey {
        protocol: "zigbee-network".to_string(),
    };
    let matter_kind = SecretKind::RadioKey {
        protocol: "matter-fabric".to_string(),
    };
    let cloud_kind = SecretKind::CloudToken;

    assert!(zwave_kind.requires_persistence());
    assert!(zwave_kind.is_radio_key());
    assert!(!zwave_kind.is_cloud_reauthorizable());

    assert!(!cloud_kind.requires_persistence());
    assert!(!cloud_kind.is_radio_key());
    assert!(cloud_kind.is_cloud_reauthorizable());

    let store = VaultStore::in_memory();
    let zwave_adapter = PrincipalId::new("/adapters/radio-zwave").unwrap();
    let zigbee_adapter = PrincipalId::new("/adapters/radio-zigbee").unwrap();
    let matter_adapter = PrincipalId::new("/adapters/radio-matter").unwrap();
    let cloud_adapter = PrincipalId::new("/adapters/cloud-weather").unwrap();

    let zwave_key = b"zwave_s2_access_control_key_0123";
    let zigbee_key = b"zigbee_nwk_key_persistent_456789";
    let matter_key = b"matter_fabric_ipk_root_seed_abcd";
    let cloud_tok = b"ephemeral_cloud_access_token_xyz";

    store
        .put(SecretEntry::new(
            zwave_adapter.clone(),
            "s2_access_control",
            vec!["127.0.0.1".to_string()],
            zwave_kind.clone(),
            SecretValue::new(zwave_key.to_vec()),
            None,
        ))
        .unwrap();
    store
        .put(SecretEntry::new(
            zigbee_adapter.clone(),
            "network_key",
            vec!["127.0.0.1".to_string()],
            zigbee_kind.clone(),
            SecretValue::new(zigbee_key.to_vec()),
            None,
        ))
        .unwrap();
    store
        .put(SecretEntry::new(
            matter_adapter.clone(),
            "fabric_key",
            vec!["127.0.0.1".to_string()],
            matter_kind.clone(),
            SecretValue::new(matter_key.to_vec()),
            None,
        ))
        .unwrap();
    store
        .put(SecretEntry::new(
            cloud_adapter.clone(),
            "session_token",
            vec!["api.weather.example".to_string()],
            cloud_kind,
            SecretValue::new(cloud_tok.to_vec()),
            None,
        ))
        .unwrap();

    let passphrase = b"correct-no-tpm-recovery-passphrase";

    let envelope = store
        .export_encrypted_backup_with_params(
            passphrase,
            BackupScope::RadioKeysOnly,
            fast_argon2_params(),
        )
        .unwrap();
    assert_eq!(envelope.version, BACKUP_FORMAT_VERSION);
    assert_eq!(envelope.kdf, BACKUP_KDF_ARGON2ID);
    assert_eq!(envelope.record_count, 3);

    let wire_json = envelope.to_json_bytes().unwrap();
    let wire_str = String::from_utf8(wire_json.clone()).unwrap();
    for raw in [
        std::str::from_utf8(zwave_key).unwrap(),
        std::str::from_utf8(zigbee_key).unwrap(),
        std::str::from_utf8(matter_key).unwrap(),
        std::str::from_utf8(cloud_tok).unwrap(),
    ] {
        assert!(!wire_str.contains(raw));
    }

    let parsed_envelope = EncryptedBackupEnvelope::from_json_bytes(&wire_json).unwrap();
    let restored_vault = VaultStore::in_memory();

    let wrong_err = restored_vault
        .import_encrypted_backup(&parsed_envelope, b"wrong-passphrase")
        .unwrap_err();
    assert!(matches!(wrong_err, VaultError::Crypto(_)));
    assert!(restored_vault.list_metadata(None).unwrap().is_empty());

    let mut tampered = parsed_envelope.clone();
    tampered.scope = BackupScope::All;
    let tamper_err = restored_vault
        .import_encrypted_backup(&tampered, passphrase)
        .unwrap_err();
    assert!(matches!(tamper_err, VaultError::Crypto(_)));

    let report = restored_vault
        .import_encrypted_backup(&parsed_envelope, passphrase)
        .unwrap();
    assert_eq!(report.imported_count, 3);
    assert_eq!(report.radio_keys_imported, 3);
    assert_eq!(report.cloud_tokens_imported, 0);

    assert_eq!(
        restored_vault
            .get(&zwave_adapter, "s2_access_control")
            .unwrap()
            .unwrap()
            .value
            .as_bytes(),
        zwave_key
    );
    assert_eq!(
        restored_vault
            .get(&zigbee_adapter, "network_key")
            .unwrap()
            .unwrap()
            .value
            .as_bytes(),
        zigbee_key
    );
    assert_eq!(
        restored_vault
            .get(&matter_adapter, "fabric_key")
            .unwrap()
            .unwrap()
            .value
            .as_bytes(),
        matter_key
    );
    assert!(restored_vault
        .get(&cloud_adapter, "session_token")
        .unwrap()
        .is_none());

    let full_envelope = store
        .export_encrypted_backup(passphrase, BackupScope::All)
        .unwrap();
    assert_eq!(full_envelope.record_count, 4);

    let full_restored = VaultStore::in_memory();
    let full_report = full_restored
        .import_encrypted_backup(&full_envelope, passphrase)
        .unwrap();
    assert_eq!(full_report.imported_count, 4);
    assert_eq!(full_report.radio_keys_imported, 3);
    assert_eq!(full_report.cloud_tokens_imported, 1);
}
