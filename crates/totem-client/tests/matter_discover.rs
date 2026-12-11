use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;
use totem_client::{ClientError, MatterDiscoverResponse, MatterDiscoveredNode, TotemClient};

const TEST_TOKEN: &str = "totem_test_matter_discover_token_0123456789";

#[derive(Default)]
struct Recorded {
    last_auth: Option<String>,
    last_discriminator: Option<Option<u16>>,
    last_timeout_ms: Option<Option<u64>>,
}

async fn spawn(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn matter_discover_serializes_query_params_and_deserializes_dto() {
    let state = Arc::new(Mutex::new(Recorded::default()));
    let app = Router::new()
        .route(
            "/v1/admin/matter/discover",
            get(
                |State(rec): State<Arc<Mutex<Recorded>>>,
                 headers: HeaderMap,
                 Query(params): Query<BTreeMap<String, String>>| async move {
                    let mut guard = rec.lock().unwrap();
                    guard.last_auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    guard.last_discriminator = Some(
                        params
                            .get("discriminator")
                            .map(|v| v.parse::<u16>().unwrap()),
                    );
                    guard.last_timeout_ms = Some(
                        params
                            .get("timeout_ms")
                            .map(|v| v.parse::<u64>().unwrap()),
                    );
                    drop(guard);

                    Json(json!({
                        "nodes": [
                            {
                                "instance": "AABBCCDD11223344._matterc._udp.local",
                                "host": "eve-thermo.local",
                                "addresses": ["fd00::42", "192.168.1.40"],
                                "port": 5540,
                                "discriminator": 3840,
                                "vendor_id": 4937,
                                "product_id": 1,
                                "commissioning_mode": 2,
                                "device_name": "Living Room Valve"
                            },
                            {
                                "instance": "11223344AABBCCDD._matterc._udp.local",
                                "host": "lamp.local",
                                "addresses": ["192.168.1.55"],
                                "port": 5541,
                                "discriminator": 1234,
                                "vendor_id": null,
                                "product_id": null,
                                "commissioning_mode": 1,
                                "device_name": null
                            }
                        ],
                        "warnings": ["en5: No route to host (os error 65)"]
                    }))
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base = spawn(app).await;
    let client = TotemClient::new(&base, Some(TEST_TOKEN.to_owned())).unwrap();

    // 1. No optional query parameters.
    let all: MatterDiscoverResponse = client
        .discover_matter_commissionable(None, None)
        .await
        .unwrap();
    assert_eq!(all.nodes.len(), 2);
    assert_eq!(
        all.nodes[0],
        MatterDiscoveredNode {
            instance: "AABBCCDD11223344._matterc._udp.local".to_owned(),
            host: "eve-thermo.local".to_owned(),
            addresses: vec!["fd00::42".to_owned(), "192.168.1.40".to_owned()],
            port: 5540,
            discriminator: 3840,
            vendor_id: Some(4937),
            product_id: Some(1),
            commissioning_mode: Some(2),
            device_name: Some("Living Room Valve".to_owned()),
        }
    );
    assert_eq!(all.nodes[1].device_name, None);
    assert_eq!(all.nodes[1].vendor_id, None);
    assert_eq!(all.nodes[1].product_id, None);
    assert_eq!(all.nodes[1].commissioning_mode, Some(1));
    assert_eq!(
        all.warnings,
        vec!["en5: No route to host (os error 65)".to_owned()]
    );
    {
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.last_auth.as_deref(),
            Some("Bearer totem_test_matter_discover_token_0123456789")
        );
        assert_eq!(guard.last_discriminator, Some(None));
        assert_eq!(guard.last_timeout_ms, Some(None));
    }

    // 2. Both discriminator and timeout_ms query parameters.
    let filtered = client
        .discover_matter_commissionable(Some(3840), Some(4500))
        .await
        .unwrap();
    assert_eq!(filtered.nodes.len(), 2);
    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.last_discriminator, Some(Some(3840)));
        assert_eq!(guard.last_timeout_ms, Some(Some(4500)));
    }
}

#[tokio::test]
async fn matter_discover_requires_token_and_surfaces_403_and_404() {
    let app = Router::new().route(
        "/v1/admin/matter/discover",
        get(|| async {
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": {
                        "code": "owner_only",
                        "message": "Only the hub owner may run Matter discovery."
                    }
                })),
            )
                .into_response()
        }),
    );

    let base = spawn(app).await;

    let unauth = TotemClient::new(&base, None).unwrap();
    assert!(matches!(
        unauth.discover_matter_commissionable(Some(3840), None).await,
        Err(ClientError::MissingToken)
    ));

    let member = TotemClient::new(&base, Some(TEST_TOKEN.to_owned())).unwrap();
    match member.discover_matter_commissionable(Some(3840), None).await {
        Err(ClientError::Api { status, code, .. }) => {
            assert_eq!(status, 403);
            assert_eq!(code, "owner_only");
        }
        other => panic!("expected 403 Api error, got {other:?}"),
    }

    // Older hub without the route returns 404.
    let old_hub = spawn(Router::new()).await;
    let old_client = TotemClient::new(&old_hub, Some(TEST_TOKEN.to_owned())).unwrap();
    match old_client
        .discover_matter_commissionable(Some(3840), None)
        .await
    {
        Err(ClientError::Api { status, .. }) => assert_eq!(status, 404),
        other => panic!("expected 404 Api error from older hub, got {other:?}"),
    }
}