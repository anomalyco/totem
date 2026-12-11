use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use totem_client::{
    ClientError, ErrorLogEntry, ErrorLogSettingsRequest, ErrorLogSettingsResponse,
    ErrorLogsClearResponse, ErrorLogsResponse, TotemClient,
};

const TEST_TOKEN: &str = "totem_test_error_logs_token_0123456789";

#[derive(Default)]
struct Recorded {
    last_auth: Option<String>,
    last_limit: Option<Option<usize>>,
    last_settings_body: Option<Value>,
    delete_count: usize,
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
async fn error_logs_get_with_and_without_limit_serializes_url_and_deserializes_response() {
    let state = Arc::new(Mutex::new(Recorded::default()));
    let app = Router::new()
        .route(
            "/v1/admin/error-logs",
            get(
                |State(rec): State<Arc<Mutex<Recorded>>>,
                 headers: HeaderMap,
                 Query(params): Query<BTreeMap<String, String>>| async move {
                    let mut guard = rec.lock().unwrap();
                    guard.last_auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    guard.last_limit =
                        Some(params.get("limit").map(|v| v.parse::<usize>().unwrap()));
                    drop(guard);

                    let mut fields = BTreeMap::new();
                    fields.insert("token".to_owned(), "[redacted]".to_owned());
                    Json(ErrorLogsResponse {
                        enabled: true,
                        path: "/var/lib/totem/logs/errors.jsonl".to_owned(),
                        bytes: 512,
                        total_entries: 3,
                        entries: vec![ErrorLogEntry {
                            timestamp: "2026-12-11T10:00:00.000Z".to_owned(),
                            level: "ERROR".to_owned(),
                            target: "totem_daemon::bridge".to_owned(),
                            message: "hue bridge timed out".to_owned(),
                            fields,
                        }],
                        text: "Totem Local Error Log Export\nLocal log export (never sent automatically)\n"
                            .to_owned(),
                    })
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base = spawn(app).await;
    let client = TotemClient::new(&base, Some(TEST_TOKEN.to_owned())).unwrap();

    let no_limit = client.error_logs(None).await.unwrap();
    assert!(no_limit.enabled);
    assert_eq!(no_limit.bytes, 512);
    assert_eq!(no_limit.total_entries, 3);
    assert_eq!(no_limit.entries.len(), 1);
    assert_eq!(no_limit.entries[0].level, "ERROR");
    assert_eq!(no_limit.entries[0].message, "hue bridge timed out");
    assert_eq!(
        no_limit.entries[0].fields.get("token").map(String::as_str),
        Some("[redacted]")
    );
    {
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.last_auth.as_deref(),
            Some("Bearer totem_test_error_logs_token_0123456789")
        );
        assert_eq!(guard.last_limit, Some(None));
    }

    let with_limit = client.error_logs(Some(25)).await.unwrap();
    assert_eq!(with_limit.entries.len(), 1);
    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.last_limit, Some(Some(25)));
    }
}

#[tokio::test]
async fn set_error_logs_enabled_sends_put_json_and_parses_response() {
    let state = Arc::new(Mutex::new(Recorded::default()));
    let app = Router::new()
        .route(
            "/v1/admin/error-logs/settings",
            axum::routing::put(
                |State(rec): State<Arc<Mutex<Recorded>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let mut guard = rec.lock().unwrap();
                    guard.last_auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    guard.last_settings_body = Some(body.clone());
                    let req: ErrorLogSettingsRequest = serde_json::from_value(body).unwrap();
                    Json(ErrorLogSettingsResponse {
                        enabled: req.enabled,
                    })
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base = spawn(app).await;
    let client = TotemClient::new(&base, Some(TEST_TOKEN.to_owned())).unwrap();

    let off = client.set_error_logs_enabled(false).await.unwrap();
    assert_eq!(off, ErrorLogSettingsResponse { enabled: false });
    assert_eq!(
        state.lock().unwrap().last_settings_body,
        Some(json!({ "enabled": false }))
    );

    let on = client.set_error_logs_enabled(true).await.unwrap();
    assert_eq!(on, ErrorLogSettingsResponse { enabled: true });
    assert_eq!(
        state.lock().unwrap().last_settings_body,
        Some(json!({ "enabled": true }))
    );
}

#[tokio::test]
async fn clear_error_logs_sends_delete_and_parses_response() {
    let state = Arc::new(Mutex::new(Recorded::default()));
    let app = Router::new()
        .route(
            "/v1/admin/error-logs",
            axum::routing::delete(
                |State(rec): State<Arc<Mutex<Recorded>>>, headers: HeaderMap| async move {
                    let mut guard = rec.lock().unwrap();
                    guard.last_auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    guard.delete_count += 1;
                    Json(ErrorLogsClearResponse {
                        cleared: true,
                        bytes: 0,
                    })
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base = spawn(app).await;
    let client = TotemClient::new(&base, Some(TEST_TOKEN.to_owned())).unwrap();

    let cleared = client.clear_error_logs().await.unwrap();
    assert_eq!(
        cleared,
        ErrorLogsClearResponse {
            cleared: true,
            bytes: 0
        }
    );
    assert_eq!(state.lock().unwrap().delete_count, 1);
}

#[tokio::test]
async fn error_logs_methods_require_token_and_surface_api_errors() {
    let app = Router::new().route(
        "/v1/admin/error-logs",
        get(|| async {
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": {
                        "code": "root_only",
                        "message": "Only the hub owner or an admin may read local error logs."
                    }
                })),
            )
                .into_response()
        }),
    );

    let base = spawn(app).await;

    let unauth = TotemClient::new(&base, None).unwrap();
    assert!(matches!(
        unauth.error_logs(None).await,
        Err(ClientError::MissingToken)
    ));
    assert!(matches!(
        unauth.set_error_logs_enabled(false).await,
        Err(ClientError::MissingToken)
    ));
    assert!(matches!(
        unauth.clear_error_logs().await,
        Err(ClientError::MissingToken)
    ));

    let member = TotemClient::new(&base, Some(TEST_TOKEN.to_owned())).unwrap();
    match member.error_logs(None).await {
        Err(ClientError::Api {
            status,
            code,
            message,
        }) => {
            assert_eq!(status, 403);
            assert_eq!(code, "root_only");
            assert!(message.contains("hub owner"));
        }
        other => panic!("expected 403 Api error, got {other:?}"),
    }
}