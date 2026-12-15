use std::path::PathBuf;

use wrath_protocol::{openapi_spec, openapi_spec_pretty};

#[test]
fn openapi_spec_is_valid_3_1_with_all_endpoints_and_core_schemas() {
    let spec = openapi_spec();

    // OpenAPI 3.1 version
    let version = spec["openapi"]
        .as_str()
        .expect("openapi field must be a string");
    assert!(
        version.starts_with("3.1."),
        "expected OpenAPI 3.1.x, got {version}"
    );

    // Required endpoints
    let paths = spec["paths"]
        .as_object()
        .expect("paths must be an object");
    for required_path in [
        "/v1/health",
        "/v1/openapi.json",
        "/v1/events",
        "/v1/requests",
        "/v1/paths",
        "/v1/schemas",
        "/v1/grants",
        "/v1/approvals/{id}",
        "/v1/hub",
        "/v1/integrations",
        "/v1/devices",
        "/v1/statistics",
        "/v1/devices/{id}/snapshot",
        "/v1/rooms",
        "/v1/approvals",
    ] {
        assert!(
            paths.contains_key(required_path),
            "missing required path '{required_path}' in OpenAPI spec"
        );
    }

    // Core primitives derived directly from wrath-core must be present in components.schemas
    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("components.schemas must be an object");
    for required_schema in [
        "ThingId",
        "Event",
        "EventKind",
        "Causality",
        "Provenance",
        "Grant",
        "GrantTarget",
        "GrantConstraints",
        "SandboxCapability",
        "Schema",
        "SafetyClass",
        "SubscriberClass",
        "AdapterManifest",
        "EventFrame",
        "StreamControl",
        "GrantAskPayload",
        "GrantApprovalPayload",
        "ApprovalDecisionRequest",
        "ApiErrorEnvelope",
        "HubInfoResponse",
        "IntegrationStatus",
        "PendingApproval",
        "Device",
        "DeviceKind",
        "DeviceStatisticsRequest",
        "DeviceStatisticsResponse",
        "Room",
    ] {
        assert!(
            schemas.contains_key(required_schema),
            "missing schema '{required_schema}' in OpenAPI components.schemas"
        );
    }

    // Security scheme must be declared
    let schemes = spec["components"]["securitySchemes"]
        .as_object()
        .expect("components.securitySchemes must exist");
    assert!(
        schemes.contains_key("bearer_capability"),
        "missing bearer_capability security scheme"
    );
}

#[test]
fn checked_in_openapi_v1_json_is_not_stale() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let spec_path = manifest_dir
        .join("../..")
        .join("docs/openapi/v1.json");

    let checked_in = std::fs::read_to_string(&spec_path).unwrap_or_else(|err| {
        panic!(
            "Missing checked-in OpenAPI spec at {}: {err}. Regenerate with:\n  cargo run -p wrath-protocol --example export_openapi > docs/openapi/v1.json",
            spec_path.display()
        )
    });

    let generated = openapi_spec_pretty();
    assert_eq!(
        checked_in, generated,
        "docs/openapi/v1.json is stale! Regenerate with:\n  cargo run -p wrath-protocol --example export_openapi > docs/openapi/v1.json"
    );
}

#[test]
fn event_stream_filters_are_optional_query_parameters() {
    let spec = openapi_spec();
    let params = spec["paths"]["/v1/events"]["get"]["parameters"]
        .as_array()
        .expect("GET /v1/events declares parameters");
    let names: Vec<&str> = params.iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        ["path_glob", "schema", "delivery", "capacity", "include_retained"]
    );
    for param in params {
        assert_eq!(param["in"], "query", "{param}");
        assert_eq!(param["required"], false, "{param}");
    }
}

#[test]
fn every_error_response_documents_the_envelope() {
    let spec = openapi_spec();
    let envelope_ref = "#/components/schemas/ApiErrorEnvelope";
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            for (status, response) in operation["responses"].as_object().unwrap() {
                if status.starts_with('4') || status.starts_with('5') {
                    let schema = &response["content"]["application/json"]["schema"]["$ref"];
                    assert_eq!(schema, envelope_ref, "{method} {path} {status}");
                }
            }
        }
    }
    let envelope = &spec["components"]["schemas"]["ApiErrorEnvelope"];
    assert_eq!(envelope["required"], serde_json::json!(["error"]));
}

#[test]
fn the_error_envelope_round_trips_and_reads_the_older_flat_form() {
    use wrath_protocol::ApiErrorResponse;
    let error = ApiErrorResponse {
        code: "invalid_token".to_string(),
        message: "That access token is not valid. Check it, or sign in again.".to_string(),
    };
    let wire = serde_json::to_value(&error).unwrap();
    assert_eq!(
        wire,
        serde_json::json!({"error": {"code": "invalid_token", "message": error.message}})
    );
    assert_eq!(serde_json::from_value::<ApiErrorResponse>(wire).unwrap(), error);
    let flat = serde_json::json!({"code": "invalid_token", "message": error.message});
    assert_eq!(serde_json::from_value::<ApiErrorResponse>(flat).unwrap(), error);
}
