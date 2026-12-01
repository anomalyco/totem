use std::path::PathBuf;

use totem_protocol::{openapi_spec, openapi_spec_pretty};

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
    ] {
        assert!(
            paths.contains_key(required_path),
            "missing required path '{required_path}' in OpenAPI spec"
        );
    }

    // Core primitives derived directly from totem-core must be present in components.schemas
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
            "Missing checked-in OpenAPI spec at {}: {err}. Regenerate with:\n  cargo run -p totem-protocol --example export_openapi > docs/openapi/v1.json",
            spec_path.display()
        )
    });

    let generated = openapi_spec_pretty();
    assert_eq!(
        checked_in, generated,
        "docs/openapi/v1.json is stale! Regenerate with:\n  cargo run -p totem-protocol --example export_openapi > docs/openapi/v1.json"
    );
}
