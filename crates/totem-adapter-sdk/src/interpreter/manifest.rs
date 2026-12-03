//! Manifest assembly shared by all three interpreters.
//!
//! The manifest is the adapter's whole authority: its principal, owned prefix, schemas it may
//! emit, schemas it may receive commands on, and its off-bus sandbox. Nothing here is chosen by
//! the pure adapter; the host builds it from [`HostBindings`](crate::HostBindings) or
//! [`StreamBindings`](crate::StreamBindings), then calls [`AdapterManifest::validate`].
//!
//! Two grants deserve a note:
//!
//! - `adapter.error@1` is always emitted, so a failed command can still be answered with a
//!   correlated error response rather than silence.
//! - a `SecretMode::OpaqueHandle` capability is declared for every auth injection, so the
//!   egress broker will only expand a handle the manifest actually names.

use std::collections::HashSet;

use serde_json::json;
use totem_adapter_vault::normalize_secret_name;
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantEffect, GrantTarget, Path, PathGlob,
    PrincipalId, PrincipalKind, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SecretMode, SubscriberClass,
};

use super::bindings::AuthInjection;
use super::error::RuntimeError;

/// Canonical name of the correlated error response schema.
pub const ADAPTER_ERROR_SCHEMA: &str = "adapter.error@1";

/// Canonical name of the non-retained correlated acknowledgement response schema.
pub const ADAPTER_ACK_SCHEMA: &str = "adapter.ack@1";

/// Returns the parsed [`SchemaName`] for `adapter.error@1`.
pub fn adapter_error_name() -> SchemaName {
    SchemaName::parse(ADAPTER_ERROR_SCHEMA).expect("static adapter.error@1 schema is valid")
}

/// Returns the parsed [`SchemaName`] for `adapter.ack@1`.
pub fn adapter_ack_name() -> SchemaName {
    SchemaName::parse(ADAPTER_ACK_SCHEMA).expect("static adapter.ack@1 schema is valid")
}

/// Returns the descriptor for `adapter.ack@1` (non-retained, `SafetyClass::Standard`).
pub fn adapter_ack_schema() -> Schema {
    Schema::new(
        adapter_ack_name(),
        json!({
            "type": "object",
            "required": ["ok"],
            "properties": {
                "ok": { "type": "boolean" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Non-retained correlated command acknowledgement from an Adapter")
}

/// Returns the descriptor for `adapter.error@1`.
///
/// Kept byte-identical in shape to the SDK descriptor so a host that already registered it
/// does not see a schema conflict; registration errors of that exact kind are tolerated.
pub fn adapter_error_schema() -> Schema {
    Schema::new(
        adapter_error_name(),
        json!({
            "type": "object",
            "required": ["ok", "code", "message"],
            "properties": {
                "ok": { "type": "boolean" },
                "code": { "type": "string" },
                "message": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Non-retained correlated error response from an Adapter Request handler")
}

/// Inputs to one manifest build.
pub(crate) struct ManifestSpec<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
    pub(crate) owned_prefix: &'a Path,
    pub(crate) schemas: &'a [Schema],
    pub(crate) command_schema: Option<&'a SchemaName>,
    pub(crate) auth: Option<&'a AuthInjection>,
    /// Extra credential injections whose handles the manifest must also declare.
    pub(crate) additional_auth: &'a [AuthInjection],
    pub(crate) clock_glob: Option<&'a str>,
    /// Extra route a reducer observes (target plus schema pattern).
    pub(crate) input_route: Option<(&'a GrantTarget, &'a SchemaPattern)>,
    pub(crate) egress: EgressRule,
}

/// Builds and validates the manifest for a set of host bindings.
pub(crate) fn build_manifest(spec: ManifestSpec<'_>) -> Result<AdapterManifest, RuntimeError> {
    super::bindings::validate_owned_prefix(spec.owned_prefix.as_str())?;
    let principal =
        PrincipalId::new(format!("/adapters/{}", spec.name)).map_err(RuntimeError::Core)?;
    let owned_glob = owned_glob(spec.owned_prefix)?;
    let bus_path = Path::new("/system/bus").map_err(RuntimeError::Core)?;
    let error_schema = adapter_error_name();
    let ack_schema = adapter_ack_name();

    let mut emitted: Vec<SchemaName> = Vec::new();
    let mut emitted_seen: HashSet<&str> = HashSet::new();
    for schema in spec.schemas {
        if emitted_seen.insert(schema.name.as_str()) {
            emitted.push(schema.name.clone());
        }
    }
    // Responses echo `request.schema`, so the command schema must also carry an Emit grant.
    if let Some(command_schema) = spec.command_schema {
        if emitted_seen.insert(command_schema.as_str()) {
            emitted.push(command_schema.clone());
        }
    }
    if emitted_seen.insert(ack_schema.as_str()) {
        emitted.push(ack_schema.clone());
    }
    if emitted_seen.insert(error_schema.as_str()) {
        emitted.push(error_schema.clone());
    }
    // Connection health (`crate::health`), a core schema, so it is emitted but never registered.
    let health_schema = SchemaName::adapter_health();
    if emitted_seen.insert(health_schema.as_str()) {
        emitted.push(health_schema);
    }

    let mut grants = Vec::new();

    // Register only explicitly declared schema descriptors plus the built-in non-retained
    // response schemas (never auto-register an undeclared command schema as Standard).
    let mut registered_seen: HashSet<&str> = HashSet::new();
    for schema in spec.schemas {
        if registered_seen.insert(schema.name.as_str()) {
            grants.push(register_grant(&principal, &bus_path, schema.name.clone()));
        }
    }
    if registered_seen.insert(ack_schema.as_str()) {
        grants.push(register_grant(&principal, &bus_path, ack_schema.clone()));
    }
    if registered_seen.insert(error_schema.as_str()) {
        grants.push(register_grant(&principal, &bus_path, error_schema.clone()));
    }

    // Emit every declared schema, command response schema, ack, and error under owned_prefix.
    for schema in &emitted {
        grants.push(Grant::new(
            principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(owned_glob.clone()),
            SchemaPattern::Exact(schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
    }

    // Receive commands on things under the owned prefix.
    if let Some(command_schema) = spec.command_schema {
        grants.push(Grant::new(
            principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(owned_glob.clone()),
            SchemaPattern::Exact(command_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
    }

    // Observe an extra input route (used by pure reducers). Preserve Grant::new's default
    // follow_new=false for ExactPath targets while allowing globs to follow new mounts.
    if let Some((target, schema)) = spec.input_route {
        let mut grant = Grant::new(
            principal.clone(),
            BusAction::Receive,
            target.clone(),
            schema.clone(),
            GrantEffect::Allow,
            PrincipalId::root(),
        );
        if matches!(target, GrantTarget::PathGlob(_)) {
            grant = grant.with_follow_new(true);
        }
        grants.push(grant);
    }

    // Observe the clock as a passive subscriber when polling is clock-driven.
    if let Some(clock_glob) = spec.clock_glob {
        let glob = PathGlob::new(clock_glob).map_err(RuntimeError::Core)?;
        grants.push(
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(glob),
                SchemaPattern::Exact(
                    SchemaName::parse("clock.tick@1").expect("static clock schema is valid"),
                ),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
        );
    }

    let mut sandbox = vec![SandboxCapability::Egress(spec.egress)];
    let mut declared_handles: Vec<String> = Vec::new();
    for auth in spec.auth.into_iter().chain(spec.additional_auth.iter()) {
        if let Some(handle) = auth_handle(auth) {
            validate_secret_handle(handle)?;
            if !declared_handles.iter().any(|seen| seen == handle) {
                declared_handles.push(handle.to_string());
                sandbox.push(SandboxCapability::Secret(SecretMode::OpaqueHandle {
                    handle: handle.to_string(),
                }));
            }
        }
    }

    let manifest = AdapterManifest {
        name: spec.name.to_string(),
        version: spec.version.to_string(),
        principal,
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: spec.owned_prefix.clone(),
        is_policy_adapter: false,
        schemas_emitted: emitted,
        schemas_accepted: spec.command_schema.cloned().into_iter().collect(),
        bus_grants: grants,
        sandbox,
    };

    manifest.validate().map_err(RuntimeError::Manifest)?;
    Ok(manifest)
}

fn register_grant(principal: &PrincipalId, bus_path: &Path, schema: SchemaName) -> Grant {
    Grant::new(
        principal.clone(),
        BusAction::RegisterSchema,
        GrantTarget::ExactPath(bus_path.clone()),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_follow_new(true)
}

/// Glob covering every path under `prefix` (rejecting root `/`).
pub(crate) fn owned_glob(prefix: &Path) -> Result<PathGlob, RuntimeError> {
    let raw = prefix.as_str();
    if raw == "/" {
        return Err(RuntimeError::invalid_binding(
            "owned_prefix must not be the root '/'".to_string(),
        ));
    }
    PathGlob::new(format!("{raw}/**")).map_err(RuntimeError::Core)
}

fn auth_handle(auth: &AuthInjection) -> Option<&str> {
    match auth {
        AuthInjection::None => None,
        AuthInjection::BearerSecret { secret_handle }
        | AuthInjection::HeaderSecret { secret_handle, .. } => Some(secret_handle),
    }
}

fn validate_secret_handle(handle: &str) -> Result<(), RuntimeError> {
    if !handle.starts_with("secret://") {
        return Err(RuntimeError::invalid_binding(format!(
            "secret handle '{handle}' must start with 'secret://'"
        )));
    }
    normalize_secret_name(handle).map_err(|err| {
        RuntimeError::invalid_binding(format!("invalid secret handle '{handle}': {err}"))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use totem_core::{BusAction, GrantEffect, GrantTarget, SchemaName};

    use super::*;

    fn schema(name: &str) -> Schema {
        Schema::new(
            SchemaName::parse(name).expect("schema"),
            json!({ "type": "object" }),
        )
    }

    fn spec<'a>(
        prefix: &'a Path,
        schemas: &'a [Schema],
        command: Option<&'a SchemaName>,
    ) -> ManifestSpec<'a> {
        ManifestSpec {
            name: "test",
            version: "0.1.0",
            owned_prefix: prefix,
            schemas,
            command_schema: command,
            auth: None,
            additional_auth: &[],
            clock_glob: Some("/adapters/clock/**"),
            input_route: None,
            egress: EgressRule::None,
        }
    }

    #[test]
    fn manifest_declares_schemas_grants_and_principal() {
        let prefix = Path::new("/test").expect("prefix");
        let schemas = vec![schema("cover@1")];
        let command = SchemaName::parse("cover.command@1").expect("command");
        let manifest = build_manifest(spec(&prefix, &schemas, Some(&command))).expect("manifest");

        assert_eq!(manifest.principal.as_str(), "/adapters/test");
        assert_eq!(manifest.owned_prefix, prefix);
        assert!(manifest.schemas_emitted.contains(&adapter_error_name()));
        assert_eq!(manifest.schemas_accepted, vec![command.clone()]);

        let emit: Vec<_> = manifest
            .bus_grants
            .iter()
            .filter(|grant| grant.action == BusAction::Emit)
            .collect();
        let emitted: Vec<_> = emit
            .iter()
            .filter_map(|grant| match (&grant.target, &grant.schema) {
                (GrantTarget::PathGlob(glob), SchemaPattern::Exact(name)) => {
                    Some((glob.as_str().to_string(), name.clone()))
                }
                _ => None,
            })
            .collect();
        assert!(emitted.iter().any(
            |(glob, name)| glob == "/test/**" && name == &SchemaName::parse("cover@1").unwrap()
        ));
        assert!(emitted
            .iter()
            .any(|(_, name)| name == &adapter_error_name()));

        let receive: Vec<_> = manifest
            .bus_grants
            .iter()
            .filter(|grant| grant.action == BusAction::Receive)
            .collect();
        assert!(receive
            .iter()
            .any(|grant| grant.schema == SchemaPattern::Exact(command.clone())));
        assert!(receive.iter().any(|grant| grant.schema
            == SchemaPattern::Exact(SchemaName::parse("clock.tick@1").unwrap())));
        assert!(receive
            .iter()
            .all(|grant| grant.effect == GrantEffect::Allow));
    }

    #[test]
    fn secret_handle_adds_opaque_sandbox_capability() {
        let prefix = Path::new("/test").expect("prefix");
        let schemas = vec![schema("cover@1")];
        let auth = AuthInjection::HeaderSecret {
            header_name: "X-Api-Key".to_string(),
            secret_handle: "secret://aladdin_oauth".to_string(),
            prefix: None,
        };
        let manifest = build_manifest(ManifestSpec {
            auth: Some(&auth),
            ..spec(&prefix, &schemas, None)
        })
        .expect("manifest");

        assert!(manifest.sandbox.iter().any(|cap| matches!(
            cap,
            SandboxCapability::Secret(SecretMode::OpaqueHandle { handle })
                if handle == "secret://aladdin_oauth"
        )));
    }

    #[test]
    fn raw_secret_material_is_rejected() {
        let prefix = Path::new("/test").expect("prefix");
        let schemas = vec![schema("cover@1")];
        let auth = AuthInjection::BearerSecret {
            secret_handle: "raw-token-value".to_string(),
        };
        let err = build_manifest(ManifestSpec {
            auth: Some(&auth),
            ..spec(&prefix, &schemas, None)
        })
        .expect_err("raw tokens must not be accepted");
        assert!(matches!(err, RuntimeError::InvalidBinding { .. }));
    }

    #[test]
    fn root_and_reserved_prefixes_are_rejected() {
        for raw in [
            "/",
            "/system",
            "/system/bus",
            "/adapters/x",
            "/principals/a",
            "/agents/b",
        ] {
            let prefix = Path::new(raw).expect("valid path");
            let schemas = vec![schema("reading@1")];
            let err = build_manifest(spec(&prefix, &schemas, None))
                .expect_err("root/reserved prefix must be rejected");
            assert!(matches!(err, RuntimeError::InvalidBinding { .. }));
        }
    }
}
