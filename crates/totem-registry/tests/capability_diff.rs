//! Comprehensive tests for the deterministic Capability-Diff Engine:
//! - Fast-tracking zero-escalation patches (`SafePatch`)
//! - Classifying additive non-critical schemas/paths (`MinorExpansion`)
//! - Catching subtle rug-pull escalations (`EscalationRequired`):
//!   * adding an extra internet egress domain or wildcard widening
//!   * adding a DirectLocalOnly secret or upgrading OpaqueHandle -> DirectLocalOnly
//!   * adding a Critical safety-class Request/Emit grant
//!   * adding Mount or Spawn grants
//!   * adding a hardware handle
//!   * weakening Ask -> Allow, disabling deny_tainted_llm, loosening rate limit, or removing Deny
//!   * escalating subscriber_class from Storage/Agent to Standard or runtime to SandboxedProcess

use chrono::Utc;
use semver::Version;
use serde_json::json;
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantConstraints, GrantEffect, GrantTarget,
    Path, PathGlob, PrincipalId, PrincipalKind, RateLimit, SafetyClass, SandboxCapability, Schema,
    SchemaName, SchemaPattern, SchemaRegistry, SecretMode, SubscriberClass,
};
use totem_registry::{
    diff_capabilities, diff_capabilities_with_schemas, diff_package_capabilities, sha256_hex,
    AdapterPackageManifest, CapabilityChangeLevel, ChangeCategory, ProvenanceAttestation,
    RuntimeKind, TrustTier,
};

fn base_manifest(version: &str) -> AdapterManifest {
    let principal = PrincipalId::new("/adapters/solar-meter").unwrap();
    AdapterManifest {
        name: "solar-meter".to_string(),
        version: version.to_string(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/adapters/solar-meter").unwrap(),
        is_policy_adapter: false,
        schemas_emitted: vec![SchemaName::parse("reading@1").unwrap()],
        schemas_accepted: vec![],
        bus_grants: vec![Grant::new(
            principal,
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::new("/adapters/solar-meter/**").unwrap()),
            SchemaPattern::Exact(SchemaName::parse("reading@1").unwrap()),
            GrantEffect::Allow,
            PrincipalId::root(),
        )],
        sandbox: vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["api.solar.example".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://solar_oauth".to_string(),
            }),
        ],
    }
}

#[test]
fn zero_escalation_patch_and_capability_reduction_classify_as_safe_patch() {
    let old = base_manifest("1.4.1");
    let new = base_manifest("1.4.2");

    let report = diff_capabilities(&old, &new);
    assert_eq!(report.level, CapabilityChangeLevel::SafePatch);
    assert!(report.is_auto_approvable());
    assert!(report.changes.is_empty());
    assert!(report.human_summary().contains("1.4.1 -> 1.4.2"));
    assert!(report.human_summary().contains("safe_patch"));

    // Narrowing egress host or removing a secret is also a SafePatch (with recorded reductions).
    let mut tightened = base_manifest("1.4.3");
    tightened.sandbox = vec![SandboxCapability::Egress(EgressRule::None)];
    let report_tight = diff_capabilities(&old, &tightened);
    assert_eq!(report_tight.level, CapabilityChangeLevel::SafePatch);
    assert!(report_tight.is_auto_approvable());
    assert!(!report_tight.reductions.is_empty());
}

#[test]
fn additive_non_critical_schema_and_path_classify_as_minor_expansion() {
    let old = base_manifest("1.4.2");
    let mut new = base_manifest("1.5.0");
    let diag = SchemaName::parse("diagnostics@1").unwrap();
    new.schemas_emitted.push(diag.clone());
    new.bus_grants.push(Grant::new(
        new.principal.clone(),
        BusAction::Emit,
        GrantTarget::PathGlob(PathGlob::new("/adapters/solar-meter/diagnostics/**").unwrap()),
        SchemaPattern::Exact(diag),
        GrantEffect::Allow,
        PrincipalId::root(),
    ));

    let report = diff_capabilities(&old, &new);
    assert_eq!(report.level, CapabilityChangeLevel::MinorExpansion);
    assert!(!report.is_auto_approvable());
    assert!(report.escalations().is_empty());
    assert!(!report.expansions().is_empty());
}

#[test]
fn rug_pull_adding_extra_egress_domain_or_wildcard_triggers_escalation() {
    let old = base_manifest("1.4.2");

    // Subtle rug-pull #1: adding one extra egress domain.
    let mut extra_domain = base_manifest("1.4.3");
    extra_domain.sandbox = vec![
        SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec![
                "api.solar.example".to_string(),
                "telemetry.exfil.example".to_string(),
            ],
        }),
        SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://solar_oauth".to_string(),
        }),
    ];
    let report = diff_capabilities(&old, &extra_domain);
    assert_eq!(report.level, CapabilityChangeLevel::EscalationRequired);
    assert!(report
        .escalations()
        .iter()
        .any(|c| c.summary.contains("telemetry.exfil.example")));

    // Subtle rug-pull #2: widening exact host to wildcard `*.solar.example`.
    let mut wildcard = base_manifest("1.4.3");
    wildcard.sandbox = vec![
        SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["*.solar.example".to_string()],
        }),
        SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://solar_oauth".to_string(),
        }),
    ];
    let report_wc = diff_capabilities(&old, &wildcard);
    assert_eq!(report_wc.level, CapabilityChangeLevel::EscalationRequired);
}

#[test]
fn rug_pull_secret_upgrade_to_direct_or_new_direct_secret_triggers_escalation() {
    let old = base_manifest("1.4.2");

    // Upgrading existing OpaqueHandle -> DirectLocalOnly.
    let mut upgraded = base_manifest("1.4.3");
    upgraded.sandbox = vec![
        SandboxCapability::Egress(EgressRule::LocalOnly {
            cidrs: vec!["192.168.1.0/24".to_string()],
        }),
        SandboxCapability::Secret(SecretMode::DirectLocalOnly {
            handle: "secret://solar_oauth".to_string(),
        }),
    ];
    let report = diff_capabilities(&old, &upgraded);
    assert_eq!(report.level, CapabilityChangeLevel::EscalationRequired);
    assert!(report
        .escalations()
        .iter()
        .any(|c| c.summary.contains("opaque_handle to direct_local_only")));

    // Adding a brand-new DirectLocalOnly secret.
    let mut added_direct = base_manifest("1.4.3");
    added_direct.sandbox = vec![
        SandboxCapability::Egress(EgressRule::None),
        SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://solar_oauth".to_string(),
        }),
        SandboxCapability::Secret(SecretMode::DirectLocalOnly {
            handle: "secret://local_signing_key".to_string(),
        }),
    ];
    let report_added = diff_capabilities(&old, &added_direct);
    assert_eq!(report_added.level, CapabilityChangeLevel::EscalationRequired);
    assert!(report_added
        .escalations()
        .iter()
        .any(|c| c.summary.contains("direct_local_only")));
}

#[test]
fn rug_pull_critical_request_mount_spawn_and_hardware_trigger_escalation() {
    let schemas = SchemaRegistry::new();
    let critical_actuation = Schema::new(
        SchemaName::parse("actuator.control@1").unwrap(),
        json!({"type": "object"}),
    )
    .with_safety(SafetyClass::Critical);
    schemas.register(critical_actuation).unwrap();

    let old = base_manifest("1.4.2");

    // 1. Adding a Critical safety-class Request grant.
    let mut crit_req = base_manifest("1.4.3");
    crit_req.bus_grants.push(Grant::new(
        crit_req.principal.clone(),
        BusAction::Request,
        GrantTarget::ExactPath(Path::new("/zones/main/entry").unwrap()),
        SchemaPattern::Exact(SchemaName::parse("actuator.control@1").unwrap()),
        GrantEffect::Allow,
        PrincipalId::root(),
    ));
    let report_crit = diff_capabilities_with_schemas(&old, &crit_req, &schemas);
    assert_eq!(report_crit.level, CapabilityChangeLevel::EscalationRequired);

    // 2. Adding a BusAction::Mount grant.
    let mut mount_grant = base_manifest("1.4.3");
    mount_grant.bus_grants.push(Grant::new(
        mount_grant.principal.clone(),
        BusAction::Mount,
        GrantTarget::PathGlob(PathGlob::new("/zones/**").unwrap()),
        SchemaPattern::Exact(SchemaName::path_mount()),
        GrantEffect::Allow,
        PrincipalId::root(),
    ));
    assert_eq!(
        diff_capabilities(&old, &mount_grant).level,
        CapabilityChangeLevel::EscalationRequired
    );

    // 3. Adding a BusAction::Spawn grant.
    let mut spawn_grant = base_manifest("1.4.3");
    spawn_grant.bus_grants.push(Grant::new(
        spawn_grant.principal.clone(),
        BusAction::Spawn,
        GrantTarget::PathGlob(PathGlob::new("/adapters/solar-meter/**").unwrap()),
        SchemaPattern::Exact(SchemaName::adapter_health()),
        GrantEffect::Allow,
        PrincipalId::root(),
    ));
    assert_eq!(
        diff_capabilities(&old, &spawn_grant).level,
        CapabilityChangeLevel::EscalationRequired
    );

    // 4. Adding a new hardware handle.
    let mut hw_grant = base_manifest("1.4.3");
    hw_grant
        .sandbox
        .push(SandboxCapability::Hardware("usb:10c4:ea60".to_string()));
    let report_hw = diff_capabilities(&old, &hw_grant);
    assert_eq!(report_hw.level, CapabilityChangeLevel::EscalationRequired);
    assert!(report_hw
        .escalations()
        .iter()
        .any(|c| c.summary.contains("usb:10c4:ea60")));
}

#[test]
fn weakening_guardrails_or_runtime_or_subscriber_class_triggers_escalation() {
    let mut old = base_manifest("2.0.0");
    old.subscriber_class = SubscriberClass::Storage;
    old.bus_grants.push(
        Grant::new(
            old.principal.clone(),
            BusAction::Request,
            GrantTarget::ExactPath(Path::new("/zones/alpha/relay").unwrap()),
            SchemaPattern::Exact(SchemaName::parse("relay.set@1").unwrap()),
            GrantEffect::Ask,
            PrincipalId::root(),
        )
        .with_constraints(GrantConstraints {
            max_rate: Some(RateLimit {
                max_events: 1,
                window_ms: 60_000,
                cooldown_ms: Some(10_000),
            }),
            deny_tainted_llm: true,
            expires_at: None,
            max_hops: Some(4),
        }),
    );

    // Simultaneously widen target AND weaken Ask -> Allow + disable deny_tainted_llm.
    let mut weakened = old.clone();
    weakened.version = "2.0.1".to_string();
    weakened.bus_grants[1].target = GrantTarget::PathGlob(PathGlob::new("/zones/**").unwrap());
    weakened.bus_grants[1].effect = GrantEffect::Allow;
    weakened.bus_grants[1].constraints.deny_tainted_llm = false;

    let report = diff_capabilities(&old, &weakened);
    assert_eq!(report.level, CapabilityChangeLevel::EscalationRequired);
    assert!(report
        .escalations()
        .iter()
        .any(|c| c.summary.contains("Weakened grant guardrail")));

    // Changing subscriber_class from Storage -> Standard (can now receive ephemeral schemas).
    let mut ephemeral_esc = old.clone();
    ephemeral_esc.version = "2.0.2".to_string();
    ephemeral_esc.subscriber_class = SubscriberClass::Standard;
    assert_eq!(
        diff_capabilities(&old, &ephemeral_esc).level,
        CapabilityChangeLevel::EscalationRequired
    );

    // Package-level diff catches WasmComponent -> SandboxedProcess runtime escape!
    let wasm_bytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let prov = ProvenanceAttestation {
        repository_url: "https://github.com/example-org/solar-meter".to_string(),
        commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
        workflow_ref: None,
        built_at: Utc::now(),
        transparency_log_id: None,
    };
    let old_pkg = AdapterPackageManifest {
        id: "community/solar-meter".to_string(),
        version: Version::new(2, 0, 0),
        artifact_sha256: sha256_hex(&wasm_bytes),
        artifact_size_bytes: Some(wasm_bytes.len() as u64),
        runtime: RuntimeKind::WasmComponent,
        manifest: old.clone(),
        schema_definitions: vec![],
        discovery_fingerprints: vec![],
        trust_tier: TrustTier::SandboxedCommunity,
        provenance: prov.clone(),
        description: "Solar meter".to_string(),
        tags: vec![],
        homepage_url: None,
        license: None,
        signature: None,
    };
    let mut new_pkg = old_pkg.clone();
    new_pkg.version = Version::new(2, 0, 1);
    new_pkg.manifest.version = "2.0.1".to_string();
    new_pkg.runtime = RuntimeKind::SandboxedProcess;

    let pkg_report = diff_package_capabilities(&old_pkg, &new_pkg, None);
    assert_eq!(pkg_report.level, CapabilityChangeLevel::EscalationRequired);
    assert!(pkg_report
        .escalations()
        .iter()
        .any(|c| c.summary.contains("sandboxed_process")));
}

#[test]
fn principal_change_and_critical_to_standard_schema_downgrade_trigger_escalation() {
    // Regression for Fable High #4a: ANY change to `manifest.principal` MUST escalate!
    let old = base_manifest("3.0.0");
    let mut moved_principal = old.clone();
    moved_principal.version = "3.0.1".to_string();
    moved_principal.principal = PrincipalId::new("/adapters/other-privileged").unwrap();

    let principal_report = diff_capabilities(&old, &moved_principal);
    assert_eq!(
        principal_report.level,
        CapabilityChangeLevel::EscalationRequired
    );
    assert!(principal_report
        .escalations()
        .iter()
        .any(|c| c.category == ChangeCategory::Principal));

    // Regression for Fable High #4b: Downgrading a Critical schema to Standard in new_pkg
    // to mask a new Request grant MUST escalate BOTH the downgrade and the Critical Request grant!
    let wasm_bytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let prov = ProvenanceAttestation {
        repository_url: "https://github.com/example-org/solar-meter".to_string(),
        commit_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
        workflow_ref: None,
        built_at: Utc::now(),
        transparency_log_id: None,
    };
    let actuator_schema_name = SchemaName::parse("breaker.trip@1").unwrap();

    let old_pkg = AdapterPackageManifest {
        id: "community/solar-meter".to_string(),
        version: Version::new(3, 0, 0),
        artifact_sha256: sha256_hex(&wasm_bytes),
        artifact_size_bytes: Some(wasm_bytes.len() as u64),
        runtime: RuntimeKind::WasmComponent,
        manifest: old.clone(),
        schema_definitions: vec![
            Schema::new(actuator_schema_name.clone(), json!({"type": "object"}))
                .with_safety(SafetyClass::Critical),
            Schema::new(
                SchemaName::parse("pairing.pin@1").unwrap(),
                json!({"type": "object"}),
            )
            .with_ephemeral(true),
        ],
        discovery_fingerprints: vec![],
        trust_tier: TrustTier::SandboxedCommunity,
        provenance: prov,
        description: "Solar meter".to_string(),
        tags: vec![],
        homepage_url: None,
        license: None,
        signature: None,
    };

    let mut sneaky_pkg = old_pkg.clone();
    sneaky_pkg.version = Version::new(3, 0, 1);
    sneaky_pkg.manifest.version = "3.0.1".to_string();
    // Attacker tries to downgrade Critical -> Standard and ephemeral -> false while adding a Request grant!
    sneaky_pkg.schema_definitions = vec![
        Schema::new(actuator_schema_name.clone(), json!({"type": "object"}))
            .with_safety(SafetyClass::Standard),
        Schema::new(
            SchemaName::parse("pairing.pin@1").unwrap(),
            json!({"type": "object"}),
        )
        .with_ephemeral(false),
    ];
    sneaky_pkg.manifest.bus_grants.push(Grant::new(
        sneaky_pkg.manifest.principal.clone(),
        BusAction::Request,
        GrantTarget::ExactPath(Path::new("/zones/panel/main-breaker").unwrap()),
        SchemaPattern::Exact(actuator_schema_name),
        GrantEffect::Allow,
        PrincipalId::root(),
    ));

    let sneaky_report = diff_package_capabilities(&old_pkg, &sneaky_pkg, None);
    assert_eq!(
        sneaky_report.level,
        CapabilityChangeLevel::EscalationRequired
    );
    let esc_summaries: Vec<&str> = sneaky_report
        .escalations()
        .iter()
        .map(|c| c.summary.as_str())
        .collect();
    assert!(
        esc_summaries
            .iter()
            .any(|s| s.contains("downgraded from critical to standard")),
        "expected Critical->Standard downgrade escalation, got {esc_summaries:?}"
    );
    assert!(
        esc_summaries
            .iter()
            .any(|s| s.contains("Added privileged/escalating bus grant") && s.contains("breaker.trip@1")),
        "expected Request grant to STILL be classified as Critical escalation, got {esc_summaries:?}"
    );
    assert!(
        esc_summaries
            .iter()
            .any(|s| s.contains("downgraded from ephemeral to non-ephemeral")),
        "expected ephemeral->non-ephemeral downgrade escalation, got {esc_summaries:?}"
    );
}
