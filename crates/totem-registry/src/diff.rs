//! Deterministic Capability-Diff Engine for CI PR gating and user upgrade prompts.
//!
//! Compares an older `AdapterManifest` (or `AdapterPackageManifest`) against a newer
//! version and classifies the release into:
//! - [`CapabilityChangeLevel::SafePatch`] — zero widened grants, egress, secrets, hardware, or safety class
//! - [`CapabilityChangeLevel::MinorExpansion`] — additive non-critical schema or path expansion
//! - [`CapabilityChangeLevel::EscalationRequired`] — widened security boundary requiring explicit review/consent

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantEffect, GrantTarget, RateLimit,
    SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern, SchemaRegistry, SecretMode,
    SubscriberClass,
};

use crate::manifest::{AdapterPackageManifest, RuntimeKind};

/// Overall security classification of an adapter version upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityChangeLevel {
    /// Zero widened grants, egress, secrets, hardware, or safety-class exposure.
    /// Eligible for automated zero-human-review fast-track release.
    SafePatch,
    /// Additive non-critical schema or non-escalating path expansion.
    MinorExpansion,
    /// Security boundary widened (egress, direct secret, Critical write/request,
    /// Mount/Spawn grant, hardware handle, or weakened constraint). Requires explicit review/consent.
    EscalationRequired,
}

impl fmt::Display for CapabilityChangeLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SafePatch => f.write_str("safe_patch"),
            Self::MinorExpansion => f.write_str("minor_expansion"),
            Self::EscalationRequired => f.write_str("escalation_required"),
        }
    }
}

/// Capability domain where a change was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeCategory {
    Egress,
    Secret,
    Hardware,
    BusGrant,
    Schema,
    Principal,
    SubscriberClass,
    PolicyPrivilege,
    OwnedPrefix,
    Runtime,
}

/// Single capability delta detected between two adapter versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityChange {
    pub category: ChangeCategory,
    pub level: CapabilityChangeLevel,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Complete capability diff report powering both CI PR gates and user upgrade prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDiffReport {
    pub adapter_name: String,
    pub old_version: String,
    pub new_version: String,
    pub level: CapabilityChangeLevel,
    pub changes: Vec<CapabilityChange>,
    pub reductions: Vec<String>,
}

impl CapabilityDiffReport {
    /// Returns all changes that triggered `EscalationRequired`.
    pub fn escalations(&self) -> Vec<&CapabilityChange> {
        self.changes
            .iter()
            .filter(|c| c.level == CapabilityChangeLevel::EscalationRequired)
            .collect()
    }

    /// Returns all changes classified as `MinorExpansion`.
    pub fn expansions(&self) -> Vec<&CapabilityChange> {
        self.changes
            .iter()
            .filter(|c| c.level == CapabilityChangeLevel::MinorExpansion)
            .collect()
    }

    /// Returns `true` if this release can be fast-tracked without human capability review.
    pub fn is_auto_approvable(&self) -> bool {
        self.level == CapabilityChangeLevel::SafePatch
    }

    /// Renders a user-facing `"What changed in vX.Y.Z?"` upgrade prompt summary.
    pub fn human_summary(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "What changed in {} ({} -> {}): [{}]",
            self.adapter_name, self.old_version, self.new_version, self.level
        ));

        let escalations = self.escalations();
        if !escalations.is_empty() {
            lines.push("Escalations requiring consent/review:".to_string());
            for item in escalations {
                lines.push(format!("  - [ESCALATION] {}", item.summary));
            }
        }

        let expansions = self.expansions();
        if !expansions.is_empty() {
            lines.push("Non-critical expansions:".to_string());
            for item in expansions {
                lines.push(format!("  - [EXPANSION] {}", item.summary));
            }
        }

        if !self.reductions.is_empty() {
            lines.push("Capability reductions (tightened):".to_string());
            for item in &self.reductions {
                lines.push(format!("  - [REDUCED] {item}"));
            }
        }

        if self.changes.is_empty() && self.reductions.is_empty() {
            lines.push("  - No capability changes detected (safe patch).".to_string());
        }

        lines.join("\n")
    }
}

/// Computes a deterministic capability diff between two core `AdapterManifest`s
/// using a default `SchemaRegistry` (core system schemas).
pub fn diff_capabilities(
    old_manifest: &AdapterManifest,
    new_manifest: &AdapterManifest,
) -> CapabilityDiffReport {
    let default_schemas = SchemaRegistry::new();
    diff_capabilities_with_schemas(old_manifest, new_manifest, &default_schemas)
}

/// Computes a deterministic capability diff between two `AdapterManifest`s using
/// `schemas` to resolve `SafetyClass::Critical` and `ephemeral` flags.
pub fn diff_capabilities_with_schemas(
    old_manifest: &AdapterManifest,
    new_manifest: &AdapterManifest,
    schemas: &SchemaRegistry,
) -> CapabilityDiffReport {
    let mut changes = Vec::new();
    let mut reductions = Vec::new();

    diff_privilege_metadata(old_manifest, new_manifest, &mut changes, &mut reductions);
    diff_sandbox_egress(
        &old_manifest.sandbox,
        &new_manifest.sandbox,
        &mut changes,
        &mut reductions,
    );
    diff_sandbox_secrets(
        &old_manifest.sandbox,
        &new_manifest.sandbox,
        &mut changes,
        &mut reductions,
    );
    diff_sandbox_hardware(
        &old_manifest.sandbox,
        &new_manifest.sandbox,
        &mut changes,
        &mut reductions,
    );
    diff_bus_grants(
        &old_manifest.bus_grants,
        &new_manifest.bus_grants,
        schemas,
        &mut changes,
        &mut reductions,
    );
    diff_declared_schemas(
        old_manifest,
        new_manifest,
        schemas,
        &mut changes,
        &mut reductions,
    );

    let level = changes
        .iter()
        .map(|c| c.level)
        .max()
        .unwrap_or(CapabilityChangeLevel::SafePatch);

    CapabilityDiffReport {
        adapter_name: new_manifest.name.clone(),
        old_version: old_manifest.version.clone(),
        new_version: new_manifest.version.clone(),
        level,
        changes,
        reductions,
    }
}

/// Computes a capability diff between two complete `AdapterPackageManifest`s,
/// automatically incorporating their declared `schema_definitions` (using the stricter
/// `SafetyClass` and `ephemeral` flag across old, new, and external schemas) and runtime changes.
pub fn diff_package_capabilities(
    old_pkg: &AdapterPackageManifest,
    new_pkg: &AdapterPackageManifest,
    extra_schemas: Option<&SchemaRegistry>,
) -> CapabilityDiffReport {
    // Merge all known schema definitions conservatively: if ANY source (extra_schemas,
    // old_pkg, or new_pkg) classifies a schema as Critical or ephemeral, the merged
    // registry preserves that stricter classification so a malicious update cannot
    // downgrade a Critical schema to Standard to mask a new Request/Emit grant.
    let mut merged: BTreeMap<SchemaName, Schema> = BTreeMap::new();
    let mut merge_schema = |s: Schema| {
        merged
            .entry(s.name.clone())
            .and_modify(|existing| {
                if s.safety == SafetyClass::Critical {
                    existing.safety = SafetyClass::Critical;
                }
                if s.ephemeral {
                    existing.ephemeral = true;
                }
                if s.retained {
                    existing.retained = true;
                }
            })
            .or_insert(s);
    };

    if let Some(extra) = extra_schemas {
        for schema in extra.list() {
            merge_schema(schema);
        }
    }
    for schema in &old_pkg.schema_definitions {
        merge_schema(schema.clone());
    }
    for schema in &new_pkg.schema_definitions {
        merge_schema(schema.clone());
    }

    let registry = SchemaRegistry::new();
    for schema in merged.into_values() {
        let _ = registry.register(schema);
    }

    let mut report = diff_capabilities_with_schemas(&old_pkg.manifest, &new_pkg.manifest, &registry);

    // Check runtime downgrade (WasmComponent -> SandboxedProcess widens sandbox boundary).
    if old_pkg.runtime == RuntimeKind::WasmComponent
        && new_pkg.runtime == RuntimeKind::SandboxedProcess
    {
        report.changes.push(CapabilityChange {
            category: ChangeCategory::Runtime,
            level: CapabilityChangeLevel::EscalationRequired,
            summary: "Changed runtime from wasm_component to sandboxed_process".to_string(),
            detail: Some(
                "Leaving the WebAssembly sandbox for an OS process requires explicit review"
                    .to_string(),
            ),
        });
    } else if old_pkg.runtime == RuntimeKind::SandboxedProcess
        && new_pkg.runtime == RuntimeKind::WasmComponent
    {
        report
            .reductions
            .push("Migrated runtime from sandboxed_process to wasm_component".to_string());
    }

    // Check for schema safety-class or ephemeral downgrades/upgrades against both
    // old_pkg definitions and trusted extra_schemas.
    for new_def in &new_pkg.schema_definitions {
        let prev_critical = old_pkg
            .schema_definitions
            .iter()
            .find(|s| s.name == new_def.name)
            .is_some_and(|s| s.safety == SafetyClass::Critical)
            || extra_schemas
                .is_some_and(|reg| reg.safety_class(&new_def.name) == SafetyClass::Critical);

        let prev_standard = old_pkg
            .schema_definitions
            .iter()
            .find(|s| s.name == new_def.name)
            .is_some_and(|s| s.safety == SafetyClass::Standard);

        if prev_critical && new_def.safety == SafetyClass::Standard {
            report.changes.push(CapabilityChange {
                category: ChangeCategory::Schema,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!(
                    "Schema '{}' downgraded from critical to standard safety class",
                    new_def.name
                ),
                detail: Some(
                    "Downgrading a Critical schema weakens newly-mounted Thing Ask protection and may mask actuation grants"
                        .to_string(),
                ),
            });
        } else if prev_standard && !prev_critical && new_def.safety == SafetyClass::Critical {
            report.changes.push(CapabilityChange {
                category: ChangeCategory::Schema,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!(
                    "Schema '{}' upgraded from standard to critical safety class",
                    new_def.name
                ),
                detail: None,
            });
        }

        let prev_ephemeral = old_pkg
            .schema_definitions
            .iter()
            .find(|s| s.name == new_def.name)
            .is_some_and(|s| s.ephemeral)
            || extra_schemas.is_some_and(|reg| reg.is_ephemeral(&new_def.name));

        if prev_ephemeral && !new_def.ephemeral {
            report.changes.push(CapabilityChange {
                category: ChangeCategory::Schema,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!(
                    "Schema '{}' downgraded from ephemeral to non-ephemeral",
                    new_def.name
                ),
                detail: Some(
                    "Removing the ephemeral flag allows Storage and Agent subscribers to receive previously protected payloads"
                        .to_string(),
                ),
            });
        }
    }

    report.level = report
        .changes
        .iter()
        .map(|c| c.level)
        .max()
        .unwrap_or(CapabilityChangeLevel::SafePatch);

    report
}

fn diff_privilege_metadata(
    old: &AdapterManifest,
    new: &AdapterManifest,
    changes: &mut Vec<CapabilityChange>,
    reductions: &mut Vec<String>,
) {
    if old.principal != new.principal {
        changes.push(CapabilityChange {
            category: ChangeCategory::Principal,
            level: CapabilityChangeLevel::EscalationRequired,
            summary: format!(
                "Changed adapter principal from '{}' to '{}'",
                old.principal, new.principal
            ),
            detail: Some(
                "Changing principal identity alters grant table attribution and revocation epochs"
                    .to_string(),
            ),
        });
    }

    if old.principal_kind != new.principal_kind {
        changes.push(CapabilityChange {
            category: ChangeCategory::Principal,
            level: CapabilityChangeLevel::EscalationRequired,
            summary: format!(
                "Changed adapter principal_kind from {:?} to {:?}",
                old.principal_kind, new.principal_kind
            ),
            detail: Some(
                "Changing principal kind alters bus-stamped event provenance and taint rules"
                    .to_string(),
            ),
        });
    }
    if !old.is_policy_adapter && new.is_policy_adapter {
        changes.push(CapabilityChange {
            category: ChangeCategory::PolicyPrivilege,
            level: CapabilityChangeLevel::EscalationRequired,
            summary: "Adapter requested policy adapter privilege (is_policy_adapter = true)"
                .to_string(),
            detail: None,
        });
    } else if old.is_policy_adapter && !new.is_policy_adapter {
        reductions.push("Removed policy adapter privilege".to_string());
    }

    // Storage and Agent subscribers are barred from receiving ephemeral schemas (Invariant 11).
    // Switching to Standard removes that hard bus restriction.
    if matches!(
        old.subscriber_class,
        SubscriberClass::Storage | SubscriberClass::Agent
    ) && new.subscriber_class == SubscriberClass::Standard
    {
        changes.push(CapabilityChange {
            category: ChangeCategory::SubscriberClass,
            level: CapabilityChangeLevel::EscalationRequired,
            summary: format!(
                "Changed subscriber_class from {:?} to Standard (enables ephemeral schema reception)",
                old.subscriber_class
            ),
            detail: None,
        });
    } else if old.subscriber_class == SubscriberClass::Standard
        && matches!(
            new.subscriber_class,
            SubscriberClass::Storage | SubscriberClass::Agent
        )
    {
        reductions.push(format!(
            "Restricted subscriber_class from Standard to {:?}",
            new.subscriber_class
        ));
    }

    if old.owned_prefix != new.owned_prefix {
        if new.owned_prefix.is_under(&old.owned_prefix) {
            reductions.push(format!(
                "Narrowed owned_prefix from '{}' to '{}'",
                old.owned_prefix, new.owned_prefix
            ));
        } else {
            changes.push(CapabilityChange {
                category: ChangeCategory::OwnedPrefix,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!(
                    "Widened or relocated owned_prefix from '{}' to '{}'",
                    old.owned_prefix, new.owned_prefix
                ),
                detail: None,
            });
        }
    }
}

fn diff_sandbox_egress(
    old: &[SandboxCapability],
    new: &[SandboxCapability],
    changes: &mut Vec<CapabilityChange>,
    reductions: &mut Vec<String>,
) {
    let old_hosts = collect_egress_hosts(old);
    let new_hosts = collect_egress_hosts(new);
    let old_cidrs = collect_egress_cidrs(old);
    let new_cidrs = collect_egress_cidrs(new);

    for host in &new_hosts {
        let covered = old_hosts
            .iter()
            .any(|oh| host_pattern_covers(oh, host));
        if !covered {
            changes.push(CapabilityChange {
                category: ChangeCategory::Egress,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!("Added internet egress host '{host}'"),
                detail: None,
            });
        }
    }

    for host in &old_hosts {
        let still_covered = new_hosts
            .iter()
            .any(|nh| host_pattern_covers(nh, host));
        if !still_covered {
            reductions.push(format!("Removed internet egress host '{host}'"));
        }
    }

    for cidr in &new_cidrs {
        let covered = old_cidrs
            .iter()
            .any(|oc| cidr_is_subset_of(cidr, oc));
        if !covered {
            changes.push(CapabilityChange {
                category: ChangeCategory::Egress,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!("Added local network egress CIDR '{cidr}'"),
                detail: None,
            });
        }
    }

    for cidr in &old_cidrs {
        let still_covered = new_cidrs
            .iter()
            .any(|nc| cidr_is_subset_of(cidr, nc));
        if !still_covered {
            reductions.push(format!("Removed local network egress CIDR '{cidr}'"));
        }
    }
}

fn diff_sandbox_secrets(
    old: &[SandboxCapability],
    new: &[SandboxCapability],
    changes: &mut Vec<CapabilityChange>,
    reductions: &mut Vec<String>,
) {
    let mut old_opaque = BTreeSet::new();
    let mut old_direct = BTreeSet::new();
    for cap in old {
        if let SandboxCapability::Secret(sec) = cap {
            match sec {
                SecretMode::OpaqueHandle { handle } => {
                    old_opaque.insert(handle.as_str());
                }
                SecretMode::DirectLocalOnly { handle } => {
                    old_direct.insert(handle.as_str());
                }
            }
        }
    }

    let mut new_opaque = BTreeSet::new();
    let mut new_direct = BTreeSet::new();
    for cap in new {
        if let SandboxCapability::Secret(sec) = cap {
            match sec {
                SecretMode::OpaqueHandle { handle } => {
                    new_opaque.insert(handle.as_str());
                }
                SecretMode::DirectLocalOnly { handle } => {
                    new_direct.insert(handle.as_str());
                }
            }
        }
    }

    for handle in &new_direct {
        if !old_direct.contains(handle) {
            if old_opaque.contains(handle) {
                changes.push(CapabilityChange {
                    category: ChangeCategory::Secret,
                    level: CapabilityChangeLevel::EscalationRequired,
                    summary: format!(
                        "Escalated secret '{handle}' from opaque_handle to direct_local_only"
                    ),
                    detail: Some(
                        "Direct secret mode exposes raw credential bytes to adapter memory"
                            .to_string(),
                    ),
                });
            } else {
                changes.push(CapabilityChange {
                    category: ChangeCategory::Secret,
                    level: CapabilityChangeLevel::EscalationRequired,
                    summary: format!("Added direct_local_only secret '{handle}'"),
                    detail: Some(
                        "Direct secret mode exposes raw credential bytes to adapter memory"
                            .to_string(),
                    ),
                });
            }
        }
    }

    for handle in &new_opaque {
        if !old_opaque.contains(handle) && !old_direct.contains(handle) {
            changes.push(CapabilityChange {
                category: ChangeCategory::Secret,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!("Added opaque secret handle '{handle}'"),
                detail: None,
            });
        } else if old_direct.contains(handle) && !new_direct.contains(handle) {
            reductions.push(format!(
                "Downgraded secret '{handle}' from direct_local_only to opaque_handle"
            ));
        }
    }

    for handle in old_direct.union(&old_opaque) {
        if !new_direct.contains(handle) && !new_opaque.contains(handle) {
            reductions.push(format!("Removed secret '{handle}'"));
        }
    }
}

fn diff_sandbox_hardware(
    old: &[SandboxCapability],
    new: &[SandboxCapability],
    changes: &mut Vec<CapabilityChange>,
    reductions: &mut Vec<String>,
) {
    let old_hw: BTreeSet<&str> = old
        .iter()
        .filter_map(|c| match c {
            SandboxCapability::Hardware(h) => Some(h.as_str()),
            _ => None,
        })
        .collect();
    let new_hw: BTreeSet<&str> = new
        .iter()
        .filter_map(|c| match c {
            SandboxCapability::Hardware(h) => Some(h.as_str()),
            _ => None,
        })
        .collect();

    for hw in new_hw.difference(&old_hw) {
        changes.push(CapabilityChange {
            category: ChangeCategory::Hardware,
            level: CapabilityChangeLevel::EscalationRequired,
            summary: format!("Added hardware handle '{hw}'"),
            detail: None,
        });
    }

    for hw in old_hw.difference(&new_hw) {
        reductions.push(format!("Removed hardware handle '{hw}'"));
    }
}

fn diff_bus_grants(
    old_grants: &[Grant],
    new_grants: &[Grant],
    schemas: &SchemaRegistry,
    changes: &mut Vec<CapabilityChange>,
    reductions: &mut Vec<String>,
) {
    // 1. Removing or narrowing an explicit Deny grant widens effective access.
    for old_deny in old_grants.iter().filter(|g| g.effect == GrantEffect::Deny) {
        let preserved = new_grants.iter().any(|ng| {
            ng.effect == GrantEffect::Deny
                && ng.action == old_deny.action
                && target_is_subset_of(&old_deny.target, &ng.target)
                && old_deny.schema.is_subset_of(&ng.schema)
        });
        if !preserved {
            changes.push(CapabilityChange {
                category: ChangeCategory::BusGrant,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!(
                    "Removed or narrowed explicit Deny grant for {:?} on {} ({})",
                    old_deny.action,
                    format_target(&old_deny.target),
                    format_schema_pattern(&old_deny.schema)
                ),
                detail: None,
            });
        }
    }

    // 2. Check every new Allow/Ask grant against old Allow/Ask grants.
    let old_positive: Vec<&Grant> = old_grants
        .iter()
        .filter(|g| g.effect != GrantEffect::Deny)
        .collect();

    for ng in new_grants.iter().filter(|g| g.effect != GrantEffect::Deny) {
        if old_positive.iter().any(|og| grant_is_covered_by(ng, og)) {
            continue;
        }

        // Check if this weakens an effect or guardrail on ANY overlapping previously granted scope
        // (even if the target or schema was also widened at the same time).
        let weakened_old = old_positive.iter().find(|og| {
            og.action == ng.action
                && targets_overlap(&ng.target, &og.target)
                && schemas_overlap(&ng.schema, &og.schema)
                && guardrails_weakened(og, ng)
        });

        if let Some(og) = weakened_old {
            let reason = describe_constraint_weakening(og, ng);
            changes.push(CapabilityChange {
                category: ChangeCategory::BusGrant,
                level: CapabilityChangeLevel::EscalationRequired,
                summary: format!(
                    "Weakened grant guardrail on {:?} {} ({}): {}",
                    ng.action,
                    format_target(&ng.target),
                    format_schema_pattern(&ng.schema),
                    reason
                ),
                detail: None,
            });
            continue;
        }

        // Brand-new or wider target/schema grant.
        let level = classify_new_grant(ng, schemas);
        let label = match level {
            CapabilityChangeLevel::EscalationRequired => "Added privileged/escalating bus grant",
            CapabilityChangeLevel::MinorExpansion => "Added non-critical bus grant",
            CapabilityChangeLevel::SafePatch => "Added bus grant",
        };
        changes.push(CapabilityChange {
            category: ChangeCategory::BusGrant,
            level,
            summary: format!(
                "{label}: {:?} {:?} on {} ({})",
                ng.effect,
                ng.action,
                format_target(&ng.target),
                format_schema_pattern(&ng.schema)
            ),
            detail: None,
        });
    }

    // 3. Report removed positive grants as capability reductions.
    let new_positive: Vec<&Grant> = new_grants
        .iter()
        .filter(|g| g.effect != GrantEffect::Deny)
        .collect();
    for og in &old_positive {
        let still_present = new_positive.iter().any(|ng| {
            ng.action == og.action
                && target_is_subset_of(&og.target, &ng.target)
                && og.schema.is_subset_of(&ng.schema)
        });
        if !still_present {
            reductions.push(format!(
                "Removed or narrowed {:?} grant on {} ({})",
                og.action,
                format_target(&og.target),
                format_schema_pattern(&og.schema)
            ));
        }
    }
}

fn diff_declared_schemas(
    old: &AdapterManifest,
    new: &AdapterManifest,
    schemas: &SchemaRegistry,
    changes: &mut Vec<CapabilityChange>,
    reductions: &mut Vec<String>,
) {
    let old_emitted: BTreeSet<&str> = old.schemas_emitted.iter().map(|s| s.as_str()).collect();
    let new_emitted: BTreeSet<&str> = new.schemas_emitted.iter().map(|s| s.as_str()).collect();
    for name in &new.schemas_emitted {
        if !old_emitted.contains(name.as_str()) {
            let level = if schemas.safety_class(name) == SafetyClass::Critical {
                CapabilityChangeLevel::EscalationRequired
            } else {
                CapabilityChangeLevel::MinorExpansion
            };
            changes.push(CapabilityChange {
                category: ChangeCategory::Schema,
                level,
                summary: format!("Added emitted schema '{name}'"),
                detail: None,
            });
        }
    }
    for name in old_emitted.difference(&new_emitted) {
        reductions.push(format!("Removed emitted schema '{name}'"));
    }

    let old_accepted: BTreeSet<&str> = old.schemas_accepted.iter().map(|s| s.as_str()).collect();
    let new_accepted: BTreeSet<&str> = new.schemas_accepted.iter().map(|s| s.as_str()).collect();
    for name in &new.schemas_accepted {
        if !old_accepted.contains(name.as_str()) {
            let level = if schemas.safety_class(name) == SafetyClass::Critical {
                CapabilityChangeLevel::EscalationRequired
            } else {
                CapabilityChangeLevel::MinorExpansion
            };
            changes.push(CapabilityChange {
                category: ChangeCategory::Schema,
                level,
                summary: format!("Added accepted schema '{name}'"),
                detail: None,
            });
        }
    }
    for name in old_accepted.difference(&new_accepted) {
        reductions.push(format!("Removed accepted schema '{name}'"));
    }
}

fn classify_new_grant(grant: &Grant, schemas: &SchemaRegistry) -> CapabilityChangeLevel {
    // Mount and Spawn are always privileged capability escalations.
    if matches!(grant.action, BusAction::Mount | BusAction::Spawn) {
        return CapabilityChangeLevel::EscalationRequired;
    }

    // Wildcard schema grants on Request, Emit, or Receive widen authority broadly.
    if matches!(grant.schema, SchemaPattern::Any) {
        return CapabilityChangeLevel::EscalationRequired;
    }

    // Request or Emit touching a Critical safety-class schema is always an escalation.
    if matches!(grant.action, BusAction::Request | BusAction::Emit)
        && pattern_touches_critical(&grant.schema, schemas)
    {
        return CapabilityChangeLevel::EscalationRequired;
    }

    // Receive touching an ephemeral schema is always an escalation.
    if grant.action == BusAction::Receive && pattern_touches_ephemeral(&grant.schema, schemas) {
        return CapabilityChangeLevel::EscalationRequired;
    }

    CapabilityChangeLevel::MinorExpansion
}

fn pattern_touches_critical(pattern: &SchemaPattern, schemas: &SchemaRegistry) -> bool {
    match pattern {
        SchemaPattern::Any => true,
        SchemaPattern::Exact(name) => schemas.safety_class(name) == SafetyClass::Critical,
        SchemaPattern::Family(family) => schemas
            .list()
            .iter()
            .any(|s| s.name.family() == family && s.safety == SafetyClass::Critical),
    }
}

fn pattern_touches_ephemeral(pattern: &SchemaPattern, schemas: &SchemaRegistry) -> bool {
    match pattern {
        SchemaPattern::Any => true,
        SchemaPattern::Exact(name) => schemas.is_ephemeral(name),
        SchemaPattern::Family(family) => schemas
            .list()
            .iter()
            .any(|s| s.name.family() == family && s.ephemeral),
    }
}

fn grant_is_covered_by(new: &Grant, old: &Grant) -> bool {
    if new.action != old.action {
        return false;
    }
    if !target_is_subset_of(&new.target, &old.target) {
        return false;
    }
    if !new.schema.is_subset_of(&old.schema) {
        return false;
    }
    // Effect cannot loosen Ask -> Allow.
    if old.effect == GrantEffect::Ask && new.effect == GrantEffect::Allow {
        return false;
    }
    // follow_new cannot loosen false -> true.
    if !old.follow_new && new.follow_new {
        return false;
    }
    // deny_tainted_llm cannot loosen true -> false.
    if old.constraints.deny_tainted_llm && !new.constraints.deny_tainted_llm {
        return false;
    }
    // Rate limit must be at least as strict.
    if !rate_is_at_least_as_strict(new.constraints.max_rate, old.constraints.max_rate) {
        return false;
    }
    // max_hops must be <= old max_hops.
    if let Some(old_hops) = old.constraints.max_hops {
        match new.constraints.max_hops {
            Some(new_hops) if new_hops <= old_hops => {}
            _ => return false,
        }
    }
    // expires_at cannot be extended or removed.
    if let Some(old_exp) = old.constraints.expires_at {
        match new.constraints.expires_at {
            Some(new_exp) if new_exp <= old_exp => {}
            _ => return false,
        }
    }

    true
}

fn describe_constraint_weakening(old: &Grant, new: &Grant) -> String {
    let mut reasons = Vec::new();
    if old.effect == GrantEffect::Ask && new.effect == GrantEffect::Allow {
        reasons.push("effect loosened from Ask to Allow");
    }
    if !old.follow_new && new.follow_new {
        reasons.push("follow_new changed from false to true");
    }
    if old.constraints.deny_tainted_llm && !new.constraints.deny_tainted_llm {
        reasons.push("deny_tainted_llm disabled");
    }
    if !rate_is_at_least_as_strict(new.constraints.max_rate, old.constraints.max_rate) {
        reasons.push("rate limit or cooldown loosened/removed");
    }
    if let Some(old_hops) = old.constraints.max_hops {
        if new.constraints.max_hops.is_none_or(|n| n > old_hops) {
            reasons.push("max_hops increased or removed");
        }
    }
    if let Some(old_exp) = old.constraints.expires_at {
        if new.constraints.expires_at.is_none_or(|n| n > old_exp) {
            reasons.push("grant expiration extended or removed");
        }
    }
    if reasons.is_empty() {
        "constraints loosened".to_string()
    } else {
        reasons.join(", ")
    }
}

fn rate_is_at_least_as_strict(new: Option<RateLimit>, old: Option<RateLimit>) -> bool {
    match (old, new) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(o), Some(n)) => {
            // Exact integer cross-multiplication: n.max_events / n.window_ms <= o.max_events / o.window_ms
            let lhs = u128::from(n.max_events) * u128::from(o.window_ms.max(1));
            let rhs = u128::from(o.max_events) * u128::from(n.window_ms.max(1));
            if lhs > rhs {
                return false;
            }
            match (o.cooldown_ms, n.cooldown_ms) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(oc), Some(nc)) => nc >= oc,
            }
        }
    }
}

fn target_is_subset_of(child: &GrantTarget, parent: &GrantTarget) -> bool {
    match (child, parent) {
        (GrantTarget::Thing(c), GrantTarget::Thing(p)) => c == p,
        (GrantTarget::ExactPath(c), GrantTarget::ExactPath(p)) => c == p,
        (GrantTarget::ExactPath(c), GrantTarget::PathGlob(p)) => p.matches(c),
        (GrantTarget::PathGlob(c), GrantTarget::ExactPath(p)) => c.as_str() == p.as_str(),
        (GrantTarget::PathGlob(c), GrantTarget::PathGlob(p)) => c.is_subset_of(p),
        _ => false,
    }
}

fn targets_overlap(a: &GrantTarget, b: &GrantTarget) -> bool {
    target_is_subset_of(a, b) || target_is_subset_of(b, a)
}

fn schemas_overlap(a: &SchemaPattern, b: &SchemaPattern) -> bool {
    a.is_subset_of(b) || b.is_subset_of(a)
}

fn guardrails_weakened(old: &Grant, new: &Grant) -> bool {
    (old.effect == GrantEffect::Ask && new.effect == GrantEffect::Allow)
        || (!old.follow_new && new.follow_new)
        || (old.constraints.deny_tainted_llm && !new.constraints.deny_tainted_llm)
        || !rate_is_at_least_as_strict(new.constraints.max_rate, old.constraints.max_rate)
        || old
            .constraints
            .max_hops
            .is_some_and(|o| new.constraints.max_hops.is_none_or(|n| n > o))
        || old
            .constraints
            .expires_at
            .is_some_and(|o| new.constraints.expires_at.is_none_or(|n| n > o))
}

fn collect_egress_hosts(caps: &[SandboxCapability]) -> Vec<String> {
    let mut out = Vec::new();
    for cap in caps {
        if let SandboxCapability::Egress(EgressRule::HostPattern { hosts }) = cap {
            for h in hosts {
                let norm = normalize_host(h);
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

fn collect_egress_cidrs(caps: &[SandboxCapability]) -> Vec<String> {
    let mut out = Vec::new();
    for cap in caps {
        if let SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) = cap {
            for c in cidrs {
                let trimmed = c.trim().to_string();
                if !out.contains(&trimmed) {
                    out.push(trimmed);
                }
            }
        }
    }
    out
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

fn host_pattern_covers(parent: &str, child: &str) -> bool {
    let p = normalize_host(parent);
    let c = normalize_host(child);
    if p == "*" || p == c {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some(child_suffix) = c.strip_prefix("*.") {
            return child_suffix == suffix || child_suffix.ends_with(&format!(".{suffix}"));
        }
        return c == suffix || c.ends_with(&format!(".{suffix}"));
    }
    false
}

fn cidr_is_subset_of(child: &str, parent: &str) -> bool {
    if child == parent {
        return true;
    }
    let Some((c_start, c_end, c_v6)) = parse_cidr_range(child) else {
        return false;
    };
    let Some((p_start, p_end, p_v6)) = parse_cidr_range(parent) else {
        return false;
    };
    c_v6 == p_v6 && c_start >= p_start && c_end <= p_end
}

fn parse_cidr_range(cidr: &str) -> Option<(u128, u128, bool)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: IpAddr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask: u32 = if prefix == 0 {
                0
            } else {
                u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
            };
            let raw = u32::from(v4);
            let start = raw & mask;
            let end = start | !mask;
            Some((u128::from(start), u128::from(end), false))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mask: u128 = if prefix == 0 {
                0
            } else {
                u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
            };
            let raw = u128::from(v6);
            let start = raw & mask;
            let end = start | !mask;
            Some((start, end, true))
        }
    }
}

fn format_target(target: &GrantTarget) -> String {
    match target {
        GrantTarget::Thing(id) => format!("thing:{id}"),
        GrantTarget::ExactPath(p) => p.to_string(),
        GrantTarget::PathGlob(g) => g.to_string(),
    }
}

fn format_schema_pattern(pattern: &SchemaPattern) -> String {
    match pattern {
        SchemaPattern::Any => "*".to_string(),
        SchemaPattern::Family(f) => format!("{f}@*"),
        SchemaPattern::Exact(s) => s.to_string(),
    }
}
