//! The shipped `manifest.json` and `package.json`, parsed as the types the gates use.
//!
//! Nothing else in the tree proves that the two JSON files agree with each other, that they
//! pass the validators, or that the schemas and the emit path the code uses are covered by
//! a declared grant. This file does exactly that, against `totem_core::AdapterManifest` and
//! `totem_registry::AdapterPackageManifest` rather than against `serde_json::Value`.
//!
//! The pure core is included by path rather than linked as a crate: the library is a
//! `cdylib` only (see the comment next to `crate-type` in `Cargo.toml`), which is what
//! keeps the Wasm component free of `wasi:clocks/wall-clock`.

#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use std::fs;
use std::path::PathBuf;

use adapter::{INPUT_SCHEMA, OUTPUT_PATH, OUTPUT_SCHEMA};
use totem_adapter_sdk::totem_core::{
    AdapterManifest, BusAction, Grant, GrantEffect, GrantTarget, Path, PrincipalId, SchemaName,
    SchemaPattern, ThingId,
};
use totem_registry::AdapterPackageManifest;

/// Reads a file that ships next to `Cargo.toml`.
fn read_shipped(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn shipped_manifest() -> AdapterManifest {
    serde_json::from_str(&read_shipped("manifest.json"))
        .expect("manifest.json is an AdapterManifest")
}

fn shipped_package() -> AdapterPackageManifest {
    serde_json::from_str(&read_shipped("package.json"))
        .expect("package.json is an AdapterPackageManifest")
}

fn grants_with_action(manifest: &AdapterManifest, action: BusAction) -> Vec<&Grant> {
    manifest
        .bus_grants
        .iter()
        .filter(|grant| grant.action == action)
        .collect()
}

#[test]
fn the_package_embeds_the_shipped_manifest() {
    let manifest = shipped_manifest();
    let package = shipped_package();

    assert_eq!(
        package.manifest, manifest,
        "package.json must carry manifest.json verbatim, not a near copy"
    );
    assert_eq!(package.manifest.name, manifest.name);
    assert_eq!(package.version.to_string(), manifest.version);
}

#[test]
fn both_shipped_files_pass_their_validators() {
    let manifest = shipped_manifest();
    let package = shipped_package();

    assert!(
        manifest.validate().is_ok(),
        "manifest.json must pass AdapterManifest::validate: {:?}",
        manifest.validate()
    );
    assert!(
        package.validate_metadata().is_ok(),
        "package.json must pass AdapterPackageManifest::validate_metadata: {:?}",
        package.validate_metadata()
    );
    assert!(
        package.manifest.validate().is_ok(),
        "the embedded manifest must pass AdapterManifest::validate: {:?}",
        package.manifest.validate()
    );
}

#[test]
fn the_schema_constants_are_the_declared_schemas() {
    let manifest = shipped_manifest();
    let package = shipped_package();

    let accepted: Vec<&str> = manifest
        .schemas_accepted
        .iter()
        .map(SchemaName::as_str)
        .collect();
    let emitted: Vec<&str> = manifest
        .schemas_emitted
        .iter()
        .map(SchemaName::as_str)
        .collect();
    assert_eq!(accepted, vec![INPUT_SCHEMA]);
    assert_eq!(emitted, vec![OUTPUT_SCHEMA]);

    let defined: Vec<&str> = package
        .schema_definitions
        .iter()
        .map(|schema| schema.name.as_str())
        .collect();
    assert!(
        defined.contains(&INPUT_SCHEMA) && defined.contains(&OUTPUT_SCHEMA),
        "package.json must define both schemas, found {defined:?}"
    );
}

#[test]
fn the_emit_grant_covers_exactly_the_path_the_shell_emits_on() {
    let manifest = shipped_manifest();
    let emit_path = Path::new(OUTPUT_PATH).expect("the emit path is a valid path");
    let output_schema = SchemaName::parse(OUTPUT_SCHEMA).expect("the output schema parses");

    let emits = grants_with_action(&manifest, BusAction::Emit);
    assert_eq!(
        emits.len(),
        1,
        "one emit grant, no wider second one: {:?}",
        emits
    );
    let grant = emits[0];

    assert_eq!(grant.principal, manifest.principal);
    assert_eq!(grant.effect, GrantEffect::Allow);
    assert_eq!(
        grant.target,
        GrantTarget::ExactPath(emit_path.clone()),
        "the grant must be the exact path the shell emits on, not a glob over the prefix"
    );
    assert_eq!(grant.schema, SchemaPattern::Exact(output_schema.clone()));
    assert!(
        grant.target.matches(ThingId::mint(), &emit_path),
        "the declared target must match the emit path"
    );

    // Nothing else under the owned prefix is reachable through this grant.
    let sibling = Path::new("/adapters/template/other").expect("sibling path");
    assert!(!grant.target.matches(ThingId::mint(), &sibling));
}

#[test]
fn the_receive_grant_covers_exactly_the_input_schema() {
    let manifest = shipped_manifest();
    let input_schema = SchemaName::parse(INPUT_SCHEMA).expect("the input schema parses");

    let receives = grants_with_action(&manifest, BusAction::Receive);
    assert_eq!(receives.len(), 1, "one receive grant: {:?}", receives);
    let grant = receives[0];

    assert_eq!(grant.principal, manifest.principal);
    assert_eq!(grant.effect, GrantEffect::Allow);
    assert_eq!(grant.schema, SchemaPattern::Exact(input_schema));
    assert_eq!(
        grant.target,
        GrantTarget::ExactPath(Path::new("/adapters/template/input").expect("input path")),
        "the receive grant must be an exact path, not a glob"
    );
}

#[test]
fn every_grant_is_issued_by_the_root_principal() {
    let manifest = shipped_manifest();
    let package = shipped_package();

    assert!(
        !manifest.bus_grants.is_empty(),
        "the manifest must declare grants for this test to mean anything"
    );
    for grant in &manifest.bus_grants {
        assert_eq!(
            grant.issued_by,
            PrincipalId::root(),
            "grant {} must be issued by /principals/root, not {}",
            grant.id,
            grant.issued_by
        );
    }
    for grant in &package.manifest.bus_grants {
        assert_eq!(grant.issued_by, PrincipalId::root());
    }
}
