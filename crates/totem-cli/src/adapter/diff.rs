//! `totem adapter diff`: prints the capability diff between two manifest versions.
//!
//! Both inputs are untrusted files. Every read is bounded by the metadata limit, both inputs must
//! be the same kind (either two `AdapterPackageManifest`s or two `totem-core` `AdapterManifest`s,
//! never a mix) and must describe the same adapter, and every human-readable line is sanitized so
//! ANSI escapes or control characters smuggled inside a manifest can never reach an operator's
//! terminal.
//!
//! Human output never splits attacker-controlled text on newlines: each line is formatted from the
//! structured report and handed whole to [`write_line`], so a newline inside an adapter name, a
//! version, an egress host or a secret handle cannot forge an output line.
//!
//! `--json` writes exactly the `CapabilityDiffReport` produced by `totem-registry`, so CI can
//! compare this command's output byte-for-byte with `totem-registry diff --json`.

use std::io::Write;
use std::path::Path as FsPath;

use totem_core::{AdapterManifest, Schema, SchemaRegistry};
use totem_registry::{
    diff_capabilities_with_schemas, diff_package_capabilities, AdapterPackageManifest,
    CapabilityChangeLevel, CapabilityDiffReport,
};

use crate::adapter::{
    read_json_file, read_text_file, write_json, write_line, write_trusted_line, AdapterError,
    AdapterOutcome,
};
use crate::cli::AdapterDiffArgs;

/// Computes and prints a capability diff.
///
/// With `--fail-on-escalation` an `escalation_required` verdict still prints the full report
/// and then returns [`AdapterOutcome::Escalation`] so the binary exits with code 2.
pub fn run<W: Write>(
    args: &AdapterDiffArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let old_text = read_text_file(&args.old_manifest)?;
    let new_text = read_text_file(&args.new_manifest)?;
    let schemas = load_schemas(args.schemas.as_deref())?;

    let report = compute_report(
        &old_text,
        &new_text,
        &args.old_manifest,
        &args.new_manifest,
        schemas.as_ref(),
    )?;

    emit_report(&report, json, out)?;

    if args.fail_on_escalation && report.level == CapabilityChangeLevel::EscalationRequired {
        return Ok(AdapterOutcome::Escalation);
    }
    Ok(AdapterOutcome::Success)
}

/// Loads the optional `--schemas` JSON array into a fresh `SchemaRegistry`.
///
/// Registration conflicts are never swallowed: a schema that cannot be registered aborts the
/// command with an explanation naming the schema, because a silently dropped descriptor would
/// quietly downgrade a `Critical` safety class to `Standard`.
fn load_schemas(path: Option<&FsPath>) -> Result<Option<SchemaRegistry>, AdapterError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let descriptors: Vec<Schema> = read_json_file(path)?;
    let registry = SchemaRegistry::new();
    for schema in descriptors {
        let name = schema.name.to_string();
        registry.register(schema).map_err(|err| {
            AdapterError::Failed(format!(
                "failed to register schema '{name}' from '{}': {err}",
                path.display()
            ))
        })?;
    }
    Ok(Some(registry))
}

/// Classifies both inputs and runs the matching capability-diff engine.
///
/// The two inputs must be the same kind. A mix of one `AdapterPackageManifest` and one
/// `totem-core` `AdapterManifest` is refused instead of silently falling back to whichever
/// engine happens to parse. When the second input is not a core `AdapterManifest` either, the
/// real serde reason is reported instead of a misleading kind-mix message.
fn compute_report(
    old_text: &str,
    new_text: &str,
    old_path: &FsPath,
    new_path: &FsPath,
    schemas: Option<&SchemaRegistry>,
) -> Result<CapabilityDiffReport, AdapterError> {
    let old_package = serde_json::from_str::<AdapterPackageManifest>(old_text);
    let new_package = serde_json::from_str::<AdapterPackageManifest>(new_text);

    match (old_package, new_package) {
        (Ok(old_pkg), Ok(new_pkg)) => {
            if old_pkg.id != new_pkg.id {
                return Err(mismatched_packages_error(
                    old_path,
                    new_path,
                    &old_pkg.id,
                    &new_pkg.id,
                ));
            }
            Ok(diff_package_capabilities(&old_pkg, &new_pkg, schemas))
        }
        (Err(_), Err(_)) => {
            let old_manifest = parse_core_manifest(old_text, old_path)?;
            let new_manifest = parse_core_manifest(new_text, new_path)?;
            if old_manifest.name != new_manifest.name {
                return Err(mismatched_manifests_error(
                    old_path,
                    new_path,
                    &old_manifest.name,
                    &new_manifest.name,
                ));
            }
            let empty = SchemaRegistry::new();
            let registry = schemas.unwrap_or(&empty);
            Ok(diff_capabilities_with_schemas(
                &old_manifest,
                &new_manifest,
                registry,
            ))
        }
        (Ok(_), Err(source)) => Err(kind_mismatch_or_parse_error(
            new_text, new_path, old_path, source,
        )),
        (Err(source), Ok(_)) => Err(kind_mismatch_or_parse_error(
            old_text, old_path, new_path, source,
        )),
    }
}

/// Parses one `totem-core` `AdapterManifest`, naming the file and the serde reason on failure.
fn parse_core_manifest(text: &str, path: &FsPath) -> Result<AdapterManifest, AdapterError> {
    serde_json::from_str(text).map_err(|source| AdapterError::Parse {
        path: path.display().to_string(),
        source,
    })
}

/// Decides how to report one input that is not an `AdapterPackageManifest` while the other is.
///
/// A kind mix is only the right explanation when the other input really is a core
/// `AdapterManifest`; anything else (a typo, a missing field, plain garbage) keeps its serde
/// reason so the operator sees the actual parse failure.
fn kind_mismatch_or_parse_error(
    other_text: &str,
    other_path: &FsPath,
    package_path: &FsPath,
    source: serde_json::Error,
) -> AdapterError {
    if serde_json::from_str::<AdapterManifest>(other_text).is_ok() {
        return mixed_kinds_error(package_path, other_path);
    }
    AdapterError::Parse {
        path: other_path.display().to_string(),
        source,
    }
}

/// Builds the fail-closed explanation for two inputs of different kinds.
fn mixed_kinds_error(package_path: &FsPath, other_path: &FsPath) -> AdapterError {
    AdapterError::Failed(format!(
        "both inputs must be the same kind: '{}' is an AdapterPackageManifest but '{}' is not; \
         pass two AdapterPackageManifest files or two totem-core AdapterManifest files",
        package_path.display(),
        other_path.display()
    ))
}

/// Builds the fail-closed explanation for two package manifests with different ids.
fn mismatched_packages_error(
    old_path: &FsPath,
    new_path: &FsPath,
    old_id: &str,
    new_id: &str,
) -> AdapterError {
    AdapterError::Failed(format!(
        "refusing to diff two different adapter packages: '{}' has id '{old_id}' but '{}' has \
         id '{new_id}'; pass two versions of the same package",
        old_path.display(),
        new_path.display()
    ))
}

/// Builds the fail-closed explanation for two core manifests with different names.
fn mismatched_manifests_error(
    old_path: &FsPath,
    new_path: &FsPath,
    old_name: &str,
    new_name: &str,
) -> AdapterError {
    AdapterError::Failed(format!(
        "refusing to diff two different adapters: '{}' is named '{old_name}' but '{}' is named \
         '{new_name}'; pass two versions of the same adapter",
        old_path.display(),
        new_path.display()
    ))
}

/// Writes the report in either pure JSON or sanitized human-readable form.
fn emit_report<W: Write>(
    report: &CapabilityDiffReport,
    json: bool,
    out: &mut W,
) -> Result<(), AdapterError> {
    if json {
        return write_json(out, report);
    }

    // The verdict line is compile-time text for each level, so it needs no sanitizing.
    write_trusted_line(out, verdict_line(report.level))?;
    write_line(
        out,
        &format!(
            "escalations: {}, expansions: {}, reductions: {}",
            report.escalations().len(),
            report.expansions().len(),
            report.reductions.len()
        ),
    )?;

    // Every remaining line embeds file-derived text (adapter name, versions, change summaries).
    // Each line is formatted from the structured report and passed WHOLE to write_line: splitting
    // attacker text on newlines before sanitizing would let a manifest forge whole output lines.
    write_line(
        out,
        &format!(
            "What changed in {} ({} -> {}): [{}]",
            report.adapter_name, report.old_version, report.new_version, report.level
        ),
    )?;
    for change in report.escalations() {
        write_line(out, &format!("  - [ESCALATION] {}", change.summary))?;
    }
    for change in report.expansions() {
        write_line(out, &format!("  - [EXPANSION] {}", change.summary))?;
    }
    for item in &report.reductions {
        write_line(out, &format!("  - [REDUCED] {item}"))?;
    }
    if report.changes.is_empty() && report.reductions.is_empty() {
        write_line(out, "  - No capability changes detected (safe patch).")?;
    }
    Ok(())
}

/// Plain-word verdict line naming both the human wording and the machine level.
fn verdict_line(level: CapabilityChangeLevel) -> &'static str {
    match level {
        CapabilityChangeLevel::SafePatch => {
            "capability diff: SAFE PATCH (safe_patch) - auto-approvable, no human review needed"
        }
        CapabilityChangeLevel::MinorExpansion => {
            "capability diff: MINOR EXPANSION (minor_expansion) - additive, no security boundary widened"
        }
        CapabilityChangeLevel::EscalationRequired => {
            "capability diff: ESCALATION REQUIRED (escalation_required) - security boundary widened, explicit consent needed"
        }
    }
}
