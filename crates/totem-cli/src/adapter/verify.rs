//! `totem adapter verify`: runs every local trust gate over a package and its artifact.
//!
//! Every gate is local and deterministic: SHA-256 digest, Ed25519 signature, WASM import
//! allowlist, Exfiltration Triangle, and the signed revocation kill-switch. Nothing here opens a
//! socket or reads ambient authority.
//!
//! # Modes (selected fail-closed from the trust inputs)
//!
//! * **Signed** — `--trusted-keys` *and* `--revocations` are both supplied. Delegates to
//!   [`totem_registry::verify_package_with_floor`], which runs every gate, and reports
//!   `signed: true`. `--allow-unsigned-local` is irrelevant and is called out in the report.
//! * **Unsigned local preflight** — neither trust input is supplied and `--allow-unsigned-local`
//!   is passed. Runs every gate that needs no signature and names every gate it skipped. The
//!   result is never publishable.
//!
//! Supplying exactly one of `--trusted-keys` / `--revocations` is always an error: a half-trusted
//! run would silently drop either the signature gate or the kill-switch.
//!
//! # Gate line order
//!
//! Gate lines are emitted in the registry's canonical gate order (metadata, revocation list,
//! kill-switch, digest, signature, core manifest, runtime binary). A preflight report is not
//! identical to a signed one — it adds the `artifact_non_empty` and `artifact_size` gates and
//! records the signature and revocation gates as skipped — but every gate the two modes share
//! appears in the same relative order. The preflight still *executes* its checks in the
//! cheapest-first order (artifact presence, metadata, byte length, digest, manifest, binary)
//! so the first failure names the most fundamental problem.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::Serialize;
use totem_core::{EgressRule, SandboxCapability, SecretMode};
use totem_registry::{
    constant_time_eq, inspect_and_verify_wasm, sha256_hex, validate_host_pattern,
    validate_local_only_cidr, verify_package_with_floor, AdapterPackageManifest, RegistryError,
    RevocationList, RuntimeKind, TrustTier, TrustedKeyRing, WasmBinaryFormat, WasmImport,
};

use crate::adapter::{
    read_bytes, read_json_file, write_json, write_line, write_trusted_line, AdapterError,
    AdapterOutcome,
};
use crate::cli::AdapterVerifyArgs;

/// Gate: the artifact is present and non-empty.
const GATE_ARTIFACT_NON_EMPTY: &str = "artifact_non_empty";
/// Gate: registry package metadata, semver alignment, digest format, provenance, fingerprints.
const GATE_METADATA: &str = "metadata_and_provenance";
/// Gate: revocation list signature, mandatory expiration and rollback floor.
const GATE_REVOCATION_LIST: &str = "revocation_list_signature_and_floor";
/// Gate: instant kill-switch lookup against the signed revocation list.
const GATE_KILL_SWITCH: &str = "revocation_kill_switch";
/// Gate: declared artifact byte length agrees with the bytes on disk.
const GATE_ARTIFACT_SIZE: &str = "artifact_size";
/// Gate: SHA-256 digest of the bytes on disk equals the declared digest.
const GATE_DIGEST: &str = "sha256_digest";
/// Gate: Ed25519 signature over the canonical package view, plus key role/tier authorization.
const GATE_SIGNATURE: &str = "ed25519_signature";
/// Gate: core adapter manifest plus the Exfiltration Triangle and egress safety rules.
const GATE_CORE_MANIFEST: &str = "core_manifest_and_exfiltration_triangle";
/// Gate: WASM magic, format and strict import allowlist.
const GATE_WASM: &str = "wasm_magic_and_import_allowlist";
/// Gate: sandboxed-process artifact is present (host OS isolation is enforced at launch).
const GATE_SANDBOXED_PROCESS: &str = "sandboxed_process_artifact_present";

/// Reason attached to every gate an unsigned local preflight cannot run.
const SKIP_NOTE: &str = "unsigned local preflight";

/// Reason attached to the artifact-size gate when the manifest declares no byte length.
const SKIP_NO_DECLARED_ARTIFACT_SIZE: &str = "manifest declares no artifact_size_bytes";

/// The four explicitly allowlisted local discovery multicast endpoints.
///
/// These are the only multicast CIDRs an adapter may declare in a `LocalOnly` egress rule, and
/// only at their exact host prefix (`/32` for IPv4, `/128` for IPv6).
const DISCOVERY_MULTICAST_V4: [Ipv4Addr; 2] = [
    Ipv4Addr::new(224, 0, 0, 251),
    Ipv4Addr::new(239, 255, 255, 250),
];

/// The IPv6 counterparts of [`DISCOVERY_MULTICAST_V4`].
const DISCOVERY_MULTICAST_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb),
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x000c),
];

/// Verifies a package manifest and its artifact.
pub fn run<W: Write>(
    args: &AdapterVerifyArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    match (args.trusted_keys.as_deref(), args.revocations.as_deref()) {
        (Some(keys), Some(revocations)) => run_signed(args, keys, revocations, json, out),
        (None, None) => {
            if !args.allow_unsigned_local {
                return Err(AdapterError::InvalidArg(
                    "--trusted-keys and --revocations are required for a publishable \
                     verification; --allow-unsigned-local runs a local preflight that cannot be \
                     published"
                        .to_string(),
                ));
            }
            run_preflight(args, json, out)
        }
        _ => Err(AdapterError::InvalidArg(
            "a half-trusted run is never allowed: pass both --trusted-keys and --revocations for \
             a signed verification, or neither together with --allow-unsigned-local for a local \
             preflight"
                .to_string(),
        )),
    }
}

/// Full signed verification: every gate, including the Ed25519 signature and the signed
/// revocation kill-switch.
fn run_signed<W: Write>(
    args: &AdapterVerifyArgs,
    keys_path: &Path,
    revocations_path: &Path,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let pkg: AdapterPackageManifest = read_json_file(&args.manifest)?;
    let artifact = read_bytes(&args.wasm)?;
    let keyring: TrustedKeyRing = read_json_file(keys_path)?;
    let revocations: RevocationList = read_json_file(revocations_path)?;

    // A floor of 0 would accept any list version, including a rolled-back one: never allow it.
    let floor = args.min_list_version.max(1);

    let report = match verify_package_with_floor(&pkg, &artifact, &keyring, &revocations, floor) {
        Ok(report) => report,
        Err(RegistryError::Revoked {
            adapter_id,
            version,
            reason,
            advisory_id,
        }) => {
            emit_revoked(
                &adapter_id,
                &version,
                &reason,
                advisory_id.as_deref(),
                json,
                out,
            )?;
            return Ok(AdapterOutcome::Revoked);
        }
        Err(other) => return Err(AdapterError::Registry(other)),
    };

    let mut warnings = report.warnings.clone();
    if args.allow_unsigned_local {
        warnings.push(
            "--allow-unsigned-local is ignored when both --trusted-keys and --revocations are \
             supplied; this run is fully signed"
                .to_string(),
        );
    }

    let gates = report
        .checks_passed
        .iter()
        .map(|name| GateLine::pass(name))
        .collect();

    let view = ReportView {
        signed: true,
        adapter_id: report.adapter_id.clone(),
        version: report.version.to_string(),
        trust_tier: report.trust_tier,
        runtime: report.runtime,
        verified_sha256: report.verified_sha256.clone(),
        artifact_bytes: report.artifact_bytes,
        signer_key_id: Some(report.signer_key_id.clone()),
        revocation_list_version: Some(report.revocation_list_version),
        floor: Some(floor),
        wasm_format: report.wasm_format,
        wasm_imports: sorted_imports(&report.wasm_imports),
        gates,
        warnings,
    };

    emit_report(&view, json, out)?;
    Ok(AdapterOutcome::Success)
}

/// Unsigned local preflight: every gate that needs no signature, with the skipped gates named.
fn run_preflight<W: Write>(
    args: &AdapterVerifyArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let pkg: AdapterPackageManifest = read_json_file(&args.manifest)?;
    let artifact = read_bytes(&args.wasm)?;

    let mut gates: Vec<GateLine> = Vec::new();
    let mut warnings: Vec<String> = vec![
        "this unsigned local preflight is not publishable: no Ed25519 signature gate and no \
         revocation gate ran"
            .to_string(),
        "the revocation list rollback floor (--min-list-version) is not enforced in an unsigned \
         local preflight"
            .to_string(),
    ];

    // a. The artifact must be present and non-empty.
    if artifact.is_empty() {
        return Err(AdapterError::Registry(RegistryError::EmptyArtifact));
    }
    gates.push(GateLine::pass(GATE_ARTIFACT_NON_EMPTY));

    // b. Registry metadata: id, semver alignment, digest format, provenance, fingerprints.
    pkg.validate_metadata()?;
    gates.push(GateLine::pass(GATE_METADATA));

    // e. This mode never accepts --revocations, so both revocation gates are recorded as skipped
    //    here, in the canonical gate order, before any result that depends on them.
    gates.push(GateLine::skip(GATE_REVOCATION_LIST, SKIP_NOTE));
    gates.push(GateLine::skip(GATE_KILL_SWITCH, SKIP_NOTE));

    // c. Declared byte length, when the manifest declares one.
    let actual_len = artifact.len() as u64;
    match pkg.artifact_size_bytes {
        Some(expected_len) => {
            if expected_len != actual_len {
                return Err(AdapterError::Registry(
                    RegistryError::ArtifactSizeMismatch {
                        expected: expected_len,
                        actual: actual_len,
                    },
                ));
            }
            gates.push(GateLine::pass(GATE_ARTIFACT_SIZE));
        }
        // An undeclared size is not a pass: nothing was compared, so the gate is skipped and says
        // why, instead of reporting a check that never ran.
        None => gates.push(GateLine::skip(
            GATE_ARTIFACT_SIZE,
            SKIP_NO_DECLARED_ARTIFACT_SIZE,
        )),
    }

    // d. SHA-256 digest of the bytes on disk against the declared digest.
    let actual_sha256 = sha256_hex(&artifact);
    if !constant_time_eq(pkg.artifact_sha256.as_bytes(), actual_sha256.as_bytes()) {
        return Err(AdapterError::Registry(RegistryError::DigestMismatch {
            expected: pkg.artifact_sha256.clone(),
            actual: actual_sha256,
        }));
    }
    gates.push(GateLine::pass(GATE_DIGEST));

    // The signature gate cannot run without a trusted keyring.
    gates.push(GateLine::skip(GATE_SIGNATURE, SKIP_NOTE));

    // f. Core adapter manifest, Exfiltration Triangle, and egress safety rules.
    validate_core_manifest_and_sandbox(&pkg)?;
    gates.push(GateLine::pass(GATE_CORE_MANIFEST));

    // g. Runtime binary: WASM magic, format and import allowlist, or a sandboxed-process note.
    let (wasm_format, wasm_imports) = match pkg.runtime {
        RuntimeKind::WasmComponent => {
            let inspection = inspect_and_verify_wasm(&artifact, &pkg.manifest.sandbox)?;
            gates.push(GateLine::pass(GATE_WASM));
            (Some(inspection.format), sorted_imports(&inspection.imports))
        }
        RuntimeKind::SandboxedProcess => {
            warnings.push(
                "sandboxed_process runtime requires host OS sandbox isolation at launch"
                    .to_string(),
            );
            gates.push(GateLine::pass(GATE_SANDBOXED_PROCESS));
            (None, Vec::new())
        }
    };

    if pkg.trust_tier == TrustTier::LocalUnverified {
        warnings.push(
            "package is marked local_unverified; do not install from remote registries".to_string(),
        );
    }

    let view = ReportView {
        signed: false,
        adapter_id: pkg.id.clone(),
        version: pkg.version.to_string(),
        trust_tier: pkg.trust_tier,
        runtime: pkg.runtime,
        verified_sha256: actual_sha256,
        artifact_bytes: actual_len,
        signer_key_id: None,
        revocation_list_version: None,
        floor: None,
        wasm_format,
        wasm_imports,
        gates,
        warnings,
    };

    emit_report(&view, json, out)?;
    Ok(AdapterOutcome::Success)
}

/// Replicates the registry's core-manifest and Exfiltration Triangle gates using public API only.
///
/// The registry checks its strict CIDR and normalized host rules first (so an unsafe egress value
/// produces a precise error instead of a generic core rejection), then hands a clone of the core
/// manifest — with the four allowlisted discovery multicast CIDRs removed — to
/// [`totem_core::AdapterManifest::validate`].
fn validate_core_manifest_and_sandbox(pkg: &AdapterPackageManifest) -> Result<(), AdapterError> {
    let direct_secret = pkg.manifest.sandbox.iter().find_map(|cap| match cap {
        SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle }) => Some(handle.as_str()),
        _ => None,
    });

    for cap in &pkg.manifest.sandbox {
        match cap {
            SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) => {
                for cidr in cidrs {
                    if let Err(reason) = validate_local_only_cidr(cidr) {
                        return Err(AdapterError::Registry(match direct_secret {
                            Some(handle) => RegistryError::ExfiltrationTriangleViolation {
                                secret_handle: handle.to_string(),
                                egress: format!("unsafe local_only CIDR '{cidr}': {reason}"),
                            },
                            None => RegistryError::UnsafeLocalEgressCidr {
                                cidr: cidr.clone(),
                                reason,
                            },
                        }));
                    }
                }
            }
            SandboxCapability::Egress(EgressRule::HostPattern { hosts }) => {
                for host in hosts {
                    validate_host_pattern(host)?;
                }
            }
            _ => {}
        }
    }

    // Core rejects every multicast CIDR in a LocalOnly rule. The four explicitly allowlisted
    // discovery endpoints were already verified above, so drop them from the clone only; any
    // other multicast value stays and core rejects it.
    let mut core_manifest = pkg.manifest.clone();
    for cap in &mut core_manifest.sandbox {
        if let SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) = cap {
            cidrs.retain(|cidr| !is_allowlisted_discovery_multicast_cidr(cidr));
        }
    }

    core_manifest.validate()?;
    Ok(())
}

/// Returns `true` when `cidr` is one of the four allowlisted discovery multicast endpoints at its
/// exact host prefix.
///
/// Surrounding whitespace and optional `[` `]` around an IPv6 literal are tolerated, matching how
/// the registry normalizes a declared CIDR. A wider prefix (`224.0.0.0/4`) or any other address is
/// never allowlisted.
fn is_allowlisted_discovery_multicast_cidr(cidr: &str) -> bool {
    let Some((address_part, prefix_part)) = cidr.trim().split_once('/') else {
        return false;
    };
    let address_text = address_part.trim();
    let unbracketed = address_text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(address_text);
    let Ok(address) = unbracketed.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_part.trim().parse::<u8>() else {
        return false;
    };
    match address {
        IpAddr::V4(v4) => prefix == 32 && DISCOVERY_MULTICAST_V4.contains(&v4),
        IpAddr::V6(v6) => prefix == 128 && DISCOVERY_MULTICAST_V6.contains(&v6),
    }
}

/// Returns a copy of `imports` sorted by module then name, so reports are byte-stable.
fn sorted_imports(imports: &[WasmImport]) -> Vec<WasmImport> {
    let mut sorted = imports.to_vec();
    sorted.sort_by(|a, b| a.module.cmp(&b.module).then_with(|| a.name.cmp(&b.name)));
    sorted
}

/// Snake-case label for a WASM binary format, matching its JSON encoding.
fn wasm_format_label(format: WasmBinaryFormat) -> &'static str {
    match format {
        WasmBinaryFormat::CoreModule => "core_module",
        WasmBinaryFormat::Component => "component",
    }
}

/// One gate line in the report.
struct GateLine {
    passed: bool,
    name: String,
    note: Option<String>,
}

impl GateLine {
    fn pass(name: &str) -> Self {
        Self {
            passed: true,
            name: name.to_string(),
            note: None,
        }
    }

    fn skip(name: &str, note: &str) -> Self {
        Self {
            passed: false,
            name: name.to_string(),
            note: Some(note.to_string()),
        }
    }
}

/// Everything a report needs, independent of which mode produced it.
struct ReportView {
    signed: bool,
    adapter_id: String,
    version: String,
    trust_tier: TrustTier,
    runtime: RuntimeKind,
    verified_sha256: String,
    artifact_bytes: u64,
    signer_key_id: Option<String>,
    revocation_list_version: Option<u64>,
    floor: Option<u64>,
    wasm_format: Option<WasmBinaryFormat>,
    wasm_imports: Vec<WasmImport>,
    gates: Vec<GateLine>,
    warnings: Vec<String>,
}

/// Machine-readable report emitted for `--json`.
///
/// `signer_key_id` and `revocation_list_version` are present only for a signed run: an unsigned
/// local preflight verifies no signature and reads no revocation list, so emitting those keys
/// (even as `null`) would suggest a gate ran. They are therefore omitted entirely with
/// `skip_serializing_if`. Every other field is present in both modes.
///
/// `wasm_imports` is sorted by module then name for byte-stable output; the values are exactly
/// those `totem_registry` reported.
///
/// `publishable` is true only for a signed package whose trust tier is not `local_unverified`: a
/// signed local developer build is verified, but it must never be advertised as installable from
/// a remote registry.
#[derive(Debug, Serialize)]
struct JsonReport<'a> {
    signed: bool,
    publishable: bool,
    adapter_id: &'a str,
    version: &'a str,
    trust_tier: TrustTier,
    runtime: RuntimeKind,
    verified_sha256: &'a str,
    artifact_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_key_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_list_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wasm_format: Option<WasmBinaryFormat>,
    wasm_imports: &'a [WasmImport],
    checks_passed: &'a [String],
    warnings: &'a [String],
    skipped_gates: &'a [String],
}

/// Machine-readable report emitted for `--json` when the signed revocation list kills the package.
///
/// `advisory_id` is `null` when the revocation entry carries no advisory identifier.
#[derive(Debug, Serialize)]
struct JsonRevoked<'a> {
    revoked: bool,
    adapter_id: &'a str,
    version: &'a str,
    reason: &'a str,
    advisory_id: Option<&'a str>,
}

/// Writes the report in either `--json` or human form.
fn emit_report<W: Write>(view: &ReportView, json: bool, out: &mut W) -> Result<(), AdapterError> {
    // A signed package is publishable only when its trust tier is something a remote registry may
    // install: `local_unverified` is signed by a local developer key and must never be advertised
    // as publishable, exactly as the warning for that tier says.
    let publishable = view.signed && view.trust_tier != TrustTier::LocalUnverified;

    let checks_passed: Vec<String> = view
        .gates
        .iter()
        .filter(|gate| gate.passed)
        .map(|gate| gate.name.clone())
        .collect();
    let skipped_gates: Vec<String> = view
        .gates
        .iter()
        .filter(|gate| !gate.passed)
        .map(|gate| gate.name.clone())
        .collect();

    if json {
        let report = JsonReport {
            signed: view.signed,
            publishable,
            adapter_id: &view.adapter_id,
            version: &view.version,
            trust_tier: view.trust_tier,
            runtime: view.runtime,
            verified_sha256: &view.verified_sha256,
            artifact_bytes: view.artifact_bytes,
            signer_key_id: view.signer_key_id.as_deref(),
            revocation_list_version: view.revocation_list_version,
            wasm_format: view.wasm_format,
            wasm_imports: &view.wasm_imports,
            checks_passed: &checks_passed,
            warnings: &view.warnings,
            skipped_gates: &skipped_gates,
        };
        return write_json(out, &report);
    }

    if view.signed {
        let heading = if publishable {
            format!(
                "VERIFIED {}@{} (signed; publishable)",
                view.adapter_id, view.version
            )
        } else {
            format!(
                "VERIFIED {}@{} (signed; NOT publishable: local_unverified)",
                view.adapter_id, view.version
            )
        };
        write_line(out, &heading)?;
    } else {
        write_line(
            out,
            &format!(
                "UNSIGNED LOCAL PREFLIGHT {}@{} (NOT publishable)",
                view.adapter_id, view.version
            ),
        )?;
        write_trusted_line(
            out,
            "NOT PUBLISHABLE: no Ed25519 signature gate and no revocation gate ran in this mode.",
        )?;
    }

    write_line(out, &format!("adapter_id:      {}", view.adapter_id))?;
    write_line(out, &format!("version:         {}", view.version))?;
    write_line(out, &format!("trust_tier:      {}", view.trust_tier))?;
    write_line(out, &format!("runtime:         {}", view.runtime))?;
    write_line(out, &format!("verified_sha256: {}", view.verified_sha256))?;
    write_line(out, &format!("artifact_bytes:  {}", view.artifact_bytes))?;
    if let Some(ref key_id) = view.signer_key_id {
        write_line(out, &format!("signer_key_id:   {key_id}"))?;
    }
    if let Some(list_version) = view.revocation_list_version {
        let floor = view.floor.unwrap_or(1);
        write_line(
            out,
            &format!("revocation_list: v{list_version} (rollback floor {floor})"),
        )?;
    }
    if let Some(format) = view.wasm_format {
        write_line(
            out,
            &format!("wasm_format:     {}", wasm_format_label(format)),
        )?;
        let names: Vec<String> = view
            .wasm_imports
            .iter()
            .map(WasmImport::display_name)
            .collect();
        let rendered = if names.is_empty() {
            "(none)".to_string()
        } else {
            names.join(", ")
        };
        write_line(out, &format!("wasm_imports:    {rendered}"))?;
    }

    for gate in &view.gates {
        match (gate.passed, gate.note.as_deref()) {
            (true, _) => write_line(out, &format!("PASS  {}", gate.name))?,
            (false, Some(note)) => write_line(out, &format!("SKIP  {} ({note})", gate.name))?,
            (false, None) => write_line(out, &format!("SKIP  {}", gate.name))?,
        }
    }

    for warning in &view.warnings {
        write_line(out, &format!("WARN  {warning}"))?;
    }

    Ok(())
}

/// Writes the REVOKED report in either `--json` or human form.
fn emit_revoked<W: Write>(
    adapter_id: &str,
    version: &str,
    reason: &str,
    advisory_id: Option<&str>,
    json: bool,
    out: &mut W,
) -> Result<(), AdapterError> {
    if json {
        let report = JsonRevoked {
            revoked: true,
            adapter_id,
            version,
            reason,
            advisory_id,
        };
        return write_json(out, &report);
    }

    write_line(out, &format!("REVOKED {adapter_id}@{version}"))?;
    write_line(
        out,
        "REVOKED: the signed revocation list kills this package; do not install or run it.",
    )?;
    write_line(out, &format!("reason:     {reason}"))?;
    match advisory_id {
        Some(advisory) => write_line(out, &format!("advisory_id: {advisory}"))?,
        None => write_trusted_line(out, "advisory_id: (none)")?,
    }
    Ok(())
}
