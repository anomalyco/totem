//! `totem adapter search`: searches a signed registry index.
//!
//! This command is fail-closed by construction: `--trusted-keys` is required, and an index is
//! only ever read after [`RegistryIndex::verify`] accepts it. There is deliberately no unsigned
//! escape hatch here, because a search result is what an operator (or a script) acts on: an
//! index that cannot be verified must never be able to influence which adapter gets installed.
//!
//! Verification covers, in order: the monotone index rollback floor, the mandatory expiration
//! timestamp, the strict Ed25519 signature under an active key that holds the index-signing
//! role, and the authenticity plus rollback floor of any embedded revocation list. An index that
//! embeds no revocation list at all is refused after verification: without one the revocation
//! gate and `--min-list-version` would be silently skipped and no package could ever be known to
//! be revoked, so a searchable index must carry a signed list. Revoked packages stay hidden
//! unless the operator asks for them explicitly with `--include-revoked`.
//!
//! # What the index signature proves, and what it does not
//!
//! The index signature authenticates the *catalogue*: it proves that the index signer vouched
//! for this exact set of manifests. It does not prove each package's own signature, and an index
//! signer may assert any trust tier it likes. Every hit is therefore checked on its own with
//! [`AdapterPackageManifest::verify_signature`] against the same keyring, and a hit whose own
//! signature does not verify is marked rather than presented as trustworthy. The human header
//! repeats this distinction on every run.
//!
//! # Output shapes
//!
//! Human output is one header line followed by one row per hit:
//!
//! ```text
//! Verified registry index v1 (3 packages), embedded revocation list v1; the index signature authenticates the catalogue, not each package's own signature
//! community/alpha-feed@1.0.0 [sandboxed_community | wasm_component] - Alpha telemetry feed [REVOKED] [SIGNATURE UNVERIFIED]
//! ```
//!
//! A row gains ` [REVOKED]` when the index's embedded revocation list matches the package (only
//! reachable with `--include-revoked`, since revoked packages are otherwise hidden) and
//! ` [SIGNATURE UNVERIFIED]` when the package's own signature fails to verify.
//!
//! `--json` prints JSON and nothing else. Without `--include-revoked` it stays a bare array of
//! `AdapterPackageManifest` objects, exactly like `totem-registry search --json`, so existing
//! pipelines keep parsing it. That shape cannot express the `[SIGNATURE UNVERIFIED]` marking,
//! so this one path **diverges from human output on purpose**: a hit whose own signature fails
//! [`AdapterPackageManifest::verify_signature`] is dropped instead of being emitted as a bare
//! package object that would look identical to a verified one. Everything in the default
//! `--json` array therefore has a verified signature of its own. Human output keeps showing
//! every hit and marks the unverified ones; `--json --include-revoked` keeps the wrapped shape
//! that carries both markings next to the untouched package:
//!
//! ```json
//! [
//!   {
//!     "package": { "id": "community/alpha-feed", "version": "1.0.0" },
//!     "revoked": true,
//!     "signature_verified": false
//!   }
//! ]
//! ```

use std::io::Write;

use serde::Serialize;
use totem_registry::{
    AdapterPackageManifest, RegistryIndex, RuntimeKind, SearchQuery, TrustTier, TrustedKeyRing,
};

use crate::adapter::{read_json_file, write_json, write_line, AdapterError, AdapterOutcome};
use crate::cli::{AdapterSearchArgs, CliRuntimeKind, CliTrustTier};

/// Marker appended to a human row whose package the embedded revocation list matches.
const MARK_REVOKED: &str = " [REVOKED]";

/// Marker appended to a human row whose package signature does not verify.
const MARK_UNVERIFIED: &str = " [SIGNATURE UNVERIFIED]";

/// Maps the CLI trust-tier filter onto the registry trust tier.
fn map_trust_tier(tier: CliTrustTier) -> TrustTier {
    match tier {
        CliTrustTier::Core => TrustTier::Core,
        CliTrustTier::Verified => TrustTier::Verified,
        CliTrustTier::SandboxedCommunity => TrustTier::SandboxedCommunity,
        CliTrustTier::LocalUnverified => TrustTier::LocalUnverified,
    }
}

/// Maps the CLI runtime filter onto the registry runtime kind.
fn map_runtime(runtime: CliRuntimeKind) -> RuntimeKind {
    match runtime {
        CliRuntimeKind::WasmComponent => RuntimeKind::WasmComponent,
        CliRuntimeKind::SandboxedProcess => RuntimeKind::SandboxedProcess,
    }
}

/// One `--json` row used when `--include-revoked` is passed.
///
/// The package itself is emitted untouched under `package`; the two booleans carry the markings
/// that a bare package array cannot express.
#[derive(Serialize)]
struct MarkedPackage<'a> {
    package: &'a AdapterPackageManifest,
    revoked: bool,
    signature_verified: bool,
}

/// Searches a verified registry index.
pub fn run<W: Write>(
    args: &AdapterSearchArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let index: RegistryIndex = read_json_file(&args.index)?;
    let keyring: TrustedKeyRing = read_json_file(&args.trusted_keys)?;
    let now = chrono::Utc::now();

    // Fail closed: an unsigned, expired, rolled-back or wrongly-signed index is an error, never
    // a silent fallback to reading it unverified.
    index.verify(
        &keyring,
        args.min_index_version.max(1),
        args.min_list_version.max(1),
        now,
    )?;

    // Fail closed: `verify` only checks an embedded revocation list when there is one, so an
    // index without a list would silently skip the revocation gate, ignore `--min-list-version`
    // and report every package as not revoked. A searchable index must carry a signed list.
    let Some(revocations) = index.revocations.as_ref() else {
        return Err(AdapterError::Failed(format!(
            "registry index v{} embeds no revocation list: a searchable index must carry a signed revocation list, otherwise the revocation gate and --min-list-version are silently skipped",
            index.index_version
        )));
    };
    let list_version = revocations.list_version;

    let query = SearchQuery {
        text: Some(args.query.clone()),
        trust_tier: args.trust_tier.map(map_trust_tier),
        runtime: args.runtime.map(map_runtime),
        tag: args.tag.clone(),
        schema: args.schema.clone(),
        include_revoked: args.include_revoked,
    };
    let found = index.search(&query);

    if json {
        if args.include_revoked {
            let rows: Vec<MarkedPackage<'_>> = found
                .iter()
                .copied()
                .map(|pkg| MarkedPackage {
                    package: pkg,
                    revoked: index.is_revoked(pkg),
                    signature_verified: pkg.verify_signature(&keyring, now).is_ok(),
                })
                .collect();
            write_json(out, &rows)?;
        } else {
            // Parity with `totem-registry search --json`: a bare array of package manifests.
            // A bare package object cannot carry the `[SIGNATURE UNVERIFIED]` marking, so a hit
            // whose own signature does not verify is dropped here rather than emitted looking
            // exactly like a verified one. Every package in this array verified on its own.
            let verified: Vec<&AdapterPackageManifest> = found
                .into_iter()
                .filter(|pkg| pkg.verify_signature(&keyring, now).is_ok())
                .collect();
            write_json(out, &verified)?;
        }
        return Ok(AdapterOutcome::Success);
    }

    write_line(
        out,
        &format!(
            "Verified registry index v{} ({} packages), embedded revocation list v{}; the index signature authenticates the catalogue, not each package's own signature",
            index.index_version,
            index.packages.len(),
            list_version
        ),
    )?;

    if found.is_empty() {
        write_line(out, "No matching adapters found.")?;
        return Ok(AdapterOutcome::Success);
    }

    for pkg in found {
        let mut row = format!(
            "{}@{} [{} | {}] - {}",
            pkg.id, pkg.version, pkg.trust_tier, pkg.runtime, pkg.description
        );
        if index.is_revoked(pkg) {
            row.push_str(MARK_REVOKED);
        }
        // The catalogue signature says nothing about this package's own signature, and the tier
        // printed above is only what the index signer asserted.
        if pkg.verify_signature(&keyring, now).is_err() {
            row.push_str(MARK_UNVERIFIED);
        }
        write_line(out, &row)?;
    }

    Ok(AdapterOutcome::Success)
}
