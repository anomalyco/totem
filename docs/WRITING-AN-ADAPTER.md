# Writing an adapter

An adapter is a pure `A -> B` function, a thin `wasm32-wasip2` shell around it, a `manifest.json`
declaring schemas, bus grants and sandbox capabilities, and a `package.json` carrying the artifact
digest, runtime, trust tier, provenance and signature. Every `totem adapter` command is offline:
it reads files, runs the `totem-registry` gates and prints a report.

## 60-second quickstart

Run from the repository root. `rustup target add wasm32-wasip2` once. `tally` is the adapter name.

```bash
# 1. Scaffold: pure core, wasm shell, tests, manifest.json, package.json.
cargo run -q -p totem-cli -- adapter new tally --kind reducer --out examples
# 2. Test: the pure fold in milliseconds, then the real-bus test.
cargo test --manifest-path examples/tally/Cargo.toml
# 3. Build the wasm component for wasm32-wasip2.
cargo build --release --target wasm32-wasip2 --manifest-path examples/tally/Cargo.toml
# 4. Keygen: roles and tiers are explicit; the private key is written 0600 and never echoed.
cargo run -q -p totem-cli -- adapter keygen --key-id local-dev --role package \
  --trust-tier local-unverified --out-private examples/tally/keys/dev.key.json \
  --out-public examples/tally/keys/dev.pub.json
# 5. Sign: --artifact computes the real SHA-256 and byte length, then signs.
cargo run -q -p totem-cli -- adapter sign --kind package --key examples/tally/keys/dev.key.json \
  --input examples/tally/package.json \
  --artifact examples/tally/target/wasm32-wasip2/release/totem_adapter_tally.wasm \
  --output examples/tally/keys/package.signed.json
# 6. Verify locally: every gate that needs no signature, with the skipped gates named.
cargo run -q -p totem-cli -- adapter verify examples/tally/keys/package.signed.json \
  examples/tally/target/wasm32-wasip2/release/totem_adapter_tally.wasm --allow-unsigned-local
```

What the scaffold gives you:

- Name rules: a lowercase ASCII letter, then `a-z`, `0-9`, `-` or `_`, 1 to 64 characters; `src`,
  `tests` and `target` are refused, as are the Windows-reserved names `con`, `prn`, `aux`, `nul`,
  `com1` to `com9` and `lpt1` to `lpt9`. The package is `totem-adapter-<name>`; the artifact is
  `target/wasm32-wasip2/release/totem_adapter_<name>.wasm`, hyphens replaced by underscores.
- Files: `Cargo.toml`, `.gitignore` (`/target`, `/keys`), `README.md`, `manifest.json`,
  `package.json`, `src/lib.rs`, `src/guest.rs`, `tests/pure.rs`, plus `tests/bus.rs` for
  `--kind reducer`, plus a `.totem-adapter-scaffold` marker. `--kind poll` accepts `clock.tick@1`
  and performs one HTTP request; `--kind stream` accepts pushed frames; `--kind reducer` (the
  default) is a pure transform with an empty `sandbox`.
- Both SDK crates must resolve before anything is written, by walking up from the output directory
  or through `--sdk-path` and `--adapter-sdk-path`. `--force` replaces a directory only when it
  carries the marker file, holds no symlinks, has nothing at the top level but the entries this
  command generates (plus `target` and `Cargo.lock`; a `.git` entry is refused outright, because
  that is a real project with history), and holds nothing under `src/` or `tests/` but the files
  generated for the requested kind — an operator's own sources are never deleted unseen. Output is
  deterministic: grant ids derived from the adapter name, fixed timestamps, no random values.
- `[lib] crate-type = ["cdylib"]` is deliberate, and `cdylib` only: adding `rlib` makes the built
  wasm32-wasip2 component import `wasi:clocks/wall-clock`, an interface
  `crates/totem-wasm-host/src/runtime.rs` never links, so the component would fail closed at
  instantiation. The native tests under `tests/` therefore include the pure core by path
  (`#[path = "../src/lib.rs"] #[allow(dead_code)] mod adapter;`) instead of linking the crate.
  An empty `[workspace]` table keeps the project standalone. Never commit a key or a signed
  manifest; the scaffold's `.gitignore` excludes `/keys`.

### A signed verification

`--allow-unsigned-local` is a preflight, never a verdict: step 6 prints
`UNSIGNED LOCAL PREFLIGHT local/tally@0.1.0 (NOT publishable)` and names the gates it skipped. A
signed run needs both trust inputs: a keyring and a signed revocation list that has not expired, so
a second role-separated key (a package key may not sign a revocation list) and `jq`.

```bash
WASM=examples/tally/target/wasm32-wasip2/release/totem_adapter_tally.wasm
K=examples/tally/keys
cargo run -q -p totem-cli -- adapter keygen --key-id local-revocation --role revocation \
  --out-private $K/rev.key.json --out-public $K/rev.pub.json
jq -s '{keys: (map(.keys) | add)}' $K/dev.pub.json $K/rev.pub.json > $K/trusted-keys.json
jq -n --arg issued_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg expires_at "$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+7d +%Y-%m-%dT%H:%M:%SZ)" \
  '{list_version: 1, issued_at: $issued_at, expires_at: $expires_at, entries: []}' > $K/revocations.json
cargo run -q -p totem-cli -- adapter sign --kind revocation-list --key $K/rev.key.json \
  --input $K/revocations.json --output $K/revocations.signed.json
cargo run -q -p totem-cli -- adapter verify $K/package.signed.json $WASM \
  --trusted-keys $K/trusted-keys.json --revocations $K/revocations.signed.json
```

Passing exactly one of `--trusted-keys` and `--revocations` is always refused: a half-trusted run
would silently drop either the signature gate or the kill-switch.

The scaffold ships `trust_tier: local_unverified`, so this run prints
`VERIFIED local/tally@0.1.0 (signed; NOT publishable: local_unverified)`: every gate ran, including
the signature and the kill-switch, but that tier is by definition not installable from a remote
registry. `--json` says the same as `"publishable": false`. Only a signed package at a tier above
`local_unverified` prints `(signed; publishable)`, and a self-minted keyring proves nothing to
anyone else either: nobody downstream has your public key in their keyring.

## The shape of an adapter

`src/lib.rs` is the pure core: plain functions over plain values, no clock, no randomness, no I/O,
no host calls. `src/guest.rs` is the only module that talks to the host, and all it does is decode a
routed event, call the pure function and emit the result.

That split is what makes the rest possible. A pure core is a function call, so its tests run in
milliseconds and replay from a recording. A shell with no logic of its own can be replaced by the
host's interpreter, so the same fold runs on a real bus in a test and inside the sandbox in
production, and the sandbox has nothing to reason about but the declared capabilities.

The reference fold, quoted from `examples/wasm-adapter-template/src/lib.rs`:

```rust
/// Folds one input into the next state and the output that state implies.
///
/// Total by construction: arithmetic saturates instead of overflowing and there is no
/// failure path, so a caller never has to reason about a partial fold.
#[must_use]
pub fn step(state: &Tally, input: Input) -> (Tally, Output) {
    let next = Tally {
        total: state.total.saturating_add(input.amount),
        seen: state.seen.saturating_add(1),
    };
    (
        next,
        Output {
            total: next.total,
            seen: next.seen,
        },
    )
}
```

State plus input, next state plus output. The shell is compiled only for
`cfg(target_arch = "wasm32")`, so native builds and tests never link a host import. One detail
worth copying: the shell wraps `export_adapter!` in `mod exports { ... }` carrying
`#[allow(unsafe_code)]`, because `rustc` ignores an attribute on a macro invocation while the
generated Component Model export shims expand `unsafe`. The allow is scoped to that module; the
template's crate root denies `unsafe_code`.

## The manifest and the package

| File | What it declares |
| --- | --- |
| `manifest.json` | The `totem-core` adapter manifest: `name`, `version`, `principal`, `principal_kind`, `subscriber_class`, `owned_prefix`, `is_policy_adapter`, `schemas_emitted`, `schemas_accepted`, `bus_grants` (action, target path or glob, schema pattern, effect, constraints, issuer) and `sandbox` (egress rules, hardware handles, secret modes). |
| `package.json` | The `AdapterPackageManifest`: `id`, `version`, `artifact_sha256`, optional `artifact_size_bytes`, `runtime`, the manifest above, `schema_definitions` (with safety class and `ephemeral`/`retained` flags), `discovery_fingerprints`, `trust_tier`, `provenance`, `description`, `tags`, `license`, `signature`. |

`totem adapter verify` takes the package manifest, not `manifest.json`. The template's `sandbox` is
empty: no egress, no hardware, no secrets. Its single emit grant is the exact path
`/adapters/template/state`, the only path the shell emits on — not a glob over the owned prefix.
`package.json` ships with a 64-zero placeholder
`artifact_sha256` and no signature; `totem adapter sign --kind package --artifact <wasm>` overwrites
the digest and byte length with the real values and adds the Ed25519 signature
([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) over the canonical signing view.

## Test it in milliseconds

```bash
# The pure core: plain function calls, no bus, no host, no clock.
cargo test --manifest-path examples/wasm-adapter-template/Cargo.toml --test pure
# The same fold mounted on a real totem-core bus.
cargo test --manifest-path examples/wasm-adapter-template/Cargo.toml --test bus
# The shipped manifest.json and package.json, parsed as the types the gates use.
cargo test --manifest-path examples/wasm-adapter-template/Cargo.toml --test manifest
```

Because the library is a `cdylib` only, none of these test files links the crate. Each one
includes the pure core by path instead:

```rust
#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use adapter::{step, Input, Output, Tally, INPUT_SCHEMA, OUTPUT_SCHEMA};
```

`#[allow(dead_code)]` keeps the included module's unused public items from tripping
`-D warnings`. The included `src/lib.rs` is the same source the Wasm component is built from, so
the tests still exercise the shipped fold — they simply do not go through an `rlib`.

`tests/bus.rs` boots `totem_adapter_sdk::TestHarness`, mounts the core through
`ReducerInterpreter` and asserts that a Fact arrives on the bus, causally linked to the input event
and emitted by `/adapters/template`. The bus is real, not mocked; the grants are not the shipped
ones, because `ReducerBindings` synthesises them for the test. Two honest differences: the bus test
binds the owned prefix `/template` while the shipped manifest uses `/adapters/template`, because the
interpreter refuses to hand an adapter a subtree under the reserved `/adapters` root; and the
grants come from the test, not from `manifest.json`. `tests/manifest.rs` closes that second gap: it
deserialises both shipped JSON files as `totem_core::AdapterManifest` and
`totem_registry::AdapterPackageManifest`, asserts the package embeds the manifest verbatim, runs
`validate()` and `validate_metadata()`, and checks the schema constants and the emit path against
the declared grants.

## The trust gates

A signed verification runs these, in this order; the names are the ones the report prints.

| Gate | What it proves | Enforced by |
| --- | --- | --- |
| `metadata_and_provenance` | Package id shape, package version equal to manifest version, digest format, provenance (repository URL, commit SHA shape, builder OIDC issuer), discovery fingerprints. | `totem adapter verify` (both modes), `totem-registry verify` |
| `revocation_list_signature_and_floor` | The list is signed by an active key holding the revocation role, has not expired, and its `list_version` is at or above `--min-list-version`. | `totem adapter verify` (signed), `totem-registry verify` |
| `revocation_kill_switch` | No entry matches the package id and version, the declared digest, or the digest computed from the bytes on disk. | same; `totem adapter verify` exits 3 when it fires, `totem-registry verify` exits 1 (see the exit codes below) |
| `sha256_digest` | The SHA-256 of the bytes on disk equals `artifact_sha256` (constant-time compare) and a declared byte length matches. | both modes |
| `ed25519_signature` | A domain-separated Ed25519 signature over the canonical package view, by an active key holding the package role and allowed to sign this trust tier. | signed only |
| `core_manifest_and_exfiltration_triangle` | The core manifest validates; egress host patterns and local-only CIDRs are safe; the Exfiltration Triangle holds. | both modes |
| `wasm_magic_and_import_allowlist` | `\0asm` magic, parses as a core module or a component, and every import is allowlisted and backed by a declared capability. | both modes, `wasm_component` runtime |

An unsigned preflight also passes `artifact_non_empty` and `artifact_size`, and prints the two
revocation gates and `ed25519_signature` as `SKIP`. Exit codes: `0` success, `1` error, `2`
capability escalation, `3` a revoked package, `64` a usage error. Code `2` is produced only by
`totem adapter diff --fail-on-escalation` and `totem-registry diff --fail-on-escalation`, and code
`3` only by `totem adapter verify` and `totem-registry check-revocations`; `totem-registry verify`
reports a revoked package as an error and exits `1`. `totem` keeps `2` free for escalation by
exiting `64` on a malformed command line, while `--help` and `--version` still exit `0`;
`totem-registry` still lets clap exit `2` on one.

**Exfiltration Triangle.** A secret declared `direct_local_only` can never coexist with an egress
rule that permits internet egress: not a `host_pattern`, and not a `local_only` rule holding a
non-private CIDR. Separately, every `local_only` CIDR must be strictly private, loopback, link-local
or ULA, or one of the four explicit discovery multicast endpoints the registry allows — mDNS
`224.0.0.251/32` and `ff02::fb/128`, SSDP `239.255.255.250/32` and `ff02::c/128`, each at its
exact host prefix — and must not cover the cloud metadata addresses `169.254.169.254` or
`fd00:ec2::254`; those addresses and the well-known metadata hostnames are refused in egress host
patterns too.

**WASM import allowlist.** Default deny. Always allowed: `totem:adapter/host`, `bus`, `events`,
`types`, `logging`, `clock`, and a fixed set of non-filesystem, non-socket WASI interfaces.
Capability-gated: egress interfaces need a declared egress rule, hardware interfaces a declared
hardware handle, direct-secret interfaces a `direct_local_only` secret, secret-handle interfaces a
declared secret. Anything else is a forbidden import; a gated import without its declaration is an
undeclared capability. At runtime the host linker binds only zero-ambient stubs (empty environment
and args, closed stdin, sink stdout and stderr, no filesystem preopens, no sockets) and never links
`wasi:filesystem/*`, `wasi:sockets/*`, `wasi:http/*`, `wasi:random/*` or `wasi:clocks/wall-clock`.

That gap is the invariant to remember: the host linker decides what exists, and its list is
shorter than the gate's. A component importing `wasi:clocks/wall-clock` or `wasi:random/*` passes
the registry allowlist — both are on the always-allowed list — and a component importing
`wasi:http/*` passes it whenever the manifest declares an egress rule, yet none of them can
instantiate in the host, because `crates/totem-wasm-host/src/runtime.rs` never links them.
`wasi:filesystem/*` and `wasi:sockets/*` are never linked either; they are also refused outright
by the gate (`ForbiddenWasmImport`), so they are caught earlier. In short: of the five interfaces
the host refuses to link, two — `wasi:clocks/wall-clock` and `wasi:random/*` — sail through the
allowlist, and a `wasi:http/*` import sails through with a declared egress rule. Passing the gate
is not the same as being runnable. The `verify-adapter` workflow closes that gap for the reference
adapter: it re-reads the verify report's own `wasm_imports` and fails unless every import module
starts with one of the prefixes the host links — `totem:adapter/host`, `totem:adapter/types`,
`wasi:cli/`, `wasi:io/`, `wasi:clocks/monotonic-clock` — on top of denying `wasi:filesystem`,
`wasi:sockets`, `wasi:http`, `wasi:random` and `wasi:clocks/wall-clock` outright.

This is why `[lib] crate-type` must be `["cdylib"]` alone: with `rlib` added, the Rust
`wasm32-wasip2` toolchain emits a `wasi:clocks/wall-clock` import, so the artifact passes every
gate and then fails closed at instantiation. Check it yourself with
`strings -n 6 <artifact>.wasm | grep -E "^(wasi|totem):"`. Background on components and their
imports: the WebAssembly Component Model documentation
(https://component-model.bytecodealliance.org/).

**Revocation kill-switch.** The list is signed, must carry a future expiry, and must sit at or
above the rollback floor; `--min-list-version` defaults to 1 and is clamped to at least 1, so a
rolled-back list is refused. Entries match by adapter id plus version requirement, or by artifact
digest, and a pre-release tag cannot slip past a range.

**Capability diff.** `totem adapter diff <old> <new> [--schemas <json>] [--fail-on-escalation]`
classifies a change as `safe_patch` (nothing widened, auto-approvable), `minor_expansion` (additive,
non-critical) or `escalation_required`. Both inputs must be the same kind: two package manifests or
two core manifests, never a mix.

## Shipping

`deploy/github/verify-adapter.yml` (copy into `.github/workflows/verify-adapter.yml` to enable on GitHub Actions) runs, in order: checkout with full history; stable toolchain
with the wasm32-wasip2 target; cargo source cache; build the adapter artifact; the adapter's native
tests; `totem-registry` tests; `totem-cli` tests; clippy with `-D warnings` on both trust crates;
build the `totem` and `totem-registry` binaries; generate ephemeral role-separated package and
revocation keys outside the checkout; assert no key material in the workspace; assert the commit SHA
shape; fill provenance from the CI context; build and sign a fresh revocation list; sign the package
with the artifact; the `totem-registry verify` gate; the `totem adapter verify` gate; an independent
`jq` re-assertion of the Exfiltration Triangle; an independent assertion over the verify report's
own import list — the report must list `wasm_magic_and_import_allowlist` in `checks_passed` and
carry a `wasm_format` and a `wasm_imports` array, no import may start with `wasi:filesystem`,
`wasi:sockets`, `wasi:http`, `wasi:random` or `wasi:clocks/wall-clock`, and every import module must
start with one the host links (`totem:adapter/host`, `totem:adapter/types`, `wasi:cli/`, `wasi:io/`
or `wasi:clocks/monotonic-clock`); resolve the previous released manifest from the base ref,
skipped with a notice when there is none; the capability-diff gate through both binaries; upload
the signed manifest, artifact and verify report;
then, in a second job, attest build provenance for the artifact and the signed manifest (GitHub's
artifact attestations:
https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds).
What a downstream consumer can conclude from such an attestation is a question about GitHub's
attestation model, not about this repository, and is not verified here.

The diff gate fails on `escalation_required` from either binary, and that is the line between the
two kinds of release. Zero human review: `safe_patch`, and `minor_expansion` passes the gate too.
Escalation: anything that widens the security boundary — a new egress host or local CIDR, a
new secret or an opaque handle escalated to direct, a new hardware handle, a removed or narrowed
Deny grant, a weakened guardrail (Ask to Allow, `follow_new` on, `deny_tainted_llm` off, a looser
rate limit, a larger `max_hops`, an extended expiry), a new Mount or Spawn grant, a wildcard schema
grant, a Request or Emit on a Critical schema, a Receive on an ephemeral schema, a changed principal
or owned prefix, policy adapter privilege, a subscriber class widened to Standard, a runtime change
from `wasm_component` to `sandboxed_process`, or a schema safety-class change or ephemeral
downgrade.

There is no consent mechanism: the workflow treats an escalation as a hard failure and offers no
override, no approval flag and no exception list. An `escalation_required` diff fails the gate and
the release does not happen; widening the security boundary is not something a maintainer can
approve inside the pipeline today.

## What gets an adapter rejected

- Widened egress or secrets, or any other escalation above: exit 2 from the capability-diff gate.
- A wasm import outside the allowlist (`ForbiddenWasmImport`).
- A capability-gated import with no matching declaration in `sandbox` (`UndeclaredWasmCapability`).
- A `direct_local_only` secret with internet-capable egress (`ExfiltrationTriangleViolation`), or an
  unsafe local-only CIDR (`UnsafeLocalEgressCidr`).
- A revocation list that has expired or sits below the floor (`RevocationListExpired`,
  `RevocationListRollback`).
- A digest or byte length that does not match the artifact (`DigestMismatch`, `ArtifactSizeMismatch`)
  — usually a stale signature or a rebuilt artifact.
- A signing key that is unknown, inactive, or not authorized for the role or the trust tier
  (`UntrustedKey`, `KeyInactive`, `KeyNotAuthorizedForRole`, `KeyNotAuthorizedForTier`).
- A package version that differs from the manifest version, a malformed package id, or invalid
  provenance (`VersionMismatch`, `InvalidPackageId`, `InvalidProvenance`).

## Where to look next

- `examples/wasm-adapter-template/` — the reference adapter (`src/lib.rs`, `src/guest.rs`,
  `tests/pure.rs`, `tests/bus.rs`, `manifest.json`, `package.json`, `Cargo.toml`, `README.md`).
- `crates/totem-cli/src/cli.rs`, `crates/totem-cli/src/adapter/` — the `totem adapter` surface.
- `crates/totem-registry/src/` — `verify.rs` (gate order), `wasm.rs` (import allowlist), `diff.rs`
  (capability levels), `manifest.rs` (package, revocation list, index), `crypto.rs` (digest,
  canonical JSON, keyring authorization).
- `crates/totem-core/src/grant.rs` — sandbox capabilities and the Exfiltration Triangle invariant.
- `crates/totem-wasm-host/src/runtime.rs` — what the host linker provides.
- `deploy/github/verify-adapter.yml`, `RULES.md`, `PRINCIPLES.md` — the gate order and why it
  exists.
