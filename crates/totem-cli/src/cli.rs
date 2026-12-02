//! `clap` command-line interface definitions for `totem`.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use uuid::Uuid;

/// Command-line client for Totem over the public HTTP and SSE API.
#[derive(Debug, Parser)]
#[command(name = "totem", version, about = "Totem CLI client")]
pub struct Cli {
    /// Base URL of the Totem HTTP server.
    #[arg(
        long,
        env = "TOTEM_URL",
        default_value = "http://127.0.0.1:8080",
        global = true
    )]
    pub url: String,

    /// Capability token for authenticated requests (Bearer token).
    #[arg(long, env = "TOTEM_TOKEN", global = true)]
    pub token: Option<String>,

    /// Emit machine-readable JSON output for scripting.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check bus and server adapter health.
    Health,

    /// Print the live public OpenAPI 3.1 contract from the server.
    Openapi,

    /// List registered Thing paths visible to your active grants.
    Paths,

    /// List versioned schemas visible to your active grants.
    Schemas,

    /// Stream live events over Server-Sent Events (SSE).
    Watch(WatchArgs),

    /// Emit a Fact event onto the Totem event bus.
    Emit(EmitArgs),

    /// Submit a correlated Request event and await its Response or Rejection.
    Request(RequestArgs),

    /// List your principal's active grants and current grant epoch.
    Grants,

    /// Approve (or deny) a suspended Ask grant request.
    Approve(ApproveArgs),

    /// Author, verify, diff, search and sign adapters (fully offline; needs no running server).
    Adapter(AdapterArgs),
}

/// Arguments for `totem adapter`.
#[derive(Debug, Args)]
pub struct AdapterArgs {
    #[command(subcommand)]
    pub command: AdapterCommand,
}

/// `totem adapter` subcommands.
#[derive(Debug, Subcommand)]
pub enum AdapterCommand {
    /// Scaffold a ready-to-compile pure `A -> B` / `wasm32-wasip2` adapter project.
    New(AdapterNewArgs),

    /// Run every local trust gate over a package manifest and its compiled artifact.
    Verify(AdapterVerifyArgs),

    /// Print the capability diff between two manifest versions.
    Diff(AdapterDiffArgs),

    /// Search a signed registry index (fail-closed without `--trusted-keys`).
    Search(AdapterSearchArgs),

    /// Generate an Ed25519 signing keypair for local or CI signing.
    Keygen(AdapterKeygenArgs),

    /// Sign a package manifest, revocation list or registry index.
    Sign(AdapterSignArgs),
}

/// Shape of the adapter to scaffold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AdapterKind {
    /// Host pulls on a schedule: `clock.tick@1` in, HTTP request out.
    Poll,
    /// A peer pushes frames in: source event in, deltas out.
    Stream,
    /// Pure `A -> B` transform: input event in, output event out, zero I/O.
    Reducer,
}

impl AdapterKind {
    /// Canonical lowercase name used in generated file names and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Poll => "poll",
            Self::Stream => "stream",
            Self::Reducer => "reducer",
        }
    }
}

impl std::fmt::Display for AdapterKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Arguments for `totem adapter new`.
#[derive(Debug, Args)]
pub struct AdapterNewArgs {
    /// Adapter name: one lowercase path segment (`a-z`, `0-9`, `-`, `_`).
    pub name: String,

    /// Adapter shape to scaffold.
    #[arg(long, value_enum, default_value_t = AdapterKind::Reducer)]
    pub kind: AdapterKind,

    /// Parent directory the project directory is created in (defaults to the current directory).
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Path to the `totem-wasm-guest-sdk` crate used by the generated `Cargo.toml`.
    ///
    /// Defaults to the crate found by walking up from the output directory.
    #[arg(long)]
    pub sdk_path: Option<PathBuf>,

    /// Path to the `totem-adapter-sdk` crate used by the generated dev-dependencies.
    ///
    /// Defaults to the crate found by walking up from the output directory.
    #[arg(long)]
    pub adapter_sdk_path: Option<PathBuf>,

    /// Replace an existing project directory (never replaces anything by default).
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `totem adapter verify`.
#[derive(Debug, Args)]
pub struct AdapterVerifyArgs {
    /// Path to the `AdapterPackageManifest` JSON.
    pub manifest: PathBuf,

    /// Path to the compiled adapter artifact (`.wasm` component or sandboxed process bundle).
    pub wasm: PathBuf,

    /// Path to the `TrustedKeyRing` JSON (required unless `--allow-unsigned-local`).
    #[arg(long)]
    pub trusted_keys: Option<PathBuf>,

    /// Path to the signed `RevocationList` JSON (required unless `--allow-unsigned-local`).
    #[arg(long)]
    pub revocations: Option<PathBuf>,

    /// Minimum accepted revocation list version (monotone rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_list_version: u64,

    /// Run every gate that does not need a signature, and report exactly which gates were skipped.
    ///
    /// A preflight run is never publishable: it exists so an author can iterate locally.
    #[arg(long)]
    pub allow_unsigned_local: bool,
}

/// Arguments for `totem adapter diff`.
#[derive(Debug, Args)]
pub struct AdapterDiffArgs {
    /// Older `AdapterPackageManifest` or `totem-core` `AdapterManifest` JSON.
    pub old_manifest: PathBuf,

    /// Newer `AdapterPackageManifest` or `totem-core` `AdapterManifest` JSON.
    pub new_manifest: PathBuf,

    /// Optional JSON array of `totem_core::Schema` descriptors for safety-class lookup.
    #[arg(long)]
    pub schemas: Option<PathBuf>,

    /// Exit with code 2 when the diff is classified `escalation_required`.
    #[arg(long)]
    pub fail_on_escalation: bool,
}

/// Trust tier filter for `totem adapter search`, and the value of `totem adapter keygen
/// --trust-tier` (the tiers a generated key is allowed to sign).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTrustTier {
    /// First-party adapter maintained alongside Totem.
    Core,
    /// Vendor- or maintainer-verified adapter.
    Verified,
    /// Community adapter that passed the automated gates.
    SandboxedCommunity,
    /// Local developer build; never installable from a remote registry.
    LocalUnverified,
}

/// Runtime filter for `totem adapter search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRuntimeKind {
    /// WebAssembly component in a zero-ambient-authority sandbox.
    WasmComponent,
    /// Out-of-process OS-sandboxed executable.
    SandboxedProcess,
}

/// Arguments for `totem adapter search`.
#[derive(Debug, Args)]
pub struct AdapterSearchArgs {
    /// Free-text query matched against id, name, description and tags.
    pub query: String,

    /// Path to the signed `RegistryIndex` JSON.
    #[arg(long)]
    pub index: PathBuf,

    /// Path to the `TrustedKeyRing` JSON used to verify the index (fail-closed: required).
    #[arg(long)]
    pub trusted_keys: PathBuf,

    /// Minimum accepted registry index version (monotone rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_index_version: u64,

    /// Minimum accepted embedded revocation list version (monotone rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_list_version: u64,

    /// Filter by trust tier.
    #[arg(long, value_enum)]
    pub trust_tier: Option<CliTrustTier>,

    /// Filter by execution runtime.
    #[arg(long, value_enum)]
    pub runtime: Option<CliRuntimeKind>,

    /// Filter by exact tag.
    #[arg(long)]
    pub tag: Option<String>,

    /// Filter by emitted or accepted schema (name or family).
    #[arg(long)]
    pub schema: Option<String>,

    /// Include packages revoked by the index's embedded revocation list.
    #[arg(long)]
    pub include_revoked: bool,
}

/// Signing role granted to a generated key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliKeyRole {
    /// May sign adapter package manifests.
    Package,
    /// May sign revocation lists.
    Revocation,
    /// May sign registry indexes.
    Index,
}

/// Kind of object being signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignTargetKind {
    /// An `AdapterPackageManifest`.
    Package,
    /// A `RevocationList`.
    RevocationList,
    /// A `RegistryIndex`.
    Index,
}

impl SignTargetKind {
    /// Canonical lowercase name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::RevocationList => "revocation-list",
            Self::Index => "index",
        }
    }
}

impl std::fmt::Display for SignTargetKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Arguments for `totem adapter keygen`.
#[derive(Debug, Args)]
pub struct AdapterKeygenArgs {
    /// Key identifier (for example `registry-ci-2026`).
    #[arg(long)]
    pub key_id: String,

    /// Output path for the private keypair JSON (created `0600`, never overwritten).
    #[arg(long)]
    pub out_private: PathBuf,

    /// Output path for the public `TrustedKeyRing` JSON.
    #[arg(long)]
    pub out_public: PathBuf,

    /// Optional description attached to the public key entry.
    #[arg(long)]
    pub description: Option<String>,

    /// Explicit signing roles granted to this key (required; at least one role must be named).
    #[arg(long = "role", value_enum, required = true)]
    pub roles: Vec<CliKeyRole>,

    /// Trust tiers this key may sign (required whenever `--role package` is used).
    #[arg(long = "trust-tier", value_enum)]
    pub trust_tiers: Vec<CliTrustTier>,
}

/// Arguments for `totem adapter sign`.
#[derive(Debug, Args)]
pub struct AdapterSignArgs {
    /// Path to the private keypair JSON produced by `totem adapter keygen`.
    #[arg(long)]
    pub key: PathBuf,

    /// Path to the unsigned (or previously signed) JSON input.
    #[arg(long)]
    pub input: PathBuf,

    /// Optional output path (writes to stdout when omitted).
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Object type being signed.
    #[arg(long, value_enum, default_value_t = SignTargetKind::Package)]
    pub kind: SignTargetKind,

    /// Artifact path (for `--kind package`): computes SHA-256 and byte length before signing.
    #[arg(long)]
    pub artifact: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Path glob filter (defaults to `/**`).
    #[arg(long, default_value = "/**")]
    pub pattern: String,

    /// Schema pattern filter (`*`, `family`, or `family@major`; defaults to `*`).
    #[arg(long, default_value = "*")]
    pub schema: String,

    /// Delivery class (`latest` or `reliable`).
    #[arg(long)]
    pub delivery: Option<String>,

    /// Do not replay in-memory retained events on connect.
    #[arg(long)]
    pub no_retained: bool,

    /// Stop cleanly after receiving N event frames.
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Debug, Args)]
pub struct EmitArgs {
    /// Target absolute Thing path (e.g. `/zones/alpha/sensor-1`).
    #[arg(long)]
    pub path: String,

    /// Versioned schema name (e.g. `reading@1`).
    #[arg(long)]
    pub schema: String,

    /// Event payload as JSON (e.g. `'{"value":42}'`).
    #[arg(long)]
    pub payload: String,

    /// Optional causal parent EventId UUID.
    #[arg(long)]
    pub caused_by: Option<Uuid>,

    /// Optional idempotency key for reliable routes.
    #[arg(long)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Args)]
pub struct RequestArgs {
    /// Target absolute Thing path (e.g. `/zones/alpha/unit-1`).
    #[arg(long)]
    pub path: String,

    /// Versioned request schema name (e.g. `unit.cmd@1`).
    #[arg(long)]
    pub schema: String,

    /// Request payload as JSON (e.g. `'{"mode":"eco"}'`).
    #[arg(long)]
    pub payload: String,

    /// Request deadline in milliseconds (clamped to 1..=600000).
    #[arg(long, default_value_t = 5_000)]
    pub timeout_ms: u64,

    /// Optional causal parent EventId UUID.
    #[arg(long)]
    pub caused_by: Option<Uuid>,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Pending approval UUID from `grant.ask@1`.
    pub approval_id: Uuid,

    /// Correlation UUID matching the suspended request.
    #[arg(long)]
    pub correlation_id: Uuid,

    /// Canonical SHA-256 hex payload hash from `grant.ask@1`.
    #[arg(long)]
    pub payload_hash: String,

    /// Exact RFC 3339 expiry timestamp from `grant.ask@1` (bound to the pending Ask).
    #[arg(long)]
    pub expires_at: DateTime<Utc>,

    /// Deny the suspended request instead of approving it.
    #[arg(long)]
    pub deny: bool,

    /// Optional human-readable approval or denial reason.
    #[arg(long)]
    pub reason: Option<String>,

    /// Skip the interactive confirmation prompt (for non-interactive automation).
    #[arg(long, short = 'y')]
    pub yes: bool,
}
