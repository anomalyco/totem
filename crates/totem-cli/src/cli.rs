//! `clap` command-line interface definitions for `totem`.

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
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
