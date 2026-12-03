//! `totem-adapter-config`: removable, agent-writable modular configuration Adapter for Totem.
//!
//! Owns a git-friendly TOML configuration tree on disk and exposes it over versioned
//! Request schemas so humans, the CLI, MCP clients and AI agents all write configuration
//! the same way: through the bus, under `totem-core` Grants.
//!
//! Disk layout under the configured root:
//!
//! ```text
//! <root>/home.toml                 home name, time zone, temperature unit, multi-home metadata
//! <root>/rooms.toml                room definitions, Thing path -> room, friendly_name aliases
//! <root>/flows/<id>.toml           one clean TOML file per Flow
//! <root>/history/<revision>/...    versioned snapshots (home.toml, rooms.toml, flows/, meta.toml)
//! <root>/.lock                     exclusive advisory lock: one store or Adapter per root
//! ```
//!
//! Guarantees enforced by [`store::ConfigStore`]:
//!
//! - every write is atomic (write-to-temp in the same directory, `fsync`, `rename`, parent `fsync`)
//! - files are created `0640`, directories `0700` (Unix), independent of the umask
//! - `<id>` slugs are validated and path traversal / symlink escapes are rejected
//! - no file larger than 256 KiB is ever written, so a single mutation cannot make the tree
//!   unreadable
//! - every mutation is published as a numbered revision BEFORE the live tree is touched, and
//!   [`store::ConfigStore::rollback`] restores an earlier revision exactly; `open` rolls a
//!   half-applied tree forward to the published head
//! - one store per root: a second store or process on the same root fails fast on the lock
//!
//! The secret validator is a **paste guard**, not a proof. It rejects raw tokens (including
//! tokens hidden in prose, arrays, keys, URL query strings and reference names) unless the
//! value is a `${ENV_VAR}` or `secret://name` reference, and no rejected value is ever echoed
//! in an error, a Response, a revision or an event. A Request that carries a secret has
//! already been fanned out by the bus before the Adapter sees it, so callers must not put
//! secrets in payloads in the first place.
//!
//! Guarantees enforced by [`adapter::ConfigAdapter`]:
//!
//! - only the public `totem-core` Adapter API is used (no private hooks)
//! - configuration mutations are `SafetyClass::Critical` request schemas. On a fresh start the
//!   manifest's own mutation `Receive` grants predate the Thing's mount, so `totem-core`
//!   downgrades them and a mutation is undeliverable until an operator or policy adapter adds a
//!   `ThingId`-pinned `Receive` grant — pinning is a prerequisite, not hardening. The downgrade
//!   becomes `Deny(PolicyUnavailable)` when no policy adapter is active. Pins are per-process:
//!   `totem-core` has no persistence for them, so they must be re-issued on every start
//! - the manifest declares `deny_tainted_llm` on ALL nine of its `Receive` grants, so
//!   `totem-core` refuses a tainted LLM request (read or mutation) before delivery, and the
//!   Adapter itself refuses every externally tainted mutation (including non-LLM
//!   `ExternalUntrusted` principals)
//! - every mutation emits a causal `config.changed@1` Fact, so the Timeline shows which human
//!   or AI agent changed configuration and why. If that emit fails the Adapter retries once as a
//!   root Fact; if that fails too, the revision stays unannounced and the HEAD revision is
//!   re-announced at the next startup. A request with no causal hop budget left is never applied
//! - `dry_run: true` validates a change without touching disk and without emitting a change Fact
//!
//! Known limitations, stated plainly:
//!
//! - **Session taint.** `totem-core` marks a non-Human subscriber's session tainted when a
//!   tainted event is delivered to it, and that is sticky until a Human clears it. The
//!   `deny_tainted_llm` constraints above stop the tainted-LLM path; a non-LLM
//!   `ExternalUntrusted` caller, or a Request whose causal parent was evicted from the causality
//!   ring, still taints the Adapter's session and then locks every agent out of mutations. The
//!   fix belongs in `totem-core` (do not session-taint a request handler merely for being
//!   delivered a Request — taint already propagates causally through `caused_by`). The test
//!   `a_non_llm_tainted_delivery_still_taints_the_adapter_session` pins today's behaviour.
//! - the symlink/TOCTOU defence is path-based and does not close a race against a same-UID local
//!   process that can already write inside the `0700` tree
//! - `home.toml`, `rooms.toml` and `flows/*.toml` are machine-owned, so a rewrite drops
//!   hand-written comments and unknown keys are a validation error
//! - `totem-core`'s `SandboxCapability` has no filesystem variant, so the manifest cannot declare
//!   its configuration-root access as a sandbox capability
//! - history retention is count-based (`MAX_REVISIONS`), so enough authorised writes evict the
//!   earliest revisions, including the baseline

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod model;
pub mod schemas;
pub mod store;

pub use adapter::{ConfigAdapter, ConfigAdapterConfig, CONFIG_ADAPTER_PRINCIPAL};
pub use model::{
    ConfigError, FlowConfig, FlowEmit, FlowFilter, FlowTrigger, HomeConfig, HomeEntry, Room,
    RoomsConfig, TemperatureUnit, ZoneConfig, MAX_ROOMS_PER_ZONE, MAX_ZONES,
};
pub use schemas::{config_management_schemas, ConfigChanged};
pub use store::{Actor, AppliedChange, ConfigChange, ConfigSnapshot, ConfigStore, RevisionMeta};
