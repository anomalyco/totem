//! `wrath-core`: Clean-room event-driven core primitives for Wrath.
//!
//! Six primitives, zero disk storage, zero adapter crate dependencies:
//! - [`Event`] (with [`Causality`] and monotonic [`Provenance`])
//! - [`Path`] & [`PathTree`] (immutable [`ThingId`] + mutable mounts/aliases)
//! - [`Schema`] & [`SchemaRegistry`] (`name@major`, `retained`, `ephemeral`, [`SafetyClass`])
//! - [`Adapter`], [`AdapterManifest`], [`AdapterContext`], [`Supervisor`], & [`Flow`]
//! - [`Route`] & [`EventBus`] (`Latest` drop-oldest vs `Reliable` at-least-once)
//! - [`Grant`] & [`GrantTable`] (fail-closed, monotone `Deny`-wins, Exfiltration Triangle,
//!   monotonic child delegation, epochs & [`StreamCapabilityToken`], `Ask` bound to
//!   `correlation_id` + SHA-256 `payload_hash`).

pub mod adapter;
pub mod answer;
pub mod bus;
pub mod device_profile;
pub mod error;
pub mod event;
pub mod grant;
pub mod household;
pub mod kernel;
pub mod path;
pub mod route;
pub mod safety;
pub mod schema;
pub mod settled;

pub use adapter::{
    Adapter, AdapterContext, AdapterHandle, AdapterHealth, AdapterManifest, AdapterStatus, Flow,
    MountHook, PrincipalSession, Supervisor, ADAPTER_PANIC_REASON,
};
pub use bus::{
    EventBus, Subscription, MAX_PENDING_ASKS_PER_PRINCIPAL, MAX_PENDING_REQUESTS_PER_PRINCIPAL,
    MAX_REQUEST_DEADLINE_MS,
};
pub use device_profile::{
    suggest_trait, trait_spec, DeviceProfile, ProfileTrait, StandardTrait, MAX_PROFILE_TRAITS,
    MAX_TRAIT_NAME_LEN, RUNTIME_TRAITS,
};
pub use error::{CoreError, ManifestError, RejectionReason};
pub use event::{
    compute_request_payload_hash, BusId, Causality, CorrelationId, Event, EventId, EventKind,
    GrantApprovalPayload, GrantAskPayload, Origin, Provenance, DEFAULT_HOP_COUNT,
};
pub use grant::{
    intersect_sandbox_capabilities, ipv4_in_cidrs, is_private_ipv4_cidr, is_strictly_local_cidr,
    parse_ipv4_cidr, validate_sandbox_capabilities, AskReason, BusAction, CriticalRule, DenyReason,
    EffectiveChildGrants, EgressRule, Grant, GrantCheck, GrantConstraints, GrantDecision,
    GrantEffect, GrantEpoch, GrantTable, GrantTarget, PrincipalId, PrincipalKind, RateLimit,
    SandboxCapability, SecretMode, StreamCapabilityToken, MAX_KV_BYTES, MAX_UDP_LAN_ENTRIES,
    MIN_TIMER_INTERVAL_MS, MIN_UDP_LAN_PORT,
};
pub use kernel::{
    critical_protects, fit_first_hand_hop_budget, step, ApprovalBindingError, ApprovalInputs, CausalityInputs, CausalityOutcome, CausalityRecord, DeliveryDecision, WithheldHops,
    EmitDecision, EmitInputs, FanoutInputs, GrantEvaluator, IdGen, KernelCausalityRing,
    KernelCorrelationRing, KernelEffect, KernelGrantState, KernelInput, KernelPathState,
    KernelRateLimiter, KernelSchemaState, KernelState, MonotonicClock, MountInputs, PathLookup,
    PendingAsk, PendingRequest, PendingRequestBinding, RegisterSchemaInputs, RetainedMap,
    RetainedReplayInputs, RetainedReplayPlan, RetainedUpdate, RouteView, SchemaLookup,
};
pub use path::{
    monotonic_utc_now, IdentityJournal, KnownThing, MountJournal, Path, PathGlob, PathTree, ReplacementResult,
    ThingId, ThingRecord,
};
pub use route::{
    AckHandle, Delivery, DeliveryClass, Route, RouteFilter, RouteId, RouteRole, MAX_DELIVERED_IDS,
};
pub use schema::{SafetyClass, Schema, SchemaName, SchemaPattern, SchemaRegistry, SubscriberClass};
