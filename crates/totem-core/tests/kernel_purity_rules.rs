//! Mechanical purity gate for the pure functional core.
//!
//! Two independent guarantees are enforced here:
//!
//! 1. **Purity:** `crates/totem-core/src/kernel.rs` contains no wall clock, no OS entropy, no
//!    I/O, no async runtime and no synchronization primitive — so it is a total function of its
//!    arguments and can be simulated and model-checked directly.
//! 2. **No parallel model:** the imperative shell (`bus.rs`, `path.rs`, `schema.rs`,
//!    `grant.rs`) must route its decisions through the pure core and must NOT carry its own
//!    copy of the decision data structures. If someone reimplements a decision in the shell,
//!    these tests fail.

use std::path::PathBuf;

fn read_src(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Tokens that make a function impure or non-deterministic. Each entry is
/// `(label, forbidden substring)`.
const FORBIDDEN_IN_KERNEL: &[(&str, &str)] = &[
    // ambient time
    ("Utc::now", "Utc::now"),
    ("Local::now", "Local::now"),
    ("SystemTime", "SystemTime"),
    ("Instant", "Instant"),
    ("monotonic_utc_now", "monotonic_utc_now"),
    ("sleep", "sleep"),
    // ambient entropy
    ("Uuid::now_v7", "now_v7"),
    ("Uuid::new_v4", "new_v4"),
    ("getrandom", "getrandom"),
    ("rand::", "rand::"),
    ("thread_rng", "thread_rng"),
    ("random", "random"),
    // I/O
    ("std::fs", "std::fs"),
    ("tokio::fs", "tokio::fs"),
    ("std::net", "std::net"),
    ("std::io", "std::io"),
    ("std::process", "std::process"),
    ("std::env", "std::env"),
    ("File::open", "File::open"),
    ("println!", "println!"),
    ("eprintln!", "eprintln!"),
    ("dbg!", "dbg!"),
    // async runtime
    ("tokio", "tokio"),
    ("async fn", "async fn"),
    ("async move", "async move"),
    (".await", ".await"),
    // synchronization / interior mutability / threads
    ("parking_lot", "parking_lot"),
    ("RwLock", "RwLock"),
    ("Mutex", "Mutex"),
    ("Condvar", "Condvar"),
    ("Semaphore", "Semaphore"),
    ("RefCell", "RefCell"),
    ("Cell<", "Cell<"),
    ("std::sync::atomic", "std::sync::atomic"),
    ("AtomicU64", "AtomicU64"),
    ("AtomicBool", "AtomicBool"),
    ("std::thread", "std::thread"),
    ("thread_local", "thread_local"),
    ("once_cell", "once_cell"),
    ("lazy_static", "lazy_static"),
];

#[test]
fn kernel_source_is_free_of_clocks_entropy_io_async_and_synchronization() {
    let source = read_src("kernel.rs");
    assert!(
        source.lines().count() > 1000,
        "kernel.rs looks truncated; the purity gate would be vacuous"
    );

    let mut violations = Vec::new();
    for (line_idx, line) in source.lines().enumerate() {
        for (label, needle) in FORBIDDEN_IN_KERNEL {
            if line.contains(needle) {
                violations.push(format!(
                    "kernel.rs:{}: forbidden `{label}` in `{}`",
                    line_idx + 1,
                    line.trim()
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "purity violation — the pure core must take time, identity and effects as arguments:\n{}",
        violations.join("\n")
    );
}

#[test]
fn kernel_declares_no_ambient_state_and_takes_time_and_identity_explicitly() {
    let source = read_src("kernel.rs");
    // The public entry point must take the virtual clock explicitly.
    assert!(
        source.contains("pub fn step(\n    state: &mut KernelState,\n    input: KernelInput,\n    now: DateTime<Utc>,\n)"),
        "step() must take (state, input, now) explicitly"
    );
    // Identity must come from the explicit generator, never from the OS.
    assert!(
        source.contains("pub struct IdGen"),
        "the core must own an explicit identity generator"
    );
    assert!(
        source.contains("pub struct MonotonicClock"),
        "the core must own an explicit monotonic clock"
    );
}

#[test]
fn shell_modules_route_their_decisions_through_the_pure_core() {
    let bus = read_src("bus.rs");
    for required in [
        "kernel::decide_emit",
        "kernel::decide_retained_replay",
        "kernel::authorize_approval",
        "kernel::verify_approval_binding",
        "kernel::for_each_delivery",
        "kernel::for_each_request_delivery",
        "kernel::enforce_causality_and_provenance",
        "kernel::taints_session",
        "kernel::prepare_dispatched_copy",
        "kernel::decide_response_delivery",
        "kernel::decide_retained_update",
        "kernel::apply_retained_update",
        "kernel::retained_get",
        "kernel::retained_remove_thing",
        "kernel::evict_stale_retained",
        "kernel::validate_request_shape",
        "kernel::decide_request_grant",
        "kernel::build_ask_payload",
        "kernel::check_pending_ask_cap",
        "kernel::check_pending_request_cap",
        "kernel::authorize_mount",
        "kernel::authorize_register_schema",
        "kernel::authorize_clear_taint",
        "kernel::build_synthetic_rejection",
        "kernel::build_system_event",
        // orchestration decisions that used to live inline in the shell
        "kernel::normalize_route",
        "kernel::is_retained_schema",
        "kernel::is_authorized_response",
        "kernel::recheck_ask",
        "kernel::collect_handler_responders",
        "kernel::duplicate_correlation_error",
        "kernel::rate_limited_error",
        "kernel::rate_limited_rejection",
        "kernel::approval_audit_schema",
        "kernel::approval_denial_detail",
    ] {
        assert!(
            bus.contains(required),
            "bus.rs must delegate `{required}` to the pure core (no parallel model)"
        );
    }

    let path = read_src("path.rs");
    assert!(
        path.contains("KernelPathState"),
        "path.rs must wrap the pure path state"
    );
    let schema = read_src("schema.rs");
    assert!(
        schema.contains("KernelSchemaState"),
        "schema.rs must wrap the pure schema state"
    );
    let grant = read_src("grant.rs");
    assert!(
        grant.contains("KernelGrantState"),
        "grant.rs must wrap the pure grant state"
    );
    let route = read_src("route.rs");
    assert!(
        route.contains("kernel::route_is_request_handler"),
        "route.rs must delegate the M4 handler predicate to the pure core"
    );
    // The fan-out decision resolves the effective subscriber class itself, after the route
    // filter matched, so no shell module may recompute it.
    for (name, source) in [("bus.rs", &bus), ("route.rs", &route)] {
        assert!(
            !source.contains("fn effective_subscriber_class"),
            "{name} must not recompute the effective subscriber class"
        );
    }
}

#[test]
fn shell_modules_do_not_reimplement_core_decision_structures() {
    // A second copy of any of these in the shell is exactly the "parallel model" the founder
    // asked us not to build.
    let bus = read_src("bus.rs");
    for forbidden in [
        "GrantCheck {",
        "struct CausalityRecord",
        "struct RateLimiter",
        "struct CausalityRing",
        "struct CorrelationRing",
        "fn can_deliver",
        "fn mark_session_tainted",
        "fn prepare_dispatched_copy",
        "fn enforce_causality_and_provenance",
        "fn principal_base_provenance",
        "fn build_synthetic_rejection",
        "fn build_system_event",
        "fn preferred_live_path",
        "fn taints_session",
        "fn normalize_route",
        "fn check_response_binding",
        "fn recheck_ask",
        "fn collect_handler_responders",
        "fn approval_audit_schema",
        "fn approval_denial_detail",
        "fn is_retained_schema",
        "fn duplicate_correlation_error",
        "fn rate_limited_error",
        "fn rate_limited_rejection",
        "fn route_is_request_handler",
        "fn route_handles_request",
        "fn effective_subscriber_class",
        "fn principal_subscriber_class",
        "fn count_pending_asks",
        "fn count_pending_requests",
        "fn mount_source_path",
        "fn precheck_emit",
        "fn apply_taint",
    ] {
        assert!(
            !bus.contains(forbidden),
            "bus.rs must not reimplement `{forbidden}` — it belongs to the pure core"
        );
    }

    let path = read_src("path.rs");
    for forbidden in ["struct PathTreeState", "path_to_id", "id_to_paths"] {
        assert!(
            !path.contains(forbidden),
            "path.rs must not reimplement `{forbidden}` — it belongs to the pure core"
        );
    }

    let schema = read_src("schema.rs");
    assert!(
        !schema.contains("BTreeMap<SchemaName, Arc<Schema>>"),
        "schema.rs must not hold its own registry map — it belongs to the pure core"
    );
    // The shell must not decide the H3 grant-creation ceiling itself.
    for (name, source) in [("bus.rs", &bus), ("grant.rs", &read_src("grant.rs"))] {
        assert!(
            !source.contains("created_at = grant.created_at.min"),
            "{name} must not clamp created_at itself — the pure core owns the H3 ceiling"
        );
    }

    let grant = read_src("grant.rs");
    for forbidden in [
        "fn evaluate_single",
        "by_principal",
        "struct IndexedGrant",
        "struct PrincipalMeta",
        "fn collect_cascade_grant_ids",
        "fn compare_grant_specificity",
        "fn check_grant_mutation_allowed",
        "derived_grants",
        "parent_of",
    ] {
        assert!(
            !grant.contains(forbidden),
            "grant.rs must not reimplement `{forbidden}` — it belongs to the pure core"
        );
    }
}

#[test]
fn impure_primitives_live_only_in_the_shell() {
    // The boundary is real, not vacuous: the shell does own the ambient world.
    let bus = read_src("bus.rs");
    for expected in ["Utc::now()", "tokio::sync::oneshot", "parking_lot::RwLock"] {
        assert!(
            bus.contains(expected),
            "expected the imperative shell to still own `{expected}`"
        );
    }
    let grant = read_src("grant.rs");
    assert!(
        grant.contains("getrandom::fill") && grant.contains("tokio::sync::watch"),
        "expected grant.rs to still own the CSPRNG key and the epoch broadcast channels"
    );
}
