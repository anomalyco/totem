//! A change a routine or a scene makes to a protected device (a lock, garage door, cover,
//! valve or the alarm) that waits for a person.
//!
//! The core holds such a request until a person allows or denies it (decision 0005). Here the
//! routines engine makes that wait one a person can meet: it waits [`APPROVAL_WAIT_MS`], it
//! says which routine or scene asks ([`announce`]), and it never asks for a change that would
//! change nothing ([`already_done`]), judged only on the device's own word.

use serde_json::{json, Value};
use totem_adapter_sdk::totem_core::{
    AdapterContext, CorrelationId, DeliveryClass, Event, EventKind, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, RouteFilter, Schema, SchemaName, SchemaPattern,
};

/// How long a routine's or scene's change to a protected device waits for a person to allow
/// it: the longest the hub lets any request wait (`docs/security.md` says so).
pub const APPROVAL_WAIT_MS: u64 = totem_adapter_sdk::totem_core::kernel::MAX_REQUEST_DEADLINE_MS;

/// Schema of the fact that says which routine or scene a held change is for.
pub const ROUTINE_ASKS_SCHEMA: &str = "routine.asks@1";

/// The `routine.asks@1` schema name.
pub fn routine_asks_schema_name() -> SchemaName {
    SchemaName::parse(ROUTINE_ASKS_SCHEMA).expect("static schema valid")
}

/// The `routine.asks@1` schema descriptor: sent just before a routine or scene sends a change
/// that waits for a person, so the approval can say why it was asked.
pub fn routine_asks_schema() -> Schema {
    Schema::new(
        routine_asks_schema_name(),
        json!({
            "type": "object",
            "required": ["correlation_id"],
            "properties": {
                "correlation_id": { "type": "string" },
                "routine_name": { "type": "string" },
                "scene_name": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_description("Which routine or scene a change waiting for approval belongs to")
}

/// What asks for a change, for the approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskedBy {
    /// A routine, by its name.
    Routine(String),
    /// A scene, by its name.
    Scene(String),
}

/// Whether `request`, sent as `requester`, waits for a person: it changes a protected kind,
/// `requester` must ask first (the routines engine itself, or a family member it acts for),
/// and it does not follow from an assistant (that is refused, never asked).
pub fn would_ask(ctx: &AdapterContext, request: &Event, requester: &PrincipalId) -> bool {
    ctx.is_protected_schema(&request.schema)
        && ctx.asks_first(requester)
        && !request.provenance.llm_derived
}

/// Lets `request` wait [`APPROVAL_WAIT_MS`] for a person.
pub fn wait_for_a_person(request: &mut Event) {
    if let EventKind::Request { deadline_ms, .. } = &mut request.kind {
        *deadline_ms = (*deadline_ms).max(APPROVAL_WAIT_MS);
    }
}

/// Says which routine or scene the change `correlation_id` is for, before it is sent.
pub fn announce(ctx: &AdapterContext, correlation_id: CorrelationId, asked_by: &AskedBy) {
    let own = ctx.manifest().owned_prefix.clone();
    let Some(thing) = ctx
        .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
        .ok()
        .and_then(|token| ctx.open_session(&token).ok())
        .and_then(|session| session.resolve_path(&own))
    else {
        return;
    };
    let mut payload = json!({ "correlation_id": correlation_id });
    match asked_by {
        AskedBy::Routine(name) => payload["routine_name"] = Value::from(name.clone()),
        AskedBy::Scene(name) => payload["scene_name"] = Value::from(name.clone()),
    }
    let fact = Event::fact(
        thing,
        own,
        routine_asks_schema_name(),
        payload,
        ctx.principal().clone(),
        Origin::Adapter,
    );
    if let Err(err) = ctx.emit(fact) {
        tracing::debug!(error = %err, "which routine asked for a change could not be told");
    }
}

/// The state the device at `path` last reported, one payload per state it reports.
pub fn device_states(ctx: &AdapterContext, path: &Path) -> Vec<Value> {
    let watch = ctx.subscribe_observer(
        RouteFilter::new(GrantTarget::ExactPath(path.clone()), SchemaPattern::Any).with_retained(true),
        DeliveryClass::Latest { capacity: 32 },
    );
    let mut states = Vec::new();
    while let Some(delivery) = watch.try_recv() {
        if matches!(delivery.event.kind, EventKind::Fact) {
            states.push(delivery.event.payload.clone());
        }
    }
    states
}

/// Whether the change `request` asks for may be skipped without asking anyone: the device's
/// own report shows it already, and no change to the device is on its way or unconfirmed
/// (decision 0013). While an earlier change is still on its way the state the hub holds is
/// stale, so the change is asked for and the device has the last word.
pub fn already_done(ctx: &AdapterContext, request: &Event) -> bool {
    ctx.change_settled(&request.path) && already_holds(&request.payload, &device_states(ctx, &request.path))
}

/// Whether the change `payload` asks for already holds: one state the device reports has
/// every field `payload` sets, with the same value (`{"locked": true}` for a locked door).
/// An empty change, or one the device's reports do not cover, never holds.
pub fn already_holds(payload: &Value, states: &[Value]) -> bool {
    states.iter().any(|state| totem_adapter_sdk::totem_core::settled::holds(payload, state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_locked_door_already_holds_lock_and_not_unlock() {
        let states = vec![json!({ "locked": true, "state": 1 })];
        assert!(already_holds(&json!({ "locked": true }), &states));
        assert!(!already_holds(&json!({ "locked": false }), &states));
    }

    #[test]
    fn numbers_compare_by_value_and_unknown_fields_never_hold() {
        let states = vec![json!({ "position": 0, "state": "closed" })];
        assert!(already_holds(&json!({ "position": 0.0 }), &states));
        assert!(!already_holds(&json!({ "action": "close" }), &states));
        assert!(!already_holds(&json!({}), &states));
        assert!(!already_holds(&json!({ "locked": true }), &[]));
    }
}
