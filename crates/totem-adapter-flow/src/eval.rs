//! Pure functional evaluation core for declarative Flows:
//! predicate filtering, transforms (`template`, `map`, `coalesce`, `debounce`,
//! `pipeline`) with bounded LRU state and monotonic taint accumulation, and
//! causality-/provenance-preserving derived event construction.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use totem_core::{CorrelationId, Event, EventKind, Origin, Path, PrincipalId, Provenance, ThingId};

use crate::spec::{
    DebounceMode, EmitAction, EventKindMatch, FilterPredicate, FlowSpec, MapOp, TransformSpec,
};

/// Maximum number of distinct keys tracked per flow in coalesce or debounce state.
pub const MAX_STATE_KEYS: usize = 4_096;

/// Maximum number of fields stored inside a single coalesce bucket.
pub const MAX_COALESCE_FIELDS: usize = 128;

/// Maximum serialized JSON byte size permitted for a single coalesce bucket.
pub const MAX_COALESCE_ENTRY_BYTES: usize = 64 * 1024;

/// Bounded LRU cache evicting the least-recently-used key when `capacity` is reached.
#[derive(Debug, Clone)]
pub struct BoundedLru<K, V> {
    capacity: usize,
    tick: u64,
    entries: HashMap<K, (V, u64)>,
}

impl<K: Eq + Hash + Clone, V> BoundedLru<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn evict_lru_if_full(&mut self) {
        while self.entries.len() >= self.capacity {
            if let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            } else {
                break;
            }
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if self.entries.contains_key(key) {
            let t = self.next_tick();
            let entry = self.entries.get_mut(key).expect("checked above");
            entry.1 = t;
            Some(&mut entry.0)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        if !self.entries.contains_key(&key) {
            self.evict_lru_if_full();
        }
        let t = self.next_tick();
        self.entries.insert(key, (value, t));
    }

    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V {
        if !self.entries.contains_key(&key) {
            self.evict_lru_if_full();
            let t = self.next_tick();
            self.entries.insert(key.clone(), (make(), t));
        } else {
            let t = self.next_tick();
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.1 = t;
            }
        }
        &mut self.entries.get_mut(&key).expect("present after insert").0
    }
}

/// Resolves a field inside `value` using either RFC 6901 JSON Pointer (`/a/b/0`)
/// or dot-separated path (`a.b.0`).
pub fn resolve_field<'a>(value: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    if pointer.starts_with('/') {
        return value.pointer(pointer);
    }
    let mut current = value;
    for seg in pointer.split('.') {
        match current {
            Value::Object(map) => {
                current = map.get(seg)?;
            }
            Value::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

/// Evaluates all [`FilterPredicate`]s (logical AND) purely over `event`.
pub fn evaluate_predicates(predicates: &[FilterPredicate], event: &Event) -> bool {
    predicates.iter().all(|pred| evaluate_predicate(pred, event))
}

/// Evaluates a single [`FilterPredicate`] purely over `event`.
pub fn evaluate_predicate(pred: &FilterPredicate, event: &Event) -> bool {
    match pred {
        FilterPredicate::FieldEquals { pointer, value } => {
            resolve_field(&event.payload, pointer) == Some(value)
        }
        FilterPredicate::FieldNotEquals { pointer, value } => {
            resolve_field(&event.payload, pointer) != Some(value)
        }
        FilterPredicate::FieldExists { pointer } => {
            matches!(resolve_field(&event.payload, pointer), Some(v) if !v.is_null())
        }
        FilterPredicate::GreaterThan { pointer, threshold } => {
            resolve_field(&event.payload, pointer)
                .and_then(Value::as_f64)
                .is_some_and(|v| v > *threshold)
        }
        FilterPredicate::GreaterOrEqual { pointer, threshold } => {
            resolve_field(&event.payload, pointer)
                .and_then(Value::as_f64)
                .is_some_and(|v| v >= *threshold)
        }
        FilterPredicate::LessThan { pointer, threshold } => {
            resolve_field(&event.payload, pointer)
                .and_then(Value::as_f64)
                .is_some_and(|v| v < *threshold)
        }
        FilterPredicate::LessOrEqual { pointer, threshold } => {
            resolve_field(&event.payload, pointer)
                .and_then(Value::as_f64)
                .is_some_and(|v| v <= *threshold)
        }
        FilterPredicate::Contains { pointer, substring } => {
            resolve_field(&event.payload, pointer)
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(substring.as_str()))
        }
        FilterPredicate::OriginIs { origin } => event.provenance.origin == *origin,
        FilterPredicate::EventKindIs { kind } => matches!(
            (&event.kind, kind),
            (EventKind::Fact, EventKindMatch::Fact)
                | (EventKind::Request { .. }, EventKindMatch::Request)
                | (EventKind::Response { .. }, EventKindMatch::Response)
                | (EventKind::Rejection { .. }, EventKindMatch::Rejection)
        ),
        FilterPredicate::Not { predicate } => !evaluate_predicate(predicate, event),
        FilterPredicate::Any { predicates } => {
            predicates.iter().any(|p| evaluate_predicate(p, event))
        }
        FilterPredicate::All { predicates } => {
            predicates.iter().all(|p| evaluate_predicate(p, event))
        }
    }
}

/// Coalesce state bucket maintaining both merged fields and accumulated monotonic taint.
#[derive(Debug, Clone)]
struct CoalesceBucket {
    fields: Map<String, Value>,
    accumulated_provenance: Provenance,
}

impl CoalesceBucket {
    fn new(initial_provenance: Provenance) -> Self {
        Self {
            fields: Map::new(),
            accumulated_provenance: initial_provenance,
        }
    }

    fn insert_bounded(&mut self, key: String, val: Value) {
        if !self.fields.contains_key(&key) && self.fields.len() >= MAX_COALESCE_FIELDS {
            return;
        }
        let prev = self.fields.insert(key.clone(), val);
        let serialized_len = serde_json::to_vec(&self.fields).map(|b| b.len()).unwrap_or(usize::MAX);
        if serialized_len > MAX_COALESCE_ENTRY_BYTES {
            match prev {
                Some(old) => {
                    self.fields.insert(key, old);
                }
                None => {
                    self.fields.remove(&key);
                }
            }
        }
    }
}

/// Bounded runtime state maintained per active Flow for `Coalesce` and `Debounce` transforms.
#[derive(Debug, Clone)]
pub struct FlowRuntimeState {
    coalesced: BoundedLru<(usize, String), CoalesceBucket>,
    debounce_last_emitted: BoundedLru<(usize, String), Instant>,
}

impl Default for FlowRuntimeState {
    fn default() -> Self {
        Self::with_capacity(MAX_STATE_KEYS)
    }
}

impl FlowRuntimeState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a `FlowRuntimeState` with a custom LRU key cap (useful for unit tests).
    pub fn with_capacity(max_keys: usize) -> Self {
        Self {
            coalesced: BoundedLru::new(max_keys),
            debounce_last_emitted: BoundedLru::new(max_keys),
        }
    }

    /// Returns the number of active coalesce buckets tracked.
    pub fn coalesce_bucket_count(&self) -> usize {
        self.coalesced.len()
    }

    /// Returns the number of active debounce keys tracked.
    pub fn debounce_key_count(&self) -> usize {
        self.debounce_last_emitted.len()
    }
}

/// Result of applying a [`TransformSpec`] to an incoming event.
#[derive(Debug, Clone, PartialEq)]
pub enum TransformOutcome {
    /// Emit immediately with the transformed payload and monotonically accumulated provenance.
    Emit {
        payload: Value,
        provenance: Provenance,
    },
    /// Suppress emission (e.g. `coalesce` unchanged or `leading` debounce suppressed).
    Suppressed,
    /// Defer emission for `delay_ms` (used by `trailing` debounce); once the timer fires,
    /// apply any `remaining_steps` before emitting while preserving accumulated `provenance`.
    Deferred {
        key: String,
        delay_ms: u64,
        payload: Value,
        provenance: Provenance,
        remaining_steps: Vec<TransformSpec>,
    },
}

/// Pure transform step over `(state, event, payload)` using the current local monotonic `Instant`.
pub fn apply_transform(
    spec: &TransformSpec,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
) -> TransformOutcome {
    apply_transform_at_instant(
        spec,
        state,
        event,
        input_payload,
        event.provenance,
        Instant::now(),
    )
}

/// Deterministic transform step accepting explicit `base_provenance` and local monotonic `now`.
pub fn apply_transform_at_instant(
    spec: &TransformSpec,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    base_provenance: Provenance,
    now: Instant,
) -> TransformOutcome {
    apply_transform_inner(spec, 0, state, event, input_payload, base_provenance, now)
}

fn apply_transform_inner(
    spec: &TransformSpec,
    step_idx: usize,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    base_provenance: Provenance,
    now: Instant,
) -> TransformOutcome {
    match spec {
        TransformSpec::Identity => TransformOutcome::Emit {
            payload: input_payload,
            provenance: base_provenance,
        },
        TransformSpec::Template { template } => TransformOutcome::Emit {
            payload: render_template(template, event, &input_payload),
            provenance: base_provenance,
        },
        TransformSpec::Map {
            mappings,
            preserve_unmapped,
        } => {
            let mut out = if *preserve_unmapped {
                input_payload.as_object().cloned().unwrap_or_default()
            } else {
                Map::new()
            };
            for m in mappings {
                let value = match &m.op {
                    MapOp::Constant { value } => Some(value.clone()),
                    MapOp::Copy => m
                        .from
                        .as_deref()
                        .and_then(|ptr| resolve_field(&input_payload, ptr).cloned())
                        .or_else(|| m.default.clone()),
                    MapOp::Scale { factor, offset } => m
                        .from
                        .as_deref()
                        .and_then(|ptr| resolve_field(&input_payload, ptr))
                        .and_then(Value::as_f64)
                        .and_then(|v| serde_json::Number::from_f64(v * factor + offset))
                        .map(Value::Number)
                        .or_else(|| m.default.clone()),
                    MapOp::ToString => m
                        .from
                        .as_deref()
                        .and_then(|ptr| resolve_field(&input_payload, ptr))
                        .map(|v| Value::String(json_value_to_string(v)))
                        .or_else(|| m.default.clone()),
                };
                if let Some(v) = value {
                    out.insert(m.to.clone(), v);
                }
            }
            TransformOutcome::Emit {
                payload: Value::Object(out),
                provenance: base_provenance,
            }
        }
        TransformSpec::Coalesce {
            key_pointer,
            fields,
            emit_on_change_only,
        } => {
            let key = extract_group_key(key_pointer.as_deref(), event, &input_payload);
            let bucket = state
                .coalesced
                .get_or_insert_with((step_idx, key), || CoalesceBucket::new(base_provenance));

            // Monotonically accumulate provenance across all events contributing to this bucket
            // so tainted fields from earlier events NEVER emit as untainted!
            bucket.accumulated_provenance =
                bucket.accumulated_provenance.merge_parent(&base_provenance);
            let combined_provenance = base_provenance.merge_parent(&bucket.accumulated_provenance);

            let previous = if *emit_on_change_only {
                Some(bucket.fields.clone())
            } else {
                None
            };

            if let Value::Object(obj) = &input_payload {
                if fields.is_empty() {
                    for (k, v) in obj {
                        if !v.is_null() {
                            bucket.insert_bounded(k.clone(), v.clone());
                        }
                    }
                } else {
                    for field in fields {
                        if let Some(v) = obj.get(field) {
                            if !v.is_null() {
                                bucket.insert_bounded(field.clone(), v.clone());
                            }
                        }
                    }
                }
            }

            if let Some(prev) = previous {
                if prev == bucket.fields {
                    return TransformOutcome::Suppressed;
                }
            }

            TransformOutcome::Emit {
                payload: Value::Object(bucket.fields.clone()),
                provenance: combined_provenance,
            }
        }
        TransformSpec::Debounce {
            window_ms,
            key_pointer,
            mode,
        } => {
            let key = extract_group_key(key_pointer.as_deref(), event, &input_payload);
            match mode {
                DebounceMode::Leading => {
                    // Use local monotonic Instant (never emitter-supplied timestamps).
                    let window = Duration::from_millis(*window_ms);
                    let bucket_key = (step_idx, key);
                    if let Some(&mut last) = state.debounce_last_emitted.get_mut(&bucket_key) {
                        if now.saturating_duration_since(last) < window {
                            return TransformOutcome::Suppressed;
                        }
                    }
                    state.debounce_last_emitted.insert(bucket_key, now);
                    TransformOutcome::Emit {
                        payload: input_payload,
                        provenance: base_provenance,
                    }
                }
                DebounceMode::Trailing => TransformOutcome::Deferred {
                    key,
                    delay_ms: *window_ms,
                    payload: input_payload,
                    provenance: base_provenance,
                    remaining_steps: Vec::new(),
                },
            }
        }
        TransformSpec::Pipeline { steps } => {
            let mut current_payload = input_payload;
            let mut current_provenance = base_provenance;
            for (idx, step) in steps.iter().enumerate() {
                let nested_idx = step_idx.saturating_mul(31).saturating_add(idx + 1);
                match apply_transform_inner(
                    step,
                    nested_idx,
                    state,
                    event,
                    current_payload,
                    current_provenance,
                    now,
                ) {
                    TransformOutcome::Emit {
                        payload,
                        provenance,
                    } => {
                        current_payload = payload;
                        current_provenance = current_provenance.merge_parent(&provenance);
                    }
                    TransformOutcome::Suppressed => return TransformOutcome::Suppressed,
                    TransformOutcome::Deferred {
                        key,
                        delay_ms,
                        payload,
                        provenance,
                        mut remaining_steps,
                    } => {
                        remaining_steps.extend(steps[idx + 1..].iter().cloned());
                        return TransformOutcome::Deferred {
                            key,
                            delay_ms,
                            payload,
                            provenance: current_provenance.merge_parent(&provenance),
                            remaining_steps,
                        };
                    }
                }
            }
            TransformOutcome::Emit {
                payload: current_payload,
                provenance: current_provenance,
            }
        }
    }
}

fn extract_group_key(key_pointer: Option<&str>, event: &Event, payload: &Value) -> String {
    if let Some(ptr) = key_pointer {
        if let Some(v) = resolve_field(payload, ptr) {
            return json_value_to_string(v);
        }
    }
    event.thing_id.to_string()
}

fn resolve_placeholder(expr: &str, event: &Event, payload: &Value) -> Option<Value> {
    let key = expr.trim();
    if key == "payload" {
        return Some(payload.clone());
    }
    if let Some(rest) = key.strip_prefix("payload.") {
        return resolve_field(payload, rest).cloned();
    }
    if let Some(rest) = key.strip_prefix("payload/") {
        return resolve_field(payload, &format!("/{rest}")).cloned();
    }
    match key {
        "event.id" => Some(Value::String(event.id.to_string())),
        "event.thing_id" => Some(Value::String(event.thing_id.to_string())),
        "event.path" => Some(Value::String(event.path.as_str().to_string())),
        "event.schema" => Some(Value::String(event.schema.as_str().to_string())),
        "event.emitter" => Some(Value::String(event.emitter.as_str().to_string())),
        "event.timestamp" => Some(Value::String(event.timestamp.to_rfc3339())),
        "event.trace_id" => Some(Value::String(event.causality.trace_id.to_string())),
        _ => None,
    }
}

fn json_value_to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Renders a string template substituting `{{...}}` placeholders.
pub fn render_string_template(raw: &str, event: &Event, payload: &Value) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("{{") {
        result.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let expr = &after_open[..end];
            if let Some(resolved) = resolve_placeholder(expr, event, payload) {
                result.push_str(&json_value_to_string(&resolved));
            }
            rest = &after_open[end + 2..];
        } else {
            result.push_str("{{");
            rest = after_open;
        }
    }
    result.push_str(rest);
    result
}

/// Recursively renders a JSON template over `event` and `payload`.
///
/// If a string value is an exact single placeholder such as `"{{payload.value}}"`,
/// the resolved JSON type (number, bool, object, array) is preserved verbatim.
pub fn render_template(template: &Value, event: &Event, payload: &Value) -> Value {
    match template {
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(inner) = trimmed
                .strip_prefix("{{")
                .and_then(|t| t.strip_suffix("}}"))
            {
                if !inner.contains("{{") && !inner.contains("}}") {
                    return resolve_placeholder(inner, event, payload).unwrap_or(Value::Null);
                }
            }
            Value::String(render_string_template(s, event, payload))
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| render_template(v, event, payload)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), render_template(v, event, payload));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Result of building derived events for a flow trigger.
#[derive(Debug)]
pub struct BuiltOutputs {
    pub events: Vec<Event>,
    pub unresolved_count: usize,
}

/// Builds derived output `Event`s for every [`EmitAction`] in `spec`.
///
/// - Always resolves target `ThingId` strictly from `target_path` via `resolve_thing`;
///   unresolved paths are skipped (never substituted with an unrelated `ThingId`).
/// - Preserves `causality` (`trace_id`, `caused_by`, decremented `hop_count`).
/// - Monotonically merges `trigger.provenance` AND every provenance in `extra_provenances`
///   (such as `install_provenance` and coalesced bucket provenance) via `merge_parent`.
pub fn build_derived_events(
    spec: &FlowSpec,
    trigger: &Event,
    transformed_payload: &Value,
    emitter: &PrincipalId,
    resolve_thing: &dyn Fn(&Path) -> Option<ThingId>,
    extra_provenances: &[Provenance],
) -> BuiltOutputs {
    let mut events = Vec::with_capacity(spec.emit_actions.len());
    let mut unresolved_count = 0usize;

    for action in &spec.emit_actions {
        let Some(thing_id) = resolve_thing(action.target_path()) else {
            unresolved_count += 1;
            continue;
        };

        let mut ev = match action {
            EmitAction::EmitFact {
                target_path,
                schema,
                payload_override,
                idempotency_key_template,
            } => {
                let payload = match payload_override {
                    Some(tmpl) => render_template(tmpl, trigger, transformed_payload),
                    None => transformed_payload.clone(),
                };
                let mut ev = Event::derived_from(
                    trigger,
                    thing_id,
                    target_path.clone(),
                    schema.clone(),
                    payload,
                    EventKind::Fact,
                    emitter.clone(),
                    Origin::Adapter,
                );
                if let Some(key_tmpl) = idempotency_key_template {
                    ev = ev.with_idempotency_key(render_string_template(
                        key_tmpl,
                        trigger,
                        transformed_payload,
                    ));
                }
                ev
            }
            EmitAction::EmitRequest {
                target_path,
                schema,
                deadline_ms,
                payload_override,
                idempotency_key_template,
            } => {
                let payload = match payload_override {
                    Some(tmpl) => render_template(tmpl, trigger, transformed_payload),
                    None => transformed_payload.clone(),
                };
                let mut ev = Event::derived_from(
                    trigger,
                    thing_id,
                    target_path.clone(),
                    schema.clone(),
                    payload,
                    EventKind::Request {
                        correlation_id: CorrelationId::mint(),
                        deadline_ms: *deadline_ms,
                    },
                    emitter.clone(),
                    Origin::Adapter,
                );
                if let Some(key_tmpl) = idempotency_key_template {
                    ev = ev.with_idempotency_key(render_string_template(
                        key_tmpl,
                        trigger,
                        transformed_payload,
                    ));
                }
                ev
            }
        };

        // Monotonically merge all additional causal provenances (installer + coalesce buckets).
        for extra in extra_provenances {
            ev.provenance = ev.provenance.merge_parent(extra);
        }

        events.push(ev);
    }

    BuiltOutputs {
        events,
        unresolved_count,
    }
}
