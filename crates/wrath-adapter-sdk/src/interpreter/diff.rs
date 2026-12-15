//! Thing registry, change-only diffing and heartbeat.
//!
//! Polled APIs usually return the same tree on every request. Re-emitting every field each
//! time would flood the bus with facts that carry no news, so the interpreter keeps two maps:
//!
//! - `ThingKey -> TrackedThing`, holding the stable [`ThingId`] minted on first sight, the
//!   mounted path, the schema tags and whether the thing is currently active.
//! - `(ThingKey, SchemaTag) -> SnapshotEntry`, holding the last emitted payload and the
//!   instant it was emitted.
//!
//! An `Upsert` emits only when the primary payload changed, or when a configured heartbeat
//! interval has elapsed (so downstream liveness checks do not mistake silence for death).
//! An `Emit` always emits, because the adapter explicitly asked for an event. A `Remove`
//! marks the thing inactive and drops its snapshots, so a later `Upsert` re-emits fresh state
//! and commands to the removed thing are rejected cleanly rather than using stale data.
//!
//! A stable [`ThingId`] survives a `Remove`/`Upsert` pair: the path stays mounted and the same
//! identity is reused, which is what grants pinned to a `ThingId` expect.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::pure::{SchemaTag, ThingDelta, ThingKey};
use serde_json::Value;
use wrath_core::{
    AdapterContext, CoreError, Event, EventId, EventKind, GrantTarget, Origin, Path, PrincipalId,
    Provenance, SchemaName, SchemaPattern, ThingId,
};

use super::egress::schema_name_from_tag;
use super::error::RuntimeError;
use super::poll::{PollObservation, PollObserver};

/// A thing the interpreter has mounted and is tracking.
#[derive(Debug, Clone)]
pub(crate) struct TrackedThing {
    pub(crate) path: Path,
    pub(crate) thing_id: ThingId,
    pub(crate) schemas: Vec<SchemaTag>,
    pub(crate) active: bool,
}

/// Last payload emitted for one `(thing, schema)` pair.
#[derive(Debug, Clone)]
pub(crate) struct SnapshotEntry {
    pub(crate) value: Value,
    pub(crate) last_emitted: Instant,
}

/// Outcome of applying a delta batch without letting one failed emit kill the interpreter.
#[derive(Debug, Default)]
pub(crate) struct ApplyReport {
    pub(crate) emitted: Vec<EventId>,
    pub(crate) errors: Vec<RuntimeError>,
}

/// Tracks mounted things and emitted snapshots for one interpreter run.
#[derive(Debug)]
pub(crate) struct DiffEngine {
    prefix: Path,
    allowed_emitted: HashSet<String>,
    accepted: Vec<SchemaName>,
    heartbeat: Option<Duration>,
    things: HashMap<ThingKey, TrackedThing>,
    snapshots: HashMap<(ThingKey, SchemaTag), SnapshotEntry>,
    pub(super) observer: Option<PollObserver>,
}

impl DiffEngine {
    /// Creates a tracker for things under `prefix` that may emit `allowed_emitted` schemas
    /// and accept `accepted` command schemas.
    pub(crate) fn new(
        prefix: Path,
        allowed_emitted: impl IntoIterator<Item = SchemaName>,
        accepted: Vec<SchemaName>,
        heartbeat: Option<Duration>,
    ) -> Self {
        Self {
            prefix,
            allowed_emitted: allowed_emitted
                .into_iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            accepted,
            heartbeat,
            things: HashMap::new(),
            snapshots: HashMap::new(),
            observer: None,
        }
    }

    /// Mounts the bindings' initial things before the interpreter is ready.
    pub(crate) fn mount_initial(
        &mut self,
        ctx: &AdapterContext,
        items: &[(ThingKey, Vec<SchemaTag>)],
    ) -> Result<(), RuntimeError> {
        for (key, schemas) in items {
            self.ensure_mounted(ctx, key, schemas, true)?;
        }
        Ok(())
    }

    /// Returns `true` when `key` is tracked and currently active.
    pub(crate) fn is_active(&self, key: &ThingKey) -> bool {
        self.things.get(key).is_some_and(|thing| thing.active)
    }

    /// Applies a batch of deltas, recording per-delta failures without aborting the batch.
    ///
    /// `parent` is the triggering event (request or observed fact), if any; `sticky` is an
    /// optional accumulated provenance (used by reducers so `llm_derived` and external taint
    /// folded into state are never laundered by a clean subsequent tick).
    pub(crate) fn apply(
        &mut self,
        ctx: &AdapterContext,
        deltas: &[ThingDelta],
        emitter: &PrincipalId,
        origin: Origin,
        parent: Option<&Event>,
        sticky: Option<Provenance>,
    ) -> ApplyReport {
        let mut report = ApplyReport::default();
        for delta in deltas {
            match self.apply_one(ctx, delta, emitter, origin, parent, sticky) {
                Ok(Some(event_id)) => report.emitted.push(event_id),
                Ok(None) => {}
                Err(err) => report.errors.push(err),
            }
        }
        report
    }

    fn apply_one(
        &mut self,
        ctx: &AdapterContext,
        delta: &ThingDelta,
        emitter: &PrincipalId,
        origin: Origin,
        parent: Option<&Event>,
        sticky: Option<Provenance>,
    ) -> Result<Option<EventId>, RuntimeError> {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state,
            } => {
                let primary = self.ensure_mounted(ctx, key, schemas, true)?;
                let snapshot_key = (key.clone(), primary);
                let previous = self.snapshots.get(&snapshot_key);
                if !should_emit(previous, state, self.heartbeat) {
                    return Ok(None);
                }

                let tracked = self
                    .things
                    .get(key)
                    .expect("ensure_mounted inserted the tracked thing");
                let schema = schema_name_from_tag(&snapshot_key.1)?;
                let event = make_event(
                    parent,
                    sticky,
                    tracked.thing_id,
                    tracked.path.clone(),
                    schema,
                    state.clone(),
                    emitter,
                    origin,
                );
                let event_id = ctx.emit(event)?;
                if let (Some(observe), Some(previous)) = (self.observer, previous) {
                    if previous.value != *state {
                        observe(&tracked.path, PollObservation::StateChanged {
                            previous: &previous.value,
                            current: state,
                        });
                    }
                }
                self.snapshots.insert(
                    snapshot_key,
                    SnapshotEntry {
                        value: state.clone(),
                        last_emitted: Instant::now(),
                    },
                );
                Ok(Some(event_id))
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                // Validate the schema against declared emitted schemas before mounting, and
                // never clobber an already-mounted thing's primary schema list.
                self.ensure_mounted(ctx, key, std::slice::from_ref(schema), false)?;
                let tracked = self
                    .things
                    .get(key)
                    .expect("ensure_mounted inserted the tracked thing");
                let event = make_event(
                    parent,
                    sticky,
                    tracked.thing_id,
                    tracked.path.clone(),
                    schema_name_from_tag(schema)?,
                    payload.clone(),
                    emitter,
                    origin,
                );
                let event_id = ctx.emit(event)?;
                Ok(Some(event_id))
            }
            ThingDelta::Remove { key } => {
                self.remove_key(key);
                Ok(None)
            }
        }
    }

    /// Emits one `schema` fact on the tracked Thing at `key`, outside any delta.
    ///
    /// Used for facts the host states about a Thing rather than the adapter (its
    /// availability), so the schema is not checked against the adapter's declared ones. A key
    /// that was never mounted is refused: there is no Thing to say anything about.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_host_fact(
        &self,
        ctx: &AdapterContext,
        key: &ThingKey,
        schema: SchemaName,
        payload: Value,
        emitter: &PrincipalId,
        origin: Origin,
        parent: Option<&Event>,
    ) -> Result<EventId, RuntimeError> {
        let tracked = self.things.get(key).ok_or_else(|| {
            RuntimeError::invalid_binding(format!("thing '{key}' is not mounted"))
        })?;
        let event = make_event(
            parent,
            None,
            tracked.thing_id,
            tracked.path.clone(),
            schema,
            payload,
            emitter,
            origin,
        );
        Ok(ctx.emit(event)?)
    }

    /// Marks `key` inactive and forgets every snapshot it had.
    pub(crate) fn remove_key(&mut self, key: &ThingKey) {
        if let Some(thing) = self.things.get_mut(key) {
            thing.active = false;
            thing.schemas.clear();
        }
        self.snapshots
            .retain(|(tracked_key, _), _| tracked_key != key);
    }

    fn validate_declared_schemas(&self, schemas: &[SchemaTag]) -> Result<(), RuntimeError> {
        if self.allowed_emitted.is_empty() {
            return Ok(());
        }
        for tag in schemas {
            if !self.allowed_emitted.contains(tag.as_str()) {
                return Err(RuntimeError::invalid_binding(format!(
                    "delta schema '{}' is not declared in adapter bindings",
                    tag.as_str()
                )));
            }
        }
        Ok(())
    }

    fn ensure_mounted(
        &mut self,
        ctx: &AdapterContext,
        key: &ThingKey,
        schemas: &[SchemaTag],
        replace_schemas: bool,
    ) -> Result<SchemaTag, RuntimeError> {
        let Some(primary) = schemas.first().cloned() else {
            return Err(RuntimeError::invalid_binding(format!(
                "thing '{key}' must declare at least one schema"
            )));
        };

        // Always validate declared schemas BEFORE mounting or mutating state.
        self.validate_declared_schemas(schemas)?;

        if let Some(thing) = self.things.get_mut(key) {
            // Reactivate a removed thing without minting a new identity.
            thing.active = true;
            if replace_schemas || thing.schemas.is_empty() {
                thing.schemas = schemas.to_vec();
            }
            return Ok(primary);
        }

        let path = thing_path(&self.prefix, key)?;
        let mut schema_names = Vec::with_capacity(schemas.len());
        for tag in schemas {
            schema_names.push(schema_name_from_tag(tag)?);
        }
        let thing_id = match ctx.register_thing(path.clone(), schema_names, self.accepted.clone()) {
            Ok(id) => id,
            Err(CoreError::PathAlreadyMounted(_)) => {
                // Clean restart recovery via public AdapterContext API only.
                let token = ctx.mint_stream_token(
                    GrantTarget::ExactPath(path.clone()),
                    SchemaPattern::Any,
                    30,
                )?;
                let session = ctx.open_session(&token)?;
                session
                    .resolve_path(&path)
                    .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?
            }
            Err(err) => return Err(err.into()),
        };
        self.things.insert(
            key.clone(),
            TrackedThing {
                path,
                thing_id,
                schemas: schemas.to_vec(),
                active: true,
            },
        );
        Ok(primary)
    }
}

/// Returns `true` when a primary payload should be emitted.
pub(crate) fn should_emit(
    snapshot: Option<&SnapshotEntry>,
    state: &Value,
    heartbeat: Option<Duration>,
) -> bool {
    let Some(entry) = snapshot else {
        return true;
    };
    if entry.value != *state {
        return true;
    }
    heartbeat.is_some_and(|interval| entry.last_emitted.elapsed() >= interval)
}

/// Maps a relative [`ThingKey`] onto the absolute path under `prefix`.
pub(crate) fn thing_path(prefix: &Path, key: &ThingKey) -> Result<Path, RuntimeError> {
    let raw = prefix.as_str().trim_end_matches('/');
    let joined = if raw.is_empty() {
        format!("/{}", key.as_str())
    } else {
        format!("{raw}/{}", key.as_str())
    };
    let path = Path::new(joined).map_err(RuntimeError::Core)?;
    if !path.is_under(prefix) {
        return Err(RuntimeError::invalid_binding(format!(
            "thing '{key}' escapes the adapter owned prefix"
        )));
    }
    Ok(path)
}

/// Recovers the relative [`ThingKey`] from an inbound request path.
pub(crate) fn key_from_path(prefix: &Path, path: &Path) -> Result<ThingKey, RuntimeError> {
    if !path.is_under(prefix) {
        return Err(RuntimeError::invalid_binding(format!(
            "path '{path}' is outside owned prefix '{prefix}'"
        )));
    }
    let prefix = prefix.as_str().trim_end_matches('/');
    let rest = path
        .as_str()
        .strip_prefix(prefix)
        .unwrap_or_default()
        .trim_start_matches('/');
    if rest.is_empty() {
        return Err(RuntimeError::invalid_binding(format!(
            "path '{path}' does not name a thing below the owned prefix"
        )));
    }
    ThingKey::new(rest).map_err(RuntimeError::Algebra)
}

#[allow(clippy::too_many_arguments)]
fn make_event(
    parent: Option<&Event>,
    sticky: Option<Provenance>,
    thing_id: ThingId,
    path: Path,
    schema: SchemaName,
    payload: Value,
    emitter: &PrincipalId,
    origin: Origin,
) -> Event {
    let mut event = match parent {
        Some(parent) => Event::derived_from(
            parent,
            thing_id,
            path,
            schema,
            payload,
            EventKind::Fact,
            emitter.clone(),
            origin,
        ),
        None => Event::fact(thing_id, path, schema, payload, emitter.clone(), origin),
    };
    if let Some(sticky_prov) = sticky {
        event.provenance = event.provenance.merge_parent(&sticky_prov);
    }
    event
}

#[cfg(test)]
mod tests {
    use crate::pure::SchemaTag;
    use serde_json::json;

    use super::*;

    fn tag(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("tag")
    }

    #[test]
    fn first_observation_always_emits() {
        assert!(should_emit(None, &json!({ "open": true }), None));
        assert!(should_emit(
            None,
            &json!({ "open": true }),
            Some(Duration::from_secs(60))
        ));
    }

    #[test]
    fn unchanged_state_is_suppressed_without_a_heartbeat() {
        let entry = SnapshotEntry {
            value: json!({ "open": true }),
            last_emitted: Instant::now(),
        };
        assert!(!should_emit(Some(&entry), &json!({ "open": true }), None));
    }

    #[test]
    fn changed_state_is_emitted_even_without_a_heartbeat() {
        let entry = SnapshotEntry {
            value: json!({ "open": true }),
            last_emitted: Instant::now(),
        };
        assert!(should_emit(Some(&entry), &json!({ "open": false }), None));
    }

    #[test]
    fn heartbeat_reemits_unchanged_state_when_due() {
        let entry = SnapshotEntry {
            value: json!({ "open": true }),
            last_emitted: Instant::now() - Duration::from_secs(5),
        };
        assert!(should_emit(
            Some(&entry),
            &json!({ "open": true }),
            Some(Duration::from_secs(1))
        ));
        assert!(!should_emit(
            Some(&entry),
            &json!({ "open": true }),
            Some(Duration::from_secs(60))
        ));
    }

    #[test]
    fn remove_clears_snapshots_and_marks_inactive() {
        let prefix = Path::new("/test").expect("prefix");
        let mut engine = DiffEngine::new(prefix, Vec::new(), Vec::new(), None);
        let key = ThingKey::new("unit-1").expect("key");
        engine.things.insert(
            key.clone(),
            TrackedThing {
                path: Path::new("/test/unit-1").expect("path"),
                thing_id: ThingId::mint(),
                schemas: vec![tag("reading@1")],
                active: true,
            },
        );
        engine.snapshots.insert(
            (key.clone(), tag("reading@1")),
            SnapshotEntry {
                value: json!({ "open": true }),
                last_emitted: Instant::now(),
            },
        );

        engine.remove_key(&key);

        assert!(!engine.is_active(&key));
        assert!(engine.snapshots.is_empty());
        assert!(engine.things.get(&key).unwrap().schemas.is_empty());
    }

    #[test]
    fn paths_and_keys_round_trip_under_the_prefix() {
        let prefix = Path::new("/test").expect("prefix");
        let key = ThingKey::new("doors/bay-1").expect("key");
        let path = thing_path(&prefix, &key).expect("path");
        assert_eq!(path.as_str(), "/test/doors/bay-1");
        assert_eq!(key_from_path(&prefix, &path).expect("key"), key);
    }

    #[test]
    fn root_prefix_paths_are_still_absolute() {
        let prefix = Path::new("/").expect("prefix");
        let key = ThingKey::new("door-1").expect("key");
        let path = thing_path(&prefix, &key).expect("path");
        assert_eq!(path.as_str(), "/door-1");
        assert_eq!(key_from_path(&prefix, &path).expect("key"), key);
    }

    #[test]
    fn key_from_path_rejects_the_prefix_itself_and_foreign_paths() {
        let prefix = Path::new("/test").expect("prefix");
        let prefix_path = Path::new("/test").expect("path");
        let foreign = Path::new("/other/door").expect("path");
        assert!(key_from_path(&prefix, &prefix_path).is_err());
        assert!(key_from_path(&prefix, &foreign).is_err());
    }
}
