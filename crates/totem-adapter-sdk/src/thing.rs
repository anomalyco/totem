//! Ergonomic [`ThingHandle`] for mounted Totem Things.
//!
//! Wraps a stable [`ThingId`], its mounted [`Path`], and the owning adapter's
//! [`AdapterContext`] so adapters can emit Facts, submit correlated Requests,
//! and answer Requests with proper causality and provenance in one line.

use std::fmt;

use serde_json::Value;
use totem_core::{AdapterContext, Event, EventId, EventKind, Origin, Path, SchemaName, ThingId};

use crate::error::{SdkError, SdkResult};
use crate::schemas::{AdapterErrorPayload, TypedSchema};

/// Handle to a mounted Totem Thing owned by an Adapter.
///
/// All operations go strictly through the public [`AdapterContext`] API, never
/// bypassing `totem-core` Grants, causality, or provenance rules.
#[derive(Clone)]
pub struct ThingHandle {
    thing_id: ThingId,
    path: Path,
    ctx: AdapterContext,
    origin: Origin,
}

impl fmt::Debug for ThingHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThingHandle")
            .field("thing_id", &self.thing_id)
            .field("path", &self.path)
            .field("principal", self.ctx.principal())
            .finish()
    }
}

impl ThingHandle {
    /// Creates a handle for a Thing already registered at `path` with `thing_id`.
    pub(crate) fn new(thing_id: ThingId, path: Path, ctx: AdapterContext) -> Self {
        let origin = ctx.manifest().principal_kind.origin();
        Self {
            thing_id,
            path,
            ctx,
            origin,
        }
    }

    /// Returns the immutable [`ThingId`] of this Thing.
    pub fn id(&self) -> ThingId {
        self.thing_id
    }

    /// Returns the currently mounted [`Path`] of this Thing.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Emits a `Fact` Event for this Thing in one line.
    pub fn emit(&self, schema: SchemaName, payload: Value) -> SdkResult<EventId> {
        let event = Event::fact(
            self.thing_id,
            self.path.clone(),
            schema,
            payload,
            self.ctx.principal().clone(),
            self.origin,
        );
        Ok(self.ctx.emit(event)?)
    }

    /// Report a confirmed local press. Never use for polls or command echoes.
    pub fn physical_control<T: TypedSchema>(&self, payload: &T) -> SdkResult<EventId> {
        let event = Event::fact(self.thing_id, self.path.clone(), T::schema_name(),
            serde_json::to_value(payload)?, self.ctx.principal().clone(), self.origin);
        Ok(self.ctx.report_physical_control(event)?)
    }

    /// Emits a strongly typed [`TypedSchema`] `Fact` Event for this Thing in one line.
    pub fn emit_typed<T: TypedSchema>(&self, payload: &T) -> SdkResult<EventId> {
        let value = serde_json::to_value(payload)?;
        self.emit(T::schema_name(), value)
    }

    /// Emits a `Fact` Event causally linked to `parent`, preserving `trace_id`,
    /// `caused_by`, remaining `hop_count`, `visited_buses`, and monotonic provenance.
    pub fn emit_caused_by(
        &self,
        parent: &Event,
        schema: SchemaName,
        payload: Value,
    ) -> SdkResult<EventId> {
        let event = Event::derived_from(
            parent,
            self.thing_id,
            self.path.clone(),
            schema,
            payload,
            EventKind::Fact,
            self.ctx.principal().clone(),
            self.origin,
        );
        Ok(self.ctx.emit(event)?)
    }

    /// Emits a typed `Fact` Event causally linked to `parent`.
    pub fn emit_typed_caused_by<T: TypedSchema>(
        &self,
        parent: &Event,
        payload: &T,
    ) -> SdkResult<EventId> {
        let value = serde_json::to_value(payload)?;
        self.emit_caused_by(parent, T::schema_name(), value)
    }

    /// Emits a `Fact` Event with an idempotency key for `DeliveryClass::Reliable` routes.
    pub fn emit_with_idempotency(
        &self,
        schema: SchemaName,
        payload: Value,
        key: impl Into<String>,
    ) -> SdkResult<EventId> {
        let event = Event::fact(
            self.thing_id,
            self.path.clone(),
            schema,
            payload,
            self.ctx.principal().clone(),
            self.origin,
        )
        .with_idempotency_key(key);
        Ok(self.ctx.emit(event)?)
    }

    /// Submits a correlated `Request` Event targeting this Thing.
    pub async fn request(
        &self,
        schema: SchemaName,
        payload: Value,
        deadline_ms: u64,
    ) -> SdkResult<Event> {
        let event = Event::request(
            self.thing_id,
            self.path.clone(),
            schema,
            payload,
            deadline_ms,
            self.ctx.principal().clone(),
            self.origin,
        );
        Ok(self.ctx.request(event).await?)
    }

    /// Submits a strongly typed correlated `Request` Event targeting this Thing.
    pub async fn request_typed<T: TypedSchema>(
        &self,
        payload: &T,
        deadline_ms: u64,
    ) -> SdkResult<Event> {
        let value = serde_json::to_value(payload)?;
        self.request(T::schema_name(), value, deadline_ms).await
    }

    /// Emits a correlated `Response` Event answering `request` while preserving
    /// `correlation_id`, causality (`trace_id` / `caused_by`), and monotonic provenance.
    pub fn respond_to(
        &self,
        request: &Event,
        schema: SchemaName,
        payload: Value,
    ) -> SdkResult<EventId> {
        let response = Event::response_to(
            request,
            schema,
            payload,
            self.ctx.principal().clone(),
            self.origin,
        );
        Ok(self.ctx.emit(response)?)
    }

    /// Emits a strongly typed correlated `Response` Event answering `request`.
    pub fn respond_typed<T: TypedSchema>(&self, request: &Event, payload: &T) -> SdkResult<EventId> {
        let value = serde_json::to_value(payload)?;
        self.respond_to(request, T::schema_name(), value)
    }

    /// Emits a correlated `adapter.error@1` `Response` Event describing why `request` failed.
    pub fn respond_error(&self, request: &Event, err: &SdkError) -> SdkResult<EventId> {
        let payload = AdapterErrorPayload::new(err.error_code(), err.to_string());
        self.respond_typed(request, &payload)
    }

    /// Mounts an additional alias [`Path`] pointing to the exact same [`ThingId`].
    pub fn mount_alias(&self, alias: impl AsRef<str>) -> SdkResult<()> {
        let destination = Path::new(alias)?;
        self.ctx.mount_alias(self.thing_id, destination)?;
        Ok(())
    }

    /// Explicitly replaces the backing hardware at this Thing's path, minting a brand-new
    /// [`ThingId`] so old grants pinned to the previous identity never silently transfer.
    pub fn replace_hardware(&self) -> SdkResult<ThingHandle> {
        let replaced = self.ctx.replace_hardware(&self.path)?;
        Ok(Self::new(
            replaced.new_id,
            self.path.clone(),
            self.ctx.clone(),
        ))
    }
}
