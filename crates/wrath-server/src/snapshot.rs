//! Snapshot access follows the live device identity and its owner's retained fact.
use super::{authenticate, devices, drain_retained, statistics, ApiError, ApiPath, AppState};
use async_trait::async_trait;
use axum::{
    extract::State,
    http::{header, HeaderMap},
    response::{IntoResponse, Response},
    Extension,
};
use std::sync::Arc;
use uuid::Uuid;
use wrath_core::{
    DeliveryClass, Event, GrantTarget, PrincipalSession, RouteFilter, SchemaName, SchemaPattern,
};
use wrath_protocol::DeviceKind;

pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Fetch a still for a verified camera fact using only the adapter's configured transport.
/// Credentials and upstream error details must stay with the adapter.
#[async_trait]
pub trait SnapshotFetcher: Send + Sync {
    async fn fetch(&self, fact: &Event) -> Option<Vec<u8>>;
}

fn camera(session: &PrincipalSession, id: Uuid) -> Result<Event, ApiError> {
    let schema = SchemaName::parse("camera.snapshot@1").expect("static schema");
    let record = statistics::target(session, Some(id), None)?;
    if devices::derive_kind(&record) != DeviceKind::Camera
        || !statistics::readable(session, &record, &schema)
    {
        return Err(statistics::unavailable());
    }
    let filter = RouteFilter::new(
        GrantTarget::Thing(record.thing_id),
        SchemaPattern::Exact(schema.clone()),
    );
    let sub = session
        .subscribe(filter, DeliveryClass::Latest { capacity: 1 })
        .map_err(|_| statistics::unavailable())?;
    drain_retained(sub)
        .into_iter()
        .find(|event| {
            event.schema == schema
                && event.thing_id == record.thing_id
                && event.path == record.primary_path
                && Some(&event.emitter) == record.owner.as_ref()
        })
        .ok_or_else(statistics::unavailable)
}

pub(super) async fn handle(
    State(state): State<AppState>,
    fetcher: Option<Extension<Arc<dyn SnapshotFetcher>>>,
    headers: HeaderMap,
    ApiPath(id): ApiPath<String>,
) -> Result<Response, ApiError> {
    let session = authenticate(&state, &headers)?;
    let id = Uuid::parse_str(&id).map_err(|_| statistics::unavailable())?;
    let fact = camera(&session, id)?;
    let Extension(fetcher) = fetcher.ok_or_else(statistics::unavailable)?;
    let bytes = fetcher
        .fetch(&fact)
        .await
        .filter(|bytes| {
            bytes.len() <= MAX_SNAPSHOT_BYTES
                && bytes.starts_with(&[0xff, 0xd8, 0xff])
                && bytes.ends_with(&[0xff, 0xd9])
        })
        .ok_or_else(statistics::unavailable)?;
    // The camera, its metadata or the caller's grants may have changed during the fetch.
    if camera(&session, id)?.id != fact.id {
        return Err(statistics::unavailable());
    }
    Ok((
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}
