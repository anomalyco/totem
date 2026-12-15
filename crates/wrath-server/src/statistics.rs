//! One-device rollups. The server holds a statistics-only capability; no recorder
//! permission, query event or response event is issued to the bearer.

use super::{authenticate, devices, visible_records, ApiError, ApiJson, AppState};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{Duration, Utc};
use std::collections::BTreeMap;
use wrath_adapter_recorder::{
    QueryOrder, RecorderStatsQueryRequest, StatisticsGrant, StatsResolution, MAX_METRIC_KEY_LEN,
};
use wrath_core::{PrincipalSession, SchemaName, ThingRecord};
use wrath_protocol::{
    DeviceStatisticsRequest, DeviceStatisticsResponse, MetricBucket, MetricSeries, StatisticsBucket,
};

const SERIES_LIMIT: usize = 200;

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "device_unavailable",
        "That device is unavailable.",
    )
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_statistics", message)
}

fn readable(session: &PrincipalSession, record: &ThingRecord, name: &SchemaName) -> bool {
    record.schemas_emitted.contains(name)
        && session.resolve_path(&record.primary_path) == Some(record.thing_id)
        && session.may_receive_at(&record.primary_path, name)
}

fn target(
    session: &PrincipalSession,
    body: &DeviceStatisticsRequest,
) -> Result<ThingRecord, ApiError> {
    if body.device_id.is_some() == body.path.is_some() {
        return Err(invalid("Give either a device id or a path."));
    }
    visible_records(session)?
        .into_iter()
        .find(|r| {
            (Some(r.thing_id.id) == body.device_id || Some(&r.primary_path) == body.path.as_ref())
                && devices::is_device(r)
                && session.thing_safety(r.thing_id).is_some()
                && r.schemas_emitted.iter().any(|s| readable(session, r, s))
        })
        .ok_or_else(unavailable)
}

fn counter(schema: &str, metric: &str) -> bool {
    matches!(
        (schema, metric),
        ("energy@1", "kwh")
            | (
                "energy.summary@1",
                "grid_import_kwh"
                    | "grid_export_kwh"
                    | "solar_kwh"
                    | "battery_charge_kwh"
                    | "battery_discharge_kwh"
                    | "ev_charge_kwh"
                    | "self_consumed_solar_kwh"
                    | "import_cost"
                    | "export_credit"
            )
    )
}

pub(super) async fn handle(
    State(state): State<AppState>,
    grant: Option<Extension<StatisticsGrant>>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DeviceStatisticsRequest>,
) -> Result<Json<DeviceStatisticsResponse>, ApiError> {
    let session = authenticate(&state, &headers)?;
    let record = target(&session, &body)?;
    let (resolution, span) = match body.bucket {
        StatisticsBucket::FiveMinutes => (StatsResolution::ShortTerm, Duration::days(1)),
        StatisticsBucket::Hour => (StatsResolution::Hourly, Duration::days(7)),
        StatisticsBucket::Day => (StatsResolution::Daily, Duration::days(90)),
    };
    let to = body.to.unwrap_or_else(Utc::now);
    let from = body
        .from
        .or_else(|| to.checked_sub_signed(span))
        .ok_or_else(|| invalid("Choose a valid start time."))?;
    if from.timestamp_nanos_opt().is_none()
        || to.timestamp_nanos_opt().is_none()
        || from >= to
        || to - from > span
    {
        return Err(invalid(
            "Choose a positive window up to 24 hours for 5m, 7 days for 1h or 90 days for 1d.",
        ));
    }
    if body
        .metric
        .as_ref()
        .is_some_and(|key| key.is_empty() || key.len() > MAX_METRIC_KEY_LEN)
    {
        return Err(invalid("Choose a numeric metric."));
    }
    let Extension(grant) = grant.ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "recorder_disabled",
            "The recorder is disabled.",
        )
    })?;

    // Only names declared by the live schema can enter the response. A payload
    // may contain arbitrary keys, even when all its values are numbers.
    let mut metrics = BTreeMap::new();
    for schema in session.list_schemas().map_err(ApiError::from_core)? {
        if !readable(&session, &record, &schema.name) {
            continue;
        }
        let Some(properties) = schema.json_schema["properties"].as_object() else {
            continue;
        };
        for (key, property) in properties {
            if matches!(property["type"].as_str(), Some("number" | "integer"))
                && body.metric.as_ref().is_none_or(|filter| filter == key)
                && !key.is_empty()
                && key.len() <= MAX_METRIC_KEY_LEN
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                metrics
                    .entry(schema.name.clone())
                    .or_insert_with(BTreeMap::new)
                    .insert(key.clone(), Vec::new());
            }
        }
    }
    let request = RecorderStatsQueryRequest {
        resolution,
        thing_id: Some(record.thing_id),
        path: Some(record.primary_path.clone()),
        metric_key: body.metric.clone(),
        from: Some(from),
        // The store includes its upper bound. This endpoint uses half-open windows.
        to: Some(to - Duration::nanoseconds(1)),
        order: QueryOrder::Desc,
        limit: Some(2048),
        ..Default::default()
    };
    let result = grant
        .query(request, metrics.keys().cloned().collect())
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "recorder_unavailable",
                "Could not read the recorded statistics.",
            )
        })?;
    let mut truncated = result.truncated;
    for row in result.buckets {
        let Some(points) = metrics
            .get_mut(&row.schema)
            .and_then(|m| m.get_mut(&row.metric_key))
        else {
            continue;
        };
        if points.len() >= SERIES_LIMIT {
            truncated = true;
            continue;
        }
        if row.count == 0
            || ![row.min, row.max, row.mean].into_iter().all(f64::is_finite)
            || row.min > row.max
        {
            continue;
        }
        let delta = counter(row.schema.as_str(), &row.metric_key)
            .then_some(row.max - row.min)
            .filter(|d| d.is_finite());
        points.push(MetricBucket {
            start: row.bucket_start,
            end: row.bucket_end,
            count: row.count,
            min: row.min,
            max: row.max,
            mean: row.mean,
            delta,
        });
    }
    // Storage is asynchronous. Recheck the live identity, protected kinds and
    // every emitted schema before handing the result to the caller.
    let current = target(&session, &body)?;
    if current.thing_id != record.thing_id || current.primary_path != record.primary_path {
        return Err(unavailable());
    }
    let mut series = Vec::new();
    for (schema_name, fields) in metrics {
        if !readable(&session, &current, &schema_name) {
            return Err(unavailable());
        }
        for (metric, mut buckets) in fields {
            if buckets.is_empty() {
                continue;
            }
            buckets.reverse();
            series.push(MetricSeries {
                schema_name: schema_name.clone(),
                metric,
                buckets,
            });
        }
    }
    Ok(Json(DeviceStatisticsResponse {
        device_id: record.thing_id.id,
        path: record.primary_path,
        bucket: body.bucket,
        from,
        to,
        series,
        truncated,
    }))
}
