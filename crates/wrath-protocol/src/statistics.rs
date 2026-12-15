//! Numeric device history. No event payload or event text crosses this boundary.

use super::{DateTime, Deserialize, Path, SchemaName, Serialize, ToSchema, Utc, Uuid};

/// UTC resolution. Maximum windows are 24 hours, 7 days and 90 days respectively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum StatisticsBucket {
    #[serde(rename = "5m")]
    FiveMinutes,
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "1d")]
    Day,
}

/// Supply exactly one of device_id and path. Select bucket starts in [from, to).
/// The default end is now and the default start is one maximum window before it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatisticsRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Path>,
    pub bucket: StatisticsBucket,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<DateTime<Utc>>,
    /// Exact numeric property name, such as kwh or import_cost.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceStatisticsResponse {
    pub device_id: Uuid,
    pub path: Path,
    pub bucket: StatisticsBucket,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub series: Vec<MetricSeries>,
    /// True if older buckets were omitted.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MetricSeries {
    pub schema_name: SchemaName,
    pub metric: String,
    /// Up to 200 most recent populated buckets in chronological order.
    pub buckets: Vec<MetricBucket>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MetricBucket {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub count: u64,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    /// Observed range of a cumulative counter within this bucket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<f64>,
}
