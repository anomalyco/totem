//! One numeric reading per expanded row. Missing buckets stay gaps in the chart.
use super::model::DeviceKind;
use crate::protocol::ThingRecord;
use crate::state::{Effect, State};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
pub struct Statistics {
    pub path: String,
    pub device_id: String,
    pub bucket: String,
    pub from: String,
    pub series: Vec<Series>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Series {
    pub metric: String,
    pub schema_name: String,
    pub buckets: Vec<Bucket>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Bucket {
    pub start: String,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub delta: Option<f64>,
}

pub struct History {
    pub generation: u64,
    pub bucket: &'static str,
    pub metric: Option<&'static str>,
    pub device_id: String,
    pub loading: bool,
    pub failed: bool,
    pub chart: Option<Chart>,
}

pub struct Snapshot {
    pub generation: u64,
    pub device_id: String,
    pub loading: bool,
    /// When the app received the image, independent of the camera's capture time.
    pub loaded_at_ms: u64,
    /// Retains the cache's Pixels while the worker decodes and until this row closes.
    pub image: Option<rune::Image>,
}

pub struct Chart {
    pub bucket: &'static str,
    pub metric: String,
    pub values: Vec<Option<f64>>,
    pub low: f64,
    pub high: f64,
    pub total: Option<f64>,
}

pub fn resolution(bucket: &str) -> (u64, usize) {
    if bucket == "1d" {
        (86_400_000, 7)
    } else {
        (3_600_000, 24)
    }
}

const READINGS: &[(&str, &str)] = &[
    ("thermostat@1", "current_celsius"),
    ("thermostat@1", "current_temp"),
    ("energy_daily@1", "solar_kwh"),
    ("energy_daily@1", "consumption_kwh"),
    ("energy_daily@1", "grid_export_kwh"),
    ("energy_daily@1", "grid_import_kwh"),
    ("energy.summary@1", "grid_import_kwh"),
    ("energy@1", "kwh"),
    ("energy.kwh@1", "kwh"),
    ("energy@1", "energy_kwh"),
    ("power@1", "watts"),
    ("energy@1", "power_watts"),
    ("temperature@1", "celsius"),
    ("humidity@1", "percent"),
    ("illuminance@1", "lux"),
    ("co2@1", "level"),
    ("battery@1", "level"),
];

/// Returns `"1d"` for devices that only emit daily rollups (`energy_daily@1`), else `"1h"`.
pub fn default_bucket(thing: &ThingRecord) -> &'static str {
    let has_daily = thing.schemas_emitted.iter().any(|s| s == "energy_daily@1");
    let has_live = thing
        .schemas_emitted
        .iter()
        .any(|s| matches!(s.as_str(), "power@1" | "energy@1" | "energy.kwh@1"));
    if has_daily && !has_live { "1d" } else { "1h" }
}

pub fn supports_history(kind: DeviceKind, thing: &ThingRecord) -> bool {
    matches!(kind, DeviceKind::Thermostat | DeviceKind::Sensor)
        || thing.schemas_emitted.iter().any(|s| {
            matches!(
                s.as_str(),
                "power@1" | "energy@1" | "energy.kwh@1" | "energy.summary@1" | "energy_daily@1"
            )
        })
}

pub fn load(s: &mut State, path: String, bucket: &'static str) -> Vec<Effect> {
    if s.connection.is_demo() || !s.devices.expanded.contains(&path) {
        return Vec::new();
    }
    let Some(thing) = s.things.iter().find(|t| t.primary_path == path) else {
        return Vec::new();
    };
    let kind = super::view_for(s, thing).kind;
    let device_id = thing.thing_id.id.clone();
    s.detail_generation += 1;
    let generation = s.detail_generation;
    if kind == DeviceKind::Camera {
        s.snapshots.insert(
            path.clone(),
            Snapshot {
                generation,
                device_id: device_id.clone(),
                loading: true,
                loaded_at_ms: 0,
                image: None,
            },
        );
        return vec![Effect::LoadCameraSnapshot {
            path,
            device_id,
            generation,
        }];
    }
    if !supports_history(kind, thing) {
        return Vec::new();
    }
    let metric = READINGS.iter().find_map(|&(schema, field)| {
        s.latest_value(&path, schema)?
            .get(field)?
            .as_f64()
            .map(|_| field)
    });
    // Keep the last chart through a refresh, even when switching time ranges.
    let chart = s
        .statistics
        .remove(&path)
        .filter(|h| h.device_id == device_id && h.metric == metric)
        .and_then(|h| h.chart);
    s.statistics.insert(
        path.clone(),
        History {
            generation,
            bucket,
            metric,
            device_id,
            loading: true,
            failed: false,
            chart,
        },
    );
    vec![Effect::LoadStatistics {
        path,
        bucket,
        metric,
        generation,
    }]
}

impl State {
    pub(crate) fn finish_history(&mut self, generation: u64, reply: Result<Statistics, String>) {
        let path = match &reply {
            Ok(result) => &result.path,
            Err(path) => path,
        };
        let Some(history) = self.statistics.get_mut(path).filter(|h| h.generation == generation)
        else {
            return;
        };
        history.loading = false;
        history.failed = reply.is_err();
        if let Ok(result) = reply {
            history.chart = history.chart(result);
        }
    }
}

impl History {
    pub fn chart(&self, result: Statistics) -> Option<Chart> {
        if self.device_id != result.device_id || self.bucket != result.bucket {
            return None;
        }
        let series = result
            .series
            .into_iter()
            .filter(|s| !s.buckets.is_empty() && self.metric.is_none_or(|m| m == s.metric))
            .min_by_key(|s| {
                READINGS
                    .iter()
                    .position(|&(schema, field)| schema == s.schema_name && field == s.metric)
                    .unwrap_or(usize::MAX)
            })?;
        let (step, count) = resolution(self.bucket);
        let start = crate::approval_words::timestamp_ms(&result.from)?.div_ceil(step);
        let mut values = vec![None; count];
        let mut low = f64::INFINITY;
        let mut high = f64::NEG_INFINITY;
        let counter = series.buckets.iter().any(|b| b.delta.is_some());
        for b in series.buckets {
            let Some(time) = crate::approval_words::timestamp_ms(&b.start) else {
                continue;
            };
            let Some(index) = (time / step).checked_sub(start) else {
                continue;
            };
            if index >= count as u64 {
                continue;
            }
            let value = if counter {
                let Some(delta) = b.delta else { continue };
                delta
            } else {
                b.mean
            };
            values[index as usize] = Some(value);
            low = low.min(if counter { value } else { b.min });
            high = high.max(if counter { value } else { b.max });
        }
        if !low.is_finite() || !high.is_finite() {
            return None;
        }
        let total = counter.then(|| values.iter().flatten().sum());
        Some(Chart {
            bucket: self.bucket,
            metric: series.metric,
            values,
            low,
            high,
            total,
        })
    }
}
