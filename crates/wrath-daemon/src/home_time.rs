//! The home's one time zone, as the hub tells the app and the command line, and the times the
//! routines engine keeps across restarts.
//!
//! The zone is published as a retained `home.time_zone@1` fact at `/system/time-zone`:
//! its name, its offset now, and every offset it used over the past year and the next two
//! days. The app and `wrath` read days and times in it from that, with no zone database of
//! their own, so a day header and a routine's "7 AM" always mean the same day and hour.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{offset_changes, HomeZone, ScheduleMarks};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Event, Grant,
    GrantEffect, GrantTarget, Origin, Path as WrathPath, PrincipalId, PrincipalKind,
    SandboxCapability, Schema, SchemaName, SchemaPattern, SubscriberClass,
};

/// Where the home's time zone is published.
pub const HOME_TIME_ZONE_PATH: &str = "/system/time-zone";

/// Schema of the home's time zone fact.
pub const HOME_TIME_ZONE_SCHEMA: &str = "home.time_zone@1";

/// How far back the published offsets reach: activity is kept for at most a year.
const OFFSETS_BACK_DAYS: i64 = 400;

/// How far ahead they reach, so the app reads "today" right until the hub publishes again.
const OFFSETS_AHEAD_DAYS: i64 = 2;

/// How often the hub publishes the zone again, so the offsets ahead stay ahead.
const REPUBLISH_EVERY: Duration = Duration::from_secs(6 * 3600);

/// The `home.time_zone@1` payload for `zone` at `now`.
pub fn time_zone_payload(zone: &HomeZone, now: DateTime<Utc>) -> Value {
    let offsets: Vec<Value> = offset_changes(
        zone,
        now - chrono::Duration::days(OFFSETS_BACK_DAYS),
        now + chrono::Duration::days(OFFSETS_AHEAD_DAYS),
    )
    .into_iter()
    .map(|(from, minutes)| json!({ "from": from, "minutes": minutes }))
    .collect();
    json!({
        "name": zone.name(),
        "offset_minutes": zone.offset_minutes_at(now),
        "offsets": offsets,
    })
}

/// The zone in words for `wrath status`: `Europe/Amsterdam (UTC+01:00)`.
pub fn time_zone_words(name: Option<&str>, offset_minutes: i32) -> String {
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let minutes = offset_minutes.unsigned_abs();
    let offset = format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60);
    match name {
        Some(name) => format!("{name} ({offset})"),
        None => format!("This computer's ({offset})"),
    }
}

/// Publishes the home's time zone (see the module docs).
pub struct HomeTimeZoneAdapter {
    manifest: AdapterManifest,
    zone: HomeZone,
}

impl HomeTimeZoneAdapter {
    /// Principal the publisher runs as.
    pub const PRINCIPAL: &'static str = "/adapters/home-time";

    /// A publisher for `zone`.
    pub fn new(zone: HomeZone) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(Self::PRINCIPAL)?;
        let schema = SchemaName::parse(HOME_TIME_ZONE_SCHEMA)?;
        let manifest = AdapterManifest {
            name: "wrath-home-time".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: WrathPath::new(HOME_TIME_ZONE_PATH)?,
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(WrathPath::new("/system/bus")?),
                    SchemaPattern::Exact(schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::Emit,
                    GrantTarget::ExactPath(WrathPath::new(HOME_TIME_ZONE_PATH)?),
                    SchemaPattern::Exact(schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Ok(Self { manifest, zone })
    }
}

#[async_trait]
impl Adapter for HomeTimeZoneAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let schema = SchemaName::parse(HOME_TIME_ZONE_SCHEMA)?;
        ctx.register_schema(
            Schema::new(
                schema.clone(),
                json!({
                    "type": "object",
                    "required": ["offset_minutes", "offsets"],
                    "properties": {
                        "name": { "type": ["string", "null"] },
                        "offset_minutes": { "type": "integer" },
                        "offsets": { "type": "array" }
                    }
                }),
            )
            .with_retained(true)
            .with_description("The home's time zone: routines, weekdays and day headers are read in it"),
        )?;
        let path = WrathPath::new(HOME_TIME_ZONE_PATH)?;
        let thing = match ctx.register_thing(path.clone(), vec![schema.clone()], Vec::new()) {
            Ok(thing) => thing,
            Err(CoreError::PathAlreadyMounted(_)) => {
                let token = ctx.mint_stream_token(GrantTarget::ExactPath(path.clone()), SchemaPattern::Any, 30)?;
                ctx.open_session(&token)?
                    .resolve_path(&path)
                    .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?
            }
            Err(err) => return Err(err),
        };
        let mut every = tokio::time::interval(REPUBLISH_EVERY);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = every.tick() => {
                    let fact = Event::fact(
                        thing,
                        path.clone(),
                        schema.clone(),
                        time_zone_payload(&self.zone, Utc::now()),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    if let Err(err) = ctx.emit(fact) {
                        tracing::warn!(error = %err, "the home's time zone could not be published");
                    }
                }
            }
        }
    }
}

/// The file the routines engine keeps its handled times in (see [`ScheduleMarks`]).
pub fn routine_times_file(data_dir: &FsPath) -> PathBuf {
    data_dir.join("routine-times.json")
}

/// Reads the kept times; `None` when there are none or they cannot be read (then no time
/// counts as missed, and the file is written afresh).
pub fn load_routine_times(file: &FsPath) -> Option<ScheduleMarks> {
    let raw = std::fs::read(file).ok()?;
    match serde_json::from_slice(&raw) {
        Ok(marks) => Some(marks),
        Err(err) => {
            tracing::warn!(error = %err, "the times routines last ran could not be read, so none counts as missed this time");
            None
        }
    }
}

/// Writes the kept times whole, through a file beside it, so a stop mid-write keeps the old.
pub fn save_routine_times(file: &FsPath, marks: &ScheduleMarks) -> Result<(), String> {
    let body = serde_json::to_vec_pretty(marks).map_err(|err| err.to_string())?;
    crate::managed::write_private(file, &body).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn the_zone_is_said_with_its_offset() {
        assert_eq!(time_zone_words(Some("Europe/Amsterdam"), 60), "Europe/Amsterdam (UTC+01:00)");
        assert_eq!(time_zone_words(Some("Asia/Kolkata"), 330), "Asia/Kolkata (UTC+05:30)");
        assert_eq!(time_zone_words(Some("America/St_Johns"), -210), "America/St_Johns (UTC-03:30)");
        assert_eq!(time_zone_words(None, 0), "This computer's (UTC+00:00)");
    }

    #[test]
    fn the_published_zone_carries_a_years_clock_changes() {
        let zone = HomeZone::named("Europe/Amsterdam").unwrap();
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        let payload = time_zone_payload(&zone, now);
        assert_eq!(payload["name"], json!("Europe/Amsterdam"));
        assert_eq!(payload["offset_minutes"], json!(60));
        let offsets = payload["offsets"].as_array().unwrap();
        let minutes: Vec<i64> = offsets.iter().map(|o| o["minutes"].as_i64().unwrap()).collect();
        // From early November 2025 (+1), through March (+2) and October (+1) 2026.
        assert_eq!(minutes, vec![60, 120, 60]);
    }

    #[test]
    fn kept_times_survive_a_restart_and_a_broken_file_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let file = routine_times_file(dir.path());
        assert_eq!(load_routine_times(&file), None);
        let mut marks = ScheduleMarks::default();
        marks.claim("flow-porch", Utc.with_ymd_and_hms(2026, 12, 5, 7, 0, 9).unwrap());
        save_routine_times(&file, &marks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = || file.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(), 0o600);
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            save_routine_times(&file, &marks).unwrap();
            assert_eq!(mode(), 0o600);
        }
        assert_eq!(load_routine_times(&file), Some(marks));
        std::fs::write(&file, "{ not json").unwrap();
        assert_eq!(load_routine_times(&file), None);
    }
}
