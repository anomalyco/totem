//! The home's time zone, as the hub publishes it (`home.time_zone@1` at `/system/time-zone`),
//! so `totem` says times and days the way the hub reads them for routines, whichever computer
//! it runs on.

use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use totem_client::{SseMessage, TotemClient};
use totem_protocol::EventStreamQuery;

/// Where the hub publishes the home's time zone.
pub const TIME_ZONE_PATH: &str = "/system/time-zone";

/// How long `totem` waits for a hub to answer before using this computer's time zone.
const ASK_FOR: Duration = Duration::from_secs(2);

/// Once the hub has answered, how long its kept time zone takes to follow. It is sent right
/// behind the answer, so a hub that sends nothing in this time has none to send.
const KEPT_FOLLOWS_IN: Duration = Duration::from_millis(500);

/// The home's time zone: its name and the offsets it used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeTime {
    /// `Europe/Amsterdam`, or `None` when the hub uses its computer's zone by no name.
    pub name: Option<String>,
    /// Minutes east of UTC now.
    pub offset_minutes: i32,
    /// From when each offset was used, oldest first.
    pub offsets: Vec<(DateTime<Utc>, i32)>,
}

impl HomeTime {
    /// Reads a `home.time_zone@1` payload.
    pub fn from_payload(payload: &Value) -> Option<Self> {
        let offset_minutes = i32::try_from(payload.get("offset_minutes")?.as_i64()?).ok()?;
        let mut offsets: Vec<(DateTime<Utc>, i32)> = payload
            .get("offsets")
            .and_then(Value::as_array)
            .map(|all| {
                all.iter()
                    .filter_map(|o| {
                        let from = DateTime::parse_from_rfc3339(o.get("from")?.as_str()?).ok()?.to_utc();
                        Some((from, i32::try_from(o.get("minutes")?.as_i64()?).ok()?))
                    })
                    .collect()
            })
            .unwrap_or_default();
        offsets.sort_by_key(|(from, _)| *from);
        Some(Self {
            name: payload.get("name").and_then(Value::as_str).map(str::to_owned),
            offset_minutes,
            offsets,
        })
    }

    /// Minutes east of UTC at `at`: the offset in use then, else the one now.
    pub fn offset_at(&self, at: DateTime<Utc>) -> i32 {
        self.offsets
            .iter()
            .rev()
            .find(|(from, _)| *from <= at)
            .map_or(self.offset_minutes, |(_, minutes)| *minutes)
    }

    /// The home's wall-clock time at `at`.
    pub fn local(&self, at: DateTime<Utc>) -> NaiveDateTime {
        (at + chrono::Duration::minutes(i64::from(self.offset_at(at)))).naive_utc()
    }

    /// The zone in words: `Europe/Amsterdam (UTC+01:00)`.
    pub fn words(&self) -> String {
        let sign = if self.offset_minutes < 0 { '-' } else { '+' };
        let minutes = self.offset_minutes.unsigned_abs();
        let offset = format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60);
        match &self.name {
            Some(name) => format!("{name} ({offset})"),
            None => format!("The hub computer's ({offset})"),
        }
    }
}

/// The home's time zone as the hub publishes it, or `None` from a hub that does not (or does
/// not let this access token see it).
pub async fn fetch(client: &TotemClient) -> Option<HomeTime> {
    let query = EventStreamQuery {
        path_glob: Some(TIME_ZONE_PATH.to_owned()),
        schema: Some("home.time_zone@1".to_owned()),
        delivery: Some("latest".to_owned()),
        capacity: None,
        include_retained: Some(true),
    };
    let mut stream = tokio::time::timeout(ASK_FOR, client.watch_events(&query)).await.ok()?.ok()?;
    let mut wait = ASK_FOR;
    loop {
        let message = tokio::time::timeout(wait, stream.next_message()).await.ok()??;
        match message.ok()? {
            SseMessage::Event(frame) => return HomeTime::from_payload(&frame.event.payload),
            SseMessage::Control(_) => wait = KEPT_FOLLOWS_IN,
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    #[test]
    fn a_time_reads_in_the_offset_used_then() {
        let home = HomeTime::from_payload(&json!({
            "name": "Europe/Amsterdam",
            "offset_minutes": 60,
            "offsets": [
                { "from": "2025-11-01T00:00:00Z", "minutes": 60 },
                { "from": "2026-03-29T01:00:00Z", "minutes": 120 },
                { "from": "2026-10-25T01:00:00Z", "minutes": 60 }
            ]
        }))
        .unwrap();
        assert_eq!(home.words(), "Europe/Amsterdam (UTC+01:00)");
        let summer = Utc.with_ymd_and_hms(2026, 7, 1, 22, 30, 0).unwrap();
        assert_eq!(home.local(summer).to_string(), "2026-07-02 00:30:00");
        let winter = Utc.with_ymd_and_hms(2026, 12, 5, 22, 30, 0).unwrap();
        assert_eq!(home.local(winter).to_string(), "2026-12-05 23:30:00");
        assert!(HomeTime::from_payload(&json!({ "name": "x" })).is_none());
    }
}
