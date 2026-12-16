//! Clean-room Lutron Caseta LEAP (JSON-over-TLS TCP port 8081) wire types.
//!
//! Models the newline-delimited LEAP envelope (`CommuniqueType`, `Header`, `Body`)
//! and resource/status payloads for areas, devices, zones, occupancy groups,
//! zone command processors (`GoToLevel`), and keepalive pings.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::traits::UnitFloat;
use wrath_adapter_sdk::{SdkError, SdkResult};

/// Standard TCP port for Lutron Caseta LEAP over mutual TLS.
pub const DEFAULT_LEAP_PORT: u16 = 8081;

pub const AREA_URL: &str = "/area";
pub const DEVICE_URL: &str = "/device";
pub const ZONE_URL: &str = "/zone";
pub const OCCUPANCY_GROUP_URL: &str = "/occupancygroup";
pub const ZONE_STATUS_URL: &str = "/zone/status";
pub const OCCUPANCY_GROUP_STATUS_URL: &str = "/occupancygroup/status";
pub const PING_URL: &str = "/server/1/status/ping";

/// LEAP envelope message discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommuniqueType {
    ReadRequest,
    CreateRequest,
    SubscribeRequest,
    UpdateRequest,
    DeleteRequest,
    ReadResponse,
    CreateResponse,
    SubscribeResponse,
    UpdateResponse,
    ExceptionResponse,
}

/// LEAP message header carrying target URL, correlation tag, and status metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeapHeader {
    #[serde(rename = "Url")]
    pub url: String,
    #[serde(rename = "ClientTag", default, skip_serializing_if = "Option::is_none")]
    pub client_tag: Option<String>,
    #[serde(rename = "StatusCode", default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    #[serde(
        rename = "MessageBodyType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub message_body_type: Option<String>,
}

impl LeapHeader {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            client_tag: None,
            status_code: None,
            message_body_type: None,
        }
    }

    pub fn is_ok(&self) -> bool {
        self.status_code
            .as_deref()
            .is_none_or(|code| code.starts_with('2'))
    }
}

/// Complete newline-delimited LEAP JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeapMessage {
    #[serde(rename = "CommuniqueType")]
    pub communique_type: CommuniqueType,
    #[serde(rename = "Header")]
    pub header: LeapHeader,
    #[serde(rename = "Body", default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

impl LeapMessage {
    pub fn read_request(url: impl Into<String>) -> Self {
        Self {
            communique_type: CommuniqueType::ReadRequest,
            header: LeapHeader::new(url),
            body: None,
        }
    }

    pub fn subscribe_request(url: impl Into<String>) -> Self {
        Self {
            communique_type: CommuniqueType::SubscribeRequest,
            header: LeapHeader::new(url),
            body: None,
        }
    }

    pub fn create_request(url: impl Into<String>, body: Value) -> Self {
        Self {
            communique_type: CommuniqueType::CreateRequest,
            header: LeapHeader::new(url),
            body: Some(body),
        }
    }

    /// Builds a `CreateRequest` targeting `/zone/<id>/commandprocessor` with `GoToLevel` (`0..=100`).
    pub fn go_to_level(zone_id: &str, level: u8) -> Self {
        let clamped = level.min(100);
        Self::create_request(
            format!("/zone/{zone_id}/commandprocessor"),
            json!({
                "Command": {
                    "CommandType": "GoToLevel",
                    "Parameter": [
                        { "Type": "Level", "Value": clamped }
                    ]
                }
            }),
        )
    }

    /// Builds a keepalive `ReadRequest` targeting `/server/1/status/ping`.
    pub fn ping_request() -> Self {
        Self::read_request(PING_URL)
    }

    pub fn to_value(&self) -> SdkResult<Value> {
        Ok(serde_json::to_value(self)?)
    }

    pub fn from_value(val: Value) -> SdkResult<Self> {
        Ok(serde_json::from_value(val)?)
    }

    /// Validates that a LEAP response is not an exception or non-2xx status.
    pub fn check_status(&self) -> SdkResult<()> {
        if self.communique_type == CommuniqueType::ExceptionResponse || !self.header.is_ok() {
            let status = self
                .header
                .status_code
                .as_deref()
                .unwrap_or("exception");
            return Err(SdkError::handler(
                "leap_error",
                format!("LEAP request to '{}' failed: {status}", self.header.url),
            ));
        }
        Ok(())
    }

    pub fn parse_body<T: for<'de> Deserialize<'de>>(&self) -> SdkResult<T> {
        let body = self.body.clone().unwrap_or(Value::Object(Default::default()));
        Ok(serde_json::from_value(body)?)
    }
}

/// LEAP hypermedia reference object (`{ "href": "/zone/1" }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Href {
    pub href: String,
}

impl Href {
    pub fn new(href: impl Into<String>) -> Self {
        Self { href: href.into() }
    }

    /// Extracts the trailing non-empty segment from an href such as `"/zone/1"` -> `Some("1")`.
    pub fn id(&self) -> Option<&str> {
        self.href
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|seg| !seg.is_empty())
    }
}

/// LEAP `/area` resource item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeapArea {
    pub href: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "AssociatedZones", default)]
    pub associated_zones: Vec<Href>,
    #[serde(rename = "AssociatedOccupancyGroups", default)]
    pub associated_occupancy_groups: Vec<Href>,
}

/// LEAP `/device` resource item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeapDevice {
    pub href: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "DeviceType", default)]
    pub device_type: Option<String>,
    #[serde(rename = "LocalZones", default)]
    pub local_zones: Vec<Href>,
    #[serde(rename = "AssociatedArea", default)]
    pub associated_area: Option<Href>,
}

/// LEAP `/zone` resource item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeapZone {
    pub href: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "ControlType", default)]
    pub control_type: Option<String>,
    #[serde(rename = "AssociatedArea", default)]
    pub associated_area: Option<Href>,
}

/// Deserializes a LEAP list of references where each item may be either a flat
/// `{"href": "..."}` or a wrapper object like `{"Area": {"href": "..."}}` /
/// `{"OccupancySensor": {"href": "..."}}` (as emitted by Lutron SmartBridge 2 firmware).
fn deserialize_href_list<'de, D>(deserializer: D) -> Result<Vec<Href>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items: Vec<Value> = Vec::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Some(href) = item.get("href").and_then(Value::as_str) {
            out.push(Href::new(href));
        } else if let Some(obj) = item.as_object() {
            for val in obj.values() {
                if let Some(href) = val.get("href").and_then(Value::as_str) {
                    out.push(Href::new(href));
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// LEAP `/occupancygroup` resource item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeapOccupancyGroup {
    pub href: String,
    #[serde(rename = "Name", default)]
    pub name: Option<String>,
    #[serde(
        rename = "AssociatedAreas",
        default,
        deserialize_with = "deserialize_href_list"
    )]
    pub associated_areas: Vec<Href>,
    #[serde(
        rename = "AssociatedSensors",
        default,
        deserialize_with = "deserialize_href_list"
    )]
    pub associated_sensors: Vec<Href>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AreasBody {
    #[serde(rename = "Areas", default)]
    pub areas: Vec<LeapArea>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DevicesBody {
    #[serde(rename = "Devices", default)]
    pub devices: Vec<LeapDevice>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ZonesBody {
    #[serde(rename = "Zones", default)]
    pub zones: Vec<LeapZone>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OccupancyGroupsBody {
    #[serde(rename = "OccupancyGroups", default)]
    pub occupancy_groups: Vec<LeapOccupancyGroup>,
}

/// Normalized capability classification for a mounted LEAP zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneKind {
    Dimmer,
    Switch,
}

impl ZoneKind {
    /// Classifies a zone from its `ControlType` and associated `DeviceType`.
    pub fn classify(control_type: Option<&str>, device_type: Option<&str>) -> Self {
        if let Some(ct) = control_type {
            let lower = ct.to_ascii_lowercase();
            if lower.contains("dim") {
                return Self::Dimmer;
            }
            if lower.contains("switch") {
                return Self::Switch;
            }
        }
        if let Some(dt) = device_type {
            let lower = dt.to_ascii_lowercase();
            if lower.contains("dimmer") || lower.contains("fanspeed") {
                return Self::Dimmer;
            }
            if lower.contains("switch") {
                return Self::Switch;
            }
        }
        Self::Switch
    }
}

/// LEAP zone status object pushed on `/zone/status` or returned by command replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneStatus {
    #[serde(rename = "Zone")]
    pub zone: Href,
    #[serde(rename = "Level", default)]
    pub level: Option<u8>,
    #[serde(rename = "SwitchedLevel", default)]
    pub switched_level: Option<String>,
}

/// The numeric reading takes precedence when a bridge sends both forms.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ZoneLevel {
    On,
    Off,
    Dimmed(UnitFloat),
}

impl ZoneLevel {
    pub(crate) fn from_percent(level: u8) -> Self {
        Self::Dimmed(UnitFloat::from_percent(f64::from(level)))
    }

    pub(crate) fn requested(level: f64) -> Option<Self> {
        UnitFloat::try_new(level).map(Self::Dimmed)
    }

    pub(crate) fn normalized(self) -> UnitFloat {
        match self {
            Self::On => UnitFloat::from_percent(100.0),
            Self::Off => UnitFloat::from_percent(0.0),
            Self::Dimmed(level) => level,
        }
    }
}

impl ZoneStatus {
    pub(crate) fn reading(&self) -> Option<ZoneLevel> {
        if let Some(level) = self.level {
            return Some(ZoneLevel::from_percent(level));
        }
        match self.switched_level.as_deref()? {
            s if s.eq_ignore_ascii_case("On") => Some(ZoneLevel::On),
            s if s.eq_ignore_ascii_case("Off") => Some(ZoneLevel::Off),
            _ => None,
        }
    }

    /// Converts a numeric or switched LEAP reading into a normalized level.
    pub fn normalized_level(&self) -> Option<f64> {
        self.reading().map(|value| value.normalized().as_f64())
    }

    /// Derives binary power state from the same reading used for brightness.
    pub fn is_on(&self) -> Option<bool> {
        self.normalized_level().map(|level| level > 0.0)
    }
}

/// LEAP occupancy status enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OccupancyStatus {
    Occupied,
    Unoccupied,
    Unknown,
    #[serde(other)]
    Other,
}

/// LEAP occupancy group status object pushed on `/occupancygroup/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OccupancyGroupStatus {
    #[serde(rename = "OccupancyGroup")]
    pub occupancy_group: Href,
    #[serde(rename = "OccupancyStatus")]
    pub occupancy_status: OccupancyStatus,
}

/// Per-item envelopes: a malformed entry is dropped on its own, never the whole frame.
#[derive(Debug, Clone, Default, Deserialize)]
struct ZoneStatusEnvelope {
    #[serde(rename = "ZoneStatus", default)]
    single: Option<Value>,
    #[serde(rename = "ZoneStatuses", default)]
    many: Vec<Value>,
}

/// Per-item envelopes: a malformed entry is dropped on its own, never the whole frame.
#[derive(Debug, Clone, Default, Deserialize)]
struct OccupancyStatusEnvelope {
    #[serde(rename = "OccupancyGroupStatus", default)]
    single: Option<Value>,
    #[serde(rename = "OccupancyGroupStatuses", default)]
    many: Vec<Value>,
}

/// Extracts all `ZoneStatus` records from either singular or plural LEAP bodies.
///
/// Every entry is decoded on its own, so one malformed status in a frame of forty still yields
/// the thirty-nine good ones instead of dropping the frame.
pub fn extract_zone_statuses(body: Option<&Value>) -> Vec<ZoneStatus> {
    let Some(val) = body else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_value::<ZoneStatusEnvelope>(val.clone()) else {
        return Vec::new();
    };
    let mut out: Vec<ZoneStatus> = parsed
        .many
        .into_iter()
        .filter_map(|item| serde_json::from_value::<ZoneStatus>(item).ok())
        .collect();
    if let Some(single) = parsed.single {
        if let Ok(status) = serde_json::from_value::<ZoneStatus>(single) {
            out.push(status);
        }
    }
    out
}

/// Extracts all `OccupancyGroupStatus` records from either singular or plural LEAP bodies.
///
/// Every entry is decoded on its own, so one malformed status does not drop the whole frame.
pub fn extract_occupancy_statuses(body: Option<&Value>) -> Vec<OccupancyGroupStatus> {
    let Some(val) = body else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_value::<OccupancyStatusEnvelope>(val.clone()) else {
        return Vec::new();
    };
    let mut out: Vec<OccupancyGroupStatus> = parsed
        .many
        .into_iter()
        .filter_map(|item| serde_json::from_value::<OccupancyGroupStatus>(item).ok())
        .collect();
    if let Some(single) = parsed.single {
        if let Ok(status) = serde_json::from_value::<OccupancyGroupStatus>(single) {
            out.push(status);
        }
    }
    out
}

/// Extracts a clean path-safe identifier from a LEAP resource `href`.
pub fn href_id(href: &str) -> Option<&str> {
    href.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|seg| !seg.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_malformed_zone_status_does_not_drop_the_frame() {
        let body = serde_json::json!({
            "ZoneStatuses": [
                { "Zone": { "href": "/zone/1" }, "Level": 10 },
                { "Level": 20 },
                { "Zone": { "href": "/zone/3" }, "Level": 30 }
            ]
        });
        let statuses = extract_zone_statuses(Some(&body));
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].zone.href, "/zone/1");
        assert_eq!(statuses[1].zone.href, "/zone/3");
    }

    #[test]
    fn a_malformed_singular_zone_status_is_dropped_alone() {
        let body = serde_json::json!({
            "ZoneStatus": { "Level": 10 },
            "ZoneStatuses": [{ "Zone": { "href": "/zone/1" }, "Level": 10 }]
        });
        let statuses = extract_zone_statuses(Some(&body));
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].zone.href, "/zone/1");
    }

    #[test]
    fn one_malformed_occupancy_status_does_not_drop_the_frame() {
        let body = serde_json::json!({
            "OccupancyGroupStatuses": [
                { "OccupancyGroup": { "href": "/occupancygroup/1" }, "OccupancyStatus": "Occupied" },
                { "OccupancyGroup": { "href": "/occupancygroup/2" } },
                {
                    "OccupancyGroup": { "href": "/occupancygroup/3" },
                    "OccupancyStatus": "Unoccupied"
                }
            ]
        });
        let statuses = extract_occupancy_statuses(Some(&body));
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].occupancy_group.href, "/occupancygroup/1");
        assert_eq!(statuses[1].occupancy_group.href, "/occupancygroup/3");
    }

    #[test]
    fn a_malformed_singular_occupancy_status_is_dropped_alone() {
        let body = serde_json::json!({
            "OccupancyGroupStatus": { "OccupancyStatus": "Occupied" },
            "OccupancyGroupStatuses": [
                { "OccupancyGroup": { "href": "/occupancygroup/1" }, "OccupancyStatus": "Occupied" }
            ]
        });
        let statuses = extract_occupancy_statuses(Some(&body));
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].occupancy_group.href, "/occupancygroup/1");
    }

    #[test]
    fn zone_levels_round_trip_every_percent_and_prefer_numeric_reports() {
        for pct in 0..=100 {
            let level = ZoneLevel::from_percent(pct).normalized();
            assert_eq!(level.to_percent_u8(), pct);
            assert_eq!(
                ZoneLevel::requested(level.as_f64()),
                Some(ZoneLevel::Dimmed(level))
            );
        }
        let mut status: ZoneStatus = serde_json::from_value(json!({
            "Zone": {"href": "/zone/1"}, "Level": 0, "SwitchedLevel": "ON"
        }))
        .unwrap();
        assert_eq!(status.is_on(), Some(false));
        status.level = None;
        assert_eq!(status.reading(), Some(ZoneLevel::On));
        status.switched_level = Some("off".into());
        assert_eq!(status.reading(), Some(ZoneLevel::Off));
        status.switched_level = Some("unknown".into());
        assert_eq!(status.reading(), None);
    }

    #[test]
    fn well_formed_frames_keep_their_order_and_both_shapes() {
        let body = serde_json::json!({
            "ZoneStatus": { "Zone": { "href": "/zone/2" }, "SwitchedLevel": "On" },
            "ZoneStatuses": [{ "Zone": { "href": "/zone/1" }, "Level": 55 }]
        });
        let statuses = extract_zone_statuses(Some(&body));
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].zone.href, "/zone/1");
        assert_eq!(statuses[0].normalized_level(), Some(0.55));
        assert_eq!(statuses[1].zone.href, "/zone/2");
        assert_eq!(statuses[1].is_on(), Some(true));

        for empty in [
            None,
            Some(serde_json::json!({})),
            Some(serde_json::json!(7)),
        ] {
            assert!(extract_zone_statuses(empty.as_ref()).is_empty());
            assert!(extract_occupancy_statuses(empty.as_ref()).is_empty());
        }
    }
}
