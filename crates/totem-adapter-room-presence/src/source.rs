//! Pure conversion from one `ble.advertisement@1` bus payload to a room observation.
//!
//! The canonical payload published by `totem-adapter-ble` has `address`, `payload_hex`, an
//! optional `rssi` and an optional `source`. This module reads exactly those fields and adds two
//! optional extensions a room deployment benefits from:
//!
//! - `scanner`: the scanner that heard the advertisement. When absent, `source` is used, which
//!   is what an ESPHome Bluetooth Proxy bridge normally sets.
//! - `irk_tag` (or its alias `device_tag`): an opaque tag that an upstream source attached after
//!   resolving a rotating private address. This Adapter never resolves an IRK and never sees a
//!   key; it only matches the opaque tag it is handed.
//!
//! Everything here is a function from a JSON value to an optional value. It allocates, because
//! a bus payload is already owned JSON, but it performs no I/O and depends on no clock. The
//! shell supplies the monotonic second; the payload cannot move time.

use serde_json::Value;

use crate::config::{is_valid_source_id, normalize_address};
use crate::core::RoomObservation;

/// Rebuilds one room observation from a `ble.advertisement@1` payload.
///
/// Returns `None` when the payload names no scanner, carries no usable RSSI, or identifies no
/// device by either address or IRK tag. An advertisement that fails any check is dropped whole;
/// it never becomes a partial observation with a guessed field.
///
/// The RSSI must be a whole number in `-127..=20` dBm, the physical range of a Bluetooth
/// receiver. Values outside it are treated as corrupt rather than clamped, so a decoder bug in
/// an upstream source cannot pull a device toward a room with a fabricated "very strong" signal.
pub fn observation_from_bus_payload(payload: &Value, at_secs: u64) -> Option<RoomObservation> {
    let address = payload
        .get("address")
        .and_then(Value::as_str)
        .and_then(normalize_address);
    let irk_tag = payload
        .get("irk_tag")
        .or_else(|| payload.get("device_tag"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|tag| is_valid_source_id(tag))
        .map(str::to_ascii_lowercase);

    if address.is_none() && irk_tag.is_none() {
        return None;
    }

    let scanner = payload
        .get("scanner")
        .or_else(|| payload.get("source"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|scanner| is_valid_source_id(scanner))
        .map(str::to_ascii_lowercase)?;

    let rssi = payload.get("rssi")?.as_i64()?;
    let rssi_dbm = i16::try_from(rssi).ok()?;
    if !(-127..=20).contains(&rssi_dbm) {
        return None;
    }

    Some(RoomObservation {
        address,
        irk_tag,
        scanner,
        rssi_dbm,
        at_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_the_canonical_payload_shape() {
        let payload = json!({
            "address": "AA:BB:CC:DD:EE:01",
            "payload_hex": "020106",
            "rssi": -61,
            "source": "esphome-proxy"
        });
        let observation = observation_from_bus_payload(&payload, 7).expect("parses");
        assert_eq!(observation.address.as_deref(), Some("aabbccddee01"));
        assert_eq!(observation.scanner, "esphome-proxy");
        assert_eq!(observation.rssi_dbm, -61);
        assert_eq!(observation.at_secs, 7);
    }

    #[test]
    fn a_scanner_field_wins_over_source() {
        let payload = json!({
            "address": "aabbccddee01",
            "rssi": -55,
            "source": "proxy",
            "scanner": "scanner-kitchen"
        });
        assert_eq!(
            observation_from_bus_payload(&payload, 1)
                .expect("parses")
                .scanner,
            "scanner-kitchen"
        );
    }

    #[test]
    fn an_irk_tag_can_replace_the_address() {
        let payload = json!({
            "address": "010203040506",
            "irk_tag": "TAG-7",
            "rssi": -55,
            "scanner": "scanner-kitchen"
        });
        let observation = observation_from_bus_payload(&payload, 1).expect("parses");
        assert_eq!(observation.irk_tag.as_deref(), Some("tag-7"));
    }

    #[test]
    fn malformed_payloads_are_dropped_whole() {
        for payload in [
            json!({}),
            json!({ "rssi": -60, "source": "proxy" }),
            json!({ "address": "aabbccddee01", "source": "proxy" }),
            json!({ "address": "aabbccddee01", "rssi": "strong", "source": "proxy" }),
            json!({ "address": "aabbccddee01", "rssi": -200, "source": "proxy" }),
            json!({ "address": "aabbccddee01", "rssi": 30, "source": "proxy" }),
            json!({ "address": "not-an-address", "rssi": -60, "source": "proxy" }),
            json!({ "address": "aabbccddee01", "rssi": -60, "source": "bad source!" }),
        ] {
            assert!(
                observation_from_bus_payload(&payload, 1).is_none(),
                "{payload} must be refused"
            );
        }
    }
}
