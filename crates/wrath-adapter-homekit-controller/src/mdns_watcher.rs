//! Pure-functional `_hap._tcp` mDNS TXT record parsing and configuration-number
//! (`c#`) bump detection.
//!
//! Everything in this module is a **pure function over bytes or key/value pairs**:
//! no socket is opened, no clock is read and no global state is touched, so the
//! whole decision "should the Controller refresh its accessory database?" is
//! deterministic and directly unit-testable. The transport that feeds it (an mDNS
//! listener, a discovery Adapter, an operator) lives outside this crate.
//!
//! # Why `c#` matters
//!
//! HAP R2 Section 6.4.1 (Table 6-7) requires an accessory to increment the
//! configuration number (`c#`) in its `_hap._tcp` TXT record whenever its accessory
//! database changes — a service was added, removed or reconfigured. A controller that
//! ignores `c#` keeps projecting the stale `GET /accessories` snapshot forever, so a
//! newly added lock or a removed sensor stays invisible (or stays visible after it is
//! gone). Detecting the bump is therefore the trigger for
//! [`crate::HomeKitControllerAdapter::request_reverify`], which drops the encrypted
//! session, re-runs Pair-Verify against the pinned `AccessoryLTPK`, re-reads
//! `GET /accessories`, re-mounts the projected Things and re-sends every `ev: true`
//! subscription.
//!
//! # Security posture
//!
//! - Nothing here trusts the advertisement beyond "it parsed". A `c#` bump only ever
//!   *asks* the runner to re-verify; the re-verify itself re-runs full Pair-Verify
//!   against the adapter-owned pinned `AccessoryLTPK` and validates the target against
//!   the strictly local egress policy before any socket is opened, so a spoofed mDNS
//!   packet can at worst cause one extra re-verify — never a pairing or a credential
//!   leak.
//! - Every field is length- and range-bounded ([`MAX_TXT_RDATA_BYTES`],
//!   [`MAX_DEVICE_ID_LEN`], [`MAX_MODEL_LEN`], [`MAX_TXT_KEYS`]), so a hostile
//!   advertisement cannot grow the Controller's memory.
//! - An unknown or unparsable `c#` is reported as an error rather than being coerced
//!   to `0`, because `0` would look like a legitimate decrease and silently suppress a
//!   refresh.
//!
//! Sources: Apple HomeKit Accessory Protocol Specification, Non-Commercial Version,
//! Release R2 (2019-07-26), Section 6.4.1 Table 6-7 —
//! <https://developer.apple.com/homekit/specification/>; RFC 6762 (Multicast DNS) and
//! RFC 6763 (DNS-Based Service Discovery) Section 6.1 (TXT record wire format) —
//! <https://www.rfc-editor.org/rfc/rfc6763#section-6.1>.

use std::collections::BTreeMap;

use thiserror::Error;

/// DNS-SD service type every HAP-IP accessory advertises (HAP R2 Section 6.4).
pub const HAP_MDNS_SERVICE_TYPE: &str = "_hap._tcp.local.";

/// Maximum accepted TXT record RDATA length in bytes.
///
/// RFC 6763 Section 6.1 caps a TXT record at 65535 bytes; a real HAP advertisement is
/// well under 1 KiB, so this bound stops a hostile packet from being parsed at all.
pub const MAX_TXT_RDATA_BYTES: usize = 4096;

/// Maximum number of `key=value` entries accepted from one TXT record.
pub const MAX_TXT_KEYS: usize = 32;

/// Maximum length of a single `key=value` entry (RFC 1035 character-string limit).
pub const MAX_TXT_ENTRY_BYTES: usize = 255;

/// Maximum accepted HAP Device ID (`id`) length.
pub const MAX_DEVICE_ID_LEN: usize = 64;

/// Maximum accepted model name (`md`) length.
pub const MAX_MODEL_LEN: usize = 64;

/// Maximum accepted protocol version (`pv`) length.
pub const MAX_PROTOCOL_VERSION_LEN: usize = 16;

/// HAP R2 pins the configuration number to `1..=65535`; `0` is not a valid `c#`.
pub const MAX_CONFIG_NUMBER: u32 = 65_535;

/// Maximum number of distinct accessories tracked by one [`ConfigNumberWatcher`].
///
/// Mirrors [`crate::store::MAX_PAIRED_ACCESSORIES`] so an attacker flooding the LAN
/// with distinct device IDs cannot grow the watcher's map without bound.
pub const MAX_TRACKED_ACCESSORIES: usize = 64;

/// Errors produced while parsing a `_hap._tcp` TXT record.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MdnsError {
    #[error("TXT record rdata is {len} bytes, exceeding the {MAX_TXT_RDATA_BYTES} byte cap")]
    RdataTooLarge { len: usize },

    #[error("TXT record carries {len} entries, exceeding the {MAX_TXT_KEYS} entry cap")]
    TooManyKeys { len: usize },

    #[error(
        "TXT entry of {len} bytes exceeds the {MAX_TXT_ENTRY_BYTES} byte character-string limit"
    )]
    EntryTooLarge { len: usize },

    #[error("TXT record is malformed: {0}")]
    Malformed(String),

    #[error("TXT record is missing the required HAP key '{0}'")]
    MissingKey(&'static str),

    #[error("TXT key '{key}' has an invalid value: {detail}")]
    InvalidValue { key: &'static str, detail: String },
}

/// One parsed `_hap._tcp` TXT record (HAP R2 Section 6.4.1, Table 6-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HapTxtRecord {
    /// `id` — HAP Device ID (`XX:XX:XX:XX:XX:XX`).
    pub device_id: String,
    /// `c#` — configuration number, `1..=65535`.
    pub config_number: u32,
    /// `s#` — state number (must be `1` for HAP-IP; retained for diagnostics).
    pub state_number: u32,
    /// `sf` — status flags; `1` means "not paired / discoverable".
    pub status_flags: u8,
    /// `ci` — accessory category identifier.
    pub category_id: u16,
    /// `ff` — feature flags.
    pub feature_flags: u8,
    /// `md` — model name.
    pub model: String,
    /// `pv` — HAP protocol version (`"1.1"`).
    pub protocol_version: String,
    /// Every other `key=value` pair, kept verbatim for diagnostics.
    pub extra: BTreeMap<String, String>,
}

impl HapTxtRecord {
    /// HAP-IP pairing identifiers are the case-insensitive TXT device ID.
    pub fn is_for(&self, accessory_id: &[u8]) -> bool {
        accessory_id.eq_ignore_ascii_case(self.device_id.as_bytes())
    }

    /// Returns `true` when the advertisement says the accessory is not yet paired
    /// (`sf` bit 0, HAP R2 Section 6.4.1).
    pub fn is_unpaired(&self) -> bool {
        self.status_flags & 0x01 != 0
    }
}

/// One raw `key=value` entry from an RFC 6763 TXT record, before UTF-8 decoding.
pub type RawTxtPair = (Vec<u8>, Vec<u8>);

/// Splits RFC 6763 Section 6.1 TXT RDATA into raw `key=value` byte pairs.
///
/// Each entry is a length-prefixed character-string; a zero-length entry is legal and
/// is preserved as an empty pair so a malformed advertisement is still visible.
pub fn split_txt_rdata(rdata: &[u8]) -> Result<Vec<RawTxtPair>, MdnsError> {
    if rdata.len() > MAX_TXT_RDATA_BYTES {
        return Err(MdnsError::RdataTooLarge { len: rdata.len() });
    }
    let mut pairs = Vec::new();
    let mut offset = 0usize;
    while offset < rdata.len() {
        let len = rdata[offset] as usize;
        offset += 1;
        if offset + len > rdata.len() {
            return Err(MdnsError::Malformed(format!(
                "entry at byte {offset} claims {len} bytes past the end of the record"
            )));
        }
        if len > MAX_TXT_ENTRY_BYTES {
            return Err(MdnsError::EntryTooLarge { len });
        }
        let entry = &rdata[offset..offset + len];
        offset += len;
        pairs.push(match entry.iter().position(|byte| *byte == b'=') {
            Some(split) => (entry[..split].to_vec(), entry[split + 1..].to_vec()),
            None => (entry.to_vec(), Vec::new()),
        });
        if pairs.len() > MAX_TXT_KEYS {
            return Err(MdnsError::TooManyKeys { len: pairs.len() });
        }
    }
    Ok(pairs)
}

/// Parses one `_hap._tcp` TXT record from RFC 6763 TXT RDATA.
pub fn parse_txt_rdata(rdata: &[u8]) -> Result<HapTxtRecord, MdnsError> {
    let pairs = split_txt_rdata(rdata)?;
    let owned: Vec<(String, String)> = pairs
        .into_iter()
        .map(|(key, value)| {
            (
                String::from_utf8_lossy(&key).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            )
        })
        .collect();
    parse_txt_pairs(&owned)
}

/// Parses one `_hap._tcp` TXT record from already-decoded `key=value` pairs.
///
/// `id`, `c#` and `s#` are required by HAP R2 Section 6.4.1; `sf`, `ci`, `ff`, `md`
/// and `pv` are read when present and defaulted otherwise, so a minimal but valid
/// advertisement still yields a usable record.
pub fn parse_txt_pairs(pairs: &[(String, String)]) -> Result<HapTxtRecord, MdnsError> {
    if pairs.len() > MAX_TXT_KEYS {
        return Err(MdnsError::TooManyKeys { len: pairs.len() });
    }

    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for (key, value) in pairs {
        if key.len() > MAX_TXT_ENTRY_BYTES || value.len() > MAX_TXT_ENTRY_BYTES {
            return Err(MdnsError::EntryTooLarge {
                len: key.len().max(value.len()),
            });
        }
        map.insert(key.as_str(), value.as_str());
    }

    let device_id = map.get("id").copied().ok_or(MdnsError::MissingKey("id"))?;
    if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_LEN {
        return Err(MdnsError::InvalidValue {
            key: "id",
            detail: format!("length must be 1..={MAX_DEVICE_ID_LEN}"),
        });
    }

    let config_number = parse_bounded_u32(map.get("c#").copied(), "c#", 1, MAX_CONFIG_NUMBER)?;
    let state_number = parse_bounded_u32(map.get("s#").copied(), "s#", 1, MAX_CONFIG_NUMBER)?;
    let status_flags =
        parse_bounded_u32(Some(map.get("sf").copied().unwrap_or("0")), "sf", 0, 255)? as u8;
    let category_id =
        parse_bounded_u32(Some(map.get("ci").copied().unwrap_or("0")), "ci", 0, 65_535)? as u16;
    let feature_flags =
        parse_bounded_u32(Some(map.get("ff").copied().unwrap_or("0")), "ff", 0, 255)? as u8;

    let model = map.get("md").copied().unwrap_or_default();
    if model.len() > MAX_MODEL_LEN {
        return Err(MdnsError::InvalidValue {
            key: "md",
            detail: format!("length must be at most {MAX_MODEL_LEN}"),
        });
    }
    let protocol_version = map.get("pv").copied().unwrap_or_default();
    if protocol_version.len() > MAX_PROTOCOL_VERSION_LEN {
        return Err(MdnsError::InvalidValue {
            key: "pv",
            detail: format!("length must be at most {MAX_PROTOCOL_VERSION_LEN}"),
        });
    }

    let known = ["id", "c#", "s#", "sf", "ci", "ff", "md", "pv"];
    let extra = map
        .iter()
        .filter(|(key, _)| !known.contains(key))
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();

    Ok(HapTxtRecord {
        device_id: device_id.to_string(),
        config_number,
        state_number,
        status_flags,
        category_id,
        feature_flags,
        model: model.to_string(),
        protocol_version: protocol_version.to_string(),
        extra,
    })
}

fn parse_bounded_u32(
    raw: Option<&str>,
    key: &'static str,
    min: u32,
    max: u32,
) -> Result<u32, MdnsError> {
    let raw = raw.ok_or(MdnsError::MissingKey(key))?;
    let parsed: u32 = raw.parse().map_err(|_| MdnsError::InvalidValue {
        key,
        detail: format!("'{raw}' is not a decimal integer"),
    })?;
    if parsed < min || parsed > max {
        return Err(MdnsError::InvalidValue {
            key,
            detail: format!("{parsed} is outside the HAP range {min}..={max}"),
        });
    }
    Ok(parsed)
}

/// What one observed advertisement means for the accessory database cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigChange {
    /// No matching pairing. The record was not added to the watcher.
    Ignored,
    /// The first advertisement seen for this device ID: the accessory database has
    /// never been read, so a refresh is required.
    FirstSeen { config_number: u32 },

    /// `c#` is unchanged: the cached accessory database is still authoritative.
    Unchanged { config_number: u32 },

    /// `c#` increased: HAP R2 Section 6.4.1 requires the accessory database to be
    /// re-read.
    Bumped { previous: u32, current: u32 },

    /// `c#` decreased. That is not a normal HAP transition, so it is reported
    /// distinctly: an accessory that rebooted and reset its counter, or a spoofed
    /// packet. The database is still re-read, because the old snapshot is certainly
    /// stale, but the caller can log the anomaly.
    Decreased { previous: u32, current: u32 },
}

impl ConfigChange {
    /// Returns `true` when the accessory database must be re-read.
    pub fn requires_refresh(&self) -> bool {
        !matches!(self, Self::Ignored | Self::Unchanged { .. })
    }
}

/// Bounded, pure state machine turning a stream of advertisements into
/// [`ConfigChange`] decisions.
#[derive(Debug, Default)]
pub struct ConfigNumberWatcher {
    seen: BTreeMap<String, u32>,
}

impl ConfigNumberWatcher {
    /// Creates an empty watcher.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct device IDs currently tracked.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` when no advertisement has been observed yet.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Last `c#` observed for `device_id`, if any.
    pub fn last_config_number(&self, device_id: &str) -> Option<u32> {
        self.seen.get(device_id).copied()
    }

    /// Folds one parsed advertisement into the watcher and reports what changed.
    ///
    /// A brand-new device ID beyond [`MAX_TRACKED_ACCESSORIES`] is reported as
    /// [`ConfigChange::FirstSeen`] but **not** recorded, so a LAN flooded with
    /// distinct device IDs cannot grow this map without bound.
    pub fn observe(&mut self, record: &HapTxtRecord) -> ConfigChange {
        match self.seen.get(&record.device_id).copied() {
            Some(previous) if previous == record.config_number => ConfigChange::Unchanged {
                config_number: record.config_number,
            },
            Some(previous) if record.config_number > previous => {
                self.seen
                    .insert(record.device_id.clone(), record.config_number);
                ConfigChange::Bumped {
                    previous,
                    current: record.config_number,
                }
            }
            Some(previous) => {
                self.seen
                    .insert(record.device_id.clone(), record.config_number);
                ConfigChange::Decreased {
                    previous,
                    current: record.config_number,
                }
            }
            None => {
                if self.seen.len() < MAX_TRACKED_ACCESSORIES {
                    self.seen
                        .insert(record.device_id.clone(), record.config_number);
                }
                ConfigChange::FirstSeen {
                    config_number: record.config_number,
                }
            }
        }
    }

    /// Convenience wrapper: parses `rdata` and folds it in.
    pub fn observe_rdata(&mut self, rdata: &[u8]) -> Result<ConfigChange, MdnsError> {
        let record = parse_txt_rdata(rdata)?;
        Ok(self.observe(&record))
    }
}

/// Encodes `pairs` into RFC 6763 Section 6.1 TXT RDATA.
///
/// Provided so tests (and any future advertiser) can build exactly the bytes
/// [`parse_txt_rdata`] consumes.
pub fn encode_txt_rdata(pairs: &[(String, String)]) -> Result<Vec<u8>, MdnsError> {
    if pairs.len() > MAX_TXT_KEYS {
        return Err(MdnsError::TooManyKeys { len: pairs.len() });
    }
    let mut out = Vec::new();
    for (key, value) in pairs {
        let entry = format!("{key}={value}");
        if entry.len() > MAX_TXT_ENTRY_BYTES {
            return Err(MdnsError::EntryTooLarge { len: entry.len() });
        }
        out.push(entry.len() as u8);
        out.extend_from_slice(entry.as_bytes());
    }
    if out.len() > MAX_TXT_RDATA_BYTES {
        return Err(MdnsError::RdataTooLarge { len: out.len() });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    fn record(config_number: u32) -> HapTxtRecord {
        parse_txt_pairs(&pairs(&[
            ("id", "02:AA:BB:CC:DD:EE"),
            ("c#", &config_number.to_string()),
            ("s#", "1"),
            ("sf", "0"),
            ("ci", "2"),
            ("ff", "0"),
            ("md", "Wrath-Bridge"),
            ("pv", "1.1"),
        ]))
        .expect("record")
    }

    #[test]
    fn parses_every_required_hap_txt_key() {
        let parsed = record(3);
        assert_eq!(parsed.device_id, "02:AA:BB:CC:DD:EE");
        assert_eq!(parsed.config_number, 3);
        assert_eq!(parsed.state_number, 1);
        assert_eq!(parsed.status_flags, 0);
        assert_eq!(parsed.category_id, 2);
        assert_eq!(parsed.feature_flags, 0);
        assert_eq!(parsed.model, "Wrath-Bridge");
        assert_eq!(parsed.protocol_version, "1.1");
        assert!(!parsed.is_unpaired());
        assert!(parsed.extra.is_empty());
    }

    #[test]
    fn status_flag_bit_zero_reports_unpaired() {
        let parsed = parse_txt_pairs(&pairs(&[
            ("id", "02:AA:BB:CC:DD:EE"),
            ("c#", "1"),
            ("s#", "1"),
            ("sf", "1"),
        ]))
        .expect("record");
        assert!(parsed.is_unpaired());
    }

    #[test]
    fn unknown_keys_are_preserved_verbatim() {
        let parsed = parse_txt_pairs(&pairs(&[
            ("id", "02:AA:BB:CC:DD:EE"),
            ("c#", "1"),
            ("s#", "1"),
            ("sh", "abcd"),
        ]))
        .expect("record");
        assert_eq!(parsed.extra.get("sh").map(String::as_str), Some("abcd"));
    }

    #[test]
    fn rejects_missing_and_out_of_range_required_keys() {
        for entries in [
            vec![("c#", "1"), ("s#", "1")],
            vec![("id", "02:AA:BB:CC:DD:EE"), ("s#", "1")],
            vec![("id", "02:AA:BB:CC:DD:EE"), ("c#", "1")],
            // `c#` = 0 is not a valid HAP configuration number.
            vec![("id", "02:AA:BB:CC:DD:EE"), ("c#", "0"), ("s#", "1")],
            // `c#` above the HAP maximum.
            vec![("id", "02:AA:BB:CC:DD:EE"), ("c#", "65536"), ("s#", "1")],
            // Non-numeric `c#` must never be coerced to 0.
            vec![("id", "02:AA:BB:CC:DD:EE"), ("c#", "banana"), ("s#", "1")],
            // Empty device ID.
            vec![("id", ""), ("c#", "1"), ("s#", "1")],
        ] {
            assert!(
                parse_txt_pairs(&pairs(&entries)).is_err(),
                "must reject {entries:?}"
            );
        }
    }

    #[test]
    fn rdata_round_trips_and_rejects_truncated_records() {
        let source = pairs(&[("id", "02:AA:BB:CC:DD:EE"), ("c#", "7"), ("s#", "1")]);
        let rdata = encode_txt_rdata(&source).expect("encode");
        let parsed = parse_txt_rdata(&rdata).expect("parse");
        assert_eq!(parsed.config_number, 7);

        // A length byte claiming more bytes than remain is malformed.
        let mut truncated = rdata.clone();
        truncated[0] = 200;
        assert!(matches!(
            parse_txt_rdata(&truncated),
            Err(MdnsError::Malformed(_))
        ));
    }

    #[test]
    fn hostile_rdata_is_bounded() {
        let oversized = vec![0u8; MAX_TXT_RDATA_BYTES + 1];
        assert!(matches!(
            parse_txt_rdata(&oversized),
            Err(MdnsError::RdataTooLarge { .. })
        ));

        let many: Vec<(String, String)> = (0..=MAX_TXT_KEYS)
            .map(|index| (format!("k{index}"), "v".to_string()))
            .collect();
        assert!(encode_txt_rdata(&many).is_err());
        assert!(parse_txt_pairs(&many).is_err());
    }

    #[test]
    fn config_number_bump_requires_a_refresh() {
        let mut watcher = ConfigNumberWatcher::new();
        assert_eq!(
            watcher.observe(&record(1)),
            ConfigChange::FirstSeen { config_number: 1 }
        );
        assert_eq!(
            watcher.observe(&record(1)),
            ConfigChange::Unchanged { config_number: 1 }
        );
        assert!(!ConfigChange::Unchanged { config_number: 1 }.requires_refresh());

        let bumped = watcher.observe(&record(2));
        assert_eq!(
            bumped,
            ConfigChange::Bumped {
                previous: 1,
                current: 2
            }
        );
        assert!(bumped.requires_refresh());
        assert_eq!(watcher.last_config_number("02:AA:BB:CC:DD:EE"), Some(2));
    }

    #[test]
    fn a_decreased_configuration_number_is_reported_distinctly() {
        let mut watcher = ConfigNumberWatcher::new();
        watcher.observe(&record(5));
        let change = watcher.observe(&record(2));
        assert_eq!(
            change,
            ConfigChange::Decreased {
                previous: 5,
                current: 2
            }
        );
        assert!(
            change.requires_refresh(),
            "a stale snapshot must still be refreshed after an anomalous decrease"
        );
    }

    #[test]
    fn distinct_accessories_are_tracked_independently() {
        let mut watcher = ConfigNumberWatcher::new();
        watcher.observe(&record(1));
        let other = parse_txt_pairs(&pairs(&[
            ("id", "02:11:22:33:44:55"),
            ("c#", "9"),
            ("s#", "1"),
        ]))
        .expect("other record");
        assert_eq!(
            watcher.observe(&other),
            ConfigChange::FirstSeen { config_number: 9 }
        );
        assert_eq!(watcher.len(), 2);
        // Bumping one accessory must not disturb the other.
        assert_eq!(
            watcher.observe(&record(2)),
            ConfigChange::Bumped {
                previous: 1,
                current: 2
            }
        );
        assert_eq!(watcher.last_config_number("02:11:22:33:44:55"), Some(9));
    }

    #[test]
    fn a_flood_of_distinct_device_ids_cannot_grow_the_watcher() {
        let mut watcher = ConfigNumberWatcher::new();
        for index in 0..(MAX_TRACKED_ACCESSORIES * 2) {
            let record = parse_txt_pairs(&pairs(&[
                ("id", &format!("02:00:00:00:00:{index:02X}")),
                ("c#", "1"),
                ("s#", "1"),
            ]))
            .expect("record");
            assert!(matches!(
                watcher.observe(&record),
                ConfigChange::FirstSeen { .. }
            ));
        }
        assert_eq!(watcher.len(), MAX_TRACKED_ACCESSORIES);
    }

    #[test]
    fn observe_rdata_parses_and_folds_in_one_step() {
        let mut watcher = ConfigNumberWatcher::new();
        let rdata = encode_txt_rdata(&pairs(&[
            ("id", "02:AA:BB:CC:DD:EE"),
            ("c#", "4"),
            ("s#", "1"),
        ]))
        .expect("encode");
        assert_eq!(
            watcher.observe_rdata(&rdata).expect("observe"),
            ConfigChange::FirstSeen { config_number: 4 }
        );
        assert!(watcher.observe_rdata(b"\xff\xff").is_err());
    }
}
