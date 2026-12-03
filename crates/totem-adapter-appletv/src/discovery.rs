//! The pure discovery vocabulary: mDNS service types, TXT records and query packets.
//!
//! An Apple TV announces itself over multicast DNS on three service types, and the TXT records
//! attached to those announcements carry the device identifier, the model and the feature
//! bitmap. This module owns that vocabulary and nothing else: it names the service types, reads
//! TXT records out of the bytes a responder sent, decides whether a record describes an Apple TV,
//! and builds the query packet a discovery socket sends.
//!
//! No socket is opened here. A shell that wants to discover devices sends
//! [`mdns_query`] to [`MDNS_MULTICAST_HOST`] on [`MDNS_PORT`] and hands the answers back to
//! [`parse_txt_records`].
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::discovery;
//!
//! assert!(discovery::MDNS_SERVICE_TYPES.contains(&"_companion-link._tcp.local."));
//!
//! // One TXT record, in the DNS wire form: a length byte, then `key=value`.
//! let record = b"\x0bdeviceid=AA\x10model=AppleTV6,2";
//! let records = discovery::parse_txt_records(record)?;
//! assert_eq!(records[0].0, "deviceid");
//! assert!(discovery::is_apple_tv(&records));
//! # Ok::<(), discovery::DiscoveryError>(())
//! ```

use crate::endpoint;

/// AirPlay service type, which every AirPlay 2 receiver announces.
pub const AIRPLAY_SERVICE: &str = "_airplay._tcp.local.";
/// Companion Link service type, which an Apple TV announces for remote control.
pub const COMPANION_LINK_SERVICE: &str = "_companion-link._tcp.local.";
/// Media Remote TV service type, which an Apple TV announces for now-playing metadata.
pub const MEDIA_REMOTE_TV_SERVICE: &str = "_mediaremotetv._tcp.local.";
/// Every service type this adapter looks for, in query order.
pub const MDNS_SERVICE_TYPES: &[&str] = &[
    AIRPLAY_SERVICE,
    COMPANION_LINK_SERVICE,
    MEDIA_REMOTE_TV_SERVICE,
];
/// The multicast group mDNS queries are sent to.
pub const MDNS_MULTICAST_HOST: &str = "224.0.0.251";
/// The port mDNS queries are sent to.
pub const MDNS_PORT: u16 = 5353;
/// Largest number of TXT entries read from one record.
pub const MAX_TXT_RECORDS: usize = 32;
/// Longest TXT key accepted, in bytes.
pub const MAX_TXT_KEY_BYTES: usize = 64;
/// Longest TXT value accepted, in bytes.
///
/// A DNS TXT entry is at most 255 bytes, so this is deliberately below that: an entry longer
/// than this is skipped rather than copied into a payload.
pub const MAX_TXT_VALUE_BYTES: usize = 200;
/// Longest DNS name accepted in a query, in bytes.
pub const MAX_NAME_BYTES: usize = 255;
/// Longest single DNS label accepted, in bytes.
pub const MAX_LABEL_BYTES: usize = 63;
/// DNS query type of a pointer record.
pub const QTYPE_PTR: u16 = 12;
/// DNS query class of the internet.
pub const QCLASS_IN: u16 = 1;

/// TXT key carrying the device identifier.
pub const TXT_KEY_DEVICE_ID: &str = "deviceid";
/// TXT key carrying the model.
pub const TXT_KEY_MODEL: &str = "model";
/// TXT key carrying the feature bitmap.
pub const TXT_KEY_FEATURES: &str = "features";
/// TXT key carrying the status flags.
pub const TXT_KEY_FLAGS: &str = "flags";
/// TXT key carrying the pairing hint.
pub const TXT_KEY_PIN: &str = "pin";
/// TXT key carrying the source version.
pub const TXT_KEY_SOURCE_VERSION: &str = "srcvers";

/// Every TXT key this adapter reads, in a stable order.
pub const AIRPLAY_TXT_KEYS: &[&str] = &[
    TXT_KEY_DEVICE_ID,
    TXT_KEY_MODEL,
    TXT_KEY_FEATURES,
    TXT_KEY_FLAGS,
    TXT_KEY_PIN,
    TXT_KEY_SOURCE_VERSION,
];

/// Lowercase model markers that identify an Apple TV rather than another AirPlay receiver.
pub const APPLE_TV_MODEL_MARKERS: &[&str] = &["appletv"];

/// What a discovery socket should look for, in one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryFingerprints {
    /// The mDNS service types to query.
    pub service_types: &'static [&'static str],
    /// The TXT keys to read from each answer.
    pub txt_keys: &'static [&'static str],
    /// The lowercase model markers that identify an Apple TV.
    pub model_markers: &'static [&'static str],
}

/// The fingerprints this adapter ships.
pub const FINGERPRINTS: DiscoveryFingerprints = DiscoveryFingerprints {
    service_types: MDNS_SERVICE_TYPES,
    txt_keys: AIRPLAY_TXT_KEYS,
    model_markers: APPLE_TV_MODEL_MARKERS,
};

/// The fields of an AirPlay TXT record this adapter keeps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AirPlayTxt {
    /// Device identifier, exactly as announced.
    pub device_id: Option<String>,
    /// Model, exactly as announced.
    pub model: Option<String>,
    /// Feature bitmap, exactly as announced.
    pub features: Option<String>,
    /// Status flags, exactly as announced.
    pub flags: Option<String>,
    /// Whether the record carries the pairing hint.
    pub pin: bool,
    /// Source version, exactly as announced.
    pub source_version: Option<String>,
}

/// Everything that can go wrong reading a discovery answer or building a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    /// A TXT entry claims more bytes than the record holds.
    TruncatedRecord,
    /// A record holds more than [`MAX_TXT_RECORDS`] entries.
    TooManyRecords {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// A service type is not a usable DNS name.
    BadServiceType,
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TruncatedRecord => f.write_str("txt record ends inside an entry"),
            Self::TooManyRecords { limit } => {
                write!(f, "txt record holds more than {limit} entries")
            }
            Self::BadServiceType => f.write_str("service type is not a usable dns name"),
        }
    }
}

/// Reads one `key=value` TXT entry.
///
/// Returns `None` for an entry this adapter cannot use: one with no key, a key that is not valid
/// UTF-8 or is too long, or a value that is not valid UTF-8 or is too long. A record that carries
/// binary data therefore loses that entry rather than failing the whole answer.
#[must_use]
pub fn parse_txt_entry(entry: &[u8]) -> Option<(String, String)> {
    let split = entry
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(entry.len());
    let (raw_key, raw_value) = entry.split_at(split);
    let raw_value = raw_value.strip_prefix(b"=").unwrap_or(raw_value);

    if raw_key.is_empty() || raw_key.len() > MAX_TXT_KEY_BYTES {
        return None;
    }
    if raw_value.len() > MAX_TXT_VALUE_BYTES {
        return None;
    }
    if !raw_key
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return None;
    }

    let key = String::from_utf8(raw_key.to_vec()).ok()?;
    let value = String::from_utf8(raw_value.to_vec()).ok()?;
    Some((key, value))
}

/// Reads every usable entry of a TXT record.
///
/// The wire form is a sequence of length-prefixed strings, exactly as a DNS TXT record carries
/// them, so the same bytes a responder sent can be handed straight to this function.
///
/// # Errors
///
/// [`DiscoveryError::TruncatedRecord`] when an entry claims more bytes than the record holds, and
/// [`DiscoveryError::TooManyRecords`] when a record holds more than [`MAX_TXT_RECORDS`] entries.
pub fn parse_txt_records(bytes: &[u8]) -> Result<Vec<(String, String)>, DiscoveryError> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        if entries.len() == MAX_TXT_RECORDS {
            return Err(DiscoveryError::TooManyRecords {
                limit: MAX_TXT_RECORDS,
            });
        }
        let len = usize::from(bytes[cursor]);
        let start = cursor + 1;
        let end = start + len;
        let raw = bytes
            .get(start..end)
            .ok_or(DiscoveryError::TruncatedRecord)?;
        if let Some(entry) = parse_txt_entry(raw) {
            entries.push(entry);
        }
        cursor = end;
    }

    Ok(entries)
}

/// Reads the fields this adapter keeps out of a parsed TXT record.
#[must_use]
pub fn airplay_txt(records: &[(String, String)]) -> AirPlayTxt {
    let lookup = |key: &str| {
        records
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.clone())
    };

    AirPlayTxt {
        device_id: lookup(TXT_KEY_DEVICE_ID),
        model: lookup(TXT_KEY_MODEL),
        features: lookup(TXT_KEY_FEATURES),
        flags: lookup(TXT_KEY_FLAGS),
        pin: lookup(TXT_KEY_PIN).is_some_and(|value| value == "1"),
        source_version: lookup(TXT_KEY_SOURCE_VERSION),
    }
}

/// Returns `true` when a TXT record names an Apple TV rather than another AirPlay receiver.
///
/// The model word is the only positive evidence: a record that names no model is an AirPlay
/// receiver of unknown kind, which is not the same claim.
#[must_use]
pub fn is_apple_tv(records: &[(String, String)]) -> bool {
    let txt = airplay_txt(records);
    txt.model
        .as_deref()
        .map(|model| {
            let lower = model.to_ascii_lowercase();
            FINGERPRINTS
                .model_markers
                .iter()
                .any(|marker| lower.contains(marker))
        })
        .unwrap_or(false)
}

/// Reads the device identifier out of a TXT record, when it is usable as a thing key.
///
/// An identifier an Apple TV announces is usually twelve hexadecimal characters, which is one
/// safe path segment. An identifier that is not — a UUID with colons, say — is refused here, so a
/// caller falls back to an identifier the host configured rather than building an unsafe key.
#[must_use]
pub fn device_id_from_txt(records: &[(String, String)]) -> Option<String> {
    let candidate = airplay_txt(records).device_id?;
    if endpoint::validate_device_id(&candidate).is_ok() {
        Some(candidate)
    } else {
        None
    }
}

/// Builds the mDNS query packet that asks for one service type.
///
/// The packet is a DNS query with one question: a pointer record for `service_type`, in the
/// internet class. Nothing else is needed to find the devices on a link.
///
/// # Errors
///
/// [`DiscoveryError::BadServiceType`] when the name is empty, longer than [`MAX_NAME_BYTES`], has
/// a label that is empty or longer than [`MAX_LABEL_BYTES`], or carries a byte no DNS label may
/// carry.
pub fn mdns_query(service_type: &str) -> Result<Vec<u8>, DiscoveryError> {
    let trimmed = service_type.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_BYTES {
        return Err(DiscoveryError::BadServiceType);
    }

    let mut out: Vec<u8> = Vec::with_capacity(12 + trimmed.len() + 6);
    // Header: a zero identifier, standard query flags, and exactly one question.
    out.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(DiscoveryError::BadServiceType);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(DiscoveryError::BadServiceType);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);

    out.extend_from_slice(&QTYPE_PTR.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());

    Ok(out)
}

impl std::error::Error for DiscoveryError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// One TXT record in the DNS wire form: length-prefixed strings.
    fn record(entries: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.push(entry.len() as u8);
            out.extend_from_slice(entry.as_bytes());
        }
        out
    }

    #[test]
    fn the_three_service_types_are_named() {
        assert_eq!(MDNS_SERVICE_TYPES.len(), 3);
        assert!(MDNS_SERVICE_TYPES.contains(&AIRPLAY_SERVICE));
        assert!(MDNS_SERVICE_TYPES.contains(&COMPANION_LINK_SERVICE));
        assert!(MDNS_SERVICE_TYPES.contains(&MEDIA_REMOTE_TV_SERVICE));
        assert_eq!(FINGERPRINTS.service_types, MDNS_SERVICE_TYPES);
        assert_eq!(FINGERPRINTS.txt_keys, AIRPLAY_TXT_KEYS);
        assert_eq!(FINGERPRINTS.model_markers, APPLE_TV_MODEL_MARKERS);
    }

    #[test]
    fn a_txt_record_is_read_entry_by_entry() {
        let bytes = record(&["deviceid=AABBCCDDEEFF", "model=AppleTV6,2", "flags=0x204"]);
        let entries = parse_txt_records(&bytes).expect("record parses");
        assert_eq!(
            entries,
            vec![
                ("deviceid".to_owned(), "AABBCCDDEEFF".to_owned()),
                ("model".to_owned(), "AppleTV6,2".to_owned()),
                ("flags".to_owned(), "0x204".to_owned()),
            ]
        );

        let txt = airplay_txt(&entries);
        assert_eq!(txt.device_id.as_deref(), Some("AABBCCDDEEFF"));
        assert_eq!(txt.model.as_deref(), Some("AppleTV6,2"));
        assert_eq!(txt.flags.as_deref(), Some("0x204"));
        assert!(!txt.pin);
    }

    #[test]
    fn an_entry_without_a_value_is_a_flag() {
        let entries = parse_txt_records(&record(&["pin", "model=AppleTV6,2"])).expect("parses");
        assert_eq!(entries[0], ("pin".to_owned(), String::new()));
        assert!(
            !airplay_txt(&entries).pin,
            "a bare pin entry is not the hint; only pin=1 is"
        );

        let entries = parse_txt_records(&record(&["pin=1"])).expect("parses");
        assert!(airplay_txt(&entries).pin);
    }

    #[test]
    fn keys_are_matched_case_insensitively() {
        let entries = parse_txt_records(&record(&["DeviceID=AABBCCDDEEFF"])).expect("parses");
        assert_eq!(
            airplay_txt(&entries).device_id.as_deref(),
            Some("AABBCCDDEEFF")
        );
    }

    #[test]
    fn unusable_entries_are_skipped_rather_than_failing_the_record() {
        let mut bytes = record(&["deviceid=AABBCCDDEEFF"]);
        bytes.push(4);
        bytes.extend_from_slice(&[0xFF, 0xFE, 0xFD, 0xFC]); // not UTF-8
        bytes.push(0); // an empty entry
        bytes.extend_from_slice(&record(&["bad key=1"]));
        bytes.extend_from_slice(&record(&[&format!(
            "k={}",
            "v".repeat(MAX_TXT_VALUE_BYTES + 1)
        )]));

        let entries = parse_txt_records(&bytes).expect("record parses");
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].0, "deviceid");
        assert!(parse_txt_entry("k".repeat(MAX_TXT_KEY_BYTES + 1).as_bytes()).is_none());
    }

    #[test]
    fn a_truncated_or_oversized_record_is_refused() {
        assert_eq!(
            parse_txt_records(&[0x05, b'a']),
            Err(DiscoveryError::TruncatedRecord)
        );
        let many: Vec<String> = (0..=MAX_TXT_RECORDS)
            .map(|index| format!("k{index}=v"))
            .collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            parse_txt_records(&record(&refs)),
            Err(DiscoveryError::TooManyRecords {
                limit: MAX_TXT_RECORDS
            })
        );
        assert!(parse_txt_records(&[]).expect("empty record").is_empty());
    }

    #[test]
    fn only_an_apple_tv_model_identifies_an_apple_tv() {
        let apple_tv = parse_txt_records(&record(&["model=AppleTV6,2"])).expect("parses");
        assert!(is_apple_tv(&apple_tv));

        let speaker = parse_txt_records(&record(&["model=AudioAccessory5,1"])).expect("parses");
        assert!(!is_apple_tv(&speaker));

        let anonymous = parse_txt_records(&record(&["deviceid=AABBCCDDEEFF"])).expect("parses");
        assert!(!is_apple_tv(&anonymous), "no model is not an Apple TV");
        assert!(!is_apple_tv(&[]));
    }

    #[test]
    fn a_device_identifier_must_be_usable_as_a_thing_key() {
        let good = parse_txt_records(&record(&["deviceid=AABBCCDDEEFF"])).expect("parses");
        assert_eq!(device_id_from_txt(&good).as_deref(), Some("AABBCCDDEEFF"));

        let uuid = parse_txt_records(&record(&["deviceid=00112233-4455-6677-8899-AABBCCDDEEFF"]))
            .expect("parses");
        assert_eq!(
            device_id_from_txt(&uuid).as_deref(),
            Some("00112233-4455-6677-8899-AABBCCDDEEFF"),
            "a dashed identifier is one safe path segment"
        );

        let colon = parse_txt_records(&record(&["deviceid=00:11:22:33:44:55"])).expect("parses");
        assert_eq!(device_id_from_txt(&colon), None);

        let traversal = parse_txt_records(&record(&["deviceid=../etc"])).expect("parses");
        assert_eq!(device_id_from_txt(&traversal), None);
        assert_eq!(device_id_from_txt(&[]), None);
    }

    #[test]
    fn a_query_packet_carries_one_pointer_question() {
        let packet = mdns_query(AIRPLAY_SERVICE).expect("query builds");
        assert_eq!(&packet[..12], &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

        let tail = &packet[packet.len() - 4..];
        assert_eq!(tail, &[0x00, 0x0C, 0x00, 0x01], "PTR in the internet class");

        // The name is a sequence of length-prefixed labels ending in a zero byte.
        let mut cursor = 12usize;
        let mut labels: Vec<String> = Vec::new();
        loop {
            let len = usize::from(packet[cursor]);
            cursor += 1;
            if len == 0 {
                break;
            }
            labels.push(String::from_utf8(packet[cursor..cursor + len].to_vec()).expect("label"));
            cursor += len;
        }
        assert_eq!(labels, vec!["_airplay", "_tcp", "local"]);
        assert_eq!(cursor + 4, packet.len());

        // A trailing dot is accepted and changes nothing.
        assert_eq!(
            mdns_query("_airplay._tcp.local.").expect("query builds"),
            packet
        );
    }

    #[test]
    fn an_unusable_service_type_is_refused() {
        for bad in [
            "",
            ".",
            "..",
            "_airplay.._tcp.local",
            "a b",
            "a/b",
            &"a".repeat(MAX_LABEL_BYTES + 1),
        ] {
            assert_eq!(
                mdns_query(bad),
                Err(DiscoveryError::BadServiceType),
                "{bad:?}"
            );
        }
        assert_eq!(
            mdns_query(&format!("{}.{}", "a".repeat(200), "b".repeat(200))),
            Err(DiscoveryError::BadServiceType)
        );
    }

    #[test]
    fn errors_describe_themselves() {
        for error in [
            DiscoveryError::TruncatedRecord,
            DiscoveryError::TooManyRecords { limit: 1 },
            DiscoveryError::BadServiceType,
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
