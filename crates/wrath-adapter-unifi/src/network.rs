//! Pure parser for the UniFi Network active-client table.
//!
//! `GET /proxy/network/api/s/{site}/stat/sta` answers with the site's *active* clients in the
//! controller's long-standing envelope:
//!
//! ```json
//! { "meta": { "rc": "ok" }, "data": [ { "mac": "…", "hostname": "…", "is_wired": false } ] }
//! ```
//!
//! This module turns those bytes into a bounded, deterministically ordered [`ClientTable`].
//! It never decides what a client means — that is [`crate::pure_codec`]'s job — and it never
//! trusts a field it did not validate.
//!
//! The endpoint is undocumented by Ubiquiti and its exact field set varies between Network
//! versions, so every field except `mac` is optional here and unknown fields are ignored. See
//! the crate documentation for the citations.

use serde_json::Value;
use thiserror::Error;

/// Largest number of client rows accepted from one response.
pub const MAX_CLIENT_ROWS: usize = 512;

/// Longest hostname or client name accepted, in bytes.
pub const MAX_HOSTNAME_LEN: usize = 64;

/// Longest ESSID accepted, in bytes.
pub const MAX_ESSID_LEN: usize = 64;

/// Longest address string accepted, in bytes.
pub const MAX_ADDRESS_LEN: usize = 45;

/// Every way an untrusted client table can be refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetworkError {
    /// The body was not valid JSON.
    #[error("client table is not valid JSON")]
    InvalidJson,
    /// The body was not a JSON object.
    #[error("client table is not a JSON object")]
    NotAnObject,
    /// The `data` array was missing or was not an array.
    #[error("client table has no data array")]
    MissingData,
    /// The controller reported an error in `meta.rc`.
    #[error("controller reported an error instead of a client table")]
    ApiError,
    /// More rows were present than [`MAX_CLIENT_ROWS`].
    #[error("client table exceeds the {limit} row cap")]
    TooManyClients {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// A row carried no usable MAC address.
    #[error("client row has no usable MAC address")]
    InvalidMac,
    /// A bounded text field was too long or carried a control character.
    #[error("client row field is too long or carries a control character")]
    InvalidField,
}

/// A 48-bit MAC address.
///
/// Parsing accepts the colon, hyphen and bare forms a controller or an operator may use, and
/// every accepted address is stored in one canonical byte order, so two spellings of the same
/// address compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Builds an address from its six octets.
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the six octets.
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// Parses `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or `aabbccddeeff`, in either case.
    pub fn parse(text: &str) -> Result<Self, NetworkError> {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.len() > 17 {
            return Err(NetworkError::InvalidMac);
        }
        let mut nibbles: Vec<u8> = Vec::with_capacity(12);
        let mut separators = 0usize;
        let mut separator: Option<u8> = None;
        for byte in trimmed.bytes() {
            if byte == b':' || byte == b'-' {
                // A separator only belongs between two whole octets, and one spelling uses one
                // separator character throughout.
                if !nibbles.len().is_multiple_of(2) {
                    return Err(NetworkError::InvalidMac);
                }
                match separator {
                    None => separator = Some(byte),
                    Some(seen) if seen == byte => {}
                    Some(_) => return Err(NetworkError::InvalidMac),
                }
                separators = separators.saturating_add(1);
                continue;
            }
            nibbles.push(hex_value(byte).ok_or(NetworkError::InvalidMac)?);
        }
        if separators > 0 && separators != 5 {
            return Err(NetworkError::InvalidMac);
        }
        if nibbles.len() != 12 {
            return Err(NetworkError::InvalidMac);
        }
        let mut octets = [0u8; 6];
        for (slot, pair) in octets.iter_mut().zip(nibbles.chunks(2)) {
            let high = *pair.first().ok_or(NetworkError::InvalidMac)?;
            let low = *pair.get(1).ok_or(NetworkError::InvalidMac)?;
            *slot = high.saturating_mul(16).saturating_add(low);
        }
        Ok(Self(octets))
    }

    /// Renders the canonical lowercase colon form, `aa:bb:cc:dd:ee:ff`.
    pub fn to_canonical(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(17);
        for (position, octet) in self.0.iter().enumerate() {
            if position > 0 {
                out.push(':');
            }
            let high_index = usize::from(*octet).checked_shr(4).unwrap_or(0);
            let low_index = usize::from(*octet).checked_rem(16).unwrap_or(0);
            let high = HEX.get(high_index).copied().unwrap_or(b'0');
            let low = HEX.get(low_index).copied().unwrap_or(b'0');
            out.push(char::from(high));
            out.push(char::from(low));
        }
        out
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// One active client, as the controller reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    /// The client's MAC address.
    pub mac: MacAddress,
    /// Bounded hostname or configured name, when the controller reported one.
    pub hostname: Option<String>,
    /// Bounded address string, when the controller reported one.
    pub address: Option<String>,
    /// Whether the client is wired, when the controller reported it.
    pub wired: Option<bool>,
    /// Bounded ESSID, when the controller reported one.
    pub essid: Option<String>,
}

/// The active clients of one site, ordered by MAC address with duplicates collapsed.
///
/// The ordering is part of the contract: a replayed response produces an identical table, so
/// two runs of the same input reduce to the same state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientTable {
    rows: Vec<ClientRow>,
}

impl ClientTable {
    /// Builds a table from rows, sorting and de-duplicating them.
    pub fn from_rows(mut rows: Vec<ClientRow>) -> Self {
        rows.sort_by_key(|row| row.mac);
        rows.dedup_by(|left, right| left.mac == right.mac);
        Self { rows }
    }

    /// Returns every row, ordered by MAC address.
    pub fn rows(&self) -> &[ClientRow] {
        &self.rows
    }

    /// Returns the number of rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` when the table has no rows.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Returns the row for `mac`, when the client is active.
    pub fn get(&self, mac: &MacAddress) -> Option<&ClientRow> {
        self.rows.iter().find(|row| row.mac == *mac)
    }

    /// Returns `true` when `mac` is active.
    pub fn contains(&self, mac: &MacAddress) -> bool {
        self.get(mac).is_some()
    }
}

fn bounded_text(value: Option<&Value>, max_len: usize) -> Result<Option<String>, NetworkError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(NetworkError::InvalidField);
    }
    Ok(Some(trimmed.to_string()))
}

fn optional_bool(value: Option<&Value>) -> Option<bool> {
    value.and_then(Value::as_bool)
}

fn row_from_json(value: &Value) -> Result<ClientRow, NetworkError> {
    let object = value.as_object().ok_or(NetworkError::InvalidMac)?;
    let mac_text = object
        .get("mac")
        .and_then(Value::as_str)
        .ok_or(NetworkError::InvalidMac)?;
    let mac = MacAddress::parse(mac_text)?;
    let hostname = bounded_text(object.get("hostname"), MAX_HOSTNAME_LEN)?
        .or(bounded_text(object.get("name"), MAX_HOSTNAME_LEN)?);
    Ok(ClientRow {
        mac,
        hostname,
        address: bounded_text(object.get("ip"), MAX_ADDRESS_LEN)?,
        wired: optional_bool(object.get("is_wired")),
        essid: bounded_text(object.get("essid"), MAX_ESSID_LEN)?,
    })
}

// Sites and connected clients use the same envelope. Never interpret an incomplete
// snapshot, a non-advancing page or a changed result count as proof of absence.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    offset: usize,
    limit: usize,
    count: usize,
    total_count: usize,
    data: Vec<Value>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct NetworkScan {
    pub site_id: Option<uuid::Uuid>,
    pub offset: usize,
    total: Option<usize>,
    rows: Vec<ClientRow>,
}

impl NetworkScan {
    pub fn accept(&mut self, bytes: &[u8], site: &str) -> Result<Option<ClientTable>, NetworkError> {
        let page: Page = serde_json::from_slice(bytes).map_err(|_| NetworkError::InvalidJson)?;
        let end = self.offset.saturating_add(page.data.len());
        if page.offset != self.offset || page.count != page.data.len()
            || page.count > page.limit || page.total_count > MAX_CLIENT_ROWS
            || self.total.is_some_and(|n| n != page.total_count)
            || end > page.total_count || (page.count == 0 && end < page.total_count)
        {
            return Err(NetworkError::InvalidField);
        }
        self.offset = end;
        self.total = Some(page.total_count);
        if self.site_id.is_none() {
            if let Some(row) = page.data.iter().find(|row| row.get("internalReference").and_then(Value::as_str) == Some(site)) {
                self.site_id = Some(row.get("id").and_then(Value::as_str)
                    .and_then(|s| uuid::Uuid::parse_str(s).ok()).ok_or(NetworkError::InvalidField)?);
                self.offset = 0;
                self.total = None;
            } else if end == page.total_count {
                return Err(NetworkError::MissingData);
            }
            return Ok(None);
        }
        for row in page.data {
            let wired = match row.get("type").and_then(Value::as_str) {
                Some("WIRED") => true,
                Some("WIRELESS") => false,
                _ => continue,
            };
            let Some(mac) = row.get("macAddress").and_then(Value::as_str)
                .and_then(|text| MacAddress::parse(text).ok())
            else {
                continue;
            };
            self.rows.push(ClientRow {
                mac,
                wired: Some(wired),
                hostname: bounded_text(row.get("name"), MAX_HOSTNAME_LEN).ok().flatten(),
                address: bounded_text(row.get("ipAddress"), MAX_ADDRESS_LEN).ok().flatten(),
                essid: None,
            });
        }
        if end < page.total_count {
            return Ok(None);
        }
        self.offset = 0;
        self.total = None;
        Ok(Some(ClientTable::from_rows(std::mem::take(&mut self.rows))))
    }
}

/// Parses one `stat/sta` response body.
///
/// A controller that answers with its error envelope (`meta.rc` anything but `ok`) is refused
/// rather than read as an empty site, because "no clients" and "the application is not
/// answering" must not be confused.
pub fn parse_client_table(bytes: &[u8]) -> Result<ClientTable, NetworkError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| NetworkError::InvalidJson)?;
    let object = value.as_object().ok_or(NetworkError::NotAnObject)?;

    if let Some(meta) = object.get("meta").and_then(Value::as_object) {
        if let Some(rc) = meta.get("rc").and_then(Value::as_str) {
            if !rc.eq_ignore_ascii_case("ok") {
                return Err(NetworkError::ApiError);
            }
        }
    }

    let data = object
        .get("data")
        .and_then(Value::as_array)
        .ok_or(NetworkError::MissingData)?;
    if data.len() > MAX_CLIENT_ROWS {
        return Err(NetworkError::TooManyClients {
            limit: MAX_CLIENT_ROWS,
        });
    }

    let mut rows = Vec::with_capacity(data.len());
    for entry in data {
        // A row this adapter cannot read is skipped rather than failing the whole table: a
        // controller may add row shapes this parser has never seen.
        if let Ok(row) = row_from_json(entry) {
            rows.push(row);
        }
    }
    Ok(ClientTable::from_rows(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn integration_pagination_counts_skipped_rows_and_keeps_usable_clients() {
        let mut scan = NetworkScan { site_id: Some(uuid::Uuid::nil()), ..Default::default() };
        let first = json!({"offset":0,"limit":4,"count":4,"totalCount":5,"data":[
            {"type":"NEW","macAddress":"001122334455"},
            {"type":"WIRED"},
            {"type":"WIRELESS","macAddress":"invalid"},
            {"type":"WIRED","macAddress":"001122334466","name":"x".repeat(65),"ipAddress":"bad\ntext"}
        ]});
        assert_eq!(scan.accept(first.to_string().as_bytes(), "default"), Ok(None));
        let last = json!({"offset":4,"limit":4,"count":1,"totalCount":5,"data":[
            {"type":"WIRELESS","macAddress":"aa:bb:cc:dd:ee:ff","name":"phone"}
        ]});
        let table = scan.accept(last.to_string().as_bytes(), "default").unwrap().unwrap();
        assert_eq!(table.len(), 2);
        let wired = table.get(&MacAddress::parse("001122334466").unwrap()).unwrap();
        assert_eq!((&wired.hostname, &wired.address), (&None, &None));
        let phone = table.get(&MacAddress::parse("aabbccddeeff").unwrap()).unwrap();
        assert_eq!((phone.wired, phone.hostname.as_deref()), (Some(false), Some("phone")));
    }

    #[test]
    fn parses_the_three_accepted_mac_spellings() {
        let expected = MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(MacAddress::parse("aa:bb:cc:dd:ee:ff"), Ok(expected));
        assert_eq!(MacAddress::parse("AA-BB-CC-DD-EE-FF"), Ok(expected));
        assert_eq!(MacAddress::parse("aabbccddeeff"), Ok(expected));
        assert_eq!(expected.to_canonical(), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn refuses_malformed_macs() {
        for bad in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "zz:bb:cc:dd:ee:ff",
            "aa:bb:cc:dd:ee:gg",
            "aabbccddeeffaa",
            "aa::bb:cc:dd:ee:ff",
            "aa:bb-cc:dd:ee:ff",
        ] {
            assert!(
                MacAddress::parse(bad).is_err(),
                "{bad:?} must not parse as a MAC address"
            );
        }
        // Surrounding whitespace is trimmed, because an operator pastes these.
        assert_eq!(
            MacAddress::parse(" aa:bb:cc:dd:ee:ff "),
            Ok(MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]))
        );
    }

    #[test]
    fn parses_a_table_and_orders_it_by_mac() {
        let body = json!({
            "meta": { "rc": "ok" },
            "data": [
                { "mac": "ff:ee:dd:cc:bb:aa", "hostname": "phone", "is_wired": false },
                { "mac": "aa:bb:cc:dd:ee:ff", "name": "laptop", "is_wired": true, "ip": "192.0.2.4" }
            ]
        });
        let table = parse_client_table(body.to_string().as_bytes()).expect("parses");
        assert_eq!(table.len(), 2);
        assert_eq!(
            table.rows()[0].mac.to_canonical(),
            "aa:bb:cc:dd:ee:ff",
            "rows are ordered by MAC address"
        );
        assert_eq!(table.rows()[0].wired, Some(true));
        assert_eq!(table.rows()[1].hostname.as_deref(), Some("phone"));
    }

    #[test]
    fn an_error_envelope_is_not_an_empty_site() {
        let body = json!({ "meta": { "rc": "error", "msg": "api.err.LoginRequired" }, "data": [] });
        assert_eq!(
            parse_client_table(body.to_string().as_bytes()),
            Err(NetworkError::ApiError)
        );
    }

    #[test]
    fn a_missing_data_array_is_refused() {
        let body = json!({ "meta": { "rc": "ok" } });
        assert_eq!(
            parse_client_table(body.to_string().as_bytes()),
            Err(NetworkError::MissingData)
        );
    }

    #[test]
    fn unusable_rows_are_skipped_and_hostile_fields_are_refused() {
        let body = json!({
            "meta": { "rc": "ok" },
            "data": [
                { "mac": "aa:bb:cc:dd:ee:ff", "hostname": "ok" },
                { "hostname": "no mac at all" },
                { "mac": "not-a-mac" },
                { "mac": "bb:bb:cc:dd:ee:ff", "hostname": "x".repeat(MAX_HOSTNAME_LEN + 1) }
            ]
        });
        let table = parse_client_table(body.to_string().as_bytes()).expect("parses");
        assert_eq!(table.len(), 1, "only the one usable row survives");
    }

    #[test]
    fn a_table_beyond_the_row_cap_is_refused() {
        let rows: Vec<Value> = (0..(MAX_CLIENT_ROWS + 1))
            .map(|index| {
                json!({ "mac": format!("aa:bb:cc:dd:{:02x}:{:02x}", index / 256, index % 256) })
            })
            .collect();
        let body = json!({ "meta": { "rc": "ok" }, "data": rows });
        assert_eq!(
            parse_client_table(body.to_string().as_bytes()),
            Err(NetworkError::TooManyClients {
                limit: MAX_CLIENT_ROWS
            })
        );
    }

    #[test]
    fn fuzzed_bodies_parse_or_error() {
        let mut state = 0x0f0e_0d0c_0b0a_0908u64;
        for length in 0..64usize {
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push((state & 0xff) as u8);
            }
            let _ = parse_client_table(&bytes);
        }
    }
}
