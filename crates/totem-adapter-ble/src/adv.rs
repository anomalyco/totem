//! Pure Bluetooth Low Energy advertisement framing.
//!
//! A scanner hands this crate two things: the address the packet came from and the raw
//! advertising payload. Everything in this module is a function from those bytes to values.
//! No decoder here allocates, reads a clock, opens a descriptor or aborts the process, so the
//! same payload always produces the same values.
//!
//! # Advertising payload grammar
//!
//! The payload is a sequence of Advertising Data (AD) elements. Each element is one length
//! byte, one AD-type byte and `length - 1` data bytes. A length byte of zero, or a length that
//! runs past the end of the buffer, ends the walk: the payload is untrusted, so a truncated
//! element is treated as the end of the payload rather than as a reason to guess.
//!
//! # Sources
//!
//! The element grammar and the AD types used here come from the Bluetooth SIG *Generic Access
//! Profile* assigned numbers
//! (<https://btprodspecificationrefs.blob.core.windows.net/assigned-numbers/Assigned%20Number%20Types/Generic%20Access%20Profile.pdf>).
//! The BTHome format documentation quotes the same grammar
//! (<https://bthome.io/format/>). Nothing here is copied from another project.

use std::fmt;

/// Largest advertising payload this crate accepts, in bytes.
///
/// Legacy advertising carries at most 31 bytes; extended advertising raises the ceiling to
/// 254. The bound is enforced before any decoder runs, so no protocol module has to defend
/// against an unbounded input on its own.
pub const MAX_ADV_PAYLOAD_LEN: usize = 255;

/// AD type: discoverability flags.
pub const AD_TYPE_FLAGS: u8 = 0x01;
/// AD type: incomplete list of 16-bit service UUIDs.
pub const AD_TYPE_INCOMPLETE_16BIT_UUIDS: u8 = 0x02;
/// AD type: complete list of 16-bit service UUIDs.
pub const AD_TYPE_COMPLETE_16BIT_UUIDS: u8 = 0x03;
/// AD type: shortened local name.
pub const AD_TYPE_SHORTENED_LOCAL_NAME: u8 = 0x08;
/// AD type: complete local name.
pub const AD_TYPE_COMPLETE_LOCAL_NAME: u8 = 0x09;
/// AD type: service data with a 16-bit service UUID.
pub const AD_TYPE_SERVICE_DATA_16BIT: u8 = 0x16;
/// AD type: manufacturer specific data.
pub const AD_TYPE_MANUFACTURER_SPECIFIC: u8 = 0xFF;

/// A 48-bit Bluetooth device address, most significant octet first.
///
/// The octet order is the order a scanner reports and the order every protocol in this crate
/// documents, so one address has exactly one meaning here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Builds an address from its six octets, most significant first.
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the six octets, most significant first.
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// Returns `true` when every octet is `0xFF`.
    ///
    /// Several vendor formats use an all-ones address to mean "not reported", so a decoder can
    /// tell a missing address from a real one.
    pub const fn is_all_ones(self) -> bool {
        let [a, b, c, d, e, f] = self.0;
        a == 0xFF && b == 0xFF && c == 0xFF && d == 0xFF && e == 0xFF && f == 0xFF
    }

    /// Parses twelve hexadecimal digits, optionally separated by `:` or `-`.
    ///
    /// Strict on purpose: exactly six octets, no whitespace, no `0x` prefix, no leading
    /// separator and no trailing one, and a separator only ever between two complete octets.
    /// One spelling therefore has exactly one meaning, and a bus payload cannot smuggle a
    /// second address past this check.
    pub fn from_hex(raw: &str) -> Option<Self> {
        let mut octets = [0u8; 6];
        let mut index = 0usize;
        let mut high: Option<u8> = None;
        let mut separator_pending = false;
        for ch in raw.chars() {
            if ch == ':' || ch == '-' {
                if high.is_some() || index == 0 {
                    return None;
                }
                separator_pending = true;
                continue;
            }
            separator_pending = false;
            let digit = hex_value(ch)?;
            match high {
                None => high = Some(digit),
                Some(previous) => {
                    let slot = octets.get_mut(index)?;
                    *slot = (previous << 4) | digit;
                    index = index.checked_add(1)?;
                    high = None;
                }
            }
        }
        if high.is_some() || separator_pending || index != 6 {
            return None;
        }
        Some(Self(octets))
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for octet in self.0 {
            write!(f, "{octet:02x}")?;
        }
        Ok(())
    }
}

/// Returns the numeric value of one hexadecimal digit, or `None` for anything else.
pub fn hex_value(ch: char) -> Option<u8> {
    let digit = ch.to_digit(16)?;
    u8::try_from(digit).ok()
}

/// One Advertising Data element: its AD type and the bytes that follow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdElement<'a> {
    /// AD type byte.
    pub ad_type: u8,
    /// Element data, excluding the length byte and the AD type byte.
    pub data: &'a [u8],
}

/// Borrowing walk over the AD elements of one advertising payload.
///
/// The walk stops at the first malformed element instead of reporting an error, because every
/// caller in this crate treats a truncated tail as "the payload ended here".
#[derive(Debug, Clone)]
pub struct AdElements<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for AdElements<'a> {
    type Item = AdElement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let length = usize::from(*self.rest.first()?);
        if length == 0 {
            self.rest = &[];
            return None;
        }
        let end = length.checked_add(1)?;
        let element = self.rest.get(..end)?;
        let ad_type = *element.get(1)?;
        let data = element.get(2..)?;
        self.rest = match self.rest.get(end..) {
            Some(rest) => rest,
            None => &[],
        };
        Some(AdElement { ad_type, data })
    }
}

/// Walks the AD elements of one advertising payload.
pub fn ad_elements(payload: &[u8]) -> AdElements<'_> {
    AdElements { rest: payload }
}

/// Splits a little-endian 16-bit identifier from the front of `data`.
fn split_le_u16(data: &[u8]) -> Option<(u16, &[u8])> {
    let low = *data.first()?;
    let high = *data.get(1)?;
    let rest = data.get(2..)?;
    Some((u16::from_le_bytes([low, high]), rest))
}

/// Returns the payload of the first service-data element for `uuid`, without the UUID bytes.
///
/// Service UUIDs appear little-endian on the wire, which is why `0xFCD2` is looked for as the
/// byte pair `D2 FC`.
pub fn service_data_16(payload: &[u8], uuid: u16) -> Option<&[u8]> {
    for element in ad_elements(payload) {
        if element.ad_type != AD_TYPE_SERVICE_DATA_16BIT {
            continue;
        }
        let Some((found, data)) = split_le_u16(element.data) else {
            continue;
        };
        if found == uuid {
            return Some(data);
        }
    }
    None
}

/// Returns the payload of the first manufacturer-data element for `company_id`, without the
/// two company-identifier bytes.
pub fn manufacturer_data(payload: &[u8], company_id: u16) -> Option<&[u8]> {
    for element in ad_elements(payload) {
        if element.ad_type != AD_TYPE_MANUFACTURER_SPECIFIC {
            continue;
        }
        let Some((found, data)) = split_le_u16(element.data) else {
            continue;
        };
        if found == company_id {
            return Some(data);
        }
    }
    None
}

/// Returns the advertised local name, preferring the complete name over the shortened one.
///
/// The name is returned as borrowed text and is never trimmed, truncated or rewritten here;
/// the caller that turns it into a Totem path is the one that sanitises it.
pub fn local_name(payload: &[u8]) -> Option<&str> {
    let mut shortened: Option<&str> = None;
    for element in ad_elements(payload) {
        if element.ad_type == AD_TYPE_COMPLETE_LOCAL_NAME {
            return std::str::from_utf8(element.data).ok();
        }
        if element.ad_type == AD_TYPE_SHORTENED_LOCAL_NAME && shortened.is_none() {
            shortened = std::str::from_utf8(element.data).ok();
        }
    }
    shortened
}

/// One advertisement exactly as a source reported it.
///
/// The payload is owned because a source may hand this crate a buffer it reuses; the decoders
/// only ever borrow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAdvertisement {
    /// Address the packet came from.
    pub mac: MacAddress,
    /// Received signal strength in dBm, when the source reports one.
    pub rssi: Option<i8>,
    /// Raw advertising payload, AD elements and all.
    pub payload: Vec<u8>,
}

impl RawAdvertisement {
    /// Builds an advertisement from an address, an optional RSSI and a payload.
    pub fn new(mac: MacAddress, rssi: Option<i8>, payload: Vec<u8>) -> Self {
        Self { mac, rssi, payload }
    }
}
