//! Clean-room HAP TLV8 (Type-Length-Value, 8-bit tag & 8-bit length) codec.
//!
//! Implements HAP Specification (Non-Commercial Version, Release R2) Section 12.1:
//! - Values longer than 255 bytes are fragmented across consecutive items with the same tag.
//! - Consecutive fragments with the same non-separator tag are reassembled on decode.
//! - `0xFF` (`Separator`, zero length) delimits repeated records in lists such as `/pairings`.

use thiserror::Error;

/// Maximum payload length per single TLV8 wire fragment.
pub const MAX_FRAGMENT_LEN: usize = 255;

/// HAP Pairing TLV8 tag values (HAP R2 Table 4-6).
pub struct TlvTag;

impl TlvTag {
    pub const METHOD: u8 = 0x00;
    pub const IDENTIFIER: u8 = 0x01;
    pub const SALT: u8 = 0x02;
    pub const PUBLIC_KEY: u8 = 0x03;
    pub const PROOF: u8 = 0x04;
    pub const ENCRYPTED_DATA: u8 = 0x05;
    pub const STATE: u8 = 0x06;
    pub const ERROR: u8 = 0x07;
    pub const RETRY_DELAY: u8 = 0x08;
    pub const CERTIFICATE: u8 = 0x09;
    pub const SIGNATURE: u8 = 0x0A;
    pub const PERMISSIONS: u8 = 0x0B;
    pub const FRAGMENT_DATA: u8 = 0x0C;
    pub const FRAGMENT_LAST: u8 = 0x0D;
    pub const FLAGS: u8 = 0x13;
    pub const SEPARATOR: u8 = 0xFF;
}

/// HAP Pairing method values (HAP R2 Table 4-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PairingMethod {
    PairSetup = 0x00,
    PairSetupWithAuth = 0x01,
    PairVerify = 0x02,
    AddPairing = 0x03,
    RemovePairing = 0x04,
    ListPairings = 0x05,
}

impl TryFrom<u8> for PairingMethod {
    type Error = TlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::PairSetup),
            0x01 => Ok(Self::PairSetupWithAuth),
            0x02 => Ok(Self::PairVerify),
            0x03 => Ok(Self::AddPairing),
            0x04 => Ok(Self::RemovePairing),
            0x05 => Ok(Self::ListPairings),
            other => Err(TlvError::InvalidValue {
                tag: TlvTag::METHOD,
                detail: format!("unknown pairing method 0x{other:02x}"),
            }),
        }
    }
}

/// HAP Pairing error codes (HAP R2 Table 4-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TlvErrorCode {
    Unknown = 0x01,
    Authentication = 0x02,
    Backoff = 0x03,
    MaxPeers = 0x04,
    MaxTries = 0x05,
    Unavailable = 0x06,
    Busy = 0x07,
}

impl TryFrom<u8> for TlvErrorCode {
    type Error = TlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Unknown),
            0x02 => Ok(Self::Authentication),
            0x03 => Ok(Self::Backoff),
            0x04 => Ok(Self::MaxPeers),
            0x05 => Ok(Self::MaxTries),
            0x06 => Ok(Self::Unavailable),
            0x07 => Ok(Self::Busy),
            other => Err(TlvError::InvalidValue {
                tag: TlvTag::ERROR,
                detail: format!("unknown TLV error code 0x{other:02x}"),
            }),
        }
    }
}

/// HAP Controller permission levels (HAP R2 Table 4-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum PairingPermissions {
    RegularUser = 0x00,
    Admin = 0x01,
}

impl PairingPermissions {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

impl TryFrom<u8> for PairingPermissions {
    type Error = TlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::RegularUser),
            0x01 => Ok(Self::Admin),
            other => Err(TlvError::InvalidValue {
                tag: TlvTag::PERMISSIONS,
                detail: format!("unknown permissions 0x{other:02x}"),
            }),
        }
    }
}

/// Errors produced while decoding or validating TLV8 payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlvError {
    #[error("truncated TLV8 frame at byte offset {offset}")]
    Truncated { offset: usize },

    #[error("TLV8 separator tag (0xFF) must have length 0, got {len}")]
    NonEmptySeparator { len: usize },

    #[error("missing required TLV8 tag 0x{tag:02x}")]
    MissingTag { tag: u8 },

    #[error("invalid TLV8 value for tag 0x{tag:02x}: {detail}")]
    InvalidValue { tag: u8, detail: String },
}

/// A single logical TLV8 item (already reassembled across >255-byte fragments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvItem {
    pub tag: u8,
    pub value: Vec<u8>,
}

impl TlvItem {
    pub fn new(tag: u8, value: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            value: value.into(),
        }
    }

    pub fn u8(tag: u8, value: u8) -> Self {
        Self {
            tag,
            value: vec![value],
        }
    }

    pub fn separator() -> Self {
        Self {
            tag: TlvTag::SEPARATOR,
            value: Vec::new(),
        }
    }
}

/// Collection of logical TLV8 items with lookup and fragmentation-aware codec helpers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlvList(pub Vec<TlvItem>);

impl TlvList {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, tag: u8, value: impl Into<Vec<u8>>) -> &mut Self {
        self.0.push(TlvItem::new(tag, value));
        self
    }

    pub fn push_u8(&mut self, tag: u8, value: u8) -> &mut Self {
        self.0.push(TlvItem::u8(tag, value));
        self
    }

    pub fn push_separator(&mut self) -> &mut Self {
        self.0.push(TlvItem::separator());
        self
    }

    pub fn items(&self) -> &[TlvItem] {
        &self.0
    }

    pub fn get(&self, tag: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|item| item.tag == tag)
            .map(|item| item.value.as_slice())
    }

    pub fn require(&self, tag: u8) -> Result<&[u8], TlvError> {
        self.get(tag).ok_or(TlvError::MissingTag { tag })
    }

    pub fn get_u8(&self, tag: u8) -> Result<Option<u8>, TlvError> {
        let Some(bytes) = self.get(tag) else {
            return Ok(None);
        };
        if bytes.len() != 1 {
            return Err(TlvError::InvalidValue {
                tag,
                detail: format!("expected 1 byte, got {}", bytes.len()),
            });
        }
        Ok(Some(bytes[0]))
    }

    pub fn require_u8(&self, tag: u8) -> Result<u8, TlvError> {
        self.get_u8(tag)?.ok_or(TlvError::MissingTag { tag })
    }

    /// Encodes all items into HAP TLV8 wire bytes, automatically fragmenting
    /// values larger than 255 bytes into consecutive chunks with the same tag.
    pub fn encode(&self) -> Vec<u8> {
        encode(&self.0)
    }

    /// Decodes HAP TLV8 wire bytes, reassembling consecutive same-tag fragments.
    pub fn decode(bytes: &[u8]) -> Result<Self, TlvError> {
        Ok(Self(decode(bytes)?))
    }

    /// Splits a TLV list into sub-lists delimited by `TlvTag::SEPARATOR` (`0xFF`).
    pub fn split_by_separator(&self) -> Vec<TlvList> {
        let mut groups = Vec::new();
        let mut current = Vec::new();
        for item in &self.0 {
            if item.tag == TlvTag::SEPARATOR {
                if !current.is_empty() {
                    groups.push(TlvList(std::mem::take(&mut current)));
                }
            } else {
                current.push(item.clone());
            }
        }
        if !current.is_empty() {
            groups.push(TlvList(current));
        }
        groups
    }
}

/// Encodes a slice of `TlvItem`s into HAP TLV8 wire format.
///
/// Any item whose value exceeds 255 bytes is split into consecutive fragments
/// of up to 255 bytes carrying the same tag, per HAP R2 Section 12.1.1.
pub fn encode(items: &[TlvItem]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_tag: Option<u8> = None;

    for item in items {
        if item.tag == TlvTag::SEPARATOR {
            out.push(TlvTag::SEPARATOR);
            out.push(0);
            prev_tag = Some(TlvTag::SEPARATOR);
            continue;
        }

        // Two distinct consecutive items with the same tag must be separated by 0xFF
        // so the decoder does not coalesce them as fragments of one value.
        if prev_tag == Some(item.tag) {
            out.push(TlvTag::SEPARATOR);
            out.push(0);
        }

        if item.value.is_empty() {
            out.push(item.tag);
            out.push(0);
        } else {
            for chunk in item.value.chunks(MAX_FRAGMENT_LEN) {
                out.push(item.tag);
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
        }
        prev_tag = Some(item.tag);
    }

    out
}

/// Decodes HAP TLV8 wire bytes into logical `TlvItem`s, reassembling
/// consecutive fragments with identical non-separator tags.
pub fn decode(bytes: &[u8]) -> Result<Vec<TlvItem>, TlvError> {
    let mut out: Vec<TlvItem> = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        if offset + 2 > bytes.len() {
            return Err(TlvError::Truncated { offset });
        }
        let tag = bytes[offset];
        let len = bytes[offset + 1] as usize;
        offset += 2;

        if offset + len > bytes.len() {
            return Err(TlvError::Truncated { offset: offset - 2 });
        }
        let slice = &bytes[offset..offset + len];
        offset += len;

        if tag == TlvTag::SEPARATOR {
            if len != 0 {
                return Err(TlvError::NonEmptySeparator { len });
            }
            out.push(TlvItem::separator());
            continue;
        }

        if let Some(last) = out.last_mut() {
            if last.tag == tag {
                last.value.extend_from_slice(slice);
                continue;
            }
        }

        out.push(TlvItem::new(tag, slice.to_vec()));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_fragmented_over_255_bytes() {
        let large_key: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let mut list = TlvList::new();
        list.push_u8(TlvTag::STATE, 0x02)
            .push(TlvTag::PUBLIC_KEY, large_key.clone())
            .push(TlvTag::SALT, vec![0xAB; 16]);

        let wire = list.encode();
        // 600 bytes -> 255 + 255 + 90 = 3 fragments -> 3 * 2 = 6 header bytes
        // Plus State (3 bytes) + Salt (18 bytes) = 627 bytes total.
        assert_eq!(wire.len(), 3 + (257 + 257 + 92) + 18);

        let decoded = TlvList::decode(&wire).expect("decode must succeed");
        assert_eq!(decoded.require_u8(TlvTag::STATE).unwrap(), 0x02);
        assert_eq!(decoded.require(TlvTag::PUBLIC_KEY).unwrap(), &large_key[..]);
        assert_eq!(decoded.require(TlvTag::SALT).unwrap(), &[0xAB; 16]);
    }

    #[test]
    fn roundtrip_exact_multiple_of_255_bytes() {
        let payload = vec![0x42; 510];
        let encoded = encode(&[TlvItem::new(TlvTag::ENCRYPTED_DATA, payload.clone())]);
        assert_eq!(encoded.len(), 257 + 257);
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].value, payload);
    }

    #[test]
    fn separator_preserves_repeated_records() {
        let mut list = TlvList::new();
        list.push(TlvTag::IDENTIFIER, b"ctrl-1".to_vec())
            .push_u8(TlvTag::PERMISSIONS, 0x01)
            .push_separator()
            .push(TlvTag::IDENTIFIER, b"ctrl-2".to_vec())
            .push_u8(TlvTag::PERMISSIONS, 0x00);

        let wire = list.encode();
        let decoded = TlvList::decode(&wire).unwrap();
        let groups = decoded.split_by_separator();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].require(TlvTag::IDENTIFIER).unwrap(), b"ctrl-1");
        assert_eq!(groups[1].require(TlvTag::IDENTIFIER).unwrap(), b"ctrl-2");
    }

    #[test]
    fn rejects_truncated_frame() {
        assert!(matches!(
            decode(&[TlvTag::PUBLIC_KEY, 10, 1, 2, 3]),
            Err(TlvError::Truncated { offset: 0 })
        ));
    }

    #[test]
    fn rejects_non_empty_separator() {
        assert!(matches!(
            decode(&[TlvTag::SEPARATOR, 1, 0x00]),
            Err(TlvError::NonEmptySeparator { len: 1 })
        ));
    }
}
