//! A minimal, pure binary property list (`bplist00`) encoder and decoder.
//!
//! Companion Link control messages and AirPlay `/info` replies are property-list documents, so
//! this adapter needs to read and write them. It needs *no* external crate to do that: the
//! format is a fixed header, a table of object offsets and a 32-byte trailer, all of it
//! documented in Apple's property-list programming guide and reproduced here from that
//! description.
//!
//! Everything in this module is a function from values to values. Nothing here reads a clock,
//! opens a socket or allocates more than the documented caps allow, which is what
//! `tests/boundary_rules.rs` enforces.
//!
//! # What is supported
//!
//! | Marker | Type |
//! | --- | --- |
//! | `0x08` / `0x09` | `false` / `true` |
//! | `0x1n` | integer, `1 << n` bytes |
//! | `0x2n` | real, `1 << n` bytes (4- and 8-byte forms) |
//! | `0x4n` | data |
//! | `0x5n` | ASCII string |
//! | `0x6n` | UTF-16BE string |
//! | `0xAn` | array |
//! | `0xDn` | dictionary |
//!
//! `null`, `fill`, `date`, `UID` and `set` markers are refused rather than guessed at, because
//! no message this adapter speaks uses them.
//!
//! # Bounds
//!
//! A document is refused when it is larger than [`MAX_DOCUMENT_BYTES`], holds more than
//! [`MAX_OBJECTS`] objects, nests deeper than [`MAX_DEPTH`] levels, or has a container with more
//! than [`MAX_CONTAINER_ITEMS`] entries. A self-referential document therefore terminates with
//! [`BplistError::DepthExceeded`] instead of recursing forever, and an object reference outside
//! the table is [`BplistError::BadReference`].
//!
//! # Determinism
//!
//! [`encode`] writes dictionary keys in byte order (they arrive in a [`BTreeMap`]) and picks the
//! narrowest integer width that fits, so the same value always produces the same bytes.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::bplist::{self, Value};
//!
//! let document = Value::dict([
//!     ("_i", Value::string("appletv.remote_key")),
//!     ("_x", Value::Integer(7)),
//!     ("_p", Value::dict([("key", Value::string("select"))])),
//! ]);
//!
//! let bytes = bplist::encode(&document)?;
//! assert_eq!(&bytes[..8], b"bplist00");
//! assert_eq!(bplist::decode(&bytes)?, document);
//! # Ok::<(), totem_adapter_appletv::bplist::BplistError>(())
//! ```

use std::collections::BTreeMap;

/// The eight bytes every binary property list starts with.
pub const BPLIST_MAGIC: &[u8; 8] = b"bplist00";
/// Length of the fixed header, which is the magic alone.
pub const HEADER_LEN: usize = 8;
/// Length of the fixed trailer that closes every document.
pub const TRAILER_LEN: usize = 32;
/// Largest document this codec encodes or decodes, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Largest number of objects in one document.
pub const MAX_OBJECTS: usize = 4096;
/// Deepest nesting this codec follows.
pub const MAX_DEPTH: usize = 16;
/// Largest number of entries in one array or dictionary.
pub const MAX_CONTAINER_ITEMS: usize = 1024;
/// Largest string or data blob, in bytes.
pub const MAX_BLOB_BYTES: usize = 64 * 1024;

/// One property-list value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// A boolean.
    Bool(bool),
    /// A signed integer. One-, two- and four-byte forms decode as unsigned; the eight-byte form
    /// is two's complement.
    Integer(i64),
    /// A finite real number.
    Real(f64),
    /// A string; written as ASCII when it can be and as UTF-16BE otherwise.
    String(String),
    /// A byte string.
    Data(Vec<u8>),
    /// An ordered list.
    Array(Vec<Value>),
    /// A keyed map. Keys are strings, so iteration order is byte order.
    Dict(BTreeMap<String, Value>),
}

impl Value {
    /// Wraps a string.
    #[must_use]
    pub fn string(text: impl Into<String>) -> Self {
        Self::String(text.into())
    }

    /// Wraps a byte string.
    #[must_use]
    pub fn data(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Data(bytes.into())
    }

    /// Wraps a list.
    #[must_use]
    pub fn array<I: IntoIterator<Item = Value>>(items: I) -> Self {
        Self::Array(items.into_iter().collect())
    }

    /// Wraps a map. Later entries with the same key replace earlier ones.
    #[must_use]
    pub fn dict<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = (S, Value)>,
        S: Into<String>,
    {
        Self::Dict(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    /// Borrows the string payload, when this is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Reads the integer payload, when this is an integer.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    /// Reads a number as a real, accepting both integer and real markers.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(value) => Some(*value as f64),
            Self::Real(value) => Some(*value),
            _ => None,
        }
    }

    /// Reads the boolean payload, when this is a boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Borrows the byte payload, when this is data.
    #[must_use]
    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// Borrows the entries, when this is an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Borrows the entries, when this is a dictionary.
    #[must_use]
    pub fn as_dict(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    /// Looks one key up in a dictionary; `None` for any other shape.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_dict().and_then(|entries| entries.get(key))
    }

    /// Reads text from either a string or data that happens to be valid UTF-8.
    ///
    /// Devices disagree about whether a short identifier travels as a string or as data, so
    /// every reader in this crate asks this question rather than assuming one of the two.
    #[must_use]
    pub fn text(&self) -> Option<String> {
        match self {
            Self::String(text) => Some(text.clone()),
            Self::Data(bytes) => String::from_utf8(bytes.clone()).ok(),
            _ => None,
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::String(text.to_owned())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Self::String(text)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Real(value)
    }
}

/// Everything that can go wrong reading or writing a property list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BplistError {
    /// The input is shorter than a header plus a trailer.
    TooShort,
    /// The input does not start with [`BPLIST_MAGIC`].
    BadMagic,
    /// The trailer names a size, a count or an offset that cannot be right.
    BadTrailer,
    /// The document is larger than [`MAX_DOCUMENT_BYTES`].
    DocumentTooLarge {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// The document declares more objects than [`MAX_OBJECTS`].
    TooManyObjects {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// A container declares more entries than [`MAX_CONTAINER_ITEMS`].
    TooManyItems {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// The document nests deeper than [`MAX_DEPTH`].
    DepthExceeded {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// A string or data blob is larger than [`MAX_BLOB_BYTES`].
    BlobTooLarge {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// An object marker this codec does not implement, or a malformed one.
    BadMarker {
        /// The offending marker byte.
        marker: u8,
    },
    /// An object reference points outside the offset table.
    BadReference {
        /// The referenced index.
        index: u64,
    },
    /// An entry of the offset table points outside the object area.
    BadOffset {
        /// The position of the offending entry.
        index: usize,
    },
    /// The input ends in the middle of an object.
    Truncated,
    /// A string payload is not valid in the encoding its marker names.
    BadString,
    /// A real number was not finite, so it cannot be written.
    NonFiniteReal,
}

impl std::fmt::Display for BplistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => f.write_str("property list is shorter than a header and a trailer"),
            Self::BadMagic => f.write_str("property list does not start with bplist00"),
            Self::BadTrailer => f.write_str("property list trailer is inconsistent"),
            Self::DocumentTooLarge { limit } => {
                write!(f, "property list is larger than {limit} bytes")
            }
            Self::TooManyObjects { limit } => {
                write!(f, "property list declares more than {limit} objects")
            }
            Self::TooManyItems { limit } => {
                write!(f, "property list container holds more than {limit} entries")
            }
            Self::DepthExceeded { limit } => {
                write!(f, "property list nests deeper than {limit} levels")
            }
            Self::BlobTooLarge { limit } => {
                write!(f, "property list blob is larger than {limit} bytes")
            }
            Self::BadMarker { marker } => {
                write!(f, "property list marker {marker:#04x} is not supported")
            }
            Self::BadReference { index } => {
                write!(
                    f,
                    "property list references object {index}, which does not exist"
                )
            }
            Self::BadOffset { index } => {
                write!(
                    f,
                    "property list offset entry {index} points outside the objects"
                )
            }
            Self::Truncated => f.write_str("property list ends in the middle of an object"),
            Self::BadString => f.write_str("property list string is not valid in its encoding"),
            Self::NonFiniteReal => f.write_str("property list real number must be finite"),
        }
    }
}

/// One object of the flattened document, before it is written.
enum Node {
    /// A boolean.
    Bool(bool),
    /// An integer.
    Integer(i64),
    /// A real number.
    Real(f64),
    /// A string; the marker is chosen when it is written.
    Text(String),
    /// A byte string.
    Data(Vec<u8>),
    /// A list of object references.
    Array(Vec<usize>),
    /// A list of `(key reference, value reference)` pairs, in byte order of the keys.
    Dict(Vec<(usize, usize)>),
}

/// Flattens a value tree into the object table a document needs.
struct Flattener {
    nodes: Vec<Node>,
}

impl Flattener {
    fn push(&mut self, value: &Value, depth: usize) -> Result<usize, BplistError> {
        if depth > MAX_DEPTH {
            return Err(BplistError::DepthExceeded { limit: MAX_DEPTH });
        }
        if self.nodes.len() >= MAX_OBJECTS {
            return Err(BplistError::TooManyObjects { limit: MAX_OBJECTS });
        }

        match value {
            Value::Bool(flag) => self.nodes.push(Node::Bool(*flag)),
            Value::Integer(number) => self.nodes.push(Node::Integer(*number)),
            Value::Real(number) => {
                if !number.is_finite() {
                    return Err(BplistError::NonFiniteReal);
                }
                self.nodes.push(Node::Real(*number));
            }
            Value::String(text) => {
                if text.len() > MAX_BLOB_BYTES {
                    return Err(BplistError::BlobTooLarge {
                        limit: MAX_BLOB_BYTES,
                    });
                }
                self.nodes.push(Node::Text(text.clone()));
            }
            Value::Data(bytes) => {
                if bytes.len() > MAX_BLOB_BYTES {
                    return Err(BplistError::BlobTooLarge {
                        limit: MAX_BLOB_BYTES,
                    });
                }
                self.nodes.push(Node::Data(bytes.clone()));
            }
            Value::Array(items) => {
                if items.len() > MAX_CONTAINER_ITEMS {
                    return Err(BplistError::TooManyItems {
                        limit: MAX_CONTAINER_ITEMS,
                    });
                }
                let mut refs = Vec::with_capacity(items.len());
                for item in items {
                    refs.push(self.push(item, depth + 1)?);
                }
                self.nodes.push(Node::Array(refs));
            }
            Value::Dict(entries) => {
                if entries.len() > MAX_CONTAINER_ITEMS {
                    return Err(BplistError::TooManyItems {
                        limit: MAX_CONTAINER_ITEMS,
                    });
                }
                let mut pairs = Vec::with_capacity(entries.len());
                for (key, item) in entries {
                    if key.len() > MAX_BLOB_BYTES {
                        return Err(BplistError::BlobTooLarge {
                            limit: MAX_BLOB_BYTES,
                        });
                    }
                    if self.nodes.len() >= MAX_OBJECTS {
                        return Err(BplistError::TooManyObjects { limit: MAX_OBJECTS });
                    }
                    self.nodes.push(Node::Text(key.clone()));
                    let key_index = self.nodes.len() - 1;
                    let value_index = self.push(item, depth + 1)?;
                    pairs.push((key_index, value_index));
                }
                self.nodes.push(Node::Dict(pairs));
            }
        }

        Ok(self.nodes.len() - 1)
    }
}

/// The fewest bytes that can hold `max`, from the widths a property list allows.
fn int_width(max: u64) -> usize {
    if max <= 0xFF {
        1
    } else if max <= 0xFFFF {
        2
    } else if max <= 0xFFFF_FFFF {
        4
    } else {
        8
    }
}

/// Appends `value` as a big-endian integer of `width` bytes.
fn push_uint(out: &mut Vec<u8>, value: u64, width: usize) {
    let bytes = value.to_be_bytes();
    out.extend_from_slice(&bytes[bytes.len() - width..]);
}

/// Appends a marker plus its length, using the wide form when the length needs it.
fn push_length(out: &mut Vec<u8>, high: u8, len: usize) {
    if len < 0x0F {
        out.push(high | len as u8);
        return;
    }
    out.push(high | 0x0F);
    let width = int_width(len as u64);
    out.push(0x10 | width.trailing_zeros() as u8);
    push_uint(out, len as u64, width);
}

/// Appends one object's bytes.
fn encode_node(node: &Node, ref_size: usize, out: &mut Vec<u8>) {
    match node {
        Node::Bool(flag) => out.push(if *flag { 0x09 } else { 0x08 }),
        Node::Integer(number) => {
            let value = *number;
            if value < 0 {
                out.push(0x13);
                out.extend_from_slice(&value.to_be_bytes());
            } else {
                let width = int_width(value as u64);
                out.push(0x10 | width.trailing_zeros() as u8);
                push_uint(out, value as u64, width);
            }
        }
        Node::Real(number) => {
            out.push(0x23);
            out.extend_from_slice(&number.to_bits().to_be_bytes());
        }
        Node::Text(text) => {
            if text.is_ascii() {
                push_length(out, 0x50, text.len());
                out.extend_from_slice(text.as_bytes());
            } else {
                let units: Vec<u16> = text.encode_utf16().collect();
                push_length(out, 0x60, units.len());
                for unit in units {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
            }
        }
        Node::Data(bytes) => {
            push_length(out, 0x40, bytes.len());
            out.extend_from_slice(bytes);
        }
        Node::Array(refs) => {
            push_length(out, 0xA0, refs.len());
            for reference in refs {
                push_uint(out, *reference as u64, ref_size);
            }
        }
        Node::Dict(pairs) => {
            push_length(out, 0xD0, pairs.len());
            for (key, _) in pairs {
                push_uint(out, *key as u64, ref_size);
            }
            for (_, value) in pairs {
                push_uint(out, *value as u64, ref_size);
            }
        }
    }
}

/// Encodes one value as a complete `bplist00` document.
///
/// # Errors
///
/// [`BplistError::DepthExceeded`], [`BplistError::TooManyObjects`],
/// [`BplistError::TooManyItems`] or [`BplistError::BlobTooLarge`] when the value is larger than
/// the documented caps, [`BplistError::NonFiniteReal`] for a real number that is not finite, and
/// [`BplistError::DocumentTooLarge`] when the encoded document would exceed
/// [`MAX_DOCUMENT_BYTES`].
pub fn encode(value: &Value) -> Result<Vec<u8>, BplistError> {
    let mut flattener = Flattener { nodes: Vec::new() };
    let top = flattener.push(value, 0)?;
    let nodes = flattener.nodes;

    let ref_size = int_width((nodes.len() - 1) as u64);
    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::with_capacity(nodes.len());
    for node in &nodes {
        offsets.push(HEADER_LEN + body.len());
        encode_node(node, ref_size, &mut body);
    }

    let table_offset = HEADER_LEN + body.len();
    let largest_offset = offsets.iter().copied().max().unwrap_or(0) as u64;
    let offset_size = int_width(largest_offset);

    let total = table_offset + nodes.len() * offset_size + TRAILER_LEN;
    if total > MAX_DOCUMENT_BYTES {
        return Err(BplistError::DocumentTooLarge {
            limit: MAX_DOCUMENT_BYTES,
        });
    }

    let mut out: Vec<u8> = Vec::with_capacity(total);
    out.extend_from_slice(BPLIST_MAGIC);
    out.extend_from_slice(&body);
    for offset in &offsets {
        push_uint(&mut out, *offset as u64, offset_size);
    }
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_size as u8);
    out.push(ref_size as u8);
    out.extend_from_slice(&(nodes.len() as u64).to_be_bytes());
    out.extend_from_slice(&(top as u64).to_be_bytes());
    out.extend_from_slice(&(table_offset as u64).to_be_bytes());

    Ok(out)
}

/// A decoded document: the offset table plus a memo of the objects already read.
struct Reader<'a> {
    bytes: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    object_count: usize,
    memo: Vec<Option<Value>>,
}

impl<'a> Reader<'a> {
    /// Borrows `len` bytes at `pos`.
    fn take(&self, pos: usize, len: usize) -> Result<&'a [u8], BplistError> {
        let end = pos.checked_add(len).ok_or(BplistError::Truncated)?;
        self.bytes.get(pos..end).ok_or(BplistError::Truncated)
    }

    /// Reads an unsigned big-endian integer of `width` bytes.
    fn uint(&self, pos: usize, width: usize) -> Result<u64, BplistError> {
        let bytes = self.take(pos, width)?;
        let mut value = 0u64;
        for byte in bytes {
            value = (value << 8) | u64::from(*byte);
        }
        Ok(value)
    }

    /// Reads the length that follows a marker, returning it with the position after it.
    fn length(&self, pos: usize, nibble: u8) -> Result<(usize, usize), BplistError> {
        if nibble < 0x0F {
            return Ok((usize::from(nibble), pos));
        }
        let marker = *self.bytes.get(pos).ok_or(BplistError::Truncated)?;
        if marker & 0xF0 != 0x10 || marker & 0x0F > 3 {
            return Err(BplistError::BadMarker { marker });
        }
        let width = 1usize << (marker & 0x0F);
        let value = self.uint(pos + 1, width)?;
        usize::try_from(value)
            .map(|len| (len, pos + 1 + width))
            .map_err(|_| BplistError::DocumentTooLarge {
                limit: MAX_DOCUMENT_BYTES,
            })
    }

    /// Reads one object reference.
    fn reference(&self, pos: usize) -> Result<usize, BplistError> {
        let index = self.uint(pos, self.ref_size)?;
        if index >= self.object_count as u64 {
            return Err(BplistError::BadReference { index });
        }
        Ok(index as usize)
    }

    /// Decodes the object at `index`, memoizing it so shared references cost nothing.
    fn object(&mut self, index: usize, depth: usize) -> Result<Value, BplistError> {
        if depth > MAX_DEPTH {
            return Err(BplistError::DepthExceeded { limit: MAX_DEPTH });
        }
        if let Some(value) = self.memo.get(index).and_then(Option::as_ref) {
            return Ok(value.clone());
        }

        let offset = *self.offsets.get(index).ok_or(BplistError::BadReference {
            index: index as u64,
        })?;
        let marker = *self.bytes.get(offset).ok_or(BplistError::Truncated)?;
        let high = marker & 0xF0;
        let low = marker & 0x0F;

        let value = match high {
            0x00 => match marker {
                0x08 => Value::Bool(false),
                0x09 => Value::Bool(true),
                _ => return Err(BplistError::BadMarker { marker }),
            },
            0x10 => {
                if low > 3 {
                    return Err(BplistError::BadMarker { marker });
                }
                let width = 1usize << low;
                if width == 8 {
                    let bytes = self.take(offset + 1, 8)?;
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(bytes);
                    Value::Integer(i64::from_be_bytes(raw))
                } else {
                    Value::Integer(self.uint(offset + 1, width)? as i64)
                }
            }
            0x20 => match low {
                2 => {
                    let bytes = self.take(offset + 1, 4)?;
                    let mut raw = [0u8; 4];
                    raw.copy_from_slice(bytes);
                    Value::Real(f64::from(f32::from_be_bytes(raw)))
                }
                3 => {
                    let bytes = self.take(offset + 1, 8)?;
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(bytes);
                    Value::Real(f64::from_be_bytes(raw))
                }
                _ => return Err(BplistError::BadMarker { marker }),
            },
            0x40 => {
                let (len, start) = self.length(offset + 1, low)?;
                if len > MAX_BLOB_BYTES {
                    return Err(BplistError::BlobTooLarge {
                        limit: MAX_BLOB_BYTES,
                    });
                }
                Value::Data(self.take(start, len)?.to_vec())
            }
            0x50 => {
                let (len, start) = self.length(offset + 1, low)?;
                if len > MAX_BLOB_BYTES {
                    return Err(BplistError::BlobTooLarge {
                        limit: MAX_BLOB_BYTES,
                    });
                }
                let bytes = self.take(start, len)?;
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| BplistError::BadString)?
                    .to_owned();
                Value::String(text)
            }
            0x60 => {
                let (len, start) = self.length(offset + 1, low)?;
                if len > MAX_BLOB_BYTES {
                    return Err(BplistError::BlobTooLarge {
                        limit: MAX_BLOB_BYTES,
                    });
                }
                let bytes = self.take(start, len * 2)?;
                let units = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
                let text: Result<String, _> = char::decode_utf16(units).collect();
                Value::String(text.map_err(|_| BplistError::BadString)?)
            }
            0xA0 => {
                let (len, start) = self.length(offset + 1, low)?;
                if len > MAX_CONTAINER_ITEMS {
                    return Err(BplistError::TooManyItems {
                        limit: MAX_CONTAINER_ITEMS,
                    });
                }
                let mut items = Vec::with_capacity(len);
                for position in 0..len {
                    let reference = self.reference(start + position * self.ref_size)?;
                    items.push(self.object(reference, depth + 1)?);
                }
                Value::Array(items)
            }
            0xD0 => {
                let (len, start) = self.length(offset + 1, low)?;
                if len > MAX_CONTAINER_ITEMS {
                    return Err(BplistError::TooManyItems {
                        limit: MAX_CONTAINER_ITEMS,
                    });
                }
                let mut entries: BTreeMap<String, Value> = BTreeMap::new();
                for position in 0..len {
                    let key_ref = self.reference(start + position * self.ref_size)?;
                    let value_ref = self.reference(start + (len + position) * self.ref_size)?;
                    let key = match self.object(key_ref, depth + 1)? {
                        Value::String(text) => text,
                        _ => return Err(BplistError::BadString),
                    };
                    let value = self.object(value_ref, depth + 1)?;
                    entries.insert(key, value);
                }
                Value::Dict(entries)
            }
            _ => return Err(BplistError::BadMarker { marker }),
        };

        if let Some(slot) = self.memo.get_mut(index) {
            *slot = Some(value.clone());
        }
        Ok(value)
    }
}

/// Decodes one complete `bplist00` document.
///
/// # Errors
///
/// [`BplistError::TooShort`], [`BplistError::BadMagic`] or [`BplistError::BadTrailer`] when the
/// input is not a document at all; [`BplistError::DocumentTooLarge`] when it is over the cap;
/// and [`BplistError::BadMarker`], [`BplistError::BadReference`], [`BplistError::BadOffset`],
/// [`BplistError::Truncated`], [`BplistError::BadString`], [`BplistError::DepthExceeded`],
/// [`BplistError::TooManyItems`] or [`BplistError::BlobTooLarge`] when an object cannot be read
/// inside the documented bounds.
pub fn decode(bytes: &[u8]) -> Result<Value, BplistError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(BplistError::DocumentTooLarge {
            limit: MAX_DOCUMENT_BYTES,
        });
    }
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return Err(BplistError::TooShort);
    }
    if bytes[..HEADER_LEN] != BPLIST_MAGIC[..] {
        return Err(BplistError::BadMagic);
    }

    let trailer = &bytes[bytes.len() - TRAILER_LEN..];
    let offset_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    if !matches!(offset_size, 1 | 2 | 4 | 8) || !matches!(ref_size, 1 | 2 | 4 | 8) {
        return Err(BplistError::BadTrailer);
    }

    let mut raw = [0u8; 8];
    raw.copy_from_slice(&trailer[8..16]);
    let object_count = u64::from_be_bytes(raw);
    raw.copy_from_slice(&trailer[16..24]);
    let top = u64::from_be_bytes(raw);
    raw.copy_from_slice(&trailer[24..32]);
    let table_offset = u64::from_be_bytes(raw);

    if object_count == 0 || object_count > MAX_OBJECTS as u64 || top >= object_count {
        return Err(BplistError::BadTrailer);
    }
    let table_offset = usize::try_from(table_offset).map_err(|_| BplistError::BadTrailer)?;
    let object_count = object_count as usize;
    let table_end = table_offset
        .checked_add(
            object_count
                .checked_mul(offset_size)
                .ok_or(BplistError::BadTrailer)?,
        )
        .ok_or(BplistError::BadTrailer)?;
    if table_offset < HEADER_LEN || table_end > bytes.len() - TRAILER_LEN {
        return Err(BplistError::BadTrailer);
    }

    let mut offsets: Vec<usize> = Vec::with_capacity(object_count);
    for index in 0..object_count {
        let mut value = 0u64;
        let start = table_offset + index * offset_size;
        for byte in &bytes[start..start + offset_size] {
            value = (value << 8) | u64::from(*byte);
        }
        let offset = usize::try_from(value).map_err(|_| BplistError::BadOffset { index })?;
        if offset < HEADER_LEN || offset >= table_offset {
            return Err(BplistError::BadOffset { index });
        }
        offsets.push(offset);
    }

    let mut reader = Reader {
        bytes,
        offsets,
        ref_size,
        object_count,
        memo: vec![None; object_count],
    };
    reader.object(top as usize, 0)
}

impl std::error::Error for BplistError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(value: &Value) -> Vec<u8> {
        let bytes = encode(value).expect("value encodes");
        assert_eq!(&bytes[..HEADER_LEN], BPLIST_MAGIC);
        let decoded = decode(&bytes).expect("document decodes");
        assert_eq!(&decoded, value, "round trip must preserve the value");
        assert_eq!(
            encode(&decoded).expect("re-encodes"),
            bytes,
            "encoding must be deterministic"
        );
        bytes
    }

    #[test]
    fn scalars_round_trip() {
        round_trip(&Value::Bool(true));
        round_trip(&Value::Bool(false));
        round_trip(&Value::Integer(0));
        round_trip(&Value::Integer(255));
        round_trip(&Value::Integer(256));
        round_trip(&Value::Integer(65_535));
        round_trip(&Value::Integer(65_536));
        round_trip(&Value::Integer(4_294_967_295));
        round_trip(&Value::Integer(4_294_967_296));
        round_trip(&Value::Integer(-1));
        round_trip(&Value::Integer(i64::MIN));
        round_trip(&Value::Integer(i64::MAX));
        round_trip(&Value::Real(0.5));
        round_trip(&Value::Real(-1.25));
        round_trip(&Value::String(String::new()));
        round_trip(&Value::string("select"));
        round_trip(&Value::Data(Vec::new()));
        round_trip(&Value::Data(vec![0, 1, 2, 255]));
    }

    #[test]
    fn containers_round_trip() {
        round_trip(&Value::Array(Vec::new()));
        round_trip(&Value::array([Value::Integer(1), Value::string("two")]));
        round_trip(&Value::Dict(BTreeMap::new()));
        round_trip(&Value::dict([
            ("_i", Value::string("appletv.ping")),
            ("_x", Value::Integer(1)),
            ("_p", Value::Dict(BTreeMap::new())),
        ]));
    }

    #[test]
    fn a_deep_document_round_trips_and_a_deeper_one_is_refused() {
        let mut value = Value::Integer(1);
        for _ in 0..MAX_DEPTH {
            value = Value::array([value]);
        }
        round_trip(&value);

        let mut too_deep = Value::Integer(1);
        for _ in 0..(MAX_DEPTH + 2) {
            too_deep = Value::array([too_deep]);
        }
        assert!(matches!(
            encode(&too_deep),
            Err(BplistError::DepthExceeded { .. })
        ));
    }

    #[test]
    fn unicode_text_round_trips_as_utf16() {
        let value = Value::string("Café \u{1F3AC} tv");
        let bytes = round_trip(&value);
        assert!(
            bytes.iter().any(|byte| byte & 0xF0 == 0x60),
            "a non-ASCII string must use a UTF-16 marker: {bytes:?}"
        );
    }

    #[test]
    fn long_lengths_use_the_wide_form() {
        let value = Value::string("a".repeat(64));
        let bytes = round_trip(&value);
        assert!(bytes.contains(&0x5F), "a long string uses the wide length");
    }

    #[test]
    fn dict_keys_are_written_in_byte_order() {
        let value = Value::dict([
            ("z", Value::Integer(1)),
            ("a", Value::Integer(2)),
            ("m", Value::Integer(3)),
        ]);
        let first = encode(&value).expect("encodes");
        let second = encode(&value).expect("encodes again");
        assert_eq!(first, second);
        let keys: Vec<&String> = value.as_dict().expect("dict").keys().collect();
        assert_eq!(keys, vec!["a", "m", "z"]);
    }

    #[test]
    fn a_non_finite_real_is_refused() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                encode(&Value::Real(bad)),
                Err(BplistError::NonFiniteReal),
                "{bad}"
            );
        }
    }

    #[test]
    fn oversized_input_and_oversized_values_are_refused() {
        assert!(matches!(
            decode(&vec![0u8; MAX_DOCUMENT_BYTES + 1]),
            Err(BplistError::DocumentTooLarge { .. })
        ));
        assert!(matches!(
            encode(&Value::Data(vec![0u8; MAX_BLOB_BYTES + 1])),
            Err(BplistError::BlobTooLarge { .. })
        ));
        assert!(matches!(
            encode(&Value::array(
                (0..=MAX_CONTAINER_ITEMS).map(|index| Value::Integer(index as i64))
            )),
            Err(BplistError::TooManyItems { .. })
        ));
    }

    #[test]
    fn a_short_or_foreign_document_is_refused() {
        assert_eq!(decode(b"bplist00"), Err(BplistError::TooShort));
        let mut foreign = encode(&Value::Integer(1)).expect("encodes");
        foreign[0] = b'x';
        assert_eq!(decode(&foreign), Err(BplistError::BadMagic));
    }

    #[test]
    fn a_truncated_document_is_refused() {
        let bytes = encode(&Value::dict([("_i", Value::string("appletv.ping"))])).expect("encodes");
        for cut in [HEADER_LEN, bytes.len() - TRAILER_LEN - 1, bytes.len() - 1] {
            let err = decode(&bytes[..cut]).expect_err("a truncated document is refused");
            assert!(
                matches!(
                    err,
                    BplistError::TooShort | BplistError::BadTrailer | BplistError::Truncated
                ),
                "cut at {cut}: {err:?}"
            );
        }
    }

    /// A one-object document whose only object is an array referring to itself.
    fn self_referential_document() -> Vec<u8> {
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(BPLIST_MAGIC);
        bytes.push(0xA1); // array of one entry
        bytes.push(0x00); // referring to object 0
        bytes.push(HEADER_LEN as u8); // offset table: object 0 lives at byte 8
        bytes.extend_from_slice(&[0u8; 6]);
        bytes.push(1); // offset width
        bytes.push(1); // reference width
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&0u64.to_be_bytes());
        bytes.extend_from_slice(&10u64.to_be_bytes());
        bytes
    }

    #[test]
    fn a_self_referential_document_terminates() {
        let bytes = self_referential_document();
        assert!(matches!(
            decode(&bytes),
            Err(BplistError::DepthExceeded { .. })
        ));
    }

    #[test]
    fn a_reference_outside_the_table_is_refused() {
        let mut bytes = self_referential_document();
        bytes[9] = 0x05; // object 5 does not exist
        assert_eq!(decode(&bytes), Err(BplistError::BadReference { index: 5 }));
    }

    #[test]
    fn an_offset_outside_the_objects_is_refused() {
        let mut bytes = self_referential_document();
        bytes[10] = 0x0A; // object 0 cannot start at the offset table itself
        assert_eq!(decode(&bytes), Err(BplistError::BadOffset { index: 0 }));
    }

    #[test]
    fn unsupported_markers_are_refused_rather_than_guessed_at() {
        for marker in [0x00u8, 0x0F, 0x33, 0x80, 0xC0] {
            let mut bytes = self_referential_document();
            bytes[8] = marker;
            assert_eq!(
                decode(&bytes),
                Err(BplistError::BadMarker { marker }),
                "{marker:#04x}"
            );
        }
    }

    #[test]
    fn an_inconsistent_trailer_is_refused() {
        let base = encode(&Value::Integer(1)).expect("encodes");

        let mut zero_objects = base.clone();
        let len = zero_objects.len();
        zero_objects[len - 24..len - 16].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(decode(&zero_objects), Err(BplistError::BadTrailer));

        let mut bad_top = base.clone();
        let len = bad_top.len();
        bad_top[len - 16..len - 8].copy_from_slice(&99u64.to_be_bytes());
        assert_eq!(decode(&bad_top), Err(BplistError::BadTrailer));

        let mut bad_width = base;
        let len = bad_width.len();
        bad_width[len - 26] = 3; // not a width a property list allows
        assert_eq!(decode(&bad_width), Err(BplistError::BadTrailer));
    }

    #[test]
    fn accessors_read_only_the_shape_they_name() {
        let value = Value::dict([
            ("flag", Value::Bool(true)),
            ("count", Value::Integer(3)),
            ("ratio", Value::Real(0.25)),
            ("text", Value::string("hello")),
            ("blob", Value::Data(b"bytes".to_vec())),
            ("list", Value::array([Value::Integer(1)])),
        ]);

        assert_eq!(value.get("flag").and_then(Value::as_bool), Some(true));
        assert_eq!(value.get("count").and_then(Value::as_i64), Some(3));
        assert_eq!(value.get("count").and_then(Value::as_f64), Some(3.0));
        assert_eq!(value.get("ratio").and_then(Value::as_f64), Some(0.25));
        assert_eq!(value.get("text").and_then(Value::as_str), Some("hello"));
        assert_eq!(
            value.get("blob").and_then(Value::as_data),
            Some(&b"bytes"[..])
        );
        assert_eq!(
            value.get("blob").and_then(Value::text).as_deref(),
            Some("bytes")
        );
        assert_eq!(
            value
                .get("list")
                .and_then(Value::as_array)
                .map(<[Value]>::len),
            Some(1)
        );
        assert!(value.get("missing").is_none());
        assert!(value.as_dict().is_some());

        assert!(Value::Integer(1).as_str().is_none());
        assert!(Value::string("x").as_i64().is_none());
        assert!(Value::Bool(true).as_f64().is_none());
        assert!(Value::Integer(1).as_bool().is_none());
        assert!(Value::string("x").as_data().is_none());
        assert!(Value::Integer(1).as_array().is_none());
        assert!(Value::Integer(1).text().is_none());
        assert!(
            Value::Data(vec![0xFF, 0xFE]).text().is_none(),
            "invalid utf-8"
        );
    }

    #[test]
    fn conversions_build_the_expected_shapes() {
        assert_eq!(Value::from("a"), Value::string("a"));
        assert_eq!(Value::from(String::from("a")), Value::string("a"));
        assert_eq!(Value::from(1i64), Value::Integer(1));
        assert_eq!(Value::from(true), Value::Bool(true));
        assert_eq!(Value::from(0.5f64), Value::Real(0.5));
        assert_eq!(Value::data(vec![1u8]), Value::Data(vec![1]));
        assert_eq!(
            Value::dict([("a", Value::Integer(1)), ("a", Value::Integer(2))]),
            Value::dict([("a", Value::Integer(2))]),
            "a later entry replaces an earlier one"
        );
    }

    #[test]
    fn errors_describe_themselves_without_panicking() {
        for error in [
            BplistError::TooShort,
            BplistError::BadMagic,
            BplistError::BadTrailer,
            BplistError::DocumentTooLarge { limit: 1 },
            BplistError::TooManyObjects { limit: 1 },
            BplistError::TooManyItems { limit: 1 },
            BplistError::DepthExceeded { limit: 1 },
            BplistError::BlobTooLarge { limit: 1 },
            BplistError::BadMarker { marker: 0x33 },
            BplistError::BadReference { index: 2 },
            BplistError::BadOffset { index: 2 },
            BplistError::Truncated,
            BplistError::BadString,
            BplistError::NonFiniteReal,
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
