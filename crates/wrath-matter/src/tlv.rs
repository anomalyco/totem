//! Matter TLV (CSA Matter Core Specification, Appendix A).
//!
//! A TLV element is a control octet (tag form in the top three bits, element type in the
//! bottom five), the tag bytes, then the value. Integers, lengths and tags are little-endian.
//!
//! Decoding is bounded: nesting depth and total element count are capped by [`TlvLimits`], and
//! a string or byte string is only allocated after its full length has been found in the
//! input, so a hostile length prefix cannot make the decoder allocate. Malformed input of any
//! kind returns a [`TlvError`]; the decoder never panics.
//!
//! Containers keep their invariants in their types: an [`TlvValue::Array`] holds bare values
//! (its members are anonymous by construction), and a [`TlvStructure`] can only be built with
//! tagged, unique members.

use crate::wire::Reader;

/// Default nesting cap. Interaction Model payloads nest well under this.
pub const DEFAULT_MAX_DEPTH: usize = 24;
/// Default cap on the number of elements in one decode.
pub const DEFAULT_MAX_ELEMENTS: usize = 8192;

/// Bounds applied while decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlvLimits {
    /// Deepest container nesting accepted; a top-level container is depth 1.
    pub max_depth: usize,
    /// Most elements (containers and leaves, at any depth) accepted in one decode.
    pub max_elements: usize,
}

impl Default for TlvLimits {
    fn default() -> Self {
        TlvLimits {
            max_depth: DEFAULT_MAX_DEPTH,
            max_elements: DEFAULT_MAX_ELEMENTS,
        }
    }
}

/// Why TLV input could not be decoded, or a structure could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlvError {
    /// The input ended inside an element.
    #[error("TLV input ends inside an element")]
    Truncated,
    /// Element types `0x19..=0x1F` are reserved.
    #[error("reserved TLV element type {0:#04x}")]
    ReservedElementType(u8),
    /// An end-of-container marker appeared outside any container.
    #[error("end of container outside a container")]
    UnexpectedEndOfContainer,
    /// An end-of-container marker carried a tag.
    #[error("end of container with a tag")]
    TaggedEndOfContainer,
    /// A container was not closed before the input ended.
    #[error("container is not closed")]
    UnterminatedContainer,
    /// A UTF-8 string element held invalid UTF-8.
    #[error("UTF-8 string element is not valid UTF-8")]
    InvalidUtf8,
    /// A length prefix does not fit in memory on this platform.
    #[error("length prefix too large")]
    LengthOverflow,
    /// Nesting exceeded [`TlvLimits::max_depth`].
    #[error("TLV nesting deeper than {0}")]
    TooDeep(usize),
    /// The input held more than [`TlvLimits::max_elements`] elements.
    #[error("more than {0} TLV elements")]
    TooManyElements(usize),
    /// A structure member was anonymous.
    #[error("structure member without a tag")]
    AnonymousStructureMember,
    /// A structure held the same tag twice.
    #[error("structure repeats tag {0:?}")]
    DuplicateStructureTag(TlvTag),
    /// An array member carried a tag.
    #[error("array member with tag {0:?}")]
    TaggedArrayMember(TlvTag),
    /// Bytes followed the single element that was expected.
    #[error("{0} bytes after the TLV element")]
    TrailingBytes(usize),
}

/// A TLV tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlvTag {
    /// No tag. Array members and top-level elements are usually anonymous.
    Anonymous,
    /// A one-octet context-specific tag.
    Context(u8),
    /// A tag in the Matter common profile (two- or four-octet tag number).
    CommonProfile(u32),
    /// A tag in the profile implied by context (two- or four-octet tag number).
    ImplicitProfile(u32),
    /// A fully qualified tag: vendor id, profile number and tag number.
    FullyQualified {
        /// Vendor id of the profile.
        vendor_id: u16,
        /// Profile number within that vendor.
        profile: u16,
        /// Tag number (two- or four-octet).
        tag: u32,
    },
}

impl TlvTag {
    /// True for [`TlvTag::Anonymous`].
    pub const fn is_anonymous(&self) -> bool {
        matches!(self, TlvTag::Anonymous)
    }
}

/// A TLV value.
#[derive(Debug, Clone, PartialEq)]
pub enum TlvValue {
    /// A signed integer of any encoded width.
    Int(i64),
    /// An unsigned integer of any encoded width.
    UInt(u64),
    /// A boolean.
    Bool(bool),
    /// A single-precision float.
    F32(f32),
    /// A double-precision float.
    F64(f64),
    /// A UTF-8 string.
    Utf8(String),
    /// An octet string.
    Bytes(Vec<u8>),
    /// Null.
    Null,
    /// A structure: tagged members, tags unique.
    Structure(TlvStructure),
    /// An array: anonymous members, so only their values are kept.
    Array(Vec<TlvValue>),
    /// A list: ordered members, tagged or not, tags may repeat.
    List(Vec<TlvElement>),
}

impl TlvValue {
    /// The value as an unsigned integer, if it is one.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            TlvValue::UInt(v) => Some(*v),
            _ => None,
        }
    }

    /// The value as a signed integer, if it is one.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            TlvValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// The value as a boolean, if it is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            TlvValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    /// The value as an octet string, if it is one.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            TlvValue::Bytes(v) => Some(v),
            _ => None,
        }
    }

    /// The value as a UTF-8 string, if it is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            TlvValue::Utf8(v) => Some(v),
            _ => None,
        }
    }

    /// The value as a structure, if it is one.
    pub fn as_structure(&self) -> Option<&TlvStructure> {
        match self {
            TlvValue::Structure(v) => Some(v),
            _ => None,
        }
    }
}

/// One tagged value.
#[derive(Debug, Clone, PartialEq)]
pub struct TlvElement {
    /// The element's tag.
    pub tag: TlvTag,
    /// The element's value.
    pub value: TlvValue,
}

/// A structure whose members are all tagged and whose tags are unique.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TlvStructure {
    members: Vec<TlvElement>,
}

impl TlvStructure {
    /// An empty structure.
    pub const fn new() -> Self {
        TlvStructure {
            members: Vec::new(),
        }
    }

    /// Builds a structure from members, rejecting anonymous or repeated tags.
    pub fn from_members(members: Vec<TlvElement>) -> Result<Self, TlvError> {
        let mut structure = TlvStructure::new();
        for member in members {
            structure.push(member.tag, member.value)?;
        }
        Ok(structure)
    }

    /// Appends a member, rejecting an anonymous or repeated tag.
    pub fn push(&mut self, tag: TlvTag, value: TlvValue) -> Result<(), TlvError> {
        if tag.is_anonymous() {
            return Err(TlvError::AnonymousStructureMember);
        }
        if self.members.iter().any(|m| m.tag == tag) {
            return Err(TlvError::DuplicateStructureTag(tag));
        }
        self.members.push(TlvElement { tag, value });
        Ok(())
    }

    /// Appends a member and returns the structure, for building literals.
    pub fn with(mut self, tag: TlvTag, value: TlvValue) -> Result<Self, TlvError> {
        self.push(tag, value)?;
        Ok(self)
    }

    /// Appends a member under a context tag and returns the structure.
    pub fn with_context(self, tag: u8, value: TlvValue) -> Result<Self, TlvError> {
        self.with(TlvTag::Context(tag), value)
    }

    /// The members, in encoded order.
    pub fn members(&self) -> &[TlvElement] {
        &self.members
    }

    /// The member with `tag`.
    pub fn get(&self, tag: TlvTag) -> Option<&TlvValue> {
        self.members.iter().find(|m| m.tag == tag).map(|m| &m.value)
    }

    /// The member with context tag `tag`.
    pub fn context(&self, tag: u8) -> Option<&TlvValue> {
        self.get(TlvTag::Context(tag))
    }

    /// Number of members.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// True when the structure has no members.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

// Element types (Appendix A, table "Element type").
const TYPE_INT8: u8 = 0x00;
const TYPE_INT64: u8 = 0x03;
const TYPE_UINT8: u8 = 0x04;
const TYPE_UINT64: u8 = 0x07;
const TYPE_FALSE: u8 = 0x08;
const TYPE_TRUE: u8 = 0x09;
const TYPE_F32: u8 = 0x0A;
const TYPE_F64: u8 = 0x0B;
const TYPE_UTF8_1: u8 = 0x0C;
const TYPE_UTF8_8: u8 = 0x0F;
const TYPE_BYTES_1: u8 = 0x10;
const TYPE_BYTES_8: u8 = 0x13;
const TYPE_NULL: u8 = 0x14;
const TYPE_STRUCTURE: u8 = 0x15;
const TYPE_ARRAY: u8 = 0x16;
const TYPE_LIST: u8 = 0x17;
const TYPE_END: u8 = 0x18;

// Tag control forms (top three bits of the control octet).
const TAG_ANONYMOUS: u8 = 0;
const TAG_CONTEXT: u8 = 1;
const TAG_COMMON_2: u8 = 2;
const TAG_COMMON_4: u8 = 3;
const TAG_IMPLICIT_2: u8 = 4;
const TAG_IMPLICIT_4: u8 = 5;
const TAG_FULL_6: u8 = 6;
const TAG_FULL_8: u8 = 7;

impl TlvElement {
    /// An element with the given tag and value.
    pub fn new(tag: TlvTag, value: TlvValue) -> Self {
        TlvElement { tag, value }
    }

    /// An anonymous element.
    pub fn anonymous(value: TlvValue) -> Self {
        TlvElement::new(TlvTag::Anonymous, value)
    }

    /// Decodes exactly one element that fills `bytes`, with default limits.
    pub fn decode(bytes: &[u8]) -> Result<Self, TlvError> {
        Self::decode_with(bytes, TlvLimits::default())
    }

    /// Decodes exactly one element that fills `bytes`.
    pub fn decode_with(bytes: &[u8], limits: TlvLimits) -> Result<Self, TlvError> {
        let mut decoder = Decoder::new(bytes, limits);
        let element = decoder.top_level()?;
        match decoder.reader.remaining() {
            0 => Ok(element),
            n => Err(TlvError::TrailingBytes(n)),
        }
    }

    /// Encodes the element, appending to `out`. Integers and lengths use their shortest form.
    pub fn encode(&self, out: &mut Vec<u8>) {
        encode_element(&self.tag, &self.value, out);
    }

    /// Encodes the element into a new buffer.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// Decodes a sequence of top-level elements filling `bytes` (for example the optional TLV
/// data that follows a QR payload). The limits apply to the whole sequence.
pub fn decode_sequence(bytes: &[u8], limits: TlvLimits) -> Result<Vec<TlvElement>, TlvError> {
    let mut decoder = Decoder::new(bytes, limits);
    let mut elements = Vec::new();
    while !decoder.reader.is_empty() {
        elements.push(decoder.top_level()?);
    }
    Ok(elements)
}

/// Encodes a sequence of top-level elements.
pub fn encode_sequence(elements: &[TlvElement], out: &mut Vec<u8>) {
    for element in elements {
        element.encode(out);
    }
}

struct Decoder<'a> {
    reader: Reader<'a>,
    limits: TlvLimits,
    elements: usize,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8], limits: TlvLimits) -> Self {
        Decoder {
            reader: Reader::new(bytes),
            limits,
            elements: 0,
        }
    }

    fn top_level(&mut self) -> Result<TlvElement, TlvError> {
        self.element(0)?.ok_or(TlvError::UnexpectedEndOfContainer)
    }

    /// Reads one element at `depth` (the number of containers already open). Returns `None`
    /// for an end-of-container marker.
    fn element(&mut self, depth: usize) -> Result<Option<TlvElement>, TlvError> {
        let control = self.reader.u8().ok_or(TlvError::Truncated)?;
        let form = control.wrapping_shr(5);
        let element_type = control & 0x1F;

        if element_type == TYPE_END {
            return if form == TAG_ANONYMOUS {
                Ok(None)
            } else {
                Err(TlvError::TaggedEndOfContainer)
            };
        }
        if element_type > TYPE_END {
            return Err(TlvError::ReservedElementType(element_type));
        }

        self.elements = self.elements.saturating_add(1);
        if self.elements > self.limits.max_elements {
            return Err(TlvError::TooManyElements(self.limits.max_elements));
        }

        let tag = self.tag(form)?;
        let value = self.value(element_type, depth)?;
        Ok(Some(TlvElement { tag, value }))
    }

    fn tag(&mut self, form: u8) -> Result<TlvTag, TlvError> {
        let r = &mut self.reader;
        let tag = match form {
            TAG_ANONYMOUS => TlvTag::Anonymous,
            TAG_CONTEXT => TlvTag::Context(r.u8().ok_or(TlvError::Truncated)?),
            TAG_COMMON_2 => {
                TlvTag::CommonProfile(u32::from(r.u16_le().ok_or(TlvError::Truncated)?))
            }
            TAG_COMMON_4 => TlvTag::CommonProfile(r.u32_le().ok_or(TlvError::Truncated)?),
            TAG_IMPLICIT_2 => {
                TlvTag::ImplicitProfile(u32::from(r.u16_le().ok_or(TlvError::Truncated)?))
            }
            TAG_IMPLICIT_4 => TlvTag::ImplicitProfile(r.u32_le().ok_or(TlvError::Truncated)?),
            TAG_FULL_6 | TAG_FULL_8 => {
                let vendor_id = r.u16_le().ok_or(TlvError::Truncated)?;
                let profile = r.u16_le().ok_or(TlvError::Truncated)?;
                let tag = if form == TAG_FULL_6 {
                    u32::from(r.u16_le().ok_or(TlvError::Truncated)?)
                } else {
                    r.u32_le().ok_or(TlvError::Truncated)?
                };
                TlvTag::FullyQualified {
                    vendor_id,
                    profile,
                    tag,
                }
            }
            // `form` is three bits wide, so every value is covered above; treat anything
            // else as anonymous rather than panic.
            _ => TlvTag::Anonymous,
        };
        Ok(tag)
    }

    fn sized_uint(&mut self, width_code: u8) -> Result<u64, TlvError> {
        let r = &mut self.reader;
        let value = match width_code & 0x03 {
            0 => r.u8().map(u64::from),
            1 => r.u16_le().map(u64::from),
            2 => r.u32_le().map(u64::from),
            _ => r.u64_le(),
        };
        value.ok_or(TlvError::Truncated)
    }

    fn length_prefixed(&mut self, width_code: u8) -> Result<&'a [u8], TlvError> {
        let len = self.sized_uint(width_code)?;
        let len = usize::try_from(len).map_err(|_| TlvError::LengthOverflow)?;
        self.reader.take(len).ok_or(TlvError::Truncated)
    }

    fn value(&mut self, element_type: u8, depth: usize) -> Result<TlvValue, TlvError> {
        let r = &mut self.reader;
        let value = match element_type {
            TYPE_INT8..=TYPE_INT64 => {
                let v = match element_type {
                    TYPE_INT8 => r.array::<1>().map(|b| i64::from(i8::from_le_bytes(b))),
                    0x01 => r.array::<2>().map(|b| i64::from(i16::from_le_bytes(b))),
                    0x02 => r.array::<4>().map(|b| i64::from(i32::from_le_bytes(b))),
                    _ => r.array::<8>().map(i64::from_le_bytes),
                };
                TlvValue::Int(v.ok_or(TlvError::Truncated)?)
            }
            TYPE_UINT8..=TYPE_UINT64 => TlvValue::UInt(self.sized_uint(element_type)?),
            TYPE_FALSE => TlvValue::Bool(false),
            TYPE_TRUE => TlvValue::Bool(true),
            TYPE_F32 => TlvValue::F32(f32::from_le_bytes(r.array().ok_or(TlvError::Truncated)?)),
            TYPE_F64 => TlvValue::F64(f64::from_le_bytes(r.array().ok_or(TlvError::Truncated)?)),
            TYPE_UTF8_1..=TYPE_UTF8_8 => {
                let bytes = self.length_prefixed(element_type)?;
                let text = core::str::from_utf8(bytes).map_err(|_| TlvError::InvalidUtf8)?;
                TlvValue::Utf8(text.to_owned())
            }
            TYPE_BYTES_1..=TYPE_BYTES_8 => {
                TlvValue::Bytes(self.length_prefixed(element_type)?.to_vec())
            }
            TYPE_NULL => TlvValue::Null,
            TYPE_STRUCTURE | TYPE_ARRAY | TYPE_LIST => {
                let inner = depth.saturating_add(1);
                if inner > self.limits.max_depth {
                    return Err(TlvError::TooDeep(self.limits.max_depth));
                }
                let members = self.members(inner)?;
                match element_type {
                    TYPE_STRUCTURE => TlvValue::Structure(TlvStructure::from_members(members)?),
                    TYPE_ARRAY => {
                        let mut values = Vec::with_capacity(members.len());
                        for member in members {
                            if !member.tag.is_anonymous() {
                                return Err(TlvError::TaggedArrayMember(member.tag));
                            }
                            values.push(member.value);
                        }
                        TlvValue::Array(values)
                    }
                    _ => TlvValue::List(members),
                }
            }
            other => return Err(TlvError::ReservedElementType(other)),
        };
        Ok(value)
    }

    fn members(&mut self, depth: usize) -> Result<Vec<TlvElement>, TlvError> {
        let mut members = Vec::new();
        loop {
            if self.reader.is_empty() {
                return Err(TlvError::UnterminatedContainer);
            }
            match self.element(depth)? {
                Some(member) => members.push(member),
                None => return Ok(members),
            }
        }
    }
}

fn control(form: u8, element_type: u8) -> u8 {
    form.wrapping_shl(5) | (element_type & 0x1F)
}

/// Writes the control octet and tag bytes for `tag` and `element_type`.
fn encode_head(tag: &TlvTag, element_type: u8, out: &mut Vec<u8>) {
    match *tag {
        TlvTag::Anonymous => out.push(control(TAG_ANONYMOUS, element_type)),
        TlvTag::Context(n) => {
            out.push(control(TAG_CONTEXT, element_type));
            out.push(n);
        }
        TlvTag::CommonProfile(n) | TlvTag::ImplicitProfile(n) => {
            let (short, long) = if matches!(tag, TlvTag::CommonProfile(_)) {
                (TAG_COMMON_2, TAG_COMMON_4)
            } else {
                (TAG_IMPLICIT_2, TAG_IMPLICIT_4)
            };
            match u16::try_from(n) {
                Ok(n16) => {
                    out.push(control(short, element_type));
                    out.extend_from_slice(&n16.to_le_bytes());
                }
                Err(_) => {
                    out.push(control(long, element_type));
                    out.extend_from_slice(&n.to_le_bytes());
                }
            }
        }
        TlvTag::FullyQualified {
            vendor_id,
            profile,
            tag,
        } => {
            let short = u16::try_from(tag).ok();
            let form = if short.is_some() {
                TAG_FULL_6
            } else {
                TAG_FULL_8
            };
            out.push(control(form, element_type));
            out.extend_from_slice(&vendor_id.to_le_bytes());
            out.extend_from_slice(&profile.to_le_bytes());
            match short {
                Some(t) => out.extend_from_slice(&t.to_le_bytes()),
                None => out.extend_from_slice(&tag.to_le_bytes()),
            }
        }
    }
}

/// Writes a length-prefixed string or octet string, choosing the shortest length field.
fn encode_length_prefixed(tag: &TlvTag, base_type: u8, bytes: &[u8], out: &mut Vec<u8>) {
    let len = bytes.len();
    if let Ok(l) = u8::try_from(len) {
        encode_head(tag, base_type, out);
        out.push(l);
    } else if let Ok(l) = u16::try_from(len) {
        encode_head(tag, base_type | 0x01, out);
        out.extend_from_slice(&l.to_le_bytes());
    } else if let Ok(l) = u32::try_from(len) {
        encode_head(tag, base_type | 0x02, out);
        out.extend_from_slice(&l.to_le_bytes());
    } else {
        encode_head(tag, base_type | 0x03, out);
        out.extend_from_slice(&u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes());
    }
    out.extend_from_slice(bytes);
}

fn encode_element(tag: &TlvTag, value: &TlvValue, out: &mut Vec<u8>) {
    match value {
        TlvValue::Int(v) => {
            let v = *v;
            if let Ok(n) = i8::try_from(v) {
                encode_head(tag, TYPE_INT8, out);
                out.extend_from_slice(&n.to_le_bytes());
            } else if let Ok(n) = i16::try_from(v) {
                encode_head(tag, 0x01, out);
                out.extend_from_slice(&n.to_le_bytes());
            } else if let Ok(n) = i32::try_from(v) {
                encode_head(tag, 0x02, out);
                out.extend_from_slice(&n.to_le_bytes());
            } else {
                encode_head(tag, TYPE_INT64, out);
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        TlvValue::UInt(v) => {
            let v = *v;
            if let Ok(n) = u8::try_from(v) {
                encode_head(tag, TYPE_UINT8, out);
                out.push(n);
            } else if let Ok(n) = u16::try_from(v) {
                encode_head(tag, 0x05, out);
                out.extend_from_slice(&n.to_le_bytes());
            } else if let Ok(n) = u32::try_from(v) {
                encode_head(tag, 0x06, out);
                out.extend_from_slice(&n.to_le_bytes());
            } else {
                encode_head(tag, TYPE_UINT64, out);
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        TlvValue::Bool(false) => encode_head(tag, TYPE_FALSE, out),
        TlvValue::Bool(true) => encode_head(tag, TYPE_TRUE, out),
        TlvValue::F32(v) => {
            encode_head(tag, TYPE_F32, out);
            out.extend_from_slice(&v.to_le_bytes());
        }
        TlvValue::F64(v) => {
            encode_head(tag, TYPE_F64, out);
            out.extend_from_slice(&v.to_le_bytes());
        }
        TlvValue::Utf8(s) => encode_length_prefixed(tag, TYPE_UTF8_1, s.as_bytes(), out),
        TlvValue::Bytes(b) => encode_length_prefixed(tag, TYPE_BYTES_1, b, out),
        TlvValue::Null => encode_head(tag, TYPE_NULL, out),
        TlvValue::Structure(s) => {
            encode_head(tag, TYPE_STRUCTURE, out);
            for member in s.members() {
                encode_element(&member.tag, &member.value, out);
            }
            out.push(control(TAG_ANONYMOUS, TYPE_END));
        }
        TlvValue::Array(values) => {
            encode_head(tag, TYPE_ARRAY, out);
            for v in values {
                encode_element(&TlvTag::Anonymous, v, out);
            }
            out.push(control(TAG_ANONYMOUS, TYPE_END));
        }
        TlvValue::List(members) => {
            encode_head(tag, TYPE_LIST, out);
            for member in members {
                encode_element(&member.tag, &member.value, out);
            }
            out.push(control(TAG_ANONYMOUS, TYPE_END));
        }
    }
}
