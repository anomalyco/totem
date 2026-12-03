//! Minimal protocol-buffer wire primitives, written from the public wire format.
//!
//! A Cast receiver speaks a length-prefixed protobuf envelope (`CastMessage`) on a TLS socket.
//! Only a handful of wire features are ever used — varints, length-delimited fields and the two
//! fixed-width types that may appear in a field this adapter does not read — so this module
//! implements exactly those, from the encoding rules the protocol-buffer format documents
//! (<https://protobuf.dev/programming-guides/encoding/>). No protobuf runtime, no generated
//! code and no third-party project is used: a Cast message is a handful of fields, and a
//! hand-written reader is small enough to audit line by line.
//!
//! Everything here is a function from bytes to bytes or bytes to values. Nothing allocates
//! beyond the output buffer, nothing reads a clock and nothing can fail except by returning an
//! [`AlgebraError::Decode`], so a malformed frame is a value the host can count rather than a
//! panic.
//!
//! # Example
//!
//! ```
//! use totem_adapter_cast::pb;
//!
//! let mut out = Vec::new();
//! pb::push_string_field(&mut out, 2, "sender-0")?;
//! pb::push_varint_field(&mut out, 5, 0)?;
//!
//! let (field, value, next) = pb::read_field(&out, 0)?;
//! assert_eq!(field, 2);
//! assert_eq!(value, pb::WireValue::Bytes(b"sender-0"));
//!
//! let (field, value, end) = pb::read_field(&out, next)?;
//! assert_eq!(field, 5);
//! assert_eq!(value, pb::WireValue::Varint(0));
//! assert_eq!(end, out.len());
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

/// Wire type of a base-128 varint field.
pub const WIRE_VARINT: u8 = 0;
/// Wire type of a 64-bit little-endian fixed field.
pub const WIRE_FIXED64: u8 = 1;
/// Wire type of a length-delimited field (string, bytes, embedded message).
pub const WIRE_LENGTH: u8 = 2;
/// Wire type of a start-group marker, which this protocol never uses.
pub const WIRE_START_GROUP: u8 = 3;
/// Wire type of an end-group marker, which this protocol never uses.
pub const WIRE_END_GROUP: u8 = 4;
/// Wire type of a 32-bit little-endian fixed field.
pub const WIRE_FIXED32: u8 = 5;

/// Most bytes one base-128 varint may occupy before it is refused.
pub const MAX_VARINT_BYTES: usize = 10;

/// Largest field number the format allows.
pub const MAX_FIELD_NUMBER: u32 = (1 << 29) - 1;

/// One decoded field value, borrowing from the buffer it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireValue<'a> {
    /// A base-128 varint.
    Varint(u64),
    /// A 64-bit little-endian fixed value.
    Fixed64(u64),
    /// A 32-bit little-endian fixed value.
    Fixed32(u32),
    /// A length-delimited payload.
    Bytes(&'a [u8]),
}

impl WireValue<'_> {
    /// The varint this value carries, when it is one.
    #[must_use]
    pub fn as_varint(&self) -> Option<u64> {
        match self {
            Self::Varint(value) => Some(*value),
            _ => None,
        }
    }

    /// The bytes this value carries, when it is length-delimited.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
}

/// The number of bytes `value` occupies as a base-128 varint.
#[must_use]
pub fn varint_len(value: u64) -> usize {
    let mut len = 1usize;
    let mut rest = value >> 7;
    while rest != 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// Appends `value` as a base-128 varint.
pub fn push_varint(out: &mut Vec<u8>, value: u64) {
    let mut rest = value;
    loop {
        let low = (rest & 0x7f) as u8;
        rest >>= 7;
        if rest == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// Appends the tag that introduces one field.
///
/// # Errors
///
/// [`AlgebraError::Encode`] for field number `0`, a field number above [`MAX_FIELD_NUMBER`], or
/// a wire type the format does not define.
pub fn push_tag(out: &mut Vec<u8>, field: u32, wire_type: u8) -> Result<(), AlgebraError> {
    if field == 0 || field > MAX_FIELD_NUMBER {
        return Err(encode("protobuf field number is out of range"));
    }
    if wire_type > WIRE_FIXED32 {
        return Err(encode("protobuf wire type is out of range"));
    }
    push_varint(out, (u64::from(field) << 3) | u64::from(wire_type));
    Ok(())
}

/// Appends one varint field.
///
/// # Errors
///
/// As for [`push_tag`].
pub fn push_varint_field(out: &mut Vec<u8>, field: u32, value: u64) -> Result<(), AlgebraError> {
    push_tag(out, field, WIRE_VARINT)?;
    push_varint(out, value);
    Ok(())
}

/// Appends one length-delimited field.
///
/// # Errors
///
/// As for [`push_tag`].
pub fn push_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) -> Result<(), AlgebraError> {
    push_tag(out, field, WIRE_LENGTH)?;
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
    Ok(())
}

/// Appends one length-delimited field carrying UTF-8 text.
///
/// # Errors
///
/// As for [`push_tag`].
pub fn push_string_field(out: &mut Vec<u8>, field: u32, text: &str) -> Result<(), AlgebraError> {
    push_bytes_field(out, field, text.as_bytes())
}

/// Reads one base-128 varint starting at `start`, returning it with the next offset.
///
/// A varint is refused when it runs past the end of the buffer, when it is longer than
/// [`MAX_VARINT_BYTES`], or when it would overflow 64 bits — so a hostile peer cannot make this
/// reader loop or wrap.
///
/// # Errors
///
/// [`AlgebraError::Decode`] for a truncated, over-long or overflowing varint.
pub fn read_varint(bytes: &[u8], start: usize) -> Result<(u64, usize), AlgebraError> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    let mut cursor = start;

    loop {
        let byte = *bytes
            .get(cursor)
            .ok_or_else(|| decode("protobuf varint runs past the end of the buffer"))?;
        cursor += 1;

        if shift > 63 {
            return Err(decode("protobuf varint overflows 64 bits"));
        }
        if shift == 63 && byte > 1 {
            return Err(decode("protobuf varint overflows 64 bits"));
        }
        value |= u64::from(byte & 0x7f) << shift;

        if byte & 0x80 == 0 {
            return Ok((value, cursor));
        }
        shift += 7;
        if cursor - start >= MAX_VARINT_BYTES {
            return Err(decode("protobuf varint is longer than ten bytes"));
        }
    }
}

/// Reads one field starting at `start`, returning its number, value and the next offset.
///
/// # Errors
///
/// [`AlgebraError::Decode`] for a truncated tag or value, a field number outside the format's
/// range, a group wire type (which this protocol never uses) or an undefined wire type.
pub fn read_field(bytes: &[u8], start: usize) -> Result<(u32, WireValue<'_>, usize), AlgebraError> {
    let (key, cursor) = read_varint(bytes, start)?;
    let raw_field = key >> 3;
    if raw_field == 0 || raw_field > u64::from(MAX_FIELD_NUMBER) {
        return Err(decode("protobuf field number is out of range"));
    }
    let field = raw_field as u32;

    match (key & 0x07) as u8 {
        WIRE_VARINT => {
            let (value, next) = read_varint(bytes, cursor)?;
            Ok((field, WireValue::Varint(value), next))
        }
        WIRE_FIXED64 => {
            let slice = bytes
                .get(cursor..cursor + 8)
                .ok_or_else(|| decode("protobuf fixed64 field runs past the end of the buffer"))?;
            let mut raw = [0u8; 8];
            raw.copy_from_slice(slice);
            Ok((
                field,
                WireValue::Fixed64(u64::from_le_bytes(raw)),
                cursor + 8,
            ))
        }
        WIRE_FIXED32 => {
            let slice = bytes
                .get(cursor..cursor + 4)
                .ok_or_else(|| decode("protobuf fixed32 field runs past the end of the buffer"))?;
            let mut raw = [0u8; 4];
            raw.copy_from_slice(slice);
            Ok((
                field,
                WireValue::Fixed32(u32::from_le_bytes(raw)),
                cursor + 4,
            ))
        }
        WIRE_LENGTH => {
            let (raw_len, next) = read_varint(bytes, cursor)?;
            let len = usize::try_from(raw_len)
                .map_err(|_| decode("protobuf length prefix is out of range"))?;
            let end = next
                .checked_add(len)
                .ok_or_else(|| decode("protobuf length prefix overflows"))?;
            let slice = bytes
                .get(next..end)
                .ok_or_else(|| decode("protobuf length-delimited field runs past the end"))?;
            Ok((field, WireValue::Bytes(slice), end))
        }
        WIRE_START_GROUP | WIRE_END_GROUP => Err(decode("protobuf group wire types are refused")),
        _ => Err(decode("protobuf wire type is out of range")),
    }
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

fn encode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Encode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_lengths_match_the_encoding() {
        assert_eq!(varint_len(0), 1);
        assert_eq!(varint_len(1), 1);
        assert_eq!(varint_len(127), 1);
        assert_eq!(varint_len(128), 2);
        assert_eq!(varint_len(16_383), 2);
        assert_eq!(varint_len(16_384), 3);
        assert_eq!(varint_len(u64::MAX), 10);
    }

    #[test]
    fn varints_round_trip_through_their_bytes() {
        for value in [
            0u64,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            1 << 32,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut out = Vec::new();
            push_varint(&mut out, value);
            assert_eq!(out.len(), varint_len(value), "{value}");
            let (decoded, next) = read_varint(&out, 0).expect("varint reads");
            assert_eq!(decoded, value, "{value}");
            assert_eq!(next, out.len(), "{value}");
        }
    }

    #[test]
    fn a_varint_that_never_terminates_is_refused() {
        let endless = vec![0xffu8; 32];
        assert!(read_varint(&endless, 0).is_err());

        let overflowing = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert!(read_varint(&overflowing, 0).is_err());

        assert!(read_varint(&[], 0).is_err());
        assert!(read_varint(&[0x80], 0).is_err());
    }

    #[test]
    fn tags_reject_impossible_fields_and_wire_types() {
        let mut out = Vec::new();
        assert!(push_tag(&mut out, 0, WIRE_VARINT).is_err());
        assert!(push_tag(&mut out, MAX_FIELD_NUMBER + 1, WIRE_VARINT).is_err());
        assert!(push_tag(&mut out, 1, 6).is_err());
        assert!(out.is_empty(), "a refused tag writes nothing");
        assert!(push_tag(&mut out, 1, WIRE_VARINT).is_ok());
        assert_eq!(out, vec![0x08]);
    }

    #[test]
    fn fields_round_trip_and_report_their_offsets() {
        let mut out = Vec::new();
        push_varint_field(&mut out, 1, 0).expect("varint field");
        push_string_field(&mut out, 2, "receiver-0").expect("string field");
        push_bytes_field(&mut out, 7, &[0xde, 0xad]).expect("bytes field");

        let (field, value, next) = read_field(&out, 0).expect("first field");
        assert_eq!(field, 1);
        assert_eq!(value, WireValue::Varint(0));

        let (field, value, next2) = read_field(&out, next).expect("second field");
        assert_eq!(field, 2);
        assert_eq!(value.as_bytes(), Some(&b"receiver-0"[..]));

        let (field, value, end) = read_field(&out, next2).expect("third field");
        assert_eq!(field, 7);
        assert_eq!(value.as_bytes(), Some(&[0xde, 0xad][..]));
        assert_eq!(end, out.len());
    }

    #[test]
    fn fixed_width_fields_are_read_and_offsets_advance() {
        let mut out = Vec::new();
        push_tag(&mut out, 9, WIRE_FIXED64).expect("tag");
        out.extend_from_slice(&7u64.to_le_bytes());
        push_tag(&mut out, 10, WIRE_FIXED32).expect("tag");
        out.extend_from_slice(&9u32.to_le_bytes());

        let (field, value, next) = read_field(&out, 0).expect("fixed64");
        assert_eq!(field, 9);
        assert_eq!(value, WireValue::Fixed64(7));
        let (field, value, end) = read_field(&out, next).expect("fixed32");
        assert_eq!(field, 10);
        assert_eq!(value, WireValue::Fixed32(9));
        assert_eq!(end, out.len());
    }

    #[test]
    fn truncated_and_hostile_fields_are_refused() {
        assert!(read_field(&[], 0).is_err(), "no tag");
        assert!(read_field(&[0x00], 0).is_err(), "field number zero");
        assert!(read_field(&[0x0b], 0).is_err(), "start group");
        assert!(read_field(&[0x0c], 0).is_err(), "end group");
        assert!(read_field(&[0x0e], 0).is_err(), "undefined wire type");
        assert!(read_field(&[0x12, 0x05, b'a'], 0).is_err(), "short payload");
        assert!(
            read_field(&[0x11, 0x01, 0x02], 0).is_err(),
            "truncated fixed64"
        );
        assert!(
            read_field(&[0x0d, 0x01, 0x02], 0).is_err(),
            "truncated fixed32"
        );
        assert!(
            read_field(&[0x12, 0xff, 0xff, 0xff, 0xff, 0x0f], 0).is_err(),
            "an absurd length prefix is refused rather than allocated"
        );
    }

    #[test]
    fn wire_values_expose_only_what_they_carry() {
        assert_eq!(WireValue::Varint(3).as_varint(), Some(3));
        assert_eq!(WireValue::Varint(3).as_bytes(), None);
        assert_eq!(WireValue::Bytes(b"x").as_bytes(), Some(&b"x"[..]));
        assert_eq!(WireValue::Bytes(b"x").as_varint(), None);
        assert_eq!(WireValue::Fixed64(1).as_varint(), None);
    }

    #[test]
    fn reading_is_deterministic() {
        let mut out = Vec::new();
        push_string_field(&mut out, 4, "urn:x-cast:com.google.cast.media").expect("field");
        assert_eq!(read_field(&out, 0).ok(), read_field(&out, 0).ok());
    }
}
