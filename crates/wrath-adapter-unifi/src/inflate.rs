//! Pure zlib (RFC 1950) and raw DEFLATE (RFC 1951) decoder.
//!
//! UniFi Protect's updates socket marks a frame payload as *deflated* and the payload is a
//! zlib stream, so this adapter has to be able to inflate one. No decompression crate is
//! available to this workspace, and adding one would be a new external dependency, so the
//! decoder lives here as a total function from bytes to bytes.
//!
//! # What is guaranteed
//!
//! - **No effects.** Nothing here reads a file, opens a connection, consults a clock or
//!   aborts the process: an untrusted frame either decodes or returns a typed
//!   [`InflateError`].
//! - **Bounded output.** Every byte written goes through one checked push, so a decompression
//!   bomb fails with [`InflateError::OutputLimit`] instead of growing without limit.
//! - **Bounded work.** Code lengths are capped at [`MAX_CODE_LEN`], a single read never asks
//!   for more than 24 bits, and every table is built from a length-capped alphabet.
//!
//! # Sources
//!
//! The bit stream, block types, canonical prefix-code assignment, length/distance tables and
//! the zlib wrapper are specified by RFC 1951
//! (<https://www.rfc-editor.org/rfc/rfc1951>) and RFC 1950
//! (<https://www.rfc-editor.org/rfc/rfc1950>). Nothing here is copied from another project;
//! the decoder is written from those two specifications.

use thiserror::Error;

/// Longest prefix code length RFC 1951 allows.
pub const MAX_CODE_LEN: usize = 15;

/// Default cap on the number of bytes an inflate may produce.
///
/// A Protect update payload is a small JSON document; 4 MiB is far above anything a console
/// sends and far below what could exhaust memory on a small host.
pub const MAX_INFLATED_BYTES: usize = 4 * 1024 * 1024;

/// Number of symbols in the code-length alphabet of a dynamic block.
const CODE_LENGTH_ALPHABET: usize = 19;

/// Largest literal/length alphabet a dynamic block may declare (symbols `0..=285`).
const MAX_LITERAL_LENGTH_CODES: usize = 286;

/// Largest distance alphabet a dynamic block may declare (symbols `0..=29`).
const MAX_DISTANCE_CODES: usize = 30;

/// Number of distance codes in the fixed block, including the two reserved symbols.
const FIXED_DISTANCE_CODES: usize = 32;

/// The end-of-block symbol of the literal/length alphabet.
const END_OF_BLOCK: u16 = 256;

/// Modulus of the Adler-32 checksum defined by RFC 1950.
const ADLER_MODULUS: u32 = 65_521;

/// Length of the big-endian Adler-32 trailer of a zlib stream.
const ADLER_BYTES: usize = 4;

/// Upper bound on the number of bits one read may request.
const MAX_BITS_PER_READ: u32 = 24;

/// Order in which a dynamic block transmits the code-length code lengths (RFC 1951 §3.2.7).
const CODE_LENGTH_ORDER: [u8; CODE_LENGTH_ALPHABET] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Base lengths for literal/length symbols `257..=285` (RFC 1951 §3.2.5).
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

/// Extra bits for literal/length symbols `257..=285` (RFC 1951 §3.2.5).
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Base distances for distance symbols `0..=29` (RFC 1951 §3.2.5).
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// Extra bits for distance symbols `0..=29` (RFC 1951 §3.2.5).
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Every way an untrusted compressed frame can be refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InflateError {
    /// The stream ended before the decoder did.
    #[error("compressed stream is truncated")]
    Truncated,
    /// The two-byte zlib header is not a DEFLATE stream with a legal window size.
    #[error("zlib header is not a supported deflate stream")]
    BadZlibHeader,
    /// The stream asks for a preset dictionary, which this decoder never supplies.
    #[error("zlib stream requests a preset dictionary, which is refused")]
    PresetDictionary,
    /// The block type is the reserved value 3.
    #[error("deflate block type {0} is reserved")]
    BadBlockType(u32),
    /// A stored block's length and its one's complement disagree.
    #[error("stored block length check failed")]
    BadStoredLength,
    /// The declared code lengths are not a usable prefix code.
    #[error("declared code lengths are not a usable prefix code")]
    BadCodeLengths,
    /// A symbol was read that the current block's code does not define.
    #[error("compressed stream uses a symbol that is not in the code")]
    BadCode,
    /// A repeat instruction ran past the end of the alphabet it belongs to.
    #[error("compressed stream repeats a code length past the end of its alphabet")]
    BadRepeat,
    /// A reserved length or distance symbol was used.
    #[error("compressed stream uses a reserved length or distance symbol")]
    ReservedSymbol,
    /// A back-reference points before the start of the output.
    #[error("compressed stream refers to data before the start of the output")]
    BadDistance,
    /// The output would exceed the caller's cap.
    #[error("inflated output would exceed the {limit} byte cap")]
    OutputLimit {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// The zlib trailer does not match the inflated bytes.
    #[error("zlib adler-32 checksum does not match the inflated bytes")]
    ChecksumMismatch,
}

/// A bit cursor over a borrowed byte slice.
///
/// Bits are consumed least-significant-first within each byte, as RFC 1951 §3.1.1 requires.
struct BitReader<'a> {
    bytes: &'a [u8],
    byte: usize,
    bit: u8,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            byte: 0,
            bit: 0,
        }
    }

    /// Number of whole bytes consumed so far, rounding a partially read byte up.
    fn consumed_bytes(&self) -> usize {
        if self.bit == 0 {
            self.byte
        } else {
            self.byte.saturating_add(1)
        }
    }

    fn read_bit(&mut self) -> Result<u32, InflateError> {
        let Some(byte) = self.bytes.get(self.byte) else {
            return Err(InflateError::Truncated);
        };
        let mask = u32::from(1u8).checked_shl(u32::from(self.bit)).unwrap_or(0);
        let value = if u32::from(*byte) & mask == 0 { 0 } else { 1 };
        self.bit = self.bit.saturating_add(1);
        if self.bit >= 8 {
            self.bit = 0;
            self.byte = self.byte.saturating_add(1);
        }
        Ok(value)
    }

    /// Reads `count` bits, least-significant first, as one value.
    fn read_bits(&mut self, count: u32) -> Result<u32, InflateError> {
        if count > MAX_BITS_PER_READ {
            return Err(InflateError::BadCode);
        }
        let mut value = 0u32;
        let mut weight = 1u32;
        for _ in 0..count {
            if self.read_bit()? == 1 {
                value = value.wrapping_add(weight);
            }
            weight = weight.wrapping_mul(2);
        }
        Ok(value)
    }

    /// Skips to the next byte boundary, as a stored block requires.
    fn align(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.byte = self.byte.saturating_add(1);
        }
    }

    fn read_byte(&mut self) -> Result<u8, InflateError> {
        let Some(byte) = self.bytes.get(self.byte) else {
            return Err(InflateError::Truncated);
        };
        self.byte = self.byte.saturating_add(1);
        Ok(*byte)
    }
}

/// A canonical prefix code, addressed by code length.
///
/// `counts[len]` is the number of codes of that length, `first_code[len]` the smallest code
/// value of that length and `first_index[len]` where those symbols start in `symbols`, which
/// is ordered by `(length, symbol)` exactly as RFC 1951 §3.2.2 prescribes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalCode {
    counts: [u16; MAX_CODE_LEN + 1],
    first_code: [u32; MAX_CODE_LEN + 1],
    first_index: [u32; MAX_CODE_LEN + 1],
    symbols: Vec<u16>,
}

impl CanonicalCode {
    /// Builds a code from declared code lengths.
    ///
    /// An over-subscribed set is always refused. An under-subscribed set is refused too,
    /// except for the one case the format allows in practice: a single one-bit code, which is
    /// how a block declares "this alphabet has exactly one symbol".
    fn build(lengths: &[u8], require_any: bool) -> Result<Self, InflateError> {
        let mut counts = [0u16; MAX_CODE_LEN + 1];
        let mut max_len = 0usize;
        for &len in lengths {
            let index = usize::from(len);
            if index > MAX_CODE_LEN {
                return Err(InflateError::BadCodeLengths);
            }
            let slot = counts.get_mut(index).ok_or(InflateError::BadCodeLengths)?;
            *slot = slot.saturating_add(1);
            if index > max_len {
                max_len = index;
            }
        }

        if max_len == 0 {
            if require_any {
                return Err(InflateError::BadCodeLengths);
            }
            return Ok(Self {
                counts,
                first_code: [0u32; MAX_CODE_LEN + 1],
                first_index: [0u32; MAX_CODE_LEN + 1],
                symbols: Vec::new(),
            });
        }

        let mut left: u32 = 1;
        for len in 1..=MAX_CODE_LEN {
            let count = u32::from(*counts.get(len).ok_or(InflateError::BadCodeLengths)?);
            left = left.saturating_mul(2);
            if count > left {
                return Err(InflateError::BadCodeLengths);
            }
            left = left.saturating_sub(count);
        }
        if left > 0 && max_len != 1 {
            return Err(InflateError::BadCodeLengths);
        }

        let mut first_code = [0u32; MAX_CODE_LEN + 1];
        let mut first_index = [0u32; MAX_CODE_LEN + 1];
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=MAX_CODE_LEN {
            let count = u32::from(*counts.get(len).ok_or(InflateError::BadCodeLengths)?);
            if let Some(slot) = first_code.get_mut(len) {
                *slot = code;
            }
            if let Some(slot) = first_index.get_mut(len) {
                *slot = index;
            }
            code = code.saturating_add(count).saturating_mul(2);
            index = index.saturating_add(count);
        }

        let mut symbols = vec![0u16; index as usize];
        let mut offsets = first_index;
        for (symbol, &len) in lengths.iter().enumerate() {
            let len_index = usize::from(len);
            if len_index == 0 {
                continue;
            }
            let offset = *offsets.get(len_index).ok_or(InflateError::BadCodeLengths)?;
            let slot = symbols
                .get_mut(offset as usize)
                .ok_or(InflateError::BadCodeLengths)?;
            *slot = symbol as u16;
            if let Some(next) = offsets.get_mut(len_index) {
                *next = offset.saturating_add(1);
            }
        }

        Ok(Self {
            counts,
            first_code,
            first_index,
            symbols,
        })
    }

    /// Reads one symbol, most-significant bit of the code first.
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, InflateError> {
        let mut code = 0u32;
        for len in 1..=MAX_CODE_LEN {
            code = code.saturating_mul(2).saturating_add(reader.read_bit()?);
            let count = u32::from(*self.counts.get(len).ok_or(InflateError::BadCode)?);
            if count == 0 {
                continue;
            }
            let first = *self.first_code.get(len).ok_or(InflateError::BadCode)?;
            if code < first {
                continue;
            }
            let offset = code.saturating_sub(first);
            if offset >= count {
                continue;
            }
            let base = *self.first_index.get(len).ok_or(InflateError::BadCode)?;
            let position = base.saturating_add(offset) as usize;
            return self
                .symbols
                .get(position)
                .copied()
                .ok_or(InflateError::BadCode);
        }
        Err(InflateError::BadCode)
    }
}

/// The only place a byte is appended, so the output cap cannot be bypassed.
fn push(out: &mut Vec<u8>, limit: usize, byte: u8) -> Result<(), InflateError> {
    if out.len() >= limit {
        return Err(InflateError::OutputLimit { limit });
    }
    out.push(byte);
    Ok(())
}

fn copy_stored(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<(), InflateError> {
    reader.align();
    let len = u16::from(reader.read_byte()?) | u16::from(reader.read_byte()?).saturating_mul(256);
    let nlen = u16::from(reader.read_byte()?) | u16::from(reader.read_byte()?).saturating_mul(256);
    if len != !nlen {
        return Err(InflateError::BadStoredLength);
    }
    for _ in 0..len {
        let byte = reader.read_byte()?;
        push(out, limit, byte)?;
    }
    Ok(())
}

fn copy_huffman(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    limit: usize,
    literals: &CanonicalCode,
    distances: &CanonicalCode,
) -> Result<(), InflateError> {
    loop {
        let symbol = literals.decode(reader)?;
        if symbol < END_OF_BLOCK {
            push(out, limit, symbol as u8)?;
            continue;
        }
        if symbol == END_OF_BLOCK {
            return Ok(());
        }

        let length_index = usize::from(symbol.saturating_sub(END_OF_BLOCK + 1));
        let base = *LENGTH_BASE
            .get(length_index)
            .ok_or(InflateError::ReservedSymbol)?;
        let extra = *LENGTH_EXTRA
            .get(length_index)
            .ok_or(InflateError::ReservedSymbol)?;
        let length = usize::from(base).saturating_add(reader.read_bits(u32::from(extra))? as usize);

        let distance_symbol = usize::from(distances.decode(reader)?);
        let distance_base = *DISTANCE_BASE
            .get(distance_symbol)
            .ok_or(InflateError::ReservedSymbol)?;
        let distance_extra = *DISTANCE_EXTRA
            .get(distance_symbol)
            .ok_or(InflateError::ReservedSymbol)?;
        let distance = usize::from(distance_base)
            .saturating_add(reader.read_bits(u32::from(distance_extra))? as usize);

        if distance == 0 || distance > out.len() {
            return Err(InflateError::BadDistance);
        }
        for _ in 0..length {
            // Recomputed against the growing output so an overlapping copy repeats correctly.
            let source = out.len().saturating_sub(distance);
            let byte = *out.get(source).ok_or(InflateError::BadDistance)?;
            push(out, limit, byte)?;
        }
    }
}

/// The two fixed codes of RFC 1951 §3.2.6.
fn fixed_codes() -> Result<(CanonicalCode, CanonicalCode), InflateError> {
    let mut literal_lengths = [0u8; 288];
    for (symbol, slot) in literal_lengths.iter_mut().enumerate() {
        *slot = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let distance_lengths = [5u8; FIXED_DISTANCE_CODES];
    Ok((
        CanonicalCode::build(&literal_lengths, true)?,
        CanonicalCode::build(&distance_lengths, false)?,
    ))
}

fn dynamic_codes(
    reader: &mut BitReader<'_>,
) -> Result<(CanonicalCode, CanonicalCode), InflateError> {
    let hlit = reader.read_bits(5)?.saturating_add(257) as usize;
    let hdist = reader.read_bits(5)?.saturating_add(1) as usize;
    let hclen = reader.read_bits(4)?.saturating_add(4) as usize;
    if hlit > MAX_LITERAL_LENGTH_CODES || hdist > MAX_DISTANCE_CODES {
        return Err(InflateError::BadCodeLengths);
    }

    let mut code_length_lengths = [0u8; CODE_LENGTH_ALPHABET];
    for index in 0..hclen {
        let order = *CODE_LENGTH_ORDER
            .get(index)
            .ok_or(InflateError::BadCodeLengths)?;
        let slot = code_length_lengths
            .get_mut(usize::from(order))
            .ok_or(InflateError::BadCodeLengths)?;
        *slot = reader.read_bits(3)? as u8;
    }
    let code_lengths = CanonicalCode::build(&code_length_lengths, true)?;

    let total = hlit.saturating_add(hdist);
    let mut lengths = vec![0u8; total];
    let mut index = 0usize;
    while index < total {
        let symbol = code_lengths.decode(reader)?;
        let repeat = match symbol {
            0..=15 => {
                let slot = lengths.get_mut(index).ok_or(InflateError::BadRepeat)?;
                *slot = symbol as u8;
                index = index.saturating_add(1);
                continue;
            }
            16 => {
                if index == 0 {
                    return Err(InflateError::BadRepeat);
                }
                let previous = *lengths
                    .get(index.saturating_sub(1))
                    .ok_or(InflateError::BadRepeat)?;
                let count = reader.read_bits(2)?.saturating_add(3) as usize;
                fill_repeat(&mut lengths, index, count, previous, hlit)?;
                count
            }
            17 => {
                let count = reader.read_bits(3)?.saturating_add(3) as usize;
                fill_repeat(&mut lengths, index, count, 0, hlit)?;
                count
            }
            18 => {
                let count = reader.read_bits(7)?.saturating_add(11) as usize;
                fill_repeat(&mut lengths, index, count, 0, hlit)?;
                count
            }
            _ => return Err(InflateError::BadCodeLengths),
        };
        index = index.saturating_add(repeat);
    }

    let literal_slice = lengths.get(..hlit).ok_or(InflateError::BadCodeLengths)?;
    let distance_slice = lengths.get(hlit..).ok_or(InflateError::BadCodeLengths)?;
    Ok((
        CanonicalCode::build(literal_slice, true)?,
        CanonicalCode::build(distance_slice, false)?,
    ))
}

/// Writes `count` copies of `value` starting at `index`, refusing to cross from the
/// literal/length alphabet into the distance alphabet.
fn fill_repeat(
    lengths: &mut [u8],
    index: usize,
    count: usize,
    value: u8,
    hlit: usize,
) -> Result<(), InflateError> {
    let section_end = if index < hlit { hlit } else { lengths.len() };
    if index.saturating_add(count) > section_end {
        return Err(InflateError::BadRepeat);
    }
    for offset in 0..count {
        let slot = lengths
            .get_mut(index.saturating_add(offset))
            .ok_or(InflateError::BadRepeat)?;
        *slot = value;
    }
    Ok(())
}

fn inflate_blocks(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<(), InflateError> {
    loop {
        let final_block = reader.read_bit()? == 1;
        let block_type = reader.read_bits(2)?;
        match block_type {
            0 => copy_stored(reader, out, limit)?,
            1 => {
                let (literals, distances) = fixed_codes()?;
                copy_huffman(reader, out, limit, &literals, &distances)?;
            }
            2 => {
                let (literals, distances) = dynamic_codes(reader)?;
                copy_huffman(reader, out, limit, &literals, &distances)?;
            }
            other => return Err(InflateError::BadBlockType(other)),
        }
        if final_block {
            return Ok(());
        }
    }
}

/// Computes the Adler-32 checksum of RFC 1950 §9.
pub fn adler32(bytes: &[u8]) -> u32 {
    let mut low: u32 = 1;
    let mut high: u32 = 0;
    for &byte in bytes {
        low = low
            .saturating_add(u32::from(byte))
            .checked_rem(ADLER_MODULUS)
            .unwrap_or(0);
        high = high
            .saturating_add(low)
            .checked_rem(ADLER_MODULUS)
            .unwrap_or(0);
    }
    high.checked_shl(16).unwrap_or(0) | low
}

/// Inflates a raw DEFLATE stream (RFC 1951), refusing to produce more than `limit` bytes.
pub fn inflate_raw(input: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let mut out = Vec::new();
    let mut reader = BitReader::new(input);
    inflate_blocks(&mut reader, &mut out, limit)?;
    Ok(out)
}

/// Inflates a zlib stream (RFC 1950), verifying the Adler-32 trailer.
pub fn inflate_zlib(input: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let header = input.get(..2).ok_or(InflateError::Truncated)?;
    let cmf = u32::from(*header.first().ok_or(InflateError::Truncated)?);
    let flg = u32::from(*header.get(1).ok_or(InflateError::Truncated)?);
    let method = cmf.checked_rem(16).unwrap_or(0);
    let window = cmf.checked_shr(4).unwrap_or(0);
    if method != 8 || window > 7 {
        return Err(InflateError::BadZlibHeader);
    }
    let combined = cmf.checked_shl(8).unwrap_or(0) | flg;
    if combined.checked_rem(31).unwrap_or(1) != 0 {
        return Err(InflateError::BadZlibHeader);
    }
    // Bit 5 of FLG is FDICT: a preset dictionary is never supplied here.
    if flg & 0x20 != 0 {
        return Err(InflateError::PresetDictionary);
    }

    let body = input.get(2..).ok_or(InflateError::Truncated)?;
    let mut out = Vec::new();
    let mut reader = BitReader::new(body);
    inflate_blocks(&mut reader, &mut out, limit)?;

    let trailer = body
        .get(reader.consumed_bytes()..)
        .ok_or(InflateError::Truncated)?;
    if trailer.len() < ADLER_BYTES {
        return Err(InflateError::Truncated);
    }
    let expected = trailer
        .get(..ADLER_BYTES)
        .and_then(|bytes| <[u8; ADLER_BYTES]>::try_from(bytes).ok())
        .map(u32::from_be_bytes)
        .ok_or(InflateError::Truncated)?;
    if adler32(&out) != expected {
        return Err(InflateError::ChecksumMismatch);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wraps a raw DEFLATE stream in a zlib header and trailer.
    fn zlib_wrap(raw: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        out.extend_from_slice(raw);
        out.extend_from_slice(&adler32(payload).to_be_bytes());
        out
    }

    /// A final stored block holding `payload` verbatim.
    fn stored_block(payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u16;
        let mut out = vec![0x01];
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn inflates_a_stored_block() {
        let payload = b"{\"action\":\"update\"}".to_vec();
        let stream = zlib_wrap(&stored_block(&payload), &payload);
        assert_eq!(inflate_zlib(&stream, 1024).expect("inflates"), payload);
    }

    #[test]
    fn adler32_matches_the_rfc_example() {
        // RFC 1950 §9 worked example: Adler-32 of "Wikipedia" is 0x11E60398.
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn refuses_a_bad_zlib_header_and_a_preset_dictionary() {
        assert_eq!(
            inflate_zlib(&[0x00, 0x00], 64),
            Err(InflateError::BadZlibHeader)
        );
        // 0x78 0x20 keeps the header check valid but sets FDICT.
        assert_eq!(
            inflate_zlib(&[0x78, 0x20, 0x00], 64),
            Err(InflateError::PresetDictionary)
        );
        assert_eq!(inflate_zlib(&[0x78], 64), Err(InflateError::Truncated));
    }

    #[test]
    fn refuses_a_corrupt_trailer() {
        let payload = b"hello".to_vec();
        let mut stream = zlib_wrap(&stored_block(&payload), &payload);
        let last = stream.len() - 1;
        stream[last] ^= 0xff;
        assert_eq!(
            inflate_zlib(&stream, 1024),
            Err(InflateError::ChecksumMismatch)
        );
    }

    #[test]
    fn refuses_output_past_the_cap() {
        let payload = vec![b'x'; 128];
        let stream = zlib_wrap(&stored_block(&payload), &payload);
        assert_eq!(
            inflate_zlib(&stream, 16),
            Err(InflateError::OutputLimit { limit: 16 })
        );
    }

    #[test]
    fn refuses_a_stored_block_whose_length_check_fails() {
        let mut raw = stored_block(b"abcd");
        raw[2] = 0xff;
        assert_eq!(inflate_raw(&raw, 1024), Err(InflateError::BadStoredLength));
    }

    #[test]
    fn refuses_a_reserved_block_type() {
        // BFINAL=1, BTYPE=3.
        assert_eq!(
            inflate_raw(&[0b0000_0111], 64),
            Err(InflateError::BadBlockType(3))
        );
    }

    #[test]
    fn truncations_and_random_bytes_never_panic() {
        let payload = b"the quick brown fox".to_vec();
        let stream = zlib_wrap(&stored_block(&payload), &payload);
        for cut in 0..stream.len() {
            let _ = inflate_zlib(&stream[..cut], 1024);
            let _ = inflate_raw(&stream[..cut], 1024);
        }
        let mut state = 0x1234_5678_9abc_def0u64;
        for length in 0..64usize {
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push((state & 0xff) as u8);
            }
            let _ = inflate_zlib(&bytes, 4096);
            let _ = inflate_raw(&bytes, 4096);
        }
    }

    #[test]
    fn fixed_code_decodes_literals_and_a_back_reference() {
        // A hand-built fixed-Huffman block: "abcabc" then end-of-block.
        let mut writer = BitWriter::new();
        writer.bits(1, 1); // BFINAL
        writer.bits(1, 2); // BTYPE = fixed
        for byte in *b"abc" {
            writer.fixed_literal(byte);
        }
        // length symbol 257 (length 3, no extra bits) and distance symbol 2 (distance 3).
        writer.fixed_symbol(257);
        writer.fixed_distance(2);
        writer.fixed_symbol(256);
        let raw = writer.finish();
        assert_eq!(
            inflate_raw(&raw, 1024).expect("inflates"),
            b"abcabc".to_vec()
        );
    }

    /// Minimal LSB-first bit writer used only by these unit tests.
    struct BitWriter {
        bytes: Vec<u8>,
        bit: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                bit: 0,
            }
        }

        fn push_bit(&mut self, value: u32) {
            if self.bit == 0 {
                self.bytes.push(0);
            }
            if value == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 1u8 << self.bit;
            }
            self.bit = (self.bit + 1) % 8;
        }

        fn bits(&mut self, value: u32, count: u32) {
            for index in 0..count {
                self.push_bit((value >> index) & 1);
            }
        }

        /// Writes a canonical fixed literal/length code, most-significant bit first.
        fn fixed_symbol(&mut self, symbol: u16) {
            let (code, len) = match symbol {
                0..=143 => (0x30 + u32::from(symbol), 8u32),
                144..=255 => (0x190 + u32::from(symbol) - 144, 9),
                256..=279 => (u32::from(symbol) - 256, 7),
                _ => (0xc0 + u32::from(symbol) - 280, 8),
            };
            for index in (0..len).rev() {
                self.push_bit((code >> index) & 1);
            }
        }

        /// Writes a fixed five-bit distance code, most-significant bit first.
        fn fixed_distance(&mut self, symbol: u16) {
            for index in (0..5u32).rev() {
                self.push_bit((u32::from(symbol) >> index) & 1);
            }
        }

        fn fixed_literal(&mut self, byte: u8) {
            self.fixed_symbol(u16::from(byte));
        }

        fn finish(self) -> Vec<u8> {
            self.bytes
        }
    }
}
