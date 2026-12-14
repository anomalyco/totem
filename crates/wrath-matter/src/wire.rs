//! Bounds-checked little-endian reading and writing shared by the codecs.

/// A cursor over borrowed bytes. Every read either returns the bytes it promised or `None`;
/// nothing here indexes or panics.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Reader { rest: bytes }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.rest.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn rest(self) -> &'a [u8] {
        self.rest
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(len)?;
        self.rest = tail;
        Some(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.rest.split_first_chunk::<N>()?;
        self.rest = tail;
        Some(*head)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    pub(crate) fn u16_le(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32_le(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64_le(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
}

/// Parses an unsigned decimal with no sign, no spaces and at most ten digits.
pub(crate) fn parse_decimal_u32(text: &str) -> Option<u32> {
    if text.is_empty() || text.len() > 10 {
        return None;
    }
    let mut value: u32 = 0;
    for byte in text.bytes() {
        let digit = decimal_digit(byte)?;
        value = value.checked_mul(10)?.checked_add(u32::from(digit))?;
    }
    Some(value)
}

/// The value of an ASCII decimal digit.
pub(crate) fn decimal_digit(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        byte.checked_sub(b'0')
    } else {
        None
    }
}

/// The value of an ASCII hex digit, either case.
pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// Parses exactly 16 hex digits (either case) as a big-endian `u64`.
pub(crate) fn parse_hex_u64_exact16(text: &str) -> Option<u64> {
    if text.len() != 16 {
        return None;
    }
    let mut value: u64 = 0;
    for byte in text.bytes() {
        let digit = hex_digit(byte)?;
        value = value.wrapping_shl(4) | u64::from(digit);
    }
    Some(value)
}
