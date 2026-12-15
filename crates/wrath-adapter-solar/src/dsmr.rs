//! Pure DSMR P1 smart-meter telegram parsing, with CRC-16 verification.
//!
//! A DSMR P1 port emits one ASCII telegram per second. This module turns those bytes into a
//! reading; it holds no serial port, no socket and no clock, so a captured telegram replays to
//! exactly the same reading.
//!
//! ```text
//!   find  : buffer bytes              -> Option<(start, end)>   (stream framing)
//!   parse : telegram bytes            -> DsmrReading | DsmrError
//! ```
//!
//! # Telegram shape
//!
//! ```text
//! /XMX5LGBBFG1234567890
//!
//! 1-3:0.2.8(50)
//! 0-0:1.0.0(240101120000S)
//! 1-0:1.8.1(000123.456*kWh)
//! 1-0:1.7.0(00.123*kW)
//! !1A2B
//! ```
//!
//! The telegram opens with `/` and an equipment identifier, continues with one OBIS line per
//! measured point — `A-B:C.D.E(value)` or `A-B:C.D.E(value*unit)` — and closes with `!` followed
//! by four hexadecimal CRC characters. Lines end with CR LF.
//!
//! # CRC
//!
//! The checksum is CRC-16/ARC (polynomial `0xA001` reflected, initial value `0x0000`, no final
//! XOR, reflected input and output) computed over every byte from the leading `/` **up to and
//! including** the `!`. Its catalogue check value for the ASCII string `123456789` is `0xBB3D`,
//! which `crc16_arc_matches_the_catalogue_check_value` pins.
//!
//! A telegram whose checksum does not match is rejected outright: a P1 line is an untrusted,
//! unencrypted serial stream, and a torn read is indistinguishable from a real reading unless the
//! checksum is enforced.
//!
//! # Units
//!
//! DSMR reports energy in kWh and power in kW. The reading keeps those units, and the codec
//! converts to the watts and kilowatt-hours the Wrath schemas use. A known OBIS code whose unit
//! is not the one the specification defines is refused rather than silently reinterpreted.
//!
//! # Sources
//!
//! - DSMR P1 interface specification (Alliander / Netbeheer Nederland), DSMR 4.0 and 5.0:
//!   <https://www.dsmr.com/>
//! - Protocol Buffers wire format: <https://protobuf.dev/programming-guides/encoding/>
//! - zlib stream format: <https://www.rfc-editor.org/rfc/rfc1950>
//! - CRC-16/ARC parameters and check value: <https://reveng.sourceforge.io/crc-catalogue/17crc.htm>

use std::fmt;

use flate2::{Decompress, FlushDecompress, Status};

use crate::sanitize::{sanitize_optional, sanitize_text};

/// Largest telegram this adapter will parse, in bytes.
pub const MAX_TELEGRAM_BYTES: usize = 8_192;

/// Most lines a telegram may carry.
pub const MAX_TELEGRAM_LINES: usize = 96;

/// Longest single line this adapter will parse, in bytes.
pub const MAX_LINE_BYTES: usize = 256;

/// Hexadecimal characters in the trailing CRC.
pub const CRC_HEX_LEN: usize = 4;

/// Longest value text a line may carry, in bytes.
///
/// A DSMR equipment identifier is a long hexadecimal string, so this is generous compared with a
/// numeric reading.
pub const MAX_VALUE_BYTES: usize = 64;

/// OBIS code of the DSMR specification version (`1-3:0.2.8`).
pub const OBIS_VERSION: &str = "1-3:0.2.8";
/// OBIS code of the telegram timestamp (`0-0:1.0.0`).
pub const OBIS_TIMESTAMP: &str = "0-0:1.0.0";
/// OBIS code of the meter equipment identifier (`0-0:96.1.1`).
pub const OBIS_METER_SERIAL: &str = "0-0:96.1.1";
/// OBIS code of the active tariff (`0-0:96.14.0`).
pub const OBIS_TARIFF: &str = "0-0:96.14.0";
/// Billing register for imported energy across all tariffs.
pub const OBIS_IMPORT_TOTAL: &str = "1-0:1.8.0";
/// OBIS code of imported energy on tariff 1 (`1-0:1.8.1`).
pub const OBIS_IMPORT_T1: &str = "1-0:1.8.1";
/// OBIS code of imported energy on tariff 2 (`1-0:1.8.2`).
pub const OBIS_IMPORT_T2: &str = "1-0:1.8.2";
/// Billing register for exported energy across all tariffs.
pub const OBIS_EXPORT_TOTAL: &str = "1-0:2.8.0";
/// OBIS code of exported energy on tariff 1 (`1-0:2.8.1`).
pub const OBIS_EXPORT_T1: &str = "1-0:2.8.1";
/// OBIS code of exported energy on tariff 2 (`1-0:2.8.2`).
pub const OBIS_EXPORT_T2: &str = "1-0:2.8.2";
/// OBIS code of instantaneous imported power (`1-0:1.7.0`).
pub const OBIS_IMPORT_POWER: &str = "1-0:1.7.0";
/// OBIS code of instantaneous exported power (`1-0:2.7.0`).
pub const OBIS_EXPORT_POWER: &str = "1-0:2.7.0";
/// OBIS codes of per-phase instantaneous imported power, L1 to L3.
pub const OBIS_PHASE_IMPORT_POWER: [&str; 3] = ["1-0:21.7.0", "1-0:41.7.0", "1-0:61.7.0"];
/// OBIS codes of per-phase instantaneous exported power, L1 to L3.
pub const OBIS_PHASE_EXPORT_POWER: [&str; 3] = ["1-0:22.7.0", "1-0:42.7.0", "1-0:62.7.0"];
/// OBIS codes of per-phase voltage, L1 to L3.
pub const OBIS_PHASE_VOLTAGE: [&str; 3] = ["1-0:32.7.0", "1-0:52.7.0", "1-0:72.7.0"];
/// OBIS codes of per-phase current, L1 to L3.
pub const OBIS_PHASE_CURRENT: [&str; 3] = ["1-0:31.7.0", "1-0:51.7.0", "1-0:71.7.0"];

/// Everything that can go wrong framing or parsing a telegram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsmrError {
    /// The telegram was larger than [`MAX_TELEGRAM_BYTES`].
    TooLarge {
        /// Bytes that arrived.
        len: usize,
    },
    /// The telegram did not open with `/`.
    MissingStart,
    /// The telegram carried no `!` terminator.
    MissingEnd,
    /// Fewer than [`CRC_HEX_LEN`] characters followed the `!`.
    IncompleteCrc,
    /// The CRC field was not four hexadecimal characters.
    BadCrcHex,
    /// The computed checksum did not match the one the telegram carried.
    CrcMismatch {
        /// The checksum the telegram carried.
        declared: u16,
        /// The checksum computed over the telegram.
        computed: u16,
    },
    /// The telegram carried more than [`MAX_TELEGRAM_LINES`] lines.
    TooManyLines {
        /// The limit that was reached.
        limit: usize,
    },
    /// One line was longer than [`MAX_LINE_BYTES`].
    LineTooLong {
        /// Bytes in the line.
        len: usize,
    },
    /// A line was not `OBIS(value)` or `OBIS(value*unit)`.
    MalformedLine {
        /// A sanitized copy of the offending line.
        line: String,
    },
    /// A value was not a plain non-negative decimal number.
    MalformedValue {
        /// The OBIS code the value belonged to.
        obis: String,
    },
    /// A known OBIS code carried a unit the specification does not define for it.
    UnexpectedUnit {
        /// The OBIS code the value belonged to.
        obis: String,
        /// A sanitized copy of the unit that was found.
        unit: String,
    },
}

impl fmt::Display for DsmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len } => {
                write!(
                    f,
                    "telegram of {len} bytes exceeds the {MAX_TELEGRAM_BYTES}-byte cap"
                )
            }
            Self::MissingStart => f.write_str("telegram does not open with '/'"),
            Self::MissingEnd => f.write_str("telegram carries no '!' terminator"),
            Self::IncompleteCrc => f.write_str("telegram ends before its four CRC characters"),
            Self::BadCrcHex => f.write_str("the CRC field is not four hexadecimal characters"),
            Self::CrcMismatch { declared, computed } => write!(
                f,
                "telegram declared CRC 0x{declared:04X} but computes 0x{computed:04X}"
            ),
            Self::TooManyLines { limit } => {
                write!(f, "telegram carries more than {limit} lines")
            }
            Self::LineTooLong { len } => {
                write!(f, "a telegram line of {len} bytes exceeds {MAX_LINE_BYTES}")
            }
            Self::MalformedLine { line } => write!(f, "unreadable telegram line {line:?}"),
            Self::MalformedValue { obis } => {
                write!(f, "the value for {obis} is not a plain decimal number")
            }
            Self::UnexpectedUnit { obis, unit } => {
                write!(f, "{obis} carried the unexpected unit {unit:?}")
            }
        }
    }
}

impl std::error::Error for DsmrError {}

/// Where one complete telegram sits inside a stream buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelegramSpan {
    /// Index of the leading `/`.
    pub start: usize,
    /// Index one past the last CRC character.
    pub end: usize,
}

/// Computes CRC-16/ARC over `bytes`.
///
/// The catalogue check value for the ASCII string `123456789` is `0xBB3D`.
#[must_use]
pub fn crc16_arc(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for byte in bytes {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Finds one complete telegram in a stream buffer.
///
/// Returns `Ok(None)` when the buffer does not yet hold a whole telegram, which is the normal
/// state of a stream reader and not an error.
///
/// # Errors
///
/// [`DsmrError::TooLarge`] when the span found is longer than [`MAX_TELEGRAM_BYTES`].
pub fn find_telegram(buffer: &[u8]) -> Result<Option<TelegramSpan>, DsmrError> {
    let Some(start) = buffer.iter().position(|byte| *byte == b'/') else {
        return Ok(None);
    };
    let Some(bang) = buffer[start..].iter().position(|byte| *byte == b'!') else {
        return Ok(None);
    };
    let bang = start + bang;
    let end = bang + 1 + CRC_HEX_LEN;
    if buffer.len() < end {
        return Ok(None);
    }
    if end - start > MAX_TELEGRAM_BYTES {
        return Err(DsmrError::TooLarge { len: end - start });
    }
    Ok(Some(TelegramSpan { start, end }))
}

/// One MQTT publish must contain a whole telegram. Never join separate messages
/// or mistake a slash in status JSON for a header. The codec checks the CRC.
#[must_use]
pub fn telegram_payload(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    if !bytes.starts_with(b"/") || bytes.len() > MAX_TELEGRAM_BYTES + 2 {
        return None;
    }
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.pop();
    }
    let span = find_telegram(&bytes).ok()??;
    (span.end == bytes.len() && bytes.contains(&b'\n')).then_some(bytes)
}

const MAX_MQTT_BYTES: usize = 64 * 1024;
const MAX_RECORDS: usize = 32;

/// One Tibber Pulse topic. Firmware 1.0.8 sync-flushes one continuous zlib
/// stream after each P1 record, even across MQTT publish boundaries.
#[derive(Default)]
pub struct PackedDsmrStream {
    inflater: Option<Decompress>,
}

impl PackedDsmrStream {
    /// A reconnect may have missed records that the dictionary depends on.
    pub fn reset(&mut self) {
        self.inflater = None;
    }

    /// Return complete telegrams in wire order. Plaintext and status messages
    /// share the topic but never contribute to the compression dictionary.
    #[must_use]
    pub fn decode(&mut self, payload: Vec<u8>) -> Vec<Vec<u8>> {
        if payload.len() > MAX_MQTT_BYTES {
            self.reset();
            return Vec::new();
        }
        if payload.starts_with(b"/") {
            return telegram_payload(payload).into_iter().collect();
        }
        let Some(records) = records(&payload) else {
            self.reset();
            return Vec::new();
        };
        let mut frames = Vec::with_capacity(records.len());
        for record in records {
            if self.unpack(record, &mut frames).is_none() {
                self.reset();
            }
        }
        frames
    }

    fn unpack(&mut self, mut record: &[u8], frames: &mut Vec<Vec<u8>>) -> Option<()> {
        let (mut kind, mut data, mut length) = (None, None, None);
        while !record.is_empty() {
            match field(&mut record)? {
                (2, Field::Bytes(value)) => kind = Some(value),
                (3, Field::Bytes(value)) => data = Some(value),
                (4, Field::Number(value)) => length = Some(value),
                (2..=4, _) => return None,
                _ => {}
            }
        }
        if kind? != b"P1" {
            return Some(());
        }

        let data = data?;
        let length = usize::try_from(length?).ok()?;
        if !(1..=MAX_TELEGRAM_BYTES).contains(&length) || !data.ends_with(&[0, 0, 0xff, 0xff]) {
            return None;
        }
        if zlib_header(data) {
            self.inflater = Some(Decompress::new(true));
        }
        let inflater = self.inflater.as_mut()?;
        let (start, before) = (inflater.total_in(), inflater.total_out());
        // Leave a sentinel byte of space: a full buffer alone would not prove
        // the record has exactly the declared length.
        let mut bytes = vec![0; length + 1];
        let status = inflater
            .decompress(data, &mut bytes, FlushDecompress::Sync)
            .ok()?;
        if status != Status::Ok
            || inflater.total_in() - start != data.len() as u64
            || inflater.total_out() - before != length as u64
        {
            return None;
        }
        bytes.truncate(length);
        let bytes = telegram_payload(bytes)?;
        checked_body(&bytes).ok()?;
        frames.push(bytes);
        Some(())
    }
}

fn zlib_header(bytes: &[u8]) -> bool {
    let [cmf, flg, ..] = *bytes else { return false };
    cmf & 0x0f == 8
        && cmf >> 4 <= 7
        && flg & 0x20 == 0
        && u16::from_be_bytes([cmf, flg]).is_multiple_of(31)
}

/// Check framing and the record count before advancing any stream state.
fn records(mut envelope: &[u8]) -> Option<Vec<&[u8]>> {
    let mut records = Vec::new();
    let mut recognized = false;
    while let Some(&key) = envelope.first() {
        // Unknown fields can precede the counter. Until a Pulse field appears,
        // unrelated binary, pairing text and JSON do not invalidate the stream.
        recognized |= matches!(key, 0x08 | 0x12 | 0x18);
        match field(&mut envelope) {
            Some((2, Field::Bytes(record))) if records.len() < MAX_RECORDS => {
                recognized = true;
                records.push(record);
            }
            None if !recognized => break,
            Some((2, _)) | None => return None,
            _ => {}
        }
    }
    Some(records)
}

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Skipped,
}

/// Borrow length-delimited fields without trusting their sizes. Skip fixed
/// widths (including uptime) and obsolete groups, bounding group nesting.
fn field<'a>(input: &mut &'a [u8]) -> Option<(u32, Field<'a>)> {
    let mut groups = Vec::new();
    loop {
        let key = u32::try_from(varint(input)?).ok()?;
        let tag = key >> 3;
        if tag == 0 {
            return None;
        }
        let value = match key & 7 {
            0 => Field::Number(varint(input)?),
            wire @ (1 | 5) => {
                let width = if wire == 1 { 8 } else { 4 };
                input.split_off(..width)?;
                Field::Skipped
            }
            2 => {
                let len = usize::try_from(varint(input)?).ok()?;
                Field::Bytes(input.split_off(..len)?)
            }
            3 if groups.len() < 16 => {
                groups.push(tag);
                continue;
            }
            4 if groups.pop()? == tag => Field::Skipped,
            _ => return None,
        };
        if groups.is_empty() {
            return Some((tag, value));
        }
    }
}

fn varint(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = *input.split_off_first()?;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}

/// One parsed OBIS line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObisEntry {
    /// The OBIS code, for example `1-0:1.8.1`.
    pub obis: String,
    /// The raw value text, without its unit.
    pub value: String,
    /// The unit, when the line carried one.
    pub unit: Option<String>,
}

/// Parses one OBIS line, taking the first parenthesised group.
///
/// DSMR lines may carry several groups — a gas meter line is
/// `0-1:24.2.1(timestamp)(reading*m3)` — so the first group is the value and anything after it is
/// ignored.
///
/// # Errors
///
/// [`DsmrError::MalformedLine`] when the line is not `OBIS(value)` or `OBIS(value*unit)`.
pub fn parse_obis_line(line: &str) -> Result<ObisEntry, DsmrError> {
    let malformed = || DsmrError::MalformedLine {
        line: sanitize_text(line),
    };
    let open = line.find('(').ok_or_else(malformed)?;
    let close = line[open..].find(')').ok_or_else(malformed)? + open;
    let obis = line[..open].trim();
    if obis.is_empty()
        || !obis
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b':' | b'.'))
    {
        return Err(malformed());
    }
    let inner = &line[open + 1..close];
    let (value, unit) = match inner.split_once('*') {
        Some((value, unit)) => (value, Some(unit.trim().to_string())),
        None => (inner, None),
    };
    if value.is_empty() || value.len() > MAX_VALUE_BYTES {
        return Err(malformed());
    }
    Ok(ObisEntry {
        obis: obis.to_string(),
        value: value.to_string(),
        unit,
    })
}

/// Parses a plain non-negative decimal number: digits with at most one `.`.
///
/// Signs, exponents, whitespace and thousands separators are all refused, so a value can never
/// be reinterpreted as something it is not.
#[must_use]
pub fn parse_decimal(raw: &str) -> Option<f64> {
    if raw.is_empty() || raw.len() > MAX_VALUE_BYTES {
        return None;
    }
    let mut dots = 0usize;
    for byte in raw.bytes() {
        if byte == b'.' {
            dots += 1;
        } else if !byte.is_ascii_digit() {
            return None;
        }
    }
    if dots > 1 {
        return None;
    }
    raw.parse::<f64>().ok().filter(|value| value.is_finite())
}

/// One parsed DSMR telegram.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DsmrReading {
    /// Equipment identifier from the opening line, sanitized for display only.
    pub identifier: Option<String>,
    /// DSMR specification version, for example `50` for 5.0.
    pub version: Option<String>,
    /// Raw telegram timestamp, kept as text because a pure codec must not interpret a clock.
    pub timestamp: Option<String>,
    /// Meter equipment identifier, sanitized for display only.
    pub meter_serial: Option<String>,
    /// Active tariff indicator.
    pub tariff_indicator: Option<u16>,
    /// Meter's import billing register, in kilowatt-hours.
    pub import_kwh_billing: Option<f64>,
    /// Imported energy on tariff 1, in kilowatt-hours.
    pub import_kwh_tariff1: Option<f64>,
    /// Imported energy on tariff 2, in kilowatt-hours.
    pub import_kwh_tariff2: Option<f64>,
    /// Meter's export billing register, in kilowatt-hours.
    pub export_kwh_billing: Option<f64>,
    /// Exported energy on tariff 1, in kilowatt-hours.
    pub export_kwh_tariff1: Option<f64>,
    /// Exported energy on tariff 2, in kilowatt-hours.
    pub export_kwh_tariff2: Option<f64>,
    /// Instantaneous imported power, in kilowatts.
    pub import_kw: Option<f64>,
    /// Instantaneous exported power, in kilowatts.
    pub export_kw: Option<f64>,
    /// Per-phase instantaneous imported power, L1 to L3, in kilowatts.
    pub phase_import_kw: [Option<f64>; 3],
    /// Per-phase instantaneous exported power, L1 to L3, in kilowatts.
    pub phase_export_kw: [Option<f64>; 3],
    /// Per-phase voltage, L1 to L3, in volts.
    pub phase_voltage_v: [Option<f64>; 3],
    /// Per-phase current, L1 to L3, in amperes.
    pub phase_current_a: [Option<f64>; 3],
    /// The verified checksum.
    pub crc: u16,
}

impl DsmrReading {
    /// Billed imported energy, falling back to the sum of two complete tariffs.
    #[must_use]
    pub fn import_kwh_total(&self) -> Option<f64> {
        self.import_kwh_billing
            .or_else(|| Some(self.import_kwh_tariff1? + self.import_kwh_tariff2?))
    }

    /// Billed exported energy, falling back to the sum of two complete tariffs.
    #[must_use]
    pub fn export_kwh_total(&self) -> Option<f64> {
        self.export_kwh_billing
            .or_else(|| Some(self.export_kwh_tariff1? + self.export_kwh_tariff2?))
    }
}

fn checked_body(bytes: &[u8]) -> Result<(&[u8], u16), DsmrError> {
    if bytes.len() > MAX_TELEGRAM_BYTES {
        return Err(DsmrError::TooLarge { len: bytes.len() });
    }
    if bytes.first() != Some(&b'/') {
        return Err(DsmrError::MissingStart);
    }
    let bang = bytes
        .iter()
        .position(|byte| *byte == b'!')
        .ok_or(DsmrError::MissingEnd)?;
    let crc_field = bytes
        .get(bang + 1..bang + 1 + CRC_HEX_LEN)
        .ok_or(DsmrError::IncompleteCrc)?;
    let crc_text = std::str::from_utf8(crc_field).map_err(|_| DsmrError::BadCrcHex)?;
    if !crc_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(DsmrError::BadCrcHex);
    }
    let declared = u16::from_str_radix(crc_text, 16).map_err(|_| DsmrError::BadCrcHex)?;
    let computed = crc16_arc(&bytes[..=bang]);
    if declared != computed {
        return Err(DsmrError::CrcMismatch { declared, computed });
    }

    Ok((&bytes[..bang], declared))
}

/// Parses one complete telegram, verifying its checksum first.
///
/// `bytes` must be exactly the span [`find_telegram`] returned: from the leading `/` through the
/// four CRC characters.
///
/// # Errors
///
/// Any variant of [`DsmrError`].
pub fn parse_telegram(bytes: &[u8]) -> Result<DsmrReading, DsmrError> {
    let (body, declared) = checked_body(bytes)?;
    let body = std::str::from_utf8(body).map_err(|_| DsmrError::MalformedLine {
        line: sanitize_text(&String::from_utf8_lossy(body)),
    })?;

    let mut lines = body.split('\n').map(|line| line.trim_end_matches('\r'));
    let mut reading = DsmrReading {
        crc: declared,
        ..DsmrReading::default()
    };

    let Some(header) = lines.next() else {
        return Err(DsmrError::MissingStart);
    };
    if !header.starts_with('/') {
        return Err(DsmrError::MissingStart);
    }
    reading.identifier = sanitize_optional(&header[1..]);

    let mut seen = 1usize;
    for line in lines {
        seen += 1;
        if seen > MAX_TELEGRAM_LINES {
            return Err(DsmrError::TooManyLines {
                limit: MAX_TELEGRAM_LINES,
            });
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(DsmrError::LineTooLong { len: line.len() });
        }
        if line.trim().is_empty() {
            continue;
        }
        let entry = parse_obis_line(line)?;
        apply_entry(&mut reading, &entry)?;
    }

    Ok(reading)
}

/// Requires the unit a known OBIS code is defined with.
fn require_unit(entry: &ObisEntry, expected: &str) -> Result<(), DsmrError> {
    match entry.unit.as_deref() {
        Some(unit) if unit == expected => Ok(()),
        Some(unit) => Err(DsmrError::UnexpectedUnit {
            obis: entry.obis.clone(),
            unit: sanitize_text(unit),
        }),
        None => Err(DsmrError::UnexpectedUnit {
            obis: entry.obis.clone(),
            unit: String::new(),
        }),
    }
}

/// Reads a decimal value, refusing anything that is not a plain number.
fn decimal(entry: &ObisEntry) -> Result<f64, DsmrError> {
    parse_decimal(&entry.value).ok_or_else(|| DsmrError::MalformedValue {
        obis: entry.obis.clone(),
    })
}

/// Applies one OBIS entry to the reading.
///
/// Unknown codes are ignored on purpose: a P1 telegram carries many points this adapter does not
/// model, and an unrecognised one must not fail the whole telegram.
fn apply_entry(reading: &mut DsmrReading, entry: &ObisEntry) -> Result<(), DsmrError> {
    let code = entry.obis.as_str();

    if code == OBIS_VERSION {
        reading.version = sanitize_optional(&entry.value);
        return Ok(());
    }
    if code == OBIS_TIMESTAMP {
        reading.timestamp = sanitize_optional(&entry.value);
        return Ok(());
    }
    if code == OBIS_METER_SERIAL {
        reading.meter_serial = sanitize_optional(&entry.value);
        return Ok(());
    }
    if code == OBIS_TARIFF {
        reading.tariff_indicator = entry.value.parse::<u16>().ok();
        return Ok(());
    }

    if let Some(slot) = slot_for(code, &OBIS_PHASE_IMPORT_POWER) {
        require_unit(entry, "kW")?;
        reading.phase_import_kw[slot] = Some(decimal(entry)?);
        return Ok(());
    }
    if let Some(slot) = slot_for(code, &OBIS_PHASE_EXPORT_POWER) {
        require_unit(entry, "kW")?;
        reading.phase_export_kw[slot] = Some(decimal(entry)?);
        return Ok(());
    }
    if let Some(slot) = slot_for(code, &OBIS_PHASE_VOLTAGE) {
        require_unit(entry, "V")?;
        reading.phase_voltage_v[slot] = Some(decimal(entry)?);
        return Ok(());
    }
    if let Some(slot) = slot_for(code, &OBIS_PHASE_CURRENT) {
        require_unit(entry, "A")?;
        reading.phase_current_a[slot] = Some(decimal(entry)?);
        return Ok(());
    }

    match code {
        OBIS_IMPORT_TOTAL => {
            require_unit(entry, "kWh")?;
            reading.import_kwh_billing = Some(decimal(entry)?);
        }
        OBIS_IMPORT_T1 => {
            require_unit(entry, "kWh")?;
            reading.import_kwh_tariff1 = Some(decimal(entry)?);
        }
        OBIS_IMPORT_T2 => {
            require_unit(entry, "kWh")?;
            reading.import_kwh_tariff2 = Some(decimal(entry)?);
        }
        OBIS_EXPORT_TOTAL => {
            require_unit(entry, "kWh")?;
            reading.export_kwh_billing = Some(decimal(entry)?);
        }
        OBIS_EXPORT_T1 => {
            require_unit(entry, "kWh")?;
            reading.export_kwh_tariff1 = Some(decimal(entry)?);
        }
        OBIS_EXPORT_T2 => {
            require_unit(entry, "kWh")?;
            reading.export_kwh_tariff2 = Some(decimal(entry)?);
        }
        OBIS_IMPORT_POWER => {
            require_unit(entry, "kW")?;
            reading.import_kw = Some(decimal(entry)?);
        }
        OBIS_EXPORT_POWER => {
            require_unit(entry, "kW")?;
            reading.export_kw = Some(decimal(entry)?);
        }
        _ => {}
    }
    Ok(())
}

/// Returns the phase slot a code belongs to, when it is one of `codes`.
fn slot_for(code: &str, codes: &[&str; 3]) -> Option<usize> {
    codes.iter().position(|candidate| *candidate == code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    /// Builds a telegram body (everything up to and including `!`) and appends its checksum.
    fn seal(body: &str) -> Vec<u8> {
        let mut bytes = body.as_bytes().to_vec();
        bytes.push(b'!');
        let crc = crc16_arc(&bytes);
        bytes.extend_from_slice(format!("{crc:04X}").as_bytes());
        bytes
    }

    fn sample_body() -> String {
        concat!(
            "/XMX5LGBBFG1234567890\r\n",
            "\r\n",
            "1-3:0.2.8(50)\r\n",
            "0-0:1.0.0(240101120000S)\r\n",
            "0-0:96.1.1(4530303234303030303031363230393138)\r\n",
            "1-0:1.8.1(000123.456*kWh)\r\n",
            "1-0:1.8.2(000200.000*kWh)\r\n",
            "1-0:2.8.1(000010.500*kWh)\r\n",
            "1-0:2.8.2(000020.250*kWh)\r\n",
            "0-0:96.14.0(0002)\r\n",
            "1-0:1.7.0(00.123*kW)\r\n",
            "1-0:2.7.0(00.045*kW)\r\n",
            "1-0:21.7.0(00.050*kW)\r\n",
            "1-0:41.7.0(00.040*kW)\r\n",
            "1-0:61.7.0(00.033*kW)\r\n",
            "1-0:22.7.0(00.010*kW)\r\n",
            "1-0:32.7.0(231.0*V)\r\n",
            "1-0:52.7.0(232.0*V)\r\n",
            "1-0:72.7.0(229.5*V)\r\n",
            "1-0:31.7.0(0.250*A)\r\n",
            "1-0:51.7.0(0.180*A)\r\n",
            "1-0:71.7.0(0.145*A)\r\n",
            "0-1:24.2.1(240101120000S)(000123.456*m3)\r\n",
        )
        .to_string()
    }

    fn put_varint(bytes: &mut Vec<u8>, mut value: usize) {
        while value >= 128 {
            bytes.push(value as u8 | 0x80);
            value >>= 7;
        }
        bytes.push(value as u8);
    }

    fn envelope(records: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![8, 0x80, 1];
        for record in records {
            bytes.push(0x12);
            put_varint(&mut bytes, record.len());
            bytes.extend(record);
        }
        bytes.extend([0x18, 1]);
        bytes
    }

    fn packed(compressor: &mut Compress, bytes: &[u8], declared: usize) -> Vec<u8> {
        let mut compressed = Vec::with_capacity(bytes.len() + 128);
        assert_eq!(
            compressor
                .compress_vec(bytes, &mut compressed, FlushCompress::Sync)
                .unwrap(),
            Status::Ok
        );
        assert!(compressed.ends_with(&[0, 0, 0xff, 0xff]));
        let mut record = vec![9];
        record.extend(42_u64.to_le_bytes());
        record.extend([0x12, 2, b'P', b'1', 0x1a]);
        put_varint(&mut record, compressed.len());
        record.extend(compressed);
        record.push(0x20);
        put_varint(&mut record, declared);
        record
    }

    #[test]
    fn packed_records_continue_across_publishes_alongside_plaintext_and_status() {
        let mut stream = PackedDsmrStream::default();
        let mut compressor = Compress::new(Compression::fast(), true);
        let mut record = |value| {
            let frame = seal(&format!("/HAN\r\n1-0:1.8.0({value}*kWh)\r\n"));
            let bytes = [frame.as_slice(), b"\r\n"].concat();
            (packed(&mut compressor, &bytes, bytes.len()), frame)
        };
        let (mut first, one) = record(1);
        let (second, two) = record(2);
        let (third, three) = record(3);
        // The Rust compressor advertises 32 KiB. These fixtures together are
        // shorter than 2 KiB, so every back-reference fits Pulse's window.
        let offset = first.windows(2).position(zlib_header).unwrap();
        first[offset..offset + 2].copy_from_slice(&[0x38, 0x4f]);
        // Unknown fixed32, group, varint and length-delimited fields.
        first.extend([0x2d, 1, 2, 3, 4, 0x33, 8, 1, 0x34, 0x3a, 2, 0, 0]);
        let other = vec![0x12, 2, b'H', b'W'];
        assert_eq!(stream.decode(envelope(&[first, other, second])), [one, two]);
        for text in ["Hello pairing", "Rebooting\r\n", r#"{"status":"/ready"}"#] {
            assert!(stream.decode(text.as_bytes().to_vec()).is_empty());
        }
        assert!(stream.decode(vec![0xff, 0xfe]).is_empty());
        let plain = seal(&sample_body());
        assert_eq!(stream.decode(plain.clone()), [plain]);
        assert_eq!(stream.decode(envelope(&[third])), [three]);
    }

    #[test]
    fn packed_stream_survives_dictionary_wrap_and_resets_on_reconnect() {
        let mut stream = PackedDsmrStream::default();
        let mut compressor = Compress::new(Compression::default(), true);
        let frame = seal(&sample_body());
        for _ in 0..100 {
            let packet = envelope(&[packed(&mut compressor, &frame, frame.len())]);
            assert_eq!(stream.decode(packet), std::slice::from_ref(&frame));
        }
        stream.reset();
        let next = packed(&mut compressor, &frame, frame.len());
        assert!(stream.decode(envelope(&[next])).is_empty());
        compressor.reset();
        let fresh = packed(&mut compressor, &frame, frame.len());
        assert_eq!(stream.decode(envelope(&[fresh])), [frame]);
    }

    #[test]
    fn packed_corruption_discards_the_dictionary_until_a_fresh_header() {
        let frame = seal(&sample_body());
        let mut torn = frame.clone();
        torn[1] ^= 1;
        for (bytes, length) in [
            (&torn, frame.len()),
            (&frame, frame.len() - 1),
            (&frame, frame.len() + 1),
            (&frame, MAX_TELEGRAM_BYTES + 1),
            (&frame, 0),
        ] {
            let mut stream = PackedDsmrStream::default();
            let mut compressor = Compress::new(Compression::fast(), true);
            let first = packed(&mut compressor, &frame, frame.len());
            let bad = packed(&mut compressor, bytes, length);
            let continuation = packed(&mut compressor, &frame, frame.len());
            compressor.reset();
            let fresh = packed(&mut compressor, &frame, frame.len());
            assert_eq!(
                stream.decode(envelope(&[first, bad, continuation, fresh])),
                [frame.clone(), frame.clone()]
            );
        }
    }

    #[test]
    fn packed_inflate_is_bounded_even_when_the_declared_size_is_a_lie() {
        let mut stream = PackedDsmrStream::default();
        let bytes = vec![b'A'; MAX_TELEGRAM_BYTES * 32];
        for length in [bytes.len(), MAX_TELEGRAM_BYTES, 64] {
            let mut compressor = Compress::new(Compression::default(), true);
            let bomb = packed(&mut compressor, &bytes, length);
            assert!(stream.decode(envelope(&[bomb])).is_empty());
            assert!(stream.inflater.is_none());
        }
    }

    #[test]
    fn packed_malformed_wire_or_inflate_and_oversized_envelopes_fail_closed() {
        let mut compressor = Compress::new(Compression::fast(), true);
        let frame = seal(&sample_body());
        let first = packed(&mut compressor, &frame, frame.len());
        let next = envelope(&[packed(&mut compressor, &frame, frame.len())]);
        let mut invalid_deflate = first.clone();
        let header = invalid_deflate.windows(2).position(zlib_header).unwrap();
        invalid_deflate[header + 2] |= 6; // Reserved DEFLATE block type.
        for bad in [
            envelope(&[invalid_deflate]),
            envelope(&[vec![0x12, 5, b'P']]),
            envelope(&[vec![0x12, 2, b'P', b'1', 0x20, 0xff]]),
            envelope(&vec![first.clone(); MAX_RECORDS + 1]),
            vec![8; MAX_MQTT_BYTES + 1],
            vec![8, 1, 0x12, 0xff, 0xff],
            vec![0x28, 3, 8, 1, 0x12, 0xff],
            vec![8, 1, 0x10, 3],
            [vec![8], vec![0xff; 10]].concat(),
        ] {
            let mut stream = PackedDsmrStream::default();
            assert_eq!(
                stream.decode(envelope(std::slice::from_ref(&first))).len(),
                1
            );
            assert!(stream.decode(bad).is_empty());
            assert!(stream.decode(next.clone()).is_empty());
        }
        assert!(!zlib_header(&[0x78, 0x20])); // Preset dictionary.
        assert!(!zlib_header(&[0x38, 0x4e])); // Bad header checksum.
    }

    #[test]
    fn crc16_arc_matches_the_catalogue_check_value() {
        assert_eq!(crc16_arc(b"123456789"), 0xBB3D);
        assert_eq!(crc16_arc(b""), 0);
    }

    #[test]
    fn finds_a_whole_telegram_and_waits_for_a_partial_one() {
        let telegram = seal(&sample_body());
        let mut buffer = b"noise\r\n".to_vec();
        let start = buffer.len();
        buffer.extend_from_slice(&telegram);
        buffer.extend_from_slice(b"\r\ntrailing");

        let span = find_telegram(&buffer).expect("no error").expect("a span");
        assert_eq!(span.start, start);
        assert_eq!(span.end, start + telegram.len());
        assert_eq!(&buffer[span.start..span.end], &telegram[..]);

        assert_eq!(find_telegram(b"no telegram here"), Ok(None));
        assert_eq!(find_telegram(b"/XMX5\r\n1-0:1.8.1(0*kWh)\r\n"), Ok(None));
        for fragment in ["/HAN\r\n!12\r\n", "/HAN\r\n!123\r\n", "/!1234"] {
            assert_eq!(telegram_payload(fragment.as_bytes().to_vec()), None);
        }
        // The terminator arrived but the CRC has not.
        assert_eq!(find_telegram(b"/XMX5\r\n!1A"), Ok(None));
    }

    #[test]
    fn parses_a_full_telegram() {
        let reading = parse_telegram(&seal(&sample_body())).expect("a reading");
        assert_eq!(reading.identifier.as_deref(), Some("XMX5LGBBFG1234567890"));
        assert_eq!(reading.version.as_deref(), Some("50"));
        assert_eq!(reading.timestamp.as_deref(), Some("240101120000S"));
        assert_eq!(reading.tariff_indicator, Some(2));
        assert_eq!(reading.import_kwh_tariff1, Some(123.456));
        assert_eq!(reading.import_kwh_tariff2, Some(200.0));
        assert_eq!(reading.export_kwh_tariff1, Some(10.5));
        assert_eq!(reading.export_kwh_tariff2, Some(20.25));
        assert_eq!(reading.import_kwh_total(), Some(323.456));
        assert_eq!(reading.export_kwh_total(), Some(30.75));
        assert_eq!(reading.import_kw, Some(0.123));
        assert_eq!(reading.export_kw, Some(0.045));
        assert_eq!(
            reading.phase_import_kw,
            [Some(0.05), Some(0.04), Some(0.033)]
        );
        assert_eq!(reading.phase_export_kw[0], Some(0.01));
        assert_eq!(
            reading.phase_voltage_v,
            [Some(231.0), Some(232.0), Some(229.5)]
        );
        assert_eq!(
            reading.phase_current_a,
            [Some(0.25), Some(0.18), Some(0.145)]
        );
    }

    #[test]
    fn billing_registers_win_independently_of_tariffs_and_line_order() {
        let import = "1-0:1.8.0(0*kWh)\r\n";
        let export = "1-0:2.8.0(9.5*kWh)\r\n";
        let splits =
            "1-0:1.8.1(1*kWh)\r\n1-0:1.8.2(2*kWh)\r\n1-0:2.8.1(4*kWh)\r\n1-0:2.8.2(5*kWh)\r\n";
        for (lines, imported, exported) in [
            (format!("{import}{export}"), 0.0, 9.5),
            (format!("{import}{splits}{export}"), 0.0, 9.5),
            (format!("{export}{splits}{import}"), 0.0, 9.5),
            (format!("{import}{splits}"), 0.0, 9.0),
            (format!("{export}{splits}"), 3.0, 9.5),
        ] {
            let reading = parse_telegram(&seal(&format!("/HAN\r\n{lines}"))).unwrap();
            assert_eq!(reading.import_kwh_total(), Some(imported));
            assert_eq!(reading.export_kwh_total(), Some(exported));
        }
        assert!(matches!(
            parse_telegram(&seal("/HAN\r\n1-0:2.8.0(1*kW)\r\n")),
            Err(DsmrError::UnexpectedUnit { .. })
        ));
    }

    #[test]
    fn a_torn_read_is_rejected_by_the_checksum() {
        let mut telegram = seal(&sample_body());
        // Flip one byte of the payload, leaving the CRC field intact.
        let body_index = 40;
        telegram[body_index] = if telegram[body_index] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert!(matches!(
            parse_telegram(&telegram),
            Err(DsmrError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn rejects_a_malformed_frame() {
        assert_eq!(parse_telegram(b"XMX5!0000"), Err(DsmrError::MissingStart));
        assert_eq!(parse_telegram(b"/XMX5"), Err(DsmrError::MissingEnd));
        assert_eq!(parse_telegram(b"/XMX5!00"), Err(DsmrError::IncompleteCrc));

        let bad_hex = b"/XMX5!ZZZZ".to_vec();
        assert_eq!(parse_telegram(&bad_hex), Err(DsmrError::BadCrcHex));

        let oversized = vec![b'/'; MAX_TELEGRAM_BYTES + 1];
        assert_eq!(
            parse_telegram(&oversized),
            Err(DsmrError::TooLarge {
                len: MAX_TELEGRAM_BYTES + 1
            })
        );
    }

    #[test]
    fn refuses_an_unexpected_unit_or_a_hostile_value() {
        let wrong_unit = seal("/XMX5\r\n1-0:1.8.1(000123.456*kVarh)\r\n");
        assert!(matches!(
            parse_telegram(&wrong_unit),
            Err(DsmrError::UnexpectedUnit { .. })
        ));

        let missing_unit = seal("/XMX5\r\n1-0:1.8.1(000123.456)\r\n");
        assert!(matches!(
            parse_telegram(&missing_unit),
            Err(DsmrError::UnexpectedUnit { .. })
        ));

        let signed = seal("/XMX5\r\n1-0:1.8.1(-000123.456*kWh)\r\n");
        assert!(matches!(
            parse_telegram(&signed),
            Err(DsmrError::MalformedValue { .. })
        ));

        let exponent = seal("/XMX5\r\n1-0:1.7.0(1e3*kW)\r\n");
        assert!(matches!(
            parse_telegram(&exponent),
            Err(DsmrError::MalformedValue { .. })
        ));

        let garbage = seal("/XMX5\r\nnot-an-obis-line\r\n");
        assert!(matches!(
            parse_telegram(&garbage),
            Err(DsmrError::MalformedLine { .. })
        ));
    }

    #[test]
    fn an_unknown_obis_code_is_ignored_rather_than_fatal() {
        let body = "/XMX5\r\n0-0:96.7.21(0001)\r\n1-0:1.7.0(00.500*kW)\r\n";
        let reading = parse_telegram(&seal(body)).expect("a reading");
        assert_eq!(reading.import_kw, Some(0.5));
    }

    #[test]
    fn parses_obis_lines_including_multi_group_ones() {
        let simple = parse_obis_line("1-0:1.8.1(000123.456*kWh)").expect("an entry");
        assert_eq!(simple.obis, "1-0:1.8.1");
        assert_eq!(simple.value, "000123.456");
        assert_eq!(simple.unit.as_deref(), Some("kWh"));

        let unitless = parse_obis_line("0-0:96.14.0(0002)").expect("an entry");
        assert_eq!(unitless.unit, None);

        let gas = parse_obis_line("0-1:24.2.1(240101120000S)(000123.456*m3)").expect("an entry");
        assert_eq!(gas.value, "240101120000S");
        assert_eq!(gas.unit, None);

        assert!(parse_obis_line("1-0:1.8.1 000123.456").is_err());
        assert!(parse_obis_line("(000123.456)").is_err());
        assert!(parse_obis_line("1-0:1.8.1()").is_err());
        assert!(parse_obis_line("1-0:1.8;1(1*kWh)").is_err());
    }

    #[test]
    fn parses_only_plain_decimals() {
        assert_eq!(parse_decimal("000123.456"), Some(123.456));
        assert_eq!(parse_decimal("0"), Some(0.0));
        assert_eq!(parse_decimal("42"), Some(42.0));
        assert_eq!(parse_decimal(""), None);
        assert_eq!(parse_decimal("-1"), None);
        assert_eq!(parse_decimal("+1"), None);
        assert_eq!(parse_decimal("1.2.3"), None);
        assert_eq!(parse_decimal("1e3"), None);
        assert_eq!(parse_decimal(" 1"), None);
        assert_eq!(parse_decimal("1 "), None);
        assert_eq!(parse_decimal("1,5"), None);
    }
}
