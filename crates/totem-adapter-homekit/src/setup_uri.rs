//! HAP Setup Payload URI (`X-HM://`), Setup Hash (`sh`), and an ASCII setup card with QR code.
//!
//! Everything in this module is pure: no I/O, no clocks, no randomness.
//!
//! # What the public HAP specification does and does not say
//!
//! Apple's *HomeKit Accessory Protocol Specification, Non-Commercial Version, Release R2*
//! (26 July 2019) covers accessory setup in **Chapter 4 "Accessory Setup"**:
//!
//! * §4.2 "Setup Payload" contains only §4.2.1 "Setup Code", §4.2.1.1 "Generation of Setup
//!   Code" and §4.2.1.2 "Invalid Setup Codes". It states that a setup code is eight decimal
//!   digits (`XXXXXXXX`, example `10148005`) and that the SRP verifier must use the dashed
//!   form `XXX-XX-XXX`.
//! * The `X-HM://` string, the Setup ID and the packed bit layout appear **nowhere** in the
//!   public R2 text. The R2 mentions of the Setup Hash resolve to the unfilled placeholder
//!   `"?? ??" (page ??)` (the `_hap._tcp` TXT key `sh` in the Bonjour table, and the 4-byte
//!   little-endian `SH` field in Bluetooth LE advertising data), i.e. the section describing
//!   it was removed from the non-commercial edition.
//! * Apple's MFi-only revisions are not public, so **the authoritative Apple text for the
//!   payload bit layout could not be read**. There is therefore no "HAP R2 Section 10.6"
//!   setup-payload encoding to cite; R2 Chapter 10 is "Apple-defined Profiles".
//!
//! The layout implemented here is therefore taken from Apple's *open source* HomeKit ADK
//! (`HAP/HAPAccessorySetup.c`, Apache-2.0) and cross-checked against independent
//! implementations. It is described below in our own words; no code was copied.
//!
//! # Layout implemented (verified against two published example URIs)
//!
//! A setup payload URI is exactly 20 characters:
//!
//! ```text
//! X-HM:// 0023OA8L1 TOTM
//! |      |        |
//! |      |        +-- 4-character Setup ID, copied verbatim
//! |      +----------- 9 base-36 digits, most significant first, alphabet 0-9 then A-Z
//! +------------------ literal prefix
//! ```
//!
//! The 9 base-36 digits are the big-endian base-36 encoding of one packed 46-bit integer,
//! zero padded on the left. Its fields, from the most significant bit down, are:
//!
//! | Bits  | Width | Field                                     | Value used here |
//! |-------|-------|-------------------------------------------|-----------------|
//! | 45-43 | 3     | Version                                   | always 0        |
//! | 42-39 | 4     | Reserved                                  | always 0        |
//! | 38-31 | 8     | Accessory category                        | 2 = Bridge      |
//! | 30-27 | 4     | Flags: 8 = WAC, 4 = BLE, 2 = IP, 1 = paired | 2 = IP        |
//! | 26-0  | 27    | Setup code as a decimal number            | 0..=99_999_999  |
//!
//! The 27-bit setup-code field can hold values above `99_999_999`; such payloads are
//! rejected by [`decode_uri`] because they cannot be written as eight decimal digits.
//!
//! Sources (all read on 2026-12-01):
//!
//! * Apple HomeKit ADK, `HAP/HAPAccessorySetup.c` (payload packing, base-36, setup hash):
//!   <https://raw.githubusercontent.com/apple/HomeKitADK/master/HAP/HAPAccessorySetup.c>
//! * Apple HomeKit ADK, `HAP/HAPAccessorySetup.h` (flag names, 4-byte setup hash):
//!   <https://raw.githubusercontent.com/apple/HomeKitADK/master/HAP/HAPAccessorySetup.h>
//! * HAP R2 non-commercial release, third-party hosted copy used for the Chapter 4 / §4.2.1
//!   citations above (setup code format, invalid setup codes, redacted setup-hash reference):
//!   <https://forum.iobroker.net/assets/uploads/files/1634848447889-apple-spezifikation-homekit.pdf>
//! * Third-party summary of the same layout, including the bit table:
//!   <https://docs.barcoder.ai/docs/standards/homekit-setup-code>
//! * Independent implementations agreeing on the bit positions:
//!   <https://github.com/lewisbennett/homekit-setup-payload-generator-net>,
//!   <https://github.com/maximkulkin/esp-homekit/blob/master/tools/gen_qrcode>,
//!   <https://hap-python.readthedocs.io/en/latest/_modules/pyhap/accessory.html>
//!
//! Two published example URIs were reproduced exactly by this implementation and are used as
//! known-answer tests: category 5 + IP + setup code `10148005` + setup ID `ABCD` yields
//! `X-HM://00526N5B9ABCD`, and category 7 + BLE + `12345678` + `1A2B` yields
//! `X-HM://0075OVT5A1A2B`.
//!
//! # QR code
//!
//! [`SetupPayload::render_ascii_qr`] encodes the URI with the `qrcode` crate at error
//! correction level M and renders it with `#` (dark) and ` ` (light), two characters wide and
//! one row tall per module, surrounded by the 4-module quiet zone that ISO/IEC 18004 requires.
//! The rendered matrix was validated three ways: by decoding it with the independent clean-room
//! reader in `tests/setup_uri_vectors.rs`, by comparing it module-for-module with matrices
//! produced by the unrelated `segno` Python encoder, and by checking the format-information
//! BCH(15,5) code. See the test file for the details.

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use qrcode::{EcLevel, QrCode};
use sha2::{Digest, Sha512};
use thiserror::Error;

/// Literal prefix of every HAP setup payload URI.
pub const SETUP_PAYLOAD_URI_PREFIX: &str = "X-HM://";

/// Length in bytes of [`SETUP_PAYLOAD_URI_PREFIX`].
pub const SETUP_PAYLOAD_URI_PREFIX_LEN: usize = 7;

/// Number of base-36 digits in the packed part of a setup payload URI.
pub const SETUP_PAYLOAD_BASE36_LEN: usize = 9;

/// Number of characters in a HAP Setup ID.
pub const SETUP_ID_LEN: usize = 4;

/// Total length in bytes of a canonical setup payload URI (7 + 9 + 4).
pub const SETUP_PAYLOAD_URI_LEN: usize =
    SETUP_PAYLOAD_URI_PREFIX_LEN + SETUP_PAYLOAD_BASE36_LEN + SETUP_ID_LEN;

/// Setup payload version this implementation writes and accepts (bits 45-43).
pub const SETUP_PAYLOAD_VERSION: u8 = 0;

/// Setup payload reserved bits this implementation writes and accepts (bits 42-39).
pub const SETUP_PAYLOAD_RESERVED: u8 = 0;

/// Largest accessory category that fits the 8-bit payload field (bits 38-31).
pub const SETUP_PAYLOAD_CATEGORY_MAX: u16 = 0xFF;

/// Largest flag nibble that fits the 4-bit payload field (bits 30-27).
pub const SETUP_PAYLOAD_FLAGS_MAX: u8 = 0x0F;

/// Largest setup code representable as eight decimal digits.
pub const SETUP_CODE_MAX: u32 = 99_999_999;

/// HAP accessory category for a Bridge, the category Totem's HomeKit bridge advertises.
///
/// Same value as [`crate::mdns::HAP_CATEGORY_BRIDGE`], which is the mDNS `ci` TXT key.
pub const HAP_SETUP_CATEGORY_BRIDGE: u16 = 2;

/// Setup payload flag bit 27: the accessory is already paired with a controller.
///
/// Only meaningful for programmable NFC tags; such a payload carries no setup code and no
/// setup ID, which this module does not generate.
pub const SETUP_PAYLOAD_FLAG_PAIRED: u8 = 0b0001;

/// Setup payload flag bit 28: the accessory supports HAP over IP. This is the flag Totem's
/// bridge sets, and the "IP flag is 2" value of the agreed Totem/HAP contract.
pub const SETUP_PAYLOAD_FLAG_IP: u8 = 0b0010;

/// Setup payload flag bit 29: the accessory supports HAP over Bluetooth LE.
pub const SETUP_PAYLOAD_FLAG_BLE: u8 = 0b0100;

/// Setup payload flag bit 30: Wi-Fi Accessory Configuration support.
///
/// Apple's ADK never sets this bit and does not name it; third-party implementations call it
/// `WAC` or `IP_WAC`. Treated as an ordinary flag bit here.
pub const SETUP_PAYLOAD_FLAG_WAC: u8 = 0b1000;

/// Characters per QR module horizontally in [`SetupPayload::render_ascii_qr`].
///
/// Two characters wide by one row tall keeps modules roughly square in a terminal, whose
/// character cells are about twice as tall as they are wide.
pub const QR_MODULE_WIDTH_CHARS: u32 = 2;

/// Character used for a dark QR module.
pub const QR_DARK_CHAR: char = '#';

/// Character used for a light QR module and for the quiet zone.
pub const QR_LIGHT_CHAR: char = ' ';

/// Base-36 alphabet used by the setup payload: `0`-`9` then `A`-`Z`.
const BASE36_ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Bit position of the accessory category inside the packed payload value.
const CATEGORY_SHIFT: u32 = 31;

/// Bit position of the flags nibble inside the packed payload value.
const FLAGS_SHIFT: u32 = 27;

/// Bit position of the reserved bits inside the packed payload value.
const RESERVED_SHIFT: u32 = 39;

/// Bit position of the version inside the packed payload value.
const VERSION_SHIFT: u32 = 43;

/// Mask selecting the 27-bit setup-code field.
const SETUP_CODE_MASK: u64 = 0x7FF_FFFF;

/// Errors produced when encoding, decoding, validating or rendering a setup payload.
///
/// No variant carries secret material. The setup code and the `X-HM://` URI that embeds it are
/// the bridge's pairing secret, so an error reports only the *shape* of what was rejected — a
/// byte length, a digit count — and never the value itself.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SetupUriError {
    /// The setup code is neither `XXXXXXXX` nor `XXX-XX-XXX` with decimal digits only.
    ///
    /// Carries only the byte length of the rejected input, never the code.
    #[error(
        "invalid setup code of {len} bytes: expected 8 decimal digits (XXXXXXXX) or XXX-XX-XXX"
    )]
    InvalidSetupCode {
        /// Byte length of the rejected input.
        len: usize,
    },

    /// The numeric setup code cannot be written as eight decimal digits.
    ///
    /// Carries only the number of decimal digits, never the value.
    #[error("setup code of {digits} decimal digits is outside the 8-digit HAP range 0..={SETUP_CODE_MAX}")]
    SetupCodeOutOfRange {
        /// Number of decimal digits in the rejected value.
        digits: u32,
    },

    /// The setup code is one of the trivial codes HAP R2 §4.2.1.2 forbids.
    ///
    /// Carries no value: naming which trivial code it was would echo the code.
    #[error("setup code is listed as an invalid, trivial setup code in HAP R2 Section 4.2.1.2")]
    TrivialSetupCode,

    /// The setup ID is not exactly four characters from `0`-`9` and `A`-`Z`.
    #[error("invalid setup ID {0:?}: expected exactly 4 characters from 0-9 and A-Z")]
    InvalidSetupId(String),

    /// The accessory category does not fit the 8-bit payload field.
    #[error("accessory category {0} does not fit the 8-bit setup payload field")]
    CategoryOutOfRange(u16),

    /// The flags do not fit the 4-bit payload field.
    #[error("setup payload flags {0:#06b} do not fit the 4-bit flags field")]
    FlagsOutOfRange(u8),

    /// The URI is not a canonical 20-character setup payload URI.
    ///
    /// A well-formed payload URI *is* the setup code in base-36, so the offending input is
    /// reported by its byte length only.
    #[error("invalid setup payload URI of {len} bytes: {reason}")]
    InvalidUri {
        /// Byte length of the offending input.
        len: usize,
        /// Static explanation of what was wrong.
        reason: &'static str,
    },

    /// The payload carries a non-zero version or non-zero reserved bits.
    #[error("unsupported setup payload version {version} with reserved bits {reserved:#x}")]
    UnsupportedVersion {
        /// Value of bits 45-43.
        version: u8,
        /// Value of bits 42-39.
        reserved: u8,
    },

    /// The QR encoder refused the payload.
    #[error("QR code rendering failed: {0}")]
    QrRender(String),

    /// An invariant of the encoder was violated; never expected for validated input.
    #[error("internal setup payload encoding error: {0}")]
    Internal(&'static str),
}

/// A HAP setup payload: everything the `X-HM://` URI carries.
///
/// The fields are public so callers can build a payload directly, and every field is
/// re-validated by [`SetupPayload::encode_uri`], [`SetupPayload::render_ascii_qr`] and
/// [`SetupPayload::render_setup_card`].
///
/// `Debug` is implemented by hand and redacts [`SetupPayload::setup_code`], which is the
/// bridge's pairing secret; `PartialEq` still compares it.
#[derive(Clone, PartialEq, Eq)]
pub struct SetupPayload {
    /// HAP accessory category (payload bits 38-31), e.g. [`HAP_SETUP_CATEGORY_BRIDGE`].
    pub category: u16,
    /// Setup payload flags (payload bits 30-27), e.g. [`SETUP_PAYLOAD_FLAG_IP`].
    pub flags: u8,
    /// Numeric setup code, the eight decimal digits read as one number (`0..=99_999_999`).
    ///
    /// This is secret: never log it, and prefer [`SetupPayload::encode_uri`] or
    /// [`SetupPayload::render_setup_card`] over formatting it yourself.
    pub setup_code: u32,
    /// Four-character Setup ID (`0`-`9`, `A`-`Z`), used for the `sh` setup hash.
    pub setup_id: String,
}

/// Redacted `Debug`: the setup code is never printed.
impl fmt::Debug for SetupPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupPayload")
            .field("category", &self.category)
            .field("flags", &self.flags)
            .field("setup_code", &"<redacted>")
            .field("setup_id", &self.setup_id)
            .finish()
    }
}

impl SetupPayload {
    /// Builds a validated setup payload.
    ///
    /// # Errors
    ///
    /// Returns [`SetupUriError`] when any field is out of range for the payload format.
    pub fn new(
        category: u16,
        flags: u8,
        setup_code: u32,
        setup_id: impl Into<String>,
    ) -> Result<Self, SetupUriError> {
        let payload = Self {
            category,
            flags,
            setup_code,
            setup_id: setup_id.into(),
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Builds the payload Totem's HomeKit bridge advertises: category Bridge (2) and the IP
    /// flag (2).
    ///
    /// # Errors
    ///
    /// Returns [`SetupUriError`] when `setup_code` or `setup_id` is invalid.
    pub fn bridge(setup_code: u32, setup_id: impl Into<String>) -> Result<Self, SetupUriError> {
        Self::new(
            HAP_SETUP_CATEGORY_BRIDGE,
            SETUP_PAYLOAD_FLAG_IP,
            setup_code,
            setup_id,
        )
    }

    /// Parses a canonical 20-character `X-HM://` URI.
    ///
    /// Alias of [`decode_uri`].
    ///
    /// # Errors
    ///
    /// Returns [`SetupUriError::InvalidUri`] for a wrong prefix, wrong length, non-base-36
    /// characters or a non-alphanumeric setup ID, [`SetupUriError::UnsupportedVersion`] for
    /// non-zero version/reserved bits, and [`SetupUriError::SetupCodeOutOfRange`] when the
    /// 27-bit setup-code field holds more than eight decimal digits.
    pub fn from_uri(uri: &str) -> Result<Self, SetupUriError> {
        decode_uri(uri)
    }

    /// Validates every field against the payload format.
    ///
    /// # Errors
    ///
    /// Returns [`SetupUriError::CategoryOutOfRange`], [`SetupUriError::FlagsOutOfRange`],
    /// [`SetupUriError::SetupCodeOutOfRange`] or [`SetupUriError::InvalidSetupId`].
    pub fn validate(&self) -> Result<(), SetupUriError> {
        if self.category > SETUP_PAYLOAD_CATEGORY_MAX {
            return Err(SetupUriError::CategoryOutOfRange(self.category));
        }
        if self.flags > SETUP_PAYLOAD_FLAGS_MAX {
            return Err(SetupUriError::FlagsOutOfRange(self.flags));
        }
        if self.setup_code > SETUP_CODE_MAX {
            return Err(SetupUriError::SetupCodeOutOfRange {
                digits: decimal_digits(self.setup_code),
            });
        }
        validate_setup_id(&self.setup_id)
    }

    /// Encodes this payload as `X-HM://<9 base-36 digits><4-character setup ID>`.
    ///
    /// Version and reserved bits are written as zero, which is what Apple's ADK writes.
    ///
    /// # Errors
    ///
    /// Returns [`SetupUriError`] when a field is out of range (see [`SetupPayload::validate`]).
    pub fn encode_uri(&self) -> Result<String, SetupUriError> {
        self.validate()?;

        let packed: u64 = (u64::from(self.category) << CATEGORY_SHIFT)
            | (u64::from(self.flags) << FLAGS_SHIFT)
            | u64::from(self.setup_code);

        let mut digits = [b'0'; SETUP_PAYLOAD_BASE36_LEN];
        let mut remaining = packed;
        for slot in digits.iter_mut().rev() {
            let digit = u32::try_from(remaining % 36)
                .map_err(|_| SetupUriError::Internal("base-36 digit out of range"))?;
            *slot = *BASE36_ALPHABET
                .get(digit as usize)
                .ok_or(SetupUriError::Internal("base-36 digit out of range"))?;
            remaining /= 36;
        }
        if remaining != 0 {
            return Err(SetupUriError::Internal(
                "packed setup payload did not fit in 9 base-36 digits",
            ));
        }

        let mut uri = String::with_capacity(SETUP_PAYLOAD_URI_LEN);
        uri.push_str(SETUP_PAYLOAD_URI_PREFIX);
        for byte in digits {
            uri.push(char::from(byte));
        }
        uri.push_str(&self.setup_id);
        Ok(uri)
    }

    /// Renders the setup URI as a scannable QR code using printable ASCII.
    ///
    /// Dark modules are [`QR_DARK_CHAR`], light modules and the 4-module quiet zone are
    /// [`QR_LIGHT_CHAR`], and each module is [`QR_MODULE_WIDTH_CHARS`] characters wide and one
    /// row tall. The payload is encoded at error correction level M; the encoder picks the
    /// smallest version and a mask itself, and may use alphanumeric or byte mode, both of
    /// which are standard ISO/IEC 18004 modes.
    ///
    /// Rows are separated by `\n` and there is no trailing newline. Trailing spaces on a row
    /// are part of the quiet zone and must not be stripped before printing.
    ///
    /// # Errors
    ///
    /// Returns [`SetupUriError`] when the payload is invalid or the QR encoder rejects it.
    pub fn render_ascii_qr(&self) -> Result<String, SetupUriError> {
        let uri = self.encode_uri()?;
        let code = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M)
            .map_err(|err| SetupUriError::QrRender(err.to_string()))?;
        Ok(code
            .render::<char>()
            .quiet_zone(true)
            .module_dimensions(QR_MODULE_WIDTH_CHARS, 1)
            .dark_color(QR_DARK_CHAR)
            .light_color(QR_LIGHT_CHAR)
            .build())
    }

    /// Renders a terminal-friendly setup card.
    ///
    /// The card shows the bridge `name`, the `device_id`, the setup ID, the setup code in
    /// `XXX-XX-XXX` form, the setup hash for `(setup_id, device_id)`, the `X-HM://` URI and,
    /// when it renders, the ASCII QR code. `name` and `device_id` are printed with every
    /// non-printable-ASCII character replaced by `?`, so a hostile name cannot inject terminal
    /// control sequences; the setup hash is always computed over the raw `device_id`.
    ///
    /// This never fails: an invalid field is reported on the card instead of returned.
    pub fn render_setup_card(&self, device_id: &str, name: &str) -> String {
        let safe_name = sanitize_for_terminal(name);
        let safe_device_id = sanitize_for_terminal(device_id);
        let safe_setup_id = sanitize_for_terminal(&self.setup_id);

        let mut body: Vec<String> = Vec::new();
        body.push(format!("HomeKit setup: {safe_name}"));
        body.push(String::new());
        body.push(format!("Device ID  : {safe_device_id}"));
        body.push(format!("Setup ID   : {safe_setup_id}"));
        match format_setup_code(self.setup_code) {
            Ok(code) => body.push(format!("Setup code : {code}")),
            Err(err) => body.push(format!("Setup code : unavailable ({err})")),
        }
        body.push(format!(
            "Setup hash : {}",
            setup_hash(&self.setup_id, device_id)
        ));
        match self.encode_uri() {
            Ok(uri) => body.push(format!("Setup URI  : {uri}")),
            Err(err) => body.push(format!("Setup URI  : unavailable ({err})")),
        }
        body.push(String::new());
        body.push("Scan the QR code with Apple Home, or enter the setup code by hand.".to_string());

        let inner = body
            .iter()
            .fold(0usize, |widest, line| widest.max(line.chars().count()))
            .saturating_add(2);
        let rule = format!("+{}+", "-".repeat(inner));

        let mut card = String::new();
        card.push_str(&rule);
        card.push('\n');
        for line in &body {
            let padding = inner.saturating_sub(2).saturating_sub(line.chars().count());
            card.push_str("| ");
            card.push_str(line);
            card.push_str(&" ".repeat(padding));
            card.push_str(" |\n");
        }
        card.push_str(&rule);
        card.push('\n');

        match self.render_ascii_qr() {
            Ok(qr) => {
                card.push('\n');
                card.push_str(&qr);
                card.push('\n');
            }
            Err(err) => {
                card.push('\n');
                card.push_str(&format!("QR code unavailable: {err}\n"));
            }
        }
        card
    }
}

/// Decodes a canonical 20-character `X-HM://` setup payload URI.
///
/// Accepted: the exact prefix `X-HM://` (ASCII case-insensitive), exactly nine base-36 digits
/// (`0`-`9`, `A`-`Z`, `a`-`z`) and exactly four setup-ID characters (`0`-`9`, `A`-`Z`,
/// `a`-`z`). Lower-case input is normalised to upper case, so
/// `encode_uri(decode_uri(uri))` reproduces every canonical URI and upper-cases a lower-case
/// one.
///
/// Rejected: any other prefix, any other length (including the longer payloads some vendors
/// are reported to emit, whose extra characters we cannot verify), non-base-36 characters,
/// non-zero version or reserved bits, and a 27-bit setup-code field above
/// [`SETUP_CODE_MAX`].
///
/// # Errors
///
/// Returns [`SetupUriError::InvalidUri`], [`SetupUriError::UnsupportedVersion`] or
/// [`SetupUriError::SetupCodeOutOfRange`]. None of them echoes the URI or the setup code it
/// carries: the URI is reported by its byte length only.
pub fn decode_uri(uri: &str) -> Result<SetupPayload, SetupUriError> {
    let bytes = uri.as_bytes();
    let invalid = |reason: &'static str| SetupUriError::InvalidUri {
        len: bytes.len(),
        reason,
    };

    if bytes.len() < SETUP_PAYLOAD_URI_PREFIX_LEN
        || !bytes[..SETUP_PAYLOAD_URI_PREFIX_LEN]
            .eq_ignore_ascii_case(SETUP_PAYLOAD_URI_PREFIX.as_bytes())
    {
        return Err(invalid("expected the prefix X-HM://"));
    }

    let body = &bytes[SETUP_PAYLOAD_URI_PREFIX_LEN..];
    if body.len() != SETUP_PAYLOAD_BASE36_LEN + SETUP_ID_LEN {
        return Err(invalid(
            "expected 9 base-36 digits followed by a 4-character setup ID",
        ));
    }

    let mut packed: u64 = 0;
    for &byte in &body[..SETUP_PAYLOAD_BASE36_LEN] {
        let digit = base36_value(byte).ok_or_else(|| invalid("non-base-36 character"))?;
        packed = packed * 36 + u64::from(digit);
    }

    let version = ((packed >> VERSION_SHIFT) & 0b111) as u8;
    let reserved = ((packed >> RESERVED_SHIFT) & 0b1111) as u8;
    if version != SETUP_PAYLOAD_VERSION || reserved != SETUP_PAYLOAD_RESERVED {
        return Err(SetupUriError::UnsupportedVersion { version, reserved });
    }

    let setup_code = (packed & SETUP_CODE_MASK) as u32;
    if setup_code > SETUP_CODE_MAX {
        return Err(SetupUriError::SetupCodeOutOfRange {
            digits: decimal_digits(setup_code),
        });
    }

    let mut setup_id = String::with_capacity(SETUP_ID_LEN);
    for &byte in &body[SETUP_PAYLOAD_BASE36_LEN..] {
        if !byte.is_ascii_alphanumeric() {
            return Err(invalid("setup ID must be 0-9 or A-Z"));
        }
        setup_id.push(char::from(byte.to_ascii_uppercase()));
    }
    validate_setup_id(&setup_id)?;

    SetupPayload::new(
        ((packed >> CATEGORY_SHIFT) & 0xFF) as u16,
        ((packed >> FLAGS_SHIFT) & 0xF) as u8,
        setup_code,
        setup_id,
    )
}

/// Computes the HAP Setup Hash (`sh`): standard Base64 of the first four bytes of
/// `SHA-512(setup_id || device_id)`.
///
/// The concatenation order and the 4-byte truncation follow Apple's HomeKit ADK
/// (`HAPAccessorySetupGetSetupHash`); HAP R2 only names the `sh` Bonjour TXT key and the
/// 4-byte `SH` Bluetooth LE field, with the describing section redacted. The result is
/// identical to [`crate::mdns::HapServiceAdvertisement::setup_hash`] for the same inputs.
pub fn setup_hash(setup_id: &str, device_id: &str) -> String {
    let mut hasher = Sha512::new();
    hasher.update(setup_id.as_bytes());
    hasher.update(device_id.as_bytes());
    let digest = hasher.finalize();
    BASE64_STANDARD.encode(&digest[..4])
}

/// Parses a HAP setup code into its numeric value.
///
/// Accepts the two forms HAP R2 §4.2.1 names: eight decimal digits (`XXXXXXXX`) and the
/// dashed SRP form `XXX-XX-XXX` with dashes at byte offsets 3 and 6. Everything else is
/// rejected, which is exactly the rule [`crate::store::validate_setup_code`] applies to the
/// dashed form; the undashed form is accepted here because R2 defines the setup code itself
/// as `XXXXXXXX`.
///
/// # Errors
///
/// Returns [`SetupUriError::InvalidSetupCode`] for any other length, any non-digit in a digit
/// position, or a dash in the wrong place. The error carries only the byte length of `code`.
pub fn parse_setup_code(code: &str) -> Result<u32, SetupUriError> {
    let bytes = code.as_bytes();
    let invalid = || SetupUriError::InvalidSetupCode { len: bytes.len() };

    let digits: Vec<u8> = match bytes.len() {
        8 => bytes.to_vec(),
        10 => {
            if bytes[3] != b'-' || bytes[6] != b'-' {
                return Err(invalid());
            }
            let mut collected = Vec::with_capacity(8);
            for (index, &byte) in bytes.iter().enumerate() {
                if index != 3 && index != 6 {
                    collected.push(byte);
                }
            }
            collected
        }
        _ => return Err(invalid()),
    };

    let mut value: u32 = 0;
    for byte in digits {
        if !byte.is_ascii_digit() {
            return Err(invalid());
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Ok(value)
}

/// Formats a numeric setup code as `XXX-XX-XXX`.
///
/// # Errors
///
/// Returns [`SetupUriError::SetupCodeOutOfRange`] when `code` needs more than eight digits.
/// The error carries only the digit count, never `code`.
pub fn format_setup_code(code: u32) -> Result<String, SetupUriError> {
    if code > SETUP_CODE_MAX {
        return Err(SetupUriError::SetupCodeOutOfRange {
            digits: decimal_digits(code),
        });
    }
    Ok(format!(
        "{:03}-{:02}-{:03}",
        code / 100_000,
        (code / 1_000) % 100,
        code % 1_000
    ))
}

/// Reports whether a setup code is one of the trivial codes HAP R2 §4.2.1.2 says must not be
/// used: the ten all-equal codes `00000000`..`99999999`, plus `12345678` and `87654321`.
///
/// [`parse_setup_code`] deliberately does **not** apply this rule, because
/// [`crate::store::validate_setup_code`] does not: a code the pairing store accepts must stay
/// encodable, and an already-persisted store must stay loadable. Call this where a code is
/// *generated*.
///
/// # Errors
///
/// Returns [`SetupUriError::SetupCodeOutOfRange`] when `code` needs more than eight digits,
/// or [`SetupUriError::TrivialSetupCode`] when it is on the list. Neither echoes `code`.
pub fn validate_setup_code_strength(code: u32) -> Result<(), SetupUriError> {
    if code > SETUP_CODE_MAX {
        return Err(SetupUriError::SetupCodeOutOfRange {
            digits: decimal_digits(code),
        });
    }
    if is_trivial_setup_code(code) {
        return Err(SetupUriError::TrivialSetupCode);
    }
    Ok(())
}

/// Reports whether a setup code is in HAP R2 §4.2.1.2's list of invalid, trivial codes.
///
/// Returns `false` for any value above [`SETUP_CODE_MAX`], which has no eight-digit form.
/// Apple's ADK applies a broader check (strictly ascending or descending runs), which is not
/// reproduced here.
pub fn is_trivial_setup_code(code: u32) -> bool {
    if code > SETUP_CODE_MAX {
        return false;
    }
    let digits = [
        (code / 10_000_000) % 10,
        (code / 1_000_000) % 10,
        (code / 100_000) % 10,
        (code / 10_000) % 10,
        (code / 1_000) % 10,
        (code / 100) % 10,
        (code / 10) % 10,
        code % 10,
    ];
    let all_equal = digits.iter().all(|digit| *digit == digits[0]);
    all_equal || code == 12_345_678 || code == 87_654_321
}

/// Validates a Setup ID: exactly four characters, each `0`-`9` or upper-case `A`-`Z`.
///
/// # Errors
///
/// Returns [`SetupUriError::InvalidSetupId`] otherwise.
pub fn validate_setup_id(setup_id: &str) -> Result<(), SetupUriError> {
    let bytes = setup_id.as_bytes();
    let valid = bytes.len() == SETUP_ID_LEN
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase());
    if valid {
        Ok(())
    } else {
        Err(SetupUriError::InvalidSetupId(setup_id.to_string()))
    }
}

/// Number of decimal digits needed to write `value` (`1` for `0`).
///
/// Used to describe a rejected setup code by its shape without echoing the value.
fn decimal_digits(value: u32) -> u32 {
    let mut digits = 1;
    let mut rest = value;
    while rest >= 10 {
        rest /= 10;
        digits += 1;
    }
    digits
}

/// Maps one ASCII byte to its base-36 value, accepting either case.
fn base36_value(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - b'0')),
        b'A'..=b'Z' => Some(u32::from(byte - b'A') + 10),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 10),
        _ => None,
    }
}

/// Replaces every character outside printable ASCII with `?`.
fn sanitize_for_terminal(input: &str) -> String {
    input
        .chars()
        .map(|ch| if (' '..='~').contains(&ch) { ch } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_example_vectors() {
        let lighting = SetupPayload::new(5, SETUP_PAYLOAD_FLAG_IP, 10_148_005, "ABCD").unwrap();
        assert_eq!(lighting.encode_uri().unwrap(), "X-HM://00526N5B9ABCD");

        let outlet = SetupPayload::new(7, SETUP_PAYLOAD_FLAG_BLE, 12_345_678, "1A2B").unwrap();
        assert_eq!(outlet.encode_uri().unwrap(), "X-HM://0075OVT5A1A2B");
    }

    #[test]
    fn bridge_defaults_match_the_contract() {
        let payload = SetupPayload::bridge(3_145_154, "TOTM").unwrap();
        assert_eq!(payload.category, 2);
        assert_eq!(payload.flags, 2);
        assert_eq!(payload.encode_uri().unwrap(), "X-HM://0023ISYWYTOTM");
    }

    #[test]
    fn setup_code_round_trips_through_both_forms() {
        assert_eq!(parse_setup_code("031-45-154").unwrap(), 3_145_154);
        assert_eq!(parse_setup_code("03145154").unwrap(), 3_145_154);
        assert_eq!(format_setup_code(3_145_154).unwrap(), "031-45-154");
        assert_eq!(format_setup_code(0).unwrap(), "000-00-000");
        assert_eq!(format_setup_code(SETUP_CODE_MAX).unwrap(), "999-99-999");
    }

    #[test]
    fn trivial_codes_match_hap_r2_list() {
        for code in [
            0u32, 11_111_111, 22_222_222, 99_999_999, 12_345_678, 87_654_321,
        ] {
            assert!(is_trivial_setup_code(code), "{code} should be trivial");
            assert!(validate_setup_code_strength(code).is_err());
        }
        assert!(!is_trivial_setup_code(10_148_005));
        assert!(validate_setup_code_strength(10_148_005).is_ok());
    }

    #[test]
    fn setup_hash_is_four_base64_bytes() {
        let hash = setup_hash("TOTM", "02:AA:BB:CC:DD:EE");
        assert_eq!(hash.len(), 8);
        assert!(hash.ends_with('='));
    }

    #[test]
    fn terminal_sanitising_neutralises_control_bytes() {
        let payload = SetupPayload::bridge(3_145_154, "TOTM").unwrap();
        let card = payload.render_setup_card("02:AA:BB:CC:DD:EE", "Bridge\u{1b}[31m");
        assert!(card.contains("Bridge?[31m"));
        assert!(!card.contains('\u{1b}'));
    }

    /// The setup code is the bridge's pairing secret: it must not appear in any `Debug`,
    /// `Display` or error value.
    #[test]
    fn no_debug_or_error_value_echoes_the_setup_code() {
        let payload = SetupPayload::bridge(3_145_154, "TOTM").unwrap();
        let rendered = format!("{payload:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("3145154"), "{rendered}");
        assert!(!rendered.contains("031-45-154"), "{rendered}");

        // A rejected code is described by its length only.
        let err = parse_setup_code("0314515").expect_err("7 bytes must be rejected");
        assert_eq!(err, SetupUriError::InvalidSetupCode { len: 7 });
        assert!(!format!("{err:?}").contains("0314515"));
        assert!(!err.to_string().contains("0314515"));

        // So is a rejected URI, which carries the code in base-36.
        let err = decode_uri("X-HM://0023ISYWYTOTM!").expect_err("must be rejected");
        assert_eq!(
            err,
            SetupUriError::InvalidUri {
                len: 21,
                reason: "expected 9 base-36 digits followed by a 4-character setup ID",
            }
        );
        assert!(!format!("{err:?}").contains("0023ISYWY"));

        // An out-of-range code is described by its digit count, and a trivial one by nothing.
        let err = format_setup_code(SETUP_CODE_MAX + 1).expect_err("9 digits must be rejected");
        assert_eq!(err, SetupUriError::SetupCodeOutOfRange { digits: 9 });
        assert!(!format!("{err:?}").contains("100000000"));
        let err = validate_setup_code_strength(12_345_678).expect_err("trivial");
        assert_eq!(err, SetupUriError::TrivialSetupCode);
        assert!(!format!("{err:?}").contains("12345678"));
    }
}
