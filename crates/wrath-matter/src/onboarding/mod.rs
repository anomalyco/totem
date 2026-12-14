//! Onboarding payloads (Matter Core Specification 5.1): the `MT:` QR code payload and the
//! 11- and 21-digit manual pairing codes.
//!
//! [`OnboardingPayload::parse`] accepts either form, as a person would paste it, and yields
//! typed values: a [`Passcode`] that is never one of the forbidden passcodes, a
//! [`Discriminator`] that fits in twelve bits, and so on.

pub mod base38;
pub mod verhoeff;

use core::fmt;
use core::str::FromStr;

use crate::ids::{ProductId, VendorId};
use crate::tlv::{self, TlvElement, TlvError, TlvLimits};
use crate::wire::decimal_digit;

/// Why an onboarding payload, or one of its fields, is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OnboardingError {
    /// A discriminator above 4095.
    #[error("discriminator {0} does not fit in 12 bits")]
    InvalidDiscriminator(u16),
    /// A short discriminator above 15.
    #[error("short discriminator {0} does not fit in 4 bits")]
    InvalidShortDiscriminator(u8),
    /// A passcode outside `1..=99_999_998` or on the forbidden list.
    #[error("passcode is out of range or forbidden by the specification")]
    InvalidPasscode,
    /// Neither an `MT:` payload nor a manual pairing code.
    #[error("not an MT: QR payload or a manual pairing code")]
    UnrecognisedFormat,
    /// A QR payload's base38 text is malformed.
    #[error("QR payload: {0}")]
    Base38(#[from] base38::Base38Error),
    /// A QR payload shorter than its 88 fixed bits.
    #[error("QR payload is {0} bytes, shorter than the 11 fixed bytes")]
    QrTooShort(usize),
    /// A QR payload version other than 0.
    #[error("QR payload version {0} is not supported")]
    UnsupportedVersion(u8),
    /// The reserved commissioning flow value 3.
    #[error("commissioning flow 3 is reserved")]
    ReservedCommissioningFlow,
    /// The four padding bits are not zero.
    #[error("QR payload padding bits are not zero")]
    NonZeroPadding,
    /// The optional TLV data after the fixed fields is malformed.
    #[error("QR payload TLV data: {0}")]
    Tlv(#[from] TlvError),
    /// A QR code that concatenates several payloads with `*`.
    #[error("QR codes holding several payloads are not supported")]
    MultiplePayloads,
    /// A manual code with a character other than a digit, a space or a hyphen.
    #[error("manual pairing code contains {0:?}")]
    ManualCodeCharacter(char),
    /// A manual code that is not 11 or 21 digits long.
    #[error("manual pairing code has {0} digits, expected 11 or 21")]
    ManualCodeLength(usize),
    /// The Verhoeff check digit does not match.
    #[error("manual pairing code check digit does not match")]
    ManualCodeChecksum,
    /// The first digit sets the reserved bit (values 8 and 9).
    #[error("manual pairing code first digit {0} sets a reserved bit")]
    ManualCodeReservedBit(u8),
    /// The vendor-and-product flag disagrees with the code length.
    #[error("manual pairing code length does not match its vendor and product flag")]
    ManualCodeVendorFlagMismatch,
    /// A chunk holds a number larger than its bit field.
    #[error("manual pairing code chunk {0} is out of range")]
    ManualCodeChunkOutOfRange(u8),
}

/// The 12-bit discriminator a commissionable device advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Discriminator(u16);

impl Discriminator {
    /// The largest discriminator.
    pub const MAX: u16 = 0x0FFF;

    /// Parses a raw discriminator.
    pub const fn new(raw: u16) -> Result<Self, OnboardingError> {
        if raw > Self::MAX {
            Err(OnboardingError::InvalidDiscriminator(raw))
        } else {
            Ok(Discriminator(raw))
        }
    }

    /// The raw 12-bit value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The top four bits, which is all a manual pairing code carries.
    pub fn short(self) -> ShortDiscriminator {
        ShortDiscriminator(u8::try_from(self.0.wrapping_shr(8) & 0x0F).unwrap_or(0))
    }
}

/// The top four bits of a [`Discriminator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortDiscriminator(u8);

impl ShortDiscriminator {
    /// The largest short discriminator.
    pub const MAX: u8 = 0x0F;

    /// Parses a raw short discriminator.
    pub const fn new(raw: u8) -> Result<Self, OnboardingError> {
        if raw > Self::MAX {
            Err(OnboardingError::InvalidShortDiscriminator(raw))
        } else {
            Ok(ShortDiscriminator(raw))
        }
    }

    /// The raw 4-bit value.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// True when `discriminator`'s top four bits are this value.
    pub fn matches(self, discriminator: Discriminator) -> bool {
        discriminator.short() == self
    }
}

/// Either discriminator form a payload can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetupDiscriminator {
    /// The full value, from a QR payload.
    Long(Discriminator),
    /// The top four bits, from a manual pairing code.
    Short(ShortDiscriminator),
}

impl SetupDiscriminator {
    /// The short form, available from either.
    pub fn short(self) -> ShortDiscriminator {
        match self {
            SetupDiscriminator::Long(d) => d.short(),
            SetupDiscriminator::Short(s) => s,
        }
    }

    /// True when an advertised discriminator could belong to this payload.
    pub fn matches(self, advertised: Discriminator) -> bool {
        match self {
            SetupDiscriminator::Long(d) => d == advertised,
            SetupDiscriminator::Short(s) => s.matches(advertised),
        }
    }
}

/// A setup passcode: 27 bits, `1..=99_999_998`, and not one of the trivially guessable values
/// the specification forbids (`00000000`, `11111111` to `99999999`, `12345678`, `87654321`).
///
/// `Debug` does not print the value.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Passcode(u32);

impl Passcode {
    /// The largest passcode the specification allows.
    pub const MAX: u32 = 99_999_998;

    const FORBIDDEN: [u32; 12] = [
        0, 11_111_111, 22_222_222, 33_333_333, 44_444_444, 55_555_555, 66_666_666, 77_777_777,
        88_888_888, 99_999_999, 12_345_678, 87_654_321,
    ];

    /// Parses a raw passcode.
    pub fn new(raw: u32) -> Result<Self, OnboardingError> {
        if raw == 0 || raw > Self::MAX || Self::FORBIDDEN.contains(&raw) {
            Err(OnboardingError::InvalidPasscode)
        } else {
            Ok(Passcode(raw))
        }
    }

    /// The raw passcode. Treat it as a secret.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Debug for Passcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passcode(<redacted>)")
    }
}

/// How a device enters commissioning mode (QR payload field, two bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommissioningFlow {
    /// The device is commissionable when powered on.
    Standard,
    /// The person must act on the device first (for example press a button).
    UserIntent,
    /// The vendor's own instructions apply.
    Custom,
}

impl CommissioningFlow {
    fn from_bits(bits: u8) -> Result<Self, OnboardingError> {
        match bits {
            0 => Ok(CommissioningFlow::Standard),
            1 => Ok(CommissioningFlow::UserIntent),
            2 => Ok(CommissioningFlow::Custom),
            _ => Err(OnboardingError::ReservedCommissioningFlow),
        }
    }

    const fn bits(self) -> u8 {
        match self {
            CommissioningFlow::Standard => 0,
            CommissioningFlow::UserIntent => 1,
            CommissioningFlow::Custom => 2,
        }
    }
}

/// The discovery capabilities bitmask (QR payload, eight bits). Unknown bits are kept, so a
/// newer device's payload round-trips unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RendezvousFlags(u8);

impl RendezvousFlags {
    /// Wi-Fi soft access point.
    pub const SOFT_AP: RendezvousFlags = RendezvousFlags(0x01);
    /// Bluetooth Low Energy.
    pub const BLE: RendezvousFlags = RendezvousFlags(0x02);
    /// Already on the IP network.
    pub const ON_NETWORK: RendezvousFlags = RendezvousFlags(0x04);
    /// Wi-Fi public action frames (Matter 1.4).
    pub const WIFI_PAF: RendezvousFlags = RendezvousFlags(0x08);

    /// No capabilities.
    pub const fn empty() -> Self {
        RendezvousFlags(0)
    }

    /// Every bit as given, known or not.
    pub const fn from_bits_retain(bits: u8) -> Self {
        RendezvousFlags(bits)
    }

    /// The raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True when every bit of `other` is set here.
    pub const fn contains(self, other: RendezvousFlags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Both sets of bits.
    pub const fn union(self, other: RendezvousFlags) -> Self {
        RendezvousFlags(self.0 | other.0)
    }
}

/// The fixed fields of an `MT:` QR payload, plus its optional TLV data.
#[derive(Debug, Clone, PartialEq)]
pub struct QrPayload {
    /// Vendor id.
    pub vendor_id: VendorId,
    /// Product id.
    pub product_id: ProductId,
    /// How the device enters commissioning mode.
    pub commissioning_flow: CommissioningFlow,
    /// Discovery capabilities.
    pub rendezvous: RendezvousFlags,
    /// The full discriminator.
    pub discriminator: Discriminator,
    /// The setup passcode.
    pub passcode: Passcode,
    /// Optional TLV data after the fixed fields (serial number, vendor elements).
    pub extensions: Vec<TlvElement>,
}

/// The QR prefix.
pub const QR_PREFIX: &str = "MT:";

const QR_FIXED_BYTES: usize = 11;

fn field(bits: u128, offset: u32, width: u32) -> u128 {
    let mask = 1u128.wrapping_shl(width).wrapping_sub(1);
    bits.wrapping_shr(offset) & mask
}

fn narrow<T: TryFrom<u128>>(value: u128) -> Option<T> {
    T::try_from(value).ok()
}

impl QrPayload {
    /// Parses the text of a QR code, `MT:` prefix included.
    pub fn parse(text: &str) -> Result<Self, OnboardingError> {
        let body = text
            .strip_prefix(QR_PREFIX)
            .ok_or(OnboardingError::UnrecognisedFormat)?;
        if body.contains('*') {
            return Err(OnboardingError::MultiplePayloads);
        }
        let bytes = base38::decode(body)?;
        let (fixed, rest) = bytes
            .split_first_chunk::<QR_FIXED_BYTES>()
            .ok_or(OnboardingError::QrTooShort(bytes.len()))?;
        let mut wide = [0u8; 16];
        if let Some(head) = wide.first_chunk_mut::<QR_FIXED_BYTES>() {
            *head = *fixed;
        }
        let bits = u128::from_le_bytes(wide);

        let invalid = OnboardingError::UnrecognisedFormat;
        let version: u8 = narrow(field(bits, 0, 3)).ok_or(invalid.clone())?;
        if version != 0 {
            return Err(OnboardingError::UnsupportedVersion(version));
        }
        let vendor_id = VendorId::new(narrow(field(bits, 3, 16)).ok_or(invalid.clone())?);
        let product_id = ProductId::new(narrow(field(bits, 19, 16)).ok_or(invalid.clone())?);
        let commissioning_flow =
            CommissioningFlow::from_bits(narrow(field(bits, 35, 2)).ok_or(invalid.clone())?)?;
        let rendezvous =
            RendezvousFlags::from_bits_retain(narrow(field(bits, 37, 8)).ok_or(invalid.clone())?);
        let discriminator =
            Discriminator::new(narrow(field(bits, 45, 12)).ok_or(invalid.clone())?)?;
        let passcode = Passcode::new(narrow(field(bits, 57, 27)).ok_or(invalid)?)?;
        if field(bits, 84, 4) != 0 {
            return Err(OnboardingError::NonZeroPadding);
        }
        let extensions = tlv::decode_sequence(rest, TlvLimits::default())?;
        Ok(QrPayload {
            vendor_id,
            product_id,
            commissioning_flow,
            rendezvous,
            discriminator,
            passcode,
            extensions,
        })
    }

    /// The payload bytes before base38 (11 fixed bytes, then any TLV data).
    pub fn to_bytes(&self) -> Vec<u8> {
        let bits = u128::from(self.vendor_id.get()).wrapping_shl(3)
            | u128::from(self.product_id.get()).wrapping_shl(19)
            | u128::from(self.commissioning_flow.bits()).wrapping_shl(35)
            | u128::from(self.rendezvous.bits()).wrapping_shl(37)
            | u128::from(self.discriminator.get()).wrapping_shl(45)
            | u128::from(self.passcode.get()).wrapping_shl(57);
        let wide = bits.to_le_bytes();
        let mut out = wide
            .first_chunk::<QR_FIXED_BYTES>()
            .map(|b| b.to_vec())
            .unwrap_or_default();
        tlv::encode_sequence(&self.extensions, &mut out);
        out
    }

    /// The manual pairing code a device with this QR payload would print.
    pub fn manual_code(&self) -> ManualPairingCode {
        let vendor_product = match self.commissioning_flow {
            CommissioningFlow::Standard => None,
            _ => Some((self.vendor_id, self.product_id)),
        };
        ManualPairingCode {
            discriminator: self.discriminator.short(),
            passcode: self.passcode,
            vendor_product,
        }
    }
}

impl fmt::Display for QrPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{QR_PREFIX}{}", base38::encode(&self.to_bytes()))
    }
}

impl FromStr for QrPayload {
    type Err = OnboardingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        QrPayload::parse(text)
    }
}

/// An 11- or 21-digit manual pairing code (Matter Core Specification 5.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManualPairingCode {
    /// The top four bits of the discriminator.
    pub discriminator: ShortDiscriminator,
    /// The setup passcode.
    pub passcode: Passcode,
    /// Vendor and product id, present (21 digits) when the device's flow is not standard.
    pub vendor_product: Option<(VendorId, ProductId)>,
}

impl ManualPairingCode {
    /// Parses a manual pairing code. Spaces and hyphens between digits are ignored, so
    /// `3497-011-2332` and `34970112332` are the same code.
    pub fn parse(text: &str) -> Result<Self, OnboardingError> {
        let mut digits = Vec::with_capacity(21);
        for c in text.trim().chars() {
            match c {
                ' ' | '-' => {}
                _ => {
                    let byte = u8::try_from(u32::from(c))
                        .ok()
                        .and_then(decimal_digit)
                        .ok_or(OnboardingError::ManualCodeCharacter(c))?;
                    if digits.len() >= 21 {
                        return Err(OnboardingError::ManualCodeLength(22));
                    }
                    digits.push(byte);
                }
            }
        }
        if digits.len() != 11 && digits.len() != 21 {
            return Err(OnboardingError::ManualCodeLength(digits.len()));
        }
        if !verhoeff::is_valid(&digits) {
            return Err(OnboardingError::ManualCodeChecksum);
        }

        let first = *digits.first().ok_or(OnboardingError::ManualCodeLength(0))?;
        if first & 0x08 != 0 {
            return Err(OnboardingError::ManualCodeReservedBit(first));
        }
        let has_vendor_product = first & 0x04 != 0;
        if has_vendor_product != (digits.len() == 21) {
            return Err(OnboardingError::ManualCodeVendorFlagMismatch);
        }

        let chunk2 = chunk_value(&digits, 1, 5)?;
        if chunk2 > 0xFFFF {
            return Err(OnboardingError::ManualCodeChunkOutOfRange(2));
        }
        let chunk3 = chunk_value(&digits, 6, 4)?;
        if chunk3 > 0x1FFF {
            return Err(OnboardingError::ManualCodeChunkOutOfRange(3));
        }

        let short = (first & 0x03).wrapping_shl(2)
            | u8::try_from(chunk2.wrapping_shr(14) & 0x03).unwrap_or(0);
        let passcode = chunk3.wrapping_shl(14) | (chunk2 & 0x3FFF);

        let vendor_product = if has_vendor_product {
            let vendor = u16::try_from(chunk_value(&digits, 10, 5)?)
                .map_err(|_| OnboardingError::ManualCodeChunkOutOfRange(4))?;
            let product = u16::try_from(chunk_value(&digits, 15, 5)?)
                .map_err(|_| OnboardingError::ManualCodeChunkOutOfRange(5))?;
            Some((VendorId::new(vendor), ProductId::new(product)))
        } else {
            None
        };

        Ok(ManualPairingCode {
            discriminator: ShortDiscriminator::new(short)?,
            passcode: Passcode::new(passcode)?,
            vendor_product,
        })
    }

    /// The code's digits without separators, check digit included.
    pub fn digits(&self) -> String {
        let short = u32::from(self.discriminator.get());
        let passcode = self.passcode.get();
        let flag = if self.vendor_product.is_some() { 4 } else { 0 };
        let first = flag | short.wrapping_shr(2);
        let chunk2 = (short & 0x03).wrapping_shl(14) | (passcode & 0x3FFF);
        let chunk3 = passcode.wrapping_shr(14);
        let mut text = format!("{first}{chunk2:05}{chunk3:04}");
        if let Some((vendor, product)) = self.vendor_product {
            text.push_str(&format!("{:05}{:05}", vendor.get(), product.get()));
        }
        let values: Vec<u8> = text.bytes().filter_map(decimal_digit).collect();
        if let Some(check) = verhoeff::check_digit(&values) {
            text.push(char::from(b'0'.saturating_add(check)));
        }
        text
    }
}

fn chunk_value(digits: &[u8], start: usize, len: usize) -> Result<u32, OnboardingError> {
    let end = start
        .checked_add(len)
        .ok_or(OnboardingError::ManualCodeLength(digits.len()))?;
    let chunk = digits
        .get(start..end)
        .ok_or(OnboardingError::ManualCodeLength(digits.len()))?;
    let mut value: u32 = 0;
    for d in chunk {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(*d)))
            .ok_or(OnboardingError::ManualCodeLength(digits.len()))?;
    }
    Ok(value)
}

impl fmt::Display for ManualPairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.digits())
    }
}

impl FromStr for ManualPairingCode {
    type Err = OnboardingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        ManualPairingCode::parse(text)
    }
}

/// Whatever a person gave us to commission a device.
#[derive(Debug, Clone, PartialEq)]
pub enum OnboardingPayload {
    /// From a QR code.
    Qr(QrPayload),
    /// From a typed manual pairing code.
    Manual(ManualPairingCode),
}

impl OnboardingPayload {
    /// Parses either an `MT:` QR payload or a manual pairing code.
    pub fn parse(text: &str) -> Result<Self, OnboardingError> {
        let text = text.trim();
        if text.starts_with(QR_PREFIX) {
            QrPayload::parse(text).map(OnboardingPayload::Qr)
        } else if text.starts_with(|c: char| c.is_ascii_digit()) {
            ManualPairingCode::parse(text).map(OnboardingPayload::Manual)
        } else {
            Err(OnboardingError::UnrecognisedFormat)
        }
    }

    /// The setup passcode.
    pub fn passcode(&self) -> Passcode {
        match self {
            OnboardingPayload::Qr(q) => q.passcode,
            OnboardingPayload::Manual(m) => m.passcode,
        }
    }

    /// The discriminator, long or short depending on the source.
    pub fn discriminator(&self) -> SetupDiscriminator {
        match self {
            OnboardingPayload::Qr(q) => SetupDiscriminator::Long(q.discriminator),
            OnboardingPayload::Manual(m) => SetupDiscriminator::Short(m.discriminator),
        }
    }

    /// Vendor and product ids, when the payload carries them.
    pub fn vendor_product(&self) -> Option<(VendorId, ProductId)> {
        match self {
            OnboardingPayload::Qr(q) => Some((q.vendor_id, q.product_id)),
            OnboardingPayload::Manual(m) => m.vendor_product,
        }
    }
}

impl FromStr for OnboardingPayload {
    type Err = OnboardingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        OnboardingPayload::parse(text)
    }
}
