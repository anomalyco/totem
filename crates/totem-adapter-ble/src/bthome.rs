//! Pure BTHome v2 advertisement decoder.
//!
//! BTHome is a small, open sensor format carried in the service data of the 16-bit service UUID
//! `0xFCD2`. A frame is one device-information byte followed by a flat list of measurements,
//! each one object id byte plus a fixed-width little-endian value.
//!
//! # What this module does and does not do
//!
//! - **Unencrypted frames are decoded in full.** Every object id listed in
//!   [`BthomeObject`] is turned into a value; the numeric conversions are the factors the
//!   format documentation publishes.
//! - **Encrypted frames are framed but not decrypted.** [`BthomeEncrypted`] reports the
//!   device-information byte, the replay counter and the message integrity check so a caller
//!   can see the frame and reason about it, and nothing more. Decrypting would need an
//!   AES-CCM implementation; this crate adds no dependency outside the workspace set, and no
//!   audited AES-CCM crate is in it. A pre-shared key would also be a secret, and this Adapter
//!   declares none. See [`crate`] for the consequence.
//!
//! # Stopping rule
//!
//! The format documentation states that a receiver stops parsing as soon as it meets an object
//! id it does not support, and asks senders to order object ids from low to high so an older
//! receiver still sees the older measurements. This decoder follows that rule exactly: the
//! walk ends at the first unsupported id, [`BthomeStop::UnsupportedObject`] records that it
//! did, and every object decoded before it is kept. An unknown object id carries no length
//! byte, so continuing past one would mean guessing.
//!
//! # No allocation on the decode path
//!
//! [`decode_object`] and the [`BthomeObjects`] walk borrow the payload and return plain values.
//! Only [`decode_bthome`] and [`decode_bthome_service_data`] allocate, and only for the bounded
//! result vector.
//!
//! # Sources
//!
//! Object ids, data types, factors and the stopping rule are from the BTHome format
//! documentation (<https://bthome.io/format/>). The encrypted frame layout — device
//! information byte, ciphertext, four-byte little-endian counter, four-byte message integrity
//! check — and the nonce construction are from the BTHome encryption documentation
//! (<https://bthome.io/encryption/>). Nothing here is copied from another project.

use thiserror::Error;

use crate::adv::service_data_16;

/// 16-bit service UUID BTHome frames are carried in.
pub const BTHOME_SERVICE_UUID: u16 = 0xFCD2;
/// The only BTHome version this decoder accepts.
pub const BTHOME_VERSION_V2: u8 = 2;
/// Device-information bit 0: the frame is encrypted.
pub const BTHOME_ENCRYPTION_FLAG: u8 = 0x01;
/// Device-information bit 2: the device broadcasts at an irregular interval.
pub const BTHOME_TRIGGER_FLAG: u8 = 0x04;
/// Position of the version field inside the device-information byte.
pub const BTHOME_VERSION_SHIFT: u8 = 5;
/// Width of the version field inside the device-information byte.
pub const BTHOME_VERSION_MASK: u8 = 0x07;
/// Length of the replay counter that follows the ciphertext of an encrypted frame.
pub const BTHOME_COUNTER_LEN: usize = 4;
/// Length of the message integrity check that ends an encrypted frame.
pub const BTHOME_MIC_LEN: usize = 4;
/// Largest number of objects one frame may contribute; later objects are not read.
pub const MAX_BTHOME_OBJECTS: usize = 32;

/// Why a payload is not a BTHome v2 frame this decoder can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BthomeError {
    /// The advertisement carries no service data for `0xFCD2`.
    #[error("the advertisement carries no BTHome service data")]
    NotBthome,
    /// The service data is empty, so there is no device-information byte.
    #[error("BTHome service data is shorter than its device-information byte")]
    TooShort,
    /// The device-information byte names a version other than 2.
    #[error("BTHome version {0} is not version 2")]
    UnsupportedVersion(u8),
    /// An encrypted frame is too short to hold its counter and message integrity check.
    #[error("encrypted BTHome service data is shorter than its counter and integrity check")]
    EncryptedTooShort,
}

/// The device-information byte of a BTHome frame, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BthomeHeader {
    /// The raw byte, kept so a caller can reason about reserved bits.
    pub device_info: u8,
    /// BTHome version, always [`BTHOME_VERSION_V2`] for a frame this decoder accepts.
    pub version: u8,
    /// Whether the frame is encrypted.
    pub encrypted: bool,
    /// Whether the device broadcasts at an irregular interval.
    pub trigger_based: bool,
}

impl BthomeHeader {
    /// Decodes one device-information byte.
    ///
    /// # Errors
    ///
    /// [`BthomeError::UnsupportedVersion`] for any version other than 2.
    pub fn parse(device_info: u8) -> Result<Self, BthomeError> {
        let version = (device_info >> BTHOME_VERSION_SHIFT) & BTHOME_VERSION_MASK;
        if version != BTHOME_VERSION_V2 {
            return Err(BthomeError::UnsupportedVersion(version));
        }
        Ok(Self {
            device_info,
            version,
            encrypted: device_info & BTHOME_ENCRYPTION_FLAG != 0,
            trigger_based: device_info & BTHOME_TRIGGER_FLAG != 0,
        })
    }
}

/// The framing of an encrypted BTHome frame, without its plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BthomeEncrypted {
    /// Device-information byte, decoded.
    pub header: BthomeHeader,
    /// Four-byte little-endian replay counter.
    pub counter: u32,
    /// Four-byte message integrity check.
    pub mic: [u8; 4],
    /// Length of the ciphertext between the device-information byte and the counter.
    pub ciphertext_len: usize,
}

/// Why a BTHome object walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BthomeStop {
    /// Every byte of the frame was consumed.
    End,
    /// The walk met an object id this decoder does not support and stopped, as the format
    /// documentation requires.
    UnsupportedObject,
    /// [`MAX_BTHOME_OBJECTS`] objects were read and the rest of the frame was not inspected.
    ObjectLimit,
}

/// One button event id from object `0x3A`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BthomeButtonEvent {
    /// Event id `0x00`: no event for this button position.
    None,
    /// Event id `0x01`.
    Press,
    /// Event id `0x02`.
    DoublePress,
    /// Event id `0x03`.
    TriplePress,
    /// Event id `0x04`.
    LongPress,
    /// Event id `0x05`.
    LongDoublePress,
    /// Event id `0x06`.
    LongTriplePress,
    /// Event id `0x80`.
    HoldPress,
    /// Event id `0x81`.
    HoldRelease,
    /// An event id this decoder does not know.
    Unknown(u8),
}

impl BthomeButtonEvent {
    /// Maps one event id byte onto a known event.
    pub const fn from_id(id: u8) -> Self {
        match id {
            0x00 => Self::None,
            0x01 => Self::Press,
            0x02 => Self::DoublePress,
            0x03 => Self::TriplePress,
            0x04 => Self::LongPress,
            0x05 => Self::LongDoublePress,
            0x06 => Self::LongTriplePress,
            0x80 => Self::HoldPress,
            0x81 => Self::HoldRelease,
            other => Self::Unknown(other),
        }
    }
}

/// One decoded BTHome measurement.
///
/// Every variant is a plain value: the decode path allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BthomeObject {
    /// Object `0x00`: packet id, used to drop retransmissions.
    PacketId(u8),
    /// Object `0x01`: battery level in percent.
    BatteryPercent(u8),
    /// Object `0x15`: battery-low flag.
    BatteryLow(bool),
    /// Object `0x02`, `0x45`: temperature in degrees Celsius.
    TemperatureCelsius(f64),
    /// Object `0x03`, `0x2E`: relative humidity in percent.
    HumidityPercent(f64),
    /// Object `0x04`: barometric pressure in hectopascals.
    PressureHectopascal(f64),
    /// Object `0x05`: illuminance in lux.
    IlluminanceLux(f64),
    /// Object `0x14`, `0x2F`: moisture in percent.
    MoisturePercent(f64),
    /// Object `0x12`: carbon-dioxide concentration in parts per million.
    Co2Ppm(u16),
    /// Object `0x0D`: fine particulate concentration in micrograms per cubic metre.
    Pm25Micrograms(u16),
    /// Object `0x13`: volatile-organic-compound concentration in micrograms per cubic metre.
    TvocMicrograms(u16),
    /// Object `0x21`: motion detected.
    Motion(bool),
    /// Object `0x23`: area occupied.
    Occupancy(bool),
    /// Object `0x11`, `0x1A`, `0x1B`, `0x2D`: an opening, door, garage door or window is open.
    ContactOpen(bool),
    /// Object `0x3A`: a button event at a zero-based button position.
    Button {
        /// Zero-based position of the button within this frame.
        index: u8,
        /// Event the button reported.
        event: BthomeButtonEvent,
    },
    /// Object `0xF0`: device type identifier.
    DeviceTypeId(u16),
}

/// Width in bytes of the value that follows a supported object id.
///
/// Returns `None` for an object id this decoder does not support, which is what makes the
/// walk stop: an unsupported id has no published width to skip.
pub const fn object_width(id: u8) -> Option<usize> {
    match id {
        0x00 | 0x01 | 0x11 | 0x15 | 0x1A | 0x1B | 0x21 | 0x23 | 0x2D | 0x2E | 0x2F | 0x3A => {
            Some(1)
        }
        0x02 | 0x03 | 0x0D | 0x12 | 0x13 | 0x14 | 0x45 | 0xF0 => Some(2),
        0x04 | 0x05 => Some(3),
        _ => None,
    }
}

fn u8_at(data: &[u8]) -> Option<u8> {
    data.first().copied()
}

fn u16_le(data: &[u8]) -> Option<u16> {
    let slice = data.get(..2)?;
    let low = *slice.first()?;
    let high = *slice.get(1)?;
    Some(u16::from_le_bytes([low, high]))
}

fn i16_le(data: &[u8]) -> Option<i16> {
    let slice = data.get(..2)?;
    let low = *slice.first()?;
    let high = *slice.get(1)?;
    Some(i16::from_le_bytes([low, high]))
}

fn u24_le(data: &[u8]) -> Option<u32> {
    let slice = data.get(..3)?;
    let low = u32::from(*slice.first()?);
    let mid = u32::from(*slice.get(1)?);
    let high = u32::from(*slice.get(2)?);
    Some(low | (mid << 8) | (high << 16))
}

fn bytes4(data: &[u8]) -> Option<[u8; 4]> {
    let slice = data.get(..4)?;
    let a = *slice.first()?;
    let b = *slice.get(1)?;
    let c = *slice.get(2)?;
    let d = *slice.get(3)?;
    Some([a, b, c, d])
}

fn decode_object_at(id: u8, data: &[u8], button_index: u8) -> Option<BthomeObject> {
    let width = object_width(id)?;
    let data = data.get(..width)?;
    Some(match id {
        0x00 => BthomeObject::PacketId(u8_at(data)?),
        0x01 => BthomeObject::BatteryPercent(u8_at(data)?),
        0x02 => BthomeObject::TemperatureCelsius(f64::from(i16_le(data)?) * 0.01),
        0x03 => BthomeObject::HumidityPercent(f64::from(u16_le(data)?) * 0.01),
        0x04 => BthomeObject::PressureHectopascal(f64::from(u24_le(data)?) * 0.01),
        0x05 => BthomeObject::IlluminanceLux(f64::from(u24_le(data)?) * 0.01),
        0x0D => BthomeObject::Pm25Micrograms(u16_le(data)?),
        0x11 => BthomeObject::ContactOpen(u8_at(data)? != 0),
        0x12 => BthomeObject::Co2Ppm(u16_le(data)?),
        0x13 => BthomeObject::TvocMicrograms(u16_le(data)?),
        0x14 => BthomeObject::MoisturePercent(f64::from(u16_le(data)?) * 0.01),
        0x15 => BthomeObject::BatteryLow(u8_at(data)? != 0),
        0x1A => BthomeObject::ContactOpen(u8_at(data)? != 0),
        0x1B => BthomeObject::ContactOpen(u8_at(data)? != 0),
        0x21 => BthomeObject::Motion(u8_at(data)? != 0),
        0x23 => BthomeObject::Occupancy(u8_at(data)? != 0),
        0x2D => BthomeObject::ContactOpen(u8_at(data)? != 0),
        0x2E => BthomeObject::HumidityPercent(f64::from(u8_at(data)?)),
        0x2F => BthomeObject::MoisturePercent(f64::from(u8_at(data)?)),
        0x3A => BthomeObject::Button {
            index: button_index,
            event: BthomeButtonEvent::from_id(u8_at(data)?),
        },
        0x45 => BthomeObject::TemperatureCelsius(f64::from(i16_le(data)?) * 0.1),
        0xF0 => BthomeObject::DeviceTypeId(u16_le(data)?),
        _ => return None,
    })
}

/// Decodes one object id and its value bytes.
///
/// Returns `None` for an object id this decoder does not support, or for a value shorter than
/// the width that id publishes. `button_index` is the zero-based position used for object
/// `0x3A`; it is ignored by every other id.
pub fn decode_object(id: u8, data: &[u8], button_index: u8) -> Option<BthomeObject> {
    decode_object_at(id, data, button_index)
}

/// Borrowing walk over the objects of one unencrypted BTHome frame body.
///
/// The body is everything after the device-information byte.
#[derive(Debug, Clone)]
pub struct BthomeObjects<'a> {
    rest: &'a [u8],
    button_index: u8,
    count: usize,
    stop: BthomeStop,
}

impl<'a> BthomeObjects<'a> {
    /// Starts a walk over one frame body.
    pub fn new(body: &'a [u8]) -> Self {
        Self {
            rest: body,
            button_index: 0,
            count: 0,
            stop: BthomeStop::End,
        }
    }

    /// Returns why the walk ended.
    pub fn stop(&self) -> BthomeStop {
        self.stop
    }
}

impl Iterator for BthomeObjects<'_> {
    type Item = BthomeObject;

    fn next(&mut self) -> Option<Self::Item> {
        if self.stop != BthomeStop::End {
            return None;
        }
        if self.count >= MAX_BTHOME_OBJECTS {
            self.stop = BthomeStop::ObjectLimit;
            return None;
        }
        let id = *self.rest.first()?;
        let data = self.rest.get(1..)?;
        let Some(object) = decode_object_at(id, data, self.button_index) else {
            self.stop = BthomeStop::UnsupportedObject;
            return None;
        };
        let width = object_width(id)?;
        let consumed = width.checked_add(1)?;
        self.rest = match self.rest.get(consumed..) {
            Some(rest) => rest,
            None => &[],
        };
        if id == 0x3A {
            self.button_index = self.button_index.saturating_add(1);
        }
        self.count = self.count.saturating_add(1);
        Some(object)
    }
}

/// One decoded BTHome frame.
#[derive(Debug, Clone, PartialEq)]
pub enum BthomeFrame {
    /// A plaintext frame: its header and every object decoded before the walk stopped.
    Unencrypted {
        /// Device-information byte, decoded.
        header: BthomeHeader,
        /// Objects in wire order.
        objects: Vec<BthomeObject>,
        /// Why the object walk ended.
        stop: BthomeStop,
    },
    /// An encrypted frame: framed, but not decrypted.
    Encrypted(BthomeEncrypted),
}

impl BthomeFrame {
    /// Returns the decoded header of either frame kind.
    pub const fn header(&self) -> BthomeHeader {
        match self {
            Self::Unencrypted { header, .. } => *header,
            Self::Encrypted(encrypted) => encrypted.header,
        }
    }
}

/// Decodes the service data of a BTHome frame, without the two UUID bytes.
///
/// # Errors
///
/// [`BthomeError::TooShort`] for empty service data,
/// [`BthomeError::UnsupportedVersion`] for a version other than 2, and
/// [`BthomeError::EncryptedTooShort`] for an encrypted frame that cannot hold its counter and
/// message integrity check.
pub fn decode_bthome_service_data(service_data: &[u8]) -> Result<BthomeFrame, BthomeError> {
    let device_info = *service_data.first().ok_or(BthomeError::TooShort)?;
    let header = BthomeHeader::parse(device_info)?;
    let body = match service_data.get(1..) {
        Some(body) => body,
        None => &[],
    };

    if !header.encrypted {
        let mut walker = BthomeObjects::new(body);
        let mut objects = Vec::new();
        for object in &mut walker {
            objects.push(object);
        }
        return Ok(BthomeFrame::Unencrypted {
            header,
            objects,
            stop: walker.stop(),
        });
    }

    let tail = BTHOME_COUNTER_LEN
        .checked_add(BTHOME_MIC_LEN)
        .ok_or(BthomeError::EncryptedTooShort)?;
    if body.len() < tail {
        return Err(BthomeError::EncryptedTooShort);
    }
    let counter_start = body
        .len()
        .checked_sub(tail)
        .ok_or(BthomeError::EncryptedTooShort)?;
    let counter_end = counter_start
        .checked_add(BTHOME_COUNTER_LEN)
        .ok_or(BthomeError::EncryptedTooShort)?;
    let counter_bytes = body
        .get(counter_start..counter_end)
        .ok_or(BthomeError::EncryptedTooShort)?;
    let mic_bytes = body
        .get(counter_end..)
        .ok_or(BthomeError::EncryptedTooShort)?;
    let counter = u32::from_le_bytes(bytes4(counter_bytes).ok_or(BthomeError::EncryptedTooShort)?);
    let mic = bytes4(mic_bytes).ok_or(BthomeError::EncryptedTooShort)?;
    Ok(BthomeFrame::Encrypted(BthomeEncrypted {
        header,
        counter,
        mic,
        ciphertext_len: counter_start,
    }))
}

/// Decodes the BTHome frame carried by one advertising payload.
///
/// # Errors
///
/// [`BthomeError::NotBthome`] when the payload carries no service data for `0xFCD2`, and
/// whatever [`decode_bthome_service_data`] reports otherwise.
pub fn decode_bthome(payload: &[u8]) -> Result<BthomeFrame, BthomeError> {
    let service_data =
        service_data_16(payload, BTHOME_SERVICE_UUID).ok_or(BthomeError::NotBthome)?;
    decode_bthome_service_data(service_data)
}
