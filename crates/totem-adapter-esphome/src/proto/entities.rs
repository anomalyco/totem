//! Codecs for the ESPHome entity kinds beyond the original seven: fan, lock, valve,
//! number, select, text sensor and siren.
//!
//! Message identifiers live in [`super::msg`]; field numbers follow the published
//! ESPHome Native API message schema (`api.proto`), a specification and not copied
//! implementation. Like every decoder in [`super`], these are total: malformed or
//! truncated input is an error, never a panic, and unknown fields are skipped.
//!
//! proto3 omits zero-valued scalars, so every state decoder documents what an
//! absent field means (`LOCK_STATE_NONE`, a closed and idle valve, a fan that is
//! off and turning forward).

use totem_adapter_sdk::SdkResult;

use super::{
    decode_entity_base, encode_bool_field, encode_entity_base, encode_fixed32_field,
    encode_float_field, encode_int32_field, encode_string_field, encode_uint32_field, Decoder,
    EntityBase, Field,
};

/// Most options a select may advertise, and most tones a siren may advertise. Anything
/// beyond is ignored so a hostile node cannot grow one entity without bound.
pub const MAX_ENTITY_OPTIONS: usize = 256;

/// Longest option, tone or text state kept, in bytes of the wire string.
pub const MAX_ENTITY_STRING_BYTES: usize = 1024;

/// Decodes a proto3 `int32`: a varint holding the two's complement value.
fn as_i32(field: &Field<'_>) -> i32 {
    match field.value {
        super::FieldValue::Varint(value) => value as i64 as i32,
        _ => field.as_u32() as i32,
    }
}

/// Decodes a capped string, replacing invalid UTF-8.
fn capped_string(field: &Field<'_>) -> String {
    let bytes = field.as_bytes();
    let bytes = &bytes[..bytes.len().min(MAX_ENTITY_STRING_BYTES)];
    String::from_utf8_lossy(bytes).into_owned()
}

fn push_capped(field: &Field<'_>, out: &mut Vec<String>) {
    if out.len() < MAX_ENTITY_OPTIONS {
        out.push(capped_string(field));
    }
}

// ---------------------------------------------------------------------------
// Fan
// ---------------------------------------------------------------------------

/// ESPHome `FanDirection` wire values.
pub mod fan_direction {
    /// Forward (the proto3 default).
    pub const FORWARD: u32 = 0;
    /// Reverse.
    pub const REVERSE: u32 = 1;

    /// Maps a wire value to a stable Totem direction string.
    pub fn as_str(value: u32) -> &'static str {
        match value {
            REVERSE => "reverse",
            _ => "forward",
        }
    }

    /// Parses a Totem direction string into a wire value.
    pub fn parse(value: &str) -> Option<u32> {
        match value.trim().to_ascii_lowercase().as_str() {
            "forward" => Some(FORWARD),
            "reverse" => Some(REVERSE),
            _ => None,
        }
    }
}

/// `ListEntitiesFanResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FanInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the fan can oscillate.
    pub supports_oscillation: bool,
    /// `true` when the fan has speed levels.
    pub supports_speed: bool,
    /// `true` when the fan can reverse.
    pub supports_direction: bool,
    /// Number of speed levels (`1..=count`).
    pub supported_speed_count: i32,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl FanInfo {
    /// Decodes a `ListEntitiesFanResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                5 => out.supports_oscillation = field.as_bool(),
                6 => out.supports_speed = field.as_bool(),
                7 => out.supports_direction = field.as_bool(),
                8 => out.supported_speed_count = as_i32(&field),
                9 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.supports_oscillation {
            encode_bool_field(5, true, &mut out);
        }
        if self.supports_speed {
            encode_bool_field(6, true, &mut out);
        }
        if self.supports_direction {
            encode_bool_field(7, true, &mut out);
        }
        if self.supported_speed_count != 0 {
            encode_int32_field(8, self.supported_speed_count, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(9, true, &mut out);
        }
        out
    }
}

/// `FanStateResponse` subset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FanStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported on/off state.
    pub state: bool,
    /// Reported oscillation.
    pub oscillating: bool,
    /// Reported direction enum.
    pub direction: u32,
    /// Reported speed level (`0` when unset).
    pub speed_level: i32,
}

impl FanStateUpdate {
    /// Decodes a `FanStateResponse` payload. Absent fields are the proto3 defaults: off,
    /// not oscillating, forward, speed level `0`.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_bool(),
                3 => out.oscillating = field.as_bool(),
                5 => out.direction = field.as_u32(),
                6 => out.speed_level = as_i32(&field),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_bool_field(2, self.state, &mut out);
        if self.oscillating {
            encode_bool_field(3, true, &mut out);
        }
        if self.direction != 0 {
            encode_uint32_field(5, self.direction, &mut out);
        }
        if self.speed_level != 0 {
            encode_int32_field(6, self.speed_level, &mut out);
        }
        out
    }
}

/// `FanCommandRequest` subset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FanCommand {
    /// Entity key.
    pub key: u32,
    /// Desired on/off state.
    pub state: Option<bool>,
    /// Desired oscillation.
    pub oscillating: Option<bool>,
    /// Desired direction enum.
    pub direction: Option<u32>,
    /// Desired speed level.
    pub speed_level: Option<i32>,
}

impl FanCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(state) = self.state {
            encode_bool_field(2, true, &mut out);
            encode_bool_field(3, state, &mut out);
        }
        if let Some(oscillating) = self.oscillating {
            encode_bool_field(6, true, &mut out);
            encode_bool_field(7, oscillating, &mut out);
        }
        if let Some(direction) = self.direction {
            encode_bool_field(8, true, &mut out);
            encode_uint32_field(9, direction, &mut out);
        }
        if let Some(level) = self.speed_level {
            encode_bool_field(10, true, &mut out);
            encode_int32_field(11, level, &mut out);
        }
        out
    }

    /// Decodes a `FanCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let (mut has_state, mut has_osc, mut has_dir, mut has_level) = (false, false, false, false);
        let (mut state, mut osc, mut dir, mut level) = (false, false, 0u32, 0i32);
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => has_state = field.as_bool(),
                3 => state = field.as_bool(),
                6 => has_osc = field.as_bool(),
                7 => osc = field.as_bool(),
                8 => has_dir = field.as_bool(),
                9 => dir = field.as_u32(),
                10 => has_level = field.as_bool(),
                11 => level = as_i32(&field),
                _ => {}
            }
        }
        out.state = has_state.then_some(state);
        out.oscillating = has_osc.then_some(osc);
        out.direction = has_dir.then_some(dir);
        out.speed_level = has_level.then_some(level);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------

/// ESPHome `LockState` wire values.
pub mod lock_state {
    /// Unknown (the proto3 default): never reported as a state.
    pub const NONE: u32 = 0;
    /// Locked.
    pub const LOCKED: u32 = 1;
    /// Unlocked.
    pub const UNLOCKED: u32 = 2;
    /// Jammed: the bolt is neither reliably locked nor unlocked.
    pub const JAMMED: u32 = 3;
    /// Locking in progress.
    pub const LOCKING: u32 = 4;
    /// Unlocking in progress.
    pub const UNLOCKING: u32 = 5;

    /// Maps a wire value to a stable Totem state word.
    pub fn as_str(value: u32) -> &'static str {
        match value {
            LOCKED => "locked",
            UNLOCKED => "unlocked",
            JAMMED => "jammed",
            LOCKING => "locking",
            UNLOCKING => "unlocking",
            _ => "unknown",
        }
    }

    /// `true` only when the lock reports that it is locked. A jammed, moving or
    /// unknown lock is never reported as secured.
    pub fn is_locked(value: u32) -> bool {
        value == LOCKED
    }
}

/// ESPHome `LockCommand` wire values.
pub mod lock_command {
    /// Unlock (the proto3 default).
    pub const UNLOCK: u32 = 0;
    /// Lock.
    pub const LOCK: u32 = 1;
    /// Open the latch.
    pub const OPEN: u32 = 2;
}

/// `ListEntitiesLockResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
    /// `true` when the node cannot report the real lock state.
    pub assumed_state: bool,
    /// `true` when the lock can open its latch.
    pub supports_open: bool,
    /// `true` when every command needs a code.
    pub requires_code: bool,
    /// Code format hint.
    pub code_format: String,
}

impl LockInfo {
    /// Decodes a `ListEntitiesLockResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.disabled_by_default = field.as_bool(),
                8 => out.assumed_state = field.as_bool(),
                9 => out.supports_open = field.as_bool(),
                10 => out.requires_code = field.as_bool(),
                11 => out.code_format = capped_string(&field),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.disabled_by_default {
            encode_bool_field(6, true, &mut out);
        }
        if self.assumed_state {
            encode_bool_field(8, true, &mut out);
        }
        if self.supports_open {
            encode_bool_field(9, true, &mut out);
        }
        if self.requires_code {
            encode_bool_field(10, true, &mut out);
        }
        if !self.code_format.is_empty() {
            encode_string_field(11, &self.code_format, &mut out);
        }
        out
    }
}

/// `LockStateResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LockStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported `LockState` enum; absent means `LOCK_STATE_NONE`.
    pub state: u32,
}

impl LockStateUpdate {
    /// Decodes a `LockStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_u32(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if self.state != 0 {
            encode_uint32_field(2, self.state, &mut out);
        }
        out
    }
}

/// `LockCommandRequest`.
///
/// This Adapter never sends a code: a lock that requires one is refused before any
/// frame is written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockCommand {
    /// Entity key.
    pub key: u32,
    /// `LockCommand` enum.
    pub command: u32,
    /// Optional code.
    pub code: Option<String>,
}

impl LockCommand {
    /// Encodes this command. The command enum is always written, even when it is the
    /// proto3 default `UNLOCK`, so the intent is explicit on the wire.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_uint32_field(2, self.command, &mut out);
        if let Some(code) = &self.code {
            encode_bool_field(3, true, &mut out);
            encode_string_field(4, code, &mut out);
        }
        out
    }

    /// Decodes a `LockCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut has_code = false;
        let mut code = String::new();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.command = field.as_u32(),
                3 => has_code = field.as_bool(),
                4 => code = capped_string(&field),
                _ => {}
            }
        }
        out.code = has_code.then_some(code);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Valve
// ---------------------------------------------------------------------------

/// ESPHome `ValveOperation` wire values.
pub mod valve_operation {
    /// Idle (the proto3 default).
    pub const IDLE: u32 = 0;
    /// Opening.
    pub const OPENING: u32 = 1;
    /// Closing.
    pub const CLOSING: u32 = 2;
}

/// `ListEntitiesValveResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValveInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
    /// Device class hint (for example `"water"` or `"gas"`).
    pub device_class: String,
    /// `true` when the node cannot report the real valve state.
    pub assumed_state: bool,
    /// `true` when the valve accepts a position setpoint.
    pub supports_position: bool,
    /// `true` when the valve accepts a stop command.
    pub supports_stop: bool,
}

impl ValveInfo {
    /// Decodes a `ListEntitiesValveResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.disabled_by_default = field.as_bool(),
                8 => out.device_class = capped_string(&field),
                9 => out.assumed_state = field.as_bool(),
                10 => out.supports_position = field.as_bool(),
                11 => out.supports_stop = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.disabled_by_default {
            encode_bool_field(6, true, &mut out);
        }
        if !self.device_class.is_empty() {
            encode_string_field(8, &self.device_class, &mut out);
        }
        if self.assumed_state {
            encode_bool_field(9, true, &mut out);
        }
        if self.supports_position {
            encode_bool_field(10, true, &mut out);
        }
        if self.supports_stop {
            encode_bool_field(11, true, &mut out);
        }
        out
    }
}

/// `ValveStateResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ValveStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Normalized position in `0.0..=1.0` (`1.0` fully open); absent means `0.0`.
    pub position: f32,
    /// `ValveOperation` enum; absent means idle.
    pub current_operation: u32,
}

impl ValveStateUpdate {
    /// Decodes a `ValveStateResponse` payload. A key-only frame is a closed, idle valve.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.position = field.as_f32().unwrap_or(0.0),
                3 => out.current_operation = field.as_u32(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if self.position != 0.0 {
            encode_float_field(2, self.position, &mut out);
        }
        if self.current_operation != 0 {
            encode_uint32_field(3, self.current_operation, &mut out);
        }
        out
    }
}

/// `ValveCommandRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ValveCommand {
    /// Entity key.
    pub key: u32,
    /// Desired normalized position (`0.0` closed, `1.0` open).
    pub position: Option<f32>,
    /// Send a stop command.
    pub stop: bool,
}

impl ValveCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(position) = self.position {
            encode_bool_field(2, true, &mut out);
            encode_float_field(3, position, &mut out);
        }
        if self.stop {
            encode_bool_field(4, true, &mut out);
        }
        out
    }

    /// Decodes a `ValveCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut has_position = false;
        let mut position = 0.0f32;
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => has_position = field.as_bool(),
                3 => position = field.as_f32().unwrap_or(0.0),
                4 => out.stop = field.as_bool(),
                _ => {}
            }
        }
        out.position = has_position.then_some(position);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Number
// ---------------------------------------------------------------------------

/// `ListEntitiesNumberResponse`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NumberInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Smallest accepted value.
    pub min_value: f32,
    /// Largest accepted value.
    pub max_value: f32,
    /// Step between accepted values (`0.0` for none).
    pub step: f32,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
    /// Unit of measurement.
    pub unit_of_measurement: String,
    /// `NumberMode` enum (auto, box, slider).
    pub mode: u32,
    /// Device class hint.
    pub device_class: String,
}

impl NumberInfo {
    /// Decodes a `ListEntitiesNumberResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.min_value = field.as_f32().unwrap_or(0.0),
                7 => out.max_value = field.as_f32().unwrap_or(0.0),
                8 => out.step = field.as_f32().unwrap_or(0.0),
                9 => out.disabled_by_default = field.as_bool(),
                11 => out.unit_of_measurement = capped_string(&field),
                12 => out.mode = field.as_u32(),
                13 => out.device_class = capped_string(&field),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        encode_float_field(6, self.min_value, &mut out);
        encode_float_field(7, self.max_value, &mut out);
        encode_float_field(8, self.step, &mut out);
        if self.disabled_by_default {
            encode_bool_field(9, true, &mut out);
        }
        if !self.unit_of_measurement.is_empty() {
            encode_string_field(11, &self.unit_of_measurement, &mut out);
        }
        if self.mode != 0 {
            encode_uint32_field(12, self.mode, &mut out);
        }
        if !self.device_class.is_empty() {
            encode_string_field(13, &self.device_class, &mut out);
        }
        out
    }
}

/// `NumberStateResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NumberStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported value.
    pub state: f32,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl NumberStateUpdate {
    /// Decodes a `NumberStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_f32().unwrap_or(0.0),
                3 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_float_field(2, self.state, &mut out);
        if self.missing_state {
            encode_bool_field(3, true, &mut out);
        }
        out
    }
}

/// `NumberCommandRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NumberCommand {
    /// Entity key.
    pub key: u32,
    /// Desired value.
    pub state: f32,
}

impl NumberCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_float_field(2, self.state, &mut out);
        out
    }

    /// Decodes a `NumberCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_f32().unwrap_or(0.0),
                _ => {}
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Select
// ---------------------------------------------------------------------------

/// `ListEntitiesSelectResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// Options the select accepts, in the node's order (at most [`MAX_ENTITY_OPTIONS`]).
    pub options: Vec<String>,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
}

impl SelectInfo {
    /// Decodes a `ListEntitiesSelectResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => push_capped(&field, &mut out.options),
                7 => out.disabled_by_default = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        for option in &self.options {
            encode_string_field(6, option, &mut out);
        }
        if self.disabled_by_default {
            encode_bool_field(7, true, &mut out);
        }
        out
    }
}

/// `SelectStateResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Selected option.
    pub state: String,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl SelectStateUpdate {
    /// Decodes a `SelectStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = capped_string(&field),
                3 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_string_field(2, &self.state, &mut out);
        if self.missing_state {
            encode_bool_field(3, true, &mut out);
        }
        out
    }
}

/// `SelectCommandRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectCommand {
    /// Entity key.
    pub key: u32,
    /// Option to select.
    pub state: String,
}

impl SelectCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_string_field(2, &self.state, &mut out);
        out
    }

    /// Decodes a `SelectCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = capped_string(&field),
                _ => {}
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Text sensor
// ---------------------------------------------------------------------------

/// `ListEntitiesTextSensorResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextSensorInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
    /// Device class hint (for example `"timestamp"`).
    pub device_class: String,
}

impl TextSensorInfo {
    /// Decodes a `ListEntitiesTextSensorResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.disabled_by_default = field.as_bool(),
                8 => out.device_class = capped_string(&field),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.disabled_by_default {
            encode_bool_field(6, true, &mut out);
        }
        if !self.device_class.is_empty() {
            encode_string_field(8, &self.device_class, &mut out);
        }
        out
    }
}

/// `TextSensorStateResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextSensorStateUpdate {
    /// Entity key.
    pub key: u32,
    /// Reported text (at most [`MAX_ENTITY_STRING_BYTES`] bytes are kept).
    pub state: String,
    /// `true` when the node has no valid value yet.
    pub missing_state: bool,
}

impl TextSensorStateUpdate {
    /// Decodes a `TextSensorStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = capped_string(&field),
                3 => out.missing_state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_string_field(2, &self.state, &mut out);
        if self.missing_state {
            encode_bool_field(3, true, &mut out);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Siren
// ---------------------------------------------------------------------------

/// `ListEntitiesSirenResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SirenInfo {
    /// Common entity fields.
    pub base: EntityBase,
    /// `true` when the entity is hidden by default.
    pub disabled_by_default: bool,
    /// Tones the siren can play (at most [`MAX_ENTITY_OPTIONS`]).
    pub tones: Vec<String>,
    /// `true` when the siren accepts a duration.
    pub supports_duration: bool,
    /// `true` when the siren accepts a volume.
    pub supports_volume: bool,
}

impl SirenInfo {
    /// Decodes a `ListEntitiesSirenResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self {
            base: decode_entity_base(buf)?,
            ..Self::default()
        };
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                6 => out.disabled_by_default = field.as_bool(),
                7 => push_capped(&field, &mut out.tones),
                8 => out.supports_duration = field.as_bool(),
                9 => out.supports_volume = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this response (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_entity_base(&self.base, &mut out);
        if self.disabled_by_default {
            encode_bool_field(6, true, &mut out);
        }
        for tone in &self.tones {
            encode_string_field(7, tone, &mut out);
        }
        if self.supports_duration {
            encode_bool_field(8, true, &mut out);
        }
        if self.supports_volume {
            encode_bool_field(9, true, &mut out);
        }
        out
    }
}

/// `SirenStateResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SirenStateUpdate {
    /// Entity key.
    pub key: u32,
    /// `true` while the siren sounds.
    pub state: bool,
}

impl SirenStateUpdate {
    /// Decodes a `SirenStateResponse` payload.
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => out.state = field.as_bool(),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes this state (used by the in-memory mock node).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        encode_bool_field(2, self.state, &mut out);
        out
    }
}

/// `SirenCommandRequest`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SirenCommand {
    /// Entity key.
    pub key: u32,
    /// Desired on/off state.
    pub state: Option<bool>,
    /// Tone to play.
    pub tone: Option<String>,
    /// Duration in seconds.
    pub duration: Option<u32>,
    /// Volume in `0.0..=1.0`.
    pub volume: Option<f32>,
}

impl SirenCommand {
    /// Encodes this command.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_fixed32_field(1, self.key, &mut out);
        if let Some(state) = self.state {
            encode_bool_field(2, true, &mut out);
            encode_bool_field(3, state, &mut out);
        }
        if let Some(tone) = &self.tone {
            encode_bool_field(4, true, &mut out);
            encode_string_field(5, tone, &mut out);
        }
        if let Some(duration) = self.duration {
            encode_bool_field(6, true, &mut out);
            encode_uint32_field(7, duration, &mut out);
        }
        if let Some(volume) = self.volume {
            encode_bool_field(8, true, &mut out);
            encode_float_field(9, volume, &mut out);
        }
        out
    }

    /// Decodes a `SirenCommandRequest` payload (used by the mock node).
    pub fn decode(buf: &[u8]) -> SdkResult<Self> {
        let mut out = Self::default();
        let (mut has_state, mut has_tone, mut has_duration, mut has_volume) =
            (false, false, false, false);
        let mut state = false;
        let mut tone = String::new();
        let mut duration = 0u32;
        let mut volume = 0.0f32;
        let mut decoder = Decoder::new(buf);
        while let Some(field) = decoder.next_field()? {
            match field.number {
                1 => out.key = field.as_u32(),
                2 => has_state = field.as_bool(),
                3 => state = field.as_bool(),
                4 => has_tone = field.as_bool(),
                5 => tone = capped_string(&field),
                6 => has_duration = field.as_bool(),
                7 => duration = field.as_u32(),
                8 => has_volume = field.as_bool(),
                9 => volume = field.as_f32().unwrap_or(0.0),
                _ => {}
            }
        }
        out.state = has_state.then_some(state);
        out.tone = has_tone.then_some(tone);
        out.duration = has_duration.then_some(duration);
        out.volume = has_volume.then_some(volume);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{encode_bytes_field, encode_varint_u32, msg};
    use super::*;

    fn base(key: u32, object_id: &str) -> EntityBase {
        EntityBase {
            key,
            object_id: object_id.to_string(),
            name: format!("Name of {object_id}"),
        }
    }

    /// Every prefix of a valid frame either decodes or errors; none panics. Every
    /// single-byte corruption likewise.
    fn assert_total<T>(frame: &[u8], decode: impl Fn(&[u8]) -> SdkResult<T>) {
        for cut in 0..frame.len() {
            let _ = decode(&frame[..cut]);
        }
        for at in 0..frame.len() {
            for flip in [0x00u8, 0x80, 0xff, 0x07, 0x0b] {
                let mut corrupt = frame.to_vec();
                corrupt[at] = flip;
                let _ = decode(&corrupt);
            }
        }
    }

    /// A frame cut inside its last field must be rejected rather than decoded short.
    fn assert_truncation_rejected<T>(frame: &[u8], decode: impl Fn(&[u8]) -> SdkResult<T>) {
        assert!(
            decode(&frame[..frame.len() - 1]).is_err(),
            "a frame cut mid-field must not decode"
        );
    }

    #[test]
    fn message_ids_follow_the_published_schema() {
        assert_eq!(msg::LIST_ENTITIES_FAN_RESPONSE, 14);
        assert_eq!(msg::LIST_ENTITIES_TEXT_SENSOR_RESPONSE, 18);
        assert_eq!(msg::FAN_STATE_RESPONSE, 23);
        assert_eq!(msg::TEXT_SENSOR_STATE_RESPONSE, 27);
        assert_eq!(msg::FAN_COMMAND_REQUEST, 31);
        assert_eq!(
            (
                msg::LIST_ENTITIES_NUMBER_RESPONSE,
                msg::NUMBER_STATE_RESPONSE,
                msg::NUMBER_COMMAND_REQUEST
            ),
            (49, 50, 51)
        );
        assert_eq!(
            (
                msg::LIST_ENTITIES_SELECT_RESPONSE,
                msg::SELECT_STATE_RESPONSE,
                msg::SELECT_COMMAND_REQUEST
            ),
            (52, 53, 54)
        );
        assert_eq!(
            (
                msg::LIST_ENTITIES_SIREN_RESPONSE,
                msg::SIREN_STATE_RESPONSE,
                msg::SIREN_COMMAND_REQUEST
            ),
            (55, 56, 57)
        );
        assert_eq!(
            (
                msg::LIST_ENTITIES_LOCK_RESPONSE,
                msg::LOCK_STATE_RESPONSE,
                msg::LOCK_COMMAND_REQUEST
            ),
            (58, 59, 60)
        );
        assert_eq!(
            (
                msg::LIST_ENTITIES_VALVE_RESPONSE,
                msg::VALVE_STATE_RESPONSE,
                msg::VALVE_COMMAND_REQUEST
            ),
            (109, 110, 111)
        );
    }

    #[test]
    fn fan_codecs_roundtrip_and_survive_corruption() {
        let info = FanInfo {
            base: base(31, "ceiling-fan"),
            supports_oscillation: true,
            supports_speed: true,
            supports_direction: true,
            supported_speed_count: 6,
            disabled_by_default: false,
        };
        let frame = info.encode();
        assert_eq!(FanInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, FanInfo::decode);
        assert_truncation_rejected(&frame, FanInfo::decode);

        let state = FanStateUpdate {
            key: 31,
            state: true,
            oscillating: true,
            direction: fan_direction::REVERSE,
            speed_level: 4,
        };
        let frame = state.encode();
        assert_eq!(FanStateUpdate::decode(&frame).unwrap(), state);
        assert_total(&frame, FanStateUpdate::decode);
        assert_truncation_rejected(&frame, FanStateUpdate::decode);
        // A key-only frame is a fan that is off, still and turning forward.
        let off = FanStateUpdate::decode(&[0x0d, 31, 0, 0, 0]).unwrap();
        assert_eq!(
            off,
            FanStateUpdate {
                key: 31,
                ..FanStateUpdate::default()
            }
        );

        let command = FanCommand {
            key: 31,
            state: Some(true),
            oscillating: Some(false),
            direction: Some(fan_direction::FORWARD),
            speed_level: Some(2),
        };
        let frame = command.encode();
        assert_eq!(FanCommand::decode(&frame).unwrap(), command);
        assert_total(&frame, FanCommand::decode);
        let only_speed = FanCommand {
            key: 31,
            speed_level: Some(3),
            ..FanCommand::default()
        };
        assert_eq!(
            FanCommand::decode(&only_speed.encode()).unwrap(),
            only_speed
        );
        // A negative int32 speed level survives the ten-byte varint.
        let negative = FanStateUpdate {
            key: 1,
            speed_level: -1,
            ..FanStateUpdate::default()
        };
        assert_eq!(
            FanStateUpdate::decode(&negative.encode()).unwrap(),
            negative
        );
        assert_eq!(
            fan_direction::parse("Reverse"),
            Some(fan_direction::REVERSE)
        );
        assert_eq!(fan_direction::parse("sideways"), None);
        assert_eq!(fan_direction::as_str(fan_direction::FORWARD), "forward");
    }

    #[test]
    fn lock_codecs_roundtrip_and_survive_corruption() {
        let info = LockInfo {
            base: base(41, "front-door"),
            disabled_by_default: false,
            assumed_state: false,
            supports_open: true,
            requires_code: true,
            code_format: "^\\d{4}$".to_string(),
        };
        let frame = info.encode();
        assert_eq!(LockInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, LockInfo::decode);
        assert_truncation_rejected(&frame, LockInfo::decode);

        for state in [
            lock_state::LOCKED,
            lock_state::UNLOCKED,
            lock_state::JAMMED,
            lock_state::LOCKING,
            lock_state::UNLOCKING,
        ] {
            let update = LockStateUpdate { key: 41, state };
            let frame = update.encode();
            assert_eq!(LockStateUpdate::decode(&frame).unwrap(), update);
            assert_total(&frame, LockStateUpdate::decode);
            assert_truncation_rejected(&frame, LockStateUpdate::decode);
        }
        // A key-only frame is LOCK_STATE_NONE: unknown, never "unlocked" or "locked".
        let none = LockStateUpdate::decode(&[0x0d, 41, 0, 0, 0]).unwrap();
        assert_eq!(none.state, lock_state::NONE);
        assert_eq!(lock_state::as_str(none.state), "unknown");
        assert!(!lock_state::is_locked(lock_state::JAMMED));
        assert!(!lock_state::is_locked(lock_state::LOCKING));
        assert!(!lock_state::is_locked(lock_state::UNLOCKING));
        assert!(lock_state::is_locked(lock_state::LOCKED));

        let unlock = LockCommand {
            key: 41,
            command: lock_command::UNLOCK,
            code: None,
        };
        let frame = unlock.encode();
        // The UNLOCK default is still written explicitly.
        assert!(frame.len() > 5);
        assert_eq!(LockCommand::decode(&frame).unwrap(), unlock);
        let with_code = LockCommand {
            key: 41,
            command: lock_command::LOCK,
            code: Some("1234".to_string()),
        };
        let frame = with_code.encode();
        assert_eq!(LockCommand::decode(&frame).unwrap(), with_code);
        assert_total(&frame, LockCommand::decode);
        assert_truncation_rejected(&frame, LockCommand::decode);
    }

    #[test]
    fn valve_codecs_roundtrip_and_survive_corruption() {
        let info = ValveInfo {
            base: base(51, "main-water"),
            disabled_by_default: false,
            device_class: "water".to_string(),
            assumed_state: false,
            supports_position: true,
            supports_stop: true,
        };
        let frame = info.encode();
        assert_eq!(ValveInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, ValveInfo::decode);
        assert_truncation_rejected(&frame, ValveInfo::decode);

        let state = ValveStateUpdate {
            key: 51,
            position: 0.5,
            current_operation: valve_operation::OPENING,
        };
        let frame = state.encode();
        assert_eq!(ValveStateUpdate::decode(&frame).unwrap(), state);
        assert_total(&frame, ValveStateUpdate::decode);
        assert_truncation_rejected(&frame, ValveStateUpdate::decode);
        let closed = ValveStateUpdate::decode(&[0x0d, 51, 0, 0, 0]).unwrap();
        assert_eq!(closed.position, 0.0);
        assert_eq!(closed.current_operation, valve_operation::IDLE);

        for command in [
            ValveCommand {
                key: 51,
                position: Some(1.0),
                stop: false,
            },
            ValveCommand {
                key: 51,
                position: Some(0.0),
                stop: false,
            },
            ValveCommand {
                key: 51,
                position: None,
                stop: true,
            },
        ] {
            let frame = command.encode();
            assert_eq!(ValveCommand::decode(&frame).unwrap(), command);
            assert_total(&frame, ValveCommand::decode);
        }
    }

    #[test]
    fn number_codecs_roundtrip_and_survive_corruption() {
        let info = NumberInfo {
            base: base(61, "target-humidity"),
            min_value: 10.0,
            max_value: 90.0,
            step: 5.0,
            disabled_by_default: false,
            unit_of_measurement: "%".to_string(),
            mode: 2,
            device_class: "humidity".to_string(),
        };
        let frame = info.encode();
        assert_eq!(NumberInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, NumberInfo::decode);
        assert_truncation_rejected(&frame, NumberInfo::decode);

        let state = NumberStateUpdate {
            key: 61,
            state: 45.0,
            missing_state: false,
        };
        let frame = state.encode();
        assert_eq!(NumberStateUpdate::decode(&frame).unwrap(), state);
        assert_total(&frame, NumberStateUpdate::decode);
        assert_truncation_rejected(&frame, NumberStateUpdate::decode);
        let missing = NumberStateUpdate {
            key: 61,
            state: 0.0,
            missing_state: true,
        };
        assert_eq!(
            NumberStateUpdate::decode(&missing.encode()).unwrap(),
            missing
        );

        let command = NumberCommand {
            key: 61,
            state: -12.5,
        };
        let frame = command.encode();
        assert_eq!(NumberCommand::decode(&frame).unwrap(), command);
        assert_total(&frame, NumberCommand::decode);
        assert_truncation_rejected(&frame, NumberCommand::decode);
    }

    #[test]
    fn select_codecs_roundtrip_cap_options_and_survive_corruption() {
        let info = SelectInfo {
            base: base(71, "fan-mode"),
            options: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
            disabled_by_default: false,
        };
        let frame = info.encode();
        assert_eq!(SelectInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, SelectInfo::decode);
        assert_truncation_rejected(&frame, SelectInfo::decode);

        // A hostile node advertising thousands of options keeps only the cap.
        let flood = SelectInfo {
            base: base(72, "flood"),
            options: (0..MAX_ENTITY_OPTIONS + 50)
                .map(|i| format!("o{i}"))
                .collect(),
            disabled_by_default: false,
        };
        let decoded = SelectInfo::decode(&flood.encode()).unwrap();
        assert_eq!(decoded.options.len(), MAX_ENTITY_OPTIONS);
        assert_eq!(decoded.options[0], "o0");

        // An overlong option is capped, not kept whole.
        let mut long = Vec::new();
        encode_fixed32_field(2, 73, &mut long);
        encode_string_field(6, &"x".repeat(MAX_ENTITY_STRING_BYTES * 2), &mut long);
        let decoded = SelectInfo::decode(&long).unwrap();
        assert_eq!(decoded.options[0].len(), MAX_ENTITY_STRING_BYTES);

        let state = SelectStateUpdate {
            key: 71,
            state: "medium".to_string(),
            missing_state: false,
        };
        let frame = state.encode();
        assert_eq!(SelectStateUpdate::decode(&frame).unwrap(), state);
        assert_total(&frame, SelectStateUpdate::decode);
        assert_truncation_rejected(&frame, SelectStateUpdate::decode);

        let command = SelectCommand {
            key: 71,
            state: "high".to_string(),
        };
        let frame = command.encode();
        assert_eq!(SelectCommand::decode(&frame).unwrap(), command);
        assert_total(&frame, SelectCommand::decode);
        assert_truncation_rejected(&frame, SelectCommand::decode);
    }

    #[test]
    fn text_sensor_codecs_roundtrip_and_survive_corruption() {
        let info = TextSensorInfo {
            base: base(81, "wifi-ssid"),
            disabled_by_default: false,
            device_class: "timestamp".to_string(),
        };
        let frame = info.encode();
        assert_eq!(TextSensorInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, TextSensorInfo::decode);
        assert_truncation_rejected(&frame, TextSensorInfo::decode);

        let state = TextSensorStateUpdate {
            key: 81,
            state: "home-net".to_string(),
            missing_state: false,
        };
        let frame = state.encode();
        assert_eq!(TextSensorStateUpdate::decode(&frame).unwrap(), state);
        assert_total(&frame, TextSensorStateUpdate::decode);
        assert_truncation_rejected(&frame, TextSensorStateUpdate::decode);

        // Invalid UTF-8 is replaced, never a panic.
        let mut bad = Vec::new();
        encode_fixed32_field(1, 81, &mut bad);
        encode_bytes_field(2, &[0x66, 0xff, 0xfe, 0x6f], &mut bad);
        let decoded = TextSensorStateUpdate::decode(&bad).unwrap();
        assert!(decoded.state.starts_with('f'));
        assert!(decoded.state.ends_with('o'));
    }

    #[test]
    fn siren_codecs_roundtrip_and_survive_corruption() {
        let info = SirenInfo {
            base: base(91, "yard-siren"),
            disabled_by_default: false,
            tones: vec!["alarm".to_string(), "chime".to_string()],
            supports_duration: true,
            supports_volume: true,
        };
        let frame = info.encode();
        assert_eq!(SirenInfo::decode(&frame).unwrap(), info);
        assert_total(&frame, SirenInfo::decode);
        assert_truncation_rejected(&frame, SirenInfo::decode);

        let state = SirenStateUpdate {
            key: 91,
            state: true,
        };
        let frame = state.encode();
        assert_eq!(SirenStateUpdate::decode(&frame).unwrap(), state);
        assert_total(&frame, SirenStateUpdate::decode);
        assert_truncation_rejected(&frame, SirenStateUpdate::decode);

        let command = SirenCommand {
            key: 91,
            state: Some(true),
            tone: Some("chime".to_string()),
            duration: Some(30),
            volume: Some(0.5),
        };
        let frame = command.encode();
        assert_eq!(SirenCommand::decode(&frame).unwrap(), command);
        assert_total(&frame, SirenCommand::decode);
        assert_truncation_rejected(&frame, SirenCommand::decode);
    }

    #[test]
    fn wire_type_confusion_is_handled_without_panicking() {
        // Field 2 (the key) sent as a length-delimited field, field 6 as a varint.
        let mut odd = Vec::new();
        encode_string_field(2, "not a key", &mut odd);
        encode_varint_u32(6 << 3, &mut odd);
        encode_varint_u32(7, &mut odd);
        let select = SelectInfo::decode(&odd).unwrap();
        assert_eq!(select.base.key, 0);
        // A varint where a string was expected yields an empty capped string.
        assert_eq!(select.options, vec![String::new()]);
        let _ = SirenInfo::decode(&odd);
        let _ = LockInfo::decode(&odd);
        let _ = NumberInfo::decode(&odd);
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_entity_codecs() {
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        for round in 0..512 {
            let len = 1 + (round % 96);
            let mut payload = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                payload.push((seed >> 24) as u8);
            }
            let _ = FanInfo::decode(&payload);
            let _ = FanStateUpdate::decode(&payload);
            let _ = FanCommand::decode(&payload);
            let _ = LockInfo::decode(&payload);
            let _ = LockStateUpdate::decode(&payload);
            let _ = LockCommand::decode(&payload);
            let _ = ValveInfo::decode(&payload);
            let _ = ValveStateUpdate::decode(&payload);
            let _ = ValveCommand::decode(&payload);
            let _ = NumberInfo::decode(&payload);
            let _ = NumberStateUpdate::decode(&payload);
            let _ = NumberCommand::decode(&payload);
            let _ = SelectInfo::decode(&payload);
            let _ = SelectStateUpdate::decode(&payload);
            let _ = SelectCommand::decode(&payload);
            let _ = TextSensorInfo::decode(&payload);
            let _ = TextSensorStateUpdate::decode(&payload);
            let _ = SirenInfo::decode(&payload);
            let _ = SirenStateUpdate::decode(&payload);
            let _ = SirenCommand::decode(&payload);
        }
    }
}
