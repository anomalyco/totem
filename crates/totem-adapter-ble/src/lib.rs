//! `totem-adapter-ble`: a clean-room passive Bluetooth Low Energy sensor decoder for Totem.
//!
//! This Adapter turns the advertisements that Bluetooth Low Energy sensors broadcast anyway
//! into Totem facts. It never connects to a device, never pairs, never writes and never asks a
//! device for anything: everything it reports was already on the air. That makes it local-first
//! by construction — there is no cloud, no account and no credential, so it declares no secret
//! capability and no network egress at all.
//!
//! # Four formats, one decode path
//!
//! | Format | Identified by | Read as |
//! | --- | --- | --- |
//! | BTHome v2 | service data `0xFCD2` | objects `0x00`…`0xF0`, plaintext only |
//! | RuuviTag RAWv2 | manufacturer data `0x0499`, format 5 | temperature, humidity, pressure, voltage, transmit power, movement |
//! | SwitchBot | service data `0xFD3D` (or `0x000D`) | meter family, contact sensor, motion sensor |
//! | Xiaomi MiBeacon | service data `0xFE95` | plaintext objects `0x1004`…`0x1019` and event `0x000F` |
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`adv`], [`hex`], [`bthome`], [`ruuvi`], [`switchbot`], [`mibeacon`] and
//!   [`pure_codec`], always compiled) is a total function from values to values. The protocol
//!   modules decode bytes into plain values without allocating; [`pure_codec`] owns every
//!   decision: which Totem paths exist, which schema a Thing publishes, what a reading becomes
//!   and whether it is worth publishing again. None of them has a socket, a clock, a lock, a
//!   random source or a way to abort the process, so a recorded sequence of advertisements
//!   replays to exactly the same facts.
//! - **The shell** ([`adapter`] and [`source`]) supplies everything a value cannot: waiting on
//!   an advertisement source, subscribing to the bus, mounting Things and publishing facts. It
//!   holds no second copy of the sensor model and never decodes an advertisement itself.
//!
//! # Totem surface
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `temperature@1` | emits | degrees Celsius |
//! | `humidity@1` | emits | relative humidity in percent |
//! | `pressure@1` | emits | barometric pressure in hectopascals |
//! | `illuminance@1` | emits | lux |
//! | `contact@1` | emits | door, window or opening state |
//! | `motion@1` | emits | movement detected |
//! | `co2@1` | emits | carbon-dioxide concentration in parts per million |
//! | `battery@1` | emits | battery level in percent with its low flag |
//! | `button@1` | emits | a momentary button action |
//! | `ble.advertisement@1` | receives | one raw advertisement, from any source |
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard): a passive
//! sensor reports, and this Adapter exposes no lock, cover, valve or alarm, so there is nothing
//! here for [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical) to protect.
//!
//! A device mounts at `<prefix>/<device-slug>` and owns one Thing per capability it has
//! actually reported, at `<prefix>/<device-slug>/<capability>`. A device with several buttons
//! owns `button`, `button-2` and so on.
//!
//! # What is deliberately not implemented
//!
//! - **Encrypted advertisements are framed, not decrypted.** BTHome and MiBeacon both offer
//!   AES-CCM encryption with a pre-shared or per-device key. This crate adds no dependency
//!   outside the workspace set, and no audited AES-CCM implementation is in it; a key would
//!   also be a secret this Adapter does not declare. An encrypted frame is recognised, its
//!   framing is reported, and no fact is produced from it. A host that wants encrypted sensors
//!   decrypted needs a decision about a crypto dependency and about where keys live.
//! - **No radio.** Scanning is a host's job. This Adapter reads whatever
//!   [`BleAdvertisementSource`](source::BleAdvertisementSource) it is given, and reads
//!   `ble.advertisement@1` from the bus, so a local HCI scanner and an ESPHome Bluetooth Proxy
//!   bridge are equally welcome.
//! - **Measurements with no canonical schema.** Soil moisture, occupancy, fine particulate and
//!   volatile-organic-compound concentrations, battery voltage, transmit power and movement
//!   counters are decoded and then dropped. See [`pure_codec::SensorReading`].
//!
//! # Sources
//!
//! Each protocol module cites the specification it was written from. Nothing in this crate is
//! copied from another project.
//!
//! # Example
//!
//! ```
//! use totem_adapter_ble::adv::{MacAddress, RawAdvertisement};
//! use totem_adapter_ble::pure_codec::{BleEffect, BleInput, BleReducer};
//!
//! // One BTHome v2 advertisement: flags, then service data for 0xFCD2 carrying a
//! // device-information byte (version 2, unencrypted) and a 25.00 degree temperature.
//! let payload = vec![
//!     0x02, 0x01, 0x06, // flags
//!     0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09, // service data
//! ];
//! let advertisement = RawAdvertisement::new(
//!     MacAddress::new([0x54, 0x48, 0xE6, 0x8F, 0x80, 0xA5]),
//!     Some(-60),
//!     payload,
//! );
//!
//! // No radio, no clock, no credential: bytes in, effects out.
//! let mut reducer = BleReducer::new("/ble", true);
//! let effects = reducer.reduce(BleInput::Advertisement(advertisement));
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     BleEffect::MountThing { schema: totem_adapter_ble::pure_codec::BleSchema::Temperature, .. }
//! )));
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     BleEffect::EmitFact { fact: totem_adapter_ble::pure_codec::BleFact::Temperature(_), .. }
//! )));
//! ```

#![forbid(unsafe_code)]

#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod adv;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod bthome;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod hex;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod mibeacon;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod pure_codec;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod ruuvi;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod switchbot;

pub mod adapter;
pub mod discovery;
pub mod schemas;
pub mod source;

pub use crate::adapter::{
    BleAdapter, BleAdapterConfig, BUS_FEED_CAPACITY, DEFAULT_ADAPTER_NAME, DEFAULT_BUS_SOURCE_GLOB,
    DEFAULT_OWNED_PREFIX,
};
pub use crate::adv::{
    ad_elements, local_name, manufacturer_data, service_data_16, AdElement, AdElements, MacAddress,
    RawAdvertisement, AD_TYPE_COMPLETE_LOCAL_NAME, AD_TYPE_MANUFACTURER_SPECIFIC,
    AD_TYPE_SERVICE_DATA_16BIT, AD_TYPE_SHORTENED_LOCAL_NAME, MAX_ADV_PAYLOAD_LEN,
};
pub use crate::bthome::{
    decode_bthome, decode_bthome_service_data, BthomeButtonEvent, BthomeEncrypted, BthomeError,
    BthomeFrame, BthomeHeader, BthomeObject, BthomeObjects, BthomeStop, BTHOME_SERVICE_UUID,
    MAX_BTHOME_OBJECTS,
};
pub use crate::discovery::{
    ble_discovery_rules, ble_discovery_rules_json, BleDiscoveryRule, BLE_ADAPTER_ID,
    BLE_DISPLAY_NAME, BLE_MDNS_RULE_NAME, BLE_MDNS_SERVICE_TYPE,
};
pub use crate::hex::{decode_hex, encode_hex, MAX_HEX_LEN};
pub use crate::mibeacon::{
    decode_mibeacon, decode_mibeacon_service_data, MibeaconDoorState, MibeaconError, MibeaconFrame,
    MibeaconHeader, MibeaconObject, MAX_MIBEACON_OBJECTS, MAX_MIBEACON_OBJECT_LEN,
    MIBEACON_SERVICE_UUID,
};
pub use crate::pure_codec::{
    advertisement_from_bus_payload, capability_segment, decode_advertisement, dedup_token,
    facts_from_readings, readings_from_frame, reduce, slugify_segment, BleDevice, BleEffect,
    BleFact, BleInput, BleProtocol, BleReducer, BleSchema, BleState, ButtonAction, CapabilityFact,
    DecodedFrame, DedupToken, SensorReading, FALLBACK_SLUG, LOW_BATTERY_PERCENT,
    MAX_BUTTONS_PER_DEVICE, MAX_DEVICES, MAX_LABEL_CHARS, MAX_PATH_SUFFIX, MAX_READINGS_PER_FRAME,
    MAX_SLUG_CHARS, MAX_TOTAL_PATHS,
};
pub use crate::ruuvi::{
    decode_ruuvi, decode_ruuvi_rawv2, RuuviError, RuuviRawV2, RUUVI_FORMAT_RAWV2,
    RUUVI_MANUFACTURER_ID, RUUVI_RAWV2_LEN,
};
pub use crate::schemas::{
    battery, battery_schema, ble_advertisement, ble_advertisement_schema, ble_emitted_schema_names,
    ble_schemas, button, button_schema, co2, co2_schema, contact, contact_schema, humidity,
    humidity_schema, illuminance, illuminance_schema, motion, motion_schema, pressure,
    pressure_schema, temperature, temperature_schema, BatteryReading, BleAdvertisementPayload,
    ButtonPress, Co2Reading, ContactReading, IlluminanceReading, MotionReading, PressureReading,
    BLE_SAFETY_CLASS,
};
pub use crate::source::{
    advertisement_from_json, AdvertisementSender, BleAdvertisementSource, ChannelSource,
    DEFAULT_CHANNEL_CAPACITY, MAX_CHANNEL_CAPACITY,
};
pub use crate::switchbot::{
    decode_switchbot, decode_switchbot_service_data, ContactState as SwitchBotContactState,
    SwitchBotError, SwitchBotModel, SwitchBotReading, SWITCHBOT_COMPANY_ID, SWITCHBOT_SERVICE_UUID,
};
