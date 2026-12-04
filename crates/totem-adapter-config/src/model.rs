//! Data model for Totem's modular configuration tree.
//!
//! Three kinds of document live under the configuration root:
//!
//! - [`HomeConfig`] — the home name, time zone, temperature unit and multi-home metadata
//! - [`RoomsConfig`] — rooms, the Thing paths each room claims, friendly-name aliases and
//!   the [`ZoneConfig`] groups that sit above rooms
//! - [`FlowConfig`] — one wiring from a path-glob trigger to one or more emits
//!
//! Every model is plain data (`Serialize` + `Deserialize`) so the on-disk form is a
//! git-friendly TOML file, and every model validates itself with a `validate()` method.
//!
//! # TOML representation constraints
//!
//! The models are stored as TOML, which is a smaller language than JSON. The JSON-typed
//! fields ([`FlowFilter::value`] and [`FlowEmit::payload`]) are therefore restricted at
//! validation time so that a value can always be written and read back losslessly:
//!
//! - `null` is rejected anywhere (TOML has no null)
//! - arrays must not mix element types (boolean / number / string / array / table)
//! - numbers must be finite, and integers must fit a signed 64-bit integer
//! - a [`FlowEmit::payload`] must be a JSON object, because it is written as a TOML table
//!
//! Values that break these rules are rejected by [`FlowConfig::validate`] rather than
//! failing later at write time.
//!
//! # No plaintext secrets
//!
//! Configuration is agent-writable, so it must never become a place where raw credentials
//! are pasted. [`scan_json_for_secrets`] and [`scan_toml_for_secrets`] implement a strict,
//! fail-closed validator: a value is allowed only when it is a reference — exactly
//! `${ENV_VAR_NAME}`, `${a.b.c}` (two or more segments) or `secret://name` — or when it
//! does not look like a credential at all. Errors never contain the offending value, only
//! its key path and a short reason, and a key that itself looks like a credential is
//! reported as `<redacted key>` so that no error can echo a secret.
//!
//! It is a paste guard, not a secret detector: it recognises the shapes credentials are
//! usually pasted in and stays quiet about everything else, so it will not catch every
//! secret and is not a substitute for keeping credentials out of the tree.
//!
//! The value rules are applied per token rather than to whole strings, so a credential
//! embedded in a sentence, in an `Authorization` header or in a URL query string is
//! rejected as well; every value of a query string gets the full rule set.
//!
//! # Machine-owned documents
//!
//! The TOML documents are written by Totem, not by hand, so every model is
//! `#[serde(deny_unknown_fields)]`: an unknown key is a validation error rather than a
//! silently ignored typo (which would otherwise let `enabld = false` leave `enabled`
//! defaulting to `true`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use totem_adapter_sdk::totem_core::{Path, PathGlob, SchemaName};
use totem_routines::rooms::{HomeLayout, LayoutRoom};

/// Maximum length, in bytes, of an id slug.
pub const MAX_ID_LEN: usize = 64;
/// Maximum length, in characters, of a human-readable name.
pub const MAX_NAME_LEN: usize = 128;
/// Maximum number of rooms in one configuration tree.
pub const MAX_ROOMS: usize = 128;
/// Maximum number of Thing paths a single room may claim.
pub const MAX_THING_PATHS_PER_ROOM: usize = 256;
/// Maximum number of zones in one configuration tree.
pub const MAX_ZONES: usize = 64;
/// Maximum number of devices in `no_room`, and of names in `device_names`.
pub const MAX_DEVICE_ENTRIES: usize = 2048;
/// Maximum number of rooms a single zone may group.
pub const MAX_ROOMS_PER_ZONE: usize = MAX_ROOMS;
/// Maximum number of Flows in one configuration tree.
pub const MAX_FLOWS: usize = 512;
/// Maximum number of filters on one Flow.
pub const MAX_FILTERS_PER_FLOW: usize = 64;
/// Maximum number of emits on one Flow.
pub const MAX_EMITS_PER_FLOW: usize = 64;
/// Maximum number of entries in the multi-home list.
pub const MAX_HOME_ENTRIES: usize = 32;
/// Maximum size, in bytes, of any single TOML file written or read by the store.
pub const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;
/// Maximum nesting depth walked by the secret scanner.
pub const MAX_SECRET_SCAN_DEPTH: usize = 32;
/// Maximum length, in characters, of a [`FlowConfig::description`].
pub const MAX_DESCRIPTION_LEN: usize = 512;
/// Maximum length, in characters, of a [`FlowFilter::pointer`].
pub const MAX_POINTER_LEN: usize = 256;
/// Maximum length, in characters, of a [`HomeConfig::time_zone`] string.
pub const MAX_TIME_ZONE_LEN: usize = 64;
/// Maximum length, in characters, of a free-text audit reason recorded with a change.
pub const MAX_REASON_LEN: usize = 512;
/// Smallest accepted [`FlowEmit::deadline_ms`].
pub const MIN_DEADLINE_MS: u64 = 1;
/// Largest accepted [`FlowEmit::deadline_ms`].
pub const MAX_DEADLINE_MS: u64 = 600_000;

/// Ids that would collide with the on-disk layout and are therefore refused.
pub const RESERVED_IDS: &[&str] = &["home", "rooms", "flows", "history", "meta"];

/// Everything that can go wrong reading, validating or writing configuration.
///
/// No variant ever carries a rejected secret value: only key paths, ids and short
/// reasons. Ids and paths echoed in errors are redacted when they themselves look
/// like a credential.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// An id slug failed the character, length or reserved-word rules.
    #[error("invalid id '{id}': {reason}")]
    InvalidId {
        /// The rejected id (redacted when it looks like a credential).
        id: String,
        /// Why the id was rejected.
        reason: String,
    },
    /// An id or path looked like an attempt to escape the configuration root.
    #[error("path traversal rejected for '{id}': {reason}")]
    PathTraversal {
        /// The rejected id or path (redacted when it looks like a credential).
        id: String,
        /// Why the input was treated as an escape attempt.
        reason: String,
    },
    /// A symbolic link or special file was found where a regular file or directory
    /// was expected.
    #[error("symlink rejected at '{path}': {reason}")]
    SymlinkRejected {
        /// Root-relative path of the offending component.
        path: String,
        /// Why the component was rejected.
        reason: String,
    },
    /// A plaintext secret was found. Only the key path is reported, never the value.
    #[error("plaintext secret rejected at '{key_path}': {reason}")]
    SecretRejected {
        /// Dotted / bracketed path of the offending key, e.g. `flow.emit[0].payload.token`.
        key_path: String,
        /// Short reason, e.g. `value looks like a raw API token`.
        reason: String,
    },
    /// The configuration is structurally valid but breaks a model rule.
    #[error("invalid configuration: {0}")]
    Validation(String),
    /// TOML could not be parsed, or a write did not round-trip losslessly.
    #[error("invalid TOML: {0}")]
    Toml(String),
    /// A requested configuration document does not exist.
    #[error("config not found: {0}")]
    NotFound(String),
    /// A requested revision does not exist.
    #[error("revision {0} not found")]
    RevisionNotFound(u64),
    /// An I/O operation failed.
    #[error("io error at '{path}': {message}")]
    Io {
        /// Root-relative path the operation targeted.
        path: String,
        /// The operating system error message.
        message: String,
    },
    /// A file or document exceeded a hard cap.
    #[error("config too large: {0}")]
    TooLarge(String),
}

/// Unit used for temperature values shown by clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemperatureUnit {
    /// Degrees Celsius (the default).
    #[default]
    Celsius,
    /// Degrees Fahrenheit.
    Fahrenheit,
}

/// One entry in the multi-home list of a [`HomeConfig`].
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeEntry {
    /// Id slug of the home, unique within the list.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// IANA-style time zone name, for example `Europe/London`.
    ///
    /// The string is only checked for shape; it is **not** verified against a time zone
    /// database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// Whether this entry is the primary home. At most one entry may set this.
    #[serde(default)]
    pub primary: bool,
}

/// The `home.toml` document.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeConfig {
    /// Human-readable name of the installation.
    pub name: String,
    /// IANA-style time zone name, for example `Europe/London`.
    ///
    /// The string is only checked for shape (1..=64 characters from `[A-Za-z0-9_+-./:]`);
    /// it is **not** verified against a time zone database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// Unit clients use when showing temperatures.
    #[serde(default)]
    pub temperature_unit: TemperatureUnit,
    /// Additional homes this installation knows about.
    #[serde(default)]
    pub homes: Vec<HomeEntry>,
}

impl HomeConfig {
    /// Creates a home configuration with no time zone, Celsius and no extra homes.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            time_zone: None,
            temperature_unit: TemperatureUnit::default(),
            homes: Vec::new(),
        }
    }

    /// Validates every field. See the type documentation for the rules.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_name(&self.name, "home.name")?;
        if self.name.chars().any(char::is_control) {
            return Err(ConfigError::Validation(
                "home.name must not contain control characters".to_string(),
            ));
        }
        if let Some(tz) = &self.time_zone {
            validate_time_zone(tz, "home.time_zone")?;
        }
        if self.homes.len() > MAX_HOME_ENTRIES {
            return Err(ConfigError::Validation(format!(
                "home.homes must hold at most {MAX_HOME_ENTRIES} entries, found {}",
                self.homes.len()
            )));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut primaries = 0usize;
        for (index, entry) in self.homes.iter().enumerate() {
            validate_id(&entry.id)
                .map_err(|err| prefix_error(err, &format!("home.homes[{index}]")))?;
            if !seen.insert(entry.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "home.homes[{index}].id '{}' is duplicated",
                    safe_echo(&entry.id)
                )));
            }
            validate_name(&entry.name, &format!("home.homes[{index}].name"))?;
            if let Some(tz) = &entry.time_zone {
                validate_time_zone(tz, &format!("home.homes[{index}].time_zone"))?;
            }
            if entry.primary {
                primaries += 1;
            }
        }
        if primaries > 1 {
            return Err(ConfigError::Validation(format!(
                "home.homes must have at most one primary entry, found {primaries}"
            )));
        }
        scan_model(self, "home")
    }
}

/// One room: a name, the Thing paths it claims and friendly-name aliases for them.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Room {
    /// Id slug of the room, unique within the tree.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Thing paths this room claims. A path may be claimed by at most one room.
    #[serde(default)]
    pub thing_paths: Vec<String>,
    /// Friendly-name aliases, keyed by Thing path. Every key must also appear in
    /// [`Room::thing_paths`].
    #[serde(default)]
    pub friendly_names: BTreeMap<String, String>,
}

impl Room {
    /// Creates an empty room with the given id and name.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            thing_paths: Vec::new(),
            friendly_names: BTreeMap::new(),
        }
    }

    /// Validates every field. See the type documentation for the rules.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_id(&self.id)?;
        validate_name(&self.name, &format!("room '{}' name", safe_echo(&self.id)))?;
        if self.thing_paths.len() > MAX_THING_PATHS_PER_ROOM {
            return Err(ConfigError::Validation(format!(
                "room '{}' claims {} Thing paths, the maximum is {MAX_THING_PATHS_PER_ROOM}",
                safe_echo(&self.id),
                self.thing_paths.len()
            )));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for thing_path in &self.thing_paths {
            Path::new(thing_path).map_err(|err| {
                ConfigError::Validation(format!(
                    "room '{}' has an invalid Thing path: {}",
                    safe_echo(&self.id),
                    safe_detail(&err)
                ))
            })?;
            if !seen.insert(thing_path.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "room '{}' lists the Thing path '{}' twice",
                    safe_echo(&self.id),
                    safe_echo(thing_path)
                )));
            }
        }
        for (thing_path, friendly) in &self.friendly_names {
            Path::new(thing_path).map_err(|err| {
                ConfigError::Validation(format!(
                    "room '{}' has an invalid friendly_names key: {}",
                    safe_echo(&self.id),
                    safe_detail(&err)
                ))
            })?;
            if !seen.contains(thing_path.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "room '{}' has a friendly name for '{}', which is not in thing_paths",
                    safe_echo(&self.id),
                    safe_echo(thing_path)
                )));
            }
            validate_name(
                friendly,
                &format!("room '{}' friendly name", safe_echo(&self.id)),
            )?;
        }
        scan_model(self, "room")
    }
}

/// One zone: a named group of rooms, for example `Upstairs` or `Downstairs`.
///
/// A zone is the HomeKit grouping above a room: it never claims Thing paths itself and
/// only references room ids that must already exist in the same `rooms.toml` document.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    /// Id slug of the zone, unique among zones.
    pub id: String,
    /// Human-readable name shown in Apple Home.
    pub name: String,
    /// Ids of the rooms this zone groups, in declaration order.
    ///
    /// At least one room is required: an empty zone cannot be projected anywhere. A room
    /// may belong to at most one zone (see [`RoomsConfig::validate`]).
    #[serde(default)]
    pub room_ids: Vec<String>,
}

impl ZoneConfig {
    /// Creates a zone with the given id and name and no rooms yet.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            room_ids: Vec::new(),
        }
    }

    /// Creates a zone grouping `room_ids`.
    pub fn with_rooms(
        id: impl Into<String>,
        name: impl Into<String>,
        room_ids: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            room_ids: room_ids.into_iter().collect(),
        }
    }

    /// Validates every field in isolation. Cross-document rules (room existence, one zone
    /// per room, unique zone ids) live in [`RoomsConfig::validate`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_id(&self.id)?;
        validate_name(&self.name, &format!("zone '{}' name", safe_echo(&self.id)))?;
        if self.name.chars().any(char::is_control) {
            return Err(ConfigError::Validation(format!(
                "zone '{}' name must not contain control characters",
                safe_echo(&self.id)
            )));
        }
        if self.room_ids.is_empty() {
            return Err(ConfigError::Validation(format!(
                "zone '{}' must group at least one room",
                safe_echo(&self.id)
            )));
        }
        if self.room_ids.len() > MAX_ROOMS_PER_ZONE {
            return Err(ConfigError::Validation(format!(
                "zone '{}' groups {} rooms, the maximum is {MAX_ROOMS_PER_ZONE}",
                safe_echo(&self.id),
                self.room_ids.len()
            )));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for room_id in &self.room_ids {
            validate_id(room_id)
                .map_err(|err| prefix_error(err, &format!("zone '{}' room_ids", safe_echo(&self.id))))?;
            if !seen.insert(room_id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "zone '{}' lists room '{}' twice",
                    safe_echo(&self.id),
                    safe_echo(room_id)
                )));
            }
        }
        scan_model(self, "zone")
    }
}

/// The `rooms.toml` document.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomsConfig {
    /// Every room in the tree.
    pub rooms: Vec<Room>,
    /// Every zone in the tree: named groups of rooms (for example `Upstairs`).
    ///
    /// Serialised only when non-empty, so a tree written before zones existed reads and
    /// writes back byte-identically.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<ZoneConfig>,
    /// Device paths the person took out of every room, so no suggestion places them.
    ///
    /// Serialised only when non-empty, like `zones`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_room: Vec<String>,
    /// Names the person gave devices, keyed by device path, whatever room they are in.
    ///
    /// Serialised only when non-empty, like `zones`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub device_names: BTreeMap<String, String>,
}

impl RoomsConfig {
    /// What the person set, as the shared [`HomeLayout`]: rooms in their order, where each
    /// device was put (`None` for no room) and the names given to devices. A room's
    /// `friendly_names` count as names given to its devices; `device_names` wins over them.
    pub fn to_layout(&self) -> HomeLayout {
        let mut layout = HomeLayout::default();
        for room in &self.rooms {
            layout.rooms.push(LayoutRoom {
                id: room.id.clone(),
                name: room.name.clone(),
            });
            for path in &room.thing_paths {
                layout
                    .device_rooms
                    .insert(path.clone(), Some(room.id.clone()));
            }
            for (path, name) in &room.friendly_names {
                layout.device_names.insert(path.clone(), name.clone());
            }
        }
        for path in &self.no_room {
            layout.device_rooms.insert(path.clone(), None);
        }
        for (path, name) in &self.device_names {
            layout.device_names.insert(path.clone(), name.clone());
        }
        layout
    }

    /// Replaces the rooms, where devices were put and their names with `layout`.
    ///
    /// Zones keep only the rooms that still exist, and a zone left with none is dropped.
    /// Names move to `device_names`, so a room's `friendly_names` end up empty.
    pub fn set_layout(&mut self, layout: &HomeLayout) {
        let mut rooms: Vec<Room> = layout
            .rooms
            .iter()
            .map(|room| Room::new(room.id.clone(), room.name.clone()))
            .collect();
        let mut no_room = Vec::new();
        for (path, room_id) in &layout.device_rooms {
            match room_id {
                None => no_room.push(path.clone()),
                Some(id) => {
                    if let Some(room) = rooms.iter_mut().find(|room| &room.id == id) {
                        room.thing_paths.push(path.clone());
                    }
                }
            }
        }
        let ids: BTreeSet<&str> = rooms.iter().map(|room| room.id.as_str()).collect();
        let mut zones = std::mem::take(&mut self.zones);
        for zone in &mut zones {
            zone.room_ids.retain(|id| ids.contains(id.as_str()));
        }
        zones.retain(|zone| !zone.room_ids.is_empty());
        self.zones = zones;
        self.rooms = rooms;
        self.no_room = no_room;
        self.device_names = layout.device_names.clone();
    }

    /// Validates every room, every zone and the cross-document invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.rooms.len() > MAX_ROOMS {
            return Err(ConfigError::Validation(format!(
                "rooms must hold at most {MAX_ROOMS} rooms, found {}",
                self.rooms.len()
            )));
        }
        let mut ids: BTreeSet<&str> = BTreeSet::new();
        let mut claimed: BTreeMap<&str, &str> = BTreeMap::new();
        for room in &self.rooms {
            room.validate()?;
            if !ids.insert(room.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "room id '{}' is duplicated",
                    safe_echo(&room.id)
                )));
            }
            for thing_path in &room.thing_paths {
                if let Some(other) = claimed.insert(thing_path.as_str(), room.id.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "Thing path '{}' is claimed by both room '{}' and room '{}'",
                        safe_echo(thing_path),
                        safe_echo(other),
                        safe_echo(&room.id)
                    )));
                }
            }
        }
        self.validate_zones(&ids)?;
        self.validate_devices(&claimed)?;
        scan_model(&self.rooms, "rooms")?;
        scan_model(&self.no_room, "no_room")?;
        scan_model(&self.device_names, "device_names")?;
        scan_model(&self.zones, "zones")
    }

    /// Validates every zone against the room ids already known to be valid.
    ///
    /// Rules, all fail-closed:
    ///
    /// * at most [`MAX_ZONES`] zones, each validated by [`ZoneConfig::validate`]
    /// * zone ids are unique among zones (room ids and zone ids live in separate
    ///   namespaces, exactly as Apple Home treats them)
    /// * every referenced room id exists in this document
    /// * a room belongs to **at most one** zone: two zones claiming the same room would
    ///   make "which zone is this room in?" ambiguous for every HomeKit projection, so
    ///   the ambiguity is refused at write time instead of being resolved arbitrarily
    fn validate_zones(&self, room_ids: &BTreeSet<&str>) -> Result<(), ConfigError> {
        if self.zones.len() > MAX_ZONES {
            return Err(ConfigError::Validation(format!(
                "zones must hold at most {MAX_ZONES} zones, found {}",
                self.zones.len()
            )));
        }
        let mut zone_ids: BTreeSet<&str> = BTreeSet::new();
        let mut grouped: BTreeMap<&str, &str> = BTreeMap::new();
        for zone in &self.zones {
            zone.validate()?;
            if !zone_ids.insert(zone.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "zone id '{}' is duplicated",
                    safe_echo(&zone.id)
                )));
            }
            for room_id in &zone.room_ids {
                if !room_ids.contains(room_id.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "zone '{}' groups room '{}', which does not exist",
                        safe_echo(&zone.id),
                        safe_echo(room_id)
                    )));
                }
                if let Some(other) = grouped.insert(room_id.as_str(), zone.id.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "room '{}' is grouped by both zone '{}' and zone '{}'",
                        safe_echo(room_id),
                        safe_echo(other),
                        safe_echo(&zone.id)
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validates `no_room` and `device_names`: real device paths, a path never both in a room
    /// and in no room, and names a person could have typed.
    fn validate_devices(&self, claimed: &BTreeMap<&str, &str>) -> Result<(), ConfigError> {
        if self.no_room.len() > MAX_DEVICE_ENTRIES {
            return Err(ConfigError::Validation(format!(
                "no_room must hold at most {MAX_DEVICE_ENTRIES} devices, found {}",
                self.no_room.len()
            )));
        }
        if self.device_names.len() > MAX_DEVICE_ENTRIES {
            return Err(ConfigError::Validation(format!(
                "device_names must hold at most {MAX_DEVICE_ENTRIES} devices, found {}",
                self.device_names.len()
            )));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for path in &self.no_room {
            Path::new(path).map_err(|err| {
                ConfigError::Validation(format!(
                    "no_room has an invalid Thing path: {}",
                    safe_detail(&err)
                ))
            })?;
            if !seen.insert(path.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "no_room lists the Thing path '{}' twice",
                    safe_echo(path)
                )));
            }
            if let Some(room) = claimed.get(path.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "Thing path '{}' is in room '{}' and in no_room",
                    safe_echo(path),
                    safe_echo(room)
                )));
            }
        }
        for (path, name) in &self.device_names {
            Path::new(path).map_err(|err| {
                ConfigError::Validation(format!(
                    "device_names has an invalid Thing path: {}",
                    safe_detail(&err)
                ))
            })?;
            validate_name(name, "device name")?;
            if name.chars().any(char::is_control) {
                return Err(ConfigError::Validation(
                    "device name must not contain control characters".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Returns the room with this id, if any.
    pub fn room(&self, id: &str) -> Option<&Room> {
        self.rooms.iter().find(|room| room.id == id)
    }

    /// Returns the room claiming this Thing path, if any.
    pub fn room_for_path(&self, thing_path: &str) -> Option<&Room> {
        self.rooms
            .iter()
            .find(|room| room.thing_paths.iter().any(|p| p == thing_path))
    }

    /// Returns the zone with this id, if any.
    pub fn zone(&self, id: &str) -> Option<&ZoneConfig> {
        self.zones.iter().find(|zone| zone.id == id)
    }

    /// Returns the zone grouping this room id, if any.
    ///
    /// At most one zone can group a room (see [`RoomsConfig::validate_zones`]), so this is
    /// a total lookup rather than a list.
    pub fn zone_for_room(&self, room_id: &str) -> Option<&ZoneConfig> {
        self.zones
            .iter()
            .find(|zone| zone.room_ids.iter().any(|id| id == room_id))
    }

    /// Inserts or replaces a room by id. A new room goes last: rooms keep the order they were
    /// created in.
    pub fn upsert(&mut self, room: Room) {
        match self
            .rooms
            .iter_mut()
            .find(|existing| existing.id == room.id)
        {
            Some(existing) => *existing = room,
            None => self.rooms.push(room),
        }
    }

    /// Inserts or replaces a zone by id, keeping the list sorted by id.
    ///
    /// This performs no validation: callers must run [`RoomsConfig::validate`] before the
    /// document is written, exactly as they do for [`RoomsConfig::upsert`].
    pub fn upsert_zone(&mut self, zone: ZoneConfig) {
        match self
            .zones
            .iter_mut()
            .find(|existing| existing.id == zone.id)
        {
            Some(existing) => *existing = zone,
            None => self.zones.push(zone),
        }
        self.zones.sort_by(|a, b| a.id.cmp(&b.id));
    }
}

/// What starts a Flow: events on paths matching a glob, carrying a given schema.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowTrigger {
    /// Path glob, for example `/things/living-room/**`.
    pub path_glob: String,
    /// Schema name in `family@major` form, for example `reading@1`.
    pub schema: String,
}

/// One predicate applied to a triggered event before the Flow emits.
///
/// `value` is JSON-typed and must be TOML-representable: no `null`, no arrays that mix
/// element types, finite numbers only.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowFilter {
    /// One of [`FILTER_OPS`].
    pub op: String,
    /// JSON pointer (`/a/b`) or dot path (`a.b`) into the event payload.
    pub pointer: String,
    /// Comparison value. Required for every op except `field_exists`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
}

/// One thing a Flow emits when it fires.
///
/// `payload` is JSON-typed and must be TOML-representable: it must be a JSON object
/// (written as a TOML table), contain no `null`, no arrays that mix element types and
/// only finite numbers.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowEmit {
    /// Target Thing path.
    pub target_path: String,
    /// Schema name in `family@major` form.
    pub schema: String,
    /// Optional deadline in milliseconds, within `1..=600_000`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// Optional payload object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

/// One Flow: `flows/<id>.toml`.
///
/// Unknown keys are rejected: the document is machine-owned, so a typo such as
/// `enabld = false` is a validation error instead of silently leaving `enabled` at its
/// default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowConfig {
    /// Id slug; also the file name.
    pub id: String,
    /// Whether the Flow runs. Defaults to `true`.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// What starts the Flow.
    pub trigger: FlowTrigger,
    /// Predicates that must all hold for the Flow to emit.
    #[serde(default)]
    pub filters: Vec<FlowFilter>,
    /// What the Flow emits. At least one entry is required.
    pub emit: Vec<FlowEmit>,
}

fn default_enabled() -> bool {
    true
}

impl FlowConfig {
    /// Creates an enabled Flow with no description and no filters.
    pub fn new(id: impl Into<String>, trigger: FlowTrigger, emit: Vec<FlowEmit>) -> Self {
        Self {
            id: id.into(),
            enabled: true,
            description: None,
            trigger,
            filters: Vec::new(),
            emit,
        }
    }

    /// Validates every field, including TOML representability of the JSON-typed fields.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_id(&self.id)?;
        if let Some(description) = &self.description {
            if description.chars().count() > MAX_DESCRIPTION_LEN {
                return Err(ConfigError::Validation(format!(
                    "flow '{}' description must be at most {MAX_DESCRIPTION_LEN} characters",
                    safe_echo(&self.id)
                )));
            }
        }
        PathGlob::new(&self.trigger.path_glob).map_err(|err| {
            ConfigError::Validation(format!(
                "flow '{}' trigger.path_glob is invalid: {}",
                safe_echo(&self.id),
                safe_detail(&err)
            ))
        })?;
        SchemaName::parse(&self.trigger.schema).map_err(|err| {
            ConfigError::Validation(format!(
                "flow '{}' trigger.schema is invalid: {}",
                safe_echo(&self.id),
                safe_detail(&err)
            ))
        })?;

        if self.filters.len() > MAX_FILTERS_PER_FLOW {
            return Err(ConfigError::Validation(format!(
                "flow '{}' has {} filters, the maximum is {MAX_FILTERS_PER_FLOW}",
                safe_echo(&self.id),
                self.filters.len()
            )));
        }
        for (index, filter) in self.filters.iter().enumerate() {
            let at = format!("flow.filters[{index}]");
            if !FILTER_OPS.contains(&filter.op.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "{at}.op '{}' is not one of the supported filter ops",
                    safe_echo(&filter.op)
                )));
            }
            if filter.pointer.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "{at}.pointer must not be empty"
                )));
            }
            if filter.pointer.chars().count() > MAX_POINTER_LEN {
                return Err(ConfigError::Validation(format!(
                    "{at}.pointer must be at most {MAX_POINTER_LEN} characters"
                )));
            }
            if !filter
                .pointer
                .chars()
                .next()
                .is_some_and(|c| c == '/' || c.is_ascii_alphabetic())
            {
                return Err(ConfigError::Validation(format!(
                    "{at}.pointer must start with '/' or a letter"
                )));
            }
            if filter.op != "field_exists" && filter.value.is_none() {
                return Err(ConfigError::Validation(format!(
                    "{at}.value is required for op '{}'",
                    safe_echo(&filter.op)
                )));
            }
            if let Some(value) = &filter.value {
                check_toml_representable(value, &format!("{at}.value"), 0)?;
            }
        }

        if self.emit.is_empty() {
            return Err(ConfigError::Validation(format!(
                "flow '{}' must declare at least one emit",
                safe_echo(&self.id)
            )));
        }
        if self.emit.len() > MAX_EMITS_PER_FLOW {
            return Err(ConfigError::Validation(format!(
                "flow '{}' has {} emits, the maximum is {MAX_EMITS_PER_FLOW}",
                safe_echo(&self.id),
                self.emit.len()
            )));
        }
        for (index, emit) in self.emit.iter().enumerate() {
            let at = format!("flow.emit[{index}]");
            Path::new(&emit.target_path).map_err(|err| {
                ConfigError::Validation(format!(
                    "{at}.target_path is invalid: {}",
                    safe_detail(&err)
                ))
            })?;
            SchemaName::parse(&emit.schema).map_err(|err| {
                ConfigError::Validation(format!("{at}.schema is invalid: {}", safe_detail(&err)))
            })?;
            if let Some(deadline) = emit.deadline_ms {
                if !(MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(&deadline) {
                    return Err(ConfigError::Validation(format!(
                        "{at}.deadline_ms must be within {MIN_DEADLINE_MS}..={MAX_DEADLINE_MS}"
                    )));
                }
            }
            if let Some(payload) = &emit.payload {
                if !payload.is_object() {
                    return Err(ConfigError::Validation(format!(
                        "{at}.payload must be a JSON object so it can be written as a TOML table"
                    )));
                }
                check_toml_representable(payload, &format!("{at}.payload"), 0)?;
            }
        }

        scan_model(self, "flow")
    }
}

/// The filter operations a [`FlowFilter`] may use.
pub const FILTER_OPS: &[&str] = &[
    "field_equals",
    "field_not_equals",
    "field_exists",
    "greater_than",
    "greater_or_equal",
    "less_than",
    "less_or_equal",
    "contains",
];

// ---------------------------------------------------------------------------
// Ids
// ---------------------------------------------------------------------------

/// Validates an id slug.
///
/// Rules: 1..=[`MAX_ID_LEN`] bytes, ASCII only, first character `[a-z0-9]`, remaining
/// characters `[a-z0-9_-]`, and not one of [`RESERVED_IDS`].
///
/// An input that looks like an attempt to escape the configuration root — anything
/// containing `/`, `\`, `..` or a NUL byte, an absolute path, or a leading `.` — is
/// rejected with [`ConfigError::PathTraversal`] instead of [`ConfigError::InvalidId`].
pub fn validate_id(id: &str) -> Result<(), ConfigError> {
    if id.contains('\0') {
        return Err(ConfigError::PathTraversal {
            id: safe_echo(id),
            reason: "contains a NUL byte".to_string(),
        });
    }
    if id.starts_with('/') {
        return Err(ConfigError::PathTraversal {
            id: safe_echo(id),
            reason: "is an absolute path".to_string(),
        });
    }
    if id.contains('/') {
        return Err(ConfigError::PathTraversal {
            id: safe_echo(id),
            reason: "contains a path separator '/'".to_string(),
        });
    }
    if id.contains('\\') {
        return Err(ConfigError::PathTraversal {
            id: safe_echo(id),
            reason: "contains a backslash".to_string(),
        });
    }
    if id.contains("..") {
        return Err(ConfigError::PathTraversal {
            id: safe_echo(id),
            reason: "contains '..'".to_string(),
        });
    }
    if id.starts_with('.') {
        return Err(ConfigError::PathTraversal {
            id: safe_echo(id),
            reason: "starts with '.'".to_string(),
        });
    }
    if id.is_empty() {
        return Err(ConfigError::InvalidId {
            id: String::new(),
            reason: "must not be empty".to_string(),
        });
    }
    if id.len() > MAX_ID_LEN {
        return Err(ConfigError::InvalidId {
            id: safe_echo(id),
            reason: format!("must be at most {MAX_ID_LEN} characters"),
        });
    }
    if !id.is_ascii() {
        return Err(ConfigError::InvalidId {
            id: safe_echo(id),
            reason: "must be ASCII".to_string(),
        });
    }
    let mut chars = id.chars();
    let first = chars.next().unwrap_or_default();
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(ConfigError::InvalidId {
            id: safe_echo(id),
            reason: "must start with a lowercase letter or a digit".to_string(),
        });
    }
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
            return Err(ConfigError::InvalidId {
                id: safe_echo(id),
                reason: "may only contain lowercase letters, digits, '_' and '-'".to_string(),
            });
        }
    }
    if RESERVED_IDS.contains(&id) {
        return Err(ConfigError::InvalidId {
            id: safe_echo(id),
            reason: "is reserved by the configuration layout".to_string(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared field validation
// ---------------------------------------------------------------------------

fn validate_name(name: &str, what: &str) -> Result<(), ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::Validation(format!("{what} must not be empty")));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(ConfigError::Validation(format!(
            "{what} must be at most {MAX_NAME_LEN} characters"
        )));
    }
    Ok(())
}

fn validate_time_zone(time_zone: &str, what: &str) -> Result<(), ConfigError> {
    let len = time_zone.chars().count();
    if len == 0 || len > MAX_TIME_ZONE_LEN {
        return Err(ConfigError::Validation(format!(
            "{what} must be 1..={MAX_TIME_ZONE_LEN} characters"
        )));
    }
    if !time_zone
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-' | '.' | '/' | ':'))
    {
        return Err(ConfigError::Validation(format!(
            "{what} may only contain characters from [A-Za-z0-9_+-./:]"
        )));
    }
    Ok(())
}

fn prefix_error(err: ConfigError, prefix: &str) -> ConfigError {
    match err {
        ConfigError::Validation(message) => ConfigError::Validation(format!("{prefix}: {message}")),
        other => other,
    }
}

/// Renders a value for an error message, redacting anything that looks like a credential
/// so that a rejected secret can never be echoed back.
fn safe_echo(value: &str) -> String {
    if looks_like_secret_value(value) {
        return "<redacted>".to_string();
    }
    if value.chars().count() > MAX_ID_LEN {
        let truncated: String = value.chars().take(MAX_ID_LEN).collect();
        return format!("{truncated}...");
    }
    value.to_string()
}

/// Renders a detail message that came from another crate for an error message.
///
/// Core errors such as `invalid path '{path}'` echo the input they rejected, so the
/// rendered text is itself checked and replaced wholesale when it looks like a credential.
fn safe_detail(detail: &impl std::fmt::Display) -> String {
    let text = detail.to_string();
    if looks_like_secret_value(&text) {
        return "<redacted>".to_string();
    }
    text
}

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Rejects JSON that TOML cannot represent losslessly.
fn check_toml_representable(
    value: &serde_json::Value,
    path: &str,
    depth: usize,
) -> Result<(), ConfigError> {
    if depth > MAX_SECRET_SCAN_DEPTH {
        return Err(ConfigError::TooLarge(format!(
            "'{path}' is nested deeper than {MAX_SECRET_SCAN_DEPTH} levels"
        )));
    }
    match value {
        serde_json::Value::Null => Err(ConfigError::Validation(format!(
            "{path} is null, which TOML cannot represent"
        ))),
        serde_json::Value::Bool(_) | serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Number(number) => {
            if number.as_i64().is_some() {
                return Ok(());
            }
            if let Some(unsigned) = number.as_u64() {
                if unsigned <= i64::MAX as u64 {
                    return Ok(());
                }
                return Err(ConfigError::Validation(format!(
                    "{path} is an integer larger than a signed 64-bit TOML integer"
                )));
            }
            match number.as_f64() {
                Some(float) if float.is_finite() => Ok(()),
                _ => Err(ConfigError::Validation(format!(
                    "{path} is not a finite number"
                ))),
            }
        }
        serde_json::Value::Array(items) => {
            let mut kind: Option<&'static str> = None;
            for (index, item) in items.iter().enumerate() {
                let item_kind = json_kind(item);
                match kind {
                    None => kind = Some(item_kind),
                    Some(expected) if expected != item_kind => {
                        return Err(ConfigError::Validation(format!(
                            "{path} mixes array element types ({expected} and {item_kind})"
                        )));
                    }
                    Some(_) => {}
                }
                check_toml_representable(item, &format!("{path}[{index}]"), depth + 1)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                let safe_key = safe_key_component(key);
                let child = if path.is_empty() {
                    safe_key
                } else {
                    format!("{path}.{safe_key}")
                };
                check_toml_representable(item, &child, depth + 1)?;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Secret references
// ---------------------------------------------------------------------------

/// Opening delimiter of an environment or template reference.
const ENV_REFERENCE_PREFIX: &str = "${";
/// Prefix of a vault reference.
const SECRET_URI_PREFIX: &str = "secret://";
/// Longest environment-variable name accepted inside `${...}`.
const MAX_ENV_NAME_LEN: usize = 64;
/// Longest template expression accepted inside `${...}`.
const MAX_TEMPLATE_NAME_LEN: usize = 128;
/// Most dot-separated segments a template expression may have.
const MAX_TEMPLATE_SEGMENTS: usize = 8;
/// Fewest dot-separated segments a template expression must have.
///
/// A single segment is only a reference when it is an environment-variable name, so a
/// pasted credential such as `${Hunter2pass}` or `${a1b2c3d4e5f6g7h8}` can no longer hide
/// behind the template grammar.
const MIN_TEMPLATE_SEGMENTS: usize = 2;
/// Longest single segment of a template expression.
const MAX_TEMPLATE_SEGMENT_LEN: usize = 64;
/// Longest name accepted after `secret://`.
const MAX_SECRET_URI_NAME_LEN: usize = 48;

/// True for `^[A-Z_][A-Z0-9_]{0,63}$`.
fn is_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENV_NAME_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// True for `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.
fn is_template_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TEMPLATE_SEGMENT_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// True for 2..=8 dot-separated segments, at most 128 characters in total.
///
/// One segment is deliberately not enough: it would make every mixed-case word a
/// reference. A single-segment name is only accepted by [`is_env_name`].
fn is_template_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_TEMPLATE_NAME_LEN {
        return false;
    }
    let mut segments = 0usize;
    for segment in name.split('.') {
        segments += 1;
        if segments > MAX_TEMPLATE_SEGMENTS || !is_template_segment(segment) {
            return false;
        }
    }
    segments >= MIN_TEMPLATE_SEGMENTS
}

/// True for a byte that may appear after `secret://`.
fn is_secret_uri_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'/' | b'-')
}

/// True for `^[a-z0-9][a-z0-9._/-]{0,47}$`, with no `..` and no trailing `/`.
fn is_secret_uri_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SECRET_URI_NAME_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !bytes[1..].iter().copied().all(is_secret_uri_byte) {
        return false;
    }
    !name.contains("..") && !name.ends_with('/')
}

/// True for a character that may legitimately follow a `secret://name` reference.
///
/// A raw credential pasted after `secret://` stops the name run at a character that is
/// not a boundary (an upper-case letter, say), which is what makes it detectable.
fn is_reference_terminator(c: char) -> bool {
    c.is_whitespace() || is_token_separator(c)
}

/// Largest index not greater than `index` that is a character boundary of `s`.
fn char_boundary_at_or_before(s: &str, index: usize) -> usize {
    let mut index = index.min(s.len());
    while !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// If `text` starts with a well-formed `${ENV_NAME}` or `${a.b.c}` reference whose name is
/// not itself a credential, returns what follows it.
///
/// The search for the closing brace is bounded by [`MAX_TEMPLATE_NAME_LEN`], so this is
/// constant work per call.
fn take_env_reference(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(ENV_REFERENCE_PREFIX)?;
    let window_end =
        char_boundary_at_or_before(text, ENV_REFERENCE_PREFIX.len() + MAX_TEMPLATE_NAME_LEN + 1);
    let close = text[ENV_REFERENCE_PREFIX.len()..window_end].find('}')?;
    let name = &rest[..close];
    if !(is_env_name(name) || is_template_name(name)) {
        return None;
    }
    if !reference_name_is_clean(name) {
        return None;
    }
    Some(&rest[close + 1..])
}

/// If `text` starts with a well-formed `secret://name` reference whose name is not itself a
/// credential, returns what follows it.
fn take_secret_uri(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(SECRET_URI_PREFIX)?;
    let mut len = 0usize;
    for byte in rest.bytes() {
        if !is_secret_uri_byte(byte) {
            break;
        }
        len += 1;
        if len > MAX_SECRET_URI_NAME_LEN {
            return None;
        }
    }
    let name = &rest[..len];
    if !is_secret_uri_name(name) || !reference_name_is_clean(name) {
        return None;
    }
    match rest[len..].chars().next() {
        Some(next) if !is_reference_terminator(next) => None,
        _ => Some(&rest[len..]),
    }
}

/// Returns `true` when the whole string is exactly a well-formed reference.
///
/// Accepted shapes are `${ENV_VAR_NAME}` (upper case), a `${a.b.c}` template expression of
/// two to eight dot-separated segments, and `secret://name`. A reference whose name itself
/// looks like a pasted credential is not a reference, and neither is a single lower- or
/// mixed-case segment inside `${...}`.
pub fn is_secret_reference(s: &str) -> bool {
    take_env_reference(s) == Some("") || take_secret_uri(s) == Some("")
}

/// Removes every well-formed reference from `s`, leaving everything else untouched.
///
/// A reference is well-formed only when its grammar matches and its name does not look like
/// a credential. Anything that only looks like a reference — a `${` without a valid closing
/// `}` and name, a `secret://` with an invalid name, or a reference wrapping a raw token —
/// is left in place, so the caller can see it and reject it.
///
/// The scan is single-pass and linear in the length of `s`.
pub fn strip_secret_references(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut index = 0usize;
    while index < s.len() {
        let rest = &s[index..];
        if let Some(after) = take_env_reference(rest) {
            index = s.len() - after.len();
            continue;
        }
        if let Some(after) = take_secret_uri(rest) {
            index = s.len() - after.len();
            continue;
        }
        match rest.chars().next() {
            Some(c) => {
                out.push(c);
                index += c.len_utf8();
            }
            None => break,
        }
    }
    out
}

/// Characters that may separate the parts of a credential pasted into a reference name.
const REFERENCE_NAME_SEPARATORS: [char; 4] = ['.', '/', '-', '_'];

/// Returns `true` when a reference name could itself be a pasted credential.
///
/// The whole name, every segment between `.`, `/`, `-` and `_`, and the name with all of
/// those separators removed are all checked, so neither `secret://ghp_…`, `${sk_live_…}`
/// nor a credential deliberately split across separators — `${_<31 hex>._<31 hex>}`,
/// `secret://<24 base36>.<23 base36>` — can smuggle a token through the reference syntax.
fn reference_name_is_clean(name: &str) -> bool {
    if looks_like_raw_credential(name) {
        return false;
    }
    if name
        .split(REFERENCE_NAME_SEPARATORS)
        .any(looks_like_raw_credential)
    {
        return false;
    }
    let joined: String = name
        .chars()
        .filter(|c| !REFERENCE_NAME_SEPARATORS.contains(c))
        .collect();
    !joined.is_empty() && !looks_like_raw_credential(&joined)
}

// ---------------------------------------------------------------------------
// Secret key names
// ---------------------------------------------------------------------------

/// Words that mark a key as holding a secret. Matched against whole words of a key.
const SECRET_KEY_WORDS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "credentials",
    "bearer",
    "authorization",
    "auth",
    "clientsecret",
    "pat",
    "sshkey",
    "signature",
    "cookie",
    "session",
    "psk",
    "passphrase",
    "pwd",
    "pin",
    "otp",
    "seed",
    "dsn",
];

/// Fragments that mark a key as holding a secret when they appear anywhere in the key
/// with separators removed. The shortest words (`pat`, `auth`, `pin`, `pwd`, `otp`, `seed`,
/// `dsn`, `psk`) are deliberately absent here because they are substrings of ordinary words
/// such as `path` and `author`; they are still matched as whole words by
/// [`SECRET_KEY_WORDS`].
const SECRET_KEY_FRAGMENTS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "credentials",
    "bearer",
    "authorization",
    "clientsecret",
    "sshkey",
    "signature",
    "cookie",
    "session",
    "networkkey",
    "localkey",
    "encryptionkey",
    "appkey",
    "masterkey",
    "secretkey",
    "signingkey",
];

/// The one key that is a secret word on its own: `key`, in any capitalisation.
///
/// Only the whole key counts, so `key_press` and `keypad` stay ordinary.
const SECRET_KEY_EXACT: &str = "key";

/// Keys that are never treated as secret, however they are spelled.
///
/// They are compared against the normalised key (lower case, separators removed), so
/// `maxTokens`, `max-tokens` and `MAX_TOKENS` are all covered. The value rules still
/// apply to their values.
const SECRET_KEY_ALLOWLIST: &[&str] = &[
    "maxtokens",
    "tokensperminute",
    "tokencount",
    "tokenlimit",
    "tokenbudget",
    "sessionduration",
    "sessiontimeout",
    "sessioncount",
    "timesignature",
    "cookiebanner",
    "cookieconsent",
    "passwordrequired",
    "passwordpolicy",
    "authrequired",
    "authmode",
    "authmethod",
    "authtype",
    "auth",
    "keypress",
    "keycode",
    "keypad",
];

/// Splits a key into lowercase words on `_`, `-`, `.`, `/`, whitespace and camelCase
/// boundaries.
fn split_key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    for (index, c) in chars.iter().enumerate() {
        if c.is_whitespace() || matches!(c, '_' | '-' | '.' | '/') {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        let previous = if index == 0 {
            None
        } else {
            Some(chars[index - 1])
        };
        let next = chars.get(index + 1).copied();
        let starts_word = c.is_ascii_uppercase()
            && !current.is_empty()
            && (previous.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
                || (previous.is_some_and(|p| p.is_ascii_uppercase())
                    && next.is_some_and(|n| n.is_ascii_lowercase())));
        if starts_word {
            words.push(std::mem::take(&mut current));
        }
        current.push(c.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Returns `true` when the key name implies that its value is a secret, in which case the
/// value must be a full reference, whatever its type.
///
/// Three things are never secret keys: a key that starts with `/` (a path-keyed map such
/// as `friendly_names`), a key in [`SECRET_KEY_ALLOWLIST`], and a key with no words at all.
pub fn looks_like_secret_key(key: &str) -> bool {
    if key.starts_with('/') {
        return false;
    }
    let words = split_key_words(key);
    if words.is_empty() {
        return false;
    }
    let joined = words.concat();
    if SECRET_KEY_ALLOWLIST.contains(&joined.as_str()) {
        return false;
    }
    if joined == SECRET_KEY_EXACT {
        return true;
    }
    if words
        .iter()
        .any(|word| SECRET_KEY_WORDS.contains(&word.as_str()))
    {
        return true;
    }
    SECRET_KEY_FRAGMENTS
        .iter()
        .any(|fragment| joined.contains(fragment))
}

// ---------------------------------------------------------------------------
// Secret values
// ---------------------------------------------------------------------------

/// Credential prefixes that are never acceptable in configuration.
const SECRET_VALUE_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "sk_test_",
    "pk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "AKIA",
    "ASIA",
    "AIza",
    "ya29.",
    "npm_",
    "glpat-",
    "dop_v1_",
    "sq0atp-",
];

/// Words that introduce a credential in an `Authorization` header, a URL query parameter
/// or similar.
const AUTH_SCHEME_WORDS: &[&str] = &[
    "bearer",
    "basic",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "secret_key",
    "signature",
];

/// Smallest length of the credential that must follow an auth scheme word.
const MIN_SCHEME_CREDENTIAL_LEN: usize = 16;

/// Smallest length of a token that a known credential prefix may introduce.
///
/// A prefix on its own is not a credential: `AKIA`, `sk-lights` and a home called
/// `ASIA HQ` are ordinary configuration.
const MIN_PREFIX_TOKEN_LEN: usize = 12;

/// Smallest length of an opaque alphanumeric blob treated as a raw key.
const MIN_OPAQUE_BLOB_LEN: usize = 32;

/// Most separators an opaque blob may carry before it is treated as prose or an id.
const MAX_OPAQUE_BLOB_SEPARATORS: usize = 2;

fn is_base64url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
}

fn is_base64_blob_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
}

/// Shannon entropy in bits per character.
fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    let mut total = 0u32;
    for byte in s.bytes() {
        counts[byte as usize] = counts[byte as usize].saturating_add(1);
        total = total.saturating_add(1);
    }
    if total == 0 {
        return 0.0;
    }
    let mut entropy = 0.0f64;
    for count in counts.iter().copied().filter(|count| *count > 0) {
        let probability = f64::from(count) / f64::from(total);
        entropy -= probability * probability.log2();
    }
    entropy
}

fn looks_like_jwt(candidate: &str) -> bool {
    if !candidate.starts_with("eyJ") {
        return false;
    }
    let segments: Vec<&str> = candidate.split('.').collect();
    if segments.len() == 3 {
        return segments
            .iter()
            .all(|segment| !segment.is_empty() && segment.chars().all(is_base64url_char));
    }
    candidate.len() >= 20 && candidate.chars().all(is_base64url_char)
}

/// Detects `scheme://user:password@host`.
fn has_url_credentials(candidate: &str) -> bool {
    match url_credentials_regex() {
        Some(regex) => regex.is_match(candidate),
        None => has_url_credentials_manual(candidate),
    }
}

fn url_credentials_regex() -> Option<&'static Regex> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/?#@]+:[^\s/?#@]+@").ok())
        .as_ref()
}

/// Hand-rolled equivalent of [`url_credentials_regex`], used only if the pattern ever
/// fails to compile.
fn has_url_credentials_manual(candidate: &str) -> bool {
    let mut search = candidate;
    while let Some(index) = search.find("://") {
        let before = &search[..index];
        let after = &search[index + 3..];
        let scheme_start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
            .map(|position| position + 1)
            .unwrap_or(0);
        let scheme = &before[scheme_start..];
        let scheme_ok = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if scheme_ok {
            let end = after
                .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
                .unwrap_or(after.len());
            let authority = &after[..end];
            if let Some(at) = authority.rfind('@') {
                let userinfo = &authority[..at];
                if let Some((user, password)) = userinfo.split_once(':') {
                    if !user.is_empty() && !password.is_empty() {
                        return true;
                    }
                }
            }
        }
        search = after;
    }
    false
}

fn is_high_entropy_token(candidate: &str) -> bool {
    if candidate.chars().count() < 32 {
        return false;
    }
    if candidate.chars().any(char::is_whitespace) {
        return false;
    }
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    for c in candidate.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        }
    }
    if !(lower && upper && digit) {
        return false;
    }
    shannon_entropy(candidate) >= 4.2
}

fn is_long_hex_blob(candidate: &str) -> bool {
    if is_ipv6_address(candidate) {
        return false;
    }
    if candidate.chars().count() < 32 {
        return false;
    }
    if !candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let has_letter = candidate.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = candidate.chars().any(|c| c.is_ascii_digit());
    has_letter && has_digit
}

/// True for an IPv6 address shape: eight colon-separated groups of one to four hex
/// digits, or anything carrying the `::` compression marker.
///
/// A full address holds exactly 32 hex digits, which is precisely what the hex rules look
/// for, so without this exemption every uncompressed address would read as a raw key.
fn is_ipv6_address(candidate: &str) -> bool {
    if candidate.contains("::") {
        return true;
    }
    let mut groups = 0usize;
    for group in candidate.split(':') {
        groups += 1;
        if groups > 8 {
            return false;
        }
        if group.is_empty() || group.len() > 4 || !group.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
    }
    groups == 8
}

/// Detects hex written with separators, such as `0x…` or `aa:bb:cc:…`.
fn is_hex_with_separators(candidate: &str) -> bool {
    if is_ipv6_address(candidate) {
        return false;
    }
    let body = candidate
        .strip_prefix("0x")
        .or_else(|| candidate.strip_prefix("0X"))
        .unwrap_or(candidate);
    let mut hex_digits = 0usize;
    let mut has_letter = false;
    let mut has_digit = false;
    for c in body.chars() {
        if c == ':' || c == '-' {
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return false;
        }
        hex_digits += 1;
        if c.is_ascii_alphabetic() {
            has_letter = true;
        } else {
            has_digit = true;
        }
    }
    hex_digits >= 32 && has_letter && has_digit
}

fn is_long_base64_blob(candidate: &str) -> bool {
    if candidate.chars().count() < 40 {
        return false;
    }
    if !candidate.chars().all(is_base64_blob_char) {
        return false;
    }
    let has_letter = candidate.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = candidate.chars().any(|c| c.is_ascii_digit());
    if !(has_letter && has_digit) {
        return false;
    }
    shannon_entropy(candidate) >= 4.5
}

/// True for a run of at least 32 alphanumerics holding both a letter and a digit.
fn is_alnum_blob(candidate: &str) -> bool {
    if candidate.len() < MIN_OPAQUE_BLOB_LEN {
        return false;
    }
    if !candidate.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let has_letter = candidate.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = candidate.chars().any(|c| c.is_ascii_digit());
    has_letter && has_digit
}

/// Detects an opaque key blob, with or without a short label such as `key-`.
///
/// Separators are only removed when there are at most two of them, so kebab-case ids
/// (`evening-lights-routine-2026`) stay ordinary while `key-<32 alnum>` does not.
fn is_opaque_alnum_blob(candidate: &str) -> bool {
    if is_alnum_blob(candidate) {
        return true;
    }
    let separators = candidate
        .chars()
        .filter(|c| matches!(c, '-' | ':' | '_'))
        .count();
    if separators == 0 || separators > MAX_OPAQUE_BLOB_SEPARATORS {
        return false;
    }
    let core: String = candidate
        .chars()
        .filter(|c| !matches!(c, '-' | ':' | '_'))
        .collect();
    is_alnum_blob(&core)
}

/// True for a token that starts with a known credential prefix and is long enough to be
/// one. See [`MIN_PREFIX_TOKEN_LEN`].
fn has_credential_prefix(candidate: &str) -> bool {
    candidate.len() >= MIN_PREFIX_TOKEN_LEN
        && SECRET_VALUE_PREFIXES
            .iter()
            .any(|prefix| candidate.starts_with(prefix))
}

/// The credential heuristics that apply to a reference name: prefixes, JWT, hex, base64
/// and entropy. Path and UUID exemptions are deliberately not applied, because a reference
/// name has no business carrying either.
fn looks_like_raw_credential(candidate: &str) -> bool {
    if candidate.is_empty() {
        return false;
    }
    has_credential_prefix(candidate)
        || looks_like_jwt(candidate)
        || is_long_hex_blob(candidate)
        || is_hex_with_separators(candidate)
        || is_long_base64_blob(candidate)
        || is_high_entropy_token(candidate)
        || is_opaque_alnum_blob(candidate)
}

/// True for a character that separates tokens.
fn is_token_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '=' | ':'
                | '?'
                | '&'
                | '"'
                | '\''
                | '('
                | ')'
                | ','
                | ';'
                | '<'
                | '>'
                | '['
                | ']'
                | '{'
                | '}'
                | '|'
                | '`'
                | '\\'
        )
}

/// Trims the punctuation that commonly wraps a token inside prose or markup.
fn trim_token(token: &str) -> &str {
    token.trim_matches(|c| {
        matches!(
            c,
            '.' | '_' | '-' | '"' | '\'' | '`' | '\u{201C}' | '\u{201D}' | '\u{2018}' | '\u{2019}'
        )
    })
}

/// True for a Totem schema name, `family@major`.
fn is_schema_name(token: &str) -> bool {
    let Some((family, major)) = token.rsplit_once('@') else {
        return false;
    };
    if major.is_empty() || !major.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let mut chars = family.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// True for a path, a URL or a schema name. These carry identifiers, not credentials, so
/// the entropy, hex and base64 rules would only produce false positives.
fn is_path_like(token: &str) -> bool {
    token.starts_with('/') || token.contains("://") || is_schema_name(token)
}

/// True for the 8-4-4-4-12 hexadecimal UUID shape.
fn is_uuid(token: &str) -> bool {
    const SEGMENT_LENGTHS: [usize; 5] = [8, 4, 4, 4, 12];
    let mut segments = token.split('-');
    for expected in SEGMENT_LENGTHS {
        let Some(segment) = segments.next() else {
            return false;
        };
        if segment.len() != expected || !segment.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
    }
    segments.next().is_none()
}

/// True for a token that could be the credential after an auth scheme word.
///
/// A path or URL is never the credential — `Basic /things/kitchen/light` and
/// `Bearer /things/hall/lamp` are ordinary configuration — so a follower that starts with
/// `/` or carries `://` is excluded, and `/` is not part of the credential alphabet.
fn is_credential_shaped(token: &str) -> bool {
    if token.len() < MIN_SCHEME_CREDENTIAL_LEN {
        return false;
    }
    if token.starts_with('/') || token.contains("://") {
        return false;
    }
    token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+' | '=' | '-'))
}

/// Applies every single-token rule.
///
/// `from_path_chunk` says the token was carved out of a URL or path; such a token still
/// gets the specific shapes (prefix, JWT, hex, base64) but not the noisy entropy rules.
fn token_is_secret(token: &str, from_path_chunk: bool) -> bool {
    if has_credential_prefix(trim_token(token)) {
        return true;
    }
    let path_like = is_path_like(token);
    if path_like || from_path_chunk {
        for segment in token.split('/') {
            if has_credential_prefix(trim_token(segment)) {
                return true;
            }
        }
    }
    if path_like || is_uuid(token) {
        return false;
    }
    if looks_like_jwt(token)
        || is_long_hex_blob(token)
        || is_hex_with_separators(token)
        || is_long_base64_blob(token)
    {
        return true;
    }
    if from_path_chunk {
        return false;
    }
    is_high_entropy_token(token) || is_opaque_alnum_blob(token)
}

/// Applies the rules that need neighbouring tokens: an auth scheme word followed by a
/// credential, and an `Authorization` header carrying one.
fn token_sequence_is_secret(tokens: &[&str]) -> bool {
    let mut saw_authorization = false;
    for (index, token) in tokens.iter().enumerate() {
        let lower = token.to_ascii_lowercase();
        if lower == "authorization" {
            saw_authorization = true;
            continue;
        }
        if !AUTH_SCHEME_WORDS.contains(&lower.as_str()) {
            continue;
        }
        if saw_authorization {
            return true;
        }
        if tokens
            .get(index + 1)
            .is_some_and(|next| is_credential_shaped(next))
        {
            return true;
        }
    }
    false
}

/// Applies the full single-value rule set to every piece of a URL query string.
fn query_is_secret(query: &str) -> bool {
    query
        .split(['&', '='])
        .filter(|piece| !piece.is_empty())
        .any(query_value_is_secret)
}

/// The rules applied to one URL query value: credential prefix, JWT, hex with and without
/// separators, base64, entropy and opaque blobs.
///
/// A query string is the classic place to paste a token, so the path-like exemption that
/// keeps Thing paths and URLs ordinary does not apply here. Only the UUID shape stays
/// exempt, because a UUID is an identifier rather than a credential.
fn query_value_is_secret(value: &str) -> bool {
    if is_uuid(value) {
        return false;
    }
    has_credential_prefix(value)
        || looks_like_jwt(value)
        || is_long_hex_blob(value)
        || is_hex_with_separators(value)
        || is_long_base64_blob(value)
        || is_high_entropy_token(value)
        || is_opaque_alnum_blob(value)
}

/// Returns `true` when the string looks like a raw credential.
///
/// Well-formed references are removed first; what remains is scanned token by token, so a
/// credential inside a sentence or an `Authorization` header is found as readily as a bare
/// one, and every value of a URL query string gets the full rule set. A malformed
/// reference (a `${` with no valid closing `}` and name, or a `secret://` with an invalid
/// name) is itself treated as a secret, so it can never be silently ignored.
///
/// This is a paste guard, not a secret detector: it recognises the shapes credentials are
/// usually pasted in and stays quiet about everything else.
pub fn looks_like_secret_value(s: &str) -> bool {
    let stripped = strip_secret_references(s);
    if stripped.contains(ENV_REFERENCE_PREFIX) || stripped.contains(SECRET_URI_PREFIX) {
        return true;
    }
    if stripped.contains("-----BEGIN") && stripped.contains("PRIVATE KEY") {
        return true;
    }
    if has_url_credentials(&stripped) {
        return true;
    }
    let mut tokens: Vec<&str> = Vec::new();
    for chunk in stripped.split_whitespace() {
        // A query string is where credentials are pasted, so its values get every rule,
        // including the ones that are skipped for the path-like parts of a URL.
        if let Some(index) = chunk.find('?') {
            if query_is_secret(&chunk[index + 1..]) {
                return true;
            }
        }
        // A chunk is the whole whitespace-delimited run, so rules that must survive the
        // token separators (`:` in `aa:bb:…`, `=` in base64 padding) are applied here.
        let chunk_is_path = is_path_like(chunk) || is_uuid(chunk);
        if !chunk_is_path
            && (is_hex_with_separators(chunk)
                || is_long_hex_blob(chunk)
                || is_long_base64_blob(chunk)
                || is_high_entropy_token(chunk))
        {
            return true;
        }
        for token in chunk.split(is_token_separator) {
            if token.is_empty() {
                continue;
            }
            tokens.push(token);
            if token_is_secret(token, chunk_is_path) {
                return true;
            }
        }
    }
    token_sequence_is_secret(&tokens)
}

// ---------------------------------------------------------------------------
// Secret scanning
// ---------------------------------------------------------------------------

/// Stand-in used in a key path for a key that itself looks like a credential.
const REDACTED_KEY: &str = "<redacted key>";

/// Fewest elements an array of byte values must hold to be treated as a raw key.
const MIN_KEY_BYTE_ARRAY_LEN: usize = 16;

/// Fewest distinct values an array of byte values must hold to be treated as a raw key.
const MIN_KEY_BYTE_DISTINCT: usize = 8;

/// Lowest Shannon entropy, in bits per byte value, of an array treated as a raw key.
const MIN_KEY_BYTE_ENTROPY_BITS: f64 = 2.5;

/// Shortest concatenation of array elements that the blob rules are applied to.
///
/// Shorter concatenations are ordinary data — six scene names or six hex colours run to
/// 36 characters — so only a credential prefix or a JWT is enough on its own.
const MIN_SPLIT_CONCAT_LEN: usize = 40;

const REASON_KEY_CREDENTIAL: &str = "key name looks like a raw credential";
const REASON_KEY_NEEDS_REFERENCE: &str =
    "key name implies a secret but value is not a ${ENV_VAR} or secret:// reference";
const REASON_VALUE_TOKEN: &str = "value looks like a raw API token";
const REASON_BYTE_ARRAY: &str = "array of byte values looks like a raw key";
const REASON_SPLIT_KEY: &str = "value looks like a raw credential split across array elements";

fn join_key_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

fn index_key_path(parent: &str, index: usize) -> String {
    format!("{parent}[{index}]")
}

fn display_path(path: &str) -> String {
    if path.is_empty() {
        "(root)".to_string()
    } else {
        path.to_string()
    }
}

fn secret_error(path: &str, reason: &str) -> ConfigError {
    ConfigError::SecretRejected {
        key_path: display_path(path),
        reason: reason.to_string(),
    }
}

fn depth_error(path: &str) -> ConfigError {
    ConfigError::TooLarge(format!(
        "'{}' is nested deeper than {MAX_SECRET_SCAN_DEPTH} levels",
        display_path(path)
    ))
}

/// Renders a key for use inside a key path, redacting one that looks like a credential.
fn safe_key_component(key: &str) -> String {
    if looks_like_secret_value(key) {
        REDACTED_KEY.to_string()
    } else {
        key.to_string()
    }
}

/// Checks one JSON key/value pair and returns the key path to use for the value.
///
/// The key itself must not look like a credential — and when it does, the reported path
/// carries `<redacted key>` rather than the key — and a key whose name implies a secret
/// must carry a full reference as its value, whatever the value's JSON type: an array or
/// an object under `token` is as much a place to hide a credential as a string is.
fn json_key_path(
    key: &str,
    value: &serde_json::Value,
    parent: &str,
) -> Result<String, ConfigError> {
    let key_is_credential = looks_like_secret_value(key);
    let path = join_key_path(parent, if key_is_credential { REDACTED_KEY } else { key });
    if key_is_credential {
        return Err(secret_error(&path, REASON_KEY_CREDENTIAL));
    }
    if looks_like_secret_key(key) {
        let is_reference = match value {
            serde_json::Value::String(text) => is_secret_reference(text),
            _ => false,
        };
        if !is_reference {
            return Err(secret_error(&path, REASON_KEY_NEEDS_REFERENCE));
        }
    }
    Ok(path)
}

/// The [`json_key_path`] equivalent for a TOML table entry.
fn toml_key_path(key: &str, value: &toml::Value, parent: &str) -> Result<String, ConfigError> {
    let key_is_credential = looks_like_secret_value(key);
    let path = join_key_path(parent, if key_is_credential { REDACTED_KEY } else { key });
    if key_is_credential {
        return Err(secret_error(&path, REASON_KEY_CREDENTIAL));
    }
    if looks_like_secret_key(key) {
        let is_reference = match value {
            toml::Value::String(text) => is_secret_reference(text),
            _ => false,
        };
        if !is_reference {
            return Err(secret_error(&path, REASON_KEY_NEEDS_REFERENCE));
        }
    }
    Ok(path)
}

/// The byte value of a JSON number, when it is an integer within `0..=255`.
fn json_byte_value(number: &serde_json::Number) -> Option<u8> {
    number
        .as_u64()
        .and_then(|unsigned| u8::try_from(unsigned).ok())
        .or_else(|| number.as_i64().and_then(|signed| u8::try_from(signed).ok()))
}

/// Every element of `items` as a byte value, when there are enough of them and they all
/// are integers within `0..=255`.
fn json_byte_values(items: &[serde_json::Value]) -> Option<Vec<u8>> {
    if items.len() < MIN_KEY_BYTE_ARRAY_LEN {
        return None;
    }
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        match item {
            serde_json::Value::Number(number) => values.push(json_byte_value(number)?),
            _ => return None,
        }
    }
    Some(values)
}

/// The [`json_byte_values`] equivalent for a TOML array.
fn toml_byte_values(items: &[toml::Value]) -> Option<Vec<u8>> {
    if items.len() < MIN_KEY_BYTE_ARRAY_LEN {
        return None;
    }
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        match item {
            toml::Value::Integer(value) => values.push(u8::try_from(*value).ok()?),
            _ => return None,
        }
    }
    Some(values)
}

/// True for an array of byte values that looks like raw key material.
///
/// Sixteen or more integers in `0..=255` are also what a brightness curve, a colour ramp
/// or a schedule looks like, so a raw key is only recognised when the values are also
/// unordered, varied and unpredictable: not monotonic in either direction, at least
/// [`MIN_KEY_BYTE_DISTINCT`] distinct values, and at least
/// [`MIN_KEY_BYTE_ENTROPY_BITS`] bits of byte-value entropy.
fn looks_like_key_bytes(values: &[u8]) -> bool {
    if values.len() < MIN_KEY_BYTE_ARRAY_LEN {
        return false;
    }
    if values.windows(2).all(|pair| pair[0] <= pair[1])
        || values.windows(2).all(|pair| pair[0] >= pair[1])
    {
        return false;
    }
    let mut counts = [0u32; 256];
    for value in values {
        counts[*value as usize] = counts[*value as usize].saturating_add(1);
    }
    let mut distinct = 0usize;
    let mut entropy = 0.0f64;
    let total = f64::from(u32::try_from(values.len()).unwrap_or(u32::MAX));
    for count in counts.iter().copied().filter(|count| *count > 0) {
        distinct += 1;
        let probability = f64::from(count) / total;
        entropy -= probability * probability.log2();
    }
    distinct >= MIN_KEY_BYTE_DISTINCT && entropy >= MIN_KEY_BYTE_ENTROPY_BITS
}

/// True for the concatenation of array elements when it looks like one credential.
///
/// The blob rules only run on a concatenation of at least [`MIN_SPLIT_CONCAT_LEN`]
/// characters; a known credential prefix or a JWT is enough on its own, so a short token
/// split across two elements is still caught.
fn concatenation_is_secret(joined: &str) -> bool {
    if looks_like_jwt(joined) || has_credential_prefix(joined) {
        return true;
    }
    joined.len() >= MIN_SPLIT_CONCAT_LEN && looks_like_secret_value(joined)
}

fn joined_json_strings(items: &[serde_json::Value]) -> Option<String> {
    if items.len() < 2 {
        return None;
    }
    let mut joined = String::new();
    for item in items {
        match item {
            serde_json::Value::String(text) => joined.push_str(text),
            _ => return None,
        }
    }
    Some(joined)
}

fn joined_toml_strings(items: &[toml::Value]) -> Option<String> {
    if items.len() < 2 {
        return None;
    }
    let mut joined = String::new();
    for item in items {
        match item {
            toml::Value::String(text) => joined.push_str(text),
            _ => return None,
        }
    }
    Some(joined)
}

fn check_text(text: &str, path: &str) -> Result<(), ConfigError> {
    if looks_like_secret_value(text) {
        return Err(secret_error(path, REASON_VALUE_TOKEN));
    }
    Ok(())
}

fn scan_json_with_prefix(
    value: &serde_json::Value,
    prefix: &str,
    depth: usize,
) -> Result<(), ConfigError> {
    if depth > MAX_SECRET_SCAN_DEPTH {
        return Err(depth_error(prefix));
    }
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Ok(())
        }
        serde_json::Value::String(text) => check_text(text, prefix),
        serde_json::Value::Array(items) => {
            if json_byte_values(items).is_some_and(|values| looks_like_key_bytes(&values)) {
                return Err(secret_error(prefix, REASON_BYTE_ARRAY));
            }
            for (index, item) in items.iter().enumerate() {
                scan_json_with_prefix(item, &index_key_path(prefix, index), depth + 1)?;
            }
            if let Some(joined) = joined_json_strings(items) {
                if concatenation_is_secret(&joined) {
                    return Err(secret_error(prefix, REASON_SPLIT_KEY));
                }
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                let path = json_key_path(key, item, prefix)?;
                scan_json_with_prefix(item, &path, depth + 1)?;
            }
            Ok(())
        }
    }
}

/// Walks a whole JSON document — objects, arrays, keys **and** values — and rejects
/// plaintext secrets.
///
/// A key whose name implies a secret must carry a full reference as its value whatever the
/// value's JSON type: a string, an array, an object, a number or a boolean under `token`
/// is refused unless it is exactly a `${ENV_VAR}` or `secret://` reference.
///
/// Key paths in the error are dotted and bracketed, for example
/// `flow.emit[0].payload.token`; a key that itself looks like a credential appears as
/// `<redacted key>`. Recursion is capped at [`MAX_SECRET_SCAN_DEPTH`]; a deeper document is
/// rejected with [`ConfigError::TooLarge`] rather than walked.
pub fn scan_json_for_secrets(value: &serde_json::Value) -> Result<(), ConfigError> {
    scan_json_with_prefix(value, "", 0)
}

fn scan_toml_value(value: &toml::Value, prefix: &str, depth: usize) -> Result<(), ConfigError> {
    if depth > MAX_SECRET_SCAN_DEPTH {
        return Err(depth_error(prefix));
    }
    match value {
        toml::Value::Boolean(_) | toml::Value::Integer(_) | toml::Value::Float(_) => Ok(()),
        toml::Value::String(text) => check_text(text, prefix),
        toml::Value::Datetime(datetime) => check_text(&datetime.to_string(), prefix),
        toml::Value::Array(items) => {
            if toml_byte_values(items).is_some_and(|values| looks_like_key_bytes(&values)) {
                return Err(secret_error(prefix, REASON_BYTE_ARRAY));
            }
            for (index, item) in items.iter().enumerate() {
                scan_toml_value(item, &index_key_path(prefix, index), depth + 1)?;
            }
            if let Some(joined) = joined_toml_strings(items) {
                if concatenation_is_secret(&joined) {
                    return Err(secret_error(prefix, REASON_SPLIT_KEY));
                }
            }
            Ok(())
        }
        toml::Value::Table(table) => {
            for (key, item) in table {
                let path = toml_key_path(key, item, prefix)?;
                scan_toml_value(item, &path, depth + 1)?;
            }
            Ok(())
        }
    }
}

/// Builds a [`ConfigError::Toml`] from a parse failure without ever quoting TOML's own
/// `Display` output, which prints the offending source line and would leak a pasted
/// credential. Only the 1-based line number is reported, when the parser exposes a span.
fn toml_parse_error(err: &toml::de::Error, text: &str) -> ConfigError {
    match err.span() {
        Some(span) => {
            let offset = span.start.min(text.len());
            let line = text.as_bytes()[..offset]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count()
                + 1;
            ConfigError::Toml(format!("invalid TOML at line {line}"))
        }
        None => ConfigError::Toml("invalid TOML".to_string()),
    }
}

/// Parses TOML text and scans it exactly like [`scan_json_for_secrets`]: table names, keys
/// and string values are all checked, and so are arrays of bytes and keys split across
/// array elements. As in the JSON scanner, a key whose name implies a secret must carry a
/// full reference as its value whatever the value's TOML type.
///
/// A parse failure is reported as [`ConfigError::Toml`] carrying a fixed message and, when
/// the parser exposes one, the line number — never the source line.
pub fn scan_toml_for_secrets(text: &str) -> Result<(), ConfigError> {
    let value: toml::Value = toml::from_str(text).map_err(|err| toml_parse_error(&err, text))?;
    scan_toml_value(&value, "", 0)
}

/// Scans a serialisable model by turning it into JSON first, so that key paths read
/// like `flow.emit[0].payload.token`.
fn scan_model<T: Serialize>(value: &T, prefix: &str) -> Result<(), ConfigError> {
    let document = serde_json::to_value(value)
        .map_err(|err| ConfigError::Validation(format!("{prefix} is not serialisable: {err}")))?;
    scan_json_with_prefix(&document, prefix, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // -- ids ---------------------------------------------------------------

    #[test]
    fn id_traversal_attempts_are_path_traversal() {
        for id in [
            "../../etc/passwd",
            "..",
            "a/b",
            "/abs",
            "a\\b",
            ".hidden",
            "a..b",
            "a\u{0}b",
        ] {
            match validate_id(id) {
                Err(ConfigError::PathTraversal { .. }) => {}
                other => panic!("expected PathTraversal for {id:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn id_rules() {
        assert!(validate_id("evening-lights").is_ok());
        assert!(validate_id("0abc").is_ok());
        assert!(validate_id("a_b-c9").is_ok());
        assert!(validate_id(&"a".repeat(MAX_ID_LEN)).is_ok());

        for id in [
            "",
            "HOME",
            "Home",
            "-abc",
            "_abc",
            "abc def",
            "abC",
            "caf\u{e9}",
        ] {
            match validate_id(id) {
                Err(ConfigError::InvalidId { .. }) => {}
                other => panic!("expected InvalidId for {id:?}, got {other:?}"),
            }
        }
        assert!(matches!(
            validate_id(&"a".repeat(MAX_ID_LEN + 1)),
            Err(ConfigError::InvalidId { .. })
        ));
    }

    #[test]
    fn reserved_ids_are_rejected() {
        for id in RESERVED_IDS {
            assert!(matches!(
                validate_id(id),
                Err(ConfigError::InvalidId { .. })
            ));
        }
    }

    #[test]
    fn id_errors_never_echo_a_secret() {
        let err = validate_id("sk-test-EXAMPLE0000000000000000/../x").unwrap_err();
        let rendered = err.to_string();
        assert!(!rendered.contains("EXAMPLE"), "{rendered}");
    }

    // -- secret references -------------------------------------------------

    #[test]
    fn secret_reference_shapes() {
        assert!(is_secret_reference("${HOME_TOKEN}"));
        assert!(is_secret_reference("${_X9}"));
        assert!(is_secret_reference("secret://vault/api"));
        assert!(is_secret_reference("secret://a"));

        assert!(!is_secret_reference("${}"));
        assert!(!is_secret_reference("${9X}"));
        assert!(!is_secret_reference("${A B}"));
        assert!(!is_secret_reference("${A"));
        assert!(!is_secret_reference("secret://"));
        assert!(!is_secret_reference("secret://-bad"));
        assert!(!is_secret_reference("x${A}"));
        assert!(!is_secret_reference("secret://a b"));
    }

    #[test]
    fn strip_removes_only_well_formed_references() {
        assert_eq!(strip_secret_references("${A}"), "");
        assert_eq!(strip_secret_references("secret://vault/api"), "");
        assert_eq!(strip_secret_references("${A}${B}"), "");
        assert_eq!(strip_secret_references("a ${A} b"), "a  b");
        assert_eq!(strip_secret_references("${A"), "${A");
        assert_eq!(strip_secret_references("secret://"), "secret://");
        assert_eq!(strip_secret_references("plain"), "plain");
    }

    // -- secret key names --------------------------------------------------

    #[test]
    fn secret_key_names() {
        for key in [
            "token",
            "TOKEN",
            "apiKey",
            "api_key",
            "API-KEY",
            "access_token",
            "accessKey",
            "private_key",
            "privateKey",
            "password",
            "passwd",
            "client_secret",
            "clientSecret",
            "credentials",
            "authorization",
            "bearer",
            "pat",
            "PAT",
            "githubPat",
            "ssh_key",
            "sshKey",
            "signature",
            "cookie",
            "session",
            "HTTPToken",
            "apitoken",
        ] {
            assert!(
                looks_like_secret_key(key),
                "{key} should look like a secret key"
            );
        }
    }

    #[test]
    fn ordinary_key_names_are_not_secret() {
        for key in [
            "path",
            "path_glob",
            "target_path",
            "thing_paths",
            "changed_paths",
            "name",
            "id",
            "schema",
            "op",
            "pointer",
            "value",
            "payload",
            "deadline_ms",
            "enabled",
            "description",
            "friendly_names",
            "time_zone",
            "temperature_unit",
            "author",
            "revision",
        ] {
            assert!(
                !looks_like_secret_key(key),
                "{key} should not look like a secret key"
            );
        }
    }

    // -- secret values -----------------------------------------------------

    #[test]
    fn known_credential_prefixes_are_rejected() {
        for value in [
            "sk-test-EXAMPLE0000000000000000",
            "sk_live_ABCDEF",
            "sk_test_ABCDEF",
            "pk_live_ABCDEF",
            "rk_live_ABCDEF",
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            // A prefix alone is not a credential, so these carry a body of at least
            // MIN_PREFIX_TOKEN_LEN characters in total.
            "gho_ABCDEFGHIJ",
            "ghs_ABCDEFGHIJ",
            "ghu_ABCDEFGHIJ",
            "github_pat_ABCDEF",
            "xoxb-123456789012-abcdefghijkl",
            "xoxp-123456789012-abcdefghijkl",
            "xoxa-123456789012-abcdefghijkl",
            "xapp-123456789012-abcdefghijkl",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AIzaSyA1234567890abcdefghijklmnopqrstu",
            "ya29.abcdefghijklmnop",
            "npm_abcdefghijklmnopqrstuvwxyz0123456789",
            "glpat-abcdefghijklmnopqrst",
            "dop_v1_abcdefghijklmnopqrstuvwxyz012345",
            "sq0atp-abcdefghijklmnopqrstuvwxyz012345",
        ] {
            assert!(looks_like_secret_value(value), "{value} should be rejected");
        }
    }

    #[test]
    fn jwt_is_rejected() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert!(looks_like_secret_value(jwt));
    }

    #[test]
    fn pem_private_keys_are_rejected() {
        for value in [
            "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNza\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----\nMIIB\n-----END EC PRIVATE KEY-----",
        ] {
            assert!(
                looks_like_secret_value(value),
                "PEM block should be rejected"
            );
        }
    }

    #[test]
    fn authorization_values_are_rejected() {
        assert!(looks_like_secret_value("Bearer abcdefghijklmnop"));
        assert!(looks_like_secret_value("bearer abcdefghijklmnop"));
        assert!(looks_like_secret_value("Basic dXNlcjpwYXNzd29yZA=="));
        assert!(!looks_like_secret_value("Basic idea"));
    }

    #[test]
    fn url_credentials_are_rejected() {
        assert!(looks_like_secret_value(
            "https://user:password@example.test/x"
        ));
        assert!(looks_like_secret_value(
            "see http://user:password@example.test for details"
        ));
        assert!(!looks_like_secret_value("https://example.test:8080/x"));
        assert!(!looks_like_secret_value("https://example.test/x"));
    }

    #[test]
    fn high_entropy_and_blob_heuristics() {
        assert!(looks_like_secret_value(
            "aB3dEfGhIjKlMnOpQrStUvWxYz0123456789abcd"
        ));
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(looks_like_secret_value(hex));
        let base64 = "QWxhZGRpbjpvcGVuIHNlc2FtZQ==QWxhZGRpbjpvcGVuIHNlc2FtZQ==";
        assert!(looks_like_secret_value(base64));
    }

    #[test]
    fn ordinary_values_are_allowed() {
        for value in [
            "${HOME_TOKEN}",
            "secret://vault/api",
            "hunter2",
            "/things/living-room/lamp",
            "evening-lights-routine-2026",
            "reading@1",
            "field_equals",
            "Europe/London",
            "Celsius",
            "a short description of the flow",
            "",
        ] {
            assert!(!looks_like_secret_value(value), "{value} should be allowed");
        }
    }

    #[test]
    fn secret_split_behind_a_reference_prefix_is_rejected() {
        assert!(looks_like_secret_value("${X} sk-live-abcdefghijklmnop"));
        assert!(looks_like_secret_value(
            "secret://vault/api ghp_ABCDEFGHIJKLMNOP"
        ));
    }

    #[test]
    fn malformed_references_are_rejected() {
        assert!(looks_like_secret_value("${HOME_TOKEN"));
        assert!(looks_like_secret_value("${}"));
        assert!(looks_like_secret_value("${A B}"));
        assert!(looks_like_secret_value("secret://"));
        assert!(looks_like_secret_value("secret://-bad"));
    }

    // -- scanners ----------------------------------------------------------

    #[test]
    fn json_scan_reports_key_paths_only() {
        let doc = json!({
            "flow": {
                "emit": [
                    { "payload": { "token": "sk-test-EXAMPLE0000000000000000" } }
                ]
            }
        });
        let err = scan_json_for_secrets(&doc).unwrap_err();
        match &err {
            ConfigError::SecretRejected { key_path, .. } => {
                assert_eq!(key_path, "flow.emit[0].payload.token");
            }
            other => panic!("unexpected error {other:?}"),
        }
        let rendered = err.to_string();
        assert!(!rendered.contains("EXAMPLE"), "{rendered}");
        assert!(!rendered.contains("sk-test"), "{rendered}");
    }

    #[test]
    fn json_scan_secret_under_a_non_secret_key() {
        let doc = json!({ "note": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" });
        assert!(matches!(
            scan_json_for_secrets(&doc),
            Err(ConfigError::SecretRejected { .. })
        ));
    }

    #[test]
    fn json_scan_secret_as_a_key_name() {
        let doc = json!({ "sk-test-EXAMPLE0000000000000000": "x" });
        assert!(matches!(
            scan_json_for_secrets(&doc),
            Err(ConfigError::SecretRejected { .. })
        ));
    }

    #[test]
    fn json_scan_secret_key_needs_a_reference() {
        let bad = json!({ "password": "hunter2" });
        assert!(matches!(
            scan_json_for_secrets(&bad),
            Err(ConfigError::SecretRejected { .. })
        ));
        let good = json!({ "password": "${HOME_PASSWORD}" });
        assert!(scan_json_for_secrets(&good).is_ok());
        let also_good = json!({ "api_key": "secret://vault/api" });
        assert!(scan_json_for_secrets(&also_good).is_ok());
    }

    #[test]
    fn json_scan_long_integers() {
        // Numbers are never credentials: a long integer or a float is ordinary data.
        let doc = json!({
            "id": 12345678901234567890u64,
            "ratio": 0.30000000000000004,
            "epoch_us": 1_763_000_000_000_000i64,
            "deadline_ms": 5000
        });
        assert!(scan_json_for_secrets(&doc).is_ok());

        // An integer too large for TOML is still refused, but as a representability error.
        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "big": 18446744073709551615u64 }));
        assert!(matches!(flow.validate(), Err(ConfigError::Validation(_))));
    }

    #[test]
    fn json_scan_depth_is_capped() {
        let mut deep = json!(1);
        for _ in 0..(MAX_SECRET_SCAN_DEPTH + 4) {
            deep = json!({ "a": deep });
        }
        assert!(matches!(
            scan_json_for_secrets(&deep),
            Err(ConfigError::TooLarge(_))
        ));
    }

    #[test]
    fn json_scan_accepts_references_and_ordinary_documents() {
        let doc = json!({
            "name": "Home",
            "time_zone": "Europe/London",
            "paths": ["/things/living-room/lamp", "/things/desk-lamp"],
            "secret_ref": "${HOME_TOKEN}",
            "vault_ref": "secret://vault/api",
            "count": 12,
            "flag": true
        });
        assert!(scan_json_for_secrets(&doc).is_ok());
    }

    #[test]
    fn toml_scan_matches_json_scan() {
        let text = r#"
name = "home"
[flows.evening.emit]
target_path = "/things/living-room/lamp"
token = "sk-test-EXAMPLE0000000000000000"
"#;
        let err = scan_toml_for_secrets(text).unwrap_err();
        assert!(matches!(err, ConfigError::SecretRejected { .. }));
        assert!(!err.to_string().contains("EXAMPLE"));

        let clean = r#"
name = "home"
[flows.evening.emit]
target_path = "/things/living-room/lamp"
token = "${HOME_TOKEN}"
"#;
        assert!(scan_toml_for_secrets(clean).is_ok());
    }

    #[test]
    fn toml_scan_reports_bad_toml() {
        assert!(matches!(
            scan_toml_for_secrets("this is not = = toml"),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn toml_scan_checks_table_names_and_big_integers() {
        // A long integer is ordinary data, not a secret.
        let text = "id = 1234567890123456\n";
        assert!(scan_toml_for_secrets(text).is_ok());

        // An integer too large for TOML at all is still rejected, just as invalid TOML.
        assert!(scan_toml_for_secrets("id = 12345678901234567890\n").is_err());

        let table = "[ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789]\nx = 1\n";
        match scan_toml_for_secrets(table) {
            Err(ConfigError::SecretRejected { key_path, .. }) => {
                assert!(key_path.contains(REDACTED_KEY), "{key_path}");
                assert!(!key_path.contains("ghp_"), "{key_path}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    // -- model validation --------------------------------------------------

    fn sample_home() -> HomeConfig {
        HomeConfig {
            name: "Home".to_string(),
            time_zone: Some("Europe/London".to_string()),
            temperature_unit: TemperatureUnit::Fahrenheit,
            homes: vec![
                HomeEntry {
                    id: "main".to_string(),
                    name: "Main home".to_string(),
                    time_zone: Some("Europe/London".to_string()),
                    primary: true,
                },
                HomeEntry {
                    id: "cabin".to_string(),
                    name: "Cabin".to_string(),
                    time_zone: None,
                    primary: false,
                },
            ],
        }
    }

    fn sample_room() -> Room {
        Room {
            id: "living-room".to_string(),
            name: "Living room".to_string(),
            thing_paths: vec![
                "/things/living-room/lamp".to_string(),
                "/things/living-room/speaker".to_string(),
            ],
            friendly_names: BTreeMap::from([(
                "/things/living-room/lamp".to_string(),
                "Sofa lamp".to_string(),
            )]),
        }
    }

    fn sample_flow() -> FlowConfig {
        FlowConfig {
            id: "evening-lights".to_string(),
            enabled: true,
            description: Some("Turn the lamps on at sunset".to_string()),
            trigger: FlowTrigger {
                path_glob: "/things/living-room/**".to_string(),
                schema: "sun.sunset@1".to_string(),
            },
            filters: vec![
                FlowFilter {
                    op: "field_equals".to_string(),
                    pointer: "/phase".to_string(),
                    value: Some(json!("dusk")),
                },
                FlowFilter {
                    op: "greater_than".to_string(),
                    pointer: "brightness".to_string(),
                    value: Some(json!(20)),
                },
                FlowFilter {
                    op: "field_exists".to_string(),
                    pointer: "/phase".to_string(),
                    value: None,
                },
            ],
            emit: vec![FlowEmit {
                target_path: "/things/living-room/lamp".to_string(),
                schema: "command.set@1".to_string(),
                deadline_ms: Some(5_000),
                payload: Some(json!({
                    "level": 80,
                    "fade_s": 1.5,
                    "tags": ["evening", "auto"],
                    "nested": { "deep": true }
                })),
            }],
        }
    }

    #[test]
    fn sample_models_validate() {
        assert!(sample_home().validate().is_ok());
        assert!(sample_room().validate().is_ok());
        assert!(RoomsConfig {
            rooms: vec![sample_room()],
            zones: Vec::new(),
            ..RoomsConfig::default()
        }
        .validate()
        .is_ok());
        assert!(sample_flow().validate().is_ok());
    }

    #[test]
    fn home_validation_edges() {
        let mut home = sample_home();
        home.name = String::new();
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.name = "a\u{7}b".to_string();
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.name = "x".repeat(MAX_NAME_LEN + 1);
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.time_zone = Some("Europe/London; rm -rf".to_string());
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.time_zone = Some(String::new());
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.homes[1].id = home.homes[0].id.clone();
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.homes[1].primary = true;
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.homes = (0..=MAX_HOME_ENTRIES)
            .map(|index| HomeEntry {
                id: format!("home-{index}"),
                name: format!("Home {index}"),
                time_zone: None,
                primary: false,
            })
            .collect();
        assert!(home.validate().is_err());

        let mut home = sample_home();
        home.homes[0].id = "../escape".to_string();
        assert!(matches!(
            home.validate(),
            Err(ConfigError::PathTraversal { .. })
        ));
    }

    #[test]
    fn room_validation_edges() {
        let mut room = sample_room();
        room.id = "Living".to_string();
        assert!(room.validate().is_err());

        let mut room = sample_room();
        room.name = String::new();
        assert!(room.validate().is_err());

        let mut room = sample_room();
        room.thing_paths.push("relative/path".to_string());
        assert!(room.validate().is_err());

        let mut room = sample_room();
        room.thing_paths.push(room.thing_paths[0].clone());
        assert!(room.validate().is_err());

        let mut room = sample_room();
        room.friendly_names
            .insert("/things/other".to_string(), "Other".to_string());
        assert!(room.validate().is_err());

        let mut room = sample_room();
        room.friendly_names
            .insert("/things/living-room/lamp".to_string(), String::new());
        assert!(room.validate().is_err());

        let mut room = sample_room();
        room.thing_paths = (0..=MAX_THING_PATHS_PER_ROOM)
            .map(|index| format!("/things/t{index}"))
            .collect();
        assert!(room.validate().is_err());
    }

    #[test]
    fn rooms_config_rejects_duplicates_and_shared_paths() {
        let config = RoomsConfig {
            rooms: vec![sample_room(), sample_room()],
            zones: Vec::new(),
            ..RoomsConfig::default()
        };
        assert!(config.validate().is_err());

        let mut other = sample_room();
        other.id = "kitchen".to_string();
        let config = RoomsConfig {
            rooms: vec![sample_room(), other],
            zones: Vec::new(),
            ..RoomsConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn rooms_config_lookup_and_upsert() {
        let mut config = RoomsConfig::default();
        config.upsert(sample_room());
        let mut kitchen = Room::new("kitchen", "Kitchen");
        kitchen.thing_paths = vec!["/things/kitchen/kettle".to_string()];
        config.upsert(kitchen);
        // Rooms keep the order they were created in.
        assert_eq!(config.rooms[0].id, "living-room");
        assert_eq!(config.rooms[1].id, "kitchen");

        let mut renamed = sample_room();
        renamed.name = "Lounge".to_string();
        config.upsert(renamed);
        assert_eq!(config.rooms.len(), 2);
        assert_eq!(
            config.room("living-room").map(|r| r.name.as_str()),
            Some("Lounge")
        );
        assert_eq!(
            config
                .room_for_path("/things/kitchen/kettle")
                .map(|r| r.id.as_str()),
            Some("kitchen")
        );
        assert!(config.room_for_path("/things/nope").is_none());
        assert!(config.room("nope").is_none());
    }

    // -- zones -------------------------------------------------------------

    fn zone_rooms_config() -> RoomsConfig {
        RoomsConfig {
            rooms: vec![
                sample_room(),
                Room::new("kitchen", "Kitchen"),
                Room::new("bedroom", "Bedroom"),
            ],
            zones: vec![
                ZoneConfig::with_rooms(
                    "downstairs",
                    "Downstairs",
                    ["living-room".to_string(), "kitchen".to_string()],
                ),
                ZoneConfig::with_rooms("upstairs", "Upstairs", ["bedroom".to_string()]),
            ],
            ..RoomsConfig::default()
        }
    }

    #[test]
    fn zones_group_rooms_and_validate() {
        let config = zone_rooms_config();
        assert!(config.validate().is_ok(), "{:?}", config.validate());

        assert_eq!(
            config.zone("upstairs").map(|z| z.name.as_str()),
            Some("Upstairs")
        );
        assert_eq!(
            config
                .zone_for_room("kitchen")
                .map(|z| z.id.as_str()),
            Some("downstairs")
        );
        assert!(config.zone_for_room("attic").is_none());
        assert!(config.zone("nope").is_none());
        assert_eq!(
            config.zone("downstairs").map(|z| z.room_ids.len()),
            Some(2),
            "a zone groups several rooms"
        );
    }

    #[test]
    fn zones_round_trip_through_toml() {
        let config = zone_rooms_config();
        let text = toml::to_string(&config).expect("serialise");
        assert!(text.contains("[[zones]]"), "{text}");
        let back: RoomsConfig = toml::from_str(&text).expect("parse");
        assert_eq!(back, config, "round trip changed the value:\n{text}");
        assert!(back.validate().is_ok());
    }

    #[test]
    fn an_empty_zone_list_is_not_serialised() {
        let config = RoomsConfig {
            rooms: vec![sample_room()],
            zones: Vec::new(),
            ..RoomsConfig::default()
        };
        let text = toml::to_string(&config).expect("serialise");
        assert!(
            !text.contains("zones"),
            "a tree written before zones existed must stay byte-identical:\n{text}"
        );
        let back: RoomsConfig = toml::from_str(&text).expect("parse");
        assert_eq!(back, config);
    }

    #[test]
    fn zones_reject_unknown_duplicate_and_empty_room_sets() {
        // A room that does not exist.
        let mut config = zone_rooms_config();
        config.zones[0].room_ids.push("attic".to_string());
        assert!(config.validate().is_err());

        // The same room in two zones is ambiguous, so it is refused.
        let mut config = zone_rooms_config();
        config.zones[1].room_ids.push("kitchen".to_string());
        assert!(config.validate().is_err());

        // A room listed twice inside one zone.
        let mut config = zone_rooms_config();
        config.zones[0].room_ids.push("kitchen".to_string());
        assert!(config.validate().is_err());

        // An empty zone cannot be projected anywhere.
        let mut config = zone_rooms_config();
        config.zones[1].room_ids.clear();
        assert!(config.validate().is_err());

        // Duplicate zone ids.
        let mut config = zone_rooms_config();
        config.zones[1].id = "downstairs".to_string();
        assert!(config.validate().is_err());

        // An invalid zone id slug.
        let mut config = zone_rooms_config();
        config.zones[0].id = "../escape".to_string();
        assert!(config.validate().is_err());

        // An empty zone name.
        let mut config = zone_rooms_config();
        config.zones[0].name = String::new();
        assert!(config.validate().is_err());
    }

    #[test]
    fn zone_lookup_and_upsert_keep_the_list_sorted() {
        let mut config = RoomsConfig {
            rooms: vec![sample_room(), Room::new("kitchen", "Kitchen")],
            zones: Vec::new(),
            ..RoomsConfig::default()
        };
        config.upsert_zone(ZoneConfig::with_rooms(
            "upstairs",
            "Upstairs",
            ["living-room".to_string()],
        ));
        config.upsert_zone(ZoneConfig::with_rooms(
            "downstairs",
            "Downstairs",
            ["kitchen".to_string()],
        ));
        assert_eq!(config.zones[0].id, "downstairs");
        assert_eq!(config.zones[1].id, "upstairs");
        assert!(config.validate().is_ok());

        // Replacing by id keeps the list at two entries.
        config.upsert_zone(ZoneConfig::with_rooms(
            "upstairs",
            "Upstairs (renamed)",
            ["living-room".to_string()],
        ));
        assert_eq!(config.zones.len(), 2);
        assert_eq!(
            config.zone("upstairs").map(|z| z.name.as_str()),
            Some("Upstairs (renamed)")
        );

        // A zone id may reuse a room id: the namespaces are separate.
        let mut shadowing = config.clone();
        shadowing.zones[0].id = "kitchen".to_string();
        assert!(shadowing.validate().is_ok());
    }

    #[test]
    fn zone_room_references_must_be_valid_ids() {
        let zone = ZoneConfig::with_rooms("z", "Z", ["../escape".to_string()]);
        assert!(matches!(
            zone.validate(),
            Err(ConfigError::PathTraversal { .. })
        ));
        assert!(ZoneConfig::new("empty", "Empty").validate().is_err());
    }

    #[test]
    fn flow_validation_edges() {
        let mut flow = sample_flow();
        flow.id = "../evil".to_string();
        assert!(matches!(
            flow.validate(),
            Err(ConfigError::PathTraversal { .. })
        ));

        let mut flow = sample_flow();
        flow.description = Some("x".repeat(MAX_DESCRIPTION_LEN + 1));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.trigger.path_glob = "no-leading-slash".to_string();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.trigger.schema = "noversion".to_string();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.filters[0].op = "not_an_op".to_string();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.filters[0].pointer = String::new();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.filters[0].pointer = "9lives".to_string();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.filters[0].pointer = "x".repeat(MAX_POINTER_LEN + 1);
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.filters[0].value = None;
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit.clear();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].target_path = "relative".to_string();
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].schema = "bad".to_string();
        assert!(flow.validate().is_err());

        for deadline in [0u64, MAX_DEADLINE_MS + 1] {
            let mut flow = sample_flow();
            flow.emit[0].deadline_ms = Some(deadline);
            assert!(flow.validate().is_err());
        }

        let mut flow = sample_flow();
        flow.emit[0].deadline_ms = Some(MAX_DEADLINE_MS);
        assert!(flow.validate().is_ok());
    }

    #[test]
    fn flow_rejects_values_toml_cannot_represent() {
        let mut flow = sample_flow();
        flow.filters[0].value = Some(json!(null));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.filters[0].value = Some(json!([1, "two"]));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!([1, 2]));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "nested": null }));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "big": 18446744073709551615u64 }));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "mixed": [true, 1] }));
        assert!(flow.validate().is_err());

        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "ok": [1, 2, 3], "deep": { "x": [true] } }));
        assert!(flow.validate().is_ok());
    }

    #[test]
    fn the_rooms_document_carries_the_persons_layout() {
        use totem_routines::rooms::{HomeLayout, LayoutRoom};
        let mut layout = HomeLayout {
            rooms: vec![
                LayoutRoom { id: "zebra".into(), name: "Zebra".into() },
                LayoutRoom { id: "kitchen".into(), name: "Kitchen".into() },
            ],
            ..HomeLayout::default()
        };
        layout.device_rooms.insert("/shelly/kitchen-plug".into(), Some("kitchen".into()));
        layout.device_rooms.insert("/helpers/guest-mode".into(), None);
        layout.device_names.insert("/helpers/guest-mode".into(), "Guest mode".into());

        let mut config = RoomsConfig {
            zones: vec![ZoneConfig::with_rooms(
                "downstairs",
                "Downstairs",
                ["kitchen".to_string(), "gone".to_string()],
            )],
            ..RoomsConfig::default()
        };
        config.set_layout(&layout);
        config.validate().expect("valid");
        assert_eq!(config.to_layout(), layout);
        assert_eq!(config.zones[0].room_ids, vec!["kitchen".to_string()]);
        round_trip(&config);

        let text = toml::to_string(&config).expect("serialise");
        let zebra = text.find("Zebra").expect("zebra");
        let kitchen = text.find("\"Kitchen\"").expect("kitchen");
        assert!(zebra < kitchen, "rooms keep the order they were created in:\n{text}");

        let older = RoomsConfig {
            rooms: vec![Room::new("kitchen", "Kitchen")],
            ..RoomsConfig::default()
        };
        assert!(!toml::to_string(&older).unwrap().contains("no_room"));
    }

    #[test]
    fn friendly_names_count_as_device_names() {
        let mut room = Room::new("kitchen", "Kitchen");
        room.thing_paths.push("/home/kitchen/kettle".into());
        room.friendly_names
            .insert("/home/kitchen/kettle".into(), "Kettle".into());
        let config = RoomsConfig { rooms: vec![room], ..RoomsConfig::default() };
        let layout = config.to_layout();
        assert_eq!(layout.device_names.get("/home/kitchen/kettle").map(String::as_str), Some("Kettle"));
        let mut rewritten = config.clone();
        rewritten.set_layout(&layout);
        assert!(rewritten.rooms[0].friendly_names.is_empty());
        assert_eq!(rewritten.to_layout(), layout);
    }

    #[test]
    fn a_device_is_never_in_a_room_and_in_no_room() {
        let mut room = Room::new("kitchen", "Kitchen");
        room.thing_paths.push("/shelly/plug".into());
        let config = RoomsConfig {
            rooms: vec![room],
            no_room: vec!["/shelly/plug".into()],
            ..RoomsConfig::default()
        };
        assert!(config.validate().is_err());
        let bad_name = RoomsConfig {
            device_names: BTreeMap::from([("/shelly/plug".to_string(), "Two\nlines".to_string())]),
            ..RoomsConfig::default()
        };
        assert!(bad_name.validate().is_err());
        let bad_path = RoomsConfig {
            no_room: vec!["not a path".into()],
            ..RoomsConfig::default()
        };
        assert!(bad_path.validate().is_err());
    }

    #[test]
    fn flow_validation_rejects_plaintext_secrets() {
        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "token": "sk-test-EXAMPLE0000000000000000" }));
        match flow.validate() {
            Err(ConfigError::SecretRejected { key_path, .. }) => {
                assert_eq!(key_path, "flow.emit[0].payload.token");
            }
            other => panic!("unexpected {other:?}"),
        }

        let mut flow = sample_flow();
        flow.emit[0].payload = Some(json!({ "token": "${HOME_TOKEN}" }));
        assert!(flow.validate().is_ok());
    }

    #[test]
    fn flow_constructor_defaults() {
        let flow = FlowConfig::new(
            "evening",
            FlowTrigger {
                path_glob: "/things/**".to_string(),
                schema: "reading@1".to_string(),
            },
            vec![FlowEmit {
                target_path: "/things/lamp".to_string(),
                schema: "command.set@1".to_string(),
                deadline_ms: None,
                payload: None,
            }],
        );
        assert!(flow.enabled);
        assert!(flow.description.is_none());
        assert!(flow.filters.is_empty());
        assert!(flow.validate().is_ok());

        let home = HomeConfig::new("Home");
        assert_eq!(home.temperature_unit, TemperatureUnit::Celsius);
        assert!(home.homes.is_empty());
        assert!(home.validate().is_ok());
    }

    // -- TOML round trips --------------------------------------------------

    fn round_trip<T>(value: &T)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        let text = toml::to_string(value).expect("serialise");
        assert!(scan_toml_for_secrets(&text).is_ok(), "{text}");
        let back: T = toml::from_str(&text).expect("parse");
        assert_eq!(&back, value, "round trip changed the value:\n{text}");
    }

    #[test]
    fn every_model_round_trips_through_toml() {
        round_trip(&sample_home());
        round_trip(&HomeConfig::new("Bare"));
        round_trip(&sample_room());
        round_trip(&Room::new("kitchen", "Kitchen"));
        round_trip(&RoomsConfig {
            rooms: vec![sample_room(), Room::new("attic", "Attic")],
            zones: Vec::new(),
            ..RoomsConfig::default()
        });
        round_trip(&RoomsConfig::default());
        round_trip(&sample_flow());
        round_trip(&FlowConfig::new(
            "minimal",
            FlowTrigger {
                path_glob: "/things/**".to_string(),
                schema: "reading@1".to_string(),
            },
            vec![FlowEmit {
                target_path: "/things/lamp".to_string(),
                schema: "command.set@1".to_string(),
                deadline_ms: None,
                payload: None,
            }],
        ));
    }

    #[test]
    fn temperature_unit_serialises_in_snake_case() {
        let text = toml::to_string(&HomeConfig::new("Home")).expect("serialise");
        assert!(text.contains("celsius"), "{text}");
    }

    // -- references wrapping raw tokens ------------------------------------

    #[test]
    fn reference_wrapped_raw_tokens_are_rejected() {
        let hex64 = "0123456789abcdef".repeat(4);
        let base = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY2zA3bC4d";
        let mixed60: String = base.chars().cycle().take(60).collect();
        assert_eq!(mixed60.len(), 60);
        for value in [
            "secret://ghp_EXAMPLEexampleEXAMPLEexample1234".to_string(),
            "${ghp_EXAMPLEexampleEXAMPLEexample1234}".to_string(),
            "${sk_live_EXAMPLEEXAMPLEEXAMPLE}".to_string(),
            format!("secret://{hex64}"),
            "secret://eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.EXAMPLEsignature".to_string(),
            format!("secret://{mixed60}"),
        ] {
            assert!(
                !is_secret_reference(&value),
                "{value} must not be a reference"
            );
            assert!(
                looks_like_secret_value(&value),
                "{value} must be rejected as a secret"
            );
            assert_eq!(
                strip_secret_references(&value),
                value,
                "{value} must be left in place for the value rules"
            );
            let doc = json!({ "note": value });
            assert!(
                matches!(
                    scan_json_for_secrets(&doc),
                    Err(ConfigError::SecretRejected { .. })
                ),
                "{value} must be refused by the scanner"
            );
        }

        for value in ["${HOME_API_TOKEN}", "secret://vault/home-api"] {
            assert!(is_secret_reference(value), "{value} must be a reference");
            assert!(!looks_like_secret_value(value), "{value} must be allowed");
        }
        assert!(is_secret_reference("${trigger.payload.level}"));
        assert!(!looks_like_secret_value("${trigger.payload.level}"));

        // A malformed reference under a secret-ish key is still refused.
        for value in ["${HOME_TOKEN", "secret://", "${HOME_TOKEN}x"] {
            let doc = json!({ "token": value });
            assert!(
                matches!(
                    scan_json_for_secrets(&doc),
                    Err(ConfigError::SecretRejected { .. })
                ),
                "{value} must not satisfy a secret key"
            );
        }
    }

    // -- tokenised value rules ---------------------------------------------

    #[test]
    fn tokens_inside_ordinary_strings_are_rejected() {
        let base64_body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ego0NTY3ODkw\nMIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA0Z6vN8EXAMPLEKEYMATERIALXyZ0123456789abcdef";
        let split_key = ["aB3dE5fG7hJ9kL2mN4pQ6r", "S8tU0vW1xY2zA3bC4d"];
        assert_eq!(split_key.concat().len(), 40);
        assert!(!looks_like_secret_value(split_key[0]));
        assert!(!looks_like_secret_value(split_key[1]));

        for value in [
            "use ghp_EXAMPLEexampleEXAMPLEexample1234 for github".to_string(),
            "Authorization: Bearer <token>".to_string(),
            "Token 0123456789abcdef0123".to_string(),
            "'sk-test-EXAMPLE0000000000000000'".to_string(),
            "https://host/x?key=0123456789abcdef0123456789abcdef".to_string(),
            base64_body.to_string(),
            "0x0123456789abcdef0123456789abcdef".to_string(),
            "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb".to_string(),
            "key-0123456789abcdefghijklmnopqrstuv".to_string(),
            "KRSXG5CTMVRXEZLU7JBSWY3DPEHPK3PX".to_string(),
        ] {
            assert!(
                looks_like_secret_value(&value),
                "{value} must be rejected as a secret"
            );
            let doc = json!({ "note": value });
            assert!(
                matches!(
                    scan_json_for_secrets(&doc),
                    Err(ConfigError::SecretRejected { .. })
                ),
                "{value} must be refused under an innocuous key"
            );
        }

        // The same payloads inside an array.
        let doc = json!({ "headers": ["Authorization: Bearer <token>"] });
        assert!(matches!(
            scan_json_for_secrets(&doc),
            Err(ConfigError::SecretRejected { .. })
        ));

        // A key split across two array elements.
        let doc = json!({ "parts": split_key });
        assert!(matches!(
            scan_json_for_secrets(&doc),
            Err(ConfigError::SecretRejected { .. })
        ));

        // The TOML scanner agrees.
        let text = "note = \"Token 0123456789abcdef0123\"\n";
        assert!(matches!(
            scan_toml_for_secrets(text),
            Err(ConfigError::SecretRejected { .. })
        ));
    }

    #[test]
    fn byte_arrays_are_rejected_but_small_integer_arrays_are_not() {
        // Sixteen random-looking bytes: unordered, all distinct, four bits of entropy.
        let key_bytes = [
            214u8, 123, 7, 201, 88, 14, 173, 240, 31, 96, 152, 77, 5, 188, 239, 110,
        ];
        let doc = json!({ "key_material": key_bytes });
        match scan_json_for_secrets(&doc) {
            Err(ConfigError::SecretRejected { key_path, .. }) => {
                assert_eq!(key_path, "key_material");
            }
            other => panic!("unexpected {other:?}"),
        }

        let text = "key_material = [214, 123, 7, 201, 88, 14, 173, 240, 31, 96, 152, 77, 5, 188, 239, 110]\n";
        assert!(matches!(
            scan_toml_for_secrets(text),
            Err(ConfigError::SecretRejected { .. })
        ));

        // A monotonic ramp of sixteen byte values is a curve, not key material.
        let ramp: Vec<u8> = (0u8..16).collect();
        assert!(scan_json_for_secrets(&json!({ "key_material": ramp })).is_ok());
        assert!(scan_toml_for_secrets(
            "key_material = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]\n"
        )
        .is_ok());

        assert!(scan_json_for_secrets(&json!({ "rgb": [255, 128, 0, 1] })).is_ok());
        let wide = json!({
            "ids": [300, 400, 500, 600, 700, 800, 900, 1000, 1100, 1200, 1300, 1400, 1500, 1600]
        });
        assert!(scan_json_for_secrets(&wide).is_ok());
    }

    #[test]
    fn secret_looking_keys_are_redacted_in_key_paths() {
        let doc = json!({
            "flow": { "emit": [ { "payload": { "ghp_EXAMPLEexampleEXAMPLEexample1234": "x" } } ] }
        });
        match scan_json_for_secrets(&doc) {
            Err(ConfigError::SecretRejected { key_path, .. }) => {
                assert_eq!(key_path, "flow.emit[0].payload.<redacted key>");
                assert!(key_path.contains("<redacted key>"), "{key_path}");
                assert!(!key_path.contains("ghp_"), "{key_path}");
                assert!(!key_path.contains("EXAMPLE"), "{key_path}");
            }
            other => panic!("unexpected {other:?}"),
        }

        // A redacted key stays redacted in the path of a secret value underneath it.
        let doc = json!({ "sk-test-EXAMPLE0000000000000000": { "inner": "ghp_ABCDEFGHIJKLMNOP" } });
        match scan_json_for_secrets(&doc) {
            Err(ConfigError::SecretRejected { key_path, .. }) => {
                assert_eq!(key_path, "<redacted key>");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn toml_scan_never_leaks_the_offending_source_line() {
        let text = "api_key = ghp_EXAMPLEexampleEXAMPLEexample1234\n";
        let err = scan_toml_for_secrets(text).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "{err:?}");
        let rendered = err.to_string();
        assert!(!rendered.contains("ghp_"), "{rendered}");
        assert!(!rendered.contains("EXAMPLE"), "{rendered}");
        assert!(rendered.contains("line 1"), "{rendered}");

        let text = "name = \"home\"\napi_key = ghp_EXAMPLEexampleEXAMPLEexample1234\n";
        let rendered = scan_toml_for_secrets(text).unwrap_err().to_string();
        assert!(!rendered.contains("ghp_"), "{rendered}");
        assert!(rendered.contains("line 2"), "{rendered}");
    }

    #[test]
    fn new_secret_key_words_require_references_and_the_allowlist_does_not() {
        for key in ["psk", "passphrase", "network_key", "key"] {
            assert!(
                looks_like_secret_key(key),
                "{key} should look like a secret key"
            );
            let mut bad = serde_json::Map::new();
            bad.insert(key.to_string(), json!("hunter2"));
            assert!(
                matches!(
                    scan_json_for_secrets(&serde_json::Value::Object(bad)),
                    Err(ConfigError::SecretRejected { .. })
                ),
                "{key} must require a reference"
            );
            let mut good = serde_json::Map::new();
            good.insert(key.to_string(), json!("${HOME_SECRET}"));
            assert!(
                scan_json_for_secrets(&serde_json::Value::Object(good)).is_ok(),
                "{key} must accept a reference"
            );
        }

        for key in [
            "max_tokens",
            "tokens_per_minute",
            "token_count",
            "token_limit",
            "token_budget",
            "session_duration",
            "session_timeout",
            "session_count",
            "time_signature",
            "cookie_banner",
            "cookie_consent",
            "password_required",
            "password_policy",
            "auth_required",
            "auth_mode",
            "auth_method",
            "auth_type",
            "auth",
            "key_press",
            "key_code",
            "keypad",
        ] {
            assert!(
                !looks_like_secret_key(key),
                "{key} must not look like a secret key"
            );
            let mut map = serde_json::Map::new();
            map.insert(key.to_string(), json!("ordinary"));
            assert!(
                scan_json_for_secrets(&serde_json::Value::Object(map)).is_ok(),
                "{key} must not require a reference"
            );
        }

        // Path-keyed maps are never secret keys.
        assert!(!looks_like_secret_key("/things/people/pat"));
        assert!(!looks_like_secret_key("/things/hall/session-light"));
    }

    #[test]
    fn legitimate_configuration_is_accepted() {
        for value in [
            "/things/hue/bridge-001788fffe2a3b4c/lights/7f3e9a1c-22d4-4b6e-9c0a-5d8e1f2a3b4c",
            "http://192.168.1.20:8123/local/Doorbell_Chime2_LivingRoom.mp3",
            "rtsp://192.168.1.30:554/Streaming/Channels/101?transportmode=unicast",
            "Basic lighting",
            "Bearer authentication",
            "${trigger.payload.level}",
            "/principals/018f6b1e-7c2a-7d3e-9b4f-a1c2d3e4f5a6",
            "/things/people/pat",
            "/things/hall/session-light",
        ] {
            assert!(!looks_like_secret_value(value), "{value} should be allowed");
        }

        let doc = json!({
            "max_tokens": 1024,
            "tokens_per_minute": 60,
            "session_duration": 3600,
            "time_signature": "4/4",
            "cookie_banner": true,
            "password_required": true,
            "auth": "none",
            "friendly_names": {
                "/things/people/pat": "Pat",
                "/things/hall/session-light": "Session light"
            },
            "paths": [
                "/things/hue/bridge-001788fffe2a3b4c/lights/7f3e9a1c-22d4-4b6e-9c0a-5d8e1f2a3b4c",
                "/principals/018f6b1e-7c2a-7d3e-9b4f-a1c2d3e4f5a6"
            ],
            "urls": [
                "http://192.168.1.20:8123/local/Doorbell_Chime2_LivingRoom.mp3",
                "rtsp://192.168.1.30:554/Streaming/Channels/101?transportmode=unicast"
            ],
            "modes": ["Basic lighting", "Bearer authentication"],
            "level": "${trigger.payload.level}",
            "numbers": [
                0.30000000000000004,
                0.3333333333333333,
                51.50735123456789,
                1_763_000_000_000_000i64
            ]
        });
        assert!(scan_json_for_secrets(&doc).is_ok(), "{doc:#}");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let typo = r#"{"id":"x","enabld":false}"#;
        assert!(serde_json::from_str::<FlowConfig>(typo).is_err());

        let minimal = r#"{
            "id": "x",
            "trigger": { "path_glob": "/things/**", "schema": "reading@1" },
            "emit": [ { "target_path": "/things/lamp", "schema": "command.set@1" } ]
        }"#;
        let flow: FlowConfig = serde_json::from_str(minimal).expect("a minimal Flow parses");
        assert!(flow.enabled, "enabled still defaults to true");

        assert!(
            serde_json::from_str::<HomeEntry>(r#"{"id":"a","name":"A","primry":true}"#).is_err()
        );
        assert!(
            serde_json::from_str::<HomeConfig>(r#"{"name":"Home","temp_unit":"celsius"}"#).is_err()
        );
        assert!(serde_json::from_str::<Room>(r#"{"id":"a","name":"A","thing_path":[]}"#).is_err());
        assert!(serde_json::from_str::<RoomsConfig>(r#"{"room":[]}"#).is_err());
        assert!(serde_json::from_str::<FlowTrigger>(
            r#"{"path_glob":"/things/**","schema":"reading@1","extra":1}"#
        )
        .is_err());
        assert!(serde_json::from_str::<FlowFilter>(
            r#"{"op":"field_exists","pointer":"/a","values":1}"#
        )
        .is_err());
        assert!(serde_json::from_str::<FlowEmit>(
            r#"{"target_path":"/things/lamp","schema":"command.set@1","deadline":1}"#
        )
        .is_err());
    }

    #[test]
    fn strip_secret_references_is_linear() {
        let hostile = "${".repeat(50_000);
        assert_eq!(hostile.len(), 100_000);
        let started = std::time::Instant::now();
        let stripped = strip_secret_references(&hostile);
        let elapsed = started.elapsed();
        assert_eq!(
            stripped, hostile,
            "malformed references must be left in place"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "stripping took {elapsed:?}, which looks quadratic"
        );
    }

    // -- residual bypasses: single mixed-case segments, split names, query values -----

    /// Asserts that `doc` is refused by the JSON scanner as a plaintext secret.
    fn assert_json_rejected(doc: &serde_json::Value, what: &str) {
        assert!(
            matches!(
                scan_json_for_secrets(doc),
                Err(ConfigError::SecretRejected { .. })
            ),
            "{what} must be refused by the scanner, got {doc:#}"
        );
    }

    /// Asserts that `value` is accepted by the JSON scanner under the innocuous key `note`.
    fn assert_value_accepted(value: &str) {
        assert!(
            !looks_like_secret_value(value),
            "{value} must not look like a secret"
        );
        assert!(
            scan_json_for_secrets(&json!({ "note": value })).is_ok(),
            "{value} must be accepted under an innocuous key"
        );
    }

    #[test]
    fn a_single_mixed_case_segment_is_not_a_reference() {
        for value in ["${a1b2c3d4e5f6g7h8}", "${Hunter2pass}", "${hunter2}"] {
            assert!(
                !is_secret_reference(value),
                "{value} must not be a reference"
            );
            assert_eq!(
                strip_secret_references(value),
                value,
                "{value} must be left in place for the value rules"
            );
            // A `${` that is not a reference is a malformed reference, which fails closed.
            assert!(
                looks_like_secret_value(value),
                "{value} must be rejected as a malformed reference"
            );
        }

        assert_json_rejected(
            &json!({ "local_key": "${a1b2c3d4e5f6g7h8}" }),
            "a credential-shaped single segment under local_key",
        );
        assert_json_rejected(
            &json!({ "password": "${Hunter2pass}" }),
            "a mixed-case single segment under password",
        );
        assert_json_rejected(
            &json!({ "note": "${a1b2c3d4e5f6g7h8}" }),
            "a credential-shaped single segment under an innocuous key",
        );

        // Real references are untouched.
        for value in [
            "${HOME_API_TOKEN}",
            "secret://vault/home-api",
            "${trigger.payload.level}",
            "${a.b}",
        ] {
            assert!(is_secret_reference(value), "{value} must be a reference");
            assert_value_accepted(value);
        }
    }

    #[test]
    fn a_credential_split_across_reference_name_separators_is_rejected() {
        // Two 31-digit hex runs behind `_` and `.`: each segment is too short to trip a
        // blob rule, but the name with the separators removed is one 62-character blob.
        let hex_split = "${_0123456789abcdef0123456789abcde._fedcba9876543210fedcba98765432}";
        // 24 + 1 + 23 base36 characters, exactly the longest accepted `secret://` name.
        let base36_split = "secret://abcdefghij0123456789klmn.opqrstuvwxyz0123456789a";

        for value in [hex_split, base36_split] {
            assert!(
                !is_secret_reference(value),
                "{value} must not be a reference"
            );
            assert_eq!(
                strip_secret_references(value),
                value,
                "{value} must be left in place for the value rules"
            );
            assert!(
                looks_like_secret_value(value),
                "{value} must be rejected as a secret"
            );
            assert_json_rejected(
                &json!({ "token": value }),
                "a split credential under a secret key",
            );
            assert_json_rejected(
                &json!({ "note": value }),
                "a split credential under an innocuous key",
            );
        }
    }

    #[test]
    fn url_query_values_get_the_full_rule_set() {
        // A 36-character mixed-case token in a query value: a path chunk would have been
        // exempt from the entropy and opaque-blob rules.
        for value in [
            "https://h/x?access_token=aB3dEfGhIjKlMnOpQrStUvWxYz0123456789",
            "https://h/x?v=aB3dEfGhIjKlMnOpQrStUvWxYz0123456789",
            "https://h/x?key=0123456789abcdef0123456789abcdef",
            "https://h/x?next=/things/lamp&token=ghp_EXAMPLEexampleEXAMPLEexample1234",
            "https://h/x?signature=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.EXAMPLEsignature",
        ] {
            assert!(
                looks_like_secret_value(value),
                "{value} must be rejected as a secret"
            );
            assert_json_rejected(&json!({ "note": value }), "a credential in a query value");
        }

        // The scheme words that name a query parameter are refused when a credential-shaped
        // token follows them, and stay ordinary when nothing does.
        for value in [
            "access_token abcdefghijklmnop",
            "refresh_token abcdefghijklmnop",
            "id_token abcdefghijklmnop",
            "client_secret abcdefghijklmnop",
            "secret_key abcdefghijklmnop",
            "signature abcdefghijklmnop",
        ] {
            assert!(
                looks_like_secret_value(value),
                "{value} must be rejected as a secret"
            );
        }
        for value in [
            "access_token none",
            "refresh_token required",
            "id_token absent",
            "client_secret rotated",
            "secret_key managed",
            "signature verified",
        ] {
            assert_value_accepted(value);
        }

        // An ordinary query string is still ordinary.
        assert_value_accepted(
            "rtsp://192.168.1.30:554/Streaming/Channels/101?transportmode=unicast",
        );
    }

    #[test]
    fn a_secret_key_needs_a_reference_whatever_the_value_type() {
        for doc in [
            json!({ "token": ["hunter2"] }),
            json!({ "token": { "v": "hunter2" } }),
            json!({ "token": { "v": "ghp_EXAMPLEexampleEXAMPLEexample1234" } }),
            json!({ "token": 1234 }),
            json!({ "token": true }),
            json!({ "token": null }),
            json!({ "password": ["hunter2"] }),
            json!({ "local_key": { "v": "hunter2" } }),
        ] {
            assert_json_rejected(&doc, "a non-string value under a secret key");
        }

        for text in [
            "token = [\"hunter2\"]\n",
            "[token]\nv = \"hunter2\"\n",
            "token = 1234\n",
            "token = true\n",
        ] {
            assert!(
                matches!(
                    scan_toml_for_secrets(text),
                    Err(ConfigError::SecretRejected { .. })
                ),
                "{text:?} must be refused by the TOML scanner"
            );
        }

        // A full reference still satisfies a secret key, and the allowlist still does not
        // need one.
        assert!(scan_json_for_secrets(&json!({ "token": "${HOME_API_TOKEN}" })).is_ok());
        assert!(scan_json_for_secrets(&json!({ "token": "secret://vault/home-api" })).is_ok());
        for doc in [
            json!({ "max_tokens": 1024 }),
            json!({ "password_required": true }),
            json!({ "auth": "none" }),
            json!({ "friendly_names": { "/things/people/pat": "Pat" } }),
        ] {
            assert!(
                scan_json_for_secrets(&doc).is_ok(),
                "{doc:#} must be accepted"
            );
        }
    }

    // -- residual false positives: ordinary configuration must stay acceptable --------

    #[test]
    fn short_string_arrays_are_not_treated_as_split_keys() {
        for doc in [
            json!({ "scenes": ["scene1", "scene2", "scene3", "scene4", "scene5", "scene6"] }),
            json!({ "colours": ["ff0000", "00ff00", "0000ff", "ffff00", "ff00ff", "00ffff"] }),
        ] {
            assert!(
                scan_json_for_secrets(&doc).is_ok(),
                "{doc:#} must be accepted"
            );
        }
        assert!(scan_toml_for_secrets(
            "scenes = [\"scene1\", \"scene2\", \"scene3\", \"scene4\", \"scene5\", \"scene6\"]\n"
        )
        .is_ok());

        // A real credential split across elements is still caught: by length, by prefix
        // and by JWT shape.
        let split_key = ["aB3dE5fG7hJ9kL2mN4pQ6r", "S8tU0vW1xY2zA3bC4d"];
        assert_eq!(split_key.concat().len(), 40);
        for doc in [
            json!({ "parts": split_key }),
            json!({ "parts": ["ghp_EXAMPLEexampleEXA", "MPLEexample1234"] }),
            json!({ "parts": ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.", "EXAMPLEsignature"] }),
        ] {
            assert_json_rejected(&doc, "a credential split across array elements");
        }
    }

    #[test]
    fn integer_arrays_are_only_keys_when_they_look_random() {
        // Twenty-four hourly brightness values: a curve, not key material.
        let brightness = [
            0, 0, 0, 0, 0, 0, 10, 30, 60, 90, 100, 100, 100, 90, 60, 30, 10, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(
            scan_json_for_secrets(&json!({ "brightness": brightness })).is_ok(),
            "an hourly brightness curve must be accepted"
        );
        assert!(scan_toml_for_secrets(
            "brightness = [0, 0, 0, 0, 0, 0, 10, 30, 60, 90, 100, 100, 100, 90, 60, 30, 10, 0, 0, 0, 0, 0, 0, 0]\n"
        )
        .is_ok());

        // Sixteen random-looking bytes are still a raw key.
        let key_bytes = [
            214u8, 123, 7, 201, 88, 14, 173, 240, 31, 96, 152, 77, 5, 188, 239, 110,
        ];
        assert_json_rejected(
            &json!({ "key_material": key_bytes }),
            "a 16-byte random-looking array",
        );
    }

    #[test]
    fn a_scheme_word_followed_by_a_path_is_ordinary() {
        for value in [
            "Basic /things/kitchen/light",
            "Bearer /things/hall/lamp",
            "Bearer https://example.test/things/lamp",
        ] {
            assert_value_accepted(value);
        }

        // A scheme word followed by a credential is still refused.
        for value in [
            "Bearer sk-test-EXAMPLE0000000000000000",
            "Bearer abcdefghijklmnop",
            "Basic dXNlcjpwYXNzd29yZA==",
        ] {
            assert!(
                looks_like_secret_value(value),
                "{value} must be rejected as a secret"
            );
        }
    }

    #[test]
    fn a_credential_prefix_needs_a_body() {
        for value in ["ASIA HQ", "sk-lights", "AKIA", "AKIA", "npm_run", "ghp_"] {
            assert_value_accepted(value);
        }
        assert_value_accepted("/things/sk-lights/level");

        for value in [
            "ghp_EXAMPLEexampleEXAMPLEexample1234",
            "sk-test-EXAMPLE0000000000000000",
            "AKIAIOSFODNN7EXAMPLE",
        ] {
            assert!(
                looks_like_secret_value(value),
                "{value} must be rejected as a secret"
            );
        }
    }

    #[test]
    fn a_full_ipv6_address_is_not_a_hex_blob() {
        for value in [
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "2001:db8::8a2e:370:7334",
            "fe80::1",
        ] {
            assert_value_accepted(value);
        }

        // A twelve-group separator blob and a `0x`-prefixed hex string are still keys.
        let hex64 = format!("0x{}", "0123456789abcdef".repeat(4));
        for value in [
            "aab:bcc:cdd:dee:eff:001:122:334:455:667:788:99a".to_string(),
            "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb".to_string(),
            hex64,
        ] {
            assert!(
                looks_like_secret_value(&value),
                "{value} must be rejected as a secret"
            );
            assert_json_rejected(&json!({ "note": value }), "a hex blob");
        }
    }
}
