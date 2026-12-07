//! Z-Wave network management through a Z-Wave JS Server: adding devices (inclusion, with
//! S2 security-class approval and DSK PIN entry), removing devices (exclusion), and
//! rebuilding routes (the operation older servers call "healing the network").
//!
//! This module is pure: it parses Totem requests and server events into closed types and
//! drives one [`InclusionSession`] state machine. It owns no socket, clock or task; the
//! WebSocket shell in [`crate::adapter`] feeds it and puts the [`ControllerCommand`]s it
//! returns on the wire.
//!
//! # Parse, don't validate
//!
//! Every value that crosses a boundary becomes a type that can only hold a legal value:
//!
//! - [`DskPin`]: exactly five ASCII digits in `00000..=65535`. Its `Debug` never shows the
//!   digits, and its storage is overwritten when it is dropped.
//! - [`SecurityClass`] and [`InclusionStrategy`]: closed enums, with the Z-Wave JS numeric
//!   codes kept inside this module.
//! - [`SecurityGrant`]: the only value that can become a `grant security classes` reply. It
//!   never grants a class the device did not ask for, and it never grants *fewer* classes
//!   than asked (for example dropping `S2 Access Control` from a door lock) unless the
//!   request says so with `allow_downgrade`.
//! - [`PartialDsk`]: the device key the server shows while waiting for the PIN.
//! - [`ControllerEvent`]: one closed enum for every server event this module reacts to; a
//!   known event with unusable arguments is a [`ProtocolError::Malformed`], never a panic.
//!
//! # Constraints liberate
//!
//! [`InclusionSession::plan`] refuses every action that is not legal in the current
//! [`InclusionSessionState`], *before* anything is sent: no PIN without a PIN prompt, no
//! grant without a grant prompt, no exclusion in the middle of an inclusion, and no weak or
//! insecure inclusion without `allow_weak_security`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::protocol::{
    ClientCommand, InclusionGrantWire, InclusionOptionsWire, ProtocolError,
    RebuildRoutesOptionsWire, ZwaveEvent, ZwaveNode, MAX_SUPPORTED_SCHEMA_VERSION,
};

/// Number of digits in a DSK PIN.
pub const DSK_PIN_LEN: usize = 5;

/// First Z-Wave JS Server schema version that names route rebuilding
/// `controller.begin_rebuilding_routes`; older servers only know
/// `controller.begin_healing_network`.
pub const REBUILD_ROUTES_MIN_SCHEMA_VERSION: u32 = 32;

/// First Z-Wave JS Server schema version whose `controller.begin_inclusion` takes the
/// `options` object (with a strategy) and that sends the S2 grant and PIN prompts.
pub const S2_INCLUSION_MIN_SCHEMA_VERSION: u32 = 8;

/// First Z-Wave JS Server schema version with `controller.cancel_secure_bootstrap_s2`.
pub const CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION: u32 = 40;

/// Z-Wave `KEXFailType.BootstrappingCanceled`: the reason sent when a person cancels S2
/// bootstrapping.
pub const KEX_FAIL_BOOTSTRAPPING_CANCELED: u8 = 0x06;

/// Error code a Z-Wave JS Server returns for a command it does not know.
pub const UNKNOWN_COMMAND_ERROR_CODE: &str = "unknown_command";

/// Upper bound on route-rebuild entries kept from one server event.
pub const MAX_ROUTE_ENTRIES: usize = 1024;

/// Number of five-digit groups shown in a partial DSK (the full DSK has eight; the first
/// one is the PIN).
const PARTIAL_DSK_GROUPS: usize = 7;

// ---------------------------------------------------------------------------
// DSK PIN
// ---------------------------------------------------------------------------

/// Why a DSK PIN was refused. The message never repeats the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DskPinError {
    /// Something other than the ASCII digits `0`-`9` was given.
    #[error("a device PIN contains only the digits 0 to 9")]
    NotDigits,
    /// Not exactly five digits.
    #[error("a device PIN is exactly 5 digits")]
    WrongLength,
    /// Five digits above `65535`.
    #[error("a device PIN is at most 65535")]
    OutOfRange,
}

/// The five-digit PIN printed on an S2 device, the first block of its DSK.
///
/// Holds exactly five ASCII digits whose value is in `0..=65535`; leading zeros are kept
/// (`"01234"` is a valid PIN and is sent as written). `Debug` is redacted, there is no
/// `Display`, and the digits are overwritten when the value is dropped. Only
/// [`DskPin::expose`] and serialization onto the wire read them.
#[derive(Clone, PartialEq, Eq)]
pub struct DskPin([u8; DSK_PIN_LEN]);

impl DskPin {
    /// Parses a PIN, refusing anything that is not exactly five digits in `00000..=65535`.
    pub fn parse(raw: &str) -> Result<Self, DskPinError> {
        let bytes = raw.as_bytes();
        if !bytes.iter().all(u8::is_ascii_digit) {
            return Err(DskPinError::NotDigits);
        }
        if bytes.len() != DSK_PIN_LEN {
            return Err(DskPinError::WrongLength);
        }
        let mut digits = [0u8; DSK_PIN_LEN];
        let mut value: u32 = 0;
        for (slot, byte) in digits.iter_mut().zip(bytes) {
            *slot = *byte;
            value = value * 10 + u32::from(byte - b'0');
        }
        if value > u32::from(u16::MAX) {
            digits.fill(0);
            std::hint::black_box(&mut digits);
            return Err(DskPinError::OutOfRange);
        }
        Ok(Self(digits))
    }

    /// Returns the digits, for the one place that must send them to the server.
    pub fn expose(&self) -> &str {
        // Only ASCII digits are ever stored, so this cannot fail.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Debug for DskPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DskPin(<redacted>)")
    }
}

impl Drop for DskPin {
    fn drop(&mut self) {
        // Best effort without `unsafe`: overwrite, then keep the store from being elided.
        self.0 = [0; DSK_PIN_LEN];
        std::hint::black_box(&mut self.0);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Serialize for DskPin {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for DskPin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // A number or any other shape is refused with a fixed message: serde's own
        // "invalid type: integer `12345`" would echo the PIN back.
        let raw = String::deserialize(deserializer)
            .map_err(|_| de::Error::custom("a device PIN is a string of exactly 5 digits"))?;
        let mut bytes = raw.into_bytes();
        let parsed = std::str::from_utf8(&bytes)
            .map_err(|_| DskPinError::NotDigits)
            .and_then(DskPin::parse);
        bytes.fill(0);
        std::hint::black_box(&mut bytes);
        parsed.map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Partial DSK
// ---------------------------------------------------------------------------

/// The part of a device's DSK the server shows while it waits for the PIN: seven groups
/// of five digits, rendered `-bbbbb-ccccc-ddddd-eeeee-fffff-ggggg-hhhhh`.
///
/// It is derived from the device's public key and printed on its label, so it is not a
/// secret; a person compares it with the label before typing the PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialDsk([u16; PARTIAL_DSK_GROUPS]);

impl PartialDsk {
    /// Parses the server's partial DSK.
    ///
    /// Accepts the seven-group form with or without its leading `-`, and the eight-group
    /// form whose first (PIN) group is masked (`xxxxx`, `_____`).
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let malformed = || ProtocolError::Malformed("the device key (DSK) is not readable".into());
        let trimmed = raw.trim();
        let mut groups: Vec<&str> = trimmed.split('-').collect();
        if groups.len() == PARTIAL_DSK_GROUPS + 1 {
            let first = groups[0];
            let masked = first.is_empty()
                || (first.len() == DSK_PIN_LEN
                    && first.chars().all(|c| matches!(c, 'x' | 'X' | '_' | '*')));
            if !masked {
                return Err(malformed());
            }
            groups.remove(0);
        }
        if groups.len() != PARTIAL_DSK_GROUPS {
            return Err(malformed());
        }
        let mut parsed = [0u16; PARTIAL_DSK_GROUPS];
        for (slot, group) in parsed.iter_mut().zip(groups) {
            if group.len() != DSK_PIN_LEN || !group.bytes().all(|b| b.is_ascii_digit()) {
                return Err(malformed());
            }
            *slot = group.parse::<u16>().map_err(|_| malformed())?;
        }
        Ok(Self(parsed))
    }

    /// Returns the seven groups.
    pub fn groups(&self) -> [u16; PARTIAL_DSK_GROUPS] {
        self.0
    }
}

impl fmt::Display for PartialDsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for group in self.0 {
            write!(f, "-{group:05}")?;
        }
        Ok(())
    }
}

impl Serialize for PartialDsk {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

// ---------------------------------------------------------------------------
// Security classes and strategies
// ---------------------------------------------------------------------------

/// A Z-Wave security class a device can be granted during inclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityClass {
    /// S2 Unauthenticated: encrypted, no PIN check.
    S2Unauthenticated,
    /// S2 Authenticated: encrypted, PIN checked.
    S2Authenticated,
    /// S2 Access Control: the class door locks and garage doors use.
    S2AccessControl,
    /// S0, the legacy scheme.
    S0Legacy,
}

impl SecurityClass {
    /// Every class, highest first.
    pub const ALL: [SecurityClass; 4] = [
        SecurityClass::S2AccessControl,
        SecurityClass::S2Authenticated,
        SecurityClass::S2Unauthenticated,
        SecurityClass::S0Legacy,
    ];

    /// Z-Wave JS numeric code (`SecurityClass` enum in the driver).
    pub fn wire_code(self) -> u8 {
        match self {
            Self::S2Unauthenticated => 0,
            Self::S2Authenticated => 1,
            Self::S2AccessControl => 2,
            Self::S0Legacy => 7,
        }
    }

    /// Parses a Z-Wave JS numeric code.
    pub fn from_wire_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::S2Unauthenticated),
            1 => Some(Self::S2Authenticated),
            2 => Some(Self::S2AccessControl),
            7 => Some(Self::S0Legacy),
            _ => None,
        }
    }

    /// Name used in Totem payloads.
    pub fn name(self) -> &'static str {
        match self {
            Self::S2Unauthenticated => "s2_unauthenticated",
            Self::S2Authenticated => "s2_authenticated",
            Self::S2AccessControl => "s2_access_control",
            Self::S0Legacy => "s0_legacy",
        }
    }
}

impl fmt::Display for SecurityClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How the controller should secure a device it is about to add.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InclusionStrategy {
    /// Let Z-Wave JS pick: S2 when the device supports it, otherwise S0 only where needed.
    #[default]
    Default,
    /// Require S2.
    SecurityS2,
    /// Legacy S0. Weak; needs `allow_weak_security`.
    SecurityS0,
    /// No encryption at all. Needs `allow_weak_security`.
    Insecure,
}

impl InclusionStrategy {
    /// Z-Wave JS numeric code (`InclusionStrategy` enum in the driver).
    pub fn wire_code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Insecure => 2,
            Self::SecurityS0 => 3,
            Self::SecurityS2 => 4,
        }
    }

    /// Parses a Z-Wave JS numeric code. SmartStart (`1`) is not a strategy a person starts.
    pub fn from_wire_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Default),
            2 => Some(Self::Insecure),
            3 => Some(Self::SecurityS0),
            4 => Some(Self::SecurityS2),
            _ => None,
        }
    }

    /// `true` for strategies that add a device with weak (S0) or no encryption.
    pub fn is_weak(self) -> bool {
        matches!(self, Self::SecurityS0 | Self::Insecure)
    }

    /// Name used in Totem payloads.
    pub fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::SecurityS2 => "security_s2",
            Self::SecurityS0 => "security_s0",
            Self::Insecure => "insecure",
        }
    }
}

impl fmt::Display for InclusionStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The security classes a person approved for a device, checked against what it asked for.
///
/// The only way to build one is [`SecurityGrant::decide`], so a grant that adds a class the
/// device never asked for, or silently drops one it did, cannot reach the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGrant {
    classes: BTreeSet<SecurityClass>,
    client_side_auth: bool,
}

impl SecurityGrant {
    /// Checks `chosen` against `requested`.
    ///
    /// - every chosen class must have been requested;
    /// - leaving out any requested class is a downgrade and needs `allow_downgrade`. This is
    ///   what stops a door lock that asked for S2 Access Control from quietly joining with
    ///   less.
    ///
    /// `client_side_auth` is copied from the device's request: it is the device's answer,
    /// not something to approve.
    pub fn decide(
        requested: &BTreeSet<SecurityClass>,
        client_side_auth: bool,
        chosen: &[SecurityClass],
        allow_downgrade: bool,
    ) -> Result<Self, ControllerError> {
        let classes: BTreeSet<SecurityClass> = chosen.iter().copied().collect();
        if let Some(extra) = classes.iter().find(|class| !requested.contains(class)) {
            return Err(ControllerError::ClassNotRequested(*extra));
        }
        let dropped: Vec<SecurityClass> = SecurityClass::ALL
            .into_iter()
            .filter(|class| requested.contains(class) && !classes.contains(class))
            .collect();
        if !dropped.is_empty() && !allow_downgrade {
            return Err(ControllerError::DowngradeNotApproved { dropped });
        }
        Ok(Self {
            classes,
            client_side_auth,
        })
    }

    /// The classes being granted.
    pub fn classes(&self) -> &BTreeSet<SecurityClass> {
        &self.classes
    }

    /// Whether the device authenticates itself (no PIN prompt follows).
    pub fn client_side_auth(&self) -> bool {
        self.client_side_auth
    }

    fn to_wire(&self) -> InclusionGrantWire {
        InclusionGrantWire {
            security_classes: self.classes.iter().map(|class| class.wire_code()).collect(),
            client_side_auth: self.client_side_auth,
        }
    }
}

/// Where one node is in a route rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRebuildStatus {
    /// Not rebuilt yet.
    Pending,
    /// Routes rebuilt.
    Done,
    /// The node could not be reached or refused.
    Failed,
    /// Left out (for example a sleeping node).
    Skipped,
}

impl RouteRebuildStatus {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "done" => Some(Self::Done),
            "failed" => Some(Self::Failed),
            "skipped" => Some(Self::Skipped),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Totem requests
// ---------------------------------------------------------------------------

/// One `zwave.controller@1` request, parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerAction {
    /// Put the controller in inclusion mode.
    BeginInclusion {
        /// Security to use; `default` when omitted.
        #[serde(default)]
        strategy: InclusionStrategy,
        /// Must be `true` for `security_s0` or `insecure`.
        #[serde(default)]
        allow_weak_security: bool,
    },
    /// Leave inclusion mode, abandoning a device half way through.
    StopInclusion,
    /// Answer the device's request for security classes.
    GrantSecurityClasses {
        /// Classes to grant; each must have been requested.
        classes: Vec<SecurityClass>,
        /// Must be `true` to grant fewer classes than the device asked for.
        #[serde(default)]
        allow_downgrade: bool,
    },
    /// Enter the five-digit PIN from the device's label.
    EnterDskPin {
        /// The PIN.
        pin: DskPin,
    },
    /// Put the controller in exclusion mode.
    BeginExclusion,
    /// Leave exclusion mode.
    StopExclusion,
    /// Rebuild routes for the whole network.
    BeginRebuildingRoutes {
        /// Also rebuild routes for battery devices (they are skipped otherwise).
        #[serde(default)]
        include_sleeping: bool,
    },
    /// Stop rebuilding routes.
    StopRebuildingRoutes,
}

impl ControllerAction {
    /// The action's name as written in a request.
    pub fn name(&self) -> &'static str {
        match self {
            Self::BeginInclusion { .. } => "begin_inclusion",
            Self::StopInclusion => "stop_inclusion",
            Self::GrantSecurityClasses { .. } => "grant_security_classes",
            Self::EnterDskPin { .. } => "enter_dsk_pin",
            Self::BeginExclusion => "begin_exclusion",
            Self::StopExclusion => "stop_exclusion",
            Self::BeginRebuildingRoutes { .. } => "begin_rebuilding_routes",
            Self::StopRebuildingRoutes => "stop_rebuilding_routes",
        }
    }
}

/// Why a controller action was refused before anything was sent.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ControllerError {
    /// The action does not fit the current phase.
    #[error("'{action}' is not possible while the Z-Wave controller is {phase}")]
    IllegalTransition {
        /// Current phase.
        phase: &'static str,
        /// Refused action.
        action: &'static str,
    },
    /// A weak or insecure inclusion was asked for without saying so.
    #[error(
        "adding a device with {strategy} leaves it weakly protected or unprotected; ask again with allow_weak_security set to true to approve that"
    )]
    WeakSecurityNotApproved {
        /// The weak strategy.
        strategy: InclusionStrategy,
    },
    /// The connected server is too old for this action.
    #[error(
        "the Z-Wave server speaks schema {schema_version}; '{action}' needs schema {needed} or later"
    )]
    ServerTooOld {
        /// Refused action.
        action: &'static str,
        /// Negotiated schema version.
        schema_version: u32,
        /// Lowest schema version that supports the action.
        needed: u32,
    },
    /// A class the device did not ask for.
    #[error("the device did not ask for {0}, so it cannot be granted")]
    ClassNotRequested(SecurityClass),
    /// Fewer classes than asked for, without approval.
    #[error(
        "the device asked for {}, which this grant leaves out; ask again with allow_downgrade set to true to approve the lower security",
        class_list(.dropped)
    )]
    DowngradeNotApproved {
        /// Requested classes left out.
        dropped: Vec<SecurityClass>,
    },
}

impl ControllerError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::IllegalTransition { .. } => "illegal_transition",
            Self::WeakSecurityNotApproved { .. } => "weak_security_not_approved",
            Self::ServerTooOld { .. } => "server_too_old",
            Self::ClassNotRequested(_) => "class_not_requested",
            Self::DowngradeNotApproved { .. } => "downgrade_not_approved",
        }
    }
}

fn class_list(classes: &[SecurityClass]) -> String {
    classes
        .iter()
        .map(|class| class.name())
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------
// Commands sent to the server
// ---------------------------------------------------------------------------

/// A controller command, ready to put on the wire once it has a message id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerCommand {
    /// `controller.begin_inclusion`.
    BeginInclusion(InclusionStrategy),
    /// `controller.stop_inclusion`.
    StopInclusion,
    /// `controller.grant_security_classes`.
    GrantSecurityClasses(SecurityGrant),
    /// `controller.validate_dsk_and_enter_pin`.
    ValidateDskAndEnterPin(DskPin),
    /// `controller.cancel_secure_bootstrap_s2`: abandons S2 bootstrapping while the server
    /// waits for a grant or a PIN. `controller.stop_inclusion` only leaves inclusion mode,
    /// which the controller has already left once a device is found.
    CancelSecureBootstrap,
    /// `controller.begin_exclusion`.
    BeginExclusion,
    /// `controller.stop_exclusion`.
    StopExclusion,
    /// `controller.begin_rebuilding_routes` (legacy `controller.begin_healing_network`).
    BeginRebuildingRoutes {
        /// Include battery devices.
        include_sleeping: bool,
    },
    /// `controller.stop_rebuilding_routes` (legacy `controller.stop_healing_network`).
    StopRebuildingRoutes,
}

impl ControllerCommand {
    /// Builds the wire frame. `legacy` selects the pre-schema-32 route-rebuild names.
    pub fn to_client_command(&self, message_id: u64, legacy: bool) -> ClientCommand {
        match self {
            Self::BeginInclusion(strategy) => ClientCommand::BeginInclusion {
                message_id,
                options: InclusionOptionsWire {
                    strategy: strategy.wire_code(),
                },
            },
            Self::StopInclusion => ClientCommand::StopInclusion { message_id },
            Self::GrantSecurityClasses(grant) => ClientCommand::GrantSecurityClasses {
                message_id,
                inclusion_grant: grant.to_wire(),
            },
            Self::ValidateDskAndEnterPin(pin) => ClientCommand::ValidateDskAndEnterPin {
                message_id,
                pin: pin.clone(),
            },
            Self::CancelSecureBootstrap => ClientCommand::CancelSecureBootstrapS2 {
                message_id,
                reason: KEX_FAIL_BOOTSTRAPPING_CANCELED,
            },
            Self::BeginExclusion => ClientCommand::BeginExclusion { message_id },
            Self::StopExclusion => ClientCommand::StopExclusion { message_id },
            Self::BeginRebuildingRoutes { include_sleeping } => {
                if legacy {
                    ClientCommand::BeginHealingNetwork { message_id }
                } else {
                    ClientCommand::BeginRebuildingRoutes {
                        message_id,
                        options: RebuildRoutesOptionsWire {
                            include_sleeping: *include_sleeping,
                        },
                    }
                }
            }
            Self::StopRebuildingRoutes => {
                if legacy {
                    ClientCommand::StopHealingNetwork { message_id }
                } else {
                    ClientCommand::StopRebuildingRoutes { message_id }
                }
            }
        }
    }

    /// `true` when an older server knows this command under another name.
    pub fn has_legacy_form(&self) -> bool {
        matches!(
            self,
            Self::BeginRebuildingRoutes { .. } | Self::StopRebuildingRoutes
        )
    }
}

/// Reads a controller command's `result` payload: `{ "success": false }` is a refusal even
/// when the frame itself says `success: true`.
pub fn controller_result_refused(result: Option<&Value>) -> bool {
    match result {
        Some(Value::Bool(false)) => true,
        Some(Value::Object(map)) => map.get("success") == Some(&Value::Bool(false)),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Server events
// ---------------------------------------------------------------------------

/// A server event that changes the controller session or the set of devices.
#[derive(Debug, Clone, PartialEq)]
pub enum ControllerEvent {
    /// `inclusion started`.
    InclusionStarted {
        /// Strategy, when the server reports it.
        strategy: Option<InclusionStrategy>,
    },
    /// `inclusion stopped`: the controller left inclusion mode.
    InclusionStopped,
    /// `inclusion failed` or `inclusion aborted`.
    InclusionFailed,
    /// `node found`: a device answered; security bootstrapping follows.
    NodeFound,
    /// `grant security classes`: the device asks for these classes.
    GrantSecurityClasses {
        /// Requested classes.
        requested_classes: BTreeSet<SecurityClass>,
        /// Whether the device authenticates itself.
        client_side_auth: bool,
    },
    /// `validate dsk and enter pin`: the server waits for the PIN.
    ValidateDskAndEnterPin {
        /// The DSK without its PIN group.
        partial_dsk: PartialDsk,
    },
    /// `node added`.
    NodeAdded {
        /// The added node, as far as the server knows it yet.
        node: Box<ZwaveNode>,
        /// `true` when the device joined with less security than it supports.
        low_security: bool,
    },
    /// A node's `ready` event: its interview finished and its values are known.
    NodeReady {
        /// The interviewed node.
        node: Box<ZwaveNode>,
    },
    /// `node removed`.
    NodeRemoved {
        /// The removed node.
        node_id: u16,
    },
    /// `exclusion started`.
    ExclusionStarted,
    /// `exclusion stopped`.
    ExclusionStopped,
    /// `exclusion failed`.
    ExclusionFailed,
    /// `rebuild routes progress` (legacy `heal network progress`).
    RebuildRoutesProgress {
        /// Per-node status.
        progress: BTreeMap<u16, RouteRebuildStatus>,
    },
    /// `rebuild routes done` (legacy `heal network done`).
    RebuildRoutesDone {
        /// Per-node outcome.
        result: BTreeMap<u16, RouteRebuildStatus>,
    },
}

impl ControllerEvent {
    /// Parses one server event.
    ///
    /// `Ok(None)` means the event is not a controller-management event (for example a
    /// `value updated` push) and should go to value projection. A known event whose
    /// arguments are unusable is an error, so the caller can log it and keep the session as
    /// it was.
    ///
    /// Arguments are read from the event's top level, where real servers put them
    /// (`requested`, `dsk`, `node`, `result`, `progress`, `nodeState`), or else from
    /// `args`.
    pub fn parse(event: &ZwaveEvent) -> Result<Option<Self>, ProtocolError> {
        if event.is_node_source() {
            return match event.event.as_str() {
                "ready" => {
                    let node = node_from(event, &["nodeState", "node"], event.node_id)?;
                    Ok(Some(Self::NodeReady {
                        node: Box::new(node),
                    }))
                }
                _ => Ok(None),
            };
        }

        let parsed = match event.event.as_str() {
            // Schema 37 and later send `strategy`; older servers send only `secure`.
            "inclusion started" => Self::InclusionStarted {
                strategy: event
                    .field("strategy")
                    .and_then(Value::as_i64)
                    .and_then(InclusionStrategy::from_wire_code),
            },
            "inclusion stopped" => Self::InclusionStopped,
            "inclusion failed" | "inclusion aborted" => Self::InclusionFailed,
            "node found" => Self::NodeFound,
            "grant security classes" => parse_grant_request(event)?,
            "validate dsk and enter pin" => {
                let dsk = event
                    .field("dsk")
                    .and_then(Value::as_str)
                    .ok_or_else(|| malformed("'validate dsk and enter pin' has no 'dsk'"))?;
                Self::ValidateDskAndEnterPin {
                    partial_dsk: PartialDsk::parse(dsk)?,
                }
            }
            "node added" => {
                let node = node_from(event, &["node"], None)?;
                let low_security = event
                    .field("result")
                    .and_then(|result| result.get("lowSecurity"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Self::NodeAdded {
                    node: Box::new(node),
                    low_security,
                }
            }
            "node removed" => Self::NodeRemoved {
                node_id: removed_node_id(event)
                    .ok_or_else(|| malformed("'node removed' has no usable node id"))?,
            },
            "exclusion started" => Self::ExclusionStarted,
            "exclusion stopped" => Self::ExclusionStopped,
            "exclusion failed" => Self::ExclusionFailed,
            "rebuild routes progress" | "heal network progress" => Self::RebuildRoutesProgress {
                progress: route_map(event, "progress")?,
            },
            "rebuild routes done" | "heal network done" => Self::RebuildRoutesDone {
                result: route_map(event, "result")?,
            },
            _ => return Ok(None),
        };
        Ok(Some(parsed))
    }
}

fn malformed(detail: &str) -> ProtocolError {
    ProtocolError::Malformed(detail.to_string())
}

fn parse_grant_request(event: &ZwaveEvent) -> Result<ControllerEvent, ProtocolError> {
    let requested = event
        .field("requested")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("'grant security classes' has no 'requested' object"))?;
    let codes = requested
        .get("securityClasses")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("'grant security classes' has no 'securityClasses' list"))?;
    let mut requested_classes = BTreeSet::new();
    for code in codes {
        let class = code
            .as_i64()
            .and_then(SecurityClass::from_wire_code)
            .ok_or_else(|| malformed("'grant security classes' names an unknown class"))?;
        requested_classes.insert(class);
    }
    if requested_classes.is_empty() {
        return Err(malformed("'grant security classes' asks for no class"));
    }
    let client_side_auth = match requested.get("clientSideAuth") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(malformed("'clientSideAuth' is not a boolean")),
    };
    Ok(ControllerEvent::GrantSecurityClasses {
        requested_classes,
        client_side_auth,
    })
}

fn node_from(
    event: &ZwaveEvent,
    keys: &[&str],
    fallback_id: Option<u16>,
) -> Result<ZwaveNode, ProtocolError> {
    let raw = keys
        .iter()
        .find_map(|key| event.field(key))
        .filter(|raw| raw.is_object())
        .ok_or_else(|| malformed("the event carries no node"))?;
    let mut raw = raw.clone();
    if let (Some(node_id), Some(map)) = (fallback_id, raw.as_object_mut()) {
        map.entry("nodeId").or_insert(Value::from(node_id));
    }
    ZwaveNode::from_json(raw)
}

fn removed_node_id(event: &ZwaveEvent) -> Option<u16> {
    let read =
        |raw: Option<&Value>| raw.map(|raw| raw.as_u64().and_then(|id| u16::try_from(id).ok()));
    let direct = read(event.field("nodeId"));
    let nested = read(event.field("node").and_then(|node| node.get("nodeId")));
    // A node id that is present but unusable is refused rather than replaced by another.
    match (direct, nested) {
        (Some(id), _) | (None, Some(id)) => id,
        (None, None) => event.node_id,
    }
}

fn route_map(
    event: &ZwaveEvent,
    key: &str,
) -> Result<BTreeMap<u16, RouteRebuildStatus>, ProtocolError> {
    let entries: &Map<String, Value> =
        event.field(key).and_then(Value::as_object).ok_or_else(|| {
            ProtocolError::Malformed(format!("route rebuild event has no '{key}' map"))
        })?;
    let mut map = BTreeMap::new();
    for (node, status) in entries {
        if map.len() >= MAX_ROUTE_ENTRIES {
            break;
        }
        // One unreadable entry is display information only; skip it, keep the rest.
        let Ok(node_id) = node.trim().parse::<u16>() else {
            continue;
        };
        let Some(status) = status.as_str().and_then(RouteRebuildStatus::parse) else {
            continue;
        };
        map.insert(node_id, status);
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// Controller state from the snapshot
// ---------------------------------------------------------------------------

/// The controller's own `inclusionState` (schema 14 and later).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ServerInclusionState {
    /// Not including or excluding.
    #[default]
    Idle,
    /// Waiting for a device to include.
    Including,
    /// Waiting for a device to exclude.
    Excluding,
    /// Busy including or excluding a device; which one is not said.
    Busy,
    /// Listening for SmartStart devices.
    SmartStart,
    /// Missing or not a known code.
    Unknown,
}

impl ServerInclusionState {
    fn from_code(code: Option<i64>) -> Self {
        match code {
            Some(0) => Self::Idle,
            Some(1) => Self::Including,
            Some(2) => Self::Excluding,
            Some(3) => Self::Busy,
            Some(4) => Self::SmartStart,
            _ => Self::Unknown,
        }
    }
}

/// What the `start_listening` snapshot says the controller is doing, so a reconnect
/// resumes from the server's word instead of assuming nothing is in progress.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControllerSnapshot {
    /// The controller's inclusion state.
    pub inclusion: ServerInclusionState,
    /// `true` while routes are being rebuilt (`isRebuildingRoutes`, or
    /// `isHealNetworkActive` before schema 32).
    pub rebuilding_routes: bool,
}

impl ControllerSnapshot {
    /// Reads `state.controller`. Never fails: anything missing or unreadable counts as
    /// "not in progress".
    pub fn parse(controller: Option<&Value>) -> Self {
        let Some(controller) = controller.and_then(Value::as_object) else {
            return Self {
                inclusion: ServerInclusionState::Unknown,
                rebuilding_routes: false,
            };
        };
        let flag = |key: &str| controller.get(key).and_then(Value::as_bool);
        Self {
            inclusion: ServerInclusionState::from_code(
                controller.get("inclusionState").and_then(Value::as_i64),
            ),
            rebuilding_routes: flag("isRebuildingRoutes")
                .or_else(|| flag("isHealNetworkActive"))
                .unwrap_or(false),
        }
    }
}

// ---------------------------------------------------------------------------
// Session state machine
// ---------------------------------------------------------------------------

/// Where the controller is in adding, removing or re-routing devices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum InclusionSessionState {
    /// Nothing in progress.
    #[default]
    Idle,
    /// In inclusion mode, waiting for a device.
    Including {
        /// Strategy in use.
        strategy: InclusionStrategy,
    },
    /// The device asked for security classes and the server waits for a grant.
    AwaitingGrant {
        /// Strategy in use.
        strategy: InclusionStrategy,
        /// Classes the device asked for.
        requested_classes: BTreeSet<SecurityClass>,
        /// Whether the device authenticates itself.
        client_side_auth: bool,
    },
    /// The server waits for the PIN from the device's label.
    AwaitingDskPin {
        /// Strategy in use.
        strategy: InclusionStrategy,
        /// The DSK without its PIN group, to compare with the label.
        partial_dsk: PartialDsk,
    },
    /// A device was found or answered; waiting for the server to finish adding it.
    Bootstrapping {
        /// Strategy in use.
        strategy: InclusionStrategy,
    },
    /// In exclusion mode.
    Excluding,
    /// Rebuilding routes.
    #[serde(rename = "rebuilding_routes")]
    Healing {
        /// Per-node progress reported so far.
        #[serde(rename = "route_progress")]
        progress: BTreeMap<u16, RouteRebuildStatus>,
    },
}

impl InclusionSessionState {
    /// Phase name, as published in `zwave.controller_status@1`.
    pub fn phase(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Including { .. } => "including",
            Self::AwaitingGrant { .. } => "awaiting_grant",
            Self::AwaitingDskPin { .. } => "awaiting_dsk_pin",
            Self::Bootstrapping { .. } => "bootstrapping",
            Self::Excluding => "excluding",
            Self::Healing { .. } => "rebuilding_routes",
        }
    }

    /// The inclusion strategy when an inclusion is in progress.
    pub fn inclusion_strategy(&self) -> Option<InclusionStrategy> {
        match self {
            Self::Including { strategy }
            | Self::AwaitingGrant { strategy, .. }
            | Self::AwaitingDskPin { strategy, .. }
            | Self::Bootstrapping { strategy } => Some(*strategy),
            _ => None,
        }
    }

    /// `true` while any step of an inclusion is in progress.
    pub fn is_including(&self) -> bool {
        self.inclusion_strategy().is_some()
    }
}

/// How the last controller operation ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ControllerOutcome {
    /// A device was added.
    NodeAdded {
        /// The new node.
        node_id: u16,
        /// `true` when it joined with less security than it supports.
        low_security: bool,
    },
    /// A device was removed.
    NodeRemoved {
        /// The removed node.
        node_id: u16,
    },
    /// Inclusion was stopped before a device was added.
    InclusionStopped,
    /// Inclusion failed.
    InclusionFailed,
    /// Exclusion was stopped.
    ExclusionStopped,
    /// Exclusion failed.
    ExclusionFailed,
    /// Route rebuilding was stopped.
    RouteRebuildStopped,
    /// Route rebuilding finished.
    RoutesRebuilt {
        /// Per-node outcome.
        result: BTreeMap<u16, RouteRebuildStatus>,
    },
}

/// Payload of `zwave.controller_status@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControllerStatus {
    /// Current phase and its details.
    #[serde(flatten)]
    pub state: InclusionSessionState,
    /// How the last operation ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<ControllerOutcome>,
}

/// A checked step: the state to move to and the command that moves the server there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    next: InclusionSessionState,
    command: ControllerCommand,
    outcome: Option<ControllerOutcome>,
}

impl Transition {
    /// State after the command is sent.
    pub fn next(&self) -> &InclusionSessionState {
        &self.next
    }

    /// Command to send.
    pub fn command(&self) -> &ControllerCommand {
        &self.command
    }
}

/// The controller-management session for one server connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionSession {
    state: InclusionSessionState,
    last: Option<ControllerOutcome>,
    /// Negotiated server schema version; decides which commands exist.
    schema_version: u32,
    /// `true` after this session cancelled an S2 bootstrap, until the server reports how
    /// that inclusion ended. A prompt that arrives in between is stale and is not followed.
    bootstrap_cancelled: bool,
}

/// What one commit changed, kept so a refused command can be undone with
/// [`InclusionSession::rollback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    previous: InclusionSessionState,
    previous_last: Option<ControllerOutcome>,
    committed: InclusionSessionState,
    committed_last: Option<ControllerOutcome>,
}

impl Undo {
    /// State the commit moved to.
    pub fn committed(&self) -> &InclusionSessionState {
        &self.committed
    }
}

impl Default for InclusionSession {
    fn default() -> Self {
        Self::for_schema_version(MAX_SUPPORTED_SCHEMA_VERSION)
    }
}

impl InclusionSession {
    /// A session with nothing in progress, for a server at the newest supported schema.
    pub fn new() -> Self {
        Self::default()
    }

    /// A session with nothing in progress, for a server at `schema_version`.
    pub fn for_schema_version(schema_version: u32) -> Self {
        Self {
            state: InclusionSessionState::Idle,
            last: None,
            schema_version,
            bootstrap_cancelled: false,
        }
    }

    /// A session that resumes what the server's snapshot says is in progress.
    ///
    /// Inclusion mode resumes as `including` with the `default` strategy (the snapshot does
    /// not say which), exclusion mode as `excluding`, and a route rebuild as
    /// `rebuilding_routes`. `Busy` and `SmartStart` do not say what this client could stop,
    /// so they resume as idle; the server refuses anything that does not fit, and a grant
    /// or PIN prompt that arrives later is still followed (see [`InclusionSession::on_event`]).
    pub fn resume(schema_version: u32, snapshot: ControllerSnapshot) -> Self {
        let mut session = Self::for_schema_version(schema_version);
        session.state = match snapshot.inclusion {
            ServerInclusionState::Including => InclusionSessionState::Including {
                strategy: InclusionStrategy::Default,
            },
            ServerInclusionState::Excluding => InclusionSessionState::Excluding,
            _ if snapshot.rebuilding_routes => InclusionSessionState::Healing {
                progress: BTreeMap::new(),
            },
            _ => InclusionSessionState::Idle,
        };
        session
    }

    /// `true` when route rebuilding must use the pre-schema-32 command names.
    pub fn uses_legacy_route_names(&self) -> bool {
        self.schema_version < REBUILD_ROUTES_MIN_SCHEMA_VERSION
    }

    /// Current state.
    pub fn state(&self) -> &InclusionSessionState {
        &self.state
    }

    /// How the last operation ended.
    pub fn last(&self) -> Option<&ControllerOutcome> {
        self.last.as_ref()
    }

    /// The published status.
    pub fn status(&self) -> ControllerStatus {
        ControllerStatus {
            state: self.state.clone(),
            last: self.last.clone(),
        }
    }

    /// Checks `action` against the current state without changing anything.
    pub fn plan(&self, action: ControllerAction) -> Result<Transition, ControllerError> {
        let transition = match (&self.state, action) {
            (
                InclusionSessionState::Idle,
                ControllerAction::BeginInclusion {
                    strategy,
                    allow_weak_security,
                },
            ) => {
                if self.schema_version < S2_INCLUSION_MIN_SCHEMA_VERSION {
                    return Err(ControllerError::ServerTooOld {
                        action: "begin_inclusion",
                        schema_version: self.schema_version,
                        needed: S2_INCLUSION_MIN_SCHEMA_VERSION,
                    });
                }
                if strategy.is_weak() && !allow_weak_security {
                    return Err(ControllerError::WeakSecurityNotApproved { strategy });
                }
                Transition {
                    next: InclusionSessionState::Including { strategy },
                    command: ControllerCommand::BeginInclusion(strategy),
                    outcome: None,
                }
            }
            (state, ControllerAction::StopInclusion) if state.is_including() => {
                // While the server waits for a grant or a PIN the controller has already left
                // inclusion mode, so only cancelling the bootstrap abandons the device.
                let prompting = matches!(
                    state,
                    InclusionSessionState::AwaitingGrant { .. }
                        | InclusionSessionState::AwaitingDskPin { .. }
                );
                let command = if !prompting {
                    ControllerCommand::StopInclusion
                } else if self.schema_version >= CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION {
                    ControllerCommand::CancelSecureBootstrap
                } else {
                    // An older server has no way to abandon the device here. Saying "stopped"
                    // would hide a prompt that still needs an answer, so the session stays
                    // at the prompt.
                    return Err(ControllerError::ServerTooOld {
                        action: "stop_inclusion",
                        schema_version: self.schema_version,
                        needed: CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION,
                    });
                };
                Transition {
                    next: InclusionSessionState::Idle,
                    command,
                    outcome: Some(ControllerOutcome::InclusionStopped),
                }
            }
            (
                InclusionSessionState::AwaitingGrant {
                    strategy,
                    requested_classes,
                    client_side_auth,
                },
                ControllerAction::GrantSecurityClasses {
                    classes,
                    allow_downgrade,
                },
            ) => {
                let grant = SecurityGrant::decide(
                    requested_classes,
                    *client_side_auth,
                    &classes,
                    allow_downgrade,
                )?;
                Transition {
                    next: InclusionSessionState::Bootstrapping {
                        strategy: *strategy,
                    },
                    command: ControllerCommand::GrantSecurityClasses(grant),
                    outcome: None,
                }
            }
            (
                InclusionSessionState::AwaitingDskPin { strategy, .. },
                ControllerAction::EnterDskPin { pin },
            ) => Transition {
                next: InclusionSessionState::Bootstrapping {
                    strategy: *strategy,
                },
                command: ControllerCommand::ValidateDskAndEnterPin(pin),
                outcome: None,
            },
            (InclusionSessionState::Idle, ControllerAction::BeginExclusion) => Transition {
                next: InclusionSessionState::Excluding,
                command: ControllerCommand::BeginExclusion,
                outcome: None,
            },
            (InclusionSessionState::Excluding, ControllerAction::StopExclusion) => Transition {
                next: InclusionSessionState::Idle,
                command: ControllerCommand::StopExclusion,
                outcome: Some(ControllerOutcome::ExclusionStopped),
            },
            (
                InclusionSessionState::Idle,
                ControllerAction::BeginRebuildingRoutes { include_sleeping },
            ) => Transition {
                next: InclusionSessionState::Healing {
                    progress: BTreeMap::new(),
                },
                command: ControllerCommand::BeginRebuildingRoutes { include_sleeping },
                outcome: None,
            },
            (InclusionSessionState::Healing { .. }, ControllerAction::StopRebuildingRoutes) => {
                Transition {
                    next: InclusionSessionState::Idle,
                    command: ControllerCommand::StopRebuildingRoutes,
                    outcome: Some(ControllerOutcome::RouteRebuildStopped),
                }
            }
            (state, action) => {
                return Err(ControllerError::IllegalTransition {
                    phase: state.phase(),
                    action: action.name(),
                })
            }
        };
        Ok(transition)
    }

    /// Moves to the planned state once its command is on the wire.
    ///
    /// Returns what changed and the command, so a refused command can be undone with
    /// [`InclusionSession::rollback`].
    pub fn commit(&mut self, transition: Transition) -> (Undo, ControllerCommand) {
        let previous_last = self.last.clone();
        let previous = std::mem::replace(&mut self.state, transition.next);
        if let Some(outcome) = transition.outcome {
            self.last = Some(outcome);
        }
        self.bootstrap_cancelled =
            matches!(transition.command, ControllerCommand::CancelSecureBootstrap);
        let undo = Undo {
            previous,
            previous_last,
            committed: self.state.clone(),
            committed_last: self.last.clone(),
        };
        (undo, transition.command)
    }

    /// Undoes a commit whose command the server refused: the phase and the last outcome
    /// both go back to what they were. Nothing is undone when an event has moved the
    /// session on since (the server's word wins). Returns `true` when it rolled back.
    pub fn rollback(&mut self, undo: Undo) -> bool {
        if self.state == undo.committed && self.last == undo.committed_last {
            self.state = undo.previous;
            self.last = undo.previous_last;
            self.bootstrap_cancelled = false;
            true
        } else {
            false
        }
    }

    /// Forgets any operation in progress (the connection ended).
    pub fn reset(&mut self) {
        self.state = InclusionSessionState::Idle;
        self.bootstrap_cancelled = false;
    }

    /// Applies a server event. Returns `true` when the published status changed.
    ///
    /// The server is authoritative about which mode the controller is in, so an
    /// `inclusion started` while idle (another tool started it) is followed.
    ///
    /// A prompt (`grant security classes`, `validate dsk and enter pin`) means the server
    /// is waiting for an answer, and an unanswered prompt lets the device join with less
    /// security. So a prompt is followed while including and also while idle: that covers a
    /// reconnect in the middle of a bootstrap and a stop sent after the device was found.
    /// The one exception is a prompt that arrives after this session cancelled the
    /// bootstrap; that one is stale. Prompts never interrupt an exclusion or a route
    /// rebuild.
    pub fn on_event(&mut self, event: &ControllerEvent) -> bool {
        let before = (self.state.clone(), self.last.clone());
        let strategy = self.state.inclusion_strategy().or_else(|| {
            (self.state == InclusionSessionState::Idle && !self.bootstrap_cancelled)
                .then_some(InclusionStrategy::Default)
        });
        match event {
            ControllerEvent::InclusionStarted { strategy: started } => {
                if self.state == InclusionSessionState::Idle {
                    self.state = InclusionSessionState::Including {
                        strategy: started.unwrap_or_default(),
                    };
                }
            }
            ControllerEvent::InclusionStopped => {
                // The controller also leaves inclusion mode once a device is found; only a
                // stop with no device in hand ends the session.
                if matches!(self.state, InclusionSessionState::Including { .. }) {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::InclusionStopped);
                }
            }
            ControllerEvent::InclusionFailed => {
                if self.state.is_including() {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::InclusionFailed);
                }
            }
            ControllerEvent::NodeFound => {
                if let InclusionSessionState::Including { strategy } = self.state {
                    self.state = InclusionSessionState::Bootstrapping { strategy };
                }
            }
            ControllerEvent::GrantSecurityClasses {
                requested_classes,
                client_side_auth,
            } => {
                if let Some(strategy) = strategy {
                    self.state = InclusionSessionState::AwaitingGrant {
                        strategy,
                        requested_classes: requested_classes.clone(),
                        client_side_auth: *client_side_auth,
                    };
                }
            }
            ControllerEvent::ValidateDskAndEnterPin { partial_dsk } => {
                if let Some(strategy) = strategy {
                    self.state = InclusionSessionState::AwaitingDskPin {
                        strategy,
                        partial_dsk: partial_dsk.clone(),
                    };
                }
            }
            ControllerEvent::NodeAdded { node, low_security } => {
                if self.state.is_including() || self.state == InclusionSessionState::Idle {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::NodeAdded {
                        node_id: node.node_id,
                        low_security: *low_security,
                    });
                }
            }
            ControllerEvent::NodeReady { .. } => {}
            ControllerEvent::NodeRemoved { node_id } => {
                if matches!(
                    self.state,
                    InclusionSessionState::Excluding | InclusionSessionState::Idle
                ) {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::NodeRemoved { node_id: *node_id });
                }
            }
            ControllerEvent::ExclusionStarted => {
                if self.state == InclusionSessionState::Idle {
                    self.state = InclusionSessionState::Excluding;
                }
            }
            ControllerEvent::ExclusionStopped => {
                if self.state == InclusionSessionState::Excluding {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::ExclusionStopped);
                }
            }
            ControllerEvent::ExclusionFailed => {
                if self.state == InclusionSessionState::Excluding {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::ExclusionFailed);
                }
            }
            ControllerEvent::RebuildRoutesProgress { progress } => {
                if matches!(
                    self.state,
                    InclusionSessionState::Idle | InclusionSessionState::Healing { .. }
                ) {
                    self.state = InclusionSessionState::Healing {
                        progress: progress.clone(),
                    };
                }
            }
            ControllerEvent::RebuildRoutesDone { result } => {
                if matches!(
                    self.state,
                    InclusionSessionState::Idle | InclusionSessionState::Healing { .. }
                ) {
                    self.state = InclusionSessionState::Idle;
                    self.last = Some(ControllerOutcome::RoutesRebuilt {
                        result: result.clone(),
                    });
                }
            }
        }
        // The cancelled bootstrap is over once the server says how the inclusion ended, or
        // once anything else is in progress.
        if self.state != InclusionSessionState::Idle
            || matches!(
                event,
                ControllerEvent::NodeAdded { .. } | ControllerEvent::InclusionFailed
            )
        {
            self.bootstrap_cancelled = false;
        }
        before != (self.state.clone(), self.last.clone())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// An event in the real server's shape: arguments at the top level.
    fn event(source: &str, name: &str, fields: Value) -> ZwaveEvent {
        let Value::Object(fields) = fields else {
            panic!("test fields must be an object");
        };
        ZwaveEvent {
            source: Some(source.to_string()),
            event: name.to_string(),
            node_id: None,
            args: None,
            fields,
        }
    }

    fn parsed(source: &str, name: &str, args: Value) -> ControllerEvent {
        ControllerEvent::parse(&event(source, name, args))
            .expect("parses")
            .expect("is a controller event")
    }

    fn all_s2() -> BTreeSet<SecurityClass> {
        BTreeSet::from([
            SecurityClass::S2Unauthenticated,
            SecurityClass::S2Authenticated,
            SecurityClass::S2AccessControl,
        ])
    }

    fn begin(strategy: InclusionStrategy) -> ControllerAction {
        ControllerAction::BeginInclusion {
            strategy,
            allow_weak_security: false,
        }
    }

    fn pin(raw: &str) -> DskPin {
        DskPin::parse(raw).expect("valid test PIN")
    }

    fn awaiting_grant() -> InclusionSession {
        let mut session = InclusionSession::new();
        let begin = session.plan(begin(InclusionStrategy::SecurityS2)).unwrap();
        session.commit(begin);
        assert!(session.on_event(&ControllerEvent::GrantSecurityClasses {
            requested_classes: all_s2(),
            client_side_auth: false,
        }));
        session
    }

    fn partial_dsk() -> PartialDsk {
        PartialDsk::parse("-12345-23456-34567-45678-56789-01234-65535").unwrap()
    }

    // -- DskPin ------------------------------------------------------------

    #[test]
    fn dsk_pins_are_exactly_five_digits_up_to_65535() {
        for good in ["00000", "01234", "12345", "65535"] {
            assert_eq!(DskPin::parse(good).unwrap().expose(), good);
        }
        assert_eq!(DskPin::parse("65536"), Err(DskPinError::OutOfRange));
        assert_eq!(DskPin::parse("99999"), Err(DskPinError::OutOfRange));
        assert_eq!(DskPin::parse("1234"), Err(DskPinError::WrongLength));
        assert_eq!(DskPin::parse("123456"), Err(DskPinError::WrongLength));
        assert_eq!(DskPin::parse(""), Err(DskPinError::WrongLength));
        assert_eq!(DskPin::parse("12a45"), Err(DskPinError::NotDigits));
        assert_eq!(DskPin::parse(" 1234"), Err(DskPinError::NotDigits));
        assert_eq!(DskPin::parse("-1234"), Err(DskPinError::NotDigits));
        assert_eq!(DskPin::parse("+1234"), Err(DskPinError::NotDigits));
        // Full-width digits are not ASCII digits.
        assert_eq!(
            DskPin::parse("\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}"),
            Err(DskPinError::NotDigits)
        );
    }

    #[test]
    fn dsk_pins_never_show_their_digits_in_debug_or_errors() {
        let secret = pin("54321");
        let debug = format!("{secret:?}");
        assert_eq!(debug, "DskPin(<redacted>)");

        let action = ControllerAction::EnterDskPin {
            pin: secret.clone(),
        };
        assert!(!format!("{action:?}").contains("54321"));
        let command = ControllerCommand::ValidateDskAndEnterPin(secret.clone());
        assert!(!format!("{command:?}").contains("54321"));
        let frame = command.to_client_command(9, false);
        assert!(!format!("{frame:?}").contains("54321"));
        // The wire is the one place the digits appear.
        assert_eq!(
            serde_json::to_value(&frame).unwrap(),
            json!({ "command": "controller.validate_dsk_and_enter_pin", "messageId": 9, "pin": "54321" })
        );

        for bad in [json!("99999"), json!(12345), json!("12a45"), json!(null)] {
            let err = serde_json::from_value::<DskPin>(bad.clone())
                .unwrap_err()
                .to_string();
            assert!(!err.contains("99999") && !err.contains("12345"), "{err}");
        }
    }

    #[test]
    fn dsk_pins_parse_from_requests() {
        let action: ControllerAction =
            serde_json::from_value(json!({ "action": "enter_dsk_pin", "pin": "01234" })).unwrap();
        match action {
            ControllerAction::EnterDskPin { pin } => assert_eq!(pin.expose(), "01234"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(serde_json::from_value::<ControllerAction>(
            json!({ "action": "enter_dsk_pin", "pin": "1234" })
        )
        .is_err());
        assert!(
            serde_json::from_value::<ControllerAction>(json!({ "action": "enter_dsk_pin" }))
                .is_err()
        );
    }

    // -- Requests ----------------------------------------------------------

    #[test]
    fn requests_parse_into_closed_actions() {
        let parsed_begin: ControllerAction =
            serde_json::from_value(json!({ "action": "begin_inclusion" })).unwrap();
        assert_eq!(parsed_begin, begin(InclusionStrategy::Default));
        let grant: ControllerAction = serde_json::from_value(json!({
            "action": "grant_security_classes",
            "classes": ["s2_access_control", "s2_authenticated"]
        }))
        .unwrap();
        assert_eq!(
            grant,
            ControllerAction::GrantSecurityClasses {
                classes: vec![
                    SecurityClass::S2AccessControl,
                    SecurityClass::S2Authenticated
                ],
                allow_downgrade: false
            }
        );
        for bad in [
            json!({ "action": "format_the_network" }),
            json!({ "action": "begin_inclusion", "strategy": "smart_start" }),
            json!({ "action": "grant_security_classes", "classes": ["s3"] }),
            json!({ "action": "begin_inclusion", "unknown": true }),
            json!({ "strategy": "default" }),
        ] {
            assert!(
                serde_json::from_value::<ControllerAction>(bad.clone()).is_err(),
                "{bad} must not parse"
            );
        }
    }

    #[test]
    fn security_class_and_strategy_codes_round_trip() {
        for class in SecurityClass::ALL {
            assert_eq!(
                SecurityClass::from_wire_code(i64::from(class.wire_code())),
                Some(class)
            );
        }
        assert_eq!(SecurityClass::from_wire_code(-1), None);
        assert_eq!(SecurityClass::from_wire_code(3), None);
        for strategy in [
            InclusionStrategy::Default,
            InclusionStrategy::SecurityS2,
            InclusionStrategy::SecurityS0,
            InclusionStrategy::Insecure,
        ] {
            assert_eq!(
                InclusionStrategy::from_wire_code(i64::from(strategy.wire_code())),
                Some(strategy)
            );
        }
        assert_eq!(
            InclusionStrategy::from_wire_code(1),
            None,
            "SmartStart is not started by hand"
        );
    }

    // -- Grants ------------------------------------------------------------

    #[test]
    fn grants_never_add_classes_and_never_drop_access_control_silently() {
        let requested = all_s2();
        let full = SecurityGrant::decide(
            &requested,
            false,
            &[
                SecurityClass::S2AccessControl,
                SecurityClass::S2Authenticated,
                SecurityClass::S2Unauthenticated,
            ],
            false,
        )
        .unwrap();
        assert_eq!(full.classes(), &requested);

        assert_eq!(
            SecurityGrant::decide(
                &requested,
                false,
                &[
                    SecurityClass::S2Authenticated,
                    SecurityClass::S2Unauthenticated
                ],
                false
            ),
            Err(ControllerError::DowngradeNotApproved {
                dropped: vec![SecurityClass::S2AccessControl]
            })
        );
        assert_eq!(
            SecurityGrant::decide(&requested, false, &[], false),
            Err(ControllerError::DowngradeNotApproved {
                dropped: vec![
                    SecurityClass::S2AccessControl,
                    SecurityClass::S2Authenticated,
                    SecurityClass::S2Unauthenticated
                ]
            })
        );
        let approved =
            SecurityGrant::decide(&requested, false, &[SecurityClass::S2Unauthenticated], true)
                .unwrap();
        assert_eq!(
            approved.classes(),
            &BTreeSet::from([SecurityClass::S2Unauthenticated])
        );

        assert_eq!(
            SecurityGrant::decide(
                &BTreeSet::from([SecurityClass::S2Unauthenticated]),
                false,
                &[SecurityClass::S2Unauthenticated, SecurityClass::S0Legacy],
                true
            ),
            Err(ControllerError::ClassNotRequested(SecurityClass::S0Legacy))
        );
    }

    // -- State machine -----------------------------------------------------

    #[test]
    fn s2_inclusion_walks_grant_then_pin_then_node_added() {
        let mut session = awaiting_grant();
        assert_eq!(
            session.state(),
            &InclusionSessionState::AwaitingGrant {
                strategy: InclusionStrategy::SecurityS2,
                requested_classes: all_s2(),
                client_side_auth: false
            }
        );

        let grant = session
            .plan(ControllerAction::GrantSecurityClasses {
                classes: vec![
                    SecurityClass::S2AccessControl,
                    SecurityClass::S2Authenticated,
                    SecurityClass::S2Unauthenticated,
                ],
                allow_downgrade: false,
            })
            .unwrap();
        assert_eq!(
            serde_json::to_value(grant.command().to_client_command(3, false)).unwrap(),
            json!({
                "command": "controller.grant_security_classes",
                "messageId": 3,
                "inclusionGrant": { "securityClasses": [0, 1, 2], "clientSideAuth": false }
            })
        );
        session.commit(grant);
        assert_eq!(session.state().phase(), "bootstrapping");

        assert!(session.on_event(&ControllerEvent::ValidateDskAndEnterPin {
            partial_dsk: partial_dsk()
        }));
        assert_eq!(session.state().phase(), "awaiting_dsk_pin");
        assert_eq!(
            serde_json::to_value(session.status()).unwrap(),
            json!({
                "phase": "awaiting_dsk_pin",
                "strategy": "security_s2",
                "partial_dsk": "-12345-23456-34567-45678-56789-01234-65535"
            })
        );

        let enter = session
            .plan(ControllerAction::EnterDskPin { pin: pin("54321") })
            .unwrap();
        session.commit(enter);
        assert_eq!(session.state().phase(), "bootstrapping");

        let node = ZwaveNode {
            node_id: 9,
            ..Default::default()
        };
        assert!(session.on_event(&ControllerEvent::NodeAdded {
            node: Box::new(node),
            low_security: false
        }));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(
            serde_json::to_value(session.status()).unwrap(),
            json!({ "phase": "idle", "last": { "kind": "node_added", "node_id": 9, "low_security": false } })
        );
    }

    #[test]
    fn illegal_transitions_are_refused_without_changing_state() {
        let idle = InclusionSession::new();
        for action in [
            ControllerAction::StopInclusion,
            ControllerAction::StopExclusion,
            ControllerAction::StopRebuildingRoutes,
            ControllerAction::EnterDskPin { pin: pin("11111") },
            ControllerAction::GrantSecurityClasses {
                classes: vec![SecurityClass::S2Unauthenticated],
                allow_downgrade: true,
            },
        ] {
            let name = action.name();
            assert_eq!(
                idle.plan(action),
                Err(ControllerError::IllegalTransition {
                    phase: "idle",
                    action: name
                })
            );
        }

        let mut including = InclusionSession::new();
        let started = including.plan(begin(InclusionStrategy::Default)).unwrap();
        including.commit(started);
        let before = including.clone();
        for action in [
            begin(InclusionStrategy::Default),
            ControllerAction::BeginExclusion,
            ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false,
            },
            ControllerAction::EnterDskPin { pin: pin("11111") },
            ControllerAction::GrantSecurityClasses {
                classes: vec![],
                allow_downgrade: true,
            },
        ] {
            let err = including.plan(action).unwrap_err();
            assert_eq!(err.code(), "illegal_transition");
        }
        assert_eq!(
            including, before,
            "a refused plan never changes the session"
        );

        // A PIN is refused while the server waits for a grant.
        let grant_wait = awaiting_grant();
        assert!(grant_wait
            .plan(ControllerAction::EnterDskPin { pin: pin("11111") })
            .is_err());
    }

    #[test]
    fn weak_inclusion_needs_explicit_approval() {
        let idle = InclusionSession::new();
        for strategy in [InclusionStrategy::Insecure, InclusionStrategy::SecurityS0] {
            assert_eq!(
                idle.plan(begin(strategy)),
                Err(ControllerError::WeakSecurityNotApproved { strategy })
            );
            let approved = idle
                .plan(ControllerAction::BeginInclusion {
                    strategy,
                    allow_weak_security: true,
                })
                .unwrap();
            assert_eq!(
                approved.command(),
                &ControllerCommand::BeginInclusion(strategy)
            );
        }
    }

    #[test]
    fn downgrading_a_lock_grant_is_refused_in_the_session() {
        let session = awaiting_grant();
        let err = session
            .plan(ControllerAction::GrantSecurityClasses {
                classes: vec![SecurityClass::S2Unauthenticated],
                allow_downgrade: false,
            })
            .unwrap_err();
        assert_eq!(err.code(), "downgrade_not_approved");
        assert!(err.to_string().contains("s2_access_control"));
    }

    #[test]
    fn real_server_frames_parse_with_flat_arguments() {
        let frame = r#"{"type":"event","event":{"source":"controller","event":"grant security classes","requested":{"securityClasses":[0,2],"clientSideAuth":true}}}"#;
        let Some(crate::protocol::ServerMessage::Event(message)) =
            crate::protocol::parse_server_message(frame)
        else {
            panic!("the frame parses");
        };
        assert_eq!(
            ControllerEvent::parse(&message.event).unwrap(),
            Some(ControllerEvent::GrantSecurityClasses {
                requested_classes: BTreeSet::from([
                    SecurityClass::S2Unauthenticated,
                    SecurityClass::S2AccessControl
                ]),
                client_side_auth: true
            })
        );
        let ready = r#"{"type":"event","event":{"source":"node","event":"ready","nodeId":6,"nodeState":{"nodeId":6,"values":[]}}}"#;
        let Some(crate::protocol::ServerMessage::Event(message)) =
            crate::protocol::parse_server_message(ready)
        else {
            panic!("the frame parses");
        };
        match ControllerEvent::parse(&message.event).unwrap() {
            Some(ControllerEvent::NodeReady { node }) => assert_eq!(node.node_id, 6),
            other => panic!("unexpected {other:?}"),
        }
        // Older test servers that wrap arguments in `args` are read too.
        let wrapped = ZwaveEvent {
            source: Some("controller".into()),
            event: "validate dsk and enter pin".into(),
            node_id: None,
            args: Some(json!({ "dsk": "-12345-23456-34567-45678-56789-01234-65535" })),
            fields: Map::new(),
        };
        assert_eq!(
            ControllerEvent::parse(&wrapped).unwrap(),
            Some(ControllerEvent::ValidateDskAndEnterPin {
                partial_dsk: partial_dsk()
            })
        );
    }

    #[test]
    fn cancelling_at_a_prompt_cancels_the_s2_bootstrap() {
        let session = awaiting_grant();
        let stop = session.plan(ControllerAction::StopInclusion).unwrap();
        assert_eq!(stop.command(), &ControllerCommand::CancelSecureBootstrap);
        assert_eq!(
            serde_json::to_value(stop.command().to_client_command(5, false)).unwrap(),
            json!({ "command": "controller.cancel_secure_bootstrap_s2", "messageId": 5, "reason": 6 })
        );

        // Before a device answers, stopping inclusion mode is enough.
        let mut including = InclusionSession::new();
        let started = including.plan(begin(InclusionStrategy::Default)).unwrap();
        including.commit(started);
        assert_eq!(
            including
                .plan(ControllerAction::StopInclusion)
                .unwrap()
                .command(),
            &ControllerCommand::StopInclusion
        );

        // A server older than schema 40 has no cancel command. Stopping at a prompt is
        // refused, so the prompt stays answerable instead of being reported as stopped.
        let mut old = InclusionSession::for_schema_version(39);
        let started = old.plan(begin(InclusionStrategy::SecurityS2)).unwrap();
        old.commit(started);
        assert_eq!(
            old.plan(ControllerAction::StopInclusion).unwrap().command(),
            &ControllerCommand::StopInclusion,
            "before a device answers, an older server can still stop"
        );
        old.on_event(&ControllerEvent::ValidateDskAndEnterPin {
            partial_dsk: partial_dsk(),
        });
        assert_eq!(
            old.plan(ControllerAction::StopInclusion),
            Err(ControllerError::ServerTooOld {
                action: "stop_inclusion",
                schema_version: 39,
                needed: CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION,
            })
        );
        assert_eq!(old.state().phase(), "awaiting_dsk_pin");
        assert!(old
            .plan(ControllerAction::EnterDskPin { pin: pin("11111") })
            .is_ok());
        assert!(!old.uses_legacy_route_names());
        assert!(InclusionSession::for_schema_version(31).uses_legacy_route_names());
    }

    #[test]
    fn servers_before_schema_8_cannot_include() {
        let old = InclusionSession::for_schema_version(7);
        assert_eq!(
            old.plan(begin(InclusionStrategy::SecurityS2)),
            Err(ControllerError::ServerTooOld {
                action: "begin_inclusion",
                schema_version: 7,
                needed: 8
            })
        );
        assert_eq!(
            old.plan(begin(InclusionStrategy::Default))
                .unwrap_err()
                .code(),
            "server_too_old"
        );
        // Exclusion and route rebuilding have no such limit.
        assert!(old.plan(ControllerAction::BeginExclusion).is_ok());
        assert!(old
            .plan(ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false
            })
            .is_ok());
        assert!(InclusionSession::for_schema_version(8)
            .plan(begin(InclusionStrategy::SecurityS2))
            .is_ok());
    }

    #[test]
    fn a_reconnect_resumes_what_the_server_says_is_in_progress() {
        let snapshot = |controller: Value| ControllerSnapshot::parse(Some(&controller));
        let resumed = |controller: Value| {
            InclusionSession::resume(MAX_SUPPORTED_SCHEMA_VERSION, snapshot(controller))
                .state()
                .clone()
        };
        assert_eq!(
            resumed(json!({ "inclusionState": 1 })),
            InclusionSessionState::Including {
                strategy: InclusionStrategy::Default
            }
        );
        assert_eq!(
            resumed(json!({ "inclusionState": 2, "isRebuildingRoutes": true })),
            InclusionSessionState::Excluding
        );
        assert_eq!(
            resumed(json!({ "inclusionState": 0, "isRebuildingRoutes": true })),
            InclusionSessionState::Healing {
                progress: BTreeMap::new()
            }
        );
        assert_eq!(
            resumed(json!({ "isHealNetworkActive": true })),
            InclusionSessionState::Healing {
                progress: BTreeMap::new()
            }
        );
        for idle in [
            json!({ "inclusionState": 0 }),
            json!({ "inclusionState": 3 }),
            json!({ "inclusionState": 4 }),
            json!({ "inclusionState": "including" }),
            json!({ "isRebuildingRoutes": "yes" }),
            json!([]),
        ] {
            assert_eq!(resumed(idle.clone()), InclusionSessionState::Idle, "{idle}");
        }
        assert_eq!(
            ControllerSnapshot::parse(None).inclusion,
            ServerInclusionState::Unknown
        );
        // The resumed session follows the same rules: stopping a resumed exclusion is legal.
        let session = InclusionSession::resume(
            MAX_SUPPORTED_SCHEMA_VERSION,
            snapshot(json!({ "inclusionState": 2 })),
        );
        assert_eq!(
            session
                .plan(ControllerAction::StopExclusion)
                .unwrap()
                .command(),
            &ControllerCommand::StopExclusion
        );
    }

    #[test]
    fn stop_cancels_every_inclusion_phase() {
        let mut session = awaiting_grant();
        let stop = session.plan(ControllerAction::StopInclusion).unwrap();
        assert_eq!(stop.command(), &ControllerCommand::CancelSecureBootstrap);
        session.commit(stop);
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
        // Late prompts after a cancel are not followed.
        assert!(!session.on_event(&ControllerEvent::ValidateDskAndEnterPin {
            partial_dsk: partial_dsk()
        }));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        // Once the server says how that inclusion ended, the next prompt is a new one.
        session.on_event(&ControllerEvent::InclusionFailed);
        assert!(session.on_event(&ControllerEvent::ValidateDskAndEnterPin {
            partial_dsk: partial_dsk()
        }));
        assert_eq!(session.state().phase(), "awaiting_dsk_pin");
    }

    #[test]
    fn prompts_are_followed_from_idle_so_a_device_never_waits_unanswered() {
        let grant_prompt = ControllerEvent::GrantSecurityClasses {
            requested_classes: all_s2(),
            client_side_auth: false,
        };

        // A reconnect in the middle of a bootstrap resumes as idle (the server only says
        // "busy"); the prompt that follows must still reach a person.
        let mut resumed = InclusionSession::resume(
            MAX_SUPPORTED_SCHEMA_VERSION,
            ControllerSnapshot::parse(Some(&json!({ "inclusionState": 3 }))),
        );
        assert_eq!(resumed.state(), &InclusionSessionState::Idle);
        assert!(resumed.on_event(&grant_prompt));
        assert_eq!(resumed.state().phase(), "awaiting_grant");
        assert_eq!(
            resumed
                .plan(ControllerAction::StopInclusion)
                .unwrap()
                .command(),
            &ControllerCommand::CancelSecureBootstrap
        );

        // Stopping after the device was found only leaves inclusion mode; the device's
        // prompt still arrives and can be answered or cancelled.
        let mut session = InclusionSession::new();
        let started = session.plan(begin(InclusionStrategy::SecurityS2)).unwrap();
        session.commit(started);
        session.on_event(&ControllerEvent::NodeFound);
        let stop = session.plan(ControllerAction::StopInclusion).unwrap();
        assert_eq!(stop.command(), &ControllerCommand::StopInclusion);
        session.commit(stop);
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert!(session.on_event(&grant_prompt));
        assert_eq!(session.state().phase(), "awaiting_grant");
        // A lock's Access Control class is still protected on this path.
        assert_eq!(
            session
                .plan(ControllerAction::GrantSecurityClasses {
                    classes: vec![SecurityClass::S2Authenticated],
                    allow_downgrade: false,
                })
                .unwrap_err()
                .code(),
            "downgrade_not_approved"
        );

        // Prompts never interrupt an exclusion or a route rebuild.
        let mut excluding = InclusionSession::new();
        let exclude = excluding.plan(ControllerAction::BeginExclusion).unwrap();
        excluding.commit(exclude);
        assert!(!excluding.on_event(&grant_prompt));
        assert_eq!(excluding.state(), &InclusionSessionState::Excluding);
    }

    #[test]
    fn rollback_undoes_a_refused_command_unless_the_server_moved_on() {
        let mut session = InclusionSession::new();
        let exclude = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (undo, _) = session.commit(exclude);
        assert_eq!(undo.committed(), session.state());
        assert!(session.rollback(undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);

        let exclude = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (undo, _) = session.commit(exclude);
        session.on_event(&ControllerEvent::NodeRemoved { node_id: 4 });
        assert!(!session.rollback(undo));
        assert_eq!(
            session.last(),
            Some(&ControllerOutcome::NodeRemoved { node_id: 4 })
        );
    }

    #[test]
    fn a_refused_stop_does_not_claim_anything_stopped() {
        // The stop is refused: the phase and the last outcome both go back.
        let mut session = InclusionSession::new();
        let exclude = session.plan(ControllerAction::BeginExclusion).unwrap();
        session.commit(exclude);
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (undo, _) = session.commit(stop);
        assert_eq!(session.last(), Some(&ControllerOutcome::ExclusionStopped));
        assert!(session.rollback(undo));
        assert_eq!(session.state(), &InclusionSessionState::Excluding);
        assert_eq!(session.last(), None);

        // A refused cancel leaves the prompt in place and later prompts still followed.
        let mut session = awaiting_grant();
        let cancel = session.plan(ControllerAction::StopInclusion).unwrap();
        let (undo, _) = session.commit(cancel);
        assert!(session.rollback(undo));
        assert_eq!(session.state().phase(), "awaiting_grant");
        assert_eq!(session.last(), None);

        // The server reported an outcome that left the phase unchanged before the refusal
        // arrived: its word wins and nothing is undone.
        let mut session = InclusionSession::new();
        let started = session.plan(begin(InclusionStrategy::Default)).unwrap();
        session.commit(started);
        session.on_event(&ControllerEvent::NodeFound);
        let stop = session.plan(ControllerAction::StopInclusion).unwrap();
        let (undo, _) = session.commit(stop);
        session.on_event(&ControllerEvent::InclusionFailed);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
        session.on_event(&ControllerEvent::NodeRemoved { node_id: 7 });
        assert!(!session.rollback(undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(
            session.last(),
            Some(&ControllerOutcome::NodeRemoved { node_id: 7 })
        );
    }

    #[test]
    fn inclusion_stopped_after_a_device_is_found_keeps_bootstrapping() {
        let mut session = InclusionSession::new();
        let started = session.plan(begin(InclusionStrategy::Default)).unwrap();
        session.commit(started);
        session.on_event(&ControllerEvent::NodeFound);
        session.on_event(&ControllerEvent::InclusionStopped);
        assert_eq!(session.state().phase(), "bootstrapping");
        session.on_event(&ControllerEvent::InclusionFailed);
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionFailed));
    }

    #[test]
    fn route_rebuild_tracks_progress_then_completion() {
        let mut session = InclusionSession::new();
        let rebuild = session
            .plan(ControllerAction::BeginRebuildingRoutes {
                include_sleeping: true,
            })
            .unwrap();
        assert_eq!(
            serde_json::to_value(rebuild.command().to_client_command(4, false)).unwrap(),
            json!({ "command": "controller.begin_rebuilding_routes", "messageId": 4, "options": { "includeSleeping": true } })
        );
        assert_eq!(
            serde_json::to_value(rebuild.command().to_client_command(4, true)).unwrap(),
            json!({ "command": "controller.begin_healing_network", "messageId": 4 })
        );
        session.commit(rebuild);
        let progress = parsed(
            "controller",
            "rebuild routes progress",
            json!({ "progress": { "2": "pending", "3": "done", "x": "done", "4": "weird" } }),
        );
        assert!(session.on_event(&progress));
        assert_eq!(
            serde_json::to_value(session.status()).unwrap(),
            json!({ "phase": "rebuilding_routes", "route_progress": { "2": "pending", "3": "done" } })
        );
        let done = parsed(
            "controller",
            "heal network done",
            json!({ "result": { "2": "done", "3": "failed" } }),
        );
        assert!(session.on_event(&done));
        assert_eq!(
            serde_json::to_value(session.status()).unwrap(),
            json!({ "phase": "idle", "last": { "kind": "routes_rebuilt", "result": { "2": "done", "3": "failed" } } })
        );
        assert!(InclusionSession::new()
            .plan(ControllerAction::StopRebuildingRoutes)
            .is_err());
    }

    // -- Events ------------------------------------------------------------

    #[test]
    fn server_events_parse_into_closed_events() {
        assert_eq!(
            parsed("controller", "inclusion started", json!({ "strategy": 4 })),
            ControllerEvent::InclusionStarted {
                strategy: Some(InclusionStrategy::SecurityS2)
            }
        );
        assert_eq!(
            parsed("controller", "inclusion started", json!({ "secure": true })),
            ControllerEvent::InclusionStarted { strategy: None }
        );
        assert_eq!(
            parsed(
                "controller",
                "grant security classes",
                json!({ "requested": { "securityClasses": [2, 1, 0], "clientSideAuth": false } })
            ),
            ControllerEvent::GrantSecurityClasses {
                requested_classes: all_s2(),
                client_side_auth: false
            }
        );
        assert_eq!(
            parsed(
                "controller",
                "validate dsk and enter pin",
                json!({ "dsk": "-12345-23456-34567-45678-56789-01234-65535" })
            ),
            ControllerEvent::ValidateDskAndEnterPin {
                partial_dsk: partial_dsk()
            }
        );
        // The real server sends the removed node as an object.
        assert_eq!(
            parsed(
                "controller",
                "node removed",
                json!({ "node": { "nodeId": 7 }, "reason": 0 })
            ),
            ControllerEvent::NodeRemoved { node_id: 7 }
        );
        assert_eq!(
            parsed("controller", "node removed", json!({ "nodeId": 8 })),
            ControllerEvent::NodeRemoved { node_id: 8 }
        );
        match parsed(
            "controller",
            "node added",
            json!({ "node": { "nodeId": 9, "values": [] }, "result": { "lowSecurity": true } }),
        ) {
            ControllerEvent::NodeAdded { node, low_security } => {
                assert_eq!(node.node_id, 9);
                assert!(low_security);
            }
            other => panic!("unexpected {other:?}"),
        }
        let mut ready = event("node", "ready", json!({ "nodeState": { "values": [] } }));
        ready.node_id = Some(12);
        match ControllerEvent::parse(&ready).unwrap().unwrap() {
            ControllerEvent::NodeReady { node } => assert_eq!(node.node_id, 12),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            ControllerEvent::parse(&event("node", "value updated", json!({}))).unwrap(),
            None
        );
        assert_eq!(
            ControllerEvent::parse(&event("controller", "statistics updated", json!({}))).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_server_events_are_errors_not_panics() {
        for (name, args) in [
            ("grant security classes", json!({})),
            (
                "grant security classes",
                json!({ "requested": { "securityClasses": "all" } }),
            ),
            (
                "grant security classes",
                json!({ "requested": { "securityClasses": [] } }),
            ),
            (
                "grant security classes",
                json!({ "requested": { "securityClasses": [5] } }),
            ),
            (
                "grant security classes",
                json!({ "requested": { "securityClasses": [0], "clientSideAuth": "yes" } }),
            ),
            ("validate dsk and enter pin", json!({})),
            ("validate dsk and enter pin", json!({ "dsk": "abc" })),
            (
                "validate dsk and enter pin",
                json!({ "dsk": "-12345-23456" }),
            ),
            (
                "validate dsk and enter pin",
                json!({ "dsk": "-99999-23456-34567-45678-56789-01234-65535" }),
            ),
            ("validate dsk and enter pin", json!({ "dsk": 12345 })),
            ("node added", json!({})),
            ("node added", json!({ "node": { "nodeId": "x" } })),
            ("node added", json!({ "node": 5 })),
            ("node removed", json!({ "node": { "nodeId": 70000 } })),
            ("node removed", json!({ "nodeId": -1 })),
            ("rebuild routes progress", json!({ "progress": [1, 2] })),
            ("rebuild routes done", json!({})),
        ] {
            let result = ControllerEvent::parse(&event("controller", name, args.clone()));
            assert!(
                matches!(result, Err(ProtocolError::Malformed(_))),
                "{name} {args} must be refused, got {result:?}"
            );
        }
        let no_args = ZwaveEvent {
            source: Some("controller".into()),
            event: "grant security classes".into(),
            node_id: None,
            args: None,
            fields: Map::new(),
        };
        assert!(ControllerEvent::parse(&no_args).is_err());
    }

    #[test]
    fn partial_dsks_accept_the_server_forms() {
        let expected = partial_dsk();
        for raw in [
            "-12345-23456-34567-45678-56789-01234-65535",
            "12345-23456-34567-45678-56789-01234-65535",
            "xxxxx-12345-23456-34567-45678-56789-01234-65535",
            " -12345-23456-34567-45678-56789-01234-65535 ",
        ] {
            assert_eq!(PartialDsk::parse(raw).unwrap(), expected, "{raw}");
        }
        assert!(PartialDsk::parse("54321-12345-23456-34567-45678-56789-01234-65535").is_err());
        assert!(PartialDsk::parse("-1234-23456-34567-45678-56789-01234-65535").is_err());
        assert_eq!(
            expected.to_string(),
            "-12345-23456-34567-45678-56789-01234-65535"
        );
    }

    #[test]
    fn refused_results_are_recognised() {
        assert!(controller_result_refused(Some(
            &json!({ "success": false })
        )));
        assert!(controller_result_refused(Some(&json!(false))));
        assert!(!controller_result_refused(Some(
            &json!({ "success": true })
        )));
        assert!(!controller_result_refused(Some(&json!({}))));
        assert!(!controller_result_refused(None));
    }
}
