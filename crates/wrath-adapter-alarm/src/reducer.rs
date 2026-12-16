//! Pure alarm reducer: every mode transition, delay and PIN decision is a function of values.
//!
//! ```text
//!   reduce: (state, input) -> (next state, [effect])
//! ```
//!
//! There is no clock, no timer task, no lock, no socket and no async here. Exit and entry
//! delays are driven exclusively by explicit epoch-second tick inputs, so a recorded sequence of
//! ticks and sensor updates replays to exactly the same effects. The shell in `crate::adapter`
//! owns the bus subscription, the wall clock used to validate a tick, and every emitted fact or
//! forwarded request.
//!
//! # Arming rules
//!
//! - An open, non-bypassed **contact** sensor refuses an arm request unless the request carried
//!   `force_arm` or `bypass_open_sensors` and the matching configuration switch allows it.
//! - `armed_home` and `armed_night` watch the perimeter only; `armed_away` and `armed_vacation`
//!   also watch the interior.
//! - Smoke, leak and CO are 24-hour safety sensors: they trigger in every mode, including
//!   disarmed.
//! - A perimeter sensor that opens while armed starts the entry delay; an interior sensor in an
//!   away/vacation mode triggers immediately.
//! - `arm()` is refused while the panel is `triggered`, in `panic` or in `pending`: an active
//!   entry delay can only be cancelled by a disarm, which requires `Permission::Disarm` and
//!   honours `require_pin_to_disarm`.
//! - Switching between armed modes (including changing the target during the exit delay) is a
//!   protection change, so it requires the same disarm-grade credential; an arm-only code can
//!   never downgrade `armed_away` to `armed_home`.
//!
//! # Credentials
//!
//! PIN verification goes through [`PinHash`], never through a stored plaintext code. Failed
//! attempts are counted per slot and on a global throttle, so rotating slots cannot avoid the
//! lockout. Disarming and bypassing share the same credential and permission checks as arming.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{
    AlarmConfig, AlarmSensorConfig, AlarmUserConfig, DelayConfig, LockoutPolicy, SensorKind,
    ZoneKind,
};
use crate::error::{AlarmError, AlarmResult};
use crate::pin::{PinHash, PinInput};
use crate::schemas::{
    AlarmEvent, AlarmEventKind, AlarmMode, AlarmType, ArmMode, NotifyMessage, NotifyPriority,
    SecuritySystemState,
};

/// Reserved failure counter key shared by every unattributed attempt.
///
/// User slots start at `1`, so `0` can carry the global throttle without colliding with a real
/// user.
pub const GLOBAL_THROTTLE_SLOT: u8 = 0;

/// One watched sensor, as installed in a reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorSpec {
    /// Absolute Thing path.
    pub path: String,
    /// Display name, used only in diagnostics.
    pub name: String,
    /// Sensor kind.
    pub kind: SensorKind,
    /// Protected zone.
    pub zone: ZoneKind,
    /// Flip the raw `open` bit for a normally-closed contact.
    pub invert: bool,
}

impl SensorSpec {
    /// Builds a spec from declarative configuration.
    pub fn from_config(config: &AlarmSensorConfig) -> Self {
        Self {
            path: config.path.clone(),
            name: config.name.clone(),
            kind: config.kind,
            zone: config.zone,
            invert: config.invert,
        }
    }
}

/// Last known reading of one sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorReading {
    /// Normalized open/hazard bit after any inversion.
    pub open: bool,
    /// Epoch second the reading last changed.
    pub changed_at_secs: i64,
}

/// One authenticated user slot.
#[derive(Clone, PartialEq, Eq)]
pub struct UserSlot {
    /// Slot number, unique and non-zero.
    pub slot: u8,
    /// Display name, used only in diagnostics.
    pub name: String,
    /// Salted verifier.
    pub pin: PinHash,
    /// May arm.
    pub can_arm: bool,
    /// May disarm, bypass and silence.
    pub can_disarm: bool,
    /// May trigger panic.
    pub can_panic: bool,
}

impl std::fmt::Debug for UserSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserSlot")
            .field("slot", &self.slot)
            .field("name", &self.name)
            .field("pin", &self.pin)
            .field("can_arm", &self.can_arm)
            .field("can_disarm", &self.can_disarm)
            .field("can_panic", &self.can_panic)
            .finish()
    }
}

impl UserSlot {
    /// Builds a slot from declarative configuration.
    pub fn from_config(config: &AlarmUserConfig) -> Self {
        Self {
            slot: config.slot,
            name: config.name.clone(),
            pin: config.pin.clone(),
            can_arm: config.can_arm,
            can_disarm: config.can_disarm,
            can_panic: config.can_panic,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PhaseWire", into = "PhaseWire")]
enum AlarmPhase {
    #[default]
    Disarmed,
    // A manual bypass is requested while disarmed, before an arm session exists.
    BypassRequested(BTreeSet<String>),
    Arming {
        target: ArmMode,
        exit_deadline_secs: i64,
        bypassed: BTreeSet<String>,
    },
    Armed {
        mode: ArmMode,
        bypassed: BTreeSet<String>,
    },
    Pending {
        target: ArmMode,
        entry_deadline_secs: i64,
        bypassed: BTreeSet<String>,
    },
    Triggered {
        alarm_type: AlarmType,
        target: Option<ArmMode>,
        bypassed: BTreeSet<String>,
    },
    Panic,
}

#[derive(Serialize, Deserialize)]
struct PhaseWire {
    mode: AlarmMode,
    target: Option<ArmMode>,
    exit_deadline_secs: Option<i64>,
    entry_deadline_secs: Option<i64>,
    alarm_type: Option<AlarmType>,
    bypassed: BTreeSet<String>,
}

impl TryFrom<PhaseWire> for AlarmPhase {
    type Error = &'static str;
    fn try_from(w: PhaseWire) -> Result<Self, Self::Error> {
        let bypassed = w.bypassed;
        match (
            w.mode,
            w.target,
            w.exit_deadline_secs,
            w.entry_deadline_secs,
            w.alarm_type,
        ) {
            (AlarmMode::Disarmed, None, None, None, None) => Ok(Self::requests(bypassed)),
            (AlarmMode::Arming, Some(target), Some(exit_deadline_secs), None, None) => {
                Ok(Self::Arming {
                    target,
                    exit_deadline_secs,
                    bypassed,
                })
            }
            (mode, Some(target), None, None, None) if mode == target.mode() => Ok(Self::Armed {
                mode: target,
                bypassed,
            }),
            (AlarmMode::Pending, Some(target), None, Some(entry_deadline_secs), None) => {
                Ok(Self::Pending {
                    target,
                    entry_deadline_secs,
                    bypassed,
                })
            }
            (AlarmMode::Triggered, target, None, None, Some(alarm_type)) => Ok(Self::Triggered {
                alarm_type,
                target,
                bypassed,
            }),
            (AlarmMode::Panic, None, None, None, Some(AlarmType::Panic)) => Ok(Self::Panic),
            _ => Err("inconsistent alarm checkpoint phase"),
        }
    }
}

impl From<AlarmPhase> for PhaseWire {
    fn from(mut phase: AlarmPhase) -> Self {
        Self {
            mode: phase.mode(),
            target: phase.target(),
            exit_deadline_secs: phase.exit_deadline_secs(),
            entry_deadline_secs: phase.entry_deadline_secs(),
            alarm_type: phase.alarm_type(),
            bypassed: phase.take_bypasses(),
        }
    }
}

impl AlarmPhase {
    fn mode(&self) -> AlarmMode {
        match self {
            Self::Disarmed | Self::BypassRequested(_) => AlarmMode::Disarmed,
            Self::Arming { .. } => AlarmMode::Arming,
            Self::Armed { mode, .. } => mode.mode(),
            Self::Pending { .. } => AlarmMode::Pending,
            Self::Triggered { .. } => AlarmMode::Triggered,
            Self::Panic => AlarmMode::Panic,
        }
    }

    fn target(&self) -> Option<ArmMode> {
        match *self {
            Self::Arming { target, .. }
            | Self::Pending { target, .. }
            | Self::Armed { mode: target, .. } => Some(target),
            Self::Triggered { target, .. } => target,
            _ => None,
        }
    }

    fn alarm_type(&self) -> Option<AlarmType> {
        match *self {
            Self::Triggered { alarm_type, .. } => Some(alarm_type),
            Self::Panic => Some(AlarmType::Panic),
            _ => None,
        }
    }

    fn exit_deadline_secs(&self) -> Option<i64> {
        match *self {
            Self::Arming {
                exit_deadline_secs, ..
            } => Some(exit_deadline_secs),
            _ => None,
        }
    }

    fn entry_deadline_secs(&self) -> Option<i64> {
        match *self {
            Self::Pending {
                entry_deadline_secs,
                ..
            } => Some(entry_deadline_secs),
            _ => None,
        }
    }

    fn requests(paths: BTreeSet<String>) -> Self {
        if paths.is_empty() {
            Self::Disarmed
        } else {
            Self::BypassRequested(paths)
        }
    }

    fn take_bypasses(&mut self) -> BTreeSet<String> {
        match self {
            Self::Disarmed | Self::Panic => BTreeSet::new(),
            Self::BypassRequested(bypassed)
            | Self::Armed { bypassed, .. }
            | Self::Arming { bypassed, .. }
            | Self::Pending { bypassed, .. }
            | Self::Triggered { bypassed, .. } => std::mem::take(bypassed),
        }
    }
}

/// Complete alarm state. It is plain data: clone it, snapshot it, compare it, replay into it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmState {
    #[serde(flatten)]
    phase: AlarmPhase,
    /// Latest reading per configured sensor path.
    pub sensors: BTreeMap<String, SensorReading>,
    /// Consecutive failed attempts per slot and for the global throttle.
    pub failed_attempts: BTreeMap<u8, u8>,
    /// Epoch-second lockout expiry per slot and for the global throttle.
    pub lockout_until_secs: BTreeMap<u8, i64>,
    /// Last authenticated user slot that changed the state.
    pub last_changed_by: Option<u8>,
    /// Epoch second of the last state change.
    pub last_changed_at_secs: Option<i64>,
    /// Last processed tick, used to ignore a non-monotonic replay.
    pub last_tick_secs: Option<i64>,
    /// Monotonic transition counter.
    pub sequence: u64,
}

impl AlarmState {
    /// Current high-level mode.
    pub fn mode(&self) -> AlarmMode {
        self.phase.mode()
    }
    /// Requested arm mode, when one exists.
    pub fn target(&self) -> Option<ArmMode> {
        self.phase.target()
    }
    /// Active alarm cause.
    pub fn alarm_type(&self) -> Option<AlarmType> {
        self.phase.alarm_type()
    }
    /// Epoch-second exit-delay deadline.
    pub fn exit_deadline_secs(&self) -> Option<i64> {
        self.phase.exit_deadline_secs()
    }
    /// Epoch-second entry-delay deadline.
    pub fn entry_deadline_secs(&self) -> Option<i64> {
        self.phase.entry_deadline_secs()
    }

    /// Requested or active sensor bypasses.
    pub fn bypassed(&self) -> &BTreeSet<String> {
        static EMPTY: BTreeSet<String> = BTreeSet::new();
        match &self.phase {
            AlarmPhase::Disarmed | AlarmPhase::Panic => &EMPTY,
            AlarmPhase::BypassRequested(bypassed)
            | AlarmPhase::Armed { bypassed, .. }
            | AlarmPhase::Arming { bypassed, .. }
            | AlarmPhase::Pending { bypassed, .. }
            | AlarmPhase::Triggered { bypassed, .. } => bypassed,
        }
    }

    pub(crate) fn retain_bypasses(&mut self, keep: impl FnMut(&String) -> bool) {
        match &mut self.phase {
            AlarmPhase::Disarmed | AlarmPhase::Panic => {}
            AlarmPhase::BypassRequested(paths) => {
                paths.retain(keep);
                if paths.is_empty() {
                    self.phase = AlarmPhase::Disarmed;
                }
            }
            AlarmPhase::Armed { bypassed, .. }
            | AlarmPhase::Arming { bypassed, .. }
            | AlarmPhase::Pending { bypassed, .. }
            | AlarmPhase::Triggered { bypassed, .. } => bypassed.retain(keep),
        }
    }

    /// Every configured sensor currently reporting open/hazard, in path order.
    pub fn open_sensors(&self) -> Vec<String> {
        self.sensors
            .iter()
            .filter(|(_, reading)| reading.open)
            .map(|(path, _)| path.clone())
            .collect()
    }
}

/// One input to the reducer.
#[derive(Debug)]
pub enum AlarmInput {
    /// An explicit clock tick with an epoch-second timestamp chosen by the caller.
    Tick {
        /// Epoch-second timestamp to advance delays to.
        now_secs: i64,
    },
    /// A sensor state change.
    Sensor {
        /// Configured sensor path.
        path: String,
        /// Raw open/hazard bit before any configured inversion.
        open: bool,
        /// Epoch-second observation time.
        now_secs: i64,
    },
    /// A control Request.
    Command {
        /// The validated command.
        command: AlarmCommand,
        /// Epoch-second request time.
        now_secs: i64,
    },
}

/// One control action accepted by the reducer.
#[derive(Debug)]
pub enum AlarmCommand {
    /// Arm the panel, optionally forcing past open contacts.
    Arm {
        /// Target arm mode.
        mode: ArmMode,
        /// Presented PIN, if any. It is redacted and zeroized by [`PinInput`].
        pin: Option<PinInput>,
        /// Presented user slot, if the caller knows it.
        user_slot: Option<u8>,
        /// Explicitly force past open contacts.
        force_arm: bool,
        /// Explicitly bypass open contacts for this arm session.
        bypass_open_sensors: bool,
    },
    /// Disarm and silence the panel.
    Disarm {
        /// Presented PIN, if any.
        pin: Option<PinInput>,
        /// Presented user slot, if the caller knows it.
        user_slot: Option<u8>,
    },
    /// Trigger a panic alarm immediately.
    Panic {
        /// Presented PIN, if any.
        pin: Option<PinInput>,
        /// Presented user slot, if the caller knows it.
        user_slot: Option<u8>,
    },
    /// Bypass one sensor before arming.
    Bypass {
        /// Configured sensor path.
        sensor: String,
        /// Presented PIN, if any.
        pin: Option<PinInput>,
        /// Presented user slot, if the caller knows it.
        user_slot: Option<u8>,
    },
    /// Remove one sensor from the bypass set.
    Unbypass {
        /// Configured sensor path.
        sensor: String,
        /// Presented PIN, if any.
        pin: Option<PinInput>,
        /// Presented user slot, if the caller knows it.
        user_slot: Option<u8>,
    },
}

/// One side effect the shell must perform after the reducer returns.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlarmEffect {
    /// Emit the retained `security_system@1` state fact.
    Panel {
        /// Complete panel payload.
        payload: SecuritySystemState,
    },
    /// Emit one non-retained `alarm.event@1` fact.
    Event {
        /// Complete event payload.
        payload: AlarmEvent,
    },
    /// Send a `switch@1` Request to one optional siren target.
    Siren {
        /// Configured target path.
        target: String,
        /// Desired switch value.
        on: bool,
    },
    /// Send a `notify.send.request@1` Request to one optional notification target.
    Notify {
        /// Configured target path.
        target: String,
        /// Notification payload.
        payload: NotifyMessage,
    },
}

/// Result of one reduction: next state, effects to apply, and an optional rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmOutcome {
    /// State after the input was applied (including failure counters and lockouts).
    pub state: AlarmState,
    /// Facts to emit and requests to forward, in deterministic order.
    pub effects: Vec<AlarmEffect>,
    /// A rejected control action, for the shell's correlated error response.
    pub rejection: Option<AlarmError>,
}

/// Immutable policy and watched-sensor set used by every reduction.
#[derive(Debug, Clone)]
pub struct AlarmReducer {
    sensors: BTreeMap<String, SensorSpec>,
    users: BTreeMap<u8, UserSlot>,
    delays: DelayConfig,
    lockout: LockoutPolicy,
    allow_force_arm: bool,
    allow_bypass_open_sensors: bool,
    require_pin_to_arm: bool,
    require_pin_to_disarm: bool,
    require_pin_to_panic: bool,
    siren_targets: Vec<String>,
    notify_targets: Vec<String>,
}

impl AlarmReducer {
    /// Builds a reducer from a fully validated configuration.
    ///
    /// # Errors
    ///
    /// Returns the configuration error if validation fails.
    pub fn from_config(config: &AlarmConfig) -> AlarmResult<Self> {
        config.validate()?;
        let sensors = config
            .sensors
            .iter()
            .map(|sensor| (sensor.path.clone(), SensorSpec::from_config(sensor)))
            .collect();
        let users = config
            .users
            .iter()
            .map(|user| (user.slot, UserSlot::from_config(user)))
            .collect();
        Ok(Self {
            sensors,
            users,
            delays: config.delays,
            lockout: config.lockout,
            allow_force_arm: config.allow_force_arm,
            allow_bypass_open_sensors: config.allow_bypass_open_sensors,
            require_pin_to_arm: config.require_pin_to_arm,
            require_pin_to_disarm: config.require_pin_to_disarm,
            require_pin_to_panic: config.require_pin_to_panic,
            siren_targets: config.siren_targets.clone(),
            notify_targets: config.notify_targets.clone(),
        })
    }

    /// Returns the sensor spec for `path`, if configured.
    pub fn sensor(&self, path: &str) -> Option<&SensorSpec> {
        self.sensors.get(path)
    }

    /// Returns every watched sensor path in deterministic order.
    pub fn sensor_paths(&self) -> Vec<&str> {
        self.sensors.keys().map(String::as_str).collect()
    }

    /// Applies one input to `state`.
    pub fn reduce(&self, state: &AlarmState, input: AlarmInput) -> AlarmOutcome {
        let mut reduction = Reduction::new(self, state.clone());
        match input {
            AlarmInput::Tick { now_secs } => self.on_tick(&mut reduction, now_secs),
            AlarmInput::Sensor {
                path,
                open,
                now_secs,
            } => self.on_sensor(&mut reduction, &path, open, now_secs),
            AlarmInput::Command { command, now_secs } => {
                self.on_command(&mut reduction, command, now_secs);
            }
        }
        reduction.finish()
    }

    fn on_tick(&self, reduction: &mut Reduction<'_>, now_secs: i64) {
        if reduction
            .next
            .last_tick_secs
            .is_some_and(|last| now_secs < last)
        {
            // A replayed, backwards tick must never rewind an exit or entry deadline.
            return;
        }
        reduction.next.last_tick_secs = Some(now_secs);

        match reduction.next.phase {
            AlarmPhase::Arming {
                target,
                exit_deadline_secs,
                ..
            } if now_secs >= exit_deadline_secs => {
                if self.open_contacts(&reduction.next).is_empty() {
                    reduction.arm_now(target, now_secs, None);
                } else {
                    reduction.trigger(AlarmType::ArmingFailed, now_secs, None);
                }
            }
            AlarmPhase::Pending {
                entry_deadline_secs,
                ..
            } if now_secs >= entry_deadline_secs => {
                reduction.trigger(AlarmType::Intrusion, now_secs, None);
            }
            _ => {}
        }
    }

    fn on_sensor(&self, reduction: &mut Reduction<'_>, path: &str, raw_open: bool, now_secs: i64) {
        let Some(spec) = self.sensors.get(path) else {
            return;
        };
        let open = if spec.invert { !raw_open } else { raw_open };
        if reduction
            .next
            .sensors
            .get(path)
            .is_some_and(|reading| reading.open == open)
        {
            return;
        }
        reduction.next.sensors.insert(
            path.to_owned(),
            SensorReading {
                open,
                changed_at_secs: now_secs,
            },
        );
        reduction.panel_dirty = true;

        if !open {
            // A contact forced past at arm time becomes live again once it closes.
            reduction.next.retain_bypasses(|p| p != path);
            return;
        }

        if spec.kind.is_hazard() {
            reduction.trigger(hazard_alarm_type(spec.kind), now_secs, None);
            return;
        }

        match reduction.next.mode() {
            AlarmMode::ArmedAway | AlarmMode::ArmedVacation => match spec.zone {
                ZoneKind::Perimeter => self.enter_pending(reduction, now_secs),
                ZoneKind::Interior => {
                    reduction.trigger(AlarmType::Intrusion, now_secs, None);
                }
                ZoneKind::TwentyFourHourSafety => {}
            },
            AlarmMode::ArmedHome | AlarmMode::ArmedNight => {
                if spec.zone == ZoneKind::Perimeter {
                    self.enter_pending(reduction, now_secs);
                }
            }
            AlarmMode::Pending => {
                // An additional perimeter trip during the entry delay never restarts it.
            }
            _ => {}
        }
    }

    fn enter_pending(&self, reduction: &mut Reduction<'_>, now_secs: i64) {
        if self.delays.entry_secs == 0 {
            reduction.trigger(AlarmType::Intrusion, now_secs, None);
            return;
        }
        if let AlarmPhase::Armed {
            mode,
            ref mut bypassed,
        } = reduction.next.phase
        {
            reduction.next.phase = AlarmPhase::Pending {
                target: mode,
                entry_deadline_secs: now_secs.saturating_add(i64::from(self.delays.entry_secs)),
                bypassed: std::mem::take(bypassed),
            };
            reduction.next.last_changed_at_secs = Some(now_secs);
            reduction.panel_dirty = true;
        }
    }

    fn on_command(&self, reduction: &mut Reduction<'_>, command: AlarmCommand, now_secs: i64) {
        match command {
            AlarmCommand::Arm {
                mode,
                pin,
                user_slot,
                force_arm,
                bypass_open_sensors,
            } => self.arm(
                reduction,
                mode,
                pin.as_ref(),
                user_slot,
                force_arm,
                bypass_open_sensors,
                now_secs,
            ),
            AlarmCommand::Disarm { pin, user_slot } => {
                self.disarm(reduction, pin.as_ref(), user_slot, now_secs);
            }
            AlarmCommand::Panic { pin, user_slot } => {
                self.panic(reduction, pin.as_ref(), user_slot, now_secs);
            }
            AlarmCommand::Bypass {
                sensor,
                pin,
                user_slot,
            } => self.bypass(reduction, &sensor, pin.as_ref(), user_slot, now_secs, true),
            AlarmCommand::Unbypass {
                sensor,
                pin,
                user_slot,
            } => self.bypass(reduction, &sensor, pin.as_ref(), user_slot, now_secs, false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn arm(
        &self,
        reduction: &mut Reduction<'_>,
        mode: ArmMode,
        pin: Option<&PinInput>,
        user_slot: Option<u8>,
        force_arm: bool,
        bypass_open_sensors: bool,
        now_secs: i64,
    ) {
        if matches!(
            reduction.next.mode(),
            AlarmMode::Triggered | AlarmMode::Panic | AlarmMode::Pending
        ) {
            // An active alarm or entry delay may only be cleared by a disarm, which requires
            // `Permission::Disarm` and honours `require_pin_to_disarm`. Arming must never be
            // usable to cancel an entry delay or silence a trigger.
            reduction.reject(AlarmError::InvalidTransition {
                mode: reduction.next.mode().wire_name(),
                reason: "disarm the active alarm or entry delay before arming",
            });
            return;
        }

        // Switching between armed modes (including changing the target during the exit delay) is
        // a protection downgrade: `armed_away -> armed_home` would otherwise be reachable with an
        // arm-only code. Treat every such transition as a disarm-grade operation.
        let switching_armed_mode = reduction
            .next
            .target()
            .is_some_and(|current| current != mode);

        let authenticated = if switching_armed_mode {
            match self.authenticate(
                reduction,
                pin,
                user_slot,
                now_secs,
                self.require_pin_to_disarm || self.require_pin_to_arm,
                Permission::Disarm,
            ) {
                Ok(slot) => slot,
                Err(err) => {
                    reduction.rejection = Some(err);
                    return;
                }
            }
        } else {
            match self.authenticate(
                reduction,
                pin,
                user_slot,
                now_secs,
                self.require_pin_to_arm,
                Permission::Arm,
            ) {
                Ok(slot) => slot,
                Err(err) => {
                    reduction.rejection = Some(err);
                    return;
                }
            }
        };
        // Re-arming must never extend a running exit delay.
        if reduction.next.target() == Some(mode) {
            return;
        }

        let open_contacts = self.open_contacts(&reduction.next);
        if !open_contacts.is_empty() {
            let forced = force_arm && self.allow_force_arm;
            let bypassed = bypass_open_sensors && self.allow_bypass_open_sensors;
            if !forced && !bypassed {
                let listed = open_contacts.join(",");
                reduction.push_event(AlarmEvent {
                    kind: AlarmEventKind::OpenSensorRefused,
                    mode: reduction.next.mode(),
                    arm_mode: Some(mode),
                    alarm_type: None,
                    at_secs: now_secs,
                    user_slot: authenticated,
                    sensor: None,
                    sensors: open_contacts,
                    locked_out: false,
                    reason: Some("open_sensor_refused".to_owned()),
                    sequence: 0,
                });
                reduction.rejection = Some(AlarmError::OpenSensors { sensors: listed });
                return;
            }
        }
        let mut bypassed = reduction.next.phase.take_bypasses();
        bypassed.extend(open_contacts);
        reduction.next.phase = AlarmPhase::Arming {
            target: mode,
            exit_deadline_secs: now_secs.saturating_add(i64::from(self.delays.exit_secs)),
            bypassed,
        };
        reduction.next.last_changed_by = authenticated;
        reduction.next.last_changed_at_secs = Some(now_secs);
        reduction.panel_dirty = true;

        if self.delays.exit_secs == 0 {
            reduction.arm_now(mode, now_secs, authenticated);
        }
    }

    fn disarm(
        &self,
        reduction: &mut Reduction<'_>,
        pin: Option<&PinInput>,
        user_slot: Option<u8>,
        now_secs: i64,
    ) {
        let authenticated = match self.authenticate(
            reduction,
            pin,
            user_slot,
            now_secs,
            self.require_pin_to_disarm,
            Permission::Disarm,
        ) {
            Ok(slot) => slot,
            Err(err) => {
                reduction.rejection = Some(err);
                return;
            }
        };

        if reduction.next.mode() == AlarmMode::Disarmed {
            return;
        }

        reduction.next.phase = AlarmPhase::Disarmed;
        reduction.next.last_changed_by = authenticated;
        reduction.next.last_changed_at_secs = Some(now_secs);
        reduction.panel_dirty = true;

        reduction.push_event(AlarmEvent {
            kind: AlarmEventKind::Disarmed,
            mode: AlarmMode::Disarmed,
            arm_mode: None,
            alarm_type: None,
            at_secs: now_secs,
            user_slot: authenticated,
            sensor: None,
            sensors: Vec::new(),
            locked_out: false,
            reason: None,
            sequence: 0,
        });
        reduction.siren(false);
    }

    fn panic(
        &self,
        reduction: &mut Reduction<'_>,
        pin: Option<&PinInput>,
        user_slot: Option<u8>,
        now_secs: i64,
    ) {
        let authenticated = match self.authenticate(
            reduction,
            pin,
            user_slot,
            now_secs,
            self.require_pin_to_panic,
            Permission::Panic,
        ) {
            Ok(slot) => slot,
            Err(err) => {
                reduction.rejection = Some(err);
                return;
            }
        };

        if reduction.next.mode() == AlarmMode::Panic {
            return;
        }

        reduction.next.phase = AlarmPhase::Panic;
        reduction.next.last_changed_by = authenticated;
        reduction.next.last_changed_at_secs = Some(now_secs);
        reduction.panel_dirty = true;

        reduction.push_event(AlarmEvent {
            kind: AlarmEventKind::Triggered,
            mode: AlarmMode::Panic,
            arm_mode: None,
            alarm_type: Some(AlarmType::Panic),
            at_secs: now_secs,
            user_slot: authenticated,
            sensor: None,
            sensors: Vec::new(),
            locked_out: false,
            reason: Some("panic".to_owned()),
            sequence: 0,
        });
        reduction.siren(true);
        reduction.notify(AlarmType::Panic);
    }

    fn bypass(
        &self,
        reduction: &mut Reduction<'_>,
        sensor: &str,
        pin: Option<&PinInput>,
        user_slot: Option<u8>,
        now_secs: i64,
        bypass: bool,
    ) {
        if reduction.next.mode() != AlarmMode::Disarmed {
            reduction.reject(AlarmError::InvalidTransition {
                mode: reduction.next.mode().wire_name(),
                reason: "bypass is only allowed while disarmed",
            });
            return;
        }
        if !self.sensors.contains_key(sensor) {
            reduction.reject(AlarmError::UnknownSensor(sensor.to_owned()));
            return;
        }
        let authenticated = match self.authenticate(
            reduction,
            pin,
            user_slot,
            now_secs,
            self.require_pin_to_disarm,
            Permission::Disarm,
        ) {
            Ok(slot) => slot,
            Err(err) => {
                reduction.rejection = Some(err);
                return;
            }
        };

        let mut requested = reduction.next.phase.take_bypasses();
        if bypass {
            requested.insert(sensor.to_owned());
        } else {
            requested.remove(sensor);
        }
        reduction.next.phase = AlarmPhase::requests(requested);
        reduction.next.last_changed_by = authenticated;
        reduction.next.last_changed_at_secs = Some(now_secs);
        reduction.panel_dirty = true;
    }

    fn authenticate(
        &self,
        reduction: &mut Reduction<'_>,
        pin: Option<&PinInput>,
        user_slot: Option<u8>,
        now_secs: i64,
        required: bool,
        permission: Permission,
    ) -> Result<Option<u8>, AlarmError> {
        self.refresh_lockout(reduction, GLOBAL_THROTTLE_SLOT, now_secs);
        if let Some(slot) = user_slot {
            self.refresh_lockout(reduction, slot, now_secs);
        }

        if self.locked_out(reduction, GLOBAL_THROTTLE_SLOT, now_secs)
            || user_slot.is_some_and(|slot| self.locked_out(reduction, slot, now_secs))
        {
            reduction.push_event(failed_pin_event(
                reduction.next.mode(),
                AlarmError::PinLockedOut.code(),
                user_slot,
                now_secs,
                true,
            ));
            return Err(AlarmError::PinLockedOut);
        }

        let Some(pin) = pin else {
            if required {
                reduction.push_event(failed_pin_event(
                    reduction.next.mode(),
                    AlarmError::MissingPin.code(),
                    user_slot,
                    now_secs,
                    false,
                ));
                return Err(AlarmError::MissingPin);
            }
            return Ok(None);
        };

        if self.users.is_empty() {
            self.record_failure(
                reduction,
                user_slot,
                now_secs,
                AlarmError::InvalidPinValue.code(),
            );
            return Err(AlarmError::InvalidPinValue);
        }

        let matched = match user_slot {
            Some(slot) => self
                .users
                .get(&slot)
                .filter(|user| user.pin.verify(pin, slot))
                .map(|user| user.slot),
            None => self
                .users
                .values()
                .filter(|user| !self.locked_out(reduction, user.slot, now_secs))
                .find(|user| user.pin.verify(pin, user.slot))
                .map(|user| user.slot),
        };

        let Some(slot) = matched else {
            self.record_failure(
                reduction,
                user_slot,
                now_secs,
                AlarmError::InvalidPinValue.code(),
            );
            return Err(AlarmError::InvalidPinValue);
        };

        self.reset_failures(reduction, slot);
        let Some(user) = self.users.get(&slot) else {
            return Err(AlarmError::Forbidden);
        };
        let permitted = match permission {
            Permission::Arm => user.can_arm,
            Permission::Disarm => user.can_disarm,
            Permission::Panic => user.can_panic,
        };
        if !permitted {
            reduction.push_event(failed_pin_event(
                reduction.next.mode(),
                AlarmError::Forbidden.code(),
                Some(slot),
                now_secs,
                false,
            ));
            return Err(AlarmError::Forbidden);
        }
        Ok(Some(slot))
    }

    fn refresh_lockout(&self, reduction: &mut Reduction<'_>, slot: u8, now_secs: i64) {
        if reduction
            .next
            .lockout_until_secs
            .get(&slot)
            .is_some_and(|until| *until <= now_secs)
        {
            reduction.next.lockout_until_secs.remove(&slot);
            reduction.next.failed_attempts.remove(&slot);
        }
    }

    fn locked_out(&self, reduction: &Reduction<'_>, slot: u8, now_secs: i64) -> bool {
        reduction
            .next
            .lockout_until_secs
            .get(&slot)
            .is_some_and(|until| *until > now_secs)
    }

    fn record_failure(
        &self,
        reduction: &mut Reduction<'_>,
        slot: Option<u8>,
        now_secs: i64,
        reason: &str,
    ) {
        let mut keys = BTreeSet::new();
        keys.insert(GLOBAL_THROTTLE_SLOT);
        if let Some(slot) = slot {
            keys.insert(slot);
        }
        let mut locked = false;
        for key in keys {
            let attempts = reduction.next.failed_attempts.entry(key).or_insert(0);
            *attempts = attempts.saturating_add(1);
            if *attempts >= self.lockout.max_failures {
                reduction.next.lockout_until_secs.insert(
                    key,
                    now_secs.saturating_add(i64::from(self.lockout.lockout_secs)),
                );
                locked = true;
            }
        }
        reduction.push_event(failed_pin_event(
            reduction.next.mode(),
            reason,
            slot,
            now_secs,
            locked,
        ));
    }

    fn reset_failures(&self, reduction: &mut Reduction<'_>, slot: u8) {
        reduction.next.failed_attempts.remove(&GLOBAL_THROTTLE_SLOT);
        reduction
            .next
            .lockout_until_secs
            .remove(&GLOBAL_THROTTLE_SLOT);
        reduction.next.failed_attempts.remove(&slot);
        reduction.next.lockout_until_secs.remove(&slot);
    }

    fn open_contacts(&self, state: &AlarmState) -> Vec<String> {
        self.sensors
            .values()
            .filter(|spec| spec.kind.is_contact())
            .filter(|spec| {
                state
                    .sensors
                    .get(&spec.path)
                    .is_some_and(|reading| reading.open)
                    && !state.bypassed().contains(&spec.path)
            })
            .map(|spec| spec.path.clone())
            .collect()
    }
}

/// Permission a credential must hold for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Permission {
    Arm,
    Disarm,
    Panic,
}

/// Working state for one reduction.
struct Reduction<'a> {
    reducer: &'a AlarmReducer,
    next: AlarmState,
    effects: Vec<AlarmEffect>,
    rejection: Option<AlarmError>,
    panel_dirty: bool,
    initial_sequence: u64,
}

impl<'a> Reduction<'a> {
    fn new(reducer: &'a AlarmReducer, state: AlarmState) -> Self {
        let initial_sequence = state.sequence;
        Self {
            reducer,
            next: state,
            effects: Vec::new(),
            rejection: None,
            panel_dirty: false,
            initial_sequence,
        }
    }

    fn reject(&mut self, err: AlarmError) {
        self.rejection = Some(err);
    }

    fn push_event(&mut self, mut event: AlarmEvent) {
        self.next.sequence = self.next.sequence.saturating_add(1);
        event.sequence = self.next.sequence;
        self.effects.push(AlarmEffect::Event { payload: event });
    }

    fn arm_now(&mut self, mode: ArmMode, now_secs: i64, user_slot: Option<u8>) {
        self.next.phase = AlarmPhase::Armed {
            mode,
            bypassed: self.next.phase.take_bypasses(),
        };
        self.next.last_changed_by = user_slot;
        self.next.last_changed_at_secs = Some(now_secs);
        self.panel_dirty = true;
        self.push_event(AlarmEvent {
            kind: AlarmEventKind::Armed,
            mode: mode.mode(),
            arm_mode: Some(mode),
            alarm_type: None,
            at_secs: now_secs,
            user_slot,
            sensor: None,
            sensors: Vec::new(),
            locked_out: false,
            reason: None,
            sequence: 0,
        });
    }

    fn trigger(&mut self, alarm_type: AlarmType, now_secs: i64, user_slot: Option<u8>) {
        if matches!(self.next.mode(), AlarmMode::Triggered | AlarmMode::Panic) {
            return;
        }
        self.next.phase = AlarmPhase::Triggered {
            alarm_type,
            target: self.next.target(),
            bypassed: self.next.phase.take_bypasses(),
        };
        self.next.last_changed_by = user_slot;
        self.next.last_changed_at_secs = Some(now_secs);
        self.panel_dirty = true;
        let mode = self.next.mode();
        self.push_event(AlarmEvent {
            kind: AlarmEventKind::Triggered,
            mode,
            arm_mode: self.next.target(),
            alarm_type: Some(alarm_type),
            at_secs: now_secs,
            user_slot,
            sensor: None,
            sensors: Vec::new(),
            locked_out: false,
            reason: None,
            sequence: 0,
        });
        self.siren(true);
        self.notify(alarm_type);
    }

    fn siren(&mut self, on: bool) {
        for target in &self.reducer.siren_targets {
            self.effects.push(AlarmEffect::Siren {
                target: target.clone(),
                on,
            });
        }
    }

    fn notify(&mut self, alarm_type: AlarmType) {
        for target in &self.reducer.notify_targets {
            self.effects.push(AlarmEffect::Notify {
                target: target.clone(),
                payload: NotifyMessage {
                    title: Some("Wrath security alarm".to_owned()),
                    body: notify_body(alarm_type).to_owned(),
                    priority: NotifyPriority::Urgent,
                },
            });
        }
    }

    fn finish(mut self) -> AlarmOutcome {
        if self.panel_dirty && self.next.sequence == self.initial_sequence {
            self.next.sequence = self.next.sequence.saturating_add(1);
        }
        if self.panel_dirty {
            self.effects.push(AlarmEffect::Panel {
                payload: panel_state(&self.next),
            });
        }
        AlarmOutcome {
            state: self.next,
            effects: self.effects,
            rejection: self.rejection,
        }
    }
}

fn failed_pin_event(
    mode: AlarmMode,
    reason: &str,
    user_slot: Option<u8>,
    now_secs: i64,
    locked_out: bool,
) -> AlarmEvent {
    AlarmEvent {
        kind: AlarmEventKind::FailedPin,
        mode,
        arm_mode: None,
        alarm_type: None,
        at_secs: now_secs,
        user_slot,
        sensor: None,
        sensors: Vec::new(),
        locked_out,
        reason: Some(reason.to_owned()),
        sequence: 0,
    }
}

fn hazard_alarm_type(kind: SensorKind) -> AlarmType {
    match kind {
        SensorKind::Smoke => AlarmType::Smoke,
        SensorKind::Leak => AlarmType::Leak,
        SensorKind::Co => AlarmType::Co,
        SensorKind::Contact | SensorKind::Motion | SensorKind::Occupancy => AlarmType::Intrusion,
    }
}

fn notify_body(alarm_type: AlarmType) -> &'static str {
    match alarm_type {
        AlarmType::Intrusion => "Intrusion detected while the alarm was armed.",
        AlarmType::Panic => "Panic alarm triggered at the security panel.",
        AlarmType::Smoke => "Smoke detected by the security panel.",
        AlarmType::Leak => "Water or gas leak detected by the security panel.",
        AlarmType::Co => "Carbon monoxide detected by the security panel.",
        AlarmType::ArmingFailed => "Arming failed because a contact sensor was still open.",
    }
}

/// Builds the retained panel payload from a state.
pub fn panel_state(state: &AlarmState) -> SecuritySystemState {
    let target_state = match state.phase {
        AlarmPhase::Arming { target, .. }
        | AlarmPhase::Pending { target, .. }
        | AlarmPhase::Armed { mode: target, .. } => target.hap_state(),
        _ => "disarmed",
    };

    SecuritySystemState {
        state: state.mode().hap_state().to_owned(),
        target_state: target_state.to_owned(),
        mode: state.mode(),
        alarm_type: state.alarm_type(),
        open_sensors: state.open_sensors(),
        bypassed_sensors: state.bypassed().iter().cloned().collect(),
        exit_deadline_secs: state.exit_deadline_secs(),
        entry_deadline_secs: state.entry_deadline_secs(),
        changed_by: state.last_changed_by,
        last_changed_at_secs: state.last_changed_at_secs,
        sequence: state.sequence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AlarmSensorConfig, LockoutPolicy};
    use crate::pin::{PinHash, PinInput, MIN_PIN_HASH_ROUNDS, SALT_LEN};

    const SALT: [u8; SALT_LEN] = [5u8; SALT_LEN];

    fn pin(value: &str) -> PinInput {
        PinInput::new(value).unwrap()
    }

    fn hash(value: &str, slot: u8) -> PinHash {
        PinHash::derive_with_rounds(&pin(value), slot, SALT, MIN_PIN_HASH_ROUNDS).unwrap()
    }

    fn config() -> AlarmConfig {
        AlarmConfig::new("/security")
            .with_sensor(AlarmSensorConfig::new(
                "/sensors/front_door",
                "Front Door",
                SensorKind::Contact,
                ZoneKind::Perimeter,
            ))
            .with_sensor(AlarmSensorConfig::new(
                "/sensors/hall_motion",
                "Hall Motion",
                SensorKind::Motion,
                ZoneKind::Interior,
            ))
            .with_sensor(AlarmSensorConfig::new(
                "/sensors/smoke",
                "Smoke",
                SensorKind::Smoke,
                ZoneKind::TwentyFourHourSafety,
            ))
            .with_user(AlarmUserConfig::new(1, "Resident", hash("1234", 1)))
            .with_siren_target("/actuators/siren")
            .with_delays(DelayConfig::new(30, 20))
            .with_lockout(LockoutPolicy::new(3, 300))
    }

    fn reducer() -> AlarmReducer {
        AlarmReducer::from_config(&config()).unwrap()
    }

    fn arm(mode: ArmMode, code: &str) -> AlarmCommand {
        AlarmCommand::Arm {
            mode,
            pin: Some(pin(code)),
            user_slot: Some(1),
            force_arm: false,
            bypass_open_sensors: false,
        }
    }

    fn tick(reducer: &AlarmReducer, state: &AlarmState, now: i64) -> AlarmOutcome {
        reducer.reduce(state, AlarmInput::Tick { now_secs: now })
    }

    fn sensor(
        reducer: &AlarmReducer,
        state: &AlarmState,
        path: &str,
        open: bool,
        now: i64,
    ) -> AlarmOutcome {
        reducer.reduce(
            state,
            AlarmInput::Sensor {
                path: path.to_owned(),
                open,
                now_secs: now,
            },
        )
    }

    fn command(
        reducer: &AlarmReducer,
        state: &AlarmState,
        command: AlarmCommand,
        now: i64,
    ) -> AlarmOutcome {
        reducer.reduce(
            state,
            AlarmInput::Command {
                command,
                now_secs: now,
            },
        )
    }

    #[test]
    fn checkpoint_requires_a_target_and_only_the_matching_deadline() {
        let mut wire = serde_json::json!({
            "mode":"arming","target":"armed_night","exit_deadline_secs":12,
            "entry_deadline_secs":null,"alarm_type":null,"bypassed":[],
            "sensors":{},"failed_attempts":{"1":1},"lockout_until_secs":{},
            "last_changed_by":null,"last_changed_at_secs":null,"last_tick_secs":null,"sequence":1
        });
        let state: AlarmState = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&state).unwrap(), wire);
        assert_eq!(
            tick(&reducer(), &state, 12).state.mode(),
            AlarmMode::ArmedNight
        );
        wire["entry_deadline_secs"] = 22.into();
        assert!(serde_json::from_value::<AlarmState>(wire.clone()).is_err());
        wire["entry_deadline_secs"] = serde_json::Value::Null;
        wire["target"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<AlarmState>(wire).is_err());
    }

    #[test]
    fn arming_runs_the_exit_delay_and_emits_armed_once() {
        let reducer = reducer();
        let state = AlarmState::default();
        let armed = command(&reducer, &state, arm(ArmMode::ArmedAway, "1234"), 100);
        assert_eq!(armed.state.mode(), AlarmMode::Arming);
        assert!(armed.rejection.is_none());
        assert!(armed
            .effects
            .iter()
            .any(|effect| matches!(effect, AlarmEffect::Panel { .. })));

        let still = tick(&reducer, &armed.state, 129);
        assert_eq!(still.state.mode(), AlarmMode::Arming);
        assert!(still.effects.is_empty());

        let done = tick(&reducer, &armed.state, 130);
        assert_eq!(done.state.mode(), AlarmMode::ArmedAway);
        assert!(done.effects.iter().any(|effect| matches!(
            effect,
            AlarmEffect::Event { payload } if payload.kind == AlarmEventKind::Armed
        )));
    }

    #[test]
    fn an_open_contact_refuses_arming_but_force_arm_can_bypass_it() {
        let reducer = reducer();
        let state = sensor(
            &reducer,
            &AlarmState::default(),
            "/sensors/front_door",
            true,
            10,
        )
        .state;

        let refused = command(&reducer, &state, arm(ArmMode::ArmedAway, "1234"), 20);
        assert!(matches!(
            refused.rejection,
            Some(AlarmError::OpenSensors { .. })
        ));
        assert_eq!(refused.state.mode(), AlarmMode::Disarmed);
        assert!(refused.effects.iter().any(|effect| matches!(
            effect,
            AlarmEffect::Event { payload } if payload.kind == AlarmEventKind::OpenSensorRefused
        )));

        let mut cfg = config().with_force_arm_allowed(true);
        cfg.delays.exit_secs = 0;
        let reducer = AlarmReducer::from_config(&cfg).unwrap();
        let state = sensor(
            &reducer,
            &AlarmState::default(),
            "/sensors/front_door",
            true,
            10,
        )
        .state;
        let forced = command(
            &reducer,
            &state,
            AlarmCommand::Arm {
                mode: ArmMode::ArmedAway,
                pin: Some(pin("1234")),
                user_slot: Some(1),
                force_arm: true,
                bypass_open_sensors: false,
            },
            20,
        );
        assert!(forced.rejection.is_none());
        assert_eq!(forced.state.mode(), AlarmMode::ArmedAway);
        assert!(forced.state.bypassed().contains("/sensors/front_door"));
    }

    #[test]
    fn a_perimeter_trip_uses_the_entry_delay_then_triggers() {
        let mut cfg = config();
        cfg.delays.exit_secs = 0;
        let reducer = AlarmReducer::from_config(&cfg).unwrap();
        let armed = command(
            &reducer,
            &AlarmState::default(),
            arm(ArmMode::ArmedAway, "1234"),
            100,
        );
        assert_eq!(armed.state.mode(), AlarmMode::ArmedAway);

        let pending = sensor(&reducer, &armed.state, "/sensors/front_door", true, 110);
        assert_eq!(pending.state.mode(), AlarmMode::Pending);
        assert_eq!(pending.state.entry_deadline_secs(), Some(130));

        let still = tick(&reducer, &pending.state, 129);
        assert_eq!(still.state.mode(), AlarmMode::Pending);
        let fired = tick(&reducer, &pending.state, 130);
        assert_eq!(fired.state.mode(), AlarmMode::Triggered);
        assert_eq!(fired.state.alarm_type(), Some(AlarmType::Intrusion));
        assert!(fired
            .effects
            .iter()
            .any(|effect| matches!(effect, AlarmEffect::Siren { on: true, .. })));
    }

    #[test]
    fn armed_home_ignores_interior_motion_but_watches_the_perimeter() {
        let mut cfg = config();
        cfg.delays.exit_secs = 0;
        let reducer = AlarmReducer::from_config(&cfg).unwrap();
        let armed = command(
            &reducer,
            &AlarmState::default(),
            arm(ArmMode::ArmedHome, "1234"),
            100,
        );
        let ignored = sensor(&reducer, &armed.state, "/sensors/hall_motion", true, 110);
        assert_eq!(ignored.state.mode(), AlarmMode::ArmedHome);

        let pending = sensor(&reducer, &ignored.state, "/sensors/front_door", true, 120);
        assert_eq!(pending.state.mode(), AlarmMode::Pending);
    }

    #[test]
    fn a_24h_smoke_sensor_triggers_even_when_disarmed() {
        let reducer = reducer();
        let fired = sensor(&reducer, &AlarmState::default(), "/sensors/smoke", true, 50);
        assert_eq!(fired.state.mode(), AlarmMode::Triggered);
        assert_eq!(fired.state.alarm_type(), Some(AlarmType::Smoke));
    }

    #[test]
    fn disarm_silences_the_siren_and_clears_the_alarm() {
        let reducer = reducer();
        let fired = sensor(&reducer, &AlarmState::default(), "/sensors/smoke", true, 50);
        let cleared = command(
            &reducer,
            &fired.state,
            AlarmCommand::Disarm {
                pin: Some(pin("1234")),
                user_slot: Some(1),
            },
            60,
        );
        assert_eq!(cleared.state.mode(), AlarmMode::Disarmed);
        assert!(cleared
            .effects
            .iter()
            .any(|effect| matches!(effect, AlarmEffect::Siren { on: false, .. })));
        assert!(cleared.effects.iter().any(|effect| matches!(
            effect,
            AlarmEffect::Event { payload } if payload.kind == AlarmEventKind::Disarmed
        )));
    }

    #[test]
    fn panic_is_immediate_and_disarm_clears_it() {
        let reducer = reducer();
        let fired = command(
            &reducer,
            &AlarmState::default(),
            AlarmCommand::Panic {
                pin: None,
                user_slot: None,
            },
            10,
        );
        assert_eq!(fired.state.mode(), AlarmMode::Panic);
        assert_eq!(fired.state.alarm_type(), Some(AlarmType::Panic));
        let cleared = command(
            &reducer,
            &fired.state,
            AlarmCommand::Disarm {
                pin: Some(pin("1234")),
                user_slot: None,
            },
            20,
        );
        assert_eq!(cleared.state.mode(), AlarmMode::Disarmed);
    }

    #[test]
    fn failed_pins_lock_the_slot_and_the_global_throttle() {
        let reducer = reducer();
        let mut state = AlarmState::default();
        for attempt in 0..3 {
            let failed = command(
                &reducer,
                &state,
                AlarmCommand::Disarm {
                    pin: Some(pin("9999")),
                    user_slot: Some(1),
                },
                100 + attempt,
            );
            assert!(matches!(
                failed.rejection,
                Some(AlarmError::InvalidPinValue)
            ));
            assert!(failed.effects.iter().any(|effect| matches!(
                effect,
                AlarmEffect::Event { payload } if payload.kind == AlarmEventKind::FailedPin
            )));
            state = failed.state;
        }
        assert!(state.lockout_until_secs.contains_key(&1));
        assert!(state.lockout_until_secs.contains_key(&GLOBAL_THROTTLE_SLOT));

        let locked = command(
            &reducer,
            &state,
            AlarmCommand::Disarm {
                pin: Some(pin("1234")),
                user_slot: Some(1),
            },
            200,
        );
        assert!(matches!(locked.rejection, Some(AlarmError::PinLockedOut)));

        let after = command(
            &reducer,
            &locked.state,
            AlarmCommand::Disarm {
                pin: Some(pin("1234")),
                user_slot: Some(1),
            },
            500,
        );
        assert!(after.rejection.is_none());
    }

    #[test]
    fn a_correct_pin_resets_failure_counters() {
        let reducer = reducer();
        let failed = command(
            &reducer,
            &AlarmState::default(),
            AlarmCommand::Disarm {
                pin: Some(pin("9999")),
                user_slot: Some(1),
            },
            10,
        );
        assert_eq!(failed.state.failed_attempts.get(&1), Some(&1));
        let ok = command(
            &reducer,
            &failed.state,
            AlarmCommand::Disarm {
                pin: Some(pin("1234")),
                user_slot: Some(1),
            },
            20,
        );
        assert!(ok.rejection.is_none());
        assert!(!ok.state.failed_attempts.contains_key(&1));
        assert!(!ok.state.failed_attempts.contains_key(&GLOBAL_THROTTLE_SLOT));
    }

    #[test]
    fn missing_and_forbidden_credentials_are_reported_without_a_pin_value() {
        let mut cfg = config().with_pin_to_disarm(true);
        cfg.users[0].can_disarm = false;
        let reducer = AlarmReducer::from_config(&cfg).unwrap();
        let missing = command(
            &reducer,
            &AlarmState::default(),
            AlarmCommand::Disarm {
                pin: None,
                user_slot: None,
            },
            10,
        );
        assert!(matches!(missing.rejection, Some(AlarmError::MissingPin)));

        let forbidden = command(
            &reducer,
            &AlarmState::default(),
            AlarmCommand::Disarm {
                pin: Some(pin("1234")),
                user_slot: Some(1),
            },
            20,
        );
        assert!(matches!(forbidden.rejection, Some(AlarmError::Forbidden)));
    }

    #[test]
    fn an_open_contact_at_exit_expiry_triggers_arming_failed() {
        let reducer = reducer();
        let armed = command(
            &reducer,
            &AlarmState::default(),
            arm(ArmMode::ArmedAway, "1234"),
            100,
        );
        let opened = sensor(&reducer, &armed.state, "/sensors/front_door", true, 110);
        let fired = tick(&reducer, &opened.state, 130);
        assert_eq!(fired.state.mode(), AlarmMode::Triggered);
        assert_eq!(fired.state.alarm_type(), Some(AlarmType::ArmingFailed));
    }

    #[test]
    fn backwards_ticks_are_ignored() {
        let reducer = reducer();
        let first = tick(&reducer, &AlarmState::default(), 100);
        let back = tick(&reducer, &first.state, 99);
        assert_eq!(back.state.last_tick_secs, Some(100));
        assert!(back.effects.is_empty());
    }

    #[test]
    fn repeated_sensor_updates_are_no_ops() {
        let reducer = reducer();
        let first = sensor(
            &reducer,
            &AlarmState::default(),
            "/sensors/front_door",
            true,
            10,
        );
        let again = sensor(&reducer, &first.state, "/sensors/front_door", true, 20);
        assert!(again.effects.is_empty());
        assert_eq!(again.state.sequence, first.state.sequence);
    }

    #[test]
    fn a_bypass_must_be_requested_while_disarmed() {
        let reducer = reducer();
        let bypassed = command(
            &reducer,
            &AlarmState::default(),
            AlarmCommand::Bypass {
                sensor: "/sensors/front_door".to_owned(),
                pin: None,
                user_slot: None,
            },
            10,
        );
        assert!(bypassed.rejection.is_none());
        assert!(bypassed.state.bypassed().contains("/sensors/front_door"));

        let armed = command(
            &reducer,
            &bypassed.state,
            arm(ArmMode::ArmedAway, "1234"),
            20,
        );
        let rejected = command(
            &reducer,
            &armed.state,
            AlarmCommand::Bypass {
                sensor: "/sensors/hall_motion".to_owned(),
                pin: None,
                user_slot: None,
            },
            30,
        );
        assert!(matches!(
            rejected.rejection,
            Some(AlarmError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn the_panel_payload_keeps_vacation_and_transient_modes() {
        let state = AlarmState {
            phase: AlarmPhase::Armed {
                mode: ArmMode::ArmedVacation,
                bypassed: BTreeSet::new(),
            },
            ..AlarmState::default()
        };
        let panel = panel_state(&state);
        assert_eq!(panel.state, "armed_away");
        assert_eq!(panel.target_state, "armed_away");
        assert_eq!(panel.mode, AlarmMode::ArmedVacation);
    }

    #[test]
    fn notifications_and_siren_requests_are_planned_deterministically() {
        let cfg = config().with_notify_target("/notify/push");
        let reducer = AlarmReducer::from_config(&cfg).unwrap();
        let fired = sensor(&reducer, &AlarmState::default(), "/sensors/smoke", true, 10);
        assert!(fired.effects.iter().any(|effect| matches!(
            effect,
            AlarmEffect::Siren { target, on: true } if target == "/actuators/siren"
        )));
        assert!(fired.effects.iter().any(|effect| matches!(
            effect,
            AlarmEffect::Notify { target, .. } if target == "/notify/push"
        )));
    }
}
