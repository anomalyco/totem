//! How long a client lets a change to a safety-critical device take.
//!
//! A garage door, cover or lock adapter does not answer when the change is sent: it watches the
//! device until it reports the end state, which takes a door tens of seconds. A client that
//! gives the request less time than that cuts the confirmation short, and the person is told
//! the door failed while it is still moving. Every client uses these numbers so they agree.

use totem_core::MAX_REQUEST_DEADLINE_MS;

use crate::DeviceKind;

/// How long a change to a garage door, cover, lock or valve may take to be confirmed, once it
/// is sent: an adapter's own confirmation (at most 60 s) plus slack for the network and the
/// hub. The app keeps the same number in `apps/totem-ui/src/state.rs`.
pub const SAFETY_CONFIRM_BUDGET_MS: u64 = 90_000;

/// How long a protected change may wait for a person to approve it, leaving the whole
/// [`SAFETY_CONFIRM_BUDGET_MS`] inside the longest deadline the hub accepts.
pub const APPROVAL_WAIT_MS: u64 = MAX_REQUEST_DEADLINE_MS - SAFETY_CONFIRM_BUDGET_MS;

/// The deadline for a protected change that may first wait for approval: the approval wait
/// plus the whole confirmation budget.
#[must_use]
pub const fn approval_and_confirm_ms() -> u64 {
    APPROVAL_WAIT_MS + SAFETY_CONFIRM_BUDGET_MS
}

/// The deadline for a protected change: the confirmation budget, plus the approval wait when
/// the change may have to wait for a person.
#[must_use]
pub const fn safety_deadline_ms(may_wait_for_approval: bool) -> u64 {
    if may_wait_for_approval {
        approval_and_confirm_ms()
    } else {
        SAFETY_CONFIRM_BUDGET_MS
    }
}

/// Whether a change to a device of this kind is protected: it may wait for approval, and its
/// adapter may confirm the end state before it answers.
#[must_use]
pub const fn is_protected(kind: DeviceKind) -> bool {
    matches!(
        kind,
        DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Lock | DeviceKind::Valve | DeviceKind::Alarm
    )
}

/// The deadline a client gives a change to a device of this kind when the person did not
/// choose one: [`approval_and_confirm_ms`] for a protected device, otherwise `ordinary_ms`.
#[must_use]
pub const fn default_deadline_ms(kind: DeviceKind, ordinary_ms: u64) -> u64 {
    if is_protected(kind) {
        approval_and_confirm_ms()
    } else {
        ordinary_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKind;

    #[test]
    fn the_safety_budget_outlasts_any_door_confirmation_the_hub_allows() {
        // An adapter confirms a door's end state for at most 60 s; the budget leaves slack.
        assert_eq!(SAFETY_CONFIRM_BUDGET_MS, 90_000);
        const { assert!(SAFETY_CONFIRM_BUDGET_MS > 60_000) };
    }

    #[test]
    fn waiting_for_approval_never_eats_the_confirmation() {
        assert_eq!(APPROVAL_WAIT_MS + SAFETY_CONFIRM_BUDGET_MS, totem_core::MAX_REQUEST_DEADLINE_MS);
        assert_eq!(approval_and_confirm_ms(), totem_core::MAX_REQUEST_DEADLINE_MS);
        assert_eq!(safety_deadline_ms(false), SAFETY_CONFIRM_BUDGET_MS);
        assert_eq!(safety_deadline_ms(true), approval_and_confirm_ms());
    }

    #[test]
    fn protected_devices_get_the_safety_budget_and_others_keep_theirs() {
        for kind in [DeviceKind::GarageDoor, DeviceKind::Cover, DeviceKind::Lock, DeviceKind::Valve, DeviceKind::Alarm] {
            assert!(is_protected(kind), "{kind:?}");
            assert_eq!(default_deadline_ms(kind, 60_000), approval_and_confirm_ms());
        }
        for kind in [DeviceKind::Light, DeviceKind::Switch, DeviceKind::Thermostat] {
            assert!(!is_protected(kind), "{kind:?}");
            assert_eq!(default_deadline_ms(kind, 60_000), 60_000);
        }
    }

    /// The app has no dependency on this crate, so it keeps its own copy of the number; this
    /// test keeps the two equal.
    #[test]
    fn the_app_keeps_the_same_safety_budget() {
        let state = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/totem-ui/src/state.rs");
        let Ok(source) = std::fs::read_to_string(&state) else {
            return;
        };
        let line = source
            .lines()
            .find(|line| line.trim_start().starts_with("pub const SAFETY_CONFIRM_BUDGET_MS: u64 ="))
            .expect("the app declares SAFETY_CONFIRM_BUDGET_MS");
        let value: u64 = line
            .split('=')
            .nth(1)
            .unwrap_or_default()
            .trim()
            .trim_end_matches(';')
            .replace('_', "")
            .parse()
            .expect("a number");
        assert_eq!(value, SAFETY_CONFIRM_BUDGET_MS);
    }

    /// The Apple Home bridge gives a write to a protected device its own deadline and has no
    /// dependency on this crate; this test keeps it equal to the confirmation budget, so a door
    /// moved from Apple Home gets the same time to confirm as one moved from `totem` or the app.
    #[test]
    fn the_apple_home_bridge_keeps_the_same_safety_budget() {
        let server = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../totem-adapter-homekit/src/server.rs");
        let Ok(source) = std::fs::read_to_string(&server) else {
            return;
        };
        let line = source
            .lines()
            .find(|line| line.trim_start().starts_with("pub const DEFAULT_CRITICAL_REQUEST_DEADLINE_MS: u64 ="))
            .expect("the bridge declares DEFAULT_CRITICAL_REQUEST_DEADLINE_MS");
        let value: u64 = line
            .split('=')
            .nth(1)
            .unwrap_or_default()
            .trim()
            .trim_end_matches(';')
            .replace('_', "")
            .parse()
            .expect("a number");
        assert_eq!(value, SAFETY_CONFIRM_BUDGET_MS);
    }
}