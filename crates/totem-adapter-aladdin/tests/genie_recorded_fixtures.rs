//! Pure codec replays of the Genie response bodies under `tests/fixtures/genie/`.
//!
//! The bodies follow the vendor's documented partner shape and the mobile gateway shape this
//! crate assumes, with the extra fields a real device list carries. None was recorded from a
//! live account yet (see `crates/totem-adapter-aladdin/tests/fixtures/genie/README.md`).
//! Nothing here opens a socket, reads a clock or touches a credential: bytes in, deltas out.
//!
//! What it pins:
//!
//! 1. the partner words `timeout_opening`/`timeout_closing` and the mobile timeout statuses
//!    decode to a stopped state with no invented position and a fault that names it, and a
//!    confirmation that observes one fails with `open_timeout`/`closed_timeout`;
//! 2. a numeric mobile fault code is a `device_fault` with its code preserved, never an
//!    obstruction; only an explicit obstruction signal is an obstruction;
//! 3. a door missing from a complete, successful list is removed, and nothing is removed on a
//!    failed poll, an empty list or a single-door status body.

use serde_json::Value;
use totem_adapter_aladdin::codec::{AladdinCodec, GENIE_DEVICES_PATH};
use totem_adapter_sdk::pure::{
    AlgebraError, CommandVerification, HttpSpec, PollAdapter, ThingDelta, ThingKey,
    VerificationAttempt, VerificationStep,
};

const PARTNER: &[u8] = include_bytes!("fixtures/genie/partner_devices.json");
const PARTNER_SHOP_REMOVED: &[u8] =
    include_bytes!("fixtures/genie/partner_devices_shop_removed.json");
const PARTNER_EMPTY: &[u8] = include_bytes!("fixtures/genie/partner_devices_empty.json");
const PARTNER_DOOR_STATUS: &[u8] = include_bytes!("fixtures/genie/partner_door_status.json");
const MOBILE: &[u8] = include_bytes!("fixtures/genie/mobile_devices.json");
const MOBILE_SHOP_REMOVED: &[u8] =
    include_bytes!("fixtures/genie/mobile_devices_shop_removed.json");

/// Elapsed time well inside the codec's startup grace (three two-second intervals).
const INSIDE_GRACE_MS: u64 = 2_000;
/// Elapsed time well past the codec's startup grace.
const PAST_GRACE_MS: u64 = 30_000;

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("test key is valid")
}

fn upserts(deltas: &[ThingDelta]) -> Vec<(String, Value)> {
    deltas
        .iter()
        .filter_map(|delta| match delta {
            ThingDelta::Upsert { key, state, .. } => {
                Some((key.as_str().to_string(), state.clone()))
            }
            _ => None,
        })
        .collect()
}

fn removed(deltas: &[ThingDelta]) -> Vec<String> {
    deltas
        .iter()
        .filter_map(|delta| match delta {
            ThingDelta::Remove { key } => Some(key.as_str().to_string()),
            _ => None,
        })
        .collect()
}

fn state_of<'a>(deltas: &'a [(String, Value)], door: &str) -> &'a Value {
    &deltas
        .iter()
        .find(|(key, _)| key == door)
        .unwrap_or_else(|| panic!("no upsert for {door} in {deltas:?}"))
        .1
}

fn plan(context: &str) -> CommandVerification {
    CommandVerification {
        spec: HttpSpec::get(GENIE_DEVICES_PATH),
        interval_ms: 2_000,
        timeout_ms: 45_000,
        context: context.to_string(),
    }
}

fn attempt(elapsed_ms: u64) -> VerificationAttempt {
    VerificationAttempt {
        index: 1,
        elapsed_ms,
    }
}

fn failure(step: VerificationStep) -> (String, String, Vec<ThingDelta>) {
    match step {
        VerificationStep::Failed {
            code,
            message,
            deltas,
        } => (code, message, deltas),
        other => panic!("expected a failed verification, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// 1. Stopped part-way: no position, a named fault, a named failure code.
// ---------------------------------------------------------------------------------------------

#[test]
fn partner_timeout_words_decode_to_a_stopped_door_with_no_position() {
    let codec = AladdinCodec::genie_oauth2();
    let (_, deltas) = codec
        .decode_poll(&Default::default(), 200, PARTNER)
        .expect("the recorded partner list decodes");
    let seen = upserts(&deltas);
    assert_eq!(
        seen.len(),
        3,
        "every door in the list is reported: {seen:?}"
    );

    let left = state_of(&seen, "doors/gd5a1c0e7-1");
    assert_eq!(left["state"], "closed");
    assert_eq!(left["position"], 0.0);
    assert_eq!(left["battery_level"], 100);

    for (door, word) in [
        ("doors/gd5a1c0e7-2", "open_timeout"),
        ("doors/gd77b2f90-1", "closed_timeout"),
    ] {
        let cover = state_of(&seen, door);
        assert_eq!(cover["state"], word, "{door}: {cover}");
        assert!(
            cover.get("position").is_none(),
            "{door} stopped part-way; no position may be invented: {cover}"
        );
        assert_eq!(
            cover["fault"], word,
            "{door} names the stop in its fault: {cover}"
        );
        assert!(
            cover.get("obstruction").is_none(),
            "{door} a timeout is not an obstruction: {cover}"
        );
        assert_eq!(cover["link_status"], "connected");
    }
}

#[test]
fn mobile_timeout_statuses_decode_to_a_stopped_door_with_no_position() {
    let codec = AladdinCodec::genie_mobile();
    let (_, deltas) = codec
        .decode_poll(&Default::default(), 200, MOBILE)
        .expect("the recorded mobile list decodes");
    let seen = upserts(&deltas);
    for (door, word) in [
        ("doors/m-31a9-2", "open_timeout"),
        ("doors/m-31a9-3", "closed_timeout"),
    ] {
        let cover = state_of(&seen, door);
        assert_eq!(cover["state"], word, "{door}: {cover}");
        assert!(cover.get("position").is_none(), "{door}: {cover}");
        assert_eq!(cover["fault"], word, "{door}: {cover}");
        assert!(cover.get("obstruction").is_none(), "{door}: {cover}");
    }
}

#[test]
fn a_stopped_door_fails_confirmation_with_the_code_that_names_it() {
    let partner = AladdinCodec::genie_oauth2();
    let mobile = AladdinCodec::genie_mobile();
    let cases: [(&AladdinCodec, &str, &str, &[u8], &str); 4] = [
        (
            &partner,
            "doors/gd5a1c0e7-2",
            "open",
            PARTNER,
            "open_timeout",
        ),
        (
            &partner,
            "doors/gd77b2f90-1",
            "close",
            PARTNER,
            "closed_timeout",
        ),
        (&mobile, "doors/m-31a9-2", "open", MOBILE, "open_timeout"),
        (&mobile, "doors/m-31a9-3", "close", MOBILE, "closed_timeout"),
    ];
    for (codec, door, verb, body, expected) in cases {
        let step = codec
            .decode_verification(
                &Default::default(),
                &key(door),
                &plan(verb),
                attempt(PAST_GRACE_MS),
                200,
                body,
            )
            .expect("decodes");
        let (code, message, deltas) = failure(step);
        assert_eq!(code, expected, "{door} {verb}: {message}");
        assert!(
            !message.contains('\u{2014}') && !message.contains('\u{00b7}'),
            "plain punctuation only: {message}"
        );
        let facts = upserts(&deltas);
        assert_eq!(facts.len(), 1, "the stopped state is emitted as a fact");
        assert!(facts[0].1.get("position").is_none(), "{:?}", facts[0]);
    }
}

#[test]
fn a_stopped_state_left_over_from_before_the_command_is_given_the_startup_grace() {
    // Closing a door that is stuck part-way is exactly when a person needs the command to work.
    // Until the cloud reports the new motion, the read still shows the old timeout; inside the
    // startup grace that is "not started yet", never a confirmation and never an early failure.
    let partner = AladdinCodec::genie_oauth2();
    let step = partner
        .decode_verification(
            &Default::default(),
            &key("doors/gd5a1c0e7-2"),
            &plan("close"),
            attempt(INSIDE_GRACE_MS),
            200,
            PARTNER,
        )
        .expect("decodes");
    assert!(
        matches!(step, VerificationStep::Pending { .. }),
        "a leftover timeout inside the grace keeps waiting, got {step:?}"
    );

    let step = partner
        .decode_verification(
            &Default::default(),
            &key("doors/gd5a1c0e7-2"),
            &plan("close"),
            attempt(PAST_GRACE_MS),
            200,
            PARTNER,
        )
        .expect("decodes");
    assert_eq!(failure(step).0, "open_timeout");
}

// ---------------------------------------------------------------------------------------------
// 2. A fault is a fault; only an obstruction signal is an obstruction.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_mobile_fault_code_is_a_device_fault_and_never_an_obstruction() {
    let codec = AladdinCodec::genie_mobile();
    let (_, deltas) = codec
        .decode_poll(&Default::default(), 200, MOBILE)
        .expect("decodes");
    let seen = upserts(&deltas);

    let faulted = state_of(&seen, "doors/m-52f0-1");
    assert!(
        faulted.get("obstruction").is_none(),
        "a fault code alone does not say something is in the doorway: {faulted}"
    );
    assert_eq!(faulted["fault"], "device reported fault code 7");
    assert_eq!(
        faulted["state"], "closing",
        "the reported status still decodes"
    );

    let step = codec
        .decode_verification(
            &Default::default(),
            &key("doors/m-52f0-1"),
            &plan("close"),
            attempt(INSIDE_GRACE_MS),
            200,
            MOBILE,
        )
        .expect("decodes");
    let (code, message, deltas) = failure(step);
    assert_eq!(code, "device_fault");
    assert!(
        message.contains("fault code 7"),
        "the code is preserved: {message}"
    );
    assert!(upserts(&deltas)[0].1.get("obstruction").is_none());
}

#[test]
fn an_explicit_obstruction_signal_is_an_obstruction() {
    let codec = AladdinCodec::genie_mobile();
    let (_, deltas) = codec
        .decode_poll(&Default::default(), 200, MOBILE)
        .expect("decodes");
    let seen = upserts(&deltas);
    let blocked = state_of(&seen, "doors/m-52f0-2");
    assert_eq!(blocked["obstruction"], true, "{blocked}");
    assert!(blocked.get("fault").is_none(), "{blocked}");

    let step = codec
        .decode_verification(
            &Default::default(),
            &key("doors/m-52f0-2"),
            &plan("close"),
            attempt(INSIDE_GRACE_MS),
            200,
            MOBILE,
        )
        .expect("decodes");
    assert_eq!(failure(step).0, "obstruction");

    // No door in either recorded list without an obstruction signal is called obstructed.
    let (_, partner) = AladdinCodec::genie_oauth2()
        .decode_poll(&Default::default(), 200, PARTNER)
        .expect("decodes");
    for (door, cover) in upserts(&partner).into_iter().chain(
        seen.into_iter()
            .filter(|(door, _)| door != "doors/m-52f0-2"),
    ) {
        assert!(cover.get("obstruction").is_none(), "{door}: {cover}");
    }
}

// ---------------------------------------------------------------------------------------------
// 3. A door that leaves a complete list is removed; nothing else removes a door.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_door_missing_from_a_complete_partner_list_is_removed() {
    let codec = AladdinCodec::genie_oauth2();
    let (state, first) = codec
        .decode_poll(&Default::default(), 200, PARTNER)
        .expect("decodes");
    assert!(
        removed(&first).is_empty(),
        "the first poll has nothing to remove"
    );

    let (state, second) = codec
        .decode_poll(&state, 200, PARTNER_SHOP_REMOVED)
        .expect("decodes");
    assert_eq!(removed(&second), vec!["doors/gd77b2f90-1".to_string()]);
    assert_eq!(
        upserts(&second).len(),
        2,
        "the remaining doors are still reported"
    );

    // Once removed, it is not removed again on every poll.
    let (state, third) = codec
        .decode_poll(&state, 200, PARTNER_SHOP_REMOVED)
        .expect("decodes");
    assert!(removed(&third).is_empty(), "{third:?}");

    // A door that comes back is reported again, and nothing is removed.
    let (_, fourth) = codec.decode_poll(&state, 200, PARTNER).expect("decodes");
    assert!(removed(&fourth).is_empty(), "{fourth:?}");
    assert_eq!(upserts(&fourth).len(), 3);
}

#[test]
fn a_door_missing_from_a_complete_mobile_list_is_removed() {
    let codec = AladdinCodec::genie_mobile();
    let (state, _) = codec
        .decode_poll(&Default::default(), 200, MOBILE)
        .expect("decodes");
    let (_, deltas) = codec
        .decode_poll(&state, 200, MOBILE_SHOP_REMOVED)
        .expect("decodes");
    assert_eq!(
        removed(&deltas),
        vec!["doors/m-52f0-1".to_string(), "doors/m-52f0-2".to_string()]
    );
}

#[test]
fn a_removed_door_keeps_its_friendly_key() {
    let codec = AladdinCodec::genie_oauth2()
        .with_friendly_paths([("gd77b2f90-1", "shop/door")])
        .expect("valid friendly path");
    let (state, _) = codec
        .decode_poll(&Default::default(), 200, PARTNER)
        .expect("decodes");
    let (_, deltas) = codec
        .decode_poll(&state, 200, PARTNER_SHOP_REMOVED)
        .expect("decodes");
    assert_eq!(removed(&deltas), vec!["shop/door".to_string()]);
}

#[test]
fn a_failed_empty_or_partial_poll_removes_nothing() {
    let codec = AladdinCodec::genie_oauth2();
    let (state, _) = codec
        .decode_poll(&Default::default(), 200, PARTNER)
        .expect("decodes");

    // A failed poll is an error, never a list: it carries no deltas and no new state.
    for (status, body) in [
        (500_u16, PARTNER_SHOP_REMOVED),
        (401, b"{}".as_slice()),
        (200, b"<html>".as_slice()),
    ] {
        match codec.decode_poll(&state, status, body) {
            Err(AlgebraError::UnexpectedStatus { .. } | AlgebraError::Decode { .. }) => {}
            other => panic!("a failed poll must be an error, got {other:?}"),
        }
    }

    // An empty list is not evidence that every door left the account.
    let (state, deltas) = codec
        .decode_poll(&state, 200, PARTNER_EMPTY)
        .expect("an empty list decodes");
    assert!(
        deltas.is_empty(),
        "an empty list removes nothing: {deltas:?}"
    );

    // A single-door status body is not the whole list.
    let (state, deltas) = codec
        .decode_poll(&state, 200, PARTNER_DOOR_STATUS)
        .expect("a single door decodes");
    assert!(
        removed(&deltas).is_empty(),
        "a single door removes nothing: {deltas:?}"
    );
    assert_eq!(upserts(&deltas).len(), 1);

    // The earlier complete list is still what the next complete list is compared with.
    let (_, deltas) = codec
        .decode_poll(&state, 200, PARTNER_SHOP_REMOVED)
        .expect("decodes");
    assert_eq!(removed(&deltas), vec!["doors/gd77b2f90-1".to_string()]);
}

#[test]
fn replaying_the_same_bytes_from_the_same_state_is_identical() {
    for codec in [AladdinCodec::genie_oauth2(), AladdinCodec::genie_mobile()] {
        let body = if codec == AladdinCodec::genie_oauth2() {
            PARTNER
        } else {
            MOBILE
        };
        let first = codec
            .decode_poll(&Default::default(), 200, body)
            .expect("decodes");
        let second = codec
            .decode_poll(&Default::default(), 200, body)
            .expect("decodes");
        assert_eq!(first, second);
    }
}
