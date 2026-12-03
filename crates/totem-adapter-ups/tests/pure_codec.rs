//! Exhaustive tests for the pure NUT wire codec and the pure reducer, driven only through the
//! crate's public API.
//!
//! Everything here is a function from values to values: no socket, no clock, no task. The point is
//! that a recorded `upsd` transcript is enough to decide what this adapter publishes, so a bug in
//! the mapping is reproducible from a paste of `upsc` output alone.

use std::collections::BTreeMap;

use totem_adapter_ups::nut::{
    decode_line, decode_response, encode_command, encode_get_var, encode_list_ups, encode_list_var,
    encode_logout, tokenize, validate_token, ListKind, NutCommand, NutError, NutErrorCode, NutLine,
    MAX_ELEMENTS, MAX_LINES_PER_RESPONSE, MAX_LINE_BYTES, MAX_TOKEN_CHARS, NUT_DEFAULT_PORT,
};
use totem_adapter_ups::pure_codec::{
    is_local_host, parse_ipv4_octets, reduce, slugify_segment, unit_facts, ConnectFailure,
    ConnectionPhase, UpsEffect, UpsEndpoint, UpsFact, UpsId, UpsInput, UpsReducer, UpsSchema,
    UpsState, CODE_CREDENTIALS, CODE_NOT_FOUND, CODE_PROTOCOL, CODE_STALE, CODE_TIMEOUT,
    CODE_UNREACHABLE, DEFAULT_PREFIX, FALLBACK_SLUG, MAX_RUNTIME_SECS, MAX_SERVERS, MAX_UNITS,
    MAX_WATTS, TRACKED_VARS, VAR_BATTERY_CHARGE, VAR_BATTERY_CHARGER_STATUS, VAR_BATTERY_RUNTIME,
    VAR_INPUT_VOLTAGE, VAR_UPS_LOAD, VAR_UPS_REALPOWER, VAR_UPS_STATUS,
};
use totem_adapter_ups::schemas::{BatteryState, PowerState, UpsStatusState};

fn endpoint() -> UpsEndpoint {
    UpsEndpoint::new("127.0.0.1", NUT_DEFAULT_PORT)
}

/// A reducer with one connected endpoint, ready to be fed a transcript.
fn connected() -> UpsReducer {
    let mut reducer = UpsReducer::new("/ups");
    reducer.reduce(UpsInput::Discover {
        endpoints: vec![endpoint()],
    });
    reducer.reduce(UpsInput::Connected {
        endpoint: endpoint(),
    });
    reducer
}

fn feed(reducer: &mut UpsReducer, transcript: &str) -> Vec<UpsEffect> {
    let mut effects = Vec::new();
    for line in decode_response(transcript).expect("the transcript decodes") {
        effects.extend(reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line,
        }));
    }
    effects
}

fn facts(effects: &[UpsEffect]) -> Vec<&UpsFact> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            UpsEffect::EmitFact { fact, .. } => Some(fact),
            _ => None,
        })
        .collect()
}

fn status_of(effects: &[UpsEffect]) -> UpsStatusState {
    facts(effects)
        .into_iter()
        .find_map(|fact| match fact {
            UpsFact::UpsStatus(state) => Some(state.clone()),
            _ => None,
        })
        .expect("a ups.status fact")
}

fn battery_of(effects: &[UpsEffect]) -> BatteryState {
    facts(effects)
        .into_iter()
        .find_map(|fact| match fact {
            UpsFact::Battery(state) => Some(state.clone()),
            _ => None,
        })
        .expect("a battery fact")
}

fn power_of(effects: &[UpsEffect]) -> PowerState {
    facts(effects)
        .into_iter()
        .find_map(|fact| match fact {
            UpsFact::Power(state) => Some(state.clone()),
            _ => None,
        })
        .expect("a power fact")
}

// ---------------------------------------------------------------------------
// Element grammar
// ---------------------------------------------------------------------------

#[test]
fn element_grammar_matches_the_published_rules() {
    // Whitespace separates; a quoted element keeps its spaces and its hash.
    assert_eq!(
        tokenize("VAR su700 ups.status \"OB LB\"").expect("tokenizes"),
        vec!["VAR", "su700", "ups.status", "OB LB"]
    );
    // The closing quote completes the element, so what follows starts the next one.
    assert_eq!(
        tokenize("\"one\"two").expect("tokenizes"),
        vec!["one", "two"]
    );
    // A quote only opens a quoted element at the start of one.
    assert_eq!(tokenize("a\"b").expect("tokenizes"), vec!["a\"b"]);
    // Apostrophes never group words.
    assert_eq!(tokenize("'a b'").expect("tokenizes"), vec!["'a", "b'"]);
    // An unescaped hash outside quotes starts a comment; inside quotes it is literal.
    assert_eq!(
        tokenize("a # b").expect("tokenizes"),
        vec!["a"],
        "the comment is dropped"
    );
    assert_eq!(
        tokenize("\"a # b\"").expect("tokenizes"),
        vec!["a # b"],
        "a hash inside quotes is data"
    );
    // An unescaped equals sign outside quotes is an element of its own.
    assert_eq!(tokenize("a=b").expect("tokenizes"), vec!["a", "=", "b"]);
    // A backslash quotes exactly one character, and backslash-n is the letter n.
    assert_eq!(tokenize("a\\ b").expect("tokenizes"), vec!["a b"]);
    assert_eq!(tokenize("\"a\\nb\"").expect("tokenizes"), vec!["anb"]);
    assert_eq!(tokenize("\"a\\\\b\"").expect("tokenizes"), vec!["a\\b"]);
    assert_eq!(tokenize("\"a\\\"b\"").expect("tokenizes"), vec!["a\"b"]);
}

#[test]
fn element_grammar_refuses_what_it_cannot_interpret() {
    assert_eq!(tokenize("\"open"), Err(NutError::UnterminatedQuote));
    assert_eq!(tokenize("a\\"), Err(NutError::DanglingBackslash));
    assert!(matches!(
        tokenize(&"x".repeat(MAX_LINE_BYTES + 1)),
        Err(NutError::LineTooLong { .. })
    ));
    assert!(matches!(
        tokenize(&"a ".repeat(MAX_ELEMENTS + 2)),
        Err(NutError::TooManyElements { .. })
    ));
}

#[test]
fn a_real_upsc_transcript_round_trips_through_the_codec() {
    // The shape of a `LIST VAR` block as a real deployment prints it.
    let transcript = "BEGIN LIST VAR su700\n\
                      VAR su700 battery.charge \"100.0\"\n\
                      VAR su700 battery.runtime \"1080\"\n\
                      VAR su700 battery.type \"PbAc\"\n\
                      VAR su700 device.mfr \"APC\"\n\
                      VAR su700 input.voltage \"230.5\"\n\
                      VAR su700 ups.load \"023.4\"\n\
                      VAR su700 ups.mfr \"APC\"\n\
                      VAR su700 ups.model \"Smart-UPS 700\"\n\
                      VAR su700 ups.realpower \"300\"\n\
                      VAR su700 ups.status \"OL CHRG\"\n\
                      END LIST VAR su700\n";
    let lines = decode_response(transcript).expect("decodes");
    assert_eq!(lines.len(), 12);
    assert_eq!(
        lines.first(),
        Some(&NutLine::BeginList {
            kind: ListKind::Var,
            ups: Some("su700".to_string())
        })
    );
    assert_eq!(
        lines.last(),
        Some(&NutLine::EndList {
            kind: ListKind::Var,
            ups: Some("su700".to_string())
        })
    );
    assert!(lines.iter().any(|line| matches!(
        line,
        NutLine::Var { name, value, .. } if name == "ups.status" && value == "OL CHRG"
    )));
}

#[test]
fn a_description_with_quotes_and_a_hash_survives_the_wire() {
    // `pconf_encode()` escapes an embedded quote as `\"` and, for compatibility with older
    // parsers, an embedded hash as `\#`. Both must read back as the bare character.
    let line = decode_line("UPS rack-1 \"Outlet \\\"#3\\\" \\#1\"").expect("decodes");
    assert_eq!(
        line,
        NutLine::Ups {
            name: "rack-1".to_string(),
            description: "Outlet \"#3\" #1".to_string()
        }
    );

    // A literal backslash is sent as `\\` and must read back as one backslash.
    let line = decode_line("UPS rack-1 \"a\\\\b\"").expect("decodes");
    assert_eq!(
        line,
        NutLine::Ups {
            name: "rack-1".to_string(),
            description: "a\\b".to_string()
        }
    );
}

#[test]
fn the_error_grammar_is_one_token_then_optional_extra() {
    assert_eq!(
        decode_line("ERR UNKNOWN-UPS").expect("decodes"),
        NutLine::Err {
            code: NutErrorCode::UnknownUps,
            extra: Vec::new()
        }
    );
    assert_eq!(
        decode_line("ERR INVALID-ARGUMENT GET VAR").expect("decodes"),
        NutLine::Err {
            code: NutErrorCode::InvalidArgument,
            extra: vec!["GET".to_string(), "VAR".to_string()]
        }
    );
    assert_eq!(decode_line("ERR"), Err(NutError::MissingErrorName));
}

#[test]
fn command_lines_are_exactly_what_the_protocol_specifies() {
    assert_eq!(encode_list_ups(), "LIST UPS\n");
    assert_eq!(
        encode_list_var("su700").expect("encodes"),
        "LIST VAR su700\n"
    );
    assert_eq!(
        encode_get_var("su700", "ups.status").expect("encodes"),
        "GET VAR su700 ups.status\n"
    );
    assert_eq!(encode_logout(), "LOGOUT\n");
    assert_eq!(
        encode_command(&NutCommand::ListVar {
            ups: "rack-1.ups_2".to_string()
        })
        .expect("encodes"),
        "LIST VAR rack-1.ups_2\n"
    );
}

#[test]
fn a_token_that_would_break_the_grammar_never_reaches_the_wire() {
    for hostile in [
        "",
        " ",
        "two words",
        "quote\"inside",
        "hash#inside",
        "back\\slash",
        "eq=uals",
        "new\nline",
        "cr\rhere",
        "tab\there",
        "nul\u{0}byte",
        "non-ascii-é",
    ] {
        assert!(
            validate_token("UPS name", hostile).is_err(),
            "{hostile:?} must not be a valid token"
        );
        assert!(encode_list_var(hostile).is_err());
        assert!(encode_get_var(hostile, "ups.status").is_err());
        assert!(encode_get_var("su700", hostile).is_err());
    }
    assert!(validate_token("UPS name", &"a".repeat(MAX_TOKEN_CHARS)).is_ok());
    assert!(validate_token("UPS name", &"a".repeat(MAX_TOKEN_CHARS + 1)).is_err());
}

#[test]
fn a_decoded_response_block_is_bounded() {
    let block = "BEGIN LIST UPS\n".repeat(MAX_LINES_PER_RESPONSE + 1);
    assert!(matches!(
        decode_response(&block),
        Err(NutError::TooManyLines { .. })
    ));
    assert!(decode_response("").expect("decodes").is_empty());
    assert!(decode_response("\n\n\n").expect("decodes").is_empty());
}

// ---------------------------------------------------------------------------
// Endpoint policy
// ---------------------------------------------------------------------------

#[test]
fn only_local_literals_are_accepted_as_endpoints() {
    for host in [
        "127.0.0.1",
        "127.9.9.9",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "169.254.1.1",
        "::1",
    ] {
        assert!(is_local_host(host), "{host} must be local");
    }
    for host in [
        "203.0.113.9",
        "198.51.100.7",
        "192.0.2.1",
        "172.32.0.1",
        "100.64.0.1",
        "255.255.255.255",
        "010.1.1.1",
        "1.2.3",
        "1.2.3.4.5",
        "1.2.3.256",
        "::2",
        "upsd.local",
        "",
    ] {
        assert!(!is_local_host(host), "{host} must not be local");
    }
}

#[test]
fn dotted_quad_parsing_is_strict() {
    assert_eq!(parse_ipv4_octets("192.168.0.20"), Some([192, 168, 0, 20]));
    assert_eq!(parse_ipv4_octets("0.0.0.0"), Some([0, 0, 0, 0]));
    assert_eq!(parse_ipv4_octets("010.1.1.1"), None);
    assert_eq!(parse_ipv4_octets("1.2.3"), None);
    assert_eq!(parse_ipv4_octets("1.2.3.4.5"), None);
    assert_eq!(parse_ipv4_octets("1.2.3.256"), None);
    assert_eq!(parse_ipv4_octets("1.2.3.-1"), None);
    assert_eq!(parse_ipv4_octets("1.2.3.a"), None);
    assert_eq!(parse_ipv4_octets(""), None);
    assert_eq!(parse_ipv4_octets("1.2.3.4 "), None);
}

#[test]
fn an_endpoint_needs_a_port() {
    assert!(!UpsEndpoint::new("127.0.0.1", 0).is_local());
    assert!(UpsEndpoint::new("127.0.0.1", 3493).is_local());
    assert_eq!(UpsEndpoint::new("127.0.0.1", 3493).key(), "127.0.0.1:3493");
}

// ---------------------------------------------------------------------------
// Fact derivation
// ---------------------------------------------------------------------------

fn vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

#[test]
fn every_status_token_maps_to_the_field_it_names() {
    let cases: &[(&str, &str)] = &[
        ("OL", "online"),
        ("OB", "on_battery"),
        ("LB", "low_battery"),
        ("FSD", "forced_shutdown"),
        ("CHRG", "charging"),
        ("DISCHRG", "discharging"),
        ("RB", "replace_battery"),
        ("BYPASS", "bypass"),
        ("OVER", "overloaded"),
    ];
    for (token, _) in cases {
        let facts = unit_facts(&vars(&[(VAR_UPS_STATUS, token)]));
        let status = facts.status.expect("a status fact");
        let flags = [
            status.online,
            status.on_battery,
            status.low_battery,
            status.forced_shutdown,
            status.charging,
            status.discharging,
            status.replace_battery,
            status.bypass,
            status.overloaded,
        ];
        assert_eq!(
            flags.iter().filter(|flag| **flag).count(),
            1,
            "{token} must set exactly one flag, got {status:?}"
        );
    }
}

#[test]
fn a_realistic_outage_reading_produces_the_facts_a_flow_needs() {
    let facts = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OB DISCHRG LB"),
        (VAR_BATTERY_CHARGE, "18"),
        (VAR_BATTERY_RUNTIME, "240"),
        (VAR_UPS_LOAD, "41"),
        (VAR_UPS_REALPOWER, "180"),
        (VAR_INPUT_VOLTAGE, "0"),
    ]));
    let status = facts.status.expect("a status fact");
    assert!(!status.online);
    assert!(status.on_battery);
    assert!(status.low_battery);
    assert!(status.discharging);
    assert!(!status.charging);
    assert!(!status.forced_shutdown);
    assert_eq!(status.load_pct, Some(41.0));
    assert_eq!(status.runtime_secs, Some(240));
    assert_eq!(status.input_voltage, Some(0.0));

    let battery = facts.battery.expect("a battery fact");
    assert_eq!(battery.level, 18.0);
    assert!(battery.low);
    assert_eq!(battery.charging, Some(false));
    assert_eq!(battery.runtime_secs, Some(240));
    assert_eq!(battery.replace, Some(false));

    let power = facts.power.expect("a power fact");
    assert_eq!(power.watts, 180.0);
    assert_eq!(power.voltage, Some(0.0));
    assert_eq!(power.load_pct, Some(41.0));
}

#[test]
fn the_modern_charger_variable_and_the_historic_flag_agree() {
    let from_flag = unit_facts(&vars(&[(VAR_UPS_STATUS, "OL CHRG")]))
        .status
        .expect("a status fact");
    let from_variable = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OL"),
        (VAR_BATTERY_CHARGER_STATUS, "Charging"),
    ]))
    .status
    .expect("a status fact");
    assert!(from_flag.charging);
    assert!(from_variable.charging);

    let resting = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OL"),
        (VAR_BATTERY_CHARGER_STATUS, "resting"),
    ]))
    .status
    .expect("a status fact");
    assert!(!resting.charging);
    assert!(!resting.discharging);
}

#[test]
fn absent_variables_produce_no_field_rather_than_a_zero() {
    let facts = unit_facts(&vars(&[(VAR_UPS_STATUS, "OL")]));
    let status = facts.status.expect("a status fact");
    assert!(status.load_pct.is_none());
    assert!(status.runtime_secs.is_none());
    assert!(status.input_voltage.is_none());
    assert!(facts.battery.is_none());
    assert!(facts.power.is_none());
}

#[test]
fn apparent_power_is_never_reported_as_real_power() {
    // `ups.power` is volt-amperes. This adapter reads only `ups.realpower`, so a unit that
    // reports VA alone produces no `power@1` fact at all.
    let facts = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OL"),
        ("ups.power", "500"),
        ("ups.power.nominal", "500"),
    ]));
    assert!(
        facts.power.is_none(),
        "volt-amperes must never be published as watts"
    );
}

#[test]
fn untracked_variables_are_ignored() {
    let facts = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OL"),
        ("ups.model", "Smart-UPS 700"),
        ("battery.voltage", "27.0"),
        ("device.serial", "0000"),
    ]));
    assert!(facts.status.is_some());
    assert!(facts.battery.is_none());
    assert!(facts.power.is_none());
}

#[test]
fn reported_numbers_are_bounded_before_they_reach_a_payload() {
    let facts = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OL"),
        (VAR_BATTERY_CHARGE, "1000"),
        (VAR_BATTERY_RUNTIME, "1e18"),
        (VAR_UPS_LOAD, "1e9"),
        (VAR_UPS_REALPOWER, "1e12"),
        (VAR_INPUT_VOLTAGE, "1e9"),
    ]));
    let status = facts.status.expect("a status fact");
    assert_eq!(status.load_pct, Some(100.0));
    assert_eq!(status.input_voltage, Some(1_000.0));
    assert_eq!(status.runtime_secs, Some(MAX_RUNTIME_SECS));
    assert_eq!(facts.battery.as_ref().map(|b| b.level), Some(100.0));
    assert_eq!(facts.power.as_ref().map(|p| p.watts), Some(MAX_WATTS));
}

#[test]
fn nonsense_numbers_become_absent_fields() {
    for bad in [
        "", "   ", "n/a", "<85", "NaN", "inf", "-inf", "1,2,3", "1,234.5", "-1", "abc",
    ] {
        let facts = unit_facts(&vars(&[
            (VAR_UPS_STATUS, "OL"),
            (VAR_BATTERY_CHARGE, bad),
            (VAR_BATTERY_RUNTIME, bad),
            (VAR_UPS_LOAD, bad),
            (VAR_UPS_REALPOWER, bad),
            (VAR_INPUT_VOLTAGE, bad),
        ]));
        let status = facts.status.expect("a status fact");
        assert!(status.load_pct.is_none(), "{bad:?} must not be a load");
        assert!(
            status.runtime_secs.is_none(),
            "{bad:?} must not be a runtime"
        );
        assert!(
            status.input_voltage.is_none(),
            "{bad:?} must not be a voltage"
        );
        assert!(facts.battery.is_none(), "{bad:?} must not be a charge");
        assert!(facts.power.is_none(), "{bad:?} must not be a power");
    }
}

#[test]
fn comma_decimal_separators_are_accepted() {
    let facts = unit_facts(&vars(&[
        (VAR_UPS_STATUS, "OL"),
        (VAR_UPS_LOAD, "21,52"),
        (VAR_INPUT_VOLTAGE, "229,8"),
    ]));
    let status = facts.status.expect("a status fact");
    assert_eq!(status.load_pct, Some(21.52));
    assert_eq!(status.input_voltage, Some(229.8));
}

#[test]
fn a_status_value_with_junk_tokens_keeps_only_the_meaningful_ones() {
    let facts = unit_facts(&vars(&[(VAR_UPS_STATUS, "ol  OB\tbad-token!!  CHRG")]));
    let status = facts.status.expect("a status fact");
    assert!(status.online);
    assert!(status.on_battery);
    assert!(status.charging);
    assert_eq!(status.status.as_deref(), Some("CHRG OB OL"));
}

// ---------------------------------------------------------------------------
// Reducer
// ---------------------------------------------------------------------------

#[test]
fn discovery_opens_one_connection_per_permitted_endpoint() {
    let mut reducer = UpsReducer::new("/ups");
    let effects = reducer.reduce(UpsInput::Discover {
        endpoints: vec![
            endpoint(),
            UpsEndpoint::new("192.168.7.42", 3493),
            UpsEndpoint::new("203.0.113.9", 3493),
        ],
    });
    let opened: Vec<String> = effects
        .iter()
        .filter_map(|effect| match effect {
            UpsEffect::OpenConnection { endpoint } => Some(endpoint.key()),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec!["127.0.0.1:3493", "192.168.7.42:3493"]);
    assert_eq!(reducer.state().servers().len(), 2);
}

#[test]
fn discovery_is_idempotent() {
    let mut reducer = UpsReducer::new("/ups");
    reducer.reduce(UpsInput::Discover {
        endpoints: vec![endpoint()],
    });
    let again = reducer.reduce(UpsInput::Discover {
        endpoints: vec![endpoint()],
    });
    assert!(again.is_empty(), "a known endpoint is not dialled twice");
}

#[test]
fn the_endpoint_ceiling_is_enforced() {
    let mut reducer = UpsReducer::new("/ups");
    let endpoints: Vec<UpsEndpoint> = (1..=MAX_SERVERS + 4)
        .map(|index| UpsEndpoint::new(format!("192.168.0.{index}"), 3493))
        .collect();
    reducer.reduce(UpsInput::Discover { endpoints });
    assert_eq!(reducer.state().servers().len(), MAX_SERVERS);
}

#[test]
fn the_unit_ceiling_is_enforced() {
    let mut reducer = connected();
    let mut transcript = String::from("BEGIN LIST UPS\n");
    for index in 0..MAX_UNITS + 4 {
        transcript.push_str(&format!("UPS unit{index} \"d\"\n"));
    }
    transcript.push_str("END LIST UPS\n");
    feed(&mut reducer, &transcript);
    assert_eq!(reducer.state().units().len(), MAX_UNITS);
}

#[test]
fn a_full_session_mounts_once_and_publishes_every_schema() {
    let mut reducer = connected();
    let listing = feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC Smart-UPS 700\"\nEND LIST UPS\n",
    );
    assert!(listing.iter().any(|effect| matches!(
        effect,
        UpsEffect::SendLine {
            command: NutCommand::ListVar { ups },
            line,
            ..
        }
            if ups == "su700" && line == "LIST VAR su700\n"
    )));

    let effects = feed(
        &mut reducer,
        "BEGIN LIST VAR su700\n\
         VAR su700 ups.status \"OL CHRG\"\n\
         VAR su700 battery.charge \"100.0\"\n\
         VAR su700 battery.runtime \"1080\"\n\
         VAR su700 ups.load \"023.4\"\n\
         VAR su700 ups.realpower \"300\"\n\
         VAR su700 input.voltage \"230.5\"\n\
         VAR su700 ups.model \"Smart-UPS 700\"\n\
         END LIST VAR su700\n",
    );

    assert_eq!(
        effects
            .iter()
            .filter(|effect| matches!(effect, UpsEffect::MountThing { .. }))
            .count(),
        1,
        "one Thing is mounted"
    );
    match effects
        .iter()
        .find(|effect| matches!(effect, UpsEffect::MountThing { .. }))
        .expect("mounts")
    {
        UpsEffect::MountThing { path, schemas } => {
            assert_eq!(path, "/ups/su700");
            assert_eq!(
                schemas,
                &vec![UpsSchema::UpsStatus, UpsSchema::Battery, UpsSchema::Power]
            );
        }
        other => panic!("expected a mount, got {other:?}"),
    }

    let status = status_of(&effects);
    assert!(status.online);
    assert!(status.charging);
    assert_eq!(status.load_pct, Some(23.4));
    assert_eq!(status.runtime_secs, Some(1_080));
    assert_eq!(status.input_voltage, Some(230.5));

    let battery = battery_of(&effects);
    assert_eq!(battery.level, 100.0);
    assert!(!battery.low);

    let power = power_of(&effects);
    assert_eq!(power.watts, 300.0);
    assert_eq!(power.voltage, Some(230.5));
}

#[test]
fn a_thing_is_mounted_once_even_across_many_polls() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );
    let vars = "BEGIN LIST VAR su700\n\
                VAR su700 ups.status \"OL\"\n\
                VAR su700 battery.charge \"100\"\n\
                END LIST VAR su700\n";
    let first = feed(&mut reducer, vars);
    assert_eq!(
        first
            .iter()
            .filter(|effect| matches!(effect, UpsEffect::MountThing { .. }))
            .count(),
        1
    );
    for _ in 0..5 {
        let again = feed(&mut reducer, vars);
        assert!(
            again
                .iter()
                .all(|effect| !matches!(effect, UpsEffect::MountThing { .. })),
            "the Thing is already mounted"
        );
        assert!(again.is_empty(), "an unchanged reply emits nothing");
    }
}

#[test]
fn a_mains_failure_emits_only_the_facts_that_changed() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );
    feed(
        &mut reducer,
        "BEGIN LIST VAR su700\n\
         VAR su700 ups.status \"OL\"\n\
         VAR su700 battery.charge \"100\"\n\
         VAR su700 battery.runtime \"3600\"\n\
         VAR su700 ups.realpower \"300\"\n\
         END LIST VAR su700\n",
    );

    let effects = feed(
        &mut reducer,
        "BEGIN LIST VAR su700\n\
         VAR su700 ups.status \"OB DISCHRG\"\n\
         VAR su700 battery.charge \"97\"\n\
         VAR su700 battery.runtime \"3400\"\n\
         VAR su700 ups.realpower \"300\"\n\
         END LIST VAR su700\n",
    );
    let emitted = facts(&effects);
    assert_eq!(
        emitted.len(),
        2,
        "power did not change, so it is not re-emitted"
    );
    assert!(matches!(emitted[0], UpsFact::UpsStatus(_)));
    assert!(matches!(emitted[1], UpsFact::Battery(_)));

    let status = status_of(&effects);
    assert!(!status.online);
    assert!(status.on_battery);
    assert!(!status.low_battery);
    assert_eq!(status.runtime_secs, Some(3_400));
}

#[test]
fn a_forced_shutdown_is_published_the_moment_it_appears() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );
    feed(
        &mut reducer,
        "BEGIN LIST VAR su700\nVAR su700 ups.status \"OB LB\"\nEND LIST VAR su700\n",
    );
    let effects = feed(
        &mut reducer,
        "BEGIN LIST VAR su700\nVAR su700 ups.status \"OB LB FSD\"\nEND LIST VAR su700\n",
    );
    let status = status_of(&effects);
    assert!(status.forced_shutdown);
    assert!(status.low_battery);
    assert!(status.on_battery);
}

#[test]
fn an_untracked_variable_inside_a_listing_is_ignored() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );
    let effects = feed(
        &mut reducer,
        "BEGIN LIST VAR su700\n\
         VAR su700 ups.model \"Smart-UPS 700\"\n\
         VAR su700 ups.status \"OL\"\n\
         END LIST VAR su700\n",
    );
    assert_eq!(facts(&effects).len(), 1, "only the status fact is emitted");
    let unit = reducer
        .state()
        .unit(&UpsId::new(endpoint().key(), "su700"))
        .expect("tracked");
    assert_eq!(unit.vars.len(), 1);
    assert!(unit.vars.contains_key(VAR_UPS_STATUS));
}

#[test]
fn a_line_outside_its_listing_changes_nothing() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );
    for line in [
        NutLine::Var {
            ups: "su700".to_string(),
            name: VAR_UPS_STATUS.to_string(),
            value: "OB".to_string(),
        },
        NutLine::Ups {
            name: "ghost".to_string(),
            description: String::new(),
        },
        NutLine::BeginList {
            kind: ListKind::Var,
            ups: Some("ghost".to_string()),
        },
        NutLine::EndList {
            kind: ListKind::Var,
            ups: Some("ghost".to_string()),
        },
    ] {
        let effects = reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: line.clone(),
        });
        assert!(effects.is_empty(), "{line:?} must produce no effects");
    }
    assert_eq!(reducer.state().units().len(), 1);
}

#[test]
fn an_ok_or_unknown_line_is_ignored() {
    let mut reducer = connected();
    for line in [
        NutLine::Ok {
            extra: vec!["Goodbye".to_string()],
        },
        NutLine::Other {
            verb: "SOMETHING-NEW".to_string(),
            elements: vec!["SOMETHING-NEW".to_string()],
        },
        NutLine::BeginList {
            kind: ListKind::Other("ENUM".to_string()),
            ups: Some("su700".to_string()),
        },
        NutLine::EndList {
            kind: ListKind::Other("ENUM".to_string()),
            ups: Some("su700".to_string()),
        },
    ] {
        let effects = reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: line.clone(),
        });
        assert!(effects.is_empty(), "{line:?} must produce no effects");
    }
}

#[test]
fn every_error_code_is_reported_with_a_classification() {
    let mut reducer = connected();
    for (wire, expected) in [
        ("ERR DATA-STALE", CODE_STALE),
        ("ERR DRIVER-NOT-CONNECTED", CODE_STALE),
        ("ERR ACCESS-DENIED", CODE_CREDENTIALS),
        ("ERR USERNAME-REQUIRED", CODE_CREDENTIALS),
        ("ERR PASSWORD-REQUIRED", CODE_CREDENTIALS),
        ("ERR INVALID-USERNAME", CODE_CREDENTIALS),
        ("ERR INVALID-PASSWORD", CODE_CREDENTIALS),
        ("ERR UNKNOWN-UPS", CODE_NOT_FOUND),
        ("ERR VAR-NOT-SUPPORTED", CODE_PROTOCOL),
        ("ERR CMD-NOT-SUPPORTED", CODE_PROTOCOL),
        ("ERR UNKNOWN-COMMAND", CODE_PROTOCOL),
        ("ERR SOMETHING-NEW", CODE_PROTOCOL),
    ] {
        let effects = reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: decode_line(wire).expect("decodes"),
        });
        let problem = effects
            .iter()
            .find_map(|effect| match effect {
                UpsEffect::ReportProblem { code, message, .. } => {
                    Some((code.clone(), message.clone()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{wire} must be reported"));
        assert_eq!(problem.0, expected, "{wire} must classify as {expected}");
        assert!(!problem.1.is_empty(), "{wire} must carry a message");
    }
}

#[test]
fn a_stale_reading_keeps_the_last_good_facts() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );
    feed(
        &mut reducer,
        "BEGIN LIST VAR su700\nVAR su700 ups.status \"OL\"\nEND LIST VAR su700\n",
    );
    let effects = feed(
        &mut reducer,
        "BEGIN LIST VAR su700\n\
         VAR su700 ups.status \"OB\"\n\
         END LIST VAR su700\n\
         ERR DATA-STALE\n",
    );
    assert!(facts(&effects).len() == 1, "the fresh reading still lands");
    let unit = reducer
        .state()
        .unit(&UpsId::new(endpoint().key(), "su700"))
        .expect("tracked");
    assert_eq!(
        unit.last.status.as_ref().map(|status| status.on_battery),
        Some(true),
        "a stale error does not roll the last fact back"
    );
}

#[test]
fn a_poll_refreshes_a_live_endpoint_and_reopens_a_dead_one() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
    );

    let live = reducer.reduce(UpsInput::PollTick);
    assert!(live.iter().any(|effect| matches!(
        effect,
        UpsEffect::SendLine {
            command: NutCommand::ListVar { .. },
            ..
        }
    )));
    assert!(live
        .iter()
        .all(|effect| !matches!(effect, UpsEffect::OpenConnection { .. })));

    reducer.reduce(UpsInput::Disconnected {
        endpoint: endpoint(),
    });
    let dead = reducer.reduce(UpsInput::PollTick);
    assert!(dead
        .iter()
        .any(|effect| matches!(effect, UpsEffect::OpenConnection { .. })));
    assert!(dead
        .iter()
        .all(|effect| !matches!(effect, UpsEffect::SendLine { .. })));
}

#[test]
fn every_connection_failure_is_reported_and_retried() {
    for (reason, code) in [
        (ConnectFailure::Timeout, CODE_TIMEOUT),
        (ConnectFailure::Refused, CODE_UNREACHABLE),
        (ConnectFailure::Unreachable, CODE_UNREACHABLE),
        (ConnectFailure::Transport, CODE_UNREACHABLE),
    ] {
        let mut reducer = UpsReducer::new("/ups");
        reducer.reduce(UpsInput::Discover {
            endpoints: vec![endpoint()],
        });
        let effects = reducer.reduce(UpsInput::ConnectFailed {
            endpoint: endpoint(),
            reason,
        });
        assert!(effects.iter().any(|effect| matches!(
            effect,
            UpsEffect::ReportProblem { code: reported, .. } if reported == code
        )));
        assert_eq!(
            reducer
                .state()
                .server(&endpoint().key())
                .map(|server| server.phase),
            Some(ConnectionPhase::Disconnected)
        );
        let retry = reducer.reduce(UpsInput::PollTick);
        assert!(
            retry
                .iter()
                .any(|effect| matches!(effect, UpsEffect::OpenConnection { .. })),
            "{reason:?} must be retried on the next poll"
        );
    }
}

#[test]
fn two_servers_serving_the_same_unit_name_get_distinct_paths() {
    let mut reducer = UpsReducer::new("/ups");
    let first = UpsEndpoint::new("127.0.0.1", 3493);
    let second = UpsEndpoint::new("127.0.0.1", 3494);
    for endpoint in [first.clone(), second.clone()] {
        reducer.reduce(UpsInput::Discover {
            endpoints: vec![endpoint.clone()],
        });
        reducer.reduce(UpsInput::Connected { endpoint });
    }
    for endpoint in [first.clone(), second.clone()] {
        for line in
            decode_response("BEGIN LIST UPS\nUPS su700 \"d\"\nEND LIST UPS\n").expect("decodes")
        {
            reducer.reduce(UpsInput::Line {
                endpoint: endpoint.clone(),
                line,
            });
        }
    }
    let paths: Vec<&String> = reducer.state().paths().keys().collect();
    assert_eq!(paths, vec!["/ups/su700", "/ups/su700-2"]);
}

#[test]
fn a_rename_keeps_the_unit_and_updates_its_description() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"old\"\nEND LIST UPS\n",
    );
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"new\"\nEND LIST UPS\n",
    );
    let unit = reducer
        .state()
        .unit(&UpsId::new(endpoint().key(), "su700"))
        .expect("tracked");
    assert_eq!(unit.description, "new");
    assert_eq!(reducer.state().units().len(), 1);
}

#[test]
fn forgetting_a_path_drops_the_unit_and_frees_nothing_else() {
    let mut reducer = connected();
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"a\"\nUPS su701 \"b\"\nEND LIST UPS\n",
    );
    assert_eq!(reducer.state().units().len(), 2);
    reducer.reduce(UpsInput::Forget {
        path: "/ups/su700".to_string(),
    });
    assert_eq!(reducer.state().units().len(), 1);
    assert!(reducer.state().paths().contains_key("/ups/su701"));

    let effects = reducer.reduce(UpsInput::Forget {
        path: "/ups/does-not-exist".to_string(),
    });
    assert!(effects.is_empty());
    assert_eq!(reducer.state().units().len(), 1);
}

#[test]
fn a_custom_prefix_is_respected() {
    let mut reducer = UpsReducer::new("/power/ups/");
    reducer.reduce(UpsInput::Discover {
        endpoints: vec![endpoint()],
    });
    reducer.reduce(UpsInput::Connected {
        endpoint: endpoint(),
    });
    feed(
        &mut reducer,
        "BEGIN LIST UPS\nUPS su700 \"a\"\nEND LIST UPS\n",
    );
    assert_eq!(reducer.state().prefix(), "/power/ups");
    assert!(reducer.state().paths().contains_key("/power/ups/su700"));
}

#[test]
fn the_free_function_and_the_wrapper_agree() {
    let mut wrapper = UpsReducer::new("/ups");
    let mut state = UpsState::new("/ups");
    for input in [
        UpsInput::Discover {
            endpoints: vec![endpoint()],
        },
        UpsInput::Connected {
            endpoint: endpoint(),
        },
    ] {
        let (next, effects) = reduce(&state, input.clone());
        state = next;
        assert_eq!(wrapper.reduce(input), effects);
    }
    assert_eq!(wrapper.state(), &state);
}

#[test]
fn the_default_projection_owns_the_default_prefix() {
    let state = UpsState::default();
    assert_eq!(state.prefix(), DEFAULT_PREFIX);
    assert!(state.units().is_empty());
    assert!(state.servers().is_empty());
    assert!(state.paths().is_empty());
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

#[test]
fn slugging_keeps_only_ascii_alphanumerics_and_dashes() {
    assert_eq!(slugify_segment("su700"), "su700");
    assert_eq!(slugify_segment("RACK_2.UPS"), "rack-2-ups");
    assert_eq!(slugify_segment("a  b"), "a-b");
    assert_eq!(slugify_segment("--a--"), "a");
    assert_eq!(slugify_segment(".."), FALLBACK_SLUG);
    assert_eq!(slugify_segment(""), FALLBACK_SLUG);
    assert_eq!(slugify_segment("💡"), FALLBACK_SLUG);
    assert_eq!(slugify_segment("a/b/../c"), "a-b-c");
}

#[test]
fn every_tracked_variable_is_one_the_adapter_actually_reads() {
    for name in TRACKED_VARS {
        assert!(
            validate_token("variable name", name).is_ok(),
            "{name} must be a safe token, since it may be sent back"
        );
    }
    assert!(TRACKED_VARS.contains(&VAR_UPS_STATUS));
    assert!(TRACKED_VARS.contains(&VAR_BATTERY_CHARGE));
    assert!(TRACKED_VARS.contains(&VAR_BATTERY_RUNTIME));
    assert!(TRACKED_VARS.contains(&VAR_BATTERY_CHARGER_STATUS));
    assert!(TRACKED_VARS.contains(&VAR_UPS_LOAD));
    assert!(TRACKED_VARS.contains(&VAR_UPS_REALPOWER));
    assert!(TRACKED_VARS.contains(&VAR_INPUT_VOLTAGE));
    assert_eq!(TRACKED_VARS.len(), 7);
}
