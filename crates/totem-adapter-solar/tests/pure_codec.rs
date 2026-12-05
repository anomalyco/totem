//! Pure-codec tests for `totem-adapter-solar`, exercised through the public API only.
//!
//! Nothing here opens a socket, reads a clock or touches the bus. Each test feeds recorded bytes
//! — an Enphase JSON document, a Modbus register block, a DSMR telegram — into
//! [`SolarCodec::reduce`] and asserts the state and the effects that come out.

use serde_json::json;
use totem_adapter_solar::{
    catalog_rules_json, channel_key, dsmr, envoy, modbus, sunspec, MeterRole, RequestPurpose,
    SolarChannel, SolarCodec, SolarDialect, SolarEffect, SolarInput, SolarRole, SolarState,
    WireRequest, BATTERY_SCHEMA_TAG, ENERGY_SCHEMA_TAG, POWER_SCHEMA_TAG,
};

/// The `power@1` payload a Fact carries, if one was emitted for `key`.
fn power_fact(effects: &[SolarEffect], key: &str) -> Option<serde_json::Value> {
    effects.iter().find_map(|effect| match effect {
        SolarEffect::EmitFact {
            key: fact_key,
            schema,
            payload,
        } if fact_key.as_str() == key && schema.as_str() == POWER_SCHEMA_TAG => {
            Some(payload.clone())
        }
        _ => None,
    })
}

/// The `energy@1` payload a Fact carries, if one was emitted for `key`.
fn energy_fact(effects: &[SolarEffect], key: &str) -> Option<serde_json::Value> {
    effects.iter().find_map(|effect| match effect {
        SolarEffect::EmitFact {
            key: fact_key,
            schema,
            payload,
        } if fact_key.as_str() == key && schema.as_str() == ENERGY_SCHEMA_TAG => {
            Some(payload.clone())
        }
        _ => None,
    })
}

/// The `battery@1` payload a Fact carries, if one was emitted for `key`.
fn battery_fact(effects: &[SolarEffect], key: &str) -> Option<serde_json::Value> {
    effects.iter().find_map(|effect| match effect {
        SolarEffect::EmitFact {
            key: fact_key,
            schema,
            payload,
        } if fact_key.as_str() == key && schema.as_str() == BATTERY_SCHEMA_TAG => {
            Some(payload.clone())
        }
        _ => None,
    })
}

fn mounted_keys(effects: &[SolarEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            SolarEffect::MountThing { key, .. } => Some(key.as_str().to_string()),
            _ => None,
        })
        .collect()
}

fn diagnostic_codes(effects: &[SolarEffect]) -> Vec<&'static str> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            SolarEffect::Diagnostic { code, .. } => Some(*code),
            _ => None,
        })
        .collect()
}

const ENVOY_PRODUCTION: &str = r#"{
    "production": [{ "type": "inverters", "activeCount": 12, "readingTime": 1699999999,
                     "wNow": 1234.5, "whLifetime": 1234567.0 }],
    "consumption": [{ "type": "eim", "measurementType": "total-consumption",
                     "wNow": 1802.3, "whLifetime": 3456789.0 }],
    "storage": [{ "type": "acb", "wNow": -120.0, "whLifetime": 34567.0, "percentFull": 80 }]
}"#;

const ENVOY_METERS: &str = r#"[
    { "eid": 1, "meterType": "net", "readingTime": 1699999999, "activePower": -123.4,
      "energyImported": 1000000.0, "energyExported": 2000000.0,
      "voltage": 230.0, "current": 1.2, "frequency": 50.0, "powerFactor": 0.99 }
]"#;

fn seal_dsmr(body: &str) -> Vec<u8> {
    let mut bytes = body.as_bytes().to_vec();
    bytes.push(b'!');
    let crc = dsmr::crc16_arc(&bytes);
    bytes.extend_from_slice(format!("{crc:04X}").as_bytes());
    bytes
}

fn dsmr_body() -> String {
    concat!(
        "/XMX5LGBBFG1234567890\r\n",
        "\r\n",
        "1-3:0.2.8(50)\r\n",
        "0-0:1.0.0(240101120000S)\r\n",
        "0-0:96.1.1(4530303234303030303031363230393138)\r\n",
        "1-0:1.8.1(000123.456*kWh)\r\n",
        "1-0:1.8.2(000200.000*kWh)\r\n",
        "1-0:2.8.1(000010.500*kWh)\r\n",
        "1-0:2.8.2(000020.250*kWh)\r\n",
        "0-0:96.14.0(0002)\r\n",
        "1-0:1.7.0(00.123*kW)\r\n",
        "1-0:2.7.0(00.045*kW)\r\n",
        "1-0:32.7.0(231.0*V)\r\n",
        "1-0:31.7.0(0.250*A)\r\n",
    )
    .to_string()
}

fn inverter_block() -> Vec<u16> {
    let mut registers = vec![0u16; usize::from(sunspec::INVERTER_DATA_LEN)];
    registers[sunspec::INVERTER_A] = 1_234;
    registers[sunspec::INVERTER_A_SF] = (-2i16) as u16;
    registers[sunspec::INVERTER_PPVPH_AB] = 2_305;
    registers[sunspec::INVERTER_V_SF] = (-1i16) as u16;
    registers[sunspec::INVERTER_W] = 5_423;
    registers[sunspec::INVERTER_W_SF] = (-1i16) as u16;
    registers[sunspec::INVERTER_HZ] = 5_000;
    registers[sunspec::INVERTER_HZ_SF] = (-2i16) as u16;
    registers[sunspec::INVERTER_WH] = 0x0012;
    registers[sunspec::INVERTER_WH + 1] = 0xD687;
    registers[sunspec::INVERTER_WH_SF] = 0;
    registers[sunspec::INVERTER_DCW] = 5_600;
    registers[sunspec::INVERTER_DCW_SF] = 0;
    registers[sunspec::INVERTER_TMP_SNK] = 4_250;
    registers[sunspec::INVERTER_TMP_SF] = (-2i16) as u16;
    registers[sunspec::INVERTER_ST] = 4;
    registers
}

fn meter_block() -> Vec<u16> {
    let mut registers = vec![0u16; usize::from(sunspec::METER_DATA_LEN)];
    registers[sunspec::METER_A] = 1_000;
    registers[sunspec::METER_A_SF] = (-2i16) as u16;
    registers[sunspec::METER_PHV] = 2_300;
    registers[sunspec::METER_V_SF] = (-1i16) as u16;
    registers[sunspec::METER_HZ] = 5_000;
    registers[sunspec::METER_HZ_SF] = (-2i16) as u16;
    registers[sunspec::METER_W] = (-1_250i16) as u16;
    registers[sunspec::METER_W_SF] = (-1i16) as u16;
    registers[sunspec::METER_TOT_WH_IMP] = 0;
    registers[sunspec::METER_TOT_WH_IMP + 1] = 5_000;
    registers[sunspec::METER_TOT_WH_EXP] = 0;
    registers[sunspec::METER_TOT_WH_EXP + 1] = 2_000;
    registers[sunspec::METER_TOT_WH_SF] = 3;
    registers
}

#[test]
fn the_envoy_dialect_maps_a_production_document_to_totem_channels() {
    let codec = SolarCodec::envoy();
    let (state, effects) = codec.reduce(
        &SolarState::default(),
        SolarInput::EnvoyProduction {
            body: ENVOY_PRODUCTION.as_bytes().to_vec(),
        },
    );

    assert_eq!(
        mounted_keys(&effects),
        vec!["production", "consumption", "battery"]
    );
    assert_eq!(
        power_fact(&effects, "production"),
        Some(json!({ "watts": 1234.5, "role": "solar" }))
    );
    assert_eq!(
        energy_fact(&effects, "production"),
        Some(json!({ "kwh": 1234.567, "cumulative": true, "role": "solar" }))
    );
    // Site consumption has no role in the energy adapter's vocabulary.
    assert_eq!(
        power_fact(&effects, "consumption"),
        Some(json!({ "watts": 1802.3 }))
    );
    assert_eq!(
        battery_fact(&effects, "battery"),
        Some(json!({
            "level": 80.0,
            "percent": 80.0,
            "watts": -120.0,
            "charging": false
        }))
    );
    assert_eq!(
        power_fact(&effects, "battery"),
        Some(json!({ "watts": -120.0, "role": "battery_net" }))
    );
    assert_eq!(state.channels.len(), 3);
}

#[test]
fn the_envoy_dialect_splits_a_signed_net_meter_into_import_and_export() {
    let codec = SolarCodec::envoy();
    let (_, effects) = codec.reduce(
        &SolarState::default(),
        SolarInput::EnvoyMeters {
            body: ENVOY_METERS.as_bytes().to_vec(),
        },
    );
    assert_eq!(
        power_fact(&effects, "grid-net"),
        Some(json!({ "watts": -123.4, "role": "grid_net" }))
    );
    assert_eq!(
        power_fact(&effects, "grid-export"),
        Some(json!({ "watts": 123.4, "role": "grid_export" }))
    );
    assert_eq!(
        energy_fact(&effects, "grid-import"),
        Some(json!({ "kwh": 1000.0, "cumulative": true, "role": "grid_import" }))
    );
    assert_eq!(
        energy_fact(&effects, "grid-export"),
        Some(json!({ "kwh": 2000.0, "cumulative": true, "role": "grid_export" }))
    );
}

#[test]
fn the_envoy_dialect_only_ever_asks_for_its_two_documented_paths() {
    let codec = SolarCodec::envoy();
    let requests = codec.poll_requests(&SolarState::default());
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0],
        WireRequest::HttpGet {
            purpose: RequestPurpose::EnvoyProduction,
            path: envoy::PRODUCTION_PATH
        }
    );
    assert_eq!(
        requests[1],
        WireRequest::HttpGet {
            purpose: RequestPurpose::EnvoyMeters,
            path: envoy::METERS_PATH
        }
    );
}

#[test]
fn the_sunspec_dialect_walks_the_chain_then_reads_each_model() {
    let codec = SolarCodec::sunspec();
    let mut state = SolarState::default();

    // Signature.
    let requests = codec.poll_requests(&state);
    assert_eq!(requests.len(), 1);
    assert!(matches!(
        requests[0],
        WireRequest::ModbusRead {
            purpose: RequestPurpose::SunSpecSignature,
            start: 40_000,
            quantity: 2,
            ..
        }
    ));
    state = codec
        .reduce(
            &state,
            SolarInput::SunSpecRegisters {
                purpose: RequestPurpose::SunSpecSignature,
                transaction_id: 0,
                start: 40_000,
                registers: vec![
                    sunspec::SUNSPEC_SIGNATURE_HIGH,
                    sunspec::SUNSPEC_SIGNATURE_LOW,
                ],
            },
        )
        .0;

    // Chain: common (66), inverter 103 (50), meter 203 (105), end.
    for (model_id, length) in [
        (sunspec::MODEL_COMMON, 66u16),
        (sunspec::MODEL_INVERTER_THREE, sunspec::INVERTER_DATA_LEN),
        (sunspec::MODEL_METER_WYE, sunspec::METER_DATA_LEN),
        (sunspec::MODEL_END, 0),
    ] {
        let cursor = state.scan.cursor;
        state = codec
            .reduce(
                &state,
                SolarInput::SunSpecRegisters {
                    purpose: RequestPurpose::SunSpecModelHeader,
                    transaction_id: 1,
                    start: cursor,
                    registers: vec![model_id, length],
                },
            )
            .0;
    }

    assert!(state.scan.done);
    assert!(!codec.wants_scan(&state));
    assert_eq!(state.scan.models.len(), 3);
    assert_eq!(state.scan.models[0].data_address, 40_004);
    assert_eq!(state.scan.models[1].data_address, 40_072);
    assert_eq!(state.scan.models[2].data_address, 40_124);

    let requests = codec.poll_requests(&state);
    assert_eq!(requests.len(), 3);

    let (state, inverter) = codec.reduce(
        &state,
        SolarInput::SunSpecRegisters {
            purpose: RequestPurpose::SunSpecModelData { model_id: 103 },
            transaction_id: 2,
            start: 40_072,
            registers: inverter_block(),
        },
    );
    assert_eq!(
        power_fact(&inverter, "production"),
        Some(json!({ "watts": 542.3, "role": "solar" }))
    );
    assert_eq!(
        energy_fact(&inverter, "production"),
        Some(json!({ "kwh": 1234.567, "cumulative": true, "role": "solar" }))
    );

    let (_, meter) = codec.reduce(
        &state,
        SolarInput::SunSpecRegisters {
            purpose: RequestPurpose::SunSpecModelData { model_id: 203 },
            transaction_id: 3,
            start: 40_124,
            registers: meter_block(),
        },
    );
    assert_eq!(
        power_fact(&meter, "grid-net"),
        Some(json!({ "watts": -125.0, "role": "grid_net" }))
    );
    assert_eq!(
        energy_fact(&meter, "grid-import"),
        Some(json!({ "kwh": 5000.0, "cumulative": true, "role": "grid_import" }))
    );
    assert_eq!(
        energy_fact(&meter, "grid-export"),
        Some(json!({ "kwh": 2000.0, "cumulative": true, "role": "grid_export" }))
    );
}

#[test]
fn a_sunspec_meter_wired_as_a_production_meter_lands_on_the_production_channel() {
    let codec = SolarCodec::sunspec().with_meter_role(MeterRole::Production);
    let mut state = SolarState::default();
    state.scan.signature_checked = true;
    state.scan.done = true;
    state.scan.models.push(sunspec::ModelRef {
        model_id: sunspec::MODEL_METER_WYE,
        header_address: 40_002,
        data_address: 40_004,
        length: sunspec::METER_DATA_LEN,
    });

    let (_, effects) = codec.reduce(
        &state,
        SolarInput::SunSpecRegisters {
            purpose: RequestPurpose::SunSpecModelData { model_id: 203 },
            transaction_id: 0,
            start: 40_004,
            registers: meter_block(),
        },
    );
    // The meter's real power is negative, which an unsigned production role must not carry.
    assert_eq!(power_fact(&effects, "production"), None);
    assert_eq!(
        energy_fact(&effects, "production"),
        Some(json!({ "kwh": 2000.0, "cumulative": true, "role": "solar" }))
    );
}

#[test]
fn the_dsmr_dialect_verifies_the_checksum_before_publishing_anything() {
    let codec = SolarCodec::dsmr();
    let telegram = seal_dsmr(&dsmr_body());

    let (state, effects) = codec.reduce(
        &SolarState::default(),
        SolarInput::DsmrTelegram {
            bytes: telegram.clone(),
        },
    );
    assert_eq!(
        power_fact(&effects, "grid-import"),
        Some(json!({ "watts": 123.0, "role": "grid_import" }))
    );
    assert_eq!(
        power_fact(&effects, "grid-export"),
        Some(json!({ "watts": 45.0, "role": "grid_export" }))
    );
    assert_eq!(
        power_fact(&effects, "grid-net"),
        Some(json!({ "watts": 78.0, "role": "grid_net" }))
    );
    assert_eq!(
        energy_fact(&effects, "grid-import"),
        Some(json!({ "kwh": 323.456, "cumulative": true, "role": "grid_import" }))
    );
    assert_eq!(
        energy_fact(&effects, "grid-export"),
        Some(json!({ "kwh": 30.75, "cumulative": true, "role": "grid_export" }))
    );
    assert!(state.identity.is_some());

    let mut corrupted = telegram;
    corrupted[30] = b'9';
    let (state, effects) = codec.reduce(
        &SolarState::default(),
        SolarInput::DsmrTelegram { bytes: corrupted },
    );
    assert_eq!(diagnostic_codes(&effects), vec!["dsmr_telegram_unusable"]);
    assert!(state.channels.is_empty());
}

#[test]
fn the_dsmr_checksum_matches_the_catalogue_check_value() {
    assert_eq!(dsmr::crc16_arc(b"123456789"), 0xBB3D);
}

#[test]
fn a_modbus_frame_round_trips_through_the_pure_codec() {
    let request = modbus::encode_read_holding_registers(0x0102, 1, 40_000, 2).expect("a request");
    assert_eq!(
        request,
        vec![0x01, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x9C, 0x40, 0x00, 0x02]
    );

    let reply = vec![
        0x01, 0x02, 0x00, 0x00, 0x00, 0x07, 0x01, 0x03, 0x04, 0x53, 0x75, 0x6E, 0x53,
    ];
    let decoded =
        modbus::parse_read_holding_registers_response(&reply, 0x0102, 1).expect("a decoded reply");
    assert_eq!(decoded.registers, vec![0x5375, 0x6E53]);
    assert!(sunspec::is_sunspec_signature(&decoded.registers));
}

#[test]
fn a_recorded_exchange_replays_to_the_same_effects() {
    let codec = SolarCodec::envoy();
    let input = SolarInput::EnvoyProduction {
        body: ENVOY_PRODUCTION.as_bytes().to_vec(),
    };
    let (state_a, effects_a) = codec.reduce(&SolarState::default(), input.clone());
    let (state_b, effects_b) = codec.reduce(&SolarState::default(), input);
    assert_eq!(state_a, state_b);
    assert_eq!(effects_a, effects_b);

    // Folding the same reply again into the resulting state is silent.
    let (_, again) = codec.reduce(
        &state_a,
        SolarInput::EnvoyProduction {
            body: ENVOY_PRODUCTION.as_bytes().to_vec(),
        },
    );
    assert!(again.is_empty());
}

#[test]
fn a_transport_failure_is_a_diagnostic_and_never_a_value() {
    let codec = SolarCodec::dsmr();
    let (state, effects) = codec.reduce(
        &SolarState::default(),
        SolarInput::TransportFailed {
            purpose: RequestPurpose::DsmrTelegram,
            message: "the P1 stream closed".to_string(),
        },
    );
    assert_eq!(state, SolarState::default());
    assert_eq!(
        diagnostic_codes(&effects),
        vec!["dsmr_telegram_transport_failed"]
    );
}

#[test]
fn a_reset_withdraws_every_channel() {
    let codec = SolarCodec::envoy();
    let (state, _) = codec.reduce(
        &SolarState::default(),
        SolarInput::EnvoyProduction {
            body: ENVOY_PRODUCTION.as_bytes().to_vec(),
        },
    );
    let (next, effects) = codec.reduce(&state, SolarInput::Reset);
    assert_eq!(next, SolarState::default());
    assert_eq!(effects.len(), 3);
    assert!(effects
        .iter()
        .all(|effect| matches!(effect, SolarEffect::RemoveThing { .. })));
}

#[test]
fn every_channel_key_is_a_valid_thing_key_and_round_trips() {
    for channel in SolarChannel::ALL {
        let key = channel_key(channel).expect("a key");
        assert_eq!(key.as_str(), channel.as_str());
        assert_eq!(totem_adapter_solar::parse_channel_key(&key), Ok(channel));
    }
}

#[test]
fn roles_match_the_energy_adapter_vocabulary() {
    assert_eq!(SolarChannel::Production.role(), Some(SolarRole::Solar));
    assert_eq!(SolarChannel::Consumption.role(), None);
    assert_eq!(SolarRole::GridImport.as_str(), "grid_import");
    assert_eq!(SolarRole::GridExport.as_str(), "grid_export");
    assert_eq!(SolarRole::GridNet.as_str(), "grid_net");
    assert_eq!(SolarRole::BatteryNet.as_str(), "battery_net");
}

#[test]
fn dialects_name_their_default_ports() {
    assert_eq!(SolarDialect::Envoy.as_str(), "envoy");
    assert_eq!(SolarDialect::SunSpec.as_str(), "sunspec");
    assert_eq!(SolarDialect::Dsmr.as_str(), "dsmr");
    assert_eq!(SolarDialect::SunSpec.default_port(), 502);
    assert_eq!(SolarDialect::Envoy.default_port(), 443);
}

#[test]
fn discovery_rules_only_claim_a_confirmed_fingerprint() {
    let rules: serde_json::Value = serde_json::from_str(&catalog_rules_json()).expect("valid JSON");
    let array = rules.as_array().expect("an array");
    assert_eq!(array.len(), 1);
    assert_eq!(array[0]["service_type"], json!("_enphase-envoy._tcp"));
    assert_eq!(array[0]["adapter_id"], json!("totem-adapter-solar"));
    assert!(totem_adapter_solar::SSDP_SERVICE_TYPES.is_empty());
}
