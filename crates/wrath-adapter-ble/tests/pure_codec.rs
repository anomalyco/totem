//! Pure-codec and reducer tests for the passive BLE Adapter.
//!
//! Every assertion here is about bytes in and values out: no socket, no clock, no bus. The
//! byte vectors are either taken from the specification each protocol module cites or built by
//! hand from the field layouts those specifications publish.

use wrath_adapter_ble::adv::{
    ad_elements, local_name, manufacturer_data, service_data_16, MacAddress, RawAdvertisement,
    AD_TYPE_COMPLETE_LOCAL_NAME, AD_TYPE_MANUFACTURER_SPECIFIC, AD_TYPE_SERVICE_DATA_16BIT,
};
use wrath_adapter_ble::bthome::{
    decode_bthome, decode_bthome_service_data, decode_object, object_width, BthomeButtonEvent,
    BthomeError, BthomeFrame, BthomeObject, BthomeObjects, BthomeStop, BTHOME_SERVICE_UUID,
};
use wrath_adapter_ble::hex::{decode_hex, encode_hex, MAX_HEX_LEN};
use wrath_adapter_ble::mibeacon::{
    decode_mibeacon, decode_mibeacon_object, decode_mibeacon_service_data, MibeaconDoorState,
    MibeaconError, MibeaconFrame, MibeaconObject,
};
use wrath_adapter_ble::pure_codec::{
    advertisement_from_bus_payload, decode_advertisement, facts_from_readings, readings_from_frame,
    reduce, slugify_segment, BleEffect, BleFact, BleInput, BleProtocol, BleReducer, BleSchema,
    ButtonAction, DecodedFrame, DedupToken, SensorReading, LOW_BATTERY_PERCENT, MAX_SLUG_CHARS,
};
use wrath_adapter_ble::ruuvi::{decode_ruuvi, decode_ruuvi_rawv2, RuuviError};
use wrath_adapter_ble::schemas::{
    battery_schema, ble_advertisement_schema, button_schema, co2_schema, contact_schema,
    illuminance_schema, motion_schema, pressure_schema, BleAdvertisementPayload,
};
use wrath_adapter_ble::switchbot::{
    decode_switchbot, ContactState, SwitchBotError, SwitchBotModel, SWITCHBOT_SERVICE_UUID,
};

const MAC: MacAddress = MacAddress::new([0x54, 0x48, 0xE6, 0x8F, 0x80, 0xA5]);

fn close(left: f64, right: f64) -> bool {
    (left - right).abs() < 0.000_001
}

fn adv(payload: &[u8]) -> RawAdvertisement {
    RawAdvertisement::new(MAC, Some(-60), payload.to_vec())
}

// ---------------------------------------------------------------------------------------
// Advertisement framing
// ---------------------------------------------------------------------------------------

#[test]
fn ad_elements_walks_a_well_formed_payload() {
    let payload = [0x02, 0x01, 0x06, 0x03, 0x09, 0x41, 0x42];
    let elements: Vec<_> = ad_elements(&payload).collect();
    assert_eq!(elements.len(), 2);
    assert_eq!(elements[0].ad_type, 0x01);
    assert_eq!(elements[0].data, &[0x06]);
    assert_eq!(elements[1].ad_type, AD_TYPE_COMPLETE_LOCAL_NAME);
    assert_eq!(elements[1].data, b"AB");
}

#[test]
fn ad_elements_stops_at_a_zero_length_or_truncated_element() {
    assert_eq!(ad_elements(&[]).count(), 0);
    // A zero length byte ends the walk.
    assert_eq!(ad_elements(&[0x00, 0x02, 0x01, 0x06]).count(), 0);
    // A length that runs past the buffer ends the walk without guessing.
    assert_eq!(ad_elements(&[0x09, 0x01, 0x06]).count(), 0);
    // The elements before a truncated tail are still delivered.
    let elements: Vec<_> = ad_elements(&[0x02, 0x01, 0x06, 0x09, 0x09, 0x41]).collect();
    assert_eq!(elements.len(), 1);
    assert_eq!(elements[0].ad_type, 0x01);
}

#[test]
fn service_and_manufacturer_data_are_found_by_their_little_endian_identifiers() {
    let payload = [
        0x02, 0x01, 0x06, //
        0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09, //
        0x05, 0xFF, 0x99, 0x04, 0x05, 0x12,
    ];
    assert_eq!(
        service_data_16(&payload, BTHOME_SERVICE_UUID),
        Some(&[0x40, 0x02, 0xC4, 0x09][..])
    );
    assert_eq!(manufacturer_data(&payload, 0x0499), Some(&[0x05, 0x12][..]));
    assert_eq!(service_data_16(&payload, 0xFD3D), None);
    assert_eq!(manufacturer_data(&payload, 0x0969), None);
    // An element too short to hold its identifier is skipped, not misread.
    assert_eq!(
        service_data_16(&[0x02, 0x16, 0xD2], BTHOME_SERVICE_UUID),
        None
    );
    assert_eq!(AD_TYPE_SERVICE_DATA_16BIT, 0x16);
    assert_eq!(AD_TYPE_MANUFACTURER_SPECIFIC, 0xFF);
}

#[test]
fn local_name_prefers_the_complete_name() {
    let shortened = [0x04, 0x08, 0x41, 0x42, 0x43];
    assert_eq!(local_name(&shortened), Some("ABC"));
    let both = [
        0x04, 0x08, 0x41, 0x42, 0x43, //
        0x05, 0x09, 0x41, 0x42, 0x43, 0x44,
    ];
    assert_eq!(local_name(&both), Some("ABCD"));
    // A name that is not valid UTF-8 is refused rather than lossily decoded.
    assert_eq!(local_name(&[0x03, 0x09, 0xFF, 0xFE]), None);
    assert_eq!(local_name(&[0x02, 0x01, 0x06]), None);
}

#[test]
fn mac_addresses_parse_strictly_and_print_without_allocating_a_separator() {
    assert_eq!(MacAddress::from_hex("5448E68F80A5"), Some(MAC));
    assert_eq!(MacAddress::from_hex("54:48:E6:8F:80:A5"), Some(MAC));
    assert_eq!(MacAddress::from_hex("54-48-e6-8f-80-a5"), Some(MAC));
    assert_eq!(format!("{MAC}"), "5448e68f80a5");
    assert_eq!(MAC.octets(), [0x54, 0x48, 0xE6, 0x8F, 0x80, 0xA5]);
    assert!(!MAC.is_all_ones());
    assert!(MacAddress::new([0xFF; 6]).is_all_ones());

    for hostile in [
        "",
        "5448E68F80A",
        "5448E68F80A55",
        "5448E68F80AG",
        " 5448E68F80A5",
        "5448E68F80A5 ",
        "0x5448E68F80A5",
        "5448E68F80A5:",
        ":5448E68F80A5",
        "54:4:8E68F80A5",
        "5448E68F80A5:54",
    ] {
        assert_eq!(MacAddress::from_hex(hostile), None, "{hostile:?}");
    }
    // Separators between complete octets are the one alternative spelling accepted.
    assert_eq!(MacAddress::from_hex("54:48:E6:8F:80:A5"), Some(MAC));
    assert_eq!(MacAddress::from_hex("54-48-E6-8F-80-A5"), Some(MAC));
}

#[test]
fn hex_round_trips_and_refuses_anything_ambiguous() {
    assert_eq!(encode_hex(&[0x00, 0x0F, 0xFF]), "000fff");
    assert_eq!(decode_hex("000FfF"), Some(vec![0x00, 0x0F, 0xFF]));
    assert_eq!(decode_hex(""), Some(Vec::new()));
    assert_eq!(decode_hex("0"), None, "an odd digit count is refused");
    assert_eq!(decode_hex("0g"), None);
    assert_eq!(decode_hex("00 11"), None, "a separator is refused");
    assert_eq!(decode_hex(&"0".repeat(MAX_HEX_LEN + 2)), None);
    assert_eq!(
        decode_hex(&"0".repeat(MAX_HEX_LEN)),
        Some(vec![0u8; MAX_HEX_LEN / 2])
    );
}

// ---------------------------------------------------------------------------------------
// BTHome v2
// ---------------------------------------------------------------------------------------

#[test]
fn bthome_decodes_the_published_example() {
    // The example from the format documentation: flags plus service data
    // `D2FC 40 02C409 03BF13`.
    let payload = [
        0x02, 0x01, 0x06, //
        0x0A, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09, 0x03, 0xBF, 0x13,
    ];
    let frame = decode_bthome(&payload).expect("decodes");
    let BthomeFrame::Unencrypted {
        header,
        objects,
        stop,
    } = frame
    else {
        panic!("expected a plaintext frame");
    };
    assert_eq!(header.version, 2);
    assert!(!header.encrypted);
    assert!(!header.trigger_based);
    assert_eq!(stop, BthomeStop::End);
    assert_eq!(objects.len(), 2);
    match objects[0] {
        BthomeObject::TemperatureCelsius(value) => assert!(close(value, 25.00)),
        other => panic!("expected a temperature, got {other:?}"),
    }
    match objects[1] {
        BthomeObject::HumidityPercent(value) => assert!(close(value, 50.55)),
        other => panic!("expected a humidity, got {other:?}"),
    }
}

#[test]
fn bthome_decodes_every_object_id_it_publishes() {
    let cases: Vec<(u8, &[u8], BthomeObject)> = vec![
        (0x00, &[0x09], BthomeObject::PacketId(9)),
        (0x01, &[0x61], BthomeObject::BatteryPercent(97)),
        (0x02, &[0xCA, 0x09], BthomeObject::TemperatureCelsius(25.06)),
        (0x03, &[0xBF, 0x13], BthomeObject::HumidityPercent(50.55)),
        (
            0x04,
            &[0x13, 0x8A, 0x01],
            BthomeObject::PressureHectopascal(1008.83),
        ),
        (
            0x05,
            &[0x13, 0x8A, 0x14],
            BthomeObject::IlluminanceLux(13460.67),
        ),
        (0x0D, &[0x12, 0x0C], BthomeObject::Pm25Micrograms(3090)),
        (0x11, &[0x00], BthomeObject::ContactOpen(false)),
        (0x12, &[0xE2, 0x04], BthomeObject::Co2Ppm(1250)),
        (0x13, &[0x33, 0x01], BthomeObject::TvocMicrograms(307)),
        (0x14, &[0x02, 0x0C], BthomeObject::MoisturePercent(30.74)),
        (0x15, &[0x01], BthomeObject::BatteryLow(true)),
        (0x1A, &[0x00], BthomeObject::ContactOpen(false)),
        (0x1B, &[0x01], BthomeObject::ContactOpen(true)),
        (0x21, &[0x00], BthomeObject::Motion(false)),
        (0x23, &[0x01], BthomeObject::Occupancy(true)),
        (0x2D, &[0x01], BthomeObject::ContactOpen(true)),
        (0x2E, &[0x23], BthomeObject::HumidityPercent(35.0)),
        (0x2F, &[0x23], BthomeObject::MoisturePercent(35.0)),
        (
            0x3A,
            &[0x01],
            BthomeObject::Button {
                index: 0,
                event: BthomeButtonEvent::Press,
            },
        ),
        (0x45, &[0x11, 0x01], BthomeObject::TemperatureCelsius(27.3)),
        (0xF0, &[0x01, 0x00], BthomeObject::DeviceTypeId(1)),
    ];
    for (id, data, expected) in cases {
        let decoded = decode_object(id, data, 0).unwrap_or_else(|| panic!("0x{id:02X} decodes"));
        match (decoded, expected) {
            (BthomeObject::TemperatureCelsius(a), BthomeObject::TemperatureCelsius(b))
            | (BthomeObject::HumidityPercent(a), BthomeObject::HumidityPercent(b))
            | (BthomeObject::PressureHectopascal(a), BthomeObject::PressureHectopascal(b))
            | (BthomeObject::IlluminanceLux(a), BthomeObject::IlluminanceLux(b))
            | (BthomeObject::MoisturePercent(a), BthomeObject::MoisturePercent(b)) => {
                assert!(close(a, b), "0x{id:02X}: {a} != {b}")
            }
            (a, b) => assert_eq!(a, b, "0x{id:02X}"),
        }
        assert_eq!(object_width(id), Some(data.len()), "0x{id:02X} width");
    }
}

#[test]
fn bthome_maps_every_button_event_id() {
    let expected = [
        (0x00u8, None),
        (0x01, Some(ButtonAction::Press)),
        (0x02, Some(ButtonAction::DoublePress)),
        (0x03, Some(ButtonAction::TriplePress)),
        (0x04, Some(ButtonAction::LongPress)),
        (0x05, Some(ButtonAction::LongDoublePress)),
        (0x06, Some(ButtonAction::LongTriplePress)),
        (0x80, Some(ButtonAction::HoldPress)),
        (0x81, Some(ButtonAction::HoldRelease)),
        (0x7F, None),
    ];
    for (id, action) in expected {
        let event = BthomeButtonEvent::from_id(id);
        assert_eq!(
            ButtonAction::from_bthome(event),
            action,
            "event id 0x{id:02X}"
        );
    }
    assert_eq!(ButtonAction::Press.as_str(), "press");
    assert_eq!(ButtonAction::LongDoublePress.as_str(), "long_double_press");
    assert_eq!(ButtonAction::HoldRelease.as_str(), "hold_release");
}

#[test]
fn bthome_stops_at_the_first_object_it_cannot_read() {
    // `0x40` is a distance object this decoder does not publish, and an unknown object id
    // carries no length, so the walk must stop rather than guess.
    let body = [0x40, 0x0C, 0x00, 0x02, 0xC4, 0x09];
    let mut walker = BthomeObjects::new(&body);
    assert!(walker.next().is_none());
    assert_eq!(walker.stop(), BthomeStop::UnsupportedObject);

    // Everything decoded before the unsupported id is kept.
    let body = [0x02, 0xC4, 0x09, 0x40, 0x0C, 0x00, 0x03, 0xBF, 0x13];
    let mut walker = BthomeObjects::new(&body);
    assert!(walker.next().is_some());
    assert!(walker.next().is_none());
    assert_eq!(walker.stop(), BthomeStop::UnsupportedObject);

    // A value shorter than its published width also ends the walk.
    let body = [0x02, 0xC4];
    let mut walker = BthomeObjects::new(&body);
    assert!(walker.next().is_none());
    assert_eq!(walker.stop(), BthomeStop::UnsupportedObject);

    // An empty body is a clean end.
    let mut walker = BthomeObjects::new(&[]);
    assert!(walker.next().is_none());
    assert_eq!(walker.stop(), BthomeStop::End);
}

#[test]
fn bthome_numbers_its_buttons_in_wire_order() {
    // The format documents `3A00 3A01` as "no event for the first button, press for the
    // second".
    let body = [0x3A, 0x00, 0x3A, 0x01];
    let objects: Vec<_> = BthomeObjects::new(&body).collect();
    assert_eq!(
        objects,
        vec![
            BthomeObject::Button {
                index: 0,
                event: BthomeButtonEvent::None,
            },
            BthomeObject::Button {
                index: 1,
                event: BthomeButtonEvent::Press,
            },
        ]
    );
}

#[test]
fn bthome_frames_an_encrypted_advertisement_without_decrypting_it() {
    // The worked example from the encryption documentation: service data
    // `d2fc41 e445f3c9962b 33221100 6c7c4519`.
    let service_data = [
        0x41, 0xE4, 0x45, 0xF3, 0xC9, 0x96, 0x2B, 0x33, 0x22, 0x11, 0x00, 0x6C, 0x7C, 0x45, 0x19,
    ];
    let frame = decode_bthome_service_data(&service_data).expect("frames");
    let BthomeFrame::Encrypted(encrypted) = frame else {
        panic!("expected an encrypted frame");
    };
    assert!(encrypted.header.encrypted);
    assert_eq!(encrypted.header.version, 2);
    assert_eq!(encrypted.counter, 1_122_867);
    assert_eq!(encrypted.mic, [0x6C, 0x7C, 0x45, 0x19]);
    assert_eq!(encrypted.ciphertext_len, 6);
}

#[test]
fn bthome_rejects_what_it_cannot_read() {
    assert_eq!(
        decode_bthome(&[0x02, 0x01, 0x06]),
        Err(BthomeError::NotBthome)
    );
    assert_eq!(decode_bthome_service_data(&[]), Err(BthomeError::TooShort));
    // Version 1 is the legacy format, not this one.
    assert_eq!(
        decode_bthome_service_data(&[0x20, 0x02, 0xC4, 0x09]),
        Err(BthomeError::UnsupportedVersion(1))
    );
    assert_eq!(
        decode_bthome_service_data(&[0x41, 0x00, 0x01, 0x02]),
        Err(BthomeError::EncryptedTooShort)
    );
}

// ---------------------------------------------------------------------------------------
// RuuviTag RAWv2
// ---------------------------------------------------------------------------------------

fn ruuvi_advertisement(record: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x02, 0x01, 0x06];
    payload.push(u8::try_from(record.len() + 3).unwrap_or(0));
    payload.push(0xFF);
    payload.extend_from_slice(&[0x99, 0x04]);
    payload.extend_from_slice(record);
    payload
}

#[test]
fn ruuvi_decodes_the_published_valid_vector() {
    let record = [
        0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0x00, 0x04, 0xFF, 0xFC, 0x04, 0x0C, 0xAC, 0x36,
        0x42, 0x00, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let decoded = decode_ruuvi_rawv2(&record).expect("decodes");
    assert!(close(decoded.temperature_celsius.unwrap_or_default(), 24.3));
    assert!(close(decoded.humidity_percent.unwrap_or_default(), 53.49));
    assert_eq!(decoded.pressure_pascal, Some(100_044));
    assert_eq!(decoded.acceleration_mg, [4, -4, 1036]);
    assert_eq!(decoded.battery_millivolts, Some(2977));
    assert_eq!(decoded.tx_power_dbm, Some(4));
    assert_eq!(decoded.movement_counter, Some(66));
    assert_eq!(decoded.measurement_sequence, Some(205));
    assert_eq!(
        decoded.mac,
        Some(MacAddress::new([0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F]))
    );
}

#[test]
fn ruuvi_decodes_the_published_extreme_vectors() {
    let max = [
        0x05, 0x7F, 0xFF, 0xFF, 0xFE, 0xFF, 0xFE, 0x7F, 0xFF, 0x7F, 0xFF, 0x7F, 0xFF, 0xFF, 0xDE,
        0xFE, 0xFF, 0xFE, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let decoded = decode_ruuvi_rawv2(&max).expect("decodes");
    assert!(close(
        decoded.temperature_celsius.unwrap_or_default(),
        163.835
    ));
    assert!(close(decoded.humidity_percent.unwrap_or_default(), 163.835));
    assert_eq!(decoded.pressure_pascal, Some(115_534));
    assert_eq!(decoded.acceleration_mg, [32_767, 32_767, 32_767]);
    assert_eq!(decoded.battery_millivolts, Some(3646));
    assert_eq!(decoded.tx_power_dbm, Some(20));
    assert_eq!(decoded.movement_counter, Some(254));
    assert_eq!(decoded.measurement_sequence, Some(65_534));

    let min = [
        0x05, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x80, 0x01, 0x80, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let decoded = decode_ruuvi_rawv2(&min).expect("decodes");
    assert!(close(
        decoded.temperature_celsius.unwrap_or_default(),
        -163.835
    ));
    assert!(close(decoded.humidity_percent.unwrap_or_default(), 0.0));
    assert_eq!(decoded.pressure_pascal, Some(50_000));
    assert_eq!(decoded.acceleration_mg, [-32_767, -32_767, -32_767]);
    assert_eq!(decoded.battery_millivolts, Some(1600));
    assert_eq!(decoded.tx_power_dbm, Some(-40));
    assert_eq!(decoded.movement_counter, Some(0));
    assert_eq!(decoded.measurement_sequence, Some(0));
}

#[test]
fn ruuvi_reports_every_not_available_sentinel_as_absent() {
    let invalid = [
        0x05, 0x80, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x80, 0x00, 0x80, 0x00, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let decoded = decode_ruuvi_rawv2(&invalid).expect("decodes");
    assert_eq!(decoded.temperature_celsius, None);
    assert_eq!(decoded.humidity_percent, None);
    assert_eq!(decoded.pressure_pascal, None);
    assert_eq!(decoded.battery_millivolts, None);
    assert_eq!(decoded.tx_power_dbm, None);
    assert_eq!(decoded.movement_counter, None);
    assert_eq!(decoded.measurement_sequence, None);
    assert_eq!(
        decoded.mac, None,
        "an all-ones address is not a real address"
    );
}

#[test]
fn ruuvi_rejects_what_it_cannot_read() {
    assert_eq!(decode_ruuvi(&[0x02, 0x01, 0x06]), Err(RuuviError::NotRuuvi));
    assert_eq!(
        decode_ruuvi_rawv2(&[0x03, 0x00, 0x00]),
        Err(RuuviError::UnsupportedFormat(3))
    );
    assert_eq!(
        decode_ruuvi_rawv2(&[0x05, 0x00, 0x00]),
        Err(RuuviError::WrongLength {
            actual: 3,
            expected: 24
        })
    );
    // A record longer than the layout is read from its first 24 bytes.
    let mut long = vec![0x05u8];
    long.extend_from_slice(&[0x00; 23]);
    long.extend_from_slice(&[0xAA, 0xBB]);
    assert!(decode_ruuvi_rawv2(&long).is_ok());
}

#[test]
fn ruuvi_is_found_through_its_company_identifier() {
    let record = [
        0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0x00, 0x04, 0xFF, 0xFC, 0x04, 0x0C, 0xAC, 0x36,
        0x42, 0x00, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let payload = ruuvi_advertisement(&record);
    let frame = decode_advertisement(&payload).expect("decodes");
    assert_eq!(frame.protocol(), BleProtocol::Ruuvi);
    let DecodedFrame::Ruuvi(decoded) = frame else {
        panic!("expected a Ruuvi frame");
    };
    assert!(close(decoded.temperature_celsius.unwrap_or_default(), 24.3));
}

// ---------------------------------------------------------------------------------------
// SwitchBot
// ---------------------------------------------------------------------------------------

#[test]
fn switchbot_reads_a_meter_from_its_service_data() {
    // Byte 0 `T`, status 0, battery 100, tenths 5, sign plus integer 24, humidity 55.
    let payload = [0x09, 0x16, 0x3D, 0xFD, 0x54, 0x00, 0x64, 0x05, 0x98, 0x37];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.model, SwitchBotModel::Meter);
    assert_eq!(reading.battery_percent, 100);
    assert!(close(reading.temperature_celsius.unwrap_or_default(), 24.5));
    assert!(close(reading.humidity_percent.unwrap_or_default(), 55.0));
    assert_eq!(reading.fahrenheit_display, Some(false));
    assert_eq!(reading.contact, None);
}

#[test]
fn switchbot_reads_a_subzero_meter() {
    // Sign bit clear, integer 5, tenths 5: -5.5 degrees.
    let payload = [0x09, 0x16, 0x3D, 0xFD, 0x54, 0x00, 0x32, 0x05, 0x05, 0x14];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert!(close(reading.temperature_celsius.unwrap_or_default(), -5.5));
    assert!(close(reading.humidity_percent.unwrap_or_default(), 20.0));
    assert_eq!(reading.battery_percent, 50);
}

#[test]
fn switchbot_prefers_the_manufacturer_record_for_a_meter_family_device() {
    // The indoor/outdoor example from the vendor documentation, with a placeholder address.
    let payload = [
        0x02, 0x01, 0x06, //
        0x06, 0x16, 0x3D, 0xFD, 0x77, 0x00, 0x64, //
        0x0F, 0xFF, 0x69, 0x09, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x36, 0x03, 0x02, 0x96, 0x37,
        0x00,
    ];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.model, SwitchBotModel::Outdoor);
    assert!(close(reading.temperature_celsius.unwrap_or_default(), 22.2));
    assert!(close(reading.humidity_percent.unwrap_or_default(), 55.0));
    assert_eq!(reading.battery_percent, 100);
}

#[test]
fn switchbot_reads_a_meter_pro_co2_concentration() {
    // Manufacturer record: address, two filler bytes, then the big-endian CO2 word at
    // offsets 13 and 14.
    let payload = [
        0x02, 0x01, 0x06, //
        0x06, 0x16, 0x3D, 0xFD, 0x35, 0x00, 0x64, //
        0x12, 0xFF, 0x69, 0x09, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x36, 0x03, 0x02, 0x96, 0x37,
        0x00, 0x00, 0x04, 0xD2,
    ];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.model, SwitchBotModel::MeterProCo2);
    assert_eq!(reading.co2_ppm, Some(1234));
    assert!(close(reading.temperature_celsius.unwrap_or_default(), 22.2));
}

#[test]
fn switchbot_reads_a_contact_sensor() {
    // Byte 1 bit 6 set (movement), battery 95, byte 3 hall state 1 (open).
    let payload = [
        0x0C, 0x16, 0x3D, 0xFD, 0x64, 0x40, 0x5F, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0C,
    ];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.model, SwitchBotModel::Contact);
    assert_eq!(reading.battery_percent, 95);
    assert_eq!(reading.motion, Some(true));
    assert_eq!(reading.contact, Some(ContactState::Open));
    assert_eq!(reading.temperature_celsius, None);
}

#[test]
fn switchbot_treats_a_door_left_open_as_open() {
    // Hall state 2 means the door stayed open past its timeout.
    let payload = [
        0x0C, 0x16, 0x3D, 0xFD, 0x64, 0x00, 0x5F, 0x04, 0x00, 0x00, 0x00, 0x00, 0x0C,
    ];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.contact, Some(ContactState::TimeoutNotClosed));
    assert_eq!(reading.motion, Some(false));

    let frame = DecodedFrame::SwitchBot(reading);
    let readings = readings_from_frame(&frame);
    assert!(readings.contains(&SensorReading::Contact { open: true }));
}

#[test]
fn switchbot_reads_a_motion_sensor() {
    let payload = [0x09, 0x16, 0x3D, 0xFD, 0x73, 0x40, 0x5A, 0x00, 0x00, 0x05];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.model, SwitchBotModel::Motion);
    assert_eq!(reading.battery_percent, 90);
    assert_eq!(reading.motion, Some(true));
    assert_eq!(reading.contact, None);
}

#[test]
fn switchbot_accepts_the_legacy_service_uuid() {
    let payload = [0x09, 0x16, 0x0D, 0x00, 0x54, 0x00, 0x64, 0x05, 0x98, 0x37];
    let reading = decode_switchbot(&payload).expect("decodes");
    assert_eq!(reading.model, SwitchBotModel::Meter);
    assert!(close(reading.temperature_celsius.unwrap_or_default(), 24.5));
    assert_eq!(SWITCHBOT_SERVICE_UUID, 0xFD3D);
}

#[test]
fn switchbot_refuses_an_encrypted_or_unknown_broadcast() {
    // Bit 7 of the device-type byte marks an encrypted broadcast.
    let encrypted = [0x09, 0x16, 0x3D, 0xFD, 0xD4, 0x00, 0x64, 0x05, 0x98, 0x37];
    assert_eq!(decode_switchbot(&encrypted), Err(SwitchBotError::Encrypted));

    // A curtain is a SwitchBot device this decoder does not read.
    let curtain = [0x09, 0x16, 0x3D, 0xFD, 0x63, 0x00, 0x64, 0x05, 0x98, 0x37];
    assert_eq!(
        decode_switchbot(&curtain),
        Err(SwitchBotError::UnknownModel(0x63))
    );

    assert_eq!(
        decode_switchbot(&[0x02, 0x01, 0x06]),
        Err(SwitchBotError::NotSwitchBot)
    );
    assert_eq!(
        decode_switchbot(&[0x04, 0x16, 0x3D, 0xFD, 0x54, 0x00]),
        Err(SwitchBotError::TooShort)
    );
}

// ---------------------------------------------------------------------------------------
// Xiaomi MiBeacon
// ---------------------------------------------------------------------------------------

#[test]
fn mibeacon_decodes_the_published_capture() {
    // A captured LYWSDCGQ frame: frame control 0x2050 (version 2, address and objects
    // included), product 0x01AA, counter 0xFE, address, then a combined temperature and
    // humidity object.
    let payload = [
        0x15, 0x16, 0x95, 0xFE, 0x50, 0x20, 0xAA, 0x01, 0xFE, 0x9B, 0xB8, 0xDD, 0xA8, 0x65, 0x4C,
        0x0D, 0x10, 0x04, 0xB2, 0x00, 0x75, 0x02,
    ];
    let frame = decode_mibeacon(&payload).expect("decodes");
    let MibeaconFrame::Plaintext {
        header,
        objects,
        truncated,
    } = frame
    else {
        panic!("expected a plaintext frame");
    };
    assert_eq!(header.frame_control, 0x2050);
    assert_eq!(header.product_id, 0x01AA);
    assert_eq!(header.frame_counter, 0xFE);
    assert_eq!(header.version, 2);
    assert!(!header.encrypted);
    assert!(header.mac_included);
    assert!(!header.capability_included);
    assert!(header.object_included);
    assert_eq!(
        header.mac,
        Some(MacAddress::new([0x9B, 0xB8, 0xDD, 0xA8, 0x65, 0x4C]))
    );
    assert!(!truncated);
    assert_eq!(objects.len(), 1);
    match objects[0] {
        MibeaconObject::TemperatureHumidity { celsius, percent } => {
            assert!(close(celsius, 17.8));
            assert!(close(percent, 62.9));
        }
        other => panic!("expected a combined reading, got {other:?}"),
    }
}

#[test]
fn mibeacon_decodes_every_object_it_publishes() {
    match decode_mibeacon_object(0x1004, &[0x1A, 0x01]) {
        Some(MibeaconObject::TemperatureCelsius(value)) => assert!(close(value, 28.2)),
        other => panic!("expected a temperature, got {other:?}"),
    }
    match decode_mibeacon_object(0x1006, &[0x5A, 0x01]) {
        Some(MibeaconObject::HumidityPercent(value)) => assert!(close(value, 34.6)),
        other => panic!("expected a humidity, got {other:?}"),
    }
    assert_eq!(
        decode_mibeacon_object(0x1007, &[0x10, 0x27, 0x00]),
        Some(MibeaconObject::IlluminanceLux(10_000))
    );
    assert_eq!(
        decode_mibeacon_object(0x1008, &[0x23]),
        Some(MibeaconObject::MoisturePercent(35))
    );
    assert_eq!(
        decode_mibeacon_object(0x100A, &[0x48]),
        Some(MibeaconObject::BatteryPercent(72))
    );
    assert_eq!(
        decode_mibeacon_object(0x1017, &[0x00, 0x00, 0x00, 0x00]),
        Some(MibeaconObject::Idle {
            detected: true,
            idle_seconds: 0
        })
    );
    assert_eq!(
        decode_mibeacon_object(0x1017, &[0x2C, 0x01, 0x00, 0x00]),
        Some(MibeaconObject::Idle {
            detected: false,
            idle_seconds: 300
        })
    );
    assert_eq!(
        decode_mibeacon_object(0x1019, &[0x00]),
        Some(MibeaconObject::Door(MibeaconDoorState::Open))
    );
    assert_eq!(
        decode_mibeacon_object(0x1019, &[0x01]),
        Some(MibeaconObject::Door(MibeaconDoorState::Closed))
    );
    assert_eq!(
        decode_mibeacon_object(0x000F, &[0x10, 0x27, 0x00]),
        Some(MibeaconObject::MotionWithLight {
            detected: true,
            lux: 10_000
        })
    );
    // A width that does not match the published one is not decoded.
    assert_eq!(decode_mibeacon_object(0x1004, &[0x1A]), None);
    assert_eq!(decode_mibeacon_object(0x1007, &[0x10, 0x27]), None);
    assert_eq!(decode_mibeacon_object(0x1FFF, &[0x00]), None);
}

#[test]
fn mibeacon_maps_a_door_object_onto_a_contact_reading() {
    // Frame control 0x2040: version 2, objects included, no address, no capability.
    let frame =
        decode_mibeacon_service_data(&[0x40, 0x20, 0xAA, 0x01, 0x07, 0x19, 0x10, 0x01, 0x02])
            .expect("decodes");
    let MibeaconFrame::Plaintext { objects, .. } = frame else {
        panic!("expected a plaintext frame");
    };
    assert_eq!(
        objects,
        vec![MibeaconObject::Door(MibeaconDoorState::TimeoutNotClosed)]
    );
    let readings = readings_from_frame(&DecodedFrame::Mibeacon(MibeaconFrame::Plaintext {
        header: wrath_adapter_ble::mibeacon::MibeaconHeader::from_frame_control(0x2040),
        objects,
        truncated: false,
    }));
    assert!(readings.contains(&SensorReading::Contact { open: true }));

    // An unrecognised door value produces no fact rather than a guessed one.
    let frame =
        decode_mibeacon_service_data(&[0x40, 0x20, 0xAA, 0x01, 0x07, 0x19, 0x10, 0x01, 0x09])
            .expect("decodes");
    let MibeaconFrame::Plaintext { objects, .. } = frame else {
        panic!("expected a plaintext frame");
    };
    let readings = readings_from_frame(&DecodedFrame::Mibeacon(MibeaconFrame::Plaintext {
        header: wrath_adapter_ble::mibeacon::MibeaconHeader::from_frame_control(0x2040),
        objects,
        truncated: false,
    }));
    assert!(readings.is_empty());
}

#[test]
fn mibeacon_skips_an_unknown_object_and_keeps_walking() {
    // A combined reading, then an identifier this decoder does not know, then a battery.
    let service_data = [
        0x40, 0x20, 0xAA, 0x01, 0x07, //
        0x0D, 0x10, 0x04, 0xB2, 0x00, 0x75, 0x02, //
        0xFF, 0x1F, 0x02, 0xAA, 0xBB, //
        0x0A, 0x10, 0x01, 0x48,
    ];
    let frame = decode_mibeacon_service_data(&service_data).expect("decodes");
    let MibeaconFrame::Plaintext {
        objects, truncated, ..
    } = frame
    else {
        panic!("expected a plaintext frame");
    };
    assert!(!truncated);
    assert_eq!(objects.len(), 2);
    match objects[0] {
        MibeaconObject::TemperatureHumidity { celsius, percent } => {
            assert!(close(celsius, 17.8));
            assert!(close(percent, 62.9));
        }
        other => panic!("expected a combined reading, got {other:?}"),
    }
    assert_eq!(objects[1], MibeaconObject::BatteryPercent(72));
}

#[test]
fn mibeacon_reports_a_truncated_object_list_without_losing_what_it_read() {
    // The last object declares four value bytes but only two remain.
    let service_data = [
        0x40, 0x20, 0xAA, 0x01, 0x07, //
        0x0A, 0x10, 0x01, 0x48, //
        0x0D, 0x10, 0x04, 0xB2, 0x00,
    ];
    let frame = decode_mibeacon_service_data(&service_data).expect("decodes");
    let MibeaconFrame::Plaintext {
        objects, truncated, ..
    } = frame
    else {
        panic!("expected a plaintext frame");
    };
    assert!(truncated);
    assert_eq!(objects, vec![MibeaconObject::BatteryPercent(72)]);
}

#[test]
fn mibeacon_frames_an_encrypted_advertisement_without_decrypting_it() {
    // Frame control 0x3008: version 3, encrypted, no address, no capability.
    let service_data = [0x08, 0x30, 0xAA, 0x01, 0x07, 0xDE, 0xAD, 0xBE, 0xEF];
    let frame = decode_mibeacon_service_data(&service_data).expect("frames");
    let MibeaconFrame::Encrypted { header } = frame else {
        panic!("expected an encrypted frame");
    };
    assert!(header.encrypted);
    assert_eq!(header.version, 3);
    assert_eq!(header.frame_counter, 7);
    assert!(
        readings_from_frame(&DecodedFrame::Mibeacon(MibeaconFrame::Encrypted { header }))
            .is_empty()
    );
}

#[test]
fn mibeacon_rejects_what_it_cannot_read() {
    assert_eq!(
        decode_mibeacon(&[0x02, 0x01, 0x06]),
        Err(MibeaconError::NotMibeacon)
    );
    assert_eq!(
        decode_mibeacon_service_data(&[0x50, 0x20, 0xAA]),
        Err(MibeaconError::TooShort)
    );
    // The frame-control word announces an address the frame does not carry.
    assert_eq!(
        decode_mibeacon_service_data(&[0x50, 0x20, 0xAA, 0x01, 0x07, 0x00]),
        Err(MibeaconError::TruncatedHeader)
    );
}

// ---------------------------------------------------------------------------------------
// Reducer
// ---------------------------------------------------------------------------------------

fn bthome_payload(objects: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x02, 0x01, 0x06];
    payload.push(u8::try_from(objects.len() + 4).unwrap_or(0));
    payload.push(0x16);
    payload.extend_from_slice(&[0xD2, 0xFC, 0x40]);
    payload.extend_from_slice(objects);
    payload
}

#[test]
fn a_first_advertisement_mounts_one_thing_per_capability_and_publishes_its_facts() {
    let mut reducer = BleReducer::new("/ble", true);
    let effects = reducer.reduce(BleInput::Advertisement(adv(&bthome_payload(&[
        0x02, 0xC4, 0x09, 0x03, 0xBF, 0x13, 0x01, 0x61,
    ]))));

    let mounts: Vec<&str> = effects
        .iter()
        .filter_map(|effect| match effect {
            BleEffect::MountThing { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        mounts,
        vec![
            "/ble/ble-5448e68f80a5/temperature",
            "/ble/ble-5448e68f80a5/humidity",
            "/ble/ble-5448e68f80a5/battery",
        ]
    );

    let facts: Vec<&BleFact> = effects
        .iter()
        .filter_map(|effect| match effect {
            BleEffect::EmitFact { fact, .. } => Some(fact),
            _ => None,
        })
        .collect();
    assert_eq!(facts.len(), 3);
    match facts[0] {
        BleFact::Temperature(reading) => assert!(close(reading.celsius, 25.0)),
        other => panic!("expected a temperature, got {other:?}"),
    }
    match facts[1] {
        BleFact::Humidity(reading) => assert!(close(reading.percent, 50.55)),
        other => panic!("expected a humidity, got {other:?}"),
    }
    match facts[2] {
        BleFact::Battery(reading) => {
            assert!(close(reading.level, 97.0));
            assert!(!reading.low);
        }
        other => panic!("expected a battery, got {other:?}"),
    }
}

#[test]
fn an_unchanged_reading_is_not_published_again() {
    let mut reducer = BleReducer::new("/ble", true);
    let payload = bthome_payload(&[0x02, 0xC4, 0x09]);
    assert!(!reducer
        .reduce(BleInput::Advertisement(adv(&payload)))
        .is_empty());
    assert!(
        reducer
            .reduce(BleInput::Advertisement(adv(&payload)))
            .is_empty(),
        "the same reading twice publishes nothing the second time"
    );
    // A changed reading is published.
    let changed = bthome_payload(&[0x02, 0xC8, 0x09]);
    let effects = reducer.reduce(BleInput::Advertisement(adv(&changed)));
    assert_eq!(effects.len(), 1);
    assert!(matches!(effects[0], BleEffect::EmitFact { .. }));
}

#[test]
fn a_repeated_bthome_packet_id_is_dropped_as_a_retransmission() {
    let mut reducer = BleReducer::new("/ble", true);
    let payload = bthome_payload(&[0x00, 0x09, 0x02, 0xC4, 0x09]);
    assert!(!reducer
        .reduce(BleInput::Advertisement(adv(&payload)))
        .is_empty());
    assert_eq!(reducer.state().dropped_retransmissions(), 0);

    // The same packet id with different data is still a retransmission of the same
    // measurement, and is dropped.
    let repeated = bthome_payload(&[0x00, 0x09, 0x02, 0xC8, 0x09]);
    assert!(reducer
        .reduce(BleInput::Advertisement(adv(&repeated)))
        .is_empty());
    assert_eq!(reducer.state().dropped_retransmissions(), 1);

    // A new packet id is a new measurement.
    let next = bthome_payload(&[0x00, 0x0A, 0x02, 0xC8, 0x09]);
    assert!(!reducer
        .reduce(BleInput::Advertisement(adv(&next)))
        .is_empty());
}

#[test]
fn retransmission_deduplication_can_be_switched_off() {
    let mut reducer = BleReducer::new("/ble", false);
    let payload = bthome_payload(&[0x00, 0x09, 0x02, 0xC4, 0x09]);
    reducer.reduce(BleInput::Advertisement(adv(&payload)));
    let repeated = bthome_payload(&[0x00, 0x09, 0x02, 0xC8, 0x09]);
    let effects = reducer.reduce(BleInput::Advertisement(adv(&repeated)));
    assert_eq!(effects.len(), 1);
    assert_eq!(reducer.state().dropped_retransmissions(), 0);
}

#[test]
fn a_repeated_mibeacon_frame_counter_is_dropped() {
    let payload = [
        0x15, 0x16, 0x95, 0xFE, 0x50, 0x20, 0xAA, 0x01, 0xFE, 0x9B, 0xB8, 0xDD, 0xA8, 0x65, 0x4C,
        0x0D, 0x10, 0x04, 0xB2, 0x00, 0x75, 0x02,
    ];
    let mut reducer = BleReducer::new("/ble", true);
    assert!(!reducer
        .reduce(BleInput::Advertisement(adv(&payload)))
        .is_empty());
    assert!(reducer
        .reduce(BleInput::Advertisement(adv(&payload)))
        .is_empty());
    assert_eq!(reducer.state().dropped_retransmissions(), 1);
}

#[test]
fn a_repeated_ruuvi_measurement_sequence_is_dropped() {
    let record = [
        0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0x00, 0x04, 0xFF, 0xFC, 0x04, 0x0C, 0xAC, 0x36,
        0x42, 0x00, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let payload = ruuvi_advertisement(&record);
    let mut reducer = BleReducer::new("/ble", true);
    assert!(!reducer
        .reduce(BleInput::Advertisement(adv(&payload)))
        .is_empty());
    assert!(reducer
        .reduce(BleInput::Advertisement(adv(&payload)))
        .is_empty());
    assert_eq!(reducer.state().dropped_retransmissions(), 1);
}

#[test]
fn a_device_path_is_allocated_once_and_never_moves() {
    let mut reducer = BleReducer::new("/ble", true);
    // The first advertisement carries no local name, so the address becomes the slug.
    reducer.reduce(BleInput::Advertisement(adv(&bthome_payload(&[
        0x02, 0xC4, 0x09,
    ]))));
    let first = reducer
        .state()
        .path_for(&MAC)
        .map(str::to_string)
        .expect("a path exists");
    assert_eq!(first, "/ble/ble-5448e68f80a5");

    // A later advertisement that does carry a name does not move the device.
    let mut named = vec![0x02, 0x01, 0x06];
    named.extend_from_slice(&[0x0F, 0x09]);
    named.extend_from_slice(b"Kitchen Sensor");
    named.extend_from_slice(&[0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC8, 0x09]);
    reducer.reduce(BleInput::Advertisement(adv(&named)));
    assert_eq!(
        reducer.state().path_for(&MAC).map(str::to_string),
        Some(first)
    );
}

#[test]
fn two_devices_with_the_same_name_get_distinct_paths() {
    let mut reducer = BleReducer::new("/ble", true);
    for last in [0xA5u8, 0xA6u8] {
        let mut payload = vec![0x02, 0x01, 0x06];
        payload.extend_from_slice(&[0x0F, 0x09]);
        payload.extend_from_slice(b"Kitchen Sensor");
        payload.extend_from_slice(&[0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09]);
        let mac = MacAddress::new([0x54, 0x48, 0xE6, 0x8F, 0x80, last]);
        reducer.reduce(BleInput::Advertisement(RawAdvertisement::new(
            mac, None, payload,
        )));
    }
    let mut paths: Vec<String> = reducer.state().device_paths().keys().cloned().collect();
    paths.sort();
    assert_eq!(paths, vec!["/ble/kitchen-sensor", "/ble/kitchen-sensor-2"]);
}

#[test]
fn a_second_button_owns_its_own_thing() {
    let mut reducer = BleReducer::new("/ble", true);
    // "no event for the first button, press for the second".
    let effects = reducer.reduce(BleInput::Advertisement(adv(&bthome_payload(&[
        0x3A, 0x00, 0x3A, 0x01,
    ]))));
    let mounts: Vec<&str> = effects
        .iter()
        .filter_map(|effect| match effect {
            BleEffect::MountThing { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(mounts, vec!["/ble/ble-5448e68f80a5/button-2"]);
    let facts: Vec<&BleFact> = effects
        .iter()
        .filter_map(|effect| match effect {
            BleEffect::EmitFact { fact, .. } => Some(fact),
            _ => None,
        })
        .collect();
    match facts[0] {
        BleFact::Button(press) => assert_eq!(press.action, "press"),
        other => panic!("expected a button press, got {other:?}"),
    }

    // With no retransmission token, another press is a new event.
    let repeated = reducer.reduce(BleInput::Advertisement(adv(&bthome_payload(&[
        0x3A, 0x00, 0x3A, 0x01,
    ]))));
    assert!(matches!(
        repeated.as_slice(),
        [BleEffect::EmitFact {
            fact: BleFact::Button(_),
            ..
        }]
    ));
}

#[test]
fn button_presses_repeat_across_packets_but_sensor_values_and_retransmissions_do_not() {
    let mut reducer = BleReducer::new("/ble", true);
    let packet = |id| {
        BleInput::Advertisement(adv(&bthome_payload(&[
            0x00, id, 0x02, 0xC4, 0x09, 0x3A, 0x01,
        ])))
    };
    let first = reducer.reduce(packet(1));
    assert_eq!(
        first
            .iter()
            .filter(|e| matches!(e, BleEffect::EmitFact { .. }))
            .count(),
        2
    );
    assert!(reducer.reduce(packet(1)).is_empty());
    let second = reducer.reduce(packet(2));
    assert!(matches!(second.as_slice(), [BleEffect::EmitFact {
        fact: BleFact::Button(press), ..
    }] if press.action == "press"));
}

#[test]
fn a_forgotten_path_is_mounted_again_on_the_next_reading() {
    let payload = bthome_payload(&[0x02, 0xC4, 0x09]);
    let path = "/ble/ble-5448e68f80a5/temperature".to_string();

    let mut reducer = BleReducer::new("/ble", true);
    reducer.reduce(BleInput::Advertisement(adv(&payload)));

    // Forgetting performs no effect of its own: it only stops the reducer believing the Thing
    // is mounted.
    let (state, effects) = reduce(reducer.state(), BleInput::Forget { path: path.clone() });
    assert!(effects.is_empty());

    let mut forgotten = BleReducer::new("/ble", true);
    forgotten.reduce(BleInput::Advertisement(adv(&payload)));
    forgotten.reduce(BleInput::Forget { path });
    let effects = forgotten.reduce(BleInput::Advertisement(adv(&payload)));
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, BleEffect::MountThing { .. })),
        "a forgotten path is mounted again"
    );
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, BleEffect::EmitFact { .. })),
        "and its fact is published again"
    );
    let _ = state;
}

#[test]
fn readings_are_clamped_into_their_schema_before_they_become_facts() {
    // Humidity 0x03 with 0xFFFF is 655.35 percent, which the schema does not allow.
    let readings = readings_from_frame(&DecodedFrame::Bthome(
        decode_bthome_service_data(&[0x40, 0x03, 0xFF, 0xFF]).expect("decodes"),
    ));
    let facts = facts_from_readings(&readings);
    match &facts[0].fact {
        BleFact::Humidity(reading) => assert!(close(reading.percent, 100.0)),
        other => panic!("expected a humidity, got {other:?}"),
    }

    // Battery 0x01 with 0xFF is 255 percent; the schema caps it at 100.
    let readings = readings_from_frame(&DecodedFrame::Bthome(
        decode_bthome_service_data(&[0x40, 0x01, 0xFF]).expect("decodes"),
    ));
    let facts = facts_from_readings(&readings);
    match &facts[0].fact {
        BleFact::Battery(reading) => {
            assert!(close(reading.level, 100.0));
            assert!(!reading.low);
        }
        other => panic!("expected a battery, got {other:?}"),
    }
}

#[test]
fn a_battery_low_flag_wins_over_the_level_threshold() {
    // Level 100 would not be low by threshold, but the device says it is.
    let readings = readings_from_frame(&DecodedFrame::Bthome(
        decode_bthome_service_data(&[0x40, 0x01, 0x64, 0x15, 0x01]).expect("decodes"),
    ));
    let facts = facts_from_readings(&readings);
    match &facts[0].fact {
        BleFact::Battery(reading) => {
            assert!(close(reading.level, 100.0));
            assert!(reading.low);
        }
        other => panic!("expected a battery, got {other:?}"),
    }

    // Without a flag, the threshold decides.
    let readings = vec![SensorReading::Battery {
        percent: 20,
        low: None,
    }];
    let facts = facts_from_readings(&readings);
    match &facts[0].fact {
        BleFact::Battery(reading) => {
            assert!(close(reading.level, 20.0));
            assert!(reading.low);
            assert!(close(LOW_BATTERY_PERCENT, 20.0));
        }
        other => panic!("expected a battery, got {other:?}"),
    }
}

#[test]
fn a_battery_low_flag_alone_publishes_nothing() {
    // `battery@1` requires a level, and a flag alone is not one.
    let readings = readings_from_frame(&DecodedFrame::Bthome(
        decode_bthome_service_data(&[0x40, 0x15, 0x01]).expect("decodes"),
    ));
    assert!(facts_from_readings(&readings).is_empty());
}

#[test]
fn ruuvi_pressure_is_converted_to_hectopascals_and_voltage_is_not_a_percentage() {
    let record = [
        0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0x00, 0x04, 0xFF, 0xFC, 0x04, 0x0C, 0xAC, 0x36,
        0x42, 0x00, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let frame = DecodedFrame::Ruuvi(decode_ruuvi_rawv2(&record).expect("decodes"));
    let readings = readings_from_frame(&frame);
    assert!(readings.iter().any(|reading| matches!(
        reading,
        SensorReading::Pressure { hectopascal } if close(*hectopascal, 1000.44)
    )));
    assert!(readings.contains(&SensorReading::BatteryVoltage { millivolts: 2977 }));

    let facts = facts_from_readings(&readings);
    let schemas: Vec<BleSchema> = facts.iter().map(|fact| fact.schema).collect();
    assert_eq!(
        schemas,
        vec![
            BleSchema::Temperature,
            BleSchema::Humidity,
            BleSchema::Pressure
        ]
    );
}

#[test]
fn an_encrypted_frame_tracks_the_device_but_publishes_nothing() {
    let service_data = [
        0x41, 0xE4, 0x45, 0xF3, 0xC9, 0x96, 0x2B, 0x33, 0x22, 0x11, 0x00, 0x6C, 0x7C, 0x45, 0x19,
    ];
    let mut payload = vec![0x02, 0x01, 0x06];
    payload.push(u8::try_from(service_data.len() + 3).unwrap_or(0));
    payload.push(0x16);
    payload.extend_from_slice(&[0xD2, 0xFC]);
    payload.extend_from_slice(&service_data);

    let mut reducer = BleReducer::new("/ble", true);
    let effects = reducer.reduce(BleInput::Advertisement(adv(&payload)));
    assert!(
        effects.is_empty(),
        "nothing may be published from ciphertext"
    );
    let device = reducer.state().device(&MAC).expect("the device is tracked");
    assert_eq!(device.protocol, Some(BleProtocol::Bthome));
    assert!(device.path.is_some());
    assert!(reducer.state().capability_paths().is_empty());
}

#[test]
fn a_payload_no_format_claims_is_counted_and_dropped() {
    let mut reducer = BleReducer::new("/ble", true);
    let effects = reducer.reduce(BleInput::Advertisement(adv(&[0x02, 0x01, 0x06])));
    assert!(effects.is_empty());
    assert_eq!(reducer.state().dropped_undecodable(), 1);
    assert!(reducer.state().devices().is_empty());
}

#[test]
fn slugify_keeps_only_safe_characters() {
    assert_eq!(slugify_segment("Kitchen Sensor"), "kitchen-sensor");
    assert_eq!(slugify_segment("  Desk/Light #2  "), "desk-light-2");
    assert_eq!(slugify_segment("../../etc/passwd"), "etc-passwd");
    assert_eq!(slugify_segment(".."), "ble");
    assert_eq!(slugify_segment(""), "ble");
    assert_eq!(slugify_segment("\u{1F4A1}"), "ble");
    assert!(slugify_segment(&"x".repeat(500)).len() <= MAX_SLUG_CHARS);
}

#[test]
fn a_bus_payload_becomes_an_advertisement_only_when_it_is_well_formed() {
    let good = BleAdvertisementPayload {
        address: "5448E68F80A5".to_string(),
        payload_hex: "0201060716d2fc4002c409".to_string(),
        rssi: Some(-60),
        source: Some("esphome-proxy".to_string()),
    };
    let advertisement = advertisement_from_bus_payload(&good).expect("converts");
    assert_eq!(advertisement.mac, MAC);
    assert_eq!(advertisement.rssi, Some(-60));
    assert_eq!(
        advertisement.payload,
        vec![0x02, 0x01, 0x06, 0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09]
    );

    for bad in [
        BleAdvertisementPayload {
            address: "not-an-address".to_string(),
            ..good.clone()
        },
        BleAdvertisementPayload {
            payload_hex: "020".to_string(),
            ..good.clone()
        },
        BleAdvertisementPayload {
            payload_hex: "zz".to_string(),
            ..good.clone()
        },
        BleAdvertisementPayload {
            source: Some("s".repeat(1_000)),
            ..good.clone()
        },
    ] {
        assert!(
            advertisement_from_bus_payload(&bad).is_none(),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn a_json_bus_payload_round_trips_through_the_source_conversion() {
    let value = serde_json::json!({
        "address": "54:48:E6:8F:80:A5",
        "payload_hex": "0201060716d2fc4002c409",
        "rssi": -60,
        "source": "esphome-proxy"
    });
    let advertisement =
        wrath_adapter_ble::source::advertisement_from_json(&value).expect("converts");
    assert_eq!(advertisement.mac, MAC);
    assert_eq!(advertisement.rssi, Some(-60));
    assert_eq!(advertisement.payload.len(), 11);

    assert!(
        wrath_adapter_ble::source::advertisement_from_json(&serde_json::json!({
            "address": "5448E68F80A5"
        }))
        .is_none()
    );
}

// ---------------------------------------------------------------------------------------
// Schema descriptors
// ---------------------------------------------------------------------------------------

#[test]
fn motion_descriptor_is_byte_identical_to_the_camera_adapters() {
    assert_eq!(
        motion_schema(),
        wrath_adapter_camera::schemas::motion_schema(),
        "motion@1 must match the descriptor the camera Adapter registers"
    );
}

#[test]
fn rebuilt_descriptors_match_the_canonical_copies_exactly() {
    assert_eq!(
        contact_schema(),
        wrath_adapter_sdk::schemas::contact_schema(),
        "contact@1 is the one shared definition"
    );

    assert_eq!(
        battery_schema(),
        wrath_adapter_sdk::schemas::battery_schema(),
        "battery@1 is the one shared definition"
    );
    assert_eq!(
        illuminance_schema(),
        wrath_adapter_sdk::schemas::illuminance_schema(),
        "illuminance@1 is the one shared definition"
    );

    assert_eq!(
        button_schema(),
        wrath_adapter_sdk::schemas::button_schema(),
        "button@1 is the one shared definition"
    );
    assert!(!button_schema().retained);

    assert_eq!(
        co2_schema().json_schema,
        serde_json::json!({
            "type": "object",
            "properties": {
                "detected": { "type": "boolean" },
                "level": { "type": "number", "minimum": 0.0 },
                "peak_level": { "type": "number", "minimum": 0.0 }
            }
        })
    );
    assert_eq!(
        co2_schema().description,
        "Normalized carbon-dioxide detection and concentration reading"
    );
}

#[test]
fn temperature_and_humidity_descriptors_come_from_the_sdk() {
    assert_eq!(
        wrath_adapter_ble::schemas::temperature_schema(),
        wrath_adapter_sdk::schemas::temperature_schema()
    );
    assert_eq!(
        wrath_adapter_ble::schemas::humidity_schema(),
        wrath_adapter_sdk::schemas::humidity_schema()
    );
}

#[test]
fn owned_descriptors_are_what_this_adapter_says_they_are() {
    assert!(pressure_schema().retained);
    assert!(!pressure_schema().ephemeral);
    let advertisement = ble_advertisement_schema();
    assert!(!advertisement.retained);
    assert!(advertisement.ephemeral);
}

#[test]
fn a_dedup_token_is_read_from_the_frame_it_belongs_to() {
    let frame =
        decode_advertisement(&bthome_payload(&[0x00, 0x09, 0x02, 0xC4, 0x09])).expect("decodes");
    assert_eq!(
        wrath_adapter_ble::pure_codec::dedup_token(&frame),
        Some(DedupToken::BthomePacketId(9))
    );

    let frame = decode_advertisement(&bthome_payload(&[0x02, 0xC4, 0x09])).expect("decodes");
    assert_eq!(wrath_adapter_ble::pure_codec::dedup_token(&frame), None);

    let record = [
        0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0x00, 0x04, 0xFF, 0xFC, 0x04, 0x0C, 0xAC, 0x36,
        0x42, 0x00, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let frame = decode_advertisement(&ruuvi_advertisement(&record)).expect("decodes");
    assert_eq!(
        wrath_adapter_ble::pure_codec::dedup_token(&frame),
        Some(DedupToken::RuuviSequence(205))
    );
}
