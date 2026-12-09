//! ZCL framing, data types, global commands and the core cluster codecs.

use totem_zigbee::ids::{AttributeId, ClusterId, CommandId};
use totem_zigbee::zcl::clusters::{
    self, decode_attribute, Attribute, BasicAttribute, Centidegrees, ClusterCommand,
    ClusterNotification, ColorAttribute, ColorCommand, ColorXy, DoorLockAttribute, DoorLockCommand,
    identify_command, trigger_effect_command, EnrollResponseCode, Hue, HueDirection, IasReading,
    IasZoneAttribute, IasZoneCommand, IdentifyCommand,
    Illuminance, Level, LevelCommand, LockOperation, LockState, Mireds, MoveMode,
    OccupancyAttribute, OnOffCommand, Percent, PinCode, PowerAttribute, Saturation, SetpointMode,
    SystemMode, ThermostatAttribute, ThermostatCommand, TransitionTime, WindowCoveringAttribute,
    WindowCoveringCommand, ZoneStatus, ZoneType,
};
use totem_zigbee::zcl::{
    AttributeRecord, CharString, ConfigureReportingStatus, FrameType, GlobalCommand,
    ReadAttributeResult, ReportingConfig, WriteAttributeStatus, ZclDataType, ZclDirection,
    ZclError, ZclFrame, ZclHeader, ZclStatus, ZclValue,
};

fn attr(id: u16, value: ZclValue) -> AttributeRecord {
    AttributeRecord {
        id: AttributeId::new(id),
        value,
    }
}

#[test]
fn header_round_trips_with_and_without_a_manufacturer_code() {
    let frame = ZclFrame {
        header: ZclHeader {
            frame_type: FrameType::ClusterSpecific,
            manufacturer_code: Some(0x115F),
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 0x42,
            command: CommandId::new(0x0A),
        },
        payload: vec![1, 2],
    };
    let bytes = frame.encode();
    assert_eq!(bytes, vec![0x1D, 0x5F, 0x11, 0x42, 0x0A, 1, 2]);
    assert_eq!(ZclFrame::decode(&bytes).unwrap(), frame);

    let plain = ZclFrame::decode(&[0x01, 0x07, 0x01]).unwrap();
    assert_eq!(plain.header.frame_type, FrameType::ClusterSpecific);
    assert_eq!(plain.header.manufacturer_code, None);
    assert_eq!(plain.header.direction, ZclDirection::ClientToServer);
    assert_eq!(plain.payload, Vec::<u8>::new());
}

#[test]
fn reserved_frame_control_bits_and_short_headers_are_refused() {
    assert_eq!(
        ZclFrame::decode(&[0x02, 0, 0]),
        Err(ZclError::ReservedFrameControl(0x02))
    );
    assert_eq!(
        ZclFrame::decode(&[0x20, 0, 0]),
        Err(ZclError::ReservedFrameControl(0x20))
    );
    assert_eq!(
        ZclFrame::decode(&[0x00, 0]),
        Err(ZclError::Truncated("ZCL header"))
    );
    assert_eq!(
        ZclFrame::decode(&[0x04, 0x5F, 0x11, 0]),
        Err(ZclError::Truncated("ZCL header"))
    );
}

#[test]
fn report_attributes_decodes_every_supported_type() {
    let payload = vec![
        0x00, 0x00, 0x10, 0x01, // bool true
        0x01, 0x00, 0x18, 0x05, // bitmap8
        0x02, 0x00, 0x19, 0x34, 0x12, // bitmap16
        0x03, 0x00, 0x20, 0xFE, // uint8
        0x04, 0x00, 0x21, 0x34, 0x12, // uint16
        0x05, 0x00, 0x23, 0x78, 0x56, 0x34, 0x12, // uint32
        0x06, 0x00, 0x28, 0xFF, // int8 -1
        0x07, 0x00, 0x29, 0x66, 0x08, // int16 2150
        0x08, 0x00, 0x2B, 0xFE, 0xFF, 0xFF, 0xFF, // int32 -2
        0x09, 0x00, 0x30, 0x02, // enum8
        0x0A, 0x00, 0x31, 0x15, 0x00, // enum16
        0x0B, 0x00, 0x41, 0x02, 0xAA, 0xBB, // octet string
        0x0C, 0x00, 0x42, 0x04, b'I', b'K', b'E', b'A', // char string
        0x0D, 0x00, 0x42, 0xFF, // char string non-value
        0x0E, 0x00, 0xF0, 1, 2, 3, 4, 5, 6, 7, 8, // ieee
    ];
    let cmd = GlobalCommand::decode(CommandId::new(0x0A), &payload).unwrap();
    let GlobalCommand::ReportAttributes(records) = &cmd else {
        panic!("{cmd:?}")
    };
    let values: Vec<_> = records.iter().map(|r| r.value.clone()).collect();
    assert_eq!(
        values,
        vec![
            ZclValue::Bool(Some(true)),
            ZclValue::Bitmap8(5),
            ZclValue::Bitmap16(0x1234),
            ZclValue::Uint8(0xFE),
            ZclValue::Uint16(0x1234),
            ZclValue::Uint32(0x1234_5678),
            ZclValue::Int8(-1),
            ZclValue::Int16(2150),
            ZclValue::Int32(-2),
            ZclValue::Enum8(2),
            ZclValue::Enum16(0x15),
            ZclValue::OctetString(Some(
                totem_zigbee::zcl::OctetString::new(vec![0xAA, 0xBB]).unwrap()
            )),
            ZclValue::CharString(Some(CharString::new("IKEA".into()).unwrap())),
            ZclValue::CharString(None),
            ZclValue::IeeeAddress(0x0807_0605_0403_0201),
        ]
    );
    assert_eq!(cmd.encode_payload().unwrap(), payload);
}

#[test]
fn malformed_values_fail_cleanly() {
    let decode = |p: &[u8]| GlobalCommand::decode(CommandId::new(0x0A), p);
    assert_eq!(
        decode(&[0x00, 0x00, 0x10, 0x02]),
        Err(ZclError::BadBool(0x02))
    );
    assert_eq!(
        decode(&[0x00, 0x00, 0x48, 0x00]),
        Err(ZclError::UnsupportedType(0x48))
    );
    assert_eq!(
        decode(&[0x00, 0x00, 0x21, 0x01]),
        Err(ZclError::Truncated("ZCL value"))
    );
    assert_eq!(
        decode(&[0x00, 0x00, 0x42, 0x05, b'a']),
        Err(ZclError::Truncated("ZCL value"))
    );
    assert_eq!(
        decode(&[0x00, 0x00, 0x42, 0x02, 0xC3, 0x28]),
        Err(ZclError::InvalidUtf8)
    );
    assert_eq!(decode(&[]), Err(ZclError::Empty("Report Attributes")));
    assert_eq!(
        GlobalCommand::decode(CommandId::new(0x0B), &[0x01, 0x00, 0x00]),
        Err(ZclError::TrailingBytes {
            what: "global command",
            extra: 1
        })
    );
    let too_many: Vec<u8> = (0..65u16).flat_map(|i| i.to_le_bytes()).collect();
    assert_eq!(
        GlobalCommand::decode(CommandId::new(0x00), &too_many),
        Err(ZclError::TooMany("Read Attributes"))
    );
    assert!(CharString::new("x".repeat(255)).is_err());
}

#[test]
fn read_write_configure_and_default_response_round_trip() {
    let commands = vec![
        GlobalCommand::ReadAttributes(vec![AttributeId::new(4), AttributeId::new(5)]),
        GlobalCommand::ReadAttributesResponse(vec![
            ReadAttributeResult::Value(attr(
                0x0005,
                ZclValue::CharString(Some(CharString::new("TRADFRI bulb".into()).unwrap())),
            )),
            ReadAttributeResult::Failed {
                id: AttributeId::new(0x4000),
                status: ZclStatus::UNSUPPORTED_ATTRIBUTE,
            },
        ]),
        GlobalCommand::WriteAttributes(vec![attr(0x0012, ZclValue::Int16(2100))]),
        GlobalCommand::WriteAttributesResponse(vec![WriteAttributeStatus {
            status: ZclStatus::SUCCESS,
            id: None,
        }]),
        GlobalCommand::WriteAttributesResponse(vec![WriteAttributeStatus {
            status: ZclStatus::READ_ONLY,
            id: Some(AttributeId::new(0x0000)),
        }]),
        GlobalCommand::ConfigureReporting(vec![
            ReportingConfig::Send {
                id: AttributeId::new(0x0000),
                data_type: ZclDataType::Int16,
                min_interval: 30,
                max_interval: 600,
                reportable_change: Some(ZclValue::Int16(10)),
            },
            ReportingConfig::Send {
                id: AttributeId::new(0x0000),
                data_type: ZclDataType::Bool,
                min_interval: 0,
                max_interval: 300,
                reportable_change: None,
            },
            ReportingConfig::Expect {
                id: AttributeId::new(0x0000),
                timeout: 900,
            },
        ]),
        GlobalCommand::ConfigureReportingResponse(vec![ConfigureReportingStatus {
            status: ZclStatus::SUCCESS,
            attribute: None,
        }]),
        GlobalCommand::DefaultResponse {
            command: CommandId::new(0x01),
            status: ZclStatus::SUCCESS,
        },
    ];
    for cmd in commands {
        let frame = ZclFrame::global(9, ZclDirection::ClientToServer, &cmd).unwrap();
        let decoded = ZclFrame::decode(&frame.encode()).unwrap();
        assert_eq!(decoded.global_command().unwrap(), cmd);
    }
    let bad = GlobalCommand::ConfigureReporting(vec![ReportingConfig::Send {
        id: AttributeId::new(0),
        data_type: ZclDataType::Int16,
        min_interval: 1,
        max_interval: 2,
        reportable_change: Some(ZclValue::Uint8(1)),
    }]);
    assert_eq!(
        bad.encode_payload(),
        Err(ZclError::TypeMismatch {
            expected: 0x29,
            found: 0x20
        })
    );
    assert!(GlobalCommand::ReadAttributes(vec![])
        .encode_payload()
        .is_err());
}

#[test]
fn value_newtypes_enforce_their_ranges() {
    assert!(Level::new(255).is_err());
    assert!(Hue::new(255).is_err());
    assert!(Saturation::new(255).is_err());
    assert!(Percent::new(101).is_err());
    assert!(ColorXy::new(0xFF00, 0).is_err());
    assert!(Mireds::new(0).is_err());
    assert!(Mireds::new(0xFF00).is_err());
    assert_eq!(Mireds::new(370).unwrap().kelvin(), 2702);
    assert!(Centidegrees::new(-27316).is_err());
    assert!(PinCode::new(vec![]).is_err());
    assert!(PinCode::new(vec![b'1'; 17]).is_err());
    let pin = PinCode::new(b"4321".to_vec()).unwrap();
    assert_eq!(format!("{pin:?}"), "PinCode(<redacted>)");
    assert!((Illuminance::new(1).unwrap().lux() - 1.0).abs() < 1e-9);
    assert!((Illuminance::new(10_001).unwrap().lux() - 10.0).abs() < 1e-9);
    assert_eq!(Illuminance::new(0).unwrap().lux(), 0.0);
    assert!(Illuminance::new(0xFFFF).is_err());
}

fn roundtrip(cmd: ClusterCommand, expect_id: u8, expect_payload: &[u8]) {
    assert_eq!(cmd.command_id().get(), expect_id, "{cmd:?}");
    let frame = cmd.to_frame(0x10);
    assert_eq!(frame.payload, expect_payload, "{cmd:?}");
    let decoded = ZclFrame::decode(&frame.encode()).unwrap();
    assert_eq!(decoded.header.frame_type, FrameType::ClusterSpecific);
    let back =
        ClusterCommand::decode(cmd.cluster(), decoded.header.command, &decoded.payload).unwrap();
    assert_eq!(back, cmd);
}

#[test]
fn on_off_and_level_commands_round_trip() {
    roundtrip(ClusterCommand::OnOff(OnOffCommand::Off), 0x00, &[]);
    roundtrip(ClusterCommand::OnOff(OnOffCommand::On), 0x01, &[]);
    roundtrip(ClusterCommand::OnOff(OnOffCommand::Toggle), 0x02, &[]);
    roundtrip(
        ClusterCommand::Level(LevelCommand::MoveToLevel {
            level: Level::new(128).unwrap(),
            transition: TransitionTime(10),
            with_on_off: true,
        }),
        0x04,
        &[128, 10, 0],
    );
    roundtrip(
        ClusterCommand::Level(LevelCommand::Move {
            mode: MoveMode::Down,
            rate: 50,
            with_on_off: false,
        }),
        0x01,
        &[1, 50],
    );
    roundtrip(
        ClusterCommand::Level(LevelCommand::Step {
            mode: MoveMode::Up,
            step: 20,
            transition: TransitionTime(5),
            with_on_off: false,
        }),
        0x02,
        &[0, 20, 5, 0],
    );
    roundtrip(
        ClusterCommand::Level(LevelCommand::Stop { with_on_off: true }),
        0x07,
        &[],
    );
    // ZCL 6 option bytes are tolerated on decode.
    assert!(ClusterCommand::decode(
        clusters::LEVEL_CONTROL,
        CommandId::new(0),
        &[128, 10, 0, 0, 0]
    )
    .is_ok());
    assert!(
        ClusterCommand::decode(clusters::LEVEL_CONTROL, CommandId::new(0), &[255, 10, 0]).is_err()
    );
    assert!(ClusterCommand::decode(clusters::LEVEL_CONTROL, CommandId::new(0x08), &[]).is_err());
}

#[test]
fn color_commands_round_trip() {
    roundtrip(
        ClusterCommand::Color(ColorCommand::MoveToHue {
            hue: Hue::new(200).unwrap(),
            direction: HueDirection::Shortest,
            transition: TransitionTime(3),
        }),
        0x00,
        &[200, 0, 3, 0],
    );
    roundtrip(
        ClusterCommand::Color(ColorCommand::MoveToSaturation {
            saturation: Saturation::new(254).unwrap(),
            transition: TransitionTime(0),
        }),
        0x03,
        &[254, 0, 0],
    );
    roundtrip(
        ClusterCommand::Color(ColorCommand::MoveToHueAndSaturation {
            hue: Hue::new(10).unwrap(),
            saturation: Saturation::new(20).unwrap(),
            transition: TransitionTime(1),
        }),
        0x06,
        &[10, 20, 1, 0],
    );
    roundtrip(
        ClusterCommand::Color(ColorCommand::MoveToColor {
            xy: ColorXy::new(0x5000, 0x4000).unwrap(),
            transition: TransitionTime(2),
        }),
        0x07,
        &[0x00, 0x50, 0x00, 0x40, 2, 0],
    );
    roundtrip(
        ClusterCommand::Color(ColorCommand::MoveToColorTemperature {
            mireds: Mireds::new(370).unwrap(),
            transition: TransitionTime(4),
        }),
        0x0A,
        &[0x72, 0x01, 4, 0],
    );
}

#[test]
fn door_lock_window_covering_thermostat_and_ias_commands_round_trip() {
    roundtrip(
        ClusterCommand::DoorLock(DoorLockCommand::Lock(None)),
        0x00,
        &[],
    );
    roundtrip(
        ClusterCommand::DoorLock(DoorLockCommand::Unlock(Some(
            PinCode::new(b"1234".to_vec()).unwrap(),
        ))),
        0x01,
        &[4, b'1', b'2', b'3', b'4'],
    );
    let unlock = ClusterCommand::DoorLock(DoorLockCommand::Unlock(Some(
        PinCode::new(b"1234".to_vec()).unwrap(),
    )));
    assert!(!format!("{unlock:?}").contains("1234"));

    roundtrip(
        ClusterCommand::WindowCovering(WindowCoveringCommand::UpOpen),
        0x00,
        &[],
    );
    roundtrip(
        ClusterCommand::WindowCovering(WindowCoveringCommand::DownClose),
        0x01,
        &[],
    );
    roundtrip(
        ClusterCommand::WindowCovering(WindowCoveringCommand::Stop),
        0x02,
        &[],
    );
    roundtrip(
        ClusterCommand::WindowCovering(WindowCoveringCommand::GoToLiftPercent(
            Percent::new(40).unwrap(),
        )),
        0x05,
        &[40],
    );
    roundtrip(
        ClusterCommand::WindowCovering(WindowCoveringCommand::GoToTiltPercent(
            Percent::new(100).unwrap(),
        )),
        0x08,
        &[100],
    );
    assert!(ClusterCommand::decode(clusters::WINDOW_COVERING, CommandId::new(5), &[101]).is_err());

    roundtrip(
        ClusterCommand::Thermostat(ThermostatCommand::SetpointRaiseLower {
            mode: SetpointMode::Heat,
            amount: -5,
        }),
        0x00,
        &[0, 0xFB],
    );
    roundtrip(
        ClusterCommand::IasZone(IasZoneCommand::EnrollResponse {
            code: EnrollResponseCode::Success,
            zone_id: 7,
        }),
        0x00,
        &[0, 7],
    );
    assert_eq!(
        ClusterCommand::decode(ClusterId::new(0x0019), CommandId::new(0), &[]),
        Err(ZclError::UnknownCommand {
            cluster: 0x0019,
            command: 0
        })
    );
}

#[test]
fn server_notifications_round_trip() {
    for note in [
        ClusterNotification::LockResponse {
            operation: LockOperation::Unlock,
            status: ZclStatus::SUCCESS,
        },
        ClusterNotification::ZoneStatusChange {
            status: ZoneStatus(0x0021),
            extended: 0,
            zone_id: 3,
            delay: 0,
        },
        ClusterNotification::ZoneEnrollRequest {
            zone_type: ZoneType::ContactSwitch,
            manufacturer: 0x115F,
        },
    ] {
        let frame = note.to_frame(1);
        let decoded = ZclFrame::decode(&frame.encode()).unwrap();
        assert_eq!(decoded.header.direction, ZclDirection::ServerToClient);
        assert_eq!(
            ClusterNotification::decode(note.cluster(), decoded.header.command, &decoded.payload)
                .unwrap(),
            note
        );
    }
    // Older IAS devices omit zone id and delay.
    assert_eq!(
        ClusterNotification::decode(clusters::IAS_ZONE, CommandId::new(0), &[0x01, 0x00, 0x00])
            .unwrap(),
        ClusterNotification::ZoneStatusChange {
            status: ZoneStatus(1),
            extended: 0,
            zone_id: 0xFF,
            delay: 0
        }
    );
}

#[test]
fn ias_zone_status_reads_as_contact_motion_leak_and_smoke() {
    let alarm = ZoneStatus(0x0001);
    let clear = ZoneStatus(0x0000);
    assert_eq!(
        alarm.reading(ZoneType::ContactSwitch),
        Some(IasReading::Contact { open: true })
    );
    assert_eq!(
        clear.reading(ZoneType::ContactSwitch),
        Some(IasReading::Contact { open: false })
    );
    assert_eq!(
        alarm.reading(ZoneType::Motion),
        Some(IasReading::Motion { detected: true })
    );
    assert_eq!(
        ZoneStatus(0x0002).reading(ZoneType::Water),
        Some(IasReading::Leak { detected: true })
    );
    assert_eq!(
        alarm.reading(ZoneType::Fire),
        Some(IasReading::Smoke { detected: true })
    );
    assert_eq!(alarm.reading(ZoneType::KeyFob), None);
    let status = ZoneStatus(0x000C);
    assert!(status.tamper() && status.battery_low() && !status.alarm1());
    assert_eq!(ZoneType::from_u16(0x002A), ZoneType::Water);
    assert_eq!(ZoneType::from_u16(0x7777), ZoneType::Other(0x7777));
    assert_eq!(ZoneType::Water.to_u16(), 0x002A);
}

#[test]
fn attributes_decode_into_typed_views() {
    let cases: Vec<(ClusterId, AttributeRecord, Option<Attribute>)> = vec![
        (
            clusters::BASIC,
            attr(
                0x0005,
                ZclValue::CharString(Some(CharString::new("lumi.sensor_magnet".into()).unwrap())),
            ),
            Some(Attribute::Basic(BasicAttribute::ModelIdentifier(Some(
                "lumi.sensor_magnet".into(),
            )))),
        ),
        (
            clusters::POWER_CONFIGURATION,
            attr(0x0021, ZclValue::Uint8(150)),
            Some(Attribute::Power(PowerAttribute::BatteryPercentage(Some(
                clusters::BatteryHalfPercent::new(150).unwrap(),
            )))),
        ),
        (
            clusters::POWER_CONFIGURATION,
            attr(0x0020, ZclValue::Uint8(30)),
            Some(Attribute::Power(PowerAttribute::BatteryVoltageMillivolts(
                Some(3000),
            ))),
        ),
        (
            clusters::ON_OFF,
            attr(0x0000, ZclValue::Bool(Some(true))),
            Some(Attribute::OnOff(true)),
        ),
        (
            clusters::LEVEL_CONTROL,
            attr(0x0000, ZclValue::Uint8(0xFF)),
            Some(Attribute::CurrentLevel(None)),
        ),
        (
            clusters::COLOR_CONTROL,
            attr(0x0007, ZclValue::Uint16(250)),
            Some(Attribute::Color(ColorAttribute::ColorTemperature(Some(
                Mireds::new(250).unwrap(),
            )))),
        ),
        (
            clusters::DOOR_LOCK,
            attr(0x0000, ZclValue::Enum8(1)),
            Some(Attribute::DoorLock(DoorLockAttribute::LockState(
                LockState::Locked,
            ))),
        ),
        (
            clusters::WINDOW_COVERING,
            attr(0x0008, ZclValue::Uint8(30)),
            Some(Attribute::WindowCovering(
                WindowCoveringAttribute::LiftPercent(Some(Percent::new(30).unwrap())),
            )),
        ),
        (
            clusters::THERMOSTAT,
            attr(0x001C, ZclValue::Enum8(4)),
            Some(Attribute::Thermostat(ThermostatAttribute::SystemMode(
                SystemMode::Heat,
            ))),
        ),
        (
            clusters::THERMOSTAT,
            attr(0x0000, ZclValue::Int16(i16::MIN)),
            Some(Attribute::Thermostat(
                ThermostatAttribute::LocalTemperature(None),
            )),
        ),
        (
            clusters::TEMPERATURE_MEASUREMENT,
            attr(0x0000, ZclValue::Int16(2150)),
            Some(Attribute::Temperature(Some(
                Centidegrees::new(2150).unwrap(),
            ))),
        ),
        (
            clusters::TEMPERATURE_MEASUREMENT,
            attr(0x0000, ZclValue::Int16(i16::MIN)),
            Some(Attribute::Temperature(None)),
        ),
        (
            clusters::RELATIVE_HUMIDITY,
            attr(0x0000, ZclValue::Uint16(4520)),
            Some(Attribute::Humidity(Some(
                clusters::Humidity::new(4520).unwrap(),
            ))),
        ),
        (
            clusters::ILLUMINANCE_MEASUREMENT,
            attr(0x0000, ZclValue::Uint16(0xFFFF)),
            Some(Attribute::Illuminance(None)),
        ),
        (
            clusters::OCCUPANCY_SENSING,
            attr(0x0000, ZclValue::Bitmap8(1)),
            Some(Attribute::Occupancy(OccupancyAttribute::Occupied(true))),
        ),
        (
            clusters::IAS_ZONE,
            attr(0x0001, ZclValue::Enum16(0x0015)),
            Some(Attribute::IasZone(IasZoneAttribute::ZoneType(
                ZoneType::ContactSwitch,
            ))),
        ),
        (
            clusters::IAS_ZONE,
            attr(0x0002, ZclValue::Bitmap16(1)),
            Some(Attribute::IasZone(IasZoneAttribute::ZoneStatus(
                ZoneStatus(1),
            ))),
        ),
        (clusters::ON_OFF, attr(0x4003, ZclValue::Enum8(1)), None),
        (
            ClusterId::new(0xFC00),
            attr(0x0000, ZclValue::Uint8(1)),
            None,
        ),
    ];
    for (cluster, record, expected) in cases {
        assert_eq!(
            decode_attribute(cluster, &record).unwrap(),
            expected,
            "{cluster:?} {record:?}"
        );
    }
}

#[test]
fn attribute_type_and_range_errors_are_reported() {
    assert_eq!(
        decode_attribute(
            clusters::TEMPERATURE_MEASUREMENT,
            &attr(0, ZclValue::Uint16(2150))
        ),
        Err(ZclError::TypeMismatch {
            expected: 0x29,
            found: 0x21
        })
    );
    assert!(decode_attribute(
        clusters::RELATIVE_HUMIDITY,
        &attr(0, ZclValue::Uint16(10_001))
    )
    .is_err());
    assert!(decode_attribute(clusters::WINDOW_COVERING, &attr(8, ZclValue::Uint8(101))).is_err());
    assert!(decode_attribute(clusters::THERMOSTAT, &attr(0x1C, ZclValue::Enum8(2))).is_err());
    assert!(decode_attribute(clusters::DOOR_LOCK, &attr(0, ZclValue::Enum8(9))).is_err());
    assert!(decode_attribute(
        clusters::POWER_CONFIGURATION,
        &attr(0x21, ZclValue::Uint8(201))
    )
    .is_err());
}
#[test]
fn identify_cluster_commands_and_wire_bytes_round_trip() {
    assert_eq!(clusters::IDENTIFY, ClusterId::new(0x0003));

    // Exact ZCL wire bytes: frame_control=0x01 (cluster-specific, client->server, default resp on),
    // seq=0x07, cmd=0x00, identify_time=10 (LE: 0x0A, 0x00).
    let frame = identify_command(0x07, 10);
    assert_eq!(frame.encode(), vec![0x01, 0x07, 0x00, 0x0A, 0x00]);
    let frame_300 = identify_command(0x2A, 0x012C);
    assert_eq!(frame_300.encode(), vec![0x01, 0x2A, 0x00, 0x2C, 0x01]);

    // Trigger Effect: frame_control=0x01, seq=0x08, cmd=0x40, effect_id=0x01 (Breathe), variant=0x00.
    let effect = trigger_effect_command(0x08, 0x01, 0x00);
    assert_eq!(effect.encode(), vec![0x01, 0x08, 0x40, 0x01, 0x00]);

    roundtrip(
        ClusterCommand::Identify(IdentifyCommand::Identify { identify_time: 10 }),
        0x00,
        &[0x0A, 0x00],
    );
    roundtrip(
        ClusterCommand::Identify(IdentifyCommand::Identify {
            identify_time: 0x012C,
        }),
        0x00,
        &[0x2C, 0x01],
    );
    roundtrip(
        ClusterCommand::Identify(IdentifyCommand::TriggerEffect {
            effect_id: 0x0B,
            effect_variant: 0x00,
        }),
        0x40,
        &[0x0B, 0x00],
    );

    // Truncated, trailing bytes, and unknown command IDs are rejected.
    assert!(ClusterCommand::decode(clusters::IDENTIFY, CommandId::new(0x00), &[0x0A]).is_err());
    assert!(
        ClusterCommand::decode(clusters::IDENTIFY, CommandId::new(0x00), &[0x0A, 0x00, 0xFF])
            .is_err()
    );
    assert!(ClusterCommand::decode(clusters::IDENTIFY, CommandId::new(0x40), &[0x01]).is_err());
    assert!(ClusterCommand::decode(clusters::IDENTIFY, CommandId::new(0x01), &[]).is_err());
}
