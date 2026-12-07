//! A simulated NCP drives `CoordinatorEngine` through startup, forming, permit-join, a device
//! join and interview, attribute reports and outgoing commands, in EZSP v8, v13 and v14.

use std::collections::VecDeque;

use totem_zigbee::ash::{AshConfig, AshLink, AshPayload, AshRole, LinkState};
use totem_zigbee::clock::Instant;
use totem_zigbee::coordinator::{
    CoordinatorConfig, CoordinatorEngine, CoordinatorError, CoordinatorEvent, InterviewFailure,
    InterviewStatus, NetworkSettings, Phase,
};
use totem_zigbee::ezsp::{
    ApsEndpoint, ApsFrame, ApsOptions, ApsPayload, Callback, Command, DeviceUpdate, Direction,
    EzspFrame, EzspVersion, FrameControl, FrameFormat, FrameId, IncomingMessage,
    IncomingMessageType, JoinDecision, MessageSent, NetworkParameters, Response, SendUnicast,
    Status, TrustCenterJoin, VersionInfo,
};
use totem_zigbee::ids::{
    ClusterId, EndpointId, Eui64, ExtendedPanId, NetworkKey, PanId, PermitJoinSecs, ProfileId,
    RadioChannel, ShortAddr, TxPower, UnicastAddr,
};
use totem_zigbee::zcl::clusters::{
    self, decode_attribute, Attribute, Centidegrees, ClusterCommand, ClusterNotification,
    ColorCommand, DoorLockCommand, Level, LevelCommand, Mireds, OnOffCommand, Percent, PinCode,
    TransitionTime, WindowCoveringCommand, ZoneStatus,
};
use totem_zigbee::zcl::{
    AttributeRecord, FrameType, GlobalCommand, ReadAttributeResult, ZclDirection, ZclFrame,
    ZclValue,
};
use totem_zigbee::zdo::{
    self, ActiveEndpointsResponse, DeviceAnnounce, SimpleDescriptor, SimpleDescriptorResponse,
    ZdoError, ZdoMessage, ZdoStatus,
};

const KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn t(ms: u64) -> Instant {
    Instant::from_millis(ms)
}

fn ep(n: u8) -> EndpointId {
    EndpointId::application(n).unwrap()
}

fn node(n: u16) -> UnicastAddr {
    UnicastAddr::new(n).unwrap()
}

fn eui(text: &str) -> Eui64 {
    text.parse().unwrap()
}

fn config() -> CoordinatorConfig {
    CoordinatorConfig::new(NetworkSettings {
        pan_id: PanId::new(0x1A62).unwrap(),
        extended_pan_id: ExtendedPanId::new([0xDD; 8]).unwrap(),
        channel: RadioChannel::new(15).unwrap(),
        tx_power: TxPower::new(5).unwrap(),
        network_key: NetworkKey::new(KEY).unwrap(),
    })
}

struct FakeDevice {
    eui64: Eui64,
    node: UnicastAddr,
    endpoints: Vec<SimpleDescriptor>,
    other_endpoints: Vec<u8>,
    silent: bool,
}

fn light(eui64: Eui64, addr: UnicastAddr) -> FakeDevice {
    FakeDevice {
        eui64,
        node: addr,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(11),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x010D,
            device_version: 1,
            input_clusters: vec![
                clusters::BASIC,
                clusters::ON_OFF,
                clusters::LEVEL_CONTROL,
                clusters::COLOR_CONTROL,
            ],
            output_clusters: vec![],
        }],
        other_endpoints: vec![242],
        silent: false,
    }
}

/// An EZSP NCP that answers like EmberZNet, without a radio.
struct Ncp {
    version: u8,
    confirm_version: Option<u8>,
    has_network: bool,
    announce_network_up: bool,
    invalid_command: Option<FrameId>,
    out: VecDeque<Vec<u8>>,
    log: Vec<&'static str>,
    key: Option<NetworkKey>,
    formed: Option<NetworkParameters>,
    permits: Vec<u8>,
    devices: Vec<FakeDevice>,
    unicasts: Vec<SendUnicast>,
    aps_seq: u8,
}

impl Ncp {
    fn new(version: u8) -> Self {
        Ncp {
            version,
            confirm_version: None,
            has_network: false,
            announce_network_up: true,
            invalid_command: None,
            out: VecDeque::new(),
            log: vec![],
            key: None,
            formed: None,
            permits: vec![],
            devices: vec![],
            unicasts: vec![],
            aps_seq: 0,
        }
    }

    fn ver(&self) -> EzspVersion {
        EzspVersion::new(self.version).unwrap()
    }

    fn reply(&mut self, sequence: u8, frame_id: FrameId, parameters: Vec<u8>, format: FrameFormat) {
        let frame = EzspFrame {
            sequence,
            control: FrameControl::RESPONSE,
            frame_id,
            parameters,
        };
        self.out.push_back(frame.encode(format).unwrap());
    }

    fn callback(&mut self, callback: Callback) {
        let frame = EzspFrame {
            sequence: 0xEE,
            control: FrameControl::ASYNC_CALLBACK,
            frame_id: callback.frame_id(),
            parameters: callback.encode(self.ver()).unwrap(),
        };
        self.out
            .push_back(frame.encode(FrameFormat::Extended).unwrap());
    }

    fn deliver(
        &mut self,
        from: UnicastAddr,
        profile: ProfileId,
        cluster: ClusterId,
        source: u8,
        payload: Vec<u8>,
    ) {
        let sender_eui64 = if self.ver().uses_sl_status() {
            self.devices
                .iter()
                .find(|d| d.node == from)
                .map(|d| d.eui64)
        } else {
            None
        };
        self.callback(Callback::IncomingMessage(IncomingMessage {
            kind: IncomingMessageType::Unicast,
            aps: ApsFrame {
                profile,
                cluster,
                source: ApsEndpoint::from_u8(source),
                destination: ApsEndpoint::from_u8(if source == 0 { 0 } else { 1 }),
                options: ApsOptions(0),
                group_id: 0,
                sequence: 0,
            },
            last_hop_lqi: 255,
            last_hop_rssi: -40,
            sender: from,
            sender_eui64,
            payload: ApsPayload::new(payload).unwrap(),
        }));
    }

    fn deliver_zcl(&mut self, from: UnicastAddr, source: u8, cluster: ClusterId, frame: &ZclFrame) {
        self.deliver(
            from,
            ProfileId::HOME_AUTOMATION,
            cluster,
            source,
            frame.encode(),
        );
    }

    fn handle(&mut self, bytes: &[u8]) {
        let (frame, format) = EzspFrame::decode(bytes).unwrap();
        assert_eq!(frame.control.direction, Direction::Command);
        if format == FrameFormat::Legacy {
            self.log.push("version(legacy)");
            let info = VersionInfo {
                protocol_version: self.version,
                stack_type: 2,
                stack_version: 0x7430,
            };
            self.reply(
                frame.sequence,
                FrameId::VERSION,
                info.encode(),
                FrameFormat::Legacy,
            );
            return;
        }
        if self.invalid_command == Some(frame.frame_id) {
            self.reply(
                frame.sequence,
                FrameId::INVALID_COMMAND,
                vec![0x58],
                FrameFormat::Extended,
            );
            return;
        }
        let version = self.ver();
        let ok = Response::Status(Status::Success).encode(version).unwrap();
        match Command::decode(frame.frame_id, &frame.parameters, version).unwrap() {
            Command::Version { desired } => {
                self.log.push("version");
                assert_eq!(desired, self.version);
                let info = VersionInfo {
                    protocol_version: self.confirm_version.unwrap_or(self.version),
                    stack_type: 2,
                    stack_version: 0x7430,
                };
                self.reply(
                    frame.sequence,
                    FrameId::VERSION,
                    info.encode(),
                    FrameFormat::Extended,
                );
            }
            Command::AddEndpoint(desc) => {
                self.log.push("addEndpoint");
                assert_eq!(desc.endpoint, ep(1));
                assert_eq!(desc.profile, ProfileId::HOME_AUTOMATION);
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
            }
            Command::NetworkInit { bitmask } => {
                self.log.push("networkInit");
                assert_eq!(bitmask, 0);
                let status = if self.has_network {
                    Status::Success
                } else {
                    Status::NotJoined
                };
                let params = Response::Status(status).encode(version).unwrap();
                self.reply(
                    frame.sequence,
                    frame.frame_id,
                    params,
                    FrameFormat::Extended,
                );
                if self.has_network && self.announce_network_up {
                    self.callback(Callback::StackStatus(Status::NetworkUp));
                }
            }
            Command::SetInitialSecurityState(state) => {
                self.log.push("setInitialSecurityState");
                assert_eq!(state.bitmask, 0x0B84);
                self.key = Some(state.network_key);
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
            }
            Command::FormNetwork(params) => {
                self.log.push("formNetwork");
                self.formed = Some(params);
                self.has_network = true;
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
                if self.announce_network_up {
                    self.callback(Callback::StackStatus(Status::NetworkUp));
                }
            }
            Command::PermitJoining(secs) => {
                self.log.push("permitJoining");
                self.permits.push(secs.get());
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
            }
            Command::SendUnicast(send) => {
                self.log.push("sendUnicast");
                self.aps_seq = self.aps_seq.wrapping_add(1);
                let rsp = Response::SendUnicast {
                    status: Status::Success,
                    aps_sequence: self.aps_seq,
                };
                self.reply(
                    frame.sequence,
                    frame.frame_id,
                    rsp.encode(version).unwrap(),
                    FrameFormat::Extended,
                );
                self.callback(Callback::MessageSent(MessageSent {
                    status: Status::Success,
                    destination: send.destination.get(),
                    aps: send.aps,
                    tag: send.tag,
                }));
                if send.aps.profile == ProfileId::ZDO {
                    self.answer_zdo(&send);
                }
                self.unicasts.push(send);
            }
        }
    }

    fn answer_zdo(&mut self, send: &SendUnicast) {
        let Some(device) = self.devices.iter().find(|d| d.node == send.destination) else {
            return;
        };
        if device.silent {
            return;
        }
        let request = ZdoMessage::decode(send.aps.cluster, send.payload.as_bytes()).unwrap();
        let response = match request {
            ZdoMessage::ActiveEndpointsRequest(req) => {
                assert_eq!(req.node, device.node);
                ZdoMessage::ActiveEndpointsResponse(ActiveEndpointsResponse {
                    tsn: req.tsn,
                    status: ZdoStatus::SUCCESS,
                    node: device.node.short(),
                    endpoints: device.endpoints.iter().map(|d| d.endpoint).collect(),
                    other_endpoints: device.other_endpoints.clone(),
                })
            }
            ZdoMessage::SimpleDescriptorRequest(req) => {
                let descriptor = device
                    .endpoints
                    .iter()
                    .find(|d| d.endpoint == req.endpoint)
                    .cloned();
                ZdoMessage::SimpleDescriptorResponse(SimpleDescriptorResponse {
                    tsn: req.tsn,
                    status: if descriptor.is_some() {
                        ZdoStatus::SUCCESS
                    } else {
                        ZdoStatus::NOT_ACTIVE
                    },
                    node: device.node.short(),
                    descriptor,
                })
            }
            other => panic!("unexpected ZDO request {other:?}"),
        };
        let from = device.node;
        let cluster = response.cluster();
        self.deliver(from, ProfileId::ZDO, cluster, 0, response.encode().unwrap());
    }
}

fn pump(engine: &mut CoordinatorEngine, ncp: &mut Ncp, now: Instant) {
    for _ in 0..256 {
        let mut progressed = false;
        while let Some(frame) = engine.poll_transmit() {
            ncp.handle(&frame);
            progressed = true;
        }
        while let Some(frame) = ncp.out.pop_front() {
            engine.handle_frame(&frame, now).unwrap();
            progressed = true;
        }
        if !progressed {
            return;
        }
    }
    panic!("engine and NCP did not settle");
}

fn events(engine: &mut CoordinatorEngine) -> Vec<CoordinatorEvent> {
    std::iter::from_fn(|| engine.poll_event()).collect()
}

fn started(version: u8) -> (CoordinatorEngine, Ncp) {
    let mut engine = CoordinatorEngine::new(config());
    let mut ncp = Ncp::new(version);
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    (engine, ncp)
}

fn join(engine: &mut CoordinatorEngine, ncp: &mut Ncp, device: FakeDevice, now: Instant) {
    let (eui64, addr) = (device.eui64, device.node);
    ncp.devices.push(device);
    ncp.callback(Callback::TrustCenterJoin(TrustCenterJoin {
        node: addr,
        eui64,
        update: DeviceUpdate::UnsecuredJoin,
        decision: JoinDecision::UsePreconfiguredKey,
        parent: ShortAddr::COORDINATOR,
    }));
    pump(engine, ncp, now);
}

fn last_zcl(ncp: &Ncp) -> (ApsFrame, ZclFrame) {
    let send = ncp.unicasts.last().unwrap();
    (send.aps, ZclFrame::decode(send.payload.as_bytes()).unwrap())
}

#[test]
fn full_lifecycle_forms_admits_interviews_reports_and_commands_in_v8_v13_and_v14() {
    for version in [8u8, 13, 14] {
        let (mut engine, mut ncp) = started(version);
        assert_eq!(engine.phase(), Phase::Ready, "v{version}");
        assert_eq!(engine.version(), Some(EzspVersion::new(version).unwrap()));
        assert_eq!(
            ncp.log,
            [
                "version(legacy)",
                "version",
                "addEndpoint",
                "networkInit",
                "setInitialSecurityState",
                "formNetwork"
            ],
        );
        assert_eq!(ncp.key, Some(NetworkKey::new(KEY).unwrap()));
        let formed = ncp.formed.unwrap();
        assert_eq!(formed.channel.get(), 15);
        assert_eq!(formed.pan_id.get(), 0x1A62);
        assert_eq!(
            events(&mut engine),
            vec![
                CoordinatorEvent::NcpVersion {
                    version: EzspVersion::new(version).unwrap(),
                    stack_type: 2,
                    stack_version: 0x7430
                },
                CoordinatorEvent::NetworkUp { formed: true },
            ]
        );

        // Permit join, time-boxed.
        engine
            .permit_join(PermitJoinSecs::new(254).unwrap(), t(10))
            .unwrap();
        pump(&mut engine, &mut ncp, t(10));
        assert_eq!(ncp.permits, vec![254]);
        assert_eq!(
            events(&mut engine),
            vec![CoordinatorEvent::PermitJoinChanged(
                PermitJoinSecs::new(254).unwrap()
            )]
        );

        // A bulb joins and is interviewed; the Green Power endpoint is not.
        let bulb = eui("00:17:88:01:0b:cc:dd:ee");
        let addr = node(0x4C2A);
        join(&mut engine, &mut ncp, light(bulb, addr), t(20));
        let evs = events(&mut engine);
        assert_eq!(
            evs[0],
            CoordinatorEvent::DeviceJoined {
                eui64: bulb,
                node: addr,
                parent: ShortAddr::COORDINATOR,
                update: DeviceUpdate::UnsecuredJoin
            }
        );
        let expected_endpoints = light(bulb, addr).endpoints;
        assert_eq!(
            evs[1],
            CoordinatorEvent::DeviceInterviewed {
                eui64: bulb,
                node: addr,
                endpoints: expected_endpoints.clone()
            }
        );
        assert_eq!(evs.len(), 2, "{evs:?}");
        let info = engine.device(bulb).unwrap();
        assert_eq!(info.interview, InterviewStatus::Done);
        assert_eq!(info.endpoints, expected_endpoints);
        let zdo_requests: Vec<u16> = ncp
            .unicasts
            .iter()
            .filter(|u| u.aps.profile == ProfileId::ZDO)
            .map(|u| u.aps.cluster.get())
            .collect();
        assert_eq!(zdo_requests, vec![0x0005, 0x0004]);

        // A temperature report arrives.
        let report = ZclFrame::global(
            1,
            ZclDirection::ServerToClient,
            &GlobalCommand::ReportAttributes(vec![AttributeRecord {
                id: totem_zigbee::ids::AttributeId::new(0x0000),
                value: ZclValue::Int16(2150),
            }]),
        )
        .unwrap();
        ncp.deliver_zcl(addr, 11, clusters::TEMPERATURE_MEASUREMENT, &report);
        pump(&mut engine, &mut ncp, t(30));
        let evs = events(&mut engine);
        let [CoordinatorEvent::AttributeReport {
            node: from,
            eui64,
            endpoint,
            cluster,
            attributes,
        }] = &evs[..]
        else {
            panic!("{evs:?}")
        };
        assert_eq!(
            (*from, *eui64, *endpoint, *cluster),
            (addr, Some(bulb), ep(11), clusters::TEMPERATURE_MEASUREMENT)
        );
        assert_eq!(
            decode_attribute(*cluster, &attributes[0]).unwrap(),
            Some(Attribute::Temperature(Some(
                Centidegrees::new(2150).unwrap()
            )))
        );

        // Commands go out as HA unicasts from endpoint 1.
        let commands = [
            ClusterCommand::OnOff(OnOffCommand::On),
            ClusterCommand::Level(LevelCommand::MoveToLevel {
                level: Level::new(200).unwrap(),
                transition: TransitionTime(5),
                with_on_off: true,
            }),
            ClusterCommand::Color(ColorCommand::MoveToColorTemperature {
                mireds: Mireds::new(300).unwrap(),
                transition: TransitionTime(0),
            }),
            ClusterCommand::WindowCovering(WindowCoveringCommand::GoToLiftPercent(
                Percent::new(25).unwrap(),
            )),
            ClusterCommand::DoorLock(DoorLockCommand::Unlock(Some(
                PinCode::new(b"2468".to_vec()).unwrap(),
            ))),
        ];
        for command in commands {
            let tag = engine.send_command(addr, ep(11), &command, t(40)).unwrap();
            pump(&mut engine, &mut ncp, t(40));
            let send = ncp.unicasts.last().unwrap();
            assert_eq!(send.tag, tag);
            assert_eq!(send.destination, addr);
            let (aps, frame) = last_zcl(&ncp);
            assert_eq!(aps.profile, ProfileId::HOME_AUTOMATION);
            assert_eq!(aps.source, ApsEndpoint::Endpoint(ep(1)));
            assert_eq!(aps.destination, ApsEndpoint::Endpoint(ep(11)));
            assert_eq!(aps.cluster, command.cluster());
            assert_eq!(frame.header.frame_type, FrameType::ClusterSpecific);
            assert_eq!(
                ClusterCommand::decode(aps.cluster, frame.header.command, &frame.payload).unwrap(),
                command
            );
        }
        assert!(events(&mut engine).is_empty());

        // Read Attributes, and the response comes back typed.
        engine
            .read_attributes(
                addr,
                ep(11),
                clusters::BASIC,
                vec![totem_zigbee::ids::AttributeId::new(5)],
                t(50),
            )
            .unwrap();
        pump(&mut engine, &mut ncp, t(50));
        let (_, read) = last_zcl(&ncp);
        assert_eq!(
            read.global_command().unwrap(),
            GlobalCommand::ReadAttributes(vec![totem_zigbee::ids::AttributeId::new(5)])
        );
        let response = ZclFrame::global(
            read.header.tsn,
            ZclDirection::ServerToClient,
            &GlobalCommand::ReadAttributesResponse(vec![ReadAttributeResult::Value(
                AttributeRecord {
                    id: totem_zigbee::ids::AttributeId::new(5),
                    value: ZclValue::CharString(Some(
                        totem_zigbee::zcl::CharString::new("LCT015".into()).unwrap(),
                    )),
                },
            )]),
        )
        .unwrap();
        ncp.deliver_zcl(addr, 11, clusters::BASIC, &response);
        pump(&mut engine, &mut ncp, t(51));
        assert!(matches!(
            &events(&mut engine)[..],
            [CoordinatorEvent::ReadAttributesResponse { cluster, results, .. }] if *cluster == clusters::BASIC && results.len() == 1
        ));
    }
}

#[test]
fn an_ias_contact_sensor_reports_through_zone_status_change() {
    let (mut engine, mut ncp) = started(13);
    events(&mut engine);
    let sensor = eui("00:15:8d:00:01:02:03:04");
    let addr = node(0x7A01);
    let mut device = light(sensor, addr);
    device.endpoints[0].input_clusters = vec![
        clusters::BASIC,
        clusters::POWER_CONFIGURATION,
        clusters::IAS_ZONE,
    ];
    device.other_endpoints.clear();
    join(&mut engine, &mut ncp, device, t(1));
    events(&mut engine);
    let note = ClusterNotification::ZoneStatusChange {
        status: ZoneStatus(0x0001),
        extended: 0,
        zone_id: 1,
        delay: 0,
    };
    ncp.deliver_zcl(addr, 11, clusters::IAS_ZONE, &note.to_frame(3));
    pump(&mut engine, &mut ncp, t(2));
    let evs = events(&mut engine);
    let [CoordinatorEvent::ZclReceived {
        cluster,
        frame,
        eui64,
        ..
    }] = &evs[..]
    else {
        panic!("{evs:?}")
    };
    assert_eq!(*eui64, Some(sensor));
    assert_eq!(
        ClusterNotification::decode(*cluster, frame.header.command, &frame.payload).unwrap(),
        note
    );
    assert_eq!(
        ZoneStatus(0x0001).reading(clusters::ZoneType::ContactSwitch),
        Some(clusters::IasReading::Contact { open: true })
    );
}

#[test]
fn an_existing_network_is_resumed_without_forming() {
    let mut engine = CoordinatorEngine::new(config());
    let mut ncp = Ncp::new(14);
    ncp.has_network = true;
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    assert_eq!(engine.phase(), Phase::Ready);
    assert_eq!(
        ncp.log,
        ["version(legacy)", "version", "addEndpoint", "networkInit"]
    );
    assert!(
        ncp.key.is_none(),
        "the key never leaves the host when it is not needed"
    );
    assert_eq!(
        events(&mut engine).last(),
        Some(&CoordinatorEvent::NetworkUp { formed: false })
    );
}

#[test]
fn unsupported_and_mismatched_versions_stop_startup() {
    for bad in [4u8, 7, 15] {
        let mut engine = CoordinatorEngine::new(config());
        let mut ncp = Ncp::new(bad);
        engine.start(t(0));
        pump(&mut engine, &mut ncp, t(0));
        assert_eq!(
            engine.phase(),
            Phase::Failed(CoordinatorError::UnsupportedNcpVersion(bad))
        );
        assert_eq!(ncp.log, ["version(legacy)"]);
    }
    let mut engine = CoordinatorEngine::new(config());
    let mut ncp = Ncp::new(13);
    ncp.confirm_version = Some(12);
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    assert_eq!(
        engine.phase(),
        Phase::Failed(CoordinatorError::VersionMismatch {
            expected: 13,
            got: 12
        })
    );
}

#[test]
fn forming_can_be_disabled() {
    let mut cfg = config();
    cfg.form_if_missing = false;
    let mut engine = CoordinatorEngine::new(cfg);
    let mut ncp = Ncp::new(13);
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    assert_eq!(engine.phase(), Phase::Failed(CoordinatorError::NoNetwork));
    assert!(ncp.key.is_none());
}

#[test]
fn an_invalid_command_answer_fails_startup() {
    let mut engine = CoordinatorEngine::new(config());
    let mut ncp = Ncp::new(13);
    ncp.invalid_command = Some(FrameId::ADD_ENDPOINT);
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    assert_eq!(
        engine.phase(),
        Phase::Failed(CoordinatorError::InvalidCommand {
            frame_id: 0x0002,
            reason: 0x58
        })
    );
}

#[test]
fn operations_wait_for_the_network() {
    let mut engine = CoordinatorEngine::new(config());
    assert_eq!(
        engine.permit_join(PermitJoinSecs::new(60).unwrap(), t(0)),
        Err(CoordinatorError::NotReady)
    );
    assert_eq!(
        engine.send_command(
            node(1),
            ep(1),
            &ClusterCommand::OnOff(OnOffCommand::On),
            t(0)
        ),
        Err(CoordinatorError::NotReady)
    );
    let (mut engine, _ncp) = started(13);
    assert_eq!(
        engine.send_command(
            node(1),
            EndpointId::ZDO,
            &ClusterCommand::OnOff(OnOffCommand::On),
            t(0)
        ),
        Err(CoordinatorError::NotApplicationEndpoint)
    );
}

#[test]
fn a_silent_ncp_times_out_on_the_fake_clock() {
    let mut engine = CoordinatorEngine::new(config());
    engine.start(t(1_000));
    assert!(engine.poll_transmit().is_some());
    assert_eq!(engine.poll_timeout(), Some(t(6_000)));
    engine.handle_timeout(t(5_999));
    assert_eq!(engine.phase(), Phase::NegotiatingVersion);
    engine.handle_timeout(t(6_000));
    assert_eq!(
        engine.phase(),
        Phase::Failed(CoordinatorError::CommandTimeout(0x0000))
    );
    assert_eq!(
        events(&mut engine),
        vec![CoordinatorEvent::Failed(CoordinatorError::CommandTimeout(
            0
        ))]
    );
}

#[test]
fn a_network_that_never_comes_up_times_out() {
    let mut engine = CoordinatorEngine::new(config());
    let mut ncp = Ncp::new(13);
    ncp.announce_network_up = false;
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    assert_eq!(engine.phase(), Phase::AwaitingNetworkUp);
    let deadline = engine.poll_timeout().unwrap();
    assert_eq!(deadline, t(15_000));
    engine.handle_timeout(deadline);
    assert_eq!(
        engine.phase(),
        Phase::Failed(CoordinatorError::NetworkUpTimeout)
    );
}

#[test]
fn an_unresponsive_device_is_retried_then_reported() {
    let (mut engine, mut ncp) = started(13);
    events(&mut engine);
    let mut device = light(eui("00:0d:6f:00:0a:bc:de:f0"), node(0x2222));
    device.silent = true;
    join(&mut engine, &mut ncp, device, t(100));
    let mut now = t(100);
    for _ in 0..3 {
        now = engine.poll_timeout().unwrap();
        engine.handle_timeout(now);
        pump(&mut engine, &mut ncp, now);
    }
    let active_requests = ncp
        .unicasts
        .iter()
        .filter(|u| u.aps.cluster == zdo::ACTIVE_EP_REQ)
        .count();
    assert_eq!(active_requests, 3);
    assert_eq!(now, t(30_100));
    let evs = events(&mut engine);
    assert_eq!(
        evs.last(),
        Some(&CoordinatorEvent::InterviewFailed {
            eui64: eui("00:0d:6f:00:0a:bc:de:f0"),
            node: node(0x2222),
            reason: InterviewFailure::Timeout
        })
    );
    assert_eq!(engine.poll_timeout(), None);
}

#[test]
fn device_announce_interviews_and_a_leave_forgets() {
    let (mut engine, mut ncp) = started(13);
    events(&mut engine);
    let bulb = eui("00:17:88:01:0b:cc:dd:ee");
    ncp.devices.push(light(bulb, node(0x1111)));
    let annce = ZdoMessage::DeviceAnnounce(DeviceAnnounce {
        tsn: 1,
        node: node(0x1111),
        eui64: bulb,
        capability: 0x8E,
    });
    ncp.deliver(
        node(0x1111),
        ProfileId::ZDO,
        zdo::DEVICE_ANNCE,
        0,
        annce.encode().unwrap(),
    );
    pump(&mut engine, &mut ncp, t(1));
    let evs = events(&mut engine);
    assert!(matches!(evs[0], CoordinatorEvent::DeviceAnnounced { .. }));
    assert!(matches!(evs[1], CoordinatorEvent::DeviceInterviewed { .. }));
    assert_eq!(engine.devices().len(), 1);

    ncp.callback(Callback::TrustCenterJoin(TrustCenterJoin {
        node: node(0x1111),
        eui64: bulb,
        update: DeviceUpdate::DeviceLeft,
        decision: JoinDecision::NoAction,
        parent: ShortAddr::COORDINATOR,
    }));
    pump(&mut engine, &mut ncp, t(2));
    assert_eq!(
        events(&mut engine),
        vec![CoordinatorEvent::DeviceLeft {
            eui64: bulb,
            node: node(0x1111)
        }]
    );
    assert!(engine.devices().is_empty());
}

#[test]
fn malformed_ncp_frames_are_errors_not_state_changes() {
    let (mut engine, _ncp) = started(13);
    assert!(engine.handle_frame(&[0x01], t(1)).is_err());
    assert_eq!(
        engine.handle_frame(&[0x01, 0x00, 0x01, 0x22, 0x00, 60], t(1)),
        Err(CoordinatorError::UnexpectedDirection)
    );
    assert_eq!(
        engine.handle_frame(&[0x01, 0x90, 0x01, 0x99, 0x00], t(1)),
        Err(CoordinatorError::UnexpectedFrame(0x0099))
    );
    // An incoming message whose ZDO body is truncated.
    let mut ncp = Ncp::new(13);
    ncp.deliver(
        node(5),
        ProfileId::ZDO,
        zdo::ACTIVE_EP_RSP,
        0,
        vec![0x01, 0x00],
    );
    let frame = ncp.out.pop_front().unwrap();
    assert_eq!(
        engine.handle_frame(&frame, t(1)),
        Err(CoordinatorError::Zdo(ZdoError::Truncated("Active_EP_rsp")))
    );
    assert_eq!(engine.phase(), Phase::Ready);
}

#[test]
fn the_event_queue_is_bounded() {
    let mut cfg = config();
    cfg.max_events = 2;
    let mut engine = CoordinatorEngine::new(cfg);
    let mut ncp = Ncp::new(13);
    engine.start(t(0));
    pump(&mut engine, &mut ncp, t(0));
    for i in 0..3 {
        let report = ZclFrame::global(
            i,
            ZclDirection::ServerToClient,
            &GlobalCommand::ReportAttributes(vec![AttributeRecord {
                id: totem_zigbee::ids::AttributeId::new(0),
                value: ZclValue::Bool(Some(true)),
            }]),
        )
        .unwrap();
        ncp.deliver_zcl(node(9), 1, clusters::ON_OFF, &report);
    }
    pump(&mut engine, &mut ncp, t(1));
    assert_eq!(events(&mut engine).len(), 2);
    assert_eq!(engine.dropped_events(), 3);
}

#[test]
fn zdo_frames_round_trip_and_reject_bad_lengths() {
    let rsp = ZdoMessage::SimpleDescriptorResponse(SimpleDescriptorResponse {
        tsn: 4,
        status: ZdoStatus::SUCCESS,
        node: ShortAddr::new(0x4C2A),
        descriptor: Some(
            light(eui("00:17:88:01:0b:cc:dd:ee"), node(0x4C2A))
                .endpoints
                .remove(0),
        ),
    });
    let bytes = rsp.encode().unwrap();
    assert_eq!(
        ZdoMessage::decode(zdo::SIMPLE_DESC_RSP, &bytes).unwrap(),
        rsp
    );
    let mut wrong_len = bytes.clone();
    wrong_len[4] = wrong_len[4].wrapping_add(1);
    assert!(matches!(
        ZdoMessage::decode(zdo::SIMPLE_DESC_RSP, &wrong_len),
        Err(ZdoError::LengthMismatch { .. })
    ));
    let mut extra = bytes;
    extra.push(0);
    assert!(matches!(
        ZdoMessage::decode(zdo::SIMPLE_DESC_RSP, &extra),
        Err(ZdoError::TrailingBytes { .. })
    ));
    let active =
        ZdoMessage::decode(zdo::ACTIVE_EP_RSP, &[7, 0, 0x2A, 0x4C, 3, 1, 242, 11]).unwrap();
    assert_eq!(
        active,
        ZdoMessage::ActiveEndpointsResponse(ActiveEndpointsResponse {
            tsn: 7,
            status: ZdoStatus::SUCCESS,
            node: ShortAddr::new(0x4C2A),
            endpoints: vec![ep(1), ep(11)],
            other_endpoints: vec![242],
        })
    );
}

/// Both ends of the UART: engine over a host ASH link, simulated NCP over an NCP ASH link.
#[test]
fn the_whole_stack_runs_over_ashv2() {
    let mut now = 0u64;
    let mut host_link = AshLink::new(AshConfig::default(), t(0));
    let mut ncp_link = AshLink::new(AshConfig::new(AshRole::Ncp), t(0));
    let mut engine = CoordinatorEngine::new(config());
    let mut ncp = Ncp::new(13);
    let bulb = eui("00:17:88:01:0b:cc:dd:ee");
    let mut joined = false;
    for _ in 0..500 {
        now += 1;
        while let Some(bytes) = host_link.poll_transmit() {
            ncp_link.handle_bytes(&bytes, t(now));
        }
        while let Some(bytes) = ncp_link.poll_transmit() {
            host_link.handle_bytes(&bytes, t(now));
        }
        if host_link.state() == LinkState::Connected && engine.phase() == Phase::Idle {
            engine.start(t(now));
        }
        while let Some(payload) = ncp_link.poll_received() {
            ncp.handle(payload.as_bytes());
        }
        while let Some(frame) = ncp.out.pop_front() {
            ncp_link
                .send(AshPayload::new(frame).unwrap(), t(now))
                .unwrap();
        }
        while let Some(payload) = host_link.poll_received() {
            engine.handle_frame(payload.as_bytes(), t(now)).unwrap();
        }
        while let Some(frame) = engine.poll_transmit() {
            host_link
                .send(AshPayload::new(frame).unwrap(), t(now))
                .unwrap();
        }
        if engine.phase() == Phase::Ready && !joined {
            joined = true;
            ncp.devices.push(light(bulb, node(0x4C2A)));
            ncp.callback(Callback::TrustCenterJoin(TrustCenterJoin {
                node: node(0x4C2A),
                eui64: bulb,
                update: DeviceUpdate::UnsecuredJoin,
                decision: JoinDecision::UsePreconfiguredKey,
                parent: ShortAddr::COORDINATOR,
            }));
        }
        if engine
            .device(bulb)
            .is_some_and(|d| d.interview == InterviewStatus::Done)
        {
            break;
        }
    }
    assert_eq!(engine.phase(), Phase::Ready);
    assert_eq!(
        engine.device(bulb).unwrap().interview,
        InterviewStatus::Done
    );
    assert_eq!(host_link.stats().bad_frames, 0);
    assert_eq!(host_link.stats().retransmissions, 0);
}
