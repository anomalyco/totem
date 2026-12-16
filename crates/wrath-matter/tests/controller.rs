//! The controller reducer end to end against the simulated node, all in memory and on a
//! fake clock: commission (PASE, attestation, CSR, NOC, CASE, CommissioningComplete),
//! subscribe, control a light, a timed door lock and a window covering, restart from
//! persisted state and resume CASE with Sigma2Resume, open a multi-admin window, and remove
//! the fabric. Plus the fail-closed paths: a wrong passcode and an untrusted attestation
//! chain, which rolls the device's fail-safe back.

mod support;

use std::collections::VecDeque;

use support::{TestRng, NOW_UNIX};
use wrath_matter::attest::{AttestationError, PaaTrustStore};
use wrath_matter::cert::CaseAuthTag;
use wrath_matter::clock::{Instant, UnixTime};
use wrath_matter::clusters::administrator_commissioning::CommissioningTimeout;
use wrath_matter::clusters::basic_information;
use wrath_matter::clusters::color_control::{self, Mireds, MoveToColorTemperature};
use wrath_matter::clusters::door_lock::{self, LockDoor, UnlockDoor};
use wrath_matter::clusters::level_control::{self, Level, MoveToLevelFields, MoveToLevelWithOnOff};
use wrath_matter::clusters::on_off::{self, On, OnOffAttribute};
use wrath_matter::clusters::temperature_measurement;
use wrath_matter::clusters::window_covering::{self, GoToLiftPercentage};
use wrath_matter::clusters::{ClusterCommand, Percent100ths};
use wrath_matter::controller::{
    CommissionStep, ControllerConfig, ControllerError, ControllerInput, ControllerOutput,
    ControllerReply, FabricMaterial, MatterController, NodeCommand, NodeRecord, Now, PeerAddress,
    PersistUpdate, RequestId,
};
use wrath_matter::ids::{FabricId, NodeId, ProductId, VendorId};
use wrath_matter::im::{AttributePath, ClusterId, ConcreteAttributePath, EndpointId};
use wrath_matter::onboarding::{Discriminator, ManualPairingCode, OnboardingPayload, Passcode};
use wrath_matter::sim::{SimCluster, SimConfig, SimEndpoint, SimulatedNode};
use wrath_matter::tlv::TlvValue;

const PASSCODE: u32 = 20202021;
const LIGHT: EndpointId = EndpointId::new(1);
const LOCK: EndpointId = EndpointId::new(2);
const COVER: EndpointId = EndpointId::new(3);
const SENSOR: EndpointId = EndpointId::new(4);

fn unix() -> UnixTime {
    UnixTime::from_unix_seconds(NOW_UNIX)
}

fn cluster(id: ClusterId, attributes: Vec<(u32, TlvValue)>) -> SimCluster {
    SimCluster {
        id,
        attributes: attributes
            .into_iter()
            .map(|(a, v)| (wrath_matter::im::AttributeId::new(a), v))
            .collect(),
    }
}

fn sim_config() -> SimConfig {
    let u = |v: u64| TlvValue::UInt(v);
    SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(3840).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: unix(),
        endpoints: vec![
            SimEndpoint {
                id: LIGHT,
                device_types: vec![0x010D],
                clusters: vec![
                    cluster(
                        on_off::ID,
                        vec![(0x0000, TlvValue::Bool(false)), (0x4001, u(0))],
                    ),
                    cluster(level_control::ID, vec![(0x0000, u(1))]),
                    cluster(
                        color_control::ID,
                        vec![
                            (0x0000, u(0)),
                            (0x0001, u(0)),
                            (0x0007, u(370)),
                            (0x0008, u(2)),
                        ],
                    ),
                ],
            },
            SimEndpoint {
                id: LOCK,
                device_types: vec![0x000A],
                clusters: vec![cluster(door_lock::ID, vec![(0x0000, u(1))])],
            },
            SimEndpoint {
                id: COVER,
                device_types: vec![0x0202],
                clusters: vec![cluster(
                    window_covering::ID,
                    vec![
                        (0x0000, u(0)),
                        (0x000A, u(0)),
                        (0x000B, u(0)),
                        (0x000E, u(0)),
                    ],
                )],
            },
            SimEndpoint {
                id: SENSOR,
                device_types: vec![0x0302],
                clusters: vec![cluster(
                    temperature_measurement::ID,
                    vec![(0x0000, TlvValue::Int(2150))],
                )],
            },
        ],
    }
}

fn controller_config(trust: PaaTrustStore) -> ControllerConfig {
    ControllerConfig::new(
        FabricId::new(0xFAB0_0001).unwrap(),
        NodeId::new(0x0001_0001).unwrap(),
        CaseAuthTag::new(0x0001_0001).unwrap(),
        trust,
    )
}

fn trust_for(node: &SimulatedNode) -> PaaTrustStore {
    let mut trust = PaaTrustStore::new();
    trust.add_der(node.paa_der()).unwrap();
    trust
}

fn manual(passcode: u32, discriminator: u16) -> OnboardingPayload {
    OnboardingPayload::Manual(ManualPairingCode {
        discriminator: Discriminator::new(discriminator).unwrap().short(),
        passcode: Passcode::new(passcode).unwrap(),
        vendor_product: None,
    })
}

/// A controller and the simulated node on a fake clock, with every datagram delivered.
struct World {
    controller: MatterController,
    node: SimulatedNode,
    rng: TestRng,
    now: u64,
    address: PeerAddress,
    log: Vec<ControllerOutput>,
}

impl World {
    fn new(seed: u64, trusted: bool) -> World {
        let mut rng = TestRng::new(seed);
        let node = SimulatedNode::new(sim_config(), &mut rng).unwrap();
        let trust = if trusted {
            trust_for(&node)
        } else {
            PaaTrustStore::new()
        };
        let config = controller_config(trust);
        let fabric = FabricMaterial::generate(&config, unix(), &mut rng).unwrap();
        let controller = MatterController::new(config, fabric).unwrap();
        World {
            controller,
            node,
            rng,
            now: 1_000,
            address: PeerAddress::new("sim-node").unwrap(),
            log: Vec::new(),
        }
    }

    fn clock(&self) -> Now {
        Now {
            monotonic: Instant::from_millis(self.now),
            unix: unix(),
        }
    }

    /// Feeds `input` and every datagram it causes, both ways, until the wire is quiet.
    fn feed(&mut self, input: ControllerInput) {
        let mut inputs = VecDeque::from([input]);
        while let Some(input) = inputs.pop_front() {
            let outputs = self.controller.step(self.clock(), input, &mut self.rng);
            for output in outputs {
                match output {
                    ControllerOutput::Send { bytes, .. } => {
                        let now = Instant::from_millis(self.now);
                        for reply in self.node.receive(now, &bytes, &mut self.rng) {
                            inputs.push_back(ControllerInput::Datagram {
                                from: self.address.clone(),
                                bytes: reply,
                            });
                        }
                    }
                    ControllerOutput::WakeAt(_) => {}
                    other => self.log.push(other),
                }
            }
        }
    }

    /// Lets `millis` pass in steps, ticking both sides.
    fn run_for(&mut self, millis: u64, step: u64) {
        let end = self.now + millis;
        while self.now < end {
            self.now += step;
            let now = Instant::from_millis(self.now);
            for bytes in self.node.tick(now, &mut self.rng) {
                self.feed(ControllerInput::Datagram {
                    from: self.address.clone(),
                    bytes,
                });
            }
            self.feed(ControllerInput::Tick);
        }
    }

    fn take_log(&mut self) -> Vec<ControllerOutput> {
        std::mem::take(&mut self.log)
    }

    fn request(&mut self, id: u64, node: NodeId, command: NodeCommand) -> ControllerReply {
        self.feed(ControllerInput::Command {
            request: RequestId(id),
            node,
            command,
        });
        self.run_for(300, 50);
        reply(&self.log, id).unwrap()
    }
}

fn reply(log: &[ControllerOutput], id: u64) -> Result<ControllerReply, ControllerError> {
    log.iter()
        .find_map(|o| match o {
            ControllerOutput::Reply { request, result } if *request == RequestId(id) => {
                Some(result.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no reply to request {id}: {log:#?}"))
}

fn reports(log: &[ControllerOutput], path: ConcreteAttributePath) -> Vec<TlvValue> {
    log.iter()
        .filter_map(|o| match o {
            ControllerOutput::Report { path: p, value, .. } if *p == path => Some(value.clone()),
            _ => None,
        })
        .collect()
}

fn records(log: &[ControllerOutput]) -> Vec<NodeRecord> {
    log.iter()
        .filter_map(|o| match o {
            ControllerOutput::Persist(PersistUpdate::Node(r)) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

fn at(endpoint: EndpointId, cluster: ClusterId, attribute: u32) -> ConcreteAttributePath {
    ConcreteAttributePath {
        endpoint,
        cluster,
        attribute: wrath_matter::im::AttributeId::new(attribute),
    }
}

fn commission(world: &mut World) -> NodeId {
    world.feed(ControllerInput::Commission {
        request: RequestId(1),
        address: world.address.clone(),
        payload: manual(PASSCODE, 3840),
    });
    world.run_for(500, 50);
    match reply(&world.log, 1) {
        Ok(ControllerReply::Commissioned { node }) => node,
        other => panic!("commissioning failed: {other:?}"),
    }
}

#[test]
fn commissions_controls_restarts_resumes_shares_and_removes() {
    let mut world = World::new(7, true);
    let node = commission(&mut world);
    let log = world.take_log();

    // Every step ran, in order, and nothing rolled back.
    let steps: Vec<CommissionStep> = log
        .iter()
        .filter_map(|o| match o {
            ControllerOutput::CommissionProgress { step, .. } => Some(*step),
            _ => None,
        })
        .collect();
    let mut expected = vec![
        CommissionStep::EstablishingPase,
        CommissionStep::ReadingBasicInformation,
        CommissionStep::ArmingFailSafe,
        CommissionStep::RequestingCertificates,
        CommissionStep::VerifyingAttestation,
        CommissionStep::RequestingCsr,
        CommissionStep::AddingTrustedRoot,
        CommissionStep::AddingNoc,
        CommissionStep::EstablishingCase,
        CommissionStep::UpdatingFabricLabel,
        CommissionStep::CompletingCommissioning,
        CommissionStep::Complete,
    ];
    assert_eq!(steps, expected);
    expected.clear();
    assert!(world.node.is_commissioned());
    assert!(!world.node.fail_safe_armed());
    assert!(!world.node.window_open());
    assert!(world.controller.is_reachable(node));
    assert!(world.controller.is_subscribed(node));
    assert_eq!(world.node.subscription_count(), 1);

    // The record was persisted with a resumption secret, and round-trips through bytes.
    let persisted = records(&log);
    let record = persisted.last().unwrap();
    assert_eq!(record.node_id, node);
    assert_eq!(record.vendor_id, VendorId::new(0xFFF1));
    assert!(record.resumption.is_some());
    let bytes = record.to_bytes().unwrap();
    let parsed = NodeRecord::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.node_id, record.node_id);
    assert_eq!(parsed.fabric_index, record.fabric_index);
    assert_eq!(
        parsed.resumption.as_ref().unwrap().resumption_id(),
        record.resumption.as_ref().unwrap().resumption_id()
    );
    // Secrets never print.
    let debug = format!("{record:?} {:?}", world.controller.fabric());
    assert!(debug.contains("redacted"));

    // The priming report delivered every endpoint's state.
    let onoff = at(LIGHT, on_off::ID, 0x0000);
    let lock_state = at(LOCK, door_lock::ID, 0x0000);
    let temperature = at(SENSOR, temperature_measurement::ID, 0x0000);
    assert_eq!(reports(&log, onoff), vec![TlvValue::Bool(false)]);
    assert_eq!(reports(&log, lock_state), vec![TlvValue::UInt(1)]);
    assert_eq!(reports(&log, temperature), vec![TlvValue::Int(2150)]);
    assert!(log.iter().any(|o| matches!(
        o,
        ControllerOutput::NodeStatus {
            reachable: true,
            ..
        }
    )));

    // On: the invoke succeeds, then the subscription reports the new value.
    let on = NodeCommand::invoke(LIGHT, &On).unwrap();
    assert!(matches!(
        world.request(10, node, on),
        ControllerReply::Invoked(_)
    ));
    assert_eq!(world.node.attribute(onoff), Some(&TlvValue::Bool(true)));
    world.run_for(200, 50);
    assert_eq!(
        reports(&world.take_log(), onoff),
        vec![TlvValue::Bool(true)]
    );
    assert_eq!(
        world.controller.cached(node, onoff),
        Some(&TlvValue::Bool(true))
    );

    // Level and colour temperature.
    let level = MoveToLevelWithOnOff(MoveToLevelFields {
        level: Level::new(127).unwrap(),
        transition_time: Some(0),
        options_mask: 0,
        options_override: 0,
    });
    world.request(11, node, NodeCommand::invoke(LIGHT, &level).unwrap());
    let ct = MoveToColorTemperature {
        color_temperature_mireds: Mireds::new(250).unwrap(),
        transition_time: 0,
        options_mask: 0,
        options_override: 0,
    };
    world.request(12, node, NodeCommand::invoke(LIGHT, &ct).unwrap());
    world.run_for(200, 50);
    let log = world.take_log();
    assert_eq!(
        reports(&log, at(LIGHT, level_control::ID, 0x0000)),
        vec![TlvValue::UInt(127)]
    );
    assert_eq!(
        reports(&log, at(LIGHT, color_control::ID, 0x0007)),
        vec![TlvValue::UInt(250)]
    );

    // The door lock: the caller asks for an untimed invoke, the controller sends it timed
    // anyway, and state only changes through the device's own report.
    let unlock = NodeCommand::Invoke {
        command: UnlockDoor::default().to_command_data(LOCK).unwrap(),
        timed: false,
    };
    assert!(matches!(
        world.request(13, node, unlock),
        ControllerReply::Invoked(_)
    ));
    let lock_invocations: Vec<_> = world
        .node
        .invocations()
        .iter()
        .filter(|i| i.path.cluster == door_lock::ID)
        .collect();
    assert_eq!(lock_invocations.len(), 1);
    assert!(
        lock_invocations[0].timed,
        "door lock commands are always timed"
    );
    world.run_for(200, 50);
    assert_eq!(
        reports(&world.take_log(), lock_state),
        vec![TlvValue::UInt(2)]
    );
    world.request(
        14,
        node,
        NodeCommand::invoke(LOCK, &LockDoor::default()).unwrap(),
    );

    // The window covering.
    let lift = GoToLiftPercentage {
        lift_percent_100ths: Percent100ths::new(5000).unwrap(),
    };
    world.request(15, node, NodeCommand::invoke(COVER, &lift).unwrap());
    world.run_for(200, 50);
    let log = world.take_log();
    assert_eq!(
        reports(&log, at(COVER, window_covering::ID, 0x000E)),
        vec![TlvValue::UInt(5000)]
    );
    assert_eq!(reports(&log, lock_state), vec![TlvValue::UInt(1)]);

    // A write and a read.
    let written = world.request(
        16,
        node,
        NodeCommand::write(LIGHT, &OnOffAttribute::OnTime(30)),
    );
    assert!(matches!(written, ControllerReply::Written(_)));
    assert_eq!(
        world.node.attribute(at(LIGHT, on_off::ID, 0x4001)),
        Some(&TlvValue::UInt(30))
    );
    let read = world.request(
        17,
        node,
        NodeCommand::Read {
            attributes: vec![AttributePath::from(temperature)],
        },
    );
    let ControllerReply::Read(read) = read else {
        panic!("expected a read reply")
    };
    assert_eq!(read.len(), 1);

    // Restart the controller from what it persisted: the fabric's five parts and the latest
    // node record. It resumes CASE in one round trip and resubscribes.
    let fabric = world.controller.fabric().clone();
    let restored_fabric = FabricMaterial::from_parts(
        fabric.root_key_bytes().as_slice(),
        &fabric.rcac_tlv().unwrap(),
        fabric.ipk_epoch_bytes().as_slice(),
        fabric.hub_key_bytes().as_slice(),
        &fabric.hub_noc_tlv().unwrap(),
    )
    .unwrap();
    let latest = world.controller.record(node).unwrap().to_bytes().unwrap();
    let restored = vec![NodeRecord::from_bytes(&latest).unwrap()];
    let trust = trust_for(&world.node);
    world.controller =
        MatterController::restore(controller_config(trust), restored_fabric, restored).unwrap();
    let resumed_before = world.node.resumptions();
    world.run_for(300, 50);
    assert_eq!(world.node.resumptions(), resumed_before + 1, "Sigma2Resume");
    assert!(world.controller.is_reachable(node));
    assert!(world.controller.is_subscribed(node));
    let log = world.take_log();
    assert_eq!(reports(&log, onoff), vec![TlvValue::Bool(true)]);
    assert!(
        !records(&log).is_empty(),
        "the fresh resumption id is persisted"
    );
    assert!(matches!(
        world.request(20, node, NodeCommand::invoke(LIGHT, &on_off::Off).unwrap()),
        ControllerReply::Invoked(_)
    ));

    // Share the node with another ecosystem: a timed OpenCommissioningWindow with a fresh
    // passcode. A second administrator can PASE with the code it returns.
    world.feed(ControllerInput::OpenWindow {
        request: RequestId(30),
        node,
        timeout: CommissioningTimeout::new(180).unwrap(),
    });
    world.run_for(200, 50);
    let ControllerReply::WindowOpened {
        manual_code,
        discriminator,
    } = reply(&world.take_log(), 30).unwrap()
    else {
        panic!("expected an open window")
    };
    assert!(world.node.window_open());
    assert!(world
        .node
        .invocations()
        .iter()
        .any(|i| i.path.cluster.get() == 0x003C && i.timed));
    let code = ManualPairingCode::parse(&manual_code.digits()).unwrap();
    assert_eq!(code.passcode, manual_code.passcode);
    assert_eq!(code.discriminator, discriminator.short());

    let mut second = {
        let config = ControllerConfig::new(
            FabricId::new(0xFAB0_0002).unwrap(),
            NodeId::new(0x0002_0001).unwrap(),
            CaseAuthTag::new(0x0002_0001).unwrap(),
            trust_for(&world.node),
        );
        let fabric = FabricMaterial::generate(&config, unix(), &mut world.rng).unwrap();
        MatterController::new(config, fabric).unwrap()
    };
    std::mem::swap(&mut world.controller, &mut second);
    world.feed(ControllerInput::Commission {
        request: RequestId(31),
        address: world.address.clone(),
        payload: OnboardingPayload::Manual(manual_code),
    });
    world.run_for(300, 50);
    let log = world.take_log();
    // The single-fabric simulator has no slot left, so the second admin gets as far as
    // AddNOC (PASE with the new code, attestation and CSR all passed) and rolls back.
    assert_eq!(
        reply(&log, 31).unwrap_err(),
        ControllerError::CommissioningRefused {
            step: CommissionStep::AddingNoc,
            code: 5
        }
    );
    assert!(log.iter().any(|o| matches!(
        o,
        ControllerOutput::CommissionProgress {
            step: CommissionStep::RollingBack,
            ..
        }
    )));
    assert!(!world.node.fail_safe_armed());
    assert!(
        world.node.is_commissioned(),
        "the first fabric is untouched"
    );
    std::mem::swap(&mut world.controller, &mut second);

    // Remove the fabric: RemoveFabric, then the controller forgets the node.
    world.feed(ControllerInput::RemoveNode {
        request: RequestId(40),
        node,
    });
    world.run_for(200, 50);
    let log = world.take_log();
    assert_eq!(reply(&log, 40).unwrap(), ControllerReply::Removed { node });
    assert!(log.iter().any(|o| matches!(
        o,
        ControllerOutput::Persist(PersistUpdate::NodeRemoved(n)) if *n == node
    )));
    assert!(!world.node.is_commissioned());
    assert!(world.controller.nodes().is_empty());
    let gone = world.controller.step(
        world.clock(),
        ControllerInput::Command {
            request: RequestId(41),
            node,
            command: NodeCommand::invoke(LIGHT, &On).unwrap(),
        },
        &mut world.rng,
    );
    assert!(gone.iter().any(|o| matches!(
        o,
        ControllerOutput::Reply {
            result: Err(ControllerError::UnknownNode(_)),
            ..
        }
    )));
}

#[test]
fn a_wrong_passcode_fails_closed() {
    let mut world = World::new(11, true);
    world.feed(ControllerInput::Commission {
        request: RequestId(1),
        address: world.address.clone(),
        payload: manual(PASSCODE + 1, 3840),
    });
    world.run_for(300, 50);
    let error = reply(&world.log, 1).unwrap_err();
    assert!(matches!(error, ControllerError::Pase(_)), "{error:?}");
    assert!(!world.node.fail_safe_armed());
    assert!(!world.node.is_commissioned());
    assert!(world.controller.nodes().is_empty());
}

#[test]
fn an_untrusted_attestation_chain_fails_closed_and_rolls_the_fail_safe_back() {
    let mut world = World::new(13, false);
    world.feed(ControllerInput::Commission {
        request: RequestId(1),
        address: world.address.clone(),
        payload: manual(PASSCODE, 3840),
    });
    world.run_for(300, 50);
    let log = world.take_log();
    assert_eq!(
        reply(&log, 1).unwrap_err(),
        ControllerError::Attestation(AttestationError::UntrustedPaa)
    );
    let steps: Vec<CommissionStep> = log
        .iter()
        .filter_map(|o| match o {
            ControllerOutput::CommissionProgress { step, .. } => Some(*step),
            _ => None,
        })
        .collect();
    assert!(steps.contains(&CommissionStep::RollingBack));
    assert!(!steps.contains(&CommissionStep::VerifyingAttestation));
    assert!(!steps.contains(&CommissionStep::RequestingCsr));
    assert!(!world.node.fail_safe_armed(), "the fail-safe was disarmed");
    assert!(!world.node.is_commissioned());
    assert!(records(&log).is_empty());
}

#[test]
fn offline_rediscovery_needs_case_before_persisting_a_move() {
    let mut world = World::new(43, true);
    let node = commission(&mut world);
    world.take_log();
    let original = world.address.clone();
    let moved = PeerAddress::new("[fe80::2%3]:5566").unwrap();
    let candidate = ControllerInput::Rediscover { node, address: moved.clone() };
    world.feed(candidate.clone());
    assert_eq!(world.controller.live_address(node), Some(&original));

    world.node.reboot();
    world.now += 80_000;
    let retry = world.controller.step(world.clock(), ControllerInput::Tick, &mut world.rng);
    assert!(retry.iter().any(|o| matches!(o, ControllerOutput::Send { to, .. } if to == &original)));
    // Discovery completes while CASE to the old address is still in flight.
    let alternate = PeerAddress::new("[fe80::3%3]:5566").unwrap();
    let probe = ControllerInput::Rediscover { node, address: alternate.clone() };
    let attempt = world.controller.step(world.clock(), probe.clone(), &mut world.rng);
    assert!(attempt.iter().any(|o| matches!(o, ControllerOutput::Send { to, .. } if to == &alternate)));
    assert!(records(&attempt).is_empty());
    assert_eq!(world.controller.record(node).unwrap().address, original);
    let duplicate = world.controller.step(world.clock(), probe, &mut world.rng);
    assert!(!duplicate.iter().any(|o| matches!(o, ControllerOutput::Send { .. })));

    // No answer there either. The next candidate arrives during backoff.
    world.now += 16_000;
    world.controller.step(world.clock(), ControllerInput::Tick, &mut world.rng);
    assert!(!world.controller.is_reachable(node));
    let out = world.controller.step(world.clock(), candidate, &mut world.rng);
    assert!(records(&out).is_empty());
    assert_eq!(world.controller.live_address(node), Some(&moved));
    assert_eq!(world.controller.record(node).unwrap().address, original);
    let Some(ControllerOutput::Send { to, bytes }) = out.first() else {
        panic!("expected immediate CASE");
    };
    assert_eq!(to, &moved);
    world.address = moved.clone();
    for bytes in world.node.receive(world.clock().monotonic, bytes, &mut world.rng) {
        world.feed(ControllerInput::Datagram { from: moved.clone(), bytes });
    }
    assert!(world.controller.is_subscribed(node));
    assert_eq!(records(&world.take_log()).last().unwrap().address, moved);
}

#[test]
fn a_lapsed_subscription_reconnects_with_resumption_and_resubscribes() {
    let mut world = World::new(17, true);
    let node = commission(&mut world);
    world.take_log();
    // The node reboots: sessions and subscriptions are gone, the fabric is kept.
    world.node.reboot();
    let resumed = world.node.resumptions();
    // Past the negotiated max interval (60 s) plus the liveness margin (10 s).
    world.run_for(75_000, 500);
    let log = world.take_log();
    let statuses: Vec<bool> = log
        .iter()
        .filter_map(|o| match o {
            ControllerOutput::NodeStatus { reachable, .. } => Some(*reachable),
            _ => None,
        })
        .collect();
    assert_eq!(statuses, vec![false, true]);
    assert_eq!(world.node.resumptions(), resumed + 1);
    assert!(world.controller.is_subscribed(node));
    assert_eq!(world.node.subscription_count(), 1);
}

#[test]
fn a_command_while_unreachable_waits_for_the_session_then_runs() {
    let mut world = World::new(19, true);
    let node = commission(&mut world);
    world.take_log();
    world.node.reboot();
    // The controller still believes its session is live; the node no longer knows it, so
    // the request goes unanswered until MRP gives up, then CASE is re-established.
    world.feed(ControllerInput::Command {
        request: RequestId(5),
        node,
        command: NodeCommand::invoke(LIGHT, &On).unwrap(),
    });
    world.run_for(20_000, 100);
    let log = world.take_log();
    assert_eq!(reply(&log, 5).unwrap_err(), ControllerError::Unreachable);
    assert!(world.controller.is_reachable(node));
    let retry = world.request(6, node, NodeCommand::invoke(LIGHT, &On).unwrap());
    assert!(matches!(retry, ControllerReply::Invoked(_)));
}

#[test]
fn missing_basic_information_identity_fails_closed() {
    for missing in [basic_information::VENDOR_ID, basic_information::PRODUCT_ID] {
        let mut world = World::new(23, true);
        let removed = world.node.remove_attribute(ConcreteAttributePath {
            endpoint: EndpointId::new(0),
            cluster: basic_information::ID,
            attribute: missing,
        });
        assert!(removed.is_some());

        world.feed(ControllerInput::Commission {
            request: RequestId(1),
            address: world.address.clone(),
            payload: manual(PASSCODE, 3840),
        });
        world.run_for(300, 50);
        let log = world.take_log();
        assert_eq!(
            reply(&log, 1).unwrap_err(),
            ControllerError::UnexpectedResponse,
            "missing BasicInformation attribute {missing:?} must fail closed"
        );
        assert!(!world.node.fail_safe_armed());
        assert!(!world.node.is_commissioned());
        assert!(world.controller.nodes().is_empty());
        assert!(records(&log).is_empty());
    }
}

#[test]
fn remove_node_cancels_sibling_inflight_ops() {
    let mut world = World::new(29, true);
    let node = commission(&mut world);
    world.take_log();

    // Start a command so it enters node.ops, but do not deliver its datagram to the node yet.
    let _sent = world.controller.step(
        world.clock(),
        ControllerInput::Command {
            request: RequestId(100),
            node,
            command: NodeCommand::invoke(LIGHT, &On).unwrap(),
        },
        &mut world.rng,
    );

    // Removing the node while RequestId(100) is still in-flight must cancel RequestId(100).
    world.feed(ControllerInput::RemoveNode {
        request: RequestId(101),
        node,
    });
    let log = world.take_log();
    assert_eq!(reply(&log, 101).unwrap(), ControllerReply::Removed { node });
    assert_eq!(reply(&log, 100).unwrap_err(), ControllerError::Cancelled);
    assert!(!world.controller.is_subscribed(node));
    assert!(!world.controller.is_reachable(node));
    assert!(world.controller.record(node).is_none());
    assert_eq!(
        log.iter()
            .filter(|event| matches!(event,
                ControllerOutput::NodeStatus { node: id, reachable: false } if *id == node
            ))
            .count(),
        1
    );
    assert!(!world.node.is_commissioned());
    assert!(world.controller.nodes().is_empty());
}

#[test]
fn commissioning_sets_default_fabric_label_via_update_fabric_label() {
    let mut world = World::new(31, true);
    let _node = commission(&mut world);
    let invoked = world.node.invocations().iter().any(|inv| {
        inv.path.endpoint == EndpointId::new(0)
            && inv.path.cluster == wrath_matter::clusters::operational_credentials::ID
            && inv.path.command == wrath_matter::im::CommandId::new(0x09)
    });
    assert!(
        invoked,
        "commissioning must invoke OperationalCredentials::UpdateFabricLabel (0x003E/0x09)"
    );
    assert_eq!(world.node.fabric_label(), Some("Wrath"));
}

#[test]
fn commissioning_supports_custom_and_empty_fabric_label() {
    use wrath_matter::clusters::BoundedText;

    // Custom fabric label is written during commissioning.
    let mut world = World::new(37, true);
    let mut trust = PaaTrustStore::new();
    trust.add_der(world.node.paa_der()).unwrap();
    let config = ControllerConfig::new(
        FabricId::new(0x0000_0001_0000_0001).unwrap(),
        NodeId::new(1).unwrap(),
        CaseAuthTag::new(0x0001_0001).unwrap(),
        trust,
    )
    .with_fabric_label(BoundedText::new("Home Hub").unwrap());
    let fabric = FabricMaterial::generate(&config, UnixTime::from_unix_seconds(NOW_UNIX), &mut world.rng).unwrap();
    world.controller = MatterController::new(config, fabric).unwrap();

    let _node = commission(&mut world);
    assert_eq!(world.node.fabric_label(), Some("Home Hub"));

    // Empty fabric label skips UpdateFabricLabel cleanly.
    let mut empty_world = World::new(41, true);
    let mut trust2 = PaaTrustStore::new();
    trust2.add_der(empty_world.node.paa_der()).unwrap();
    let config2 = ControllerConfig::new(
        FabricId::new(0x0000_0001_0000_0001).unwrap(),
        NodeId::new(1).unwrap(),
        CaseAuthTag::new(0x0001_0001).unwrap(),
        trust2,
    )
    .with_fabric_label(BoundedText::new("").unwrap());
    let fabric2 = FabricMaterial::generate(&config2, UnixTime::from_unix_seconds(NOW_UNIX), &mut empty_world.rng).unwrap();
    empty_world.controller = MatterController::new(config2, fabric2).unwrap();

    let _node2 = commission(&mut empty_world);
    let log = empty_world.take_log();
    let saw_label_step = log.iter().any(|o| {
        matches!(
            o,
            ControllerOutput::CommissionProgress {
                step: CommissionStep::UpdatingFabricLabel,
                ..
            }
        )
    });
    assert!(!saw_label_step, "empty fabric label should skip UpdateFabricLabel");
    assert_eq!(empty_world.node.fabric_label(), Some(""));
}
