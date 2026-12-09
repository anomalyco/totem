//! Message Reliability Protocol, driven entirely by a fake `u64` millisecond clock.
//!
//! The first group of tests pins exact behaviour (backoff schedule, standalone ack timer,
//! piggybacking, duplicate handling). The simulation at the end runs two engines over a
//! network that drops, duplicates, delays and reorders frames, and checks the end-to-end
//! guarantees: nothing is delivered twice, every reliable message ends acknowledged or failed,
//! and the run is reproducible.

use std::collections::{BTreeMap, BTreeSet};

use totem_matter::clock::{Duration, Instant};
use totem_matter::ids::{ExchangeId, MessageCounter};
use totem_matter::message::{ProtocolHeader, ProtocolId};
use totem_matter::mrp::{
    ActiveThreshold, CounterPolicy, ExchangeKey, MrpAction, MrpConfig, MrpEngine, MrpError,
    MrpFrame, MrpInput, MrpInterval, MrpParameters, OutboundMessage, MAX_PENDING_ACKS,
};

fn at(ms: u64) -> Instant {
    Instant::from_millis(ms)
}

fn exact_config() -> MrpConfig {
    MrpConfig {
        jitter: false,
        ..MrpConfig::default()
    }
}

fn ours(id: u16) -> ExchangeKey {
    ExchangeKey {
        id: ExchangeId::new(id),
        we_initiated: true,
    }
}

fn request(id: u16, reliable: bool) -> OutboundMessage {
    OutboundMessage {
        exchange: ours(id),
        protocol: ProtocolId::INTERACTION_MODEL,
        opcode: 0x02,
        reliable,
        payload: vec![id as u8],
    }
}

fn incoming(
    counter: u32,
    exchange: u16,
    peer_initiated: bool,
    reliable: bool,
    ack: Option<u32>,
) -> MrpFrame {
    MrpFrame {
        counter: MessageCounter::new(counter),
        header: ProtocolHeader {
            initiator: peer_initiated,
            needs_ack: reliable,
            ack_counter: ack.map(MessageCounter::new),
            opcode: 0x05,
            exchange_id: ExchangeId::new(exchange),
            protocol: ProtocolId::INTERACTION_MODEL,
            secured_extensions: None,
        },
        payload: vec![0xEE],
    }
}

fn sends(actions: &[MrpAction]) -> Vec<&MrpFrame> {
    actions
        .iter()
        .filter_map(|a| match a {
            MrpAction::Send(f) => Some(f),
            _ => None,
        })
        .collect()
}

#[test]
fn reliable_send_backs_off_on_the_spec_schedule_then_fails() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(100), 0);
    let actions = e
        .step(MrpInput::Send {
            now: at(0),
            message: request(1, true),
        })
        .unwrap();
    let frame = sends(&actions)[0].clone();
    assert_eq!(frame.counter, MessageCounter::new(100));
    assert!(frame.header.needs_ack && frame.header.initiator);
    // Idle peer: 500 ms * 1.1 = 550 ms.
    assert!(actions.contains(&MrpAction::ArmRetransmit {
        counter: frame.counter,
        at: at(550)
    }));

    // Retransmissions at 550, 1100 (+550), 1980 (+880), 3388 (+1408); failure at 5640 (+2252).
    let schedule = [550u64, 1100, 1980, 3388];
    let mut retransmits = 0;
    for (i, t) in schedule.iter().enumerate() {
        assert!(e
            .step(MrpInput::Tick { now: at(t - 1) })
            .unwrap()
            .is_empty());
        let actions = e.step(MrpInput::Tick { now: at(*t) }).unwrap();
        let resent = sends(&actions);
        assert_eq!(resent, vec![&frame], "retransmission {i} is the same frame");
        retransmits += 1;
        let next = schedule.get(i + 1).copied().unwrap_or(5640);
        assert!(
            actions.contains(&MrpAction::ArmRetransmit {
                counter: frame.counter,
                at: at(next)
            }),
            "{actions:?}"
        );
        assert_eq!(e.next_deadline(), Some(at(next)));
    }
    assert_eq!(retransmits, 4, "five transmissions in total");
    let actions = e.step(MrpInput::Tick { now: at(5640) }).unwrap();
    assert_eq!(
        actions,
        vec![MrpAction::Failed {
            exchange: ours(1),
            counter: frame.counter
        }]
    );
    assert_eq!(e.pending_count(), 0);
    assert_eq!(e.next_deadline(), None);
}

#[test]
fn an_active_peer_uses_the_active_interval() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    e.step(MrpInput::Receive {
        now: at(1000),
        frame: incoming(9, 50, true, false, None),
    })
    .unwrap();
    // Heard 0 ms ago: active, 300 * 1.1 = 330.
    let actions = e
        .step(MrpInput::Send {
            now: at(1000),
            message: request(2, true),
        })
        .unwrap();
    assert!(actions.contains(&MrpAction::ArmRetransmit {
        counter: MessageCounter::new(1),
        at: at(1330)
    }));
    // Heard 4001 ms ago: idle again.
    let actions = e
        .step(MrpInput::Send {
            now: at(5001),
            message: request(3, true),
        })
        .unwrap();
    assert!(actions.contains(&MrpAction::ArmRetransmit {
        counter: MessageCounter::new(2),
        at: at(5551)
    }));
}

#[test]
fn peer_parameters_change_the_schedule() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    e.set_peer_parameters(MrpParameters {
        idle_interval: MrpInterval::from_millis(2000).unwrap(),
        active_interval: MrpInterval::from_millis(1000).unwrap(),
        active_threshold: ActiveThreshold::from_millis(0),
    });
    let actions = e
        .step(MrpInput::Send {
            now: at(0),
            message: request(1, true),
        })
        .unwrap();
    assert!(actions.contains(&MrpAction::ArmRetransmit {
        counter: MessageCounter::new(1),
        at: at(2200)
    }));
    assert_eq!(MrpInterval::from_millis(3_600_001), None);
}

#[test]
fn jitter_stays_within_a_quarter_of_the_base() {
    let mut e = MrpEngine::new(MrpConfig::default(), MessageCounter::new(1), 0xC0FFEE);
    let mut seen = BTreeSet::new();
    for id in 0..32u16 {
        let actions = e
            .step(MrpInput::Send {
                now: at(0),
                message: request(id, true),
            })
            .unwrap();
        let deadline = actions
            .iter()
            .find_map(|a| match a {
                MrpAction::ArmRetransmit { at, .. } => Some(at.as_millis()),
                _ => None,
            })
            .unwrap();
        assert!((550..688).contains(&deadline), "{deadline}");
        seen.insert(deadline);
    }
    assert!(seen.len() > 8, "jitter spreads retransmissions: {seen:?}");
}

#[test]
fn piggybacked_ack_clears_the_pending_message() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(500), 0);
    e.step(MrpInput::Send {
        now: at(0),
        message: request(7, true),
    })
    .unwrap();
    // The response on the same exchange carries our counter in its A field.
    let response = incoming(9000, 7, false, true, Some(500));
    let actions = e
        .step(MrpInput::Receive {
            now: at(40),
            frame: response.clone(),
        })
        .unwrap();
    assert_eq!(
        actions,
        vec![
            MrpAction::Acknowledged {
                exchange: ours(7),
                counter: MessageCounter::new(500)
            },
            MrpAction::ArmStandaloneAck {
                exchange: ours(7),
                at: at(240)
            },
            MrpAction::Deliver(response),
        ]
    );
    assert_eq!(e.pending_count(), 0);
    // Nothing is retransmitted at 550; only the standalone ack for the response goes out.
    let later = e.step(MrpInput::Tick { now: at(600) }).unwrap();
    assert!(sends(&later).iter().all(|f| f.is_standalone_ack()));
}

#[test]
fn an_ack_for_another_exchange_does_not_clear_the_message() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(500), 0);
    e.step(MrpInput::Send {
        now: at(0),
        message: request(7, true),
    })
    .unwrap();
    let wrong = incoming(1, 8, false, false, Some(500));
    let actions = e
        .step(MrpInput::Receive {
            now: at(10),
            frame: wrong,
        })
        .unwrap();
    assert!(!actions
        .iter()
        .any(|a| matches!(a, MrpAction::Acknowledged { .. })));
    assert_eq!(e.pending_count(), 1);
}

#[test]
fn standalone_ack_goes_out_after_200_ms_unless_piggybacked() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(10), 0);
    let peer = ExchangeKey {
        id: ExchangeId::new(3),
        we_initiated: false,
    };

    // Case 1: nothing to send back; standalone ack at 200 ms.
    e.step(MrpInput::Receive {
        now: at(0),
        frame: incoming(77, 3, true, true, None),
    })
    .unwrap();
    assert!(e.ack_pending(peer));
    assert_eq!(e.next_deadline(), Some(at(200)));
    assert!(e.step(MrpInput::Tick { now: at(199) }).unwrap().is_empty());
    let actions = e.step(MrpInput::Tick { now: at(200) }).unwrap();
    let acks = sends(&actions);
    assert_eq!(acks.len(), 1);
    let ack = acks[0];
    assert!(ack.is_standalone_ack());
    assert_eq!(ack.header.ack_counter, Some(MessageCounter::new(77)));
    assert!(!ack.header.needs_ack);
    assert!(
        !ack.header.initiator,
        "responder side of the peer's exchange"
    );
    assert_eq!(ack.header.exchange_id, ExchangeId::new(3));
    assert_eq!(ack.counter, MessageCounter::new(10));
    assert!(!e.ack_pending(peer));

    // Case 2: the application answers within 200 ms; the ack rides on the answer.
    e.step(MrpInput::Receive {
        now: at(1000),
        frame: incoming(78, 3, true, true, None),
    })
    .unwrap();
    let reply = OutboundMessage {
        exchange: peer,
        ..request(3, true)
    };
    let actions = e
        .step(MrpInput::Send {
            now: at(1050),
            message: reply,
        })
        .unwrap();
    let out = sends(&actions);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].header.ack_counter, Some(MessageCounter::new(78)));
    assert!(out[0].header.needs_ack);
    assert!(!e.ack_pending(peer));
    let later = e.step(MrpInput::Tick { now: at(1250) }).unwrap();
    assert!(sends(&later).iter().all(|f| !f.is_standalone_ack()));
}

#[test]
fn a_second_reliable_message_flushes_the_first_ack() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    e.step(MrpInput::Receive {
        now: at(0),
        frame: incoming(10, 4, true, true, None),
    })
    .unwrap();
    let actions = e
        .step(MrpInput::Receive {
            now: at(5),
            frame: incoming(11, 4, true, true, None),
        })
        .unwrap();
    let flushed = sends(&actions);
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].header.ack_counter, Some(MessageCounter::new(10)));
    let later = e.step(MrpInput::Tick { now: at(205) }).unwrap();
    assert_eq!(
        sends(&later)[0].header.ack_counter,
        Some(MessageCounter::new(11))
    );
}

#[test]
fn duplicates_are_dropped_and_reliable_ones_reacknowledged_at_once() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    let frame = incoming(42, 9, true, true, None);
    let first = e
        .step(MrpInput::Receive {
            now: at(0),
            frame: frame.clone(),
        })
        .unwrap();
    assert!(first.contains(&MrpAction::Deliver(frame.clone())));
    // Ack went out at 200.
    e.step(MrpInput::Tick { now: at(200) }).unwrap();
    // The peer did not hear it and retransmits.
    let again = e
        .step(MrpInput::Receive {
            now: at(550),
            frame: frame.clone(),
        })
        .unwrap();
    assert!(!again.iter().any(|a| matches!(a, MrpAction::Deliver(_))));
    assert!(again.contains(&MrpAction::DuplicateDropped {
        counter: MessageCounter::new(42)
    }));
    let ack = sends(&again);
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0].header.ack_counter, Some(MessageCounter::new(42)));

    // An unreliable duplicate is dropped silently.
    let plain = incoming(43, 9, true, false, None);
    e.step(MrpInput::Receive {
        now: at(600),
        frame: plain.clone(),
    })
    .unwrap();
    let dup = e
        .step(MrpInput::Receive {
            now: at(601),
            frame: plain,
        })
        .unwrap();
    assert_eq!(
        dup,
        vec![MrpAction::DuplicateDropped {
            counter: MessageCounter::new(43)
        }]
    );
}

#[test]
fn the_receive_window_accepts_reordering_and_rejects_replays() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    let deliver = |e: &mut MrpEngine, c: u32| {
        e.step(MrpInput::Receive {
            now: at(0),
            frame: incoming(c, 1, true, false, None),
        })
        .unwrap()
        .iter()
        .any(|a| matches!(a, MrpAction::Deliver(_)))
    };
    assert!(deliver(&mut e, 1000));
    assert!(deliver(&mut e, 1003));
    assert!(deliver(&mut e, 1001), "late but inside the window");
    assert!(!deliver(&mut e, 1001), "replay");
    assert!(deliver(&mut e, 1002));
    assert!(deliver(&mut e, 1003 + 40));
    assert!(
        deliver(&mut e, 1003 + 40 - 32),
        "the oldest counter still in the window"
    );
    let stale = e
        .step(MrpInput::Receive {
            now: at(0),
            frame: incoming(1003, 1, true, true, None),
        })
        .unwrap();
    assert_eq!(
        stale,
        vec![MrpAction::StaleDropped {
            counter: MessageCounter::new(1003)
        }],
        "behind the window on a secure session: dropped and, though reliable, not acknowledged"
    );

    // Counters wrap.
    let mut w = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    assert!(deliver(&mut w, u32::MAX - 1));
    assert!(deliver(&mut w, 2));
    assert!(deliver(&mut w, u32::MAX));
    assert!(!deliver(&mut w, u32::MAX - 1));

    // On the unsecured session a restarted peer's lower counter starts a new window.
    let mut u = MrpEngine::new(
        MrpConfig {
            counter_policy: CounterPolicy::Unsecured,
            ..exact_config()
        },
        MessageCounter::new(1),
        0,
    );
    assert!(deliver(&mut u, 5_000_000));
    assert!(deliver(&mut u, 17));
    assert!(!deliver(&mut u, 17));
}

#[test]
fn one_reliable_message_per_exchange_and_a_bounded_table() {
    let mut e = MrpEngine::new(
        MrpConfig {
            max_pending: 2,
            ..exact_config()
        },
        MessageCounter::new(1),
        0,
    );
    e.step(MrpInput::Send {
        now: at(0),
        message: request(1, true),
    })
    .unwrap();
    assert_eq!(
        e.step(MrpInput::Send {
            now: at(0),
            message: request(1, true)
        }),
        Err(MrpError::ExchangeBusy(ours(1)))
    );
    // Unreliable messages are always allowed.
    assert!(e
        .step(MrpInput::Send {
            now: at(0),
            message: request(1, false)
        })
        .is_ok());
    e.step(MrpInput::Send {
        now: at(0),
        message: request(2, true),
    })
    .unwrap();
    assert_eq!(
        e.step(MrpInput::Send {
            now: at(0),
            message: request(3, true)
        }),
        Err(MrpError::TooManyPending(2))
    );
}

#[test]
fn counters_increase_and_wrap() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(u32::MAX), 0);
    let a = e
        .step(MrpInput::Send {
            now: at(0),
            message: request(1, false),
        })
        .unwrap();
    let b = e
        .step(MrpInput::Send {
            now: at(0),
            message: request(1, false),
        })
        .unwrap();
    assert_eq!(sends(&a)[0].counter, MessageCounter::new(u32::MAX));
    assert_eq!(sends(&b)[0].counter, MessageCounter::new(0));
    assert_eq!(
        MrpConfig::default().standalone_ack_timeout,
        Duration::from_millis(200)
    );
}

// ---------------------------------------------------------------------------------------
// Simulation
// ---------------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    A,
    B,
}

struct Faults {
    drop_percent: u64,
    duplicate_percent: u64,
    max_delay_ms: u64,
}

#[derive(Default, Debug, PartialEq)]
struct Outcome {
    b_delivered: BTreeMap<u16, u32>,
    a_delivered: BTreeMap<u16, u32>,
    a_acknowledged: BTreeMap<u16, u32>,
    a_failed: BTreeMap<u16, u32>,
    b_acknowledged: BTreeMap<u16, u32>,
    b_failed: BTreeMap<u16, u32>,
    duplicates_dropped: u32,
    stale_dropped: u32,
    standalone_acks_from_b: u32,
    frames_on_wire: u32,
    finished_at: u64,
    trace: Vec<String>,
}

fn simulate(exchanges: u16, faults: Faults, seed: u64) -> (Outcome, MrpEngine, MrpEngine) {
    let mut rng = Rng(seed);
    let mut a = MrpEngine::new(
        MrpConfig::default(),
        MessageCounter::new(0x0100_0000),
        seed ^ 1,
    );
    let mut b = MrpEngine::new(
        MrpConfig::default(),
        MessageCounter::new(0x0F00_0000),
        seed ^ 2,
    );
    // (deliver_at, sequence, destination, frame)
    let mut wire: Vec<(u64, u64, Side, MrpFrame)> = Vec::new();
    let mut seq = 0u64;
    let mut out = Outcome::default();
    let mut next_request = 0u16;
    let mut now = 0u64;

    loop {
        let app_due = (next_request < exchanges).then(|| u64::from(next_request) * 50);
        let candidates = [
            app_due,
            wire.iter().map(|w| w.0).min(),
            a.next_deadline().map(Instant::as_millis),
            b.next_deadline().map(Instant::as_millis),
        ];
        let Some(next) = candidates.iter().flatten().min().copied() else {
            break;
        };
        assert!(next < 600_000, "simulation did not settle");
        now = now.max(next);

        let mut inputs: Vec<(Side, MrpInput)> = Vec::new();
        if app_due == Some(now) {
            let id = next_request;
            next_request += 1;
            inputs.push((
                Side::A,
                MrpInput::Send {
                    now: at(now),
                    message: OutboundMessage {
                        exchange: ExchangeKey {
                            id: ExchangeId::new(id),
                            we_initiated: true,
                        },
                        protocol: ProtocolId::INTERACTION_MODEL,
                        opcode: 0x02,
                        reliable: true,
                        payload: id.to_le_bytes().to_vec(),
                    },
                },
            ));
        }
        wire.sort_by_key(|w| (w.0, w.1));
        while wire.first().is_some_and(|w| w.0 <= now) {
            let (_, _, to, frame) = wire.remove(0);
            inputs.push((
                to,
                MrpInput::Receive {
                    now: at(now),
                    frame,
                },
            ));
        }
        inputs.push((Side::A, MrpInput::Tick { now: at(now) }));
        inputs.push((Side::B, MrpInput::Tick { now: at(now) }));

        while let Some((side, input)) = (!inputs.is_empty()).then(|| inputs.remove(0)) {
            let engine = match side {
                Side::A => &mut a,
                Side::B => &mut b,
            };
            let actions = engine
                .step(input)
                .expect("simulation never overfills an exchange");
            for action in actions {
                out.trace.push(format!("{now} {side:?} {action:?}"));
                match action {
                    MrpAction::Send(frame) => {
                        out.frames_on_wire += 1;
                        if side == Side::B && frame.is_standalone_ack() {
                            out.standalone_acks_from_b += 1;
                        }
                        let to = if side == Side::A { Side::B } else { Side::A };
                        let copies = if rng.chance(faults.duplicate_percent) {
                            2
                        } else {
                            1
                        };
                        for _ in 0..copies {
                            if rng.chance(faults.drop_percent) {
                                continue;
                            }
                            let delay = 1 + rng.next() % faults.max_delay_ms.max(1);
                            seq += 1;
                            wire.push((now + delay, seq, to, frame.clone()));
                        }
                    }
                    MrpAction::Deliver(frame) => {
                        let id = frame.header.exchange_id.get();
                        match side {
                            Side::B => {
                                *out.b_delivered.entry(id).or_default() += 1;
                                // The application answers at once, reliably, on the same
                                // exchange: the ack for the request rides on the answer.
                                inputs.insert(
                                    0,
                                    (
                                        Side::B,
                                        MrpInput::Send {
                                            now: at(now),
                                            message: OutboundMessage {
                                                exchange: frame.received_exchange(),
                                                protocol: ProtocolId::INTERACTION_MODEL,
                                                opcode: 0x05,
                                                reliable: true,
                                                payload: frame.payload.clone(),
                                            },
                                        },
                                    ),
                                );
                            }
                            Side::A => {
                                assert_eq!(
                                    frame.payload,
                                    id.to_le_bytes(),
                                    "answer matches request"
                                );
                                *out.a_delivered.entry(id).or_default() += 1;
                            }
                        }
                    }
                    MrpAction::Acknowledged { exchange, .. } => {
                        let map = if side == Side::A {
                            &mut out.a_acknowledged
                        } else {
                            &mut out.b_acknowledged
                        };
                        *map.entry(exchange.id.get()).or_default() += 1;
                    }
                    MrpAction::Failed { exchange, .. } => {
                        let map = if side == Side::A {
                            &mut out.a_failed
                        } else {
                            &mut out.b_failed
                        };
                        *map.entry(exchange.id.get()).or_default() += 1;
                    }
                    MrpAction::DuplicateDropped { .. } => out.duplicates_dropped += 1,
                    MrpAction::StaleDropped { .. } => out.stale_dropped += 1,
                    MrpAction::ArmRetransmit { .. } | MrpAction::ArmStandaloneAck { .. } => {}
                }
            }
        }
    }
    out.finished_at = now;
    (out, a, b)
}

fn assert_end_to_end_guarantees(out: &Outcome, a: &MrpEngine, b: &MrpEngine, exchanges: u16) {
    for (side, map) in [("B", &out.b_delivered), ("A", &out.a_delivered)] {
        for (id, n) in map {
            assert_eq!(*n, 1, "{side} delivered exchange {id} {n} times");
        }
    }
    for id in 0..exchanges {
        let acked = out.a_acknowledged.get(&id).copied().unwrap_or(0);
        let failed = out.a_failed.get(&id).copied().unwrap_or(0);
        assert_eq!(
            acked + failed,
            1,
            "request {id}: acked {acked}, failed {failed}"
        );
        if acked == 1 {
            assert!(
                out.b_delivered.contains_key(&id),
                "acknowledged but never delivered: {id}"
            );
        }
    }
    for (id, _) in out.b_acknowledged.iter().chain(out.b_failed.iter()) {
        assert!(out.b_delivered.contains_key(id));
    }
    assert_eq!(a.pending_count(), 0);
    assert_eq!(b.pending_count(), 0);
    assert_eq!(a.next_deadline(), None);
    assert_eq!(b.next_deadline(), None);
}

#[test]
fn simulation_on_a_perfect_network_acknowledges_everything_by_piggybacking() {
    let n = 40;
    let (out, a, b) = simulate(
        n,
        Faults {
            drop_percent: 0,
            duplicate_percent: 0,
            max_delay_ms: 30,
        },
        0x1111,
    );
    assert_end_to_end_guarantees(&out, &a, &b, n);
    assert_eq!(out.a_acknowledged.len(), n as usize);
    assert_eq!(out.b_acknowledged.len(), n as usize);
    assert!(out.a_failed.is_empty() && out.b_failed.is_empty());
    assert_eq!(out.b_delivered.len(), n as usize);
    assert_eq!(out.a_delivered.len(), n as usize);
    // B always answers before its ack timer fires, so it never sends a standalone ack.
    assert_eq!(out.standalone_acks_from_b, 0);
    // Request + answer + A's standalone ack for the answer: three frames per exchange.
    assert_eq!(out.frames_on_wire, 3 * u32::from(n));
    assert_eq!(out.duplicates_dropped, 0);
}

#[test]
fn simulation_under_loss_duplication_and_reordering_keeps_its_guarantees() {
    let n = 60;
    let (out, a, b) = simulate(
        n,
        Faults {
            drop_percent: 20,
            duplicate_percent: 15,
            max_delay_ms: 400,
        },
        0xDEC0DE,
    );
    assert_end_to_end_guarantees(&out, &a, &b, n);
    assert!(out.duplicates_dropped > 0, "duplicates were exercised");
    assert!(
        out.standalone_acks_from_b > 0,
        "re-acks for retransmitted requests were exercised"
    );
    let acked = out.a_acknowledged.len();
    assert!(
        acked >= (n as usize) * 9 / 10,
        "only {acked} of {n} acknowledged"
    );
}

#[test]
fn simulation_with_a_dead_link_fails_every_message_on_schedule() {
    let n = 5;
    let (out, a, b) = simulate(
        n,
        Faults {
            drop_percent: 100,
            duplicate_percent: 0,
            max_delay_ms: 10,
        },
        7,
    );
    assert_end_to_end_guarantees(&out, &a, &b, n);
    assert_eq!(out.a_failed.len(), n as usize);
    assert!(out.b_delivered.is_empty());
    // Five transmissions per request, nothing else.
    assert_eq!(out.frames_on_wire, 5 * u32::from(n));
    // The last request starts at 200 ms; with jitter the five-transmission budget ends
    // between 5640 and 7050 ms after it.
    assert!(
        (200 + 5640..=200 + 7050).contains(&out.finished_at),
        "{}",
        out.finished_at
    );
}

#[test]
fn simulation_is_reproducible_from_its_seed() {
    let faults = || Faults {
        drop_percent: 25,
        duplicate_percent: 10,
        max_delay_ms: 250,
    };
    let (first, _, _) = simulate(30, faults(), 42);
    let (second, _, _) = simulate(30, faults(), 42);
    assert_eq!(first, second);
    let (other, _, _) = simulate(30, faults(), 43);
    assert_ne!(first.trace, other.trace);
}

#[test]
fn many_seeds_hold_the_guarantees() {
    for seed in 1..=40u64 {
        let n = 20;
        let (out, a, b) = simulate(
            n,
            Faults {
                drop_percent: seed % 35,
                duplicate_percent: seed % 20,
                max_delay_ms: 1 + seed * 13 % 700,
            },
            seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
        );
        assert_end_to_end_guarantees(&out, &a, &b, n);
    }
}

#[test]
fn standalone_ack_table_stays_bounded_under_unique_counter_flood() {
    let mut e = MrpEngine::new(exact_config(), MessageCounter::new(1), 0);
    let flood = 1_000u32;
    for i in 0..flood {
        let frame = incoming(10_000 + i, (i as u16).wrapping_add(1), true, true, None);
        let actions = e
            .step(MrpInput::Receive {
                now: at(u64::from(i % 100)),
                frame,
            })
            .unwrap();
        assert!(actions.iter().any(|a| matches!(a, MrpAction::Deliver(_))));
        assert!(
            e.pending_ack_count() <= MAX_PENDING_ACKS,
            "pending_ack_count exceeded ceiling: {}",
            e.pending_ack_count()
        );
    }
    assert_eq!(e.pending_ack_count(), MAX_PENDING_ACKS);
    let tick_actions = e.step(MrpInput::Tick { now: at(500) }).unwrap();
    let sent_acks = sends(&tick_actions).len();
    assert_eq!(sent_acks, MAX_PENDING_ACKS);
    assert_eq!(e.pending_ack_count(), 0);
}
