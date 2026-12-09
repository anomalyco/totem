//! Message Reliability Protocol (Matter Core Specification 4.12), as a sans-IO state machine.
//!
//! One [`MrpEngine`] serves one session with one peer. It is driven by [`MrpInput`]s, each
//! carrying the caller's current [`Instant`], and answers with [`MrpAction`]s for the caller to
//! carry out: put a frame on the wire, arm a timer, hand a message to the application, or
//! report that a reliable message was acknowledged or has failed. It never reads a clock or a
//! socket, so a simulation with a fake `u64` millisecond clock exercises exactly the code that
//! runs in production.
//!
//! What it implements:
//!
//! * Message counters for outgoing frames, starting from a caller-chosen value.
//! * Reliable sends (R flag): retransmission with the spec backoff
//!   `t = MARGIN * interval * BASE^max(0, n - THRESHOLD) * (1 + jitter * JITTER)` with
//!   `MARGIN = 1.1`, `BASE = 1.6`, `THRESHOLD = 1`, `JITTER = 0.25`, computed in integer
//!   milliseconds, and failure after `MRP_MAX_TRANSMISSIONS` (5) transmissions.
//! * The peer's active interval while it has been heard from within its active threshold,
//!   otherwise its idle interval.
//! * Acknowledgements piggybacked on the next message of the same exchange, or sent as a
//!   standalone ack after `MRP_STANDALONE_ACK_TIMEOUT` (200 ms).
//! * Duplicate detection with a 32-counter window; a duplicate reliable message is
//!   acknowledged again at once and never delivered twice.
//! * A frame whose counter is behind the window on a secure session is dropped as stale and
//!   **not** acknowledged: its counter cannot be told apart from one never seen, and
//!   acknowledging it would tell the sender a message arrived that the application never got.
//!   The sender's retransmissions run out and it reports [`MrpAction::Failed`] instead.
//! * At most one unacknowledged reliable message per exchange.

use std::collections::BTreeMap;

use crate::clock::{Duration, Instant};
use crate::ids::{ExchangeId, MessageCounter};
use crate::message::{ProtocolHeader, ProtocolId};
use crate::secure_channel::SecureChannelOpcode;

/// An MRP interval in milliseconds, at most one hour (`SESSION_IDLE_INTERVAL` and
/// `SESSION_ACTIVE_INTERVAL`, and the `SII` / `SAI` TXT keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MrpInterval(u32);

impl MrpInterval {
    /// The largest interval the specification allows: one hour.
    pub const MAX_MILLIS: u32 = 3_600_000;
    /// Default `SESSION_IDLE_INTERVAL`.
    pub const DEFAULT_IDLE: MrpInterval = MrpInterval(500);
    /// Default `SESSION_ACTIVE_INTERVAL`.
    pub const DEFAULT_ACTIVE: MrpInterval = MrpInterval(300);

    /// Parses an interval in milliseconds.
    pub const fn from_millis(millis: u32) -> Option<Self> {
        if millis <= Self::MAX_MILLIS {
            Some(MrpInterval(millis))
        } else {
            None
        }
    }

    /// The interval in milliseconds.
    pub const fn as_millis(self) -> u32 {
        self.0
    }
}

/// `SESSION_ACTIVE_THRESHOLD` in milliseconds (the `SAT` TXT key; 16 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveThreshold(u16);

impl ActiveThreshold {
    /// Default `SESSION_ACTIVE_THRESHOLD`.
    pub const DEFAULT: ActiveThreshold = ActiveThreshold(4000);

    /// Wraps a threshold in milliseconds.
    pub const fn from_millis(millis: u16) -> Self {
        ActiveThreshold(millis)
    }

    /// The threshold in milliseconds.
    pub const fn as_millis(self) -> u16 {
        self.0
    }
}

/// The peer's MRP timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MrpParameters {
    /// Retransmission base while the peer is idle.
    pub idle_interval: MrpInterval,
    /// Retransmission base while the peer is active.
    pub active_interval: MrpInterval,
    /// How long after the peer was last heard it still counts as active.
    pub active_threshold: ActiveThreshold,
}

impl Default for MrpParameters {
    fn default() -> Self {
        MrpParameters {
            idle_interval: MrpInterval::DEFAULT_IDLE,
            active_interval: MrpInterval::DEFAULT_ACTIVE,
            active_threshold: ActiveThreshold::DEFAULT,
        }
    }
}

/// How the receive window treats a counter far behind the newest one seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterPolicy {
    /// Secure unicast sessions: counters behind the window are duplicates.
    Secured,
    /// The unsecured session: a peer may restart with a fresh counter, so a counter behind
    /// the window starts a new window.
    Unsecured,
}

/// Engine configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MrpConfig {
    /// The peer's timing.
    pub peer: MrpParameters,
    /// Total transmissions of a reliable message before it fails (`MRP_MAX_TRANSMISSIONS`).
    pub max_transmissions: u8,
    /// Delay before a pending acknowledgement goes out on its own.
    pub standalone_ack_timeout: Duration,
    /// Most reliable messages awaiting acknowledgement at once.
    pub max_pending: usize,
    /// Apply the random backoff jitter. Turn off only for exact-timing tests.
    pub jitter: bool,
    /// Receive window behaviour.
    pub counter_policy: CounterPolicy,
}

impl Default for MrpConfig {
    fn default() -> Self {
        MrpConfig {
            peer: MrpParameters::default(),
            max_transmissions: 5,
            standalone_ack_timeout: Duration::from_millis(200),
            max_pending: 32,
            jitter: true,
            counter_policy: CounterPolicy::Secured,
        }
    }
}

/// An exchange as seen from this node: its id and which side opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeKey {
    /// Exchange id.
    pub id: ExchangeId,
    /// True when this node initiated the exchange (and so sets the I flag).
    pub we_initiated: bool,
}

/// A frame as MRP sees it: counter, protocol header and application payload. The caller adds
/// the message header (and, on a secure session, encryption).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MrpFrame {
    /// The message counter.
    pub counter: MessageCounter,
    /// The protocol header.
    pub header: ProtocolHeader,
    /// The application payload.
    pub payload: Vec<u8>,
}

impl MrpFrame {
    /// The exchange this frame belongs to, from the receiver's point of view.
    pub fn received_exchange(&self) -> ExchangeKey {
        ExchangeKey {
            id: self.header.exchange_id,
            we_initiated: !self.header.initiator,
        }
    }

    /// True for a Secure Channel standalone acknowledgement.
    pub fn is_standalone_ack(&self) -> bool {
        self.header.protocol == ProtocolId::SECURE_CHANNEL
            && self.header.opcode == SecureChannelOpcode::StandaloneAck.byte()
    }
}

/// A message the application wants to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    /// The exchange.
    pub exchange: ExchangeKey,
    /// The protocol.
    pub protocol: ProtocolId,
    /// The opcode.
    pub opcode: u8,
    /// Ask the peer to acknowledge (R flag) and retransmit until it does.
    pub reliable: bool,
    /// The application payload.
    pub payload: Vec<u8>,
}

/// One input to the engine. Every input carries the caller's current time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MrpInput {
    /// The application sends a message.
    Send {
        /// Now.
        now: Instant,
        /// The message.
        message: OutboundMessage,
    },
    /// A frame arrived from the peer (already decrypted, on this session).
    Receive {
        /// Now.
        now: Instant,
        /// The frame.
        frame: MrpFrame,
    },
    /// Time passed; fire due timers.
    Tick {
        /// Now.
        now: Instant,
    },
}

/// What the caller must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MrpAction {
    /// Put this frame on the wire.
    Send(MrpFrame),
    /// Tick no later than `at` to retransmit `counter` if still unacknowledged.
    ArmRetransmit {
        /// The pending message.
        counter: MessageCounter,
        /// When.
        at: Instant,
    },
    /// Tick no later than `at` to send a standalone ack on `exchange` if still pending.
    ArmStandaloneAck {
        /// The exchange.
        exchange: ExchangeKey,
        /// When.
        at: Instant,
    },
    /// Hand this frame to the application (never a duplicate, never a standalone ack).
    Deliver(MrpFrame),
    /// The peer acknowledged a reliable message.
    Acknowledged {
        /// The exchange.
        exchange: ExchangeKey,
        /// The acknowledged counter.
        counter: MessageCounter,
    },
    /// A reliable message went unacknowledged after every transmission.
    Failed {
        /// The exchange.
        exchange: ExchangeKey,
        /// The counter of the failed message.
        counter: MessageCounter,
    },
    /// A duplicate frame was dropped.
    DuplicateDropped {
        /// Its counter.
        counter: MessageCounter,
    },
    /// A frame behind the receive window was dropped without acknowledgement.
    StaleDropped {
        /// Its counter.
        counter: MessageCounter,
    },
}

/// Why the engine refused a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MrpError {
    /// The exchange already has a reliable message awaiting acknowledgement.
    #[error("exchange {0:?} already has an unacknowledged reliable message")]
    ExchangeBusy(ExchangeKey),
    /// Too many reliable messages await acknowledgement.
    #[error("{0} reliable messages already await acknowledgement")]
    TooManyPending(usize),
}

#[derive(Debug, Clone)]
struct Pending {
    exchange: ExchangeKey,
    frame: MrpFrame,
    transmissions: u8,
    next_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct PendingAck {
    counter: MessageCounter,
    deadline: Instant,
}

/// What the receive window makes of a counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reception {
    /// Not seen before.
    Fresh,
    /// Seen before, inside the window.
    Duplicate,
    /// Behind the window: cannot tell, so refused.
    Stale,
}

/// The 32-counter duplicate detection window.
#[derive(Debug, Clone, Copy)]
struct CounterWindow {
    newest: Option<u32>,
    /// Bit `i` set: counter `newest - (i + 1)` has been seen.
    seen: u32,
    policy: CounterPolicy,
}

impl CounterWindow {
    const WIDTH: u32 = 32;

    /// Records `counter` and classifies it.
    fn accept(&mut self, counter: u32) -> Reception {
        let Some(newest) = self.newest else {
            self.newest = Some(counter);
            self.seen = 0;
            return Reception::Fresh;
        };
        let ahead = counter.wrapping_sub(newest);
        if ahead == 0 {
            return Reception::Duplicate;
        }
        if ahead < 0x8000_0000 {
            let shifted = self.seen.checked_shl(ahead).unwrap_or(0);
            let old_newest = 1u32.checked_shl(ahead.wrapping_sub(1)).unwrap_or(0);
            self.seen = shifted | old_newest;
            self.newest = Some(counter);
            return Reception::Fresh;
        }
        let behind = newest.wrapping_sub(counter);
        if behind <= Self::WIDTH {
            let bit = 1u32.checked_shl(behind.wrapping_sub(1)).unwrap_or(0);
            if self.seen & bit != 0 {
                return Reception::Duplicate;
            }
            self.seen |= bit;
            return Reception::Fresh;
        }
        match self.policy {
            CounterPolicy::Secured => Reception::Stale,
            CounterPolicy::Unsecured => {
                self.newest = Some(counter);
                self.seen = 0;
                Reception::Fresh
            }
        }
    }
}

/// SplitMix64: a tiny deterministic generator for backoff jitter. Jitter only spreads
/// retransmissions apart; it is not a secret, so a seeded generator is enough and keeps the
/// engine replayable.
#[derive(Debug, Clone, Copy)]
struct Jitter(u64);

impl Jitter {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ z.wrapping_shr(30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ z.wrapping_shr(27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ z.wrapping_shr(31)
    }
}

/// Hard ceiling on pending standalone acknowledgements held per session.
pub const MAX_PENDING_ACKS: usize = 32;

/// The MRP state for one session.
#[derive(Debug, Clone)]
pub struct MrpEngine {
    config: MrpConfig,
    next_counter: MessageCounter,
    pending: BTreeMap<MessageCounter, Pending>,
    acks: BTreeMap<ExchangeKey, PendingAck>,
    window: CounterWindow,
    last_heard: Option<Instant>,
    jitter: Jitter,
}

impl MrpEngine {
    /// A new engine. `first_counter` is the first outgoing message counter (the shell picks
    /// it at random); `jitter_seed` seeds the backoff jitter.
    pub fn new(config: MrpConfig, first_counter: MessageCounter, jitter_seed: u64) -> Self {
        MrpEngine {
            config,
            next_counter: first_counter,
            pending: BTreeMap::new(),
            acks: BTreeMap::new(),
            window: CounterWindow {
                newest: None,
                seen: 0,
                policy: config.counter_policy,
            },
            last_heard: None,
            jitter: Jitter(jitter_seed),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &MrpConfig {
        &self.config
    }

    /// Replaces the peer's timing (for example after reading its session parameters).
    pub fn set_peer_parameters(&mut self, peer: MrpParameters) {
        self.config.peer = peer;
    }

    /// Number of reliable messages awaiting acknowledgement.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Number of exchanges with a pending standalone acknowledgement.
    pub fn pending_ack_count(&self) -> usize {
        self.acks.len()
    }

    /// True when an acknowledgement is owed on `exchange`.
    pub fn ack_pending(&self, exchange: ExchangeKey) -> bool {
        self.acks.contains_key(&exchange)
    }

    /// The earliest time a [`MrpInput::Tick`] has work to do.
    pub fn next_deadline(&self) -> Option<Instant> {
        let retransmit = self.pending.values().map(|p| p.next_at).min();
        let ack = self.acks.values().map(|a| a.deadline).min();
        match (retransmit, ack) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Ends `exchange` on this side. An acknowledgement still owed on it is returned at once as
    /// a standalone ack frame, since no later message on the exchange will carry it.
    pub fn flush_ack(&mut self, exchange: ExchangeKey) -> Option<MrpFrame> {
        let owed = self.acks.remove(&exchange)?;
        Some(self.standalone_ack(exchange, owed.counter))
    }

    /// Stops retransmitting every reliable message on `exchange` (the application gave up
    /// on it, for example after a timeout).
    pub fn abandon(&mut self, exchange: ExchangeKey) {
        self.pending.retain(|_, p| p.exchange != exchange);
    }

    /// Feeds one input and returns what to do.
    pub fn step(&mut self, input: MrpInput) -> Result<Vec<MrpAction>, MrpError> {
        match input {
            MrpInput::Send { now, message } => self.send(now, message),
            MrpInput::Receive { now, frame } => Ok(self.receive(now, frame)),
            MrpInput::Tick { now } => Ok(self.tick(now)),
        }
    }

    fn allocate_counter(&mut self) -> MessageCounter {
        let counter = self.next_counter;
        self.next_counter = counter.next();
        counter
    }

    fn peer_is_active(&self, now: Instant) -> bool {
        self.last_heard.is_some_and(|heard| {
            now.saturating_millis_since(heard)
                <= u64::from(self.config.peer.active_threshold.as_millis())
        })
    }

    /// Milliseconds to wait after transmission number `sent` (1-based) of a message.
    fn backoff_millis(&mut self, now: Instant, sent: u8) -> u64 {
        let interval = if self.peer_is_active(now) {
            self.config.peer.active_interval
        } else {
            self.config.peer.idle_interval
        };
        // MARGIN = 1.1
        let mut t = u64::from(interval.as_millis()).saturating_mul(11) / 10;
        // BASE = 1.6, applied max(0, n - THRESHOLD) times with n = retransmissions so far.
        let retransmissions = sent.saturating_sub(1);
        for _ in 0..retransmissions.saturating_sub(1) {
            t = t.saturating_mul(8) / 5;
        }
        if self.config.jitter {
            // JITTER = 0.25: add t * r / 4 with r uniform in [0, 1), r = 16 random bits.
            let r = self.jitter.next() & 0xFFFF;
            t = t.saturating_add(t.saturating_mul(r) / (4 * 0x1_0000));
        }
        t
    }

    fn standalone_ack(&mut self, exchange: ExchangeKey, acked: MessageCounter) -> MrpFrame {
        MrpFrame {
            counter: self.allocate_counter(),
            header: ProtocolHeader {
                initiator: exchange.we_initiated,
                needs_ack: false,
                ack_counter: Some(acked),
                opcode: SecureChannelOpcode::StandaloneAck.byte(),
                exchange_id: exchange.id,
                protocol: ProtocolId::SECURE_CHANNEL,
                secured_extensions: None,
            },
            payload: Vec::new(),
        }
    }

    fn send(&mut self, now: Instant, message: OutboundMessage) -> Result<Vec<MrpAction>, MrpError> {
        let exchange = message.exchange;
        if message.reliable {
            if self.pending.values().any(|p| p.exchange == exchange) {
                return Err(MrpError::ExchangeBusy(exchange));
            }
            if self.pending.len() >= self.config.max_pending {
                return Err(MrpError::TooManyPending(self.pending.len()));
            }
        }
        // Piggyback any acknowledgement owed on this exchange.
        let ack_counter = self.acks.remove(&exchange).map(|a| a.counter);
        let frame = MrpFrame {
            counter: self.allocate_counter(),
            header: ProtocolHeader {
                initiator: exchange.we_initiated,
                needs_ack: message.reliable,
                ack_counter,
                opcode: message.opcode,
                exchange_id: exchange.id,
                protocol: message.protocol,
                secured_extensions: None,
            },
            payload: message.payload,
        };
        let mut actions = vec![MrpAction::Send(frame.clone())];
        if message.reliable {
            let at = now.saturating_add_millis(self.backoff_millis(now, 1));
            actions.push(MrpAction::ArmRetransmit {
                counter: frame.counter,
                at,
            });
            self.pending.insert(
                frame.counter,
                Pending {
                    exchange,
                    frame,
                    transmissions: 1,
                    next_at: at,
                },
            );
        }
        Ok(actions)
    }

    fn receive(&mut self, now: Instant, frame: MrpFrame) -> Vec<MrpAction> {
        self.last_heard = Some(now);
        let exchange = frame.received_exchange();
        let mut actions = Vec::new();

        // An acknowledgement clears the matching pending message, duplicate or not.
        if let Some(acked) = frame.header.ack_counter {
            if self
                .pending
                .get(&acked)
                .is_some_and(|p| p.exchange == exchange)
            {
                self.pending.remove(&acked);
                actions.push(MrpAction::Acknowledged {
                    exchange,
                    counter: acked,
                });
            }
        }

        match self.window.accept(frame.counter.get()) {
            Reception::Fresh => {}
            Reception::Stale => {
                actions.push(MrpAction::StaleDropped {
                    counter: frame.counter,
                });
                return actions;
            }
            Reception::Duplicate => {
                if frame.header.needs_ack {
                    // The peer did not get our acknowledgement: send it again now.
                    if self
                        .acks
                        .get(&exchange)
                        .is_some_and(|a| a.counter == frame.counter)
                    {
                        self.acks.remove(&exchange);
                    }
                    let ack = self.standalone_ack(exchange, frame.counter);
                    actions.push(MrpAction::Send(ack));
                }
                actions.push(MrpAction::DuplicateDropped {
                    counter: frame.counter,
                });
                return actions;
            }
        }

        if frame.header.needs_ack {
            let deadline = now.saturating_add(self.config.standalone_ack_timeout);
            if !self.acks.contains_key(&exchange) && self.acks.len() >= MAX_PENDING_ACKS {
                // Bound standalone-ACK state under unique-exchange floods by evicting the
                // oldest pending entry cleanly without panicking.
                if let Some(oldest) = self
                    .acks
                    .iter()
                    .min_by_key(|(k, v)| (v.deadline, *k))
                    .map(|(k, _)| *k)
                {
                    self.acks.remove(&oldest);
                }
            }
            let previous = self.acks.insert(
                exchange,
                PendingAck {
                    counter: frame.counter,
                    deadline,
                },
            );
            if let Some(previous) = previous {
                // Only one acknowledgement can ride on a message: flush the older one.
                let ack = self.standalone_ack(exchange, previous.counter);
                actions.push(MrpAction::Send(ack));
            }
            actions.push(MrpAction::ArmStandaloneAck {
                exchange,
                at: deadline,
            });
        }

        if !frame.is_standalone_ack() {
            actions.push(MrpAction::Deliver(frame));
        }
        actions
    }

    fn tick(&mut self, now: Instant) -> Vec<MrpAction> {
        let mut actions = Vec::new();

        let due_acks: Vec<(ExchangeKey, MessageCounter)> = self
            .acks
            .iter()
            .filter(|(_, a)| a.deadline <= now)
            .map(|(k, a)| (*k, a.counter))
            .collect();
        for (exchange, counter) in due_acks {
            self.acks.remove(&exchange);
            let ack = self.standalone_ack(exchange, counter);
            actions.push(MrpAction::Send(ack));
        }

        let due: Vec<MessageCounter> = self
            .pending
            .iter()
            .filter(|(_, p)| p.next_at <= now)
            .map(|(c, _)| *c)
            .collect();
        for counter in due {
            let Some(mut entry) = self.pending.remove(&counter) else {
                continue;
            };
            if entry.transmissions >= self.config.max_transmissions {
                actions.push(MrpAction::Failed {
                    exchange: entry.exchange,
                    counter,
                });
                continue;
            }
            entry.transmissions = entry.transmissions.saturating_add(1);
            let at = now.saturating_add_millis(self.backoff_millis(now, entry.transmissions));
            entry.next_at = at;
            actions.push(MrpAction::Send(entry.frame.clone()));
            actions.push(MrpAction::ArmRetransmit { counter, at });
            self.pending.insert(counter, entry);
        }
        actions
    }
}
