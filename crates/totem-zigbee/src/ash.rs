//! ASHv2: the Asynchronous Serial Host protocol from Silicon Labs UG101.
//!
//! ASH carries EZSP frames over a UART with error detection, retransmission and flow control.
//! This module has two parts:
//!
//! * pure codecs: [`crc16_ccitt`], the [`Lfsr`] data randomization sequence, byte
//!   [`stuff`]ing, [`AshFrame`] encode/decode and the streaming [`AshDecoder`];
//! * [`AshLink`], the reset handshake and the sliding-window DATA/ACK/NAK machine, driven by
//!   bytes in, bytes out and a caller-supplied [`Instant`].
//!
//! On the wire a frame is `control | data | CRC (big endian)`, byte-stuffed, ended by a Flag
//! byte. Only the data field of DATA frames is randomized, and the CRC covers the randomized
//! bytes.

use std::collections::VecDeque;

use crate::clock::Instant;

/// Ends every frame.
pub const FLAG: u8 = 0x7E;
/// Marks the next byte as escaped (its bit 5 flipped).
pub const ESCAPE: u8 = 0x7D;
/// Software flow control: resume.
pub const XON: u8 = 0x11;
/// Software flow control: pause.
pub const XOFF: u8 = 0x13;
/// Substitute byte: the UART replaced a byte it received with an error; the frame is bad.
pub const SUBSTITUTE: u8 = 0x18;
/// Cancel byte: discards the frame in progress. The host sends one before `RST`.
pub const CANCEL: u8 = 0x1A;
/// XOR mask an escape applies.
pub const ESCAPE_FLIP: u8 = 0x20;
/// The ASH protocol version carried in `RSTACK` and `ERROR`.
pub const ASH_VERSION: u8 = 2;
/// The shortest DATA field (the shortest EZSP frame).
pub const MIN_DATA_LEN: usize = 3;
/// The longest DATA field (the longest EZSP frame).
pub const MAX_DATA_LEN: usize = 220;
/// The longest unstuffed frame: control, data, two CRC bytes.
pub const MAX_FRAME_LEN: usize = 223;

/// Bytes that must be escaped on the wire.
pub const RESERVED_BYTES: [u8; 6] = [FLAG, ESCAPE, XON, XOFF, SUBSTITUTE, CANCEL];

/// Why bytes are not a valid ASH frame, or why the link refused an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AshError {
    /// Fewer than three bytes (control plus CRC) between flags.
    #[error("frame of {0} bytes is shorter than control plus CRC")]
    TooShort(usize),
    /// The CRC did not match.
    #[error("CRC mismatch: frame says {carried:#06x}, computed {computed:#06x}")]
    BadCrc {
        /// CRC carried in the frame.
        carried: u16,
        /// CRC computed over control and data.
        computed: u16,
    },
    /// A control byte matching no frame type.
    #[error("unknown control byte {0:#04x}")]
    UnknownControl(u8),
    /// A control-only or fixed-size frame had the wrong length.
    #[error("frame with control {control:#04x} has {len} data bytes")]
    BadLength {
        /// The control byte.
        control: u8,
        /// Data bytes after the control byte.
        len: usize,
    },
    /// A DATA payload outside `3..=220` bytes.
    #[error("DATA payload of {0} bytes is outside 3..=220")]
    PayloadLength(usize),
    /// More bytes than the longest frame arrived before a flag.
    #[error("frame exceeds {MAX_FRAME_LEN} bytes")]
    Oversized,
    /// The frame contained a Substitute byte (a UART-level error).
    #[error("frame contained a substitute byte")]
    Substituted,
    /// A flag followed an escape byte.
    #[error("escape byte at end of frame")]
    DanglingEscape,
    /// A frame number outside `0..=7`.
    #[error("frame number {0} is outside 0..=7")]
    FrameNumber(u8),
    /// The link is not connected.
    #[error("the ASH link is not connected")]
    NotConnected,
    /// The send backlog is full.
    #[error("the ASH send backlog is full")]
    Backpressure,
    /// A window size outside `1..=7`.
    #[error("window size {0} is outside 1..=7")]
    WindowSize(u8),
}

/// CRC-16/CCITT as ASH uses it: polynomial `0x1021`, initial value `0xFFFF`, no reflection,
/// no final XOR.
pub fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in bytes {
        crc ^= u16::from(byte).wrapping_shl(8);
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                crc.wrapping_shl(1) ^ 0x1021
            } else {
                crc.wrapping_shl(1)
            };
        }
    }
    crc
}

/// The ASH pseudo-random sequence: an 8-bit LFSR for `x^8 + x^4 + x^3 + x^2 + 1`, seeded with
/// `0x42`. It begins `42 21 A8 54 2A ...`.
#[derive(Debug, Clone)]
pub struct Lfsr(u8);

impl Lfsr {
    /// The sequence's first byte.
    pub const SEED: u8 = 0x42;
    /// The feedback taps applied after a shift that drops a one.
    pub const TAPS: u8 = 0xB8;

    /// A sequence from the start.
    pub const fn new() -> Self {
        Lfsr(Self::SEED)
    }
}

impl Default for Lfsr {
    fn default() -> Self {
        Self::new()
    }
}

impl Iterator for Lfsr {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let out = self.0;
        let shifted = out.wrapping_shr(1);
        self.0 = if out & 1 == 0 {
            shifted
        } else {
            shifted ^ Self::TAPS
        };
        Some(out)
    }
}

/// XORs `data` with the pseudo-random sequence. Applying it twice restores the input.
pub fn randomize(data: &mut [u8]) {
    for (byte, mask) in data.iter_mut().zip(Lfsr::new()) {
        *byte ^= mask;
    }
}

/// Appends `bytes` to `out`, escaping every reserved byte.
pub fn stuff(bytes: &[u8], out: &mut Vec<u8>) {
    for &byte in bytes {
        if RESERVED_BYTES.contains(&byte) {
            out.push(ESCAPE);
            out.push(byte ^ ESCAPE_FLIP);
        } else {
            out.push(byte);
        }
    }
}

/// Removes escapes from a frame body (without its flag). XON and XOFF between bytes are flow
/// control and are dropped.
pub fn unstuff(bytes: &[u8]) -> Result<Vec<u8>, AshError> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut escaped = false;
    for &byte in bytes {
        match byte {
            XON | XOFF => {}
            SUBSTITUTE => return Err(AshError::Substituted),
            ESCAPE => escaped = true,
            _ if escaped => {
                out.push(byte ^ ESCAPE_FLIP);
                escaped = false;
            }
            _ => out.push(byte),
        }
        if out.len() > MAX_FRAME_LEN {
            return Err(AshError::Oversized);
        }
    }
    if escaped {
        return Err(AshError::DanglingEscape);
    }
    Ok(out)
}

/// A 3-bit frame or acknowledgement number, `0..=7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FrameNumber(u8);

impl FrameNumber {
    /// Parses `0..=7`.
    pub const fn new(raw: u8) -> Result<Self, AshError> {
        if raw > 7 {
            Err(AshError::FrameNumber(raw))
        } else {
            Ok(FrameNumber(raw))
        }
    }

    const fn from_low_bits(raw: u8) -> Self {
        FrameNumber(raw & 0x07)
    }

    /// The number.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The following number, modulo 8.
    pub const fn next(self) -> Self {
        Self::from_low_bits(self.0.wrapping_add(1))
    }

    /// How many steps forward `later` is from `self`, modulo 8.
    pub const fn distance_to(self, later: FrameNumber) -> u8 {
        later.0.wrapping_sub(self.0) & 0x07
    }
}

/// An EZSP frame carried in an ASH DATA frame: `3..=220` bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct AshPayload(Vec<u8>);

impl AshPayload {
    /// Parses a payload length.
    pub fn new(bytes: Vec<u8>) -> Result<Self, AshError> {
        if (MIN_DATA_LEN..=MAX_DATA_LEN).contains(&bytes.len()) {
            Ok(AshPayload(bytes))
        } else {
            Err(AshError::PayloadLength(bytes.len()))
        }
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The owned bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl core::fmt::Debug for AshPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AshPayload({} bytes)", self.0.len())
    }
}

/// The NCP's reason for its last reset, carried in `RSTACK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResetCode(pub u8);

impl ResetCode {
    /// Unknown reason.
    pub const UNKNOWN: ResetCode = ResetCode(0x00);
    /// External reset pin.
    pub const EXTERNAL: ResetCode = ResetCode(0x01);
    /// Power on.
    pub const POWER_ON: ResetCode = ResetCode(0x02);
    /// Watchdog.
    pub const WATCHDOG: ResetCode = ResetCode(0x03);
    /// Assertion.
    pub const ASSERT: ResetCode = ResetCode(0x06);
    /// Bootloader.
    pub const BOOTLOADER: ResetCode = ResetCode(0x09);
    /// Software reset, the answer to the host's `RST`.
    pub const SOFTWARE: ResetCode = ResetCode(0x0B);
}

/// The NCP's error code, carried in `ERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u8);

impl ErrorCode {
    /// Exceeded the maximum number of acknowledgement timeouts.
    pub const EXCEEDED_MAX_ACK_TIMEOUTS: ErrorCode = ErrorCode(0x51);
}

/// One ASH frame, after unstuffing, CRC check and de-randomization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AshFrame {
    /// `DATA(frmNum, ackNum, reTx)`: one EZSP frame.
    Data {
        /// This frame's number.
        frame: FrameNumber,
        /// True when this is a retransmission.
        retransmit: bool,
        /// The next frame number the sender expects from the peer.
        ack: FrameNumber,
        /// The EZSP frame.
        payload: AshPayload,
    },
    /// `ACK(ackNum)`: frames before `ack` arrived.
    Ack {
        /// The next frame number expected.
        ack: FrameNumber,
        /// The sender cannot take more DATA frames for now.
        not_ready: bool,
    },
    /// `NAK(ackNum)`: frame `ack` was lost or bad; resend from it.
    Nak {
        /// The frame to resend from.
        ack: FrameNumber,
        /// The sender cannot take more DATA frames for now.
        not_ready: bool,
    },
    /// `RST`: the host asks the NCP to reset.
    Rst,
    /// `RSTACK`: the NCP finished resetting.
    RstAck {
        /// ASH version, 2.
        version: u8,
        /// Why the NCP reset.
        code: ResetCode,
    },
    /// `ERROR`: the NCP entered the failed state.
    Error {
        /// ASH version, 2.
        version: u8,
        /// The error.
        code: ErrorCode,
    },
}

const CONTROL_RST: u8 = 0xC0;
const CONTROL_RSTACK: u8 = 0xC1;
const CONTROL_ERROR: u8 = 0xC2;
const CONTROL_ACK: u8 = 0x80;
const CONTROL_NAK: u8 = 0xA0;

impl AshFrame {
    /// The control byte.
    pub fn control(&self) -> u8 {
        match self {
            AshFrame::Data {
                frame,
                retransmit,
                ack,
                ..
            } => frame.get().wrapping_shl(4) | (u8::from(*retransmit).wrapping_shl(3)) | ack.get(),
            AshFrame::Ack { ack, not_ready } => {
                CONTROL_ACK | u8::from(*not_ready).wrapping_shl(3) | ack.get()
            }
            AshFrame::Nak { ack, not_ready } => {
                CONTROL_NAK | u8::from(*not_ready).wrapping_shl(3) | ack.get()
            }
            AshFrame::Rst => CONTROL_RST,
            AshFrame::RstAck { .. } => CONTROL_RSTACK,
            AshFrame::Error { .. } => CONTROL_ERROR,
        }
    }

    /// Control and data as covered by the CRC (DATA payloads randomized).
    fn body(&self) -> Vec<u8> {
        let mut body = vec![self.control()];
        match self {
            AshFrame::Data { payload, .. } => {
                let start = body.len();
                body.extend_from_slice(payload.as_bytes());
                if let Some(data) = body.get_mut(start..) {
                    randomize(data);
                }
            }
            AshFrame::RstAck { version, code } => body.extend_from_slice(&[*version, code.0]),
            AshFrame::Error { version, code } => body.extend_from_slice(&[*version, code.0]),
            AshFrame::Ack { .. } | AshFrame::Nak { .. } | AshFrame::Rst => {}
        }
        body
    }

    /// The frame as wire bytes: stuffed body and CRC, then a Flag byte.
    pub fn encode(&self) -> Vec<u8> {
        let mut raw = self.body();
        let crc = crc16_ccitt(&raw);
        raw.extend_from_slice(&crc.to_be_bytes());
        let mut out = Vec::with_capacity(raw.len().saturating_add(8));
        stuff(&raw, &mut out);
        out.push(FLAG);
        out
    }

    /// Decodes an unstuffed frame body (control, data, CRC; no flag).
    pub fn decode(raw: &[u8]) -> Result<AshFrame, AshError> {
        if raw.len() > MAX_FRAME_LEN {
            return Err(AshError::Oversized);
        }
        let (body, crc) = raw
            .split_last_chunk::<2>()
            .ok_or(AshError::TooShort(raw.len()))?;
        let (&control, data) = body.split_first().ok_or(AshError::TooShort(raw.len()))?;
        let carried = u16::from_be_bytes(*crc);
        let computed = crc16_ccitt(body);
        if carried != computed {
            return Err(AshError::BadCrc { carried, computed });
        }
        let fixed = |want: usize| {
            if data.len() == want {
                Ok(())
            } else {
                Err(AshError::BadLength {
                    control,
                    len: data.len(),
                })
            }
        };
        if control & 0x80 == 0 {
            let mut bytes = data.to_vec();
            randomize(&mut bytes);
            return Ok(AshFrame::Data {
                frame: FrameNumber::from_low_bits(control.wrapping_shr(4)),
                retransmit: control & 0x08 != 0,
                ack: FrameNumber::from_low_bits(control),
                payload: AshPayload::new(bytes)?,
            });
        }
        match control & 0xE0 {
            CONTROL_ACK => {
                fixed(0)?;
                return Ok(AshFrame::Ack {
                    ack: FrameNumber::from_low_bits(control),
                    not_ready: control & 0x08 != 0,
                });
            }
            CONTROL_NAK => {
                fixed(0)?;
                return Ok(AshFrame::Nak {
                    ack: FrameNumber::from_low_bits(control),
                    not_ready: control & 0x08 != 0,
                });
            }
            _ => {}
        }
        match control {
            CONTROL_RST => {
                fixed(0)?;
                Ok(AshFrame::Rst)
            }
            CONTROL_RSTACK | CONTROL_ERROR => {
                fixed(2)?;
                let [version, code] =
                    <[u8; 2]>::try_from(data).map_err(|_| AshError::BadLength {
                        control,
                        len: data.len(),
                    })?;
                Ok(if control == CONTROL_RSTACK {
                    AshFrame::RstAck {
                        version,
                        code: ResetCode(code),
                    }
                } else {
                    AshFrame::Error {
                        version,
                        code: ErrorCode(code),
                    }
                })
            }
            _ => Err(AshError::UnknownControl(control)),
        }
    }
}

/// A streaming receiver: feed it UART bytes, get frames (or frame errors) at each Flag.
///
/// Memory is bounded: at most [`MAX_FRAME_LEN`] unstuffed bytes are held, and a longer run
/// is reported as [`AshError::Oversized`] at its flag.
#[derive(Debug, Default)]
pub struct AshDecoder {
    buf: Vec<u8>,
    escaped: bool,
    substituted: bool,
    overflow: bool,
}

impl AshDecoder {
    /// An empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.escaped = false;
        self.substituted = false;
        self.overflow = false;
    }

    /// Takes one byte. Returns a result when the byte ends a non-empty frame.
    pub fn push(&mut self, byte: u8) -> Option<Result<AshFrame, AshError>> {
        match byte {
            FLAG => {
                let result = if self.overflow {
                    Some(Err(AshError::Oversized))
                } else if self.substituted {
                    Some(Err(AshError::Substituted))
                } else if self.escaped {
                    Some(Err(AshError::DanglingEscape))
                } else if self.buf.is_empty() {
                    None
                } else {
                    Some(AshFrame::decode(&self.buf))
                };
                self.clear();
                result
            }
            CANCEL => {
                self.clear();
                None
            }
            SUBSTITUTE => {
                self.substituted = true;
                None
            }
            XON | XOFF => None,
            ESCAPE => {
                self.escaped = true;
                None
            }
            _ => {
                let value = if self.escaped {
                    byte ^ ESCAPE_FLIP
                } else {
                    byte
                };
                self.escaped = false;
                if self.buf.len() >= MAX_FRAME_LEN {
                    self.overflow = true;
                } else {
                    self.buf.push(value);
                }
                None
            }
        }
    }

    /// Takes many bytes, returning every completed frame in order.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Vec<Result<AshFrame, AshError>> {
        bytes.iter().filter_map(|b| self.push(*b)).collect()
    }
}

/// Which end of the UART this link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AshRole {
    /// The host: sends `RST`, waits for `RSTACK`.
    Host,
    /// The NCP: answers `RST` with `RSTACK`. Used by simulators and tests.
    Ncp,
}

/// How many DATA frames may be outstanding, `1..=7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSize(u8);

impl WindowSize {
    /// The largest window the 3-bit frame numbers allow.
    pub const MAX: WindowSize = WindowSize(7);

    /// Parses `1..=7`.
    pub const fn new(raw: u8) -> Result<Self, AshError> {
        match raw {
            1..=7 => Ok(WindowSize(raw)),
            _ => Err(AshError::WindowSize(raw)),
        }
    }

    /// Frames.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Link tuning. Defaults follow UG101's recommended timer values.
#[derive(Debug, Clone, Copy)]
pub struct AshConfig {
    /// Host or NCP.
    pub role: AshRole,
    /// Outstanding DATA frames.
    pub window: WindowSize,
    /// First acknowledgement timeout.
    pub ack_timeout_initial_ms: u64,
    /// Ceiling the timeout doubles up to.
    pub ack_timeout_max_ms: u64,
    /// Consecutive acknowledgement timeouts before the link fails.
    pub max_ack_timeouts: u8,
    /// How long the host waits for `RSTACK`.
    pub reset_timeout_ms: u64,
    /// `RST` attempts before the link fails.
    pub max_reset_attempts: u8,
    /// Payloads queued behind a full window.
    pub max_backlog: usize,
    /// Delivered payloads not yet taken by the caller.
    pub max_received: usize,
}

impl AshConfig {
    /// UG101 defaults for the given role.
    pub const fn new(role: AshRole) -> Self {
        AshConfig {
            role,
            window: WindowSize(5),
            ack_timeout_initial_ms: 1_600,
            ack_timeout_max_ms: 3_200,
            max_ack_timeouts: 4,
            reset_timeout_ms: 3_200,
            max_reset_attempts: 3,
            max_backlog: 32,
            max_received: 32,
        }
    }
}

impl Default for AshConfig {
    fn default() -> Self {
        Self::new(AshRole::Host)
    }
}

/// Why the link stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFailure {
    /// No `RSTACK` after every attempt.
    ResetTimeout,
    /// Too many consecutive acknowledgement timeouts.
    AckTimeout,
    /// The NCP reset while connected.
    NcpReset(ResetCode),
    /// The NCP sent `ERROR`.
    NcpError(ErrorCode),
    /// `RSTACK` carried an ASH version other than 2.
    UnsupportedVersion(u8),
}

/// The link's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Waiting for the reset handshake.
    Resetting,
    /// DATA may flow.
    Connected,
    /// Stopped; the host may call [`AshLink::reset`].
    Failed(LinkFailure),
}

/// Something the caller should know about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEvent {
    /// The reset handshake finished. The host learns the NCP's reset reason.
    Connected(Option<ResetCode>),
    /// The link failed.
    Failed(LinkFailure),
}

/// Counters for diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AshStats {
    /// Frames rejected by the decoder (CRC, length, substitute, oversize).
    pub bad_frames: u32,
    /// DATA frames sent again.
    pub retransmissions: u32,
    /// NAKs sent.
    pub naks_sent: u32,
    /// Duplicate DATA frames discarded.
    pub duplicates: u32,
}

const MAX_EVENTS: usize = 16;

/// The ASHv2 link as a sans-IO state machine.
///
/// Feed received UART bytes to [`AshLink::handle_bytes`], write whatever
/// [`AshLink::poll_transmit`] returns, call [`AshLink::handle_timeout`] at
/// [`AshLink::poll_timeout`], and take EZSP frames from [`AshLink::poll_received`].
#[derive(Debug)]
pub struct AshLink {
    config: AshConfig,
    state: LinkState,
    decoder: AshDecoder,
    next_frame: FrameNumber,
    oldest_unacked: FrameNumber,
    rx_expected: FrameNumber,
    unacked: VecDeque<AshPayload>,
    backlog: VecDeque<AshPayload>,
    received: VecDeque<AshPayload>,
    outbox: VecDeque<Vec<u8>>,
    events: VecDeque<LinkEvent>,
    rejecting: bool,
    ack_timeout_ms: u64,
    ack_timeouts: u8,
    retransmit_at: Option<Instant>,
    reset_at: Option<Instant>,
    reset_attempts: u8,
    stats: AshStats,
}

impl AshLink {
    /// A new link. A host link immediately queues `CANCEL, RST` and waits for `RSTACK`.
    pub fn new(config: AshConfig, now: Instant) -> Self {
        let mut link = AshLink {
            config,
            state: LinkState::Resetting,
            decoder: AshDecoder::new(),
            next_frame: FrameNumber::default(),
            oldest_unacked: FrameNumber::default(),
            rx_expected: FrameNumber::default(),
            unacked: VecDeque::new(),
            backlog: VecDeque::new(),
            received: VecDeque::new(),
            outbox: VecDeque::new(),
            events: VecDeque::new(),
            rejecting: false,
            ack_timeout_ms: config.ack_timeout_initial_ms,
            ack_timeouts: 0,
            retransmit_at: None,
            reset_at: None,
            reset_attempts: 0,
            stats: AshStats::default(),
        };
        if config.role == AshRole::Host {
            link.reset(now);
        }
        link
    }

    /// The current state.
    pub fn state(&self) -> LinkState {
        self.state
    }

    /// Diagnostic counters.
    pub fn stats(&self) -> AshStats {
        self.stats
    }

    /// DATA frames sent and not yet acknowledged.
    pub fn in_flight(&self) -> usize {
        self.unacked.len()
    }

    /// Starts (or restarts) the reset handshake. Only meaningful for a host link.
    pub fn reset(&mut self, now: Instant) {
        self.clear_sequence();
        self.backlog.clear();
        self.state = LinkState::Resetting;
        self.reset_attempts = 0;
        self.send_rst(now);
    }

    fn send_rst(&mut self, now: Instant) {
        let mut bytes = vec![CANCEL];
        bytes.extend(AshFrame::Rst.encode());
        self.outbox.push_back(bytes);
        self.reset_attempts = self.reset_attempts.saturating_add(1);
        self.reset_at = Some(now.saturating_add_millis(self.config.reset_timeout_ms));
    }

    fn clear_sequence(&mut self) {
        self.next_frame = FrameNumber::default();
        self.oldest_unacked = FrameNumber::default();
        self.rx_expected = FrameNumber::default();
        self.unacked.clear();
        self.received.clear();
        self.decoder = AshDecoder::new();
        self.rejecting = false;
        self.ack_timeout_ms = self.config.ack_timeout_initial_ms;
        self.ack_timeouts = 0;
        self.retransmit_at = None;
        self.reset_at = None;
    }

    fn push_event(&mut self, event: LinkEvent) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    fn fail(&mut self, failure: LinkFailure) {
        self.state = LinkState::Failed(failure);
        self.retransmit_at = None;
        self.reset_at = None;
        self.unacked.clear();
        self.backlog.clear();
        self.push_event(LinkEvent::Failed(failure));
    }

    fn emit(&mut self, frame: &AshFrame) {
        self.outbox.push_back(frame.encode());
    }

    /// Queues one EZSP frame for delivery.
    pub fn send(&mut self, payload: AshPayload, now: Instant) -> Result<(), AshError> {
        if self.state != LinkState::Connected {
            return Err(AshError::NotConnected);
        }
        if self.backlog.len() >= self.config.max_backlog {
            return Err(AshError::Backpressure);
        }
        self.backlog.push_back(payload);
        self.pump(now);
        Ok(())
    }

    fn pump(&mut self, now: Instant) {
        while self.unacked.len() < usize::from(self.config.window.get()) {
            let Some(payload) = self.backlog.pop_front() else {
                break;
            };
            let frame = AshFrame::Data {
                frame: self.next_frame,
                retransmit: false,
                ack: self.rx_expected,
                payload,
            };
            self.emit(&frame);
            if let AshFrame::Data { payload, .. } = frame {
                self.unacked.push_back(payload);
            }
            self.next_frame = self.next_frame.next();
            if self.retransmit_at.is_none() {
                self.retransmit_at = Some(now.saturating_add_millis(self.ack_timeout_ms));
            }
        }
    }

    fn retransmit_all(&mut self, now: Instant) {
        let mut number = self.oldest_unacked;
        let frames: Vec<AshFrame> = self
            .unacked
            .iter()
            .map(|payload| {
                let frame = AshFrame::Data {
                    frame: number,
                    retransmit: true,
                    ack: self.rx_expected,
                    payload: payload.clone(),
                };
                number = number.next();
                frame
            })
            .collect();
        for frame in &frames {
            self.emit(frame);
            self.stats.retransmissions = self.stats.retransmissions.saturating_add(1);
        }
        self.retransmit_at = if self.unacked.is_empty() {
            None
        } else {
            Some(now.saturating_add_millis(self.ack_timeout_ms))
        };
    }

    fn process_ack(&mut self, ack: FrameNumber, now: Instant) {
        let acked = self.oldest_unacked.distance_to(ack);
        if usize::from(acked) > self.unacked.len() {
            return;
        }
        for _ in 0..acked {
            self.unacked.pop_front();
        }
        self.oldest_unacked = ack;
        if acked > 0 {
            self.ack_timeouts = 0;
            self.ack_timeout_ms = self.config.ack_timeout_initial_ms;
            self.retransmit_at = if self.unacked.is_empty() {
                None
            } else {
                Some(now.saturating_add_millis(self.ack_timeout_ms))
            };
        }
    }

    fn reject(&mut self) {
        if !self.rejecting {
            self.rejecting = true;
            self.stats.naks_sent = self.stats.naks_sent.saturating_add(1);
            let nak = AshFrame::Nak {
                ack: self.rx_expected,
                not_ready: false,
            };
            self.emit(&nak);
        }
    }

    /// Feeds bytes read from the UART.
    pub fn handle_bytes(&mut self, bytes: &[u8], now: Instant) {
        for result in self.decoder.push_bytes(bytes) {
            match result {
                Ok(frame) => self.handle_frame(frame, now),
                Err(_) => {
                    self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                    if self.state == LinkState::Connected {
                        self.reject();
                    }
                }
            }
        }
    }

    fn handle_frame(&mut self, frame: AshFrame, now: Instant) {
        match (self.config.role, frame) {
            (AshRole::Ncp, AshFrame::Rst) => {
                self.clear_sequence();
                self.backlog.clear();
                self.state = LinkState::Connected;
                let rstack = AshFrame::RstAck {
                    version: ASH_VERSION,
                    code: ResetCode::SOFTWARE,
                };
                self.emit(&rstack);
                self.push_event(LinkEvent::Connected(None));
            }
            (AshRole::Host, AshFrame::RstAck { version, code }) => match self.state {
                LinkState::Resetting if version == ASH_VERSION => {
                    self.clear_sequence();
                    self.state = LinkState::Connected;
                    self.push_event(LinkEvent::Connected(Some(code)));
                }
                LinkState::Resetting => self.fail(LinkFailure::UnsupportedVersion(version)),
                LinkState::Connected => self.fail(LinkFailure::NcpReset(code)),
                LinkState::Failed(_) => {}
            },
            (AshRole::Host, AshFrame::Error { code, .. }) => {
                if !matches!(self.state, LinkState::Failed(_)) {
                    self.fail(LinkFailure::NcpError(code));
                }
            }
            (_, frame) if self.state == LinkState::Connected => {
                self.handle_connected(frame, now);
            }
            _ => {}
        }
    }

    fn handle_connected(&mut self, frame: AshFrame, now: Instant) {
        match frame {
            AshFrame::Data {
                frame,
                retransmit,
                ack,
                payload,
            } => {
                self.process_ack(ack, now);
                if frame == self.rx_expected {
                    if self.received.len() >= self.config.max_received {
                        let busy = AshFrame::Ack {
                            ack: self.rx_expected,
                            not_ready: true,
                        };
                        self.emit(&busy);
                    } else {
                        self.received.push_back(payload);
                        self.rx_expected = self.rx_expected.next();
                        self.rejecting = false;
                        let ack = AshFrame::Ack {
                            ack: self.rx_expected,
                            not_ready: false,
                        };
                        self.emit(&ack);
                    }
                } else if retransmit {
                    self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                    let ack = AshFrame::Ack {
                        ack: self.rx_expected,
                        not_ready: false,
                    };
                    self.emit(&ack);
                } else {
                    self.reject();
                }
            }
            AshFrame::Ack { ack, .. } => self.process_ack(ack, now),
            AshFrame::Nak { ack, .. } => {
                self.process_ack(ack, now);
                self.retransmit_all(now);
            }
            AshFrame::Rst | AshFrame::RstAck { .. } | AshFrame::Error { .. } => {}
        }
        self.pump(now);
    }

    /// The next instant [`AshLink::handle_timeout`] should be called, if any.
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            LinkState::Resetting => self.reset_at,
            LinkState::Connected => self.retransmit_at,
            LinkState::Failed(_) => None,
        }
    }

    /// Runs any timer that has expired by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        match self.state {
            LinkState::Resetting => {
                if self.reset_at.is_some_and(|at| now >= at) {
                    if self.reset_attempts >= self.config.max_reset_attempts {
                        self.fail(LinkFailure::ResetTimeout);
                    } else {
                        self.send_rst(now);
                    }
                }
            }
            LinkState::Connected => {
                if self.retransmit_at.is_some_and(|at| now >= at) {
                    self.ack_timeouts = self.ack_timeouts.saturating_add(1);
                    if self.ack_timeouts > self.config.max_ack_timeouts {
                        self.fail(LinkFailure::AckTimeout);
                        return;
                    }
                    self.ack_timeout_ms = self
                        .ack_timeout_ms
                        .saturating_mul(2)
                        .min(self.config.ack_timeout_max_ms);
                    self.retransmit_all(now);
                }
            }
            LinkState::Failed(_) => {}
        }
    }

    /// The next chunk of bytes to write to the UART.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.outbox.pop_front()
    }

    /// The next EZSP frame received in order.
    pub fn poll_received(&mut self) -> Option<AshPayload> {
        self.received.pop_front()
    }

    /// The next link event.
    pub fn poll_event(&mut self) -> Option<LinkEvent> {
        self.events.pop_front()
    }
}
