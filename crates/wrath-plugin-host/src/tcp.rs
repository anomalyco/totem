//! The host's framed TCP broker for LAN plugins.
//!
//! A plugin never holds a socket. It hands the host frame bytes (newline-delimited or
//! 4-byte big-endian length-prefixed) and the host enforces its [`TcpLanPolicy`]:
//!
//! - **Addresses only.** Every target is an IPv4 literal; a hostname is refused so no DNS
//!   answer can steer a connection anywhere.
//! - **Declared private ranges and ports.** Every target sits inside the plugin's private
//!   IPv4 ranges and on a declared port (`>= 1024`).
//! - **Bounded frames.** Both outbound and inbound frames are capped at 64 KiB before
//!   allocating frame buffers.
//! - **Persistent connections with reconnect backoff.** The host reuses open connections
//!   per device and backs off exponentially when a device refuses or drops connections.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;
use wrath_core::{ipv4_in_cidrs, is_private_ipv4_cidr};

use crate::manifest::{Derived, TcpFraming};

/// The lowest port a `[tcp]` plugin may name: below it are the computer's own services.
pub const MIN_TCP_LAN_PORT: u16 = 1024;
/// The largest frame sent or accepted in either direction (64 KiB).
pub const MAX_TCP_FRAME_BYTES: usize = 64 * 1024;
/// The first reconnect delay after a failed TCP connect.
pub const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(250);
/// The longest reconnect delay after repeated failures.
pub const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);

/// Why the TCP broker did not deliver a frame or a reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TcpError {
    #[error("the plugin declared no local TCP capability")]
    NoCapability,
    #[error("the plugin's local TCP capability is not valid: {0}")]
    InvalidCapability(String),
    #[error("'{0}' is not an IPv4 address; devices are reached by address, never by name")]
    NotAnAddress(String),
    #[error("{0} is outside the local ranges this plugin may reach")]
    OutsideRanges(Ipv4Addr),
    #[error("port {0} is not one this plugin declared")]
    PortNotDeclared(u16),
    #[error("a TCP frame is at most {MAX_TCP_FRAME_BYTES} bytes")]
    TooLarge,
    #[error("the TCP frame is not valid: {0}")]
    InvalidFrame(String),
    #[error("no reply within {0} ms")]
    Timeout(u64),
    #[error("the TCP connection failed: {0}")]
    Io(String),
}

/// Deterministic exponential reconnect backoff, capped at `max`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectBackoff {
    initial: Duration,
    max: Duration,
    current: Duration,
    attempts: u32,
}

impl ReconnectBackoff {
    /// Creates a backoff starting at `initial` and doubling up to `max`.
    pub fn new(initial: Duration, max: Duration) -> Self {
        let initial = initial.max(Duration::from_millis(1));
        let max = max.max(initial);
        Self {
            initial,
            max,
            current: initial,
            attempts: 0,
        }
    }

    /// Returns the next delay and advances the backoff schedule.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.attempts = self.attempts.saturating_add(1);
        self.current = self.current.saturating_mul(2).min(self.max);
        delay
    }

    /// Resets the schedule after a healthy connection.
    pub fn reset(&mut self) {
        self.current = self.initial;
        self.attempts = 0;
    }

    /// How many consecutive failures have been recorded since the last reset.
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new(INITIAL_RECONNECT_BACKOFF, MAX_RECONNECT_BACKOFF)
    }
}

/// What one plugin may reach over local TCP, parsed and validated up front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpLanPolicy {
    cidrs: Vec<String>,
    ports: Vec<u16>,
    framing: TcpFraming,
}

impl TcpLanPolicy {
    /// Builds a validated local TCP policy.
    pub fn new(cidrs: Vec<String>, ports: Vec<u16>, framing: TcpFraming) -> Result<Self, TcpError> {
        Self::checked(cidrs, ports, framing, false)
    }

    fn checked(
        cidrs: Vec<String>,
        ports: Vec<u16>,
        framing: TcpFraming,
        raw: bool,
    ) -> Result<Self, TcpError> {
        if cidrs.is_empty() {
            return Err(TcpError::InvalidCapability(
                "local TCP needs at least one private IPv4 range".to_string(),
            ));
        }
        for cidr in &cidrs {
            if !is_private_ipv4_cidr(cidr) {
                return Err(TcpError::InvalidCapability(format!(
                    "'{cidr}' is not a private IPv4 range"
                )));
            }
        }
        if ports.is_empty() {
            return Err(TcpError::InvalidCapability(
                "local TCP needs at least one port".to_string(),
            ));
        }
        for &port in &ports {
            if port < MIN_TCP_LAN_PORT && !(raw && port == 502) {
                return Err(TcpError::InvalidCapability(format!(
                    "port {port} belongs to the computer's own services; a device port is {MIN_TCP_LAN_PORT} or above"
                )));
            }
        }
        Ok(Self {
            cidrs,
            ports,
            framing,
        })
    }

    /// Derives a validated local TCP policy from a plugin's [`Derived`] manifest.
    pub fn from_derived(derived: &Derived) -> Result<Self, TcpError> {
        let tcp = derived.tcp.as_ref().ok_or(TcpError::NoCapability)?;
        Self::checked(
            derived.lan_cidrs.clone(),
            vec![tcp.port],
            tcp.framing,
            derived.raw_tcp,
        )
    }

    /// The wire framing configured for this plugin.
    pub fn framing(&self) -> TcpFraming {
        self.framing
    }

    fn check_ip(&self, ip: Ipv4Addr) -> Result<(), TcpError> {
        let local = ip.is_private() || ip.is_loopback();
        if local && ipv4_in_cidrs(ip, &self.cidrs) {
            Ok(())
        } else {
            Err(TcpError::OutsideRanges(ip))
        }
    }

    fn check_port(&self, port: u16) -> Result<(), TcpError> {
        if self.ports.contains(&port) {
            Ok(())
        } else {
            Err(TcpError::PortNotDeclared(port))
        }
    }

    /// Validates that `host` is a strict IPv4 literal inside the declared ranges and `port` is
    /// declared. Hostnames are always rejected (zero DNS).
    pub fn check_target(&self, host: &str, port: u16) -> Result<SocketAddrV4, TcpError> {
        let ip: Ipv4Addr = host
            .trim()
            .parse()
            .map_err(|_| TcpError::NotAnAddress(host.to_string()))?;
        self.check_ip(ip)?;
        self.check_port(port)?;
        Ok(SocketAddrV4::new(ip, port))
    }
}

/// Encodes one outbound frame according to `framing`, enforcing [`MAX_TCP_FRAME_BYTES`].
pub fn encode_frame(framing: TcpFraming, payload: &[u8]) -> Result<Vec<u8>, TcpError> {
    match framing {
        TcpFraming::Newline => {
            let trimmed = payload.strip_suffix(b"\n").unwrap_or(payload);
            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
            if trimmed.len() > MAX_TCP_FRAME_BYTES {
                return Err(TcpError::TooLarge);
            }
            if trimmed.contains(&b'\n') || trimmed.contains(&b'\r') {
                return Err(TcpError::InvalidFrame(
                    "a newline-framed message cannot contain embedded line breaks".to_string(),
                ));
            }
            let mut out = Vec::with_capacity(trimmed.len() + 2);
            out.extend_from_slice(trimmed);
            out.extend_from_slice(b"\r\n");
            Ok(out)
        }
        TcpFraming::LengthU32Be => {
            if payload.len() > MAX_TCP_FRAME_BYTES {
                return Err(TcpError::TooLarge);
            }
            let len = u32::try_from(payload.len()).map_err(|_| TcpError::TooLarge)?;
            let mut out = Vec::with_capacity(4 + payload.len());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(payload);
            Ok(out)
        }
    }
}

/// Reads one bounded frame from `reader`, returning `Ok(None)` on clean EOF between frames.
/// Never allocates more than `max_bytes`.
pub async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    framing: TcpFraming,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, TcpError> {
    let cap = max_bytes.min(MAX_TCP_FRAME_BYTES);
    match framing {
        TcpFraming::Newline => {
            let mut out = Vec::new();
            loop {
                let buf = reader
                    .fill_buf()
                    .await
                    .map_err(|e| TcpError::Io(e.to_string()))?;
                if buf.is_empty() {
                    if out.is_empty() {
                        return Ok(None);
                    }
                    return Err(TcpError::Io(
                        "connection closed before end of line".to_string(),
                    ));
                }
                if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let take = &buf[..pos];
                    let stripped = take.strip_suffix(b"\r").unwrap_or(take);
                    let empty_after_cr = take.is_empty() && out.last() == Some(&b'\r');
                    let total = if empty_after_cr {
                        out.len() - 1
                    } else {
                        out.len() + stripped.len()
                    };
                    if total > cap {
                        reader.consume(pos + 1);
                        return Err(TcpError::TooLarge);
                    }
                    if empty_after_cr {
                        out.pop();
                    } else {
                        out.extend_from_slice(stripped);
                    }
                    reader.consume(pos + 1);
                    return Ok(Some(out));
                }
                let n = buf.len();
                // Allow one extra byte in case the trailing `\r` arrives before `\n`.
                if out.len() + n > cap + 1 {
                    reader.consume(n);
                    return Err(TcpError::TooLarge);
                }
                out.extend_from_slice(buf);
                reader.consume(n);
            }
        }
        TcpFraming::LengthU32Be => {
            let mut hdr = [0u8; 4];
            let mut read = 0usize;
            while read < 4 {
                let n = reader
                    .read(&mut hdr[read..])
                    .await
                    .map_err(|e| TcpError::Io(e.to_string()))?;
                if n == 0 {
                    if read == 0 {
                        return Ok(None);
                    }
                    return Err(TcpError::Io(
                        "connection closed while reading frame length".to_string(),
                    ));
                }
                read += n;
            }
            let len = u32::from_be_bytes(hdr) as usize;
            if len > cap {
                return Err(TcpError::TooLarge);
            }
            let mut body = vec![0u8; len];
            reader
                .read_exact(&mut body)
                .await
                .map_err(|e| TcpError::Io(e.to_string()))?;
            Ok(Some(body))
        }
    }
}

enum PeerState {
    Connected {
        stream: BufReader<TcpStream>,
    },
    Backoff {
        until: Option<Instant>,
        backoff: ReconnectBackoff,
    },
}

/// One plugin's host-owned local TCP connection broker.
pub struct TcpLanBroker {
    policy: TcpLanPolicy,
    // LOCK-JUSTIFICATION: Shared broker calls must serialize request/reply frames per TCP socket.
    peers: SyncMutex<HashMap<SocketAddrV4, Arc<AsyncMutex<PeerState>>>>,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl TcpLanBroker {
    /// Creates a broker enforcing `policy`.
    pub fn new(policy: TcpLanPolicy) -> Self {
        Self {
            policy,
            peers: SyncMutex::new(HashMap::new()),
            initial_backoff: INITIAL_RECONNECT_BACKOFF,
            max_backoff: MAX_RECONNECT_BACKOFF,
        }
    }

    /// Overrides the reconnect backoff bounds (useful in tests).
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// The policy enforced by this broker.
    pub fn policy(&self) -> &TcpLanPolicy {
        &self.policy
    }

    fn disconnected(&self) -> PeerState {
        PeerState::Backoff {
            until: None,
            backoff: ReconnectBackoff::new(self.initial_backoff, self.max_backoff),
        }
    }

    fn peer(&self, target: SocketAddrV4) -> Arc<AsyncMutex<PeerState>> {
        let mut peers = self.peers.lock();
        Arc::clone(
            peers
                .entry(target)
                .or_insert_with(|| Arc::new(AsyncMutex::new(self.disconnected()))),
        )
    }

    /// Closes any cached connection to `host:port`.
    pub async fn close_peer(&self, host: &str, port: u16) {
        if let Ok(target) = self.policy.check_target(host, port) {
            let peer = self.peer(target);
            let mut conn = peer.lock().await;
            if matches!(*conn, PeerState::Connected { .. }) {
                *conn = self.disconnected();
            }
        }
    }

    async fn connect(
        conn: &mut PeerState,
        target: SocketAddrV4,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<&mut BufReader<TcpStream>, TcpError> {
        if let PeerState::Backoff { until, backoff } = conn {
            if let Some(retry_at) = *until {
                if retry_at > deadline {
                    return Err(TcpError::Io(
                        "waiting before reconnecting to device".to_string(),
                    ));
                }
                if retry_at > Instant::now() {
                    tokio::time::sleep_until(retry_at).await;
                }
            }
            let result =
                tokio::time::timeout_at(deadline, TcpStream::connect(SocketAddr::V4(target)))
                    .await
                    .map_err(|_| TcpError::Timeout(timeout_ms))
                    .and_then(|result| result.map_err(|err| TcpError::Io(err.to_string())));
            match result {
                Err(err) => {
                    *until = Some(Instant::now() + backoff.next_delay());
                    return Err(err);
                }
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    *conn = PeerState::Connected {
                        stream: BufReader::new(stream),
                    };
                }
            }
        }
        match conn {
            PeerState::Connected { stream } => Ok(stream),
            PeerState::Backoff { .. } => unreachable!("a failed connection returns early"),
        }
    }

    async fn exchange_once(
        reader: &mut BufReader<TcpStream>,
        wire_bytes: &[u8],
        framing: TcpFraming,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, TcpError> {
        tokio::time::timeout_at(deadline, async {
            reader
                .get_mut()
                .write_all(wire_bytes)
                .await
                .map_err(|e| TcpError::Io(e.to_string()))?;
            reader
                .get_mut()
                .flush()
                .await
                .map_err(|e| TcpError::Io(e.to_string()))?;
            match read_frame(reader, framing, MAX_TCP_FRAME_BYTES).await? {
                Some(frame) => Ok(frame),
                None => Err(TcpError::Io("device closed the connection".to_string())),
            }
        })
        .await
        .map_err(|_| TcpError::Timeout(timeout_ms))?
    }

    /// Sends one framed request to `host:port` and returns the next reply frame within `timeout`.
    /// Reuses an open connection to the device; if an existing connection was closed by the
    /// device, reconnects once within the remaining deadline.
    pub async fn request(
        &self,
        host: &str,
        port: u16,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TcpError> {
        let target = self.policy.check_target(host, port)?;
        let wire_bytes = encode_frame(self.policy.framing, payload)?;
        let timeout_ms = timeout.as_millis() as u64;
        let deadline = Instant::now() + timeout;
        let peer = self.peer(target);
        let mut conn = peer.lock().await;

        // Only a reset on a reused connection permits one retry within this deadline.
        loop {
            let reused = matches!(*conn, PeerState::Connected { .. });
            let reader = Self::connect(&mut conn, target, deadline, timeout_ms).await?;
            let result = Self::exchange_once(
                reader,
                &wire_bytes,
                self.policy.framing,
                deadline,
                timeout_ms,
            )
            .await;
            if result.is_err() {
                *conn = self.disconnected();
            }
            if !reused || !matches!(result, Err(TcpError::Io(_))) {
                return result;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn policy_enforces_ip_literal_private_ranges_and_port() {
        let policy = TcpLanPolicy::new(
            vec!["192.168.1.0/24".to_string()],
            vec![55443],
            TcpFraming::Newline,
        )
        .unwrap();
        assert!(policy.check_target("192.168.1.10", 55443).is_ok());
        assert!(matches!(
            policy.check_target("yeelight.local", 55443),
            Err(TcpError::NotAnAddress(_))
        ));
        assert!(matches!(
            policy.check_target("8.8.8.8", 55443),
            Err(TcpError::OutsideRanges(_))
        ));
        assert!(matches!(
            policy.check_target("10.0.0.1", 55443),
            Err(TcpError::OutsideRanges(_))
        ));
        assert!(matches!(
            policy.check_target("192.168.1.10", 80),
            Err(TcpError::PortNotDeclared(80))
        ));
        assert!(TcpLanPolicy::new(
            vec!["192.168.1.0/24".to_string()],
            vec![80],
            TcpFraming::Newline,
        )
        .is_err());
        assert!(TcpLanPolicy::new(
            vec!["8.8.8.0/24".to_string()],
            vec![55443],
            TcpFraming::Newline,
        )
        .is_err());
    }

    #[test]
    fn reconnect_backoff_doubles_and_resets() {
        let mut b = ReconnectBackoff::new(Duration::from_millis(100), Duration::from_millis(500));
        assert_eq!(b.next_delay(), Duration::from_millis(100));
        assert_eq!(b.next_delay(), Duration::from_millis(200));
        assert_eq!(b.next_delay(), Duration::from_millis(400));
        assert_eq!(b.next_delay(), Duration::from_millis(500));
        assert_eq!(b.next_delay(), Duration::from_millis(500));
        assert_eq!(b.attempts(), 5);
        b.reset();
        assert_eq!(b.attempts(), 0);
        assert_eq!(b.next_delay(), Duration::from_millis(100));
    }

    #[tokio::test]
    async fn reconnect_discards_the_previous_retry_schedule() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(target) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let mut backoff = ReconnectBackoff::default();
        backoff.next_delay();
        let mut peer = PeerState::Backoff {
            until: Some(Instant::now()),
            backoff,
        };
        TcpLanBroker::connect(
            &mut peer,
            target,
            Instant::now() + Duration::from_secs(2),
            2000,
        )
        .await
        .unwrap();
        assert!(matches!(peer, PeerState::Connected { .. }));
    }

    #[tokio::test]
    async fn newline_and_length_u32_be_framing_roundtrip_and_cap() {
        let encoded = encode_frame(TcpFraming::Newline, br#"{"ok":true}"#).unwrap();
        assert_eq!(encoded, b"{\"ok\":true}\r\n");
        let mut cursor = BufReader::new(Cursor::new(encoded));
        assert_eq!(
            read_frame(&mut cursor, TcpFraming::Newline, MAX_TCP_FRAME_BYTES)
                .await
                .unwrap(),
            Some(br#"{"ok":true}"#.to_vec())
        );
        assert_eq!(
            read_frame(&mut cursor, TcpFraming::Newline, MAX_TCP_FRAME_BYTES)
                .await
                .unwrap(),
            None
        );

        let oversize = vec![b'a'; MAX_TCP_FRAME_BYTES + 1];
        assert_eq!(
            encode_frame(TcpFraming::Newline, &oversize),
            Err(TcpError::TooLarge)
        );
        let mut oversize_wire = oversize.clone();
        oversize_wire.push(b'\n');
        let mut cur_big = BufReader::new(Cursor::new(oversize_wire));
        assert_eq!(
            read_frame(&mut cur_big, TcpFraming::Newline, MAX_TCP_FRAME_BYTES).await,
            Err(TcpError::TooLarge)
        );

        let bin = encode_frame(TcpFraming::LengthU32Be, &[1, 2, 3, 4]).unwrap();
        assert_eq!(bin, vec![0, 0, 0, 4, 1, 2, 3, 4]);
        let mut cur_bin = BufReader::new(Cursor::new(bin));
        assert_eq!(
            read_frame(&mut cur_bin, TcpFraming::LengthU32Be, MAX_TCP_FRAME_BYTES)
                .await
                .unwrap(),
            Some(vec![1, 2, 3, 4])
        );

        // Oversized length prefix is refused before allocating.
        let bad_hdr = ((MAX_TCP_FRAME_BYTES as u32) + 1).to_be_bytes().to_vec();
        let mut cur_bad = BufReader::new(Cursor::new(bad_hdr));
        assert_eq!(
            read_frame(&mut cur_bad, TcpFraming::LengthU32Be, MAX_TCP_FRAME_BYTES).await,
            Err(TcpError::TooLarge)
        );
    }
}
