//! The host's UDP broker for LAN plugins.
//!
//! A plugin never holds a socket. It asks the host to send one datagram to one device and wait
//! for that device's reply, or to broadcast its probe, and the host enforces its
//! [`SandboxCapability::UdpLan`]:
//!
//! - **Addresses only.** A target is an IPv4 literal; a name is refused, so no DNS answer can
//!   steer a datagram anywhere.
//! - **Declared ranges and ports.** Every target is inside the declared private ranges and on a
//!   declared port; replies are only taken from those addresses and ports, and for a request
//!   only from the device asked.
//! - **Broadcast only when declared.** `SO_BROADCAST` is set on the socket only then.
//! - **Stale datagrams are dropped before each send.** Requests are answered one at a time, so
//!   anything already queued answers an earlier question: it is drained, never returned as the
//!   answer to this one.
//! - **64 KiB at most** in either direction.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use wrath_core::{ipv4_in_cidrs, is_private_ipv4_cidr, parse_ipv4_cidr, SandboxCapability};

/// The largest datagram sent or taken.
pub const MAX_DATAGRAM_BYTES: usize = 64 * 1024;

/// Why the broker did not deliver a datagram or a reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UdpError {
    #[error("the plugin declared no local datagrams")]
    NoCapability,
    #[error("the plugin's local datagram capability is not valid: {0}")]
    InvalidCapability(String),
    #[error("'{0}' is not an IPv4 address; devices are reached by address, never by name")]
    NotAnAddress(String),
    #[error("{0} is outside the local ranges this plugin may reach")]
    OutsideRanges(Ipv4Addr),
    #[error("port {0} is not one this plugin declared")]
    PortNotDeclared(u16),
    #[error("this plugin did not declare [discovery] broadcast")]
    BroadcastNotDeclared,
    #[error("a datagram is at most {MAX_DATAGRAM_BYTES} bytes")]
    TooLarge,
    #[error("no reply within {0} ms")]
    Timeout(u64),
    #[error("the network refused the datagram: {0}")]
    Io(String),
}

/// What one plugin may reach by datagram, from its [`SandboxCapability::UdpLan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpLanPolicy {
    cidrs: Vec<String>,
    ports: Vec<u16>,
    broadcast: bool,
}

impl UdpLanPolicy {
    /// The policy of the one `UdpLan` capability in `caps`.
    pub fn from_capabilities(caps: &[SandboxCapability]) -> Result<Self, UdpError> {
        let mut found = None;
        for cap in caps {
            if let SandboxCapability::UdpLan {
                cidrs,
                ports,
                broadcast,
            } = cap
            {
                if found.is_some() {
                    return Err(UdpError::InvalidCapability(
                        "more than one local datagram capability".to_string(),
                    ));
                }
                found = Some((cidrs, ports, *broadcast));
            }
        }
        let (cidrs, ports, broadcast) = found.ok_or(UdpError::NoCapability)?;
        wrath_core::validate_sandbox_capabilities(&[SandboxCapability::UdpLan {
            cidrs: cidrs.clone(),
            ports: ports.clone(),
            broadcast,
        }])
        .map_err(|e| UdpError::InvalidCapability(e.to_string()))?;
        Ok(Self {
            cidrs: cidrs.clone(),
            ports: ports.clone(),
            broadcast,
        })
    }

    /// Whether broadcast was declared.
    pub fn broadcast(&self) -> bool {
        self.broadcast
    }

    fn check_port(&self, port: u16) -> Result<(), UdpError> {
        if self.ports.contains(&port) {
            Ok(())
        } else {
            Err(UdpError::PortNotDeclared(port))
        }
    }

    fn check_ip(&self, ip: Ipv4Addr) -> Result<(), UdpError> {
        let local = ip.is_private() || ip.is_loopback();
        if local && ipv4_in_cidrs(ip, &self.cidrs) {
            Ok(())
        } else {
            Err(UdpError::OutsideRanges(ip))
        }
    }

    /// The device address `host:port`, if the plugin may send to it.
    pub fn check_target(&self, host: &str, port: u16) -> Result<SocketAddrV4, UdpError> {
        let ip: Ipv4Addr = host
            .trim()
            .parse()
            .map_err(|_| UdpError::NotAnAddress(host.to_string()))?;
        self.check_ip(ip)?;
        self.check_port(port)?;
        Ok(SocketAddrV4::new(ip, port))
    }

    /// Whether a datagram from `source` may be handed to the plugin.
    pub(crate) fn accepts_source(&self, source: SocketAddr) -> Option<Ipv4Addr> {
        let ip = match source.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
        };
        (self.check_ip(ip).is_ok() && self.ports.contains(&source.port())).then_some(ip)
    }

    /// Whether `addr` may stand for "everyone": the limited broadcast, the directed broadcast
    /// of a declared range, or any address inside the declared ranges.
    pub(crate) fn allows_broadcast_address(&self, addr: Ipv4Addr) -> bool {
        if addr == Ipv4Addr::BROADCAST {
            return true;
        }
        let directed = self
            .cidrs
            .iter()
            .filter_map(|c| parse_ipv4_cidr(c))
            .any(|(net, prefix)| {
                let host_bits = if prefix >= 32 { 0 } else { u32::MAX >> prefix };
                u32::from(addr) == net | host_bits
            });
        directed || self.check_ip(addr).is_ok()
    }
}

/// One plugin's UDP socket, owned by the host.
pub struct UdpLanBroker {
    policy: UdpLanPolicy,
    socket: Mutex<UdpSocket>,
    local: SocketAddr,
    broadcast_addr: Ipv4Addr,
    drained: AtomicU64,
}

impl UdpLanBroker {
    /// Binds a socket on every interface, on a port the system picks.
    pub async fn bind(policy: UdpLanPolicy) -> Result<Self, UdpError> {
        Self::bind_on(policy, Ipv4Addr::UNSPECIFIED).await
    }

    /// Binds a socket on `addr` (loopback for a test rig), on a port the system picks.
    pub async fn bind_on(policy: UdpLanPolicy, addr: Ipv4Addr) -> Result<Self, UdpError> {
        if !policy.cidrs.iter().all(|c| is_private_ipv4_cidr(c)) {
            return Err(UdpError::InvalidCapability(
                "a range is not private".to_string(),
            ));
        }
        let socket = UdpSocket::bind(SocketAddrV4::new(addr, 0))
            .await
            .map_err(|e| UdpError::Io(e.to_string()))?;
        // Broadcast only when declared: the socket itself cannot reach everyone otherwise.
        socket
            .set_broadcast(policy.broadcast)
            .map_err(|e| UdpError::Io(e.to_string()))?;
        let local = socket
            .local_addr()
            .map_err(|e| UdpError::Io(e.to_string()))?;
        Ok(Self {
            policy,
            socket: Mutex::new(socket),
            local,
            broadcast_addr: Ipv4Addr::BROADCAST,
            drained: AtomicU64::new(0),
        })
    }

    /// Sends discovery probes to `addr` instead of `255.255.255.255`: the directed broadcast
    /// of a declared range, or an address inside one (a test rig on loopback).
    pub fn with_broadcast_address(mut self, addr: Ipv4Addr) -> Result<Self, UdpError> {
        if !self.policy.allows_broadcast_address(addr) {
            return Err(UdpError::OutsideRanges(addr));
        }
        self.broadcast_addr = addr;
        Ok(self)
    }

    /// The socket's own address.
    pub fn local_addr(&self) -> Result<SocketAddr, UdpError> {
        Ok(self.local)
    }

    /// How many stale datagrams were dropped before sends so far.
    pub fn drained(&self) -> u64 {
        self.drained.load(Ordering::Relaxed)
    }

    /// Waits until a datagram is queued on the socket and returns its sender, without taking it:
    /// the next request or discovery drains it. For a test rig that must know a late reply has
    /// landed before it asks again.
    pub async fn queued(&self) -> Result<SocketAddr, UdpError> {
        let socket = self.socket.lock().await;
        let mut buf = vec![0u8; MAX_DATAGRAM_BYTES];
        let (_, from) = socket
            .peek_from(&mut buf)
            .await
            .map_err(|e| UdpError::Io(e.to_string()))?;
        Ok(from)
    }

    /// Sends `payload` to the device at `host:port` and returns its reply, or
    /// [`UdpError::Timeout`] after `timeout`. Only a datagram from that address and port is a
    /// reply; anything queued before the send is dropped.
    pub async fn request(
        &self,
        host: &str,
        port: u16,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, UdpError> {
        let target = self.policy.check_target(host, port)?;
        if payload.len() > MAX_DATAGRAM_BYTES {
            return Err(UdpError::TooLarge);
        }
        let socket = self.socket.lock().await;
        self.drain(&socket);
        socket
            .send_to(payload, SocketAddr::V4(target))
            .await
            .map_err(|e| UdpError::Io(e.to_string()))?;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = vec![0u8; MAX_DATAGRAM_BYTES];
        loop {
            let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
            match received {
                Err(_) => return Err(UdpError::Timeout(timeout.as_millis() as u64)),
                Ok(Err(e)) => return Err(UdpError::Io(e.to_string())),
                Ok(Ok((n, from))) => {
                    if from == SocketAddr::V4(target) {
                        return Ok(buf[..n].to_vec());
                    }
                    tracing::debug!(%from, "dropped a datagram that is not the device's reply");
                }
            }
        }
    }

    /// Broadcasts `payload` to `port` and collects every reply from a declared range and port
    /// for `wait`.
    pub async fn discover(
        &self,
        port: u16,
        payload: &[u8],
        wait: Duration,
    ) -> Result<Vec<(Ipv4Addr, Vec<u8>)>, UdpError> {
        if !self.policy.broadcast {
            return Err(UdpError::BroadcastNotDeclared);
        }
        self.policy.check_port(port)?;
        if payload.len() > MAX_DATAGRAM_BYTES {
            return Err(UdpError::TooLarge);
        }
        let socket = self.socket.lock().await;
        self.drain(&socket);
        socket
            .send_to(payload, SocketAddrV4::new(self.broadcast_addr, port))
            .await
            .map_err(|e| UdpError::Io(e.to_string()))?;
        let deadline = tokio::time::Instant::now() + wait;
        let mut buf = vec![0u8; MAX_DATAGRAM_BYTES];
        let mut found = Vec::new();
        loop {
            match tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
                Err(_) => return Ok(found),
                Ok(Err(e)) => return Err(UdpError::Io(e.to_string())),
                Ok(Ok((n, from))) => match self.policy.accepts_source(from) {
                    Some(ip) => found.push((ip, buf[..n].to_vec())),
                    None => {
                        tracing::debug!(%from, "dropped a discovery reply from outside the plugin's ranges")
                    }
                },
            }
        }
    }

    /// Drops every datagram already queued: it answers an earlier question.
    fn drain(&self, socket: &UdpSocket) {
        let mut buf = vec![0u8; MAX_DATAGRAM_BYTES];
        while socket.try_recv_from(&mut buf).is_ok() {
            self.drained.fetch_add(1, Ordering::Relaxed);
        }
    }
}
