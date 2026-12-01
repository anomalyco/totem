//! Pluggable passive LAN discovery listeners: real UDP mDNS & SSDP sockets plus
//! a deterministic in-memory mock listener for tests.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tracing::debug;

use crate::mdns::{parse_mdns_packet, MdnsServiceRecord};
use crate::schemas::{DiscoveryTransport, LostReason};
use crate::ssdp::{parse_ssdp_packet, SsdpMessage, SsdpNotificationKind};

pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

pub const SSDP_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

/// Raw normalized observation emitted by any [`DiscoveryListener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryObservation {
    Announce(RawCandidate),
    Withdraw {
        transport: DiscoveryTransport,
        scope: String,
        service_type: String,
        instance_name: String,
        reason: LostReason,
    },
}

/// Raw service announcement parsed from a LAN discovery transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCandidate {
    pub transport: DiscoveryTransport,
    pub scope: String,
    /// Optional packet sender IP used for per-source flood capping (never trusted as identity).
    pub source_ip: Option<String>,
    pub service_type: String,
    pub instance_name: String,
    pub host: Option<String>,
    pub addresses: Vec<String>,
    pub port: Option<u16>,
    pub location: Option<String>,
    pub properties: BTreeMap<String, String>,
    pub ttl_secs: u32,
}

impl DiscoveryObservation {
    /// Converts a parsed [`MdnsServiceRecord`] into an `Announce` or `Withdraw` (when TTL == 0).
    pub fn from_mdns_record(scope: impl Into<String>, rec: MdnsServiceRecord) -> Self {
        Self::from_mdns_record_with_source(scope, None, rec)
    }

    /// Converts a parsed [`MdnsServiceRecord`] with an observed UDP `source_ip`.
    pub fn from_mdns_record_with_source(
        scope: impl Into<String>,
        source_ip: Option<String>,
        rec: MdnsServiceRecord,
    ) -> Self {
        let scope = scope.into();
        if rec.ttl_secs == 0 {
            Self::Withdraw {
                transport: DiscoveryTransport::Mdns,
                scope,
                service_type: rec.service_type,
                instance_name: rec.instance_name,
                reason: LostReason::Goodbye,
            }
        } else {
            let inferred_src = source_ip.or_else(|| rec.addresses.first().cloned());
            Self::Announce(RawCandidate {
                transport: DiscoveryTransport::Mdns,
                scope,
                source_ip: inferred_src,
                service_type: rec.service_type,
                instance_name: rec.instance_name,
                host: rec.host,
                addresses: rec.addresses,
                port: rec.port,
                location: None,
                properties: rec.txt,
                ttl_secs: rec.ttl_secs,
            })
        }
    }

    /// Converts a parsed [`SsdpMessage`] into an `Announce` or `Withdraw` (on `ssdp:byebye`).
    pub fn from_ssdp_message(
        scope: impl Into<String>,
        sender_ip: Option<String>,
        msg: SsdpMessage,
    ) -> Self {
        let scope = scope.into();
        if msg.kind == SsdpNotificationKind::Byebye {
            Self::Withdraw {
                transport: DiscoveryTransport::Ssdp,
                scope,
                service_type: msg.service_type,
                instance_name: msg.usn,
                reason: LostReason::Byebye,
            }
        } else {
            let mut addresses = Vec::new();
            if let Some(ip) = &sender_ip {
                addresses.push(ip.clone());
            }
            Self::Announce(RawCandidate {
                transport: DiscoveryTransport::Ssdp,
                scope,
                source_ip: sender_ip,
                service_type: msg.service_type,
                instance_name: msg.usn,
                host: None,
                addresses,
                port: None,
                location: msg.location,
                properties: msg.headers,
                ttl_secs: msg.max_age_secs,
            })
        }
    }
}

/// Pluggable async listener trait producing LAN [`DiscoveryObservation`]s.
#[async_trait]
pub trait DiscoveryListener: Send + Sync + 'static {
    fn name(&self) -> &str;
    async fn next_observation(&self) -> Option<DiscoveryObservation>;
}

/// Real UDP socket listener decoding RFC 6762/6763 binary mDNS packets.
pub struct UdpMdnsListener {
    name: String,
    local_addr: SocketAddr,
    rx: Mutex<mpsc::Receiver<DiscoveryObservation>>,
    task: tokio::task::JoinHandle<()>,
}

impl UdpMdnsListener {
    /// Joins IPv4 mDNS multicast `224.0.0.251:5353` on `interface` (typically `0.0.0.0`).
    pub fn bind_multicast(
        scope: impl Into<String>,
        interface: Ipv4Addr,
    ) -> std::io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "linux"))]
        {
            let _ = socket.set_reuse_port(true);
        }
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
        socket.bind(&bind_addr.into())?;
        socket.join_multicast_v4(&MDNS_MULTICAST_V4, &interface)?;
        socket.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = socket.into();
        let udp = UdpSocket::from_std(std_sock)?;
        Ok(Self::from_socket(scope.into(), udp))
    }

    /// Binds to an arbitrary local UDP address (such as `127.0.0.1:0` for loopback integration tests).
    pub async fn bind_unicast(
        scope: impl Into<String>,
        bind_addr: SocketAddr,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(bind_addr).await?;
        Ok(Self::from_socket(scope.into(), udp))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn from_socket(scope: String, udp: UdpSocket) -> Self {
        let local_addr = udp
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (tx, rx) = mpsc::channel(256);
        let scope_clone = scope.clone();

        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match udp.recv_from(&mut buf).await {
                    Ok((len, src)) => match parse_mdns_packet(&buf[..len]) {
                        Ok(records) => {
                            let src_ip = src.ip().to_string();
                            for mut rec in records {
                                if rec.addresses.is_empty() {
                                    rec.addresses.push(src_ip.clone());
                                }
                                let obs = DiscoveryObservation::from_mdns_record_with_source(
                                    scope_clone.clone(),
                                    Some(src_ip.clone()),
                                    rec,
                                );
                                if tx.send(obs).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            debug!(error = %err, "ignoring malformed mDNS packet");
                        }
                    },
                    Err(err) => {
                        debug!(error = %err, "mDNS UDP recv error");
                        break;
                    }
                }
            }
        });

        Self {
            name: format!("udp-mdns:{scope}"),
            local_addr,
            rx: Mutex::new(rx),
            task,
        }
    }
}

impl Drop for UdpMdnsListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[async_trait]
impl DiscoveryListener for UdpMdnsListener {
    fn name(&self) -> &str {
        &self.name
    }

    async fn next_observation(&self) -> Option<DiscoveryObservation> {
        self.rx.lock().await.recv().await
    }
}

/// Real UDP socket listener decoding UPnP / SSDP HTTP-over-UDP packets.
pub struct UdpSsdpListener {
    name: String,
    local_addr: SocketAddr,
    rx: Mutex<mpsc::Receiver<DiscoveryObservation>>,
    task: tokio::task::JoinHandle<()>,
}

impl UdpSsdpListener {
    /// Joins IPv4 SSDP multicast `239.255.255.250:1900` on `interface`.
    pub fn bind_multicast(
        scope: impl Into<String>,
        interface: Ipv4Addr,
    ) -> std::io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "linux"))]
        {
            let _ = socket.set_reuse_port(true);
        }
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SSDP_PORT);
        socket.bind(&bind_addr.into())?;
        socket.join_multicast_v4(&SSDP_MULTICAST_V4, &interface)?;
        socket.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = socket.into();
        let udp = UdpSocket::from_std(std_sock)?;
        Ok(Self::from_socket(scope.into(), udp))
    }

    /// Binds to an arbitrary local UDP address (such as `127.0.0.1:0` for loopback tests).
    pub async fn bind_unicast(
        scope: impl Into<String>,
        bind_addr: SocketAddr,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(bind_addr).await?;
        Ok(Self::from_socket(scope.into(), udp))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn from_socket(scope: String, udp: UdpSocket) -> Self {
        let local_addr = udp
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (tx, rx) = mpsc::channel(256);
        let scope_clone = scope.clone();

        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match udp.recv_from(&mut buf).await {
                    Ok((len, src)) => match parse_ssdp_packet(&buf[..len]) {
                        Ok(Some(msg)) => {
                            let obs = DiscoveryObservation::from_ssdp_message(
                                scope_clone.clone(),
                                Some(src.ip().to_string()),
                                msg,
                            );
                            if tx.send(obs).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            debug!(error = %err, "ignoring malformed SSDP packet");
                        }
                    },
                    Err(err) => {
                        debug!(error = %err, "SSDP UDP recv error");
                        break;
                    }
                }
            }
        });

        Self {
            name: format!("udp-ssdp:{scope}"),
            local_addr,
            rx: Mutex::new(rx),
            task,
        }
    }
}

impl Drop for UdpSsdpListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[async_trait]
impl DiscoveryListener for UdpSsdpListener {
    fn name(&self) -> &str {
        &self.name
    }

    async fn next_observation(&self) -> Option<DiscoveryObservation> {
        self.rx.lock().await.recv().await
    }
}

/// Deterministic in-memory feed implementing [`DiscoveryListener`] for tests.
pub struct MockDiscoveryListener {
    name: String,
    scope: String,
    tx: mpsc::UnboundedSender<DiscoveryObservation>,
    rx: Mutex<mpsc::UnboundedReceiver<DiscoveryObservation>>,
}

impl MockDiscoveryListener {
    pub fn new(scope: impl Into<String>) -> Arc<Self> {
        let scope = scope.into();
        let (tx, rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            name: format!("mock-discovery:{scope}"),
            scope,
            tx,
            rx: Mutex::new(rx),
        })
    }

    /// Pushes a structured [`DiscoveryObservation`].
    pub fn push(&self, observation: DiscoveryObservation) {
        let _ = self.tx.send(observation);
    }

    /// Parses and pushes raw binary mDNS wire bytes through the real mDNS parser.
    pub fn push_mdns_bytes(&self, packet: &[u8]) -> Result<usize, crate::mdns::MdnsParseError> {
        let records = parse_mdns_packet(packet)?;
        let count = records.len();
        for rec in records {
            self.push(DiscoveryObservation::from_mdns_record(
                self.scope.clone(),
                rec,
            ));
        }
        Ok(count)
    }

    /// Parses and pushes raw SSDP HTTP-over-UDP text through the real SSDP parser.
    pub fn push_ssdp_bytes(
        &self,
        packet: &[u8],
        sender_ip: Option<String>,
    ) -> Result<bool, crate::ssdp::SsdpParseError> {
        if let Some(msg) = parse_ssdp_packet(packet)? {
            self.push(DiscoveryObservation::from_ssdp_message(
                self.scope.clone(),
                sender_ip,
                msg,
            ));
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[async_trait]
impl DiscoveryListener for MockDiscoveryListener {
    fn name(&self) -> &str {
        &self.name
    }

    async fn next_observation(&self) -> Option<DiscoveryObservation> {
        self.rx.lock().await.recv().await
    }
}
