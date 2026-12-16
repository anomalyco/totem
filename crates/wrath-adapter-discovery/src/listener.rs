//! Pluggable passive LAN discovery listeners: real UDP mDNS & SSDP sockets plus
//! a deterministic in-memory mock listener for tests.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tracing::debug;

use crate::catalog::DiscoveryCatalog;
use crate::mdns::{encode_mdns_ptr_query, AddressLease, MdnsPacket, MdnsServiceRecord};
use crate::schemas::{DiscoveryTransport, LostReason};
use crate::ssdp::{encode_ssdp_msearch, parse_ssdp_packet, SsdpMessage, SsdpNotificationKind};

pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

pub const SSDP_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

/// UDP receive buffer size for mDNS packets (64 KiB avoids truncating large multi-record responses).
pub const MDNS_RECV_BUFFER_BYTES: usize = 65_535;

/// UDP receive buffer size for SSDP packets.
pub const SSDP_RECV_BUFFER_BYTES: usize = 16_384;

/// Initial interval before repeating an active browse query (per RFC 6762 section 5.2).
pub const ACTIVE_BROWSE_INITIAL_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum interval between active browse queries (20 minutes).
pub const ACTIVE_BROWSE_MAX_INTERVAL: Duration = Duration::from_secs(20 * 60);

/// Computes the bounded exponential backoff interval for active browse attempt `attempt` (0-based):
/// `initial`, `2 * initial`, `4 * initial`, ..., capped at `max`.
pub fn active_browse_backoff(attempt: u32, initial: Duration, max: Duration) -> Duration {
    let shift = attempt.min(30);
    let factor = 1u32 << shift;
    initial.saturating_mul(factor).min(max)
}

/// Raw normalized observation emitted by any [`DiscoveryListener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryObservation {
    Announce(RawCandidate),
    /// Standalone A/AAAA answers change addresses without renewing a service.
    MdnsAddresses {
        scope: String,
        host: String,
        leases: BTreeMap<String, AddressLease>,
    },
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
    pub address_leases: BTreeMap<String, AddressLease>,
    pub port: Option<u16>,
    pub location: Option<String>,
    pub properties: BTreeMap<String, String>,
    pub ttl_secs: u32,
}

impl MdnsPacket {
    pub(crate) fn observations(
        self,
        scope: &str,
        source: Option<String>,
    ) -> Vec<DiscoveryObservation> {
        let mut observations = Vec::new();
        let mut announced = std::collections::BTreeSet::new();
        for rec in self.services {
            let mut obs =
                DiscoveryObservation::from_mdns_record_with_source(scope, source.clone(), rec);
            if let DiscoveryObservation::Announce(candidate) = &mut obs {
                if let Some(host) = &candidate.host {
                    let key = host.to_ascii_lowercase();
                    if let Some(leases) = self.addresses.get(&key) {
                        candidate.address_leases.clone_from(leases);
                        announced.insert(key);
                    }
                }
                // A sender is a fallback, never an A/AAAA renewal. An explicit
                // address goodbye must also suppress this fallback.
                if candidate.address_leases.is_empty() {
                    candidate.addresses.extend(source.iter().cloned());
                }
            }
            observations.push(obs);
        }
        for (host, leases) in self.addresses {
            if !announced.contains(&host) {
                observations.push(DiscoveryObservation::MdnsAddresses {
                    scope: scope.to_owned(),
                    host,
                    leases,
                });
            }
        }
        observations
    }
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
                address_leases: rec
                    .addresses
                    .iter()
                    .cloned()
                    .map(|ip| (ip, rec.ttl_secs.into()))
                    .collect(),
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
                address_leases: BTreeMap::new(),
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
    /// Joins IPv4 mDNS multicast `224.0.0.251:5353` on `interface` (typically `0.0.0.0`) in
    /// passive-only mode.
    pub fn bind_multicast(
        scope: impl Into<String>,
        interface: Ipv4Addr,
    ) -> std::io::Result<Self> {
        Self::bind_multicast_with_search(scope, interface, false)
    }

    /// Joins IPv4 mDNS multicast `224.0.0.251:5353` on `interface`. When `search` is `true`,
    /// sends bounded periodic PTR queries for recognized service types with exponential backoff
    /// up to 20 minutes.
    pub fn bind_multicast_with_search(
        scope: impl Into<String>,
        interface: Ipv4Addr,
        search: bool,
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
        let target = search.then(|| SocketAddr::from((MDNS_MULTICAST_V4, MDNS_PORT)));
        Ok(Self::from_socket_with_search(
            scope.into(),
            udp,
            target,
            if search {
                DiscoveryCatalog::default_builtin().mdns_browse_services()
            } else {
                Vec::new()
            },
            ACTIVE_BROWSE_INITIAL_INTERVAL,
            ACTIVE_BROWSE_MAX_INTERVAL,
        ))
    }

    /// Binds to an arbitrary local UDP address (such as `127.0.0.1:0` for loopback integration tests).
    pub async fn bind_unicast(
        scope: impl Into<String>,
        bind_addr: SocketAddr,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(bind_addr).await?;
        Ok(Self::from_socket_with_search(
            scope.into(),
            udp,
            None,
            Vec::new(),
            ACTIVE_BROWSE_INITIAL_INTERVAL,
            ACTIVE_BROWSE_MAX_INTERVAL,
        ))
    }

    /// Binds to a local UDP address and sends bounded active mDNS PTR queries to `search_target`.
    pub async fn bind_unicast_with_search(
        scope: impl Into<String>,
        bind_addr: SocketAddr,
        search_target: SocketAddr,
        services: Vec<String>,
        initial_interval: Duration,
        max_interval: Duration,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(bind_addr).await?;
        Ok(Self::from_socket_with_search(
            scope.into(),
            udp,
            Some(search_target),
            services,
            initial_interval,
            max_interval,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn from_socket_with_search(
        scope: String,
        udp: UdpSocket,
        search_target: Option<SocketAddr>,
        services: Vec<String>,
        initial_interval: Duration,
        max_interval: Duration,
    ) -> Self {
        let local_addr = udp
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (tx, rx) = mpsc::channel(256);
        let scope_clone = scope.clone();

        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; MDNS_RECV_BUFFER_BYTES];
            let mut attempt: u32 = 0;
            let svc_refs: Vec<&str> = services.iter().map(String::as_str).collect();
            let qu_query = (!svc_refs.is_empty()).then(|| encode_mdns_ptr_query(&svc_refs, true));
            let qm_query = (!svc_refs.is_empty()).then(|| encode_mdns_ptr_query(&svc_refs, false));

            if let (Some(target), Some(packet)) = (search_target, qu_query.as_deref()) {
                if let Err(err) = udp.send_to(packet, target).await {
                    debug!(error = %err, "mDNS initial browse query send failed");
                }
            }

            let next_delay = |att: u32| active_browse_backoff(att, initial_interval, max_interval);
            let search_sleep = tokio::time::sleep(next_delay(0));
            tokio::pin!(search_sleep);

            loop {
                tokio::select! {
                    recv = udp.recv_from(&mut buf) => {
                        match recv {
                            Ok((len, src)) => match MdnsPacket::parse(&buf[..len]) {
                                Ok(packet) => {
                                    for obs in packet.observations(&scope_clone, Some(src.ip().to_string())) {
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
                    () = &mut search_sleep, if search_target.is_some() && qm_query.is_some() => {
                        if let (Some(target), Some(packet)) = (search_target, qm_query.as_deref()) {
                            if let Err(err) = udp.send_to(packet, target).await {
                                debug!(error = %err, "mDNS periodic browse query send failed");
                            }
                        }
                        attempt = attempt.saturating_add(1);
                        search_sleep.as_mut().reset(tokio::time::Instant::now() + next_delay(attempt));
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
    /// Joins IPv4 SSDP multicast `239.255.255.250:1900` on `interface` in passive-only mode.
    pub fn bind_multicast(
        scope: impl Into<String>,
        interface: Ipv4Addr,
    ) -> std::io::Result<Self> {
        Self::bind_multicast_with_search(scope, interface, false)
    }

    /// Joins IPv4 SSDP multicast `239.255.255.250:1900` on `interface`. When `search` is `true`,
    /// sends bounded periodic `M-SEARCH` queries with exponential backoff up to 20 minutes.
    pub fn bind_multicast_with_search(
        scope: impl Into<String>,
        interface: Ipv4Addr,
        search: bool,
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
        let target = search.then(|| SocketAddr::from((SSDP_MULTICAST_V4, SSDP_PORT)));
        Ok(Self::from_socket_with_search(
            scope.into(),
            udp,
            target,
            ACTIVE_BROWSE_INITIAL_INTERVAL,
            ACTIVE_BROWSE_MAX_INTERVAL,
        ))
    }

    /// Binds to an arbitrary local UDP address (such as `127.0.0.1:0` for loopback tests).
    pub async fn bind_unicast(
        scope: impl Into<String>,
        bind_addr: SocketAddr,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(bind_addr).await?;
        Ok(Self::from_socket_with_search(
            scope.into(),
            udp,
            None,
            ACTIVE_BROWSE_INITIAL_INTERVAL,
            ACTIVE_BROWSE_MAX_INTERVAL,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn from_socket_with_search(
        scope: String,
        udp: UdpSocket,
        search_target: Option<SocketAddr>,
        initial_interval: Duration,
        max_interval: Duration,
    ) -> Self {
        let local_addr = udp
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (tx, rx) = mpsc::channel(256);
        let scope_clone = scope.clone();

        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; SSDP_RECV_BUFFER_BYTES];
            let mut attempt: u32 = 0;
            let msearch = encode_ssdp_msearch("ssdp:all", 2);

            if let Some(target) = search_target {
                if let Err(err) = udp.send_to(&msearch, target).await {
                    debug!(error = %err, "SSDP initial M-SEARCH send failed");
                }
            }

            let next_delay = |att: u32| active_browse_backoff(att, initial_interval, max_interval);
            let search_sleep = tokio::time::sleep(next_delay(0));
            tokio::pin!(search_sleep);

            loop {
                tokio::select! {
                    recv = udp.recv_from(&mut buf) => {
                        match recv {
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
                    () = &mut search_sleep, if search_target.is_some() => {
                        if let Some(target) = search_target {
                            if let Err(err) = udp.send_to(&msearch, target).await {
                                debug!(error = %err, "SSDP periodic M-SEARCH send failed");
                            }
                        }
                        attempt = attempt.saturating_add(1);
                        search_sleep.as_mut().reset(tokio::time::Instant::now() + next_delay(attempt));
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
        let observations = MdnsPacket::parse(packet)?.observations(&self.scope, None);
        let count = observations.len();
        for observation in observations {
            self.push(observation);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_browse_backoff_grows_exponentially_and_caps_at_20_minutes() {
        assert_eq!(
            active_browse_backoff(0, ACTIVE_BROWSE_INITIAL_INTERVAL, ACTIVE_BROWSE_MAX_INTERVAL),
            Duration::from_secs(1)
        );
        assert_eq!(
            active_browse_backoff(1, ACTIVE_BROWSE_INITIAL_INTERVAL, ACTIVE_BROWSE_MAX_INTERVAL),
            Duration::from_secs(2)
        );
        assert_eq!(
            active_browse_backoff(2, ACTIVE_BROWSE_INITIAL_INTERVAL, ACTIVE_BROWSE_MAX_INTERVAL),
            Duration::from_secs(4)
        );
        assert_eq!(
            active_browse_backoff(10, ACTIVE_BROWSE_INITIAL_INTERVAL, ACTIVE_BROWSE_MAX_INTERVAL),
            Duration::from_secs(1024)
        );
        assert_eq!(
            active_browse_backoff(11, ACTIVE_BROWSE_INITIAL_INTERVAL, ACTIVE_BROWSE_MAX_INTERVAL),
            Duration::from_secs(1200)
        );
        assert_eq!(
            active_browse_backoff(
                u32::MAX,
                ACTIVE_BROWSE_INITIAL_INTERVAL,
                ACTIVE_BROWSE_MAX_INTERVAL
            ),
            Duration::from_secs(1200)
        );
    }
}
