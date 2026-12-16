//! Thin tokio dual-stack UDP shell driving [`wrath_matter::controller::MatterController`].
//!
//! Responsibilities of this shell (all protocol logic stays in pure sans-IO `wrath-matter`):
//!
//! 1. Bind a dual-stack IPv4/IPv6 UDP socket (`[::]:port` with `IPV6_V6ONLY = false` or an
//!    explicit bind address).
//! 2. Enforce [`LocalPeerAddr`] on every outbound and inbound UDP peer (strictly loopback,
//!    RFC1918 private, ULA `fc00::/7`, or link-local `169.254.0.0/16` / `fe80::/10`, with all
//!    cloud metadata IPs, public IPs, multicast, broadcast, unspecified, and port 0 rejected).
//! 3. Drive the timer wheel from [`ControllerOutput::WakeAt`].
//! 4. Persist fabric PKI and commissioned node records in [`VaultFabricStore`].
//! 5. Mount projected endpoint Things and handle Wrath bus Requests through [`AdapterApp`] /
//!    [`wrath_adapter_sdk::wrath_core::Adapter`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::RwLock;
use rand_core::{TryCryptoRng, TryRng};
use serde_json::Value;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use wrath_adapter_sdk::names;
use wrath_adapter_sdk::schemas::{
    self, BrightnessState, ColorTempState, CoverState, SwitchState, ThermostatState,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, PrincipalId, SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};
use wrath_adapter_vault::VaultStore;
use wrath_matter::attest::PaaTrustStore;
use wrath_matter::cert::CaseAuthTag;
use wrath_matter::clock::{Instant as MatterInstant, UnixTime};
use wrath_matter::clusters::administrator_commissioning::CommissioningTimeout;
use wrath_matter::controller::{
    ControllerConfig, ControllerError, ControllerInput, ControllerOutput, ControllerReply,
    MatterController, NodeCommand, Now, PeerAddress, RequestId,
};
use wrath_matter::ids::{FabricId, NodeId, ProductId, VendorId};
use wrath_matter::im::EndpointId;
use wrath_matter::onboarding::{Discriminator, ManualPairingCode, OnboardingPayload, QrPayload};
use tracing::{debug, info, warn};

use crate::native::manage::{
    ensure_owner_request, format_manual_code, matter_commission, matter_nodes, matter_open_window,
    matter_remove_node, parse_node_id, window_qr_payload, MatterCommissionRequest,
    MatterCommissionResponse, MatterEndpointSummary, MatterFabricSummary, MatterNodeSummary,
    MatterNodesRequest,
    MatterNodesResponse, MatterOpenWindowRequest, MatterOpenWindowResponse,
    MatterRemoveNodeRequest, MatterRemoveNodeResponse, ParsedCommissionRequest,
    ParsedOpenWindowRequest,
};
use crate::native::project::{
    brightness_request_to_command, color_request_to_command, color_temp_request_to_command,
    cover_request_to_commands, identify_request_to_command, is_critical_schema,
    lock_request_to_command, native_matter_schemas, switch_request_to_command,
    thermostat_request_to_commands, AvailabilityState, ColorState, EndpointProjection,
    NodeProjectionState,
};
use crate::native::vault_fabric::{VaultFabricError, VaultFabricStore};
use crate::schemas::LockState;

/// Default UDP receive buffer size (Matter UDP datagrams fit in an IPv6 MTU; 4 KiB gives
/// comfortable headroom while bounding per-packet allocation).
pub const MAX_MATTER_DATAGRAM_BYTES: usize = 4096;
/// Maximum concurrent in-flight controller requests tracked by the shell.
pub const MAX_INFLIGHT_REQUESTS: usize = 256;
/// Default fabric id used when the caller does not pick one.
pub const DEFAULT_FABRIC_ID: u64 = 0x0000_0001_0000_0001;
/// Default hub operational node id.
pub const DEFAULT_HUB_NODE_ID: u64 = 0x0000_0000_0000_0001;
/// Default CASE Authenticated Tag for "Wrath administrator".
pub const DEFAULT_ADMIN_CAT: u32 = 0x0001_0001;

/// Cloud metadata IPv4 endpoints that must NEVER be contacted even though they sit inside
/// `169.254.0.0/16`.
const BLOCKED_METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
];

/// AWS IPv6 IMDS (`fd00:ec2::254`) inside `fc00::/7` ULA space that must NEVER be contacted.
const BLOCKED_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Errors returned by the native Matter shell.
#[derive(Debug, thiserror::Error)]
pub enum NativeMatterError {
    /// Refused to send to or accept a non-local/non-private/metadata IP address.
    #[error("peer address {0} is not a permitted local Matter address")]
    NonLocalAddress(SocketAddr),

    /// Address string did not parse as a socket address.
    #[error("invalid peer address '{0}'")]
    InvalidAddress(String),

    /// Fabric label exceeded Matter's 32-byte limit.
    #[error("invalid Matter fabric label: must be at most 32 UTF-8 bytes")]
    InvalidFabricLabel,

    /// Bound UDP socket family cannot reach the target address family.
    #[error("UDP socket address family cannot send to {0}")]
    AddressFamilyMismatch(SocketAddr),

    /// Vault fabric/node persistence failed.
    #[error(transparent)]
    Vault(#[from] VaultFabricError),

    /// Sans-IO Matter controller returned an error.
    #[error(transparent)]
    Controller(#[from] ControllerError),

    /// OS socket or I/O error.
    #[error("UDP I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Wrath Adapter SDK error.
    #[error(transparent)]
    Sdk(#[from] SdkError),

    /// The native Matter runner is not currently active.
    #[error("native Matter adapter is not running")]
    NotRunning,

    /// Too many concurrent requests are already in flight.
    #[error("too many in-flight Matter requests")]
    QueueFull,

    /// Timed out waiting for a controller reply.
    #[error("Matter request timed out after {0:?}")]
    Timeout(Duration),

    /// Controller returned a reply variant that did not match the request.
    #[error("unexpected reply from Matter controller")]
    UnexpectedReply,
}

/// Strictly validated local/private/loopback/link-local UDP peer address (Parse, don't
/// validate).
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are validated against the IPv4 rules and
/// normalized to [`SocketAddr::V4`] so peer addresses match consistently across dual-stack
/// sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalPeerAddr(SocketAddr);

impl LocalPeerAddr {
    /// Parses and validates `addr` as a strictly local Matter UDP peer.
    pub fn parse(addr: SocketAddr) -> Result<Self, NativeMatterError> {
        if addr.port() == 0 {
            return Err(NativeMatterError::NonLocalAddress(addr));
        }
        match addr {
            SocketAddr::V4(v4) => {
                if is_allowed_local_v4(*v4.ip()) {
                    Ok(Self(SocketAddr::V4(v4)))
                } else {
                    Err(NativeMatterError::NonLocalAddress(addr))
                }
            }
            SocketAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.ip().to_ipv4_mapped() {
                    if is_allowed_local_v4(mapped_v4) {
                        Ok(Self(SocketAddr::V4(SocketAddrV4::new(
                            mapped_v4,
                            v6.port(),
                        ))))
                    } else {
                        Err(NativeMatterError::NonLocalAddress(addr))
                    }
                } else if is_allowed_local_v6(*v6.ip())
                    && (!v6.ip().is_unicast_link_local() || v6.scope_id() != 0)
                {
                    Ok(Self(SocketAddr::V6(v6)))
                } else {
                    Err(NativeMatterError::NonLocalAddress(addr))
                }
            }
        }
    }

    /// Parses a serialized `PeerAddress` back into a validated [`LocalPeerAddr`].
    pub fn parse_str(text: &str) -> Result<Self, NativeMatterError> {
        let addr: SocketAddr = text
            .parse()
            .map_err(|_| NativeMatterError::InvalidAddress(text.to_string()))?;
        Self::parse(addr)
    }

    /// Returns the normalized [`SocketAddr`].
    pub fn socket_addr(self) -> SocketAddr {
        self.0
    }

    fn route_prefix(self) -> String {
        match self.0 {
            SocketAddr::V4(addr) => format!("{}/32", addr.ip()),
            SocketAddr::V6(addr) => {
                let prefix = u128::from(*addr.ip()) & (u128::MAX << 64);
                format!("{}/64", Ipv6Addr::from(prefix))
            }
        }
    }

    /// Converts into the opaque [`PeerAddress`] used by [`MatterController`].
    pub fn to_peer_address(self) -> Result<PeerAddress, NativeMatterError> {
        let text = self.0.to_string();
        PeerAddress::new(text.clone()).ok_or(NativeMatterError::InvalidAddress(text))
    }

    /// Returns the concrete destination [`SocketAddr`] suitable for `UdpSocket::send_to`
    /// given whether the bound local socket is an IPv6 (dual-stack) socket.
    pub fn wire_target(self, socket_is_v6: bool) -> Result<SocketAddr, NativeMatterError> {
        match (socket_is_v6, self.0) {
            (true, SocketAddr::V4(v4)) => Ok(SocketAddr::V6(SocketAddrV6::new(
                v4.ip().to_ipv6_mapped(),
                v4.port(),
                0,
                0,
            ))),
            (true, SocketAddr::V6(v6)) => Ok(SocketAddr::V6(v6)),
            (false, SocketAddr::V4(v4)) => Ok(SocketAddr::V4(v4)),
            (false, SocketAddr::V6(_)) => Err(NativeMatterError::AddressFamilyMismatch(self.0)),
        }
    }
}

fn is_allowed_local_v4(ip: Ipv4Addr) -> bool {
    if BLOCKED_METADATA_V4.contains(&ip) {
        return false;
    }
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

fn is_allowed_local_v6(ip: Ipv6Addr) -> bool {
    if ip == BLOCKED_METADATA_V6 {
        return false;
    }
    if ip.is_loopback() {
        return true;
    }
    let first = ip.segments()[0];
    let is_link_local = (first & 0xffc0) == 0xfe80;
    let is_ula = (first & 0xfe00) == 0xfc00;
    is_link_local || is_ula
}

/// Clock seam providing monotonic milliseconds (for MRP/subscription timers) and calendar
/// Unix time (for certificate validity checks).
pub trait MatterClock: Send + Sync {
    /// Returns the current monotonic + calendar timestamp for [`MatterController::step`].
    fn now(&self) -> Now;
}

/// Production clock combining monotonic [`tokio::time::Instant`] with wall-clock Unix time.
#[derive(Debug)]
pub struct SystemMatterClock {
    origin: tokio::time::Instant,
}

impl Default for SystemMatterClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMatterClock {
    /// Creates a new system clock anchored at the current monotonic instant.
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

impl MatterClock for SystemMatterClock {
    fn now(&self) -> Now {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(UnixTime::MATTER_EPOCH.as_unix_seconds());
        Now {
            monotonic: MatterInstant::from_millis(elapsed_ms),
            unix: UnixTime::from_unix_seconds(unix_secs),
        }
    }
}

/// Deterministic calendar-time clock for tests: drives real monotonic UDP timers while keeping
/// certificate validity time fixed without ever reading wall-clock time.
#[derive(Debug)]
pub struct FixedUnixClock {
    origin: tokio::time::Instant,
    unix: UnixTime,
}

impl FixedUnixClock {
    /// Creates a clock anchored at the current monotonic instant with fixed calendar `unix`.
    pub fn new(unix: UnixTime) -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            unix,
        }
    }
}

impl MatterClock for FixedUnixClock {
    fn now(&self) -> Now {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        Now {
            monotonic: MatterInstant::from_millis(elapsed_ms),
            unix: self.unix,
        }
    }
}

/// OS entropy source implementing `rand_core 0.10` `CryptoRng` for [`MatterController`].
struct OsCryptoRng;

impl TryRng for OsCryptoRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        if let Err(err) = getrandom::fill(dst) {
            // OS CSPRNG failure is unrecoverable for cryptographic operations.
            panic!("OS CSPRNG failure: {err}");
        }
        Ok(())
    }
}

impl TryCryptoRng for OsCryptoRng {}

/// Result of opening a multi-admin commissioning window on a commissioned node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedWindow {
    /// Manual pairing code to hand to the second Matter administrator.
    pub manual_code: ManualPairingCode,
    /// Discriminator the node advertises while the window is open.
    pub discriminator: Discriminator,
}

impl OpenedWindow {
    /// Builds an on-network `MT:` QR payload for this commissioning window.
    pub fn qr_payload(&self, vendor_id: VendorId, product_id: ProductId) -> QrPayload {
        window_qr_payload(&self.manual_code, self.discriminator, vendor_id, product_id)
    }
}

/// Configuration for [`NativeMatterAdapter`].
#[derive(Clone)]
pub struct NativeMatterConfig {
    /// Adapter name registered with Wrath (default `"matter-native"`).
    pub adapter_name: String,
    /// Owned Wrath Path prefix (default `"/matter"`).
    pub owned_prefix: String,
    /// Local UDP bind address (default `[::]:0`, dual-stack IPv4 + IPv6).
    pub bind_addr: SocketAddr,
    /// Controller configuration (fabric id, hub node id, admin CAT, PAA trust store, timings).
    pub controller: ControllerConfig,
    /// Maximum time to wait for a command reply.
    pub request_timeout: Duration,
    /// Maximum time to wait for commissioning to complete.
    pub commission_timeout: Duration,
    /// Clock source for monotonic timers and certificate validity.
    pub clock: Arc<dyn MatterClock>,
    /// Maximum mounted endpoints per node.
    pub max_endpoints_per_node: usize,
    /// Maximum total mounted Things.
    pub max_things: usize,
}

impl fmt::Debug for NativeMatterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeMatterConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("bind_addr", &self.bind_addr)
            .field("fabric_id", &self.controller.fabric_id)
            .field("hub_node_id", &self.controller.hub_node_id)
            .field("request_timeout", &self.request_timeout)
            .field("commission_timeout", &self.commission_timeout)
            .finish_non_exhaustive()
    }
}

impl NativeMatterConfig {
    /// Creates a native Matter configuration with sensible local defaults and `trust`.
    pub fn new(owned_prefix: impl Into<String>, trust: PaaTrustStore) -> Self {
        let fabric_id = FabricId::new(DEFAULT_FABRIC_ID).expect("default fabric id valid");
        let hub_node_id = NodeId::new(DEFAULT_HUB_NODE_ID).expect("default hub node id valid");
        let admin_cat = CaseAuthTag::new(DEFAULT_ADMIN_CAT).expect("default admin CAT valid");
        Self {
            adapter_name: "matter-native".to_string(),
            owned_prefix: owned_prefix.into(),
            bind_addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            controller: ControllerConfig::new(fabric_id, hub_node_id, admin_cat, trust),
            request_timeout: Duration::from_secs(15),
            commission_timeout: Duration::from_secs(30),
            clock: Arc::new(SystemMatterClock::new()),
            max_endpoints_per_node: 64,
            max_things: 512,
        }
    }

    /// Sets the adapter name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Sets the UDP socket bind address (for example `127.0.0.1:0` or `[::]:0`).
    pub fn with_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    /// Replaces the full [`ControllerConfig`].
    pub fn with_controller_config(mut self, controller: ControllerConfig) -> Self {
        self.controller = controller;
        self
    }

    /// Sets the Matter fabric label written via `UpdateFabricLabel` during commissioning
    /// (default `"Wrath"`, at most 32 UTF-8 bytes).
    pub fn with_fabric_label(mut self, label: impl Into<String>) -> Result<Self, NativeMatterError> {
        let bounded = wrath_matter::clusters::BoundedText::<32>::new(label)
            .ok_or(NativeMatterError::InvalidFabricLabel)?;
        self.controller = self.controller.with_fabric_label(bounded);
        Ok(self)
    }

    /// Sets the per-command reply timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Sets the commissioning timeout.
    pub fn with_commission_timeout(mut self, timeout: Duration) -> Self {
        self.commission_timeout = timeout;
        self
    }

    /// Injects a custom [`MatterClock`] (e.g. [`FixedUnixClock`] in tests).
    pub fn with_clock(mut self, clock: Arc<dyn MatterClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Canonical Wrath path for `(node_id, endpoint_id)`.
    pub fn endpoint_path(&self, node_id: NodeId, endpoint_id: EndpointId) -> String {
        let prefix = self.owned_prefix.trim_end_matches('/');
        format!("{prefix}/node/{}/ep/{}", node_id.get(), endpoint_id.get())
    }

    /// Canonical Wrath path for the owner-only Matter controller management surface.
    pub fn controller_path(&self) -> String {
        let prefix = self.owned_prefix.trim_end_matches('/');
        format!("{prefix}/controller")
    }
}

enum ShellAction {
    Commission {
        request: RequestId,
        address: LocalPeerAddr,
        payload: OnboardingPayload,
        label: Option<String>,
        reply: oneshot::Sender<Result<ControllerReply, NativeMatterError>>,
    },
    Command {
        request: RequestId,
        node: NodeId,
        command: NodeCommand,
        reply: oneshot::Sender<Result<ControllerReply, NativeMatterError>>,
    },
    OpenWindow {
        request: RequestId,
        node: NodeId,
        timeout: CommissioningTimeout,
        reply: oneshot::Sender<Result<ControllerReply, NativeMatterError>>,
    },
    RemoveNode {
        request: RequestId,
        node: NodeId,
        reply: oneshot::Sender<Result<ControllerReply, NativeMatterError>>,
    },
}

struct MountedEndpoint {
    handle: ThingHandle,
    projection: EndpointProjection,
}

#[derive(Debug, Default, Clone)]
struct NodeStatusSnapshot {
    address: String,
    no_route_to: Option<String>,
    vendor_id: u16,
    product_id: u16,
    vendor_name: Option<String>,
    product_name: Option<String>,
    node_label: Option<String>,
    reachable: bool,
    subscribed: bool,
    supported_fabrics: Option<u8>,
    commissioned_fabrics: Option<u8>,
    fabrics: Vec<MatterFabricSummary>,
}

#[derive(Default)]
struct NativeTopology {
    by_key: HashMap<(NodeId, EndpointId), MountedEndpoint>,
    key_by_path: HashMap<String, (NodeId, EndpointId)>,
    nodes: HashMap<NodeId, NodeStatusSnapshot>,
}

struct InitializedShell {
    socket: UdpSocket,
    controller: MatterController,
    fabric_store: VaultFabricStore,
    action_rx: mpsc::Receiver<ShellAction>,
}

#[derive(Clone)]
struct ShellEndpoint {
    local_addr: SocketAddr,
    action_tx: mpsc::Sender<ShellAction>,
}
enum ShellRuntime {
    Stopped,
    Ready {
        endpoint: ShellEndpoint,
        shell: Box<InitializedShell>,
    },
    Running(ShellEndpoint),
}
impl ShellRuntime {
    fn endpoint(&self) -> Option<&ShellEndpoint> {
        match self {
            Self::Stopped => None,
            Self::Ready { endpoint, .. } | Self::Running(endpoint) => Some(endpoint),
        }
    }
    fn start(&mut self) -> Option<(InitializedShell, ShellEndpoint)> {
        let Self::Ready { endpoint, .. } = self else {
            return None;
        };
        let running = Self::Running(endpoint.clone());
        let Self::Ready { endpoint, shell } = std::mem::replace(self, running) else {
            return None;
        };
        Some((*shell, endpoint))
    }
}
struct RunningShell<'a> {
    runtime: &'a RwLock<ShellRuntime>,
    endpoint: ShellEndpoint,
}
impl Drop for RunningShell<'_> {
    fn drop(&mut self) {
        let mut state = self.runtime.write();
        if matches!(
            &*state,
            ShellRuntime::Running(current) if current.action_tx.same_channel(&self.endpoint.action_tx)
        ) {
            *state = ShellRuntime::Stopped;
        }
    }
}

struct NativeShared {
    config: NativeMatterConfig,
    vault: Arc<VaultStore>,
    topology: RwLock<NativeTopology>,
    // LOCK-JUSTIFICATION: synchronous local_addr and command lookup share the SDK init/run handoff.
    runtime: RwLock<ShellRuntime>,
    next_request_id: AtomicU64,
}

impl NativeShared {
    fn next_request_id(&self) -> RequestId {
        let id = self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1;
        RequestId(id)
    }

    fn sender(&self) -> Result<mpsc::Sender<ShellAction>, NativeMatterError> {
        self.runtime
            .read()
            .endpoint()
            .map(|endpoint| endpoint.action_tx.clone())
            .ok_or(NativeMatterError::NotRunning)
    }

    async fn send_action(
        &self,
        timeout: Duration,
        build: impl FnOnce(
            RequestId,
            oneshot::Sender<Result<ControllerReply, NativeMatterError>>,
        ) -> ShellAction,
    ) -> Result<ControllerReply, NativeMatterError> {
        let tx = self.sender()?;
        let request = self.next_request_id();
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(build(request, reply_tx))
            .await
            .map_err(|_| NativeMatterError::NotRunning)?;
        tokio::time::timeout(timeout, reply_rx)
            .await
            .map_err(|_| NativeMatterError::Timeout(timeout))?
            .map_err(|_| NativeMatterError::NotRunning)?
    }
}

/// Cheaply cloneable control handle for a [`NativeMatterAdapter`].
#[derive(Clone)]
pub struct NativeMatterHandle {
    shared: Arc<NativeShared>,
}

impl fmt::Debug for NativeMatterHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeMatterHandle")
            .field("local_addr", &self.local_addr())
            .field("nodes", &self.nodes())
            .finish()
    }
}

impl NativeMatterHandle {
    /// Returns the local UDP socket address bound by the running shell.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.shared
            .runtime
            .read()
            .endpoint()
            .map(|endpoint| endpoint.local_addr)
    }

    /// Commissions a Matter node at `address` using `payload` (QR or manual pairing code).
    ///
    /// Rejects non-local, public, multicast, unspecified, or cloud metadata IP addresses
    /// before sending a single UDP datagram.
    pub async fn commission(
        &self,
        payload: OnboardingPayload,
        address: SocketAddr,
    ) -> Result<NodeId, NativeMatterError> {
        self.commission_with_label(payload, address, None).await
    }

    /// Commissions a Matter node at `address` with an optional user-assigned friendly label.
    pub async fn commission_with_label(
        &self,
        payload: OnboardingPayload,
        address: SocketAddr,
        label: Option<String>,
    ) -> Result<NodeId, NativeMatterError> {
        let local_addr = LocalPeerAddr::parse(address)?;
        let reply = self
            .shared
            .send_action(self.shared.config.commission_timeout, |request, reply| {
                ShellAction::Commission {
                    request,
                    address: local_addr,
                    payload,
                    label,
                    reply,
                }
            })
            .await?;
        match reply {
            ControllerReply::Commissioned { node } => Ok(node),
            _ => Err(NativeMatterError::UnexpectedReply),
        }
    }

    /// Opens an enhanced multi-admin commissioning window (`OpenCommissioningWindow`, always
    /// timed) on `node` so another ecosystem can join it.
    pub async fn open_commissioning_window(
        &self,
        node: NodeId,
        timeout: CommissioningTimeout,
    ) -> Result<OpenedWindow, NativeMatterError> {
        let reply = self
            .shared
            .send_action(self.shared.config.request_timeout, |request, reply| {
                ShellAction::OpenWindow {
                    request,
                    node,
                    timeout,
                    reply,
                }
            })
            .await?;
        match reply {
            ControllerReply::WindowOpened {
                manual_code,
                discriminator,
            } => Ok(OpenedWindow {
                manual_code,
                discriminator,
            }),
            _ => Err(NativeMatterError::UnexpectedReply),
        }
    }

    /// Sends `RemoveFabric` to `node`, forgets it locally, and deletes its vault record.
    pub async fn remove_node(&self, node: NodeId) -> Result<(), NativeMatterError> {
        let reply = self
            .shared
            .send_action(self.shared.config.request_timeout, |request, reply| {
                ShellAction::RemoveNode {
                    request,
                    node,
                    reply,
                }
            })
            .await?;
        match reply {
            ControllerReply::Removed { .. } => Ok(()),
            _ => Err(NativeMatterError::UnexpectedReply),
        }
    }

    /// Sends a typed [`NodeCommand`] (Read, Write, or Invoke) to `node`.
    pub async fn command(
        &self,
        node: NodeId,
        command: NodeCommand,
    ) -> Result<ControllerReply, NativeMatterError> {
        self.shared
            .send_action(self.shared.config.request_timeout, |request, reply| {
                ShellAction::Command {
                    request,
                    node,
                    command,
                    reply,
                }
            })
            .await
    }

    /// Returns the currently known commissioned node ids.
    pub fn nodes(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self.shared.topology.read().nodes.keys().copied().collect();
        ids.sort();
        ids
    }

    /// Returns detailed summaries for all commissioned nodes, sorted by node id.
    pub fn node_summaries(&self) -> Vec<MatterNodeSummary> {
        let guard = self.shared.topology.read();
        let mut ids: Vec<NodeId> = guard.nodes.keys().copied().collect();
        ids.sort();
        ids.into_iter()
            .filter_map(|node_id| build_node_summary(&self.shared.config, &guard, node_id))
            .collect()
    }

    /// Returns a detailed summary for a single commissioned node, if known.
    pub fn node_summary(&self, node: NodeId) -> Option<MatterNodeSummary> {
        let guard = self.shared.topology.read();
        build_node_summary(&self.shared.config, &guard, node)
    }

    /// Returns `true` when `node` currently has a live operational CASE session.
    pub fn is_reachable(&self, node: NodeId) -> bool {
        self.shared
            .topology
            .read()
            .nodes
            .get(&node)
            .is_some_and(|s| s.reachable)
    }

    /// Returns `true` when `node` currently holds an active wildcard subscription.
    pub fn is_subscribed(&self, node: NodeId) -> bool {
        self.shared
            .topology
            .read()
            .nodes
            .get(&node)
            .is_some_and(|s| s.subscribed)
    }

    /// Returns the current projection metadata for `(node, endpoint)`, if mounted.
    pub fn endpoint_projection(
        &self,
        node: NodeId,
        endpoint: EndpointId,
    ) -> Option<EndpointProjection> {
        self.shared
            .topology
            .read()
            .by_key
            .get(&(node, endpoint))
            .map(|m| m.projection.clone())
    }
}

/// Native Matter controller Adapter backed by `wrath-matter`, tokio dual-stack UDP, and
/// `wrath-adapter-vault`.
///
/// Implements [`wrath_adapter_sdk::wrath_core::Adapter`] directly and also exposes [`Self::app`]
/// for [`wrath_adapter_sdk::TestHarness::mount_app`].
pub struct NativeMatterAdapter {
    app: Arc<AdapterApp>,
    handle: NativeMatterHandle,
}

impl fmt::Debug for NativeMatterAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeMatterAdapter")
            .field("name", &self.app.manifest().name)
            .field("handle", &self.handle)
            .finish()
    }
}

impl NativeMatterAdapter {
    /// Builds a new native Matter adapter wired to `vault`.
    pub fn new(
        config: NativeMatterConfig,
        vault: Arc<VaultStore>,
    ) -> Result<Self, NativeMatterError> {
        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let endpoint_glob = format!("{prefix}/node/*/ep/*");
        let controller_path = config.controller_path();

        let shared = Arc::new(NativeShared {
            config: config.clone(),
            vault,
            topology: RwLock::new(NativeTopology::default()),
            runtime: RwLock::new(ShellRuntime::Stopped),
            next_request_id: AtomicU64::new(0),
        });
        let handle = NativeMatterHandle {
            shared: Arc::clone(&shared),
        };

        let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
            .egress_local_only([
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "::1/128",
                "fe80::/10",
                "fc00::/7",
            ])
            .hardware("mdns")
            .register_schemas(native_matter_schemas())
            .emit_schemas([
                schemas::switch(),
                schemas::brightness(),
                schemas::color(),
                schemas::color_temp(),
                schemas::lock(),
                schemas::cover(),
                schemas::thermostat(),
                schemas::temperature(),
                schemas::humidity(),
                schemas::occupancy(),
                schemas::contact(),
                schemas::leak(),
                schemas::battery(),
                schemas::availability(),
                names::name(),
            ])
            .accept_schemas([
                schemas::switch(),
                schemas::brightness(),
                schemas::color(),
                schemas::color_temp(),
                schemas::lock(),
                schemas::cover(),
                schemas::thermostat(),
                schemas::identify_request(),
            ])
            .mount_thing(
                &controller_path,
                vec![schemas::availability(), names::name()],
                vec![
                    matter_commission(),
                    matter_nodes(),
                    matter_open_window(),
                    matter_remove_node(),
                ],
            )?;

        // Owner-only management handlers on {prefix}/controller.
        let h_commission = handle.clone();
        builder = builder.on_request::<MatterCommissionRequest, _, _>(
            &controller_path,
            matter_commission(),
            move |req, body| {
                let handle = h_commission.clone();
                async move {
                    ensure_owner_request(&req)?;
                    handle_commission(handle, body, super::discovery::browse).await
                }
            },
        )?;

        let h_nodes = handle.clone();
        builder = builder.on_request::<MatterNodesRequest, _, _>(
            &controller_path,
            matter_nodes(),
            move |req, _body| {
                let handle = h_nodes.clone();
                async move { handle_nodes(handle, req).await }
            },
        )?;

        let h_open_window = handle.clone();
        builder = builder.on_request::<MatterOpenWindowRequest, _, _>(
            &controller_path,
            matter_open_window(),
            move |req, body| {
                let handle = h_open_window.clone();
                async move { handle_open_window(handle, req, body).await }
            },
        )?;

        let h_remove_node = handle.clone();
        builder = builder.on_request::<MatterRemoveNodeRequest, _, _>(
            &controller_path,
            matter_remove_node(),
            move |req, body| {
                let handle = h_remove_node.clone();
                async move { handle_remove_node(handle, req, body).await }
            },
        )?;

        // Request handlers (all routed through the single-owner UDP shell).
        let h_switch = handle.clone();
        builder = builder.on_request_typed::<SwitchState, _, _>(
            &endpoint_glob,
            move |req, desired| {
                let handle = h_switch.clone();
                async move { handle_switch(handle, req, desired).await }
            },
        )?;

        let h_brightness = handle.clone();
        builder = builder.on_request_typed::<BrightnessState, _, _>(
            &endpoint_glob,
            move |req, desired| {
                let handle = h_brightness.clone();
                async move { handle_brightness(handle, req, desired).await }
            },
        )?;

        let h_ct = handle.clone();
        builder = builder.on_request_typed::<ColorTempState, _, _>(
            &endpoint_glob,
            move |req, desired| {
                let handle = h_ct.clone();
                async move { handle_color_temp(handle, req, desired).await }
            },
        )?;

        let h_color = handle.clone();
        builder = builder.on_request_typed::<schemas::ColorRequest, _, _>(
            &endpoint_glob,
            move |req, desired| {
                let handle = h_color.clone();
                async move {
                    let state = ColorState {
                        hue: desired.hue,
                        saturation: desired.saturation,
                        r: None,
                        g: None,
                        b: None,
                    };
                    handle_color(handle, req, state).await
                }
            },
        )?;

        let h_lock = handle.clone();
        builder =
            builder.on_request_typed::<LockState, _, _>(&endpoint_glob, move |req, desired| {
                let handle = h_lock.clone();
                async move { handle_lock(handle, req, desired).await }
            })?;

        let h_cover = handle.clone();
        builder =
            builder.on_request_typed::<CoverState, _, _>(&endpoint_glob, move |req, desired| {
                let handle = h_cover.clone();
                async move { handle_cover(handle, req, desired).await }
            })?;

        let h_thermostat = handle.clone();
        builder = builder.on_request_typed::<ThermostatState, _, _>(
            &endpoint_glob,
            move |req, desired| {
                let handle = h_thermostat.clone();
                async move { handle_thermostat(handle, req, desired).await }
            },
        )?;

        let h_identify = handle.clone();
        builder = builder.on_request_json(
            &endpoint_glob,
            SchemaPattern::Exact(schemas::identify_request()),
            move |req| {
                let handle = h_identify.clone();
                async move { handle_identify(handle, req).await }
            },
        )?;

        // Bind socket and restore fabric/nodes from vault BEFORE signaling readiness.
        let init_shared = Arc::clone(&shared);
        builder = builder.on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            async move { init_native_shell(&rt, &shared).await }
        });

        let run_shared = Arc::clone(&shared);
        builder = builder.on_run(move |rt| {
            let shared = Arc::clone(&run_shared);
            async move { run_native_shell(rt, shared).await }
        });

        let app = Arc::new(builder.build()?);
        Ok(Self { app, handle })
    }

    /// Returns the underlying [`AdapterApp`] (for `TestHarness::mount_app`).
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Returns a cloneable [`NativeMatterHandle`] for commissioning and node management.
    pub fn handle(&self) -> NativeMatterHandle {
        self.handle.clone()
    }

    /// Returns the adapter's Wrath [`PrincipalId`].
    pub fn principal(&self) -> PrincipalId {
        self.app.manifest().principal.clone()
    }

    /// Waits until the UDP socket is bound and the Matter fabric is initialized.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// Returns the bound local UDP address once started.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.handle.local_addr()
    }

    /// Commissions a pairing code (`OnboardingPayload`) at a strictly local `SocketAddr`.
    pub async fn commission(
        &self,
        payload: OnboardingPayload,
        address: SocketAddr,
    ) -> Result<NodeId, NativeMatterError> {
        self.handle.commission(payload, address).await
    }

    /// Opens a multi-admin commissioning window (`OpenCommissioningWindow`, always timed).
    pub async fn open_commissioning_window(
        &self,
        node: NodeId,
        timeout: CommissioningTimeout,
    ) -> Result<OpenedWindow, NativeMatterError> {
        self.handle.open_commissioning_window(node, timeout).await
    }

    /// Removes our fabric from `node` (`RemoveFabric`) and deletes its vault record.
    pub async fn remove_node(&self, node: NodeId) -> Result<(), NativeMatterError> {
        self.handle.remove_node(node).await
    }

    /// Sends a typed [`NodeCommand`] directly to `node`.
    pub async fn command(
        &self,
        node: NodeId,
        command: NodeCommand,
    ) -> Result<ControllerReply, NativeMatterError> {
        self.handle.command(node, command).await
    }

    /// Returns currently known commissioned node ids.
    pub fn nodes(&self) -> Vec<NodeId> {
        self.handle.nodes()
    }

    /// Returns `true` when `node` currently has a live operational CASE session.
    pub fn is_reachable(&self, node: NodeId) -> bool {
        self.handle.is_reachable(node)
    }

    /// Returns `true` when `node` currently holds a live wildcard subscription.
    pub fn is_subscribed(&self, node: NodeId) -> bool {
        self.handle.is_subscribed(node)
    }
}

#[async_trait]
impl Adapter for NativeMatterAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.app.run(ctx, shutdown).await
    }
}

// ---- Request handlers ---------------------------------------------------------------------

fn lookup_endpoint(
    shared: &NativeShared,
    req: &RequestContext,
) -> SdkResult<(NodeId, EndpointId, EndpointProjection)> {
    let path = req.path().as_str();
    let guard = shared.topology.read();
    let Some(&(node_id, endpoint_id)) = guard.key_by_path.get(path) else {
        return Err(SdkError::handler(
            "unknown_endpoint",
            format!("no Matter endpoint mounted at '{path}'"),
        ));
    };
    let Some(mounted) = guard.by_key.get(&(node_id, endpoint_id)) else {
        return Err(SdkError::handler(
            "unknown_endpoint",
            format!("no Matter endpoint state at '{path}'"),
        ));
    };
    Ok((node_id, endpoint_id, mounted.projection.clone()))
}

fn ensure_available(spec: &EndpointProjection) -> SdkResult<()> {
    if !spec.available {
        return Err(SdkError::handler(
            "node_unavailable",
            format!(
                "Matter endpoint {} is currently unreachable",
                spec.endpoint_id.get()
            ),
        ));
    }
    Ok(())
}

fn build_node_summary(
    config: &NativeMatterConfig,
    topo: &NativeTopology,
    node_id: NodeId,
) -> Option<MatterNodeSummary> {
    let snap = topo.nodes.get(&node_id)?;
    let mut endpoints: Vec<MatterEndpointSummary> = topo
        .by_key
        .iter()
        .filter(|((n, _), _)| *n == node_id)
        .map(|((_, ep_id), mounted)| {
            let mut schema_names: Vec<String> = mounted
                .projection
                .emitted
                .iter()
                .map(|s| s.as_str().to_string())
                .collect();
            schema_names.sort();
            MatterEndpointSummary {
                endpoint_id: ep_id.get(),
                path: config.endpoint_path(node_id, *ep_id),
                name: mounted.projection.name.clone(),
                available: mounted.projection.available,
                bridged: mounted.projection.bridged,
                schemas: schema_names,
            }
        })
        .collect();
    endpoints.sort_by_key(|ep| ep.endpoint_id);
    Some(MatterNodeSummary {
        node_id: node_id.get(),
        address: snap.address.clone(),
        no_route_to: snap.no_route_to.clone(),
        vendor_id: snap.vendor_id,
        product_id: snap.product_id,
        vendor_name: snap.vendor_name.clone(),
        product_name: snap.product_name.clone(),
        label: snap.node_label.clone(),
        reachable: snap.reachable,
        subscribed: snap.subscribed,
        endpoints,
        supported_fabrics: snap.supported_fabrics,
        commissioned_fabrics: snap.commissioned_fabrics,
        fabrics: snap.fabrics.clone(),
    })
}

fn map_matter_err(err: NativeMatterError) -> SdkError {
    match err {
        NativeMatterError::Sdk(e) => e,
        NativeMatterError::NonLocalAddress(addr) => SdkError::handler(
            "non_local_address",
            format!("peer address {addr} is not a permitted local Matter address"),
        ),
        NativeMatterError::InvalidAddress(raw) => {
            SdkError::handler("invalid_address", format!("invalid peer address '{raw}'"))
        }
        NativeMatterError::Controller(ControllerError::UnknownNode(id)) => SdkError::handler(
            "unknown_node",
            format!("Matter node {} is not commissioned on this hub", id.get()),
        ),
        NativeMatterError::Controller(ControllerError::Unreachable) => {
            SdkError::handler("node_unavailable", "Matter node is currently unreachable")
        }
        NativeMatterError::Timeout(d) => {
            SdkError::Timeout(format!("Matter command timed out after {d:?}"))
        }
        NativeMatterError::NotRunning => {
            SdkError::Disconnected("native Matter controller stopped".to_string())
        }
        other => SdkError::handler("matter_command_failed", other.to_string()),
    }
}

async fn handle_commission(
    handle: NativeMatterHandle,
    body: MatterCommissionRequest,
    browse: impl AsyncFnOnce(&OnboardingPayload) -> SdkResult<super::discovery::Answers>,
) -> SdkResult<HandlerResponse> {
    let parsed = ParsedCommissionRequest::parse(&body)?;
    let targets = match parsed.address {
        Some(address) => vec![address],
        None => super::discovery::select(browse(&parsed.payload).await?, &parsed.payload, body.port)?,
    };
    let mut targets = targets.into_iter().peekable();
    let (node_id, addr) = loop {
        let addr = targets.next().expect("nonempty commission targets").socket_addr();
        let result = handle
            .commission_with_label(parsed.payload.clone(), addr, parsed.name.clone())
            .await;
        match result {
            Ok(id) => break (id, addr),
            // A shell timeout abandons the reply, not the operation. Retry only
            // when the controller itself has finished the previous attempt.
            Err(NativeMatterError::Controller(ControllerError::Timeout | ControllerError::Unreachable))
                if targets.peek().is_some() => continue,
            Err(err) => return Err(map_matter_err(err)),
        }
    };
    let summary = handle.node_summary(node_id);
    let resp = MatterCommissionResponse {
        node_id: node_id.get(),
        address: summary
            .as_ref()
            .map(|s| s.address.clone())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| addr.to_string()),
        vendor_id: summary.as_ref().map_or(0, |s| s.vendor_id),
        product_id: summary.as_ref().map_or(0, |s| s.product_id),
        vendor_name: summary.as_ref().and_then(|s| s.vendor_name.clone()),
        product_name: summary.as_ref().and_then(|s| s.product_name.clone()),
        label: summary.as_ref().and_then(|s| s.label.clone()),
    };
    let value = serde_json::to_value(&resp)?;
    Ok(HandlerResponse::json(value))
}

async fn handle_nodes(
    handle: NativeMatterHandle,
    req: RequestContext,
) -> SdkResult<HandlerResponse> {
    ensure_owner_request(&req)?;
    let resp = MatterNodesResponse {
        nodes: handle.node_summaries(),
    };
    let value = serde_json::to_value(&resp)?;
    Ok(HandlerResponse::json(value))
}

async fn handle_open_window(
    handle: NativeMatterHandle,
    req: RequestContext,
    body: MatterOpenWindowRequest,
) -> SdkResult<HandlerResponse> {
    ensure_owner_request(&req)?;
    let parsed = ParsedOpenWindowRequest::parse(&body)?;
    let opened = handle
        .open_commissioning_window(parsed.node_id, parsed.timeout)
        .await
        .map_err(map_matter_err)?;
    let (vendor_id, product_id) = handle
        .node_summary(parsed.node_id)
        .map(|s| (VendorId::new(s.vendor_id), ProductId::new(s.product_id)))
        .unwrap_or((VendorId::new(0), ProductId::new(0)));
    let qr_payload = opened.qr_payload(vendor_id, product_id).to_string();
    let resp = MatterOpenWindowResponse {
        node_id: parsed.node_id.get(),
        manual_code: format_manual_code(&opened.manual_code),
        manual_code_digits: opened.manual_code.digits(),
        qr_payload,
        discriminator: opened.discriminator.get(),
        timeout_secs: parsed.timeout.get(),
    };
    let value = serde_json::to_value(&resp)?;
    Ok(HandlerResponse::json(value))
}

async fn handle_remove_node(
    handle: NativeMatterHandle,
    req: RequestContext,
    body: MatterRemoveNodeRequest,
) -> SdkResult<HandlerResponse> {
    ensure_owner_request(&req)?;
    let node_id = parse_node_id(body.node_id)?;
    handle.remove_node(node_id).await.map_err(map_matter_err)?;
    let resp = MatterRemoveNodeResponse {
        node_id: node_id.get(),
        removed: true,
    };
    let value = serde_json::to_value(&resp)?;
    Ok(HandlerResponse::json(value))
}

async fn handle_switch(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: SwitchState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::switch())?;
    let cmd = switch_request_to_command(ep, &desired)?;
    handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    HandlerResponse::typed(&desired)
}

async fn handle_brightness(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: BrightnessState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::brightness())?;
    let (cmd, confirmed) = brightness_request_to_command(ep, &desired)?;
    handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    HandlerResponse::typed(&confirmed)
}

async fn handle_color_temp(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: ColorTempState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::color_temp())?;
    let (cmd, confirmed) = color_temp_request_to_command(ep, &desired)?;
    handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    HandlerResponse::typed(&confirmed)
}

async fn handle_color(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: ColorState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::color())?;
    let (cmd, confirmed) = color_request_to_command(ep, &desired, &spec)?;
    handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    HandlerResponse::typed(&confirmed)
}

async fn handle_lock(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: LockState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::lock())?;
    let (cmd, acknowledged) = lock_request_to_command(ep, &desired)?;
    handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    // Critical: NEVER emit an optimistic lock@1 Fact. Authoritative lock state arrives
    // strictly from the device's own Matter ReportData over the subscription.
    HandlerResponse::typed(&acknowledged)
}

async fn handle_cover(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: CoverState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::cover())?;
    let (commands, acknowledged) = cover_request_to_commands(ep, &desired)?;
    for cmd in commands {
        handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    }
    // Critical: NEVER emit an optimistic cover@1 Fact. Authoritative cover state arrives
    // strictly from the device's own Matter ReportData over the subscription.
    HandlerResponse::typed(&acknowledged)
}

async fn handle_thermostat(
    handle: NativeMatterHandle,
    req: RequestContext,
    desired: ThermostatState,
) -> SdkResult<HandlerResponse> {
    let (node_id, ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::thermostat())?;
    let (commands, confirmed) = thermostat_request_to_commands(ep, &desired, &spec)?;
    for cmd in commands {
        handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    }
    HandlerResponse::typed(&confirmed)
}

async fn handle_identify(
    handle: NativeMatterHandle,
    req: RequestContext,
) -> SdkResult<HandlerResponse> {
    let (node_id, _ep, spec) = lookup_endpoint(&handle.shared, &req)?;
    ensure_available(&spec)?;
    spec.check_actuation_allowed(&schemas::identify_request())?;
    let target_ep = spec.identify_endpoint.ok_or_else(|| {
        SdkError::handler(
            "unsupported_schema",
            format!(
                "endpoint {} does not expose Matter Identify cluster",
                spec.endpoint_id.get()
            ),
        )
    })?;
    let (cmd, confirmed) = identify_request_to_command(target_ep, req.payload())?;
    handle.command(node_id, cmd).await.map_err(map_matter_err)?;
    HandlerResponse::typed(&confirmed)
}

// ---- Socket + event loop ------------------------------------------------------------------

async fn bind_udp_socket(bind_addr: SocketAddr) -> Result<UdpSocket, NativeMatterError> {
    match bind_addr {
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            if let Err(err) = sock.set_only_v6(false) {
                warn!(error = %err, "could not disable IPV6_V6ONLY on dual-stack Matter socket");
            }
            sock.set_nonblocking(true)?;
            sock.bind(&SockAddr::from(v6))?;
            let std_sock: std::net::UdpSocket = sock.into();
            let udp = UdpSocket::from_std(std_sock)?;
            Ok(udp)
        }
        other => Ok(UdpSocket::bind(other).await?),
    }
}

async fn init_native_shell(rt: &AdapterRuntime, shared: &NativeShared) -> SdkResult<()> {
    let socket = match bind_udp_socket(shared.config.bind_addr).await {
        Ok(bound) => bound,
        Err(err) => {
            rt.not_connected(format!("Matter UDP bind failed: {err}"));
            return Err(map_matter_err(err));
        }
    };
    let bound = socket
        .local_addr()
        .map_err(|e| SdkError::Protocol(format!("UDP local_addr failed: {e}")))?;

    let fabric_store = VaultFabricStore::new(Arc::clone(&shared.vault), rt.principal().clone());
    let mut rng = OsCryptoRng;
    let now = shared.config.clock.now();
    let fabric = fabric_store
        .load_or_generate_fabric(&shared.config.controller, now.unix, &mut rng)
        .map_err(|e| SdkError::Protocol(format!("Matter fabric vault load failed: {e}")))?;
    let records = fabric_store
        .load_nodes()
        .map_err(|e| SdkError::Protocol(format!("Matter node vault load failed: {e}")))?;

    let controller =
        MatterController::restore(shared.config.controller.clone(), fabric, records)
            .map_err(|e| SdkError::Protocol(format!("MatterController restore failed: {e}")))?;

    let (action_tx, action_rx) = mpsc::channel(MAX_INFLIGHT_REQUESTS);

    *shared.topology.write() = NativeTopology::default();
    refresh_node_snapshots(shared, &controller, &HashMap::new(), &mut HashSet::new());
    *shared.runtime.write() = ShellRuntime::Ready {
        endpoint: ShellEndpoint {
            local_addr: bound,
            action_tx,
        },
        shell: Box::new(InitializedShell {
            socket,
            controller,
            fabric_store,
            action_rx,
        }),
    };

    rt.connected();
    if let Some(ctrl) = rt.thing(shared.config.controller_path()) {
        if let Err(err) = names::publish(&ctrl, "Matter Controller") {
            warn!(error = %err, "could not publish name for Matter controller");
        }
        if let Err(err) = rt.ctx().emit_lifecycle(
            ctrl.id(), ctrl.path().clone(), schemas::availability(),
            serde_json::to_value(AvailabilityState::up())?,
            serde_json::to_value(AvailabilityState::down())?,
        ) {
            warn!(error = %err, "could not publish availability for Matter controller");
        }
    }
    info!(
        local_addr = %bound,
        dual_stack = bound.is_ipv6(),
        "native Matter UDP shell initialized"
    );
    Ok(())
}

async fn run_native_shell(rt: AdapterRuntime, shared: Arc<NativeShared>) -> SdkResult<()> {
    let Some((shell, endpoint)) = shared.runtime.write().start() else {
        return Err(SdkError::Protocol(
            "native Matter shell was not initialized".to_string(),
        ));
    };
    let socket_is_v6 = endpoint.local_addr.is_ipv6();
    let running = RunningShell {
        runtime: &shared.runtime,
        endpoint,
    };
    let InitializedShell {
        socket,
        mut controller,
        fabric_store,
        mut action_rx,
    } = shell;

    let mut rng = OsCryptoRng;
    let mut pending: HashMap<
        RequestId,
        oneshot::Sender<Result<ControllerReply, NativeMatterError>>,
    > = HashMap::new();
    let mut pending_labels: HashMap<RequestId, Option<String>> = HashMap::new();
    let mut blocked = HashSet::new();
    let mut projectors: HashMap<NodeId, NodeProjectionState> = HashMap::new();
    for node_id in controller.nodes() {
        let label = controller.record(node_id).and_then(|r| r.label.clone());
        projectors.insert(node_id, NodeProjectionState::new().with_custom_label(label));
    }

    let timer = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(timer);
    let mut timer_armed = false;

    // Kick restored nodes immediately so CASE resumption begins on startup.
    if !controller.nodes().is_empty() {
        let now = shared.config.clock.now();
        let outputs = controller.step(now, ControllerInput::Tick, &mut rng);
        process_outputs(
            outputs,
            now,
            &rt,
            &shared,
            &socket,
            socket_is_v6,
            &mut controller,
            &fabric_store,
            &mut pending,
            &mut pending_labels,
            &mut projectors,
            &mut blocked,
            timer.as_mut(),
            &mut timer_armed,
        )
        .await;
    }

    let mut shutdown = rt.shutdown();
    let mut recv_buf = vec![0u8; MAX_MATTER_DATAGRAM_BYTES];

    let mut schedule = super::discovery::Schedule::default();
    let mut probes = tokio::task::JoinSet::new();
    let fabric = controller.compressed_fabric_id().filter(|_| !shared.config.bind_addr.ip().is_loopback());
    loop {
        if let Some(id) = fabric {
            if let Some(nodes) =
                schedule.update(tokio::time::Instant::now(), controller.offline_nodes())
            {
                probes.spawn(super::discovery::resolve(id, nodes));
            }
            if !schedule.in_flight() && !probes.is_empty() {
                probes.shutdown().await;
            }
        }
        let (now, outputs) = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
            _ = async {
                if let Some(next) = schedule.next() {
                    tokio::time::sleep_until(next).await;
                }
            }, if schedule.next().is_some() && !schedule.in_flight() => continue,
            Some(result) = probes.join_next() => {
                let Some(mut pending) = schedule.finish() else { continue };
                let candidates = match result {
                    Ok(Ok(peers)) => peers,
                    Ok(Err(err)) => {
                        debug!(error = %err, "Matter operational discovery failed");
                        continue;
                    }
                    Err(err) => {
                        warn!(error = %err, "Matter operational probe failed");
                        continue;
                    }
                };
                let now = shared.config.clock.now();
                let mut outputs = Vec::new();
                for (node, peer) in candidates {
                    let Ok(address) = peer.to_peer_address() else { continue };
                    if peer.wire_target(socket_is_v6).is_err() || controller.live_address(node) == Some(&address)
                        || pending.remove(&node).is_none() {
                        continue;
                    }
                    outputs.extend(controller.step(now, ControllerInput::Rediscover { node, address }, &mut rng));
                }
                if outputs.is_empty() { continue; }
                (now, outputs)
            }
            recv = socket.recv_from(&mut recv_buf) => {
                let (len, raw_from) = match recv {
                    Ok(packet) => packet,
                    Err(err) => {
                        warn!(error = %err, "Matter UDP recv_from error");
                        continue;
                    }
                };
                let Ok(from) = LocalPeerAddr::parse(raw_from).and_then(LocalPeerAddr::to_peer_address) else {
                    warn!(from = %raw_from, "dropped Matter UDP datagram from non-local peer");
                    continue;
                };
                let bytes = recv_buf[..len].to_vec();
                let now = shared.config.clock.now();
                (now, controller.step(now, ControllerInput::Datagram { from, bytes }, &mut rng))
            }
            () = &mut timer, if timer_armed => {
                let now = shared.config.clock.now();
                (now, controller.step(now, ControllerInput::Tick, &mut rng))
            }
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                pending.retain(|_, tx| !tx.is_closed());
                if pending.len() >= MAX_INFLIGHT_REQUESTS {
                    let reply = match action {
                        ShellAction::Commission { reply, .. }
                        | ShellAction::Command { reply, .. }
                        | ShellAction::OpenWindow { reply, .. }
                        | ShellAction::RemoveNode { reply, .. } => reply,
                    };
                    let _ = reply.send(Err(NativeMatterError::QueueFull));
                    continue;
                }
                let input = match action {
                    ShellAction::Commission {
                        request,
                        address,
                        payload,
                        label,
                        reply,
                    } => {
                        match address.to_peer_address() {
                            Ok(peer) => {
                                pending.insert(request, reply);
                                pending_labels.insert(request, label);
                                ControllerInput::Commission {
                                    request,
                                    address: peer,
                                    payload,
                                }
                            }
                            Err(err) => {
                                let _ = reply.send(Err(err));
                                continue;
                            }
                        }
                    }
                    ShellAction::Command {
                        request,
                        node,
                        command,
                        reply,
                    } => {
                        pending.insert(request, reply);
                        ControllerInput::Command {
                            request,
                            node,
                            command,
                        }
                    }
                    ShellAction::OpenWindow {
                        request,
                        node,
                        timeout,
                        reply,
                    } => {
                        pending.insert(request, reply);
                        ControllerInput::OpenWindow {
                            request,
                            node,
                            timeout,
                        }
                    }
                    ShellAction::RemoveNode {
                        request,
                        node,
                        reply,
                    } => {
                        pending.insert(request, reply);
                        ControllerInput::RemoveNode { request, node }
                    }
                };
                let now = shared.config.clock.now();
                let outputs = controller.step(now, input, &mut rng);
                (now, outputs)
            }
        };
        process_outputs(
            outputs, now, &rt, &shared, &socket, socket_is_v6, &mut controller, &fabric_store,
            &mut pending, &mut pending_labels, &mut projectors, &mut blocked, timer.as_mut(), &mut timer_armed,
        ).await;
    }

    // Clean shutdown: detach channel, clear live topology, and wake waiting callers.
    drop(running);
    {
        let mut topo = shared.topology.write();
        topo.nodes.clear();
        topo.by_key.clear();
        topo.key_by_path.clear();
    }
    for (_, tx) in pending.drain() {
        let _ = tx.send(Err(NativeMatterError::NotRunning));
    }
    Ok(())
}

// Return the new routability only on a transition. Keep unrelated I/O errors intact.
fn route_change(
    blocked: &mut HashSet<PeerAddress>, to: &PeerAddress, result: std::io::Result<usize>,
) -> std::io::Result<Option<bool>> {
    use std::io::ErrorKind::{HostUnreachable, NetworkUnreachable};
    match result {
        Ok(_) => Ok(blocked.remove(to).then_some(true)),
        Err(e) if matches!(e.kind(), HostUnreachable | NetworkUnreachable) => {
            Ok(blocked.insert(to.clone()).then_some(false))
        }
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_outputs(
    outputs: Vec<ControllerOutput>,
    now: Now,
    rt: &AdapterRuntime,
    shared: &NativeShared,
    socket: &UdpSocket,
    socket_is_v6: bool,
    controller: &mut MatterController,
    fabric_store: &VaultFabricStore,
    pending: &mut HashMap<RequestId, oneshot::Sender<Result<ControllerReply, NativeMatterError>>>,
    pending_labels: &mut HashMap<RequestId, Option<String>>,
    projectors: &mut HashMap<NodeId, NodeProjectionState>,
    blocked: &mut HashSet<PeerAddress>,
    mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
    timer_armed: &mut bool,
) {
    let mut next_wake: Option<MatterInstant> = None;
    let mut report_batches: Vec<(
        NodeId,
        Vec<(
            wrath_matter::im::ConcreteAttributePath,
            wrath_matter::tlv::TlvValue,
        )>,
    )> = Vec::new();

    for output in outputs {
        match output {
            ControllerOutput::Send { to, bytes } => match LocalPeerAddr::parse_str(to.as_str()) {
                Ok(local) => match local.wire_target(socket_is_v6) {
                    Ok(wire) => {
                        match route_change(blocked, &to, socket.send_to(&bytes, wire).await) {
                            Ok(Some(false)) => warn!(%to, prefix = %local.route_prefix(), "No route to Matter peer"),
                            Ok(Some(true)) => info!(%to, "Matter route restored"),
                            Ok(None) => {}
                            Err(err) => warn!(to = %wire, error = %err, "Matter UDP send_to failed"),
                        }
                    }
                    Err(err) => {
                        warn!(to = %to, error = %err, "refused Matter UDP send on mismatched socket family");
                    }
                },
                Err(err) => {
                    warn!(to = %to, error = %err, "blocked Matter UDP send to non-local peer");
                }
            },
            ControllerOutput::WakeAt(at) => {
                next_wake = Some(match next_wake {
                    Some(prev) => prev.min(at),
                    None => at,
                });
            }
            ControllerOutput::Persist(update) => {
                if let Err(err) = fabric_store.apply_persist_update(&update) {
                    warn!(error = %err, "failed to persist Matter state to vault");
                }
            }
            ControllerOutput::Report {
                node,
                path,
                value,
                data_version: _,
            } => {
                if let Some((_, batch)) = report_batches.iter_mut().find(|(n, _)| *n == node) {
                    batch.push((path, value));
                } else {
                    report_batches.push((node, vec![(path, value)]));
                }
            }
            ControllerOutput::Event { node, report: _ } => {
                debug!(node = %node, "received Matter event report");
            }
            ControllerOutput::NodeStatus { node, reachable } => {
                if reachable && controller.live_address(node).is_some_and(|to| blocked.remove(to)) {
                    info!(%node, "Matter route restored");
                }
                flush_report_batches(&mut report_batches, rt, shared, projectors);
                let projector = projectors.entry(node).or_default();
                let facts = projector.set_node_reachable(reachable);
                for (ep_id, schema, payload) in facts {
                    emit_endpoint_fact(shared, node, ep_id, schema, payload);
                }
                // Refresh projection availability in shared topology.
                let mut guard = shared.topology.write();
                for ((n, ep), mounted) in guard.by_key.iter_mut() {
                    if *n == node {
                        if let Some(updated) = projector.project_endpoint(*ep) {
                            mounted.projection = updated;
                        }
                    }
                }
            }
            ControllerOutput::Reply { request, result } => {
                flush_report_batches(&mut report_batches, rt, shared, projectors);
                let pending_label = pending_labels.remove(&request).flatten();
                if let Ok(ControllerReply::Commissioned { node }) = &result {
                    if let Some(label) = pending_label {
                        if let Some(update) = controller.set_node_label(*node, Some(label.clone()))
                        {
                            if let Err(err) = fabric_store.apply_persist_update(&update) {
                                warn!(error = %err, "failed to persist Matter node label to vault");
                            }
                        }
                        let projector = projectors.entry(*node).or_default();
                        let name_facts = projector.set_custom_label(Some(label));
                        for (ep_id, schema, payload) in name_facts {
                            emit_endpoint_fact(shared, *node, ep_id, schema, payload);
                        }
                    }
                }
                if let Ok(ControllerReply::Removed { node }) = &result {
                    projectors.remove(node);
                    let removed_mounts: Vec<MountedEndpoint> = {
                        let mut guard = shared.topology.write();
                        let removed_keys: Vec<(NodeId, EndpointId)> = guard
                            .by_key
                            .keys()
                            .copied()
                            .filter(|(n, _)| n == node)
                            .collect();
                        let mut mounts = Vec::with_capacity(removed_keys.len());
                        for key in removed_keys {
                            if let Some(mounted) = guard.by_key.remove(&key) {
                                mounts.push(mounted);
                            }
                        }
                        guard.key_by_path.retain(|_, (n, _)| n != node);
                        mounts
                    };
                    for mounted in removed_mounts {
                        if let Err(err) = rt.ctx().unmount_owned(mounted.handle.path()) {
                            warn!(
                                node = %node,
                                path = %mounted.handle.path(),
                                error = %err,
                                "failed to unmount removed Matter endpoint"
                            );
                        }
                    }
                    if let Err(err) = fabric_store.delete_node(*node) {
                        warn!(
                            node = %node,
                            error = %err,
                            "failed to delete removed Matter node record from vault"
                        );
                    }
                }
                refresh_node_snapshots(shared, controller, projectors, blocked);
                if let Some(tx) = pending.remove(&request) {
                    let _ = tx.send(result.map_err(NativeMatterError::Controller));
                }
            }
            ControllerOutput::CommissionProgress {
                request,
                node,
                step,
            } => {
                info!(
                    request_id = request.0,
                    node = %node,
                    step = ?step,
                    "Matter commissioning progress"
                );
            }
        }
    }

    flush_report_batches(&mut report_batches, rt, shared, projectors);

    refresh_node_snapshots(shared, controller, projectors, blocked);

    match next_wake {
        Some(at) => {
            let wait_ms = at.as_millis().saturating_sub(now.monotonic.as_millis());
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
            *timer_armed = true;
        }
        None => {
            *timer_armed = false;
        }
    }
}

fn refresh_node_snapshots(
    shared: &NativeShared,
    controller: &MatterController,
    projectors: &HashMap<NodeId, NodeProjectionState>,
    blocked: &mut HashSet<PeerAddress>,
) {
    let nodes = controller.nodes();
    blocked.retain(|to| nodes.iter().any(|n| controller.live_address(*n) == Some(to)));
    let mut guard = shared.topology.write();
    guard.nodes.clear();
    for node_id in nodes {
        let record = controller.record(node_id);
        let Some(address) = controller.live_address(node_id) else { continue };
        let projector = projectors.get(&node_id);
        guard.nodes.insert(
            node_id,
            NodeStatusSnapshot {
                address: address.to_string(),
                no_route_to: blocked.get(address)
                    .and_then(|a| LocalPeerAddr::parse_str(a.as_str()).ok())
                    .map(LocalPeerAddr::route_prefix),
                vendor_id: record.map_or(0, |r| r.vendor_id.get()),
                product_id: record.map_or(0, |r| r.product_id.get()),
                vendor_name: projector.and_then(|p| p.vendor_name().map(str::to_string)),
                product_name: projector.and_then(|p| p.product_name().map(str::to_string)),
                node_label: projector
                    .and_then(|p| p.node_label().map(str::to_string))
                    .or_else(|| record.and_then(|r| r.label.clone())),
                reachable: controller.is_reachable(node_id),
                subscribed: controller.is_subscribed(node_id),
                supported_fabrics: projector.and_then(|p| p.supported_fabrics()),
                commissioned_fabrics: projector.and_then(|p| p.commissioned_fabrics()),
                fabrics: projector
                    .map(|p| {
                        p.fabrics()
                            .iter()
                            .map(|f| MatterFabricSummary {
                                fabric_index: f.fabric_index.get(),
                                fabric_id: f.fabric_id.get(),
                                node_id: f.node_id.get(),
                                vendor_id: f.vendor_id.get(),
                                label: f.label.as_str().to_string(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            },
        );
    }
}

fn flush_report_batches(
    batches: &mut Vec<(
        NodeId,
        Vec<(
            wrath_matter::im::ConcreteAttributePath,
            wrath_matter::tlv::TlvValue,
        )>,
    )>,
    rt: &AdapterRuntime,
    shared: &NativeShared,
    projectors: &mut HashMap<NodeId, NodeProjectionState>,
) {
    for (node, reports) in batches.drain(..) {
        let projector = projectors.entry(node).or_default();
        let delta = projector.apply_reports(reports);
        for mount in delta.mounts {
            if let Err(err) = ensure_mounted(rt, shared, node, mount) {
                warn!(node = %node, error = %err, "could not add Matter device");
            }
        }
        if !delta.facts.is_empty() {
            let mut guard = shared.topology.write();
            for ((n, ep), mounted) in guard.by_key.iter_mut() {
                if *n == node {
                    if let Some(updated) = projector.project_endpoint(*ep) {
                        mounted.projection = updated;
                    }
                }
            }
        }
        for (ep_id, schema, payload) in delta.facts {
            emit_endpoint_fact(shared, node, ep_id, schema, payload);
        }
    }
}

fn ensure_mounted(
    rt: &AdapterRuntime,
    shared: &NativeShared,
    node_id: NodeId,
    spec: EndpointProjection,
) -> SdkResult<()> {
    let ep_id = spec.endpoint_id;
    let path = shared.config.endpoint_path(node_id, ep_id);
    let key = (node_id, ep_id);

    {
        let guard = shared.topology.read();
        if !guard.by_key.contains_key(&key) {
            let on_node = guard.by_key.keys().filter(|(n, _)| *n == node_id).count();
            if on_node >= shared.config.max_endpoints_per_node {
                warn!(
                    node = %node_id,
                    endpoint = ep_id.get(),
                    cap = shared.config.max_endpoints_per_node,
                    "skipping Matter endpoint beyond max_endpoints_per_node"
                );
                return Ok(());
            }
            if guard.by_key.len() >= shared.config.max_things {
                warn!(
                    path = %path,
                    cap = shared.config.max_things,
                    "skipping Matter endpoint beyond max_things"
                );
                return Ok(());
            }
        }
    }

    let handle = rt.mount_thing(&path, spec.emitted.clone(), spec.accepted.clone())?;
    let mut guard = shared.topology.write();
    guard.by_key.insert(
        key,
        MountedEndpoint {
            handle,
            projection: spec,
        },
    );
    guard.key_by_path.insert(path, key);
    Ok(())
}

fn emit_endpoint_fact(
    shared: &NativeShared,
    node_id: NodeId,
    ep_id: EndpointId,
    schema: SchemaName,
    payload: Value,
) {
    let handle = {
        let guard = shared.topology.read();
        guard
            .by_key
            .get(&(node_id, ep_id))
            .map(|m| m.handle.clone())
    };
    let Some(handle) = handle else {
        return;
    };
    if let Err(err) = handle.emit(schema.clone(), payload) {
        if is_critical_schema(&schema) {
            debug!(
                node = %node_id,
                endpoint = ep_id.get(),
                schema = %schema,
                error = %err,
                "Critical Matter Fact held pending operator grant pin"
            );
        } else {
            warn!(
                node = %node_id,
                endpoint = ep_id.get(),
                schema = %schema,
                error = %err,
                "could not report Matter state"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_route_tracks_exact_destinations_and_only_changes_on_loss_or_recovery() {
        use std::io::ErrorKind;
        let mut blocked = HashSet::new();
        let peer = LocalPeerAddr::parse_str("[fd12:3456:7890:ab::42]:5566").unwrap();
        let to = peer.to_peer_address().unwrap();
        assert_eq!(peer.route_prefix(), "fd12:3456:7890:ab::/64");
        assert_eq!(route_change(&mut blocked, &to, Err(ErrorKind::HostUnreachable.into())).unwrap(), Some(false));
        assert_eq!(route_change(&mut blocked, &to, Err(ErrorKind::NetworkUnreachable.into())).unwrap(), None);
        assert!(route_change(&mut blocked, &to, Err(ErrorKind::Interrupted.into())).is_err());
        assert!(blocked.contains(&to));
        assert!(!blocked.contains(&PeerAddress::new("[fd12:3456:7890:ab::42]:5540").unwrap()));
        assert_eq!(route_change(&mut blocked, &to, Ok(1)).unwrap(), Some(true));
        assert!(blocked.is_empty());
        assert_eq!(route_change(&mut blocked, &to, Ok(1)).unwrap(), None);
        assert_eq!(LocalPeerAddr::parse_str("[::ffff:192.168.1.2]:5540").unwrap().route_prefix(), "192.168.1.2/32");
    }

    #[tokio::test(start_paused = true)]
    async fn hostless_commission_retries_scoped_addresses_and_stops_on_refusal() {
        use wrath_adapter_discovery::mdns::{encode_mdns_response, MdnsAnswers, MdnsServiceRecord};
        let record = MdnsServiceRecord {
            service_type: "_matterc._udp.local".into(),
            instance_name: "lamp._matterc._udp.local".into(),
            host: Some("lamp.local".into()),
            port: Some(5555),
            txt: [("D".into(), "3841".into()), ("CM".into(), "2".into())].into(),
            addresses: ["8.8.8.8", "169.254.169.254", "fe80::2", "fd00::1"].map(String::from).into(),
            ttl_secs: 120,
        };
        let mut answers = MdnsAnswers::default();
        answers.ingest(&encode_mdns_response(&record)).unwrap();
        let records = answers.services();
        let config = NativeMatterConfig::new("/matter", PaaTrustStore::new())
            .with_clock(Arc::new(FixedUnixClock::new(UnixTime::MATTER_EPOCH)));
        let adapter = NativeMatterAdapter::new(config, Arc::new(VaultStore::in_memory())).unwrap();
        let handle = adapter.handle();
        let (tx, mut rx) = mpsc::channel(1);
        *handle.shared.runtime.write() = ShellRuntime::Running(ShellEndpoint {
            local_addr: "[::1]:5540".parse().unwrap(),
            action_tx: tx,
        });
        // The controller may still persist a successful commission after the shell times out.
        let body = serde_json::from_value(serde_json::json!({"code":"34970112332"})).unwrap();
        let mut request = std::pin::pin!(handle_commission(handle.clone(), body, async |_| {
            Ok(vec![(7, records[0].clone())])
        }));
        assert!(futures_util::poll!(&mut request).is_pending());
        let ShellAction::Commission { reply, .. } = rx.try_recv().unwrap() else { panic!() };
        tokio::time::advance(handle.shared.config.commission_timeout).await;
        let result = futures_util::poll!(&mut request);
        assert!(reply.send(Ok(ControllerReply::Commissioned { node: NodeId::new(1).unwrap() })).is_err());
        assert!(rx.try_recv().is_err(), "a second attempt overlaps the first");
        assert!(matches!(result, std::task::Poll::Ready(Err(SdkError::Timeout(_)))));

        for refused in [false, true] {
            let body = serde_json::from_value(serde_json::json!({
                "code": "34970112332", "name": " Lamp ", "port": 5541
            })).unwrap();
            let request = handle_commission(handle.clone(), body, async |_| {
                Ok(vec![(7, records[0].clone()), (9, records[0].clone())])
            });
            let controller = async {
                for (i, target) in ["[fd00::1]:5541", "[fe80::2%7]:5541", "[fe80::2%9]:5541"].iter().enumerate() {
                    let Some(ShellAction::Commission { address, label, reply, .. }) = rx.recv().await else {
                        panic!("expected commission")
                    };
                    assert_eq!(label.as_deref(), Some("Lamp"));
                    let peer = address.to_peer_address().unwrap();
                    let wire = LocalPeerAddr::parse_str(peer.as_str()).unwrap().wire_target(true).unwrap();
                    assert_eq!(wire, target.parse().unwrap());
                    if refused {
                        reply.send(Err(ControllerError::AttestationNonce.into())).unwrap();
                        break;
                    }
                    if i == 2 {
                        reply.send(Ok(ControllerReply::Commissioned { node: NodeId::new(2).unwrap() })).unwrap();
                    } else {
                        reply.send(Err(ControllerError::Timeout.into())).unwrap();
                    }
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
                tokio::join!(request, controller)
            }).await.unwrap();
            if refused {
                assert!(result.unwrap_err().to_string().contains("nonce"));
            } else {
                let HandlerResponse::Json(response) = result.unwrap() else { panic!() };
                assert_eq!(response["address"], "[fe80::2%9]:5541");
            }
        }
    }

    #[test]
    fn local_peer_addr_accepts_private_loopback_and_link_local_and_normalizes_v4_mapped() {
        let allowed = [
            "127.0.0.1:5540",
            "10.0.0.42:5540",
            "172.16.5.10:5540",
            "192.168.1.25:5540",
            "169.254.12.34:5540",
            "[::1]:5540",
            "[fe80::1%7]:5540",
            "[fd00:1234::1]:5540",
            "[fc00::5]:5540",
        ];
        for raw in allowed {
            let addr: SocketAddr = raw.parse().unwrap();
            let parsed = LocalPeerAddr::parse(addr).expect(raw);
            assert_eq!(parsed.socket_addr(), addr);
            let peer = parsed.to_peer_address().unwrap();
            let outbound = LocalPeerAddr::parse_str(peer.as_str()).unwrap();
            assert_eq!(outbound.wire_target(addr.is_ipv6()).unwrap(), addr);
        }

        // IPv4-mapped IPv6 loopback normalizes to plain IPv4 so PeerAddress matches both ways.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:5540".parse().unwrap();
        let parsed = LocalPeerAddr::parse(mapped).unwrap();
        assert_eq!(parsed.socket_addr(), "127.0.0.1:5540".parse().unwrap());
        assert_eq!(
            parsed.wire_target(true).unwrap(),
            "[::ffff:127.0.0.1]:5540".parse().unwrap()
        );
        assert_eq!(
            parsed.wire_target(false).unwrap(),
            "127.0.0.1:5540".parse().unwrap()
        );
    }

    #[test]
    fn local_peer_addr_rejects_public_metadata_multicast_unspecified_and_port_zero() {
        let rejected = [
            "8.8.8.8:5540",
            "1.1.1.1:5540",
            "169.254.169.254:5540",
            "169.254.170.2:5540",
            "169.254.170.23:5540",
            "[fd00:ec2::254]:5540",
            "[2001:4860:4860::8888]:5540",
            "[::ffff:8.8.8.8]:5540",
            "[::ffff:169.254.169.254]:5540",
            "[64:ff9b::808:808]:5540",
            "[2002:0808:0808::1]:5540",
            "224.0.0.251:5353",
            "[ff02::1]:5540",
            "[fe80::1]:5540",
            "255.255.255.255:5540",
            "0.0.0.0:5540",
            "[::]:5540",
            "127.0.0.1:0",
            "[::1]:0",
        ];
        for raw in rejected {
            let addr: SocketAddr = raw.parse().unwrap();
            let err = LocalPeerAddr::parse(addr).unwrap_err();
            assert!(
                matches!(err, NativeMatterError::NonLocalAddress(_)),
                "expected NonLocalAddress for {raw}, got {err:?}"
            );
        }
    }
}
