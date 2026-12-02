//! Clean-room Lutron Caseta LEAP **LAP** pairing over TLS (port 8083).
//!
//! A Smart Bridge leaves the factory with no LEAP client credentials. Pairing is a strictly
//! local, physical-presence ceremony:
//!
//! 1. The operator puts the bridge into pairing mode (button press on the bridge).
//! 2. The Adapter dials the LAP endpoint on TCP 8083 with TLS pinned to the bridge's own CA.
//! 3. The bridge announces a `PhysicalAccess` permission grant in a status frame.
//! 4. The Adapter sends a PKCS#10 certificate signing request (`CreateRequest` on `/pair`).
//! 5. The bridge answers with a signed client certificate plus its root CA certificate.
//!
//! The resulting [`LutronPairingBundle`] holds exactly the three PEMs the LEAP port 8081
//! mutual-TLS adapter needs ([`LutronPairingBundle::to_leap_tls_config`]). Everything here is
//! modelled from the observable protocol shape (newline-delimited LEAP JSON over TLS); the
//! public protocol reference is cited below.
//!
//! # Safety properties
//!
//! - LAP pairing refuses public and cloud-metadata hosts: the bridge is a device on the local
//!   network, so dialing is gated by [`totem_adapter_sdk::EgressPolicy::local_only`] both as a
//!   pre-check and on the TLS dial itself, where the resolved address is validated.
//! - TLS verification is never disabled; the configured CA bundle is the only trust anchor.
//! - Every read is bounded by `max_line_bytes` and the whole ceremony is bounded by `timeout`.
//! - Private keys are redacted from `Debug` output.
//!
//! # Protocol reference and clean-room statement
//!
//! The LAP wire shape (newline-delimited LEAP JSON, the `PhysicalAccess` permission grant, a
//! `CreateRequest` carrying a PKCS#10 CSR on `/pair`, and a `SigningResult` reply holding the
//! issued certificate plus the bridge root CA) is documented by the publicly reverse-engineered
//! Lutron Caseta LAP reference in `pylutron-caseta`'s `pairing.py`:
//! <https://github.com/gurumitts/pylutron-caseta/blob/master/src/pylutron_caseta/pairing.py>.
//!
//! This module is an **independent clean-room Rust implementation**. No third-party source was
//! copied, translated or adapted (see `AGENTS.md` rule 3 and `RULES.md` rule 11); only the
//! externally observable protocol behaviour is re-implemented from scratch on top of `tokio`,
//! `rustls` and `rcgen`.

use std::fmt;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, BufReader};
use tokio::sync::watch;
use totem_adapter_sdk::tcp_json::{
    read_capped_line, write_json_line, StreamConnector, TlsConnector, TlsConnectorConfig,
};
use totem_adapter_sdk::{EgressPolicy, SdkError, SdkResult};
use uuid::Uuid;

use crate::adapter::{leap_tls_config, LutronConfig};

/// TCP port of the Lutron LAP (pairing) endpoint.
pub const DEFAULT_LAP_PORT: u16 = 8083;

/// Overall budget for a full pairing ceremony, including the wait for the button press.
pub const DEFAULT_LAP_PAIRING_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum accepted byte length of a single newline-delimited LAP JSON frame (256 KiB).
pub const MAX_LAP_LINE_BYTES: usize = 256 * 1024;

/// Ceiling for a caller-configured `max_line_bytes` (1 MiB): a larger frame cap only widens the
/// memory a hostile bridge can force the Adapter to buffer, so it is rejected outright.
pub const MAX_LAP_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Maximum accepted byte length of a PEM document returned by the bridge (64 KiB).
pub const MAX_LAP_PEM_BYTES: usize = 64 * 1024;

/// LAP resource that accepts the pairing CSR.
pub const LAP_PAIR_URL: &str = "/pair";

/// `ClientTag` used to correlate the pairing `CreateRequest` with its response.
pub const LAP_PAIR_CLIENT_TAG: &str = "lap-pair-1";

/// Permission the bridge grants once its pairing button has been pressed.
pub const LAP_PHYSICAL_ACCESS_PERMISSION: &str = "PhysicalAccess";

/// Local-state error code for rejected or unusable pairing exchanges.
const LAP_PAIRING_REJECTED: &str = "lap_pairing_rejected";

/// Local-state error code for an invalid [`LapPairingConfig`].
const INVALID_LAP_CONFIG: &str = "invalid_lap_pairing_config";

/// Longest `Body.Message` echoed into a `lap_pairing_rejected` error, in characters.
const MAX_LAP_MESSAGE_CHARS: usize = 256;

/// Private / local IPv4 blocks a LAP pairing CIDR must fit inside: RFC1918 (`10/8`,
/// `172.16/12`, `192.168/16`) plus loopback (`127/8`).
const LAP_ALLOWED_V4_BLOCKS: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
];

/// Private / local IPv6 blocks a LAP pairing CIDR must fit inside: loopback (`::1/128`) plus
/// unique-local (`fc00::/7`).
const LAP_ALLOWED_V6_BLOCKS: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// Configuration for [`LapPairingConfig`]-driven LAP pairing.
#[derive(Debug, Clone)]
pub struct LapPairingConfig {
    /// Human-readable name the bridge shows for this Adapter's credential.
    pub display_name: String,
    /// Stable device identifier sent to the bridge as `DeviceUID`.
    pub device_uid: String,
    /// Overall pairing budget (connect, button press, CSR exchange).
    pub timeout: Duration,
    /// Maximum accepted byte length of a single LAP frame.
    pub max_line_bytes: usize,
}

impl Default for LapPairingConfig {
    fn default() -> Self {
        Self {
            display_name: "totem".to_string(),
            device_uid: Uuid::now_v7().to_string(),
            timeout: DEFAULT_LAP_PAIRING_TIMEOUT,
            max_line_bytes: MAX_LAP_LINE_BYTES,
        }
    }
}

impl LapPairingConfig {
    /// Starts from defaults: display name `totem`, a fresh UUIDv7 `device_uid`, 60s budget.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the display name shown on the bridge for this credential.
    pub fn with_display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = display_name.into();
        self
    }

    /// Sets the `DeviceUID` sent with the pairing request.
    pub fn with_device_uid(mut self, device_uid: impl Into<String>) -> Self {
        self.device_uid = device_uid.into();
        self
    }

    /// Sets the overall pairing budget.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the maximum accepted byte length of a single LAP frame.
    pub fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Self {
        self.max_line_bytes = max_line_bytes;
        self
    }

    /// Rejects values the bridge would refuse or that would weaken framing bounds.
    pub fn validate(&self) -> SdkResult<()> {
        validate_printable_ascii("display_name", &self.display_name, 64)?;
        validate_printable_ascii("device_uid", &self.device_uid, 128)?;
        if self.timeout.is_zero() {
            return Err(SdkError::handler(
                INVALID_LAP_CONFIG,
                "timeout must be greater than zero",
            ));
        }
        if self.max_line_bytes < 1024 {
            let max_line_bytes = self.max_line_bytes;
            return Err(SdkError::handler(
                INVALID_LAP_CONFIG,
                format!("max_line_bytes must be at least 1024 bytes, got {max_line_bytes}"),
            ));
        }
        if self.max_line_bytes > MAX_LAP_MAX_LINE_BYTES {
            let max_line_bytes = self.max_line_bytes;
            return Err(SdkError::handler(
                INVALID_LAP_CONFIG,
                format!(
                    "max_line_bytes must be at most {MAX_LAP_MAX_LINE_BYTES} bytes (1 MiB), \
                     got {max_line_bytes}"
                ),
            ));
        }
        Ok(())
    }
}

fn validate_printable_ascii(field: &str, value: &str, max_len: usize) -> SdkResult<()> {
    if value.is_empty() {
        return Err(SdkError::handler(
            INVALID_LAP_CONFIG,
            format!("{field} must not be empty"),
        ));
    }
    if value.len() > max_len {
        return Err(SdkError::handler(
            INVALID_LAP_CONFIG,
            format!(
                "{field} must be at most {max_len} bytes, got {}",
                value.len()
            ),
        ));
    }
    if !value.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err(SdkError::handler(
            INVALID_LAP_CONFIG,
            format!("{field} must contain only printable ASCII characters"),
        ));
    }
    Ok(())
}

/// Bridge root CA, signed client certificate, and client private key, all PEM encoded.
///
/// `Debug` deliberately redacts [`LutronPairingBundle::client_key_pem`]; hand the bundle to the
/// Adapter's secret storage rather than logging it.
#[derive(Clone, PartialEq, Eq)]
pub struct LutronPairingBundle {
    /// Root CA certificate the bridge signs with; pins LEAP TLS verification.
    pub bridge_ca_pem: Vec<u8>,
    /// Client certificate the bridge issued for this Adapter.
    pub client_cert_pem: Vec<u8>,
    /// Client private key matching `client_cert_pem` (never printed).
    pub client_key_pem: Vec<u8>,
}

impl fmt::Debug for LutronPairingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LutronPairingBundle")
            .field(
                "bridge_ca_pem",
                &format_args!("<{} bytes PEM>", self.bridge_ca_pem.len()),
            )
            .field(
                "client_cert_pem",
                &format_args!("<{} bytes PEM>", self.client_cert_pem.len()),
            )
            .field("client_key_pem", &"[REDACTED]")
            .finish()
    }
}

impl LutronPairingBundle {
    /// Builds the port 8081 LEAP mutual-TLS config for this bundle.
    pub fn to_leap_tls_config(
        &self,
        host: impl AsRef<str>,
        server_name: impl Into<String>,
    ) -> TlsConnectorConfig {
        leap_tls_config(
            host,
            server_name,
            self.bridge_ca_pem.clone(),
            self.client_cert_pem.clone(),
            self.client_key_pem.clone(),
        )
    }

    /// Same as [`Self::to_leap_tls_config`] but against an explicit port (tests, tunnels).
    pub fn to_leap_tls_config_with_port(
        &self,
        host: impl AsRef<str>,
        port: u16,
        server_name: impl Into<String>,
    ) -> TlsConnectorConfig {
        let addr = format!("{}:{port}", host.as_ref());
        TlsConnectorConfig::new(addr, server_name)
            .pin_only_custom_ca(self.bridge_ca_pem.clone())
            .with_client_auth_pem(self.client_cert_pem.clone(), self.client_key_pem.clone())
    }

    /// Builds and validates a [`TlsConnector`] from this bundle without dialing.
    pub fn validate_leap_tls(
        &self,
        host: impl AsRef<str>,
        server_name: impl Into<String>,
    ) -> SdkResult<TlsConnector> {
        TlsConnector::new(self.to_leap_tls_config(host, server_name))
    }
}

/// Builds the port 8083 LAP TLS config, pinned strictly to `lap_ca_pem`.
///
/// `use_webpki_roots` stays `false`: the only trust anchor is the CA the caller pins, so bridge
/// impersonation by a public CA is impossible and TLS verification is never disabled.
///
/// `lap_client_cert_pem` / `lap_client_key_pem` are optional; supply both or neither. A lone half
/// is carried through so that [`TlsConnector::new`] fails loudly instead of silently falling back
/// to unauthenticated TLS.
pub fn lap_tls_config(
    host: impl AsRef<str>,
    server_name: impl Into<String>,
    lap_ca_pem: impl Into<Vec<u8>>,
    lap_client_cert_pem: Option<Vec<u8>>,
    lap_client_key_pem: Option<Vec<u8>>,
) -> TlsConnectorConfig {
    let addr = format!("{}:{DEFAULT_LAP_PORT}", host.as_ref());
    let mut config = TlsConnectorConfig::new(addr, server_name).pin_only_custom_ca(lap_ca_pem);
    config.client_cert_pem = lap_client_cert_pem;
    config.client_key_pem = lap_client_key_pem;
    config
}

/// Pairs with a bridge listening on `host` at the LAP port, refusing non-local hosts.
///
/// Every CIDR in `allowed_cidrs` must be strictly private/local (RFC1918, loopback, or ULA); a
/// wildcard such as `0.0.0.0/0`, `::/0`, or any public range is rejected before a socket is
/// touched. An empty `allowed_cidrs` falls back to [`LutronConfig::default`]'s private/loopback
/// CIDRs.
///
/// The resulting [`EgressPolicy`] is attached to the LAP TLS config, so [`TlsConnector::connect`]
/// resolves the host exactly once, validates every resolved address against the policy and dials
/// the already-validated [`std::net::SocketAddr`]. No second lookup can swap in a public address,
/// which eliminates the DNS-rebinding TOCTOU between the pre-check and the dial.
///
/// The operator must press the bridge's pairing button while this runs.
pub async fn pair_lutron_bridge(
    host: impl AsRef<str>,
    server_name: impl Into<String>,
    lap_ca_pem: impl Into<Vec<u8>>,
    lap_client_auth: Option<(Vec<u8>, Vec<u8>)>,
    allowed_cidrs: &[String],
    config: LapPairingConfig,
) -> SdkResult<LutronPairingBundle> {
    config.validate()?;
    let policy = lap_egress_policy(allowed_cidrs)?;
    let host = host.as_ref();
    guard_local_lap_host(host, &policy).await?;

    let (cert_pem, key_pem) = match lap_client_auth {
        Some((cert, key)) => (Some(cert), Some(key)),
        None => (None, None),
    };
    let connector = TlsConnector::new(
        lap_tls_config(host, server_name, lap_ca_pem, cert_pem, key_pem)
            .with_egress_policy(policy),
    )?;
    pair_lutron_bridge_with_connector(&connector, config).await
}

/// Builds the local-only egress policy for LAP pairing after validating every CIDR.
fn lap_egress_policy(allowed_cidrs: &[String]) -> SdkResult<EgressPolicy> {
    let cidrs = if allowed_cidrs.is_empty() {
        LutronConfig::default().egress_cidrs
    } else {
        allowed_cidrs.to_vec()
    };
    validate_private_cidrs(&cidrs)?;
    Ok(EgressPolicy::local_only(cidrs))
}

/// Rejects any CIDR that is not strictly private/local.
fn validate_private_cidrs(cidrs: &[String]) -> SdkResult<()> {
    if cidrs.is_empty() {
        return Err(SdkError::handler(
            INVALID_LAP_CONFIG,
            "LAP pairing requires at least one private/local egress CIDR",
        ));
    }
    for cidr in cidrs {
        let (addr, prefix) = parse_cidr(cidr)?;
        if !cidr_is_private_local(addr, prefix) {
            return Err(SdkError::EgressDenied(format!(
                "LAP pairing CIDR '{cidr}' is not strictly private/local; only RFC1918, IPv4 \
                 loopback, ::1/128 and ULA fc00::/7 ranges are allowed"
            )));
        }
    }
    Ok(())
}

/// Parses `addr/prefix` strictly, rejecting missing prefixes and out-of-range prefix lengths.
fn parse_cidr(cidr: &str) -> SdkResult<(IpAddr, u8)> {
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| invalid_lap_cidr(cidr))?;
    let addr: IpAddr = addr
        .trim()
        .parse()
        .map_err(|_| invalid_lap_cidr(cidr))?;
    let prefix: u8 = prefix
        .trim()
        .parse()
        .map_err(|_| invalid_lap_cidr(cidr))?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(invalid_lap_cidr(cidr));
    }
    Ok((addr, prefix))
}

fn invalid_lap_cidr(cidr: &str) -> SdkError {
    SdkError::handler(
        INVALID_LAP_CONFIG,
        format!("LAP pairing CIDR '{cidr}' is not a valid '<ip>/<prefix>' network"),
    )
}

/// True when the whole `addr/prefix` network sits inside one allowed private/local block.
fn cidr_is_private_local(addr: IpAddr, prefix: u8) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let network = u32::from(v4) & prefix_mask_v4(prefix);
            LAP_ALLOWED_V4_BLOCKS.iter().any(|&(block, block_prefix)| {
                prefix >= block_prefix
                    && network & prefix_mask_v4(block_prefix)
                        == u32::from(block) & prefix_mask_v4(block_prefix)
            })
        }
        IpAddr::V6(v6) => {
            let network = u128::from(v6) & prefix_mask_v6(prefix);
            LAP_ALLOWED_V6_BLOCKS.iter().any(|&(block, block_prefix)| {
                prefix >= block_prefix
                    && network & prefix_mask_v6(block_prefix)
                        == u128::from(block) & prefix_mask_v6(block_prefix)
            })
        }
    }
}

fn prefix_mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn prefix_mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

/// SSRF pre-check: the LAP endpoint must resolve only to private/loopback addresses.
///
/// This is a fast fail before any TLS material is built. Enforcement does not depend on it: the
/// same [`EgressPolicy`] is attached to the TLS config, so the dial itself re-validates.
async fn guard_local_lap_host(host: &str, policy: &EgressPolicy) -> SdkResult<()> {
    let probe = format!("https://{host}:{DEFAULT_LAP_PORT}");
    policy.validate_url(&probe).await?;
    Ok(())
}

/// Runs the pairing ceremony over any [`StreamConnector`] (TLS, TCP, or in-memory duplex).
pub async fn pair_lutron_bridge_with_connector<C: StreamConnector>(
    connector: &C,
    config: LapPairingConfig,
) -> SdkResult<LutronPairingBundle> {
    // Kept alive for the whole call so shutdown never reads as dropped.
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
    pair_lutron_bridge_with_connector_with_shutdown(connector, config, &mut shutdown_rx).await
}

/// [`pair_lutron_bridge_with_connector`] with an external shutdown signal.
///
/// The ceremony aborts with [`SdkError::Disconnected`] when `shutdown` flips to `true`, which lets
/// an Adapter stop waiting for a button press during teardown.
pub async fn pair_lutron_bridge_with_connector_with_shutdown<C: StreamConnector>(
    connector: &C,
    config: LapPairingConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> SdkResult<LutronPairingBundle> {
    config.validate()?;
    let timeout = config.timeout;
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            SdkError::Timeout(format!(
                "LAP pairing timeout {timeout:?} overflows the monotonic clock"
            ))
        })?;

    // Fail fast on local crypto problems before touching the network.
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
        SdkError::Tls(format!("failed to generate the LAP client key pair: {err}"))
    })?;
    let csr_pem = build_csr_pem(&key_pair, &config)?;

    let session = pairing_session(connector, &config, &key_pair, &csr_pem, shutdown);
    match tokio::time::timeout_at(deadline, session).await {
        Ok(result) => result,
        Err(_) => Err(SdkError::Timeout(format!(
            "LAP pairing did not complete within {timeout:?}; make sure the bridge pairing \
             button is pressed while pairing is active"
        ))),
    }
}

fn build_csr_pem(key_pair: &KeyPair, config: &LapPairingConfig) -> SdkResult<String> {
    let mut params = CertificateParams::new(Vec::new())
        .map_err(|err| SdkError::Tls(format!("failed to build LAP CSR parameters: {err}")))?;
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, config.display_name.clone());
    params.distinguished_name = distinguished_name;

    let csr = params.serialize_request(key_pair).map_err(|err| {
        SdkError::Tls(format!(
            "failed to serialize the LAP certificate request: {err}"
        ))
    })?;
    csr.pem().map_err(|err| {
        SdkError::Tls(format!(
            "failed to PEM-encode the LAP certificate request: {err}"
        ))
    })
}

async fn pairing_session<C: StreamConnector>(
    connector: &C,
    config: &LapPairingConfig,
    key_pair: &KeyPair,
    csr_pem: &str,
    shutdown: &mut watch::Receiver<bool>,
) -> SdkResult<LutronPairingBundle> {
    let stream = connector.connect().await?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    wait_for_physical_access(&mut reader, &mut buf, config, shutdown).await?;

    let request = json!({
        "CommuniqueType": "CreateRequest",
        "Header": {
            "Url": LAP_PAIR_URL,
            "ClientTag": LAP_PAIR_CLIENT_TAG,
            "RequestType": "Execute"
        },
        "Body": {
            "CommandType": "CSR",
            "Parameters": {
                "CSR": csr_pem,
                "DisplayName": config.display_name,
                "DeviceUID": config.device_uid
            }
        }
    });
    write_json_line(&mut write_half, &request, config.max_line_bytes).await?;

    let response = read_pairing_response(&mut reader, &mut buf, config, shutdown).await?;
    build_bundle(&response, key_pair)
}

async fn wait_for_physical_access<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    config: &LapPairingConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> SdkResult<()> {
    loop {
        let line = next_frame(reader, buf, config.max_line_bytes, shutdown).await?;
        let Some(frame) = parse_frame(&line) else {
            continue;
        };
        if grants_physical_access(&frame) {
            tracing::debug!("LAP bridge granted PhysicalAccess for pairing");
            return Ok(());
        }
    }
}

async fn read_pairing_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    config: &LapPairingConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> SdkResult<Value> {
    loop {
        let line = next_frame(reader, buf, config.max_line_bytes, shutdown).await?;
        let Some(frame) = parse_frame(&line) else {
            continue;
        };
        if is_pairing_response(&frame) {
            return Ok(frame);
        }
    }
}

/// Reads one bounded line, aborting early if shutdown flips or the bridge hangs up.
async fn next_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_line_bytes: usize,
    shutdown: &mut watch::Receiver<bool>,
) -> SdkResult<String> {
    // Pinned outside the loop: a spurious wakeup must not restart (and thereby truncate) a frame
    // that is already partly buffered, because `read_capped_line` clears `buf` when it starts.
    let read = read_capped_line(reader, buf, max_line_bytes);
    tokio::pin!(read);

    loop {
        if *shutdown.borrow() {
            return Err(pairing_cancelled());
        }
        tokio::select! {
            result = &mut read => {
                return match result? {
                    Some(line) => Ok(line),
                    None => Err(SdkError::Disconnected(
                        "LAP bridge closed the pairing connection".to_string(),
                    )),
                };
            }
            changed = shutdown.changed() => {
                // A sender writing `false` (or a lagging receiver) must not cancel the ceremony:
                // only a closed channel or an actual `true` value stops pairing.
                if changed.is_err() || *shutdown.borrow() {
                    return Err(pairing_cancelled());
                }
            }
        }
    }
}

fn pairing_cancelled() -> SdkError {
    SdkError::Disconnected("LAP pairing cancelled by shutdown".to_string())
}

fn parse_frame(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(value) => Some(value),
        Err(err) => {
            tracing::debug!(error = %err, "ignoring unrecognized LAP frame");
            None
        }
    }
}

/// True when the frame carries the bridge's `PhysicalAccess` permission grant.
fn grants_physical_access(frame: &Value) -> bool {
    let Some(permissions) = frame.pointer("/Body/Status/Permissions") else {
        return false;
    };
    match permissions {
        Value::Array(entries) => entries
            .iter()
            .any(|entry| entry.as_str() == Some(LAP_PHYSICAL_ACCESS_PERMISSION)),
        Value::String(permission) => permission == LAP_PHYSICAL_ACCESS_PERMISSION,
        _ => false,
    }
}

fn is_pairing_response(frame: &Value) -> bool {
    let tag = frame.pointer("/Header/ClientTag").and_then(Value::as_str);
    if tag == Some(LAP_PAIR_CLIENT_TAG) {
        return true;
    }
    let communique_type = frame
        .get("CommuniqueType")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !matches!(communique_type, "CreateResponse" | "ExceptionResponse") {
        return false;
    }
    frame
        .pointer("/Header/Url")
        .and_then(Value::as_str)
        .is_some_and(|url| url == LAP_PAIR_URL)
}

fn build_bundle(response: &Value, key_pair: &KeyPair) -> SdkResult<LutronPairingBundle> {
    let communique_type = response
        .get("CommuniqueType")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if communique_type == "ExceptionResponse" {
        return Err(rejected(format!(
            "LAP bridge rejected the pairing request: {}",
            response_detail(response)
        )));
    }

    if let Some(status) = response
        .pointer("/Header/StatusCode")
        .and_then(Value::as_str)
    {
        let code = status.split_whitespace().next().unwrap_or(status);
        if !code.starts_with('2') {
            return Err(rejected(format!(
                "LAP bridge returned status '{}' for {LAP_PAIR_URL}",
                sanitize_bridge_text(status)
            )));
        }
    }

    let signing_result = response
        .pointer("/Body/SigningResult")
        .ok_or_else(|| rejected("LAP pairing response is missing Body.SigningResult"))?;
    let certificate_pem = signing_result
        .get("Certificate")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            rejected("LAP pairing response is missing Body.SigningResult.Certificate")
        })?;
    let root_pem = signing_result
        .get("RootCertificate")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            rejected("LAP pairing response is missing Body.SigningResult.RootCertificate")
        })?;

    let client_cert_pem = capped_pem("client certificate", certificate_pem)?;
    let bridge_ca_pem = capped_pem("root certificate", root_pem)?;

    validate_pem_certs("bridge root CA", &bridge_ca_pem)?;
    validate_pem_certs("client certificate", &client_cert_pem)?;

    let bundle = LutronPairingBundle {
        bridge_ca_pem,
        client_cert_pem,
        client_key_pem: key_pair.serialize_pem().into_bytes(),
    };

    // Prove the issued material actually builds a usable LEAP mutual-TLS client before
    // handing it back: catches key/cert mismatches here rather than on first LEAP dial.
    TlsConnector::new(bundle.to_leap_tls_config("127.0.0.1", "localhost"))?;
    Ok(bundle)
}

fn rejected(message: impl Into<String>) -> SdkError {
    SdkError::handler(LAP_PAIRING_REJECTED, message)
}

fn response_detail(response: &Value) -> String {
    if let Some(message) = response.pointer("/Body/Message").and_then(Value::as_str) {
        return sanitize_bridge_text(message);
    }
    response
        .pointer("/Header/StatusCode")
        .and_then(Value::as_str)
        .map(sanitize_bridge_text)
        .unwrap_or_else(|| "no status code".to_string())
}

/// Strips control characters from bridge-supplied text (`Body.Message`, `StatusCode`) and caps it
/// at 256 characters.
///
/// A bridge (or anything impersonating one) must not be able to inject terminal escapes, newlines
/// or unbounded text into Adapter error strings and logs.
fn sanitize_bridge_text(message: &str) -> String {
    let truncated = message.chars().count() > MAX_LAP_MESSAGE_CHARS;
    let take = if truncated {
        MAX_LAP_MESSAGE_CHARS - 1
    } else {
        MAX_LAP_MESSAGE_CHARS
    };
    let mut sanitized: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(take)
        .collect();
    if truncated {
        sanitized.push('…');
    }
    sanitized.trim().to_string()
}

fn capped_pem(label: &str, pem: &str) -> SdkResult<Vec<u8>> {
    if pem.trim().is_empty() {
        return Err(SdkError::Protocol(format!(
            "LAP bridge returned an empty {label} PEM"
        )));
    }
    if pem.len() > MAX_LAP_PEM_BYTES {
        return Err(SdkError::PayloadTooLarge {
            limit: MAX_LAP_PEM_BYTES,
            actual: Some(pem.len()),
        });
    }
    Ok(pem.as_bytes().to_vec())
}

fn validate_pem_certs(label: &str, pem: &[u8]) -> SdkResult<()> {
    let mut cursor = Cursor::new(pem);
    let mut certs = 0usize;
    for item in rustls_pemfile::read_all(&mut cursor) {
        let item =
            item.map_err(|err| SdkError::Tls(format!("LAP {label} PEM is invalid: {err}")))?;
        match item {
            rustls_pemfile::Item::X509Certificate(_) => certs += 1,
            other => {
                return Err(SdkError::Tls(format!(
                    "LAP {label} PEM contained a non-certificate block ({}); only \
                     'BEGIN CERTIFICATE' blocks are accepted",
                    pem_item_kind(&other)
                )));
            }
        }
    }
    if certs == 0 {
        return Err(SdkError::Tls(format!(
            "LAP {label} PEM contained zero certificates"
        )));
    }
    Ok(())
}

/// Names a rejected PEM block without copying any of its (possibly secret) bytes into the error.
fn pem_item_kind(item: &rustls_pemfile::Item) -> &'static str {
    match item {
        rustls_pemfile::Item::X509Certificate(_) => "X.509 certificate",
        rustls_pemfile::Item::SubjectPublicKeyInfo(_) => "public key",
        rustls_pemfile::Item::Pkcs1Key(_) => "PKCS#1 private key",
        rustls_pemfile::Item::Pkcs8Key(_) => "PKCS#8 private key",
        rustls_pemfile::Item::Sec1Key(_) => "SEC1 private key",
        rustls_pemfile::Item::Crl(_) => "certificate revocation list",
        rustls_pemfile::Item::Csr(_) => "certificate signing request",
        _ => "unrecognised PEM block",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_validation_accepts_only_strictly_private_ranges() {
        for cidr in [
            "10.0.0.0/8",
            "10.1.2.0/24",
            "172.16.0.0/12",
            "172.31.255.0/24",
            "192.168.1.0/24",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "::1/128",
            "fc00::/7",
            "fd12:3456::/32",
        ] {
            assert!(
                validate_private_cidrs(&[cidr.to_string()]).is_ok(),
                "{cidr} is strictly private and must be accepted"
            );
        }

        for cidr in [
            "0.0.0.0/0",
            "::/0",
            "8.8.8.8/32",
            "172.32.0.0/16",
            "10.0.0.0/7",
            "169.254.1.0/24",
            "fe80::/10",
            "::ffff:10.0.0.0/104",
            "192.168.0.0",
            "10.0.0.0/33",
            "not-a-cidr/8",
        ] {
            assert!(
                validate_private_cidrs(&[cidr.to_string()]).is_err(),
                "{cidr} is not strictly private and must be rejected"
            );
        }

        assert!(validate_private_cidrs(&[]).is_err());
    }

    #[test]
    fn bridge_messages_are_sanitized_and_capped() {
        assert_eq!(
            sanitize_bridge_text("pairing is\nnot\tavailable"),
            "pairing is not available"
        );

        let long = "x".repeat(MAX_LAP_MESSAGE_CHARS + 100);
        let sanitized = sanitize_bridge_text(&long);
        assert!(sanitized.chars().count() <= MAX_LAP_MESSAGE_CHARS);
        assert!(sanitized.ends_with('…'));
    }
}
