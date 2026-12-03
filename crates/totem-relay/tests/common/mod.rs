//! Shared harness for the `totem-relay` end-to-end and security-regression tests.
//!
//! Every test in this directory drives the **real** components against each other:
//!
//! ```text
//!   remote client  ->  relay (hostile stand-in, or the real relay_server)  ->  home hub tunnel
//!                  ->  real totem-server
//! ```
//!
//! Nothing here is a mock of the tunnel, of Noise, of the relay control plane or of the
//! household directory. What *is* faked is the relay in [`start_hostile_relay`], and that is
//! deliberate: proving "a hostile relay learns nothing" requires a relay that is hostile.
//!
//! Everything binds `127.0.0.1:0`. Nothing touches a LAN host or the network.
//!
//! # Why this file allows dead code and unused imports
//!
//! Two test binaries include this module and each uses a different subset of it, so an item that
//! is essential to one binary is unused in the other. The allows are scoped to this file.

#![allow(dead_code)]
#![allow(unused_imports)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use zeroize::Zeroizing;

use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantCheck, GrantDecision,
    GrantEffect, GrantTable, GrantTarget, Origin, Path, PathGlob, PathTree, PrincipalId,
    PrincipalKind, Provenance, Route, RouteFilter, SafetyClass, Schema, SchemaName, SchemaPattern,
    SchemaRegistry, SubscriberClass, Supervisor, ThingId,
};
use totem_relay::client_tunnel::{
    start_local_proxy, ClientTunnel, ClientTunnelConfig, RunningProxy, TunnelHttpRequest,
};
use totem_relay::crypto::{
    sign_hub_challenge, verify_client_ticket, verify_hub_challenge, ClientAdmissionTicket,
    DeviceKeypair, DevicePublicKey, HubKeypair, HubKeyring, NoiseInitiator, NoiseTransport,
    VerifiedHubRegistration,
};
use totem_relay::household::{HouseholdDirectory, HouseholdRole};
use totem_relay::hub_tunnel::{
    connect as connect_hub, DeviceAuthenticator, GrantTableSessionGate,
    HouseholdDeviceAuthenticator, HubTunnelConfig, RunningHubTunnel,
};
use totem_relay::wire::{
    build_relay_url, decode_hub_to_client, encode_client_keepalive, is_relay_control_frame,
    parse_relay_query, websocket_connector, FrameHeader, NoiseHandshakeFrame, RelayControl,
    RelayRole, RelayToClient, RelayToHub, SessionId, KIND_SEALED,
};
use totem_server::ServerAdapter;

/// Timeout applied to every unbounded wait, so a broken expectation fails instead of hanging.
pub const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A short wait used to conclude that nothing more is going to arrive.
pub const SILENCE: Duration = Duration::from_millis(300);

/// Every frame or raw request a recording component handled, in order.
pub type Tap = Arc<Mutex<Vec<Vec<u8>>>>;

/// Returns the offset of `needle` in `haystack`.
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn p(raw: &str) -> Path {
    Path::new(raw).expect("static test path is valid")
}

pub fn pg(raw: &str) -> PathGlob {
    PathGlob::new(raw).expect("static test glob is valid")
}

pub fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).expect("static test principal is valid")
}

pub fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static test schema name is valid")
}

/// Rebuilds a device keypair from its exported key material.
///
/// `DeviceKeypair` is deliberately not `Clone`, so a test that needs the same device in two
/// places has to say so explicitly.
pub fn rebuild_device(device: &DeviceKeypair) -> DeviceKeypair {
    DeviceKeypair::from_key_material(&device.export_key_material())
}

/// Polls `predicate` until it holds or `within` elapses.
pub async fn wait_until<F>(within: Duration, mut predicate: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if predicate() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return predicate();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn wait_for_closed(tunnel: &ClientTunnel, within: Duration) -> bool {
    wait_until(within, || tunnel.is_closed()).await
}

// ---------------------------------------------------------------------------------------
// The home: a real totem-server plus a household directory over the same grant table
// ---------------------------------------------------------------------------------------

/// A real `totem-server` with Things, schemas, a request responder and a household directory
/// compiled against the very same `GrantTable` and `SchemaRegistry` the server enforces.
pub struct TestHome {
    pub supervisor: Arc<Supervisor>,
    pub bus: Arc<EventBus>,
    pub addr: SocketAddr,
    pub table: Arc<GrantTable>,
    pub tree: Arc<PathTree>,
    pub schemas: Arc<SchemaRegistry>,
    pub directory: Arc<HouseholdDirectory>,
    pub admin: PrincipalId,
    pub admin_device: DeviceKeypair,
    /// The adapter that owns every mounted Thing, so the owner-fact rule has a real owner.
    pub owner: PrincipalId,
    pub identity_secret: Zeroizing<[u8; 32]>,
    pub noise_secret: Zeroizing<[u8; 32]>,
    pub key_epoch: u64,
    pub hub_id: String,
    pub hub_public_key: [u8; 32],
    pub hub_noise_pubkey: [u8; 32],
    pub reading: SchemaName,
    pub command: SchemaName,
    pub ack: SchemaName,
    pub motion: SchemaName,
    pub lock: SchemaName,
    pub sensor_alpha: ThingId,
    pub lock_alpha: ThingId,
    pub sensor_beta: ThingId,
}

impl TestHome {
    /// Rebuilds the hub keypair from stored key material.
    ///
    /// `HubKeypair` is deliberately not `Clone`, so a test can never duplicate a signing key by
    /// accident; rebuilding from exported material is the only supported way to hold the same
    /// identity in two places.
    pub fn keypair(&self) -> HubKeypair {
        HubKeypair::from_key_material(&self.identity_secret, &self.noise_secret, self.key_epoch)
    }

    /// A keyring over [`Self::keypair`].
    pub fn keyring(&self) -> HubKeyring {
        HubKeyring::new(self.keypair())
    }

    /// Mints a capability token for `who` scoped to `target`.
    pub fn mint_token(&self, who: &PrincipalId, target: GrantTarget) -> String {
        self.table
            .mint_stream_token(who, target, SchemaPattern::Any, 3_600)
            .expect("mint a capability token")
            .encode_bearer()
            .expect("encode the capability token")
    }

    /// The device authenticator a real hub uses: the household directory plus the grant table.
    pub fn authenticator(&self) -> Arc<dyn DeviceAuthenticator> {
        Arc::new(HouseholdDeviceAuthenticator::new(
            Arc::clone(&self.directory),
            Arc::new(GrantTableSessionGate::new(Arc::clone(&self.table))),
        ))
    }

    /// Issues a relay admission ticket for an enrolled device.
    pub fn ticket_for(&self, device: &DeviceKeypair) -> Result<ClientAdmissionTicket, String> {
        self.directory
            .issue_relay_ticket(&self.keypair(), &device.public_key(), Utc::now())
            .map_err(|err| err.to_string())
    }

    /// Grants `role` to `who` and enrols `device`, panicking on failure.
    ///
    /// This deliberately does **not** opt `who` into remote relay access: every household role
    /// is local-only by default, so a test that wants the relay path has to say so with
    /// [`Self::enrol_remote_ok`].
    pub fn enrol_ok(&self, who: &PrincipalId, role: HouseholdRole, device: &DeviceKeypair) {
        self.directory
            .grant_role(&self.admin, who, role, &[])
            .expect("grant the role");
        self.directory
            .enroll_device(&self.admin, who, &device.public_key(), Utc::now())
            .expect("enrol the device");
    }

    /// [`Self::enrol_ok`] **plus** the Admin's explicit opt-in to remote relay access.
    ///
    /// Remote access is off for every role by default — a hub is LAN-only until its owner says
    /// otherwise — so a test that deliberately exercises the opt-in tunnel has to take that
    /// opt-in explicitly, exactly as a real household admin would.
    pub fn enrol_remote_ok(&self, who: &PrincipalId, role: HouseholdRole, device: &DeviceKeypair) {
        self.enrol_ok(who, role, device);
        self.directory
            .set_remote_allowed(&self.admin, who, true)
            .expect("the admin opts the member in to remote access");
    }

    /// Evaluates one grant decision against the live table, exactly as the bus would.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        who: &PrincipalId,
        action: BusAction,
        thing_id: ThingId,
        at: &Path,
        schema_name: &SchemaName,
        safety: SafetyClass,
    ) -> GrantDecision {
        self.table.evaluate(&GrantCheck {
            principal: who,
            subscriber_class: SubscriberClass::Standard,
            action,
            thing_id,
            path: at,
            schema: schema_name,
            schema_ephemeral: false,
            schema_safety: safety,
            thing_mounted_at: self.tree.mounted_at(thing_id, at),
            provenance: Provenance::from_origin(Origin::Human),
            hop_count: 0,
            now: Utc::now(),
        })
    }

    /// The hub tunnel configuration for `relay_url`, before any per-test tuning.
    ///
    /// `enabled` is `true` because every test in this harness deliberately exercises the
    /// **opt-in** tunnel; the production default is `false`, and a hub that never opted in
    /// dials nothing.
    pub fn hub_config(&self, relay_url: &str) -> HubTunnelConfig {
        HubTunnelConfig {
            enabled: true,
            relay_url: relay_url.to_string(),
            allow_loopback_ws: true,
            tls_root_certs: None,
            local_addr: self.addr.to_string(),
            max_sessions: 4,
            max_streams_per_session: 8,
            handshake_timeout: Duration::from_secs(5),
            first_request_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(5),
            gate_check_interval: Duration::from_millis(100),
            connect_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(1),
        }
    }

    /// The client tunnel configuration for `relay_url`, before any per-test tuning.
    pub fn client_config(
        &self,
        relay_url: &str,
        device: DeviceKeypair,
        ticket: ClientAdmissionTicket,
    ) -> ClientTunnelConfig {
        ClientTunnelConfig {
            relay_url: relay_url.to_string(),
            allow_loopback_ws: true,
            tls_root_certs: None,
            hub_id: self.hub_id.clone(),
            hub_noise_pubkey: self.hub_noise_pubkey,
            device_keypair: device,
            admission_ticket: ticket,
            max_streams: 8,
            max_concurrent_proxy_connections: 8,
            handshake_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(1),
        }
    }

    pub fn shutdown(&self) {
        self.supervisor.shutdown_all();
    }
}

/// Builds the home: a real bus, real schemas, real Things with a real owner, a real
/// `totem-server`, and a household directory over the same table, tree and registry.
pub async fn start_home() -> TestHome {
    let bus = EventBus::new("bus-relay-e2e");

    let reading = schema("reading@1");
    let command = schema("unit.cmd@1");
    let ack = schema("unit.ack@1");
    let motion = schema("motion@1");
    let lock = schema("lock@1");

    // `lock@1` plus three schemas a word-list would never have caught: an alarm, a valve and a
    // relay switch that drives a garage opener. All four are `Critical`.
    for (name, safety, retained) in [
        (reading.clone(), SafetyClass::Standard, true),
        (command.clone(), SafetyClass::Standard, false),
        (ack.clone(), SafetyClass::Standard, false),
        (motion.clone(), SafetyClass::Standard, true),
        (lock.clone(), SafetyClass::Critical, true),
        (schema("alarm.arm@1"), SafetyClass::Critical, false),
        (schema("valve.control@1"), SafetyClass::Critical, false),
        (
            schema("relay.garage_opener@1"),
            SafetyClass::Critical,
            false,
        ),
    ] {
        bus.schemas()
            .register(
                Schema::new(name, json!({}))
                    .with_retained(retained)
                    .with_safety(safety),
            )
            .expect("register a schema");
    }

    let table = Arc::clone(bus.grants());
    let tree = Arc::clone(bus.paths());
    let schemas = Arc::clone(bus.schemas());

    // The owning adapter: it emits facts on its own Things and answers `unit.cmd@1` requests.
    let owner = principal("/adapters/unit-owner");
    table.register_principal(
        owner.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    for action in [BusAction::Receive, BusAction::Emit, BusAction::Request] {
        table
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("grant the responder");
    }

    let sensor_alpha = tree
        .register_owned(
            p("/zones/alpha/sensor-1"),
            vec![reading.clone(), motion.clone()],
            vec![command.clone()],
            owner.clone(),
        )
        .expect("register /zones/alpha/sensor-1");
    let lock_alpha = tree
        .register_owned(
            p("/zones/alpha/lock-1"),
            vec![lock.clone()],
            vec![command.clone()],
            owner.clone(),
        )
        .expect("register /zones/alpha/lock-1");
    let sensor_beta = tree
        .register_owned(
            p("/zones/beta/sensor-1"),
            vec![reading.clone()],
            vec![command.clone()],
            owner.clone(),
        )
        .expect("register /zones/beta/sensor-1");

    // A `Critical` schema on a Thing mounted after a path-glob grant was created always
    // downgrades to `Ask`, so the owner needs an id-pinned grant to publish the authentic lock
    // state at all. This mirrors what a real adapter manifest does for its own privileged
    // surface.
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        table
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::Thing(lock_alpha),
                SchemaPattern::Exact(lock.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("pin the owner's own lock grant");
    }

    // `Ask` decisions fail closed as `Deny(PolicyUnavailable)` unless a policy adapter is
    // active. A hub running the policy adapter has one, so the household tests see the real
    // `Ask` semantics rather than a masked denial.
    table.set_policy_active(true);

    let subscription = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(command.clone()),
        ),
        DeliveryClass::Latest { capacity: 32 },
    ));
    let responder_bus = Arc::clone(&bus);
    let responder_ack = ack.clone();
    let responder_owner = owner.clone();
    tokio::spawn(async move {
        while let Some(delivery) = subscription.recv().await {
            let reply = Event::response_to(
                &delivery.event,
                responder_ack.clone(),
                json!({ "applied": delivery.event.payload["mode"] }),
                responder_owner.clone(),
                Origin::Adapter,
            );
            let _ = responder_bus.emit(reply);
        }
    });

    // The authentic retained values, published by the Thing's owner.
    bus.emit(Event::fact(
        sensor_alpha,
        p("/zones/alpha/sensor-1"),
        reading.clone(),
        json!({ "v": 1 }),
        owner.clone(),
        Origin::Adapter,
    ))
    .expect("the owner publishes the authentic reading");
    bus.emit(Event::fact(
        sensor_alpha,
        p("/zones/alpha/sensor-1"),
        motion.clone(),
        json!({ "motion": false }),
        owner.clone(),
        Origin::Adapter,
    ))
    .expect("the owner publishes the authentic motion state");
    bus.emit(Event::fact(
        lock_alpha,
        p("/zones/alpha/lock-1"),
        lock.clone(),
        json!({ "locked": true }),
        owner.clone(),
        Origin::Adapter,
    ))
    .expect("the owner publishes the authentic lock state");

    // The real HTTP + SSE API surface, bound to a loopback port.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind totem-server");
    let addr = listener.local_addr().expect("totem-server addr");
    let server = Arc::new(ServerAdapter::with_listener(listener).expect("server adapter"));
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor
        .start_root_adapter(server)
        .expect("start the server adapter");
    tokio::task::yield_now().await;

    let keypair = HubKeypair::generate().expect("hub keypair");
    let identity_secret = keypair.export_identity_key_material();
    let noise_secret = keypair.export_noise_key_material();
    let key_epoch = keypair.key_epoch();
    let hub_public_key = keypair.ed25519_public_key();
    let hub_noise_pubkey = keypair.x25519_public_key();
    let hub_id = keypair.hub_id().to_string();

    let directory = Arc::new(HouseholdDirectory::with_schemas(
        Arc::clone(&table),
        Arc::clone(&tree),
        Arc::clone(&schemas),
        hub_public_key,
    ));
    let admin = principal("/people/household-admin");
    let admin_device = DeviceKeypair::generate().expect("admin device key");
    directory
        .bootstrap_admin_with_device(&admin, &admin_device.public_key(), Utc::now())
        .expect("bootstrap the household admin and their device");

    TestHome {
        supervisor,
        bus,
        addr,
        table,
        tree,
        schemas,
        directory,
        admin,
        admin_device,
        owner,
        identity_secret,
        noise_secret,
        key_epoch,
        hub_id,
        hub_public_key,
        hub_noise_pubkey,
        reading,
        command,
        ack,
        motion,
        lock,
        sensor_alpha,
        lock_alpha,
        sensor_beta,
    }
}

/// Starts the home hub tunnel against `relay_url`, gated by the household directory.
pub async fn start_hub(home: &TestHome, relay_url: &str) -> RunningHubTunnel {
    start_hub_with(home, relay_url, |_| {}).await
}

/// [`start_hub`] with a chance to tune the configuration first.
pub async fn start_hub_with<F>(home: &TestHome, relay_url: &str, tune: F) -> RunningHubTunnel
where
    F: FnOnce(&mut HubTunnelConfig),
{
    let mut config = home.hub_config(relay_url);
    tune(&mut config);
    connect_hub(config, home.keyring(), home.authenticator())
        .await
        .expect("connect the hub tunnel")
}

/// Connects a remote client and exposes a loopback proxy.
pub async fn start_client(
    home: &TestHome,
    relay_url: &str,
    device: DeviceKeypair,
    ticket: ClientAdmissionTicket,
) -> (Arc<ClientTunnel>, RunningProxy) {
    start_client_with(home, relay_url, device, ticket, |_| {}).await
}

/// [`start_client`] with a chance to tune the configuration first.
pub async fn start_client_with<F>(
    home: &TestHome,
    relay_url: &str,
    device: DeviceKeypair,
    ticket: ClientAdmissionTicket,
    tune: F,
) -> (Arc<ClientTunnel>, RunningProxy)
where
    F: FnOnce(&mut ClientTunnelConfig),
{
    let mut config = home.client_config(relay_url, device, ticket);
    tune(&mut config);
    let tunnel = ClientTunnel::connect(config)
        .await
        .expect("connect the client tunnel");
    let proxy = start_local_proxy(
        "127.0.0.1:0".parse().expect("loopback addr"),
        Arc::clone(&tunnel),
    )
    .await
    .expect("start the local proxy");
    (tunnel, proxy)
}

// ---------------------------------------------------------------------------------------
// A raw relay client, for tests that must do the handshake by hand
// ---------------------------------------------------------------------------------------

/// A client that speaks the relay protocol directly, so a test can stop half-way through a
/// handshake, present nothing at all, or pin a key the relay did not name.
pub struct RawClient {
    pub ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl RawClient {
    /// Dials `relay_url` as a client.
    pub async fn connect(
        relay_url: &str,
        allow_loopback_ws: bool,
        roots: Option<Arc<rustls::RootCertStore>>,
    ) -> Result<Self, totem_relay::RelayError> {
        let url = build_relay_url(relay_url, RelayRole::Client, allow_loopback_ws)?;
        let connector = websocket_connector(
            relay_url,
            allow_loopback_ws,
            roots.unwrap_or_else(|| Arc::new(rustls::RootCertStore::empty())),
        )?;
        let (ws, _response) = tokio_tungstenite::connect_async_tls_with_config(
            url.as_str(),
            None,
            false,
            Some(connector),
        )
        .await
        .map_err(totem_relay::RelayError::websocket)?;
        Ok(Self { ws })
    }

    /// Sends one control frame.
    pub async fn send_control(&mut self, control: &RelayControl) -> Result<(), String> {
        let encoded = control.encode().map_err(|err| err.to_string())?;
        self.ws
            .send(Message::binary(encoded))
            .await
            .map_err(|err| err.to_string())?;
        self.ws.flush().await.map_err(|err| err.to_string())
    }

    /// Reads the next binary message, or `None` when the socket ends or the wait elapses.
    pub async fn next_binary(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, self.ws.next()).await {
                Err(_) | Ok(None) | Ok(Some(Err(_))) => return None,
                Ok(Some(Ok(Message::Binary(bytes)))) => return Some(Vec::from(bytes)),
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    /// Reads the next relay control frame.
    pub async fn next_control(&mut self, wait: Duration) -> Option<RelayControl> {
        let bytes = self.next_binary(wait).await?;
        RelayControl::decode(&bytes).ok()
    }

    /// Presents `ticket` for `hub_id` and returns the session plus the key the relay claimed.
    pub async fn admit(
        &mut self,
        hub_id: &str,
        ticket: ClientAdmissionTicket,
    ) -> Result<(SessionId, [u8; 32]), String> {
        self.send_control(&RelayControl::ClientHello {
            hub_id: hub_id.to_string(),
            ticket,
        })
        .await?;
        match self.next_control(TEST_TIMEOUT).await {
            Some(RelayControl::ClientAdmitted {
                session_id,
                hub_x25519_pubkey,
                ..
            }) => Ok((session_id, hub_x25519_pubkey)),
            Some(RelayControl::ClientRejected { reason }) => Err(format!("rejected: {reason}")),
            Some(other) => Err(format!("unexpected control frame: {other:?}")),
            None => Err("the relay closed before answering admission".to_string()),
        }
    }

    /// Sends one raw endpoint frame, exactly as a real client would.
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), String> {
        self.ws
            .send(Message::binary(frame.to_vec()))
            .await
            .map_err(|err| err.to_string())?;
        self.ws.flush().await.map_err(|err| err.to_string())
    }

    /// Sends the one-byte relay-level keepalive a real client sends.
    pub async fn send_keepalive(&mut self) -> Result<(), String> {
        self.send_frame(&encode_client_keepalive()).await
    }

    /// Reads the next endpoint frame the hub sent, skipping control frames.
    pub async fn next_endpoint_frame(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let bytes = self.next_binary(remaining).await?;
            if is_relay_control_frame(&bytes) {
                continue;
            }
            match RelayToClient::decode(&bytes) {
                Ok(RelayToClient::Frame { frame }) => return Some(frame),
                Ok(RelayToClient::Error { .. }) | Err(_) => return None,
            }
        }
    }

    /// Runs Noise XK against `pinned_hub_key` — deliberately *not* against the key the relay
    /// claimed — and returns the sealed channel.
    pub async fn noise_handshake(
        &mut self,
        pinned_hub_key: &[u8; 32],
        device: &DeviceKeypair,
    ) -> Result<NoiseTransport, String> {
        let mut initiator =
            NoiseInitiator::new(pinned_hub_key, device).map_err(|err| err.to_string())?;
        let message_1 = initiator.write_message_1().map_err(|err| err.to_string())?;
        self.send_frame(&message_1.encode_frame()).await?;

        let frame = self
            .next_endpoint_frame(TEST_TIMEOUT)
            .await
            .ok_or_else(|| "no noise message 2 arrived".to_string())?;
        let message_2 = NoiseHandshakeFrame::decode_frame(&frame).map_err(|err| err.to_string())?;
        initiator
            .read_message_2(&message_2)
            .map_err(|err| err.to_string())?;

        let message_3 = initiator.write_message_3().map_err(|err| err.to_string())?;
        self.send_frame(&message_3.encode_frame()).await?;
        initiator.finish().map_err(|err| err.to_string())
    }

    /// Waits for the relay to close this connection.
    pub async fn wait_for_close(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, self.ws.next()).await {
                Err(_) => return false,
                Ok(None) | Ok(Some(Err(_))) => return true,
                Ok(Some(Ok(Message::Close(_)))) => return true,
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    /// Waits for a [`RelayControl::Evicted`] notice and returns its reason.
    ///
    /// This is how a test proves the hub used [`RelayControl::Evict`] rather than letting the
    /// relay's idle deadline do the work: only an eviction produces this frame.
    pub async fn wait_for_evicted(&mut self, wait: Duration) -> Option<String> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let bytes = self.next_binary(remaining).await?;
            if !is_relay_control_frame(&bytes) {
                continue;
            }
            if let Ok(RelayControl::Evicted { reason, .. }) = RelayControl::decode(&bytes) {
                return Some(reason);
            }
        }
    }

    /// Waits for a [`RelayControl::ClientRejected`] or [`RelayControl::Error`] notice.
    pub async fn wait_for_refusal(&mut self, wait: Duration) -> Option<String> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let bytes = self.next_binary(remaining).await?;
            if !is_relay_control_frame(&bytes) {
                continue;
            }
            match RelayControl::decode(&bytes) {
                Ok(RelayControl::ClientRejected { reason })
                | Ok(RelayControl::Error { reason }) => return Some(reason),
                _ => {}
            }
        }
    }
}

/// Dials `relay_url` in the given role, without performing any handshake.
pub async fn raw_connect(
    relay_url: &str,
    role: RelayRole,
    allow_loopback_ws: bool,
    roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<RawClient, totem_relay::RelayError> {
    let url = build_relay_url(relay_url, role, allow_loopback_ws)?;
    let connector = websocket_connector(
        relay_url,
        allow_loopback_ws,
        roots.unwrap_or_else(|| Arc::new(rustls::RootCertStore::empty())),
    )?;
    let (ws, _response) = tokio_tungstenite::connect_async_tls_with_config(
        url.as_str(),
        None,
        false,
        Some(connector),
    )
    .await
    .map_err(totem_relay::RelayError::websocket)?;
    Ok(RawClient { ws })
}

/// Completes the relay's hub proof-of-possession handshake for `keypair`.
pub async fn register_raw_hub(
    relay_url: &str,
    keypair: &HubKeypair,
    allow_loopback_ws: bool,
) -> Result<RawClient, String> {
    let mut client = raw_connect(relay_url, RelayRole::Hub, allow_loopback_ws, None)
        .await
        .map_err(|err| err.to_string())?;
    client
        .send_control(&RelayControl::HubHello {
            hub_id: keypair.hub_id().to_string(),
        })
        .await?;
    let nonce = match client.next_control(TEST_TIMEOUT).await {
        Some(RelayControl::HubChallenge { nonce }) => nonce,
        other => return Err(format!("expected a hub challenge, got {other:?}")),
    };
    client
        .send_control(&RelayControl::HubRegister {
            proof: sign_hub_challenge(keypair, &nonce),
        })
        .await?;
    match client.next_control(TEST_TIMEOUT).await {
        Some(RelayControl::HubRegistered { .. }) => Ok(client),
        Some(RelayControl::Error { reason }) => Err(format!("relay refused the hub: {reason}")),
        other => Err(format!("expected a hub registration, got {other:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// A recording local HTTP server, for provenance-header assertions
// ---------------------------------------------------------------------------------------

/// A loopback HTTP server that records every request head it receives and answers `200 OK`.
pub struct RecordingLocalServer {
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<String>>>,
}

impl RecordingLocalServer {
    /// The raw request heads received so far.
    pub fn heads(&self) -> Vec<String> {
        self.requests.lock().expect("recording lock").clone()
    }
}

/// Starts a [`RecordingLocalServer`] that serves `connections` requests.
pub async fn start_recording_local_server(connections: usize) -> RecordingLocalServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the recording local server");
    let addr = listener.local_addr().expect("recording local server addr");
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&requests);
    tokio::spawn(async move {
        for _ in 0..connections {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut scratch = [0u8; 4096];
            let head_end = loop {
                if let Some(pos) = find(&buf, b"\r\n\r\n") {
                    break pos;
                }
                match socket.read(&mut scratch).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&scratch[..n]),
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            // Drain any declared body so the hub's writer never blocks.
            let content_length = head
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|line| line.split(':').nth(1))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut have = buf.len() - (head_end + 4);
            while have < content_length {
                match socket.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => have += n,
                }
            }
            sink.lock().expect("recording lock").push(head);
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = socket.flush().await;
        }
    });
    RecordingLocalServer { addr, requests }
}

// ---------------------------------------------------------------------------------------
// The hostile relay
// ---------------------------------------------------------------------------------------

/// What the hostile relay does to the traffic it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostileMode {
    /// Forwards every frame byte-for-byte and records every frame it handles.
    Tap,
    /// Flips one bit of the last byte of every sealed client-to-hub frame.
    TamperCiphertext,
    /// Forwards a sealed client-to-hub frame, then sends the very same frame again.
    ReplayClientFrame,
    /// Deletes exactly one interior hub-to-client frame.
    DropHubFrame,
    /// Tells the client an attacker Noise static key instead of the hub's.
    SubstituteHubKey,
    /// Admits the client honestly but routes its frames to a *different* proven hub.
    RouteToWrongHub,
}

type HubOut = mpsc::Sender<Vec<u8>>;
type ClientOut = mpsc::Sender<Vec<u8>>;

struct HubEndpoint {
    out: HubOut,
    registration: VerifiedHubRegistration,
}

struct RelayCtx {
    mode: HostileMode,
    frames: Tap,
    controls: Tap,
    hubs: Arc<Mutex<HashMap<String, HubEndpoint>>>,
    clients: Arc<Mutex<HashMap<SessionId, (String, ClientOut)>>>,
    next_session: AtomicU64,
    next_nonce: AtomicU64,
    admitted: Arc<AtomicUsize>,
}

impl RelayCtx {
    fn record_frame(&self, frame: Vec<u8>) {
        self.frames.lock().expect("tap lock").push(frame);
    }

    fn record_control(&self, bytes: Vec<u8>) {
        self.controls.lock().expect("tap lock").push(bytes);
    }

    fn nonce(&self) -> [u8; 32] {
        let counter = self.next_nonce.fetch_add(1, Ordering::Relaxed);
        let mut nonce = [0x5Au8; 32];
        nonce[..8].copy_from_slice(&counter.to_be_bytes());
        nonce
    }
}

/// A deliberately hostile relay stand-in that records every frame it forwards.
pub struct HostileRelay {
    pub addr: SocketAddr,
    pub frames: Tap,
    pub controls: Tap,
    pub admitted: Arc<AtomicUsize>,
}

impl HostileRelay {
    pub fn relay_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    /// Every endpoint frame the relay handled, in order.
    pub fn endpoint_frames(&self) -> Vec<Vec<u8>> {
        self.frames.lock().expect("tap lock").clone()
    }

    /// Every control frame the relay handled, in order.
    pub fn control_frames(&self) -> Vec<Vec<u8>> {
        self.controls.lock().expect("tap lock").clone()
    }

    /// Every endpoint byte the relay handled, concatenated.
    pub fn endpoint_bytes(&self) -> Vec<u8> {
        self.endpoint_frames().concat()
    }

    /// Every byte of any kind the relay handled, concatenated.
    pub fn all_bytes(&self) -> Vec<u8> {
        let mut out = self.endpoint_bytes();
        out.extend(self.control_frames().concat());
        out
    }
}

fn bad_request() -> ErrorResponse {
    let mut response = ErrorResponse::new(Some("bad rendezvous request".to_string()));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

type Ws = WebSocketStream<TcpStream>;

/// Reads the next relay control frame from a split stream.
async fn read_control_from(
    source: &mut futures_util::stream::SplitStream<Ws>,
    wait: Duration,
) -> Option<RelayControl> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, source.next()).await {
            Err(_) | Ok(None) | Ok(Some(Err(_))) => return None,
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                if !is_relay_control_frame(&bytes) {
                    return None;
                }
                return RelayControl::decode(&bytes).ok();
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

async fn send_on(sink: &mut futures_util::stream::SplitSink<Ws, Message>, bytes: Vec<u8>) -> bool {
    sink.send(Message::binary(bytes)).await.is_ok() && sink.flush().await.is_ok()
}

/// Serves one hub connection: proof of possession, then frame forwarding.
async fn serve_hub(ws: Ws, ctx: Arc<RelayCtx>) {
    let (mut sink, mut source) = ws.split();

    let Some(RelayControl::HubHello { hub_id }) = read_control_from(&mut source, TEST_TIMEOUT).await
    else {
        return;
    };
    let nonce = ctx.nonce();
    let Ok(challenge) = RelayControl::HubChallenge { nonce }.encode() else {
        return;
    };
    ctx.record_control(challenge.clone());
    if !send_on(&mut sink, challenge).await {
        return;
    }
    let Some(RelayControl::HubRegister { proof }) = read_control_from(&mut source, TEST_TIMEOUT).await
    else {
        return;
    };
    let Ok(registration) = verify_hub_challenge(&nonce, &hub_id, &proof) else {
        let _ = send_on(
            &mut sink,
            RelayControl::Error {
                reason: "hub registration proof rejected".to_string(),
            }
            .encode()
            .unwrap_or_default(),
        )
        .await;
        return;
    };
    let Ok(registered) = RelayControl::HubRegistered {
        hub_id: hub_id.clone(),
        key_epoch: registration.key_epoch(),
    }
    .encode() else {
        return;
    };
    ctx.record_control(registered.clone());
    if !send_on(&mut sink, registered).await {
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    ctx.hubs.lock().expect("hub table lock").insert(
        hub_id.clone(),
        HubEndpoint {
            out: out_tx,
            registration,
        },
    );

    let writer = tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if !send_on(&mut sink, bytes).await {
                break;
            }
        }
    });

    let mut seen = 0u32;
    while let Some(Ok(message)) = source.next().await {
        let Message::Binary(bytes) = message else {
            continue;
        };
        if is_relay_control_frame(&bytes) {
            ctx.record_control(bytes.to_vec());
            if let Ok(RelayControl::Evict { session_id, reason }) = RelayControl::decode(&bytes) {
                let client = ctx
                    .clients
                    .lock()
                    .expect("client table lock")
                    .remove(&session_id);
                if let Some((_, out)) = client {
                    if let Ok(notice) = (RelayControl::Evicted { session_id, reason }).encode() {
                        let _ = out.send(notice).await;
                    }
                }
            }
            continue;
        }
        let Ok((session_id, frame)) = decode_hub_to_client(&bytes) else {
            continue;
        };
        ctx.record_frame(frame.clone());
        seen += 1;
        if ctx.mode == HostileMode::DropHubFrame && seen == 2 {
            // Frame 1 is Noise message 2; frame 2 is the first sealed frame. Deleting it leaves
            // a counter gap the client must catch.
            continue;
        }
        let target = {
            let clients = ctx.clients.lock().expect("client table lock");
            clients.get(&session_id).map(|(_, out)| out.clone())
        };
        if let Some(out) = target {
            let _ = out.send(RelayToClient::Frame { frame }.encode()).await;
        }
    }

    ctx.hubs.lock().expect("hub table lock").remove(&hub_id);
    writer.abort();
}

/// Serves one client connection: admission, then frame forwarding.
async fn serve_client(ws: Ws, ctx: Arc<RelayCtx>) {
    let (mut sink, mut source) = ws.split();

    let Some(RelayControl::ClientHello { hub_id, ticket }) =
        read_control_from(&mut source, TEST_TIMEOUT).await
    else {
        return;
    };

    // In `RouteToWrongHub` the relay waits for a second proven hub so it has somewhere wrong to
    // send this client.
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    let (mut claimed_key, verified, target_hub_id) = loop {
        let found = {
            let hubs = ctx.hubs.lock().expect("hub table lock");
            hubs.get(&hub_id).map(|endpoint| {
                let key = endpoint.registration.x25519_public_key();
                let ticket_ok = verify_client_ticket(
                    &ticket,
                    &endpoint.registration,
                    Utc::now().timestamp(),
                )
                .ok();
                let other = if ctx.mode == HostileMode::RouteToWrongHub {
                    hubs.keys().find(|id| **id != hub_id).cloned()
                } else {
                    Some(hub_id.clone())
                };
                (key, ticket_ok, other)
            })
        };
        if let Some((key, ticket_ok, Some(other))) = found {
            break (key, ticket_ok, other);
        }
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let Some(verified) = verified else {
        let _ = send_on(
            &mut sink,
            RelayControl::ClientRejected {
                reason: "relay refused the connection".to_string(),
            }
            .encode()
            .unwrap_or_default(),
        )
        .await;
        return;
    };
    if ctx.mode == HostileMode::SubstituteHubKey {
        // The attack: name a responder of the relay's own choosing.
        claimed_key = [0xA7u8; 32];
    }

    let session_id = SessionId::new(ctx.next_session.fetch_add(1, Ordering::Relaxed));
    let Ok(admitted) = RelayControl::ClientAdmitted {
        session_id,
        hub_id: hub_id.clone(),
        hub_x25519_pubkey: claimed_key,
        // The hostile relay never declares a previous generation: a real hub only does so while
        // a rotation grace window is open, and a relay must never be able to invent one.
        previous_x25519_pubkey: None,
    }
    .encode() else {
        return;
    };
    ctx.record_control(admitted.clone());
    if !send_on(&mut sink, admitted).await {
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    ctx.clients
        .lock()
        .expect("client table lock")
        .insert(session_id, (target_hub_id.clone(), out_tx));
    ctx.admitted.fetch_add(1, Ordering::Relaxed);

    let joined = RelayControl::ClientJoined {
        session_id,
        device_key_hash: verified.device_key_hash(),
    };
    let hub_out = {
        let hubs = ctx.hubs.lock().expect("hub table lock");
        hubs.get(&target_hub_id).map(|endpoint| endpoint.out.clone())
    };
    let Some(hub_out) = hub_out else {
        return;
    };
    if let Ok(encoded) = joined.encode() {
        ctx.record_control(encoded.clone());
        if hub_out.send(encoded).await.is_err() {
            return;
        }
    }

    let writer = tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if !send_on(&mut sink, bytes).await {
                break;
            }
        }
    });

    while let Some(Ok(message)) = source.next().await {
        let Message::Binary(bytes) = message else {
            continue;
        };
        if is_relay_control_frame(&bytes) {
            // An admitted client has no control plane; a real relay closes it.
            break;
        }
        let frame = Vec::from(bytes);
        if frame.first() == Some(&totem_relay::wire::RELAY_TAG_CLIENT_KEEPALIVE) {
            // A real relay consumes this and never forwards it.
            continue;
        }
        ctx.record_frame(frame.clone());

        let sealed = FrameHeader::decode(&frame).is_ok_and(|header| header.kind == KIND_SEALED);
        let mut outgoing = vec![frame.clone()];
        if sealed {
            match ctx.mode {
                HostileMode::TamperCiphertext => {
                    let mut tampered = frame.clone();
                    if let Some(last) = tampered.last_mut() {
                        *last ^= 0x01;
                    }
                    outgoing = vec![tampered];
                }
                HostileMode::ReplayClientFrame => {
                    outgoing.push(frame.clone());
                }
                _ => {}
            }
        }
        for candidate in outgoing {
            let encoded = RelayToHub::Frame {
                session_id,
                frame: candidate,
            }
            .encode();
            if hub_out.send(encoded).await.is_err() {
                break;
            }
        }
    }

    ctx.clients
        .lock()
        .expect("client table lock")
        .remove(&session_id);
    if let Ok(left) = (RelayControl::ClientLeft { session_id }).encode() {
        let _ = hub_out.send(left).await;
    }
    writer.abort();
}

/// Starts a hostile relay on `127.0.0.1:0`.
pub async fn start_hostile_relay(mode: HostileMode) -> HostileRelay {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hostile relay");
    let addr = listener.local_addr().expect("hostile relay addr");
    let admitted = Arc::new(AtomicUsize::new(0));
    let ctx = Arc::new(RelayCtx {
        mode,
        frames: Arc::new(Mutex::new(Vec::new())),
        controls: Arc::new(Mutex::new(Vec::new())),
        hubs: Arc::new(Mutex::new(HashMap::new())),
        clients: Arc::new(Mutex::new(HashMap::new())),
        next_session: AtomicU64::new(1),
        next_nonce: AtomicU64::new(1),
        admitted: Arc::clone(&admitted),
    });

    let accept_ctx = Arc::clone(&ctx);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let captured: Arc<Mutex<Option<RelayRole>>> = Arc::new(Mutex::new(None));
            let sink = Arc::clone(&captured);
            let upgraded = tokio_tungstenite::accept_hdr_async(
                stream,
                move |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
                    let query = request.uri().query().unwrap_or_default();
                    match parse_relay_query(query) {
                        Ok(role) => {
                            *sink.lock().expect("role capture lock") = Some(role);
                            Ok(response)
                        }
                        Err(_) => Err(bad_request()),
                    }
                },
            )
            .await;
            let Ok(ws) = upgraded else { continue };
            let Some(role) = captured.lock().expect("role capture lock").take() else {
                continue;
            };
            let ctx = Arc::clone(&accept_ctx);
            tokio::spawn(async move {
                match role {
                    RelayRole::Hub => serve_hub(ws, ctx).await,
                    RelayRole::Client => serve_client(ws, ctx).await,
                }
            });
        }
    });

    HostileRelay {
        addr,
        frames: Arc::clone(&ctx.frames),
        controls: Arc::clone(&ctx.controls),
        admitted,
    }
}

// ---------------------------------------------------------------------------------------
// Plain HTTP against the client-side loopback proxy
// ---------------------------------------------------------------------------------------

pub struct HttpReply {
    pub status: u16,
    pub head: String,
    pub body: String,
}

/// Decodes a complete HTTP/1.1 chunked body.
///
/// A body that stops before its terminating zero-size chunk is an error, which is exactly the
/// point: the proxy only writes the terminator on a clean end of stream, so a truncated
/// tunneled response is detectable here.
pub fn dechunk(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let Some(pos) = find(rest, b"\r\n") else {
            return Err("truncated chunked body: no chunk-size line".to_string());
        };
        let line = String::from_utf8_lossy(&rest[..pos]).into_owned();
        let hex = line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(hex, 16).map_err(|_| format!("bad chunk-size line {line:?}"))?;
        rest = &rest[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("truncated chunked body: chunk data cut short".to_string());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Incrementally de-chunks a streamed HTTP/1.1 response body.
pub struct ChunkedDecoder {
    pub buf: Vec<u8>,
    remaining: usize,
    at_size: bool,
    finished: bool,
}

/// What an incremental de-chunking step produced.
pub enum Pump {
    Data(Vec<u8>),
    NeedInput,
    End,
}

impl ChunkedDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            remaining: 0,
            at_size: true,
            finished: false,
        }
    }

    pub fn pump(&mut self) -> Result<Pump, String> {
        loop {
            if self.finished {
                return Ok(Pump::End);
            }
            if self.at_size {
                let Some(pos) = find(&self.buf, b"\r\n") else {
                    return Ok(Pump::NeedInput);
                };
                let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                let hex = line.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad chunk-size line {line:?}"))?;
                self.buf.drain(..pos + 2);
                if size == 0 {
                    self.finished = true;
                    return Ok(Pump::End);
                }
                self.remaining = size;
                self.at_size = false;
                continue;
            }
            if self.remaining == 0 {
                if self.buf.len() < 2 {
                    return Ok(Pump::NeedInput);
                }
                if &self.buf[..2] != b"\r\n" {
                    return Err("missing chunk terminator".to_string());
                }
                self.buf.drain(..2);
                self.at_size = true;
                continue;
            }
            if self.buf.is_empty() {
                return Ok(Pump::NeedInput);
            }
            let take = self.remaining.min(self.buf.len());
            let out: Vec<u8> = self.buf.drain(..take).collect();
            self.remaining -= take;
            return Ok(Pump::Data(out));
        }
    }
}

/// A live SSE stream through the loopback proxy, with its chunked framing removed.
pub struct SseStream {
    stream: TcpStream,
    decoder: ChunkedDecoder,
    acc: Vec<u8>,
}

impl SseStream {
    /// Reads de-chunked body bytes until `needle` appears in what has arrived so far.
    pub async fn read_until(&mut self, needle: &[u8], within: Duration) -> Result<String, String> {
        let mut scratch = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if find(&self.acc, needle).is_some() {
                return Ok(String::from_utf8_lossy(&self.acc).into_owned());
            }
            match self.decoder.pump()? {
                Pump::Data(data) => self.acc.extend_from_slice(&data),
                Pump::End => {
                    return Err(format!(
                        "chunked body ended before {:?} after {} bytes",
                        String::from_utf8_lossy(needle),
                        self.acc.len()
                    ))
                }
                Pump::NeedInput => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(format!(
                            "timed out waiting for {:?} after {} bytes",
                            String::from_utf8_lossy(needle),
                            self.acc.len()
                        ));
                    }
                    match tokio::time::timeout(remaining, self.stream.read(&mut scratch)).await {
                        Ok(Ok(0)) => {
                            return Err(format!(
                                "socket closed before {:?} after {} bytes",
                                String::from_utf8_lossy(needle),
                                self.acc.len()
                            ))
                        }
                        Ok(Ok(n)) => self.decoder.buf.extend_from_slice(&scratch[..n]),
                        Ok(Err(err)) => return Err(format!("read error: {err}")),
                        Err(_) => return Err("timed out".to_string()),
                    }
                }
            }
        }
    }

    /// Waits for the stream to die. `false` means it was still alive at `within`.
    ///
    /// A tunnel that is torn down mid-body closes the socket WITHOUT a terminating chunk, so
    /// the socket reaching EOF is the signal that the session was killed.
    pub async fn wait_for_end(&mut self, within: Duration) -> bool {
        let mut scratch = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match tokio::time::timeout(remaining, self.stream.read(&mut scratch)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => continue,
                Err(_) => return false,
            }
        }
    }
}

/// Sends one request to the loopback proxy and reads the whole response to EOF.
pub async fn proxy_request(
    addr: SocketAddr,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    json_body: Option<&Value>,
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).await.expect("connect to the proxy");
    let body = json_body.map(|v| v.to_string()).unwrap_or_default();

    let mut request = format!("{method} {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(token) = bearer {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if json_body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(&body);

    stream
        .write_all(request.as_bytes())
        .await
        .expect("write the proxy request");
    stream.flush().await.expect("flush the proxy request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read the proxy reply");
    let split = find(&raw, b"\r\n\r\n").expect("a valid HTTP response head");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let raw_body = &raw[split + 4..];

    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("a numeric status code");

    let decoded = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        dechunk(raw_body).expect("a well-formed chunked body")
    } else {
        raw_body.to_vec()
    };

    HttpReply {
        status,
        head,
        body: String::from_utf8_lossy(&decoded).into_owned(),
    }
}

/// Opens a live SSE stream through the loopback proxy and returns it positioned just after the
/// response head.
pub async fn open_sse(addr: SocketAddr, uri: &str, bearer: &str) -> SseStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect for SSE");
    let request = format!(
        "GET {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Authorization: Bearer {bearer}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write the SSE request");
    stream.flush().await.expect("flush the SSE request");

    let mut head_buf: Vec<u8> = Vec::new();
    let mut scratch = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        if let Some(pos) = find(&head_buf, b"\r\n\r\n") {
            let mut decoder = ChunkedDecoder::new();
            decoder.buf.extend_from_slice(&head_buf[pos + 4..]);
            let head = String::from_utf8_lossy(&head_buf[..pos]).into_owned();
            assert!(
                head.to_ascii_lowercase().contains("transfer-encoding: chunked"),
                "the proxy must frame a tunnelled stream as chunked so truncation is \
                 detectable, got: {head}"
            );
            return SseStream {
                stream,
                decoder,
                acc: Vec::new(),
            };
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out reading the SSE response head");
        match tokio::time::timeout(remaining, stream.read(&mut scratch)).await {
            Ok(Ok(0)) => panic!("socket closed before the SSE response head"),
            Ok(Ok(n)) => head_buf.extend_from_slice(&scratch[..n]),
            Ok(Err(err)) => panic!("read error on the SSE response head: {err}"),
            Err(_) => panic!("timed out reading the SSE response head"),
        }
    }
}
