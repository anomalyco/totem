//! A simulated Matter node, sans-IO like the controller, so the controller is always
//! exercised against a real peer: SPAKE2+ verifier, the commissioning clusters with a real
//! (generated) attestation chain, a CASE responder with resumption, and an Interaction Model
//! server for a light, a door lock, a window covering and a temperature sensor.
//!
//! It is a test peer, not a device implementation: one fabric, one controller, and only the
//! behaviour a controller relies on. It enforces what a real node enforces where that is
//! the point of a test: PASE only while a commissioning window is open, attestation signed
//! over the session's challenge, `AddNOC` only for the key from its own CSR, timed
//! interactions for Door Lock and Administrator Commissioning commands (`NEEDS_TIMED_INTERACTION`
//! otherwise, `TIMED_REQUEST_MISMATCH` without a matching `TimedRequest`), an ACL that only
//! admits the administrator subject `AddNOC` named, and a fail-safe that rolls back.

use std::collections::BTreeMap;

use rand_core::CryptoRng;

use crate::case::{
    CaseCredentials, CaseResponder, ResponderAwaitSigma3, ResponderReply, ResumptionRecord,
};
use crate::cert::{build_csr, verify_chain, CaseAuthTag, MatterCert, NocsrElements};
use crate::clock::{Instant, UnixTime};
use crate::clusters::administrator_commissioning::{self, OpenCommissioningWindow};
use crate::clusters::color_control::{
    self, MoveToColor, MoveToColorTemperature, MoveToHueAndSaturation,
};
use crate::clusters::general_commissioning::{
    self, ArmFailSafe, ArmFailSafeResponse, CommissioningComplete, CommissioningCompleteResponse,
    CommissioningError,
};
use crate::clusters::level_control::{self, MoveToLevel, MoveToLevelWithOnOff};
use crate::clusters::on_off::{self, Off, On, Toggle};
use crate::clusters::operational_credentials::{
    self, AddNoc, AddTrustedRootCertificate, AttestationRequest, AttestationResponse,
    CertificateChainRequest, CertificateChainResponse, CertificateType, CsrRequest, CsrResponse,
    NocResponse, NocStatus, RemoveFabric, UpdateFabricLabel,
};
use crate::clusters::window_covering::{
    self, DownOrClose, GoToLiftPercentage, StopMotion, UpOrOpen,
};
use crate::clusters::{
    basic_information, descriptor, door_lock, BoundedText, ClusterCommand, FabricIndex,
};
use crate::crypto::{PrivateKey, Signer};
use crate::ids::{ExchangeId, MessageCounter, NodeId, ProductId, SecureSessionId, VendorId};
use crate::im::{
    AttributeData, AttributePath, AttributeReport, AttributeStatus, ClusterPath, CommandData,
    CommandPath, CommandStatus, ConcreteAttributePath, DataVersion, DataVersionFilter, EndpointId,
    ImOpcode, ImStatus, InvokeRequest, InvokeResponse, InvokeResponseItem, ReadRequest, ReportData,
    StatusIb, StatusResponse, SubscribeRequest, SubscribeResponse, SubscriptionId, TimedRequest,
    WriteRequest, WriteResponse,
};
use crate::link::{Link, LinkEvent};
use crate::message::{MessageHeader, ProtocolId, UnsecuredMessage};
use crate::mrp::{ExchangeKey, MrpConfig, MrpFrame};
use crate::onboarding::{Discriminator, Passcode};
use crate::pase::{PaseVerifier, VerifierAwaitPake1, VerifierAwaitPake3};
use crate::secret::{AttestationChallenge, Ipk};
use crate::secure_channel::{Pbkdf2Iterations, Pbkdf2Salt, PbkdfParameters, SecureChannelOpcode};
use crate::secured::{NonceNodeId, SessionIdentity, SessionRole};
use crate::spake2p::{ProverSecrets, VerifierSecrets};
use crate::tlv::{TlvElement, TlvStructure, TlvValue};
use crate::x509::{
    key_identifier, key_usage, oid, NameAttribute, TbsCertificate, X509Extension,
    NO_WELL_DEFINED_EXPIRATION,
};

/// A cluster on a simulated endpoint, with its initial attribute values.
#[derive(Debug, Clone)]
pub struct SimCluster {
    /// The cluster id.
    pub id: crate::im::ClusterId,
    /// Initial attribute values.
    pub attributes: Vec<(crate::im::AttributeId, TlvValue)>,
}

/// One simulated endpoint.
#[derive(Debug, Clone)]
pub struct SimEndpoint {
    /// The endpoint id (not 0, which the node fills in itself).
    pub id: EndpointId,
    /// Device types on the endpoint.
    pub device_types: Vec<u32>,
    /// Its server clusters.
    pub clusters: Vec<SimCluster>,
}

/// How to build a simulated node.
#[derive(Debug, Clone)]
pub struct SimConfig {
    /// The setup passcode.
    pub passcode: Passcode,
    /// The discriminator.
    pub discriminator: Discriminator,
    /// Vendor id (in the DAC and Basic Information).
    pub vendor_id: VendorId,
    /// Product id (in the DAC and Basic Information).
    pub product_id: ProductId,
    /// Application endpoints.
    pub endpoints: Vec<SimEndpoint>,
    /// Calendar time for certificate validity.
    pub now: UnixTime,
}

/// A command the node executed, for assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimInvocation {
    /// The command path.
    pub path: CommandPath,
    /// True when it arrived inside a timed interaction.
    pub timed: bool,
}

#[derive(Debug)]
enum HandshakeState {
    AwaitPake1(Box<VerifierAwaitPake1>),
    AwaitPake3(Box<VerifierAwaitPake3>),
    AwaitSigma3(Box<ResponderAwaitSigma3>),
    Done,
}

#[derive(Debug)]
struct Handshake {
    link: Link,
    exchange: ExchangeKey,
    state: HandshakeState,
}

#[derive(Debug)]
enum SessionKind {
    Pase,
    Case {
        peer: NodeId,
        cats: Vec<CaseAuthTag>,
    },
}

#[derive(Debug)]
struct Session {
    link: Link,
    kind: SessionKind,
}

#[derive(Debug)]
struct Fabric {
    index: FabricIndex,
    credentials: CaseCredentials,
    key: PrivateKey,
    admin_subject: u64,
    label: BoundedText<32>,
    resumption: Vec<ResumptionRecord>,
}

#[derive(Debug)]
struct PendingSubscribe {
    session: SecureSessionId,
    chunks: Vec<ReportData>,
    id: SubscriptionId,
    max_interval_s: u16,
}

#[derive(Debug)]
struct Subscription {
    id: SubscriptionId,
    session: SecureSessionId,
    max_interval_s: u16,
    last_report: Instant,
    dirty: Vec<ConcreteAttributePath>,
}

// An open window may coexist with a committed fabric for multi-admin.
// CASE handshakes also run on commissioned nodes (including resumption).
#[derive(Debug)]
enum SimCommissioningState {
    Uncommissioned(FailSafeState),
    Provisional(Box<Fabric>),
    Commissioned {
        fabric: Box<Fabric>,
        fail_safe: FailSafeState,
    },
    Removing(Box<Fabric>),
}

#[derive(Debug)]
enum FailSafeState {
    Disarmed,
    Armed {
        csr_key: Option<PrivateKey>,
        pending_root: Option<Box<MatterCert>>,
    },
}
impl SimCommissioningState {
    fn fabric(&self) -> Option<&Fabric> {
        match self {
            Self::Provisional(fabric)
            | Self::Commissioned { fabric, .. }
            | Self::Removing(fabric) => Some(fabric),
            Self::Uncommissioned(_) => None,
        }
    }
    fn fabric_mut(&mut self) -> Option<&mut Fabric> {
        match self {
            Self::Provisional(fabric)
            | Self::Commissioned { fabric, .. }
            | Self::Removing(fabric) => Some(fabric),
            Self::Uncommissioned(_) => None,
        }
    }
    fn fail_safe_mut(&mut self) -> Option<&mut FailSafeState> {
        match self {
            Self::Uncommissioned(state)
            | Self::Commissioned {
                fail_safe: state, ..
            } => Some(state),
            _ => None,
        }
    }
    fn disarm(&mut self) {
        if let Some(state) = self.fail_safe_mut() {
            *state = FailSafeState::Disarmed;
        } else if matches!(self, Self::Provisional(_)) {
            *self = Self::Uncommissioned(FailSafeState::Disarmed);
        }
    }
    fn commit(&mut self) -> bool {
        match self {
            Self::Provisional(_) => {
                let Self::Provisional(fabric) =
                    core::mem::replace(self, Self::Uncommissioned(FailSafeState::Disarmed))
                else {
                    return false;
                };
                *self = Self::Commissioned {
                    fabric,
                    fail_safe: FailSafeState::Disarmed,
                };
                true
            }
            Self::Commissioned {
                fail_safe: FailSafeState::Armed { .. },
                ..
            } => {
                self.disarm();
                true
            }
            _ => false,
        }
    }
    fn remove(&mut self, index: FabricIndex) -> bool {
        if !matches!(self, Self::Commissioned { fabric, .. } if fabric.index == index) {
            return false;
        }
        let Self::Commissioned { fabric, .. } =
            core::mem::replace(self, Self::Uncommissioned(FailSafeState::Disarmed))
        else {
            return false;
        };
        *self = Self::Removing(fabric);
        true
    }
}

/// The simulated node.
#[derive(Debug)]
pub struct SimulatedNode {
    vendor_id: VendorId,
    product_id: ProductId,
    window: Option<(VerifierSecrets, PbkdfParameters)>,
    paa: Vec<u8>,
    pai: Vec<u8>,
    dac: Vec<u8>,
    dac_key: PrivateKey,
    commissioning: SimCommissioningState,
    handshake: Option<Handshake>,
    sessions: BTreeMap<SecureSessionId, Session>,
    attributes: BTreeMap<ConcreteAttributePath, TlvValue>,
    versions: BTreeMap<ClusterPath, u32>,
    timed: BTreeMap<(SecureSessionId, ExchangeId), Instant>,
    pending_subscribes: BTreeMap<(SecureSessionId, ExchangeId), PendingSubscribe>,
    subscriptions: Vec<Subscription>,
    invocations: Vec<SimInvocation>,
    resumptions: usize,
    next_session: u16,
    next_exchange: u16,
    next_subscription: u32,
    now_unix: UnixTime,
}

const CHUNK_ITEMS: usize = 16;
const ROOT: EndpointId = EndpointId::new(0);

fn name(cn: &str, vid: VendorId, pid: Option<ProductId>) -> Vec<NameAttribute> {
    let mut out = vec![
        NameAttribute::utf8(oid::COMMON_NAME, cn),
        NameAttribute::utf8(oid::MATTER_VID, format!("{:04X}", vid.get())),
    ];
    if let Some(pid) = pid {
        out.push(NameAttribute::utf8(
            oid::MATTER_PID,
            format!("{:04X}", pid.get()),
        ));
    }
    out
}

fn attestation_cert(
    issuer: Option<(&PrivateKey, &[NameAttribute])>,
    key: &PrivateKey,
    subject: Vec<NameAttribute>,
    ca: Option<Option<u8>>,
    not_before: UnixTime,
) -> Option<Vec<u8>> {
    let public_key = key.public_key();
    let issuer_key = issuer.map_or_else(|| key.public_key(), |(k, _)| k.public_key());
    let usage = if ca.is_some() {
        key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN
    } else {
        key_usage::DIGITAL_SIGNATURE
    };
    let tbs = TbsCertificate {
        serial: vec![0x01, 0x02, 0x03],
        issuer: issuer.map_or_else(|| subject.clone(), |(_, n)| n.to_vec()),
        not_before,
        not_after: NO_WELL_DEFINED_EXPIRATION,
        subject,
        public_key: public_key.clone(),
        extensions: vec![
            X509Extension::BasicConstraints {
                is_ca: ca.is_some(),
                path_len: ca.flatten(),
            },
            X509Extension::KeyUsage(usage),
            X509Extension::SubjectKeyId(key_identifier(&public_key).to_vec()),
            X509Extension::AuthorityKeyId(key_identifier(&issuer_key).to_vec()),
        ],
    };
    let signer: &dyn Signer = issuer.map_or(key as &dyn Signer, |(k, _)| k as &dyn Signer);
    tbs.sign(signer).ok()
}

fn uint(v: impl Into<u64>) -> TlvValue {
    TlvValue::UInt(v.into())
}

impl SimulatedNode {
    /// A factory-fresh node with its commissioning window open, and a generated PAA, PAI and
    /// DAC for `vendor_id` / `product_id`. Give [`SimulatedNode::paa_der`] to the controller's
    /// trust store.
    pub fn new<R: CryptoRng + ?Sized>(config: SimConfig, rng: &mut R) -> Option<Self> {
        let not_before =
            UnixTime::from_unix_seconds(config.now.as_unix_seconds().saturating_sub(365 * 86_400));
        let paa_key = PrivateKey::generate(rng);
        let paa_name = name("Simulated PAA", config.vendor_id, None);
        let paa = attestation_cert(None, &paa_key, paa_name.clone(), Some(Some(1)), not_before)?;
        let pai_key = PrivateKey::generate(rng);
        let pai_name = name("Simulated PAI", config.vendor_id, Some(config.product_id));
        let pai = attestation_cert(
            Some((&paa_key, &paa_name)),
            &pai_key,
            pai_name.clone(),
            Some(Some(0)),
            not_before,
        )?;
        let dac_key = PrivateKey::generate(rng);
        let dac = attestation_cert(
            Some((&pai_key, &pai_name)),
            &dac_key,
            name("Simulated DAC", config.vendor_id, Some(config.product_id)),
            None,
            not_before,
        )?;
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let pbkdf = PbkdfParameters {
            iterations: Pbkdf2Iterations::new(Pbkdf2Iterations::MIN)?,
            salt: Pbkdf2Salt::new(&salt)?,
        };
        let verifier = ProverSecrets::derive(config.passcode, &pbkdf.salt, pbkdf.iterations)
            .verifier()
            .ok()?;

        let mut node = SimulatedNode {
            vendor_id: config.vendor_id,
            product_id: config.product_id,
            window: Some((verifier, pbkdf)),
            paa,
            pai,
            dac,
            dac_key,
            commissioning: SimCommissioningState::Uncommissioned(FailSafeState::Disarmed),
            handshake: None,
            sessions: BTreeMap::new(),
            attributes: BTreeMap::new(),
            versions: BTreeMap::new(),
            timed: BTreeMap::new(),
            pending_subscribes: BTreeMap::new(),
            subscriptions: Vec::new(),
            invocations: Vec::new(),
            resumptions: 0,
            next_session: 0x4000,
            next_exchange: u16::try_from(rng.next_u32() & 0x7FFF).unwrap_or(1),
            next_subscription: 0x10,
            now_unix: config.now,
        };
        let _ = config.discriminator;
        let parts: Vec<TlvValue> = config.endpoints.iter().map(|e| uint(e.id.get())).collect();
        let root_clusters = [
            descriptor::ID,
            basic_information::ID,
            general_commissioning::ID,
            operational_credentials::ID,
            administrator_commissioning::ID,
        ];
        node.put(
            ROOT,
            descriptor::ID,
            descriptor::PARTS_LIST,
            TlvValue::Array(parts),
        );
        node.put(
            ROOT,
            descriptor::ID,
            descriptor::SERVER_LIST,
            TlvValue::Array(root_clusters.iter().map(|c| uint(c.get())).collect()),
        );
        node.put(
            ROOT,
            descriptor::ID,
            descriptor::DEVICE_TYPE_LIST,
            TlvValue::Array(vec![device_type(0x0016)]),
        );
        node.put(
            ROOT,
            basic_information::ID,
            basic_information::VENDOR_ID,
            uint(config.vendor_id.get()),
        );
        node.put(
            ROOT,
            basic_information::ID,
            basic_information::PRODUCT_ID,
            uint(config.product_id.get()),
        );
        node.put(
            ROOT,
            basic_information::ID,
            basic_information::PRODUCT_NAME,
            TlvValue::Utf8("Simulated Node".into()),
        );
        node.put(
            ROOT,
            general_commissioning::ID,
            general_commissioning::BREADCRUMB,
            uint(0u8),
        );
        node.put(
            ROOT,
            operational_credentials::ID,
            operational_credentials::SUPPORTED_FABRICS,
            uint(5u8),
        );
        node.put(
            ROOT,
            administrator_commissioning::ID,
            administrator_commissioning::WINDOW_STATUS,
            uint(0u8),
        );
        for endpoint in &config.endpoints {
            let servers = endpoint
                .clusters
                .iter()
                .map(|c| uint(c.id.get()))
                .chain(core::iter::once(uint(descriptor::ID.get())))
                .collect();
            node.put(
                endpoint.id,
                descriptor::ID,
                descriptor::SERVER_LIST,
                TlvValue::Array(servers),
            );
            node.put(
                endpoint.id,
                descriptor::ID,
                descriptor::DEVICE_TYPE_LIST,
                TlvValue::Array(
                    endpoint
                        .device_types
                        .iter()
                        .map(|d| device_type(*d))
                        .collect(),
                ),
            );
            node.put(
                endpoint.id,
                descriptor::ID,
                descriptor::PARTS_LIST,
                TlvValue::Array(Vec::new()),
            );
            for cluster in &endpoint.clusters {
                for (attribute, value) in &cluster.attributes {
                    node.put(endpoint.id, cluster.id, *attribute, value.clone());
                }
            }
        }
        Some(node)
    }

    fn put(
        &mut self,
        endpoint: EndpointId,
        cluster: crate::im::ClusterId,
        attribute: crate::im::AttributeId,
        value: TlvValue,
    ) {
        self.attributes.insert(
            ConcreteAttributePath {
                endpoint,
                cluster,
                attribute,
            },
            value,
        );
        self.versions
            .entry(ClusterPath { endpoint, cluster })
            .or_insert(1);
    }

    /// The vendor id in the DAC and Basic Information.
    pub fn vendor_id(&self) -> VendorId {
        self.vendor_id
    }

    /// The product id in the DAC and Basic Information.
    pub fn product_id(&self) -> ProductId {
        self.product_id
    }

    /// The PAA certificate (DER) that anchors this node's DAC.
    pub fn paa_der(&self) -> &[u8] {
        &self.paa
    }

    /// The current value of an attribute.
    pub fn attribute(&self, path: ConcreteAttributePath) -> Option<&TlvValue> {
        self.attributes.get(&path)
    }

    /// Changes an attribute as the device would (bumping the data version and reporting it
    /// to subscribers on the next tick).
    pub fn set_attribute(&mut self, path: ConcreteAttributePath, value: TlvValue) {
        if self.attributes.get(&path) == Some(&value) {
            return;
        }
        self.attributes.insert(path, value);
        let version = self
            .versions
            .entry(ClusterPath {
                endpoint: path.endpoint,
                cluster: path.cluster,
            })
            .or_insert(0);
        *version = version.wrapping_add(1);
        for sub in &mut self.subscriptions {
            if !sub.dirty.contains(&path) {
                sub.dirty.push(path);
            }
        }
    }

    /// Removes an attribute from the simulated node (used to test missing mandatory attributes).
    pub fn remove_attribute(&mut self, path: ConcreteAttributePath) -> Option<TlvValue> {
        self.attributes.remove(&path)
    }

    /// CASE sessions resumed with `Sigma2Resume` so far.
    pub fn resumptions(&self) -> usize {
        self.resumptions
    }

    /// Commands executed so far.
    pub fn invocations(&self) -> &[SimInvocation] {
        &self.invocations
    }

    /// True when a fabric is committed (commissioning completed and not removed).
    pub fn is_commissioned(&self) -> bool {
        matches!(
            self.commissioning,
            SimCommissioningState::Commissioned { .. } | SimCommissioningState::Removing(_)
        )
    }

    /// The label set on the active fabric via `UpdateFabricLabel`, if a fabric is installed.
    pub fn fabric_label(&self) -> Option<&str> {
        self.commissioning.fabric().map(|f| f.label.as_str())
    }

    /// True while a commissioning window is open.
    pub fn window_open(&self) -> bool {
        self.window.is_some()
    }

    /// True while the fail-safe is armed.
    pub fn fail_safe_armed(&self) -> bool {
        matches!(
            self.commissioning,
            SimCommissioningState::Provisional(_)
                | SimCommissioningState::Uncommissioned(FailSafeState::Armed { .. })
                | SimCommissioningState::Commissioned {
                    fail_safe: FailSafeState::Armed { .. },
                    ..
                }
        )
    }

    /// Number of live secure sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of live subscriptions.
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// Simulates a power cycle: every session, handshake and subscription is lost; the fabric,
    /// the resumption records and the attributes persist.
    pub fn reboot(&mut self) {
        self.sessions.clear();
        self.handshake = None;
        self.subscriptions.clear();
        self.pending_subscribes.clear();
        self.timed.clear();
    }

    /// The earliest time [`SimulatedNode::tick`] has work to do.
    pub fn next_deadline(&self) -> Option<Instant> {
        let links = self
            .sessions
            .values()
            .filter_map(|s| s.link.next_deadline())
            .chain(self.handshake.iter().filter_map(|h| h.link.next_deadline()));
        let reports = self.subscriptions.iter().map(|s| {
            if s.dirty.is_empty() {
                s.last_report
                    .saturating_add_millis(u64::from(s.max_interval_s).saturating_mul(1000))
            } else {
                Instant::ZERO
            }
        });
        links.chain(reports).min()
    }

    fn allocate_session(&mut self) -> Option<SecureSessionId> {
        self.next_session = self.next_session.wrapping_add(1);
        SecureSessionId::new(self.next_session).ok()
    }

    fn allocate_exchange(&mut self) -> ExchangeKey {
        self.next_exchange = self.next_exchange.wrapping_add(1);
        ExchangeKey {
            id: ExchangeId::new(self.next_exchange),
            we_initiated: true,
        }
    }

    /// Handles one datagram from the controller; returns datagrams for the controller.
    pub fn receive<R: CryptoRng + ?Sized>(
        &mut self,
        now: Instant,
        datagram: &[u8],
        rng: &mut R,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Ok((header, _)) = MessageHeader::decode(datagram) else {
            return out;
        };
        let session = header.addressing.session_id();
        if session.is_unsecured() {
            self.on_unsecured(now, datagram, rng, &mut out);
        } else if let Ok(id) = SecureSessionId::new(session.get()) {
            let events = match self.sessions.get_mut(&id) {
                Some(s) => s.link.receive(now, datagram),
                None => return out,
            };
            if let Ok(events) = events {
                for event in events {
                    match event {
                        LinkEvent::Datagram(bytes) => out.push(bytes),
                        LinkEvent::Deliver(frame) => self.on_secure(now, id, frame, rng, &mut out),
                        LinkEvent::Failed(_) => {}
                    }
                }
            }
        }
        if matches!(self.commissioning, SimCommissioningState::Removing(_)) {
            self.commissioning = SimCommissioningState::Uncommissioned(FailSafeState::Disarmed);
            self.handshake = None;
            self.sessions.clear();
            self.subscriptions.clear();
        }
        out
    }

    /// Fires MRP timers and sends subscription reports that are due.
    pub fn tick<R: CryptoRng + ?Sized>(&mut self, now: Instant, rng: &mut R) -> Vec<Vec<u8>> {
        let _ = rng;
        let mut out = Vec::new();
        for session in self.sessions.values_mut() {
            for event in session.link.tick(now) {
                if let LinkEvent::Datagram(bytes) = event {
                    out.push(bytes);
                }
            }
        }
        if let Some(h) = self.handshake.as_mut() {
            for event in h.link.tick(now) {
                if let LinkEvent::Datagram(bytes) = event {
                    out.push(bytes);
                }
            }
        }
        let due: Vec<usize> = self
            .subscriptions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                !s.dirty.is_empty()
                    || now.saturating_millis_since(s.last_report)
                        >= u64::from(s.max_interval_s).saturating_mul(1000)
            })
            .map(|(i, _)| i)
            .collect();
        for i in due {
            let Some(sub) = self.subscriptions.get_mut(i) else {
                continue;
            };
            let dirty = core::mem::take(&mut sub.dirty);
            sub.last_report = now;
            let (id, session) = (sub.id, sub.session);
            let reports: Vec<AttributeReport> = dirty
                .into_iter()
                .filter_map(|path| self.data(path).map(AttributeReport::Data))
                .collect();
            let report = ReportData {
                subscription_id: Some(id),
                attribute_reports: reports,
                event_reports: Vec::new(),
                more_chunked_messages: false,
                suppress_response: false,
            };
            let exchange = self.allocate_exchange();
            if let Some(s) = self.sessions.get_mut(&session) {
                if let Ok(d) = s.link.send(
                    now,
                    exchange,
                    ProtocolId::INTERACTION_MODEL,
                    ImOpcode::ReportData.byte(),
                    report.encode(),
                    true,
                ) {
                    out.extend(d);
                }
            }
        }
        out
    }

    // ---- handshakes ----

    fn on_unsecured<R: CryptoRng + ?Sized>(
        &mut self,
        now: Instant,
        datagram: &[u8],
        rng: &mut R,
        out: &mut Vec<Vec<u8>>,
    ) {
        let Ok(message) = UnsecuredMessage::decode(datagram) else {
            return;
        };
        let opcode = SecureChannelOpcode::from_byte(message.protocol.opcode);
        let starts = matches!(
            opcode,
            Some(SecureChannelOpcode::PbkdfParamRequest | SecureChannelOpcode::CaseSigma1)
        ) && message.protocol.initiator;
        if starts {
            let first = MessageCounter::new((rng.next_u32() & 0x0FFF_FFFF).saturating_add(1));
            self.handshake = Some(Handshake {
                link: Link::plain(
                    None,
                    message.source,
                    MrpConfig::default(),
                    first,
                    rng.next_u64(),
                ),
                exchange: ExchangeKey {
                    id: message.protocol.exchange_id,
                    we_initiated: false,
                },
                state: HandshakeState::Done,
            });
        }
        let Some(mut handshake) = self.handshake.take() else {
            return;
        };
        let Ok(events) = handshake.link.receive(now, datagram) else {
            self.handshake = Some(handshake);
            return;
        };
        for event in events {
            match event {
                LinkEvent::Datagram(bytes) => out.push(bytes),
                LinkEvent::Deliver(frame) => {
                    if frame.received_exchange() == handshake.exchange {
                        self.on_handshake(now, &mut handshake, frame, rng, out);
                    }
                }
                LinkEvent::Failed(_) => {}
            }
        }
        self.handshake = Some(handshake);
    }

    fn reply_handshake(
        now: Instant,
        handshake: &mut Handshake,
        opcode: SecureChannelOpcode,
        payload: Vec<u8>,
        out: &mut Vec<Vec<u8>>,
    ) {
        if let Ok(d) = handshake.link.send(
            now,
            handshake.exchange,
            ProtocolId::SECURE_CHANNEL,
            opcode.byte(),
            payload,
            true,
        ) {
            out.extend(d);
        }
    }

    fn on_handshake<R: CryptoRng + ?Sized>(
        &mut self,
        now: Instant,
        handshake: &mut Handshake,
        frame: MrpFrame,
        rng: &mut R,
        out: &mut Vec<Vec<u8>>,
    ) {
        let Some(opcode) = SecureChannelOpcode::from_byte(frame.header.opcode) else {
            return;
        };
        let state = core::mem::replace(&mut handshake.state, HandshakeState::Done);
        match (state, opcode) {
            (HandshakeState::Done, SecureChannelOpcode::PbkdfParamRequest) => {
                let Some((verifier, pbkdf)) = self.window.clone() else {
                    return;
                };
                let Some(local) = self.allocate_session() else {
                    return;
                };
                if let Ok((next, message)) = PaseVerifier::new(verifier, pbkdf, local, None)
                    .on_pbkdf_param_request(&frame.payload, rng)
                {
                    handshake.state = HandshakeState::AwaitPake1(Box::new(next));
                    Self::reply_handshake(now, handshake, message.opcode, message.payload, out);
                }
            }
            (HandshakeState::AwaitPake1(state), SecureChannelOpcode::PasePake1) => {
                if let Ok((next, message)) = state.on_pake1(&frame.payload, rng) {
                    handshake.state = HandshakeState::AwaitPake3(Box::new(next));
                    Self::reply_handshake(now, handshake, message.opcode, message.payload, out);
                }
            }
            (HandshakeState::AwaitPake3(state), SecureChannelOpcode::PasePake3) => {
                match state.on_pake3(&frame.payload) {
                    Ok((session, message)) => {
                        Self::reply_handshake(now, handshake, message.opcode, message.payload, out);
                        let identity = SessionIdentity {
                            local_session_id: session.local_session_id,
                            peer_session_id: session.peer_session_id,
                            local_node: NonceNodeId::UNSPECIFIED,
                            peer_node: NonceNodeId::UNSPECIFIED,
                        };
                        let link = Link::secured(
                            SessionRole::Responder,
                            session.keys,
                            identity,
                            MrpConfig::default(),
                            MessageCounter::new((rng.next_u32() & 0xFFFF).saturating_add(1)),
                            rng.next_u64(),
                        );
                        self.sessions.insert(
                            session.local_session_id,
                            Session {
                                link,
                                kind: SessionKind::Pase,
                            },
                        );
                    }
                    Err(e) => {
                        if let Some(report) = e.status_report() {
                            Self::reply_handshake(
                                now,
                                handshake,
                                SecureChannelOpcode::StatusReport,
                                report.encode(),
                                out,
                            );
                        }
                    }
                }
            }
            (HandshakeState::Done, SecureChannelOpcode::CaseSigma1) => {
                if self.commissioning.fabric().is_none() {
                    return;
                }
                let Some(local) = self.allocate_session() else {
                    return;
                };
                let Some(fabric) = self.commissioning.fabric() else {
                    return;
                };
                let mut responder = CaseResponder::new(fabric.credentials.clone(), local, None);
                for record in &fabric.resumption {
                    responder = responder.with_resumption_record(record.clone());
                }
                let reply = responder.on_sigma1(&frame.payload, &fabric.key, rng);
                match reply {
                    Ok(ResponderReply::Sigma2(next, message)) => {
                        handshake.state = HandshakeState::AwaitSigma3(next);
                        Self::reply_handshake(now, handshake, message.opcode, message.payload, out);
                    }
                    Ok(ResponderReply::Resumed(session, message)) => {
                        Self::reply_handshake(now, handshake, message.opcode, message.payload, out);
                        self.resumptions = self.resumptions.saturating_add(1);
                        self.install_case(*session, rng);
                    }
                    Err(e) => {
                        if let Some(report) = e.status_report() {
                            Self::reply_handshake(
                                now,
                                handshake,
                                SecureChannelOpcode::StatusReport,
                                report.encode(),
                                out,
                            );
                        }
                    }
                }
            }
            (HandshakeState::AwaitSigma3(state), SecureChannelOpcode::CaseSigma3) => {
                match state.on_sigma3(&frame.payload, Some(self.now_unix)) {
                    Ok((session, message)) => {
                        Self::reply_handshake(now, handshake, message.opcode, message.payload, out);
                        self.install_case(session, rng);
                    }
                    Err(e) => {
                        if let Some(report) = e.status_report() {
                            Self::reply_handshake(
                                now,
                                handshake,
                                SecureChannelOpcode::StatusReport,
                                report.encode(),
                                out,
                            );
                        }
                    }
                }
            }
            (_, SecureChannelOpcode::StatusReport) => {
                // The initiator's closing status report (after Sigma2Resume).
                if let Some(ack) = handshake.link.close_exchange(handshake.exchange) {
                    out.push(ack);
                }
            }
            (state, _) => handshake.state = state,
        }
    }

    fn install_case<R: CryptoRng + ?Sized>(
        &mut self,
        session: crate::case::CaseSession,
        rng: &mut R,
    ) {
        let identity = SessionIdentity {
            local_session_id: session.local_session_id,
            peer_session_id: session.peer_session_id,
            local_node: NonceNodeId::from(session.local_node_id),
            peer_node: NonceNodeId::from(session.peer_node_id),
        };
        if let Some(fabric) = self.commissioning.fabric_mut() {
            fabric
                .resumption
                .retain(|r| r.peer_node_id() != session.peer_node_id);
            fabric.resumption.push(session.resumption_record.clone());
        }
        let link = Link::secured(
            SessionRole::Responder,
            session.keys,
            identity,
            MrpConfig::default(),
            MessageCounter::new((rng.next_u32() & 0xFFFF).saturating_add(1)),
            rng.next_u64(),
        );
        self.sessions.insert(
            session.local_session_id,
            Session {
                link,
                kind: SessionKind::Case {
                    peer: session.peer_node_id,
                    cats: session.peer_case_auth_tags,
                },
            },
        );
    }

    // ---- interaction model ----

    fn send_on(
        &mut self,
        now: Instant,
        session: SecureSessionId,
        exchange: ExchangeKey,
        opcode: ImOpcode,
        payload: Vec<u8>,
        out: &mut Vec<Vec<u8>>,
    ) {
        if let Some(s) = self.sessions.get_mut(&session) {
            if let Ok(d) = s.link.send(
                now,
                exchange,
                ProtocolId::INTERACTION_MODEL,
                opcode.byte(),
                payload,
                true,
            ) {
                out.extend(d);
            }
        }
    }

    fn status(
        &mut self,
        now: Instant,
        session: SecureSessionId,
        exchange: ExchangeKey,
        status: ImStatus,
        out: &mut Vec<Vec<u8>>,
    ) {
        self.send_on(
            now,
            session,
            exchange,
            ImOpcode::StatusResponse,
            StatusResponse { status }.encode(),
            out,
        );
    }

    fn close(&mut self, session: SecureSessionId, exchange: ExchangeKey, out: &mut Vec<Vec<u8>>) {
        if let Some(s) = self.sessions.get_mut(&session) {
            if let Some(ack) = s.link.close_exchange(exchange) {
                out.push(ack);
            }
        }
    }

    fn admitted(&self, session: SecureSessionId) -> bool {
        let Some(s) = self.sessions.get(&session) else {
            return false;
        };
        match &s.kind {
            SessionKind::Pase => true,
            SessionKind::Case { peer, cats } => {
                let Some(fabric) = self.commissioning.fabric() else {
                    return false;
                };
                let subject = fabric.admin_subject;
                if subject & 0xFFFF_FFFF_0000_0000 == 0xFFFF_FFFD_0000_0000 {
                    cats.iter()
                        .any(|c| u64::from(c.get()) == subject & 0xFFFF_FFFF)
                } else {
                    peer.get() == subject
                }
            }
        }
    }

    fn on_secure<R: CryptoRng + ?Sized>(
        &mut self,
        now: Instant,
        session: SecureSessionId,
        frame: MrpFrame,
        rng: &mut R,
        out: &mut Vec<Vec<u8>>,
    ) {
        let exchange = frame.received_exchange();
        if frame.header.protocol != ProtocolId::INTERACTION_MODEL {
            return;
        }
        let Some(opcode) = ImOpcode::from_byte(frame.header.opcode) else {
            return;
        };
        if exchange.we_initiated {
            // A status response to one of our reports, or to a subscription priming chunk.
            if opcode == ImOpcode::StatusResponse {
                self.continue_subscribe(now, session, exchange, out);
            }
            return;
        }
        if opcode != ImOpcode::StatusResponse && !self.admitted(session) {
            self.status(now, session, exchange, ImStatus::UNSUPPORTED_ACCESS, out);
            return;
        }
        let payload = frame.payload;
        match opcode {
            ImOpcode::TimedRequest => match TimedRequest::decode(&payload) {
                Ok(request) => {
                    self.timed.insert(
                        (session, exchange.id),
                        now.saturating_add_millis(u64::from(request.timeout_ms.get())),
                    );
                    self.status(now, session, exchange, ImStatus::SUCCESS, out);
                }
                Err(_) => self.status(now, session, exchange, ImStatus::INVALID_ACTION, out),
            },
            ImOpcode::InvokeRequest => {
                let Ok(request) = InvokeRequest::decode(&payload) else {
                    self.status(now, session, exchange, ImStatus::INVALID_ACTION, out);
                    return;
                };
                if let Err(status) = self.check_timed(now, session, exchange, request.is_timed()) {
                    self.status(now, session, exchange, status, out);
                    return;
                }
                let mut items = Vec::new();
                for command in request.commands() {
                    let needs_timed = command.path.cluster == door_lock::ID
                        || command.path.cluster == administrator_commissioning::ID;
                    if needs_timed && !request.is_timed() {
                        items.push(status_item(command.path, ImStatus::NEEDS_TIMED_INTERACTION));
                        continue;
                    }
                    self.invocations.push(SimInvocation {
                        path: command.path,
                        timed: request.is_timed(),
                    });
                    items.push(self.invoke(now, session, command, rng));
                }
                let response = InvokeResponse {
                    suppress_response: false,
                    invoke_responses: items,
                    more_chunked_messages: false,
                };
                self.send_on(
                    now,
                    session,
                    exchange,
                    ImOpcode::InvokeResponse,
                    response.encode(),
                    out,
                );
            }
            ImOpcode::WriteRequest => {
                let Ok(request) = WriteRequest::decode(&payload) else {
                    self.status(now, session, exchange, ImStatus::INVALID_ACTION, out);
                    return;
                };
                if let Err(status) = self.check_timed(now, session, exchange, request.is_timed()) {
                    self.status(now, session, exchange, status, out);
                    return;
                }
                let mut statuses = Vec::new();
                for write in request.writes() {
                    let status = match write.path.concrete() {
                        Some(path) if self.attributes.contains_key(&path) => {
                            self.set_attribute(path, write.data.clone());
                            ImStatus::SUCCESS
                        }
                        _ => ImStatus::UNSUPPORTED_ATTRIBUTE,
                    };
                    statuses.push(AttributeStatus {
                        path: write.path,
                        status: StatusIb {
                            status,
                            cluster_status: None,
                        },
                    });
                }
                let response = WriteResponse {
                    write_responses: statuses,
                };
                self.send_on(
                    now,
                    session,
                    exchange,
                    ImOpcode::WriteResponse,
                    response.encode(),
                    out,
                );
            }
            ImOpcode::ReadRequest => {
                let Ok(request) = ReadRequest::decode(&payload) else {
                    self.status(now, session, exchange, ImStatus::INVALID_ACTION, out);
                    return;
                };
                let reports =
                    self.collect(&request.attribute_requests, &request.data_version_filters);
                let report = ReportData {
                    subscription_id: None,
                    attribute_reports: reports,
                    event_reports: Vec::new(),
                    more_chunked_messages: false,
                    suppress_response: true,
                };
                self.send_on(
                    now,
                    session,
                    exchange,
                    ImOpcode::ReportData,
                    report.encode(),
                    out,
                );
            }
            ImOpcode::SubscribeRequest => {
                let Ok(request) = SubscribeRequest::decode(&payload) else {
                    self.status(now, session, exchange, ImStatus::INVALID_ACTION, out);
                    return;
                };
                if !request.keep_subscriptions {
                    // One controller: a fresh subscription replaces every earlier one.
                    self.subscriptions.clear();
                    self.pending_subscribes.retain(|(s, _), _| *s == session);
                }
                let reports =
                    self.collect(&request.attribute_requests, &request.data_version_filters);
                let mut chunks: Vec<ReportData> = reports
                    .chunks(CHUNK_ITEMS)
                    .map(|c| ReportData {
                        subscription_id: None,
                        attribute_reports: c.to_vec(),
                        event_reports: Vec::new(),
                        more_chunked_messages: true,
                        suppress_response: false,
                    })
                    .collect();
                if chunks.is_empty() {
                    chunks.push(ReportData::default());
                }
                self.next_subscription = self.next_subscription.wrapping_add(1);
                let id = SubscriptionId::new(self.next_subscription);
                for c in &mut chunks {
                    c.subscription_id = Some(id);
                }
                if let Some(last) = chunks.last_mut() {
                    last.more_chunked_messages = false;
                }
                chunks.reverse();
                let first = chunks.pop();
                self.pending_subscribes.insert(
                    (session, exchange.id),
                    PendingSubscribe {
                        session,
                        chunks,
                        id,
                        max_interval_s: request.max_interval_ceiling_s.max(1),
                    },
                );
                if let Some(first) = first {
                    self.send_on(
                        now,
                        session,
                        exchange,
                        ImOpcode::ReportData,
                        first.encode(),
                        out,
                    );
                }
            }
            ImOpcode::StatusResponse => {
                self.continue_subscribe(now, session, exchange, out);
            }
            _ => self.status(now, session, exchange, ImStatus::INVALID_ACTION, out),
        }
    }

    fn continue_subscribe(
        &mut self,
        now: Instant,
        session: SecureSessionId,
        exchange: ExchangeKey,
        out: &mut Vec<Vec<u8>>,
    ) {
        let Some(mut pending) = self.pending_subscribes.remove(&(session, exchange.id)) else {
            self.close(session, exchange, out);
            return;
        };
        match pending.chunks.pop() {
            Some(chunk) => {
                self.send_on(
                    now,
                    session,
                    exchange,
                    ImOpcode::ReportData,
                    chunk.encode(),
                    out,
                );
                self.pending_subscribes
                    .insert((session, exchange.id), pending);
            }
            None => {
                let response = SubscribeResponse {
                    subscription_id: pending.id,
                    max_interval_s: pending.max_interval_s,
                };
                self.send_on(
                    now,
                    session,
                    exchange,
                    ImOpcode::SubscribeResponse,
                    response.encode(),
                    out,
                );
                self.subscriptions.push(Subscription {
                    id: pending.id,
                    session: pending.session,
                    max_interval_s: pending.max_interval_s,
                    last_report: now,
                    dirty: Vec::new(),
                });
            }
        }
    }

    fn check_timed(
        &mut self,
        now: Instant,
        session: SecureSessionId,
        exchange: ExchangeKey,
        timed: bool,
    ) -> Result<(), ImStatus> {
        let window = self.timed.remove(&(session, exchange.id));
        match (timed, window) {
            (false, None) => Ok(()),
            (true, Some(deadline)) if now < deadline => Ok(()),
            (true, Some(_)) => Err(ImStatus::TIMEOUT),
            _ => Err(ImStatus::TIMED_REQUEST_MISMATCH),
        }
    }

    fn data(&self, path: ConcreteAttributePath) -> Option<AttributeData> {
        let value = self.attributes.get(&path)?;
        let version = self.versions.get(&ClusterPath {
            endpoint: path.endpoint,
            cluster: path.cluster,
        })?;
        Some(AttributeData {
            data_version: Some(DataVersion::new(*version)),
            path: AttributePath::from(path),
            data: value.clone(),
        })
    }

    fn collect(
        &self,
        paths: &[AttributePath],
        filters: &[DataVersionFilter],
    ) -> Vec<AttributeReport> {
        let mut out = Vec::new();
        for path in self.attributes.keys() {
            let wanted = paths.iter().any(|p| {
                p.endpoint.is_none_or(|e| e == path.endpoint)
                    && p.cluster.is_none_or(|c| c == path.cluster)
                    && p.attribute.is_none_or(|a| a == path.attribute)
            });
            let cluster = ClusterPath {
                endpoint: path.endpoint,
                cluster: path.cluster,
            };
            let unchanged = filters.iter().any(|f| {
                f.path == cluster && self.versions.get(&cluster) == Some(&f.data_version.get())
            });
            if wanted && !unchanged {
                if let Some(d) = self.data(*path) {
                    out.push(AttributeReport::Data(d));
                }
            }
        }
        out
    }

    fn invoke<R: CryptoRng + ?Sized>(
        &mut self,
        now: Instant,
        session: SecureSessionId,
        command: &CommandData,
        rng: &mut R,
    ) -> InvokeResponseItem {
        let _ = now;
        let path = command.path;
        let ep = path.endpoint;
        let at = |cluster, attribute| ConcreteAttributePath {
            endpoint: ep,
            cluster,
            attribute,
        };
        let ok = status_item(path, ImStatus::SUCCESS);
        let bad = status_item(path, ImStatus::INVALID_COMMAND);
        let has = |node: &Self, cluster| {
            node.attributes
                .keys()
                .any(|p| p.endpoint == ep && p.cluster == cluster)
        };
        if !has(self, path.cluster) {
            return status_item(path, ImStatus::UNSUPPORTED_CLUSTER);
        }
        let (cluster, id) = (path.cluster, path.command);
        if cluster == on_off::ID {
            let current = self
                .attributes
                .get(&at(on_off::ID, on_off::ON_OFF))
                .and_then(TlvValue::as_bool)
                .unwrap_or(false);
            let next = if id == On::COMMAND {
                true
            } else if id == Off::COMMAND {
                false
            } else if id == Toggle::COMMAND {
                !current
            } else {
                return status_item(path, ImStatus::UNSUPPORTED_COMMAND);
            };
            self.set_attribute(at(on_off::ID, on_off::ON_OFF), TlvValue::Bool(next));
            return ok;
        }
        if cluster == level_control::ID {
            let fields = if id == MoveToLevelWithOnOff::COMMAND {
                MoveToLevelWithOnOff::from_command_data(command).map(|c| (c.0, true))
            } else if id == MoveToLevel::COMMAND {
                MoveToLevel::from_command_data(command).map(|c| (c.0, false))
            } else {
                return status_item(path, ImStatus::UNSUPPORTED_COMMAND);
            };
            let Ok((fields, with_on_off)) = fields else {
                return bad;
            };
            let level = fields.level.get();
            self.set_attribute(
                at(level_control::ID, level_control::CURRENT_LEVEL),
                uint(level),
            );
            if with_on_off && has(self, on_off::ID) {
                self.set_attribute(at(on_off::ID, on_off::ON_OFF), TlvValue::Bool(level > 1));
            }
            return ok;
        }
        if cluster == color_control::ID {
            if let Ok(c) = MoveToHueAndSaturation::from_command_data(command) {
                self.set_attribute(at(cluster, color_control::CURRENT_HUE), uint(c.hue.get()));
                self.set_attribute(
                    at(cluster, color_control::CURRENT_SATURATION),
                    uint(c.saturation.get()),
                );
                self.set_attribute(at(cluster, color_control::COLOR_MODE), uint(0u8));
                return ok;
            }
            if let Ok(c) = MoveToColorTemperature::from_command_data(command) {
                self.set_attribute(
                    at(cluster, color_control::COLOR_TEMPERATURE_MIREDS),
                    uint(c.color_temperature_mireds.get()),
                );
                self.set_attribute(at(cluster, color_control::COLOR_MODE), uint(2u8));
                return ok;
            }
            if let Ok(c) = MoveToColor::from_command_data(command) {
                self.set_attribute(at(cluster, color_control::CURRENT_X), uint(c.color_x.get()));
                self.set_attribute(at(cluster, color_control::CURRENT_Y), uint(c.color_y.get()));
                self.set_attribute(at(cluster, color_control::COLOR_MODE), uint(1u8));
                return ok;
            }
            return status_item(path, ImStatus::UNSUPPORTED_COMMAND);
        }
        if cluster == door_lock::ID {
            let state = if id == door_lock::LockDoor::COMMAND {
                door_lock::LockState::Locked
            } else if id == door_lock::UnlockDoor::COMMAND {
                door_lock::LockState::Unlocked
            } else {
                return status_item(path, ImStatus::UNSUPPORTED_COMMAND);
            };
            self.set_attribute(at(cluster, door_lock::LOCK_STATE), uint(state.raw()));
            return ok;
        }
        if cluster == window_covering::ID {
            let target = if id == UpOrOpen::COMMAND {
                Some(0u16)
            } else if id == DownOrClose::COMMAND {
                Some(10_000)
            } else if id == StopMotion::COMMAND {
                None
            } else if let Ok(c) = GoToLiftPercentage::from_command_data(command) {
                Some(c.lift_percent_100ths.get())
            } else {
                return status_item(path, ImStatus::UNSUPPORTED_COMMAND);
            };
            if let Some(target) = target {
                self.set_attribute(
                    at(
                        cluster,
                        window_covering::TARGET_POSITION_LIFT_PERCENT_100THS,
                    ),
                    uint(target),
                );
                self.set_attribute(
                    at(
                        cluster,
                        window_covering::CURRENT_POSITION_LIFT_PERCENT_100THS,
                    ),
                    uint(target),
                );
            }
            return ok;
        }
        if cluster == general_commissioning::ID {
            return self.general_commissioning(session, command);
        }
        if cluster == operational_credentials::ID {
            return self.operational_credentials(session, command, rng);
        }
        if cluster == administrator_commissioning::ID {
            let Ok(c) = OpenCommissioningWindow::from_command_data(command) else {
                return status_item(path, ImStatus::UNSUPPORTED_COMMAND);
            };
            self.window = Some((
                c.pake_passcode_verifier,
                PbkdfParameters {
                    iterations: c.iterations,
                    salt: c.salt,
                },
            ));
            return ok;
        }
        status_item(path, ImStatus::UNSUPPORTED_COMMAND)
    }

    fn general_commissioning(
        &mut self,
        session: SecureSessionId,
        command: &CommandData,
    ) -> InvokeResponseItem {
        let path = command.path;
        let response_ok = |c: CommissioningError| BoundedText::new("").map(|t| (c, t));
        if let Ok(arm) = ArmFailSafe::from_command_data(command) {
            if arm.expiry_length_s == 0 {
                self.commissioning.disarm();
            } else if let Some(state) = self.commissioning.fail_safe_mut() {
                if matches!(state, FailSafeState::Disarmed) {
                    *state = FailSafeState::Armed {
                        csr_key: None,
                        pending_root: None,
                    };
                }
            }
            let Some((error_code, debug_text)) = response_ok(CommissioningError::Ok) else {
                return status_item(path, ImStatus::FAILURE);
            };
            return command_item(
                ROOT,
                &ArmFailSafeResponse {
                    error_code,
                    debug_text,
                },
            );
        }
        if CommissioningComplete::from_command_data(command).is_ok() {
            let over_case = matches!(
                self.sessions.get(&session).map(|s| &s.kind),
                Some(SessionKind::Case { .. })
            );
            let code = if over_case && self.commissioning.commit() {
                self.window = None;
                self.handshake = None;
                CommissioningError::Ok
            } else {
                CommissioningError::from_raw(3)
            };
            let Some((error_code, debug_text)) = response_ok(code) else {
                return status_item(path, ImStatus::FAILURE);
            };
            return command_item(
                ROOT,
                &CommissioningCompleteResponse {
                    error_code,
                    debug_text,
                },
            );
        }
        status_item(path, ImStatus::UNSUPPORTED_COMMAND)
    }

    fn challenge(&self, session: SecureSessionId) -> Option<AttestationChallenge> {
        self.sessions
            .get(&session)
            .and_then(|s| s.link.keys())
            .map(|k| k.attestation_challenge().clone())
    }

    fn operational_credentials<R: CryptoRng + ?Sized>(
        &mut self,
        session: SecureSessionId,
        command: &CommandData,
        rng: &mut R,
    ) -> InvokeResponseItem {
        let path = command.path;
        let failure = status_item(path, ImStatus::FAILURE);
        if let Ok(request) = CertificateChainRequest::from_command_data(command) {
            let certificate = match request.certificate_type {
                CertificateType::Dac => self.dac.clone(),
                CertificateType::Pai => self.pai.clone(),
            };
            return command_item(ROOT, &CertificateChainResponse { certificate });
        }
        if let Ok(request) = AttestationRequest::from_command_data(command) {
            let Some(challenge) = self.challenge(session) else {
                return failure;
            };
            let elements = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(vec![0x30, 0x00]))
                .and_then(|s| {
                    s.with_context(2, TlvValue::Bytes(request.attestation_nonce.to_vec()))
                })
                .and_then(|s| s.with_context(3, TlvValue::UInt(0)));
            let Ok(elements) = elements else {
                return failure;
            };
            let elements = TlvElement::anonymous(TlvValue::Structure(elements)).to_bytes();
            let mut signed = elements.clone();
            signed.extend_from_slice(challenge.expose_secret());
            let Ok(signature) = self.dac_key.sign(&signed) else {
                return failure;
            };
            return command_item(
                ROOT,
                &AttestationResponse {
                    attestation_elements: elements,
                    attestation_signature: signature,
                },
            );
        }
        if let Ok(request) = CsrRequest::from_command_data(command) {
            if !self.fail_safe_armed() {
                return status_item(path, ImStatus::FAILSAFE_REQUIRED);
            }
            let Some(challenge) = self.challenge(session) else {
                return failure;
            };
            let key = PrivateKey::generate(rng);
            let Ok(csr) = build_csr(&key) else {
                return failure;
            };
            let Ok(elements) = (NocsrElements {
                csr,
                csr_nonce: request.csr_nonce,
            })
            .encode() else {
                return failure;
            };
            let mut signed = elements.clone();
            signed.extend_from_slice(challenge.expose_secret());
            let Ok(signature) = self.dac_key.sign(&signed) else {
                return failure;
            };
            let Some(FailSafeState::Armed { csr_key, .. }) = self.commissioning.fail_safe_mut()
            else {
                return failure;
            };
            *csr_key = Some(key);
            return command_item(
                ROOT,
                &CsrResponse {
                    nocsr_elements: elements,
                    attestation_signature: signature,
                },
            );
        }
        if let Ok(request) = AddTrustedRootCertificate::from_command_data(command) {
            let Some(FailSafeState::Armed { pending_root, .. }) =
                self.commissioning.fail_safe_mut()
            else {
                return status_item(path, ImStatus::FAILSAFE_REQUIRED);
            };
            return match MatterCert::decode_tlv(&request.root_ca_certificate) {
                Ok(root) => {
                    *pending_root = Some(Box::new(root));
                    status_item(path, ImStatus::SUCCESS)
                }
                Err(_) => status_item(path, ImStatus::INVALID_COMMAND),
            };
        }
        if let Ok(request) = AddNoc::from_command_data(command) {
            let status = self.add_noc(&request);
            let fabric_index = self.commissioning.fabric().map(|f| f.index);
            return command_item(
                ROOT,
                &NocResponse {
                    status_code: status,
                    fabric_index: if status == NocStatus::Ok {
                        fabric_index
                    } else {
                        None
                    },
                    debug_text: None,
                },
            );
        }
        if let Ok(request) = UpdateFabricLabel::from_command_data(command) {
            let Some(fabric) = self.commissioning.fabric_mut() else {
                return command_item(
                    ROOT,
                    &NocResponse {
                        status_code: NocStatus::InvalidFabricIndex,
                        fabric_index: None,
                        debug_text: None,
                    },
                );
            };
            fabric.label = request.label;
            let index = fabric.index;
            return command_item(
                ROOT,
                &NocResponse {
                    status_code: NocStatus::Ok,
                    fabric_index: Some(index),
                    debug_text: None,
                },
            );
        }
        if let Ok(request) = RemoveFabric::from_command_data(command) {
            let matches = self.commissioning.remove(request.fabric_index);
            return command_item(
                ROOT,
                &NocResponse {
                    status_code: if matches {
                        NocStatus::Ok
                    } else {
                        NocStatus::InvalidFabricIndex
                    },
                    fabric_index: matches.then_some(request.fabric_index),
                    debug_text: None,
                },
            );
        }
        status_item(path, ImStatus::UNSUPPORTED_COMMAND)
    }

    fn add_noc(&mut self, request: &AddNoc) -> NocStatus {
        let SimCommissioningState::Uncommissioned(FailSafeState::Armed {
            pending_root,
            csr_key,
        }) = &mut self.commissioning
        else {
            return if self.is_commissioned() && self.fail_safe_armed() {
                NocStatus::TableFull
            } else {
                NocStatus::MissingCsr
            };
        };
        let (Some(root), Some(key)) = (pending_root.as_deref().cloned(), csr_key.take()) else {
            return NocStatus::MissingCsr;
        };
        let Ok(noc) = MatterCert::decode_tlv(&request.noc_value) else {
            return NocStatus::InvalidNoc;
        };
        if noc.public_key() != &key.public_key() {
            return NocStatus::InvalidPublicKey;
        }
        if verify_chain(&noc, None, &root, Some(self.now_unix)).is_err() {
            return NocStatus::InvalidNoc;
        }
        let ipk: Ipk = request.ipk_value.clone();
        let Ok(credentials) = CaseCredentials::from_epoch_key(root, None, noc, &ipk) else {
            return NocStatus::InvalidNoc;
        };
        let Some(index) = FabricIndex::new(1) else {
            return NocStatus::TableFull;
        };
        self.commissioning = SimCommissioningState::Provisional(Box::new(Fabric {
            index,
            credentials,
            key,
            admin_subject: request.case_admin_subject,
            label: BoundedText::default(),
            resumption: Vec::new(),
        }));
        NocStatus::Ok
    }
}

fn device_type(id: u32) -> TlvValue {
    let s = TlvStructure::new()
        .with_context(0, TlvValue::UInt(u64::from(id)))
        .and_then(|s| s.with_context(1, TlvValue::UInt(1)));
    TlvValue::Structure(s.unwrap_or_default())
}

fn status_item(path: CommandPath, status: ImStatus) -> InvokeResponseItem {
    InvokeResponseItem::Status(CommandStatus {
        path,
        status: StatusIb {
            status,
            cluster_status: None,
        },
        command_ref: None,
    })
}

fn command_item<C: ClusterCommand>(endpoint: EndpointId, command: &C) -> InvokeResponseItem {
    match command.to_command_data(endpoint) {
        Ok(data) => InvokeResponseItem::Command(data),
        Err(_) => status_item(
            CommandPath {
                endpoint,
                cluster: C::CLUSTER,
                command: C::COMMAND,
            },
            ImStatus::FAILURE,
        ),
    }
}
