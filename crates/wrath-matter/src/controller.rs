//! The Matter controller as one sans-IO reducer.
//!
//! [`MatterController::step`] takes the current time, one [`ControllerInput`] and an injected
//! random source, and returns the [`ControllerOutput`]s the shell must carry out: datagrams to
//! send, the next time to wake it, records to persist, attribute reports, replies to
//! requests and commissioning progress. It never opens a socket, reads a clock or touches a
//! file, so a test drives exactly the code that runs in production with a fake clock and a
//! simulated node.
//!
//! What it orchestrates:
//!
//! * **Commissioning** over PASE: `PBKDFParamRequest` to `Pake3`, then `ArmFailSafe`, the
//!   device attestation chain (DAC to PAI to a trusted PAA, the attestation signature over
//!   the PASE challenge and our nonce, fail-closed), `CSRRequest`, a NOC signed by the fabric
//!   root, `AddTrustedRootCertificate`, `AddNOC`, then CASE and `CommissioningComplete`. Any
//!   failure after the fail-safe is armed disarms it (`ArmFailSafe` with expiry 0) so the
//!   device rolls back.
//! * **CASE** to commissioned nodes, offering Sigma2 resumption whenever a resumption record
//!   is held, and persisting the fresh record each time.
//! * **One wildcard subscription per node**, with the liveness timeout derived from the
//!   negotiated maximum interval, and a resubscribe (with data version filters) after CASE is
//!   re-established when it lapses.
//! * **Invoke, Write and Read**, timed when asked and always timed for Door Lock and
//!   Administrator Commissioning commands, whatever the caller asked for.
//! * **Multi-admin sharing** with `OpenCommissioningWindow` (a fresh random passcode and
//!   SPAKE2+ verifier), and **removal** with `RemoveFabric`.
//!
//! Every message travels over [`crate::mrp`], so acknowledgements, retransmissions and
//! duplicate suppression behave as the specification asks.
//!
//! Not yet here: the Certification Declaration's CMS signature (the DAC chain, the
//! attestation signature and the nonce are checked), ICD check-in, and group messaging.

use core::fmt;
use core::num::NonZeroU16;
use std::collections::{BTreeMap, VecDeque};

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::attest::{
    verify_attestation_signature, verify_certification_declaration,
    verify_device_attestation_with_revocation, AttestationError, AttestedDevice, CdTrustStore,
    PaaTrustStore, ReportedIdentity, RevocationList,
};
use crate::case::{
    CaseCredentials, CaseError, CaseHandshake, CaseInitiator, ResumptionId, ResumptionRecord,
};
use crate::cert::{
    generate_rcac, issue_noc, verify_chain, verify_csr_response, CaseAuthTag, CertError,
    CertValidity, MatterCert, NocParams, RcacParams, VerifiedCsr,
};
use crate::clock::{Instant, UnixTime};
use crate::clusters::administrator_commissioning::{CommissioningTimeout, OpenCommissioningWindow};
use crate::clusters::general_commissioning::{
    ArmFailSafe, ArmFailSafeResponse, CommissioningComplete, CommissioningCompleteResponse,
};
use crate::clusters::operational_credentials::{
    AddNoc, AddTrustedRootCertificate, AttestationRequest, AttestationResponse,
    CertificateChainRequest, CertificateChainResponse, CertificateType, CsrRequest, CsrResponse,
    NocResponse, NocStatus, RemoveFabric, UpdateFabricLabel,
};
use crate::clusters::{
    basic_information, door_lock, BoundedText, ClusterAttribute, ClusterCommand, ClusterError,
    FabricIndex, TimedCommand, UntimedCommand,
};
use crate::crypto::{CryptoError, PrivateKey, Signer};
use crate::ids::{
    ExchangeId, FabricId, IdError, MessageCounter, NodeId, ProductId, SecureSessionId, VendorId,
    WireNodeId,
};
use crate::im::{
    AssembledReport, Assembly, AttributeCache, AttributeData, AttributePath, AttributeReport,
    ChunkLimits, CommandData, ConcreteAttributePath, DataVersion, EventPath, ImError, ImOpcode,
    ImStatus, InvokeRequest, InvokeResponse, InvokeResponseItem, PendingTimed, ReadRequest,
    ReportAssembler, ReportData, StatusResponse, SubscribeRequest, SubscribeResponse,
    SubscriptionId, TimedRequest, WriteRequest, WriteResponse,
};
use crate::link::{peer_timing, Link, LinkError, LinkEvent};
use crate::message::{MessageHeader, ProtocolId};
use crate::mrp::{ExchangeKey, MrpConfig, MrpFrame};
use crate::onboarding::{Discriminator, ManualPairingCode, OnboardingPayload, Passcode};
use crate::pase::{PaseError, PaseHandshake};
use crate::secret::{compressed_fabric_id, Ipk, RootKey, SharedSecret};
use crate::secure_channel::{Pbkdf2Iterations, Pbkdf2Salt, SecureChannelOpcode};
use crate::secured::{NonceNodeId, SessionIdentity, SessionRole};
use crate::spake2p::ProverSecrets;
use crate::tlv::{TlvElement, TlvError, TlvStructure, TlvTag, TlvValue};

/// Where a node is on the network, as the shell names it (for example `"[fd00::1]:5540"`).
/// Opaque to the core; at most 128 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerAddress(String);

impl PeerAddress {
    /// Longest address accepted.
    pub const MAX_LEN: usize = 128;

    /// Wraps a shell address, refusing an empty or overlong one.
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        (!text.is_empty() && text.len() <= Self::MAX_LEN).then_some(PeerAddress(text))
    }

    /// The address text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The shell's id for a request; echoed in the [`ControllerOutput::Reply`] that answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

/// The current time, as the shell reads it: a monotonic instant for timers and calendar
/// time for certificate validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// Monotonic milliseconds.
    pub monotonic: Instant,
    /// Calendar time.
    pub unix: UnixTime,
}

/// Why a request or a commissioning failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControllerError {
    /// No such node.
    #[error("node {0} is not on this fabric")]
    UnknownNode(NodeId),
    /// The node already exists or is being commissioned.
    #[error("node {0} is already known")]
    NodeExists(NodeId),
    /// The request did not complete in time.
    #[error("the node did not answer in time")]
    Timeout,
    /// The node stopped acknowledging messages, or the session closed.
    #[error("the node is unreachable")]
    Unreachable,
    /// The node answered with a failure status.
    #[error("the node refused with status {status:#04x}")]
    Status {
        /// The IM status.
        status: u8,
        /// A cluster-specific status, if any.
        cluster_status: Option<u8>,
    },
    /// The node answered something this request cannot use.
    #[error("unexpected answer from the node")]
    UnexpectedResponse,
    /// A commissioning cluster reported failure.
    #[error("commissioning step {step:?} failed with code {code}")]
    CommissioningRefused {
        /// The step.
        step: CommissionStep,
        /// The error code the device returned.
        code: u8,
    },
    /// Device attestation failed (fail-closed).
    #[error("device attestation failed: {0}")]
    Attestation(#[from] AttestationError),
    /// The attestation response did not carry our nonce.
    #[error("attestation response does not carry our nonce")]
    AttestationNonce,
    /// PASE failed (wrong passcode, or a malformed peer).
    #[error(transparent)]
    Pase(#[from] PaseError),
    /// CASE failed.
    #[error(transparent)]
    Case(#[from] CaseError),
    /// A certificate problem.
    #[error(transparent)]
    Cert(#[from] CertError),
    /// A key problem.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A malformed Interaction Model message.
    #[error(transparent)]
    Im(#[from] ImError),
    /// A malformed cluster payload.
    #[error(transparent)]
    Cluster(#[from] ClusterError),
    /// A TLV problem while building a message.
    #[error(transparent)]
    Tlv(#[from] TlvError),
    /// An id was out of range.
    #[error(transparent)]
    Id(#[from] IdError),
    /// The session refused a send.
    #[error(transparent)]
    Link(#[from] LinkError),
    /// A persisted record did not parse.
    #[error("persisted record is malformed: {0}")]
    Record(&'static str),
    /// The node was removed or the request was cancelled.
    #[error("the request was cancelled")]
    Cancelled,
}

/// Where a commissioning is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommissionStep {
    /// SPAKE2+ with the setup passcode.
    EstablishingPase,
    /// Reading the vendor and product ids the device reports.
    ReadingBasicInformation,
    /// Arming the fail-safe.
    ArmingFailSafe,
    /// Fetching the DAC and PAI.
    RequestingCertificates,
    /// Checking the attestation chain and signature.
    VerifyingAttestation,
    /// Asking for a CSR and signing the NOC.
    RequestingCsr,
    /// Installing the fabric root.
    AddingTrustedRoot,
    /// Installing the NOC.
    AddingNoc,
    /// CASE to the new operational identity.
    EstablishingCase,
    /// Setting the fabric label via `UpdateFabricLabel`.
    UpdatingFabricLabel,
    /// `CommissioningComplete`.
    CompletingCommissioning,
    /// Done.
    Complete,
    /// Disarming the fail-safe after a failure.
    RollingBack,
}

/// What to ask a node.
#[derive(Debug, Clone, PartialEq)]
pub enum NodeCommand {
    /// Invoke one command. `timed` is forced on for Door Lock and Administrator
    /// Commissioning commands.
    Invoke {
        /// The command.
        command: CommandData,
        /// Send inside a timed interaction.
        timed: bool,
    },
    /// Write attributes. Every path must be concrete.
    Write {
        /// The values.
        attributes: Vec<AttributeData>,
        /// Send inside a timed interaction.
        timed: bool,
    },
    /// Read attributes.
    Read {
        /// The paths (wildcards allowed).
        attributes: Vec<AttributePath>,
    },
}

impl NodeCommand {
    /// Invokes a typed command on `endpoint`, timed when the command requires it.
    pub fn invoke<C: ClusterCommand>(
        endpoint: crate::im::EndpointId,
        command: &C,
    ) -> Result<Self, ClusterError> {
        Ok(NodeCommand::Invoke {
            command: command.to_command_data(endpoint)?,
            timed: C::TIMED,
        })
    }

    /// Invokes a compile-time verified [`UntimedCommand`] on `endpoint`.
    ///
    /// Timed-only commands such as `DoorLock::LockDoor` fail to compile:
    ///
    /// ```compile_fail
    /// use wrath_matter::clusters::door_lock::LockDoor;
    /// use wrath_matter::controller::NodeCommand;
    /// use wrath_matter::im::EndpointId;
    ///
    /// let _ = NodeCommand::invoke_untimed(EndpointId::new(1), &LockDoor::default());
    /// ```
    pub fn invoke_untimed<C: UntimedCommand>(
        endpoint: crate::im::EndpointId,
        command: &C,
    ) -> Result<Self, ClusterError> {
        Ok(NodeCommand::Invoke {
            command: command.to_untimed_command_data(endpoint)?.into_inner(),
            timed: false,
        })
    }

    /// Invokes a compile-time verified [`TimedCommand`] on `endpoint`, always inside a timed
    /// interaction.
    pub fn invoke_timed<C: TimedCommand>(
        endpoint: crate::im::EndpointId,
        command: &C,
    ) -> Result<Self, ClusterError> {
        Ok(NodeCommand::Invoke {
            command: command.to_timed_command_data(endpoint)?.into_inner(),
            timed: true,
        })
    }

    /// Writes one typed attribute value on `endpoint`.
    pub fn write<A: ClusterAttribute>(endpoint: crate::im::EndpointId, value: &A) -> Self {
        NodeCommand::Write {
            attributes: vec![AttributeData {
                data_version: None,
                path: AttributePath::from(ConcreteAttributePath {
                    endpoint,
                    cluster: A::CLUSTER,
                    attribute: value.id(),
                }),
                data: value.to_tlv(),
            }],
            timed: false,
        }
    }
}

/// One input to the reducer.
#[derive(Debug, Clone)]
pub enum ControllerInput {
    /// A datagram arrived.
    Datagram {
        /// Who sent it.
        from: PeerAddress,
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// Time passed (the shell's timer fired).
    Tick,
    /// An untrusted operational DNS-SD candidate. Only CASE can confirm it.
    Rediscover {
        /// Commissioned node on this fabric.
        node: NodeId,
        /// New destination to try.
        address: PeerAddress,
    },
    /// Commission a device that is on the network and in commissioning mode.
    Commission {
        /// Correlates the reply.
        request: RequestId,
        /// Where the device is.
        address: PeerAddress,
        /// The setup code (QR or manual).
        payload: OnboardingPayload,
    },
    /// Ask a commissioned node something.
    Command {
        /// Correlates the reply.
        request: RequestId,
        /// The node.
        node: NodeId,
        /// What to ask.
        command: NodeCommand,
    },
    /// Open an enhanced commissioning window so another ecosystem can join the node.
    OpenWindow {
        /// Correlates the reply.
        request: RequestId,
        /// The node.
        node: NodeId,
        /// How long the window stays open.
        timeout: CommissioningTimeout,
    },
    /// Remove this fabric from the node (`RemoveFabric`), then forget it.
    RemoveNode {
        /// Correlates the reply.
        request: RequestId,
        /// The node.
        node: NodeId,
    },
}

/// A successful answer.
#[derive(Debug, Clone, PartialEq)]
pub enum ControllerReply {
    /// An invoke's response items (all successful).
    Invoked(Vec<InvokeResponseItem>),
    /// A write's statuses (all successful).
    Written(WriteResponse),
    /// A read's reports.
    Read(Vec<AttributeReport>),
    /// Commissioning finished.
    Commissioned {
        /// The node id it was given.
        node: NodeId,
    },
    /// A commissioning window is open.
    WindowOpened {
        /// The code to give the other ecosystem.
        manual_code: ManualPairingCode,
        /// The discriminator the node advertises.
        discriminator: Discriminator,
    },
    /// The node left the fabric and was forgotten.
    Removed {
        /// The node.
        node: NodeId,
    },
}

/// A change to persist.
#[derive(Debug, Clone)]
pub enum PersistUpdate {
    /// Store (or replace) a node's record. It carries a resumption secret: keep it in the
    /// vault.
    Node(NodeRecord),
    /// Forget a node.
    NodeRemoved(NodeId),
}

/// What the shell must do.
#[derive(Debug, Clone)]
pub enum ControllerOutput {
    /// Send a datagram.
    Send {
        /// To whom.
        to: PeerAddress,
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// Call [`MatterController::step`] with [`ControllerInput::Tick`] no later than this.
    WakeAt(Instant),
    /// Persist a change.
    Persist(PersistUpdate),
    /// An attribute value the node reported (newer than anything held).
    Report {
        /// The node.
        node: NodeId,
        /// The attribute.
        path: ConcreteAttributePath,
        /// The value.
        value: TlvValue,
        /// The cluster instance's data version.
        data_version: DataVersion,
    },
    /// An event the node reported, as raw `EventReportIB` TLV.
    Event {
        /// The node.
        node: NodeId,
        /// The event report.
        report: TlvValue,
    },
    /// A node became reachable or unreachable.
    NodeStatus {
        /// The node.
        node: NodeId,
        /// Reachable over a live session.
        reachable: bool,
    },
    /// The answer to a request.
    Reply {
        /// The request.
        request: RequestId,
        /// The result.
        result: Result<ControllerReply, ControllerError>,
    },
    /// Commissioning moved on.
    CommissionProgress {
        /// The commissioning request.
        request: RequestId,
        /// The node id being given.
        node: NodeId,
        /// The step now running.
        step: CommissionStep,
    },
}

/// Default human-readable Matter fabric label written during commissioning.
pub const DEFAULT_FABRIC_LABEL: &str = "Wrath";

/// Controller settings.
#[derive(Debug, Clone)]
pub struct ControllerConfig {
    /// The fabric id.
    pub fabric_id: FabricId,
    /// The hub's own node id.
    pub hub_node_id: NodeId,
    /// The CASE Authenticated Tag that names "Wrath administrator" in node ACLs.
    pub admin_cat: CaseAuthTag,
    /// The vendor id reported as the administrator (test range until certified).
    pub admin_vendor_id: VendorId,
    /// Human-readable label set on commissioned nodes via `UpdateFabricLabel` (empty skips).
    pub fabric_label: BoundedText<32>,
    /// Trusted Product Attestation Authorities.
    pub trust: PaaTrustStore,
    /// Revoked DAC/PAI entries checked during commissioning attestation.
    pub revocation: RevocationList,
    /// Optional trusted CSA Certification Declaration signers. When present, the
    /// Certification Declaration inside `AttestationElements` is verified during
    /// commissioning.
    pub cd_trust: Option<CdTrustStore>,
    /// Fail-safe length during commissioning, seconds.
    pub fail_safe_s: u16,
    /// The timed-interaction window for timed invokes and writes, milliseconds.
    pub timed_timeout_ms: NonZeroU16,
    /// How long one request may take, milliseconds.
    pub request_timeout_ms: u64,
    /// How long one handshake may take, milliseconds.
    pub handshake_timeout_ms: u64,
    /// Subscription floor, seconds.
    pub subscribe_floor_s: u16,
    /// Subscription ceiling, seconds.
    pub subscribe_ceiling_s: u16,
    /// Extra time past the negotiated max interval before a subscription counts as lost.
    pub liveness_margin_ms: u64,
    /// First reconnect delay, milliseconds.
    pub reconnect_initial_ms: u64,
    /// Longest reconnect delay, milliseconds.
    pub reconnect_max_ms: u64,
    /// MRP settings for every session.
    pub mrp: MrpConfig,
    /// Event paths to subscribe to on every node (Door Lock events by default).
    pub event_paths: Vec<EventPath>,
    /// First node id handed out.
    pub first_node_id: u64,
}

impl ControllerConfig {
    /// Defaults for a fabric, the hub's identity and its admin tag, trusting `trust`.
    pub fn new(
        fabric_id: FabricId,
        hub_node_id: NodeId,
        admin_cat: CaseAuthTag,
        trust: PaaTrustStore,
    ) -> Self {
        ControllerConfig {
            fabric_id,
            hub_node_id,
            admin_cat,
            admin_vendor_id: VendorId::new(0xFFF1),
            fabric_label: BoundedText::new(DEFAULT_FABRIC_LABEL).unwrap_or_default(),
            trust,
            revocation: RevocationList::new(),
            cd_trust: None,
            fail_safe_s: 60,
            timed_timeout_ms: NonZeroU16::new(1000).unwrap_or(NonZeroU16::MIN),
            request_timeout_ms: 15_000,
            handshake_timeout_ms: 15_000,
            subscribe_floor_s: 0,
            subscribe_ceiling_s: 60,
            liveness_margin_ms: 10_000,
            reconnect_initial_ms: 500,
            reconnect_max_ms: 60_000,
            mrp: MrpConfig::default(),
            event_paths: vec![EventPath {
                cluster: Some(door_lock::ID),
                ..EventPath::default()
            }],
            first_node_id: 0x0000_0000_0001_0000,
        }
    }

    /// Sets the fabric label written during commissioning via `UpdateFabricLabel`.
    pub fn with_fabric_label(mut self, label: BoundedText<32>) -> Self {
        self.fabric_label = label;
        self
    }
}

/// A CASE Authenticated Tag as an ACL subject: `0xFFFF_FFFD_0000_0000 | cat`.
pub fn cat_subject(cat: CaseAuthTag) -> u64 {
    0xFFFF_FFFD_0000_0000 | u64::from(cat.get())
}

/// The fabric's key material: the root CA key and certificate, the IPK epoch key, and the
/// hub's own operational key and NOC. Every key wipes itself on drop and prints redacted.
#[derive(Clone)]
pub struct FabricMaterial {
    root: RootKey,
    rcac: MatterCert,
    ipk_epoch: Ipk,
    hub_key: PrivateKey,
    hub_noc: MatterCert,
}

impl fmt::Debug for FabricMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FabricMaterial")
            .field("root", &"<redacted>")
            .field("ipk_epoch", &"<redacted>")
            .field("hub_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn validity_from(now: UnixTime) -> Result<CertValidity, CertError> {
    // A day of slack for devices whose clock runs behind.
    let start = UnixTime::from_unix_seconds(now.as_unix_seconds().saturating_sub(86_400))
        .max(UnixTime::MATTER_EPOCH);
    CertValidity::from_unix(start, None)
}

impl FabricMaterial {
    /// A new fabric: a fresh root, a fresh IPK epoch key, and a hub NOC carrying the admin
    /// CASE Authenticated Tag.
    pub fn generate<R: CryptoRng + ?Sized>(
        config: &ControllerConfig,
        now: UnixTime,
        rng: &mut R,
    ) -> Result<Self, ControllerError> {
        let validity = validity_from(now)?;
        let rcac_id = rng.next_u64() | 1;
        let (rcac, root) = generate_rcac(
            rng,
            RcacParams {
                rcac_id,
                fabric_id: Some(config.fabric_id),
                validity,
            },
        )?;
        let mut ipk = [0u8; 16];
        rng.fill_bytes(&mut ipk);
        let ipk_epoch = Ipk::from_bytes(ipk);
        let hub_key = PrivateKey::generate(rng);
        let hub_noc = issue_noc(
            rng,
            &root,
            &rcac,
            &VerifiedCsr::for_own_key(&hub_key),
            &NocParams {
                node_id: config.hub_node_id,
                fabric_id: config.fabric_id,
                case_auth_tags: vec![config.admin_cat],
                validity,
            },
        )?;
        Ok(FabricMaterial {
            root,
            rcac,
            ipk_epoch,
            hub_key,
            hub_noc,
        })
    }

    /// Restores a fabric from its five stored parts, checking that the keys match the
    /// certificates and that the hub NOC chains to the root.
    pub fn from_parts(
        root_key: &[u8],
        rcac_tlv: &[u8],
        ipk_epoch: &[u8],
        hub_key: &[u8],
        hub_noc_tlv: &[u8],
    ) -> Result<Self, ControllerError> {
        let root = RootKey::new(PrivateKey::from_bytes(root_key)?);
        let rcac = MatterCert::decode_tlv(rcac_tlv)?;
        let ipk_epoch =
            Ipk::from_slice(ipk_epoch).ok_or(ControllerError::Record("IPK epoch key"))?;
        let hub_key = PrivateKey::from_bytes(hub_key)?;
        let hub_noc = MatterCert::decode_tlv(hub_noc_tlv)?;
        if &root.public_key() != rcac.public_key() || &hub_key.public_key() != hub_noc.public_key()
        {
            return Err(CertError::KeyMismatch.into());
        }
        verify_chain(&hub_noc, None, &rcac, None)?;
        Ok(FabricMaterial {
            root,
            rcac,
            ipk_epoch,
            hub_key,
            hub_noc,
        })
    }

    /// The root CA private key, for the vault.
    pub fn root_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.root.private_key().to_bytes()
    }

    /// The RCAC, Matter TLV.
    pub fn rcac_tlv(&self) -> Result<Vec<u8>, ControllerError> {
        Ok(self.rcac.encode_tlv()?)
    }

    /// The IPK epoch key, for the vault.
    pub fn ipk_epoch_bytes(&self) -> Zeroizing<[u8; 16]> {
        Zeroizing::new(*self.ipk_epoch.expose_secret())
    }

    /// The hub's operational private key, for the vault.
    pub fn hub_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.hub_key.to_bytes()
    }

    /// The hub's NOC, Matter TLV.
    pub fn hub_noc_tlv(&self) -> Result<Vec<u8>, ControllerError> {
        Ok(self.hub_noc.encode_tlv()?)
    }

    /// The trusted root certificate.
    pub fn rcac(&self) -> &MatterCert {
        &self.rcac
    }

    /// The hub's NOC.
    pub fn hub_noc(&self) -> &MatterCert {
        &self.hub_noc
    }

    /// The IPK epoch key (nodes receive it in `AddNOC`).
    pub fn ipk_epoch(&self) -> &Ipk {
        &self.ipk_epoch
    }

    fn credentials(&self) -> Result<CaseCredentials, ControllerError> {
        Ok(CaseCredentials::from_epoch_key(
            self.rcac.clone(),
            None,
            self.hub_noc.clone(),
            &self.ipk_epoch,
        )?)
    }
}

/// What the hub remembers about one commissioned node. The resumption record carries the
/// CASE shared secret, so the whole record belongs in the vault.
#[derive(Debug, Clone)]
pub struct NodeRecord {
    /// The node id.
    pub node_id: NodeId,
    /// The last address it answered from.
    pub address: PeerAddress,
    /// Our fabric's index on the node (for `RemoveFabric`).
    pub fabric_index: FabricIndex,
    /// Vendor id from attestation.
    pub vendor_id: VendorId,
    /// Product id from attestation.
    pub product_id: ProductId,
    /// The latest CASE resumption record.
    pub resumption: Option<ResumptionRecord>,
    /// Optional user-assigned friendly label for this node.
    pub label: Option<String>,
}

impl NodeRecord {
    /// TLV encoding. Wiped on drop: it carries the resumption secret.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ControllerError> {
        let mut s = TlvStructure::new()
            .with_context(1, TlvValue::UInt(self.node_id.get()))?
            .with_context(2, TlvValue::Utf8(self.address.0.clone()))?
            .with_context(3, TlvValue::UInt(u64::from(self.fabric_index.get())))?
            .with_context(4, TlvValue::UInt(u64::from(self.vendor_id.get())))?
            .with_context(5, TlvValue::UInt(u64::from(self.product_id.get())))?;
        if let Some(r) = &self.resumption {
            let cats = r
                .peer_case_auth_tags()
                .iter()
                .map(|c| TlvValue::UInt(u64::from(c.get())))
                .collect();
            let inner = TlvStructure::new()
                .with_context(1, TlvValue::Bytes(r.resumption_id().as_bytes().to_vec()))?
                .with_context(
                    2,
                    TlvValue::Bytes(r.shared_secret().expose_secret().to_vec()),
                )?
                .with_context(3, TlvValue::UInt(r.fabric_id().get()))?
                .with_context(4, TlvValue::Array(cats))?;
            s.push(TlvTag::Context(6), TlvValue::Structure(inner))?;
        }
        if let Some(label) = &self.label {
            if !label.is_empty() && label.len() <= 128 {
                s.push(TlvTag::Context(7), TlvValue::Utf8(label.clone()))?;
            }
        }
        Ok(Zeroizing::new(
            TlvElement::anonymous(TlvValue::Structure(s)).to_bytes(),
        ))
    }

    /// Parses [`NodeRecord::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ControllerError> {
        let TlvValue::Structure(s) = TlvElement::decode(bytes)?.value else {
            return Err(ControllerError::Record("node record is not a structure"));
        };
        let uint = |tag: u8| {
            s.context(tag)
                .and_then(TlvValue::as_u64)
                .ok_or(ControllerError::Record("node record field"))
        };
        let node_id = NodeId::new(uint(1)?)?;
        let address = s
            .context(2)
            .and_then(TlvValue::as_str)
            .and_then(PeerAddress::new)
            .ok_or(ControllerError::Record("node address"))?;
        let fabric_index = u8::try_from(uint(3)?)
            .ok()
            .and_then(FabricIndex::new)
            .ok_or(ControllerError::Record("fabric index"))?;
        let vendor_id = VendorId::new(
            u16::try_from(uint(4)?).map_err(|_| ControllerError::Record("vendor id"))?,
        );
        let product_id = ProductId::new(
            u16::try_from(uint(5)?).map_err(|_| ControllerError::Record("product id"))?,
        );
        let resumption = match s.context(6).and_then(TlvValue::as_structure) {
            None => None,
            Some(r) => {
                let id = r
                    .context(1)
                    .and_then(TlvValue::as_bytes)
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .ok_or(ControllerError::Record("resumption id"))?;
                let secret = r
                    .context(2)
                    .and_then(TlvValue::as_bytes)
                    .and_then(SharedSecret::from_slice)
                    .ok_or(ControllerError::Record("resumption secret"))?;
                let fabric = r
                    .context(3)
                    .and_then(TlvValue::as_u64)
                    .ok_or(ControllerError::Record("resumption fabric"))?;
                let cats = match r.context(4) {
                    Some(TlvValue::Array(items)) => items
                        .iter()
                        .map(|v| {
                            v.as_u64()
                                .and_then(|n| u32::try_from(n).ok())
                                .and_then(CaseAuthTag::new)
                                .ok_or(ControllerError::Record("resumption CAT"))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    _ => Vec::new(),
                };
                Some(ResumptionRecord::from_parts(
                    ResumptionId::from_bytes(id),
                    secret,
                    node_id,
                    FabricId::new(fabric)?,
                    cats,
                ))
            }
        };
        let label = match s.context(7) {
            None => None,
            Some(v) => {
                let text = v.as_str().ok_or(ControllerError::Record("node label"))?;
                if text.len() > 128 {
                    return Err(ControllerError::Record("node label"));
                }
                (!text.is_empty()).then(|| text.to_owned())
            }
        };
        Ok(NodeRecord {
            node_id,
            address,
            fabric_index,
            vendor_id,
            product_id,
            resumption,
            label,
        })
    }
}

// ---- internal state ---------------------------------------------------------------------

#[derive(Debug)]
enum Channel {
    Offline {
        retry_at: Option<Instant>,
    },
    Pase {
        link: Link,
        exchange: ExchangeKey,
        handshake: PaseHandshake,
        deadline: Instant,
    },
    Case {
        link: Link,
        exchange: ExchangeKey,
        handshake: CaseHandshake,
        deadline: Instant,
        offered_resumption: bool,
    },
    Secure {
        link: Link,
        operational: bool,
    },
}

#[derive(Debug)]
enum Purpose {
    Reply(RequestId),
    OpenWindow(RequestId, ManualPairingCode, Discriminator),
    Remove(RequestId),
    Commission,
    Disarm,
    Subscribe,
}

#[derive(Debug)]
enum Action {
    Invoke(Vec<CommandData>),
    Write(Vec<AttributeData>),
}

#[derive(Debug)]
enum Stage {
    Timed {
        pending: PendingTimed,
        then: Action,
    },
    Response,
    Report {
        assembler: Option<ReportAssembler>,
        done: Option<AssembledReport>,
    },
}

#[derive(Debug)]
struct Op {
    exchange: ExchangeKey,
    purpose: Purpose,
    stage: Stage,
    deadline: Instant,
}

#[derive(Debug)]
enum OpResult {
    Invoke(InvokeResponse),
    Write(WriteResponse),
    Report(AssembledReport),
    Subscribed(AssembledReport, SubscribeResponse),
}

#[derive(Debug)]
enum Request {
    Command(NodeCommand),
    Subscribe(SubscribeRequest),
}

#[derive(Debug)]
struct Queued {
    purpose: Purpose,
    request: Request,
    deadline: Instant,
}

#[derive(Debug)]
struct Commissioning {
    request: RequestId,
    state: CommissioningState,
    attestation_nonce: [u8; 32],
    csr_nonce: [u8; 32],
}

#[derive(Debug)]
enum CommissioningState {
    EstablishingPase,
    ReadingBasicInformation,
    ArmingFailSafe(ReportedIdentity),
    RequestingPai(ReportedIdentity),
    RequestingDac {
        reported: ReportedIdentity,
        pai: Vec<u8>,
    },
    VerifyingAttestation {
        reported: ReportedIdentity,
        pai: Vec<u8>,
        dac: Vec<u8>,
    },
    RequestingCsr(AttestedDevice),
    AddingTrustedRoot {
        device: ReportedIdentity,
        noc: Vec<u8>,
    },
    AddingNoc(ReportedIdentity),
    EstablishingCase {
        device: ReportedIdentity,
        fabric_index: FabricIndex,
    },
    UpdatingFabricLabel {
        device: ReportedIdentity,
        fabric_index: FabricIndex,
        resumption: ResumptionRecord,
    },
    Completing {
        device: ReportedIdentity,
        fabric_index: FabricIndex,
        resumption: ResumptionRecord,
    },
    RollingBack(ControllerError),
}

impl CommissioningState {
    fn step(&self) -> CommissionStep {
        match self {
            Self::EstablishingPase => CommissionStep::EstablishingPase,
            Self::ReadingBasicInformation => CommissionStep::ReadingBasicInformation,
            Self::ArmingFailSafe(_) => CommissionStep::ArmingFailSafe,
            Self::RequestingPai(_) | Self::RequestingDac { .. } => {
                CommissionStep::RequestingCertificates
            }
            Self::VerifyingAttestation { .. } => CommissionStep::VerifyingAttestation,
            Self::RequestingCsr(_) => CommissionStep::RequestingCsr,
            Self::AddingTrustedRoot { .. } => CommissionStep::AddingTrustedRoot,
            Self::AddingNoc(_) => CommissionStep::AddingNoc,
            Self::EstablishingCase { .. } => CommissionStep::EstablishingCase,
            Self::UpdatingFabricLabel { .. } => CommissionStep::UpdatingFabricLabel,
            Self::Completing { .. } => CommissionStep::CompletingCommissioning,
            Self::RollingBack(_) => CommissionStep::RollingBack,
        }
    }
    fn armed(&self) -> bool {
        !matches!(
            self,
            Self::EstablishingPase
                | Self::ReadingBasicInformation
                | Self::ArmingFailSafe(_)
                | Self::RollingBack(_)
        )
    }
}

#[derive(Debug)]
enum NodeLifecycle {
    Commissioning(Box<Commissioning>),
    Commissioned {
        record: NodeRecord,
        subscription: Option<Subscription>,
        backoff_ms: u64,
    },
    Removed,
}
impl NodeLifecycle {
    fn commissioned(record: NodeRecord) -> Self {
        Self::Commissioned {
            record,
            subscription: None,
            backoff_ms: 0,
        }
    }
    fn record_mut(&mut self) -> Option<&mut NodeRecord> {
        match self {
            Self::Commissioned { record, .. } => Some(record),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Subscription {
    id: SubscriptionId,
    max_interval_ms: u64,
    liveness: Instant,
}

#[derive(Debug)]
struct Node {
    id: NodeId,
    address: PeerAddress,
    lifecycle: NodeLifecycle,
    channel: Channel,
    ops: Vec<Op>,
    queue: VecDeque<Queued>,
    inbound: BTreeMap<ExchangeId, ReportAssembler>,
    cache: AttributeCache,
}

impl Node {
    fn new(id: NodeId, address: PeerAddress) -> Self {
        Node {
            id,
            address,
            lifecycle: NodeLifecycle::Removed,
            channel: Channel::Offline { retry_at: None },
            ops: Vec::new(),
            queue: VecDeque::new(),
            inbound: BTreeMap::new(),
            cache: AttributeCache::new(),
        }
    }

    fn record(&self) -> Option<&NodeRecord> {
        match &self.lifecycle {
            NodeLifecycle::Commissioned { record, .. } => Some(record),
            _ => None,
        }
    }
    fn subscription(&self) -> Option<Subscription> {
        match &self.lifecycle {
            NodeLifecycle::Commissioned { subscription, .. } => *subscription,
            _ => None,
        }
    }
    fn set_subscription(&mut self, value: Option<Subscription>) {
        if let NodeLifecycle::Commissioned { subscription, .. } = &mut self.lifecycle {
            *subscription = value;
        }
    }
    fn disconnect<R: CryptoRng + ?Sized>(&mut self, cx: &mut Cx<'_, R>) {
        if self.operational() {
            cx.out.push(ControllerOutput::NodeStatus {
                node: self.id,
                reachable: false,
            });
        }
        self.channel = Channel::Offline { retry_at: None };
        self.set_subscription(None);
        self.inbound.clear();
    }

    fn operational(&self) -> bool {
        matches!(
            self.channel,
            Channel::Secure {
                operational: true,
                ..
            }
        )
    }

    fn deadline(&self) -> Option<Instant> {
        let mut times: Vec<Instant> = Vec::new();
        match &self.channel {
            Channel::Offline { retry_at } => times.extend(*retry_at),
            Channel::Pase { link, deadline, .. } | Channel::Case { link, deadline, .. } => {
                times.extend(link.next_deadline());
                times.push(*deadline);
            }
            Channel::Secure { link, .. } => times.extend(link.next_deadline()),
        }
        times.extend(self.ops.iter().map(|op| op.deadline));
        times.extend(self.queue.iter().map(|q| q.deadline));
        times.extend(self.subscription().map(|s| s.liveness));
        times.into_iter().min()
    }
}

#[derive(Debug)]
struct Ids {
    session: u16,
    exchange: u16,
}

impl Ids {
    fn exchange(&mut self) -> ExchangeKey {
        self.exchange = self.exchange.wrapping_add(1);
        ExchangeKey {
            id: ExchangeId::new(self.exchange),
            we_initiated: true,
        }
    }

    /// The next free session id; reuses an id in use only when all 65535 are taken.
    fn session(&mut self, in_use: &[SecureSessionId]) -> Result<SecureSessionId, IdError> {
        let mut fallback = None;
        for _ in 0..=u16::MAX {
            self.session = self.session.wrapping_add(1);
            if let Ok(id) = SecureSessionId::new(self.session) {
                fallback.get_or_insert(id);
                if !in_use.contains(&id) {
                    return Ok(id);
                }
            }
        }
        fallback.map_or_else(|| SecureSessionId::new(0), Ok)
    }
}

struct Cx<'a, R: CryptoRng + ?Sized> {
    config: &'a ControllerConfig,
    fabric: &'a FabricMaterial,
    credentials: &'a CaseCredentials,
    ids: &'a mut Ids,
    sessions: Vec<SecureSessionId>,
    now: Now,
    rng: &'a mut R,
    out: &'a mut Vec<ControllerOutput>,
}

impl<R: CryptoRng + ?Sized> Cx<'_, R> {
    fn send(&mut self, to: &PeerAddress, datagrams: Vec<Vec<u8>>) {
        for bytes in datagrams {
            self.out.push(ControllerOutput::Send {
                to: to.clone(),
                bytes,
            });
        }
    }

    fn reply(&mut self, request: RequestId, result: Result<ControllerReply, ControllerError>) {
        self.out.push(ControllerOutput::Reply { request, result });
    }

    fn later(&self, millis: u64) -> Instant {
        self.now.monotonic.saturating_add_millis(millis)
    }

    fn jitter_seed(&mut self) -> u64 {
        self.rng.next_u64()
    }

    fn first_counter(&mut self) -> MessageCounter {
        MessageCounter::new((self.rng.next_u32() & 0x0FFF_FFFF).saturating_add(1))
    }

    fn allocate_session(&mut self) -> Result<SecureSessionId, IdError> {
        let id = self.ids.session(&self.sessions)?;
        self.sessions.push(id);
        Ok(id)
    }
}

/// The controller: the fabric, every known node, and the sessions, operations and
/// subscriptions in flight. Drive it with [`MatterController::step`].
#[derive(Debug)]
pub struct MatterController {
    config: ControllerConfig,
    fabric: FabricMaterial,
    credentials: CaseCredentials,
    nodes: BTreeMap<NodeId, Node>,
    ids: Ids,
    next_node_id: u64,
}

impl MatterController {
    /// A controller for `fabric` with no nodes yet.
    pub fn new(config: ControllerConfig, fabric: FabricMaterial) -> Result<Self, ControllerError> {
        Self::restore(config, fabric, Vec::new())
    }

    /// A controller restored from persisted state. Every node is reconnected (offering CASE
    /// resumption) on the first [`ControllerInput::Tick`].
    pub fn restore(
        config: ControllerConfig,
        fabric: FabricMaterial,
        records: Vec<NodeRecord>,
    ) -> Result<Self, ControllerError> {
        let credentials = fabric.credentials()?;
        let mut nodes = BTreeMap::new();
        let mut next_node_id = config.first_node_id.max(1);
        for record in records {
            next_node_id = next_node_id.max(record.node_id.get().saturating_add(1));
            let mut node = Node::new(record.node_id, record.address.clone());
            node.channel = Channel::Offline {
                retry_at: Some(Instant::ZERO),
            };
            node.lifecycle = NodeLifecycle::commissioned(record);
            nodes.insert(node.id, node);
        }
        Ok(MatterController {
            config,
            fabric,
            credentials,
            nodes,
            ids: Ids {
                session: 0,
                exchange: 0,
            },
            next_node_id,
        })
    }

    /// The fabric.
    pub fn fabric(&self) -> &FabricMaterial {
        &self.fabric
    }

    /// The compressed fabric id (operational DNS-SD instance names start with it).
    pub fn compressed_fabric_id(&self) -> Option<crate::ids::CompressedFabricId> {
        compressed_fabric_id(self.fabric.rcac.public_key(), self.config.fabric_id)
    }

    /// Commissioned node ids.
    pub fn nodes(&self) -> Vec<NodeId> {
        self.nodes
            .values()
            .filter(|n| n.record().is_some())
            .map(|n| n.id)
            .collect()
    }

    /// The record of a commissioned node.
    pub fn record(&self, node: NodeId) -> Option<&NodeRecord> {
        self.nodes.get(&node).and_then(|n| n.record())
    }

    /// Current destination, which may differ from the last authenticated record.
    pub fn live_address(&self, node: NodeId) -> Option<&PeerAddress> {
        self.nodes.get(&node).map(|n| &n.address)
    }

    /// Commissioned peers without a live session, in node order.
    pub fn offline_nodes(&self) -> impl Iterator<Item = (NodeId, &PeerAddress)> + Clone {
        self.nodes
            .values()
            .filter(|n| n.record().is_some() && !n.operational())
            .map(|n| (n.id, &n.address))
    }

    /// Updates a commissioned node's user-assigned friendly label and returns a
    /// [`PersistUpdate`] when the node exists.
    pub fn set_node_label(&mut self, node: NodeId, label: Option<String>) -> Option<PersistUpdate> {
        let record = self.nodes.get_mut(&node)?.lifecycle.record_mut()?;
        record.label = label.filter(|s| !s.is_empty() && s.len() <= 128);
        Some(PersistUpdate::Node(record.clone()))
    }

    /// True when the node has a live operational session.
    pub fn is_reachable(&self, node: NodeId) -> bool {
        self.nodes.get(&node).is_some_and(|n| n.operational())
    }

    /// True when the node holds a live subscription.
    pub fn is_subscribed(&self, node: NodeId) -> bool {
        self.nodes
            .get(&node)
            .is_some_and(|n| n.subscription().is_some())
    }

    /// The last value the node reported at `path`.
    pub fn cached(&self, node: NodeId, path: ConcreteAttributePath) -> Option<&TlvValue> {
        self.nodes.get(&node).and_then(|n| n.cache.get(path))
    }

    /// Advances the controller by one input.
    pub fn step<R: CryptoRng + ?Sized>(
        &mut self,
        now: Now,
        input: ControllerInput,
        rng: &mut R,
    ) -> Vec<ControllerOutput> {
        let mut out = Vec::new();
        let sessions: Vec<SecureSessionId> = self
            .nodes
            .values()
            .filter_map(|n| match &n.channel {
                Channel::Secure { link, .. } => link.local_session_id(),
                _ => None,
            })
            .collect();
        let mut cx = Cx {
            config: &self.config,
            fabric: &self.fabric,
            credentials: &self.credentials,
            ids: &mut self.ids,
            sessions,
            now,
            rng,
            out: &mut out,
        };
        match input {
            ControllerInput::Datagram { from, bytes } => {
                on_datagram(&mut self.nodes, &from, &bytes, &mut cx)
            }
            ControllerInput::Tick => {
                for node in self.nodes.values_mut() {
                    on_tick(node, &mut cx);
                }
            }
            ControllerInput::Rediscover { node, address } => {
                if let Some(n) = self.nodes.get_mut(&node).filter(|n| {
                    n.record().is_some() && !n.operational()
                        // A probe can finish while CASE is retrying the stale peer.
                        && matches!(n.channel, Channel::Offline { .. } | Channel::Case { .. })
                        && n.address != address
                }) {
                    n.address = address;
                    start_case(n, &mut cx);
                }
            }
            ControllerInput::Commission {
                request,
                address,
                payload,
            } => match NodeId::new(self.next_node_id) {
                Err(e) => cx.reply(request, Err(e.into())),
                Ok(id) if self.nodes.contains_key(&id) => {
                    cx.reply(request, Err(ControllerError::NodeExists(id)))
                }
                Ok(id) => {
                    self.next_node_id = self.next_node_id.saturating_add(1);
                    let mut node = Node::new(id, address);
                    start_commissioning(&mut node, request, payload.passcode(), &mut cx);
                    self.nodes.insert(id, node);
                }
            },
            ControllerInput::Command {
                request,
                node,
                command,
            } => match self.nodes.get_mut(&node).filter(|n| n.record().is_some()) {
                None => cx.reply(request, Err(ControllerError::UnknownNode(node))),
                Some(n) => submit(
                    n,
                    Purpose::Reply(request),
                    Request::Command(command),
                    &mut cx,
                ),
            },
            ControllerInput::OpenWindow {
                request,
                node,
                timeout,
            } => match self.nodes.get_mut(&node).filter(|n| n.record().is_some()) {
                None => cx.reply(request, Err(ControllerError::UnknownNode(node))),
                Some(n) => open_window(n, request, timeout, &mut cx),
            },
            ControllerInput::RemoveNode { request, node } => {
                let target = self.nodes.get_mut(&node).and_then(|n| {
                    let index = n.record().map(|r| r.fabric_index)?;
                    Some((n, index))
                });
                match target {
                    None => cx.reply(request, Err(ControllerError::UnknownNode(node))),
                    Some((n, fabric_index)) => {
                        match (RemoveFabric { fabric_index }).to_command_data(ROOT_ENDPOINT) {
                            Err(e) => cx.reply(request, Err(e.into())),
                            Ok(command) => submit(
                                n,
                                Purpose::Remove(request),
                                Request::Command(NodeCommand::Invoke {
                                    command,
                                    timed: false,
                                }),
                                &mut cx,
                            ),
                        }
                    }
                }
            }
        }
        self.nodes
            .retain(|_, n| !matches!(n.lifecycle, NodeLifecycle::Removed));
        if let Some(at) = self.nodes.values().filter_map(Node::deadline).min() {
            out.push(ControllerOutput::WakeAt(at));
        }
        out
    }
}

// ---- datagrams and timers -----------------------------------------------------------------

fn on_datagram<R: CryptoRng + ?Sized>(
    nodes: &mut BTreeMap<NodeId, Node>,
    from: &PeerAddress,
    bytes: &[u8],
    cx: &mut Cx<'_, R>,
) {
    let Ok((header, _)) = MessageHeader::decode(bytes) else {
        return;
    };
    let session = header.addressing.session_id();
    let node = if session.is_unsecured() {
        nodes.values_mut().find(|n| {
            &n.address == from && matches!(n.channel, Channel::Pase { .. } | Channel::Case { .. })
        })
    } else {
        nodes.values_mut().find(|n| match &n.channel {
            Channel::Secure { link, .. } => {
                link.local_session_id().map(crate::ids::SessionId::from) == Some(session)
            }
            _ => false,
        })
    };
    let Some(node) = node else {
        return;
    };
    let events = match &mut node.channel {
        Channel::Pase { link, .. } | Channel::Case { link, .. } | Channel::Secure { link, .. } => {
            link.receive(cx.now.monotonic, bytes)
        }
        Channel::Offline { .. } => return,
    };
    let Ok(events) = events else {
        return;
    };
    if !session.is_unsecured() && node.address != *from {
        // The node moved: it answered on the same authenticated session from elsewhere.
        node.address = from.clone();
    }
    handle_events(node, events, cx);
}

fn handle_events<R: CryptoRng + ?Sized>(
    node: &mut Node,
    events: Vec<LinkEvent>,
    cx: &mut Cx<'_, R>,
) {
    for event in events {
        match event {
            LinkEvent::Datagram(bytes) => cx.send(&node.address, vec![bytes]),
            LinkEvent::Deliver(frame) => match node.channel {
                Channel::Pase { .. } | Channel::Case { .. } => on_handshake_frame(node, frame, cx),
                Channel::Secure { .. } => on_secure_frame(node, frame, cx),
                Channel::Offline { .. } => {}
            },
            LinkEvent::Failed(_) => {
                lose_session(node, ControllerError::Unreachable, cx);
                return;
            }
        }
    }
}

fn on_tick<R: CryptoRng + ?Sized>(node: &mut Node, cx: &mut Cx<'_, R>) {
    let now = cx.now.monotonic;
    let events = match &mut node.channel {
        Channel::Pase { link, .. } | Channel::Case { link, .. } | Channel::Secure { link, .. } => {
            link.tick(now)
        }
        Channel::Offline { .. } => Vec::new(),
    };
    handle_events(node, events, cx);

    let handshake_expired = match &node.channel {
        Channel::Pase { deadline, .. } | Channel::Case { deadline, .. } => *deadline <= now,
        _ => false,
    };
    if handshake_expired {
        lose_session(node, ControllerError::Timeout, cx);
    }

    let (expired, live): (Vec<Op>, Vec<Op>) = core::mem::take(&mut node.ops)
        .into_iter()
        .partition(|op| op.deadline <= now);
    node.ops = live;
    for op in expired {
        if let Channel::Secure { link, .. } = &mut node.channel {
            link.abandon(op.exchange);
        }
        finish(node, op.purpose, Err(ControllerError::Timeout), cx);
    }
    let (expired, waiting): (VecDeque<Queued>, VecDeque<Queued>) = core::mem::take(&mut node.queue)
        .into_iter()
        .partition(|q| q.deadline <= now);
    node.queue = waiting;
    for q in expired {
        finish(node, q.purpose, Err(ControllerError::Timeout), cx);
    }

    if node.subscription().is_some_and(|s| s.liveness <= now) {
        // The node went quiet past its max interval: re-establish and resubscribe.
        lose_session(node, ControllerError::Unreachable, cx);
        node.channel = Channel::Offline {
            retry_at: Some(now),
        };
    }

    if matches!(node.channel, Channel::Offline { retry_at:Some(t) } if t<=now)
        && node.record().is_some()
    {
        start_case(node, cx);
    }
}

/// The session is gone: fail what was in flight, mark the node unreachable, fail a running
/// commissioning, and schedule a reconnect for a commissioned node.
fn lose_session<R: CryptoRng + ?Sized>(
    node: &mut Node,
    error: ControllerError,
    cx: &mut Cx<'_, R>,
) {
    node.disconnect(cx);
    for op in core::mem::take(&mut node.ops) {
        finish(node, op.purpose, Err(error.clone()), cx);
    }
    if matches!(node.lifecycle, NodeLifecycle::Commissioning(_)) {
        fail_commissioning(node, error, cx);
        return;
    }
    if let NodeLifecycle::Commissioned { backoff_ms, .. } = &mut node.lifecycle {
        let backoff = if *backoff_ms == 0 {
            cx.config.reconnect_initial_ms
        } else {
            backoff_ms.saturating_mul(2).min(cx.config.reconnect_max_ms)
        };
        *backoff_ms = backoff;
        node.channel = Channel::Offline {
            retry_at: Some(cx.later(backoff)),
        };
    }
}

// ---- handshakes ----------------------------------------------------------------------------

fn ephemeral_node<R: CryptoRng + ?Sized>(cx: &mut Cx<'_, R>) -> Option<WireNodeId> {
    WireNodeId::new(cx.rng.next_u64() | 1).ok()
}

fn start_commissioning<R: CryptoRng + ?Sized>(
    node: &mut Node,
    request: RequestId,
    passcode: Passcode,
    cx: &mut Cx<'_, R>,
) {
    let mut attestation_nonce = [0u8; 32];
    cx.rng.fill_bytes(&mut attestation_nonce);
    let mut csr_nonce = [0u8; 32];
    cx.rng.fill_bytes(&mut csr_nonce);
    node.lifecycle = NodeLifecycle::Commissioning(Box::new(Commissioning {
        request,
        state: CommissioningState::EstablishingPase,
        attestation_nonce,
        csr_nonce,
    }));
    progress(node, CommissioningState::EstablishingPase, cx);
    let local = match cx.allocate_session() {
        Ok(local) => local,
        Err(e) => {
            lose_session(node, e.into(), cx);
            return;
        }
    };
    let source = ephemeral_node(cx);
    let first = cx.first_counter();
    let seed = cx.jitter_seed();
    let mut link = Link::plain(source, None, cx.config.mrp, first, seed);
    let exchange = cx.ids.exchange();
    let (handshake, message) = PaseHandshake::new(passcode, local, None).step(None, cx.rng);
    let Some(message) = message else {
        lose_session(node, ControllerError::Cancelled, cx);
        return;
    };
    match link.send(
        cx.now.monotonic,
        exchange,
        ProtocolId::SECURE_CHANNEL,
        message.opcode.byte(),
        message.payload,
        true,
    ) {
        Ok(datagrams) => cx.send(&node.address, datagrams),
        Err(e) => {
            lose_session(node, e.into(), cx);
            return;
        }
    }
    node.channel = Channel::Pase {
        link,
        exchange,
        handshake,
        deadline: cx.later(cx.config.handshake_timeout_ms),
    };
}

fn start_case<R: CryptoRng + ?Sized>(node: &mut Node, cx: &mut Cx<'_, R>) {
    let local = match cx.allocate_session() {
        Ok(local) => local,
        Err(e) => {
            lose_session(node, e.into(), cx);
            return;
        }
    };
    let base = CaseInitiator::new(cx.credentials.clone(), node.id, local, None);
    let resumption = node.record().and_then(|r| r.resumption.clone());
    let offered = resumption.is_some();
    let initiator = match resumption {
        None => base,
        Some(record) => match base.with_resumption(record) {
            Ok(initiator) => initiator,
            Err(e) => {
                if let Some(record) = node.lifecycle.record_mut() {
                    record.resumption = None;
                }
                lose_session(node, e.into(), cx);
                return;
            }
        },
    };
    let source = ephemeral_node(cx);
    let first = cx.first_counter();
    let seed = cx.jitter_seed();
    let mut link = Link::plain(source, None, cx.config.mrp, first, seed);
    let exchange = cx.ids.exchange();
    let signer: &dyn Signer = &cx.fabric.hub_key;
    let (handshake, message) =
        CaseHandshake::new(initiator).step(None, signer, Some(cx.now.unix), cx.rng);
    let Some(message) = message else {
        let error = match handshake {
            CaseHandshake::Failed(e) => e.into(),
            _ => ControllerError::Cancelled,
        };
        lose_session(node, error, cx);
        return;
    };
    match link.send(
        cx.now.monotonic,
        exchange,
        ProtocolId::SECURE_CHANNEL,
        message.opcode.byte(),
        message.payload,
        true,
    ) {
        Ok(datagrams) => cx.send(&node.address, datagrams),
        Err(e) => {
            lose_session(node, e.into(), cx);
            return;
        }
    }
    node.channel = Channel::Case {
        link,
        exchange,
        handshake,
        deadline: cx.later(cx.config.handshake_timeout_ms),
        offered_resumption: offered,
    };
}

fn send_handshake<R: CryptoRng + ?Sized>(
    link: &mut Link,
    address: &PeerAddress,
    exchange: ExchangeKey,
    opcode: SecureChannelOpcode,
    payload: Vec<u8>,
    reliable: bool,
    cx: &mut Cx<'_, R>,
) {
    if let Ok(datagrams) = link.send(
        cx.now.monotonic,
        exchange,
        ProtocolId::SECURE_CHANNEL,
        opcode.byte(),
        payload,
        reliable,
    ) {
        cx.send(address, datagrams);
    }
}

fn on_handshake_frame<R: CryptoRng + ?Sized>(node: &mut Node, frame: MrpFrame, cx: &mut Cx<'_, R>) {
    if frame.header.protocol != ProtocolId::SECURE_CHANNEL {
        return;
    }
    let Some(opcode) = SecureChannelOpcode::from_byte(frame.header.opcode) else {
        return;
    };
    let channel = core::mem::replace(&mut node.channel, Channel::Offline { retry_at: None });
    match channel {
        Channel::Pase {
            mut link,
            exchange,
            handshake,
            deadline,
        } => {
            if frame.received_exchange() != exchange {
                node.channel = Channel::Pase {
                    link,
                    exchange,
                    handshake,
                    deadline,
                };
                return;
            }
            let (next, message) = handshake.step(Some((opcode, &frame.payload)), cx.rng);
            if let Some(message) = message {
                let reliable = !matches!(next, PaseHandshake::Failed(_));
                send_handshake(
                    &mut link,
                    &node.address,
                    exchange,
                    message.opcode,
                    message.payload,
                    reliable,
                    cx,
                );
            }
            match next {
                PaseHandshake::Established(session) => {
                    if let Some(ack) = link.close_exchange(exchange) {
                        cx.send(&node.address, vec![ack]);
                    }
                    let mut mrp = cx.config.mrp;
                    mrp.peer = peer_timing(session.peer_parameters);
                    let identity = SessionIdentity {
                        local_session_id: session.local_session_id,
                        peer_session_id: session.peer_session_id,
                        local_node: NonceNodeId::UNSPECIFIED,
                        peer_node: NonceNodeId::UNSPECIFIED,
                    };
                    let first = cx.first_counter();
                    let seed = cx.jitter_seed();
                    node.channel = Channel::Secure {
                        link: Link::secured(
                            SessionRole::Initiator,
                            session.keys,
                            identity,
                            mrp,
                            first,
                            seed,
                        ),
                        operational: false,
                    };
                    commission_after_pase(node, cx);
                }
                PaseHandshake::Failed(error) => lose_session(node, error.into(), cx),
                other => {
                    node.channel = Channel::Pase {
                        link,
                        exchange,
                        handshake: other,
                        deadline,
                    }
                }
            }
        }
        Channel::Case {
            mut link,
            exchange,
            handshake,
            deadline,
            offered_resumption,
        } => {
            if frame.received_exchange() != exchange {
                node.channel = Channel::Case {
                    link,
                    exchange,
                    handshake,
                    deadline,
                    offered_resumption,
                };
                return;
            }
            let signer: &dyn Signer = &cx.fabric.hub_key;
            let (next, message) = handshake.step(
                Some((opcode, &frame.payload)),
                signer,
                Some(cx.now.unix),
                cx.rng,
            );
            if let Some(message) = message {
                let reliable = !matches!(next, CaseHandshake::Failed(_));
                send_handshake(
                    &mut link,
                    &node.address,
                    exchange,
                    message.opcode,
                    message.payload,
                    reliable,
                    cx,
                );
            }
            match next {
                CaseHandshake::Established(session) => {
                    if let Some(ack) = link.close_exchange(exchange) {
                        cx.send(&node.address, vec![ack]);
                    }
                    let mut mrp = cx.config.mrp;
                    mrp.peer = peer_timing(session.peer_parameters);
                    let identity = SessionIdentity {
                        local_session_id: session.local_session_id,
                        peer_session_id: session.peer_session_id,
                        local_node: NonceNodeId::from(session.local_node_id),
                        peer_node: NonceNodeId::from(session.peer_node_id),
                    };
                    let resumption = session.resumption_record.clone();
                    let first = cx.first_counter();
                    let seed = cx.jitter_seed();
                    node.channel = Channel::Secure {
                        link: Link::secured(
                            SessionRole::Initiator,
                            session.keys,
                            identity,
                            mrp,
                            first,
                            seed,
                        ),
                        operational: true,
                    };
                    on_operational(node, resumption, cx);
                }
                CaseHandshake::Failed(error) => {
                    if offered_resumption {
                        // Never offer a record the node refused again.
                        if let Some(record) = node.lifecycle.record_mut() {
                            record.resumption = None;
                        }
                    }
                    lose_session(node, error.into(), cx);
                }
                other => {
                    node.channel = Channel::Case {
                        link,
                        exchange,
                        handshake: other,
                        deadline,
                        offered_resumption,
                    }
                }
            }
        }
        other => node.channel = other,
    }
}
fn on_operational<R: CryptoRng + ?Sized>(
    node: &mut Node,
    resumption: ResumptionRecord,
    cx: &mut Cx<'_, R>,
) {
    cx.out.push(ControllerOutput::NodeStatus {
        node: node.id,
        reachable: true,
    });
    if let NodeLifecycle::Commissioning(c) = &node.lifecycle {
        let CommissioningState::EstablishingCase {
            device,
            fabric_index,
        } = c.state
        else {
            abort_commissioning(node, ControllerError::UnexpectedResponse, cx);
            return;
        };
        if !cx.config.fabric_label.as_str().is_empty() {
            progress(
                node,
                CommissioningState::UpdatingFabricLabel {
                    device,
                    fabric_index,
                    resumption,
                },
                cx,
            );
            let request = UpdateFabricLabel {
                label: cx.config.fabric_label.clone(),
            };
            commission_invoke(node, &request, cx);
        } else {
            progress(
                node,
                CommissioningState::Completing {
                    device,
                    fabric_index,
                    resumption,
                },
                cx,
            );
            commission_invoke(node, &CommissioningComplete, cx);
        }
        return;
    }
    if let NodeLifecycle::Commissioned {
        record, backoff_ms, ..
    } = &mut node.lifecycle
    {
        *backoff_ms = 0;
        record.resumption = Some(resumption);
        record.address = node.address.clone();
        cx.out.push(ControllerOutput::Persist(PersistUpdate::Node(
            record.clone(),
        )));
    }
    after_operational(node, cx);
}

fn after_operational<R: CryptoRng + ?Sized>(node: &mut Node, cx: &mut Cx<'_, R>) {
    // Subscribe first, then run whatever waited for the session.
    if node.subscription().is_none()
        && !node
            .ops
            .iter()
            .any(|op| matches!(op.purpose, Purpose::Subscribe))
    {
        let request = SubscribeRequest {
            keep_subscriptions: false,
            min_interval_floor_s: cx.config.subscribe_floor_s,
            max_interval_ceiling_s: cx.config.subscribe_ceiling_s,
            attribute_requests: vec![AttributePath::wildcard()],
            event_requests: cx.config.event_paths.clone(),
            fabric_filtered: false,
            data_version_filters: node.cache.data_version_filters(),
        };
        let deadline = cx.later(cx.config.request_timeout_ms);
        let _ = start_op(
            node,
            Purpose::Subscribe,
            Request::Subscribe(request),
            deadline,
            cx,
        );
    }
    while let Some(q) = node.queue.pop_front() {
        if let Err((purpose, e)) = start_op(node, q.purpose, q.request, q.deadline, cx) {
            finish(node, purpose, Err(e), cx);
        }
    }
}

// ---- commissioning --------------------------------------------------------------------------

fn progress<R: CryptoRng + ?Sized>(node: &mut Node, state: CommissioningState, cx: &mut Cx<'_, R>) {
    if let NodeLifecycle::Commissioning(c) = &mut node.lifecycle {
        let step = state.step();
        let previous = c.state.step();
        c.state = state;
        if previous == step && step == CommissionStep::RequestingCertificates {
            return;
        }
        cx.out.push(ControllerOutput::CommissionProgress {
            request: c.request,
            node: node.id,
            step,
        });
    }
}

const ROOT_ENDPOINT: crate::im::EndpointId = crate::im::EndpointId::new(0);

fn commission_after_pase<R: CryptoRng + ?Sized>(node: &mut Node, cx: &mut Cx<'_, R>) {
    progress(node, CommissioningState::ReadingBasicInformation, cx);
    let path = |attribute| {
        AttributePath::from(ConcreteAttributePath {
            endpoint: ROOT_ENDPOINT,
            cluster: basic_information::ID,
            attribute,
        })
    };
    commission_op(
        node,
        NodeCommand::Read {
            attributes: vec![
                path(basic_information::VENDOR_ID),
                path(basic_information::PRODUCT_ID),
            ],
        },
        cx,
    );
}

fn commission_invoke<C: ClusterCommand, R: CryptoRng + ?Sized>(
    node: &mut Node,
    command: &C,
    cx: &mut Cx<'_, R>,
) {
    match NodeCommand::invoke(ROOT_ENDPOINT, command) {
        Ok(command) => commission_op(node, command, cx),
        Err(e) => abort_commissioning(node, e.into(), cx),
    }
}

fn commission_op<R: CryptoRng + ?Sized>(node: &mut Node, command: NodeCommand, cx: &mut Cx<'_, R>) {
    let deadline = cx.later(cx.config.request_timeout_ms);
    if let Err((_, e)) = start_op(
        node,
        Purpose::Commission,
        Request::Command(command),
        deadline,
        cx,
    ) {
        abort_commissioning(node, e, cx);
    }
}

/// A step failed: disarm the fail-safe (so the device rolls back) when it is armed and the
/// session still stands, then fail the commissioning.
fn abort_commissioning<R: CryptoRng + ?Sized>(
    node: &mut Node,
    error: ControllerError,
    cx: &mut Cx<'_, R>,
) {
    let NodeLifecycle::Commissioning(c) = &node.lifecycle else {
        return;
    };
    if !c.state.armed() || !matches!(node.channel, Channel::Secure { .. }) {
        fail_commissioning(node, error, cx);
        return;
    }
    progress(node, CommissioningState::RollingBack(error), cx);
    let disarm = ArmFailSafe {
        expiry_length_s: 0,
        breadcrumb: 0,
    };
    if let Ok(command) = NodeCommand::invoke(ROOT_ENDPOINT, &disarm) {
        let deadline = cx.later(cx.config.request_timeout_ms);
        if start_op(
            node,
            Purpose::Disarm,
            Request::Command(command),
            deadline,
            cx,
        )
        .is_ok()
        {
            return;
        }
    }
    fail_commissioning(node, ControllerError::Cancelled, cx);
}

fn fail_commissioning<R: CryptoRng + ?Sized>(
    node: &mut Node,
    error: ControllerError,
    cx: &mut Cx<'_, R>,
) {
    let NodeLifecycle::Commissioning(c) = &node.lifecycle else {
        return;
    };
    let error = match &c.state {
        CommissioningState::RollingBack(original) => original.clone(),
        _ => error,
    };
    cx.reply(c.request, Err(error));
    node.disconnect(cx);
    node.lifecycle = NodeLifecycle::Removed;
}

fn response_command<C: ClusterCommand>(result: OpResult) -> Result<C, ControllerError> {
    let OpResult::Invoke(response) = result else {
        return Err(ControllerError::UnexpectedResponse);
    };
    for item in response.invoke_responses {
        match item {
            InvokeResponseItem::Command(data) => return Ok(C::from_command_data(&data)?),
            InvokeResponseItem::Status(st) if !st.status.status.is_success() => {
                return Err(ControllerError::Status {
                    status: st.status.status.get(),
                    cluster_status: st.status.cluster_status,
                })
            }
            InvokeResponseItem::Status(_) => {}
        }
    }
    Err(ControllerError::UnexpectedResponse)
}

fn invoke_ok(result: OpResult) -> Result<Vec<InvokeResponseItem>, ControllerError> {
    let OpResult::Invoke(response) = result else {
        return Err(ControllerError::UnexpectedResponse);
    };
    for item in &response.invoke_responses {
        if let InvokeResponseItem::Status(st) = item {
            if !st.status.status.is_success() {
                return Err(ControllerError::Status {
                    status: st.status.status.get(),
                    cluster_status: st.status.cluster_status,
                });
            }
        }
    }
    Ok(response.invoke_responses)
}

fn attestation_challenge(node: &Node) -> Option<crate::secret::AttestationChallenge> {
    match &node.channel {
        Channel::Secure { link, .. } => link.keys().map(|k| k.attestation_challenge().clone()),
        _ => None,
    }
}

fn elements_nonce(elements: &[u8]) -> Option<[u8; 32]> {
    let TlvValue::Structure(s) = TlvElement::decode(elements).ok()?.value else {
        return None;
    };
    s.context(2)
        .and_then(TlvValue::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
}

fn elements_certification_declaration(elements: &[u8]) -> Option<Vec<u8>> {
    let TlvValue::Structure(s) = TlvElement::decode(elements).ok()?.value else {
        return None;
    };
    s.context(1).and_then(TlvValue::as_bytes).map(<[u8]>::to_vec)
}

fn advance<R: CryptoRng + ?Sized>(
    node: &mut Node,
    result: Result<OpResult, ControllerError>,
    cx: &mut Cx<'_, R>,
) -> Result<(), ControllerError> {
    let result = result?;
    use CommissioningState as State;
    let NodeLifecycle::Commissioning(c) = &node.lifecycle else {
        return Err(ControllerError::Cancelled);
    };
    let step = c.state.step();
    let refused = |code: u8| ControllerError::CommissioningRefused { step, code };
    match &c.state {
        State::ReadingBasicInformation => {
            let OpResult::Report(report) = result else {
                return Err(ControllerError::UnexpectedResponse);
            };
            let mut vendor = None;
            let mut product = None;
            for entry in &report.attribute_reports {
                if let AttributeReport::Data(d) = entry {
                    if d.path.endpoint == Some(ROOT_ENDPOINT)
                        && d.path.cluster == Some(basic_information::ID)
                    {
                        let value = d.data.as_u64().and_then(|v| u16::try_from(v).ok());
                        match d.path.attribute {
                            Some(basic_information::VENDOR_ID) => vendor = value,
                            Some(basic_information::PRODUCT_ID) => product = value,
                            _ => {}
                        }
                    }
                }
            }
            let (Some(vendor), Some(product)) = (vendor, product) else {
                return Err(ControllerError::UnexpectedResponse);
            };
            let reported = ReportedIdentity {
                vendor_id: VendorId::new(vendor),
                product_id: ProductId::new(product),
            };
            progress(node, State::ArmingFailSafe(reported), cx);
            let arm = ArmFailSafe {
                expiry_length_s: cx.config.fail_safe_s,
                breadcrumb: 1,
            };
            commission_invoke(node, &arm, cx);
        }
        State::ArmingFailSafe(reported) => {
            let response: ArmFailSafeResponse = response_command(result)?;
            if !response.is_ok() {
                return Err(refused(response.error_code.raw()));
            }
            progress(node, State::RequestingPai(*reported), cx);
            let request = CertificateChainRequest {
                certificate_type: CertificateType::Pai,
            };
            commission_invoke(node, &request, cx);
        }
        State::RequestingPai(reported) => {
            let response: CertificateChainResponse = response_command(result)?;
            let next = State::RequestingDac {
                reported: *reported,
                pai: response.certificate,
            };
            progress(node, next, cx);
            commission_invoke(
                node,
                &CertificateChainRequest {
                    certificate_type: CertificateType::Dac,
                },
                cx,
            );
        }
        State::RequestingDac { reported, pai } => {
            let response: CertificateChainResponse = response_command(result)?;
            let request = AttestationRequest {
                attestation_nonce: c.attestation_nonce,
            };
            progress(
                node,
                State::VerifyingAttestation {
                    reported: *reported,
                    pai: pai.clone(),
                    dac: response.certificate,
                },
                cx,
            );
            commission_invoke(node, &request, cx);
        }
        State::VerifyingAttestation { reported, pai, dac } => {
            let response: AttestationResponse = response_command(result)?;
            let challenge = attestation_challenge(node).ok_or(ControllerError::Unreachable)?;
            // Fail closed: the chain to a trusted PAA, revocation check, ids consistent with
            // Basic Information, the signature over this session's challenge, our nonce, and
            // Certification Declaration verification when a CD trust store is configured.
            let device = verify_device_attestation_with_revocation(
                dac,
                pai,
                &cx.config.trust,
                &cx.config.revocation,
                cx.now.unix,
                Some(*reported),
            )?;
            verify_attestation_signature(
                &response.attestation_elements,
                &response.attestation_signature,
                &challenge,
                &device,
            )?;
            if elements_nonce(&response.attestation_elements) != Some(c.attestation_nonce) {
                return Err(ControllerError::AttestationNonce);
            }
            if let Some(cd_trust) = &cx.config.cd_trust {
                let cd_der = elements_certification_declaration(&response.attestation_elements)
                    .ok_or_else(|| {
                        AttestationError::MalformedCertificationDeclaration(
                            "missing certification_declaration in attestation_elements".into(),
                        )
                    })?;
                verify_certification_declaration(&cd_der, cd_trust, cx.now.unix, &device)?;
            }
            let csr_nonce = c.csr_nonce;
            progress(node, State::RequestingCsr(device), cx);
            let request = CsrRequest {
                csr_nonce,
                is_for_update_noc: None,
            };
            commission_invoke(node, &request, cx);
        }
        State::RequestingCsr(device) => {
            let response: CsrResponse = response_command(result)?;
            let challenge = attestation_challenge(node).ok_or(ControllerError::Unreachable)?;
            let node_id = node.id;
            let csr = verify_csr_response(
                &response.nocsr_elements,
                &response.attestation_signature,
                &challenge,
                &device.dac_public_key,
                &c.csr_nonce,
            )?;
            let noc = issue_noc(
                cx.rng,
                &cx.fabric.root,
                &cx.fabric.rcac,
                &csr,
                &NocParams {
                    node_id,
                    fabric_id: cx.config.fabric_id,
                    case_auth_tags: Vec::new(),
                    validity: validity_from(cx.now.unix)?,
                },
            )?;
            let device = ReportedIdentity {
                vendor_id: device.vendor_id,
                product_id: device.product_id,
            };
            let root = cx.fabric.rcac_tlv()?;
            progress(
                node,
                State::AddingTrustedRoot {
                    device,
                    noc: noc.encode_tlv()?,
                },
                cx,
            );
            let request = AddTrustedRootCertificate {
                root_ca_certificate: root,
            };
            commission_invoke(node, &request, cx);
        }
        State::AddingTrustedRoot { device, noc } => {
            invoke_ok(result)?;
            let noc = noc.clone();
            progress(node, State::AddingNoc(*device), cx);
            let request = AddNoc {
                noc_value: noc,
                icac_value: None,
                ipk_value: cx.fabric.ipk_epoch.clone(),
                case_admin_subject: cat_subject(cx.config.admin_cat),
                admin_vendor_id: cx.config.admin_vendor_id,
            };
            commission_invoke(node, &request, cx);
        }
        State::AddingNoc(device) => {
            let response: NocResponse = response_command(result)?;
            if response.status_code != NocStatus::Ok {
                return Err(refused(response.status_code.raw()));
            }
            let index = response
                .fabric_index
                .ok_or(ControllerError::UnexpectedResponse)?;
            let device = *device;
            // PASE is done; the node now answers on its new operational identity. The
            // fail-safe stays armed until CommissioningComplete over CASE.
            node.channel = Channel::Offline { retry_at: None };
            progress(
                node,
                State::EstablishingCase {
                    device,
                    fabric_index: index,
                },
                cx,
            );
            start_case(node, cx);
        }
        State::UpdatingFabricLabel {
            device,
            fabric_index,
            resumption,
        } => {
            let response: NocResponse = response_command(result)?;
            if response.status_code != NocStatus::Ok
                && response.status_code != NocStatus::LabelConflict
            {
                return Err(refused(response.status_code.raw()));
            }
            progress(
                node,
                State::Completing {
                    device: *device,
                    fabric_index: *fabric_index,
                    resumption: resumption.clone(),
                },
                cx,
            );
            commission_invoke(node, &CommissioningComplete, cx);
        }
        State::Completing {
            device,
            fabric_index,
            resumption,
        } => {
            let response: CommissioningCompleteResponse = response_command(result)?;
            if !response.is_ok() {
                return Err(refused(response.error_code.raw()));
            }
            let request = c.request;
            let record = NodeRecord {
                node_id: node.id,
                address: node.address.clone(),
                fabric_index: *fabric_index,
                vendor_id: device.vendor_id,
                product_id: device.product_id,
                resumption: Some(resumption.clone()),
                label: None,
            };
            node.lifecycle = NodeLifecycle::commissioned(record.clone());
            cx.out
                .push(ControllerOutput::Persist(PersistUpdate::Node(record)));
            cx.out.push(ControllerOutput::CommissionProgress {
                request,
                node: node.id,
                step: CommissionStep::Complete,
            });
            cx.reply(request, Ok(ControllerReply::Commissioned { node: node.id }));
            after_operational(node, cx);
        }
        _ => return Err(ControllerError::UnexpectedResponse),
    }
    Ok(())
}

// ---- interactions ----------------------------------------------------------------------------

fn must_be_timed(path: &crate::im::CommandPath) -> bool {
    crate::im::requires_timed_interaction(path)
}

fn submit<R: CryptoRng + ?Sized>(
    node: &mut Node,
    purpose: Purpose,
    request: Request,
    cx: &mut Cx<'_, R>,
) {
    let deadline = cx.later(cx.config.request_timeout_ms);
    if node.operational() {
        if let Err((purpose, e)) = start_op(node, purpose, request, deadline, cx) {
            finish(node, purpose, Err(e), cx);
        }
        return;
    }
    node.queue.push_back(Queued {
        purpose,
        request,
        deadline,
    });
    if matches!(node.channel, Channel::Offline { .. }) && node.record().is_some() {
        start_case(node, cx);
    }
}

fn build(
    request: Request,
    config: &ControllerConfig,
    now: Instant,
) -> Result<(ImOpcode, Vec<u8>, Stage), ControllerError> {
    let report = || Stage::Report {
        assembler: Some(ReportAssembler::new(ChunkLimits::default())),
        done: None,
    };
    let timed = |then: Action| {
        let (pending, request) = TimedRequest::start(config.timed_timeout_ms, now);
        (
            ImOpcode::TimedRequest,
            request.encode(),
            Stage::Timed { pending, then },
        )
    };
    Ok(match request {
        Request::Subscribe(s) => (ImOpcode::SubscribeRequest, s.encode()?, report()),
        Request::Command(NodeCommand::Read { attributes }) => (
            ImOpcode::ReadRequest,
            ReadRequest {
                attribute_requests: attributes,
                event_requests: Vec::new(),
                fabric_filtered: true,
                data_version_filters: Vec::new(),
            }
            .encode(),
            report(),
        ),
        Request::Command(NodeCommand::Invoke { command, timed: t }) => {
            if t || must_be_timed(&command.path) {
                timed(Action::Invoke(vec![command]))
            } else {
                (
                    ImOpcode::InvokeRequest,
                    InvokeRequest::new(vec![command])?.encode(),
                    Stage::Response,
                )
            }
        }
        Request::Command(NodeCommand::Write {
            attributes,
            timed: t,
        }) => {
            if t {
                timed(Action::Write(attributes))
            } else {
                (
                    ImOpcode::WriteRequest,
                    WriteRequest::new(attributes)?.encode(),
                    Stage::Response,
                )
            }
        }
    })
}

fn start_op<R: CryptoRng + ?Sized>(
    node: &mut Node,
    purpose: Purpose,
    request: Request,
    deadline: Instant,
    cx: &mut Cx<'_, R>,
) -> Result<(), (Purpose, ControllerError)> {
    let now = cx.now.monotonic;
    let (opcode, payload, stage) = match build(request, cx.config, now) {
        Ok(built) => built,
        Err(e) => return Err((purpose, e)),
    };
    let Channel::Secure { link, .. } = &mut node.channel else {
        return Err((purpose, ControllerError::Unreachable));
    };
    let exchange = cx.ids.exchange();
    match link.send(
        now,
        exchange,
        ProtocolId::INTERACTION_MODEL,
        opcode.byte(),
        payload,
        true,
    ) {
        Ok(datagrams) => cx.send(&node.address, datagrams),
        Err(e) => return Err((purpose, e.into())),
    }
    node.ops.push(Op {
        exchange,
        purpose,
        stage,
        deadline,
    });
    Ok(())
}

fn send_on<R: CryptoRng + ?Sized>(
    node: &mut Node,
    exchange: ExchangeKey,
    opcode: ImOpcode,
    payload: Vec<u8>,
    cx: &mut Cx<'_, R>,
) -> Result<(), ControllerError> {
    let Channel::Secure { link, .. } = &mut node.channel else {
        return Err(ControllerError::Unreachable);
    };
    let datagrams = link.send(
        cx.now.monotonic,
        exchange,
        ProtocolId::INTERACTION_MODEL,
        opcode.byte(),
        payload,
        true,
    )?;
    cx.send(&node.address, datagrams);
    Ok(())
}

fn close_exchange<R: CryptoRng + ?Sized>(
    node: &mut Node,
    exchange: ExchangeKey,
    cx: &mut Cx<'_, R>,
) {
    if let Channel::Secure { link, .. } = &mut node.channel {
        if let Some(ack) = link.close_exchange(exchange) {
            cx.send(&node.address, vec![ack]);
        }
    }
}

enum Next {
    Continue(Op),
    Done(Purpose, Result<OpResult, ControllerError>),
}

fn status_error(payload: &[u8]) -> ControllerError {
    match StatusResponse::decode(payload) {
        Ok(s) if !s.status.is_success() => ControllerError::Status {
            status: s.status.get(),
            cluster_status: None,
        },
        Ok(_) => ControllerError::UnexpectedResponse,
        Err(e) => e.into(),
    }
}

fn step_op<R: CryptoRng + ?Sized>(
    node: &mut Node,
    op: Op,
    opcode: ImOpcode,
    payload: &[u8],
    cx: &mut Cx<'_, R>,
) -> Next {
    let now = cx.now.monotonic;
    let Op {
        exchange,
        purpose,
        stage,
        deadline,
    } = op;
    match (stage, opcode) {
        (Stage::Timed { pending, then }, ImOpcode::StatusResponse) => {
            let window = match pending.on_status_response(payload, now) {
                Ok(window) => window,
                Err(e) => return Next::Done(purpose, Err(e.into())),
            };
            let built = match then {
                Action::Invoke(commands) => window
                    .invoke(commands, now)
                    .map(|r| (ImOpcode::InvokeRequest, r.encode())),
                Action::Write(writes) => window
                    .write(writes, now)
                    .map(|r| (ImOpcode::WriteRequest, r.encode())),
            };
            match built {
                Err(e) => Next::Done(purpose, Err(e.into())),
                Ok((opcode, bytes)) => match send_on(node, exchange, opcode, bytes, cx) {
                    Err(e) => Next::Done(purpose, Err(e)),
                    Ok(()) => Next::Continue(Op {
                        exchange,
                        purpose,
                        stage: Stage::Response,
                        deadline,
                    }),
                },
            }
        }
        (Stage::Response, ImOpcode::InvokeResponse) => Next::Done(
            purpose,
            InvokeResponse::decode(payload)
                .map(OpResult::Invoke)
                .map_err(Into::into),
        ),
        (Stage::Response, ImOpcode::WriteResponse) => Next::Done(
            purpose,
            WriteResponse::decode(payload)
                .map(OpResult::Write)
                .map_err(Into::into),
        ),
        (
            Stage::Report {
                assembler: Some(assembler),
                done: None,
            },
            ImOpcode::ReportData,
        ) => {
            let chunk = match ReportData::decode(payload) {
                Ok(chunk) => chunk,
                Err(e) => return Next::Done(purpose, Err(e.into())),
            };
            let needs_status = chunk.needs_status_response();
            let subscribing = matches!(purpose, Purpose::Subscribe);
            let assembly = match assembler.push(chunk) {
                Ok(assembly) => assembly,
                Err(e) => return Next::Done(purpose, Err(e.into())),
            };
            let more = matches!(assembly, Assembly::More(_));
            if (more || needs_status)
                && send_on(
                    node,
                    exchange,
                    ImOpcode::StatusResponse,
                    StatusResponse::SUCCESS.encode(),
                    cx,
                )
                .is_err()
            {
                return Next::Done(purpose, Err(ControllerError::Unreachable));
            }
            match assembly {
                Assembly::More(assembler) => Next::Continue(Op {
                    exchange,
                    purpose,
                    stage: Stage::Report {
                        assembler: Some(assembler),
                        done: None,
                    },
                    deadline,
                }),
                Assembly::Complete(report) if subscribing => Next::Continue(Op {
                    exchange,
                    purpose,
                    stage: Stage::Report {
                        assembler: None,
                        done: Some(report),
                    },
                    deadline,
                }),
                Assembly::Complete(report) => Next::Done(purpose, Ok(OpResult::Report(report))),
            }
        }
        (
            Stage::Report {
                done: Some(report), ..
            },
            ImOpcode::SubscribeResponse,
        ) => Next::Done(
            purpose,
            SubscribeResponse::decode(payload)
                .map(|r| OpResult::Subscribed(report, r))
                .map_err(Into::into),
        ),
        (_, ImOpcode::StatusResponse) => Next::Done(purpose, Err(status_error(payload))),
        _ => Next::Done(purpose, Err(ControllerError::UnexpectedResponse)),
    }
}

fn on_secure_frame<R: CryptoRng + ?Sized>(node: &mut Node, frame: MrpFrame, cx: &mut Cx<'_, R>) {
    let exchange = frame.received_exchange();
    if frame.header.protocol == ProtocolId::SECURE_CHANNEL {
        if frame.header.opcode == SecureChannelOpcode::StatusReport.byte() {
            // CloseSession (or any session-level failure): the session is gone.
            close_exchange(node, exchange, cx);
            lose_session(node, ControllerError::Unreachable, cx);
        }
        return;
    }
    if frame.header.protocol != ProtocolId::INTERACTION_MODEL {
        close_exchange(node, exchange, cx);
        return;
    }
    let Some(opcode) = ImOpcode::from_byte(frame.header.opcode) else {
        close_exchange(node, exchange, cx);
        return;
    };
    if !exchange.we_initiated {
        on_unsolicited(node, exchange, opcode, &frame.payload, cx);
        return;
    }
    let Some(position) = node.ops.iter().position(|o| o.exchange == exchange) else {
        close_exchange(node, exchange, cx);
        return;
    };
    let op = node.ops.remove(position);
    match step_op(node, op, opcode, &frame.payload, cx) {
        Next::Continue(op) => node.ops.push(op),
        Next::Done(purpose, result) => {
            close_exchange(node, exchange, cx);
            finish(node, purpose, result, cx);
        }
    }
}

fn respond_status<R: CryptoRng + ?Sized>(
    node: &mut Node,
    exchange: ExchangeKey,
    status: ImStatus,
    cx: &mut Cx<'_, R>,
) {
    let _ = send_on(
        node,
        exchange,
        ImOpcode::StatusResponse,
        StatusResponse { status }.encode(),
        cx,
    );
}

fn on_unsolicited<R: CryptoRng + ?Sized>(
    node: &mut Node,
    exchange: ExchangeKey,
    opcode: ImOpcode,
    payload: &[u8],
    cx: &mut Cx<'_, R>,
) {
    if opcode != ImOpcode::ReportData {
        respond_status(node, exchange, ImStatus::INVALID_ACTION, cx);
        return;
    }
    let Ok(chunk) = ReportData::decode(payload) else {
        respond_status(node, exchange, ImStatus::INVALID_ACTION, cx);
        return;
    };
    let Some(mut subscription) = node
        .subscription()
        .filter(|s| Some(s.id) == chunk.subscription_id)
    else {
        respond_status(node, exchange, ImStatus::INVALID_SUBSCRIPTION, cx);
        return;
    };
    let needs_status = chunk.needs_status_response();
    let assembler = node
        .inbound
        .remove(&exchange.id)
        .unwrap_or_else(|| ReportAssembler::new(ChunkLimits::default()));
    match assembler.push(chunk) {
        Ok(Assembly::More(assembler)) => {
            node.inbound.insert(exchange.id, assembler);
            respond_status(node, exchange, ImStatus::SUCCESS, cx);
        }
        Ok(Assembly::Complete(report)) => {
            subscription.liveness = cx.later(
                subscription
                    .max_interval_ms
                    .saturating_add(cx.config.liveness_margin_ms),
            );
            node.set_subscription(Some(subscription));
            apply_report(node, &report, cx);
            if needs_status {
                respond_status(node, exchange, ImStatus::SUCCESS, cx);
            } else {
                close_exchange(node, exchange, cx);
            }
        }
        Err(_) => respond_status(node, exchange, ImStatus::FAILURE, cx),
    }
}

fn apply_report<R: CryptoRng + ?Sized>(
    node: &mut Node,
    report: &AssembledReport,
    cx: &mut Cx<'_, R>,
) {
    for entry in &report.attribute_reports {
        let AttributeReport::Data(data) = entry else {
            continue;
        };
        let (Some(path), Some(version)) = (data.path.concrete(), data.data_version) else {
            continue;
        };
        if let Ok(crate::im::ApplyOutcome::Applied) = node.cache.apply(data) {
            cx.out.push(ControllerOutput::Report {
                node: node.id,
                path,
                value: data.data.clone(),
                data_version: version,
            });
        }
    }
    for event in &report.event_reports {
        cx.out.push(ControllerOutput::Event {
            node: node.id,
            report: event.clone(),
        });
    }
}

fn finish<R: CryptoRng + ?Sized>(
    node: &mut Node,
    purpose: Purpose,
    result: Result<OpResult, ControllerError>,
    cx: &mut Cx<'_, R>,
) {
    match purpose {
        Purpose::Reply(request) => {
            let reply = match result {
                Err(e) => Err(e),
                Ok(OpResult::Report(report)) => {
                    apply_report(node, &report, cx);
                    Ok(ControllerReply::Read(report.attribute_reports))
                }
                Ok(OpResult::Write(response)) => match response
                    .write_responses
                    .iter()
                    .find(|r| !r.status.status.is_success())
                {
                    Some(failed) => Err(ControllerError::Status {
                        status: failed.status.status.get(),
                        cluster_status: failed.status.cluster_status,
                    }),
                    None => Ok(ControllerReply::Written(response)),
                },
                Ok(other) => invoke_ok(other).map(ControllerReply::Invoked),
            };
            cx.reply(request, reply);
        }
        Purpose::OpenWindow(request, manual_code, discriminator) => {
            let reply = result
                .and_then(invoke_ok)
                .map(|_| ControllerReply::WindowOpened {
                    manual_code,
                    discriminator,
                });
            cx.reply(request, reply);
        }
        Purpose::Remove(request) => match result.and_then(response_command::<NocResponse>) {
            Ok(response) if response.status_code == NocStatus::Ok => {
                cx.out
                    .push(ControllerOutput::Persist(PersistUpdate::NodeRemoved(
                        node.id,
                    )));
                node.disconnect(cx);
                node.lifecycle = NodeLifecycle::Removed;
                for op in core::mem::take(&mut node.ops) {
                    finish(node, op.purpose, Err(ControllerError::Cancelled), cx);
                }
                for q in core::mem::take(&mut node.queue) {
                    finish(node, q.purpose, Err(ControllerError::Cancelled), cx);
                }
                cx.reply(request, Ok(ControllerReply::Removed { node: node.id }));
            }
            Ok(response) => cx.reply(
                request,
                Err(ControllerError::Status {
                    status: ImStatus::FAILURE.get(),
                    cluster_status: Some(response.status_code.raw()),
                }),
            ),
            Err(e) => cx.reply(request, Err(e)),
        },
        Purpose::Commission => {
            if let Err(e) = advance(node, result, cx) {
                abort_commissioning(node, e, cx);
            }
        }
        Purpose::Disarm => {
            fail_commissioning(node, ControllerError::Cancelled, cx);
        }
        Purpose::Subscribe => match result {
            Ok(OpResult::Subscribed(report, response)) => {
                let max_interval_ms = u64::from(response.max_interval_s).saturating_mul(1000);
                node.set_subscription(Some(Subscription {
                    id: response.subscription_id,
                    max_interval_ms,
                    liveness: cx
                        .later(max_interval_ms.saturating_add(cx.config.liveness_margin_ms)),
                }));
                apply_report(node, &report, cx);
            }
            _ => {
                if matches!(node.channel, Channel::Secure { .. }) {
                    lose_session(node, ControllerError::Unreachable, cx);
                }
            }
        },
    }
}

fn window_command<R: CryptoRng + ?Sized>(
    timeout: CommissioningTimeout,
    cx: &mut Cx<'_, R>,
) -> Result<(NodeCommand, ManualPairingCode, Discriminator), ControllerError> {
    let mut passcode = None;
    for _ in 0..32 {
        let raw = cx
            .rng
            .next_u32()
            .checked_rem(Passcode::MAX)
            .unwrap_or(0)
            .saturating_add(1);
        if let Ok(p) = Passcode::new(raw) {
            passcode = Some(p);
            break;
        }
    }
    let passcode = passcode.ok_or(ControllerError::Cancelled)?;
    let mut salt = [0u8; 32];
    cx.rng.fill_bytes(&mut salt);
    let salt = Pbkdf2Salt::new(&salt).ok_or(ControllerError::Cancelled)?;
    let iterations =
        Pbkdf2Iterations::new(Pbkdf2Iterations::MIN).ok_or(ControllerError::Cancelled)?;
    let discriminator = u16::try_from(cx.rng.next_u32() & 0x0FFF)
        .ok()
        .and_then(|d| Discriminator::new(d).ok())
        .ok_or(ControllerError::Cancelled)?;
    let verifier = ProverSecrets::derive(passcode, &salt, iterations)
        .verifier()
        .map_err(|e| ControllerError::Pase(e.into()))?;
    let command = OpenCommissioningWindow {
        commissioning_timeout: timeout,
        pake_passcode_verifier: verifier,
        discriminator,
        iterations,
        salt,
    };
    let manual_code = ManualPairingCode {
        discriminator: discriminator.short(),
        passcode,
        vendor_product: None,
    };
    Ok((
        NodeCommand::invoke(ROOT_ENDPOINT, &command)?,
        manual_code,
        discriminator,
    ))
}

fn open_window<R: CryptoRng + ?Sized>(
    node: &mut Node,
    request: RequestId,
    timeout: CommissioningTimeout,
    cx: &mut Cx<'_, R>,
) {
    match window_command(timeout, cx) {
        Err(e) => cx.reply(request, Err(e)),
        Ok((command, manual_code, discriminator)) => submit(
            node,
            Purpose::OpenWindow(request, manual_code, discriminator),
            Request::Command(command),
            cx,
        ),
    }
}
