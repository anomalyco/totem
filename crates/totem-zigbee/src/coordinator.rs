//! The coordinator engine: a sans-IO state machine that speaks EZSP frames.
//!
//! [`CoordinatorEngine`] drives a Silicon Labs NCP from power-up to a running network:
//!
//! 1. **Version negotiation.** A legacy-format `version` learns the NCP's protocol version; if
//!    it is in `8..=14` an extended-format `version` confirms it.
//! 2. **Endpoint.** `addEndpoint` registers the coordinator's application endpoint 1 (Home
//!    Automation) so the NCP delivers ZCL traffic to the host.
//! 3. **Network.** `networkInit` resumes a stored network. If the NCP has none and the config
//!    allows it, `setInitialSecurityState` and `formNetwork` create one. The engine is ready
//!    when `stackStatusHandler` reports the network up.
//! 4. **Joining.** [`CoordinatorEngine::permit_join`] takes a [`PermitJoinSecs`], so joining
//!    is always time-boxed. `trustCenterJoinHandler` and ZDO `Device_annce` add devices.
//! 5. **Interview.** Each new device gets `Active_EP_req`, then `Simple_Desc_req` for each
//!    application endpoint, with per-request timeouts and retries.
//! 6. **Messaging.** Incoming ZCL frames become attribute reports and typed events; outgoing
//!    ZCL frames go out with `sendUnicast`.
//!
//! EZSP over UART allows one outstanding command, so commands queue (bounded) behind the one in
//! flight. Feed NCP frames (already unwrapped from ASH) to [`CoordinatorEngine::handle_frame`],
//! write what [`CoordinatorEngine::poll_transmit`] returns, and run timers through
//! [`CoordinatorEngine::handle_timeout`].
//!
//! Not yet covered here (later slices): EZSP configuration values and trust-centre policies,
//! ZDO binding, NVM backup, leave and route management, and automatic Default Responses.

use std::collections::{BTreeMap, VecDeque};

use crate::clock::{earliest, Instant};
use crate::ezsp::{
    ApsEndpoint, ApsFrame, ApsOptions, ApsPayload, Callback, Command, DeviceUpdate, Direction,
    EndpointDescriptor, EzspError, EzspFrame, EzspVersion, FrameControl, FrameFormat, FrameId,
    IncomingMessage, InitialSecurityState, JoinDecision, MessageTag, NetworkParameters, Response,
    SendUnicast, Status,
};
use crate::ids::{
    AttributeId, ClusterId, EndpointId, Eui64, ExtendedPanId, NetworkKey, PanId, PermitJoinSecs,
    ProfileId, RadioChannel, ShortAddr, TxPower, UnicastAddr,
};
use crate::zcl::clusters::{self, ClusterCommand};
use crate::zcl::{
    AttributeRecord, FrameType, GlobalCommand, ReadAttributeResult, ReportingConfig, ZclDirection,
    ZclError, ZclFrame,
};
use crate::zdo::{
    self, ActiveEndpointsRequest, SimpleDescriptor, SimpleDescriptorRequest, ZdoError, ZdoMessage,
    ZdoStatus,
};

/// The coordinator's own application endpoint.
pub const COORDINATOR_ENDPOINT: EndpointId = match EndpointId::application(1) {
    Ok(ep) => ep,
    Err(_) => EndpointId::ZDO,
};

/// The network the coordinator runs, used when it must form one.
#[derive(Debug)]
pub struct NetworkSettings {
    /// PAN id.
    pub pan_id: PanId,
    /// Extended PAN id.
    pub extended_pan_id: ExtendedPanId,
    /// Channel.
    pub channel: RadioChannel,
    /// Radio power.
    pub tx_power: TxPower,
    /// Network key. Moved into `setInitialSecurityState` and dropped (zeroed) after.
    pub network_key: NetworkKey,
}

/// Engine tuning.
#[derive(Debug)]
pub struct CoordinatorConfig {
    /// The network to form when the NCP has none.
    pub network: NetworkSettings,
    /// Form a network when `networkInit` reports none. When false, the engine fails instead.
    pub form_if_missing: bool,
    /// How long to wait for any EZSP response.
    pub command_timeout_ms: u64,
    /// How long to wait for the network to come up after init or form.
    pub network_up_timeout_ms: u64,
    /// How long to wait for each ZDO interview answer.
    pub interview_timeout_ms: u64,
    /// Attempts per interview request.
    pub interview_attempts: u8,
    /// Devices tracked at once.
    pub max_devices: usize,
    /// Commands queued behind the one in flight.
    pub max_queued_commands: usize,
    /// Undelivered events kept (oldest dropped first).
    pub max_events: usize,
}

impl CoordinatorConfig {
    /// Defaults around the given network.
    pub fn new(network: NetworkSettings) -> Self {
        CoordinatorConfig {
            network,
            form_if_missing: true,
            command_timeout_ms: 5_000,
            network_up_timeout_ms: 15_000,
            interview_timeout_ms: 10_000,
            interview_attempts: 3,
            max_devices: 256,
            max_queued_commands: 32,
            max_events: 256,
        }
    }
}

/// Why the engine refused an operation or stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoordinatorError {
    /// The network is not up yet.
    #[error("the coordinator is not ready")]
    NotReady,
    /// The command queue is full.
    #[error("the EZSP command queue is full")]
    QueueFull,
    /// The NCP speaks a protocol version outside 8..=14.
    #[error("NCP protocol version {0} is not supported")]
    UnsupportedNcpVersion(u8),
    /// The extended `version` answer disagreed with the legacy one.
    #[error("NCP confirmed version {got}, expected {expected}")]
    VersionMismatch {
        /// From the legacy exchange.
        expected: u8,
        /// From the extended exchange.
        got: u8,
    },
    /// A command returned a failure status.
    #[error("EZSP command {frame_id:#06x} failed with {status:?}")]
    CommandFailed {
        /// The command.
        frame_id: u16,
        /// Its status.
        status: Status,
    },
    /// The NCP answered `invalidCommand`.
    #[error("NCP rejected command {frame_id:#06x} (EZSP status {reason:#04x})")]
    InvalidCommand {
        /// The command.
        frame_id: u16,
        /// `EzspStatus`.
        reason: u8,
    },
    /// The NCP has no network and forming is disabled (or already tried).
    #[error("the NCP has no network and forming is not allowed")]
    NoNetwork,
    /// No response to a command in time.
    #[error("no response to EZSP command {0:#06x}")]
    CommandTimeout(u16),
    /// The network did not come up in time.
    #[error("the network did not come up in time")]
    NetworkUpTimeout,
    /// The NCP sent a frame in the command direction.
    #[error("the NCP sent a command-direction frame")]
    UnexpectedDirection,
    /// The NCP flagged its response as truncated.
    #[error("the NCP truncated a response")]
    TruncatedResponse,
    /// A response or callback this engine did not expect.
    #[error("unexpected EZSP frame {0:#06x}")]
    UnexpectedFrame(u16),
    /// The ZDO endpoint cannot carry ZCL.
    #[error("ZCL needs an application endpoint, not the ZDO")]
    NotApplicationEndpoint,
    /// EZSP decoding or encoding failed.
    #[error(transparent)]
    Ezsp(#[from] EzspError),
    /// ZCL decoding or encoding failed.
    #[error(transparent)]
    Zcl(#[from] ZclError),
    /// ZDO decoding or encoding failed.
    #[error(transparent)]
    Zdo(#[from] ZdoError),
}

/// Where the engine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Not started.
    Idle,
    /// Exchanging `version` frames.
    NegotiatingVersion,
    /// Registering the coordinator endpoint.
    AddingEndpoint,
    /// `networkInit` in flight.
    InitializingNetwork,
    /// `setInitialSecurityState` in flight.
    ConfiguringSecurity,
    /// `formNetwork` in flight.
    FormingNetwork,
    /// Waiting for `stackStatusHandler(NETWORK_UP)`.
    AwaitingNetworkUp,
    /// Running.
    Ready,
    /// Stopped.
    Failed(CoordinatorError),
}

/// Why an interview stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterviewFailure {
    /// No answer after every attempt.
    Timeout,
    /// The device answered with a ZDO error.
    ZdoStatus(ZdoStatus),
    /// The command queue was full.
    QueueFull,
}

/// Interview progress, as callers see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterviewStatus {
    /// Not begun.
    NotStarted,
    /// Requests outstanding.
    InProgress,
    /// Every endpoint described.
    Done,
    /// Gave up.
    Failed(InterviewFailure),
}

/// A device the coordinator knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// IEEE address.
    pub eui64: Eui64,
    /// Current short address.
    pub node: UnicastAddr,
    /// Endpoints described so far.
    pub endpoints: Vec<SimpleDescriptor>,
    /// Interview progress.
    pub interview: InterviewStatus,
}

/// Something the host application should act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorEvent {
    /// Version negotiation finished.
    NcpVersion {
        /// Negotiated protocol version.
        version: EzspVersion,
        /// Stack type.
        stack_type: u8,
        /// EmberZNet version.
        stack_version: u16,
    },
    /// The network is up.
    NetworkUp {
        /// True when this engine formed it.
        formed: bool,
    },
    /// The network went down.
    NetworkDown,
    /// Some other stack status.
    StackStatus(Status),
    /// Permit-join took effect.
    PermitJoinChanged(PermitJoinSecs),
    /// The trust centre admitted a device.
    DeviceJoined {
        /// IEEE address.
        eui64: Eui64,
        /// Short address.
        node: UnicastAddr,
        /// Parent.
        parent: ShortAddr,
        /// Join or rejoin kind.
        update: DeviceUpdate,
    },
    /// A device announced itself.
    DeviceAnnounced {
        /// IEEE address.
        eui64: Eui64,
        /// Short address.
        node: UnicastAddr,
    },
    /// A device left.
    DeviceLeft {
        /// IEEE address.
        eui64: Eui64,
        /// Short address.
        node: UnicastAddr,
    },
    /// The trust centre refused a device.
    JoinDenied {
        /// IEEE address.
        eui64: Eui64,
        /// Short address.
        node: UnicastAddr,
    },
    /// The device table is full; the device was not tracked.
    DeviceTableFull {
        /// IEEE address.
        eui64: Eui64,
    },
    /// Every endpoint of a device is described.
    DeviceInterviewed {
        /// IEEE address.
        eui64: Eui64,
        /// Short address.
        node: UnicastAddr,
        /// Simple descriptors.
        endpoints: Vec<SimpleDescriptor>,
    },
    /// An interview gave up.
    InterviewFailed {
        /// IEEE address.
        eui64: Eui64,
        /// Short address.
        node: UnicastAddr,
        /// Why.
        reason: InterviewFailure,
    },
    /// A ZCL Report Attributes frame.
    AttributeReport {
        /// Sender.
        node: UnicastAddr,
        /// Sender's IEEE address, when known.
        eui64: Option<Eui64>,
        /// Sending endpoint.
        endpoint: EndpointId,
        /// Cluster.
        cluster: ClusterId,
        /// Reported attributes.
        attributes: Vec<AttributeRecord>,
    },
    /// A ZCL Read Attributes Response.
    ReadAttributesResponse {
        /// Sender.
        node: UnicastAddr,
        /// Sender's IEEE address, when known.
        eui64: Option<Eui64>,
        /// Sending endpoint.
        endpoint: EndpointId,
        /// Cluster.
        cluster: ClusterId,
        /// Results.
        results: Vec<ReadAttributeResult>,
    },
    /// Any other ZCL frame.
    ZclReceived {
        /// Sender.
        node: UnicastAddr,
        /// Sender's IEEE address, when known.
        eui64: Option<Eui64>,
        /// Sending endpoint.
        endpoint: EndpointId,
        /// Cluster.
        cluster: ClusterId,
        /// The frame.
        frame: ZclFrame,
    },
    /// The NCP refused or failed to deliver a unicast.
    SendFailed {
        /// The tag returned by the send call.
        tag: MessageTag,
        /// Why.
        status: Status,
    },
    /// A runtime command failed.
    CommandFailed {
        /// The command.
        frame_id: FrameId,
        /// Why.
        error: CoordinatorError,
    },
    /// The engine stopped.
    Failed(CoordinatorError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    LegacyVersion,
    ExtendedVersion,
    AddEndpoint,
    NetworkInit,
    Security,
    Form,
    PermitJoin(PermitJoinSecs),
    Unicast(MessageTag),
}

impl Purpose {
    fn is_startup(self) -> bool {
        !matches!(self, Purpose::PermitJoin(_) | Purpose::Unicast(_))
    }
}

#[derive(Debug)]
struct Queued {
    command: Command,
    purpose: Purpose,
}

#[derive(Debug, Clone, Copy)]
struct InFlight {
    sequence: u8,
    frame_id: FrameId,
    purpose: Purpose,
    deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    ActiveEndpoints,
    SimpleDescriptor(EndpointId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Interview {
    NotStarted,
    Waiting {
        step: Step,
        pending: VecDeque<EndpointId>,
        tsn: u8,
        attempts: u8,
        deadline: Instant,
    },
    Done,
    Failed(InterviewFailure),
}

#[derive(Debug, Clone)]
struct Device {
    node: UnicastAddr,
    endpoints: Vec<SimpleDescriptor>,
    interview: Interview,
}

/// The coordinator state machine. See the module documentation.
#[derive(Debug)]
pub struct CoordinatorEngine {
    phase: Phase,
    form_if_missing: bool,
    network_key: Option<NetworkKey>,
    parameters: NetworkParameters,
    command_timeout_ms: u64,
    network_up_timeout_ms: u64,
    interview_timeout_ms: u64,
    interview_attempts: u8,
    max_devices: usize,
    max_queued: usize,
    max_events: usize,
    version: Option<EzspVersion>,
    legacy_version: Option<u8>,
    formed: bool,
    network_up_early: bool,
    phase_deadline: Option<Instant>,
    sequence: u8,
    queue: VecDeque<Queued>,
    in_flight: Option<InFlight>,
    outbox: VecDeque<Vec<u8>>,
    events: VecDeque<CoordinatorEvent>,
    dropped_events: u64,
    devices: BTreeMap<Eui64, Device>,
    by_node: BTreeMap<UnicastAddr, Eui64>,
    zdo_tsn: u8,
    zcl_tsn: u8,
    tag: u8,
}

impl CoordinatorEngine {
    /// A new, idle engine.
    pub fn new(config: CoordinatorConfig) -> Self {
        let net = config.network;
        CoordinatorEngine {
            phase: Phase::Idle,
            form_if_missing: config.form_if_missing,
            parameters: NetworkParameters {
                extended_pan_id: net.extended_pan_id,
                pan_id: net.pan_id,
                tx_power: net.tx_power,
                channel: net.channel,
                nwk_manager: ShortAddr::COORDINATOR,
                nwk_update_id: 0,
            },
            network_key: Some(net.network_key),
            command_timeout_ms: config.command_timeout_ms,
            network_up_timeout_ms: config.network_up_timeout_ms,
            interview_timeout_ms: config.interview_timeout_ms,
            interview_attempts: config.interview_attempts.max(1),
            max_devices: config.max_devices,
            max_queued: config.max_queued_commands,
            max_events: config.max_events.max(1),
            version: None,
            legacy_version: None,
            formed: false,
            network_up_early: false,
            phase_deadline: None,
            sequence: 0,
            queue: VecDeque::new(),
            in_flight: None,
            outbox: VecDeque::new(),
            events: VecDeque::new(),
            dropped_events: 0,
            devices: BTreeMap::new(),
            by_node: BTreeMap::new(),
            zdo_tsn: 0,
            zcl_tsn: 0,
            tag: 0,
        }
    }

    /// Where the engine is.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The negotiated EZSP version.
    pub fn version(&self) -> Option<EzspVersion> {
        self.version
    }

    /// Events dropped because the queue was full.
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// One device.
    pub fn device(&self, eui64: Eui64) -> Option<DeviceInfo> {
        self.devices.get(&eui64).map(|d| info(eui64, d))
    }

    /// Every device, by IEEE address.
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.devices.iter().map(|(e, d)| info(*e, d)).collect()
    }

    /// Begins negotiation with a freshly connected NCP.
    pub fn start(&mut self, now: Instant) {
        if self.phase != Phase::Idle {
            return;
        }
        self.phase = Phase::NegotiatingVersion;
        self.push_startup(
            Command::Version {
                desired: EzspVersion::MAX.get(),
            },
            Purpose::LegacyVersion,
        );
        self.drive(now);
    }

    /// The next EZSP frame to hand to the ASH link.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.outbox.pop_front()
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<CoordinatorEvent> {
        self.events.pop_front()
    }

    /// The next instant [`CoordinatorEngine::handle_timeout`] should run.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let mut next = earliest(self.in_flight.map(|f| f.deadline), self.phase_deadline);
        for device in self.devices.values() {
            if let Interview::Waiting { deadline, .. } = device.interview {
                next = earliest(next, Some(deadline));
            }
        }
        next
    }

    /// Opens (or, with [`PermitJoinSecs::CLOSED`], closes) joining.
    pub fn permit_join(
        &mut self,
        secs: PermitJoinSecs,
        now: Instant,
    ) -> Result<(), CoordinatorError> {
        self.require_ready()?;
        self.enqueue(Command::PermitJoining(secs), Purpose::PermitJoin(secs))?;
        self.drive(now);
        Ok(())
    }

    /// The next ZCL transaction sequence number.
    pub fn next_zcl_tsn(&mut self) -> u8 {
        self.zcl_tsn = self.zcl_tsn.wrapping_add(1);
        self.zcl_tsn
    }

    /// Sends a ZCL frame to one endpoint of one node.
    pub fn send_zcl(
        &mut self,
        node: UnicastAddr,
        endpoint: EndpointId,
        cluster: ClusterId,
        frame: &ZclFrame,
        now: Instant,
    ) -> Result<MessageTag, CoordinatorError> {
        self.require_ready()?;
        if endpoint.is_zdo() {
            return Err(CoordinatorError::NotApplicationEndpoint);
        }
        let payload = ApsPayload::new(frame.encode())?;
        let aps = ApsFrame {
            profile: ProfileId::HOME_AUTOMATION,
            cluster,
            source: ApsEndpoint::Endpoint(COORDINATOR_ENDPOINT),
            destination: ApsEndpoint::Endpoint(endpoint),
            options: ApsOptions::UNICAST_DEFAULT,
            group_id: 0,
            sequence: 0,
        };
        let tag = self.unicast(node, aps, payload)?;
        self.drive(now);
        Ok(tag)
    }

    /// Sends a cluster-specific command.
    pub fn send_command(
        &mut self,
        node: UnicastAddr,
        endpoint: EndpointId,
        command: &ClusterCommand,
        now: Instant,
    ) -> Result<MessageTag, CoordinatorError> {
        let tsn = self.next_zcl_tsn();
        let frame = command.to_frame(tsn);
        self.send_zcl(node, endpoint, command.cluster(), &frame, now)
    }

    /// Sends Read Attributes.
    pub fn read_attributes(
        &mut self,
        node: UnicastAddr,
        endpoint: EndpointId,
        cluster: ClusterId,
        attributes: Vec<AttributeId>,
        now: Instant,
    ) -> Result<MessageTag, CoordinatorError> {
        let tsn = self.next_zcl_tsn();
        let frame = ZclFrame::global(
            tsn,
            ZclDirection::ClientToServer,
            &GlobalCommand::ReadAttributes(attributes),
        )?;
        self.send_zcl(node, endpoint, cluster, &frame, now)
    }

    /// Sends Configure Reporting.
    pub fn configure_reporting(
        &mut self,
        node: UnicastAddr,
        endpoint: EndpointId,
        cluster: ClusterId,
        configs: Vec<ReportingConfig>,
        now: Instant,
    ) -> Result<MessageTag, CoordinatorError> {
        let tsn = self.next_zcl_tsn();
        let frame = ZclFrame::global(
            tsn,
            ZclDirection::ClientToServer,
            &GlobalCommand::ConfigureReporting(configs),
        )?;
        self.send_zcl(node, endpoint, cluster, &frame, now)
    }

    /// Takes one EZSP frame from the NCP.
    ///
    /// An error means the frame was malformed or unexpected; the engine's state is unchanged
    /// unless the frame answered a startup command, which then fails the engine.
    pub fn handle_frame(&mut self, bytes: &[u8], now: Instant) -> Result<(), CoordinatorError> {
        let result = self.handle_frame_inner(bytes, now);
        self.drive(now);
        result
    }

    fn handle_frame_inner(&mut self, bytes: &[u8], now: Instant) -> Result<(), CoordinatorError> {
        let (frame, _format) = EzspFrame::decode(bytes)?;
        if frame.control.direction != Direction::Response {
            return Err(CoordinatorError::UnexpectedDirection);
        }
        let version = self.version.unwrap_or(EzspVersion::MIN);
        let answers_in_flight = self.in_flight.is_some_and(|f| {
            f.sequence == frame.sequence
                && (f.frame_id == frame.frame_id || frame.frame_id == FrameId::INVALID_COMMAND)
        }) && !Callback::is_callback_id(frame.frame_id);
        if answers_in_flight {
            let Some(flight) = self.in_flight.take() else {
                return Ok(());
            };
            let decoded = if frame.control.truncated {
                Err(CoordinatorError::TruncatedResponse)
            } else {
                Response::decode(frame.frame_id, &frame.parameters, version)
                    .map_err(CoordinatorError::from)
            };
            return match decoded {
                Ok(response) => {
                    self.on_response(flight, response, now);
                    Ok(())
                }
                Err(error) => {
                    self.command_error(flight, error);
                    Err(error)
                }
            };
        }
        if Callback::is_callback_id(frame.frame_id) {
            let callback = Callback::decode(frame.frame_id, &frame.parameters, version)?;
            return self.on_callback(callback, now);
        }
        Err(CoordinatorError::UnexpectedFrame(frame.frame_id.0))
    }

    /// Runs every timer due by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(flight) = self.in_flight {
            if now >= flight.deadline {
                self.in_flight = None;
                self.fail(CoordinatorError::CommandTimeout(flight.frame_id.0));
                return;
            }
        }
        if self.phase_deadline.is_some_and(|at| now >= at) {
            self.fail(CoordinatorError::NetworkUpTimeout);
            return;
        }
        let due: Vec<Eui64> = self
            .devices
            .iter()
            .filter(|(_, d)| matches!(d.interview, Interview::Waiting { deadline, .. } if now >= deadline))
            .map(|(e, _)| *e)
            .collect();
        for eui64 in due {
            self.retry_interview(eui64, now);
        }
        self.drive(now);
    }

    fn require_ready(&self) -> Result<(), CoordinatorError> {
        if self.phase == Phase::Ready {
            Ok(())
        } else {
            Err(CoordinatorError::NotReady)
        }
    }

    fn push_event(&mut self, event: CoordinatorEvent) {
        if self.events.len() >= self.max_events {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(event);
    }

    fn fail(&mut self, error: CoordinatorError) {
        if matches!(self.phase, Phase::Failed(_)) {
            return;
        }
        self.phase = Phase::Failed(error);
        self.phase_deadline = None;
        self.queue.clear();
        self.push_event(CoordinatorEvent::Failed(error));
    }

    fn push_startup(&mut self, command: Command, purpose: Purpose) {
        // Startup commands are sequential; there is never a backlog in front of them.
        self.queue.push_back(Queued { command, purpose });
    }

    fn enqueue(&mut self, command: Command, purpose: Purpose) -> Result<(), CoordinatorError> {
        if self.queue.len() >= self.max_queued {
            return Err(CoordinatorError::QueueFull);
        }
        self.queue.push_back(Queued { command, purpose });
        Ok(())
    }

    fn unicast(
        &mut self,
        node: UnicastAddr,
        aps: ApsFrame,
        payload: ApsPayload,
    ) -> Result<MessageTag, CoordinatorError> {
        self.tag = self.tag.wrapping_add(1);
        let tag = MessageTag(self.tag);
        self.enqueue(
            Command::SendUnicast(SendUnicast {
                destination: node,
                aps,
                tag,
                payload,
            }),
            Purpose::Unicast(tag),
        )?;
        Ok(tag)
    }

    fn drive(&mut self, now: Instant) {
        while self.in_flight.is_none() {
            if matches!(self.phase, Phase::Failed(_)) {
                self.queue.clear();
                return;
            }
            let Some(Queued { command, purpose }) = self.queue.pop_front() else {
                return;
            };
            let frame_id = command.frame_id();
            let version = self.version.unwrap_or(EzspVersion::MIN);
            let format = if purpose == Purpose::LegacyVersion {
                FrameFormat::Legacy
            } else {
                FrameFormat::Extended
            };
            let encoded = command.encode_parameters(version).and_then(|parameters| {
                EzspFrame {
                    sequence: self.sequence,
                    control: FrameControl::COMMAND,
                    frame_id,
                    parameters,
                }
                .encode(format)
            });
            drop(command);
            match encoded {
                Ok(bytes) => {
                    self.outbox.push_back(bytes);
                    self.in_flight = Some(InFlight {
                        sequence: self.sequence,
                        frame_id,
                        purpose,
                        deadline: now.saturating_add_millis(self.command_timeout_ms),
                    });
                    self.sequence = self.sequence.wrapping_add(1);
                }
                Err(error) => {
                    let flight = InFlight {
                        sequence: self.sequence,
                        frame_id,
                        purpose,
                        deadline: now,
                    };
                    self.command_error(flight, error.into());
                }
            }
        }
    }

    fn command_error(&mut self, flight: InFlight, error: CoordinatorError) {
        if flight.purpose.is_startup() {
            self.fail(error);
        } else {
            self.push_event(CoordinatorEvent::CommandFailed {
                frame_id: flight.frame_id,
                error,
            });
        }
    }

    fn status_check(&mut self, flight: InFlight, status: Status) -> bool {
        if status.is_success() {
            true
        } else {
            self.command_error(
                flight,
                CoordinatorError::CommandFailed {
                    frame_id: flight.frame_id.0,
                    status,
                },
            );
            false
        }
    }

    fn wait_for_network_up(&mut self, now: Instant) {
        if self.network_up_early {
            self.network_up_early = false;
            self.become_ready();
        } else {
            self.phase = Phase::AwaitingNetworkUp;
            self.phase_deadline = Some(now.saturating_add_millis(self.network_up_timeout_ms));
        }
    }

    fn become_ready(&mut self) {
        self.phase = Phase::Ready;
        self.phase_deadline = None;
        self.push_event(CoordinatorEvent::NetworkUp {
            formed: self.formed,
        });
    }

    fn on_response(&mut self, flight: InFlight, response: Response, now: Instant) {
        if let Response::InvalidCommand(reason) = response {
            self.command_error(
                flight,
                CoordinatorError::InvalidCommand {
                    frame_id: flight.frame_id.0,
                    reason,
                },
            );
            return;
        }
        match (flight.purpose, response) {
            (Purpose::LegacyVersion, Response::Version(info)) => {
                match EzspVersion::new(info.protocol_version) {
                    Ok(version) => {
                        self.legacy_version = Some(version.get());
                        self.push_startup(
                            Command::Version {
                                desired: version.get(),
                            },
                            Purpose::ExtendedVersion,
                        );
                    }
                    Err(_) => self.fail(CoordinatorError::UnsupportedNcpVersion(
                        info.protocol_version,
                    )),
                }
            }
            (Purpose::ExtendedVersion, Response::Version(info)) => {
                let expected = self.legacy_version.unwrap_or(0);
                match EzspVersion::new(info.protocol_version) {
                    Ok(version) if version.get() == expected => {
                        self.version = Some(version);
                        self.push_event(CoordinatorEvent::NcpVersion {
                            version,
                            stack_type: info.stack_type,
                            stack_version: info.stack_version,
                        });
                        self.phase = Phase::AddingEndpoint;
                        self.push_startup(
                            Command::AddEndpoint(EndpointDescriptor {
                                endpoint: COORDINATOR_ENDPOINT,
                                profile: ProfileId::HOME_AUTOMATION,
                                device_id: 0x0005,
                                device_version: 0,
                                input_clusters: vec![clusters::BASIC],
                                output_clusters: vec![
                                    clusters::BASIC,
                                    clusters::ON_OFF,
                                    clusters::LEVEL_CONTROL,
                                    clusters::DOOR_LOCK,
                                    clusters::WINDOW_COVERING,
                                    clusters::THERMOSTAT,
                                    clusters::COLOR_CONTROL,
                                    clusters::IAS_ZONE,
                                ],
                            }),
                            Purpose::AddEndpoint,
                        );
                    }
                    _ => self.fail(CoordinatorError::VersionMismatch {
                        expected,
                        got: info.protocol_version,
                    }),
                }
            }
            (Purpose::AddEndpoint, Response::Status(status)) => {
                if self.status_check(flight, status) {
                    self.phase = Phase::InitializingNetwork;
                    self.push_startup(Command::NetworkInit { bitmask: 0 }, Purpose::NetworkInit);
                }
            }
            (Purpose::NetworkInit, Response::Status(Status::Success)) => {
                self.formed = false;
                self.wait_for_network_up(now);
            }
            (Purpose::NetworkInit, Response::Status(Status::NotJoined)) => {
                match (self.form_if_missing, self.network_key.take()) {
                    (true, Some(key)) => {
                        self.phase = Phase::ConfiguringSecurity;
                        self.push_startup(
                            Command::SetInitialSecurityState(InitialSecurityState::coordinator(
                                key,
                            )),
                            Purpose::Security,
                        );
                    }
                    _ => self.fail(CoordinatorError::NoNetwork),
                }
            }
            (Purpose::Security, Response::Status(status)) => {
                if self.status_check(flight, status) {
                    self.phase = Phase::FormingNetwork;
                    self.push_startup(Command::FormNetwork(self.parameters), Purpose::Form);
                }
            }
            (Purpose::Form, Response::Status(status)) => {
                if self.status_check(flight, status) {
                    self.formed = true;
                    self.wait_for_network_up(now);
                }
            }
            (Purpose::PermitJoin(secs), Response::Status(status)) => {
                if self.status_check(flight, status) {
                    self.push_event(CoordinatorEvent::PermitJoinChanged(secs));
                }
            }
            (Purpose::Unicast(tag), Response::SendUnicast { status, .. }) => {
                if !status.is_success() {
                    self.push_event(CoordinatorEvent::SendFailed { tag, status });
                }
            }
            (_, Response::Status(status)) if !status.is_success() => {
                self.status_check(flight, status);
            }
            _ => self.command_error(flight, CoordinatorError::UnexpectedFrame(flight.frame_id.0)),
        }
    }

    fn on_callback(&mut self, callback: Callback, now: Instant) -> Result<(), CoordinatorError> {
        match callback {
            Callback::StackStatus(Status::NetworkUp) => match self.phase {
                Phase::AwaitingNetworkUp => self.become_ready(),
                Phase::InitializingNetwork | Phase::FormingNetwork => {
                    self.network_up_early = true;
                }
                _ => {}
            },
            Callback::StackStatus(Status::NetworkDown) => {
                if self.phase == Phase::Ready {
                    self.push_event(CoordinatorEvent::NetworkDown);
                    self.phase = Phase::AwaitingNetworkUp;
                    self.phase_deadline =
                        Some(now.saturating_add_millis(self.network_up_timeout_ms));
                }
            }
            Callback::StackStatus(status) => {
                self.push_event(CoordinatorEvent::StackStatus(status));
            }
            Callback::TrustCenterJoin(join) => match (join.update, join.decision) {
                (DeviceUpdate::DeviceLeft, _) => {
                    if self.devices.remove(&join.eui64).is_some() {
                        self.by_node.retain(|_, e| *e != join.eui64);
                    }
                    self.push_event(CoordinatorEvent::DeviceLeft {
                        eui64: join.eui64,
                        node: join.node,
                    });
                }
                (_, JoinDecision::Deny) => self.push_event(CoordinatorEvent::JoinDenied {
                    eui64: join.eui64,
                    node: join.node,
                }),
                (update, _) => {
                    if self.upsert(join.eui64, join.node) {
                        self.push_event(CoordinatorEvent::DeviceJoined {
                            eui64: join.eui64,
                            node: join.node,
                            parent: join.parent,
                            update,
                        });
                        self.start_interview(join.eui64, now);
                    }
                }
            },
            Callback::IncomingMessage(message) => return self.on_message(message, now),
            Callback::MessageSent(sent) => {
                if !sent.status.is_success() {
                    self.push_event(CoordinatorEvent::SendFailed {
                        tag: sent.tag,
                        status: sent.status,
                    });
                }
            }
        }
        Ok(())
    }

    fn on_message(
        &mut self,
        message: IncomingMessage,
        now: Instant,
    ) -> Result<(), CoordinatorError> {
        let node = message.sender;
        let eui64 = self.by_node.get(&node).copied().or(message.sender_eui64);
        if message.aps.profile == zdo::PROFILE
            && message.aps.source == ApsEndpoint::Endpoint(EndpointId::ZDO)
        {
            let zdo = ZdoMessage::decode(message.aps.cluster, message.payload.as_bytes())?;
            self.on_zdo(node, zdo, now);
            return Ok(());
        }
        let Some(endpoint) = message.aps.source.endpoint().filter(|e| !e.is_zdo()) else {
            return Ok(());
        };
        let cluster = message.aps.cluster;
        let frame = ZclFrame::decode(message.payload.as_bytes())?;
        let event = if frame.header.frame_type == FrameType::Global
            && frame.header.manufacturer_code.is_none()
        {
            match frame.global_command()? {
                GlobalCommand::ReportAttributes(attributes) => CoordinatorEvent::AttributeReport {
                    node,
                    eui64,
                    endpoint,
                    cluster,
                    attributes,
                },
                GlobalCommand::ReadAttributesResponse(results) => {
                    CoordinatorEvent::ReadAttributesResponse {
                        node,
                        eui64,
                        endpoint,
                        cluster,
                        results,
                    }
                }
                _ => CoordinatorEvent::ZclReceived {
                    node,
                    eui64,
                    endpoint,
                    cluster,
                    frame,
                },
            }
        } else {
            CoordinatorEvent::ZclReceived {
                node,
                eui64,
                endpoint,
                cluster,
                frame,
            }
        };
        self.push_event(event);
        Ok(())
    }

    fn on_zdo(&mut self, sender: UnicastAddr, message: ZdoMessage, now: Instant) {
        match message {
            ZdoMessage::DeviceAnnounce(annce) => {
                if self.upsert(annce.eui64, annce.node) {
                    self.push_event(CoordinatorEvent::DeviceAnnounced {
                        eui64: annce.eui64,
                        node: annce.node,
                    });
                    self.start_interview(annce.eui64, now);
                }
            }
            ZdoMessage::ActiveEndpointsResponse(rsp) => {
                let Some(eui64) = self.by_node.get(&sender).copied() else {
                    return;
                };
                let expected = matches!(
                    self.devices.get(&eui64).map(|d| &d.interview),
                    Some(Interview::Waiting { step: Step::ActiveEndpoints, tsn, .. }) if *tsn == rsp.tsn
                );
                if !expected {
                    return;
                }
                if rsp.status != ZdoStatus::SUCCESS {
                    self.interview_failed(eui64, InterviewFailure::ZdoStatus(rsp.status));
                    return;
                }
                if let Some(device) = self.devices.get_mut(&eui64) {
                    device.endpoints.clear();
                }
                self.next_descriptor(eui64, rsp.endpoints.into_iter().collect(), now);
            }
            ZdoMessage::SimpleDescriptorResponse(rsp) => {
                let Some(eui64) = self.by_node.get(&sender).copied() else {
                    return;
                };
                let Some(device) = self.devices.get_mut(&eui64) else {
                    return;
                };
                let Interview::Waiting {
                    step: Step::SimpleDescriptor(endpoint),
                    pending,
                    tsn,
                    ..
                } = &device.interview
                else {
                    return;
                };
                if *tsn != rsp.tsn {
                    return;
                }
                let endpoint = *endpoint;
                let pending = pending.clone();
                if rsp.status == ZdoStatus::SUCCESS {
                    if let Some(descriptor) = rsp.descriptor.filter(|d| d.endpoint == endpoint) {
                        device.endpoints.push(descriptor);
                    }
                }
                self.next_descriptor(eui64, pending, now);
            }
            ZdoMessage::ActiveEndpointsRequest(_)
            | ZdoMessage::SimpleDescriptorRequest(_)
            | ZdoMessage::Other { .. } => {}
        }
    }

    fn upsert(&mut self, eui64: Eui64, node: UnicastAddr) -> bool {
        if let Some(device) = self.devices.get_mut(&eui64) {
            if device.node != node {
                let old = device.node;
                device.node = node;
                self.by_node.remove(&old);
            }
            self.by_node.insert(node, eui64);
            return true;
        }
        if self.devices.len() >= self.max_devices {
            self.push_event(CoordinatorEvent::DeviceTableFull { eui64 });
            return false;
        }
        self.devices.insert(
            eui64,
            Device {
                node,
                endpoints: Vec::new(),
                interview: Interview::NotStarted,
            },
        );
        self.by_node.insert(node, eui64);
        true
    }

    fn start_interview(&mut self, eui64: Eui64, now: Instant) {
        let startable = self
            .devices
            .get(&eui64)
            .is_some_and(|d| matches!(d.interview, Interview::NotStarted | Interview::Failed(_)));
        if startable {
            self.send_step(eui64, Step::ActiveEndpoints, VecDeque::new(), 1, now);
        }
    }

    fn next_descriptor(&mut self, eui64: Eui64, mut pending: VecDeque<EndpointId>, now: Instant) {
        match pending.pop_front() {
            Some(endpoint) => {
                self.send_step(eui64, Step::SimpleDescriptor(endpoint), pending, 1, now)
            }
            None => {
                let Some(device) = self.devices.get_mut(&eui64) else {
                    return;
                };
                device.interview = Interview::Done;
                let event = CoordinatorEvent::DeviceInterviewed {
                    eui64,
                    node: device.node,
                    endpoints: device.endpoints.clone(),
                };
                self.push_event(event);
            }
        }
    }

    fn send_step(
        &mut self,
        eui64: Eui64,
        step: Step,
        pending: VecDeque<EndpointId>,
        attempts: u8,
        now: Instant,
    ) {
        let Some(node) = self.devices.get(&eui64).map(|d| d.node) else {
            return;
        };
        self.zdo_tsn = self.zdo_tsn.wrapping_add(1);
        let tsn = self.zdo_tsn;
        let (cluster, message) = match step {
            Step::ActiveEndpoints => (
                zdo::ACTIVE_EP_REQ,
                ZdoMessage::ActiveEndpointsRequest(ActiveEndpointsRequest { tsn, node }),
            ),
            Step::SimpleDescriptor(endpoint) => (
                zdo::SIMPLE_DESC_REQ,
                ZdoMessage::SimpleDescriptorRequest(SimpleDescriptorRequest {
                    tsn,
                    node,
                    endpoint,
                }),
            ),
        };
        let sent = message
            .encode()
            .map_err(CoordinatorError::from)
            .and_then(|bytes| ApsPayload::new(bytes).map_err(CoordinatorError::from))
            .and_then(|payload| {
                let aps = ApsFrame {
                    profile: zdo::PROFILE,
                    cluster,
                    source: ApsEndpoint::Endpoint(EndpointId::ZDO),
                    destination: ApsEndpoint::Endpoint(EndpointId::ZDO),
                    options: ApsOptions::UNICAST_DEFAULT,
                    group_id: 0,
                    sequence: 0,
                };
                self.unicast(node, aps, payload)
            });
        match sent {
            Ok(_) => {
                if let Some(device) = self.devices.get_mut(&eui64) {
                    device.interview = Interview::Waiting {
                        step,
                        pending,
                        tsn,
                        attempts,
                        deadline: now.saturating_add_millis(self.interview_timeout_ms),
                    };
                }
            }
            Err(_) => self.interview_failed(eui64, InterviewFailure::QueueFull),
        }
    }

    fn retry_interview(&mut self, eui64: Eui64, now: Instant) {
        let Some(Interview::Waiting {
            step,
            pending,
            attempts,
            ..
        }) = self.devices.get(&eui64).map(|d| d.interview.clone())
        else {
            return;
        };
        if attempts >= self.interview_attempts {
            self.interview_failed(eui64, InterviewFailure::Timeout);
        } else {
            self.send_step(eui64, step, pending, attempts.saturating_add(1), now);
        }
    }

    fn interview_failed(&mut self, eui64: Eui64, reason: InterviewFailure) {
        let Some(device) = self.devices.get_mut(&eui64) else {
            return;
        };
        device.interview = Interview::Failed(reason);
        let node = device.node;
        self.push_event(CoordinatorEvent::InterviewFailed {
            eui64,
            node,
            reason,
        });
    }
}

fn info(eui64: Eui64, device: &Device) -> DeviceInfo {
    DeviceInfo {
        eui64,
        node: device.node,
        endpoints: device.endpoints.clone(),
        interview: match &device.interview {
            Interview::NotStarted => InterviewStatus::NotStarted,
            Interview::Waiting { .. } => InterviewStatus::InProgress,
            Interview::Done => InterviewStatus::Done,
            Interview::Failed(reason) => InterviewStatus::Failed(*reason),
        },
    }
}
