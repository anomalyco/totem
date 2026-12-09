//! End-to-end tests for the native Zigbee coordinator shell (`totem-adapter-zigbee::native`)
//! driving `totem-zigbee::{AshLink, CoordinatorEngine}` over an in-memory `tokio::io::duplex`
//! stream with a real hardened `totem-core` bus and `VaultStore`.
//!
//! Every await is bounded by an explicit timeout so no test can ever hang.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot};
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, EventKind, PrincipalId, SchemaName, SchemaPattern,
};
use totem_adapter_vault::{BackupKdfParams, BackupScope, SecretKind, VaultStore};
use totem_adapter_zigbee::native::{
    device_slug, DeclaredNativeDevice, NativeZigbeeAdapter, NativeZigbeeConfig, StoredNetwork,
    DEFAULT_NETWORK_SECRET_NAME,
};
use totem_adapter_zigbee::{zigbee_schemas, ZigbeeCapability};
use totem_zigbee::ash::{AshConfig, AshLink, AshPayload, AshRole};
use totem_zigbee::clock::Instant as ZigbeeInstant;
use totem_zigbee::coordinator::InterviewStatus;
use totem_zigbee::ezsp::{
    ApsEndpoint, ApsFrame, ApsOptions, ApsPayload, Callback, Command, DeviceUpdate, Direction,
    EzspFrame, EzspVersion, FrameControl, FrameFormat, FrameId, IncomingMessage,
    IncomingMessageType, JoinDecision, MessageSent, NetworkParameters, Response, SendUnicast,
    Status, TrustCenterJoin, VersionInfo,
};
use totem_zigbee::ids::{
    AttributeId, ClusterId, EndpointId, Eui64, ExtendedPanId, IdError, LinkKey, NetworkKey, PanId,
    PermitJoinSecs, ProfileId, RadioChannel, ShortAddr, TxPower, UnicastAddr,
};
use totem_zigbee::zcl::clusters::{
    self, ClusterCommand, ClusterNotification, ColorCommand, DoorLockCommand, EnrollResponseCode,
    Hue, IasZoneCommand, IdentifyCommand, Level, LevelCommand, Mireds, OnOffCommand, Percent,
    Saturation, TransitionTime, WindowCoveringCommand, ZoneStatus, ZoneType,
};
use totem_zigbee::zcl::{
    AttributeRecord, FrameType, GlobalCommand, ReadAttributeResult, ZclDirection, ZclFrame,
    ZclValue,
};
use totem_zigbee::zdo::{
    ActiveEndpointsResponse, SimpleDescriptor, SimpleDescriptorResponse, ZdoMessage, ZdoStatus,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const NO_EVENT_TIMEOUT: Duration = Duration::from_millis(250);

const INITIAL_NET_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x10, 0x12, 0x14, 0x16, 0x18, 0x1A, 0x1C, 0x1E,
];
const INITIAL_LINK_KEY: [u8; 16] = *b"ZigBeeAlliance09";

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

fn ep(n: u8) -> EndpointId {
    EndpointId::application(n).expect("app endpoint")
}

fn node(n: u16) -> UnicastAddr {
    UnicastAddr::new(n).expect("unicast addr")
}

fn eui(text: &str) -> Eui64 {
    text.parse().expect("eui64")
}

fn sample_network() -> StoredNetwork {
    StoredNetwork::new(
        PanId::new(0x1A62).expect("pan id"),
        ExtendedPanId::new([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]).expect("epan"),
        RadioChannel::new(15).expect("channel"),
        TxPower::new(5).expect("tx power"),
        NetworkKey::new(INITIAL_NET_KEY).expect("network key"),
        LinkKey::new(INITIAL_LINK_KEY).expect("link key"),
    )
}

#[derive(Clone)]
struct FakeDevice {
    eui64: Eui64,
    node: UnicastAddr,
    endpoints: Vec<SimpleDescriptor>,
    ias_zone_type: Option<ZoneType>,
}

#[derive(Debug, Clone)]
struct RecordedZcl {
    destination: UnicastAddr,
    endpoint: EndpointId,
    cluster: ClusterId,
    frame: ZclFrame,
}

#[derive(Debug, Clone)]
struct NcpSnapshot {
    log: Vec<&'static str>,
    formed_params: Option<NetworkParameters>,
    key_bytes: Option<[u8; 16]>,
    permits: Vec<u8>,
}

enum NcpControl {
    Join(FakeDevice),
    Leave {
        eui64: Eui64,
        node: UnicastAddr,
    },
    DeliverZcl {
        from: UnicastAddr,
        source_ep: u8,
        cluster: ClusterId,
        frame: ZclFrame,
    },
    Snapshot(oneshot::Sender<NcpSnapshot>),
    Shutdown,
}

struct SimNcpState {
    version: u8,
    has_network: bool,
    out: VecDeque<Vec<u8>>,
    log: Vec<&'static str>,
    key_bytes: Option<[u8; 16]>,
    formed_params: Option<NetworkParameters>,
    permits: Vec<u8>,
    devices: Vec<FakeDevice>,
    aps_seq: u8,
    zcl_tx: mpsc::Sender<RecordedZcl>,
}

impl SimNcpState {
    fn new(version: u8, has_network: bool, zcl_tx: mpsc::Sender<RecordedZcl>) -> Self {
        Self {
            version,
            has_network,
            out: VecDeque::new(),
            log: Vec::new(),
            key_bytes: None,
            formed_params: None,
            permits: Vec::new(),
            devices: Vec::new(),
            aps_seq: 0,
            zcl_tx,
        }
    }

    fn ver(&self) -> EzspVersion {
        EzspVersion::new(self.version).expect("ezsp version")
    }

    fn reply(&mut self, sequence: u8, frame_id: FrameId, parameters: Vec<u8>, format: FrameFormat) {
        let frame = EzspFrame {
            sequence,
            control: FrameControl::RESPONSE,
            frame_id,
            parameters,
        };
        self.out
            .push_back(frame.encode(format).expect("encode ezsp reply"));
    }

    fn callback(&mut self, callback: Callback) {
        let frame = EzspFrame {
            sequence: 0xEE,
            control: FrameControl::ASYNC_CALLBACK,
            frame_id: callback.frame_id(),
            parameters: callback.encode(self.ver()).expect("encode callback"),
        };
        self.out
            .push_back(frame.encode(FrameFormat::Extended).expect("encode frame"));
    }

    fn deliver(
        &mut self,
        from: UnicastAddr,
        profile: ProfileId,
        cluster: ClusterId,
        source_ep: u8,
        payload: Vec<u8>,
    ) {
        let sender_eui64 = if self.ver().uses_sl_status() {
            self.devices
                .iter()
                .find(|d| d.node == from)
                .map(|d| d.eui64)
        } else {
            None
        };
        self.callback(Callback::IncomingMessage(IncomingMessage {
            kind: IncomingMessageType::Unicast,
            aps: ApsFrame {
                profile,
                cluster,
                source: ApsEndpoint::from_u8(source_ep),
                destination: ApsEndpoint::from_u8(if source_ep == 0 { 0 } else { 1 }),
                options: ApsOptions(0),
                group_id: 0,
                sequence: 0,
            },
            last_hop_lqi: 255,
            last_hop_rssi: -42,
            sender: from,
            sender_eui64,
            payload: ApsPayload::new(payload).expect("aps payload"),
        }));
    }

    fn deliver_zcl(
        &mut self,
        from: UnicastAddr,
        source_ep: u8,
        cluster: ClusterId,
        frame: &ZclFrame,
    ) {
        self.deliver(
            from,
            ProfileId::HOME_AUTOMATION,
            cluster,
            source_ep,
            frame.encode(),
        );
    }

    fn handle_ezsp(&mut self, bytes: &[u8]) {
        let (frame, format) = EzspFrame::decode(bytes).expect("decode ezsp command");
        assert_eq!(frame.control.direction, Direction::Command);
        if format == FrameFormat::Legacy {
            self.log.push("version(legacy)");
            let info = VersionInfo {
                protocol_version: self.version,
                stack_type: 2,
                stack_version: 0x7430,
            };
            self.reply(
                frame.sequence,
                FrameId::VERSION,
                info.encode(),
                FrameFormat::Legacy,
            );
            return;
        }
        let version = self.ver();
        let ok = Response::Status(Status::Success)
            .encode(version)
            .expect("encode ok");
        match Command::decode(frame.frame_id, &frame.parameters, version).expect("decode cmd") {
            Command::Version { desired } => {
                self.log.push("version");
                assert_eq!(desired, self.version);
                let info = VersionInfo {
                    protocol_version: self.version,
                    stack_type: 2,
                    stack_version: 0x7430,
                };
                self.reply(
                    frame.sequence,
                    FrameId::VERSION,
                    info.encode(),
                    FrameFormat::Extended,
                );
            }
            Command::AddEndpoint(_) => {
                self.log.push("addEndpoint");
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
            }
            Command::NetworkInit { .. } => {
                self.log.push("networkInit");
                let status = if self.has_network {
                    Status::Success
                } else {
                    Status::NotJoined
                };
                let params = Response::Status(status).encode(version).expect("status");
                self.reply(
                    frame.sequence,
                    frame.frame_id,
                    params,
                    FrameFormat::Extended,
                );
                if self.has_network {
                    self.callback(Callback::StackStatus(Status::NetworkUp));
                }
            }
            Command::SetInitialSecurityState(sec) => {
                self.log.push("setInitialSecurityState");
                self.key_bytes = Some(*sec.network_key.expose_secret());
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
            }
            Command::FormNetwork(params) => {
                self.log.push("formNetwork");
                self.formed_params = Some(params);
                self.has_network = true;
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
                self.callback(Callback::StackStatus(Status::NetworkUp));
            }
            Command::PermitJoining(secs) => {
                self.log.push("permitJoining");
                self.permits.push(secs.get());
                self.reply(frame.sequence, frame.frame_id, ok, FrameFormat::Extended);
            }
            Command::SendUnicast(send) => {
                self.log.push("sendUnicast");
                self.aps_seq = self.aps_seq.wrapping_add(1);
                let rsp = Response::SendUnicast {
                    status: Status::Success,
                    aps_sequence: self.aps_seq,
                };
                self.reply(
                    frame.sequence,
                    frame.frame_id,
                    rsp.encode(version).expect("encode sendUnicast rsp"),
                    FrameFormat::Extended,
                );
                self.callback(Callback::MessageSent(MessageSent {
                    status: Status::Success,
                    destination: send.destination.get(),
                    aps: send.aps,
                    tag: send.tag,
                }));
                if send.aps.profile == ProfileId::ZDO {
                    self.answer_zdo(&send);
                } else if let Some(dest_ep) = send.aps.destination.endpoint() {
                    if let Ok(zcl_frame) = ZclFrame::decode(send.payload.as_bytes()) {
                        // Answer IAS Zone Read Attributes automatically when configured.
                        if send.aps.cluster == clusters::IAS_ZONE
                            && zcl_frame.header.frame_type == FrameType::Global
                        {
                            if let Ok(GlobalCommand::ReadAttributes(ids)) =
                                zcl_frame.global_command()
                            {
                                self.answer_ias_read(&send, dest_ep, zcl_frame.header.tsn, &ids);
                            }
                        }
                        let _ = self.zcl_tx.try_send(RecordedZcl {
                            destination: send.destination,
                            endpoint: dest_ep,
                            cluster: send.aps.cluster,
                            frame: zcl_frame,
                        });
                    }
                }
            }
        }
    }

    fn answer_ias_read(
        &mut self,
        send: &SendUnicast,
        endpoint: EndpointId,
        tsn: u8,
        ids: &[AttributeId],
    ) {
        let Some(zone_type) = self
            .devices
            .iter()
            .find(|d| d.node == send.destination)
            .and_then(|d| d.ias_zone_type)
        else {
            return;
        };
        let mut results = Vec::new();
        for id in ids {
            if id.get() == 0x0001 {
                results.push(ReadAttributeResult::Value(AttributeRecord {
                    id: *id,
                    value: ZclValue::Enum16(zone_type.to_u16()),
                }));
            } else if id.get() == 0x0002 {
                results.push(ReadAttributeResult::Value(AttributeRecord {
                    id: *id,
                    value: ZclValue::Bitmap16(0x0000),
                }));
            }
        }
        if !results.is_empty() {
            let rsp = ZclFrame::global(
                tsn,
                ZclDirection::ServerToClient,
                &GlobalCommand::ReadAttributesResponse(results),
            )
            .expect("encode read attr rsp");
            self.deliver_zcl(send.destination, endpoint.get(), clusters::IAS_ZONE, &rsp);
        }
    }

    fn answer_zdo(&mut self, send: &SendUnicast) {
        let Some(device) = self.devices.iter().find(|d| d.node == send.destination) else {
            return;
        };
        let request =
            ZdoMessage::decode(send.aps.cluster, send.payload.as_bytes()).expect("decode zdo");
        let response = match request {
            ZdoMessage::ActiveEndpointsRequest(req) => {
                ZdoMessage::ActiveEndpointsResponse(ActiveEndpointsResponse {
                    tsn: req.tsn,
                    status: ZdoStatus::SUCCESS,
                    node: device.node.short(),
                    endpoints: device.endpoints.iter().map(|d| d.endpoint).collect(),
                    other_endpoints: vec![242],
                })
            }
            ZdoMessage::SimpleDescriptorRequest(req) => {
                let descriptor = device
                    .endpoints
                    .iter()
                    .find(|d| d.endpoint == req.endpoint)
                    .cloned();
                ZdoMessage::SimpleDescriptorResponse(SimpleDescriptorResponse {
                    tsn: req.tsn,
                    status: if descriptor.is_some() {
                        ZdoStatus::SUCCESS
                    } else {
                        ZdoStatus::NOT_ACTIVE
                    },
                    node: device.node.short(),
                    descriptor,
                })
            }
            other => panic!("unexpected ZDO request {other:?}"),
        };
        let from = device.node;
        let cluster = response.cluster();
        self.deliver(
            from,
            ProfileId::ZDO,
            cluster,
            0,
            response.encode().expect("encode zdo"),
        );
    }
}

struct SimNcpHandle {
    ctrl_tx: mpsc::Sender<NcpControl>,
    zcl_rx: mpsc::Receiver<RecordedZcl>,
    task: tokio::task::JoinHandle<()>,
}

impl SimNcpHandle {
    fn spawn(stream: DuplexStream, version: u8, has_network: bool) -> Self {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(64);
        let (zcl_tx, zcl_rx) = mpsc::channel(64);
        let task = tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            let now = || -> ZigbeeInstant {
                ZigbeeInstant::from_millis(
                    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                )
            };
            let mut ash = AshLink::new(AshConfig::new(AshRole::Ncp), now());
            let mut ncp = SimNcpState::new(version, has_network, zcl_tx);
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut pending_write: Vec<u8> = Vec::new();
            let mut write_offset: usize = 0;
            let mut read_buf = [0u8; 512];

            loop {
                let mut progressed = true;
                while progressed {
                    progressed = false;
                    while let Some(payload) = ash.poll_received() {
                        ncp.handle_ezsp(payload.as_bytes());
                        progressed = true;
                    }
                    while let Some(frame) = ncp.out.pop_front() {
                        if ash
                            .send(AshPayload::new(frame).expect("ash payload"), now())
                            .is_ok()
                        {
                            progressed = true;
                        }
                    }
                    while let Some(bytes) = ash.poll_transmit() {
                        pending_write.extend_from_slice(&bytes);
                        progressed = true;
                    }
                }

                let has_write = write_offset < pending_write.len();
                tokio::select! {
                    biased;
                    res = writer.write(&pending_write[write_offset..]), if has_write => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                write_offset += n;
                                if write_offset >= pending_write.len() {
                                    pending_write.clear();
                                    write_offset = 0;
                                }
                            }
                        }
                    }
                    res = reader.read(&mut read_buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                ash.handle_bytes(&read_buf[..n], now());
                            }
                        }
                    }
                    maybe_ctrl = ctrl_rx.recv() => {
                        match maybe_ctrl {
                            Some(NcpControl::Join(dev)) => {
                                let (eui64, addr) = (dev.eui64, dev.node);
                                ncp.devices.push(dev);
                                ncp.callback(Callback::TrustCenterJoin(TrustCenterJoin {
                                    node: addr,
                                    eui64,
                                    update: DeviceUpdate::UnsecuredJoin,
                                    decision: JoinDecision::UsePreconfiguredKey,
                                    parent: ShortAddr::COORDINATOR,
                                }));
                            }
                            Some(NcpControl::Leave { eui64, node }) => {
                                ncp.devices.retain(|d| d.eui64 != eui64);
                                ncp.callback(Callback::TrustCenterJoin(TrustCenterJoin {
                                    node,
                                    eui64,
                                    update: DeviceUpdate::DeviceLeft,
                                    decision: JoinDecision::NoAction,
                                    parent: ShortAddr::COORDINATOR,
                                }));
                            }
                            Some(NcpControl::DeliverZcl { from, source_ep, cluster, frame }) => {
                                ncp.deliver_zcl(from, source_ep, cluster, &frame);
                            }
                            Some(NcpControl::Snapshot(tx)) => {
                                let _ = tx.send(NcpSnapshot {
                                    log: ncp.log.clone(),
                                    formed_params: ncp.formed_params,
                                    key_bytes: ncp.key_bytes,
                                    permits: ncp.permits.clone(),
                                });
                            }
                            Some(NcpControl::Shutdown) | None => break,
                        }
                    }
                }
            }
        });
        Self {
            ctrl_tx,
            zcl_rx,
            task,
        }
    }

    async fn join(&self, device: FakeDevice) {
        tokio::time::timeout(TEST_TIMEOUT, self.ctrl_tx.send(NcpControl::Join(device)))
            .await
            .expect("join send timeout")
            .expect("ncp alive");
    }

    async fn leave(&self, eui64: Eui64, addr: UnicastAddr) {
        tokio::time::timeout(
            TEST_TIMEOUT,
            self.ctrl_tx.send(NcpControl::Leave { eui64, node: addr }),
        )
        .await
        .expect("leave send timeout")
        .expect("ncp alive");
    }

    async fn report_attributes(
        &self,
        from: UnicastAddr,
        source_ep: u8,
        cluster: ClusterId,
        tsn: u8,
        records: Vec<AttributeRecord>,
    ) {
        let frame = ZclFrame::global(
            tsn,
            ZclDirection::ServerToClient,
            &GlobalCommand::ReportAttributes(records),
        )
        .expect("encode report");
        self.deliver_zcl(from, source_ep, cluster, frame).await;
    }

    async fn deliver_zcl(
        &self,
        from: UnicastAddr,
        source_ep: u8,
        cluster: ClusterId,
        frame: ZclFrame,
    ) {
        tokio::time::timeout(
            TEST_TIMEOUT,
            self.ctrl_tx.send(NcpControl::DeliverZcl {
                from,
                source_ep,
                cluster,
                frame,
            }),
        )
        .await
        .expect("deliver zcl timeout")
        .expect("ncp alive");
    }

    async fn next_zcl(&mut self) -> RecordedZcl {
        tokio::time::timeout(TEST_TIMEOUT, self.zcl_rx.recv())
            .await
            .expect("waiting for zcl command timed out")
            .expect("zcl channel open")
    }

    async fn snapshot(&self) -> NcpSnapshot {
        let (tx, rx) = oneshot::channel();
        tokio::time::timeout(TEST_TIMEOUT, self.ctrl_tx.send(NcpControl::Snapshot(tx)))
            .await
            .expect("snapshot send timeout")
            .expect("ncp alive");
        tokio::time::timeout(TEST_TIMEOUT, rx)
            .await
            .expect("snapshot recv timeout")
            .expect("snapshot reply")
    }

    async fn shutdown(self) {
        let _ = self.ctrl_tx.send(NcpControl::Shutdown).await;
        let _ = tokio::time::timeout(TEST_TIMEOUT, self.task).await;
    }
}

async fn wait_for_interview(adapter: &NativeZigbeeAdapter, target: Eui64) {
    tokio::time::timeout(TEST_TIMEOUT, async {
        loop {
            if adapter
                .devices()
                .iter()
                .any(|d| d.eui64 == target && d.interview == InterviewStatus::Done)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("device interview timed out");
}

#[tokio::test]
async fn native_coordinator_boots_interviews_controls_and_persists_keys_across_restart() {
    // PermitJoinSecs strictly rejects 255 ("open forever").
    assert_eq!(PermitJoinSecs::new(255), Err(IdError::PermitJoinForever));

    let vault = Arc::new(VaultStore::in_memory());
    let bulb_eui = eui("00:17:88:01:0b:cc:dd:ee");
    let lock_eui = eui("00:0d:6f:00:0a:bc:de:f0");
    let temp_eui = eui("00:15:8d:00:01:02:03:04");

    let bulb_slug = device_slug(bulb_eui);
    let lock_slug = device_slug(lock_eui);
    let temp_slug = device_slug(temp_eui);

    // Phase 1: Boot fresh coordinator over tokio::io::duplex and form network.
    {
        let harness = TestHarness::new();
        for descriptor in zigbee_schemas() {
            harness
                .register_schema(descriptor)
                .expect("register zigbee schema");
        }

        let (host_stream, ncp_stream) = tokio::io::duplex(4096);
        let mut ncp = SimNcpHandle::spawn(ncp_stream, 13, false);

        let config = NativeZigbeeConfig::new()
            .with_initial_network(sample_network())
            .with_declared_devices([DeclaredNativeDevice::new(
                lock_eui,
                [ZigbeeCapability::Lock],
            )]);
        let adapter = Arc::new(
            NativeZigbeeAdapter::new(config, Arc::clone(&vault), host_stream)
                .expect("build native adapter"),
        );
        let mounted: Arc<dyn Adapter> = adapter.clone();
        tokio::time::timeout(TEST_TIMEOUT, harness.mount_adapter(mounted))
            .await
            .expect("mount timeout")
            .expect("mount adapter");
        tokio::time::timeout(TEST_TIMEOUT, adapter.wait_ready())
            .await
            .expect("ready timeout")
            .expect("adapter ready");

        let ready = tokio::time::timeout(TEST_TIMEOUT, adapter.wait_network_up())
            .await
            .expect("network up timeout")
            .expect("network up");
        assert_eq!(ready.version, EzspVersion::new(13).expect("v13"));
        assert!(ready.formed, "fresh NCP should form a new network");

        // Verify ASH/EZSP boot sequence and key persistence in VaultStore.
        let snap = ncp.snapshot().await;
        assert_eq!(
            snap.log,
            vec![
                "version(legacy)",
                "version",
                "addEndpoint",
                "networkInit",
                "setInitialSecurityState",
                "formNetwork",
            ]
        );
        assert_eq!(snap.key_bytes, Some(INITIAL_NET_KEY));
        let formed = snap.formed_params.expect("formed params");
        assert_eq!(formed.pan_id, PanId::new(0x1A62).expect("pan"));
        assert_eq!(formed.channel, RadioChannel::new(15).expect("ch"));

        let principal = PrincipalId::new("/adapters/zigbee").expect("principal");
        let meta = vault
            .list_metadata(Some(&principal))
            .expect("list vault metadata");
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].secret_name, DEFAULT_NETWORK_SECRET_NAME);
        assert_eq!(
            meta[0].kind,
            SecretKind::RadioKey {
                protocol: "zigbee".to_string()
            }
        );
        assert!(meta[0].allowed_hosts.is_empty());

        // Encrypted RadioKeysOnly backup preserves the Zigbee coordinator network.
        let fast_kdf = BackupKdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        let envelope = vault
            .export_encrypted_backup_with_params(
                b"backup-key",
                BackupScope::RadioKeysOnly,
                fast_kdf,
            )
            .expect("export radio key backup");
        assert_eq!(envelope.record_count, 1);
        let backup_restore_vault = VaultStore::in_memory();
        let report = backup_restore_vault
            .import_encrypted_backup(&envelope, b"backup-key")
            .expect("import backup");
        assert_eq!(report.radio_keys_imported, 1);

        // Pin the pre-declared Critical lock@1 thing before joining.
        let lock_path = format!("/zigbee/{lock_slug}/lock");
        let lock_schema = schema("lock@1");
        let lock_thing_id = harness
            .pin_adapter_critical_thing(&principal, &lock_path, lock_schema.clone())
            .expect("pin critical lock");
        harness
            .pin_thing(
                &PrincipalId::root(),
                BusAction::Request,
                lock_thing_id,
                SchemaPattern::Exact(lock_schema.clone()),
            )
            .expect("pin lock request");

        // Open permit-join strictly via PermitJoinSecs(60).
        tokio::time::timeout(
            TEST_TIMEOUT,
            adapter.permit_join(PermitJoinSecs::new(60).expect("60 secs")),
        )
        .await
        .expect("permit join timeout")
        .expect("permit join ok");
        assert_eq!(ncp.snapshot().await.permits, vec![60]);

        // Join & interview 3 simulated devices: RGB bulb, Critical DoorLock, Temperature sensor.
        let bulb_node = node(0x4C2A);
        let lock_node = node(0x5B10);
        let temp_node = node(0x6D01);

        ncp.join(FakeDevice {
            eui64: bulb_eui,
            node: bulb_node,
            endpoints: vec![SimpleDescriptor {
                endpoint: ep(11),
                profile: ProfileId::HOME_AUTOMATION,
                device_id: 0x010D,
                device_version: 1,
                input_clusters: vec![
                    clusters::BASIC,
                    clusters::ON_OFF,
                    clusters::LEVEL_CONTROL,
                    clusters::COLOR_CONTROL,
                ],
                output_clusters: Vec::new(),
            }],
            ias_zone_type: None,
        })
        .await;
        ncp.join(FakeDevice {
            eui64: lock_eui,
            node: lock_node,
            endpoints: vec![SimpleDescriptor {
                endpoint: ep(1),
                profile: ProfileId::HOME_AUTOMATION,
                device_id: 0x000A,
                device_version: 1,
                input_clusters: vec![clusters::BASIC, clusters::DOOR_LOCK],
                output_clusters: Vec::new(),
            }],
            ias_zone_type: None,
        })
        .await;
        ncp.join(FakeDevice {
            eui64: temp_eui,
            node: temp_node,
            endpoints: vec![SimpleDescriptor {
                endpoint: ep(1),
                profile: ProfileId::HOME_AUTOMATION,
                device_id: 0x0302,
                device_version: 1,
                input_clusters: vec![
                    clusters::BASIC,
                    clusters::TEMPERATURE_MEASUREMENT,
                    clusters::RELATIVE_HUMIDITY,
                    clusters::POWER_CONFIGURATION,
                ],
                output_clusters: Vec::new(),
            }],
            ias_zone_type: None,
        })
        .await;

        wait_for_interview(&adapter, bulb_eui).await;
        wait_for_interview(&adapter, lock_eui).await;
        wait_for_interview(&adapter, temp_eui).await;

        // Availability facts land for interviewed devices.
        let bulb_avail = harness
            .next_fact_matching(
                &format!("/zigbee/{bulb_slug}/availability"),
                schema("availability@1"),
                TEST_TIMEOUT,
            )
            .await
            .expect("bulb availability");
        assert_eq!(bulb_avail.payload, json!({ "status": "up" }));

        // 1. Toggle bulb on -> verify ZCL OnOffCommand::On -> device reports OnOff(true).
        let ack = tokio::time::timeout(
            TEST_TIMEOUT,
            harness.request(
                &format!("/zigbee/{bulb_slug}/switch"),
                schema("switch@1"),
                json!({ "on": true }),
            ),
        )
        .await
        .expect("switch request timeout")
        .expect("switch ack");
        assert!(matches!(ack.kind, EventKind::Response { .. }));
        assert_eq!(ack.schema, schema("adapter.ack@1"));

        let zcl = ncp.next_zcl().await;
        assert_eq!(zcl.destination, bulb_node);
        assert_eq!(zcl.endpoint, ep(11));
        assert_eq!(zcl.cluster, clusters::ON_OFF);
        assert_eq!(
            ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
                .expect("decode on/off"),
            ClusterCommand::OnOff(OnOffCommand::On)
        );

        ncp.report_attributes(
            bulb_node,
            11,
            clusters::ON_OFF,
            1,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Bool(Some(true)),
            }],
        )
        .await;
        let sw_fact = harness
            .next_fact_matching(
                &format!("/zigbee/{bulb_slug}/switch"),
                schema("switch@1"),
                TEST_TIMEOUT,
            )
            .await
            .expect("switch fact");
        assert_eq!(sw_fact.payload, json!({ "on": true }));

        // 2. Dim bulb to 0.5 -> verify ZCL MoveToLevel(127) -> device reports CurrentLevel(127).
        let ack = tokio::time::timeout(
            TEST_TIMEOUT,
            harness.request(
                &format!("/zigbee/{bulb_slug}/brightness"),
                schema("brightness@1"),
                json!({ "level": 0.5 }),
            ),
        )
        .await
        .expect("brightness request timeout")
        .expect("brightness ack");
        assert_eq!(ack.schema, schema("adapter.ack@1"));

        let zcl = ncp.next_zcl().await;
        assert_eq!(zcl.destination, bulb_node);
        assert_eq!(zcl.cluster, clusters::LEVEL_CONTROL);
        assert_eq!(
            ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
                .expect("decode level"),
            ClusterCommand::Level(LevelCommand::MoveToLevel {
                level: Level::new(127).expect("level 127"),
                transition: TransitionTime(0),
                with_on_off: true,
            })
        );

        ncp.report_attributes(
            bulb_node,
            11,
            clusters::LEVEL_CONTROL,
            2,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Uint8(127),
            }],
        )
        .await;
        let dim_fact = harness
            .next_fact_matching(
                &format!("/zigbee/{bulb_slug}/brightness"),
                schema("brightness@1"),
                TEST_TIMEOUT,
            )
            .await
            .expect("brightness fact");
        assert_eq!(dim_fact.payload, json!({ "level": 0.5 }));

        // 3. Color + ColorTemp on the RGB bulb.
        let ack = tokio::time::timeout(
            TEST_TIMEOUT,
            harness.request(
                &format!("/zigbee/{bulb_slug}/color"),
                schema("color@1"),
                json!({ "hue": 120.0, "saturation": 1.0 }),
            ),
        )
        .await
        .expect("color request timeout")
        .expect("color ack");
        assert_eq!(ack.schema, schema("adapter.ack@1"));
        let zcl = ncp.next_zcl().await;
        assert_eq!(
            ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
                .expect("decode color"),
            ClusterCommand::Color(ColorCommand::MoveToHueAndSaturation {
                hue: Hue::new(85).expect("hue"),
                saturation: Saturation::new(254).expect("sat"),
                transition: TransitionTime(0),
            })
        );

        let ack = tokio::time::timeout(
            TEST_TIMEOUT,
            harness.request(
                &format!("/zigbee/{bulb_slug}/color-temp"),
                schema("color_temp@1"),
                json!({ "kelvin": 2700 }),
            ),
        )
        .await
        .expect("ct request timeout")
        .expect("ct ack");
        assert_eq!(ack.schema, schema("adapter.ack@1"));
        let zcl = ncp.next_zcl().await;
        assert_eq!(
            ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
                .expect("decode ct"),
            ClusterCommand::Color(ColorCommand::MoveToColorTemperature {
                mireds: Mireds::new(370).expect("370 mireds"),
                transition: TransitionTime(0),
            })
        );

        // 4. Critical DoorLock (lock@1): NEVER emits optimistic state!
        harness.drain_events();
        let ack = tokio::time::timeout(
            TEST_TIMEOUT,
            harness.request(&lock_path, lock_schema.clone(), json!({ "locked": false })),
        )
        .await
        .expect("lock request timeout")
        .expect("lock ack");
        assert_eq!(ack.schema, schema("adapter.ack@1"));

        let zcl = ncp.next_zcl().await;
        assert_eq!(zcl.destination, lock_node);
        assert_eq!(zcl.cluster, clusters::DOOR_LOCK);
        assert_eq!(
            ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
                .expect("decode lock"),
            ClusterCommand::DoorLock(DoorLockCommand::Unlock(None))
        );

        // Confirm NO optimistic lock@1 fact was emitted.
        let optimistic = harness
            .next_fact_matching(&lock_path, lock_schema.clone(), NO_EVENT_TIMEOUT)
            .await;
        assert!(
            optimistic.is_err(),
            "Critical lock@1 MUST NEVER emit optimistic state before the lock reports"
        );

        // Even a LockResponse notification must not synthesize bolt state without an attribute report.
        ncp.deliver_zcl(
            lock_node,
            1,
            clusters::DOOR_LOCK,
            ClusterNotification::LockResponse {
                operation: clusters::LockOperation::Unlock,
                status: totem_zigbee::zcl::ZclStatus::SUCCESS,
            }
            .to_frame(3),
        )
        .await;
        let still_none = harness
            .next_fact_matching(&lock_path, lock_schema.clone(), NO_EVENT_TIMEOUT)
            .await;
        assert!(
            still_none.is_err(),
            "LockResponse alone must not emit Critical lock@1 state"
        );

        // Now the lock reports its actual bolt state (Unlocked = 2) -> confirmed fact lands!
        ncp.report_attributes(
            lock_node,
            1,
            clusters::DOOR_LOCK,
            4,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Enum8(2),
            }],
        )
        .await;
        let confirmed = harness
            .next_fact_matching(&lock_path, lock_schema, TEST_TIMEOUT)
            .await
            .expect("confirmed lock fact");
        assert_eq!(
            confirmed.payload,
            json!({ "locked": false, "state": "unlocked" })
        );

        // 5. Temperature + Humidity + Battery sensor report.
        ncp.report_attributes(
            temp_node,
            1,
            clusters::TEMPERATURE_MEASUREMENT,
            5,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Int16(2150),
            }],
        )
        .await;
        ncp.report_attributes(
            temp_node,
            1,
            clusters::RELATIVE_HUMIDITY,
            6,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Uint16(4850),
            }],
        )
        .await;
        ncp.report_attributes(
            temp_node,
            1,
            clusters::POWER_CONFIGURATION,
            7,
            vec![AttributeRecord {
                id: AttributeId::new(0x0021),
                value: ZclValue::Uint8(160),
            }],
        )
        .await;

        let temp_fact = harness
            .next_fact_matching(
                &format!("/zigbee/{temp_slug}/temperature"),
                schema("temperature@1"),
                TEST_TIMEOUT,
            )
            .await
            .expect("temperature fact");
        assert_eq!(temp_fact.payload, json!({ "celsius": 21.5 }));

        let hum_fact = harness
            .next_fact_matching(
                &format!("/zigbee/{temp_slug}/humidity"),
                schema("humidity@1"),
                TEST_TIMEOUT,
            )
            .await
            .expect("humidity fact");
        assert_eq!(hum_fact.payload, json!({ "percent": 48.5 }));

        let bat_fact = harness
            .next_fact_matching(
                &format!("/zigbee/{temp_slug}/battery"),
                schema("battery@1"),
                TEST_TIMEOUT,
            )
            .await
            .expect("battery fact");
        assert_eq!(bat_fact.payload, json!({ "level": 80.0, "low": false }));

        ncp.shutdown().await;
    }

    // Phase 2: Restart coordinator from the SAME VaultStore with NO initial_network configured,
    // verifying persisted keys and network parameters survive restart!
    {
        let harness = TestHarness::new();
        for descriptor in zigbee_schemas() {
            harness
                .register_schema(descriptor)
                .expect("register zigbee schema");
        }

        let (host_stream, ncp_stream) = tokio::io::duplex(4096);
        let ncp = SimNcpHandle::spawn(ncp_stream, 14, false);

        // No `with_initial_network(...)`: MUST load NetworkKey, LinkKey, PanId, ExtendedPanId,
        // and RadioChannel from VaultStore!
        let restarted = Arc::new(
            NativeZigbeeAdapter::new(NativeZigbeeConfig::new(), Arc::clone(&vault), host_stream)
                .expect("restarted adapter loads persisted keys from vault"),
        );
        let mounted: Arc<dyn Adapter> = restarted.clone();
        tokio::time::timeout(TEST_TIMEOUT, harness.mount_adapter(mounted))
            .await
            .expect("mount timeout")
            .expect("mount restarted adapter");
        tokio::time::timeout(TEST_TIMEOUT, restarted.wait_ready())
            .await
            .expect("ready timeout")
            .expect("restarted ready");

        let ready = tokio::time::timeout(TEST_TIMEOUT, restarted.wait_network_up())
            .await
            .expect("restarted network up timeout")
            .expect("restarted network up");
        assert_eq!(ready.version, EzspVersion::new(14).expect("v14"));
        assert!(ready.formed);

        let snap = ncp.snapshot().await;
        assert_eq!(
            snap.key_bytes,
            Some(INITIAL_NET_KEY),
            "restarted coordinator must reuse the persisted NetworkKey from VaultStore"
        );
        let formed = snap.formed_params.expect("reformed params");
        assert_eq!(formed.pan_id, PanId::new(0x1A62).expect("pan"));
        assert_eq!(
            formed.extended_pan_id,
            ExtendedPanId::new([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]).expect("epan")
        );
        assert_eq!(formed.channel, RadioChannel::new(15).expect("ch"));

        let persisted = restarted
            .network_store()
            .load()
            .expect("load persisted")
            .expect("still persisted");
        assert_eq!(persisted, sample_network());

        ncp.shutdown().await;
    }

    // Phase 3: Warm restart against an NCP that already holds the network (EZSP v14).
    {
        let harness = TestHarness::new();
        for descriptor in zigbee_schemas() {
            harness
                .register_schema(descriptor)
                .expect("register zigbee schema");
        }

        let (host_stream, ncp_stream) = tokio::io::duplex(4096);
        let ncp = SimNcpHandle::spawn(ncp_stream, 14, true);

        let warm = Arc::new(
            NativeZigbeeAdapter::new(NativeZigbeeConfig::new(), Arc::clone(&vault), host_stream)
                .expect("warm adapter loads from vault"),
        );
        let mounted: Arc<dyn Adapter> = warm.clone();
        tokio::time::timeout(TEST_TIMEOUT, harness.mount_adapter(mounted))
            .await
            .expect("mount timeout")
            .expect("mount warm");
        let ready = tokio::time::timeout(TEST_TIMEOUT, warm.wait_network_up())
            .await
            .expect("warm network up timeout")
            .expect("warm network up");
        assert!(!ready.formed, "warm NCP resumes via networkInit");
        assert_eq!(
            ncp.snapshot().await.log,
            vec!["version(legacy)", "version", "addEndpoint", "networkInit"]
        );

        ncp.shutdown().await;
    }
}

#[tokio::test]
async fn critical_cover_thermostat_sensors_and_ias_zones_work_over_ezsp_v14() {
    let vault = Arc::new(VaultStore::in_memory());
    let cover_eui = eui("00:11:22:33:44:55:66:77");
    let thermo_eui = eui("00:11:22:33:44:55:66:88");
    let env_eui = eui("00:11:22:33:44:55:66:99");
    let contact_eui = eui("00:11:22:33:44:55:66:aa");
    let leak_eui = eui("00:11:22:33:44:55:66:bb");

    let cover_slug = device_slug(cover_eui);
    let thermo_slug = device_slug(thermo_eui);
    let env_slug = device_slug(env_eui);
    let contact_slug = device_slug(contact_eui);
    let leak_slug = device_slug(leak_eui);

    let harness = TestHarness::new();
    for descriptor in zigbee_schemas() {
        harness
            .register_schema(descriptor)
            .expect("register zigbee schema");
    }

    let (host_stream, ncp_stream) = tokio::io::duplex(4096);
    let mut ncp = SimNcpHandle::spawn(ncp_stream, 14, false);

    let config = NativeZigbeeConfig::new()
        .with_initial_network(sample_network())
        .with_declared_devices([DeclaredNativeDevice::new(
            cover_eui,
            [ZigbeeCapability::Cover],
        )]);
    let adapter = Arc::new(
        NativeZigbeeAdapter::new(config, Arc::clone(&vault), host_stream).expect("build adapter"),
    );
    let mounted: Arc<dyn Adapter> = adapter.clone();
    tokio::time::timeout(TEST_TIMEOUT, harness.mount_adapter(mounted))
        .await
        .expect("mount timeout")
        .expect("mount");
    tokio::time::timeout(TEST_TIMEOUT, adapter.wait_ready())
        .await
        .expect("ready timeout")
        .expect("ready");
    tokio::time::timeout(TEST_TIMEOUT, adapter.wait_network_up())
        .await
        .expect("net up timeout")
        .expect("net up");

    // Pin Critical cover@1 thing.
    let principal = PrincipalId::new("/adapters/zigbee").expect("principal");
    let cover_path = format!("/zigbee/{cover_slug}/cover");
    let cover_schema = schema("cover@1");
    let cover_thing_id = harness
        .pin_adapter_critical_thing(&principal, &cover_path, cover_schema.clone())
        .expect("pin critical cover");
    harness
        .pin_thing(
            &PrincipalId::root(),
            BusAction::Request,
            cover_thing_id,
            SchemaPattern::Exact(cover_schema.clone()),
        )
        .expect("pin cover request");

    let cover_node = node(0x2101);
    let thermo_node = node(0x2102);
    let env_node = node(0x2103);
    let contact_node = node(0x2104);
    let leak_node = node(0x2105);

    ncp.join(FakeDevice {
        eui64: cover_eui,
        node: cover_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0202,
            device_version: 1,
            input_clusters: vec![clusters::BASIC, clusters::WINDOW_COVERING],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;
    ncp.join(FakeDevice {
        eui64: thermo_eui,
        node: thermo_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0301,
            device_version: 1,
            input_clusters: vec![clusters::BASIC, clusters::THERMOSTAT],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;
    ncp.join(FakeDevice {
        eui64: env_eui,
        node: env_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0107,
            device_version: 1,
            input_clusters: vec![
                clusters::BASIC,
                clusters::ILLUMINANCE_MEASUREMENT,
                clusters::OCCUPANCY_SENSING,
            ],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;
    ncp.join(FakeDevice {
        eui64: contact_eui,
        node: contact_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0402,
            device_version: 1,
            input_clusters: vec![clusters::BASIC, clusters::IAS_ZONE],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: Some(ZoneType::ContactSwitch),
    })
    .await;
    ncp.join(FakeDevice {
        eui64: leak_eui,
        node: leak_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0402,
            device_version: 1,
            input_clusters: vec![clusters::BASIC, clusters::IAS_ZONE],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;

    for target in [cover_eui, thermo_eui, env_eui, contact_eui, leak_eui] {
        wait_for_interview(&adapter, target).await;
    }

    // Drain the two automatic IAS Zone ReadAttributes messages sent on interview.
    let mut ias_reads = 0usize;
    while ias_reads < 2 {
        let msg = ncp.next_zcl().await;
        if msg.cluster == clusters::IAS_ZONE && msg.frame.header.frame_type == FrameType::Global {
            ias_reads += 1;
        }
    }

    // Critical cover@1: command never emits optimistic state, confirms from LiftPercent report.
    harness.drain_events();
    let ack = tokio::time::timeout(
        TEST_TIMEOUT,
        harness.request(
            &cover_path,
            cover_schema.clone(),
            json!({ "position": 0.75 }),
        ),
    )
    .await
    .expect("cover cmd timeout")
    .expect("cover ack");
    assert_eq!(ack.schema, schema("adapter.ack@1"));

    let zcl = ncp.next_zcl().await;
    assert_eq!(zcl.destination, cover_node);
    assert_eq!(zcl.cluster, clusters::WINDOW_COVERING);
    assert_eq!(
        ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
            .expect("decode cover"),
        ClusterCommand::WindowCovering(WindowCoveringCommand::GoToLiftPercent(
            Percent::new(25).expect("25% closed")
        ))
    );

    assert!(
        harness
            .next_fact_matching(&cover_path, cover_schema.clone(), NO_EVENT_TIMEOUT)
            .await
            .is_err(),
        "Critical cover@1 MUST NEVER emit optimistic state"
    );

    ncp.report_attributes(
        cover_node,
        1,
        clusters::WINDOW_COVERING,
        10,
        vec![AttributeRecord {
            id: AttributeId::new(0x0008),
            value: ZclValue::Uint8(25),
        }],
    )
    .await;
    let cover_fact = harness
        .next_fact_matching(&cover_path, cover_schema, TEST_TIMEOUT)
        .await
        .expect("confirmed cover fact");
    assert_eq!(
        cover_fact.payload,
        json!({ "position": 0.75, "state": "stopped" })
    );

    // Thermostat command + report.
    let ack = tokio::time::timeout(
        TEST_TIMEOUT,
        harness.request(
            &format!("/zigbee/{thermo_slug}/thermostat"),
            schema("thermostat@1"),
            json!({ "mode": "heat", "target_celsius": 22.0 }),
        ),
    )
    .await
    .expect("thermostat cmd timeout")
    .expect("thermostat ack");
    assert_eq!(ack.schema, schema("adapter.ack@1"));

    let zcl = ncp.next_zcl().await;
    assert_eq!(zcl.destination, thermo_node);
    assert_eq!(zcl.cluster, clusters::THERMOSTAT);
    assert_eq!(
        zcl.frame.global_command().expect("write attrs"),
        GlobalCommand::WriteAttributes(vec![
            AttributeRecord {
                id: AttributeId::new(0x001C),
                value: ZclValue::Enum8(4),
            },
            AttributeRecord {
                id: AttributeId::new(0x0012),
                value: ZclValue::Int16(2200),
            },
        ])
    );

    ncp.report_attributes(
        thermo_node,
        1,
        clusters::THERMOSTAT,
        11,
        vec![
            AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Int16(2050),
            },
            AttributeRecord {
                id: AttributeId::new(0x0012),
                value: ZclValue::Int16(2200),
            },
            AttributeRecord {
                id: AttributeId::new(0x001C),
                value: ZclValue::Enum8(4),
            },
            AttributeRecord {
                id: AttributeId::new(0x0029),
                value: ZclValue::Bitmap16(0x0001),
            },
        ],
    )
    .await;
    let thermo_fact = harness
        .next_fact_matching(
            &format!("/zigbee/{thermo_slug}/thermostat"),
            schema("thermostat@1"),
            TEST_TIMEOUT,
        )
        .await
        .expect("thermostat fact");
    assert_eq!(
        thermo_fact.payload,
        json!({
            "current_celsius": 20.5,
            "target_celsius": 22.0,
            "mode": "heat",
            "hvac_action": "heating",
        })
    );

    // Illuminance + Occupancy reports.
    ncp.report_attributes(
        env_node,
        1,
        clusters::ILLUMINANCE_MEASUREMENT,
        12,
        vec![AttributeRecord {
            id: AttributeId::new(0x0000),
            value: ZclValue::Uint16(20_001),
        }],
    )
    .await;
    ncp.report_attributes(
        env_node,
        1,
        clusters::OCCUPANCY_SENSING,
        13,
        vec![AttributeRecord {
            id: AttributeId::new(0x0000),
            value: ZclValue::Bitmap8(0x01),
        }],
    )
    .await;
    let illum_fact = harness
        .next_fact_matching(
            &format!("/zigbee/{env_slug}/illuminance"),
            schema("illuminance@1"),
            TEST_TIMEOUT,
        )
        .await
        .expect("illuminance fact");
    assert_eq!(illum_fact.payload, json!({ "lux": 100.0 }));

    let occ_fact = harness
        .next_fact_matching(
            &format!("/zigbee/{env_slug}/occupancy"),
            schema("occupancy@1"),
            TEST_TIMEOUT,
        )
        .await
        .expect("occupancy fact");
    assert_eq!(occ_fact.payload, json!({ "occupied": true }));

    // IAS Zone Contact sensor (zone type discovered via auto ReadAttributes) sends ZoneStatusChange.
    ncp.deliver_zcl(
        contact_node,
        1,
        clusters::IAS_ZONE,
        ClusterNotification::ZoneStatusChange {
            status: ZoneStatus(0x0001),
            extended: 0,
            zone_id: 1,
            delay: 0,
        }
        .to_frame(14),
    )
    .await;
    let contact_fact = harness
        .next_fact_matching(
            &format!("/zigbee/{contact_slug}/contact"),
            schema("contact@1"),
            TEST_TIMEOUT,
        )
        .await
        .expect("contact fact");
    assert_eq!(
        contact_fact.payload,
        json!({ "open": true, "contact": false })
    );

    // IAS Zone Leak sensor sends ZoneEnrollRequest -> coordinator answers EnrollResponse -> ZoneStatusChange.
    ncp.deliver_zcl(
        leak_node,
        1,
        clusters::IAS_ZONE,
        ClusterNotification::ZoneEnrollRequest {
            zone_type: ZoneType::Water,
            manufacturer: 0x115F,
        }
        .to_frame(15),
    )
    .await;
    let enroll_rsp = ncp.next_zcl().await;
    assert_eq!(enroll_rsp.destination, leak_node);
    assert_eq!(
        ClusterCommand::decode(
            enroll_rsp.cluster,
            enroll_rsp.frame.header.command,
            &enroll_rsp.frame.payload
        )
        .expect("decode enroll response"),
        ClusterCommand::IasZone(IasZoneCommand::EnrollResponse {
            code: EnrollResponseCode::Success,
            zone_id: 1,
        })
    );

    ncp.deliver_zcl(
        leak_node,
        1,
        clusters::IAS_ZONE,
        ClusterNotification::ZoneStatusChange {
            status: ZoneStatus(0x0001),
            extended: 0,
            zone_id: 1,
            delay: 0,
        }
        .to_frame(16),
    )
    .await;
    let leak_fact = harness
        .next_fact_matching(
            &format!("/zigbee/{leak_slug}/leak"),
            schema("leak@1"),
            TEST_TIMEOUT,
        )
        .await
        .expect("leak fact");
    assert_eq!(leak_fact.payload, json!({ "detected": true }));

    // Device leave transitions availability@1 to down.
    ncp.leave(env_eui, env_node).await;
    let down_fact = harness
        .next_fact_matching(
            &format!("/zigbee/{env_slug}/availability"),
            schema("availability@1"),
            TEST_TIMEOUT,
        )
        .await
        .expect("availability down fact");
    assert_eq!(down_fact.payload, json!({ "status": "down" }));

    ncp.shutdown().await;
}

#[tokio::test]
async fn native_zigbee_identify_exposes_schema_for_cluster_0003_and_dispatches_zcl_frame() {
    let vault = Arc::new(VaultStore::in_memory());
    let bulb_eui = eui("00:17:88:01:0b:cc:00:01");
    let sensor_eui = eui("00:17:88:01:0b:cc:00:02");
    let plain_eui = eui("00:17:88:01:0b:cc:00:03");

    let bulb_slug = device_slug(bulb_eui);
    let sensor_slug = device_slug(sensor_eui);
    let plain_slug = device_slug(plain_eui);

    let harness = TestHarness::new();
    let (host_stream, ncp_stream) = tokio::io::duplex(4096);
    let mut ncp = SimNcpHandle::spawn(ncp_stream, 14, false);

    let config = NativeZigbeeConfig::new().with_initial_network(sample_network());
    let adapter = Arc::new(
        NativeZigbeeAdapter::new(config, Arc::clone(&vault), host_stream).expect("build adapter"),
    );
    let mounted: Arc<dyn Adapter> = adapter.clone();
    tokio::time::timeout(TEST_TIMEOUT, harness.mount_adapter(mounted))
        .await
        .expect("mount timeout")
        .expect("mount");
    tokio::time::timeout(TEST_TIMEOUT, adapter.wait_ready())
        .await
        .expect("ready timeout")
        .expect("ready");
    tokio::time::timeout(TEST_TIMEOUT, adapter.wait_network_up())
        .await
        .expect("net up timeout")
        .expect("net up");

    let bulb_node = node(0x3101);
    let sensor_node = node(0x3102);
    let plain_node = node(0x3103);

    ncp.join(FakeDevice {
        eui64: bulb_eui,
        node: bulb_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0101,
            device_version: 1,
            input_clusters: vec![
                clusters::BASIC,
                clusters::IDENTIFY,
                clusters::ON_OFF,
                clusters::LEVEL_CONTROL,
            ],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;
    ncp.join(FakeDevice {
        eui64: sensor_eui,
        node: sensor_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0302,
            device_version: 1,
            input_clusters: vec![
                clusters::BASIC,
                clusters::IDENTIFY,
                clusters::TEMPERATURE_MEASUREMENT,
            ],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;
    ncp.join(FakeDevice {
        eui64: plain_eui,
        node: plain_node,
        endpoints: vec![SimpleDescriptor {
            endpoint: ep(1),
            profile: ProfileId::HOME_AUTOMATION,
            device_id: 0x0100,
            device_version: 1,
            input_clusters: vec![clusters::BASIC, clusters::ON_OFF],
            output_clusters: Vec::new(),
        }],
        ias_zone_type: None,
    })
    .await;

    for target in [bulb_eui, sensor_eui, plain_eui] {
        wait_for_interview(&adapter, target).await;
    }

    let identify_schema = totem_adapter_sdk::schemas::identify_request();
    let paths = harness.bus().paths();

    let bulb_sw_path = format!("/zigbee/{bulb_slug}/switch");
    let bulb_br_path = format!("/zigbee/{bulb_slug}/brightness");
    let sensor_temp_path = format!("/zigbee/{sensor_slug}/temperature");
    let plain_sw_path = format!("/zigbee/{plain_slug}/switch");

    for path in [&bulb_sw_path, &bulb_br_path, &sensor_temp_path] {
        let tid = paths
            .resolve(&totem_adapter_sdk::totem_core::Path::new(path).unwrap())
            .unwrap_or_else(|| panic!("{path} must be mounted"));
        let rec = paths.get(tid).unwrap();
        assert!(
            rec.schemas_accepted.contains(&identify_schema),
            "{path} must accept identify.request@1"
        );
        assert!(
            !rec.schemas_emitted.contains(&identify_schema),
            "{path} must not emit identify.request@1 as a state schema"
        );
    }

    let plain_tid = paths
        .resolve(&totem_adapter_sdk::totem_core::Path::new(&plain_sw_path).unwrap())
        .expect("plain switch mounted");
    assert!(
        !paths
            .get(plain_tid)
            .unwrap()
            .schemas_accepted
            .contains(&identify_schema),
        "endpoint without cluster 0x0003 must not accept identify.request@1"
    );

    // 1. Explicit duration_s = 15 on bulb -> ZCL Identify 0x0003 / 0x00 with [0x0f, 0x00].
    let ack = tokio::time::timeout(
        TEST_TIMEOUT,
        harness.request(&bulb_sw_path, identify_schema.clone(), json!({ "duration_s": 15 })),
    )
    .await
    .expect("identify timeout")
    .expect("identify ack");
    assert_eq!(ack.schema, schema("adapter.ack@1"));

    let zcl = ncp.next_zcl().await;
    assert_eq!(zcl.destination, bulb_node);
    assert_eq!(zcl.endpoint, ep(1));
    assert_eq!(zcl.cluster, clusters::IDENTIFY);
    assert_eq!(zcl.frame.header.frame_type, FrameType::ClusterSpecific);
    assert_eq!(zcl.frame.header.command.get(), 0x00);
    assert_eq!(zcl.frame.payload, 15u16.to_le_bytes());
    assert_eq!(
        ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
            .expect("decode identify"),
        ClusterCommand::Identify(IdentifyCommand::Identify { identify_time: 15 })
    );

    // 2. Omitted duration_s defaults to 10s on sensor endpoint supporting 0x0003.
    let ack = tokio::time::timeout(
        TEST_TIMEOUT,
        harness.request(&sensor_temp_path, identify_schema.clone(), json!({})),
    )
    .await
    .expect("sensor identify timeout")
    .expect("sensor identify ack");
    assert_eq!(ack.schema, schema("adapter.ack@1"));

    let zcl = ncp.next_zcl().await;
    assert_eq!(zcl.destination, sensor_node);
    assert_eq!(zcl.endpoint, ep(1));
    assert_eq!(zcl.cluster, clusters::IDENTIFY);
    assert_eq!(zcl.frame.payload, 10u16.to_le_bytes());
    assert_eq!(
        ClusterCommand::decode(zcl.cluster, zcl.frame.header.command, &zcl.frame.payload)
            .expect("decode sensor identify"),
        ClusterCommand::Identify(IdentifyCommand::Identify { identify_time: 10 })
    );

    // 3. Invalid durations fail with adapter.error@1 and send no ZCL frame.
    for bad in [
        json!({ "duration_s": 0 }),
        json!({ "duration_s": 61 }),
        json!({ "duration_s": -1 }),
        json!({ "duration_s": "10" }),
        json!({ "duration_s": 5.5 }),
    ] {
        let err = tokio::time::timeout(
            TEST_TIMEOUT,
            harness.request(&bulb_sw_path, identify_schema.clone(), bad.clone()),
        )
        .await
        .expect("bad identify timeout")
        .expect("bad identify response");
        assert_eq!(
            err.schema,
            schema("adapter.error@1"),
            "expected adapter.error@1 for {bad}"
        );
    }

    // 4. Endpoint without 0x0003 rejects identify.request@1 cleanly.
    let err = tokio::time::timeout(
        TEST_TIMEOUT,
        harness.request(&plain_sw_path, identify_schema, json!({ "duration_s": 10 })),
    )
    .await
    .expect("plain identify timeout")
    .expect("plain identify response");
    assert_eq!(err.schema, schema("adapter.error@1"));

    // Confirm no spurious ZCL frames were emitted for the rejected requests.
    assert!(
        tokio::time::timeout(NO_EVENT_TIMEOUT, ncp.zcl_rx.recv())
            .await
            .is_err(),
        "rejected identify requests must send no ZCL frames"
    );

    ncp.shutdown().await;
}
