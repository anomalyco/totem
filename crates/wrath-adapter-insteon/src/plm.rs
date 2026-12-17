//! High-level half-duplex Insteon 2413S PLM session built on `wrath-adapter-sdk`'s
//! [`SerialFrameClient`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify};
use wrath_adapter_sdk::{
    ByteTransport, SdkError, SdkResult, SerialFrameClient, SerialFrameConfig,
};

use crate::device::ModemInfo;
use crate::protocol::{
    AllLinkRecord, ExtendedMessage, InsteonAddress, InsteonPlmCodec, MessageFlags, MessageType,
    PlmFrame, StandardMessage, CMD_ID_REQUEST, CMD_STATUS_REQUEST, CMD_THERMOSTAT_STATUS,
};

const MAX_ALDB_RECORDS: usize = 4096;

/// Result of a background ALL-Link Database walk.
#[derive(Debug, PartialEq, Eq)]
pub enum WalkOutcome {
    Complete(Vec<AllLinkRecord>),
    Preempted,
}

/// Unsolicited Insteon message delivered from the PLM to the adapter event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsolicitedInsteonMessage {
    Standard(StandardMessage),
    Extended(ExtendedMessage),
}

/// Reply returned by a thermostat `cmd1 = 0x6A` status query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThermostatStatusReply {
    Standard(StandardMessage),
    Extended(ExtendedMessage),
}

/// Timing and retry tuning for [`InsteonPlmSession`].
#[derive(Debug, Clone)]
pub struct PlmSessionConfig {
    pub serial: SerialFrameConfig,
    pub nak_retries: usize,
    pub nak_retry_delay: Duration,
    pub device_ack_timeout: Duration,
    pub aldb_record_timeout: Duration,
}

impl Default for PlmSessionConfig {
    fn default() -> Self {
        Self {
            serial: SerialFrameConfig::default(),
            nak_retries: 3,
            nak_retry_delay: Duration::from_millis(40),
            device_ack_timeout: Duration::from_secs(2),
            aldb_record_timeout: Duration::from_secs(2),
        }
    }
}

/// A message read from the modem, with its place in the order the modem passed messages on.
///
/// The router numbers every `0x50`/`0x51` message it reads, so a Direct ACK handed to a waiting
/// command and a broadcast handed to the event loop can be told apart in time even though two
/// different tasks publish what they mean. Nothing is added to the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Positioned<T> {
    /// Place in the order the router read messages, starting at 1.
    pub position: u64,
    /// The message itself.
    pub message: T,
}

type DirectTx = oneshot::Sender<Positioned<StandardMessage>>;
type ExtendedTx = oneshot::Sender<Positioned<ExtendedMessage>>;
type BroadcastTx = oneshot::Sender<StandardMessage>;

/// One reservation per device, including commands with two possible reply frames.
/// Either frame can arrive first, even before the modem finishes its echo.
enum PendingWaiter {
    Direct { tx: DirectTx },
    Extended { cmd: u8, tx: ExtendedTx, direct: Option<DirectTx> },
    IdBroadcast { tx: BroadcastTx, direct: Option<DirectTx> },
    // Keep the address reserved until the owning guard drops. A late drop
    // can never remove a subsequent command's sender.
    Delivered,
}

impl PendingWaiter {
    fn remaining(direct: Option<DirectTx>) -> Self {
        match direct {
            Some(tx) => Self::Direct { tx },
            None => Self::Delivered,
        }
    }
}

#[derive(Default)]
struct WaiterRegistry {
    // LOCK-JUSTIFICATION: synchronous Drop must unregister a cancelled request before address reuse.
    pending: Mutex<HashMap<InsteonAddress, PendingWaiter>>,
}

impl WaiterRegistry {
    fn register(&self, addr: InsteonAddress, waiter: PendingWaiter) -> SdkResult<WaiterGuard<'_>> {
        let mut pending = self.pending.lock();
        let std::collections::hash_map::Entry::Vacant(slot) = pending.entry(addr) else {
            return Err(SdkError::Protocol(format!("already waiting for device {addr}")));
        };
        slot.insert(waiter);
        Ok(WaiterGuard { addr, registry: self })
    }

    fn take_direct(&self, addr: InsteonAddress) -> Option<DirectTx> {
        use PendingWaiter::*;
        let mut pending = self.pending.lock();
        let slot = pending.get_mut(&addr)?;
        match slot {
            Extended { direct, .. } | IdBroadcast { direct, .. } => direct.take(),
            Direct { .. } | Delivered => match std::mem::replace(slot, Delivered) {
                Direct { tx } => Some(tx),
                _ => None,
            },
        }
    }

    fn take_extended(&self, addr: InsteonAddress, command: u8) -> Option<ExtendedTx> {
        use PendingWaiter::*;
        let mut pending = self.pending.lock();
        let slot = pending.get_mut(&addr)?;
        match std::mem::replace(slot, Delivered) {
            Extended { cmd, tx, direct } if cmd == command => {
                *slot = PendingWaiter::remaining(direct);
                Some(tx)
            }
            other => {
                *slot = other;
                None
            }
        }
    }

    fn take_broadcast(&self, addr: InsteonAddress) -> Option<BroadcastTx> {
        use PendingWaiter::*;
        let mut pending = self.pending.lock();
        let slot = pending.get_mut(&addr)?;
        match std::mem::replace(slot, Delivered) {
            IdBroadcast { tx, direct } => {
                *slot = PendingWaiter::remaining(direct);
                Some(tx)
            }
            other => {
                *slot = other;
                None
            }
        }
    }
}

struct WaiterGuard<'a> {
    addr: InsteonAddress,
    registry: &'a WaiterRegistry,
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.registry.pending.lock().remove(&self.addr);
    }
}

struct ExtendedWaiter<'a> {
    guard: WaiterGuard<'a>,
    ack: oneshot::Receiver<Positioned<StandardMessage>>,
    report: oneshot::Receiver<Positioned<ExtendedMessage>>,
}

/// Forwards an ALL-Link record to the ALDB walker without ever blocking the inbound router.
///
/// The router must stay responsive to `0x50`/`0x51` traffic at all times; blocking on a full
/// discovery channel would stall the very frames (ACKs, status replies) whose handler may be
/// the one draining that channel, which deadlocks the session.
fn forward_aldb_record(tx: &mpsc::Sender<AllLinkRecord>, record: AllLinkRecord) {
    match tx.try_send(record) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::warn!(
                "dropping 0x57 ALL-Link record: discovery buffer full; the router must not block"
            );
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

/// Forwards an unsolicited device message to the adapter event loop without blocking.
fn forward_unsolicited(
    tx: &mpsc::Sender<Positioned<UnsolicitedInsteonMessage>>,
    message: Positioned<UnsolicitedInsteonMessage>,
) {
    match tx.try_send(message) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::warn!(
                "dropping unsolicited Insteon message: event buffer full; the router must not block"
            );
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

/// Serialized half-duplex Insteon 2413S PLM session built over [`SerialFrameClient`].
#[derive(Clone)]
pub struct InsteonPlmSession {
    client: SerialFrameClient<PlmFrame>,
    config: PlmSessionConfig,
    command_lock: Arc<AsyncMutex<()>>,
    command_epoch: Arc<AtomicU64>,
    command_started: Arc<Notify>,
    aldb_rx: Arc<AsyncMutex<mpsc::Receiver<AllLinkRecord>>>,
    waiters: Arc<WaiterRegistry>,
}

impl InsteonPlmSession {
    /// Spawns the underlying [`SerialFrameClient`] and inbound frame router over `transport`.
    pub fn spawn<T: ByteTransport>(
        transport: T,
        config: PlmSessionConfig,
        shutdown: watch::Receiver<bool>,
    ) -> (Self, mpsc::Receiver<Positioned<UnsolicitedInsteonMessage>>) {
        Self::spawn_router(transport, config, shutdown, Arc::default())
    }

    // LastWord outlives a reconnect, so the next router must keep counting.
    pub(crate) fn spawn_router<T: ByteTransport>(
        transport: T,
        config: PlmSessionConfig,
        shutdown: watch::Receiver<bool>,
        positions: Arc<AtomicU64>,
    ) -> (Self, mpsc::Receiver<Positioned<UnsolicitedInsteonMessage>>) {
        let (client, mut inbound_rx) = SerialFrameClient::spawn(
            transport,
            InsteonPlmCodec::new(),
            config.serial.clone(),
            shutdown.clone(),
        );
        let (aldb_tx, aldb_rx) = mpsc::channel::<AllLinkRecord>(64);
        let (unsolicited_tx, unsolicited_rx) =
            mpsc::channel::<Positioned<UnsolicitedInsteonMessage>>(128);
        let waiters = Arc::new(WaiterRegistry::default());

        let router_waiters = Arc::clone(&waiters);
        let mut router_shutdown = shutdown;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = router_shutdown.changed() => {
                        if changed.is_err() || *router_shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match frame {
                            PlmFrame::AllLinkRecordResponse(rec) => {
                                forward_aldb_record(&aldb_tx, rec);
                            }
                            PlmFrame::StandardMessageReceived(msg) => {
                                let position = positions.fetch_add(1, Ordering::Relaxed) + 1;
                                match msg.flags.message_type() {
                                    MessageType::DirectAck | MessageType::DirectNak => {
                                        let waiter = router_waiters.take_direct(msg.from);
                                        if let Some(tx) = waiter {
                                            let _ = tx.send(Positioned { position, message: msg });
                                        } else {
                                            forward_unsolicited(
                                                &unsolicited_tx,
                                                Positioned {
                                                    position,
                                                    message: UnsolicitedInsteonMessage::Standard(msg),
                                                },
                                            );
                                        }
                                    }
                                    MessageType::Broadcast => {
                                        let waiter =
                                            router_waiters.take_broadcast(msg.from);
                                        if let Some(tx) = waiter {
                                            let _ = tx.send(msg);
                                        } else {
                                            forward_unsolicited(
                                                &unsolicited_tx,
                                                Positioned {
                                                    position,
                                                    message: UnsolicitedInsteonMessage::Standard(msg),
                                                },
                                            );
                                        }
                                    }
                                    _ => {
                                        forward_unsolicited(
                                            &unsolicited_tx,
                                            Positioned {
                                                position,
                                                message: UnsolicitedInsteonMessage::Standard(msg),
                                            },
                                        );
                                    }
                                }
                            }
                            PlmFrame::ExtendedMessageReceived(msg) => {
                                let position = positions.fetch_add(1, Ordering::Relaxed) + 1;
                                let waiter = router_waiters.take_extended(msg.from, msg.cmd1);
                                if let Some(tx) = waiter {
                                    let _ = tx.send(Positioned { position, message: msg });
                                } else {
                                    forward_unsolicited(
                                        &unsolicited_tx,
                                        Positioned {
                                            position,
                                            message: UnsolicitedInsteonMessage::Extended(msg),
                                        },
                                    );
                                }
                            }
                            PlmFrame::Other { cmd, .. } => {
                                tracing::debug!(cmd = format!("0x{cmd:02X}"), "ignored auxiliary PLM frame");
                            }
                            other => {
                                tracing::debug!(frame = ?other, "ignored unexpected inbound PLM frame");
                            }
                        }
                    }
                }
            }
        });

        let session = Self {
            client,
            config,
            command_lock: Arc::new(AsyncMutex::new(())),
            command_epoch: Arc::new(AtomicU64::new(0)),
            command_started: Arc::new(Notify::new()),
            aldb_rx: Arc::new(AsyncMutex::new(aldb_rx)),
            waiters,
        };
        (session, unsolicited_rx)
    }

    /// Executes `0x60` Get IM Info (with `0x15` NAK retry) to identify the 2413S PLM.
    pub async fn get_im_info(&self) -> SdkResult<ModemInfo> {
        let _guard = self.command_lock.lock().await;
        for attempt in 0..=self.config.nak_retries {
            let reply = self
                .client
                .exchange(PlmFrame::GetImInfoRequest, |f| {
                    matches!(f, PlmFrame::GetImInfoResponse { .. })
                })
                .await?;
            if let PlmFrame::GetImInfoResponse {
                address,
                devcat,
                subcat,
                firmware,
                ack,
            } = reply
            {
                if ack {
                    return Ok(ModemInfo {
                        address,
                        devcat,
                        subcat,
                        firmware,
                    });
                }
                if attempt < self.config.nak_retries && !self.config.nak_retry_delay.is_zero() {
                    tokio::time::sleep(self.config.nak_retry_delay).await;
                }
            }
        }
        Err(SdkError::handler(
            "plm_nak",
            "PLM returned 0x15 NAK for 0x60 Get IM Info after retries",
        ))
    }

    /// Walks the PLM's ALL-Link Database exclusively during first discovery.
    pub async fn walk_aldb(&self) -> SdkResult<Vec<AllLinkRecord>> {
        let mut rx = self.aldb_rx.lock().await;
        let _guard = self.command_lock.lock().await;
        let mut records = Vec::new();
        while let Some(record) = self.read_link(&mut rx, records.len()).await? {
            records.push(record);
        }
        Ok(records)
    }

    /// A direct command can invalidate the PLM cursor. Discard the entire partial
    /// walk so the next attempt always starts at Get First, never Get Next.
    pub async fn walk_aldb_cancellable(&self) -> SdkResult<WalkOutcome> {
        let mut rx = self.aldb_rx.lock().await;
        let interrupted = self.command_started.notified();
        let start_epoch = self.command_epoch.load(Ordering::Acquire);
        let walk = async {
            let mut records = Vec::new();
            loop {
                if self.command_epoch.load(Ordering::Acquire) != start_epoch {
                    return Ok(WalkOutcome::Preempted);
                }
                let _guard = self.command_lock.lock().await;
                if self.command_epoch.load(Ordering::Acquire) != start_epoch {
                    return Ok(WalkOutcome::Preempted);
                }
                match self.read_link(&mut rx, records.len()).await? {
                    Some(record) => records.push(record),
                    None => return Ok(WalkOutcome::Complete(records)),
                }
            }
        };
        // The serial client finishes an outstanding echo before taking another
        // command. Do not hold up commands waiting for the separate 0x57 report.
        tokio::select! {
            biased;
            _ = interrupted => Ok(WalkOutcome::Preempted),
            result = walk => result,
        }
    }

    pub(crate) async fn wait_for_idle(&self) {
        let idle = Duration::from_millis(500);
        while tokio::time::timeout(idle, self.command_started.notified())
            .await
            .is_ok()
        {}
    }

    async fn direct_command(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.command_epoch.fetch_add(1, Ordering::AcqRel);
        self.command_started.notify_waiters();
        let guard = self.command_lock.lock().await;
        // A new walk could have started between announcing and queuing this command.
        self.command_epoch.fetch_add(1, Ordering::Release);
        guard
    }

    async fn read_link(
        &self,
        rx: &mut mpsc::Receiver<AllLinkRecord>,
        index: usize,
    ) -> SdkResult<Option<AllLinkRecord>> {
        let first = index == 0;
        let request = if first {
            while rx.try_recv().is_ok() {}
            PlmFrame::GetFirstAllLinkRecordRequest
        } else {
            PlmFrame::GetNextAllLinkRecordRequest
        };
        let reply = self
            .client
            .exchange(request, move |frame| {
                matches!(
                    (first, frame),
                    (true, PlmFrame::GetFirstAllLinkRecordResponse { .. })
                        | (false, PlmFrame::GetNextAllLinkRecordResponse { .. })
                )
            })
            .await?;
        match reply {
            // A NAK on Get First means an empty database; on Get Next it marks the end.
            PlmFrame::GetFirstAllLinkRecordResponse { ack: false }
            | PlmFrame::GetNextAllLinkRecordResponse { ack: false } => return Ok(None),
            PlmFrame::GetFirstAllLinkRecordResponse { ack: true }
            | PlmFrame::GetNextAllLinkRecordResponse { ack: true } => {}
            _ => return Err(SdkError::Protocol("unexpected ALL-Link reply".into())),
        }
        if index >= MAX_ALDB_RECORDS {
            return Err(SdkError::Protocol("ALDB exceeds record limit".into()));
        }
        tokio::time::timeout(self.config.aldb_record_timeout, rx.recv())
            .await
            .map_err(|_| SdkError::Timeout("timed out waiting for 0x57 ALL-Link Record".into()))?
            .map(Some)
            .ok_or_else(|| SdkError::Disconnected("PLM inbound router closed".into()))
    }

    /// Sends a `0x62` Insteon Standard Direct Command, retries on `0x15` NAK, and awaits
    /// the target device's `0x50` Direct ACK/NAK.
    pub async fn send_direct_standard(
        &self,
        to: InsteonAddress,
        cmd1: u8,
        cmd2: u8,
    ) -> SdkResult<StandardMessage> {
        Ok(self.send_direct_standard_positioned(to, cmd1, cmd2).await?.message)
    }

    /// [`InsteonPlmSession::send_direct_standard`], also saying where the Direct ACK came in
    /// the order the modem passed messages on.
    pub async fn send_direct_standard_positioned(
        &self,
        to: InsteonAddress,
        cmd1: u8,
        cmd2: u8,
    ) -> SdkResult<Positioned<StandardMessage>> {
        let _guard = self.direct_command().await;
        let (tx, rx) = oneshot::channel();
        let _waiter = self.waiters.register(to, PendingWaiter::Direct { tx })?;
        self.send_direct_standard_locked(to, cmd1, cmd2, rx).await
    }

    async fn send_direct_standard_locked(
        &self,
        to: InsteonAddress,
        cmd1: u8,
        cmd2: u8,
        rx: oneshot::Receiver<Positioned<StandardMessage>>,
    ) -> SdkResult<Positioned<StandardMessage>> {
        self.transmit_standard_with_nak_retry(to, MessageFlags::direct_standard(), cmd1, cmd2)
            .await?;

        let positioned = tokio::time::timeout(self.config.device_ack_timeout, rx)
            .await
            .map_err(|_| {
                SdkError::Timeout(format!(
                    "timed out waiting for 0x50 Direct ACK from Insteon device {to} (cmd1=0x{cmd1:02X})"
                ))
            })?
            .map_err(|_| SdkError::Disconnected("PLM direct-ACK waiter dropped".to_string()))?;
        let msg = &positioned.message;

        match msg.flags.message_type() {
            MessageType::DirectAck => Ok(positioned),
            MessageType::DirectNak => Err(SdkError::handler(
                "device_nak",
                format!(
                    "Insteon device {to} returned Direct NAK (cmd1=0x{:02X}, cmd2=0x{:02X})",
                    msg.cmd1, msg.cmd2
                ),
            )),
            other => Err(SdkError::Protocol(format!(
                "unexpected message type {other:?} replying to direct command for {to}"
            ))),
        }
    }

    fn extended_waiter(
        &self,
        to: InsteonAddress,
        cmd: u8,
    ) -> SdkResult<ExtendedWaiter<'_>> {
        let (direct, ack) = oneshot::channel();
        let (tx, report) = oneshot::channel();
        let guard = self.waiters.register(to, PendingWaiter::Extended {
            cmd,
            tx,
            direct: Some(direct),
        })?;
        Ok(ExtendedWaiter { guard, ack, report })
    }

    /// Sends a `0x62` Extended Direct Command, accepting either a standard or extended
    /// Direct ACK/NAK. Returns the header shared by both reply formats.
    pub async fn send_direct_extended(
        &self,
        to: InsteonAddress,
        cmd1: u8,
        cmd2: u8,
        user_data: [u8; 14],
    ) -> SdkResult<StandardMessage> {
        let _guard = self.direct_command().await;
        let ExtendedWaiter { guard: _waiter, ack: rx, report: ext_rx } =
            self.extended_waiter(to, cmd1)?;
        let mut plm_acked = false;
        for attempt in 0..=self.config.nak_retries {
            let reply = self
                .client
                .exchange(
                    PlmFrame::SendExtendedMessage {
                        to,
                        flags: MessageFlags::direct_extended(),
                        cmd1,
                        cmd2,
                        user_data,
                    },
                    move |f| {
                        matches!(
                            f,
                            PlmFrame::SendExtendedMessageAck {
                                to: r_to,
                                cmd1: r_c1,
                                cmd2: r_c2,
                                ..
                            } if *r_to == to && *r_c1 == cmd1 && *r_c2 == cmd2
                        )
                    },
                )
                .await?;
            if let PlmFrame::SendExtendedMessageAck { ack, .. } = reply {
                if ack {
                    plm_acked = true;
                    break;
                }
                if attempt < self.config.nak_retries && !self.config.nak_retry_delay.is_zero() {
                    tokio::time::sleep(self.config.nak_retry_delay).await;
                }
            }
        }
        if !plm_acked {
            return Err(SdkError::handler(
                "plm_nak",
                format!(
                    "PLM returned 0x15 NAK for extended 0x62 command to {to} (cmd1=0x{cmd1:02X}) after retries"
                ),
            ));
        }

        let reply = async {
            tokio::select! {
                res = rx => res.map(|reply| reply.message),
                res = ext_rx => res.map(|reply| {
                    let ExtendedMessage { from, to, flags, cmd1, cmd2, .. } = reply.message;
                    StandardMessage { from, to, flags, cmd1, cmd2 }
                }),
            }
        };
        let msg = tokio::time::timeout(self.config.device_ack_timeout, reply)
            .await
            .map_err(|_| {
                SdkError::Timeout(format!(
                    "timed out waiting for Direct ACK from Insteon device {to} (ext cmd1=0x{cmd1:02X})"
                ))
            })?
            .map_err(|_| SdkError::Disconnected("PLM direct-ACK waiter dropped".to_string()))?;

        match msg.flags.message_type() {
            MessageType::DirectAck => Ok(msg),
            MessageType::DirectNak => Err(SdkError::handler(
                "device_nak",
                format!(
                    "Insteon device {to} returned Direct NAK for extended cmd1=0x{:02X}",
                    msg.cmd1
                ),
            )),
            other => Err(SdkError::Protocol(format!(
                "unexpected message type {other:?} replying to extended command for {to}"
            ))),
        }
    }

    /// Sends `cmd1 = 0x10` ID Request and extracts `(devcat, subcat, firmware)` from the
    /// device's `0x50` Broadcast reply (`to = [devcat, subcat, firmware]`).
    pub async fn request_device_id(&self, to: InsteonAddress) -> SdkResult<(u8, u8, u8)> {
        let _guard = self.direct_command().await;
        let (direct, ack) = oneshot::channel();
        let (tx, id_rx) = oneshot::channel();
        let _waiter = self.waiters.register(to, PendingWaiter::IdBroadcast {
            tx,
            direct: Some(direct),
        })?;
        self.send_direct_standard_locked(to, CMD_ID_REQUEST, 0x00, ack).await?;

        let broadcast = tokio::time::timeout(self.config.device_ack_timeout, id_rx)
            .await
            .map_err(|_| {
                SdkError::Timeout(format!(
                    "timed out waiting for 0x50 ID Broadcast from Insteon device {to}"
                ))
            })?
            .map_err(|_| SdkError::Disconnected("PLM ID waiter dropped".to_string()))?;

        let [devcat, subcat, firmware] = *broadcast.to.as_bytes();
        Ok((devcat, subcat, firmware))
    }

    /// Queries current dimmer/switch level using `cmd1 = 0x19, cmd2 = 0x00`.
    pub async fn query_status(&self, to: InsteonAddress) -> SdkResult<StandardMessage> {
        self.send_direct_standard(to, CMD_STATUS_REQUEST, 0x00)
            .await
    }

    /// Queries thermostat status using `cmd1 = 0x6A, cmd2 = 0x00`, accepting either a
    /// `0x51` Extended status report or a `0x50` Standard Direct ACK.
    pub async fn query_thermostat_status(
        &self,
        to: InsteonAddress,
    ) -> SdkResult<ThermostatStatusReply> {
        Ok(self.query_thermostat_status_positioned(to).await?.message)
    }

    pub(crate) async fn query_thermostat_status_positioned(
        &self,
        to: InsteonAddress,
    ) -> SdkResult<Positioned<ThermostatStatusReply>> {
        let _guard = self.direct_command().await;
        let ExtendedWaiter { guard: _waiter, ack: direct_rx, report: ext_rx } =
            self.extended_waiter(to, CMD_THERMOSTAT_STATUS)?;

        self.transmit_standard_with_nak_retry(
            to,
            MessageFlags::direct_standard(),
            CMD_THERMOSTAT_STATUS,
            0x00,
        )
        .await?;

        let wait_fut = async {
            tokio::select! {
                // Prefer the complete report if both arrived with the PLM echo.
                biased;
                res = ext_rx => {
                    let msg = res.map_err(|_| SdkError::Disconnected("extended waiter dropped".to_string()))?;
                    Ok(Positioned {
                        position: msg.position,
                        message: ThermostatStatusReply::Extended(msg.message),
                    })
                }
                res = direct_rx => {
                    let msg = res.map_err(|_| SdkError::Disconnected("direct waiter dropped".to_string()))?;
                    match msg.message.flags.message_type() {
                        MessageType::DirectAck => Ok(Positioned {
                            position: msg.position,
                            message: ThermostatStatusReply::Standard(msg.message),
                        }),
                        MessageType::DirectNak => Err(SdkError::handler(
                            "device_nak",
                            format!("Insteon thermostat {to} returned Direct NAK for 0x6A status query"),
                        )),
                        other => Err(SdkError::Protocol(format!(
                            "unexpected reply {other:?} to 0x6A status query from {to}"
                        ))),
                    }
                }
            }
        };

        tokio::time::timeout(self.config.device_ack_timeout, wait_fut)
            .await
            .map_err(|_| {
                SdkError::Timeout(format!(
                    "timed out waiting for 0x6A thermostat status reply from {to}"
                ))
            })?
    }

    async fn transmit_standard_with_nak_retry(
        &self,
        to: InsteonAddress,
        flags: MessageFlags,
        cmd1: u8,
        cmd2: u8,
    ) -> SdkResult<()> {
        for attempt in 0..=self.config.nak_retries {
            let reply = self
                .client
                .exchange(
                    PlmFrame::SendStandardMessage {
                        to,
                        flags,
                        cmd1,
                        cmd2,
                    },
                    move |f| {
                        matches!(
                            f,
                            PlmFrame::SendStandardMessageAck {
                                to: r_to,
                                cmd1: r_c1,
                                cmd2: r_c2,
                                ..
                            } if *r_to == to && *r_c1 == cmd1 && *r_c2 == cmd2
                        )
                    },
                )
                .await?;
            if let PlmFrame::SendStandardMessageAck { ack, .. } = reply {
                if ack {
                    return Ok(());
                }
                if attempt < self.config.nak_retries && !self.config.nak_retry_delay.is_zero() {
                    tokio::time::sleep(self.config.nak_retry_delay).await;
                }
            }
        }
        Err(SdkError::handler(
            "plm_nak",
            format!(
                "PLM returned 0x15 NAK for 0x62 command to {to} (cmd1=0x{cmd1:02X}, cmd2=0x{cmd2:02X}) after retries"
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_command_discards_a_partial_walk_and_next_walk_starts_at_first() {
        let (port, peer) = wrath_adapter_sdk::ByteChannel::pair(256);
        let (_stop, shutdown) = watch::channel(false);
        let (session, _events) =
            InsteonPlmSession::spawn(port, PlmSessionConfig::default(), shutdown);
        let command = async {
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x69]);
            peer.write_bytes(&[2, 0x69, 6, 2, 0x57, 0xa2, 1, 1, 2, 3, 2, 0, 0])
                .await
                .unwrap();
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x6a]);
            // Hold back the second record. A user should not have to wait for it.
            peer.write_bytes(&[2, 0x6a, 6]).await.unwrap();
            let device = async {
                let mut echo = peer.read_chunk(8).await.unwrap();
                assert_eq!(echo, [2, 0x62, 1, 2, 3, 0x0f, 0x11, 0xff]);
                echo.extend([6, 2, 0x50, 1, 2, 3, 4, 5, 6, 0x2f, 0x11, 0xff]);
                peer.write_bytes(&echo).await.unwrap();
            };
            let addr = InsteonAddress::new(1, 2, 3);
            let (reply, ()) = tokio::join!(session.send_direct_standard(addr, 0x11, 0xff), device);
            reply.unwrap();
        };
        let (walk, ()) = tokio::join!(session.walk_aldb_cancellable(), command);
        assert_eq!(walk.unwrap(), WalkOutcome::Preempted);
        let empty = async {
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x69]);
            peer.write_bytes(&[2, 0x69, 0x15]).await.unwrap();
        };
        let (walk, ()) = tokio::join!(session.walk_aldb_cancellable(), empty);
        assert_eq!(walk.unwrap(), WalkOutcome::Complete(Vec::new()));
    }

    #[test]
    fn id_request_owns_both_replies_in_either_order_until_drop() {
        let waiters = WaiterRegistry::default();
        let addr = InsteonAddress::new(1, 2, 3);
        for broadcast_first in [true, false] {
            let (direct, _ack) = oneshot::channel();
            let (tx, _id) = oneshot::channel();
            let guard = waiters.register(addr, PendingWaiter::IdBroadcast {
                tx,
                direct: Some(direct),
            }).unwrap();
            let duplicate = || waiters.register(addr, PendingWaiter::Direct {
                tx: oneshot::channel().0,
            });
            assert!(duplicate().is_err());
            if broadcast_first {
                assert!(waiters.take_broadcast(addr).is_some());
            }
            assert!(waiters.take_direct(addr).is_some());
            assert!(waiters.take_direct(addr).is_none());
            if !broadcast_first {
                assert!(waiters.take_broadcast(addr).is_some());
            }
            assert!(waiters.take_broadcast(addr).is_none());
            assert!(duplicate().is_err());
            drop(guard);
            assert!(duplicate().is_ok());
        }
    }

    #[test]
    fn cancellation_drops_only_the_reserved_devices_remaining_replies() {
        let waiters = WaiterRegistry::default();
        let addr = InsteonAddress::new(1, 2, 3);
        let other = InsteonAddress::new(4, 5, 6);
        let (tx, _ack) = oneshot::channel();
        let _other = waiters.register(other, PendingWaiter::Direct { tx }).unwrap();
        let (direct, _ack) = oneshot::channel();
        let (tx, mut report) = oneshot::channel();
        let guard = waiters.register(addr, PendingWaiter::Extended {
            cmd: 0x6a,
            tx,
            direct: Some(direct),
        }).unwrap();
        assert!(waiters.take_extended(addr, 0x6b).is_none());
        assert!(waiters.take_direct(addr).is_some());
        drop(guard);
        assert!(matches!(report.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
        assert!(waiters.take_extended(addr, 0x6a).is_none());
        assert!(waiters.take_direct(other).is_some());
    }

    #[tokio::test]
    async fn extended_direct_accepts_an_extended_ack_without_a_standard_ack() {
        let (port, peer) = wrath_adapter_sdk::ByteChannel::pair(256);
        let (_stop, shutdown) = watch::channel(false);
        let (session, mut unsolicited) =
            InsteonPlmSession::spawn(port, PlmSessionConfig::default(), shutdown);
        let addr = InsteonAddress::new(1, 2, 3);
        let device = async {
            let mut echo = peer.read_chunk(22).await.unwrap();
            echo.push(0x06);
            echo.extend([0x02, 0x51, 1, 2, 3, 4, 5, 6, 0x3f, 0x2e, 7]);
            echo.extend([0; 14]);
            peer.write_bytes(&echo).await.unwrap();
        };
        let (reply, ()) =
            tokio::join!(session.send_direct_extended(addr, 0x2e, 0, [0; 14]), device);
        let ack = reply.unwrap();
        assert_eq!((ack.from, ack.cmd1, ack.cmd2), (addr, 0x2e, 7));
        assert!(unsolicited.try_recv().is_err());
    }

    fn sample_record() -> AllLinkRecord {
        AllLinkRecord {
            record_flags: 0xA2,
            group: 0x01,
            address: InsteonAddress::new(0x11, 0x22, 0x33),
            link_data: [0x01, 0x20, 0x41],
        }
    }

    fn sample_unsolicited() -> Positioned<UnsolicitedInsteonMessage> {
        Positioned {
            position: 1,
            message: UnsolicitedInsteonMessage::Standard(StandardMessage {
                from: InsteonAddress::new(0x11, 0x22, 0x33),
                to: InsteonAddress::new(0xAA, 0xBB, 0xCC),
                flags: MessageFlags::direct_standard(),
                cmd1: 0x11,
                cmd2: 0xFF,
            }),
        }
    }

    #[test]
    fn router_forwarding_drops_instead_of_blocking_on_full_or_closed_buffers() {
        let (aldb_tx, mut aldb_rx) = mpsc::channel::<AllLinkRecord>(1);
        forward_aldb_record(&aldb_tx, sample_record());
        // The buffer is now full: forwarding must return immediately instead of awaiting
        // capacity, which is exactly the circular wait that deadlocked the router.
        forward_aldb_record(&aldb_tx, sample_record());
        assert!(aldb_rx.try_recv().is_ok());
        assert!(aldb_rx.try_recv().is_err());

        let (unsolicited_tx, mut unsolicited_rx) =
            mpsc::channel::<Positioned<UnsolicitedInsteonMessage>>(1);
        forward_unsolicited(&unsolicited_tx, sample_unsolicited());
        forward_unsolicited(&unsolicited_tx, sample_unsolicited());
        assert!(unsolicited_rx.try_recv().is_ok());
        assert!(unsolicited_rx.try_recv().is_err());

        // Closed receivers are ignored rather than awaited.
        drop(aldb_rx);
        drop(unsolicited_rx);
        forward_aldb_record(&aldb_tx, sample_record());
        forward_unsolicited(&unsolicited_tx, sample_unsolicited());
    }
}
