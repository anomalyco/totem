//! Reusable Serial / Binary Frame protocol helper for Totem Adapters.
//!
//! Designed for byte-stream hardware protocols (such as Insteon 2413S PLM, RS-232/RS-485
//! controllers, and USB serial dongles) with:
//! - Pluggable [`ByteTransport`] trait (`AsyncIoByteTransport` for any Tokio `AsyncRead + AsyncWrite`
//!   plus deterministic in-memory duplex [`ByteChannel`] for tests)
//! - Generic [`FrameCodec`] trait (`decode(&mut BytesMut)` / `encode(&Frame, &mut BytesMut)`)
//! - Async framed send/recv loop with serialized half-duplex command exchange, timeouts,
//!   configurable retries, and unsolicited inbound frame streaming.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio::time::Instant;

use crate::error::{SdkError, SdkResult};

/// Default maximum inbound reassembly buffer size (64 KiB).
pub const DEFAULT_MAX_SERIAL_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum number of half-duplex exchanges queued behind the active one.
pub const MAX_PENDING_EXCHANGES: usize = 64;

/// `Instant::now() + d`, saturating instead of panicking on overflow.
fn deadline_after(d: Duration) -> Instant {
    Instant::now().checked_add(d).unwrap_or_else(|| {
        Instant::now()
            .checked_add(Duration::from_secs(86_400 * 365))
            .unwrap_or_else(Instant::now)
    })
}

/// Pluggable async byte transport (real serial port stream, USB/UART bridge, or test channel).
#[async_trait]
pub trait ByteTransport: Send + Sync + 'static {
    /// Reads available bytes into `buf`, returning `Ok(0)` on clean EOF.
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize>;

    /// Writes all bytes in `data` to the transport.
    async fn write_all(&self, data: &[u8]) -> SdkResult<()>;

    /// Flushes buffered outbound bytes.
    async fn flush(&self) -> SdkResult<()> {
        Ok(())
    }
}

/// [`ByteTransport`] adapter wrapping any Tokio `AsyncRead + AsyncWrite` stream
/// (such as a serial port stream, Unix socket, TCP-to-serial bridge, or `DuplexStream`).
pub struct AsyncIoByteTransport<S> {
    reader: AsyncMutex<ReadHalf<S>>,
    writer: AsyncMutex<WriteHalf<S>>,
}

impl<S> AsyncIoByteTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(stream: S) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(r),
            writer: AsyncMutex::new(w),
        }
    }
}

#[async_trait]
impl<S> ByteTransport for AsyncIoByteTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize> {
        let mut r = self.reader.lock().await;
        r.read(buf).await.map_err(SdkError::Io)
    }

    async fn write_all(&self, data: &[u8]) -> SdkResult<()> {
        let mut w = self.writer.lock().await;
        w.write_all(data).await.map_err(SdkError::Io)
    }

    async fn flush(&self) -> SdkResult<()> {
        let mut w = self.writer.lock().await;
        w.flush().await.map_err(SdkError::Io)
    }
}

/// Deterministic in-memory duplex [`ByteTransport`] for testing binary serial protocols.
#[derive(Clone)]
pub struct ByteChannel {
    inner: Arc<AsyncIoByteTransport<tokio::io::DuplexStream>>,
}

impl ByteChannel {
    /// Creates a connected `(adapter_side, peer_side)` pair of in-memory byte channels.
    pub fn pair(buffer_size: usize) -> (Self, Self) {
        let (a, b) = tokio::io::duplex(buffer_size.max(256));
        (
            Self {
                inner: Arc::new(AsyncIoByteTransport::new(a)),
            },
            Self {
                inner: Arc::new(AsyncIoByteTransport::new(b)),
            },
        )
    }

    /// Reads up to `max_len` bytes directly (convenience helper for mock hardware peers in tests).
    pub async fn read_chunk(&self, max_len: usize) -> SdkResult<Vec<u8>> {
        let mut buf = vec![0u8; max_len.max(1)];
        let n = self.read(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Writes `data` and flushes (convenience helper for mock hardware peers in tests).
    pub async fn write_bytes(&self, data: &[u8]) -> SdkResult<()> {
        self.write_all(data).await?;
        self.flush().await
    }
}

#[async_trait]
impl ByteTransport for ByteChannel {
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize> {
        self.inner.read(buf).await
    }

    async fn write_all(&self, data: &[u8]) -> SdkResult<()> {
        self.inner.write_all(data).await
    }

    async fn flush(&self) -> SdkResult<()> {
        self.inner.flush().await
    }
}

/// Generic binary frame encoder/decoder operating on [`BytesMut`] buffers.
pub trait FrameCodec: Send + Sync + 'static {
    type Frame: Send + Sync + 'static;

    /// Attempts to decode one complete frame from `src`.
    ///
    /// Returns `Ok(None)` when more bytes are needed. Should consume decoded bytes
    /// (and any discarded leading noise/desync bytes) from `src`.
    fn decode(&mut self, src: &mut BytesMut) -> SdkResult<Option<Self::Frame>>;

    /// Encodes `frame` into `dst`.
    fn encode(&mut self, frame: &Self::Frame, dst: &mut BytesMut) -> SdkResult<()>;
}

/// Configuration for [`SerialFrameClient`].
#[derive(Debug, Clone)]
pub struct SerialFrameConfig {
    pub max_buffer_bytes: usize,
    pub read_chunk_bytes: usize,
    pub command_timeout: Duration,
    pub max_retries: usize,
    pub retry_delay: Duration,
    pub inbound_buffer: usize,
}

impl Default for SerialFrameConfig {
    fn default() -> Self {
        Self {
            max_buffer_bytes: DEFAULT_MAX_SERIAL_BUFFER_BYTES,
            read_chunk_bytes: 1024,
            command_timeout: Duration::from_secs(2),
            max_retries: 2,
            retry_delay: Duration::from_millis(50),
            inbound_buffer: 128,
        }
    }
}

impl SerialFrameConfig {
    pub fn with_max_buffer_bytes(mut self, max_bytes: usize) -> Self {
        self.max_buffer_bytes = max_bytes.max(64);
        self
    }

    pub fn with_timeout_and_retries(
        mut self,
        command_timeout: Duration,
        max_retries: usize,
        retry_delay: Duration,
    ) -> Self {
        self.command_timeout = command_timeout;
        self.max_retries = max_retries;
        self.retry_delay = retry_delay;
        self
    }
}

/// Classification of an inbound frame while a command/reply exchange is active.
///
/// Lets hardware protocols that answer a command with either a positive acknowledgement or a
/// negative acknowledgement (NAK) retry the command without leaking protocol replies into the
/// unsolicited inbound stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyAction {
    /// Resolve the pending exchange with this frame.
    Accept,
    /// Consume this frame and retry the command (up to the configured retry budget).
    Retry,
    /// Treat this frame as unsolicited and forward it to the inbound stream.
    Ignore,
}

type ReplyClassifier<F> = Box<dyn Fn(&F) -> ReplyAction + Send + Sync>;

enum SerialCommand<F> {
    Send {
        frame: F,
        ack: oneshot::Sender<SdkResult<()>>,
    },
    Exchange {
        frame: F,
        classify: ReplyClassifier<F>,
        reply: oneshot::Sender<SdkResult<F>>,
    },
}

struct ActiveExchange<F> {
    encoded_bytes: Vec<u8>,
    classify: ReplyClassifier<F>,
    reply: oneshot::Sender<SdkResult<F>>,
    retries_remaining: usize,
    deadline: Instant,
    waiting_retry_delay: bool,
}

/// Async framed serial client supporting fire-and-forget writes, serialized command/reply
/// exchanges with timeout + retry, and unsolicited inbound frame notifications.
#[derive(Clone)]
pub struct SerialFrameClient<F> {
    cmd_tx: mpsc::Sender<SerialCommand<F>>,
}

impl<F: Send + Sync + 'static> SerialFrameClient<F> {
    /// Spawns the framed serial I/O loop over `transport` and `codec` until `shutdown` fires.
    ///
    /// Returns `(client, inbound_rx)` where `inbound_rx` yields unsolicited frames not
    /// consumed by an active [`Self::exchange`].
    pub fn spawn<T, C>(
        transport: T,
        codec: C,
        config: SerialFrameConfig,
        shutdown: watch::Receiver<bool>,
    ) -> (Self, mpsc::Receiver<F>)
    where
        T: ByteTransport,
        C: FrameCodec<Frame = F>,
    {
        let (cmd_tx, cmd_rx) = mpsc::channel::<SerialCommand<F>>(64);
        let (inbound_tx, inbound_rx) = mpsc::channel::<F>(config.inbound_buffer.max(1));

        tokio::spawn(run_serial_loop(
            transport, codec, config, cmd_rx, inbound_tx, shutdown,
        ));

        (Self { cmd_tx }, inbound_rx)
    }

    /// Encodes and writes a single frame without waiting for a reply.
    pub async fn send(&self, frame: F) -> SdkResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(SerialCommand::Send { frame, ack: ack_tx })
            .await
            .map_err(|_| SdkError::Disconnected("serial frame loop closed".to_string()))?;
        ack_rx
            .await
            .map_err(|_| SdkError::Disconnected("serial send ack dropped".to_string()))?
    }

    /// Encodes and writes `frame`, then waits up to `command_timeout` for an inbound frame
    /// satisfying `is_reply`, retrying up to `max_retries` times on timeout.
    pub async fn exchange<P>(&self, frame: F, is_reply: P) -> SdkResult<F>
    where
        P: Fn(&F) -> bool + Send + Sync + 'static,
    {
        self.exchange_with(frame, move |candidate| {
            if is_reply(candidate) {
                ReplyAction::Accept
            } else {
                ReplyAction::Ignore
            }
        })
        .await
    }

    /// Encodes and writes `frame`, then classifies every inbound frame with `classify` until the
    /// exchange resolves, the timeout budget is exhausted, or retries run out.
    ///
    /// A [`ReplyAction::Retry`] reply consumes the frame (it is never forwarded to the inbound
    /// stream) and resends the command, immediately when `retry_delay` is zero. Exhausting the
    /// retry budget resolves the exchange with [`SdkError::Protocol`].
    pub async fn exchange_with<P>(&self, frame: F, classify: P) -> SdkResult<F>
    where
        P: Fn(&F) -> ReplyAction + Send + Sync + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SerialCommand::Exchange {
                frame,
                classify: Box::new(classify),
                reply: reply_tx,
            })
            .await
            .map_err(|_| SdkError::Disconnected("serial frame loop closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| SdkError::Disconnected("serial exchange reply dropped".to_string()))?
    }
}

async fn run_serial_loop<T, C, F>(
    transport: T,
    mut codec: C,
    config: SerialFrameConfig,
    mut cmd_rx: mpsc::Receiver<SerialCommand<F>>,
    inbound_tx: mpsc::Sender<F>,
    mut shutdown: watch::Receiver<bool>,
) where
    T: ByteTransport,
    C: FrameCodec<Frame = F>,
    F: Send + Sync + 'static,
{
    let mut rx_buf = BytesMut::with_capacity(config.read_chunk_bytes.max(256));
    let mut read_scratch = vec![0u8; config.read_chunk_bytes.max(64)];
    let mut tx_buf = BytesMut::with_capacity(256);
    let mut pending_exchanges: VecDeque<ActiveExchange<F>> = VecDeque::new();
    let mut active: Option<ActiveExchange<F>> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        // Start next queued exchange if idle. Skipping closed waiters and continuing after a
        // failed write keeps one dead exchange from starving every queued exchange behind it.
        while active.is_none() {
            let Some(mut next_ex) = pending_exchanges.pop_front() else {
                break;
            };
            if next_ex.reply.is_closed() {
                continue;
            }
            if let Err(err) = write_and_flush(&transport, &next_ex.encoded_bytes).await {
                let _ = next_ex.reply.send(Err(err));
                continue;
            }
            next_ex.deadline = deadline_after(config.command_timeout);
            next_ex.waiting_retry_delay = false;
            active = Some(next_ex);
        }

        let next_timer = active.as_ref().map(|ex| ex.deadline);

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            read_res = transport.read(&mut read_scratch) => {
                match read_res {
                    Ok(0) => {
                        tracing::debug!("serial byte transport reached EOF");
                        break;
                    }
                    Ok(n) => {
                        let total = rx_buf.len().saturating_add(n);
                        if total > config.max_buffer_bytes {
                            tracing::warn!(
                                limit = config.max_buffer_bytes,
                                "serial rx buffer exceeded cap; dropping oldest bytes only"
                            );
                            let drop_existing = total - config.max_buffer_bytes;
                            if drop_existing >= rx_buf.len() {
                                // The incoming chunk alone overflows the cap: keep its newest bytes.
                                rx_buf.clear();
                                let keep_newest = config.max_buffer_bytes.min(n);
                                rx_buf.extend_from_slice(&read_scratch[n - keep_newest..n]);
                            } else {
                                rx_buf.advance(drop_existing);
                                rx_buf.extend_from_slice(&read_scratch[..n]);
                            }
                        } else {
                            rx_buf.extend_from_slice(&read_scratch[..n]);
                        }
                        loop {
                            let len_before = rx_buf.len();
                            match codec.decode(&mut rx_buf) {
                                Ok(Some(frame)) => {
                                    // H10: while a retry is armed, stray/late NAKs must not eat
                                    // retry budget — they are treated as unsolicited traffic.
                                    let action = match active.as_ref() {
                                        Some(ex) if ex.waiting_retry_delay => ReplyAction::Ignore,
                                        Some(ex) => (ex.classify)(&frame),
                                        None => ReplyAction::Ignore,
                                    };
                                    match action {
                                        ReplyAction::Accept => {
                                            if let Some(ex) = active.take() {
                                                let _ = ex.reply.send(Ok(frame));
                                            } else {
                                                forward_inbound(&inbound_tx, frame);
                                            }
                                        }
                                        ReplyAction::Retry => {
                                            // Consume the NAK: never forward it to the inbound stream.
                                            let Some(mut ex) = active.take() else {
                                                continue;
                                            };
                                            if ex.retries_remaining == 0 {
                                                let _ = ex.reply.send(Err(SdkError::Protocol(
                                                    "serial frame exchange rejected (NAK) after retries"
                                                        .to_string(),
                                                )));
                                                continue;
                                            }
                                            ex.retries_remaining -= 1;
                                            if let Some(next) =
                                                schedule_retry(&transport, &config, ex).await
                                            {
                                                active = Some(next);
                                            }
                                        }
                                        ReplyAction::Ignore => {
                                            forward_inbound(&inbound_tx, frame);
                                        }
                                    }

                                    // M8: a codec that yields a frame without consuming input
                                    // would spin forever; force progress instead.
                                    if rx_buf.len() == len_before && !rx_buf.is_empty() {
                                        tracing::warn!(
                                            buffered = rx_buf.len(),
                                            "The device sent bytes the hub cannot read; skipping one byte"
                                        );
                                        rx_buf.advance(1);
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    // Non-destructive resync: keep every byte the codec did not
                                    // consume (later valid frames usually follow a corrupt one) and
                                    // drop a single byte only when no progress was made.
                                    tracing::warn!(
                                        error = %err,
                                        buffered = len_before,
                                        "serial frame decode error; resynchronising"
                                    );
                                    if rx_buf.len() == len_before {
                                        if rx_buf.is_empty() {
                                            break;
                                        }
                                        rx_buf.advance(1);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Could not read from the device's serial port");
                        break;
                    }
                }
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    SerialCommand::Send { frame, ack } => {
                        tx_buf.clear();
                        let res = match codec.encode(&frame, &mut tx_buf) {
                            Ok(()) => write_and_flush(&transport, &tx_buf).await,
                            Err(err) => Err(err),
                        };
                        let _ = ack.send(res);
                    }
                    SerialCommand::Exchange {
                        frame,
                        classify,
                        reply,
                    } => {
                        // H3: bound the queue so a burst of Requests can never grow without limit.
                        if pending_exchanges.len() >= MAX_PENDING_EXCHANGES {
                            let _ = reply.send(Err(SdkError::Protocol(
                                "serial exchange queue full".to_string(),
                            )));
                            continue;
                        }
                        tx_buf.clear();
                        if let Err(err) = codec.encode(&frame, &mut tx_buf) {
                            let _ = reply.send(Err(err));
                            continue;
                        }
                        pending_exchanges.push_back(ActiveExchange {
                            encoded_bytes: tx_buf.to_vec(),
                            classify,
                            reply,
                            retries_remaining: config.max_retries,
                            deadline: deadline_after(config.command_timeout),
                            waiting_retry_delay: false,
                        });
                    }
                }
            }
            _ = async {
                if let Some(deadline) = next_timer {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if let Some(mut ex) = active.take() {
                    if ex.waiting_retry_delay {
                        if let Err(err) = write_and_flush(&transport, &ex.encoded_bytes).await {
                            let _ = ex.reply.send(Err(err));
                        } else {
                            ex.waiting_retry_delay = false;
                            ex.deadline = deadline_after(config.command_timeout);
                            active = Some(ex);
                        }
                    } else if ex.retries_remaining > 0 {
                        ex.retries_remaining -= 1;
                        if let Some(next) = schedule_retry(&transport, &config, ex).await {
                            active = Some(next);
                        }
                    } else {
                        let _ = ex.reply.send(Err(SdkError::Timeout(
                            "serial frame exchange timed out after retries".to_string(),
                        )));
                    }
                }
            }
        }
    }

    if let Some(ex) = active.take() {
        let _ = ex.reply.send(Err(SdkError::Disconnected(
            "serial frame loop stopped".to_string(),
        )));
    }
    while let Some(ex) = pending_exchanges.pop_front() {
        let _ = ex.reply.send(Err(SdkError::Disconnected(
            "serial frame loop stopped".to_string(),
        )));
    }
}

async fn write_and_flush<T: ByteTransport>(transport: &T, bytes: &[u8]) -> SdkResult<()> {
    transport.write_all(bytes).await?;
    transport.flush().await
}

/// Forwards an unsolicited frame to the inbound stream without ever blocking the I/O loop.
///
/// A slow (or absent) consumer must never deadlock command/reply exchanges, so a full buffer
/// drops the frame and logs instead of awaiting capacity.
fn forward_inbound<F: Send + 'static>(inbound_tx: &mpsc::Sender<F>, frame: F) {
    match inbound_tx.try_send(frame) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::warn!("serial inbound buffer full; dropping unsolicited frame");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

/// Resends an active exchange immediately or arms the retry delay before resending.
///
/// Returns `None` when the write fails; the caller's exchange has already been answered with
/// the write error.
async fn schedule_retry<T, F>(
    transport: &T,
    config: &SerialFrameConfig,
    mut exchange: ActiveExchange<F>,
) -> Option<ActiveExchange<F>>
where
    T: ByteTransport,
    F: Send + Sync + 'static,
{
    if config.retry_delay.is_zero() {
        match write_and_flush(transport, &exchange.encoded_bytes).await {
            Ok(()) => {
                exchange.waiting_retry_delay = false;
                exchange.deadline = deadline_after(config.command_timeout);
                Some(exchange)
            }
            Err(err) => {
                let _ = exchange.reply.send(Err(err));
                None
            }
        }
    } else {
        exchange.waiting_retry_delay = true;
        exchange.deadline = deadline_after(config.retry_delay);
        Some(exchange)
    }
}
