//! Host-side mounting for the pure media codec.
//!
//! Four things live here, and all of them belong to the host rather than to the codec:
//!
//! - [`MediaFrameTransport`], the [`FrameTransport`] the SDK's `StreamInterpreter` drives:
//!   it owns the interval, the wake-up notification and the [`MediaTransport`] seam, and it
//!   turns each tick into one `MediaFrame::Snapshot`;
//! - [`build_media_interpreter`], the canonical way to run [`MediaCodec`] as a standard
//!   adapter: it forces the `media_player@1` schema and command shape in, refuses a
//!   provenance origin that would launder external data, and hands everything to
//!   [`StreamInterpreter`];
//! - [`build_media_http_adapter`] and [`MediaHttpAdapter`], the way to run the same codec over
//!   [`HttpJsonMediaTransport`] when the transport needs network egress: the manifest the
//!   supervisor installs is exactly the manifest the egress broker checks;
//! - [`MediaConfig`], a convenience configuration for a daemon that wants the usual media
//!   defaults without assembling [`StreamBindings`] by hand.
//!
//! # Taint
//!
//! Player titles, artists and app names are written by whoever controls the player. Every
//! fact this adapter emits therefore carries `Origin::ExternalUntrusted`, and
//! [`build_media_interpreter`] *rejects* bindings that ask for anything else: an adapter
//! that reported vendor text as `Origin::Adapter` would let hostile text reach a subscriber
//! as if it were local, trustworthy state.
//!
//! # Egress: one builder, not two
//!
//! A [`StreamInterpreter`] manifest declares no network egress and no secret capability,
//! because the interpreter itself performs no I/O. A transport that *does* egress therefore
//! cannot be run through [`build_media_interpreter`] without understating the adapter's
//! authority: the transport would egress under a manifest bound separately, and nothing in
//! the manifest would say so. That combination is refused rather than left to a reviewer's
//! memory:
//!
//! - every [`MediaTransport`] declares [`MediaTransport::REQUIRES_EGRESS`], `false` by default
//!   and `true` for [`HttpJsonMediaTransport`];
//! - [`build_media_interpreter`], [`build_media_interpreter_with_period`],
//!   [`build_media_interpreter_with_policy`] and [`MediaConfig::build`] refuse a transport
//!   that declares it, and name [`build_media_http_adapter`] as the way to build it;
//! - [`build_media_http_adapter`] is the only path that egresses, and it installs the widened
//!   manifest in the supervisor *and* binds the same value into the transport, so the
//!   capability the egress broker enforces is the capability the host declared (no
//!   feature bypasses the grant check).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tokio::time::{interval, MissedTickBehavior};

use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, EgressRule, Origin, SafetyClass,
    SandboxCapability, Schema, SchemaName, SecretMode,
};
use totem_adapter_sdk::{
    FrameTransport, RuntimeError, SchemaTag, StreamBindings, StreamInterpreter, ThingKey,
};

use crate::codec::{
    validate_player_id, MediaCodec, MediaFrame, RawPlayer, TransportHealth, PLAYER_KEY_PREFIX,
};
use crate::schema::{
    media_status_json_schema, MEDIA_PLAYER_SCHEMA_TAG,
    MEDIA_STATUS_SCHEMA_TAG,
};
use crate::transport::{HttpJsonMediaTransport, MediaTransport, MediaTransportError};

/// Default name of the media adapter, also the last segment of its principal.
pub const DEFAULT_NAME: &str = "media";

/// Default prefix the media adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/media";

/// Default interval between snapshots taken by [`MediaFrameTransport`].
///
/// The transport also snapshots immediately after a successful command, so this period only
/// bounds how long an *unsolicited* player change can stay invisible.
pub const DEFAULT_SNAPSHOT_PERIOD: Duration = Duration::from_secs(30);

/// Minimum interval [`MediaFrameTransport`] will accept, so a misconfiguration cannot spin.
const MIN_SNAPSHOT_PERIOD: Duration = Duration::from_millis(10);

/// How many consecutive snapshot failures make a transport fatal.
///
/// # Why this number
///
/// One failed snapshot is ordinary: a player is switched off, a Wi-Fi link drops, an endpoint
/// answers `503` once. Tearing the adapter down for that would remove every player thing from
/// the bus for a blip, so a single transient failure is skipped and the next moment is awaited.
///
/// A transport that keeps failing is a different condition. After this many failures in a row
/// — **and** once those failures have spanned [`DEFAULT_MIN_FAILURE_WINDOW`], see below —
/// [`MediaFrameTransport::recv`] returns `Some(Err(RuntimeError::Transport { .. }))`, which the
/// interpreter reports and stops on. The counter resets on the first success, so a transport
/// that recovers keeps running.
///
/// Five is small enough that a broken deployment is reported within a few snapshot periods
/// (two and a half minutes at [`DEFAULT_SNAPSHOT_PERIOD`]) and large enough that a flapping
/// link does not trip it.
pub const MAX_CONSECUTIVE_SNAPSHOT_FAILURES: usize = 5;

/// Minimum time the failures counted by [`MAX_CONSECUTIVE_SNAPSHOT_FAILURES`] must span
/// before they become fatal.
///
/// # Why a count alone is not enough
///
/// The counter is advanced by every snapshot attempt, and a snapshot attempt happens on every
/// tick *and* after every successful command. Under command load that is many attempts per
/// second, so a count of five can be reached inside one second — and a one-second blip would
/// then tear down an adapter that would have recovered. The count answers "how many times in
/// a row", never "for how long", so the bound needs both: at least
/// [`MAX_CONSECUTIVE_SNAPSHOT_FAILURES`] consecutive failures **and** at least this much time
/// since the first of them.
///
/// Thirty seconds is one default snapshot period: a source that has failed continuously for a
/// whole polling interval is broken, not blipping. Both conditions reset on the first success.
/// A fatal [`MediaTransportError`] (a configuration that can never resolve itself) ignores the
/// window entirely and is still reported at once.
pub const DEFAULT_MIN_FAILURE_WINDOW: Duration = Duration::from_secs(30);

/// One snapshot attempt, handed from the spawned fetch back to [`MediaFrameTransport::recv`].
type SnapshotOutcome = Result<Vec<RawPlayer>, MediaTransportError>;

/// The one-slot hand-off between a spawned snapshot fetch and `recv`.
///
/// `recv` is polled inside the interpreter's `select!`, so it is dropped whenever a command
/// arrives. A fetch performed inline would be lost with it. Running the fetch in its own task
/// and publishing the outcome into a capacity-one channel makes that safe: dropping a future
/// that is waiting on `mpsc::Receiver::recv` leaves the message in the channel, so the next
/// `recv` delivers the snapshot the cancelled call had already started.
///
/// `in_flight` keeps at most one fetch alive, so a burst of wake-ups cannot pile up tasks.
struct FetchSlot {
    tx: mpsc::Sender<SnapshotOutcome>,
    rx: Mutex<mpsc::Receiver<SnapshotOutcome>>,
    in_flight: AtomicBool,
}

impl FetchSlot {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel(1);
        Self {
            tx,
            rx: Mutex::new(rx),
            in_flight: AtomicBool::new(false),
        }
    }

    /// Takes an outcome that is already waiting, without waiting for one.
    async fn take_ready(&self) -> Option<SnapshotOutcome> {
        let mut rx = self.rx.lock().await;
        rx.try_recv().ok()
    }

    /// Waits for the in-flight fetch to publish. Cancellation-safe: dropping this future
    /// leaves the outcome in the channel.
    async fn await_outcome(&self) -> Option<SnapshotOutcome> {
        let mut rx = self.rx.lock().await;
        rx.recv().await
    }
}

/// Clears the in-flight flag when a fetch task ends, including when it panics or is aborted,
/// so a lost task can never wedge `recv` forever.
struct FetchClaim(Arc<FetchSlot>);

impl Drop for FetchClaim {
    fn drop(&mut self) {
        self.0.in_flight.store(false, Ordering::SeqCst);
    }
}

/// Returns the parsed [`SchemaName`] for `media_player@1`.
///
/// # Errors
///
/// [`RuntimeError::Core`] if `totem-core` ever rejects this crate's own constant schema tag.
/// The tag is a compile-time constant, so this cannot happen today; the fallible signature
/// exists so that no production path in this crate can panic.
pub fn media_player_schema_name() -> Result<SchemaName, RuntimeError> {
    SchemaName::parse(MEDIA_PLAYER_SCHEMA_TAG).map_err(RuntimeError::Core)
}

/// Returns the `media_player@1` descriptor (retained, `SafetyClass::Standard`).
///
/// The JSON Schema itself comes from the pure module; only the bus-facing flags live here.
///
/// # Errors
///
/// As for [`media_player_schema_name`].
pub fn media_player_schema() -> Result<Schema, RuntimeError> {
    media_player_schema_name()?;
    Ok(totem_adapter_sdk::schemas::media_player_schema())
}

/// Returns the parsed [`SchemaName`] for `media.status@1`.
///
/// # Errors
///
/// [`RuntimeError::Core`] if `totem-core` ever rejects this crate's own constant schema tag.
/// The tag is a compile-time constant, so this cannot happen today; the fallible signature
/// exists so that no production path in this crate can panic.
pub fn media_status_schema_name() -> Result<SchemaName, RuntimeError> {
    SchemaName::parse(MEDIA_STATUS_SCHEMA_TAG).map_err(RuntimeError::Core)
}

/// Returns the `media.status@1` descriptor (retained, `SafetyClass::Standard`).
///
/// It describes **this adapter's view of its own transport, not a player**: how many players
/// the last frame reported and published, how much of the lifetime player budget is spent,
/// and whether the transport is failing. The codec emits it as an `Upsert` at
/// [`crate::codec::STATUS_KEY`], so the bus can see a spent budget or a broken endpoint
/// instead of inferring them from silence.
///
/// It is retained so a subscriber that joins later still learns the current state, and
/// `SafetyClass::Standard` because every field is a count or a boolean the codec computed for
/// itself — no vendor text ever reaches it.
///
/// # Errors
///
/// As for [`media_status_schema_name`].
pub fn media_status_schema() -> Result<Schema, RuntimeError> {
    Ok(
        Schema::new(media_status_schema_name()?, media_status_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description("The media adapter's own transport health and player budget"),
    )
}

/// A [`FrameTransport`] that turns a [`MediaTransport`] into a stream of snapshots.
///
/// `recv` waits for either the host-owned interval or a wake-up from a successful command,
/// then asks the transport for a snapshot. `send` performs the command and notifies, so the
/// state a command caused is published promptly instead of at the next tick.
///
/// # No runtime is needed to build one
///
/// The interval is created lazily, on the first [`FrameTransport::recv`], because creating a
/// `tokio::time::Interval` reads the runtime clock and panics outside a Tokio runtime. Every
/// constructor here is therefore safe to call from a synchronous builder — a configuration
/// validator, a `main` that has not started a runtime yet, a plain `#[test]` — and the
/// behaviour inside a runtime is unchanged: the first tick still fires immediately.
///
/// # Cancellation safety
///
/// The interpreter polls `recv` inside a `select!` against its command subscription, so a
/// request that arrives while a snapshot is in flight **drops the `recv` future**. A snapshot
/// performed inline would die with it: the tick would be spent, the fetch would be lost, and a
/// steady stream of requests would stop state from ever refreshing. `recv` is therefore
/// cancellation-safe: the fetch runs in its own task and publishes into a one-slot channel, so
/// the next call delivers what the cancelled call started. At most one fetch is ever alive, so
/// a burst of wake-ups cannot pile up tasks, and `recv` never spins: with nothing pending it
/// waits on the interval or on a command notification.
///
/// # Failure policy
///
/// A snapshot failure is **not** fatal on its own: the transport keeps serving, because a
/// player that is briefly unreachable must not tear down every player thing on the bus. A
/// failure is nevertheless *reported*, as a [`MediaFrame::Health`] frame that refreshes only
/// the adapter's own `media.status@1` thing — so a failing endpoint is visible on the bus
/// instead of being indistinguishable from a quiet one. Two conditions are fatal instead:
///
/// - a [`MediaTransportError::is_fatal`] failure — a configuration that can never resolve
///   itself — is reported immediately;
/// - [`MAX_CONSECUTIVE_SNAPSHOT_FAILURES`] failures in a row **that have spanned at least
///   [`DEFAULT_MIN_FAILURE_WINDOW`]** are reported as a [`RuntimeError::Transport`]. The
///   window is what stops a one-second blip under command load from tearing the adapter down;
///   the count is what stops a single slow failure from doing so. Both the count and the
///   instant of the first failure reset on the first success.
///
/// The failure that exhausts the bound is still published as a health frame first, so the bus
/// records the count that ended the stream; the next `recv` then returns the error and the
/// interpreter reports it and stops.
pub struct MediaFrameTransport<T: MediaTransport> {
    transport: Arc<T>,
    /// Built on the first `recv`, inside the runtime: see the type's "no runtime" note.
    ticker: OnceLock<Mutex<tokio::time::Interval>>,
    notify: Notify,
    period: Duration,
    slot: Arc<FetchSlot>,
    consecutive_failures: AtomicUsize,
    /// When the current run of consecutive failures began, if one is in progress.
    first_failure_at: StdMutex<Option<tokio::time::Instant>>,
    /// The error the next `recv` must report, once the bound has been published as a frame.
    pending_fatal: StdMutex<Option<String>>,
    min_failure_window: Duration,
    /// Told whether each snapshot reached the player service, so the adapter's health follows.
    connection: OnceLock<totem_adapter_sdk::ConnectionReport>,
}

impl<T: MediaTransport> MediaFrameTransport<T> {
    /// Creates a transport that snapshots every `period`.
    ///
    /// A period below [`MIN_SNAPSHOT_PERIOD`] is raised to it, so a zero or near-zero period
    /// cannot turn the interpreter into a busy loop. The fatal failure bound uses
    /// [`DEFAULT_MIN_FAILURE_WINDOW`]; [`MediaFrameTransport::with_min_failure_window`] changes
    /// it.
    #[must_use]
    pub fn new(transport: T, period: Duration) -> Self {
        Self::from_arc(Arc::new(transport), period)
    }

    /// Creates a transport around an already shared [`MediaTransport`].
    #[must_use]
    pub fn from_arc(transport: Arc<T>, period: Duration) -> Self {
        Self {
            transport,
            ticker: OnceLock::new(),
            notify: Notify::new(),
            period: period.max(MIN_SNAPSHOT_PERIOD),
            slot: Arc::new(FetchSlot::new()),
            consecutive_failures: AtomicUsize::new(0),
            first_failure_at: StdMutex::new(None),
            pending_fatal: StdMutex::new(None),
            min_failure_window: DEFAULT_MIN_FAILURE_WINDOW,
            connection: OnceLock::new(),
        }
    }

    fn report(&self, outcome: Result<(), String>) {
        if let Some(report) = self.connection.get() {
            report(outcome);
        }
    }

    /// Sets how long the failures counted by [`MAX_CONSECUTIVE_SNAPSHOT_FAILURES`] must span
    /// before they become fatal.
    ///
    /// A host whose snapshot period is far shorter or far longer than
    /// [`DEFAULT_SNAPSHOT_PERIOD`] may want a different window; a value of
    /// [`Duration::ZERO`] restores the count-only bound for a host that genuinely wants it.
    #[must_use]
    pub fn with_min_failure_window(mut self, window: Duration) -> Self {
        self.min_failure_window = window;
        self
    }

    /// Returns the effective snapshot period.
    #[must_use]
    pub const fn period(&self) -> Duration {
        self.period
    }

    /// Returns the minimum span the fatal failure bound requires.
    #[must_use]
    pub const fn min_failure_window(&self) -> Duration {
        self.min_failure_window
    }

    /// Returns the shared transport this frame transport drives.
    #[must_use]
    pub fn transport(&self) -> Arc<T> {
        Arc::clone(&self.transport)
    }

    /// Returns how many snapshots have failed in a row since the last success.
    #[must_use]
    pub fn consecutive_failures(&self) -> usize {
        self.consecutive_failures.load(Ordering::SeqCst)
    }

    /// Returns the snapshot interval, creating it inside the runtime on first use.
    ///
    /// `tokio::time::interval` reads the runtime clock, so it must not exist before `recv` is
    /// polled: that is what keeps every constructor on this type runtime-agnostic.
    fn ticker(&self) -> &Mutex<tokio::time::Interval> {
        self.ticker.get_or_init(|| {
            let mut ticker = interval(self.period);
            // A burst would replay every missed tick after a long stall; delay keeps one
            // snapshot per period no matter how long the interpreter was busy.
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            Mutex::new(ticker)
        })
    }

    /// Waits for the next snapshot moment: a tick, or a command that just landed.
    async fn wait_for_snapshot(&self) {
        let mut ticker = self.ticker().lock().await;
        tokio::select! {
            _ = ticker.tick() => {}
            _ = self.notify.notified() => {}
        }
    }

    /// Starts one snapshot fetch in its own task, publishing the outcome into the slot.
    ///
    /// The caller must already hold the in-flight claim. The claim is released before the
    /// outcome is published, so a receiver that takes the outcome immediately sees a free
    /// slot; at most one task can therefore be fetching and one publishing at any moment, and
    /// a task that publishes into a slot nobody reads (the interpreter has stopped) waits
    /// there rather than accumulating.
    fn spawn_fetch(&self) {
        let transport = Arc::clone(&self.transport);
        let slot = Arc::clone(&self.slot);
        tokio::spawn(async move {
            let claim = FetchClaim(Arc::clone(&slot));
            let outcome = transport.snapshot().await;
            drop(claim);
            let _ = slot.tx.send(outcome).await;
        });
    }

    /// Takes the fatal error a previous classification already published as a health frame.
    fn take_pending_fatal(&self) -> Option<String> {
        self.pending_fatal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Turns one snapshot outcome into the frame the interpreter should see.
    ///
    /// Every outcome produces a frame, because a failure is news: a failed attempt becomes a
    /// [`MediaFrame::Health`] frame carrying the failure count, which leaves the player set
    /// untouched and refreshes only the adapter's own status thing.
    ///
    /// The failure that exhausts the bound is published the same way and *then* stashed, so
    /// the bus records the count that ended the stream before the next `recv` reports it.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Transport`] for a [`MediaTransportError::is_fatal`] failure, which is
    /// reported at once: nothing the adapter can do at runtime will fix it.
    fn classify(&self, outcome: SnapshotOutcome) -> Result<MediaFrame, RuntimeError> {
        match &outcome {
            Ok(_) => self.report(Ok(())),
            Err(err) => self.report(Err(err.to_string())),
        }
        match outcome {
            Ok(players) => {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                *self
                    .first_failure_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                Ok(MediaFrame::Snapshot {
                    players,
                    health: TransportHealth::healthy(),
                })
            }
            Err(err) if err.is_fatal() => Err(RuntimeError::Transport {
                message: err.to_string(),
            }),
            Err(err) => {
                let seen = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
                let span = {
                    let mut first = self
                        .first_failure_at
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    // The instant is read here, inside the runtime, never at construction.
                    first
                        .get_or_insert_with(tokio::time::Instant::now)
                        .elapsed()
                };
                if seen >= MAX_CONSECUTIVE_SNAPSHOT_FAILURES && span >= self.min_failure_window {
                    *self
                        .pending_fatal
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(format!(
                        "media snapshot failed {seen} times in a row over {span:?}; giving up: {err}"
                    ));
                }
                Ok(MediaFrame::Health {
                    health: TransportHealth::failing(seen),
                })
            }
        }
    }
}

#[async_trait]
impl<T: MediaTransport> FrameTransport for MediaFrameTransport<T> {
    type Frame = MediaFrame;

    fn report_connection(&self, report: totem_adapter_sdk::ConnectionReport) {
        let _ = self.connection.set(report);
    }

    async fn recv(&self) -> Option<Result<Self::Frame, RuntimeError>> {
        // The failure that exhausted the bound was already published as a health frame; the
        // stream ends here rather than silently.
        if let Some(message) = self.take_pending_fatal() {
            return Some(Err(RuntimeError::Transport { message }));
        }

        // A snapshot a cancelled `recv` started is already waiting: deliver it rather than
        // spending another tick.
        if let Some(outcome) = self.slot.take_ready().await {
            return Some(self.classify(outcome));
        }

        // Nothing is waiting. Wait for the next moment unless a fetch is already running, then
        // claim the fetch and start it. The claim and the spawn happen in one poll, so a
        // cancelled `recv` can never leave the slot claimed with no task behind it.
        if !self.slot.in_flight.load(Ordering::SeqCst) {
            self.wait_for_snapshot().await;
        }
        if self
            .slot
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.spawn_fetch();
        }

        // Wait for the fetch that is now in flight. This await is cancellation-safe: a dropped
        // future leaves the outcome in the slot for the next call. The slot owns its sender,
        // so the `None` arm — ending the stream — cannot happen while the transport lives.
        self.slot
            .await_outcome()
            .await
            .map(|outcome| self.classify(outcome))
    }

    async fn send(&self, frame: Self::Frame) -> Result<(), RuntimeError> {
        let MediaFrame::Control { player, command } = frame else {
            // `MediaCodec::encode_command` only ever produces control frames; a snapshot or a
            // health frame arriving here is a host bug, not something to act on.
            return Ok(());
        };
        if validate_player_id(&player).is_err() {
            return Err(RuntimeError::Transport {
                message: "refusing to send a command for an unsafe player id".to_string(),
            });
        }
        self.transport
            .control(&player, &command)
            .await
            .map_err(|err| RuntimeError::Transport {
                message: err.to_string(),
            })?;
        // Publish the state the command caused without waiting for the next tick.
        self.notify.notify_one();
        Ok(())
    }
}

/// Runs the pure codec with host-owned bindings and a host-owned transport.
///
/// `media_player@1` is always advertised and is always the accepted command shape, and
/// `media.status@1` is always advertised too, because the codec upserts the adapter's own
/// status on every snapshot and the diff engine refuses a delta whose schema the bindings do
/// not declare. Bindings that would weaken either are rejected rather than silently repaired:
///
/// - a pre-supplied `media_player@1` or `media.status@1` descriptor must keep
///   `SafetyClass::Standard`;
/// - `command_schema` must be absent or `media_player@1`;
/// - `origin` must be [`Origin::ExternalUntrusted`], because every value this adapter
///   publishes was written by a player.
///
/// The resulting manifest declares no network egress and no secret capability, which is
/// exactly right for a transport that performs no I/O of its own (the mock, an in-process
/// bridge). A transport that egresses is **refused** here rather than tolerated: see the
/// module's "Egress" note and [`MediaTransport::REQUIRES_EGRESS`]. Use
/// [`build_media_http_adapter`] for such a transport, so the manifest the supervisor installs
/// is the manifest the egress broker checks.
///
/// No initial things are mounted unless the bindings supply them: a player appears when the
/// transport first reports it.
///
/// # Errors
///
/// [`RuntimeError::InvalidBinding`] for any of the rejections above — including a transport
/// that declares [`MediaTransport::REQUIRES_EGRESS`] — and any [`RuntimeError`] from manifest
/// validation.
pub fn build_media_interpreter<T: MediaTransport>(
    transport: T,
    bindings: StreamBindings,
) -> Result<StreamInterpreter<MediaCodec, MediaFrameTransport<T>>, RuntimeError> {
    build_media_interpreter_with_period(transport, bindings, DEFAULT_SNAPSHOT_PERIOD)
}

/// [`build_media_interpreter`] with an explicit snapshot period.
///
/// # Errors
///
/// As for [`build_media_interpreter`].
pub fn build_media_interpreter_with_period<T: MediaTransport>(
    transport: T,
    bindings: StreamBindings,
    period: Duration,
) -> Result<StreamInterpreter<MediaCodec, MediaFrameTransport<T>>, RuntimeError> {
    build_media_interpreter_with_policy(transport, bindings, period, DEFAULT_MIN_FAILURE_WINDOW)
}

/// [`build_media_interpreter`] with an explicit snapshot period **and** an explicit minimum
/// span for the fatal failure bound.
///
/// A host whose snapshot period is far shorter or longer than [`DEFAULT_SNAPSHOT_PERIOD`] may
/// want the bound to match its own cadence; the default is [`DEFAULT_MIN_FAILURE_WINDOW`].
///
/// # Errors
///
/// As for [`build_media_interpreter`]. A transport that declares
/// [`MediaTransport::REQUIRES_EGRESS`] is refused here too: this builder still installs a
/// manifest that declares no egress.
pub fn build_media_interpreter_with_policy<T: MediaTransport>(
    transport: T,
    bindings: StreamBindings,
    period: Duration,
    min_failure_window: Duration,
) -> Result<StreamInterpreter<MediaCodec, MediaFrameTransport<T>>, RuntimeError> {
    build_interpreter(
        transport,
        bindings,
        period,
        min_failure_window,
        EgressDeclared::Refused,
    )
}

/// Whether the caller has already declared this transport's egress capability in the manifest
/// it is about to install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EgressDeclared {
    /// The transport must need no egress; anything else is refused.
    Refused,
    /// The caller installs a widened manifest for this transport itself.
    Widened,
}

fn build_interpreter<T: MediaTransport>(
    transport: T,
    mut bindings: StreamBindings,
    period: Duration,
    min_failure_window: Duration,
    egress: EgressDeclared,
) -> Result<StreamInterpreter<MediaCodec, MediaFrameTransport<T>>, RuntimeError> {
    if bindings.origin != Origin::ExternalUntrusted {
        return Err(RuntimeError::InvalidBinding {
            message: format!(
                "media bindings must declare Origin::ExternalUntrusted so vendor text stays tainted, got {:?}",
                bindings.origin
            ),
        });
    }

    if egress == EgressDeclared::Refused && T::REQUIRES_EGRESS {
        return Err(RuntimeError::InvalidBinding {
            message: "this media transport requires network egress, but build_media_interpreter \
                      installs a manifest that declares none; build it with \
                      build_media_http_adapter so the manifest the supervisor installs is the \
                      manifest the egress broker checks"
                .to_string(),
        });
    }

    let schema_name = media_player_schema_name()?;
    if let Some(existing) = bindings
        .schemas
        .iter()
        .find(|schema| schema.name == schema_name)
    {
        if existing.safety != SafetyClass::Standard {
            return Err(RuntimeError::InvalidBinding {
                message: "media_player@1 schema must retain SafetyClass::Standard".to_string(),
            });
        }
    } else {
        bindings = bindings.with_schema(media_player_schema()?);
    }

    // The codec upserts `media.status@1` on every frame, and the SDK's diff engine refuses a
    // delta whose schema the bindings do not declare — which would fail the whole batch and
    // silently discard the codec's state. It is therefore declared here, exactly as
    // `media_player@1` is, and a downgraded descriptor is refused rather than repaired.
    let status_name = media_status_schema_name()?;
    if let Some(existing) = bindings
        .schemas
        .iter()
        .find(|schema| schema.name == status_name)
    {
        if existing.safety != SafetyClass::Standard {
            return Err(RuntimeError::InvalidBinding {
                message: "media.status@1 schema must retain SafetyClass::Standard".to_string(),
            });
        }
    } else {
        bindings = bindings.with_schema(media_status_schema()?);
    }

    match &bindings.command_schema {
        None => bindings.command_schema = Some(schema_name),
        Some(existing) if *existing == schema_name => {}
        Some(other) => {
            return Err(RuntimeError::InvalidBinding {
                message: format!(
                    "media interpreter requires command_schema '{schema_name}', got '{other}'"
                ),
            });
        }
    }

    StreamInterpreter::new(
        MediaCodec::new(),
        bindings,
        MediaFrameTransport::new(transport, period).with_min_failure_window(min_failure_window),
    )
}

/// Widens an interpreter manifest with the egress and secret capabilities a transport needs.
///
/// A [`StreamInterpreter`] manifest declares no network egress and no secret, because the
/// interpreter itself performs no I/O. A [`crate::transport::HttpJsonMediaTransport`] does,
/// and the egress broker checks exactly this manifest before every request.
///
/// Prefer [`build_media_http_adapter`], which builds the interpreter, widens the manifest and
/// binds the *same* value into the transport, so the manifest the supervisor installs and the
/// manifest the broker checks can never drift apart. Use this function directly only when the
/// caller installs the widened manifest itself.
///
/// # Errors
///
/// [`RuntimeError::InvalidBinding`] when `secret_handle` is not an opaque `secret://`
/// reference, and [`RuntimeError::Manifest`] when the widened manifest fails validation
/// (for example a non-local CIDR in a `LocalOnly` rule).
pub fn with_media_egress(
    manifest: &AdapterManifest,
    egress_rule: EgressRule,
    secret_handle: Option<&str>,
) -> Result<AdapterManifest, RuntimeError> {
    let mut sandbox = vec![SandboxCapability::Egress(egress_rule)];
    if let Some(handle) = secret_handle {
        let Some(name) = handle.strip_prefix("secret://") else {
            return Err(RuntimeError::InvalidBinding {
                message:
                    "secret handle must be an opaque secret:// vault reference; raw tokens are forbidden"
                        .to_string(),
            });
        };
        if !totem_adapter_vault::is_valid_secret_name(name) {
            return Err(RuntimeError::InvalidBinding {
                message: format!("secret handle '{handle}' is not a valid vault secret name"),
            });
        }
        sandbox.push(SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: handle.to_string(),
        }));
    }

    let mut widened = manifest.clone();
    widened.sandbox = sandbox;
    widened.validate().map_err(RuntimeError::Manifest)?;
    Ok(widened)
}

/// The off-bus capabilities a media HTTP deployment asks the host to install.
///
/// This is the whole authority the adapter runs with: the network egress rule the broker will
/// enforce and, when the transport names one, the single opaque `secret://` handle the broker
/// may expand. Both end up in the manifest the supervisor installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaEgress {
    /// Network egress the adapter may use.
    pub rule: EgressRule,
    /// The opaque `secret://` handle the broker may expand, when the transport names one.
    pub secret_handle: Option<String>,
}

impl MediaEgress {
    /// Declares an egress rule and no secret capability.
    #[must_use]
    pub fn new(rule: EgressRule) -> Self {
        Self {
            rule,
            secret_handle: None,
        }
    }

    /// Declares the opaque `secret://` handle the transport will ask the broker to expand.
    ///
    /// It must be the very handle the transport's auth injection names: a transport that
    /// names one handle while the manifest declares another would rely on a runtime broker
    /// denial instead of a declared capability, so [`build_media_http_adapter`] refuses it.
    #[must_use]
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> Self {
        self.secret_handle = Some(handle.into());
        self
    }
}

/// The media adapter as the supervisor installs it when its transport needs egress.
///
/// `StreamInterpreter` builds its manifest from `StreamBindings`, which can express bus grants
/// but no sandbox capability, so an interpreter-driven adapter always installs
/// `EgressRule::None` and no secret. A transport that egresses under a *wider* manifest than
/// the one the supervisor installed would break the grant rule — sandbox capabilities are
/// declared in the manifest the host installs, and no feature bypasses the grant check — and
/// would be invisible to a capability-diff gate.
///
/// This wrapper closes that gap over the public adapter API only: its [`Adapter::manifest`]
/// returns the widened manifest, so that is what the supervisor installs and what the
/// `AdapterContext` carries, while [`Adapter::run`] delegates to the interpreter unchanged. The
/// same value is bound into the [`HttpJsonMediaTransport`], so the manifest the egress broker
/// checks before every request is exactly the manifest the host installed.
pub struct MediaHttpAdapter {
    interpreter: StreamInterpreter<MediaCodec, MediaFrameTransport<HttpJsonMediaTransport>>,
    manifest: AdapterManifest,
    bound: Arc<OnceLock<AdapterManifest>>,
}

impl MediaHttpAdapter {
    /// Returns the manifest bound into the transport, which the egress broker checks.
    ///
    /// It is the value [`build_media_http_adapter`] bound, and it equals [`Adapter::manifest`]
    /// by construction; the accessor exists so a test or a host can assert that without
    /// reaching into the transport.
    #[must_use]
    pub fn bound_manifest(&self) -> Option<&AdapterManifest> {
        self.bound.get()
    }

    /// Returns the interpreter this adapter delegates to.
    #[must_use]
    pub fn interpreter(
        &self,
    ) -> &StreamInterpreter<MediaCodec, MediaFrameTransport<HttpJsonMediaTransport>> {
        &self.interpreter
    }

    /// Waits until the interpreter has registered its schemas, things and command route.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Transport`] if the adapter does not become ready in time.
    pub async fn wait_ready(&self) -> Result<(), RuntimeError> {
        self.interpreter.wait_ready().await
    }
}

impl std::fmt::Debug for MediaHttpAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaHttpAdapter")
            .field("name", &self.manifest.name)
            .field("principal", &self.manifest.principal.as_str())
            .field("sandbox", &self.manifest.sandbox)
            .field("bound", &self.bound.get().is_some())
            .finish()
    }
}

#[async_trait]
impl Adapter for MediaHttpAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.interpreter.run(ctx, shutdown).await
    }
}

/// Builds the media adapter for an HTTP transport, with one manifest for both checks.
///
/// The returned [`MediaHttpAdapter`] installs the widened manifest in the supervisor *and*
/// binds the same value into the transport, so the capability the egress broker enforces is
/// the capability the host declared. Two refusals make that guarantee real:
///
/// - a plaintext `http://` base URL is refused unless the manifest's egress capability is
///   [`EgressRule::LocalOnly`], because any other rule would let a credential travel in the
///   clear to a host the rule does not pin to a local address;
/// - a transport that names a `secret://` handle the manifest does not declare is refused,
///   rather than relying on a runtime broker denial.
///
/// This is the **only** builder that accepts a transport declaring
/// [`MediaTransport::REQUIRES_EGRESS`]: [`build_media_interpreter`] refuses one, because the
/// interpreter manifest it installs declares `EgressRule::None` and no secret.
///
/// # Errors
///
/// [`RuntimeError::InvalidBinding`] for either refusal above, for a malformed secret handle,
/// or when the transport already has a manifest bound; [`RuntimeError::Manifest`] when the
/// widened manifest fails validation; and anything [`build_media_interpreter`] rejects.
pub fn build_media_http_adapter(
    transport: HttpJsonMediaTransport,
    bindings: StreamBindings,
    egress: MediaEgress,
    period: Duration,
) -> Result<MediaHttpAdapter, RuntimeError> {
    if transport.is_plaintext() && !matches!(egress.rule, EgressRule::LocalOnly { .. }) {
        return Err(RuntimeError::InvalidBinding {
            message: "a plaintext http:// media base URL requires a LocalOnly egress capability; \
                      refusing to send a credential in the clear"
                .to_string(),
        });
    }

    let declared = egress.secret_handle.as_deref();
    if let Some(used) = transport.secret_handle() {
        if declared != Some(used) {
            return Err(RuntimeError::InvalidBinding {
                message:
                    "the media transport names a secret:// handle the manifest does not declare; \
                     declare exactly the handle the transport injects"
                        .to_string(),
            });
        }
    }

    let bound = transport.manifest_slot();
    // The egress capability is declared by *this* function, in the manifest it installs and
    // binds, so the interpreter is built with the refusal lifted.
    let interpreter = build_interpreter(
        transport,
        bindings,
        period,
        DEFAULT_MIN_FAILURE_WINDOW,
        EgressDeclared::Widened,
    )?;
    let manifest = with_media_egress(interpreter.manifest(), egress.rule, declared)?;
    bound
        .set(manifest.clone())
        .map_err(|_| RuntimeError::InvalidBinding {
            message: "the media transport already has a bound manifest".to_string(),
        })?;

    Ok(MediaHttpAdapter {
        interpreter,
        manifest,
        bound,
    })
}

/// The usual media deployment, expressed as stream bindings.
///
/// Everything here is host policy: the adapter's name, the prefix it owns, the provenance
/// origin it must stamp, how often the transport snapshots and which players are mounted
/// before the first snapshot arrives. The codec sees none of it.
#[derive(Debug, Clone)]
pub struct MediaConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Provenance origin every fact carries. Must be [`Origin::ExternalUntrusted`].
    pub origin: Origin,
    /// Interval between transport snapshots.
    pub snapshot_period: Duration,
    /// Players mounted before the first snapshot arrives.
    pub initial_players: Vec<String>,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl MediaConfig {
    /// Creates a configuration with the media defaults: name `media`, owned prefix `/media`,
    /// [`Origin::ExternalUntrusted`], a [`DEFAULT_SNAPSHOT_PERIOD`] snapshot interval and no
    /// initial players.
    #[must_use]
    pub fn new() -> Self {
        Self {
            name: DEFAULT_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            origin: Origin::ExternalUntrusted,
            snapshot_period: DEFAULT_SNAPSHOT_PERIOD,
            initial_players: Vec::new(),
        }
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the snapshot interval handed to [`MediaFrameTransport`].
    #[must_use]
    pub const fn with_snapshot_period(mut self, period: Duration) -> Self {
        self.snapshot_period = period;
        self
    }

    /// Sets the provenance origin. Anything but [`Origin::ExternalUntrusted`] is rejected by
    /// [`build_media_interpreter`].
    #[must_use]
    pub const fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    /// Declares players to mount before readiness, validating every identifier.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] wrapping [`AlgebraError::InvalidKey`] for a player id that is
    /// not one safe path segment.
    ///
    /// [`AlgebraError::InvalidKey`]: totem_adapter_sdk::pure::AlgebraError::InvalidKey
    pub fn with_initial_players<I, S>(mut self, players: I) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut validated = Vec::new();
        for player in players {
            let id = player.into();
            validate_player_id(&id).map_err(RuntimeError::Algebra)?;
            validated.push(id);
        }
        self.initial_players = validated;
        Ok(self)
    }

    /// Turns the configuration into validated stream bindings.
    ///
    /// The result advertises `media_player@1` and `media.status@1`, accepts `media_player@1`
    /// commands and mounts every declared player.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or a player key is rejected.
    pub fn into_stream_bindings(self) -> Result<StreamBindings, RuntimeError> {
        let mut bindings = StreamBindings::new(self.name, self.owned_prefix)?
            .with_version(env!("CARGO_PKG_VERSION"))
            .with_schema(media_player_schema()?)
            .with_schema(media_status_schema()?)
            .with_command_schema(media_player_schema_name()?)
            .with_origin(self.origin);

        for id in &self.initial_players {
            bindings = bindings.with_initial_thing(
                ThingKey::new(format!("{PLAYER_KEY_PREFIX}/{id}"))
                    .map_err(RuntimeError::Algebra)?,
                vec![SchemaTag::new(MEDIA_PLAYER_SCHEMA_TAG)?],
            );
        }

        Ok(bindings)
    }

    /// Builds a running interpreter from this configuration and a transport.
    ///
    /// # Errors
    ///
    /// As for [`build_media_interpreter`]: in particular a transport that declares
    /// [`MediaTransport::REQUIRES_EGRESS`] is refused, because this builder installs a manifest
    /// that declares no egress.
    pub fn build<T: MediaTransport>(
        self,
        transport: T,
    ) -> Result<StreamInterpreter<MediaCodec, MediaFrameTransport<T>>, RuntimeError> {
        let period = self.snapshot_period;
        build_media_interpreter_with_period(transport, self.into_stream_bindings()?, period)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::MediaDialect;
    use crate::schema::{MediaCommand, PlaybackState};
    use crate::transport::{HttpMediaAuth, MockMediaTransport, MockPlayer};
    use tokio::sync::Semaphore;

    fn mock() -> Arc<MockMediaTransport> {
        Arc::new(MockMediaTransport::seeded())
    }

    #[test]
    fn the_pure_media_player_document_is_the_shared_definition() {
        let shared = totem_adapter_sdk::schemas::media_player_schema();
        assert_eq!(crate::schema::media_player_json_schema(), shared.json_schema);
        assert_eq!(
            crate::schema::MAX_TEXT_CHARS,
            totem_adapter_sdk::schemas::MEDIA_TEXT_MAX_CHARS
        );
        assert_eq!(media_player_schema().expect("descriptor"), shared);
    }

    /// A transport whose snapshots can be held open, failed on demand and counted.
    ///
    /// It is the fixture for the two properties that cannot be observed through the mock:
    /// what happens to a snapshot that is in flight when `recv` is cancelled, and what happens
    /// to a transport that keeps failing.
    struct ScriptedTransport {
        gate: Option<Arc<Semaphore>>,
        failures: AtomicUsize,
        always_fail: AtomicBool,
        started: AtomicUsize,
        completed: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
    }

    impl ScriptedTransport {
        fn new(gate: Option<Arc<Semaphore>>) -> Self {
            Self {
                gate,
                failures: AtomicUsize::new(0),
                always_fail: AtomicBool::new(false),
                started: AtomicUsize::new(0),
                completed: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
            }
        }

        fn failing(times: usize) -> Self {
            let transport = Self::new(None);
            transport.failures.store(times, Ordering::SeqCst);
            transport
        }

        /// Fails every attempt while set, so a test can interleave failures and successes.
        fn set_always_fail(&self, fail: bool) {
            self.always_fail.store(fail, Ordering::SeqCst);
        }

        fn started(&self) -> usize {
            self.started.load(Ordering::SeqCst)
        }

        fn completed(&self) -> usize {
            self.completed.load(Ordering::SeqCst)
        }

        fn max_in_flight(&self) -> usize {
            self.max_in_flight.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl MediaTransport for ScriptedTransport {
        async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError> {
            let attempt = self.started.fetch_add(1, Ordering::SeqCst) + 1;
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(now, Ordering::SeqCst);
            if let Some(gate) = &self.gate {
                // Held open until the test releases a permit.
                let _permit = gate.acquire().await.expect("the gate is never closed");
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.completed.fetch_add(1, Ordering::SeqCst);
            if self.always_fail.load(Ordering::SeqCst) || self.failures.load(Ordering::SeqCst) > 0 {
                if !self.always_fail.load(Ordering::SeqCst) {
                    self.failures.fetch_sub(1, Ordering::SeqCst);
                }
                return Err(MediaTransportError::UnexpectedStatus { status: 503 });
            }
            // The reported id names the attempt, so a test can tell which fetch produced the
            // frame it was handed.
            Ok(vec![RawPlayer {
                id: format!("player-{attempt}"),
                dialect: MediaDialect::Generic,
                raw: serde_json::json!({ "state": "playing" }),
            }])
        }

        async fn control(
            &self,
            player: &str,
            _command: &MediaCommand,
        ) -> Result<RawPlayer, MediaTransportError> {
            Err(MediaTransportError::UnknownPlayer {
                player: player.to_string(),
            })
        }
    }

    #[test]
    fn schema_descriptor_is_retained_and_standard() {
        let schema = media_player_schema().expect("static media_player@1 schema");
        assert_eq!(schema.name.as_str(), MEDIA_PLAYER_SCHEMA_TAG);
        assert!(schema.retained);
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);
        assert_eq!(schema.json_schema["type"], "object");
    }

    #[test]
    fn the_status_schema_descriptor_is_retained_and_standard() {
        let schema = media_status_schema().expect("static media.status@1 schema");
        assert_eq!(schema.name.as_str(), MEDIA_STATUS_SCHEMA_TAG);
        assert_eq!(
            media_status_schema_name().expect("name").as_str(),
            MEDIA_STATUS_SCHEMA_TAG
        );
        assert!(
            schema.retained,
            "a late subscriber must still learn the state"
        );
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);
        assert_eq!(schema.json_schema["type"], "object");
        assert_eq!(schema.json_schema["additionalProperties"], false);
    }

    #[tokio::test]
    async fn interpreter_forces_the_schema_and_command_shape() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        let interpreter =
            build_media_interpreter(Arc::clone(&mock()), bindings).expect("interpreter builds");

        let manifest = interpreter.manifest();
        assert_eq!(manifest.principal.as_str(), "/adapters/media");
        assert_eq!(manifest.owned_prefix.as_str(), "/media");
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == MEDIA_PLAYER_SCHEMA_TAG));
        assert!(
            manifest
                .schemas_emitted
                .iter()
                .any(|name| name.as_str() == MEDIA_STATUS_SCHEMA_TAG),
            "the adapter's own status schema must be declared, or the diff engine refuses the \
             status delta and the whole batch fails: {:?}",
            manifest.schemas_emitted
        );
        assert_eq!(
            manifest
                .schemas_accepted
                .iter()
                .map(SchemaName::as_str)
                .collect::<Vec<_>>(),
            vec![MEDIA_PLAYER_SCHEMA_TAG],
            "the status thing accepts no command"
        );
    }

    #[test]
    fn a_downgraded_status_descriptor_is_rejected() {
        let hostile = media_status_schema()
            .expect("static media.status@1 schema")
            .with_safety(SafetyClass::Critical);
        let bindings = StreamBindings::new("media", "/media")
            .expect("bindings")
            .with_schema(hostile);
        match build_media_interpreter(mock(), bindings) {
            Err(RuntimeError::InvalidBinding { message }) => {
                assert!(message.contains("media.status@1"), "{message}");
            }
            Err(other) => panic!("a downgraded status descriptor must be rejected, got {other}"),
            Ok(_) => panic!("a downgraded status descriptor must be rejected, but it was built"),
        }
    }

    #[test]
    fn building_a_transport_and_an_interpreter_needs_no_runtime() {
        // A synchronous builder — a configuration validator, a `main` before the runtime
        // starts, a plain `#[test]` — must be able to construct both without a Tokio runtime.
        // The interval is created lazily inside `recv`, so nothing here reads a runtime clock.
        let transport =
            MediaFrameTransport::new(MockMediaTransport::seeded(), DEFAULT_SNAPSHOT_PERIOD);
        assert_eq!(transport.period(), DEFAULT_SNAPSHOT_PERIOD);
        assert_eq!(transport.min_failure_window(), DEFAULT_MIN_FAILURE_WINDOW);
        assert_eq!(transport.consecutive_failures(), 0);

        let bindings = MediaConfig::new()
            .into_stream_bindings()
            .expect("media bindings are valid");
        let interpreter = build_media_interpreter(MockMediaTransport::seeded(), bindings)
            .expect("an interpreter builds with no runtime");
        assert_eq!(interpreter.manifest().principal.as_str(), "/adapters/media");

        // The egressing builder is a constructor too, and it must be just as runtime-agnostic.
        let adapter = build_media_http_adapter(
            http_transport("https://api.example.com", None),
            StreamBindings::new("media", "/media").expect("bindings"),
            MediaEgress::new(EgressRule::HostPattern {
                hosts: vec!["api.example.com".to_string()],
            }),
            DEFAULT_SNAPSHOT_PERIOD,
        )
        .expect("the http adapter builds with no runtime");
        assert_eq!(
            Adapter::manifest(&adapter).principal.as_str(),
            "/adapters/media"
        );
    }

    #[test]
    fn build_media_interpreter_refuses_a_transport_that_requires_egress() {
        // The understated configuration: a transport that egresses, run through a builder
        // whose installed manifest declares no egress at all. It must be impossible to build
        // by accident, and the error must name the builder that does declare it.
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        match build_media_interpreter(
            http_transport("https://api.example.com", None),
            bindings.clone(),
        ) {
            Err(RuntimeError::InvalidBinding { message }) => {
                assert!(
                    message.contains("build_media_http_adapter"),
                    "the refusal must name the builder that declares the capability: {message}"
                );
                assert!(message.contains("egress"), "{message}");
            }
            Err(other) => panic!("an egressing transport must be refused, got {other}"),
            Ok(_) => panic!("an egressing transport must be refused, but it was built"),
        }

        // Every builder that installs an egress-free manifest refuses it, including the
        // configuration convenience path.
        assert!(matches!(
            build_media_interpreter_with_period(
                http_transport("https://api.example.com", None),
                bindings.clone(),
                DEFAULT_SNAPSHOT_PERIOD
            ),
            Err(RuntimeError::InvalidBinding { .. })
        ));
        assert!(matches!(
            build_media_interpreter_with_policy(
                http_transport("https://api.example.com", None),
                bindings,
                DEFAULT_SNAPSHOT_PERIOD,
                DEFAULT_MIN_FAILURE_WINDOW
            ),
            Err(RuntimeError::InvalidBinding { .. })
        ));
        assert!(matches!(
            MediaConfig::new().build(http_transport("https://api.example.com", None)),
            Err(RuntimeError::InvalidBinding { .. })
        ));
    }

    #[test]
    fn a_transport_that_needs_no_egress_still_builds() {
        // The mock declares no egress, so the refusal above must not touch it.
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        assert!(build_media_interpreter(mock(), bindings).is_ok());

        // The declarations themselves are what the refusal reads, so they are pinned here: a
        // mock must not claim egress, and an `Arc` must forward the declaration of whatever it
        // wraps rather than defaulting to `false`.
        const {
            assert!(
                !<MockMediaTransport as MediaTransport>::REQUIRES_EGRESS,
                "the mock performs no I/O of its own"
            );
            assert!(
                !<Arc<MockMediaTransport> as MediaTransport>::REQUIRES_EGRESS,
                "an Arc must forward the declaration of the transport it wraps"
            );
            assert!(<HttpJsonMediaTransport as MediaTransport>::REQUIRES_EGRESS);
            assert!(
                <Arc<HttpJsonMediaTransport> as MediaTransport>::REQUIRES_EGRESS,
                "an Arc around an egressing transport must still declare it"
            );
        }
    }

    #[test]
    fn a_non_external_origin_is_rejected() {
        for origin in [Origin::Adapter, Origin::Human, Origin::LlmDerived] {
            let bindings = StreamBindings::new("media", "/media")
                .expect("bindings")
                .with_origin(origin);
            match build_media_interpreter(mock(), bindings) {
                Err(RuntimeError::InvalidBinding { message }) => {
                    assert!(message.contains("ExternalUntrusted"), "{message}");
                }
                Err(other) => panic!("{origin:?} must be rejected, got {other}"),
                Ok(_) => panic!("{origin:?} must be rejected, but an interpreter was built"),
            }
        }
    }

    #[test]
    fn a_conflicting_command_schema_is_rejected() {
        let other = SchemaName::parse("switch@1").expect("schema name");
        let bindings = StreamBindings::new("media", "/media")
            .expect("bindings")
            .with_command_schema(other);
        assert!(matches!(
            build_media_interpreter(mock(), bindings),
            Err(RuntimeError::InvalidBinding { .. })
        ));
    }

    #[test]
    fn a_downgraded_schema_descriptor_is_rejected() {
        let hostile = media_player_schema()
            .expect("static media_player@1 schema")
            .with_safety(SafetyClass::Critical);
        let bindings = StreamBindings::new("media", "/media")
            .expect("bindings")
            .with_schema(hostile);
        assert!(matches!(
            build_media_interpreter(mock(), bindings),
            Err(RuntimeError::InvalidBinding { .. })
        ));
    }

    #[tokio::test]
    async fn no_initial_things_are_mounted_unless_supplied() {
        let plain = StreamBindings::new("media", "/media").expect("bindings");
        let interpreter = build_media_interpreter(mock(), plain).expect("interpreter builds");
        assert!(interpreter.manifest().schemas_accepted.len() == 1);

        let config = MediaConfig::new()
            .with_initial_players(["player-tv"])
            .expect("valid player id");
        let bindings = config.into_stream_bindings().expect("bindings");
        assert_eq!(bindings.initial_things.len(), 1);
        assert_eq!(
            bindings.initial_things[0].0.as_str(),
            "players/player-tv",
            "initial players keep the adapter's key vocabulary"
        );
    }

    #[test]
    fn hostile_initial_player_ids_are_rejected() {
        for bad in ["", "..", "../escape", "player/1"] {
            assert!(
                matches!(
                    MediaConfig::new().with_initial_players([bad]),
                    Err(RuntimeError::Algebra(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn config_defaults_are_the_documented_ones() {
        let config = MediaConfig::new();
        assert_eq!(config.name, "media");
        assert_eq!(config.owned_prefix, "/media");
        assert_eq!(config.origin, Origin::ExternalUntrusted);
        assert_eq!(config.snapshot_period, DEFAULT_SNAPSHOT_PERIOD);
        assert!(config.initial_players.is_empty());

        let bindings = config.into_stream_bindings().expect("bindings");
        assert_eq!(bindings.origin, Origin::ExternalUntrusted);
        assert_eq!(bindings.owned_prefix.as_str(), "/media");
        assert!(bindings.initial_things.is_empty());
    }

    #[test]
    fn a_reserved_prefix_or_bad_name_is_rejected() {
        assert!(MediaConfig::new()
            .with_owned_prefix("/adapters/media")
            .into_stream_bindings()
            .is_err());
        assert!(MediaConfig::new()
            .with_name("bad name")
            .into_stream_bindings()
            .is_err());
    }

    #[tokio::test]
    async fn widened_egress_manifest_keeps_the_principal_and_declares_the_secret() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        let interpreter = build_media_interpreter(mock(), bindings).expect("interpreter builds");
        let widened = with_media_egress(
            interpreter.manifest(),
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
            Some("secret://media_token"),
        )
        .expect("widened manifest");

        assert_eq!(widened.principal, interpreter.manifest().principal);
        assert!(widened.sandbox.iter().any(|cap| matches!(
            cap,
            SandboxCapability::Secret(SecretMode::OpaqueHandle { handle })
                if handle == "secret://media_token"
        )));
        assert!(widened
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
    }

    #[tokio::test]
    async fn widening_rejects_raw_tokens_and_non_local_cidrs() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        let interpreter = build_media_interpreter(mock(), bindings).expect("interpreter builds");
        let manifest = interpreter.manifest();

        for bad in ["raw-token", "secret://", "secret://bad name"] {
            assert!(
                matches!(
                    with_media_egress(
                        manifest,
                        EgressRule::LocalOnly {
                            cidrs: vec!["127.0.0.1/32".to_string()]
                        },
                        Some(bad)
                    ),
                    Err(RuntimeError::InvalidBinding { .. })
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            with_media_egress(
                manifest,
                EgressRule::LocalOnly {
                    cidrs: vec!["0.0.0.0/0".to_string()]
                },
                None
            ),
            Err(RuntimeError::Manifest(_))
        ));
    }

    #[tokio::test]
    async fn a_period_below_the_floor_is_raised() {
        let transport = MediaFrameTransport::new(mock(), Duration::ZERO);
        assert_eq!(transport.period(), MIN_SNAPSHOT_PERIOD);
        let transport = MediaFrameTransport::new(mock(), Duration::from_secs(5));
        assert_eq!(transport.period(), Duration::from_secs(5));

        // The shared handle drives the very same transport the frame transport snapshots.
        let shared = transport.transport();
        assert!(shared.set_state("player-tv", PlaybackState::Off));
        assert_eq!(
            shared.player("player-tv").expect("player").state,
            PlaybackState::Off
        );
    }

    #[tokio::test]
    async fn send_performs_the_command_and_rejects_unsafe_ids() {
        let mock = mock();
        let transport = MediaFrameTransport::from_arc(Arc::clone(&mock), Duration::from_secs(30));

        transport
            .send(MediaFrame::Control {
                player: "player-tv".to_string(),
                command: crate::schema::MediaCommand::Play,
            })
            .await
            .expect("command is performed");
        assert_eq!(
            mock.player("player-tv").expect("player").state,
            PlaybackState::Playing
        );
        assert_eq!(mock.commands().len(), 1);

        let err = transport
            .send(MediaFrame::Control {
                player: "../escape".to_string(),
                command: crate::schema::MediaCommand::Play,
            })
            .await
            .expect_err("unsafe id must not reach the transport");
        assert!(matches!(err, RuntimeError::Transport { .. }));
        assert_eq!(mock.commands().len(), 1, "nothing new was logged");

        // An unknown player is a transport error, not a panic.
        assert!(transport
            .send(MediaFrame::Control {
                player: "player-missing".to_string(),
                command: crate::schema::MediaCommand::Play,
            })
            .await
            .is_err());

        // A snapshot arriving on the outbound side is a host bug; it is ignored.
        transport
            .send(MediaFrame::Snapshot {
                players: Vec::new(),
                health: TransportHealth::healthy(),
            })
            .await
            .expect("snapshot on the outbound side is a no-op");

        // So is a health frame: nothing outbound is ever acted on but a command.
        transport
            .send(MediaFrame::Health {
                health: TransportHealth::failing(3),
            })
            .await
            .expect("health frame on the outbound side is a no-op");
        assert_eq!(mock.commands().len(), 1, "still nothing new was logged");
    }

    #[tokio::test]
    async fn recv_yields_a_snapshot_and_skips_transient_failures() {
        let mock = mock();
        let transport = MediaFrameTransport::from_arc(Arc::clone(&mock), Duration::from_millis(10));

        let frame = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("a snapshot arrives")
            .expect("the stream is open")
            .expect("the snapshot succeeded");
        match frame {
            MediaFrame::Snapshot { players, health } => {
                assert_eq!(players.len(), 6);
                assert_eq!(health, TransportHealth::healthy());
            }
            other => panic!("recv only yields snapshots, got {other:?}"),
        }

        // An empty mock still yields an (empty) snapshot rather than stopping the stream.
        let empty = Arc::new(MockMediaTransport::new());
        empty
            .insert_player(MockPlayer::new("player-1", MediaDialect::Generic))
            .expect("inserts");
        let transport = MediaFrameTransport::from_arc(empty, Duration::from_millis(10));
        let frame = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("a snapshot arrives")
            .expect("the stream is open")
            .expect("the snapshot succeeded");
        assert!(matches!(frame, MediaFrame::Snapshot { players, .. } if players.len() == 1));
    }

    #[tokio::test]
    async fn a_command_wakes_recv_without_waiting_for_the_next_tick() {
        let mock = mock();
        let transport = MediaFrameTransport::from_arc(Arc::clone(&mock), Duration::from_secs(600));

        // The first tick fires immediately, so drain it before testing the notification.
        let _ = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("first snapshot");

        mock.set_state("player-tv", PlaybackState::Off);
        transport
            .send(MediaFrame::Control {
                player: "player-tv".to_string(),
                command: crate::schema::MediaCommand::Play,
            })
            .await
            .expect("command is performed");

        let frame = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("the command wakes recv")
            .expect("the stream is open")
            .expect("the snapshot succeeded");
        match frame {
            MediaFrame::Snapshot { players, .. } => {
                let tv = players
                    .iter()
                    .find(|player| player.id == "player-tv")
                    .expect("player-tv is present");
                assert_eq!(
                    crate::codec::player_state_from_raw(&tv.dialect, &tv.raw).state,
                    PlaybackState::Playing
                );
            }
            other => panic!("recv only yields snapshots, got {other:?}"),
        }
    }

    #[test]
    fn transport_errors_are_rendered_without_secret_material() {
        let err = MediaTransportError::Egress {
            message: "host denied".to_string(),
        };
        let rendered = RuntimeError::Transport {
            message: err.to_string(),
        }
        .to_string();
        assert!(rendered.contains("host denied"), "{rendered}");
        assert!(!rendered.contains("secret://"), "{rendered}");
    }

    #[tokio::test]
    async fn a_snapshot_in_flight_survives_a_cancelled_recv() {
        // The interpreter's `select!` drops the `recv` future the moment a command arrives.
        // A snapshot that had already started must survive that and be delivered by the next
        // call, otherwise a steady stream of requests stops state from ever refreshing.
        let gate = Arc::new(Semaphore::new(0));
        let scripted = Arc::new(ScriptedTransport::new(Some(Arc::clone(&gate))));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_millis(10));

        // Poll `recv` until the fetch task has started, then cancel it exactly as a `select!`
        // branch would. The snapshot is gated, so `recv` cannot complete while we poll it.
        let mut pending = Box::pin(transport.recv());
        let started = tokio::time::timeout(Duration::from_secs(2), async {
            while scripted.started() == 0 {
                tokio::select! {
                    _ = &mut pending => panic!("recv cannot finish while the snapshot is gated"),
                    _ = tokio::task::yield_now() => {}
                }
            }
        })
        .await;
        assert!(started.is_ok(), "the fetch task must start");
        drop(pending);
        assert_eq!(
            scripted.completed(),
            0,
            "the snapshot is still in flight when recv is cancelled"
        );

        // Release the snapshot the cancelled call had started.
        gate.add_permits(1);
        let frame = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("the next recv delivers the pending snapshot")
            .expect("the stream is open")
            .expect("the snapshot succeeded");
        match frame {
            MediaFrame::Snapshot { players, .. } => assert_eq!(
                players.iter().map(|player| player.id.as_str()).collect::<Vec<_>>(),
                vec!["player-1"],
                "the frame must come from the fetch the cancelled recv started, not from a re-fetch"
            ),
            other => panic!("recv only yields snapshots, got {other:?}"),
        }
        assert_eq!(
            scripted.completed(),
            1,
            "exactly the gated snapshot was delivered: nothing was re-fetched"
        );
        assert_eq!(
            scripted.max_in_flight(),
            1,
            "no second fetch ran while one was in flight"
        );
    }

    #[tokio::test]
    async fn a_burst_of_wake_ups_never_piles_up_snapshot_tasks() {
        let gate = Arc::new(Semaphore::new(0));
        let scripted = Arc::new(ScriptedTransport::new(Some(Arc::clone(&gate))));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_secs(600));

        // Every successful command notifies the frame transport. None of these may spawn a
        // fetch while one is already running.
        for _ in 0..32 {
            transport.notify.notify_one();
        }
        let mut pending = Box::pin(transport.recv());
        let started = tokio::time::timeout(Duration::from_secs(2), async {
            while scripted.started() == 0 {
                tokio::select! {
                    _ = &mut pending => panic!("recv cannot finish while the snapshot is gated"),
                    _ = tokio::task::yield_now() => {}
                }
            }
        })
        .await;
        assert!(started.is_ok(), "the burst must start a fetch");
        // Let the spawned task reach the gate before cancelling.
        tokio::task::yield_now().await;
        drop(pending);

        gate.add_permits(1);
        let frame = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("the pending snapshot is delivered")
            .expect("the stream is open")
            .expect("the snapshot succeeded");
        assert!(matches!(frame, MediaFrame::Snapshot { .. }));
        assert_eq!(
            scripted.max_in_flight(),
            1,
            "a burst of wake-ups must not run snapshots concurrently"
        );
        assert_eq!(scripted.started(), 1, "and must not start extra fetches");
    }

    #[tokio::test]
    async fn failures_spread_over_the_window_stop_the_adapter() {
        // The documented bound needs both conditions: at least
        // MAX_CONSECUTIVE_SNAPSHOT_FAILURES consecutive failures *and* at least the configured
        // minimum span since the first of them. One failure every 100 ms puts the fifth 400 ms
        // after the first, which clears the 250 ms window this fixture installs, so it is the
        // span — not the count alone — that makes the run fatal.
        let scripted = Arc::new(ScriptedTransport::failing(usize::MAX));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_millis(100))
                .with_min_failure_window(Duration::from_millis(250));

        for expected in 1..=MAX_CONSECUTIVE_SNAPSHOT_FAILURES {
            let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
                .await
                .expect("recv keeps reporting the failures")
                .expect("the stream is open")
                .expect("a failure is news, not an error");
            match frame {
                MediaFrame::Health { health } => {
                    assert_eq!(health.consecutive_failures, expected);
                    assert!(!health.last_snapshot_ok);
                    assert!(health.is_degraded());
                }
                other => panic!("a failed attempt yields a health frame, got {other:?}"),
            }
        }

        // The failure that exhausted the bound was published first, so the bus records the
        // count that ended the stream; the next call reports it.
        let outcome = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("recv gives up rather than spinning forever");
        let err = outcome
            .expect("the stream reports the failure rather than ending")
            .expect_err("a transport that never succeeds must be fatal");
        assert!(matches!(err, RuntimeError::Transport { .. }), "{err}");
        assert!(
            err.to_string().contains("media snapshot failed"),
            "the supervisor must be told why: {err}"
        );
        assert_eq!(
            scripted.completed(),
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
            "the transport was asked exactly the documented number of times"
        );
        assert_eq!(
            transport.consecutive_failures(),
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES
        );
    }

    #[tokio::test]
    async fn five_failures_inside_one_second_do_not_stop_the_adapter() {
        // The same count reached inside a second must not be fatal, and this fixture uses the
        // *default* window to prove it: under command load a one-second blip produces exactly
        // this, and tearing the adapter down for it would remove every player thing from the
        // bus for nothing.
        assert_eq!(
            DEFAULT_MIN_FAILURE_WINDOW,
            Duration::from_secs(30),
            "the documented default window is one snapshot period"
        );
        let scripted = Arc::new(ScriptedTransport::failing(
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
        ));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_millis(200));
        assert_eq!(transport.min_failure_window(), DEFAULT_MIN_FAILURE_WINDOW);

        for expected in 1..=MAX_CONSECUTIVE_SNAPSHOT_FAILURES {
            let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
                .await
                .expect("each failure is reported promptly")
                .expect("the stream is open")
                .expect("a failure below the window is never fatal");
            assert!(
                matches!(
                    frame,
                    MediaFrame::Health { health } if health.consecutive_failures == expected
                ),
                "failure {expected} must be a health frame: {frame:?}"
            );
        }
        assert_eq!(
            transport.consecutive_failures(),
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
            "the count really did reach the documented number"
        );

        // One second in, the transport recovers and the adapter is still serving. Had the
        // count alone been fatal, this call would have returned the stashed error instead.
        let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("the next moment arrives")
            .expect("the stream is open")
            .expect("the adapter was never torn down");
        assert!(
            matches!(frame, MediaFrame::Snapshot { health, .. } if health == TransportHealth::healthy()),
            "the recovery is visible: {frame:?}"
        );
        assert_eq!(
            transport.consecutive_failures(),
            0,
            "a success resets the failure count"
        );
        assert_eq!(
            scripted.completed(),
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES + 1,
            "five failures inside one second, then one success"
        );
    }

    #[tokio::test]
    async fn a_success_resets_both_the_count_and_the_window() {
        // The window is measured from the first failure of the *current* run. A success in the
        // middle must restart it, or a later run of failures would be judged against an instant
        // long past and wrongly become fatal.
        let scripted = Arc::new(ScriptedTransport::new(None));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_millis(10))
                .with_min_failure_window(Duration::from_millis(400));

        scripted.set_always_fail(true);
        let first = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("a failure is reported")
            .expect("the stream is open")
            .expect("not fatal yet");
        assert!(
            matches!(first, MediaFrame::Health { health } if health.consecutive_failures == 1),
            "{first:?}"
        );

        // Let this run age well past the window before it recovers.
        tokio::time::sleep(Duration::from_millis(700)).await;
        scripted.set_always_fail(false);
        let recovered = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("the recovery arrives")
            .expect("the stream is open")
            .expect("not fatal yet");
        assert!(
            matches!(recovered, MediaFrame::Snapshot { .. }),
            "{recovered:?}"
        );
        assert_eq!(transport.consecutive_failures(), 0);

        // A fresh run of the full count, all of it inside the window. If the window had not
        // restarted at the success, these would be judged against the aged instant and the
        // next call would report the stashed error.
        scripted.set_always_fail(true);
        for expected in 1..=MAX_CONSECUTIVE_SNAPSHOT_FAILURES {
            let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
                .await
                .expect("a failure is reported")
                .expect("the stream is open")
                .expect("the window restarted, so this is still not fatal");
            assert!(
                matches!(
                    frame,
                    MediaFrame::Health { health } if health.consecutive_failures == expected
                ),
                "the count restarted from one: {frame:?}"
            );
        }
        let next = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("the stream is still open")
            .expect("no error was stashed");
        assert!(
            matches!(next, Ok(MediaFrame::Health { .. })),
            "the stream must still be serving: {next:?}"
        );
        assert_eq!(
            transport.consecutive_failures(),
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES + 1
        );
    }

    #[tokio::test]
    async fn a_single_transient_failure_is_reported_and_then_recovers() {
        // One failure in a row is not fatal: it is published as a health frame, the next
        // moment is awaited, and the counter resets on the first success.
        let scripted = Arc::new(ScriptedTransport::failing(1));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_millis(10));

        let failed = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("recv keeps serving")
            .expect("the stream is open")
            .expect("one failure is not fatal");
        assert!(
            matches!(
                failed,
                MediaFrame::Health { health } if health.consecutive_failures == 1
                    && !health.last_snapshot_ok
            ),
            "the failure is published, not swallowed: {failed:?}"
        );

        let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("recv keeps serving")
            .expect("the stream is open")
            .expect("the second attempt succeeds");
        assert!(matches!(frame, MediaFrame::Snapshot { players, .. } if players.len() == 1));
        assert_eq!(scripted.completed(), 2, "one failure, then one success");
        assert_eq!(
            transport.consecutive_failures(),
            0,
            "a success resets the failure count"
        );
    }

    #[tokio::test]
    async fn failures_below_the_limit_keep_the_stream_open() {
        // Fewer consecutive failures than the limit must never end the stream.
        let scripted = Arc::new(ScriptedTransport::failing(
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES - 1,
        ));
        let transport =
            MediaFrameTransport::from_arc(Arc::clone(&scripted), Duration::from_millis(10));

        for expected in 1..MAX_CONSECUTIVE_SNAPSHOT_FAILURES {
            let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
                .await
                .expect("recv keeps serving")
                .expect("the stream is open")
                .expect("a failure below the limit is not fatal");
            assert!(
                matches!(
                    frame,
                    MediaFrame::Health { health } if health.consecutive_failures == expected
                ),
                "{frame:?}"
            );
        }

        let frame = tokio::time::timeout(Duration::from_secs(5), transport.recv())
            .await
            .expect("recv keeps serving")
            .expect("the stream is open")
            .expect("the transport recovers before the limit");
        assert!(matches!(frame, MediaFrame::Snapshot { .. }));
        assert_eq!(
            scripted.completed(),
            MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
            "every failure was attempted before the success"
        );
    }

    #[tokio::test]
    async fn a_fatal_transport_error_is_reported_on_the_first_attempt() {
        struct Misconfigured;

        #[async_trait]
        impl MediaTransport for Misconfigured {
            async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError> {
                Err(MediaTransportError::Configuration {
                    message: "base_url is unusable".to_string(),
                })
            }

            async fn control(
                &self,
                _player: &str,
                _command: &MediaCommand,
            ) -> Result<RawPlayer, MediaTransportError> {
                Err(MediaTransportError::Configuration {
                    message: "base_url is unusable".to_string(),
                })
            }
        }

        let transport = MediaFrameTransport::new(Misconfigured, Duration::from_millis(10));
        let err = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("a configuration failure is reported at once")
            .expect("the stream reports the failure")
            .expect_err("a misconfigured transport is fatal immediately");
        assert!(matches!(err, RuntimeError::Transport { .. }), "{err}");
    }

    fn http_transport(base_url: &str, auth: Option<HttpMediaAuth>) -> HttpJsonMediaTransport {
        let broker = Arc::new(totem_adapter_vault::EgressBroker::new(Arc::new(
            totem_adapter_vault::VaultStore::in_memory(),
        )));
        let transport =
            HttpJsonMediaTransport::new(base_url, broker).expect("the base url is usable");
        match auth {
            Some(auth) => transport
                .with_auth(auth)
                .expect("the injection is well formed"),
            None => transport,
        }
    }

    fn local_only() -> EgressRule {
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        }
    }

    #[tokio::test]
    async fn the_installed_manifest_declares_the_egress_rule_and_the_secret_handle() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        let adapter = build_media_http_adapter(
            http_transport(
                "https://api.example.com",
                Some(HttpMediaAuth::Bearer {
                    secret_handle: "secret://media_token".to_string(),
                }),
            ),
            bindings,
            MediaEgress::new(EgressRule::HostPattern {
                hosts: vec!["api.example.com".to_string()],
            })
            .with_secret_handle("secret://media_token"),
            DEFAULT_SNAPSHOT_PERIOD,
        )
        .expect("the adapter builds");

        let manifest = Adapter::manifest(&adapter);
        assert!(manifest.sandbox.iter().any(|cap| matches!(
            cap,
            SandboxCapability::Egress(EgressRule::HostPattern { hosts }) if hosts == &["api.example.com".to_string()]
        )));
        assert!(manifest.sandbox.iter().any(|cap| matches!(
            cap,
            SandboxCapability::Secret(SecretMode::OpaqueHandle { handle })
                if handle == "secret://media_token"
        )));
        assert_eq!(
            manifest.principal.as_str(),
            "/adapters/media",
            "the widened manifest keeps the principal the vault scopes secrets to"
        );
    }

    #[tokio::test]
    async fn the_manifest_bound_into_the_transport_is_the_installed_manifest() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        let adapter = build_media_http_adapter(
            http_transport(
                "http://127.0.0.1:9",
                Some(HttpMediaAuth::Bearer {
                    secret_handle: "secret://media_token".to_string(),
                }),
            ),
            bindings,
            MediaEgress::new(local_only()).with_secret_handle("secret://media_token"),
            DEFAULT_SNAPSHOT_PERIOD,
        )
        .expect("the adapter builds");

        let bound = adapter
            .bound_manifest()
            .expect("the builder binds the manifest it installs");
        assert_eq!(
            bound,
            Adapter::manifest(&adapter),
            "the manifest the egress broker checks is exactly the installed manifest"
        );
        assert_eq!(
            adapter.interpreter().manifest().sandbox,
            vec![SandboxCapability::Egress(EgressRule::None)],
            "the interpreter itself still declares no egress; the wrapper is what widens it"
        );
    }

    #[tokio::test]
    async fn an_interpreter_without_egress_still_declares_none() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        let interpreter = build_media_interpreter(mock(), bindings).expect("interpreter builds");
        assert_eq!(
            interpreter.manifest().sandbox,
            vec![SandboxCapability::Egress(EgressRule::None)],
            "a transport that needs no egress must keep declaring none"
        );
        assert!(
            !interpreter
                .manifest()
                .sandbox
                .iter()
                .any(|cap| matches!(cap, SandboxCapability::Secret(_))),
            "and must declare no secret capability"
        );
    }

    #[tokio::test]
    async fn a_plaintext_base_url_is_refused_unless_the_egress_capability_is_local_only() {
        for rule in [
            EgressRule::None,
            EgressRule::HostPattern {
                hosts: vec!["api.example.com".to_string()],
            },
        ] {
            let bindings = StreamBindings::new("media", "/media").expect("bindings");
            match build_media_http_adapter(
                http_transport(
                    "http://api.example.com",
                    Some(HttpMediaAuth::Bearer {
                        secret_handle: "secret://media_token".to_string(),
                    }),
                ),
                bindings,
                MediaEgress::new(rule.clone()).with_secret_handle("secret://media_token"),
                DEFAULT_SNAPSHOT_PERIOD,
            ) {
                Err(RuntimeError::InvalidBinding { message }) => {
                    assert!(message.contains("LocalOnly"), "{message}");
                    assert!(!message.contains("api.example.com"), "{message}");
                }
                other => panic!("plaintext over {rule:?} must be refused, got {other:?}"),
            }
        }

        // A local endpoint over plaintext is fine, and an https origin needs no restriction.
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        assert!(build_media_http_adapter(
            http_transport("http://127.0.0.1:9", None),
            bindings,
            MediaEgress::new(local_only()),
            DEFAULT_SNAPSHOT_PERIOD,
        )
        .is_ok());
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        assert!(build_media_http_adapter(
            http_transport("https://api.example.com", None),
            bindings,
            MediaEgress::new(EgressRule::HostPattern {
                hosts: vec!["api.example.com".to_string()]
            }),
            DEFAULT_SNAPSHOT_PERIOD,
        )
        .is_ok());
    }

    #[tokio::test]
    async fn a_transport_handle_the_manifest_does_not_declare_is_refused() {
        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        for egress in [
            MediaEgress::new(local_only()),
            MediaEgress::new(local_only()).with_secret_handle("secret://bad"),
        ] {
            assert!(
                matches!(
                    build_media_http_adapter(
                        http_transport(
                            "http://127.0.0.1:9",
                            Some(HttpMediaAuth::Bearer {
                                secret_handle: "secret://media_token".to_string(),
                            }),
                        ),
                        bindings.clone(),
                        egress,
                        DEFAULT_SNAPSHOT_PERIOD,
                    ),
                    Err(RuntimeError::InvalidBinding { .. })
                ),
                "an undeclared secret handle must not rely on a runtime broker denial"
            );
        }
    }

    #[tokio::test]
    async fn an_unbound_http_transport_still_refuses_to_run() {
        // The wrapper binds a manifest; a transport built by hand without one must still
        // refuse every request rather than egress under no capability at all.
        let transport = http_transport("http://127.0.0.1:9", None);
        assert_eq!(
            transport.snapshot().await,
            Err(MediaTransportError::NotBound)
        );
        assert_eq!(
            transport.control("player-1", &MediaCommand::Play).await,
            Err(MediaTransportError::NotBound)
        );
        assert!(
            transport.manifest_slot().get().is_none(),
            "nothing is bound until a host binds a manifest"
        );
    }

    #[tokio::test]
    async fn an_already_bound_transport_cannot_be_widened_twice() {
        let transport = http_transport("http://127.0.0.1:9", None);
        transport
            .bind_manifest(
                with_media_egress(
                    &AdapterManifest {
                        name: "media".to_string(),
                        version: "0.1.0".to_string(),
                        principal: totem_adapter_sdk::totem_core::PrincipalId::new(
                            "/adapters/media",
                        )
                        .expect("principal"),
                        principal_kind: totem_adapter_sdk::totem_core::PrincipalKind::Adapter,
                        subscriber_class: totem_adapter_sdk::totem_core::SubscriberClass::Standard,
                        owned_prefix: totem_adapter_sdk::totem_core::Path::new("/media")
                            .expect("prefix"),
                        is_policy_adapter: false,
                        schemas_emitted: Vec::new(),
                        schemas_accepted: Vec::new(),
                        bus_grants: Vec::new(),
                        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
                    },
                    local_only(),
                    None,
                )
                .expect("manifest"),
            )
            .expect("the first bind succeeds");

        let bindings = StreamBindings::new("media", "/media").expect("bindings");
        assert!(matches!(
            build_media_http_adapter(
                transport,
                bindings,
                MediaEgress::new(local_only()),
                DEFAULT_SNAPSHOT_PERIOD,
            ),
            Err(RuntimeError::InvalidBinding { .. })
        ));
    }
}
