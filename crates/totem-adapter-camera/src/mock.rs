//! A deterministic, in-memory [`CameraBackend`] for tests and for the adapter's own
//! integration tests.
//!
//! # Why this module exists
//!
//! Every camera dialect is hidden behind [`CameraBackend`], so the adapter's poll loop, event
//! emission, stream-offer minting and PTZ request handling can be exercised end to end without
//! a camera, a network or a clock: [`MockCameraBackend`] answers from memory, in insertion
//! order, with no randomness and no I/O.
//!
//! # Determinism
//!
//! - [`MockCameraBackend::name`] is always `"mock"`.
//! - [`CameraBackend::probe`] always reports the same capabilities unless a probe failure was
//!   configured with [`MockCameraBackend::with_probe_failure`] or
//!   [`MockCameraBackend::fail_probes`] and not cleared yet.
//! - [`CameraBackend::poll_events`] drains at most [`MAX_EVENTS_PER_POLL`] events per call, in
//!   the order they were queued, and keeps the rest for the next call — so a test can assert
//!   exact ordering and exact batch sizes. It fails instead when a poll failure was configured
//!   with [`MockCameraBackend::fail_polls`], so a test can drive the adapter's
//!   `availability@1` logic.
//! - [`CameraBackend::ptz`] records the command in a bounded log and answers with the trusted
//!   monotonic clock.
//!
//! # Bounds
//!
//! The event queue holds at most [`MockCameraBackend::MAX_QUEUED_EVENTS`] events and the PTZ
//! log at most [`MockCameraBackend::MAX_PTZ_LOG`] commands; the oldest log entry is dropped
//! when the log is full, and a push into a full queue is refused rather than silently
//! discarded. A configured probe-failure message is capped at
//! [`MAX_PROBE_FAILURE_LEN`] bytes.
//!
//! # Secrets
//!
//! The mock holds no credential of its own, and its `Debug` rendering prints no upstream URL
//! detail and no queued payload.

use std::collections::VecDeque;
use std::fmt;

use async_trait::async_trait;
use parking_lot::Mutex;
use totem_adapter_sdk::totem_core::{monotonic_utc_now, EgressRule};
use totem_media_proxy::MediaStreamKind;
use url::Url;

use crate::backend::{
    backend_error, invalid, unsupported, BackendStreamSource, CameraBackend, CameraCapabilities,
    CameraEvent, PtzCommand, PtzOutcome, MAX_EVENTS_PER_POLL,
};
use crate::error::CameraResult;
use crate::schemas::Resolution;

/// Maximum accepted length, in bytes, of a configured probe-failure message.
///
/// A longer message is cut at a character boundary: it is a test diagnostic, never a security
/// decision, and it is never used to authorise anything.
pub const MAX_PROBE_FAILURE_LEN: usize = 256;

/// Mutable state of a [`MockCameraBackend`], guarded by one non-async lock.
///
/// The lock is never held across an `await`, so no async runtime can be blocked on it.
#[derive(Debug, Default)]
struct MockState {
    /// Analytics events waiting for the next poll, oldest first.
    events: VecDeque<CameraEvent>,
    /// Applied pan/tilt/zoom commands, oldest first.
    ptz_log: VecDeque<PtzCommand>,
}

/// Deterministic in-memory camera backend used by tests.
pub struct MockCameraBackend {
    /// Validated upstream the media proxy would pull from.
    source: BackendStreamSource,
    /// Queued events and recorded PTZ commands.
    state: Mutex<MockState>,
    /// Whether [`CameraBackend::ptz`] accepts commands.
    ptz_supported: bool,
    /// When set, [`CameraBackend::probe`] fails with this message until
    /// [`MockCameraBackend::stop_failing_probes`] is called.
    probe_failure: Mutex<Option<String>>,
    /// When set, [`CameraBackend::poll_events`] always fails with this message.
    poll_failure: Mutex<Option<String>>,
}

impl fmt::Debug for MockCameraBackend {
    /// Renders the backend name, PTZ support and queue depth only: no URL detail and no
    /// queued payload.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self.state.lock().events.len();
        let poll_failing = self.poll_failure.lock().is_some();
        let probe_failing = self.probe_failure.lock().is_some();
        f.debug_struct("MockCameraBackend")
            .field("name", &"mock")
            .field("source", &self.source)
            .field("ptz_supported", &self.ptz_supported)
            .field("pending_events", &pending)
            .field(
                "probe_failure",
                &if probe_failing {
                    "<configured>"
                } else {
                    "<none>"
                },
            )
            .field(
                "poll_failure",
                &if poll_failing {
                    "<configured>"
                } else {
                    "<none>"
                },
            )
            .finish()
    }
}

/// Cuts `message` to [`MAX_PROBE_FAILURE_LEN`] bytes at a character boundary.
fn bounded_probe_message(message: String) -> String {
    if message.len() <= MAX_PROBE_FAILURE_LEN {
        return message;
    }
    let mut end = MAX_PROBE_FAILURE_LEN;
    while end > 0 && !message.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    message
        .get(..end)
        .map(str::to_string)
        .unwrap_or_default()
}

impl MockCameraBackend {
    /// Maximum number of events the mock will hold before refusing another one.
    pub const MAX_QUEUED_EVENTS: usize = 256;

    /// Maximum number of PTZ commands the mock remembers; the oldest is dropped when full.
    pub const MAX_PTZ_LOG: usize = 64;

    /// Creates a mock whose stream upstream is `upstream_url`.
    ///
    /// The URL is validated exactly as a real backend's would be, so a test cannot construct a
    /// mock around an `rtsp` URI or a URL with embedded credentials.
    pub fn new(upstream_url: Url) -> CameraResult<Self> {
        let source = BackendStreamSource::new(upstream_url, MediaStreamKind::Mjpeg)?;
        Ok(Self {
            source,
            state: Mutex::new(MockState::default()),
            ptz_supported: false,
            probe_failure: Mutex::new(None),
            poll_failure: Mutex::new(None),
        })
    }

    /// Queues `events` after validating each one, refusing more than
    /// [`Self::MAX_QUEUED_EVENTS`] in total.
    pub fn with_events(self, events: Vec<CameraEvent>) -> CameraResult<Self> {
        if events.len() > Self::MAX_QUEUED_EVENTS {
            return Err(invalid(format!(
                "a mock camera holds at most {} queued events",
                Self::MAX_QUEUED_EVENTS
            )));
        }
        for event in &events {
            event.validate()?;
        }
        {
            let mut guard = self.state.lock();
            if guard.events.len().saturating_add(events.len()) > Self::MAX_QUEUED_EVENTS {
                return Err(invalid(format!(
                    "a mock camera holds at most {} queued events",
                    Self::MAX_QUEUED_EVENTS
                )));
            }
            guard.events.extend(events);
        }
        Ok(self)
    }

    /// Queues one validated event, refusing it when the queue is already full.
    pub fn push_event(&self, event: CameraEvent) -> CameraResult<()> {
        event.validate()?;
        let mut guard = self.state.lock();
        if guard.events.len() >= Self::MAX_QUEUED_EVENTS {
            return Err(invalid(format!(
                "a mock camera holds at most {} queued events",
                Self::MAX_QUEUED_EVENTS
            )));
        }
        guard.events.push_back(event);
        Ok(())
    }

    /// Declares whether this mock accepts pan/tilt/zoom commands.
    pub fn with_ptz_supported(mut self, supported: bool) -> Self {
        self.ptz_supported = supported;
        self
    }

    /// Makes every [`CameraBackend::probe`] call fail with `message`.
    pub fn with_probe_failure(self, message: impl Into<String>) -> Self {
        self.fail_probes(message);
        self
    }

    /// Makes every [`CameraBackend::probe`] call fail with `message` until
    /// [`MockCameraBackend::stop_failing_probes`] is called: a camera that cannot be reached.
    pub fn fail_probes(&self, message: impl Into<String>) {
        let mut guard = self.probe_failure.lock();
        *guard = Some(bounded_probe_message(message.into()));
    }

    /// Stops [`MockCameraBackend::fail_probes`], so probes succeed again.
    pub fn stop_failing_probes(&self) {
        let mut guard = self.probe_failure.lock();
        *guard = None;
    }

    /// Makes every [`CameraBackend::poll_events`] call fail with `message` until
    /// [`MockCameraBackend::stop_failing_polls`] is called.
    ///
    /// This is how a test drives the adapter's `availability@1` logic: a poll that cannot fail
    /// could never report a camera as down.
    pub fn fail_polls(&self, message: impl Into<String>) {
        let mut guard = self.poll_failure.lock();
        *guard = Some(bounded_probe_message(message.into()));
    }

    /// Stops [`MockCameraBackend::fail_polls`], so polls succeed again.
    pub fn stop_failing_polls(&self) {
        let mut guard = self.poll_failure.lock();
        *guard = None;
    }

    /// Returns the recorded PTZ commands, oldest first.
    pub fn ptz_log(&self) -> Vec<PtzCommand> {
        let guard = self.state.lock();
        guard.ptz_log.iter().cloned().collect()
    }

    /// Returns the number of events still waiting for a poll.
    pub fn pending_events(&self) -> usize {
        self.state.lock().events.len()
    }
}

#[async_trait]
impl CameraBackend for MockCameraBackend {
    /// Returns `"mock"`.
    fn name(&self) -> &'static str {
        "mock"
    }

    /// Returns `None`: the mock dials nothing, so it needs no egress.
    fn egress_rule(&self) -> Option<EgressRule> {
        None
    }

    /// Returns `false`: the mock holds no credential of its own.
    fn holds_direct_secret(&self) -> bool {
        false
    }

    /// Returns fixed capabilities, or the configured probe failure.
    async fn probe(&self) -> CameraResult<CameraCapabilities> {
        if let Some(message) = self.probe_failure.lock().clone() {
            return Err(backend_error("mock", message));
        }
        let capabilities = CameraCapabilities {
            resolution: Resolution {
                width: 1920,
                height: 1080,
            },
            codecs: vec!["h264".to_string()],
            ptz: self.ptz_supported,
            two_way_audio: false,
            vendor: Some("mock".to_string()),
            model: Some("mock-camera".to_string()),
        };
        capabilities.validate()?;
        Ok(capabilities)
    }

    /// Returns the validated upstream this mock was built with.
    async fn stream_source(&self) -> CameraResult<BackendStreamSource> {
        Ok(self.source.clone())
    }

    /// Drains up to [`MAX_EVENTS_PER_POLL`] queued events in insertion order, or fails when a
    /// poll failure was configured with [`MockCameraBackend::fail_polls`].
    async fn poll_events(&self) -> CameraResult<Vec<CameraEvent>> {
        if let Some(message) = self.poll_failure.lock().clone() {
            return Err(backend_error("mock", message));
        }
        let mut drained = Vec::new();
        {
            let mut guard = self.state.lock();
            let take = guard.events.len().min(MAX_EVENTS_PER_POLL);
            for _ in 0..take {
                if let Some(event) = guard.events.pop_front() {
                    drained.push(event);
                }
            }
        }
        Ok(drained)
    }

    /// Records the command when PTZ is supported, otherwise refuses it.
    async fn ptz(&self, command: &PtzCommand) -> CameraResult<PtzOutcome> {
        command.validate()?;
        if !self.ptz_supported {
            return Err(unsupported("this camera does not support pan, tilt or zoom"));
        }
        {
            let mut guard = self.state.lock();
            if guard.ptz_log.len() >= Self::MAX_PTZ_LOG {
                guard.ptz_log.pop_front();
            }
            guard.ptz_log.push_back(command.clone());
        }
        Ok(PtzOutcome {
            applied_at: monotonic_utc_now(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::{BoundingBox, Detection, DetectionKind, PtzAction};

    fn upstream() -> Url {
        Url::parse("http://192.0.2.10:8080/mjpeg/stream").expect("url parses")
    }

    fn backend() -> MockCameraBackend {
        MockCameraBackend::new(upstream()).expect("mock backend is valid")
    }

    /// Returns the zone of a detection event, used to assert drain ordering without
    /// comparing timestamps.
    fn zone_of(event: &CameraEvent) -> Option<String> {
        match event {
            CameraEvent::Detection(detection) => detection.zone.clone(),
            _ => None,
        }
    }

    fn detection_event(zone: &str) -> CameraEvent {
        CameraEvent::Detection(Detection {
            kind: DetectionKind::Person,
            confidence: 0.8,
            bbox: Some(BoundingBox {
                x: 0.1,
                y: 0.1,
                width: 0.2,
                height: 0.2,
            }),
            zone: Some(zone.to_string()),
            observed_at: monotonic_utc_now(),
        })
    }

    fn preset_command(index: usize) -> PtzCommand {
        PtzCommand {
            action: PtzAction::Preset,
            speed: None,
            preset: Some(format!("preset_{index}")),
            duration_ms: None,
        }
    }

    #[tokio::test]
    async fn probe_is_deterministic_and_can_be_made_to_fail() {
        let mock = backend().with_ptz_supported(true);
        assert_eq!(mock.name(), "mock");
        let capabilities = mock.probe().await.expect("probe succeeds");
        assert_eq!(capabilities.resolution.width, 1920);
        assert_eq!(capabilities.resolution.height, 1080);
        assert_eq!(capabilities.codecs, vec!["h264".to_string()]);
        assert!(capabilities.ptz);
        assert!(!capabilities.two_way_audio);
        assert_eq!(capabilities.vendor.as_deref(), Some("mock"));
        assert_eq!(capabilities.model.as_deref(), Some("mock-camera"));

        let failing = backend().with_probe_failure("camera did not answer");
        let err = failing.probe().await.expect_err("probe fails");
        assert!(err.to_string().contains("camera did not answer"));
    }

    #[tokio::test]
    async fn stream_source_is_the_validated_mjpeg_upstream() {
        let mock = backend();
        let source = mock.stream_source().await.expect("source is available");
        assert_eq!(source.kind, MediaStreamKind::Mjpeg);
        assert_eq!(source.upstream_url, upstream());
        assert!(source.upstream_headers.is_empty());
    }

    #[tokio::test]
    async fn poll_drains_in_insertion_order_up_to_the_cap() {
        let total = MAX_EVENTS_PER_POLL + 8;
        let events: Vec<CameraEvent> = (0..total)
            .map(|index| detection_event(&format!("zone_{index}")))
            .collect();
        let mock = backend().with_events(events).expect("events are queued");
        assert_eq!(mock.pending_events(), total);

        let first = mock.poll_events().await.expect("poll succeeds");
        assert_eq!(first.len(), MAX_EVENTS_PER_POLL);
        let first_zones: Vec<String> = first.iter().filter_map(zone_of).collect();
        let expected: Vec<String> = (0..MAX_EVENTS_PER_POLL)
            .map(|index| format!("zone_{index}"))
            .collect();
        assert_eq!(first_zones, expected);
        assert_eq!(mock.pending_events(), 8);

        let second = mock.poll_events().await.expect("poll succeeds");
        assert_eq!(second.len(), 8);
        assert_eq!(
            second.first().and_then(zone_of),
            Some(format!("zone_{MAX_EVENTS_PER_POLL}"))
        );
        assert_eq!(
            second.last().and_then(zone_of),
            Some(format!("zone_{}", total - 1))
        );

        let third = mock.poll_events().await.expect("poll succeeds");
        assert!(third.is_empty());
        assert_eq!(mock.pending_events(), 0);
    }

    #[tokio::test]
    async fn the_queue_is_bounded_and_events_are_validated() {
        let mock = backend();
        for index in 0..MockCameraBackend::MAX_QUEUED_EVENTS {
            mock.push_event(detection_event(&format!("zone_{index}")))
                .expect("event accepted below the cap");
        }
        assert!(mock.push_event(detection_event("zone_extra")).is_err());
        assert_eq!(mock.pending_events(), MockCameraBackend::MAX_QUEUED_EVENTS);

        let too_many: Vec<CameraEvent> = (0..MockCameraBackend::MAX_QUEUED_EVENTS + 1)
            .map(|index| detection_event(&format!("zone_{index}")))
            .collect();
        assert!(backend().with_events(too_many).is_err());

        let mut broken = detection_event("kitchen");
        if let CameraEvent::Detection(detection) = &mut broken {
            detection.confidence = f64::NAN;
        }
        assert!(backend().push_event(broken).is_err());
        assert!(backend()
            .with_events(vec![detection_event("kitchen"), detection_event("bedroom")])
            .is_ok());
    }

    #[tokio::test]
    async fn ptz_is_refused_when_unsupported_and_logged_when_supported() {
        let unsupported_backend = backend();
        let command = preset_command(0);
        assert!(unsupported_backend.ptz(&command).await.is_err());
        assert!(unsupported_backend.ptz_log().is_empty());

        let mock = backend().with_ptz_supported(true);
        let outcome = mock.ptz(&command).await.expect("command is applied");
        assert_eq!(mock.ptz_log(), vec![command.clone()]);
        assert!(outcome.applied_at <= monotonic_utc_now());

        for index in 1..=MockCameraBackend::MAX_PTZ_LOG {
            mock.ptz(&preset_command(index))
                .await
                .expect("command is applied");
        }
        let log = mock.ptz_log();
        assert_eq!(log.len(), MockCameraBackend::MAX_PTZ_LOG);
        assert_eq!(log.first(), Some(&preset_command(1)));
        assert_eq!(
            log.last(),
            Some(&preset_command(MockCameraBackend::MAX_PTZ_LOG))
        );
    }

    #[test]
    fn debug_does_not_render_the_upstream_path() {
        let mock = backend();
        let rendered = format!("{mock:?}");
        assert!(rendered.contains("mock"));
        assert!(!rendered.contains("mjpeg/stream"));
    }

    #[tokio::test]
    async fn a_configured_poll_failure_makes_polls_fail_until_it_is_cleared() {
        let mock = backend().with_events(vec![detection_event("kitchen")]).expect("events queue");
        mock.fail_polls("the camera stopped answering");
        let err = mock.poll_events().await.expect_err("the poll fails");
        assert!(err.to_string().contains("the camera stopped answering"));
        assert_eq!(
            mock.pending_events(),
            1,
            "a failed poll must not drain the queue"
        );

        mock.stop_failing_polls();
        let drained = mock.poll_events().await.expect("the poll succeeds again");
        assert_eq!(drained.len(), 1);
        assert!(mock.pending_events() == 0);
    }
}
