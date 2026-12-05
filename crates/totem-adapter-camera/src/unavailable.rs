//! A [`CameraBackend`] that stands in for one camera the hub cannot talk to yet, because
//! something it needs before dialing, such as its saved password, could not be read.
//!
//! # Why this module exists
//!
//! Every camera of a home runs as its own adapter. If building one camera's real backend fails
//! (its password is missing from the vault, for example) and that failure is returned from the
//! integration's start, every other camera stops too. With this backend in its place, the
//! camera's adapter still starts and mounts its device, reads as down with the reason through
//! `availability@1` and its connection health, and dials nothing at all; the other cameras are
//! untouched.
//!
//! The reason is shown to people, so it must be plain words and must never carry a credential,
//! an address or a vault handle. The caller writes it.

use async_trait::async_trait;
use totem_adapter_sdk::totem_core::EgressRule;

use crate::backend::{
    BackendStreamSource, CameraBackend, CameraCapabilities, CameraEvent, PtzCommand, PtzOutcome,
};
use crate::error::{CameraError, CameraResult};

/// Longest reason kept, in bytes; a longer one is cut at a character boundary.
const MAX_REASON_LEN: usize = 240;

/// A camera that cannot be reached until something is fixed; every call fails with `reason`.
#[derive(Debug, Clone)]
pub struct UnavailableCameraBackend {
    name: &'static str,
    reason: String,
}

impl UnavailableCameraBackend {
    /// A stand-in for the backend named `name` (for example `"onvif"`), failing with `reason`.
    pub fn new(name: &'static str, reason: impl Into<String>) -> Self {
        let mut reason = reason.into();
        if reason.len() > MAX_REASON_LEN {
            let mut end = MAX_REASON_LEN;
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
        }
        Self { name, reason }
    }

    /// Why this camera cannot be reached.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    fn fail<T>(&self) -> CameraResult<T> {
        Err(CameraError::Backend {
            backend: self.name.to_string(),
            message: self.reason.clone(),
        })
    }
}

#[async_trait]
impl CameraBackend for UnavailableCameraBackend {
    fn name(&self) -> &'static str {
        self.name
    }

    /// Dials nothing.
    fn egress_rule(&self) -> Option<EgressRule> {
        None
    }

    async fn probe(&self) -> CameraResult<CameraCapabilities> {
        self.fail()
    }

    async fn stream_source(&self) -> CameraResult<BackendStreamSource> {
        self.fail()
    }

    async fn poll_events(&self) -> CameraResult<Vec<CameraEvent>> {
        self.fail()
    }

    async fn ptz(&self, _command: &PtzCommand) -> CameraResult<PtzOutcome> {
        self.fail()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_call_fails_with_the_reason_and_nothing_is_dialed() {
        let backend = UnavailableCameraBackend::new("onvif", "its saved password is missing");
        assert_eq!(backend.name(), "onvif");
        assert!(backend.egress_rule().is_none());
        assert!(!backend.holds_direct_secret());
        for result in [
            backend.probe().await.err(),
            backend.stream_source().await.err(),
            backend.poll_events().await.err(),
        ] {
            match result {
                Some(CameraError::Backend { backend, message }) => {
                    assert_eq!(backend, "onvif");
                    assert_eq!(message, "its saved password is missing");
                }
                other => panic!("expected a backend failure, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_long_reason_is_cut_at_a_character_boundary() {
        let backend = UnavailableCameraBackend::new("onvif", "é".repeat(400));
        assert!(backend.reason().len() <= MAX_REASON_LEN);
        assert!(backend.reason().chars().all(|c| c == 'é'));
    }
}
