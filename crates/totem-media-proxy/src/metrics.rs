//! Lock-free counters describing live media proxying.
//!
//! `active_streams` is maintained by an RAII [`ActiveStreamGuard`] held inside the spawned
//! pumping task, so a client disconnect, a mid-stream revocation, a token expiry, an upstream
//! failure and a normal end of body all release the concurrency permit and the counter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Live counters for one media proxy.
#[derive(Debug, Default)]
pub struct MediaProxyMetrics {
    active_streams: AtomicU64,
    streams_started: AtomicU64,
    streams_revoked_mid_stream: AtomicU64,
    streams_expired_mid_stream: AtomicU64,
    requests_denied: AtomicU64,
    requests_unauthorized: AtomicU64,
}

impl MediaProxyMetrics {
    /// Creates a zeroed metrics set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads every counter into an immutable snapshot.
    pub fn snapshot(&self) -> MediaProxyMetricsSnapshot {
        MediaProxyMetricsSnapshot {
            active_streams: self.active_streams.load(Ordering::Acquire),
            streams_started: self.streams_started.load(Ordering::Relaxed),
            streams_revoked_mid_stream: self.streams_revoked_mid_stream.load(Ordering::Relaxed),
            streams_expired_mid_stream: self.streams_expired_mid_stream.load(Ordering::Relaxed),
            requests_denied: self.requests_denied.load(Ordering::Relaxed),
            requests_unauthorized: self.requests_unauthorized.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_unauthorized(&self) {
        self.requests_unauthorized.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_denied(&self) {
        self.requests_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_revoked_mid_stream(&self) {
        self.streams_revoked_mid_stream
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_expired_mid_stream(&self) {
        self.streams_expired_mid_stream
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Point-in-time copy of [`MediaProxyMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaProxyMetricsSnapshot {
    /// Streams currently pumping bytes to a client.
    pub active_streams: u64,
    /// Streams that produced a successful upstream response, ever.
    pub streams_started: u64,
    /// Streams torn down because the principal's `GrantEpoch` advanced mid-flow.
    pub streams_revoked_mid_stream: u64,
    /// Streams torn down because the capability token expired mid-flow.
    pub streams_expired_mid_stream: u64,
    /// Requests answered `403` (scope, epoch or live `Grant` denial) or `503`.
    pub requests_denied: u64,
    /// Requests answered `401` (missing, malformed, forged or expired credential).
    pub requests_unauthorized: u64,
}

/// RAII guard: increments `active_streams` on creation and decrements it on drop.
///
/// It is moved into the pumping task, so the counter can never drift even when the task is
/// aborted by a disconnect, a revocation or an upstream error.
pub(crate) struct ActiveStreamGuard {
    metrics: Arc<MediaProxyMetrics>,
}

impl ActiveStreamGuard {
    /// Starts accounting for one stream.
    pub(crate) fn start(metrics: Arc<MediaProxyMetrics>) -> Self {
        metrics.streams_started.fetch_add(1, Ordering::Relaxed);
        metrics.active_streams.fetch_add(1, Ordering::AcqRel);
        Self { metrics }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.metrics.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}
