//! Sans-IO time.
//!
//! The core never reads a clock. Callers pass an [`Instant`]: a count of milliseconds since an
//! epoch the caller chooses (process start, a test's zero). Only differences between instants
//! mean anything, so a fake `u64` clock in tests and a monotonic clock in the shell are
//! interchangeable.

pub use core::time::Duration;

/// A point on the caller's monotonic millisecond clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Instant(u64);

impl Instant {
    /// The caller's epoch.
    pub const ZERO: Instant = Instant(0);

    /// The instant `millis` milliseconds after the caller's epoch.
    pub const fn from_millis(millis: u64) -> Self {
        Instant(millis)
    }

    /// Milliseconds since the caller's epoch.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// This instant moved `millis` later, clamped at the end of the clock.
    pub const fn saturating_add_millis(self, millis: u64) -> Self {
        Instant(self.0.saturating_add(millis))
    }

    /// This instant moved `duration` later, clamped at the end of the clock.
    pub fn saturating_add(self, duration: Duration) -> Self {
        let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.saturating_add_millis(millis)
    }

    /// Time elapsed from `earlier` to `self`, or zero when `earlier` is later.
    pub const fn saturating_millis_since(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// A reading of calendar time, in seconds since the Unix epoch, that the caller passes in.
///
/// Certificate validity is checked against this value and nothing else: the core never
/// reads a wall clock. The shell supplies its best real time (or a last-known-good time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(u64);

impl UnixTime {
    /// `2000-01-01T00:00:00Z`, the Matter epoch, in Unix seconds.
    pub const MATTER_EPOCH: UnixTime = UnixTime(946_684_800);

    /// The time `seconds` after the Unix epoch.
    pub const fn from_unix_seconds(seconds: u64) -> Self {
        UnixTime(seconds)
    }

    /// Seconds since the Unix epoch.
    pub const fn as_unix_seconds(self) -> u64 {
        self.0
    }
}
