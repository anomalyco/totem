//! Keeping a confirmed command from being overwritten by an older read.
//!
//! An integration that reads a device's state (a poll, a refresh query) while it also sends that
//! device commands can receive the answers out of order. A read that left before a command can
//! come back after the command was confirmed; it describes the device *before* the command, and
//! publishing it shows the change bouncing back. Two commands to one device can race the same
//! way: the older one's confirmation arriving last would describe a state the newer command has
//! already replaced.
//!
//! [`StateFence`] is the bookkeeping that tells those answers apart. It holds no clock and no
//! socket: it counts events. Every read and every command is stamped when it goes out, and a key
//! remembers the stamp of the last command sent to it or settled on it. A read answer may be
//! published for a key only when the read left after that, and a command's answer only when no
//! newer command was sent to the same key in the meantime.
//!
//! ```text
//!   read R1 out        stamp 0
//!   command C out      key k: 1, stamp 1
//!   read R2 out        stamp 1           (may see the state before or after C)
//!   C answered         settled: true,  key k: 2
//!   R1 answered        0 < 2: stale, dropped
//!   R2 answered        1 < 2: stale, dropped
//!   read R3 out        stamp 2           (left after C was answered)
//!   R3 answered        2 >= 2: current, published
//! ```
//!
//! A dropped answer is not lost information: the next read after the command reports the state
//! again, and it is current.
//!
//! The fence is plain data, so an integration keeps it wherever it keeps the rest of its state
//! (inside its codec state, or behind the shell's own mutex) and calls it at the moments the
//! shell already knows: just before a read or a command is sent, and when an answer arrives.
//!
//! # Example
//!
//! ```
//! use totem_adapter_sdk::StateFence;
//!
//! let mut fence = StateFence::new();
//! let poll = fence.read_started();
//! let command = fence.command_started("kitchen");
//! assert!(fence.command_settled("kitchen", command));
//! // The poll left before the command: its answer is stale for that key, current for others.
//! assert!(!fence.is_current("kitchen", poll));
//! assert!(fence.is_current("hallway", poll));
//! ```

use std::collections::BTreeMap;

/// When a read or a command went out, in the order the fence saw them.
///
/// Stamps from different fences are unrelated and must not be mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FenceStamp(u64);

/// Orders reads and commands per key so a stale answer is never published over a newer one.
///
/// See the [module documentation](self) for the rule and an example.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateFence {
    /// Advances once per command sent and once per command settled.
    counter: u64,
    /// For each key, the counter value of the last command sent to it or settled on it.
    latest: BTreeMap<String, u64>,
}

impl StateFence {
    /// Upper bound on remembered keys. When it is reached, the key whose last command is oldest
    /// is forgotten first; a forgotten key accepts every answer again, exactly like a key that
    /// was never commanded.
    pub const MAX_KEYS: usize = 4096;

    /// An empty fence: every answer is current until a command is sent.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stamps a read (a poll, a refresh query) that is about to be sent.
    ///
    /// Take the stamp before the read goes out, never after its answer arrives.
    pub fn read_started(&self) -> FenceStamp {
        FenceStamp(self.counter)
    }

    /// Records a command that is about to be sent to `key` and returns its stamp.
    ///
    /// From now on, an answer to a read stamped earlier is stale for `key`, and so is the
    /// answer to any earlier command to `key`.
    pub fn command_started(&mut self, key: &str) -> FenceStamp {
        self.counter = self.counter.saturating_add(1);
        self.remember(key, self.counter);
        FenceStamp(self.counter)
    }

    /// Records that the command stamped `stamp` was answered (or given up on) and says whether
    /// its answer may be published.
    ///
    /// Returns `false` when a newer command to `key` was sent after this one: the newer command
    /// owns the published state, so this answer must not be published over it. Returns `true`
    /// otherwise, and from then on a read that left while this command was in flight is stale
    /// for `key`, because the device may have answered it before applying the command.
    ///
    /// Call it for a failed command too, with the result ignored: a read that overlapped a
    /// command that may or may not have been applied says nothing reliable either.
    pub fn command_settled(&mut self, key: &str, stamp: FenceStamp) -> bool {
        let latest = self.latest.get(key).copied();
        if latest.is_some_and(|latest| latest != stamp.0) {
            return false;
        }
        self.counter = self.counter.saturating_add(1);
        self.remember(key, self.counter);
        true
    }

    /// Whether an answer stamped `stamp` may still be published for `key`.
    ///
    /// For a read stamp: `false` when a command to `key` was sent after the read went out, or
    /// was in flight while it did and has since been answered. For a command stamp: `false`
    /// when a newer command to `key` was sent since.
    pub fn is_current(&self, key: &str, stamp: FenceStamp) -> bool {
        self.latest
            .get(key)
            .is_none_or(|latest| stamp.0 >= *latest)
    }

    /// Number of keys the fence currently remembers.
    pub fn len(&self) -> usize {
        self.latest.len()
    }

    /// Whether the fence remembers no key.
    pub fn is_empty(&self) -> bool {
        self.latest.is_empty()
    }

    fn remember(&mut self, key: &str, value: u64) {
        if let Some(slot) = self.latest.get_mut(key) {
            *slot = value;
            return;
        }
        if self.latest.len() >= Self::MAX_KEYS {
            let oldest = self
                .latest
                .iter()
                .min_by_key(|(_, latest)| **latest)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.latest.remove(&oldest);
            }
        }
        self.latest.insert(key.to_string(), value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_that_left_before_a_command_is_stale_once_the_command_is_sent() {
        let mut fence = StateFence::new();
        let read = fence.read_started();
        assert!(fence.is_current("a", read));
        let command = fence.command_started("a");
        assert!(!fence.is_current("a", read), "stale even before the confirmation");
        assert!(fence.command_settled("a", command));
        assert!(!fence.is_current("a", read));
        assert!(fence.is_current("b", read), "other keys are untouched");
    }

    #[test]
    fn a_read_that_overlapped_a_command_is_stale_once_the_command_is_answered() {
        let mut fence = StateFence::new();
        let command = fence.command_started("a");
        let overlapping = fence.read_started();
        assert!(fence.is_current("a", overlapping), "published while the command is in flight");
        assert!(fence.command_settled("a", command));
        assert!(
            !fence.is_current("a", overlapping),
            "the device may have answered the read before applying the command"
        );
        let after = fence.read_started();
        assert!(fence.is_current("a", after));
    }

    #[test]
    fn the_older_of_two_racing_commands_never_settles_last() {
        let mut fence = StateFence::new();
        let older = fence.command_started("a");
        let newer = fence.command_started("a");
        assert!(fence.command_settled("a", newer));
        assert!(!fence.command_settled("a", older), "the newer command owns the state");
        assert!(!fence.is_current("a", older));
        let read = fence.read_started();
        assert!(fence.is_current("a", read));
    }

    #[test]
    fn the_older_command_settling_first_is_still_published() {
        let mut fence = StateFence::new();
        let older = fence.command_started("a");
        assert!(fence.command_settled("a", older));
        let newer = fence.command_started("a");
        assert!(fence.command_settled("a", newer));
    }

    #[test]
    fn a_failed_command_still_fences_reads_that_overlapped_it() {
        let mut fence = StateFence::new();
        let read = fence.read_started();
        let command = fence.command_started("a");
        let _ = fence.command_settled("a", command);
        assert!(!fence.is_current("a", read));
    }

    #[test]
    fn the_key_with_the_oldest_command_is_forgotten_first() {
        let mut fence = StateFence::new();
        let read = fence.read_started();
        for index in 0..StateFence::MAX_KEYS {
            fence.command_started(&format!("k{index}"));
        }
        assert_eq!(fence.len(), StateFence::MAX_KEYS);
        fence.command_started("one-more");
        assert_eq!(fence.len(), StateFence::MAX_KEYS);
        assert!(fence.is_current("k0", read), "the oldest key was forgotten");
        assert!(!fence.is_current("k1", read));
        assert!(!fence.is_current("one-more", read));
    }

    #[test]
    fn the_same_events_give_the_same_answers() {
        let run = || {
            let mut fence = StateFence::new();
            let read = fence.read_started();
            let command = fence.command_started("a");
            let settled = fence.command_settled("a", command);
            (settled, fence.is_current("a", read), fence)
        };
        assert_eq!(run(), run());
    }
}
