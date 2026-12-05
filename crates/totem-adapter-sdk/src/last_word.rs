//! One ordered path per device, so the last word published is always the device's newest.
//!
//! Integrations that keep one session to a device (a native API socket, a WebSocket, a serial
//! modem) usually have two kinds of task publishing that device's state: a reader that publishes
//! what the device pushes, and request handlers that publish a confirmation once a command was
//! answered. Published from separate tasks, the two race:
//!
//! - the reader publishes the device's newer push, then a handler that woke up late publishes
//!   its older confirmation over it;
//! - of two commands to one device, the older one's confirmation is published last;
//! - a handler publishes the value it asked for before the device confirmed it, and the device
//!   then refuses or clamps it.
//!
//! [`LastWord`] is the one path both go through. Every publish happens inside its lock, in the
//! order it decided, and it remembers per device when the device last spoke and which command
//! is the newest:
//!
//! - [`LastWord::device_said`] always publishes: the device's own word is the truth.
//! - [`LastWord::confirm`] publishes a confirmation only when its command is still the newest
//!   one to that device and the device has not spoken since the confirmation's moment (`as_of`):
//!   whatever the device said later is newer than the confirmation.
//! - [`LastWord::confirm_optimistic`] does the same for a value published before the device
//!   confirmed it, and remembers it: when the device then says something else,
//!   [`LastWord::device_said`] publishes the device's value and reports [`Heard::Corrected`], so
//!   the integration can tell the person.
//! - For a device reached over one ordered session (a serial modem, a LEAP or HAP connection),
//!   the session's reader numbers what it reads. [`LastWord::device_said_in_order`] and
//!   [`LastWord::confirm_in_order`] take that position: a push or a reply-based confirmation is
//!   published only when it was read after everything already published for the device, so a
//!   handler that wakes late can never publish an older reply over a newer push, and a push
//!   the reader read before a reply can never be published after it.
//! - [`LastWord::device_word_after`] lets a handler wait, bounded, for the device's own word
//!   after its command, so it can answer the request with what the device did rather than with
//!   what was asked. It looks past a word that answers an older command still in flight.
//!
//! ```text
//!   command C out            newest(d) = C
//!   device pushes P          published, said_at(d) = P
//!   C confirmed as of C      P is newer than C: not published
//! ```
//!
//! # Example
//!
//! ```
//! use serde_json::json;
//! use totem_adapter_sdk::{Heard, LastWord};
//!
//! let words = LastWord::new();
//! let mut published = Vec::new();
//! let command = words.command_started("/lights/porch");
//! // The device pushes its state before the handler gets to its confirmation.
//! let ((), heard) =
//!     words.device_said("/lights/porch", "switch@1", &json!({"on": false}), || {
//!         published.push(json!({"on": false}));
//!     });
//! assert_eq!(heard, Heard::Said);
//! // The confirmation is older than the push, so it is not published.
//! let confirmed = words.confirm("/lights/porch", command, command, || published.push(json!({"on": true})));
//! assert!(confirmed.is_none());
//! assert_eq!(published, vec![json!({"on": false})]);
//! ```

use std::collections::BTreeMap;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::watch;

/// A moment in the order [`LastWord`] keeps: when a command went out, or when a reply was read.
///
/// Stamps from different [`LastWord`]s are unrelated and must not be mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WordStamp(u64);

/// What publishing a device's word meant.
#[derive(Debug, Clone, PartialEq)]
pub enum Heard {
    /// The device's word was published.
    Said,
    /// The device's word was published, and it contradicts a value published before the device
    /// confirmed it: the device refused or changed what was asked. `requested` is the value that
    /// was published for the request.
    Corrected {
        /// The value published before the device confirmed it.
        requested: Value,
    },
}

/// What [`LastWord::device_word_after`] heard.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// The device said this about the schema after the command went out.
    Said(Value),
    /// The device said nothing about the schema in time.
    Silent,
    /// A newer command to the device went out and the device has spoken since: its words answer
    /// the newer command, and this one no longer has an answer of its own.
    Superseded,
}

#[derive(Debug, Default)]
struct Device {
    /// When the device last spoke about anything.
    said_at: u64,
    /// When the newest command to the device went out.
    newest_command: u64,
    /// The device's last word per schema, with when it was said.
    said: BTreeMap<String, (u64, Value)>,
    /// Values published before the device confirmed them, per schema.
    optimistic: BTreeMap<String, Value>,
    /// The highest stream position published for the device, for ordered sessions.
    position: Option<u64>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Advances once per command and once per device word.
    counter: u64,
    devices: BTreeMap<String, Device>,
}

impl Inner {
    fn device(&mut self, key: &str) -> &mut Device {
        if !self.devices.contains_key(key) && self.devices.len() >= LastWord::MAX_DEVICES {
            let oldest = self
                .devices
                .iter()
                .min_by_key(|(_, device)| device.said_at.max(device.newest_command))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.devices.remove(&oldest);
            }
        }
        self.devices.entry(key.to_string()).or_default()
    }

    fn tick(&mut self) -> u64 {
        self.counter = self.counter.saturating_add(1);
        self.counter
    }
}

/// The ordered path every publish about a device goes through.
///
/// See the [module documentation](self).
#[derive(Debug)]
pub struct LastWord {
    inner: Mutex<Inner>,
    /// Bumped after every device word, so a waiting handler wakes.
    spoke: watch::Sender<u64>,
}

impl Default for LastWord {
    fn default() -> Self {
        Self::new()
    }
}

impl LastWord {
    /// Upper bound on remembered devices. When it is reached, the device that has been quiet
    /// longest is forgotten first; a forgotten device accepts every confirmation again, like a
    /// device never heard from.
    pub const MAX_DEVICES: usize = 4096;

    /// An empty path: nothing said, no command sent.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            spoke: watch::channel(0).0,
        }
    }

    /// The current moment, for a reply a reader resolved: take it in the reader, when the reply
    /// is read, and pass it to [`LastWord::confirm`] as `as_of`.
    pub fn stamp(&self) -> WordStamp {
        WordStamp(self.inner.lock().counter)
    }

    /// Records a command about to be sent to `device` and returns its stamp. From now on an
    /// older command's confirmation to the same device is never published.
    pub fn command_started(&self, device: &str) -> WordStamp {
        let mut inner = self.inner.lock();
        let now = inner.tick();
        inner.device(device).newest_command = now;
        WordStamp(now)
    }

    /// The device said `payload` about `schema`: publishes it, inside the ordered path.
    ///
    /// Returns what `publish` returned, and [`Heard::Corrected`] when the word contradicts a
    /// value published before the device confirmed it.
    pub fn device_said<R>(
        &self,
        device: &str,
        schema: &str,
        payload: &Value,
        publish: impl FnOnce() -> R,
    ) -> (R, Heard) {
        let mut inner = self.inner.lock();
        let now = inner.tick();
        let entry = inner.device(device);
        entry.said_at = now;
        entry
            .said
            .insert(schema.to_string(), (now, payload.clone()));
        let heard = match entry.optimistic.remove(schema) {
            Some(requested) if requested != *payload => Heard::Corrected { requested },
            _ => Heard::Said,
        };
        let published = publish();
        drop(inner);
        self.spoke
            .send_modify(|count| *count = count.wrapping_add(1));
        (published, heard)
    }

    /// The device said `payload` about `schema`, read at `position` in its session's ordered
    /// stream: publishes it, inside the ordered path, unless something read later was already
    /// published for the device. Returns `None` when it was not published.
    pub fn device_said_in_order<R>(
        &self,
        device: &str,
        schema: &str,
        payload: &Value,
        position: u64,
        publish: impl FnOnce() -> R,
    ) -> Option<(R, Heard)> {
        let mut inner = self.inner.lock();
        let now = inner.tick();
        let entry = inner.device(device);
        if entry.position.is_some_and(|published| published > position) {
            return None;
        }
        entry.position = Some(position);
        entry.said_at = now;
        entry.said.insert(schema.to_string(), (now, payload.clone()));
        let heard = match entry.optimistic.remove(schema) {
            Some(requested) if requested != *payload => Heard::Corrected { requested },
            _ => Heard::Said,
        };
        let published = publish();
        drop(inner);
        self.spoke.send_modify(|count| *count = count.wrapping_add(1));
        Some((published, heard))
    }

    /// Publishes a confirmation of `command` built from a reply read at `position` in the
    /// device's session stream, inside the ordered path.
    ///
    /// Returns `None`, publishing nothing, when a newer command to `device` went out since
    /// `command`, or when something read after `position` was already published for the device.
    pub fn confirm_in_order<R>(
        &self,
        device: &str,
        command: WordStamp,
        position: u64,
        publish: impl FnOnce() -> R,
    ) -> Option<R> {
        let mut inner = self.inner.lock();
        let entry = inner.device(device);
        if entry.newest_command > command.0
            || entry.position.is_some_and(|published| published > position)
        {
            return None;
        }
        entry.position = Some(position);
        Some(publish())
    }

    /// Publishes a confirmation of `command`, valid as of `as_of`, inside the ordered path.
    ///
    /// Returns `None`, publishing nothing, when a newer command to `device` went out since
    /// `command`, or when the device spoke after `as_of`: in both cases something newer than
    /// this confirmation owns the published state.
    pub fn confirm<R>(
        &self,
        device: &str,
        command: WordStamp,
        as_of: WordStamp,
        publish: impl FnOnce() -> R,
    ) -> Option<R> {
        let mut inner = self.inner.lock();
        let entry = inner.device(device);
        if entry.newest_command > command.0 || entry.said_at > as_of.0 {
            return None;
        }
        Some(publish())
    }

    /// Publishes `payload` for `schema` before the device confirmed `command`, like
    /// [`LastWord::confirm`] as of the moment the command went out, and remembers it so a
    /// contradicting device word is reported as [`Heard::Corrected`].
    pub fn confirm_optimistic<R>(
        &self,
        device: &str,
        schema: &str,
        command: WordStamp,
        payload: &Value,
        publish: impl FnOnce() -> R,
    ) -> Option<R> {
        let mut inner = self.inner.lock();
        let entry = inner.device(device);
        if entry.newest_command > command.0 || entry.said_at > command.0 {
            return None;
        }
        entry.optimistic.insert(schema.to_string(), payload.clone());
        Some(publish())
    }

    /// The device's last word about `schema`, if it ever said one.
    pub fn last_said(&self, device: &str, schema: &str) -> Option<Value> {
        let inner = self.inner.lock();
        inner
            .devices
            .get(device)
            .and_then(|entry| entry.said.get(schema))
            .map(|(_, payload)| payload.clone())
    }

    /// Waits, at most `timeout`, for the device to say something about `schema` after `after`
    /// (a command's stamp) that `wanted` accepts, and returns it.
    ///
    /// The device may first answer an older command still in flight, so a word `wanted` refuses
    /// is not the end: the wait goes on. A word after a newer command to the device went out
    /// answers that command, and the wait ends with [`Answer::Superseded`]. When the time is up, the device's last word about
    /// `schema` since `after` is returned (it did something other than what was asked), or
    /// [`Answer::Silent`] when it said nothing.
    pub async fn device_word_after(
        &self,
        device: &str,
        schema: &str,
        after: WordStamp,
        timeout: Duration,
        wanted: impl Fn(&Value) -> bool,
    ) -> Answer {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut spoke = self.spoke.subscribe();
        let mut last: Option<Value> = None;
        loop {
            {
                let inner = self.inner.lock();
                if let Some(entry) = inner.devices.get(device) {
                    if let Some((at, payload)) = entry.said.get(schema) {
                        if *at > after.0 {
                            if wanted(payload) {
                                return Answer::Said(payload.clone());
                            }
                            if entry.newest_command > after.0 {
                                return Answer::Superseded;
                            }
                            last = Some(payload.clone());
                        }
                    }
                }
            }
            match tokio::time::timeout_at(deadline, spoke.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => break,
            }
        }
        last.map_or(Answer::Silent, Answer::Said)
    }

    /// Number of devices remembered.
    pub fn len(&self) -> usize {
        self.inner.lock().devices.len()
    }

    /// Whether no device is remembered.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().devices.is_empty()
    }
}

/// Whether what a device `said` agrees with what was `wanted`: every field that was asked for
/// (not null) is there with the same value, numbers within one percent (a device rounds).
///
/// ```
/// use serde_json::json;
/// use totem_adapter_sdk::last_word::agrees;
///
/// assert!(agrees(&json!({"level": 0.501, "on": true}), &json!({"level": 0.5})));
/// assert!(!agrees(&json!({"on": false}), &json!({"on": true})));
/// ```
pub fn agrees(said: &Value, wanted: &Value) -> bool {
    match (said, wanted) {
        (_, Value::Null) => true,
        (Value::Object(said), Value::Object(wanted)) => wanted.iter().all(|(field, want)| {
            want.is_null() || said.get(field).is_some_and(|got| agrees(got, want))
        }),
        (Value::Number(got), Value::Number(want)) => match (got.as_f64(), want.as_f64()) {
            (Some(got), Some(want)) => (got - want).abs() <= 0.01 * want.abs().max(1.0),
            _ => false,
        },
        (got, want) => got == want,
    }
}

/// A short, plain description of what a device reports, for a person: `on off, level 0.5`.
pub fn describe(said: &Value) -> String {
    let Some(object) = said.as_object() else {
        return said.to_string();
    };
    let parts: Vec<String> = object
        .iter()
        .filter(|(_, value)| !value.is_null())
        .map(|(field, value)| {
            let field = field.replace('_', " ");
            match value {
                Value::Bool(true) => format!("{field} on"),
                Value::Bool(false) => format!("{field} off"),
                Value::String(text) => format!("{field} {text}"),
                other => format!("{field} {other}"),
            }
        })
        .collect();
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const D: &str = "/d";

    #[test]
    fn a_confirmation_older_than_a_push_is_not_published() {
        let words = LastWord::new();
        let command = words.command_started(D);
        let as_of = words.stamp();
        words.device_said(D, "switch@1", &json!({"on": false}), || ());
        assert!(words.confirm(D, command, as_of, || ()).is_none());
    }

    #[test]
    fn a_confirmation_read_after_the_last_push_is_published() {
        let words = LastWord::new();
        words.device_said(D, "switch@1", &json!({"on": false}), || ());
        let command = words.command_started(D);
        let as_of = words.stamp();
        assert_eq!(words.confirm(D, command, as_of, || 7), Some(7));
    }

    #[test]
    fn the_older_of_two_commands_is_never_confirmed() {
        let words = LastWord::new();
        let older = words.command_started(D);
        let newer = words.command_started(D);
        let as_of = words.stamp();
        assert!(words.confirm(D, newer, as_of, || ()).is_some());
        assert!(words.confirm(D, older, as_of, || ()).is_none());
    }

    #[test]
    fn other_devices_are_independent() {
        let words = LastWord::new();
        let command = words.command_started(D);
        let as_of = words.stamp();
        words.device_said("/other", "switch@1", &json!({"on": true}), || ());
        assert!(words.confirm(D, command, as_of, || ()).is_some());
    }

    #[test]
    fn an_optimistic_value_the_device_contradicts_is_reported_corrected() {
        let words = LastWord::new();
        let command = words.command_started(D);
        let requested = json!({"level": 1.0});
        assert!(words
            .confirm_optimistic(D, "brightness@1", command, &requested, || ())
            .is_some());
        let ((), heard) = words.device_said(D, "brightness@1", &json!({"level": 0.5}), || ());
        assert_eq!(heard, Heard::Corrected { requested });
        let ((), again) = words.device_said(D, "brightness@1", &json!({"level": 0.4}), || ());
        assert_eq!(again, Heard::Said, "a correction is reported once");
    }

    #[test]
    fn an_optimistic_value_the_device_agrees_with_is_not_a_correction() {
        let words = LastWord::new();
        let command = words.command_started(D);
        let requested = json!({"on": true});
        words.confirm_optimistic(D, "switch@1", command, &requested, || ());
        let ((), heard) = words.device_said(D, "switch@1", &requested, || ());
        assert_eq!(heard, Heard::Said);
    }

    #[test]
    fn an_optimistic_value_after_the_device_spoke_is_not_published() {
        let words = LastWord::new();
        let command = words.command_started(D);
        words.device_said(D, "switch@1", &json!({"on": false}), || ());
        assert!(words
            .confirm_optimistic(D, "switch@1", command, &json!({"on": true}), || ())
            .is_none());
    }

    #[tokio::test]
    async fn a_handler_hears_the_devices_word_after_its_command() {
        let words = std::sync::Arc::new(LastWord::new());
        words.device_said(D, "switch@1", &json!({"on": true}), || ());
        let command = words.command_started(D);
        let speaker = std::sync::Arc::clone(&words);
        let task = tokio::spawn(async move {
            speaker.device_said(D, "switch@1", &json!({"on": false}), || ());
        });
        let answer = words
            .device_word_after(D, "switch@1", command, Duration::from_secs(5), |_| true)
            .await;
        task.await.expect("the device task ran");
        assert_eq!(answer, Answer::Said(json!({"on": false})));
    }

    #[tokio::test]
    async fn a_word_from_before_the_command_is_not_an_answer() {
        let words = LastWord::new();
        words.device_said(D, "switch@1", &json!({"on": true}), || ());
        let command = words.command_started(D);
        let answer = words
            .device_word_after(D, "switch@1", command, Duration::from_millis(1), |_| true)
            .await;
        assert_eq!(answer, Answer::Silent);
        assert_eq!(words.last_said(D, "switch@1"), Some(json!({"on": true})));
    }

    #[tokio::test]
    async fn a_handler_looks_past_the_answer_to_an_older_command() {
        let words = std::sync::Arc::new(LastWord::new());
        let _older = words.command_started(D);
        let newer = words.command_started(D);
        let speaker = std::sync::Arc::clone(&words);
        let task = tokio::spawn(async move {
            speaker.device_said(D, "switch@1", &json!({"on": false}), || ());
            speaker.device_said(D, "switch@1", &json!({"on": true}), || ());
        });
        let answer = words
            .device_word_after(D, "switch@1", newer, Duration::from_secs(5), |said| {
                said["on"] == json!(true)
            })
            .await;
        task.await.expect("the device task ran");
        assert_eq!(answer, Answer::Said(json!({"on": true})));
    }

    #[tokio::test]
    async fn an_older_command_whose_answer_a_newer_one_replaced_is_superseded() {
        let words = LastWord::new();
        let older = words.command_started(D);
        let _newer = words.command_started(D);
        words.device_said(D, "switch@1", &json!({"on": false}), || ());
        words.device_said(D, "switch@1", &json!({"on": true}), || ());
        let answer = words
            .device_word_after(D, "switch@1", older, Duration::from_secs(5), |said| {
                said["on"] == json!(false)
            })
            .await;
        assert_eq!(answer, Answer::Superseded);
    }

    #[tokio::test]
    async fn a_word_that_never_agrees_is_returned_when_the_time_is_up() {
        let words = LastWord::new();
        let command = words.command_started(D);
        words.device_said(D, "switch@1", &json!({"on": false}), || ());
        let answer = words
            .device_word_after(D, "switch@1", command, Duration::from_millis(5), |said| {
                said["on"] == json!(true)
            })
            .await;
        assert_eq!(answer, Answer::Said(json!({"on": false})));
    }

    #[test]
    fn a_reply_read_before_a_push_is_never_published_after_it() {
        let words = LastWord::new();
        let command = words.command_started(D);
        // The reader read the reply at 5 and a push at 6; the push is published first.
        assert!(words
            .device_said_in_order(D, "switch@1", &json!({"on": false}), 6, || ())
            .is_some());
        assert!(words.confirm_in_order(D, command, 5, || ()).is_none());
    }

    #[test]
    fn a_push_read_before_a_reply_is_never_published_after_it() {
        let words = LastWord::new();
        let command = words.command_started(D);
        assert!(words.confirm_in_order(D, command, 6, || ()).is_some());
        assert!(words
            .device_said_in_order(D, "switch@1", &json!({"on": false}), 5, || ())
            .is_none());
        assert!(words
            .device_said_in_order(D, "switch@1", &json!({"on": true}), 7, || ())
            .is_some());
    }

    #[test]
    fn the_older_of_two_ordered_replies_is_never_confirmed() {
        let words = LastWord::new();
        let older = words.command_started(D);
        let newer = words.command_started(D);
        assert!(words.confirm_in_order(D, newer, 8, || ()).is_some());
        assert!(words.confirm_in_order(D, older, 7, || ()).is_none());
    }

    #[test]
    fn the_quietest_device_is_forgotten_first() {
        let words = LastWord::new();
        for index in 0..LastWord::MAX_DEVICES {
            words.command_started(&format!("/d{index}"));
        }
        words.command_started("/one-more");
        assert_eq!(words.len(), LastWord::MAX_DEVICES);
        let inner = words.inner.lock();
        assert!(!inner.devices.contains_key("/d0"));
        assert!(inner.devices.contains_key("/one-more"));
    }
}
