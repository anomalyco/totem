//! The three shapes a pure adapter can take.
//!
//! Every adapter in Wrath reduces to one of these, depending on how data reaches it:
//!
//! | Trait | Direction | Shape |
//! | --- | --- | --- |
//! | [`PollAdapter`] | host pulls | state + HTTP response -> state + deltas |
//! | [`StreamAdapter`] | peer pushes | state + frame -> state + deltas |
//! | [`PureReducer`] | host feeds | state + input -> state + outputs |
//!
//! All three are pure: a method receives a state by reference, returns the *next* state and a
//! list of values. No method performs I/O, keeps a mutable cache or needs interior mutability. That is the
//! whole point of the algebra — the same function can be replayed from a recorded response,
//! tested with a fixture, or run in a process that has no network at all.
//!
//! Push or pull is therefore invisible to the rest of the system: a poll adapter and a stream
//! adapter produce the same [`ThingDelta`] values, and nothing downstream can tell them apart.

use serde::de::DeserializeOwned;

use super::error::AlgebraError;
use super::http::HttpSpec;
use super::types::{ThingDelta, ThingKey};

/// A pure description of how a host confirms that a command reached its end state.
///
/// Accepting a command is not the same as performing it: an HTTP 2xx from a remote service
/// usually means "the request was understood", not "the physical state changed". An adapter
/// whose commands move something physical therefore describes a follow-up observation as a
/// value, and the host performs it with its own egress, credentials and clock — the adapter
/// still never opens a connection or reads a clock itself.
///
/// Everything here is data: one request to repeat, how long to wait between attempts and how
/// long to keep trying, all in milliseconds so the value stays a plain integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandVerification {
    /// The request the host repeats until the verification decides otherwise.
    pub spec: HttpSpec,
    /// Milliseconds the host waits before each attempt.
    pub interval_ms: u64,
    /// Milliseconds after which the host stops and reports that the end state was never seen.
    pub timeout_ms: u64,
    /// Adapter-defined opaque text the host hands back to
    /// [`decode_verification`](PollAdapter::decode_verification).
    ///
    /// It is never sent anywhere: it exists so a pure adapter can remember what it asked the
    /// host to confirm (the requested end state, for example) without keeping any state of its
    /// own and without the host having to understand it.
    pub context: String,
}

/// What one verification attempt decided.
///
/// The three outcomes are deliberately exhaustive and mutually exclusive, because a host must
/// be able to answer a command honestly: either the requested end state was observed, or the
/// attempt is still in flight, or something must stop the operation.
#[derive(Debug, Clone, PartialEq)]
pub enum VerificationStep {
    /// The end state has not been observed yet, so the host keeps trying. The deltas are
    /// applied as progress facts.
    Pending {
        /// Progress facts to apply before the next attempt.
        deltas: Vec<ThingDelta>,
    },
    /// The requested end state was observed.
    Confirmed {
        /// Facts describing the observed end state.
        deltas: Vec<ThingDelta>,
        /// Payload answering the original command, if the adapter has one.
        payload: Option<serde_json::Value>,
    },
    /// A condition that must stop the operation was observed.
    Failed {
        /// Facts describing the condition that stopped the operation.
        deltas: Vec<ThingDelta>,
        /// Short, stable, machine-readable reason code.
        code: String,
        /// Human-readable explanation; never carries credential material.
        message: String,
    },
}

/// Host-measured facts about one verification attempt.
///
/// The host owns the clock, so it hands the adapter the two numbers a pure function needs to
/// decide whether an observation is still plausible or has become a fault: how many attempts
/// have been made and how long the wait has been.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerificationAttempt {
    /// Zero-based index of this attempt.
    pub index: u32,
    /// Milliseconds elapsed since the command was accepted.
    pub elapsed_ms: u64,
}

/// An adapter the host pulls on a schedule.
///
/// The host performs [`poll_spec`](PollAdapter::poll_spec) with its own egress rules, hands the
/// response to [`decode_poll`](PollAdapter::decode_poll) and applies the deltas. Commands travel
/// the other way: [`encode_command`](PollAdapter::encode_command) turns a command into a request,
/// and [`decode_command_response`](PollAdapter::decode_command_response) folds the reply back
/// into state.
pub trait PollAdapter: Send + Sync + 'static {
    /// Everything the adapter remembers between polls. Must be cheap to clone and must not
    /// hold connections, handles or other resources.
    type State: Default + Clone + Send + Sync + 'static;

    /// The command shape accepted from flows. Any `DeserializeOwned` type will do.
    type Command: DeserializeOwned + Send + Sync + 'static;

    /// The request to perform on each poll.
    fn poll_spec(&self) -> HttpSpec;

    /// Fold one poll response into the next state and the deltas it implies.
    ///
    /// # Errors
    ///
    /// Whatever the implementation wants to report: [`AlgebraError::UnexpectedStatus`] for a
    /// status it cannot use, [`AlgebraError::Decode`] for a body it cannot parse.
    fn decode_poll(
        &self,
        state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError>;

    /// Whether this run has seen a full authoritative listing. Partial polls must
    /// leave this unchanged so only the first complete poll retires old mounts.
    fn has_full_inventory(&self, _state: &Self::State) -> bool {
        false
    }

    /// Turn a command into the request that performs it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the adapter cannot express the command, or
    /// [`AlgebraError::UnknownThing`] when the key is not one it owns.
    fn encode_command(
        &self,
        state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError>;

    /// Fold one command response into state.
    ///
    /// The default accepts any 2xx, returns the state unchanged, emits no deltas and reports
    /// the reply as a JSON value (`{"ok": true}` when the body is empty). Adapters that learn
    /// something from the reply override this.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status, [`AlgebraError::Decode`] for a
    /// non-empty body that is not JSON.
    // The tuple is spelled out rather than aliased so the trait reads the same in every
    // interpreter that implements it; the shape is part of the shared contract.
    #[allow(clippy::type_complexity)]
    fn decode_command_response(
        &self,
        state: &Self::State,
        _key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>, Option<serde_json::Value>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("command returned HTTP {status}"),
            });
        }

        let value = if body.is_empty() {
            serde_json::json!({ "ok": true })
        } else {
            serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                message: err.to_string(),
            })?
        };

        Ok((state.clone(), Vec::new(), Some(value)))
    }

    /// Describes how the host confirms that `cmd` reached its end state.
    ///
    /// Returning `None` (the default) keeps the historical behaviour: whatever
    /// [`decode_command_response`](PollAdapter::decode_command_response) reports is the answer
    /// to the command. Returning a [`CommandVerification`] asks the host to observe the remote
    /// state after the command was accepted and to keep observing it until
    /// [`decode_verification`](PollAdapter::decode_verification) says the end state was
    /// reached, or a condition must stop the operation, or the timeout expires. A host that
    /// cannot confirm must report failure rather than success.
    fn command_verification(
        &self,
        _state: &Self::State,
        _key: &ThingKey,
        _cmd: &Self::Command,
    ) -> Option<CommandVerification> {
        None
    }

    /// Folds one verification response into the decision the host acts on.
    ///
    /// The host calls this once per attempt, with the plan it is performing, the attempt's
    /// position in the wait and the response to [`CommandVerification::spec`]. The adapter
    /// decides — as a pure function of those values — whether to keep waiting, to confirm, or
    /// to stop.
    ///
    /// # Errors
    ///
    /// [`AlgebraError`] when the response cannot be interpreted; the host reports that as a
    /// failed verification rather than as a success.
    fn decode_verification(
        &self,
        _state: &Self::State,
        _key: &ThingKey,
        _plan: &CommandVerification,
        _attempt: VerificationAttempt,
        _status: u16,
        _body: &[u8],
    ) -> Result<VerificationStep, AlgebraError> {
        Err(AlgebraError::UnsupportedCommand {
            message: "adapter declares no command verification".to_string(),
        })
    }
}

/// An adapter a peer pushes frames into.
///
/// The host owns the transport, the reconnect policy and the framing; the adapter only turns a
/// frame into deltas. Commands are encoded into the same frame type, which is what lets a push
/// connection also be an output.
pub trait StreamAdapter: Send + Sync + 'static {
    /// Everything the adapter remembers between frames.
    type State: Default + Clone + Send + Sync + 'static;

    /// One decoded frame, as produced by the transport.
    type Frame: Send + Sync + 'static;

    /// The command shape accepted from flows.
    type Command: DeserializeOwned + Send + Sync + 'static;

    /// Fold one frame into the next state and the deltas it implies.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Decode`] for a frame that cannot be interpreted, or any other variant
    /// the implementation needs.
    fn decode_frame(
        &self,
        state: &Self::State,
        frame: Self::Frame,
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError>;

    /// Turn a command into the frame that carries it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the adapter cannot express the command.
    fn encode_command(
        &self,
        state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<Self::Frame, AlgebraError>;
}

/// A pure function from a sequence of inputs to a sequence of outputs, with memory.
///
/// A reducer is the smallest useful adapter: it subscribes to bus paths, receives every event
/// as an input, and returns the events it wants to emit. `step` takes the input by value and
/// returns the next state, so the same reducer can be driven from a recording or from live
/// traffic with identical results.
pub trait PureReducer: Send + Sync + 'static {
    /// Everything the reducer remembers between inputs.
    type State: Default + Clone + Send + Sync + 'static;

    /// One event the reducer reacts to.
    type Input: Send + Sync + 'static;

    /// One value the reducer produces.
    type Output: Send + Sync + 'static;

    /// Fold one input into the next state and the outputs it produces.
    fn step(&self, state: &Self::State, input: Self::Input) -> (Self::State, Vec<Self::Output>);
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::super::error::AlgebraError;
    use super::super::http::{HttpMethod, HttpSpec};
    use super::super::types::{SchemaTag, ThingDelta, ThingKey};
    use super::{PollAdapter, PureReducer, StreamAdapter};

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid test key")
    }

    fn tag(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("valid test tag")
    }

    /// One item as returned by the toy remote API.
    #[derive(Debug, Clone, Deserialize)]
    struct RemoteItem {
        id: String,
        open: bool,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct ToyCommand {
        action: String,
    }

    #[derive(Debug, Default, Clone, PartialEq)]
    struct ToyState {
        polls: u64,
        seen: u64,
    }

    /// A poll adapter that reads a list of items and reports one upsert per item.
    struct ToyPoller;

    impl PollAdapter for ToyPoller {
        type State = ToyState;
        type Command = ToyCommand;

        fn poll_spec(&self) -> HttpSpec {
            HttpSpec::get("/v1/items").with_query("limit", "100")
        }

        fn decode_poll(
            &self,
            state: &Self::State,
            status: u16,
            body: &[u8],
        ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
            if status != 200 {
                return Err(AlgebraError::UnexpectedStatus {
                    status,
                    message: "poll failed".to_owned(),
                });
            }

            let items: Vec<RemoteItem> =
                serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                    message: err.to_string(),
                })?;

            let mut next = state.clone();
            next.polls += 1;
            next.seen += items.len() as u64;

            let deltas = items
                .into_iter()
                .map(|item| ThingDelta::Upsert {
                    key: key(&format!("doors/{}", item.id)),
                    schemas: vec![tag("cover@1")],
                    state: json!({ "open": item.open }),
                })
                .collect();

            Ok((next, deltas))
        }

        fn encode_command(
            &self,
            _state: &Self::State,
            key: &ThingKey,
            cmd: Self::Command,
        ) -> Result<HttpSpec, AlgebraError> {
            if !key.as_str().starts_with("doors/") {
                return Err(AlgebraError::UnknownThing { key: key.clone() });
            }
            HttpSpec::post_json(
                format!("/v1/items/{}/commands", key.as_str()),
                &json!({ "action": cmd.action }),
            )
        }
    }

    fn apply_upserts(deltas: &[ThingDelta]) -> Vec<(String, bool)> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key, state, .. } => Some((
                    key.as_str().to_owned(),
                    state
                        .get("open")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or_default(),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn poll_adapter_is_pure_and_replayable() {
        let adapter = ToyPoller;
        let state = ToyState::default();
        assert_eq!(state, ToyState::default());

        let body = br#"[{"id":"bay-1","open":true},{"id":"bay-2","open":false}]"#;
        let (next, deltas) = adapter.decode_poll(&state, 200, body).unwrap();

        assert_eq!(next.polls, 1);
        assert_eq!(next.seen, 2);
        assert_eq!(
            apply_upserts(&deltas),
            vec![
                ("doors/bay-1".to_owned(), true),
                ("doors/bay-2".to_owned(), false)
            ]
        );

        // The original state is untouched: replaying the same response gives the same result.
        assert_eq!(state, ToyState::default());
        let replayed = adapter.decode_poll(&state, 200, body).unwrap();
        assert_eq!(replayed, (next, deltas));
    }

    #[test]
    fn poll_adapter_reports_status_and_decode_failures() {
        let adapter = ToyPoller;
        let state = ToyState::default();

        let err = adapter.decode_poll(&state, 503, b"").unwrap_err();
        assert!(matches!(
            err,
            AlgebraError::UnexpectedStatus { status: 503, .. }
        ));

        let err = adapter.decode_poll(&state, 200, b"not json").unwrap_err();
        assert!(matches!(err, AlgebraError::Decode { .. }));
    }

    #[test]
    fn poll_adapter_encodes_commands_as_requests() {
        let adapter = ToyPoller;
        let state = ToyState::default();

        let spec = adapter
            .encode_command(
                &state,
                &key("doors/bay-1"),
                ToyCommand {
                    action: "open".to_owned(),
                },
            )
            .unwrap();

        assert_eq!(spec.method, HttpMethod::Post);
        assert_eq!(spec.relative_path, "/v1/items/doors/bay-1/commands");
        assert_eq!(
            spec.body.as_deref(),
            Some(br#"{"action":"open"}"#.as_slice())
        );
        spec.validate().unwrap();

        let err = adapter
            .encode_command(
                &state,
                &key("elsewhere/bay-1"),
                ToyCommand {
                    action: "open".to_owned(),
                },
            )
            .unwrap_err();
        assert!(matches!(err, AlgebraError::UnknownThing { .. }));
    }

    #[test]
    fn poll_adapter_commands_deserialize_from_json() {
        let cmd: ToyCommand = serde_json::from_str(r#"{"action":"close"}"#).unwrap();
        assert_eq!(cmd.action, "close");
    }

    #[test]
    fn default_command_response_accepts_2xx_and_keeps_state() {
        let adapter = ToyPoller;
        let state = ToyState { polls: 3, seen: 7 };

        let (next, deltas, value) = adapter
            .decode_command_response(&state, &key("doors/bay-1"), 200, br#"{"accepted":true}"#)
            .unwrap();
        assert_eq!(next, state);
        assert!(deltas.is_empty());
        assert_eq!(value, Some(json!({ "accepted": true })));

        let (next, deltas, value) = adapter
            .decode_command_response(&state, &key("doors/bay-1"), 204, b"")
            .unwrap();
        assert_eq!(next, state);
        assert!(deltas.is_empty());
        assert_eq!(value, Some(json!({ "ok": true })));
    }

    #[test]
    fn default_command_response_rejects_failures() {
        let adapter = ToyPoller;
        let state = ToyState::default();

        let err = adapter
            .decode_command_response(&state, &key("doors/bay-1"), 500, b"")
            .unwrap_err();
        match err {
            AlgebraError::UnexpectedStatus { status, message } => {
                assert_eq!(status, 500);
                assert!(message.contains("500"), "{message}");
            }
            other => panic!("wrong variant: {other:?}"),
        }

        let err = adapter
            .decode_command_response(&state, &key("doors/bay-1"), 200, b"<html>")
            .unwrap_err();
        assert!(matches!(err, AlgebraError::Decode { .. }));
    }

    #[derive(Debug, Default, Clone, PartialEq)]
    struct StreamState {
        last_seq: u64,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct ToyCommandWire {
        state: String,
    }

    /// A stream adapter that consumes newline-free JSON frames.
    struct ToyStreamer;

    impl StreamAdapter for ToyStreamer {
        type State = StreamState;
        type Frame = String;
        type Command = ToyCommandWire;

        fn decode_frame(
            &self,
            state: &Self::State,
            frame: Self::Frame,
        ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
            #[derive(Deserialize)]
            struct Frame {
                seq: u64,
                id: String,
                open: bool,
            }

            let frame: Frame =
                serde_json::from_str(&frame).map_err(|err| AlgebraError::Decode {
                    message: err.to_string(),
                })?;

            if frame.seq <= state.last_seq {
                return Ok((state.clone(), Vec::new()));
            }

            let next = StreamState {
                last_seq: frame.seq,
            };
            let delta = ThingDelta::Emit {
                key: key(&format!("doors/{}", frame.id)),
                schema: tag("cover@1"),
                payload: json!({ "open": frame.open, "seq": frame.seq }),
            };

            Ok((next, vec![delta]))
        }

        fn encode_command(
            &self,
            _state: &Self::State,
            key: &ThingKey,
            cmd: Self::Command,
        ) -> Result<Self::Frame, AlgebraError> {
            Ok(format!(
                r#"{{"target":"{}","set":"{}"}}"#,
                key.as_str(),
                cmd.state
            ))
        }
    }

    #[test]
    fn stream_adapter_folds_frames_and_ignores_stale_ones() {
        let adapter = ToyStreamer;
        let state = StreamState::default();

        let (next, deltas) = adapter
            .decode_frame(&state, r#"{"seq":1,"id":"bay-1","open":true}"#.to_owned())
            .unwrap();
        assert_eq!(next.last_seq, 1);
        assert_eq!(deltas.len(), 1);
        assert!(matches!(deltas[0], ThingDelta::Emit { .. }));
        assert_eq!(deltas[0].key().as_str(), "doors/bay-1");

        // A frame at or below the watermark produces nothing.
        let (same, deltas) = adapter
            .decode_frame(&next, r#"{"seq":1,"id":"bay-1","open":false}"#.to_owned())
            .unwrap();
        assert_eq!(same, next);
        assert!(deltas.is_empty());

        let err = adapter
            .decode_frame(&state, "garbage".to_owned())
            .unwrap_err();
        assert!(matches!(err, AlgebraError::Decode { .. }));
    }

    #[test]
    fn stream_adapter_encodes_commands_into_frames() {
        let adapter = ToyStreamer;
        let frame = adapter
            .encode_command(
                &StreamState::default(),
                &key("doors/bay-1"),
                ToyCommandWire {
                    state: "open".to_owned(),
                },
            )
            .unwrap();
        assert_eq!(frame, r#"{"target":"doors/bay-1","set":"open"}"#);
    }

    #[derive(Debug, Default, Clone, PartialEq)]
    struct SumState {
        total: i64,
        calls: u64,
    }

    /// A reducer that accumulates numbers and reports each running total.
    struct SumReducer {
        limit: i64,
    }

    impl PureReducer for SumReducer {
        type State = SumState;
        type Input = i64;
        type Output = String;

        fn step(
            &self,
            state: &Self::State,
            input: Self::Input,
        ) -> (Self::State, Vec<Self::Output>) {
            let total = state.total.saturating_add(input);
            let next = SumState {
                total,
                calls: state.calls + 1,
            };

            if total >= self.limit {
                (next, vec![format!("limit reached: {total}")])
            } else {
                (next, Vec::new())
            }
        }
    }

    #[test]
    fn reducer_folds_inputs_without_side_effects() {
        let reducer = SumReducer { limit: 5 };
        let mut state = SumState::default();
        let mut outputs = Vec::new();

        for input in [2, 2, 3] {
            let (next, produced) = reducer.step(&state, input);
            state = next;
            outputs.extend(produced);
        }

        assert_eq!(state, SumState { total: 7, calls: 3 });
        assert_eq!(outputs, vec!["limit reached: 7".to_owned()]);

        // The same inputs from the same start produce the same outputs: it is just a function.
        let mut replay = SumState::default();
        let mut replayed = Vec::new();
        for input in [2, 2, 3] {
            let (next, produced) = reducer.step(&replay, input);
            replay = next;
            replayed.extend(produced);
        }
        assert_eq!(replay, state);
        assert_eq!(replayed, outputs);
    }

    #[test]
    fn reducer_below_its_limit_emits_nothing() {
        let reducer = SumReducer { limit: 100 };
        let (state, outputs) = reducer.step(&SumState::default(), 1);
        assert_eq!(state.total, 1);
        assert!(outputs.is_empty());
    }
}
