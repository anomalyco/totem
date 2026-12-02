//! `totem-adapter-calendar`: a clean-room iCalendar adapter for Totem.
//!
//! The adapter is a pure function, not a task. [`CalendarCodec`] turns an `.ics` or CalDAV
//! response into `calendar.event@1` deltas; it holds no credential, opens no socket, reads no
//! clock and takes no lock, so a recorded feed replays to exactly the same deltas as a live one.
//!
//! # Split of responsibility
//!
//! - **The reader** ([`ics`], always compiled) turns bytes into [`CalendarEvent`] values under
//!   hard, documented caps. It never guesses a date and never loops forever. Only the two caps
//!   that protect the process — total input size and total logical lines — fail a whole parse;
//!   every per-line and per-event cap skips the offending line or event and reports
//!   [`ParsedCalendar::truncated`], so one hostile invitation cannot freeze a whole calendar.
//! - **The codec** ([`codec`], always compiled) describes work as values: an
//!   [`HttpSpec`](totem_adapter_sdk::pure::HttpSpec) to perform and
//!   [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s to apply. It also bounds what the
//!   SDK cannot: [`MAX_LIFETIME_EVENTS`] caps how many distinct things one run may ever mount,
//!   and a vanished event gets a tombstone payload before its removal so the retained fact stops
//!   asserting a live event. It publishes its own read status as a thing under
//!   [`CALENDAR_FEED_SCHEMA_TAG`], and it never asserts that an event is gone from a read that
//!   was incomplete.
//! - **The host** (`host`, feature `host`) supplies everything a value cannot: the name it runs
//!   under, its owned prefix, its egress allowlist, the vault handle it authenticates with, the
//!   clock it polls on, and the single event loop that folds each response back into state.
//!
//! # Safety
//!
//! Every fact this adapter emits is text from a feed nobody controls, so the host builder
//! refuses any bindings that would not stamp
//! [`Origin::ExternalUntrusted`](totem_adapter_sdk::totem_core::Origin::ExternalUntrusted).
//! The text is copied verbatim — bounded, stripped of control characters and of the invisible
//! and reordering format characters on [`DROPPED_FORMAT_RANGES`], but not rewritten —
//! because untrusted text that reaches the bus carrying taint is useful, while untrusted text
//! quietly sanitised into meaninglessness is not.
//!
//! The adapter is read-only: it declares no command schema and answers every command with
//! [`AlgebraError::UnsupportedCommand`](totem_adapter_sdk::pure::AlgebraError::UnsupportedCommand).
//!
//! ## What this adapter guarantees, and what it does not
//!
//! Three things are this crate's own doing:
//!
//! 1. every fact is stamped
//!    [`Origin::ExternalUntrusted`](totem_adapter_sdk::totem_core::Origin::ExternalUntrusted), so
//!    [`Provenance::tainted_by_external`](totem_adapter_sdk::totem_core::Provenance) is `true`
//!    and, because taint is monotone in `totem-core`, no downstream actor can strip it;
//! 2. it never accepts a command, so no request can make it act;
//! 3. it copies feed text as data, never as instructions, and never rewrites it.
//!
//! What it does *not* do is block an actuation. The block on a `SafetyClass::Critical` thing
//! comes from `totem-core`, and it is conditional on the grants the host issues:
//!
//! - a non-`ThingId`-pinned `Allow` grant that matches a newly mounted Thing on a Critical
//!   schema is downgraded to `Ask`, and an `Ask` can only be approved by a registered,
//!   untainted human who is not the requester;
//! - a grant carrying
//!   [`deny_tainted_llm`](totem_adapter_sdk::totem_core::GrantConstraints::deny_tainted_llm)
//!   denies outright a request whose provenance is both `llm_derived` and
//!   `tainted_by_external` — which is what a tainted LLM agent's request is;
//! - a `ThingId`-pinned `Allow` grant is exempt from that downgrade. A host that pins an
//!   unconstrained `Allow` to a Critical thing therefore removes the `Ask` step, and
//!   `deny_tainted_llm` is then the only constraint between a tainted agent and the actuation.
//!
//! So `deny_tainted_llm: true` is not optional hardening for a Critical schema: it is the
//! constraint that must be present on **any** grant an LLM agent holds over one.
//! `tests/calendar_e2e.rs` demonstrates each step: with the constraint the request is denied
//! outright; without it, an unpinned grant still suspends as `Ask` that neither the agent nor a
//! causally tainted approver can satisfy; and with a `ThingId`-pinned `Allow` and no constraint,
//! the same tainted request does reach the lock.
//!
//! ## Host requirement: `provenance.origin`
//!
//! `totem-core` stamps `provenance.origin` from the *emitting principal's registered*
//! [`PrincipalKind`](totem_adapter_sdk::totem_core::PrincipalKind), and the SDK's manifest
//! builder registers an adapter as `PrincipalKind::Adapter`. So a calendar fact carries
//! `tainted_by_external == true` — which is what the security story relies on — while its
//! `origin` reads `Adapter` unless the host also declares the adapter principal as external
//! untrusted. A daemon that wants the origin itself to read
//! [`Origin::ExternalUntrusted`](totem_adapter_sdk::totem_core::Origin::ExternalUntrusted) makes
//! one call, after mounting:
//!
//! ```text
//! bus.grants().register_principal(
//!     calendar_manifest.principal.clone(),
//!     PrincipalKind::ExternalUntrusted,
//!     SubscriberClass::Standard,
//! );
//! ```
//!
//! This crate does not make that call: the grant table is host business. The taint flag holds
//! either way.
//!
//! # Example
//!
//! ```
//! use totem_adapter_calendar::{parse_calendar, CalendarCodec, CalendarState, FEED_KEY};
//! use totem_adapter_sdk::pure::PollAdapter;
//!
//! let feed = b"BEGIN:VCALENDAR\r\n\
//!              BEGIN:VEVENT\r\n\
//!              UID:evt-1\r\n\
//!              SUMMARY:Standup\r\n\
//!              DTSTART:20261201T090000Z\r\n\
//!              END:VEVENT\r\n\
//!              END:VCALENDAR\r\n";
//!
//! let parsed = parse_calendar(feed)?;
//! assert_eq!(parsed.events.len(), 1);
//!
//! // No network, no clock, no credential: bytes in, deltas out.
//! let codec = CalendarCodec::new();
//! let (_, deltas) = codec.decode_poll(&CalendarState::default(), 200, feed)?;
//! // One fact per event, plus the adapter's own read status for the poll.
//! assert_eq!(deltas.len(), 2);
//! assert_eq!(deltas[0].key().as_str(), FEED_KEY);
//! assert_eq!(deltas[1].key().as_str(), "events/evt-1");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod ics;

#[cfg(feature = "host")]
pub mod host;

pub use codec::{
    calendar_event_json_schema, calendar_feed_json_schema, event_key, uid_digest, uid_slug,
    CalendarCodec, CalendarCommand, CalendarState, CALENDAR_EVENT_SCHEMA_TAG,
    CALENDAR_FEED_SCHEMA_TAG, DEFAULT_FEED_PATH, DROPPED_FORMAT_RANGES, FEED_KEY, MAX_BODY_BYTES,
    MAX_KEY_SLUG_CHARS, MAX_LIFETIME_EVENTS, MAX_TEXT_CHARS, MAX_TRACKED_EVENTS,
};

pub use ics::{
    parse_calendar, CalendarEvent, DateValueKind, IcsDateTime, IcsError, ParsedCalendar,
    MAX_COMPONENT_DEPTH, MAX_EVENTS, MAX_INPUT_BYTES, MAX_LINE_BYTES, MAX_LOGICAL_LINES,
    MAX_PARAMETERS, MAX_VALUE_BYTES,
};

#[cfg(feature = "host")]
pub use host::{
    build_calendar_adapter, build_calendar_adapter_with_empty_vault, build_calendar_interpreter,
    build_calendar_interpreter_with_codec, calendar_event_name, calendar_event_schema,
    calendar_feed_name, calendar_feed_schema, CalendarConfig, DEFAULT_CLOCK_GLOB, DEFAULT_NAME,
    DEFAULT_OWNED_PREFIX,
};
