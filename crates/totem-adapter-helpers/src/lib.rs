//! `totem-adapter-helpers`: Home-Assistant-style Helpers, Virtual Groups and Derived Sensors
//! as a single removable Totem Adapter, built strictly on the six core primitives.
//!
//! # What it provides
//!
//! | Area | Thing | State Fact | Request |
//! | --- | --- | --- | --- |
//! | Input helper | input boolean | `helper.boolean@1` (+ `switch@1` mirror) | `switch@1`, `helper.boolean@1`, `switch.toggle.request@1` |
//! | Input helper | input number | `helper.number@1` | `helper.number.request@1` |
//! | Input helper | input select | `helper.select@1` | `helper.select.request@1` |
//! | Input helper | counter | `helper.counter@1` | `helper.counter.request@1` |
//! | Input helper | timer | `helper.timer@1` + `timer.finished@1` | `helper.timer.request@1` |
//! | Virtual group | light / switch / binary sensor | `group.light@1`, `group.switch@1`, `group.binary_sensor@1` | `switch@1`, `brightness@1` (fan-out) |
//! | Derived sensor | utility meter | `utility.meter@1` | `utility.meter.request@1` |
//! | Derived sensor | aggregate | `derived.aggregate@1` | — |
//!
//! Every state Fact is `retained`, so a Flow attaching later still sees the current value.
//! Input booleans, numbers, selects, counters and timers also keep their value across a hub
//! restart through [`store::HelperStore`], so a switch that was on comes back on.
//! Every Request is validated before it changes anything and answers with either a correlated
//! Response carrying the new state or a correlated `adapter.error@1`.
//!
//! # Design notes
//!
//! - **Nothing is written into another adapter.** Groups and derived sensors only *observe*
//!   member/source Facts and *forward* Requests on the bus; the member's own owner answers.
//! - **Fan-out is bounded and loop-safe.** Nested groups are flattened to their leaf members
//!   before anything is installed, so a group observes and commands real member Things and a
//!   fan-out never targets another *group* of this adapter. One limiter is shared by every
//!   group and every Request, member count is capped by [`config::MAX_GROUP_MEMBERS`], and the
//!   whole helper dependency graph is proven acyclic at startup, so a group can never include
//!   itself or reach itself through another helper. Forwarded Requests inherit the caller's
//!   causality and carry constrained grants, so `totem-core`'s hop budget, loop detection and
//!   `deny_tainted_llm` still apply at the member. A member may still be another helper of this
//!   adapter (an input boolean accepts `switch@1`), so a fan-out can hand a Request back to
//!   this adapter's own handler pool — a bounded stall, never a deadlock.
//! - **Derived Facts keep their cause.** A group, aggregate or meter Fact is emitted as a
//!   child of the Fact that triggered it, so trace, hop budget and provenance survive.
//! - **Push or pull is hidden.** Timers and utility-meter cycles advance on `clock.tick@1`
//!   Facts, so they behave identically whether ticks are pushed or polled. A tick's own
//!   `emitted_at` is untrusted: anything further than [`config::DEFAULT_MAX_CLOCK_SKEW_SECS`] from
//!   wall-clock time is ignored rather than allowed to fire every timer or pin a meter cycle.
//! - **Meter resets never spike.** A source counter that drops to at most
//!   [`config::METER_RESET_FRACTION`] of its previous reading is treated as a reset and
//!   contributes its new absolute reading, never a negative delta; a smaller regression only
//!   re-baselines, so a rounding wobble cannot inject a whole meter reading into the total.
//!
//! # Prior art
//!
//! Behaviour was studied from Home Assistant's helper documentation (input boolean, input
//! number, input select, counter, timer, light group, utility meter and min/max sensor):
//! <https://www.home-assistant.io/integrations/#search/helper>. No code was copied; every
//! type, schema and algorithm here is original and expressed in Totem's own primitives.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod aggregate_sensor;
pub mod config;
pub mod counter;
pub mod error;
pub mod groups;
pub mod input_boolean;
pub mod input_number;
pub mod input_select;
pub mod names;
pub mod proxy;
pub mod schemas;
pub mod store;
pub mod timer;
pub mod utility_meter;

pub use adapter::build_adapter;
pub use config::HelpersConfig;
pub use error::{HelpersError, HelpersResult};
