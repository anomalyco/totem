//! Declarative configuration for the whole Helpers adapter, shared bounds, and the
//! cross-helper validation that must run before anything is mounted.
//!
//! Each helper type owns its own config struct and its own `validate()`; this module owns
//! the rules that only make sense across the whole adapter: every path must be a valid
//! absolute Totem path inside `owned_prefix`, no two helpers may claim the same path, every
//! display name must be printable, every collection must stay inside a hard cap, and the
//! virtual group graph must be acyclic.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use totem_adapter_sdk::totem_core::Path;

use crate::aggregate_sensor::AggregateSensorConfig;
use crate::counter::CounterConfig;
use crate::error::{HelpersError, HelpersResult};
use crate::groups::GroupConfig;
use crate::input_boolean::InputBooleanConfig;
use crate::input_number::InputNumberConfig;
use crate::input_select::InputSelectConfig;
use crate::proxy::ProxyConfig;
use crate::timer::TimerConfig;
use crate::utility_meter::UtilityMeterConfig;

/// Maximum length of a helper display name, in characters.
pub const MAX_NAME_LEN: usize = 128;

/// Maximum length of any configured path.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum number of helpers of one kind, bounding mount and subscription work.
pub const MAX_HELPERS_PER_KIND: usize = 256;

/// Maximum number of options an input select may allow.
pub const MAX_SELECT_OPTIONS: usize = 64;

/// Maximum number of members one virtual group may aggregate or fan out to.
pub const MAX_GROUP_MEMBERS: usize = 64;

/// Maximum number of sources one aggregate sensor may track.
pub const MAX_AGGREGATE_SOURCES: usize = 64;

/// Maximum number of member Requests a group fan-out runs concurrently, shared by every group.
///
/// Kept far below `totem_adapter_sdk::totem_core`'s per-principal pending-request cap so one fan-out can never
/// starve the adapter's other work, while still letting a large group make progress.
pub const MAX_FANOUT_CONCURRENCY: usize = 16;

/// Upper bound on a single member Request deadline during fan-out.
pub const MAX_FANOUT_DEADLINE_MS: u64 = 30_000;

/// Maximum duration a timer may be started for, in seconds (7 days).
pub const MAX_TIMER_DURATION_SECS: f64 = 604_800.0;

/// Default tolerated difference, in seconds, between a `clock.tick@1` payload's `emitted_at`
/// and wall-clock time (5 minutes).
///
/// A real clock adapter stamps its ticks with the current time, so anything further away than
/// this is not a clock: it is a spoofed or badly skewed tick. The default is deliberately far
/// shorter than the longest timer (7 days) and than every meter cycle, so no single tick can
/// fire every active timer or roll a meter into a far-future cycle.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Hard ceiling for a configured clock-skew window, in seconds (45 days).
///
/// A wider window is only ever needed to replay recorded time in a test; production
/// configurations should keep the default.
pub const MAX_CLOCK_SKEW_SECS_CEILING: i64 = 45 * 24 * 60 * 60;

/// Fraction of the previous reading below which a backwards meter reading counts as a genuine
/// counter reset rather than a small regression.
///
/// A source that re-publishes a slightly older value (rounding, a corrected reading) must not
/// add its whole absolute reading to the cycle total, so a small regression only re-baselines.
pub const METER_RESET_FRACTION: f64 = 0.5;

/// Path roots this adapter must never claim as its `owned_prefix`.
const RESERVED_PREFIXES: [&str; 2] = ["/system", "/adapters"];

/// Returns the trusted "now" carried by a `clock.tick@1` payload, or `None` when the tick's
/// own timestamp is implausible relative to `wall`.
///
/// Ticks are pushed by another adapter, so their `emitted_at` is untrusted input. Anything
/// further than `max_skew_secs` from wall-clock time is refused rather than clamped: clamping
/// would still let one bad tick move every timer and meter cycle forward.
pub fn trusted_tick_now(
    tick: DateTime<Utc>,
    wall: DateTime<Utc>,
    max_skew_secs: i64,
) -> Option<DateTime<Utc>> {
    let delta = tick.signed_duration_since(wall).num_seconds();
    if delta.abs() > max_skew_secs {
        None
    } else {
        Some(tick)
    }
}

/// Everything the Helpers adapter will mount and run.
///
/// `owned_prefix` is the subtree every helper Thing must live under; the adapter can only
/// mount, emit and answer inside it. Member and source paths of groups and derived sensors
/// are *observed* paths and may live anywhere the adapter holds a grant for.
#[derive(Debug, Clone, Default)]
pub struct HelpersConfig {
    /// Adapter name; must be a single valid path segment.
    pub adapter_name: String,
    /// Tolerated difference, in seconds, between a tick's `emitted_at` and wall-clock time.
    ///
    /// Defaults to [`DEFAULT_MAX_CLOCK_SKEW_SECS`]. Widen it only to replay recorded time.
    pub max_clock_skew_secs: i64,
    /// Subtree every helper Thing must live under.
    pub owned_prefix: String,
    /// Input boolean helpers.
    pub input_booleans: Vec<InputBooleanConfig>,
    /// Input number helpers.
    pub input_numbers: Vec<InputNumberConfig>,
    /// Input select helpers.
    pub input_selects: Vec<InputSelectConfig>,
    /// Counter helpers.
    pub counters: Vec<CounterConfig>,
    /// Timer helpers.
    pub timers: Vec<TimerConfig>,
    /// Virtual groups (light, switch and binary-sensor kinds).
    pub groups: Vec<GroupConfig>,
    /// Utility meters.
    pub utility_meters: Vec<UtilityMeterConfig>,
    /// Aggregate (min/max/mean/sum) sensors.
    pub aggregate_sensors: Vec<AggregateSensorConfig>,
    /// Virtual proxy helpers (mirroring, failover, transforms, and safe request forwarding).
    pub proxies: Vec<ProxyConfig>,
    /// File the values helpers hold are kept in across a restart (see [`crate::store`]).
    ///
    /// `None` keeps them only while the adapter runs.
    pub state_file: Option<std::path::PathBuf>,
    /// How often a store that could not write its file tries again on its own, so the
    /// integration recovers once the data folder can be written again. `None` is
    /// [`crate::store::SAVE_RETRY_EVERY`].
    pub save_retry_every: Option<std::time::Duration>,
}

impl HelpersConfig {
    /// Creates an empty configuration owning `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            adapter_name: "helpers".to_owned(),
            owned_prefix: owned_prefix.into(),
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            ..Self::default()
        }
    }

    /// Overrides the tolerated clock skew, in seconds.
    ///
    /// Only widen this to replay recorded time in a test; a wide window lets one tick fire
    /// every active timer and roll every meter cycle forward.
    pub fn with_max_clock_skew_secs(mut self, max_clock_skew_secs: i64) -> Self {
        self.max_clock_skew_secs = max_clock_skew_secs;
        self
    }

    /// Overrides the adapter name (and therefore its `/adapters/<name>` principal).
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Keeps the values helpers hold in `file`, so they come back as they were after a restart.
    pub fn with_state_file(mut self, file: impl Into<std::path::PathBuf>) -> Self {
        self.state_file = Some(file.into());
        self
    }

    /// Overrides how often a store that could not write tries again on its own (see
    /// [`crate::store`]). Only a test shortens it.
    pub fn with_save_retry_every(mut self, every: std::time::Duration) -> Self {
        self.save_retry_every = Some(every);
        self
    }

    /// Adds an input boolean helper.
    pub fn with_input_boolean(mut self, cfg: InputBooleanConfig) -> Self {
        self.input_booleans.push(cfg);
        self
    }

    /// Adds an input number helper.
    pub fn with_input_number(mut self, cfg: InputNumberConfig) -> Self {
        self.input_numbers.push(cfg);
        self
    }

    /// Adds an input select helper.
    pub fn with_input_select(mut self, cfg: InputSelectConfig) -> Self {
        self.input_selects.push(cfg);
        self
    }

    /// Adds a counter helper.
    pub fn with_counter(mut self, cfg: CounterConfig) -> Self {
        self.counters.push(cfg);
        self
    }

    /// Adds a timer helper.
    pub fn with_timer(mut self, cfg: TimerConfig) -> Self {
        self.timers.push(cfg);
        self
    }

    /// Adds a virtual group.
    pub fn with_group(mut self, cfg: GroupConfig) -> Self {
        self.groups.push(cfg);
        self
    }

    /// Adds a utility meter.
    pub fn with_utility_meter(mut self, cfg: UtilityMeterConfig) -> Self {
        self.utility_meters.push(cfg);
        self
    }

    /// Adds an aggregate sensor.
    pub fn with_aggregate_sensor(mut self, cfg: AggregateSensorConfig) -> Self {
        self.aggregate_sensors.push(cfg);
        self
    }

    /// Adds a virtual proxy helper.
    pub fn with_proxy(mut self, cfg: ProxyConfig) -> Self {
        self.proxies.push(cfg);
        self
    }

    /// Returns every helper Thing path this configuration would mount, in declaration order.
    pub fn helper_paths(&self) -> Vec<&str> {
        let mut paths = Vec::new();
        for cfg in &self.input_booleans {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.input_numbers {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.input_selects {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.counters {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.timers {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.groups {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.utility_meters {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.aggregate_sensors {
            paths.push(cfg.path.as_str());
        }
        for cfg in &self.proxies {
            paths.push(cfg.path.as_str());
        }
        paths
    }

    /// Validates the whole configuration, including cross-helper rules.
    ///
    /// # Errors
    ///
    /// Returns the first violation found: an unusable `owned_prefix`, a path outside it, a
    /// duplicate path, an over-long or unprintable name, an over-large collection, a
    /// per-helper bound violation, or a cycle in the virtual group graph.
    pub fn validate(&self) -> HelpersResult<()> {
        validate_adapter_name(&self.adapter_name)?;
        let prefix = validate_owned_prefix(&self.owned_prefix)?;

        let kinds: [(&str, usize); 9] = [
            ("input booleans", self.input_booleans.len()),
            ("input numbers", self.input_numbers.len()),
            ("input selects", self.input_selects.len()),
            ("counters", self.counters.len()),
            ("timers", self.timers.len()),
            ("groups", self.groups.len()),
            ("utility meters", self.utility_meters.len()),
            ("aggregate sensors", self.aggregate_sensors.len()),
            ("proxies", self.proxies.len()),
        ];
        for (what, actual) in kinds {
            if actual > MAX_HELPERS_PER_KIND {
                return Err(HelpersError::TooMany {
                    what,
                    actual,
                    max: MAX_HELPERS_PER_KIND,
                });
            }
        }

        let mut seen: BTreeSet<String> = BTreeSet::new();
        for path in self.helper_paths() {
            let parsed = parse_path(path)?;
            if !parsed.is_under(&prefix) {
                return Err(HelpersError::OutsideOwnedPrefix {
                    path: path.to_owned(),
                    prefix: prefix.as_str().to_owned(),
                });
            }
            if parsed == prefix {
                return Err(HelpersError::InvalidPath {
                    path: path.to_owned(),
                    reason: "a helper cannot occupy the owned prefix itself".to_owned(),
                });
            }
            if !seen.insert(path.to_owned()) {
                return Err(HelpersError::DuplicatePath(path.to_owned()));
            }
        }

        for cfg in &self.input_booleans {
            cfg.validate()?;
        }
        for cfg in &self.input_numbers {
            cfg.validate()?;
        }
        for cfg in &self.input_selects {
            cfg.validate()?;
        }
        for cfg in &self.counters {
            cfg.validate()?;
        }
        for cfg in &self.timers {
            cfg.validate()?;
        }
        for cfg in &self.groups {
            cfg.validate()?;
        }
        for cfg in &self.utility_meters {
            cfg.validate()?;
        }
        for cfg in &self.aggregate_sensors {
            cfg.validate()?;
        }
        for cfg in &self.proxies {
            cfg.validate()?;
        }

        if self.max_clock_skew_secs < 1 || self.max_clock_skew_secs > MAX_CLOCK_SKEW_SECS_CEILING {
            return Err(HelpersError::Config(format!(
                "max_clock_skew_secs {} must be between 1 and {MAX_CLOCK_SKEW_SECS_CEILING}",
                self.max_clock_skew_secs
            )));
        }

        validate_group_graph(&self.groups)?;
        validate_dependency_graph(self)?;
        // Prove the groups can actually be flattened, so `build_adapter` can never fail after
        // validation has already passed.
        crate::groups::expand_nested_groups(&self.groups)?;
        Ok(())
    }
}

impl HelpersConfig {
    /// This configuration without the groups that could not run, and each of those by path
    /// with why.
    ///
    /// A group fails on its own (a member it cannot read, too many members) or by containing
    /// itself, directly or through other groups; every group on such a loop is left out. One
    /// bad group must never stop every other helper, so the adapter is built from what is
    /// left and the hub says which group it left out.
    pub fn without_broken_groups(mut self) -> (Self, Vec<(String, String)>) {
        let mut left_out: Vec<(String, String)> = Vec::new();
        self.groups.retain(|group| match group.validate() {
            Ok(()) => true,
            Err(err) => {
                left_out.push((group.path.clone(), err.to_string()));
                false
            }
        });
        let looping: BTreeSet<String> = self
            .groups
            .iter()
            .filter(|group| reaches_itself(&self.groups, group.path.as_str()))
            .map(|group| group.path.clone())
            .collect();
        self.groups.retain(|group| {
            if !looping.contains(&group.path) {
                return true;
            }
            let why = if group.members.iter().any(|m| m.path == group.path) {
                format!("group '{}' includes itself", group.path)
            } else {
                format!("group '{}' includes itself through another group", group.path)
            };
            left_out.push((group.path.clone(), why));
            false
        });
        // A group whose members cannot be flattened (nested too deep, too many in all).
        // The group to leave out is the one without which they can be, or failing that the
        // first one without which the problem changes.
        while let Err(err) = crate::groups::expand_nested_groups(&self.groups) {
            let without = |index: usize| -> Vec<GroupConfig> {
                let mut rest = self.groups.clone();
                rest.remove(index);
                rest
            };
            let fixes = (0..self.groups.len())
                .find(|&index| crate::groups::expand_nested_groups(&without(index)).is_ok());
            let changes = || {
                (0..self.groups.len()).find(|&index| {
                    crate::groups::expand_nested_groups(&without(index))
                        .err()
                        .is_none_or(|other| other != err)
                })
            };
            let Some(index) = fixes.or_else(changes) else {
                break;
            };
            let group = self.groups.remove(index);
            left_out.push((group.path, err.to_string()));
        }
        left_out.sort();
        (self, left_out)
    }
}

/// Whether the group at `start` contains itself, directly or through other groups in `groups`.
fn reaches_itself(groups: &[GroupConfig], start: &str) -> bool {
    let members = |path: &str| -> Vec<String> {
        groups
            .iter()
            .find(|group| group.path == path)
            .map(|group| group.members.iter().map(|m| m.path.clone()).collect())
            .unwrap_or_default()
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack = members(start);
    while let Some(at) = stack.pop() {
        if at == start {
            return true;
        }
        if seen.insert(at.clone()) {
            stack.extend(members(&at));
        }
    }
    false
}

/// Validates an adapter name as a single path segment.
pub fn validate_adapter_name(name: &str) -> HelpersResult<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(HelpersError::Config(
            "adapter name must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_NAME_LEN {
        return Err(HelpersError::TooMany {
            what: "adapter name length",
            actual: trimmed.len(),
            max: MAX_NAME_LEN,
        });
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(HelpersError::Config(format!(
            "adapter name '{trimmed}' must be a single valid path segment"
        )));
    }
    // Prove the derived principal is constructible, so `build_adapter` can never fail on a name
    // that validation accepted (leading/trailing whitespace, "." and ".." are all rejected by
    // `Path`).
    if trimmed != name {
        return Err(HelpersError::Config(format!(
            "adapter name '{name}' must not start or end with whitespace"
        )));
    }
    totem_adapter_sdk::totem_core::PrincipalId::new(format!("/adapters/{name}")).map_err(|err| {
        HelpersError::Config(format!(
            "adapter name '{name}' is not a valid principal: {err}"
        ))
    })?;
    Ok(())
}

/// Validates `owned_prefix` as a non-root absolute Totem path that is not a reserved subtree.
pub fn validate_owned_prefix(raw: &str) -> HelpersResult<Path> {
    let parsed = parse_path(raw)?;
    if parsed.as_str() == "/" {
        return Err(HelpersError::Config(
            "owned_prefix must not be the root path".to_owned(),
        ));
    }
    for reserved in RESERVED_PREFIXES {
        if parsed.is_under(&Path::new(reserved).expect("static reserved path is valid")) {
            return Err(HelpersError::Config(format!(
                "owned_prefix '{raw}' must not claim the reserved subtree '{reserved}'"
            )));
        }
    }
    Ok(parsed)
}

/// Parses and length-checks a configured path.
pub fn parse_path(raw: &str) -> HelpersResult<Path> {
    if raw.len() > MAX_PATH_LEN {
        return Err(HelpersError::TooMany {
            what: "path length",
            actual: raw.len(),
            max: MAX_PATH_LEN,
        });
    }
    Path::new(raw).map_err(|err| HelpersError::InvalidPath {
        path: raw.to_owned(),
        reason: err.to_string(),
    })
}

/// Validates a helper display name: something visible, printable, and within
/// [`MAX_NAME_LEN`] characters (a name in any language counts by its characters, not bytes).
pub fn validate_name(name: &str) -> HelpersResult<()> {
    let invisible = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\u{00ad}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{206f}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            )
    };
    if name.chars().all(invisible) {
        return Err(HelpersError::InvalidName(
            "name must not be empty".to_owned(),
        ));
    }
    let length = name.chars().count();
    if length > MAX_NAME_LEN {
        return Err(HelpersError::TooMany {
            what: "name length",
            actual: length,
            max: MAX_NAME_LEN,
        });
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(HelpersError::InvalidName(
            "name must not contain control characters".to_owned(),
        ));
    }
    if name.trim() != name {
        return Err(HelpersError::InvalidName(
            "name must not start or end with whitespace".to_owned(),
        ));
    }
    Ok(())
}

/// Rejects a group graph that contains a cycle, including a group that lists itself.
///
/// Groups compose: a member path may be another configured group, and that group's fan-out
/// will forward to its own members. A cycle would make a single `switch@1` Request echo
/// between groups forever, so it is refused before the adapter ever starts.
pub fn validate_group_graph(groups: &[GroupConfig]) -> HelpersResult<()> {
    let group_paths: BTreeSet<&str> = groups.iter().map(|g| g.path.as_str()).collect();
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    for group in groups {
        let mut members = Vec::new();
        for member in &group.members {
            let member_path = member.path.as_str();
            if member_path == group.path.as_str() {
                return Err(HelpersError::GroupCycle(format!(
                    "group '{}' includes itself",
                    group.path
                )));
            }
            if group_paths.contains(member_path) {
                members.push(member_path);
            }
        }
        edges.insert(group.path.as_str(), members);
    }
    reject_cycles(&group_paths, &edges)
}

/// Rejects any cycle in the *whole* helper dependency graph.
///
/// A group may observe a derived sensor, a derived sensor may read a group's aggregate, and a
/// utility meter reads a source. Any of those edges pointing back at a helper that feeds it
/// would make two helpers trigger each other forever, so the graph over every helper path —
/// group members, aggregate sources and meter sources alike — must be acyclic.
pub fn validate_dependency_graph(config: &HelpersConfig) -> HelpersResult<()> {
    let nodes: BTreeSet<&str> = config.helper_paths().into_iter().collect();
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();

    for group in &config.groups {
        edges.insert(
            group.path.as_str(),
            group
                .members
                .iter()
                .map(|m| m.path.as_str())
                .filter(|p| nodes.contains(p))
                .collect(),
        );
    }
    for sensor in &config.aggregate_sensors {
        edges.insert(
            sensor.path.as_str(),
            sensor
                .sources
                .iter()
                .map(|s| s.path.as_str())
                .filter(|p| nodes.contains(p))
                .collect(),
        );
    }
    for meter in &config.utility_meters {
        edges.insert(
            meter.path.as_str(),
            if nodes.contains(meter.source_path.as_str()) {
                vec![meter.source_path.as_str()]
            } else {
                Vec::new()
            },
        );
    }
    for proxy in &config.proxies {
        let mut deps = Vec::new();
        if nodes.contains(proxy.target.as_str()) {
            deps.push(proxy.target.as_str());
        }
        if let Some(fallback) = &proxy.fallback {
            if nodes.contains(fallback.as_str()) {
                deps.push(fallback.as_str());
            }
        }
        edges.insert(proxy.path.as_str(), deps);
    }

    reject_cycles(&nodes, &edges)
}

/// Iterative depth-first cycle detection over `nodes` and `edges`.
///
/// `state` is 0 = unvisited, 1 = on the current path, 2 = fully explored. An edge back to a
/// node currently on the path is a cycle.
fn reject_cycles<'a>(
    nodes: &BTreeSet<&'a str>,
    edges: &HashMap<&'a str, Vec<&'a str>>,
) -> HelpersResult<()> {
    let mut state: HashMap<&str, u8> = HashMap::new();
    for start in nodes.iter().copied() {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        state.insert(start, 1);
        while let Some((node, idx)) = stack.last_mut() {
            let node = *node;
            let neighbours = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if *idx >= neighbours.len() {
                state.insert(node, 2);
                stack.pop();
                continue;
            }
            let next = neighbours[*idx];
            *idx += 1;
            match state.get(next).copied().unwrap_or(0) {
                1 => {
                    return Err(HelpersError::GroupCycle(format!(
                        "helper '{start}' reaches itself through '{next}'"
                    )));
                }
                0 => {
                    state.insert(next, 1);
                    stack.push((next, 0));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::{GroupKind, GroupMember};

    fn group(path: &str, members: &[&str]) -> GroupConfig {
        GroupConfig::new(
            path,
            "test group",
            GroupKind::Switch,
            members
                .iter()
                .map(|m| GroupMember::switch(*m))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn rejects_paths_outside_the_owned_prefix() {
        let cfg = HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            "/elsewhere/guest_mode",
            "Guest Mode",
            false,
        ));
        let err = cfg.validate().unwrap_err();
        assert!(
            matches!(err, HelpersError::OutsideOwnedPrefix { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_duplicate_paths_across_kinds() {
        let cfg = HelpersConfig::new("/helpers")
            .with_input_boolean(InputBooleanConfig::new(
                "/helpers/shared",
                "Guest Mode",
                false,
            ))
            .with_counter(CounterConfig::new("/helpers/shared", "Shared"));
        assert!(matches!(
            cfg.validate().unwrap_err(),
            HelpersError::DuplicatePath(_)
        ));
    }

    #[test]
    fn rejects_root_owned_prefix_and_bad_names() {
        assert!(validate_owned_prefix("/").is_err());
        assert!(validate_owned_prefix("helpers").is_err());
        assert!(validate_owned_prefix("/system").is_err());
        assert!(validate_owned_prefix("/system/bus").is_err());
        assert!(validate_owned_prefix("/adapters/helpers").is_err());
        assert!(validate_owned_prefix("/helpers").is_ok());
        assert!(validate_adapter_name("has/slash").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_name(" padded ").is_err());
        assert!(validate_name("ok name").is_ok());
    }

    #[test]
    fn a_name_in_any_language_fits_by_its_characters_and_an_invisible_one_is_refused() {
        // Forty emoji are 160 bytes, but forty characters: well within the limit.
        assert!(validate_name(&"💡".repeat(40)).is_ok());
        assert!(validate_name("Bob's lamp").is_ok());
        assert!(validate_name("غرفة النوم").is_ok());
        assert!(validate_name(&"é".repeat(MAX_NAME_LEN)).is_ok());
        assert!(validate_name(&"é".repeat(MAX_NAME_LEN + 1)).is_err());
        assert!(validate_name("\u{200b}").is_err());
        assert!(validate_name("\u{200b}\u{feff}").is_err());
    }

    #[test]
    fn rejects_a_tick_far_from_wall_clock() {
        let wall = DateTime::<Utc>::UNIX_EPOCH;
        let skew = DEFAULT_MAX_CLOCK_SKEW_SECS;
        assert!(trusted_tick_now(wall, wall, skew).is_some());
        assert!(trusted_tick_now(wall + chrono::Duration::seconds(120), wall, skew).is_some());
        assert!(trusted_tick_now(wall - chrono::Duration::seconds(120), wall, skew).is_some());
        let far_future = wall + chrono::Duration::seconds(skew + 1);
        assert!(trusted_tick_now(far_future, wall, skew).is_none());
        let far_past = wall - chrono::Duration::seconds(skew + 1);
        assert!(trusted_tick_now(far_past, wall, skew).is_none());
        // A week ahead is longer than any timer or meter cycle, so the DEFAULT window must
        // refuse it: one such tick must never fire every timer or roll every meter forward.
        let week = wall + chrono::Duration::days(7);
        assert!(trusted_tick_now(week, wall, skew).is_none());
    }

    #[test]
    fn rejects_an_out_of_range_clock_skew() {
        let cfg = HelpersConfig::new("/helpers").with_max_clock_skew_secs(0);
        assert!(cfg.validate().is_err());
        let cfg = HelpersConfig::new("/helpers")
            .with_max_clock_skew_secs(MAX_CLOCK_SKEW_SECS_CEILING + 1);
        assert!(cfg.validate().is_err());
        assert!(HelpersConfig::new("/helpers").validate().is_ok());
    }

    #[test]
    fn rejects_two_aggregate_sensors_that_read_each_other() {
        use crate::aggregate_sensor::{AggregateSensorConfig, AggregateSource};

        let a = AggregateSensorConfig::new(
            "/helpers/a",
            "A",
            vec![
                AggregateSource::temperature("/sensors/temp"),
                AggregateSource::new("/helpers/b", crate::schemas::derived_aggregate(), "sum"),
            ],
        );
        let b = AggregateSensorConfig::new(
            "/helpers/b",
            "B",
            vec![AggregateSource::new(
                "/helpers/a",
                crate::schemas::derived_aggregate(),
                "sum",
            )],
        );
        let cfg = HelpersConfig::new("/helpers")
            .with_aggregate_sensor(a)
            .with_aggregate_sensor(b);
        assert!(matches!(
            cfg.validate().unwrap_err(),
            HelpersError::GroupCycle(_)
        ));
    }

    #[test]
    fn allows_a_derived_sensor_that_reads_a_group() {
        use crate::aggregate_sensor::{AggregateSensorConfig, AggregateSource};

        let group_cfg = group("/helpers/g", &["/home/outside/lamp"]);
        let sensor = AggregateSensorConfig::new(
            "/helpers/s",
            "S",
            vec![AggregateSource::new(
                "/helpers/g",
                crate::schemas::group_switch(),
                "on_count",
            )],
        );
        let cfg = HelpersConfig::new("/helpers")
            .with_group(group_cfg)
            .with_aggregate_sensor(sensor);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_traversal_and_oversized_paths() {
        assert!(parse_path("/helpers/../etc").is_err());
        assert!(parse_path("/helpers//double").is_err());
        let long = format!("/helpers/{}", "a".repeat(MAX_PATH_LEN));
        assert!(matches!(
            parse_path(&long).unwrap_err(),
            HelpersError::TooMany { .. }
        ));
    }

    #[test]
    fn rejects_self_including_group() {
        let groups = vec![group("/helpers/g", &["/helpers/g"])];
        let err = validate_group_graph(&groups).unwrap_err();
        assert!(matches!(err, HelpersError::GroupCycle(_)), "{err:?}");
    }

    #[test]
    fn rejects_two_group_cycle_and_allows_a_chain() {
        let cyclic = vec![
            group("/helpers/a", &["/helpers/b"]),
            group("/helpers/b", &["/helpers/a"]),
        ];
        assert!(matches!(
            validate_group_graph(&cyclic).unwrap_err(),
            HelpersError::GroupCycle(_)
        ));

        let chain = vec![
            group("/helpers/a", &["/helpers/b"]),
            group("/helpers/b", &["/home/outside/lamp"]),
        ];
        assert!(validate_group_graph(&chain).is_ok());
    }

    #[test]
    fn rejects_three_group_cycle() {
        let cyclic = vec![
            group("/helpers/a", &["/helpers/b"]),
            group("/helpers/b", &["/helpers/c"]),
            group("/helpers/c", &["/helpers/a"]),
        ];
        assert!(matches!(
            validate_group_graph(&cyclic).unwrap_err(),
            HelpersError::GroupCycle(_)
        ));
    }

    #[test]
    fn empty_configuration_is_valid() {
        assert!(HelpersConfig::new("/helpers").validate().is_ok());
    }
}
