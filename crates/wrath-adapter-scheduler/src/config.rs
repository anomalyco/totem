//! Top-level adapter configuration and the cross-schedule validation that must run before
//! anything is mounted.
//!
//! A [`SchedulerConfig`] owns one adapter name, one owned prefix, any number of weekly schedules
//! and any number of waste schedules. Validation here is deliberately stricter than the child
//! validators: every Thing path must be inside the owned prefix, no two Things may claim the same
//! path, the reserved `/system` and `/adapters` subtrees are refused, and every target an action
//! names is already a validated Wrath path and schema tag.

use std::collections::BTreeSet;

use crate::actions::{validate_adapter_name, validate_wrath_path};
use crate::error::SchedulerError;
use crate::schedule::ScheduleConfig;
use crate::waste::WasteScheduleConfig;

/// Default adapter name.
pub const DEFAULT_ADAPTER_NAME: &str = "scheduler";

/// Default owned prefix.
pub const DEFAULT_OWNED_PREFIX: &str = "/automation";

/// Maximum number of weekly schedules.
pub const MAX_SCHEDULES: usize = 64;

/// Maximum number of waste schedules.
pub const MAX_WASTE_SCHEDULES: usize = 64;

/// Maximum number of waste collections across every waste schedule.
pub const MAX_TOTAL_COLLECTIONS: usize = 256;

/// Roots this adapter must never claim as its owned prefix.
const RESERVED_PREFIXES: [&str; 2] = ["/system", "/adapters"];

/// Everything the scheduler adapter will mount and run.
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    /// Adapter name; becomes the `/adapters/<name>` principal segment.
    pub adapter_name: String,
    #[cfg(feature = "host")]
    /// Private runtime checkpoint in the hub's data directory, when configured.
    pub state_file: Option<std::path::PathBuf>,
    /// Subtree every schedule and collection Thing must live under.
    pub owned_prefix: String,
    /// Weekly time-block schedules.
    pub schedules: Vec<ScheduleConfig>,
    /// Waste collection schedules.
    pub waste_schedules: Vec<WasteScheduleConfig>,
}

impl SchedulerConfig {
    /// Builds an empty configuration with the default adapter name and prefix.
    pub fn new() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_owned(),
            #[cfg(feature = "host")]
            state_file: None,
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            schedules: Vec::new(),
            waste_schedules: Vec::new(),
        }
    }

    /// Overrides the adapter name.
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned prefix.
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Adds a weekly schedule.
    pub fn with_schedule(mut self, schedule: ScheduleConfig) -> Self {
        self.schedules.push(schedule);
        self
    }

    /// Adds a waste schedule.
    pub fn with_waste_schedule(mut self, schedule: WasteScheduleConfig) -> Self {
        self.waste_schedules.push(schedule);
        self
    }

    /// Validates every child plus the cross-schedule invariants.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        validate_adapter_name(&self.adapter_name)?;
        validate_wrath_path(&self.owned_prefix)?;
        if self.owned_prefix == "/" {
            return Err(SchedulerError::InvalidConfig(
                "owned_prefix must not be the tree root".to_owned(),
            ));
        }
        for reserved in RESERVED_PREFIXES {
            if is_under(reserved, &self.owned_prefix) {
                return Err(SchedulerError::InvalidConfig(format!(
                    "owned_prefix {:?} is inside the reserved subtree {reserved:?}",
                    self.owned_prefix
                )));
            }
        }
        if self.schedules.len() > MAX_SCHEDULES {
            return Err(SchedulerError::TooMany {
                field: "weekly schedules",
                count: self.schedules.len(),
                max: MAX_SCHEDULES,
            });
        }
        if self.waste_schedules.len() > MAX_WASTE_SCHEDULES {
            return Err(SchedulerError::TooMany {
                field: "waste schedules",
                count: self.waste_schedules.len(),
                max: MAX_WASTE_SCHEDULES,
            });
        }

        let mut claimed_paths = BTreeSet::new();
        for schedule in &self.schedules {
            schedule.validate()?;
            if !is_under(&self.owned_prefix, &schedule.path) {
                return Err(SchedulerError::InvalidConfig(format!(
                    "schedule path {:?} is outside owned_prefix {:?}",
                    schedule.path, self.owned_prefix
                )));
            }
            if !claimed_paths.insert(schedule.path.clone()) {
                return Err(SchedulerError::Duplicate {
                    field: "Thing path",
                    value: schedule.path.clone(),
                });
            }
        }

        let mut collections = 0usize;
        for waste in &self.waste_schedules {
            waste.validate()?;
            if !is_under(&self.owned_prefix, &waste.path) {
                return Err(SchedulerError::InvalidConfig(format!(
                    "waste path {:?} is outside owned_prefix {:?}",
                    waste.path, self.owned_prefix
                )));
            }
            for collection in &waste.collections {
                collections = collections.saturating_add(1);
                let path = waste.collection_path(&collection.key);
                if !claimed_paths.insert(path.clone()) {
                    return Err(SchedulerError::Duplicate {
                        field: "Thing path",
                        value: path,
                    });
                }
            }
        }
        if collections > MAX_TOTAL_COLLECTIONS {
            return Err(SchedulerError::TooMany {
                field: "waste collections",
                count: collections,
                max: MAX_TOTAL_COLLECTIONS,
            });
        }
        Ok(())
    }

    /// Returns every distinct `(target_path, schema)` pair a configured action names.
    ///
    /// The host shell uses this to add one narrow `Request` grant per target instead of a blanket
    /// grant over the whole tree.
    pub fn action_targets(&self) -> Vec<(String, String)> {
        let mut targets = BTreeSet::new();
        for schedule in &self.schedules {
            for slot in &schedule.slots {
                for action in slot.actions.iter().chain(slot.end_actions.iter()) {
                    targets.insert((action.target_path.clone(), action.schema.clone()));
                }
            }
        }
        for waste in &self.waste_schedules {
            for collection in &waste.collections {
                for action in &collection.reminder_actions {
                    targets.insert((action.target_path.clone(), action.schema.clone()));
                }
            }
        }
        targets.into_iter().collect()
    }
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns whether `path` is `prefix` or nested under it.
fn is_under(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ActionConfig;
    use crate::schedule::{SlotConfig, TransitionKind};
    use crate::time::{CivilDate, MinuteOfDay, UtcOffset, Weekday, WeekdayMask};
    use crate::waste::{Recurrence, WasteCollectionConfig, WasteKind};
    use serde_json::json;

    fn utc() -> UtcOffset {
        UtcOffset::utc()
    }

    fn schedule(path: &str) -> ScheduleConfig {
        ScheduleConfig::new(path, "Schedule", utc()).with_slot(
            SlotConfig::new(
                "slot",
                WeekdayMask::from_days([Weekday::Monday]),
                MinuteOfDay::parse("07:00").expect("valid time"),
                MinuteOfDay::parse("08:00").expect("valid time"),
            )
            .with_action(ActionConfig::new(
                "/devices/lamp",
                "switch@1",
                json!({"on": true}),
            )),
        )
    }

    fn waste(path: &str) -> WasteScheduleConfig {
        WasteScheduleConfig::new(path, "Waste", utc()).with_collection(WasteCollectionConfig::new(
            "trash",
            WasteKind::Trash,
            "Trash",
            Recurrence::Weekly {
                weekday: Weekday::Monday,
            },
        ))
    }

    #[test]
    fn paths_must_live_inside_the_owned_prefix() {
        let config = SchedulerConfig::new()
            .with_owned_prefix("/automation")
            .with_schedule(schedule("/elsewhere/morning"));
        assert!(config.validate().is_err());
    }

    #[test]
    fn duplicate_thing_paths_are_rejected() {
        let config = SchedulerConfig::new()
            .with_owned_prefix("/automation")
            .with_schedule(schedule("/automation/morning"))
            .with_waste_schedule(waste("/automation"));
        // The waste collection sits at /automation/trash, so this is not yet a duplicate.
        assert!(config.validate().is_ok());

        let config = config.with_schedule(schedule("/automation/trash"));
        assert!(config.validate().is_err());
    }

    #[test]
    fn reserved_prefixes_are_refused() {
        let config = SchedulerConfig::new().with_owned_prefix("/system/schedules");
        assert!(config.validate().is_err());
        let config = SchedulerConfig::new().with_owned_prefix("/adapters/mine");
        assert!(config.validate().is_err());
    }

    #[test]
    fn action_targets_are_deduplicated() {
        let config = SchedulerConfig::new()
            .with_owned_prefix("/automation")
            .with_schedule(schedule("/automation/one"))
            .with_schedule(schedule("/automation/two"));
        assert_eq!(
            config.action_targets(),
            vec![("/devices/lamp".to_owned(), "switch@1".to_owned())]
        );
    }

    #[test]
    fn transition_kinds_stay_stable() {
        assert_eq!(TransitionKind::Start.as_str(), "start");
        assert_eq!(TransitionKind::End.as_str(), "end");
    }

    #[test]
    fn dates_remain_in_the_supported_calendar() {
        assert!(CivilDate::new(2026, 12, 7).is_some());
        assert!(CivilDate::new(1969, 12, 31).is_none());
    }
}
