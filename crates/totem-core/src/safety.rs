//! Physical safety rules shared by the bus and deterministic replay.

use crate::{SchemaName, ThingRecord};
use serde::{Deserialize, Serialize};

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HazardClass {
    #[default]
    Normal,
    ProtectedLoad,
    Critical,
}

impl HazardClass {
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }

    /// Resolve from the complete mount, never a caller's filtered view or just
    /// the selected command. One Thing can accept several different commands.
    pub fn intrinsic(record: &ThingRecord, mut critical: impl FnMut(&SchemaName) -> bool) -> Self {
        if record
            .schemas_emitted
            .iter()
            .chain(&record.schemas_accepted)
            .any(&mut critical)
        {
            Self::Critical
        } else {
            Self::Normal
        }
    }
}
