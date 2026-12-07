//! The standard traits a plugin may name in `[profiles]`, read by the core's profile mechanism
//! (`totem_core::DeviceProfile`).
//!
//! The core names no kind of device, so the catalog lives here, with the host that runs
//! plugins. Whether a lock or a cover is `Critical` is not here either: the hub's own
//! descriptor table decides that, and a parity test there keeps every `Critical` trait inside
//! the actuating set below.

use totem_core::{CoreError, DeviceProfile, ManifestError, SchemaName, StandardTrait, TraitSpec};

/// The 24 standard traits: name, whether it takes requests, whether a request moves something
/// physical and takes time.
pub const STANDARD_TRAITS: &[TraitSpec] = &[
    TraitSpec::new("switch", true, false),
    TraitSpec::new("brightness", true, false),
    TraitSpec::new("color", true, false),
    TraitSpec::new("color_temp", true, false),
    TraitSpec::new("fan", true, false),
    TraitSpec::new("blind", true, true),
    TraitSpec::new("cover", true, true),
    TraitSpec::new("lock", true, true),
    TraitSpec::new("valve", true, true),
    TraitSpec::new("thermostat", true, false),
    TraitSpec::new("security_system", true, true),
    TraitSpec::new("media_player", true, false),
    TraitSpec::new("temperature", false, false),
    TraitSpec::new("humidity", false, false),
    TraitSpec::new("occupancy", false, false),
    TraitSpec::new("motion", false, false),
    TraitSpec::new("contact", false, false),
    TraitSpec::new("illuminance", false, false),
    TraitSpec::new("leak", false, false),
    TraitSpec::new("smoke", false, false),
    TraitSpec::new("co", false, false),
    TraitSpec::new("power", false, false),
    TraitSpec::new("energy", false, false),
    TraitSpec::new("battery", false, false),
];

/// Traits a plugin cannot name yet, and why.
pub const NOT_YET: &[(&str, &str)] = &[(
    "button",
    "a press is a moment, and a polled device cannot report one",
)];

/// The standard trait called `name`.
pub fn standard_trait(name: &str) -> Option<&'static TraitSpec> {
    totem_core::trait_spec(STANDARD_TRAITS, name)
}

/// Checks `profile` against the standard traits: every trait standard (with a "did you
/// mean"), none of the host's own (`availability`, `name`), none of those not allowed yet.
pub fn validate_profile(profile: &DeviceProfile) -> Result<(), CoreError> {
    profile.validate()?;
    for item in &profile.traits {
        if let Some((name, why)) = NOT_YET.iter().find(|(n, _)| *n == item.as_str()) {
            return Err(CoreError::Manifest(ManifestError::InvalidDeviceProfile(
                format!("'{name}' is not a standard trait yet: {why}"),
            )));
        }
    }
    profile.validate_against(STANDARD_TRAITS)
}

/// A profile read against the standard traits.
pub trait StandardProfile {
    /// The traits that take requests.
    fn accepts(&self) -> Vec<SchemaName>;
    /// The traits that move something physical.
    fn actuating_traits(&self) -> Vec<&StandardTrait>;
    /// Whether any trait moves something physical: confirm cannot be off.
    fn actuates(&self) -> bool;
}

impl StandardProfile for DeviceProfile {
    fn accepts(&self) -> Vec<SchemaName> {
        self.accepts_in(STANDARD_TRAITS)
    }

    fn actuating_traits(&self) -> Vec<&StandardTrait> {
        self.actuating_in(STANDARD_TRAITS).collect()
    }

    fn actuates(&self) -> bool {
        self.actuates_in(STANDARD_TRAITS)
    }
}
