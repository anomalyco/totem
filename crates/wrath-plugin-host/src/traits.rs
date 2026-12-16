//! The subset of device capabilities a plugin may declare in its profile.

use wrath_adapter_sdk::schemas::traits::TraitSpec;
pub use wrath_adapter_sdk::schemas::traits::{
    EXTENDED_PROFILES as EXTENDED_TRAITS, OUTLET, PLUGIN_PROFILES,
    STANDARD_PROFILES as STANDARD_TRAITS, STATELESS_PROFILES as STATELESS_TRAITS,
};
use wrath_core::{CoreError, DeviceProfile, ManifestError, SchemaName, StandardTrait};

/// Include the shared socket descriptor so multi-channel strips keep outlet@1.
pub const ALL_TRAITS: &[&TraitSpec] = &{
    let mut specs = [&OUTLET; PLUGIN_PROFILES.len() + 1];
    let mut i = 0;
    while i < PLUGIN_PROFILES.len() {
        specs[i] = PLUGIN_PROFILES[i];
        i += 1;
    }
    specs
};

/// Traits a plugin cannot name yet, and why.
pub const NOT_YET: &[(&str, &str)] = &[];

/// Whether `name` is a retained state trait (`false` for stateless events like `button`).
pub fn is_retained_trait(name: &str) -> bool {
    !STATELESS_TRAITS.contains(&name)
}

/// The trait spec called `name` across all supported plugin traits.
pub fn standard_trait(name: &str) -> Option<&'static TraitSpec> {
    wrath_core::trait_spec(ALL_TRAITS, name)
}

/// Checks `profile` against the supported traits: every trait known (with a "did you mean"),
/// none of the host's own (`availability`, `name`), none of those not allowed yet.
pub fn validate_profile(profile: &DeviceProfile) -> Result<(), CoreError> {
    profile.validate()?;
    for item in &profile.traits {
        if let Some((name, why)) = NOT_YET.iter().find(|(n, _)| *n == item.as_str()) {
            return Err(CoreError::Manifest(ManifestError::InvalidDeviceProfile(
                format!("'{name}' is not a standard trait yet: {why}"),
            )));
        }
    }
    profile.validate_against(ALL_TRAITS)
}

/// A profile read against the supported traits.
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
        self.accepts_in(ALL_TRAITS)
    }

    fn actuating_traits(&self) -> Vec<&StandardTrait> {
        self.actuating_in(ALL_TRAITS).collect()
    }

    fn actuates(&self) -> bool {
        self.actuates_in(ALL_TRAITS)
    }
}
