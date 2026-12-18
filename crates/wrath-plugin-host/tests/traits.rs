//! The standard traits a plugin names, read through the core's profile mechanism.

use wrath_core::{
    suggest_trait, CoreError, DeviceProfile, ManifestError, ProfileTrait, SchemaName, StandardTrait,
    RUNTIME_TRAITS,
};
use wrath_plugin_host::traits::{
    standard_trait, validate_profile, StandardProfile, STANDARD_TRAITS,
};

fn names(schemas: &[SchemaName]) -> Vec<&str> {
    schemas.iter().map(SchemaName::as_str).collect()
}

fn refused(profile: &DeviceProfile) -> String {
    match validate_profile(profile) {
        Err(CoreError::Manifest(ManifestError::InvalidDeviceProfile(message))) => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn there_are_twenty_seven_standard_traits() {
    assert_eq!(STANDARD_TRAITS.len(), 27);
    let mut seen = std::collections::BTreeSet::new();
    for spec in STANDARD_TRAITS {
        assert!(seen.insert(spec.name), "{} twice", spec.name);
        StandardTrait::new(spec.name).expect("every standard name is well formed");
        assert!(!spec.actuates() || spec.accepts_requests(), "{}", spec.name);
        assert!(!RUNTIME_TRAITS.contains(&spec.name));
    }
}

#[test]
fn a_typo_suggests_the_standard_trait() {
    let profile = DeviceProfile::new("bulb", ["switch", "colour"]).unwrap();
    assert_eq!(
        refused(&profile),
        "'colour' is not a standard trait; did you mean 'color'?"
    );
    assert_eq!(
        suggest_trait(STANDARD_TRAITS, "brightnes"),
        Some("brightness")
    );
    assert_eq!(
        suggest_trait(STANDARD_TRAITS, "temprature"),
        Some("temperature")
    );
    assert_eq!(suggest_trait(STANDARD_TRAITS, "weather"), None);
}

#[test]
fn generic_and_stateless_traits_are_supported() {
    let profile = DeviceProfile::new("panel", ["number", "select", "button"]).unwrap();
    validate_profile(&profile).unwrap();

    let number = standard_trait("number").expect("number trait exists");
    assert!(number.accepts_requests());
    assert!(!number.actuates());

    let select = standard_trait("select").expect("select trait exists");
    assert!(select.accepts_requests());
    assert!(!select.actuates());

    let button = standard_trait("button").expect("button trait exists");
    assert!(!button.accepts_requests());
    assert!(!button.actuates());

    assert!(!wrath_plugin_host::traits::is_retained_trait("button"));
    assert!(wrath_plugin_host::traits::is_retained_trait("number"));
    assert!(wrath_plugin_host::traits::is_retained_trait("select"));
    assert!(wrath_plugin_host::traits::is_retained_trait("switch"));

    assert_eq!(names(&profile.accepts()), vec!["number@1", "select@1"]);
    assert!(!profile.actuates());
}

#[test]
fn runtime_traits_cannot_be_declared() {
    for runtime in RUNTIME_TRAITS {
        let message = refused(&DeviceProfile::new("plug", ["switch", runtime]).unwrap());
        assert!(
            message.contains(runtime) && message.contains("every Thing"),
            "{message}"
        );
    }
}

#[test]
fn emits_adds_availability_and_name() {
    let profile = DeviceProfile::new("metered", ["switch", "power", "energy"]).unwrap();
    validate_profile(&profile).unwrap();
    assert_eq!(
        names(&profile.emits()),
        vec![
            "switch@1",
            "power@1",
            "energy@1",
            "availability@1",
            "name@1"
        ]
    );
}

#[test]
fn accepts_keeps_only_commandable_traits() {
    let profile = DeviceProfile::new(
        "color",
        ["switch", "brightness", "color", "color_temp", "power"],
    )
    .unwrap();
    assert_eq!(
        names(&profile.accepts()),
        vec!["switch@1", "brightness@1", "color@1", "color_temp@1"]
    );
    let sensor = DeviceProfile::new("climate", ["temperature", "humidity", "battery"]).unwrap();
    assert!(sensor.accepts().is_empty());
}

#[test]
fn actuating_traits_are_the_moving_ones() {
    let moving: Vec<&str> = STANDARD_TRAITS
        .iter()
        .filter(|s| s.actuates())
        .map(|s| s.name)
        .collect();
    assert_eq!(
        moving,
        vec!["blind", "cover", "lock", "valve", "security_system"]
    );
    assert!(DeviceProfile::new("door", ["lock", "battery"])
        .unwrap()
        .actuates());
    assert!(DeviceProfile::new("shutter", ["cover", "power"])
        .unwrap()
        .actuates());
    assert!(!DeviceProfile::new("bulb", ["switch", "brightness"])
        .unwrap()
        .actuates());
}

#[test]
fn every_trait_the_hub_holds_critical_actuates() {
    // The hub's Critical set (decision 0014's protected kinds among the standard traits).
    for critical in ["cover", "lock", "valve", "security_system"] {
        assert!(
            standard_trait(critical).is_some_and(|s| s.actuates()),
            "{critical}"
        );
    }
}
