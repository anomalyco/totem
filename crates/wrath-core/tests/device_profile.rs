//! Stackable profiles read against a catalog the caller hands in (decision 0015). The core
//! names no kind of Thing, so these tests bring a small catalog of their own; the standard one
//! is tested by the host.

use wrath_core::{
    suggest_trait, CoreError, DeviceProfile, ManifestError, ProfileTrait, SchemaName, StandardTrait,
    RUNTIME_TRAITS,
};

struct Entry(&'static str, bool, bool);

impl ProfileTrait for Entry {
    fn name(&self) -> &'static str {
        self.0
    }

    fn accepts_requests(&self) -> bool {
        self.1
    }

    fn actuates(&self) -> bool {
        self.2
    }
}

const CATALOG: &[&Entry] = &[
    &Entry("power_state", true, false),
    &Entry("level", true, false),
    &Entry("barrier", true, true),
    &Entry("reading", false, false),
];

fn names(schemas: &[SchemaName]) -> Vec<&str> {
    schemas.iter().map(SchemaName::as_str).collect()
}

fn refused(profile: &DeviceProfile) -> String {
    match profile.validate_against(CATALOG) {
        Err(CoreError::Manifest(ManifestError::InvalidDeviceProfile(message))) => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_typo_suggests_the_catalog_name() {
    let profile = DeviceProfile::new("thing", ["power_state", "levle"]).unwrap();
    assert_eq!(
        refused(&profile),
        "'levle' is not a standard trait; did you mean 'level'?"
    );
    assert_eq!(suggest_trait(CATALOG, "readng"), Some("reading"));
    assert_eq!(suggest_trait(CATALOG, "weather"), None);
    let unknown = DeviceProfile::new("thing", ["weather"]).unwrap();
    assert_eq!(refused(&unknown), "'weather' is not a standard trait");
}

#[test]
fn runtime_traits_cannot_be_declared() {
    assert_eq!(RUNTIME_TRAITS, &["availability", "name"]);
    for runtime in RUNTIME_TRAITS {
        let profile = DeviceProfile::new("thing", ["power_state", runtime]).unwrap();
        let message = refused(&profile);
        assert!(message.contains(runtime), "{message}");
        assert!(message.contains("every Thing"), "{message}");
    }
}

#[test]
fn emits_adds_availability_and_name() {
    let profile = DeviceProfile::new("metered", ["power_state", "reading"]).unwrap();
    profile.validate_against(CATALOG).unwrap();
    assert_eq!(
        names(&profile.emits()),
        vec!["power_state@1", "reading@1", "availability@1", "name@1"]
    );
}

#[test]
fn accepts_keeps_only_what_takes_requests() {
    let profile = DeviceProfile::new("dimmable", ["power_state", "level", "reading"]).unwrap();
    assert_eq!(
        names(&profile.accepts_in(CATALOG)),
        vec!["power_state@1", "level@1"]
    );
    let readings = DeviceProfile::new("readings", ["reading"]).unwrap();
    assert!(readings.accepts_in(CATALOG).is_empty());
}

#[test]
fn actuating_traits_are_the_moving_ones() {
    let gate = DeviceProfile::new("gate", ["barrier", "reading"]).unwrap();
    assert!(gate.actuates_in(CATALOG));
    assert_eq!(
        gate.actuating_in(CATALOG)
            .map(StandardTrait::as_str)
            .collect::<Vec<_>>(),
        vec!["barrier"]
    );
    assert!(!DeviceProfile::new("dimmable", ["power_state", "level"])
        .unwrap()
        .actuates_in(CATALOG));
}

#[test]
fn an_unknown_well_formed_trait_still_parses() {
    // The open newtype keeps working for the hub's own traits.
    let custom = StandardTrait::new("printer3d").unwrap();
    assert!(custom.spec_in(CATALOG).is_none());
    assert_eq!(custom.schema().as_str(), "printer3d@1");
    let profile = DeviceProfile::new("printer", ["printer3d"]).unwrap();
    profile.validate().unwrap();
    assert!(profile.validate_against(CATALOG).is_err());
}

#[test]
fn a_profile_is_well_formed() {
    assert!(DeviceProfile::new("thing", Vec::<&str>::new()).is_err());
    assert!(DeviceProfile::new("thing", ["level", "level"]).is_err());
    assert!(DeviceProfile::new("Thing", ["level"]).is_err());
    assert!(DeviceProfile::new("thing", ["Level"]).is_err());
    assert!(DeviceProfile::new("thing", ["level@1"]).is_err());
    assert!(StandardTrait::new("power.watts").is_err());
    let json = serde_json::to_value(DeviceProfile::new("thing", ["level"]).unwrap()).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"name": "thing", "traits": ["level"]})
    );
    let back: DeviceProfile = serde_json::from_value(json).unwrap();
    assert_eq!(back.traits[0].as_str(), "level");
    assert!(serde_json::from_value::<DeviceProfile>(
        serde_json::json!({"name": "thing", "traits": ["Bad Name"]})
    )
    .is_err());
}
