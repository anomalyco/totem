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
    !matches!(
        name,
        "notify.delivery" | "detection" | "doorbell.ring" | "sonos.control"
    ) && !STATELESS_TRAITS.contains(&name)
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
    let mut standard = profile.clone();
    standard
        .traits
        .retain(|item| item.as_str() != "connection_status" && service(item.as_str()).is_none());
    if standard.traits.is_empty() {
        Ok(())
    } else {
        standard.validate_against(ALL_TRAITS)
    }
}

/// A profile read against the supported traits.
pub trait StandardProfile {
    /// State and event schemas, including service profiles with separate request names.
    fn published(&self) -> Vec<SchemaName>;
    /// The traits that take requests.
    fn accepts(&self) -> Vec<SchemaName>;
    /// The traits that move something physical.
    fn actuating_traits(&self) -> Vec<&StandardTrait>;
    /// Whether any trait moves something physical: confirm cannot be off.
    fn actuates(&self) -> bool;
}

impl StandardProfile for DeviceProfile {
    fn published(&self) -> Vec<SchemaName> {
        self.emits()
            .into_iter()
            .filter(|schema| schema.family() != "connection_status")
            .map(|schema| match service(schema.family()) {
                Some((fact, _)) => SchemaName::parse(fact).expect("service schema"),
                None => schema,
            })
            .collect()
    }

    fn accepts(&self) -> Vec<SchemaName> {
        let mut accepted = self.accepts_in(ALL_TRAITS);
        for item in &self.traits {
            if let Some((_, Some(command))) = service(item.as_str()) {
                accepted.push(SchemaName::parse(command).expect("service command"));
            }
        }
        accepted
    }

    fn actuating_traits(&self) -> Vec<&StandardTrait> {
        self.actuating_in(ALL_TRAITS).collect()
    }

    fn actuates(&self) -> bool {
        self.actuates_in(ALL_TRAITS)
            || self
                .traits
                .iter()
                .any(|t| matches!(t.as_str(), "printer3d" | "media_announce" | "ev_charger"))
    }
}

// Keep services in a closed vocabulary. A guest cannot choose schema names,
// versions, retention or the relationship between a command and its answer.
fn service(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match name {
        "camera_snapshot" => ("camera.snapshot@1", None),
        "camera_status" => ("camera.status@1", None),
        "detection" => ("detection@1", None),
        "doorbell_ring" => ("doorbell.ring@1", None),
        "presence" => ("presence@1", None),
        "printer3d" => ("printer3d@1", Some("printer3d@1")),
        "ev_charger" => ("ev_charger@1", Some("ev_charger@1")),
        "media_announce" => ("media.announce@1", Some("media.announce@1")),
        "speaker_group" => ("speaker.group@1", None),
        "sonos_control" => ("sonos.control@1", Some("sonos.control@1")),
        "sonos_status" => ("sonos.status@1", None),
        "calendar_event" => ("calendar.event@1", None),
        "calendar_feed" => ("calendar.feed@1", None),
        "media_status" => ("media.status@1", None),
        "notification" => ("notify.delivery@1", Some("notify.send.request@1")),
        "television" => ("tv@1", Some("tv.request@1")),
        _ => return None,
    })
}

pub fn service_schemas() -> Vec<wrath_core::Schema> {
    use serde_json::json;
    use wrath_core::{SafetyClass, Schema};
    let schema = |tag: &str, retained, definition| {
        Schema::new(SchemaName::parse(tag).expect("service tag"), definition)
            .with_retained(retained)
            .with_safety(SafetyClass::Standard)
    };
    vec![
        wrath_adapter_sdk::schemas::detection_schema(wrath_adapter_sdk::schemas::CameraEventHistory::LiveOnly),
        wrath_adapter_sdk::schemas::doorbell_ring_schema(wrath_adapter_sdk::schemas::CameraEventHistory::LiveOnly),
        schema("presence@1", true, json!({"type":"object","required":["state","confidence","sources","updated_at"],"properties":{
            "state":{"type":"string"},"confidence":{"type":"number","minimum":0,"maximum":1},"sources":{"type":"array"},"updated_at":{"type":"string"}
        }})),
        schema("camera.status@1", true, json!({"type":"object","required":["online","updated_at"],"properties":{
            "online":{"type":"boolean"},"motion_detected":{"type":"boolean"},"smart_detected":{"type":"boolean"},
            "last_motion_at":{"type":"string"},"last_ring_at":{"type":"string"},"updated_at":{"type":"string"}
        }})),
        schema("camera.snapshot@1", true, json!({"type":"object","required":["camera","path","kind","requires_auth","observed_at"],"properties":{
            "camera":{"type":"string","maxLength":64},"path":{"type":"string","maxLength":128},"kind":{"enum":["jpeg"]},
            "query":{"type":"array"},"requires_auth":{"type":"boolean"},"detecting":{"type":"boolean"},"observed_at":{"type":"string"}
        },"additionalProperties":false})),
        schema("ev_charger@1", true, json!({"type":"object","required":["state"],"properties":{
            "state":{"enum":["available","preparing","charging","suspended","finishing","faulted"]},
            "current_amps":{"type":"number","minimum":0},"max_amps":{"type":"integer","minimum":0},
            "limit_amps":{"type":"number","minimum":0},"limit_watts":{"type":"number","minimum":0},
            "session_kwh":{"type":"number","minimum":0},"vehicle_connected":{"type":"boolean"},"transaction_active":{"type":"boolean"}
        }})),
        schema("printer3d@1", true, json!({"type":"object","required":["state"],"properties":{
            "state":{"enum":["idle","preparing","printing","paused","finished","failed"]},
            "progress_percent":{"type":"number","minimum":0,"maximum":100},"remaining_minutes":{"type":"integer","minimum":0},
            "layer":{"type":"integer","minimum":0},"total_layers":{"type":"integer","minimum":0},
            "speed":{"enum":["silent","standard","sport","ludicrous"]},"ams":{"type":"array","maxItems":16},"hms_errors":{"type":"array","maxItems":32}
        }})).with_safety(SafetyClass::Critical),
        schema("media.announce@1", true, json!({"type":"object","required":["phase","kind","volume","duration_ms","restored"],"properties":{
            "phase":{"enum":["started","finished","failed"]},"kind":{"enum":["tts","doorbell","intercom"]},
            "volume":{"type":"integer","minimum":0,"maximum":100},"restored":{"type":"boolean"}
        }})).with_safety(SafetyClass::Critical),
        schema("speaker.group@1", true, json!({"type":"object","required":["group_id","coordinator","members","member_count","multi_room"]})),
        schema("sonos.control@1", false, json!({"type":"object","required":["action"],"properties":{"action":{"enum":["seek","join_group","leave_group","play_uri"]}}})),
        schema("sonos.status@1", true, json!({"type":"object","required":["speakers","groups","subscriptions","announcements_in_flight","announcements_started","announcements_finished","consecutive_failures","last_poll_ok","degraded"]})),
        schema("calendar.event@1", true, json!({"type":"object","properties":{
            "uid":{"type":"string"},"summary":{"type":"string"},"start":{"type":"string"},"end":{"type":"string"},
            "start_tzid":{"type":"string"},"end_tzid":{"type":"string"},"location":{"type":"string"},
            "description":{"type":"string"},"status":{"type":"string"},"all_day":{"type":"boolean"}
        }})),
        schema("calendar.feed@1", true, json!({"type":"object","required":["status","events","read_complete"],"properties":{
            "status":{"enum":["ok","truncated","overflow"]},"events":{"type":"integer"},"read_complete":{"type":"boolean"}
        }})),
        schema("media.status@1", true, json!({"type":"object","required":["snapshot_players","published_players","skipped_players","lifetime_players","lifetime_budget","budget_exhausted","consecutive_failures","last_snapshot_ok","degraded"]})),
        schema("notify.send.request@1", false, json!({"type":"object","required":["body"],"additionalProperties":false,"properties":{
            "body":{"type":"string","minLength":1,"maxLength":8192},"channel":{"type":["string","null"],"maxLength":64},
            "title":{"type":["string","null"],"maxLength":256},
            "priority":{"type":"string","enum":["min","low","default","high","urgent"]},
            "tags":{"type":"array","maxItems":16,"items":{"type":"string","maxLength":64}},
            "click_url":{"type":["string","null"],"maxLength":2048},"dedup_key":{"type":["string","null"],"maxLength":128}
        }})).with_description("Request to deliver one notification through a configured Adapter channel"),
        schema("notify.delivery@1", false, json!({"type":"object","required":["channel","sink","delivered","priority","deduplicated","sent_at"],
            "properties":{"delivered":{"type":"boolean"},"deduplicated":{"type":"boolean"},"channel":{"type":"string"},"sent_at":{"type":"string"}}})),
        schema("tv.request@1", false, json!({"type":"object","properties":{"action":{"type":"string"}}})),
        schema("tv@1", true, json!({"type":"object","properties":{
            "on":{"type":"boolean"},"active_identifier":{"type":"integer","minimum":0},"configured_name":{"type":"string"},
            "sleep_discovery_mode":{"type":"string"},"level":{"type":"number","minimum":0.0,"maximum":1.0},
            "closed_captions":{"type":"boolean"},"picture_mode":{"type":"string"},"power_mode_selection":{"type":"string"},"remote_key":{"type":"string"}
        }})).with_description("Normalized television power, input and remote-key state and control"),
    ]
}
