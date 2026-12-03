//! Integration-level tests of the pure core: the codecs, the reducer and the request builders,
//! exercised through the crate's public API with no socket, no clock and no credential.
//!
//! The unit tests inside `src/` cover each module on its own. These tests cover the seams
//! between them — a Frigate session end to end, a Reolink poll end to end, the bounds that only
//! appear when two modules meet, and the privacy guarantees that must hold for a whole effect
//! list rather than for one value.

use totem_adapter_frigate::credential::{parse_sealed_secret, CredentialKind};
use totem_adapter_frigate::frigate::{
    config_request, decode_mqtt, events_request, latest_snapshot_path, parse_config, parse_events,
    parse_stats, parse_topic, stats_request, FrigateTopic, MqttMessage, MAX_EVENT_LIMIT,
};
use totem_adapter_frigate::http::{encode_request, parse_response};
use totem_adapter_frigate::net_policy::{classify_host, HostKind};
use totem_adapter_frigate::pure_codec::{
    frigate_kind, normalize_box, reduce, slugify_segment, Backend, FailureKind, FrigateEffect,
    FrigateFact, FrigateInput, FrigatePolicy, FrigateReducer, FrigateState, MAX_CAMERAS,
    MAX_RECENT_EVENTS, UNSCORED_DETECTION_CONFIDENCE,
};
use totem_adapter_frigate::reolink::{
    ai_kind, login_body, parse_login_response, parse_poll_response, poll_request, snap_request,
    snapshot_query, with_token, AlarmState, ReolinkCommand,
};
use totem_adapter_frigate::schemas::{
    camera_snapshot_schema, frigate_schemas, schema_descriptor, FrigateSchema,
};
use totem_adapter_frigate::wire::{RequestPurpose, WireRequest};

use totem_adapter_camera::schemas::{DetectionKind, MotionEvent};

const CONFIG: &str = r#"{
    "cameras": {
        "front_door": {
            "friendly_name": "Front Door",
            "enabled": true,
            "detect": { "width": 1280, "height": 720 }
        },
        "back_yard": { "enabled": true }
    }
}"#;

const STATS: &str = r#"{
    "cameras": {
        "front_door": { "camera_fps": 5.0, "detection_fps": 5.0 },
        "back_yard": { "camera_fps": 0.0, "detection_fps": 0.0 }
    }
}"#;

fn policy() -> FrigatePolicy {
    FrigatePolicy::new("/frigate")
}

fn reolink_policy() -> FrigatePolicy {
    FrigatePolicy::reolink("/reolink", 0).with_snapshot_requires_auth(true)
}

fn event(id: &str, camera: &str, label: &str, score: f64, zones: &[&str]) -> String {
    serde_json::json!({
        "id": id,
        "camera": camera,
        "label": label,
        "score": score,
        "box": [128, 72, 640, 360],
        "current_zones": zones,
        "start_time": 1_700_000_000.0,
        "false_positive": false,
        "has_snapshot": true
    })
    .to_string()
}

fn events_body(events: &[String]) -> Vec<u8> {
    format!("[{}]", events.join(",")).into_bytes()
}

fn facts(effects: &[FrigateEffect]) -> Vec<&FrigateFact> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            FrigateEffect::EmitFact { fact, .. } => Some(fact),
            _ => None,
        })
        .collect()
}

fn mounted_paths(effects: &[FrigateEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            FrigateEffect::MountThing { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

fn requests(effects: &[FrigateEffect]) -> Vec<WireRequest> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            FrigateEffect::SendRequest { request } => Some(request.clone()),
            _ => None,
        })
        .collect()
}

fn diagnostics(effects: &[FrigateEffect]) -> Vec<&'static str> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            FrigateEffect::Diagnostic { code, .. } => Some(*code),
            _ => None,
        })
        .collect()
}

#[test]
fn a_frigate_session_mounts_two_cameras_and_publishes_their_snapshot_locations() {
    let mut reducer = FrigateReducer::new(policy());
    let effects = reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });

    assert_eq!(
        mounted_paths(&effects),
        vec![
            "/frigate/source".to_string(),
            "/frigate/cameras/back-yard".to_string(),
            "/frigate/cameras/front-door".to_string(),
        ]
    );

    let snapshots: Vec<_> = facts(&effects)
        .into_iter()
        .filter_map(|fact| match fact {
            FrigateFact::Snapshot(snapshot) => Some(snapshot),
            _ => None,
        })
        .collect();
    assert_eq!(snapshots.len(), 2);
    for snapshot in &snapshots {
        assert!(snapshot.validate().is_ok());
        assert_eq!(snapshot.kind, "jpeg");
        assert!(snapshot.path.starts_with("/api/"));
        assert!(snapshot.path.ends_with("/latest.jpg"));
        assert!(snapshot.query.is_empty());
        assert!(!snapshot.requires_auth);
        assert_eq!(snapshot.detecting, None);
    }
    assert_eq!(
        snapshots
            .iter()
            .map(|snapshot| snapshot.camera.clone())
            .collect::<Vec<_>>(),
        vec!["back-yard".to_string(), "front-door".to_string()]
    );
}

#[test]
fn the_second_tick_asks_for_events_once_the_configuration_is_known() {
    let mut reducer = FrigateReducer::new(policy());
    let first = reducer.reduce(FrigateInput::PollTick { at_ms: 1_000 });
    assert_eq!(
        requests(&first)
            .iter()
            .map(|request| request.purpose)
            .collect::<Vec<_>>(),
        vec![RequestPurpose::FrigateConfig, RequestPurpose::FrigateStats]
    );

    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 2_000,
    });
    let second = reducer.reduce(FrigateInput::PollTick {
        at_ms: 1_000_000_000,
    });
    let planned = requests(&second);
    assert_eq!(
        planned
            .iter()
            .map(|request| request.purpose)
            .collect::<Vec<_>>(),
        vec![RequestPurpose::FrigateStats, RequestPurpose::FrigateEvents]
    );
    let events = planned
        .iter()
        .find(|request| request.purpose == RequestPurpose::FrigateEvents)
        .expect("events request");
    // `after` is the caller's clock minus the lookback window, and thumbnails are never asked for.
    assert!(events.target().contains("after=999940"));
    assert!(events.target().contains("limit=50"));
    assert!(events.target().contains("include_thumbnails=0"));
}

#[test]
fn a_detection_carries_a_normalised_box_and_the_zone_it_happened_in() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let effects = reducer.reduce(FrigateInput::FrigateEventsBody {
        body: events_body(&[event("e1", "front_door", "person", 0.75, &["driveway"])]),
        at_ms: 2_000,
    });
    let detection = facts(&effects)
        .into_iter()
        .find_map(|fact| match fact {
            FrigateFact::Detection(detection) => Some(detection),
            _ => None,
        })
        .expect("a detection");
    assert_eq!(detection.kind, DetectionKind::Person);
    assert_eq!(detection.confidence, 0.75);
    assert_eq!(detection.zone.as_deref(), Some("driveway"));
    let bbox = detection.bbox.clone().expect("a box");
    assert!((bbox.x - 0.1).abs() < 1e-9);
    assert!((bbox.y - 0.1).abs() < 1e-9);
    assert!((bbox.width - 0.4).abs() < 1e-9);
    assert!((bbox.height - 0.4).abs() < 1e-9);
    assert!(detection.validate().is_ok());
}

#[test]
fn a_camera_without_detect_geometry_publishes_a_detection_without_a_box() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let effects = reducer.reduce(FrigateInput::FrigateEventsBody {
        body: events_body(&[event("e1", "back_yard", "car", 0.5, &[])]),
        at_ms: 2_000,
    });
    let detection = facts(&effects)
        .into_iter()
        .find_map(|fact| match fact {
            FrigateFact::Detection(detection) => Some(detection),
            _ => None,
        })
        .expect("a detection");
    assert_eq!(detection.kind, DetectionKind::Vehicle);
    assert_eq!(detection.bbox, None);
    assert_eq!(detection.zone, None);
}

#[test]
fn a_false_positive_is_never_published() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let body = serde_json::json!([{
        "id": "e1", "camera": "front_door", "label": "person",
        "score": 0.9, "false_positive": true
    }])
    .to_string();
    let effects = reducer.reduce(FrigateInput::FrigateEventsBody {
        body: body.into_bytes(),
        at_ms: 2_000,
    });
    assert!(!facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Detection(_))));
}

#[test]
fn an_event_for_a_camera_the_configuration_never_named_is_reported_not_published() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let effects = reducer.reduce(FrigateInput::FrigateEventsBody {
        body: events_body(&[event("e1", "side_gate", "person", 0.9, &[])]),
        at_ms: 2_000,
    });
    assert!(!facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Detection(_))));
    assert!(diagnostics(&effects).contains(&"unknown_camera"));
}

#[test]
fn the_event_memo_stays_bounded() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let ids: Vec<String> = (0..MAX_RECENT_EVENTS + 20)
        .map(|index| format!("170000{index:04}.0-abc"))
        .collect();
    for id in &ids {
        reducer.reduce(FrigateInput::FrigateEventsBody {
            body: events_body(&[event(id, "front_door", "person", 0.5, &[])]),
            at_ms: 2_000,
        });
    }
    let track = reducer
        .state()
        .cameras()
        .get("front_door")
        .expect("the camera track");
    assert!(
        track.events.len() <= MAX_RECENT_EVENTS,
        "the memo table must stay bounded, saw {}",
        track.events.len()
    );
}

#[test]
fn a_person_name_a_plate_and_a_face_score_never_reach_an_effect() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let body = serde_json::json!({
        "type": "update",
        "after": {
            "id": "e1",
            "camera": "front_door",
            "label": "person",
            "score": 0.9,
            "sub_label": ["John Smith", 0.79],
            "recognized_license_plate": "ABC12345",
            "recognized_license_plate_score": 0.93,
            "attributes": { "face": 0.86 },
            "current_attributes": [{ "label": "face", "score": 0.86 }]
        }
    })
    .to_string();
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/events".to_string(),
        payload: body.into_bytes(),
        at_ms: 2_000,
    });
    let rendered = format!("{effects:?}");
    assert!(!rendered.contains("John Smith"));
    assert!(!rendered.contains("ABC12345"));
    assert!(!rendered.contains("face"));
    // The detection itself is still published, minus everything identifying.
    assert!(facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Detection(_))));
}

#[test]
fn an_mqtt_event_before_any_poll_still_mounts_its_camera() {
    let mut reducer = FrigateReducer::new(policy());
    let body = serde_json::json!({
        "type": "new",
        "after": { "id": "e1", "camera": "front_door", "label": "person", "score": 0.9 }
    })
    .to_string();
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/events".to_string(),
        payload: body.into_bytes(),
        at_ms: 1_000,
    });
    assert_eq!(
        mounted_paths(&effects),
        vec!["/frigate/cameras/front-door".to_string()]
    );
    assert!(facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Detection(_))));
}

#[test]
fn an_object_count_topic_publishes_an_unscored_detection_on_the_rising_edge() {
    let mut reducer = FrigateReducer::new(policy());
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/front_door/person/active".to_string(),
        payload: b"1".to_vec(),
        at_ms: 1_000,
    });
    let detection = facts(&effects)
        .into_iter()
        .find_map(|fact| match fact {
            FrigateFact::Detection(detection) => Some(detection),
            _ => None,
        })
        .expect("a detection");
    assert_eq!(detection.kind, DetectionKind::Person);
    assert_eq!(detection.confidence, UNSCORED_DETECTION_CONFIDENCE);
    assert_eq!(detection.bbox, None);
    assert_eq!(detection.zone, None);
}

#[test]
fn the_all_object_count_is_not_a_detection_class() {
    let mut reducer = FrigateReducer::new(policy());
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/front_door/all".to_string(),
        payload: b"3".to_vec(),
        at_ms: 1_000,
    });
    assert!(!facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Detection(_))));
    assert!(diagnostics(&effects).contains(&"unmapped_label"));
}

#[test]
fn a_detect_role_status_flip_republishes_the_snapshot() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let offline = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/front_door/status/detect".to_string(),
        payload: b"offline".to_vec(),
        at_ms: 2_000,
    });
    let snapshot = facts(&offline)
        .into_iter()
        .find_map(|fact| match fact {
            FrigateFact::Snapshot(snapshot) => Some(snapshot),
            _ => None,
        })
        .expect("a snapshot");
    assert_eq!(snapshot.detecting, Some(false));

    // A role this adapter does not model changes nothing.
    let record = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/front_door/status/record".to_string(),
        payload: b"offline".to_vec(),
        at_ms: 3_000,
    });
    assert!(facts(&record).is_empty());
}

#[test]
fn frigates_own_availability_message_never_overrides_this_adapters_availability() {
    let mut reducer = FrigateReducer::new(policy());
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/available".to_string(),
        payload: b"online".to_vec(),
        at_ms: 1_000,
    });
    assert!(!facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Availability(_))));
    assert!(diagnostics(&effects).contains(&"source_reported_availability"));
    assert_eq!(reducer.state().available(), None);
}

#[test]
fn a_reolink_poll_covers_device_motion_ring_ai_and_snapshot_in_one_answer() {
    let mut reducer = FrigateReducer::new(reolink_policy());
    let body = r#"[
        { "cmd": "GetDevInfo", "code": 0, "value": { "DevInfo": {
            "name": "Front door", "model": "RLC-810A", "firmVer": "v3.0.0.177",
            "channelNum": 1, "exactType": "CAM"
        } } },
        { "cmd": "GetEvents", "code": 0, "value": {
            "channel": 0,
            "md": { "alarm_state": 1, "support": 1 },
            "visitor": { "alarm_state": 1, "support": 1 },
            "ai": {
                "people": { "alarm_state": 1, "support": 1 },
                "vehicle": { "alarm_state": 0, "support": 1 },
                "package": { "alarm_state": 1, "support": 1 },
                "face": { "alarm_state": 1, "support": 1 },
                "dog_cat": { "alarm_state": 0, "support": 0 }
            }
        } }
    ]"#;
    let effects = reducer.reduce(FrigateInput::ReolinkBody {
        body: body.as_bytes().to_vec(),
        at_ms: 1_000,
    });

    assert_eq!(
        mounted_paths(&effects),
        vec![
            "/reolink/source".to_string(),
            "/reolink/cameras/front-door".to_string()
        ]
    );

    let kinds: Vec<DetectionKind> = facts(&effects)
        .into_iter()
        .filter_map(|fact| match fact {
            FrigateFact::Detection(detection) => Some(detection.kind),
            _ => None,
        })
        .collect();
    // `people` and `package` are active; `face` is never mapped and `dog_cat` is unsupported.
    // Classes are published in the stable order the codec sorts them in.
    assert_eq!(kinds, vec![DetectionKind::Package, DetectionKind::Person]);
    assert!(diagnostics(&effects).contains(&"unmapped_label"));

    let snapshot = facts(&effects)
        .into_iter()
        .find_map(|fact| match fact {
            FrigateFact::Snapshot(snapshot) => Some(snapshot),
            _ => None,
        })
        .expect("a snapshot");
    assert_eq!(snapshot.path, "/cgi-bin/api.cgi");
    assert_eq!(snapshot.query, vec!["cmd=Snap", "channel=0"]);
    assert!(snapshot.requires_auth);
    assert!(snapshot.validate().is_ok());

    assert!(facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Motion(MotionEvent { detected: true }))));
    assert!(facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::DoorbellRing(_))));
}

#[test]
fn a_reolink_doorbell_rings_once_per_press() {
    let mut reducer = FrigateReducer::new(reolink_policy());
    let pressed = r#"[{ "cmd": "GetEvents", "code": 0, "value": {
        "visitor": { "alarm_state": 1, "support": 1 }
    } }]"#;
    let released = r#"[{ "cmd": "GetEvents", "code": 0, "value": {
        "visitor": { "alarm_state": 0, "support": 1 }
    } }]"#;

    let first = reducer.reduce(FrigateInput::ReolinkBody {
        body: pressed.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    assert!(facts(&first)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::DoorbellRing(_))));

    let held = reducer.reduce(FrigateInput::ReolinkBody {
        body: pressed.as_bytes().to_vec(),
        at_ms: 2_000,
    });
    assert!(!facts(&held)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::DoorbellRing(_))));

    reducer.reduce(FrigateInput::ReolinkBody {
        body: released.as_bytes().to_vec(),
        at_ms: 3_000,
    });
    let again = reducer.reduce(FrigateInput::ReolinkBody {
        body: pressed.as_bytes().to_vec(),
        at_ms: 4_000,
    });
    assert!(facts(&again)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::DoorbellRing(_))));
}

#[test]
fn a_reolink_camera_without_doorbell_firmware_still_reports_motion_and_ai() {
    let mut reducer = FrigateReducer::new(reolink_policy());
    let body = r#"[
        { "cmd": "GetEvents", "code": 1, "error": { "detail": "not support", "rspCode": -9 } },
        { "cmd": "GetMdState", "code": 0, "value": { "state": 1 } },
        { "cmd": "GetAiState", "code": 0, "value": {
            "channel": 0,
            "people": { "alarm_state": 1, "support": 1 }
        } }
    ]"#;
    let effects = reducer.reduce(FrigateInput::ReolinkBody {
        body: body.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    assert!(facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Motion(MotionEvent { detected: true }))));
    assert!(facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::Detection(_))));
    assert!(!facts(&effects)
        .iter()
        .any(|fact| matches!(fact, FrigateFact::DoorbellRing(_))));
}

#[test]
fn a_reolink_device_identity_is_asked_for_once() {
    let mut reducer = FrigateReducer::new(reolink_policy());
    let first = reducer.reduce(FrigateInput::PollTick { at_ms: 1_000 });
    assert!(requests(&first)[0].target().contains("cmd=GetDevInfo"));

    let body = r#"[{ "cmd": "GetDevInfo", "code": 0, "value": { "DevInfo": { "name": "Cam" } } }]"#;
    reducer.reduce(FrigateInput::ReolinkBody {
        body: body.as_bytes().to_vec(),
        at_ms: 2_000,
    });
    assert!(reducer.state().device_known());

    let second = reducer.reduce(FrigateInput::PollTick { at_ms: 3_000 });
    assert!(!requests(&second)[0].target().contains("cmd=GetDevInfo"));
    assert!(requests(&second)[0].target().contains("cmd=GetEvents"));
}

#[test]
fn the_camera_table_stops_growing_at_its_bound() {
    let mut reducer = FrigateReducer::new(policy());
    let mut cameras = serde_json::Map::new();
    for index in 0..MAX_CAMERAS {
        cameras.insert(format!("cam{index}"), serde_json::json!({}));
    }
    let body = serde_json::json!({ "cameras": cameras }).to_string();
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: body.into_bytes(),
        at_ms: 1_000,
    });
    assert_eq!(reducer.state().cameras().len(), MAX_CAMERAS);

    // The document itself is refused when it names more than the bound.
    let mut too_many = serde_json::Map::new();
    for index in 0..=MAX_CAMERAS {
        too_many.insert(format!("cam{index}"), serde_json::json!({}));
    }
    let body = serde_json::json!({ "cameras": too_many }).to_string();
    let mut fresh = FrigateReducer::new(policy());
    let effects = fresh.reduce(FrigateInput::FrigateConfigBody {
        body: body.into_bytes(),
        at_ms: 1_000,
    });
    assert!(diagnostics(&effects).contains(&"config_unreadable"));
}

#[test]
fn two_cameras_with_the_same_friendly_name_get_distinct_paths() {
    let body = r#"{"cameras":{
        "aaa":{"friendly_name":"Front Door"},
        "bbb":{"friendly_name":"Front Door"}
    }}"#;
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateConfigBody {
        body: body.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    let first = reducer
        .state()
        .path_for_camera("aaa")
        .expect("first path")
        .to_string();
    let second = reducer
        .state()
        .path_for_camera("bbb")
        .expect("second path")
        .to_string();
    assert_ne!(first, second);
    assert!(first.starts_with("/frigate/cameras/front-door"));
    assert!(second.starts_with("/frigate/cameras/front-door"));
}

#[test]
fn an_allowlist_can_name_a_slug_as_well_as_an_id() {
    let mut by_id = FrigateReducer::new(policy().with_camera_allowlist(["front_door"]));
    by_id.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    assert_eq!(by_id.state().cameras().len(), 1);

    let mut by_slug = FrigateReducer::new(policy().with_camera_allowlist(["front-door"]));
    by_slug.reduce(FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    assert_eq!(by_slug.state().cameras().len(), 1);
}

#[test]
fn the_label_allowlist_is_explicit() {
    for (label, expected) in [
        ("person", Some(DetectionKind::Person)),
        ("car", Some(DetectionKind::Vehicle)),
        ("truck", Some(DetectionKind::Vehicle)),
        ("bus", Some(DetectionKind::Vehicle)),
        ("motorcycle", Some(DetectionKind::Vehicle)),
        ("bicycle", Some(DetectionKind::Vehicle)),
        ("dog", Some(DetectionKind::Pet)),
        ("cat", Some(DetectionKind::Pet)),
        ("package", Some(DetectionKind::Package)),
        ("bird", None),
        ("horse", None),
        ("license_plate", None),
        ("person_2", None),
    ] {
        assert_eq!(frigate_kind(label), expected, "{label}");
    }
    for (key, expected) in [
        ("people", Some(DetectionKind::Person)),
        ("vehicle", Some(DetectionKind::Vehicle)),
        ("dog_cat", Some(DetectionKind::Pet)),
        ("package", Some(DetectionKind::Package)),
        ("face", None),
        ("other", None),
    ] {
        assert_eq!(ai_kind(key), expected, "{key}");
    }
}

#[test]
fn a_box_is_normalised_or_dropped_never_clamped() {
    let good = normalize_box([128.0, 72.0, 640.0, 360.0], 1280, 720).expect("a box");
    assert!((good.x - 0.1).abs() < 1e-9);
    assert!((good.width - 0.4).abs() < 1e-9);

    // An inverted box is normalised rather than refused, because the corners are unordered.
    let inverted = normalize_box([640.0, 360.0, 128.0, 72.0], 1280, 720).expect("a box");
    assert!((inverted.x - 0.1).abs() < 1e-9);

    assert_eq!(normalize_box([0.0, 0.0, 1281.0, 720.0], 1280, 720), None);
    assert_eq!(normalize_box([0.0, 0.0, 1280.0, 721.0], 1280, 720), None);
    assert_eq!(normalize_box([10.0, 10.0, 10.0, 10.0], 1280, 720), None);
    assert_eq!(normalize_box([0.0, 0.0, 1.0, 1.0], 0, 0), None);
    assert_eq!(normalize_box([0.0, 0.0, f64::INFINITY, 1.0], 1280, 720), None);
}

#[test]
fn availability_needs_three_consecutive_failures_and_recovers() {
    let mut reducer = FrigateReducer::new(policy());
    for at_ms in [1_000, 2_000] {
        let effects = reducer.reduce(FrigateInput::Failure {
            purpose: Some(RequestPurpose::FrigateStats),
            kind: FailureKind::Unreachable,
            at_ms,
        });
        assert!(facts(&effects).is_empty());
    }
    let third = reducer.reduce(FrigateInput::Failure {
        purpose: Some(RequestPurpose::FrigateStats),
        kind: FailureKind::Timeout,
        at_ms: 3_000,
    });
    let availability = facts(&third)
        .into_iter()
        .find_map(|fact| match fact {
            FrigateFact::Availability(availability) => Some(availability),
            _ => None,
        })
        .expect("an availability fact");
    assert_eq!(availability.status, "down");
    assert!(availability.validate().is_ok());

    // A fourth failure does not repeat the fact.
    let fourth = reducer.reduce(FrigateInput::Failure {
        purpose: Some(RequestPurpose::FrigateStats),
        kind: FailureKind::Timeout,
        at_ms: 4_000,
    });
    assert!(facts(&fourth).is_empty());

    let recovered = reducer.reduce(FrigateInput::FrigateStatsBody {
        body: STATS.as_bytes().to_vec(),
        at_ms: 5_000,
    });
    assert!(facts(&recovered).iter().any(|fact| matches!(
        fact,
        FrigateFact::Availability(availability) if availability.status == "up"
    )));
    assert_eq!(reducer.state().failures(), 0);
}

#[test]
fn a_forgotten_source_path_is_mounted_again() {
    let mut reducer = FrigateReducer::new(policy());
    reducer.reduce(FrigateInput::FrigateStatsBody {
        body: STATS.as_bytes().to_vec(),
        at_ms: 1_000,
    });
    reducer.reduce(FrigateInput::Forget {
        path: "/frigate/source".to_string(),
    });
    let effects = reducer.reduce(FrigateInput::Failure {
        purpose: None,
        kind: FailureKind::Unreachable,
        at_ms: 2_000,
    });
    // Three failures are needed, so one more mount attempt comes from the next transition.
    reducer.reduce(FrigateInput::Failure {
        purpose: None,
        kind: FailureKind::Unreachable,
        at_ms: 3_000,
    });
    let third = reducer.reduce(FrigateInput::Failure {
        purpose: None,
        kind: FailureKind::Unreachable,
        at_ms: 4_000,
    });
    assert!(mounted_paths(&effects).is_empty());
    assert!(mounted_paths(&third).contains(&"/frigate/source".to_string()));
}

#[test]
fn a_frigate_request_round_trips_through_the_framing_layer() {
    let request = events_request(1_700_000_000, 1_000);
    assert!(request.target().contains("limit=100"));
    let bytes = encode_request("192.168.0.20", &request).expect("encodes");
    let text = String::from_utf8(bytes).expect("utf-8");
    assert!(text.starts_with("GET /api/events?after=1700000000&limit=100&include_thumbnails=0 HTTP/1.1\r\n"));

    let response = parse_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]",
    )
    .expect("parses");
    assert!(response.is_success());
    assert_eq!(response.body, b"[]");
}

#[test]
fn a_reolink_login_round_trips_through_the_framing_layer() {
    let body = login_body("admin", "p@ss word");
    let request = poll_request(0, false);
    let login = WireRequest::post(RequestPurpose::ReolinkPoll, "/cgi-bin/api.cgi", body)
        .with_query("cmd", ReolinkCommand::Login.as_str());
    assert!(login.validate().is_ok());
    assert!(request.validate().is_ok());

    let bytes = encode_request("192.168.0.21", &login).expect("encodes");
    let text = String::from_utf8(bytes).expect("utf-8");
    assert!(text.contains("Content-Type: application/json\r\n"));
    assert!(text.ends_with(&login.body.clone().expect("body")));

    let token = parse_login_response(
        br#"[{"cmd":"Login","code":0,"value":{"Token":{"name":"tok123","leaseTime":3600}}}]"#,
    )
    .expect("token");
    let authed = with_token(&request, &token.token).expect("token");
    assert!(authed.target().contains("token=tok123"));
}

#[test]
fn a_snapshot_description_never_carries_a_session_token() {
    let snapshot = snapshot_query(0);
    assert_eq!(snapshot, vec!["cmd=Snap", "channel=0"]);
    for pair in &snapshot {
        assert!(!pair.contains("token"));
    }
    let request = snap_request(0);
    assert!(!request.target().contains("token"));
    assert!(!request.query.iter().any(|(name, _)| name == "token"));
}

#[test]
fn a_hostile_camera_id_never_becomes_a_snapshot_path() {
    for hostile in ["../secret", "a/b", "a b", "", ".hidden"] {
        assert_eq!(latest_snapshot_path(hostile), None, "{hostile:?}");
    }
    assert_eq!(
        latest_snapshot_path("front_door").as_deref(),
        Some("/api/front_door/latest.jpg")
    );
}

#[test]
fn mqtt_topics_are_classified_exactly() {
    assert_eq!(parse_topic("frigate", "frigate/events"), FrigateTopic::Events);
    assert_eq!(
        parse_topic("nvr", "nvr/front_door/motion"),
        FrigateTopic::Motion {
            camera: "front_door".to_string()
        }
    );
    assert_eq!(
        parse_topic("frigate", "frigate/front_door/person/active"),
        FrigateTopic::ObjectCount {
            camera: "front_door".to_string(),
            label: "person".to_string(),
            active: true
        }
    );
    for unknown in [
        "frigate/front_door/ptz",
        "frigate/front_door/enabled/set",
        "frigate/reviews",
        "frigate/front_door/audio/dBFS",
        "other/events",
    ] {
        assert_eq!(
            parse_topic("frigate", unknown),
            FrigateTopic::Unknown,
            "{unknown}"
        );
    }
}

#[test]
fn an_mqtt_payload_that_does_not_match_its_topic_is_a_diagnostic_not_a_fact() {
    let mut reducer = FrigateReducer::new(policy());
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/front_door/motion".to_string(),
        payload: b"MAYBE".to_vec(),
        at_ms: 1_000,
    });
    assert!(facts(&effects).is_empty());
    assert!(diagnostics(&effects).contains(&"mqtt_unreadable"));
}

#[test]
fn the_schemas_this_adapter_registers_are_the_owners_own_plus_one() {
    let schemas = frigate_schemas();
    assert_eq!(schemas.len(), 5);
    assert_eq!(
        schema_descriptor(FrigateSchema::Motion),
        totem_adapter_camera::schemas::motion_schema()
    );
    assert_eq!(
        schema_descriptor(FrigateSchema::Detection),
        totem_adapter_camera::schemas::detection_schema()
    );
    assert_eq!(
        schema_descriptor(FrigateSchema::DoorbellRing),
        totem_adapter_camera::schemas::doorbell_ring_schema()
    );
    assert_eq!(
        schema_descriptor(FrigateSchema::Availability),
        totem_adapter_camera::schemas::availability_schema()
    );
    assert_eq!(
        schema_descriptor(FrigateSchema::Snapshot),
        camera_snapshot_schema()
    );
}

#[test]
fn a_sealed_credential_of_the_wrong_shape_is_refused_without_echoing_it() {
    assert!(parse_sealed_secret(r#"{"token":"abc"}"#, CredentialKind::BearerToken).is_some());
    assert!(parse_sealed_secret("admin:pw", CredentialKind::UserPassword).is_some());
    assert_eq!(
        parse_sealed_secret(r#"{"token":"abc"}"#, CredentialKind::UserPassword),
        None
    );
}

#[test]
fn a_host_is_classified_into_exactly_one_kind() {
    assert_eq!(classify_host("192.168.0.20"), Ok(HostKind::Ipv4Lan));
    assert_eq!(classify_host("frigate.local"), Ok(HostKind::LocalName));
    assert_eq!(classify_host("fd00::1"), Ok(HostKind::Ipv6Lan));
    assert!(classify_host("203.0.113.9").is_err());
}

#[test]
fn the_event_request_clamps_its_own_bounds() {
    assert!(events_request(0, 0).target().contains("limit=1"));
    assert!(events_request(0, MAX_EVENT_LIMIT + 1)
        .target()
        .contains(&format!("limit={MAX_EVENT_LIMIT}")));
    assert_eq!(config_request().path, "/api/config");
    assert_eq!(stats_request().path, "/api/stats");
}

#[test]
fn a_reducer_and_the_free_reduce_agree() {
    let policy = policy();
    let mut reducer = FrigateReducer::new(policy.clone());
    let input = FrigateInput::FrigateConfigBody {
        body: CONFIG.as_bytes().to_vec(),
        at_ms: 1_000,
    };
    let from_reducer = reducer.reduce(input.clone());
    let (next, from_free) = reduce(&FrigateState::new(&policy), &policy, input);
    assert_eq!(from_reducer, from_free);
    assert_eq!(reducer.state(), &next);
}

#[test]
fn a_slug_is_always_a_safe_segment() {
    for input in ["Front Door", "../../etc", "💡", "", "a_b.c"] {
        let slug = slugify_segment(input);
        assert!(!slug.is_empty());
        assert!(slug
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'));
    }
}

#[test]
fn a_reolink_alarm_state_is_only_active_when_supported() {
    let active = AlarmState {
        alarm: true,
        supported: true,
    };
    let unsupported = AlarmState {
        alarm: true,
        supported: false,
    };
    let quiet = AlarmState {
        alarm: false,
        supported: true,
    };
    assert!(active.is_active());
    assert!(!unsupported.is_active());
    assert!(!quiet.is_active());
}

#[test]
fn a_reolink_poll_response_with_no_commands_at_all_is_an_empty_poll() {
    let poll = parse_poll_response(b"[]").expect("parses");
    assert_eq!(poll.motion, None);
    assert_eq!(poll.visitor, None);
    assert!(poll.ai.is_empty());
    assert!(!poll.events_supported);
    assert_eq!(poll.device, None);
}

#[test]
fn the_backend_decides_which_requests_are_planned() {
    let mut frigate = FrigateReducer::new(policy());
    assert_eq!(
        requests(&frigate.reduce(FrigateInput::PollTick { at_ms: 1_000 }))
            .iter()
            .map(|request| request.purpose)
            .collect::<Vec<_>>(),
        vec![RequestPurpose::FrigateConfig, RequestPurpose::FrigateStats]
    );

    let mut reolink = FrigateReducer::new(reolink_policy());
    assert_eq!(
        requests(&reolink.reduce(FrigateInput::PollTick { at_ms: 1_000 }))
            .iter()
            .map(|request| request.purpose)
            .collect::<Vec<_>>(),
        vec![RequestPurpose::ReolinkPoll]
    );
    assert_eq!(reolink.policy().backend, Backend::Reolink);
}

#[test]
fn a_mqtt_message_for_another_prefix_is_ignored() {
    let mut reducer = FrigateReducer::new(policy().with_topic_prefix("nvr"));
    let effects = reducer.reduce(FrigateInput::MqttMessage {
        topic: "frigate/front_door/motion".to_string(),
        payload: b"ON".to_vec(),
        at_ms: 1_000,
    });
    assert!(effects.is_empty());

    let mine = reducer.reduce(FrigateInput::MqttMessage {
        topic: "nvr/front_door/motion".to_string(),
        payload: b"ON".to_vec(),
        at_ms: 2_000,
    });
    assert!(!facts(&mine).is_empty());
}

#[test]
fn an_mqtt_topic_and_payload_agree_on_what_they_mean() {
    assert!(matches!(
        decode_mqtt("frigate", "frigate/events", br#"{"type":"new","after":{"id":"e","camera":"c","label":"person"}}"#),
        Ok(MqttMessage::Event(_))
    ));
    assert!(matches!(
        decode_mqtt("frigate", "frigate/c/motion", b"ON"),
        Ok(MqttMessage::Motion { .. })
    ));
    assert!(matches!(
        decode_mqtt("frigate", "frigate/c/person", b"2"),
        Ok(MqttMessage::ObjectCount { count: 2, .. })
    ));
}

#[test]
fn the_cameras_a_configuration_names_are_read_in_a_stable_order() {
    let cameras = parse_config(CONFIG.as_bytes()).expect("parses");
    let ids: Vec<&str> = cameras.iter().map(|camera| camera.id.as_str()).collect();
    assert_eq!(ids, vec!["back_yard", "front_door"]);
    let stats = parse_stats(STATS.as_bytes()).expect("parses");
    let ids: Vec<&str> = stats.iter().map(|entry| entry.id.as_str()).collect();
    assert_eq!(ids, vec!["back_yard", "front_door"]);
    let events = parse_events(&events_body(&[event("e1", "front_door", "person", 0.5, &[])]))
        .expect("parses");
    assert_eq!(events.len(), 1);
}
