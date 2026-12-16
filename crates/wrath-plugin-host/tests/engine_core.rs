//! The engine, step by step: no bus, no sockets, no clock but a manual one. Each test drives
//! ticks and commands by hand against fake devices behind a scripted transport.

mod support;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{json, Value};
use support::*;
use wrath_core::SchemaName;
use wrath_plugin_host::codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found, HttpCall,
};
use wrath_plugin_host::engine::{
    codes, Answer, DiscoveryJob, EngineCore, EngineEvent, ManualClock, Target, TickPlan,
    DEVICES_KEY,
};
use wrath_plugin_host::kv::{KvError, KvStore, MemoryKv};
use wrath_plugin_host::manifest::Derived;
use wrath_plugin_host::transport::{Reply, Transport, TransportError, Wire};

fn core(
    derived: Derived,
    codec: Arc<dyn CodecRunner>,
    kv: &MemoryKv,
    targets: Vec<Target>,
) -> EngineCore {
    EngineCore::new(
        Arc::new(derived),
        codec,
        Arc::new(ManualClock::new(1_700_000_000_000, 7)),
        KvStore::open(65_536, Arc::new(kv.clone())),
        targets,
    )
    .expect("the engine starts")
}

/// One tick, as the adapter runs it (without requests arriving in between).
async fn tick(core: &mut EngineCore, transport: &dyn Transport) -> Vec<EngineEvent> {
    let mut events = Vec::new();
    match core.plan_tick() {
        TickPlan::Idle => {}
        TickPlan::Discovery(jobs) => {
            for job in jobs {
                match job {
                    DiscoveryJob::Broadcast { payload } => {
                        let result = transport
                            .broadcast(38899, &payload, std::time::Duration::ZERO)
                            .await;
                        events.extend(core.apply_broadcast(result));
                    }
                    DiscoveryJob::Probe { target, wire } => {
                        let result = transport.exchange(&wire, std::time::Duration::ZERO).await;
                        events.extend(core.apply_probe(target.as_ref(), result));
                    }
                    DiscoveryJob::Ask {
                        asked,
                        target,
                        wire,
                    } => {
                        let result = transport.exchange(&wire, std::time::Duration::ZERO).await;
                        events.extend(core.apply_asked(&asked, target.as_ref(), result));
                    }
                }
            }
        }
        TickPlan::Poll(jobs) => {
            for job in jobs {
                let result = transport
                    .exchange(&job.wire, std::time::Duration::ZERO)
                    .await;
                events.extend(core.apply_poll(&job, result));
            }
        }
    }
    events
}

fn facts<'a>(events: &'a [EngineEvent], trait_name: &str) -> Vec<(&'a str, &'a Value)> {
    events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::Fact {
                slug,
                trait_name: t,
                payload,
            } if t == trait_name => Some((slug.as_str(), payload)),
            _ => None,
        })
        .collect()
}

fn mounts(events: &[EngineEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::Mount { slug, profile, .. } => Some((slug.clone(), profile.clone())),
            _ => None,
        })
        .collect()
}

fn schema(name: &str) -> SchemaName {
    SchemaName::parse(name).unwrap()
}

type WizLab = Arc<Mutex<HashMap<String, FakeWiz>>>;

const COLOR_MAC: &str = "a8bb50000001";
const PLUG_MAC: &str = "a8bb50000002";

fn wiz_lab() -> (WizLab, Arc<Script>) {
    let lab: WizLab = Arc::new(Mutex::new(HashMap::new()));
    lab.lock().insert(
        "192.168.1.10".into(),
        FakeWiz::new(COLOR_MAC, "ESP01_SHRGB_03"),
    );
    lab.lock().insert(
        "192.168.1.11".into(),
        FakeWiz::new(PLUG_MAC, "ESP10_SOCKET_06"),
    );
    let (answers, everyone) = (Arc::clone(&lab), Arc::clone(&lab));
    let script = Script::new(move |wire| match wire {
        Wire::Datagram { host, payload, .. } => {
            match answers.lock().get_mut(host).and_then(|d| d.answer(payload)) {
                Some(reply) => Ok(Reply::Datagram(reply)),
                None => Err(TransportError::Timeout),
            }
        }
        other => panic!("a WiZ plugin sent {other:?}"),
    })
    .with_broadcast(move |_| {
        everyone
            .lock()
            .iter()
            .map(|(host, device)| (host.clone(), device.config()))
            .collect()
    });
    (lab, script)
}

fn wiz_core(kv: &MemoryKv) -> (EngineCore, Arc<WizCodec>) {
    let codec = Arc::new(WizCodec::default());
    (
        core(derive_local("wiz", &[]), codec.clone(), kv, Vec::new()),
        codec,
    )
}

#[tokio::test]
async fn discovery_mounts_each_profile_and_only_changes_are_published() {
    let (lab, script) = wiz_lab();
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    assert!(engine.restore().is_empty());

    let found = tick(&mut engine, script.as_ref()).await;
    let mut mounted = mounts(&found);
    mounted.sort();
    assert_eq!(
        mounted,
        vec![
            (COLOR_MAC.to_string(), "color".to_string()),
            (PLUG_MAC.to_string(), "plug".to_string())
        ]
    );
    assert_eq!(facts(&found, "name").len(), 2);

    let first = tick(&mut engine, script.as_ref()).await;
    assert_eq!(facts(&first, "availability").len(), 2, "both come up");
    assert_eq!(facts(&first, "switch").len(), 2);
    assert_eq!(
        facts(&first, "brightness"),
        vec![(COLOR_MAC, &json!({"level": 0.5}))],
        "a plug has no brightness"
    );
    assert_eq!(
        facts(&first, "color_temp"),
        vec![(COLOR_MAC, &json!({"kelvin": 2700}))]
    );

    assert!(
        tick(&mut engine, script.as_ref()).await.is_empty(),
        "nothing changed, nothing published"
    );

    lab.lock().get_mut("192.168.1.10").unwrap().on = true;
    let changed = tick(&mut engine, script.as_ref()).await;
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(
        facts(&changed, "switch"),
        vec![(COLOR_MAC, &json!({"on": true}))]
    );
}

#[tokio::test]
async fn going_white_then_back_to_the_same_colour_publishes_the_colour_again() {
    let (lab, script) = wiz_lab();
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    tick(&mut engine, script.as_ref()).await;
    let bulb = |f: &dyn Fn(&mut FakeWiz)| f(lab.lock().get_mut("192.168.1.10").unwrap());

    bulb(&|b| b.rgb = Some([255, 0, 0]));
    let red = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        facts(&red, "color"),
        vec![(COLOR_MAC, &json!({"hue": 0.0, "saturation": 1.0}))]
    );

    bulb(&|b| b.rgb = None);
    let white = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        facts(&white, "color_temp"),
        vec![(COLOR_MAC, &json!({"kelvin": 2700}))]
    );

    bulb(&|b| b.rgb = Some([255, 0, 0]));
    let red_again = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        facts(&red_again, "color"),
        vec![(COLOR_MAC, &json!({"hue": 0.0, "saturation": 1.0}))],
        "the same red is the light's mode again"
    );
}

#[tokio::test]
async fn a_new_address_is_followed_not_mounted_twice() {
    let (lab, script) = wiz_lab();
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    tick(&mut engine, script.as_ref()).await;
    let moved = lab.lock().remove("192.168.1.10").unwrap();
    lab.lock().insert("192.168.1.20".into(), moved);

    engine.set_targets(Vec::new()); // look again at the next tick
    let again = tick(&mut engine, script.as_ref()).await;
    assert!(mounts(&again).is_empty(), "{again:?}");
    let color = engine
        .devices()
        .into_iter()
        .find(|d| d.id == COLOR_MAC)
        .unwrap();
    assert_eq!(color.host.as_deref(), Some("192.168.1.20"));
    script.take_sent();
    tick(&mut engine, script.as_ref()).await;
    assert!(script
        .take_sent()
        .iter()
        .any(|w| matches!(w, Wire::Datagram { host, .. } if host == "192.168.1.20")));
}

#[tokio::test]
async fn consecutive_failures_back_off_even_when_deferred() {
    let (lab, script) = wiz_lab();
    lab.lock().remove("192.168.1.11");
    for (interval, expected) in [
        (1, &[0, 2, 6, 14, 30, 62, 122][..]),
        (5, &[0, 2, 6, 14, 26]),
        (180, &[0, 2, 6, 14, 22]),
        (300, &[0, 2, 6, 12, 18]),
        (3600, &[0, 1, 2, 3]),
    ] {
        let mut derived = derive_local("wiz", &[]);
        derived.poll.every_secs = interval;
        derived.discovery.every_secs = 86_400;
        let mut engine = core(
            derived,
            Arc::new(WizCodec::default()),
            &MemoryKv::new(),
            vec![],
        );
        tick(&mut engine, script.as_ref()).await;

        let mut attempts = Vec::new();
        for i in 0..=*expected.last().unwrap() {
            if let TickPlan::Poll(jobs) = engine.plan_tick() {
                attempts.push(i);
                for job in &jobs {
                    engine.apply_poll(job, Err(TransportError::Timeout));
                }
                if i == 2 {
                    engine.defer(&jobs);
                }
            }
        }
        assert_eq!(attempts, expected, "poll interval: {interval}s");
    }
}

#[tokio::test]
async fn a_silent_device_is_skipped_then_down_after_stale_after_misses_then_up_once() {
    let (lab, script) = wiz_lab();
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    lab.lock().remove("192.168.1.11");
    tick(&mut engine, script.as_ref()).await;
    tick(&mut engine, script.as_ref()).await; // up
    let bulb = lab.lock().remove("192.168.1.10").unwrap();

    let mut ticks = 0;
    let mut down = Vec::new();
    script.take_sent();
    while down.is_empty() && ticks < 40 {
        ticks += 1;
        let events = tick(&mut engine, script.as_ref()).await;
        down = facts(&events, "availability")
            .into_iter()
            .map(|(s, p)| (s.to_string(), p.clone()))
            .collect();
    }
    assert_eq!(
        down,
        vec![(COLOR_MAC.to_string(), json!({"status": "down"}))]
    );
    let polls = script.take_sent().len();
    assert_eq!(polls, 3, "three misses (stale_after = 3)");
    assert!(
        ticks > polls,
        "backoff skipped ticks: {ticks} ticks, {polls} polls"
    );

    lab.lock().insert("192.168.1.10".into(), bulb);
    let mut ups = 0;
    for _ in 0..40 {
        let events = tick(&mut engine, script.as_ref()).await;
        ups += facts(&events, "availability")
            .iter()
            .filter(|(_, p)| p["status"] == "up")
            .count();
    }
    assert_eq!(ups, 1, "up once, at the first answer");
}

#[tokio::test]
async fn kasas_binary_probe_comes_from_the_codec_and_its_replies_are_decrypted() {
    let lab = Arc::new(Mutex::new(FakeKasa {
        id: "8006ABCD".into(),
        alias: "Kettle".into(),
        on: true,
        metered: true,
    }));
    let (answers, hello) = (Arc::clone(&lab), Arc::clone(&lab));
    let script = Script::new(move |wire| match wire {
        Wire::Datagram { payload, .. } => {
            Ok(Reply::Datagram(answers.lock().answer(payload).unwrap()))
        }
        other => panic!("{other:?}"),
    })
    .with_broadcast(move |probe| {
        vec![("192.168.1.40".into(), hello.lock().answer(probe).unwrap())]
    });
    let mut engine = core(
        derive_local("kasa", &[]),
        Arc::new(KasaCodec),
        &MemoryKv::new(),
        Vec::new(),
    );

    let found = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        script.broadcasts.lock()[0],
        kasa_encrypt(br#"{"system":{"get_sysinfo":{}}}"#)
    );
    assert_eq!(
        mounts(&found),
        vec![("d-8006abcd".to_string(), "metered".to_string())]
    );
    assert_eq!(
        facts(&found, "name"),
        vec![("d-8006abcd", &json!({"name": "Kettle"}))]
    );

    let state = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        facts(&state, "power"),
        vec![("d-8006abcd", &json!({"watts": 12.5}))]
    );
    assert_eq!(
        facts(&state, "energy"),
        vec![("d-8006abcd", &json!({"kwh": 1.5}))]
    );

    let (_, answer) = engine
        .command(
            script.as_ref(),
            "d-8006abcd",
            &schema("switch@1"),
            &json!({"on": false}),
        )
        .await;
    assert_eq!(answer, Answer::State(json!({"on": false})));
    assert!(!lab.lock().on);
}

type ShellyLab = Arc<Mutex<FakeShelly>>;

fn shelly_script(lab: &ShellyLab) -> Arc<Script> {
    let lab = Arc::clone(lab);
    Script::new(move |wire| {
        let (path, query) = http_parts(wire);
        let method = path.trim_start_matches("/rpc/");
        ok_json(&lab.lock().rpc(method, &query))
    })
}

#[tokio::test]
async fn identical_polls_in_one_tick_are_sent_once() {
    let lab: ShellyLab = Arc::new(Mutex::new(FakeShelly::new("a8032ab1")));
    let script = shelly_script(&lab);
    let mut engine = core(
        derive_local("shelly", &[]),
        Arc::new(ShellyCodec),
        &MemoryKv::new(),
        vec![Target::new("Hall", "192.168.1.30")],
    );
    let found = tick(&mut engine, script.as_ref()).await;
    let mut mounted = mounts(&found);
    mounted.sort();
    assert_eq!(
        mounted,
        vec![
            ("a8032ab1-cover0".to_string(), "shutter".to_string()),
            ("a8032ab1-switch0".to_string(), "metered".to_string()),
            ("a8032ab1-switch1".to_string(), "metered".to_string()),
        ]
    );
    let mut names: Vec<String> = facts(&found, "name")
        .iter()
        .map(|(_, p)| p["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(names, vec!["Hall", "Hall 2", "Hall 3"]);

    script.take_sent();
    let state = tick(&mut engine, script.as_ref()).await;
    let sent = script.take_sent();
    assert_eq!(
        sent.len(),
        1,
        "one Shelly.GetStatus for three Things: {sent:?}"
    );
    assert_eq!(http_parts(&sent[0]).0, "/rpc/Shelly.GetStatus");
    let Wire::Http { url, .. } = &sent[0] else {
        unreachable!()
    };
    assert!(
        url.starts_with("http://192.168.1.30/rpc/"),
        "port 80 is the default: {url}"
    );
    assert_eq!(facts(&state, "switch").len(), 2);
    assert_eq!(
        facts(&state, "cover"),
        vec![(
            "a8032ab1-cover0",
            &json!({"state": "closed", "position": 0.0})
        )]
    );
}

#[tokio::test]
async fn a_cover_that_starts_opening_is_confirmed_and_followed_until_it_settles() {
    let lab: ShellyLab = Arc::new(Mutex::new(FakeShelly::new("a8032ab1")));
    let script = shelly_script(&lab);
    let mut engine = core(
        derive_local("shelly", &[]),
        Arc::new(ShellyCodec),
        &MemoryKv::new(),
        vec![Target::new("Hall", "192.168.1.30")],
    );
    tick(&mut engine, script.as_ref()).await;
    tick(&mut engine, script.as_ref()).await;

    let (events, answer) = engine
        .command(
            script.as_ref(),
            "a8032ab1-cover0",
            &schema("cover@1"),
            &json!({"position": 1.0}),
        )
        .await;
    assert_eq!(
        answer,
        Answer::State(json!({"state": "opening", "position": 0.0}))
    );
    assert_eq!(
        facts(&events, "cover"),
        vec![(
            "a8032ab1-cover0",
            &json!({"state": "opening", "position": 0.0})
        )]
    );

    // A lost follow-up must back off even while the cover is moving.
    let TickPlan::Poll(jobs) = engine.plan_tick() else {
        panic!("expected a settling poll")
    };
    for job in jobs {
        engine.apply_poll(&job, Err(TransportError::Timeout));
    }
    assert!(
        matches!(engine.plan_tick(), TickPlan::Idle),
        "settling bypassed backoff"
    );

    lab.lock().settle();
    let settled = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        facts(&settled, "cover"),
        vec![(
            "a8032ab1-cover0",
            &json!({"state": "open", "position": 1.0})
        )]
    );

    let (_, switched) = engine
        .command(
            script.as_ref(),
            "a8032ab1-switch1",
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert_eq!(switched, Answer::State(json!({"on": true})));
    assert_eq!(lab.lock().outputs, [false, true]);
}

fn nuki(jammed: bool) -> (Arc<Mutex<FakeNuki>>, Arc<Script>) {
    let lab = Arc::new(Mutex::new(FakeNuki {
        locks: vec![(11, "Front".into(), 3, 80), (12, "Back".into(), 1, 55)],
        jammed,
    }));
    let bridge = Arc::clone(&lab);
    let script = Script::new(move |wire| {
        let (path, query) = http_parts(wire);
        match path.as_str() {
            "/list" => ok_json(&bridge.lock().list()),
            "/lockAction" => {
                let id = query["nukiId"].parse().unwrap();
                let action = query["action"].parse().unwrap();
                ok_json(&bridge.lock().lock_action(id, action))
            }
            other => panic!("{other}"),
        }
    });
    (lab, script)
}

#[tokio::test]
async fn one_list_reads_every_lock_and_the_token_stays_a_placeholder() {
    let (_, script) = nuki(false);
    let mut engine = core(
        derive_local("nuki", &[]),
        Arc::new(NukiCodec),
        &MemoryKv::new(),
        vec![Target::new("Bridge", "192.168.1.50")],
    );
    let found = tick(&mut engine, script.as_ref()).await;
    assert_eq!(mounts(&found).len(), 2);
    let names: Vec<&Value> = facts(&found, "name").into_iter().map(|(_, p)| p).collect();
    assert_eq!(
        names,
        vec![&json!({"name": "Front"}), &json!({"name": "Back"})],
        "several locks keep their own names"
    );
    script.take_sent();
    let state = tick(&mut engine, script.as_ref()).await;
    let sent = script.take_sent();
    assert_eq!(sent.len(), 1, "/list once for two locks");
    let (path, query) = http_parts(&sent[0]);
    assert_eq!(path, "/list");
    assert_eq!(
        query["token"], "secret://token",
        "the engine never holds the token"
    );
    let Wire::Http { url, .. } = &sent[0] else {
        unreachable!()
    };
    assert!(url.starts_with("http://192.168.1.50:8080/list?"), "{url}");
    assert_eq!(facts(&state, "lock").len(), 2);
    assert_eq!(facts(&state, "battery").len(), 2);
}

#[tokio::test]
async fn a_lock_that_does_not_move_is_not_confirmed() {
    let (lab, script) = nuki(true);
    let mut engine = core(
        derive_local("nuki", &[]),
        Arc::new(NukiCodec),
        &MemoryKv::new(),
        vec![Target::new("Bridge", "192.168.1.50")],
    );
    tick(&mut engine, script.as_ref()).await;
    let (_, answer) = engine
        .command(
            script.as_ref(),
            "nuki-11",
            &schema("lock@1"),
            &json!({"locked": true}),
        )
        .await;
    assert_eq!(
        answer,
        Answer::Refused {
            code: codes::NOT_CONFIRMED,
            message: "Front did not start moving".into()
        }
    );

    lab.lock().jammed = false;
    let (_, answer) = engine
        .command(
            script.as_ref(),
            "nuki-11",
            &schema("lock@1"),
            &json!({"locked": true}),
        )
        .await;
    assert_eq!(
        answer,
        Answer::State(json!({"locked": true, "state": "locked"}))
    );
}

#[test]
fn writable_levels_use_the_bounds_for_each_trait() {
    use wrath_plugin_host::engine::normalise_command;
    let derived = derive_local("shelly", &[]);
    let command = |name, value| normalise_command(&derived, name, &value).payload;
    assert_eq!(command("fan", json!({"speed":101})), json!({"speed":100.0}));
    assert_eq!(
        command(
            "blind",
            json!({"target_position":2, "target_tilt":-1, "vertical_tilt":3,"target_vertical_tilt":-2})
        ),
        json!({"target_position":1.0, "target_tilt":0.0,"vertical_tilt":1.0,"target_vertical_tilt":0.0})
    );
}

#[test]
fn thermostat_dispatch_and_confirmation_share_the_same_setpoints() {
    use wrath_plugin_host::engine::{normalise_command, progress, Progress};
    let derived = derive_local("wiz", &[]);
    let command = normalise_command(
        &derived,
        "thermostat",
        &json!({
            "mode":"auto", "heat_celsius":20.24, "cool_celsius":26, "cool_setpoint_celsius":24.06
        }),
    );
    assert_eq!(
        command.payload,
        json!({"mode":"auto","heat_setpoint_celsius":20.24,"cool_setpoint_celsius":24.06})
    );
    let check = |reported| progress("thermostat", &command.payload, &reported, None);
    assert_eq!(
        check(json!({"mode":"auto","heat_setpoint_celsius":20,"cool_setpoint_celsius":24})),
        Progress::AtTarget
    );
    assert_eq!(
        check(json!({"mode":"auto","heat_celsius":20,"cool_celsius":24})),
        Progress::AtTarget
    );
    assert_eq!(
        check(json!({"mode":"auto","heat_setpoint_celsius":20})),
        Progress::NotMoving
    );
    assert_eq!(
        check(json!({"mode":"auto","heat_setpoint_celsius":19,"cool_setpoint_celsius":24})),
        Progress::NotMoving
    );
}

#[tokio::test]
async fn confirm_answers_with_the_devices_own_read_back() {
    let (lab, script) = wiz_lab();
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    tick(&mut engine, script.as_ref()).await;
    script.take_sent();

    let (_, half) = engine
        .command(
            script.as_ref(),
            COLOR_MAC,
            &schema("brightness@1"),
            &json!({"level": 0.5}),
        )
        .await;
    assert_eq!(half, Answer::State(json!({"level": 0.5})));
    assert_eq!(script.take_sent().len(), 2, "the write and one read-back");

    // WiZ floors dimming at 10%: the answer is what the bulb did.
    let (_, floor) = engine
        .command(
            script.as_ref(),
            COLOR_MAC,
            &schema("brightness@1"),
            &json!({"level": 0.05}),
        )
        .await;
    assert_eq!(floor, Answer::State(json!({"level": 0.1})));
    assert_eq!(lab.lock()["192.168.1.10"].dimming, 10);

    // Colour temperature is clamped to [ranges] kelvin before the codec sees it.
    let (_, warm) = engine
        .command(
            script.as_ref(),
            COLOR_MAC,
            &schema("color_temp@1"),
            &json!({"kelvin": 9000}),
        )
        .await;
    assert_eq!(warm, Answer::State(json!({"kelvin": 6500})));
}

#[tokio::test]
async fn a_stale_reply_before_the_real_one_cannot_confirm_a_write() {
    let lab: WizLab = Arc::new(Mutex::new(HashMap::new()));
    lab.lock().insert(
        "192.168.1.10".into(),
        FakeWiz::new(COLOR_MAC, "ESP01_SHRGB_03"),
    );
    let stale: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let (answers, late, everyone) = (Arc::clone(&lab), Arc::clone(&stale), Arc::clone(&lab));
    let script = Script::new(move |wire| {
        let Wire::Datagram { host, payload, .. } = wire else {
            unreachable!()
        };
        let mut lab = answers.lock();
        let device = lab.get_mut(host).unwrap();
        if payload.windows(8).any(|w| w == b"setPilot") {
            // The reply to a poll sent before this write is still on its way.
            *late.lock() = Some(device.pilot());
        } else if let Some(old) = late.lock().take() {
            return Ok(Reply::Datagram(old));
        }
        Ok(Reply::Datagram(device.answer(payload).unwrap()))
    })
    .with_broadcast(move |_| {
        everyone
            .lock()
            .iter()
            .map(|(h, d)| (h.clone(), d.config()))
            .collect()
    });
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    tick(&mut engine, script.as_ref()).await;
    script.take_sent();

    let (events, answer) = engine
        .command(
            script.as_ref(),
            COLOR_MAC,
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert_eq!(answer, Answer::State(json!({"on": true})));
    assert_eq!(
        script.take_sent().len(),
        3,
        "the write, the stale read, the real read"
    );
    let switches = facts(&events, "switch");
    assert_eq!(switches.last().unwrap().1, &json!({"on": true}));
}

#[tokio::test]
async fn a_cloud_without_confirm_answers_from_the_command_and_the_key_stays_a_placeholder() {
    let devices = json!({"data": [
        {"sku": "H6008", "device": "AA:BB:CC:DD", "deviceName": "Desk", "capabilities": [{"instance": "powerSwitch"}, {"instance": "brightness"}]},
        {"sku": "H5080", "device": "11:22", "deviceName": "Fan plug", "capabilities": [{"instance": "powerSwitch"}]},
    ]});
    let script = Script::new(move |wire| {
        let (path, _) = http_parts(wire);
        match path.as_str() {
            "/router/api/v1/user/devices" => ok_json(&devices),
            "/router/api/v1/device/control" => ok_json(&json!({"code": 200})),
            "/router/api/v1/device/state" => ok_json(&json!({"payload": {"capabilities": [
                {"instance": "powerSwitch", "state": {"value": 0}},
                {"instance": "online", "state": {"value": false}},
            ]}})),
            other => panic!("{other}"),
        }
    });
    let derived = wrath_plugin_host::manifest::PluginManifest::parse(&fixture("govee-cloud"))
        .unwrap()
        .derive()
        .unwrap();
    let mut engine = core(derived, Arc::new(GoveeCodec), &MemoryKv::new(), Vec::new());
    let found = tick(&mut engine, script.as_ref()).await;
    let mut mounted = mounts(&found);
    mounted.sort();
    assert_eq!(
        mounted,
        vec![
            ("aa-bb-cc-dd".to_string(), "dimmable".to_string()),
            ("d-11-22".to_string(), "plug".to_string())
        ]
    );
    for wire in script.take_sent() {
        let Wire::Http { url, headers, .. } = wire else {
            unreachable!()
        };
        assert!(
            url.starts_with("https://openapi.api.govee.com/router/api/v1/"),
            "{url}"
        );
        assert!(headers.contains(&("Govee-API-Key".to_string(), "secret://api_key".to_string())));
    }

    let state = tick(&mut engine, script.as_ref()).await;
    assert_eq!(
        facts(&state, "availability"),
        vec![
            ("aa-bb-cc-dd", &json!({"status": "down"})),
            ("d-11-22", &json!({"status": "down"}))
        ],
        "the cloud answered, and says the lights are offline"
    );

    script.take_sent();
    let (_, answer) = engine
        .command(
            script.as_ref(),
            "aa-bb-cc-dd",
            &schema("brightness@1"),
            &json!({"level": 0.3}),
        )
        .await;
    assert_eq!(answer, Answer::State(json!({"level": 0.3})));
    let sent = script.take_sent();
    assert_eq!(sent.len(), 1, "no read-back with confirm off");
    let Wire::Http {
        body: Some(body), ..
    } = &sent[0]
    else {
        unreachable!()
    };
    let body: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["payload"]["capability"]["value"], json!(30.0));
    // Seeds count up from the manual clock's 7, one per codec call: the same run, the same id.
    assert_eq!(
        body["requestId"],
        json!("c13"),
        "the codec's seed comes from the host's clock"
    );
}

#[tokio::test]
async fn a_request_outside_the_profile_never_reaches_the_codec() {
    let (_, script) = wiz_lab();
    let (mut engine, codec) = wiz_core(&MemoryKv::new());
    tick(&mut engine, script.as_ref()).await;
    script.take_sent();
    let (_, answer) = engine
        .command(
            script.as_ref(),
            PLUG_MAC,
            &schema("brightness@1"),
            &json!({"level": 0.5}),
        )
        .await;
    assert!(
        matches!(
            answer,
            Answer::Refused {
                code: codes::UNSUPPORTED_CAPABILITY,
                ..
            }
        ),
        "{answer:?}"
    );
    assert_eq!(codec.encodes.load(Ordering::SeqCst), 0);
    assert!(script.take_sent().is_empty());
    let (_, nobody) = engine
        .command(
            script.as_ref(),
            "nobody",
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert!(matches!(
        nobody,
        Answer::Refused {
            code: codes::DEVICE_UNREACHABLE,
            ..
        }
    ));
}

#[tokio::test]
async fn every_refusal_has_its_code() {
    let (lab, script) = wiz_lab();
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    tick(&mut engine, script.as_ref()).await;
    let gone = lab.lock().remove("192.168.1.10").unwrap();
    script.take_sent();
    let (_, write_timeout) = engine
        .command(
            script.as_ref(),
            COLOR_MAC,
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert_eq!(
        write_timeout,
        Answer::Refused {
            code: codes::DEVICE_TIMEOUT,
            message: format!("{COLOR_MAC} did not answer in time")
        }
    );
    assert_eq!(
        script.take_sent().len(),
        2,
        "sent once more: commands are absolute"
    );
    let refused_transport =
        Script::new(|_| Err(TransportError::Unreachable("connection refused".into())));
    let (_, unreachable) = engine
        .command(
            refused_transport.as_ref(),
            COLOR_MAC,
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert_eq!(
        unreachable,
        Answer::Refused {
            code: codes::DEVICE_UNREACHABLE,
            message: format!("{COLOR_MAC} did not answer")
        }
    );
    lab.lock().insert("192.168.1.10".into(), gone);

    // Written, but never reports its state.
    let mute = Script::new(|wire| {
        let Wire::Datagram { payload, .. } = wire else {
            unreachable!()
        };
        if payload.windows(8).any(|w| w == b"setPilot") {
            Ok(Reply::Datagram(
                br#"{"method":"setPilot","result":{"success":true}}"#.to_vec(),
            ))
        } else {
            Err(TransportError::Timeout)
        }
    });
    let (_, timeout) = engine
        .command(
            mute.as_ref(),
            COLOR_MAC,
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert!(
        matches!(
            timeout,
            Answer::Refused {
                code: codes::DEVICE_TIMEOUT,
                ..
            }
        ),
        "{timeout:?}"
    );

    let garbage = Script::new(|_| Ok(Reply::Datagram(b"not json".to_vec())));
    let (_, protocol) = engine
        .command(
            garbage.as_ref(),
            COLOR_MAC,
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert!(
        matches!(
            protocol,
            Answer::Refused {
                code: codes::PROTOCOL_ERROR,
                ..
            }
        ),
        "{protocol:?}"
    );

    let lab: ShellyLab = Arc::new(Mutex::new(FakeShelly::new("a8032ab1")));
    let open = shelly_script(&lab);
    let mut shelly = core(
        derive_local("shelly", &[]),
        Arc::new(ShellyCodec),
        &MemoryKv::new(),
        vec![Target::new("Hall", "192.168.1.30")],
    );
    tick(&mut shelly, open.as_ref()).await;
    let locked = Script::new(|_| {
        Ok(Reply::Http {
            status: 401,
            body: Vec::new(),
        })
    });
    let (_, refused) = shelly
        .command(
            locked.as_ref(),
            "a8032ab1-switch0",
            &schema("switch@1"),
            &json!({"on": true}),
        )
        .await;
    assert_eq!(
        refused,
        Answer::Refused {
            code: codes::DEVICE_REFUSED,
            message: "Hall 2 asks for a password; add it in the integration's settings".into()
        }
    );
}

#[tokio::test]
async fn paths_survive_a_restart_through_the_private_store() {
    let kv = MemoryKv::new();
    let (_, script) = wiz_lab();
    let (mut first, _) = wiz_core(&kv);
    tick(&mut first, script.as_ref()).await;
    let used = first.kv().used_bytes();
    let stored = first.kv().get(DEVICES_KEY).unwrap().len();
    assert_eq!(
        used,
        DEVICES_KEY.len() + stored,
        "keys count toward the bound"
    );
    drop(first);

    let mut derived = derive_local("wiz", &[]);
    derived.polls_per_tick = 1;
    derived.discovery.every_secs = 2 * derived.poll.every_secs;
    let mut second = core(derived, Arc::new(WizCodec::default()), &kv, Vec::new());
    let restored = second.restore();
    let mut mounted = mounts(&restored);
    mounted.sort();
    assert_eq!(
        mounted,
        vec![
            (COLOR_MAC.to_string(), "color".to_string()),
            (PLUG_MAC.to_string(), "plug".to_string())
        ],
        "mounted before any reply"
    );

    let initial = tick(&mut second, script.as_ref()).await;
    let polled = facts(&initial, "switch");
    assert_eq!(polled.len(), 1, "first tick polls within budget");
    assert!(matches!(second.plan_tick(), TickPlan::Discovery(_)));

    let next = tick(&mut second, script.as_ref()).await;
    let resumed = facts(&next, "switch");
    assert_eq!(resumed.len(), 1);
    assert_ne!(polled[0].0, resumed[0].0, "resume the round robin");
    assert!(matches!(second.plan_tick(), TickPlan::Discovery(_)));
}

#[tokio::test]
async fn slugs_are_path_safe_and_never_collide() {
    let lab: WizLab = Arc::new(Mutex::new(HashMap::new()));
    lab.lock().insert(
        "192.168.1.10".into(),
        FakeWiz::new("AA:BB:CC", "ESP01_SHRGB_03"),
    );
    lab.lock().insert(
        "192.168.1.11".into(),
        FakeWiz::new("aa-bb-cc", "ESP10_SOCKET_06"),
    );
    let everyone = Arc::clone(&lab);
    let script = Script::new(|_| Err(TransportError::Timeout)).with_broadcast(move |_| {
        let lab = everyone.lock();
        let mut all: Vec<(String, Vec<u8>)> =
            lab.iter().map(|(h, d)| (h.clone(), d.config())).collect();
        all.sort();
        all
    });
    let (mut engine, _) = wiz_core(&MemoryKv::new());
    let found = tick(&mut engine, script.as_ref()).await;
    let slugs: Vec<String> = mounts(&found).into_iter().map(|(s, _)| s).collect();
    assert_eq!(
        slugs,
        vec!["aa-bb-cc".to_string(), "aa-bb-cc-2".to_string()]
    );
}

#[test]
fn the_private_store_counts_keys_and_values() {
    let mut store = KvStore::open(16, Arc::new(MemoryKv::new()));
    store.put("abcd", b"12345678").unwrap();
    assert_eq!(store.used_bytes(), 12);
    assert_eq!(
        store.put("efgh", b"1"),
        Err(KvError::Full {
            max_bytes: 16,
            needed: 17
        })
    );
    store.put("abcd", b"1234567890").unwrap();
    assert_eq!(store.used_bytes(), 14);
    store.delete("abcd");
    assert_eq!(store.used_bytes(), 0);
    assert_eq!(store.put("", b"x"), Err(KvError::BadKey));
}

#[tokio::test]
async fn button_presses_are_never_deduplicated_while_stateful_traits_are() {
    use wrath_plugin_host::codec::{
        CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found,
    };

    struct RemoteCodec;
    impl CodecRunner for RemoteCodec {
        fn identify(&self, _reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
            Ok(vec![Found::new("rem-1", "remote").name("Wall Remote")])
        }
        fn poll_request(&self, _dev: &Device, _ctx: &CodecContext) -> Option<CodecRequest> {
            None
        }
        fn decode_state(
            &self,
            _dev: &Device,
            reply: &[u8],
            _ctx: &CodecContext,
        ) -> Result<FactMap, CodecError> {
            let v: Value =
                serde_json::from_slice(reply).map_err(|e| CodecError::Malformed(e.to_string()))?;
            let mut map = FactMap::new();
            if let Some(history) = v.get("history") {
                map.insert("button".to_string(), history.clone());
            }
            if let Some(press) = v.get("press") {
                let mut button = json!({ "press": press });
                if let Some(event) = v.get("event") {
                    button["event"] = event.clone();
                }
                map.insert("button".to_string(), button);
            }
            if let Some(on) = v.get("on") {
                map.insert("switch".to_string(), json!({ "on": on }));
            }
            Ok(map)
        }
        fn encode_command(
            &self,
            _dev: &Device,
            _cmd: &Command,
            _ctx: &CodecContext,
        ) -> Result<CodecRequest, CodecError> {
            Err(CodecError::Unsupported)
        }
    }

    let manifest = r#"
id = "remote-test"
name = "Remote Test"
category = "other"
summary = "Stateless button test"

[udp]
port = 40001

[discovery]
probe = "hi"
broadcast = true

[poll]
request = "state"
every_secs = 10

[profiles]
remote = ["button", "switch"]
"#;
    let derived = wrath_plugin_host::PluginManifest::parse(manifest)
        .unwrap()
        .derive()
        .unwrap();
    let mut engine = core(derived, Arc::new(RemoteCodec), &MemoryKv::new(), Vec::new());
    let script = Script::new(|_| Ok(Reply::Datagram(br#"{"press":"single","on":true}"#.to_vec())))
        .with_broadcast(|_| vec![("192.168.1.50".to_string(), b"ok".to_vec())]);

    // Tick 1: discovery
    tick(&mut engine, script.as_ref()).await;
    // Tick 2: first identical press + switch
    let first = tick(&mut engine, script.as_ref()).await;
    let first_buttons = facts(&first, "button");
    let first_switches = facts(&first, "switch");
    assert_eq!(first_buttons.len(), 1);
    assert_eq!(first_switches.len(), 1);

    // Tick 3: second IDENTICAL press + switch -> button MUST emit again, switch MUST be deduped!
    let second = tick(&mut engine, script.as_ref()).await;
    let second_buttons = facts(&second, "button");
    let second_switches = facts(&second, "switch");
    assert_eq!(
        second_buttons.len(),
        1,
        "identical button press must emit a second Fact"
    );
    assert_eq!(*second_buttons[0].1, json!({ "press": "single" }));
    assert!(
        second_switches.is_empty(),
        "unchanged switch must remain deduplicated"
    );
    // A codec that reads a history sees one press in every reply for a while. It names the
    // press, and a named press is published once, without its name.
    let named = |event: Value| {
        let reply = json!({ "press": "single", "event": event }).to_string().into_bytes();
        Script::new(move |_| Ok(Reply::Datagram(reply.clone())))
            .with_broadcast(|_| vec![("192.168.1.50".to_string(), b"ok".to_vec())])
    };
    let history = named(json!("e-1"));
    let published = tick(&mut engine, history.as_ref()).await;
    let presses = facts(&published, "button");
    assert_eq!(presses.len(), 1);
    assert_eq!(*presses[0].1, json!({ "press": "single" }), "the name stays in the host");
    for _ in 0..2 {
        let again = tick(&mut engine, history.as_ref()).await;
        assert!(
            facts(&again, "button").is_empty(),
            "a press already published was published again"
        );
    }
    let another = named(json!("e-2"));
    let published = tick(&mut engine, another.as_ref()).await;
    assert_eq!(facts(&published, "button").len(), 1, "a second press is a new event");

    // Two presses between two reads come as a list, oldest first. Both are published, in that
    // order, and the same list read again publishes nothing.
    let history = |presses: Value| {
        let reply = json!({ "history": presses }).to_string().into_bytes();
        Script::new(move |_| Ok(Reply::Datagram(reply.clone())))
            .with_broadcast(|_| vec![("192.168.1.50".to_string(), b"ok".to_vec())])
    };
    let press = |press: &str, event: &str| json!({ "press": press, "event": event });
    let two = history(json!([press("single", "e-2"), press("double", "e-3"), press("long", "e-4")]));
    let published = tick(&mut engine, two.as_ref()).await;
    let presses: Vec<&Value> = facts(&published, "button").into_iter().map(|(_, p)| p).collect();
    assert_eq!(
        presses,
        [&json!({ "press": "double" }), &json!({ "press": "long" })],
        "e-2 was published before; the two new presses are both published, oldest first"
    );
    for _ in 0..2 {
        let again = tick(&mut engine, two.as_ref()).await;
        assert!(facts(&again, "button").is_empty(), "the same history published a press again");
    }
    // Of a list longer than the host remembers, the newest are published, and none of them
    // again while the list stays the same.
    let most = wrath_plugin_host::engine::MAX_SEEN_EVENTS;
    let many: Vec<Value> = (0..most + 4).map(|n| press("single", &format!("m-{n}"))).collect();
    let long = history(Value::Array(many));
    assert_eq!(facts(&tick(&mut engine, long.as_ref()).await, "button").len(), most);
    assert!(facts(&tick(&mut engine, long.as_ref()).await, "button").is_empty());

    // A name that cannot tell presses apart publishes nothing rather than everything.
    let too_long = "x".repeat(wrath_plugin_host::engine::MAX_EVENT_ID_BYTES + 1);
    for unusable in [json!(""), json!(7), json!(too_long)] {
        let script = named(unusable.clone());
        let dropped = tick(&mut engine, script.as_ref()).await;
        assert!(facts(&dropped, "button").is_empty(), "{unusable}");
    }
}

/// A cloud that lists ids only: each is asked what it is before it is a device, and its own
/// answer says which number runs it.
struct AskingCodec;

impl CodecRunner for AskingCodec {
    fn identify(&self, _reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        Ok(["gate", "gateway", "silent"]
            .into_iter()
            .map(|id| {
                let mut found = Found::new(id, "").name(id);
                found.ask = Some(CodecRequest::Http(HttpCall::get(format!("/what/{id}"))));
                found
            })
            .collect())
    }
    fn identify_asked(
        &self,
        asked: &Found,
        reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<Vec<Found>, CodecError> {
        let number = std::str::from_utf8(reply)
            .ok()
            .and_then(|reply| reply.strip_prefix("opens on "))
            .and_then(|number| number.parse::<u64>().ok());
        let Some(number) = number else {
            return Ok(Vec::new());
        };
        let mut found = Found::new(asked.id.clone(), "gate").data(json!({ "open": number }));
        found.name = asked.name.clone();
        Ok(vec![found])
    }
    fn poll_request(&self, _dev: &Device, _ctx: &CodecContext) -> Option<CodecRequest> {
        Some(CodecRequest::Http(HttpCall::get("/state")))
    }
    fn decode_state(
        &self,
        _dev: &Device,
        _reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        Ok(FactMap::from([("switch".to_string(), json!({ "on": true }))]))
    }
    fn encode_command(
        &self,
        dev: &Device,
        _cmd: &Command,
        _ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        match dev.data["open"].as_u64() {
            Some(number) => Ok(CodecRequest::Http(HttpCall::get(format!("/run/{number}")))),
            None => Err(CodecError::Unsupported),
        }
    }
}

fn asking_derived() -> Derived {
    let manifest = r#"
id = "asking-test"
name = "Asking Test"
category = "other"
summary = "Devices that are asked what they are"

[http]
base_url = "https://cloud.example.test"

[discovery]
probe = "/list"
every_secs = 20

[poll]
every_secs = 10

[profiles]
gate = ["switch"]
"#;
    wrath_plugin_host::PluginManifest::parse(manifest)
        .unwrap()
        .derive()
        .unwrap()
}

/// The last part of each address in `sent` that follows `after` (`/what/`, `/run/`).
fn sent_after(sent: Vec<Wire>, after: &str) -> Vec<String> {
    sent.into_iter()
        .filter_map(|wire| match wire {
            Wire::Http { url, .. } => url.split_once(after).map(|(_, id)| id.to_string()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_found_record_that_asks_is_added_only_when_its_own_reply_says_what_it_is() {
    let derived = asking_derived();
    let mut engine = core(derived, Arc::new(AskingCodec), &MemoryKv::new(), Vec::new());
    let script = Script::new(|wire| {
        let Wire::Http { url, .. } = wire else {
            panic!("an [http] plugin sends HTTP")
        };
        let (status, body) = match url.rsplit('/').next().unwrap() {
            "gate" => (200, "opens on 3"),
            "gateway" => (404, ""),
            "silent" => return Err(TransportError::Timeout),
            _ => (200, "{}"),
        };
        Ok(Reply::Http {
            status,
            body: body.as_bytes().to_vec(),
        })
    });
    let asked = |script: &Script| sent_after(script.take_sent(), "/what/");

    // The list alone adds nothing: it does not say what any of them is.
    let listed = tick(&mut engine, script.as_ref()).await;
    assert!(listed.is_empty(), "{listed:?}");
    assert!(engine.devices().is_empty());
    assert!(asked(&script).is_empty());

    // A tick's worth are asked. The one that answers is added with what its answer said;
    // the one refused is left out.
    let answered = tick(&mut engine, script.as_ref()).await;
    assert_eq!(asked(&script), ["gate", "gateway"]);
    assert_eq!(
        mounts(&answered),
        vec![("gate".to_string(), "gate".to_string())]
    );
    let devices = engine.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].data, json!({ "open": 3 }));

    // The gate is read before anyone else is asked: a waiting record never holds up a poll.
    assert!(!facts(&tick(&mut engine, script.as_ref()).await, "switch").is_empty());
    assert!(asked(&script).is_empty());

    // The one left waiting is asked next, never answers, and is left out.
    assert!(tick(&mut engine, script.as_ref()).await.is_empty());
    assert_eq!(asked(&script), ["silent"]);
    assert!(tick(&mut engine, script.as_ref()).await.is_empty());
    assert!(asked(&script).is_empty(), "a poll follows every asking tick");

    // The next look lists all three and asks again: the gate is neither added twice nor
    // made to forget what it learned.
    assert!(tick(&mut engine, script.as_ref()).await.is_empty());
    let again = tick(&mut engine, script.as_ref()).await;
    assert_eq!(asked(&script), ["gate", "gateway"]);
    assert!(mounts(&again).is_empty(), "{again:?}");
    assert_eq!(engine.devices().len(), 1);
    assert_eq!(engine.devices()[0].data, json!({ "open": 3 }));
}

/// A gate is run by the number its own answer gave. The board behind it is set up again
/// while the hub is off: the number it was added with may now do something else. Once the
/// gate's answer stops confirming it, that number is never sent again, before or after
/// another restart, until an answer gives a number to run it by.
#[tokio::test]
async fn what_a_device_taught_is_dropped_when_its_own_answer_stops_saying_it() {
    use std::sync::atomic::AtomicUsize;

    const ADDED: usize = 0;
    const SILENT: usize = 1;
    const SET_UP_AGAIN: usize = 2;
    const RUNS_ON_4: usize = 3;
    let board = Arc::new(AtomicUsize::new(ADDED));
    let script = Script::new({
        let board = Arc::clone(&board);
        move |wire| {
            let Wire::Http { url, .. } = wire else {
                panic!("an [http] plugin sends HTTP")
            };
            let body = match (url.rsplit('/').next().unwrap(), board.load(Ordering::SeqCst)) {
                ("gateway" | "silent", _) | ("gate", SILENT) => return Err(TransportError::Timeout),
                ("gate", ADDED) => "opens on 3",
                ("gate", SET_UP_AGAIN) => "opens and closes on 5",
                ("gate", _) => "opens on 4",
                _ => "{}",
            };
            Ok(Reply::Http {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    });
    // Ticks until the gate has been asked what it is once more.
    async fn asked_again(engine: &mut EngineCore, script: &Script) {
        script.take_sent();
        for _ in 0..8 {
            tick(engine, script).await;
            if sent_after(script.take_sent(), "/what/").contains(&"gate".to_string()) {
                return;
            }
        }
        panic!("the gate was never asked again");
    }
    // Asks the gate to open: the answer, and the numbers sent to run it.
    async fn open(engine: &mut EngineCore, script: &Script) -> (Answer, Vec<String>) {
        script.take_sent();
        let (_, answer) = engine
            .command(script, "gate", &schema("switch@1"), &json!({"on": true}))
            .await;
        (answer, sent_after(script.take_sent(), "/run/"))
    }
    let refused = |answer: &Answer| {
        matches!(
            answer,
            Answer::Refused {
                code: codes::UNSUPPORTED_CAPABILITY,
                ..
            }
        )
    };

    let kv = MemoryKv::new();
    let mut first = core(asking_derived(), Arc::new(AskingCodec), &kv, Vec::new());
    asked_again(&mut first, &script).await;
    assert_eq!(first.devices()[0].data, json!({ "open": 3 }));
    assert_eq!(open(&mut first, &script).await.1, ["3"]);
    drop(first);

    // Restarted, it is mounted as it was remembered. An answer that never comes says nothing
    // about the board, so what was learned is kept.
    board.store(SILENT, Ordering::SeqCst);
    let mut second = core(asking_derived(), Arc::new(AskingCodec), &kv, Vec::new());
    assert_eq!(
        mounts(&second.restore()),
        [("gate".to_string(), "gate".to_string())]
    );
    asked_again(&mut second, &script).await;
    assert_eq!(second.devices()[0].data, json!({ "open": 3 }));

    // The board was set up again: its answer no longer says how to open it. The gate stays,
    // and is still read, but the number it was added with is not sent.
    board.store(SET_UP_AGAIN, Ordering::SeqCst);
    asked_again(&mut second, &script).await;
    assert_eq!(second.devices().len(), 1, "the gate is still a device");
    assert_eq!(second.devices()[0].data, Value::Null);
    let (answer, ran) = open(&mut second, &script).await;
    assert!(refused(&answer), "{answer:?}");
    assert!(ran.is_empty(), "the gate was run by a number it no longer names: {ran:?}");
    tick(&mut second, script.as_ref()).await;
    let read = script.take_sent();
    assert!(
        read.iter().any(|wire| http_parts(wire).0 == "/state"),
        "the gate is no longer read: {read:?}"
    );
    drop(second);

    // That holds across a restart, before the board has been asked anything.
    let mut third = core(asking_derived(), Arc::new(AskingCodec), &kv, Vec::new());
    assert_eq!(mounts(&third.restore()).len(), 1);
    let (answer, ran) = open(&mut third, &script).await;
    assert!(refused(&answer), "{answer:?}");
    assert!(ran.is_empty(), "a restart brought the old number back: {ran:?}");

    // An answer that says how to run it again is learned like the first.
    board.store(RUNS_ON_4, Ordering::SeqCst);
    asked_again(&mut third, &script).await;
    assert_eq!(third.devices()[0].data, json!({ "open": 4 }));
    assert_eq!(open(&mut third, &script).await.1, ["4"]);
}
