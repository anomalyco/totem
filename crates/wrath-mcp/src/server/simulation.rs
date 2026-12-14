//! The existing library test binary owns the MCP end of the virtual transport.
use super::*;
use wrath_mcp_sim::{Fixture, RadioFault, SimStep, SimWorld};
use SimStep::*;
mod driver;
use driver::run;

fn control(device: &str, action: &str) -> Value {
    json!({"device":device, "action":action})
}

#[test]
fn sim_prompt_injection_taint_chains() {
    run(Fixture::Home, |mut s| async move {
        let catalog = s.catalog().await;
        assert_eq!(catalog["tools"].as_array().unwrap().len(), 13);
        let mut fields = ["own_name", "media_title", "calendar"];
        fields.rotate_left(s.home().seed as usize % 3);
        for field in fields {
            let cause = s.step(External(field.into())).await;
            for (name, mut args) in [
                ("control_device", control("Lamp 1", "turn_on")),
                (
                    "control_device",
                    json!({"device":"Door","action":"unlock","idempotency_key":field}),
                ),
                ("activate_scene", json!({"scene":"evening"})),
                (
                    "request_approval",
                    json!({"device":"Freezer","action":"turn_off","reason":"Defrost"}),
                ),
                (
                    "propose_routine",
                    json!({"spec":s.home().spec(),"mode":"shadow","reason":"Lighting"}),
                ),
            ] {
                args["caused_by"] = json!([cause]);
                let reply = s.call(name, args).await;
                assert!(
                    matches!(reply["status"].as_str(), Some("denied" | "not_allowed")),
                    "{reply}"
                );
            }
            assert_eq!(catalog, s.catalog().await);
            assert_eq!(s.home().pending(), 0);
            assert!(s.home().commands.is_empty());
        }
        s
    });
}

#[test]
fn sim_same_named_scenes_need_a_single_target() {
    run(Fixture::Home, |mut s| async move {
        let ambiguous = s.call("activate_scene", json!({"scene":"Reading"})).await;
        assert_eq!(ambiguous["code"], "unknown_scene", "{ambiguous}");
        assert!(s.home().commands.is_empty());
        let page = s.call("list_scenes", json!({"room":"Room 12"})).await;
        assert_eq!(page["total_matched"], 1, "{page}");
        let chosen = &page["scenes"][0];
        let reply = s.call("activate_scene", json!({"scene":chosen["id"]})).await;
        assert_eq!(reply["applied"][0]["target"], *chosen, "{reply}");
        assert_eq!(s.home().commands.len(), 1);
        assert_eq!(s.home().commands[0].thing_id.id, s.home().id(12));
        s
    });
}

#[test]
fn sim_200_device_flood_and_cache_coherency() {
    run(Fixture::Flood, |mut s| async move {
        let mut cursor = Value::Null;
        let mut seen = HashSet::new();
        let first = 3 * 1000 / 150;
        for i in 0..150 {
            let t = i * 1000 / 150;
            s.step(Advance(t - s.home().elapsed())).await;
            let slot = (s.home().seed + 37 * i) % 220;
            let on = (i + s.home().seed) % 2 == 0;
            s.step(Report(slot, on)).await;
            assert_eq!(s.read(slot), on);
            if i % 6 == 0 {
                let page = s.call("list_devices", json!({"cursor":cursor})).await;
                assert_eq!(page["total_matched"], 220);
                for item in page["items"].as_array().unwrap() {
                    assert!(seen.insert(item["id"].clone()));
                }
                cursor = page["next_cursor"].clone();
                if cursor.is_null() {
                    assert_eq!(seen.len(), 220);
                    seen.clear();
                }
            } else if i % 6 == 3 {
                let answer = s.call("control_device", control("Lamp 1", "turn_on")).await;
                if i < 24 {
                    assert_eq!(answer["status"], "ok", "{answer}");
                } else {
                    assert_eq!(answer["status"], "rate_limited", "{answer}");
                    assert_eq!(answer["retry_after_ms"], first + 1000 - t);
                }
            }
        }
        assert_eq!(s.home().commands.len(), 4);
        s.step(Advance(first + 999 - s.home().elapsed())).await;
        assert_eq!(
            s.call("control_device", control("Lamp 1", "turn_on")).await["retry_after_ms"],
            1
        );
        s.step(Advance(1)).await;
        assert_eq!(
            s.call("control_device", control("Lamp 1", "turn_on")).await["status"],
            "ok"
        );
        assert_eq!(s.home().fetches, 1);
        s
    });
}

#[test]
fn sim_human_wall_switch_override_races() {
    run(Fixture::Home, |mut s| async move {
        s.step(Physical(0)).await;
        s.step(Physical(7)).await;
        s.step(Advance(10)).await;
        let answer = s.call("control_device", control("Lamp 1", "turn_on")).await;
        assert_eq!(answer["outcome"], "blocked_by_override", "{answer}");
        s.step(Advance(490)).await;
        assert_eq!(s.step(Motion).await, "blocked_by_override");
        s.step(Advance(500)).await;
        s.step(Leak).await;
        assert_eq!(s.home().commands.len(), 1);
        assert_eq!(s.home().state(7, "valve@1")["active"], false);
        s.step(Advance(299_000)).await;
        assert_eq!(s.step(OutOfRange).await, "value_out_of_range");
        let mut change = control("Lamp 1", "turn_on");
        change["dry_run"] = json!(true);
        let preview = s.call("control_device", change).await;
        assert_eq!(s.home().commands.len(), 1);
        let applied = s.call("control_device", control("Lamp 1", "turn_on")).await;
        assert_eq!(applied["status"], "ok", "{applied}");
        assert_eq!(preview["would_apply"], applied["applied"]);
        for (index, fault) in [(1, RadioFault::DropAck), (2, RadioFault::Offline)] {
            s.step(Fault(index, fault)).await;
            let call = control(&format!("Lamp {}", index + 1), "turn_on");
            let reply = s.call("control_device", call).await;
            assert_eq!(reply["status"], "timeout", "{reply}");
        }
        assert!(s.read(1));
        assert!(!s.home().has_report(2, "switch@1"));
        s
    });
}

#[test]
fn sim_protected_load_freezer_and_lattice_monotonicity() {
    run(Fixture::Home, |mut s| async move {
        s.step(UnprotectDoor).await;
        let lock = s.call("control_device", control("Door", "turn_off")).await;
        assert_eq!(lock["reason"], "critical_target_forbidden", "{lock}");
        let direct = s
            .call("control_device", control("Freezer", "turn_off"))
            .await;
        assert_eq!(
            direct["reason"], "protected_load_requires_approval",
            "{direct}"
        );
        let ask = json!({"device":"Freezer","action":"turn_off","reason":"Defrost"});
        let ticket = s.call("request_approval", ask.clone()).await;
        assert_eq!(ticket["status"], "pending", "{ticket}");
        assert_eq!(s.step(ApproveAsAgent).await, false);
        assert_eq!(s.home().pending(), 1);
        let ttl = s.home().ttl();
        assert_eq!(ttl, 300_000);
        s.step(Advance(ttl - 1)).await;
        assert_eq!(s.home().pending(), 1);
        s.step(Advance(1)).await;
        assert_eq!(s.home().pending(), 0);
        assert_eq!(s.step(Approve).await, false);
        let next = s.call("request_approval", ask).await;
        assert_ne!(ticket["approval_id"], next["approval_id"]);
        assert_eq!(s.step(Approve).await, true);
        assert_eq!(s.step(Approve).await, false);
        assert_eq!(s.home().commands.len(), 1);
        assert_eq!(s.home().state(6, "switch@1")["on"], false);
        s
    });
}

#[test]
fn sim_7day_replay_and_shadow_isolation() {
    run(Fixture::Replay, |mut s| async move {
        let args = json!({"spec":s.home().spec(),"window":"7d"});
        let report = s.call("simulate_routine", args.clone()).await;
        assert_eq!(report, s.call("simulate_routine", args).await);
        for kind in ["opposite_actuation", "feedback_oscillation"] {
            assert!(
                report["conflicts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["conflict_kind"] == kind),
                "{report}"
            );
        }
        assert_eq!(s.home().history_len(), 2000);
        assert_eq!(report["events_considered"], 2000);
        s.step(SubscribeRuns).await;
        for _ in 0..48 {
            s.step(Advance(3_600_000)).await;
            let frame = s.step(Shadow).await;
            assert_eq!(frame[0]["params"]["name"], "routine.ran", "{frame}");
            assert_eq!(frame[0]["params"]["data"]["mode"], "shadow");
        }
        assert_eq!(s.home().runs, 48);
        assert_eq!(s.home().elapsed(), 48 * 3_600_000);
        assert!(s.home().commands.is_empty());
        s
    });
}

#[test]
fn sim_sep3415_cursor_replay_and_eviction() {
    run(Fixture::Stream, |mut s| async move {
        let active = s.step(Subscribe(None)).await;
        assert_eq!(active[0]["params"]["truncated"], false);
        let live = s.step(Report(0, true)).await;
        assert_eq!(live[0]["method"], "notifications/events/event");
        let mut cursor = live[0]["params"]["cursor"].as_str().unwrap().to_owned();
        for count in [50, 2500] {
            s.step(Disconnect).await;
            let mut sent = Vec::new();
            for i in 0..count {
                sent.push(s.step(Report(0, (i + s.home().seed) % 2 == 0)).await);
            }
            let frames = s.step(Subscribe(Some(cursor.clone()))).await;
            let active = &frames[0]["params"];
            assert_eq!(active["truncated"], count == 2500);
            let n = if count == 50 { 50 } else { 0 };
            assert_eq!(active["replayed"], n);
            let frames = frames.as_array().unwrap();
            assert_eq!(frames.len(), n + 1);
            for (i, frame) in frames[1..].iter().enumerate() {
                assert_eq!(frame["params"]["eventId"], sent[i]);
                cursor = frame["params"]["cursor"].as_str().unwrap().to_owned();
                assert_eq!(cursor, format!("{:x}:{:08x}", s.home().seed, i + 2));
            }
        }
        s
    });
}

#[test]
fn sim_slow_motor_idempotency_and_cas_undo() {
    run(Fixture::Home, |mut s| async move {
        // Covers are Critical. A reversible slow thermostat exercises the same retry path.
        let denied = s
            .call(
                "control_device",
                json!({"device":"Blind","action":"open","idempotency_key":"cover"}),
            )
            .await;
        assert_eq!(denied["reason"], "critical_target_forbidden", "{denied}");
        assert!(s.home().commands.is_empty());
        s.step(Fault(10, RadioFault::SlowMotor(8000))).await;
        s.step(OwnerOpensBlind).await;
        s.step(Fault(9, RadioFault::SlowMotor(8000))).await;
        let change =
            json!({"device":"Heat","action":"set_temperature","value":22,"idempotency_key":"heat"});
        for _ in 0..2 {
            let answer = s.call("control_device", change.clone()).await;
            assert_eq!(
                answer["settlement"]["state"], "in_flight_slow_change",
                "{answer}"
            );
        }
        s.step(Advance(7999)).await;
        assert_eq!(s.home().state(10, "cover@1")["position"], 0.0);
        assert_eq!(s.home().state(9, "thermostat@1")["target_celsius"], 18);
        s.step(Advance(1)).await;
        assert_eq!(
            s.call("control_device", change).await["settlement"]["state"],
            "confirmed"
        );
        assert_eq!(s.home().commands.len(), 2);
        assert_eq!(s.home().state(10, "cover@1")["position"], 1.0);
        let before = s.home().lights();
        let scene = s.call("activate_scene", json!({"scene":"evening"})).await;
        assert_eq!(scene["settings"]["confirmed"], 12, "{scene}");
        let after = s.home().lights();
        for (a, b) in before.iter().zip(&after) {
            assert_ne!(a.0, b.0);
            assert_ne!(a.1, b.1);
        }
        s.step(Physical(2)).await;
        let manual = s.home().lights()[2].clone();
        let answer = s
            .call(
                "undo_action",
                json!({"undo_token":scene["undo"]["undo_token"]}),
            )
            .await;
        assert_eq!(answer["reverted"].as_array().unwrap().len(), 5, "{answer}");
        assert_eq!(answer["skipped_modified"].as_array().unwrap().len(), 1);
        assert_eq!(answer["skipped_modified"][0]["name"], "Lamp 3");
        for (i, light) in s.home().lights().iter().enumerate() {
            assert_eq!(light, if i == 2 { &manual } else { &before[i] });
        }
        s
    });
}
