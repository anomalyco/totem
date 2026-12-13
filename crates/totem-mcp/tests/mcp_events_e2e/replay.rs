//! A second stream provides a wire barrier, so none of these checks rely on sleeps.
use super::*;

pub(super) async fn open(session: &mut Session, id: u64, params: Value) -> Value {
    session
        .send(&json!({"jsonrpc":"2.0","id":id,"method":"events/stream","params":params}))
        .await;
    let frame = session
        .wait_for("stream activation", |m| {
            m["method"] == "notifications/events/active"
                && m["params"]["_meta"][SUBSCRIPTION_ID_META_KEY] == id
        })
        .await;
    assert!(frame["params"]["cursor"].is_string(), "{frame}");
    frame["params"].clone()
}

async fn cancel(session: &mut Session, id: u64) {
    session
        .send(
            &json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}}),
        )
        .await;
}

pub(super) async fn next(session: &mut Session, id: u64) -> Value {
    let frame = session
        .wait_for("next event", |m| {
            m["method"] == "notifications/events/event"
                && m["params"]["_meta"][SUBSCRIPTION_ID_META_KEY] == id
        })
        .await;
    frame["params"].clone()
}

fn sequence(cursor: &Value) -> u64 {
    let (epoch, seq) = cursor.as_str().unwrap().split_once(':').unwrap();
    assert!(epoch.bytes().all(|b| b.is_ascii_hexdigit()) && !epoch.is_empty());
    u64::from_str_radix(seq, 16).unwrap()
}

#[tokio::test]
async fn replay_filtered_burst_then_live_and_evict_at_exact_capacity() {
    let hub = TestHub::start().await;
    let path = "/home/study/lamp";
    let lamp = hub.register_device(path, &["switch@1"], "Study Lamp");
    let other = hub.register_device("/home/hall/fan", &["switch@1"], "Fan");
    let mut session = Session::start(McpServer::new(&hub.url, &hub.agent_token));
    let all = json!({"name":"device.changed"});
    let start = open(&mut session, 1, all.clone()).await;
    assert_eq!(start["replayed"], 0);
    cancel(&mut session, 1).await;
    open(&mut session, 2, all.clone()).await;
    let mut expected = Vec::new();
    for n in 0..50 {
        hub.emit_fact(other, "/home/hall/fan", "switch@1", json!({"on":false}));
        hub.emit_fact(lamp, path, "switch@1", json!({"on":true,"n":n}));
        assert_eq!(next(&mut session, 2).await["data"]["device"], "Fan");
        expected.push(next(&mut session, 2).await);
    }
    let mut filtered = json!({"name":"device.changed","arguments":{"device":"Study Lamp","schema":"switch"},"cursor":start["cursor"]});
    let active = open(&mut session, 3, filtered.clone()).await;
    assert_eq!(active["truncated"], false);
    assert_eq!(active["replayed"], 50);
    // Reconnect mid-replay using only the last consumed event cursor.
    for (n, event) in expected.iter().enumerate() {
        let id = if n < 10 { 3 } else { 4 };
        if n == 10 {
            cancel(&mut session, 3).await;
            filtered["cursor"] = expected[9]["cursor"].clone();
            let resumed = open(&mut session, 4, filtered.clone()).await;
            assert_eq!(resumed["replayed"], 40);
            assert_eq!(resumed["truncated"], false);
        }
        let got = next(&mut session, id).await;
        assert_eq!(got["cursor"], event["cursor"]);
        assert_eq!(got["eventId"], event["eventId"]);
        assert_eq!(got["data"]["state"]["n"], n);
        assert_eq!(
            sequence(&got["cursor"]),
            sequence(&start["cursor"]) + 2 * (n as u64 + 1)
        );
    }
    hub.emit_fact(lamp, path, "switch@1", json!({"on":false}));
    let live = next(&mut session, 4).await;
    assert_eq!(live["data"]["state"], json!({"on":false}));
    assert_eq!(live["cursor"], next(&mut session, 2).await["cursor"]);
    cancel(&mut session, 4).await;
    filtered["cursor"] = live["cursor"].clone();
    // Fill the global buffer entirely with nonmatches. Its oldest predecessor
    // is still a valid cursor, even for a filter with zero hits.
    for batch in 0..40 {
        for n in 0..64 {
            hub.emit_fact(
                other,
                "/home/hall/fan",
                "switch@1",
                json!({"on":true,"n":n}),
            );
        }
        for n in 0..64 {
            assert_eq!(next(&mut session, 2).await["data"]["state"]["n"], n);
        }
        if batch == 31 {
            let boundary = open(&mut session, 5, filtered.clone()).await;
            assert_eq!(boundary["truncated"], false);
            assert_eq!(boundary["replayed"], 0);
            cancel(&mut session, 5).await;
        }
    }
    for (id, cursor) in [
        (6, live["cursor"].clone()),
        (7, json!("0:00000001")),
        (8, json!("legacy")),
        (
            9,
            json!(format!(
                "{}:ffffffffffffffff",
                live["cursor"].as_str().unwrap().split_once(':').unwrap().0
            )),
        ),
    ] {
        let gap = open(
            &mut session,
            id,
            json!({"name":"device.changed","cursor":cursor}),
        )
        .await;
        assert_eq!(gap["truncated"], true);
        assert_eq!(gap["replayed"], 0);
        assert_eq!(
            sequence(&gap["cursor"]),
            sequence(&live["cursor"]) + 2560 + (id - 6)
        );
        hub.emit_fact(lamp, path, "switch@1", json!({"on":true,"barrier":id}));
        assert_eq!(next(&mut session, id).await["data"]["state"]["barrier"], id);
        cancel(&mut session, id).await;
        // Each barrier advances the shared cursor once.
        next(&mut session, 2).await;
    }
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn replay_never_uses_grants_superseded_without_an_epoch_bump() {
    let hub = TestHub::start().await;
    let path = "/home/study/lamp";
    let lamp = hub.register_device(path, &["switch@1"], "Study Lamp");
    let mut session = Session::start(McpServer::new(&hub.url, &hub.agent_token));
    let start = open(&mut session, 1, json!({"name":"device.changed"})).await;
    hub.emit_fact(lamp, path, "switch@1", json!({"on":true}));
    next(&mut session, 1).await;
    cancel(&mut session, 1).await;
    hub.bus
        .grants()
        .add_grant(Grant::new(
            principal("/principals/assistant"),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new(path).unwrap()),
            SchemaPattern::Exact(schema("switch@1")),
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .unwrap();
    let gap = open(
        &mut session,
        2,
        json!({"name":"device.changed","cursor":start["cursor"]}),
    )
    .await;
    assert_eq!(gap["truncated"], true);
    assert_eq!(gap["replayed"], 0);
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn scoped_health_edges_replay_without_duplicate_or_raw_diagnostics() {
    let hub = TestHub::start().await;
    for name in [
        "battery@1",
        "link_quality@1",
        "device.health@1",
        "availability@1",
    ] {
        hub.bus
            .schemas()
            .register(Schema::new(schema(name), json!({})).with_retained(name != "device.health@1"))
            .unwrap();
    }
    let path = "/home/den/plug";
    let plug = hub.register_device(
        path,
        &["switch@1", "battery@1", "link_quality@1", "availability@1"],
        "Plug",
    );
    let other = hub.register_device("/home/hall/light", &["switch@1", "battery@1"], "Light");
    let diagnostics = "/adapters/diagnostics/health";
    let monitor = hub
        .bus
        .paths()
        .register(p(diagnostics), vec![schema("device.health@1")], vec![])
        .unwrap();
    hub.emit_fact(plug, path, "switch@1", json!({"on":true}));
    let mut session = Session::start(McpServer::new(&hub.url, &hub.agent_token));
    let mut params = json!({"name":"health.alert","arguments":{"device":"Plug"}});
    let start = open(&mut session, 1, params.clone()).await;
    hub.emit_fact(other, "/home/hall/light", "battery@1", json!({"level":5}));
    for level in [15, 14, 13, 15, 12] {
        hub.emit_fact(plug, path, "battery@1", json!({"level":level}));
    }
    for flaps in [1, 3, 4] {
        hub.emit_fact(
            plug,
            path,
            "link_quality@1",
            json!({"route_flaps_24h":flaps}),
        );
    }
    for status in ["down", "down", "up"] {
        hub.emit_fact(plug, path, "availability@1", json!({"status":status}));
    }
    for state in ["offline", "offline", "online", "offline"] {
        hub.emit_fact(monitor,diagnostics,"device.health@1",json!({
            "subject_path":path,"subject_thing_id":plug.to_string(),"state":state,"last_schema":"private@1"
        }));
    }
    let mut events = Vec::new();
    for issue in [
        "low_battery",
        "low_battery",
        "route_flaps",
        "offline",
        "offline",
        "offline",
    ] {
        let event = next(&mut session, 1).await;
        assert_eq!(event["data"]["issue"], issue);
        assert_eq!(event["data"]["path"], path);
        assert!(!event.to_string().contains("private@1"));
        events.push(event);
    }
    params["cursor"] = start["cursor"].clone();
    let active = open(&mut session, 2, params).await;
    assert_eq!(active["replayed"], 6);
    for event in events {
        assert_eq!(next(&mut session, 2).await["cursor"], event["cursor"]);
    }
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn last_stream_can_resume_without_a_second_event_subscriber() {
    let hub = TestHub::start().await;
    let path = "/home/den/button";
    let button = hub.register_device(path, &["button@1"], "Button");
    let mut session = Session::start(McpServer::new(&hub.url, &hub.agent_token));
    let start = open(&mut session, 1, json!({"name":"button.pressed"})).await;
    cancel(&mut session, 1).await;
    let uri = "totem://devices";
    let response = session
        .ask(json!({"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":uri}}))
        .await;
    assert_eq!(response["result"], json!({}));
    // The resource update is a wire barrier, not an events/stream listener.
    for _ in 0..2 {
        hub.emit_fact(button, path, "button@1", json!({"press":"single"}));
        session
            .wait_for("processed while cancelled", |m| {
                m["method"] == "notifications/resources/updated" && m["params"]["uri"] == uri
            })
            .await;
    }
    let resume = json!({"name":"button.pressed","cursor":start["cursor"]});
    let active = open(&mut session, 3, resume.clone()).await;
    assert_eq!(active["truncated"], false);
    assert_eq!(active["cursor"], start["cursor"]);
    assert_eq!(active["replayed"], 2);
    let first = next(&mut session, 3).await;
    let last = next(&mut session, 3).await;
    assert_ne!(first["eventId"], last["eventId"]);
    assert_eq!(sequence(&last["cursor"]), sequence(&first["cursor"]) + 1);
    let mut expired = resume;
    expired["maxAgeMs"] = json!(0);
    let gap = open(&mut session, 4, expired).await;
    assert_eq!(gap["truncated"], true);
    assert_eq!(gap["replayed"], 0);
    assert_eq!(gap["cursor"], last["cursor"]);
    let tail = open(
        &mut session,
        5,
        json!({"name":"button.pressed","cursor":last["cursor"]}),
    )
    .await;
    assert_eq!(tail["truncated"], false);
    assert_eq!(tail["replayed"], 0);
    assert!(session.buffered.is_empty());
    session.finish().await;
    hub.shutdown().await;
}
