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
