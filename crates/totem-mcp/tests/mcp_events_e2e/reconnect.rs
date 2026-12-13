//! Scripted wire faults and directory request counters for the stdio harness.
use super::*;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Interruption {
    Revoke,
    Replace,
    Outage,
    Override,
}

fn switch_frame(lamp: ThingId, on: bool) -> String {
    let event = Event::fact(
        lamp,
        p("/home/den/lamp"),
        schema("switch@1"),
        json!({"on":on}),
        principal("/adapters/sim"),
        Origin::Adapter,
    );
    let data = serde_json::to_string(&EventFrame {
        id: event.id,
        event,
    })
    .unwrap();
    format!("event: totem\ndata: {data}\n\n")
}

pub(super) async fn check_reconnect(interruption: Interruption) {
    let revoke_on_refresh = interruption == Interruption::Replace;
    let lease = interruption == Interruption::Override;
    let outage = interruption == Interruption::Outage;
    let flood = interruption == Interruption::Revoke;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let sse_connections = Arc::new(AtomicUsize::new(0));
    let sse_counter = Arc::clone(&sse_connections);

    let drop_first = Arc::new(tokio::sync::Notify::new());
    let revoke = Arc::new(tokio::sync::Notify::new());
    let device_reads = Arc::new(AtomicUsize::new(0));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let lamp = ThingId::mint();
    let (directory, current) = tokio::sync::watch::channel(Some(lamp));
    let replace = Arc::new(tokio::sync::Notify::new());
    let emit = Arc::new(tokio::sync::Notify::new());
    let fetching = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let gates = (
        emit.clone(),
        fetching.clone(),
        release.clone(),
        drop_first.clone(),
        revoke.clone(),
        device_reads.clone(),
        submit_count.clone(),
        replace.clone(),
        current,
    );
    let others = Arc::new(
        (0..if flood { 219 } else { 0 })
            .map(|_| ThingId::mint())
            .collect::<Vec<_>>(),
    );
    let mock_hub = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let sse_counter = Arc::clone(&sse_counter);
            let others = others.clone();
            let (
                emit,
                fetching,
                release,
                drop_first,
                revoke,
                device_reads,
                submit_count,
                replace,
                current,
            ) = gates.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /v1/devices")
                    || first_line.starts_with("GET /v1/grants")
                    || first_line.starts_with("POST /v1/requests ")
                {
                    let mut status = "200 OK";
                    let identity = *current.borrow();
                    let lamp = identity.unwrap_or(lamp);
                    let body = if first_line.starts_with("GET /v1/grants") {
                        json!({"role":"agent","kind":"llm_agent","subscriber_class":"agent","critical_rule":"never",
                            "principal":"/principals/assistant","grant_epoch":1,"grants":[]})
                    } else if identity.is_none() {
                        status = "401 Unauthorized";
                        json!({"error":{"code":"invalid_token","message":"Access was revoked."}})
                    } else if first_line.starts_with("POST") && !req.to_ascii_lowercase().contains(
                        &format!("{}: {}", totem_protocol::EXPECTED_DEVICE, lamp.id))
                    {
                        status = "409 Conflict";
                        json!({"error":{"code":"device_replaced","message":"This device changed."}})
                    } else if first_line.starts_with("POST") {
                        submit_count.fetch_add(1,Ordering::SeqCst);
                        if flood { emit.notify_one(); }
                        let req = Event::request(lamp,p("/home/den/lamp"),schema("switch@1"),json!({"on":true}),5000,
                            principal("/principals/assistant"),Origin::LlmDerived);
                        let response = Event::response_to(&req,schema("switch@1"),json!({"on":true}),
                            principal("/adapters/sim"),Origin::Adapter);
                        json!({"correlation_id":req.correlation_id(),"outcome":response})
                    } else {
                        let before = device_reads.fetch_add(1,Ordering::SeqCst);
                        if (before == 0 && flood) || (before == 1 && outage) || (before == 2 && !outage) {
                            fetching.notify_one();
                            release.notified().await;
                        }
                        let mut devices = Vec::new();
                        let mut policies = Vec::new();
                        for (i, thing) in std::iter::once(lamp).chain(others.iter().copied()).enumerate() {
                            let (path, name, room) = if i == 0 {
                                ("/home/den/lamp".to_owned(), "Lamp".to_owned(), "Den".to_owned())
                            } else {
                                (format!("/home/room-{}/plug-{i}", i % 15), format!("Plug {i}"), format!("Room {}", i % 15))
                            };
                            devices.push(json!({"id":thing.id,"path":path,"name":name,"room":room,
                                "integration":"sim","kind":"switch","available":true,"summary":"On, 25 W",
                                "state":{"on":true,"power_watts":25.0},"capabilities":["switch@1","power@1"]}));
                            policies.push(json!({"id":thing.id,"hazard":"normal","retained":["switch@1","power@1"],
                                "readings":{"switch":{"on":true},"power":{"watts":25}},"commands":[{"schema":"switch@1","plan":{
                                    "revision":{"thing_id":thing,"state_rev":1},"hazard":"normal","gate":{"gate":"allow"},
                                    "rate_remaining":null,"active_override":null,"now_ms":1,"clamps":[]}}]}));
                        }
                        if lease && before == 2 {
                            let active = json!({"thing_id":lamp,"started_at_ms":1,"expires_at_ms":300001,"anchor_rev":42});
                            policies[0]["active_override"] = active.clone();
                            let plan = &mut policies[0]["commands"][0]["plan"];
                            plan["active_override"] = active;
                            plan["now_ms"] = json!(300000);
                        }
                        json!({"devices":devices,"policies":policies})
                    }.to_string();
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    return;
                }
                if first_line.starts_with("GET /v1/events") {
                    let conn_num = sse_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if outage && conn_num == 3 {
                        // The pump has observed the second disconnect. Keep the next
                        // handshake pending until the reader has answered.
                        replace.notify_one();
                        revoke.notified().await;
                        return;
                    }
                    let header = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\nconnection: close\r\n\r\n";
                    if socket.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    let connected = StreamControl::Connected {
                        principal: principal("/principals/assistant"),
                        grant_epoch: GrantEpoch(1),
                    };
                    let connected_frame = format!(
                        "event: control\ndata: {}\n\n",
                        serde_json::to_string(&connected).unwrap()
                    );
                    let _ = socket.write_all(connected_frame.as_bytes()).await;
                    let _ = socket.flush().await;

                    if conn_num == 1 {
                        if flood {
                            fetching.notified().await;
                            for n in 0..150 {
                                socket
                                    .write_all(switch_frame(lamp, n % 2 == 0).as_bytes())
                                    .await
                                    .unwrap();
                            }
                            release.notify_one();
                            for _ in 0..50 {
                                emit.notified().await;
                                socket
                                    .write_all(switch_frame(lamp, true).as_bytes())
                                    .await
                                    .unwrap();
                            }
                        }
                        // Drop the first SSE connection abruptly after sending Connected.
                        drop_first.notified().await;
                        let _ = socket.shutdown().await;
                        return;
                    }

                    if outage {
                        fetching.notified().await;
                        socket.shutdown().await.unwrap();
                        return;
                    }
                    // A policy change, not ordinary telemetry, starts a held refresh.
                    emit.notified().await;
                    let changed = StreamControl::DevicePolicyChanged { id: Some(lamp.id) };
                    let data = serde_json::to_string(&changed).unwrap();
                    socket
                        .write_all(format!("event: control\ndata: {data}\n\n").as_bytes())
                        .await
                        .unwrap();
                    fetching.notified().await;
                    socket
                        .write_all(switch_frame(lamp, true).as_bytes())
                        .await
                        .unwrap();
                    if flood {
                        for n in 0..300 {
                            socket
                                .write_all(switch_frame(lamp, n % 2 == 0).as_bytes())
                                .await
                                .unwrap();
                        }
                    }

                    if revoke_on_refresh {
                        replace.notified().await;
                        let replacement = current.borrow().unwrap();
                        socket
                            .write_all(switch_frame(replacement, false).as_bytes())
                            .await
                            .unwrap();
                    }
                    revoke.notified().await;
                    let revoked = if revoke_on_refresh {
                        StreamControl::Lagged { dropped: 1 }
                    } else {
                        StreamControl::Revoked {
                            reason: "grant epoch invalidated".to_owned(),
                        }
                    };
                    let revoked_frame = format!(
                        "event: control\ndata: {}\n\n",
                        serde_json::to_string(&revoked).unwrap()
                    );
                    let _ = socket.write_all(revoked_frame.as_bytes()).await;
                    let _ = socket.flush().await;
                }
            });
        }
    });

    let url = format!("http://{addr}");
    let mut session = Session::start(McpServer::try_new(&url, "totem_mock_token_123").unwrap());

    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "events/stream",
            "params": { "name": "device.changed" }
        }))
        .await;

    // 1. First active notification.
    let first_active = session
        .wait_for("first active", |m| {
            m["method"] == "notifications/events/active"
        })
        .await;
    assert_eq!(first_active["params"]["truncated"], false);

    let report = |m: &Value| m["method"] == "notifications/events/event";
    if flood {
        for n in 0..150 {
            let msg = session.wait_for("initial telemetry", report).await;
            assert_eq!(msg["params"]["data"]["state"]["on"], n % 2 == 0);
        }
    }
    let discovery = |id, name, arguments| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
        "params":{"name":name,"arguments":arguments}})
    };
    let list = session.ask(discovery(91, "list_devices", json!({}))).await;
    assert_eq!(list["result"]["isError"], false, "{list}");
    let warm = device_reads.load(Ordering::SeqCst);
    assert_eq!(
        warm, 1,
        "telemetry must not supersede the initial directory"
    );
    let detail = |id| discovery(id, "get_device", json!({"device":"Lamp"}));
    if flood {
        let initial = session.ask(detail(94)).await;
        let body: Value =
            serde_json::from_str(initial["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(body["attributes"]["on"], false);
        assert_eq!(body["attributes"]["power_watts"], 25.0);
    }
    for request in [
        discovery(92, "list_devices", json!({})),
        discovery(93, "get_device", json!({"device":"Lamp"})),
    ] {
        let result = session.ask(request).await;
        assert_eq!(result["result"]["isError"], false, "{result}");
    }
    assert_eq!(
        device_reads.load(Ordering::SeqCst),
        warm,
        "warm discovery fetched the directory"
    );
    let controls = if flood { 50 } else { 3 };
    let mut max_page = 0;
    for id in 11..11 + controls {
        let reply = session
            .ask(
                json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"control_device","arguments":{"device":lamp.id,"action":"turn_on"}}}),
            )
            .await;
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        if flood {
            let msg = session.wait_for("control echo", report).await;
            assert_eq!(msg["params"]["data"]["state"]["on"], true);
            let page = session
                .ask(discovery(100 + id, "list_devices", json!({})))
                .await;
            let body: Value =
                serde_json::from_str(page["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(body["total_matched"], 220);
            max_page = max_page.max(serde_json::to_vec(&page).unwrap().len());
        }
    }
    assert!(max_page.div_ceil(4) < 1500);
    assert_eq!(submit_count.load(Ordering::SeqCst), controls);
    assert_eq!(
        device_reads.load(Ordering::SeqCst),
        warm,
        "control fetched the directory"
    );
    eprintln!("warm reads=2 controls={controls} max interleaved page={max_page} bytes preflight directory requests={}",device_reads.load(Ordering::SeqCst)-warm);
    drop_first.notify_one();

    // 2. While the first SSE drops and reconnects, stdio ping still answers immediately!
    let pong = session
        .ask(json!({ "jsonrpc": "2.0", "id": 50, "method": "ping" }))
        .await;
    assert_eq!(pong["result"], json!({}));

    // 3. Transient disconnect emits notifications/events/error, then reconnect emits active
    //    with truncated: true and delivers the event on connection #2.
    let transient_err = session
        .wait_for("transient error", |m| {
            m["method"] == "notifications/events/error"
        })
        .await;
    assert_eq!(
        transient_err["params"]["_meta"][SUBSCRIPTION_ID_META_KEY],
        7
    );
    assert_eq!(transient_err["params"]["error"]["code"], -32603);

    if outage {
        tokio::time::timeout(IO_TIMEOUT, replace.notified())
            .await
            .unwrap();
        let list = session.ask(discovery(95, "list_devices", json!({}))).await;
        assert_eq!(list["result"]["isError"], true, "{list}");
        let error: Value =
            serde_json::from_str(list["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(error["code"], "hub_unavailable");
        assert_eq!(error["status"], "hub_unavailable");
        assert!(error["message"].as_str().unwrap().contains("disconnected"));
        assert!(!session
            .buffered
            .iter()
            .any(|m| m["method"] == "notifications/events/error"));
        assert_eq!(device_reads.load(Ordering::SeqCst), 2);
        revoke.notify_one();
        release.notify_one();
        session.finish().await;
        mock_hub.abort();
        return;
    }
    let reconnected_active = session
        .wait_for("reconnected active", |m| {
            m["method"] == "notifications/events/active" && m["params"]["truncated"] == true
        })
        .await;
    assert_eq!(
        reconnected_active["params"]["_meta"][SUBSCRIPTION_ID_META_KEY],
        7
    );

    assert_eq!(
        device_reads.load(Ordering::SeqCst),
        warm + 1,
        "reconnect needs a fresh inventory"
    );
    assert_ne!(reconnected_active["params"]["cursor"], first_active["params"]["cursor"]);
    assert_eq!(reconnected_active["params"]["replayed"], 0);
    if lease {
        let start = replay::open(&mut session,8,json!({"name":"override.changed","arguments":{"device":"Lamp"},
            "cursor":first_active["params"]["cursor"]})).await;
        assert_eq!(start["truncated"], true);
        emit.notify_one();
        session.wait_for("held policy refresh",report).await;
        release.notify_one();
        for state in ["acquired","expired"] {
            let change = replay::next(&mut session,8).await;
            assert_eq!(change["data"]["state"],state);
            assert_eq!(change["data"]["path"],"/home/den/lamp");
            assert_eq!(change["data"]["expires_at_ms"],300001);
        }
        let replay = replay::open(&mut session,9,json!({"name":"override.changed","cursor":start["cursor"]})).await;
        assert_eq!(replay["replayed"],2);
        assert_eq!(replay::next(&mut session,9).await["data"]["state"],"acquired");
        assert_eq!(replay::next(&mut session,9).await["data"]["state"],"expired");
        revoke.notify_one();
        session.finish().await;
        mock_hub.abort();
        return;
    }
    emit.notify_one();
    let ev = session
        .wait_for("reconnected event", |m| {
            m["method"] == "notifications/events/event"
        })
        .await;
    assert_eq!(ev["params"]["data"]["path"], "/home/den/lamp");

    if revoke_on_refresh {
        // Hold a pre-replacement GET. A second frame must still be drained,
        // and the old response cannot release the next reader.
        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 2);
        let replacement = lamp.mint_replacement();
        directory.send_replace(Some(replacement));
        replace.notify_one();
        session
            .wait_for("replacement", |m| {
                m["method"] == "notifications/events/event"
                    && m["params"]["data"]["state"]["on"] == false
            })
            .await;
        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 2);
        release.notify_one();
        let control = |id| {
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"control_device","arguments":{"device":"Lamp","action":"turn_on"}}})
        };
        let reply = session.ask(control(41)).await;
        assert_eq!(reply["result"]["isError"], false, "{reply}");

        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 3);
        // Another replacement, this time before any SSE report. The failed
        // change must not be replayed automatically against new hardware.
        directory.send_replace(Some(replacement.mint_replacement()));
        let conflict = session.ask(control(42)).await;
        assert!(
            conflict.to_string().contains("device_replaced"),
            "{conflict}"
        );
        assert_eq!(submit_count.load(Ordering::SeqCst), 4);
        let reply = session.ask(control(43)).await;
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 4);
        directory.send_replace(None);
    } else {
        for n in 0..300 {
            let msg = session
                .wait_for("telemetry during policy refresh", report)
                .await;
            assert_eq!(msg["params"]["data"]["state"]["on"], n % 2 == 0);
        }
        release.notify_one();
        let refreshed = session.ask(detail(96)).await;
        let body: Value =
            serde_json::from_str(refreshed["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(body["attributes"]["on"], false);
        assert_eq!(body["attributes"]["power_watts"], 25.0);
        let reads = device_reads.load(Ordering::SeqCst);
        assert_eq!(reads, 3, "one seed, one reconnect and one policy refresh");
        eprintln!("150 seed reports, 50 command echoes, 300 mid-refresh reports: {reads} total directory GETs");
    }
    revoke.notify_one();
    // 4. Revocation sends notifications/events/terminated with SEP-3415 -32024 Forbidden.
    let term = session
        .wait_for("terminated", |m| {
            matches!(
                m["method"].as_str(),
                Some("notifications/events/terminated" | "notifications/events/active")
            )
        })
        .await;
    assert_eq!(term["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 7);
    assert_eq!(term["params"]["error"]["code"], -32024);
    assert!(sse_connections.load(Ordering::SeqCst) >= 2);

    let denied = session
        .ask(
            json!({"jsonrpc":"2.0","id":51,"method":"tools/call","params":{
        "name":"get_device","arguments":{"device":lamp.id}}}),
        )
        .await;
    assert_eq!(denied["error"]["code"], -32001, "{denied}");
    assert!(!denied.to_string().contains("Lamp"));
    session.finish().await;
    mock_hub.abort();
}

#[tokio::test]
async fn override_changes_follow_confirmed_hub_policy_through_expiry() {
    check_reconnect(Interruption::Override).await;
}
