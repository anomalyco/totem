use super::*;
use totem_routines::rooms::HomeLayout;

pub(super) struct Rooms(pub tokio::sync::watch::Sender<HomeLayout>);

#[async_trait::async_trait]
impl totem_server::RoomsStore for Rooms {
    async fn load(&self) -> Result<HomeLayout, String> {
        Ok(self.0.borrow().clone())
    }

    async fn save(&self, layout: HomeLayout, _: &PrincipalId) -> Result<(), String> {
        self.0.send_replace(layout);
        Ok(())
    }

    async fn may_change(&self, _: &PrincipalId) -> bool {
        false
    }
}

async fn tool(session: &mut Session, id: u32, name: &str, args: Value) -> Value {
    let reply = session
        .ask(json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name":name, "arguments":args}
        }))
        .await;
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

async fn updates(session: &mut Session, uris: &[&str]) {
    for uri in uris {
        session
            .wait_for(uri, |m| {
                m["method"] == "notifications/resources/updated" && m["params"]["uri"] == *uri
            })
            .await;
    }
}

#[tokio::test]
async fn committed_layout_edits_refresh_subscribed_resources_without_device_reports() {
    let hub = TestHub::start().await;
    let lamp = hub.register_device("/home/kitchen/lamp", &["switch@1"], "Lamp");
    let id = lamp.id.to_string();
    let hidden = hub.register_device("/private/relay", &["switch@1"], "Hidden Relay");
    hub.emit_fact(hidden, "/private/relay", "switch@1", json!({"on": true}));
    hub.emit_fact(
        lamp,
        "/home/kitchen/lamp",
        "switch@1",
        json!({"on": false, "extra": "unused"}),
    );
    hub.bus
        .grants()
        .add_grant(Grant::new(
            PrincipalId::root(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let token = hub
        .bus
        .grants()
        .mint_stream_token(
            &PrincipalId::root(),
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            600,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();
    let owner = totem_client::TotemClient::new(&hub.url, Some(token)).unwrap();
    let scoped = hub
        .bus
        .grants()
        .mint_stream_token(
            &principal("/principals/assistant"),
            GrantTarget::Thing(lamp),
            SchemaPattern::Any,
            600,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();
    let client =
        totem_client::TotemClient::agent_session(&hub.url, scoped.clone(), false, false).unwrap();
    let seed = client.device_policies().await.unwrap();
    assert_eq!(seed.devices.len(), 1);
    assert_eq!(seed.policies.len(), 1);
    assert_eq!(
        json!(seed.policies[0].readings),
        json!({"switch":{"on":false}})
    );
    let mut session = Session::start(McpServer::try_new(&hub.url, scoped).unwrap());
    let detail = format!("totem://device/{id}");
    let uris = [
        "totem://home/status",
        "totem://home/devices",
        "totem://rooms",
        "totem://room/studio",
        "totem://device/home/kitchen/lamp",
        &detail,
    ];
    for (n, uri) in uris.iter().enumerate() {
        let response = session
            .ask(json!({
                "jsonrpc":"2.0", "id":n, "method":"resources/subscribe", "params":{"uri":uri}
            }))
            .await;
        assert_eq!(response["result"], json!({}), "{response}");
    }
    let warm = tool(&mut session, 10, "get_device", json!({"device":"Lamp"})).await;
    assert_eq!(warm["id"], id);
    let hidden_uri = format!("totem://device/{}", hidden.id);
    let unlisted = session
        .ask(
            json!({"jsonrpc":"2.0","id":14,"method":"resources/subscribe",
        "params":{"uri":hidden_uri}}),
        )
        .await;
    assert_eq!(unlisted["result"], json!({}), "{unlisted}");

    let catalog = json!({"jsonrpc":"2.0","id":20,"method":"tools/list"});
    let initial = session.ask(catalog.clone()).await;
    let room = owner.create_room("Studio").await.unwrap().room;
    updates(&mut session, &uris).await;
    owner.rename_device(&id, Some("Desk")).await.unwrap();
    updates(&mut session, &uris).await;
    let renamed = tool(&mut session, 11, "get_device", json!({"device":"Desk"})).await;
    assert_eq!(renamed["name"], "Desk");
    assert_eq!(renamed["id"], id);

    owner.set_device_room(&id, Some(&room.id)).await.unwrap();
    updates(&mut session, &uris).await;
    let moved = tool(
        &mut session,
        12,
        "get_device",
        json!({"device":"Studio/Desk"}),
    )
    .await;
    assert_eq!(moved["room"], "Studio");
    assert_eq!(moved["id"], id);

    owner.rename_room(&room.id, "Office").await.unwrap();
    updates(&mut session, &uris).await;
    let page = tool(&mut session, 13, "list_devices", json!({"room":"Office"})).await;
    assert_eq!(page["items"][0]["id"], id);
    assert_eq!(page["items"][0]["room"], "Office");
    owner
        .rename_device(&hidden.id.to_string(), Some("Private Name"))
        .await
        .unwrap();
    updates(&mut session, &uris).await;
    let visible = tool(&mut session, 15, "list_devices", json!({})).await;
    assert_eq!(visible["total_matched"], 1);
    assert!(!visible.to_string().contains("Private"));
    owner.delete_room(&room.id).await.unwrap();
    updates(&mut session, &uris).await;
    let removed = tool(&mut session, 16, "get_device", json!({"device":id})).await;
    assert!(removed["room"].is_null(), "{removed}");
    assert_eq!(
        initial,
        session.ask(catalog).await,
        "layout changed the static tool catalog"
    );
    assert!(
        session.buffered.is_empty(),
        "unscoped update: {:?}",
        session.buffered
    );
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn retained_reports_rebuild_only_the_subject_and_preserve_health() {
    let hub = TestHub::start().await;
    for name in ["power@1", "energy@1", "battery@1", "availability@1"] {
        hub.bus
            .schemas()
            .register(Schema::new(schema(name), json!({})).with_retained(true))
            .unwrap();
    }
    let path = "/home/den/plug";
    let plug = hub.register_device(
        path,
        &[
            "switch@1",
            "power@1",
            "energy@1",
            "battery@1",
            "availability@1",
        ],
        "Plug",
    );
    let other = hub.register_device("/home/office/desk", &["switch@1"], "Desk");
    let diagnostics = "/adapters/diagnostics/health";
    let health = schema("device.health@1");
    hub.bus
        .schemas()
        .register(Schema::new(health.clone(), json!({})))
        .unwrap();
    let monitor = hub
        .bus
        .paths()
        .register(p(diagnostics), vec![health], vec![])
        .unwrap();
    hub.emit_fact(plug, path, "switch@1", json!({"on":true}));
    hub.emit_fact(
        plug,
        path,
        "power@1",
        json!({"watts":100,"other":"irrelevant"}),
    );
    hub.emit_fact(plug, path, "energy@1", json!({"power_watts":42, "kwh":1.5}));
    hub.emit_fact(plug, path, "battery@1", json!({"level":10, "low":true}));
    // A signed schema scope must also narrow the live projection seed.
    let narrow = hub
        .bus
        .grants()
        .mint_stream_token(
            &principal("/principals/assistant"),
            GrantTarget::Thing(plug),
            SchemaPattern::Exact(schema("switch@1")),
            600,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();
    let restricted =
        totem_client::TotemClient::agent_session(&hub.url, narrow, false, false).unwrap();
    let visible = restricted.device_policies().await.unwrap();
    assert_eq!(visible.policies.len(), 1);
    assert_eq!(
        json!(visible.policies[0].readings),
        json!({"switch":{"on":true}})
    );
    assert_eq!(json!(visible.policies[0].retained), json!(["switch@1"]));
    let ordinary = totem_client::TotemClient::new(&hub.url, Some(hub.agent_token.clone())).unwrap();
    let ordinary = ordinary.device_policies().await.unwrap();
    assert!(ordinary
        .policies
        .iter()
        .all(|p| p.readings.is_empty() && p.retained.is_none()));
    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());
    let detail = format!("totem://device/{}", plug.id);
    let other_detail = format!("totem://device/{}", other.id);
    let wanted = [
        detail.as_str(),
        "totem://device/home/den/plug",
        "totem://room/den",
    ];
    for (i, uri) in wanted
        .into_iter()
        .chain([
            &other_detail[..],
            "totem://device/home/office/desk",
            "totem://room/office",
        ])
        .enumerate()
    {
        let sub = session
            .ask(
                json!({"jsonrpc":"2.0","id":i,"method":"resources/subscribe","params":{"uri":uri}}),
            )
            .await;
        assert_eq!(sub["result"], json!({}));
    }
    let args = json!({"device":plug.id});
    let before = tool(&mut session, 10, "get_device", args.clone()).await;
    assert_eq!(before["attributes"]["power_watts"], 100.0);
    assert_eq!(before["attributes"]["battery_low"], true);
    hub.emit_fact(
        monitor,
        diagnostics,
        "device.health@1",
        json!({"subject_path":path, "subject_thing_id":plug.to_string(), "state":"stale"}),
    );
    updates(&mut session, &wanted).await;
    for (schema, payload) in [
        ("power@1", json!({})),
        ("battery@1", json!({"level":90})),
        ("availability@1", json!({"status":"down"})),
    ] {
        hub.emit_fact(plug, path, schema, payload);
        updates(&mut session, &wanted).await;
    }
    let after = tool(&mut session, 11, "get_device", args.clone()).await;
    assert_eq!(after["attributes"]["power_watts"], 42.0, "{after}");
    assert_eq!(after["attributes"]["on"], true);
    assert_eq!(after["health"]["liveness"], "stale");
    assert_eq!(after["attributes"]["battery_percent"], 90.0);
    assert!(after["attributes"].get("battery_low").is_none());
    assert_eq!(after["available"], false);
    assert_eq!(after["state"], "Offline");
    hub.emit_fact(plug, path, "availability@1", json!({"status":"up"}));
    updates(&mut session, &wanted).await;
    let online = tool(&mut session, 12, "get_device", args).await;
    assert_eq!(online["available"], true);
    assert_eq!(online["state"], "On, 42 W");
    assert!(
        session.buffered.is_empty(),
        "unrelated subject: {:?}",
        session.buffered
    );
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn authoring_resource_is_the_typed_flow_contract_over_stdio() {
    let hub = TestHub::start().await;
    let mut session = Session::start(McpServer::new(&hub.url, &hub.agent_token));
    let list = session
        .ask(json!({"jsonrpc":"2.0","id":1,"method":"resources/list"}))
        .await;
    let resources = list["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 7);
    for resource in [
        "home/status",
        "home/devices",
        "home/routines",
        "home/scenes",
        "home/approvals",
        "home/access",
        "spec/flow-v1",
    ] {
        assert!(resources
            .iter()
            .any(|r| r["uri"] == format!("totem://{resource}")));
    }
    let uri = "totem://spec/flow-v1";
    let response = session
        .ask(json!({"jsonrpc":"2.0","id":2,"method":"resources/read",
        "params":{"uri":uri}}))
        .await;
    let content = &response["result"]["contents"][0];
    assert_eq!(content["uri"], uri, "{response}");
    let contract: Value = serde_json::from_str(content["text"].as_str().unwrap()).unwrap();
    let schema = &contract["schema"];
    assert!(schema["properties"]["trigger_route"].is_object());
    assert!(schema["properties"]["emit_actions"].is_object());
    fn check_refs(schema: &Value, node: &Value) {
        if let Some(reference) = node["$ref"].as_str() {
            assert!(
                schema
                    .pointer(reference.strip_prefix('#').unwrap())
                    .is_some(),
                "{reference}"
            );
        }
        match node {
            Value::Array(a) => a.iter().for_each(|v| check_refs(schema, v)),
            Value::Object(m) => m.values().for_each(|v| check_refs(schema, v)),
            _ => {}
        }
    }
    check_refs(schema, schema);
    assert_eq!(schema["required"], json!(["id", "trigger_route"]));
    let examples = contract["examples"].as_array().unwrap();
    assert_eq!(examples.len(), 5);
    for example in examples {
        let spec: totem_adapter_flow::FlowSpec = serde_json::from_value(example.clone()).unwrap();
        spec.validate().unwrap();
    }
    session.finish().await;
    hub.shutdown().await;
}
