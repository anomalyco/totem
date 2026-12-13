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
    let room = owner.create_room("Studio").await.unwrap().room;
    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());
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
    session.finish().await;
    hub.shutdown().await;
}
