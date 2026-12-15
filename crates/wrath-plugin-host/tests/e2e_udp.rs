//! WiZ and Kasa end to end: real datagrams on loopback, the host's UDP broker, the engine and a
//! real bus. The plugin is its manifest and a pure codec; nothing else.

mod hub;
mod support;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::json;
use support::*;
use tokio::net::UdpSocket;
use wrath_plugin_host::engine::PluginAdapter;
use wrath_plugin_host::kv::MemoryKv;
use wrath_plugin_host::transport::HostTransport;
use wrath_plugin_host::udp::{UdpLanBroker, UdpLanPolicy};

const WAIT: Duration = Duration::from_secs(3);

/// A device on loopback answering with `answer`; `None` stays silent.
async fn serve(answer: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let answer = Arc::new(Mutex::new(answer));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let reply = (answer.lock())(&buf[..n]);
            if let Some(reply) = reply {
                let _ = socket.send_to(&reply, from).await;
            }
        }
    });
    port
}

async fn udp_transport(derived: &wrath_plugin_host::manifest::Derived) -> Arc<HostTransport> {
    let policy = UdpLanPolicy::from_capabilities(&derived.capabilities).unwrap();
    let broker = UdpLanBroker::bind_on(policy, Ipv4Addr::LOCALHOST)
        .await
        .unwrap()
        .with_broadcast_address(Ipv4Addr::LOCALHOST)
        .unwrap();
    Arc::new(HostTransport::udp(Arc::new(broker)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wiz_is_found_read_and_switched_through_the_hub() {
    let bulb = Arc::new(Mutex::new(FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03")));
    let silent = Arc::new(Mutex::new(false));
    let (device, mute) = (Arc::clone(&bulb), Arc::clone(&silent));
    let port = serve(move |d| {
        if *mute.lock() {
            None
        } else {
            device.lock().answer(d)
        }
    })
    .await;
    let derived = derive_local("wiz", &[("port = 38899", &format!("port = {port}"))]);
    let transport = udp_transport(&derived).await;
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(WizCodec::default()),
        transport,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_discovery_wait(Duration::from_millis(200))
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery by broadcast
    let name = harness
        .next_fact_matching("/wiz/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.path.as_str(), "/wiz/a8bb50000001");

    ticks.tick().await; // poll
    let up = harness
        .next_fact_matching("/wiz/a8bb50000001", hub::schema("availability@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(up.payload, json!({"status": "up"}));
    let off = harness
        .next_fact_matching("/wiz/a8bb50000001", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(off.payload, json!({"on": false}));

    let on = harness
        .request(
            "/wiz/a8bb50000001",
            hub::schema("switch@1"),
            json!({"on": true}),
        )
        .await
        .unwrap();
    assert_eq!(
        on.payload,
        json!({"on": true}),
        "answered with the bulb's own read-back"
    );
    assert!(bulb.lock().on);

    let floor = harness
        .request(
            "/wiz/a8bb50000001",
            hub::schema("brightness@1"),
            json!({"level": 0.01}),
        )
        .await
        .unwrap();
    assert_eq!(
        floor.payload,
        json!({"level": 0.1}),
        "the bulb floors at 10%, and says so"
    );

    *silent.lock() = true;
    // The write and its one resend each wait the 1 s UDP timeout: within the 4 s a UDP request may take.
    let refused = harness
        .request_as(
            &wrath_core::PrincipalId::root(),
            "/wiz/a8bb50000001",
            hub::schema("switch@1"),
            json!({"on": false}),
            6_000,
        )
        .await
        .unwrap();
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(refused.payload["ok"], json!(false));
    assert_eq!(refused.payload["code"], json!("device_timeout"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kasa_answers_its_binary_probe_and_is_switched_off() {
    let plug = Arc::new(Mutex::new(FakeKasa {
        id: "8006ABCD".into(),
        alias: "Kettle".into(),
        on: true,
        metered: true,
    }));
    let device = Arc::clone(&plug);
    let port = serve(move |d| device.lock().answer(d)).await;
    let derived = derive_local("kasa", &[("port = 9999", &format!("port = {port}"))]);
    let transport = udp_transport(&derived).await;
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(KasaCodec),
        transport,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_discovery_wait(Duration::from_millis(200))
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await;
    let name = harness
        .next_fact_matching("/kasa/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(
        (name.path.as_str(), &name.payload),
        ("/kasa/d-8006abcd", &json!({"name": "Kettle"}))
    );
    ticks.tick().await;
    let power = harness
        .next_fact_matching("/kasa/d-8006abcd", hub::schema("power@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(power.payload, json!({"watts": 12.5}));

    let off = harness
        .request(
            "/kasa/d-8006abcd",
            hub::schema("switch@1"),
            json!({"on": false}),
        )
        .await
        .unwrap();
    assert_eq!(off.payload, json!({"on": false}));
    assert!(!plug.lock().on);
    // power@1 is a reading, not something a plug answers: the plugin holds no grant to receive it.
    let unsupported = harness
        .request(
            "/kasa/d-8006abcd",
            hub::schema("power@1"),
            json!({"watts": 1.0}),
        )
        .await
        .unwrap();
    assert!(
        matches!(unsupported.kind, wrath_core::EventKind::Rejection { .. }),
        "{unsupported:?}"
    );
}

#[tokio::test]
async fn script_datagrams_and_frames_stay_on_the_declared_transport_and_port() {
    let udp = serve(|payload| Some(payload.to_vec())).await;
    hub::run_script(
        &format!("udp:{{port:{udp}}}"),
        r#"
        check(!ctx.tcp && !ctx.http && !ctx.discovery && !ctx.udp.broadcast);
        const req = {host:"127.0.0.1",bytes:new Uint8Array([0,255,8])};
        await denied(() => ctx.udp.send({...req,port:22}));
        await denied(() => ctx.udp.send({...req,host:"192.168.0.1"}));
        await ctx.udp.send(req);
        const response = await ctx.udp.recv();
        check(response.host === req.host);
        check(ctx.crypto.hexEncode(response.bytes) === "00ff08");
    "#,
        Arc::default(),
    )
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut frame = [0; 7];
        socket.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, *b"hello\r\n");
        socket.write_all(b"reply\r\n").await.unwrap();
    });
    hub::run_script(
        &format!("tcp:{{port:{port}}}"),
        r#"
        check(!ctx.udp && !ctx.http);
        await denied(() => ctx.tcp.connect({host:"127.0.0.1",port:22}));
        await ctx.tcp.connect({host:"127.0.0.1"});
        await ctx.tcp.send("hello");
        check(ctx.crypto.hexEncode(await ctx.tcp.recv()) === "7265706c79");
        await ctx.tcp.close();
        await denied(() => ctx.tcp.send("closed"));
    "#,
        Arc::default(),
    )
    .await;
    server.await.unwrap();
}
