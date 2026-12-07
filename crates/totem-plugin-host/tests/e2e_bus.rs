//! The engine's loop on a real bus: a request never waits behind a slow poll, a tick ends after
//! two timeouts, and a cloud plugin answers from its command when it does not confirm.

mod hub;
mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;
use support::*;
use totem_plugin_host::engine::PluginAdapter;
use totem_plugin_host::kv::MemoryKv;
use totem_plugin_host::manifest::PluginManifest;
use totem_plugin_host::transport::{Reply, Transport, TransportError, Wire};

const WAIT: Duration = Duration::from_secs(3);

/// A WiZ bulb whose next poll hangs until the engine drops it.
struct Gate {
    bulb: Mutex<FakeWiz>,
    hold_next_poll: AtomicBool,
    held: AtomicUsize,
}

#[async_trait]
impl Transport for Gate {
    async fn exchange(&self, wire: &Wire, _timeout: Duration) -> Result<Reply, TransportError> {
        let Wire::Datagram { payload, .. } = wire else {
            unreachable!()
        };
        let poll = payload.windows(8).any(|w| w == b"getPilot");
        if poll && self.hold_next_poll.swap(false, Ordering::SeqCst) {
            self.held.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        Ok(Reply::Datagram(self.bulb.lock().answer(payload).unwrap()))
    }

    async fn broadcast(
        &self,
        _port: u16,
        _payload: &[u8],
        _wait: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError> {
        Ok(vec![(
            "192.168.1.10".to_string(),
            self.bulb.lock().config(),
        )])
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_served_while_a_poll_hangs() {
    let gate = Arc::new(Gate {
        bulb: Mutex::new(FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03")),
        hold_next_poll: AtomicBool::new(false),
        held: AtomicUsize::new(0),
    });
    let (adapter, ticks) = PluginAdapter::new(
        derive_local("wiz", &[]),
        "0.1.0",
        Arc::new(WizCodec::default()),
        gate.clone(),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    harness
        .next_fact_matching("/wiz/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();

    gate.hold_next_poll.store(true, Ordering::SeqCst);
    let tick_done = ticks.start();
    while gate.held.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let answer = harness
        .request(
            "/wiz/a8bb50000001",
            hub::schema("switch@1"),
            json!({"on": true}),
        )
        .await
        .unwrap();
    assert_eq!(
        answer.payload,
        json!({"on": true}),
        "served while the poll still hangs"
    );
    tokio::time::timeout(WAIT, tick_done)
        .await
        .expect("the tick ends: its poll was dropped")
        .unwrap();
    assert!(gate.bulb.lock().on);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tick_ends_after_two_timeouts_and_the_rest_go_first_next_time() {
    let hosts = [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
        "192.168.1.13",
    ];
    let script = Script::new(|_| Err(TransportError::Timeout)).with_broadcast(move |_| {
        hosts
            .iter()
            .enumerate()
            .map(|(i, h)| {
                (
                    h.to_string(),
                    FakeWiz::new(&format!("a8bb5000000{i}"), "ESP01_SHRGB_03").config(),
                )
            })
            .collect()
    });
    let (adapter, ticks) = PluginAdapter::new(
        derive_local("wiz", &[]),
        "0.1.0",
        Arc::new(WizCodec::default()),
        script.clone(),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    let polled = |sent: Vec<Wire>| -> Vec<String> {
        sent.into_iter()
            .map(|w| match w {
                Wire::Datagram { host, .. } => host,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    script.take_sent();
    ticks.tick().await;
    assert_eq!(
        polled(script.take_sent()),
        vec!["192.168.1.10", "192.168.1.11"],
        "two timeouts end the tick"
    );
    ticks.tick().await;
    assert_eq!(
        polled(script.take_sent()),
        vec!["192.168.1.12", "192.168.1.13"],
        "the skipped ones go first"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn govee_answers_from_the_command_and_reports_an_offline_light() {
    let control = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&control);
    let script = Script::new(move |wire| {
        let (path, _) = http_parts(wire);
        match path.as_str() {
            "/router/api/v1/user/devices" => ok_json(
                &json!({"data": [{"sku": "H6008", "device": "AA:BB", "deviceName": "Desk", "capabilities": [{"instance": "powerSwitch"}, {"instance": "brightness"}]}]}),
            ),
            "/router/api/v1/device/state" => ok_json(
                &json!({"payload": {"capabilities": [{"instance": "powerSwitch", "state": {"value": 1}}, {"instance": "online", "state": {"value": false}}]}}),
            ),
            "/router/api/v1/device/control" => {
                seen.lock().push(wire.clone());
                ok_json(&json!({"code": 200}))
            }
            other => panic!("{other}"),
        }
    });
    let derived = PluginManifest::parse(&fixture("govee-cloud"))
        .unwrap()
        .derive()
        .unwrap();
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(GoveeCodec),
        script,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    ticks.tick().await;
    let down = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("availability@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(down.payload, json!({"status": "down"}));

    let answer = harness
        .request(
            "/govee-cloud/aa-bb",
            hub::schema("brightness@1"),
            json!({"level": 0.3}),
        )
        .await
        .unwrap();
    assert_eq!(
        answer.payload,
        json!({"level": 0.3}),
        "confirm is off: the command is the answer"
    );
    let control = control.lock();
    let Wire::Http { headers, url, .. } = &control[0] else {
        unreachable!()
    };
    assert_eq!(
        url,
        "https://openapi.api.govee.com/router/api/v1/device/control"
    );
    assert!(
        headers.contains(&("Govee-API-Key".to_string(), "secret://api_key".to_string())),
        "the broker injects the key; the engine never holds it"
    );
}
