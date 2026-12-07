//! Live mDNS-driven refresh: a real `totem_adapter_homekit::HomeKitBridgeAdapter` (the
//! simulated HAP-IP accessory) gains a new Thing, its configuration number (`c#`) moves,
//! and the `_hap._tcp` advertisement fed through the controller's mDNS channel makes the
//! controller re-read `GET /accessories` and mount the new Thing, with no restart.
//!
//! Everything runs over loopback. Waits are bounded by tokio timeouts on events that are
//! awaited, never by reading the wall clock.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::net::{TcpListener, TcpStream};

use totem_adapter_homekit::mdns::InMemoryAdvertiser;
use totem_adapter_homekit::store::InMemoryPairingStore;
use totem_adapter_homekit::{HomeKitBridgeAdapter, HomeKitBridgeConfig, PairingStore};
use totem_adapter_homekit_controller::{
    mdns_observation_channel, ConfigChange, ControllerPairingStore, HomeKitControllerAdapter,
    HomeKitControllerConfig, InMemoryControllerStore, MdnsObservation, MdnsRefresh,
    MdnsRefreshError,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::{AdapterApp, SdkResult, TestHarness};
use totem_core::{Path, PrincipalId};

const SYNC_TIMEOUT: Duration = Duration::from_secs(20);
const FACT_TIMEOUT: Duration = Duration::from_secs(20);
const REVERIFY_TIMEOUT: Duration = Duration::from_secs(20);
const SETUP_CODE: &str = "862-45-173";
const BRIDGE_DEVICE_ID: &str = "AA:BB:CC:DD:EE:FF";

fn switch_thing(name: &str, prefix: &str, thing: &str) -> SdkResult<AdapterApp> {
    AdapterApp::builder(name, prefix)?
        .register_schemas(vec![schemas::switch_schema()])
        .mount_thing(thing, vec![schemas::switch()], vec![])?
        .build()
}

fn principal(name: &str) -> PrincipalId {
    PrincipalId::new(format!("/adapters/{name}")).expect("static principal")
}

fn is_mounted(harness: &TestHarness, path: &str) -> bool {
    let parsed = Path::new(path).expect("valid path");
    harness.bus().paths().resolve(&parsed).is_some()
}

fn advertisement(config_number: u32, addresses: &[&str], port: u16) -> MdnsObservation {
    MdnsObservation::new(
        vec![
            ("id".to_string(), BRIDGE_DEVICE_ID.to_string()),
            ("c#".to_string(), config_number.to_string()),
            ("s#".to_string(), "1".to_string()),
            ("sf".to_string(), "0".to_string()),
            ("ci".to_string(), "2".to_string()),
            ("md".to_string(), "Totem-Bridge".to_string()),
            ("pv".to_string(), "1.1".to_string()),
        ],
        addresses
            .iter()
            .map(|address| (*address).to_string())
            .collect(),
        Some(port),
    )
}

/// A loopback TCP forwarder standing in for the accessory after it moved to a new port.
async fn forwarder(target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind forwarder");
    let addr = listener.local_addr().expect("forwarder address");
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn a_configuration_number_bump_fed_through_mdns_mounts_the_new_device() {
    // --- The simulated accessory: a Totem HomeKit bridge with one lamp ---
    let bridge_harness = TestHarness::new();
    bridge_harness
        .mount_app(Arc::new(
            switch_thing("demo-living", "/rooms/living", "/rooms/living/lamp")
                .expect("living adapter"),
        ))
        .await
        .expect("mount living adapter");
    bridge_harness
        .emit_as(
            &principal("demo-living"),
            "/rooms/living/lamp",
            schemas::switch(),
            json!({ "on": false }),
        )
        .expect("lamp state");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind bridge");
    let bridge_addr = listener.local_addr().expect("bridge address");
    let bridge_store =
        Arc::new(InMemoryPairingStore::new(BRIDGE_DEVICE_ID, SETUP_CODE).expect("bridge store"));
    let bridge = HomeKitBridgeAdapter::with_listener(
        listener,
        HomeKitBridgeConfig::default(),
        Arc::clone(&bridge_store) as Arc<dyn PairingStore>,
        Arc::new(InMemoryAdvertiser::new()),
    )
    .expect("bridge");
    bridge_harness
        .mount_adapter(Arc::new(bridge))
        .await
        .expect("mount bridge");

    // --- The controller, fed by a host-owned mDNS channel ---
    let (feed, observations) = mdns_observation_channel();
    let controller_harness = TestHarness::new();
    let store: Arc<dyn ControllerPairingStore> =
        Arc::new(InMemoryControllerStore::new("totem-controller-mdns").expect("store"));
    let controller = HomeKitControllerAdapter::build_with_mdns(
        HomeKitControllerConfig::new(bridge_addr)
            .with_setup_code(SETUP_CODE)
            .with_reconnect_backoff(Duration::from_millis(100), Duration::from_millis(400)),
        Arc::clone(&store),
        observations,
    )
    .expect("controller");
    controller_harness
        .mount_app(controller.app())
        .await
        .expect("mount controller");
    tokio::time::timeout(SYNC_TIMEOUT, controller.wait_synced())
        .await
        .expect("sync timed out")
        .expect("sync failed");
    assert!(is_mounted(&controller_harness, "/homekit/lamp"));
    assert_eq!(controller.current_target(), bridge_addr);

    // --- Baseline: the accessory's current advertisement ---
    let baseline = bridge_store.bridge_identity().config_number;
    let seeded = controller
        .observe_mdns(&advertisement(baseline, &["127.0.0.1"], bridge_addr.port()))
        .expect("baseline advertisement");
    assert!(
        matches!(
            seeded,
            MdnsRefresh::Refresh {
                change: ConfigChange::FirstSeen { .. },
                moved_to: None,
                ..
            }
        ),
        "{seeded:?}"
    );
    tokio::time::timeout(REVERIFY_TIMEOUT, controller.reverify())
        .await
        .expect("re-verify answered")
        .expect("re-verify succeeded");
    let unchanged = controller
        .observe_mdns(&advertisement(baseline, &["127.0.0.1"], bridge_addr.port()))
        .expect("repeat advertisement");
    assert_eq!(
        unchanged,
        MdnsRefresh::Unchanged {
            config_number: baseline
        }
    );

    // --- Advertisements this controller must not act on ---
    let generation = controller.request_reverify();
    let hostile = controller
        .observe_mdns(&advertisement(
            baseline + 7,
            &["203.0.113.10"],
            bridge_addr.port(),
        ))
        .expect_err("a public address must be refused");
    assert!(
        matches!(hostile, MdnsRefreshError::NonLocalEndpoint { .. }),
        "{hostile:?}"
    );
    let metadata = controller
        .observe_mdns(&advertisement(baseline + 7, &["169.254.169.254"], 80))
        .expect_err("the cloud metadata address must be refused");
    assert!(
        matches!(metadata, MdnsRefreshError::NonLocalEndpoint { .. }),
        "{metadata:?}"
    );
    assert_eq!(
        controller.last_config_number(BRIDGE_DEVICE_ID),
        Some(baseline),
        "a refused advertisement changes nothing"
    );
    assert_eq!(controller.current_target(), bridge_addr);
    let mut other = advertisement(baseline + 9, &["127.0.0.1"], bridge_addr.port());
    other.txt[0].1 = "02:00:00:00:00:01".to_string();
    assert_eq!(
        controller.observe_mdns(&other).expect("other accessory"),
        MdnsRefresh::OtherAccessory
    );
    assert_eq!(
        controller.request_reverify(),
        generation + 1,
        "nothing else asked for a re-read"
    );
    tokio::time::timeout(REVERIFY_TIMEOUT, controller.reverify())
        .await
        .expect("re-verify answered")
        .expect("re-verify succeeded");

    // --- The accessory gains a device: its database (and c#) changes ---
    bridge_harness
        .mount_app(Arc::new(
            switch_thing("demo-attic", "/rooms/attic", "/rooms/attic/spotlight")
                .expect("attic adapter"),
        ))
        .await
        .expect("mount attic adapter");
    bridge_harness
        .emit_as(
            &principal("demo-attic"),
            "/rooms/attic/spotlight",
            schemas::switch(),
            json!({ "on": true }),
        )
        .expect("spotlight state");
    assert!(
        !is_mounted(&controller_harness, "/homekit/spotlight"),
        "the controller has not re-read the accessory database yet"
    );

    // The host feeds the new advertisement; nothing else asks for a re-read.
    controller_harness.drain_events();
    let bumped = bridge_store
        .bridge_identity()
        .config_number
        .max(baseline + 1);
    feed.send(advertisement(
        bumped,
        &["203.0.113.10", "127.0.0.1"],
        bridge_addr.port(),
    ))
    .await
    .expect("feed the bumped advertisement");
    let fact = controller_harness
        .next_fact_matching("/homekit/spotlight", schemas::switch(), FACT_TIMEOUT)
        .await
        .expect("the c# bump must re-read /accessories and mount the new device");
    assert_eq!(fact.payload["on"], json!(true));
    assert!(is_mounted(&controller_harness, "/homekit/spotlight"));
    assert!(is_mounted(&controller_harness, "/homekit/lamp"));
    assert_eq!(
        controller.last_config_number(BRIDGE_DEVICE_ID),
        Some(bumped)
    );
    assert_eq!(
        controller.current_target(),
        bridge_addr,
        "the local address in use is kept"
    );

    // --- The accessory moves to a new local port: the controller follows it ---
    let moved = forwarder(bridge_addr).await;
    let outcome = controller
        .observe_mdns(&advertisement(bumped, &["127.0.0.1"], moved.port()))
        .expect("moved advertisement");
    assert!(
        matches!(
            outcome,
            MdnsRefresh::Refresh {
                change: ConfigChange::Unchanged { .. },
                moved_to: Some(addr),
                ..
            } if addr == moved
        ),
        "{outcome:?}"
    );
    tokio::time::timeout(REVERIFY_TIMEOUT, controller.reverify())
        .await
        .expect("re-verify answered")
        .expect("the moved accessory must verify against its pinned key");
    assert_eq!(controller.current_target(), moved);
    assert!(controller.is_synced());

    bridge_harness.shutdown();
    controller_harness.shutdown();
}
