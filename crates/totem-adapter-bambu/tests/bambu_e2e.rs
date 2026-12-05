//! Simulated end-to-end tests: a real hardened `totem-core` bus, a real adapter, a
//! channel-backed transport standing in for the printer's MQTT broker, and a real vault holding
//! the LAN access code.
//!
//! Nothing here touches the network. The printer is a sequence of report documents fed into the
//! transport, and every assertion is about what reached the bus or what the adapter published.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::mpsc;
use totem_adapter_bambu::{
    bambu_schemas, build_bambu_adapter_with_vault, BambuAdapter, BambuConfig, BambuMessage,
    ChannelTransport,
};
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, EventKind, PrincipalId, SchemaName, SchemaPattern,
};
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};

const FACT_TIMEOUT: Duration = Duration::from_secs(5);
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);
const SERIAL: &str = "01S00C123456789";
const PRINTER_PATH: &str = "/bambu/01s00c123456789/printer";

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

fn message(topic: &str, payload: &str) -> BambuMessage {
    BambuMessage {
        topic: topic.to_string(),
        payload: payload.as_bytes().to_vec(),
        retained: false,
    }
}

struct Rig {
    harness: TestHarness,
    adapter: Arc<BambuAdapter>,
    transport: Arc<ChannelTransport>,
    inbound: mpsc::Sender<BambuMessage>,
    outbound: mpsc::Receiver<BambuMessage>,
}

impl Rig {
    async fn start() -> Self {
        let harness = TestHarness::new();
        for descriptor in bambu_schemas() {
            harness
                .register_schema(descriptor)
                .expect("descriptor registration");
        }

        let vault = Arc::new(VaultStore::in_memory());
        let principal = PrincipalId::new("/adapters/bambu").expect("principal");
        vault
            .put(SecretEntry::new(
                principal,
                "bambu-access-code",
                Vec::new(),
                SecretKind::StaticToken,
                SecretValue::from_utf8("12345678"),
                None,
            ))
            .expect("sealed access code");

        let config = BambuConfig::new(SERIAL)
            .expect("config")
            .with_access_code_handle("secret://bambu-access-code")
            .expect("handle");

        let (transport, inbound, outbound) = ChannelTransport::pair();
        let transport = Arc::new(transport);
        let adapter = Arc::new(
            build_bambu_adapter_with_vault(
                config,
                Arc::clone(&transport) as Arc<dyn totem_adapter_bambu::BambuTransport>,
                vault,
            )
            .expect("adapter builds"),
        );
        let mounted: Arc<dyn Adapter> = adapter.clone();
        harness.mount_adapter(mounted).await.expect("mount");
        adapter.wait_ready().await.expect("ready");

        // The printer thing is Critical, so pin it before the first report can emit.
        let adapter_principal = PrincipalId::new("/adapters/bambu").expect("principal");
        let printer_schema = schema("printer3d@1");
        let thing_id = harness
            .pin_adapter_critical_thing(&adapter_principal, PRINTER_PATH, printer_schema.clone())
            .expect("pin the printer thing");
        harness
            .pin_thing(
                &PrincipalId::root(),
                BusAction::Request,
                thing_id,
                SchemaPattern::Exact(printer_schema),
            )
            .expect("pin the requester's interest");

        Self {
            harness,
            adapter,
            transport,
            inbound,
            outbound,
        }
    }

    async fn publish(&self, topic: &str, payload: &str) {
        self.inbound
            .send(message(topic, payload))
            .await
            .expect("transport accepts a message");
    }

    async fn next_publish(&mut self) -> BambuMessage {
        tokio::time::timeout(PUBLISH_TIMEOUT, self.outbound.recv())
            .await
            .expect("a publish arrives")
            .expect("the outbound channel stays open")
    }

    /// The adapter asks for a full report as soon as it starts.
    async fn consume_pushall(&mut self) {
        let published = self.next_publish().await;
        let body: Value = serde_json::from_slice(&published.payload).expect("json");
        assert_eq!(body["pushing"]["command"], "pushall");
        assert_eq!(published.topic, format!("device/{SERIAL}/request"));
    }
}

fn report_topic() -> String {
    format!("device/{SERIAL}/report")
}

#[tokio::test]
async fn a_report_becomes_printer_temperature_and_light_facts() {
    let mut rig = Rig::start().await;
    assert_eq!(rig.transport.subscriptions().await, vec![report_topic()]);
    rig.consume_pushall().await;

    rig.publish(
        &report_topic(),
        r#"{"print":{
            "gcode_state":"RUNNING","mc_percent":"42","mc_remaining_time":23,
            "layer_num":12,"total_layer_num":100,
            "nozzle_temper":210.5,"nozzle_target_temper":215,
            "bed_temper":60,"bed_target_temper":60,"chamber_temper":35.5,
            "spd_lvl":2,
            "lights_report":[{"node":"chamber_light","mode":"on"}],
            "ams":{"ams":[{"id":"0","tray":[
                {"id":"0","tray_type":"PLA","tray_color":"FF0000FF","remain":90}
            ]}]},
            "hms":[{"attr":1,"code":2}]
        }}"#,
    )
    .await;

    let printer = rig
        .harness
        .next_fact_matching(PRINTER_PATH, schema("printer3d@1"), FACT_TIMEOUT)
        .await
        .expect("printer fact");
    assert_eq!(printer.payload["state"], "printing");
    assert_eq!(printer.payload["progress_percent"], 42);
    assert_eq!(printer.payload["remaining_minutes"], 23);
    assert_eq!(printer.payload["layer"], 12);
    assert_eq!(printer.payload["speed"], "standard");
    assert_eq!(
        printer.payload["hms_errors"],
        json!([{ "attr": 1, "code": 2 }])
    );
    assert_eq!(printer.payload["ams"][0]["color"], "#FF0000");

    let nozzle = rig
        .harness
        .next_fact_matching(
            "/bambu/01s00c123456789/nozzle-temperature",
            schema("temperature@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("nozzle fact");
    assert_eq!(nozzle.payload, json!({ "celsius": 210.5, "unit": "C" }));

    let bed = rig
        .harness
        .next_fact_matching(
            "/bambu/01s00c123456789/bed-temperature",
            schema("temperature@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("bed fact");
    assert_eq!(bed.payload["celsius"], 60.0);

    let chamber = rig
        .harness
        .next_fact_matching(
            "/bambu/01s00c123456789/chamber-temperature",
            schema("temperature@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("chamber fact");
    assert_eq!(chamber.payload["celsius"], 35.5);

    let light = rig
        .harness
        .next_fact_matching(
            "/bambu/01s00c123456789/chamber-light",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("light fact");
    assert_eq!(light.payload, json!({ "on": true }));

    assert!(rig.adapter.shared().state().await.is_printing());
}

#[tokio::test]
async fn commands_publish_and_are_acknowledged() {
    let mut rig = Rig::start().await;
    rig.consume_pushall().await;
    rig.publish(
        &report_topic(),
        r#"{"print":{"gcode_state":"RUNNING","mc_percent":10}}"#,
    )
    .await;
    rig.harness
        .next_fact_matching(PRINTER_PATH, schema("printer3d@1"), FACT_TIMEOUT)
        .await
        .expect("printer fact");

    let response = rig
        .harness
        .request(
            PRINTER_PATH,
            schema("printer3d@1"),
            json!({ "action": "pause" }),
        )
        .await
        .expect("correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schema("adapter.ack@1"));
    assert_eq!(response.payload, json!({ "ok": true }));

    let published = rig.next_publish().await;
    assert_eq!(published.topic, format!("device/{SERIAL}/request"));
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "print": { "sequence_id": "2", "command": "pause" } })
    );
    assert!(!published.retained);

    // The printer confirms the pause, then a resume is accepted.
    rig.publish(
        &report_topic(),
        r#"{"print":{"gcode_state":"PAUSE","mc_percent":10}}"#,
    )
    .await;
    rig.harness
        .next_fact_matching(PRINTER_PATH, schema("printer3d@1"), FACT_TIMEOUT)
        .await
        .expect("paused fact");

    let response = rig
        .harness
        .request(
            PRINTER_PATH,
            schema("printer3d@1"),
            json!({ "action": "resume" }),
        )
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.ack@1"));
    let published = rig.next_publish().await;
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "print": { "sequence_id": "3", "command": "resume" } })
    );
}

#[tokio::test]
async fn the_chamber_light_switch_publishes_the_system_led_document() {
    let mut rig = Rig::start().await;
    rig.consume_pushall().await;
    rig.publish(
        &report_topic(),
        r#"{"print":{"gcode_state":"IDLE","lights_report":[{"node":"chamber_light","mode":"on"}]}}"#,
    )
    .await;
    rig.harness
        .next_fact_matching(
            "/bambu/01s00c123456789/chamber-light",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("light fact");

    let response = rig
        .harness
        .request(
            "/bambu/01s00c123456789/chamber-light",
            schema("switch@1"),
            json!({ "on": false }),
        )
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.ack@1"));

    let published = rig.next_publish().await;
    let body: Value = serde_json::from_slice(&published.payload).expect("json");
    assert_eq!(body["system"]["command"], "ledctrl");
    assert_eq!(body["system"]["led_node"], "chamber_light");
    assert_eq!(body["system"]["led_mode"], "off");
    assert_eq!(body["system"]["sequence_id"], "2");
}

#[tokio::test]
async fn a_pause_while_idle_is_a_correlated_error_and_publishes_nothing() {
    let mut rig = Rig::start().await;
    rig.consume_pushall().await;
    rig.publish(
        &report_topic(),
        r#"{"print":{"gcode_state":"IDLE","mc_percent":100}}"#,
    )
    .await;
    rig.harness
        .next_fact_matching(PRINTER_PATH, schema("printer3d@1"), FACT_TIMEOUT)
        .await
        .expect("printer fact");

    let outcome = rig
        .harness
        .request(
            PRINTER_PATH,
            schema("printer3d@1"),
            json!({ "action": "pause" }),
        )
        .await;
    if let Ok(event) = outcome {
        assert_eq!(event.schema, schema("adapter.error@1"));
        assert_eq!(event.payload["code"], "unsupported_command");
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(250), rig.outbound.recv())
            .await
            .is_err(),
        "a refused command must not publish"
    );
}

#[tokio::test]
async fn a_command_before_the_printer_has_answered_is_refused_as_not_answering() {
    let mut rig = Rig::start().await;
    rig.consume_pushall().await;

    let response = rig
        .harness
        .request(
            "/bambu/01s00c123456789/chamber-light",
            schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .expect("correlated response");
    assert_eq!(response.payload["ok"], json!(false), "{}", response.payload);
    assert_eq!(response.payload["code"], json!("not_connected"), "{}", response.payload);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), rig.outbound.recv()).await.is_err(),
        "nothing is sent to a printer that has not answered"
    );
}
