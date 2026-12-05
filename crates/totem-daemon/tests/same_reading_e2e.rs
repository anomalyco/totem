//! One physical state reads the same through `GET /v1/devices`, whichever integration the
//! device came from.
//!
//! Each case builds the payload with the integration's own code, fed what its device really
//! sends (a Tuya data-point document, a Zigbee2MQTT state document or a native ZCL frame, a
//! HomeKit accessory database), emits it under the shared definition from
//! `totem_adapter_sdk::schemas`, and reads the device list back over HTTP. A name that two
//! integrations counted differently (a blind's position as a percent in one and a fraction in
//! the other) shows up here as two devices in the same physical state reading differently.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{
    BusAction, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, Schema, SchemaName, SchemaPattern, Supervisor,
};
use totem_protocol::DevicesResponse;
use totem_server::ServerAdapter;

// ---------------------------------------------------------------------------
// A hub with only the HTTP server on it
// ---------------------------------------------------------------------------

struct Hub {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    addr: SocketAddr,
    token: String,
}

impl Hub {
    async fn start(schemas: Vec<Schema>) -> Self {
        let bus = EventBus::new("home");
        let root = PrincipalId::root();
        for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve] {
            bus.grants()
                .add_grant(Grant::new(
                    root.clone(),
                    action,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ))
                .expect("grant");
        }
        for schema in schemas {
            bus.schemas().register(schema).expect("one definition per name");
        }
        let token = bus
            .grants()
            .mint_stream_token(
                &root,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                600,
            )
            .expect("token")
            .encode_bearer()
            .expect("bearer");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let addr = listener.local_addr().expect("address");
        let server = Arc::new(ServerAdapter::with_listener(listener).expect("server"));
        let supervisor = Supervisor::new(Arc::clone(&bus));
        supervisor.start_root_adapter(server).expect("server starts");
        Self {
            bus,
            supervisor,
            addr,
            token,
        }
    }

    /// Mounts `path` and emits `payload` on it as a fact under `schema`.
    fn report(&self, path: &str, schema: &str, payload: Value) {
        let path = Path::new(path).expect("path");
        let name = SchemaName::parse(schema).expect("schema name");
        let thing = match self.bus.paths().resolve(&path) {
            Some(thing) => thing,
            None => self
                .bus
                .paths()
                .register(path.clone(), vec![name.clone()], vec![name.clone()])
                .expect("mount"),
        };
        self.bus
            .emit(Event::fact(
                thing,
                path,
                name,
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            ))
            .expect("fact");
    }

    /// Every device's `state`, by path.
    async fn device_states(&self) -> BTreeMap<String, Value> {
        let devices: DevicesResponse =
            serde_json::from_slice(&get(self.addr, "/v1/devices", &self.token).await)
                .expect("device list");
        devices
            .devices
            .into_iter()
            .map(|device| {
                (
                    device.path.to_string(),
                    serde_json::to_value(device.state).expect("state"),
                )
            })
            .collect()
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

async fn get(addr: SocketAddr, path: &str, token: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.expect("read");
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head");
    let head = String::from_utf8_lossy(&bytes[..split]).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let body = &bytes[split + 4..];
    if head.contains("transfer-encoding: chunked") {
        dechunk(body)
    } else {
        body.to_vec()
    }
}

fn dechunk(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&rest[..line_end]).unwrap_or("0");
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        out.extend_from_slice(&rest[start..start + size]);
        rest = &rest[(start + size + 2).min(rest.len())..];
    }
    out
}

/// Asserts that every path in `paths` reads `expected` for each key of `expected`.
fn same_reading(states: &BTreeMap<String, Value>, paths: &[&str], expected: &Value) {
    let mut wrong = Vec::new();
    for path in paths {
        let state = states
            .get(*path)
            .unwrap_or_else(|| panic!("{path} is not in the device list: {states:#?}"));
        for (key, want) in expected.as_object().expect("expected is an object") {
            let got = state.get(key).cloned().unwrap_or(Value::Null);
            let close = match (got.as_f64(), want.as_f64()) {
                (Some(got), Some(want)) => (got - want).abs() <= 0.011,
                _ => got == *want,
            };
            if !close {
                wrong.push(format!("{path}: {key} reads {got}, expected {want}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "the same physical state reads differently:\n{}",
        wrong.join("\n")
    );
}

// ---------------------------------------------------------------------------
// What each integration makes of its own device
// ---------------------------------------------------------------------------

mod tuya {
    use serde_json::Value;
    use totem_adapter_tuya::{
        DpBinding, DpField, DpMap, RequestPurpose, TotemSurface, TuyaCodec, TuyaEffect,
        TuyaInput, TuyaState, TuyaVersion,
    };

    /// The fact one Tuya device reports for `schema` after answering a status poll with `dps`.
    pub fn report(bindings: Vec<DpBinding>, dps: &str, schema: &str) -> Value {
        let codec = TuyaCodec::new(TuyaVersion::V35, DpMap::new(bindings).expect("map"));
        let (_, effects) = codec.reduce(
            &TuyaState::default(),
            TuyaInput::Poll {
                purpose: RequestPurpose::Status,
                body: format!(r#"{{"devId":"dev1","dps":{dps}}}"#).into_bytes(),
            },
        );
        effects
            .into_iter()
            .find_map(|effect| match effect {
                TuyaEffect::EmitFact {
                    schema: tag,
                    payload,
                    ..
                } if tag.as_str() == schema => Some(payload),
                _ => None,
            })
            .unwrap_or_else(|| panic!("Tuya reported no {schema}"))
    }

    pub fn binding(dp: u16, surface: TotemSurface, field: DpField) -> DpBinding {
        DpBinding {
            dp,
            surface,
            field: Some(field),
            channel: 0,
            scale: None,
            invert: false,
        }
    }
}

mod zigbee {
    use serde_json::Value;
    use totem_adapter_sdk::pure::ThingDelta;
    use totem_adapter_zigbee::{ZigbeeCodec, ZigbeeFrame, ZigbeeState};

    fn frame(topic: &str, payload: Vec<u8>) -> ZigbeeFrame {
        ZigbeeFrame {
            topic: topic.to_string(),
            payload,
            retained: false,
        }
    }

    /// The state a Zigbee2MQTT device described by `exposes` shows on thing `key` after one
    /// frame on `topic` (relative to the bridge prefix).
    pub fn report(name: &str, exposes: &str, topic: &str, payload: Vec<u8>, key: &str) -> Value {
        let codec = ZigbeeCodec::new("zigbee2mqtt");
        let inventory = format!(
            r#"[{{ "friendly_name": "{name}", "definition": {{ "exposes": {exposes} }} }}]"#
        );
        let (state, _) = codec
            .decode_frame(
                &ZigbeeState::default(),
                frame("zigbee2mqtt/bridge/devices", inventory.into_bytes()),
            )
            .expect("inventory");
        let (_, deltas) = codec
            .decode_frame(&state, frame(&format!("zigbee2mqtt/{topic}"), payload))
            .expect("frame");
        deltas
            .into_iter()
            .find_map(|delta| match delta {
                ThingDelta::Upsert {
                    key: found, state, ..
                } if found.as_str() == key => Some(state),
                ThingDelta::Emit {
                    key: found,
                    payload,
                    ..
                } if found.as_str() == key => Some(payload),
                _ => None,
            })
            .unwrap_or_else(|| panic!("Zigbee reported nothing on {key}"))
    }

    /// A native ZCL attribute report: one attribute of one data type.
    pub fn zcl_report(attribute: u16, data_type: u8, value: &[u8]) -> Vec<u8> {
        let mut payload = vec![0x18, 0x01, 0x0A];
        payload.extend_from_slice(&attribute.to_le_bytes());
        payload.push(data_type);
        payload.extend_from_slice(value);
        payload
    }
}

mod homekit {
    use serde_json::{json, Value};
    use totem_adapter_homekit_controller::Projection;
    use totem_core::{Path, SchemaName};

    /// The fact a HomeKit accessory with one service reports for `schema`.
    pub fn report(service_type: &str, characteristics: Value, schema: &str) -> Value {
        let accessories = json!({
            "accessories": [{
                "aid": 2,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Accessory", "perms": ["pr"] }]},
                    { "iid": 8, "type": service_type, "characteristics": characteristics }
                ]
            }]
        });
        let projection =
            Projection::parse(&accessories, &Path::new("/homekit").expect("prefix"))
                .expect("projection");
        let wanted = SchemaName::parse(schema).expect("schema");
        projection
            .initial_updates()
            .into_iter()
            .find(|update| update.schema == wanted)
            .map(|update| update.payload)
            .unwrap_or_else(|| panic!("HomeKit reported no {schema}"))
    }
}

// ---------------------------------------------------------------------------
// blind@1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_blind_forty_percent_open_reads_the_same_from_every_integration() {
    use totem_adapter_tuya::{DpField, TotemSurface};

    let hub = Hub::start(vec![totem_adapter_sdk::schemas::blind_schema()]).await;

    // Tuya: data point 1 is the blind's position in percent open.
    hub.report(
        "/home/tuya/blind",
        "blind@1",
        tuya::report(
            vec![tuya::binding(1, TotemSurface::Blind, DpField::Position)],
            r#"{"1":40}"#,
            "blind@1",
        ),
    );

    // Zigbee2MQTT state document: `position` is percent open.
    let exposes = r#"[{ "type": "cover", "name": "cover", "property": "cover", "features": [
        { "type": "numeric", "name": "position", "property": "position", "access": 7 },
        { "type": "numeric", "name": "tilt", "property": "tilt", "access": 7 } ] }]"#;
    hub.report(
        "/home/zigbee/blind",
        "blind@1",
        zigbee::report(
            "blind",
            exposes,
            "blind",
            br#"{"position":40}"#.to_vec(),
            "blind/blind",
        ),
    );

    // A native ZCL report counts percent *closed*: 60 closed is 40 open.
    hub.report(
        "/home/zigbee-zcl/blind",
        "blind@1",
        zigbee::report(
            "blind",
            exposes,
            "zcl/0102/blind",
            zigbee::zcl_report(0x0008, totem_adapter_zigbee::zcl::DATA_TYPE_UINT8, &[60]),
            "blind/blind",
        ),
    );

    // HomeKit `WindowCovering`: `CurrentPosition` (6D) is percent open.
    hub.report(
        "/home/homekit/blind",
        "blind@1",
        homekit::report(
            "8C",
            json!([
                { "iid": 9, "type": "6D", "value": 40, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "7C", "value": 40, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "72", "value": 2, "perms": ["pr", "ev"] }
            ]),
            "blind@1",
        ),
    );

    let states = hub.device_states().await;
    same_reading(
        &states,
        &[
            "/home/tuya/blind",
            "/home/zigbee/blind",
            "/home/zigbee-zcl/blind",
            "/home/homekit/blind",
        ],
        &json!({ "position": 0.4, "state": "open" }),
    );
}
