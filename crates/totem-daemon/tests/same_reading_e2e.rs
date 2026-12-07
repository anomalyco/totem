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
            // Fractions agree to a hundredth; degrees and the like to half a unit.
            let close = match (got.as_f64(), want.as_f64()) {
                (Some(got), Some(want)) if want.abs() <= 1.0 => (got - want).abs() <= 0.011,
                (Some(got), Some(want)) => (got - want).abs() <= 0.5,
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

// ---------------------------------------------------------------------------
// color@1
// ---------------------------------------------------------------------------

/// Hue 230 degrees at 80% saturation, as an RGB triple at full value.
const BLUE_RGB: (u8, u8, u8) = (51, 85, 255);

fn first_fact<F, T>(facts: Vec<F>, pick: impl Fn(F) -> Option<T>) -> Value
where
    T: serde::Serialize,
{
    let found = facts.into_iter().find_map(pick).expect("a colour fact");
    serde_json::to_value(found).expect("payload")
}

#[tokio::test]
async fn a_blue_light_reads_the_same_from_every_integration() {
    use totem_adapter_tuya::TotemSurface;

    let hub = Hub::start(vec![totem_adapter_sdk::schemas::color_schema()]).await;
    let (r, g, b) = BLUE_RGB;

    // Govee: a `devStatus` reply carries the colour as RGB.
    let govee = format!(
        r#"{{"msg":{{"cmd":"devStatus","data":{{"onOff":1,"brightness":100,
            "color":{{"r":{r},"g":{g},"b":{b}}},"colorTemInKelvin":0}}}}}}"#
    );
    let totem_adapter_govee::GoveeDatagram::Status(status) =
        totem_adapter_govee::decode_datagram(govee.as_bytes()).expect("datagram")
    else {
        panic!("a status reply");
    };
    hub.report(
        "/home/govee/light",
        "color@1",
        first_fact(totem_adapter_govee::facts(&status), |fact| match fact {
            totem_adapter_govee::GoveeFact::Color(color) => Some(color),
            _ => None,
        }),
    );

    // WiZ: a `getPilot` reply carries the colour as RGB.
    let wiz = format!(
        r#"{{"method":"getPilot","env":"pro","result":{{"mac":"a8bb5006033d","state":true,
            "sceneId":0,"dimming":100,"r":{r},"g":{g},"b":{b},"c":0,"w":0}}}}"#
    );
    let totem_adapter_wiz::WizDatagram::Pilot { pilot, .. } =
        totem_adapter_wiz::decode_datagram(wiz.as_bytes()).expect("datagram")
    else {
        panic!("a state reply");
    };
    hub.report(
        "/home/wiz/light",
        "color@1",
        first_fact(
            totem_adapter_wiz::facts(totem_adapter_wiz::WizKind::Color, &pilot),
            |fact| match fact {
                totem_adapter_wiz::WizFact::Color(color) => Some(color),
                _ => None,
            },
        ),
    );

    // LIFX: HSBK with hue and saturation in sixteen bits.
    let hsbk = totem_adapter_lifx::Hsbk {
        hue: totem_adapter_lifx::hue_degrees_to_raw(230.0),
        saturation: totem_adapter_lifx::unit_to_raw(0.8),
        brightness: u16::MAX,
        kelvin: 3500,
    };
    hub.report(
        "/home/lifx/light",
        "color@1",
        first_fact(totem_adapter_lifx::pure_codec::hsbk_facts(hsbk), |fact| match fact {
            totem_adapter_lifx::LifxFact::Color(color) => Some(color),
            _ => None,
        }),
    );

    // Meross: the light's colour is one packed RGB integer.
    let packed = (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b);
    let meross = format!(
        r#"{{"header":{{"namespace":"Appliance.Control.Light","method":"GETACK"}},
            "payload":{{"light":{{"channel":0,"onoff":1,"luminance":100,"rgb":{packed}}}}}}}"#
    );
    let (_, effects) = totem_adapter_meross::MerossCodec::new().reduce(
        &totem_adapter_meross::MerossState::default(),
        totem_adapter_meross::MerossInput::Poll {
            purpose: totem_adapter_meross::RequestPurpose::Light,
            channel: Some(0),
            body: meross.into_bytes(),
        },
    );
    let meross = effects
        .into_iter()
        .find_map(|effect| match effect {
            totem_adapter_meross::MerossEffect::EmitFact {
                schema, payload, ..
            } if schema.as_str() == "color@1" => Some(payload),
            _ => None,
        })
        .expect("Meross reports a colour");
    hub.report("/home/meross/light", "color@1", meross);

    // TP-Link Kasa: hue in degrees, saturation in percent.
    let kasa = r#"{"system":{"get_sysinfo":{"model":"LB130","type":"IOT.SMARTBULB",
        "relay_state":1,"brightness":100,"hue":230,"saturation":80,"color_temp":0,
        "err_code":0}}}"#;
    let (_, effects) = totem_adapter_tplink::TplinkCodec::kasa().reduce(
        &totem_adapter_tplink::TplinkState::default(),
        totem_adapter_tplink::TplinkInput::Poll {
            purpose: totem_adapter_tplink::RequestPurpose::Status,
            body: kasa.as_bytes().to_vec(),
        },
    );
    let tplink = effects
        .into_iter()
        .find_map(|effect| match effect {
            totem_adapter_tplink::TplinkEffect::EmitFact {
                schema, payload, ..
            } if schema.as_str() == "color@1" => Some(payload),
            _ => None,
        })
        .expect("TP-Link reports a colour");
    hub.report("/home/tplink/light", "color@1", tplink);

    // Tuya: the colour data point is an RGB hex string.
    hub.report(
        "/home/tuya/light",
        "color@1",
        tuya::report(
            vec![totem_adapter_tuya::DpBinding {
                dp: 5,
                surface: TotemSurface::Color,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            }],
            &format!(r#"{{"5":"{r:02x}{g:02x}{b:02x}"}}"#),
            "color@1",
        ),
    );

    // Zigbee2MQTT: hue in degrees, saturation in percent.
    let exposes = r#"[{ "type": "light", "name": "light", "property": "light", "features": [
        { "type": "switch", "name": "state", "property": "state", "access": 7 },
        { "type": "composite", "name": "color", "property": "color", "access": 7 } ] }]"#;
    hub.report(
        "/home/zigbee/light",
        "color@1",
        zigbee::report(
            "lamp",
            exposes,
            "lamp",
            br#"{"state":"ON","color":{"hue":230,"saturation":80}}"#.to_vec(),
            "lamp/color",
        ),
    );

    // HomeKit `Lightbulb`: `Hue` (13) in degrees, `Saturation` (2F) in percent.
    hub.report(
        "/home/homekit/light",
        "color@1",
        homekit::report(
            "43",
            json!([
                { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "13", "value": 230.0, "perms": ["pr", "pw", "ev"] },
                { "iid": 12, "type": "2F", "value": 80.0, "perms": ["pr", "pw", "ev"] }
            ]),
            "color@1",
        ),
    );

    // WLED: the strip's colour is its main segment's primary colour, an RGB triple.
    let wled = format!(r#"{{"on":true,"bri":255,"mainseg":0,"seg":[{{"id":0,"col":[[{r},{g},{b}]]}}]}}"#);
    let (_, deltas) = totem_adapter_wled::WledCodec::new()
        .decode_state(&totem_adapter_wled::WledState::default(), 200, wled.as_bytes())
        .expect("WLED state");
    let wled = deltas
        .into_iter()
        .find_map(|delta| match delta {
            // The first schema of an upsert is the one its state is published under.
            totem_adapter_sdk::pure::ThingDelta::Upsert { schemas, state, .. }
                if schemas.first().is_some_and(|tag| tag.as_str() == "color@1") =>
            {
                Some(state)
            }
            _ => None,
        })
        .expect("WLED reports a colour");
    hub.report("/home/wled/light", "color@1", wled);

    let states = hub.device_states().await;
    same_reading(
        &states,
        &[
            "/home/govee/light",
            "/home/wiz/light",
            "/home/lifx/light",
            "/home/meross/light",
            "/home/tplink/light",
            "/home/tuya/light",
            "/home/zigbee/light",
            "/home/homekit/light",
            "/home/wled/light",
        ],
        &json!({ "hue": 230.0, "saturation": 0.8 }),
    );
}

// ---------------------------------------------------------------------------
// button@1
// ---------------------------------------------------------------------------

/// Asserts that every integration reported the same payload for one moment (a press, a
/// detection, a ring). A moment is never retained, so the device list shows no state for it;
/// what a routine or Apple Home receives is the payload itself, so that is what must agree.
fn same_moment(reports: &[(&str, Value)], expected: &Value) {
    let wrong: Vec<String> = reports
        .iter()
        .filter(|(_, payload)| payload != expected)
        .map(|(who, payload)| format!("{who}: {payload}"))
        .collect();
    assert!(
        wrong.is_empty(),
        "the same moment is reported differently (expected {expected}):\n{}",
        wrong.join("\n")
    );
}

#[tokio::test]
async fn a_double_press_reads_the_same_from_every_integration() {
    use totem_adapter_ble::adv::{MacAddress, RawAdvertisement};
    use totem_adapter_ble::pure_codec::{BleEffect, BleFact, BleInput, BleReducer};

    // Bluetooth (BTHome): object 0x3A is a button event, 0x02 a double press.
    let mut advertisement = vec![0x02, 0x01, 0x06, 0x06, 0x16, 0xD2, 0xFC, 0x40];
    advertisement.extend_from_slice(&[0x3A, 0x02]);
    let mac = MacAddress::new([0x54, 0x48, 0xE6, 0x8F, 0x80, 0xA5]);
    let ble = BleReducer::new("/ble", true)
        .reduce(BleInput::Advertisement(RawAdvertisement::new(
            mac,
            Some(-60),
            advertisement,
        )))
        .into_iter()
        .find_map(|effect| match effect {
            BleEffect::EmitFact {
                fact: BleFact::Button(press),
                ..
            } => Some(serde_json::to_value(press).expect("payload")),
            _ => None,
        })
        .expect("Bluetooth reports a press");

    // Zigbee2MQTT: the remote's `action` is `double`.
    let zigbee = zigbee::report(
        "remote",
        r#"[{ "type": "enum", "name": "action", "property": "action", "access": 1 }]"#,
        "remote",
        br#"{"action":"double"}"#.to_vec(),
        "remote/button",
    );

    // HomeKit `Stateless Programmable Switch`: `ProgrammableSwitchEvent` (73) 1 is a double.
    let homekit = homekit::report(
        "89",
        json!([{ "iid": 9, "type": "73", "value": 1, "perms": ["pr", "ev"] }]),
        "button@1",
    );

    same_moment(
        &[("Bluetooth", ble.clone()), ("Zigbee", zigbee.clone()), ("HomeKit", homekit.clone())],
        &json!({ "action": "double_press" }),
    );

    // All three are the same kind of device in the list.
    let hub = Hub::start(vec![totem_adapter_sdk::schemas::button_schema()]).await;
    for (path, payload) in [
        ("/home/ble/remote", ble),
        ("/home/zigbee/remote", zigbee),
        ("/home/homekit/remote", homekit),
    ] {
        hub.report(path, "button@1", payload);
    }
    let devices: DevicesResponse =
        serde_json::from_slice(&get(hub.addr, "/v1/devices", &hub.token).await).expect("list");
    let kinds: std::collections::BTreeSet<_> = devices
        .devices
        .iter()
        .map(|device| format!("{:?}", device.kind))
        .collect();
    assert_eq!(kinds.len(), 1, "{kinds:?}");
}

// ---------------------------------------------------------------------------
// media_player@1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_paused_player_at_thirty_five_percent_reads_the_same_from_every_integration() {
    use totem_adapter_media::{MediaDialect, PlaybackState};

    let hub = Hub::start(vec![totem_adapter_sdk::schemas::media_player_schema()]).await;

    // The generic media integration, reading a TV that counts volume in percent.
    let media = totem_adapter_media::player_state_from_raw(
        &MediaDialect::Tv,
        &json!({ "power": "paused", "volume": 35, "mute": true }),
    );
    hub.report(
        "/home/media/player",
        "media_player@1",
        media.to_value().expect("media payload"),
    );

    // Sonos: `GetTransportInfo` says PAUSED_PLAYBACK and `GetVolume` says 35 (percent).
    let mut speaker = totem_adapter_sonos::SpeakerState::new("RINCON_000E58000001");
    speaker.playback = totem_adapter_sonos::playback_from_transport_word("PAUSED_PLAYBACK");
    speaker.volume = Some(totem_adapter_sonos::parse_volume_word("35").expect("volume"));
    speaker.muted = Some(true);
    hub.report(
        "/home/sonos/player",
        "media_player@1",
        totem_adapter_sonos::speaker_payload(&speaker),
    );

    // Cast: a receiver status carries the level as a fraction.
    let receiver = totem_adapter_cast::DeviceState {
        id: "cast-1".to_string(),
        playback: PlaybackState::Paused,
        volume: Some(0.35),
        muted: Some(true),
        ..Default::default()
    };
    hub.report(
        "/home/cast/player",
        "media_player@1",
        totem_adapter_cast::device_payload(&receiver),
    );

    // Apple TV: the AirPlay volume is a fraction.
    let apple_tv = totem_adapter_appletv::DeviceState {
        id: "AABBCCDDEEFF".to_string(),
        playback: PlaybackState::Paused,
        volume: Some(0.35),
        muted: true,
        ..Default::default()
    };
    hub.report(
        "/home/appletv/player",
        "media_player@1",
        totem_adapter_appletv::device_payload(&apple_tv).expect("Apple TV payload"),
    );

    // TV: the set reports its volume in percent.
    let mut tv = totem_adapter_tv::TvState::new(totem_adapter_tv::TvDialect::Roku);
    tv.transport = PlaybackState::Paused;
    tv.volume = Some(35);
    tv.muted = Some(true);
    hub.report(
        "/home/tv/player",
        "media_player@1",
        totem_adapter_tv::player_payload(&tv),
    );

    // HomeKit `Television`: `CurrentMediaState` (E0) 1 is paused, `Volume` (119) is percent.
    hub.report(
        "/home/homekit/player",
        "media_player@1",
        homekit::report(
            "D8",
            json!([
                { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                { "iid": 18, "type": "E0", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 19, "type": "137", "value": 1, "perms": ["pr", "pw", "ev"] },
                { "iid": 20, "type": "119", "value": 35.0, "perms": ["pr", "pw", "ev"] },
                { "iid": 21, "type": "11A", "value": 1, "perms": ["pr", "pw", "ev"] }
            ]),
            "media_player@1",
        ),
    );

    let states = hub.device_states().await;
    same_reading(
        &states,
        &[
            "/home/media/player",
            "/home/sonos/player",
            "/home/cast/player",
            "/home/appletv/player",
            "/home/tv/player",
            "/home/homekit/player",
        ],
        &json!({ "state": "paused", "volume": 0.35, "muted": true }),
    );
}

// ---------------------------------------------------------------------------
// detection@1 and doorbell.ring@1
// ---------------------------------------------------------------------------

/// What every camera integration makes of one person at the front door who then rings.
struct CameraMoment {
    who: &'static str,
    detection: Option<Value>,
    ring: Option<Value>,
}

fn camera_moments() -> Vec<CameraMoment> {
    use totem_adapter_camera::{CameraEvent, Detection, DetectionKind, DoorbellRing};

    // Cameras: the backend's own event, rendered by the camera integration.
    let seen_at = chrono::DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
        .expect("time")
        .with_timezone(&chrono::Utc);
    let cameras = CameraMoment {
        who: "Cameras",
        detection: Some(
            CameraEvent::Detection(Detection {
                kind: DetectionKind::Person,
                confidence: 0.9,
                bbox: None,
                zone: None,
                observed_at: seen_at,
            })
            .payload()
            .expect("camera detection"),
        ),
        ring: Some(
            CameraEvent::Doorbell(DoorbellRing {
                ring_id: uuid::Uuid::now_v7(),
                button: None,
                pressed_at: seen_at,
            })
            .payload()
            .expect("camera ring"),
        ),
    };

    // Frigate, polling a Reolink doorbell: AI person alarm and visitor alarm both on.
    let mut reducer = totem_adapter_frigate::FrigateReducer::new(
        totem_adapter_frigate::FrigatePolicy::reolink("/reolink", 0),
    );
    let body = r#"[
        { "cmd": "GetDevInfo", "code": 0, "value": { "DevInfo": { "name": "Front door" } } },
        { "cmd": "GetEvents", "code": 0, "value": {
            "md": { "alarm_state": 1, "support": 1 },
            "visitor": { "alarm_state": 1, "support": 1 },
            "ai": { "people": { "alarm_state": 1, "support": 1 } }
        } }
    ]"#;
    let mut frigate = CameraMoment {
        who: "Frigate",
        detection: None,
        ring: None,
    };
    for effect in reducer.reduce(totem_adapter_frigate::FrigateInput::ReolinkBody {
        body: body.as_bytes().to_vec(),
        at_ms: 1_767_323_045_000,
    }) {
        if let totem_adapter_frigate::FrigateEffect::EmitFact { fact, .. } = effect {
            match fact {
                totem_adapter_frigate::FrigateFact::Detection(found) => {
                    frigate.detection = Some(serde_json::to_value(found).expect("payload"));
                }
                totem_adapter_frigate::FrigateFact::DoorbellRing(found) => {
                    frigate.ring = Some(serde_json::to_value(found).expect("payload"));
                }
                _ => {}
            }
        }
    }

    // Nest: a Pub/Sub batch with the SDM person and chime events for one doorbell.
    let codec = totem_adapter_nest::NestCodec::new("example-project").expect("codec");
    let (state, _) = codec.reduce(
        &totem_adapter_nest::NestState::default(),
        totem_adapter_nest::NestInput::Devices {
            body: br#"{"devices":[{
                "name":"enterprises/example-project/devices/cam-1",
                "type":"sdm.devices.types.DOORBELL",
                "traits":{"sdm.devices.traits.Connectivity":{"status":"ONLINE"}}
            }]}"#
                .to_vec(),
        },
    );
    let data = json!({
        "eventId": "aaaabbbb-cccc-dddd-eeee-ffff00001111",
        "timestamp": "2026-01-02T03:04:05Z",
        "resourceUpdate": {
            "name": "enterprises/example-project/devices/cam-1",
            "events": {
                "sdm.devices.events.CameraPerson.Person": {
                    "eventId": "22223333-4444-5555-6666-777788889999"
                },
                "sdm.devices.events.DoorbellChime.Chime": {
                    "eventId": "99998888-7777-6666-5555-444433332222"
                }
            }
        }
    })
    .to_string();
    let body = json!({
        "receivedMessages": [{
            "ackId": "ack-1",
            "message": { "data": totem_adapter_nest::pubsub::encode_base64(data.as_bytes()) }
        }]
    })
    .to_string()
    .into_bytes();
    let mut nest = CameraMoment {
        who: "Nest",
        detection: None,
        ring: None,
    };
    let (_, effects) = codec.reduce(&state, totem_adapter_nest::NestInput::PubSubPull { body });
    for effect in effects {
        if let totem_adapter_nest::NestEffect::EmitFact {
            schema, payload, ..
        } = effect
        {
            match schema.as_str() {
                "detection@1" => nest.detection = Some(payload),
                "doorbell.ring@1" => nest.ring = Some(payload),
                _ => {}
            }
        }
    }

    // UniFi Protect: a smart detection event, then the doorbell's `lastRing` advancing.
    use totem_adapter_unifi::packet::{encode_update_packet, ActionFrame, PayloadFrame};
    let mut reducer = totem_adapter_unifi::UnifiReducer::new(totem_adapter_unifi::UnifiPolicy::new("/unifi"));
    let mut unifi = CameraMoment {
        who: "UniFi Protect",
        detection: None,
        ring: None,
    };
    let packets = [
        encode_update_packet(
            &ActionFrame::new("add", "event-1", "event"),
            &PayloadFrame::Json(json!({
                "id": "event-1",
                "type": "smartDetectZone",
                "camera": "camera-1",
                "start": 1_767_323_045_000i64,
                "score": 0.9,
                "smartDetectTypes": ["person"]
            })),
        )
        .expect("event packet"),
        encode_update_packet(
            &ActionFrame::new("update", "camera-1", "camera"),
            &PayloadFrame::Json(json!({ "lastRing": 1_767_323_045_000i64 })),
        )
        .expect("ring packet"),
    ];
    for bytes in packets {
        for effect in reducer.reduce(totem_adapter_unifi::UnifiInput::ProtectPacket {
            bytes,
            at_ms: 1_767_323_045_000,
        }) {
            if let totem_adapter_unifi::UnifiEffect::EmitFact { fact, .. } = effect {
                match fact {
                    totem_adapter_unifi::UnifiFact::Detection(found) => {
                        unifi.detection = Some(serde_json::to_value(found).expect("payload"));
                    }
                    totem_adapter_unifi::UnifiFact::DoorbellRing(found) => {
                        unifi.ring = Some(serde_json::to_value(found).expect("payload"));
                    }
                    _ => {}
                }
            }
        }
    }

    // HomeKit `Doorbell` (121): `ProgrammableSwitchEvent` (73) 0 is a single press.
    let homekit = CameraMoment {
        who: "HomeKit devices",
        detection: None,
        ring: Some(homekit::report(
            "121",
            json!([
                { "iid": 9, "type": "73", "value": 0, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "119", "value": 80.0, "perms": ["pr", "pw", "ev"] }
            ]),
            "doorbell.ring@1",
        )),
    };

    vec![cameras, frigate, nest, unifi, homekit]
}

/// Asserts `payload` is a `name` payload under the one shared definition: every key it sends
/// is one the definition names, and every key the definition requires is there.
fn fits_the_shared_definition(who: &str, name: &str, payload: &Value) {
    use totem_adapter_sdk::schemas::{self as sdk, CameraEventHistory};
    let schema = if name == "detection@1" {
        sdk::detection_schema(CameraEventHistory::default())
    } else {
        sdk::doorbell_ring_schema(CameraEventHistory::default())
    };
    let properties = schema.json_schema["properties"].as_object().expect("properties");
    let object = payload
        .as_object()
        .unwrap_or_else(|| panic!("{who}: {name} is not an object: {payload}"));
    for key in object.keys() {
        assert!(properties.contains_key(key), "{who}: {name} sends `{key}`: {payload}");
    }
    for required in schema.json_schema["required"].as_array().expect("required") {
        let required = required.as_str().expect("key");
        assert!(object.contains_key(required), "{who}: {name} lacks `{required}`: {payload}");
    }
}

#[tokio::test]
async fn a_person_at_the_door_who_rings_reads_the_same_from_every_integration() {
    use totem_adapter_camera::{Detection, DetectionKind, DoorbellRing};

    let moments = camera_moments();
    let mut detections = Vec::new();
    let mut rings = Vec::new();
    for moment in &moments {
        if let Some(detection) = &moment.detection {
            fits_the_shared_definition(moment.who, "detection@1", detection);
            let typed: Detection = serde_json::from_value(detection.clone())
                .unwrap_or_else(|err| panic!("{}: {err}: {detection}", moment.who));
            assert_eq!(typed.kind, DetectionKind::Person, "{}", moment.who);
            detections.push((moment.who, detection.clone()));
        }
        if let Some(ring) = &moment.ring {
            fits_the_shared_definition(moment.who, "doorbell.ring@1", ring);
            let _: DoorbellRing = serde_json::from_value(ring.clone())
                .unwrap_or_else(|err| panic!("{}: {err}: {ring}", moment.who));
            rings.push((moment.who, ring.clone()));
        }
    }
    assert_eq!(names(&detections), ["Cameras", "Frigate", "Nest", "UniFi Protect"]);
    assert_eq!(
        names(&rings),
        ["Cameras", "Frigate", "Nest", "UniFi Protect", "HomeKit devices"]
    );

    // Each is the same kind of device in the list.
    use totem_adapter_sdk::schemas::{self as sdk, CameraEventHistory};
    let hub = Hub::start(vec![
        sdk::detection_schema(CameraEventHistory::default()),
        sdk::doorbell_ring_schema(CameraEventHistory::default()),
    ])
    .await;
    for (who, payload) in &rings {
        hub.report(&format!("/home/{}/door", slug(who)), "doorbell.ring@1", payload.clone());
    }
    for (who, payload) in &detections {
        hub.report(&format!("/home/{}/yard", slug(who)), "detection@1", payload.clone());
    }
    let devices: DevicesResponse =
        serde_json::from_slice(&get(hub.addr, "/v1/devices", &hub.token).await).expect("list");
    let kinds = |suffix: &str| {
        devices
            .devices
            .iter()
            .filter(|device| device.path.as_str().ends_with(suffix))
            .map(|device| format!("{:?}", device.kind))
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(kinds("/door").len(), 1, "{:?}", kinds("/door"));
    assert_eq!(kinds("/yard").len(), 1, "{:?}", kinds("/yard"));
}

fn names<'a>(list: &[(&'a str, Value)]) -> Vec<&'a str> {
    list.iter().map(|(who, _)| *who).collect()
}

fn slug(who: &str) -> String {
    who.to_ascii_lowercase().replace(' ', "-")
}
