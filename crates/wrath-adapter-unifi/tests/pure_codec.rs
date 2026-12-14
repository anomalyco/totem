//! Pure-codec tests: inflate, packet framing, both parsers and the reducer.
//!
//! Nothing here opens a socket, reads a clock or needs a bus. Every test is a value in, a value
//! out — which is the property that makes a recorded console session replayable.

use serde_json::json;
use wrath_adapter_unifi::inflate::{adler32, inflate_raw, inflate_zlib, InflateError};
use wrath_adapter_unifi::network::{parse_client_table, MacAddress, NetworkError};
use wrath_adapter_unifi::packet::{
    action_frame_from_json, decode_frame_header, decode_update_packet, encode_frame_header,
    encode_subscribe_packet, encode_update_packet, frame_body_bytes, FrameHeader, PacketError,
    PayloadFrame, FORMAT_JSON, FORMAT_UTF8, HEADER_LEN, MAX_ACTION_FRAME_BYTES, PACKET_TYPE_ACTION,
    PACKET_TYPE_PAYLOAD,
};
use wrath_adapter_unifi::protect::{parse_bootstrap, parse_camera_update, parse_event_item};
use wrath_adapter_unifi::pure_codec::{
    auth_header_name, auth_value_prefix, deterministic_uuid, is_valid_secret_handle,
    network_clients_path, protect_bootstrap_path, protect_updates_path, reduce, CameraStatusKey,
    FailureKind, PolicyError, RequestPurpose, UnifiAuthKind, UnifiEffect, UnifiFact, UnifiInput,
    UnifiPolicy, UnifiReducer, UnifiState, MAX_TRACKED_CLIENTS,
};
use wrath_adapter_unifi::schemas::{
    camera_status, detection, doorbell_ring, motion, presence, unifi_schema_names, unifi_schemas,
    UnifiSchema,
};

use wrath_adapter_unifi::ActionFrame;

// ---------------------------------------------------------------------------------------
// inflate
// ---------------------------------------------------------------------------------------

/// LSB-first bit writer, used only to synthesise compressed input for these tests.
struct BitWriter {
    bytes: Vec<u8>,
    bit: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit: 0,
        }
    }

    fn push_bit(&mut self, value: u32) {
        if self.bit == 0 {
            self.bytes.push(0);
        }
        if value == 1 {
            let last = self.bytes.len() - 1;
            self.bytes[last] |= 1u8 << self.bit;
        }
        self.bit = (self.bit + 1) % 8;
    }

    /// Writes `count` bits of `value`, least-significant first.
    fn bits(&mut self, value: u32, count: u32) {
        for index in 0..count {
            self.push_bit((value >> index) & 1);
        }
    }

    /// Writes `count` bits of `value`, most-significant first (a prefix code).
    fn code(&mut self, value: u32, count: u32) {
        for index in (0..count).rev() {
            self.push_bit((value >> index) & 1);
        }
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

fn zlib_wrap(raw: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(raw);
    out.extend_from_slice(&adler32(payload).to_be_bytes());
    out
}

fn stored_block(payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u16;
    let mut out = vec![0x01];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn a_stored_zlib_stream_round_trips() {
    let payload = b"{\"action\":\"update\",\"id\":\"camera-1\"}".to_vec();
    let stream = zlib_wrap(&stored_block(&payload), &payload);
    assert_eq!(inflate_zlib(&stream, 4096).expect("inflates"), payload);
    assert_eq!(
        inflate_raw(&stored_block(&payload), 4096).expect("inflates"),
        payload
    );
}

/// Builds a dynamic-Huffman block whose literal/length code is complete — 255 codes of length
/// 8 for symbols `0..=254` and 2 codes of length 9 for symbols `255` and `256` — and whose
/// distance code has two one-bit symbols, then encodes `payload` as literals.
///
/// Every byte of `payload` must be at most 254, which is the highest symbol this code assigns
/// an 8-bit code to.
fn dynamic_literal_block(payload: &[u8]) -> Vec<u8> {
    assert!(
        payload.iter().all(|byte| *byte <= 254),
        "this fixture only assigns 8-bit codes to symbols 0..=254"
    );

    let mut writer = BitWriter::new();
    writer.bits(1, 1); // BFINAL
    writer.bits(2, 2); // BTYPE = dynamic

    writer.bits(0, 5); // HLIT  = 257 - 257
    writer.bits(1, 5); // HDIST = 2 - 1
    writer.bits(14, 4); // HCLEN = 18 - 4

    // Code-length code lengths, in the transmitted order, for symbols 1, 8, 9 and 16.
    for symbol in [
        16u8, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1,
    ] {
        let length: u8 = if matches!(symbol, 1 | 8 | 9 | 16) {
            2
        } else {
            0
        };
        writer.bits(u32::from(length), 3);
    }

    // The code-length code is canonical over four symbols of length 2, in symbol order.
    let code_length_code = |symbol: u8| -> (u32, u32) {
        match symbol {
            1 => (0b00, 2),
            8 => (0b01, 2),
            9 => (0b10, 2),
            16 => (0b11, 2),
            _ => panic!("only four code-length symbols are used"),
        }
    };

    // 255 literal/length lengths of 8: one literal, 42 repeats of six, then two literals.
    let (code, len) = code_length_code(8);
    writer.code(code, len);
    for _ in 0..42 {
        let (code, len) = code_length_code(16);
        writer.code(code, len);
        writer.bits(3, 2); // repeat the previous length 6 times
    }
    for _ in 0..2 {
        let (code, len) = code_length_code(8);
        writer.code(code, len);
    }

    // Symbols 255 and 256 get length 9, which completes the code.
    for _ in 0..2 {
        let (code, len) = code_length_code(9);
        writer.code(code, len);
    }

    // Two distance codes of length 1.
    for _ in 0..2 {
        let (code, len) = code_length_code(1);
        writer.code(code, len);
    }

    // With 255 codes of length 8 the canonical 8-bit code value equals the symbol index; the
    // two 9-bit codes are 510 and 511.
    for byte in payload {
        writer.code(u32::from(*byte), 8);
    }
    writer.code(511, 9); // end of block
    writer.finish()
}

#[test]
fn a_dynamic_huffman_block_inflates() {
    let payload = b"dynamic huffman literals".to_vec();
    let raw = dynamic_literal_block(&payload);
    assert_eq!(inflate_raw(&raw, 4096).expect("inflates"), payload);

    let stream = zlib_wrap(&raw, &payload);
    assert_eq!(inflate_zlib(&stream, 4096).expect("inflates"), payload);
}

#[test]
fn a_dynamic_block_with_a_bad_trailer_is_refused() {
    let payload = b"dynamic huffman literals".to_vec();
    let mut stream = zlib_wrap(&dynamic_literal_block(&payload), &payload);
    let last = stream.len() - 1;
    stream[last] ^= 0x01;
    assert_eq!(
        inflate_zlib(&stream, 4096),
        Err(InflateError::ChecksumMismatch)
    );
}

#[test]
fn a_fixed_block_with_a_back_reference_inflates() {
    let mut writer = BitWriter::new();
    writer.bits(1, 1);
    writer.bits(1, 2);
    for byte in *b"abc" {
        writer.code(0x30 + u32::from(byte), 8);
    }
    writer.code(1, 7); // length symbol 257: length 3
    writer.code(2, 5); // distance symbol 2: distance 3
    writer.code(0, 7); // end of block
    assert_eq!(
        inflate_raw(&writer.finish(), 4096).expect("inflates"),
        b"abcabc".to_vec()
    );
}

#[test]
fn an_output_cap_and_a_bad_header_are_refused() {
    let payload = vec![b'z'; 64];
    let stream = zlib_wrap(&stored_block(&payload), &payload);
    assert_eq!(
        inflate_zlib(&stream, 8),
        Err(InflateError::OutputLimit { limit: 8 })
    );
    assert_eq!(
        inflate_zlib(&[0x00, 0x00], 64),
        Err(InflateError::BadZlibHeader)
    );
    assert_eq!(
        inflate_zlib(&[0x78, 0x20, 0x00], 64),
        Err(InflateError::PresetDictionary)
    );
}

#[test]
fn adler32_matches_the_published_example() {
    assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    assert_eq!(adler32(b""), 1);
}

// ---------------------------------------------------------------------------------------
// packet framing
// ---------------------------------------------------------------------------------------

#[test]
fn a_header_is_eight_bytes_with_a_big_endian_size() {
    let mut out = Vec::new();
    encode_frame_header(
        &FrameHeader::new(PACKET_TYPE_PAYLOAD, FORMAT_JSON, 0x0102_0304),
        &mut out,
    );
    assert_eq!(out.len(), HEADER_LEN);
    assert_eq!(out, vec![2, 1, 0, 0, 0x01, 0x02, 0x03, 0x04]);
    let header = decode_frame_header(&out).expect("decodes");
    assert_eq!(header.payload_size, 0x0102_0304);
    assert_eq!(header.packet_type, PACKET_TYPE_PAYLOAD);
    assert!(!header.deflated);
}

#[test]
fn a_packet_round_trips_and_a_deflated_frame_is_inflated() {
    let action = ActionFrame::new("update", "camera-1", "camera").with_new_update_id("cursor-2");
    let payload =
        PayloadFrame::Json(json!({ "isMotionDetected": true, "lastMotion": 1_700_000_000_000i64 }));
    let bytes = encode_update_packet(&action, &payload).expect("encodes");
    let decoded = decode_update_packet(&bytes).expect("decodes");
    assert_eq!(decoded.action, action);
    assert_eq!(decoded.payload, payload);

    // The same packet with both frames marked deflated, carrying real zlib bodies.
    let action_body = serde_json::to_vec(&json!({
        "action": "update",
        "id": "camera-1",
        "modelKey": "camera",
        "newUpdateId": null
    }))
    .expect("json");
    let payload_body = serde_json::to_vec(&json!({ "isMotionDetected": true })).expect("json");
    let mut deflated = Vec::new();
    let mut action_header = FrameHeader::new(
        PACKET_TYPE_ACTION,
        FORMAT_JSON,
        zlib_wrap(&stored_block(&action_body), &action_body).len() as u32,
    );
    action_header.deflated = true;
    encode_frame_header(&action_header, &mut deflated);
    deflated.extend_from_slice(&zlib_wrap(&stored_block(&action_body), &action_body));
    let mut payload_header = FrameHeader::new(
        PACKET_TYPE_PAYLOAD,
        FORMAT_JSON,
        zlib_wrap(&stored_block(&payload_body), &payload_body).len() as u32,
    );
    payload_header.deflated = true;
    encode_frame_header(&payload_header, &mut deflated);
    deflated.extend_from_slice(&zlib_wrap(&stored_block(&payload_body), &payload_body));

    let decoded = decode_update_packet(&deflated).expect("decodes");
    assert_eq!(decoded.action.id, "camera-1");
    assert_eq!(
        decoded.payload,
        PayloadFrame::Json(json!({ "isMotionDetected": true }))
    );
}

#[test]
fn a_frame_body_is_returned_verbatim_when_not_deflated() {
    let header = FrameHeader::new(PACKET_TYPE_PAYLOAD, FORMAT_UTF8, 5);
    assert_eq!(
        frame_body_bytes(&header, b"hello").expect("bytes"),
        b"hello".to_vec()
    );
}

#[test]
fn a_wrong_type_a_lying_size_and_trailing_bytes_are_refused() {
    let bytes = encode_update_packet(
        &ActionFrame::new("update", "camera-1", "camera"),
        &PayloadFrame::Json(json!({})),
    )
    .expect("encodes");

    let mut wrong_type = bytes.clone();
    wrong_type[0] = PACKET_TYPE_PAYLOAD;
    assert_eq!(
        decode_update_packet(&wrong_type),
        Err(PacketError::UnexpectedPacketType(PACKET_TYPE_PAYLOAD))
    );

    let mut lying = bytes.clone();
    lying[4..8].copy_from_slice(&(MAX_ACTION_FRAME_BYTES as u32 + 1).to_be_bytes());
    assert!(matches!(
        decode_update_packet(&lying),
        Err(PacketError::FrameTooLarge { .. })
    ));

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        decode_update_packet(&trailing),
        Err(PacketError::TrailingBytes { .. })
    ));

    assert_eq!(
        decode_update_packet(&bytes[..HEADER_LEN - 1]),
        Err(PacketError::Truncated)
    );
}

#[test]
fn an_action_frame_needs_its_three_required_fields() {
    assert_eq!(
        action_frame_from_json(&json!({ "action": "update", "id": "camera-1" })),
        Err(PacketError::InvalidActionFrame)
    );
    assert_eq!(
        action_frame_from_json(&json!({
            "action": "update",
            "id": "camera-1",
            "modelKey": "camera",
            "newUpdateId": 7
        })),
        Err(PacketError::InvalidField)
    );
    let frame = action_frame_from_json(&json!({
        "action": "add",
        "id": "event-1",
        "modelKey": "event"
    }))
    .expect("parses");
    assert_eq!(frame.new_update_id, None);
}

#[test]
fn a_subscribe_packet_is_only_built_from_safe_items() {
    let bytes =
        encode_subscribe_packet(&["camera".to_string(), "event".to_string()]).expect("encodes");
    let decoded = decode_update_packet(&bytes).expect("decodes");
    assert_eq!(decoded.action.action, "subscribe");
    assert!(matches!(decoded.payload, PayloadFrame::Json(_)));
}

// ---------------------------------------------------------------------------------------
// network client table
// ---------------------------------------------------------------------------------------

#[test]
fn a_client_table_is_parsed_ordered_and_bounded() {
    let body = json!({
        "meta": { "rc": "ok" },
        "data": [
            { "mac": "FF:EE:DD:CC:BB:AA", "hostname": "phone", "is_wired": false, "essid": "lan" },
            { "mac": "aa:bb:cc:dd:ee:ff", "name": "laptop", "is_wired": true, "ip": "192.0.2.4" },
            { "mac": "aa:bb:cc:dd:ee:ff", "hostname": "duplicate" }
        ]
    });
    let table = parse_client_table(body.to_string().as_bytes()).expect("parses");
    assert_eq!(table.len(), 2, "duplicates collapse");
    assert_eq!(table.rows()[0].mac.to_canonical(), "aa:bb:cc:dd:ee:ff");
    assert!(table.contains(&MacAddress::parse("AA-BB-CC-DD-EE-FF").expect("mac")));
    assert_eq!(table.rows()[1].essid.as_deref(), Some("lan"));
}

#[test]
fn an_error_envelope_is_not_an_empty_site() {
    let body = json!({ "meta": { "rc": "error" }, "data": [] });
    assert_eq!(
        parse_client_table(body.to_string().as_bytes()),
        Err(NetworkError::ApiError)
    );
}

// ---------------------------------------------------------------------------------------
// protect documents
// ---------------------------------------------------------------------------------------

#[test]
fn a_bootstrap_and_its_updates_are_parsed() {
    let body = json!({
        "lastUpdateId": "cursor-1",
        "cameras": [
            {
                "id": "camera-1",
                "name": "Front Door",
                "state": 1,
                "isMotionDetected": false,
                "lastMotion": 1_700_000_000_000i64,
                "lastRing": 1_700_000_001_000i64,
                "smartDetectTypes": ["person"]
            }
        ]
    });
    let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
    assert_eq!(bootstrap.last_update_id.as_deref(), Some("cursor-1"));
    let camera = &bootstrap.cameras[0];
    assert_eq!(camera.fields.online, Some(true));
    assert_eq!(camera.fields.last_ring_ms, Some(1_700_000_001_000));

    let update = parse_camera_update(&json!({ "isMotionDetected": true })).expect("parses");
    assert_eq!(update.motion_detected, Some(true));
    assert_eq!(update.name, None);

    let item = parse_event_item(&json!({
        "id": "event-1",
        "type": "smartDetectZone",
        "camera": "camera-1",
        "start": 1_700_000_000_000i64,
        "score": 0.5,
        "smartDetectTypes": ["vehicle"]
    }))
    .expect("parses");
    assert_eq!(item.camera_id.as_deref(), Some("camera-1"));
    assert_eq!(item.score, Some(0.5));
}

// ---------------------------------------------------------------------------------------
// reducer
// ---------------------------------------------------------------------------------------

fn policy() -> UnifiPolicy {
    UnifiPolicy::new("/unifi")
        .with_tracked_client(MacAddress::parse("aa:bb:cc:dd:ee:ff").expect("mac"), "ada")
        .with_hysteresis(0, 1_000)
}

fn client_body(mac: &str) -> Vec<u8> {
    json!({ "meta": { "rc": "ok" }, "data": [{ "mac": mac, "is_wired": false }] })
        .to_string()
        .into_bytes()
}

#[test]
fn a_poll_plans_exactly_the_requests_the_policy_enables() {
    let state = UnifiState::new(&policy());
    let (next, effects) = reduce(&state, &policy(), UnifiInput::PollTick { at_ms: 1_000 });
    let requests: Vec<&UnifiEffect> = effects
        .iter()
        .filter(|effect| {
            matches!(
                effect,
                UnifiEffect::HttpGet { .. } | UnifiEffect::OpenUpdates { .. }
            )
        })
        .collect();
    assert_eq!(requests.len(), 2, "one client table and one bootstrap");
    let network = effects
        .iter()
        .find_map(|effect| match effect {
            UnifiEffect::HttpGet { request }
                if request.purpose == RequestPurpose::NetworkClients =>
            {
                Some(request.clone())
            }
            _ => None,
        })
        .expect("a client-table request");
    assert_eq!(network.path, "/proxy/network/api/s/default/stat/sta");
    assert!(network.query.is_empty());

    let legacy = UnifiPolicy::new("/unifi").with_legacy_network_api(true);
    let (_, effects) = reduce(
        &UnifiState::new(&legacy),
        &legacy,
        UnifiInput::PollTick { at_ms: 1_000 },
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        UnifiEffect::HttpGet { request } if request.path == "/api/s/default/stat/sta"
    )));

    let network_only = UnifiPolicy::new("/unifi").with_protect(false);
    let (_, effects) = reduce(
        &UnifiState::new(&network_only),
        &network_only,
        UnifiInput::PollTick { at_ms: 1_000 },
    );
    assert_eq!(
        effects
            .iter()
            .filter(|effect| matches!(effect, UnifiEffect::HttpGet { .. }))
            .count(),
        1
    );
    assert_eq!(next.people().len(), 1);
}

#[test]
fn presence_uses_join_and_leave_hysteresis() {
    let mut reducer = UnifiReducer::new(
        UnifiPolicy::new("/unifi")
            .with_tracked_client(MacAddress::parse("aa:bb:cc:dd:ee:ff").expect("mac"), "ada"),
    );
    // Default join window is 5s, so one sighting emits nothing.
    let first = reducer.reduce(UnifiInput::NetworkBody {
        body: client_body("aa:bb:cc:dd:ee:ff"),
        at_ms: 1_000,
    });
    assert!(!first.iter().any(is_presence_fact));
    reducer.reduce(UnifiInput::PollTick { at_ms: 5_999 });
    let confirmed = reducer.reduce(UnifiInput::NetworkBody {
        body: client_body("aa:bb:cc:dd:ee:ff"),
        at_ms: 6_000,
    });
    let state = confirmed
        .iter()
        .find_map(presence_state)
        .expect("a home fact");
    assert_eq!(state, "home");

    let tick = reducer.reduce(UnifiInput::PollTick { at_ms: 66_000 });
    assert!(!tick.iter().any(is_presence_fact));
    reducer.reduce(UnifiInput::NetworkFailure { at_ms: 66_001, kind: FailureKind::Timeout });
    let recovery = reducer.reduce(UnifiInput::NetworkBody {
        body: client_body("aa:bb:cc:dd:ee:ff"),
        at_ms: 67_000,
    });
    assert!(!recovery.iter().any(is_presence_fact));

    // The client disappears; the leave window is 60s by default.
    let early = reducer.reduce(UnifiInput::NetworkBody {
        body: client_body("11:22:33:44:55:66"),
        at_ms: 90_000,
    });
    assert!(!early.iter().any(is_presence_fact));
    let late = reducer.reduce(UnifiInput::NetworkBody {
        body: client_body("11:22:33:44:55:66"),
        at_ms: 130_000,
    });
    assert_eq!(
        late.iter().find_map(presence_state),
        Some("away".to_string())
    );
}

#[test]
fn absence_needs_a_table_and_protect_refusal_does_not_break_network() {
    let mut reducer = UnifiReducer::new(policy());
    let empty = |at_ms| UnifiInput::NetworkBody { at_ms, body: br#"{"data":[]}"#.to_vec() };
    assert!(!reducer.reduce(UnifiInput::PollTick { at_ms: 0 }).iter().any(is_presence_fact));
    assert_eq!(reducer.reduce(empty(1)).iter().find_map(presence_state).as_deref(), Some("away"));
    assert!(!reducer.reduce(empty(2)).iter().any(is_presence_fact));
    reducer.reduce(UnifiInput::ProtectFailure { at_ms: 3, kind: FailureKind::Unauthorized });
    assert_eq!(reducer.state().console_failures(), 0);
    let tick = reducer.reduce(UnifiInput::PollTick { at_ms: 4 });
    assert!(!tick.iter().any(|e| matches!(e, UnifiEffect::HttpGet { request } if request.purpose == RequestPurpose::ProtectBootstrap)));
    assert_eq!(reducer.reduce(UnifiInput::NetworkBody { at_ms: 5, body: client_body("aa:bb:cc:dd:ee:ff") }).iter().find_map(presence_state).as_deref(), Some("home"));
}

#[test]
fn integration_pages_only_publish_complete_tables_and_poll_camera_status() {
    let mut p = policy();
    p.integration_api = true;
    let mut r = UnifiReducer::new(p);
    let tick = r.reduce(UnifiInput::PollTick { at_ms: 0 });
    let requests = |effects: &[UnifiEffect]| effects.iter().filter_map(|e| match e {
        UnifiEffect::HttpGet { request } => Some(request.clone()),
        _ => None,
    }).collect::<Vec<_>>();
    let planned = requests(&tick);
    assert_eq!(planned[0].path, "/proxy/network/integration/v1/sites");
    assert_eq!(planned[1].path, "/proxy/protect/integration/v1/cameras");
    let page = |offset, total, row| UnifiInput::NetworkBody {
        at_ms: 1,
        body: json!({"offset":offset,"limit":1,"count":1,"totalCount":total,"data":[row]}).to_string().into_bytes(),
    };
    let id = "00000000-0000-0000-0000-000000000001";
    let sites = r.reduce(page(0, 2, json!({"id":id,"internalReference":"other"})));
    assert_eq!(requests(&sites)[0].query[0].1, "1");
    let clients = r.reduce(page(1, 2, json!({"id":id,"internalReference":"default"})));
    assert_eq!(requests(&clients)[0].path, format!("/proxy/network/integration/v1/sites/{id}/clients"));
    let first = r.reduce(page(0, 2, json!({"type":"VPN"})));
    assert!(!first.iter().any(is_presence_fact));
    assert_eq!(requests(&first)[0].query[0].1, "1");
    let last = r.reduce(page(1, 2, json!({"type":"WIRELESS","macAddress":"aa:bb:cc:dd:ee:ff"})));
    assert_eq!(last.iter().find_map(presence_state).as_deref(), Some("home"));
    let cameras = r.reduce(UnifiInput::ProtectBootstrapBody {
        at_ms: 2, body: br#"[{"id":"camera-1","name":null,"state":"DISCONNECTED"}]"#.to_vec(),
    });
    assert!(cameras.iter().any(|e| matches!(e, UnifiEffect::EmitFact { fact: UnifiFact::CameraStatus(s), .. } if !s.online)));
    assert!(!cameras.iter().any(|e| matches!(e, UnifiEffect::OpenUpdates { .. })));
    assert_eq!(requests(&r.reduce(UnifiInput::PollTick { at_ms: 3 })).len(), 2);
    let malformed = r.reduce(page(1, 2, json!({"type":"VPN"})));
    assert!(!malformed.iter().any(is_presence_fact));
    assert_eq!(r.state().console_failures(), 1);
}

fn is_presence_fact(effect: &UnifiEffect) -> bool {
    matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::Presence(_),
            ..
        }
    )
}

fn presence_state(effect: &UnifiEffect) -> Option<String> {
    match effect {
        UnifiEffect::EmitFact {
            fact: UnifiFact::Presence(state),
            ..
        } => Some(state.state.clone()),
        _ => None,
    }
}

#[test]
fn availability_flips_only_after_consecutive_failures_and_recovers() {
    let mut reducer = UnifiReducer::new(policy());
    for _ in 0..2 {
        let effects = reducer.reduce(UnifiInput::NetworkFailure {
            at_ms: 1_000,
            kind: FailureKind::Unreachable,
        });
        assert!(!effects.iter().any(is_availability_fact));
    }
    let effects = reducer.reduce(UnifiInput::NetworkFailure {
        at_ms: 1_100,
        kind: FailureKind::Unreachable,
    });
    assert_eq!(reducer.state().console_available(), Some(false));
    assert!(effects.iter().any(is_availability_fact));

    let effects = reducer.reduce(UnifiInput::NetworkBody {
        body: client_body("aa:bb:cc:dd:ee:ff"),
        at_ms: 2_000,
    });
    assert_eq!(reducer.state().console_available(), Some(true));
    assert!(effects.iter().any(is_availability_fact));
}

fn is_availability_fact(effect: &UnifiEffect) -> bool {
    matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::Availability(_),
            ..
        }
    )
}

#[test]
fn a_camera_update_emits_motion_ring_and_status_and_never_replays_a_snapshot_ring() {
    let mut reducer = UnifiReducer::new(policy());
    let snapshot = reducer.reduce(UnifiInput::ProtectBootstrapBody {
        body: json!({
            "lastUpdateId": "cursor-1",
            "cameras": [{
                "id": "camera-1",
                "name": "Front Door",
                "state": 1,
                "lastRing": 1_600_000_000_000i64
            }]
        })
        .to_string()
        .into_bytes(),
        at_ms: 1_000,
    });
    assert!(
        !snapshot.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::DoorbellRing(_),
                ..
            }
        )),
        "a snapshot ring is history"
    );
    assert_eq!(
        reducer.state().path_for_camera("camera-1"),
        Some("/unifi/cameras/front-door")
    );

    let packet = encode_update_packet(
        &ActionFrame::new("update", "camera-1", "camera").with_new_update_id("cursor-2"),
        &PayloadFrame::Json(json!({
            "isMotionDetected": true,
            "lastRing": 1_700_000_000_000i64,
            "isSmartDetected": true
        })),
    )
    .expect("encodes");
    let effects = reducer.reduce(UnifiInput::ProtectPacket {
        bytes: packet.clone(),
        at_ms: 2_000,
    });
    assert!(effects.iter().any(|effect| matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::Motion(_),
            ..
        }
    )));
    assert!(effects.iter().any(|effect| matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::DoorbellRing(_),
            ..
        }
    )));
    assert!(effects.iter().any(|effect| matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::CameraStatus(_),
            ..
        }
    )));
    assert_eq!(reducer.state().last_update_id(), Some("cursor-2"));

    let repeat = reducer.reduce(UnifiInput::ProtectPacket {
        bytes: packet,
        at_ms: 2_100,
    });
    assert!(!repeat.iter().any(|effect| matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::DoorbellRing(_),
            ..
        }
    )));
}

#[test]
fn a_closing_socket_forces_a_fresh_bootstrap_before_reopening() {
    let mut reducer = UnifiReducer::new(policy());
    reducer.reduce(UnifiInput::ProtectBootstrapBody {
        body: json!({ "lastUpdateId": "cursor-1", "cameras": [] })
            .to_string()
            .into_bytes(),
        at_ms: 1_000,
    });
    reducer.reduce(UnifiInput::ProtectStreamState {
        at_ms: 1_100,
        open: true,
    });
    assert!(reducer.state().updates_open());

    reducer.reduce(UnifiInput::ProtectStreamState {
        at_ms: 2_000,
        open: false,
    });
    assert!(!reducer.state().bootstrap_seen());

    let effects = reducer.reduce(UnifiInput::PollTick { at_ms: 3_000 });
    assert!(effects.iter().any(|effect| matches!(
        effect,
        UnifiEffect::HttpGet { request } if request.purpose == RequestPurpose::ProtectBootstrap
    )));
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, UnifiEffect::OpenUpdates { .. })),
        "the socket is only opened from a fresh snapshot"
    );
}

#[test]
fn a_smart_detection_maps_only_the_modelled_classes_and_deduplicates() {
    let mut reducer = UnifiReducer::new(policy());
    let packet = encode_update_packet(
        &ActionFrame::new("add", "event-1", "event"),
        &PayloadFrame::Json(json!({
            "id": "event-1",
            "type": "smartDetectZone",
            "camera": "camera-1",
            "start": 1_700_000_000_000i64,
            "score": 0.75,
            "smartDetectTypes": ["person", "animal", "face", "licensePlate"]
        })),
    )
    .expect("encodes");
    let effects = reducer.reduce(UnifiInput::ProtectPacket {
        bytes: packet.clone(),
        at_ms: 2_000,
    });
    let kinds: Vec<String> = effects
        .iter()
        .filter_map(|effect| match effect {
            UnifiEffect::EmitFact {
                fact: UnifiFact::Detection(detection),
                ..
            } => Some(format!("{:?}", detection.kind)),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, vec!["Person".to_string(), "Pet".to_string()]);

    let repeat = reducer.reduce(UnifiInput::ProtectPacket {
        bytes: packet,
        at_ms: 2_100,
    });
    assert!(!repeat.iter().any(|effect| matches!(
        effect,
        UnifiEffect::EmitFact {
            fact: UnifiFact::Detection(_),
            ..
        }
    )));
}

#[test]
fn an_unscored_detection_reports_zero_rather_than_an_invented_score() {
    let mut reducer = UnifiReducer::new(policy());
    let packet = encode_update_packet(
        &ActionFrame::new("add", "event-2", "event"),
        &PayloadFrame::Json(json!({
            "id": "event-2",
            "type": "smartDetectZone",
            "camera": "camera-1",
            "start": 1_700_000_000_000i64,
            "smartDetectTypes": ["package"]
        })),
    )
    .expect("encodes");
    let effects = reducer.reduce(UnifiInput::ProtectPacket {
        bytes: packet,
        at_ms: 2_000,
    });
    let confidence = effects
        .iter()
        .find_map(|effect| match effect {
            UnifiEffect::EmitFact {
                fact: UnifiFact::Detection(detection),
                ..
            } => Some(detection.confidence),
            _ => None,
        })
        .expect("a detection");
    assert_eq!(confidence, 0.0);
}

#[test]
fn an_unknown_model_key_and_a_hostile_id_are_ignored() {
    let mut reducer = UnifiReducer::new(policy());
    for (action, id, model_key) in [
        ("update", "camera-1", "light"),
        ("remove", "camera-1", "camera"),
        ("update", "camera 1", "camera"),
    ] {
        let bytes = encode_update_packet(
            &ActionFrame::new(action, id, model_key),
            &PayloadFrame::Json(json!({ "isMotionDetected": true })),
        );
        match bytes {
            Ok(bytes) => {
                let effects = reducer.reduce(UnifiInput::ProtectPacket {
                    bytes,
                    at_ms: 1_000,
                });
                assert!(effects.is_empty(), "{action}/{model_key} must be ignored");
            }
            Err(err) => assert_eq!(err, PacketError::InvalidField),
        }
    }
    assert!(reducer.state().cameras().is_empty());
}

#[test]
fn a_policy_is_refused_before_anything_is_sent() {
    assert_eq!(
        UnifiPolicy::new("unifi").validate(),
        Err(PolicyError::InvalidPrefix)
    );
    assert_eq!(
        UnifiPolicy::new("/unifi").with_site("bad/site").validate(),
        Err(PolicyError::InvalidSite)
    );
    let mut too_many = UnifiPolicy::new("/unifi");
    for index in 0..(MAX_TRACKED_CLIENTS + 1) {
        too_many = too_many.with_tracked_client(
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, index as u8]),
            format!("person{index}"),
        );
    }
    assert_eq!(
        too_many.validate(),
        Err(PolicyError::InvalidTrackedClients {
            limit: MAX_TRACKED_CLIENTS
        })
    );
}

#[test]
fn request_paths_and_auth_headers_are_pure_data() {
    assert_eq!(
        network_clients_path("default", false).expect("path"),
        "/proxy/network/api/s/default/stat/sta"
    );
    assert_eq!(protect_bootstrap_path(), "/proxy/protect/api/bootstrap");
    assert_eq!(protect_updates_path(), "/proxy/protect/ws/updates");
    assert_eq!(auth_header_name(UnifiAuthKind::ApiKey), "X-API-Key");
    assert_eq!(auth_value_prefix(UnifiAuthKind::ApiKey), "");
    assert_eq!(auth_header_name(UnifiAuthKind::SessionCookie), "Cookie");
    assert_eq!(auth_value_prefix(UnifiAuthKind::SessionCookie), "TOKEN=");
    assert_eq!(auth_header_name(UnifiAuthKind::Bearer), "Authorization");
    assert_eq!(auth_value_prefix(UnifiAuthKind::Bearer), "Bearer ");
    assert!(is_valid_secret_handle("secret://adapters/unifi/api-key"));
    assert!(!is_valid_secret_handle("api-key"));
}

#[test]
fn a_ring_id_is_stable_for_the_same_press_and_distinct_across_presses() {
    let first = deterministic_uuid("camera-1", 1_700_000_000_000);
    assert_eq!(first, deterministic_uuid("camera-1", 1_700_000_000_000));
    assert_ne!(first, deterministic_uuid("camera-1", 1_700_000_000_001));
    assert_ne!(first, deterministic_uuid("camera-2", 1_700_000_000_000));
}

#[test]
fn the_thing_schemas_are_the_ones_the_owners_publish() {
    let names: Vec<String> = unifi_schema_names()
        .into_iter()
        .map(|name| name.as_str().to_string())
        .collect();
    assert_eq!(
        names,
        vec![
            presence().as_str().to_string(),
            motion().as_str().to_string(),
            detection().as_str().to_string(),
            doorbell_ring().as_str().to_string(),
            camera_status().as_str().to_string(),
            "availability@1".to_string(),
        ]
    );
    assert_eq!(unifi_schemas().len(), 6);
    assert_eq!(
        wrath_adapter_unifi::schemas::schema_name(UnifiSchema::CameraStatus),
        camera_status()
    );
}

#[test]
fn a_status_key_changes_only_when_something_changed() {
    let mut reducer = UnifiReducer::new(policy());
    reducer.reduce(UnifiInput::ProtectBootstrapBody {
        body: json!({ "lastUpdateId": "cursor", "cameras": [{ "id": "camera-1", "state": 1 }] })
            .to_string()
            .into_bytes(),
        at_ms: 1_000,
    });
    let track = reducer
        .state()
        .cameras()
        .get("camera-1")
        .expect("a camera track")
        .clone();
    let key = track.last_emitted.expect("a status was emitted");
    assert_eq!(
        key,
        CameraStatusKey {
            online: true,
            motion_detected: None,
            smart_detected: None,
            last_motion_ms: None,
            last_ring_ms: None
        }
    );

    let repeat = reducer.reduce(UnifiInput::ProtectPacket {
        bytes: encode_update_packet(
            &ActionFrame::new("update", "camera-1", "camera"),
            &PayloadFrame::Json(json!({ "state": 1 })),
        )
        .expect("encodes"),
        at_ms: 2_000,
    });
    assert!(
        !repeat.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::CameraStatus(_),
                ..
            }
        )),
        "an unchanged camera emits no second status"
    );
}
