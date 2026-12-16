#![cfg(feature = "host")]

//! Simulated end-to-end tests: a fake Sonos speaker, a real Wrath bus, a real adapter.
//!
//! Nothing here talks to a real household. A local HTTP server plays the part of a speaker — it
//! answers the SOAP actions the adapter plans, grants GENA subscriptions and records every call —
//! and the adapter is mounted on a real hardened [`TestHarness`] bus, so the tests exercise the
//! whole path: pure planning, HTTP, response parsing, reduction, thing mounting, grants and facts.
//!
//! What is asserted:
//!
//! - a startup poll turns into `media_player@1`, `speaker.group@1` and `sonos.status@1` facts;
//! - a `media_player@1` request becomes exactly the SOAP call the pure planner described;
//! - a `sonos.control@1` seek becomes a `Seek` action carrying the validated target;
//! - a GENA `NOTIFY` pushed to the callback listener updates the bus, and an unknown subscription
//!   or a malformed body is refused with the status UPnP defines;
//! - a `media.announce@1` request snapshots, plays at the chime volume, holds, and restores the
//!   previous URI, volume, mute and transport state — in that order.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use serde_json::Value;
use wrath_adapter_sdk::names;
use wrath_adapter_sdk::testing::TestHarness;
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, Event, PrincipalId, SchemaName, SchemaPattern,
};
use wrath_adapter_sonos::host::{
    announce_schema_name, build_sonos_adapter, control_schema_name, group_schema_name,
    media_player_schema_name, status_schema_name, SonosConfig, SpeakerEndpoint, MIN_POLL_INTERVAL,
};
use wrath_adapter_sonos::soap::{AV_TRANSPORT_URN, RENDERING_CONTROL_URN, ZONE_GROUP_TOPOLOGY_URN};

const SPEAKER_ID: &str = "RINCON_TEST";
const OTHER_SPEAKER_ID: &str = "RINCON_OTHER";
const SPEAKER_PATH: &str = "/sonos/speakers/RINCON_TEST";
const SUBSCRIPTION_ID: &str = "uuid:RINCON-TEST-SUBSCRIPTION";
const TRACK_URI: &str = "x-file-cifs://nas/music/example.flac";

/// DIDL-Lite metadata, escaped once so it can sit inside a SOAP text node.
const TRACK_METADATA: &str =
    "&lt;DIDL-Lite&gt;&lt;item&gt;&lt;dc:title&gt;Example Track&lt;/dc:title&gt;\
     &lt;upnp:artist&gt;Example Artist&lt;/upnp:artist&gt;&lt;/item&gt;&lt;/DIDL-Lite&gt;";

/// One household's zone groups, escaped once for a SOAP text node.
const ZONE_GROUPS: &str = "&lt;ZoneGroupState&gt;&lt;ZoneGroups&gt;\
     &lt;ZoneGroup Coordinator=\"RINCON_TEST\" ID=\"RINCON_TEST:0\"&gt;\
     &lt;ZoneGroupMember UUID=\"RINCON_TEST\" ZoneName=\"Kitchen\"/&gt;\
     &lt;ZoneGroupMember UUID=\"RINCON_OTHER\" ZoneName=\"Study\"/&gt;\
     &lt;/ZoneGroup&gt;&lt;/ZoneGroups&gt;&lt;/ZoneGroupState&gt;";

/// One call the fake speaker received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    path: String,
    action: String,
    body: String,
}

/// A fake Sonos speaker: enough state to answer a poll, and a log of everything it was asked.
struct FakeSpeaker {
    calls: Mutex<Vec<RecordedCall>>,
    volume: Mutex<u8>,
    muted: Mutex<bool>,
    transport: Mutex<String>,
    subscriptions: tokio::sync::watch::Sender<Vec<HeaderMap>>,
    expired: AtomicBool,
    hold: Hold,
}

impl FakeSpeaker {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            volume: Mutex::new(25),
            muted: Mutex::new(false),
            transport: Mutex::new("PLAYING".to_owned()),
            subscriptions: tokio::sync::watch::Sender::new(Vec::new()),
            expired: AtomicBool::new(false),
            hold: Hold::new(),
        }
    }

    fn record(&self, call: RecordedCall) {
        self.calls.lock().expect("call log").push(call);
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("call log").clone()
    }

    fn actions(&self) -> Vec<String> {
        self.calls().into_iter().map(|call| call.action).collect()
    }

    /// The reply body for one action.
    fn reply(&self, action: &str, body: &str) -> String {
        let urn = if body.contains("RenderingControl") {
            RENDERING_CONTROL_URN
        } else if body.contains("ZoneGroupTopology") {
            ZONE_GROUP_TOPOLOGY_URN
        } else {
            AV_TRANSPORT_URN
        };

        let inner = match action {
            "GetTransportInfo" => format!(
                "<CurrentTransportState>{}</CurrentTransportState>\
                 <CurrentTransportStatus>OK</CurrentTransportStatus><CurrentSpeed>1</CurrentSpeed>",
                self.transport.lock().expect("transport")
            ),
            "GetPositionInfo" => format!(
                "<Track>1</Track><TrackDuration>0:03:21</TrackDuration><RelTime>0:00:07</RelTime>\
                 <TrackURI>{TRACK_URI}</TrackURI><TrackMetaData>{TRACK_METADATA}</TrackMetaData>\
                 <AVTransportURIMetaData></AVTransportURIMetaData>"
            ),
            "GetVolume" => format!(
                "<CurrentVolume>{}</CurrentVolume>",
                self.volume.lock().expect("volume")
            ),
            "SetVolume" => {
                if let Some(raw) = element_text(body, "DesiredVolume") {
                    *self.volume.lock().expect("volume") = raw.parse().unwrap_or(0);
                }
                String::new()
            }
            "GetMute" => format!(
                "<CurrentMute>{}</CurrentMute>",
                if *self.muted.lock().expect("muted") {
                    "1"
                } else {
                    "0"
                }
            ),
            "SetMute" => {
                if let Some(raw) = element_text(body, "DesiredMute") {
                    *self.muted.lock().expect("muted") = raw.trim() == "1";
                }
                String::new()
            }
            "GetZoneGroupState" => format!("<ZoneGroupState>{ZONE_GROUPS}</ZoneGroupState>"),
            _ => String::new(),
        };

        format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
             <s:Body><u:{action}Response xmlns:u=\"{urn}\">{inner}</u:{action}Response></s:Body></s:Envelope>"
        )
    }
}

/// Reads the text of one element out of a request body.
fn element_text(body: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].to_owned())
}

/// The action name out of a `SOAPACTION` header.
fn soap_action(headers: &HeaderMap) -> String {
    headers
        .get("SOAPACTION")
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .trim_matches('"')
                .rsplit('#')
                .next()
                .unwrap_or_default()
                .to_owned()
        })
        .unwrap_or_default()
}

/// Answers one control action and records it.
async fn control(
    State(speaker): State<Arc<FakeSpeaker>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let action = soap_action(&headers);
    let body = String::from_utf8_lossy(&body).to_string();
    speaker.record(RecordedCall {
        path: uri.path().to_owned(),
        action: action.clone(),
        body: body.clone(),
    });
    // The reply is worked out when the call arrives, so a held reply describes the speaker at
    // that moment.
    let reply = speaker.reply(&action, &body);
    let kind = (action == "GetZoneGroupState").then_some(HoldTarget::PollReply);
    if speaker.hold.gate(kind).await {
        speaker.hold.written();
    }
    (StatusCode::OK, reply)
}

/// Grants or releases a GENA subscription.
async fn event_endpoint(
    State(speaker): State<Arc<FakeSpeaker>>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    match method.as_str() {
        "SUBSCRIBE" => {
            let (sid, timeout) = match uri.path() {
                "/MediaRenderer/AVTransport/Event" => {
                    let expired = speaker.expired.load(Ordering::SeqCst);
                    if expired && headers.get("SID").is_some() {
                        speaker.subscriptions.send_modify(|log| log.push(headers));
                        return StatusCode::PRECONDITION_FAILED.into_response();
                    }
                    let sid = if expired {
                        "uuid:replacement"
                    } else {
                        SUBSCRIPTION_ID
                    };
                    let timeout = if headers.contains_key("SID") { 20 } else { 60 };
                    (sid, timeout)
                }
                "/MediaRenderer/RenderingControl/Event" => ("uuid:render", 1800),
                _ => ("uuid:topology", 1800),
            };
            speaker.subscriptions.send_modify(|log| log.push(headers));
            Response::builder()
                .status(StatusCode::OK)
                .header("SID", sid)
                .header("TIMEOUT", format!("Second-{timeout}"))
                .body(Body::empty())
                .expect("response builds")
                .into_response()
        }
        "UNSUBSCRIBE" => Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .expect("response builds")
            .into_response(),
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Body::empty())
            .expect("response builds")
            .into_response(),
    }
}

fn speaker_router(speaker: Arc<FakeSpeaker>) -> Router {
    Router::new()
        .route("/MediaRenderer/AVTransport/Control", any(control))
        .route("/MediaRenderer/RenderingControl/Control", any(control))
        .route("/ZoneGroupTopology/Control", any(control))
        .route("/MediaRenderer/AVTransport/Event", any(event_endpoint))
        .route("/MediaRenderer/RenderingControl/Event", any(event_endpoint))
        .route("/ZoneGroupTopology/Event", any(event_endpoint))
        .with_state(speaker)
}

/// Boots the fake speaker and returns it with its address.
async fn start_fake_speaker() -> (Arc<FakeSpeaker>, SocketAddr) {
    let speaker = Arc::new(FakeSpeaker::new());
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake speaker binds");
    let addr = listener.local_addr().expect("fake speaker address");
    let app = speaker_router(Arc::clone(&speaker));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (speaker, addr)
}

/// Boots the adapter against the fake speaker on a real bus.
async fn start_adapter(
    speaker_addr: SocketAddr,
) -> (TestHarness, Arc<wrath_adapter_sonos::host::SonosAdapter>) {
    // The bus must exist before the adapter's manifest is stamped, so registering the Critical
    // `media.announce@1` schema is never mistaken for a newly mounted thing.
    let harness = TestHarness::new();

    let config = SonosConfig::new([
        SpeakerEndpoint::new(SPEAKER_ID, "127.0.0.1").with_port(speaker_addr.port())
    ])
    .expect("configuration is valid")
    .with_callback(SocketAddr::from(([127, 0, 0, 1], 0)), "127.0.0.1")
    .with_events(true)
    .with_poll_interval(Duration::from_secs(60))
    .with_request_timeout(Duration::from_secs(2))
    .with_egress_cidrs(["127.0.0.0/8"]);

    let adapter = Arc::new(build_sonos_adapter(config).expect("adapter builds"));
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("adapter mounts");
    tokio::time::timeout(Duration::from_secs(10), adapter.wait_ready())
        .await
        .expect("adapter becomes ready")
        .expect("startup succeeds");

    (harness, adapter)
}

/// Pushes one raw `NOTIFY` at the callback listener and returns the response status.
async fn push_notify(addr: SocketAddr, sid: &str, body: &str) -> u16 {
    push_notify_seq(addr, sid, 1, body).await
}

/// Pushes one raw `NOTIFY` carrying sequence number `seq`.
async fn push_notify_seq(addr: SocketAddr, sid: &str, seq: u32, body: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.expect("callback accepts");
    let request = format!(
        "NOTIFY /gena HTTP/1.1\r\nHOST: {addr}\r\nNT: upnp:event\r\nNTS: upnp:propchange\r\n\
         SID: {sid}\r\nSEQ: {seq}\r\nCONTENT-TYPE: text/xml; charset=\"utf-8\"\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("notify is written");

    let mut response = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut chunk = [0u8; 512];
        loop {
            let read = stream.read(&mut chunk).await.expect("notify reply reads");
            if read == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..read]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
    });
    read.await.expect("notify reply arrives");

    String::from_utf8_lossy(&response)
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0)
}

/// A `LastChange` notification body.
fn last_change(variables: &[(&str, &str)]) -> String {
    let inner: String = variables
        .iter()
        .map(|(name, value)| format!("<{name} val=\"{value}\"/>"))
        .collect();
    let event = format!("<Event><InstanceID val=\"0\">{inner}</InstanceID></Event>");
    let escaped = event
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<e:propertyset xmlns:e=\"urn:schemas-upnp-org:event-1-0\"><e:property>\
         <LastChange>{escaped}</LastChange></e:property></e:propertyset>"
    )
}

/// Awaits facts on one path and schema until one satisfies `accept`.
///
/// A single poll round publishes several facts for one thing — the transport state first, then
/// the position, then the volume — so a test that wants the settled picture has to look past the
/// earlier ones.
async fn await_fact_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    mut accept: F,
) -> Event
where
    F: FnMut(&Value) -> bool,
{
    for _ in 0..32 {
        let fact = harness
            .next_fact_matching(path, schema.clone(), Duration::from_secs(5))
            .await
            .expect("a fact arrives");
        if accept(&fact.payload) {
            return fact;
        }
    }
    panic!("no fact on {path} satisfied the predicate");
}

#[tokio::test]
async fn a_startup_poll_becomes_player_group_and_status_facts() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, _adapter) = start_adapter(addr).await;

    // The startup poll asked for exactly what a snapshot needs, plus the topology.
    let actions = speaker.actions();
    for expected in [
        "GetTransportInfo",
        "GetPositionInfo",
        "GetVolume",
        "GetMute",
        "GetZoneGroupState",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "the startup poll must call {expected}: {actions:?}"
        );
    }

    let player = await_fact_where(
        &harness,
        SPEAKER_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload.get("volume").is_some(),
    )
    .await;
    assert_eq!(player.payload["state"], "playing");
    assert_eq!(player.payload["volume"], 0.25);
    assert_eq!(player.payload["muted"], false);
    assert_eq!(player.payload["title"], "Example Track");
    assert_eq!(player.payload["artist"], "Example Artist");
    assert_eq!(player.payload["source"], "x-file-cifs");

    let group = harness
        .next_fact_matching(
            "/sonos/groups/RINCON_TEST",
            group_schema_name().expect("schema name"),
            Duration::from_secs(5),
        )
        .await
        .expect("a speaker.group@1 fact arrives");
    assert_eq!(group.payload["coordinator"], SPEAKER_ID);
    assert_eq!(group.payload["member_count"], 2);
    assert_eq!(group.payload["multi_room"], true);

    let status = await_fact_where(
        &harness,
        "/sonos/status",
        status_schema_name().expect("schema name"),
        |payload| payload["groups"] == 1 && payload["last_poll_ok"] == true,
    )
    .await;
    assert_eq!(
        status.payload["speakers"], 2,
        "the grouped speaker is tracked too"
    );
    assert_eq!(status.payload["groups"], 1);
    assert_eq!(status.payload["degraded"], false);
    assert_eq!(status.payload["last_poll_ok"], true);

    // A grouped member this adapter never polled still becomes a thing, with the room the
    // household gave it.
    let other = harness
        .next_fact_matching(
            "/sonos/speakers/RINCON_OTHER",
            media_player_schema_name().expect("schema name"),
            Duration::from_secs(5),
        )
        .await
        .expect("the grouped speaker publishes too");
    assert_eq!(other.payload["state"], "idle");

    for (thing, name) in [
        (&player, "Kitchen"),
        (&other, "Study"),
        (&group, "Kitchen, Study (group)"),
    ] {
        let fact = harness
            .bus()
            .retained_event(thing.thing_id, &names::name())
            .expect("a retained name on the same thing");
        assert_eq!(fact.path, thing.path);
        assert_eq!(fact.payload, names::name_payload(name));
        assert!(fact.provenance().tainted_by_external);
    }
}

#[tokio::test]
async fn a_media_request_becomes_the_planned_soap_call() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, _adapter) = start_adapter(addr).await;
    let before = speaker.calls().len();

    let response = harness
        .request(
            SPEAKER_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "set_volume", "volume": 0.5 }),
        )
        .await
        .expect("the request is answered");

    assert_eq!(response.payload["ok"], true);
    assert_eq!(response.payload["speaker"], SPEAKER_ID);

    let calls = speaker.calls();
    let new_calls = &calls[before..];
    assert_eq!(new_calls.len(), 1, "{new_calls:?}");
    assert_eq!(new_calls[0].action, "SetVolume");
    assert!(
        new_calls[0]
            .body
            .contains("<DesiredVolume>50</DesiredVolume>"),
        "{:?}",
        new_calls[0].body
    );
    assert_eq!(new_calls[0].path, "/MediaRenderer/RenderingControl/Control");
    assert_eq!(*speaker.volume.lock().expect("volume"), 50);

    // A command this adapter cannot express is refused without touching the speaker.
    let refused = harness
        .request(
            SPEAKER_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "select_source", "source": "hdmi-1" }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(speaker.calls().len(), before + 1, "nothing was actuated");
}

#[tokio::test]
async fn a_control_request_seeks_and_groups() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, _adapter) = start_adapter(addr).await;
    let before = speaker.calls().len();

    let response = harness
        .request(
            SPEAKER_PATH,
            control_schema_name().expect("schema name"),
            json!({ "action": "seek", "position": "0:01:30" }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true);

    let calls = speaker.calls();
    let seek = &calls[before];
    assert_eq!(seek.action, "Seek");
    assert!(
        seek.body.contains("<Unit>REL_TIME</Unit>"),
        "{:?}",
        seek.body
    );
    assert!(
        seek.body.contains("<Target>0:01:30</Target>"),
        "{:?}",
        seek.body
    );

    let response = harness
        .request(
            SPEAKER_PATH,
            control_schema_name().expect("schema name"),
            json!({ "action": "join_group", "coordinator": OTHER_SPEAKER_ID }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true);

    let calls = speaker.calls();
    let join = calls.last().expect("a call was recorded");
    assert_eq!(join.action, "SetAVTransportURI");
    assert!(
        join.body
            .contains("<CurrentURI>x-rincon:RINCON_OTHER</CurrentURI>"),
        "{:?}",
        join.body
    );

    // A malformed seek target never reaches the speaker.
    let refused = harness
        .request(
            SPEAKER_PATH,
            control_schema_name().expect("schema name"),
            json!({ "action": "seek", "position": "1:2:3" }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
}

#[tokio::test]
async fn transient_gena_leases_renew_at_half_each_granted_timeout() {
    let (speaker, addr) = start_fake_speaker().await;
    let (_harness, adapter) = start_adapter(addr).await;
    let mut log = speaker.subscriptions.subscribe();
    // Advance the lease clock explicitly, resuming real time for loopback I/O.
    for (half, expected) in [(30, 4), (10, 5)] {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(half - 1)).await;
        tokio::task::yield_now().await;
        assert_eq!(log.borrow().len(), expected - 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        let requests = tokio::time::timeout(
            Duration::from_secs(1),
            log.wait_for(|log| log.len() >= expected),
        )
        .await
        .expect("renewal at half the granted timeout")
        .unwrap();
        let renewal = &requests[expected - 1];
        assert_eq!(renewal["SID"], SUBSCRIPTION_ID);
        assert!(renewal.contains_key("TIMEOUT"));
        assert!(!renewal.contains_key("CALLBACK") && !renewal.contains_key("NT"));
        drop(requests);
        // Wait for the response to reach the adapter before advancing its clock again.
        let callback = adapter.callback_addr().unwrap();
        assert_eq!(
            push_notify(callback, SUBSCRIPTION_ID, &last_change(&[("Volume", "33")])).await,
            200
        );
    }
}

#[tokio::test]
async fn transient_gena_412_replaces_the_sid_without_counting_it_twice() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, adapter) = start_adapter(addr).await;
    let callback = adapter.callback_addr().unwrap();
    let mut log = speaker.subscriptions.subscribe();
    harness.drain_events();
    speaker.expired.store(true, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
    {
        let requests =
            tokio::time::timeout(Duration::from_secs(1), log.wait_for(|log| log.len() >= 5))
                .await
                .expect("a fresh subscription follows 412")
                .unwrap();
        assert_eq!(requests[3]["SID"], SUBSCRIPTION_ID);
        assert!(!requests[4].contains_key("SID"));
        assert!(requests[4].contains_key("CALLBACK"));
        assert_eq!(requests[4]["NT"], "upnp:event");
    }
    // The replacement must be installed before it can receive its first event.
    let status = await_fact_where(
        &harness,
        "/sonos/status",
        status_schema_name().unwrap(),
        |payload| payload["subscriptions"] == 3,
    )
    .await;
    let body = last_change(&[("Volume", "45")]);
    assert_eq!(push_notify(callback, SUBSCRIPTION_ID, &body).await, 412);
    assert_eq!(push_notify(callback, "uuid:replacement", &body).await, 200);
    let latest = harness
        .bus()
        .retained_event(status.thing_id, &status.schema)
        .unwrap();
    assert_eq!(latest.payload["subscriptions"], 3);
}

#[tokio::test]
async fn a_gena_notification_updates_the_bus_and_bad_notifications_are_refused() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, adapter) = start_adapter(addr).await;
    let callback = adapter
        .callback_addr()
        .expect("the callback listener is bound");

    // The adapter subscribed to all three event services and advertised a local callback.
    let subscriptions = speaker.subscriptions.borrow().clone();
    assert_eq!(subscriptions.len(), 3, "{subscriptions:?}");
    for headers in &subscriptions {
        let callback_header = headers["CALLBACK"].to_str().unwrap();
        assert!(
            callback_header.starts_with("<http://127.0.0.1:")
                && callback_header.ends_with("/gena>"),
            "{callback_header}"
        );
    }

    harness.drain_events();
    let status = push_notify(
        callback,
        SUBSCRIPTION_ID,
        &last_change(&[
            ("TransportState", "PAUSED_PLAYBACK"),
            ("Volume", "70"),
            ("Mute", "1"),
        ]),
    )
    .await;
    assert_eq!(status, 200, "a well-formed notification is accepted");

    let fact = harness
        .next_fact_matching(
            SPEAKER_PATH,
            media_player_schema_name().expect("schema name"),
            Duration::from_secs(5),
        )
        .await
        .expect("the notification becomes a fact");
    assert_eq!(fact.payload["state"], "paused");
    assert_eq!(fact.payload["volume"], 0.7);
    assert_eq!(fact.payload["muted"], true);

    // An unknown subscription is refused with the status UPnP defines.
    let unknown = push_notify(
        callback,
        "uuid:someone-elses",
        &last_change(&[("Volume", "5")]),
    )
    .await;
    assert_eq!(unknown, 412);

    // So is a body that is not a property set.
    let malformed = push_notify(callback, SUBSCRIPTION_ID, "not xml at all").await;
    assert_eq!(malformed, 400);

    // And so are headers that are not a UPnP event notification.
    let bad_headers =
        push_notify_raw(callback, SUBSCRIPTION_ID, "NT: upnp:other\r\n", "<a/>").await;
    assert_eq!(bad_headers, 400);
}

/// Pushes a `NOTIFY` with a caller-chosen extra header line.
async fn push_notify_raw(addr: SocketAddr, sid: &str, extra: &str, body: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.expect("callback accepts");
    let request = format!(
        "NOTIFY /gena HTTP/1.1\r\nHOST: {addr}\r\n{extra}NTS: upnp:propchange\r\n\
         SID: {sid}\r\nSEQ: 2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("notify is written");

    let mut response = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut chunk = [0u8; 512];
        loop {
            let read = stream.read(&mut chunk).await.expect("notify reply reads");
            if read == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..read]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
    });
    read.await.expect("notify reply arrives");

    String::from_utf8_lossy(&response)
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn an_announcement_snapshots_plays_holds_and_restores() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, adapter) = start_adapter(addr).await;
    let principal = adapter.manifest().principal.clone();
    let announce = announce_schema_name().expect("schema name");

    // `media.announce@1` is Critical, so the thing has to be pinned before anything can happen
    // to it: an unpinned path-glob Allow on a Critical thing is downgraded to `Ask`.
    harness
        .pin_adapter_critical_thing(&principal, SPEAKER_PATH, announce.clone())
        .expect("the adapter is pinned");
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            SPEAKER_PATH,
            SchemaPattern::Exact(announce.clone()),
        )
        .expect("the requester is pinned");
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Approve,
            SPEAKER_PATH,
            SchemaPattern::Exact(announce.clone()),
        )
        .expect("the approver is pinned");

    // Move the speaker somewhere recognisable first, so the restore is observable.
    let callback = adapter.callback_addr().expect("callback bound");
    assert_eq!(
        push_notify(
            callback,
            SUBSCRIPTION_ID,
            &last_change(&[("TransportState", "PAUSED_PLAYBACK"), ("Volume", "70")]),
        )
        .await,
        200
    );
    harness.drain_events();

    let before = speaker.calls().len();
    let response = harness
        .request_as(
            &PrincipalId::root(),
            SPEAKER_PATH,
            announce.clone(),
            json!({
                "action": "announce",
                "uri": "http://127.0.0.1:9/announce.wav",
                "kind": "doorbell",
                "volume": 80,
                "duration_ms": 500
            }),
            15_000,
        )
        .await
        .expect("the announcement is answered");

    assert_eq!(response.payload["ok"], true, "{:?}", response.payload);
    assert_eq!(response.payload["kind"], "doorbell");
    assert_eq!(response.payload["volume"], 80);
    assert_eq!(response.payload["restored"], true);

    let calls = speaker.calls();
    let performed = &calls[before..];
    let actions: Vec<&str> = performed.iter().map(|call| call.action.as_str()).collect();
    assert_eq!(
        actions,
        vec![
            "SetVolume",
            "SetMute",
            "SetAVTransportURI",
            "Play",
            "SetAVTransportURI",
            "SetVolume",
            "SetMute",
            "Pause",
        ],
        "the announcement plays, then restores, in the planned order"
    );
    assert!(
        performed[0]
            .body
            .contains("<DesiredVolume>80</DesiredVolume>"),
        "the chime volume is applied first"
    );
    assert!(
        performed[2]
            .body
            .contains("<CurrentURI>http://127.0.0.1:9/announce.wav</CurrentURI>"),
        "the announcement URI is played"
    );
    assert!(
        performed[4].body.contains(TRACK_URI),
        "the previous URI is restored: {:?}",
        performed[4].body
    );
    assert!(
        performed[5]
            .body
            .contains("<DesiredVolume>70</DesiredVolume>"),
        "the previous volume is restored"
    );

    // Both lifecycle facts reached the bus.
    let started = harness
        .next_fact_matching(SPEAKER_PATH, announce.clone(), Duration::from_secs(5))
        .await
        .expect("the started fact arrives");
    assert_eq!(started.payload["phase"], "started");
    assert_eq!(started.payload["kind"], "doorbell");

    let finished = harness
        .next_fact_matching(SPEAKER_PATH, announce, Duration::from_secs(5))
        .await
        .expect("the finished fact arrives");
    assert_eq!(finished.payload["phase"], "finished");
    assert_eq!(finished.payload["restored"], true);
}

#[tokio::test]
async fn an_announcement_uri_outside_the_local_network_is_refused() {
    let (_speaker, addr) = start_fake_speaker().await;
    let (harness, adapter) = start_adapter(addr).await;
    let principal = adapter.manifest().principal.clone();
    let announce = announce_schema_name().expect("schema name");

    harness
        .pin_adapter_critical_thing(&principal, SPEAKER_PATH, announce.clone())
        .expect("the adapter is pinned");
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            SPEAKER_PATH,
            SchemaPattern::Exact(announce.clone()),
        )
        .expect("the requester is pinned");
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Approve,
            SPEAKER_PATH,
            SchemaPattern::Exact(announce),
        )
        .expect("the approver is pinned");

    let before = _speaker.calls().len();
    let refused = harness
        .request_as(
            &PrincipalId::root(),
            SPEAKER_PATH,
            announce_schema_name().expect("schema name"),
            json!({
                "action": "announce",
                "uri": "http://169.254.169.254/latest/meta-data",
                "duration_ms": 500
            }),
            10_000,
        )
        .await
        .expect("the request is answered with an error");

    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(
        _speaker.calls().len(),
        before,
        "a refused announcement must not actuate anything"
    );
}

// ---------------------------------------------------------------------------------------------
// An older answer never overwrites a newer one.
//
// A Sonos command is answered with an empty acknowledgement; what the speaker then is arrives as
// its GENA event. That event is the confirmation a late poll answer, or an older event, must
// never overwrite.
// ---------------------------------------------------------------------------------------------

/// Which reply the fake speaker holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the last call of the next poll round (the zone group state).
    PollReply,
}

/// Where the fake speaker is in holding back one reply.
///
/// This is how a test forces an answer to reach the integration only after a later command was
/// confirmed: the speaker works out its reply when the held request arrives (so it describes
/// the speaker at that moment), keeps it, and writes it when the test calls
/// [`Hold::release`]. Ordering is decided by the speaker and the test, never by a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldStage {
    /// Every request is answered at once.
    Idle,
    /// The next request of the target kind will be answered late.
    Armed(HoldTarget),
    /// A reply is held back.
    Holding,
    /// The held reply was written.
    Released,
}

struct Hold {
    stage: tokio::sync::watch::Sender<HoldStage>,
    release: tokio::sync::Notify,
    /// Requests received so far, and that count when the held reply was written.
    requests: tokio::sync::watch::Sender<(usize, usize)>,
}

impl Hold {
    fn new() -> Self {
        Self {
            stage: tokio::sync::watch::channel(HoldStage::Idle).0,
            release: tokio::sync::Notify::new(),
            requests: tokio::sync::watch::channel((0, 0)).0,
        }
    }

    /// Makes the speaker hold back the reply to the next request of `target`.
    fn arm(&self, target: HoldTarget) {
        self.stage.send_replace(HoldStage::Armed(target));
    }

    /// Writes the held reply now.
    fn release(&self) {
        self.release.notify_one();
    }

    /// Called by the speaker for every request, with the kind of reply it is about to write.
    /// Returns once the reply may be written; `true` means it was held.
    async fn gate(&self, kind: Option<HoldTarget>) -> bool {
        self.requests.send_modify(|(seen, _)| *seen += 1);
        let held = match kind {
            Some(kind) => self.stage.send_if_modified(|stage| {
                let armed = *stage == HoldStage::Armed(kind);
                if armed {
                    *stage = HoldStage::Holding;
                }
                armed
            }),
            None => false,
        };
        if held {
            self.release.notified().await;
        }
        held
    }

    /// Called by the speaker once a held reply is on its way.
    fn written(&self) {
        self.requests
            .send_modify(|(seen, at_release)| *at_release = *seen);
        self.stage.send_replace(HoldStage::Released);
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage.subscribe();
        tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake speaker never reached {stage:?}"))
            .expect("the fake speaker is running");
    }

    /// Waits, bounded, until the speaker receives a request sent after the held reply was
    /// written. The integration finishes a poll round, folding its replies, before it starts the
    /// next one, so by then the held reply has been handled.
    async fn handled(&self) {
        let mut rx = self.requests.subscribe();
        tokio::time::timeout(
            Duration::from_secs(15),
            rx.wait_for(|(seen, at_release)| seen > at_release),
        )
        .await
        .expect("the integration sends another request after the held reply")
        .expect("the fake speaker is running");
    }
}

/// Every volume still queued for the speaker, oldest first.
async fn queued_volumes(harness: &TestHarness) -> Vec<Value> {
    let mut volumes = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(
            SPEAKER_PATH,
            media_player_schema_name().expect("schema name"),
            Duration::ZERO,
        )
        .await
    {
        volumes.push(fact.payload["volume"].clone());
    }
    volumes
}

/// Boots the adapter with events on and the given poll interval, and waits for the start-up
/// volume.
async fn start_polling(
    speaker_addr: SocketAddr,
    poll_interval: Duration,
) -> (TestHarness, Arc<wrath_adapter_sonos::host::SonosAdapter>) {
    let harness = TestHarness::new();
    let config = SonosConfig::new([
        SpeakerEndpoint::new(SPEAKER_ID, "127.0.0.1").with_port(speaker_addr.port())
    ])
    .expect("configuration is valid")
    .with_callback(SocketAddr::from(([127, 0, 0, 1], 0)), "127.0.0.1")
    .with_events(true)
    .with_poll_interval(poll_interval)
    .with_request_timeout(Duration::from_secs(2))
    .with_egress_cidrs(["127.0.0.0/8"]);
    let adapter = Arc::new(build_sonos_adapter(config).expect("adapter builds"));
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("adapter mounts");
    tokio::time::timeout(Duration::from_secs(10), adapter.wait_ready())
        .await
        .expect("adapter becomes ready")
        .expect("startup succeeds");
    let _ = await_fact_where(
        &harness,
        SPEAKER_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload["volume"] == 0.25,
    )
    .await;
    (harness, adapter)
}

/// A poll round reads the volume (25) before a command sets it to 60, and the round finishes only
/// after the speaker's event confirmed 60. The round describes the speaker before the command;
/// publishing it would show the volume bouncing back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, adapter) = start_polling(addr, MIN_POLL_INTERVAL).await;
    let callback = adapter
        .callback_addr()
        .expect("the callback listener is bound");

    speaker.hold.arm(HoldTarget::PollReply);
    speaker.hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(
            SPEAKER_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "set_volume", "volume": 0.6 }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true, "{}", response.payload);
    let status = push_notify_seq(
        callback,
        SUBSCRIPTION_ID,
        1,
        &last_change(&[("Volume", "60")]),
    )
    .await;
    assert_eq!(status, 200);
    speaker.hold.release();
    speaker.hold.reached(HoldStage::Released).await;
    speaker.hold.handled().await;

    let volumes = queued_volumes(&harness).await;
    let confirmed = volumes
        .iter()
        .position(|volume| *volume == json!(0.6))
        .unwrap_or_else(|| panic!("the confirmation was published: {volumes:?}"));
    assert!(
        volumes[confirmed..]
            .iter()
            .all(|volume| *volume == json!(0.6)),
        "after the confirmed 0.6 the volume was published as {volumes:?}"
    );
    assert_eq!(*speaker.volume.lock().expect("volume"), 60);
}

/// Two volume commands, 20 then 60: the speaker confirms each with an event, numbered in order,
/// and the hub receives the newer event first and the older one last. The volume is 60;
/// publishing the older event last would show 20.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let (speaker, addr) = start_fake_speaker().await;
    let (harness, adapter) = start_polling(addr, Duration::from_secs(600)).await;
    let callback = adapter
        .callback_addr()
        .expect("the callback listener is bound");

    for volume in [0.2, 0.6] {
        let response = harness
            .request(
                SPEAKER_PATH,
                media_player_schema_name().expect("schema name"),
                json!({ "action": "set_volume", "volume": volume }),
            )
            .await
            .expect("the request is answered");
        assert_eq!(response.payload["ok"], true, "{}", response.payload);
    }
    let newer = push_notify_seq(
        callback,
        SUBSCRIPTION_ID,
        3,
        &last_change(&[("Volume", "60")]),
    )
    .await;
    let older = push_notify_seq(
        callback,
        SUBSCRIPTION_ID,
        2,
        &last_change(&[("Volume", "20")]),
    )
    .await;
    assert_eq!((newer, older), (200, 200), "both events are accepted");

    let volumes = queued_volumes(&harness).await;
    assert_eq!(
        volumes.last(),
        Some(&json!(0.6)),
        "the volume is 60, yet the volumes published were {volumes:?}"
    );
    assert_eq!(*speaker.volume.lock().expect("volume"), 60);
}
