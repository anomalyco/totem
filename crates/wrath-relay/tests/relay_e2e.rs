//! End-to-end proof tests for `wrath-relay`.
//!
//! Every test here drives the REAL components against each other:
//!
//! ```text
//!   remote client  ->  a deliberately HOSTILE relay  ->  home hub tunnel  ->  real wrath-server
//! ```
//!
//! The relay in most of these tests is not `wrath_relay::relay_server`. It is a hostile
//! stand-in written in [`common`] on purpose: it sits in the middle, records **every frame** it
//! forwards, and can be told to tamper with, replay, delete or misroute them. That is the only
//! way to prove the confidentiality claim, because a well-behaved relay proves nothing about a
//! malicious one. The last test wires the **real** relay server in, so the production
//! rendezvous path is proven too.
//!
//! Every session here uses the hardened flow: a hub that proves possession of its Ed25519
//! identity key, a hub-issued admission ticket bound to an enrolled device key, a Noise XK
//! handshake whose message 3 carries the device key encrypted, and a credential the hub
//! re-checks per request against the household directory and the `wrath-core` grant table.
//!
//! Everything binds `127.0.0.1:0`. Nothing here touches a LAN host or the network.

mod common;

use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;

use wrath_core::{Event, EventKind, GrantTarget, Origin, PathGlob, PrincipalId};
use wrath_protocol::{PathsResponse, RequestResponse, SubmitRequestBody};
use wrath_relay::client_tunnel::{ClientTunnel, RunningProxy, TunnelHttpRequest};
use wrath_relay::crypto::DeviceKeypair;
use wrath_relay::household::HouseholdRole;
use wrath_relay::hub_tunnel::{connect, EnrolledDeviceAuthenticator, GrantTableSessionGate};
use wrath_relay::invite::HouseholdInvite;
use wrath_relay::relay_server::{start_relay, RelayConfig};
use wrath_relay::wire::FRAME_MAGIC;

use common::{
    find, open_sse, p, principal, proxy_request, start_client, start_home, start_hostile_relay,
    start_hub, wait_for_closed, HostileMode, TestHome, TEST_TIMEOUT,
};

/// A household `Member` with an enrolled device, their bearer token, and a live tunnelled
/// session.
struct MemberSession {
    member: PrincipalId,
    token: String,
    tunnel: Arc<ClientTunnel>,
    proxy: RunningProxy,
}

/// Enrols a `Member`, issues their ticket and connects them through `relay_url`.
async fn connect_member(home: &TestHome, relay_url: &str) -> MemberSession {
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));
    let ticket = home
        .ticket_for(&device)
        .expect("the hub issues a ticket for an enrolled device");
    let (tunnel, proxy) = start_client(home, relay_url, device, ticket).await;
    MemberSession {
        member,
        token,
        tunnel,
        proxy,
    }
}

// ---------------------------------------------------------------------------------------
// 1. Real HTTP + SSE through the tunnel, no plaintext at the relay
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnelled_http_and_sse_run_while_the_relay_tap_sees_no_plaintext() {
    let home = start_home().await;
    let relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let session = connect_member(&home, &relay.relay_url()).await;
    let token = session.token.as_str();
    let tunnel = Arc::clone(&session.tunnel);
    let proxy_addr = session.proxy.addr;

    // --- GET /v1/paths: a real discovery call answered by the real server. ---
    let paths_reply = proxy_request(proxy_addr, "GET", "/v1/paths", Some(token), None).await;
    assert_eq!(paths_reply.status, 200, "GET /v1/paths: {}", paths_reply.body);
    // The proxy re-frames a tunnelled response as chunked and only writes the terminating
    // chunk on a clean end of stream, so a truncated body is detectable by the local client.
    assert!(
        paths_reply
            .head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "the proxy must frame a tunnelled response as chunked, got: {}",
        paths_reply.head
    );
    let paths: PathsResponse =
        serde_json::from_str(&paths_reply.body).expect("a PathsResponse body");
    let seen: Vec<String> = paths
        .paths
        .iter()
        .map(|record| record.primary_path.to_string())
        .collect();
    for expected in [
        "/zones/alpha/lock-1",
        "/zones/alpha/sensor-1",
        "/zones/beta/sensor-1",
    ] {
        assert!(
            seen.iter().any(|path| path == expected),
            "the member must see {expected} through the tunnel, saw {seen:?}"
        );
    }

    // --- POST /v1/requests: a real correlated request answered by a real backend. ---
    let request_body = serde_json::to_value(SubmitRequestBody {
        path: p("/zones/alpha/sensor-1"),
        schema: home.command.clone(),
        payload: json!({ "mode": "eco" }),
        deadline_ms: 5_000,
        caused_by: None,
    })
    .expect("serialise the request body");
    let request_reply = proxy_request(
        proxy_addr,
        "POST",
        "/v1/requests",
        Some(token),
        Some(&request_body),
    )
    .await;
    assert_eq!(
        request_reply.status, 200,
        "POST /v1/requests: {}",
        request_reply.body
    );
    let outcome: RequestResponse =
        serde_json::from_str(&request_reply.body).expect("a RequestResponse body");
    assert!(
        matches!(outcome.outcome.kind, EventKind::Response { .. }),
        "the tunneled request must reach a real responder"
    );
    assert_eq!(outcome.outcome.payload["applied"], "eco");

    // --- Live SSE: open the stream, then have the owning adapter publish an event. ---
    let mut sse = open_sse(
        proxy_addr,
        "/v1/events?path_glob=/zones/alpha/**&schema=reading@1",
        token,
    )
    .await;
    let connected = sse
        .read_until(b"event: control", TEST_TIMEOUT)
        .await
        .expect("the SSE control frame");
    assert!(
        connected.contains("connected"),
        "the SSE stream must announce itself: {connected}"
    );

    let marker = "sse-marker-7f3a91c4";
    home.bus
        .emit(Event::fact(
            home.sensor_alpha,
            p("/zones/alpha/sensor-1"),
            home.reading.clone(),
            json!({ "v": 42, "marker": marker }),
            home.owner.clone(),
            Origin::Adapter,
        ))
        .expect("the owning adapter publishes a live reading");

    let streamed = sse
        .read_until(marker.as_bytes(), TEST_TIMEOUT)
        .await
        .expect("the live event must arrive over the tunnelled SSE stream");
    assert!(
        streamed.contains("event: wrath"),
        "the live event must arrive as an SSE wrath frame: {streamed}"
    );

    // --- The confidentiality proof. ---
    let tapped = relay.all_bytes();
    let frames = relay.endpoint_frames();
    assert!(
        tapped.len() > 512,
        "the relay must actually have carried traffic, saw {} bytes",
        tapped.len()
    );
    assert!(
        frames.iter().any(|frame| frame.len() >= FRAME_MAGIC.len()
            && frame[..FRAME_MAGIC.len()] == FRAME_MAGIC),
        "the relay must have handled real endpoint frames"
    );

    // Every one of these strings was genuinely put on the wire by the client or the server.
    // None of them may appear anywhere in what the relay saw.
    let forbidden: Vec<(&str, Vec<u8>)> = vec![
        ("the capability token", token.as_bytes().to_vec()),
        ("the token prefix", b"wrath_cap_".to_vec()),
        ("the Authorization header name", b"Authorization".to_vec()),
        ("the Bearer scheme", b"Bearer ".to_vec()),
        ("HTTP framing", b"HTTP/1.1".to_vec()),
        ("the paths route", b"/v1/paths".to_vec()),
        ("the requests route", b"/v1/requests".to_vec()),
        ("the events route", b"/v1/events".to_vec()),
        ("a query parameter", b"path_glob".to_vec()),
        ("a schema name", b"reading@1".to_vec()),
        ("a command schema name", b"unit.cmd@1".to_vec()),
        ("an ack schema name", b"unit.ack@1".to_vec()),
        ("a device path", b"/zones/alpha/sensor-1".to_vec()),
        ("a device state value", b"applied".to_vec()),
        ("the SSE payload marker", marker.as_bytes().to_vec()),
    ];
    for (what, needle) in &forbidden {
        assert!(
            find(&tapped, needle).is_none(),
            "the relay saw {what} in cleartext -- the tunnel is not end-to-end encrypted"
        );
    }

    tunnel.shutdown().await;
    session.proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 2. The relay cannot tamper with a sealed frame
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_cannot_tamper_with_a_sealed_frame() {
    let home = start_home().await;
    let relay = start_hostile_relay(HostileMode::TamperCiphertext).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let session = connect_member(&home, &relay.relay_url()).await;
    let token = session.token.as_str();
    let tunnel = Arc::clone(&session.tunnel);
    let proxy_addr = session.proxy.addr;

    // The very first sealed frame the relay corrupts is the request itself, so the request
    // must fail rather than return attacker-chosen data.
    let reply = proxy_request(proxy_addr, "GET", "/v1/paths", Some(token), None).await;
    assert_ne!(
        reply.status, 200,
        "a tampered sealed frame must never produce a successful response"
    );
    assert!(
        !reply.body.contains("sensor-1"),
        "a tampered frame must never yield real device data: {}",
        reply.body
    );

    assert!(
        wait_for_closed(tunnel.as_ref(), TEST_TIMEOUT).await,
        "the hub must tear the session down after rejecting a tampered frame"
    );
    let second = tunnel
        .request(TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
            body: Vec::new(),
        })
        .await;
    assert!(
        second.is_err(),
        "no request may succeed on a session the relay tampered with"
    );

    tunnel.shutdown().await;
    session.proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 3. The relay cannot replay a sealed frame
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_cannot_replay_a_sealed_frame() {
    let home = start_home().await;
    let relay = start_hostile_relay(HostileMode::ReplayClientFrame).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let session = connect_member(&home, &relay.relay_url()).await;
    let token = session.token.as_str();
    let tunnel = Arc::clone(&session.tunnel);
    let proxy_addr = session.proxy.addr;

    // The relay duplicates the first sealed request frame. Whether the original response
    // reaches the client before the session dies is a race; that the session dies is not.
    let _ = proxy_request(proxy_addr, "GET", "/v1/paths", Some(token), None).await;

    assert!(
        wait_for_closed(tunnel.as_ref(), TEST_TIMEOUT).await,
        "the hub must tear the session down after rejecting a replayed frame"
    );

    let replayed = tunnel
        .request(TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
            body: Vec::new(),
        })
        .await;
    assert!(
        replayed.is_err(),
        "a replayed frame must never be accepted twice"
    );

    tunnel.shutdown().await;
    session.proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 3b. The relay cannot silently delete a frame
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_cannot_silently_delete_a_frame() {
    let home = start_home().await;
    let relay = start_hostile_relay(HostileMode::DropHubFrame).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let session = connect_member(&home, &relay.relay_url()).await;
    let token = session.token.as_str();
    let tunnel = Arc::clone(&session.tunnel);
    let proxy_addr = session.proxy.addr;

    // The relay deletes the first sealed hub-to-client frame. Frame counters are strictly
    // contiguous, so the client must see the gap and refuse to carry on: a deleted SSE event
    // or body chunk can never be passed off as a complete response.
    let reply = proxy_request(proxy_addr, "GET", "/v1/paths", Some(token), None).await;
    assert_ne!(
        reply.status, 200,
        "a deleted frame must never yield a complete-looking successful response"
    );

    assert!(
        wait_for_closed(tunnel.as_ref(), TEST_TIMEOUT).await,
        "the client must tear the session down after detecting a deleted frame"
    );
    let after = tunnel
        .request(TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
            body: Vec::new(),
        })
        .await;
    assert!(
        after.is_err(),
        "no request may succeed on a session whose frames were deleted"
    );

    tunnel.shutdown().await;
    session.proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 4. The relay cannot point a client at a Noise responder of its own choosing
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_cannot_substitute_the_hub_noise_key() {
    let home = start_home().await;

    // The relay admits the client honestly — the ticket is genuine — and then lies about which
    // Noise static the hub holds. The client's pin is the only trust anchor, so the connection
    // must die before a single Noise message is produced.
    let relay = start_hostile_relay(HostileMode::SubstituteHubKey).await;
    let hub = start_hub(&home, &relay.relay_url()).await;

    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let ticket = home.ticket_for(&device).expect("ticket");

    let config = home.client_config(&relay.relay_url(), device, ticket);
    let err = ClientTunnel::connect(config)
        .await
        .expect_err("a substituted hub key must not complete the handshake");
    assert!(
        matches!(err, wrath_relay::RelayError::IdentityVerification(_)),
        "a hub key that does not match the pin must be rejected, got: {err}"
    );

    hub.shutdown().await;
    home.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_cannot_route_a_client_to_a_genuine_but_wrong_hub() {
    let home = start_home().await;

    // A second, entirely genuine hub with its own identity. Nothing about it is forged: it
    // signs a real challenge with a real key and holds a real slot. The only attack is that the
    // relay hands the client to the wrong one while still naming the hub the client asked for.
    let other = wrath_relay::crypto::HubKeypair::generate().expect("second hub identity");
    let other_identity = other.export_identity_key_material();
    let other_noise = other.export_noise_key_material();
    let other_epoch = other.key_epoch();
    let other_keypair = wrath_relay::crypto::HubKeypair::from_key_material(
        &other_identity,
        &other_noise,
        other_epoch,
    );

    let relay = start_hostile_relay(HostileMode::RouteToWrongHub).await;
    let real_hub = start_hub(&home, &relay.relay_url()).await;

    let mut other_config = home.hub_config(&relay.relay_url());
    other_config.local_addr = home.addr.to_string();
    let other_hub = wrath_relay::hub_tunnel::connect(
        other_config,
        wrath_relay::crypto::HubKeyring::new(other_keypair),
        home.authenticator(),
    )
    .await
    .expect("connect the second hub tunnel");

    // The client pins the REAL hub and holds a genuine ticket for it.
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let ticket = home.ticket_for(&device).expect("ticket");

    let config = home.client_config(&relay.relay_url(), device, ticket);
    let err = ClientTunnel::connect(config)
        .await
        .expect_err("a genuine but unpinned hub must not complete the handshake");
    // The wrong hub cannot decrypt Noise message 1 (it was encrypted to the *pinned* static),
    // so it refuses the session and evicts it. Whether the client sees the eviction notice or
    // the resulting close first is a race; that it never reaches a sealed channel is not.
    assert!(
        matches!(
            err,
            wrath_relay::RelayError::Noise(_)
                | wrath_relay::RelayError::Handshake(_)
                | wrath_relay::RelayError::Evicted(_)
                | wrath_relay::RelayError::RelayClosed(_)
        ),
        "a hub the client did not pin must never yield a session, got: {err}"
    );

    real_hub.shutdown().await;
    other_hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 5. Household invites are single-use and expire
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn household_invite_is_single_use_and_expires() {
    let home = start_home().await;
    let now = Utc::now();
    let role = HouseholdRole::Guest {
        rooms: vec!["/zones/alpha".to_string()],
        expires_at: now + ChronoDuration::hours(2),
    };
    let hub_keypair = home.keypair();

    // An invite may never enrol an admin.
    let admin_invite = HouseholdInvite::mint(
        &hub_keypair,
        "wss://relay.example",
        HouseholdRole::Admin,
        home.admin.clone(),
        ChronoDuration::hours(1),
        now,
    );
    assert!(
        admin_invite.is_err(),
        "an invite must never be able to mint an admin"
    );

    // A short-lived invite that is redeemed after its expiry must fail closed.
    let expiring = HouseholdInvite::mint(
        &hub_keypair,
        "wss://relay.example",
        role.clone(),
        home.admin.clone(),
        ChronoDuration::seconds(1),
        now,
    )
    .expect("mint an expiring invite");
    home.directory
        .register_invite(&expiring)
        .expect("register the expiring invite");
    let late_device = DeviceKeypair::generate().expect("device key");
    let late = home.directory.redeem_invite(
        &expiring,
        &late_device.public_key(),
        None,
        now + ChronoDuration::seconds(5),
    );
    assert!(
        matches!(late, Err(wrath_relay::RelayError::Invite(_))),
        "an expired invite must not enrol anyone, got: {late:?}"
    );

    // A live invite enrols exactly once — and only into a *pending* enrolment.
    let live = HouseholdInvite::mint(
        &hub_keypair,
        "wss://relay.example",
        role.clone(),
        home.admin.clone(),
        ChronoDuration::hours(1),
        now,
    )
    .expect("mint a live invite");
    // The join URI is what a QR code carries, and it must survive a round trip.
    let uri = live.to_qr_payload().expect("a QR payload");
    assert!(
        uri.starts_with("wrath://join?"),
        "unexpected join URI: {uri}"
    );
    let parsed = HouseholdInvite::from_join_uri(&uri).expect("parse the join URI");
    assert_eq!(parsed, live, "the join URI must round trip exactly");

    home.directory
        .register_invite(&live)
        .expect("register the live invite");
    let device = DeviceKeypair::generate().expect("device key");
    let pending = home
        .directory
        .redeem_invite(&live, &device.public_key(), None, now)
        .expect("redeem the live invite");
    assert_eq!(
        home.directory.role_of(&pending.principal_id),
        None,
        "redemption alone must install no role"
    );
    assert!(
        home.directory.is_device_enrolled(&device.public_key()).is_none(),
        "redemption alone must admit no device"
    );

    let confirmed = home
        .directory
        .confirm_enrollment(
            &home.admin,
            pending.enrollment_id,
            &pending.confirmation_code,
            now,
        )
        .expect("an admin confirms with the matching code");
    assert_eq!(confirmed.principal_id, pending.principal_id);
    assert_eq!(home.directory.role_of(&pending.principal_id), Some(role.clone()));
    assert!(home
        .directory
        .is_device_enrolled(&device.public_key())
        .is_some());

    // A second redemption of the same invite is refused.
    let second_device = DeviceKeypair::generate().expect("device key");
    let again = home
        .directory
        .redeem_invite(&live, &second_device.public_key(), None, now);
    assert!(
        matches!(again, Err(wrath_relay::RelayError::Invite(_))),
        "an invite must be single use, got: {again:?}"
    );
    assert_eq!(
        home.directory.role_of(&principal("/people/guest-second")),
        None,
        "a replayed invite must not enrol a second principal"
    );

    // An invite that was never registered must not be redeemable.
    let unregistered = HouseholdInvite::mint(
        &hub_keypair,
        "wss://relay.example",
        role,
        home.admin.clone(),
        ChronoDuration::hours(1),
        now,
    )
    .expect("mint an unregistered invite");
    let unknown_device = DeviceKeypair::generate().expect("device key");
    let unknown = home
        .directory
        .redeem_invite(&unregistered, &unknown_device.public_key(), None, now);
    assert!(
        matches!(unknown, Err(wrath_relay::RelayError::Invite(_))),
        "an unregistered invite must not be redeemable, got: {unknown:?}"
    );

    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 6. Revoking a member kills their tunnelled session immediately
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_member_kills_their_tunnelled_session() {
    let home = start_home().await;
    let relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let session = connect_member(&home, &relay.relay_url()).await;
    let member = session.member.clone();
    let token = session.token.as_str();
    let tunnel = Arc::clone(&session.tunnel);
    let proxy_addr = session.proxy.addr;

    // The member has a working, live, streaming session.
    let before = proxy_request(proxy_addr, "GET", "/v1/paths", Some(token), None).await;
    assert_eq!(before.status, 200, "the member must work before revocation");

    let mut sse = open_sse(
        proxy_addr,
        "/v1/events?path_glob=/zones/alpha/**&schema=reading@1",
        token,
    )
    .await;
    let connected = sse
        .read_until(b"event: control", TEST_TIMEOUT)
        .await
        .expect("the SSE control frame");
    assert!(connected.contains("connected"), "SSE control: {connected}");

    // Revoke. This bumps the member's GrantEpoch, which invalidates every capability token
    // and terminates every live stream for that principal, and it revokes their device key so
    // no new admission ticket can ever be issued for it again.
    let epoch = home
        .directory
        .revoke_member(&home.admin, &member)
        .expect("revoke the member");
    assert!(epoch.0 > 1, "revocation must advance the grant epoch");
    assert!(
        home.directory.verify_member_live(&member).is_err(),
        "a revoked member must not verify as live"
    );

    assert!(
        sse.wait_for_end(TEST_TIMEOUT).await,
        "revocation must kill the in-flight tunnelled SSE stream"
    );
    assert!(
        wait_for_closed(tunnel.as_ref(), TEST_TIMEOUT).await,
        "revocation must tear the tunnelled session down"
    );

    tunnel.shutdown().await;
    session.proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 7. An expiring guest loses their live tunnelled session
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expiring_guest_loses_their_tunnelled_session() {
    let home = start_home().await;
    let guest = principal("/people/guest-1");
    let expiry = Utc::now() + ChronoDuration::seconds(2);
    let device = DeviceKeypair::generate().expect("guest device key");
    home.enrol_ok(
        &guest,
        HouseholdRole::Guest {
            rooms: vec!["/zones/alpha".to_string()],
            expires_at: expiry,
        },
        &device,
    );

    // A Guest is local-only by default, so the admin must opt them in before a ticket exists.
    home.directory
        .set_remote_allowed(&home.admin, &guest, true)
        .expect("the admin opts the guest in to remote access");
    let ticket = home.ticket_for(&device).expect("ticket");

    // The token outlives the grants on purpose: the failure must come from the grants
    // expiring, not from the capability token's own TTL.
    let token = home.mint_token(&guest, GrantTarget::PathGlob(PathGlob::new("/zones/alpha/**").expect("glob")));

    let relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let (tunnel, proxy) = start_client(&home, &relay.relay_url(), device, ticket).await;
    let proxy_addr = proxy.addr;

    let before = proxy_request(proxy_addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(before.status, 200, "the guest must work before expiry");
    let guest_paths: PathsResponse =
        serde_json::from_str(&before.body).expect("a PathsResponse body");
    let guest_seen: Vec<String> = guest_paths
        .paths
        .iter()
        .map(|record| record.primary_path.to_string())
        .collect();
    assert_eq!(
        guest_seen,
        vec!["/zones/alpha/sensor-1".to_string()],
        "a guest scoped to /zones/alpha must see that room and nothing else: {guest_seen:?}"
    );

    let mut sse = open_sse(
        proxy_addr,
        "/v1/events?path_glob=/zones/alpha/**&schema=reading@1",
        &token,
    )
    .await;
    let connected = sse
        .read_until(b"event: control", TEST_TIMEOUT)
        .await
        .expect("the SSE control frame");
    assert!(connected.contains("connected"), "SSE control: {connected}");

    // Let the guest's grants lapse.
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert!(
        home.directory.verify_member_live(&guest).is_err(),
        "an expired guest must not verify as live"
    );

    assert!(
        sse.wait_for_end(TEST_TIMEOUT).await,
        "an expired guest must lose the in-flight tunnelled SSE stream"
    );
    assert!(
        wait_for_closed(tunnel.as_ref(), TEST_TIMEOUT).await,
        "an expired guest must lose the tunnelled session"
    );

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// 8. The real relay server, end to end, including keepalive liveness
// ---------------------------------------------------------------------------------------

/// Every other test in this file uses a hostile stand-in relay, because that is the only way
/// to prove the confidentiality claim. This one wires the REAL `relay_server` to the real hub
/// tunnel, the real client tunnel and the real `wrath-server`, so the production rendezvous
/// path -- hub proof of possession, ticket admission, routing, pacing, frame bounds and
/// keepalive liveness -- is proven end to end too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_relay_server_carries_a_tunnelled_request_and_keeps_an_idle_tunnel_alive() {
    let home = start_home().await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));
    let ticket = home.ticket_for(&device).expect("ticket");

    // A short idle deadline so the keepalive path is actually exercised: without a keepalive
    // the relay would reap both connections well inside this test.
    let relay = start_relay(RelayConfig {
        // The deliberate opt-in: a relay is off by default.
        enabled: true,
        idle_timeout: Duration::from_secs(3),
        ..RelayConfig::default()
    })
    .await
    .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);

    let hub = start_hub(&home, &relay_url).await;
    let (tunnel, proxy) = start_client(&home, &relay_url, device, ticket).await;
    let proxy_addr = proxy.addr;

    let reply = proxy_request(proxy_addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(reply.status, 200, "GET /v1/paths: {}", reply.body);
    let paths: PathsResponse =
        serde_json::from_str(&reply.body).expect("a PathsResponse body");
    assert!(
        paths
            .paths
            .iter()
            .any(|record| record.primary_path.as_str() == "/zones/alpha/sensor-1"),
        "the real relay must carry a real discovery call: {}",
        reply.body
    );
    assert!(
        relay.server.stats().frames_forwarded > 0,
        "the real relay must have forwarded frames"
    );
    assert_eq!(relay.server.stats().hubs_registered, 1);

    // Now go quiet for longer than the relay's idle deadline. The tunnels send a relay-level
    // keepalive every second, so both connections must survive and still work afterwards.
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    assert!(
        !tunnel.is_closed(),
        "an idle tunnelled session must survive the relay's idle deadline"
    );

    let after = proxy_request(proxy_addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(
        after.status, 200,
        "the tunnel must still work after an idle period: {}",
        after.body
    );

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;
    relay.shutdown().await;
    home.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_sessions_recheck_device_access_even_with_a_valid_bearer() {
    for idle in [true, false] {
        let home = start_home().await;
        let relay = start_hostile_relay(HostileMode::Tap).await;
        let member = principal("/people/member");
        let device = DeviceKeypair::generate().unwrap();
        let key = device.public_key();
        home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
        let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));
        let ticket = home.ticket_for(&device).unwrap();
        let auth = Arc::new(EnrolledDeviceAuthenticator::new(Arc::new(
            GrantTableSessionGate::new(home.table.clone()),
        )));
        auth.enroll(key);
        let mut config = home.hub_config(&relay.relay_url());
        if !idle {
            config.gate_check_interval = Duration::from_secs(60);
        }
        let hub = connect(config, home.keyring(), auth.clone()).await.unwrap();
        let (tunnel, proxy) = start_client(&home, &relay.relay_url(), device, ticket).await;
        let before = proxy_request(proxy.addr, "GET", "/v1/paths", Some(&token), None).await;
        assert_eq!(before.status, 200);

        if idle {
            auth.revoke(&key);
        } else {
            auth.deny_remote(key);
            let reply = tunnel
                .request(TunnelHttpRequest {
                    method: "GET".into(),
                    uri: "/v1/paths".into(),
                    headers: vec![("Authorization".into(), format!("Bearer {token}"))],
                    body: Vec::new(),
                })
                .await;
            assert!(reply.is_err());
        }
        assert!(wait_for_closed(&tunnel, TEST_TIMEOUT).await);
        assert!(home.directory.verify_member_live(&member).is_ok());
        tunnel.shutdown().await;
        proxy.shutdown().await;
        hub.shutdown().await;
        home.shutdown();
    }
}
