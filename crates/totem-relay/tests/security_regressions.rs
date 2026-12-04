//! Regression tests for every finding of the 2026-12-02 security review of relay commit
//! 2fb8b05.
//!
//! Each test here names the finding it pins down and reproduces the original attack, then
//! proves it no longer works. They run against the real components: a real `totem-server`, a
//! real household directory over the real `totem-core` grant table, the real hub and client
//! tunnels, and either the real relay server or a deliberately hostile stand-in.
//!
//! | Test | Finding |
//! | --- | --- |
//! | [`h1a_an_invite_photograph_cannot_obtain_a_ticket_or_occupy_a_hub_session`] | H1 |
//! | [`h1b_a_silent_enrolled_device_is_evicted_and_frees_its_relay_slot`] | H1 |
//! | [`h2a_an_unauthenticated_hub_claiming_a_victims_id_never_evicts_or_blocks_it`] | H2 |
//! | [`h2b_a_full_hub_table_refuses_new_hubs_and_one_address_cannot_walk_it`] | H2 |
//! | [`h3_household_roles_carry_no_emit_on_device_paths_and_core_denies_a_forged_fact`] | H3 |
//! | [`m1_noise_xk_hides_the_device_key_and_a_wrong_pin_fails_immediately`] | M1 |
//! | [`m2_a_real_wss_relay_carries_the_tunnel_and_the_relay_sees_only_padded_buckets`] | M2 |
//! | [`m3_an_invite_redeemer_cannot_choose_an_identity_or_skip_admin_confirmation`] | M3 |
//! | [`m4_the_household_latches_survive_a_restart`] | M4 |
//! | [`m5_critical_schemas_are_denied_to_kids_and_guests_and_ask_for_members`] | M5 |
//! | [`m6_spoofed_provenance_headers_are_stripped_and_a_guest_is_local_only_by_default`] | M6 |
//! | [`m7a_a_thing_pinned_allow_never_counts_as_critical_coverage`] | M7 |
//! | [`m7b_a_single_room_extra_never_counts_as_critical_coverage`] | M7 |
//! | [`m7c_a_narrow_deny_never_counts_as_critical_coverage_for_kid_or_guest`] | M7 |
//! | [`l1_noise_key_rotation_has_a_grace_window_and_no_secret_bytes_accessor`] | L1, L3 |
//!
//! Everything binds `127.0.0.1:0`. Nothing here touches a LAN host or the network.

mod common;

use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;

use totem_core::{
    BusAction, CoreError, DenyReason, Event, GrantDecision, GrantEffect, GrantTarget, Origin,
    PathGlob, PrincipalId, SafetyClass, SchemaPattern,
};
use totem_relay::client_tunnel::{ClientTunnel, TunnelHttpRequest};
use totem_relay::crypto::{
    client_ticket_payload, ClientAdmissionTicket, DeviceKeypair, HubKeypair, HubKeyring, KEY_LEN,
    PAD_BUCKETS, PAD_LEN_PREFIX_LEN, TICKET_ID_LEN,
};
use totem_relay::household::{
    compile_role, FileHouseholdStore, HouseholdDirectory, HouseholdRole, HouseholdStore,
    InviteStatus, RoleGrantRequest,
};
use totem_relay::hub_tunnel::connect as connect_hub;
use totem_relay::invite::HouseholdInvite;
use totem_relay::relay_server::{start_relay, RelayConfig};
use totem_relay::wire::{
    parse_relay_query, validate_relay_url, FrameHeader, TunnelMessage, AEAD_TAG_LEN,
    DIR_CLIENT_TO_HUB, FRAME_HEADER_LEN, KIND_SEALED,
};

use common::{
    find, p, principal, proxy_request, raw_connect, rebuild_device, register_raw_hub, schema,
    start_client, start_client_with,
    start_home, start_hostile_relay, start_hub, start_hub_with, start_recording_local_server,
    wait_until, HostileMode, SILENCE, TEST_TIMEOUT,
};

/// The whole of `crypto.rs`, so a regression test can prove an API that was deliberately removed
/// has not come back.
const CRYPTO_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/crypto.rs"));

fn kid_role() -> HouseholdRole {
    HouseholdRole::Kid {
        rooms: vec!["/zones/alpha".to_string()],
    }
}

fn guest_role() -> HouseholdRole {
    HouseholdRole::Guest {
        rooms: vec!["/zones/alpha".to_string()],
        expires_at: Utc::now() + ChronoDuration::hours(2),
    }
}

/// A generous relay configuration: nothing but the bound under test is tight.
fn roomy_relay_config() -> RelayConfig {
    RelayConfig {
        // The deliberate opt-in: a relay is off by default, and these tests exercise an
        // explicitly enabled one.
        enabled: true,
        max_connections: 256,
        max_connections_per_ip: 64,
        max_handshakes_per_ip_per_minute: 10_000,
        max_hubs: 64,
        max_hubs_per_ip: 64,
        max_clients_per_hub: 16,
        idle_timeout: Duration::from_secs(30),
        registration_timeout: Duration::from_secs(5),
        ..RelayConfig::default()
    }
}

// ---------------------------------------------------------------------------------------
// H1a — a photographed invite is worth nothing
// ---------------------------------------------------------------------------------------

/// **H1.** Anyone holding the hub's public key could lock a household out of remote access,
/// because that key is in every invite QR and the hub id used to travel in a plaintext URL.
///
/// The attacker's whole toolkit is what a photographed QR code contains: the hub id, the hub's
/// Noise public key and the invite secret. This test proves that is not enough to obtain an
/// admission ticket, and that a peer without a valid ticket is refused at the relay **before**
/// a `max_clients_per_hub` slot is taken — so a household cannot be locked out by a flood of
/// unauthenticated connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1a_an_invite_photograph_cannot_obtain_a_ticket_or_occupy_a_hub_session() {
    let home = start_home().await;
    let now = Utc::now();

    // The admin mints a real invite and shares it; the attacker photographs the QR code.
    let invite = home
        .directory
        .mint_and_register_invite(
            &home.keypair(),
            &home.admin,
            "wss://relay.example.invalid",
            guest_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect("mint and register an invite");
    let photographed = HouseholdInvite::from_join_uri(&invite.to_qr_payload().expect("qr"))
        .expect("the photographed QR parses");

    // Everything the old design needed is right here.
    assert_eq!(photographed.hub_id, home.hub_id);
    assert_eq!(photographed.hub_noise_pubkey(), home.hub_noise_pubkey);
    assert!(
        !photographed.invite_secret_b64().is_empty(),
        "the attacker holds the invite secret too"
    );

    // The attacker redeems it with their own device key. Redemption produces a *pending*
    // enrolment and nothing else.
    let attacker_device = DeviceKeypair::generate().expect("attacker device key");
    let pending = home
        .directory
        .redeem_invite(&photographed, &attacker_device.public_key(), None, now)
        .expect("the photographed invite is redeemable");
    assert_eq!(
        home.directory.role_of(&pending.principal_id),
        None,
        "redemption must install no role"
    );
    assert!(
        home.table
            .list_for_principal(&pending.principal_id)
            .is_empty(),
        "redemption must install no grant"
    );
    assert!(
        home.directory
            .is_device_enrolled(&attacker_device.public_key())
            .is_none(),
        "redemption must admit no device"
    );
    assert!(
        home.ticket_for(&attacker_device).is_err(),
        "an unconfirmed device must never be issued an admission ticket"
    );

    // An entirely unenrolled device — no invite at all — is refused just the same.
    let stranger = DeviceKeypair::generate().expect("stranger device key");
    assert!(home.ticket_for(&stranger).is_err());

    // Now the flood. The relay has exactly one client slot for this household.
    let relay = start_relay(RelayConfig {
        max_clients_per_hub: 1,
        ..roomy_relay_config()
    })
    .await
    .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);
    let hub = start_hub(&home, &relay_url).await;

    // (a) A ticket the attacker signed with their own hub identity, claiming the victim's id.
    let attacker_hub = HubKeypair::generate().expect("attacker hub key");
    let ticket_id = [0x11u8; TICKET_ID_LEN];
    let device_key_hash = attacker_device.public_key().key_hash();
    let expires_at_unix = now.timestamp() + 300;
    let forged = ClientAdmissionTicket {
        hub_id: home.hub_id.clone(),
        ticket_id,
        device_key_hash,
        expires_at_unix,
        signature: attacker_hub.sign(&client_ticket_payload(
            &home.hub_id,
            &ticket_id,
            &device_key_hash,
            expires_at_unix,
        )),
    };
    // (b) A structurally valid ticket whose signature is simply wrong.
    let garbage = ClientAdmissionTicket {
        hub_id: home.hub_id.clone(),
        ticket_id: [0x22u8; TICKET_ID_LEN],
        device_key_hash,
        expires_at_unix,
        signature: [0x33u8; 64],
    };
    // (c) A genuine ticket for a *different* household.
    let other_ticket = ClientAdmissionTicket::issue(
        &attacker_hub,
        &attacker_device.public_key(),
        now.timestamp(),
        ChronoDuration::minutes(5),
    )
    .expect("the attacker can always mint a ticket for their own hub");

    for (label, ticket) in [
        ("a ticket signed by the wrong hub", forged),
        ("a ticket with a garbage signature", garbage),
        ("a ticket for another household", other_ticket),
    ] {
        let mut client = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
            .await
            .expect("the attacker can open a socket");
        let outcome = client.admit(&home.hub_id, ticket).await;
        assert!(
            outcome.is_err(),
            "{label} must be refused by the relay, got {outcome:?}"
        );
        assert_eq!(
            relay.server.stats().clients_connected,
            0,
            "{label} must not consume a client slot"
        );
        assert_eq!(
            hub.session_count(),
            0,
            "{label} must never reach the hub as a session"
        );
    }
    assert!(
        relay.server.stats().tickets_rejected >= 3,
        "every one of those attempts must be counted as a rejected ticket"
    );

    // The household is still reachable: the legitimate client gets the one slot.
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));
    let ticket = home.ticket_for(&device).expect("ticket");
    let (tunnel, proxy) = start_client(&home, &relay_url, device, ticket).await;
    let reply = proxy_request(proxy.addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(
        reply.status, 200,
        "a legitimate client must still reach the household: {}",
        reply.body
    );

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;
    relay.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// H1b — a credential-less session is evicted
// ---------------------------------------------------------------------------------------

/// **H1.** A client that completed the handshake and then said nothing could hold a hub session
/// forever, and one-byte keepalives reset the relay's idle deadline.
///
/// Here an *enrolled* device with a genuine ticket completes Noise XK and then sends nothing
/// but relay-level keepalives. The hub must evict it with `RelayControl::Evict` once
/// `first_request_timeout` elapses — the client sees the `Evicted` notice, the relay frees the
/// slot at once, and a legitimate client can then connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1b_a_silent_enrolled_device_is_evicted_and_frees_its_relay_slot() {
    let home = start_home().await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));

    let relay = start_relay(RelayConfig {
        max_clients_per_hub: 1,
        ..roomy_relay_config()
    })
    .await
    .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);

    let hub = start_hub_with(&home, &relay_url, |config| {
        config.first_request_timeout = Duration::from_millis(600);
        config.max_sessions = 1;
    })
    .await;

    let silent_ticket = home.ticket_for(&device).expect("ticket");
    let mut silent = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("the silent client dials the relay");
    silent
        .admit(&home.hub_id, silent_ticket)
        .await
        .expect("a genuine ticket is admitted");
    silent
        .noise_handshake(&home.hub_noise_pubkey, &device)
        .await
        .expect("the silent client completes Noise XK");
    assert_eq!(
        relay.server.stats().clients_connected,
        1,
        "the silent client holds the household's only slot"
    );

    // Nothing but one-byte keepalives, which the relay consumes and never forwards. Neither the
    // relay's liveness nor the hub's first-request deadline may be satisfied by them.
    let flood = tokio::spawn(async move {
        let started = tokio::time::Instant::now();
        while started.elapsed() < Duration::from_millis(4_000) {
            if silent.send_keepalive().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        silent
    });

    assert!(
        wait_until(TEST_TIMEOUT, || hub.session_count() == 0).await,
        "the hub must evict a session that presented no credential"
    );
    assert!(
        wait_until(TEST_TIMEOUT, || relay.server.stats().clients_connected == 0).await,
        "the eviction must free the relay's client slot at once, not at the idle deadline"
    );

    let mut silent = flood.await.expect("the keepalive flood finishes");
    let reason = silent
        .wait_for_evicted(TEST_TIMEOUT)
        .await
        .expect("the client must be told it was evicted");
    assert!(
        reason.contains("no authenticated request"),
        "the eviction reason must name the missing credential, got: {reason}"
    );

    // The household is reachable again.
    let second_device = DeviceKeypair::generate().expect("second device key");
    home.directory
        .enroll_device(
            &home.admin,
            &member,
            &second_device.public_key(),
            Utc::now(),
        )
        .expect("enrol a second device");
    let second_ticket = home.ticket_for(&second_device).expect("ticket");
    let (tunnel, proxy) = start_client(&home, &relay_url, second_device, second_ticket).await;
    let reply = proxy_request(proxy.addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(
        reply.status, 200,
        "a legitimate client must be able to use the freed slot: {}",
        reply.body
    );

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;
    relay.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// H2a — a failed hub proof never touches a proven slot
// ---------------------------------------------------------------------------------------

/// **H2.** A bare claim to a routing slot was accepted, so an unauthenticated peer could claim a
/// household's hub id and displace or block the real hub.
///
/// The relay now issues a fresh nonce and requires an Ed25519 signature from the key the hub id
/// derives from. A wrong-key impostor is refused and **never** touches the victim's slot: the
/// victim's hub stays registered, stays connected, and still admits clients.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2a_an_unauthenticated_hub_claiming_a_victims_id_never_evicts_or_blocks_it() {
    let home = start_home().await;
    let relay = start_relay(roomy_relay_config())
        .await
        .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);

    // The real hub, proving possession of its own identity key.
    let victim = home.keypair();
    let mut victim_socket = register_raw_hub(&relay_url, &victim, true)
        .await
        .expect("the real hub registers");
    assert_eq!(relay.server.stats().hubs_registered, 1);

    // Impostor 1: knows the hub id, signs the right payload with the wrong key.
    let impostor = HubKeypair::generate().expect("impostor key");
    let mut socket = raw_connect(&relay_url, totem_relay::wire::RelayRole::Hub, true, None)
        .await
        .expect("the impostor opens a socket");
    socket
        .send_control(&totem_relay::wire::RelayControl::HubHello {
            hub_id: home.hub_id.clone(),
        })
        .await
        .expect("send the hub hello");
    let nonce = match socket.next_control(TEST_TIMEOUT).await {
        Some(totem_relay::wire::RelayControl::HubChallenge { nonce }) => nonce,
        other => panic!("expected a challenge, got {other:?}"),
    };
    let forged = totem_relay::crypto::HubRegistrationProof {
        hub_id: home.hub_id.clone(),
        hub_ed25519_pubkey: victim.ed25519_public_key(),
        hub_x25519_pubkey: impostor.x25519_public_key(),
        key_epoch: 1,
        previous_x25519_pubkey: None,
        signature: impostor.sign(&totem_relay::crypto::hub_challenge_payload(
            &nonce,
            &home.hub_id,
            &impostor.x25519_public_key(),
            1,
            None,
        )),
    };
    socket
        .send_control(&totem_relay::wire::RelayControl::HubRegister { proof: forged })
        .await
        .expect("send the forged proof");
    let reason = socket
        .wait_for_refusal(TEST_TIMEOUT)
        .await
        .expect("the relay must refuse the forged proof");
    assert_eq!(reason, "hub registration proof rejected");
    assert!(
        socket.wait_for_close(TEST_TIMEOUT).await,
        "the impostor connection must be closed"
    );

    // Impostor 2: proves possession of its *own* key and asks for the victim's slot.
    let mut socket = raw_connect(&relay_url, totem_relay::wire::RelayRole::Hub, true, None)
        .await
        .expect("the second impostor opens a socket");
    socket
        .send_control(&totem_relay::wire::RelayControl::HubHello {
            hub_id: home.hub_id.clone(),
        })
        .await
        .expect("send the hub hello");
    let nonce = match socket.next_control(TEST_TIMEOUT).await {
        Some(totem_relay::wire::RelayControl::HubChallenge { nonce }) => nonce,
        other => panic!("expected a challenge, got {other:?}"),
    };
    socket
        .send_control(&totem_relay::wire::RelayControl::HubRegister {
            proof: totem_relay::crypto::sign_hub_challenge(&impostor, &nonce),
        })
        .await
        .expect("send the wrong-hub proof");
    assert!(
        socket.wait_for_refusal(TEST_TIMEOUT).await.is_some(),
        "proving a different hub must not win the victim's slot"
    );

    // The victim's slot is untouched: still registered, still connected, still admitting.
    assert_eq!(
        relay.server.stats().hubs_registered,
        1,
        "a failed proof must never displace a proven hub"
    );
    assert!(
        relay.server.stats().hub_proofs_rejected >= 2,
        "both impostors must be counted as rejected proofs"
    );

    assert!(
        !victim_socket.wait_for_close(SILENCE).await,
        "the victim's connection must not have been closed by the impostors"
    );

    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let ticket = home.ticket_for(&device).expect("ticket");
    let mut client = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("a client dials the relay");
    client
        .admit(&home.hub_id, ticket)
        .await
        .expect("the victim's hub must still admit clients");
    assert_eq!(relay.server.stats().clients_connected, 1);

    relay.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// H2b — the hub table is bounded without evicting anyone
// ---------------------------------------------------------------------------------------

/// **H2.** The hub table was first-come with no key proof and was LRU-evicted when full, so one
/// peer could fill it and displace a real household.
///
/// Now a new hub is refused with `relay at capacity` rather than an active proven hub being
/// evicted, and a single source address is bounded by `max_hubs_per_ip` and
/// `max_connections_per_ip` **before** any slot is taken.
///
/// A hermetic test rig has only one source address (loopback), so the table is filled with
/// distinct *proven* hubs from that address and the per-address bounds are proven separately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2b_a_full_hub_table_refuses_new_hubs_and_one_address_cannot_walk_it() {
    let home = start_home().await;

    // --- A full table refuses a new hub instead of evicting an active one. ---
    let relay = start_relay(RelayConfig {
        max_hubs: 2,
        ..roomy_relay_config()
    })
    .await
    .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);

    let victim = home.keypair();
    let filler = HubKeypair::generate().expect("filler hub key");
    let newcomer = HubKeypair::generate().expect("newcomer hub key");
    let _victim_socket = register_raw_hub(&relay_url, &victim, true)
        .await
        .expect("the victim registers");
    let _filler_socket = register_raw_hub(&relay_url, &filler, true)
        .await
        .expect("the filler registers");
    assert_eq!(relay.server.stats().hubs_registered, 2);

    let refused = register_raw_hub(&relay_url, &newcomer, true).await;
    match refused {
        Err(reason) => assert!(
            reason.contains("relay at capacity"),
            "a full table must refuse with 'relay at capacity', got: {reason}"
        ),
        Ok(_) => panic!("a full hub table must refuse a new hub"),
    }
    assert_eq!(
        relay.server.stats().hubs_registered,
        2,
        "no active proven hub may be evicted to make room"
    );

    // The victim still admits clients: it was neither evicted nor blocked.
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let ticket = home.ticket_for(&device).expect("ticket");
    let mut client = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("a client dials the relay");
    client
        .admit(&home.hub_id, ticket)
        .await
        .expect("the victim must still admit clients after the table filled");
    relay.shutdown().await;

    // --- One address cannot walk the hub table. ---
    let relay = start_relay(RelayConfig {
        max_hubs: 64,
        max_hubs_per_ip: 1,
        ..roomy_relay_config()
    })
    .await
    .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);
    let first = HubKeypair::generate().expect("first hub key");
    let second = HubKeypair::generate().expect("second hub key");
    let _first_socket = register_raw_hub(&relay_url, &first, true)
        .await
        .expect("the first hub registers");
    match register_raw_hub(&relay_url, &second, true).await {
        Err(reason) => assert!(
            reason.contains("too many hubs from this address"),
            "a second hub from one address must be refused, got: {reason}"
        ),
        Ok(_) => panic!("one address must not be able to hold two hub slots"),
    }
    assert_eq!(relay.server.stats().hubs_registered, 1);
    assert!(relay.server.stats().ip_limit_rejections >= 1);
    relay.shutdown().await;

    // --- One address cannot even open more sockets than its connection budget. ---
    let relay = start_relay(RelayConfig {
        max_connections_per_ip: 2,
        ..roomy_relay_config()
    })
    .await
    .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(
            raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
                .await
                .expect("the first two sockets are admitted"),
        );
    }
    let third = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None).await;
    match third {
        Err(_) => {}
        Ok(mut socket) => assert!(
            socket.wait_for_close(Duration::from_secs(2)).await,
            "an over-budget socket must be closed immediately"
        ),
    }
    assert_eq!(
        relay.server.stats().hubs_registered,
        0,
        "an over-budget address must be refused before any slot is touched"
    );
    assert!(relay.server.stats().ip_limit_rejections >= 1);

    relay.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// H3 — no household role may forge device state
// ---------------------------------------------------------------------------------------

/// **H3.** Household roles carried `Emit`, so a Kid could publish `motion@1` on an adapter-owned
/// sensor and a Member could publish `lock@1 {locked:true}` on the front door, both stamped
/// `human` and both replacing retained state.
///
/// Two independent layers now stop it: [`compile_role`] never emits an `Emit` grant on a device
/// path for any role, and `totem-core`'s owner-fact rule refuses a `Fact` on an owned Thing from
/// anybody but its owner — before grant evaluation, so no grant could reopen it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h3_household_roles_carry_no_emit_on_device_paths_and_core_denies_a_forged_fact() {
    let home = start_home().await;
    let kid = principal("/people/kid-1");
    let member = principal("/people/member-1");
    home.directory
        .grant_role(&home.admin, &kid, kid_role(), &[])
        .expect("grant the kid role");
    home.directory
        .grant_role(&home.admin, &member, HouseholdRole::Member, &[])
        .expect("grant the member role");

    let device_paths = [
        (home.sensor_alpha, p("/zones/alpha/sensor-1")),
        (home.lock_alpha, p("/zones/alpha/lock-1")),
        (home.sensor_beta, p("/zones/beta/sensor-1")),
    ];

    // Layer 1: no compiled or installed grant is an `Emit` that reaches a device path.
    for (role, who) in [
        (kid_role(), kid.clone()),
        (HouseholdRole::Member, member.clone()),
        (guest_role(), principal("/people/guest-1")),
        (HouseholdRole::Admin, home.admin.clone()),
    ] {
        let compiled = compile_role(
            &role,
            &who,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &home.tree,
            &home.schemas,
        )
        .expect("the role compiles");
        for grant in &compiled.grants {
            if grant.action != BusAction::Emit || grant.effect != GrantEffect::Allow {
                continue;
            }
            for (thing_id, path) in &device_paths {
                assert!(
                    !grant.target.matches(*thing_id, path),
                    "role {role:?} compiled an Emit grant reaching {path}"
                );
            }
        }
    }
    for who in [&kid, &member, &home.admin] {
        for grant in home.table.list_for_principal(who) {
            if grant.action != BusAction::Emit || grant.effect != GrantEffect::Allow {
                continue;
            }
            for (thing_id, path) in &device_paths {
                assert!(
                    !grant.target.matches(*thing_id, path),
                    "{who} holds an installed Emit grant reaching {path}"
                );
            }
        }
    }

    // And the grant layer alone would deny it, even before the owner-fact rule runs.
    assert!(
        matches!(
            home.evaluate(
                &kid,
                BusAction::Emit,
                home.lock_alpha,
                &p("/zones/alpha/lock-1"),
                &home.lock,
                SafetyClass::Critical,
            ),
            GrantDecision::Deny(_)
        ),
        "a kid must hold no Emit decision on the front door"
    );
    assert!(
        matches!(
            home.evaluate(
                &member,
                BusAction::Emit,
                home.sensor_alpha,
                &p("/zones/alpha/sensor-1"),
                &home.motion,
                SafetyClass::Standard,
            ),
            GrantDecision::Deny(_)
        ),
        "a member must hold no Emit decision on an adapter-owned sensor"
    );

    // Layer 2: the core owner-fact rule, which no grant can reopen.
    let authentic_lock = home
        .bus
        .retained_event(home.lock_alpha, &home.lock)
        .expect("the owner published the authentic lock state");
    assert_eq!(authentic_lock.payload["locked"], true);

    let kid_forgery = home.bus.emit(Event::fact(
        home.lock_alpha,
        p("/zones/alpha/lock-1"),
        home.lock.clone(),
        json!({ "locked": false }),
        kid.clone(),
        Origin::Human,
    ));
    assert!(
        matches!(kid_forgery, Err(CoreError::Denied(_))),
        "a kid must not be able to forge the front door's state, got {kid_forgery:?}"
    );
    assert_eq!(
        home.bus
            .retained_event(home.lock_alpha, &home.lock)
            .expect("retained state survives")
            .payload["locked"],
        true,
        "retained state must still hold the owner's value"
    );

    let member_forgery = home.bus.emit(Event::fact(
        home.sensor_alpha,
        p("/zones/alpha/sensor-1"),
        home.motion.clone(),
        json!({ "motion": true }),
        member.clone(),
        Origin::Human,
    ));
    assert!(
        matches!(member_forgery, Err(CoreError::Denied(_))),
        "a member must not be able to forge an adapter-owned sensor, got {member_forgery:?}"
    );
    assert_eq!(
        home.bus
            .retained_event(home.sensor_alpha, &home.motion)
            .expect("retained state survives")
            .payload["motion"],
        false,
        "retained state must still hold the owner's value"
    );

    // The owning adapter itself is unaffected.
    home.bus
        .emit(Event::fact(
            home.sensor_alpha,
            p("/zones/alpha/sensor-1"),
            home.motion.clone(),
            json!({ "motion": true }),
            home.owner.clone(),
            Origin::Adapter,
        ))
        .expect("the owner may always publish facts on its own Thing");
    assert_eq!(
        home.bus
            .retained_event(home.sensor_alpha, &home.motion)
            .expect("retained state updated")
            .payload["motion"],
        true
    );

    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M1 — Noise XK, mutual authentication, and no device key on the wire
// ---------------------------------------------------------------------------------------

/// **M1.** The home-rolled handshake authenticated only the hub, and the device's identity
/// travelled in the clear.
///
/// `Noise_XK_25519_ChaChaPoly_SHA256` authenticates the hub through the pinned static and sends
/// the device's static **encrypted** in message 3, so a recording relay never sees which enrolled
/// device connected. A wrong pin fails before a single Noise message exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_noise_xk_hides_the_device_key_and_a_wrong_pin_fails_immediately() {
    let home = start_home().await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));

    let relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub(&home, &relay.relay_url()).await;
    let ticket = home.ticket_for(&device).expect("ticket");
    let (tunnel, proxy) = start_client(&home, &relay.relay_url(), rebuild_device(&device), ticket).await;

    let reply = proxy_request(proxy.addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(reply.status, 200, "the session must work: {}", reply.body);

    // The relay recorded every byte it carried. None of these may appear in it.
    //
    // `SHA-256(device public key)` is deliberately *not* in this list: it travels in the
    // admission ticket and in `RelayControl::ClientJoined`, because the relay has to bind a
    // session to a device without learning the device's key. What must never appear is the
    // raw key itself, or either party's secret.
    let tapped = relay.all_bytes();
    let device_public = device.public_key();
    let device_secret = device.export_key_material();
    let hub_noise_secret = home.keypair().export_noise_key_material();
    let hub_identity_secret = home.keypair().export_identity_key_material();
    for (what, needle) in [
        (
            "the raw device public key",
            device_public.as_bytes().to_vec(),
        ),
        (
            "the base64url device public key",
            device_public.to_b64().into_bytes(),
        ),
        ("the device secret key", device_secret.to_vec()),
        ("the hub noise secret key", hub_noise_secret.to_vec()),
        ("the hub identity secret key", hub_identity_secret.to_vec()),
    ] {
        assert!(
            find(&tapped, &needle).is_none(),
            "the relay saw {what} in cleartext"
        );
    }

    // The Noise message 3 frame really did cross the relay, and it is a fixed-size handshake
    // frame rather than a raw key.
    let all_frames = relay.endpoint_frames();
    let handshake_frames: Vec<&Vec<u8>> = all_frames
        .iter()
        .filter(|frame| FrameHeader::decode(frame).is_ok_and(|header| header.kind != KIND_SEALED))
        .collect();
    assert!(
        handshake_frames.len() >= 3,
        "the relay must have carried the three Noise handshake messages, saw {}",
        handshake_frames.len()
    );
    for frame in handshake_frames {
        assert!(
            frame.len() < 128,
            "a Noise handshake frame is fixed-size, got {} bytes",
            frame.len()
        );
    }

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;

    // --- A wrong pin fails immediately, before any Noise message is produced. ---
    let wrong_pin_relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub(&home, &wrong_pin_relay.relay_url()).await;
    let ticket = home.ticket_for(&device).expect("ticket");
    let mut config = home.client_config(&wrong_pin_relay.relay_url(), rebuild_device(&device), ticket);
    config.hub_noise_pubkey = [0x5Cu8; KEY_LEN];

    let err = ClientTunnel::connect(config)
        .await
        .expect_err("a wrong pin must not complete the handshake");
    assert!(
        matches!(err, totem_relay::RelayError::IdentityVerification(_)),
        "a wrong hub key pin must be rejected, got: {err}"
    );
    assert!(
        wrong_pin_relay.endpoint_frames().is_empty(),
        "the client must refuse before producing a single Noise message"
    );

    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M2 — TLS, URL hygiene and padded frames
// ---------------------------------------------------------------------------------------

/// **M2.** "Zero-knowledge" was overstated and the relay spoke plain `ws://` only.
///
/// What is true now, and proved here: a real `wss://` relay with a pinned self-signed
/// certificate carries the whole tunnel; a non-loopback `ws://` URL is refused; a `hub_id` in the
/// query string is refused; and every sealed frame the relay observes is padded to a fixed
/// bucket, so the relay cannot read a request's exact size.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_a_real_wss_relay_carries_the_tunnel_and_the_relay_sees_only_padded_buckets() {
    let home = start_home().await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));

    // --- A real `wss://` relay with a pinned self-signed certificate. ---
    let certified = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .expect("a self-signed certificate");
    let cert_der = certified.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe default protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("a single self-signed certificate");
    let roots = totem_relay::wire::root_store_from_pem(certified.cert.pem().as_bytes())
        .expect("the self-signed certificate is a trust anchor");

    let relay = start_relay(RelayConfig {
        tls: Some(Arc::new(server_config)),
        ..roomy_relay_config()
    })
    .await
    .expect("start the TLS relay");
    let relay_url = format!("wss://127.0.0.1:{}", relay.addr.port());

    let hub = start_hub_with(&home, &relay_url, |config| {
        config.allow_loopback_ws = false;
        config.tls_root_certs = Some(Arc::clone(&roots));
    })
    .await;
    let ticket = home.ticket_for(&device).expect("ticket");
    let (tunnel, proxy) = start_client_with(
        &home,
        &relay_url,
        rebuild_device(&device),
        ticket,
        |config| {
            config.allow_loopback_ws = false;
            config.tls_root_certs = Some(Arc::clone(&roots));
        },
    )
    .await;
    let reply = proxy_request(proxy.addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(
        reply.status, 200,
        "a real wss:// relay must carry the tunnel: {}",
        reply.body
    );
    assert!(
        relay.server.stats().frames_forwarded > 0,
        "the TLS relay must have forwarded frames"
    );

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;
    relay.shutdown().await;

    // --- A non-loopback `ws://` relay is refused. ---
    assert!(
        validate_relay_url("ws://relay.example.invalid", true).is_err(),
        "plaintext to a non-loopback host must be refused even with the loopback flag"
    );
    let mut config = home.hub_config("ws://relay.example.invalid");
    config.allow_loopback_ws = true;
    assert!(
        matches!(
            config.validate(),
            Err(totem_relay::RelayError::RelayUrl(_))
        ),
        "a hub tunnel must refuse a non-loopback plaintext relay"
    );
    let mut client_config = home.client_config(
        "ws://relay.example.invalid",
        rebuild_device(&device),
        home.ticket_for(&device).expect("ticket"),
    );
    client_config.allow_loopback_ws = true;
    assert!(
        matches!(
            client_config.validate(),
            Err(totem_relay::RelayError::RelayUrl(_))
        ),
        "a client tunnel must refuse a non-loopback plaintext relay"
    );

    // --- A `hub_id` in the query string is refused. ---
    assert!(
        parse_relay_query(&format!("role=client&hub_id={}", home.hub_id)).is_err(),
        "a hub id in the request line must be refused"
    );
    // And the real relay refuses the upgrade outright, so the household identifier can never
    // reach a request line, a proxy access log or a `Referer` header.
    let query_relay = start_relay(roomy_relay_config())
        .await
        .expect("start a relay for the query-string check");
    let leaky = format!(
        "ws://{}/v1/relay?role=client&hub_id={}",
        query_relay.addr, home.hub_id
    );
    assert!(
        tokio_tungstenite::connect_async(&leaky).await.is_err(),
        "a hub_id in the request line must be refused"
    );
    assert!(
        tokio_tungstenite::connect_async(format!(
            "ws://{}/v1/relay?role=client",
            query_relay.addr
        ))
        .await
        .is_ok(),
        "the generic rendezvous URL is still accepted"
    );
    query_relay.shutdown().await;

    // --- Sealed frames are bucket-padded. ---
    let tap_relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub(&home, &tap_relay.relay_url()).await;
    let ticket = home.ticket_for(&device).expect("ticket");
    let (tunnel, proxy) = start_client(&home, &tap_relay.relay_url(), rebuild_device(&device), ticket).await;

    // Two requests whose plaintext sizes differ, so an unpadded implementation would leak both.
    let first_head = totem_relay::wire::HttpRequestHead::new(
        "GET",
        "/v1/paths",
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        b"",
    );
    let second_head = totem_relay::wire::HttpRequestHead::new(
        "GET",
        "/v1/schemas",
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        b"",
    );
    let first_plain = TunnelMessage::HttpRequest {
        stream_id: 1,
        head: first_head,
    }
    .encode()
    .expect("encodes")
    .len();
    let second_plain = TunnelMessage::HttpRequest {
        stream_id: 2,
        head: second_head,
    }
    .encode()
    .expect("encodes")
    .len();

    assert_eq!(
        proxy_request(proxy.addr, "GET", "/v1/paths", Some(&token), None)
            .await
            .status,
        200
    );
    assert_eq!(
        proxy_request(proxy.addr, "GET", "/v1/schemas", Some(&token), None)
            .await
            .status,
        200
    );

    let observed: Vec<(u64, usize)> = tap_relay
        .endpoint_frames()
        .iter()
        .filter_map(|frame| {
            let header = FrameHeader::decode(frame).ok()?;
            if header.kind != KIND_SEALED || header.direction != DIR_CLIENT_TO_HUB {
                return None;
            }
            Some((header.counter, frame.len() - FRAME_HEADER_LEN - AEAD_TAG_LEN))
        })
        .collect();
    assert!(
        observed.len() >= 2,
        "the relay must have carried the two request frames, saw {observed:?}"
    );
    for (counter, padded_len) in &observed {
        assert!(
            PAD_BUCKETS.contains(padded_len),
            "frame {counter} carries {padded_len} bytes, which is not a pad bucket"
        );
    }
    for (counter, plain_len) in [(1u64, first_plain), (2, second_plain)] {
        let padded_len = observed
            .iter()
            .find(|(seen, _)| *seen == counter)
            .map(|(_, len)| *len)
            .expect("the frame was observed");
        assert!(
            padded_len >= plain_len + PAD_LEN_PREFIX_LEN,
            "frame {counter} must be padded past its {plain_len}-byte plaintext, got {padded_len}"
        );
        assert_ne!(
            padded_len, plain_len,
            "the relay must never see a frame's exact plaintext length"
        );
    }

    tunnel.shutdown().await;
    proxy.shutdown().await;
    hub.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M3 — an invite never chooses its own identity
// ---------------------------------------------------------------------------------------

/// **M3.** Invites were bearer QRs and the redeemer chose their own principal, so a leaked QR
/// could be redeemed as a revoked user's name.
///
/// The hub now mints an opaque `/people/<role>-<16 hex>` id, refuses to mint one that was ever
/// known or revoked, and grants nothing — no role, no grant, no device admission, no ticket —
/// until an Admin confirms the exact six-digit code.
#[tokio::test]
async fn m3_an_invite_redeemer_cannot_choose_an_identity_or_skip_admin_confirmation() {
    let home = start_home().await;
    let now = Utc::now();

    let invite = home
        .directory
        .mint_and_register_invite(
            &home.keypair(),
            &home.admin,
            "wss://relay.example.invalid",
            kid_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect("mint and register an invite");

    // The redeemer tries to talk the hub into a name they want.
    let device = DeviceKeypair::generate().expect("device key");
    let pending = home
        .directory
        .redeem_invite(
            &invite,
            &device.public_key(),
            Some("/people/admin-1".to_string()),
            now,
        )
        .expect("the invite is redeemable");

    // The hub minted an opaque id; the requested name was only ever a label.
    let minted = pending.principal_id.as_str().to_string();
    assert!(
        minted.starts_with("/people/kid-"),
        "the hub must mint an opaque kid id, got {minted}"
    );
    let suffix = minted.trim_start_matches("/people/kid-");
    assert_eq!(suffix.len(), 16, "the minted suffix must be 16 hex chars");
    assert!(
        suffix.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "the minted suffix must be lower-case hex, got {suffix}"
    );
    assert_ne!(minted, "/people/admin-1");
    assert_eq!(
        home.directory.role_of(&home.admin),
        Some(HouseholdRole::Admin),
        "the requested name must not have been touched"
    );
    assert!(
        !home.directory.is_revoked_principal(&pending.principal_id),
        "a freshly minted id is not revoked"
    );

    // Nothing at all is granted before confirmation.
    assert_eq!(home.directory.role_of(&pending.principal_id), None);
    assert!(home
        .table
        .list_for_principal(&pending.principal_id)
        .is_empty());
    assert!(home
        .directory
        .is_device_enrolled(&device.public_key())
        .is_none());
    assert!(home.ticket_for(&device).is_err());
    assert!(
        !pending.confirmation_code.is_empty(),
        "the enrolment must carry an out-of-band code"
    );

    // A wrong code is refused, and so is a code that is right for another enrolment.
    let wrong = home.directory.confirm_enrollment(
        &home.admin,
        pending.enrollment_id,
        "000-000",
        now,
    );
    assert!(
        matches!(wrong, Err(totem_relay::RelayError::Unauthorized(_))),
        "a wrong confirmation code must be refused, got {wrong:?}"
    );
    assert!(home
        .directory
        .is_device_enrolled(&device.public_key())
        .is_none());

    // The exact code confirms it, and only then does anything exist.
    let confirmed = home
        .directory
        .confirm_enrollment(
            &home.admin,
            pending.enrollment_id,
            &pending.confirmation_code,
            now,
        )
        .expect("the exact code confirms the enrolment");
    assert_eq!(confirmed.principal_id, pending.principal_id);
    assert_eq!(
        home.directory.role_of(&pending.principal_id),
        Some(kid_role())
    );
    assert!(!home
        .table
        .list_for_principal(&pending.principal_id)
        .is_empty());
    assert!(home
        .directory
        .is_device_enrolled(&device.public_key())
        .is_some());

    // A revoked name is burned for good: a later redemption cannot produce it, and re-granting
    // a role to it does not un-revoke it.
    home.directory
        .revoke_member(&home.admin, &pending.principal_id)
        .expect("revoke the redeemed principal");
    assert!(home.directory.is_revoked_principal(&pending.principal_id));

    let second_invite = home
        .directory
        .mint_and_register_invite(
            &home.keypair(),
            &home.admin,
            "wss://relay.example.invalid",
            kid_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect("mint a second invite");
    let second_device = DeviceKeypair::generate().expect("second device key");
    let second_pending = home
        .directory
        .redeem_invite(&second_invite, &second_device.public_key(), None, now)
        .expect("the second invite is redeemable");
    assert_ne!(
        second_pending.principal_id, pending.principal_id,
        "a revoked principal id must never be minted again"
    );
    assert!(!home
        .directory
        .is_revoked_principal(&second_pending.principal_id));

    home.directory
        .grant_role(&home.admin, &pending.principal_id, kid_role(), &[])
        .expect("re-granting a role is allowed");
    assert!(
        home.directory.is_revoked_principal(&pending.principal_id),
        "the revoked name stays burned even if a role is granted to it again"
    );

    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M4 — the latches survive a restart
// ---------------------------------------------------------------------------------------

/// **M4.** Single-use invites, membership and the first-admin latch were memory-only, so a
/// restart re-armed `bootstrap_admin` and let a consumed invite be registered again.
///
/// With a [`FileHouseholdStore`] every latch is written on every mutation. This test drops the
/// directory, builds a brand new one over the same file with a brand new grant table, and proves
/// every latch still holds.
#[tokio::test]
async fn m4_the_household_latches_survive_a_restart() {
    let home = start_home().await;
    let now = Utc::now();

    // A private directory under the OS temp dir, removed when the test finishes.
    let dir = std::env::temp_dir().join(format!(
        "totem-relay-m4-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("create the temp dir");
    let state_path = dir.join("household.json");
    let store: Arc<dyn HouseholdStore> = Arc::new(FileHouseholdStore::new(state_path.clone()));

    let hub_public_key = home.hub_public_key;
    let admin = principal("/people/admin-restart");
    let admin_device = DeviceKeypair::generate().expect("admin device key");
    let member = principal("/people/member-restart");
    let member_device = DeviceKeypair::generate().expect("member device key");
    let redeemed_device = DeviceKeypair::generate().expect("redeemed device key");
    let invite_id;
    let invite;
    let redeemed_principal;

    {
        // A table of this directory's own. Sharing `home.table` would now be refused outright:
        // the first-admin latch reads the LIVE grant table, so a second household can never be
        // bootstrapped over a table that already has an admin (M9).
        let first_table = Arc::new(totem_core::GrantTable::new());
        let first_tree = Arc::new(totem_core::PathTree::new());
        let first_schemas = Arc::new(totem_core::SchemaRegistry::new());
        let directory = HouseholdDirectory::with_store(
            Arc::clone(&first_table),
            Arc::clone(&first_tree),
            Arc::clone(&first_schemas),
            hub_public_key,
            Arc::clone(&store),
        )
        .expect("build the first directory");

        directory
            .bootstrap_admin_with_device(&admin, &admin_device.public_key(), now)
            .expect("bootstrap the admin");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("grant the member role");
        directory
            .enroll_device(&admin, &member, &member_device.public_key(), now)
            .expect("enrol the member device");

        invite = directory
            .mint_and_register_invite(
                &home.keypair(),
                &admin,
                "wss://relay.example.invalid",
                kid_role(),
                ChronoDuration::hours(1),
                now,
            )
            .expect("mint and register an invite");
        invite_id = invite.invite_id;

        let pending = directory
            .redeem_invite(&invite, &redeemed_device.public_key(), None, now)
            .expect("redeem the invite");
        redeemed_principal = pending.principal_id.clone();
        directory
            .confirm_enrollment(&admin, pending.enrollment_id, &pending.confirmation_code, now)
            .expect("confirm the enrolment");

        directory
            .revoke_member(&admin, &member)
            .expect("revoke the member");
    }

    assert!(
        std::fs::metadata(&state_path)
            .map(|meta| meta.len() > 0)
            .unwrap_or(false),
        "the store must actually have written something"
    );

    // --- Restart: a brand new grant table, tree and registry, and the same file. ---
    let table = Arc::new(totem_core::GrantTable::new());
    let tree = Arc::new(totem_core::PathTree::new());
    let schemas = Arc::new(totem_core::SchemaRegistry::new());
    let restarted = HouseholdDirectory::with_store(
        Arc::clone(&table),
        Arc::clone(&tree),
        Arc::clone(&schemas),
        hub_public_key,
        Arc::clone(&store),
    )
    .expect("reload the directory from disk");

    // The first-admin latch is still set.
    let intruder = principal("/people/intruder-admin");
    let relatch = restarted.bootstrap_admin(&intruder);
    assert!(
        matches!(relatch, Err(totem_relay::RelayError::Household(_))),
        "the first-admin latch must survive a restart, got {relatch:?}"
    );
    assert_eq!(restarted.role_of(&admin), Some(HouseholdRole::Admin));
    assert_eq!(restarted.role_of(&intruder), None);

    // The consumed invite can be neither re-registered nor re-redeemed.
    let re_register = restarted.register_invite(&invite);
    assert!(
        matches!(re_register, Err(totem_relay::RelayError::Invite(_))),
        "a consumed invite must not be registrable again, got {re_register:?}"
    );
    let fresh_device = DeviceKeypair::generate().expect("fresh device key");
    let re_redeem = restarted.redeem_invite(&invite, &fresh_device.public_key(), None, now);
    assert!(
        matches!(re_redeem, Err(totem_relay::RelayError::Invite(_))),
        "a consumed invite must not be redeemable again, got {re_redeem:?}"
    );
    assert_eq!(
        restarted.invite_status(&invite_id),
        Some(InviteStatus::Consumed)
    );

    // Enrolled devices survive.
    let admin_record = restarted
        .is_device_enrolled(&admin_device.public_key())
        .expect("the admin's device survived the restart");
    assert!(!admin_record.revoked);
    let redeemed_record = restarted
        .is_device_enrolled(&redeemed_device.public_key())
        .expect("the redeemed device survived the restart");
    assert_eq!(redeemed_record.principal_id, redeemed_principal);
    assert!(!redeemed_record.revoked);

    // Revocations survive, and the revoked member's device is revoked with them.
    assert!(restarted.is_revoked_principal(&member));
    assert_eq!(restarted.role_of(&member), None);
    let member_record = restarted
        .is_device_enrolled(&member_device.public_key())
        .expect("the member's device record survived the restart");
    assert!(
        member_record.revoked,
        "a revoked member's device key must still be revoked after a restart"
    );
    assert!(!member_record.remote_allowed);

    assert!(
        restarted.pending_enrollments().is_empty(),
        "a confirmed enrolment must not come back as pending"
    );

    let _ = std::fs::remove_dir_all(&dir);
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M5 — critical schemas come from the registry
// ---------------------------------------------------------------------------------------

/// **M5.** Locks, garage doors and alarms were protected from non-admins by a four-word
/// block-list and by mount timing, so alarms, valves and relay switches that drive garage
/// openers were reachable.
///
/// The registry is now authoritative. Three custom `Critical` schemas an adapter might register
/// are compiled against, and a Thing mounted **after** the roles were compiled is denied to a
/// Kid and a Guest and requires an Admin's approval from a Member — unless an Admin mints an
/// explicit `ThingId`-pinned grant.
#[tokio::test]
async fn m5_critical_schemas_are_denied_to_kids_and_guests_and_ask_for_members() {
    let home = start_home().await;
    let kid = principal("/people/kid-1");
    let guest = principal("/people/guest-1");
    let member = principal("/people/member-1");
    home.directory
        .grant_role(&home.admin, &kid, kid_role(), &[])
        .expect("grant the kid role");
    home.directory
        .grant_role(&home.admin, &guest, guest_role(), &[])
        .expect("grant the guest role");
    home.directory
        .grant_role(&home.admin, &member, HouseholdRole::Member, &[])
        .expect("grant the member role");

    // Things mounted AFTER the roles were compiled, on schemas registered in the registry.
    let alarm_schema = schema("alarm.arm@1");
    let valve_schema = schema("valve.control@1");
    let garage_schema = schema("relay.garage_opener@1");
    let alarm_thing = home
        .tree
        .register_owned(
            p("/zones/alpha/alarm-1"),
            vec![alarm_schema.clone()],
            vec![],
            home.owner.clone(),
        )
        .expect("mount the alarm");
    let valve_thing = home
        .tree
        .register_owned(
            p("/zones/alpha/valve-1"),
            vec![valve_schema.clone()],
            vec![],
            home.owner.clone(),
        )
        .expect("mount the valve");
    let garage_thing = home
        .tree
        .register_owned(
            p("/zones/alpha/garage-1"),
            vec![garage_schema.clone()],
            vec![],
            home.owner.clone(),
        )
        .expect("mount the garage opener");

    // `newly_mounted` distinguishes the Thing that existed when the roles were compiled from
    // the ones mounted afterwards: core's newly-mounted-Thing protection downgrades a
    // non-pinned `Allow` to `Ask` for a `Critical` schema whatever `follow_new` says.
    let cases = [
        (
            "the pre-existing front door",
            home.lock_alpha,
            p("/zones/alpha/lock-1"),
            home.lock.clone(),
            false,
        ),
        (
            "a newly mounted alarm",
            alarm_thing,
            p("/zones/alpha/alarm-1"),
            alarm_schema.clone(),
            true,
        ),
        (
            "a newly mounted valve",
            valve_thing,
            p("/zones/alpha/valve-1"),
            valve_schema.clone(),
            true,
        ),
        (
            "a newly mounted garage opener",
            garage_thing,
            p("/zones/alpha/garage-1"),
            garage_schema.clone(),
            true,
        ),
    ];

    for (label, thing_id, path, schema_name, newly_mounted) in &cases {
        for (who, role) in [(&kid, "kid"), (&guest, "guest")] {
            for action in [BusAction::Request, BusAction::Receive, BusAction::Emit] {
                assert!(
                    matches!(
                        home.evaluate(who, action, *thing_id, path, schema_name, SafetyClass::Critical),
                        GrantDecision::Deny(_)
                    ),
                    "a {role} must be denied {action:?} on {label}"
                );
            }
        }
        assert!(
            matches!(
                home.evaluate(
                    &member,
                    BusAction::Request,
                    *thing_id,
                    path,
                    schema_name,
                    SafetyClass::Critical
                ),
                GrantDecision::Ask { .. }
            ),
            "a member must need an admin's approval to actuate {label}"
        );
        let receive = home.evaluate(
            &member,
            BusAction::Receive,
            *thing_id,
            path,
            schema_name,
            SafetyClass::Critical,
        );
        if *newly_mounted {
            assert!(
                matches!(receive, GrantDecision::Ask { .. }),
                "a newly mounted {label} must need an admin's approval even to be read"
            );
        } else {
            assert!(
                matches!(receive, GrantDecision::Allow { .. }),
                "a member may read the state of {label}"
            );
        }
        assert!(
            matches!(
                home.evaluate(
                    &member,
                    BusAction::Emit,
                    *thing_id,
                    path,
                    schema_name,
                    SafetyClass::Critical
                ),
                GrantDecision::Deny(_)
            ),
            "a member must never hold Emit on {label}"
        );
    }

    // The only silent route is an explicit, id-pinned grant an Admin mints for one Thing.
    home.directory
        .grant_member_pinned_critical(
            &home.admin,
            &member,
            &garage_thing,
            &garage_schema,
            BusAction::Request,
        )
        .expect("an admin may pin one Thing for a member");
    assert!(
        matches!(
            home.evaluate(
                &member,
                BusAction::Request,
                garage_thing,
                &p("/zones/alpha/garage-1"),
                &garage_schema,
                SafetyClass::Critical
            ),
            GrantDecision::Allow { .. }
        ),
        "the pinned grant must make exactly that Thing silent for that member"
    );
    // ...and it does not leak to the neighbouring valve, nor to a Kid or a Guest.
    assert!(
        matches!(
            home.evaluate(
                &member,
                BusAction::Request,
                valve_thing,
                &p("/zones/alpha/valve-1"),
                &valve_schema,
                SafetyClass::Critical
            ),
            GrantDecision::Ask { .. }
        ),
        "a pin on one Thing must not widen a member's access to another"
    );
    for who in [&kid, &guest] {
        assert!(
            matches!(
                home.evaluate(
                    who,
                    BusAction::Request,
                    garage_thing,
                    &p("/zones/alpha/garage-1"),
                    &garage_schema,
                    SafetyClass::Critical
                ),
                GrantDecision::Deny(_)
            ),
            "an explicit Deny must win over a member's pin for a kid or a guest"
        );
    }
    // And a Kid can never be given a pin at all.
    let kid_pin = home.directory.grant_member_pinned_critical(
        &home.admin,
        &kid,
        &garage_thing,
        &garage_schema,
        BusAction::Request,
    );
    assert!(
        matches!(kid_pin, Err(totem_relay::RelayError::Household(_))),
        "a kid must never receive a pinned critical grant, got {kid_pin:?}"
    );
    // Nor may a pin ever cover Emit.
    let emit_pin = home.directory.grant_member_pinned_critical(
        &home.admin,
        &member,
        &garage_thing,
        &garage_schema,
        BusAction::Emit,
    );
    assert!(
        matches!(emit_pin, Err(totem_relay::RelayError::Household(_))),
        "a pinned critical grant must never cover Emit, got {emit_pin:?}"
    );

    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M6 — provenance headers and the per-role remote flag
// ---------------------------------------------------------------------------------------

/// **M6.** Forwarded headers passed straight through the tunnel and the hub called from
/// loopback, so a relayed request looked local and a remote peer could assert its own client
/// address.
///
/// Every client-asserted provenance header is now stripped, the hub stamps its own
/// `X-Totem-Transport: remote`, `X-Totem-Auth: remote` and `X-Totem-Device-Key`, and a Guest is
/// local-only until an Admin opts them in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m6_spoofed_provenance_headers_are_stripped_and_a_guest_is_local_only_by_default() {
    let home = start_home().await;

    // --- Spoofed provenance headers never reach the local server. ---
    let local = start_recording_local_server(4).await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);
    let token = home.mint_token(&member, GrantTarget::PathGlob(PathGlob::any()));
    let ticket = home.ticket_for(&device).expect("ticket");

    let relay = start_hostile_relay(HostileMode::Tap).await;
    let hub = start_hub_with(&home, &relay.relay_url(), |config| {
        config.local_addr = local.addr.to_string();
    })
    .await;
    let (tunnel, _proxy) = start_client(&home, &relay.relay_url(), rebuild_device(&device), ticket).await;

    let response = tunnel
        .request(TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: vec![
                ("Authorization".to_string(), format!("Bearer {token}")),
                ("Forwarded".to_string(), "for=203.0.113.9".to_string()),
                ("X-Forwarded-For".to_string(), "203.0.113.9".to_string()),
                ("X-Forwarded-Host".to_string(), "evil.invalid".to_string()),
                ("X-Real-IP".to_string(), "203.0.113.9".to_string()),
                ("True-Client-IP".to_string(), "203.0.113.9".to_string()),
                ("CF-Connecting-IP".to_string(), "203.0.113.9".to_string()),
                ("X-Totem-Transport".to_string(), "local".to_string()),
                ("X-Totem-Auth".to_string(), "local".to_string()),
                (
                    "X-Totem-Device-Key".to_string(),
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                ),
                ("Accept".to_string(), "application/json".to_string()),
            ],
            body: Vec::new(),
        })
        .await
        .expect("the tunneled request reaches the local server");
    assert_eq!(response.status(), 200);

    let heads = local.heads();
    assert_eq!(heads.len(), 1, "the local server saw exactly one request");
    let head = &heads[0];
    let lower = head.to_ascii_lowercase();
    for forbidden in [
        "forwarded:",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-real-ip",
        "true-client-ip",
        "cf-connecting-ip",
    ] {
        assert!(
            !lower.contains(forbidden),
            "{forbidden} must never reach the local server, got:\n{head}"
        );
    }
    assert!(
        !lower.contains("x-totem-transport: local"),
        "a client must never be able to claim a local transport, got:\n{head}"
    );
    assert!(
        !lower.contains("x-totem-auth: local"),
        "a client must never be able to claim local authentication, got:\n{head}"
    );
    assert!(
        head.contains("X-Totem-Transport: remote"),
        "the hub must mark the request as remote, got:\n{head}"
    );
    assert!(
        head.contains("X-Totem-Auth: remote"),
        "the hub must record remote authentication in provenance, got:\n{head}"
    );
    assert!(
        head.contains(&format!(
            "X-Totem-Device-Key: {}",
            device.public_key().to_b64()
        )),
        "the hub must name the enrolled device that sent the request, got:\n{head}"
    );
    assert!(
        !head.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        "the client's forged device-key header must be gone, got:\n{head}"
    );
    assert!(
        head.contains(&format!("Authorization: Bearer {token}")),
        "the credential the gate approved must survive, got:\n{head}"
    );

    tunnel.shutdown().await;
    hub.shutdown().await;

    // --- A Guest is local-only until an Admin opts them in. ---
    let guest = principal("/people/guest-1");
    let guest_device = DeviceKeypair::generate().expect("guest device key");
    home.enrol_ok(&guest, guest_role(), &guest_device);

    let record = home
        .directory
        .is_device_enrolled(&guest_device.public_key())
        .expect("the guest's device is enrolled");
    assert!(
        !record.remote_allowed,
        "a Guest must default to remote_allowed = false"
    );
    assert_eq!(home.directory.remote_allowed(&guest), Some(false));
    assert!(
        home.ticket_for(&guest_device).is_err(),
        "a local-only guest must never be issued an admission ticket"
    );

    let authenticator = home.authenticator();
    assert!(
        !authenticator.remote_allowed(&guest_device.public_key()),
        "the hub's authenticator must refuse a local-only guest"
    );
    assert!(
        !authenticator.is_device_enrolled(&DeviceKeypair::generate().expect("k").public_key()),
        "an unenrolled device is never enrolled"
    );

    // Even a live credential for the guest's own principal is refused while remote is off.
    let guest_token = home.mint_token(&guest, GrantTarget::PathGlob(PathGlob::any()));
    assert!(
        authenticator
            .check_credential(
                &guest_device.public_key(),
                Some(&format!("Bearer {guest_token}"))
            )
            .is_err(),
        "the hub must refuse a local-only guest even with a valid credential"
    );

    // An Admin opts them in, and only then does the relay path open.
    home.directory
        .set_remote_allowed(&home.admin, &guest, true)
        .expect("the admin opts the guest in");
    assert!(home.directory.remote_allowed(&guest) == Some(true));
    assert!(authenticator.remote_allowed(&guest_device.public_key()));
    assert!(
        home.ticket_for(&guest_device).is_ok(),
        "an opted-in guest may be issued a ticket"
    );
    assert!(authenticator
        .check_credential(
            &guest_device.public_key(),
            Some(&format!("Bearer {guest_token}"))
        )
        .is_ok());

    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// L1 / L3 — key rotation and no secret accessor
// ---------------------------------------------------------------------------------------

/// **L1.** The hub had one permanent identity key and `secret_bytes()` exposed it.
/// **L3.** Session keys were copied through unwiped temporaries and `SessionKeys` fields were
/// `pub`.
///
/// `HubKeyring::rotate_noise_key` now advances the epoch while keeping the hub id — so every
/// invite already in circulation stays valid — and the previous generation is still accepted
/// until `retire_previous`. There is no `secret_bytes()`, no `SessionKeys` type, and no `Debug`
/// impl that renders key material.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l1_noise_key_rotation_has_a_grace_window_and_no_secret_bytes_accessor() {
    let home = start_home().await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);

    // --- The API that was deliberately removed is still gone. ---
    assert!(
        !CRYPTO_SOURCE.contains("fn secret_bytes"),
        "crypto must not expose a secret_bytes() accessor"
    );
    assert!(
        !CRYPTO_SOURCE.contains("struct SessionKeys"),
        "session keys must not live in a pub-field struct"
    );

    // --- Rotation advances the epoch and keeps the hub id. ---
    let mut keyring: HubKeyring = home.keyring();
    let old_noise = home.hub_noise_pubkey;
    assert_eq!(keyring.active().key_epoch(), 1);
    keyring
        .rotate_noise_key()
        .expect("rotating the noise key must succeed");
    assert_eq!(keyring.active().key_epoch(), 2);
    assert_eq!(
        keyring.previous().map(|kp| kp.key_epoch()),
        Some(1),
        "the previous generation must be kept for the grace window"
    );
    assert_eq!(
        keyring.active().hub_id(),
        home.hub_id,
        "a noise rotation must not change the hub id, or every invite would break"
    );
    let new_noise = keyring.active().x25519_public_key();
    assert_ne!(new_noise, old_noise, "the noise static really did change");
    assert_eq!(
        keyring.previous().map(|kp| kp.x25519_public_key()),
        Some(old_noise)
    );

    // No `Debug` impl renders key material.
    let identity_secret = keyring.active().export_identity_key_material();
    let noise_secret = keyring.active().export_noise_key_material();
    let rendered = format!(
        "{:?} {:?} {:?}",
        keyring,
        keyring.active(),
        keyring.active().identity()
    );
    for (what, secret) in [
        ("the identity secret", identity_secret.to_vec()),
        ("the noise secret", noise_secret.to_vec()),
    ] {
        assert!(
            find(rendered.as_bytes(), &secret).is_none(),
            "a Debug impl rendered {what}"
        );
        assert!(
            find(rendered.as_bytes(), &totem_relay::wire::encode_b64(&secret).into_bytes())
                .is_none(),
            "a Debug impl rendered {what} as base64url"
        );
    }

    // --- The grace window really accepts a client pinned to the old key. ---
    let relay = start_relay(roomy_relay_config())
        .await
        .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);
    let rotated_epoch = keyring.active().key_epoch();
    let rotated_keypair =
        HubKeypair::from_key_material(&identity_secret, &noise_secret, rotated_epoch);
    // A ticket is single use, so each client below needs its own.
    let old_ticket = home
        .directory
        .issue_relay_ticket(&rotated_keypair, &device.public_key(), Utc::now())
        .expect("the ticket is still issued under the unchanged identity");
    let new_ticket = home
        .directory
        .issue_relay_ticket(&rotated_keypair, &device.public_key(), Utc::now())
        .expect("a second ticket for the same device");
    // The keyring — with its previous generation — is what the hub serves with.
    let hub = connect_hub(home.hub_config(&relay_url), keyring, home.authenticator())
        .await
        .expect("connect the rotated hub");

    // A phone that downloaded its invite yesterday still pins the OLD noise key.
    let mut old_pin = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("the old-pin client dials the relay");
    old_pin
        .admit(&home.hub_id, old_ticket)
        .await
        .expect("the ticket is admitted");
    let transport = old_pin
        .noise_handshake(&old_noise, &device)
        .await
        .expect("the hub must still accept the previous noise generation");
    assert!(
        transport.remote_static_pubkey().is_some(),
        "the handshake authenticated the hub"
    );
    assert!(
        !format!("{transport:?}").contains("secret"),
        "a transport Debug impl must not mention key material"
    );

    // --- And a REAL `ClientTunnel` pinned to the OLD key works too (M5). ---
    //
    // The raw client above runs Noise by hand; this is the code path a phone actually takes. The
    // relay names the *rotated* key, so the pin check can only pass because the hub signed its
    // previous generation into the registration proof and the relay passed it on — and the
    // handshake then runs against the pinned (old) key, which the hub's keyring still answers.
    let real_ticket = home
        .directory
        .issue_relay_ticket(&rotated_keypair, &device.public_key(), Utc::now())
        .expect("a ticket for the real client tunnel");
    let mut old_pin_config = home.client_config(&relay_url, rebuild_device(&device), real_ticket);
    old_pin_config.hub_noise_pubkey = old_noise;
    let real_tunnel = ClientTunnel::connect(old_pin_config)
        .await
        .expect("a real ClientTunnel pinned to the previous generation must connect");
    assert!(!real_tunnel.is_closed());
    real_tunnel.shutdown().await;

    // And a client pinned to the NEW key works too.
    let mut new_pin = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("the new-pin client dials the relay");
    new_pin
        .admit(&home.hub_id, new_ticket)
        .await
        .expect("the ticket is admitted");
    new_pin
        .noise_handshake(&new_noise, &device)
        .await
        .expect("the active generation must be accepted");

    hub.shutdown().await;

    // --- Retiring the previous generation closes the grace window. ---
    let mut retired: HubKeyring = home.keyring();
    retired.rotate_noise_key().expect("rotate");
    retired.retire_previous();
    assert!(retired.previous().is_none());
    let retired_identity = retired.active().export_identity_key_material();
    let retired_noise = retired.active().export_noise_key_material();
    let retired_epoch = retired.active().key_epoch();
    let retired_keypair =
        HubKeypair::from_key_material(&retired_identity, &retired_noise, retired_epoch);
    let ticket = home
        .directory
        .issue_relay_ticket(&retired_keypair, &device.public_key(), Utc::now())
        .expect("ticket");
    let hub = connect_hub(home.hub_config(&relay_url), retired, home.authenticator())
        .await
        .expect("connect the retired hub");

    let mut stale = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("the stale-pin client dials the relay");
    stale
        .admit(&home.hub_id, ticket)
        .await
        .expect("the ticket is admitted");
    let outcome = stale.noise_handshake(&old_noise, &device).await;
    assert!(
        outcome.is_err(),
        "once the grace window is closed, the previous noise generation must be refused"
    );

    hub.shutdown().await;
    relay.shutdown().await;
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// H-2 — a cascade-revoked admin keeps no directory authority
// ---------------------------------------------------------------------------------------

/// **H-2 (Fable 5.2).** Administrative authority was read from the cached
/// [`MemberRecord::role`], so revoking an admin left every downstream member — and every
/// downstream *admin* — with a record that still said `Admin`. The cascade in the grant table
/// follows one parent grant per installed grant, so it could not be relied on to remove the
/// downstream grants either.
///
/// This reproduces the exact A -> B -> C chain: root bootstraps A, A delegates Admin to B, B
/// delegates Admin to C, and then root revokes A. Afterwards C must hold no authority at all:
/// it cannot confirm an enrolment, enrol a device, mint an invite, or revoke A.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2c_revoking_an_admin_cascades_through_the_whole_delegation_chain() {
    let home = start_home().await;
    let now = Utc::now();

    // The chain: root -> A -> B -> C, each link an Admin delegation from the previous one.
    let a = principal("/people/admin-a");
    let b = principal("/people/admin-b");
    let c = principal("/people/admin-c");
    home.directory
        .grant_role(&home.admin, &a, HouseholdRole::Admin, &[])
        .expect("the household admin delegates Admin to A");
    home.directory
        .grant_role(&a, &b, HouseholdRole::Admin, &[])
        .expect("A delegates Admin to B");
    home.directory
        .grant_role(&b, &c, HouseholdRole::Admin, &[])
        .expect("B delegates Admin to C");

    let c_device = DeviceKeypair::generate().expect("C's device key");
    home.directory
        .enroll_device(&c, &c, &c_device.public_key(), now)
        .expect("C enrols its own device while it is still an admin");

    // Before the revocation C really is an admin.
    let stranger = principal("/people/stranger");
    assert!(home
        .directory
        .grant_role(&c, &stranger, HouseholdRole::Member, &[])
        .is_ok());

    // Root revokes A. The whole chain below A must go with it.
    home.directory
        .revoke_member(&PrincipalId::root(), &a)
        .expect("root revokes A");

    for (who, label) in [(&a, "A"), (&b, "B"), (&c, "C")] {
        assert_eq!(
            home.directory.role_of(who),
            None,
            "{label}'s member record must be gone after the cascade"
        );
        assert!(
            home.directory.is_revoked_principal(who),
            "{label} must be in the revoked set"
        );
        assert!(
            home.table
                .list_for_principal(who)
                .iter()
                .all(|grant| grant.effect == GrantEffect::Deny),
            "{label} must hold no live Allow grant after the cascade"
        );
        assert!(
            home.directory.verify_member_live(who).is_err(),
            "{label} must not read as a live member"
        );
    }

    // C's enrolled device is revoked with it, so no admission ticket can ever be issued again.
    let record = home
        .directory
        .is_device_enrolled(&c_device.public_key())
        .expect("C's device record survives");
    assert!(record.revoked, "a cascade-revoked admin's device must be revoked");
    assert!(
        home.directory
            .issue_relay_ticket(&home.keypair(), &c_device.public_key(), now)
            .is_err(),
        "no admission ticket may be issued for a cascade-revoked device"
    );

    // --- C can no longer do any of the four things an admin can do. ---
    let pending_device = DeviceKeypair::generate().expect("a device to enrol");
    let invite = home
        .directory
        .mint_and_register_invite(
            &home.keypair(),
            &home.admin,
            "wss://relay.example.invalid",
            kid_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect("the real admin mints an invite");
    let pending = home
        .directory
        .redeem_invite(&invite, &pending_device.public_key(), None, now)
        .expect("redeem the invite");

    assert!(
        matches!(
            home.directory.confirm_enrollment(
                &c,
                pending.enrollment_id,
                &pending.confirmation_code,
                now
            ),
            Err(totem_relay::RelayError::Unauthorized(_))
        ),
        "a cascade-revoked admin must not confirm an enrolment"
    );
    assert!(
        matches!(
            home.directory
                .enroll_device(&c, &c, &pending_device.public_key(), now),
            Err(totem_relay::RelayError::Unauthorized(_))
        ),
        "a cascade-revoked admin must not enrol a device"
    );
    assert!(
        home.directory
            .mint_and_register_invite(
                &home.keypair(),
                &c,
                "wss://relay.example.invalid",
                kid_role(),
                ChronoDuration::hours(1),
                now
            )
            .is_err(),
        "a cascade-revoked admin must not mint an invite"
    );
    assert!(
        matches!(
            home.directory.revoke_member(&c, &a),
            Err(totem_relay::RelayError::Household(_))
        ),
        "a cascade-revoked admin must not revoke anybody"
    );

    // The surviving household admin is unaffected.
    assert_eq!(home.directory.role_of(&home.admin), Some(HouseholdRole::Admin));
    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// M9 — the first-admin latch survives losing the state file
// ---------------------------------------------------------------------------------------

/// **M9.** The first-admin latch read the persisted state file and a sweep over the principals
/// the directory itself remembered. Deleting the state file lost both, so a fresh principal
/// could be bootstrapped as a *second* first admin over a table that already had one.
///
/// `GrantTable::has_any_non_root_admin` answers from the live table alone, so the latch holds
/// with no state file at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9_the_first_admin_latch_survives_a_deleted_state_file() {
    let table = Arc::new(totem_core::GrantTable::new());
    let tree = Arc::new(totem_core::PathTree::new());
    let schemas = Arc::new(totem_core::SchemaRegistry::new());
    let keypair = HubKeypair::generate().expect("hub keypair");
    let now = Utc::now();

    let dir = std::env::temp_dir().join(format!(
        "totem-relay-m9-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("create the temp dir");
    let state_path = dir.join("household.json");
    let store: Arc<dyn HouseholdStore> = Arc::new(FileHouseholdStore::new(state_path.clone()));

    let admin = principal("/people/first-admin");
    let admin_device = DeviceKeypair::generate().expect("admin device key");
    {
        let directory = HouseholdDirectory::with_store(
            Arc::clone(&table),
            Arc::clone(&tree),
            Arc::clone(&schemas),
            keypair.ed25519_public_key(),
            Arc::clone(&store),
        )
        .expect("build the directory");
        directory
            .bootstrap_admin_with_device(&admin, &admin_device.public_key(), now)
            .expect("bootstrap the first admin");
    }
    assert!(state_path.exists(), "the store wrote a state file");

    // The state file is gone — a restore from backup, a truncated disk, an operator mistake.
    std::fs::remove_file(&state_path).expect("delete the state file");

    let empty_store: Arc<dyn HouseholdStore> = Arc::new(FileHouseholdStore::new(state_path.clone()));
    let amnesiac = HouseholdDirectory::with_store(
        Arc::clone(&table),
        Arc::clone(&tree),
        Arc::clone(&schemas),
        keypair.ed25519_public_key(),
        empty_store,
    )
    .expect("build a directory that remembers nothing");
    assert!(amnesiac.members().is_empty(), "the directory really is empty");

    let intruder = principal("/people/intruder-admin");
    let relatch = amnesiac.bootstrap_admin(&intruder);
    assert!(
        matches!(relatch, Err(totem_relay::RelayError::Household(_))),
        "the first-admin latch must survive a deleted state file, got {relatch:?}"
    );
    assert!(
        table.has_any_non_root_admin(),
        "the live table still shows a household admin"
    );
    assert_eq!(amnesiac.role_of(&intruder), None);

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------
// M4 — the loopback relay policy threads through mint, register and redeem
// ---------------------------------------------------------------------------------------

/// **M4.** `mint_and_register_invite_with_policy` minted a loopback `ws://` invite and then
/// handed it to `register_invite`, which verified it with the strict `wss://`-only policy — so
/// the invite it had just minted was refused. Redemption had the same hole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_the_loopback_policy_threads_through_mint_register_and_redeem() {
    let table = Arc::new(totem_core::GrantTable::new());
    let tree = Arc::new(totem_core::PathTree::new());
    let schemas = Arc::new(totem_core::SchemaRegistry::new());
    let keypair = HubKeypair::generate().expect("hub keypair");
    let now = Utc::now();
    let directory = HouseholdDirectory::with_schemas(
        Arc::clone(&table),
        Arc::clone(&tree),
        Arc::clone(&schemas),
        keypair.ed25519_public_key(),
    );
    let admin = principal("/people/loopback-admin");
    directory
        .bootstrap_admin(&admin)
        .expect("bootstrap the admin");

    let loopback = "ws://127.0.0.1:8080";

    // With the policy on, mint + register + redeem all succeed.
    let invite = directory
        .mint_and_register_invite_with_policy(
            &keypair,
            &admin,
            loopback,
            true,
            kid_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect("a loopback invite must mint and register under its own policy");
    assert_eq!(invite.relay_url, loopback);
    assert_eq!(directory.invite_status(&invite.invite_id), Some(InviteStatus::Pending));

    let device = DeviceKeypair::generate().expect("device key");
    let pending = directory
        .redeem_invite_with_policy(&invite, &device.public_key(), None, true, now)
        .expect("a loopback invite must redeem under its own policy");
    assert_eq!(directory.invite_status(&invite.invite_id), Some(InviteStatus::Consumed));
    directory
        .confirm_enrollment(&admin, pending.enrollment_id, &pending.confirmation_code, now)
        .expect("the admin confirms the enrolment");

    // Without the policy, every step refuses the loopback URL.
    let strict = directory
        .mint_and_register_invite_with_policy(
            &keypair,
            &admin,
            loopback,
            false,
            kid_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect_err("a loopback invite must be refused when the policy is off");
    assert!(
        matches!(
            strict,
            totem_relay::RelayError::RelayUrl(_) | totem_relay::RelayError::Invite(_)
        ),
        "expected a relay-url refusal, got {strict:?}"
    );

    // And a minted loopback invite cannot be redeemed without the policy either.
    let second = directory
        .mint_and_register_invite_with_policy(
            &keypair,
            &admin,
            loopback,
            true,
            kid_role(),
            ChronoDuration::hours(1),
            now,
        )
        .expect("mint a second loopback invite");
    let other_device = DeviceKeypair::generate().expect("another device key");
    let refused = directory
        .redeem_invite_with_policy(&second, &other_device.public_key(), None, false, now)
        .expect_err("redeeming a loopback invite without the policy must fail");
    assert!(
        matches!(refused, totem_relay::RelayError::Invite(_)),
        "expected an invite refusal, got {refused:?}"
    );
    // The invite is still redeemable under the policy it was minted with: a refused attempt must
    // not have consumed it.
    assert_eq!(directory.invite_status(&second.invite_id), Some(InviteStatus::Pending));
    directory
        .redeem_invite_with_policy(&second, &other_device.public_key(), None, true, now)
        .expect("the invite is still redeemable under its own policy");
}

// ---------------------------------------------------------------------------------------
// M7 — a newly registered Critical schema reaches existing members
// ---------------------------------------------------------------------------------------

/// **M7, probe 1.** A `ThingId`-pinned `Allow` is *not* coverage.
///
/// The refresh used to treat any live `Request` grant naming the newly `Critical` schema as
/// "already covered", so an admin's opt-in pin on one Thing suppressed the `/**` `Ask` for
/// every other Thing in the house. `vault.open@1` is registered `Critical` after the Member's
/// role was compiled, the admin pins it on `t1`, and the refresh must still install the `/**`
/// `Ask` so a second Thing `t2` needs an admin's approval — while `t1` stays silently allowed.
///
/// Both Things are ones the home mounted *before* the roles were compiled, so core's
/// newly-mounted-Thing protection cannot mask the gap this test is about: the only thing that
/// changes between the two evaluations is the `/**` `Ask` the refresh installs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7a_a_thing_pinned_allow_never_counts_as_critical_coverage() {
    let home = start_home().await;
    let now = Utc::now();
    let member = principal("/people/member-pinned-coverage");
    home.directory
        .grant_role(&home.admin, &member, HouseholdRole::Member, &[])
        .expect("grant the member role");

    // An adapter registers a brand new privileged surface after the role was compiled.
    let late = schema("vault.open@1");
    home.schemas
        .register(
            totem_core::Schema::new(late.clone(), json!({})).with_safety(SafetyClass::Critical),
        )
        .expect("register the late critical schema");

    // `t1` is the Thing the admin opts in; `t2` is an unrelated Thing in another room.
    let pinned_thing = home.lock_alpha;
    let pinned_path = p("/zones/alpha/lock-1");
    let other_thing = home.sensor_beta;
    let other_path = p("/zones/beta/sensor-1");

    // The admin opts one Thing in, which is the only silent route for a Member.
    home.directory
        .grant_member_pinned_critical(
            &home.admin,
            &member,
            &pinned_thing,
            &late,
            BusAction::Request,
        )
        .expect("an admin may pin one thing");

    // Before the refresh the *other* Thing is silently allowed: the Member's broad `/**` /
    // `Any` `Request` grant covers it and the pin covers nothing here.
    let before = home.evaluate(
        &member,
        BusAction::Request,
        other_thing,
        &other_path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(before, GrantDecision::Allow { .. }),
        "before the refresh the unpinned thing is silently allowed: {before:?}"
    );

    let installed = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("refresh the critical grants");
    assert!(
        !installed.is_empty(),
        "a ThingId-pinned Allow must never suppress the /** Ask"
    );

    // The pin keeps working for the Thing it names…
    let pinned = home.evaluate(
        &member,
        BusAction::Request,
        pinned_thing,
        &pinned_path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(pinned, GrantDecision::Allow { .. }),
        "the pinned thing must stay allowed: {pinned:?}"
    );
    // …and everything else now needs an admin's approval.
    let after = home.evaluate(
        &member,
        BusAction::Request,
        other_thing,
        &other_path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(after, GrantDecision::Ask { .. }),
        "a newly registered critical schema must be an Ask on every unpinned thing: {after:?}"
    );

    // Idempotent: the `/**` `Ask` this refresh installed is genuine coverage.
    let again = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("a second refresh");
    assert!(again.is_empty(), "the refresh must be idempotent, installed {again:?}");

    home.shutdown();
}

/// **M7, probe 2.** A single-room extra is *not* coverage either.
///
/// An extra naming `Exact(vault.open@1)` was granted for one room while the schema was not yet
/// registered `Critical`, so it compiled as an ordinary `Allow`. After the schema is registered
/// `Critical` and the refresh runs, every *other* room must become an `Ask` — the narrow extra
/// covers one room and says nothing about the rest of the house.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7b_a_single_room_extra_never_counts_as_critical_coverage() {
    let home = start_home().await;
    let now = Utc::now();
    let member = principal("/people/member-room-coverage");
    let late = schema("vault.open@1");

    // Both Things were mounted before the role was compiled, so core's newly-mounted-Thing
    // protection cannot stand in for the `/**` `Ask` this test is about.
    let alpha_thing = home.sensor_alpha;
    let alpha_path = p("/zones/alpha/sensor-1");
    let beta_thing = home.sensor_beta;
    let beta_path = p("/zones/beta/sensor-1");

    // The schema is not registered at all yet, so the extra compiles as a plain `Allow`.
    let extra = [RoleGrantRequest {
        action: BusAction::Request,
        target: GrantTarget::PathGlob(PathGlob::new("/zones/alpha/**").expect("room glob")),
        schema: SchemaPattern::Exact(late.clone()),
        effect: GrantEffect::Allow,
    }];
    let outcome = home
        .directory
        .grant_role(&home.admin, &member, HouseholdRole::Member, &extra)
        .expect("grant the member role with a room extra");
    assert!(
        outcome.omissions.is_empty(),
        "the extra must compile before the schema is critical: {:?}",
        outcome.omissions
    );

    // Now the adapter registers it as the privileged surface it is.
    home.schemas
        .register(
            totem_core::Schema::new(late.clone(), json!({})).with_safety(SafetyClass::Critical),
        )
        .expect("register the late critical schema");

    let before = home.evaluate(
        &member,
        BusAction::Request,
        beta_thing,
        &beta_path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(before, GrantDecision::Allow { .. }),
        "before the refresh the other room is silently allowed: {before:?}"
    );

    let installed = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("refresh the critical grants");
    assert!(
        !installed.is_empty(),
        "a single-room extra must never suppress the /** Ask"
    );

    let after = home.evaluate(
        &member,
        BusAction::Request,
        beta_thing,
        &beta_path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(after, GrantDecision::Ask { .. }),
        "another room must become an Ask once the schema is critical: {after:?}"
    );

    // The room the extra named is untouched by the refresh: a narrower target still wins.
    let alpha = home.evaluate(
        &member,
        BusAction::Request,
        alpha_thing,
        &alpha_path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(alpha, GrantDecision::Allow { .. }),
        "the room the extra named must keep its own decision: {alpha:?}"
    );

    let again = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("a second refresh");
    assert!(again.is_empty(), "the refresh must be idempotent, installed {again:?}");

    home.shutdown();
}

/// **M7, probe 3.** A *narrow* `Deny` is not coverage either — for a Kid or a Guest.
///
/// Fable's probe: a Kid and a Guest, each scoped to rooms `alpha` and `beta`, are delegated a
/// room extra for a schema that is not registered yet — `Allow Request /zones/beta/**` plus
/// `Deny Request /zones/alpha/**` on `vault.open@1`. The schema then becomes `Critical`.
///
/// The Kid/Guest arm of the refresh used to accept *any* live `Deny` for the action and schema as
/// "already covered", so the room-sized `Deny` on `alpha` suppressed the `/**` `Deny` for
/// `Request` — and `beta`, which the extra allows, stayed silently reachable on a newly
/// privileged surface. Coverage must mean the very grant this method would install: an explicit
/// `Deny` on the whole tree (`/**`).
///
/// Both Things were mounted before the roles were compiled, so core's newly-mounted-Thing
/// protection cannot mask the gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c_a_narrow_deny_never_counts_as_critical_coverage_for_kid_or_guest() {
    let home = start_home().await;
    let now = Utc::now();
    let kid = principal("/people/kid-narrow-deny-coverage");
    let guest = principal("/people/guest-narrow-deny-coverage");
    let late = schema("vault.open@1");

    // Fable's exact probe: one room allowed, the other room denied, on a schema that is not
    // registered yet — so the extras compile as ordinary grants.
    let extra = [
        RoleGrantRequest {
            action: BusAction::Request,
            target: GrantTarget::PathGlob(PathGlob::new("/zones/beta/**").expect("beta glob")),
            schema: SchemaPattern::Exact(late.clone()),
            effect: GrantEffect::Allow,
        },
        RoleGrantRequest {
            action: BusAction::Request,
            target: GrantTarget::PathGlob(PathGlob::new("/zones/alpha/**").expect("alpha glob")),
            schema: SchemaPattern::Exact(late.clone()),
            effect: GrantEffect::Deny,
        },
    ];

    let rooms = vec!["/zones/alpha".to_string(), "/zones/beta".to_string()];
    let kid_outcome = home
        .directory
        .grant_role(
            &home.admin,
            &kid,
            HouseholdRole::Kid {
                rooms: rooms.clone(),
            },
            &extra,
        )
        .expect("grant the kid role with the room extras");
    assert!(
        kid_outcome.omissions.is_empty(),
        "the kid's extras must compile before the schema is critical: {:?}",
        kid_outcome.omissions
    );
    let guest_outcome = home
        .directory
        .grant_role(
            &home.admin,
            &guest,
            HouseholdRole::Guest {
                rooms,
                expires_at: now + ChronoDuration::hours(2),
            },
            &extra,
        )
        .expect("grant the guest role with the room extras");
    assert!(
        guest_outcome.omissions.is_empty(),
        "the guest's extras must compile before the schema is critical: {:?}",
        guest_outcome.omissions
    );

    // The adapter now registers it as the privileged surface it is.
    home.schemas
        .register(
            totem_core::Schema::new(late.clone(), json!({})).with_safety(SafetyClass::Critical),
        )
        .expect("register the late critical schema");

    let beta_thing = home.sensor_beta;
    let beta_path = p("/zones/beta/sensor-1");

    // The gap the refresh exists to close: `beta` is silently allowed through the room extra.
    for who in [&kid, &guest] {
        let before = home.evaluate(
            who,
            BusAction::Request,
            beta_thing,
            &beta_path,
            &late,
            SafetyClass::Critical,
        );
        assert!(
            matches!(before, GrantDecision::Allow { .. }),
            "before the refresh {who} silently allows the new critical schema on beta: {before:?}"
        );
    }

    let installed = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("refresh the critical grants");
    // Exactly one `/**` `Deny` per bus action for `vault.open@1`, for each of the Kid and the
    // Guest: 7 actions x 2 principals = 14. A room-sized `Deny` must never stand in for one of
    // them, or the count drops to 12 and `beta` stays silently reachable.
    //
    // (`installed` itself is larger, because monotonic delegation re-installs each principal's
    // seven inherited `/principals/**` denies alongside the grants this method asked for; those
    // name `SchemaPattern::Any` and say nothing about the schema under test.)
    let critical_denies = [&kid, &guest]
        .iter()
        .flat_map(|who| home.table.list_for_principal(who))
        .filter(|grant| installed.contains(&grant.id))
        .filter(|grant| {
            grant.effect == GrantEffect::Deny
                && grant.target == GrantTarget::PathGlob(PathGlob::any())
                && matches!(&grant.schema, SchemaPattern::Exact(name) if name == &late)
        })
        .count();
    assert_eq!(
        critical_denies, 14,
        "a room-sized Deny must never suppress the /** Deny: installed {critical_denies}"
    );

    // Deny wins monotonically, so the narrower `Allow` on `beta` cannot reopen it.
    for who in [&kid, &guest] {
        let after = home.evaluate(
            who,
            BusAction::Request,
            beta_thing,
            &beta_path,
            &late,
            SafetyClass::Critical,
        );
        assert!(
            matches!(
                after,
                GrantDecision::Deny(DenyReason::ExplicitDeny { .. })
            ),
            "a newly registered critical schema must be an explicit deny for {who} on beta: \
             {after:?}"
        );
    }

    // Idempotent: the `/**` `Deny`s this refresh installed are genuine coverage.
    let again = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("a second refresh");
    assert!(again.is_empty(), "the refresh must be idempotent, installed {again:?}");

    home.shutdown();
}

/// **M7.** `compile_role` reads the live schema registry, so a `Critical` schema registered
/// *after* a Member's role was compiled had no `Ask` grant at all and the Member could actuate
/// it silently. `refresh_member_critical_grants` closes that gap for members that already exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7_a_newly_registered_critical_schema_becomes_an_ask_for_existing_members() {
    let home = start_home().await;
    let now = Utc::now();
    let member = principal("/people/member-late-schema");
    let kid = principal("/people/kid-late-schema");
    home.directory
        .grant_role(&home.admin, &member, HouseholdRole::Member, &[])
        .expect("grant the member role");
    home.directory
        .grant_role(&home.admin, &kid, kid_role(), &[])
        .expect("grant the kid role");

    // An adapter registers a brand new privileged surface after both roles were compiled.
    let late = schema("vault.open@1");
    home.schemas
        .register(
            totem_core::Schema::new(late.clone(), json!({}))
                .with_safety(SafetyClass::Critical),
        )
        .expect("register the late critical schema");
    // Evaluated against a Thing that was mounted *before* the roles were compiled, so the
    // newly-mounted-Thing protection cannot mask the gap this test is about: the only thing that
    // changed is the schema registry.
    let path = p("/zones/alpha/sensor-1");
    let thing = home.sensor_alpha;

    // Before the refresh, the Member's broad `Request` grant covers it with no approval at all.
    let before = home.evaluate(
        &member,
        BusAction::Request,
        thing,
        &path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(before, GrantDecision::Allow { .. }),
        "before the refresh the newly registered critical schema is silently allowed: {before:?}"
    );

    let installed = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("refresh the critical grants");
    assert!(!installed.is_empty(), "the refresh must install something");

    // After it, the Member needs an Admin's approval.
    let after = home.evaluate(
        &member,
        BusAction::Request,
        thing,
        &path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(after, GrantDecision::Ask { .. }),
        "a newly registered critical schema must become an Ask for an existing Member: {after:?}"
    );

    // And the Kid is denied outright.
    let kid_decision = home.evaluate(
        &kid,
        BusAction::Request,
        thing,
        &path,
        &late,
        SafetyClass::Critical,
    );
    assert!(
        matches!(kid_decision, GrantDecision::Deny(_)),
        "a newly registered critical schema must be denied to an existing Kid: {kid_decision:?}"
    );

    // Idempotent: a second refresh installs nothing.
    let again = home
        .directory
        .refresh_member_critical_grants(&home.admin, now)
        .expect("a second refresh");
    assert!(again.is_empty(), "the refresh must be idempotent, installed {again:?}");

    home.shutdown();
}

// ---------------------------------------------------------------------------------------
// L1 — a session the hub refuses is evicted at the relay, not left to the idle deadline
// ---------------------------------------------------------------------------------------

/// **L1.** When the hub refused a session because it was at `max_sessions`, it said nothing at
/// all: the relay kept the client's slot until its own idle deadline, so a peer that kept
/// joining could hold every `max_clients_per_hub` slot on the relay while the hub held none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l1b_a_session_the_hub_refuses_is_evicted_at_the_relay() {
    let home = start_home().await;
    let member = principal("/people/member-1");
    let device = DeviceKeypair::generate().expect("member device key");
    home.enrol_remote_ok(&member, HouseholdRole::Member, &device);

    let relay = start_relay(roomy_relay_config())
        .await
        .expect("start the real relay server");
    let relay_url = format!("ws://{}", relay.addr);

    // One session only, and a long handshake deadline so the first client keeps the permit.
    let hub = start_hub_with(&home, &relay_url, |config| {
        config.max_sessions = 1;
        config.handshake_timeout = Duration::from_secs(30);
    })
    .await;

    let first_ticket = home.ticket_for(&device).expect("first ticket");
    let mut first = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("the first client dials the relay");
    first
        .admit(&home.hub_id, first_ticket)
        .await
        .expect("the first client is admitted");
    assert!(
        wait_until(TEST_TIMEOUT, || hub.session_count() == 1).await,
        "the hub must hold the first session"
    );

    let second_ticket = home.ticket_for(&device).expect("second ticket");
    let mut second = raw_connect(&relay_url, totem_relay::wire::RelayRole::Client, true, None)
        .await
        .expect("the second client dials the relay");
    second
        .admit(&home.hub_id, second_ticket)
        .await
        .expect("the second client is admitted by the relay");

    let reason = second
        .wait_for_evicted(TEST_TIMEOUT)
        .await
        .expect("the hub must evict the session it refused");
    assert!(
        reason.contains("session"),
        "the eviction reason must be coarse, got {reason:?}"
    );
    assert_eq!(hub.session_count(), 1, "the first session is untouched");

    hub.shutdown().await;
    relay.shutdown().await;
    home.shutdown();
}
