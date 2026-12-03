//! `totem-relay`: household multi-user access plus an end-to-end encrypted remote relay for
//! Totem.
//!
//! # Default posture: LAN-only, authenticated, never internet-exposed
//!
//! **A Totem hub is never internet-exposed by default.** Out of the box it binds localhost/LAN
//! only, opens no public listener, performs no UPnP or port forwarding, and makes **no** relay
//! connection. Everything in this crate that could put a household on the public internet is
//! therefore **opt-in and off by default**:
//!
//! * [`HubTunnelConfig::enabled`] is `false` in [`HubTunnelConfig::default`]; while it is
//!   `false`, [`hub_tunnel::connect`] refuses to dial *before* any socket is opened
//!   ([`RelayError::Config`]).
//! * [`RelayConfig::enabled`] is `false` in [`RelayConfig::default`]; while it is `false`,
//!   [`start_relay`], [`RelayServer::new`] and [`RelayServer::serve`] refuse to bind or accept
//!   ([`RelayError::Config`]). The documented way to turn a relay on is
//!   [`RelayConfig::self_hosted`], which enables it *and* pins an allow-list of hub ids.
//! * [`HouseholdRole::default_remote_allowed`] is `false` for **every** role — Admin, Member,
//!   Kid and Guest alike — so no member may reach the hub over the relay until an Admin opts
//!   that member in with [`HouseholdDirectory::set_remote_allowed`].
//!
//! **LAN-only does not mean unauthenticated.** A request that arrives over the LAN still carries
//! a capability token and is still checked by `totem-server` against the `totem-core` grant
//! table; household roles, grants and revocation apply exactly as they do for a relayed request.
//! Turning remote access off never turns authentication off.
//!
//! The per-IP, admission and keepalive hardening described below applies to a relay and a tunnel
//! the owner has explicitly enabled. It is the defence for the opt-in mode, not a substitute for
//! the default posture.
//!
//! This crate is the clean-room, self-hostable replacement for a hosted "cloud relay"
//! service. It is built from two independent halves that share nothing but the wire format
//! in [`wire`]:
//!
//! # 1. Household roles and scoped invites
//!
//! [`household`] compiles human household roles (`Admin`, `Member`, `Kid`, `Guest`) into
//! least-privilege `totem-core` [`totem_core::Grant`]s against the hub's live schema registry,
//! and [`invite`] mints single-use, time-limited `totem://join?...` onboarding URIs (and their
//! QR payloads) so a family phone or tablet can be enrolled without ever being handed the
//! hub's root token. Redemption never lets the redeemer choose an identity, and never admits
//! a device until an Admin confirms a code.
//!
//! # 2. End-to-end encrypted remote relay
//!
//! [`relay_server`] is a stateless WebSocket rendezvous server. It forwards *opaque*
//! frames between a client and a home hub by hub id and never learns anything else: no
//! plaintext HTTP request, no SSE event, no bearer token, no device state.
//!
//! [`hub_tunnel`] dials *out* to the relay from the home network, so no router port is ever
//! opened. [`client_tunnel`] dials in from anywhere, pins the home hub's Ed25519 identity
//! key and completes a Noise XK handshake before deriving session keys, so a hostile or
//! curious relay can neither read, tamper with, replay nor man-in-the-middle the session.
//!
//! The cryptographic core is [`crypto`]: Noise `Noise_XK_25519_ChaChaPoly_SHA256`, an
//! Ed25519-signed hub registration challenge, Ed25519-signed per-device admission tickets,
//! HKDF-SHA256 key derivation with per-direction keys, and ChaCha20-Poly1305 with strict
//! monotonic nonces and replay rejection.
//!
//! # What the relay can and cannot see
//!
//! **The session is end-to-end encrypted; the metadata is not hidden from the relay.** The
//! relay is a transport, and it necessarily observes:
//!
//! * both peers' IP addresses, and the permanent hub id each connection claims **inside the
//!   control plane** — never in the request line, so it cannot leak into a proxy access log or
//!   a `Referer` header;
//! * how many clients a household has, when each connects, and how long each session lasts;
//! * the **padded bucket size** of each frame and its per-direction counter — never the exact
//!   length of a payload, because every application payload is padded to a fixed bucket before
//!   it is sealed;
//! * per-event timing, which in a home is a strong signal about when people are awake;
//! * a stable per-device identifier. Noise XK encrypts the client's static key, so the relay
//!   never learns a device's *key* — but every admission ticket carries a fixed
//!   `SHA-256(device public key)`, which the relay verifies and forwards to the hub, so a relay
//!   can link all of one device's sessions together across reconnects. Tickets are pseudonymous,
//!   not anonymous.
//!
//! It never sees a plaintext HTTP request, a response, a bearer token, a device state or a
//! schema payload: all of those travel inside AEAD-sealed frames. "End-to-end encrypted,
//! metadata visible to the relay" is the accurate claim, and it is the one this crate makes.
//! A deployment that needs the metadata hidden too has to run its own relay.
//!
//! # Deployment: per-IP limits need the real client address
//!
//! [`RelayConfig::max_connections_per_ip`], [`RelayConfig::max_handshakes_per_ip_per_minute`]
//! and [`RelayConfig::max_hubs_per_ip`] are keyed by the peer address the relay's own listener
//! reports (canonicalised, so an IPv4 peer on a dual-stack `[::]` listener gets its own bucket
//! rather than sharing one `::ffff:0:0/64`). They are only meaningful when TLS terminates
//! **in** [`RelayServer`] or when a trusted, PROXY-protocol-aware front end preserves the client
//! address: behind a plain reverse proxy every household shares the proxy's address, so one
//! busy household can spend the whole per-IP allowance and lock the others out.
//!
//! [`RelayConfig::per_ip_limits`] ([`PerIpLimitsPolicy`], default
//! [`PerIpLimitsPolicy::Auto`]) enforces exactly that: the per-IP limits apply when TLS
//! terminates in the relay or the peer is loopback, and are bypassed on a non-loopback cleartext
//! connection so a shared proxy bucket can never lock a household out. An operator whose front
//! end does supply the real client address sets [`PerIpLimitsPolicy::Always`]; one who wants the
//! limits off entirely sets [`PerIpLimitsPolicy::Disabled`]. In every case the global bounds,
//! [`RelayConfig::allowed_hub_ids`] — see [`RelayConfig::self_hosted`], the recommended
//! constructor for a self-hosted relay — the signed hub proof and the signed admission tickets
//! still apply.
//!
//! # Rules
//!
//! - The relay is a transport, never a policy point: it holds no grants and makes no
//!   authorization decision. Every tunneled request is still checked by `totem-server`
//!   against the `totem-core` grant table, so there is no privileged endpoint.
//! - The hub tunnel is a transparent byte pipe for HTTP. It never interprets a payload, so
//!   it cannot become a second, weaker authorization surface.
//! - Secrets never travel as events and never reach the relay. Bearer tokens exist only
//!   inside AEAD-sealed frames.
//! - A relayed request is always marked as remote and always names the enrolled device that
//!   sent it, so a loopback socket can never be mistaken for a local client.
//!
//! [`totem_core::Grant`]: ../totem_core/struct.Grant.html

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod client_tunnel;
pub mod crypto;
pub mod error;
pub mod household;
pub mod http1;
pub mod hub_tunnel;
pub mod invite;
pub mod relay_server;
pub mod wire;

pub use error::RelayError;

// Household roles, grants, enrolment, remote-access policy and persistence.
pub use household::{
    compile_role, critical_schemas, standard_schemas, CompiledRole, EnrolledDevice,
    FileHouseholdStore, GrantOmission, HouseholdDirectory, HouseholdManager, HouseholdRole,
    HouseholdStore, InviteStatus, MemberRecord, MemoryHouseholdStore, PendingEnrollment,
    PersistedHouseholdState, PersistedInvite, RoleGrantOutcome, RoleGrantRequest,
    MAX_ENROLLED_DEVICES, MAX_ENROLLMENT_TTL, MAX_EXTRA_GRANTS, MAX_GUEST_TTL,
    MAX_PENDING_ENROLLMENTS, MAX_PENDING_INVITES, MAX_REMEMBERED_INVITES, MAX_ROLE_GRANTS,
    MAX_ROLE_ROOMS, RELAY_TICKET_TTL,
};

// Invites and the out-of-band confirmation code.
pub use invite::{
    confirmation_code_hkdf, confirmation_code_info, derive_confirmation_code, HouseholdInvite,
    INVITE_HOST, INVITE_SCHEME, INVITE_SECRET_LEN, INVITE_SIGNING_DOMAIN, INVITE_VERSION,
    MAX_INVITE_ROOMS, MAX_INVITE_ROOM_LEN, MAX_INVITE_TTL, MAX_JOIN_URI_LEN, MAX_QR_PAYLOAD_BYTES,
};

// Device keys, hub keys, Noise XK and the admission ticket a relay verifies.
pub use crypto::{
    client_ticket_payload, hub_challenge_payload, is_low_order_x25519, pad_payload,
    sign_hub_challenge, sign_hub_challenge_for_keyring, sign_hub_challenge_with_previous,
    unpad_payload, verify_client_ticket, verify_ed25519_signature, verify_hub_challenge,
    ClientAdmissionTicket, DeviceKeypair, DevicePublicKey, HubIdentityKeypair, HubKeypair,
    HubKeyring, HubRegistrationProof, NoiseInitiator, NoiseResponder, NoiseStaticKeypair,
    NoiseTransport, TicketIdReplayCache, TransportRole, VerifiedClientTicket,
    VerifiedHubRegistration, CLIENT_TICKET_DOMAIN, CONFIRMATION_CODE_DOMAIN, HUB_CHALLENGE_DOMAIN,
    KEY_LEN, MAX_NOISE_MESSAGE_BYTES, MAX_PAD_BUCKET, MAX_PADDED_PAYLOAD_BYTES, MAX_TICKET_TTL,
    NOISE_PATTERN, NOISE_PROLOGUE, PAD_BUCKETS, PAD_LEN_PREFIX_LEN, SIGNATURE_LEN, TICKET_ID_LEN,
    TICKET_REPLAY_CACHE_CAPACITY,
};

// The relay rendezvous server: admission control, routing, eviction and embedding.
pub use relay_server::{
    start_relay, PerIpLimitsPolicy, RelayConfig, RelayServer, RelayServerConfig, RelayShutdown,
    RelayStats, RunningRelay,
};

// The home hub side: device policy, the credential gate and the outbound tunnel.
pub use hub_tunnel::{
    connect as connect_hub_tunnel, DeviceAuthenticator, EnrolledDeviceAuthenticator,
    GrantTableSessionGate, HouseholdDeviceAuthenticator, HubTunnelConfig, PermissiveSessionGate,
    RunningHubTunnel, SessionGate,
};

// The remote client side: admission, key pinning, Noise XK and the loopback proxy.
pub use client_tunnel::{
    start_local_proxy, ClientTunnel, ClientTunnelConfig, RunningProxy, TunnelHttpRequest,
    TunnelHttpResponse,
};

// Relayed-request provenance and the bounded HTTP/1.1 primitives both endpoints share.
pub use http1::{
    is_spoofable_header, read_request, stamp_relayed_headers, stamp_relayed_transport,
    strip_spoofable_headers, write_error_response, write_relayed_request, write_request,
    write_response_chunk, write_response_end, write_response_head, HttpRequest, ParsedRequest,
    ResponseReader, RELAYED_MARKER, SPOOFABLE_HEADERS, TOTEM_AUTH_HEADER, TOTEM_DEVICE_KEY_HEADER,
    TOTEM_TRANSPORT_HEADER,
};

// The tunneled message shapes, the relay control plane and the wire encoding both endpoints
// share.
pub use wire::{
    build_relay_url, decode_b64, decode_hub_to_client, encode_b64, encode_client_keepalive,
    encode_hub_keepalive, encode_hub_to_client, hub_id_from_public_key, is_loopback_host,
    is_relay_control_frame, noise_message_len, noise_step_kind, parse_relay_query,
    redact_query, relay_url_host, relay_url_scheme, relay_tls_client_config, relay_tls_connector,
    root_store_from_pem, sanitize_untrusted_text, tls_server_name, validate_hub_id,
    validate_relay_url, websocket_connector, FrameHeader, HttpRequestHead, HttpResponseHead,
    NoiseHandshakeFrame, RelayControl, RelayRole, RelayToClient, RelayToHub, SessionId,
    TunnelMessage, AEAD_NONCE_LEN, AEAD_TAG_LEN, DIR_CLIENT_TO_HUB, DIR_HUB_TO_CLIENT, DIR_NONE,
    FRAME_HEADER_LEN, FRAME_MAGIC, HUB_ID_LEN, KIND_NOISE_MSG1, KIND_NOISE_MSG2, KIND_NOISE_MSG3,
    KIND_SEALED, MAX_BODY_CHUNK_BYTES, MAX_FRAME_BYTES, MAX_FRAME_COUNTER, MAX_HEAD_BYTES,
    MAX_HEADER_COUNT, MAX_LOCAL_HEAD_BYTES, MAX_LOGGED_TEXT_BYTES, MAX_NOISE_HANDSHAKE_FRAME_LEN,
    MAX_PLAINTEXT_BYTES, MAX_RELAY_CONTROL_BYTES, MAX_RELAY_MESSAGE_BYTES, MAX_RELAY_URL_LEN,
    MAX_REQUEST_BODY_BYTES, MAX_SEALED_FRAME_BYTES, MAX_TUNNEL_STREAMS, MSG_GOODBYE,
    MSG_HTTP_REQUEST, MSG_HTTP_RESPONSE_BODY, MSG_HTTP_RESPONSE_END, MSG_HTTP_RESPONSE_HEAD,
    MSG_STREAM_RESET, NOISE_MSG1_LEN, NOISE_MSG2_LEN, NOISE_MSG3_LEN, NOISE_STEP_1, NOISE_STEP_2,
    NOISE_STEP_3, PROTOCOL_VERSION, QUERY_HUB_ID, QUERY_ROLE, RELAY_CLIENT_PREFIX_LEN,
    RELAY_CONTROL_MAGIC, RELAY_CONTROL_VERSION, RELAY_HUB_PREFIX_LEN, RELAY_PATH, RELAY_TAG_CLIENT_KEEPALIVE,
    RELAY_TAG_HUB_KEEPALIVE, RELAY_TAG_HUB_TO_CLIENT, RELAY_TAG_PEER_JOINED, RELAY_TAG_PEER_LEFT,
    RELAY_TAG_TO_CLIENT_ERROR, RELAY_TAG_TO_CLIENT_FRAME, RELAY_TAG_TO_HUB_FRAME, ROLE_CLIENT,
    ROLE_HUB,
};
