# totem-adapter-aladdin

A clean-room Totem adapter for cloud-connected garage doors, written against the pure
`PollAdapter` algebra in `totem-adapter-sdk`.

The adapter is a function, not a task. It turns a door-list HTTP response into `cover@1`
deltas, a `cover@1` request into the HTTP request that performs it, and a status observation
into the decision "confirmed / keep waiting / stop". It holds no credential, opens no socket,
reads no clock and takes no lock, so a recorded response replays to exactly the same deltas as
a live one.

## Status

Three wire surfaces are implemented, and they are **not** equally trustworthy:

| Mode | Trust |
| --- | --- |
| `AladdinApiMode::LegacyRest` (default) | this crate's own **placeholder** surface, unchanged from earlier releases. Not a vendor path. No command confirmation. |
| `AladdinApiMode::GenieOAuth2` | the Genie Partner API as the vendor's published partner documentation describes it: device-oriented `GET /devices`, `POST /devices/{id}/doors/{n}/command`, `x-api-key` + OAuth2 bearer. **Not exercised against a live account.** |
| `AladdinApiMode::GenieMobile` | the Aladdin Connect mobile API Gateway shape this crate was built to (`GET /devices`, `POST /devices/{id}/door/{n}/command`, integer `door_status`, numeric `fault`). **Not exercised against a live account.** |

The credential plumbing around both Genie modes is real and tested end to end against local
mocks: two separately sealed opaque handles, a vault-brokered OAuth2 refresh, host-side header
injection, and a `SafetyClass::Critical` command flow that is only answered once the device
itself reports the requested end state.

## The pure codec / host split

| Half | Where | What it owns |
| --- | --- | --- |
| Codec | `src/codec.rs`, always compiled | `poll_spec`, `decode_poll`, `encode_command`, `decode_command_response`, `command_verification`, `decode_verification` — values in, values out |
| Host | `src/host.rs`, feature `host` | identity, owned prefix, egress allowlist, the vault handles, the poll schedule, the confirmation timing, and the mount |

The codec returns an `HttpSpec` (a method plus a path relative to its own base URL) and a
list of `ThingDelta`s. The host validates the spec, resolves the origin, injects the
credentials, performs the request through its capability-gated egress broker, applies the
deltas, and measures how long a confirmation has been waiting. `tests/boundary_rules.rs` audits
the split mechanically: the codec may only import from a small allowlist and may not mention a
clock, a socket, a lock or a secret.

Because the codec never sees a token, the adapter can be mounted against a mock cloud and
a real vault in the same test, which is exactly what `tests/aladdin_e2e.rs`,
`tests/genie_oauth2_e2e.rs` and `tests/genie_mobile_e2e.rs` do.

## The three API modes

| Mode | Poll | Command | Status read used to confirm | Credentials |
| --- | --- | --- | --- | --- |
| `LegacyRest` (default) | `GET /v1/doors` | `POST /v1/doors/<id>/command` with `{"action":"open"\|"close"\|"stop"}` | none | one bearer handle |
| `GenieOAuth2` | `GET /devices` | `POST /devices/<device>/doors/<n>/command` with `{"command":"open"\|"close"}` | `GET /devices` | bearer handle + `x-api-key` handle |
| `GenieMobile` | `GET /devices` | `POST /devices/<device>/door/<n>/command` with `{"command_key":"OpenDoor"\|"CloseDoor"}` | `GET /devices` | bearer handle + `x-api-key` handle |

The Partner API is **device-oriented**: one `GET /devices` returns every device with its doors
nested. The decoder accepts that shape and also keeps reading a flat `{"doors":[…]}` list from
earlier fixtures, so a recording made against either revision replays identically. Field names
follow the vendor (`id`, `index`, `status`, `linkStatus`, `batteryLevel`), with
`device_id`/`door_number`/`battery_level` accepted as aliases.

The host's `api_base_url` may already carry a version segment (for example `…/v1`). The codec's
relative paths are **appended** to that base prefix — `https://host/v1` + `/devices` becomes
`https://host/v1/devices` — never resolved as an absolute path that would replace it.

Both Genie modes address a door by a **device id plus a door number**, while a bus key is a
single path segment. `DoorRef` is the one place that translation happens: it builds the segment
(`<device id>-<door number>`) and parses it back by splitting at the final `-`, so a device id
that itself ends in digits stays unambiguous. A key segment that carries no trailing
`-<digits>`, an out-of-range door number, or any byte outside the safe set never becomes a
request.

`AladdinConfig::with_api_mode` selects the mode, `build_aladdin_interpreter_with_mode` mounts
it, and `build_aladdin_adapter_with_broker` reads the mode, the confirmation timing, the
friendly path mapping and both credential handles from the configuration.

## A command is accepted, then confirmed

An HTTP 2xx from a door command means the cloud understood the request. It does **not** mean
the door moved. For both Genie modes an `open` or `close` therefore also produces a
`CommandVerification`: a status request for the host to repeat, how often, and for how long.
The host performs it and hands every observation back to
`AladdinCodec::decode_verification`, which decides as a pure function:

| Observation | Outcome |
| --- | --- |
| the requested end state (`closed` for close, `open` for open) | `Confirmed` — the command is answered with `confirmed: true` |
| a transitional state (`closing`, `opening`) | `Pending` — a progress fact is emitted and the host keeps waiting |
| `obstruction` | `Failed` with code `obstruction` |
| any `fault` | `Failed` with code `device_fault` |
| `link_status: not_config` | `Failed` with code `device_not_configured` |
| the opposite end state after the startup grace period | `Failed` with code `door_reversed` |
| nothing terminal before the timeout | the host answers `confirmation_timeout` |

An unconfirmed command is **never** reported as a success. A failure is an
`adapter.error@1` response carrying a stable code, and the fact that caused it (an
obstruction, a fault, a door that went back to `open`) is emitted on the bus first.

Defaults: a 45 s timeout and a 2 s poll interval (`AladdinConfig::with_confirm_timeout`,
`with_confirm_poll_interval`; the daemon exposes `confirm_timeout_secs` and
`confirm_poll_interval_ms`). The startup grace period defaults to **25 seconds**
(`AladdinConfig::with_startup_grace`; the daemon exposes `startup_grace_secs`). Genie openers
sound a UL-325 five second warning beep before moving and the cloud reports a new state only
after its next poll, so the historical three poll intervals (six seconds) falsely reported a
cleanly opening or closing door as `door_reversed`.

`LegacyRest` deliberately keeps the historical single-request behaviour and declares no
verification: its placeholder surface has no status read this crate can describe, and changing
it would silently alter every existing deployment.

## Door status vocabulary

The table below is **this crate's normalisation**, not a vendor list. It maps a state word onto
a `cover@1` payload:

| Word | `state` | `position` |
| --- | --- | --- |
| `open` | `open` | `1.0` |
| `opening` | `opening` | `0.5` |
| `closed` | `closed` | `0.0` |
| `closing` | `closing` | `0.5` |
| `stopped` | `stopped` | `0.5` |
| anything else | the word, lowercased | absent |

Transitional words report the midpoint because this crate is given no finer position, and an
unmapped word keeps its text while claiming no position at all, so an unknown state stays
visible downstream instead of being guessed.

The mobile surface reports integers instead of words:

| `door_status` | `state` | `position` | notes |
| --- | --- | --- | --- |
| `1` | `open` | `1.0` | |
| `2` | `opening` | `0.5` | |
| `3` | `open_timeout` | absent | reported as a fault |
| `4` | `closed` | `0.0` | |
| `5` | `closing` | `0.5` | |
| `6` | `closed_timeout` | absent | reported as a fault |
| `0`, `7`, anything else | `unknown` | absent | |

A timeout status claims no position: the door stopped somewhere the cloud cannot describe, and
guessing a position for it would be exactly the kind of invented fact a safety-critical cover
must never carry. Any non-zero `fault` sets `obstruction` and names the code in `fault`.

### `cover@1` payload

`CoverPayload` keeps its original four fields and adds five optional ones, all of which default
to "not reported" so an existing reader keeps working:

| Field | Meaning |
| --- | --- |
| `obstruction` | the device reported something in the door's path |
| `fault` | the device reported a fault; the text names it |
| `link_status` | vendor link word (`connected`, `paired`, `not_config`) |
| `battery_level` | battery percentage of a wireless door sensor |
| `confirmed` | the adapter observed the requested end state itself |

The last three of those are **state, never intent**: a command that asserts `obstruction`,
`fault` or `confirmed` is rejected instead of being acted on, so no caller can talk the adapter
into reporting a confirmation it never observed.

## The `SafetyClass::Critical` open/close flow

`cover@1` is classified `SafetyClass::Critical` because a garage door can crush, trap or
let someone into a building. The core enforces that, not the adapter:

- a **tainted LLM request** (an LLM-derived request carrying external taint) is denied
  inside the core and never reaches the adapter, let alone the cloud — but only when a
  matching grant carries the `deny_tainted_llm` constraint, which is a grant decision and
  not a consequence of the safety class;
- an operator grant that is a **path glob rather than a pinned `ThingId`** is downgraded to
  `Ask`, so an open or close suspends until a human approves it;
- an **approval** performs the mode's command request with the host-injected credentials, and
  the reply comes back as a correlated `cover@1` `Response` that keeps its external taint —
  but only after the device itself reported the requested end state;
- a **denied** `Ask` produces a `Rejection` and no request is ever made.

The codec refuses to actuate on ambiguity: a payload carrying `tilt`, an unknown verb, a
non-finite or out-of-range `position`, an `action` that contradicts its own `position`, or one
of the adapter-owned safety fields is rejected before any request exists. The Genie surfaces
accept only `open` and `close`; `stop` is rejected there rather than sent to a vendor that does
not implement it.

## Setting up a real Genie Aladdin Connect account

The steps below describe the intended deployment. The credential handling in them is real, and
the Partner wire shape matches the published partner documentation, but none of it has been
exercised against a live account — work through the limitations under [Status](#status) before
enabling this in production.

1. **Create the OAuth2 client.** Genie onboards partners and issues a client id, a client
   secret, a partner API key and a base API URL. The public partner documentation
   describes the authorization-code flow and the refresh grant (see Sources). Totem does
   not perform the interactive login itself: run the authorization-code exchange once with
   the credentials Genie issued, and keep the resulting refresh token.
2. **Seal the credentials in the vault.** Use `totemd vault seal-oauth` for the refresh
   credential and `totemd vault seal-secret` for the partner API key. The OAuth credential is
   scoped to the adapter's own principal (`/adapters/aladdin`) and to the bare secret name
   behind your handle: a handle `secret://aladdin_oauth` is the bare name `aladdin_oauth`, not
   the slash-separated `adapters/aladdin/oauth` (a `/` is not a legal secret-name byte, and the
   egress broker rejects such a handle as an invalid placeholder). The credential carries the
   `token_url`, the `client_id`, the refresh token, the `allowed_hosts` it may be injected
   into, and an empty/expired access token so the first request refreshes immediately. The
   refresh token stays sealed inside the vault and never enters adapter memory. Seal the
   partner API key separately as its own secret and name it with
   `AladdinConfig::with_api_key_secret_handle`.

   ```sh
   totemd vault seal-oauth --config totem.toml \
     --adapter /adapters/aladdin --name aladdin_oauth \
     --token-url https://auth.example.com/oauth2/token \
     --allowed-host api.example.com \
     --refresh-token-env TOTEM_GENIE_REFRESH_TOKEN
   ```
3. **Point the configuration at the API origin.** Build an `AladdinConfig` with the API
   origin, the opaque `secret://` handles and an egress rule that permits only that host.
   The origin below is a placeholder: the real base API URL is issued by Genie per partner.

   ```rust,ignore
   use totem_adapter_aladdin::codec::AladdinApiMode;
   use totem_adapter_aladdin::host::{build_aladdin_adapter_with_broker, AladdinConfig};
   use totem_adapter_sdk::totem_core::EgressRule;

   let config = AladdinConfig::new(
       "https://partners.example.com/v1",
       "secret://aladdin_oauth",
       EgressRule::HostPattern { hosts: vec!["partners.example.com".to_string()] },
   )?
   .with_api_key_secret_handle("secret://aladdin_api_key")?
   .with_initial_doors(["dev-1-1"])?
   .with_api_mode(AladdinApiMode::GenieOAuth2);

   // The API mode, both handles and the confirmation timing travel inside the configuration.
   let interpreter = build_aladdin_adapter_with_broker(
       config,
       broker, // Arc<EgressBroker> built with EgressBroker::with_http_oauth over the store
   )?;
   ```

   The base URL above is a placeholder: the real partner base URL is issued per partner. With
   that base, the poll is `https://partners.example.com/v1/devices`.

   `AladdinConfig::into_host_bindings` and `into_parts` deliberately do **not** carry the
   confirmation timing or the friendly path mapping, so a host that assembles bindings itself
   should use `into_codec_parts` and `build_aladdin_interpreter_with_codec`.

   A raw token pasted into the configuration is rejected before anything is mounted: both
   handles must be opaque `secret://` references.
4. **Let the host refresh.** In `GenieOAuth2` mode the handle names a vault-brokered OAuth2
   credential. When the access token is close to expiry the host's OAuth broker invokes
   `totem_adapter_vault::HttpOAuthRefresher`, seals whatever it returns (including a rotated
   refresh token), and injects the result as `Authorization: Bearer <token>`. The adapter only
   ever names the handle. If no credential is registered for the handle, the poll fails closed
   with `auth_unavailable` and no request is made at all — there is no unauthenticated
   fallback.

   `HttpOAuthRefresher` supports both shapes: a JSON-brokered refresh
   (`{"refresh_token":"…"}` to a broker) when no client id or client secret is configured, and
   the RFC 6749 form-urlencoded refresh grant otherwise. It refuses a non-HTTPS endpoint other
   than loopback, never follows redirects, and bounds the request at 15 seconds.

## What was verified and what was inferred

Verified against the public sources below:

- the OAuth2 refresh grant is a form-encoded `POST` to `/oauth2/token` carrying
  `grant_type=refresh_token`, `client_id` and `refresh_token`;
- the token response carries `access_token`, `token_type`, `expires_in` and, on rotation,
  a new `refresh_token` that must replace the old one;
- access tokens are short-lived (one hour in the documented example);
- every API call carries `Authorization: Bearer <access token>`;
- the documented door status vocabulary includes `open`, `opening`, `closed`, `closing`,
  `timeout_opening`, `timeout_closing` and `unknown`;
- door commands are `POST` requests carrying a JSON body;
- Genie documents an additional API-key header on every call.

- the Partner API is device-oriented: `GET /devices` returns devices, each with nested doors;
- a door command is `POST /devices/{deviceId}/doors/{doorIndex}/command` with a JSON body
  `{"command": "open"}` or `{"command": "close"}`;
- the documented door fields include `id`, `name`, `status`, `link_status` and a battery
  reading, and the documented link vocabulary includes `connected` and `not_config`;
- the vendor accepts only `open` and `close` for a door command.

**Inferred, not verified — treat as unconfirmed until checked against a real account:**

- **The `GenieMobile` body and integers.** `{"command_key":"OpenDoor"|"CloseDoor"}`, the
  `door_status` integer table and the numeric `fault` code come from the integration
  specification this crate was built to, not from the cited vendor documentation.
- **The `stopped` state word.** It is not in the published status vocabulary. The codec
  maps it to the midpoint like the other transitional words, which is a reasonable guess
  and not a documented value.
- **Polling cadence.** Genie recommends webhooks for state synchronisation and discourages
  frequent polling. This adapter is a poll adapter driven by clock ticks; a webhook-shaped
  `StreamAdapter` would be the better long-term fit.
- **Field spellings beyond the documented ones.** `door_number`/`doorNumber` and
  `battery_level` are accepted as aliases for `index` and `batteryLevel` so older recordings
  keep decoding; only the vendor spellings are documented.

### Known limitations of the published vendor API

- **A command reply is not an answer.** The vendor answers a door command with a bare `200`
  and no body; it only means the command was received, and the real state arrives later. Both
  Genie modes therefore ignore the reply for the answer and re-read the device list instead —
  but that status read is itself a poll, so a real deployment still wants webhooks.
- **The vendor accepts only `open` and `close`.** `stop` exists only on this crate's
  placeholder `LegacyRest` surface and is rejected before any request on the Genie modes.
- **The base URL may carry a version prefix.** A base of `https://host/v1` plus the codec's
  `/devices` resolves to `https://host/v1/devices`; the SDK appends the relative path to the
  base path rather than replacing it.
- **Confirmation costs requests.** Confirming a command re-reads `GET /devices` every
  `confirm_poll_interval_ms` until the end state is observed, on top of the ordinary poll. The
  vendor documents a default request quota on the order of ten thousand requests per day (plus
  a default rate limit) and recommends webhooks, so keep the poll interval and the clock-driven
  poll slow.

## Tests

| File | What it proves |
| --- | --- |
| `tests/boundary_rules.rs` | the codec stays pure, the host stays the only feature-gated surface, and `[dependencies]` holds no runtime client, server or core |
| `tests/aladdin_e2e.rs` | the placeholder `LegacyRest` path end to end against a mock cloud that demands a bearer token, including a dynamically discovered door that emits a Critical `cover@1` fact and accepts a root command |
| `tests/genie_oauth2_e2e.rs` | the Partner surface end to end: two sealed credentials injected by the host, the shipped `HttpOAuthRefresher` refreshing an expired access token, the device-oriented `/devices` paths, the nested-device status/link/battery mapping, the critical Ask flow, a close that is answered only once the device reports `closed`, a `confirmation_timeout`, a `door_reversed`, and fail-closed behaviour with no credential |
| `tests/genie_mobile_e2e.rs` | the mobile surface end to end: the integer status and fault mapping, a close confirmed by `door_status 4`, an obstruction that aborts the command with an error and emits the obstruction fact, a `confirmation_timeout`, and both opaque handles in the manifest |

The codec's own unit tests cover the door-reference grammar, both Genie decoders (nested
devices, the legacy flat list and the field aliases), the verification verdict table (including
its replay determinism), the friendly path mapping and the fact that no mode ever emits a spec
carrying a credential, a clock or I/O.

Both end-to-end files bind their mock servers to an ephemeral loopback port and use
placeholder tokens, keys and door ids only. Nothing in them proves the vendor's wire behaviour
against a live account.

## Sources

- Genie partner integration documentation (OAuth 2.0 flow, token endpoint, refresh grant,
  device discovery, door state values, command endpoint, webhook guidance, usage limits):
  <https://partners.dev.smartgarage.systems/>
- RFC 6749, section 6 (refreshing an access token):
  <https://datatracker.ietf.org/doc/html/rfc6749#section-6>
- RFC 6749, section 5.1 (successful token response fields):
  <https://datatracker.ietf.org/doc/html/rfc6749#section-5.1>
- **Inferred, not a documented fact:** the vendor's `/oauth2/token` path and the shape of its
  token responses are consistent with Amazon Cognito, so these two pages are background
  reading for the refresh grant. Nothing in the vendor documentation says Cognito is the
  identity provider, and this crate does not depend on it:
  <https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html>,
  <https://docs.aws.amazon.com/cognito/latest/developerguide/federation-endpoints-oauth-grants.html>
