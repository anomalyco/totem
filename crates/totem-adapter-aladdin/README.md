# totem-adapter-aladdin

A clean-room Totem adapter for cloud-connected garage doors, written against the pure
`PollAdapter` algebra in `totem-adapter-sdk`.

The adapter is a function, not a task. It turns a door-list HTTP response into `cover@1`
deltas, and a `cover@1` request into the HTTP request that performs it. It holds no
credential, opens no socket, reads no clock and takes no lock, so a recorded response
replays to exactly the same deltas as a live one.

## Status

`AladdinApiMode::GenieOAuth2` is a **placeholder wire shape**. The OAuth2 bearer-token
plumbing around it is real and tested: a vault-brokered refresh, host-side header injection
and the `SafetyClass::Critical` command flow all run end to end against a local mock. The
request and response shapes themselves — the paths, the command body, the reply body and the
status vocabulary — have **not** been confirmed against the vendor API and must be adjusted
before this mode is pointed at a real account. Every path, body and status word in this file
is this crate's own placeholder, not a verified vendor fact.

## The pure codec / host split

| Half | Where | What it owns |
| --- | --- | --- |
| Codec | `src/codec.rs`, always compiled | `poll_spec`, `decode_poll`, `encode_command`, `decode_command_response` — values in, values out |
| Host | `src/host.rs`, feature `host` | identity, owned prefix, egress allowlist, the vault handle, the poll schedule, and the single event loop |

The codec returns an `HttpSpec` (a method plus a path relative to its own base URL) and a
list of `ThingDelta`s. The host validates the spec, resolves the origin, injects the
credential, performs the request through its capability-gated egress broker, and applies
the deltas. `tests/boundary_rules.rs` audits the split mechanically: the codec may only
import from a small allowlist and may not mention a clock, a socket, a lock or a secret.

Because the codec never sees a token, the adapter can be mounted against a mock cloud and
a real vault in the same test, which is exactly what `tests/aladdin_e2e.rs` and
`tests/genie_oauth2_e2e.rs` do.

## The two API modes

The host chooses which cloud dialect the codec speaks; nothing else about the mount changes.
Every path in the table below is **this crate's own placeholder surface**, not a path the
vendor publishes — see "What was verified and what was inferred".

| Mode | Poll | Command | Credential |
| --- | --- | --- | --- |
| `AladdinApiMode::LegacyRest` (default) | `GET /v1/doors` (placeholder) | `POST /v1/doors/<id>/command` with `{"action":"open"\|"close"\|"stop"}` (placeholder) | a long-lived token sealed in the vault under the configured `secret://` handle |
| `AladdinApiMode::GenieOAuth2` | `GET /v2/doors` (placeholder) | `POST /v2/doors/<id>/command` with the same body (placeholder) | a vault-brokered OAuth2 credential whose short-lived access token the host refreshes |

Both modes emit the same `cover@1` payloads, so nothing downstream can tell them apart.
`AladdinConfig::with_api_mode` selects the mode, `build_aladdin_interpreter_with_mode`
mounts it, and `build_aladdin_adapter_with_broker` uses whatever the configuration says.

## Setting up a real Genie Aladdin Connect account

The steps below describe the intended deployment. The credential handling in them is real; the
wire shapes are the placeholders described under [Status](#status), so work through the
incompatibilities before enabling this against a live account.

1. **Create the OAuth2 client.** Genie onboards partners and issues a client id, a client
   secret, a partner API key and a base API URL. The public partner documentation
   describes the authorization-code flow and the refresh grant (see Sources). Totem does
   not perform the interactive login itself: run the authorization-code exchange once with
   the credentials Genie issued, and keep the resulting refresh token.
2. **Seal the credential in the vault.** Register an `OAuthCredential` with
   `totem_adapter_vault::OAuthBroker::register`, scoped to the adapter's own principal and
   to the bare secret name behind your handle (for example `secret://genie_oauth` becomes
   `genie_oauth`). The credential carries the `token_url`, the `client_id`, the access
   token, the refresh token, the scopes, the `allowed_hosts` it may be injected into, and
   its `expires_at`. The refresh token stays sealed inside the vault and never enters
   adapter memory.
3. **Point the configuration at the API origin.** Build an `AladdinConfig` with the API
   origin, the opaque `secret://` handle and an egress rule that permits only that host.
   The origin below is a placeholder: the real base API URL is issued by Genie per partner.

   ```rust,ignore
   use totem_adapter_aladdin::codec::AladdinApiMode;
   use totem_adapter_aladdin::host::{build_aladdin_adapter_with_broker, AladdinConfig};
   use totem_adapter_sdk::totem_core::EgressRule;

   let config = AladdinConfig::new(
       "https://api.aladdinconnect.example.com",
       "secret://genie_oauth",
       EgressRule::HostPattern { hosts: vec!["*.aladdinconnect.example.com".to_string()] },
   )?
   .with_initial_doors(["bay-1"])?
   .with_api_mode(AladdinApiMode::GenieOAuth2);

   // The API mode travels inside the configuration; the host reads it from there.
   let interpreter = build_aladdin_adapter_with_broker(
       config,
       broker, // Arc<EgressBroker> with an OAuthBroker over the same Arc<VaultStore>
   )?;
   ```

   `AladdinConfig::into_host_bindings` deliberately does **not** carry the API mode, so a host
   that assembles bindings itself must pass the mode to `build_aladdin_interpreter_with_mode`.

   A raw token pasted into the configuration is rejected before anything is mounted: the
   handle must be an opaque `secret://` reference.
4. **Let the host refresh.** In `GenieOAuth2` mode the handle names a vault-brokered OAuth2
   credential. When the access token is close to expiry the host's OAuth broker invokes the
   `OAuthRefresher` it was constructed with, seals whatever that refresher returns (including
   a rotated refresh token), and injects the result as `Authorization: Bearer <token>`. The
   adapter only ever names the handle. If no credential is registered for the handle, the poll
   fails closed with `auth_unavailable` and no request is made at all — there is no
   unauthenticated fallback.

   **This crate does not ship a refresher.** `totem-adapter-vault` ships only
   `DisabledOAuthRefresher`, so a deployment has to supply its own `OAuthRefresher`
   implementation; the refresh path in this crate's tests is exercised by a test-local
   refresher, not by production code.

## Door status vocabulary

The table below is **this crate's normalisation**, not the vendor's vocabulary. It maps a
state word this crate expects onto a `cover@1` payload:

| Word this crate maps | `state` | `position` |
| --- | --- | --- |
| `open` | `open` | `1.0` |
| `opening` | `opening` | `0.5` |
| `closed` | `closed` | `0.0` |
| `closing` | `closing` | `0.5` |
| `stopped` | `stopped` | `0.5` |
| anything else | the word, lowercased | absent |

Transitional words report the midpoint because this crate is given no finer position, and an
unmapped word keeps its text while claiming no position at all, so an unknown state stays
visible downstream instead of being guessed. The vendor's published status vocabulary is
`open`, `opening`, `timeout_opening`, `closed`, `closing`, `timeout_closing` and `unknown`:
the three `timeout_*` / `unknown` words are not in this crate's table and therefore fall into
the "anything else" row, and `stopped` is not a vendor word at all. A door id that is not one
safe path segment never becomes a thing, and a key outside `doors/<single segment>` never
becomes a request.

## The `SafetyClass::Critical` open/close flow

`cover@1` is classified `SafetyClass::Critical` because a garage door can crush, trap or
let someone into a building. The core enforces that, not the adapter:

- a **tainted LLM request** (an LLM-derived request carrying external taint) is denied
  inside the core and never reaches the adapter, let alone the cloud — but only when a
  matching grant carries the `deny_tainted_llm` constraint, which is a grant decision and
  not a consequence of the safety class;
- an operator grant that is a **path glob rather than a pinned `ThingId`** is downgraded to
  `Ask`, so an open or close suspends until a human approves it;
- an **approval** performs this crate's placeholder `POST /v2/doors/<id>/command` (or the
  `/v1` equivalent) with the host-injected bearer token, and the reply comes back as a
  correlated `cover@1` `Response` that keeps its external taint;
- a **denied** `Ask` produces a `Rejection` and no request is ever made.

The codec refuses to actuate on ambiguity: a payload carrying `tilt`, an unknown verb, a
non-finite or out-of-range `position`, or an `action` that contradicts its own `position`
is rejected before any request exists.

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
- door commands are `POST` requests carrying a JSON body.

**Inferred, not verified — treat as placeholders until checked against a real account:**

- **The exact path prefixes in this crate.** `/v1/doors` and `/v2/doors` (and the matching
  `/command` paths) are this crate's own shape. Genie's published partner API is
  device-oriented — `GET /devices`, `GET /devices/{deviceId}/doors/{doorIndex}` and
  `POST /devices/{deviceId}/doors/{doorIndex}/command` — and sits behind a partner-specific
  base URL. A real deployment needs the codec's paths and the door-key shape reconciled
  with that, or a thin path-shim in the host.
- **The command body field.** This crate sends `{"action": "open"}`; the published partner
  API sends `{"command": "open"}`.
- **The `stopped` state word.** It is not in the published status vocabulary. The codec
  maps it to the midpoint like the other transitional words, which is a reasonable guess
  and not a documented value.
- **The partner API key.** Genie documents an additional `X-API-KEY` header on every call.
  `HttpSpec` deliberately forbids an adapter from setting `x-api-key`, so the host would
  have to inject it — and `AuthInjection` currently carries a single header. Wiring a
  second host-owned header is an open item, not something this crate does today.
- **Polling cadence.** Genie recommends webhooks for state synchronisation and discourages
  frequent polling. This adapter is a poll adapter driven by clock ticks; a webhook-shaped
  `StreamAdapter` would be the better long-term fit.

### Known incompatibilities with the published vendor API

These five are inferred from the vendor's published partner documentation and were not
exercised against a live account. Each one is a real gap: the placeholder wire shape in this
crate would have to change before `GenieOAuth2` mode works against a real account.

- **The door list shape does not match.** The vendor returns a list of *devices*, each with
  nested `doors` keyed by a numeric `index` and a `status` word — not this crate's
  `{"doors":[{"id","state"}]}` shape. `decode_poll` would not decode a real discovery
  response, and door identity in this crate is a single opaque id segment rather than a
  `(deviceId, doorIndex)` pair.
- **The command reply has no body, and this crate would report a decode failure after the
  door has already moved.** The vendor answers a door command with a bare `200` and no body;
  it only means the command was received, and the real state arrives later over the webhook.
  This crate's `decode_command_response` expects a `{"id","state"}` object, so a real
  command would return a decode failure *after* the door had already been actuated. That is
  the worst kind of mismatch: an operator sees an error for a door that actually moved.
- **The vendor accepts only `open` and `close`.** The published command endpoint takes
  either `open` or `close` and nothing else, so this crate's mode table must not be read as
  implying the vendor supports `stop`. `stop` is this crate's own verb; sending it to a real
  account would be rejected.
- **No production OAuth refresher ships.** `totem-adapter-vault` ships only
  `DisabledOAuthRefresher`; the refresh path in this crate is exercised by a test-local
  `OAuthRefresher` against a mock token endpoint. Refresh is therefore **not** a shipped
  capability of this crate: a deployment must supply its own refresher.
- **A fast poll can exhaust the vendor's quota.** The vendor documents a default request
  quota on the order of ten thousand requests per day (plus a default rate limit), and
  recommends webhooks rather than polling. A clock-driven poll interval short enough to feel
  responsive would burn that quota, so use a slow poll or, better, a webhook.

## Tests

| File | What it proves |
| --- | --- |
| `tests/boundary_rules.rs` | the codec stays pure, the host stays the only feature-gated surface, and `[dependencies]` holds no runtime client, server or core |
| `tests/aladdin_e2e.rs` | the legacy path end to end against a mock cloud that demands a bearer token |
| `tests/genie_oauth2_e2e.rs` | the placeholder `/v2` surface end to end: the vault OAuth broker detects an expired access token, invokes the refresher this test configured, seals the rotated tokens, and the egress broker injects the fresh bearer token; the paths the mock API actually recorded; this crate's mapped status words; the critical Ask flow; and fail-closed behaviour with no credential |

Both end-to-end files bind their mock servers to an ephemeral loopback port and use
placeholder tokens and door ids only. Nothing in them proves the vendor's wire shape: the
mock API speaks this crate's placeholder paths and bodies, and the refresh transport is a
test-local `OAuthRefresher`, not a shipped one.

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
