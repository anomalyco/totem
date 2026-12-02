# totem-adapter-shelly

A clean-room Totem adapter for Shelly Gen2/Gen3 devices that speak the local JSON-RPC API
over HTTP. It is written from the public Shelly API documentation only; no code from any
other project was copied or studied for its implementation.

The crate is a pure function plus host wiring:

| Module | Feature | What it is |
| --- | --- | --- |
| `codec` | always | The pure `PollAdapter`: bytes in, deltas out; a command in, an `HttpSpec` out. |
| `host` | `host` (default) | Mounting: schemas, command schema, egress, vault handle, clock schedule. |

## The codec / host split

The codec holds no credential, opens no socket, reads no clock and takes no lock. It returns
values — an `HttpSpec` for the host to perform and `ThingDelta`s for the host to apply — so a
recorded status document replays to exactly the same deltas as a live one, and the whole
adapter can be tested with fixtures and no network.

The host supplies everything a value cannot: the adapter's name and owned prefix, the device
origin, the egress rule, the opaque `secret://` handle a static `Authorization` header is
expanded from, the clock glob it polls on, and the single event loop that folds each response
back into state.

Two projection rules matter for trust:

- Only top-level keys of the exact form `<family>:<index>` for *this* codec's family are
  considered, where `<index>` is canonical decimal (no leading zero unless the text is `0`, no
  sign, no whitespace) and at most `MAX_CHANNEL_INDEX` (64). Everything else — other
  families, `sys`, `wifi`, `pm1:0`, `switch:00`, `switch:abc`, non-object values — is ignored
  silently. It is never an error and never becomes a key.
- No device-supplied string ever reaches a thing key, a request path or a query value. Keys
  and paths are built from fixed literals plus the parsed numeric index.

## The family model

A `PollInterpreter` accepts exactly one command schema, so one interpreter is mounted per
family. That is what keeps covers on their own command surface: a cover stays on `cover@1`,
which is `SafetyClass::Critical`, while switches and dimmers stay on `switch@1`
(`SafetyClass::Standard`); a dimmer adds `brightness@1`.

| Family | Device components read | Command schema | State schema |
| --- | --- | --- | --- |
| `ShellyFamily::Switch` | `switch:<i>` | `switch@1` | `switch@1` |
| `ShellyFamily::Light` | `light:<i>` | `switch@1` | `switch@1` (+ `brightness@1`) |
| `ShellyFamily::Cover` | `cover:<i>` | `cover@1` | `cover@1` |

Two consequences of `cover@1` being Critical are worth stating precisely, because they are
easy to conflate:

- **Critical downgrades an unpinned `Allow` to `Ask`.** That is what `SafetyClass::Critical`
  does: the core downgrades a grant that is not `ThingId`-pinned on a newly mounted thing from
  `Allow` to `Ask`.
- **Tainted LLM denial is a grant constraint, not a safety class.** The core denies a tainted
  LLM request only when a matching grant carries `deny_tainted_llm`. That holds whatever the
  safety class of the schema is, and it is not something `SafetyClass::Critical` provides.

A Critical emit on a thing the host has not pinned cannot suspend for `Ask`, so a cover must be
declared up front with `with_initial_channels` and pinned by the host before a poll-discovered
cover can emit. Declaring the channel only mounts it early; the host still has to issue the
pinned grants.

### Names are per family, not per device

The default adapter name and owned prefix come from the family (`shelly-<family>` and
`/shelly-<family>`), not from the device. A second device of the same family therefore has to be
given its own `with_name` and `with_owned_prefix`, or both instances would claim the same bus
prefix and the same principal.

With the default configuration the bus paths are, for a switch device:

```text
/shelly-switch/switch/0
/shelly-switch/switch/0/power
/shelly-switch/switch/0/energy
/shelly-switch/switch/0/temperature
```

A dimmer adds `/shelly-light/light/<i>/level`; a cover projects `/shelly-cover/cover/<i>`.
Keys are relative to the owned prefix inside the adapter (`switch/0`, `switch/0/power`), and
the host joins them onto the prefix.

A key that stops being reported produces a `Remove` delta — a channel that vanishes, and a
reading a channel no longer reports — and the next state lists exactly the channels projected
from that response, ascending by index.

## Schema mapping

| Relative key | Schema | Payload | Device field |
| --- | --- | --- | --- |
| `switch/<i>` | `switch@1` | `{"on": <bool>}` | `switch:<i>.output` |
| `light/<i>` | `switch@1` | `{"on": <bool>}` | `light:<i>.output` |
| `light/<i>/level` | `brightness@1` | `{"level": <0.0..=1.0>}` | `light:<i>.brightness / 100` |
| `cover/<i>` | `cover@1` | `{"state": …, "position": …}` | `cover:<i>.state`, `cover:<i>.current_pos` |
| `<family>/<i>/power` | `power.watts@1` | `{"watts": <number>}` | `<family>:<i>.apower` |
| `<family>/<i>/energy` | `energy.kwh@1` | `{"kwh": <number>}` | `<family>:<i>.aenergy.total / 1000` |
| `<family>/<i>/temperature` | `temperature@1` | `{"celsius": <number>}` | `<family>:<i>.temperature.tC` |

A missing, non-numeric, non-finite or out-of-range reading produces no upsert and its key is
removed: a device without a power meter is normal, not an error, and a reading that stops being
reported must not keep its last retained value forever.

`energy.kwh@1` is a **resettable cumulative counter, not a monotonic one**. `aenergy.total` can
be reset on the device (`Switch.ResetCounters`, `Light.ResetCounters`, `Cover.ResetCounters`), so
a consumer must read a decrease as a counter reset rather than as an error.

Cover state is conservative. The `state` word is normalised to one of `open`, `closed`,
`opening`, `closing`, `stopped` or `calibrating`; any other word becomes `unknown`, so an
unrecognised device word can never be mistaken for a known state. `position` is present only
when it is derivable — from `current_pos` when that is a finite number in `0..=100`, otherwise
from the state word (`open` → `1.0`, `closed` → `0.0`). A moving or stopped cover reports no
position rather than a guessed one.

## Commands

One command shape travels on the bus for every family; the codec rejects fields that do not
belong to the family it was built for. All requests are `GET` RPC calls with query parameters.

| Family | Accepted payload | Request produced |
| --- | --- | --- |
| Switch | `{"on": true\|false}` (required) | `/rpc/Switch.Set?id=<i>&on=true\|false` |
| Light | at least one of `on`, `level` (`0.0..=1.0`) | `/rpc/Light.Set?id=<i>` plus `on` when given plus `brightness=<0..100>` when `level` is given |
| Cover | `action` (`open`\|`close`\|`stop`, case-insensitive) **or** `position` (`0.0..=1.0`), never both | `open` → `/rpc/Cover.Open?id=<i>`; `close` → `/rpc/Cover.Close?id=<i>`; `stop` → `/rpc/Cover.Stop?id=<i>`; `position` alone → `/rpc/Cover.GoToPosition?id=<i>&pos=<0..100>` |

Rejections, all reported as `unsupported_command` on the bus:

- `level`, `position`, `tilt` or `action` on a switch; `position`, `tilt` or `action` on a
  dimmer; `tilt` on a cover.
- A cover command with neither `action` nor `position`, or with an unknown `action`.
- A cover command carrying both `action` and `position`. The two are mutually exclusive: an
  action is a discrete move, a position is an absolute target.
- A `level` or `position` that is not finite or outside `0.0..=1.0`.

A key that does not parse as `<family>/<index>` for this codec's family, and a channel that no
poll has ever reported, are both answered with `unknown_thing`. A command reply teaches the
codec nothing: it returns no response payload, so an accepted command is answered with the
non-retained `adapter.ack@1` `{"ok":true}` and the next poll remains the only source of truth.

## Configuration

Illustrative host wiring, inside a function returning
`Result<_, totem_adapter_sdk::RuntimeError>`:

```rust
use totem_adapter_shelly::{build_shelly_adapter, ShellyConfig, ShellyFamily};
use totem_adapter_sdk::totem_core::EgressRule;

// A plaintext local device: no credential may be declared over http://.
let config = ShellyConfig::new(
    ShellyFamily::Switch,
    "http://192.168.1.50",           // RFC 1918 private placeholder, never a real device address
    EgressRule::LocalOnly { cidrs: vec!["192.168.1.0/24".to_string()] },
)?
.with_initial_channels([0, 1])?;

let interpreter = build_shelly_adapter(config)?;
```

```rust
// A static credential is only ever sent over https://.
let config = ShellyConfig::new(
    ShellyFamily::Switch,
    "https://192.168.1.50",          // RFC 1918 private placeholder, never a real device address
    EgressRule::LocalOnly { cidrs: vec!["192.168.1.0/24".to_string()] },
)?
.with_authorization_secret("secret://shelly_device_auth")?;
```

- The device base URL must be an `http://` or `https://` origin. A plaintext `http://` origin
  is refused unless the egress rule is `EgressRule::LocalOnly`: a plaintext local device must
  never be reached over an internet-permitting rule.
- `with_authorization_secret` refuses a plaintext `http://` origin outright. A static credential
  is never replayed in cleartext, so an authenticated plaintext device cannot be configured
  through this crate at all.
- Every field of `ShellyConfig` is public, so `validate()` runs again on
  `into_host_bindings()`. Mutating `device_base_url`, `egress_rule` or `secret_handle` after
  construction cannot get a broken configuration mounted.
- Defaults are `shelly-<family>`, `/shelly-<family>`, the clock glob `/adapters/clock/**`, no
  secret handle, no initial channels and a five second request timeout. The name and prefix are
  per family, so a second device of the same family needs its own `with_name` and
  `with_owned_prefix`.
- `with_initial_channels` rejects any index above `MAX_CHANNEL_INDEX`; each declared channel is
  mounted with its state schema before the interpreter signals readiness. A Critical `cover@1`
  thing has to be declared this way and pinned by the host before a poll-discovered cover can
  emit.
- `build_shelly_adapter` mounts against an empty, fail-closed in-memory vault, so an
  authenticated device fails closed with `auth_unavailable` instead of leaking a credential.
  Real deployments pass their host-owned broker to `build_shelly_adapter_with_broker` or
  `build_shelly_interpreter`.

### Authentication

Device authentication is a host concern and never a codec concern. The codec produces a
request description; the host's HTTP client performs it and attaches whatever credential the
deployment configured.

`with_authorization_secret` only names an opaque `secret://<name>` vault handle — mapped to
`AuthInjection::HeaderSecret` on the host-owned `Authorization` header with a `Basic ` prefix,
i.e. a host-owned static `Authorization: Basic <secret>` header — and rejects anything that is
not a well-formed opaque reference, so a raw credential pasted into configuration fails
immediately and never reaches a log line. The error text never echoes the handle.

That static header is the right shape only for a device, or a reverse proxy in front of one,
that accepts a static credential. **Shelly Gen2+ devices require RFC 7616 digest authentication
(SHA-256)**: they answer an unauthenticated request with `401` and a `WWW-Authenticate`
challenge, and a static `Basic` header does not satisfy it. Only the host's own HTTP client can
complete that challenge, so a digest-protected device must be authenticated there; this crate
declares no digest injection and the codec never sees a credential either way.

## Sources

- Shelly Gen2+ device API (documentation root): <https://shelly-api-docs.shelly.cloud/gen2/>
- `Shelly.GetStatus` and the device-wide status document:
  <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Shelly/>
- Switch component (`Switch.Set`, `Switch.ResetCounters`, status fields):
  <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Switch/>
- Light component (`Light.Set`, `Light.ResetCounters`, status fields):
  <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Light/>
- Cover component (`Cover.Open`, `Cover.Close`, `Cover.Stop`, `Cover.GoToPosition`,
  `Cover.ResetCounters`, status fields):
  <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Cover/>
- Authentication: <https://shelly-api-docs.shelly.cloud/gen2/General/Authentication>
- Digest access authentication: <https://datatracker.ietf.org/doc/html/rfc7616>
- Address allocation for private internets (the placeholder addresses above):
  <https://datatracker.ietf.org/doc/html/rfc1918>

## What was verified and what was inferred

Verified against the pages above:

- `Shelly.GetStatus` returns the status of all components as one object; component keys take
  the form `<type>:<id>` (for example `switch:0`, `input:0`) alongside bare service keys such
  as `sys`, `wifi`, `cloud`, `mqtt`, `ble`, `ws` and `eth`.
- `Switch.Set` requires `id` and `on`, and answers `{"was_on": <bool>}`.
- Switch status carries `output` (boolean), `apower` (watts), `aenergy.total` (watt-hours) and
  `temperature.tC` / `temperature.tF`.
- `Light.Set` requires `id` and at least one of `on`, `brightness` or `offset`; `brightness` is
  a percentage in `0..=100` and cannot be combined with `offset`; the reply is `null`.
- Light status carries `output`, `brightness` (percent), and, where applicable, `apower`,
  `aenergy` and `temperature`.
- `Cover.Open`, `Cover.Close` and `Cover.Stop` take `id`; `Cover.GoToPosition` takes `id` and
  `pos` in `0..=100` (mutually exclusive with `rel`); all four reply `null`. Cover status
  `state` is one of `open`, `closed`, `opening`, `closing`, `stopped` or `calibrating`, and
  `current_pos` is present only when the cover is calibrated and is a percentage or `null`.
- `Switch.ResetCounters`, `Light.ResetCounters` and `Cover.ResetCounters` reset the component's
  energy counters, so `aenergy.total` is a resettable cumulative counter rather than a
  monotonic one.
- When authentication is enabled, HTTP and WebSocket channels use digest authentication
  (RFC 7616, SHA-256) and answer an unauthenticated request with `401` plus a
  `WWW-Authenticate` challenge. The username is always `admin`.

Inferred, or deliberately chosen rather than dictated by the device:

- Gen3 devices are documented under the same "Gen 2+ Device API" section; no separate Gen3 API
  root was found. An earlier check of the `/gen3/` path returned HTTP 404; that check was not
  repeated for this revision, so treat it as reported rather than re-verified. The adapter
  targets the documented Gen2+ RPC surface.
- That a static `Authorization: Basic …` header cannot satisfy a digest-protected device
  follows from RFC 7616 and the authentication page above (the device demands a digest
  challenge/response); no Shelly page states it in those words.
- Which components a given device exposes depends on its profile (a multi-profile device can
  be `switch` or `cover`), so the codec reads only keys of its own family and ignores the rest.
- Cover commands use the discrete `Cover.Open`, `Cover.Close` and `Cover.Stop` methods for an
  `action`, and `Cover.GoToPosition` only for a bare `position`, so an action is never silently
  turned into a position target.
- Mapping an unrecognised cover `state` word onto `unknown`, deriving `position` from the state
  word only for `open` and `closed`, and bounding channel indices at 64 are this adapter's
  choices, not device requirements.
- `Light.Set`'s `offset` parameter is documented but deliberately unused: a normalized `level`
  always becomes an absolute `brightness`.
- Meter fields are documented as "shown if applicable", so their absence is expected and
  produces no upsert - the key is removed - rather than an error.
