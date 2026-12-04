# totem-adapter-shelly

Shelly Gen2 and Gen3 devices over the local JSON-RPC API, written from the public Shelly API
documentation alone; no code from another project was copied or studied. The code
documentation (`cargo doc -p totem-adapter-shelly`) describes the codec, the families, the
schemas, the commands and the configuration. This file records what the code cannot: which
device facts were checked, and against what.

## Verified

Against the pages under Sources:

- `Shelly.GetStatus` returns every component in one object, keyed `<type>:<id>` (`switch:0`,
  `input:0`) beside bare service keys such as `sys`, `wifi`, `cloud`, `mqtt`, `ble`, `ws` and
  `eth`.
- `Switch.Set` requires `id` and `on` and answers `{"was_on": <bool>}`. Switch status carries
  `output`, `apower` (watts), `aenergy.total` (watt-hours) and `temperature.tC` / `tF`.
- `Light.Set` requires `id` and at least one of `on`, `brightness` (percent) or `offset`, and
  `brightness` cannot be combined with `offset`; it answers `null`.
- `Cover.Open`, `Cover.Close` and `Cover.Stop` take `id`; `Cover.GoToPosition` takes `id` and
  `pos` in `0..=100` (exclusive with `rel`); all answer `null`. Cover `state` is one of `open`,
  `closed`, `opening`, `closing`, `stopped` or `calibrating`; `current_pos` exists only on a
  calibrated cover.
- `Switch.ResetCounters`, `Light.ResetCounters` and `Cover.ResetCounters` reset
  `aenergy.total`, so it is a resettable counter, not a monotonic one.
- With authentication on, HTTP and WebSocket use RFC 7616 digest (SHA-256) and answer an
  unauthenticated request with `401` and a challenge; the username is always `admin`.
- Meter fields are documented as "shown if applicable".

## Inferred, not verified

- Gen3 devices are documented under the same Gen2+ API; no separate Gen3 API root was found
  (an earlier check of `/gen3/` returned 404 and was not repeated).
- That a static `Authorization: Basic` header cannot satisfy a digest-protected device follows
  from RFC 7616 and the authentication page; no Shelly page says it in those words.
- A multi-profile device exposes `switch` or `cover` depending on its profile.

## Sources

- Shelly Gen2+ device API: <https://shelly-api-docs.shelly.cloud/gen2/>
- `Shelly.GetStatus`: <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Shelly/>
- Switch: <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Switch/>
- Light: <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Light/>
- Cover: <https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Cover/>
- Authentication: <https://shelly-api-docs.shelly.cloud/gen2/General/Authentication>
- Digest access authentication: <https://datatracker.ietf.org/doc/html/rfc7616>
