# Reliability ledger

## rsi-wrath-001: Hub startup and transport diagnostics

**Status:** shipped

**Baseline:** A routing failure produced the same CLI advice as a stopped hub.
An unavailable hub ended the MCP session before discovery. The simulated OCPP
charger released a temporary port before the adapter could bind it.

**Prediction:** A local network routing failure reports its OS code and points
macOS users to Local Network settings. An assistant can initialize and list
tools offline. Its first hub call after recovery verifies the agent and runs
without a restart. The OCPP adapter binds once and reports the assigned port.

**Counter-metric:** Zero successful hub calls or subscriptions with invalid or
human tokens, including after recovery. The default catalog stays at 13 tools
and below 1,300 estimated tokens per response (serialized bytes divided by
four, rounded up). Diagnostics omit credentials, URL paths and query strings.

**Observed:** Offline discovery returned 13 tools in 1,261 estimated tokens.
Eight runs of the simulated charger suite, four at a time, passed all 96
test cases without a bind failure.

## rsi-wrath-002: Apple Home discovery and control

**Status:** shipped

**Baseline:** The Apple Home daemon suite checked a busy port in 0.64 seconds.
It did not take a paired controller from late device discovery through the
hub's command limits to the device codecs.

**Prediction:** The first accessory list shows live readings for devices
mounted during the discovery cooldown. A thermostat keeps those readings
when its name arrives. Light levels reach three integrations as fractions.
A single write from Off selects Cool before setting the temperature.

**Counter-metric:** The hub still refuses a brightness level of 10 on its
fractional scale. With direct control off, a garage door write must ask for
approval. A refusal sends zero commands to the door. The suite stays under
10 seconds.

**Observed:** All three tests passed in 0.66 seconds. All nine brightness
writes reached the Hue, Lutron and Insteon codecs. Hue accepted 454 mireds.
Nest accepted both thresholds, display units and the combined mode and
temperature write. The refused door write returned `-70401` and sent no
command. Both new tests passed eight more runs, two at a time.

## rsi-wrath-003: Preflight and repeatable integration checks

**Status:** awaiting verification

**Baseline:** Repository checks ran separately. The Matter test could send
its first command before the adapter accepted commands. The CLI released
its offline port between setup and use. Browsers warned about an ignored
opener policy on plain HTTP over the local network.

**Prediction:** One preflight checks the working tree, commit signature,
restricted changes and file sizes when the size check is available, then
runs nine invariant suites. A live Matter report signals readiness. A bound
socket reserves the offline port for both CLI calls. Plain HTTP on the local
network omits the opener policy.

**Counter-metric:** All 100 Matter rounds must retain the exact Off report.
The offline CLI still returns exit code 3 and reports `hub_unreachable` in
JSON. Loopback, HTTPS and forwarded HTTPS keep the same-origin opener policy.
Frame and resource protections remain in place for every origin.

**Observed:** Shell syntax and target names checked. Runtime results pending.

## rsi-wrath-004: Color-temperature rounding contract and error visibility

**Status:** awaiting verification

**Baseline:** `wrath-adapter-adaptive-lighting` computed mireds with integer
truncation (`1_000_000 / kelvin`, e.g. `2200 K -> 454`), while `wrath-traits`
and `wrath-adapter-hue` required rounded mireds (`2200 K -> 455`). Across
`2000..=6500 K`, 2,241 of 4,501 values (49.8%) disagreed (including the
`2200 K` default night target and `5500 K` day target), so roughly half of
adaptive-lighting `color_temp@1` writes (92 of 191 in a replay sample,
48.2%) would be rejected with `invalid_color_temp`. Adaptive lighting also
ignored `adapter.error@1` replies silently, Hue dropped inbound mirek facts
outside `153..=500` despite accepting `50..=1000` outbound for wide-range
bulbs, Matter and LIFX truncated mired/kelvin conversions, HomeKit mapped
`invalid_color_temp` and `invalid_color` to `-70402` instead of `-70410`,
and `scripts/preflight-invariants.sh` omitted `openapi_tests`.

**Prediction:** Backing adaptive lighting with `wrath-traits`
`Kelvin`/`ColorTempCommand` brings the disagreement rate to 0 of 19,001
integer Kelvin values (`1000..=20000 K`). Adaptive lighting logs the first
handler rejection or transport error (and code changes) per light at `WARN`,
with repeats at `DEBUG`. Hue validates inbound mirek
reports against each light's advertised `mirek_schema` (clamped to `50..=1000`,
defaulting to `153..=500` when omitted) and drops values outside that range. Matter and LIFX
match nearest-integer rounding. HomeKit returns `-70410` for invalid color
temperature and color writes and logs frame errors. Preflight runs
`openapi_tests`.

**Counter-metric:** Conflicting `kelvin`/`mireds` pairs (such as `4000 K`
with `500` mireds) and out-of-range Hue mirek reports (`0`, `49`, `1001`,
`u32::MAX`) remain rejected or dropped. All 19,001 Kelvin values pass
`ColorTempCommand::from_value` and `HueReducer` accepts `2200 K -> 455`,
`5500 K -> 182`, and `2700 K -> 370` in `apple_home_e2e`.

**Observed:** Verified on branch. All 19,001 Kelvin values pass in
`wrath-adapter-adaptive-lighting` and `apple_home_e2e`; `HueReducer` accepts
`2200 K -> 455`, `5500 K -> 182`, and `2700 K -> 370` and rejects
`(2200 K, 454)`. Adaptive lighting, Hue (pure and host), HomeKit lib, Matter
lib, LIFX e2e (`3500 K -> 286`), all 9 daemon invariant suites,
`openapi_tests`, and `clippy -- -D warnings` all passed.

## rsi-wrath-005: Restart writes and integration startup times

**Status:** awaiting verification

**Baseline:** Across multiple hub boots, 113 of 123 vault writes for
`homekit-bridge-pairings` (91.9%) occurred within 15 seconds of restart,
5 to 7 per boot. Insteon blocked for 3.5 to 3.6 seconds before mounting.
The supervisor checked health every 500 ms, rounding reported startup
times up to the next poll.

**Prediction:** The supervisor updates `integration.status@1` within 150 ms
of a health report. The companion HomeKit ledger change eliminates pairing
writes on unchanged restarts. The companion Insteon instant-boot change
lets devices mount before the initial status scan finishes.

**Counter-metric:** Real pairing changes must persist. Track daily HomeKit
write requests and `adapter.error@1` counts for lost commands. Run
`scripts/rsi-log-audit.py --strict` after each restart. It flags any
pairing write in the latest boot's first 15 seconds or any integration
taking over 1,000 ms to leave `starting`.

**Observed:** A synthetic recorder trace confirmed that the audit separates
boot writes from later writes and checks only the latest boot in strict
mode. Supervisor timing and follow-up hub measurements are pending.
