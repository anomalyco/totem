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
