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
