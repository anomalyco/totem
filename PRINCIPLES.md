# Totem principles

These come from the founding design call (2026-12-01). They are the rules every
proposal in this repo is judged against. When research disagrees with one of them,
write that up under "Open questions" instead of quietly dropping the principle.

## Words

- **Adapter**: the only unit of extension. We say adapter, not plugin.
- **Flow**: wiring from adapter outputs to adapter inputs. Automations are flows.
- **Thing**: anything an adapter exposes. A bulb, a car, a bank feed, a person, an LLM, another adapter.
- **Event**: anything that happened. The core is a stream of these.

## Principles

1. **Everything is an adapter.** Every provider, protocol, connection, storage backend,
   API surface and UI is an adapter. A built-in is an adapter that ships in the box.
   There is no privileged code path for built-ins.
2. **Adapters stack.** Adapters can sit on top of other adapters: a Philips adapter
   owns a bridge adapter, which owns one adapter per light. Composition is the normal
   case, not a special one.
3. **The core is an event stream.** Everything emits events, even when nothing acts on
   them: a light turning on is worth knowing about by itself. MCP, the CLI, the API and
   clients are views over that stream, not the other way round.
4. **Any adapter can be an input, an output, or both.** Outputs can feed inputs and inputs
   can feed outputs. Many to many, in every direction.
5. **Push or pull must not matter.** Some sources push data in; others must be polled.
   An outbound poll that produces inbound data is just another adapter. Flows never
   need to know which one they are talking to.
6. **Generalise to things.** No fixed device types baked into the core. A light is a thing
   with parameters; so is a car. If it seems general enough, generalise again: you
   should be able to connect your car without a special case.
7. **Aggregate, then control, then anything.** First get every source's data into one
   place, then make the controllable sources controllable, then let anything drive
   anything. (Prior art: Zabbix-style aggregation plus a Zapier-style engine.)
8. **The server knows nothing by default, and is never internet-exposed by default.**
   Adapters hold the secure connections to remote accounts; the core only routes generic
   events. Nothing is stored unless a storage adapter is installed, and that adapter can
   be removed for a purely real-time system. The default install may ship one with a
   rolling retention period. By default the hub binds to loopback/LAN only with no public
   listener, no UPnP or port-forwarding, and no outbound remote relay connection; remote
   relay access is strictly opt-in (`enabled: false`, per-member `remote_allowed: false`
   by default). LAN-only still means authenticated: capability tokens, grants and the
   owner-fact rule apply on every LAN request.
9. **No UI in the core.** The core exposes one API. Dashboards, apps, MCP and the CLI
   are clients over it, and clients can be extended too.
10. **It drives things for you.** Home Assistant asks a lot of input from the user to get an
    experience out. Totem should be closer to a Jarvis: agent-first, acting on your
    behalf, with permissions and an audit trail.
11. **Rust core, OpenCode-shaped.** One schema-first API with generated clients, an event
    bus clients subscribe to, layered config and permissions, as in
    [anomalyco/opencode](https://github.com/anomalyco/opencode).
12. **Never copy code.** Study Home Assistant, Zigbee2MQTT, openHAB, Zabbix and others for
    architecture only. Write everything ourselves. Check licences before even quoting.

## Open ideas

- A hardware hub, for example a "Totem One" with the radios built in.
