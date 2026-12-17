//! `wrath-plugin-host`: one engine on the hub runs each integration.
//!
//! [`load_integration`] reads either a single `index.js` or the original
//! `plugin.toml` and `codec.js` pair. Existing [`load_plugin`] callers keep
//! their original return type. Inspect [`ScriptPackage::derived`] before
//! mounting a [`ScriptAdapter`] with its private store, vault and settings.
//!
//! ```js
//! export const spec = {
//!   id: "sample", name: "Sample", category: "sensors", summary: "A room sensor",
//!   capabilities: { lanHttp: { port: 80 } },
//!   discovery: { targetsField: "devices", mdns: ["_sample._tcp"] },
//!   profiles: { room: ["temperature"] }
//! };
//! export const run = wrath.definePollingIntegration({
//!   pollEveryMs: 10000,
//!   discover: async (ctx, target) => {
//!     const info = await ctx.http.fetch({ host: target.host, path: "/info" });
//!     return [{ id: info.json().id, profile: "room", name: target.name }];
//!   },
//!   poll: device => ({ host: device.host, path: "/reading" }),
//!   decode: (device, response) => ({ temperature: { celsius: response.json().c } })
//! });
//! ```
//!
//! A custom `async function run(ctx)` has the same bindings as the polling kit.
//! Choose one transport: `lanHttp`, `cloudHttp: { baseUrl }` (optionally with
//! sibling `egressHosts`), `udp` or `tcp`. LAN hosts are IPv4 literals within
//! declared private ranges. Set `lanHttp.tls` to `true` for public roots,
//! `{ tofu: true }` to remember the first key, or `{ spkiSha256: hex }` for a
//! fixed key. Only credential-free scripts may choose or learn their own pins.
//! With `{ pinByHost: true }`, declare a `tls_spki_pin` text item in the targets
//! group. The host reads each address's SHA-256 SPKI hex digest from setup,
//! never from a fetch call. An omitted pin retains public roots. This mode
//! supports static header secrets, including bearer tokens.
//! Put `secret://` placeholders in spec headers or query values, or declare
//! `auth` there. The guest cannot move a bound credential to another header.
//!
//! Network, bus, discovery, storage and sleep operations return promises.
//! `ctx.bus.nextCommand()` yields `{ id, trait, payload, current, data }`.
//! Emit fresh state with `ctx.bus.emit(id, trait, payload)` to answer a command;
//! matching reads answer even when the retained fact has not changed.
//! `ctx.discovery.nextEvent()` yields `{ schema, payload }` for matched sightings.
//! `ctx.clock.now()` and `ctx.crypto` are synchronous. Hashes return lowercase
//! hex, CRC32 returns a number, and binary decoders return byte arrays.
//!
//! The legacy engine owns polling, discovery and retries ([`engine`]) for
//! pure codecs ([`codec::CodecRunner`]). Both formats share manifest checks,
//! transport policies, vault authorization and standard device profiles.

#![forbid(unsafe_code)]

pub mod async_runtime;
pub mod script_spec;
pub use async_runtime::ScriptAdapter;
pub use script_spec::ScriptPackage;

pub mod codec;
pub mod engine;
pub mod kv;
pub mod manifest;
pub mod package;
pub mod psychoscript;
pub mod push;
pub mod replies;
pub mod tcp;
pub mod traits;
pub mod transport;
pub mod udp;

pub use codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found, HttpCall,
    HttpMethod,
};
pub use engine::{
    codes, Answer, Clock, DiscoveryHandle, EngineCore, EngineEvent, ManualClock, PluginAdapter,
    SystemClock, Target, TickHandle,
};
pub use kv::{FileKv, KvBackend, KvStore, MemoryKv};
pub use manifest::{Derived, PluginManifest, StreamKind, StreamPlan, TcpFraming, TcpPlan};
pub use package::{load_integration, load_plugin, LoadedIntegration, LoadedPlugin, PluginProblem};
pub use psychoscript::{CodecProblem, Exports, PsychoScriptCodec};
pub use push::{PushError, PushFrame, PushStreamSpec, SseParser};
pub use tcp::{ReconnectBackoff, TcpError, TcpLanBroker, TcpLanPolicy};
pub use transport::{HostTransport, Reply, Transport, TransportError, Wire};
pub use udp::{UdpLanBroker, UdpLanPolicy};
