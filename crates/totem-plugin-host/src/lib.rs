//! `totem-plugin-host`: one engine on the hub runs every plugin.
//!
//! A plugin is two files: `plugin.toml` ([`manifest`]) and a pure codec
//! ([`codec::CodecRunner`], a PsychoScript `codec.js` in [`psychoscript`]) that turns bytes into
//! facts and commands into bytes. The host owns everything else: sockets ([`udp`], [`tcp`],
//! [`push`], the vault's egress broker), discovery, polling, retries, confirm-after-write,
//! late-reply fencing, availability, deduplication and the plugin's private store ([`engine`]).
//! A codec does no I/O and holds no secret.

#![forbid(unsafe_code)]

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
pub use package::{load_plugin, LoadedPlugin, PluginProblem};
pub use psychoscript::{CodecProblem, Exports, PsychoScriptCodec};
pub use push::{PushError, PushFrame, PushStreamSpec, SseParser};
pub use tcp::{ReconnectBackoff, TcpError, TcpLanBroker, TcpLanPolicy};
pub use transport::{HostTransport, Reply, Transport, TransportError, Wire};
pub use udp::{UdpLanBroker, UdpLanPolicy};
