//! `totem-plugin-host`: one engine on the hub runs every plugin.
//!
//! A plugin is two files: `plugin.toml` ([`manifest`]) and a pure codec
//! ([`codec::CodecRunner`]) that turns bytes into facts and commands into bytes. The host owns
//! everything else: sockets ([`udp`], the vault's egress broker), discovery, polling, retries,
//! confirm-after-write, late-reply fencing, availability, deduplication and the plugin's
//! private store ([`engine`]). A codec does no I/O and holds no secret.

#![forbid(unsafe_code)]

pub mod codec;
pub mod engine;
pub mod kv;
pub mod manifest;
pub mod traits;
pub mod transport;
pub mod udp;

pub use codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found, HttpCall,
    HttpMethod,
};
pub use engine::{
    codes, Answer, Clock, EngineCore, EngineEvent, ManualClock, PluginAdapter, SystemClock, Target,
    TickHandle,
};
pub use kv::{KvBackend, KvStore, MemoryKv};
pub use manifest::{Derived, PluginManifest};
pub use transport::{HostTransport, Reply, Transport, TransportError, Wire};
pub use udp::{UdpLanBroker, UdpLanPolicy};
