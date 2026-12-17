//! One async PsychoScript program per adapter. `execute_async` keeps the VM alive
//! across awaits; the synchronous `LiveSession::enter` API cannot drive promises.
//! A bounded mailbox serializes mutations. Cancelling the adapter drops both sides,
//! including in-flight network work.

mod bus;
mod http;
mod lan;
mod session;
mod tls_pin;

pub(crate) use bus::grant_discovery;
pub(crate) use http::reserved_header;

use crate::manifest::{FieldKind, Transport, PLUGIN_KV_BYTES};
use crate::psychoscript::{hex_of, unhex, MAX_CODEC_BYTES, MAX_OUTPUT_BYTES, SLICE_MS};
use crate::script_spec::{diagnostic, ScriptPackage, KIT};
use crate::{Clock, KvBackend, KvStore, SystemClock, Target};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use psychoscript::{
    ClockService, Data, HostError, HostFunction, HostResult, HostValue as V, Limits,
    ProgramOptions, Runtime,
};
use serde_json::{json, Value};
use sha2::Digest;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_vault::EgressBroker;
use wrath_core::{Adapter, AdapterContext, AdapterManifest, CoreError};

pub(crate) const HEAP_BYTES: u64 = 8 * 1024 * 1024;

pub(crate) fn limits() -> Limits {
    Limits {
        clock: psychoscript::Clock::ThreadCpu,
        slice_ms: Some(SLICE_MS),
        max_heap_bytes: Some(HEAP_BYTES),
        max_output_bytes: Some(MAX_OUTPUT_BYTES),
        max_source_bytes: Some(MAX_CODEC_BYTES * 4 + KIT.len()),
        ..Limits::default()
    }
}

struct ScriptClock(Arc<dyn Clock>);
impl ClockService for ScriptClock {
    fn now_ms(&self) -> i64 {
        self.0.now_ms()
    }
}

type TcpInput = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>>
        + Send
        + Sync,
>;

/// One host-owned connection, created anew on each supervisor start. Only the
/// embedding application can install a session. Guest code never selects its
/// address, vault owner, trust roots, listener or transport.
#[async_trait]
pub trait LocalSession: Send {
    async fn exchange(&mut self, operation: &str, request: Value) -> Result<Value, String>;
}

type SessionFactory = Arc<dyn Fn() -> Box<dyn LocalSession> + Send + Sync>;

pub struct ScriptAdapter {
    local: Option<SessionFactory>,
    tcp_input: Option<TcpInput>,
    script: ScriptPackage,
    broker: Arc<EgressBroker>,
    backend: Arc<dyn KvBackend>,
    settings: Value,
    udp_network: Option<(Ipv4Addr, Ipv4Addr)>,
    clock: Arc<dyn Clock>,
}

impl ScriptAdapter {
    /// `backend` is private to this integration. Pass a FileKv for persistence.
    /// Only declared, non-secret setup fields cross the host boundary.
    /// Pass a broker with redirects disabled and a response cap of at most
    /// 512 KiB to retain its DNS resolver and audit sink. For other brokers
    /// the host creates a restricted client with system DNS over the same
    /// vault and OAuth broker.
    pub fn new(
        script: ScriptPackage,
        broker: Arc<EgressBroker>,
        backend: Arc<dyn KvBackend>,
        settings: Value,
    ) -> Self {
        let settings = public_settings(&script.derived.fields, &settings);
        Self {
            script,
            broker,
            backend,
            settings,
            udp_network: None,
            tcp_input: None,
            local: None,
            clock: Arc::new(SystemClock::default()),
        }
    }

    /// Replace the TCP socket with a receive-only stream of frames supplied
    /// by a trusted broker. No connect, send, or key access is exposed.
    pub fn with_tcp_input<F, Fut>(mut self, receive: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        self.tcp_input = Some(Arc::new(move || Box::pin(receive())));
        self
    }

    /// Bind a trusted endpoint instead of exposing direct socket access.
    pub fn with_local_session(
        mut self,
        owner: wrath_core::PrincipalId,
        path: wrath_core::Path,
        factory: impl Fn() -> Box<dyn LocalSession> + Send + Sync + 'static,
    ) -> Result<Self, CoreError> {
        self.script.derived.instance = Some((owner, path));
        self.script.manifest = self
            .script
            .derived
            .adapter_manifest(env!("CARGO_PKG_VERSION"));
        self.script.manifest.validate()?;
        self.local = Some(Arc::new(factory));
        Ok(self)
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Select the UDP interface and discovery destination for a test rig.
    /// The destination must still be allowed by the package's LAN policy.
    pub fn with_udp_network(mut self, bind: Ipv4Addr, broadcast: Ipv4Addr) -> Self {
        self.udp_network = Some((bind, broadcast));
        self
    }

    fn bindings(&self, tx: mpsc::Sender<Call>, inbox: bus::Inbox) -> V {
        let derived = &self.script.derived;
        let clock = self.clock.clone();
        let now = HostFunction::new(move |_, _| V::Number(clock.now_ms() as f64));
        let clock = self.clock.clone();
        let sleep = HostFunction::new_async(move |args, _| {
            let clock = clock.clone();
            async move {
                let ms = milliseconds(args.first())?;
                clock.sleep(ms).await;
                Ok(V::Null)
            }
        });
        let mut api = vec![
            ("settings", V::from_json(&self.settings)),
            (
                "targets",
                V::array(
                    Target::from_settings(derived, &self.settings)
                        .into_iter()
                        .map(|target| {
                            V::from_json(&json!({"name":target.name,"host":target.host}))
                        }),
                ),
            ),
            (
                "cloud",
                V::Bool(matches!(derived.transport, Transport::CloudHttp { .. })),
            ),
            (
                "clock",
                V::object([("now", V::from(now)), ("sleep", V::from(sleep))]),
            ),
            ("crypto", crypto()),
            ("kv", namespace(&tx, &["get", "set", "delete"])),
        ];
        inbox.bind(&tx, &mut api);
        if self.local.is_some() {
            api.push(("http", namespace(&tx, &["fetch"])));
            api.push(("stream", namespace(&tx, &["open", "read", "write"])));
        } else if let (Some(input), Some(_)) = (&self.tcp_input, &derived.tcp) {
            let input = input.clone();
            let recv = HostFunction::new_async(move |_, _| {
                let input = input.clone();
                async move {
                    tokio::time::timeout(Duration::from_secs(30), input())
                        .await
                        .ok()
                        .flatten()
                        .filter(|v| v.len() <= crate::tcp::MAX_TCP_FRAME_BYTES)
                        .map(V::Bytes)
                        .ok_or_else(|| error("TCP input unavailable"))
                }
            });
            api.push(("tcp", V::object([("recv", V::from(recv))])));
        } else if derived.tcp.is_some() {
            api.push((
                "tcp",
                namespace(&tx, &["connect", "send", "recv", "close", "crypt"]),
            ));
        } else if matches!(derived.transport, Transport::Udp { .. }) {
            let mut ops = vec!["send", "recv"];
            if derived.discovery.broadcast {
                ops.push("broadcast");
            }
            api.push(("udp", namespace(&tx, &ops)));
        } else {
            api.push(("http", namespace(&tx, &["fetch"])));
        }
        V::object(api)
    }
}

fn public_settings(fields: &[crate::manifest::FieldSpec], settings: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for field in fields {
        let Some(value) = settings.get(&field.key) else {
            continue;
        };
        let value = match field.kind {
            FieldKind::Secret => continue,
            FieldKind::Group => Value::Array(
                value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|v| public_settings(&field.items, v))
                    .collect(),
            ),
            _ if value.is_object() || value.is_array() => continue,
            _ => value.clone(),
        };
        out.insert(field.key.clone(), value);
    }
    Value::Object(out)
}

#[async_trait]
impl Adapter for ScriptAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.script.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let (tx, mut rx) = mpsc::channel(16);
        let bindings = self.bindings(tx, bus::Inbox::new(&ctx, &self.script.derived)?);
        let runtime = Runtime::make()
            .limits(limits())
            .clock(ScriptClock(self.clock.clone()))
            .globals(move |_| [("ctx", bindings.clone())]);
        let options = ProgramOptions::new()
            .random_seed(self.clock.random_seed())
            .bindings([("spec", Data::from_json(&self.script.spec))]);
        let mut bus = bus::Devices::new(ctx, &self.script.derived);
        let mut kv = KvStore::open(PLUGIN_KV_BYTES, self.backend.clone());
        let mut sockets = lan::Sockets::new(self.udp_network);
        let broker = http::broker(&self.broker);
        // Share the budget across transports and targets. Sleeping between calls
        // keeps bursts bounded even when a script continuously awaits ready work.
        let mut limiter = wrath_core::KernelRateLimiter::default();
        let budgets = [(
            self.manifest().principal.clone(),
            Default::default(),
            wrath_core::RateLimit {
                max_events: 32,
                window_ms: 1000,
                cooldown_ms: None,
            },
        )];
        let epoch = tokio::time::Instant::now();
        let mut local = self.local.as_ref().map(|make| make());
        let service = async {
            while let Some(Call { op, args, answer }) = rx.recv().await {
                if matches!(
                    op,
                    Op::Method("fetch" | "open" | "write" | "send" | "broadcast" | "connect")
                ) {
                    while let Err(delay) =
                        limiter.check_and_record_all(&budgets, epoch.elapsed().as_nanos() as u64)
                    {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                }
                let result = match op {
                    Op::Method(name @ ("get" | "set" | "delete")) => store(&mut kv, name, &args),
                    Op::Method(name @ ("fetch" | "open" | "read" | "write")) if local.is_some() => {
                        let request = args.first().and_then(V::to_json).unwrap_or(Value::Null);
                        let session = local.as_mut().expect("local session");
                        session
                            .exchange(name, request)
                            .await
                            .map(|value| V::from_json(&value))
                            .map_err(|_| error("local exchange failed"))
                    }
                    Op::Method("fetch") => {
                        http::fetch(&self.script, &self.settings, &broker, &mut kv, &args).await
                    }
                    Op::Method(
                        name @ ("send" | "recv" | "connect" | "close" | "broadcast" | "crypt"),
                    ) => {
                        sockets
                            .call(&self.script.derived, &broker, name, &args)
                            .await
                    }
                    _ => bus.call(op, &args),
                };
                let _ = answer.send(result);
            }
        };
        tokio::select! {
            biased;
            _=shutdown.wait_for(|stop|*stop)=>Ok(()),
            result=runtime.execute_async(&self.script.program,&options)=>{
                let outcome=result.map_err(|_|CoreError::Adapter("script interrupted".into()))?;
                outcome.result.map(|_|()).map_err(|d|CoreError::Adapter(diagnostic(d).0))
            }
            _=service=>Err(CoreError::Adapter("script mailbox closed".into())),
        }
    }
}

enum Op {
    Method(&'static str),
    Command(Box<wrath_core::Event>),
}

struct Call {
    op: Op,
    args: Vec<V>,
    answer: oneshot::Sender<HostResult>,
}

async fn invoke(tx: mpsc::Sender<Call>, op: Op, args: Vec<V>) -> HostResult {
    let (answer, reply) = oneshot::channel();
    tx.try_send(Call { op, args, answer })
        .map_err(|_| error("too many pending operations"))?;
    reply.await.map_err(|_| error("adapter stopped"))?
}

fn methods(tx: &mpsc::Sender<Call>, ops: &[&'static str]) -> Vec<(&'static str, V)> {
    ops.iter()
        .map(|&name| {
            let tx = tx.clone();
            let function =
                HostFunction::new_async(move |args, _| invoke(tx.clone(), Op::Method(name), args));
            (name, function.into())
        })
        .collect()
}

fn namespace(tx: &mpsc::Sender<Call>, ops: &[&'static str]) -> V {
    V::object(methods(tx, ops))
}

fn error(message: &str) -> V {
    HostError::new(message).into()
}

fn text(value: Option<&V>) -> Result<&str, V> {
    value
        .and_then(V::as_str)
        .ok_or_else(|| error("expected text"))
}

fn milliseconds(value: Option<&V>) -> Result<Duration, V> {
    let n = value
        .and_then(V::as_f64)
        .filter(|n| (0.0..=86_400_000.0).contains(n) && n.fract() == 0.0)
        .ok_or_else(|| error("invalid interval"))?;
    Ok(Duration::from_millis(n as u64))
}

fn bytes(value: Option<&V>) -> Result<Vec<u8>, V> {
    match value {
        Some(V::Bytes(b) | V::Buffer(b)) => Ok(b.clone()),
        Some(V::TypedArray(a)) => Ok(a.to_vec()),
        _ => Ok(text(value)?.as_bytes().to_vec()),
    }
}

fn store(kv: &mut KvStore, op: &str, args: &[V]) -> HostResult {
    let key = text(args.first())?;
    if key.starts_with("tls:") {
        return Err(error("reserved key"));
    }
    match op {
        "get" => {
            return Ok(kv
                .get(key)
                .and_then(|b| serde_json::from_slice(b).ok())
                .map_or(V::Null, |v| V::from_json(&v)))
        }
        "set" => {
            let value = args
                .get(1)
                .and_then(V::to_json)
                .ok_or_else(|| error("expected JSON"))?;
            let encoded = serde_json::to_vec(&value).map_err(|_| error("invalid JSON"))?;
            kv.put(key, &encoded).map_err(|e| error(&e.to_string()))?;
        }
        _ => kv.delete(key),
    }
    Ok(V::Null)
}

fn crypto() -> V {
    V::object(
        [
            "random",
            "sha256",
            "md5",
            "crc32",
            "base64Encode",
            "base64Decode",
            "hexEncode",
            "hexDecode",
        ]
        .map(|op| {
            let f = HostFunction::new(move |args, _| -> HostResult {
                if op == "random" {
                    let mut nonce = vec![0; 16];
                    getrandom::fill(&mut nonce).map_err(|_| error("randomness unavailable"))?;
                    return Ok(V::Bytes(nonce));
                }
                let data = bytes(args.first())?;
                Ok(match op {
                    "sha256" => hex_of(&sha2::Sha256::digest(data)).into(),
                    "md5" => hex_of(&md5::Md5::digest(data)).into(),
                    "crc32" => V::Number(crc32fast::hash(&data).into()),
                    "base64Encode" => STANDARD.encode(data).into(),
                    "base64Decode" => {
                        V::Bytes(STANDARD.decode(data).map_err(|_| error("invalid base64"))?)
                    }
                    "hexEncode" => hex_of(&data).into(),
                    _ => V::Bytes(unhex(text(args.first())?).ok_or_else(|| error("invalid hex"))?),
                })
            });
            (op, V::from(f))
        }),
    )
}
