use super::*;
use crate::events::Feed;
use crate::index::Pending;
use std::future::Future;
use wrath_client::client::local::Exchange;
use wrath_mcp_sim::{shrink, Violation};

type Inbox = mpsc::Receiver<Exchange>;

async fn drive<T>(home: &mut SimWorld, rx: &mut Inbox, future: impl Future<Output = T>) -> T {
    tokio::pin!(future);
    loop {
        tokio::select! {
            biased;
            result=&mut future=>return result,
            Some(exchange)=rx.recv()=>home.exchange(exchange),
        }
    }
}

pub(super) struct Session {
    first: Driver,
    second: Driver,
    trace: Vec<SimStep>,
    fixture: Fixture,
}

#[derive(PartialEq)]
struct Observation {
    wire: Vec<String>,
    output: Value,
    reports: Vec<wrath_protocol::EventFrame>,
}

impl Session {
    async fn new(seed: u64, fixture: Fixture) -> Self {
        Self {
            first: Driver::new(seed, fixture).await,
            second: Driver::new(seed, fixture).await,
            trace: vec![],
            fixture,
        }
    }

    pub fn home(&self) -> &SimWorld {
        &self.first.home
    }

    // Drive both independently. Compare every byte and every delivered
    // command at the point of divergence, before the next input can mask it.
    async fn compare(&mut self, op: &SimStep) -> Result<Value, Violation> {
        let from = self.first.home.commands.len();
        let before = self.first.home.elapsed();
        let a = self.first.observe(op).await?;
        let b = self.second.observe(op).await?;
        if a != b
            || self.first.home.commands[from..] != self.second.home.commands[from..]
            || self.first.home.transitions != self.second.home.transitions
            || self.first.home.pending() != self.second.home.pending()
            || self.first.home.elapsed() != self.second.home.elapsed()
        {
            return Err(Violation::Replay);
        }
        let elapsed = self.first.home.elapsed() - before;
        if elapsed > 0 {
            tokio::time::advance(std::time::Duration::from_millis(elapsed)).await;
        }
        Ok(a.output)
    }

    pub async fn step(&mut self, op: SimStep) -> Value {
        let result = self.compare(&op).await;
        self.trace.push(op);
        match result {
            Ok(value) => value,
            Err(error) => {
                let seed = self.home().seed;
                let fixture = self.fixture;
                let trace = std::mem::take(&mut self.trace);
                let minimized = shrink::minimize(trace, async |ops| {
                    check(seed, fixture, ops).await == Err(error)
                })
                .await;
                panic!(
                    "{error:?}\n{}",
                    shrink::regression(seed, fixture, &minimized)
                )
            }
        }
    }
    pub fn read(&self, slot: u64) -> bool {
        self.first
            .server
            .index
            .labels()
            .by_id(self.home().id(slot as usize))
            .unwrap()
            .state["on"]
            .as_bool()
            .unwrap()
    }

    pub async fn catalog(&mut self) -> Value {
        self.step(Rpc(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})))
            .await["result"]
            .take()
    }

    pub async fn call(&mut self, name: &str, args: Value) -> Value {
        let raw=self.step(Rpc(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}))).await;
        let text = raw["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{raw}"));
        serde_json::from_str(text).unwrap()
    }
}

struct Driver {
    pub home: SimWorld,
    server: Arc<McpServer>,
    hub: Arc<EventHub>,
    events: Arc<SessionEvents>,
    requests: Inbox,
    out: mpsc::Receiver<String>,
    feed: Feed,
}

impl Driver {
    async fn new(seed: u64, fixture: Fixture) -> Self {
        let mut home = SimWorld::new(seed, fixture);
        let mut server = McpServer::new("http://simulation.invalid", "isolated");
        let mut requests = server.client.isolate();
        let identity = drive(&mut home, &mut requests, server.verify_agent())
            .await
            .unwrap();
        server.authenticated.set(identity.clone()).unwrap();
        server.index.reseed();
        let (ticket, directory) =
            drive(&mut home, &mut requests, server.index.fetch(&server.client)).await;
        server
            .index
            .publish(&ticket, directory.unwrap(), &mut Pending::default())
            .unwrap();
        let (out_tx, out) = mpsc::channel(2049);
        let events = Arc::new(SessionEvents {
            out_tx,
            pump: tokio::sync::OnceCell::new(),
        });
        let hub = server.start_pump(Some(&events), identity).await.clone();
        Self {
            home,
            server: Arc::new(server),
            hub,
            events,
            requests,
            out,
            feed: Feed::seeded(seed),
        }
    }

    async fn rpc(&mut self, message: Value) -> Option<Value> {
        let prepared = self.server.prepare(message, Some(&self.events)).await;
        let response = self.server.clone().answer(prepared, Some(&self.events));
        drive(&mut self.home, &mut self.requests, response).await
    }

    async fn observe(&mut self, op: &SimStep) -> Result<Observation, Violation> {
        let mut wire = vec![];
        let mut output = match op {
            Rpc(message) => {
                let response = self.rpc(message.clone()).await.unwrap();
                wire.push(response.to_string());
                response
            }
            Subscribe(_) | SubscribeRuns => {
                let (name, cursor) = match op {
                    Subscribe(cursor) => ("device.changed", cursor.clone()),
                    _ => ("routine.ran", None),
                };
                let msg = json!({"jsonrpc":"2.0","id":2,"method":"events/stream",
                    "params":{"name":name,"cursor":cursor}});
                if let Some(error) = self.rpc(msg).await {
                    wire.push(error.to_string());
                }
                assert!(
                    drive(
                        &mut self.home,
                        &mut self.requests,
                        self.hub.flush_pending_active(&self.feed.replay)
                    )
                    .await
                );
                Value::Null
            }
            Disconnect => {
                self.rpc(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}})).await;
                Value::Null
            }
            other => self.home.step(other),
        };
        let mut pending = Pending::default();
        let reports = std::mem::take(&mut self.home.frames);
        for frame in &reports {
            let health = self.hub.observe(&frame.event, &mut pending);
            assert!(
                self.hub
                    .dispatch_frame(frame, health.as_ref(), &self.server.index.labels(), &mut self.feed)
                    .await
            );
        }
        if self.server.index.refreshing() {
            let (ticket, directory) = drive(
                &mut self.home,
                &mut self.requests,
                self.server.index.fetch(&self.server.client),
            )
            .await;
            self.server
                .index
                .publish(&ticket, directory.unwrap(), &mut pending)
                .unwrap();
        }
        if !self.feed.replay.bounded() {
            return Err(Violation::Budget);
        }
        while let Ok(frame) = self.out.try_recv() {
            wire.push(frame);
        }
        if matches!(op, Subscribe(_) | SubscribeRuns | Shadow)
            || (matches!(op, Report(..)) && !wire.is_empty())
        {
            output = Value::Array(
                wire.iter()
                    .map(|raw| serde_json::from_str(raw).unwrap())
                    .collect(),
            );
        }
        self.home.verify(op, &wire, &output)?;
        Ok(Observation {
            wire,
            output,
            reports,
        })
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

async fn check(seed: u64, fixture: Fixture, steps: &[SimStep]) -> Result<(), Violation> {
    let mut session = Session::new(seed, fixture).await;
    for op in steps {
        session.compare(op).await?;
    }
    Ok(())
}

pub(super) fn replay(seed: u64, fixture: Fixture, json: &str) -> Result<(), Violation> {
    runtime().block_on(check(
        seed,
        fixture,
        &serde_json::from_str::<Vec<SimStep>>(json).unwrap(),
    ))
}

pub(super) fn run<F: Future<Output = Session>>(
    fixture: Fixture,
    suite: impl Fn(Session) -> F + Sync,
) {
    let seeds = std::env::var("WRATH_SIM_SEEDS").map_or(1000, |s| s.parse::<u64>().unwrap());
    assert!(seeds > 0);
    let workers = match fixture {
        Fixture::Stream => 10,
        Fixture::Flood | Fixture::Replay => 5,
        Fixture::Home => 1,
    };
    let (steps, transitions) = std::thread::scope(|scope| {
        let workers = workers.min(seeds);
        let handles = (0..workers)
            .map(|worker| {
                let suite = &suite;
                scope.spawn(move || {
                    let rt = runtime();
                    let mut counts = (0, 0);
                    for seed in (worker..seeds).step_by(workers as usize) {
                        let session =
                            rt.block_on(async { suite(Session::new(seed, fixture).await).await });
                        counts.0 += session.trace.len();
                        counts.1 += session.home().transitions;
                    }
                    counts
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .fold((0, 0), |(a, b), (x, y)| (a + x, b + y))
    });
    eprintln!("{fixture:?} {seeds} seeds, {steps} steps, {transitions} kernel transitions plus exact replay");
}

#[test]
fn shrink_observed_faults() {
    for (fault, n) in [
        (Violation::Override, 2),
        (Violation::Hazard, 1),
        (Violation::Value, 1),
    ] {
        let rt = runtime();
        let trace = vec![
            Advance(10),
            Report(1, true),
            Physical(0),
            Advance(500),
            Report(2, false),
            Inject(fault),
            Advance(99),
        ];
        let reduced = rt.block_on(shrink::minimize(trace, async |ops| {
            check(37, Fixture::Home, ops).await == Err(fault)
        }));
        assert_eq!(reduced.len(), n);
        let json = serde_json::to_string(&reduced).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(replay(37, Fixture::Home, &json), Err(fault));
        eprintln!(
            "replay {:?}\n{}",
            start.elapsed(),
            shrink::regression(37, Fixture::Home, &reduced)
        );
    }
}
