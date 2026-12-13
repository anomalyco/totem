//! The server keeps the rules of every protocol version it agrees to.
//!
//! Each version it accepts at `initialize` is walked through what that version asks of a
//! server over stdio: version negotiation, the capabilities it declares against the methods it
//! answers, one page for `tools/list` and `resources/list`, `ping`, cancellation, JSON-RPC
//! batches (2025-03-26 requires them: requests and notifications mixed, an empty batch, one bad
//! member), the error codes JSON-RPC fixes, and every protocol error a plain sentence.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};
use tokio::net::TcpListener;
use totem_mcp::McpServer;

const VERSIONS: [&str; 2] = ["2024-11-05", "2025-03-26"];
const LATEST: &str = "2025-03-26";

/// A running server and the two ends of its stdio.
struct Session {
    input: DuplexStream,
    output: Lines<BufReader<DuplexStream>>,
    served: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Session {
    fn start(url: &str, token: &str) -> Self {
        let server = Arc::new(McpServer::stdio(url.to_owned(), token.to_owned(), false, true).unwrap());
        let (input, server_in) = tokio::io::duplex(1 << 20);
        let (server_out, output) = tokio::io::duplex(1 << 20);
        let served = tokio::spawn(server.serve(BufReader::new(server_in), server_out));
        Self { input, output: BufReader::new(output).lines(), served }
    }

    async fn send(&mut self, line: &str) {
        self.input.write_all(line.as_bytes()).await.unwrap();
        self.input.write_all(b"\n").await.unwrap();
    }

    async fn answer(&mut self) -> Value {
        let line = self.output.next_line().await.unwrap().expect("an answer");
        serde_json::from_str(&line).unwrap_or_else(|err| panic!("not JSON ({err}): {line}"))
    }

    async fn ask(&mut self, message: Value) -> Value {
        self.send(&message.to_string()).await;
        self.answer().await
    }

    /// Closes stdin and returns every line the server wrote after that.
    async fn finish(mut self) -> Vec<Value> {
        self.input.shutdown().await.unwrap();
        drop(self.input);
        self.served.await.unwrap().unwrap();
        let mut rest = Vec::new();
        while let Some(line) = self.output.next_line().await.unwrap() {
            rest.push(serde_json::from_str(&line).unwrap());
        }
        rest
    }
}

struct Hub {
    url: String,
    token: String,
    supervisor: Arc<totem_core::Supervisor>,
}

impl Drop for Hub {
    fn drop(&mut self) { self.supervisor.shutdown_all(); }
}

async fn start_hub() -> Hub {
    use totem_core::{EventBus, GrantTarget, PathGlob, PrincipalId, SchemaPattern, Supervisor};
    let bus = EventBus::new("protocol");
    let agent = PrincipalId::new("/principals/agent").unwrap();
    bus.grants().register_household(agent.clone(), totem_core::household::PrincipalRole::Agent);
    bus.grants().add_grant(totem_core::Grant::new(agent.clone(), totem_core::BusAction::Receive,
        GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, totem_core::GrantEffect::Allow,
        PrincipalId::root())).unwrap();
    let token = bus.grants().mint_stream_token(&agent, GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any, 600).unwrap().encode_bearer().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let supervisor = Supervisor::new(bus);
    supervisor.start_root_adapter(Arc::new(totem_server::ServerAdapter::with_listener(listener).unwrap())).unwrap();
    Hub { url, token, supervisor }
}

fn assert_sentence(error: &Value, context: &str) {
    let message = error["message"].as_str().unwrap_or_else(|| panic!("{context}: no message: {error}"));
    let first = message.chars().next().unwrap_or(' ');
    assert!(first.is_uppercase() || first == '"', "{context}: not a sentence: {message:?}");
    assert!(message.ends_with('.'), "{context}: not a sentence: {message:?}");
    for internal in ["line 1", "column", "invalid type", "expected", "EOF", "Error(", "u64", "f64", "map,"] {
        assert!(!message.contains(internal), "{context}: parser internals {internal:?}: {message:?}");
    }
}

#[tokio::test]
async fn every_accepted_version_is_negotiated_and_its_rules_kept() {
    let hub = start_hub().await;
    for version in VERSIONS {
        let mut session = Session::start(&hub.url, &hub.token);
        // Before initialize, a ping is answered.
        let pong = session.ask(json!({ "jsonrpc": "2.0", "id": 0, "method": "ping" })).await;
        assert_eq!(pong["result"], json!({}), "{version}: {pong}");

        let init = session
            .ask(json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": version, "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } },
            }))
            .await;
        assert_eq!(init["result"]["protocolVersion"], version, "{init}");
        session.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()).await;

        // What it declares, it answers; what it does not declare, it does not claim.
        let capabilities = init["result"]["capabilities"].clone();
        assert!(capabilities.get("tools").is_some(), "{capabilities}");
        let tools = session.ask(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).await;
        assert!(tools["result"]["tools"].as_array().is_some_and(|t| !t.is_empty()), "{tools}");
        assert!(tools["result"].get("nextCursor").is_none(), "one page: {tools}");
        if capabilities.get("resources").is_some() {
            let resources = session.ask(json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list" })).await;
            assert!(resources["result"]["resources"].is_array(), "{resources}");
        }
        for undeclared in ["prompts", "logging", "completions"] {
            assert!(capabilities.get(undeclared).is_none(), "{undeclared} is declared: {capabilities}");
        }
        let prompts = session.ask(json!({ "jsonrpc": "2.0", "id": 4, "method": "prompts/list" })).await;
        assert_eq!(prompts["error"]["code"], -32601, "{prompts}");
        assert_sentence(&prompts["error"], "a method it does not have");

        // A cursor it never gave out is refused, as invalid params.
        for method in ["tools/list", "resources/list"] {
            let paged = session
                .ask(json!({ "jsonrpc": "2.0", "id": 5, "method": method, "params": { "cursor": "page-2" } }))
                .await;
            assert_eq!(paged["error"]["code"], -32602, "{method}: {paged}");
            assert_sentence(&paged["error"], method);
        }

        // Batches: requests and notifications mixed, answered as one array of the requests'.
        session
            .send(
                &json!([
                    { "jsonrpc": "2.0", "id": 10, "method": "ping" },
                    { "jsonrpc": "2.0", "method": "notifications/initialized" },
                    { "jsonrpc": "2.0", "id": 11, "method": "tools/list" },
                ])
                .to_string(),
            )
            .await;
        let batch = session.answer().await;
        let answers = batch.as_array().unwrap_or_else(|| panic!("{version}: a batch is answered with an array: {batch}"));
        let ids: Vec<&Value> = answers.iter().map(|a| &a["id"]).collect();
        assert_eq!(ids, [&json!(10), &json!(11)], "{batch}");

        // An empty batch is one invalid request.
        let empty = session.ask(json!([])).await;
        assert_eq!(empty["error"]["code"], -32600, "{empty}");
        assert_eq!(empty["id"], Value::Null, "{empty}");
        assert_sentence(&empty["error"], "an empty batch");

        // One bad member is answered on its own; the rest are answered as usual.
        session.send(r#"[{"jsonrpc":"2.0","id":12,"method":"ping"},5,{"jsonrpc":"2.0","id":13}]"#).await;
        let mixed = session.answer().await;
        let mixed = mixed.as_array().unwrap_or_else(|| panic!("{mixed}"));
        assert_eq!(mixed.len(), 3, "{mixed:?}");
        assert_eq!(mixed[0]["id"], 12);
        assert_eq!(mixed[0]["result"], json!({}));
        assert_eq!(mixed[1]["error"]["code"], -32600, "{mixed:?}");
        assert_eq!(mixed[1]["id"], Value::Null);
        assert_eq!(mixed[2]["error"]["code"], -32600, "{mixed:?}");
        assert_eq!(mixed[2]["id"], 13);
        for answer in mixed.iter().skip(1) {
            assert_sentence(&answer["error"], "a bad batch member");
        }

        // A batch of notifications alone has no answer: the next line is the ping's.
        session.send(r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#).await;
        let next = session.ask(json!({ "jsonrpc": "2.0", "id": 14, "method": "ping" })).await;
        assert_eq!(next["id"], 14, "{next}");

        assert!(session.finish().await.is_empty());
    }
}

#[tokio::test]
async fn an_unknown_version_gets_the_latest_this_server_keeps() {
    let hub = start_hub().await;
    let mut session = Session::start(&hub.url, &hub.token);
    for (id, asked) in [(1, json!("1999-01-01")), (2, json!("2099-12-31")), (3, Value::Null)] {
        let init = session
            .ask(json!({ "jsonrpc": "2.0", "id": id, "method": "initialize", "params": { "protocolVersion": asked, "capabilities": {} } }))
            .await;
        assert_eq!(init["result"]["protocolVersion"], LATEST, "{asked}: {init}");
    }
    session.finish().await;
}

#[tokio::test]
async fn every_protocol_error_has_its_code_and_a_plain_sentence() {
    let hub = start_hub().await;
    let mut session = Session::start(&hub.url, &hub.token);
    let cases: Vec<(&str, String, i64)> = vec![
        ("broken JSON", r#"{"jsonrpc":"2.0","id":7,"method":"#.to_string(), -32700),
        ("not an object", "42".to_string(), -32600),
        ("no method", json!({ "jsonrpc": "2.0", "id": 1 }).to_string(), -32600),
        ("a method that is not text", json!({ "jsonrpc": "2.0", "id": 1, "method": 5 }).to_string(), -32600),
        ("wrong jsonrpc", json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }).to_string(), -32600),
        ("params that are text", json!({ "jsonrpc": "2.0", "id": 1, "method": "ping", "params": "x" }).to_string(), -32600),
        ("an id that is an object", json!({ "jsonrpc": "2.0", "id": {}, "method": "ping" }).to_string(), -32600),
        ("unknown method", json!({ "jsonrpc": "2.0", "id": 1, "method": "nope/nothing" }).to_string(), -32601),
        ("unknown tool", json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "totally_made_up" } }).to_string(), -32602),
        ("tools/call without params", json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call" }).to_string(), -32602),
        ("tools/call with a number for a name", json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": 5 } }).to_string(), -32602),
        ("activate_scene without a scene", json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "activate_scene", "arguments": {} } }).to_string(), -32602),
        ("a schema that is not name@major", json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "send_device_request", "arguments": { "path": "/home/x", "schema": "xxxx", "payload": {} } } }).to_string(), -32602),
        ("a path that is not a path", json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "send_device_request", "arguments": { "path": "no slash", "schema": "switch@1", "payload": {} } } }).to_string(), -32602),
        ("resources/read without params", json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/read" }).to_string(), -32602),
        ("an unknown resource", json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": { "uri": "totem://nothing" } }).to_string(), -32602),
        ("a line too long", format!("\"{}\"", "a".repeat(1_100_000)), -32600),
    ];
    for (what, line, code) in cases {
        session.send(&line).await;
        let answer = session.answer().await;
        assert_eq!(answer["error"]["code"], code, "{what}: {answer}");
        assert_sentence(&answer["error"], what);
    }
    session.send("\u{0}\u{1}").await;
    let answer = session.answer().await;
    assert_eq!(answer["error"]["code"], -32700, "{answer}");
    assert_sentence(&answer["error"], "control characters");

    // A very long name the assistant typed is not echoed back whole.
    let long = "x".repeat(10_000);
    let answer = session
        .ask(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": long } }))
        .await;
    assert!(answer.to_string().len() < 1_000, "a 10 000 character name was echoed back: {} bytes", answer.to_string().len());
    session.finish().await;
}

#[tokio::test]
async fn a_cancelled_request_is_never_answered_and_the_rest_go_on() {
    // Keep the status request in flight until the client drops its HTTP
    // connection. All other branches of home_status can finish normally.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let reached = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(tokio::sync::Notify::new());
    let signals = (reached.clone(), cancelled.clone());
    let hub = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let (reached, cancelled) = signals.clone();
            connections.spawn(async move {
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("")
                    .split('?').next().unwrap().to_owned();
                loop {
                    line.clear();
                    if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" { break; }
                }
                let mut socket = socket.into_inner();
                let body = match path.as_str() {
                    "/v1/grants" => json!({
                        "role":"agent","kind":"llm_agent","subscriber_class":"agent","critical_rule":"never",
                        "principal":"/principals/agent","grant_epoch":1,"grants":[]
                    }),
                    "/v1/events" => {
                        let connected = totem_protocol::StreamControl::Connected {
                            principal: totem_core::PrincipalId::new("/principals/agent").unwrap(),
                            grant_epoch: totem_core::GrantEpoch(1),
                        };
                        let frame = format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\nevent: control\ndata: {}\n\n",
                            serde_json::to_string(&connected).unwrap());
                        socket.write_all(frame.as_bytes()).await.unwrap();
                        let _ = socket.readable().await;
                        return;
                    }
                    "/v1/hub" => {
                        reached.notify_one();
                        let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
                        cancelled.notify_one();
                        return;
                    }
                    "/v1/devices" => json!({"devices":[],"policies":[]}),
                    "/v1/integrations" => json!({"integrations":[]}),
                    "/v1/approvals" => json!({"approvals":[]}),
                    "/v1/rooms" => json!({"rooms":[]}),
                    _ => panic!("unexpected request {path}"),
                }.to_string();
                let reply = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    let mut session = Session::start(&url, "totem_mock_token_123");
    session
        .send(&json!({ "jsonrpc": "2.0", "id": "slow", "method": "tools/call", "params": { "name": "hub_status", "arguments": {} } }).to_string())
        .await;
    reached.notified().await;
    session
        .send(&json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "slow", "reason": "the person changed their mind" } }).to_string())
        .await;
    let pong = session.ask(json!({ "jsonrpc": "2.0", "id": "after", "method": "ping" })).await;
    assert_eq!(pong["id"], "after", "{pong}");
    cancelled.notified().await;
    // Initialize is never cancelled.
    session
        .send(&json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 1 } }).to_string())
        .await;
    let init = session
        .ask(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": LATEST, "capabilities": {} } }))
        .await;
    assert_eq!(init["id"], 1, "{init}");
    let rest = session.finish().await;
    hub.abort();
    assert!(rest.iter().all(|answer| answer["id"] != "slow"), "the cancelled request was answered: {rest:?}");
}
