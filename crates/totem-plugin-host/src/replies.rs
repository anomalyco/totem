//! `tests/replies.toml`: what a plugin's codec must make of real replies, replayed by
//! `totem plugins test` with a fixed clock and seed, and the codec lint run beside it.
//!
//! ```toml
//! [[identify]]
//! reply = '{"method":"getSystemConfig","result":{"mac":"a8bb5006033d","moduleName":"ESP01_SHRGB_03"}}'
//! found = [{ id = "a8bb5006033d", profile = "color" }]
//!
//! [[state]]
//! profile = "color"
//! reply = '{"method":"getPilot","result":{"state":true,"dimming":50}}'
//! facts = { switch = { on = true }, brightness = { level = 0.5 } }
//!
//! [[command]]
//! profile = "color"
//! request = { schema = "switch@1", payload = { on = false } }
//! sends = '{"method":"setPilot","params":{"state":false}}'
//! ```
//!
//! A binary protocol writes `reply_hex` and `sends_hex`; an `[http]` plugin writes
//! `sends = { method = "GET", path = "/rpc/Switch.Set", query = { id = "0", on = "true" } }`.
//! `facts` lists only the traits it asserts; `none = true` says a reply carries no state.
//! `device = { id = "...", data = { ... } }` gives a case the device it is for; otherwise the
//! first device an `[[identify]]` case finds with that profile is used.
//!
//! A found record that asks before it is added lists `ask` (as `sends`) instead of a profile;
//! the case for its answer gives the record back as `asked = { id = "...", name = "..." }`.

use std::collections::BTreeMap;

use psychoscript::TestClock;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::codec::{CodecContext, CodecError, CodecRequest, CodecRunner, Device, Found, HttpCall};
use crate::engine::normalise_command;
use crate::manifest::{Derived, Transport};
use crate::psychoscript::PsychoScriptCodec;
use crate::traits::StandardProfile;

/// The hub's time in a replay unless the file says otherwise: 2023-11-14 22:13:20 UTC.
pub const DEFAULT_NOW_MS: i64 = 1_700_000_000_000;
/// The seed in a replay unless the file says otherwise.
pub const DEFAULT_SEED: u64 = 42;

fn default_now() -> i64 {
    DEFAULT_NOW_MS
}

fn default_seed() -> u64 {
    DEFAULT_SEED
}

/// The whole file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replies {
    #[serde(default = "default_now")]
    pub now_ms: i64,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default)]
    pub identify: Vec<IdentifyCase>,
    #[serde(default)]
    pub state: Vec<StateCase>,
    #[serde(default)]
    pub poll: Vec<PollCase>,
    #[serde(default)]
    pub command: Vec<CommandCase>,
}

/// `[[identify]]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentifyCase {
    #[serde(default)]
    pub reply: Option<String>,
    #[serde(default)]
    pub reply_hex: Option<String>,
    /// The found record this reply answers, when it is the reply to that record's `ask`.
    #[serde(default)]
    pub asked: Option<DeviceCase>,
    pub found: Vec<FoundCase>,
}

/// One device an `[[identify]]` case expects.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoundCase {
    pub id: String,
    /// Empty for a record that asks first.
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
    /// The request the record asks for before it is added.
    #[serde(default)]
    pub ask: Option<Sends>,
}

/// The device a case is for.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCase {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
}

/// `[[state]]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateCase {
    pub profile: String,
    #[serde(default)]
    pub device: Option<DeviceCase>,
    #[serde(default)]
    pub reply: Option<String>,
    #[serde(default)]
    pub reply_hex: Option<String>,
    #[serde(default)]
    pub facts: BTreeMap<String, Value>,
    #[serde(default)]
    pub none: bool,
}

/// `[[poll]]`: the request that reads a device.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollCase {
    pub profile: String,
    #[serde(default)]
    pub device: Option<DeviceCase>,
    #[serde(default)]
    pub sends: Option<Sends>,
    #[serde(default)]
    pub sends_hex: Option<String>,
}

/// `[[command]]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandCase {
    pub profile: String,
    #[serde(default)]
    pub device: Option<DeviceCase>,
    pub request: RequestCase,
    #[serde(default)]
    pub sends: Option<Sends>,
    #[serde(default)]
    pub sends_hex: Option<String>,
    #[serde(default)]
    pub unsupported: bool,
}

/// A request as the hub would send it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestCase {
    pub schema: String,
    pub payload: Value,
}

/// What a codec must send: a datagram's text, or an HTTP call.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Sends {
    Text(String),
    Http(HttpSends),
}

/// An HTTP call a codec must send.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSends {
    #[serde(default)]
    pub method: Option<String>,
    pub path: String,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<Value>,
}

impl Replies {
    /// Parses `tests/replies.toml`; a mistake says where it is.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| format!("tests/replies.toml: {}", e.to_string().trim()))
    }
}

/// What a replay found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Cases that held.
    pub passed: usize,
    /// One sentence per case that did not, naming the case.
    pub failures: Vec<String>,
}

impl Report {
    /// Whether every case held.
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

fn reply_bytes(text: &Option<String>, hex_text: &Option<String>) -> Result<Vec<u8>, String> {
    match (text, hex_text) {
        (Some(text), None) => Ok(text.as_bytes().to_vec()),
        (None, Some(hex_text)) => unhex(hex_text).ok_or_else(|| "reply_hex is not hex".to_string()),
        _ => Err("give reply or reply_hex, not both and not neither".to_string()),
    }
}

/// Whether two JSON values say the same: numbers within 1e-9, everything else exactly.
pub fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(x), Some(y)) => (x - y).abs() <= 1e-9,
            _ => x == y,
        },
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(a, b))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        _ => a == b,
    }
}

/// Runs a plugin's codec against its recorded replies.
pub struct Replay<'a> {
    derived: &'a Derived,
    codec: &'a PsychoScriptCodec,
    replies: &'a Replies,
    ctx: CodecContext,
}

impl<'a> Replay<'a> {
    /// A replay of `replies` through `codec`, for the plugin `derived`.
    pub fn new(derived: &'a Derived, codec: &'a PsychoScriptCodec, replies: &'a Replies) -> Self {
        Self {
            derived,
            codec,
            replies,
            ctx: CodecContext {
                now_ms: replies.now_ms,
                random_seed: replies.seed,
            },
        }
    }

    /// The device a case names, or the first device an identify case finds with `profile`.
    fn device(&self, profile: &str, given: Option<&DeviceCase>) -> Device {
        let found = self
            .replies
            .identify
            .iter()
            .flat_map(|case| &case.found)
            .find(|f| f.profile == profile);
        let given = given.cloned().unwrap_or_default();
        let id = given
            .id
            .or_else(|| found.map(|f| f.id.clone()))
            .unwrap_or_else(|| format!("sample-{profile}"));
        let host = match self.derived.transport {
            Transport::CloudHttp { .. } => given.host,
            _ => given.host.or_else(|| Some("192.168.1.20".to_string())),
        };
        Device {
            slug: id.to_ascii_lowercase(),
            name: given
                .name
                .or_else(|| found.and_then(|f| f.name.clone()))
                .unwrap_or_else(|| id.clone()),
            data: given
                .data
                .or_else(|| found.and_then(|f| f.data.clone()))
                .unwrap_or(Value::Null),
            id,
            profile: profile.to_string(),
            host,
        }
    }

    /// Runs every case.
    pub fn run(&self) -> Report {
        let mut report = Report::default();
        let mut check = |label: String, result: Result<(), String>| match result {
            Ok(()) => report.passed += 1,
            Err(why) => report.failures.push(format!("{label}: {why}")),
        };
        for (n, case) in self.replies.identify.iter().enumerate() {
            check(format!("[[identify]] {}", n + 1), self.identify_case(case));
        }
        for (n, case) in self.replies.state.iter().enumerate() {
            check(
                format!("[[state]] {} ({})", n + 1, case.profile),
                self.state_case(case),
            );
        }
        for (n, case) in self.replies.poll.iter().enumerate() {
            check(
                format!("[[poll]] {} ({})", n + 1, case.profile),
                self.poll_case(case),
            );
        }
        for (n, case) in self.replies.command.iter().enumerate() {
            check(
                format!(
                    "[[command]] {} ({} {})",
                    n + 1,
                    case.profile,
                    case.request.schema
                ),
                self.command_case(case),
            );
        }
        report
    }

    /// What `identify` makes of a case's reply, given the record it answers if there is one.
    fn identified(&self, case: &IdentifyCase) -> Result<Vec<Found>, String> {
        let reply = reply_bytes(&case.reply, &case.reply_hex)?;
        match &case.asked {
            Some(asked) => {
                let mut record = Found::new(asked.id.clone().unwrap_or_default(), "");
                record.name = asked.name.clone();
                record.data = asked.data.clone().unwrap_or(Value::Null);
                self.codec.identify_asked(&record, &reply, &self.ctx)
            }
            None => self.codec.identify(&reply, &self.ctx),
        }
        .map_err(|e| e.to_string())
    }

    fn identify_case(&self, case: &IdentifyCase) -> Result<(), String> {
        let found = self.identified(case)?;
        let got: Vec<String> = found
            .iter()
            .map(|f| format!("{} ({})", f.id, f.profile))
            .collect();
        let want: Vec<String> = case
            .found
            .iter()
            .map(|f| format!("{} ({})", f.id, f.profile))
            .collect();
        if got != want {
            return Err(format!(
                "found [{}], expected [{}]",
                got.join(", "),
                want.join(", ")
            ));
        }
        for (f, w) in found.iter().zip(&case.found) {
            if let Some(name) = &w.name {
                if f.name.as_deref() != Some(name.as_str()) {
                    return Err(format!("{} is named {:?}, expected {name:?}", f.id, f.name));
                }
            }
            if let Some(data) = &w.data {
                if !same(&f.data, data) {
                    return Err(format!("{} keeps data {}, expected {data}", f.id, f.data));
                }
            }
            match (&f.ask, &w.ask) {
                (Some(request), Some(_)) => compare_sends(request, w.ask.as_ref(), None)?,
                (None, None) => {}
                (Some(request), None) => {
                    return Err(format!(
                        "{} asks {}, expected a device",
                        f.id,
                        describe(request)
                    ))
                }
                (None, Some(_)) => return Err(format!("{} does not ask first", f.id)),
            }
        }
        Ok(())
    }

    fn state_case(&self, case: &StateCase) -> Result<(), String> {
        let reply = reply_bytes(&case.reply, &case.reply_hex)?;
        let dev = self.device(&case.profile, case.device.as_ref());
        let facts = self
            .codec
            .decode_state(&dev, &reply, &self.ctx)
            .map_err(|e| e.to_string())?;
        if case.none {
            return if facts.is_empty() {
                Ok(())
            } else {
                Err(format!("gave facts {}, expected none", json!(facts)))
            };
        }
        for (trait_name, want) in &case.facts {
            match facts.get(trait_name) {
                Some(got) if same(got, want) => {}
                Some(got) => return Err(format!("{trait_name} is {got}, expected {want}")),
                None => return Err(format!("no {trait_name} fact, expected {want}")),
            }
        }
        Ok(())
    }

    fn poll_case(&self, case: &PollCase) -> Result<(), String> {
        let dev = self.device(&case.profile, case.device.as_ref());
        let request = self
            .codec
            .poll_request(&dev, &self.ctx)
            .ok_or_else(|| "poll gave no request".to_string())?;
        compare_sends(&request, case.sends.as_ref(), case.sends_hex.as_deref())
    }

    fn command_case(&self, case: &CommandCase) -> Result<(), String> {
        let schema = totem_core::SchemaName::parse(&case.request.schema)
            .map_err(|_| format!("'{}' is not a schema name", case.request.schema))?;
        let profile = self
            .derived
            .profiles
            .get(&case.profile)
            .ok_or_else(|| format!("plugin.toml has no profile '{}'", case.profile))?;
        if !profile.accepts().contains(&schema) {
            return Err(format!(
                "profile '{}' does not take {}",
                case.profile,
                schema.as_str()
            ));
        }
        let dev = self.device(&case.profile, case.device.as_ref());
        let command = normalise_command(self.derived, schema.family(), &case.request.payload);
        match self.codec.encode_command(&dev, &command, &self.ctx) {
            Err(CodecError::Unsupported) if case.unsupported => Ok(()),
            Err(err) => Err(err.to_string()),
            Ok(_) if case.unsupported => Err("was sent, expected unsupported".to_string()),
            Ok(request) => compare_sends(&request, case.sends.as_ref(), case.sends_hex.as_deref()),
        }
    }
}

fn describe(request: &CodecRequest) -> String {
    match request {
        CodecRequest::Datagram(bytes) | CodecRequest::Frame(bytes) => {
            match std::str::from_utf8(bytes) {
                Ok(text) => format!("'{text}'"),
                Err(_) => format!("hex {}", hex(bytes)),
            }
        }
        CodecRequest::Http(call) => describe_http(call),
    }
}

fn describe_http(call: &HttpCall) -> String {
    let query: Vec<String> = call.query.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut out = format!("{} {}", call.method.as_str(), call.path);
    if !query.is_empty() {
        out.push('?');
        out.push_str(&query.join("&"));
    }
    if let Some(body) = &call.body {
        out.push(' ');
        out.push_str(&String::from_utf8_lossy(body));
    }
    out
}

fn compare_sends(
    request: &CodecRequest,
    sends: Option<&Sends>,
    sends_hex: Option<&str>,
) -> Result<(), String> {
    let differ = |want: String| Err(format!("sent {}, expected {want}", describe(request)));
    match (request, sends, sends_hex) {
        (_, None, None) => Ok(()),
        (CodecRequest::Datagram(bytes) | CodecRequest::Frame(bytes), None, Some(want)) => {
            match unhex(want) {
                Some(want_bytes) if &want_bytes == bytes => Ok(()),
                Some(want_bytes) => differ(format!("hex {}", hex(&want_bytes))),
                None => Err("sends_hex is not hex".to_string()),
            }
        }
        (
            CodecRequest::Datagram(bytes) | CodecRequest::Frame(bytes),
            Some(Sends::Text(want)),
            None,
        ) => {
            if bytes == want.as_bytes() {
                Ok(())
            } else {
                differ(format!("'{want}'"))
            }
        }
        (CodecRequest::Http(call), Some(Sends::Http(want)), None) => {
            let method = want.method.as_deref().unwrap_or("GET");
            let query: BTreeMap<String, String> = call.query.iter().cloned().collect();
            let body_same = match (&want.body, &call.body) {
                (None, None) => true,
                (Some(want), Some(got)) => {
                    let got_text = String::from_utf8_lossy(got);
                    match (want, serde_json::from_str::<Value>(&got_text)) {
                        (Value::String(text), _) if *text == got_text => true,
                        (Value::String(text), Ok(got_json)) => serde_json::from_str::<Value>(text)
                            .is_ok_and(|want_json| same(&want_json, &got_json)),
                        (want, Ok(got_json)) => same(want, &got_json),
                        _ => false,
                    }
                }
                _ => false,
            };
            if call.method.as_str() == method
                && call.path == want.path
                && query == want.query
                && body_same
            {
                Ok(())
            } else {
                let mut text = format!("{method} {}", want.path);
                if !want.query.is_empty() {
                    let pairs: Vec<String> =
                        want.query.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    text.push('?');
                    text.push_str(&pairs.join("&"));
                }
                if let Some(body) = &want.body {
                    text.push_str(&format!(" {body}"));
                }
                differ(text)
            }
        }
        _ => Err(format!(
            "sent {}, which is not the kind of request the case expects",
            describe(request)
        )),
    }
}

/// A request each standard trait might be sent, to check a codec has an answer for it.
pub fn sample_request(trait_name: &str) -> Value {
    match trait_name {
        "switch" | "fan" | "valve" => json!({ "on": true }),
        "brightness" => json!({ "level": 0.5 }),
        "color" => json!({ "hue": 120.0, "saturation": 1.0 }),
        "color_temp" => json!({ "kelvin": 3000 }),
        "blind" => json!({ "position": 0.5 }),
        "cover" => json!({ "action": "open" }),
        "lock" => json!({ "locked": true }),
        "thermostat" => json!({ "target_celsius": 21.0 }),
        "security_system" => json!({ "target_state": "armed_away" }),
        "media_player" => json!({ "action": "play" }),
        _ => json!({}),
    }
}

/// The codec checked against its own manifest: every profile an `[[identify]]` case finds is
/// declared, and every trait a profile takes has an answer in `encodeCommand`. One sentence per
/// problem; none means the codec fits its manifest.
pub fn lint(derived: &Derived, codec: &PsychoScriptCodec, replies: &Replies) -> Vec<String> {
    let mut problems = Vec::new();
    let replay = Replay::new(derived, codec, replies);
    for (n, case) in replies.identify.iter().enumerate() {
        if let Ok(found) = replay.identified(case) {
            for item in found {
                if item.ask.is_none() && !derived.profiles.contains_key(&item.profile) {
                    problems.push(format!(
                        "[[identify]] {}: identify gave profile '{}', which plugin.toml does not declare in [profiles]",
                        n + 1,
                        item.profile
                    ));
                }
            }
        }
    }
    for (name, profile) in &derived.profiles {
        let known = replies
            .identify
            .iter()
            .flat_map(|case| &case.found)
            .any(|f| &f.profile == name);
        let dev = replay.device(name, None);
        for schema in profile.accepts() {
            let command =
                normalise_command(derived, schema.family(), &sample_request(schema.family()));
            match codec.encode_command(&dev, &command, &replay.ctx) {
                Ok(_) => {}
                Err(CodecError::Unsupported) => problems.push(format!(
                    "profile '{name}' takes {}, but encodeCommand gives null for it",
                    schema.as_str()
                )),
                Err(err) if known => problems.push(format!(
                    "profile '{name}' takes {}, but encodeCommand fails: {err}",
                    schema.as_str()
                )),
                Err(_) => {}
            }
        }
    }
    problems
}

/// Replays `replies` with the codec reading a [`TestClock`] at the file's `now_ms` and the
/// file's seed, so the same file always gives the same bytes.
pub fn replay(derived: &Derived, codec: &PsychoScriptCodec, replies: &Replies) -> Report {
    codec.set_test_clock(Some(TestClock::new(replies.now_ms)));
    let report = Replay::new(derived, codec, replies).run();
    codec.set_test_clock(None);
    report
}
