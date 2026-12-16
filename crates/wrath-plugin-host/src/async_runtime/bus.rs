//! Only approved requests delivered by the kernel become commands. Paths, schema
//! versions, safety classes, causality and response identities stay in Rust.

use super::{error, invoke, methods, milliseconds, text, Call, Op, V};
use crate::engine::{codes, normalise_command, progress, Progress, MAX_DEVICES, MAX_SLUG_LEN};
use crate::manifest::{Derived, ADAPTER_ERROR_SCHEMA};
use crate::traits::{is_retained_trait, StandardProfile};
use psychoscript::{HostFunction, HostResult};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use wrath_adapter_sdk::schemas;
use wrath_core::{
    AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, Event, EventKind, Grant,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, RouteFilter, SchemaName,
    SchemaPattern, Subscription, ThingId,
};

const DISCOVERY: &str = "/adapters/discovery";
const FOUND: &str = "discovery.found@1";
const LOST: &str = "discovery.lost@1";

fn watches(d: &Derived) -> bool {
    d.discovery.mdns.is_some() || d.discovery.ssdp_st.is_some()
}

pub(crate) fn grant_discovery(d: &Derived, m: &mut AdapterManifest) {
    if watches(d) {
        for schema in [FOUND, LOST] {
            m.bus_grants.push(Grant::new(
                m.principal.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(Path::new(DISCOVERY).expect("static path")),
                SchemaPattern::Exact(SchemaName::parse(schema).expect("static schema")),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
    }
}

enum Input {
    Command(Box<Event>),
    Sighting(V),
}

#[derive(Clone)]
pub(super) struct Inbox {
    commands: Arc<Subscription>,
    local_ack: bool,
    discovery: Option<Arc<Subscription>>,
    mdns: Option<String>,
    ssdp: Option<String>,
}

impl Inbox {
    pub(super) fn new(ctx: &AdapterContext, d: &Derived) -> Result<Self, CoreError> {
        let glob = PathGlob::new(format!("{}/**", d.owned_prefix().as_str()))?;
        let commands = ctx.subscribe(
            RouteFilter::new(GrantTarget::PathGlob(glob), SchemaPattern::Any).with_retained(false),
            DeliveryClass::Reliable { capacity: 64 },
        );
        let discovery = watches(d).then(|| {
            Arc::new(ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::ExactPath(Path::new(DISCOVERY).expect("static path")),
                    SchemaPattern::Any,
                ),
                DeliveryClass::Latest { capacity: 64 },
            ))
        });
        Ok(Self {
            commands: Arc::new(commands),
            local_ack: d.explicit_ack(),
            discovery,
            mdns: d.discovery.mdns.clone(),
            ssdp: d.discovery.ssdp_st.clone(),
        })
    }

    pub(super) fn bind(self, tx: &mpsc::Sender<Call>, api: &mut Vec<(&'static str, V)>) {
        let mut bus = methods(tx, &["mount", "unmount", "emit", "refuse"]);
        if self.local_ack {
            bus.extend(methods(tx, &["ack"]));
        }
        bus.push(("nextCommand", self.waiter(tx, true)));
        if self.discovery.is_some() {
            api.push((
                "discovery",
                V::object([("nextEvent", self.waiter(tx, false))]),
            ));
        }
        api.push(("bus", V::object(bus)));
    }

    // The kit can wait for either input in one call. A JS Promise.race would
    // leave the losing subscription active, silently consuming later events.
    fn waiter(&self, tx: &mpsc::Sender<Call>, commands: bool) -> V {
        let inbox = self.clone();
        let tx = tx.clone();
        HostFunction::new_async(move |args, _| {
            let inbox = inbox.clone();
            let tx = tx.clone();
            async move {
                let both = matches!(args.get(1), Some(V::Bool(true)));
                let wait = async {
                    tokio::select! {
                        request = inbox.command(), if commands => request.map(Box::new).map(Input::Command),
                        event = inbox.sighting(), if !commands || both => event.map(Input::Sighting),
                    }
                };
                let received = match args.first() {
                    None => wait.await?,
                    ms => match tokio::time::timeout(milliseconds(ms)?, wait).await {
                        Ok(result) => result?,
                        Err(_) => return Ok(V::Null),
                    },
                };
                match received {
                    Input::Command(request) => invoke(tx, Op::Command(request), vec![]).await,
                    Input::Sighting(sighting) => Ok(sighting),
                }
            }
        })
        .into()
    }

    async fn command(&self) -> Result<Event, V> {
        while let Some(delivery) = self.commands.recv().await {
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            if matches!(delivery.event.kind, EventKind::Request { .. }) {
                return Ok(delivery.event);
            }
        }
        Err(error("command stream ended"))
    }

    async fn sighting(&self) -> HostResult {
        let Some(sub) = &self.discovery else {
            return std::future::pending().await;
        };
        while let Some(delivery) = sub.recv().await {
            let event = delivery.event;
            if event.emitter.as_str() != DISCOVERY
                || !matches!(event.kind, EventKind::Fact)
                || !matches!(event.schema.as_str(), FOUND | LOST)
            {
                continue;
            }
            let payload = &event.payload;
            let expected = match payload["transport"].as_str() {
                Some("mdns") => self.mdns.as_deref(),
                Some("ssdp") => self.ssdp.as_deref(),
                _ => None,
            };
            if expected.is_some_and(|s| payload["service_type"] == s) {
                return Ok(V::from_json(
                    &json!({"schema":event.schema.as_str(),"payload":payload}),
                ));
            }
        }
        Err(error("discovery ended"))
    }
}

struct Device {
    thing: ThingId,
    path: Path,
    profile: String,
    data: Value,
    retained: HashMap<String, Value>,
}

// Build the wire schemas once per host. Alias spellings have the same type
// and limits as their canonical field, even when extra properties are allowed.
fn payload_schemas() -> HashMap<String, Value> {
    let catalog = schemas::traits::ALL_TRAITS.iter().map(|spec| {
        let mut schema = spec.to_schema();
        if let Some(properties) = schema
            .json_schema
            .get_mut("properties")
            .and_then(Value::as_object_mut)
        {
            for field in spec.fields {
                for &alias in field.aliases {
                    if let Some(definition) = properties.get(field.canonical).cloned() {
                        properties.entry(alias).or_insert(definition);
                    }
                }
            }
        }
        schema
    });
    catalog
        .chain(crate::traits::service_schemas())
        .map(|s| (s.name.family().to_owned(), s.json_schema))
        .collect()
}

// Services with distinct request schemas can validate commands directly.
// Other services share a name but describe only their readings.
fn valid_command(name: &str, schema: &Value, payload: &Value) -> bool {
    use schemas::traits::{self, FieldType, ThermostatSetpointC, Unit};

    let Some(spec) = traits::lookup(name) else {
        return !name.ends_with(".request") || valid(schema, payload);
    };
    if let Some(options) = schema["oneOf"].as_array() {
        return options
            .iter()
            .any(|option| option["title"] == "command" && valid(option, payload));
    }
    // Device readings can exceed the safe write range. Only apply setpoint
    // limits to writable temperatures and never silently change a thermostat.
    valid(schema, payload)
        && spec
            .fields
            .iter()
            .filter(|f| f.writable)
            .all(|field| match field.ty {
                FieldType::Number {
                    unit: Unit::Celsius,
                    ..
                } => ThermostatSetpointC::read(payload, *field).is_ok(),
                _ => true,
            })
}

// Guest conversion maps non-finite numbers to null, which would silently
// pass nullable fields. Check before converting, including nested values.
fn fact_payload(value: &V) -> Option<Value> {
    fn finite(v: &V, depth: usize) -> bool {
        if depth > 128 {
            return false;
        }
        match v {
            V::Number(n) => n.is_finite(),
            V::Array(items) => items.iter().flatten().all(|v| finite(v, depth + 1)),
            V::Object(entries) => entries.iter().all(|(_, v)| finite(v, depth + 1)),
            _ => true,
        }
    }
    if !finite(value, 0) {
        return None;
    }
    value.to_json()
}

pub(super) struct Devices<'a> {
    ctx: AdapterContext,
    derived: &'a Derived,
    mounted: HashMap<String, Device>,
    schemas: HashMap<String, Value>,
    pending: Option<Event>,
    health: wrath_adapter_sdk::health::HealthTracker,
}

impl<'a> Devices<'a> {
    pub(super) fn new(ctx: AdapterContext, derived: &'a Derived) -> Self {
        let schemas = payload_schemas();
        let health = wrath_adapter_sdk::health::HealthTracker::new(ctx.manifest().name.clone());
        Self {
            ctx,
            derived,
            mounted: HashMap::new(),
            schemas,
            pending: None,
            health,
        }
    }

    pub(super) fn call(&mut self, op: Op, args: &[V]) -> HostResult {
        match op {
            Op::Command(event) => {
                self.refuse(false)?;
                let id = event
                    .path
                    .as_str()
                    .strip_prefix(self.derived.owned_prefix().as_str())
                    .unwrap_or_default()
                    .trim_start_matches('/');
                let device = self
                    .mounted
                    .get(id)
                    .ok_or_else(|| error("unknown device"))?;
                let name = event.schema.family();
                if device.thing != event.thing_id
                    || !self.derived.profiles[&device.profile]
                        .accepts()
                        .contains(&event.schema)
                {
                    return Err(error("command outside profile"));
                }
                let cmd = normalise_command(self.derived, name, &event.payload);
                if !self
                    .schemas
                    .get(name)
                    .is_some_and(|schema| valid_command(name, schema, &cmd.payload))
                {
                    self.pending = Some(*event);
                    return self.refuse(true);
                }
                let result = json!({"id":id,"principal":event.emitter.as_str(),"trait":name,"payload":cmd.payload,"current":device.retained.get(name),"data":device.data});
                self.pending = Some(*event);
                Ok(V::from_json(&result))
            }
            Op::Method("mount") => {
                self.mount(args.first().ok_or_else(|| error("expected device"))?)
            }
            Op::Method("unmount") => {
                let id = text(args.first())?;
                if let Some(device) = self.mounted.get(id) {
                    self.ctx
                        .unmount_owned(&device.path)
                        .map_err(|_| error("unmount failed"))?;
                    self.mounted.remove(id);
                }
                Ok(V::Null)
            }
            Op::Method("emit") => {
                let payload = args
                    .get(2)
                    .and_then(fact_payload)
                    .ok_or_else(|| error("expected fact payload"))?;
                self.emit(text(args.first())?, text(args.get(1))?, payload)
            }
            Op::Method("ack") => {
                let request = self
                    .pending
                    .take()
                    .ok_or_else(|| error("no pending command"))?;
                self.ctx
                    .emit(Event::response_to(
                        &request,
                        wrath_adapter_sdk::adapter_ack_name(),
                        json!({"ok":true}),
                        self.ctx.principal().clone(),
                        Origin::Adapter,
                    ))
                    .map_err(|_| error("ack failed"))?;
                Ok(V::Null)
            }
            _ => {
                self.refuse(args.first().and_then(V::as_str) == Some(codes::UNSUPPORTED_CAPABILITY))
            }
        }
    }

    fn refuse(&mut self, unsupported: bool) -> HostResult {
        if let Some(request) = self.pending.take() {
            // A device already known to be offline is unreachable. For physical
            // controls keep the uncertain outcome: the write may have taken effect.
            let offline = self.mounted.values().any(|device| {
                device.thing == request.thing_id
                    && !self.derived.profiles[&device.profile].actuates()
                    && device
                        .retained
                        .get("availability")
                        .is_some_and(|v| v["status"] == "down")
            });
            let payload = if unsupported {
                json!({"ok":false,"code":codes::UNSUPPORTED_CAPABILITY,"message":"The device does not support this command"})
            } else if offline {
                json!({"ok":false,"code":"offline","message":"The device did not answer"})
            } else {
                json!({"ok":false,"code":"not_confirmed","message":"No matching state was reported"})
            };
            let response = Event::response_to(
                &request,
                SchemaName::parse(ADAPTER_ERROR_SCHEMA).expect("static schema"),
                payload,
                self.ctx.principal().clone(),
                Origin::Adapter,
            );
            self.ctx
                .emit(response)
                .map_err(|_| error("refusal failed"))?;
        }
        Ok(V::Null)
    }

    fn mount(&mut self, record: &V) -> HostResult {
        let id = text(record.get("id"))?;
        let profile = text(record.get("profile"))?;
        let nested = id.split_once('/').is_some_and(|(group, key)| {
            if self.derived.id == "ev" && group == "charger" {
                let (n, reading) = key.split_once('/').unwrap_or((key, ""));
                return matches!(n.parse::<u8>(), Ok(1..=8))
                    && matches!(reading, "" | "power" | "energy");
            }
            if self.derived.id == "bambu" {
                return !group.is_empty()
                    && group.len() <= 48
                    && group
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && matches!(
                        key,
                        "printer"
                            | "bed-temperature"
                            | "nozzle-temperature"
                            | "chamber-temperature"
                            | "chamber-light"
                    );
            }
            matches!(
                (self.derived.id.as_str(), group),
                ("unifi" | "frigate", "cameras")
                    | ("unifi", "presence")
                    | ("sonos", "speakers" | "groups")
                    | ("calendar", "events")
                    | ("media", "players")
                    | ("tv", "tvs")
                    | ("notify", "channels")
            ) && !key.is_empty()
                && key.len() <= if group == "events" { 81 } else { 64 }
                && !matches!(key, "." | "..")
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        });
        if !nested
            && (id.is_empty()
                || id == "connection"
                || id.len() > MAX_SLUG_LEN
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        {
            return Err(error("invalid device id"));
        }
        let p = self
            .derived
            .profiles
            .get(profile)
            .ok_or_else(|| error("unknown profile"))?;
        let data = record
            .get("data")
            .and_then(V::to_json)
            .unwrap_or(Value::Null);
        if data.to_string().len() > 4096 {
            return Err(error("device data too large"));
        }
        if let Some(old) = self.mounted.get_mut(id) {
            if old.profile != profile {
                return Err(error("device profile changed"));
            }
            old.data = data;
        } else {
            let limit = match self.derived.id.as_str() {
                "calendar" => 4097,
                "media" => MAX_DEVICES + 1,
                "unifi" | "sonos" => 129,
                "frigate" => 65,
                _ => MAX_DEVICES,
            };
            if self.mounted.len() >= limit {
                return Err(error("device limit"));
            }
            let path = Path::new(format!("{}/{id}", self.derived.owned_prefix().as_str()))
                .map_err(|_| error("invalid path"))?;
            let mut emits = p.published();
            if self.derived.explicit_ack() {
                emits.push(wrath_adapter_sdk::adapter_ack_name());
            }
            emits.push(SchemaName::parse(ADAPTER_ERROR_SCHEMA).expect("static schema"));
            let thing = self
                .ctx
                .register_thing(path.clone(), emits, p.accepts())
                .map_err(|_| error("mount failed"))?;
            self.mounted.insert(
                id.into(),
                Device {
                    thing,
                    path,
                    profile: profile.into(),
                    data,
                    retained: HashMap::new(),
                },
            );
        }
        if let Some(name) = record.get("name").and_then(V::as_str) {
            self.emit(id, "name", json!({"name":name}))?;
        }
        Ok(id.into())
    }

    fn emit(&mut self, id: &str, name: &str, payload: Value) -> HostResult {
        let device = self
            .mounted
            .get_mut(id)
            .ok_or_else(|| error("unknown device"))?;
        let profile = &self.derived.profiles[&device.profile];
        if !payload.is_object()
            || payload.to_string().len() > 16 * 1024
            || match name {
                "name" => payload["name"]
                    .as_str()
                    .is_none_or(|s| s.is_empty() || s.len() > 256),
                _ => {
                    (name != "availability"
                        && !profile.published().iter().any(|tag| tag.family() == name))
                        || (name == "energy_price"
                            && serde_json::from_value::<schemas::EnergyPrice>(payload.clone())
                                .is_err())
                        || !self
                            .schemas
                            .get(name)
                            .is_some_and(|schema| valid(schema, &payload))
                }
            }
        {
            return Err(error("fact outside profile or invalid payload"));
        }
        let schema = SchemaName::parse(format!("{name}@1")).map_err(|_| error("invalid schema"))?;
        let request = self.pending.as_ref().filter(|r| {
            !self.derived.explicit_ack()
                && r.thing_id == device.thing
                && (r.schema == schema
                    || matches!(
                        (r.schema.family(), name),
                        ("notify.send.request", "notify.delivery") | ("tv.request", "tv")
                    ))
        });
        let previous = device.retained.get(name);
        let confirmed = request.is_some_and(|r| {
            if matches!(
                name,
                "notify.delivery" | "tv" | "sonos.control" | "media.announce"
            ) {
                return true;
            }
            progress(
                name,
                &normalise_command(self.derived, name, &r.payload).payload,
                &payload,
                previous,
            ) != Progress::NotMoving
        });
        if (name == "availability"
            && matches!(
                self.derived.id.as_str(),
                "tv" | "calendar" | "unifi" | "frigate" | "bambu" | "ev" | "sonos"
            ))
            || name == "media.status"
        {
            let report = if payload["status"] == "down" || payload["last_snapshot_ok"] == false {
                self.health.failed("No device answered")
            } else {
                self.health.succeeded()
            };
            if let Some(report) = report {
                wrath_adapter_sdk::health::publish_health_quietly(&self.ctx, &report);
            }
        }
        if previous != Some(&payload) {
            let principal = self.ctx.principal().clone();
            let origin = if matches!(
                name,
                "tv" | "sonos.status"
                    | "speaker.group"
                    | "media.announce"
                    | "media_player"
                    | "calendar.event"
                    | "calendar.feed"
                    | "notify.delivery"
            ) {
                Origin::ExternalUntrusted
            } else {
                Origin::Adapter
            };
            let fact = match request {
                Some(r) => Event::derived_from(
                    r,
                    device.thing,
                    device.path.clone(),
                    schema.clone(),
                    payload.clone(),
                    EventKind::Fact,
                    principal,
                    origin,
                ),
                None => Event::fact(
                    device.thing,
                    device.path.clone(),
                    schema.clone(),
                    payload.clone(),
                    principal,
                    origin,
                ),
            };
            self.ctx.emit(fact).map_err(|_| error("fact refused"))?;
            if is_retained_trait(name) {
                if name == "color" {
                    device.retained.remove("color_temp");
                }
                if name == "color_temp" {
                    device.retained.remove("color");
                }
                device.retained.insert(name.into(), payload.clone());
            }
        }
        if let Some(r) = request.filter(|_| confirmed) {
            self.ctx
                .emit(Event::response_to(
                    r,
                    schema,
                    payload,
                    self.ctx.principal().clone(),
                    Origin::Adapter,
                ))
                .map_err(|_| error("response refused"))?;
            self.pending = None;
        }
        Ok(V::Bool(confirmed))
    }
}

// JSON Schema compares numeric values independently of their wire spelling.
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) if x.is_f64() || y.is_f64() => {
            x.as_f64() == y.as_f64()
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same_value(a, b))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, a)| y.get(k).is_some_and(|b| same_value(a, b)))
        }
        _ => a == b,
    }
}

// The JSON Schema subset used by catalog and service descriptors.
fn valid(schema: &Value, v: &Value) -> bool {
    if let Some(allowed) = schema.as_bool() {
        return allowed;
    }
    let has_type = |t: &str| match t {
        "boolean" => v.is_boolean(),
        "number" => v.is_number(),
        "integer" => v.as_f64().is_some_and(|n| n.fract() == 0.),
        "string" => v.is_string(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "null" => v.is_null(),
        _ => false,
    };
    if let Some(t) = schema.get("type") {
        if !t.as_str().is_some_and(has_type)
            && !t
                .as_array()
                .is_some_and(|ts| ts.iter().filter_map(Value::as_str).any(has_type))
        {
            return false;
        }
    }
    if schema
        .get("const")
        .is_some_and(|expected| !same_value(expected, v))
        || schema["enum"]
            .as_array()
            .is_some_and(|items| !items.iter().any(|item| same_value(item, v)))
        || schema["oneOf"].as_array().is_some_and(|options| {
            options
                .iter()
                .filter(|s| s["title"] != "command" && valid(s, v))
                .count()
                != 1
        })
    {
        return false;
    }
    if v.is_number() {
        return v.as_f64().is_some_and(|n| {
            n.is_finite()
                && schema["minimum"].as_f64().is_none_or(|low| n >= low)
                && schema["maximum"].as_f64().is_none_or(|high| n <= high)
        });
    }
    if let Some(s) = v.as_str() {
        let len = s.chars().count() as u64;
        return schema["minLength"].as_u64().is_none_or(|min| len >= min)
            && schema["maxLength"].as_u64().is_none_or(|max| len <= max)
            && (schema["pattern"] != "^[A-Z]{3}$"
                || s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase()));
    }
    if let Some(values) = v.as_array() {
        let len = values.len() as u64;
        return schema["minItems"].as_u64().is_none_or(|min| len >= min)
            && schema["maxItems"].as_u64().is_none_or(|max| len <= max)
            && schema
                .get("items")
                .is_none_or(|item| values.iter().all(|v| valid(item, v)));
    }
    if let Some(obj) = v.as_object() {
        if schema["required"].as_array().is_some_and(|keys| {
            keys.iter()
                .filter_map(Value::as_str)
                .any(|k| !obj.contains_key(k))
        }) {
            return false;
        }
        return obj.iter().all(|(k, v)| {
            schema["properties"]
                .get(k)
                .or_else(|| schema.get("additionalProperties"))
                .is_none_or(|s| valid(s, v))
        });
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_use_catalog_types_ranges_and_aliases() {
        let schemas = payload_schemas();
        for (name, payload) in [
            ("blind", json!({"target_position":1.1})),
            ("blind", json!({"target_tilt":-0.1})),
            ("blind", json!({"vertical_tilt":"0.2"})),
            ("blind", json!({"target_vertical_tilt":2})),
            ("fan", json!({"speed":101})),
            ("thermostat", json!({"heat_celsius":"20"})),
            ("thermostat", json!({"cool_setpoint_celsius":false})),
            ("thermostat", json!({"display_units":"other"})),
            ("number", json!({"value":1, "min":"low"})),
            ("select", json!({"option":"one","options":["one",2]})),
            ("security_system", json!({"open_sensors":[null]})),
            ("scene", json!({"action":"stop"})),
            ("media_player", json!({"action":"play"})),
        ] {
            assert!(!valid(&schemas[name], &payload), "{name} {payload}");
        }
        assert!(valid(&schemas["scene"], &json!({"action":"activate"})));
        assert!(valid(
            &schemas["select"],
            &json!({"option":"one","options":["one"]})
        ));
        assert!(valid(
            &schemas["blind"],
            &json!({"target_position":0,"target_tilt":1,"vertical_tilt":0.5})
        ));
        assert!(valid(&schemas["fan"], &json!({"speed":100})));
    }

    #[test]
    fn commands_have_distinct_write_limits_and_shapes() {
        let schemas = payload_schemas();
        let accepts = |name: &str, v| valid_command(name, &schemas[name], &v);
        assert!(accepts("media_player", json!({"action":"play"})));
        assert!(!accepts("media_player", json!({"state":"playing"})));
        assert!(accepts(
            "thermostat",
            json!({"heat_celsius":5,"cool_celsius":35})
        ));
        let outside = json!({"target_celsius":36});
        assert!(valid(&schemas["thermostat"], &outside));
        assert!(!accepts("thermostat", outside));
        assert!(!accepts("thermostat", json!({"heat_celsius":4})));
        assert!(!accepts("fan", json!({"speed":"50"})));
        assert!(!accepts("notify.send.request", json!({"body":""})));
        assert!(!accepts(
            "notify.send.request",
            json!({"body":"ok","tags":[1]})
        ));
    }

    #[test]
    fn schema_constraints_compose_inside_arrays() {
        let schema = json!({"type":"array","items":{"type":"string","minLength":1,"maxLength":2,"enum":["","a","é界","abc"]}});
        assert!(valid(&schema, &json!(["a", "é界"])));
        for bad in ["", "abc", "b"] {
            assert!(!valid(&schema, &json!(["a", bad])));
        }
        let schema = json!({"oneOf":[{"type":"number"},{"type":"null"}],"const":1});
        assert!(valid(&schema, &json!(1.0)));
        assert!(!valid(&schema, &Value::Null));
        assert!(!valid(&schema, &json!(2)));
    }

    #[test]
    fn non_finite_guest_numbers_cannot_become_nullable_facts() {
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let payload = V::object([("readings", V::array([V::Number(n)]))]);
            assert!(fact_payload(&payload).is_none());
        }
    }
}
