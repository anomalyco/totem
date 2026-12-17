//! The SSE pump publishes immutable scoped snapshots. An invalidation replaces
//! the generation token immediately; an earlier fetch cannot satisfy later reads.
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};
use wrath_client::{error::TransportCause, ClientError, WrathClient};
use wrath_protocol::{
    readings, CommandPolicy, Device, DeviceHealth, DevicePolicy, DevicesResponse, Event, GrantAskPayload,
};
use uuid::Uuid;

pub(crate) const MAX_DEVICES: usize = 4096;

const LIVENESS: [&str; 4] = ["liveness", "last_seen", "evaluated_at", "missed_intervals"];

#[derive(Default, Clone)]
pub(crate) struct Inventory {
    pub devices: Vec<Device>,
    pub integration_scenes: Vec<wrath_protocol::IntegrationScene>,
    policies: HashMap<Uuid, DevicePolicy>,
    by_path: HashMap<String, usize>,
}

impl Inventory {
    pub fn new(mut response: DevicesResponse) -> Result<Self, ClientError> {
        if response.devices.len() > MAX_DEVICES || response.policies.len() > MAX_DEVICES
            || response.integration_scenes.len() > MAX_DEVICES
        {
            // A truncated set could turn an ambiguous name into a unique match.
            return Err(ClientError::Decode("The device index is full.".into()));
        }
        response.devices.sort_by_key(|d| d.id);
        let by_path = response
            .devices
            .iter()
            .enumerate()
            .map(|(i, d)| (d.path.to_string(), i))
            .collect();
        Ok(Self {
            devices: response.devices,
            integration_scenes: response.integration_scenes,
            policies: response.policies.into_iter().map(|p| (p.id, p)).collect(),
            by_path,
        })
    }

    pub fn get(&self, path: &str) -> Option<&Device> {
        self.by_path.get(path).map(|i| &self.devices[*i])
    }

    pub fn by_id(&self, id: Uuid) -> Option<&Device> {
        let i = self.devices.binary_search_by_key(&id, |d| d.id).ok()?;
        self.devices.get(i)
    }

    pub fn policy(&self, d: &Device) -> Option<&DevicePolicy> {
        self.policies.get(&d.id)
    }

    pub fn commands(&self, d: &Device) -> &[CommandPolicy] {
        self.policy(d).map_or(&[], |p| &p.commands)
    }

    /// The hub clock is relative to its own boot. Convert only durations.
    pub fn next_expiry(&self) -> Option<tokio::time::Instant> {
        // Read-only Things have no command plan. Use the same hub's
        // clock from another plan or ask again if no clock is visible.
        let now = self.policies.values()
            .flat_map(|p| &p.commands).map(|c| c.plan.now_ms).max();
        let overrides = self.policies.values().filter_map(|p| {
            let lease = p.active_override?;
            Some(now.map_or(1_000, |now| lease.expires_at_ms.saturating_sub(now)))
        });
        let ms = self
            .policies
            .values()
            .flat_map(|p| &p.commands)
            .filter_map(|c| {
                let plan = &c.plan;
                match plan.gate {
                    wrath_core::safety::ActionGate::Refuse {
                        refusal: wrath_core::safety::PolicyRefusal::RateLimited { retry_after_ms },
                    } => Some(retry_after_ms),
                    _ => plan
                        .active_override
                        .map(|lease| lease.expires_at_ms.saturating_sub(plan.now_ms)),
                }
            })
            .chain(overrides)
            .min()?;
        tokio::time::Instant::now().checked_add(std::time::Duration::from_millis(ms.max(1)))
    }

    pub fn schemas(&self, d: &Device) -> Vec<String> {
        self.commands(d)
            .iter()
            .map(|c| c.schema.to_string())
            .collect()
    }

    /// A single device report can change several attributes (or remove them).
    /// Rebuild that device from the same inputs as the directory, never by
    /// merging fields into yesterday's rendered attributes.
    fn report(&mut self, event: &Event) -> bool {
        let Some(&slot) = self.by_path.get(event.path.as_str()) else {
            return false;
        };
        let device = &mut self.devices[slot];
        if device.id != event.thing_id.id {
            return false;
        }
        let Some(policy) = self.policies.get_mut(&device.id) else {
            // No scoped seed. Never infer permissions from a report.
            return true;
        };
        let family = event.schema.family();
        let old = policy.readings.get(family);
        // Sensor aggregates also have changing minima and maxima. Only a
        // device with numeric commands can have a stale command limit.
        if policy.commands.iter().any(|c| !c.plan.clamps.is_empty())
            && ["min", "max"].iter().any(|key| {
                event
                    .payload
                    .get(key)
                    .and_then(Value::as_f64)
                    .is_some_and(|bound| {
                        old.and_then(|v| v.get(key)).and_then(Value::as_f64) != Some(bound)
                    })
            })
        {
            return false;
        }
        if policy
            .retained
            .as_ref()
            .is_some_and(|schemas| !schemas.contains(&event.schema))
        {
            return true;
        }
        let fields = readings::input(device.kind, family, &event.payload);
        if fields.is_none() && old.is_none() && policy.retained.is_none() {
            return true;
        }
        // Even an empty retained payload counts as a reading. Replace the
        // entire family so missing fields fall back to lower-priority inputs.
        let value = fields.unwrap_or_else(|| Value::Object(Default::default()));
        if old == Some(&value) {
            return true;
        }
        policy.readings.insert(family.to_owned(), value);
        let mut next = readings::project(
            device.kind,
            Some(&policy.readings),
            device.not_answering_since_ms,
            wrath_routines::names::stateless_button(device.capabilities.iter().map(|s| s.as_str())),
        );
        for key in LIVENESS {
            if let Some(value) = device.state.remove(key) {
                next.state.insert(key.into(), value);
            }
        }
        device.state = next.state;
        device.summary = next.summary;
        device.available = next.available;
        true
    }

    fn record_health(&mut self, health: &DeviceHealth) {
        let Some(&i) = self.by_path.get(health.subject.path.as_str()) else {
            return;
        };
        if self.devices[i].id != health.subject.thing_id.id {
            return;
        }
        let fields = &mut self.devices[i].state;
        for key in LIVENESS {
            fields.remove(key);
        }
        fields.insert("liveness".into(), serde_json::json!(health.state));
        for (key, at) in [("last_seen", health.last_seen), ("evaluated_at", health.evaluated_at)] {
            if let Some(at) = at {
                fields.insert(key.into(), serde_json::json!(at));
            }
        }
        if let Some(n) = health.missed_intervals {
            fields.insert("missed_intervals".into(), n.into());
        }
    }
}

/// Borrow live events and own only the ones staged during a directory fetch.
/// Health transitions keep the decoded subject instead of the diagnostic event.
enum Report<T> {
    Device(T),
    Health(DeviceHealth),
}

impl<T: std::ops::Deref<Target = Event>> Report<T> {
    fn apply(&self, inventory: &mut Inventory) -> bool {
        match self {
            Self::Device(event) => inventory.report(event),
            Self::Health(health) => {
                inventory.record_health(health);
                true
            }
        }
    }
}

struct Staged {
    report: Report<Box<Event>>,
    bytes: usize,
}

/// Coalesce only the state overlay, not the event notifications. The pending
/// facts belong to this stream and cannot cross a gap or a reconnect.
#[derive(Default)]
pub(crate) struct Pending {
    latest: HashMap<(Uuid, String), Staged>,
    bytes: usize,
}

impl Pending {
    fn stage(&mut self, report: &Report<&Event>) -> bool {
        let (id, family, size) = match report {
            Report::Device(event) => (event.thing_id.id, event.schema.family(), event.payload.to_string().len()),
            Report::Health(health) => (
                health.subject.thing_id.id,
                "device.health",
                size_of::<DeviceHealth>() + health.subject.path.as_str().len(),
            ),
        };
        // Do not let a replacement erase the evidence that the path changed.
        // Bound the overlay by a single directory's wire budget as well as
        // by key count: an individual SSE frame can be large.
        let key = (id, family.to_owned());
        if let Some(old) = self.latest.remove(&key) {
            self.bytes -= old.bytes;
        }
        if self.latest.len() >= MAX_DEVICES
            || self.bytes + size > wrath_client::MAX_HTTP_RESPONSE_BYTES
        {
            *self = Self::default();
            return false;
        }
        self.bytes += size;
        let owned = match report {
            Report::Device(event) => Report::Device(Box::new((*event).clone())),
            Report::Health(health) => Report::Health(health.clone()),
        };
        self.latest.insert(key, Staged { report: owned, bytes: size });
        true
    }

    fn superseded(&mut self) {
        // Transition-only health has no retained equivalent. Carry it
        // through superseding fetches, but never across a gap.
        self.latest.retain(|_, staged| match staged.report {
            Report::Health(_) => true,
            Report::Device(_) => {
                self.bytes -= staged.bytes;
                false
            }
        });
    }
}

#[derive(Clone)]
pub(crate) enum State {
    Starting,
    Refreshing(Arc<Inventory>),
    Connected(Arc<Inventory>),
    Unavailable(Option<TransportCause>),
    Revoked,
}

impl State {
    pub(crate) fn labels(&self) -> Arc<Inventory> {
        match self {
            Self::Connected(last) | Self::Refreshing(last) => last.clone(),
            _ => Arc::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Invalidation {
    Disconnected(Option<TransportCause>),
    Revoked,
}

#[derive(Clone)]
pub(crate) struct McpIndex {
    state: watch::Sender<Arc<State>>,
    pub asks: broadcast::Sender<GrantAskPayload>,
}

impl Default for McpIndex {
    fn default() -> Self {
        Self {
            state: watch::channel(Arc::new(State::Starting)).0,
            asks: broadcast::channel(64).0,
        }
    }
}

impl McpIndex {
    pub fn invalidate(&self, reason: Invalidation) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked) {
                return false;
            }
            *state = Arc::new(match reason {
                Invalidation::Disconnected(cause) => State::Unavailable(cause),
                Invalidation::Revoked => State::Revoked,
            });
            true
        });
    }

    pub fn dirty(&self) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked | State::Unavailable(_)) {
                return false;
            }
            *state = Arc::new(State::Refreshing(state.labels()));
            true
        });
    }

    pub fn reseed(&self) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked) {
                return false;
            }
            *state = Arc::new(State::Refreshing(Arc::default()));
            true
        });
    }

    #[cfg(test)]
    pub(crate) fn refreshing(&self) -> bool {
        matches!(&**self.state.borrow(), State::Refreshing(_))
    }

    pub fn disconnect_cause(&self) -> Option<TransportCause> {
        match &**self.state.borrow() {
            State::Unavailable(cause) => *cause,
            _ => None,
        }
    }

    pub fn revoked(&self) -> bool {
        matches!(&**self.state.borrow(), State::Revoked)
    }

    /// Only the pump uses the previous snapshot for notification labels.
    /// Tool readers wait for a fresh generation instead.
    pub fn labels(&self) -> Arc<Inventory> {
        self.state.borrow().labels()
    }

    /// The watch normally owns the sole reference. Copy only while a reader
    /// still holds the old snapshot. A fact must never reopen a dirty index.
    pub fn observe(&self, event: &Event, pending: &mut Pending) -> Option<DeviceHealth> {
        let report = match event.schema.as_str() {
            "device.health@1" => Report::Health(DeviceHealth::deserialize(&event.payload).ok()?),
            _ => Report::Device(event),
        };
        self.state.send_if_modified(|state| {
            // Do not copy a live fetch ticket: pointer identity fences the response.
            if matches!(**state, State::Refreshing(_)) {
                if pending.stage(&report) {
                    return false;
                }
                *state = Arc::new(State::Refreshing(Arc::default()));
                return true;
            }
            let State::Connected(current) = Arc::make_mut(state) else {
                return false;
            };
            if !report.apply(Arc::make_mut(current)) {
                *state = Arc::new(State::Refreshing(current.clone()));
            }
            true
        });
        match report {
            Report::Health(health) => Some(health),
            Report::Device(_) => None,
        }
    }

    /// Polled concurrently with the stream, with at most one HTTP call in
    /// flight. Dropping this future at disconnect also drops the HTTP request.
    pub async fn fetch(
        &self,
        client: &WrathClient,
    ) -> (Arc<State>, Result<Inventory, ClientError>) {
        let mut rx = self.state.subscribe();
        let ticket = rx
            .wait_for(|s| matches!(**s, State::Refreshing(_)))
            .await
            .expect("index owns its sender")
            .clone();
        (
            ticket,
            client.device_policies().await.and_then(Inventory::new),
        )
    }

    pub fn publish(
        &self,
        ticket: &Arc<State>,
        mut inventory: Inventory,
        pending: &mut Pending,
    ) -> Option<Arc<Inventory>> {
        let last = ticket.labels();
        for device in &mut inventory.devices {
            if let Some(previous) = last.get(device.path.as_str()).filter(|d| d.id == device.id) {
                for key in LIVENESS {
                    if let Some(value) = previous.state.get(key) {
                        device.state.insert(key.into(), value.clone());
                    }
                }
            }
        }
        // A changed identity or bound must come from the hub. The next
        // GET starts after these reports, so it covers the consumed overlay.
        if !Arc::ptr_eq(&self.state.borrow(), ticket)
            || !pending
                .latest
                .values()
                .all(|staged| staged.report.apply(&mut inventory))
        {
            pending.superseded();
            return None;
        }
        let next = Arc::new(inventory);
        self.state
            .send_if_modified(|current| {
                // The fetch owns a strong reference, so address reuse cannot
                // turn a superseded ticket into the current generation.
                if !Arc::ptr_eq(current, ticket) {
                    return false;
                }
                *current = Arc::new(State::Connected(next.clone()));
                true
            })
            .then(|| {
                *pending = Pending::default();
                next
            })
    }

    pub async fn read(&self) -> Result<Arc<Inventory>, ClientError> {
        let mut rx = self.state.subscribe();
        let snapshot = rx
            .wait_for(|state| !matches!(**state, State::Starting | State::Refreshing(_)))
            .await
            .map_err(|_| ClientError::MissingToken)?
            .clone();
        match snapshot.as_ref() {
            State::Connected(inventory) => Ok(inventory.clone()),
            State::Revoked => Err(ClientError::MissingToken),
            _ => Err(ClientError::Sse(
                "The device stream is disconnected.".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wrath_core::ThingId;

    #[tokio::test]
    async fn a_late_fetch_cannot_wake_readers_after_an_invalidation_or_revocation() {
        let index = McpIndex::default();
        index.dirty();
        let first = index.state.borrow().clone();
        index.dirty();
        let second = index.state.borrow().clone();
        assert!(index
            .publish(&first, Inventory::default(), &mut Pending::default())
            .is_none());
        let mut read = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut read => panic!("obsolete generation was published"),
            () = std::future::ready(()) => {}
        }
        let current = index
            .publish(&second, Inventory::default(), &mut Pending::default())
            .unwrap();
        assert!(Arc::ptr_eq(&read.await.unwrap(), &current));
        index.dirty();
        let third = index.state.borrow().clone();
        index.invalidate(Invalidation::Revoked);
        assert!(index
            .publish(&third, Inventory::default(), &mut Pending::default())
            .is_none());
        index.invalidate(Invalidation::Disconnected(None));
        index.reseed();
        assert!(matches!(index.read().await, Err(ClientError::MissingToken)));
    }

    #[tokio::test]
    async fn reports_preserve_readers_and_changed_bounds_fence_the_old_policy() {
        use wrath_core::{Origin, Path, PrincipalId, SchemaName};
        let lamp = ThingId::mint();
        let path = "/home/den/lamp";
        let directory = |max: f64| {
            Inventory::new(serde_json::from_value(json!({
                "devices": [{
                    "id": lamp.id, "path": path, "name":"Lamp", "room":"Den",
                    "integration":"sim", "kind":"light", "available":true,
                    "summary":"On, 50%", "state":{"on":true,"brightness":0.5},
                    "capabilities":["switch@1","brightness@1"]
                }],
                "policies": [{
                    "id":lamp.id, "hazard":"normal", "retained":["switch@1","brightness@1"],
                    "readings":{"switch":{"on":true},"brightness":{"level":0.5,"max":max}},
                    "commands":[{"schema":"brightness@1","plan":{
                        "revision":{"thing_id":lamp,"state_rev":1},"hazard":"normal",
                        "gate":{"gate":"allow"},"rate_remaining":null,"active_override":null,"now_ms":1,
                        "clamps":[{"field":"level","min":0.0,"max":max,"integral":false}]
                    }}]
                }]
            })).unwrap()).unwrap()
        };
        let report = |level: f64, max: f64| {
            Event::fact(
                lamp,
                Path::new(path).unwrap(),
                SchemaName::parse("brightness@1").unwrap(),
                json!({"level":level,"max":max}),
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let index = McpIndex::default();
        let mut pending = Pending::default();
        index.reseed();
        let ticket = index.state.borrow().clone();
        for _ in 0..500 {
            index.observe(&report(0.6, 0.8), &mut pending);
        }
        assert_eq!(pending.latest.len(), 1);
        let initial = index
            .publish(&ticket, directory(0.8), &mut pending)
            .unwrap();
        index.observe(&report(0.7, 0.8), &mut pending);
        assert_eq!(initial.devices[0].summary, "On, 60%");
        assert_eq!(index.read().await.unwrap().devices[0].summary, "On, 70%");
        index.observe(&report(0.5, 0.6), &mut pending);
        let changed = index.state.borrow().clone();
        assert!(matches!(*changed, State::Refreshing(_)));
        let fresh = index
            .publish(&changed, directory(0.6), &mut pending)
            .unwrap();
        assert_eq!(fresh.commands(&fresh.devices[0])[0].plan.clamps[0].max, 0.6);

        // A slow command can finish after a disconnect. A stale conflict
        // cannot start an orphaned fetch without a connected pump.
        index.invalidate(Invalidation::Disconnected(None));
        index.dirty();
        assert!(matches!(index.read().await, Err(ClientError::Sse(_))));
    }

    #[test]
    fn read_only_lease_needs_a_policy_refresh_even_without_a_command_clock() {
        let sensor = ThingId::mint();
        let inventory = Inventory::new(serde_json::from_value(json!({
            "devices": [],
            "policies":[{"id":sensor.id,"hazard":"normal","commands":[],"active_override":{
                "thing_id":sensor,"started_at_ms":1,"expires_at_ms":300001,"anchor_rev":3
            }}]
        })).unwrap()).unwrap();
        assert!(inventory.next_expiry().is_some());
        assert!(Inventory::default().next_expiry().is_none());
    }

    #[test]
    fn late_health_does_not_follow_a_reused_path() {
        let old = ThingId::mint();
        let replacement = old.mint_replacement();
        let path = "/home/den/lamp";
        let response = serde_json::from_value(json!({
            "devices": [{
                "id": replacement.id, "path": path, "name":"Lamp", "room":"Den",
                "integration":"sim", "kind":"switch", "available":true, "summary":"On",
                "state":{"on":true}, "capabilities":["switch@1"]
            }]
        }))
        .unwrap();
        let mut inventory = Inventory::new(response).unwrap();
        let mut health = json!({"subject_path":path, "state":"offline"});
        assert!(DeviceHealth::deserialize(&health).is_err());
        assert!(!inventory.devices[0].state.contains_key("liveness"));
        health["subject_thing_id"] = json!(old.to_string());
        inventory.record_health(&DeviceHealth::deserialize(&health).unwrap());
        assert!(!inventory.devices[0].state.contains_key("liveness"));
        health["subject_thing_id"] = json!(replacement.to_string());
        inventory.record_health(&DeviceHealth::deserialize(&health).unwrap());
        assert_eq!(inventory.devices[0].state["liveness"], "offline");
    }
}
