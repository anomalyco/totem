//! Edges only. The hub owns liveness and leases. Neither an adapter payload
//! claiming a physical action nor a local timer can create or clear a lease.
use super::*;
use projection::ClassifiedEvent;

#[derive(Default)]
pub(super) struct Alerts {
    subjects: HashMap<Uuid, DeviceAlertState>,
}

/// Reports can overlap: a camera coming online cannot clear an outstanding
/// liveness failure. Only the first failure and the final recovery are edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OfflineSource {
    Device,
    Service,
    Camera,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Alert {
    #[default]
    Clear,
    Active,
}

impl Alert {
    fn observe(&mut self, active: bool) -> bool {
        let rising = active && *self == Self::Clear;
        *self = if active { Self::Active } else { Self::Clear };
        rising
    }
}

#[derive(Default)]
struct DeviceAlertState {
    offline: std::collections::BTreeSet<OfflineSource>,
    battery: Alert,
    route: Alert,
}

impl DeviceAlertState {
    fn reachability(&mut self, source: OfflineSource, alert: Alert) -> bool {
        let online = self.offline.is_empty();
        match alert {
            Alert::Active => self.offline.insert(source) && online,
            Alert::Clear => {
                self.offline.remove(&source);
                false
            }
        }
    }

    fn observe(&mut self, schema: &str, payload: &Value) -> Option<&'static str> {
        let edge = match schema {
            "availability@1" => self.reachability(
                OfflineSource::Service,
                availability_alert(&payload["status"])?,
            ),
            "camera.status@1" => {
                let alert = if payload["online"].as_bool()? { Alert::Clear } else { Alert::Active };
                self.reachability(OfflineSource::Camera, alert)
            }
            "battery@1" => {
                let level = payload["level"]
                    .as_f64()
                    .filter(|n| (0.0..=100.0).contains(n))?;
                return self.battery.observe(low(level)).then_some("low_battery");
            }
            "link_quality@1" | "signal@1" => {
                return self
                    .route
                    .observe(burst(payload["route_flaps_24h"].as_u64()?))
                    .then_some("route_flaps");
            }
            _ => return None,
        };
        edge.then_some("offline")
    }
}

impl Alerts {
    pub(super) fn reconcile(&mut self, devices: &Inventory) {
        self.subjects.retain(|id, _| devices.by_id(*id).is_some());
        for d in &devices.devices {
            let reading = |family: &str| devices.policy(d)?.readings.get(family);
            self.subjects.entry(d.id).or_insert_with(|| {
                let mut state = DeviceAlertState::default();
                if d.state.get("liveness").is_some_and(|s| s == "offline") {
                    state.reachability(OfflineSource::Device, Alert::Active);
                }
                for (family, schema) in [
                    ("availability", "availability@1"),
                    ("camera.status", "camera.status@1"),
                ] {
                    if let Some(value) = reading(family) {
                        state.observe(schema, value);
                    }
                }
                state.battery.observe(
                    reading("battery")
                        .and_then(|p| p.get("level"))
                        .or_else(|| d.state.get("battery_percent"))
                        .and_then(Value::as_f64)
                        .is_some_and(low),
                );
                state.route.observe(
                    d.state
                        .get("route_flaps_24h")
                        .and_then(Value::as_u64)
                        .is_some_and(burst),
                );
                state
            });
        }
    }

    pub(super) fn observe(
        &mut self,
        frame: &EventFrame,
        health: Option<&DeviceHealth>,
        devices: &Inventory,
    ) -> Option<ClassifiedEvent> {
        let event = &frame.event;
        let (d, issue) = match health {
            Some(report) => {
                let subject = &report.subject;
                let d = devices.get(subject.path.as_str()).filter(|d| d.id == subject.thing_id.id)?;
                let alert = match report.state {
                    wrath_protocol::Liveness::Offline => Alert::Active,
                    wrath_protocol::Liveness::Online | wrath_protocol::Liveness::Stale => Alert::Clear,
                };
                let edge = self.subjects.get_mut(&d.id)?.reachability(OfflineSource::Device, alert);
                (d, edge.then_some("offline")?)
            }
            None => {
                let d = devices.get(event.path.as_str()).filter(|d| d.id == event.thing_id.id)?;
                let issue = self.subjects.get_mut(&d.id)?.observe(event.schema.as_str(), &event.payload)?;
                (d, issue)
            }
        };
        Some(ClassifiedEvent::notice(
            d,
            "health.alert",
            frame.id.0,
            event.timestamp,
            json!({"issue":issue}),
        ))
    }
}

fn availability_alert(status: &Value) -> Option<Alert> {
    match status.as_str()? {
        "down" | "offline" | "stale" => Some(Alert::Active),
        "up" | "online" => Some(Alert::Clear),
        _ => None,
    }
}

fn low(level: f64) -> bool {
    level < 15.0
}

fn burst(flaps: u64) -> bool {
    flaps >= 3
}

/// Compare two successful scoped publications. Neither a seed after a gap
/// nor a removal or replacement is evidence that a human override expired.
pub(super) fn override_changes<'a>(
    previous: &'a Inventory,
    current: &'a Inventory,
) -> impl Iterator<Item = ClassifiedEvent> + 'a {
    current.devices.iter().filter_map(move |d| {
        let prior = previous
            .get(d.path.as_str())
            .filter(|prior| prior.id == d.id)?;
        let before = previous.policy(prior)?.active_override;
        let after = current.policy(d)?.active_override;
        if before == after {
            return None;
        }
        let lease = after.or(before)?;
        if lease.thing_id.id != d.id {
            return None;
        }
        let state = if after.is_some() {
            "acquired"
        } else {
            "expired"
        };
        Some(ClassifiedEvent::notice(
            d,
            "override.changed",
            Uuid::now_v7(),
            chrono::Utc::now(),
            json!({"state":state,"expires_at_ms":lease.expires_at_ms}),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_devices_raise_an_alert() {
        assert_eq!(availability_alert(&json!("stale")), Some(Alert::Active));
    }

    #[test]
    fn independent_failures_have_one_offline_edge_until_all_recover() {
        let mut state = DeviceAlertState::default();
        assert!(state.reachability(OfflineSource::Device, Alert::Active));
        assert!(!state.reachability(OfflineSource::Camera, Alert::Active));
        assert_eq!(
            state.observe("battery@1", &json!({"level":10})),
            Some("low_battery")
        );
        assert!(!state.reachability(OfflineSource::Device, Alert::Clear));
        assert!(!state.reachability(OfflineSource::Service, Alert::Active));
        assert!(!state.reachability(OfflineSource::Camera, Alert::Clear));
        assert!(!state.reachability(OfflineSource::Service, Alert::Clear));
        assert!(state.reachability(OfflineSource::Camera, Alert::Active));
        assert_eq!(state.observe("battery@1", &json!({"level":8})), None);
    }
}
