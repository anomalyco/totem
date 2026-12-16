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
    fn reachability(&mut self, source: OfflineSource, down: bool) -> bool {
        let online = self.offline.is_empty();
        if down {
            self.offline.insert(source);
        } else {
            self.offline.remove(&source);
        }
        online && down
    }

    fn observe(&mut self, schema: &str, payload: &Value) -> Option<&'static str> {
        let edge = match schema {
            "device.health@1" => {
                let down = match payload["state"].as_str()? {
                    "offline" => true,
                    "online" | "stale" => false,
                    _ => return None,
                };
                self.reachability(OfflineSource::Device, down)
            }
            "availability@1" => self.reachability(
                OfflineSource::Service,
                availability_down(&payload["status"])?,
            ),
            "camera.status@1" => {
                self.reachability(OfflineSource::Camera, !payload["online"].as_bool()?)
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
                state.reachability(
                    OfflineSource::Device,
                    d.state.get("liveness").is_some_and(|s| s == "offline"),
                );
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
        devices: &Inventory,
    ) -> Option<ClassifiedEvent> {
        let event = &frame.event;
        let payload = &event.payload;
        let (path, id) = if event.schema.as_str() == "device.health@1" {
            crate::index::health_subject(payload)?
        } else {
            (event.path.as_str(), event.thing_id.id)
        };
        let d = devices.get(path).filter(|d| d.id == id)?;
        let issue = self
            .subjects
            .get_mut(&id)?
            .observe(event.schema.as_str(), payload)?;
        Some(ClassifiedEvent::notice(
            d,
            "health.alert",
            frame.id.0,
            event.timestamp,
            json!({"issue":issue}),
        ))
    }
}

fn availability_down(status: &Value) -> Option<bool> {
    match status.as_str()? {
        "down" | "offline" => Some(true),
        "up" | "online" | "stale" => Some(false),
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
    fn independent_failures_have_one_offline_edge_until_all_recover() {
        let mut state = DeviceAlertState::default();
        assert!(state.reachability(OfflineSource::Device, true));
        assert!(!state.reachability(OfflineSource::Camera, true));
        assert_eq!(
            state.observe("battery@1", &json!({"level":10})),
            Some("low_battery")
        );
        assert!(!state.reachability(OfflineSource::Device, false));
        assert!(!state.reachability(OfflineSource::Service, true));
        assert!(!state.reachability(OfflineSource::Camera, false));
        assert!(!state.reachability(OfflineSource::Service, false));
        assert!(state.reachability(OfflineSource::Camera, true));
        assert_eq!(state.observe("battery@1", &json!({"level":8})), None);
    }
}
