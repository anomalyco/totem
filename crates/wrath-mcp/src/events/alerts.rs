//! Edges only. The hub owns liveness and leases. Neither an adapter payload
//! claiming a physical action nor a local timer can create or clear a lease.
use super::*;
use projection::ClassifiedEvent;

#[derive(Default)]
pub(super) struct Alerts {
    subjects: HashMap<Uuid, Signals>,
}

#[derive(Default)]
struct Signals {
    offline: bool,
    down: bool,
    camera_offline: bool,
    low: bool,
    flapping: bool,
}

impl Signals {
    fn unavailable(&self) -> bool {
        self.offline || self.down || self.camera_offline
    }
}

impl Alerts {
    pub(super) fn reconcile(&mut self, devices: &Inventory) {
        self.subjects.retain(|id, _| devices.by_id(*id).is_some());
        for d in &devices.devices {
            let reading = |family: &str| devices.policy(d)?.readings.get(family);
            self.subjects.entry(d.id).or_insert_with(|| Signals {
                offline: d.state.get("liveness").is_some_and(|s| s == "offline"),
                down: reading("availability")
                    .and_then(|p| availability_down(&p["status"]))
                    .unwrap_or(false),
                camera_offline: reading("camera.status").is_some_and(|p| p["online"] == false),
                low: reading("battery")
                    .and_then(|p| p.get("level"))
                    .or_else(|| d.state.get("battery_percent"))
                    .and_then(Value::as_f64)
                    .is_some_and(low),
                flapping: d
                    .state
                    .get("route_flaps_24h")
                    .and_then(Value::as_u64)
                    .is_some_and(burst),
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
        let signals = self.subjects.get_mut(&id)?;
        let was_offline = signals.unavailable();
        let (issue, previous, active) = match event.schema.as_str() {
            "device.health@1" => {
                let offline = match payload["state"].as_str()? {
                    "offline" => true,
                    "online" | "stale" => false,
                    _ => return None,
                };
                ("offline", &mut signals.offline, offline)
            }
            "availability@1" => {
                let down = availability_down(&payload["status"])?;
                ("offline", &mut signals.down, down)
            }
            "camera.status@1" => {
                let offline = !payload["online"].as_bool()?;
                ("offline", &mut signals.camera_offline, offline)
            }
            "battery@1" => {
                let level = payload["level"]
                    .as_f64()
                    .filter(|n| (0.0..=100.0).contains(n))?;
                ("low_battery", &mut signals.low, low(level))
            }
            "link_quality@1" | "signal@1" => (
                "route_flaps",
                &mut signals.flapping,
                burst(payload["route_flaps_24h"].as_u64()?),
            ),
            _ => return None,
        };
        if std::mem::replace(previous, active) || !active || (issue == "offline" && was_offline) {
            return None;
        }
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
