//! The SSE pump publishes immutable scoped snapshots. An invalidation replaces
//! the generation token immediately; an earlier fetch cannot satisfy later reads.
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};
use totem_client::{ClientError, TotemClient};
use totem_protocol::{CommandPolicy, Device, DevicePolicy, DevicesResponse, GrantAskPayload};
use uuid::Uuid;

pub(crate) const MAX_DEVICES: usize = 4096;

#[derive(Default, Clone)]
pub(crate) struct Inventory {
    pub devices: Vec<Device>,
    policies: HashMap<Uuid, DevicePolicy>,
    by_path: HashMap<String, usize>,
}

impl Inventory {
    pub fn new(mut response: DevicesResponse) -> Result<Self, ClientError> {
        if response.devices.len() > MAX_DEVICES || response.policies.len() > MAX_DEVICES {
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
            policies: response.policies.into_iter().map(|p| (p.id, p)).collect(),
            by_path,
        })
    }

    pub fn get(&self, path: &str) -> Option<&Device> {
        self.by_path.get(path).map(|i| &self.devices[*i])
    }

    pub fn policy(&self, d: &Device) -> Option<&DevicePolicy> {
        self.policies.get(&d.id)
    }

    pub fn commands(&self, d: &Device) -> &[CommandPolicy] {
        self.policy(d).map_or(&[], |p| &p.commands)
    }

    /// The hub clock is relative to its own boot. Convert only durations.
    pub fn next_expiry(&self) -> Option<tokio::time::Instant> {
        let ms = self
            .policies
            .values()
            .flat_map(|p| &p.commands)
            .filter_map(|c| {
                let plan = &c.plan;
                match plan.gate {
                    totem_core::safety::ActionGate::Refuse {
                        refusal: totem_core::safety::PolicyRefusal::RateLimited { retry_after_ms },
                    } => Some(retry_after_ms),
                    _ => plan
                        .active_override
                        .map(|lease| lease.expires_at_ms.saturating_sub(plan.now_ms)),
                }
            })
            .min()?;
        tokio::time::Instant::now().checked_add(std::time::Duration::from_millis(ms.max(1)))
    }

    pub fn schemas(&self, d: &Device) -> Vec<String> {
        self.commands(d)
            .iter()
            .map(|c| c.schema.to_string())
            .collect()
    }
}

pub(crate) enum State {
    Starting,
    Refreshing,
    Connected(Arc<Inventory>),
    Unavailable,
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
    pub fn invalidate(&self, revoked: bool) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked) {
                return false;
            }
            *state = Arc::new(if revoked {
                State::Revoked
            } else {
                State::Unavailable
            });
            true
        });
    }

    pub fn dirty(&self) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked) {
                return false;
            }
            *state = Arc::new(State::Refreshing);
            true
        });
    }

    pub fn revoked(&self) -> bool {
        matches!(&**self.state.borrow(), State::Revoked)
    }

    /// Health facts are transition-only. Keep the observed tag for the same
    /// visible UUID across reads, never across a stream gap or replacement.
    pub fn record_health(&self, inventory: &mut Arc<Inventory>, payload: &serde_json::Value) {
        let Some(i) = payload["subject_path"]
            .as_str()
            .and_then(|path| inventory.by_path.get(path))
            .copied()
        else {
            return;
        };
        // Diagnostics serializes ThingId as UUID#generation. Replacement
        // always mints a fresh UUID, even at the same primary path.
        let Some((uuid, generation)) = payload["subject_thing_id"]
            .as_str()
            .and_then(|id| id.split_once('#'))
        else {
            return;
        };
        if Uuid::parse_str(uuid).ok() != Some(inventory.devices[i].id)
            || generation.parse::<u64>().is_err()
        {
            return;
        }
        let Some(state @ ("online" | "offline" | "stale")) = payload["state"].as_str() else {
            return;
        };
        let next = Arc::make_mut(inventory);
        next.devices[i]
            .state
            .insert("liveness".into(), state.into());
        // A health transition may arrive during a fetch. Preserve the tag
        // for the matching UUID, but never mark a dirty snapshot current.
        self.state.send_if_modified(|state| {
            if !matches!(**state, State::Connected(_)) {
                return false;
            }
            *state = Arc::new(State::Connected(inventory.clone()));
            true
        });
    }

    /// Polled concurrently with the stream, with at most one HTTP call in
    /// flight. Dropping this future at disconnect also drops the HTTP request.
    pub async fn fetch(
        &self,
        client: &TotemClient,
    ) -> (Arc<State>, Result<Inventory, ClientError>) {
        let mut rx = self.state.subscribe();
        let ticket = rx
            .wait_for(|s| matches!(**s, State::Refreshing))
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
        last: &Inventory,
    ) -> Option<Arc<Inventory>> {
        for device in &mut inventory.devices {
            if let Some(tag) = last
                .get(device.path.as_str())
                .filter(|d| d.id == device.id)
                .and_then(|d| d.state.get("liveness"))
            {
                device.state.insert("liveness".into(), tag.clone());
            }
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
            .then_some(next)
    }

    pub async fn read(&self) -> Result<Arc<Inventory>, ClientError> {
        let mut rx = self.state.subscribe();
        let snapshot = rx
            .wait_for(|state| !matches!(**state, State::Starting | State::Refreshing))
            .await
            .map_err(|_| ClientError::MissingToken)?
            .clone();
        match snapshot.as_ref() {
            State::Connected(inventory) => Ok(inventory.clone()),
            State::Revoked => Err(ClientError::MissingToken),
            _ => Err(ClientError::Decode(
                "The device stream is disconnected.".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_core::ThingId;

    #[tokio::test]
    async fn a_late_fetch_cannot_wake_readers_after_an_invalidation_or_revocation() {
        let index = McpIndex::default();
        index.dirty();
        let first = index.state.borrow().clone();
        index.dirty();
        let second = index.state.borrow().clone();
        assert!(index
            .publish(&first, Inventory::default(), &Inventory::default())
            .is_none());
        let mut read = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut read => panic!("obsolete generation was published"),
            () = std::future::ready(()) => {}
        }
        let current = index
            .publish(&second, Inventory::default(), &Inventory::default())
            .unwrap();
        assert!(Arc::ptr_eq(&read.await.unwrap(), &current));
        index.dirty();
        let third = index.state.borrow().clone();
        index.invalidate(true);
        assert!(index
            .publish(&third, Inventory::default(), &Inventory::default())
            .is_none());
        assert!(matches!(index.read().await, Err(ClientError::MissingToken)));
    }

    #[test]
    fn late_health_does_not_follow_a_reused_path() {
        let index = McpIndex::default();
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
        let mut inventory = Arc::new(Inventory::new(response).unwrap());
        let mut health = json!({"subject_path":path, "state":"offline"});
        index.record_health(&mut inventory, &health);
        assert!(!inventory.devices[0].state.contains_key("liveness"));
        health["subject_thing_id"] = json!(old.to_string());
        index.record_health(&mut inventory, &health);
        assert!(!inventory.devices[0].state.contains_key("liveness"));
        health["subject_thing_id"] = json!(replacement.to_string());
        index.record_health(&mut inventory, &health);
        assert_eq!(inventory.devices[0].state["liveness"], "offline");
    }
}
