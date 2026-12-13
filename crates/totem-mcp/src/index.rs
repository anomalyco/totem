//! The SSE pump is the sole writer. Routing uses the last connected snapshot;
//! discovery asks the pump for current state, leases and grant budgets.
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, watch, Notify};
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

    pub fn schemas(&self, d: &Device) -> Vec<String> {
        self.commands(d)
            .iter()
            .map(|c| c.schema.to_string())
            .collect()
    }
}

enum State {
    Starting,
    Connected(Arc<Inventory>),
    Unavailable,
    Revoked,
}

#[derive(Clone)]
pub(crate) struct McpIndex {
    state: watch::Sender<Arc<State>>,
    pub refresh: Arc<Notify>,
    pub asks: broadcast::Sender<GrantAskPayload>,
}

impl Default for McpIndex {
    fn default() -> Self {
        Self {
            state: watch::channel(Arc::new(State::Starting)).0,
            refresh: Arc::default(),
            asks: broadcast::channel(64).0,
        }
    }
}

impl McpIndex {
    pub fn invalidate(&self, revoked: bool) {
        self.state.send_replace(Arc::new(if revoked {
            State::Revoked
        } else {
            State::Unavailable
        }));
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
        let Some((uuid, generation)) = payload["subject_thing_id"].as_str()
            .and_then(|id| id.split_once('#')) else { return };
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
        self.state
            .send_replace(Arc::new(State::Connected(inventory.clone())));
    }

    pub async fn publish(&self, client: &TotemClient) -> Arc<Inventory> {
        match client.device_policies().await.and_then(Inventory::new) {
            Ok(mut inventory) => {
                if let State::Connected(last) = &**self.state.borrow() {
                    for device in &mut inventory.devices {
                        if let Some(tag) = last
                            .get(device.path.as_str())
                            .filter(|d| d.id == device.id)
                            .and_then(|d| d.state.get("liveness"))
                        {
                            device.state.insert("liveness".into(), tag.clone());
                        }
                    }
                }
                let next = Arc::new(inventory);
                self.state
                    .send_replace(Arc::new(State::Connected(next.clone())));
                next
            }
            Err(err) => {
                self.invalidate(matches!(
                    err,
                    ClientError::Api {
                        status: 401 | 403,
                        ..
                    }
                ));
                Arc::default()
            }
        }
    }

    pub async fn read(&self, fresh: bool) -> Result<Arc<Inventory>, ClientError> {
        let mut rx = self.state.subscribe();
        let snapshot = rx.borrow_and_update().clone();
        match snapshot.as_ref() {
            State::Starting => {}
            State::Connected(inventory) if !fresh => return Ok(inventory.clone()),
            State::Revoked => return Err(ClientError::MissingToken),
            _ => self.refresh.notify_one(),
        }
        if matches!(snapshot.as_ref(), State::Unavailable) {
            return Err(ClientError::Decode(
                "The device stream is disconnected.".into(),
            ));
        }
        rx.changed().await.map_err(|_| ClientError::MissingToken)?;
        let next = rx.borrow().clone();
        match next.as_ref() {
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
        })).unwrap();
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
