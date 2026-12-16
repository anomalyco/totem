//! Rooms on the hub: where they are kept, who may change them, and the retained fact that tells
//! clients what changed.
//!
//! What a person sets (their rooms, where they put each device, names they gave devices) lives
//! in the home's configuration tree, `rooms.toml` under `<data_dir>/config` (or `[config] root`),
//! through the one [`ConfigStore`] the hub opens for that tree. The same store serves the
//! configuration integration when it is turned on, so there is one place for rooms, with its
//! atomic writes, numbered revisions and rollback. Backups carry `rooms.toml`.
//!
//! [`HubRooms`] is the [`RoomsStore`] the HTTP routes use: the hub's own token and members with
//! the `admin` or `family` role may change rooms. Every change is kept as a revision naming the
//! person who made it, then published by [`HomeLayoutAdapter`] as the retained `home.layout@1`
//! fact at `/system/home/layout`, at start and on every change.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;
use std::collections::BTreeSet;

use wrath_adapter_config::{Actor, ConfigChange, ConfigStore, Room, RoomsConfig};
use wrath_adapter_state::{PrincipalRole, StateStore};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Event, Grant,
    GrantEffect, GrantTarget, Origin, Path as WrathPath, PrincipalId, PrincipalKind,
    SandboxCapability, Schema, SchemaName, SchemaPattern, SubscriberClass, ThingId,
};
use wrath_routines::rooms::{HomeLayout, LayoutRoom, LAYOUT_PATH, LAYOUT_SCHEMA};
use wrath_server::RoomsStore;

/// Whether a member with `role` may change rooms.
pub(crate) fn role_may_change_rooms(role: PrincipalRole) -> bool {
    matches!(role, PrincipalRole::Admin | PrincipalRole::Family)
}

/// What the person set, read from `rooms.toml`: rooms in their order, where each device was put
/// (`None` for no room) and the names given to devices. A room's `friendly_names` count as
/// names given to its devices; `device_names` wins over them.
pub(crate) fn layout_of(rooms: &RoomsConfig) -> HomeLayout {
    let mut layout = HomeLayout::default();
    for room in &rooms.rooms {
        layout.rooms.push(LayoutRoom {
            id: room.id.clone(),
            name: room.name.clone(),
        });
        for path in &room.thing_paths {
            layout.device_rooms.insert(path.clone(), Some(room.id.clone()));
        }
        for (path, name) in &room.friendly_names {
            layout.device_names.insert(path.clone(), name.clone());
        }
    }
    for path in &rooms.no_room {
        layout.device_rooms.insert(path.clone(), None);
    }
    for (path, name) in &rooms.device_names {
        layout.device_names.insert(path.clone(), name.clone());
    }
    layout
}

/// Writes `layout` into `rooms`: its rooms, where devices were put and their names.
///
/// Zones keep only the rooms that still exist, and a zone left with none is dropped. Names move
/// to `device_names`, so a room's `friendly_names` end up empty.
pub(crate) fn set_layout(rooms: &mut RoomsConfig, layout: &HomeLayout) {
    let mut kept: Vec<Room> = layout
        .rooms
        .iter()
        .map(|room| Room::new(room.id.clone(), room.name.clone()))
        .collect();
    let mut no_room = Vec::new();
    for (path, room_id) in &layout.device_rooms {
        match room_id {
            None => no_room.push(path.clone()),
            Some(id) => {
                if let Some(room) = kept.iter_mut().find(|room| &room.id == id) {
                    room.thing_paths.push(path.clone());
                }
            }
        }
    }
    let ids: BTreeSet<&str> = kept.iter().map(|room| room.id.as_str()).collect();
    let mut zones = std::mem::take(&mut rooms.zones);
    for zone in &mut zones {
        zone.room_ids.retain(|id| ids.contains(id.as_str()));
    }
    zones.retain(|zone| !zone.room_ids.is_empty());
    rooms.zones = zones;
    rooms.rooms = kept;
    rooms.no_room = no_room;
    rooms.device_names = layout.device_names.clone();
}

/// The hub's rooms: kept in the configuration tree, published as `home.layout@1`.
pub(crate) struct HubRooms {
    store: Arc<ConfigStore>,
    members: Arc<StateStore>,
    bus: Arc<wrath_core::EventBus>,
    published: watch::Sender<HomeLayout>,
    /// The hub's settings, for the notes about its files.
    admin: watch::Receiver<Arc<crate::admin::AdminSnapshot>>,
}

/// Why the rooms are not loaded, in one sentence, when `rooms.toml` cannot be used.
fn not_loaded_sentence(store: &ConfigStore) -> Option<String> {
    let found = store.check_live().ok()?;
    let problem = found.problems.into_iter().find(|problem| problem.file == "rooms.toml")?;
    let line = problem.line.map(|line| format!(" (line {line})")).unwrap_or_default();
    Some(format!(
        "Rooms are not loaded, so every device shows in No room: {}{line} cannot be used. {} The hub left the file as it is; fix it or move it away, then restart the hub (`wrathd check` says more).",
        store.rooms_path().display(),
        problem.problem
    ))
}

impl HubRooms {
    /// Reads what the person set from `store`; the receiver follows every change.
    ///
    /// A `rooms.toml` the hub cannot use never stops the hub: the rooms read as not loaded
    /// with the reason ([`RoomsStore::not_loaded`]), every device is in no room, and a change
    /// to rooms is refused rather than written over the file.
    pub(crate) fn open(
        store: Arc<ConfigStore>,
        members: Arc<StateStore>,
        bus: Arc<wrath_core::EventBus>,
        admin: watch::Receiver<Arc<crate::admin::AdminSnapshot>>,
    ) -> (Self, watch::Receiver<HomeLayout>) {
        let layout = match store.load_rooms() {
            Ok(rooms) => layout_of(&rooms),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "{}",
                    not_loaded_sentence(&store).unwrap_or_else(|| {
                        "Rooms are not loaded, so every device shows in No room: rooms.toml cannot be used. Fix or remove it, then restart the hub.".to_string()
                    })
                );
                HomeLayout::default()
            }
        };
        let (published, receiver) = watch::channel(layout);
        (
            Self {
                store,
                members,
                bus,
                published,
                admin,
            },
            receiver,
        )
    }
}

#[async_trait]
impl RoomsStore for HubRooms {
    async fn load(&self) -> Result<HomeLayout, String> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.load_rooms().map(|rooms| layout_of(&rooms)))
            .await
            .map_err(|err| err.to_string())?
            .map_err(|err| format!("could not read rooms.toml: {err}"))
    }

    async fn save(&self, layout: HomeLayout, by: &PrincipalId) -> Result<(), String> {
        let store = Arc::clone(&self.store);
        let actor = Actor::new(
            by.to_string(),
            "human",
            Some("rooms changed from the app".to_string()),
        );
        let to_store = layout.clone();
        tokio::task::spawn_blocking(move || {
            let mut rooms = store.load_rooms()?;
            set_layout(&mut rooms, &to_store);
            store.apply(ConfigChange::SetRooms(rooms), &actor)
        })
        .await
        .map_err(|err| err.to_string())?
        .map_err(|err| format!("could not keep rooms.toml: {err}"))?;
        self.published.send_replace(layout);
        Ok(())
    }

    async fn not_loaded(&self) -> Option<String> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || not_loaded_sentence(&store))
            .await
            .ok()
            .flatten()
    }

    async fn notes(&self) -> Vec<String> {
        let store = Arc::clone(&self.store);
        let snapshot = self.admin.borrow().clone();
        tokio::task::spawn_blocking(move || {
            snapshot.notes(&store)
                .into_iter()
                // Said once, by `not_loaded`.
                .filter(|note| !note.starts_with("rooms.toml "))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    async fn protect_load(&self, id: ThingId, protect: bool) -> Result<(), String> {
        let members = Arc::clone(&self.members);
        let bus = Arc::clone(&self.bus);
        tokio::task::spawn_blocking(move || members.set_protected_load(&bus, id, protect))
            .await.map_err(|err| err.to_string())?.map_err(|err| err.to_string())
    }

    async fn may_change(&self, principal: &PrincipalId) -> bool {
        let members = Arc::clone(&self.members);
        let principal = principal.clone();
        tokio::task::spawn_blocking(move || members.get_principal(&principal))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .is_some_and(|record| !record.revoked && role_may_change_rooms(record.role))
    }

    fn folder(&self) -> Option<std::path::PathBuf> {
        Some(self.store.root().to_path_buf())
    }

    async fn person_name(&self, principal: &PrincipalId) -> Option<String> {
        let members = Arc::clone(&self.members);
        let principal = principal.clone();
        tokio::task::spawn_blocking(move || members.get_principal(&principal))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .map(|record| record.display_name.trim().to_owned())
            .filter(|name| !name.is_empty())
    }
}

/// Publishes the person's layout as the retained `home.layout@1` fact at `/system/home/layout`.
pub(crate) struct HomeLayoutAdapter {
    manifest: AdapterManifest,
    layout: watch::Receiver<HomeLayout>,
}

impl HomeLayoutAdapter {
    /// Principal the publisher runs as.
    pub(crate) const PRINCIPAL: &'static str = "/adapters/home-layout";

    /// Builds the publisher over `layout`.
    pub(crate) fn new(layout: watch::Receiver<HomeLayout>) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(Self::PRINCIPAL)?;
        let schema = SchemaName::parse(LAYOUT_SCHEMA)?;
        let manifest = AdapterManifest {
            name: "wrath-home-layout".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: WrathPath::new("/system/home")?,
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(WrathPath::new("/system/bus")?),
                    SchemaPattern::Exact(schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::Emit,
                    GrantTarget::ExactPath(WrathPath::new(LAYOUT_PATH)?),
                    SchemaPattern::Exact(schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Ok(Self { manifest, layout })
    }
}

fn layout_schema() -> Result<Schema, CoreError> {
    let json_schema = serde_json::json!({
        "type": "object",
        "required": ["rooms", "device_rooms", "device_names"],
        "properties": {
            "rooms": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["id", "name"],
                    "properties": {"id": {"type": "string"}, "name": {"type": "string"}}
                }
            },
            "device_rooms": {
                "type": "object",
                "additionalProperties": {"type": ["string", "null"]}
            },
            "device_names": {
                "type": "object",
                "additionalProperties": {"type": "string"}
            }
        }
    });
    Ok(Schema::new(SchemaName::parse(LAYOUT_SCHEMA)?, json_schema)
        .with_retained(true)
        .with_description(
            "The home's rooms, where people put devices (null: no room) and names they gave devices.",
        ))
}

fn mount(ctx: &AdapterContext, path: &WrathPath, schema: &SchemaName) -> Result<ThingId, CoreError> {
    match ctx.register_thing(path.clone(), vec![schema.clone()], Vec::new()) {
        Ok(id) => Ok(id),
        Err(CoreError::PathAlreadyMounted(_)) => {
            let token = ctx.mint_stream_token(
                GrantTarget::ExactPath(path.clone()),
                SchemaPattern::Any,
                30,
            )?;
            ctx.open_session(&token)?
                .resolve_path(path)
                .ok_or_else(|| CoreError::PathNotFound(path.to_string()))
        }
        Err(err) => Err(err),
    }
}

#[async_trait]
impl Adapter for HomeLayoutAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        ctx.register_schema(layout_schema()?)?;
        let schema = SchemaName::parse(LAYOUT_SCHEMA)?;
        let path = WrathPath::new(LAYOUT_PATH)?;
        let thing = mount(&ctx, &path, &schema)?;
        let mut layout = self.layout.clone();
        loop {
            let current = layout.borrow_and_update().clone();
            let payload =
                serde_json::to_value(&current).map_err(|err| CoreError::Adapter(err.to_string()))?;
            ctx.emit(Event::fact(
                thing,
                path.clone(),
                schema.clone(),
                payload,
                ctx.principal().clone(),
                Origin::Adapter,
            ))?;
            tokio::select! {
                changed = layout.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                _ = shutdown.changed() => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_admins_and_family_change_rooms() {
        assert!(role_may_change_rooms(PrincipalRole::Admin));
        assert!(role_may_change_rooms(PrincipalRole::Family));
        assert!(!role_may_change_rooms(PrincipalRole::Guest));
        assert!(!role_may_change_rooms(PrincipalRole::Agent));
    }

    #[test]
    fn every_catalog_integration_has_a_room_decision() {
        let decided: Vec<&str> = wrath_routines::rooms::INTEGRATION_ROOMS
            .iter()
            .map(|(id, _)| *id)
            .collect();
        let mut catalog: Vec<&str> = crate::catalog::catalog_ids().collect();
        // Room assignments still refer to the original integration ids after migration.
        catalog.extend(crate::plugins::legacy::IDS.map(|(old, _)| old));
        catalog.sort_unstable();
        assert_eq!(
            decided, catalog,
            "wrath_routines::rooms::INTEGRATION_ROOMS must decide, for every integration in the catalog, whether it organises devices by room"
        );
    }

    #[test]
    fn the_rooms_document_carries_the_persons_layout() {
        use wrath_adapter_config::ZoneConfig;
        let mut layout = HomeLayout {
            rooms: vec![
                LayoutRoom { id: "zebra".into(), name: "Zebra".into() },
                LayoutRoom { id: "kitchen".into(), name: "Kitchen".into() },
            ],
            ..HomeLayout::default()
        };
        layout.device_rooms.insert("/shelly/kitchen-plug".into(), Some("kitchen".into()));
        layout.device_rooms.insert("/helpers/guest-mode".into(), None);
        layout.device_names.insert("/helpers/guest-mode".into(), "Guest mode".into());

        let mut config = RoomsConfig {
            zones: vec![ZoneConfig::with_rooms(
                "downstairs",
                "Downstairs",
                ["kitchen".to_string(), "gone".to_string()],
            )],
            ..RoomsConfig::default()
        };
        set_layout(&mut config, &layout);
        config.validate().expect("valid");
        assert_eq!(layout_of(&config), layout);
        assert_eq!(config.zones[0].room_ids, vec!["kitchen".to_string()]);
        let text = toml::to_string(&config).expect("serialise");
        let back: RoomsConfig = toml::from_str(&text).expect("parse");
        assert_eq!(back, config);
        let zebra = text.find("Zebra").expect("zebra");
        let kitchen = text.find("\"Kitchen\"").expect("kitchen");
        assert!(zebra < kitchen, "rooms keep the order they were created in:\n{text}");
    }

    #[test]
    fn friendly_names_count_as_device_names() {
        let mut room = Room::new("kitchen", "Kitchen");
        room.thing_paths.push("/home/kitchen/kettle".into());
        room.friendly_names.insert("/home/kitchen/kettle".into(), "Kettle".into());
        let config = RoomsConfig { rooms: vec![room], ..RoomsConfig::default() };
        let layout = layout_of(&config);
        assert_eq!(layout.device_names.get("/home/kitchen/kettle").map(String::as_str), Some("Kettle"));
        let mut rewritten = config.clone();
        set_layout(&mut rewritten, &layout);
        assert!(rewritten.rooms[0].friendly_names.is_empty());
        assert_eq!(layout_of(&rewritten), layout);
    }
}
