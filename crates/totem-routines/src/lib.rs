//! Totem's routine sentences, shared by the app and the `totem` command so a sentence is read
//! one way everywhere.
//!
//! - [`reader`] reads one plain sentence ("At sunset, turn on the porch light") against the
//!   home's real devices and says, clause by clause, what it understood and what it could not.
//! - [`build`] turns that reading into a [`spec::RoutineSpec`], the routine as the app's editor
//!   holds it.
//! - [`wire`] writes a [`spec::RoutineSpec`] as the routine the hub runs, or says in one
//!   sentence what stops it, and reads one back.
//!
//! Everything here is pure: no network, no clock, no files. What the builder needs to know about
//! the home comes through [`Home`].

pub mod build;
pub mod format;
pub mod model;
pub mod names;
pub mod payload;
pub mod reader;
pub mod rooms;
pub mod routine_name;
pub mod same_name;
pub mod spec;
pub mod thing;
pub mod wire;

use std::collections::BTreeMap;

pub use thing::{ThingId, ThingRecord};

use rooms::HomeLayout;

/// A layout with nothing set, for homes that do not know what the person set.
static NOTHING_SET: HomeLayout = HomeLayout::EMPTY;

/// What the routine builder needs to know about a home: its devices and its saved scenes.
pub trait Home {
    /// Every device the hub lists.
    fn things(&self) -> &[ThingRecord];
    /// Whether the home's scenes are known. When they are not, a scene is not checked.
    fn knows_scenes(&self) -> bool;
    /// Whether a saved scene has `id`.
    fn has_scene(&self, id: &str) -> bool;
    /// What the person set: their rooms, where they put devices and names they gave them
    /// (the `home.layout@1` fact). Rooms are read through [`rooms::place`]; without a layout,
    /// devices are in the rooms their integrations suggest, or in none.
    fn layout(&self) -> &HomeLayout {
        &NOTHING_SET
    }
    /// Authoritative room display names learned from room group Things (keyed by room path
    /// such as `/hue/rooms/g-strum`, or by path segment), so non-ASCII room names are
    /// preserved verbatim instead of rebuilt from ASCII slugs.
    fn room_names(&self) -> BTreeMap<String, String> {
        rooms::extract_room_names_from_layout(self.things(), self.layout())
    }
    /// Whether [`Home::things`] is the hub's whole device list, read from the hub, so what is
    /// missing from it is missing from the hub. Only then is a routine that needs a missing
    /// integration or device refused when it is saved (see [`wire::compile`]); a home made up
    /// for a preview says `false`.
    fn lists_every_device(&self) -> bool {
        false
    }
}

/// A home read from the hub: its devices, the ids of its saved scenes and what the person set.
#[derive(Debug, Clone, Default)]
pub struct HomeSnapshot {
    /// Every device the hub lists.
    pub things: Vec<ThingRecord>,
    /// The ids of the saved scenes.
    pub scene_ids: Vec<String>,
    /// What the person set (see [`Home::layout`]).
    pub layout: HomeLayout,
}

impl Home for HomeSnapshot {
    fn things(&self) -> &[ThingRecord] {
        &self.things
    }

    fn layout(&self) -> &HomeLayout {
        &self.layout
    }

    fn knows_scenes(&self) -> bool {
        !self.scene_ids.is_empty()
    }

    /// A snapshot is read from the hub: its devices are all the hub has.
    fn lists_every_device(&self) -> bool {
        true
    }

    fn has_scene(&self, id: &str) -> bool {
        self.scene_ids.iter().any(|scene| scene == id)
    }
}
