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
pub mod spec;
pub mod thing;
pub mod wire;

pub use thing::{ThingId, ThingRecord};

/// What the routine builder needs to know about a home: its devices and its saved scenes.
pub trait Home {
    /// Every device the hub lists.
    fn things(&self) -> &[ThingRecord];
    /// Whether the home's scenes are known. When they are not, a scene is not checked.
    fn knows_scenes(&self) -> bool;
    /// Whether a saved scene has `id`.
    fn has_scene(&self, id: &str) -> bool;
}

/// A home read from the hub: its devices and the ids of its saved scenes.
#[derive(Debug, Clone, Default)]
pub struct HomeSnapshot {
    /// Every device the hub lists.
    pub things: Vec<ThingRecord>,
    /// The ids of the saved scenes.
    pub scene_ids: Vec<String>,
}

impl Home for HomeSnapshot {
    fn things(&self) -> &[ThingRecord] {
        &self.things
    }

    fn knows_scenes(&self) -> bool {
        !self.scene_ids.is_empty()
    }

    fn has_scene(&self, id: &str) -> bool {
        self.scene_ids.iter().any(|scene| scene == id)
    }
}
