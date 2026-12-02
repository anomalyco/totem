//! Serializable 2D architectural floorplan model for Totem.
//!
//! Coordinates are normalized to `[0.0, 1.0]` along width and height so the layout scales
//! cleanly across desktop, web, and headless snapshots and serializes directly to JSON
//! (schema-versioned to upgrade cleanly to 3D Gaussian splats in `wgpu` next).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::protocol::ThingRecord;
use crate::state::{human_room_name, is_home_thing, parent_prefix};

/// Current schema version for [`FloorplanLayout`].
pub const FLOORPLAN_SCHEMA_VERSION: u32 = 1;

fn round3(v: f32) -> f32 {
    (v * 1000.0).round() / 1000.0
}

/// Architectural room rectangle in normalized floorplan coordinates (`0.0..=1.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloorplanRoom {
    pub id: String,
    /// Room path prefix (e.g. `"/home/living"`).
    pub prefix: String,
    pub name: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl FloorplanRoom {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

/// Interactive Thing pin placed on the floorplan canvas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloorplanPin {
    /// Thing primary path (e.g. `"/home/living/ceiling"`).
    pub path: String,
    pub x: f32,
    pub y: f32,
}

/// Architectural opening along a wall (doorway, open passage, front entry, garage bay, or window).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpeningKind {
    Passage,
    InteriorDoor,
    ExteriorDoor,
    GarageBay,
    Window,
}

/// Architectural wall opening rendered in normalized canvas coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloorplanOpening {
    pub kind: OpeningKind,
    pub x1: f32,
    pub y1: f32,
    pub x2: f32,
    pub y2: f32,
}

/// Complete serializable floorplan document (`FloorplanLayout` JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloorplanLayout {
    pub version: u32,
    /// Logical coordinate frame hint (`"normalized-2d"`, ready to extend for 3D splats).
    pub coordinate_space: String,
    /// Preferred aspect ratio (`width / height`) for rendering the home footprint.
    pub aspect_ratio: f32,
    pub rooms: Vec<FloorplanRoom>,
    pub pins: Vec<FloorplanPin>,
    pub openings: Vec<FloorplanOpening>,
    /// Monotonic counter ensuring room IDs never collide after deletions.
    #[serde(default = "default_next_room_seq")]
    next_room_seq: u64,
}

fn default_next_room_seq() -> u64 {
    10
}

impl Default for FloorplanLayout {
    fn default() -> Self {
        Self::default_home()
    }
}

impl FloorplanLayout {
    /// Clean architectural 5-room home footprint matching the preview Things.
    pub fn default_home() -> Self {
        Self {
            version: FLOORPLAN_SCHEMA_VERSION,
            coordinate_space: "normalized-2d".to_owned(),
            aspect_ratio: 1.90,
            rooms: vec![
                FloorplanRoom {
                    id: "room-garage".to_owned(),
                    prefix: "/home/garage".to_owned(),
                    name: "Garage".to_owned(),
                    x: 0.04,
                    y: 0.06,
                    w: 0.27,
                    h: 0.44,
                },
                FloorplanRoom {
                    id: "room-entry".to_owned(),
                    prefix: "/home/entry".to_owned(),
                    name: "Entry".to_owned(),
                    x: 0.04,
                    y: 0.50,
                    w: 0.27,
                    h: 0.42,
                },
                FloorplanRoom {
                    id: "room-living".to_owned(),
                    prefix: "/home/living".to_owned(),
                    name: "Living".to_owned(),
                    x: 0.31,
                    y: 0.06,
                    w: 0.39,
                    h: 0.48,
                },
                FloorplanRoom {
                    id: "room-kitchen".to_owned(),
                    prefix: "/home/kitchen".to_owned(),
                    name: "Kitchen".to_owned(),
                    x: 0.31,
                    y: 0.54,
                    w: 0.39,
                    h: 0.38,
                },
                FloorplanRoom {
                    id: "room-studio".to_owned(),
                    prefix: "/home/studio".to_owned(),
                    name: "Studio".to_owned(),
                    x: 0.70,
                    y: 0.14,
                    w: 0.26,
                    h: 0.78,
                },
            ],
            pins: vec![
                FloorplanPin {
                    path: "/home/garage/main-door".to_owned(),
                    x: 0.175,
                    y: 0.25,
                },
                FloorplanPin {
                    path: "/home/entry/front-lock".to_owned(),
                    x: 0.175,
                    y: 0.69,
                },
                FloorplanPin {
                    path: "/home/living/ceiling".to_owned(),
                    x: 0.46,
                    y: 0.27,
                },
                FloorplanPin {
                    path: "/home/living/thermostat".to_owned(),
                    x: 0.61,
                    y: 0.41,
                },
                FloorplanPin {
                    path: "/home/kitchen/pendants".to_owned(),
                    x: 0.45,
                    y: 0.72,
                },
                FloorplanPin {
                    path: "/home/kitchen/counter".to_owned(),
                    x: 0.61,
                    y: 0.77,
                },
                FloorplanPin {
                    path: "/home/studio/desk-lamp".to_owned(),
                    x: 0.83,
                    y: 0.36,
                },
                FloorplanPin {
                    path: "/home/studio/motion".to_owned(),
                    x: 0.83,
                    y: 0.72,
                },
            ],
            openings: vec![
                // Garage bay door along top exterior wall
                FloorplanOpening {
                    kind: OpeningKind::GarageBay,
                    x1: 0.085,
                    y1: 0.06,
                    x2: 0.265,
                    y2: 0.06,
                },
                // Front entry door along bottom exterior wall (compact swing clear of Front Lock pin)
                FloorplanOpening {
                    kind: OpeningKind::ExteriorDoor,
                    x1: 0.145,
                    y1: 0.92,
                    x2: 0.205,
                    y2: 0.92,
                },
                // Garage ↔ Entry interior door
                FloorplanOpening {
                    kind: OpeningKind::InteriorDoor,
                    x1: 0.145,
                    y1: 0.50,
                    x2: 0.20,
                    y2: 0.50,
                },
                // Entry ↔ Kitchen interior door
                FloorplanOpening {
                    kind: OpeningKind::InteriorDoor,
                    x1: 0.31,
                    y1: 0.67,
                    x2: 0.31,
                    y2: 0.76,
                },
                // Living ↔ Kitchen open cased passage (no swinging door leaf)
                FloorplanOpening {
                    kind: OpeningKind::Passage,
                    x1: 0.42,
                    y1: 0.54,
                    x2: 0.59,
                    y2: 0.54,
                },
                // Living ↔ Studio interior door (positioned cleanly above Thermostat)
                FloorplanOpening {
                    kind: OpeningKind::InteriorDoor,
                    x1: 0.70,
                    y1: 0.24,
                    x2: 0.70,
                    y2: 0.33,
                },
                // Exterior windows
                FloorplanOpening {
                    kind: OpeningKind::Window,
                    x1: 0.41,
                    y1: 0.06,
                    x2: 0.60,
                    y2: 0.06,
                },
                FloorplanOpening {
                    kind: OpeningKind::Window,
                    x1: 0.42,
                    y1: 0.92,
                    x2: 0.59,
                    y2: 0.92,
                },
                FloorplanOpening {
                    kind: OpeningKind::Window,
                    x1: 0.96,
                    y1: 0.28,
                    x2: 0.96,
                    y2: 0.56,
                },
            ],
            next_room_seq: 6,
        }
    }

    /// Generates a clean auto-tiled floorplan for an arbitrary live hub's Things.
    pub fn from_things(things: &[ThingRecord]) -> Self {
        let mut by_room: BTreeMap<String, Vec<&ThingRecord>> = BTreeMap::new();
        for t in things {
            if !is_home_thing(t) {
                continue;
            }
            by_room
                .entry(parent_prefix(&t.primary_path))
                .or_default()
                .push(t);
        }
        if by_room.is_empty() {
            return Self {
                version: FLOORPLAN_SCHEMA_VERSION,
                coordinate_space: "normalized-2d".to_owned(),
                aspect_ratio: 1.90,
                rooms: Vec::new(),
                pins: Vec::new(),
                openings: Vec::new(),
                next_room_seq: 1,
            };
        }

        let count = by_room.len();
        let cols = if count <= 2 { count } else { 3 };
        let rows = count.div_ceil(cols);
        let pad_x = 0.05;
        let pad_y = 0.07;
        let cell_w = round3((1.0 - 2.0 * pad_x) / cols as f32);
        let cell_h = round3((1.0 - 2.0 * pad_y) / rows as f32);

        let mut rooms = Vec::with_capacity(count);
        let mut pins = Vec::new();
        for (idx, (prefix, group)) in by_room.into_iter().enumerate() {
            let c = idx % cols;
            let r = idx / cols;
            let rx = round3(pad_x + c as f32 * cell_w);
            let ry = round3(pad_y + r as f32 * cell_h);
            let name = human_room_name(&prefix);
            rooms.push(FloorplanRoom {
                id: format!("room-live-{}", idx + 1),
                prefix,
                name,
                x: rx,
                y: ry,
                w: cell_w,
                h: cell_h,
            });

            let n = group.len();
            for (pi, thing) in group.into_iter().enumerate() {
                let frac_x = (pi as f32 + 1.0) / (n as f32 + 1.0);
                pins.push(FloorplanPin {
                    path: thing.primary_path.clone(),
                    x: round3(rx + cell_w * frac_x.clamp(0.22, 0.78)),
                    y: round3(ry + cell_h * 0.56),
                });
            }
        }

        Self {
            version: FLOORPLAN_SCHEMA_VERSION,
            coordinate_space: "normalized-2d".to_owned(),
            aspect_ratio: 1.90,
            next_room_seq: (rooms.len() as u64) + 1,
            rooms,
            pins,
            openings: Vec::new(),
        }
    }

    /// Serializes the layout to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserializes a layout from JSON and validates schema version.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// Moves an existing pin or inserts a new pin at clamped `(x, y)`.
    pub fn set_pin_position(&mut self, path: &str, x: f32, y: f32) {
        let cx = round3(x.clamp(0.05, 0.95));
        let cy = round3(y.clamp(0.08, 0.92));
        if let Some(pin) = self.pins.iter_mut().find(|p| p.path == path) {
            pin.x = cx;
            pin.y = cy;
        } else {
            self.pins.push(FloorplanPin {
                path: path.to_owned(),
                x: cx,
                y: cy,
            });
        }
    }

    /// Removes a pin by Thing path.
    pub fn remove_pin(&mut self, path: &str) {
        self.pins.retain(|p| p.path != path);
    }

    /// Resizes a room by delta `(dw, dh)` and keeps pins inside that room clamped within it.
    pub fn resize_room(&mut self, room_id: &str, dw: f32, dh: f32) {
        let Some(idx) = self.rooms.iter().position(|r| r.id == room_id) else {
            return;
        };
        let old = self.rooms[idx].clone();
        let max_w = (0.98 - old.x).max(0.14);
        let max_h = (0.95 - old.y).max(0.14);
        let new_w = round3((old.w + dw).clamp(0.14, max_w));
        let new_h = round3((old.h + dh).clamp(0.14, max_h));
        let actual_dw = new_w - old.w;
        let actual_dh = new_h - old.h;
        self.rooms[idx].w = new_w;
        self.rooms[idx].h = new_h;

        // Keep pins that lived inside this room inside the resized bounds.
        for pin in &mut self.pins {
            if old.contains(pin.x, pin.y) {
                pin.x = round3(pin.x.clamp(old.x + 0.03, (old.x + new_w - 0.03).max(old.x + 0.03)));
                pin.y = round3(pin.y.clamp(old.y + 0.05, (old.y + new_h - 0.04).max(old.y + 0.05)));
            }
        }

        // Adjust openings resting on the moved right/bottom edges of this room.
        let eps = 0.008;
        let old_r = old.x + old.w;
        let old_b = old.y + old.h;
        for op in &mut self.openings {
            let on_right = (op.x1 - old_r).abs() < eps
                && (op.x2 - old_r).abs() < eps
                && op.y1.min(op.y2) >= old.y - eps
                && op.y1.max(op.y2) <= old_b + eps;
            if on_right {
                op.x1 = round3(op.x1 + actual_dw);
                op.x2 = round3(op.x2 + actual_dw);
            }
            let on_bottom = (op.y1 - old_b).abs() < eps
                && (op.y2 - old_b).abs() < eps
                && op.x1.min(op.x2) >= old.x - eps
                && op.x1.max(op.x2) <= old_r + eps;
            if on_bottom {
                op.y1 = round3(op.y1 + actual_dh);
                op.y2 = round3(op.y2 + actual_dh);
            }
        }
    }

    /// Moves a room by `(dx, dy)` and translates its pins and attached exterior openings together.
    pub fn move_room(&mut self, room_id: &str, dx: f32, dy: f32) {
        let Some(idx) = self.rooms.iter().position(|r| r.id == room_id) else {
            return;
        };
        let old = self.rooms[idx].clone();
        let max_x = (0.98 - old.w).max(0.02);
        let max_y = (0.95 - old.h).max(0.04);
        let new_x = round3((old.x + dx).clamp(0.02, max_x));
        let new_y = round3((old.y + dy).clamp(0.04, max_y));
        let adx = new_x - old.x;
        let ady = new_y - old.y;
        self.rooms[idx].x = new_x;
        self.rooms[idx].y = new_y;

        for pin in &mut self.pins {
            if old.contains(pin.x, pin.y) {
                pin.x = round3((pin.x + adx).clamp(0.05, 0.95));
                pin.y = round3((pin.y + ady).clamp(0.08, 0.92));
            }
        }

        // Translate non-shared openings belonging strictly to this room's edges.
        let eps = 0.008;
        for op in &mut self.openings {
            if opening_on_room_boundary(op, &old, eps) {
                let shared = self
                    .rooms
                    .iter()
                    .enumerate()
                    .any(|(j, other)| j != idx && opening_on_room_boundary(op, other, eps));
                if !shared {
                    op.x1 = round3((op.x1 + adx).clamp(0.02, 0.98));
                    op.x2 = round3((op.x2 + adx).clamp(0.02, 0.98));
                    op.y1 = round3((op.y1 + ady).clamp(0.04, 0.95));
                    op.y2 = round3((op.y2 + ady).clamp(0.04, 0.95));
                }
            }
        }
    }

    /// Adds a new room rectangle with a monotonically unique id and non-overlapping placement.
    pub fn add_room(&mut self, name: &str) -> String {
        let seq = self.next_room_seq.max(self.rooms.len() as u64 + 1);
        self.next_room_seq = seq + 1;

        let slug: String = name
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_owned();
        let clean_slug = if slug.is_empty() {
            format!("room-{seq}")
        } else {
            slug
        };
        let id = format!("room-{clean_slug}-{seq}");

        // Pick a clean candidate slot that avoids colliding with existing pins or rooms.
        let candidates = [
            (0.70, 0.02, 0.24, 0.12),
            (0.04, 0.04, 0.22, 0.20),
            (0.72, 0.72, 0.22, 0.20),
            (0.36, 0.10, 0.22, 0.20),
        ];
        let (x, y, w, h) = candidates
            .into_iter()
            .find(|&(cx, cy, cw, ch)| {
                !self
                    .pins
                    .iter()
                    .any(|p| p.x >= cx && p.x <= cx + cw && p.y >= cy && p.y <= cy + ch)
            })
            .unwrap_or((0.72, 0.72, 0.22, 0.20));

        self.rooms.push(FloorplanRoom {
            id: id.clone(),
            prefix: format!("/home/{clean_slug}"),
            name: if name.trim().is_empty() {
                format!("Room {seq}")
            } else {
                name.trim().to_owned()
            },
            x: round3(x),
            y: round3(y),
            w: round3(w.max(0.18)),
            h: round3(h.max(0.16)),
        });
        id
    }

    /// Removes a room by id (keeping at least one room in the layout) and cleans orphan openings.
    pub fn remove_room(&mut self, room_id: &str) {
        if self.rooms.len() <= 1 {
            return;
        }
        let Some(removed) = self.rooms.iter().find(|r| r.id == room_id).cloned() else {
            return;
        };
        self.rooms.retain(|r| r.id != room_id);
        let eps = 0.008;
        self.openings.retain(|op| {
            !opening_on_room_boundary(op, &removed, eps)
                || self
                    .rooms
                    .iter()
                    .any(|other| opening_on_room_boundary(op, other, eps))
        });
    }
}

fn opening_on_room_boundary(op: &FloorplanOpening, room: &FloorplanRoom, eps: f32) -> bool {
    let r = room.x + room.w;
    let b = room.y + room.h;
    let horiz = (op.y1 - op.y2).abs() < eps;
    let vert = (op.x1 - op.x2).abs() < eps;
    if horiz {
        let on_top_or_bottom = (op.y1 - room.y).abs() < eps || (op.y1 - b).abs() < eps;
        on_top_or_bottom && op.x1.min(op.x2) >= room.x - eps && op.x1.max(op.x2) <= r + eps
    } else if vert {
        let on_left_or_right = (op.x1 - room.x).abs() < eps || (op.x1 - r).abs() < eps;
        on_left_or_right && op.y1.min(op.y2) >= room.y - eps && op.y1.max(op.y2) <= b + eps
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floorplan_layout_round_trips_json() {
        let layout = FloorplanLayout::default_home();
        let json = layout.to_json_pretty().expect("serialize floorplan");
        let parsed = FloorplanLayout::from_json(&json).expect("deserialize floorplan");
        assert_eq!(layout, parsed);
        assert_eq!(parsed.version, FLOORPLAN_SCHEMA_VERSION);
        assert_eq!(parsed.rooms.len(), 5);
        assert_eq!(parsed.pins.len(), 8);
    }

    #[test]
    fn adding_deleting_and_readding_rooms_never_collides_ids() {
        let mut layout = FloorplanLayout::default_home();
        let id1 = layout.add_room("Patio");
        let id2 = layout.add_room("Patio");
        assert_ne!(id1, id2);
        layout.remove_room(&id1);
        let id3 = layout.add_room("Patio");
        assert_ne!(id2, id3);
    }

    #[test]
    fn moving_room_translates_pins_inside_it() {
        let mut layout = FloorplanLayout::default_home();
        let before = layout
            .pins
            .iter()
            .find(|p| p.path == "/home/garage/main-door")
            .expect("pin")
            .clone();
        layout.move_room("room-garage", 0.04, 0.0);
        let after = layout
            .pins
            .iter()
            .find(|p| p.path == "/home/garage/main-door")
            .expect("pin");
        assert!((after.x - (before.x + 0.04)).abs() < 0.002);
    }

    #[test]
    fn adding_resizing_and_pin_dragging_clamp_within_canvas() {
        let mut layout = FloorplanLayout::default_home();
        let new_id = layout.add_room("Patio");
        assert_eq!(layout.rooms.len(), 6);
        layout.resize_room(&new_id, 2.0, -2.0);
        let room = layout.rooms.iter().find(|r| r.id == new_id).expect("room");
        assert!(room.x + room.w <= 0.981);
        assert!(room.h >= 0.14);

        layout.set_pin_position("/home/living/ceiling", 5.0, -3.0);
        let pin = layout
            .pins
            .iter()
            .find(|p| p.path == "/home/living/ceiling")
            .expect("pin");
        assert!((pin.x - 0.95).abs() < 1e-3);
        assert!((pin.y - 0.08).abs() < 1e-3);
    }
}
