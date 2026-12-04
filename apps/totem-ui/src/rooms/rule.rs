//! The one rule that decides which room a device is in: assigned, suggested, or none.
//!
//! Written exactly as the rooms wire contract states it, so the hub and the app agree. Pure: it
//! reads a device's path, its integration and what the person set, and nothing else. When the
//! hub publishes its shared copy of this rule, this module is the one place to swap it in.
//!
//! 1. **Assigned**: the person put the device in a room, or took it out ("no room").
//! 2. **Suggested**: the integration already organises its devices by room, so the device sits
//!    under a per-room segment of its path (`/home/kitchen/pendants`). The suggestion maps to a
//!    room by slug.
//! 3. Otherwise the device is in **no room**. A device directly under its integration's own
//!    root (`/helpers/guest-mode`) is in no room: an integration's name is never a room.

/// Where a device's room came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The person chose it (or chose "no room").
    Assigned,
    /// The integration's own layout suggests it.
    Suggested,
}

impl Source {
    /// Reads the hub's `room_source` field.
    pub fn from_wire(text: &str) -> Option<Self> {
        match text {
            "assigned" => Some(Self::Assigned),
            "suggested" => Some(Self::Suggested),
            _ => None,
        }
    }
}

/// A room the rule points at: its stable id and the name to show until a stored room names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub id: String,
    pub name: String,
}

/// Which room a device is in, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The room's id, or `None` for no room.
    pub room: Option<String>,
    /// `None` when the device is in no room because nothing places it anywhere.
    pub source: Option<Source>,
}

/// Path segments that are the hub's own bookkeeping, never a home.
const NOT_A_ROOM: &[&str] = &[
    "adapters",
    "adapter",
    "system",
    "clock",
    "principals",
    "net",
    "vault",
    "recorder",
    "flow",
    "flows",
    "internal",
    "diagnostics",
    "unassigned",
    "rooms",
];

/// A room's stable id, made once from its first name: lower case, words joined by `-`.
pub fn slug(name: &str) -> String {
    name.split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

/// The name a suggested room shows: its path segment, in words (`living-room` reads
/// "Living Room").
pub fn name_from_segment(segment: &str) -> String {
    segment
        .split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The integration a device belongs to, from its owner (`/adapters/hue/bridge-1` is `hue`).
pub fn integration_of(owner: Option<&str>) -> Option<&str> {
    let mut parts = owner?.split('/').filter(|s| !s.is_empty());
    match (parts.next(), parts.next()) {
        (Some("adapters"), Some(id)) => Some(id),
        (Some(first), None) => Some(first),
        _ => None,
    }
}

fn same_name(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.to_ascii_lowercase().replace('_', "-");
    norm(a) == norm(b)
}

/// The room a device's integration places it in, read from its path, or `None`.
///
/// The parent segment is the room (`/home/kitchen/pendants` suggests Kitchen;
/// `/home/hue/rooms/office/desk` suggests Office). There is none when the device sits directly
/// under a root (`/helpers/guest-mode`), when the parent is the integration itself
/// (`/home/helpers/guest-mode` owned by `helpers`), or when the path is the hub's own
/// bookkeeping (`/system/...`).
pub fn suggestion(path: &str, integration: Option<&str>) -> Option<Suggestion> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 3 {
        return None;
    }
    if NOT_A_ROOM.contains(&segments[0].to_ascii_lowercase().as_str()) {
        return None;
    }
    let parent = segments[segments.len() - 2];
    if NOT_A_ROOM.contains(&parent.to_ascii_lowercase().as_str()) {
        return None;
    }
    if integration.is_some_and(|id| same_name(id, parent)) {
        return None;
    }
    let name = name_from_segment(parent);
    let id = slug(&name);
    (!id.is_empty()).then_some(Suggestion { id, name })
}

/// Decides a device's room.
///
/// `assigned` is what the person set: `None` when they set nothing, `Some(None)` for an
/// explicit "no room", `Some(Some(id))` for a room. An explicit choice always wins over the
/// suggestion, so a removed room never comes back through its devices' paths.
pub fn place(assigned: Option<Option<&str>>, suggested: Option<&str>) -> Placement {
    match assigned {
        Some(room) => Placement {
            room: room.map(str::to_owned),
            source: Some(Source::Assigned),
        },
        None => match suggested {
            Some(id) => Placement {
                room: Some(id.to_owned()),
                source: Some(Source::Suggested),
            },
            None => Placement {
                room: None,
                source: None,
            },
        },
    }
}

/// Why a room name can't be used, before asking the hub, in the hub's own terms: empty, longer
/// than 40 characters, or holding control characters.
pub fn name_problem(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        Some("Enter a name.")
    } else if trimmed.chars().count() > MAX_NAME_CHARS {
        Some("Use 40 characters or fewer.")
    } else if trimmed.chars().any(char::is_control) {
        Some("Use letters, numbers and spaces.")
    } else {
        None
    }
}

/// The longest room or device name the hub keeps.
pub const MAX_NAME_CHARS: usize = 40;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_room_id_is_its_first_name_in_lower_case_words_joined_by_dashes() {
        assert_eq!(slug("Kitchen"), "kitchen");
        assert_eq!(slug("  Dining   room "), "dining-room");
        assert_eq!(slug("Kids' Room"), "kids'-room");
        assert_eq!(slug(""), "");
    }

    #[test]
    fn a_per_room_path_suggests_its_room_by_slug() {
        assert_eq!(
            suggestion("/home/kitchen/pendants", Some("insteon")),
            Some(Suggestion { id: "kitchen".into(), name: "Kitchen".into() })
        );
        assert_eq!(
            suggestion("/home/hue/rooms/living-room/lamp", Some("hue")).map(|s| s.id),
            Some("living-room".into())
        );
        // Two integrations that both use "kitchen" suggest the same room.
        assert_eq!(
            suggestion("/home/lutron/kitchen/pendants", Some("lutron")),
            suggestion("/home/insteon/kitchen/pendants", Some("insteon"))
        );
    }

    #[test]
    fn a_device_directly_under_its_integration_is_in_no_room() {
        assert_eq!(suggestion("/helpers/guest-mode", Some("helpers")), None);
        assert_eq!(suggestion("/weather/forecast", Some("weather")), None);
        assert_eq!(suggestion("/astronomy/sun", None), None);
        assert_eq!(suggestion("/shelly/kitchen-plug", Some("shelly")), None);
        // Under a shared root, the integration's own segment is still not a room.
        assert_eq!(suggestion("/home/helpers/guest-mode", Some("helpers")), None);
        assert_eq!(suggestion("/home/homekit_controller/x", Some("homekit_controller")), None);
        assert_eq!(suggestion("/home/homekit-controller/x", Some("homekit_controller")), None);
        // The hub's bookkeeping is never a room.
        assert_eq!(suggestion("/system/home/layout", None), None);
        assert_eq!(suggestion("/adapters/hue/bridge/x", None), None);
        assert_eq!(suggestion("/home/unassigned/x", None), None);
    }

    #[test]
    fn the_integration_is_read_from_its_owner() {
        assert_eq!(integration_of(Some("/adapters/hue/bridge-1")), Some("hue"));
        assert_eq!(integration_of(Some("/helpers")), Some("helpers"));
        assert_eq!(integration_of(None), None);
    }

    #[test]
    fn assigned_wins_then_suggested_then_no_room() {
        let assigned = place(Some(Some("den")), Some("kitchen"));
        assert_eq!(assigned.room.as_deref(), Some("den"));
        assert_eq!(assigned.source, Some(Source::Assigned));

        let taken_out = place(Some(None), Some("kitchen"));
        assert_eq!(taken_out.room, None, "an explicit no room beats the suggestion");
        assert_eq!(taken_out.source, Some(Source::Assigned));

        let suggested = place(None, Some("kitchen"));
        assert_eq!(suggested.room.as_deref(), Some("kitchen"));
        assert_eq!(suggested.source, Some(Source::Suggested));

        assert_eq!(place(None, None), Placement { room: None, source: None });
    }

    #[test]
    fn names_follow_the_hubs_limits() {
        assert_eq!(name_problem("Kitchen"), None);
        assert_eq!(name_problem("   "), Some("Enter a name."));
        assert_eq!(name_problem(&"a".repeat(41)), Some("Use 40 characters or fewer."));
        assert_eq!(name_problem(&"a".repeat(40)), None);
        assert_eq!(name_problem("Den\u{7}"), Some("Use letters, numbers and spaces."));
        assert_eq!(Source::from_wire("assigned"), Some(Source::Assigned));
        assert_eq!(Source::from_wire("other"), None);
    }
}
