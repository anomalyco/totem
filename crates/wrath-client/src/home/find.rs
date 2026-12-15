//! Finding the device or room a person named.
//!
//! Devices are named the way the app names them: by name ("Ceiling Lamp") or by room and
//! name ("Living Room/Ceiling Lamp" or "living room ceiling lamp"), case-insensitively. The room
//! and the name are the ones the hub lists (`room` and `name` of each device), so a device the
//! person moved or renamed is found by its new room and name; a device in no room is found by
//! its name alone. Its own name still finds it when no device has that name; when a device in
//! its room is called that, both are offered. A
//! name that fits more than one device is never guessed at: the caller gets every candidate
//! so it can ask which one. Pure: no I/O.

use wrath_protocol::{Device, Room};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use super::control::{self, Action, CannotDo};

/// Whether `c` takes no space on screen (a zero-width space or joiner, a direction mark, a
/// soft hyphen): such characters never tell two names apart.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
    )
}

/// Lowercases and collapses separators so `Living-Room/ceiling_lamp` reads as words.
/// Characters that take no space on screen are dropped, so a name made only of them is empty.
/// Letters are read in one Unicode form, so "Café" typed with an accented letter or with an
/// accent after the `e` is the same name.
pub fn normalize(raw: &str) -> String {
    raw.nfc()
        .filter(|c| !is_invisible(*c))
        .map(|c| match c {
            '/' | '-' | '_' | '.' | ',' => ' ',
            c => c,
        })
        .collect::<String>()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// [`normalize`] without accents or other marks on letters: "Cafe" for "Café". A lookup uses
/// it only when nothing is called exactly what was asked, and only takes it when one name fits.
pub fn loose(raw: &str) -> String {
    normalize(raw).nfd().filter(|c| !is_combining_mark(*c)).nfc().collect()
}

/// How a device is written so it is unique: `Room/Name`, or the name when it is in no room.
pub fn label(device: &Device) -> String {
    match device.room.as_deref().map(str::trim).filter(|room| !room.is_empty()) {
        Some(room) => format!("{room}/{}", device.name),
        None => device.name.clone(),
    }
}

/// How each of `devices` is written so a person can name it: its [`label`], or its technical
/// path when that label would name another of them too (two lamps both called `Kitchen/Lamp`,
/// or a device called `Room/Name` beside the device `Name` in the room `Room`).
pub fn telling_labels(devices: &[&Device]) -> Vec<String> {
    let labels: Vec<String> = devices.iter().map(|device| label(device)).collect();
    labels
        .iter()
        .zip(devices)
        .map(|(shown, device)| {
            let wanted = normalize(shown);
            let shared = devices.iter().zip(&labels).any(|(other, other_label)| {
                other.path != device.path
                    && (normalize(other_label) == wanted
                        || normalize(&other.name) == wanted
                        || normalize(&room_and_name(other)) == wanted)
            });
            if shared { device.path.to_string() } else { shown.clone() }
        })
        .collect()
}

/// The device's room and name as words, or its name alone when it is in no room.
fn room_and_name(device: &Device) -> String {
    match device.room.as_deref() {
        Some(room) => format!("{room} {}", device.name),
        None => device.name.clone(),
    }
}

/// What a lookup found.
#[derive(Debug, Clone, PartialEq)]
pub enum Found<'a, T> {
    /// Exactly one match.
    One(&'a T),
    /// Several equally good matches; the person must say which.
    Many(Vec<&'a T>),
    /// Nothing matched; the closest names, best first (possibly empty).
    None(Vec<&'a T>),
}

impl Found<'_, Device> {
    /// Narrow only a tie, using the commands the devices accept, never their current
    /// state or the caller's permission. A single match keeps its own planning error.
    pub fn for_action(
        self,
        action: &Action,
        schemas: impl Fn(&Device) -> Vec<String>,
    ) -> Result<Self, CannotDo> {
        let Self::Many(mut candidates) = self else {
            return Ok(self);
        };
        candidates.retain(|d| control::plan(d, &schemas(d), action.clone()).is_ok());
        if candidates.is_empty() {
            return Err(CannotDo(format!(
                "None of the matching devices can be {}.",
                control::done_words(action)
            )));
        }
        Ok(one_or_many(candidates))
    }
}

fn words(text: &str) -> Vec<String> {
    normalize(text).split(' ').map(str::to_owned).collect()
}

/// Every word of `query` starts a word of `target`, in order.
fn words_prefix(query: &[String], target: &[String]) -> bool {
    let mut rest = target.iter();
    query
        .iter()
        .all(|q| rest.by_ref().any(|t| t.starts_with(q.as_str())))
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut current = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (previous[j] + cost)
                .min(previous[j + 1] + 1)
                .min(current[j] + 1);
        }
        previous = current;
    }
    previous[b.len()]
}

/// Up to three items whose names are close to `query` (a small typo, or a shared word),
/// closest first.
fn suggestions<'a, T>(items: &'a [T], query: &str, names: impl Fn(&T) -> Vec<String>) -> Vec<&'a T> {
    let q = normalize(query);
    let q_words: Vec<String> = words(query).into_iter().filter(|w| w.len() > 2).collect();
    let limit = (q.chars().count() / 3).max(2);
    let mut scored: Vec<(usize, &T)> = items
        .iter()
        .filter_map(|item| {
            let candidates: Vec<String> = names(item).iter().map(|n| normalize(n)).collect();
            let distance = candidates.iter().map(|n| edit_distance(&q, n)).min()?;
            let shares = candidates.iter().any(|n| {
                n.split(' ')
                    .any(|word| q_words.iter().any(|w| word.starts_with(w.as_str())))
            });
            (distance <= limit || shares).then_some((distance, item))
        })
        .collect();
    scored.sort_by_key(|(score, _)| *score);
    scored.into_iter().take(3).map(|(_, item)| item).collect()
}

/// Finds the device `query` names.
///
/// In order: the exact id or technical path; the exact room and name or the exact name (all of
/// them: a device in no room called "Lamp" and a kitchen lamp called "Lamp" are both offered
/// for "lamp"); the device's own name; then every device whose name (or room and name) starts
/// with the query's words. A query with no
/// letters (empty, spaces, separators) names no device.
pub fn find_device<'a>(devices: &'a [Device], query: &str) -> Found<'a, Device> {
    let trimmed = query.trim();
    if let Some(device) = devices
        .iter()
        .find(|d| d.id.to_string() == trimmed || d.path.as_str() == trimmed)
    {
        return Found::One(device);
    }
    let q = normalize(trimmed);
    if q.is_empty() {
        return Found::None(Vec::new());
    }
    let full = |d: &Device| normalize(&room_and_name(d));

    // A device in no room is labelled by its name alone, so its whole label matching is no
    // better than another device's name matching: both are exact, and both are offered.
    let mut exact: Vec<&Device> = devices
        .iter()
        .filter(|d| full(d) == q || normalize(&d.name) == q)
        .collect();
    if !exact.is_empty() {
        // A device in the same room whose own name is the one asked for is offered too: the
        // name could mean either, so it is never guessed.
        let clashing: Vec<&Device> = devices
            .iter()
            .filter(|d| normalize(&d.own_name) == q && !exact.iter().any(|e| e.path == d.path))
            .filter(|d| exact.iter().any(|e| e.room_id == d.room_id))
            .collect();
        exact.extend(clashing);
        return one_or_many(exact);
    }
    let exact_own: Vec<&Device> = devices.iter().filter(|d| normalize(&d.own_name) == q).collect();
    if !exact_own.is_empty() {
        return one_or_many(exact_own);
    }
    // Spelled without its accents: found only while one device fits, else every one is offered.
    let lq = loose(trimmed);
    let loosely: Vec<&Device> = devices
        .iter()
        .filter(|d| loose(&room_and_name(d)) == lq || loose(&d.name) == lq)
        .collect();
    if !loosely.is_empty() {
        return one_or_many(loosely);
    }
    let q_words = words(trimmed);
    let partial: Vec<&Device> = devices
        .iter()
        .filter(|d| {
            words_prefix(&q_words, &words(&d.name)) || words_prefix(&q_words, &words(&full(d)))
        })
        .collect();
    if !partial.is_empty() {
        return one_or_many(partial);
    }
    Found::None(suggestions(devices, trimmed, |d| {
        vec![d.name.clone(), room_and_name(d)]
    }))
}

/// Finds the room `query` names, by name or id, case-insensitively.
///
/// A query with no letters (empty, spaces, separators) names no room.
pub fn find_room<'a>(rooms: &'a [Room], query: &str) -> Found<'a, Room> {
    let q = normalize(query);
    if q.is_empty() {
        return Found::None(Vec::new());
    }
    let by_name: Vec<&Room> = rooms.iter().filter(|r| normalize(&r.name) == q).collect();
    if !by_name.is_empty() {
        return one_or_many(by_name);
    }
    // An id is made from a name and can lose letters ("caf" for "Café"): when another room's
    // name also starts with the words typed, the room meant is asked, never chosen silently.
    let q_words = words(query);
    let by_id: Vec<&Room> = rooms.iter().filter(|r| normalize(&r.id) == q).collect();
    if !by_id.is_empty() {
        let mut found = by_id;
        for room in rooms.iter().filter(|r| words_prefix(&q_words, &words(&r.name))) {
            if !found.iter().any(|known| known.id == room.id) {
                found.push(room);
            }
        }
        return one_or_many(found);
    }
    let lq = loose(query);
    let loosely: Vec<&Room> = rooms.iter().filter(|r| loose(&r.name) == lq).collect();
    if !loosely.is_empty() {
        return one_or_many(loosely);
    }
    let partial: Vec<&Room> = rooms
        .iter()
        .filter(|r| words_prefix(&q_words, &words(&r.name)))
        .collect();
    if !partial.is_empty() {
        return one_or_many(partial);
    }
    Found::None(suggestions(rooms, query, |r| vec![r.name.clone()]))
}

fn one_or_many<T>(mut found: Vec<&T>) -> Found<'_, T> {
    if found.len() == 1 {
        Found::One(found.remove(0))
    } else {
        Found::Many(found)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Map;
    use wrath_protocol::{DeviceKind, Path};
    use uuid::Uuid;

    pub(crate) fn device(room: &str, name: &str, kind: DeviceKind) -> Device {
        let slug = |s: &str| s.to_lowercase().replace(' ', "-");
        Device {
            id: Uuid::now_v7(),
            path: Path::new(if room.is_empty() {
                format!("/helpers/{}", slug(name))
            } else {
                format!("/home/{}/{}", slug(room), slug(name))
            })
            .unwrap(),
            name: name.to_owned(),
            user_name: None,
            own_name: name.to_owned(),
            room: (!room.is_empty()).then(|| room.to_owned()),
            room_id: (!room.is_empty()).then(|| slug(room)),
            room_source: (!room.is_empty()).then_some(wrath_protocol::RoomSource::Suggested),
            integration: "demo".to_owned(),
            kind,
            available: true,
            summary: "Off".to_owned(),
            not_answering_since_ms: None,
            state: Map::new(),
            capabilities: Vec::new(),
        }
    }

    fn home() -> Vec<Device> {
        vec![
            device("Living Room", "Ceiling Lamp", DeviceKind::Light),
            device("Living Room", "Front Door Lock", DeviceKind::Lock),
            device("Kitchen", "Counter Light", DeviceKind::Switch),
            device("Bedroom", "Lamp", DeviceKind::Light),
            device("Patio", "Lamp", DeviceKind::Light),
        ]
    }

    fn name(found: Found<'_, Device>) -> String {
        match found {
            Found::One(d) => label(d),
            Found::Many(list) => format!(
                "many: {}",
                list.iter().map(|d| label(d)).collect::<Vec<_>>().join(", ")
            ),
            Found::None(list) => format!(
                "none: {}",
                list.iter().map(|d| label(d)).collect::<Vec<_>>().join(", ")
            ),
        }
    }

    #[test]
    fn names_match_case_insensitively_by_name_or_room_and_name() {
        let devices = home();
        assert_eq!(name(find_device(&devices, "ceiling lamp")), "Living Room/Ceiling Lamp");
        assert_eq!(
            name(find_device(&devices, "Living Room/Ceiling Lamp")),
            "Living Room/Ceiling Lamp"
        );
        assert_eq!(name(find_device(&devices, "living-room ceiling-lamp")), "Living Room/Ceiling Lamp");
        assert_eq!(name(find_device(&devices, "bedroom lamp")), "Bedroom/Lamp");
        assert_eq!(name(find_device(&devices, "front door")), "Living Room/Front Door Lock");
        assert_eq!(name(find_device(&devices, "/home/kitchen/counter-light")), "Kitchen/Counter Light");
        let id = devices[2].id.to_string();
        assert_eq!(name(find_device(&devices, &id)), "Kitchen/Counter Light");
    }

    #[test]
    fn garage_control_keeps_only_capable_matches_but_respects_exact_names() {
        let mut devices = vec![
            device("Garage", "Garage Door", DeviceKind::GarageDoor),
            device("Garage", "Garage Occupancy", DeviceKind::Sensor),
            device("Garage", "Garage Overheads", DeviceKind::Light),
        ];
        let schemas = |d: &Device| match d.kind {
            DeviceKind::GarageDoor => vec!["cover@1".into()],
            DeviceKind::Light => vec!["switch@1".into()],
            _ => vec![],
        };
        let close = |query: &str, devices: &[Device]| {
            name(find_device(devices, query).for_action(&Action::Close, schemas).unwrap())
        };
        assert_eq!(close("Garage", &devices), "Garage/Garage Door");
        assert!(find_device(&devices, "Garage").for_action(&Action::Lock, schemas).is_err());
        devices.push(device("Garage", "Second Door", DeviceKind::GarageDoor));
        assert_eq!(close("Garage", &devices), "many: Garage/Garage Door, Garage/Second Door");
        devices.push(device("Garage", "Garage", DeviceKind::Light));
        for query in ["Garage", "Garage/Garage", &devices[4].id.to_string(), devices[4].path.as_str()] {
            assert_eq!(close(query, &devices), "Garage/Garage");
        }
    }

    #[test]
    fn a_name_that_fits_several_devices_is_never_guessed() {
        let devices = home();
        assert_eq!(name(find_device(&devices, "lamp")), "many: Bedroom/Lamp, Patio/Lamp");
        assert_eq!(
            name(find_device(&devices, "living")),
            "many: Living Room/Ceiling Lamp, Living Room/Front Door Lock"
        );
    }

    /// A device in no room is labelled by its bare name, so "lamp" is its whole label; a lamp
    /// in the kitchen is called "Lamp" too. Neither is a better answer: both are offered.
    #[test]
    fn a_name_shared_by_a_device_in_no_room_and_one_in_a_room_is_never_guessed() {
        let devices = vec![
            device("", "Lamp", DeviceKind::Light),
            device("Kitchen", "Lamp", DeviceKind::Light),
            device("Kitchen", "Fan", DeviceKind::Switch),
        ];
        assert_eq!(name(find_device(&devices, "lamp")), "many: Lamp, Kitchen/Lamp");
        assert_eq!(name(find_device(&devices, "LAMP")), "many: Lamp, Kitchen/Lamp");
        // Each is still found by the label that tells it apart.
        assert_eq!(name(find_device(&devices, "Kitchen/Lamp")), "Kitchen/Lamp");
        let Found::Many(both) = find_device(&devices, "lamp") else {
            panic!("two lamps");
        };
        // "Lamp" would name both again, so the one in no room is offered by its path.
        assert_eq!(telling_labels(&both), ["/helpers/lamp", "Kitchen/Lamp"]);
    }

    #[test]
    fn an_unknown_name_suggests_close_ones() {
        let devices = home();
        assert!(
            name(find_device(&devices, "celing lamp")).starts_with("none: Living Room/Ceiling Lamp"),
            "the closest name comes first"
        );
        assert_eq!(name(find_device(&devices, "counter")), "Kitchen/Counter Light");
        assert_eq!(name(find_device(&devices, "garage door")), "none: Living Room/Front Door Lock");
        match find_device(&devices, "sprinkler") {
            Found::None(list) => assert!(list.is_empty(), "{list:?}"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(find_device(&devices, "  "), Found::None(_)));
    }

    #[test]
    fn rooms_match_by_name_or_id() {
        let rooms = vec![
            Room { id: "living-room".into(), name: "Living Room".into(), device_count: 2 },
            Room { id: "kitchen".into(), name: "Kitchen".into(), device_count: 1 },
        ];
        assert!(matches!(find_room(&rooms, "living room"), Found::One(r) if r.id == "living-room"));
        assert!(matches!(find_room(&rooms, "living-room"), Found::One(_)));
        assert!(matches!(find_room(&rooms, "kit"), Found::One(r) if r.name == "Kitchen"));
        assert!(matches!(find_room(&rooms, "kitchn"), Found::None(list) if list.len() == 1));
    }

    #[test]
    fn two_devices_with_one_label_are_told_apart_by_their_paths() {
        let mut first = device("", "Lamp", DeviceKind::Light);
        first.path = wrath_protocol::Path::new("/helpers/lamp-a").unwrap();
        let mut second = device("", "Lamp", DeviceKind::Light);
        second.path = wrath_protocol::Path::new("/helpers/lamp-b").unwrap();
        let other = device("", "Fan", DeviceKind::Switch);
        let devices = vec![first, second, other];
        let Found::Many(both) = find_device(&devices, "lamp") else {
            panic!("two lamps");
        };
        assert_eq!(telling_labels(&both), ["/helpers/lamp-a", "/helpers/lamp-b"]);
        // Each one named that way is found.
        assert!(matches!(find_device(&devices, "/helpers/lamp-b"), Found::One(d) if d.path.as_str() == "/helpers/lamp-b"));
        let all: Vec<&Device> = devices.iter().collect();
        assert_eq!(telling_labels(&all)[2], "Fan");
    }

    /// A device called "Room/Name" beside the device "Name" in the room "Room": each is offered
    /// the way that names only it, never the words that were just typed.
    #[test]
    fn a_name_with_a_slash_is_offered_the_way_that_tells_it_apart() {
        let plain = device("Room", "Name", DeviceKind::Switch);
        let mut slashed = device("Room", "Other", DeviceKind::Switch);
        slashed.name = "Room/Name".to_owned();
        let devices = vec![plain, slashed];
        let Found::Many(both) = find_device(&devices, "Room/Name") else {
            panic!("both are called that");
        };
        let labels = telling_labels(&both);
        assert_eq!(labels, [devices[0].path.to_string(), "Room/Room/Name".to_owned()]);
        for shown in &labels {
            assert!(matches!(find_device(&devices, shown), Found::One(_)), "{shown}");
        }
    }

    const COMPOSED: &str = "Caf\u{e9}";
    const DECOMPOSED: &str = "Cafe\u{301}";

    /// "Café" typed with one accented letter or with an accent after the `e` is one name, and
    /// a looser spelling finds a device only while one could be meant.
    #[test]
    fn a_name_in_two_unicode_forms_is_one_name_and_no_accent_finds_only_one() {
        let switch = |name: &str| {
            let mut found = device("", "Lamp", DeviceKind::Switch);
            found.name = name.to_owned();
            found.own_name = name.to_owned();
            found.path = wrath_protocol::Path::new(format!("/helpers/s{}", name.len())).unwrap();
            found
        };
        let one = vec![switch(COMPOSED), device("", "Lamp", DeviceKind::Light)];
        assert_eq!(name(find_device(&one, DECOMPOSED)), COMPOSED);
        assert_eq!(name(find_device(&one, "Cafe")), COMPOSED);
        assert_eq!(name(find_device(&one, "CAFE")), COMPOSED);

        let twins = vec![switch(COMPOSED), switch(DECOMPOSED)];
        for query in ["Cafe", "CAF\u{c9}", COMPOSED, DECOMPOSED] {
            assert!(matches!(find_device(&twins, query), Found::Many(ref both) if both.len() == 2), "{query:?}");
        }

        let accents = vec![switch(COMPOSED), switch("Caf\u{e8}")];
        assert!(matches!(find_device(&accents, "Cafe"), Found::Many(ref both) if both.len() == 2));
        assert_eq!(name(find_device(&accents, COMPOSED)), COMPOSED);

        let plain_too = vec![switch(COMPOSED), switch("Cafe")];
        assert_eq!(name(find_device(&plain_too, "cafe")), "Cafe");
        assert_eq!(name(find_device(&plain_too, DECOMPOSED)), COMPOSED);

        let rooms = vec![
            Room { id: "caf".into(), name: COMPOSED.into(), device_count: 0 },
            Room { id: "cafe-2".into(), name: DECOMPOSED.into(), device_count: 0 },
            Room { id: "cafe-3".into(), name: "Cafe".into(), device_count: 0 },
        ];
        assert!(matches!(find_room(&rooms, "CAF\u{c9}"), Found::Many(ref both) if both.len() == 2));
        assert!(matches!(find_room(&rooms, "cafe"), Found::One(r) if r.name == "Cafe"));
        assert!(matches!(find_room(&rooms[..1], "cafe"), Found::One(r) if r.id == "caf"));
        // "caf" is one room's id (made from its name) and starts the other's name: it could be
        // either, so it is asked, never chosen silently.
        let two = [rooms[0].clone(), rooms[2].clone()];
        assert!(matches!(find_room(&two, "caf"), Found::Many(ref both) if both.len() == 2));
        assert!(matches!(find_room(&two, "cafe"), Found::One(r) if r.name == "Cafe"));
    }

    /// The rule for names after a rename: the name a device is shown with finds it; a name it
    /// was given before is forgotten at once; its own name still finds it, unless another
    /// device is shown with that name.
    #[test]
    fn a_renamed_device_is_found_by_its_shown_name_and_its_own_name_never_an_old_given_one() {
        let mut lamp = device("", "Lamp", DeviceKind::Switch);
        lamp.name = "Reading light".to_owned();
        let devices = vec![lamp.clone(), device("", "Counter", DeviceKind::Switch)];
        assert_eq!(name(find_device(&devices, "Reading light")), "Reading light");
        assert_eq!(name(find_device(&devices, "Lamp")), "Reading light", "its own name");

        // Renamed again: the name it was given before finds nothing.
        let mut again = lamp;
        again.name = "Desk".to_owned();
        let devices = vec![again.clone(), device("", "Counter", DeviceKind::Switch)];
        assert!(matches!(find_device(&devices, "Reading light"), Found::None(_)));
        assert_eq!(name(find_device(&devices, "Lamp")), "Desk");

        // Another device shown as Lamp takes the name; the own name no longer finds the first.
        again.room_id = Some("study".to_owned());
        again.room = Some("Study".to_owned());
        let mut counter = device("Kitchen", "Counter", DeviceKind::Switch);
        counter.name = "Lamp".to_owned();
        let devices = vec![again.clone(), counter.clone()];
        assert!(matches!(find_device(&devices, "Lamp"), Found::One(d) if d.own_name == "Counter"));

        // In the same room the name could mean either: both are offered, neither is guessed.
        again.room_id = counter.room_id.clone();
        again.room = counter.room.clone();
        let devices = vec![again, counter];
        assert!(matches!(find_device(&devices, "Lamp"), Found::Many(both) if both.len() == 2));
    }

    #[test]
    fn an_empty_name_never_matches_anything() {
        let rooms = vec![Room { id: "kitchen".into(), name: "Kitchen".into(), device_count: 0 }];
        let devices = vec![device("", "Lamp", DeviceKind::Light)];
        for query in ["", "   ", "/", " - ", "\u{200b}", "\t"] {
            assert!(
                matches!(find_room(&rooms, query), Found::None(ref close) if close.is_empty()),
                "{query:?} names no room"
            );
            assert!(
                matches!(find_device(&devices, query), Found::None(ref close) if close.is_empty()),
                "{query:?} names no device"
            );
        }
    }

    #[test]
    fn a_moved_or_renamed_device_is_found_by_its_new_room_and_name() {
        let mut porch = device("", "Guest Mode", DeviceKind::Switch);
        assert_eq!(label(&porch), "Guest Mode");
        porch.name = "Visitors".to_owned();
        porch.room = Some("Study".to_owned());
        porch.room_id = Some("office".to_owned());
        let devices = vec![porch, device("Kitchen", "Lamp", DeviceKind::Light)];
        assert_eq!(name(find_device(&devices, "Study/Visitors")), "Study/Visitors");
        assert_eq!(name(find_device(&devices, "visitors")), "Study/Visitors");
        // Its own name still finds it.
        assert_eq!(name(find_device(&devices, "guest mode")), "Study/Visitors");
    }

    #[test]
    fn a_name_that_is_another_devices_own_name_in_its_room_is_never_guessed() {
        // Two switches in no room: the porch light was renamed Counter, and the counter was
        // then given the porch light's own name.
        let mut porch = device("", "Counter", DeviceKind::Switch);
        porch.own_name = "Porch light".to_owned();
        let mut counter = device("", "Porch light", DeviceKind::Switch);
        counter.own_name = "Counter".to_owned();
        let devices = vec![porch, counter];
        match find_device(&devices, "porch light") {
            Found::Many(both) => assert_eq!(both.len(), 2, "{both:?}"),
            other => panic!("both are offered, never one guessed: {other:?}"),
        }
        match find_device(&devices, "counter") {
            Found::Many(both) => assert_eq!(both.len(), 2, "{both:?}"),
            other => panic!("both are offered, never one guessed: {other:?}"),
        }
        // In another room the own name is no clash: the shown name finds its device.
        let mut kitchen = device("Kitchen", "Lamp", DeviceKind::Light);
        kitchen.own_name = "Desk".to_owned();
        let mut study = device("Study", "Reading", DeviceKind::Light);
        study.own_name = "Lamp".to_owned();
        let devices = vec![kitchen, study];
        assert!(matches!(find_device(&devices, "lamp"), Found::One(found) if found.name == "Lamp"));
    }
}
