//! A name the home has wins over the words a sentence is read with: a device called "all",
//! "at sunset", "Bed and Breakfast" or "🔥" can be named in a routine sentence like any other,
//! and a device and a scene with the same name are told apart by the verb.

use std::collections::BTreeMap;

use totem_routines::reader::{ParseOutcome, ParsedFix, ParsedTrigger, ParsedVerb, parse_in_home};
use totem_routines::rooms::HomeLayout;
use totem_routines::{ThingId, ThingRecord};

fn switch(path: &str) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId { id: format!("id-{path}"), generation: 1 },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: vec!["helper.boolean@1".into(), "switch@1".into()],
        schemas_accepted: vec!["helper.boolean@1".into(), "switch@1".into()],
        owner: Some("/adapters/helpers".into()),
        created_at: String::new(),
        mount_timestamps: BTreeMap::new(),
    }
}

/// Switches named exactly as typed, each at `/helpers/sN`.
fn home(names: &[&str]) -> (Vec<ThingRecord>, HomeLayout) {
    let mut layout = HomeLayout::default();
    let mut things = Vec::new();
    for (n, name) in names.iter().enumerate() {
        let path = format!("/helpers/s{n}");
        layout.device_names.insert(path.clone(), (*name).to_owned());
        things.push(switch(&path));
    }
    (things, layout)
}

fn read(sentence: &str, names: &[&str], scenes: &[(&str, &str)]) -> ParseOutcome {
    let (things, layout) = home(names);
    let scenes: Vec<(String, String)> =
        scenes.iter().map(|(id, name)| ((*id).to_owned(), (*name).to_owned())).collect();
    parse_in_home(sentence, &things, &scenes, &layout)
}

fn path_of(names: &[&str], name: &str) -> String {
    let n = names.iter().position(|candidate| *candidate == name).expect("a listed name");
    format!("/helpers/s{n}")
}

#[test]
fn turn_on_names_the_device_even_when_a_scene_has_the_same_name() {
    let names = ["Name", "Lamp"];
    let scenes = [("scene-name", "Name")];
    let out = read("At sunset, turn on Name", &names, &scenes);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert_eq!(out.routine.actions.len(), 1, "{:?}", out.routine.actions);
    let action = &out.routine.actions[0];
    assert_eq!(action.verb, ParsedVerb::TurnOn);
    assert_eq!(action.target_path.as_deref(), Some(path_of(&names, "Name").as_str()));

    for sentence in ["At sunset, activate Name", "At sunset, set the scene Name"] {
        let out = read(sentence, &names, &scenes);
        assert!(out.unresolved.is_empty(), "{sentence}: {:?}", out.unresolved);
        assert_eq!(out.routine.actions.len(), 1, "{sentence}");
        assert_eq!(out.routine.actions[0].verb, ParsedVerb::Scene, "{sentence}");
        assert_eq!(out.routine.actions[0].target_path.as_deref(), Some("scene-name"), "{sentence}");
    }

    // "set Name" could be either: the reader asks, with both as answers, and picks neither.
    let out = read("At sunset, set Name", &names, &scenes);
    assert!(out.routine.actions.is_empty(), "{:?}", out.routine.actions);
    let question = out.questions.first().expect("a question");
    assert!(question.text.contains("scene") && question.text.contains("device"), "{}", question.text);
    let verbs: Vec<ParsedVerb> = question
        .choices
        .iter()
        .filter_map(|choice| match &choice.fix {
            ParsedFix::Action(action) => Some(action.verb),
            _ => None,
        })
        .collect();
    assert!(verbs.contains(&ParsedVerb::Scene) && verbs.contains(&ParsedVerb::TurnOn), "{verbs:?}");

    // A scene no device shares a name with is still turned on by name.
    let out = read("At sunset, turn on Movie night", &names, &[("scene-movie", "Movie night")]);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert_eq!(out.routine.actions[0].verb, ParsedVerb::Scene);
}

#[test]
fn a_name_with_and_in_it_is_one_device_and_one_action() {
    let names = ["Bed and Breakfast", "Lamp"];
    for verb in ["turn on", "turn off"] {
        let out = read(&format!("At sunset, {verb} Bed and Breakfast"), &names, &[]);
        assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
        assert_eq!(out.routine.actions.len(), 1, "{verb}: {:?}", out.routine.actions);
        assert_eq!(
            out.routine.actions[0].target_path.as_deref(),
            Some(path_of(&names, "Bed and Breakfast").as_str())
        );
    }
    // "and" between two names still makes two actions.
    let out = read("At sunset, turn on Bed and Breakfast and Lamp", &names, &[]);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    let targets: Vec<_> = out.routine.actions.iter().filter_map(|a| a.target_path.clone()).collect();
    assert_eq!(targets, vec![path_of(&names, "Bed and Breakfast"), path_of(&names, "Lamp")]);
}

#[test]
fn names_that_are_words_the_reader_uses_or_have_no_letters_can_be_named() {
    let names = [
        "all",
        "at sunset",
        "on",
        "off",
        "No room",
        "help",
        "a;b$(id)`x`",
        "🔥",
        "!!!",
        "He said \"hi\"",
        "Sunday lamp",
        "Lamp",
    ];
    for name in names {
        let out = read(&format!("At sunset, turn on {name}"), &names, &[]);
        assert!(out.unresolved.is_empty(), "{name}: {:?}", out.unresolved);
        assert_eq!(out.routine.trigger, Some(ParsedTrigger::Sunset { offset_min: 0 }), "{name}");
        assert_eq!(out.routine.actions.len(), 1, "{name}: {:?}", out.routine.actions);
        assert_eq!(out.routine.actions[0].verb, ParsedVerb::TurnOn, "{name}");
        assert_eq!(
            out.routine.actions[0].target_path.as_deref(),
            Some(path_of(&names, name).as_str()),
            "{name}"
        );
    }
    // A quoted name is always a name.
    let out = read("At sunset, turn on \"all\"", &names, &[]);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert_eq!(out.routine.actions[0].target_path.as_deref(), Some(path_of(&names, "all").as_str()));
    // A name is matched whatever its case.
    let out = read("at sunset, turn on BED AND BREAKFAST", &["Bed and Breakfast"], &[]);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert_eq!(out.routine.actions.len(), 1);
}

#[test]
fn a_name_nobody_has_says_which_words_and_the_closest_names() {
    let names = ["Bed and Breakfast", "Porch light", "Lamp"];
    let out = read("At sunset, turn on Bedd and Brekfast", &names, &[]);
    assert!(out.routine.actions.is_empty(), "{:?}", out.routine.actions);
    let question = out.unresolved.first().expect("a question");
    assert!(question.contains("Bedd"), "{question}");
    assert!(question.contains("Bed and Breakfast"), "{question}");
}

#[test]
fn the_same_name_in_two_unicode_forms_is_one_name() {
    let composed = "Caf\u{e9}";
    let decomposed = "Cafe\u{301}";
    let names = [composed];
    let out = read(&format!("At sunset, turn on {decomposed}"), &names, &[]);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert_eq!(out.routine.actions.len(), 1);
    // Without the accent it is found only while one device could be meant.
    let out = read("At sunset, turn on Cafe", &names, &[]);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    let out = read("At sunset, turn on Cafe", &[composed, "Caf\u{e8}"], &[]);
    assert!(out.routine.actions.is_empty(), "{:?}", out.routine.actions);
    assert!(out.unresolved.first().is_some_and(|q| q.contains(composed) && q.contains("Caf\u{e8}")), "{:?}", out.unresolved);
}
