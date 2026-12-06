//! Files a person edits by hand: the hub never loses what they wrote, and the files on disk
//! are the truth at start.

use super::*;
use crate::model::{FlowEmit, FlowTrigger};
use serde_json::json;

fn actor() -> Actor {
    Actor::new("/users/root", "human", Some("test change".to_string()))
}

fn flow(id: &str, description: &str) -> FlowConfig {
    let mut flow = FlowConfig::new(
        id,
        FlowTrigger {
            path_glob: "/things/porch/**".to_string(),
            schema: "reading@1".to_string(),
        },
        vec![FlowEmit {
            target_path: "/things/porch/light".to_string(),
            schema: "command.set@1".to_string(),
            deadline_ms: Some(2_000),
            payload: Some(json!({ "on": true })),
        }],
    );
    flow.description = Some(description.to_string());
    flow
}

fn flow_text(id: &str, description: &str) -> String {
    toml::to_string(&flow(id, description)).expect("flow toml")
}

/// The kept copies of `file` beside it, as (name, bytes).
fn kept_beside(root: &Path, file: &str) -> Vec<(String, Vec<u8>)> {
    let path = root.join(file);
    let dir = path.parent().expect("parent");
    let name = path.file_name().and_then(|name| name.to_str()).expect("name");
    let mut found: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
        .expect("dir")
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let entry_name = entry.file_name().to_string_lossy().into_owned();
            entry_name
                .starts_with(&format!("{name}.kept-"))
                .then(|| (entry_name, fs::read(entry.path()).unwrap_or_default()))
        })
        .collect();
    found.sort();
    found
}

fn open(root: &Path) -> ConfigStore {
    ConfigStore::open(root).expect("open store")
}

#[test]
fn writing_over_a_hand_edited_home_keeps_the_persons_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::SetHome(HomeConfig::new("Hub Home")), &actor())
        .expect("first");
    fs::write(root.join(HOME_FILE), b"name = \"Hand Edited Home\"\n").expect("hand edit");

    store
        .apply(ConfigChange::SetHome(HomeConfig::new("CLI Home")), &actor())
        .expect("second");

    let home = fs::read_to_string(root.join(HOME_FILE)).expect("home");
    assert!(home.contains("CLI Home"), "{home}");
    let kept = kept_beside(&root, HOME_FILE);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0].1, b"name = \"Hand Edited Home\"\n");
}

#[test]
fn writing_over_a_broken_home_keeps_it() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    let broken = b"name = \"BROKEN HOME TWO\"\nnot_a_setting = 1\n";
    fs::write(root.join(HOME_FILE), broken).expect("broken");

    store
        .apply(ConfigChange::SetHome(HomeConfig::new("After Broken")), &actor())
        .expect("set");

    let kept = kept_beside(&root, HOME_FILE);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0].1, broken);
}

#[test]
fn upserting_over_a_hand_edited_routine_keeps_the_persons_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::UpsertFlow(flow("evening", "Hub flow")), &actor())
        .expect("first");
    let hand = flow_text("evening", "HAND EDIT FLOW");
    fs::write(root.join("flows/evening.toml"), &hand).expect("hand edit");

    store
        .apply(ConfigChange::UpsertFlow(flow("evening", "API FLOW")), &actor())
        .expect("second");

    let kept = kept_beside(&root, "flows/evening.toml");
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0].1, hand.as_bytes());
    // A kept copy is never read as a routine.
    assert_eq!(store.list_flows().expect("flows").len(), 1);
}

#[test]
fn removing_a_hand_edited_routine_keeps_the_persons_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::UpsertFlow(flow("evening", "Hub flow")), &actor())
        .expect("first");
    let hand = flow_text("evening", "Changed by hand");
    fs::write(root.join("flows/evening.toml"), &hand).expect("hand edit");

    store
        .apply(
            ConfigChange::RemoveFlow {
                id: "evening".to_string(),
            },
            &actor(),
        )
        .expect("remove");

    assert!(!root.join("flows/evening.toml").exists());
    let kept = kept_beside(&root, "flows/evening.toml");
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0].1, hand.as_bytes());
}

#[test]
fn writing_over_a_file_the_hub_wrote_keeps_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
        .expect("one");
    let applied = store
        .apply(ConfigChange::SetHome(HomeConfig::new("Two")), &actor())
        .expect("two");
    assert!(applied.kept.is_empty());
    assert!(kept_beside(&root, HOME_FILE).is_empty());
}

#[test]
fn the_answer_names_the_kept_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
        .expect("one");
    fs::write(root.join(HOME_FILE), b"name = \"Mine\"\n").expect("hand edit");
    let applied = store
        .apply(ConfigChange::SetHome(HomeConfig::new("Two")), &actor())
        .expect("two");
    assert_eq!(applied.kept.len(), 1);
    assert!(applied.kept[0].starts_with("home.toml.kept-"), "{:?}", applied.kept);
    assert_eq!(store.check_live().expect("check").kept, applied.kept);
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_is_kept_before_it_is_written_over() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
        .expect("one");
    fs::write(root.join(HOME_FILE), b"name = \"SENTINEL HOME\"\n").expect("hand edit");
    fs::set_permissions(root.join(HOME_FILE), fs::Permissions::from_mode(0o000)).expect("chmod");
    if fs::read(root.join(HOME_FILE)).is_ok() {
        // Running with the power to read anything: nothing to prove here.
        return;
    }

    store
        .apply(ConfigChange::SetHome(HomeConfig::new("Two")), &actor())
        .expect("two");

    let kept: Vec<PathBuf> = crate::kept::kept_copies(&root);
    assert_eq!(kept.len(), 1, "{kept:?}");
    fs::set_permissions(&kept[0], fs::Permissions::from_mode(0o600)).expect("chmod back");
    assert_eq!(fs::read(&kept[0]).expect("kept"), b"name = \"SENTINEL HOME\"\n");
}

#[test]
fn a_folder_named_rooms_toml_does_not_stop_a_change_to_home() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    fs::create_dir(root.join(ROOMS_FILE)).expect("folder");

    store
        .apply(ConfigChange::SetHome(HomeConfig::new("Still works")), &actor())
        .expect("a neighbour's change still applies");
    assert!(root.join(ROOMS_FILE).is_dir(), "the folder is left as it is");
    assert!(store.load_rooms().is_err(), "rooms read as not loaded");
}

#[test]
fn a_valid_edit_made_while_stopped_is_used_at_start() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::SetHome(HomeConfig::new("Hand Home")), &actor())
        .expect("set");
    drop(store);
    let edit = b"name = \"Edited While Stopped\"\n";
    fs::write(root.join(HOME_FILE), edit).expect("hand edit");

    let store = open(&root);

    assert_eq!(fs::read(root.join(HOME_FILE)).expect("home"), edit);
    assert_eq!(
        store.load_home().expect("home").map(|home| home.name),
        Some("Edited While Stopped".to_string())
    );
    drop(store);
    // A second start keeps it too, and the history agrees with the file.
    let store = open(&root);
    assert_eq!(fs::read(root.join(HOME_FILE)).expect("home"), edit);
    let head = store.head_revision().expect("head");
    assert_eq!(
        store.read_snapshot(head).expect("head").home.as_deref(),
        Some(&edit[..])
    );
}

#[test]
fn a_routine_file_added_while_stopped_is_kept_at_start() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::UpsertFlow(flow("evening", "Hub flow")), &actor())
        .expect("first");
    drop(store);
    fs::write(root.join("flows/hand-added.toml"), flow_text("hand-added", "By hand"))
        .expect("added");

    let store = open(&root);

    assert!(root.join("flows/hand-added.toml").exists());
    let ids: Vec<String> = store
        .list_flows()
        .expect("flows")
        .into_iter()
        .map(|flow| flow.id)
        .collect();
    assert_eq!(ids, vec!["evening".to_string(), "hand-added".to_string()]);
}

#[test]
fn a_broken_file_found_at_start_is_left_as_written() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    store
        .apply(ConfigChange::SetHome(HomeConfig::new("Good")), &actor())
        .expect("set");
    store
        .apply(ConfigChange::UpsertFlow(flow("evening", "Hub flow")), &actor())
        .expect("flow");
    drop(store);
    let broken = b"name = \"Typo\"\nnaem = \"x\"\n";
    fs::write(root.join(HOME_FILE), broken).expect("broken");
    fs::write(root.join("flows/evening.toml"), b"id = \"evening\"\n").expect("broken flow");

    let store = open(&root);

    assert_eq!(fs::read(root.join(HOME_FILE)).expect("home"), broken);
    assert_eq!(
        fs::read(root.join("flows/evening.toml")).expect("flow"),
        b"id = \"evening\"\n"
    );
    let problems = store.check_live().expect("check").problems;
    let files: Vec<&str> = problems.iter().map(|p| p.file.as_str()).collect();
    assert_eq!(files, vec!["flows/evening.toml", "home.toml"], "{problems:?}");
}

#[test]
fn check_names_the_file_the_line_and_the_problem() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    drop(open(&root));
    fs::write(root.join(HOME_FILE), b"name = \"Home\"\n\nbind_addrr = 1\n").expect("typo");
    fs::write(root.join("flows/late.toml"), {
        let mut text = flow_text("late", "Late");
        text = text.replace("deadline_ms = 2000", "deadline_ms = 9999999");
        text
    })
    .expect("late");
    fs::create_dir(root.join(ROOMS_FILE)).expect("folder");

    let found = ConfigStore::check(&root).expect("check");

    assert_eq!(found.problems.len(), 3, "{:?}", found.problems);
    let home = &found.problems[1];
    assert_eq!(home.file, "home.toml");
    assert_eq!(home.line, Some(3));
    assert!(home.problem.contains("bind_addrr"), "{}", home.problem);
    let late = &found.problems[0];
    assert_eq!(late.file, "flows/late.toml");
    assert!(late.problem.contains("deadline_ms"), "{}", late.problem);
    let rooms = &found.problems[2];
    assert_eq!(rooms.file, "rooms.toml");
    assert!(rooms.problem.contains("folder"), "{}", rooms.problem);
    // Checking writes nothing.
    assert!(root.join(ROOMS_FILE).is_dir());
}

#[test]
fn a_file_from_a_newer_hub_is_refused_and_never_rewritten_silently() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().join("config");
    let store = open(&root);
    let future = b"version = 2\nname = \"From the future\"\nfloors = 3\n";
    fs::write(root.join(HOME_FILE), future).expect("future");

    let problems = store.check_live().expect("check").problems;
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].line, Some(1));
    assert!(problems[0].problem.contains("newer"), "{}", problems[0].problem);
    assert!(store.load_home().is_err());

    store
        .apply(ConfigChange::SetHome(HomeConfig::new("Older shape")), &actor())
        .expect("set");
    let kept = kept_beside(&root, HOME_FILE);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].1, future);
}
