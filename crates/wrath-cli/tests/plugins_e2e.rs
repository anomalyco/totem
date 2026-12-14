//! `wrath plugins` end to end: the real binary on the nine example plugins and on broken
//! copies of them. Offline: no hub, no network.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const EXAMPLES: [&str; 10] = [
    "wiz",
    "shelly",
    "govee-cloud",
    "kasa",
    "nuki",
    "yeelight",
    "somfy-tahoma",
    "ecobee",
    "came-connect",
    "ring",
];

fn example(id: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins")
        .join(id)
}

fn wrath(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wrath"))
        .args(args)
        .env_remove("WRATH_CONFIG")
        .output()
        .expect("spawn wrath")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A copy of an example plugin, with `edit` applied to one of its files.
fn copy(id: &str, into: &Path, edit: Option<(&str, &str, &str)>) -> PathBuf {
    let dir = into.join(id);
    fs::create_dir_all(dir.join("tests")).unwrap();
    for file in ["plugin.toml", "codec.js", "tests/replies.toml"] {
        fs::copy(example(id).join(file), dir.join(file)).unwrap();
    }
    if let Some((file, from, to)) = edit {
        let path = dir.join(file);
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains(from), "{file} of {id} has {from:?}");
        fs::write(&path, body.replacen(from, to, 1)).unwrap();
    }
    dir
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn every_example_passes_test_with_its_capabilities_lint_and_replay() {
    for id in EXAMPLES {
        let dir = example(id);
        let output = wrath(&["plugins", "test", s(&dir)]);
        let printed = text(&output);
        assert!(output.status.success(), "{id}: {printed}");
        assert!(
            printed.contains("Capabilities, derived from plugin.toml:"),
            "{id}: {printed}"
        );
        assert!(
            printed.contains("Lint: the codec fits its profiles."),
            "{id}: {printed}"
        );
        assert!(
            printed.contains(
                "Replayed tests/replies.toml with a test clock at 1700000000000 and seed 42:"
            ),
            "{id}: {printed}"
        );
        assert!(
            printed.contains("Each device is read every"),
            "{id}: {printed}"
        );
        if id == "yeelight" {
            assert!(
                printed.contains("TCP port 55443"),
                "yeelight should report TCP port 55443: {printed}"
            );
        }

        let output = wrath(&["--json", "plugins", "test", s(&dir)]);
        assert!(output.status.success(), "{id}: {}", text(&output));
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["id"], Value::from(id));
        assert!(document["lint"].as_array().unwrap().is_empty());
        assert!(document["replay"]["failures"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(
            document["replay"]["passed"].as_u64().unwrap() >= 5,
            "{id}: {document}"
        );
        assert!(!document["capabilities"].as_array().unwrap().is_empty());
        if id == "yeelight" {
            let reaches = document["reaches"].as_str().unwrap_or_default();
            assert!(
                reaches.contains("TCP port 55443"),
                "yeelight json reaches should report TCP port 55443: {document}"
            );
        }
    }
}

#[test]
fn the_same_files_replay_to_the_same_output_every_time() {
    let first = wrath(&["--json", "plugins", "test", s(&example("govee-cloud"))]);
    let second = wrath(&["--json", "plugins", "test", s(&example("govee-cloud"))]);
    assert_eq!(first.stdout, second.stdout);
}

#[test]
fn a_failing_fixture_names_the_case_and_the_difference() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "wiz",
        tmp.path(),
        Some((
            "tests/replies.toml",
            "\"dimming\":10}}'",
            "\"dimming\":11}}'",
        )),
    );
    let output = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&output);
    assert_eq!(output.status.code(), Some(1), "{printed}");
    assert!(printed.contains("[[command]] 2 (color brightness@1): sent '{\"method\":\"setPilot\",\"params\":{\"state\":true,\"dimming\":10}}', expected"), "{printed}");
}

#[test]
fn a_profile_identify_invents_fails_test() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "wiz",
        tmp.path(),
        Some(("codec.js", "return \"plug\";", "return \"socket\";")),
    );
    let output = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&output);
    assert_eq!(output.status.code(), Some(1), "{printed}");
    assert!(
        printed.contains(
            "identify gave profile 'socket', which plugin.toml does not declare in [profiles]"
        ),
        "{printed}"
    );
}

#[test]
fn a_missing_encode_arm_fails_test() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "shelly",
        tmp.path(),
        Some((
            "codec.js",
            "if (cmd.trait === \"switch\")",
            "if (cmd.trait === \"swtich\")",
        )),
    );
    let output = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&output);
    assert_eq!(output.status.code(), Some(1), "{printed}");
    assert!(
        printed.contains("profile 'relay' takes switch@1, but encodeCommand gives null for it"),
        "{printed}"
    );
}

#[test]
fn install_refuses_what_the_hub_would_refuse_in_the_same_words() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let cases: Vec<(PathBuf, &str)> = vec![
        (
            copy(
                "nuki",
                &tmp.path().join("a"),
                Some((
                    "plugin.toml",
                    "id = \"nuki\"",
                    "id = \"nuki\"\nversion = \"1.0.0\"",
                )),
            ),
            "plugin.toml: remove version from plugin.toml",
        ),
        (
            copy(
                "nuki",
                &tmp.path().join("b"),
                Some(("plugin.toml", "cleartext = true\n", "")),
            ),
            "crosses the LAN unencrypted",
        ),
        (
            copy(
                "kasa",
                &tmp.path().join("c"),
                Some((
                    "codec.js",
                    "function probe() { return encrypt(SYSINFO); }",
                    "",
                )),
            ),
            "Give [discovery] probe in plugin.toml, or function probe() in codec.js",
        ),
        (
            copy(
                "wiz",
                &tmp.path().join("d"),
                Some((
                    "codec.js",
                    "function identify(reply) {",
                    "function identify(reply) { return [;",
                )),
            ),
            "codec.js does not compile at line 16",
        ),
        (
            copy(
                "wiz",
                &tmp.path().join("e"),
                Some(("plugin.toml", "id = \"wiz\"", "id = \"discovery\"")),
            ),
            "'discovery' is a part of the hub",
        ),
    ];
    for (dir, words) in cases {
        let tested = wrath(&["plugins", "test", s(&dir)]);
        let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
        assert_eq!(installed.status.code(), Some(1), "{}", text(&installed));
        assert!(
            text(&installed).contains(words),
            "{words:?} in {}",
            text(&installed)
        );
        if words != "'discovery' is a part of the hub" {
            assert!(
                text(&tested).contains(words),
                "test says it too: {}",
                text(&tested)
            );
        }
    }
    #[cfg(unix)]
    {
        let dir = copy("wiz", &tmp.path().join("f"), None);
        fs::remove_file(dir.join("codec.js")).unwrap();
        std::os::unix::fs::symlink(example("wiz").join("codec.js"), dir.join("codec.js")).unwrap();
        let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
        assert!(
            text(&installed).contains("codec.js is a symbolic link"),
            "{}",
            text(&installed)
        );
        assert_eq!(installed.status.code(), Some(1));

        // A symlinked intermediate directory (`tests -> /outside/dir`) is refused by both test and install.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::copy(
            example("wiz").join("tests/replies.toml"),
            outside.join("replies.toml"),
        )
        .unwrap();
        let dir = copy("wiz", &tmp.path().join("g"), None);
        fs::remove_dir_all(dir.join("tests")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("tests")).unwrap();
        let tested = wrath(&["plugins", "test", s(&dir)]);
        assert_eq!(tested.status.code(), Some(1), "{}", text(&tested));
        assert!(
            text(&tested).contains("tests/replies.toml is a symbolic link"),
            "{}",
            text(&tested)
        );
        let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
        assert_eq!(installed.status.code(), Some(1), "{}", text(&installed));
        assert!(
            text(&installed).contains("tests/replies.toml is a symbolic link"),
            "{}",
            text(&installed)
        );
    }
    assert!(
        !data.join("plugins/nuki").exists() && !data.join("plugins/wiz").exists(),
        "nothing was installed"
    );
}

#[test]
fn install_list_and_remove_a_plugin_and_ask_before_it_reaches_more() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let output = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("Installed Nuki (nuki)"));
    for file in ["plugin.toml", "codec.js", "tests/replies.toml"] {
        assert_eq!(
            fs::read(data.join("plugins/nuki").join(file)).unwrap(),
            fs::read(example("nuki").join(file)).unwrap()
        );
    }
    let leftovers: Vec<String> = fs::read_dir(data.join("plugins"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(
        leftovers,
        vec!["nuki".to_string()],
        "nothing half-made is left beside it"
    );

    let listed = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    let document: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(document["plugins"][0]["id"], Value::from("nuki"));
    assert_eq!(document["plugins"][0]["problem"], Value::Null);

    // An update that narrows what it reaches goes in; one that widens it waits for --yes.
    let narrow = copy(
        "nuki",
        &tmp.path().join("narrow"),
        Some((
            "plugin.toml",
            "port = 8080\n",
            "port = 8080\ncidrs = [\"192.168.1.0/24\"]\n",
        )),
    );
    let output = wrath(&["plugins", "install", s(&narrow), "--data-dir", s(&data)]);
    assert!(output.status.success(), "{}", text(&output));
    let output = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", text(&output));
    assert!(text(&output).contains("Run it again with --yes"));
    assert!(
        fs::read_to_string(data.join("plugins/nuki/plugin.toml"))
            .unwrap()
            .contains("192.168.1.0/24"),
        "unchanged without --yes"
    );
    let output = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
        "--yes",
    ]);
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("Updated Nuki (nuki)"));

    // Still added on the hub: removed from the app first.
    fs::create_dir_all(data.join("plugin-settings")).unwrap();
    fs::write(data.join("plugin-settings/nuki.json"), "{\"enabled\":true}").unwrap();
    let output = wrath(&["plugins", "remove", "nuki", "--data-dir", s(&data)]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("wrath integrations remove nuki"));
    fs::remove_file(data.join("plugin-settings/nuki.json")).unwrap();
    let output = wrath(&["plugins", "remove", "nuki", "--data-dir", s(&data)]);
    assert!(output.status.success(), "{}", text(&output));
    assert!(!data.join("plugins/nuki").exists());
    let output = wrath(&["plugins", "remove", "../etc", "--data-dir", s(&data)]);
    assert_eq!(output.status.code(), Some(2), "a path is never an id");
    let output = wrath(&["plugins", "remove", "nuki", "--data-dir", s(&data)]);
    assert_eq!(output.status.code(), Some(5));
}

#[test]
fn test_and_list_refuse_reserved_and_builtin_hub_ids_matching_install() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(data.join("plugins")).unwrap();

    for (bad_id, expected_phrase) in [
        ("system", "'system' is a name the hub keeps for itself"),
        ("discovery", "'discovery' is a part of the hub"),
    ] {
        let replacement = format!("id = \"{bad_id}\"");
        let staged = copy(
            "kasa",
            &tmp.path().join(format!("stage-{bad_id}")),
            Some(("plugin.toml", "id = \"kasa\"", &replacement)),
        );
        let dir = data.join("plugins").join(bad_id);
        fs::rename(&staged, &dir).unwrap();
        let out = wrath(&["plugins", "test", s(&dir)]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "wrath plugins test must refuse {bad_id}: {}",
            text(&out)
        );
        assert!(
            text(&out).contains(expected_phrase),
            "test output for {bad_id}: {}",
            text(&out)
        );
    }

    let listed = wrath(&["plugins", "list", "--data-dir", s(&data)]);
    assert!(listed.status.success(), "{}", text(&listed));
    let words = text(&listed);
    assert!(
        words.contains("system  not loaded: 'system' is a name the hub keeps for itself"),
        "{words}"
    );
    assert!(
        words.contains("discovery  not loaded: 'discovery' is a part of the hub"),
        "{words}"
    );

    let listed_json = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    assert!(listed_json.status.success(), "{}", text(&listed_json));
    let doc: Value = serde_json::from_slice(&listed_json.stdout).unwrap();
    let plugins = doc["plugins"].as_array().unwrap();
    assert_eq!(plugins.len(), 2, "{doc}");
    for row in plugins {
        assert!(
            row["problem"].as_str().is_some_and(|p| !p.is_empty()),
            "problem must be reported in --json list: {row}"
        );
    }
}

#[test]
fn question_mark_in_plugin_error_never_gets_a_trailing_dot() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "wiz",
        &tmp.path().join("colour"),
        Some(("plugin.toml", "\"color\"", "\"colour\"")),
    );
    let out = wrath(&["plugins", "test", s(&dir)]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("did you mean 'color'?"), "{err}");
    assert!(!err.contains("?."), "must not double punctuation: {err}");
}

#[test]
fn tcp_plugin_test_reports_tcp_port_not_http() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tcp-strip");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.toml"),
        r#"
id = "tcp-strip"
name = "TCP Strip"
category = "lights"
summary = "Newline JSON-over-TCP strip"

[tcp]
port = 18919
framing = "newline"

[discovery]
probe = '{"id":0,"method":"identify"}'
targets = "strips"

[poll]
every_secs = 30

[profiles]
bulb = ["switch"]
"#,
    )
    .unwrap();
    fs::write(
        dir.join("codec.js"),
        r#"
function identify(reply) {
  const m = reply.json();
  return [{ id: m.id, profile: "bulb", name: m.name }];
}
function poll(dev) {
  return { id: 1, method: "get_state" };
}
function decodeState(dev, reply) {
  const m = reply.json();
  return { switch: { on: !!m.on } };
}
function encodeCommand(dev, cmd) {
  if (cmd.trait === "switch") {
    return { id: 2, method: "set_power", params: { on: !!cmd.payload.on } };
  }
  return null;
}
"#,
    )
    .unwrap();

    let out = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    assert!(
        printed.contains("Reaches TCP port 18919 on your own network"),
        "expected TCP port wording, got: {printed}"
    );
    assert!(
        !printed.contains("HTTP port"),
        "must not describe a [tcp] plugin as HTTP port: {printed}"
    );

    let out_json = wrath(&["--json", "plugins", "test", s(&dir)]);
    assert!(out_json.status.success(), "{}", text(&out_json));
    let doc: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let reaches = doc["reaches"].as_str().unwrap_or_default();
    assert!(reaches.contains("TCP port 18919"), "{doc}");
    assert!(!reaches.contains("HTTP port"), "{doc}");
}

#[test]
fn list_reports_added_plugin_whose_folder_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");

    // Install nuki normally, and leave saved settings for wiz whose plugins/wiz folder is missing.
    let installed = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert!(installed.status.success(), "{}", text(&installed));
    fs::create_dir_all(data.join("plugin-settings")).unwrap();
    fs::write(
        data.join("plugin-settings/wiz.json"),
        r#"{"enabled":true,"values":{},"secrets":[]}"#,
    )
    .unwrap();

    let listed = wrath(&["plugins", "list", "--data-dir", s(&data)]);
    assert!(listed.status.success(), "{}", text(&listed));
    let words = text(&listed);
    assert!(
        words.contains("wiz  not loaded: Added, but its plugin folder is missing: install wiz again."),
        "expected missing-folder problem line for wiz, got: {words}"
    );
    assert!(words.contains("nuki  Nuki"), "{words}");

    let listed_json = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    assert!(listed_json.status.success(), "{}", text(&listed_json));
    let doc: Value = serde_json::from_slice(&listed_json.stdout).unwrap();
    let plugins = doc["plugins"].as_array().unwrap();
    let wiz = plugins
        .iter()
        .find(|row| row["id"] == "wiz")
        .expect("wiz row present in --json list");
    assert_eq!(wiz["added"], Value::from(true), "{wiz}");
    assert_eq!(
        wiz["problem"],
        Value::from("added, but its plugin folder is missing: install wiz again"),
        "{wiz}"
    );

    // Also works when the plugins/ directory itself is absent and only plugin-settings/wiz.json exists.
    let data2 = tmp.path().join("data-only-settings");
    fs::create_dir_all(data2.join("plugin-settings")).unwrap();
    fs::write(
        data2.join("plugin-settings/wiz.json"),
        r#"{"enabled":true,"values":{},"secrets":[]}"#,
    )
    .unwrap();
    let listed2 = wrath(&["plugins", "list", "--data-dir", s(&data2)]);
    assert!(listed2.status.success(), "{}", text(&listed2));
    let words2 = text(&listed2);
    assert!(
        words2.contains("wiz  not loaded: Added, but its plugin folder is missing: install wiz again."),
        "expected missing-folder line even without plugins/ dir, got: {words2}"
    );
}

