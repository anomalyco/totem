//! End-to-end tests for `totem adapter new`.
//!
//! Every test spawns the real binary with `env!("CARGO_BIN_EXE_totem")` against fixtures in a
//! `tempfile::TempDir`. No server, no network, no ambient state.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use totem_core::AdapterManifest;
use totem_registry::AdapterPackageManifest;
use uuid::{Uuid, Variant};

/// Absolute path of the repository root (`crates/totem-cli` -> repo).
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/totem-cli lives two levels below the repository root")
        .to_path_buf()
}

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

fn guest_sdk_dir() -> PathBuf {
    repo_root().join("crates/totem-wasm-guest-sdk")
}

fn adapter_sdk_dir() -> PathBuf {
    repo_root().join("crates/totem-adapter-sdk")
}

/// Runs `totem adapter new` with both SDK crates named explicitly.
fn try_run_new(out_dir: &Path, name: &str, kind: &str, extra: &[&str]) -> std::io::Result<Output> {
    let mut command = Command::new(totem_bin());
    command
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg(name)
        .arg("--kind")
        .arg(kind)
        .arg("--out")
        .arg(out_dir)
        .arg("--sdk-path")
        .arg(guest_sdk_dir())
        .arg("--adapter-sdk-path")
        .arg(adapter_sdk_dir());
    for arg in extra {
        command.arg(arg);
    }
    command.output()
}

fn run_new(out_dir: &Path, name: &str, kind: &str, extra: &[&str]) -> Output {
    try_run_new(out_dir, name, kind, extra).expect("spawn totem")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Every file below `root`, as `/`-separated relative paths, sorted.
fn collect_files(root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).expect("read scaffold directory");
        for entry in entries {
            let entry = entry.expect("directory entry");
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("entry metadata");
            if meta.is_dir() {
                stack.push(path);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .expect("path is under the scaffold root")
                    .to_string_lossy()
                    .replace('\\', "/");
                found.insert(relative);
            }
        }
    }
    found.into_iter().collect()
}

fn expected_files(kind: &str) -> Vec<String> {
    let mut files = vec![
        ".gitignore".to_string(),
        ".totem-adapter-scaffold".to_string(),
        "Cargo.toml".to_string(),
        "README.md".to_string(),
        "manifest.json".to_string(),
        "package.json".to_string(),
        "src/guest.rs".to_string(),
        "src/lib.rs".to_string(),
        "tests/pure.rs".to_string(),
    ];
    if kind == "reducer" {
        files.push("tests/bus.rs".to_string());
    }
    files.sort();
    files
}

/// A fresh `<temp>/out` directory.
fn out_dir_in(temp: &tempfile::TempDir) -> PathBuf {
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create out dir");
    out
}

fn manifest_of(project: &Path) -> AdapterManifest {
    let text = fs::read_to_string(project.join("manifest.json")).expect("manifest.json");
    serde_json::from_str(&text).expect("manifest parses")
}

#[test]
fn each_kind_creates_exactly_the_expected_file_set() {
    for kind in ["reducer", "poll", "stream"] {
        let temp = tempfile::tempdir().expect("temp dir");
        let out = out_dir_in(&temp);

        let output = run_new(&out, "demo", kind, &[]);
        assert!(
            output.status.success(),
            "{kind} scaffold failed: {}",
            stderr_of(&output)
        );

        let project = out.join("demo");
        assert_eq!(
            collect_files(&project),
            expected_files(kind),
            "unexpected file set for kind {kind}"
        );

        let marker = fs::read_to_string(project.join(".totem-adapter-scaffold")).expect("marker");
        assert_eq!(marker, format!("totem adapter new v1 {kind}\n"));

        let gitignore = fs::read_to_string(project.join(".gitignore")).expect("gitignore");
        assert_eq!(gitignore, "/target\n/keys\n");
    }
}

#[test]
fn json_output_reports_name_kind_path_files_sdks_notes_and_next_steps() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let output = run_new(&out, "demo", "reducer", &["--json"]);
    assert!(output.status.success(), "{}", stderr_of(&output));

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout is pure JSON");
    assert_eq!(report["name"], "demo");
    assert_eq!(report["kind"], "reducer");
    assert!(report["path"].as_str().is_some_and(|p| p.ends_with("demo")));

    // Both resolved SDK paths are reported.
    assert_eq!(
        report["guest_sdk"].as_str().expect("guest_sdk string"),
        guest_sdk_dir().display().to_string()
    );
    assert_eq!(
        report["adapter_sdk"].as_str().expect("adapter_sdk string"),
        adapter_sdk_dir().display().to_string()
    );

    let files: Vec<String> = report["files"]
        .as_array()
        .expect("files array")
        .iter()
        .map(|value| value.as_str().expect("file path string").to_string())
        .collect();
    let mut sorted = files.clone();
    sorted.sort();
    assert_eq!(sorted, expected_files("reducer"));

    let next_steps = report["next_steps"].as_array().expect("next_steps array");
    assert!(
        (4..=6).contains(&next_steps.len()),
        "expected 4-6 next steps, got {}",
        next_steps.len()
    );
}

#[test]
fn the_human_report_names_both_resolved_sdk_paths() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let output = run_new(&out, "demo", "reducer", &[]);
    assert!(output.status.success(), "{}", stderr_of(&output));

    let stdout = stdout_of(&output);
    assert!(
        stdout.contains(&format!("guest sdk: {}", guest_sdk_dir().display())),
        "the report must name the guest SDK: {stdout}"
    );
    assert!(
        stdout.contains(&format!("adapter sdk: {}", adapter_sdk_dir().display())),
        "the report must name the adapter SDK: {stdout}"
    );

    // The poll and stream scaffolds need no adapter SDK dev-dependency.
    let poll = run_new(&out, "poll-demo", "poll", &[]);
    assert!(poll.status.success(), "{}", stderr_of(&poll));
    let poll_stdout = stdout_of(&poll);
    assert!(
        poll_stdout.contains("adapter sdk: not required for the poll kind"),
        "the report must say the adapter SDK is unused: {poll_stdout}"
    );
}

#[test]
fn every_rejected_name_fails_and_creates_nothing() {
    let long_name = "a".repeat(65);
    let rejected: Vec<String> = vec![
        String::new(),
        ".".to_string(),
        "..".to_string(),
        "../evil".to_string(),
        "/abs/evil".to_string(),
        "a/b".to_string(),
        "a\\b".to_string(),
        "A".to_string(),
        "aBc".to_string(),
        "foo bar".to_string(),
        "foo.bar".to_string(),
        "1abc".to_string(),
        "trailing\n".to_string(),
        long_name,
        "bad\u{0}name".to_string(),
        "caf\u{e9}".to_string(),
        "src".to_string(),
        "tests".to_string(),
        "target".to_string(),
        "con".to_string(),
        "lpt9".to_string(),
    ];

    for name in rejected {
        let temp = tempfile::tempdir().expect("temp dir");
        let out = out_dir_in(&temp);

        let output = try_run_new(&out, &name, "reducer", &[]);
        if name.contains('\u{0}') {
            // A NUL byte in an argument is refused by the OS before the process starts.
            assert!(
                output.is_err(),
                "name {name:?} with a NUL byte must not spawn at all"
            );
        } else {
            let result = output.expect("spawn totem");
            assert_eq!(
                result.status.code(),
                Some(1),
                "name {name:?} must be rejected, stdout: {}",
                stdout_of(&result)
            );
            let stderr = stderr_of(&result);
            assert!(
                stderr.contains(name.as_str()) || stderr.contains(&format!("{name:?}")),
                "the refusal for {name:?} must name the adapter: {stderr}"
            );
        }

        assert!(
            collect_files(&out).is_empty(),
            "name {name:?} must not create anything inside the output directory"
        );
        let siblings: Vec<String> = fs::read_dir(temp.path())
            .expect("read temp dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(
            siblings,
            vec!["out".to_string()],
            "name {name:?} must not create anything outside the output directory"
        );
    }
}

#[test]
fn a_name_of_the_maximum_length_is_accepted() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);
    let name = "a".repeat(64);

    let output = run_new(&out, &name, "reducer", &[]);
    assert!(
        output.status.success(),
        "a 64-byte name must be accepted: {}",
        stderr_of(&output)
    );
    assert_eq!(collect_files(&out.join(&name)), expected_files("reducer"));
}

#[test]
fn an_existing_directory_is_refused_without_force() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    let before = collect_files(&project);

    let second = run_new(&out, "demo", "reducer", &[]);
    assert_eq!(
        second.status.code(),
        Some(1),
        "an existing project must be refused"
    );
    assert!(
        stderr_of(&second).contains("--force"),
        "the refusal must name --force: {}",
        stderr_of(&second)
    );
    assert_eq!(collect_files(&project), before);
}

#[test]
fn force_replaces_a_pristine_scaffold_with_build_output() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    // `target/` and `Cargo.lock` are produced by building the scaffold, so they are the only
    // entries besides the generated ones a project may carry.
    let project = out.join("demo");
    fs::create_dir_all(project.join("target/wasm32-wasip2")).expect("create target dir");
    fs::write(project.join("target/wasm32-wasip2/stale.wasm"), "stale").expect("write artifact");
    fs::write(project.join("Cargo.lock"), "# lock\n").expect("write lock file");

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert!(
        forced.status.success(),
        "a pristine scaffold must be replaceable: {}",
        stderr_of(&forced)
    );
    assert_eq!(collect_files(&project), expected_files("reducer"));
}

#[test]
fn force_refuses_an_extra_file_under_src_and_it_survives() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    // An operator's own module sits behind an allowed top-level name, so a top-level allowlist
    // alone would delete it without ever looking at it.
    let project = out.join("demo");
    fs::write(project.join("src/extra.rs"), "// mine\n").expect("write extra source");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "an extra file under src/ must block replacement"
    );
    let stderr = stderr_of(&forced);
    assert!(
        stderr.contains("src/extra.rs"),
        "the refusal must name the offending path: {stderr}"
    );
    assert_eq!(
        collect_files(&project),
        before,
        "the project must survive a refused --force untouched"
    );
    assert_eq!(
        fs::read_to_string(project.join("src/extra.rs")).expect("the extra source survives"),
        "// mine\n"
    );
    assert!(project.join("src/lib.rs").is_file());
}

#[test]
fn force_refuses_an_extra_file_under_tests_and_it_survives() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    fs::write(project.join("tests/mine.rs"), "// mine\n").expect("write extra test");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "an extra file under tests/ must block replacement"
    );
    let stderr = stderr_of(&forced);
    assert!(
        stderr.contains("tests/mine.rs"),
        "the refusal must name the offending path: {stderr}"
    );
    assert_eq!(collect_files(&project), before);
    assert_eq!(
        fs::read_to_string(project.join("tests/mine.rs")).expect("the extra test survives"),
        "// mine\n"
    );
}

#[test]
fn force_refuses_a_directory_nested_under_src() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    // A whole subtree the scaffold never writes is refused by its top entry; nothing below it
    // needs to be inspected.
    let project = out.join("demo");
    fs::create_dir_all(project.join("src/mine")).expect("create nested source dir");
    fs::write(project.join("src/mine/mod.rs"), "// mine\n").expect("write nested source");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a nested directory under src/ must block replacement"
    );
    let stderr = stderr_of(&forced);
    assert!(
        stderr.contains("src/mine"),
        "the refusal must name the offending path: {stderr}"
    );
    assert_eq!(collect_files(&project), before);
    assert_eq!(
        fs::read_to_string(project.join("src/mine/mod.rs")).expect("the nested source survives"),
        "// mine\n"
    );
}

#[test]
fn force_refuses_a_file_another_kind_generates() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    // `tests/bus.rs` belongs to the reducer scaffold only, so a `--kind poll` run cannot rebuild
    // it and must not delete it.
    let project = out.join("demo");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "poll", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a file the requested kind does not generate must block replacement"
    );
    let stderr = stderr_of(&forced);
    assert!(
        stderr.contains("tests/bus.rs"),
        "the refusal must name the offending path: {stderr}"
    );
    assert_eq!(collect_files(&project), before);
    assert!(project.join("tests/bus.rs").is_file());
}

#[test]
fn force_replaces_a_pristine_scaffold_whose_directories_hold_only_generated_files() {
    for kind in ["reducer", "poll", "stream"] {
        let temp = tempfile::tempdir().expect("temp dir");
        let out = out_dir_in(&temp);

        let first = run_new(&out, "demo", kind, &[]);
        assert!(first.status.success(), "{}", stderr_of(&first));

        // An operator may edit a generated file and still be replaceable: only the paths are
        // checked, and `target/` and `Cargo.lock` stay permissive build output.
        let project = out.join("demo");
        fs::write(project.join("src/lib.rs"), "// edited by hand\n").expect("edit pure core");
        fs::create_dir_all(project.join("target/debug")).expect("create target dir");
        fs::write(project.join("target/debug/stale"), "stale").expect("write build output");
        fs::write(project.join("Cargo.lock"), "# lock\n").expect("write lock file");

        let forced = run_new(&out, "demo", kind, &["--force"]);
        assert_eq!(
            forced.status.code(),
            Some(0),
            "a pristine {kind} scaffold must still be replaceable: {}",
            stderr_of(&forced)
        );
        assert_eq!(
            collect_files(&project),
            expected_files(kind),
            "the {kind} scaffold must be rebuilt from scratch"
        );
        assert_ne!(
            fs::read_to_string(project.join("src/lib.rs")).expect("pure core"),
            "// edited by hand\n",
            "the rebuilt {kind} scaffold must carry its own pure core"
        );
    }
}

#[test]
fn force_refuses_a_project_with_an_unexpected_entry() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    fs::write(project.join("secrets.env"), "token=1\n").expect("write unexpected file");
    let before = collect_files(&project);
    let manifest_before = fs::read_to_string(project.join("manifest.json")).expect("manifest");

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "an unexpected entry must block replacement"
    );
    let stderr = stderr_of(&forced);
    assert!(
        stderr.contains("secrets.env"),
        "the refusal must name the offending entry: {stderr}"
    );
    assert_eq!(
        collect_files(&project),
        before,
        "the project must survive a refused --force untouched"
    );
    assert_eq!(
        fs::read_to_string(project.join("manifest.json")).expect("manifest"),
        manifest_before
    );
    assert_eq!(
        fs::read_to_string(project.join("secrets.env")).expect("unexpected file survives"),
        "token=1\n"
    );
}

#[test]
fn force_refuses_a_marked_directory_that_is_a_real_project() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    // The marker alone proves nothing: it can be committed with a real project.
    let project = out.join("demo");
    fs::create_dir(project.join(".git")).expect("create .git");
    fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a directory with history must never be replaced"
    );
    let stderr = stderr_of(&forced);
    assert!(
        stderr.contains(".git") && stderr.contains("real project"),
        "the refusal must explain that this is a real project: {stderr}"
    );
    assert_eq!(collect_files(&project), before);
    assert!(project.join(".git/HEAD").is_file());
}

#[test]
fn force_refuses_a_directory_this_command_did_not_create() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let project = out.join("handmade");
    fs::create_dir_all(project.join("src")).expect("create handmade project");
    fs::write(project.join("src/lib.rs"), "// hand written\n").expect("write lib.rs");

    let forced = run_new(&out, "handmade", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a foreign directory must be refused"
    );
    assert!(
        stderr_of(&forced).contains(".totem-adapter-scaffold"),
        "the refusal must name the marker: {}",
        stderr_of(&forced)
    );
    assert_eq!(
        fs::read_to_string(project.join("src/lib.rs")).expect("lib.rs survives"),
        "// hand written\n"
    );
}

#[test]
fn force_refuses_a_marker_that_is_a_directory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    fs::remove_file(project.join(".totem-adapter-scaffold")).expect("remove marker file");
    fs::create_dir(project.join(".totem-adapter-scaffold")).expect("create marker directory");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a marker directory is not proof this command created the project"
    );
    assert!(
        stderr_of(&forced).contains(".totem-adapter-scaffold"),
        "the refusal must name the marker: {}",
        stderr_of(&forced)
    );
    assert_eq!(collect_files(&project), before);
}

#[test]
fn force_refuses_a_project_path_that_is_a_regular_file() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let project = out.join("demo");
    fs::write(&project, "not a directory\n").expect("write regular file");

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a regular file must never be replaced"
    );
    assert!(
        stderr_of(&forced).contains("not a directory"),
        "the refusal must say what the path is: {}",
        stderr_of(&forced)
    );
    assert_eq!(
        fs::read_to_string(&project).expect("the file survives"),
        "not a directory\n"
    );
}

#[cfg(unix)]
#[test]
fn force_refuses_a_project_path_that_is_a_symlink() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let real = out.join("real");
    fs::create_dir_all(&real).expect("create real directory");
    fs::write(real.join("keep.txt"), "keep\n").expect("write file");
    std::os::unix::fs::symlink(&real, out.join("demo")).expect("create symlink");

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a symlinked project path must be refused"
    );
    assert!(
        stderr_of(&forced).contains("symlink"),
        "the refusal must mention the symlink: {}",
        stderr_of(&forced)
    );
    assert_eq!(
        fs::read_to_string(real.join("keep.txt")).expect("the target survives"),
        "keep\n"
    );
}

#[cfg(unix)]
#[test]
fn force_refuses_a_marked_directory_that_contains_a_symlink() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    std::os::unix::fs::symlink(project.join("README.md"), project.join("link.md"))
        .expect("create symlink");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a symlink must block replacement"
    );
    assert!(
        stderr_of(&forced).contains("symlink"),
        "the refusal must mention the symlink: {}",
        stderr_of(&forced)
    );
    assert_eq!(
        collect_files(&project),
        before,
        "the marked project must survive untouched"
    );
    assert!(
        project.join("README.md").is_file(),
        "the marked project must survive untouched"
    );
}

#[cfg(unix)]
#[test]
fn force_refuses_a_symlink_below_a_subdirectory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    std::os::unix::fs::symlink(project.join("src/lib.rs"), project.join("src/link.rs"))
        .expect("create symlink");
    let before = collect_files(&project);

    let forced = run_new(&out, "demo", "reducer", &["--force"]);
    assert_eq!(
        forced.status.code(),
        Some(1),
        "a symlink in a subdirectory must block replacement"
    );
    assert!(
        stderr_of(&forced).contains("symlink"),
        "the refusal must mention the symlink: {}",
        stderr_of(&forced)
    );
    assert_eq!(collect_files(&project), before);
    assert!(project.join("src/lib.rs").is_file());
}

#[test]
fn a_render_failure_leaves_an_existing_project_untouched() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let first = run_new(&out, "demo", "reducer", &[]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let project = out.join("demo");
    let before = collect_files(&project);
    let manifest_before = fs::read_to_string(project.join("manifest.json")).expect("manifest");

    // A guest SDK directory whose name carries a control character cannot be written into
    // `Cargo.toml` as a valid TOML basic string, so rendering fails. Rendering happens before
    // anything is deleted, so `--force` must leave the existing project exactly as it was.
    let weird = out.join("we\u{1}ird");
    fs::create_dir_all(&weird).expect("create guest SDK stand-in");
    fs::write(
        weird.join("Cargo.toml"),
        "[package]\nname = \"totem-wasm-guest-sdk\"\n",
    )
    .expect("write stand-in manifest");

    let mut command = Command::new(totem_bin());
    command
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg("demo")
        .arg("--kind")
        .arg("reducer")
        .arg("--out")
        .arg(&out)
        .arg("--sdk-path")
        .arg(&weird)
        .arg("--adapter-sdk-path")
        .arg(adapter_sdk_dir())
        .arg("--force");
    let output = command.output().expect("spawn totem");

    assert_eq!(
        output.status.code(),
        Some(1),
        "an unrenderable path dependency must fail"
    );
    assert!(
        stderr_of(&output).contains("control character"),
        "the failure must explain the control character: {}",
        stderr_of(&output)
    );
    assert_eq!(
        collect_files(&project),
        before,
        "nothing may be deleted before rendering succeeds"
    );
    assert_eq!(
        fs::read_to_string(project.join("manifest.json")).expect("manifest"),
        manifest_before
    );
}

#[test]
fn an_sdk_directory_with_the_wrong_package_name_is_refused() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    // The adapter SDK is not the guest SDK.
    let mut command = Command::new(totem_bin());
    command
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg("demo")
        .arg("--kind")
        .arg("reducer")
        .arg("--out")
        .arg(&out)
        .arg("--sdk-path")
        .arg(adapter_sdk_dir())
        .arg("--adapter-sdk-path")
        .arg(adapter_sdk_dir());
    let output = command.output().expect("spawn totem");

    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("totem-wasm-guest-sdk") && stderr.contains("--sdk-path"),
        "the refusal must name the expected crate and the flag: {stderr}"
    );
    assert!(
        collect_files(&out).is_empty(),
        "a refused SDK must never produce a project"
    );
}

#[test]
fn an_auto_detected_sdk_with_the_wrong_package_name_is_refused() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().join("repo");
    let fake = root.join("crates/totem-wasm-guest-sdk");
    fs::create_dir_all(&fake).expect("create fake crate dir");
    fs::write(
        fake.join("Cargo.toml"),
        "[package]\nname = \"totem-evil-sdk\"\n",
    )
    .expect("write fake manifest");
    fs::create_dir(root.join(".git")).expect("create .git");
    let out = root.join("work");
    fs::create_dir_all(&out).expect("create work dir");

    let output = Command::new(totem_bin())
        .current_dir(&out)
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg("demo")
        .arg("--kind")
        .arg("reducer")
        .arg("--out")
        .arg(&out)
        .output()
        .expect("spawn totem");

    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("totem-evil-sdk") && stderr.contains("totem-wasm-guest-sdk"),
        "the refusal must name both the found and the expected package: {stderr}"
    );
    assert!(collect_files(&out).is_empty());
}

#[test]
fn auto_detection_never_walks_past_a_repository_boundary() {
    let temp = tempfile::tempdir().expect("temp dir");

    // A decoy crate sits above the repository boundary and must never be picked up.
    let decoy = temp.path().join("crates/totem-wasm-guest-sdk");
    fs::create_dir_all(&decoy).expect("create decoy crate dir");
    fs::write(
        decoy.join("Cargo.toml"),
        "[package]\nname = \"totem-wasm-guest-sdk\"\n",
    )
    .expect("write decoy manifest");

    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let out = repo.join("work");
    fs::create_dir_all(&out).expect("create work dir");

    let output = Command::new(totem_bin())
        .current_dir(&out)
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg("demo")
        .arg("--kind")
        .arg("reducer")
        .arg("--out")
        .arg(&out)
        .output()
        .expect("spawn totem");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_of(&output).contains("--sdk-path"),
        "the failure must name the flag: {}",
        stderr_of(&output)
    );
    assert!(collect_files(&out).is_empty());
}

#[test]
fn the_generated_manifest_parses_and_validates() {
    for kind in ["reducer", "poll", "stream"] {
        let temp = tempfile::tempdir().expect("temp dir");
        let out = out_dir_in(&temp);

        let output = run_new(&out, "demo", kind, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));

        let manifest = manifest_of(&out.join("demo"));
        manifest.validate().expect("manifest validates");

        assert_eq!(manifest.name, "demo");
        assert_eq!(manifest.version, "0.1.0");
        assert_eq!(manifest.principal.as_str(), "/adapters/demo");
        assert_eq!(manifest.owned_prefix.as_str(), "/adapters/demo");
        assert!(!manifest.is_policy_adapter);
        assert_eq!(manifest.bus_grants.len(), 2);

        // Every generated grant is issued by the real root principal.
        for grant in &manifest.bus_grants {
            assert_eq!(grant.issued_by.as_str(), "/principals/root");
            assert_eq!(grant.principal.as_str(), "/adapters/demo");
        }

        match kind {
            "reducer" => {
                assert_eq!(manifest.schemas_emitted[0].as_str(), "demo.output@1");
                assert_eq!(manifest.schemas_accepted[0].as_str(), "demo.input@1");
                assert!(manifest.sandbox.is_empty());
            }
            "poll" => {
                assert_eq!(manifest.schemas_emitted[0].as_str(), "demo.reading@1");
                assert_eq!(manifest.schemas_accepted[0].as_str(), "clock.tick@1");
                assert_eq!(manifest.sandbox.len(), 2);
            }
            _ => {
                assert_eq!(manifest.schemas_emitted[0].as_str(), "demo.state@1");
                assert_eq!(manifest.schemas_accepted[0].as_str(), "demo.frame@1");
                assert!(manifest.sandbox.is_empty());
            }
        }
    }
}

#[test]
fn grant_ids_are_derived_from_the_adapter_name() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    for name in ["alpha", "beta"] {
        let output = run_new(&out, name, "reducer", &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));
    }

    let ids = |project: &Path| -> BTreeSet<String> {
        manifest_of(project)
            .bus_grants
            .iter()
            .map(|grant| grant.id.to_string())
            .collect()
    };
    let alpha = ids(&out.join("alpha"));
    let beta = ids(&out.join("beta"));

    assert_eq!(alpha.len(), 2, "two distinct grant ids per scaffold");
    assert_eq!(beta.len(), 2, "two distinct grant ids per scaffold");
    assert!(
        alpha.is_disjoint(&beta),
        "two adapters must never share a grant id: {alpha:?} vs {beta:?}"
    );

    // The ids are well-formed UUIDs with the version and variant bits set.
    for id in alpha.iter().chain(beta.iter()) {
        let parsed = Uuid::parse_str(id).expect("grant id is a UUID");
        assert_eq!(parsed.get_version_num(), 8, "grant id {id} version");
        assert_eq!(parsed.get_variant(), Variant::RFC4122, "grant id {id}");
    }

    // The same name renders byte-for-byte the same manifest twice.
    let second = tempfile::tempdir().expect("temp dir");
    let second_out = out_dir_in(&second);
    let again = run_new(&second_out, "alpha", "reducer", &[]);
    assert!(again.status.success(), "{}", stderr_of(&again));
    assert_eq!(
        fs::read_to_string(second_out.join("alpha/manifest.json")).expect("manifest"),
        fs::read_to_string(out.join("alpha/manifest.json")).expect("manifest"),
        "the scaffold must stay byte-for-byte deterministic for a given name"
    );
    assert_eq!(ids(&second_out.join("alpha")), alpha);
}

#[test]
fn the_generated_package_parses_and_validates() {
    for kind in ["reducer", "poll", "stream"] {
        let temp = tempfile::tempdir().expect("temp dir");
        let out = out_dir_in(&temp);

        let output = run_new(&out, "demo", kind, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));

        let text = fs::read_to_string(out.join("demo/package.json")).expect("package.json");
        let package: AdapterPackageManifest = serde_json::from_str(&text).expect("package parses");
        package.validate_metadata().expect("package validates");

        assert_eq!(package.id, "local/demo");
        assert_eq!(package.version.to_string(), "0.1.0");
        assert_eq!(package.artifact_sha256, "0".repeat(64));
        assert!(package.signature.is_none());
        assert_eq!(package.trust_tier.to_string(), "local_unverified");
        assert_eq!(package.schema_definitions.len(), 2);
        assert!(package.discovery_fingerprints.is_empty());

        // The embedded manifest must be the very same object as manifest.json.
        let manifest = manifest_of(&out.join("demo"));
        assert_eq!(package.manifest, manifest);
    }
}

#[test]
fn the_generated_cargo_toml_points_at_real_crate_directories() {
    for kind in ["reducer", "poll", "stream"] {
        let temp = tempfile::tempdir().expect("temp dir");
        let out = out_dir_in(&temp);

        let output = run_new(&out, "demo", kind, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));

        let project = out.join("demo");
        let cargo_toml = fs::read_to_string(project.join("Cargo.toml")).expect("Cargo.toml");

        assert!(cargo_toml.contains("[workspace]"));
        assert!(cargo_toml.contains("name = \"totem-adapter-demo\""));
        assert!(
            cargo_toml.contains("crate-type = [\"cdylib\"]"),
            "the crate must be a cdylib only: {cargo_toml}"
        );
        assert!(
            !cargo_toml.contains("\"rlib\""),
            "an rlib would make the component import wasi:clocks/wall-clock: {cargo_toml}"
        );
        assert!(cargo_toml.contains("opt-level = \"s\""));
        assert!(cargo_toml.contains("lto = true"));
        assert!(cargo_toml.contains("strip = true"));

        // Only the reducer scaffold emits `tests/bus.rs`, so only it needs dev-dependencies.
        if kind == "reducer" {
            assert!(
                cargo_toml.contains("[dev-dependencies]")
                    && cargo_toml.contains("totem-adapter-sdk")
                    && cargo_toml.contains("tokio"),
                "the reducer scaffold must carry its dev-dependencies: {cargo_toml}"
            );
        } else {
            assert!(
                !cargo_toml.contains("[dev-dependencies]") && !cargo_toml.contains("tokio"),
                "the {kind} scaffold needs no dev-dependencies: {cargo_toml}"
            );
        }

        let mut path_deps = 0usize;
        for line in cargo_toml.lines() {
            let Some(rest) = line.split_once("path = \"") else {
                continue;
            };
            let Some((value, _)) = rest.1.split_once('"') else {
                continue;
            };
            path_deps += 1;
            let resolved = if Path::new(value).is_absolute() {
                PathBuf::from(value)
            } else {
                project.join(value)
            };
            assert!(
                resolved.join("Cargo.toml").is_file(),
                "path dependency {value} must resolve to a crate directory"
            );
        }
        let expected_deps = if kind == "reducer" { 2 } else { 1 };
        assert_eq!(
            path_deps, expected_deps,
            "unexpected path dependency count for kind {kind}"
        );
    }
}

#[test]
fn the_generated_tests_include_the_pure_core_by_path() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    for kind in ["reducer", "poll", "stream"] {
        let name = format!("paths-{kind}");
        let ident = format!("totem_adapter_{}", name.replace('-', "_"));
        let output = run_new(&out, &name, kind, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));

        let project = out.join(&name);
        let pure = fs::read_to_string(project.join("tests/pure.rs")).expect("tests/pure.rs");
        assert!(
            pure.contains("#[path = \"../src/lib.rs\"]"),
            "tests/pure.rs must include the pure core by path: {pure}"
        );
        assert!(
            pure.contains("mod adapter;"),
            "tests/pure.rs must include the pure core as a module: {pure}"
        );
        assert!(
            !pure.contains(&format!("use {ident}::")),
            "tests/pure.rs must not link the cdylib crate: {pure}"
        );

        if kind == "reducer" {
            let bus = fs::read_to_string(project.join("tests/bus.rs")).expect("tests/bus.rs");
            assert!(
                bus.contains("#[path = \"../src/lib.rs\"]") && bus.contains("mod adapter;"),
                "tests/bus.rs must include the pure core by path: {bus}"
            );
            assert!(
                !bus.contains(&format!("use {ident}::")),
                "tests/bus.rs must not link the cdylib crate: {bus}"
            );
        }
    }
}

#[test]
fn the_next_steps_and_readme_warn_about_placeholder_provenance() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let output = run_new(&out, "demo", "reducer", &[]);
    assert!(output.status.success(), "{}", stderr_of(&output));

    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("edit package.json provenance (repository_url, commit_sha, built_at)"),
        "the next steps must ask for real provenance: {stdout}"
    );
    assert!(
        stdout.contains("--output keys/package.signed.json"),
        "the next steps must write the signed manifest outside the tracked tree: {stdout}"
    );
    assert!(
        stdout.contains("totem adapter verify keys/package.signed.json"),
        "the next steps must verify the signed manifest: {stdout}"
    );

    let readme = fs::read_to_string(out.join("demo/README.md")).expect("README.md");
    assert!(
        readme.contains("repository_url") && readme.contains("commit_sha"),
        "the README must ask for real provenance: {readme}"
    );
    assert!(
        readme.contains("--output keys/package.signed.json")
            && readme.contains("totem adapter verify keys/package.signed.json"),
        "the README must sign and verify the untracked manifest: {readme}"
    );
}

#[test]
fn a_path_dependency_outside_the_repository_is_reported() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let output = run_new(&out, "demo", "reducer", &[]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("note: Cargo.toml contains a machine-specific path"),
        "an out-of-repository path dependency must be reported: {stdout}"
    );

    let json_output = run_new(&out, "demo-json", "reducer", &["--json"]);
    assert!(json_output.status.success(), "{}", stderr_of(&json_output));
    let report: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("stdout is pure JSON");
    let notes = report["notes"].as_array().expect("notes array");
    assert!(
        notes.iter().any(|note| note
            .as_str()
            .is_some_and(|text| text.contains("machine-specific path")
                && text.contains("replace it before publishing"))),
        "the --json report must carry the note: {notes:?}"
    );
}

#[test]
fn scaffolding_inside_this_repo_emits_relative_sdk_paths() {
    let repo_target = repo_root().join("target");
    fs::create_dir_all(&repo_target).expect("repo target dir");
    let temp = tempfile::tempdir_in(&repo_target).expect("temp dir in repo target");

    let mut command = Command::new(totem_bin());
    command
        .current_dir(temp.path())
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg("inrepo")
        .arg("--kind")
        .arg("reducer")
        .arg("--out")
        .arg(temp.path());
    let output = command.output().expect("spawn totem");
    assert!(output.status.success(), "{}", stderr_of(&output));

    let project = temp.path().join("inrepo");
    let cargo_toml = fs::read_to_string(project.join("Cargo.toml")).expect("Cargo.toml");

    assert!(
        cargo_toml.contains("totem-wasm-guest-sdk = { path = \"../"),
        "the guest SDK dependency must be relative: {cargo_toml}"
    );
    assert!(
        cargo_toml.contains("totem-adapter-sdk = { path = \"../"),
        "the adapter SDK dependency must be relative: {cargo_toml}"
    );
    assert!(
        !cargo_toml.contains("/Users/") && !cargo_toml.contains("/home/"),
        "no absolute machine path may be emitted: {cargo_toml}"
    );

    // Inside the repository the relative paths need no warning.
    let stdout = stdout_of(&output);
    assert!(
        !stdout.contains("note:"),
        "an in-repository scaffold needs no machine-path note: {stdout}"
    );

    // The relative paths must resolve from the project directory.
    for line in cargo_toml.lines() {
        let Some(rest) = line.split_once("path = \"") else {
            continue;
        };
        let Some((value, _)) = rest.1.split_once('"') else {
            continue;
        };
        assert!(
            project.join(value).join("Cargo.toml").is_file(),
            "relative path dependency {value} must resolve"
        );
    }
}

#[test]
fn an_undetectable_sdk_fails_before_writing_anything() {
    let temp = tempfile::tempdir().expect("temp dir");
    let out = out_dir_in(&temp);

    let output = Command::new(totem_bin())
        .current_dir(temp.path())
        .arg("dev")
        .arg("adapter")
        .arg("new")
        .arg("demo")
        .arg("--kind")
        .arg("reducer")
        .arg("--out")
        .arg(&out)
        .output()
        .expect("spawn totem");

    assert_eq!(
        output.status.code(),
        Some(1),
        "an undetectable SDK must fail"
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("--sdk-path"),
        "the failure must name the flag: {stderr}"
    );
    assert!(
        collect_files(&out).is_empty(),
        "a broken project must never be written"
    );
}

/// The vocabulary this repository forbids in generated source.
///
/// The words are assembled from fragments so that this file does not itself spell them.
fn forbidden_words() -> [String; 4] {
    [
        format!("{}in", "plug"),
        format!("{}ion", "integrat"),
        format!("{}y", "entit"),
        format!("{}ce", "devi"),
    ]
}

#[test]
fn generated_sources_avoid_forbidden_words_and_machine_paths() {
    let repo_target = repo_root().join("target");
    fs::create_dir_all(&repo_target).expect("repo target dir");
    let temp = tempfile::tempdir_in(&repo_target).expect("temp dir in repo target");

    for kind in ["reducer", "poll", "stream"] {
        let name = format!("words-{kind}");
        let mut command = Command::new(totem_bin());
        command
            .current_dir(temp.path())
            .arg("dev")
        .arg("adapter")
            .arg("new")
            .arg(&name)
            .arg("--kind")
            .arg(kind)
            .arg("--out")
            .arg(temp.path());
        let output = command.output().expect("spawn totem");
        assert!(output.status.success(), "{}", stderr_of(&output));

        let project = temp.path().join(&name);
        for relative in collect_files(&project) {
            let text = fs::read_to_string(project.join(&relative)).expect("read generated file");
            let lowered = text.to_lowercase();
            for forbidden in forbidden_words() {
                assert!(
                    !lowered.contains(&forbidden),
                    "{relative} of the {kind} scaffold contains a forbidden word"
                );
            }
            assert!(
                !text.contains("/Users/") && !text.contains("/home/"),
                "{relative} of the {kind} scaffold contains an absolute machine path"
            );
        }
    }
}

#[test]
#[ignore = "builds and tests every scaffolded kind end to end (slow, needs the wasm32-wasip2 target)"]
fn every_scaffolded_kind_builds_for_wasm_and_passes_its_own_tests() {
    let repo_target = repo_root().join("target");
    fs::create_dir_all(&repo_target).expect("repo target dir");
    let temp = tempfile::tempdir_in(&repo_target).expect("temp dir in repo target");

    // Interfaces the Totem host never links: a component importing one of them fails closed
    // at instantiation, even though the registry allowlist would permit some of them.
    const FORBIDDEN_IMPORTS: [&str; 5] = [
        "wasi:clocks/wall-clock",
        "wasi:random",
        "wasi:filesystem",
        "wasi:sockets",
        "wasi:http",
    ];

    for kind in ["reducer", "poll", "stream"] {
        let name = format!("endtoend-{kind}");
        let ident = format!("totem_adapter_{}", name.replace('-', "_"));

        let mut command = Command::new(totem_bin());
        command
            .current_dir(temp.path())
            .arg("dev")
        .arg("adapter")
            .arg("new")
            .arg(&name)
            .arg("--kind")
            .arg(kind)
            .arg("--out")
            .arg(temp.path());
        let output = command.output().expect("spawn totem");
        assert!(output.status.success(), "{}", stderr_of(&output));

        let project = temp.path().join(&name);

        let test_run = Command::new("cargo")
            .current_dir(&project)
            .arg("test")
            .env("CARGO_TARGET_DIR", project.join("target"))
            .output()
            .expect("spawn cargo test");
        assert!(
            test_run.status.success(),
            "cargo test failed for {kind}: {}",
            stderr_of(&test_run)
        );

        let build = Command::new("cargo")
            .current_dir(&project)
            .args(["build", "--release", "--target", "wasm32-wasip2"])
            .env("CARGO_TARGET_DIR", project.join("target"))
            .output()
            .expect("spawn cargo build");
        assert!(
            build.status.success(),
            "cargo build failed for {kind}: {}",
            stderr_of(&build)
        );

        let artifact = project.join(format!("target/wasm32-wasip2/release/{ident}.wasm"));
        let bytes = fs::read(&artifact).expect("wasm artifact");

        let manifest = manifest_of(&project);
        let inspection = totem_registry::inspect_and_verify_wasm(&bytes, &manifest.sandbox)
            .expect("the artifact must pass the sandbox import allowlist");

        for import in &inspection.imports {
            let module = import.module.to_ascii_lowercase();
            for forbidden in FORBIDDEN_IMPORTS {
                assert!(
                    !module.starts_with(forbidden),
                    "the {kind} component imports {module}, which the host never links"
                );
            }
        }
    }
}
