//! End-to-end tests for `totem dev adapter new` (PsychoScript plugin scaffolder).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

fn try_run_new(out_dir: &Path, name: &str, kind: &str, extra: &[&str]) -> std::io::Result<Output> {
    let mut cmd = Command::new(totem_bin());
    cmd.args(["dev", "adapter", "new", name, "--kind", kind, "--out"])
        .arg(out_dir);
    for arg in extra {
        cmd.arg(arg);
    }
    cmd.output()
}

fn run_new(out_dir: &Path, name: &str, kind: &str, extra: &[&str]) -> Output {
    try_run_new(out_dir, name, kind, extra).expect("run totem dev adapter new")
}

fn run_plugins_test(project: &Path, json: bool) -> Output {
    let mut cmd = Command::new(totem_bin());
    if json {
        cmd.arg("--json");
    }
    cmd.args(["plugins", "test"])
        .arg(project)
        .output()
        .expect("run totem plugins test")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn collect_files(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .expect("relative path")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort();
    files
}

fn expected_files() -> Vec<String> {
    vec![
        ".totem-adapter-scaffold".to_string(),
        "README.md".to_string(),
        "codec.js".to_string(),
        "plugin.toml".to_string(),
        "tests/replies.toml".to_string(),
    ]
}

fn out_dir_in(temp: &tempfile::TempDir) -> PathBuf {
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create out dir");
    out
}

#[test]
fn each_kind_creates_the_expected_files_and_passes_totem_plugins_test() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    for kind in ["lan-http", "udp", "cloud-http"] {
        let name = format!("demo-{kind}");
        let output = run_new(&out, &name, kind, &[]);
        assert!(
            output.status.success(),
            "{kind} failed:\nstdout: {}\nstderr: {}",
            stdout_of(&output),
            stderr_of(&output)
        );

        let project = out.join(&name);
        assert_eq!(collect_files(&project), expected_files());

        let marker = fs::read_to_string(project.join(".totem-adapter-scaffold")).expect("marker");
        assert_eq!(marker, format!("totem adapter new v2 {kind}\n"));

        // Run the real `totem plugins test` command over the scaffolded plugin.
        let test_out = run_plugins_test(&project, true);
        assert!(
            test_out.status.success(),
            "totem plugins test failed for {kind}:\nstdout: {}\nstderr: {}",
            stdout_of(&test_out),
            stderr_of(&test_out)
        );
        let report: Value = serde_json::from_str(&stdout_of(&test_out)).expect("json report");
        assert_eq!(report["id"], name);
        assert_eq!(report["lint"].as_array().map(Vec::len), Some(0));
        assert_eq!(report["replay"]["file"], true);
        assert!(
            report["replay"]["passed"].as_u64().unwrap_or(0) >= 3,
            "expected at least 3 replayed checks for {kind}: {report}"
        );
        assert_eq!(
            report["replay"]["failures"].as_array().map(Vec::len),
            Some(0)
        );
    }
}

#[test]
fn default_kind_scaffolds_lan_http_and_writes_demo_readme() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    let output = Command::new(totem_bin())
        .args(["dev", "adapter", "new", "demo", "--out"])
        .arg(&out)
        .output()
        .expect("run default kind");
    assert!(
        output.status.success(),
        "stderr: {}",
        stderr_of(&output)
    );

    let readme = fs::read_to_string(out.join("demo/README.md")).expect("demo/README.md");
    assert!(readme.contains("totem plugins test"));
    assert!(readme.contains("totem plugins install"));
    assert!(readme.contains("lan-http"));
}

#[test]
fn json_output_reports_name_kind_path_files_and_next_steps() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    let output = Command::new(totem_bin())
        .args([
            "--json",
            "dev",
            "adapter",
            "new",
            "my-plug",
            "--kind",
            "udp",
            "--out",
        ])
        .arg(&out)
        .output()
        .expect("run json");
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));

    let report: Value = serde_json::from_str(&stdout_of(&output)).expect("json output");
    assert_eq!(report["name"], "my-plug");
    assert_eq!(report["kind"], "udp");
    assert!(report["path"].as_str().is_some_and(|p| p.ends_with("my-plug")));
    let files: Vec<String> = report["files"]
        .as_array()
        .expect("files array")
        .iter()
        .map(|v| v.as_str().expect("string").to_string())
        .collect();
    assert_eq!(files, expected_files());
    let steps = report["next_steps"].as_array().expect("next_steps array");
    assert!(steps
        .iter()
        .any(|s| s.as_str().is_some_and(|t| t.contains("totem plugins test my-plug"))));
}

#[test]
fn every_rejected_name_fails_and_creates_nothing() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    let too_long = "a".repeat(33);
    let bad_names = [
        "",
        "Upper",
        "1starts-with-digit",
        "-leading-dash",
        "trailing-dash-",
        "under_score",
        "../escape",
        "a/b",
        "tests",
        "target",
        "con",
        "nul",
        "totem",
        "home",
        "plugins",
        too_long.as_str(),
    ];

    for bad in bad_names {
        let output = run_new(&out, bad, "lan-http", &[]);
        assert!(
            !output.status.success(),
            "expected name {bad:?} to be rejected"
        );
    }

    assert_eq!(
        fs::read_dir(&out).expect("read out").count(),
        0,
        "rejected names must not create any directory"
    );
}

#[test]
fn a_name_of_the_maximum_length_is_accepted() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);
    let name = format!("a{}", "b".repeat(31));
    assert_eq!(name.len(), 32);

    let output = run_new(&out, &name, "lan-http", &[]);
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    assert!(out.join(&name).join("plugin.toml").is_file());
}

#[test]
fn an_existing_directory_is_refused_without_force() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    assert!(run_new(&out, "demo", "lan-http", &[]).status.success());
    let second = run_new(&out, "demo", "lan-http", &[]);
    assert!(!second.status.success());
    assert!(stderr_of(&second).contains("--force"));
}

#[test]
fn force_replaces_a_pristine_scaffold_with_another_kind() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    assert!(run_new(&out, "demo", "lan-http", &[]).status.success());
    let replaced = run_new(&out, "demo", "udp", &["--force"]);
    assert!(replaced.status.success(), "stderr: {}", stderr_of(&replaced));

    let marker = fs::read_to_string(out.join("demo/.totem-adapter-scaffold")).expect("marker");
    assert_eq!(marker, "totem adapter new v2 udp\n");
    assert!(run_plugins_test(&out.join("demo"), false).status.success());
}

#[test]
fn force_refuses_an_extra_file_at_top_level_and_under_tests() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);
    assert!(run_new(&out, "demo", "lan-http", &[]).status.success());

    let extra_top = out.join("demo/notes.txt");
    fs::write(&extra_top, "keep me").expect("write extra top");
    let out_top = run_new(&out, "demo", "lan-http", &["--force"]);
    assert!(!out_top.status.success());
    assert!(extra_top.is_file(), "extra top-level file must survive");
    fs::remove_file(&extra_top).expect("remove extra top");

    let extra_test = out.join("demo/tests/custom.toml");
    fs::write(&extra_test, "keep me").expect("write extra test");
    let out_test = run_new(&out, "demo", "lan-http", &["--force"]);
    assert!(!out_test.status.success());
    assert!(extra_test.is_file(), "extra file under tests/ must survive");
}

#[test]
fn force_refuses_git_directory_unmarked_directory_marker_dir_and_regular_file() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    // 1. Directory containing .git
    assert!(run_new(&out, "real-repo", "lan-http", &[]).status.success());
    fs::create_dir_all(out.join("real-repo/.git")).expect("create .git");
    let git_out = run_new(&out, "real-repo", "lan-http", &["--force"]);
    assert!(!git_out.status.success());
    assert!(stderr_of(&git_out).contains(".git"));
    assert!(out.join("real-repo/.git").is_dir());

    // 2. Unmarked directory
    fs::create_dir_all(out.join("hand-made")).expect("create hand-made");
    let unmarked = run_new(&out, "hand-made", "lan-http", &["--force"]);
    assert!(!unmarked.status.success());
    assert!(stderr_of(&unmarked).contains(".totem-adapter-scaffold"));

    // 3. Marker that is a directory
    fs::create_dir_all(out.join("bad-marker/.totem-adapter-scaffold")).expect("marker dir");
    let bad_marker = run_new(&out, "bad-marker", "lan-http", &["--force"]);
    assert!(!bad_marker.status.success());

    // 4. Target path that is a regular file
    fs::write(out.join("plain-file"), "hello").expect("plain file");
    let file_out = run_new(&out, "plain-file", "lan-http", &["--force"]);
    assert!(!file_out.status.success());
    assert!(out.join("plain-file").is_file());
}

#[cfg(unix)]
#[test]
fn force_refuses_symlinks_at_root_and_nested() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);
    let victim = temp.path().join("victim");
    fs::create_dir_all(&victim).expect("victim dir");
    fs::write(victim.join("important.txt"), "do not delete").expect("important file");

    // 1. Project path itself is a symlink
    symlink(&victim, out.join("link-root")).expect("symlink root");
    let root_out = run_new(&out, "link-root", "lan-http", &["--force"]);
    assert!(!root_out.status.success());
    assert!(stderr_of(&root_out).contains("symlink"));
    assert!(victim.join("important.txt").is_file());

    // 2. Symlink nested under tests/
    assert!(run_new(&out, "link-nested", "lan-http", &[]).status.success());
    fs::remove_file(out.join("link-nested/tests/replies.toml")).expect("rm replies");
    symlink(victim.join("important.txt"), out.join("link-nested/tests/replies.toml"))
        .expect("symlink nested");
    let nested_out = run_new(&out, "link-nested", "lan-http", &["--force"]);
    assert!(!nested_out.status.success());
    assert!(stderr_of(&nested_out).contains("symlink"));
    assert!(victim.join("important.txt").is_file());
}

#[test]
fn generated_sources_have_no_em_dashes_middle_dots_or_machine_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let out = out_dir_in(&temp);

    for kind in ["lan-http", "udp", "cloud-http"] {
        let name = format!("clean-{kind}");
        assert!(run_new(&out, &name, kind, &[]).status.success());
        let project = out.join(&name);
        for rel in collect_files(&project) {
            let text = fs::read_to_string(project.join(&rel)).expect("read generated");
            assert!(
                !text.contains('\u{2014}') && !text.contains('\u{00B7}'),
                "{kind}/{rel} contains forbidden punctuation"
            );
            assert!(
                !text.contains("/Users/") && !text.contains("/home/"),
                "{kind}/{rel} contains a machine path"
            );
        }
    }
}