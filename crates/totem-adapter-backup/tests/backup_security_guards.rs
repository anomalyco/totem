//! Integration tests for the security guards of `totem-adapter-backup`.
//!
//! Everything here goes through the crate's public API only: no private access and no change to
//! `src/`. Fixtures are deliberately neutral — paths under `/test/...`, obviously-fake passphrases
//! and documentation-style names — because this repository is public.
//!
//! Every test builds its own unique directory under the platform temporary directory, canonicalises
//! it (macOS routes `/var` and `/tmp` through a symlink, which the symlink guards correctly refuse)
//! and removes it when the test ends, including on panic.
//!
//! Coverage beyond the obvious: the restore-target guard (ancestors of the source root and of the
//! store, strict descent from a configured restore root, fail-closed on an empty root list,
//! relative and symlinked root spellings, system directories and their children), the
//! `deny_unknown_fields` guard on every request payload, retention ordering by the timestamp in
//! the archive name with [`BackupStore::prune_excluding`], and the strict Associated-Data sweep
//! that requires an authentication failure for every header flip that survives pre-authentication
//! validation.

use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde_json as json;

use totem_adapter_backup::guard::validate_restore_target;
use totem_adapter_backup::{
    check_archive_size, check_file_count, check_file_size, collect_sources, create_archive,
    decode_container, derive_key, encode_container, extract, open, open_archive,
    reject_symlink_components, reject_symlink_path, safe_join, seal, sha256_hex,
    validate_archive_name, validate_host_dir, validate_relative_path, ArchiveHeader,
    ArchiveManifest, BackupCreateRequest, BackupCreateResponse, BackupError, BackupListRequest,
    BackupListResponse, BackupResult, BackupRestoreRequest, BackupRestoreResponse, BackupStore,
    BackupVerifyRequest, BackupVerifyResponse, CreateOptions, CreatedArchive, KdfParams,
    ManifestFile, OpenedArchive, FORMAT_VERSION, KEY_LEN, MAGIC, MAX_ARCHIVE_BYTES, MAX_DEPTH,
    MAX_FILES, MAX_FILE_BYTES, MAX_PATH_BYTES, NONCE_LEN, SALT_LEN,
};

/// An obviously-fake passphrase that satisfies the passphrase policy.
const PASSPHRASE: &[u8] = b"totem-test-passphrase-not-a-real-secret";

/// Marker bytes written into a fixture file so a leaked plaintext would be visible in an error.
const MARKER: &str = "totem-fixture-state-marker";

/// A unique, canonicalised temporary directory that removes itself when the test ends.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = uuid::Uuid::now_v7().simple();
        let raw = std::env::temp_dir().join(format!(
            "totem-backup-guards-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&raw).expect("create temporary directory");
        // Canonicalise: on macOS the temporary directory sits behind a symlink and the guards
        // refuse any symlink component on a host path.
        let path = fs::canonicalize(&raw).expect("canonicalise temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Writes a fixture file, creating its parent directories.
fn write_file(root: &Path, rel: &str, contents: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create fixture parent directory");
    }
    fs::write(full, contents).expect("write fixture file");
}

fn requested(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|path| (*path).to_string()).collect()
}

/// The sorted entry names of `dir`, used to prove a rejected operation touched nothing.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read directory")
        .map(|entry| {
            entry
                .expect("read directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// Returns the error of a result that must have failed, without requiring `T: Debug`.
fn expect_err<T>(result: BackupResult<T>, what: &str) -> BackupError {
    match result {
        Ok(_) => panic!("expected an error: {what}"),
        Err(err) => err,
    }
}

/// A fixed creation time so two archives of the same tree are comparable field by field.
fn fixed_time() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("fixed timestamp is valid")
}

/// Options for a fixture archive: the production Argon2id floor and a fixed timestamp.
///
/// Archive creation refuses key-derivation parameters below the production floor, so a fixture
/// cannot use the cheap test profile. The sweeps below therefore open their container many times
/// at full cost, which is why they are the slowest tests in this file.
fn create_options() -> CreateOptions {
    CreateOptions {
        label: Some("guard fixture".to_string()),
        kdf: KdfParams::default(),
        created_at: fixed_time(),
    }
}

/// A small archive with two tiny files, cheap enough to sweep every truncation prefix.
fn small_archive(tag: &str) -> (TempDir, CreatedArchive) {
    let dir = TempDir::new(tag);
    write_file(dir.path(), "state.db", MARKER.as_bytes());
    write_file(dir.path(), "config/a.json", b"{\"thing\":\"/test/thing-a\"}");
    let created = create_archive(
        dir.path(),
        &requested(&["state.db", "config"]),
        PASSPHRASE,
        &create_options(),
    )
    .expect("create the fixture archive");
    (dir, created)
}

/// Builds an in-memory archive whose single entry claims the hostile path `path`.
///
/// `OpenedArchive` fields are public, so a caller can hand `extract` a manifest that never came out
/// of an authenticated container — exactly what a hostile archive would try to do.
fn hostile_opened(header: &ArchiveHeader, path: &str, bytes: &[u8]) -> OpenedArchive {
    let entry = ManifestFile {
        path: path.to_string(),
        size: u64::try_from(bytes.len()).expect("fixture length fits in u64"),
        sha256: sha256_hex(bytes),
    };
    OpenedArchive {
        header: header.clone(),
        manifest: ArchiveManifest {
            files: vec![entry.clone()],
        },
        files: vec![(entry, bytes.to_vec())],
    }
}

/// Finds `needle` inside `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(unix)]
fn make_symlink(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create symlink");
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path)
        .expect("stat fixture path")
        .permissions()
        .mode()
        & 0o777
}

// ---------------------------------------------------------------------------------------------
// 1. Path traversal / zip-slip
// ---------------------------------------------------------------------------------------------

#[test]
fn validate_relative_path_rejects_a_table_of_hostile_inputs() {
    let unsafe_cases = [
        // empty
        "",
        // absolute
        "/",
        "/etc/passwd",
        "/test/thing-a",
        // dot-dot, alone and nested
        "..",
        "../escape.txt",
        "a/../b",
        "config/../../escape.txt",
        "a/../../escape.txt",
        "..\\escape.txt",
        // dot segments
        ".",
        "./a",
        "a/./b",
        // empty segments and trailing separator
        "config//a",
        "config/",
        // backslash separator
        "config\\a",
        // NUL and other control bytes, including DEL and a C1 control
        "config/a\0b",
        "config/a\nb",
        "config/a\tb",
        "config/a\u{7f}b",
        "config/a\u{85}b",
        // Windows drive-letter prefix
        "C:/windows",
        "c:relative",
        "C:\\windows",
    ];

    for bad in unsafe_cases {
        let err = expect_err(validate_relative_path(bad), "hostile relative path");
        assert!(
            matches!(err, BackupError::UnsafePath { .. }),
            "expected an unsafe-path rejection for {bad:?}, got {err:?}"
        );
    }

    let over_long = "a".repeat(MAX_PATH_BYTES + 1);
    let over_deep = vec!["a"; MAX_DEPTH + 1].join("/");
    let over_segment = format!("{}/leaf", "a".repeat(256));
    for over in [over_long.as_str(), over_deep.as_str(), over_segment.as_str()] {
        let err = expect_err(validate_relative_path(over), "path over a cap");
        assert!(
            matches!(err, BackupError::TooLarge(_)),
            "expected a size-limit rejection, got {err:?}"
        );
    }

    // The rejection carries the offending path exactly as supplied: nothing is rewritten.
    match validate_relative_path("config/../../escape.txt") {
        Err(BackupError::UnsafePath { path, .. }) => {
            assert_eq!(path, "config/../../escape.txt");
        }
        other => panic!("expected an unsafe-path rejection, got {other:?}"),
    }
}

#[test]
fn validate_relative_path_accepts_legitimate_paths_unchanged() {
    let good = [
        "state.db",
        "vault.bin",
        "homekit-pairings.json",
        "config/a.json",
        "config/nested/deep/c.txt",
        "a",
        "a-b_c.d",
        "config/thing name.json",
        "config/ünïcode.json",
    ];
    for path in good {
        let out = validate_relative_path(path).expect("a legitimate path is accepted");
        assert_eq!(out, path, "a legitimate path must be returned byte for byte");
    }

    // Exactly at the depth cap.
    let at_depth = vec!["a"; MAX_DEPTH].join("/");
    assert!(validate_relative_path(&at_depth).is_ok());

    // Exactly at the whole-path length cap (255 + 255 + 255 + 254 + 1 name bytes, 4 separators).
    let at_len = format!(
        "{}/{}/{}/{}/{}",
        "a".repeat(255),
        "b".repeat(255),
        "c".repeat(255),
        "d".repeat(254),
        "e"
    );
    assert_eq!(at_len.len(), MAX_PATH_BYTES);
    assert!(validate_relative_path(&at_len).is_ok());
}

#[test]
fn safe_join_never_returns_a_path_outside_the_base() {
    let dir = TempDir::new("safe-join");
    let base = dir.path().join("dest");
    fs::create_dir_all(&base).expect("create base directory");
    let base = fs::canonicalize(&base).expect("canonicalise base directory");

    for rel in ["state.db", "config/a.json", "config/nested/deep/c.txt"] {
        let joined = safe_join(&base, rel).expect("legitimate join");
        assert!(joined.starts_with(&base), "{joined:?} escaped {base:?}");
        assert_ne!(joined, base);
        assert!(
            !joined
                .components()
                .any(|component| matches!(component, Component::ParentDir)),
            "{joined:?} still holds a '..' component"
        );
        assert_eq!(joined, base.join(rel));
    }

    for hostile in [
        "..",
        ".",
        "../escape.txt",
        "config/../../escape.txt",
        "a/../b",
        "/etc/passwd",
        "config/",
        "config//a",
        "a\\b",
        "C:/windows",
        "a\0b",
    ] {
        let err = expect_err(safe_join(&base, hostile), "hostile join");
        assert_eq!(err.code(), "unsafe_path", "for {hostile:?} got {err:?}");
    }

    // A hostile base cannot redirect the join either.
    assert!(safe_join(Path::new(""), "a").is_err());
    assert!(safe_join(&base.join(".."), "a").is_err());

    // safe_join is purely lexical: nothing was created on disk.
    assert!(entries(&base).is_empty());
}

#[test]
fn extract_refuses_to_write_outside_the_destination() {
    let (dir, created) = small_archive("extract-traversal");
    let root = dir.path();

    // Control: the untouched archive extracts cleanly, so the rejections below are not vacuous.
    let control = root.join("control");
    let opened = open_archive(&created.bytes, PASSPHRASE).expect("open the fixture archive");
    let written = extract(&opened, &control).expect("a valid archive extracts");
    assert_eq!(
        written,
        vec!["config/a.json".to_string(), "state.db".to_string()]
    );

    let dest = root.join("restored");
    fs::create_dir_all(&dest).expect("create destination");
    let dest = fs::canonicalize(&dest).expect("canonicalise destination");

    let before_root = entries(root);
    let before_dest = entries(&dest);
    assert!(before_dest.is_empty());

    // An absolute path that points inside this test's own tree: if extract honoured it, the file
    // would appear here and the assertion below would catch it.
    let absolute_escape = format!("{}/absolute-escape.txt", root.display());
    let nested_absolute = format!("{}/nested/absolute-escape.txt", root.display());

    for hostile in [
        "../escape.txt",
        "nested/../../escape.txt",
        "config/../escape.txt",
        "..",
        ".",
        absolute_escape.as_str(),
        nested_absolute.as_str(),
        "/etc/passwd",
        "a\\b",
        "a\0b",
    ] {
        let hostile_archive = hostile_opened(&created.header, hostile, b"hostile payload");
        let err = expect_err(extract(&hostile_archive, &dest), "hostile manifest path");
        assert_eq!(err.code(), "unsafe_path", "for {hostile:?} got {err:?}");
        assert_eq!(
            entries(root),
            before_root,
            "extract created something outside the destination for {hostile:?}"
        );
        assert_eq!(
            entries(&dest),
            before_dest,
            "extract wrote into the destination for {hostile:?}"
        );
    }

    assert!(!root.join("escape.txt").exists());
    assert!(!root.join("absolute-escape.txt").exists());
    assert!(!root.join("nested").exists());
}

// ---------------------------------------------------------------------------------------------
// 2. Symlink handling
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn collect_sources_rejects_a_symlinked_file() {
    let dir = TempDir::new("symlinked-file");
    let root = dir.path();
    write_file(root, "real/state.db", MARKER.as_bytes());
    make_symlink(&root.join("real/state.db"), &root.join("link.db"));

    // The real file is collected; the symlink is refused.
    let collected = collect_sources(root, &requested(&["real"])).expect("collect the real tree");
    assert_eq!(collected.files.len(), 1);

    let err = expect_err(
        collect_sources(root, &requested(&["link.db"])),
        "a symlinked top-level entry",
    );
    assert_eq!(err.code(), "symlink_rejected");

    // A symlink sitting inside a requested directory is refused as well.
    let tree = TempDir::new("symlinked-file-in-tree");
    write_file(tree.path(), "config/a.json", b"a");
    make_symlink(&tree.path().join("config/a.json"), &tree.path().join("config/b.json"));
    let err = expect_err(
        collect_sources(tree.path(), &requested(&["config"])),
        "a symlink inside a requested directory",
    );
    assert_eq!(err.code(), "symlink_rejected");
}

#[cfg(unix)]
#[test]
fn collect_sources_rejects_a_symlinked_subdirectory() {
    let dir = TempDir::new("symlinked-subdir");
    let root = dir.path();
    write_file(root, "elsewhere/a.json", b"a");
    fs::create_dir_all(root.join("config")).expect("create config directory");
    make_symlink(&root.join("elsewhere"), &root.join("config/linked"));

    let err = expect_err(
        collect_sources(root, &requested(&["config"])),
        "a symlinked subdirectory",
    );
    assert_eq!(err.code(), "symlink_rejected");

    // Nothing was followed: the archive would otherwise have picked up elsewhere/a.json.
    let collected = collect_sources(root, &requested(&["elsewhere"])).expect("collect real tree");
    assert_eq!(collected.files.len(), 1);
    assert_eq!(collected.files[0].0, "elsewhere/a.json");
}

#[cfg(unix)]
#[test]
fn extract_refuses_to_write_through_a_symlink_inside_the_destination() {
    let (dir, created) = small_archive("extract-symlink");
    let root = dir.path();

    // A directory component of the destination is a symlink pointing outside the destination.
    let outside_dir = root.join("outside-dir");
    fs::create_dir_all(&outside_dir).expect("create outside directory");
    let dest = root.join("restored-dir");
    fs::create_dir_all(&dest).expect("create destination");
    make_symlink(&outside_dir, &dest.join("config"));

    let through_dir = hostile_opened(&created.header, "config/a.json", b"{\"a\":1}");
    let err = expect_err(extract(&through_dir, &dest), "writing through a directory symlink");
    assert_eq!(err.code(), "symlink_rejected");
    assert!(
        entries(&outside_dir).is_empty(),
        "extract wrote through the directory symlink"
    );

    // A leaf symlink inside the destination is refused too.
    let outside_file = root.join("outside-file.bin");
    fs::write(&outside_file, b"untouched").expect("write outside file");
    let dest = root.join("restored-leaf");
    fs::create_dir_all(&dest).expect("create destination");
    make_symlink(&outside_file, &dest.join("state.db"));

    let through_leaf = hostile_opened(&created.header, "state.db", MARKER.as_bytes());
    let err = expect_err(extract(&through_leaf, &dest), "writing through a leaf symlink");
    assert_eq!(err.code(), "symlink_rejected");
    assert_eq!(
        fs::read(&outside_file).expect("read outside file"),
        b"untouched".to_vec()
    );
}

#[cfg(unix)]
#[test]
fn symlink_guards_refuse_links_and_accept_plain_paths() {
    let dir = TempDir::new("symlink-guards");
    let root = dir.path();
    fs::create_dir_all(root.join("real")).expect("create real directory");
    write_file(root, "real/a.json", b"a");
    make_symlink(&root.join("real"), &root.join("linked"));
    make_symlink(&root.join("real/a.json"), &root.join("leaf-link"));

    assert!(reject_symlink_path(root).is_ok());
    assert!(reject_symlink_components(root, "real/a.json").is_ok());
    assert!(reject_symlink_components(root, "fresh/dir/a.json").is_ok());

    let err = expect_err(
        reject_symlink_components(root, "linked/a.json"),
        "a symlinked intermediate component",
    );
    assert_eq!(err.code(), "symlink_rejected");
    let err = expect_err(
        reject_symlink_components(root, "leaf-link"),
        "a symlinked leaf",
    );
    assert_eq!(err.code(), "symlink_rejected");
    let err = expect_err(
        reject_symlink_path(&root.join("linked").join("child")),
        "a symlink on a host path",
    );
    assert_eq!(err.code(), "symlink_rejected");
    assert!(reject_symlink_path(Path::new("")).is_err());
}

#[cfg(unix)]
#[test]
fn backup_store_resolve_rejects_a_symlinked_archive_name() {
    let dir = TempDir::new("store-symlink");
    let root = dir.path();
    let store = BackupStore::new(root.join("store"), 3).expect("open store");
    let name = "totem-backup-real.totembak";
    store.write_atomic(name, b"payload").expect("write archive");

    let outside = root.join("outside.bin");
    fs::write(&outside, b"outside bytes").expect("write outside file");
    make_symlink(&outside, &store.root().join("link.totembak"));

    let err = expect_err(store.resolve("link.totembak"), "a symlinked archive name");
    assert_eq!(err.code(), "symlink_rejected");
    let err = expect_err(store.read("link.totembak"), "reading a symlinked archive name");
    assert_eq!(err.code(), "symlink_rejected");

    // The symlink is never reported as an archive and its target is untouched.
    let listed: Vec<String> = store
        .list()
        .expect("list store")
        .into_iter()
        .map(|summary| summary.name)
        .collect();
    assert_eq!(listed, vec![name.to_string()]);
    assert_eq!(
        fs::read(&outside).expect("read outside file"),
        b"outside bytes".to_vec()
    );
}

// ---------------------------------------------------------------------------------------------
// 3. Size and count caps
// ---------------------------------------------------------------------------------------------

#[test]
fn size_and_count_caps_are_inclusive_and_enforced() {
    assert!(check_file_size("state.db", 0).is_ok());
    assert!(check_file_size("state.db", MAX_FILE_BYTES).is_ok());
    let err = expect_err(
        check_file_size("state.db", MAX_FILE_BYTES + 1),
        "one byte over the per-file cap",
    );
    assert_eq!(err.code(), "size_limit_exceeded");

    assert!(check_archive_size(0).is_ok());
    assert!(check_archive_size(MAX_ARCHIVE_BYTES).is_ok());
    let err = expect_err(
        check_archive_size(MAX_ARCHIVE_BYTES + 1),
        "one byte over the archive cap",
    );
    assert_eq!(err.code(), "size_limit_exceeded");

    assert!(check_file_count(0).is_ok());
    assert!(check_file_count(MAX_FILES).is_ok());
    let err = expect_err(
        check_file_count(MAX_FILES + 1),
        "one file over the count cap",
    );
    assert_eq!(err.code(), "size_limit_exceeded");

    // A hostile path echoed into a size-limit message is bounded, so it cannot inflate an error
    // that travels on the bus.
    let hostile_rel = "p".repeat(MAX_PATH_BYTES * 4);
    let err = expect_err(
        check_file_size(&hostile_rel, MAX_FILE_BYTES + 1),
        "an over-long path in a size error",
    );
    let message = err.to_string();
    assert!(!message.contains(&hostile_rel), "the whole path was echoed");
    assert!(message.len() < 1024, "message of {} bytes", message.len());
}

#[test]
fn collect_sources_rejects_a_tree_with_more_than_max_files() {
    let dir = TempDir::new("too-many-files");
    let many = dir.path().join("many");
    fs::create_dir_all(&many).expect("create directory");
    for index in 0..=MAX_FILES {
        fs::write(many.join(format!("f{index:05}.bin")), b"x").expect("write fixture file");
    }

    let err = expect_err(
        collect_sources(dir.path(), &requested(&["many"])),
        "a tree with one file more than the cap",
    );
    assert_eq!(err.code(), "size_limit_exceeded");

    // The same guard applies before any archive is written.
    let err = expect_err(
        create_archive(
            dir.path(),
            &requested(&["many"]),
            PASSPHRASE,
            &create_options(),
        ),
        "creating an archive over the count cap",
    );
    assert_eq!(err.code(), "size_limit_exceeded");
}

#[test]
fn collect_sources_rejects_an_oversize_single_file() {
    let dir = TempDir::new("oversize-file");
    let path = dir.path().join("huge.bin");
    // Only the logical length is set: the file is sparse, so no real bytes are written and the cap
    // is proven without filling the disk. The guard rejects on the metadata before reading.
    let file = fs::File::create_new(&path).expect("create the sparse file");
    file.set_len(MAX_FILE_BYTES + 1)
        .expect("set the logical length");
    drop(file);

    let err = expect_err(
        collect_sources(dir.path(), &requested(&["huge.bin"])),
        "a file one byte over the per-file cap",
    );
    assert_eq!(err.code(), "size_limit_exceeded");
}

// ---------------------------------------------------------------------------------------------
// 4. Archive name validation
// ---------------------------------------------------------------------------------------------

#[test]
fn validate_archive_name_rejects_hostile_names() {
    let good = "totem-backup-20260101T000000Z-abcdef01.totembak";
    assert_eq!(
        validate_archive_name(good).expect("a generated name is accepted"),
        good
    );

    let over_long = format!("{}.totembak", "a".repeat(200));
    let err = expect_err(validate_archive_name(&over_long), "an over-long name");
    assert_eq!(err.code(), "size_limit_exceeded");

    for bad in [
        "",
        "../evil.totembak",
        "sub/evil.totembak",
        "/abs.totembak",
        "back\\slash.totembak",
        "evil.txt",
        "backup.totembakx",
        ".hidden.totembak",
        ".totembak",
        "..totembak",
        "a..b.totembak",
        "totem backup.totembak",
        "totem\tbackup.totembak",
        "bäckup.totembak",
    ] {
        let err = expect_err(validate_archive_name(bad), "a hostile archive name");
        assert_eq!(err.code(), "unsafe_path", "for {bad:?} got {err:?}");
    }
}

#[test]
fn backup_store_rejects_hostile_names_without_touching_the_filesystem() {
    let dir = TempDir::new("store-names");
    let root = dir.path();
    let store_root = root.join("store");
    let sibling = root.join("sibling");
    fs::create_dir_all(&sibling).expect("create sibling directory");
    fs::write(sibling.join("keep.txt"), b"keep").expect("write sibling file");
    let store = BackupStore::new(store_root.clone(), 2).expect("open store");

    let before_root = entries(root);
    let before_store = entries(&store_root);
    let before_sibling = entries(&sibling);

    let over_long = format!("{}.totembak", "a".repeat(200));
    let cases: Vec<(&str, &str)> = vec![
        ("", "unsafe_path"),
        ("../evil.totembak", "unsafe_path"),
        ("../../evil.totembak", "unsafe_path"),
        ("sub/evil.totembak", "unsafe_path"),
        ("/abs.totembak", "unsafe_path"),
        ("back\\slash.totembak", "unsafe_path"),
        ("evil.txt", "unsafe_path"),
        (".hidden.totembak", "unsafe_path"),
        ("..totembak", "unsafe_path"),
        ("a..b.totembak", "unsafe_path"),
        ("totem backup.totembak", "unsafe_path"),
        (over_long.as_str(), "size_limit_exceeded"),
    ];

    for (name, expected_code) in cases {
        let err = expect_err(store.write_atomic(name, b"payload"), "writing a hostile name");
        assert_eq!(err.code(), expected_code, "write_atomic for {name:?}");
        let err = expect_err(store.resolve(name), "resolving a hostile name");
        assert_eq!(err.code(), expected_code, "resolve for {name:?}");
        let err = expect_err(store.read(name), "reading a hostile name");
        assert_eq!(err.code(), expected_code, "read for {name:?}");
    }

    assert_eq!(entries(root), before_root, "the parent directory changed");
    assert_eq!(entries(&store_root), before_store, "the store changed");
    assert_eq!(entries(&sibling), before_sibling, "a sibling changed");
    assert!(!root.join("evil.totembak").exists());
    assert!(!sibling.join("evil.totembak").exists());
    assert_eq!(
        fs::read(sibling.join("keep.txt")).expect("read sibling file"),
        b"keep".to_vec()
    );

    // A name that passes the allowlist still works, so the store is not simply broken.
    let good = "totem-backup-allowed.totembak";
    let path = store.write_atomic(good, b"payload").expect("write a valid name");
    assert_eq!(path, store.root().join(good));
    assert_eq!(store.read(good).expect("read it back"), b"payload".to_vec());
    assert_eq!(entries(&store_root), vec![good.to_string()]);
}

// ---------------------------------------------------------------------------------------------
// 5. Container robustness
// ---------------------------------------------------------------------------------------------

#[test]
fn container_decoders_reject_every_truncation_of_a_valid_archive() {
    let (_dir, created) = small_archive("truncation");
    let bytes = created.bytes.as_slice();

    // Control: the complete archive decodes and opens.
    assert!(decode_container(bytes).is_ok(), "the fixture must decode");
    assert!(open_archive(bytes, PASSPHRASE).is_ok(), "the fixture must open");

    for cut in 0..bytes.len() {
        let prefix = &bytes[..cut];
        let err = expect_err(decode_container(prefix), "a truncated container");
        assert!(
            matches!(err, BackupError::Malformed(_)),
            "cut {cut}: expected a malformed-archive rejection, got {err:?}"
        );
        let err = expect_err(open_archive(prefix, PASSPHRASE), "a truncated container");
        assert!(
            matches!(err, BackupError::Malformed(_)),
            "cut {cut}: expected a malformed-archive rejection, got {err:?}"
        );
    }
}

/// Returns `true` when a flipped header still passes every check that runs **before** AEAD
/// authentication.
///
/// The key-derivation identifier, its parameters, the salt and the nonce are exactly the values
/// the fixture was created with (and the container still decodes), so `open_archive` reaches the
/// AEAD and must fail there — never later, with an integrity mismatch.
fn passes_pre_authentication(flipped: &ArchiveHeader, original: &ArchiveHeader) -> bool {
    flipped.kdf == original.kdf
        && flipped.kdf_params == original.kdf_params
        && flipped.salt_b64 == original.salt_b64
        && flipped.nonce_b64 == original.nonce_b64
}

#[test]
fn container_decoders_reject_every_bit_flipped_header_byte() {
    let (_dir, created) = small_archive("header-flip");
    let bytes = created.bytes.clone();
    let decoded = decode_container(&bytes).expect("the fixture must decode");
    let header_end = decoded.prefix.len();
    // Magic, version and header length, then the header JSON itself.
    let header_json_start = MAGIC.len() + 8;
    assert!(
        header_end > header_json_start,
        "the header prefix must cover more than the fixed fields"
    );

    let original = created.header.clone();
    let mut authenticated_flips = 0_usize;

    for index in 0..header_end {
        let mut flipped = bytes.clone();
        flipped[index] ^= 0x01;
        // Never a panic and never a successful open: the whole prefix is authenticated data.
        let err = expect_err(open_archive(&flipped, PASSPHRASE), "a flipped header byte");
        // An integrity mismatch is only reachable after the AEAD accepted the archive, so it would
        // mean a header field is missing from the Associated Data. That is exactly the property
        // this sweep exists to prove, so it is never an acceptable outcome here.
        assert!(
            !matches!(err, BackupError::IntegrityMismatch { .. }),
            "header byte {index}: {err:?} means a header field is not authenticated"
        );

        match decode_container(&flipped) {
            Ok(container) => {
                if index >= header_json_start
                    && passes_pre_authentication(&container.header, &original)
                {
                    authenticated_flips = authenticated_flips.saturating_add(1);
                    assert!(
                        matches!(err, BackupError::AuthFailed),
                        "header byte {index}: a header flip that passes pre-authentication \
                         validation must fail authentication, got {err:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            err,
                            BackupError::AuthFailed
                                | BackupError::Malformed(_)
                                | BackupError::UnsupportedVersion(_)
                                | BackupError::TooLarge(_)
                                | BackupError::Serde(_)
                                | BackupError::KdfParams(_)
                        ),
                        "header byte {index}: unexpected error {err:?}"
                    );
                }
            }
            Err(decode_err) => {
                // The flipped container no longer parses at all, so the rejection is structural.
                assert!(
                    matches!(
                        decode_err,
                        BackupError::Malformed(_)
                            | BackupError::UnsupportedVersion(_)
                            | BackupError::TooLarge(_)
                            | BackupError::Serde(_)
                    ),
                    "header byte {index}: unexpected decode error {decode_err:?}"
                );
            }
        }
    }

    assert!(
        authenticated_flips > 0,
        "the sweep must reach the AEAD for at least one header flip"
    );
}

#[test]
fn container_decoders_reject_bad_magic_versions_trailing_bytes_and_empty_input() {
    let (_dir, created) = small_archive("structure");
    let bytes = created.bytes.clone();
    let decoded = decode_container(&bytes).expect("the fixture must decode");

    // Empty input.
    let err = expect_err(decode_container(&[]), "an empty container");
    assert!(matches!(err, BackupError::Malformed(_)), "got {err:?}");
    assert!(open_archive(&[], PASSPHRASE).is_err());

    // Wrong magic.
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    let err = expect_err(decode_container(&bad_magic), "a wrong magic");
    assert!(matches!(err, BackupError::Malformed(_)), "got {err:?}");
    assert!(open_archive(&bad_magic, PASSPHRASE).is_err());

    // Unsupported version in the prefix.
    let mut future_prefix = bytes.clone();
    let version_at = MAGIC.len();
    future_prefix[version_at..version_at + 4]
        .copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
    match decode_container(&future_prefix) {
        Err(BackupError::UnsupportedVersion(version)) => assert_eq!(version, FORMAT_VERSION + 1),
        other => panic!("expected an unsupported-version rejection, got {other:?}"),
    }
    assert!(open_archive(&future_prefix, PASSPHRASE).is_err());

    // Unsupported version inside the header JSON while the prefix still claims the current one.
    let mut future_header = decoded.header.clone();
    future_header.format_version = FORMAT_VERSION + 2;
    let header_json = json::to_vec(&future_header).expect("serialise the header");
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC.as_slice());
    raw.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    raw.extend_from_slice(
        &u32::try_from(header_json.len())
            .expect("header length fits in u32")
            .to_le_bytes(),
    );
    raw.extend_from_slice(&header_json);
    raw.extend_from_slice(&decoded.ciphertext);
    match decode_container(&raw) {
        Err(BackupError::UnsupportedVersion(version)) => assert_eq!(version, FORMAT_VERSION + 2),
        other => panic!("expected an unsupported-version rejection, got {other:?}"),
    }
    assert!(open_archive(&raw, PASSPHRASE).is_err());

    // Trailing bytes after the ciphertext.
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b"trailing-bytes");
    let err = expect_err(decode_container(&trailing), "trailing bytes");
    assert!(matches!(err, BackupError::Malformed(_)), "got {err:?}");
    assert!(open_archive(&trailing, PASSPHRASE).is_err());

    // Deterministic garbage never panics and never opens.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for len in 0..256_usize {
        let mut buffer = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            buffer.push((state >> 33) as u8);
        }
        let _ = decode_container(&buffer);
        assert!(
            open_archive(&buffer, PASSPHRASE).is_err(),
            "garbage of {len} bytes opened"
        );
    }
}

#[test]
fn a_container_encoded_with_a_foreign_version_is_refused_by_the_decoder() {
    // `encode_container` deliberately writes whatever version the header carries, so the refusal
    // is the decoder's: it must reject a version this build cannot open.
    let (_dir, created) = small_archive("encode-version");
    let decoded = decode_container(&created.bytes).expect("the fixture must decode");
    let mut header = decoded.header.clone();
    header.format_version = FORMAT_VERSION + 5;

    let encoded = encode_container(&header, &decoded.ciphertext).expect("the container encodes");
    match decode_container(&encoded) {
        Err(BackupError::UnsupportedVersion(version)) => assert_eq!(version, FORMAT_VERSION + 5),
        other => panic!("expected an unsupported-version rejection, got {other:?}"),
    }
    assert!(open_archive(&encoded, PASSPHRASE).is_err());
}

// ---------------------------------------------------------------------------------------------
// 6. Cryptographic fail-closed behaviour
// ---------------------------------------------------------------------------------------------

#[test]
fn tampered_or_miskeyed_archives_fail_closed_without_leaking_plaintext() {
    let (_dir, created) = small_archive("fail-closed");
    let bytes = created.bytes.clone();
    let decoded = decode_container(&bytes).expect("the fixture must decode");
    let header_end = decoded.prefix.len();

    // Control: the untouched archive opens and really holds the marker.
    let opened = open_archive(&bytes, PASSPHRASE).expect("the fixture must open");
    let state = opened
        .files
        .iter()
        .find(|(entry, _)| entry.path == "state.db")
        .map(|(_, contents)| contents.clone())
        .expect("state.db is in the archive");
    assert_eq!(state, MARKER.as_bytes());

    // Wrong passphrase.
    let err = expect_err(
        open_archive(&bytes, b"a different long test passphrase"),
        "a wrong passphrase",
    );
    assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");

    // A flipped byte in the ciphertext, in the tag and at its very start.
    let mut flipped_tag = bytes.clone();
    let last = flipped_tag.len() - 1;
    flipped_tag[last] ^= 0x01;
    let err = expect_err(open_archive(&flipped_tag, PASSPHRASE), "a flipped tag byte");
    assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");

    let mut flipped_body = bytes.clone();
    flipped_body[header_end + 1] ^= 0x01;
    let err = expect_err(
        open_archive(&flipped_body, PASSPHRASE),
        "a flipped ciphertext byte",
    );
    assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");

    // A flipped byte inside the authenticated salt field: either the header stops parsing or the
    // derived key changes, so authentication fails.
    let salt_at = find_subslice(&decoded.prefix, created.header.salt_b64.as_bytes())
        .expect("the salt is inside the header prefix");
    let mut flipped_salt = bytes.clone();
    flipped_salt[salt_at + 5] ^= 0x01;
    let err = expect_err(open_archive(&flipped_salt, PASSPHRASE), "a flipped salt byte");
    assert!(
        matches!(err, BackupError::AuthFailed | BackupError::Malformed(_)),
        "got {err:?}"
    );

    // A truncated ciphertext.
    let truncated = &bytes[..bytes.len() - 1];
    let err = expect_err(open_archive(truncated, PASSPHRASE), "a truncated ciphertext");
    assert!(
        matches!(err, BackupError::AuthFailed | BackupError::Malformed(_)),
        "got {err:?}"
    );

    // No error message may carry file contents.
    for err in [
        expect_err(
            open_archive(&bytes, b"a different long test passphrase"),
            "a wrong passphrase",
        ),
        expect_err(open_archive(&flipped_tag, PASSPHRASE), "a flipped tag byte"),
        expect_err(
            open_archive(&flipped_body, PASSPHRASE),
            "a flipped ciphertext byte",
        ),
        expect_err(open_archive(&flipped_salt, PASSPHRASE), "a flipped salt byte"),
        expect_err(open_archive(truncated, PASSPHRASE), "a truncated ciphertext"),
    ] {
        let message = err.to_string();
        assert!(
            !message.contains(MARKER),
            "an error leaked plaintext: {message}"
        );
    }
}

#[test]
fn aead_open_refuses_every_truncated_ciphertext_and_every_wrong_input() {
    let salt = [7u8; SALT_LEN];
    let key = derive_key(PASSPHRASE, &salt, KdfParams::fast_for_tests()).expect("derive key");
    let key_ref: &[u8; KEY_LEN] = &key;
    let nonce = [3u8; NONCE_LEN];
    let aad = b"TOTEMBAK-authenticated-prefix";
    let plaintext = b"manifest and file bytes";

    let sealed = seal(key_ref, &nonce, aad, plaintext).expect("seal");
    assert_eq!(sealed.len(), plaintext.len() + 16);
    assert!(open(key_ref, &nonce, aad, &sealed).is_ok(), "control");

    for cut in 0..sealed.len() {
        let err = expect_err(
            open(key_ref, &nonce, aad, &sealed[..cut]),
            "a truncated ciphertext",
        );
        assert!(
            matches!(err, BackupError::AuthFailed),
            "cut {cut}: got {err:?}"
        );
    }

    let err = expect_err(open(key_ref, &nonce, b"a different prefix", &sealed), "wrong aad");
    assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");
    let err = expect_err(open(key_ref, &[4u8; NONCE_LEN], aad, &sealed), "wrong nonce");
    assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");

    let other = derive_key(
        b"another long test passphrase",
        &salt,
        KdfParams::fast_for_tests(),
    )
    .expect("derive the other key");
    let other_ref: &[u8; KEY_LEN] = &other;
    let err = expect_err(open(other_ref, &nonce, aad, &sealed), "wrong key");
    assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");
}

// ---------------------------------------------------------------------------------------------
// 7. Permissions
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn archives_and_restored_files_use_private_modes() {
    let dir = TempDir::new("store-modes");
    let store_root = dir.path().join("store");
    let store = BackupStore::new(store_root.clone(), 2).expect("open store");
    assert_eq!(mode_of(&store_root), 0o700, "the store directory");

    let name = "totem-backup-modes.totembak";
    let path = store.write_atomic(name, b"payload").expect("write archive");
    assert_eq!(mode_of(&path), 0o600, "the archive file");
    // The atomic write leaves no temporary file behind.
    assert_eq!(entries(&store_root), vec![name.to_string()]);

    let (fixture, created) = small_archive("extract-modes");
    let opened = open_archive(&created.bytes, PASSPHRASE).expect("open archive");
    let dest = fixture.path().join("restored");
    let written = extract(&opened, &dest).expect("extract");
    assert_eq!(
        written,
        vec!["config/a.json".to_string(), "state.db".to_string()]
    );
    assert_eq!(mode_of(&dest), 0o700, "the destination directory");
    assert_eq!(mode_of(&dest.join("config")), 0o700, "a nested directory");
    assert_eq!(mode_of(&dest.join("config/a.json")), 0o600, "a nested file");
    assert_eq!(mode_of(&dest.join("state.db")), 0o600, "a top-level file");
}

// ---------------------------------------------------------------------------------------------
// 8. Determinism
// ---------------------------------------------------------------------------------------------

#[test]
fn two_archives_of_identical_sources_share_the_manifest_but_not_the_key_material() {
    let dir = TempDir::new("determinism");
    let root = dir.path();
    write_file(root, "state.db", MARKER.as_bytes());
    write_file(root, "vault.bin", b"vault bytes");
    write_file(root, "config/a.json", b"{\"thing\":\"/test/thing-a\"}");
    write_file(root, "config/nested/b.json", b"{\"thing\":\"/test/thing-b\"}");

    let rel = requested(&["state.db", "vault.bin", "config"]);
    let first = create_archive(root, &rel, PASSPHRASE, &create_options()).expect("first archive");
    let second = create_archive(root, &rel, PASSPHRASE, &create_options()).expect("second archive");

    // Fresh key material every time.
    assert_ne!(first.header.salt_b64, second.header.salt_b64);
    assert_ne!(first.header.nonce_b64, second.header.nonce_b64);
    assert_ne!(first.bytes, second.bytes);

    // Everything that describes the contents is identical.
    assert_eq!(first.header.manifest_sha256, second.header.manifest_sha256);
    assert_eq!(first.header.file_count, second.header.file_count);
    assert_eq!(
        first.header.total_plaintext_bytes,
        second.header.total_plaintext_bytes
    );
    assert_eq!(first.header.ciphertext_len, second.header.ciphertext_len);
    assert_eq!(first.header.label, second.header.label);
    assert_eq!(first.header.created_at, second.header.created_at);
    assert_eq!(first.included, second.included);
    assert_eq!(first.skipped, second.skipped);

    let first_opened = open_archive(&first.bytes, PASSPHRASE).expect("open the first archive");
    let second_opened = open_archive(&second.bytes, PASSPHRASE).expect("open the second archive");
    assert_eq!(first_opened.manifest, second_opened.manifest);
    assert_eq!(first_opened.files, second_opened.files);
    assert_eq!(first_opened.file_paths(), second_opened.file_paths());

    // The file list is sorted, so the manifest digest is a function of the contents alone.
    let paths = first_opened.file_paths();
    assert_eq!(
        paths,
        vec![
            "config/a.json".to_string(),
            "config/nested/b.json".to_string(),
            "state.db".to_string(),
            "vault.bin".to_string(),
        ]
    );
    assert!(
        paths.windows(2).all(|pair| pair[0] <= pair[1]),
        "the file list is not sorted: {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 9. Host directory guard (macOS needs the path canonicalised first)
// ---------------------------------------------------------------------------------------------

#[test]
fn validate_host_dir_accepts_a_canonicalised_directory_and_rejects_unsafe_ones() {
    let dir = TempDir::new("host-dir");
    let root = dir.path();
    let raw = root.to_string_lossy().to_string();
    let out = validate_host_dir(&raw, &[]).expect("a canonical temporary directory is accepted");
    assert_eq!(out.as_path(), root);

    // A restore target that does not exist yet is accepted.
    let fresh = root.join("fresh");
    assert!(validate_host_dir(&fresh.to_string_lossy(), &[]).is_ok());

    for bad in [
        "",
        "relative/path",
        "./relative",
        "/test/../etc",
        "/",
        "/etc",
        "/usr",
        "/var/db",
        "/System",
        "/dev/null",
        "/proc/self",
        "/sys/kernel",
    ] {
        let err = expect_err(validate_host_dir(bad, &[]), "an unsafe host directory");
        assert_eq!(err.code(), "unsafe_path", "for {bad:?} got {err:?}");
    }

    // A forbidden prefix is refused, including through a lexically dotted spelling.
    let inside = root.join("data");
    fs::create_dir_all(&inside).expect("create directory");
    assert!(validate_host_dir(&inside.to_string_lossy(), &[root.to_path_buf()]).is_err());
    let dotted = root.join("x").join("..");
    assert!(validate_host_dir(&inside.to_string_lossy(), &[dotted]).is_err());

    // An **ancestor** of a forbidden prefix is refused too: an overwrite restore renames it aside
    // and deletes it, which would take the forbidden directory with it.
    assert!(validate_host_dir(&root.to_string_lossy(), std::slice::from_ref(&inside)).is_err());

    #[cfg(unix)]
    {
        let real = root.join("real");
        fs::create_dir_all(&real).expect("create directory");
        let link = root.join("linked");
        make_symlink(&real, &link);
        let err = expect_err(
            validate_host_dir(&link.to_string_lossy(), &[]),
            "a symlinked host directory",
        );
        assert_eq!(err.code(), "symlink_rejected");
    }
}

#[test]
fn system_directories_and_everything_below_them_are_refused() {
    for bad in [
        "/etc/ssh",
        "/etc/ssh/sshd_config.d",
        "/usr/local",
        "/usr/local/bin",
        "/var/lib",
        "/root",
        "/opt/thing",
        "/private/etc",
        "/private/var/db",
        "/Library/LaunchDaemons",
    ] {
        let err = expect_err(validate_host_dir(bad, &[]), "a system directory or its child");
        assert_eq!(err.code(), "unsafe_path", "for {bad:?} got {err:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// 10. Restore target guard
// ---------------------------------------------------------------------------------------------

#[test]
fn restore_target_guard_refuses_the_parent_of_the_source_root_and_of_the_store() {
    let dir = TempDir::new("restore-ancestor");
    let root = dir.path();
    let restore_root = root.join("restore-root");
    let inner = restore_root.join("inner");
    let source = inner.join("data");
    let store = inner.join("store");
    fs::create_dir_all(&source).expect("create the source root");
    fs::create_dir_all(&store).expect("create the store root");
    let roots = vec![restore_root.clone()];
    let inner_raw = inner.to_string_lossy().to_string();

    // `inner` is a strict descendant of the restore root and has no symlink, so only the
    // ancestor rule can refuse it: it holds the live data directory and every archive.
    let err = expect_err(
        validate_restore_target(&inner_raw, &roots, std::slice::from_ref(&source)),
        "the parent of the source root",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");
    let err = expect_err(
        validate_restore_target(&inner_raw, &roots, std::slice::from_ref(&store)),
        "the parent of the store root",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");
    let err = expect_err(
        validate_restore_target(&inner_raw, &roots, &[source.clone(), store.clone()]),
        "the parent of both roots",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");

    // The forbidden roots themselves, and a target inside one, stay refused.
    for forbidden in [&source, &store] {
        for target in [forbidden.clone(), forbidden.join("restored")] {
            let err = expect_err(
                validate_restore_target(&target.to_string_lossy(), &roots, std::slice::from_ref(forbidden)),
                "a forbidden root or a path inside it",
            );
            assert_eq!(err.code(), "unsafe_path", "got {err:?}");
        }
    }

    // A sibling under the same restore root is still a legitimate target.
    let sibling = inner.join("restored");
    let out = validate_restore_target(
        &sibling.to_string_lossy(),
        &roots,
        &[source.clone(), store.clone()],
    )
    .expect("a sibling of the forbidden roots is accepted");
    assert_eq!(out, sibling);
}

#[test]
fn restore_target_guard_requires_a_strict_descendant_of_a_configured_root() {
    let dir = TempDir::new("restore-strict");
    let root = dir.path();
    let restore_root = root.join("restore-root");
    let other_root = root.join("other-root");
    fs::create_dir_all(&restore_root).expect("create the restore root");
    fs::create_dir_all(&other_root).expect("create another directory");
    let roots = vec![restore_root.clone()];

    // The restore root itself: restoring into it would replace every other restore target.
    let err = expect_err(
        validate_restore_target(&restore_root.to_string_lossy(), &roots, &[]),
        "a restore root used as the target",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");

    // An ancestor of the restore root and a path outside every root.
    for outside in [root.to_path_buf(), other_root.join("tree")] {
        let err = expect_err(
            validate_restore_target(&outside.to_string_lossy(), &roots, &[]),
            "a target outside every restore root",
        );
        assert_eq!(err.code(), "unsafe_path", "got {err:?}");
    }

    // Fail closed: with no configured root nothing at all is accepted.
    let inside = restore_root.join("tree");
    let err = expect_err(
        validate_restore_target(&inside.to_string_lossy(), &[], &[]),
        "an empty restore-root list",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");

    // The same target is accepted once a root contains it.
    let out = validate_restore_target(&inside.to_string_lossy(), &roots, &[])
        .expect("a target under a configured root is accepted");
    assert_eq!(out, inside);
}

#[test]
fn restore_target_guard_refuses_unsafe_target_shapes_and_system_locations() {
    let dir = TempDir::new("restore-shape");
    let root = dir.path();
    let roots = vec![root.to_path_buf()];

    for bad in [
        "",
        "relative/path",
        "./relative",
        "/test/../etc",
        "/etc/ssh",
        "/private/etc",
        "/usr/local",
        "/var/lib",
        "/dev/null",
    ] {
        let err = expect_err(
            validate_restore_target(bad, &roots, &[]),
            "an unsafe restore target",
        );
        assert_eq!(err.code(), "unsafe_path", "for {bad:?} got {err:?}");
    }

    // A target that exists and is not a directory is refused.
    let file = root.join("plain-file");
    fs::write(&file, b"x").expect("write a plain file");
    let err = expect_err(
        validate_restore_target(&file.to_string_lossy(), &roots, &[]),
        "a restore target that is a regular file",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");
}

#[test]
fn restore_target_guard_resolves_a_relative_restore_root() {
    let dir = TempDir::new("restore-relative");
    let target = dir.path().join("tree");
    let raw = target.to_string_lossy().to_string();

    // A relative root resolves against the current directory, so it cannot silently match an
    // absolute target that is not below it.
    let err = expect_err(
        validate_restore_target(&raw, &[PathBuf::from("relative-restore-root")], &[]),
        "a relative root that does not contain the target",
    );
    assert_eq!(err.code(), "unsafe_path", "got {err:?}");

    // A relative root that really does contain the target is accepted: the root is resolved, not
    // ignored. Nothing is created on disk by the guard.
    let cwd = fs::canonicalize(std::env::current_dir().expect("current directory"))
        .expect("canonicalise the current directory");
    let root_name = "totem-guard-relative-restore-root";
    let inside = cwd.join(root_name).join("tree");
    let out = validate_restore_target(&inside.to_string_lossy(), &[PathBuf::from(root_name)], &[])
        .expect("a relative root containing the target is accepted");
    assert_eq!(out, inside);
    assert!(!cwd.join(root_name).exists());
}

#[cfg(unix)]
#[test]
fn restore_target_guard_accepts_a_root_configured_through_a_symlink() {
    let dir = TempDir::new("restore-alias");
    let root = dir.path();
    let real_root = root.join("real-root");
    fs::create_dir_all(&real_root).expect("create the restore root");
    let alias = root.join("alias-root");
    make_symlink(&real_root, &alias);

    // The root is configured through a symlinked spelling and the target uses the real one.
    let target = real_root.join("tree");
    let out = validate_restore_target(&target.to_string_lossy(), std::slice::from_ref(&alias), &[])
        .expect("a symlinked root spelling still contains its real target");
    assert_eq!(out, target);

    // The target itself may not be reached through a symlink.
    let aliased_target = alias.join("tree");
    let err = expect_err(
        validate_restore_target(
            &aliased_target.to_string_lossy(),
            std::slice::from_ref(&alias),
            &[],
        ),
        "a symlinked restore target",
    );
    assert_eq!(err.code(), "symlink_rejected", "got {err:?}");
}

// ---------------------------------------------------------------------------------------------
// 11. Request payloads reject unknown fields; responses stay permissive
// ---------------------------------------------------------------------------------------------

/// Asserts that `value` does not deserialise into `T`.
fn assert_unknown_field_rejected<T>(value: &json::Value)
where
    T: serde::de::DeserializeOwned + std::fmt::Debug,
{
    let err = json::from_value::<T>(value.clone()).expect_err("an unknown field must be rejected");
    assert!(
        err.to_string().contains("unknown field"),
        "expected an unknown-field rejection, got {err}"
    );
}

#[test]
fn every_request_payload_rejects_an_unknown_field() {
    assert_unknown_field_rejected::<BackupCreateRequest>(&json::json!({
        "key_id": "backup-main",
        "retentionKeep": 1
    }));
    assert_unknown_field_rejected::<BackupCreateRequest>(&json::json!({
        "key_id": "backup-main",
        "include-recorder": true
    }));
    assert_unknown_field_rejected::<BackupListRequest>(&json::json!({ "archive": "a.totembak" }));
    assert_unknown_field_rejected::<BackupVerifyRequest>(&json::json!({
        "key_id": "backup-main",
        "archive": "a.totembak",
        "keyId": "backup-main"
    }));
    // The dangerous case: a misspelled dry-run flag must never become a real, overwriting restore.
    for misspelled in ["dryRun", "dry-run", "DryRun"] {
        assert_unknown_field_rejected::<BackupRestoreRequest>(&json::json!({
            "key_id": "backup-main",
            "archive": "a.totembak",
            "target_dir": "/test/thing-a",
            "overwrite": true,
            misspelled: true
        }));
    }

    // The well-formed payloads still deserialise.
    let create: BackupCreateRequest = json::from_value(json::json!({
        "key_id": "backup-main",
        "label": "fixture",
        "include_recorder": true,
        "retention_keep": 3
    }))
    .expect("a well-formed create request decodes");
    assert_eq!(create.retention_keep, Some(3));
    let restore: BackupRestoreRequest = json::from_value(json::json!({
        "key_id": "backup-main",
        "archive": "a.totembak",
        "target_dir": "/test/thing-a",
        "dry_run": true
    }))
    .expect("a well-formed restore request decodes");
    assert!(restore.dry_run);
    assert!(!restore.overwrite);
    let list: BackupListRequest =
        json::from_value(json::json!({})).expect("an empty list request decodes");
    assert_eq!(list, BackupListRequest {});
}

#[test]
fn response_payloads_round_trip_and_tolerate_future_fields() {
    let created = BackupCreateResponse {
        ok: true,
        archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
        format_version: FORMAT_VERSION,
        file_count: 1,
        total_bytes: 3,
        archive_bytes: 64,
        manifest_sha256: "0".repeat(64),
        created_at: fixed_time(),
        included: vec!["state.db".to_string()],
        skipped: Vec::new(),
        pruned: Vec::new(),
    };
    let encoded = json::to_value(&created).expect("the create response encodes");
    let decoded: BackupCreateResponse =
        json::from_value(encoded).expect("the create response decodes");
    assert_eq!(decoded, created);

    let listed = BackupListResponse {
        ok: true,
        count: 0,
        archives: Vec::new(),
    };
    let encoded = json::to_value(&listed).expect("the list response encodes");
    let decoded: BackupListResponse = json::from_value(encoded).expect("the list response decodes");
    assert_eq!(decoded, listed);

    let verified = BackupVerifyResponse {
        ok: true,
        archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
        format_version: FORMAT_VERSION,
        file_count: 0,
        total_bytes: 0,
        manifest_sha256: "0".repeat(64),
        created_at: fixed_time(),
        files: Vec::new(),
    };
    let encoded = json::to_value(&verified).expect("the verify response encodes");
    let decoded: BackupVerifyResponse =
        json::from_value(encoded).expect("the verify response decodes");
    assert_eq!(decoded, verified);

    let restored = BackupRestoreResponse {
        ok: true,
        archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
        target_dir: "/test/thing-a".to_string(),
        dry_run: false,
        restored_files: vec!["state.db".to_string()],
        total_bytes: 3,
        manifest_sha256: "0".repeat(64),
    };
    let encoded = json::to_value(&restored).expect("the restore response encodes");
    let decoded: BackupRestoreResponse =
        json::from_value(encoded).expect("the restore response decodes");
    assert_eq!(decoded, restored);

    // A response shares the schema name of its request, so it must stay permissive: a field a
    // future build adds is accepted, never rejected by the request guard.
    let future: BackupListResponse = json::from_value(json::json!({
        "ok": true,
        "count": 0,
        "archives": [],
        "future_field": 1
    }))
    .expect("a response stays permissive");
    assert!(future.ok);
}

// ---------------------------------------------------------------------------------------------
// 12. Retention ordering and prune_excluding
// ---------------------------------------------------------------------------------------------

/// Sets the modification time of `path` to `secs` seconds after the Unix epoch.
fn set_modified(path: &Path, secs: u64) {
    let file = fs::File::options()
        .write(true)
        .open(path)
        .expect("open the archive to set its mtime");
    let when = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    file.set_modified(when).expect("set the mtime");
}

#[test]
fn store_orders_by_the_name_timestamp_and_prune_excluding_protects_the_named_archive() {
    let dir = TempDir::new("store-retention");
    let store = BackupStore::new(dir.path().join("store"), 1).expect("open store");
    let base = fixed_time();
    let oldest = store.next_name(
        base.checked_sub_signed(Duration::milliseconds(1))
            .expect("timestamp in range"),
    );
    let middle = store.next_name(base);
    let newest = store.next_name(
        base.checked_add_signed(Duration::milliseconds(1))
            .expect("timestamp in range"),
    );
    for name in [&oldest, &middle, &newest] {
        store.write_atomic(name, b"x").expect("write archive");
    }
    // The modification times contradict the names, as they would after a backwards clock step or
    // an offsite copy that touched every archive.
    set_modified(&store.root().join(&newest), 1_600_000_000);
    set_modified(&store.root().join(&middle), 1_650_000_000);
    set_modified(&store.root().join(&oldest), 1_700_000_000);

    let listed: Vec<String> = store
        .list()
        .expect("list the store")
        .into_iter()
        .map(|summary| summary.name)
        .collect();
    assert_eq!(listed, vec![newest.clone(), middle.clone(), oldest.clone()]);

    // Retention keeps the newest by name; the protected archive is never deleted even though it
    // sorts last, so a create can never prune the archive it just reported.
    let deleted = store
        .prune_excluding(Some(oldest.as_str()))
        .expect("prune excluding the protected archive");
    assert_eq!(deleted, vec![middle.clone()]);
    assert!(store.root().join(oldest.as_str()).is_file());
    assert!(store.root().join(newest.as_str()).is_file());
    assert!(!store.root().join(middle.as_str()).exists());

    // prune() delegates with no protected name.
    let deleted = store.prune().expect("prune");
    assert_eq!(deleted, vec![oldest.clone()]);
    assert!(store.root().join(newest.as_str()).is_file());
    assert!(!store.root().join(oldest.as_str()).exists());
}

#[test]
fn store_falls_back_to_the_mtime_for_a_name_without_a_timestamp() {
    let dir = TempDir::new("store-foreign-name");
    let store = BackupStore::new(dir.path().join("store"), 5).expect("open store");
    let generated = store.next_name(fixed_time());
    let handwritten = "totem-backup-handwritten.totembak".to_string();
    store.write_atomic(&generated, b"x").expect("write");
    store.write_atomic(&handwritten, b"x").expect("write");
    set_modified(&store.root().join(&generated), 1_600_000_000);
    set_modified(&store.root().join(&handwritten), 1_700_000_000);

    let listed: Vec<String> = store
        .list()
        .expect("list the store")
        .into_iter()
        .map(|summary| summary.name)
        .collect();
    // The hand-placed file has no parseable timestamp, so its modification time decides: it is
    // newer than the generated name's embedded timestamp and therefore comes first.
    assert_eq!(listed, vec![handwritten, generated]);
}

