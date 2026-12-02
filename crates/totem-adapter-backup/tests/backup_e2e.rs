//! End-to-end proof for `totem-adapter-backup` over the real `totem-core` bus.
//!
//! Every assertion in this file goes through [`TestHarness`] and [`AdapterApp`]: requests are
//! submitted on [`BACKUP_THING_PATH`] as `PrincipalId::root()`, the adapter answers with correlated
//! responses, and nothing calls an internal function of the crate except the pure helpers used to
//! compute expected digests.
//!
//! What it proves:
//!
//! 1. a full create / list / verify round trip over the bus, with the authenticated manifest
//!    matching every source file byte for byte, including the SQLite `-wal` and `-shm` sidecars;
//! 2. the retained `backup.status@1` fact reports an idle adapter and the configured inventory;
//! 3. a single flipped byte inside the archive file makes both verify and restore fail closed;
//! 4. an unknown key id is refused with `unknown_key_id` and never touches the store;
//! 5. restore into a fresh directory is byte-identical and mode 0600, and the overwrite rule is
//!    enforced on a second restore into the same directory;
//! 6. `dry_run` reports the file list and writes nothing;
//! 7. retention pruning keeps only the newest archives, deletes the pruned files and never deletes
//!    the archive it just wrote; a request may only *raise* the configured retention;
//! 8. `backup.restore.request@1` is `SafetyClass::Critical`: unpinned it suspends for approval,
//!    pinned it runs without suspending;
//! 9. no passphrase material and no `passphrase` / `password` / `secret` key ever appears on the
//!    bus, for any subscriber;
//! 10. a restore target outside every configured restore root is refused, and so is an unknown
//!     request field (including a misspelled `dry_run`);
//! 11. an empty, missing or file-shaped source root, or a source missing `state.db`, fails closed
//!     and never prunes an existing archive;
//! 12. a request abandoned on a 1 ms deadline keeps the operation lock until its blocking work
//!     finishes, so the next request is serialised behind it instead of running concurrently.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::de::DeserializeOwned;
use serde_json::Value;
use totem_adapter_backup::{
    backup_create_request_name, backup_list_request_name, backup_restore_request_name,
    backup_status_name, backup_verify_request_name, build_backup_app, sha256_hex, BackupConfig,
    BackupCreateRequest, BackupCreateResponse, BackupListRequest, BackupListResponse,
    BackupRestoreRequest, BackupRestoreResponse, BackupStatus, BackupVerifyRequest,
    BackupVerifyResponse, KdfParams, StaticPassphrase, BACKUP_THING_PATH,
};
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::TestHarness;
use totem_core::{
    BusAction, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, PrincipalId,
    PrincipalKind, Route, RouteFilter, SchemaName, SchemaPattern, SubscriberClass,
};
use uuid::Uuid;

/// Opaque key id the adapter is configured with. Key ids are public; only the passphrase is secret.
const KEY_ID: &str = "backup-main";

/// A key id the adapter was never configured with.
const UNKNOWN_KEY_ID: &str = "backup-unknown";

/// An obviously fake planted passphrase. It must never appear on the bus.
const PASSPHRASE: &str = "totem-e2e-test-passphrase-value-0000";

/// The adapter's own principal, derived by `AdapterApp::builder("totem-adapter-backup", ..)`.
const ADAPTER_PRINCIPAL: &str = "/adapters/totem-adapter-backup";

/// A registered human principal used to submit the Critical restore that root then approves.
const OPERATOR_PRINCIPAL: &str = "/principals/operator";

/// Deadline used for every request in this file; generous so no test is timing-flaky.
const REQUEST_DEADLINE_MS: u64 = 20_000;

/// Deadline of the request that is deliberately abandoned mid-operation.
const ABANDONED_DEADLINE_MS: u64 = 1;

/// How long an "absence" assertion waits before concluding nothing arrived.
const ABSENCE_WINDOW: Duration = Duration::from_millis(400);

/// Fixed modification time (seconds after the Unix epoch) used to make store ordering explicit.
const FIXED_MTIME_SECS: u64 = 1_700_000_000;

/// Keys that must never appear in any event payload.
const FORBIDDEN_KEYS: [&str; 3] = ["passphrase", "password", "secret"];

/// Longest substring of the passphrase that is allowed to appear on the bus (exclusive).
const MIN_LEAKED_SUBSTRING: usize = 8;

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// A unique, fully resolved temporary directory that removes itself on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        // `std::env::temp_dir()` may sit behind a symlink (macOS `/var`), and the crate's guards
        // reject any symlink component, so the base is resolved before it is used.
        let raw = std::env::temp_dir();
        let base = fs::canonicalize(&raw).unwrap_or(raw);
        let path = base.join(format!("totem-backup-e2e-{label}-{}", Uuid::now_v7()));
        fs::create_dir_all(&path).expect("the temporary test directory is created");
        let path = fs::canonicalize(&path).expect("the temporary test directory is canonical");
        // Mode 0700: a restore refuses a target whose parent directory is group- or
        // world-writable, so the fixture must not depend on the ambient umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("the temporary test directory is private");
        }
        Self { path }
    }

    fn path(&self) -> &FsPath {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// The source data directory every test archives: relative path and exact bytes.
///
/// `state.db` and `recorder.db` carry their SQLite `-wal` and `-shm` sidecars, which the adapter
/// archives together with the database file.
fn fixture_files() -> Vec<(String, Vec<u8>)> {
    vec![
        (
            "state.db".to_string(),
            b"totem-state-db-fixture-bytes\n".to_vec(),
        ),
        (
            "state.db-wal".to_string(),
            b"totem-state-db-wal-fixture-bytes\n".to_vec(),
        ),
        (
            "state.db-shm".to_string(),
            b"totem-state-db-shm-fixture-bytes\n".to_vec(),
        ),
        ("vault.bin".to_string(), (0u8..64).collect::<Vec<u8>>()),
        (
            "homekit-pairings.json".to_string(),
            br#"{"pairings":[{"path":"/test/thing-a"},{"path":"/test/thing-b"}]}"#.to_vec(),
        ),
        (
            "config/a.json".to_string(),
            br#"{"thing":"/test/thing-a"}"#.to_vec(),
        ),
        (
            "config/nested/b.json".to_string(),
            br#"{"thing":"/test/thing-b"}"#.to_vec(),
        ),
        (
            "config/nested/deep/c.json".to_string(),
            br#"{"thing":"/test/thing-c"}"#.to_vec(),
        ),
        (
            "recorder.db".to_string(),
            b"totem-recorder-db-fixture-bytes\n".to_vec(),
        ),
        (
            "recorder.db-wal".to_string(),
            b"totem-recorder-db-wal-fixture-bytes\n".to_vec(),
        ),
        (
            "recorder.db-shm".to_string(),
            b"totem-recorder-db-shm-fixture-bytes\n".to_vec(),
        ),
    ]
}

/// The bundled relative paths in the deterministic order the archive records them.
fn expected_paths() -> Vec<String> {
    let mut paths: Vec<String> = fixture_files().into_iter().map(|(rel, _)| rel).collect();
    paths.sort();
    paths
}

/// Writes every fixture file below `root`.
fn write_source_tree(root: &FsPath, files: &[(String, Vec<u8>)]) {
    for (rel, bytes) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("a fixture parent directory is created");
        }
        fs::write(&full, bytes).expect("a fixture file is written");
    }
}

/// Returns every file name in `dir`, sorted; an absent directory is reported as empty.
fn dir_entries(dir: &FsPath) -> Vec<String> {
    let mut names: Vec<String> = match fs::read_dir(dir) {
        Ok(reader) => reader
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// Returns every regular file below `root` with its relative path and bytes.
fn snapshot_tree(root: &FsPath) -> BTreeMap<String, Vec<u8>> {
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if !root.exists() {
        return out;
    }
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(reader) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in reader.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map(|rel| rel.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| path.to_string_lossy().into_owned());
                out.insert(rel, fs::read(&path).unwrap_or_default());
            }
        }
    }
    out
}

/// A mounted backup adapter with its own source tree, store and temporary directory.
struct Fixture {
    /// Declared first so the supervisor shuts the adapter down before the directory is removed.
    harness: TestHarness,
    tmp: TempDir,
    source_root: PathBuf,
    store_root: PathBuf,
    adapter_principal: PrincipalId,
}

impl Fixture {
    /// Builds and mounts the adapter with `retention_keep` and the production Argon2id parameters.
    async fn boot(label: &str, retention_keep: usize) -> Self {
        Self::boot_with(label, retention_keep, |_| {}).await
    }

    /// Like [`Fixture::boot`], but runs `pre_mount` against the harness before the adapter mounts.
    ///
    /// `totem-core` only downgrades a non-pinned `Allow` to `Ask` on a `SafetyClass::Critical`
    /// schema when the Thing was mounted *after* the grant was created, so a grant that must
    /// downgrade has to be installed here, before the mount.
    async fn boot_with<F>(label: &str, retention_keep: usize, pre_mount: F) -> Self
    where
        F: FnOnce(&TestHarness),
    {
        let tmp = TempDir::new(label);

        let source_root = tmp.path().join("data");
        fs::create_dir_all(&source_root).expect("the source root is created");
        let source_root = fs::canonicalize(&source_root).expect("the source root is canonical");
        write_source_tree(&source_root, &fixture_files());

        let store_root = tmp.path().join("store");
        fs::create_dir_all(&store_root).expect("the store root is created");
        let store_root = fs::canonicalize(&store_root).expect("the store root is canonical");

        // The bus must exist before the manifest is stamped, so a Critical schema registration is
        // never treated as a newly mounted Thing.
        let harness = TestHarness::new();
        pre_mount(&harness);

        let config = BackupConfig::new(
            source_root.clone(),
            store_root.clone(),
            Arc::new(StaticPassphrase::new(vec![(
                KEY_ID.to_string(),
                PASSPHRASE.to_string(),
            )])),
            vec![KEY_ID.to_string()],
        )
        // Archive creation is held to the production KDF floor, so the fixture uses the default
        // (OWASP baseline) parameters.
        .with_kdf(KdfParams::default())
        .with_retention(retention_keep)
        .with_include_recorder(true)
        // Restore is refused until an operator names at least one restore root.
        .with_restore_roots(vec![tmp.path().to_path_buf()]);

        let app = build_backup_app(config).expect("the backup adapter app is built");
        harness
            .mount_app(app)
            .await
            .expect("the backup adapter becomes ready");

        let adapter_principal =
            PrincipalId::new(ADAPTER_PRINCIPAL).expect("the adapter principal is valid");

        Self {
            harness,
            tmp,
            source_root,
            store_root,
            adapter_principal,
        }
    }

    fn base(&self) -> &FsPath {
        self.tmp.path()
    }

    /// Submits a request on the backup Thing as root with a generous deadline.
    async fn send(&self, schema: SchemaName, payload: Value) -> Event {
        self.send_with_deadline(schema, payload, REQUEST_DEADLINE_MS)
            .await
    }

    /// Submits a request on the backup Thing as root with an explicit `deadline_ms`.
    async fn send_with_deadline(
        &self,
        schema: SchemaName,
        payload: Value,
        deadline_ms: u64,
    ) -> Event {
        self.harness
            .request_as(
                &PrincipalId::root(),
                BACKUP_THING_PATH,
                schema,
                payload,
                deadline_ms,
            )
            .await
            .expect("the request round trip completes")
    }

    /// Builds a `backup.create.request@1` payload.
    fn create_payload(label: Option<&str>, retention_keep: Option<u32>) -> Value {
        serde_json::to_value(BackupCreateRequest {
            key_id: KEY_ID.to_string(),
            label: label.map(str::to_string),
            include_recorder: Some(true),
            retention_keep,
        })
        .expect("the create payload encodes")
    }

    /// Pins only the adapter side of the Critical restore schema, leaving root's `Request` grant
    /// on a path glob so an unpinned Critical request still suspends for approval.
    fn pin_adapter_restore(&self) {
        self.harness
            .pin_adapter_critical_thing(
                &self.adapter_principal,
                BACKUP_THING_PATH,
                backup_restore_request_name(),
            )
            .expect("the adapter Critical grants are pinned");
    }

    /// Pins every grant the Critical restore schema needs, so a restore never suspends.
    fn pin_restore(&self) {
        self.harness
            .pin_path(
                &PrincipalId::root(),
                BusAction::Request,
                BACKUP_THING_PATH,
                SchemaPattern::Exact(backup_restore_request_name()),
            )
            .expect("root's Critical request grant is pinned");
        self.pin_adapter_restore();
    }

    /// Sends `backup.create.request@1` and returns the typed success response.
    async fn create(&self, label: Option<&str>) -> BackupCreateResponse {
        self.create_with_retention(label, None).await
    }

    /// Sends `backup.create.request@1` with an explicit `retention_keep` and returns the typed
    /// success response.
    async fn create_with_retention(
        &self,
        label: Option<&str>,
        retention_keep: Option<u32>,
    ) -> BackupCreateResponse {
        let event = self
            .send(
                backup_create_request_name(),
                Self::create_payload(label, retention_keep),
            )
            .await;
        ok_response(&event, &backup_create_request_name(), "backup.create")
    }

    /// Sends `backup.list.request@1` and returns the typed success response.
    async fn list(&self) -> BackupListResponse {
        let payload =
            serde_json::to_value(BackupListRequest {}).expect("the list payload encodes");
        let event = self.send(backup_list_request_name(), payload).await;
        ok_response(&event, &backup_list_request_name(), "backup.list")
    }

    /// Sends `backup.verify.request@1` and returns the typed success response.
    async fn verify(&self, archive: &str) -> BackupVerifyResponse {
        let payload = serde_json::to_value(BackupVerifyRequest {
            key_id: KEY_ID.to_string(),
            archive: archive.to_string(),
        })
        .expect("the verify payload encodes");
        let event = self.send(backup_verify_request_name(), payload).await;
        ok_response(&event, &backup_verify_request_name(), "backup.verify")
    }

    /// Builds a `backup.restore.request@1` payload.
    fn restore_payload(
        archive: &str,
        target: &FsPath,
        overwrite: bool,
        dry_run: bool,
    ) -> Value {
        serde_json::to_value(BackupRestoreRequest {
            key_id: KEY_ID.to_string(),
            archive: archive.to_string(),
            target_dir: target.display().to_string(),
            overwrite,
            dry_run,
        })
        .expect("the restore payload encodes")
    }
}

/// Asserts `event` is a correlated success response for `schema` and decodes its payload.
fn ok_response<T: DeserializeOwned>(event: &Event, schema: &SchemaName, what: &str) -> T {
    assert!(
        matches!(event.kind, EventKind::Response { .. }),
        "{what}: expected a correlated Response, got {:?} (schema {}, payload {})",
        event.kind,
        event.schema,
        event.payload
    );
    assert_eq!(
        &event.schema, schema,
        "{what}: unexpected response schema (payload {})",
        event.payload
    );
    serde_json::from_value::<T>(event.payload.clone()).unwrap_or_else(|err| {
        panic!(
            "{what}: the response payload did not decode: {err}; payload {}",
            event.payload
        )
    })
}

/// Asserts `event` is a failure and returns the `adapter.error@1` code, or a bus-rejection marker.
fn failure_code(event: &Event, what: &str) -> String {
    match &event.kind {
        EventKind::Rejection { reason, .. } => format!("bus_rejection:{reason:?}"),
        EventKind::Response { .. } => {
            assert_eq!(
                event.schema,
                sdk_schemas::adapter_error(),
                "{what}: a failing request must answer with adapter.error@1 (payload {})",
                event.payload
            );
            assert_eq!(
                event.payload["ok"],
                Value::Bool(false),
                "{what}: an adapter.error@1 payload must carry ok=false (payload {})",
                event.payload
            );
            event.payload["code"]
                .as_str()
                .unwrap_or_else(|| {
                    panic!("{what}: adapter.error@1 without a code: {}", event.payload)
                })
                .to_string()
        }
        other => panic!("{what}: expected a failure, got {other:?} (payload {})", event.payload),
    }
}

/// Asserts every manifest entry of a verify response matches the source file byte for byte.
fn assert_manifest_matches_source(fixture: &Fixture, verify: &BackupVerifyResponse) {
    let manifest_paths: Vec<String> = verify
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(
        manifest_paths,
        expected_paths(),
        "the authenticated manifest must list every bundled file, sorted"
    );

    let mut total: u64 = 0;
    for entry in &verify.files {
        let source = fs::read(fixture.source_root.join(&entry.path))
            .unwrap_or_else(|err| panic!("the source file '{}' is readable: {err}", entry.path));
        assert_eq!(
            entry.size,
            u64::try_from(source.len()).expect("the fixture size fits in u64"),
            "manifest size for '{}' must match the source file",
            entry.path
        );
        assert_eq!(
            entry.sha256,
            sha256_hex(&source),
            "manifest digest for '{}' must match the source file",
            entry.path
        );
        assert_eq!(entry.sha256.len(), 64, "a SHA-256 digest is 64 hex characters");
        total = total.saturating_add(entry.size);
    }
    assert_eq!(
        verify.total_bytes, total,
        "the verified total must equal the sum of the manifest sizes"
    );
    assert_eq!(
        usize::try_from(verify.file_count).expect("the file count fits in usize"),
        verify.files.len(),
        "the header file count must equal the manifest length"
    );
}

/// Asserts every fixture file exists below `target`, byte-identical and mode 0600 on unix.
fn assert_restored_tree(target: &FsPath) {
    let files = fixture_files();
    let mut total: u64 = 0;
    for (rel, expected) in &files {
        let full = target.join(rel);
        let actual = fs::read(&full)
            .unwrap_or_else(|err| panic!("the restored file '{rel}' is readable: {err}"));
        assert_eq!(
            &actual, expected,
            "the restored file '{rel}' must be byte-identical to the source"
        );
        total = total.saturating_add(u64::try_from(expected.len()).expect("size fits in u64"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&full)
                .expect("the restored file has metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the restored file '{rel}' must be mode 0600");
        }
    }
    assert!(total > 0, "the fixture tree is not empty");
}

/// Collects every object key inside `value`.
fn collect_keys(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                out.push(key.clone());
                collect_keys(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_keys(item, out);
            }
        }
        _ => {}
    }
}

/// Every substring of `passphrase` longer than [`MIN_LEAKED_SUBSTRING`] characters.
///
/// A longer leak always contains a window of exactly `MIN_LEAKED_SUBSTRING + 1` bytes, so checking
/// the windows is both necessary and sufficient.
fn passphrase_needles(passphrase: &str) -> Vec<String> {
    let window = MIN_LEAKED_SUBSTRING + 1;
    let bytes = passphrase.as_bytes();
    if bytes.len() < window {
        return vec![passphrase.to_string()];
    }
    bytes
        .windows(window)
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

/// Sets the modification time of `path` to `secs` seconds after the Unix epoch.
///
/// The store orders archives by modification time first, so pinning it explicitly makes a
/// retention assertion independent of the filesystem timestamp granularity and of wall-clock
/// sleeps.
fn set_modified(path: &FsPath, secs: u64) {
    let file = fs::File::options()
        .write(true)
        .open(path)
        .unwrap_or_else(|err| panic!("the archive '{}' is opened for its mtime: {err}", path.display()));
    let when = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    file.set_modified(when)
        .unwrap_or_else(|err| panic!("the mtime of '{}' is set: {err}", path.display()));
}

/// Waits until `dir` holds exactly `expected` entries, or gives up after `timeout`.
async fn wait_for_entry_count(dir: &FsPath, expected: usize, timeout: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let count = dir_entries(dir).len();
        if count == expected || tokio::time::Instant::now() >= deadline {
            return count;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// 1 + 2. Create, list and verify over the bus.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_list_and_verify_round_trip_over_the_bus() {
    let fixture = Fixture::boot("round-trip", 5).await;
    assert_eq!(
        dir_entries(&fixture.store_root),
        Vec::<String>::new(),
        "the store starts empty"
    );

    let created = fixture.create(Some("e2e-round-trip")).await;

    assert!(created.ok, "the create response must report ok=true");
    assert!(
        created.archive.ends_with(".totembak"),
        "the archive name must end with .totembak, got '{}'",
        created.archive
    );
    assert_eq!(created.format_version, 1, "the container format version");
    assert_eq!(
        created.included,
        expected_paths(),
        "the response must list every bundled file, config expanded recursively and sorted"
    );
    assert_eq!(
        usize::try_from(created.file_count).expect("the file count fits in usize"),
        created.included.len(),
        "file_count must cover every bundled file"
    );
    assert!(
        created.skipped.is_empty(),
        "nothing in the bundle is missing, got {:?}",
        created.skipped
    );
    assert!(
        created.pruned.is_empty(),
        "the first create prunes nothing, got {:?}",
        created.pruned
    );
    assert!(created.archive_bytes > 0, "the written archive is not empty");
    assert_eq!(
        created.manifest_sha256.len(),
        64,
        "the manifest digest is 64 hex characters"
    );
    assert!(
        created
            .manifest_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "the manifest digest is lowercase hex, got '{}'",
        created.manifest_sha256
    );

    let on_disk = fs::metadata(fixture.store_root.join(&created.archive))
        .expect("the archive file exists in the store");
    assert_eq!(
        on_disk.len(),
        created.archive_bytes,
        "archive_bytes must equal the size of the file on disk"
    );

    let listed = fixture.list().await;
    assert!(listed.ok, "the list response must report ok=true");
    assert_eq!(listed.count, 1, "exactly one archive is in the store");
    assert_eq!(listed.archives.len(), 1, "one archive summary is returned");
    assert_eq!(listed.archives[0].name, created.archive);
    assert_eq!(listed.archives[0].size_bytes, created.archive_bytes);

    let verified = fixture.verify(&created.archive).await;
    assert!(verified.ok, "the verify response must report ok=true");
    assert_eq!(verified.archive, created.archive);
    assert_eq!(verified.format_version, 1);
    assert_eq!(
        verified.manifest_sha256, created.manifest_sha256,
        "verify must report the digest the create sealed into the header"
    );
    assert_manifest_matches_source(&fixture, &verified);
}

// ---------------------------------------------------------------------------------------------
// 3. The retained backup.status@1 fact.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_status_fact_reports_an_idle_adapter_and_the_configured_inventory() {
    let fixture = Fixture::boot("status", 5).await;
    // Drop the initial status fact emitted by `on_init` so the next one is caused by the create.
    fixture.harness.drain_events();

    let created = fixture.create(Some("e2e-status")).await;

    let fact = fixture
        .harness
        .next_fact_matching(
            BACKUP_THING_PATH,
            backup_status_name(),
            Duration::from_secs(10),
        )
        .await
        .expect("a backup.status@1 fact arrives after a create");

    let status: BackupStatus =
        serde_json::from_value(fact.payload.clone()).expect("the status payload decodes");
    assert_eq!(status.state, "idle", "a finished create reports idle");
    assert_eq!(
        status.archive_count, 1,
        "one archive is in the store after one create"
    );
    assert_eq!(status.retention_keep, 5, "the configured retention count");
    assert_eq!(status.format_version, 1, "the container format version");
    assert!(status.source_root_present, "the source root exists");
    assert_eq!(
        status.last_backup_at,
        Some(created.created_at),
        "the status reports the creation timestamp of the newest archive"
    );
    assert!(
        status.last_error.is_none(),
        "a successful create clears the recorded failure"
    );
}

// ---------------------------------------------------------------------------------------------
// 4. Tamper detection.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flipped_byte_makes_verify_and_restore_fail_closed() {
    let fixture = Fixture::boot("tamper", 5).await;
    fixture.pin_restore();

    let created = fixture.create(Some("e2e-tamper")).await;
    let archive_path = fixture.store_root.join(&created.archive);

    // Flip one byte inside the last third of the archive file, on disk.
    let mut bytes = fs::read(&archive_path).expect("the archive file is readable");
    let len = bytes.len();
    assert!(len > 32, "the archive is large enough to tamper with");
    let index = (len * 2) / 3;
    bytes[index] ^= 0x01;
    fs::write(&archive_path, &bytes).expect("the tampered archive is written back");

    let verify_payload = serde_json::to_value(BackupVerifyRequest {
        key_id: KEY_ID.to_string(),
        archive: created.archive.clone(),
    })
    .expect("the verify payload encodes");
    let verify_event = fixture.send(backup_verify_request_name(), verify_payload).await;
    let verify_code = failure_code(&verify_event, "verify of a tampered archive");
    assert!(
        matches!(
            verify_code.as_str(),
            "auth_failed" | "integrity_mismatch" | "malformed_archive"
        ),
        "verify of a tampered archive must fail closed with an integrity code, got '{verify_code}'"
    );

    let target = fixture.base().join("tamper-target");
    assert!(
        !target.exists(),
        "the restore target must not exist before the attempt"
    );
    let restore_event = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, false, false),
        )
        .await;
    let restore_code = failure_code(&restore_event, "restore of a tampered archive");
    assert!(
        matches!(
            restore_code.as_str(),
            "auth_failed" | "integrity_mismatch" | "malformed_archive"
        ),
        "restore of a tampered archive must fail closed with an integrity code, got '{restore_code}'"
    );
    assert!(
        !target.exists(),
        "a failed restore must not create the target directory"
    );
    assert_eq!(
        dir_entries(fixture.base()),
        {
            let mut names = vec!["data".to_string(), "store".to_string()];
            names.sort();
            names
        },
        "a failed restore must leave no staging directory behind"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. An unknown key id.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_key_id_is_refused_and_leaves_the_store_untouched() {
    let fixture = Fixture::boot("unknown-key", 5).await;

    let good = fixture.create(Some("e2e-known-key")).await;
    let good_path = fixture.store_root.join(&good.archive);
    let before = fs::read(&good_path).expect("the known archive is readable");
    let entries_before = dir_entries(&fixture.store_root);

    let payload = serde_json::to_value(BackupCreateRequest {
        key_id: UNKNOWN_KEY_ID.to_string(),
        label: Some("e2e-unknown-key".to_string()),
        include_recorder: Some(true),
        retention_keep: None,
    })
    .expect("the create payload encodes");
    let event = fixture.send(backup_create_request_name(), payload).await;
    let code = failure_code(&event, "create with an unknown key id");
    assert_eq!(
        code, "unknown_key_id",
        "an unconfigured key id must be refused with unknown_key_id"
    );

    assert_eq!(
        dir_entries(&fixture.store_root),
        entries_before,
        "a refused create must not add an archive"
    );
    assert_eq!(
        fs::read(&good_path).expect("the known archive is still readable"),
        before,
        "a refused create must not modify an existing archive"
    );

    let listed = fixture.list().await;
    assert_eq!(listed.count, 1, "the store still holds exactly one archive");
    assert_eq!(listed.archives[0].name, good.archive);
}

// ---------------------------------------------------------------------------------------------
// 6. Restore into a fresh directory, and the overwrite rule.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_into_a_fresh_directory_is_byte_identical_and_enforces_overwrite() {
    let fixture = Fixture::boot("restore", 5).await;
    fixture.pin_restore();

    let created = fixture.create(Some("e2e-restore")).await;

    // The target lives outside both the source root and the store root, and does not exist yet:
    // the adapter refuses to replace anything that already exists unless overwrite is requested.
    let target = fixture.base().join("restore-target");
    assert!(!target.exists(), "the fresh restore target does not exist yet");

    let event = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, false, false),
        )
        .await;
    let restored: BackupRestoreResponse =
        ok_response(&event, &backup_restore_request_name(), "restore into a fresh directory");

    assert!(restored.ok, "the restore response must report ok=true");
    assert!(!restored.dry_run, "this was a real restore");
    assert_eq!(restored.archive, created.archive);
    assert_eq!(
        restored.restored_files,
        expected_paths(),
        "the response lists every restored file, sorted"
    );
    assert_eq!(restored.manifest_sha256, created.manifest_sha256);
    assert_restored_tree(&target);

    // A second restore into the now-populated target without overwrite is refused and changes
    // nothing.
    let populated = snapshot_tree(&target);
    assert!(
        !populated.is_empty(),
        "the first restore populated the target"
    );

    let rejected = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, false, false),
        )
        .await;
    let code = failure_code(&rejected, "restore without overwrite into a populated target");
    assert_eq!(
        code, "restore_target_rejected",
        "restoring over an existing target without overwrite must be refused"
    );
    assert_eq!(
        snapshot_tree(&target),
        populated,
        "a refused restore must leave the target untouched"
    );

    // With overwrite the same restore succeeds and the tree is identical again.
    let overwritten = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, true, false),
        )
        .await;
    let again: BackupRestoreResponse =
        ok_response(&overwritten, &backup_restore_request_name(), "restore with overwrite");
    assert!(again.ok, "the overwrite restore must report ok=true");
    assert_eq!(again.restored_files, expected_paths());
    assert_restored_tree(&target);
    assert_eq!(
        snapshot_tree(&target),
        populated,
        "an overwrite restore reproduces exactly the archived tree"
    );
}

// ---------------------------------------------------------------------------------------------
// 7. Dry run.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_reports_the_file_list_and_writes_nothing() {
    let fixture = Fixture::boot("dry-run", 5).await;
    fixture.pin_restore();

    let created = fixture.create(Some("e2e-dry-run")).await;

    // (a) A target that does not exist must still not exist afterwards.
    let absent = fixture.base().join("dry-run-absent");
    let event = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &absent, false, true),
        )
        .await;
    let dry: BackupRestoreResponse =
        ok_response(&event, &backup_restore_request_name(), "dry run into an absent target");
    assert!(dry.ok, "a dry run reports ok=true");
    assert!(dry.dry_run, "the response marks the run as a dry run");
    assert_eq!(
        dry.restored_files,
        expected_paths(),
        "a dry run reports the file list it would restore, sorted"
    );
    assert_eq!(dry.manifest_sha256, created.manifest_sha256);
    assert!(
        !absent.exists(),
        "a dry run must not create the target directory"
    );

    // (b) An existing empty target must stay empty.
    let existing = fixture.base().join("dry-run-existing");
    fs::create_dir_all(&existing).expect("the dry-run target is created");
    let existing = fs::canonicalize(&existing).expect("the dry-run target is canonical");
    let event = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &existing, false, true),
        )
        .await;
    let dry_existing: BackupRestoreResponse = ok_response(
        &event,
        &backup_restore_request_name(),
        "dry run into an empty target",
    );
    assert!(dry_existing.dry_run, "the response marks the run as a dry run");
    assert_eq!(dry_existing.restored_files, expected_paths());
    assert_eq!(
        dir_entries(&existing),
        Vec::<String>::new(),
        "a dry run must write nothing into an existing target"
    );
}

// ---------------------------------------------------------------------------------------------
// 8. Retention pruning.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retention_pruning_keeps_only_the_newest_archives() {
    let fixture = Fixture::boot("retention", 2).await;

    let first = fixture.create(Some("e2e-retention-1")).await;
    assert!(
        first.pruned.is_empty(),
        "the first create prunes nothing, got {:?}",
        first.pruned
    );
    // The modification times are pinned explicitly, so the newest-first ordering of the store
    // does not depend on the filesystem timestamp granularity or on a sleep.
    set_modified(
        &fixture.store_root.join(&first.archive),
        FIXED_MTIME_SECS,
    );

    let second = fixture.create(Some("e2e-retention-2")).await;
    assert!(
        second.pruned.is_empty(),
        "the second create is still within retention, got {:?}",
        second.pruned
    );
    set_modified(
        &fixture.store_root.join(&second.archive),
        FIXED_MTIME_SECS + 1,
    );

    let third = fixture.create(Some("e2e-retention-3")).await;
    assert_eq!(
        third.pruned,
        vec![first.archive.clone()],
        "the third create must prune the oldest archive"
    );
    assert!(
        !fixture.store_root.join(&first.archive).exists(),
        "the pruned archive file must be gone from disk"
    );
    assert!(
        fixture.store_root.join(&third.archive).is_file(),
        "pruning must never delete the archive it just wrote"
    );

    let listed = fixture.list().await;
    assert_eq!(listed.count, 2, "retention keeps exactly two archives");
    assert_eq!(listed.archives.len(), 2);
    let mut remaining: Vec<String> = listed
        .archives
        .iter()
        .map(|summary| summary.name.clone())
        .collect();
    remaining.sort();
    assert_eq!(
        remaining,
        {
            let mut expected = vec![second.archive.clone(), third.archive.clone()];
            expected.sort();
            expected
        },
        "the two newest archives survive pruning"
    );
    for name in &remaining {
        assert!(
            fixture.store_root.join(name).is_file(),
            "the retained archive '{name}' is still on disk"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_request_may_only_raise_the_configured_retention() {
    let fixture = Fixture::boot("retention-raise", 2).await;

    let first = fixture.create(Some("e2e-raise-1")).await;
    set_modified(&fixture.store_root.join(&first.archive), FIXED_MTIME_SECS);

    // A `Standard` create request asks for a retention of one; the operator's two must win.
    let second = fixture
        .create_with_retention(Some("e2e-raise-2"), Some(1))
        .await;
    assert!(
        second.pruned.is_empty(),
        "a request must not be able to shorten the retention, got {:?}",
        second.pruned
    );
    set_modified(
        &fixture.store_root.join(&second.archive),
        FIXED_MTIME_SECS + 1,
    );

    let third = fixture
        .create_with_retention(Some("e2e-raise-3"), Some(1))
        .await;
    assert_eq!(
        third.pruned,
        vec![first.archive.clone()],
        "only the oldest archive may be pruned"
    );

    let listed = fixture.list().await;
    assert_eq!(
        listed.count, 2,
        "the configured retention of two still holds"
    );

    // Zero is refused and writes nothing.
    let before = dir_entries(&fixture.store_root);
    let event = fixture
        .send(
            backup_create_request_name(),
            Fixture::create_payload(Some("e2e-raise-zero"), Some(0)),
        )
        .await;
    assert_eq!(
        failure_code(&event, "create with retention_keep 0"),
        "request_rejected"
    );
    assert_eq!(
        dir_entries(&fixture.store_root),
        before,
        "a refused create must not add an archive"
    );
}

// ---------------------------------------------------------------------------------------------
// 8b. Fail-closed source checks.
// ---------------------------------------------------------------------------------------------

/// Asserts a create fails closed with `request_rejected` and leaves the store exactly as it was.
async fn assert_create_fails_closed(fixture: &Fixture, what: &str) {
    let before = dir_entries(&fixture.store_root);
    let event = fixture
        .send(
            backup_create_request_name(),
            Fixture::create_payload(Some("e2e-fail-closed"), None),
        )
        .await;
    assert_eq!(
        failure_code(&event, what),
        "request_rejected",
        "{what}: the create must fail closed"
    );
    assert_eq!(
        dir_entries(&fixture.store_root),
        before,
        "{what}: a failed create must neither write nor prune"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_absent_source_root_fails_closed_and_prunes_nothing() {
    let fixture = Fixture::boot("source-absent", 1).await;
    let good = fixture.create(Some("e2e-good")).await;
    assert!(good.pruned.is_empty());

    fs::remove_dir_all(&fixture.source_root).expect("the source root is removed");
    assert_create_fails_closed(&fixture, "create with an absent source root").await;
    assert!(
        fixture.store_root.join(&good.archive).is_file(),
        "the existing archive must survive a failed create"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_root_that_is_a_file_fails_closed() {
    let fixture = Fixture::boot("source-file", 1).await;
    let good = fixture.create(Some("e2e-good")).await;

    fs::remove_dir_all(&fixture.source_root).expect("the source root is removed");
    fs::write(&fixture.source_root, b"not a directory").expect("a file replaces the source root");
    assert_create_fails_closed(&fixture, "create with a file-shaped source root").await;
    assert!(fixture.store_root.join(&good.archive).is_file());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_missing_state_db_fails_closed() {
    let fixture = Fixture::boot("source-mandatory", 1).await;
    let good = fixture.create(Some("e2e-good")).await;

    fs::remove_file(fixture.source_root.join("state.db")).expect("state.db is removed");
    fs::remove_file(fixture.source_root.join("state.db-wal")).expect("state.db-wal is removed");
    fs::remove_file(fixture.source_root.join("state.db-shm")).expect("state.db-shm is removed");
    assert_create_fails_closed(&fixture, "create without state.db").await;
    assert!(fixture.store_root.join(&good.archive).is_file());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_source_root_fails_closed() {
    let fixture = Fixture::boot("source-empty", 1).await;
    let good = fixture.create(Some("e2e-good")).await;

    fs::remove_dir_all(&fixture.source_root).expect("the source root is removed");
    fs::create_dir_all(&fixture.source_root).expect("an empty source root is created");
    assert_create_fails_closed(&fixture, "create with an empty source root").await;
    assert!(fixture.store_root.join(&good.archive).is_file());
}

// ---------------------------------------------------------------------------------------------
// 8c. Restore confinement and unknown request fields.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_target_outside_every_restore_root_is_refused() {
    let fixture = Fixture::boot("restore-outside", 5).await;
    fixture.pin_restore();

    let created = fixture.create(Some("e2e-outside")).await;
    let outside = TempDir::new("outside-root");
    let target = outside.path().join("restore-target");

    let event = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, true, false),
        )
        .await;
    assert_eq!(
        failure_code(&event, "restore outside every restore root"),
        "restore_target_rejected"
    );
    assert!(
        !target.exists(),
        "a refused restore must not create the target"
    );
    assert_eq!(
        dir_entries(outside.path()),
        Vec::<String>::new(),
        "a refused restore must leave the outside directory untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_request_field_is_rejected() {
    let fixture = Fixture::boot("unknown-field", 5).await;
    fixture.pin_restore();

    let created = fixture.create(Some("e2e-unknown-field")).await;

    // A misspelled option on a Standard request.
    let mut payload = Fixture::create_payload(Some("e2e-unknown-field-2"), None);
    payload
        .as_object_mut()
        .expect("the create payload is an object")
        .insert("retentionKeep".to_string(), Value::from(1));
    let event = fixture.send(backup_create_request_name(), payload).await;
    assert_eq!(
        failure_code(&event, "create with an unknown field"),
        "invalid_payload"
    );

    // A misspelled `dry_run` on the Critical restore must never deserialise as a real,
    // overwriting restore.
    let target = fixture.base().join("unknown-field-target");
    let mut restore_payload = Fixture::restore_payload(&created.archive, &target, true, false);
    restore_payload
        .as_object_mut()
        .expect("the restore payload is an object")
        .insert("dryRun".to_string(), Value::Bool(true));
    let event = fixture
        .send(backup_restore_request_name(), restore_payload)
        .await;
    assert_eq!(
        failure_code(&event, "restore with a misspelled dry_run"),
        "invalid_payload"
    );
    assert!(
        !target.exists(),
        "a rejected restore payload must not touch the filesystem"
    );
}

// ---------------------------------------------------------------------------------------------
// 8d. An abandoned request keeps the operation lock.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_request_keeps_the_operation_lock_until_its_work_finishes() {
    let fixture = Fixture::boot("deadline", 5).await;

    // Warm the runtime and the code paths, so the abandoned handler reaches its blocking task.
    let warmup = fixture.create(Some("e2e-deadline-warmup")).await;
    assert!(warmup.ok);

    let mut serialised = false;
    for attempt in 0..3u32 {
        let before = dir_entries(&fixture.store_root).len();

        // The SDK abandons this handler future after 1 ms while its blocking task keeps writing.
        let _abandoned = fixture
            .send_with_deadline(
                backup_create_request_name(),
                Fixture::create_payload(Some("e2e-deadline-abandoned"), None),
                ABANDONED_DEADLINE_MS,
            )
            .await;

        // The next request must be serialised behind the abandoned one: either it is still
        // refused while the lock is held, or it runs after the abandoned operation finished and
        // therefore sees the archive that operation wrote.
        let probe = fixture.list().await;
        let settled = wait_for_entry_count(&fixture.store_root, before + 1, Duration::from_secs(10))
            .await;

        if settled == before + 1 && probe.count == before + 1 {
            serialised = true;
            break;
        }
        assert_no_concurrent_run(attempt, before, probe.count, settled);
    }

    assert!(
        serialised,
        "a request that follows an abandoned operation must never run concurrently with it"
    );
}

/// Records why an attempt did not prove serialisation.
///
/// The only way an attempt can fail while the adapter is correct is when the abandoned handler
/// was dropped before it ever took the operation lock, which is why the scenario is retried.
fn assert_no_concurrent_run(attempt: u32, before: usize, listed: usize, settled: usize) {
    assert!(
        listed <= before + 1 && settled <= before + 1,
        "attempt {attempt}: an operation ran concurrently with the abandoned one \
         (store held {before} archives, the probe listed {listed}, the store settled at {settled})"
    );
}

// ---------------------------------------------------------------------------------------------
// 9. SafetyClass::Critical: unpinned suspends, pinned does not.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unpinned_critical_restore_suspends_for_approval_and_then_succeeds() {
    // `totem-core` forbids self-approval, so a registered human principal submits the restore and
    // root approves it. Its `Request` grant is installed before the mount and stays on a path glob,
    // so the Critical restore schema downgrades to Ask.
    let operator = PrincipalId::new(OPERATOR_PRINCIPAL).expect("the operator principal is valid");
    let fixture = Fixture::boot_with("ask", 5, |harness| {
        let registered = harness
            .register_principal(
                OPERATOR_PRINCIPAL,
                PrincipalKind::Human,
                SubscriberClass::Standard,
            )
            .expect("the operator principal registers");
        assert_eq!(registered, operator);
        harness
            .allow(
                &operator,
                BusAction::Request,
                "/adapters/backup/**",
                SchemaPattern::Exact(backup_restore_request_name()),
            )
            .expect("the operator's unpinned request grant");
    })
    .await;

    // Only the adapter side is pinned; the requester's grant is deliberately not.
    fixture.pin_adapter_restore();
    // The response itself is Critical, so receiving it needs a Thing-pinned Receive grant.
    fixture
        .harness
        .pin_path(
            &operator,
            BusAction::Receive,
            BACKUP_THING_PATH,
            SchemaPattern::Exact(backup_restore_request_name()),
        )
        .expect("the operator's pinned receive grant");

    let created = fixture.create(Some("e2e-ask")).await;
    let target = fixture.base().join("ask-target");

    let pending = fixture
        .harness
        .assert_ask_required(
            &operator,
            BACKUP_THING_PATH,
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, false, false),
        )
        .await;

    assert_eq!(pending.ask().schema, backup_restore_request_name());
    assert_eq!(pending.ask().path.as_str(), BACKUP_THING_PATH);
    assert_eq!(pending.ask().principal, operator);
    assert!(
        !target.exists(),
        "nothing may be written while the Ask is suspended"
    );

    let approved = pending
        .approve()
        .await
        .expect("the approved request completes");
    let restored: BackupRestoreResponse = ok_response(
        &approved,
        &backup_restore_request_name(),
        "approved Critical restore",
    );
    assert!(restored.ok, "the approved restore reports ok=true");
    assert_eq!(restored.restored_files, expected_paths());
    assert_restored_tree(&target);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_critical_restore_succeeds_without_suspending() {
    let fixture = Fixture::boot("pinned", 5).await;
    fixture.pin_restore();

    let created = fixture.create(Some("e2e-pinned")).await;
    let target = fixture.base().join("pinned-target");

    // Watch for a `grant.ask@1` on the bus path before the request is submitted.
    let ask_sub = fixture.harness.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(Path::new("/system/bus").expect("the bus path is valid")),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ));

    let event = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, false, false),
        )
        .await;
    let restored: BackupRestoreResponse = ok_response(
        &event,
        &backup_restore_request_name(),
        "pinned Critical restore",
    );
    assert!(restored.ok, "the pinned restore reports ok=true");
    assert_eq!(restored.restored_files, expected_paths());
    assert_restored_tree(&target);

    assert_eq!(
        fixture.harness.bus().pending_ask_count(),
        0,
        "a pinned Critical restore must never leave a pending Ask"
    );
    let asked = tokio::time::timeout(ABSENCE_WINDOW, ask_sub.recv())
        .await
        .is_ok();
    assert!(
        !asked,
        "a pinned Critical restore must not emit a grant.ask@1 event"
    );
}

// ---------------------------------------------------------------------------------------------
// 10. Secrets never travel on the bus.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_passphrase_material_ever_travels_on_the_bus() {
    let fixture = Fixture::boot("secrets", 5).await;
    fixture.pin_restore();

    // A passive observer of every event, attached before the first request.
    let observer = fixture.harness.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 4096 },
    ));

    // Drive the whole scenario: a success, a failure, a status fact, a dry run and a real restore.
    let created = fixture.create(Some("e2e-secrets")).await;
    fixture.list().await;
    fixture.verify(&created.archive).await;

    let bad_payload = serde_json::to_value(BackupCreateRequest {
        key_id: UNKNOWN_KEY_ID.to_string(),
        label: None,
        include_recorder: None,
        retention_keep: None,
    })
    .expect("the create payload encodes");
    let bad = fixture.send(backup_create_request_name(), bad_payload).await;
    assert_eq!(
        failure_code(&bad, "create with an unknown key id"),
        "unknown_key_id"
    );

    let dry_target = fixture.base().join("secrets-dry-run");
    let dry = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &dry_target, false, true),
        )
        .await;
    let dry_response: BackupRestoreResponse =
        ok_response(&dry, &backup_restore_request_name(), "dry run");
    assert!(dry_response.ok);

    let target = fixture.base().join("secrets-restore-target");
    let restore = fixture
        .send(
            backup_restore_request_name(),
            Fixture::restore_payload(&created.archive, &target, false, false),
        )
        .await;
    let restore_response: BackupRestoreResponse =
        ok_response(&restore, &backup_restore_request_name(), "restore");
    assert!(restore_response.ok);
    assert_restored_tree(&target);

    // Drain everything the observer saw, until the bus has been quiet for a moment.
    let mut events: Vec<Event> = Vec::new();
    while let Ok(Some(delivery)) = tokio::time::timeout(ABSENCE_WINDOW, observer.recv()).await {
        events.push(delivery.event);
    }
    assert!(
        !events.is_empty(),
        "the passive observer must have seen the scenario"
    );

    let needles = passphrase_needles(PASSPHRASE);
    assert!(
        !needles.is_empty(),
        "the planted passphrase is long enough to slice into needles"
    );

    for event in &events {
        let payload_text = event.payload.to_string();
        let path_text = event.path.as_str().to_string();
        let schema_text = event.schema.to_string();

        assert!(
            !payload_text.contains(PASSPHRASE),
            "the passphrase appeared verbatim in a {} payload on {}: {payload_text}",
            event.schema,
            event.path
        );
        for needle in &needles {
            assert!(
                !payload_text.contains(needle.as_str()),
                "a {}-character substring of the passphrase ('{needle}') appeared in a {} payload on {}",
                needle.len(),
                event.schema,
                event.path
            );
            assert!(
                !path_text.contains(needle.as_str()),
                "a substring of the passphrase ('{needle}') appeared in the event path {path_text}"
            );
            assert!(
                !schema_text.contains(needle.as_str()),
                "a substring of the passphrase ('{needle}') appeared in the event schema {schema_text}"
            );
        }

        let mut keys: Vec<String> = Vec::new();
        collect_keys(&event.payload, &mut keys);
        for key in keys {
            let lowered = key.to_ascii_lowercase();
            assert!(
                !FORBIDDEN_KEYS.contains(&lowered.as_str()),
                "a payload key named '{key}' must never travel on the bus (schema {}, path {})",
                event.schema,
                event.path
            );
        }
    }

    // Sanity: the observer really did see every kind of event the scenario produced.
    let observed_schemas: BTreeSet<String> = events
        .iter()
        .map(|event| event.schema.to_string())
        .collect();
    for expected in [
        backup_create_request_name(),
        backup_list_request_name(),
        backup_verify_request_name(),
        backup_restore_request_name(),
        backup_status_name(),
        sdk_schemas::adapter_error(),
    ] {
        assert!(
            observed_schemas.contains(&expected.to_string()),
            "the passive observer must have seen a {expected} event, saw {observed_schemas:?}"
        );
    }
}
