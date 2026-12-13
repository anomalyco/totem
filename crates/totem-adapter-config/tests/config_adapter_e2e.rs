//! End-to-end tests for the Agent-Writable Modular Configuration Adapter over
//! `totem-adapter-sdk`'s `TestHarness` (a real hardened `totem-core` EventBus plus
//! Supervisor) against a real on-disk configuration tree in a temporary directory.
//!
//! What is proven here:
//!
//! 1. Human and agent writes through the versioned Request schemas land as valid,
//!    git-friendly TOML files on disk (`home.toml`, `rooms.toml`, `flows/<id>.toml`),
//!    with `0640` files and `0700` directories on Unix, and the read schemas return
//!    exactly what was written.
//! 2. Plaintext secrets are refused fail-closed: nothing is written, no revision is
//!    published and no `config.changed@1` audit Fact is emitted — while `${ENV_VAR}`
//!    and `secret://name` references are accepted and stored verbatim. The scanner is
//!    tokenised and also inspects reference *names*, so a credential hidden in prose,
//!    in an `Authorization` header, in a URL query string, in a byte array, split
//!    across array elements or wrapped in reference syntax is refused, and no refused
//!    value is ever echoed back.
//! 3. Flow ids that look like path traversal (and reserved / malformed ids) are
//!    refused, and no file is ever created outside the configuration root.
//! 4. An externally tainted LLM agent is refused by `totem-core` at the grant layer,
//!    before delivery: the manifest declares `deny_tainted_llm` on **all nine** of its
//!    `Receive` grants (the eight request schemas plus `config.changed@1`), so no adapter
//!    Response is produced at all, not even for a read. A non-LLM `ExternalUntrusted`
//!    principal is not covered by that constraint, so the Adapter's own taint refusal is
//!    what refuses its mutations — with `ok: false`, no revision and no Fact.
//! 5. A mutation schema is `SafetyClass::Critical`. `totem-core` downgrades a
//!    non-`ThingId`-pinned `Allow` to `Ask` only when the grant **predates** the
//!    Thing's mount, so an unpinned path-glob `Allow` created before the mount is
//!    suspended: nothing is written while the request waits, and only an explicit
//!    human approval applies the change and emits the audit Fact. Pins are
//!    per-process, so the rig below pins the Adapter's `Receive` and root's `Request`
//!    grants to the config Thing's `ThingId`.
//! 6. `config.rollback.request@1` restores an earlier revision byte-for-byte and
//!    publishes a new revision, and rolling back to revision `0` restores the
//!    empty baseline.
//! 7. Every real mutation emits exactly one causal `config.changed@1` Fact
//!    (`caused_by` and `trace_id` inherited from the request, `request_id` naming the
//!    causing Request), and `dry_run: true` writes nothing, publishes no revision and
//!    emits no Fact.
//! 8. Unknown fields, missing fields and requests naming a Flow that does not exist
//!    all fail closed with `ok: false` and a non-empty error — including an unknown
//!    key nested inside a Flow, which must never silently leave `enabled` at its
//!    default.
//! 9. Size caps fail closed without bricking the store: an oversized request payload
//!    and an over-long audit `reason` are both refused with nothing written, and a
//!    Flow whose serialised file would exceed 256 KiB is refused while normal
//!    mutations, reads and rollbacks keep working afterwards.
//! 10. A Request that arrives with no causal hop budget left is refused before any
//!     work: nothing on disk, no revision, no Response and no Fact.
//! 11. A revision published while the Adapter was down is re-announced at startup as
//!     exactly one root `config.changed@1` Fact with `change == "reconcile"`.
//! 12. A no-op mutation publishes no revision but is still audited with exactly one
//!     Fact whose `revision` equals `previous_revision`.
//! 13. A hand-broken TOML file makes reads fail closed without echoing file contents.
//! 14. The configuration root carries an exclusive advisory lock: a second
//!     `ConfigStore` on the same root fails while the Adapter runs and succeeds once
//!     it has stopped.
//! 15. A tainted LLM agent's denied read and denied mutation leave the Adapter's session
//!     clean, so a clean deterministic agent can still apply two mutations in a row and both audit
//!     Facts come back untainted.
//! 16. A tainted read from a non-LLM `ExternalUntrusted` caller is served, and marks only
//!     its own Response: a clean human mutation succeeds, and a clean deterministic agent applies two
//!     mutations in a row with untainted Responses (decision 0007).
//!
//! `home.toml`, `rooms.toml` and `flows/*.toml` are machine-owned, and the store holds
//! an exclusive lock on `<root>/.lock` for the Adapter's whole life, so these tests
//! read the tree with plain `std::fs` and inspect history through
//! `ConfigAdapter::revisions()`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use totem_adapter_config::model::{MAX_CONFIG_FILE_BYTES, MAX_REASON_LEN};
use totem_adapter_config::schemas::{
    config_changed_schema_name, flow_list_request_schema_name, flow_list_response_schema_name,
    flow_remove_request_schema_name, flow_remove_response_schema_name,
    flow_upsert_request_schema_name, flow_upsert_response_schema_name,
    home_get_request_schema_name, home_get_response_schema_name, home_set_request_schema_name,
    home_set_response_schema_name, mutation_request_schema_names, origin_label,
    read_request_schema_names, request_schema_names, response_schema_names,
    rollback_request_schema_name, rollback_response_schema_name, room_list_request_schema_name,
    room_list_response_schema_name, room_upsert_request_schema_name,
    room_upsert_response_schema_name, ConfigChanged, FlowListRequest, FlowListResponse,
    FlowRemoveRequest, FlowRemoveResponse, FlowUpsertRequest, FlowUpsertResponse, HomeGetRequest,
    HomeGetResponse, HomeSetRequest, HomeSetResponse, RollbackRequest, RollbackResponse,
    RoomListRequest, RoomListResponse, RoomUpsertRequest, RoomUpsertResponse, CHANGE_FLOW_UPSERT,
    CHANGE_RECONCILE, CHANGE_ROLLBACK, CONFIG_CHANGED_SCHEMA,
};
use totem_adapter_config::{
    Actor, ConfigAdapter, ConfigAdapterConfig, ConfigChange, ConfigStore, FlowConfig, FlowEmit,
    FlowFilter, FlowTrigger, HomeConfig, HomeEntry, RevisionMeta, Room, RoomsConfig,
    TemperatureUnit, CONFIG_ADAPTER_PRINCIPAL,
};
use totem_adapter_sdk::{SdkError, TestHarness};
use totem_core::{
    Adapter, BusAction, Causality, CoreError, Event, EventKind, Origin, Path, PrincipalId,
    PrincipalKind, SafetyClass, SchemaName, SchemaPattern, SubscriberClass, ThingId,
};

/// How long to wait for a Fact that must arrive.
const WAIT: Duration = Duration::from_secs(2);
/// How long to wait before concluding that a Fact must never arrive.
const QUIET: Duration = Duration::from_millis(200);

/// Synthetic GitHub-style token fixture. Obviously fake; never a real credential.
const GHP: &str = "ghp_EXAMPLEexampleEXAMPLEexample1234";
/// Synthetic Stripe-style test token fixture.
const SK_TEST: &str = "sk-test-EXAMPLE0000000000000000";
/// Synthetic JWT built from `EXAMPLE` parts.
const JWT: &str =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJFeGFtcGxlIn0.EXAMPLEsignatureEXAMPLE1234";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A Flow that reacts to `switch@1` anywhere and drives one lamp.
fn flow_with_payload(id: &str, payload: Value) -> FlowConfig {
    FlowConfig {
        id: id.to_string(),
        enabled: true,
        description: Some("Turn the lamp on in the evening".to_string()),
        trigger: FlowTrigger {
            path_glob: "/things/**".to_string(),
            schema: "switch@1".to_string(),
        },
        filters: vec![FlowFilter {
            op: "field_equals".to_string(),
            pointer: "/on".to_string(),
            value: Some(json!(true)),
        }],
        emit: vec![FlowEmit {
            target_path: "/things/living-room/lamp".to_string(),
            schema: "command.set@1".to_string(),
            deadline_ms: Some(2_000),
            payload: Some(payload),
        }],
    }
}

/// A minimal, valid Flow document as raw JSON, so a test can inject an unknown key.
fn flow_json(id: &str) -> Value {
    json!({
        "id": id,
        "enabled": true,
        "trigger": { "path_glob": "/things/**", "schema": "switch@1" },
        "emit": [
            { "target_path": "/things/living-room/lamp", "schema": "command.set@1" }
        ]
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A mounted Config Adapter plus the grants a `Critical` Thing needs.
struct Rig {
    harness: TestHarness,
    adapter: Arc<ConfigAdapter>,
    root: std::path::PathBuf,
    thing_id: ThingId,
    _dir: tempfile::TempDir,
}

/// Boots a rig, running `setup` **before** the Adapter mounts its Thing.
///
/// The `TestHarness` (and therefore the `EventBus`) is created before the Adapter is
/// built: manifest grants are stamped at construction time, and `totem-core` treats an
/// `ExactPath` grant that predates the `/system/bus` mount as covering a newly mounted
/// Thing, which would downgrade the Adapter's own `RegisterSchema` grants to `Ask`.
///
/// Grants created before the mount are the ones `totem-core` treats as covering a
/// "newly mounted" Thing, so an unpinned path-glob `Allow` on a `Critical` schema
/// created here downgrades to `Ask` — which is exactly what the approval test needs.
async fn rig_with(setup: impl FnOnce(&TestHarness)) -> Rig {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join("config");
    let harness = TestHarness::new();
    setup(&harness);

    let adapter = Arc::new(
        ConfigAdapter::new(ConfigAdapterConfig::new(root.clone())).expect("build the adapter"),
    );
    let adapter_principal = adapter.manifest().principal.clone();
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("mount the config adapter");
    adapter
        .wait_ready()
        .await
        .expect("the config adapter is ready");

    let path = Path::new(CONFIG_ADAPTER_PRINCIPAL).expect("valid path");
    let thing_id = harness
        .bus()
        .paths()
        .resolve(&path)
        .expect("the config Thing is mounted");

    // The five mutation request schemas are SafetyClass::Critical: pin the adapter's
    // Receive and root's Request grants to the ThingId, otherwise totem-core
    // downgrades them to Ask.
    for schema in mutation_request_schema_names() {
        harness
            .pin_thing(
                &adapter_principal,
                BusAction::Receive,
                thing_id,
                SchemaPattern::Exact(schema.clone()),
            )
            .expect("pin adapter receive");
        harness
            .pin_thing(
                &PrincipalId::root(),
                BusAction::Request,
                thing_id,
                SchemaPattern::Exact(schema.clone()),
            )
            .expect("pin root request");
    }
    for schema in read_request_schema_names() {
        harness
            .pin_thing(
                &adapter_principal,
                BusAction::Receive,
                thing_id,
                SchemaPattern::Exact(schema.clone()),
            )
            .expect("pin adapter read receive");
        harness
            .pin_thing(
                &PrincipalId::root(),
                BusAction::Request,
                thing_id,
                SchemaPattern::Exact(schema),
            )
            .expect("pin root read request");
    }
    // root must also be able to receive the responses and the audit Fact.
    for schema in response_schema_names() {
        harness
            .pin_thing(
                &PrincipalId::root(),
                BusAction::Receive,
                thing_id,
                SchemaPattern::Exact(schema),
            )
            .expect("pin root response receive");
    }
    harness
        .pin_thing(
            &PrincipalId::root(),
            BusAction::Receive,
            thing_id,
            SchemaPattern::Exact(config_changed_schema_name()),
        )
        .expect("pin root changed receive");

    Rig {
        harness,
        adapter,
        root,
        thing_id,
        _dir: dir,
    }
}

/// Boots a rig with no pre-mount grants.
async fn rig() -> Rig {
    rig_with(|_| {}).await
}

/// Every published revision, oldest first, read through the Adapter.
async fn revisions(rig: &Rig) -> Vec<RevisionMeta> {
    rig.adapter
        .revisions()
        .await
        .expect("the adapter lists its revisions")
}

/// Sends one Request as root and asserts it is answered with exactly one Response
/// carrying the matching response schema.
async fn send(
    rig: &Rig,
    request_schema: SchemaName,
    response_schema: SchemaName,
    payload: Value,
) -> Event {
    let response = rig
        .harness
        .request(CONFIG_ADAPTER_PRINCIPAL, request_schema, payload)
        .await
        .expect("the config adapter answers the request");
    assert_eq!(
        response.schema, response_schema,
        "the Response must use the matching response schema"
    );
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "every Request must get exactly one Response, got {:?}",
        response.kind
    );
    response
}

/// Parses an event payload into its typed shape.
fn parse<T: DeserializeOwned>(event: &Event) -> T {
    serde_json::from_value(event.payload.clone()).expect("the payload matches its response schema")
}

/// The `error` field of a response, or the empty string when absent.
fn error_of(error: &Option<String>) -> &str {
    error.as_deref().unwrap_or("")
}

/// The `ok` field of a response payload, read without knowing the response type.
fn ok_flag(event: &Event) -> bool {
    event
        .payload
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            panic!(
                "the response payload must carry a boolean `ok`: {}",
                event.payload
            )
        })
}

/// The `error` field of a response payload, read without knowing the response type.
fn error_text(event: &Event) -> String {
    event
        .payload
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// Snapshot of the whole tree under `base`: relative posix path to `None` for a
/// directory and `Some(bytes)` for a regular file.
fn tree_snapshot(base: &FsPath) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    walk_tree(base, "", &mut out);
    out
}

fn walk_tree(base: &FsPath, rel: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
    let dir = if rel.is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    };
    for entry in std::fs::read_dir(&dir).expect("read directory") {
        let entry = entry.expect("directory entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let file_type = entry.file_type().expect("entry file type");
        if file_type.is_dir() {
            out.insert(child.clone(), None);
            walk_tree(base, &child, out);
        } else {
            let bytes = std::fs::read(entry.path()).expect("read file");
            out.insert(child, Some(bytes));
        }
    }
}

/// Every entry directly under the configuration root, sorted. `.lock` is the store's
/// exclusive advisory lock — the one dotfile the root is allowed to hold — so it is
/// excluded here.
fn root_entries(root: &FsPath) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .expect("read the configuration root")
        .map(|entry| {
            entry
                .expect("root directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name != ".lock")
        .collect();
    names.sort();
    names
}

/// Snapshot of the live configuration documents only (`history/` is excluded, since
/// every mutation adds a revision directory there).
fn live_tree(root: &FsPath) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for name in ["home.toml", "rooms.toml"] {
        let path = root.join(name);
        if path.is_file() {
            out.insert(
                name.to_string(),
                std::fs::read(&path).expect("read live file"),
            );
        }
    }
    for name in flow_files(root) {
        let path = root.join("flows").join(&name);
        out.insert(
            format!("flows/{name}"),
            std::fs::read(&path).expect("read flow file"),
        );
    }
    out
}

/// Every `*.toml` file name directly under `<root>/flows`, sorted.
fn flow_files(root: &FsPath) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join("flows"))
        .expect("read the flows directory")
        .map(|entry| {
            entry
                .expect("flows directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".toml"))
        .collect();
    names.sort();
    names
}

/// Reads a file as UTF-8 text, failing loudly with its path.
fn read_text(path: &FsPath) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read '{}': {err}", path.display()))
}

#[cfg(unix)]
fn mode_of(path: &FsPath) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

/// Asserts that no `config.changed@1` Fact arrives within [`QUIET`].
async fn assert_no_change_fact(rig: &Rig) {
    let outcome = rig
        .harness
        .next_fact_matching(
            CONFIG_ADAPTER_PRINCIPAL,
            config_changed_schema_name(),
            QUIET,
        )
        .await;
    assert!(
        matches!(outcome, Err(SdkError::Timeout(_))),
        "no config.changed@1 Fact may be emitted, got {:?}",
        outcome.map(|event| event.payload)
    );
}

/// The path the configuration Thing is mounted at.
fn config_path() -> Path {
    Path::new(CONFIG_ADAPTER_PRINCIPAL).expect("valid path")
}

// ---------------------------------------------------------------------------
// 1. Writes land as valid TOML files on disk
// ---------------------------------------------------------------------------

#[tokio::test]
async fn agent_and_human_writes_land_as_valid_toml_files_on_disk() {
    let rig = rig().await;

    assert_eq!(
        config_changed_schema_name().to_string(),
        CONFIG_CHANGED_SCHEMA,
        "the audit schema name must be the documented constant"
    );

    let home = HomeConfig {
        name: "Totem Test Home".to_string(),
        time_zone: Some("Europe/Lisbon".to_string()),
        temperature_unit: TemperatureUnit::Fahrenheit,
        homes: vec![
            HomeEntry {
                id: "main".to_string(),
                name: "Main Home".to_string(),
                time_zone: Some("Europe/Lisbon".to_string()),
                primary: true,
            },
            HomeEntry {
                id: "studio".to_string(),
                name: "Studio".to_string(),
                time_zone: None,
                primary: false,
            },
        ],
    };

    let mut room = Room::new("living-room", "Living Room");
    room.thing_paths = vec![
        "/things/living-room/lamp".to_string(),
        "/things/living-room/sofa".to_string(),
    ];
    room.friendly_names.insert(
        "/things/living-room/lamp".to_string(),
        "Reading Lamp".to_string(),
    );
    room.friendly_names.insert(
        "/things/living-room/sofa".to_string(),
        "Corner Sofa".to_string(),
    );

    let flow = flow_with_payload("evening-lights", json!({ "level": 80, "fade_ms": 1500 }));

    let home_response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            serde_json::to_value(HomeSetRequest {
                home: home.clone(),
                dry_run: false,
                reason: Some("initial home".to_string()),
            })
            .expect("serialize the home request"),
        )
        .await,
    );
    assert!(
        home_response.ok,
        "home.set must succeed: {:?}",
        home_response.error
    );
    assert!(!home_response.dry_run);
    assert!(home_response.revision.is_some());
    assert_eq!(home_response.changed_paths, vec!["home.toml".to_string()]);

    let room_response: RoomUpsertResponse = parse(
        &send(
            &rig,
            room_upsert_request_schema_name(),
            room_upsert_response_schema_name(),
            serde_json::to_value(RoomUpsertRequest {
                room: room.clone(),
                dry_run: false,
                reason: Some("initial room".to_string()),
            })
            .expect("serialize the room request"),
        )
        .await,
    );
    assert!(
        room_response.ok,
        "room.upsert must succeed: {:?}",
        room_response.error
    );
    assert!(room_response.revision.is_some());
    assert_eq!(room_response.room_id, "living-room");
    assert_eq!(room_response.changed_paths, vec!["rooms.toml".to_string()]);

    let flow_response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: flow.clone(),
                dry_run: false,
                reason: Some("initial flow".to_string()),
            })
            .expect("serialize the flow request"),
        )
        .await,
    );
    assert!(
        flow_response.ok,
        "flow.upsert must succeed: {:?}",
        flow_response.error
    );
    assert!(flow_response.revision.is_some());
    assert_eq!(flow_response.flow_id, "evening-lights");
    assert_eq!(
        flow_response.changed_paths,
        vec!["flows/evening-lights.toml".to_string()]
    );

    // The files on disk parse as TOML into the model types and equal what was sent.
    let home_on_disk: HomeConfig =
        toml::from_str(&read_text(&rig.root.join("home.toml"))).expect("home.toml parses as TOML");
    assert_eq!(home_on_disk, home);

    let rooms_on_disk: RoomsConfig = toml::from_str(&read_text(&rig.root.join("rooms.toml")))
        .expect("rooms.toml parses as TOML");
    assert_eq!(rooms_on_disk.rooms, vec![room.clone()]);

    let flow_path = rig.root.join("flows/evening-lights.toml");
    assert!(flow_path.is_file(), "flows/evening-lights.toml must exist");
    let flow_on_disk: FlowConfig =
        toml::from_str(&read_text(&flow_path)).expect("flows/evening-lights.toml parses as TOML");
    assert_eq!(flow_on_disk, flow);

    assert_eq!(
        flow_files(&rig.root),
        vec!["evening-lights.toml".to_string()],
        "the flows directory must hold exactly one TOML file"
    );
    assert_eq!(
        root_entries(&rig.root),
        vec![
            "flows".to_string(),
            "history".to_string(),
            "home.toml".to_string(),
            "rooms.toml".to_string()
        ],
        "the root must hold only the documented layout (plus the excluded .lock)"
    );

    #[cfg(unix)]
    {
        assert_eq!(mode_of(&rig.root.join("home.toml")), 0o640);
        assert_eq!(mode_of(&rig.root.join("rooms.toml")), 0o640);
        assert_eq!(mode_of(&flow_path), 0o640);
        assert_eq!(mode_of(&rig.root), 0o700);
        assert_eq!(mode_of(&rig.root.join("flows")), 0o700);
        assert_eq!(mode_of(&rig.root.join("history")), 0o700);
    }

    // The read schemas return exactly what was written.
    let latest = revisions(&rig)
        .await
        .last()
        .expect("at least the baseline revision")
        .revision;

    let home_get: HomeGetResponse = parse(
        &send(
            &rig,
            home_get_request_schema_name(),
            home_get_response_schema_name(),
            serde_json::to_value(HomeGetRequest {}).expect("serialize the home.get request"),
        )
        .await,
    );
    assert!(home_get.ok, "home.get must succeed: {:?}", home_get.error);
    assert_eq!(home_get.home, Some(home.clone()));
    assert_eq!(home_get.revision, latest);

    let room_list: RoomListResponse = parse(
        &send(
            &rig,
            room_list_request_schema_name(),
            room_list_response_schema_name(),
            serde_json::to_value(RoomListRequest {}).expect("serialize the room.list request"),
        )
        .await,
    );
    assert!(
        room_list.ok,
        "room.list must succeed: {:?}",
        room_list.error
    );
    assert_eq!(room_list.rooms, vec![room.clone()]);
    assert_eq!(room_list.revision, latest);

    let flow_list: FlowListResponse = parse(
        &send(
            &rig,
            flow_list_request_schema_name(),
            flow_list_response_schema_name(),
            serde_json::to_value(FlowListRequest {}).expect("serialize the flow.list request"),
        )
        .await,
    );
    assert!(
        flow_list.ok,
        "flow.list must succeed: {:?}",
        flow_list.error
    );
    assert_eq!(flow_list.flows, vec![flow.clone()]);
    assert_eq!(flow_list.revision, latest);

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 2. Plaintext secrets are refused; references are accepted
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plaintext_secret_writes_are_rejected_and_nothing_is_written() {
    let rig = rig().await;

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();
    assert_eq!(revisions_before, 1, "only the baseline revision exists");

    // (a) A raw API token under a key whose name implies a secret.
    let token_flow = flow_with_payload("token-flow", json!({ "token": SK_TEST }));
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: token_flow,
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        !response.ok,
        "a raw token under a secret key must be refused"
    );
    assert!(!error_of(&response.error).is_empty());
    assert!(
        !error_of(&response.error).contains("sk-test-EXAMPLE"),
        "the refusal must not echo the rejected value: {:?}",
        response.error
    );

    // (b) A raw credential under an innocuous key name.
    let note_flow = flow_with_payload("note-flow", json!({ "note": GHP }));
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: note_flow,
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        !response.ok,
        "a raw credential under an innocuous key must be refused"
    );
    assert!(!error_of(&response.error).is_empty());
    assert!(
        !error_of(&response.error).contains("ghp_"),
        "the refusal must not echo the rejected value: {:?}",
        response.error
    );

    // (c) A JWT-shaped value.
    let jwt_flow = flow_with_payload("jwt-flow", json!({ "note": JWT }));
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: jwt_flow,
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(!response.ok, "a JWT-shaped value must be refused");
    assert!(!error_of(&response.error).is_empty());
    assert!(
        !error_of(&response.error).contains("EXAMPLEsignature"),
        "the refusal must not echo the rejected value: {:?}",
        response.error
    );

    // (d) A high-entropy 40-character mixed-case + digit token used as a name.
    const HIGH_ENTROPY_NAME: &str = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY2zA3bC4";

    let response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            serde_json::to_value(HomeSetRequest {
                home: HomeConfig::new(HIGH_ENTROPY_NAME),
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(!response.ok, "a high-entropy home name must be refused");
    assert!(!error_of(&response.error).is_empty());

    let response: RoomUpsertResponse = parse(
        &send(
            &rig,
            room_upsert_request_schema_name(),
            room_upsert_response_schema_name(),
            serde_json::to_value(RoomUpsertRequest {
                room: Room::new("study", HIGH_ENTROPY_NAME),
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(!response.ok, "a high-entropy room name must be refused");
    assert!(!error_of(&response.error).is_empty());

    // Nothing was created or modified, no revision was published, no Fact was emitted.
    assert_eq!(
        tree_snapshot(&rig.root),
        before,
        "a refused secret must never touch the configuration tree"
    );
    assert_eq!(
        revisions(&rig).await.len(),
        revisions_before,
        "a refused secret must never publish a revision"
    );
    assert!(flow_files(&rig.root).is_empty());
    assert_no_change_fact(&rig).await;

    // The escape hatch: a reference is accepted and stored verbatim.
    let env_flow = flow_with_payload("env-token-flow", json!({ "token": "${HOME_API_TOKEN}" }));
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: env_flow,
                dry_run: false,
                reason: Some("reference an environment variable".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "a ${{ENV_VAR}} reference must be accepted: {:?}",
        response.error
    );
    assert!(response.revision.is_some());

    let uri_flow = flow_with_payload(
        "uri-token-flow",
        json!({ "token": "secret://vault/home-api" }),
    );
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: uri_flow,
                dry_run: false,
                reason: Some("reference a vault entry".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "a secret:// reference must be accepted: {:?}",
        response.error
    );
    assert!(response.revision.is_some());

    assert_eq!(
        flow_files(&rig.root),
        vec![
            "env-token-flow.toml".to_string(),
            "uri-token-flow.toml".to_string()
        ]
    );
    assert!(
        read_text(&rig.root.join("flows/env-token-flow.toml")).contains("${HOME_API_TOKEN}"),
        "the environment reference must be stored verbatim"
    );
    assert!(
        read_text(&rig.root.join("flows/uri-token-flow.toml")).contains("secret://vault/home-api"),
        "the secret:// reference must be stored verbatim"
    );

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Path traversal ids are refused
// ---------------------------------------------------------------------------

#[tokio::test]
async fn path_traversal_ids_are_rejected() {
    let rig = rig().await;
    let parent = rig
        .root
        .parent()
        .expect("the configuration root has a parent")
        .to_path_buf();

    let before_root = tree_snapshot(&rig.root);
    let before_parent = tree_snapshot(&parent);
    let revisions_before = revisions(&rig).await.len();

    for id in [
        "../../etc/passwd",
        "..",
        "a/b",
        "/abs",
        "nested/../../escape",
        "home",
        "UPPER",
    ] {
        let mut flow = flow_with_payload("placeholder", json!({ "level": 80 }));
        flow.id = id.to_string();
        let response: FlowUpsertResponse = parse(
            &send(
                &rig,
                flow_upsert_request_schema_name(),
                flow_upsert_response_schema_name(),
                serde_json::to_value(FlowUpsertRequest {
                    flow,
                    dry_run: false,
                    reason: None,
                })
                .expect("serialize"),
            )
            .await,
        );
        assert!(!response.ok, "flow id {id:?} must be refused");
        assert!(
            !error_of(&response.error).is_empty(),
            "flow id {id:?} must be refused with an error"
        );
    }

    assert_eq!(
        tree_snapshot(&rig.root),
        before_root,
        "no traversal attempt may create or modify a file under the root"
    );
    assert_eq!(
        tree_snapshot(&parent),
        before_parent,
        "no traversal attempt may create or modify a file outside the root"
    );
    assert!(!parent.join("etc").exists());
    assert!(!parent.join("passwd").exists());
    assert!(!parent.join("evil.toml").exists());
    assert!(!parent.join("escape.toml").exists());
    assert!(flow_files(&rig.root).is_empty());
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert_no_change_fact(&rig).await;

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 4. A tainted LLM agent is refused at the grant layer, reads included
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tainted_llm_agent_is_blocked_from_writing_config() {
    let payload = serde_json::to_value(HomeSetRequest {
        home: HomeConfig::new("Totem Test Home"),
        dry_run: false,
        reason: Some("agent attempt".to_string()),
    })
    .expect("serialize the home.set request");

    // (a) The manifest declares `deny_tainted_llm` on every Receive grant it holds, so
    // totem-core refuses delivery before the Adapter is ever called. Even with a
    // ThingId-pinned, unconstrained Request grant and a pinned Receive grant for the
    // response, the caller gets a denial or a bus Rejection — never an `ok: false`
    // adapter Response.
    {
        let rig = rig().await;
        let agent = rig
            .harness
            .register_principal(
                "/agents/assistant",
                PrincipalKind::LlmAgent,
                SubscriberClass::Agent,
            )
            .expect("register the LLM agent");
        rig.harness
            .pin_thing(
                &agent,
                BusAction::Request,
                rig.thing_id,
                SchemaPattern::Exact(home_set_request_schema_name()),
            )
            .expect("pin the agent's Request grant");
        rig.harness
            .pin_thing(
                &agent,
                BusAction::Receive,
                rig.thing_id,
                SchemaPattern::Exact(home_set_response_schema_name()),
            )
            .expect("pin the agent's Receive grant");

        let mut request = Event::request(
            rig.thing_id,
            config_path(),
            home_set_request_schema_name(),
            payload.clone(),
            2_000,
            agent.clone(),
            Origin::LlmDerived,
        );
        request.provenance.tainted_by_external = true;

        let outcome = rig.harness.bus().request(request).await;
        match outcome {
            Err(CoreError::Denied(_)) => {}
            Ok(event) => assert!(
                matches!(event.kind, EventKind::Rejection { .. }),
                "a tainted LLM mutation must be refused by totem-core before delivery, got {:?}",
                event.kind
            ),
            Err(other) => panic!(
                "a tainted LLM mutation must be refused by totem-core before delivery, got error {other}"
            ),
        }
        assert!(!rig.root.join("home.toml").exists());
        assert_eq!(
            revisions(&rig).await.len(),
            1,
            "a blocked tainted LLM caller must never publish a revision"
        );
        assert_no_change_fact(&rig).await;
        rig.harness.shutdown();
    }

    // (b) The same tainted LLM caller may not read either: every Receive grant in the
    // manifest declares `deny_tainted_llm`. The caller gets a denial or a bus Rejection,
    // never an adapter Response.
    {
        let rig = rig().await;
        let agent = rig
            .harness
            .register_principal(
                "/agents/assistant",
                PrincipalKind::LlmAgent,
                SubscriberClass::Agent,
            )
            .expect("register the LLM agent");
        rig.harness
            .pin_thing(
                &agent,
                BusAction::Request,
                rig.thing_id,
                SchemaPattern::Exact(home_get_request_schema_name()),
            )
            .expect("pin the agent's read Request grant");
        rig.harness
            .pin_thing(
                &agent,
                BusAction::Receive,
                rig.thing_id,
                SchemaPattern::Exact(home_get_response_schema_name()),
            )
            .expect("pin the agent's read Receive grant");

        let mut request = Event::request(
            rig.thing_id,
            config_path(),
            home_get_request_schema_name(),
            json!({}),
            2_000,
            agent.clone(),
            Origin::LlmDerived,
        );
        request.provenance.tainted_by_external = true;

        let outcome = rig.harness.bus().request(request).await;
        match outcome {
            Err(CoreError::Denied(_)) => {}
            Ok(event) => assert!(
                matches!(event.kind, EventKind::Rejection { .. }),
                "a tainted LLM read must be refused by totem-core before delivery, got {:?}",
                event.kind
            ),
            Err(other) => panic!(
                "a tainted LLM read must be refused by totem-core before delivery, got error {other}"
            ),
        }
        assert!(!rig.root.join("home.toml").exists());
        assert_eq!(
            revisions(&rig).await.len(),
            1,
            "a blocked tainted LLM read must never publish a revision"
        );
        assert_no_change_fact(&rig).await;
        rig.harness.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 4b. A denied tainted LLM attempt leaves the Adapter usable for a clean agent
// ---------------------------------------------------------------------------

/// A tainted LLM agent's read and mutation are both refused at the grant layer, so nothing
/// tainted is ever delivered to the Adapter, its session stays clean, and an authorized deterministic agent
/// can still apply mutations in a row with untainted audit Facts.
#[tokio::test]
async fn a_clean_agent_can_still_mutate_after_a_tainted_llm_attempt() {
    let rig = rig().await;

    let flow_payload = |id: &str| {
        serde_json::to_value(FlowUpsertRequest {
            flow: flow_with_payload(id, json!({ "level": 80 })),
            dry_run: false,
            reason: Some("agent change".to_string()),
        })
        .expect("serialize the flow request")
    };

    // The tainted LLM agent holds ThingId-pinned, unconstrained Request and Receive grants;
    // neither grant can override the bus's taint and Critical ceilings.
    let tainted = rig
        .harness
        .register_principal(
            "/agents/tainted",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("register the tainted LLM agent");
    for (request_schema, response_schema) in [
        (
            home_get_request_schema_name(),
            home_get_response_schema_name(),
        ),
        (
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
        ),
    ] {
        rig.harness
            .pin_thing(
                &tainted,
                BusAction::Request,
                rig.thing_id,
                SchemaPattern::Exact(request_schema),
            )
            .expect("pin the tainted agent's Request grant");
        rig.harness
            .pin_thing(
                &tainted,
                BusAction::Receive,
                rig.thing_id,
                SchemaPattern::Exact(response_schema),
            )
            .expect("pin the tainted agent's Receive grant");
    }

    let mut read = Event::request(
        rig.thing_id,
        config_path(),
        home_get_request_schema_name(),
        json!({}),
        2_000,
        tainted.clone(),
        Origin::LlmDerived,
    );
    read.provenance.tainted_by_external = true;
    match rig.harness.bus().request(read).await {
        Err(CoreError::Denied(_)) => {}
        Ok(event) => assert!(
            matches!(event.kind, EventKind::Rejection { .. }),
            "a tainted LLM read must be refused before delivery, got {:?}",
            event.kind
        ),
        Err(other) => {
            panic!("a tainted LLM read must be refused before delivery, got error {other}")
        }
    }

    let mut mutation = Event::request(
        rig.thing_id,
        config_path(),
        flow_upsert_request_schema_name(),
        flow_payload("tainted-flow"),
        2_000,
        tainted.clone(),
        Origin::LlmDerived,
    );
    mutation.provenance.tainted_by_external = true;
    match rig.harness.bus().request(mutation).await {
        Err(CoreError::Denied(_)) => {}
        Ok(event) => assert!(
            matches!(event.kind, EventKind::Rejection { .. }),
            "a tainted LLM mutation must be refused before delivery, got {:?}",
            event.kind
        ),
        Err(other) => {
            panic!("a tainted LLM mutation must be refused before delivery, got error {other}")
        }
    }

    assert!(flow_files(&rig.root).is_empty());
    assert_eq!(revisions(&rig).await.len(), 1);
    assert_no_change_fact(&rig).await;

    // Even a clean LLM with an explicit Thing grant may not write a Critical
    // configuration schema. The grant that used to permit this is still pinned.
    let blocked = rig.harness.bus().request(Event::request(
        rig.thing_id, config_path(), flow_upsert_request_schema_name(),
        flow_payload("unapproved"), 2_000, tainted.clone(), Origin::LlmDerived,
    )).await.unwrap();
    assert!(matches!(blocked.kind, EventKind::Rejection { .. }));
    assert!(!blocked.provenance.tainted_by_external);
    assert!(flow_files(&rig.root).is_empty());
    assert_eq!(revisions(&rig).await.len(), 1);

    // A clean deterministic agent, with a pinned Request grant and
    // pinned Receive grants for the response and for `config.changed@1`.
    let clean = rig
        .harness
        .register_principal(
            "/agents/clean",
            PrincipalKind::Adapter,
            SubscriberClass::Agent,
        )
        .expect("register the clean deterministic agent");
    rig.harness
        .pin_thing(
            &clean,
            BusAction::Request,
            rig.thing_id,
            SchemaPattern::Exact(flow_upsert_request_schema_name()),
        )
        .expect("pin the clean agent's Request grant");
    for response_schema in [
        flow_upsert_response_schema_name(),
        config_changed_schema_name(),
    ] {
        rig.harness
            .pin_thing(
                &clean,
                BusAction::Receive,
                rig.thing_id,
                SchemaPattern::Exact(response_schema),
            )
            .expect("pin the clean agent's Receive grant");
    }

    // Two mutations in a row: the second proves the first did not taint the agent's session
    // (or the Adapter's) through the response or the audit Fact.
    for id in ["clean-flow-1", "clean-flow-2"] {
        let mut request = Event::request(
            rig.thing_id,
            config_path(),
            flow_upsert_request_schema_name(),
            flow_payload(id),
            2_000,
            clean.clone(),
            Origin::Adapter,
        );
        request.provenance.llm_derived = false;
        request.provenance.tainted_by_external = false;

        let response = rig
            .harness
            .bus()
            .request(request)
            .await
            .expect("the clean agent's mutation is answered");
        assert_eq!(response.schema, flow_upsert_response_schema_name());
        assert!(
            matches!(response.kind, EventKind::Response { .. }),
            "a clean agent's mutation must be answered with a Response, got {:?}",
            response.kind
        );
        let parsed: FlowUpsertResponse = parse(&response);
        assert!(
            parsed.ok,
            "a clean agent's mutation must be applied: {:?}",
            parsed.error
        );
        assert!(parsed.revision.is_some());
        assert_eq!(parsed.flow_id, id);
        assert!(
            rig.root.join(format!("flows/{id}.toml")).is_file(),
            "flows/{id}.toml must exist on disk"
        );

        let fact = rig
            .harness
            .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
            .await
            .expect("a clean agent's mutation emits config.changed@1");
        assert!(
            !fact.provenance.tainted_by_external,
            "the audit Fact must not be tainted: {:?}",
            fact.provenance
        );
        let changed: ConfigChanged = parse(&fact);
        assert_eq!(changed.change, CHANGE_FLOW_UPSERT);
        assert_eq!(changed.target.as_deref(), Some(id));
        assert_eq!(changed.actor_principal, "/agents/clean");
    }

    assert_eq!(
        flow_files(&rig.root),
        vec![
            "clean-flow-1.toml".to_string(),
            "clean-flow-2.toml".to_string()
        ]
    );
    assert_eq!(revisions(&rig).await.len(), 3);

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 4c. A non-LLM tainted read marks only its own answer
// ---------------------------------------------------------------------------

/// `deny_tainted_llm` only covers tainted LLM callers, so a tainted read from a non-LLM
/// `ExternalUntrusted` principal is delivered and answered. `totem-core` carries the mark only
/// through `caused_by` (decision 0007): the read's own Response is marked, and nothing the
/// Adapter emits afterwards for anyone else is.
#[tokio::test]
async fn a_non_llm_tainted_read_never_marks_the_adapter_or_its_later_answers() {
    let rig = rig().await;

    let webhook = rig
        .harness
        .register_principal(
            "/principals/webhook",
            PrincipalKind::ExternalUntrusted,
            SubscriberClass::Standard,
        )
        .expect("register the external untrusted principal");
    rig.harness
        .pin_thing(
            &webhook,
            BusAction::Request,
            rig.thing_id,
            SchemaPattern::Exact(home_get_request_schema_name()),
        )
        .expect("pin the webhook's read Request grant");
    rig.harness
        .pin_thing(
            &webhook,
            BusAction::Receive,
            rig.thing_id,
            SchemaPattern::Exact(home_get_response_schema_name()),
        )
        .expect("pin the webhook's read Receive grant");

    let mut read = Event::request(
        rig.thing_id,
        config_path(),
        home_get_request_schema_name(),
        json!({}),
        2_000,
        webhook.clone(),
        Origin::ExternalUntrusted,
    );
    read.provenance.tainted_by_external = true;
    read.provenance.llm_derived = false;

    // Reads are allowed for a non-LLM tainted caller, so the Adapter serves it.
    let response = rig
        .harness
        .bus()
        .request(read)
        .await
        .expect("the adapter serves a non-LLM tainted read");
    assert_eq!(response.schema, home_get_response_schema_name());
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "a non-LLM tainted read must be answered with a Response, got {:?}",
        response.kind
    );
    assert!(
        response.provenance.tainted_by_external,
        "the answer to a tainted read is marked"
    );
    let parsed: HomeGetResponse = parse(&response);
    assert!(
        parsed.ok,
        "a non-LLM tainted caller may still read: {:?}",
        parsed.error
    );

    // (a) A clean HUMAN (root) mutation succeeds: the Adapter's own taint refusal only looks
    // at the request's provenance.
    let home_response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            serde_json::to_value(HomeSetRequest {
                home: HomeConfig::new("Totem Test Home"),
                dry_run: false,
                reason: Some("human change".to_string()),
            })
            .expect("serialize the home.set request"),
        )
        .await,
    );
    assert!(
        home_response.ok,
        "a clean human mutation must still succeed: {:?}",
        home_response.error
    );
    assert!(rig.root.join("home.toml").is_file());

    // (b) A clean deterministic agent is not locked out: the earlier tainted read marked nothing about
    // the Adapter, so its answers to the agent are unmarked and each mutation is judged on
    // its own.
    let agent = rig
        .harness
        .register_principal(
            "/agents/clean",
            PrincipalKind::Adapter,
            SubscriberClass::Agent,
        )
        .expect("register the clean deterministic agent");
    rig.harness
        .pin_thing(
            &agent,
            BusAction::Request,
            rig.thing_id,
            SchemaPattern::Exact(flow_upsert_request_schema_name()),
        )
        .expect("pin the agent's Request grant");
    for response_schema in [
        flow_upsert_response_schema_name(),
        config_changed_schema_name(),
    ] {
        rig.harness
            .pin_thing(
                &agent,
                BusAction::Receive,
                rig.thing_id,
                SchemaPattern::Exact(response_schema),
            )
            .expect("pin the agent's Receive grant");
    }

    let flow_payload = |id: &str| {
        serde_json::to_value(FlowUpsertRequest {
            flow: flow_with_payload(id, json!({ "level": 80 })),
            dry_run: false,
            reason: Some("agent change".to_string()),
        })
        .expect("serialize the flow request")
    };
    let agent_request = |id: &str| {
        let mut request = Event::request(
            rig.thing_id,
            config_path(),
            flow_upsert_request_schema_name(),
            flow_payload(id),
            2_000,
            agent.clone(),
            Origin::Adapter,
        );
        request.provenance.llm_derived = false;
        request.provenance.tainted_by_external = false;
        request
    };

    for id in ["agent-flow-1", "agent-flow-2"] {
        let answer = rig
            .harness
            .bus()
            .request(agent_request(id))
            .await
            .expect("the agent's mutation is answered");
        assert!(
            matches!(answer.kind, EventKind::Response { .. }),
            "{id}: the agent's mutation must be answered with a Response, got {:?}",
            answer.kind
        );
        let parsed: FlowUpsertResponse = parse(&answer);
        assert!(parsed.ok, "{id}: a clean agent's mutation is applied: {:?}", parsed.error);
        assert!(
            !answer.provenance.tainted_by_external,
            "{id}: an earlier tainted read must not mark a later answer: {:?}",
            answer.provenance
        );
    }
    assert_eq!(
        flow_files(&rig.root),
        vec!["agent-flow-1.toml".to_string(), "agent-flow-2.toml".to_string()],
        "both agent mutations are written"
    );

    rig.harness.shutdown();
}

#[tokio::test]
async fn critical_mutation_requires_explicit_human_approval() {
    let rig = rig_with(|harness| {
        let operator = harness
            .register_principal(
                "/principals/operator",
                PrincipalKind::Human,
                SubscriberClass::Standard,
            )
            .expect("register the operator");
        // An *unpinned* path-glob Allow, created before the Thing is mounted: totem-core
        // downgrades it to Ask because the grant predates the mount and the mutation
        // schema is SafetyClass::Critical.
        harness
            .allow(
                &operator,
                BusAction::Request,
                "/adapters/config/**",
                SchemaPattern::Exact(flow_upsert_request_schema_name()),
            )
            .expect("unpinned operator Request allow");
    })
    .await;

    let operator = PrincipalId::new("/principals/operator").expect("valid principal");
    rig.harness
        .pin_thing(
            &operator,
            BusAction::Receive,
            rig.thing_id,
            SchemaPattern::Exact(flow_upsert_response_schema_name()),
        )
        .expect("pin the operator's Receive grant for the response");

    // The mutation schema really is Critical; the read schemas are Standard.
    assert_eq!(
        rig.harness
            .bus()
            .schemas()
            .get(&flow_upsert_request_schema_name())
            .expect("config.flow.upsert.request@1 is registered")
            .safety,
        SafetyClass::Critical
    );
    assert_eq!(
        rig.harness
            .bus()
            .schemas()
            .get(&home_get_request_schema_name())
            .expect("config.home.get.request@1 is registered")
            .safety,
        SafetyClass::Standard
    );

    // The manifest declares deny_tainted_llm on all nine Receive grants and on nothing else.
    let mutations = mutation_request_schema_names();
    let manifest = rig.adapter.manifest();
    let mut denied = 0usize;
    for grant in &manifest.bus_grants {
        let SchemaPattern::Exact(name) = &grant.schema else {
            panic!("every manifest grant names an exact schema");
        };
        if grant.action == BusAction::Receive {
            assert!(
                grant.constraints.deny_tainted_llm,
                "the Receive grant for {name} must deny a tainted LLM"
            );
            denied += 1;
        } else {
            assert!(
                !grant.constraints.deny_tainted_llm,
                "the {:?} grant for {name} must stay unconstrained",
                grant.action
            );
        }
    }
    assert_eq!(denied, 9, "all nine Receive grants deny it");
    assert!(mutations
        .iter()
        .all(|schema| manifest.schemas_accepted.contains(schema)));
    assert_eq!(
        manifest.bus_grants.len(),
        35,
        "17 RegisterSchema + 9 Emit + 9 Receive bus grants"
    );

    let flow = flow_with_payload("approved-flow", json!({ "level": 80 }));
    let payload = serde_json::to_value(FlowUpsertRequest {
        flow,
        dry_run: false,
        reason: Some("operator change".to_string()),
    })
    .expect("serialize the flow request");

    let before = tree_snapshot(&rig.root);
    let pending = rig
        .harness
        .assert_ask_required(
            &operator,
            CONFIG_ADAPTER_PRINCIPAL,
            flow_upsert_request_schema_name(),
            payload,
        )
        .await;

    assert!(
        !rig.root.join("flows/approved-flow.toml").exists(),
        "nothing may be written while the Ask is suspended"
    );
    assert_eq!(tree_snapshot(&rig.root), before);
    assert_eq!(revisions(&rig).await.len(), 1);

    let approved = pending.approve().await.expect("approval completes");
    assert_eq!(approved.schema, flow_upsert_response_schema_name());
    assert!(
        matches!(approved.kind, EventKind::Response { .. }),
        "an approved mutation must answer with a Response, got {:?}",
        approved.kind
    );
    let parsed: FlowUpsertResponse = parse(&approved);
    assert!(
        parsed.ok,
        "an approved mutation must be applied: {:?}",
        parsed.error
    );
    assert!(parsed.revision.is_some());
    assert_eq!(parsed.flow_id, "approved-flow");
    assert!(rig.root.join("flows/approved-flow.toml").is_file());

    let fact = rig
        .harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("an approved mutation emits config.changed@1");
    let changed: ConfigChanged = parse(&fact);
    assert_eq!(changed.actor_principal, "/principals/operator");
    assert_eq!(changed.change, CHANGE_FLOW_UPSERT);
    assert_eq!(changed.target.as_deref(), Some("approved-flow"));

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 6. Rollback restores an earlier revision exactly
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rollback_restores_the_exact_prior_snapshot() {
    let rig = rig().await;

    // v1: one home and one Flow.
    let home_v1 = HomeConfig {
        name: "Totem Test Home".to_string(),
        time_zone: Some("Europe/Lisbon".to_string()),
        temperature_unit: TemperatureUnit::Celsius,
        homes: Vec::new(),
    };
    let alpha_v1 = flow_with_payload("alpha", json!({ "level": 40 }));

    let home_response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            serde_json::to_value(HomeSetRequest {
                home: home_v1,
                dry_run: false,
                reason: Some("v1 home".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        home_response.ok,
        "v1 home.set must succeed: {:?}",
        home_response.error
    );

    let alpha_response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: alpha_v1,
                dry_run: false,
                reason: Some("v1 flow".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        alpha_response.ok,
        "v1 flow.upsert must succeed: {:?}",
        alpha_response.error
    );
    let v1_revision = alpha_response.revision.expect("v1 publishes a revision");

    let v1_tree = live_tree(&rig.root);
    assert!(v1_tree.contains_key("home.toml"));
    assert!(v1_tree.contains_key("flows/alpha.toml"));

    // Two v1 mutations, two audit Facts.
    for _ in 0..2 {
        rig.harness
            .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
            .await
            .expect("a v1 audit Fact");
    }

    // v2: a different home, a changed first Flow and a brand-new second Flow.
    let home_v2 = HomeConfig {
        name: "Totem Test Home Renamed".to_string(),
        time_zone: Some("Europe/Lisbon".to_string()),
        temperature_unit: TemperatureUnit::Fahrenheit,
        homes: Vec::new(),
    };
    let alpha_v2 = flow_with_payload("alpha", json!({ "level": 90 }));
    let beta = flow_with_payload("beta", json!({ "level": 10 }));

    let response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            serde_json::to_value(HomeSetRequest {
                home: home_v2,
                dry_run: false,
                reason: Some("v2 home".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "v2 home.set must succeed: {:?}",
        response.error
    );

    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: alpha_v2,
                dry_run: false,
                reason: Some("v2 alpha".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(response.ok, "v2 alpha must succeed: {:?}", response.error);

    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: beta,
                dry_run: false,
                reason: Some("v2 beta".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(response.ok, "v2 beta must succeed: {:?}", response.error);
    let v2_revision = response.revision.expect("v2 publishes a revision");
    assert!(v2_revision > v1_revision);

    for _ in 0..3 {
        rig.harness
            .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
            .await
            .expect("a v2 audit Fact");
    }

    assert!(rig.root.join("flows/beta.toml").is_file());
    assert_ne!(live_tree(&rig.root), v1_tree);

    // Roll back to v1.
    let rollback: RollbackResponse = parse(
        &send(
            &rig,
            rollback_request_schema_name(),
            rollback_response_schema_name(),
            serde_json::to_value(RollbackRequest {
                revision: v1_revision,
                dry_run: false,
                reason: Some("restore v1".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        rollback.ok,
        "the rollback must succeed: {:?}",
        rollback.error
    );
    assert_eq!(rollback.rolled_back_to, Some(v1_revision));
    let rollback_revision = rollback
        .revision
        .expect("a rollback publishes a new revision");
    assert!(
        rollback_revision > v2_revision,
        "a rollback must publish a NEW revision, not rewrite history"
    );

    assert_eq!(
        live_tree(&rig.root),
        v1_tree,
        "the live tree must be byte-identical to the v1 snapshot"
    );
    assert!(
        !rig.root.join("flows/beta.toml").exists(),
        "a v2-only Flow file must be gone after the rollback"
    );

    let fact = rig
        .harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("the rollback emits config.changed@1");
    let changed: ConfigChanged = parse(&fact);
    assert_eq!(changed.change, CHANGE_ROLLBACK);
    assert_eq!(changed.rolled_back_to, Some(v1_revision));
    assert_eq!(changed.revision, rollback_revision);

    // Roll back to the baseline: revision 0 holds no documents at all.
    let baseline: RollbackResponse = parse(
        &send(
            &rig,
            rollback_request_schema_name(),
            rollback_response_schema_name(),
            serde_json::to_value(RollbackRequest {
                revision: 0,
                dry_run: false,
                reason: Some("restore the baseline".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        baseline.ok,
        "the baseline rollback must succeed: {:?}",
        baseline.error
    );
    assert_eq!(baseline.rolled_back_to, Some(0));
    assert!(
        !rig.root.join("home.toml").exists(),
        "home.toml must be gone after rolling back to the baseline"
    );
    assert!(flow_files(&rig.root).is_empty());

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 7. Causal audit Fact, and dry_run writes nothing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_mutation_emits_a_causal_config_changed_audit_fact() {
    let rig = rig().await;

    let reason = "resident asked for an evening scene".to_string();
    let request = Event::request(
        rig.thing_id,
        config_path(),
        flow_upsert_request_schema_name(),
        serde_json::to_value(FlowUpsertRequest {
            flow: flow_with_payload("evening-lights", json!({ "level": 80 })),
            dry_run: false,
            reason: Some(reason.clone()),
        })
        .expect("serialize the flow request"),
        2_000,
        PrincipalId::root(),
        Origin::Human,
    );
    let request_id = request.id;
    let request_trace = request.causality.trace_id;

    let response = rig
        .harness
        .bus()
        .request(request)
        .await
        .expect("the adapter answers the request");
    assert_eq!(response.schema, flow_upsert_response_schema_name());
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "every Request must get exactly one Response, got {:?}",
        response.kind
    );
    let parsed: FlowUpsertResponse = parse(&response);
    assert!(parsed.ok, "flow.upsert must succeed: {:?}", parsed.error);
    let revision = parsed
        .revision
        .expect("a real mutation publishes a revision");

    // Exactly one causal config.changed@1 Fact.
    let fact = rig
        .harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("the mutation emits config.changed@1");
    assert_eq!(fact.causality.caused_by, Some(request_id));
    assert_eq!(fact.causality.trace_id, request_trace);

    let changed: ConfigChanged = parse(&fact);
    assert_eq!(changed.change, CHANGE_FLOW_UPSERT);
    assert_eq!(changed.target.as_deref(), Some("evening-lights"));
    assert_eq!(
        changed.changed_paths,
        vec!["flows/evening-lights.toml".to_string()]
    );
    assert_eq!(changed.actor_principal, "/principals/root");
    assert_eq!(changed.actor_origin, origin_label(Origin::Human));
    assert_eq!(changed.actor_origin, "human");
    assert_eq!(changed.reason.as_deref(), Some(reason.as_str()));
    assert_eq!(changed.request_id, Some(request_id.to_string()));
    assert!(changed.correlation_id.is_some());
    assert_eq!(changed.rolled_back_to, None);
    assert_eq!(changed.revision, revision);
    assert_eq!(changed.previous_revision, 0);
    assert!(!changed.at.is_empty());

    assert_no_change_fact(&rig).await;

    // dry_run validates without writing, publishing or emitting.
    let tree_before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();

    let dry: RoomUpsertResponse = parse(
        &send(
            &rig,
            room_upsert_request_schema_name(),
            room_upsert_response_schema_name(),
            serde_json::to_value(RoomUpsertRequest {
                room: Room::new("kitchen", "Kitchen"),
                dry_run: true,
                reason: Some("check only".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(dry.ok, "a dry run must succeed: {:?}", dry.error);
    assert!(dry.dry_run);
    assert!(dry.revision.is_none(), "a dry run publishes no revision");
    assert_eq!(dry.room_id, "kitchen");
    assert_eq!(
        tree_snapshot(&rig.root),
        tree_before,
        "a dry run must write nothing"
    );
    assert_eq!(
        revisions(&rig).await.len(),
        revisions_before,
        "a dry run must publish no revision"
    );
    assert_no_change_fact(&rig).await;

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 8. Unknown and malformed requests fail closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_and_malformed_requests_fail_closed() {
    let rig = rig().await;

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();
    let home = serde_json::to_value(HomeConfig::new("Totem Test Home")).expect("serialize");

    // An unknown field must never be silently ignored.
    let response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            json!({ "home": home.clone(), "dry_run": false, "typo": 1 }),
        )
        .await,
    );
    assert!(!response.ok, "an unknown field must fail closed");
    assert!(!error_of(&response.error).is_empty());

    // A missing `home` must never be defaulted.
    let response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            json!({ "dry_run": false }),
        )
        .await,
    );
    assert!(!response.ok, "a missing field must fail closed");
    assert!(!error_of(&response.error).is_empty());

    // Removing a Flow that does not exist must fail closed.
    let response: FlowRemoveResponse = parse(
        &send(
            &rig,
            flow_remove_request_schema_name(),
            flow_remove_response_schema_name(),
            serde_json::to_value(FlowRemoveRequest {
                id: "no-such-flow".to_string(),
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(!response.ok, "removing a missing Flow must fail closed");
    assert!(!error_of(&response.error).is_empty());
    assert!(!response.removed);
    assert_eq!(response.id, "no-such-flow");

    assert_eq!(tree_snapshot(&rig.root), before);
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    rig.harness.drain_events();
    assert_no_change_fact(&rig).await;

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 9. Reference-wrapped and tokenised secrets are refused, never echoed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reference_wrapped_and_tokenised_secrets_are_rejected() {
    let rig = rig().await;

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();

    let hex64 = "0123456789abcdef".repeat(4);
    let split_key = ["aB3dE5fG7hJ9kL2mN4pQ6r", "S8tU0vW1xY2zA3bC4d"];
    // Sixteen random-looking bytes: unordered, all distinct, four bits of byte entropy. A
    // monotonic ramp of the same length is a brightness curve, not key material, so it is
    // accepted — see the accepted case below.
    let key_bytes: [u8; 16] = [
        214, 123, 7, 201, 88, 14, 173, 240, 31, 96, 152, 77, 5, 188, 239, 110,
    ];

    // (label, payload, substrings that must never appear in an error or a Fact).
    let rejected: Vec<(&str, Value, Vec<String>)> = vec![
        (
            "a raw token inside prose",
            json!({ "note": format!("use {GHP} for github") }),
            vec![GHP.to_string()],
        ),
        (
            "an Authorization header",
            json!({ "note": "Authorization: Bearer <token>" }),
            vec!["Authorization: Bearer".to_string(), "<token>".to_string()],
        ),
        (
            "a secret in a URL query string",
            json!({ "note": "https://host.example/x?key=0123456789abcdef0123456789abcdef" }),
            vec!["0123456789abcdef0123456789abcdef".to_string()],
        ),
        (
            "a 16-element byte array",
            json!({ "key_material": key_bytes }),
            vec![
                serde_json::to_string(&json!(key_bytes)).expect("serialise"),
                "[214,123,7,201]".to_string(),
            ],
        ),
        (
            "a token split across two array elements",
            json!({ "parts": split_key }),
            vec![split_key.concat(), split_key[0].to_string()],
        ),
        (
            "a token wrapped in a secret:// reference",
            json!({ "token": format!("secret://{GHP}") }),
            vec![GHP.to_string(), format!("secret://{GHP}")],
        ),
        (
            "a token wrapped in a ${...} reference",
            json!({ "token": format!("${{{GHP}}}") }),
            vec![GHP.to_string()],
        ),
        (
            "64 hex characters behind secret://",
            json!({ "token": format!("secret://{hex64}") }),
            vec![hex64.clone()],
        ),
        (
            "a JWT behind secret://",
            json!({ "token": "secret://eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.EXAMPLEsignature" }),
            vec![
                "eyJhbGciOiJIUzI1NiJ9".to_string(),
                "EXAMPLEsignature".to_string(),
            ],
        ),
    ];

    for (label, payload, forbidden) in &rejected {
        let response: FlowUpsertResponse = parse(
            &send(
                &rig,
                flow_upsert_request_schema_name(),
                flow_upsert_response_schema_name(),
                serde_json::to_value(FlowUpsertRequest {
                    flow: flow_with_payload("secret-probe", payload.clone()),
                    dry_run: false,
                    reason: None,
                })
                .expect("serialize"),
            )
            .await,
        );
        assert!(!response.ok, "{label} must be refused");
        let error = error_of(&response.error).to_string();
        assert!(!error.is_empty(), "{label} must be refused with an error");
        for needle in forbidden {
            assert!(
                !error.contains(needle.as_str()),
                "the refusal for {label} must not echo the rejected value {needle:?}: {error:?}"
            );
        }
        assert!(
            response.revision.is_none(),
            "{label} must publish no revision"
        );
        assert!(
            !rig.root.join("flows/secret-probe.toml").exists(),
            "{label} must not write a Flow file"
        );
    }

    // Nothing was written, no revision published, and no audit Fact — which is also
    // what proves that no `config.changed@1` payload can carry a rejected value.
    assert_eq!(
        tree_snapshot(&rig.root),
        before,
        "a refused secret must never touch the configuration tree"
    );
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert!(flow_files(&rig.root).is_empty());
    rig.harness.drain_events();
    assert_no_change_fact(&rig).await;

    // A monotonic ramp of 24 values in `0..=255` is a brightness curve, not key material,
    // so the hardened scanner must accept it. This is the false positive the byte-array
    // rule was hardened against, pinned from the other side.
    let brightness_curve: Vec<u8> = (0u8..24).map(|step| step * 11).collect();
    assert_eq!(brightness_curve.first(), Some(&0));
    assert_eq!(brightness_curve.last(), Some(&253));
    let curve = flow_with_payload(
        "brightness-curve",
        json!({ "level_curve": brightness_curve.clone() }),
    );
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: curve.clone(),
                dry_run: false,
                reason: Some("a brightness curve is not a key".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "a monotonic brightness curve must be accepted: {:?}",
        response.error
    );
    let curve_on_disk: FlowConfig =
        toml::from_str(&read_text(&rig.root.join("flows/brightness-curve.toml")))
            .expect("flows/brightness-curve.toml parses as TOML");
    assert_eq!(curve_on_disk, curve);

    // Well-formed references are accepted and stored verbatim.
    let accepted = flow_with_payload(
        "reference-flow",
        json!({
            "token": "${HOME_API_TOKEN}",
            "vault": "secret://vault/home-api",
            "template": "${trigger.payload.level}"
        }),
    );
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: accepted.clone(),
                dry_run: false,
                reason: Some("reference secrets, never paste them".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "well-formed references must be accepted: {:?}",
        response.error
    );

    let stored = read_text(&rig.root.join("flows/reference-flow.toml"));
    for reference in [
        "${HOME_API_TOKEN}",
        "secret://vault/home-api",
        "${trigger.payload.level}",
    ] {
        assert!(
            stored.contains(reference),
            "{reference} must be stored verbatim, got:\n{stored}"
        );
    }
    let on_disk: FlowConfig =
        toml::from_str(&stored).expect("flows/reference-flow.toml parses as TOML");
    assert_eq!(on_disk, accepted);

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 10. Legitimate paths, URLs and benign keys are accepted
// ---------------------------------------------------------------------------

#[tokio::test]
async fn legitimate_paths_urls_and_benign_keys_are_accepted() {
    let rig = rig().await;

    let uuid_path =
        "/things/hue/bridge-001788fffe2a3b4c/lights/7f3e9a1c-22d4-4b6e-9c0a-5d8e1f2a3b4c";
    let mut room = Room::new("hall", "Hall");
    room.thing_paths = vec![uuid_path.to_string(), "/things/people/pat".to_string()];
    room.friendly_names
        .insert("/things/people/pat".to_string(), "Pat".to_string());

    let response: RoomUpsertResponse = parse(
        &send(
            &rig,
            room_upsert_request_schema_name(),
            room_upsert_response_schema_name(),
            serde_json::to_value(RoomUpsertRequest {
                room: room.clone(),
                dry_run: false,
                reason: Some("a UUID in a Thing path is not a credential".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "a UUID inside a Thing path must be accepted: {:?}",
        response.error
    );

    let rooms_on_disk: RoomsConfig = toml::from_str(&read_text(&rig.root.join("rooms.toml")))
        .expect("rooms.toml parses as TOML");
    assert_eq!(rooms_on_disk.rooms, vec![room.clone()]);
    assert!(rooms_on_disk.rooms[0]
        .thing_paths
        .iter()
        .any(|path| path == uuid_path));
    assert_eq!(
        rooms_on_disk.rooms[0]
            .friendly_names
            .get("/things/people/pat")
            .map(String::as_str),
        Some("Pat")
    );

    let payload = json!({
        "url": "http://192.168.1.20:8123/local/Doorbell_Chime2_LivingRoom.mp3",
        "ratio": 0.30000000000000004,
        "limits": { "max_tokens": 1024 },
        "policy": { "password_required": true },
        "mode": { "auth": "none" },
        "scene": "Basic lighting"
    });
    let flow = flow_with_payload("benign-payload", payload.clone());
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: flow.clone(),
                dry_run: false,
                reason: Some("ordinary data must not trip the paste guard".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "ordinary URLs, floats and benign keys must be accepted: {:?}",
        response.error
    );

    let stored = read_text(&rig.root.join("flows/benign-payload.toml"));
    let on_disk: FlowConfig =
        toml::from_str(&stored).expect("flows/benign-payload.toml parses as TOML");
    assert_eq!(on_disk, flow);
    assert_eq!(on_disk.emit[0].payload.as_ref(), Some(&payload));

    let listed: FlowListResponse = parse(
        &send(
            &rig,
            flow_list_request_schema_name(),
            flow_list_response_schema_name(),
            serde_json::to_value(FlowListRequest {}).expect("serialize"),
        )
        .await,
    );
    assert!(listed.ok, "flow.list must succeed: {:?}", listed.error);
    assert_eq!(listed.flows, vec![flow]);

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 11. Unknown fields nested inside a document fail closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nested_unknown_fields_fail_closed() {
    let rig = rig().await;

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();

    // (a) A typo on the Flow itself: `enabld` must not silently leave `enabled` true.
    let mut typo_flow = flow_json("typo-flow");
    typo_flow
        .as_object_mut()
        .expect("object")
        .insert("enabld".to_string(), json!(false));
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            json!({ "flow": typo_flow }),
        )
        .await,
    );
    assert!(!response.ok, "an unknown Flow key must fail closed");
    assert!(!error_of(&response.error).is_empty());

    // (b) An unknown key nested inside the trigger.
    let mut nested = flow_json("typo-flow");
    nested["trigger"]["debounce_ms"] = json!(50);
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            json!({ "flow": nested }),
        )
        .await,
    );
    assert!(!response.ok, "an unknown trigger key must fail closed");
    assert!(!error_of(&response.error).is_empty());

    // (c) An unknown key nested inside an emit entry.
    let mut nested = flow_json("typo-flow");
    nested["emit"][0]["retries"] = json!(3);
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            json!({ "flow": nested }),
        )
        .await,
    );
    assert!(!response.ok, "an unknown emit key must fail closed");
    assert!(!error_of(&response.error).is_empty());

    assert!(
        !rig.root.join("flows/typo-flow.toml").exists(),
        "a typo must never write a Flow whose `enabled` silently defaults to true"
    );
    assert_eq!(tree_snapshot(&rig.root), before);
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    rig.harness.drain_events();
    assert_no_change_fact(&rig).await;

    // The control: an explicit `enabled: false` is honoured and stored.
    let mut disabled = flow_json("disabled-flow");
    disabled["enabled"] = json!(false);
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            json!({ "flow": disabled, "reason": "explicitly disabled" }),
        )
        .await,
    );
    assert!(
        response.ok,
        "a well-formed disabled Flow must be accepted: {:?}",
        response.error
    );
    let stored = read_text(&rig.root.join("flows/disabled-flow.toml"));
    assert!(
        stored.contains("enabled = false"),
        "the explicit value must be stored, got:\n{stored}"
    );

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 12. Oversized payloads and reasons are refused without bricking the store
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oversized_payloads_and_reasons_are_refused_without_bricking_the_store() {
    let rig = rig().await;

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();

    // (a) Every request schema refuses a payload above the byte cap, naming the limit.
    let oversized = json!({ "pad": "a".repeat(MAX_CONFIG_FILE_BYTES as usize) });
    assert!(
        serde_json::to_vec(&oversized).expect("serialise").len() as u64 > MAX_CONFIG_FILE_BYTES,
        "the fixture must really exceed the cap"
    );
    let limit = MAX_CONFIG_FILE_BYTES.to_string();
    for (request_schema, response_schema) in request_schema_names()
        .into_iter()
        .zip(response_schema_names())
    {
        let response = send(
            &rig,
            request_schema.clone(),
            response_schema,
            oversized.clone(),
        )
        .await;
        assert!(
            !ok_flag(&response),
            "{request_schema} must refuse an oversized payload"
        );
        let error = error_text(&response);
        assert!(
            error.contains(&limit),
            "the refusal for {request_schema} must name the {limit} byte limit: {error:?}"
        );
    }

    // (b) A mutation refuses an audit reason longer than the character cap.
    let response: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            serde_json::to_value(HomeSetRequest {
                home: HomeConfig::new("Totem Test Home"),
                dry_run: false,
                reason: Some("a".repeat(MAX_REASON_LEN + 1)),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(!response.ok, "an over-long reason must be refused");
    assert!(
        error_of(&response.error).contains(&MAX_REASON_LEN.to_string()),
        "the refusal must name the character limit: {:?}",
        response.error
    );

    // Both refusals wrote nothing and emitted no Fact.
    assert_eq!(tree_snapshot(&rig.root), before);
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert!(!rig.root.join("home.toml").exists());
    rig.harness.drain_events();
    assert_no_change_fact(&rig).await;

    // (c) A Flow whose serialised file would exceed the write cap is refused, while the
    // request payload itself stays under the payload cap.
    // 45 000 four-digit integers: the JSON request stays under the payload cap while the
    // TOML file (one `, ` separator per element) goes over the write cap.
    let ids: Vec<Value> = (0..45_000)
        .map(|index| json!(1000 + (index % 9_000)))
        .collect();
    let huge = flow_with_payload("huge-flow", json!({ "ids": Value::Array(ids) }));
    let huge_request = serde_json::to_value(FlowUpsertRequest {
        flow: huge.clone(),
        dry_run: false,
        reason: Some("far too big to write".to_string()),
    })
    .expect("serialize");
    let request_bytes = serde_json::to_vec(&huge_request).expect("serialise").len() as u64;
    let file_bytes = toml::to_string(&huge)
        .expect("the flow serialises as TOML")
        .len() as u64;
    assert!(
        request_bytes <= MAX_CONFIG_FILE_BYTES,
        "the request payload must stay under the payload cap, got {request_bytes} bytes"
    );
    assert!(
        file_bytes > MAX_CONFIG_FILE_BYTES,
        "the serialised file must exceed the write cap, got {file_bytes} bytes"
    );

    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            huge_request,
        )
        .await,
    );
    assert!(!response.ok, "an oversized Flow file must be refused");
    assert!(!error_of(&response.error).is_empty());
    assert!(
        !rig.root.join("flows/huge-flow.toml").exists(),
        "a refused oversized write must leave no file behind"
    );
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert_no_change_fact(&rig).await;

    // (d) The store is not bricked: a normal mutation, a read and a rollback all work.
    let response: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                flow: flow_with_payload("small-flow", json!({ "level": 80 })),
                dry_run: false,
                reason: Some("still working".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "a normal mutation must still work: {:?}",
        response.error
    );
    assert!(rig.root.join("flows/small-flow.toml").is_file());

    let listed: FlowListResponse = parse(
        &send(
            &rig,
            flow_list_request_schema_name(),
            flow_list_response_schema_name(),
            serde_json::to_value(FlowListRequest {}).expect("serialize"),
        )
        .await,
    );
    assert!(listed.ok, "flow.list must still work: {:?}", listed.error);
    assert_eq!(listed.flows.len(), 1);
    assert_eq!(listed.flows[0].id, "small-flow");

    let rollback: RollbackResponse = parse(
        &send(
            &rig,
            rollback_request_schema_name(),
            rollback_response_schema_name(),
            serde_json::to_value(RollbackRequest {
                revision: 0,
                dry_run: false,
                reason: Some("back to the baseline".to_string()),
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(
        rollback.ok,
        "a rollback must still work: {:?}",
        rollback.error
    );
    assert!(flow_files(&rig.root).is_empty());

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 13. A Request with no hop budget never mutates
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_request_with_no_hop_budget_never_mutates() {
    let rig = rig().await;

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();
    rig.harness.drain_events();

    // hop_count 1 on the way in: the bus decrements it on dispatch, so the Adapter is
    // handed a Request with no budget left and must refuse it before doing any work.
    let mutation = Event::request(
        rig.thing_id,
        config_path(),
        home_set_request_schema_name(),
        serde_json::to_value(HomeSetRequest {
            home: HomeConfig::new("Totem Test Home"),
            dry_run: false,
            reason: Some("must never be applied".to_string()),
        })
        .expect("serialize"),
        300,
        PrincipalId::root(),
        Origin::Human,
    )
    .with_causality(Causality::with_hops(1));
    let outcome = rig.harness.bus().request(mutation).await;
    assert!(
        !matches!(outcome, Ok(ref event) if matches!(event.kind, EventKind::Response { .. })),
        "an unauditable mutation must not be answered, got {outcome:?}"
    );

    assert_eq!(
        tree_snapshot(&rig.root),
        before,
        "an unauditable mutation must not touch the tree"
    );
    assert!(!rig.root.join("home.toml").exists());
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert!(
        rig.harness
            .next_event_matching(
                CONFIG_ADAPTER_PRINCIPAL,
                home_set_response_schema_name(),
                QUIET
            )
            .await
            .is_err(),
        "no Response can be emitted for an exhausted hop budget"
    );
    assert_no_change_fact(&rig).await;

    // The same holds for a read: with no budget left the Adapter cannot answer, so it
    // must not do the work either.
    rig.harness.drain_events();
    let read = Event::request(
        rig.thing_id,
        config_path(),
        home_get_request_schema_name(),
        json!({}),
        300,
        PrincipalId::root(),
        Origin::Human,
    )
    .with_causality(Causality::with_hops(1));
    let outcome = rig.harness.bus().request(read).await;
    assert!(
        !matches!(outcome, Ok(ref event) if matches!(event.kind, EventKind::Response { .. })),
        "an unauditable read must not be answered, got {outcome:?}"
    );
    assert_eq!(tree_snapshot(&rig.root), before);
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert!(
        rig.harness
            .next_event_matching(
                CONFIG_ADAPTER_PRINCIPAL,
                home_get_response_schema_name(),
                QUIET
            )
            .await
            .is_err(),
        "no Response can be emitted for an exhausted hop budget"
    );
    assert_no_change_fact(&rig).await;

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 14. A non-LLM externally tainted caller is refused by the Adapter itself
// ---------------------------------------------------------------------------

#[tokio::test]
async fn externally_tainted_non_llm_caller_is_refused_by_the_adapter() {
    let rig = rig().await;

    let caller = rig
        .harness
        .register_principal(
            "/principals/webhook",
            PrincipalKind::ExternalUntrusted,
            SubscriberClass::Standard,
        )
        .expect("register the external untrusted principal");
    rig.harness
        .pin_thing(
            &caller,
            BusAction::Request,
            rig.thing_id,
            SchemaPattern::Exact(home_set_request_schema_name()),
        )
        .expect("pin the caller's Request grant");
    rig.harness
        .pin_thing(
            &caller,
            BusAction::Receive,
            rig.thing_id,
            SchemaPattern::Exact(home_set_response_schema_name()),
        )
        .expect("pin the caller's Receive grant");

    let before = tree_snapshot(&rig.root);
    let revisions_before = revisions(&rig).await.len();

    let mut request = Event::request(
        rig.thing_id,
        config_path(),
        home_set_request_schema_name(),
        serde_json::to_value(HomeSetRequest {
            home: HomeConfig::new("Totem Test Home"),
            dry_run: false,
            reason: Some("webhook attempt".to_string()),
        })
        .expect("serialize"),
        2_000,
        caller.clone(),
        Origin::ExternalUntrusted,
    );
    request.provenance.tainted_by_external = true;
    request.provenance.llm_derived = false;

    // The manifest's `deny_tainted_llm` only covers tainted LLM callers, so this one is
    // delivered — and the Adapter's own refusal is what stops it.
    let response = rig
        .harness
        .bus()
        .request(request)
        .await
        .expect("the adapter answers the tainted request");
    assert_eq!(response.schema, home_set_response_schema_name());
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "the adapter must answer with a Response, got {:?}",
        response.kind
    );

    let parsed: HomeSetResponse = parse(&response);
    assert!(!parsed.ok, "the adapter must refuse a tainted request");
    assert!(
        parsed.revision.is_none(),
        "a refused tainted request must publish no revision"
    );
    let error = error_of(&parsed.error).to_string();
    assert!(
        error.to_ascii_lowercase().contains("taint"),
        "the refusal must name the taint, got {error:?}"
    );

    assert!(!rig.root.join("home.toml").exists());
    assert_eq!(tree_snapshot(&rig.root), before);
    assert_eq!(revisions(&rig).await.len(), revisions_before);
    assert_no_change_fact(&rig).await;

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 15. A revision published while the Adapter was down is reconciled at startup
// ---------------------------------------------------------------------------

#[tokio::test]
async fn startup_reconciles_an_unannounced_revision() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join("config");

    // Publish one revision with a plain store and never announce it, then release the
    // root lock by dropping the store.
    let (head, announced, meta) = {
        let store = ConfigStore::open(&root).expect("the store opens");
        let actor = Actor::new(
            "/users/root",
            "human",
            Some("changed while the adapter was down".to_string()),
        );
        let applied = store
            .apply(
                ConfigChange::SetHome(HomeConfig::new("Totem Test Home")),
                &actor,
            )
            .expect("the home document applies");
        let head = store.head_revision().expect("head");
        let announced = store.announced_revision().expect("announced");
        assert_eq!(applied.revision, head);
        assert!(head > announced, "the revision was never announced");
        let meta = store.revision(head).expect("the head metadata");
        (head, announced, meta)
    };

    let harness = TestHarness::new();
    let adapter = Arc::new(
        ConfigAdapter::new(ConfigAdapterConfig::new(root.clone())).expect("build the adapter"),
    );
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("mount the config adapter");

    // The Fact is emitted before `wait_ready()` resolves.
    let fact = harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("a reconcile Fact is emitted at startup");
    adapter
        .wait_ready()
        .await
        .expect("the config adapter is ready");

    assert_eq!(
        fact.causality.caused_by, None,
        "a reconcile Fact is a root Fact"
    );
    assert_eq!(
        fact.emitter.as_str(),
        CONFIG_ADAPTER_PRINCIPAL,
        "the Adapter itself emits the reconcile Fact"
    );

    let changed: ConfigChanged = parse(&fact);
    assert_eq!(changed.change, CHANGE_RECONCILE);
    assert_eq!(changed.revision, head);
    assert_eq!(changed.previous_revision, announced);
    assert_eq!(changed.target, None);
    assert_eq!(changed.request_id, None);
    assert_eq!(changed.correlation_id, None);
    assert_eq!(changed.changed_paths, meta.changed_paths);
    assert_eq!(changed.rolled_back_to, meta.rolled_back_to);
    assert_eq!(changed.actor_principal, meta.actor_principal);
    assert_eq!(changed.actor_origin, meta.actor_origin);
    assert_eq!(changed.reason, meta.reason);
    assert_eq!(changed.changed_paths, vec!["home.toml".to_string()]);
    assert_eq!(changed.actor_principal, "/users/root");
    assert_eq!(changed.actor_origin, "human");

    // Exactly one reconcile Fact.
    let second = harness
        .next_fact_matching(
            CONFIG_ADAPTER_PRINCIPAL,
            config_changed_schema_name(),
            QUIET,
        )
        .await;
    assert!(
        matches!(second, Err(SdkError::Timeout(_))),
        "exactly one reconcile Fact may be emitted, got {:?}",
        second.map(|event| event.payload)
    );

    assert!(
        adapter.revisions().await.expect("revisions").len() >= 2,
        "the pre-existing revisions are still listed"
    );

    harness.shutdown();
    drop(adapter);
    drop(dir);
}

// ---------------------------------------------------------------------------
// 16. A no-op mutation publishes no revision but is still audited
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_no_op_mutation_publishes_no_revision_but_is_still_audited() {
    let rig = rig().await;

    let payload = serde_json::to_value(HomeSetRequest {
        home: HomeConfig::new("Totem Test Home"),
        dry_run: false,
        reason: Some("renaming".to_string()),
    })
    .expect("serialize");

    let first: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            payload.clone(),
        )
        .await,
    );
    assert!(first.ok, "the first mutation must apply: {:?}", first.error);
    let head = first
        .revision
        .expect("the first mutation publishes a revision");
    assert!(!first.changed_paths.is_empty());

    let first_fact = rig
        .harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("the first mutation emits an audit Fact");
    let first_changed: ConfigChanged = parse(&first_fact);
    assert_eq!(first_changed.revision, head);
    assert!(first_changed.request_id.is_some());

    let revisions_before = revisions(&rig).await.len();
    let tree_before = tree_snapshot(&rig.root);

    // The same document again: nothing to write, so no revision is published.
    let second: HomeSetResponse = parse(
        &send(
            &rig,
            home_set_request_schema_name(),
            home_set_response_schema_name(),
            payload,
        )
        .await,
    );
    assert!(second.ok, "a no-op must succeed: {:?}", second.error);
    assert!(!second.dry_run);
    assert_eq!(second.revision, Some(head));
    assert!(second.changed_paths.is_empty());
    assert_eq!(
        revisions(&rig).await.len(),
        revisions_before,
        "a no-op publishes no revision"
    );
    assert_eq!(tree_snapshot(&rig.root), tree_before);

    let noop_fact = rig
        .harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("a no-op still emits exactly one audit Fact");
    let noop: ConfigChanged = parse(&noop_fact);
    assert_eq!(noop.change, "home.set");
    assert_eq!(noop.revision, head);
    assert_eq!(noop.previous_revision, head);
    assert!(noop.changed_paths.is_empty());
    assert!(noop.request_id.is_some());
    assert_no_change_fact(&rig).await;

    // The same for a Flow upsert.
    let flow_payload = serde_json::to_value(FlowUpsertRequest {
        flow: flow_with_payload("no-op-flow", json!({ "level": 80 })),
        dry_run: false,
        reason: Some("wiring".to_string()),
    })
    .expect("serialize");
    let first: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            flow_payload.clone(),
        )
        .await,
    );
    assert!(first.ok, "the first upsert must apply: {:?}", first.error);
    let flow_head = first
        .revision
        .expect("the first upsert publishes a revision");
    rig.harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("the first upsert emits an audit Fact");

    let revisions_before = revisions(&rig).await.len();
    let second: FlowUpsertResponse = parse(
        &send(
            &rig,
            flow_upsert_request_schema_name(),
            flow_upsert_response_schema_name(),
            flow_payload,
        )
        .await,
    );
    assert!(second.ok, "a no-op upsert must succeed: {:?}", second.error);
    assert_eq!(second.revision, Some(flow_head));
    assert!(second.changed_paths.is_empty());
    assert_eq!(revisions(&rig).await.len(), revisions_before);

    let noop_fact = rig
        .harness
        .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
        .await
        .expect("a no-op upsert still emits exactly one audit Fact");
    let noop: ConfigChanged = parse(&noop_fact);
    assert_eq!(noop.change, CHANGE_FLOW_UPSERT);
    assert_eq!(noop.revision, flow_head);
    assert_eq!(noop.previous_revision, flow_head);
    assert!(noop.changed_paths.is_empty());

    // `flow.remove` reports `removed: false` whenever nothing was actually deleted.
    let dry: FlowRemoveResponse = parse(
        &send(
            &rig,
            flow_remove_request_schema_name(),
            flow_remove_response_schema_name(),
            serde_json::to_value(FlowRemoveRequest {
                id: "no-op-flow".to_string(),
                dry_run: true,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(dry.ok, "a dry-run remove must succeed: {:?}", dry.error);
    assert!(dry.dry_run);
    assert!(!dry.removed, "nothing was deleted by a dry run");
    assert!(rig.root.join("flows/no-op-flow.toml").is_file());

    let missing: FlowRemoveResponse = parse(
        &send(
            &rig,
            flow_remove_request_schema_name(),
            flow_remove_response_schema_name(),
            serde_json::to_value(FlowRemoveRequest {
                id: "never-existed".to_string(),
                dry_run: false,
                reason: None,
            })
            .expect("serialize"),
        )
        .await,
    );
    assert!(!missing.ok, "removing an absent Flow must fail closed");
    assert!(!missing.removed, "nothing was deleted");
    assert_eq!(revisions(&rig).await.len(), revisions_before);

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 17. A TOML parse error never echoes file contents
// ---------------------------------------------------------------------------

#[tokio::test]
async fn toml_parse_errors_never_echo_file_contents() {
    let rig = rig().await;

    let broken = rig.root.join("flows/broken.toml");
    std::fs::write(&broken, format!("api_key = {GHP}\n")).expect("write the broken Flow file");

    let response: FlowListResponse = parse(
        &send(
            &rig,
            flow_list_request_schema_name(),
            flow_list_response_schema_name(),
            serde_json::to_value(FlowListRequest {}).expect("serialize"),
        )
        .await,
    );
    // One unparseable Flow file is left out and named; it never hides the others, and it is
    // never quoted.
    assert!(response.ok, "{:?}", response.error);
    assert!(response.flows.is_empty());
    assert_eq!(response.not_loaded.len(), 1, "{:?}", response.not_loaded);
    let error = response.not_loaded[0].clone();
    assert!(error.contains("flows/broken.toml"), "{error}");
    assert!(
        !error.contains("ghp_"),
        "a TOML parse failure must never echo file contents: {error:?}"
    );

    // Remove the file so later assertions are unaffected.
    std::fs::remove_file(&broken).expect("delete the broken Flow file");

    let response: FlowListResponse = parse(
        &send(
            &rig,
            flow_list_request_schema_name(),
            flow_list_response_schema_name(),
            serde_json::to_value(FlowListRequest {}).expect("serialize"),
        )
        .await,
    );
    assert!(
        response.ok,
        "flow.list must recover once the file is gone: {:?}",
        response.error
    );
    assert!(response.flows.is_empty());

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 17b. One broken file never hides its neighbours
// ---------------------------------------------------------------------------

#[tokio::test]
async fn one_broken_file_never_hides_its_neighbours() {
    let rig = rig().await;
    send(
        &rig,
        flow_upsert_request_schema_name(),
        flow_upsert_response_schema_name(),
        json!({ "flow": flow_json("evening"), "reason": "set up" }),
    )
    .await;
    std::fs::write(rig.root.join("flows/late.toml"), "id = \"late\"\n").expect("broken flow");
    std::fs::create_dir_all(rig.root.join("rooms.toml")).expect("rooms folder");

    let flows: FlowListResponse = parse(
        &send(
            &rig,
            flow_list_request_schema_name(),
            flow_list_response_schema_name(),
            serde_json::to_value(FlowListRequest {}).expect("serialize"),
        )
        .await,
    );
    assert!(flows.ok, "{:?}", flows.error);
    assert_eq!(flows.flows.len(), 1, "the good routine is still listed");
    assert_eq!(flows.not_loaded.len(), 1, "{:?}", flows.not_loaded);

    let home: HomeGetResponse = parse(
        &send(
            &rig,
            home_get_request_schema_name(),
            home_get_response_schema_name(),
            serde_json::to_value(HomeGetRequest {}).expect("serialize"),
        )
        .await,
    );
    assert!(home.ok, "a folder in place of rooms.toml never hides the home: {:?}", home.error);

    rig.harness.shutdown();
}

// ---------------------------------------------------------------------------
// 18. A second store on the same root fails while the Adapter runs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_second_store_on_the_same_root_fails_while_the_adapter_runs() {
    let Rig {
        harness,
        adapter,
        root,
        thing_id: _,
        _dir,
    } = rig().await;

    let refused = ConfigStore::open(&root)
        .err()
        .expect("a second store on the same root must fail while the Adapter is mounted");
    let rendered = refused.to_string();
    assert!(
        rendered.contains(".lock"),
        "the refusal must name the lock file: {rendered}"
    );
    assert!(
        rendered.contains("locked by another ConfigStore or process"),
        "the refusal must explain the exclusive root lock: {rendered}"
    );

    harness.shutdown();
    drop(adapter);

    // The Adapter's task releases the lock when it stops, so the root reopens shortly.
    let mut reopened = None;
    for _ in 0..100 {
        match ConfigStore::open(&root) {
            Ok(store) => {
                reopened = Some(store);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let store = reopened.expect("the exclusive root lock is released once the Adapter stops");
    assert_eq!(
        store.head_revision().expect("head"),
        0,
        "only the baseline revision was published"
    );
    drop(store);
}
