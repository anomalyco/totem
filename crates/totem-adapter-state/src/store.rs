//! Removable durable state store for Totem.
//!
//! Persists household state across daemon restarts:
//! - `thing_mounts`: the canonical `ThingId` behind every mounted [`Path`], so identity
//!   survives restarts and Grants pinned to a Thing keep pointing at the same Thing.
//! - `protected_loads`: owner assignments by full Thing identity.
//! - `grants`: serialized [`Grant`]s.
//! - `principals`: household principals with **only** a SHA-256 digest of their bearer
//!   token. The plaintext token is returned once at mint time and never stored.
//! - `flows`: declarative [`FlowSpec`]s.
//! - `scenes`: [`SceneSpec`]s as the routine engine last confirmed them, in the order they
//!   were first stored.
//!
//! The store configures `PRAGMA secure_delete = ON`, `PRAGMA journal_mode = WAL`,
//! `PRAGMA synchronous = FULL`, `PRAGMA foreign_keys = ON`, and restricts the database
//! plus its `-wal` / `-shm` files to `0600` on Unix.

use std::path::{Path as FsPath, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use totem_adapter_flow::{FlowSpec, SceneSpec};
use totem_adapter_sdk::totem_core::{
    CoreError, Grant, IdentityJournal, KnownThing, Path, PathTree, PrincipalId, SchemaName, ThingId,
    ThingRecord,
};
use uuid::Uuid;

use crate::principal::{PrincipalRecord, PrincipalRole, RoleGrants};

/// Prefix of every household bearer token (`totem_p_<base64url of 32 CSPRNG bytes>`).
pub const PRINCIPAL_TOKEN_PREFIX: &str = "totem_p_";

/// Number of CSPRNG bytes behind a household bearer token.
pub const PRINCIPAL_TOKEN_BYTES: usize = 32;

/// Bounded page size for internal listing queries.
const LIST_LIMIT: i64 = 100_000;

/// Storage location for a [`StateStore`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StateStorage {
    /// Ephemeral in-memory SQLite database (no files on disk).
    #[default]
    InMemory,
    /// Durable SQLite file configured in WAL mode with `0600` permissions on Unix.
    SqliteFile(PathBuf),
}

/// Persisted mount record: the canonical `ThingId` for a primary [`Path`] plus aliases.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedThingMount {
    pub thing_id: ThingId,
    pub primary_path: Path,
    pub aliases: Vec<Path>,
    pub schemas_emitted: Vec<SchemaName>,
    pub schemas_accepted: Vec<SchemaName>,
    pub owner: Option<PrincipalId>,
    pub created_at: DateTime<Utc>,
}

/// Thread-safe durable state store backed by SQLite.
pub struct StateStore {
    conn: Mutex<Connection>,
    storage: StateStorage,
}

impl StateStore {
    /// Opens or creates the state store described by `storage`.
    pub fn open(storage: &StateStorage) -> Result<Self, CoreError> {
        let conn = match storage {
            StateStorage::InMemory => Connection::open_in_memory(),
            StateStorage::SqliteFile(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            CoreError::Adapter(format!(
                                "failed to create state database directory: {e}"
                            ))
                        })?;
                    }
                }
                precreate_private_file(path)?;
                Connection::open(path)
            }
        }
        .map_err(|e| CoreError::Adapter(format!("failed to open state sqlite store: {e}")))?;

        conn.execute_batch(
            "PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| CoreError::Adapter(format!("failed to configure state sqlite store: {e}")))?;

        if let StateStorage::SqliteFile(path) = storage {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to configure state WAL mode: {e}"))
                })?;
            restrict_file_permissions(path)?;
        }

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS thing_mounts (
                primary_path TEXT PRIMARY KEY,
                thing_uuid TEXT NOT NULL,
                generation INTEGER NOT NULL,
                aliases_json TEXT NOT NULL,
                schemas_emitted_json TEXT NOT NULL,
                schemas_accepted_json TEXT NOT NULL,
                owner TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_thing_mounts_thing
                ON thing_mounts (thing_uuid, generation);

            CREATE TABLE IF NOT EXISTS protected_loads (
                thing_uuid TEXT NOT NULL,
                generation INTEGER NOT NULL,
                PRIMARY KEY (thing_uuid, generation)
            );

            CREATE TABLE IF NOT EXISTS grants (
                grant_id TEXT PRIMARY KEY,
                principal TEXT NOT NULL,
                grant_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_grants_principal
                ON grants (principal, created_at);

            CREATE TABLE IF NOT EXISTS principals (
                principal_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL,
                kind TEXT NOT NULL,
                subscriber_class TEXT NOT NULL,
                token_hash BLOB NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_principals_active
                ON principals (revoked);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_token_hash
                ON principals (token_hash);

            CREATE TABLE IF NOT EXISTS flows (
                flow_id TEXT PRIMARY KEY,
                spec_json TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scenes (
                position INTEGER PRIMARY KEY AUTOINCREMENT,
                scene_id TEXT NOT NULL UNIQUE,
                spec_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS thing_identities (
                path TEXT PRIMARY KEY,
                thing_uuid TEXT NOT NULL,
                generation INTEGER NOT NULL,
                owner TEXT,
                since TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| CoreError::Adapter(format!("failed to initialize state schema: {e}")))?;

        // A store written before identities were kept on their own has them only in
        // `thing_mounts`: carry those over once, so those Things keep their ids.
        conn.execute_batch(
            "INSERT INTO thing_identities (path, thing_uuid, generation, owner, since, updated_at)
                 SELECT primary_path, thing_uuid, generation, owner, created_at, updated_at
                 FROM thing_mounts
                 WHERE NOT EXISTS (SELECT 1 FROM thing_identities);",
        )
        .map_err(|e| CoreError::Adapter(format!("failed to carry over Thing identities: {e}")))?;

        if let StateStorage::SqliteFile(path) = storage {
            restrict_file_permissions(path)?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
            storage: storage.clone(),
        })
    }

    /// Returns the storage location this store was opened with.
    pub fn storage(&self) -> &StateStorage {
        &self.storage
    }

    /// Returns `true` when SQLite `secure_delete` is active for this connection.
    pub fn is_secure_delete_enabled(&self) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let value: i64 = conn
            .query_row("PRAGMA secure_delete;", [], |row| row.get(0))
            .map_err(|e| CoreError::Adapter(format!("failed to read secure_delete pragma: {e}")))?;
        Ok(value != 0)
    }

    /// Checkpoints the write-ahead log into the main database and re-applies `0600`.
    pub fn checkpoint_wal(&self) -> Result<(), CoreError> {
        let conn = self.conn.lock();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| CoreError::Adapter(format!("failed to checkpoint WAL: {e}")))?;
        drop(conn);
        if let StateStorage::SqliteFile(path) = &self.storage {
            restrict_file_permissions(path)?;
        }
        Ok(())
    }

    /// Keeps `known` as the identity of `path`, or forgets the path's identity on `None`.
    pub fn record_identity(&self, path: &Path, known: Option<&KnownThing>) -> Result<(), CoreError> {
        let conn = self.conn.lock();
        match known {
            Some(known) => conn
                .execute(
                    "INSERT INTO thing_identities (path, thing_uuid, generation, owner, since, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(path) DO UPDATE SET
                         thing_uuid = excluded.thing_uuid,
                         generation = excluded.generation,
                         owner = excluded.owner,
                         since = excluded.since,
                         updated_at = excluded.updated_at",
                    params![
                        path.as_str(),
                        known.thing_id.id.to_string(),
                        generation_to_db(known.thing_id)?,
                        known.owner.as_ref().map(PrincipalId::as_str),
                        known.since.to_rfc3339(),
                        Utc::now().to_rfc3339(),
                    ],
                )
                .map(|_| ()),
            None => conn
                .execute(
                    "DELETE FROM thing_identities WHERE path = ?1",
                    params![path.as_str()],
                )
                .map(|_| ()),
        }
        .map_err(|e| CoreError::Adapter(format!("failed to keep a Thing identity: {e}")))
    }

    /// Called serially by the household writer after it checks owner access.
    /// A tightening takes effect before persistence; a relaxation only after
    /// persistence. A failed write can therefore never lower protection.
    pub fn set_protected_load(&self, bus: &totem_adapter_sdk::totem_core::EventBus,
        id: ThingId, protected: bool) -> Result<(), CoreError> {
        if protected {
            bus.protect_load(id, true)?;
        }
        let sql = if protected {
            "INSERT OR IGNORE INTO protected_loads (thing_uuid, generation) VALUES (?1, ?2)"
        } else {
            "DELETE FROM protected_loads WHERE thing_uuid = ?1 AND generation = ?2"
        };
        self.conn.lock().execute(sql, params![id.id.to_string(), id.generation])
            .map_err(|err| CoreError::Adapter(format!("could not keep load protection: {err}")))?;
        if !protected {
            bus.protect_load(id, false)?;
        }
        Ok(())
    }

    /// Never truncate the protection list: an incomplete restore must fail closed.
    pub fn protected_loads(&self) -> Result<Vec<ThingId>, CoreError> {
        let read = |err| CoreError::Adapter(format!("could not read protected loads: {err}"));
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT thing_uuid, generation FROM protected_loads").map_err(read)?;
        let mut rows = stmt.query([]).map_err(read)?;
        let mut ids = Vec::new();
        while let Some(row) = rows.next().map_err(read)? {
            if ids.len() >= totem_adapter_sdk::totem_core::safety::MAX_TRACKED_THINGS {
                return Err(CoreError::ResourceExhausted("protected loads".into()));
            }
            ids.push(thing_id_from_parts(&row.get::<_, String>(0).map_err(read)?, row.get(1).map_err(read)?)?);
        }
        Ok(ids)
    }

    /// Every kept Thing identity, ordered by path.
    pub fn list_identities(&self) -> Result<Vec<(Path, KnownThing)>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT path, thing_uuid, generation, owner, since FROM thing_identities
                 ORDER BY path ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare identity listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to list Thing identities: {e}")))?;
        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read identity row: {e}")))?
        {
            let read = |e: rusqlite::Error| {
                CoreError::Adapter(format!("failed to read identity column: {e}"))
            };
            let path: String = row.get(0).map_err(read)?;
            let uuid: String = row.get(1).map_err(read)?;
            let generation: i64 = row.get(2).map_err(read)?;
            let owner: Option<String> = row.get(3).map_err(read)?;
            let since: String = row.get(4).map_err(read)?;
            out.push((
                Path::new(path)?,
                KnownThing {
                    thing_id: thing_id_from_parts(&uuid, generation)?,
                    owner: owner.map(PrincipalId::new).transpose()?,
                    since: parse_timestamp(&since)?,
                },
            ));
        }
        Ok(out)
    }

    /// Inserts or replaces the persisted mount for `mount.primary_path`.
    pub fn upsert_thing_mount(&self, mount: &PersistedThingMount) -> Result<(), CoreError> {
        let conn = self.conn.lock();
        write_thing_mount(&conn, mount)
    }

    /// Inserts or replaces the persisted mount for a runtime [`ThingRecord`].
    pub fn upsert_thing_record(&self, rec: &ThingRecord) -> Result<(), CoreError> {
        self.upsert_thing_mount(&PersistedThingMount {
            thing_id: rec.thing_id,
            primary_path: rec.primary_path.clone(),
            aliases: rec.aliases.clone(),
            schemas_emitted: rec.schemas_emitted.clone(),
            schemas_accepted: rec.schemas_accepted.clone(),
            owner: rec.owner.clone(),
            created_at: rec.created_at,
        })
    }

    /// Removes the mount whose primary path is `primary_path`, returning whether a row existed.
    pub fn remove_thing_mount(&self, primary_path: &Path) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let removed = conn
            .execute(
                "DELETE FROM thing_mounts WHERE primary_path = ?1",
                params![primary_path.as_str()],
            )
            .map_err(|e| CoreError::Adapter(format!("failed to remove Thing mount: {e}")))?;
        Ok(removed > 0)
    }

    /// Looks up the persisted mount mounted at `path`.
    pub fn get_thing_by_path(&self, path: &Path) -> Result<Option<PersistedThingMount>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!("{SELECT_MOUNT} WHERE primary_path = ?1 LIMIT 1"))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Thing lookup: {e}")))?;
        let mut rows = stmt
            .query(params![path.as_str()])
            .map_err(|e| CoreError::Adapter(format!("failed to query Thing by path: {e}")))?;
        match rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Thing row: {e}")))?
        {
            Some(row) => Ok(Some(mount_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Looks up the persisted mount for an immutable `ThingId`.
    pub fn get_thing_by_id(
        &self,
        thing_id: ThingId,
    ) -> Result<Option<PersistedThingMount>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "{SELECT_MOUNT} WHERE thing_uuid = ?1 AND generation = ?2 ORDER BY primary_path LIMIT 1"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Thing lookup: {e}")))?;
        let mut rows = stmt
            .query(params![
                thing_id.id.to_string(),
                generation_to_db(thing_id)?
            ])
            .map_err(|e| CoreError::Adapter(format!("failed to query Thing by id: {e}")))?;
        match rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Thing row: {e}")))?
        {
            Some(row) => Ok(Some(mount_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Lists every persisted mount ordered by primary path.
    pub fn list_thing_mounts(&self) -> Result<Vec<PersistedThingMount>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "{SELECT_MOUNT} ORDER BY primary_path ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Thing listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to list Thing mounts: {e}")))?;
        let mut mounts = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Thing row: {e}")))?
        {
            mounts.push(mount_from_row(row)?);
        }
        Ok(mounts)
    }

    /// Synchronizes the persisted identity of every non-adapter mounted Thing in `tree`.
    ///
    /// `/system/**`, `/adapters/**`, and mounts owned by an Adapter principal
    /// (`/adapters/...`) are skipped: built-in and hardware Adapters re-mount their own
    /// control/hardware Things at boot, so persisting them would cause `PathAlreadyMounted`
    /// collisions on restart. When a path is already persisted with the same owner and the
    /// incoming generation is not newer, the persisted `ThingId` is preserved so a daemon
    /// restart never silently transfers Thing-pinned Grants to new hardware.
    pub fn sync_paths_from_tree(&self, tree: &PathTree) -> Result<usize, CoreError> {
        let mut written = 0usize;
        for rec in tree.list() {
            if is_ephemeral_adapter_mount(&rec.primary_path, rec.owner.as_ref()) {
                continue;
            }
            let existing = self.get_thing_by_path(&rec.primary_path)?;
            let thing_id = match existing {
                Some(existing)
                    if existing.owner == rec.owner
                        && rec.thing_id.generation <= existing.thing_id.generation =>
                {
                    existing.thing_id
                }
                _ => rec.thing_id,
            };
            self.upsert_thing_mount(&PersistedThingMount {
                thing_id,
                primary_path: rec.primary_path.clone(),
                aliases: rec.aliases.clone(),
                schemas_emitted: rec.schemas_emitted.clone(),
                schemas_accepted: rec.schemas_accepted.clone(),
                owner: rec.owner.clone(),
                created_at: rec.created_at,
            })?;
            written += 1;
        }
        Ok(written)
    }

    /// Inserts or replaces a Grant.
    pub fn upsert_grant(&self, grant: &Grant) -> Result<(), CoreError> {
        let conn = self.conn.lock();
        write_grant(&conn, grant)
    }

    /// Deletes a Grant by id, returning whether it existed.
    pub fn delete_grant(&self, grant_id: Uuid) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let removed = conn
            .execute(
                "DELETE FROM grants WHERE grant_id = ?1",
                params![grant_id.to_string()],
            )
            .map_err(|e| CoreError::Adapter(format!("failed to delete Grant: {e}")))?;
        Ok(removed > 0)
    }

    /// Deletes every Grant belonging to `principal`, returning the number removed.
    pub fn delete_grants_for_principal(&self, principal: &PrincipalId) -> Result<usize, CoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM grants WHERE principal = ?1",
            params![principal.as_str()],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to delete principal Grants: {e}")))
    }

    /// Lists every persisted Grant ordered by creation time.
    pub fn list_grants(&self) -> Result<Vec<Grant>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT grant_json FROM grants ORDER BY created_at ASC, grant_id ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Grant listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to list Grants: {e}")))?;
        let mut grants = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Grant row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| CoreError::Adapter(format!("failed to read Grant json: {e}")))?;
            grants.push(decode_json(&raw, "Grant")?);
        }
        Ok(grants)
    }

    /// Lists persisted Grants for one principal ordered by creation time.
    pub fn list_grants_for_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<Grant>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT grant_json FROM grants WHERE principal = ?1
                 ORDER BY created_at ASC, grant_id ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Grant listing: {e}")))?;
        let mut rows = stmt
            .query(params![principal.as_str()])
            .map_err(|e| CoreError::Adapter(format!("failed to list principal Grants: {e}")))?;
        let mut grants = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Grant row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| CoreError::Adapter(format!("failed to read Grant json: {e}")))?;
            grants.push(decode_json(&raw, "Grant")?);
        }
        Ok(grants)
    }

    /// Mints a principal, persists its SHA-256 token digest plus role default Grants
    /// inside one transaction, and returns the plaintext bearer token exactly once.
    ///
    /// Household principals MUST live under `/principals/<name>` and may never
    /// collide with `/principals/root`, `/adapters/...`, or `/system/...`.
    pub fn mint_principal(
        &self,
        principal: PrincipalId,
        role: PrincipalRole,
        display_name: impl Into<String>,
    ) -> Result<MintedPrincipal, CoreError> {
        validate_household_principal_id(&principal)?;
        let (bearer_token, token_hash) = mint_token()?;
        let grants = role.default_grants(&principal);
        let now = Utc::now();
        let record = PrincipalRecord {
            principal: principal.clone(),
            role,
            display_name: display_name.into(),
            kind: role.principal_kind(),
            subscriber_class: role.subscriber_class(),
            revoked: false,
            created_at: now,
            updated_at: now,
        };

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Adapter(format!("failed to begin mint transaction: {e}")))?;

        let existing: Option<i64> = tx
            .query_row(
                "SELECT revoked FROM principals WHERE principal_id = ?1",
                params![principal.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Adapter(format!("failed to inspect principal: {e}")))?;
        match existing {
            Some(0) => {
                return Err(CoreError::Adapter(format!(
                    "principal '{}' already exists",
                    principal.as_str()
                )));
            }
            // A revoked id is given access again: its record is replaced, with a new token
            // digest (the old token stays dead) and only the new role's grants.
            Some(_) => {
                tx.execute(
                    "DELETE FROM grants WHERE principal = ?1",
                    params![principal.as_str()],
                )
                .map_err(|e| CoreError::Adapter(format!("failed to clear revoked Grants: {e}")))?;
                tx.execute(
                    "DELETE FROM principals WHERE principal_id = ?1 AND revoked = 1",
                    params![principal.as_str()],
                )
                .map_err(|e| CoreError::Adapter(format!("failed to replace revoked principal: {e}")))?;
            }
            None => {}
        }

        write_principal(&tx, &record, &token_hash)?;
        for grant in &grants {
            write_grant(&tx, grant)?;
        }

        tx.commit()
            .map_err(|e| CoreError::Adapter(format!("failed to commit mint transaction: {e}")))?;

        Ok(MintedPrincipal {
            record,
            bearer_token,
            grants,
        })
    }

    /// Replaces a principal's bearer token digest, invalidating the previous token.
    pub fn rotate_principal_token(
        &self,
        principal: &PrincipalId,
    ) -> Result<MintedPrincipal, CoreError> {
        let (bearer_token, token_hash) = mint_token()?;
        let now = Utc::now();

        let conn = self.conn.lock();
        let mut record = read_principal(&conn, principal)?.ok_or_else(|| {
            CoreError::Adapter(format!("principal '{}' not found", principal.as_str()))
        })?;
        if record.revoked {
            return Err(CoreError::Denied(format!(
                "principal '{}' is revoked",
                principal.as_str()
            )));
        }
        let updated = conn
            .execute(
                "UPDATE principals SET token_hash = ?2, updated_at = ?3
                 WHERE principal_id = ?1 AND revoked = 0",
                params![principal.as_str(), token_hash, now.to_rfc3339()],
            )
            .map_err(|e| CoreError::Adapter(format!("failed to rotate principal token: {e}")))?;
        if updated == 0 {
            return Err(CoreError::Adapter(format!(
                "principal '{}' not found",
                principal.as_str()
            )));
        }
        record.updated_at = now;
        let grants = list_grants_for_principal_conn(&conn, principal)?;
        Ok(MintedPrincipal {
            record,
            bearer_token,
            grants,
        })
    }

    /// Revokes a principal, deletes its Grants, and returns whether it was active.
    pub fn revoke_principal(&self, principal: &PrincipalId) -> Result<bool, CoreError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Adapter(format!("failed to begin revoke transaction: {e}")))?;
        let updated = tx
            .execute(
                "UPDATE principals SET revoked = 1, updated_at = ?2
                 WHERE principal_id = ?1 AND revoked = 0",
                params![principal.as_str(), Utc::now().to_rfc3339()],
            )
            .map_err(|e| CoreError::Adapter(format!("failed to revoke principal: {e}")))?;
        tx.execute(
            "DELETE FROM grants WHERE principal = ?1",
            params![principal.as_str()],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to delete revoked Grants: {e}")))?;
        tx.commit()
            .map_err(|e| CoreError::Adapter(format!("failed to commit revoke transaction: {e}")))?;
        Ok(updated > 0)
    }

    /// Authenticates a raw bearer token against the digest index.
    ///
    /// Every active principal's digest is compared with [`subtle::ConstantTimeEq`];
    /// the scan never short-circuits so response timing does not reveal which
    /// principal (if any) matched.
    pub fn authenticate_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<PrincipalRecord>, CoreError> {
        let Some(token) = raw_token.trim().strip_prefix(PRINCIPAL_TOKEN_PREFIX) else {
            return Ok(None);
        };
        if token.is_empty() {
            return Ok(None);
        }
        match URL_SAFE_NO_PAD.decode(token) {
            Ok(bytes) if bytes.len() == PRINCIPAL_TOKEN_BYTES => {}
            _ => return Ok(None),
        }

        let presented = sha256(raw_token.trim().as_bytes());
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "{SELECT_PRINCIPAL} WHERE token_hash = ?1 AND revoked = 0 LIMIT 1"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare principal lookup: {e}")))?;
        let mut rows = stmt
            .query(params![presented.as_slice()])
            .map_err(|e| CoreError::Adapter(format!("failed to query principal digest: {e}")))?;

        let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read principal row: {e}")))?
        else {
            return Ok(None);
        };
        let stored: Vec<u8> = row
            .get("token_hash")
            .map_err(|e| CoreError::Adapter(format!("failed to read token digest: {e}")))?;
        if !bool::from(stored.as_slice().ct_eq(presented.as_slice())) {
            return Ok(None);
        }
        match principal_from_row(row) {
            Ok(record) => Ok(Some(record)),
            Err(err) => {
                tracing::warn!(error = %err, "ignoring corrupt principal row during authentication");
                Ok(None)
            }
        }
    }

    /// Lists all revoked principal identifiers (used by the daemon to propagate live revocations).
    pub fn list_revoked_principals(&self) -> Result<Vec<PrincipalId>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT principal_id FROM principals WHERE revoked = 1 ORDER BY principal_id ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare revoked listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to query revoked principals: {e}")))?;
        let mut revoked = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read revoked principal: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| CoreError::Adapter(format!("failed to read principal id: {e}")))?;
            if let Ok(id) = PrincipalId::new(&raw) {
                revoked.push(id);
            }
        }
        Ok(revoked)
    }

    /// Lists every persisted principal ordered by creation time.
    pub fn list_principals(&self) -> Result<Vec<PrincipalRecord>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "{SELECT_PRINCIPAL} ORDER BY created_at ASC, principal_id ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare principal listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to list principals: {e}")))?;
        let mut principals = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read principal row: {e}")))?
        {
            principals.push(principal_from_row(row)?);
        }
        Ok(principals)
    }

    /// Looks up one persisted principal.
    pub fn get_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<PrincipalRecord>, CoreError> {
        let conn = self.conn.lock();
        read_principal(&conn, principal)
    }

    /// Inserts or replaces a declarative [`FlowSpec`] by its id.
    pub fn upsert_flow(&self, spec: &FlowSpec) -> Result<(), CoreError> {
        let encoded = serde_json::to_string(spec)
            .map_err(|e| CoreError::Adapter(format!("failed to encode FlowSpec: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO flows (flow_id, spec_json, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(flow_id) DO UPDATE SET
                 spec_json = excluded.spec_json,
                 enabled = excluded.enabled,
                 updated_at = excluded.updated_at",
            params![
                spec.id.as_str(),
                encoded,
                i64::from(spec.enabled),
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to persist FlowSpec: {e}")))?;
        Ok(())
    }

    /// Removes a persisted Flow by id, returning whether it existed.
    pub fn remove_flow(&self, flow_id: &str) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let removed = conn
            .execute("DELETE FROM flows WHERE flow_id = ?1", params![flow_id])
            .map_err(|e| CoreError::Adapter(format!("failed to remove Flow: {e}")))?;
        Ok(removed > 0)
    }

    /// Looks up a persisted Flow by id.
    pub fn get_flow(&self, flow_id: &str) -> Result<Option<FlowSpec>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT spec_json FROM flows WHERE flow_id = ?1 LIMIT 1")
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Flow lookup: {e}")))?;
        let mut rows = stmt
            .query(params![flow_id])
            .map_err(|e| CoreError::Adapter(format!("failed to query Flow: {e}")))?;
        match rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Flow row: {e}")))?
        {
            Some(row) => {
                let raw: String = row
                    .get(0)
                    .map_err(|e| CoreError::Adapter(format!("failed to read Flow json: {e}")))?;
                Ok(Some(decode_json(&raw, "FlowSpec")?))
            }
            None => Ok(None),
        }
    }

    /// Lists every persisted Flow ordered by flow id.
    pub fn list_flows(&self) -> Result<Vec<FlowSpec>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT spec_json FROM flows ORDER BY flow_id ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Flow listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to list Flows: {e}")))?;
        let mut flows = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Flow row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| CoreError::Adapter(format!("failed to read Flow json: {e}")))?;
            flows.push(decode_json(&raw, "FlowSpec")?);
        }
        Ok(flows)
    }

    /// Inserts or replaces a [`SceneSpec`] by its id. A replaced Scene keeps its position.
    pub fn upsert_scene(&self, scene: &SceneSpec) -> Result<(), CoreError> {
        let encoded = serde_json::to_string(scene)
            .map_err(|e| CoreError::Adapter(format!("failed to encode SceneSpec: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO scenes (scene_id, spec_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(scene_id) DO UPDATE SET
                 spec_json = excluded.spec_json,
                 updated_at = excluded.updated_at",
            params![scene.id.as_str(), encoded, Utc::now().to_rfc3339()],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to persist SceneSpec: {e}")))?;
        Ok(())
    }

    /// Removes a persisted Scene by id, returning whether it existed.
    pub fn remove_scene(&self, scene_id: &str) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let removed = conn
            .execute("DELETE FROM scenes WHERE scene_id = ?1", params![scene_id])
            .map_err(|e| CoreError::Adapter(format!("failed to remove Scene: {e}")))?;
        Ok(removed > 0)
    }

    /// Lists every persisted Scene in the order it was first stored.
    pub fn list_scenes(&self) -> Result<Vec<SceneSpec>, CoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT spec_json FROM scenes ORDER BY position ASC LIMIT {LIST_LIMIT}"
            ))
            .map_err(|e| CoreError::Adapter(format!("failed to prepare Scene listing: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Adapter(format!("failed to list Scenes: {e}")))?;
        let mut scenes = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Adapter(format!("failed to read Scene row: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| CoreError::Adapter(format!("failed to read Scene json: {e}")))?;
            scenes.push(decode_json(&raw, "SceneSpec")?);
        }
        Ok(scenes)
    }
}

/// Keeps every identity the hub learns or forgets, as it happens, so a device has the same id
/// after a restart. A write that fails is logged: the device keeps its id until the hub stops.
impl IdentityJournal for StateStore {
    fn record(&self, path: &Path, known: Option<&KnownThing>) {
        if let Err(err) = self.record_identity(path, known) {
            tracing::warn!(path = %path, error = %err, "could not keep a device's id");
        }
    }
}

const SELECT_MOUNT: &str = "SELECT primary_path, thing_uuid, generation, aliases_json,
    schemas_emitted_json, schemas_accepted_json, owner, created_at FROM thing_mounts";

const SELECT_PRINCIPAL: &str = "SELECT principal_id, role, display_name, kind,
    subscriber_class, token_hash, revoked, created_at, updated_at FROM principals";

fn write_thing_mount(conn: &Connection, mount: &PersistedThingMount) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO thing_mounts
            (primary_path, thing_uuid, generation, aliases_json, schemas_emitted_json,
             schemas_accepted_json, owner, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(primary_path) DO UPDATE SET
             thing_uuid = excluded.thing_uuid,
             generation = excluded.generation,
             aliases_json = excluded.aliases_json,
             schemas_emitted_json = excluded.schemas_emitted_json,
             schemas_accepted_json = excluded.schemas_accepted_json,
             owner = excluded.owner,
             created_at = excluded.created_at,
             updated_at = excluded.updated_at",
        params![
            mount.primary_path.as_str(),
            mount.thing_id.id.to_string(),
            generation_to_db(mount.thing_id)?,
            encode_paths(&mount.aliases)?,
            encode_schemas(&mount.schemas_emitted)?,
            encode_schemas(&mount.schemas_accepted)?,
            mount.owner.as_ref().map(PrincipalId::as_str),
            mount.created_at.to_rfc3339(),
            Utc::now().to_rfc3339(),
        ],
    )
    .map_err(|e| CoreError::Adapter(format!("failed to persist Thing mount: {e}")))?;
    Ok(())
}

fn mount_from_row(row: &Row<'_>) -> Result<PersistedThingMount, CoreError> {
    let primary_path: String = row
        .get("primary_path")
        .map_err(|e| CoreError::Adapter(format!("failed to read Thing path: {e}")))?;
    let thing_uuid: String = row
        .get("thing_uuid")
        .map_err(|e| CoreError::Adapter(format!("failed to read Thing id: {e}")))?;
    let generation: i64 = row
        .get("generation")
        .map_err(|e| CoreError::Adapter(format!("failed to read Thing generation: {e}")))?;
    let aliases_json: String = row
        .get("aliases_json")
        .map_err(|e| CoreError::Adapter(format!("failed to read Thing aliases: {e}")))?;
    let emitted_json: String = row
        .get("schemas_emitted_json")
        .map_err(|e| CoreError::Adapter(format!("failed to read emitted schemas: {e}")))?;
    let accepted_json: String = row
        .get("schemas_accepted_json")
        .map_err(|e| CoreError::Adapter(format!("failed to read accepted schemas: {e}")))?;
    let owner: Option<String> = row
        .get("owner")
        .map_err(|e| CoreError::Adapter(format!("failed to read Thing owner: {e}")))?;
    let created_at: String = row
        .get("created_at")
        .map_err(|e| CoreError::Adapter(format!("failed to read Thing timestamp: {e}")))?;

    Ok(PersistedThingMount {
        thing_id: thing_id_from_parts(&thing_uuid, generation)?,
        primary_path: Path::new(&primary_path)?,
        aliases: decode_paths(&aliases_json)?,
        schemas_emitted: decode_schemas(&emitted_json)?,
        schemas_accepted: decode_schemas(&accepted_json)?,
        owner: owner.as_deref().map(PrincipalId::new).transpose()?,
        created_at: parse_timestamp(&created_at)?,
    })
}

fn write_grant(conn: &Connection, grant: &Grant) -> Result<(), CoreError> {
    let encoded = serde_json::to_string(grant)
        .map_err(|e| CoreError::Adapter(format!("failed to encode Grant: {e}")))?;
    conn.execute(
        "INSERT INTO grants (grant_id, principal, grant_json, created_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(grant_id) DO UPDATE SET
             principal = excluded.principal,
             grant_json = excluded.grant_json,
             created_at = excluded.created_at",
        params![
            grant.id.to_string(),
            grant.principal.as_str(),
            encoded,
            grant.created_at.to_rfc3339(),
        ],
    )
    .map_err(|e| CoreError::Adapter(format!("failed to persist Grant: {e}")))?;
    Ok(())
}

fn list_grants_for_principal_conn(
    conn: &Connection,
    principal: &PrincipalId,
) -> Result<Vec<Grant>, CoreError> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT grant_json FROM grants WHERE principal = ?1
             ORDER BY created_at ASC, grant_id ASC LIMIT {LIST_LIMIT}"
        ))
        .map_err(|e| CoreError::Adapter(format!("failed to prepare Grant listing: {e}")))?;
    let mut rows = stmt
        .query(params![principal.as_str()])
        .map_err(|e| CoreError::Adapter(format!("failed to list principal Grants: {e}")))?;
    let mut grants = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| CoreError::Adapter(format!("failed to read Grant row: {e}")))?
    {
        let raw: String = row
            .get(0)
            .map_err(|e| CoreError::Adapter(format!("failed to read Grant json: {e}")))?;
        grants.push(decode_json(&raw, "Grant")?);
    }
    Ok(grants)
}

fn write_principal(
    conn: &Connection,
    record: &PrincipalRecord,
    token_hash: &[u8; 32],
) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO principals
            (principal_id, role, display_name, kind, subscriber_class, token_hash,
             revoked, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            record.principal.as_str(),
            record.role.as_str(),
            record.display_name.as_str(),
            encode_json(&record.kind, "PrincipalKind")?,
            encode_json(&record.subscriber_class, "SubscriberClass")?,
            token_hash.as_slice(),
            i64::from(record.revoked),
            record.created_at.to_rfc3339(),
            record.updated_at.to_rfc3339(),
        ],
    )
    .map_err(|e| CoreError::Adapter(format!("failed to persist principal: {e}")))?;
    Ok(())
}

fn read_principal(
    conn: &Connection,
    principal: &PrincipalId,
) -> Result<Option<PrincipalRecord>, CoreError> {
    let mut stmt = conn
        .prepare(&format!(
            "{SELECT_PRINCIPAL} WHERE principal_id = ?1 LIMIT 1"
        ))
        .map_err(|e| CoreError::Adapter(format!("failed to prepare principal lookup: {e}")))?;
    let mut rows = stmt
        .query(params![principal.as_str()])
        .map_err(|e| CoreError::Adapter(format!("failed to query principal: {e}")))?;
    match rows
        .next()
        .map_err(|e| CoreError::Adapter(format!("failed to read principal row: {e}")))?
    {
        Some(row) => Ok(Some(principal_from_row(row)?)),
        None => Ok(None),
    }
}

fn principal_from_row(row: &Row<'_>) -> Result<PrincipalRecord, CoreError> {
    let principal_id: String = row
        .get("principal_id")
        .map_err(|e| CoreError::Adapter(format!("failed to read principal id: {e}")))?;
    let role: String = row
        .get("role")
        .map_err(|e| CoreError::Adapter(format!("failed to read principal role: {e}")))?;
    let display_name: String = row
        .get("display_name")
        .map_err(|e| CoreError::Adapter(format!("failed to read display name: {e}")))?;
    let kind: String = row
        .get("kind")
        .map_err(|e| CoreError::Adapter(format!("failed to read principal kind: {e}")))?;
    let subscriber_class: String = row
        .get("subscriber_class")
        .map_err(|e| CoreError::Adapter(format!("failed to read subscriber class: {e}")))?;
    let revoked: i64 = row
        .get("revoked")
        .map_err(|e| CoreError::Adapter(format!("failed to read revocation flag: {e}")))?;
    let created_at: String = row
        .get("created_at")
        .map_err(|e| CoreError::Adapter(format!("failed to read principal timestamp: {e}")))?;
    let updated_at: String = row
        .get("updated_at")
        .map_err(|e| CoreError::Adapter(format!("failed to read principal timestamp: {e}")))?;

    let role = PrincipalRole::parse(&role)?;
    let kind = decode_json(&kind, "PrincipalKind")?;
    let subscriber_class = decode_json(&subscriber_class, "SubscriberClass")?;
    if role.principal_kind() != kind || role.subscriber_class() != subscriber_class {
        return Err(CoreError::Denied("inconsistent household principal classification".into()));
    }
    Ok(PrincipalRecord {
        principal: PrincipalId::new(&principal_id)?,
        role,
        display_name,
        kind,
        subscriber_class,
        revoked: revoked != 0,
        created_at: parse_timestamp(&created_at)?,
        updated_at: parse_timestamp(&updated_at)?,
    })
}

/// A principal plus its plaintext bearer token, returned exactly once at mint time.
///
/// The custom [`std::fmt::Debug`] implementation redacts the token so it can never leak
/// through logs, tracing fields or assertion output.
pub struct MintedPrincipal {
    pub record: PrincipalRecord,
    pub bearer_token: String,
    pub grants: Vec<Grant>,
}

impl std::fmt::Debug for MintedPrincipal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedPrincipal")
            .field("record", &self.record)
            .field("bearer_token", &"[REDACTED]")
            .field("grants", &self.grants)
            .finish()
    }
}

fn mint_token() -> Result<(String, [u8; 32]), CoreError> {
    let mut bytes = [0u8; PRINCIPAL_TOKEN_BYTES];
    getrandom::fill(&mut bytes)
        .map_err(|e| CoreError::Adapter(format!("OS CSPRNG failed to mint token: {e}")))?;
    let token = format!("{PRINCIPAL_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
    let hash = sha256(token.as_bytes());
    Ok((token, hash))
}

fn sha256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn generation_to_db(thing_id: ThingId) -> Result<i64, CoreError> {
    i64::try_from(thing_id.generation).map_err(|_| {
        CoreError::Adapter(format!(
            "Thing generation {} exceeds SQLite integer range",
            thing_id.generation
        ))
    })
}

fn thing_id_from_parts(raw_uuid: &str, generation: i64) -> Result<ThingId, CoreError> {
    let id = Uuid::parse_str(raw_uuid)
        .map_err(|e| CoreError::Adapter(format!("invalid persisted Thing uuid: {e}")))?;
    let generation = u64::try_from(generation)
        .map_err(|_| CoreError::Adapter("persisted Thing generation is negative".to_string()))?;
    Ok(ThingId { id, generation })
}

fn encode_paths(paths: &[Path]) -> Result<String, CoreError> {
    let raw: Vec<&str> = paths.iter().map(Path::as_str).collect();
    encode_json(&raw, "paths")
}

fn decode_paths(raw: &str) -> Result<Vec<Path>, CoreError> {
    let values: Vec<String> = decode_json(raw, "paths")?;
    values
        .into_iter()
        .map(Path::new)
        .collect::<Result<Vec<_>, CoreError>>()
}

fn encode_schemas(schemas: &[SchemaName]) -> Result<String, CoreError> {
    let raw: Vec<&str> = schemas.iter().map(SchemaName::as_str).collect();
    encode_json(&raw, "schemas")
}

fn decode_schemas(raw: &str) -> Result<Vec<SchemaName>, CoreError> {
    let values: Vec<String> = decode_json(raw, "schemas")?;
    values
        .into_iter()
        .map(SchemaName::parse)
        .collect::<Result<Vec<_>, CoreError>>()
}

fn parse_timestamp(raw: &str) -> Result<DateTime<Utc>, CoreError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|e| CoreError::Adapter(format!("invalid persisted timestamp: {e}")))
}

fn encode_json<T: Serialize>(value: &T, label: &str) -> Result<String, CoreError> {
    serde_json::to_string(value)
        .map_err(|e| CoreError::Adapter(format!("failed to encode {label}: {e}")))
}

fn decode_json<T: DeserializeOwned>(raw: &str, label: &str) -> Result<T, CoreError> {
    serde_json::from_str(raw)
        .map_err(|e| CoreError::Adapter(format!("failed to decode {label}: {e}")))
}

/// Returns `true` for synthetic system mounts or Adapter-owned control/runtime Things
/// that Adapters re-mount themselves at boot.
pub(crate) fn is_ephemeral_adapter_mount(path: &Path, owner: Option<&PrincipalId>) -> bool {
    let raw = path.as_str();
    if raw == "/system/bus" || raw.starts_with("/system/") || raw == "/adapters" || raw.starts_with("/adapters/") {
        return true;
    }
    owner.is_some_and(|o| o.as_str().starts_with("/adapters/"))
}

fn validate_household_principal_id(principal: &PrincipalId) -> Result<(), CoreError> {
    if principal.is_root() {
        return Err(CoreError::Denied(
            "cannot mint a household principal as /principals/root".to_string(),
        ));
    }
    let raw = principal.as_str();
    let Some(rest) = raw.strip_prefix("/principals/") else {
        return Err(CoreError::Denied(format!(
            "household principal '{raw}' must live under /principals/<name>"
        )));
    };
    if rest.is_empty() || rest.contains('/') {
        return Err(CoreError::Denied(format!(
            "household principal '{raw}' must be a single segment under /principals/<name>"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn precreate_private_file(path: &FsPath) -> Result<(), CoreError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Adapter(format!(
                    "refusing to open state database through symlink '{}'",
                    path.display()
                )));
            }
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::Adapter(format!(
                "failed to inspect state database path '{}': {err}",
                path.display()
            )));
        }
    }

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(CoreError::Adapter(format!(
            "failed to precreate private state database '{}': {err}",
            path.display()
        ))),
    }
}

#[cfg(not(unix))]
fn precreate_private_file(_path: &FsPath) -> Result<(), CoreError> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &FsPath) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let mut shm = path.as_os_str().to_os_string();
    shm.push("-shm");

    for candidate in [path.to_path_buf(), PathBuf::from(wal), PathBuf::from(shm)] {
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::Adapter(format!(
                        "refusing to change permissions on symlink '{}'",
                        candidate.display()
                    )));
                }
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        CoreError::Adapter(format!("failed to restrict state file permissions: {e}"))
                    })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::Adapter(format!(
                    "failed to inspect state file permissions: {err}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &FsPath) -> Result<(), CoreError> {
    Ok(())
}
