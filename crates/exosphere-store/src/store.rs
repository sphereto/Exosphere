// SPDX-License-Identifier: AGPL-3.0-only
//! Tables and queries. Nothing here decides who may do what; it only stores.

use std::path::Path;

use exosphere_auth::password::PasswordError;
use exosphere_auth::secretbox::SecretKey;
use rusqlite::{params, Connection, OptionalExtension};

pub type UserId = i64;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("that username is already taken")]
    UsernameTaken,
    #[error("username must be 3 to 32 characters: letters, digits, '.', '_' or '-'")]
    InvalidUsername,
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error("not found")]
    NotFound,
    #[error("an administrator already exists")]
    AdminExists,
    #[error("database was created by a newer version of Exosphere Panel")]
    TooNew,
    #[error("that email address is not valid")]
    InvalidEmail,
    #[error("an account with that email address already exists")]
    EmailTaken,
    #[error("the secret key file exists but is not valid; restore it from a backup")]
    BadKeyFile,
    #[error("cannot use the secret key file: {0}")]
    KeyFile(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub is_admin: bool,
    pub disabled: bool,
    pub totp_enabled: bool,
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at: u64,
    pub user_id: Option<UserId>,
    pub action: String,
    pub detail: String,
    pub ip: String,
    /// The server this entry belongs to, when it belongs to one.
    pub server_id: Option<String>,
}

/// One migration per entry. Never edit an old one: add a new one.
const MIGRATIONS: &[&str] = &[
    "
CREATE TABLE users (
    id                  INTEGER PRIMARY KEY,
    username            TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash       TEXT NOT NULL,
    is_admin            INTEGER NOT NULL DEFAULT 0,
    disabled            INTEGER NOT NULL DEFAULT 0,
    totp_secret         TEXT,
    totp_pending_secret TEXT,
    totp_enabled        INTEGER NOT NULL DEFAULT 0,
    totp_last_step      INTEGER,
    created_at          INTEGER NOT NULL
);
CREATE TABLE recovery_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash    TEXT NOT NULL,
    PRIMARY KEY (user_id, hash)
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    stage      TEXT NOT NULL CHECK (stage IN ('totp', 'enroll', 'full')),
    csrf       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    ip         TEXT NOT NULL,
    user_agent TEXT NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE audit (
    id      INTEGER PRIMARY KEY,
    at      INTEGER NOT NULL,
    user_id INTEGER,
    action  TEXT NOT NULL,
    detail  TEXT NOT NULL,
    ip      TEXT NOT NULL
);
",
    "
CREATE TABLE servers (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('java', 'bedrock', 'custom')),
    owner_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    memory_mib INTEGER NOT NULL,
    cpu_cores  INTEGER NOT NULL,
    disk_gib   INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX servers_owner ON servers(owner_id);
CREATE TABLE server_members (
    server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    permissions TEXT NOT NULL,
    added_by    INTEGER,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (server_id, user_id)
);
CREATE INDEX server_members_user ON server_members(user_id);
",
    "
ALTER TABLE users ADD COLUMN email TEXT COLLATE NOCASE;
CREATE UNIQUE INDEX users_email ON users(email) WHERE email IS NOT NULL;
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE invites (
    id          INTEGER PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    email       TEXT NOT NULL COLLATE NOCASE,
    server_id   TEXT REFERENCES servers(id) ON DELETE CASCADE,
    permissions TEXT NOT NULL DEFAULT '',
    as_owner    INTEGER NOT NULL DEFAULT 0,
    invited_by  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    accepted_at INTEGER,
    revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX invites_email ON invites(email);
CREATE INDEX invites_server ON invites(server_id);
CREATE INDEX invites_inviter ON invites(invited_by, created_at);
CREATE TABLE password_resets (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX password_resets_user ON password_resets(user_id, created_at);
",
    "
CREATE TABLE runtimes (
    name       TEXT PRIMARY KEY,
    path       TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('java', 'node', 'python', 'other')),
    created_at INTEGER NOT NULL
);
CREATE TABLE server_startup (
    server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    runtime   TEXT REFERENCES runtimes(name) ON DELETE RESTRICT,
    command   TEXT NOT NULL
);
",
    "
ALTER TABLE servers ADD COLUMN description TEXT NOT NULL DEFAULT '';
",
    "
CREATE TABLE allocations (
    server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    proto      TEXT NOT NULL CHECK (proto IN ('tcp', 'udp')),
    alias      TEXT NOT NULL DEFAULT '',
    notes      TEXT NOT NULL DEFAULT '',
    is_primary INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (port, proto)
);
CREATE INDEX allocations_server ON allocations(server_id);
CREATE UNIQUE INDEX allocations_one_primary ON allocations(server_id) WHERE is_primary = 1;
",
    "
-- Entries that belong to one server carry its id, so the Activity screen can
-- list them. Entries written before this version have none and are not shown there.
ALTER TABLE audit ADD COLUMN server_id TEXT;
CREATE INDEX audit_server ON audit(server_id, id);
-- The log is append-only: nothing in the panel updates or deletes a row.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
",
    "
-- What people called their backups (the files themselves live on disk).
CREATE TABLE backup_names (
    server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    backup_id  TEXT NOT NULL,
    name       TEXT NOT NULL,
    created_by INTEGER,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (server_id, backup_id)
);
",
    "
-- Scheduled tasks. `tasks` is JSON (see exosphere-schedules). last_status is
-- '' (never run), 'running', 'ok', 'failed' or 'interrupted' (the panel
-- stopped while it ran).
CREATE TABLE schedules (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id        TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    cron             TEXT NOT NULL,
    enabled          INTEGER NOT NULL DEFAULT 1,
    only_when_online INTEGER NOT NULL DEFAULT 0,
    tasks            TEXT NOT NULL,
    created_by       INTEGER,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    last_run         INTEGER,
    last_status      TEXT NOT NULL DEFAULT '',
    last_error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX schedules_server ON schedules(server_id);
",
    "
-- The CPU and memory history behind the graphs, so it survives a restart.
-- server_id is '' for the whole PC. There is no foreign key for that reason;
-- deleting a server removes its rows, and any left behind are never read.
CREATE TABLE metrics (
    server_id TEXT NOT NULL,
    t         INTEGER NOT NULL,
    cpu       REAL NOT NULL,
    memory    INTEGER NOT NULL,
    PRIMARY KEY (server_id, t)
) WITHOUT ROWID;
",
];

pub struct Store {
    pub(crate) conn: Connection,
    pub(crate) key: SecretKey,
}

pub(crate) struct SessionRow {
    pub user_id: UserId,
    pub stage: String,
    pub csrf: String,
    pub created_at: u64,
    pub last_seen: u64,
}

pub(crate) struct UserRow {
    pub user: User,
    pub password_hash: String,
    pub totp_secret: Option<String>,
    pub totp_pending_secret: Option<String>,
    pub totp_last_step: Option<u64>,
}

/// Trims, lowercases and checks an email address. Deliberately strict: the
/// address is used as an identity and in mail headers.
pub fn normalize_email(raw: &str) -> Option<String> {
    let e = raw.trim().to_ascii_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok_local = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~.-".contains(&b));
    let ok_domain = domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    (e.len() <= 254 && ok_local && ok_domain).then_some(e)
}

/// Reads the database key from `path`, creating it on first run. An existing
/// file that cannot be read is an error: generating a new key would make every
/// stored secret unreadable.
pub fn load_or_create_key(path: &Path) -> Result<SecretKey, StoreError> {
    use std::io::Write;
    match std::fs::read_to_string(path) {
        Ok(text) => SecretKey::from_text(&text).map_err(|_| StoreError::BadKeyFile),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(path)
                .map_err(|e| StoreError::KeyFile(e.to_string()))?;
            f.write_all(key.to_text().as_bytes())
                .map_err(|e| StoreError::KeyFile(e.to_string()))?;
            f.sync_all()
                .map_err(|e| StoreError::KeyFile(e.to_string()))?;
            Ok(key)
        }
        Err(e) => Err(StoreError::KeyFile(e.to_string())),
    }
}

/// Turns a failed `INSERT INTO users` into the right error.
pub(crate) fn user_insert_error(e: rusqlite::Error) -> StoreError {
    match e {
        rusqlite::Error::SqliteFailure(f, msg)
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            if msg.as_deref().is_some_and(|m| m.contains("email")) {
                StoreError::EmailTaken
            } else {
                StoreError::UsernameTaken
            }
        }
        e => e.into(),
    }
}

pub(crate) fn valid_username(name: &str) -> bool {
    (3..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Store {
    /// Opens (creating if needed) the database at `path`. `key` encrypts the
    /// secrets stored in it; see [`load_or_create_key`].
    pub fn open(path: &Path, key: SecretKey) -> Result<Store, StoreError> {
        Self::init(Connection::open(path)?, key)
    }

    /// A throwaway database with a random key, for tests.
    pub fn open_in_memory() -> Result<Store, StoreError> {
        Self::init(Connection::open_in_memory()?, SecretKey::generate())
    }

    fn init(conn: Connection, key: SecretKey) -> Result<Store, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;",
        )?;
        let mut store = Store { conn, key };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), StoreError> {
        let have =
            self.conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
        if have > MIGRATIONS.len() {
            return Err(StoreError::TooNew);
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(have) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.execute_batch(&format!("PRAGMA user_version = {}", i + 1))?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Direct database access for tests that need to simulate corruption or
    /// state the public API deliberately cannot produce.
    #[doc(hidden)]
    pub fn conn_for_tests(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn tx(&mut self) -> Result<rusqlite::Transaction<'_>, StoreError> {
        Ok(self.conn.transaction()?)
    }

    // ---- users ----

    pub fn create_user(
        &mut self,
        username: &str,
        password: &str,
        is_admin: bool,
        now: u64,
    ) -> Result<UserId, StoreError> {
        self.create_user_with_email(username, password, is_admin, None, now)
    }

    pub fn create_user_with_email(
        &mut self,
        username: &str,
        password: &str,
        is_admin: bool,
        email: Option<&str>,
        now: u64,
    ) -> Result<UserId, StoreError> {
        if !valid_username(username) {
            return Err(StoreError::InvalidUsername);
        }
        let email = match email {
            Some(e) => Some(normalize_email(e).ok_or(StoreError::InvalidEmail)?),
            None => None,
        };
        exosphere_auth::password::check_policy(username, password)?;
        let hash = exosphere_auth::password::hash_password(password);
        let r = self.conn.execute(
            "INSERT INTO users (username, password_hash, is_admin, email, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![username, hash, is_admin, email, now as i64],
        );
        match r {
            Ok(_) => Ok(self.conn.last_insert_rowid()),
            Err(e) => Err(user_insert_error(e)),
        }
    }

    /// First-run setup: creates the host administrator, but only while no
    /// administrator exists, so it cannot be used later to add one.
    /// Whether a host administrator exists, which is when setup is done.
    pub fn has_admin(&self) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE is_admin = 1)",
            [],
            |r| r.get(0),
        )?)
    }

    pub fn bootstrap_admin(
        &mut self,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<UserId, StoreError> {
        let tx = self.conn.transaction()?;
        let n: i64 = tx.query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| {
            r.get(0)
        })?;
        if n > 0 {
            return Err(StoreError::AdminExists);
        }
        tx.commit()?;
        self.create_user(username, password, true, now)
    }

    pub(crate) fn user_row_by_name(&self, username: &str) -> Result<Option<UserRow>, StoreError> {
        self.user_row("WHERE username = ?1", params![username])
    }

    pub(crate) fn user_row_by_id(&self, id: UserId) -> Result<Option<UserRow>, StoreError> {
        self.user_row("WHERE id = ?1", params![id])
    }

    fn user_row(
        &self,
        filter: &str,
        p: impl rusqlite::Params,
    ) -> Result<Option<UserRow>, StoreError> {
        let sql = format!(
            "SELECT id, username, is_admin, disabled, totp_enabled, password_hash, totp_secret, totp_pending_secret, totp_last_step, email FROM users {filter}"
        );
        Ok(self
            .conn
            .query_row(&sql, p, |r| {
                Ok(UserRow {
                    user: User {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        is_admin: r.get(2)?,
                        disabled: r.get(3)?,
                        totp_enabled: r.get(4)?,
                        email: r.get(9)?,
                    },
                    password_hash: r.get(5)?,
                    totp_secret: r.get(6)?,
                    totp_pending_secret: r.get(7)?,
                    totp_last_step: r.get::<_, Option<i64>>(8)?.map(|s| s as u64),
                })
            })
            .optional()?)
    }

    /// Looks an account up by username (ignoring case and surrounding spaces).
    pub fn find_user(&self, username: &str) -> Result<Option<User>, StoreError> {
        Ok(self.user_row_by_name(username.trim())?.map(|r| r.user))
    }

    pub fn admin_count(&self) -> Result<usize, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| {
                r.get::<_, i64>(0)
            })? as usize)
    }

    pub fn get_user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        Ok(self.user_row_by_id(id)?.map(|r| r.user))
    }

    pub fn list_users(&self) -> Result<Vec<User>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT id, username, is_admin, disabled, totp_enabled, email FROM users ORDER BY username",
        )?;
        let rows = st.query_map([], |r| {
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                is_admin: r.get(2)?,
                disabled: r.get(3)?,
                totp_enabled: r.get(4)?,
                email: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    // ---- sessions ----

    pub(crate) fn insert_session(
        &self,
        ns: &exosphere_auth::session::NewSession,
        user_id: UserId,
        stage: &str,
        now: u64,
        ip: &str,
        user_agent: &str,
    ) -> Result<(), StoreError> {
        let ua: String = user_agent.chars().take(200).collect();
        self.conn.execute(
            "INSERT INTO sessions (token_hash, user_id, stage, csrf, created_at, last_seen, ip, user_agent)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7)",
            params![ns.token_hash, user_id, stage, ns.csrf, now as i64, ip, ua],
        )?;
        Ok(())
    }

    pub(crate) fn session_row(&self, token_hash: &str) -> Result<Option<SessionRow>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT user_id, stage, csrf, created_at, last_seen FROM sessions WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    Ok(SessionRow {
                        user_id: r.get(0)?,
                        stage: r.get(1)?,
                        csrf: r.get(2)?,
                        created_at: r.get::<_, i64>(3)? as u64,
                        last_seen: r.get::<_, i64>(4)? as u64,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn touch_session(&self, token_hash: &str, now: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE sessions SET last_seen = ?2 WHERE token_hash = ?1",
            params![token_hash, now as i64],
        )?;
        Ok(())
    }

    pub(crate) fn delete_session(&self, token_hash: &str) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_hash],
        )? > 0)
    }

    /// Signs a user out everywhere, optionally keeping one session.
    pub(crate) fn delete_user_sessions(
        &self,
        user_id: UserId,
        keep: Option<&str>,
    ) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
            params![user_id, keep.unwrap_or("")],
        )?)
    }

    pub fn session_count(&self, user_id: UserId) -> Result<usize, StoreError> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ?1",
            params![user_id],
            |r| r.get::<_, i64>(0),
        )? as usize)
    }

    /// Removes sessions that are past any possible limit. Run now and then.
    pub fn purge_old_sessions(&self, older_than_created: u64) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM sessions WHERE created_at < ?1",
            params![older_than_created as i64],
        )?)
    }

    // ---- audit ----

    pub fn audit(
        &self,
        user_id: Option<UserId>,
        action: &str,
        detail: &str,
        ip: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO audit (at, user_id, action, detail, ip) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now as i64, user_id, action, detail, ip],
        )?;
        Ok(())
    }

    /// Like [`Store::audit`], for an entry that belongs to one server (it then
    /// shows on that server's Activity screen). Keep `detail` to what the
    /// screen should show next to the action; the server is already recorded.
    pub fn audit_server(
        &self,
        user_id: Option<UserId>,
        server: &str,
        action: &str,
        detail: &str,
        ip: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO audit (at, user_id, action, detail, ip, server_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now as i64, user_id, action, detail, ip, server],
        )?;
        Ok(())
    }

    /// Newest first.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT at, user_id, action, detail, ip, server_id FROM audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map(params![limit as i64], |r| {
            Ok(AuditEntry {
                at: r.get::<_, i64>(0)? as u64,
                user_id: r.get(1)?,
                action: r.get(2)?,
                detail: r.get(3)?,
                ip: r.get(4)?,
                server_id: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

impl Store {
    pub fn find_user_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        let Some(e) = normalize_email(email) else {
            return Ok(None);
        };
        Ok(self
            .user_row("WHERE email = ?1", params![e])?
            .map(|r| r.user))
    }

    /// Sets or clears an account's email address.
    pub fn set_email(&mut self, user: UserId, email: Option<&str>) -> Result<(), StoreError> {
        let email = match email {
            Some(e) => Some(normalize_email(e).ok_or(StoreError::InvalidEmail)?),
            None => None,
        };
        match self.conn.execute(
            "UPDATE users SET email = ?2 WHERE id = ?1",
            params![user, email],
        ) {
            Ok(0) => Err(StoreError::NotFound),
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::EmailTaken)
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Applies several settings at once, all or nothing. Each item is
    /// `(key, value, sealed)`; a `None` value removes the key. Sealed values
    /// are encrypted with the database key.
    pub fn set_settings(&mut self, items: &[(&str, Option<&str>, bool)]) -> Result<(), StoreError> {
        let sealed: Vec<Option<String>> = items
            .iter()
            .map(|(k, v, seal)| {
                v.map(|v| {
                    if *seal {
                        self.key.seal(v, &format!("setting:{k}"))
                    } else {
                        v.to_string()
                    }
                })
            })
            .collect();
        let tx = self.conn.transaction()?;
        for ((key, _, _), value) in items.iter().zip(sealed) {
            match value {
                Some(v) => tx.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![key, v],
                )?,
                None => tx.execute("DELETE FROM settings WHERE key = ?1", params![key])?,
            };
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// A setting stored encrypted (passwords and the like).
    pub fn set_secret_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.set_setting(key, &self.key.seal(value, &format!("setting:{key}")))
    }

    pub fn get_secret_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .get_setting(key)?
            .and_then(|v| self.key.open(&v, &format!("setting:{key}"))))
    }

    pub(crate) fn seal_totp(&self, user: UserId, secret_base32: &str) -> String {
        self.key.seal(secret_base32, &format!("totp:{user}"))
    }

    /// Reads a stored 2FA secret. Values stored before encryption existed are
    /// plain base32 and still accepted.
    pub(crate) fn open_totp(&self, user: UserId, stored: &str) -> Option<String> {
        if exosphere_auth::secretbox::is_sealed(stored) {
            self.key.open(stored, &format!("totp:{user}"))
        } else {
            Some(stored.to_string())
        }
    }
}
