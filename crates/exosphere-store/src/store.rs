// SPDX-License-Identifier: AGPL-3.0-only
//! Tables and queries. Nothing here decides who may do what; it only stores.

use std::path::Path;

use exosphere_auth::password::PasswordError;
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub is_admin: bool,
    pub disabled: bool,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at: u64,
    pub user_id: Option<UserId>,
    pub action: String,
    pub detail: String,
    pub ip: String,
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
];

pub struct Store {
    pub(crate) conn: Connection,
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

fn valid_username(name: &str) -> bool {
    (3..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, StoreError> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Store, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;",
        )?;
        let mut store = Store { conn };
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
        if !valid_username(username) {
            return Err(StoreError::InvalidUsername);
        }
        exosphere_auth::password::check_policy(username, password)?;
        let hash = exosphere_auth::password::hash_password(password);
        let r = self.conn.execute(
            "INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![username, hash, is_admin, now as i64],
        );
        match r {
            Ok(_) => Ok(self.conn.last_insert_rowid()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::UsernameTaken)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// First-run setup: creates the host administrator, but only while no
    /// administrator exists, so it cannot be used later to add one.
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
            "SELECT id, username, is_admin, disabled, totp_enabled, password_hash, totp_secret, totp_pending_secret, totp_last_step FROM users {filter}"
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
            "SELECT id, username, is_admin, disabled, totp_enabled FROM users ORDER BY username",
        )?;
        let rows = st.query_map([], |r| {
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                is_admin: r.get(2)?,
                disabled: r.get(3)?,
                totp_enabled: r.get(4)?,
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

    /// Newest first.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT at, user_id, action, detail, ip FROM audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map(params![limit as i64], |r| {
            Ok(AuditEntry {
                at: r.get::<_, i64>(0)? as u64,
                user_id: r.get(1)?,
                action: r.get(2)?,
                detail: r.get(3)?,
                ip: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
