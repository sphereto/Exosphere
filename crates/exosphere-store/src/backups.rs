// SPDX-License-Identifier: AGPL-3.0-only
//! Names of backups. The backups themselves (zip files, checksums, locks) are
//! kept by the `exosphere-backups` crate on disk and know nothing about
//! names; this table only remembers what a person called each one, for the
//! Backups screen. A name with no file (or a file with no name) is harmless:
//! the list shows the file and falls back to a default name.
//!
//! These functions do not check permissions: the web layer has already done
//! that (`backups.create`, `backups.read`, `backups.delete`), and the schedule
//! runner calls them with no user at all.

use std::collections::HashMap;

use rusqlite::params;

use crate::servers::ServerError;
use crate::store::{Store, UserId};

/// Longest backup name, in characters.
pub const MAX_BACKUP_NAME: usize = 64;

/// Trims and checks a name: 1 to 64 characters, one line, no control
/// characters (they would reach other people's screens and logs).
pub fn clean_backup_name(raw: &str) -> Result<String, ServerError> {
    let name = raw.trim();
    let bad = name.is_empty()
        || name.chars().count() > MAX_BACKUP_NAME
        || name
            .chars()
            .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}');
    if bad {
        return Err(ServerError::Invalid(format!(
            "a backup name is 1 to {MAX_BACKUP_NAME} characters on one line"
        )));
    }
    Ok(name.to_string())
}

impl Store {
    /// Remembers the name of one backup. `name` must already be cleaned.
    pub fn set_backup_name(
        &self,
        server: &str,
        backup_id: &str,
        name: &str,
        by: Option<UserId>,
        now: u64,
    ) -> Result<(), ServerError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO backup_names (server_id, backup_id, name, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![server, backup_id, name, by, now as i64],
        )?;
        Ok(())
    }

    /// Backup id to name, for one server.
    pub fn backup_names(&self, server: &str) -> Result<HashMap<String, String>, ServerError> {
        let mut st = self
            .conn
            .prepare("SELECT backup_id, name FROM backup_names WHERE server_id = ?1")?;
        let rows = st.query_map(params![server], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Forgets a deleted backup's name.
    pub fn forget_backup_name(&self, server: &str, backup_id: &str) -> Result<(), ServerError> {
        self.conn.execute(
            "DELETE FROM backup_names WHERE server_id = ?1 AND backup_id = ?2",
            params![server, backup_id],
        )?;
        Ok(())
    }
}
