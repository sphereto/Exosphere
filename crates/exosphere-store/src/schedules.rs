// SPDX-License-Identifier: AGPL-3.0-only
//! A server's schedules, stored. The timing and the rules about what a
//! schedule may contain are in the `exosphere-schedules` crate; this file
//! keeps the rows and decides who may change them.
//!
//! * Reading needs `schedules.read`; creating, editing and deleting need
//!   `schedules.manage`.
//! * A task is carried out later with no one signed in, so whoever adds one
//!   must hold the permission that doing it by hand would need: `console.send`
//!   for a command, `power.<action>` for a power task, `backups.create` for a
//!   backup. Editing a schedule checks only the tasks that are new or changed,
//!   so someone may still rename or pause a schedule that holds tasks they
//!   could not add. Taking a permission away later does not stop existing
//!   schedules.
//! * At most [`MAX_SCHEDULES`] per server.
//! * The runner reports what it did through [`Store::schedule_started`] and
//!   [`Store::schedule_finished`]; those have no user and check nothing.

use exosphere_core::perm::{Access, Permission};
use exosphere_schedules::{Action, PowerAction, Schedule};
use rusqlite::{params, OptionalExtension, Row};

use crate::servers::{Server, ServerError};
use crate::store::{Store, UserId};

/// Most schedules one server may have.
pub const MAX_SCHEDULES: usize = 20;
const MAX_ERROR_CHARS: usize = 200;

/// What a person submits.
#[derive(Debug, Clone)]
pub struct ScheduleDraft {
    pub name: String,
    pub cron: String,
    pub enabled: bool,
    pub only_when_online: bool,
    pub tasks: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSchedule {
    /// `schedule.id` is the row number as text.
    pub schedule: Schedule,
    pub created_at: u64,
    pub updated_at: u64,
    pub last_run: Option<u64>,
    /// `""`, `"running"`, `"ok"`, `"failed"` or `"interrupted"`.
    pub last_status: String,
    pub last_error: String,
}

/// The permission that carrying out `a` by hand would need.
fn needed(a: &Action) -> Option<Permission> {
    match a {
        Action::Command(_) => Some(Permission::ConsoleSend),
        Action::Wait { .. } => None,
        Action::Power(PowerAction::Start) => Some(Permission::PowerStart),
        Action::Power(PowerAction::Stop) => Some(Permission::PowerStop),
        Action::Power(PowerAction::Restart) => Some(Permission::PowerRestart),
        Action::Power(PowerAction::Kill) => Some(Permission::PowerKill),
        Action::Backup => Some(Permission::BackupsCreate),
    }
}

fn row_to_stored(r: &Row<'_>) -> rusqlite::Result<Option<StoredSchedule>> {
    let id: i64 = r.get(0)?;
    let tasks: String = r.get(6)?;
    // A row whose tasks cannot be read is skipped, never run.
    let Ok(tasks) = serde_json::from_str::<Vec<Action>>(&tasks) else {
        eprintln!("schedule {id}: its stored tasks are damaged; it is ignored");
        return Ok(None);
    };
    Ok(Some(StoredSchedule {
        schedule: Schedule {
            id: id.to_string(),
            server_id: r.get(1)?,
            name: r.get(2)?,
            cron: r.get(3)?,
            enabled: r.get::<_, i64>(4)? != 0,
            only_when_online: r.get::<_, i64>(5)? != 0,
            tasks,
        },
        created_at: r.get::<_, i64>(7)? as u64,
        updated_at: r.get::<_, i64>(8)? as u64,
        last_run: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
        last_status: r.get(10)?,
        last_error: r.get(11)?,
    }))
}

const COLUMNS: &str = "id, server_id, name, cron, enabled, only_when_online, tasks, \
                       created_at, updated_at, last_run, last_status, last_error";

fn check_draft(
    server: &str,
    d: &ScheduleDraft,
    access: &Access,
    already_allowed: &[Action],
) -> Result<Schedule, ServerError> {
    let s = Schedule {
        id: String::new(),
        server_id: server.to_string(),
        name: d.name.trim().to_string(),
        cron: d.cron.trim().to_string(),
        enabled: d.enabled,
        only_when_online: d.only_when_online,
        tasks: d.tasks.clone(),
    };
    s.validate()
        .map_err(|e| ServerError::Invalid(e.to_string()))?;
    for t in &s.tasks {
        if already_allowed.contains(t) {
            continue;
        }
        if let Some(p) = needed(t) {
            access.check(p)?;
        }
    }
    Ok(s)
}

impl Store {
    /// A server by id, for the runner (no user is involved).
    pub fn server_by_id(&self, id: &str) -> Result<Option<Server>, ServerError> {
        self.server_row(id)
    }

    pub fn schedules(
        &self,
        actor: UserId,
        server: &str,
    ) -> Result<Vec<StoredSchedule>, ServerError> {
        self.require(actor, server, Permission::SchedulesRead)?;
        let mut st = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM schedules WHERE server_id = ?1 ORDER BY id"
        ))?;
        let rows = st.query_map(params![server], row_to_stored)?;
        let mut out = Vec::new();
        for r in rows {
            out.extend(r?);
        }
        Ok(out)
    }

    pub fn create_schedule(
        &self,
        actor: UserId,
        server: &str,
        draft: &ScheduleDraft,
        now: u64,
    ) -> Result<StoredSchedule, ServerError> {
        let (_, access) = self.require(actor, server, Permission::SchedulesManage)?;
        let s = check_draft(server, draft, &access, &[])?;
        let have: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM schedules WHERE server_id = ?1",
            params![server],
            |r| r.get(0),
        )?;
        if have as usize >= MAX_SCHEDULES {
            return Err(ServerError::Conflict(format!(
                "a server may have at most {MAX_SCHEDULES} schedules"
            )));
        }
        let tasks = serde_json::to_string(&s.tasks)
            .map_err(|_| ServerError::Invalid("the tasks could not be stored".into()))?;
        self.conn.execute(
            "INSERT INTO schedules (server_id, name, cron, enabled, only_when_online, tasks,
                                    created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                server,
                s.name,
                s.cron,
                s.enabled as i64,
                s.only_when_online as i64,
                tasks,
                actor,
                now as i64
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        self.stored(server, id)?.ok_or(ServerError::NotFound)
    }

    /// Replaces a schedule's settings and tasks. Its last-run record stays.
    pub fn update_schedule(
        &self,
        actor: UserId,
        server: &str,
        id: i64,
        draft: &ScheduleDraft,
        now: u64,
    ) -> Result<StoredSchedule, ServerError> {
        let (_, access) = self.require(actor, server, Permission::SchedulesManage)?;
        let old = self.stored(server, id)?.ok_or(ServerError::NotFound)?;
        let s = check_draft(server, draft, &access, &old.schedule.tasks)?;
        let tasks = serde_json::to_string(&s.tasks)
            .map_err(|_| ServerError::Invalid("the tasks could not be stored".into()))?;
        self.conn.execute(
            "UPDATE schedules SET name = ?1, cron = ?2, enabled = ?3, only_when_online = ?4,
                                  tasks = ?5, updated_at = ?6
             WHERE id = ?7 AND server_id = ?8",
            params![
                s.name,
                s.cron,
                s.enabled as i64,
                s.only_when_online as i64,
                tasks,
                now as i64,
                id,
                server
            ],
        )?;
        self.stored(server, id)?.ok_or(ServerError::NotFound)
    }

    /// Returns the deleted schedule's name (for the audit log).
    pub fn delete_schedule(
        &self,
        actor: UserId,
        server: &str,
        id: i64,
    ) -> Result<String, ServerError> {
        self.require(actor, server, Permission::SchedulesManage)?;
        let old = self.stored(server, id)?.ok_or(ServerError::NotFound)?;
        self.conn.execute(
            "DELETE FROM schedules WHERE id = ?1 AND server_id = ?2",
            params![id, server],
        )?;
        Ok(old.schedule.name)
    }

    fn stored(&self, server: &str, id: i64) -> Result<Option<StoredSchedule>, ServerError> {
        let row = self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM schedules WHERE id = ?1 AND server_id = ?2"),
                params![id, server],
                row_to_stored,
            )
            .optional()?;
        Ok(row.flatten())
    }

    /// Every schedule of every server, for the runner.
    pub fn runner_schedules(&self) -> Result<Vec<Schedule>, ServerError> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {COLUMNS} FROM schedules ORDER BY id"))?;
        let rows = st.query_map([], row_to_stored)?;
        let mut out = Vec::new();
        for r in rows {
            out.extend(r?.map(|s| s.schedule));
        }
        Ok(out)
    }

    pub fn schedule_started(&self, id: i64, now: u64) -> Result<(), ServerError> {
        self.conn.execute(
            "UPDATE schedules SET last_run = ?1, last_status = 'running', last_error = ''
             WHERE id = ?2",
            params![now as i64, id],
        )?;
        Ok(())
    }

    pub fn schedule_finished(&self, id: i64, ok: bool, error: &str) -> Result<(), ServerError> {
        let error: String = error.chars().take(MAX_ERROR_CHARS).collect();
        self.conn.execute(
            "UPDATE schedules SET last_status = ?1, last_error = ?2 WHERE id = ?3",
            params![if ok { "ok" } else { "failed" }, error, id],
        )?;
        Ok(())
    }

    /// At start-up: a run that was in progress when the panel stopped never
    /// finished, and nothing is caught up. Mark it so.
    pub fn interrupt_running_schedules(&self) -> Result<usize, ServerError> {
        Ok(self.conn.execute(
            "UPDATE schedules SET last_status = 'interrupted' WHERE last_status = 'running'",
            [],
        )?)
    }
}
