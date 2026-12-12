// SPDX-License-Identifier: AGPL-3.0-only
//! How a server is started: the runtimes the host admin has registered, and
//! each server's choice of runtime and start command.
//!
//! * The host administrator registers runtimes (Java 17, Java 21, Node.js,
//!   Python) as names for programs on the PC. Users only ever pick a name;
//!   they can never point at a program of their own.
//! * Changing a server's start command needs `startup.write`, one of the four
//!   permissions that can run code, so granting it already needed a
//!   confirmation. Reading needs `startup.read`.
//! * There is no shell: the start command is split into words and passed to
//!   the runtime as they are (see `exosphere_core::launch::parse_arguments`).

use exosphere_core::launch;
use exosphere_core::perm::Permission;
use rusqlite::{params, OptionalExtension};

use crate::servers::{ServerError, ServerKind};
use crate::store::{Store, UserId};

/// Longest runtime name.
const MAX_NAME: usize = 32;
/// Longest registered path.
const MAX_PATH: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    Java,
    Node,
    Python,
    Other,
}

impl RuntimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeKind::Java => "java",
            RuntimeKind::Node => "node",
            RuntimeKind::Python => "python",
            RuntimeKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "java" => Some(RuntimeKind::Java),
            "node" => Some(RuntimeKind::Node),
            "python" => Some(RuntimeKind::Python),
            "other" => Some(RuntimeKind::Other),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    pub name: String,
    /// Where the program is on the host. Only the host admin sees this.
    pub path: String,
    pub kind: RuntimeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Startup {
    /// A registered runtime's name, or none if the server uses the host default.
    pub runtime: Option<String>,
    /// What follows the runtime on the command line; empty means "default".
    pub command: String,
}

/// What the power route needs to start a server from its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    pub program: String,
    pub command: String,
}

fn invalid(m: &str) -> ServerError {
    ServerError::Invalid(m.to_string())
}

fn runtime_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Runtime> {
    let kind: String = r.get(2)?;
    Ok(Runtime {
        name: r.get(0)?,
        path: r.get(1)?,
        kind: RuntimeKind::parse(&kind).unwrap_or(RuntimeKind::Other),
    })
}

impl Store {
    // ---- host administrator: the list of runtimes ----

    pub fn add_runtime(
        &mut self,
        actor: UserId,
        name: &str,
        path: &str,
        kind: RuntimeKind,
        now: u64,
    ) -> Result<(), ServerError> {
        self.admin_actor(actor)?;
        let ok_name = !name.is_empty()
            && name.len() <= MAX_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !ok_name {
            return Err(invalid(
                "a runtime name is 1 to 32 characters: a-z, 0-9, '-' and '.'",
            ));
        }
        let path = path.trim();
        if path.is_empty() || path.len() > MAX_PATH || path.chars().any(char::is_control) {
            return Err(invalid("the runtime's path is missing or not valid"));
        }
        let taken = self
            .conn
            .query_row(
                "SELECT 1 FROM runtimes WHERE name = ?1",
                params![name],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if taken {
            return Err(invalid("a runtime with that name already exists"));
        }
        self.conn.execute(
            "INSERT INTO runtimes (name, path, kind, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, path, kind.as_str(), now as i64],
        )?;
        self.audit(Some(actor), "runtime_added", name, "host", now)?;
        Ok(())
    }

    pub fn remove_runtime(
        &mut self,
        actor: UserId,
        name: &str,
        now: u64,
    ) -> Result<(), ServerError> {
        self.admin_actor(actor)?;
        let used: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM server_startup WHERE runtime = ?1",
            params![name],
            |r| r.get(0),
        )?;
        if used > 0 {
            return Err(invalid("servers still use that runtime"));
        }
        let n = self
            .conn
            .execute("DELETE FROM runtimes WHERE name = ?1", params![name])?;
        if n == 0 {
            return Err(ServerError::NotFound);
        }
        self.audit(Some(actor), "runtime_removed", name, "host", now)?;
        Ok(())
    }

    /// Every registered runtime, with its path. For the host admin only; the
    /// web layer must not send paths to anyone else.
    pub fn list_runtimes(&self) -> Result<Vec<Runtime>, ServerError> {
        let mut st = self
            .conn
            .prepare("SELECT name, path, kind FROM runtimes ORDER BY name")?;
        let rows = st
            .query_map([], runtime_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- one server's start settings ----

    /// The server's settings. Needs `startup.read`.
    pub fn startup(&self, actor: UserId, server: &str) -> Result<Startup, ServerError> {
        self.require(actor, server, Permission::StartupRead)?;
        self.startup_row(server)
    }

    fn startup_row(&self, server: &str) -> Result<Startup, ServerError> {
        Ok(self
            .conn
            .query_row(
                "SELECT runtime, command FROM server_startup WHERE server_id = ?1",
                params![server],
                |r| {
                    Ok(Startup {
                        runtime: r.get(0)?,
                        command: r.get(1)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    /// Sets the runtime and start command. Needs `startup.write`.
    ///
    /// * Bedrock servers run a fixed program and cannot be changed.
    /// * Java servers need a registered Java runtime and a command.
    /// * Custom servers (bots and the like) need a runtime and a command.
    pub fn set_startup(
        &mut self,
        actor: UserId,
        server: &str,
        runtime: Option<&str>,
        command: &str,
    ) -> Result<(), ServerError> {
        let (s, _) = self.require(actor, server, Permission::StartupWrite)?;
        let command = command.trim();
        let words =
            launch::parse_arguments(command).map_err(|e| ServerError::Invalid(e.to_string()))?;
        let runtime = runtime.map(str::trim).filter(|r| !r.is_empty());
        match s.kind {
            ServerKind::Bedrock => {
                return Err(invalid(
                    "a Bedrock server runs its own program; there is nothing to set",
                ))
            }
            ServerKind::Java | ServerKind::Custom => {
                if runtime.is_none() {
                    return Err(invalid("choose a runtime"));
                }
                if words.is_empty() {
                    return Err(invalid("the start command is empty"));
                }
            }
        }
        if let Some(name) = runtime {
            let kind: Option<String> = self
                .conn
                .query_row(
                    "SELECT kind FROM runtimes WHERE name = ?1",
                    params![name],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(kind) = kind else {
                return Err(invalid("that runtime is not registered on this host"));
            };
            if s.kind == ServerKind::Java && kind != "java" {
                return Err(invalid("a Java server needs a Java runtime"));
            }
        }
        self.conn.execute(
            "INSERT INTO server_startup (server_id, runtime, command) VALUES (?1, ?2, ?3)
             ON CONFLICT(server_id) DO UPDATE SET runtime = excluded.runtime, command = excluded.command",
            params![server, runtime, command],
        )?;
        Ok(())
    }

    /// What to start, for the power route: the registered program's path and
    /// the command, or `None` if this server has no settings of its own. No
    /// permission check: the caller has already checked `power.start`.
    pub fn launch_config(&self, server: &str) -> Result<Option<LaunchConfig>, ServerError> {
        Ok(self
            .conn
            .query_row(
                "SELECT r.path, s.command FROM server_startup s
                 JOIN runtimes r ON r.name = s.runtime WHERE s.server_id = ?1",
                params![server],
                |r| {
                    Ok(LaunchConfig {
                        program: r.get(0)?,
                        command: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }
}
