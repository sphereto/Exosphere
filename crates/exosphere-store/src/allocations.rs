// SPDX-License-Identifier: AGPL-3.0-only
//! A server's network ports (the Network screen's "allocations").
//!
//! * Ports come from one host-wide list (`PortPolicy`, set by the host admin).
//!   A port and protocol pair belongs to at most one server.
//! * Reading needs `network.read`. Adding, removing and choosing the primary
//!   are the host administrator's alone: ports are shared across the whole
//!   host, so there is no permission to delegate them.
//! * Each server has at most [`MAX_ALLOCATIONS`], and exactly one primary
//!   whenever it has any. The first one added is the primary. The primary
//!   cannot be removed while others remain: make another one primary first.
//! * This module only keeps the records. Opening and closing the firewall is
//!   the web layer's job, in an order that never leaves a port open without a
//!   record (see `docs/API.md`).

use exosphere_core::agent::{PortPolicy, Proto};
use exosphere_core::perm::Permission;
use rusqlite::{params, OptionalExtension};

use crate::servers::ServerError;
use crate::store::{Store, UserId};

/// Most ports one server may hold (the Network screen shows "3 of 5").
pub const MAX_ALLOCATIONS: usize = 5;
const MAX_ALIAS: usize = 64;
const MAX_NOTES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    pub server_id: String,
    pub port: u16,
    pub proto: Proto,
    pub alias: String,
    pub notes: String,
    pub primary: bool,
    pub created_at: u64,
}

fn proto_text(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Allocation> {
    let proto: String = r.get(2)?;
    Ok(Allocation {
        server_id: r.get(0)?,
        port: r.get::<_, i64>(1)? as u16,
        proto: if proto == "udp" {
            Proto::Udp
        } else {
            Proto::Tcp
        },
        alias: r.get(3)?,
        notes: r.get(4)?,
        primary: r.get::<_, i64>(5)? == 1,
        created_at: r.get::<_, i64>(6)? as u64,
    })
}

const COLUMNS: &str = "server_id, port, proto, alias, notes, is_primary, created_at";

fn clean_text(what: &str, text: &str, max: usize) -> Result<String, ServerError> {
    let t = text.trim();
    if t.chars().count() > max || t.chars().any(char::is_control) {
        return Err(ServerError::Invalid(format!(
            "{what} must be at most {max} characters on one line"
        )));
    }
    Ok(t.to_string())
}

impl Store {
    /// The server's ports, primary first, then by port. Needs `network.read`.
    pub fn allocations(&self, actor: UserId, server: &str) -> Result<Vec<Allocation>, ServerError> {
        self.require(actor, server, Permission::NetworkRead)?;
        self.allocations_of(server)
    }

    fn allocations_of(&self, server: &str) -> Result<Vec<Allocation>, ServerError> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM allocations WHERE server_id = ?1
             ORDER BY is_primary DESC, port, proto"
        ))?;
        let rows = st.query_map(params![server], from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn one_allocation(
        &self,
        server: &str,
        port: u16,
        proto: Proto,
    ) -> Result<Allocation, ServerError> {
        self.conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM allocations
                     WHERE server_id = ?1 AND port = ?2 AND proto = ?3"
                ),
                params![server, port as i64, proto_text(proto)],
                from_row,
            )
            .optional()?
            .ok_or(ServerError::NotFound)
    }

    /// Records a new port for the server. Host administrator only.
    #[allow(clippy::too_many_arguments)]
    pub fn add_allocation(
        &mut self,
        actor: UserId,
        server: &str,
        port: u16,
        proto: Proto,
        alias: &str,
        notes: &str,
        ports: &PortPolicy,
        now: u64,
    ) -> Result<Allocation, ServerError> {
        self.admin_actor(actor)?;
        self.server_row(server)?.ok_or(ServerError::NotFound)?;
        let alias = clean_text("alias", alias, MAX_ALIAS)?;
        let notes = clean_text("notes", notes, MAX_NOTES)?;
        if !ports.allows(port) {
            return Err(ServerError::Invalid(format!(
                "port {port} is not in this host's port list"
            )));
        }
        let held = self.allocations_of(server)?;
        if held.len() >= MAX_ALLOCATIONS {
            return Err(ServerError::Conflict(format!(
                "a server can have at most {MAX_ALLOCATIONS} ports"
            )));
        }
        let taken: Option<String> = self
            .conn
            .query_row(
                "SELECT server_id FROM allocations WHERE port = ?1 AND proto = ?2",
                params![port as i64, proto_text(proto)],
                |r| r.get(0),
            )
            .optional()?;
        if taken.is_some() {
            // Not which server holds it: that is nobody else's business.
            return Err(ServerError::Conflict(format!(
                "port {port}/{} is already allocated",
                proto_text(proto)
            )));
        }
        let primary = held.is_empty();
        self.conn.execute(
            "INSERT INTO allocations (server_id, port, proto, alias, notes, is_primary, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                server,
                port as i64,
                proto_text(proto),
                alias,
                notes,
                primary as i64,
                now as i64
            ],
        )?;
        self.audit_server(
            Some(actor),
            server,
            "allocation_added",
            &format!("{port}/{}", proto_text(proto)),
            "host",
            now,
        )?;
        self.one_allocation(server, port, proto)
    }

    /// Makes this port the server's primary. Host administrator only.
    pub fn set_primary_allocation(
        &mut self,
        actor: UserId,
        server: &str,
        port: u16,
        proto: Proto,
        now: u64,
    ) -> Result<(), ServerError> {
        self.admin_actor(actor)?;
        self.one_allocation(server, port, proto)?;
        let tx = self.conn.transaction()?;
        // Clear first: at most one primary per server is enforced by an index.
        tx.execute(
            "UPDATE allocations SET is_primary = 0 WHERE server_id = ?1",
            params![server],
        )?;
        tx.execute(
            "UPDATE allocations SET is_primary = 1
             WHERE server_id = ?1 AND port = ?2 AND proto = ?3",
            params![server, port as i64, proto_text(proto)],
        )?;
        tx.commit()?;
        self.audit_server(
            Some(actor),
            server,
            "allocation_primary",
            &format!("{port}/{}", proto_text(proto)),
            "host",
            now,
        )?;
        Ok(())
    }

    /// Checks that the port may be removed now and returns it. Call this
    /// before closing its firewall rule; `remove_allocation` checks again.
    pub fn check_allocation_removable(
        &self,
        actor: UserId,
        server: &str,
        port: u16,
        proto: Proto,
    ) -> Result<Allocation, ServerError> {
        self.admin_actor(actor)?;
        let a = self.one_allocation(server, port, proto)?;
        if a.primary && self.allocations_of(server)?.len() > 1 {
            return Err(ServerError::Conflict(
                "this is the primary port: make another port primary first".into(),
            ));
        }
        Ok(a)
    }

    /// Removes the record. Host administrator only.
    pub fn remove_allocation(
        &mut self,
        actor: UserId,
        server: &str,
        port: u16,
        proto: Proto,
        now: u64,
    ) -> Result<(), ServerError> {
        self.check_allocation_removable(actor, server, port, proto)?;
        self.conn.execute(
            "DELETE FROM allocations WHERE server_id = ?1 AND port = ?2 AND proto = ?3",
            params![server, port as i64, proto_text(proto)],
        )?;
        self.audit_server(
            Some(actor),
            server,
            "allocation_removed",
            &format!("{port}/{}", proto_text(proto)),
            "host",
            now,
        )?;
        Ok(())
    }
}
