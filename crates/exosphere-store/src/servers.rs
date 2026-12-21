// SPDX-License-Identifier: AGPL-3.0-only
//! Servers, who owns them, and who else may use them.
//!
//! Every function takes the acting user and decides for itself whether that
//! user may do the thing. The web layer adds no rules of its own on top, so a
//! forgotten check there cannot open a hole.
//!
//! Who can do what:
//! * the **host administrator** creates servers, sets limits, assigns the
//!   owner and deletes servers; sees every server;
//! * an **owner** (assigned by the administrator) has every permission on
//!   their server and manages its subusers, but cannot create servers;
//! * a **subuser** has exactly the permissions an owner ticked.
//!
//! A person with no access to a server gets "not found", never "forbidden",
//! so server ids cannot be probed.

use exosphere_core::agent::ServerId;
use exosphere_core::limits::{BudgetError, HostBudget, ServerLimits};
use exosphere_core::perm::{Access, Denied, GrantError, Permission, PermissionSet, Role};
use rusqlite::{params, OptionalExtension};

use crate::store::{Store, StoreError, User, UserId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKind {
    Java,
    Bedrock,
    Custom,
}

impl ServerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ServerKind::Java => "java",
            ServerKind::Bedrock => "bedrock",
            ServerKind::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "java" => Some(ServerKind::Java),
            "bedrock" => Some(ServerKind::Bedrock),
            "custom" => Some(ServerKind::Custom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub id: String,
    pub name: String,
    pub kind: ServerKind,
    pub owner_id: Option<UserId>,
    pub limits: ServerLimits,
    pub created_at: u64,
    /// Free text shown on the Settings screen; empty when none was written.
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub user_id: UserId,
    pub username: String,
    pub permissions: PermissionSet,
    pub created_at: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Also returned when the server exists but the user has no access to it.
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Invalid(String),
    #[error("a server with that id already exists")]
    IdTaken,
    /// The request is fine but clashes with what exists (a port already
    /// taken, a limit reached).
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error("these permissions can run code on the host as the server's account and must be confirmed: {}",
        .0.iter().map(|p| p.key()).collect::<Vec<_>>().join(", "))]
    HighImpactUnconfirmed(Vec<Permission>),
    #[error("{0}")]
    RateLimited(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for ServerError {
    fn from(e: rusqlite::Error) -> Self {
        ServerError::Store(e.into())
    }
}

impl From<Denied> for ServerError {
    fn from(d: Denied) -> Self {
        ServerError::Forbidden(d.to_string())
    }
}

impl From<GrantError> for ServerError {
    fn from(g: GrantError) -> Self {
        ServerError::Forbidden(g.to_string())
    }
}

pub(crate) fn parse_permissions(text: &str) -> PermissionSet {
    // A key this version does not know (written by a newer one) is ignored,
    // so it can only ever mean less access, never more.
    let mut set = PermissionSet::empty();
    for key in text.split(',').filter(|k| !k.is_empty()) {
        if let Ok(p) = key.parse::<Permission>() {
            set.insert(p);
        }
    }
    set
}

pub(crate) fn join_permissions(set: &PermissionSet) -> String {
    set.iter().map(|p| p.key()).collect::<Vec<_>>().join(",")
}

fn clean_name(name: &str) -> Result<String, ServerError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 48 || n.chars().any(char::is_control) {
        return Err(ServerError::Invalid(
            "name must be 1 to 48 characters".into(),
        ));
    }
    Ok(n.to_string())
}

/// Longest description, in characters.
pub const MAX_DESCRIPTION: usize = 200;

fn clean_description(text: &str) -> Result<String, ServerError> {
    let t = text.trim();
    if t.chars().count() > MAX_DESCRIPTION || t.chars().any(char::is_control) {
        return Err(ServerError::Invalid(format!(
            "description must be at most {MAX_DESCRIPTION} characters on one line"
        )));
    }
    Ok(t.to_string())
}

// `description` stays last: the owner-first listing query reads its own
// extra column right after these.
const SERVER_COLUMNS: &str =
    "id, name, kind, owner_id, memory_mib, cpu_cores, disk_gib, created_at, description";

fn server_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Server> {
    let kind: String = r.get(2)?;
    Ok(Server {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: ServerKind::parse(&kind).unwrap_or(ServerKind::Custom),
        owner_id: r.get(3)?,
        limits: ServerLimits {
            memory_mib: r.get::<_, i64>(4)? as u64,
            cpu_cores: r.get::<_, i64>(5)? as u32,
            disk_gib: r.get::<_, i64>(6)? as u64,
        },
        created_at: r.get::<_, i64>(7)? as u64,
        description: r.get(8)?,
    })
}

impl Store {
    pub(crate) fn actor(&self, id: UserId) -> Result<User, ServerError> {
        self.get_user(id)?
            .filter(|u| !u.disabled)
            .ok_or(ServerError::NotFound)
    }

    pub(crate) fn admin_actor(&self, id: UserId) -> Result<User, ServerError> {
        let u = self.actor(id)?;
        if u.is_admin {
            Ok(u)
        } else {
            Err(ServerError::Forbidden(
                "administrator access required".into(),
            ))
        }
    }

    pub(crate) fn server_row(&self, id: &str) -> Result<Option<Server>, ServerError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {SERVER_COLUMNS} FROM servers WHERE id = ?1"),
                params![id],
                server_from_row,
            )
            .optional()?)
    }

    fn member_permissions(
        &self,
        server: &str,
        user: UserId,
    ) -> Result<Option<PermissionSet>, ServerError> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT permissions FROM server_members WHERE server_id = ?1 AND user_id = ?2",
                params![server, user],
                |r| r.get(0),
            )
            .optional()?;
        Ok(text.map(|t| parse_permissions(&t)))
    }

    fn all_limits_except(&self, except: Option<&str>) -> Result<Vec<ServerLimits>, ServerError> {
        let mut st = self
            .conn
            .prepare("SELECT memory_mib, cpu_cores, disk_gib FROM servers WHERE id != ?1")?;
        let rows = st.query_map(params![except.unwrap_or("")], |r| {
            Ok(ServerLimits {
                memory_mib: r.get::<_, i64>(0)? as u64,
                cpu_cores: r.get::<_, i64>(1)? as u32,
                disk_gib: r.get::<_, i64>(2)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub(crate) fn eligible_owner(&self, id: UserId) -> Result<User, ServerError> {
        let u = self
            .get_user(id)?
            .ok_or_else(|| ServerError::Invalid("no such user".into()))?;
        if u.disabled {
            return Err(ServerError::Invalid("that account is disabled".into()));
        }
        if u.is_admin {
            return Err(ServerError::Invalid(
                "administrators already see every server and cannot own one".into(),
            ));
        }
        Ok(u)
    }

    /// The single question every route asks first: what may this user do on
    /// this server? Returns `NotFound` for anyone with no access at all.
    pub fn access(&self, actor: UserId, server: &str) -> Result<(Server, Access), ServerError> {
        let user = self.actor(actor)?;
        let s = self.server_row(server)?.ok_or(ServerError::NotFound)?;
        if user.is_admin {
            return Ok((s, Access::host_admin()));
        }
        if s.owner_id == Some(user.id) {
            return Ok((s, Access::owner()));
        }
        match self.member_permissions(server, user.id)? {
            Some(p) => Ok((s, Access::subuser(p))),
            None => Err(ServerError::NotFound),
        }
    }

    /// `access`, then one permission check. Use this at the top of each route.
    pub fn require(
        &self,
        actor: UserId,
        server: &str,
        p: Permission,
    ) -> Result<(Server, Access), ServerError> {
        let (s, a) = self.access(actor, server)?;
        a.check(p)?;
        Ok((s, a))
    }

    /// Servers the user can see: all of them for the administrator, otherwise
    /// the ones they own or were given access to.
    pub fn list_servers(&self, actor: UserId) -> Result<Vec<(Server, Role)>, ServerError> {
        let user = self.actor(actor)?;
        let mut out = Vec::new();
        if user.is_admin {
            let mut st = self.conn.prepare(&format!(
                "SELECT {SERVER_COLUMNS} FROM servers ORDER BY name"
            ))?;
            for s in st.query_map([], server_from_row)? {
                out.push((s?, Role::HostAdmin));
            }
            return Ok(out);
        }
        let mut st = self.conn.prepare(&format!(
            "SELECT {SERVER_COLUMNS}, 1 AS owned FROM servers WHERE owner_id = ?1
             UNION
             SELECT {SERVER_COLUMNS}, 0 AS owned FROM servers
               WHERE id IN (SELECT server_id FROM server_members WHERE user_id = ?1)
             ORDER BY 2"
        ))?;
        for row in st.query_map(params![user.id], |r| {
            Ok((server_from_row(r)?, r.get::<_, i64>(9)? == 1))
        })? {
            let (s, owned) = row?;
            out.push((s, if owned { Role::Owner } else { Role::Subuser }));
        }
        Ok(out)
    }

    // ---- host administrator only ----

    #[allow(clippy::too_many_arguments)]
    pub fn create_server(
        &mut self,
        actor: UserId,
        id: &str,
        name: &str,
        kind: ServerKind,
        limits: ServerLimits,
        owner: Option<UserId>,
        budget: &HostBudget,
        now: u64,
    ) -> Result<Server, ServerError> {
        self.admin_actor(actor)?;
        let id = ServerId::new(id).map_err(|_| {
            ServerError::Invalid("id must be 1 to 16 characters: a-z, 0-9 and '-'".into())
        })?;
        let name = clean_name(name)?;
        if self.server_row(id.as_str())?.is_some() {
            return Err(ServerError::IdTaken);
        }
        budget.check_fits(&self.all_limits_except(None)?, &limits)?;
        if let Some(o) = owner {
            self.eligible_owner(o)?;
        }
        self.conn.execute(
            "INSERT INTO servers (id, name, kind, owner_id, memory_mib, cpu_cores, disk_gib, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id.as_str(), name, kind.as_str(), owner, limits.memory_mib as i64, limits.cpu_cores as i64, limits.disk_gib as i64, now as i64],
        )?;
        self.audit_server(Some(actor), id.as_str(), "server_created", "", "host", now)?;
        Ok(self.server_row(id.as_str())?.expect("just inserted"))
    }

    /// Makes `new_owner` the owner. The previous owner loses all access (they
    /// can be added back as a subuser). Existing subusers keep theirs, except
    /// the new owner's own membership, which the ownership replaces.
    pub fn assign_owner(
        &mut self,
        actor: UserId,
        server: &str,
        new_owner: UserId,
        now: u64,
    ) -> Result<(), ServerError> {
        self.admin_actor(actor)?;
        self.server_row(server)?.ok_or(ServerError::NotFound)?;
        self.eligible_owner(new_owner)?;
        let tx = self.tx()?;
        tx.execute(
            "UPDATE servers SET owner_id = ?2 WHERE id = ?1",
            params![server, new_owner],
        )?;
        tx.execute(
            "DELETE FROM server_members WHERE server_id = ?1 AND user_id = ?2",
            params![server, new_owner],
        )?;
        tx.commit()?;
        self.audit_server(
            Some(actor),
            server,
            "server_owner_assigned",
            &format!("user {new_owner}"),
            "host",
            now,
        )?;
        Ok(())
    }

    pub fn set_limits(
        &mut self,
        actor: UserId,
        server: &str,
        limits: ServerLimits,
        budget: &HostBudget,
        now: u64,
    ) -> Result<(), ServerError> {
        self.admin_actor(actor)?;
        self.server_row(server)?.ok_or(ServerError::NotFound)?;
        budget.check_fits(&self.all_limits_except(Some(server))?, &limits)?;
        self.conn.execute(
            "UPDATE servers SET memory_mib = ?2, cpu_cores = ?3, disk_gib = ?4 WHERE id = ?1",
            params![
                server,
                limits.memory_mib as i64,
                limits.cpu_cores as i64,
                limits.disk_gib as i64
            ],
        )?;
        self.audit_server(
            Some(actor),
            server,
            "server_limits_changed",
            "",
            "host",
            now,
        )?;
        Ok(())
    }

    /// Removes the record and all its subusers. (Deleting the files and the
    /// Windows account is the agent's job and happens before this is called.)
    pub fn delete_server(
        &mut self,
        actor: UserId,
        server: &str,
        now: u64,
    ) -> Result<(), ServerError> {
        self.admin_actor(actor)?;
        let n = self
            .conn
            .execute("DELETE FROM servers WHERE id = ?1", params![server])?;
        if n == 0 {
            return Err(ServerError::NotFound);
        }
        // Its history goes with it: a later server with this id starts fresh.
        self.conn
            .execute("DELETE FROM metrics WHERE server_id = ?1", params![server])?;
        self.audit_server(Some(actor), server, "server_deleted", "", "host", now)?;
        Ok(())
    }

    // ---- owner and subuser management ----

    pub fn rename_server(
        &mut self,
        actor: UserId,
        server: &str,
        name: &str,
        now: u64,
    ) -> Result<(), ServerError> {
        self.update_server_settings(actor, server, name, None, now)
    }

    /// The Settings screen's "Save changes": the name, and the description
    /// when one is given (`None` leaves it as it was). Both need
    /// `settings.rename`. Nothing is written unless both values are valid.
    pub fn update_server_settings(
        &mut self,
        actor: UserId,
        server: &str,
        name: &str,
        description: Option<&str>,
        now: u64,
    ) -> Result<(), ServerError> {
        self.require(actor, server, Permission::SettingsRename)?;
        let name = clean_name(name)?;
        let description = description.map(clean_description).transpose()?;
        // One statement, so a name and a description change together or not at all.
        self.conn.execute(
            "UPDATE servers SET name = ?2, description = COALESCE(?3, description) WHERE id = ?1",
            params![server, name, description],
        )?;
        self.audit_server(Some(actor), server, "server_renamed", "", "", now)?;
        if description.is_some() {
            self.audit_server(Some(actor), server, "server_description", "", "", now)?;
        }
        Ok(())
    }

    /// Owners and the administrator may see who has access; subusers may not.
    pub fn list_members(&self, actor: UserId, server: &str) -> Result<Vec<Member>, ServerError> {
        let (_, access) = self.access(actor, server)?;
        access.can_grant(&PermissionSet::empty())?;
        let mut st = self.conn.prepare(
            "SELECT m.user_id, u.username, m.permissions, m.created_at
             FROM server_members m JOIN users u ON u.id = m.user_id
             WHERE m.server_id = ?1 ORDER BY u.username",
        )?;
        let rows = st.query_map(params![server], |r| {
            Ok(Member {
                user_id: r.get(0)?,
                username: r.get(1)?,
                permissions: parse_permissions(&r.get::<_, String>(2)?),
                created_at: r.get::<_, i64>(3)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Adds an existing account to the server, or changes its permissions.
    /// `confirm_high_impact` must be true when the set includes any permission
    /// that lets the user run code as the server's account.
    pub fn set_member(
        &mut self,
        actor: UserId,
        server: &str,
        username: &str,
        permissions: PermissionSet,
        confirm_high_impact: bool,
        now: u64,
    ) -> Result<Member, ServerError> {
        let (s, access) = self.access(actor, server)?;
        access.can_grant(&permissions)?;
        if permissions.is_empty() {
            return Err(ServerError::Invalid(
                "choose at least one permission".into(),
            ));
        }
        let risky: Vec<Permission> = permissions.iter().filter(|p| p.is_high_impact()).collect();
        if !risky.is_empty() && !confirm_high_impact {
            return Err(ServerError::HighImpactUnconfirmed(risky));
        }
        let target = self
            .user_row_by_name(username.trim())?
            .map(|r| r.user)
            .ok_or_else(|| ServerError::Invalid("no account with that username".into()))?;
        if target.disabled {
            return Err(ServerError::Invalid("that account is disabled".into()));
        }
        if target.is_admin {
            return Err(ServerError::Invalid(
                "administrators already have full access".into(),
            ));
        }
        if target.id == actor || Some(target.id) == s.owner_id {
            return Err(ServerError::Invalid(
                "the owner already has full access".into(),
            ));
        }
        self.conn.execute(
            "INSERT INTO server_members (server_id, user_id, permissions, added_by, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (server_id, user_id) DO UPDATE SET permissions = excluded.permissions",
            params![server, target.id, join_permissions(&permissions), actor, now as i64],
        )?;
        self.audit_server(
            Some(actor),
            server,
            "member_set",
            &format!("{} = {}", target.username, join_permissions(&permissions)),
            "",
            now,
        )?;
        let created_at: i64 = self.conn.query_row(
            "SELECT created_at FROM server_members WHERE server_id = ?1 AND user_id = ?2",
            params![server, target.id],
            |r| r.get(0),
        )?;
        Ok(Member {
            user_id: target.id,
            username: target.username,
            permissions,
            created_at: created_at as u64,
        })
    }

    pub fn remove_member(
        &mut self,
        actor: UserId,
        server: &str,
        user: UserId,
        now: u64,
    ) -> Result<(), ServerError> {
        let (_, access) = self.access(actor, server)?;
        access.can_grant(&PermissionSet::empty())?;
        let n = self.conn.execute(
            "DELETE FROM server_members WHERE server_id = ?1 AND user_id = ?2",
            params![server, user],
        )?;
        if n == 0 {
            return Err(ServerError::NotFound);
        }
        self.audit_server(
            Some(actor),
            server,
            "member_removed",
            &format!("user {user}"),
            "",
            now,
        )?;
        Ok(())
    }
}
