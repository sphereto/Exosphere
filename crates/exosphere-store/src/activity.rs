// SPDX-License-Identifier: AGPL-3.0-only
//! A server's Activity screen: who did what, newest first.
//!
//! * Reading needs `activity.read` on that server. Entries of other servers are
//!   never returned, whatever the filter says.
//! * Only entries written with [`Store::audit_server`] belong to a server.
//!   Entries from before that existed have no server and are not listed.
//! * The log is append-only (database triggers refuse any update or delete).
//! * People who are neither the host administrator nor the server's owner see
//!   no IP addresses, and no detail on membership entries (invited email
//!   addresses, who was given which permissions).
//! * One table, [`CATEGORIES`], decides both an entry's category and what the
//!   `type` filter selects, so the two cannot disagree.

use exosphere_core::perm::{Permission, Role};
use rusqlite::types::Value;

use crate::servers::ServerError;
use crate::store::{Store, UserId};

/// Largest page a caller may ask for.
pub const MAX_PAGE: usize = 500;
/// Page size when none is given.
pub const DEFAULT_PAGE: usize = 100;

enum Rule {
    Exact(&'static str),
    Prefix(&'static str),
}

use Rule::{Exact, Prefix};

/// Everything not listed here is `"other"`.
const CATEGORIES: &[(&str, &[Rule])] = &[
    ("power", &[Prefix("power_")]),
    ("console", &[Exact("console_command")]),
    ("files", &[Prefix("file_")]),
    ("players", &[Prefix("players_")]),
    (
        "users",
        &[
            Exact("member_set"),
            Exact("member_removed"),
            Exact("invite_sent"),
            Exact("invite_revoked"),
            Exact("invite_accepted"),
            Exact("server_owner_assigned"),
        ],
    ),
    ("network", &[Prefix("allocation_")]),
    ("backups", &[Prefix("backup_")]),
    ("schedules", &[Prefix("schedule_")]),
    (
        "settings",
        &[
            Exact("server_created"),
            Exact("server_deleted"),
            Exact("server_renamed"),
            Exact("server_description"),
            Exact("server_limits_changed"),
            Exact("startup_changed"),
            Prefix("server_reinstall"),
            Prefix("software_"),
        ],
    ),
];

fn matches(rule: &Rule, action: &str) -> bool {
    match rule {
        Exact(s) => action == *s,
        Prefix(p) => action.starts_with(p),
    }
}

/// The category an action is shown under.
pub fn category(action: &str) -> &'static str {
    CATEGORIES
        .iter()
        .find(|(_, rules)| rules.iter().any(|r| matches(r, action)))
        .map(|(name, _)| *name)
        .unwrap_or("other")
}

/// Category names a caller may filter by, `"other"` included.
pub fn category_names() -> Vec<&'static str> {
    let mut v: Vec<_> = CATEGORIES.iter().map(|(n, _)| *n).collect();
    v.push("other");
    v
}

/// SQL condition (with its values) selecting one category's actions.
fn category_sql(name: &str, params: &mut Vec<Value>) -> Option<String> {
    fn rule_sql(r: &Rule, params: &mut Vec<Value>) -> String {
        match r {
            Exact(s) => {
                params.push(Value::Text((*s).to_string()));
                "a.action = ?".to_string()
            }
            Prefix(p) => {
                // `_` is a wildcard in LIKE: escape it so only a literal prefix matches.
                params.push(Value::Text(format!("{}%", p.replace('_', "\\_"))));
                "a.action LIKE ? ESCAPE '\\'".to_string()
            }
        }
    }
    if name == "other" {
        let mut parts = Vec::new();
        for (_, rules) in CATEGORIES {
            for r in *rules {
                parts.push(rule_sql(r, params));
            }
        }
        return Some(format!("NOT ({})", parts.join(" OR ")));
    }
    let (_, rules) = CATEGORIES.iter().find(|(n, _)| *n == name)?;
    let parts: Vec<_> = rules.iter().map(|r| rule_sql(r, params)).collect();
    Some(format!("({})", parts.join(" OR ")))
}

#[derive(Debug, Clone, Default)]
pub struct ActivityFilter {
    pub user: Option<UserId>,
    /// One of [`category_names`].
    pub category: Option<String>,
    /// Inclusive, seconds since the epoch.
    pub since: Option<u64>,
    /// Exclusive.
    pub until: Option<u64>,
    /// Only entries with an id below this (the previous page's `next_before`).
    pub before: Option<i64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityEntry {
    pub id: i64,
    pub at: u64,
    pub user_id: Option<UserId>,
    pub username: Option<String>,
    pub action: String,
    pub category: &'static str,
    /// `None` when the viewer may not see it.
    pub detail: Option<String>,
    /// `None` when the viewer may not see it, or none was recorded.
    pub ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityPage {
    pub entries: Vec<ActivityEntry>,
    /// Pass as `before` to get the next, older page. `None` at the end.
    pub next_before: Option<i64>,
}

impl Store {
    pub fn server_activity(
        &self,
        actor: UserId,
        server: &str,
        filter: &ActivityFilter,
    ) -> Result<ActivityPage, ServerError> {
        let (s, access) = self.require(actor, server, Permission::ActivityRead)?;
        let sees_private = matches!(access.role, Role::HostAdmin | Role::Owner);
        let limit = filter.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);

        let mut params: Vec<Value> = vec![Value::Text(s.id.clone())];
        let mut sql = String::from(
            "SELECT a.id, a.at, a.user_id, u.username, a.action, a.detail, a.ip
             FROM audit a LEFT JOIN users u ON u.id = a.user_id
             WHERE a.server_id = ?",
        );
        if let Some(u) = filter.user {
            sql.push_str(" AND a.user_id = ?");
            params.push(Value::Integer(u));
        }
        if let Some(name) = &filter.category {
            let cond = category_sql(name, &mut params)
                .ok_or_else(|| ServerError::Invalid(format!("unknown type '{name}'")))?;
            sql.push_str(" AND ");
            sql.push_str(&cond);
        }
        if let Some(t) = filter.since {
            sql.push_str(" AND a.at >= ?");
            params.push(Value::Integer(t as i64));
        }
        if let Some(t) = filter.until {
            sql.push_str(" AND a.at < ?");
            params.push(Value::Integer(t as i64));
        }
        if let Some(b) = filter.before {
            sql.push_str(" AND a.id < ?");
            params.push(Value::Integer(b));
        }
        sql.push_str(" ORDER BY a.id DESC LIMIT ?");
        // One extra row tells us whether there is another page.
        params.push(Value::Integer(limit as i64 + 1));

        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params_from_iter(params.iter()), |r| {
            let action: String = r.get(4)?;
            let detail: String = r.get(5)?;
            let ip: String = r.get(6)?;
            let category = category(&action);
            let hide_detail = category == "users" && !sees_private;
            Ok(ActivityEntry {
                id: r.get(0)?,
                at: r.get::<_, i64>(1)? as u64,
                user_id: r.get(2)?,
                username: r.get(3)?,
                action,
                category,
                detail: (!hide_detail).then_some(detail),
                ip: (sees_private && !ip.is_empty()).then_some(ip),
            })
        })?;
        let mut entries: Vec<ActivityEntry> = rows
            .collect::<Result<_, _>>()
            .map_err(|e| ServerError::from(crate::store::StoreError::from(e)))?;
        let next_before = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|e| e.id)
        } else {
            None
        };
        Ok(ActivityPage {
            entries,
            next_before,
        })
    }
}
