// SPDX-License-Identifier: AGPL-3.0-only
//! The Activity screen: a server's log of who did what.
//!
//! `GET /api/servers/{id}/activity`, for anyone with `activity.read`. The
//! rules (what counts as this server's, who sees IP addresses) live in
//! `exosphere_store::activity`; this only reads the query string.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_store::{ActivityEntry, ActivityFilter, ActivityPage};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{ok, require_session, server_err, with_auth, ApiError, AppState};

#[derive(Deserialize)]
pub(crate) struct ActivityQuery {
    /// A username.
    user: Option<String>,
    /// One of `power`, `console`, `files`, `players`, `users`, `network`,
    /// `backups`, `settings`, `other`. Empty means all.
    #[serde(rename = "type")]
    kind: Option<String>,
    /// Seconds since the epoch; inclusive.
    since: Option<u64>,
    /// Seconds since the epoch; exclusive.
    until: Option<u64>,
    /// The previous page's `next_before`.
    before: Option<i64>,
    limit: Option<usize>,
}

fn entry_json(e: &ActivityEntry) -> Value {
    json!({
        "id": e.id,
        "at": e.at,
        "user": e.username,
        "action": e.action,
        "type": e.category,
        "detail": e.detail,
        "ip": e.ip,
    })
}

pub(crate) async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<ActivityQuery>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let page = with_auth(
        &st,
        move |a, _| -> Result<ActivityPage, exosphere_store::ServerError> {
            let store = a.store();
            let mut filter = ActivityFilter {
                category: q.kind.filter(|k| !k.is_empty()),
                since: q.since,
                until: q.until,
                before: q.before,
                limit: q.limit,
                ..Default::default()
            };
            if let Some(name) = q.user.filter(|n| !n.is_empty()) {
                match store.find_user(&name)? {
                    Some(u) => filter.user = Some(u.id),
                    None => {
                        // Nobody by that name has acted: an empty page, which is
                        // also what a real user with no entries gets. The
                        // permission check still runs first.
                        store.require(me, &id, exosphere_core::perm::Permission::ActivityRead)?;
                        return Ok(ActivityPage {
                            entries: Vec::new(),
                            next_before: None,
                        });
                    }
                }
            }
            store.server_activity(me, &id, &filter)
        },
    )
    .await?
    .map_err(server_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({
            "entries": page.entries.iter().map(entry_json).collect::<Vec<_>>(),
            "next_before": page.next_before,
        }),
    ))
}
