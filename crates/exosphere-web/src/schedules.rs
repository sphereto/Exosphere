// SPDX-License-Identifier: AGPL-3.0-only
//! The Schedules screen: list, create, change and delete a server's
//! schedules. Running them is `schedule_runner`.
//!
//! Reading needs `schedules.read`, changing needs `schedules.manage`. Whoever
//! adds a task must also hold the permission that doing it by hand would
//! need (see `exosphere_store::schedules`). The times in a cron expression
//! are in the host's own time zone, `--utc-offset` (default UTC).

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_schedules::{Action, Cron};
use exosphere_store::{ScheduleDraft, StoredSchedule, MAX_SCHEDULES};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{client_ip, ok, parse, require_session, server_err, with_auth, ApiError, AppState};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    name: String,
    cron: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    only_when_online: bool,
    tasks: Vec<Action>,
}

fn yes() -> bool {
    true
}

impl From<Body> for ScheduleDraft {
    fn from(b: Body) -> Self {
        ScheduleDraft {
            name: b.name,
            cron: b.cron,
            enabled: b.enabled,
            only_when_online: b.only_when_online,
            tasks: b.tasks,
        }
    }
}

fn json_of(s: &StoredSchedule, now: u64, offset: i32) -> Value {
    let next = if s.schedule.enabled {
        Cron::parse(&s.schedule.cron)
            .ok()
            .and_then(|c| c.next_after(now as i64, offset))
    } else {
        None
    };
    json!({
        "id": s.schedule.id.parse::<i64>().unwrap_or(0),
        "name": s.schedule.name,
        "cron": s.schedule.cron,
        "enabled": s.schedule.enabled,
        "status": if s.schedule.enabled { "active" } else { "paused" },
        "only_when_online": s.schedule.only_when_online,
        "tasks": s.schedule.tasks,
        "last_run": s.last_run,
        "last_status": s.last_status,
        "last_error": s.last_error,
        "next_run": next,
    })
}

/// `GET /api/servers/{id}/schedules` (`schedules.read`).
pub(crate) async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let offset = st.shared.cfg.schedule_utc_offset_minutes;
    let (all, now) = with_auth(&st, move |a, now| {
        a.store().schedules(me, &id).map(|s| (s, now))
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({
            "schedules": all.iter().map(|s| json_of(s, now, offset)).collect::<Vec<_>>(),
            "limit": MAX_SCHEDULES,
            "utc_offset_minutes": offset,
        }),
    ))
}

async fn audit(
    st: &AppState,
    me: exosphere_store::UserId,
    server: &str,
    action: &'static str,
    name: &str,
    ip: &str,
) {
    let (server, name, ip) = (server.to_string(), name.to_string(), ip.to_string());
    let _ = with_auth(st, move |a, now| {
        let _ = a
            .store()
            .audit_server(Some(me), &server, action, &name, &ip, now);
    })
    .await;
}

/// `POST /api/servers/{id}/schedules` `{name, cron, enabled?,
/// only_when_online?, tasks}` (`schedules.manage`, CSRF). `201`.
pub(crate) async fn create(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: Body = parse(&body)?;
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let ip = client_ip(&st, &headers, peer);
    let offset = st.shared.cfg.schedule_utc_offset_minutes;
    let (sid, draft) = (id.clone(), ScheduleDraft::from(b));
    let (made, now) = with_auth(&st, move |a, now| {
        a.store()
            .create_schedule(me, &sid, &draft, now)
            .map(|s| (s, now))
    })
    .await?
    .map_err(server_err)?;
    st.shared.sched.changed();
    audit(&st, me, &id, "schedule_created", &made.schedule.name, &ip).await;
    Ok(ok(StatusCode::CREATED, json_of(&made, now, offset)))
}

/// `POST /api/servers/{id}/schedules/{schedule}` with the same body as
/// create (`schedules.manage`, CSRF): replaces the settings and tasks.
pub(crate) async fn update(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, sid)): Path<(String, i64)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: Body = parse(&body)?;
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let ip = client_ip(&st, &headers, peer);
    let offset = st.shared.cfg.schedule_utc_offset_minutes;
    let (server, draft) = (id.clone(), ScheduleDraft::from(b));
    let (made, now) = with_auth(&st, move |a, now| {
        a.store()
            .update_schedule(me, &server, sid, &draft, now)
            .map(|s| (s, now))
    })
    .await?
    .map_err(server_err)?;
    st.shared.sched.changed();
    audit(&st, me, &id, "schedule_updated", &made.schedule.name, &ip).await;
    Ok(ok(StatusCode::OK, json_of(&made, now, offset)))
}

/// `POST /api/servers/{id}/schedules/{schedule}/delete`
/// (`schedules.manage`, CSRF). A run already under way is dropped.
pub(crate) async fn delete(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, sid)): Path<(String, i64)>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let ip = client_ip(&st, &headers, peer);
    let server = id.clone();
    let name = with_auth(&st, move |a, _| a.store().delete_schedule(me, &server, sid))
        .await?
        .map_err(server_err)?;
    st.shared.sched.changed();
    audit(&st, me, &id, "schedule_deleted", &name, &ip).await;
    Ok(ok(StatusCode::OK, json!({ "status": "deleted" })))
}

/// Parses `+08:00`, `-05:30`, `+8` or `Z` into minutes east of UTC, for
/// `--utc-offset`. Offsets run from -12:00 to +14:00.
pub fn parse_utc_offset(text: &str) -> Option<i32> {
    let t = text.trim();
    if t.eq_ignore_ascii_case("z") || t.eq_ignore_ascii_case("utc") {
        return Some(0);
    }
    let (sign, rest) = match t.as_bytes().first()? {
        b'+' => (1, &t[1..]),
        b'-' => (-1, &t[1..]),
        _ => return None,
    };
    let (h, m) = match rest.split_once(':') {
        Some((h, m)) => (h, m),
        None => (rest, "0"),
    };
    let ok_digits = |s: &str, max_len: usize| {
        !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_digit())
    };
    if !ok_digits(h, 2) || !ok_digits(m, 2) {
        return None;
    }
    let (h, m): (i32, i32) = (h.parse().ok()?, m.parse().ok()?);
    if m > 59 {
        return None;
    }
    let minutes = sign * (h * 60 + m);
    (-12 * 60..=14 * 60).contains(&minutes).then_some(minutes)
}

#[cfg(test)]
mod tests {
    use super::parse_utc_offset as p;

    #[test]
    fn offsets() {
        assert_eq!(p("+08:00"), Some(480));
        assert_eq!(p("+8"), Some(480));
        assert_eq!(p("-05:30"), Some(-330));
        assert_eq!(p("Z"), Some(0));
        assert_eq!(p("+14:00"), Some(840));
        assert_eq!(p("-12:00"), Some(-720));
        for bad in [
            "", "8", "+15:00", "-13:00", "+08:60", "+8:5x", "+:30", "+123", "+08:000",
        ] {
            assert_eq!(p(bad), None, "{bad:?}");
        }
    }
}
