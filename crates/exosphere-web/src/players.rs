// SPDX-License-Identifier: AGPL-3.0-only
//! The Players screen: whitelist, operators and bans for Java; allowlist and
//! permissions for Bedrock. The files are read and written through
//! `exosphere-files`, and parsed and edited by `exosphere-players`.
//!
//! * Viewing needs `players.read`, changing needs `players.manage`.
//! * A Minecraft server keeps these lists in memory and can overwrite the
//!   files, so **changes are refused while the server is running**. Stop it,
//!   change the lists, start it.
//! * Java needs the player's UUID. Looking a name up needs the network, which
//!   the panel does not use yet, so the UUID is worked out by itself only for
//!   servers in offline mode (`online-mode=false`); otherwise the request
//!   must carry the UUID.
//! * Every change is written to the audit log.

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_core::perm::Permission;
use exosphere_files::{FileError, FileRoot};
use exosphere_players as pl;
use exosphere_players::{BedrockList, JavaList, Player, PlayerDetail, PlayersError};
use exosphere_store::{Server, ServerKind};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::files::{blocking, root_for};
use crate::{client_ip, ok, parse, require_session, server_err, with_auth, ApiError, AppState};

#[derive(Clone, Copy)]
enum ListRef {
    Java(JavaList),
    Bedrock(BedrockList),
}

impl ListRef {
    fn file(self) -> &'static str {
        match self {
            ListRef::Java(l) => l.file_name(),
            ListRef::Bedrock(l) => l.file_name(),
        }
    }
}

const JAVA_LISTS: [(&str, JavaList); 4] = [
    ("whitelist", JavaList::Whitelist),
    ("ops", JavaList::Ops),
    ("banned_players", JavaList::BannedPlayers),
    ("banned_ips", JavaList::BannedIps),
];
const BEDROCK_LISTS: [(&str, BedrockList); 2] = [
    ("allowlist", BedrockList::Allowlist),
    ("permissions", BedrockList::Permissions),
];

fn parse_list(kind: ServerKind, name: &str) -> Result<ListRef, ApiError> {
    let found = match kind {
        ServerKind::Java => JAVA_LISTS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, l)| ListRef::Java(*l)),
        ServerKind::Bedrock => BEDROCK_LISTS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, l)| ListRef::Bedrock(*l)),
        ServerKind::Custom => None,
    };
    found.ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "unknown list for this server"))
}

fn players_err(e: PlayersError) -> ApiError {
    let status = match e {
        PlayersError::Invalid(_) => StatusCode::BAD_REQUEST,
        PlayersError::Duplicate => StatusCode::CONFLICT,
        PlayersError::NotFound => StatusCode::NOT_FOUND,
        PlayersError::Malformed => StatusCode::UNPROCESSABLE_ENTITY,
    };
    ApiError::new(status, e.to_string())
}

fn player_json(p: &Player) -> Value {
    let detail = match &p.detail {
        PlayerDetail::None => json!({}),
        PlayerDetail::Op {
            level,
            bypasses_player_limit,
        } => json!({ "level": level, "bypasses_player_limit": bypasses_player_limit }),
        PlayerDetail::Ban {
            created,
            source,
            expires,
            reason,
        } => json!({ "created": created, "source": source, "expires": expires, "reason": reason }),
        PlayerDetail::BedrockPermission { permission } => json!({ "permission": permission }),
    };
    json!({ "name": p.name, "id": p.id, "detail": detail })
}

/// The list file's bytes; a file that does not exist yet is an empty list.
async fn read_list(root: &FileRoot, file: &'static str) -> Result<Vec<u8>, ApiError> {
    let root = root.clone();
    blocking(move || match root.read(file) {
        Err(FileError::NotFound) => Ok(vec![]),
        other => other,
    })
    .await
}

fn parse_players(list: ListRef, bytes: &[u8]) -> Result<Vec<Player>, ApiError> {
    match list {
        ListRef::Java(l) => pl::parse_java(l, bytes),
        ListRef::Bedrock(l) => pl::parse_bedrock(l, bytes),
    }
    .map_err(players_err)
}

/// Checks the permission, then returns the server and its folder.
async fn authorize(
    st: &AppState,
    headers: &HeaderMap,
    id: &str,
    perm: Permission,
    csrf: bool,
) -> Result<(exosphere_store::UserId, String, Server, FileRoot), ApiError> {
    let (_, info) = require_session(st, headers, csrf).await?;
    let (me, name) = (info.user.id, info.user.username.clone());
    let sid = id.to_string();
    let (server, _) = with_auth(st, move |a, _| a.store().require(me, &sid, perm))
        .await?
        .map_err(server_err)?;
    if server.kind == ServerKind::Custom {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "player lists only exist for Minecraft servers",
        ));
    }
    Ok((me, name, server, root_for(st, id)?))
}

/// `GET /api/servers/{id}/players` (`players.read`): every list of this server.
pub(crate) async fn get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, _, server, root) =
        authorize(&st, &headers, &id, Permission::PlayersRead, false).await?;
    let lists: Vec<(&str, ListRef)> = match server.kind {
        ServerKind::Java => JAVA_LISTS
            .iter()
            .map(|(n, l)| (*n, ListRef::Java(*l)))
            .collect(),
        _ => BEDROCK_LISTS
            .iter()
            .map(|(n, l)| (*n, ListRef::Bedrock(*l)))
            .collect(),
    };
    let mut out = serde_json::Map::new();
    for (name, list) in lists {
        let bytes = read_list(&root, list.file()).await?;
        let players = parse_players(list, &bytes)?;
        out.insert(
            name.to_string(),
            Value::Array(players.iter().map(player_json).collect()),
        );
    }
    let running = st.shared.registry.get(&id).is_some_and(|p| p.is_running());
    Ok(ok(
        StatusCode::OK,
        json!({ "kind": server.kind.as_str(), "running": running, "lists": out }),
    ))
}

#[derive(Deserialize)]
struct AddBody {
    list: String,
    name: String,
    id: Option<String>,
    level: Option<u8>,
    bypasses_player_limit: Option<bool>,
    reason: Option<String>,
    expires: Option<String>,
    permission: Option<String>,
}

#[derive(Deserialize)]
struct RemoveBody {
    list: String,
    name: String,
}

fn stopped_only(st: &AppState, id: &str) -> Result<(), ApiError> {
    if st.shared.registry.get(id).is_some_and(|p| p.is_running()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "stop the server first: a running Minecraft server keeps these lists in memory and can overwrite the file",
        ));
    }
    Ok(())
}

/// Whether the server checks players with Mojang. Absent file or key means
/// yes, which is Minecraft's default.
async fn online_mode(root: &FileRoot) -> Result<bool, ApiError> {
    let root = root.clone();
    let props = blocking(move || match root.read("server.properties") {
        Err(FileError::NotFound) => Ok(vec![]),
        other => other,
    })
    .await?;
    let text = String::from_utf8_lossy(&props);
    let off = text.lines().any(|l| {
        l.split_once('=').is_some_and(|(k, v)| {
            k.trim() == "online-mode" && v.trim().eq_ignore_ascii_case("false")
        })
    });
    Ok(!off)
}

/// The UUID for a Java entry: the one given, else the offline-mode UUID if
/// this server is in offline mode, else the request is refused.
async fn java_id(root: &FileRoot, b: &AddBody) -> Result<String, ApiError> {
    if let Some(id) = b.id.as_deref().filter(|s| !s.trim().is_empty()) {
        return Ok(id.trim().to_string());
    }
    if online_mode(root).await? {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this server is in online mode: give the player's UUID (looking names up is not available yet)",
        ));
    }
    Ok(pl::offline_uuid(&b.name))
}

/// "yyyy-MM-dd HH:mm:ss +0000", the way Minecraft writes ban times.
pub(crate) fn ban_stamp(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} +0000",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

async fn build_player(
    st: &AppState,
    root: &FileRoot,
    list: ListRef,
    b: &AddBody,
    admin_name: &str,
) -> Result<Player, ApiError> {
    let bad = |m: &str| ApiError::new(StatusCode::BAD_REQUEST, m.to_string());
    let ban = |b: &AddBody| PlayerDetail::Ban {
        created: ban_stamp((st.shared.now)()),
        source: format!("Exosphere ({admin_name})"),
        expires: b.expires.clone().unwrap_or_else(|| "forever".into()),
        reason: b
            .reason
            .clone()
            .unwrap_or_else(|| "Banned by an operator.".into()),
    };
    Ok(match list {
        ListRef::Java(JavaList::Whitelist) => Player {
            name: b.name.clone(),
            id: Some(java_id(root, b).await?),
            detail: PlayerDetail::None,
        },
        ListRef::Java(JavaList::Ops) => Player {
            name: b.name.clone(),
            id: Some(java_id(root, b).await?),
            detail: PlayerDetail::Op {
                level: b
                    .level
                    .ok_or_else(|| bad("say which operator level (1 to 4)"))?,
                bypasses_player_limit: b.bypasses_player_limit.unwrap_or(false),
            },
        },
        ListRef::Java(JavaList::BannedPlayers) => Player {
            name: b.name.clone(),
            id: Some(java_id(root, b).await?),
            detail: ban(b),
        },
        ListRef::Java(JavaList::BannedIps) => Player {
            name: b.name.clone(),
            id: None,
            detail: ban(b),
        },
        ListRef::Bedrock(BedrockList::Allowlist) => Player {
            name: b.name.clone(),
            id: b.id.clone().filter(|s| !s.trim().is_empty()),
            detail: PlayerDetail::None,
        },
        ListRef::Bedrock(BedrockList::Permissions) => Player {
            name: b.name.clone(),
            id: Some(b.id.clone().ok_or_else(|| bad("give the player's XUID"))?),
            detail: PlayerDetail::BedrockPermission {
                permission: b
                    .permission
                    .clone()
                    .ok_or_else(|| bad("choose visitor, member or operator"))?,
            },
        },
    })
}

/// `POST /api/servers/{id}/players/add` (`players.manage`, CSRF, server stopped).
pub(crate) async fn add(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: AddBody = parse(&body)?;
    let (me, uname, server, root) =
        authorize(&st, &headers, &id, Permission::PlayersManage, true).await?;
    let list = parse_list(server.kind, &b.list)?;
    stopped_only(&st, &id)?;
    let _guard = st.shared.players_lock.lock().await;
    let player = build_player(&st, &root, list, &b, &uname).await?;
    let bytes = read_list(&root, list.file()).await?;
    let new = match list {
        ListRef::Java(l) => pl::add_java(l, &bytes, &player),
        ListRef::Bedrock(l) => pl::add_bedrock(l, &bytes, &player),
    }
    .map_err(players_err)?;
    let (file, r) = (list.file(), root.clone());
    blocking(move || r.write(file, &new)).await?;
    audit(
        &st,
        me,
        &id,
        "players_add",
        format!("{}:{}", b.list, b.name),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(StatusCode::CREATED, json!({ "status": "added" })))
}

/// `POST /api/servers/{id}/players/remove` `{list, name}` (same rules as add).
pub(crate) async fn remove(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: RemoveBody = parse(&body)?;
    let (me, _, server, root) =
        authorize(&st, &headers, &id, Permission::PlayersManage, true).await?;
    let list = parse_list(server.kind, &b.list)?;
    stopped_only(&st, &id)?;
    let _guard = st.shared.players_lock.lock().await;
    let bytes = read_list(&root, list.file()).await?;
    let new = match list {
        ListRef::Java(l) => pl::remove_java(l, &bytes, &b.name),
        ListRef::Bedrock(l) => pl::remove_bedrock(l, &bytes, &b.name),
    }
    .map_err(players_err)?;
    let (file, r) = (list.file(), root.clone());
    blocking(move || r.write(file, &new)).await?;
    audit(
        &st,
        me,
        &id,
        "players_remove",
        format!("{}:{}", b.list, b.name),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(StatusCode::OK, json!({ "status": "removed" })))
}

async fn audit(
    st: &AppState,
    me: exosphere_store::UserId,
    server: &str,
    action: &'static str,
    detail: String,
    ip: String,
) -> Result<(), ApiError> {
    let detail: String = detail.chars().take(300).collect();
    let server = server.to_string();
    with_auth(st, move |a, now| {
        a.store()
            .audit_server(Some(me), &server, action, &detail, &ip, now)
    })
    .await?
    .map_err(|e| ApiError::internal(&e))
}

#[cfg(test)]
mod tests {
    use super::ban_stamp;

    #[test]
    fn ban_times_are_written_the_way_minecraft_writes_them() {
        assert_eq!(ban_stamp(0), "1970-01-01 00:00:00 +0000");
        assert_eq!(ban_stamp(951_782_400), "2000-02-29 00:00:00 +0000"); // a leap day
        assert_eq!(ban_stamp(1_800_000_000), "2027-01-15 08:00:00 +0000");
        assert_eq!(ban_stamp(1_798_761_599), "2026-12-31 23:59:59 +0000");
    }
}
