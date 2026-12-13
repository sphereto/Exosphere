// SPDX-License-Identifier: AGPL-3.0-only
//! The Startup screen: which registered runtime a server uses and its start
//! command, plus the host admin's list of runtimes.
//!
//! Users only ever choose a runtime by name; the paths of runtimes are shown
//! to the host admin alone. Changing a server's start command needs
//! `startup.write`, which can run code as the server's account, and is
//! written to the audit log.

use std::net::SocketAddr;
use std::path::Path as FsPath;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_core::launch;
use exosphere_store::{Runtime, RuntimeKind, ServerError, ServerKind};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    client_ip, ok, parse, require_admin, require_session, server_err, with_auth, ApiError, AppState,
};

/// Only the name and kind: safe to show to any signed-in user.
fn public(r: &Runtime) -> Value {
    json!({ "name": r.name, "kind": r.kind.as_str() })
}

/// `GET /api/runtimes`: the names a Startup screen can offer.
pub(crate) async fn runtimes(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_session(&st, &headers, false).await?;
    let list = with_auth(&st, |a, _| a.store().list_runtimes())
        .await?
        .map_err(server_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({ "runtimes": list.iter().map(public).collect::<Vec<_>>() }),
    ))
}

/// `GET /api/servers/{id}/startup` (needs `startup.read`).
pub(crate) async fn get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let sid = id.clone();
    let (server, startup, list) = with_auth(&st, move |a, _| {
        let startup = a.store().startup(me, &sid)?;
        let (server, _) = a.store().access(me, &sid)?;
        Ok::<_, ServerError>((server, startup, a.store().list_runtimes()?))
    })
    .await?
    .map_err(server_err)?;
    let default_command = match server.kind {
        ServerKind::Java => Some(launch::java_default_arguments(
            &jar_name(&st),
            &server.limits,
        )),
        _ => None,
    };
    Ok(ok(
        StatusCode::OK,
        json!({
            "kind": server.kind.as_str(),
            // Bedrock runs a fixed program, so the screen has nothing to edit.
            "editable": server.kind != ServerKind::Bedrock,
            "runtime": startup.runtime,
            "command": startup.command,
            "default_command": default_command,
            "runtimes": list.iter().map(public).collect::<Vec<_>>(),
        }),
    ))
}

fn jar_name(st: &AppState) -> String {
    st.shared
        .cfg
        .runtime
        .as_ref()
        .map_or_else(|| "server.jar".to_string(), |r| r.jar.clone())
}

#[derive(Deserialize)]
struct SetBody {
    runtime: Option<String>,
    command: String,
}

/// `POST /api/servers/{id}/startup` `{runtime, command}` (needs `startup.write`).
pub(crate) async fn set(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: SetBody = parse(&body)?;
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let ip = client_ip(&st, &headers, peer);
    with_auth(&st, move |a, now| {
        a.store_mut()
            .set_startup(me, &id, b.runtime.as_deref(), &b.command)?;
        a.store()
            .audit_server(Some(me), &id, "startup_changed", "", &ip, now)
            .map_err(ServerError::Store)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "saved" })))
}

/// `GET /api/admin/runtimes`: the list with paths (admin door).
pub(crate) async fn admin_list(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_admin(&st, &headers, false).await?;
    let list = with_auth(&st, |a, _| a.store().list_runtimes())
        .await?
        .map_err(server_err)?;
    let rows: Vec<Value> = list
        .iter()
        .map(|r| json!({ "name": r.name, "kind": r.kind.as_str(), "path": r.path }))
        .collect();
    Ok(ok(StatusCode::OK, json!({ "runtimes": rows })))
}

#[derive(Deserialize)]
struct AddBody {
    name: String,
    path: String,
    kind: String,
}

/// `POST /api/admin/runtimes` `{name, path, kind}`: `kind` is java, node,
/// python or other. The path must be an absolute path to an existing file.
pub(crate) async fn admin_add(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: AddBody = parse(&body)?;
    let kind = RuntimeKind::parse(&b.kind).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be java, node, python or other",
        )
    })?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    let p = FsPath::new(b.path.trim());
    if !p.is_absolute() || !p.is_file() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the path must be the full path of a program that exists on this PC",
        ));
    }
    with_auth(&st, move |a, now| {
        a.store_mut().add_runtime(me, &b.name, &b.path, kind, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::CREATED, json!({ "status": "added" })))
}

/// `POST /api/admin/runtimes/{name}/delete`: refused while a server uses it.
pub(crate) async fn admin_remove(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let me = require_admin(&st, &headers, true).await?.user.id;
    with_auth(&st, move |a, now| {
        a.store_mut().remove_runtime(me, &name, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "removed" })))
}
