// SPDX-License-Identifier: AGPL-3.0-only
//! Power controls and status for one server.
//!
//! Every route checks the signed-in user's permission for this server on
//! every call (`power.start`, `power.stop`, `power.restart`, `power.kill`),
//! before anything about the host's setup is revealed. A user with no access
//! at all gets 404, as everywhere else.

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_core::perm::Permission;
use exosphere_supervisor::Stream;
use serde::Deserialize;
use serde_json::json;

use crate::runtime::{state_json, RunError};
use crate::{
    client_ip, ok, parse, require_session, server_err, with_auth, ApiError, AppState, Shared,
};

#[derive(Deserialize)]
struct PowerBody {
    action: String,
}

fn run_err(e: RunError) -> ApiError {
    match e {
        RunError::NotStartable(why) => ApiError::new(StatusCode::CONFLICT, why),
        RunError::AlreadyRunning => {
            ApiError::new(StatusCode::CONFLICT, "the server is already running")
        }
        RunError::Busy(job) => ApiError::new(StatusCode::CONFLICT, job.describe()),
        RunError::Spawn(e) => {
            eprintln!("could not start a server process: {e}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the server did not start",
            )
        }
    }
}

fn not_running() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "the server is not running")
}

/// `POST /api/servers/{id}/power` with `{"action": "start"|"stop"|"restart"|"kill"}`.
///
/// `start` answers 200 when the process is up. `stop`, `restart` and `kill`
/// answer 202 and finish in the background (a polite stop can take the
/// server's whole stop timeout); watch the console socket or `status` for
/// the result.
pub(crate) async fn power(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: PowerBody = parse(&body)?;
    let needed = match b.action.as_str() {
        "start" => Permission::PowerStart,
        "stop" => Permission::PowerStop,
        "restart" => Permission::PowerRestart,
        "kill" => Permission::PowerKill,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "action must be start, stop, restart or kill",
            ))
        }
    };
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let (sid, action, ip) = (id.clone(), b.action.clone(), client_ip(&st, &headers, peer));
    let (server, launch) = with_auth(&st, move |a, now| {
        let (server, _) = a.store().require(me, &sid, needed)?;
        let launch = a.store().launch_config(&sid)?;
        a.store()
            .audit_server(Some(me), &sid, &format!("power_{action}"), "", &ip, now)
            .map_err(exosphere_store::ServerError::Store)?;
        Ok((server, launch))
    })
    .await?
    .map_err(server_err)?;

    let cfg = st.shared.cfg.runtime.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this host is not set up to run servers",
        )
    })?;
    let shared = st.shared.clone();
    let current = shared.registry.get(&server.id);
    match b.action.as_str() {
        "start" => {
            let p = shared
                .registry
                .start(&cfg, &server, launch.as_ref())
                .map_err(run_err)?;
            Ok(ok(StatusCode::OK, state_json(Some(&p))))
        }
        "stop" | "kill" => {
            let p = current.filter(|p| p.is_running()).ok_or_else(not_running)?;
            let kill = b.action == "kill";
            tokio::spawn(async move {
                if kill {
                    p.kill().await;
                } else {
                    p.stop().await;
                }
            });
            Ok(ok(StatusCode::ACCEPTED, json!({ "status": "stopping" })))
        }
        _ => match current.filter(|p| p.is_running()) {
            // Restarting something that is not running is just starting it.
            None => {
                let p = shared
                    .registry
                    .start(&cfg, &server, launch.as_ref())
                    .map_err(run_err)?;
                Ok(ok(StatusCode::OK, state_json(Some(&p))))
            }
            Some(p) => {
                tokio::spawn(restart(shared, cfg, server, launch, p));
                Ok(ok(StatusCode::ACCEPTED, json!({ "status": "restarting" })))
            }
        },
    }
}

/// Stops the old process, then starts the server again. A failure to start is
/// written to the old console, which is what an open console is showing.
async fn restart(
    shared: std::sync::Arc<Shared>,
    cfg: crate::RuntimeConfig,
    server: exosphere_store::Server,
    launch: Option<exosphere_store::LaunchConfig>,
    old: std::sync::Arc<exosphere_supervisor::ManagedProcess>,
) {
    old.stop().await;
    if let Err(e) = shared.registry.start(&cfg, &server, launch.as_ref()) {
        let why = match e {
            RunError::NotStartable(why) => why,
            RunError::AlreadyRunning => "it is already running again".into(),
            RunError::Busy(job) => job.describe().into(),
            RunError::Spawn(_) => "the process did not start".into(),
        };
        old.console()
            .push(Stream::System, format!("restart failed: {why}"));
    }
}

/// `GET /api/servers/{id}/status`: anyone with access to the server may see
/// whether it is running.
pub(crate) async fn status(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let sid = id.clone();
    with_auth(&st, move |a, _| a.store().access(me, &sid))
        .await?
        .map_err(server_err)?;
    let p = st.shared.registry.get(&id);
    Ok(ok(StatusCode::OK, state_json(p.as_deref())))
}

/// Uptime and the size of the server's folder, for the console page.
pub(crate) async fn usage(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let (me, sid) = (info.user.id, id.clone());
    with_auth(&st, move |a, _| a.store().access(me, &sid))
        .await?
        .map_err(server_err)?;
    let shared = st.shared.clone();
    let (uptime, disk) = tokio::task::spawn_blocking(move || {
        let folder = shared.cfg.runtime.as_ref().map(|r| r.data_root.join(&id));
        let disk = folder.map(|f| shared.registry.disk_used(&id, &f));
        (shared.registry.uptime(&id), disk)
    })
    .await
    .map_err(|e| ApiError::internal(&e))?;
    Ok(ok(
        StatusCode::OK,
        json!({ "uptime_seconds": uptime, "disk_bytes": disk }),
    ))
}
