// SPDX-License-Identifier: AGPL-3.0-only
//! The Settings screen's reinstall button.
//!
//! Renaming a server and its description are in `lib.rs` next to the other
//! server routes (`POST /api/servers/{id}/rename`). This file holds the one
//! action that does real work.
//!
//! What "reinstall" means today: the server is stopped (politely, then by
//! force after its stop timeout) and the agent's `PrepareFolder` runs again.
//! That recreates a missing folder and, once the agent can do it on Windows,
//! re-applies the server's folder permissions. **No file in the server's
//! folder is changed or deleted.** There is no install script, jar download
//! or template yet; those arrive with the server templates.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_core::agent::{AgentCommand, ServerId};
use exosphere_core::perm::Permission;
use exosphere_supervisor::Stream;
use serde_json::json;

use crate::{client_ip, ok, require_session, server_err, with_auth, ApiError, AppState, Shared};

/// Clears the "being reinstalled" mark when the task ends, however it ends.
struct Marked {
    shared: Arc<Shared>,
    server: String,
}

impl Drop for Marked {
    fn drop(&mut self) {
        self.shared.registry.end_reinstall(&self.server);
    }
}

/// `POST /api/servers/{id}/reinstall` (`settings.reinstall`, CSRF).
///
/// Answers `202` and finishes in the background. The outcome goes to the
/// audit log (`server_reinstall_done` or `server_reinstall_failed`) and, when
/// the server has a console, to that console as a system line. While it runs,
/// starting the server and a second reinstall answer `409`.
///
/// The permission is checked first, so someone without it learns nothing
/// about the host's setup. Reinstall stops a running server by itself;
/// holding `settings.reinstall` is enough, `power.stop` is not also needed.
pub(crate) async fn reinstall(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let ip = client_ip(&st, &headers, peer);
    let (sid, audit_ip) = (id.clone(), ip.clone());
    with_auth(&st, move |a, now| {
        a.store().require(me, &sid, Permission::SettingsReinstall)?;
        a.store()
            .audit_server(Some(me), &sid, "server_reinstall", "", &audit_ip, now)
            .map_err(exosphere_store::ServerError::Store)
    })
    .await?
    .map_err(server_err)?;

    let agent = st.shared.agent.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this host is not set up to run servers",
        )
    })?;
    let server_id = ServerId::new(&id).map_err(|e| ApiError::internal(&e))?;
    let current = st.shared.registry.begin_reinstall(&id).map_err(|()| {
        ApiError::new(
            StatusCode::CONFLICT,
            "the server is already being reinstalled",
        )
    })?;
    let mark = Marked {
        shared: st.shared.clone(),
        server: id.clone(),
    };

    tokio::spawn(async move {
        let _mark = mark;
        let running = current.filter(|p| p.is_running());
        if let Some(p) = &running {
            p.console()
                .push(Stream::System, "reinstall: stopping the server".into());
            p.stop().await;
        }
        let made = tokio::task::spawn_blocking(move || {
            agent.send(&AgentCommand::PrepareFolder {
                server_id: server_id.clone(),
            })
        })
        .await;
        let done = matches!(made, Ok(Ok(_)));
        if !done {
            // The reason is for the host's log; users get a fixed sentence.
            match &made {
                Ok(Err(e)) => eprintln!("reinstall of server {id}: {e}"),
                Err(e) => eprintln!("reinstall of server {id}: {e}"),
                Ok(Ok(_)) => {}
            }
        }
        if let Some(p) = &running {
            let line = if done {
                "reinstall finished; the server is stopped"
            } else {
                "reinstall failed; the server is stopped"
            };
            p.console().push(Stream::System, line.into());
        }
        let action = if done {
            "server_reinstall_done"
        } else {
            "server_reinstall_failed"
        };
        let _ = with_auth(&st, move |a, now| {
            let _ = a.store().audit_server(Some(me), &id, action, "", &ip, now);
        })
        .await;
    });
    Ok(ok(
        StatusCode::ACCEPTED,
        json!({ "status": "reinstalling" }),
    ))
}
