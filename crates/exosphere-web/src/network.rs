// SPDX-License-Identifier: AGPL-3.0-only
//! The Network screen: a server's ports ("allocations").
//!
//! Anyone with `network.read` can list a server's ports. Adding, removing and
//! choosing the primary port are on the admin door only, for the host
//! administrator: a port is shared by the whole host and opens a hole in its
//! firewall.
//!
//! Order of work, so a port is never open without a record of it:
//!
//! * **Add:** write the record, then open the firewall. If opening fails the
//!   record is removed again. (A record without a rule is the safe way to be
//!   wrong: the port is simply closed.)
//! * **Remove:** close the firewall first, then delete the record. If closing
//!   fails the record stays and the port is still listed.
//! * **Delete a server:** its rules are closed first; if any cannot be closed
//!   the server is not deleted (see `lib.rs`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_agent::{AgentError, AgentLink};
use exosphere_core::agent::{AgentCommand, Proto, ServerId};
use exosphere_store::{Allocation, ServerKind, MAX_ALLOCATIONS};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{ok, parse, require_admin, require_session, server_err, with_auth, ApiError, AppState};

fn alloc_json(a: &Allocation) -> Value {
    json!({
        "port": a.port,
        "proto": a.proto.to_string(),
        "alias": a.alias,
        "notes": a.notes,
        "primary": a.primary,
    })
}

fn parse_proto(text: &str) -> Result<Proto, ApiError> {
    match text {
        "tcp" => Ok(Proto::Tcp),
        "udp" => Ok(Proto::Udp),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "proto must be \"tcp\" or \"udp\"",
        )),
    }
}

fn agent_or_503(st: &AppState) -> Result<Arc<dyn AgentLink>, ApiError> {
    st.shared.agent.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this host is not set up to run servers",
        )
    })
}

/// Sends one firewall command. The reason a command failed goes to the host's
/// log; the caller only learns that it failed (or that this host has no
/// firewall backend).
pub(crate) async fn firewall(agent: Arc<dyn AgentLink>, cmd: AgentCommand) -> Result<(), ApiError> {
    match tokio::task::spawn_blocking(move || agent.send(&cmd)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(AgentError::Unsupported(_))) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this host cannot open or close firewall ports yet",
        )),
        Ok(Err(e)) => {
            eprintln!("firewall: {e}");
            Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the firewall could not be changed",
            ))
        }
        Err(e) => Err(ApiError::internal(&e)),
    }
}

fn server_id(id: &str) -> Result<ServerId, ApiError> {
    ServerId::new(id).map_err(|e| ApiError::internal(&e))
}

/// `GET /api/servers/{id}/allocations` (`network.read`).
pub(crate) async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let list = with_auth(&st, move |a, _| a.store().allocations(me, &id))
        .await?
        .map_err(server_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({
            "allocations": list.iter().map(alloc_json).collect::<Vec<_>>(),
            "limit": MAX_ALLOCATIONS,
        }),
    ))
}

#[derive(Deserialize)]
struct AddBody {
    port: u16,
    /// Defaults to what the server's kind uses: UDP for Bedrock, else TCP.
    proto: Option<String>,
    alias: Option<String>,
    notes: Option<String>,
}

/// `POST /api/admin/servers/{id}/allocations` (host admin, CSRF).
pub(crate) async fn add(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: AddBody = parse(&body)?;
    let proto = b.proto.as_deref().map(parse_proto).transpose()?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    let agent = agent_or_503(&st)?;
    let sid = server_id(&id)?;
    let ports = st.shared.cfg.ports.clone();
    let (server, port) = (id.clone(), b.port);
    let made = with_auth(&st, move |a, now| {
        let (s, _) = a.store().access(me, &server)?;
        let proto = proto.unwrap_or(if s.kind == ServerKind::Bedrock {
            Proto::Udp
        } else {
            Proto::Tcp
        });
        a.store_mut().add_allocation(
            me,
            &server,
            port,
            proto,
            b.alias.as_deref().unwrap_or(""),
            b.notes.as_deref().unwrap_or(""),
            &ports,
            now,
        )
    })
    .await?
    .map_err(server_err)?;

    let opened = firewall(
        agent,
        AgentCommand::OpenFirewallPort {
            server_id: sid,
            port: made.port,
            proto: made.proto,
        },
    )
    .await;
    if let Err(e) = opened {
        // Undo the record so the list never shows a port that is not open.
        let (server, proto) = (id.clone(), made.proto);
        let undone = with_auth(&st, move |a, now| {
            let _ = a.store().audit_server(
                Some(me),
                &server,
                "allocation_open_failed",
                &format!("{port}/{proto}"),
                "host",
                now,
            );
            a.store_mut()
                .remove_allocation(me, &server, port, proto, now)
        })
        .await;
        if !matches!(undone, Ok(Ok(()))) {
            eprintln!(
                "allocation {id} {port}: could not remove the record after the firewall failed"
            );
        }
        return Err(e);
    }
    Ok(ok(StatusCode::CREATED, alloc_json(&made)))
}

#[derive(Deserialize)]
struct PortBody {
    port: u16,
    proto: String,
}

/// `POST /api/admin/servers/{id}/allocations/primary` `{port, proto}`.
pub(crate) async fn primary(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: PortBody = parse(&body)?;
    let proto = parse_proto(&b.proto)?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    with_auth(&st, move |a, now| {
        a.store_mut()
            .set_primary_allocation(me, &id, b.port, proto, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

/// `POST /api/admin/servers/{id}/allocations/remove` `{port, proto}`.
pub(crate) async fn remove(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: PortBody = parse(&body)?;
    let proto = parse_proto(&b.proto)?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    let (server, port) = (id.clone(), b.port);
    let found = with_auth(&st, move |a, _| {
        a.store()
            .check_allocation_removable(me, &server, port, proto)
    })
    .await?
    .map_err(server_err)?;
    let agent = agent_or_503(&st)?;
    firewall(
        agent,
        AgentCommand::CloseFirewallPort {
            server_id: server_id(&id)?,
            port: found.port,
            proto: found.proto,
        },
    )
    .await?;
    with_auth(&st, move |a, now| {
        a.store_mut().remove_allocation(me, &id, port, proto, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

/// Closes every firewall rule of a server that is about to be deleted. Fails
/// (and the caller must not delete) if any rule cannot be closed.
pub(crate) async fn close_all(st: &AppState, me: i64, server: &str) -> Result<(), ApiError> {
    let (s, sid) = (server.to_string(), server_id(server)?);
    let held = with_auth(st, move |a, _| a.store().allocations(me, &s))
        .await?
        .map_err(server_err)?;
    if held.is_empty() {
        return Ok(());
    }
    let agent = agent_or_503(st)?;
    for a in held {
        firewall(
            agent.clone(),
            AgentCommand::CloseFirewallPort {
                server_id: sid.clone(),
                port: a.port,
                proto: a.proto,
            },
        )
        .await?;
    }
    Ok(())
}
