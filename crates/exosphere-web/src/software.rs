// SPDX-License-Identifier: AGPL-3.0-only
//! Installing server software: the lists of Minecraft versions and, on the
//! administrator's say-so, downloading one into a server's folder. The
//! downloading and checking is `exosphere-software`'s; this is who may ask,
//! when, and what is written down.

use std::path::Path as FsPath;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_files::{FileError, FileLimits, FileRoot};
use exosphere_software::{Error, Kind, Software};
use exosphere_store::ServerKind;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::runtime::{begin_job, Job};
use crate::{ok, parse, require_admin, server_err, store_err, with_auth, ApiError, AppState};

const EULA_URL: &str = "https://aka.ms/MinecraftEULA";

fn software_err(e: Error) -> ApiError {
    let status = match &e {
        // The publisher, or the way to it, failed: not the caller's fault.
        Error::Network(_) | Error::Status(_) | Error::TooBig | Error::Checksum => {
            StatusCode::BAD_GATEWAY
        }
        Error::Data(_) => StatusCode::UNPROCESSABLE_ENTITY,
        Error::Url(_) | Error::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    ApiError::new(status, e.to_string())
}

fn software_of(id: &str) -> Result<Software, ApiError> {
    Software::parse(id).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such software"))
}

/// PaperMC asks every caller to say how to reach them.
fn allowed(st: &AppState, software: Software) -> Result<(), ApiError> {
    if software == Software::Paper && st.shared.cfg.contact.is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "PaperMC needs a contact in every request: start the panel with --contact <website or email>",
        ));
    }
    Ok(())
}

pub(crate) async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_admin(&st, &headers, false).await?;
    let list: Vec<Value> = Software::ALL
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id(),
                "name": s.name(),
                "available": allowed(&st, s).is_ok(),
            })
        })
        .collect();
    Ok(ok(
        StatusCode::OK,
        json!({ "software": list, "eula": EULA_URL }),
    ))
}

#[derive(Deserialize)]
pub(crate) struct VersionQuery {
    #[serde(default)]
    snapshots: bool,
}

pub(crate) async fn versions(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(software): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Result<Response, ApiError> {
    require_admin(&st, &headers, false).await?;
    let software = software_of(&software)?;
    allowed(&st, software)?;
    let catalog = st.shared.catalog();
    let list = catalog
        .versions(software, query.snapshots)
        .await
        .map_err(software_err)?;
    let list: Vec<Value> = list
        .iter()
        .map(|v| {
            let kind = match v.kind {
                Kind::Release => "release",
                Kind::Snapshot => "snapshot",
            };
            json!({ "id": v.id, "kind": kind })
        })
        .collect();
    Ok(ok(StatusCode::OK, json!({ "versions": list })))
}

#[derive(Deserialize)]
struct InstallBody {
    software: String,
    version: String,
    /// The administrator has read and accepted the Minecraft EULA.
    #[serde(default)]
    accept_eula: bool,
}

/// Writes `eula=true`, keeping anything else already in the file. The folder
/// belongs to the server, so the file is reached through `exosphere-files`,
/// which refuses links.
fn write_eula(folder: &FsPath) -> Result<(), FileError> {
    let root = FileRoot::new(folder.to_path_buf(), FileLimits::default())?;
    let old = match root.read("eula.txt") {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(FileError::NotFound) => String::new(),
        Err(e) => return Err(e),
    };
    if old.lines().any(|l| l.trim() == "eula=true") {
        return Ok(());
    }
    let mut text: String = old
        .lines()
        .filter(|l| !l.trim_start().starts_with("eula="))
        .map(|l| format!("{l}\n"))
        .collect();
    if text.is_empty() {
        text = format!("#By changing the setting below to TRUE you are indicating your agreement to the EULA ({EULA_URL}).\n");
    }
    text.push_str("eula=true\n");
    root.write("eula.txt", text.as_bytes())
}

pub(crate) async fn install(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let me = require_admin(&st, &headers, true).await?.user.id;
    let body: InstallBody = parse(&body)?;
    let software = software_of(&body.software)?;
    allowed(&st, software)?;
    if !body.accept_eula {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("accept the Minecraft EULA ({EULA_URL}) with \"accept_eula\": true"),
        ));
    }
    let wanted = id.clone();
    let server = with_auth(&st, move |a, _| a.store().server_by_id(&wanted))
        .await?
        .map_err(server_err)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not found"))?;
    if server.kind != ServerKind::Java {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "only Java servers can have this software installed",
        ));
    }
    let Some(runtime) = st.shared.cfg.runtime.clone() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "this panel does not run servers",
        ));
    };
    // From here until the handler ends, the server cannot start, and nothing
    // else may reinstall, restore or back up its files.
    let (_job, current) = begin_job(&st.shared, &id, Job::Install)
        .map_err(|busy| ApiError::new(StatusCode::CONFLICT, busy.describe()))?;
    if current.is_some_and(|p| p.is_running()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "stop the server before changing its software",
        ));
    }
    let folder = runtime.data_root.join(&server.id);
    // Not a link: everything below is written inside it.
    if !std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_dir()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the server has no folder yet",
        ));
    }
    let catalog = st.shared.catalog();
    let resolved = catalog
        .resolve(software, &body.version)
        .await
        .map_err(software_err)?;
    let installed = catalog
        .install(&resolved, &folder, &runtime.jar)
        .await
        .map_err(software_err)?;
    let target = folder.clone();
    tokio::task::spawn_blocking(move || write_eula(&target))
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the software is installed, but eula.txt could not be written: {e}"),
            )
        })?;
    let detail = format!(
        "{} {}{}, sha256 {}",
        software.id(),
        resolved.version,
        resolved
            .build
            .as_ref()
            .map_or(String::new(), |b| format!(" build {b}")),
        installed.sha256
    );
    let server_id = server.id.clone();
    with_auth(&st, move |a, now| {
        a.store().audit_server(
            Some(me),
            &server_id,
            "software_installed",
            &detail,
            "host",
            now,
        )
    })
    .await?
    .map_err(store_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({
            "software": software.id(),
            "version": resolved.version,
            "build": resolved.build,
            "file": runtime.jar,
            "size": installed.size,
            "sha256": installed.sha256,
            "replaced_previous": installed.previous.is_some(),
            "java_major": resolved.java_major,
        }),
    ))
}
