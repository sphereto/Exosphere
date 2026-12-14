// SPDX-License-Identifier: AGPL-3.0-only
//! The Backups screen: create, list, download, lock, delete and restore.
//!
//! The files and the rules (checksums, quotas, all-or-nothing restore) are in
//! the `exosphere-backups` crate; this file checks who is asking, keeps one
//! job per server at a time and writes the audit log.
//!
//! Where things live: a server's folder is `data_root/<id>`; its backups are
//! `backups_root/<id>`, a sibling tree the server's own files cannot reach.
//!
//! One job per server (see `runtime::Job`): making, locking and deleting a
//! backup take the `Backup` job, a restore takes `Restore`, which also stops
//! the server from starting. A second request while one runs gets `409`.
//! Restoring needs the server stopped.
//!
//! Making and restoring a backup are done within the request. A large server
//! takes minutes; the work runs on a blocking thread so other requests are
//! not held up, but the client waits for the answer.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use exosphere_backups::{BackupError, BackupInfo, BackupStore};
use exosphere_core::perm::Permission;
use exosphere_store::{clean_backup_name, UserId};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::runtime::{begin_job, Job};
use crate::{
    client_ip, ok, parse, require_session, server_err, with_auth, ApiError, AppState, RuntimeConfig,
};

/// Name shown for a backup nobody named.
pub(crate) const DEFAULT_NAME: &str = "Backup";

fn backup_err(e: BackupError) -> ApiError {
    let conflict = |m: &str| ApiError::new(StatusCode::CONFLICT, m);
    match e {
        // A bad id and a missing backup look the same.
        BackupError::NotFound | BackupError::BadId => {
            ApiError::new(StatusCode::NOT_FOUND, "no such backup")
        }
        BackupError::QuotaCount => {
            conflict("this server already has as many backups as it may; delete one first")
        }
        BackupError::QuotaBytes => {
            conflict("the backups would take more space than this server may use; delete one first")
        }
        BackupError::SourceTooLarge => {
            conflict("the server's files are too large, or too many, to back up")
        }
        BackupError::Locked => conflict("that backup is locked; unlock it first"),
        BackupError::ChecksumMismatch => {
            conflict("the backup file does not match its checksum; nothing was changed")
        }
        // The text names paths on the host: it goes to the host's log only.
        BackupError::Forbidden(why) => {
            eprintln!("backups: refused: {why}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the backup could not be used (see the host's log)",
            )
        }
        BackupError::Io(why) => {
            eprintln!("backups: {why}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the backup operation failed",
            )
        }
    }
}

/// The storage settings of this host, or 503.
fn runtime(st: &AppState) -> Result<RuntimeConfig, ApiError> {
    st.shared.cfg.runtime.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this host is not set up to store server files",
        )
    })
}

/// The store for one server. Fails with 409 if its folder does not exist.
pub(crate) fn store_for(rt: &RuntimeConfig, server: &str) -> Result<BackupStore, ApiError> {
    let server_dir = rt.data_root.join(server);
    if !server_dir.is_dir() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the server's folder does not exist",
        ));
    }
    let dir = rt.backups_root.join(server);
    std::fs::create_dir_all(&dir).map_err(|e| {
        eprintln!("backups: cannot create {}: {e}", dir.display());
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the backup operation failed",
        )
    })?;
    BackupStore::new(server_dir, dir, rt.backup_limits).map_err(backup_err)
}

/// Signs in, checks `perm` on this server, then reads the storage settings.
async fn authorize(
    st: &AppState,
    headers: &HeaderMap,
    server: &str,
    perm: Permission,
    csrf: bool,
) -> Result<(UserId, RuntimeConfig), ApiError> {
    let (_, info) = require_session(st, headers, csrf).await?;
    let me = info.user.id;
    let sid = server.to_string();
    with_auth(st, move |a, _| a.store().require(me, &sid, perm))
        .await?
        .map_err(server_err)?;
    Ok((me, runtime(st)?))
}

fn info_json(i: &BackupInfo, names: &HashMap<String, String>) -> Value {
    json!({
        "id": i.id,
        "name": names.get(&i.id).map(String::as_str).unwrap_or(DEFAULT_NAME),
        "created": i.created,
        "size": i.size,
        "sha256": i.sha256,
        "locked": i.locked,
    })
}

async fn audit(
    st: &AppState,
    me: UserId,
    server: &str,
    action: &'static str,
    detail: &str,
    ip: &str,
) {
    let (server, detail, ip) = (server.to_string(), detail.to_string(), ip.to_string());
    let _ = with_auth(st, move |a, now| {
        let _ = a
            .store()
            .audit_server(Some(me), &server, action, &detail, &ip, now);
    })
    .await;
}

/// Runs blocking backup work off the async threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, BackupError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(backup_err)
}

/// `GET /api/servers/{id}/backups` (`backups.read`): newest first, with the
/// quota and how much of it is used.
pub(crate) async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, rt) = authorize(&st, &headers, &id, Permission::BackupsRead, false).await?;
    let limits = rt.backup_limits;
    // A server that has never had a backup may not even have a folder yet.
    let store = store_for(&rt, &id)?;
    let mut all = blocking(move || store.list()).await?;
    all.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| b.id.cmp(&a.id)));
    let sid = id.clone();
    let names = with_auth(&st, move |a, _| a.store().backup_names(&sid))
        .await?
        .map_err(server_err)?;
    let used: u64 = all.iter().map(|b| b.size).sum();
    Ok(ok(
        StatusCode::OK,
        json!({
            "backups": all.iter().map(|b| info_json(b, &names)).collect::<Vec<_>>(),
            "limit": { "count": limits.max_count, "bytes": limits.max_total_bytes },
            "used_bytes": used,
        }),
    ))
}

#[derive(Deserialize, Default)]
struct CreateBody {
    name: Option<String>,
}

/// `POST /api/servers/{id}/backups` `{name?}` (`backups.create`, CSRF).
/// `201` with the new backup and what was left out of it.
///
/// A running server keeps writing while it is copied, so the copy can be
/// inconsistent (a world file half-saved). Stop the server, or send
/// `save-all` and `save-off` first, for a copy that is sure to be whole.
pub(crate) async fn create(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: CreateBody = if body.is_empty() {
        CreateBody::default()
    } else {
        parse(&body)?
    };
    let name = match b.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => clean_backup_name(n).map_err(server_err)?,
        None => DEFAULT_NAME.to_string(),
    };
    let (me, rt) = authorize(&st, &headers, &id, Permission::BackupsCreate, true).await?;
    let ip = client_ip(&st, &headers, peer);
    let (_job, _) = begin_job(&st.shared, &id, Job::Backup)
        .map_err(|busy| ApiError::new(StatusCode::CONFLICT, busy.describe()))?;
    let store = store_for(&rt, &id)?;
    let now = (st.shared.now)();
    let (info, report) = blocking(move || store.create_with_report(now)).await?;
    let (sid, bid, n) = (id.clone(), info.id.clone(), name.clone());
    // The backup exists even if its name cannot be written; say so in the log.
    let _ = with_auth(&st, move |a, now| {
        if let Err(e) = a.store().set_backup_name(&sid, &bid, &n, Some(me), now) {
            eprintln!("backups: could not record the name of {bid}: {e}");
        }
    })
    .await;
    audit(&st, me, &id, "backup_created", &info.id, &ip).await;
    let names = HashMap::from([(info.id.clone(), name)]);
    let mut out = info_json(&info, &names);
    out["skipped"] = json!({ "links": report.skipped_links, "other": report.skipped_other });
    Ok(ok(StatusCode::CREATED, out))
}

/// `GET /api/servers/{id}/backups/{backup}/download` (`backups.read`): the
/// zip, streamed. The checksum recorded when it was made is in
/// `X-Content-SHA256`; the file is not re-hashed for a download.
pub(crate) async fn download(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, backup)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (_, rt) = authorize(&st, &headers, &id, Permission::BackupsRead, false).await?;
    let store = store_for(&rt, &id)?;
    let bid = backup.clone();
    let (info, file, len) = blocking(move || {
        let info = store.info(&bid)?;
        let (file, len) = store.open_read(&bid)?;
        Ok((info, file, len))
    })
    .await?;
    let stream = tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(file));
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(len));
    // Ids and server ids hold only a-z, 0-9 and '-', so this is a safe name.
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{id}-{}.zip\"", info.id))
    {
        h.insert(CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&info.sha256) {
        h.insert("x-content-sha256", v);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct LockBody {
    locked: bool,
}

/// `POST /api/servers/{id}/backups/{backup}/lock` `{locked}`
/// (`backups.delete`, CSRF). A locked backup cannot be deleted. Unlocking is
/// what makes deleting possible, so both need the delete permission.
pub(crate) async fn lock(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, backup)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: LockBody = parse(&body)?;
    let (me, rt) = authorize(&st, &headers, &id, Permission::BackupsDelete, true).await?;
    let ip = client_ip(&st, &headers, peer);
    let (_job, _) = begin_job(&st.shared, &id, Job::Backup)
        .map_err(|busy| ApiError::new(StatusCode::CONFLICT, busy.describe()))?;
    let store = store_for(&rt, &id)?;
    let bid = backup.clone();
    blocking(move || store.set_locked(&bid, b.locked)).await?;
    let action = if b.locked {
        "backup_locked"
    } else {
        "backup_unlocked"
    };
    audit(&st, me, &id, action, &backup, &ip).await;
    Ok(ok(
        StatusCode::OK,
        json!({ "id": backup, "locked": b.locked }),
    ))
}

/// `POST /api/servers/{id}/backups/{backup}/delete` (`backups.delete`, CSRF).
/// `409` if it is locked.
pub(crate) async fn delete(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, backup)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (me, rt) = authorize(&st, &headers, &id, Permission::BackupsDelete, true).await?;
    let ip = client_ip(&st, &headers, peer);
    let (_job, _) = begin_job(&st.shared, &id, Job::Backup)
        .map_err(|busy| ApiError::new(StatusCode::CONFLICT, busy.describe()))?;
    let store = store_for(&rt, &id)?;
    let bid = backup.clone();
    blocking(move || store.delete(&bid)).await?;
    let (sid, bid) = (id.clone(), backup.clone());
    let _ = with_auth(&st, move |a, _| {
        let _ = a.store().forget_backup_name(&sid, &bid);
    })
    .await;
    audit(&st, me, &id, "backup_deleted", &backup, &ip).await;
    Ok(ok(StatusCode::OK, json!({ "status": "deleted" })))
}

/// `POST /api/servers/{id}/backups/{backup}/restore` (`backups.restore`,
/// CSRF). Replaces the server's files with the backup's. The server must be
/// stopped (`409` otherwise) and cannot start while this runs. The checksum
/// is checked first; if the backup is damaged or anything fails, the server's
/// files are left as they were.
pub(crate) async fn restore(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, backup)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (me, rt) = authorize(&st, &headers, &id, Permission::BackupsRestore, true).await?;
    let ip = client_ip(&st, &headers, peer);
    let (_job, current) = begin_job(&st.shared, &id, Job::Restore)
        .map_err(|busy| ApiError::new(StatusCode::CONFLICT, busy.describe()))?;
    // From here the server cannot start, so "stopped" stays true.
    if current.is_some_and(|p| p.is_running()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "stop the server before restoring a backup",
        ));
    }
    let store = store_for(&rt, &id)?;
    let bid = backup.clone();
    match blocking(move || store.restore(&bid)).await {
        Ok(r) => {
            audit(&st, me, &id, "backup_restored", &backup, &ip).await;
            Ok(ok(
                StatusCode::OK,
                json!({ "status": "restored", "files": r.files, "dirs": r.dirs, "bytes": r.bytes }),
            ))
        }
        Err(e) => {
            audit(&st, me, &id, "backup_restore_failed", &backup, &ip).await;
            Err(e)
        }
    }
}
