// SPDX-License-Identifier: AGPL-3.0-only
//! The file manager's routes, all inside one server's own folder.
//!
//! Every call checks the signed-in user's permission for that server first
//! (`files.read`, `files.write` or `files.delete`; no access at all is a 404)
//! and only then touches the disk or reads an upload. The path rules and the
//! protection against links and junctions live in `exosphere-files`; this
//! module never builds a path itself.
//!
//! Paths in requests are relative to the server's folder: no leading slash,
//! `""` for the folder itself.

use std::net::SocketAddr;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use exosphere_core::perm::Permission;
use exosphere_files::{ExtractLimits, FileError, FileLimits, FileRoot};
use exosphere_store::UserId;
use serde::Deserialize;
use serde_json::json;

use crate::{client_ip, ok, parse, require_session, server_err, with_auth, ApiError, AppState};

/// Largest upload or editor save accepted in one request. Bigger transfers
/// need a streaming route, which does not exist yet.
pub(crate) const MAX_UPLOAD: usize = 64 * 1024 * 1024;

/// Is this `/api/servers/{id}/files/content`?
pub(crate) fn is_content_path(path: &str) -> bool {
    let mut parts = path.trim_start_matches('/').split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("api"), Some("servers"), Some(id), Some("files"), Some("content"), None) if !id.is_empty()
    )
}

fn limits() -> FileLimits {
    FileLimits {
        max_write: MAX_UPLOAD as u64,
        ..FileLimits::default()
    }
}

fn file_err(e: FileError) -> ApiError {
    match e {
        FileError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "not found"),
        FileError::Forbidden(why) => ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("that path is not allowed: {why}"),
        ),
        FileError::TooLarge => ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too large"),
        FileError::Exists => ApiError::new(StatusCode::CONFLICT, "something is already there"),
        FileError::NotAFile => ApiError::new(StatusCode::CONFLICT, "that is not a file"),
        FileError::NotADirectory => ApiError::new(StatusCode::CONFLICT, "that is not a folder"),
        FileError::Io(detail) => {
            eprintln!("file operation failed: {detail}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the file operation failed",
            )
        }
    }
}

/// Runs blocking file work off the async threads.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, FileError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(file_err)
}

/// The server's folder as a `FileRoot`.
pub(crate) fn root_for(st: &AppState, server: &str) -> Result<FileRoot, ApiError> {
    let rt = st.shared.cfg.runtime.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this host is not set up to store server files",
        )
    })?;
    FileRoot::new(rt.data_root.join(server), limits()).map_err(|e| match e {
        FileError::NotFound | FileError::NotADirectory => {
            ApiError::new(StatusCode::CONFLICT, "the server's folder does not exist")
        }
        other => file_err(other),
    })
}

/// Signs the caller in, checks `perm` on this server, and only then opens the
/// folder. A host with no storage configured answers 503 to people who have
/// the permission and 404/403 to everyone else.
pub(crate) async fn authorize(
    st: &AppState,
    headers: &HeaderMap,
    server: &str,
    perm: Permission,
    csrf: bool,
) -> Result<(UserId, FileRoot), ApiError> {
    let (_, info) = require_session(st, headers, csrf).await?;
    let me = info.user.id;
    let sid = server.to_string();
    with_auth(st, move |a, _| a.store().require(me, &sid, perm))
        .await?
        .map_err(server_err)?;
    Ok((me, root_for(st, server)?))
}

async fn audit(
    st: &AppState,
    me: UserId,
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

#[derive(Deserialize)]
pub(crate) struct PathQuery {
    #[serde(default)]
    path: String,
}

/// `GET /api/servers/{id}/files?path=` (`files.read`): the folder's entries.
pub(crate) async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<Response, ApiError> {
    let (_, root) = authorize(&st, &headers, &id, Permission::FilesRead, false).await?;
    let path = q.path.clone();
    let entries = blocking(move || root.list(&path)).await?;
    let rows: Vec<_> = entries
        .iter()
        .map(|e| json!({ "name": e.name, "is_dir": e.is_dir, "size": e.size, "modified": e.modified }))
        .collect();
    Ok(ok(
        StatusCode::OK,
        json!({ "path": q.path, "entries": rows }),
    ))
}

/// `GET /api/servers/{id}/files/content?path=` (`files.read`): a text file for
/// the editor, as `{content, size}`. Files over 2 MiB, and files that are not
/// UTF-8 text, are not editable (415).
pub(crate) async fn content(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<Response, ApiError> {
    let (_, root) = authorize(&st, &headers, &id, Permission::FilesRead, false).await?;
    let bytes = blocking(move || root.read(&q.path)).await?;
    let size = bytes.len();
    let text = String::from_utf8(bytes).map_err(|_| {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "this file is not text and cannot be edited here",
        )
    })?;
    Ok(ok(StatusCode::OK, json!({ "content": text, "size": size })))
}

/// `GET /api/servers/{id}/files/download?path=` (`files.read`): the raw file,
/// streamed, always as a download and never rendered by the browser.
pub(crate) async fn download(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<Response, ApiError> {
    let (_, root) = authorize(&st, &headers, &id, Permission::FilesRead, false).await?;
    let path = q.path.clone();
    let (file, len) = blocking(move || root.open_read(&path)).await?;
    let name = q.path.rsplit('/').next().unwrap_or("download");
    let stream = tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(file));
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(CONTENT_LENGTH, HeaderValue::from(len));
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename*=UTF-8''{}",
        percent_encode(name)
    )) {
        h.insert(CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

/// RFC 5987 percent-encoding of a file name.
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `PUT /api/servers/{id}/files/content?path=` (`files.write`, CSRF): writes
/// the request body as the file, replacing it atomically. Used by the editor
/// and by uploads. The body is read only after the permission check, and is
/// capped at 64 MiB.
pub(crate) async fn write(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
    body: Body,
) -> Result<Response, ApiError> {
    let (me, root) = authorize(&st, &headers, &id, Permission::FilesWrite, true).await?;
    let data: Bytes = axum::body::to_bytes(body, MAX_UPLOAD)
        .await
        .map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too large"))?;
    let size = data.len();
    let path = q.path.clone();
    blocking(move || root.write(&path, &data)).await?;
    audit(
        &st,
        me,
        &id,
        "file_write",
        q.path.clone(),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(
        StatusCode::OK,
        json!({ "status": "saved", "size": size }),
    ))
}

#[derive(Deserialize)]
struct OnePath {
    path: String,
}

#[derive(Deserialize)]
struct Rename {
    from: String,
    to: String,
}

#[derive(Deserialize)]
struct Extract {
    path: String,
    dest: String,
}

/// `POST /api/servers/{id}/files/mkdir` `{path}` (`files.write`, CSRF).
pub(crate) async fn mkdir(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: OnePath = parse(&body)?;
    let (me, root) = authorize(&st, &headers, &id, Permission::FilesWrite, true).await?;
    let path = b.path.clone();
    blocking(move || root.mkdir(&path)).await?;
    audit(
        &st,
        me,
        &id,
        "file_mkdir",
        b.path.clone(),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(StatusCode::CREATED, json!({ "status": "created" })))
}

/// `POST /api/servers/{id}/files/rename` `{from, to}` (`files.write`, CSRF).
pub(crate) async fn rename(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: Rename = parse(&body)?;
    let (me, root) = authorize(&st, &headers, &id, Permission::FilesWrite, true).await?;
    let (from, to) = (b.from.clone(), b.to.clone());
    blocking(move || root.rename(&from, &to)).await?;
    audit(
        &st,
        me,
        &id,
        "file_rename",
        format!("{} -> {}", b.from, b.to),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(StatusCode::OK, json!({ "status": "renamed" })))
}

/// `POST /api/servers/{id}/files/delete` `{path}` (`files.delete`, CSRF).
pub(crate) async fn delete(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: OnePath = parse(&body)?;
    let (me, root) = authorize(&st, &headers, &id, Permission::FilesDelete, true).await?;
    let path = b.path.clone();
    blocking(move || root.delete(&path)).await?;
    audit(
        &st,
        me,
        &id,
        "file_delete",
        b.path.clone(),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(StatusCode::OK, json!({ "status": "deleted" })))
}

/// `POST /api/servers/{id}/files/extract` `{path, dest}` (`files.write`, CSRF):
/// unpacks a zip that is already in the folder. Never overwrites; all or
/// nothing.
pub(crate) async fn extract(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: Extract = parse(&body)?;
    let (me, root) = authorize(&st, &headers, &id, Permission::FilesWrite, true).await?;
    let (path, dest) = (b.path.clone(), b.dest.clone());
    let report = blocking(move || root.extract_zip(&path, &dest, ExtractLimits::default())).await?;
    audit(
        &st,
        me,
        &id,
        "file_extract",
        format!("{} -> {}", b.path, b.dest),
        client_ip(&st, &headers, peer),
    )
    .await?;
    Ok(ok(
        StatusCode::OK,
        json!({ "status": "extracted", "files": report.files, "folders": report.dirs, "bytes": report.bytes }),
    ))
}

#[cfg(test)]
mod tests {
    use super::is_content_path;

    #[test]
    fn only_the_content_route_takes_raw_bytes() {
        assert!(is_content_path("/api/servers/survival/files/content"));
        for no in [
            "/api/servers/survival/files/mkdir",
            "/api/servers/survival/files/content/x",
            "/api/servers//files/content",
            "/api/servers/survival/power",
            "/api/admin/servers/files/content",
            "/files/content",
        ] {
            assert!(!is_content_path(no), "{no}");
        }
    }
}
