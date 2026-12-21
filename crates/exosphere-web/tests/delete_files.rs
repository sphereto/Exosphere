// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting a server, with or without its files, when the panel runs the
//! servers itself, and what the first-run page is told.
#![cfg(unix)]
mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;

fn folder(dir: &std::path::Path, server: &str) -> std::path::PathBuf {
    dir.join("servers").join(server)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_files_stay_unless_the_administrator_asks_for_them_to_go() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    new_server(&mut admin, "other", Some("alice"));
    for server in ["survival", "other"] {
        let world = folder(tmp.path(), server).join("world");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::write(world.join("level.dat"), b"data").unwrap();
    }

    // No body at all, as an older client sends it: the files stay.
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["files_deleted"], false);
    assert!(folder(tmp.path(), "survival")
        .join("world/level.dat")
        .exists());

    let r = admin.post_csrf(
        "/api/admin/servers/other/delete",
        json!({"delete_files": true}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["files_deleted"], true);
    assert!(r.body.get("warning").is_none(), "{:?}", r.body);
    assert!(!folder(tmp.path(), "other").exists());
    assert!(
        folder(tmp.path(), "survival").exists(),
        "another server's files are untouched"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nonsense_option_is_refused_and_nothing_is_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    let r = admin.post_csrf(
        "/api/admin/servers/survival/delete",
        json!({"delete_files": "yes please"}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(admin.get("/api/servers/survival").status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_run_page_can_ask_whether_setup_is_needed() {
    let tmp = tempfile::tempdir().unwrap();
    // A panel that can run servers.
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = w.admin();
    let r = admin.get("/api/setup");
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, json!({"needed": true, "can_run_servers": true}));
    let _ = bootstrap(&w);
    let r = w.admin().get("/api/setup");
    assert_eq!(r.body, json!({"needed": false, "can_run_servers": true}));

    // One that manages accounts only.
    let plain = World::default();
    let r = plain.admin().get("/api/setup");
    assert_eq!(r.body, json!({"needed": true, "can_run_servers": false}));
}
