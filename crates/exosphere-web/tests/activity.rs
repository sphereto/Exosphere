// SPDX-License-Identifier: AGPL-3.0-only
//! The Activity screen's route. Unix only: the world helper that serves files
//! uses a shell script.
#![cfg(unix)]

mod common;

use std::path::Path;

use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

const FILES: &str = "/api/servers/survival/files";
const ACTIVITY: &str = "/api/servers/survival/activity";

fn world(tmp: &Path) -> (World, Site, Site) {
    let w = runtime_world(tmp, true, vec![PUBLIC_HOST.into()]);
    let admin = with_server(&w);
    let alice = login_user(&w, "alice");
    (w, admin, alice)
}

fn actions(body: &Value) -> Vec<String> {
    body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn needs_activity_read_and_shows_only_this_server() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut admin, mut alice) = world(tmp.path());
    // Something on another server that alice must never see.
    assert!(new_server(&mut admin, "secret", None).status.is_success());
    admin.post_csrf("/api/servers/secret/rename", json!({"name": "Hidden name"}));

    grant(&mut alice, "carol", &["console.view"]);
    let mut carol = login_user(&w, "carol");
    assert_eq!(carol.get(ACTIVITY).status, StatusCode::FORBIDDEN);

    let r = alice.get(ACTIVITY);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let all = actions(&r.body);
    assert!(all.contains(&"server_created".to_string()));
    assert!(all.contains(&"member_set".to_string()));
    assert!(!format!("{:?}", r.body).contains("Hidden name"));
    assert!(!format!("{:?}", r.body).contains("secret"));

    // Filtering by a name that does not exist does not skip the permission check.
    assert_eq!(
        carol.get(&format!("{ACTIVITY}?user=nobody-here")).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .get("/api/servers/secret/activity?user=nobody-here")
            .status,
        StatusCode::NOT_FOUND
    );

    // A server the user cannot see reads as not found, not forbidden.
    assert_eq!(
        alice.get("/api/servers/secret/activity").status,
        StatusCode::NOT_FOUND
    );
    // Signed out: refused.
    let mut anon = w.public();
    assert_eq!(anon.get(ACTIVITY).status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn records_what_people_do_without_leaking_the_server_id_into_details() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, _admin, mut alice) = world(tmp.path());
    let r = alice.put_raw_csrf(&format!("{FILES}/content?path=a.txt"), b"hi".to_vec());
    assert_eq!(r.status, StatusCode::OK);
    alice.post_csrf(&format!("{FILES}/delete"), json!({"path": "a.txt"}));
    alice.post_csrf("/api/servers/survival/rename", json!({"name": "New"}));

    let body = alice.get(ACTIVITY).body;
    let e = &body["entries"].as_array().unwrap();
    // Newest first.
    assert_eq!(e[0]["action"], "server_renamed");
    assert_eq!(e[0]["type"], "settings");
    assert_eq!(e[0]["user"], "alice");
    let del = e.iter().find(|x| x["action"] == "file_delete").unwrap();
    assert_eq!(del["detail"], "a.txt", "the server id is not repeated");
    assert_eq!(del["type"], "files");
    let pos = |name: &str| e.iter().position(|x| x["action"] == name).unwrap();
    assert!(pos("file_delete") < pos("file_write"), "newest first");
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_and_paging() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut admin, mut alice) = world(tmp.path());
    for i in 0..4 {
        alice.put_raw_csrf(&format!("{FILES}/content?path=f{i}.txt"), b"x".to_vec());
    }
    admin.post_csrf("/api/servers/survival/rename", json!({"name": "By admin"}));

    let files = alice.get(&format!("{ACTIVITY}?type=files")).body;
    assert_eq!(files["entries"].as_array().unwrap().len(), 4);
    assert!(files["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["type"] == "files"));

    let by_boss = alice
        .get(&format!("{ACTIVITY}?user=boss&type=settings"))
        .body;
    assert_eq!(actions(&by_boss), ["server_renamed", "server_created"]);
    let nobody = alice.get(&format!("{ACTIVITY}?user=nobody-here")).body;
    assert!(nobody["entries"].as_array().unwrap().is_empty());

    assert_eq!(
        alice.get(&format!("{ACTIVITY}?type=bogus")).status,
        StatusCode::BAD_REQUEST
    );

    let p1 = alice.get(&format!("{ACTIVITY}?type=files&limit=3")).body;
    assert_eq!(p1["entries"].as_array().unwrap().len(), 3);
    let cur = p1["next_before"].as_i64().unwrap();
    let p2 = alice
        .get(&format!("{ACTIVITY}?type=files&limit=3&before={cur}"))
        .body;
    assert_eq!(p2["entries"].as_array().unwrap().len(), 1);
    assert!(p2["next_before"].is_null());

    let none = alice.get(&format!("{ACTIVITY}?since=99999999999")).body;
    assert!(none["entries"].as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subuser_sees_no_addresses_and_no_membership_detail() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, _admin, mut alice) = world(tmp.path());
    grant(&mut alice, "bob", &["activity.read"]);
    alice.put_raw_csrf(&format!("{FILES}/content?path=a.txt"), b"x".to_vec());
    let mut bob = login_user(&w, "bob");

    let mine = alice.get(ACTIVITY).body;
    let theirs = bob.get(ACTIVITY).body;
    let write = |b: &Value| {
        b["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["action"] == "file_write")
            .unwrap()
            .clone()
    };
    assert!(write(&mine)["ip"].is_string(), "the owner sees addresses");
    assert!(write(&theirs)["ip"].is_null());
    assert_eq!(write(&theirs)["detail"], "a.txt");

    let member = |b: &Value| {
        b["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["action"] == "member_set")
            .unwrap()
            .clone()
    };
    assert!(member(&mine)["detail"].as_str().unwrap().contains("bob"));
    assert!(member(&theirs)["detail"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn entries_cannot_be_written_through_the_api() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut admin, mut alice) = world(tmp.path());
    for site in [&mut alice, &mut admin] {
        let r = site.post_csrf(ACTIVITY, json!({"action": "forged"}));
        assert!(
            r.status == StatusCode::METHOD_NOT_ALLOWED || r.status == StatusCode::NOT_FOUND,
            "{:?}",
            r.status
        );
    }
    assert!(!actions(&alice.get(ACTIVITY).body).contains(&"forged".to_string()));
}
