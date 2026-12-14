// SPDX-License-Identifier: AGPL-3.0-only
//! The Backups screen's routes. Unix only: the world helper that runs servers
//! uses a shell script. (The backup logic itself is tested in its own crate.)
#![cfg(unix)]

mod common;

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use exosphere_web::{RuntimeConfig, WebConfig};
use serde_json::{json, Value};

const FILES: &str = "/api/servers/survival/files";
const BACKUPS: &str = "/api/servers/survival/backups";

async fn until(site: &mut Site, path: &str, want: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..100 {
        let r = site.get(path);
        if want(&r.body) {
            return r.body;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never reached the wanted state at {path}");
}

fn world_with(tmp: &Path, max_count: usize) -> World {
    let mut rt = RuntimeConfig::new(tmp.join("servers"));
    rt.java = Some(fake_java(tmp));
    rt.backup_limits.max_count = max_count;
    World::new(WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        budget: Some(BUDGET),
        runtime: Some(rt),
        ..Default::default()
    })
}

fn world(tmp: &Path) -> (World, Site) {
    let w = world_with(tmp, 10);
    with_server(&w);
    let alice = login_user(&w, "alice");
    (w, alice)
}

fn put(site: &mut Site, path: &str, data: &[u8]) {
    let r = site.put_raw_csrf(&format!("{FILES}/content?path={path}"), data.to_vec());
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

fn content(site: &mut Site, path: &str) -> Option<String> {
    let r = site.get(&format!("{FILES}/content?path={path}"));
    (r.status == StatusCode::OK).then(|| r.body["content"].as_str().unwrap().to_string())
}

fn make(site: &mut Site, name: Option<&str>) -> Value {
    let body = match name {
        Some(n) => json!({ "name": n }),
        None => json!({}),
    };
    let r = site.post_csrf(BACKUPS, body);
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    r.body
}

fn ids(site: &mut Site) -> Vec<String> {
    site.get(BACKUPS).body["backups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_restores_the_files_as_they_were() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"one");
    let b = make(&mut alice, Some("Before the update"));
    let id = b["id"].as_str().unwrap().to_string();
    assert_eq!(b["name"], "Before the update");
    assert_eq!(b["locked"], false);
    assert_eq!(b["sha256"].as_str().unwrap().len(), 64);

    put(&mut alice, "a.txt", b"two");
    put(&mut alice, "later.txt", b"new");
    let r = alice.post_csrf(&format!("{BACKUPS}/{id}/restore"), json!({}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["files"], 1);

    assert_eq!(content(&mut alice, "a.txt").as_deref(), Some("one"));
    assert_eq!(
        content(&mut alice, "later.txt"),
        None,
        "what came after is gone"
    );
    // The backup is still there to use again.
    assert_eq!(ids(&mut alice), [id]);
}

#[tokio::test(flavor = "multi_thread")]
async fn list_shows_names_quota_and_newest_first() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"x");
    let first = make(&mut alice, None);
    assert_eq!(first["name"], "Backup", "unnamed backups get a plain name");
    let second = make(&mut alice, Some("  Second  "));
    assert_eq!(second["name"], "Second", "names are trimmed");

    let l = alice.get(BACKUPS).body;
    let all = l["backups"].as_array().unwrap();
    assert_eq!(all.len(), 2);
    assert!(all[0]["created"].as_u64() >= all[1]["created"].as_u64());
    assert_eq!(l["limit"]["count"], 10);
    assert_eq!(
        l["used_bytes"].as_u64().unwrap(),
        all.iter().map(|b| b["size"].as_u64().unwrap()).sum::<u64>()
    );
    assert!(l["used_bytes"].as_u64().unwrap() > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_is_the_zip_with_its_checksum() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    alice.post_csrf(&format!("{FILES}/mkdir"), json!({"path": "world"}));
    put(&mut alice, "world/level.dat", b"level data");
    let b = make(&mut alice, None);
    let id = b["id"].as_str().unwrap();

    let r = alice.get(&format!("{BACKUPS}/{id}/download"));
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["x-content-sha256"], b["sha256"].as_str().unwrap());
    assert_eq!(r.headers["content-type"], "application/zip");
    assert!(r.headers["content-disposition"]
        .to_str()
        .unwrap()
        .starts_with("attachment;"));
    assert_eq!(r.raw.len() as u64, b["size"].as_u64().unwrap());
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(r.raw)).unwrap();
    let mut text = String::new();
    z.by_name("world/level.dat")
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "level data");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_action_needs_its_own_permission() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"x");
    let id = make(&mut alice, None)["id"].as_str().unwrap().to_string();
    let one = |s: &str| format!("{BACKUPS}/{id}/{s}");

    grant(&mut alice, "bob", &["backups.read"]);
    let mut bob = login_user(&w, "bob");
    assert_eq!(bob.get(BACKUPS).status, StatusCode::OK);
    assert_eq!(bob.get(&one("download")).status, StatusCode::OK);
    assert_eq!(
        bob.post_csrf(BACKUPS, json!({})).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        bob.post_csrf(&one("restore"), json!({})).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        bob.post_csrf(&one("lock"), json!({"locked": true})).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        bob.post_csrf(&one("delete"), json!({})).status,
        StatusCode::FORBIDDEN
    );

    // Create is not restore, and restore is not delete.
    grant(&mut alice, "bob", &["backups.create"]);
    assert_eq!(bob.get(BACKUPS).status, StatusCode::FORBIDDEN);
    assert_eq!(
        bob.post_csrf(BACKUPS, json!({})).status,
        StatusCode::CREATED
    );
    assert_eq!(
        bob.post_csrf(&one("restore"), json!({})).status,
        StatusCode::FORBIDDEN
    );
    grant(&mut alice, "bob", &["backups.restore"]);
    assert_eq!(
        bob.post_csrf(&one("restore"), json!({})).status,
        StatusCode::OK
    );
    assert_eq!(
        bob.post_csrf(&one("delete"), json!({})).status,
        StatusCode::FORBIDDEN
    );
    grant(&mut alice, "bob", &["backups.delete"]);
    assert_eq!(
        bob.post_csrf(&one("lock"), json!({"locked": true})).status,
        StatusCode::OK
    );

    // Someone with no access at all learns nothing, not even that it exists.
    let mut carol = login_user(&w, "carol");
    assert_eq!(carol.get(BACKUPS).status, StatusCode::NOT_FOUND);
    assert_eq!(carol.get(&one("download")).status, StatusCode::NOT_FOUND);
    assert_eq!(
        carol.post_csrf(BACKUPS, json!({})).status,
        StatusCode::NOT_FOUND
    );
    // Signed out, or without the CSRF token, nothing works.
    let mut anon = w.public();
    assert_eq!(anon.get(BACKUPS).status, StatusCode::UNAUTHORIZED);
    let r = alice.post(&one("delete"), json!({}));
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "no CSRF token: {:?}",
        r.body
    );
    assert!(ids(&mut alice).contains(&id));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_backup_cannot_be_deleted_until_unlocked() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"x");
    let id = make(&mut alice, Some("keep me"))["id"]
        .as_str()
        .unwrap()
        .to_string();
    let url = |s: &str| format!("{BACKUPS}/{id}/{s}");

    let r = alice.post_csrf(&url("lock"), json!({"locked": true}));
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(alice.get(BACKUPS).body["backups"][0]["locked"], true);
    assert_eq!(
        alice.post_csrf(&url("delete"), json!({})).status,
        StatusCode::CONFLICT
    );
    assert_eq!(ids(&mut alice).as_slice(), std::slice::from_ref(&id));

    alice.post_csrf(&url("lock"), json!({"locked": false}));
    assert_eq!(
        alice.post_csrf(&url("delete"), json!({})).status,
        StatusCode::OK
    );
    assert!(ids(&mut alice).is_empty());
    assert_eq!(
        alice.post_csrf(&url("delete"), json!({})).status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_count_quota_is_enforced_and_deleting_makes_room() {
    let tmp = tempfile::tempdir().unwrap();
    let w = world_with(tmp.path(), 2);
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    put(&mut alice, "a.txt", b"x");
    let first = make(&mut alice, None)["id"].as_str().unwrap().to_string();
    make(&mut alice, None);
    let r = alice.post_csrf(BACKUPS, json!({}));
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert_eq!(ids(&mut alice).len(), 2, "nothing half-made is left");
    alice.post_csrf(&format!("{BACKUPS}/{first}/delete"), json!({}));
    assert_eq!(
        alice.post_csrf(BACKUPS, json!({})).status,
        StatusCode::CREATED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_needs_a_stopped_server_and_a_running_one_is_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    add_jar(tmp.path(), "survival");
    put(&mut alice, "a.txt", b"one");
    let id = make(&mut alice, None)["id"].as_str().unwrap().to_string();
    put(&mut alice, "a.txt", b"two");

    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = alice.post_csrf(&format!("{BACKUPS}/{id}/restore"), json!({}));
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert_eq!(content(&mut alice, "a.txt").as_deref(), Some("two"));
    // Making a backup of a running server is allowed.
    assert_eq!(
        alice.post_csrf(BACKUPS, json!({})).status,
        StatusCode::CREATED
    );

    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    until(&mut alice, "/api/servers/survival/status", |b| {
        b["state"] == "stopped"
    })
    .await;
    let r = alice.post_csrf(&format!("{BACKUPS}/{id}/restore"), json!({}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(content(&mut alice, "a.txt").as_deref(), Some("one"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_backup_is_refused_and_the_server_is_not_touched() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"one");
    let id = make(&mut alice, None)["id"].as_str().unwrap().to_string();
    put(&mut alice, "a.txt", b"two");

    // Change the stored zip behind the panel's back.
    let dir = tmp.path().join("backups").join("survival");
    let zip = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "zip"))
        .unwrap();
    let mut bytes = std::fs::read(&zip).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&zip, bytes).unwrap();

    let r = alice.post_csrf(&format!("{BACKUPS}/{id}/restore"), json!({}));
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("checksum"));
    assert_eq!(content(&mut alice, "a.txt").as_deref(), Some("two"));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_servers_backups_are_not_reachable_through_another() {
    let tmp = tempfile::tempdir().unwrap();
    let w = world_with(tmp.path(), 10);
    let mut admin = with_server(&w);
    assert!(new_server(&mut admin, "other", Some("alice"))
        .status
        .is_success());
    let mut alice = login_user(&w, "alice");
    put(&mut alice, "a.txt", b"x");
    let id = make(&mut alice, None)["id"].as_str().unwrap().to_string();

    let other = "/api/servers/other/backups";
    assert!(alice.get(other).body["backups"]
        .as_array()
        .unwrap()
        .is_empty());
    for (m, tail) in [("get", "download"), ("post", "restore"), ("post", "delete")] {
        let url = format!("{other}/{id}/{tail}");
        let r = if m == "get" {
            alice.get(&url)
        } else {
            alice.post_csrf(&url, json!({}))
        };
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{tail}");
    }
    assert_eq!(ids(&mut alice), [id], "the real one is untouched");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_names_and_bad_ids_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"x");
    for name in ["two\nlines", &"x".repeat(65), "tab\there"] {
        let r = alice.post_csrf(BACKUPS, json!({ "name": name }));
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{name:?}");
    }
    assert!(ids(&mut alice).is_empty());
    for bad in ["..", "..%2f..%2fpanel", "B1", "con", "x%00y", "-rf"] {
        let r = alice.get(&format!("{BACKUPS}/{bad}/download"));
        assert!(
            r.status == StatusCode::NOT_FOUND || r.status == StatusCode::BAD_REQUEST,
            "{bad}: {:?}",
            r.status
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_people_do_shows_on_the_activity_screen() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    put(&mut alice, "a.txt", b"x");
    let id = make(&mut alice, None)["id"].as_str().unwrap().to_string();
    alice.post_csrf(&format!("{BACKUPS}/{id}/lock"), json!({"locked": true}));
    alice.post_csrf(&format!("{BACKUPS}/{id}/lock"), json!({"locked": false}));
    alice.post_csrf(&format!("{BACKUPS}/{id}/restore"), json!({}));
    alice.post_csrf(&format!("{BACKUPS}/{id}/delete"), json!({}));

    let log = alice
        .get("/api/servers/survival/activity?type=backups")
        .body;
    let mut got: Vec<&str> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    got.reverse();
    assert_eq!(
        got,
        [
            "backup_created",
            "backup_locked",
            "backup_unlocked",
            "backup_restored",
            "backup_deleted"
        ]
    );
    assert_eq!(log["entries"][0]["detail"], id);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_storage_configured_the_routes_say_so() {
    let w = World::new(WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        budget: Some(BUDGET),
        ..Default::default()
    });
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    assert_eq!(alice.get(BACKUPS).status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        alice.post_csrf(BACKUPS, json!({})).status,
        StatusCode::SERVICE_UNAVAILABLE
    );
}
