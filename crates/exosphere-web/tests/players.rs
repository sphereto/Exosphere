// SPDX-License-Identifier: AGPL-3.0-only
//! The Players screen's routes. Unix only for now (see tests/files.rs).
#![cfg(unix)]

mod common;

use std::path::Path;
use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

const P: &str = "/api/servers/survival/players";
const UUID: &str = "069a79f4-44e9-4726-a5be-fca90e38aaf5";

fn world(tmp: &Path) -> (World, Site, Site) {
    let w = runtime_world(tmp, true, vec![PUBLIC_HOST.into()]);
    let admin = with_server(&w);
    let alice = login_user(&w, "alice");
    (w, admin, alice)
}

fn add(site: &mut Site, body: Value) -> Reply {
    site.post_csrf(&format!("{P}/add"), body)
}

fn list(site: &mut Site, which: &str) -> Vec<Value> {
    let r = site.get(P);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["lists"][which].as_array().unwrap().clone()
}

fn file(tmp: &Path, name: &str) -> String {
    std::fs::read_to_string(tmp.join("servers/survival").join(name)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn viewing_and_managing_are_separate_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, _admin, mut alice) = world(tmp.path());
    grant(&mut alice, "bob", &["players.read"]);
    let mut bob = login_user(&w, "bob");
    let mut carol = login_user(&w, "carol");
    assert_eq!(bob.get(P).status, StatusCode::OK);
    let r = add(
        &mut bob,
        json!({"list": "whitelist", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = bob.post_csrf(
        &format!("{P}/remove"),
        json!({"list": "whitelist", "name": "Steve"}),
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Managing without viewing works for changes but not for reading.
    grant(&mut alice, "bob", &["players.manage"]);
    assert_eq!(bob.get(P).status, StatusCode::FORBIDDEN);
    let r = add(
        &mut bob,
        json!({"list": "whitelist", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(carol.get(P).status, StatusCode::NOT_FOUND);
    assert_eq!(
        add(
            &mut carol,
            json!({"list": "whitelist", "name": "x", "id": UUID})
        )
        .status,
        StatusCode::NOT_FOUND
    );
    // No CSRF token: refused.
    let r = alice.post(
        &format!("{P}/add"),
        json!({"list": "whitelist", "name": "Alex", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn java_lists_add_list_and_remove() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, _admin, mut alice) = world(tmp.path());
    // The whitelist.
    let r = add(
        &mut alice,
        json!({"list": "whitelist", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(list(&mut alice, "whitelist")[0]["name"], "Steve");
    assert!(file(tmp.path(), "whitelist.json").contains(UUID));
    assert_eq!(
        add(
            &mut alice,
            json!({"list": "whitelist", "name": "steve", "id": UUID})
        )
        .status,
        StatusCode::CONFLICT
    );
    // An operator needs an explicit level.
    let r = add(
        &mut alice,
        json!({"list": "ops", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = add(
        &mut alice,
        json!({"list": "ops", "name": "Steve", "id": UUID, "level": 2}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(list(&mut alice, "ops")[0]["detail"]["level"], 2);
    let r = add(
        &mut alice,
        json!({"list": "ops", "name": "Alex", "id": UUID.replace('f', "e"), "level": 9}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // A ban records who and when, in Minecraft's format.
    let r = add(
        &mut alice,
        json!({"list": "banned_players", "name": "Griefer", "id": "11111111-2222-3333-4444-555555555555", "reason": "griefing"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let ban = &list(&mut alice, "banned_players")[0]["detail"];
    assert_eq!(ban["source"], "Exosphere (alice)");
    assert_eq!(ban["expires"], "forever");
    assert_eq!(ban["reason"], "griefing");
    assert!(ban["created"].as_str().unwrap().ends_with(" +0000"));
    // IP bans.
    let r = add(
        &mut alice,
        json!({"list": "banned_ips", "name": "203.0.113.7"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = add(
        &mut alice,
        json!({"list": "banned_ips", "name": "not-an-ip"}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Removing.
    let r = alice.post_csrf(
        &format!("{P}/remove"),
        json!({"list": "whitelist", "name": "STEVE"}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(list(&mut alice, "whitelist").is_empty());
    let r = alice.post_csrf(
        &format!("{P}/remove"),
        json!({"list": "whitelist", "name": "Steve"}),
    );
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_uuid_is_only_guessed_for_offline_servers() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, _admin, mut alice) = world(tmp.path());
    // Online mode is the default: a name alone is refused.
    let r = add(&mut alice, json!({"list": "whitelist", "name": "Steve"}));
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body["error"].as_str().unwrap().contains("online mode"));
    assert!(list(&mut alice, "whitelist").is_empty());
    // Offline mode: the UUID the server itself would assign.
    let props = tmp.path().join("servers/survival/server.properties");
    std::fs::write(props, "motd=x\nonline-mode=false\n").unwrap();
    let r = add(&mut alice, json!({"list": "whitelist", "name": "Steve"}));
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(
        list(&mut alice, "whitelist")[0]["id"],
        exosphere_players::offline_uuid("Steve")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_cannot_be_changed_while_the_server_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, _admin, mut alice) = world(tmp.path());
    add_jar(tmp.path(), "survival");
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = add(
        &mut alice,
        json!({"list": "whitelist", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body["error"]
        .as_str()
        .unwrap()
        .contains("stop the server"));
    assert_eq!(alice.get(P).body["running"], true);
    assert!(!tmp.path().join("servers/survival/whitelist.json").exists());
    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    for _ in 0..100 {
        if alice.get("/api/servers/survival/status").body["state"] == "stopped" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = add(
        &mut alice,
        json!({"list": "whitelist", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn bedrock_and_other_server_kinds() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut admin, mut alice) = world(tmp.path());
    for (id, kind) in [("bed", "bedrock"), ("bot", "custom")] {
        let r = admin.post_csrf(
            "/api/admin/servers",
            json!({"id": id, "name": id, "kind": kind, "memory_mib": 512, "cpu_cores": 1, "disk_gib": 2, "owner": "alice"}),
        );
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }
    let bp = "/api/servers/bed/players";
    let r = alice.post_csrf(
        &format!("{bp}/add"),
        json!({"list": "allowlist", "name": "Notch Fan"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    // permissions.json is keyed by XUID.
    let r = alice.post_csrf(
        &format!("{bp}/add"),
        json!({"list": "permissions", "name": "", "permission": "operator"}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = alice.post_csrf(
        &format!("{bp}/add"),
        json!({"list": "permissions", "id": "2535400000000001", "name": "", "permission": "operator"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let got = alice.get(bp).body;
    assert_eq!(got["kind"], "bedrock");
    assert_eq!(got["lists"]["allowlist"][0]["name"], "Notch Fan");
    assert_eq!(
        got["lists"]["permissions"][0]["detail"]["permission"],
        "operator"
    );
    // Java list names do not exist on Bedrock, and vice versa.
    let r = alice.post_csrf(
        &format!("{bp}/add"),
        json!({"list": "whitelist", "name": "x", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = add(&mut alice, json!({"list": "allowlist", "name": "x"}));
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // A bot has no player lists.
    assert_eq!(
        alice.get("/api/servers/bot/players").status,
        StatusCode::CONFLICT
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_file_is_reported_and_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, _admin, mut alice) = world(tmp.path());
    let path = tmp.path().join("servers/survival/whitelist.json");
    std::fs::write(&path, "{ this is not a list").unwrap();
    assert_eq!(alice.get(P).status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = add(
        &mut alice,
        json!({"list": "whitelist", "name": "Steve", "id": UUID}),
    );
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        "{ this is not a list"
    );
}
