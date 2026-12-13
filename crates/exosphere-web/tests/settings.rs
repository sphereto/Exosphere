// SPDX-License-Identifier: AGPL-3.0-only
//! Settings routes: save name and description, and reinstall.
//! The tests that run a process use a shell script standing in for Java, so
//! those run on Unix only.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use exosphere_agent::{AgentError, MemoryAgent};
use exosphere_core::agent::AgentCommand;
use exosphere_web::{RuntimeConfig, WebConfig};
use serde_json::json;
#[cfg(unix)]
use serde_json::Value;

const RENAME: &str = "/api/servers/survival/rename";
const REINSTALL: &str = "/api/servers/survival/reinstall";

fn memory_world(dir: &Path) -> (World, Arc<MemoryAgent>) {
    let agent = Arc::new(MemoryAgent::new());
    let w = World::with_agent_and_file_db(
        dir,
        WebConfig {
            public_hosts: vec![PUBLIC_HOST.into()],
            secure_cookies: true,
            budget: Some(BUDGET),
            runtime: Some(RuntimeConfig::new(dir.join("servers"))),
            ..Default::default()
        },
        agent.clone(),
    );
    (w, agent)
}

async fn until_audited(dir: &Path, action: &str) {
    for _ in 0..100 {
        if audit_actions(dir).iter().any(|a| a == action) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "{action} never reached the audit log: {:?}",
        audit_actions(dir)
    );
}

fn count(dir: &Path, action: &str) -> usize {
    audit_actions(dir).iter().filter(|a| *a == action).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn save_changes_updates_name_and_description() {
    let w = World::default();
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    assert_eq!(alice.get("/api/servers/survival").body["description"], "");

    let r = alice.post_csrf(
        RENAME,
        json!({"name": "Renamed", "description": "  Our survival world "}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let s = alice.get("/api/servers/survival").body;
    assert_eq!(
        (&s["name"], &s["description"]),
        (&json!("Renamed"), &json!("Our survival world"))
    );
    // The list the Servers screen shows carries it too.
    let list = alice.get("/api/servers").body;
    assert_eq!(list["servers"][0]["description"], "Our survival world");

    // No description in the request: it stays. An empty one clears it.
    assert_eq!(
        alice.post_csrf(RENAME, json!({"name": "Again"})).status,
        StatusCode::OK
    );
    assert_eq!(
        alice.get("/api/servers/survival").body["description"],
        "Our survival world"
    );
    alice.post_csrf(RENAME, json!({"name": "Again", "description": ""}));
    assert_eq!(alice.get("/api/servers/survival").body["description"], "");

    // A bad description refuses the whole save, name included.
    for bad in ["x".repeat(201), "two\nlines".to_string()] {
        let r = alice.post_csrf(RENAME, json!({"name": "Nope", "description": bad}));
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    assert_eq!(alice.get("/api/servers/survival").body["name"], "Again");
}

#[tokio::test(flavor = "multi_thread")]
async fn saving_needs_the_rename_permission() {
    let w = World::default();
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    grant(&mut alice, "bob", &["console.view", "settings.reinstall"]);
    let mut bob = login_user(&w, "bob");
    let mut carol = login_user(&w, "carol");

    let body = json!({"name": "Mine now", "description": "hijacked"});
    assert_eq!(
        bob.post_csrf(RENAME, body.clone()).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        carol.post_csrf(RENAME, body.clone()).status,
        StatusCode::NOT_FOUND
    );
    // No CSRF token: refused before anything is looked at.
    assert_eq!(
        alice.post(RENAME, body.clone()).status,
        StatusCode::FORBIDDEN
    );
    let s = alice.get("/api/servers/survival").body;
    assert_eq!(
        (&s["name"], &s["description"]),
        (&json!("Server survival"), &json!(""))
    );

    grant(&mut alice, "bob", &["console.view", "settings.rename"]);
    assert_eq!(bob.post_csrf(RENAME, body).status, StatusCode::OK);
    assert_eq!(
        alice.get("/api/servers/survival").body["description"],
        "hijacked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reinstall_needs_its_own_permission() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = memory_world(tmp.path());
    with_server(&w);
    let sent = || agent.sent().len();
    assert_eq!(sent(), 1, "creating the server prepared its folder");
    let mut alice = login_user(&w, "alice");
    grant(
        &mut alice,
        "bob",
        &[
            "console.view",
            "power.stop",
            "power.kill",
            "settings.rename",
        ],
    );
    let mut bob = login_user(&w, "bob");
    let mut carol = login_user(&w, "carol");

    // Stop and rename are not reinstall; strangers see nothing at all.
    assert_eq!(
        bob.post_csrf(REINSTALL, json!({})).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        carol.post_csrf(REINSTALL, json!({})).status,
        StatusCode::NOT_FOUND
    );
    // No CSRF token, even for the owner.
    assert_eq!(
        alice.post(REINSTALL, json!({})).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(sent(), 1, "refused requests did nothing");
    assert_eq!(
        count(tmp.path(), "server_reinstall"),
        0,
        "and left no audit entry"
    );

    grant(&mut alice, "bob", &["console.view", "settings.reinstall"]);
    let r = bob.post_csrf(REINSTALL, json!({}));
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    assert_eq!(r.body["status"], "reinstalling");
    until_audited(tmp.path(), "server_reinstall_done").await;
    assert_eq!(count(tmp.path(), "server_reinstall"), 1);
    let cmds = agent.sent();
    assert_eq!(cmds.len(), 2);
    assert!(matches!(
        &cmds[1],
        AgentCommand::PrepareFolder { server_id } if server_id.as_str() == "survival"
    ));
    // Revoked permission counts on the very next call.
    grant(&mut alice, "bob", &["console.view"]);
    assert_eq!(
        bob.post_csrf(REINSTALL, json!({})).status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reinstall_is_audited_leaks_nothing_and_can_be_retried() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = memory_world(tmp.path());
    with_server(&w);
    let mut alice = login_user(&w, "alice");

    agent.fail_next(AgentError::Failed("disk full at C:\\secret".into()));
    let r = alice.post_csrf(REINSTALL, json!({}));
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert!(!r.body.to_string().contains("disk full"));
    until_audited(tmp.path(), "server_reinstall_failed").await;
    assert_eq!(count(tmp.path(), "server_reinstall_done"), 0);

    // The "being reinstalled" mark is gone, so it can be tried again.
    let r = alice.post_csrf(REINSTALL, json!({}));
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    until_audited(tmp.path(), "server_reinstall_done").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_agent_nothing_happens_and_nothing_is_revealed_early() {
    let w = World::default();
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    let mut carol = login_user(&w, "carol");
    assert_eq!(
        alice.post_csrf(REINSTALL, json!({})).status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Permission is checked before the host's setup is mentioned.
    assert_eq!(
        carol.post_csrf(REINSTALL, json!({})).status,
        StatusCode::NOT_FOUND
    );
}

#[cfg(unix)]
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

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn reinstall_stops_a_running_server_and_keeps_every_file() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    add_jar(tmp.path(), "survival");
    let folder = tmp.path().join("servers/survival");
    std::fs::create_dir(folder.join("world")).unwrap();
    std::fs::write(folder.join("world/level.dat"), b"precious").unwrap();
    std::fs::write(folder.join("server.properties"), b"motd=hi\n").unwrap();
    let mut alice = login_user(&w, "alice");

    let power =
        |s: &mut Site, a: &str| s.post_csrf("/api/servers/survival/power", json!({"action": a}));
    assert_eq!(power(&mut alice, "start").status, StatusCode::OK);
    let r = alice.post_csrf(REINSTALL, json!({}));
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    let b = until(&mut alice, "/api/servers/survival/status", |b| {
        b["state"] == "stopped"
    })
    .await;
    assert_eq!(b["code"], 0, "stopped politely, not killed");

    assert_eq!(
        std::fs::read(folder.join("world/level.dat")).unwrap(),
        b"precious"
    );
    assert_eq!(
        std::fs::read(folder.join("server.properties")).unwrap(),
        b"motd=hi\n"
    );
    assert!(folder.join("server.jar").is_file());
    // Once it is done the server can start again.
    for _ in 0..100 {
        let r = power(&mut alice, "start");
        if r.status == StatusCode::OK {
            return;
        }
        assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the server never became startable again");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn reinstall_brings_back_a_missing_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    let folder = tmp.path().join("servers/survival");
    std::fs::remove_dir_all(&folder).unwrap();
    let mut alice = login_user(&w, "alice");
    assert_eq!(
        alice.post_csrf(REINSTALL, json!({})).status,
        StatusCode::ACCEPTED
    );
    for _ in 0..100 {
        if folder.is_dir() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the folder did not come back");
}
