// SPDX-License-Identifier: AGPL-3.0-only
//! Power routes: who may start, stop, restart and kill, and what happens.
//! Uses a shell script standing in for Java, so these run on Unix only; the
//! Windows process side is covered by the PoC runbook.
#![cfg(unix)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use exosphere_agent::{AgentError, MemoryAgent};
use exosphere_web::WebConfig;
use serde_json::{json, Value};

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

fn power(site: &mut Site, action: &str) -> Reply {
    site.post_csrf("/api/servers/survival/power", json!({ "action": action }))
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_a_server_makes_its_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    assert!(tmp.path().join("servers/survival").is_dir());
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_starts_and_stops() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    add_jar(tmp.path(), "survival");
    let mut alice = login_user(&w, "alice");

    assert_eq!(
        alice.get("/api/servers/survival/status").body["state"],
        "stopped"
    );
    let r = power(&mut alice, "start");
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["state"], "running");
    assert_eq!(power(&mut alice, "start").status, StatusCode::CONFLICT);
    until(&mut alice, "/api/servers/survival/status", |b| {
        b["state"] == "running"
    })
    .await;

    let r = power(&mut alice, "stop");
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let b = until(&mut alice, "/api/servers/survival/status", |b| {
        b["state"] == "stopped"
    })
    .await;
    assert_eq!(b["code"], 0, "the script exits cleanly on 'stop'");
    // Nothing is running now, so stopping again is a conflict, not a success.
    assert_eq!(power(&mut alice, "stop").status, StatusCode::CONFLICT);
    assert_eq!(power(&mut alice, "kill").status, StatusCode::CONFLICT);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_power_action_needs_its_own_permission() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    add_jar(tmp.path(), "survival");
    let mut alice = login_user(&w, "alice");
    grant(&mut alice, "bob", &["console.view", "power.start"]);
    let mut bob = login_user(&w, "bob");
    let mut carol = login_user(&w, "carol");

    // No access at all: the server does not exist as far as carol can tell.
    assert_eq!(power(&mut carol, "start").status, StatusCode::NOT_FOUND);
    assert_eq!(
        carol.get("/api/servers/survival/status").status,
        StatusCode::NOT_FOUND
    );
    // bob may start but nothing else.
    assert_eq!(power(&mut bob, "start").status, StatusCode::OK);
    for a in ["stop", "restart", "kill"] {
        assert_eq!(power(&mut bob, a).status, StatusCode::FORBIDDEN, "{a}");
    }
    // Still running: refused actions did nothing.
    assert_eq!(
        bob.get("/api/servers/survival/status").body["state"],
        "running"
    );
    // Bad action, and a missing CSRF token.
    assert_eq!(power(&mut alice, "explode").status, StatusCode::BAD_REQUEST);
    let r = bob.post("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Revoked permission counts on the very next call.
    grant(&mut alice, "bob", &["console.view"]);
    assert_eq!(power(&mut bob, "start").status, StatusCode::FORBIDDEN);
    assert_eq!(power(&mut alice, "kill").status, StatusCode::ACCEPTED);
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_replaces_the_process() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    add_jar(tmp.path(), "survival");
    let mut alice = login_user(&w, "alice");
    let first = power(&mut alice, "start").body["pid"].as_u64().unwrap();
    assert_eq!(power(&mut alice, "restart").status, StatusCode::ACCEPTED);
    let b = until(&mut alice, "/api/servers/survival/status", |b| {
        b["state"] == "running" && b["pid"].as_u64() != Some(first)
    })
    .await;
    assert_ne!(b["pid"].as_u64().unwrap(), first);
    // Restarting a stopped server just starts it.
    assert_eq!(power(&mut alice, "kill").status, StatusCode::ACCEPTED);
    until(&mut alice, "/api/servers/survival/status", |b| {
        b["state"] == "stopped"
    })
    .await;
    assert_eq!(power(&mut alice, "restart").status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_cannot_start_says_why() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    let mut alice = login_user(&w, "alice");
    // The jar is not there yet.
    let r = power(&mut alice, "start");
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body["error"].as_str().unwrap().contains("server.jar"));
    // A custom server has no start command until the Startup screen exists.
    let r = admin.post_csrf(
        "/api/admin/servers",
        json!({"id": "bot", "name": "Bot", "kind": "custom", "memory_mib": 512, "cpu_cores": 1, "disk_gib": 2, "owner": "alice"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = alice.post_csrf("/api/servers/bot/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body["error"].as_str().unwrap().contains("start command"));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_runtime_nothing_starts_and_nothing_is_revealed_early() {
    let w = World::default();
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    let mut carol = login_user(&w, "carol");
    assert_eq!(
        power(&mut alice, "start").status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Permission is checked before the host's setup is mentioned.
    assert_eq!(power(&mut carol, "start").status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_folder_means_no_server() {
    let tmp = tempfile::tempdir().unwrap();
    let agent = Arc::new(MemoryAgent::new());
    let mut rt = exosphere_web::RuntimeConfig::new(tmp.path().join("servers"));
    rt.java = None;
    let w = World::with_agent(
        WebConfig {
            public_hosts: vec![PUBLIC_HOST.into()],
            secure_cookies: true,
            budget: Some(BUDGET),
            runtime: Some(rt),
            ..Default::default()
        },
        agent.clone(),
    );
    let (mut admin, ..) = bootstrap(&w);
    agent.fail_next(AgentError::Failed("disk full".into()));
    let r = new_server(&mut admin, "survival", None);
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{:?}", r.body);
    assert!(
        !r.body.to_string().contains("disk full"),
        "no internals leak"
    );
    // The id is free again, so the record was rolled back.
    let r = new_server(&mut admin, "survival", None);
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(agent.sent().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_server_stops_it() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    add_jar(tmp.path(), "survival");
    let mut alice = login_user(&w, "alice");
    let pid = power(&mut alice, "start").body["pid"].as_u64().unwrap();
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert_eq!(r.status, StatusCode::OK);
    let alive = || {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .unwrap()
            .status
            .success()
    };
    for _ in 0..50 {
        if !alive() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the process of a deleted server is still running");
}
