// SPDX-License-Identifier: AGPL-3.0-only
//! Schedules actually running: the test clock is moved by hand and
//! `schedule_tick` is called, so nothing here waits for real time. Unix only
//! (the stand-in `java` is a shell script).
#![cfg(unix)]

mod common;

use std::path::Path;
use std::time::Duration;

use common::*;
use exosphere_web::schedule_tick;
use serde_json::{json, Value};

const SCHEDULES: &str = "/api/servers/survival/schedules";
const BACKUPS: &str = "/api/servers/survival/backups";
const STATUS: &str = "/api/servers/survival/status";

fn world(tmp: &Path) -> (World, Site) {
    let w = runtime_world(tmp, true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    add_jar(tmp, "survival");
    let alice = login_user(&w, "alice");
    (w, alice)
}

/// Moves the clock on and runs one tick, then two more at the same moment so
/// a run that takes several steps gets to finish.
async fn tick(w: &World, secs: u64) {
    w.advance(secs);
    for _ in 0..3 {
        schedule_tick(&w.shared).await;
    }
}

fn add(site: &mut Site, tasks: Value, only_online: bool) -> i64 {
    let r = site.post_csrf(
        SCHEDULES,
        json!({
            "name": "Test",
            "cron": "* * * * *",
            "only_when_online": only_online,
            "tasks": tasks
        }),
    );
    assert_eq!(r.status, axum::http::StatusCode::CREATED, "{:?}", r.body);
    r.body["id"].as_i64().unwrap()
}

fn one(site: &mut Site) -> Value {
    site.get(SCHEDULES).body["schedules"][0].clone()
}

fn backups(site: &mut Site) -> Vec<Value> {
    site.get(BACKUPS).body["backups"]
        .as_array()
        .unwrap()
        .clone()
}

async fn state(site: &mut Site, want: &str) {
    for _ in 0..100 {
        if site.get(STATUS).body["state"] == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "the server never reached {want}: {:?}",
        site.get(STATUS).body
    );
}

fn power(site: &mut Site, action: &str) {
    let r = site.post_csrf("/api/servers/survival/power", json!({ "action": action }));
    assert!(r.status.is_success(), "{:?}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_task_runs_at_its_time_and_is_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    add(&mut alice, json!([{"type": "backup"}]), false);

    tick(&w, 0).await; // loads the schedule
    assert!(backups(&mut alice).is_empty(), "not before its time");
    tick(&w, 30).await;
    assert!(backups(&mut alice).is_empty());
    tick(&w, 31).await;

    let b = backups(&mut alice);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0]["name"], "Scheduled backup");
    let s = one(&mut alice);
    assert_eq!(s["last_status"], "ok");
    assert_eq!(s["last_error"], "");
    assert_eq!(s["last_run"].as_u64(), Some(w.now()));
    assert!(s["next_run"].as_u64().unwrap() > w.now());

    // The Activity screen shows it, with no person behind it.
    let log = alice
        .get("/api/servers/survival/activity?type=backups")
        .body;
    assert_eq!(log["entries"][0]["action"], "backup_created");
    assert!(log["entries"][0]["user"].is_null());

    // And it fires again a minute later, not before.
    tick(&w, 10).await;
    assert_eq!(backups(&mut alice).len(), 1);
    tick(&w, 60).await;
    assert_eq!(backups(&mut alice).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_schedule_that_needs_the_server_online_waits_for_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    add(&mut alice, json!([{"type": "backup"}]), true);
    tick(&w, 0).await;
    tick(&w, 61).await;
    assert!(backups(&mut alice).is_empty(), "the server is stopped");
    assert_eq!(one(&mut alice)["last_status"], "", "it did not even start");

    power(&mut alice, "start");
    state(&mut alice, "running").await;
    tick(&w, 60).await;
    assert_eq!(backups(&mut alice).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn power_tasks_start_and_stop_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    let id = add(
        &mut alice,
        json!([{"type": "power", "action": "start"}]),
        false,
    );
    tick(&w, 0).await;
    tick(&w, 61).await;
    state(&mut alice, "running").await;
    assert_eq!(one(&mut alice)["last_status"], "ok");

    // Starting a running server is fine, not a failure.
    tick(&w, 60).await;
    assert_eq!(one(&mut alice)["last_status"], "ok");

    let r = alice.post_csrf(
        &format!("{SCHEDULES}/{id}"),
        json!({"name": "Stop", "cron": "* * * * *", "tasks": [{"type": "power", "action": "stop"}]}),
    );
    assert!(r.status.is_success(), "{:?}", r.body);
    tick(&w, 0).await; // reload
    tick(&w, 61).await;
    state(&mut alice, "stopped").await;
    assert_eq!(one(&mut alice)["last_status"], "ok");

    // Stopping a stopped server is fine too.
    tick(&w, 60).await;
    assert_eq!(one(&mut alice)["last_status"], "ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_task_reaches_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    power(&mut alice, "start");
    state(&mut alice, "running").await;
    // The stand-in server exits when it is sent "stop".
    add(
        &mut alice,
        json!([{"type": "command", "text": "stop"}]),
        false,
    );
    tick(&w, 0).await;
    tick(&w, 61).await;
    state(&mut alice, "stopped").await;
    assert_eq!(one(&mut alice)["last_status"], "ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_task_is_recorded_without_the_command_text() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    add(
        &mut alice,
        json!([{"type": "command", "text": "rcon-password hunter2"}, {"type": "backup"}]),
        false,
    );
    tick(&w, 0).await;
    tick(&w, 61).await;
    let s = one(&mut alice);
    assert_eq!(s["last_status"], "failed");
    assert_eq!(s["last_error"], "task 1 failed: the server is not running");
    // The run record and the Activity log never hold the text.
    assert!(!s["last_error"].to_string().contains("hunter2"));
    let log = alice.get("/api/servers/survival/activity").body;
    assert!(!log.to_string().contains("hunter2"));
    assert!(backups(&mut alice).is_empty(), "a failed run stops there");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wait_delays_the_next_task() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    add(
        &mut alice,
        json!([{"type": "wait", "seconds": 30}, {"type": "backup"}]),
        false,
    );
    tick(&w, 0).await;
    tick(&w, 61).await;
    assert!(backups(&mut alice).is_empty());
    assert_eq!(one(&mut alice)["last_status"], "running");
    tick(&w, 20).await;
    assert!(backups(&mut alice).is_empty());
    tick(&w, 11).await;
    assert_eq!(backups(&mut alice).len(), 1);
    assert_eq!(one(&mut alice)["last_status"], "ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn paused_changed_and_deleted_schedules_follow_the_change() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    let id = add(&mut alice, json!([{"type": "backup"}]), false);
    tick(&w, 0).await;

    // Paused before its time: does not fire.
    let r = alice.post_csrf(
        &format!("{SCHEDULES}/{id}"),
        json!({"name": "Test", "cron": "* * * * *", "enabled": false,
               "tasks": [{"type": "backup"}]}),
    );
    assert!(r.status.is_success());
    tick(&w, 0).await;
    tick(&w, 61).await;
    assert!(backups(&mut alice).is_empty());

    // Turned back on: fires at its next time.
    alice.post_csrf(
        &format!("{SCHEDULES}/{id}"),
        json!({"name": "Test", "cron": "* * * * *", "tasks": [{"type": "backup"}]}),
    );
    tick(&w, 0).await;
    tick(&w, 61).await;
    assert_eq!(backups(&mut alice).len(), 1);

    // Deleted: never again.
    alice.post_csrf(&format!("{SCHEDULES}/{id}/delete"), json!({}));
    tick(&w, 0).await;
    tick(&w, 60).await;
    tick(&w, 60).await;
    assert_eq!(backups(&mut alice).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_schedule_runs_only_on_its_own_server() {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    assert!(new_server(&mut admin, "other", Some("alice"))
        .status
        .is_success());
    let mut alice = login_user(&w, "alice");
    add(&mut alice, json!([{"type": "backup"}]), false);
    tick(&w, 0).await;
    tick(&w, 61).await;
    assert_eq!(backups(&mut alice).len(), 1);
    let other = alice.get("/api/servers/other/backups").body;
    assert!(other["backups"].as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_task_respects_the_quota_and_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let mut rt = exosphere_web::RuntimeConfig::new(tmp.path().join("servers"));
    rt.java = Some(fake_java(tmp.path()));
    rt.backup_limits.max_count = 1;
    let w = World::new(exosphere_web::WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        budget: Some(BUDGET),
        runtime: Some(rt),
        ..Default::default()
    });
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    add(&mut alice, json!([{"type": "backup"}]), false);
    tick(&w, 0).await;
    tick(&w, 61).await;
    assert_eq!(backups(&mut alice).len(), 1);
    tick(&w, 60).await;
    assert_eq!(backups(&mut alice).len(), 1, "no second one fits");
    let s = one(&mut alice);
    assert_eq!(s["last_status"], "failed");
    assert!(s["last_error"]
        .as_str()
        .unwrap()
        .starts_with("task 1 failed:"));
}
