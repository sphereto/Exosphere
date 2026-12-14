// SPDX-License-Identifier: AGPL-3.0-only
//! The Schedules routes: who may read and change schedules, what is refused,
//! and what shows in the Activity log. (They run nothing here; see
//! `schedule_runner.rs`.)

mod common;

use axum::http::StatusCode;
use common::*;
use exosphere_web::WebConfig;
use serde_json::{json, Value};

const SCHEDULES: &str = "/api/servers/survival/schedules";

fn world(offset: i32) -> (World, Site) {
    let w = World::new(WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        budget: Some(BUDGET),
        schedule_utc_offset_minutes: offset,
        ..Default::default()
    });
    with_server(&w);
    let alice = login_user(&w, "alice");
    (w, alice)
}

/// A schedule whose only task is a wait, so no task permission is involved.
fn plain(name: &str) -> Value {
    json!({"name": name, "cron": "0 4 * * *", "tasks": [{"type": "wait", "seconds": 5}]})
}

fn body(name: &str) -> Value {
    json!({
        "name": name,
        "cron": "0 4 * * *",
        "tasks": [{"type": "command", "text": "say hello"}, {"type": "wait", "seconds": 5}]
    })
}

fn create(site: &mut Site, b: Value) -> Value {
    let r = site.post_csrf(SCHEDULES, b);
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    r.body
}

#[tokio::test(flavor = "multi_thread")]
async fn create_then_list_with_the_next_run_in_the_hosts_time_zone() {
    let (_w, mut alice) = world(480); // UTC+8
    let made = create(&mut alice, body("Nightly"));
    assert_eq!(made["name"], "Nightly");
    assert_eq!(made["status"], "active");
    assert_eq!(made["enabled"], true);
    assert_eq!(made["only_when_online"], false);
    assert_eq!(made["last_status"], "");
    assert!(made["last_run"].is_null());
    assert_eq!(
        made["tasks"][0],
        json!({"type": "command", "text": "say hello"})
    );

    // 04:00 at UTC+8 is 20:00 UTC the evening before.
    let local = T0 + 8 * 3600;
    let day = local / 86400 + u64::from(local % 86400 >= 4 * 3600);
    let want = day * 86400 + 4 * 3600 - 8 * 3600;
    assert_eq!(made["next_run"].as_u64(), Some(want));

    let l = alice.get(SCHEDULES).body;
    assert_eq!(l["schedules"].as_array().unwrap().len(), 1);
    assert_eq!(l["schedules"][0]["id"], made["id"]);
    assert_eq!(l["limit"], 20);
    assert_eq!(l["utc_offset_minutes"], 480);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paused_schedule_has_no_next_run() {
    let (_w, mut alice) = world(0);
    let mut b = body("Paused");
    b["enabled"] = json!(false);
    let made = create(&mut alice, b);
    assert_eq!(made["status"], "paused");
    assert!(made["next_run"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn who_may_read_and_who_may_change() {
    let (w, mut alice) = world(0);
    let made = create(&mut alice, body("Nightly"));
    let id = made["id"].as_i64().unwrap();
    // No access at all: not found. Signed out: refused. No token: refused.
    let mut carol = login_user(&w, "carol");
    assert_eq!(carol.get(SCHEDULES).status, StatusCode::NOT_FOUND);
    assert_eq!(
        carol.post_csrf(SCHEDULES, plain("x")).status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(w.public().get(SCHEDULES).status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        alice.post(SCHEDULES, plain("x")).status,
        StatusCode::FORBIDDEN,
        "needs the CSRF token"
    );

    // Read is not manage.
    grant(&mut alice, "carol", &["schedules.read"]);
    assert_eq!(carol.get(SCHEDULES).status, StatusCode::OK);
    assert_eq!(
        carol.post_csrf(SCHEDULES, plain("x")).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        carol
            .post_csrf(&format!("{SCHEDULES}/{id}"), plain("x"))
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        carol
            .post_csrf(&format!("{SCHEDULES}/{id}/delete"), json!({}))
            .status,
        StatusCode::FORBIDDEN
    );

    // Manage is not read.
    let mut bob = login_user(&w, "bob");
    grant(&mut alice, "bob", &["schedules.manage"]);
    assert_eq!(bob.get(SCHEDULES).status, StatusCode::FORBIDDEN);
    assert_eq!(
        alice.get(SCHEDULES).body["schedules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_task_needs_the_permission_doing_it_by_hand_would() {
    let (w, mut alice) = world(0);
    grant(
        &mut alice,
        "bob",
        &["schedules.manage", "schedules.read", "console.send"],
    );
    let mut bob = login_user(&w, "bob");
    let with = |t: Value| json!({"name": "x", "cron": "0 4 * * *", "tasks": [t]});
    for t in [
        json!({"type": "power", "action": "restart"}),
        json!({"type": "power", "action": "kill"}),
        json!({"type": "backup"}),
    ] {
        let r = bob.post_csrf(SCHEDULES, with(t.clone()));
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{t}");
    }
    assert_eq!(
        bob.post_csrf(
            SCHEDULES,
            with(json!({"type": "command", "text": "save-all"}))
        )
        .status,
        StatusCode::CREATED
    );
    assert_eq!(
        bob.get(SCHEDULES).body["schedules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_requests_are_refused_and_never_echo_a_command() {
    let (_w, mut alice) = world(0);
    let secret = "rcon-password hunter2";
    let cases = [
        json!({"name": "", "cron": "0 4 * * *", "tasks": [{"type":"backup"}]}),
        json!({"name": "x", "cron": "nonsense", "tasks": [{"type":"backup"}]}),
        json!({"name": "x", "cron": "0 4 * * *", "tasks": []}),
        json!({"name": "x", "cron": "0 4 * * *", "tasks": [{"type":"command","text":format!("{secret}\nmore")}]}),
        json!({"name": "x", "cron": "0 4 * * *", "tasks": [{"type":"wait","seconds":0}]}),
        json!({"name": "x", "cron": "0 4 * * *", "tasks": [{"type":"mystery"}]}),
        json!({"name": "x", "cron": "0 4 * * *", "tasks": [{"type":"backup"}], "extra": 1}),
        json!({"cron": "0 4 * * *", "tasks": [{"type":"backup"}]}),
    ];
    for c in cases {
        let r = alice.post_csrf(SCHEDULES, c.clone());
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{c}");
        assert!(!r.body.to_string().contains("hunter2"), "{:?}", r.body);
    }
    assert!(alice.get(SCHEDULES).body["schedules"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn update_replaces_and_delete_removes() {
    let (_w, mut alice) = world(0);
    let id = create(&mut alice, body("Nightly"))["id"].as_i64().unwrap();
    let mut b = body("Renamed");
    b["enabled"] = json!(false);
    b["only_when_online"] = json!(true);
    b["tasks"] = json!([{"type": "backup"}]);
    let r = alice.post_csrf(&format!("{SCHEDULES}/{id}"), b);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["name"], "Renamed");
    assert_eq!(r.body["status"], "paused");
    assert_eq!(r.body["only_when_online"], true);
    assert_eq!(r.body["tasks"], json!([{"type": "backup"}]));
    assert_eq!(
        alice.get(SCHEDULES).body["schedules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let r = alice.post_csrf(&format!("{SCHEDULES}/{id}/delete"), json!({}));
    assert_eq!(r.status, StatusCode::OK);
    assert!(alice.get(SCHEDULES).body["schedules"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        alice
            .post_csrf(&format!("{SCHEDULES}/{id}/delete"), json!({}))
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        alice
            .post_csrf(&format!("{SCHEDULES}/{id}"), body("x"))
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_schedule_cannot_be_reached_through_another_server() {
    let w = World::new(WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        budget: Some(BUDGET),
        ..Default::default()
    });
    let mut admin = with_server(&w);
    assert!(new_server(&mut admin, "other", Some("alice"))
        .status
        .is_success());
    let mut alice = login_user(&w, "alice");
    let id = create(&mut alice, body("Mine"))["id"].as_i64().unwrap();

    let other = "/api/servers/other/schedules";
    assert!(alice.get(other).body["schedules"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        alice.post_csrf(&format!("{other}/{id}"), body("x")).status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        alice
            .post_csrf(&format!("{other}/{id}/delete"), json!({}))
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(alice.get(SCHEDULES).body["schedules"][0]["name"], "Mine");
}

#[tokio::test(flavor = "multi_thread")]
async fn at_most_twenty_per_server() {
    let (_w, mut alice) = world(0);
    for i in 0..20 {
        create(&mut alice, body(&format!("s{i}")));
    }
    let r = alice.post_csrf(SCHEDULES, body("one too many"));
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_are_in_the_activity_log_without_the_commands() {
    let (_w, mut alice) = world(0);
    let id = create(&mut alice, body("Nightly"))["id"].as_i64().unwrap();
    alice.post_csrf(&format!("{SCHEDULES}/{id}"), body("Nightly 2"));
    alice.post_csrf(&format!("{SCHEDULES}/{id}/delete"), json!({}));
    let log = alice
        .get("/api/servers/survival/activity?type=schedules")
        .body;
    let e = log["entries"].as_array().unwrap();
    let got: Vec<(&str, &str)> = e
        .iter()
        .rev()
        .map(|x| (x["action"].as_str().unwrap(), x["detail"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        [
            ("schedule_created", "Nightly"),
            ("schedule_updated", "Nightly 2"),
            ("schedule_deleted", "Nightly 2"),
        ]
    );
    assert!(!log.to_string().contains("say hello"));
}
