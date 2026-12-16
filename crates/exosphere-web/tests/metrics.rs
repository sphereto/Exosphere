// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]
mod common;
use common::*;

use axum::http::StatusCode;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn a_running_server_is_sampled_and_only_readers_see_it() {
    let dir = tempfile::tempdir().unwrap();
    let w = runtime_world(dir.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    add_jar(dir.path(), "survival");
    let mut alice = login_user(&w, "alice");
    grant(&mut alice, "bob", &["metrics.read"]);
    grant(&mut alice, "carol", &["console.view"]);
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let path = "/api/servers/survival/metrics";
    let csv = "/api/servers/survival/metrics/export";
    let mut sampler = exosphere_web::Sampler::default();
    exosphere_web::metrics_tick(&w.shared, &mut sampler);
    assert_eq!(alice.get(path).body["samples"], json!([]));
    exosphere_web::metrics_tick(&w.shared, &mut sampler);

    let mut bob = login_user(&w, "bob");
    let r = bob.get(path);
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["current"]["memory"].as_u64().unwrap() > 0);
    assert_eq!(r.body["limits"]["memory_mib"], 4096);
    let out = String::from_utf8(bob.get(csv).raw).unwrap();
    assert!(out.starts_with("unix_time,cpu_percent,memory_bytes\n"));
    assert_eq!(out.lines().count(), 2);

    let mut carol = login_user(&w, "carol");
    for p in [path, csv] {
        assert_eq!(carol.get(p).status, StatusCode::FORBIDDEN);
        assert_eq!(w.public().get(p).status, StatusCode::UNAUTHORIZED);
    }

    // A sample goes stale, and a new server of the same name starts clean.
    w.advance(31);
    assert!(alice.get(path).body["current"].is_null());
    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert!(r.status.is_success(), "{:?}", r.body);
    assert!(new_server(&mut admin, "survival", Some("alice"))
        .status
        .is_success());
    assert_eq!(alice.get(path).body["samples"], json!([]));
}
