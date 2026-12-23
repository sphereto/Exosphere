// SPDX-License-Identifier: AGPL-3.0-only
mod common;

use axum::http::StatusCode;
use common::*;
use exosphere_web::WebConfig;
use serde_json::json;

const PANEL: &str = "/api/admin/panel";

#[tokio::test(flavor = "multi_thread")]
async fn settings_are_for_the_admin_and_2fa_for_all_takes_effect() {
    let w = World::new(WebConfig::default());
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut alice = login_user(&w, "alice");
    let change = json!({ "network_name": "1M1S Network", "require_2fa": true });

    let r = alice.post_csrf(PANEL, change.clone());
    assert_ne!(r.status, StatusCode::OK, "{:?}", r.body);
    let long = json!({ "network_name": "x".repeat(41), "require_2fa": false });
    assert_eq!(admin.post_csrf(PANEL, long).status, StatusCode::BAD_REQUEST);
    let r = admin.post_csrf(PANEL, change);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let r = admin.get(PANEL);
    assert_eq!(r.body["network_name"], "1M1S Network");
    assert_eq!(r.body["require_2fa"], true);
    let r = alice.post("/api/login", json!({ "username": "alice", "password": PW }));
    assert_eq!(r.body["status"], "must_enroll", "{:?}", r.body);
}
