// SPDX-License-Identifier: AGPL-3.0-only
//! Sign-in, administration, servers and sub-users through the real routers.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use exosphere_web::{public_router, WebConfig};
use serde_json::{json, Value};

#[tokio::test(flavor = "multi_thread")]
async fn admin_routes_do_not_exist_on_the_public_door() {
    let w = World::default();
    let mut p = w.public();
    assert_eq!(p.get("/api/admin/users").status, StatusCode::NOT_FOUND);
    assert_eq!(
        p.post("/api/setup", json!({"username": "evil", "password": PW}))
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        p.post("/api/admin/users/1/reset-password", json!({"password": PW}))
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn first_run_setup_enrolment_and_user_management_on_the_admin_door() {
    let w = World::default();
    let (mut admin, _, codes) = bootstrap(&w);
    assert_eq!(codes.len(), 10);

    let me = admin.get("/api/me");
    assert_eq!(me.body["is_admin"], true);
    assert_eq!(me.body["totp_enabled"], true);
    assert_eq!(me.body["csrf"], admin.csrf.as_str());

    // Setup cannot be run a second time to add another administrator.
    let again = admin.post("/api/setup", json!({"username": "second", "password": PW}));
    assert_eq!(again.status, StatusCode::CONFLICT);

    make_user(&mut admin, "alice");
    let list = admin.get("/api/admin/users");
    let names: Vec<_> = list.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["username"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["alice", "boss"]);
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/users",
                json!({"username": "alice", "password": PW})
            )
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/users",
                json!({"username": "bob", "password": "short"})
            )
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn state_changing_admin_calls_need_the_csrf_token() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    let body = json!({"username": "alice", "password": PW});
    assert_eq!(
        admin.post("/api/admin/users", body.clone()).status,
        StatusCode::FORBIDDEN
    );
    let r = admin.request(
        Method::POST,
        "/api/admin/users",
        Some(body.clone()),
        &[("x-csrf-token", "wrong")],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        admin.post_csrf("/api/admin/users", body).status,
        StatusCode::CREATED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn administrators_cannot_sign_in_through_the_public_door() {
    let w = World::default();
    bootstrap(&w);
    let mut p = w.public();
    let right = p.post("/api/login", json!({"username": "boss", "password": PW}));
    let wrong = p.post(
        "/api/login",
        json!({"username": "boss", "password": "not the password!"}),
    );
    assert_eq!(right.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        right.body, wrong.body,
        "no hint that the password was right"
    );
    assert!(p.jar.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_signs_in_publicly_with_hardened_cookies_and_headers() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");

    let mut p = w.public();
    let r = p.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["status"], "signed_in");
    p.csrf = r.body["csrf"].as_str().unwrap().into();

    let cookie = r.headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(cookie.starts_with("__Host-exo_session="), "{cookie}");
    for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(flag), "{flag} missing from {cookie}");
    }
    assert!(!cookie.contains("Domain"));
    let h = &r.headers;
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert!(h["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));
    assert!(h.contains_key("strict-transport-security"));

    let me = p.get("/api/me");
    assert_eq!(me.body["username"], "alice");
    assert_eq!(me.body["is_admin"], false);
    // A user cannot use the admin API even if it existed here, and the
    // public door has no such routes anyway.
    assert_eq!(p.get("/api/admin/users").status, StatusCode::NOT_FOUND);

    // Logout needs the CSRF token and kills the session server-side.
    assert_eq!(
        p.post("/api/logout", json!({})).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(p.post_csrf("/api/logout", json!({})).status, StatusCode::OK);
    assert!(!p.has_cookie("session"));
    assert_eq!(p.get("/api/me").status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stolen_cookie_stops_working_after_logout() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut p = w.public();
    let r = p.post("/api/login", json!({"username": "alice", "password": PW}));
    p.csrf = r.body["csrf"].as_str().unwrap().into();
    let stolen = p.jar.clone();
    p.post_csrf("/api/logout", json!({}));
    let mut thief = w.public();
    thief.jar = stolen;
    assert_eq!(thief.get("/api/me").status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn cross_site_and_malformed_requests_are_refused() {
    let w = World::default();
    let mut p = w.public();
    let login = json!({"username": "nobody", "password": "whatever it is"});

    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("origin", "https://evil.example")],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("origin", "null")],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("origin", "https://panel.example.com.evil.example")],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("sec-fetch-site", "cross-site")],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A form post (no JSON content type) is refused even from the right origin.
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // A request that claims to be a browser but has no Origin is refused...
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("origin", ""), ("sec-fetch-site", "same-origin")],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // ...but a plain script (no browser headers at all) is allowed through to the login check.
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login.clone()),
        &[("origin", "")],
    );
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Same-origin browser request reaches the handler.
    let r = p.request(
        Method::POST,
        "/api/login",
        Some(login),
        &[("sec-fetch-site", "same-origin")],
    );
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Broken, wrong-shaped and oversized bodies.
    assert_eq!(
        p.request(
            Method::POST,
            "/api/login",
            None,
            &[("content-type", "application/json")]
        )
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        p.post("/api/login", json!({"username": 5})).status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        p.post(
            "/api/login",
            json!({"username": "x".repeat(65), "password": "y"})
        )
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        p.post(
            "/api/login",
            json!({"username": "a", "password": "y".repeat(20_000)})
        )
        .status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hosts_are_pinned_on_both_doors() {
    let w = World::default();
    let mut p = w.public();
    p.host = "evil.example".into();
    assert_eq!(p.get("/api/me").status, StatusCode::MISDIRECTED_REQUEST);
    p.host = "PANEL.EXAMPLE.COM".into();
    assert_eq!(
        p.get("/api/me").status,
        StatusCode::UNAUTHORIZED,
        "host match ignores case"
    );

    // DNS rebinding: a web page resolves its own name to 127.0.0.1.
    let mut a = w.admin();
    a.host = "evil.example:8745".into();
    assert_eq!(a.get("/api/me").status, StatusCode::MISDIRECTED_REQUEST);
    a.host = "localhost:8745".into();
    assert_eq!(a.get("/api/me").status, StatusCode::UNAUTHORIZED);
    a.host = "127.0.0.1:9999".into();
    assert_eq!(
        a.get("/api/me").status,
        StatusCode::MISDIRECTED_REQUEST,
        "wrong port"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_factor_sign_in_with_code_replay_and_recovery_code() {
    let w = World::default();
    let (mut admin, secret, codes) = bootstrap(&w);
    make_user(&mut admin, "alice");

    // Alice adds 2FA from a normal session.
    let mut p = w.public();
    let r = p.post("/api/login", json!({"username": "alice", "password": PW}));
    p.csrf = r.body["csrf"].as_str().unwrap().into();
    assert_eq!(
        p.post("/api/2fa/start", json!({})).status,
        StatusCode::FORBIDDEN,
        "needs csrf as a signed-in user"
    );
    let start = p.post_csrf("/api/2fa/start", json!({}));
    let alice_secret = start.body["secret"].as_str().unwrap().to_string();
    assert_eq!(
        p.post_csrf("/api/2fa/confirm", json!({"code": "000000"}))
            .status,
        StatusCode::UNAUTHORIZED
    );
    let done = p.post_csrf(
        "/api/2fa/confirm",
        json!({"code": code_at(&alice_secret, w.now())}),
    );
    assert_eq!(done.body["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(done.body["signed_in"], false);

    // Now she signs in from scratch: password, then code.
    w.advance(60);
    let mut p2 = w.public();
    let r = p2.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(r.body["status"], "needs_code");
    assert!(p2.has_cookie("pending") && !p2.has_cookie("session"));
    assert_eq!(
        p2.get("/api/me").status,
        StatusCode::UNAUTHORIZED,
        "half-signed-in is not signed in"
    );
    let code = code_at(&alice_secret, w.now());
    let r = p2.post("/api/login/code", json!({"code": code}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(p2.has_cookie("session") && !p2.has_cookie("pending"));

    // The same code is refused on the next sign-in.
    let mut p3 = w.public();
    p3.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(
        p3.post("/api/login/code", json!({"code": code})).status,
        StatusCode::UNAUTHORIZED
    );
    // A recovery code works once.
    let rc = done.body["recovery_codes"][0].as_str().unwrap().to_string();
    assert_eq!(
        p3.post("/api/login/code", json!({"code": rc})).status,
        StatusCode::OK
    );
    let mut p4 = w.public();
    p4.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(
        p4.post("/api/login/code", json!({"code": rc})).status,
        StatusCode::UNAUTHORIZED
    );

    // The admin's own recovery codes also work on the admin door.
    let mut a2 = w.admin();
    a2.post("/api/login", json!({"username": "boss", "password": PW}));
    assert_eq!(
        a2.post("/api/login/code", json!({"code": codes[0]})).status,
        StatusCode::OK
    );
    let _ = secret;
}

#[tokio::test(flavor = "multi_thread")]
async fn code_step_without_password_step_is_refused() {
    let w = World::default();
    bootstrap(&w);
    let mut a = w.admin();
    assert_eq!(
        a.post("/api/login/code", json!({"code": "123456"})).status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        a.post("/api/2fa/start", json!({})).status,
        StatusCode::UNAUTHORIZED
    );
    // A forged pending cookie does nothing.
    a.jar.insert("exo_pending".into(), "A".repeat(43));
    assert_eq!(
        a.post("/api/login/code", json!({"code": "123456"})).status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn guessing_passwords_is_throttled_and_forwarded_headers_are_not_trusted() {
    let w = World::default();
    let mut p = w.public();
    let mut last = StatusCode::OK;
    for i in 0..8 {
        // The client invents a new address every time; it must not help.
        let xff = format!("198.51.100.{i}");
        let r = p.request(
            Method::POST,
            "/api/login",
            Some(json!({"username": format!("ghost{i}"), "password": "wrong wrong wrong"})),
            &[("x-forwarded-for", &xff)],
        );
        last = r.status;
        if last == StatusCode::TOO_MANY_REQUESTS {
            assert!(r.headers.contains_key("retry-after"));
            break;
        }
        assert_eq!(last, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_for_is_used_only_when_a_proxy_is_trusted() {
    let w = World::new(WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        trust_forwarded_for: true,
        budget: Some(BUDGET),
        ..Default::default()
    });
    let mut p = w.public();
    // Two real clients behind the same proxy are throttled separately.
    for _ in 0..8 {
        let r = p.request(
            Method::POST,
            "/api/login",
            Some(json!({"username": "ghost", "password": "wrong wrong wrong"})),
            &[("x-forwarded-for", "198.51.100.1")],
        );
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
    }
    let other = p.request(
        Method::POST,
        "/api/login",
        Some(json!({"username": "someone-else", "password": "wrong wrong wrong"})),
        &[("x-forwarded-for", "198.51.100.2")],
    );
    assert_eq!(
        other.status,
        StatusCode::UNAUTHORIZED,
        "a different client is not locked out"
    );
    // A spoofed leftmost entry does not help: the rightmost (our proxy's) counts.
    let spoof = p.request(
        Method::POST,
        "/api/login",
        Some(json!({"username": "ghost2", "password": "wrong wrong wrong"})),
        &[("x-forwarded-for", "10.9.9.9, 198.51.100.1")],
    );
    assert_eq!(spoof.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn password_change_signs_out_other_devices() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut phone = w.public();
    let mut laptop = w.public();
    phone.post("/api/login", json!({"username": "alice", "password": PW}));
    let r = laptop.post("/api/login", json!({"username": "alice", "password": PW}));
    laptop.csrf = r.body["csrf"].as_str().unwrap().into();

    let bad = laptop.post_csrf(
        "/api/password",
        json!({"old": "not it not it", "new": "a brand new passphrase"}),
    );
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let weak = laptop.post_csrf("/api/password", json!({"old": PW, "new": "short"}));
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    let ok = laptop.post_csrf(
        "/api/password",
        json!({"old": PW, "new": "a brand new passphrase"}),
    );
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(laptop.get("/api/me").status, StatusCode::OK);
    assert_eq!(phone.get("/api/me").status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn disabling_a_user_signs_them_out_and_blocks_sign_in() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    let id = make_user(&mut admin, "alice");
    let mut p = w.public();
    p.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(p.get("/api/me").status, StatusCode::OK);

    assert_eq!(
        admin
            .post_csrf(&format!("/api/admin/users/{id}/disable"), json!({}))
            .status,
        StatusCode::OK
    );
    assert_eq!(p.get("/api/me").status, StatusCode::UNAUTHORIZED);
    let mut p2 = w.public();
    assert_eq!(
        p2.post("/api/login", json!({"username": "alice", "password": PW}))
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        admin
            .post_csrf(&format!("/api/admin/users/{id}/enable"), json!({}))
            .status,
        StatusCode::OK
    );
    assert_eq!(
        p2.post("/api/login", json!({"username": "alice", "password": PW}))
            .status,
        StatusCode::OK
    );
    // The admin cannot disable themself or an unknown user.
    let my_id = admin.get("/api/me").body["id"].as_i64().unwrap();
    assert_eq!(
        admin
            .post_csrf(&format!("/api/admin/users/{my_id}/disable"), json!({}))
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/users/9999/disable", json!({}))
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/users/abc/disable", json!({}))
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_can_reset_a_password_and_a_lost_authenticator() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    let id = make_user(&mut admin, "alice");

    assert_eq!(
        admin
            .post_csrf(
                &format!("/api/admin/users/{id}/reset-password"),
                json!({"password": "short"})
            )
            .status,
        StatusCode::BAD_REQUEST
    );
    let r = admin.post_csrf(
        &format!("/api/admin/users/{id}/reset-password"),
        json!({"password": "another long passphrase"}),
    );
    assert_eq!(r.status, StatusCode::OK);
    let mut p = w.public();
    assert_eq!(
        p.post("/api/login", json!({"username": "alice", "password": PW}))
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        p.post(
            "/api/login",
            json!({"username": "alice", "password": "another long passphrase"})
        )
        .status,
        StatusCode::OK
    );

    assert_eq!(
        admin
            .post_csrf(&format!("/api/admin/users/{id}/reset-2fa"), json!({}))
            .status,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_expire_on_the_server_clock() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut p = w.public();
    p.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(p.get("/api/me").status, StatusCode::OK);
    w.advance(13 * 3600);
    assert_eq!(p.get("/api/me").status, StatusCode::UNAUTHORIZED);
    // The admin session is much shorter.
    assert_eq!(admin.get("/api/me").status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_deployment_does_not_set_secure_cookies() {
    let w = World::new(WebConfig::default());
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut p = Site::new(
        public_router(w.shared.clone()),
        "localhost:8080",
        "127.0.0.1:1",
    );
    let r = p.post("/api/login", json!({"username": "alice", "password": PW}));
    let c = r.headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(
        c.starts_with("exo_session=") && !c.contains("Secure"),
        "{c}"
    );
    assert!(!r.headers.contains_key("strict-transport-security"));
}

// ---------- servers ----------

#[tokio::test(flavor = "multi_thread")]
async fn only_the_host_pc_can_create_and_manage_servers() {
    let w = World::default();
    let _admin = with_server(&w);
    let mut alice = login_user(&w, "alice");
    // An owner has no way to create a server: the route is not on the public door.
    let body = json!({"id": "mine", "name": "Mine", "kind": "java", "memory_mib": 1024, "cpu_cores": 1, "disk_gib": 5});
    assert_eq!(
        alice.post_csrf("/api/admin/servers", body).status,
        StatusCode::NOT_FOUND
    );
    for path in ["owner", "limits", "delete"] {
        let r = alice.post_csrf(
            &format!("/api/admin/servers/survival/{path}"),
            json!({"username": "alice"}),
        );
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_server_creation_is_validated() {
    let w = World::default();
    let mut admin = with_server(&w);
    let body = |kind: &str, mem: u64, owner: Option<&str>| json!({"id": "other", "name": "Other", "kind": kind, "memory_mib": mem, "cpu_cores": 1, "disk_gib": 5, "owner": owner});
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers", body("rust", 1024, None))
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers", body("java", 64, None))
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers", body("java", 21 * 1024, None))
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers", body("java", 1024, Some("ghost")))
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers", body("java", 1024, Some("boss")))
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        new_server(&mut admin, "survival", None).status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin
            .post("/api/admin/servers", body("java", 1024, None))
            .status,
        StatusCode::FORBIDDEN,
        "needs csrf"
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers", body("bedrock", 1024, None))
            .status,
        StatusCode::CREATED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_is_off_until_the_host_resources_are_configured() {
    let w = World::new(WebConfig::default());
    let (mut admin, ..) = bootstrap(&w);
    assert_eq!(
        new_server(&mut admin, "survival", None).status,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn each_user_sees_only_their_servers_and_strangers_get_404() {
    let w = World::default();
    let _admin = with_server(&w);
    let mut alice = login_user(&w, "alice");
    let mut bob = login_user(&w, "bob");

    let r = alice.get("/api/servers");
    let list = r.body["servers"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], "survival");
    assert_eq!(list[0]["role"], "owner");
    assert_eq!(list[0]["permissions"].as_array().unwrap().len(), 26);
    assert_eq!(list[0]["memory_mib"], 4096);

    assert_eq!(
        bob.get("/api/servers").body["servers"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        bob.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        bob.get("/api/servers/does-not-exist").status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        bob.get("/api/servers/survival/members").status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        bob.post_csrf("/api/servers/survival/rename", json!({"name": "Mine now"}))
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        alice.get("/api/servers/survival").body["name"],
        "Server survival"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_adds_a_subuser_and_the_checkbox_limits_apply() {
    let w = World::default();
    let _admin = with_server(&w);
    let mut alice = login_user(&w, "alice");
    let mut bob = login_user(&w, "bob");

    // The permission catalogue the UI draws its checkboxes from.
    let cat = alice.get("/api/permissions");
    let all = cat.body["permissions"].as_array().unwrap();
    assert_eq!(all.len(), 26);
    let risky: Vec<_> = all
        .iter()
        .filter(|p| p["high_impact"] == true)
        .map(|p| p["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        risky,
        [
            "console.send",
            "files.write",
            "schedules.manage",
            "startup.write"
        ]
    );

    // Missing CSRF, unknown keys, empty set.
    let add = |keys: Value, confirm: bool| json!({"username": "bob", "permissions": keys, "confirm_high_impact": confirm});
    assert_eq!(
        alice
            .post(
                "/api/servers/survival/members",
                add(json!(["console.view"]), false)
            )
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .post_csrf(
                "/api/servers/survival/members",
                add(json!(["root.all"]), false)
            )
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        alice
            .post_csrf("/api/servers/survival/members", add(json!([]), false))
            .status,
        StatusCode::BAD_REQUEST
    );

    // High-impact permissions need an explicit confirmation, and say which.
    let r = alice.post_csrf(
        "/api/servers/survival/members",
        add(json!(["console.view", "files.write"]), false),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["high_impact"], json!(["files.write"]));
    assert_eq!(
        bob.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND,
        "nothing was granted"
    );

    let r = alice.post_csrf(
        "/api/servers/survival/members",
        add(json!(["console.view", "power.start"]), false),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // Bob now sees the server with exactly those two permissions.
    let me = bob.get("/api/servers/survival");
    assert_eq!(me.body["role"], "subuser");
    assert_eq!(
        me.body["permissions"],
        json!(["console.view", "power.start"])
    );
    // ...and cannot rename it, look at the member list, or change anyone's access.
    assert_eq!(
        bob.post_csrf("/api/servers/survival/rename", json!({"name": "Hacked"}))
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        bob.get("/api/servers/survival/members").status,
        StatusCode::FORBIDDEN
    );
    let sneaky =
        json!({"username": "carol", "permissions": ["console.view"], "confirm_high_impact": false});
    assert_eq!(
        bob.post_csrf("/api/servers/survival/members", sneaky)
            .status,
        StatusCode::FORBIDDEN
    );

    // The owner sees the list, can rename, and can take access away again.
    let members = alice.get("/api/servers/survival/members");
    assert_eq!(members.body["members"][0]["username"], "bob");
    assert_eq!(
        alice
            .post_csrf("/api/servers/survival/rename", json!({"name": "New name"}))
            .status,
        StatusCode::OK
    );
    let uid = members.body["members"][0]["user_id"].as_i64().unwrap();
    assert_eq!(
        alice
            .post_csrf(
                &format!("/api/servers/survival/members/{uid}/remove"),
                json!({})
            )
            .status,
        StatusCode::OK
    );
    assert_eq!(
        bob.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_can_see_everything_reassign_resize_and_delete() {
    let w = World::default();
    let mut admin = with_server(&w);
    assert_eq!(
        new_server(&mut admin, "lobby", Some("bob")).status,
        StatusCode::CREATED
    );
    let all = admin.get("/api/servers");
    assert_eq!(all.body["servers"].as_array().unwrap().len(), 2);
    assert_eq!(all.body["servers"][0]["role"], "host_admin");

    let r = admin.post_csrf(
        "/api/admin/servers/survival/owner",
        json!({"username": "carol"}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut alice = login_user(&w, "alice");
    let mut carol = login_user(&w, "carol");
    assert_eq!(
        alice.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(carol.get("/api/servers/survival").body["role"], "owner");
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/servers/survival/owner",
                json!({"username": "ghost"})
            )
            .status,
        StatusCode::BAD_REQUEST
    );

    let r = admin.post_csrf(
        "/api/admin/servers/survival/limits",
        json!({"memory_mib": 8192, "cpu_cores": 4, "disk_gib": 50}),
    );
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(carol.get("/api/servers/survival").body["memory_mib"], 8192);
    let r = admin.post_csrf(
        "/api/admin/servers/survival/limits",
        json!({"memory_mib": 99999, "cpu_cores": 4, "disk_gib": 50}),
    );
    assert_eq!(r.status, StatusCode::CONFLICT);

    assert_eq!(
        admin
            .post_csrf("/api/admin/servers/survival/delete", json!({}))
            .status,
        StatusCode::OK
    );
    assert_eq!(
        carol.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers/survival/delete", json!({}))
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn server_routes_need_a_session() {
    let w = World::default();
    let _admin = with_server(&w);
    let mut anon = w.public();
    for path in [
        "/api/servers",
        "/api/servers/survival",
        "/api/servers/survival/members",
        "/api/permissions",
    ] {
        assert_eq!(anon.get(path).status, StatusCode::UNAUTHORIZED, "{path}");
    }
}
