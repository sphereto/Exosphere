// SPDX-License-Identifier: AGPL-3.0-only
//! Invitations, forgotten passwords and mail settings through the real
//! routers, with an in-memory mail sender instead of SMTP.

mod common;

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use common::*;
use exosphere_mail::Mail;
use serde_json::{json, Value};

const PW2: &str = "a completely different passphrase";

fn smtp_body() -> Value {
    json!({
        "smtp": {
            "host": "smtp.example.com", "port": 587, "security": "starttls",
            "username": "mailer", "password": "smtp-secret-password",
            "from_address": "panel@example.com", "from_name": "Exosphere"
        },
        "public_url": "https://panel.example.com"
    })
}

fn set_up_mail(admin: &mut Site) {
    let r = admin.post_csrf("/api/admin/settings/mail", smtp_body());
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// The 64-hex token after `marker` (for example `/invite#`) in a mail body.
fn token_after(m: &Mail, marker: &str) -> String {
    let i = m
        .body
        .find(marker)
        .unwrap_or_else(|| panic!("no {marker} in {}", m.body));
    let t: String = m.body[i + marker.len()..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    assert_eq!(t.len(), 64, "token in {:?}", m.body);
    t
}

/// Waits for background mail (the kind sent after the response).
async fn mail_count(w: &World, n: usize) -> Vec<Mail> {
    for _ in 0..150 {
        let sent = w.mailer.sent();
        if sent.len() >= n {
            return sent;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    w.mailer.sent()
}

/// Admin (signed in), alice owns "survival", bob is a subuser there, carol has nothing.
fn fixture(w: &World) -> Site {
    let mut admin = with_server(w);
    let mut alice = login_user(w, "alice");
    let r = alice.post_csrf(
        "/api/servers/survival/members",
        json!({"username": "bob", "permissions": ["console.view"]}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    set_up_mail(&mut admin);
    admin
}

fn invite(who: &mut Site, email: &str, perms: &[&str]) -> Reply {
    who.post_csrf(
        "/api/servers/survival/invites",
        json!({"email": email, "permissions": perms}),
    )
}

// ---------- settings ----------

#[tokio::test(flavor = "multi_thread")]
async fn mail_settings_are_admin_only_validated_and_never_show_the_password() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);

    assert_eq!(
        w.public().get("/api/admin/settings/mail").status,
        StatusCode::NOT_FOUND
    );
    let before = admin.get("/api/admin/settings/mail");
    assert_eq!(before.body["ready"], false);
    assert!(before.body["smtp"].is_null());
    assert_eq!(
        admin.post("/api/admin/settings/mail", smtp_body()).status,
        StatusCode::FORBIDDEN,
        "needs the CSRF token"
    );

    let mut with = |f: &dyn Fn(&mut Value)| {
        let mut b = smtp_body();
        f(&mut b);
        admin.post_csrf("/api/admin/settings/mail", b).status
    };
    assert_eq!(
        with(&|b| b["smtp"]["security"] = json!("ssl3")),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        with(&|b| b["smtp"]["security"] = json!("none")),
        StatusCode::BAD_REQUEST,
        "unencrypted mail to a remote server"
    );
    assert_eq!(
        with(&|b| b["smtp"]["from_address"] = json!("nope")),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        with(&|b| b["smtp"]["port"] = json!(0)),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        with(&|b| b["public_url"] = json!("http://panel.example.com")),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        with(&|b| b["public_url"] = json!("https://panel.example.com/x?y")),
        StatusCode::BAD_REQUEST
    );
    // A username with no password stored yet.
    assert_eq!(
        with(&|b| b["smtp"]["password"] = Value::Null),
        StatusCode::BAD_REQUEST
    );
    // Nothing above was saved.
    assert_eq!(admin.get("/api/admin/settings/mail").body["ready"], false);

    set_up_mail(&mut admin);
    let got = admin.get("/api/admin/settings/mail");
    assert_eq!(got.body["ready"], true);
    assert_eq!(got.body["smtp"]["host"], "smtp.example.com");
    assert_eq!(got.body["smtp"]["password_set"], true);
    assert_eq!(got.body["public_url"], "https://panel.example.com");
    assert!(
        !got.body.to_string().contains("smtp-secret-password"),
        "the password must never be returned"
    );

    // Saving again without a password keeps the stored one: a test mail still
    // goes out (the mailer refuses a username without a password).
    let mut b = smtp_body();
    b["smtp"].as_object_mut().unwrap().remove("password");
    b["smtp"]["host"] = json!("smtp2.example.com");
    assert_eq!(
        admin.post_csrf("/api/admin/settings/mail", b).status,
        StatusCode::OK
    );
    assert_eq!(
        admin.get("/api/admin/settings/mail").body["smtp"]["host"],
        "smtp2.example.com"
    );
    let r = admin.post_csrf(
        "/api/admin/settings/mail/test",
        json!({"to": "me@example.com"}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let sent = w.mailer.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "me@example.com");

    // A failing server: the administrator sees the reason.
    *w.mailer.fail.lock().unwrap() = true;
    let r = admin.post_csrf(
        "/api/admin/settings/mail/test",
        json!({"to": "me@example.com"}),
    );
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert!(r.body["error"]
        .as_str()
        .unwrap()
        .contains("simulated failure"));
    *w.mailer.fail.lock().unwrap() = false;

    // Turning email off.
    let r = admin.post_csrf("/api/admin/settings/mail", json!({"smtp": null}));
    assert_eq!(r.status, StatusCode::OK);
    let off = admin.get("/api/admin/settings/mail");
    assert_eq!(off.body["ready"], false);
    assert!(off.body["smtp"].is_null());
}

// ---------- invitations ----------

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_invites_by_email_and_the_recipient_joins() {
    let w = World::default();
    fixture(&w);
    let mut alice = login_user(&w, "alice");

    let r = invite(
        &mut alice,
        "Dana@Example.com",
        &["console.view", "files.read"],
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["status"], "invited");
    assert!(
        r.body.get("token").is_none(),
        "the token only goes by email"
    );

    let sent = w.mailer.sent();
    assert_eq!(sent.len(), 1);
    let m = &sent[0];
    assert_eq!(m.to, "dana@example.com");
    assert!(m.subject.contains("survival"), "{}", m.subject);
    assert!(
        m.body.contains("https://panel.example.com/invite#"),
        "{}",
        m.body
    );
    assert!(m.body.contains("alice"));
    assert!(m.body.contains("console.view, files.read"));
    assert!(m.body.contains("UTC"));
    let token = token_after(m, "/invite#");

    // Listing shows it, without the token.
    let list = alice.get("/api/servers/survival/invites");
    assert_eq!(list.body["invites"].as_array().unwrap().len(), 1);
    assert!(!list.body.to_string().contains(&token));

    // The recipient is not signed in at all.
    let mut dana = w.public();
    let p = dana.post("/api/invite/preview", json!({"token": token}));
    assert_eq!(p.status, StatusCode::OK, "{:?}", p.body);
    assert_eq!(p.body["email"], "dana@example.com");
    assert_eq!(p.body["server_name"], "Server survival");
    assert_eq!(p.body["inviter"], "alice");

    // A weak password or a taken name does not use the link up.
    let weak = dana.post(
        "/api/invite/accept",
        json!({"token": token, "username": "dana", "password": "short"}),
    );
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    let taken = dana.post(
        "/api/invite/accept",
        json!({"token": token, "username": "bob", "password": PW2}),
    );
    assert_eq!(taken.status, StatusCode::CONFLICT);

    let done = dana.post(
        "/api/invite/accept",
        json!({"token": token, "username": "dana", "password": PW2}),
    );
    assert_eq!(done.status, StatusCode::CREATED, "{:?}", done.body);
    assert_eq!(done.body["username"], "dana");
    assert!(dana.has_cookie("session"), "signed in right away");
    dana.csrf = done.body["csrf"].as_str().unwrap().into();

    let me = dana.get("/api/me");
    assert_eq!(me.body["email"], "dana@example.com");
    assert_eq!(me.body["is_admin"], false);
    let servers = dana.get("/api/servers");
    let list = servers.body["servers"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], "survival");
    assert_eq!(list[0]["role"], "subuser");
    assert_eq!(
        list[0]["permissions"],
        json!(["console.view", "files.read"])
    );
    // Subusers still cannot invite.
    assert_eq!(
        invite(&mut dana, "x@example.com", &["console.view"]).status,
        StatusCode::FORBIDDEN
    );

    // The link is used up for everyone.
    let mut other = w.public();
    assert_eq!(
        other
            .post("/api/invite/preview", json!({"token": token}))
            .status,
        StatusCode::GONE
    );
    assert_eq!(
        other
            .post(
                "/api/invite/accept",
                json!({"token": token, "username": "dana2", "password": PW2})
            )
            .status,
        StatusCode::GONE
    );
    assert_eq!(
        alice.get("/api/servers/survival/invites").body["invites"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn inviting_needs_mail_set_up_and_the_right_to_invite() {
    let w = World::default();
    let mut admin = with_server(&w); // mail NOT set up yet
    let mut alice = login_user(&w, "alice");
    alice.post_csrf(
        "/api/servers/survival/members",
        json!({"username": "bob", "permissions": ["console.view"]}),
    );

    let r = invite(&mut alice, "d@example.com", &["console.view"]);
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    // A stranger learns nothing about mail, only that the server is not theirs.
    let mut carol = login_user(&w, "carol");
    assert_eq!(
        invite(&mut carol, "d@example.com", &["console.view"]).status,
        StatusCode::NOT_FOUND
    );

    set_up_mail(&mut admin);
    let mut bob = login_user(&w, "bob");
    assert_eq!(
        invite(&mut bob, "d@example.com", &["console.view"]).status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        invite(&mut carol, "d@example.com", &["console.view"]).status,
        StatusCode::NOT_FOUND
    );
    // CSRF is required.
    let r = alice.post(
        "/api/servers/survival/invites",
        json!({"email": "d@example.com", "permissions": ["console.view"]}),
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Bad input.
    assert_eq!(
        invite(&mut alice, "nope", &["console.view"]).status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        invite(&mut alice, "d@example.com", &[]).status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        invite(&mut alice, "d@example.com", &["root.everything"]).status,
        StatusCode::BAD_REQUEST
    );
    // High impact needs the same confirmation as adding by username.
    let r = invite(&mut alice, "d@example.com", &["files.write"]);
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["high_impact"], json!(["files.write"]));
    let r = alice.post_csrf(
        "/api/servers/survival/invites",
        json!({"email": "d@example.com", "permissions": ["files.write"], "confirm_high_impact": true}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(
        w.mailer.sent().len(),
        1,
        "only the one valid invitation was mailed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_that_cannot_be_mailed_is_withdrawn() {
    let w = World::default();
    fixture(&w);
    let mut alice = login_user(&w, "alice");
    *w.mailer.fail.lock().unwrap() = true;
    let r = invite(&mut alice, "d@example.com", &["console.view"]);
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    // Generic message for the owner: no server details.
    assert!(!r.body.to_string().contains("simulated"), "{:?}", r.body);
    assert_eq!(
        alice.get("/api/servers/survival/invites").body["invites"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(w.mailer.sent().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_and_the_sending_limits() {
    let w = World::default();
    fixture(&w);
    let mut alice = login_user(&w, "alice");
    let r = invite(&mut alice, "d@example.com", &["console.view"]);
    let token = token_after(&w.mailer.sent()[0], "/invite#");
    let id = r.body["id"].as_i64().unwrap();

    let mut bob = login_user(&w, "bob");
    assert_eq!(
        bob.post_csrf(
            &format!("/api/servers/survival/invites/{id}/revoke"),
            json!({})
        )
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .post_csrf(
                &format!("/api/servers/survival/invites/{id}/revoke"),
                json!({})
            )
            .status,
        StatusCode::OK
    );
    assert_eq!(
        w.public()
            .post("/api/invite/preview", json!({"token": token}))
            .status,
        StatusCode::GONE
    );

    // Ten an hour, then 429. (One was already used above.)
    let mut last = StatusCode::OK;
    for i in 0..10 {
        last = invite(&mut alice, &format!("u{i}@example.com"), &["console.view"]).status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    w.advance(3700);
    assert_eq!(
        invite(&mut alice, "later@example.com", &["console.view"]).status,
        StatusCode::CREATED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_with_an_account_is_added_and_told() {
    let w = World::default();
    let mut admin = fixture(&w);
    let r = admin.post_csrf(
        "/api/admin/users",
        json!({"username": "erin", "password": PW, "email": "Erin@Example.com"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let mut alice = login_user(&w, "alice");

    let r = invite(&mut alice, "erin@example.com", &["files.read"]);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "added");
    assert_eq!(r.body["username"], "erin");
    let sent = mail_count(&w, 1).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "erin@example.com");
    assert!(sent[0].body.contains("alice"));
    assert!(!sent[0].body.contains("invite#"), "no link is needed");

    let mut erin = login_user(&w, "erin");
    let servers = erin.get("/api/servers");
    assert_eq!(
        servers.body["servers"][0]["permissions"],
        json!(["files.read"])
    );
    // Still no pending invitation.
    assert_eq!(
        alice.get("/api/servers/survival/invites").body["invites"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_host_admin_invites_a_first_owner() {
    let w = World::default();
    let mut admin = fixture(&w);
    assert_eq!(
        new_server(&mut admin, "bare", None).status,
        StatusCode::CREATED
    );

    // Not on the public door, and not for a server that has an owner.
    assert_eq!(
        w.public()
            .post(
                "/api/admin/servers/bare/invite-owner",
                json!({"email": "o@example.com"})
            )
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/servers/survival/invite-owner",
                json!({"email": "o@example.com"})
            )
            .status,
        StatusCode::BAD_REQUEST
    );
    let r = admin.post_csrf(
        "/api/admin/servers/bare/invite-owner",
        json!({"email": "o@example.com"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let m = w.mailer.sent().pop().unwrap();
    assert!(m.body.contains("owner"), "{}", m.body);
    let token = token_after(&m, "/invite#");

    let mut olly = w.public();
    let p = olly.post("/api/invite/preview", json!({"token": token}));
    assert_eq!(p.body["as_owner"], true);
    let r = olly.post(
        "/api/invite/accept",
        json!({"token": token, "username": "olly", "password": PW2}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let servers = olly.get("/api/servers");
    assert_eq!(servers.body["servers"][0]["id"], "bare");
    assert_eq!(servers.body["servers"][0]["role"], "owner");
}

// ---------- forgotten password ----------

#[tokio::test(flavor = "multi_thread")]
async fn forgotten_password_end_to_end() {
    let w = World::default();
    let mut admin = fixture(&w);
    let r = admin.post_csrf(
        "/api/admin/users",
        json!({"username": "erin", "password": PW, "email": "erin@example.com"}),
    );
    assert_eq!(r.status, StatusCode::CREATED);
    let mut erin_old = login_user(&w, "erin");
    assert_eq!(erin_old.get("/api/me").status, StatusCode::OK);

    // The answer is the same, and takes as long, for known and unknown addresses.
    let mut p = w.public();
    let t = Instant::now();
    let unknown = p.post(
        "/api/password/forgot",
        json!({"email": "nobody@example.com"}),
    );
    let t_unknown = t.elapsed();
    let t = Instant::now();
    let known = p.post(
        "/api/password/forgot",
        json!({"email": " ERIN@example.com "}),
    );
    let t_known = t.elapsed();
    assert_eq!(unknown.status, StatusCode::ACCEPTED);
    assert_eq!(known.status, StatusCode::ACCEPTED);
    assert_eq!(unknown.body, known.body);
    assert!(t_unknown >= Duration::from_millis(250), "{t_unknown:?}");
    assert!(t_known >= Duration::from_millis(250), "{t_known:?}");

    let sent = mail_count(&w, 1).await;
    assert_eq!(sent.len(), 1, "only the real account got mail");
    assert_eq!(sent[0].to, "erin@example.com");
    assert!(sent[0].body.contains("https://panel.example.com/reset#"));
    assert!(!sent[0].body.contains(PW));
    let token = token_after(&sent[0], "/reset#");

    assert_eq!(
        p.post("/api/password/reset/check", json!({"token": token}))
            .status,
        StatusCode::OK
    );
    assert_eq!(
        p.post(
            "/api/password/reset/check",
            json!({"token": "0".repeat(64)})
        )
        .status,
        StatusCode::GONE
    );
    assert_eq!(
        p.post(
            "/api/password/reset",
            json!({"token": token, "password": "short"})
        )
        .status,
        StatusCode::BAD_REQUEST
    );
    let r = p.post(
        "/api/password/reset",
        json!({"token": token, "password": PW2}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // Old session gone, old password dead, new password works.
    assert_eq!(erin_old.get("/api/me").status, StatusCode::UNAUTHORIZED);
    let mut s = w.public();
    assert_eq!(
        s.post("/api/login", json!({"username": "erin", "password": PW}))
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.post("/api/login", json!({"username": "erin", "password": PW2}))
            .body["status"],
        "signed_in"
    );
    // One use only.
    assert_eq!(
        p.post(
            "/api/password/reset",
            json!({"token": token, "password": PW})
        )
        .status,
        StatusCode::GONE
    );
    // The account's owner is told.
    let sent = mail_count(&w, 2).await;
    assert_eq!(sent.len(), 2);
    assert!(sent[1].subject.contains("changed"), "{}", sent[1].subject);
    assert_eq!(sent[1].to, "erin@example.com");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_admins_get_no_reset_email_and_nothing_happens_without_mail_set_up() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let r = admin.post_csrf(
        "/api/admin/users/1/email",
        json!({"email": "boss@example.com"}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let mut p = w.public();
    // Mail not set up: still the same answer.
    assert_eq!(
        p.post("/api/password/forgot", json!({"email": "boss@example.com"}))
            .status,
        StatusCode::ACCEPTED
    );
    set_up_mail(&mut admin);
    assert_eq!(
        p.post("/api/password/forgot", json!({"email": "boss@example.com"}))
            .status,
        StatusCode::ACCEPTED
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        w.mailer.sent().is_empty(),
        "admins reset their password on the host PC"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn asking_for_resets_too_fast_is_locked_out_and_token_guessing_too() {
    let w = World::default();
    fixture(&w);
    let mut p = w.public();
    let mut locked = None;
    for i in 0..8 {
        let r = p.post(
            "/api/password/forgot",
            json!({"email": format!("x{i}@example.com")}),
        );
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            locked = Some(r);
            break;
        }
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    let locked = locked.expect("a lockout after repeated requests");
    assert!(locked.headers.contains_key("retry-after"));

    // A different address is not affected by that lockout, but guessing
    // reset tokens from one address locks that address.
    let mut g = Site::new(
        exosphere_web::public_router(w.shared.clone()),
        PUBLIC_HOST,
        "198.51.100.50:1234",
    );
    let mut got_429 = false;
    for i in 0..10 {
        let r = g.post(
            "/api/password/reset",
            json!({"token": format!("{i:064}"), "password": PW2}),
        );
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
        assert_eq!(r.status, StatusCode::GONE);
    }
    assert!(got_429);
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_manages_email_addresses() {
    let w = World::default();
    let (mut admin, ..) = bootstrap(&w);
    let a = make_user(&mut admin, "alice");
    let b = make_user(&mut admin, "bob");

    assert_eq!(
        admin
            .post(
                "/api/admin/users/2/email",
                json!({"email": "a@example.com"})
            )
            .status,
        StatusCode::FORBIDDEN,
        "needs the CSRF token"
    );
    assert_eq!(
        admin
            .post_csrf(
                &format!("/api/admin/users/{a}/email"),
                json!({"email": "a@example.com"})
            )
            .status,
        StatusCode::OK
    );
    assert_eq!(
        admin
            .post_csrf(
                &format!("/api/admin/users/{b}/email"),
                json!({"email": "A@EXAMPLE.COM"})
            )
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin
            .post_csrf(
                &format!("/api/admin/users/{b}/email"),
                json!({"email": "bad address"})
            )
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/users/999/email",
                json!({"email": "z@example.com"})
            )
            .status,
        StatusCode::NOT_FOUND
    );
    let list = admin.get("/api/admin/users");
    let alice = list.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "alice")
        .unwrap();
    assert_eq!(alice["email"], "a@example.com");

    // Clearing, and creating with a duplicate address.
    assert_eq!(
        admin
            .post_csrf(
                &format!("/api/admin/users/{a}/email"),
                json!({"email": null})
            )
            .status,
        StatusCode::OK
    );
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/users",
                json!({"username": "carol", "password": PW, "email": "c@example.com"})
            )
            .status,
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/users",
                json!({"username": "dave", "password": PW, "email": "C@example.com"})
            )
            .status,
        StatusCode::CONFLICT
    );
    // And the account was not half-created.
    let names: Vec<_> = admin.get("/api/admin/users").body["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["username"].as_str().unwrap().to_string())
        .collect();
    assert!(!names.contains(&"dave".to_string()));
}
