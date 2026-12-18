// SPDX-License-Identifier: AGPL-3.0-only
//! The Startup screen: registered runtimes, per-server start commands, and
//! starting a server from them. Unix only (shell scripts stand in for the
//! runtimes).
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

/// A "runtime" that writes each argument it receives on its own line to
/// `ran.txt` in its working directory, then waits to be stopped.
fn runner(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("runner.sh");
    std::fs::write(
        &p,
        "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done > ran.tmp\nmv ran.tmp ran.txt\nwhile read l; do [ \"$l\" = stop ] && exit 0; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn ran(dir: &Path, server: &str) -> Vec<String> {
    for _ in 0..100 {
        if let Ok(t) = std::fs::read_to_string(dir.join("servers").join(server).join("ran.txt")) {
            if !t.is_empty() {
                return t.lines().map(str::to_string).collect();
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the runtime never recorded its arguments");
}

struct Setup {
    tmp: tempfile::TempDir,
    w: World,
    admin: Site,
    alice: Site,
    script: PathBuf,
}

/// The standard world plus a custom server "bot" owned by alice and a
/// registered runtime "runner".
fn setup() -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    let script = runner(tmp.path());
    let r = admin.post_csrf(
        "/api/admin/servers",
        json!({"id": "bot", "name": "Bot", "kind": "custom", "memory_mib": 512, "cpu_cores": 1, "disk_gib": 2, "owner": "alice"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = admin.post_csrf(
        "/api/admin/runtimes",
        json!({"name": "runner", "path": script.to_str().unwrap(), "kind": "other"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let alice = login_user(&w, "alice");
    Setup {
        tmp,
        w,
        admin,
        alice,
        script,
    }
}

fn set(site: &mut Site, server: &str, runtime: Value, command: &str) -> Reply {
    site.post_csrf(
        &format!("/api/servers/{server}/startup"),
        json!({"runtime": runtime, "command": command}),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_host_admin_registers_runtimes_and_users_never_see_paths() {
    let mut s = setup();
    // Not on the public door, and not for a signed-in user.
    let r = s.alice.post_csrf(
        "/api/admin/runtimes",
        json!({"name": "evil", "path": s.script.to_str().unwrap(), "kind": "other"}),
    );
    assert!(!r.status.is_success(), "{:?}", r.status);
    // Bad input on the admin door.
    let path = s.script.to_str().unwrap().to_string();
    for body in [
        json!({"name": "a", "path": path, "kind": "ruby"}),
        json!({"name": "a", "path": "relative/java", "kind": "java"}),
        json!({"name": "a", "path": "/definitely/not/here", "kind": "java"}),
        json!({"name": "Bad Name", "path": path, "kind": "java"}),
    ] {
        let r = s.admin.post_csrf("/api/admin/runtimes", body.clone());
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}");
    }
    // The admin sees the path; a user sees only name and kind.
    let admin_list = s.admin.get("/api/admin/runtimes");
    assert!(admin_list.body.to_string().contains(&path));
    let user_list = s.alice.get("/api/runtimes");
    assert_eq!(user_list.body["runtimes"][0]["name"], "runner");
    assert!(!user_list.body.to_string().contains(&path));
    assert!(!s
        .alice
        .get("/api/servers/bot/startup")
        .body
        .to_string()
        .contains(&path));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_startup_screen_follows_the_permissions() {
    let mut s = setup();
    grant(&mut s.alice, "bob", &["console.view"]);
    let mut bob = login_user(&s.w, "bob");
    let mut carol = login_user(&s.w, "carol");
    // Carol has nothing: not found. Bob has console only: forbidden.
    assert_eq!(
        carol.get("/api/servers/survival/startup").status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        bob.get("/api/servers/survival/startup").status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set(&mut bob, "survival", json!("runner"), "x").status,
        StatusCode::FORBIDDEN
    );
    // Read-only access reads but cannot write.
    let mut alice = login_user(&s.w, "alice");
    grant(&mut alice, "bob", &["startup.read"]);
    let r = bob.get("/api/servers/survival/startup");
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["kind"], "java");
    assert!(r.body["default_command"].as_str().unwrap().contains("-Xmx"));
    assert_eq!(
        set(&mut bob, "survival", json!("runner"), "x").status,
        StatusCode::FORBIDDEN
    );
    // Writing needs CSRF as well.
    let r = alice.post(
        "/api/servers/bot/startup",
        json!({"runtime": "runner", "command": "bot.js"}),
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // The owner can; a Java server refuses a non-Java runtime.
    assert_eq!(
        set(&mut alice, "bot", json!("runner"), "bot.js").status,
        StatusCode::OK
    );
    let r = set(&mut alice, "survival", json!("runner"), "-jar a.jar");
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body["error"].as_str().unwrap().contains("Java runtime"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_starts_from_its_own_settings() {
    let mut s = setup();
    let power =
        |site: &mut Site, a: &str| site.post_csrf("/api/servers/bot/power", json!({ "action": a }));
    // No start command yet.
    let r = power(&mut s.alice, "start");
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body["error"].as_str().unwrap().contains("start command"));

    // Words are passed as they are: quotes group, nothing is expanded.
    let r = set(
        &mut s.alice,
        "bot",
        json!("runner"),
        r#"bot.js --prod "two words" $HOME; rm"#,
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(power(&mut s.alice, "start").status, StatusCode::OK);
    assert_eq!(
        ran(s.tmp.path(), "bot"),
        ["bot.js", "--prod", "two words", "$HOME;", "rm"]
    );
    assert_eq!(power(&mut s.alice, "kill").status, StatusCode::ACCEPTED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_java_server_with_settings_ignores_the_host_defaults() {
    let mut s = setup();
    // Register a Java-kind runtime pointing at the script.
    let r = s.admin.post_csrf(
        "/api/admin/runtimes",
        json!({"name": "java-test", "path": s.script.to_str().unwrap(), "kind": "java"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    // "survival" has no server.jar in its folder, which would block a start
    // from the host defaults; its own settings do not need it.
    let r = set(
        &mut s.alice,
        "survival",
        json!("java-test"),
        "-Xmx1G -jar paper.jar nogui",
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = s
        .alice
        .post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        ran(s.tmp.path(), "survival"),
        ["-Xmx1G", "-jar", "paper.jar", "nogui"]
    );
    let r = s
        .alice
        .post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    assert_eq!(r.status, StatusCode::ACCEPTED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_runtime_is_explained_without_revealing_its_path() {
    let mut s = setup();
    assert_eq!(
        set(&mut s.alice, "bot", json!("runner"), "bot.js").status,
        StatusCode::OK
    );
    std::fs::remove_file(&s.script).unwrap();
    let r = s
        .alice
        .post_csrf("/api/servers/bot/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::CONFLICT);
    let text = r.body.to_string();
    assert!(text.contains("not installed"), "{text}");
    assert!(!text.contains("runner.sh"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_runtime_in_use_stays_until_its_servers_are_gone() {
    let mut s = setup();
    assert_eq!(
        set(&mut s.alice, "bot", json!("runner"), "bot.js").status,
        StatusCode::OK
    );
    let r = s
        .admin
        .post_csrf("/api/admin/runtimes/runner/delete", json!({}));
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        s.admin
            .post_csrf("/api/admin/servers/bot/delete", json!({}))
            .status,
        StatusCode::OK
    );
    let r = s
        .admin
        .post_csrf("/api/admin/runtimes/runner/delete", json!({}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        s.admin.get("/api/admin/runtimes").body["runtimes"],
        json!([])
    );
}
