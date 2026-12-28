// SPDX-License-Identifier: AGPL-3.0-only
//! Installing server software through the panel, with a local HTTPS server
//! standing in for Mojang.
#![cfg(unix)]
mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use common::*;
use exosphere_software::{Catalog, Fetcher};
use exosphere_web::tls::{serve, Certificate};
use exosphere_web::{RuntimeConfig, WebConfig};
use rustls::RootCertStore;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const JAR: &str = "PK-pretend-server-jar";
const JAR_SHA1: &str = "bf5296d03b5239cd784a0cce8cdd90ed3e637b7f";
const JAR_SHA256: &str = "47826fa373edfdbca766eb94146840039ad51c13fb97b13cd0421273a459f853";

/// A fake Mojang serving version 1.21.4, and the catalog that asks it.
async fn publisher(dir: &std::path::Path) -> Catalog {
    publisher_with(dir, None).await
}

/// Holds the jar back: the download reports on `arrived`, then waits for
/// `release`.
#[derive(Clone)]
struct Gate {
    arrived: Arc<Semaphore>,
    release: Arc<Semaphore>,
}

impl Gate {
    fn new() -> Self {
        Self {
            arrived: Arc::new(Semaphore::new(0)),
            release: Arc::new(Semaphore::new(0)),
        }
    }
}

async fn publisher_with(dir: &std::path::Path, gate: Option<Gate>) -> Catalog {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.join("fake.crt"), dir.join("fake.key"));
    std::fs::write(&cert, made.cert.pem()).unwrap();
    std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let base = format!("https://localhost:{}", address.port());
    let description = json!({
        "javaVersion": {"majorVersion": 21},
        "downloads": {"server": {"sha1": JAR_SHA1, "size": JAR.len(), "url": format!("{base}/jar")}}
    })
    .to_string();
    let manifest = json!({"versions": [
        {"id": "1.21.4", "type": "release", "url": format!("{base}/version")},
        {"id": "1.21.5-pre1", "type": "snapshot", "url": format!("{base}/version")}
    ]})
    .to_string();
    let links = json!({"result": {"links": [{"downloadType": "serverBedrockWindows",
        "downloadUrl": format!("{base}/bedrock-server-1.2.3.4.zip")}]}})
    .to_string();
    let app = Router::new()
        .route("/links", get(move || async move { links }))
        .route(
            "/bedrock-server-1.2.3.4.zip",
            get(|| async { bedrock_zip() }),
        )
        .route("/manifest", get(move || async move { manifest }))
        .route("/version", get(move || async move { description }))
        .route(
            "/jar",
            get(move || async move {
                if let Some(gate) = gate {
                    gate.arrived.add_permits(1);
                    gate.release.acquire().await.unwrap().forget();
                }
                JAR
            }),
        );
    tokio::spawn(serve(listener, app, Certificate::new(cert, key).unwrap()));
    let mut roots = RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let fetcher =
        Fetcher::with_roots("exosphere-test (test@example.test)", &["localhost"], roots).any_port();
    Catalog::with(fetcher, &format!("{base}/manifest"), &base)
        .bedrock_links_at(&format!("{base}/links"))
}

fn config(dir: &std::path::Path, contact: Option<&str>) -> WebConfig {
    let mut runtime = RuntimeConfig::new(dir.join("servers"));
    runtime.java = Some(fake_java(dir));
    runtime.recheck = std::time::Duration::from_millis(100);
    WebConfig {
        public_hosts: vec![PUBLIC_HOST.into()],
        secure_cookies: true,
        budget: Some(BUDGET),
        runtime: Some(runtime),
        contact: contact.map(String::from),
        ..Default::default()
    }
}

const INSTALL: &str = "/api/admin/servers/survival/software";

/// A server with no owner, where the administrator accepts the EULA.
fn unowned(w: &World) -> Site {
    let (mut admin, ..) = bootstrap(w);
    make_user(&mut admin, "alice");
    let r = new_server(&mut admin, "survival", None);
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    admin
}

fn request(accept: bool) -> serde_json::Value {
    json!({"software": "vanilla", "version": "1.21.4", "accept_eula": accept})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paper_is_offered_only_with_a_contact_to_give() {
    let tmp = tempfile::tempdir().unwrap();
    for (contact, expected) in [(None, false), (Some("https://example.test/me"), true)] {
        let dir = tmp.path().join(expected.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let w = World::new(config(&dir, contact));
        let mut admin = with_server(&w);
        let r = admin.get("/api/admin/software");
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert_eq!(r.body["eula"], "https://aka.ms/MinecraftEULA");
        assert_eq!(r.body["software"][0]["id"], "vanilla");
        assert_eq!(r.body["software"][0]["available"], true);
        assert_eq!(r.body["software"][1]["id"], "paper");
        assert_eq!(r.body["software"][1]["available"], expected);
        if !expected {
            let r = admin.get("/api/admin/software/paper/versions");
            assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
            let r = admin.post_csrf(
                INSTALL,
                json!({"software": "paper", "version": "1.21.4", "accept_eula": true}),
            );
            assert_eq!(r.status, StatusCode::CONFLICT);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_administrator_lists_versions_and_installs_one() {
    let tmp = tempfile::tempdir().unwrap();
    let w = World::new(config(tmp.path(), None));
    w.shared.use_catalog(publisher(tmp.path()).await);
    let mut admin = unowned(&w);
    let folder = tmp.path().join("servers/survival");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("eula.txt"), "#kept\neula=false\n").unwrap();

    let r = admin.get("/api/admin/software/vanilla/versions");
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        r.body["versions"],
        json!([{"id": "1.21.4", "kind": "release"}])
    );
    let r = admin.get("/api/admin/software/vanilla/versions?snapshots=true");
    assert_eq!(r.body["versions"].as_array().unwrap().len(), 2);

    // Without the EULA nothing is downloaded.
    let r = admin.post_csrf(INSTALL, request(false));
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    assert!(!folder.join("server.jar").exists());

    let r = admin.post_csrf(INSTALL, request(true));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["file"], "server.jar");
    assert_eq!(r.body["sha256"], JAR_SHA256);
    assert_eq!(r.body["java_major"], 21);
    assert_eq!(r.body["replaced_previous"], false);
    assert_eq!(
        std::fs::read_to_string(folder.join("server.jar")).unwrap(),
        JAR
    );
    assert_eq!(
        std::fs::read_to_string(folder.join("eula.txt")).unwrap(),
        "#kept\neula=true\n"
    );
    // A second install keeps the first.
    let r = admin.post_csrf(INSTALL, request(true));
    assert_eq!(r.body["replaced_previous"], true);
    assert!(folder.join("server.jar.previous").exists());
    // It is on record.
    let log = admin.get("/api/servers/survival/activity").body.to_string();
    assert!(log.contains("software_installed"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_cannot_be_installed_is_refused_and_nothing_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let w = World::new(config(tmp.path(), None));
    w.shared.use_catalog(publisher(tmp.path()).await);
    let mut admin = with_server(&w);
    let folder = tmp.path().join("servers/survival");
    std::fs::create_dir_all(&folder).unwrap();
    add_jar(tmp.path(), "survival");

    let r = admin.post_csrf(
        INSTALL,
        json!({"software": "spigot", "version": "1.21.4", "accept_eula": false}),
    );
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = admin.post_csrf(
        INSTALL,
        json!({"software": "vanilla", "version": "0.0.0", "accept_eula": false}),
    );
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r = admin.post_csrf("/api/admin/servers/nothing/software", request(false));
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Not for anyone but the administrator.
    let mut alice = login_user(&w, "alice");
    let r = alice.post_csrf(INSTALL, request(false));
    assert_ne!(r.status, StatusCode::OK);
    assert_eq!(std::fs::read(folder.join("server.jar")).unwrap(), b"jar");

    // Not while it runs.
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = admin.post_csrf(INSTALL, request(false));
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert_eq!(std::fs::read(folder.join("server.jar")).unwrap(), b"jar");
    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_else_touches_the_server_while_software_is_installed() {
    let tmp = tempfile::tempdir().unwrap();
    let w = World::new(config(tmp.path(), None));
    let gate = Gate::new();
    w.shared
        .use_catalog(publisher_with(tmp.path(), Some(gate.clone())).await);
    let mut admin = with_server(&w);
    let mut alice = login_user(&w, "alice");
    let mut second = admin.clone();
    add_jar(tmp.path(), "survival");

    let install = std::thread::spawn({
        let runtime = tokio::runtime::Handle::current();
        move || {
            let _inside = runtime.enter();
            admin.post_csrf(INSTALL, request(false))
        }
    });
    gate.arrived.acquire().await.unwrap().forget();

    let start = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    let delete = second.post_csrf(
        "/api/admin/servers/survival/delete",
        json!({"delete_files": true}),
    );
    // Let the download finish before judging, so a failure does not hang.
    gate.release.add_permits(1);
    let installed = install.join().unwrap();
    assert_eq!(start.status, StatusCode::CONFLICT, "{:?}", start.body);
    assert!(
        start.body.to_string().contains("installed"),
        "{:?}",
        start.body
    );
    assert_eq!(delete.status, StatusCode::CONFLICT, "{:?}", delete.body);
    assert_eq!(installed.status, StatusCode::OK, "{:?}", installed.body);

    // Free again afterwards.
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

/// A server, or a plugin in it, can leave links in its own folder. The panel
/// must not write through them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_planted_in_the_folder_are_not_written_through() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let w = World::new(config(tmp.path(), None));
    w.shared.use_catalog(publisher(tmp.path()).await);
    let (mut admin, ..) = bootstrap(&w);
    let r = new_server(&mut admin, "survival", None);
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let folder = tmp.path().join("servers/survival");
    std::fs::create_dir_all(&folder).unwrap();
    let outside = tmp.path().join("outside.txt");
    std::fs::write(&outside, "keep me").unwrap();

    // Where the download is first written: the link is replaced.
    symlink(&outside, folder.join(".server.jar.download")).unwrap();
    let r = admin.post_csrf(INSTALL, request(true));
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep me");
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // A hard link there is not written through either.
    std::fs::hard_link(&outside, folder.join(".server.jar.download")).unwrap();
    let r = admin.post_csrf(INSTALL, request(true));
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep me");
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // eula.txt as a link is refused.
    std::fs::remove_file(folder.join("eula.txt")).unwrap();
    symlink(&outside, folder.join("eula.txt")).unwrap();
    let r = admin.post_csrf(INSTALL, request(true));
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep me");
    assert_ne!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// The EULA is the owner's decision, not the administrator's.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_owner_accepts_the_eula() {
    let tmp = tempfile::tempdir().unwrap();
    let w = World::new(config(tmp.path(), None));
    w.shared.use_catalog(publisher(tmp.path()).await);
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut alice = login_user(&w, "alice");
    let r = admin.post_csrf(
        "/api/admin/servers",
        json!({"id": "survival", "name": "Survival", "kind": "java",
            "memory_mib": 1024, "cpu_cores": 1, "disk_gib": 2, "owner": "alice"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let folder = tmp.path().join("servers/survival");
    std::fs::create_dir_all(&folder).unwrap();
    let eula = "/api/servers/survival/eula";

    let r = admin.post_csrf(INSTALL, request(true));
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    let r = admin.post_csrf(INSTALL, request(false));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(!folder.join("eula.txt").exists());

    let r = admin.post_csrf(eula, json!({}));
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    assert_eq!(alice.get(eula).body["needed"], true);
    let r = alice.post_csrf(eula, json!({}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(alice.get(eula).body["needed"], false);
}

/// A tiny stand-in for Mojang's zip.
fn bedrock_zip() -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, text) in [
        ("bedrock_server", "program"),
        ("bedrock_server.exe", "program"),
        ("server.properties", "from-the-zip"),
    ] {
        zip.start_file(name, options).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[tokio::test(flavor = "multi_thread")]
async fn bedrock_is_unpacked_keeps_settings_and_waits_for_the_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let w = World::new(config(tmp.path(), None));
    w.shared.use_catalog(publisher(tmp.path()).await);
    let (mut admin, ..) = bootstrap(&w);
    make_user(&mut admin, "alice");
    let mut alice = login_user(&w, "alice");
    let r = admin.post_csrf(
        "/api/admin/servers",
        json!({"id": "survival", "name": "Survival", "kind": "bedrock",
            "memory_mib": 1024, "cpu_cores": 1, "disk_gib": 2, "owner": "alice"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let folder = tmp.path().join("servers/survival");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("server.properties"), "mine").unwrap();

    let body = json!({"software": "bedrock", "version": "1.2.3.4"});
    let r = admin.post_csrf(INSTALL, body);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let read = |f: &str| std::fs::read_to_string(folder.join(f)).unwrap();
    assert_eq!(read("bedrock_server.exe"), "program");
    assert_eq!(read("server.properties"), "mine");
    assert!(!folder.join(".bedrock.new").exists() && !folder.join(".bedrock.download").exists());

    // Not the administrator's to accept, so it cannot start yet.
    let start = json!({"action": "start"});
    let r = alice.post_csrf("/api/servers/survival/power", start);
    assert_ne!(r.status, StatusCode::OK, "{:?}", r.body);
    let eula = "/api/servers/survival/eula";
    assert_eq!(alice.get(eula).body["needed"], true);
    assert_eq!(alice.post_csrf(eula, json!({})).status, StatusCode::OK);
    assert_eq!(alice.get(eula).body["needed"], false);
}
