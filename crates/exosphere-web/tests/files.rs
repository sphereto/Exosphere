// SPDX-License-Identifier: AGPL-3.0-only
//! The file manager's routes. Unix only for now (the world helper uses a
//! shell script; Windows file behaviour is covered by the CI run, not here).
#![cfg(unix)]

mod common;

use std::io::Write;
use std::path::Path;

use axum::http::StatusCode;
use common::*;
use serde_json::json;

const FILES: &str = "/api/servers/survival/files";

fn world(tmp: &Path) -> (World, Site) {
    let w = runtime_world(tmp, true, vec![PUBLIC_HOST.into()]);
    with_server(&w);
    let alice = login_user(&w, "alice");
    (w, alice)
}

fn put(site: &mut Site, path: &str, data: &[u8]) -> Reply {
    site.put_raw_csrf(&format!("{FILES}/content?path={path}"), data.to_vec())
}

fn names(r: &Reply) -> Vec<String> {
    r.body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_action_needs_its_own_permission() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    assert_eq!(put(&mut alice, "a.txt", b"hi").status, StatusCode::OK);
    grant(&mut alice, "bob", &["files.read"]);
    let mut bob = login_user(&w, "bob");
    let mut carol = login_user(&w, "carol");

    // Reader: can list, read and download; cannot change anything.
    assert_eq!(names(&bob.get(FILES)), ["a.txt"]);
    assert_eq!(
        bob.get(&format!("{FILES}/content?path=a.txt")).body["content"],
        "hi"
    );
    assert_eq!(bob.get(&format!("{FILES}/download?path=a.txt")).raw, b"hi");
    assert_eq!(put(&mut bob, "b.txt", b"x").status, StatusCode::FORBIDDEN);
    let r = bob.post_csrf(&format!("{FILES}/mkdir"), json!({"path": "d"}));
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = bob.post_csrf(&format!("{FILES}/delete"), json!({"path": "a.txt"}));
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Writer without read or delete.
    grant(&mut alice, "bob", &["files.write"]);
    assert_eq!(bob.get(FILES).status, StatusCode::FORBIDDEN);
    assert_eq!(put(&mut bob, "b.txt", b"x").status, StatusCode::OK);
    let r = bob.post_csrf(&format!("{FILES}/delete"), json!({"path": "b.txt"}));
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Deleting is its own permission.
    grant(&mut alice, "bob", &["files.read", "files.delete"]);
    let r = bob.post_csrf(&format!("{FILES}/delete"), json!({"path": "b.txt"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // No access at all: not found. No CSRF token: refused.
    assert_eq!(carol.get(FILES).status, StatusCode::NOT_FOUND);
    assert_eq!(put(&mut carol, "c.txt", b"x").status, StatusCode::NOT_FOUND);
    let r = alice.put_raw(&format!("{FILES}/content?path=z.txt"), b"x".to_vec());
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_beyond_the_router_limit_round_trip_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    // Far above the 16 KiB limit that applies to ordinary requests.
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let r = put(&mut alice, "world.bin", &data);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["size"], 300_000);
    let d = alice.get(&format!("{FILES}/download?path=world.bin"));
    assert_eq!(d.raw, data);
    assert_eq!(d.headers["content-length"], "300000");
    assert_eq!(d.headers["x-content-type-options"], "nosniff");
    let disp = d.headers["content-disposition"].to_str().unwrap();
    assert!(disp.starts_with("attachment;"), "{disp}");
    // This is binary, so the editor refuses it; the download still works.
    let r = alice.get(&format!("{FILES}/content?path=world.bin"));
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Text over the editor's 2 MiB limit is refused by the editor too, but
    // can be uploaded and downloaded.
    let big = vec![b'a'; 2 * 1024 * 1024 + 1];
    assert_eq!(put(&mut alice, "big.txt", &big).status, StatusCode::OK);
    let r = alice.get(&format!("{FILES}/content?path=big.txt"));
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        alice
            .get(&format!("{FILES}/download?path=big.txt"))
            .raw
            .len(),
        big.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_bytes_are_accepted_nowhere_else_and_never_unauthenticated() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, mut alice) = world(tmp.path());
    // Other write routes still insist on JSON.
    let c = alice.csrf.clone();
    let r = alice.request(
        axum::http::Method::POST,
        &format!("{FILES}/mkdir"),
        None,
        &[
            ("x-csrf-token", &c),
            ("content-type", "application/octet-stream"),
        ],
    );
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Even a PUT of raw bytes is refused anywhere but the content route.
    for other in [
        format!("{FILES}/mkdir"),
        "/api/servers/survival/startup".to_string(),
    ] {
        let r = alice.request(
            axum::http::Method::PUT,
            &other,
            None,
            &[
                ("x-csrf-token", &c),
                ("content-type", "application/octet-stream"),
            ],
        );
        assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{other}");
    }
    // Text/plain, which a cross-site form can send, is refused on the file route too.
    let r = alice.request(
        axum::http::Method::PUT,
        &format!("{FILES}/content?path=x.txt"),
        None,
        &[("x-csrf-token", &c), ("content-type", "text/plain")],
    );
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // A wrong Origin is still refused on the file route.
    let r = alice.request(
        axum::http::Method::PUT,
        &format!("{FILES}/content?path=x.txt"),
        None,
        &[
            ("x-csrf-token", &c),
            ("content-type", "application/octet-stream"),
            ("origin", "https://evil.example"),
        ],
    );
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Signed out: refused before any body is read.
    let mut nobody = w.public();
    let r = nobody.put_raw(&format!("{FILES}/content?path=x.txt"), vec![0; 100_000]);
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(!tmp.path().join("servers/survival/x.txt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_editor_refuses_binary_and_saves_text() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    assert_eq!(
        put(&mut alice, "bin.dat", &[0xff, 0xfe, 0x00]).status,
        StatusCode::OK
    );
    let r = alice.get(&format!("{FILES}/content?path=bin.dat"));
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        put(&mut alice, "server.properties", "motd=héllo\n".as_bytes()).status,
        StatusCode::OK
    );
    let r = alice.get(&format!("{FILES}/content?path=server.properties"));
    assert_eq!(r.body["content"], "motd=héllo\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_paths_never_leave_the_server_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    std::fs::write(tmp.path().join("outside.txt"), "secret").unwrap();
    for bad in [
        "../outside.txt",
        "..%2Foutside.txt",
        "%2Fetc%2Fpasswd",
        "a:stream",
        "CON",
        "x%5Cy",
        "a%00b",
    ] {
        let r = alice.get(&format!("{FILES}/content?path={bad}"));
        assert!(
            r.status == StatusCode::BAD_REQUEST || r.status == StatusCode::NOT_FOUND,
            "{bad}: {:?} {:?}",
            r.status,
            r.body
        );
        assert!(!r.body.to_string().contains("secret"));
        assert_eq!(
            put(&mut alice, bad, b"x").status,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("outside.txt")).unwrap(),
        "secret"
    );

    // A link planted inside the folder (by something running as the server)
    // is not followed, for reading, writing or deleting.
    let dir = tmp.path().join("servers/survival");
    std::os::unix::fs::symlink(tmp.path(), dir.join("escape")).unwrap();
    let r = alice.get(&format!("{FILES}?path=escape"));
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    let r = alice.get(&format!("{FILES}/content?path=escape/outside.txt"));
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        put(&mut alice, "escape/new.txt", b"x").status,
        StatusCode::BAD_REQUEST
    );
    let r = alice.post_csrf(&format!("{FILES}/delete"), json!({"path": "escape"}));
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(tmp.path().join("outside.txt").exists());
    assert!(!tmp.path().join("new.txt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn folders_rename_and_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    let r = alice.post_csrf(&format!("{FILES}/mkdir"), json!({"path": "plugins"}));
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(
        put(&mut alice, "plugins/a.jar", b"jar").status,
        StatusCode::OK
    );
    let r = alice.post_csrf(
        &format!("{FILES}/rename"),
        json!({"from": "plugins/a.jar", "to": "plugins/b.jar"}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        names(&alice.get(&format!("{FILES}?path=plugins"))),
        ["b.jar"]
    );
    // Renaming over something is refused.
    assert_eq!(
        put(&mut alice, "plugins/c.jar", b"c").status,
        StatusCode::OK
    );
    let r = alice.post_csrf(
        &format!("{FILES}/rename"),
        json!({"from": "plugins/c.jar", "to": "plugins/b.jar"}),
    );
    assert_eq!(r.status, StatusCode::CONFLICT);
    // The folder can be deleted, the server's own root cannot.
    let r = alice.post_csrf(&format!("{FILES}/delete"), json!({"path": "plugins"}));
    assert_eq!(r.status, StatusCode::OK);
    let r = alice.post_csrf(&format!("{FILES}/delete"), json!({"path": ""}));
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        alice.get(&format!("{FILES}?path=nope")).status,
        StatusCode::NOT_FOUND
    );
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in entries {
        z.start_file(*name, opts).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

#[tokio::test(flavor = "multi_thread")]
async fn zips_extract_safely_and_all_or_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (_w, mut alice) = world(tmp.path());
    let good = zip_of(&[("pack/readme.txt", b"hello"), ("pack/data.bin", &[1, 2, 3])]);
    assert_eq!(put(&mut alice, "good.zip", &good).status, StatusCode::OK);
    let r = alice.post_csrf(
        &format!("{FILES}/extract"),
        json!({"path": "good.zip", "dest": ""}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["files"], 2);
    assert_eq!(
        alice
            .get(&format!("{FILES}/content?path=pack/readme.txt"))
            .body["content"],
        "hello"
    );
    // Extracting again would overwrite, so it is refused and changes nothing.
    let r = alice.post_csrf(
        &format!("{FILES}/extract"),
        json!({"path": "good.zip", "dest": ""}),
    );
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Zip-slip: refused, and nothing from the archive is left behind.
    let evil = zip_of(&[("fine.txt", b"ok"), ("../evil.txt", b"bad")]);
    assert_eq!(put(&mut alice, "evil.zip", &evil).status, StatusCode::OK);
    let r = alice.post_csrf(
        &format!("{FILES}/extract"),
        json!({"path": "evil.zip", "dest": ""}),
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    assert!(!tmp.path().join("servers/evil.txt").exists());
    assert!(!tmp.path().join("servers/survival/fine.txt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_storage_nothing_works_and_nothing_is_revealed_early() {
    let w = World::default();
    with_server(&w);
    let mut alice = login_user(&w, "alice");
    let mut carol = login_user(&w, "carol");
    assert_eq!(alice.get(FILES).status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(carol.get(FILES).status, StatusCode::NOT_FOUND);
}
