// SPDX-License-Identifier: AGPL-3.0-only
//! The downloader against a local HTTPS server with a certificate of its own,
//! standing in for Mojang and PaperMC.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use exosphere_software::{Catalog, Error, Expect, Fetcher, Kind, Software, Sum};
use futures_util::stream;
use http::{header, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const AGENT: &str = "exosphere-test/1.0 (https://example.test/contact)";
const JAR: &[u8] = b"PK-pretend-this-is-a-server-jar";

#[derive(Clone)]
enum Reply {
    Json(String),
    Bytes(Vec<u8>),
    /// Sent in pieces with no length up front.
    Chunked(Vec<Vec<u8>>),
    Status(u16),
    Redirect(String),
}

struct Hit {
    path: String,
    user_agent: Option<String>,
}

struct Site {
    port: u16,
    roots: RootCertStore,
    hits: Arc<Mutex<Vec<Hit>>>,
}

impl Site {
    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn fetcher(&self) -> Fetcher {
        Fetcher::with_roots(AGENT, &["localhost"], self.roots.clone())
            .any_port()
            // Generous: on Windows `localhost` tries `::1` first, and being
            // refused there takes a couple of seconds.
            .timeouts(Duration::from_secs(20), Duration::from_secs(60))
    }

    fn catalog(&self) -> Catalog {
        Catalog::with(
            self.fetcher(),
            &self.url("/mc/game/version_manifest_v2.json"),
            &self.url(""),
        )
    }

    fn hits_for(&self, path: &str) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|h| h.path == path)
            .count()
    }
}

/// Starts a server; `routes` is given its port, so replies can point back at it.
async fn start(routes: impl FnOnce(u16) -> HashMap<String, Reply>) -> Site {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let routes = Arc::new(routes(port));
    let hits = Arc::new(Mutex::new(Vec::new()));
    let log = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, routes, log) = (acceptor.clone(), routes.clone(), log.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let (routes, log) = (routes.clone(), log.clone());
                    async move {
                        let path = request.uri().path().to_string();
                        log.lock().unwrap().push(Hit {
                            path: path.clone(),
                            user_agent: request
                                .headers()
                                .get(header::USER_AGENT)
                                .and_then(|v| v.to_str().ok())
                                .map(String::from),
                        });
                        Ok::<_, Infallible>(respond(routes.get(&path)))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Site { port, roots, hits }
}

fn respond(reply: Option<&Reply>) -> Response<BoxBody<Bytes, Infallible>> {
    let full = |bytes: Vec<u8>| Full::new(Bytes::from(bytes)).boxed();
    let builder = Response::builder();
    match reply {
        None => builder.status(404).body(full(vec![])),
        Some(Reply::Json(text)) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(full(text.clone().into_bytes())),
        Some(Reply::Bytes(bytes)) => builder.body(full(bytes.clone())),
        Some(Reply::Chunked(pieces)) => {
            let frames: Vec<Result<Frame<Bytes>, Infallible>> = pieces
                .iter()
                .map(|p| Ok(Frame::data(Bytes::from(p.clone()))))
                .collect();
            builder.body(StreamBody::new(stream::iter(frames)).boxed())
        }
        Some(Reply::Status(code)) => builder
            .status(StatusCode::from_u16(*code).unwrap())
            .body(full(vec![])),
        Some(Reply::Redirect(to)) => builder
            .status(302)
            .header(header::LOCATION, to)
            .body(full(vec![])),
    }
    .unwrap()
}

fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Mojang's side: a manifest, one version with a server, one without.
fn mojang(port: u16) -> HashMap<String, Reply> {
    let base = format!("https://localhost:{port}");
    let with_server = serde_json::json!({
        "id": "1.21.4",
        "javaVersion": {"component": "java-runtime-delta", "majorVersion": 21},
        "downloads": {
            "client": {"sha1": "x", "size": 1, "url": format!("{base}/obj/client.jar")},
            "server": {"sha1": sha1_hex(JAR), "size": JAR.len(), "url": format!("{base}/obj/server.jar")}
        }
    })
    .to_string();
    let without_server = serde_json::json!({
        "id": "1.20.1",
        "downloads": {"client": {"sha1": "x", "size": 1, "url": format!("{base}/obj/client.jar")}}
    })
    .to_string();
    let manifest = serde_json::json!({
        "latest": {"release": "1.21.4", "snapshot": "1.21.5-pre1"},
        "versions": [
            {"id": "1.21.5-pre1", "type": "snapshot", "url": format!("{base}/v/pre.json"), "sha1": "unused"},
            {"id": "1.21.4", "type": "release", "url": format!("{base}/v/1.21.4.json"), "sha1": sha1_hex(with_server.as_bytes())},
            {"id": "1.20.1", "type": "release", "url": format!("{base}/v/1.20.1.json"), "sha1": sha1_hex(without_server.as_bytes())},
            {"id": "b1.7.3", "type": "old_beta", "url": format!("{base}/v/old.json"), "sha1": "unused"}
        ]
    })
    .to_string();
    HashMap::from([
        (
            "/mc/game/version_manifest_v2.json".into(),
            Reply::Json(manifest),
        ),
        ("/v/1.21.4.json".into(), Reply::Json(with_server)),
        ("/v/1.20.1.json".into(), Reply::Json(without_server)),
        ("/obj/server.jar".into(), Reply::Bytes(JAR.to_vec())),
    ])
}

#[tokio::test]
async fn vanilla_lists_releases_newest_first_and_snapshots_only_when_asked() {
    let site = start(mojang).await;
    let catalog = site.catalog();
    let releases = catalog.versions(Software::Vanilla, false).await.unwrap();
    let ids: Vec<&str> = releases.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, ["1.21.4", "1.20.1"]);
    assert!(releases.iter().all(|v| v.kind == Kind::Release));
    let all = catalog.versions(Software::Vanilla, true).await.unwrap();
    assert_eq!(all[0].id, "1.21.5-pre1");
    assert_eq!(all[0].kind, Kind::Snapshot);
    assert_eq!(all.len(), 3, "old betas are never offered");
}

#[tokio::test]
async fn a_version_list_is_not_asked_for_again_within_ten_minutes() {
    let site = start(mojang).await;
    let catalog = site.catalog();
    for _ in 0..3 {
        catalog.versions(Software::Vanilla, false).await.unwrap();
    }
    assert_eq!(site.hits_for("/mc/game/version_manifest_v2.json"), 1);
    // A different question is a different list.
    catalog.versions(Software::Vanilla, true).await.unwrap();
    assert_eq!(site.hits_for("/mc/game/version_manifest_v2.json"), 2);
}

#[tokio::test]
async fn a_vanilla_server_is_downloaded_checked_and_put_in_place() {
    let site = start(mojang).await;
    let catalog = site.catalog();
    let dir = tempfile::tempdir().unwrap();
    let resolved = catalog.resolve(Software::Vanilla, "1.21.4").await.unwrap();
    assert_eq!(resolved.java_major, Some(21));
    let done = catalog
        .install(&resolved, dir.path(), "server.jar")
        .await
        .unwrap();
    assert_eq!(std::fs::read(dir.path().join("server.jar")).unwrap(), JAR);
    assert_eq!(done.size, JAR.len() as u64);
    assert_eq!(done.sha256, sha256_hex(JAR));
    assert!(done.previous.is_none());
    // Nothing is left over from the download.
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["server.jar"]);

    // Installing again keeps the one it replaces.
    std::fs::write(dir.path().join("server.jar"), b"old").unwrap();
    let again = catalog
        .install(&resolved, dir.path(), "server.jar")
        .await
        .unwrap();
    assert_eq!(
        again.previous.as_deref(),
        Some(dir.path().join("server.jar.previous").as_path())
    );
    assert_eq!(
        std::fs::read(dir.path().join("server.jar.previous")).unwrap(),
        b"old"
    );
    assert_eq!(std::fs::read(dir.path().join("server.jar")).unwrap(), JAR);
}

#[tokio::test]
async fn a_version_that_is_not_there_or_has_no_server_is_explained() {
    let site = start(mojang).await;
    let catalog = site.catalog();
    let missing = catalog
        .resolve(Software::Vanilla, "9.9.9")
        .await
        .unwrap_err();
    assert!(
        matches!(&missing, Error::Data(why) if why.contains("no version 9.9.9")),
        "{missing}"
    );
    let none = catalog
        .resolve(Software::Vanilla, "1.20.1")
        .await
        .unwrap_err();
    assert!(
        matches!(&none, Error::Data(why) if why.contains("no server")),
        "{none}"
    );
}

#[tokio::test]
async fn a_file_that_does_not_match_its_checksum_is_never_installed() {
    let mut other = JAR.to_vec();
    other[0] ^= 1; // the same size, different bytes
    let site = start(|port| {
        let mut routes = mojang(port);
        routes.insert("/obj/server.jar".into(), Reply::Bytes(other.clone()));
        routes
    })
    .await;
    let catalog = site.catalog();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("server.jar"), b"good old jar").unwrap();
    let resolved = catalog.resolve(Software::Vanilla, "1.21.4").await.unwrap();
    let error = catalog
        .install(&resolved, dir.path(), "server.jar")
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Checksum), "{error}");
    // The jar that was there is untouched and nothing else is left.
    assert_eq!(
        std::fs::read(dir.path().join("server.jar")).unwrap(),
        b"good old jar"
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn a_download_bigger_than_promised_is_stopped() {
    let site = start(|port| {
        let mut routes = mojang(port);
        // Longer than the size Mojang's description gave, with no length up front.
        routes.insert(
            "/obj/server.jar".into(),
            Reply::Chunked(vec![vec![b'x'; 20], vec![b'y'; 20]]),
        );
        routes.insert("/obj/big.jar".into(), Reply::Bytes(vec![0; 1000]));
        routes
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let to = dir.path().join("out");
    let fetcher = site.fetcher();
    let expect = Expect {
        size: Some(10),
        sum: Sum::Sha256("0".repeat(64)),
    };
    // Too long by its own header.
    let error = fetcher
        .download(&site.url("/obj/big.jar"), &to, 1 << 20, &expect)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::TooBig), "{error}");
    // Too long as it arrives.
    let error = fetcher
        .download(&site.url("/obj/server.jar"), &to, 1 << 20, &expect)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::TooBig), "{error}");
    assert!(!to.exists(), "a stopped download leaves nothing");
    // And the overall cap holds whatever the description says.
    let error = fetcher
        .download(
            &site.url("/obj/big.jar"),
            &to,
            100,
            &Expect {
                size: None,
                sum: Sum::Sha256("0".repeat(64)),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::TooBig), "{error}");
}

#[tokio::test]
async fn only_https_to_allowed_hosts_on_the_standard_port_is_used() {
    let site = start(mojang).await;
    let fetcher = site.fetcher();
    for url in [
        "http://localhost/x",
        "https://example.com/x",
        "https://localhost.evil.test/x",
        "https://user@localhost/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "ftp://localhost/x",
        "not an address",
    ] {
        let error = fetcher.get_bytes(url, 1000).await.unwrap_err();
        assert!(matches!(error, Error::Url(_)), "{url}: {error}");
    }
    // Without the test's allowance for odd ports, even the right host is refused.
    let strict = Fetcher::with_roots(AGENT, &["localhost"], site.roots.clone());
    let error = strict
        .get_bytes(&site.url("/obj/server.jar"), 1000)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Url(why) if why.contains("port")),
        "{error}"
    );
    // A host is allowed by suffix only at a dot.
    let suffix = Fetcher::with_roots(AGENT, &[".mojang.com"], site.roots.clone());
    for url in ["https://evilmojang.com/x", "https://mojang.com.evil.test/x"] {
        assert!(
            matches!(suffix.get_bytes(url, 10).await, Err(Error::Url(_))),
            "{url}"
        );
    }
}

#[tokio::test]
async fn a_redirect_is_followed_only_to_a_host_that_is_allowed() {
    let site = start(|port| {
        let mut routes = mojang(port);
        routes.insert("/go".into(), Reply::Redirect("/obj/server.jar".into()));
        routes.insert(
            "/away".into(),
            Reply::Redirect("https://example.com/obj/server.jar".into()),
        );
        routes.insert(
            "/plain".into(),
            Reply::Redirect("http://localhost/x".into()),
        );
        routes.insert("/loop".into(), Reply::Redirect("/loop".into()));
        routes
    })
    .await;
    let fetcher = site.fetcher();
    assert_eq!(
        fetcher.get_bytes(&site.url("/go"), 1000).await.unwrap(),
        JAR
    );
    for path in ["/away", "/plain"] {
        let error = fetcher.get_bytes(&site.url(path), 1000).await.unwrap_err();
        assert!(matches!(error, Error::Url(_)), "{path}: {error}");
    }
    let error = fetcher
        .get_bytes(&site.url("/loop"), 1000)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Network(why) if why.contains("redirects")),
        "{error}"
    );
}

#[tokio::test]
async fn a_server_that_answers_with_an_error_is_an_error() {
    let site = start(|port| {
        let mut routes = mojang(port);
        routes.insert("/boom".into(), Reply::Status(503));
        routes
    })
    .await;
    let fetcher = site.fetcher();
    assert!(matches!(
        fetcher.get_bytes(&site.url("/boom"), 10).await,
        Err(Error::Status(503))
    ));
    assert!(matches!(
        fetcher.get_bytes(&site.url("/nothing"), 10).await,
        Err(Error::Status(404))
    ));
    // A certificate nobody trusts is not accepted.
    let stranger = Fetcher::with_roots(AGENT, &["localhost"], RootCertStore::empty()).any_port();
    let error = stranger
        .get_bytes(&site.url("/obj/server.jar"), 1000)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Network(_)), "{error}");
}

#[tokio::test]
async fn every_request_says_who_is_asking() {
    let site = start(mojang).await;
    let catalog = site.catalog();
    catalog.resolve(Software::Vanilla, "1.21.4").await.unwrap();
    let hits = site.hits.lock().unwrap();
    assert!(hits.len() >= 2);
    assert!(
        hits.iter().all(|h| h.user_agent.as_deref() == Some(AGENT)),
        "PaperMC refuses a request without one"
    );
}

#[tokio::test]
async fn a_description_that_was_changed_is_refused() {
    let site = start(|port| {
        let mut routes = mojang(port);
        // The manifest's checksum is for the real description, not this.
        routes.insert(
            "/v/1.21.4.json".into(),
            Reply::Json(r#"{"id":"1.21.4","downloads":{"server":{"sha1":"00","size":1,"url":"https://localhost/x"}}}"#.into()),
        );
        routes
    })
    .await;
    let error = site
        .catalog()
        .resolve(Software::Vanilla, "1.21.4")
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Checksum), "{error}");
}

/// PaperMC's side.
fn paper(port: u16) -> HashMap<String, Reply> {
    let base = format!("https://localhost:{port}");
    let builds = |version: &str, channels: &[&str]| {
        let list: Vec<_> = channels
            .iter()
            .enumerate()
            .map(|(i, channel)| {
                let name = format!("paper-{version}-{}.jar", 200 - i);
                serde_json::json!({
                    "id": 200 - i,
                    "channel": channel,
                    "downloads": {
                        "server:default": {
                            "name": name,
                            "url": format!("{base}/data/{name}"),
                            "checksums": {"sha256": sha256_hex(JAR)},
                            "size": JAR.len()
                        }
                    }
                })
            })
            .collect();
        Reply::Json(serde_json::Value::Array(list).to_string())
    };
    HashMap::from([
        (
            "/v3/projects/paper".into(),
            // Groups in no particular order, a year-style version, a pre-release.
            Reply::Json(
                r#"{"project":{"id":"paper"},"versions":{"1.20":["1.20.6","1.20.4"],"26.1":["26.1"],"1.21":["1.21.5-pre1","1.21.4","1.21.1"]}}"#.into(),
            ),
        ),
        ("/v3/projects/paper/versions/1.21.4/builds".into(), builds("1.21.4", &["ALPHA", "STABLE", "STABLE"])),
        ("/v3/projects/paper/versions/1.21.1/builds".into(), builds("1.21.1", &["ALPHA", "BETA"])),
        (
            "/v3/projects/paper/versions/1.20.4/builds".into(),
            Reply::Json(r#"{"ok":false,"message":"Version not found"}"#.into()),
        ),
        ("/data/paper-1.21.4-199.jar".into(), Reply::Bytes(JAR.to_vec())),
    ])
}

#[tokio::test]
async fn paper_versions_are_ordered_by_number_not_by_group_name() {
    let site = start(paper).await;
    let catalog = site.catalog();
    let releases = catalog.versions(Software::Paper, false).await.unwrap();
    let ids: Vec<&str> = releases.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, ["26.1", "1.21.4", "1.21.1", "1.20.6", "1.20.4"]);
    let all = catalog.versions(Software::Paper, true).await.unwrap();
    let ids: Vec<&str> = all.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "26.1",
            "1.21.5-pre1",
            "1.21.4",
            "1.21.1",
            "1.20.6",
            "1.20.4"
        ]
    );
    assert_eq!(all[1].kind, Kind::Snapshot);
}

#[tokio::test]
async fn paper_uses_the_newest_stable_build_and_nothing_less() {
    let site = start(paper).await;
    let catalog = site.catalog();
    let resolved = catalog.resolve(Software::Paper, "1.21.4").await.unwrap();
    // 200 is ALPHA; the first STABLE is 199.
    assert_eq!(resolved.build.as_deref(), Some("199"));
    assert_eq!(resolved.file_name, "paper-1.21.4-199.jar");
    assert_eq!(resolved.expect.sum, Sum::Sha256(sha256_hex(JAR)));
    let dir = tempfile::tempdir().unwrap();
    catalog
        .install(&resolved, dir.path(), "server.jar")
        .await
        .unwrap();
    assert_eq!(std::fs::read(dir.path().join("server.jar")).unwrap(), JAR);

    let none = catalog
        .resolve(Software::Paper, "1.21.1")
        .await
        .unwrap_err();
    assert!(
        matches!(&none, Error::Data(why) if why.contains("no stable build")),
        "{none}"
    );
    let refused = catalog
        .resolve(Software::Paper, "1.20.4")
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, Error::Data(why) if why.contains("Version not found")),
        "{refused}"
    );
}

#[tokio::test]
async fn a_version_name_cannot_smuggle_anything_into_the_address() {
    let site = start(paper).await;
    let catalog = site.catalog();
    for bad in [
        "../../etc",
        "1.21.4/builds?x=",
        "1 2",
        "",
        &"1".repeat(60),
        "1.21.4#frag",
    ] {
        let error = catalog.resolve(Software::Paper, bad).await.unwrap_err();
        assert!(matches!(error, Error::Data(_)), "{bad:?}: {error}");
    }
    assert_eq!(
        site.hits_for("/v3/projects/paper/versions/1.21.4/builds"),
        0
    );
}

#[tokio::test]
async fn the_software_has_stable_ids() {
    assert_eq!(Software::parse("paper"), Some(Software::Paper));
    assert_eq!(Software::parse("vanilla"), Some(Software::Vanilla));
    assert_eq!(Software::parse("spigot"), None);
    assert_eq!(Software::Paper.id(), "paper");
    // A file name with a path in it is never written to.
    let site = start(mojang).await;
    let resolved = site
        .catalog()
        .resolve(Software::Vanilla, "1.21.4")
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    for name in ["", "../x.jar", "a/b.jar", "a\\b.jar"] {
        let error = site
            .catalog()
            .install(&resolved, dir.path(), name)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Io(_)), "{name:?}: {error}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
