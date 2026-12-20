// SPDX-License-Identifier: AGPL-3.0-only
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::routing::get;
use axum::Router;
use exosphere_web::tls::{serve, serve_until, Certificate};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

/// Writes a new self-signed certificate for `localhost`; returns it as DER.
fn make(cert: &Path, key: &Path) -> CertificateDer<'static> {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(cert, made.cert.pem()).unwrap();
    std::fs::write(key, made.signing_key.serialize_pem()).unwrap();
    made.cert.der().clone()
}

/// An HTTPS connection that trusts only `trusted`.
async fn connect(
    address: std::net::SocketAddr,
    trusted: &CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(address)
        .await
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from("localhost").unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())
}

/// Asks for `/` over HTTPS, trusting only `trusted`. The reply text, or why not.
async fn fetch(
    address: std::net::SocketAddr,
    trusted: &CertificateDer<'static>,
) -> Result<String, String> {
    let mut tls = connect(address, trusted).await?;
    let ask = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    tls.write_all(ask.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reply = String::new();
    tls.read_to_string(&mut reply)
        .await
        .map_err(|e| e.to_string())?;
    Ok(reply)
}

#[tokio::test(flavor = "multi_thread")]
async fn https_is_served_and_a_renewed_certificate_is_picked_up() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    let first = make(&cert, &key);
    let certificate = Certificate::new(cert.clone(), key.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route("/", get(|| async { "hello" }));
    tokio::spawn(serve(listener, app, certificate.clone()));

    let reply = fetch(address, &first).await.unwrap();
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("hello"),
        "{reply}"
    );

    // Plain HTTP on the same port gets nothing useful.
    let mut plain = TcpStream::connect(address).await.unwrap();
    plain
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), plain.read_to_end(&mut got)).await;
    assert!(!String::from_utf8_lossy(&got).contains("hello"));

    // Not changed: nothing to do. A broken pair is refused and the old one stays.
    assert!(!certificate.reload_if_changed().unwrap());
    std::fs::write(&cert, "not a certificate").unwrap();
    assert!(certificate.reload_if_changed().is_err());
    assert!(fetch(address, &first).await.is_ok());

    // A renewed pair is used from the next connection on.
    let second = make(&cert, &key);
    for p in [&cert, &key] {
        let file = std::fs::File::options().write(true).open(p).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(60))
            .unwrap();
    }
    assert!(certificate.reload_if_changed().unwrap());
    assert!(fetch(address, &second).await.is_ok());
    assert!(
        fetch(address, &first).await.is_err(),
        "the old certificate is still served"
    );
}

#[test]
fn a_missing_or_mismatched_pair_is_refused_at_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a.pem"), dir.path().join("a.key"));
    assert!(Certificate::new(a.clone(), b.clone()).is_err());
    make(&a, &b);
    let (c, d) = (dir.path().join("c.pem"), dir.path().join("c.key"));
    make(&c, &d);
    assert!(
        Certificate::new(a, d).is_err(),
        "a key from another certificate"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_lets_a_request_under_way_finish_and_closes_the_idle() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    let trusted = make(&cert, &key);
    let certificate = Certificate::new(cert, key).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/slow",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            "finished"
        }),
    );
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(serve_until(listener, app, certificate, stopped));

    // One connection sits idle after a request; another is in the middle of one.
    let mut idle = connect(address, &trusted).await.unwrap();
    idle.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await; // the idle one was answered
    let mut sent = [0; 4096];
    assert!(idle.read(&mut sent).await.unwrap() > 0);

    let mut slow = connect(address, &trusted).await.unwrap();
    slow.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await; // now it is under way
    stop.send(true).unwrap();

    let mut reply = String::new();
    slow.read_to_string(&mut reply).await.unwrap();
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("finished"),
        "{reply}"
    );
    // The idle connection is closed, and the server is done.
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), idle.read_to_end(&mut rest)).await;
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server returned")
        .unwrap()
        .unwrap();
    // And it takes no new connections.
    assert!(fetch(address, &trusted).await.is_err());
}
