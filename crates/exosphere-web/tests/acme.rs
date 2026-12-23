// SPDX-License-Identifier: AGPL-3.0-only
//! Ordering and renewing against a stand-in authority on this PC. It checks
//! the HTTP-01 answer on the panel's port and signs the request the panel
//! sends; it does not check request signatures.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use exosphere_web::acme::{due, ensure, Settings};
use exosphere_web::tls::Certificate;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, IsCa, Issuer, KeyPair,
};
use rustls::pki_types::CertificateSigningRequestDer;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DOMAIN: &str = "panel.example.com";
const DAY: Duration = Duration::from_secs(86_400);

#[derive(Default)]
struct Seen {
    accounts: usize,
    orders: usize,
    /// Refuse the HTTP-01 check.
    refuse: bool,
    checked: bool,
    failed: bool,
    chain: Option<String>,
}

#[derive(Clone)]
struct Ca {
    base: String,
    answer_at: SocketAddr,
    issuer: Arc<Issuer<'static, KeyPair>>,
    ca_pem: String,
    seen: Arc<Mutex<Seen>>,
}

fn reply(status: StatusCode, location: Option<String>, body: Value) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert("replay-nonce", "bm9uY2U".parse().unwrap());
    if let Some(l) = location {
        headers.insert("location", l.parse().unwrap());
    }
    (status, headers, Json(body))
}

/// The payload of a signed ACME request.
fn payload(body: &str) -> Value {
    let jws: Value = serde_json::from_str(body).unwrap();
    let bytes = URL_SAFE_NO_PAD
        .decode(jws["payload"].as_str().unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

impl Ca {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn challenge(&self) -> Value {
        let seen = self.seen.lock().unwrap();
        let status = match (seen.checked, seen.failed) {
            (true, _) => "valid",
            (_, true) => "invalid",
            _ => "pending",
        };
        json!({"type": "http-01", "url": self.url("/challenge"), "token": "the-token", "status": status})
    }

    fn order(&self) -> Value {
        let seen = self.seen.lock().unwrap();
        let status = if seen.chain.is_some() {
            "valid"
        } else if seen.failed {
            "invalid"
        } else if seen.checked {
            "ready"
        } else {
            "pending"
        };
        let mut order = json!({
            "status": status,
            "authorizations": [self.url("/authz")],
            "finalize": self.url("/finalize"),
        });
        if seen.chain.is_some() {
            order["certificate"] = json!(self.url("/certificate"));
        }
        order
    }
}

async fn new_account(State(ca): State<Ca>) -> impl IntoResponse {
    ca.seen.lock().unwrap().accounts += 1;
    reply(
        StatusCode::CREATED,
        Some(ca.url("/account/1")),
        json!({"status": "valid"}),
    )
}

async fn new_order(State(ca): State<Ca>, body: String) -> impl IntoResponse {
    assert_eq!(payload(&body)["identifiers"][0]["value"], DOMAIN);
    {
        let mut seen = ca.seen.lock().unwrap();
        seen.orders += 1;
        (seen.checked, seen.failed, seen.chain) = (false, false, None);
    }
    reply(StatusCode::CREATED, Some(ca.url("/order")), ca.order())
}

async fn authz(State(ca): State<Ca>) -> impl IntoResponse {
    let challenge = ca.challenge();
    let body = json!({
        "identifier": {"type": "dns", "value": DOMAIN},
        "status": challenge["status"],
        "challenges": [challenge],
    });
    reply(StatusCode::OK, None, body)
}

async fn fetch(at: SocketAddr, path: &str) -> Option<String> {
    let mut tcp = TcpStream::connect(at).await.ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\n\r\n");
    tcp.write_all(request.as_bytes()).await.ok()?;
    let mut response = String::new();
    tcp.read_to_string(&mut response).await.ok()?;
    let (head, body) = response.split_once("\r\n\r\n")?;
    head.starts_with("HTTP/1.1 200").then(|| body.to_string())
}

async fn challenge(State(ca): State<Ca>) -> impl IntoResponse {
    let got = fetch(ca.answer_at, "/.well-known/acme-challenge/the-token").await;
    // The answer is the token, a dot and the account key's thumbprint.
    let right = got.is_some_and(|b| b.starts_with("the-token.") && b.len() > 40);
    {
        let mut seen = ca.seen.lock().unwrap();
        seen.checked = right && !seen.refuse;
        seen.failed = !seen.checked;
    }
    reply(StatusCode::OK, None, ca.challenge())
}

async fn order(State(ca): State<Ca>) -> impl IntoResponse {
    reply(StatusCode::OK, None, ca.order())
}

async fn finalize(State(ca): State<Ca>, body: String) -> impl IntoResponse {
    let csr = URL_SAFE_NO_PAD
        .decode(payload(&body)["csr"].as_str().unwrap())
        .unwrap();
    let mut request =
        CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(csr))
            .unwrap();
    // Valid for 90 days from 1 January 2030, so tests can choose "now".
    request.params.not_before = rcgen::date_time_ymd(2030, 1, 1);
    request.params.not_after = rcgen::date_time_ymd(2030, 4, 1);
    let leaf = request.signed_by(&ca.issuer).unwrap();
    ca.seen.lock().unwrap().chain = Some(format!("{}{}", leaf.pem(), ca.ca_pem));
    reply(StatusCode::OK, Some(ca.url("/order")), ca.order())
}

async fn certificate(State(ca): State<Ca>) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert("replay-nonce", "bm9uY2U".parse().unwrap());
    (headers, ca.seen.lock().unwrap().chain.clone().unwrap())
}

async fn free_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

/// Starts the authority (over HTTPS, as the client insists) and returns it
/// with the settings that point the panel at it.
async fn start(dir: &Path) -> (Ca, Settings) {
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(params, ca_key);

    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    let (root, cert, key) = (dir.join("root.pem"), dir.join("ca.pem"), dir.join("ca.key"));
    std::fs::write(&root, ca_cert.pem()).unwrap();
    std::fs::write(&cert, server.pem()).unwrap();
    std::fs::write(&key, server_key.serialize_pem()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let ca = Ca {
        base: base.clone(),
        answer_at: free_port().await,
        issuer: Arc::new(issuer),
        ca_pem: ca_cert.pem(),
        seen: Arc::default(),
    };
    let directory = json!({
        "newNonce": ca.url("/nonce"),
        "newAccount": ca.url("/account"),
        "newOrder": ca.url("/orders"),
    });
    let app = Router::new()
        .route("/directory", get(move || async move { Json(directory) }))
        .route(
            "/nonce",
            get(|| async { reply(StatusCode::OK, None, Value::Null) }),
        )
        .route("/account", post(new_account))
        .route("/orders", post(new_order))
        .route("/authz", post(authz))
        .route("/challenge", post(challenge))
        .route("/order", post(order))
        .route("/finalize", post(finalize))
        .route("/certificate", post(certificate))
        .with_state(ca.clone());
    let tls = Certificate::new(cert, key).unwrap();
    tokio::spawn(exosphere_web::tls::serve(listener, app, tls));
    let settings = Settings {
        domain: DOMAIN.into(),
        directory: format!("{base}/directory"),
        root: Some(root),
        http: ca.answer_at,
        folder: dir.join("acme"),
    };
    (ca, settings)
}

fn waiting(s: &Settings) -> Arc<Certificate> {
    Certificate::waiting(s.certificate_file(), s.key_file())
}

/// A time `days` into 2030, the year of the certificates the authority signs.
fn day(days: u32) -> SystemTime {
    // 2030-01-01T00:00:00Z
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_893_456_000) + DAY * days
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_ordered_kept_and_renewed_when_due() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, settings) = start(tmp.path()).await;
    let certificate = waiting(&settings);
    assert!(!certificate.ready());

    assert_eq!(ensure(&settings, &certificate, day(1)).await, Ok(true));
    assert!(certificate.ready());
    // Port 80 is closed again.
    TcpListener::bind(settings.http).await.unwrap();
    #[cfg(unix)]
    for file in [settings.key_file(), settings.folder.join("account.json")] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Still there after a restart, and not ordered again before two thirds.
    let certificate = waiting(&settings);
    assert!(certificate.ready());
    assert_eq!(ensure(&settings, &certificate, day(59)).await, Ok(false));
    assert_eq!(ensure(&settings, &certificate, day(61)).await, Ok(true));
    let seen = ca.seen.lock().unwrap();
    assert_eq!((seen.accounts, seen.orders), (1, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_check_keeps_what_was_there() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, settings) = start(tmp.path()).await;
    let certificate = waiting(&settings);

    ca.seen.lock().unwrap().refuse = true;
    let e = ensure(&settings, &certificate, day(1)).await.unwrap_err();
    assert!(e.contains("port 80"), "{e}");
    assert!(!certificate.ready() && !settings.certificate_file().exists());

    ca.seen.lock().unwrap().refuse = false;
    assert_eq!(ensure(&settings, &certificate, day(1)).await, Ok(true));
    let kept = std::fs::read(settings.certificate_file()).unwrap();

    ca.seen.lock().unwrap().refuse = true;
    ensure(&settings, &certificate, day(61)).await.unwrap_err();
    assert!(certificate.ready());
    assert_eq!(std::fs::read(settings.certificate_file()).unwrap(), kept);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taken_port_is_said_and_nothing_is_asked_of_the_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, settings) = start(tmp.path()).await;
    let _taken = TcpListener::bind(settings.http).await.unwrap();
    let e = ensure(&settings, &waiting(&settings), day(1))
        .await
        .unwrap_err();
    assert!(e.contains("cannot listen"), "{e}");
    assert_eq!(ca.seen.lock().unwrap().orders, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_domain_or_a_damaged_pair_is_ordered_afresh() {
    let tmp = tempfile::tempdir().unwrap();
    let (_ca, settings) = start(tmp.path()).await;
    ensure(&settings, &waiting(&settings), day(1))
        .await
        .unwrap();
    assert!(!due(&settings, day(1)));

    let mut other = settings.clone();
    other.domain = "other.example.com".into();
    assert!(due(&other, day(1)));
    let mut elsewhere = settings.clone();
    elsewhere.directory = "https://elsewhere.example/directory".into();
    assert!(due(&elsewhere, day(1)));

    std::fs::write(settings.key_file(), "not a key").unwrap();
    assert!(due(&settings, day(1)));
}
