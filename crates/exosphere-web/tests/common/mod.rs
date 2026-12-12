// SPDX-License-Identifier: AGPL-3.0-only
//! Shared test harness: drives the real routers in-process, the way a browser
//! would (cookies, headers, JSON bodies). Nothing here touches the network.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use exosphere_auth::totp::{self, Secret};
use exosphere_core::limits::HostBudget;
use exosphere_mail::MemoryMailer;
use exosphere_store::{Auth, AuthConfig, Store};
use exosphere_web::{admin_router, public_router, shared_with_mailer, Shared, WebConfig};
use serde_json::{json, Value};
use tower::ServiceExt;

pub const T0: u64 = 1_800_000_000;
pub const PW: &str = "correct horse battery staple";
pub const ADMIN_ADDR: &str = "127.0.0.1:8745";
pub const PUBLIC_HOST: &str = "panel.example.com";
pub const BUDGET: HostBudget = HostBudget {
    total_memory_mib: 28 * 1024,
    reserved_memory_mib: 4 * 1024,
    cpu_cores: 12,
    disk_gib: 400,
};

pub struct World {
    pub shared: Arc<Shared>,
    pub clock: Arc<AtomicU64>,
    pub mailer: Arc<MemoryMailer>,
}

impl World {
    pub fn new(cfg: WebConfig) -> World {
        let clock = Arc::new(AtomicU64::new(T0));
        let c = clock.clone();
        let auth = Auth::new(Store::open_in_memory().unwrap(), AuthConfig::default());
        let mailer = Arc::new(MemoryMailer::new());
        World {
            shared: shared_with_mailer(auth, cfg, mailer.clone(), move || c.load(Ordering::SeqCst)),
            clock,
            mailer,
        }
    }

    pub fn default() -> World {
        World::new(WebConfig {
            public_hosts: vec![PUBLIC_HOST.into()],
            secure_cookies: true,
            trust_forwarded_for: false,
            budget: Some(BUDGET),
        })
    }

    pub fn advance(&self, secs: u64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    pub fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    pub fn public(&self) -> Site {
        Site::new(
            public_router(self.shared.clone()),
            PUBLIC_HOST,
            "203.0.113.7:4000",
        )
    }

    pub fn admin(&self) -> Site {
        Site::new(
            admin_router(self.shared.clone(), ADMIN_ADDR.parse().unwrap()),
            ADMIN_ADDR,
            "127.0.0.1:5000",
        )
    }
}

pub struct Site {
    pub router: Router,
    pub host: String,
    pub peer: SocketAddr,
    pub jar: BTreeMap<String, String>,
    pub csrf: String,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Site {
    pub fn new(router: Router, host: &str, peer: &str) -> Site {
        Site {
            router,
            host: host.into(),
            peer: peer.parse().unwrap(),
            jar: BTreeMap::new(),
            csrf: String::new(),
        }
    }

    pub fn request(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Reply {
        let scheme = if self.host == PUBLIC_HOST {
            "https"
        } else {
            "http"
        };
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", &self.host);
        let mut has_origin = false;
        for (k, v) in extra {
            if *k == "origin" {
                has_origin = true;
            }
            if !v.is_empty() {
                b = b.header(*k, *v);
            }
        }
        if method != Method::GET && !has_origin {
            b = b.header("origin", format!("{scheme}://{}", self.host));
        }
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            b = b.header("cookie", c.join("; "));
        }
        let body = match body {
            Some(v) => {
                if !extra.iter().any(|(k, _)| *k == "content-type") {
                    b = b.header("content-type", "application/json");
                }
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let mut req = b.body(body).unwrap();
        req.extensions_mut().insert(ConnectInfo(self.peer));
        let resp = futures_block(self.router.clone().oneshot(req)).unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = futures_block(axum::body::to_bytes(body, 1 << 20)).unwrap();
        for sc in parts.headers.get_all("set-cookie") {
            let sc = sc.to_str().unwrap();
            let (pair, attrs) = sc.split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") || value.is_empty() {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.into(), value.into());
            }
        }
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    pub fn get(&mut self, path: &str) -> Reply {
        self.request(Method::GET, path, None, &[])
    }

    pub fn post(&mut self, path: &str, body: Value) -> Reply {
        self.request(Method::POST, path, Some(body), &[])
    }

    /// POST with the CSRF header a signed-in page would send.
    pub fn post_csrf(&mut self, path: &str, body: Value) -> Reply {
        let c = self.csrf.clone();
        self.request(Method::POST, path, Some(body), &[("x-csrf-token", &c)])
    }

    pub fn has_cookie(&self, fragment: &str) -> bool {
        self.jar.keys().any(|k| k.contains(fragment))
    }
}

pub fn futures_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

pub fn code_at(secret_b32: &str, now: u64) -> String {
    let s = Secret::from_base32(secret_b32).unwrap();
    format!("{:06}", totp::hotp(&s, totp::step_at(now), 6))
}

/// First-run setup and the administrator's own 2FA enrolment, on the admin door.
/// Returns the admin's Site (signed in), 2FA secret and recovery codes.
pub fn bootstrap(w: &World) -> (Site, String, Vec<String>) {
    let mut admin = w.admin();
    assert_eq!(
        admin
            .post("/api/setup", json!({"username": "boss", "password": PW}))
            .status,
        StatusCode::CREATED
    );
    let r = admin.post("/api/login", json!({"username": "boss", "password": PW}));
    assert_eq!(r.body["status"], "must_enroll");
    let r = admin.post("/api/2fa/start", json!({}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let secret = r.body["secret"].as_str().unwrap().to_string();
    assert!(r.body["otpauth_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));
    let r = admin.post(
        "/api/2fa/confirm",
        json!({"code": code_at(&secret, w.now())}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["signed_in"], true);
    let codes: Vec<String> = r.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    admin.csrf = r.body["csrf"].as_str().unwrap().to_string();
    (admin, secret, codes)
}

pub fn make_user(admin: &mut Site, name: &str) -> i64 {
    let r = admin.post_csrf(
        "/api/admin/users",
        json!({"username": name, "password": PW}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    r.body["id"].as_i64().unwrap()
}

pub fn login_user(w: &World, name: &str) -> Site {
    let mut p = w.public();
    let r = p.post("/api/login", json!({"username": name, "password": PW}));
    assert_eq!(r.body["status"], "signed_in", "{:?}", r.body);
    p.csrf = r.body["csrf"].as_str().unwrap().into();
    p
}

pub fn new_server(admin: &mut Site, id: &str, owner: Option<&str>) -> Reply {
    admin.post_csrf(
        "/api/admin/servers",
        json!({"id": id, "name": format!("Server {id}"), "kind": "java", "memory_mib": 4096, "cpu_cores": 2, "disk_gib": 20, "owner": owner}),
    )
}

/// Admin, alice (owner of "survival"), bob (nothing yet), carol (nothing yet).
pub fn with_server(w: &World) -> Site {
    let (mut admin, ..) = bootstrap(w);
    for n in ["alice", "bob", "carol"] {
        make_user(&mut admin, n);
    }
    let r = new_server(&mut admin, "survival", Some("alice"));
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    admin
}
