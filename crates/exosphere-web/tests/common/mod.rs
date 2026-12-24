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
use exosphere_agent::AgentLink;
use exosphere_auth::totp::{self, Secret};
use exosphere_core::limits::HostBudget;
use exosphere_mail::MemoryMailer;
use exosphere_store::{Auth, AuthConfig, Store};
use exosphere_web::{
    admin_router, public_router, shared_with_agent, shared_with_mailer, shared_with_service_agent,
    Shared, WebConfig,
};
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

    /// Like `new`, but with a chosen agent in place of the real one.
    pub fn with_agent(cfg: WebConfig, agent: Arc<dyn AgentLink>) -> World {
        let clock = Arc::new(AtomicU64::new(T0));
        let c = clock.clone();
        let auth = Auth::new(Store::open_in_memory().unwrap(), AuthConfig::default());
        let mailer = Arc::new(MemoryMailer::new());
        World {
            shared: shared_with_agent(auth, cfg, mailer.clone(), Some(agent), move || {
                c.load(Ordering::SeqCst)
            }),
            clock,
            mailer,
        }
    }

    /// Like `with_agent`, but the database is a file under `dir`, so a test can
    /// read the audit log afterwards with [`audit_actions`].
    pub fn with_agent_and_file_db(
        dir: &std::path::Path,
        cfg: WebConfig,
        agent: Arc<dyn AgentLink>,
    ) -> World {
        let clock = Arc::new(AtomicU64::new(T0));
        let c = clock.clone();
        let key = exosphere_store::load_or_create_key(&dir.join("panel.key")).unwrap();
        let auth = Auth::new(
            Store::open(&dir.join("panel.db"), key).unwrap(),
            AuthConfig::default(),
        );
        let mailer = Arc::new(MemoryMailer::new());
        World {
            shared: shared_with_agent(auth, cfg, mailer.clone(), Some(agent), move || {
                c.load(Ordering::SeqCst)
            }),
            clock,
            mailer,
        }
    }

    /// Like `with_agent_and_file_db`, but the agent also runs the servers, as
    /// the installed service does.
    pub fn with_service_and_file_db(
        dir: &std::path::Path,
        cfg: WebConfig,
        agent: Arc<dyn AgentLink>,
    ) -> World {
        let clock = Arc::new(AtomicU64::new(T0));
        let c = clock.clone();
        let key = exosphere_store::load_or_create_key(&dir.join("panel.key")).unwrap();
        let auth = Auth::new(
            Store::open(&dir.join("panel.db"), key).unwrap(),
            AuthConfig::default(),
        );
        let mailer = Arc::new(MemoryMailer::new());
        World {
            shared: shared_with_service_agent(auth, cfg, mailer.clone(), agent, move || {
                c.load(Ordering::SeqCst)
            }),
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
            ..Default::default()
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

#[derive(Clone)]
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
    /// The response body as sent, for downloads.
    pub raw: Vec<u8>,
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
        let payload = body.map(|v| (v.to_string().into_bytes(), true));
        self.request_payload(method, path, payload, extra)
    }

    /// A request with a raw body (an upload or an editor save) and the CSRF header.
    pub fn put_raw_csrf(&mut self, path: &str, data: Vec<u8>) -> Reply {
        let c = self.csrf.clone();
        self.request_payload(
            Method::PUT,
            path,
            Some((data, false)),
            &[
                ("x-csrf-token", &c),
                ("content-type", "application/octet-stream"),
            ],
        )
    }

    /// Like `put_raw_csrf` but without the CSRF header.
    pub fn put_raw(&mut self, path: &str, data: Vec<u8>) -> Reply {
        self.request_payload(
            Method::PUT,
            path,
            Some((data, false)),
            &[("content-type", "application/octet-stream")],
        )
    }

    /// `payload` is the body and whether it is JSON (which sets the content type).
    fn request_payload(
        &mut self,
        method: Method,
        path: &str,
        payload: Option<(Vec<u8>, bool)>,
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
        let body = match payload {
            Some((bytes, json)) => {
                if json && !extra.iter().any(|(k, _)| *k == "content-type") {
                    b = b.header("content-type", "application/json");
                }
                Body::from(bytes)
            }
            None => Body::empty(),
        };
        let mut req = b.body(body).unwrap();
        req.extensions_mut().insert(ConnectInfo(self.peer));
        let resp = futures_block(self.router.clone().oneshot(req)).unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = futures_block(axum::body::to_bytes(body, 16 << 20)).unwrap();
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
            raw: bytes.to_vec(),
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

/// A stand-in for `java`: prints "started", echoes every line as "got:<line>"
/// and exits when it reads "stop". Unix only.
#[cfg(unix)]
pub fn fake_java(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("fakejava.sh");
    std::fs::write(
        &p,
        "#!/bin/sh\necho started\nwhile read l; do\n  echo \"got:$l\"\n  [ \"$l\" = stop ] && exit 0\ndone\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// A world that can run servers: data under `dir/servers`, `fake_java`, and a
/// fast console re-check. `secure` picks cookie flavour; `hosts` pins Host.
#[cfg(unix)]
pub fn runtime_world(dir: &std::path::Path, secure: bool, hosts: Vec<String>) -> World {
    let mut rt = exosphere_web::RuntimeConfig::new(dir.join("servers"));
    rt.java = Some(fake_java(dir));
    rt.recheck = std::time::Duration::from_millis(100);
    World::new(WebConfig {
        public_hosts: hosts,
        secure_cookies: secure,
        budget: Some(BUDGET),
        runtime: Some(rt),
        ..Default::default()
    })
}

/// Puts the jar the fake java is "run" with into the server's folder.
#[cfg(unix)]
pub fn add_jar(dir: &std::path::Path, server: &str) {
    std::fs::write(dir.join("servers").join(server).join("server.jar"), b"jar").unwrap();
}

/// Owner adds (or replaces) a subuser's permissions.
pub fn grant(owner: &mut Site, user: &str, keys: &[&str]) {
    let r = owner.post_csrf(
        "/api/servers/survival/members",
        json!({"username": user, "permissions": keys, "confirm_high_impact": true}),
    );
    assert!(r.status.is_success(), "{:?} {:?}", r.status, r.body);
}

/// The actions in the audit log of a [`World::with_agent_and_file_db`] world,
/// read through a second connection to the same database file.
pub fn audit_actions(dir: &std::path::Path) -> Vec<String> {
    let key = exosphere_store::load_or_create_key(&dir.join("panel.key")).unwrap();
    let store = Store::open(&dir.join("panel.db"), key).unwrap();
    store
        .recent_audit(1000)
        .unwrap()
        .into_iter()
        .map(|e| e.action)
        .collect()
}
