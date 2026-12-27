// SPDX-License-Identifier: AGPL-3.0-only
//! The HTTP API for Exosphere Panel.
//!
//! There are two doors, built from the same code but separate routers:
//!
//! * **Public** (the internet): sign-in and account routes for ordinary users.
//!   Host administrators cannot sign in here at all.
//! * **Admin** (bound to `127.0.0.1` only, on the host PC): everything the
//!   public door has, plus first-run setup and user management.
//!
//! The admin routes do not exist on the public router, so there is nothing to
//! bypass with a forged header. Which door a request came through is decided
//! by which socket accepted it.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

mod account_mail;
mod panel;
pub use panel::PublicTls;
pub mod acme;
mod activity;
mod backups;
mod console;
mod files;
mod mail;
mod metrics;
mod network;
mod players;
mod power;
mod remote;
mod runtime;
mod schedule_runner;
mod schedules;
mod settings;
mod software;
mod startup;
pub mod tls;
mod ui;
pub use metrics::{
    load_metrics, metrics_tick, prune_metrics, remote_tick, run_metrics, save_metrics, Sampler,
};

/// Completes once `stop` has turned true. If its sender is gone without that,
/// it never completes: nothing asked the program to stop.
pub async fn stopped(mut stop: tokio::sync::watch::Receiver<bool>) {
    if stop.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

pub use runtime::RuntimeConfig;
pub use schedule_runner::{run_schedules, schedule_tick};
pub use schedules::parse_utc_offset;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::http::header::{CONTENT_TYPE, COOKIE, HOST, ORIGIN, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use exosphere_agent::{AgentLink, LocalAgent};
use exosphere_auth::password::MAX_BYTES as MAX_PASSWORD_BYTES;
use exosphere_auth::session::csrf_matches;
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ServerId};
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_core::perm::{Permission, PermissionSet};
use exosphere_mail::{Mailer, SmtpMailer};
use exosphere_software::Catalog;
use exosphere_store::{
    AdminError, Auth, LoginError, LoginOutcome, ServerError, ServerKind, SessionError, SessionInfo,
    StoreError, PENDING_SECONDS,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};

const MAX_BODY: usize = 16 * 1024;
const MAX_USERNAME: usize = 64;

#[derive(Debug, Clone, Default)]
pub struct WebConfig {
    /// `Host` header values the public door answers to (for example
    /// `panel.example.com`). Empty means any host; set it in production.
    pub public_hosts: Vec<String>,
    /// Mark cookies `Secure`. Turn on whenever the public door is reached over
    /// HTTPS (directly or through a proxy).
    pub secure_cookies: bool,
    /// Read the client address from `X-Forwarded-For`. Only enable behind a
    /// proxy you run, otherwise anyone can pick their own address.
    pub trust_forwarded_for: bool,
    /// What the host PC has to share out. Servers are refused when they would
    /// not fit. `None` disables server creation.
    pub budget: Option<HostBudget>,
    /// Where servers live and what runs them. `None` means this panel
    /// manages accounts and permissions but cannot start servers.
    pub runtime: Option<RuntimeConfig>,
    /// The ports servers may use (`--ports`). Empty: no port can be allocated.
    /// The agent applies the same list again before touching the firewall.
    pub ports: PortPolicy,
    /// The host's time zone as minutes east of UTC (`--utc-offset`): the
    /// times in a schedule's cron expression are read in it. Fixed, with no
    /// daylight-saving handling. Default 0 (UTC).
    pub schedule_utc_offset_minutes: i32,
    /// How to reach whoever runs this panel (`--contact`, a website or email
    /// address). PaperMC requires it in every request, so without it Paper is
    /// not offered.
    pub contact: Option<String>,
}

pub struct Shared {
    auth: Mutex<Auth>,
    /// Set once at startup when the public door serves HTTPS.
    pub public_tls: std::sync::OnceLock<PublicTls>,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
    mailer: Arc<dyn Mailer>,
    /// Creates server folders (and, later, accounts and firewall rules).
    /// `None` when no runtime is configured.
    agent: Option<Arc<dyn AgentLink>>,
    registry: runtime::Registry,
    sched: schedule_runner::State,
    metrics: metrics::History,
    /// One player-list edit at a time (each is read, change, write).
    players_lock: tokio::sync::Mutex<()>,
    /// Where server software comes from.
    software: std::sync::RwLock<Arc<Catalog>>,
    cfg: WebConfig,
}

impl Shared {
    fn catalog(&self) -> Arc<Catalog> {
        self.software
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Asks somewhere else for server software. For tests.
    pub fn use_catalog(&self, catalog: Catalog) {
        *self.software.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(catalog);
    }
}

pub fn shared(auth: Auth, cfg: WebConfig) -> Arc<Shared> {
    shared_with_clock(auth, cfg, system_clock)
}

/// Who the panel says it is when it downloads server software.
fn software_agent(cfg: &WebConfig) -> String {
    let name = concat!("Exosphere-Panel/", env!("CARGO_PKG_VERSION"));
    match &cfg.contact {
        Some(contact) => format!("{name} ({contact})"),
        None => name.to_string(),
    }
}

fn system_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Like [`shared`], with the server work done by the installed agent service.
pub fn shared_with_service(auth: Auth, cfg: WebConfig) -> Result<Arc<Shared>, String> {
    let agent = exosphere_agent::service_agent()?;
    Ok(shared_with_service_agent(
        auth,
        cfg,
        Arc::new(SmtpMailer),
        agent,
        system_clock,
    ))
}

/// Like [`shared_with_agent`], for an agent that also runs the servers, as the
/// installed service does (tests pass a recording one).
pub fn shared_with_service_agent(
    auth: Auth,
    cfg: WebConfig,
    mailer: Arc<dyn Mailer>,
    service: Arc<dyn AgentLink>,
    clock: impl Fn() -> u64 + Send + Sync + 'static,
) -> Arc<Shared> {
    let shared = shared_with_agent(auth, cfg, mailer, Some(service.clone()), clock);
    let _ = shared.registry.service.set(service);
    shared
}

pub fn shared_with_clock(
    auth: Auth,
    cfg: WebConfig,
    clock: impl Fn() -> u64 + Send + Sync + 'static,
) -> Arc<Shared> {
    shared_with_mailer(auth, cfg, Arc::new(SmtpMailer), clock)
}

/// Like [`shared_with_clock`] with a chosen mail sender (tests pass one that
/// keeps messages in memory).
pub fn shared_with_mailer(
    auth: Auth,
    cfg: WebConfig,
    mailer: Arc<dyn Mailer>,
    clock: impl Fn() -> u64 + Send + Sync + 'static,
) -> Arc<Shared> {
    let agent = cfg.runtime.as_ref().map(|rt| {
        let policy = AgentPolicy::new(cfg.ports.clone());
        Arc::new(LocalAgent::new(policy, rt.data_root.clone())) as Arc<dyn AgentLink>
    });
    shared_with_agent(auth, cfg, mailer, agent, clock)
}

/// Like [`shared_with_mailer`] with a chosen agent (tests pass a recording one).
pub fn shared_with_agent(
    auth: Auth,
    cfg: WebConfig,
    mailer: Arc<dyn Mailer>,
    agent: Option<Arc<dyn AgentLink>>,
    clock: impl Fn() -> u64 + Send + Sync + 'static,
) -> Arc<Shared> {
    Arc::new(Shared {
        public_tls: Default::default(),
        auth: Mutex::new(auth),
        now: Box::new(clock),
        mailer,
        agent,
        registry: runtime::Registry::default(),
        sched: schedule_runner::State::default(),
        metrics: metrics::History::default(),
        players_lock: tokio::sync::Mutex::new(()),
        software: std::sync::RwLock::new(Arc::new(Catalog::new(&software_agent(&cfg)))),
        cfg,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Door {
    Public,
    Admin,
}

#[derive(Clone)]
struct AppState {
    shared: Arc<Shared>,
    door: Door,
    hosts: Arc<Vec<String>>,
    secure: bool,
}

/// The router for the internet-facing listener.
pub fn public_router(shared: Arc<Shared>) -> Router {
    let hosts = shared
        .cfg
        .public_hosts
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let secure = shared.cfg.secure_cookies;
    build(AppState {
        shared,
        door: Door::Public,
        hosts: Arc::new(hosts),
        secure,
    })
}

/// The router for the host PC's own listener. Bind it to a loopback address.
/// `bound` is the address it listens on, used to pin the accepted `Host`
/// values (which defeats DNS-rebinding attacks from web pages).
pub fn admin_router(shared: Arc<Shared>, bound: SocketAddr) -> Router {
    let p = bound.port();
    let hosts = vec![
        format!("127.0.0.1:{p}"),
        format!("localhost:{p}"),
        format!("[::1]:{p}"),
    ];
    build(AppState {
        shared,
        door: Door::Admin,
        hosts: Arc::new(hosts),
        secure: false,
    })
}

fn build(st: AppState) -> Router {
    let mut r = Router::new()
        .route("/api/login", post(login))
        .route("/api/login/code", post(login_code))
        .route("/api/2fa/start", post(enroll_start))
        .route("/api/2fa/confirm", post(enroll_confirm))
        .route("/api/me", get(me))
        .route("/api/logout", post(logout))
        .route("/api/password", post(change_password))
        .route("/api/permissions", get(permission_list))
        .route("/api/servers", get(servers_list))
        .route("/api/servers/{id}", get(server_get))
        .route("/api/servers/{id}/rename", post(server_rename))
        .route("/api/servers/{id}/reinstall", post(settings::reinstall))
        .route("/api/servers/{id}/status", get(power::status))
        .route("/api/servers/{id}/usage", get(power::usage))
        .route(
            "/api/servers/{id}/eula",
            get(software::eula).post(software::accept_eula),
        )
        .route("/api/servers/{id}/power", post(power::power))
        .route("/api/servers/{id}/console", get(console::console))
        .route("/api/servers/{id}/files", get(files::list))
        .route(
            "/api/servers/{id}/files/content",
            get(files::content).put(files::write),
        )
        .route("/api/servers/{id}/files/download", get(files::download))
        .route("/api/servers/{id}/files/mkdir", post(files::mkdir))
        .route("/api/servers/{id}/files/rename", post(files::rename))
        .route("/api/servers/{id}/files/delete", post(files::delete))
        .route("/api/servers/{id}/files/extract", post(files::extract))
        .route("/api/servers/{id}/allocations", get(network::list))
        .route(
            "/api/servers/{id}/schedules",
            get(schedules::list).post(schedules::create),
        )
        .route(
            "/api/servers/{id}/schedules/{schedule}",
            post(schedules::update),
        )
        .route(
            "/api/servers/{id}/schedules/{schedule}/delete",
            post(schedules::delete),
        )
        .route(
            "/api/servers/{id}/backups",
            get(backups::list).post(backups::create),
        )
        .route(
            "/api/servers/{id}/backups/{backup}/download",
            get(backups::download),
        )
        .route(
            "/api/servers/{id}/backups/{backup}/lock",
            post(backups::lock),
        )
        .route(
            "/api/servers/{id}/backups/{backup}/delete",
            post(backups::delete),
        )
        .route(
            "/api/servers/{id}/backups/{backup}/restore",
            post(backups::restore),
        )
        .route("/api/servers/{id}/metrics", get(metrics::get))
        .route("/api/servers/{id}/metrics/export", get(metrics::export))
        .route("/api/servers/{id}/activity", get(activity::list))
        .route("/api/servers/{id}/players", get(players::get))
        .route("/api/servers/{id}/players/add", post(players::add))
        .route("/api/servers/{id}/players/remove", post(players::remove))
        .route("/api/runtimes", get(startup::runtimes))
        .route(
            "/api/servers/{id}/startup",
            get(startup::get).post(startup::set),
        )
        .route(
            "/api/servers/{id}/members",
            get(members_list).post(member_set),
        )
        .route(
            "/api/servers/{id}/members/{user}/remove",
            post(member_remove),
        )
        .route(
            "/api/servers/{id}/invites",
            get(account_mail::invites_list).post(account_mail::invite_create),
        )
        .route(
            "/api/servers/{id}/invites/{invite}/revoke",
            post(account_mail::invite_revoke),
        )
        .route("/api/invite/preview", post(account_mail::invite_preview))
        .route("/api/invite/accept", post(account_mail::invite_accept))
        .route("/api/password/forgot", post(account_mail::password_forgot))
        .route(
            "/api/password/reset/check",
            post(account_mail::password_reset_check),
        )
        .route("/api/password/reset", post(account_mail::password_reset));
    if st.door == Door::Admin {
        r = r
            .route("/api/setup", post(setup).get(setup_status))
            .route("/api/admin/host", get(metrics::host))
            .route("/api/admin/panel", get(panel::get).post(panel::set))
            .route(
                "/api/admin/users",
                get(admin_list).post(account_mail::admin_user_create),
            )
            .route(
                "/api/admin/users/{id}/email",
                post(account_mail::admin_user_email),
            )
            .route(
                "/api/admin/settings/mail",
                get(account_mail::mail_settings_get).post(account_mail::mail_settings_set),
            )
            .route(
                "/api/admin/settings/mail/test",
                post(account_mail::mail_test),
            )
            .route(
                "/api/admin/servers/{id}/invite-owner",
                post(account_mail::invite_owner),
            )
            .route("/api/admin/users/{id}/disable", post(admin_disable))
            .route("/api/admin/users/{id}/enable", post(admin_enable))
            .route(
                "/api/admin/users/{id}/reset-password",
                post(admin_reset_password),
            )
            .route("/api/admin/users/{id}/reset-2fa", post(admin_reset_2fa))
            .route(
                "/api/admin/runtimes",
                get(startup::admin_list).post(startup::admin_add),
            )
            .route(
                "/api/admin/runtimes/{name}/delete",
                post(startup::admin_remove),
            )
            .route("/api/admin/servers", post(admin_server_create))
            .route("/api/admin/servers/{id}/owner", post(admin_server_owner))
            .route("/api/admin/servers/{id}/limits", post(admin_server_limits))
            .route("/api/admin/servers/{id}/allocations", post(network::add))
            .route(
                "/api/admin/servers/{id}/allocations/primary",
                post(network::primary),
            )
            .route(
                "/api/admin/servers/{id}/allocations/remove",
                post(network::remove),
            )
            .route("/api/admin/servers/{id}/delete", post(admin_server_delete))
            .route("/api/admin/software", get(software::list))
            .route(
                "/api/admin/software/{software}/versions",
                get(software::versions),
            )
            .route("/api/admin/servers/{id}/software", post(software::install));
    }
    r.merge(ui::routes())
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(st)
}

// ---------- errors ----------

struct ApiError {
    status: StatusCode,
    message: String,
    retry_after: Option<u64>,
    clear_pending: bool,
    extra: Option<Value>,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
            retry_after: None,
            clear_pending: false,
            extra: None,
        }
    }
    fn internal(detail: &dyn std::fmt::Display) -> Self {
        eprintln!("internal error: {detail}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.message });
        if let (Some(Value::Object(extra)), Some(map)) = (self.extra, body.as_object_mut()) {
            map.extend(extra);
        }
        let mut resp = (self.status, axum::Json(body)).into_response();
        if let Some(s) = self.retry_after {
            resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from(s));
        }
        resp
    }
}

fn login_err(e: LoginError) -> ApiError {
    match e {
        LoginError::InvalidCredentials => {
            ApiError::new(StatusCode::UNAUTHORIZED, "invalid username or password")
        }
        LoginError::InvalidCode => ApiError::new(StatusCode::UNAUTHORIZED, "invalid code"),
        LoginError::Locked(l) => {
            let mut e = ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many attempts; try again later",
            );
            e.retry_after = Some(l.0);
            e
        }
        LoginError::PendingExpired => {
            let mut e = ApiError::new(
                StatusCode::UNAUTHORIZED,
                "this sign-in step expired; start again",
            );
            e.clear_pending = true;
            e
        }
        LoginError::NoEnrollment => ApiError::new(
            StatusCode::CONFLICT,
            "two-factor setup has not been started",
        ),
        LoginError::AlreadyEnrolled => {
            ApiError::new(StatusCode::CONFLICT, "two-factor is already set up")
        }
        LoginError::Password(p) => ApiError::new(StatusCode::BAD_REQUEST, p.to_string()),
        LoginError::Session(s) => session_err(s),
        LoginError::Store(s) => store_err(s),
    }
}

fn session_err(e: SessionError) -> ApiError {
    match e {
        SessionError::NotSignedIn => ApiError::new(StatusCode::UNAUTHORIZED, "not signed in"),
        SessionError::Expired(_) => {
            ApiError::new(StatusCode::UNAUTHORIZED, "session expired; sign in again")
        }
        SessionError::Store(s) => store_err(s),
    }
}

fn store_err(e: StoreError) -> ApiError {
    match e {
        StoreError::UsernameTaken => ApiError::new(StatusCode::CONFLICT, e.to_string()),
        StoreError::InvalidUsername | StoreError::Password(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, e.to_string())
        }
        StoreError::AdminExists | StoreError::EmailTaken => {
            ApiError::new(StatusCode::CONFLICT, e.to_string())
        }
        StoreError::InvalidEmail => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "not found"),
        other => ApiError::internal(&other),
    }
}

fn admin_err(e: AdminError) -> ApiError {
    match e {
        AdminError::NotAdmin => {
            ApiError::new(StatusCode::FORBIDDEN, "administrator access required")
        }
        AdminError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "no such user"),
        AdminError::Refused(m) => ApiError::new(StatusCode::CONFLICT, m),
        AdminError::Password(p) => ApiError::new(StatusCode::BAD_REQUEST, p.to_string()),
        AdminError::Store(s) => store_err(s),
    }
}

// ---------- plumbing ----------

/// Runs `f` on a blocking thread with the auth state locked (password hashing
/// is deliberately slow and must not stall the async runtime).
async fn with_auth<T: Send + 'static>(
    st: &AppState,
    f: impl FnOnce(&mut Auth, u64) -> T + Send + 'static,
) -> Result<T, ApiError> {
    let shared = st.shared.clone();
    tokio::task::spawn_blocking(move || {
        let now = (shared.now)();
        let mut auth = shared.auth.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut auth, now)
    })
    .await
    .map_err(|e| ApiError::internal(&e))
}

fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid request body"))
}

fn session_cookie_name(secure: bool) -> &'static str {
    // The __Host- prefix makes browsers refuse the cookie unless it is Secure,
    // has Path=/ and no Domain, so a sibling subdomain cannot overwrite it.
    if secure {
        "__Host-exo_session"
    } else {
        "exo_session"
    }
}

fn pending_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-exo_pending"
    } else {
        "exo_pending"
    }
}

fn set_cookie(name: &str, value: &str, max_age: Option<u64>, secure: bool) -> HeaderValue {
    let mut c = format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict");
    if let Some(m) = max_age {
        c.push_str(&format!("; Max-Age={m}"));
    }
    if secure {
        c.push_str("; Secure");
    }
    HeaderValue::from_str(&c).expect("cookie is ascii")
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for h in headers.get_all(COOKIE) {
        for part in h.to_str().ok()?.split(';') {
            if let Some(v) = part
                .trim()
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix('='))
            {
                if !v.is_empty()
                    && v.len() <= 64
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// The address used for lockouts. IPv6 clients are grouped by /64, because one
/// person usually controls a whole /64 and could otherwise rotate addresses.
fn client_ip(st: &AppState, headers: &HeaderMap, peer: SocketAddr) -> String {
    let mut ip = peer.ip();
    if st.shared.cfg.trust_forwarded_for {
        // The rightmost entry is the one added by our own proxy.
        if let Some(last) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
        {
            if let Ok(parsed) = last.trim().parse::<IpAddr>() {
                ip = parsed;
            }
        }
    }
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let mut o = v6.octets();
            o[8..].fill(0);
            format!("{}/64", std::net::Ipv6Addr::from(o))
        }
    }
}

fn user_agent(headers: &HeaderMap) -> String {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn ok(status: StatusCode, body: Value) -> Response {
    (status, axum::Json(body)).into_response()
}

fn with_cookies(mut resp: Response, cookies: Vec<HeaderValue>) -> Response {
    for c in cookies {
        resp.headers_mut().append(SET_COOKIE, c);
    }
    resp
}

fn clear(name: &str, secure: bool) -> HeaderValue {
    set_cookie(name, "", Some(0), secure)
}

/// Requires a full session. `csrf` is true for anything that changes state.
async fn require_session(
    st: &AppState,
    headers: &HeaderMap,
    csrf: bool,
) -> Result<(String, SessionInfo), ApiError> {
    let token = read_cookie(headers, session_cookie_name(st.secure))
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "not signed in"))?;
    let t = token.clone();
    let info = with_auth(st, move |a, now| a.check_session(&t, now))
        .await?
        .map_err(session_err)?;
    if csrf {
        let sent = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !csrf_matches(&info.csrf, sent) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "missing or wrong CSRF token",
            ));
        }
    }
    Ok((token, info))
}

async fn require_admin(
    st: &AppState,
    headers: &HeaderMap,
    csrf: bool,
) -> Result<SessionInfo, ApiError> {
    let (_, info) = require_session(st, headers, csrf).await?;
    if !info.user.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "administrator access required",
        ));
    }
    Ok(info)
}

/// Runs before every handler: host pinning, cross-site protection, and
/// security headers on every response.
async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let host = headers
        .get(HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_ascii_lowercase);
    if !st.hosts.is_empty()
        && !host
            .as_deref()
            .is_some_and(|h| st.hosts.iter().any(|a| a == h))
    {
        return secure_headers(
            ApiError::new(StatusCode::MISDIRECTED_REQUEST, "unrecognised host").into_response(),
            st.secure,
        );
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let json_body = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().starts_with("application/json"));
        // The one exception: a file's raw bytes (an editor save or an upload).
        // A web page on another site cannot send this content type without a
        // CORS preflight, which the panel never answers, and the origin and
        // CSRF checks below still apply.
        let file_bytes = req.method() == Method::PUT
            && files::is_content_path(req.uri().path())
            && headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("application/octet-stream"));
        if !json_body && !file_bytes {
            return secure_headers(
                ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "send application/json")
                    .into_response(),
                st.secure,
            );
        }
        let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
        let origin_ok = match headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
            Some(o) => {
                let rest = o
                    .strip_prefix("https://")
                    .or_else(|| o.strip_prefix("http://"));
                matches!((rest, host.as_deref()), (Some(r), Some(h)) if r.eq_ignore_ascii_case(h))
            }
            // Browsers always send Origin on these requests; its absence is
            // fine for scripts but not for something that says it is a browser.
            None => fetch_site.is_none(),
        };
        if !origin_ok || fetch_site == Some("cross-site") {
            return secure_headers(
                ApiError::new(StatusCode::FORBIDDEN, "cross-site request refused").into_response(),
                st.secure,
            );
        }
    }
    let secure = st.secure;
    secure_headers(next.run(req).await, secure)
}

fn secure_headers(mut resp: Response, hsts: bool) -> Response {
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    };
    set(h, "cache-control", "no-store");
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    // The UI's own pages set a policy that lets their script and styles load.
    h.entry("content-security-policy")
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'",
        ));
    if hsts {
        set(h, "strict-transport-security", "max-age=31536000");
    }
    resp
}

// ---------- sign-in ----------

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

fn too_long(username: &str, password: &str) -> Option<ApiError> {
    (username.len() > MAX_USERNAME || password.len() > MAX_PASSWORD_BYTES)
        .then(|| ApiError::new(StatusCode::BAD_REQUEST, "input too long"))
}

async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: LoginBody = parse(&body)?;
    if let Some(e) = too_long(&b.username, &b.password) {
        return Err(e);
    }
    let (ip, ua, door) = (
        client_ip(&st, &headers, peer),
        user_agent(&headers),
        st.door,
    );
    let outcome = with_auth(&st, move |a, now| match door {
        Door::Public => a.login_password_remote(&b.username, &b.password, &ip, &ua, now),
        Door::Admin => a.login_password(&b.username, &b.password, &ip, &ua, now),
    })
    .await?
    .map_err(login_err)?;
    let secure = st.secure;
    Ok(match outcome {
        LoginOutcome::SignedIn(s) => with_cookies(
            ok(
                StatusCode::OK,
                json!({ "status": "signed_in", "csrf": s.csrf }),
            ),
            vec![set_cookie(
                session_cookie_name(secure),
                &s.token,
                None,
                secure,
            )],
        ),
        LoginOutcome::NeedsCode { pending } => with_cookies(
            ok(StatusCode::OK, json!({ "status": "needs_code" })),
            vec![set_cookie(
                pending_cookie_name(secure),
                &pending.token,
                Some(PENDING_SECONDS),
                secure,
            )],
        ),
        LoginOutcome::MustEnroll { pending } => with_cookies(
            ok(StatusCode::OK, json!({ "status": "must_enroll" })),
            vec![set_cookie(
                pending_cookie_name(secure),
                &pending.token,
                Some(PENDING_SECONDS),
                secure,
            )],
        ),
    })
}

async fn login_code(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: CodeBody = parse(&body)?;
    let pending = read_cookie(&headers, pending_cookie_name(st.secure)).ok_or_else(|| {
        ApiError::new(StatusCode::UNAUTHORIZED, "sign in with your password first")
    })?;
    let (ip, ua) = (client_ip(&st, &headers, peer), user_agent(&headers));
    let secure = st.secure;
    match with_auth(&st, move |a, now| {
        a.login_code(&pending, &b.code, &ip, &ua, now)
    })
    .await?
    {
        Ok(s) => Ok(with_cookies(
            ok(
                StatusCode::OK,
                json!({ "status": "signed_in", "csrf": s.csrf }),
            ),
            vec![
                set_cookie(session_cookie_name(secure), &s.token, None, secure),
                clear(pending_cookie_name(secure), secure),
            ],
        )),
        Err(e) => {
            let wipe = matches!(e, LoginError::PendingExpired | LoginError::Locked(_));
            let resp = login_err(e).into_response();
            Ok(if wipe {
                with_cookies(resp, vec![clear(pending_cookie_name(secure), secure)])
            } else {
                resp
            })
        }
    }
}

/// 2FA setup works from a full session (adding 2FA) or from the pending
/// sign-in of an account that must enrol.
async fn setup_token(st: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    // A fresh half-finished sign-in wins over any older session cookie.
    if let Some(pending) = read_cookie(headers, pending_cookie_name(st.secure)) {
        return Ok(pending);
    }
    let (token, _) = require_session(st, headers, true).await?;
    Ok(token)
}

async fn enroll_start(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = setup_token(&st, &headers).await?;
    let s = with_auth(&st, move |a, now| a.enroll_start(&token, now))
        .await?
        .map_err(login_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({ "secret": s.secret_base32, "otpauth_uri": s.otpauth_uri }),
    ))
}

async fn enroll_confirm(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: CodeBody = parse(&body)?;
    let token = setup_token(&st, &headers).await?;
    let (ip, ua) = (client_ip(&st, &headers, peer), user_agent(&headers));
    let secure = st.secure;
    let (codes, session) = with_auth(&st, move |a, now| {
        a.enroll_confirm(&token, &b.code, &ip, &ua, now)
    })
    .await?
    .map_err(login_err)?;
    Ok(match session {
        Some(s) => with_cookies(
            ok(
                StatusCode::OK,
                json!({ "recovery_codes": codes, "signed_in": true, "csrf": s.csrf }),
            ),
            vec![
                set_cookie(session_cookie_name(secure), &s.token, None, secure),
                clear(pending_cookie_name(secure), secure),
            ],
        ),
        None => ok(
            StatusCode::OK,
            json!({ "recovery_codes": codes, "signed_in": false }),
        ),
    })
}

async fn me(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let u = info.user;
    let network_name = with_auth(&st, |a, _| a.store().get_setting(panel::NAME))
        .await?
        .map_err(store_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({ "id": u.id, "username": u.username, "is_admin": u.is_admin, "totp_enabled": u.totp_enabled, "email": u.email, "csrf": info.csrf, "network_name": network_name }),
    ))
}

async fn logout(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (token, _) = require_session(&st, &headers, true).await?;
    let ip = client_ip(&st, &headers, peer);
    with_auth(&st, move |a, now| a.logout(&token, &ip, now))
        .await?
        .map_err(store_err)?;
    let secure = st.secure;
    Ok(with_cookies(
        ok(StatusCode::OK, json!({ "status": "signed_out" })),
        vec![
            clear(session_cookie_name(secure), secure),
            clear(pending_cookie_name(secure), secure),
        ],
    ))
}

#[derive(Deserialize)]
struct PasswordBody {
    old: String,
    new: String,
}

async fn change_password(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: PasswordBody = parse(&body)?;
    if let Some(e) = too_long("", &b.old).or_else(|| too_long("", &b.new)) {
        return Err(e);
    }
    let (token, _) = require_session(&st, &headers, true).await?;
    let ip = client_ip(&st, &headers, peer);
    with_auth(&st, move |a, now| {
        a.change_password(&token, &b.old, &b.new, &ip, now)
    })
    .await?
    .map_err(login_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "changed" })))
}

// ---------- host administration (admin door only) ----------

#[derive(Deserialize)]
struct NewUserBody {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct PasswordOnly {
    password: String,
}

/// First-run setup: creates the host administrator while none exists.
/// What a first-run page needs to know: whether the administrator still has to
/// be created, and whether this panel can run servers at all.
async fn setup_status(State(st): State<AppState>) -> Result<Response, ApiError> {
    let has_admin = with_auth(&st, |a, _| a.store().has_admin())
        .await?
        .map_err(store_err)?;
    let cfg = &st.shared.cfg;
    Ok(ok(
        StatusCode::OK,
        json!({
            "needed": !has_admin,
            "can_run_servers": cfg.runtime.is_some() && cfg.budget.is_some(),
        }),
    ))
}

async fn setup(State(st): State<AppState>, body: Bytes) -> Result<Response, ApiError> {
    let b: NewUserBody = parse(&body)?;
    if let Some(e) = too_long(&b.username, &b.password) {
        return Err(e);
    }
    with_auth(&st, move |a, now| {
        a.store_mut().bootstrap_admin(&b.username, &b.password, now)
    })
    .await?
    .map_err(store_err)?;
    Ok(ok(StatusCode::CREATED, json!({ "status": "created" })))
}

async fn admin_list(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    require_admin(&st, &headers, false).await?;
    let users = with_auth(&st, |a, _| a.store().list_users())
        .await?
        .map_err(store_err)?;
    let list: Vec<Value> = users
        .into_iter()
        .map(|u| json!({ "id": u.id, "username": u.username, "is_admin": u.is_admin, "disabled": u.disabled, "totp_enabled": u.totp_enabled, "email": u.email }))
        .collect();
    Ok(ok(StatusCode::OK, json!({ "users": list })))
}

async fn admin_disable(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    set_disabled(st, headers, id, true).await
}

async fn admin_enable(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    set_disabled(st, headers, id, false).await
}

async fn set_disabled(
    st: AppState,
    headers: HeaderMap,
    id: i64,
    disabled: bool,
) -> Result<Response, ApiError> {
    let me = require_admin(&st, &headers, true).await?;
    with_auth(&st, move |a, now| {
        a.admin_set_disabled(me.user.id, id, disabled, now)
    })
    .await?
    .map_err(admin_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

async fn admin_reset_password(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: PasswordOnly = parse(&body)?;
    if let Some(e) = too_long("", &b.password) {
        return Err(e);
    }
    let me = require_admin(&st, &headers, true).await?;
    with_auth(&st, move |a, now| {
        a.admin_reset_password(me.user.id, id, &b.password, now)
    })
    .await?
    .map_err(admin_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

async fn admin_reset_2fa(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let me = require_admin(&st, &headers, true).await?;
    with_auth(&st, move |a, now| a.admin_reset_2fa(me.user.id, id, now))
        .await?
        .map_err(admin_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

// ---------- servers ----------

fn server_err(e: ServerError) -> ApiError {
    match e {
        ServerError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "not found"),
        ServerError::Forbidden(m) => ApiError::new(StatusCode::FORBIDDEN, m),
        ServerError::Invalid(m) => ApiError::new(StatusCode::BAD_REQUEST, m),
        ServerError::IdTaken | ServerError::Conflict(_) => {
            ApiError::new(StatusCode::CONFLICT, e.to_string())
        }
        ServerError::Budget(b) => ApiError::new(StatusCode::CONFLICT, b.to_string()),
        ServerError::HighImpactUnconfirmed(list) => {
            let mut err = ApiError::new(
                StatusCode::BAD_REQUEST,
                ServerError::HighImpactUnconfirmed(list.clone()).to_string(),
            );
            err.extra =
                Some(json!({ "high_impact": list.iter().map(|p| p.key()).collect::<Vec<_>>() }));
            err
        }
        ServerError::RateLimited(m) => ApiError::new(StatusCode::TOO_MANY_REQUESTS, m),
        ServerError::Store(s) => store_err(s),
    }
}

fn parse_permissions(keys: &[String]) -> Result<PermissionSet, ApiError> {
    PermissionSet::from_keys(keys.iter().map(String::as_str))
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))
}

fn permission_keys(set: &PermissionSet) -> Vec<&'static str> {
    set.iter().map(|p| p.key()).collect()
}

fn server_json(s: &exosphere_store::Server, role: Value, permissions: Vec<&'static str>) -> Value {
    json!({
        "id": s.id, "name": s.name, "description": s.description, "kind": s.kind.as_str(), "owner_id": s.owner_id,
        "memory_mib": s.limits.memory_mib, "cpu_cores": s.limits.cpu_cores, "disk_gib": s.limits.disk_gib,
        "role": role, "permissions": permissions,
    })
}

async fn permission_list(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_session(&st, &headers, false).await?;
    let list: Vec<Value> = Permission::ALL
        .iter()
        .map(|p| json!({ "key": p.key(), "high_impact": p.is_high_impact() }))
        .collect();
    Ok(ok(StatusCode::OK, json!({ "permissions": list })))
}

async fn servers_list(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let list = with_auth(&st, move |a, _| -> Result<Vec<Value>, ServerError> {
        let store = a.store();
        store
            .list_servers(me)?
            .into_iter()
            .map(|(s, role)| {
                let (_, access) = store.access(me, &s.id)?;
                Ok(server_json(
                    &s,
                    json!(role),
                    permission_keys(&access.permissions),
                ))
            })
            .collect()
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "servers": list })))
}

async fn server_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let (s, access) = with_auth(&st, move |a, _| a.store().access(me, &id))
        .await?
        .map_err(server_err)?;
    Ok(ok(
        StatusCode::OK,
        server_json(&s, json!(access.role), permission_keys(&access.permissions)),
    ))
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
    /// Left out: the description stays as it is. Empty: it is cleared.
    description: Option<String>,
}

async fn server_rename(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: NameBody = parse(&body)?;
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    with_auth(&st, move |a, now| {
        a.store_mut()
            .update_server_settings(me, &id, &b.name, b.description.as_deref(), now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

async fn members_list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let members = with_auth(&st, move |a, _| a.store().list_members(me, &id))
        .await?
        .map_err(server_err)?;
    let list: Vec<Value> = members
        .iter()
        .map(|m| json!({ "user_id": m.user_id, "username": m.username, "permissions": permission_keys(&m.permissions), "created_at": m.created_at }))
        .collect();
    Ok(ok(StatusCode::OK, json!({ "members": list })))
}

#[derive(Deserialize)]
struct MemberBody {
    username: String,
    permissions: Vec<String>,
    #[serde(default)]
    confirm_high_impact: bool,
}

async fn member_set(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: MemberBody = parse(&body)?;
    if b.username.len() > MAX_USERNAME || b.permissions.len() > 64 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "input too long"));
    }
    let perms = parse_permissions(&b.permissions)?;
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let m = with_auth(&st, move |a, now| {
        a.store_mut()
            .set_member(me, &id, &b.username, perms, b.confirm_high_impact, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(
        StatusCode::OK,
        json!({ "user_id": m.user_id, "username": m.username, "permissions": permission_keys(&m.permissions) }),
    ))
}

async fn member_remove(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, user)): Path<(String, i64)>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    with_auth(&st, move |a, now| {
        a.store_mut().remove_member(me, &id, user, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

#[derive(Deserialize)]
struct NewServerBody {
    id: String,
    name: String,
    kind: String,
    memory_mib: u64,
    cpu_cores: u32,
    disk_gib: u64,
    owner: Option<String>,
}

fn budget(st: &AppState) -> Result<HostBudget, ApiError> {
    st.shared.cfg.budget.ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "host resources are not configured",
        )
    })
}

async fn admin_server_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: NewServerBody = parse(&body)?;
    let kind = ServerKind::parse(&b.kind).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be java, bedrock or custom",
        )
    })?;
    let budget = budget(&st)?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    let limits = ServerLimits {
        memory_mib: b.memory_mib,
        cpu_cores: b.cpu_cores,
        disk_gib: b.disk_gib,
    };
    let s = with_auth(&st, move |a, now| -> Result<_, ServerError> {
        let owner = match b.owner.as_deref().map(str::trim).filter(|o| !o.is_empty()) {
            Some(name) => Some(
                a.store()
                    .find_user(name)?
                    .ok_or_else(|| ServerError::Invalid("no account with that username".into()))?
                    .id,
            ),
            None => None,
        };
        a.store_mut()
            .create_server(me, &b.id, &b.name, kind, limits, owner, &budget, now)
    })
    .await?
    .map_err(server_err)?;
    // The record exists; now its folder. If that fails the server is not
    // created: the record is removed again so nothing half-made is left.
    if let Some(agent) = st.shared.agent.clone() {
        let sid = ServerId::new(&s.id).map_err(|e| ApiError::internal(&e))?;
        let made = tokio::task::spawn_blocking(move || {
            agent.send(&AgentCommand::PrepareFolder { server_id: sid })
        })
        .await
        .map_err(|e| ApiError::internal(&e))?;
        if let Err(e) = made {
            eprintln!("could not prepare the folder for server {}: {e}", s.id);
            let id = s.id.clone();
            let _ = with_auth(&st, move |a, now| a.store_mut().delete_server(me, &id, now)).await;
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the server's folder could not be created; the server was not created",
            ));
        }
    }
    Ok(ok(
        StatusCode::CREATED,
        server_json(
            &s,
            json!("host_admin"),
            permission_keys(&PermissionSet::all()),
        ),
    ))
}

#[derive(Deserialize)]
struct OwnerBody {
    username: String,
}

async fn admin_server_owner(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: OwnerBody = parse(&body)?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    with_auth(&st, move |a, now| -> Result<(), ServerError> {
        let owner = a
            .store()
            .find_user(&b.username)?
            .ok_or_else(|| ServerError::Invalid("no account with that username".into()))?;
        a.store_mut().assign_owner(me, &id, owner.id, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

#[derive(Deserialize)]
struct LimitsBody {
    memory_mib: u64,
    cpu_cores: u32,
    disk_gib: u64,
}

async fn admin_server_limits(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: LimitsBody = parse(&body)?;
    let budget = budget(&st)?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    let limits = ServerLimits {
        memory_mib: b.memory_mib,
        cpu_cores: b.cpu_cores,
        disk_gib: b.disk_gib,
    };
    with_auth(&st, move |a, now| {
        a.store_mut().set_limits(me, &id, limits, &budget, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

#[derive(Deserialize, Default)]
struct DeleteServerBody {
    /// Also delete the server's folder. Off unless asked: the files are the
    /// world and everything else the server made.
    #[serde(default)]
    delete_files: bool,
}

async fn admin_server_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let me = require_admin(&st, &headers, true).await?.user.id;
    let options: DeleteServerBody = if body.is_empty() {
        DeleteServerBody::default()
    } else {
        parse(&body)?
    };
    // Deleting removes files, so it waits its turn like any other job that
    // changes them. Held to the end, which also keeps the server from starting.
    let (_job, _) = runtime::begin_job(&st.shared, &id, runtime::Job::Delete)
        .map_err(|busy| ApiError::new(StatusCode::CONFLICT, busy.describe()))?;
    // Close the server's firewall rules first. If one cannot be closed the
    // server stays, so no rule is left open for a server that is gone.
    network::close_all(&st, me, &id).await?;
    let sid = id.clone();
    with_auth(&st, move |a, now| {
        a.store_mut().delete_server(me, &sid, now)
    })
    .await?
    .map_err(server_err)?;
    st.shared.sched.changed();
    // A deleted server must not keep running. Its folder stays unless asked.
    if let Some(p) = st.shared.registry.remove(&id) {
        if p.is_running() {
            p.kill().await;
        }
    }
    // When the agent service runs the servers, each one has an account of its
    // own. The record is gone by now, so a failure here cannot undo the delete:
    // it is reported, for the administrator to finish by hand.
    let mut warnings = Vec::new();
    if let Some(why) = remove_account(&st, &id).await {
        warnings.push(why);
    }
    // After the account, which ends anything of the server's still running.
    let mut files_deleted = false;
    if options.delete_files {
        match remove_files(&st, &id).await {
            Ok(done) => files_deleted = done,
            Err(why) => warnings.push(why),
        }
    }
    let mut body = json!({ "status": "deleted", "files_deleted": files_deleted });
    if !warnings.is_empty() {
        let why = warnings.join(" ");
        eprintln!("exosphere: {why}");
        body["warning"] = json!(why);
    }
    // A later server with this id must not inherit the history.
    st.shared.metrics.forget(&id);
    Ok(ok(StatusCode::OK, body))
}

/// Deletes the server's folder: through the agent service when it runs the
/// servers (it can reach files the panel's account may not), otherwise here.
/// `Ok(false)` when there is no folder to delete because no runtime is set up.
async fn remove_files(st: &AppState, id: &str) -> Result<bool, String> {
    let Some(runtime) = &st.shared.cfg.runtime else {
        return Ok(false);
    };
    let Ok(server_id) = ServerId::new(id) else {
        return Ok(false); // an id the agent would not accept never had a folder
    };
    let dir = runtime.data_root.join(id);
    let outcome = if let Some(agent) = st.shared.registry.service.get().cloned() {
        tokio::task::spawn_blocking(move || {
            agent
                .send(&AgentCommand::RemoveServerFolder { server_id })
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .await
    } else {
        let dir = dir.clone();
        tokio::task::spawn_blocking(move || {
            exosphere_agent::remove_tree(&dir).map_err(|e| e.to_string())
        })
        .await
    };
    let why = match outcome {
        Ok(Ok(())) => return Ok(true),
        Ok(Err(why)) => why,
        Err(e) => e.to_string(),
    };
    Err(format!(
        "the server was deleted, but its folder {} could not be deleted ({why}); delete it yourself.",
        dir.display()
    ))
}

/// Removes the account the agent service made for the server, if the service
/// runs the servers. The reason, if it could not be removed.
async fn remove_account(st: &AppState, id: &str) -> Option<String> {
    let agent = st.shared.registry.service.get()?.clone();
    // An id the agent would not accept never had an account.
    let server_id = ServerId::new(id).ok()?;
    let account = server_id.account_name();
    let sent = tokio::task::spawn_blocking(move || {
        agent.send(&AgentCommand::RemoveServerAccount { server_id })
    })
    .await;
    let why = match sent {
        Ok(Ok(_)) => return None,
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    };
    Some(format!(
        "the server was deleted, but its Windows account {account} could not be removed ({why}); remove it yourself with: net user {account} /delete"
    ))
}
