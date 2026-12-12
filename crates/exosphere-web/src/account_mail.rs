// SPDX-License-Identifier: AGPL-3.0-only
//! Routes that send or depend on email: invitations, forgotten passwords and
//! the host admin's mail settings.
//!
//! The rules shared by all of them:
//! * Nothing is sent unless the host admin has set up SMTP and the panel's
//!   public address.
//! * A request that is about an address (forgot password) answers the same
//!   whether or not the address has an account, and takes about the same time.
//! * Mail is never sent while the account database is locked.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_mail::{Mail, MailError, Security, SmtpConfig};
use exosphere_store::{AcceptError, Auth, InviteOutcome, LoginOutcome, ResetError, ServerError};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    admin_err, client_ip, ok, parse, parse_permissions, require_admin, require_session, server_err,
    session_cookie_name, set_cookie, store_err, too_long, user_agent, with_auth, with_cookies,
    ApiError, AppState, MAX_USERNAME,
};
use crate::mail;

/// A forgotten-password request never answers faster than this, so response
/// time does not tell whether the address has an account.
const FORGOT_MIN_TIME: Duration = Duration::from_millis(300);
const NOT_SET_UP: &str =
    "email is not set up yet; ask the host administrator to configure it on the host PC";

// ---------- helpers ----------

/// The mail settings if sending is possible: SMTP and the public address.
fn ready(a: &Auth) -> Option<(SmtpConfig, String)> {
    let s = mail::load(a.store()).ok()?;
    Some((s.smtp?, s.public_url?))
}

async fn send_now(st: &AppState, cfg: SmtpConfig, m: Mail) -> Result<(), MailError> {
    let mailer = st.shared.mailer.clone();
    tokio::task::spawn_blocking(move || mailer.send(&cfg, &m))
        .await
        .unwrap_or_else(|e| Err(MailError::Send(e.to_string())))
}

/// Fire and forget, for mail whose failure the person asking cannot act on.
fn send_later(st: &AppState, cfg: SmtpConfig, m: Mail) {
    let mailer = st.shared.mailer.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = mailer.send(&cfg, &m) {
            eprintln!("email could not be sent: {e}");
        }
    });
}

fn gone(what: &str) -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        format!("this {what} link is not valid any more"),
    )
}

fn accept_err(e: AcceptError, what: &str) -> ApiError {
    match e {
        AcceptError::InvalidLink => gone(what),
        AcceptError::Store(s) => store_err(s),
    }
}

fn reset_err(e: ResetError) -> ApiError {
    match e {
        ResetError::Locked(l) => {
            let mut e = ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many attempts; try again later",
            );
            e.retry_after = Some(l.0);
            e
        }
        ResetError::InvalidLink => gone("password reset"),
        ResetError::Password(p) => ApiError::new(StatusCode::BAD_REQUEST, p.to_string()),
        ResetError::Store(s) => store_err(s),
    }
}

enum InviteFail {
    Server(ServerError),
    NotSetUp,
}

impl From<ServerError> for InviteFail {
    fn from(e: ServerError) -> Self {
        InviteFail::Server(e)
    }
}

fn invite_fail(e: InviteFail) -> ApiError {
    match e {
        InviteFail::Server(s) => server_err(s),
        InviteFail::NotSetUp => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, NOT_SET_UP),
    }
}

// ---------- invitations (sending side) ----------

#[derive(Deserialize)]
struct InviteBody {
    email: String,
    permissions: Vec<String>,
    #[serde(default)]
    confirm_high_impact: bool,
}

#[derive(Deserialize)]
struct OwnerInviteBody {
    email: String,
}

pub(crate) async fn invite_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: InviteBody = parse(&body)?;
    if b.email.len() > 254 || b.permissions.len() > 64 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "input too long"));
    }
    let perms = parse_permissions(&b.permissions)?;
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    let (outcome, cfg, base) = with_auth(&st, move |a, now| -> Result<_, InviteFail> {
        // Access first, so a stranger learns nothing about mail settings.
        a.store().access(me, &id)?;
        let (cfg, base) = ready(a).ok_or(InviteFail::NotSetUp)?;
        let o =
            a.store_mut()
                .invite_to_server(me, &id, &b.email, perms, b.confirm_high_impact, now)?;
        Ok((o, cfg, base))
    })
    .await?
    .map_err(invite_fail)?;
    deliver(&st, me, outcome, cfg, base).await
}

pub(crate) async fn invite_owner(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: OwnerInviteBody = parse(&body)?;
    if b.email.len() > 254 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "input too long"));
    }
    let me = require_admin(&st, &headers, true).await?.user.id;
    let (outcome, cfg, base) = with_auth(&st, move |a, now| -> Result<_, InviteFail> {
        let (cfg, base) = ready(a).ok_or(InviteFail::NotSetUp)?;
        let o = a.store_mut().invite_owner(me, &id, &b.email, now)?;
        Ok((o, cfg, base))
    })
    .await?
    .map_err(invite_fail)?;
    deliver(&st, me, outcome, cfg, base).await
}

/// Sends the mail for an outcome. If an invite's email cannot be sent the
/// invite is revoked, so no link exists that nobody received.
async fn deliver(
    st: &AppState,
    actor: i64,
    outcome: InviteOutcome,
    cfg: SmtpConfig,
    base: String,
) -> Result<Response, ApiError> {
    match outcome {
        InviteOutcome::Invited(c) => {
            let m = mail::invite_mail(&c, &base);
            match send_now(st, cfg, m).await {
                Ok(()) => Ok(ok(
                    StatusCode::CREATED,
                    json!({ "status": "invited", "id": c.id, "email": c.email, "expires_at": c.expires_at }),
                )),
                Err(e) => {
                    eprintln!("invitation email failed: {e}");
                    let (invite, server) = (c.id, c.server.id.clone());
                    let _ = with_auth(st, move |a, now| {
                        a.store_mut().revoke_invite(actor, &server, invite, now)
                    })
                    .await;
                    Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "the invitation email could not be sent; ask the host administrator to check the mail settings",
                    ))
                }
            }
        }
        InviteOutcome::Added {
            user,
            server,
            inviter,
            ..
        } => {
            send_later(
                st,
                cfg,
                mail::added_mail(&user, &server, &inviter, Some(&base), false),
            );
            Ok(ok(
                StatusCode::OK,
                json!({ "status": "added", "username": user.username }),
            ))
        }
        InviteOutcome::Assigned {
            user,
            server,
            inviter,
        } => {
            send_later(
                st,
                cfg,
                mail::added_mail(&user, &server, &inviter, Some(&base), true),
            );
            Ok(ok(
                StatusCode::OK,
                json!({ "status": "assigned", "username": user.username }),
            ))
        }
    }
}

pub(crate) async fn invites_list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let list = with_auth(&st, move |a, now| a.store().list_invites(me, &id, now))
        .await?
        .map_err(server_err)?;
    let list: Vec<Value> = list
        .iter()
        .map(|i| {
            json!({
                "id": i.id, "email": i.email, "as_owner": i.as_owner,
                "permissions": i.permissions.iter().map(|p| p.key()).collect::<Vec<_>>(),
                "invited_by": i.invited_by, "created_at": i.created_at, "expires_at": i.expires_at,
            })
        })
        .collect();
    Ok(ok(StatusCode::OK, json!({ "invites": list })))
}

pub(crate) async fn invite_revoke(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, invite)): Path<(String, i64)>,
) -> Result<Response, ApiError> {
    let (_, info) = require_session(&st, &headers, true).await?;
    let me = info.user.id;
    with_auth(&st, move |a, now| {
        a.store_mut().revoke_invite(me, &id, invite, now)
    })
    .await?
    .map_err(server_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

// ---------- invitations (receiving side, no sign-in) ----------

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

#[derive(Deserialize)]
struct AcceptBody {
    token: String,
    username: String,
    password: String,
}

const MAX_TOKEN: usize = 128;

pub(crate) async fn invite_preview(
    State(st): State<AppState>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: TokenBody = parse(&body)?;
    if b.token.len() > MAX_TOKEN {
        return Err(gone("invitation"));
    }
    let p = with_auth(&st, move |a, now| a.store().invite_preview(&b.token, now))
        .await?
        .map_err(store_err)?
        .ok_or_else(|| gone("invitation"))?;
    Ok(ok(
        StatusCode::OK,
        json!({ "email": p.email, "server_name": p.server_name, "inviter": p.inviter, "as_owner": p.as_owner }),
    ))
}

pub(crate) async fn invite_accept(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: AcceptBody = parse(&body)?;
    if b.token.len() > MAX_TOKEN {
        return Err(gone("invitation"));
    }
    if let Some(e) = too_long(&b.username, &b.password) {
        return Err(e);
    }
    let (ip, ua) = (client_ip(&st, &headers, peer), user_agent(&headers));
    let secure = st.secure;
    let (accepted, login) = with_auth(&st, move |a, now| {
        let done = a
            .store_mut()
            .accept_invite(&b.token, &b.username, &b.password, now)?;
        // The person just chose this password, so sign them in. If that
        // somehow does not work they simply sign in by hand.
        let login = a
            .login_password_remote(&b.username, &b.password, &ip, &ua, now)
            .ok();
        Ok::<_, AcceptError>((done, login))
    })
    .await?
    .map_err(|e| accept_err(e, "invitation"))?;
    let body = |csrf: Option<&str>| {
        json!({
            "status": "created",
            "username": accepted.user.username,
            "server": accepted.server.id,
            "csrf": csrf,
        })
    };
    Ok(match login {
        Some(LoginOutcome::SignedIn(s)) => with_cookies(
            ok(StatusCode::CREATED, body(Some(&s.csrf))),
            vec![set_cookie(
                session_cookie_name(secure),
                &s.token,
                None,
                secure,
            )],
        ),
        _ => ok(StatusCode::CREATED, body(None)),
    })
}

// ---------- forgotten password ----------

#[derive(Deserialize)]
struct EmailBody {
    email: String,
}

#[derive(Deserialize)]
struct ResetBody {
    token: String,
    password: String,
}

pub(crate) async fn password_forgot(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: EmailBody = parse(&body)?;
    let started = Instant::now();
    let ip = client_ip(&st, &headers, peer);
    let answer = ok(
        StatusCode::ACCEPTED,
        json!({ "status": "ok", "message": "if that address has an account, a reset link is on its way" }),
    );
    if b.email.len() > 254 {
        tokio::time::sleep(FORGOT_MIN_TIME).await;
        return Ok(answer);
    }
    let outcome = with_auth(&st, move |a, now| {
        let Some((cfg, base)) = ready(a) else {
            return Ok(None);
        };
        a.request_password_reset(&b.email, &ip, now)
            .map(|r| r.map(|r| (r, cfg, base)))
    })
    .await?
    .map_err(reset_err)?;
    if let Some((req, cfg, base)) = outcome {
        send_later(
            &st,
            cfg,
            mail::reset_mail(&req.email, &req.user.username, &req.token, &base),
        );
    }
    tokio::time::sleep(FORGOT_MIN_TIME.saturating_sub(started.elapsed())).await;
    Ok(answer)
}

pub(crate) async fn password_reset_check(
    State(st): State<AppState>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: TokenBody = parse(&body)?;
    if b.token.len() > MAX_TOKEN {
        return Err(gone("password reset"));
    }
    let valid = with_auth(&st, move |a, now| a.store().reset_is_valid(&b.token, now))
        .await?
        .map_err(store_err)?;
    if !valid {
        return Err(gone("password reset"));
    }
    Ok(ok(StatusCode::OK, json!({ "valid": true })))
}

pub(crate) async fn password_reset(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: ResetBody = parse(&body)?;
    if b.token.len() > MAX_TOKEN {
        return Err(gone("password reset"));
    }
    if let Some(e) = too_long("", &b.password) {
        return Err(e);
    }
    let ip = client_ip(&st, &headers, peer);
    let (user, cfg) = with_auth(&st, move |a, now| {
        let user = a.reset_password(&b.token, &b.password, &ip, now)?;
        Ok::<_, ResetError>((user, ready(a).map(|r| r.0)))
    })
    .await?
    .map_err(reset_err)?;
    // Tell the owner of the address that it happened.
    if let (Some(cfg), Some(addr)) = (cfg, user.email.as_deref()) {
        send_later(&st, cfg, mail::password_changed_mail(addr, &user.username));
    }
    Ok(ok(StatusCode::OK, json!({ "status": "changed" })))
}

// ---------- host admin: mail settings and user emails ----------

#[derive(Deserialize)]
struct SmtpBody {
    host: String,
    port: u16,
    security: String,
    #[serde(default)]
    username: Option<String>,
    /// Absent: keep the stored password.
    #[serde(default)]
    password: Option<String>,
    from_address: String,
    #[serde(default)]
    from_name: String,
}

#[derive(Deserialize)]
struct MailSettingsBody {
    /// `null` turns email off.
    smtp: Option<SmtpBody>,
    /// The address users reach the panel at, for links in emails.
    #[serde(default)]
    public_url: Option<String>,
}

pub(crate) async fn mail_settings_get(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_admin(&st, &headers, false).await?;
    let (s, pw) = with_auth(&st, |a, _| -> Result<_, exosphere_store::StoreError> {
        Ok((mail::load(a.store())?, mail::password_is_set(a.store())?))
    })
    .await?
    .map_err(store_err)?;
    let smtp = s.smtp.as_ref().map(|c| {
        json!({
            "host": c.host, "port": c.port, "security": c.security.as_str(),
            "username": c.username, "password_set": pw,
            "from_address": c.from_address, "from_name": c.from_name,
        })
    });
    Ok(ok(
        StatusCode::OK,
        json!({
            "ready": s.smtp.is_some() && s.public_url.is_some(),
            "smtp": smtp,
            "public_url": s.public_url,
        }),
    ))
}

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, m)
}

pub(crate) async fn mail_settings_set(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: MailSettingsBody = parse(&body)?;
    let me = require_admin(&st, &headers, true).await?.user.id;
    let public_url = match b.public_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) => Some(mail::normalize_public_url(u).ok_or_else(|| {
            bad("the public address must look like https://panel.example.com (http is only for localhost)")
        })?),
        None => None,
    };
    let security = match &b.smtp {
        Some(s) => Some(
            Security::parse(&s.security)
                .ok_or_else(|| bad("security must be tls, starttls or none"))?,
        ),
        None => None,
    };
    with_auth(&st, move |a, now| -> Result<(), ApiError> {
        match (b.smtp, security) {
            (Some(s), Some(security)) => {
                let username = s.username.filter(|u| !u.is_empty());
                // Which password applies: the new one, the stored one, or none.
                let (password, change): (Option<String>, Option<Option<String>>) =
                    match (&username, s.password.filter(|p| !p.is_empty())) {
                        (None, _) => (None, Some(None)),
                        (Some(_), Some(p)) => (Some(p.clone()), Some(Some(p))),
                        (Some(_), None) => {
                            let stored = a
                                .store()
                                .get_secret_setting("smtp.password")
                                .map_err(store_err)?;
                            if stored.is_none() {
                                return Err(bad("give the mail server password"));
                            }
                            (stored, None)
                        }
                    };
                let cfg = SmtpConfig {
                    host: s.host.trim().to_string(),
                    port: s.port,
                    security,
                    username,
                    password,
                    from_address: s.from_address.trim().to_string(),
                    from_name: s.from_name.trim().to_string(),
                };
                cfg.validate().map_err(|e| bad(e.to_string()))?;
                mail::save_smtp(a.store_mut(), &cfg, change.as_ref().map(|c| c.as_deref()))
                    .map_err(store_err)?;
            }
            _ => mail::clear_smtp(a.store_mut()).map_err(store_err)?,
        }
        let items: [(&str, Option<&str>, bool); 1] = [("public_url", public_url.as_deref(), false)];
        a.store_mut().set_settings(&items).map_err(store_err)?;
        a.store()
            .audit(Some(me), "mail_settings_changed", "", "host", now)
            .map_err(store_err)?;
        Ok(())
    })
    .await??;
    Ok(ok(StatusCode::OK, json!({ "status": "saved" })))
}

#[derive(Deserialize)]
struct TestBody {
    to: String,
}

pub(crate) async fn mail_test(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: TestBody = parse(&body)?;
    require_admin(&st, &headers, true).await?;
    let to = exosphere_store::normalize_email(&b.to)
        .ok_or_else(|| bad("that email address is not valid"))?;
    let cfg = with_auth(&st, |a, _| mail::load(a.store()).map(|s| s.smtp))
        .await?
        .map_err(store_err)?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "save the mail settings first"))?;
    // The administrator is on the host PC and needs the real reason.
    send_now(&st, cfg, mail::test_mail(&to))
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(ok(StatusCode::OK, json!({ "status": "sent" })))
}

#[derive(Deserialize)]
struct UserEmailBody {
    email: Option<String>,
}

pub(crate) async fn admin_user_email(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: UserEmailBody = parse(&body)?;
    if b.email.as_deref().is_some_and(|e| e.len() > 254) {
        return Err(bad("input too long"));
    }
    let me = require_admin(&st, &headers, true).await?.user.id;
    with_auth(
        &st,
        move |a, now| -> Result<(), exosphere_store::StoreError> {
            let email = b.email.as_deref().map(str::trim).filter(|e| !e.is_empty());
            a.store_mut().set_email(id, email)?;
            a.store().audit(
                Some(me),
                "user_email_set",
                &format!("user {id}"),
                "host",
                now,
            )
        },
    )
    .await?
    .map_err(store_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}

pub(crate) async fn admin_user_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    struct B {
        username: String,
        password: String,
        #[serde(default)]
        email: Option<String>,
    }
    let b: B = parse(&body)?;
    if let Some(e) = too_long(&b.username, &b.password) {
        return Err(e);
    }
    if b.username.len() > MAX_USERNAME || b.email.as_deref().is_some_and(|e| e.len() > 254) {
        return Err(bad("input too long"));
    }
    let me = require_admin(&st, &headers, true).await?;
    let id = with_auth(&st, move |a, now| {
        let email = b.email.as_deref().map(str::trim).filter(|e| !e.is_empty());
        a.admin_create_user_with_email(me.user.id, &b.username, &b.password, email, now)
    })
    .await?
    .map_err(admin_err)?;
    Ok(ok(StatusCode::CREATED, json!({ "id": id })))
}
