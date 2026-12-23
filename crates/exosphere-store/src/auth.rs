// SPDX-License-Identifier: AGPL-3.0-only
//! The sign-in flow: password, then (when set up) a 2FA code, then a session.
//!
//! This struct is not thread-safe by itself. The web layer wraps it in a mutex
//! and calls it from a blocking thread, because password hashing is slow on
//! purpose.

use exosphere_auth::password::{self, PasswordError};
use exosphere_auth::recovery;
use exosphere_auth::session::{self, Expired, NewSession, SessionPolicy};
use exosphere_auth::throttle::{Locked, Policy, Throttle};
use exosphere_auth::totp::{self, Secret};
use rusqlite::params;

use crate::invites::{AcceptError, ResetRequest};
use crate::store::{SessionRow, Store, StoreError, User, UserId, UserRow};

/// How long a half-finished sign-in (password done, code not yet) stays valid.
pub const PENDING_SECONDS: u64 = 300;
/// `last_seen` is only rewritten when it is at least this old, to save writes.
const TOUCH_EVERY: u64 = 60;

/// Setting that makes every account set up two-step sign-in (`"1"` is on).
pub const REQUIRE_2FA: &str = "require_2fa";

#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Host administrators must use 2FA. Leave this on.
    pub require_admin_2fa: bool,
    /// Shown by authenticator apps next to the account name.
    pub issuer: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig {
            require_admin_2fa: true,
            issuer: "Exosphere Panel".into(),
        }
    }
}

#[derive(Debug)]
pub enum LoginOutcome {
    /// Signed in. Set the cookie from `token`.
    SignedIn(NewSession),
    /// Password was right; ask for the 2FA code. `pending.token` identifies
    /// this half-finished sign-in.
    NeedsCode { pending: NewSession },
    /// Password was right but this account must set up 2FA first.
    MustEnroll { pending: NewSession },
}

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// Wrong username, wrong password, or a disabled account: deliberately the
    /// same answer for all three.
    #[error("invalid username or password")]
    InvalidCredentials,
    #[error("invalid code")]
    InvalidCode,
    #[error(transparent)]
    Locked(#[from] Locked),
    #[error("this sign-in step expired; start again")]
    PendingExpired,
    #[error("two-factor setup has not been started")]
    NoEnrollment,
    #[error("two-factor is already set up")]
    AlreadyEnrolled,
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("not signed in")]
    NotSignedIn,
    #[error(transparent)]
    Expired(#[from] Expired),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub user: User,
    /// The page must send this back on every state-changing request.
    pub csrf: String,
    pub token_hash: String,
}

#[derive(Debug, Clone)]
pub struct EnrollStart {
    /// Typed into an authenticator app by hand.
    pub secret_base32: String,
    /// Put this in a QR code.
    pub otpauth_uri: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("administrator access required")]
    NotAdmin,
    #[error("no such user")]
    NotFound,
    #[error("{0}")]
    Refused(&'static str),
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug, thiserror::Error)]
pub enum ResetError {
    #[error(transparent)]
    Locked(#[from] Locked),
    /// Unknown, expired or already used.
    #[error("this password reset link is not valid any more")]
    InvalidLink,
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub struct Auth {
    store: Store,
    cfg: AuthConfig,
    by_user: Throttle,
    by_ip: Throttle,
    by_code: Throttle,
    by_reset: Throttle,
}

fn clean_for_log(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect()
}

impl Auth {
    pub fn new(store: Store, cfg: AuthConfig) -> Auth {
        Auth {
            store,
            cfg,
            by_user: Throttle::new(Policy::LOGIN),
            by_ip: Throttle::new(Policy::LOGIN),
            by_code: Throttle::new(Policy::LOGIN),
            by_reset: Throttle::new(Policy::LOGIN),
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    // ---- forgotten password ----

    /// Starts a reset for whoever uses `email`. `Ok(None)` means nothing
    /// should be sent (no such account, a host admin, disabled, or asked too
    /// often); callers must answer the same way in every case so the response
    /// does not reveal which addresses have accounts.
    pub fn request_password_reset(
        &mut self,
        email: &str,
        ip: &str,
        now: u64,
    ) -> Result<Option<ResetRequest>, ResetError> {
        let key = format!("ask:{ip}");
        self.by_reset.check(&key, now)?;
        // Every request counts, so one address cannot ask without limit.
        let _ = self.by_reset.fail(&key, now);
        Ok(self.store.create_password_reset(email, now)?)
    }

    /// Uses a reset link to set a new password. Signs the account out
    /// everywhere. Two-factor, if set up, is still required afterwards.
    pub fn reset_password(
        &mut self,
        token: &str,
        new_password: &str,
        ip: &str,
        now: u64,
    ) -> Result<User, ResetError> {
        let key = format!("use:{ip}");
        self.by_reset.check(&key, now)?;
        match self.store.redeem_password_reset(token, new_password, now) {
            Ok(user) => {
                self.by_reset.success(&key);
                self.store
                    .audit(Some(user.id), "password_changed_by_reset", "", ip, now)?;
                Ok(user)
            }
            Err(AcceptError::InvalidLink) => {
                let _ = self.by_reset.fail(&key, now);
                Err(ResetError::InvalidLink)
            }
            Err(AcceptError::Store(StoreError::Password(e))) => Err(ResetError::Password(e)),
            Err(AcceptError::Store(e)) => Err(ResetError::Store(e)),
        }
    }

    // ---- step 1: password ----

    /// Sign-in from the host PC itself: every account may sign in.
    pub fn login_password(
        &mut self,
        username: &str,
        password: &str,
        ip: &str,
        user_agent: &str,
        now: u64,
    ) -> Result<LoginOutcome, LoginError> {
        self.login_inner(username, password, ip, user_agent, now, true)
    }

    /// Sign-in over the internet: host administrators are refused, with the
    /// same answer as a wrong password. They administer from the host PC only.
    pub fn login_password_remote(
        &mut self,
        username: &str,
        password: &str,
        ip: &str,
        user_agent: &str,
        now: u64,
    ) -> Result<LoginOutcome, LoginError> {
        self.login_inner(username, password, ip, user_agent, now, false)
    }

    fn login_inner(
        &mut self,
        username: &str,
        password: &str,
        ip: &str,
        user_agent: &str,
        now: u64,
        allow_admin: bool,
    ) -> Result<LoginOutcome, LoginError> {
        let ukey = format!("u:{}", username.trim().to_lowercase());
        let ikey = format!("i:{ip}");
        self.by_user.check(&ukey, now)?;
        self.by_ip.check(&ikey, now)?;

        let row = self.store.user_row_by_name(username.trim())?;
        let password_ok = match &row {
            Some(r) => password::verify_password(&r.password_hash, password),
            None => {
                password::burn_time(password);
                false
            }
        };
        let usable = row
            .as_ref()
            .filter(|r| password_ok && !r.user.disabled && (allow_admin || !r.user.is_admin));
        let Some(row) = usable else {
            let action = match row.as_ref() {
                _ if !password_ok => "login_failed",
                Some(r) if r.user.disabled => "login_refused_disabled",
                _ => "login_refused_admin_remote",
            };
            self.store.audit(
                row.as_ref().map(|r| r.user.id),
                action,
                &clean_for_log(username),
                ip,
                now,
            )?;
            self.by_user.fail(&ukey, now)?;
            self.by_ip.fail(&ikey, now)?;
            return Err(LoginError::InvalidCredentials);
        };
        self.by_user.success(&ukey);

        let uid = row.user.id;
        let stage = if row.user.totp_enabled {
            "totp"
        } else if (row.user.is_admin && self.cfg.require_admin_2fa)
            || self.store.get_setting(REQUIRE_2FA)?.as_deref() == Some("1")
        {
            "enroll"
        } else {
            "full"
        };
        let ns = session::new_session();
        self.store
            .insert_session(&ns, uid, stage, now, ip, user_agent)?;
        self.store.audit(
            Some(uid),
            if stage == "full" {
                "login"
            } else {
                "login_password_ok"
            },
            stage,
            ip,
            now,
        )?;
        Ok(match stage {
            "totp" => LoginOutcome::NeedsCode { pending: ns },
            "enroll" => LoginOutcome::MustEnroll { pending: ns },
            _ => LoginOutcome::SignedIn(ns),
        })
    }

    // ---- step 2: 2FA code or recovery code ----

    pub fn login_code(
        &mut self,
        pending_token: &str,
        input: &str,
        ip: &str,
        user_agent: &str,
        now: u64,
    ) -> Result<NewSession, LoginError> {
        let (hash, _, user) = self.pending(pending_token, "totp", now)?;
        let uid = user.user.id;
        let tkey = format!("t:{uid}");
        let ikey = format!("i:{ip}");
        self.by_code.check(&tkey, now)?;
        self.by_ip.check(&ikey, now)?;

        let secret = user
            .totp_secret
            .as_deref()
            .and_then(|s| self.store.open_totp(uid, s))
            .and_then(|s| Secret::from_base32(&s));
        let mut how = None;
        if let Some(step) = secret
            .as_ref()
            .and_then(|s| totp::verify(s, input, now, user.totp_last_step))
        {
            // Atomic: of two requests carrying the same code, only one wins.
            if self.store.claim_totp_step(uid, step)? {
                how = Some("totp");
            }
        } else {
            let hashes = self.store.recovery_hashes(uid)?;
            if let Some(i) = recovery::find(&hashes, input) {
                if self.store.delete_recovery(uid, &hashes[i])? {
                    how = Some("recovery_code");
                }
            }
        }

        let Some(how) = how else {
            self.store
                .audit(Some(uid), "login_code_failed", "", ip, now)?;
            let a = self.by_code.fail(&tkey, now);
            let b = self.by_ip.fail(&ikey, now);
            if let Err(locked) = a.and(b) {
                // Too many wrong codes: throw the half-finished sign-in away.
                self.store.delete_session(&hash)?;
                return Err(locked.into());
            }
            return Err(LoginError::InvalidCode);
        };
        self.by_code.success(&tkey);
        self.store.delete_session(&hash)?;
        let ns = session::new_session();
        self.store
            .insert_session(&ns, uid, "full", now, ip, user_agent)?;
        self.store.audit(Some(uid), "login", how, ip, now)?;
        Ok(ns)
    }

    // ---- 2FA setup ----

    /// Starts 2FA setup. Works from an "enroll" sign-in or a full session.
    pub fn enroll_start(&mut self, token: &str, now: u64) -> Result<EnrollStart, LoginError> {
        let (_, _, _, user) = self.enroll_context(token, now)?;
        if user.user.totp_enabled {
            return Err(LoginError::AlreadyEnrolled);
        }
        let secret = Secret::generate();
        self.store
            .conn
            .execute(
                "UPDATE users SET totp_pending_secret = ?2 WHERE id = ?1",
                params![
                    user.user.id,
                    self.store.seal_totp(user.user.id, &secret.to_base32())
                ],
            )
            .map_err(StoreError::from)?;
        Ok(EnrollStart {
            otpauth_uri: totp::otpauth_uri(&self.cfg.issuer, &user.user.username, &secret),
            secret_base32: secret.to_base32(),
        })
    }

    /// Finishes 2FA setup by proving the app works. Returns the recovery codes
    /// (shown once) and, when this finished a required enrolment, the full
    /// session.
    pub fn enroll_confirm(
        &mut self,
        token: &str,
        code: &str,
        ip: &str,
        user_agent: &str,
        now: u64,
    ) -> Result<(Vec<String>, Option<NewSession>), LoginError> {
        let (hash, stage, _, user) = self.enroll_context(token, now)?;
        let uid = user.user.id;
        if user.user.totp_enabled {
            return Err(LoginError::AlreadyEnrolled);
        }
        let tkey = format!("t:{uid}");
        self.by_code.check(&tkey, now)?;
        let pending = user
            .totp_pending_secret
            .as_deref()
            .and_then(|s| self.store.open_totp(uid, s))
            .and_then(|s| Secret::from_base32(&s))
            .ok_or(LoginError::NoEnrollment)?;
        let Some(step) = totp::verify(&pending, code, now, None) else {
            self.by_code.fail(&tkey, now)?;
            return Err(LoginError::InvalidCode);
        };
        self.by_code.success(&tkey);

        let codes = recovery::generate(recovery::DEFAULT_COUNT);
        {
            let tx = self.store.tx()?;
            tx.execute(
                "UPDATE users SET totp_secret = totp_pending_secret, totp_pending_secret = NULL, totp_enabled = 1, totp_last_step = ?2 WHERE id = ?1",
                params![uid, step as i64],
            )
            .map_err(StoreError::from)?;
            tx.execute(
                "DELETE FROM recovery_codes WHERE user_id = ?1",
                params![uid],
            )
            .map_err(StoreError::from)?;
            for c in &codes {
                tx.execute(
                    "INSERT INTO recovery_codes (user_id, hash) VALUES (?1, ?2)",
                    params![uid, c.hash],
                )
                .map_err(StoreError::from)?;
            }
            tx.commit().map_err(StoreError::from)?;
        }
        self.store.audit(Some(uid), "2fa_enabled", "", ip, now)?;
        let display = codes.into_iter().map(|c| c.display).collect();
        if stage == "enroll" {
            self.store.delete_session(&hash)?;
            let ns = session::new_session();
            self.store
                .insert_session(&ns, uid, "full", now, ip, user_agent)?;
            Ok((display, Some(ns)))
        } else {
            // Other devices must sign in again with the new second factor.
            self.store.delete_user_sessions(uid, Some(&hash))?;
            Ok((display, None))
        }
    }

    // ---- sessions ----

    /// Validates a session cookie. Only fully signed-in sessions pass.
    pub fn check_session(&mut self, token: &str, now: u64) -> Result<SessionInfo, SessionError> {
        let hash = session::token_hash(token);
        let row = self
            .store
            .session_row(&hash)?
            .filter(|r| r.stage == "full")
            .ok_or(SessionError::NotSignedIn)?;
        let Some(user) = self.store.get_user(row.user_id)?.filter(|u| !u.disabled) else {
            self.store.delete_session(&hash)?;
            return Err(SessionError::NotSignedIn);
        };
        let policy = if user.is_admin {
            SessionPolicy::ADMIN
        } else {
            SessionPolicy::USER
        };
        if let Err(e) = policy.check(row.created_at, row.last_seen, now) {
            self.store.delete_session(&hash)?;
            return Err(e.into());
        }
        if now.saturating_sub(row.last_seen) >= TOUCH_EVERY {
            self.store.touch_session(&hash, now)?;
        }
        Ok(SessionInfo {
            user,
            csrf: row.csrf,
            token_hash: hash,
        })
    }

    pub fn logout(&mut self, token: &str, ip: &str, now: u64) -> Result<(), StoreError> {
        let hash = session::token_hash(token);
        if let Some(row) = self.store.session_row(&hash)? {
            self.store.delete_session(&hash)?;
            self.store.audit(Some(row.user_id), "logout", "", ip, now)?;
        }
        Ok(())
    }

    pub fn change_password(
        &mut self,
        token: &str,
        old: &str,
        new: &str,
        ip: &str,
        now: u64,
    ) -> Result<(), LoginError> {
        let info = self.check_session(token, now)?;
        let uid = info.user.id;
        let key = format!("p:{uid}");
        self.by_code.check(&key, now)?;
        let row = self
            .store
            .user_row_by_id(uid)?
            .ok_or(SessionError::NotSignedIn)?;
        if !password::verify_password(&row.password_hash, old) {
            self.by_code.fail(&key, now)?;
            return Err(LoginError::InvalidCredentials);
        }
        self.by_code.success(&key);
        password::check_policy(&info.user.username, new)?;
        self.store
            .set_password_hash(uid, &password::hash_password(new))?;
        self.store
            .delete_user_sessions(uid, Some(&info.token_hash))?;
        self.store
            .audit(Some(uid), "password_changed", "", ip, now)?;
        Ok(())
    }

    // ---- administrator actions (the web layer also checks, this is the backstop) ----

    fn require_admin(&self, acting: UserId) -> Result<User, AdminError> {
        self.store
            .get_user(acting)?
            .filter(|u| u.is_admin && !u.disabled)
            .ok_or(AdminError::NotAdmin)
    }

    /// Creates an ordinary account. Administrators are never created here:
    /// the host administrator comes from first-run setup only.
    pub fn admin_create_user(
        &mut self,
        acting: UserId,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<UserId, AdminError> {
        self.admin_create_user_with_email(acting, username, password, None, now)
    }

    pub fn admin_create_user_with_email(
        &mut self,
        acting: UserId,
        username: &str,
        password: &str,
        email: Option<&str>,
        now: u64,
    ) -> Result<UserId, AdminError> {
        self.require_admin(acting)?;
        let id = self
            .store
            .create_user_with_email(username, password, false, email, now)?;
        self.store
            .audit(Some(acting), "user_created", username, "host", now)?;
        Ok(id)
    }

    pub fn admin_set_disabled(
        &mut self,
        acting: UserId,
        target: UserId,
        disabled: bool,
        now: u64,
    ) -> Result<(), AdminError> {
        self.require_admin(acting)?;
        let t = self.store.get_user(target)?.ok_or(AdminError::NotFound)?;
        if disabled && target == acting {
            return Err(AdminError::Refused("you cannot disable your own account"));
        }
        self.store
            .conn
            .execute(
                "UPDATE users SET disabled = ?2 WHERE id = ?1",
                params![target, disabled],
            )
            .map_err(StoreError::from)?;
        if disabled {
            self.store.delete_user_sessions(target, None)?;
        }
        self.store.audit(
            Some(acting),
            if disabled {
                "user_disabled"
            } else {
                "user_enabled"
            },
            &t.username,
            "host",
            now,
        )?;
        Ok(())
    }

    pub fn admin_reset_password(
        &mut self,
        acting: UserId,
        target: UserId,
        new: &str,
        now: u64,
    ) -> Result<(), AdminError> {
        self.require_admin(acting)?;
        let t = self.store.get_user(target)?.ok_or(AdminError::NotFound)?;
        password::check_policy(&t.username, new)?;
        self.store
            .set_password_hash(target, &password::hash_password(new))?;
        self.store.delete_user_sessions(target, None)?;
        self.store
            .audit(Some(acting), "password_reset", &t.username, "host", now)?;
        Ok(())
    }

    /// For a user who lost both their authenticator and recovery codes.
    pub fn admin_reset_2fa(
        &mut self,
        acting: UserId,
        target: UserId,
        now: u64,
    ) -> Result<(), AdminError> {
        self.require_admin(acting)?;
        let t = self.store.get_user(target)?.ok_or(AdminError::NotFound)?;
        if target == acting {
            return Err(AdminError::Refused("you cannot reset your own two-factor"));
        }
        let tx = self.store.tx()?;
        tx.execute(
            "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, totp_enabled = 0, totp_last_step = NULL WHERE id = ?1",
            params![target],
        )
        .map_err(StoreError::from)?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            params![target],
        )
        .map_err(StoreError::from)?;
        tx.commit().map_err(StoreError::from)?;
        self.store.delete_user_sessions(target, None)?;
        self.store
            .audit(Some(acting), "2fa_reset", &t.username, "host", now)?;
        Ok(())
    }

    // ---- helpers ----

    /// A half-finished sign-in of the given stage that has not timed out.
    fn pending(
        &mut self,
        token: &str,
        stage: &str,
        now: u64,
    ) -> Result<(String, SessionRow, UserRow), LoginError> {
        let hash = session::token_hash(token);
        let row = self
            .store
            .session_row(&hash)?
            .ok_or(LoginError::PendingExpired)?;
        if row.stage != stage || now.saturating_sub(row.created_at) >= PENDING_SECONDS {
            self.store.delete_session(&hash)?;
            return Err(LoginError::PendingExpired);
        }
        let user = self
            .store
            .user_row_by_id(row.user_id)?
            .filter(|u| !u.user.disabled)
            .ok_or(LoginError::PendingExpired)?;
        Ok((hash, row, user))
    }

    /// Either an "enroll" sign-in or a normal full session.
    fn enroll_context(
        &mut self,
        token: &str,
        now: u64,
    ) -> Result<(String, String, SessionRow, UserRow), LoginError> {
        let hash = session::token_hash(token);
        let row = self
            .store
            .session_row(&hash)?
            .ok_or(SessionError::NotSignedIn)?;
        if row.stage == "enroll" {
            let (hash, row, user) = self.pending(token, "enroll", now)?;
            return Ok((hash, "enroll".into(), row, user));
        }
        let info = self.check_session(token, now)?;
        let user = self
            .store
            .user_row_by_id(info.user.id)?
            .ok_or(SessionError::NotSignedIn)?;
        let row = self
            .store
            .session_row(&hash)?
            .ok_or(SessionError::NotSignedIn)?;
        Ok((hash, "full".into(), row, user))
    }
}

impl Store {
    pub(crate) fn claim_totp_step(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        let n = self.conn.execute(
            "UPDATE users SET totp_last_step = ?2 WHERE id = ?1 AND (totp_last_step IS NULL OR totp_last_step < ?2)",
            params![user, step as i64],
        )?;
        Ok(n == 1)
    }

    pub(crate) fn recovery_hashes(&self, user: UserId) -> Result<Vec<String>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT hash FROM recovery_codes WHERE user_id = ?1")?;
        let rows = st.query_map(params![user], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub(crate) fn delete_recovery(&self, user: UserId, hash: &str) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1 AND hash = ?2",
            params![user, hash],
        )? == 1)
    }

    pub(crate) fn set_password_hash(&self, user: UserId, hash: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE users SET password_hash = ?2 WHERE id = ?1",
            params![user, hash],
        )?;
        Ok(())
    }
}
