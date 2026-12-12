// SPDX-License-Identifier: AGPL-3.0-only
//! Email invitations and password-reset tokens.
//!
//! An invite is a single-use link sent to an address. Opening it lets the
//! recipient pick a username and password; the account is created with that
//! email address and (for a server invite) the permissions the inviter chose.
//!
//! The rules that matter:
//! - Only an owner of the server, or the host admin, can invite, and only for
//!   permissions they hold themselves.
//! - The link is checked again when it is used: if the inviter has since been
//!   disabled, removed, or lost the server, the invite is dead.
//! - Tokens are 256 random bits, stored only as a hash, and valid once.
//! - Sending is rate limited per inviter, per recipient and per server, and
//!   revoked or used invites still count, so revoking cannot be used to reset
//!   the counters.

use exosphere_auth::{hash_link_token, new_link_token};
use exosphere_core::perm::PermissionSet;
use rusqlite::{params, OptionalExtension};

use crate::servers::{join_permissions, parse_permissions, Server, ServerError};
use crate::store::{
    normalize_email, user_insert_error, valid_username, Store, StoreError, User, UserId,
};

/// How long an invite link works.
pub const INVITE_TTL: u64 = 7 * 24 * 3600;
/// How long a password-reset link works.
pub const RESET_TTL: u64 = 3600;

const PER_INVITER_HOUR: i64 = 10;
const PER_INVITER_DAY: i64 = 40;
const PER_EMAIL_DAY: i64 = 3;
const PENDING_PER_SERVER: i64 = 50;
const RESETS_PER_ACCOUNT_HOUR: i64 = 3;

/// A new invite. The token exists only here; it is never stored.
#[derive(Debug, Clone)]
pub struct InviteCreated {
    pub id: i64,
    pub token: String,
    pub email: String,
    pub expires_at: u64,
    pub server: Server,
    pub inviter: User,
    pub as_owner: bool,
    pub permissions: PermissionSet,
}

#[derive(Debug, Clone)]
pub enum InviteOutcome {
    /// No account has this address: an email with a link should be sent.
    Invited(InviteCreated),
    /// An account already uses this address and was given access directly.
    /// A notice email should be sent.
    Added {
        user: User,
        server: Server,
        inviter: User,
        permissions: PermissionSet,
    },
    /// The same for an owner assignment by the host admin.
    Assigned {
        user: User,
        server: Server,
        inviter: User,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvite {
    pub id: i64,
    pub email: String,
    pub permissions: PermissionSet,
    pub as_owner: bool,
    pub invited_by: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// What the recipient sees before choosing a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitePreview {
    pub email: String,
    pub server_name: String,
    pub inviter: String,
    pub as_owner: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum AcceptError {
    /// Unknown, expired, used, revoked, or the inviter no longer has the right
    /// to invite: all the same answer on purpose.
    #[error("this invitation link is not valid any more")]
    InvalidLink,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for AcceptError {
    fn from(e: rusqlite::Error) -> Self {
        AcceptError::Store(e.into())
    }
}

#[derive(Debug, Clone)]
pub struct Accepted {
    pub user: User,
    pub server: Server,
    pub inviter: User,
}

struct LiveInvite {
    id: i64,
    email: String,
    server: Server,
    permissions: PermissionSet,
    as_owner: bool,
    inviter: User,
}

/// A password-reset request that passed all checks. Send `token` to `email`.
#[derive(Debug, Clone)]
pub struct ResetRequest {
    pub user: User,
    pub email: String,
    pub token: String,
}

fn invalid(msg: &str) -> ServerError {
    ServerError::Invalid(msg.into())
}

impl Store {
    // ---- limits ----

    fn count(&self, sql: &str, p: impl rusqlite::Params) -> Result<i64, StoreError> {
        Ok(self.conn.query_row(sql, p, |r| r.get(0))?)
    }

    fn check_invite_limits(
        &self,
        inviter: UserId,
        email: &str,
        server: &str,
        now: u64,
    ) -> Result<(), ServerError> {
        let hour = now.saturating_sub(3600) as i64;
        let day = now.saturating_sub(86_400) as i64;
        let limited = |m: &str| Err(ServerError::RateLimited(m.into()));
        if self.count(
            "SELECT COUNT(*) FROM invites WHERE invited_by = ?1 AND created_at > ?2",
            params![inviter, hour],
        )? >= PER_INVITER_HOUR
        {
            return limited("too many invitations this hour; try again later");
        }
        if self.count(
            "SELECT COUNT(*) FROM invites WHERE invited_by = ?1 AND created_at > ?2",
            params![inviter, day],
        )? >= PER_INVITER_DAY
        {
            return limited("too many invitations today; try again tomorrow");
        }
        if self.count(
            "SELECT COUNT(*) FROM invites WHERE email = ?1 AND created_at > ?2",
            params![email, day],
        )? >= PER_EMAIL_DAY
        {
            return limited("that address was invited too often today; try again tomorrow");
        }
        if self.count(
            "SELECT COUNT(*) FROM invites WHERE server_id = ?1 AND accepted_at IS NULL AND revoked = 0 AND expires_at > ?2",
            params![server, now as i64],
        )? >= PENDING_PER_SERVER
        {
            return limited("this server has too many pending invitations; revoke some first");
        }
        Ok(())
    }

    // ---- creating invites ----

    /// Invites `email` to a server with the given permissions. If an account
    /// already uses that address it is added right away.
    pub fn invite_to_server(
        &mut self,
        actor: UserId,
        server: &str,
        email: &str,
        permissions: PermissionSet,
        confirm_high_impact: bool,
        now: u64,
    ) -> Result<InviteOutcome, ServerError> {
        let (s, access) = self.access(actor, server)?;
        access.can_grant(&permissions)?;
        if permissions.is_empty() {
            return Err(invalid("choose at least one permission"));
        }
        let risky: Vec<_> = permissions.iter().filter(|p| p.is_high_impact()).collect();
        if !risky.is_empty() && !confirm_high_impact {
            return Err(ServerError::HighImpactUnconfirmed(risky));
        }
        let email =
            normalize_email(email).ok_or_else(|| invalid("that email address is not valid"))?;
        let inviter = self.actor(actor)?;
        self.check_invite_limits(actor, &email, &s.id, now)?;

        if let Some(existing) = self.find_user_by_email(&email)? {
            // Same rules as adding by username (not an admin, not the owner,
            // not disabled).
            self.set_member(
                actor,
                &s.id,
                &existing.username,
                permissions.clone(),
                confirm_high_impact,
                now,
            )?;
            self.record_direct_add(actor, &email, &s.id, &permissions, now)?;
            return Ok(InviteOutcome::Added {
                user: existing,
                server: s,
                inviter,
                permissions,
            });
        }

        let created = self.insert_invite(&inviter, &s, &email, &permissions, false, now)?;
        Ok(InviteOutcome::Invited(created))
    }

    /// Host admin only: invite the future owner of a server that has none.
    pub fn invite_owner(
        &mut self,
        actor: UserId,
        server: &str,
        email: &str,
        now: u64,
    ) -> Result<InviteOutcome, ServerError> {
        let inviter = self.admin_actor(actor)?;
        let s = self.server_row(server)?.ok_or(ServerError::NotFound)?;
        if s.owner_id.is_some() {
            return Err(invalid(
                "this server already has an owner; reassign it from the server's page",
            ));
        }
        let email =
            normalize_email(email).ok_or_else(|| invalid("that email address is not valid"))?;
        self.check_invite_limits(actor, &email, &s.id, now)?;

        if let Some(existing) = self.find_user_by_email(&email)? {
            self.assign_owner(actor, &s.id, existing.id, now)?;
            self.record_direct_add(actor, &email, &s.id, &PermissionSet::empty(), now)?;
            let s = self.server_row(&s.id)?.ok_or(ServerError::NotFound)?;
            return Ok(InviteOutcome::Assigned {
                user: existing,
                server: s,
                inviter,
            });
        }
        // Only one pending owner invite per server.
        self.conn.execute(
            "UPDATE invites SET revoked = 1 WHERE server_id = ?1 AND as_owner = 1 AND accepted_at IS NULL AND revoked = 0",
            params![s.id],
        )?;
        let created =
            self.insert_invite(&inviter, &s, &email, &PermissionSet::empty(), true, now)?;
        Ok(InviteOutcome::Invited(created))
    }

    fn insert_invite(
        &mut self,
        inviter: &User,
        s: &Server,
        email: &str,
        permissions: &PermissionSet,
        as_owner: bool,
        now: u64,
    ) -> Result<InviteCreated, ServerError> {
        let (token, hash) = new_link_token();
        let expires_at = now + INVITE_TTL;
        let tx = self.tx()?;
        // A newer invite to the same address replaces the older one.
        tx.execute(
            "UPDATE invites SET revoked = 1 WHERE email = ?1 AND server_id = ?2 AND accepted_at IS NULL AND revoked = 0",
            params![email, s.id],
        )?;
        tx.execute(
            "INSERT INTO invites (token_hash, email, server_id, permissions, as_owner, invited_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                hash,
                email,
                s.id,
                join_permissions(permissions),
                as_owner,
                inviter.id,
                now as i64,
                expires_at as i64
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        self.audit(
            Some(inviter.id),
            "invite_sent",
            &format!("{} -> {email}", s.id),
            "",
            now,
        )?;
        Ok(InviteCreated {
            id,
            token,
            email: email.to_string(),
            expires_at,
            server: s.clone(),
            inviter: inviter.clone(),
            as_owner,
            permissions: permissions.clone(),
        })
    }

    /// Existing accounts are added without a link, but the attempt still
    /// counts against the rate limits, so invitations cannot be used to probe
    /// which addresses have accounts at a higher rate than they can be sent.
    fn record_direct_add(
        &self,
        actor: UserId,
        email: &str,
        server: &str,
        permissions: &PermissionSet,
        now: u64,
    ) -> Result<(), StoreError> {
        let (_, hash) = new_link_token();
        self.conn.execute(
            "INSERT INTO invites (token_hash, email, server_id, permissions, as_owner, invited_by, created_at, expires_at, accepted_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?6, ?6)",
            params![hash, email, server, join_permissions(permissions), actor, now as i64],
        )?;
        Ok(())
    }

    // ---- managing invites ----

    /// Pending invitations for a server. Owners and the host admin only.
    pub fn list_invites(
        &self,
        actor: UserId,
        server: &str,
        now: u64,
    ) -> Result<Vec<PendingInvite>, ServerError> {
        let (_, access) = self.access(actor, server)?;
        access.can_grant(&PermissionSet::empty())?;
        let mut st = self.conn.prepare(
            "SELECT i.id, i.email, i.permissions, i.as_owner, u.username, i.created_at, i.expires_at
             FROM invites i JOIN users u ON u.id = i.invited_by
             WHERE i.server_id = ?1 AND i.accepted_at IS NULL AND i.revoked = 0 AND i.expires_at > ?2
             ORDER BY i.created_at DESC",
        )?;
        let rows = st.query_map(params![server, now as i64], |r| {
            Ok(PendingInvite {
                id: r.get(0)?,
                email: r.get(1)?,
                permissions: parse_permissions(&r.get::<_, String>(2)?),
                as_owner: r.get(3)?,
                invited_by: r.get(4)?,
                created_at: r.get::<_, i64>(5)? as u64,
                expires_at: r.get::<_, i64>(6)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn revoke_invite(
        &mut self,
        actor: UserId,
        server: &str,
        invite: i64,
        now: u64,
    ) -> Result<(), ServerError> {
        let (_, access) = self.access(actor, server)?;
        access.can_grant(&PermissionSet::empty())?;
        let n = self.conn.execute(
            "UPDATE invites SET revoked = 1 WHERE id = ?1 AND server_id = ?2 AND accepted_at IS NULL AND revoked = 0",
            params![invite, server],
        )?;
        if n == 0 {
            return Err(ServerError::NotFound);
        }
        self.audit(
            Some(actor),
            "invite_revoked",
            &format!("{server}: invite {invite}"),
            "",
            now,
        )?;
        Ok(())
    }

    // ---- using an invite ----

    /// Finds an invite by token and checks that it can still be used.
    fn live_invite(&self, token: &str, now: u64) -> Result<Option<LiveInvite>, StoreError> {
        let hash = hash_link_token(token);
        let row = self
            .conn
            .query_row(
                "SELECT id, email, server_id, permissions, as_owner, invited_by
                 FROM invites
                 WHERE token_hash = ?1 AND accepted_at IS NULL AND revoked = 0 AND expires_at > ?2",
                params![hash, now as i64],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, UserId>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, email, Some(server_id), perms, as_owner, inviter_id)) = row else {
            return Ok(None);
        };
        let permissions = parse_permissions(&perms);
        // The inviter must still be allowed to do this, right now.
        let Ok((server, access)) = self.access(inviter_id, &server_id) else {
            return Ok(None);
        };
        let Some(inviter) = self.get_user(inviter_id)?.filter(|u| !u.disabled) else {
            return Ok(None);
        };
        if as_owner {
            if !inviter.is_admin || server.owner_id.is_some() {
                return Ok(None);
            }
        } else if access.can_grant(&permissions).is_err() {
            return Ok(None);
        }
        Ok(Some(LiveInvite {
            id,
            email,
            server,
            permissions,
            as_owner,
            inviter,
        }))
    }

    /// What to show on the invitation page. `None` for any link that cannot
    /// be used, without saying why.
    pub fn invite_preview(
        &self,
        token: &str,
        now: u64,
    ) -> Result<Option<InvitePreview>, StoreError> {
        Ok(self.live_invite(token, now)?.map(|i| InvitePreview {
            email: i.email,
            server_name: i.server.name,
            inviter: i.inviter.username,
            as_owner: i.as_owner,
        }))
    }

    /// Creates the account and gives it the access, all or nothing. A wrong
    /// username or weak password leaves the invite usable.
    pub fn accept_invite(
        &mut self,
        token: &str,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<Accepted, AcceptError> {
        let Some(inv) = self.live_invite(token, now)? else {
            return Err(AcceptError::InvalidLink);
        };
        if !valid_username(username) {
            return Err(StoreError::InvalidUsername.into());
        }
        exosphere_auth::password::check_policy(username, password).map_err(StoreError::from)?;
        // Slow on purpose; done before the write lock is taken.
        let hash = exosphere_auth::password::hash_password(password);

        let tx = self.conn.transaction()?;
        let claimed = tx.execute(
            "UPDATE invites SET accepted_at = ?2 WHERE id = ?1 AND accepted_at IS NULL AND revoked = 0 AND expires_at > ?2",
            params![inv.id, now as i64],
        )?;
        if claimed != 1 {
            return Err(AcceptError::InvalidLink);
        }
        tx.execute(
            "INSERT INTO users (username, password_hash, is_admin, email, created_at) VALUES (?1, ?2, 0, ?3, ?4)",
            params![username, hash, inv.email, now as i64],
        )
        .map_err(user_insert_error)?;
        let user_id = tx.last_insert_rowid();
        if inv.as_owner {
            let n = tx.execute(
                "UPDATE servers SET owner_id = ?2 WHERE id = ?1 AND owner_id IS NULL",
                params![inv.server.id, user_id],
            )?;
            if n != 1 {
                return Err(AcceptError::InvalidLink);
            }
        } else {
            tx.execute(
                "INSERT INTO server_members (server_id, user_id, permissions, added_by, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    inv.server.id,
                    user_id,
                    join_permissions(&inv.permissions),
                    inv.inviter.id,
                    now as i64
                ],
            )?;
        }
        tx.commit()?;

        self.audit(
            Some(user_id),
            "invite_accepted",
            &format!("{} as {username}", inv.server.id),
            "",
            now,
        )?;
        let user = self.get_user(user_id)?.ok_or(StoreError::NotFound)?;
        Ok(Accepted {
            user,
            server: inv.server,
            inviter: inv.inviter,
        })
    }

    // ---- password reset ----

    /// Starts a reset for the account using `email`, if there is one that is
    /// allowed to reset by email. Host admins are excluded: their password is
    /// only ever changed from the host PC. `None` covers every reason not to
    /// send, and callers must answer the same way in all cases.
    pub fn create_password_reset(
        &mut self,
        email: &str,
        now: u64,
    ) -> Result<Option<ResetRequest>, StoreError> {
        let Some(user) = self.find_user_by_email(email)? else {
            return Ok(None);
        };
        if user.is_admin || user.disabled {
            return Ok(None);
        }
        let Some(address) = user.email.clone() else {
            return Ok(None);
        };
        let recent = self.count(
            "SELECT COUNT(*) FROM password_resets WHERE user_id = ?1 AND created_at > ?2",
            params![user.id, now.saturating_sub(3600) as i64],
        )?;
        if recent >= RESETS_PER_ACCOUNT_HOUR {
            return Ok(None);
        }
        let (token, hash) = new_link_token();
        let tx = self.tx()?;
        // Only the newest link works.
        tx.execute(
            "UPDATE password_resets SET used = 1 WHERE user_id = ?1 AND used = 0",
            params![user.id],
        )?;
        tx.execute(
            "INSERT INTO password_resets (token_hash, user_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![hash, user.id, now as i64, (now + RESET_TTL) as i64],
        )?;
        tx.commit()?;
        self.audit(Some(user.id), "password_reset_requested", "", "", now)?;
        Ok(Some(ResetRequest {
            user,
            email: address,
            token,
        }))
    }

    /// Whether a reset link can still be used (for the page that asks for the
    /// new password).
    pub fn reset_is_valid(&self, token: &str, now: u64) -> Result<bool, StoreError> {
        Ok(self.live_reset(token, now)?.is_some())
    }

    fn live_reset(&self, token: &str, now: u64) -> Result<Option<User>, StoreError> {
        let hash = hash_link_token(token);
        let uid: Option<UserId> = self
            .conn
            .query_row(
                "SELECT user_id FROM password_resets WHERE token_hash = ?1 AND used = 0 AND expires_at > ?2",
                params![hash, now as i64],
                |r| r.get(0),
            )
            .optional()?;
        Ok(uid
            .map(|id| self.get_user(id))
            .transpose()?
            .flatten()
            .filter(|u| !u.disabled && !u.is_admin))
    }

    /// Sets the new password, uses up the link, and signs the account out
    /// everywhere. Two-factor stays on: email alone must not bypass it.
    pub fn redeem_password_reset(
        &mut self,
        token: &str,
        new_password: &str,
        now: u64,
    ) -> Result<User, AcceptError> {
        let Some(user) = self.live_reset(token, now)? else {
            return Err(AcceptError::InvalidLink);
        };
        exosphere_auth::password::check_policy(&user.username, new_password)
            .map_err(StoreError::from)?;
        let hash = exosphere_auth::password::hash_password(new_password);
        let tx = self.conn.transaction()?;
        let n = tx.execute(
            "UPDATE password_resets SET used = 1 WHERE token_hash = ?1 AND used = 0 AND expires_at > ?2",
            params![hash_link_token(token), now as i64],
        )?;
        if n != 1 {
            return Err(AcceptError::InvalidLink);
        }
        tx.execute(
            "UPDATE users SET password_hash = ?2 WHERE id = ?1",
            params![user.id, hash],
        )?;
        tx.execute(
            "UPDATE password_resets SET used = 1 WHERE user_id = ?1",
            params![user.id],
        )?;
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user.id])?;
        tx.commit()?;
        self.audit(Some(user.id), "password_reset_done", "", "", now)?;
        Ok(user)
    }
}
