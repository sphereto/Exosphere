// SPDX-License-Identifier: AGPL-3.0-only
//! Session tokens and expiry rules.
//!
//! The browser holds the random token; the database holds only its SHA-256.
//! A stolen database therefore cannot be replayed as logins.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use subtle::ConstantTimeEq;

/// A new session's secrets. Give `token` to the browser (cookie) and `csrf`
/// to the page; store `token_hash` and `csrf` server-side.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub token: String,
    pub token_hash: String,
    pub csrf: String,
}

pub fn new_session() -> NewSession {
    let token = URL_SAFE_NO_PAD.encode(crate::random::<32>());
    NewSession {
        token_hash: token_hash(&token),
        token,
        csrf: URL_SAFE_NO_PAD.encode(crate::random::<32>()),
    }
}

pub fn token_hash(token: &str) -> String {
    crate::sha256_hex(token.as_bytes())
}

/// True if the CSRF value sent by the page equals the session's.
pub fn csrf_matches(expected: &str, presented: &str) -> bool {
    bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    /// Ends the session after this long without a request.
    pub idle_seconds: u64,
    /// Ends the session this long after sign-in, however active.
    pub absolute_seconds: u64,
}

impl SessionPolicy {
    /// Host-admin sessions are short: they can create servers and change
    /// networking.
    pub const ADMIN: SessionPolicy = SessionPolicy {
        idle_seconds: 30 * 60,
        absolute_seconds: 12 * 3600,
    };
    pub const USER: SessionPolicy = SessionPolicy {
        idle_seconds: 12 * 3600,
        absolute_seconds: 14 * 24 * 3600,
    };

    pub fn check(&self, created_at: u64, last_seen: u64, now: u64) -> Result<(), Expired> {
        if now.saturating_sub(created_at) >= self.absolute_seconds {
            Err(Expired::TooOld)
        } else if now.saturating_sub(last_seen) >= self.idle_seconds {
            Err(Expired::Idle)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Expired {
    #[error("session was idle too long")]
    Idle,
    #[error("session is too old; sign in again")]
    TooOld,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_unique_and_stored_hashed() {
        let a = new_session();
        let b = new_session();
        assert_eq!(a.token.len(), 43);
        assert_ne!(a.token, b.token);
        assert_ne!(a.csrf, b.csrf);
        assert_ne!(a.token, a.csrf);
        assert_eq!(a.token_hash, token_hash(&a.token));
        assert_eq!(a.token_hash.len(), 64);
        assert!(!a.token_hash.contains(&a.token));
    }

    #[test]
    fn csrf_comparison() {
        assert!(csrf_matches("abc", "abc"));
        assert!(!csrf_matches("abc", "abd"));
        assert!(!csrf_matches("abc", "abcd"));
        assert!(!csrf_matches("abc", ""));
    }

    #[test]
    fn idle_and_absolute_expiry() {
        let p = SessionPolicy::ADMIN;
        let t0 = 1_000_000;
        assert_eq!(p.check(t0, t0, t0), Ok(()));
        assert_eq!(p.check(t0, t0 + 1799, t0 + 1799), Ok(()));
        assert_eq!(p.check(t0, t0, t0 + 1800), Err(Expired::Idle));
        // Active the whole time still ends at the absolute limit.
        assert_eq!(p.check(t0, t0 + 12 * 3600 - 10, t0 + 12 * 3600 - 5), Ok(()));
        assert_eq!(
            p.check(t0, t0 + 12 * 3600 - 10, t0 + 12 * 3600),
            Err(Expired::TooOld)
        );
        // A clock that went backwards does not panic or expire the session.
        assert_eq!(p.check(t0, t0, t0 - 5), Ok(()));
    }

    #[test]
    fn admin_is_stricter_than_user() {
        const { assert!(SessionPolicy::ADMIN.idle_seconds < SessionPolicy::USER.idle_seconds) };
        const { assert!(SessionPolicy::ADMIN.absolute_seconds < SessionPolicy::USER.absolute_seconds) };
    }
}
