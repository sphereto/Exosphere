// SPDX-License-Identifier: AGPL-3.0-only
//! Password policy and Argon2id hashing.

use std::sync::OnceLock;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};

pub const MIN_CHARS: usize = 12;
/// Longest password accepted. Hashing cost grows with length, so unbounded
/// input would be a cheap way to burn the host's CPU.
pub const MAX_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("password must be at least {MIN_CHARS} characters")]
    TooShort,
    #[error("password must be at most {MAX_BYTES} bytes")]
    TooLong,
    #[error("password must not contain the username")]
    ContainsUsername,
    #[error("password is too common or too repetitive")]
    TooSimple,
}

const COMMON: &[&str] = &[
    "password1234",
    "password12345",
    "passwordpassword",
    "123456789012",
    "1234567890123",
    "qwertyuiop12",
    "qwertyuiopasdf",
    "iloveyou1234",
    "administrator",
    "letmein12345",
    "minecraft1234",
    "minecraftserver",
];

/// Length and obvious-weakness checks. No "must contain a symbol" rules:
/// length matters far more, and those rules push people to predictable tricks.
pub fn check_policy(username: &str, password: &str) -> Result<(), PasswordError> {
    if password.len() > MAX_BYTES {
        return Err(PasswordError::TooLong);
    }
    if password.chars().count() < MIN_CHARS {
        return Err(PasswordError::TooShort);
    }
    let lower = password.to_lowercase();
    let user = username.trim().to_lowercase();
    if user.len() >= 3 && lower.contains(&user) {
        return Err(PasswordError::ContainsUsername);
    }
    let mut distinct: Vec<char> = lower.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 5 || COMMON.contains(&lower.as_str()) {
        return Err(PasswordError::TooSimple);
    }
    Ok(())
}

fn argon() -> Argon2<'static> {
    // OWASP's minimum for Argon2id: 19 MiB memory, 2 passes, 1 lane.
    let params = Params::new(19 * 1024, 2, 1, None).expect("valid argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password into a self-describing string (`$argon2id$...`) holding
/// the algorithm, cost settings, salt and hash. Store that string as-is.
pub fn hash_password(password: &str) -> String {
    let hash: PasswordHash = argon()
        .hash_password_with_salt(password.as_bytes(), &crate::random::<16>())
        .expect("hashing with fixed valid parameters and a 16-byte salt cannot fail");
    hash.to_string()
}

/// True only if `password` matches `stored`. A malformed stored hash is a
/// mismatch, never a panic.
pub fn verify_password(stored: &str, password: &str) -> bool {
    if password.len() > MAX_BYTES {
        return false;
    }
    match PasswordHash::new(stored) {
        Ok(parsed) => argon()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Spends the same time as a real check. Call it when the username does not
/// exist so that response time does not reveal which usernames are real.
pub fn burn_time(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let stored = DUMMY.get_or_init(|| hash_password("dummy password for timing only"));
    let _ = verify_password(stored, password);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verifies_and_is_salted() {
        let a = hash_password("correct horse battery");
        let b = hash_password("correct horse battery");
        assert_ne!(a, b, "same password must give different hashes");
        assert!(a.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_password(&a, "correct horse battery"));
        assert!(!verify_password(&a, "correct horse batterY"));
        assert!(!verify_password(&a, ""));
    }

    /// Made by the code before the argon2 0.6 upgrade: what is already stored
    /// must keep working.
    #[test]
    fn a_hash_made_before_the_upgrade_still_verifies() {
        let old = "$argon2id$v=19$m=19456,t=2,p=1$Zokp4hTkA48xvDdKRAtC0g$UdjIUXNZDqmnw4f/3NBeHNDV20k5TsmZjiyf3bUqkLo";
        assert!(verify_password(old, "correct horse battery"));
        assert!(!verify_password(old, "correct horse batterY"));
    }

    #[test]
    fn garbage_hash_or_huge_password_is_just_a_mismatch() {
        assert!(!verify_password("", "x"));
        assert!(!verify_password("not a hash", "x"));
        let h = hash_password("correct horse battery");
        assert!(!verify_password(&h, &"a".repeat(MAX_BYTES + 1)));
    }

    #[test]
    fn policy() {
        assert_eq!(check_policy("bob", "short"), Err(PasswordError::TooShort));
        assert_eq!(
            check_policy("bob", &"x".repeat(MAX_BYTES + 1)),
            Err(PasswordError::TooLong)
        );
        assert_eq!(
            check_policy("alexander", "my-ALEXANDER-pass"),
            Err(PasswordError::ContainsUsername)
        );
        assert_eq!(
            check_policy("bob", "aaaaaaaaaaaaaaaa"),
            Err(PasswordError::TooSimple)
        );
        assert_eq!(
            check_policy("bob", "abababababab"),
            Err(PasswordError::TooSimple)
        );
        assert_eq!(
            check_policy("bob", "Password1234"),
            Err(PasswordError::TooSimple)
        );
        assert_eq!(check_policy("bob", "correct horse battery"), Ok(()));
        // Characters, not bytes, count toward the minimum.
        assert_eq!(check_policy("bob", "пароль-пароль-"), Ok(()));
        // Very short usernames do not forbid every password containing them.
        assert_eq!(check_policy("al", "my-al-passphrase"), Ok(()));
    }

    #[test]
    fn burn_time_does_not_panic() {
        burn_time("anything");
    }
}
