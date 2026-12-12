// SPDX-License-Identifier: AGPL-3.0-only
//! Sign-in building blocks for Exosphere Panel. Pure logic, no database and no
//! HTTP: passwords, TOTP two-factor codes, recovery codes, session tokens and
//! login throttling. Time is always passed in, so every rule is testable.

pub mod password;
pub mod recovery;
pub mod secretbox;
pub mod session;
pub mod throttle;
pub mod totp;

use sha2::{Digest, Sha256};

/// Cryptographically secure random bytes from the operating system.
/// If the OS cannot provide randomness nothing here can be safe, so it panics.
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("operating system random source failed");
    buf
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// A fresh single-use link token (invite or password reset): returns the
/// token to put in the email and the hash to store. 256 bits of randomness,
/// so the hash only has to hide the token from someone who reads the
/// database; it does not need to be slow.
pub fn new_link_token() -> (String, String) {
    let token = hex(&random::<32>());
    let hash = sha256_hex(token.as_bytes());
    (token, hash)
}

/// The stored form of a link token received from a user.
pub fn hash_link_token(token: &str) -> String {
    sha256_hex(token.trim().as_bytes())
}

#[cfg(test)]
mod link_token_tests {
    use super::*;

    #[test]
    fn tokens_are_long_unique_and_hash_back() {
        let (a, ha) = new_link_token();
        let (b, hb) = new_link_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_ne!(ha, hb);
        assert_eq!(hash_link_token(&a), ha);
        assert_eq!(hash_link_token(&format!(" {a}\n")), ha);
        assert_ne!(ha, a);
    }
}
