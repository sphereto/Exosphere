// SPDX-License-Identifier: AGPL-3.0-only
//! Sign-in building blocks for Exosphere Panel. Pure logic, no database and no
//! HTTP: passwords, TOTP two-factor codes, recovery codes, session tokens and
//! login throttling. Time is always passed in, so every rule is testable.

pub mod password;
pub mod recovery;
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
