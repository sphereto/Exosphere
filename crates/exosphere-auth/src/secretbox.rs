// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypts small secrets stored in the database (2FA secrets, the mail
//! password), so that a copy of the database file alone does not reveal them.
//!
//! The key lives in a separate file. This protects a stolen or leaked
//! database or backup, not an attacker who can read both files on the host.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const PREFIX: &str = "enc1:";
const NONCE_LEN: usize = 24;

#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey([u8; 32]);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<hidden>)")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the secret key file is not valid")]
pub struct BadKey;

impl SecretKey {
    pub fn generate() -> Self {
        SecretKey(crate::random::<32>())
    }

    /// The text form kept in the key file.
    pub fn to_text(&self) -> String {
        STANDARD.encode(self.0)
    }

    pub fn from_text(text: &str) -> Result<Self, BadKey> {
        let bytes = STANDARD.decode(text.trim()).map_err(|_| BadKey)?;
        Ok(SecretKey(bytes.try_into().map_err(|_| BadKey)?))
    }

    /// `aad` ties the value to where it is stored (for example the user id),
    /// so a sealed value copied into another row will not open there.
    pub fn seal(&self, plaintext: &str, aad: &str) -> String {
        let nonce = crate::random::<NONCE_LEN>();
        let ct = XChaCha20Poly1305::new((&self.0).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .expect("encryption of a short value cannot fail");
        let mut blob = nonce.to_vec();
        blob.extend(ct);
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(blob))
    }

    /// `None` for anything that is not a value sealed with this key and `aad`.
    pub fn open(&self, sealed: &str, aad: &str) -> Option<String> {
        let blob = URL_SAFE_NO_PAD.decode(sealed.strip_prefix(PREFIX)?).ok()?;
        if blob.len() < NONCE_LEN + 16 {
            return None;
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let pt = XChaCha20Poly1305::new((&self.0).into())
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .ok()?;
        String::from_utf8(pt).ok()
    }
}

/// True if the text looks like something `seal` produced (as opposed to an
/// older value stored before encryption existed).
pub fn is_sealed(text: &str) -> bool {
    text.starts_with(PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_fresh_nonce() {
        let k = SecretKey::generate();
        let a = k.seal("JBSWY3DPEHPK3PXP", "totp:7");
        let b = k.seal("JBSWY3DPEHPK3PXP", "totp:7");
        assert_ne!(a, b);
        assert!(is_sealed(&a) && !a.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(k.open(&a, "totp:7").as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(k.open(&k.seal("", "x"), "x").as_deref(), Some(""));
    }

    #[test]
    fn wrong_key_wrong_context_and_tampering_all_fail() {
        let k = SecretKey::generate();
        let sealed = k.seal("secret", "totp:7");
        assert_eq!(SecretKey::generate().open(&sealed, "totp:7"), None);
        assert_eq!(k.open(&sealed, "totp:8"), None, "moved to another user");
        let mut bytes = sealed.clone().into_bytes();
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(k.open(&String::from_utf8(bytes).unwrap(), "totp:7"), None);
        for junk in ["", "enc1:", "enc1:AAAA", "plain text", "enc1:!!!"] {
            assert_eq!(k.open(junk, "totp:7"), None, "{junk:?}");
        }
    }

    #[test]
    fn key_text_form() {
        let k = SecretKey::generate();
        assert_eq!(SecretKey::from_text(&k.to_text()).unwrap(), k);
        assert_eq!(
            SecretKey::from_text(&format!("{}\n", k.to_text())).unwrap(),
            k
        );
        assert!(SecretKey::from_text("short").is_err());
        assert!(SecretKey::from_text("").is_err());
        assert_eq!(format!("{k:?}"), "SecretKey(<hidden>)");
    }
}
