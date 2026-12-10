// SPDX-License-Identifier: AGPL-3.0-only
//! Time-based one-time codes (RFC 6238) as used by authenticator apps.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

pub const STEP_SECONDS: u64 = 30;
pub const DIGITS: u32 = 6;
pub const SECRET_BYTES: usize = 20;

/// A shared secret. Treat as a password: never log it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub [u8; SECRET_BYTES]);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<hidden>)")
    }
}

impl Secret {
    pub fn generate() -> Self {
        Secret(crate::random::<SECRET_BYTES>())
    }

    /// The text an authenticator app expects (base32, no padding).
    pub fn to_base32(&self) -> String {
        base32_encode(&self.0)
    }

    pub fn from_base32(text: &str) -> Option<Self> {
        let bytes = base32_decode(text)?;
        Some(Secret(bytes.try_into().ok()?))
    }
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let (mut buf, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for c in text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
    {
        let v = B32
            .iter()
            .position(|&b| b as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// RFC 4226 HOTP with SHA-1.
pub fn hotp(secret: &Secret, counter: u64, digits: u32) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(&secret.0).expect("hmac accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 10u32.pow(digits)
}

pub fn step_at(unix_seconds: u64) -> u64 {
    unix_seconds / STEP_SECONDS
}

/// Checks a code typed by the user.
///
/// Accepts the current 30-second step and one either side, to allow for clock
/// drift. `last_used_step` is the step of the last code this user got right;
/// a step at or before it is refused, so a code seen over a shoulder or
/// replayed by an attacker cannot be used twice. On success the caller must
/// store the returned step.
pub fn verify(
    secret: &Secret,
    input: &str,
    now_unix: u64,
    last_used_step: Option<u64>,
) -> Option<u64> {
    let digits: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != DIGITS as usize || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_at(now_unix);
    let mut matched = None;
    // Every candidate is checked, with no early exit, so timing says nothing.
    for step in now.saturating_sub(1)..=now + 1 {
        let want = format!(
            "{:0width$}",
            hotp(secret, step, DIGITS),
            width = DIGITS as usize
        );
        let ok: bool = want.as_bytes().ct_eq(digits.as_bytes()).into();
        let fresh = last_used_step.map_or(true, |last| step > last);
        if ok && fresh && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `otpauth://` link that authenticator apps read from a QR code.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &Secret) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        percent_encode(issuer),
        percent_encode(account),
        secret.to_base32(),
        percent_encode(issuer),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1, secret "12345678901234567890". The RFC lists
    /// 8-digit codes; the 6-digit code is the last six digits of those.
    fn rfc_secret() -> Secret {
        Secret(*b"12345678901234567890")
    }

    #[test]
    fn matches_rfc_6238_vectors() {
        let s = rfc_secret();
        let cases = [
            (59u64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ];
        for (t, eight) in cases {
            assert_eq!(hotp(&s, step_at(t), 8), eight, "T={t}");
            assert_eq!(
                hotp(&s, step_at(t), 6),
                eight % 1_000_000,
                "T={t} (6 digits)"
            );
        }
    }

    #[test]
    fn rfc_4226_hotp_vectors() {
        let s = rfc_secret();
        let want = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (counter, code) in want.iter().enumerate() {
            assert_eq!(hotp(&s, counter as u64, 6), *code);
        }
    }

    #[test]
    fn base32_round_trip_and_known_value() {
        let s = rfc_secret();
        assert_eq!(s.to_base32(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            Secret::from_base32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"),
            Some(s)
        );
        assert_eq!(Secret::from_base32("GEZDGNBV"), None, "wrong length");
        assert_eq!(Secret::from_base32("1111"), None, "not base32");
        let g = Secret::generate();
        assert_eq!(Secret::from_base32(&g.to_base32()), Some(g));
    }

    #[test]
    fn accepts_neighbour_steps_and_rejects_others() {
        let s = rfc_secret();
        let t = 1_000_000_000u64;
        let now = step_at(t);
        let code = |step: u64| format!("{:06}", hotp(&s, step, 6));
        assert_eq!(verify(&s, &code(now), t, None), Some(now));
        assert_eq!(verify(&s, &code(now - 1), t, None), Some(now - 1));
        assert_eq!(verify(&s, &code(now + 1), t, None), Some(now + 1));
        assert_eq!(verify(&s, &code(now - 2), t, None), None);
        assert_eq!(verify(&s, &code(now + 2), t, None), None);
    }

    #[test]
    fn a_code_cannot_be_used_twice() {
        let s = rfc_secret();
        let t = 1_000_000_000u64;
        let now = step_at(t);
        let code = format!("{:06}", hotp(&s, now, 6));
        let used = verify(&s, &code, t, None).unwrap();
        assert_eq!(verify(&s, &code, t, Some(used)), None, "replay refused");
        // An older code in the window is refused after a newer one was used.
        let older = format!("{:06}", hotp(&s, now - 1, 6));
        assert_eq!(verify(&s, &older, t, Some(used)), None);
        // The next step's code still works.
        let next = format!("{:06}", hotp(&s, now + 1, 6));
        assert_eq!(verify(&s, &next, t, Some(used)), Some(now + 1));
    }

    #[test]
    fn malformed_input_is_rejected() {
        let s = rfc_secret();
        let t = 59;
        for bad in ["", "12345", "1234567", "abcdef", "28 7082x", "２８７０８２"] {
            assert_eq!(verify(&s, bad, t, None), None, "{bad:?}");
        }
        // Spaces inside are fine (apps often show "287 082").
        assert_eq!(verify(&s, "287 082", t, None), Some(1));
    }

    #[test]
    fn leading_zeros_are_kept() {
        let s = rfc_secret();
        // T=1111111109 gives 07081804 -> six digits 081804.
        assert_eq!(
            verify(&s, "081804", 1111111109, None),
            Some(step_at(1111111109))
        );
    }

    #[test]
    fn uri_is_encoded_and_secret_is_hidden_in_debug() {
        let s = rfc_secret();
        let uri = otpauth_uri("Exosphere Panel", "bob@example.com", &s);
        assert_eq!(
            uri,
            "otpauth://totp/Exosphere%20Panel:bob%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Exosphere%20Panel&algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(format!("{s:?}"), "Secret(<hidden>)");
    }
}
