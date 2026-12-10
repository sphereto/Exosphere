// SPDX-License-Identifier: AGPL-3.0-only
//! One-time recovery codes for when the authenticator app is lost.
//!
//! Codes are random, so storing a plain SHA-256 of each is safe (there is
//! nothing to guess a dictionary from). They are shown once and never stored
//! in readable form.

use subtle::ConstantTimeEq;

/// No 0/o, 1/l/i: easy to read off paper without mistakes. 31 symbols.
const ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";
/// 16 symbols is about 79 bits.
const CODE_LEN: usize = 16;
pub const DEFAULT_COUNT: usize = 10;

/// One generated code: show `display` to the user once, store `hash`.
#[derive(Debug, Clone)]
pub struct NewCode {
    pub display: String,
    pub hash: String,
}

fn random_symbols(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        for b in crate::random::<32>() {
            // 248 = 31 * 8: drop the bytes that would make some symbols likelier.
            if b < 248 && out.len() < n {
                out.push(ALPHABET[(b % 31) as usize]);
            }
        }
    }
    out
}

/// Lowercases and keeps letters and digits only, so "ABCD-efgh 1234" and
/// "abcdefgh1234" are the same code.
pub fn normalize(input: &str) -> String {
    input
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn hash(code: &str) -> String {
    crate::sha256_hex(normalize(code).as_bytes())
}

pub fn generate(count: usize) -> Vec<NewCode> {
    (0..count)
        .map(|_| {
            let sym = random_symbols(CODE_LEN);
            let display = sym
                .chunks(4)
                .map(|c| std::str::from_utf8(c).expect("alphabet is ascii"))
                .collect::<Vec<_>>()
                .join("-");
            NewCode {
                hash: hash(&display),
                display,
            }
        })
        .collect()
}

/// Index of the stored hash that matches `input`, if any. The caller must
/// delete that code so it cannot be used again.
pub fn find(stored_hashes: &[String], input: &str) -> Option<usize> {
    let candidate = hash(input);
    let mut found = None;
    for (i, h) in stored_hashes.iter().enumerate() {
        if bool::from(h.as_bytes().ct_eq(candidate.as_bytes())) && found.is_none() {
            found = Some(i);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_have_the_right_shape_and_are_distinct() {
        let codes = generate(DEFAULT_COUNT);
        assert_eq!(codes.len(), 10);
        for c in &codes {
            assert_eq!(c.display.len(), 19);
            assert_eq!(c.display.matches('-').count(), 3);
            assert!(
                c.display
                    .bytes()
                    .all(|b| b == b'-' || ALPHABET.contains(&b)),
                "{}",
                c.display
            );
            assert_eq!(c.hash.len(), 64);
        }
        let mut h: Vec<_> = codes.iter().map(|c| c.hash.clone()).collect();
        h.sort();
        h.dedup();
        assert_eq!(h.len(), 10);
    }

    #[test]
    fn matching_ignores_case_dashes_and_spaces_only() {
        let codes = generate(3);
        let stored: Vec<String> = codes.iter().map(|c| c.hash.clone()).collect();
        let c = &codes[1].display;
        assert_eq!(find(&stored, c), Some(1));
        assert_eq!(find(&stored, &c.to_uppercase()), Some(1));
        assert_eq!(find(&stored, &c.replace('-', " ")), Some(1));
        assert_eq!(find(&stored, &c.replace('-', "")), Some(1));
        let mut wrong = c.clone().into_bytes();
        wrong[0] = if wrong[0] == b'a' { b'b' } else { b'a' };
        assert_eq!(find(&stored, std::str::from_utf8(&wrong).unwrap()), None);
        assert_eq!(find(&stored, ""), None);
    }

    #[test]
    fn symbols_cover_the_whole_alphabet() {
        let mut seen = [false; 31];
        for b in random_symbols(4000) {
            seen[ALPHABET.iter().position(|&a| a == b).unwrap()] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }
}
