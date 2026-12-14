// SPDX-License-Identifier: AGPL-3.0-only
//! Backup ids: made here, checked on every way in.
//!
//! An id is `b<unix seconds>-<8 hex digits>`, for example
//! `b1760000000-9f3a07c1`. The only characters an id may have are `a-z`,
//! `0-9` and `-`, so it can never hold a separator, `..`, a drive letter, a
//! NUL or the `.zip` / `.meta` suffixes of its own files.

use exosphere_core::sandbox::clean_relative;

use crate::BackupError;

/// Longest id accepted, in bytes.
pub const MAX_ID_LEN: usize = 40;

/// An id that passed [`validate`]. The path helpers of the store take this
/// type, so a method cannot build a path from an id nobody checked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidId<'a>(&'a str);

impl ValidId<'_> {
    pub(crate) fn as_str(&self) -> &str {
        self.0
    }
}

/// Checks the text of an id. Anything else is [`BackupError::BadId`].
pub(crate) fn validate(id: &str) -> Result<ValidId<'_>, BackupError> {
    let chars_ok = id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    // A leading '-' would look like an option to a command line tool that is
    // given `<id>.zip`; ids made here never start with one.
    if id.is_empty() || id.len() > MAX_ID_LEN || !chars_ok || id.starts_with('-') {
        return Err(BackupError::BadId);
    }
    // Windows device names (`con`, `nul`, `com1`...) are also refused, by the
    // same rule the file sandbox uses, so `con.zip` can never be opened.
    match clean_relative(id) {
        Ok(parts) if parts.len() == 1 && parts.first().map(String::as_str) == Some(id) => {
            Ok(ValidId(id))
        }
        _ => Err(BackupError::BadId),
    }
}

/// A new id for a backup made at `now`.
pub(crate) fn generate(now: u64) -> Result<String, BackupError> {
    let mut buf = [0u8; 4];
    getrandom::fill(&mut buf)
        .map_err(|_| BackupError::Io("no random source available".to_string()))?;
    Ok(format!("b{now}-{:08x}", u32::from_le_bytes(buf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_valid_even_for_the_largest_time() {
        for now in [0, 1, 1_760_000_000, u64::MAX] {
            let id = generate(now).unwrap();
            assert!(validate(&id).is_ok(), "{id}");
            assert!(id.len() <= MAX_ID_LEN);
        }
    }

    #[test]
    fn hostile_ids_are_refused() {
        let long = "a".repeat(41);
        for id in [
            "", ".", "..", "../x", "a/b", "a\\b", "a b", "a.zip", "a.meta", "C:", "c:x", "a\0b",
            "A", "ä", "con", "nul", "com1", "-rf", &long,
        ] {
            assert_eq!(validate(id).err(), Some(BackupError::BadId), "{id:?}");
        }
        assert!(validate(&"a".repeat(40)).is_ok());
        assert!(validate("b1760000000-9f3a07c1").is_ok());
    }
}
