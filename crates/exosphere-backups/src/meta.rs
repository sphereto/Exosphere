// SPDX-License-Identifier: AGPL-3.0-only
//! The sidecar file `<id>.meta`: checksum, creation time and lock flag.
//!
//! Plain text, one `key=value` per line after a fixed first line:
//!
//! ```text
//! exosphere-backup 1
//! created=1760000000
//! size=1234567
//! sha256=<64 lowercase hex digits>
//! locked=0
//! ```
//!
//! Parsing is strict: another first line, an unknown or repeated key, a
//! missing key, a bad number or checksum, or a file over 1 KiB is a damaged
//! sidecar. It is always written to a temporary file, flushed and renamed.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::fsx::{regular_meta, sync_dir};
use crate::{hook, BackupError};

const MAGIC: &str = "exosphere-backup 1";
const MAX_META_BYTES: u64 = 1024;

/// What the sidecar holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Meta {
    pub created: u64,
    /// Size of the zip file when it was made.
    pub size: u64,
    pub sha256: String,
    pub locked: bool,
}

fn damaged() -> BackupError {
    BackupError::Io("damaged backup metadata".into())
}

impl Meta {
    pub(crate) fn render(&self) -> String {
        format!(
            "{MAGIC}\ncreated={}\nsize={}\nsha256={}\nlocked={}\n",
            self.created,
            self.size,
            self.sha256,
            u8::from(self.locked)
        )
    }

    pub(crate) fn parse(text: &str) -> Option<Meta> {
        let mut lines = text.lines();
        if lines.next()? != MAGIC {
            return None;
        }
        let (mut created, mut size, mut sha256, mut locked) = (None, None, None, None);
        for line in lines {
            let (key, value) = line.split_once('=')?;
            match key {
                "created" if created.is_none() => created = Some(value.parse::<u64>().ok()?),
                "size" if size.is_none() => size = Some(value.parse::<u64>().ok()?),
                "sha256" if sha256.is_none() => {
                    let ok = value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                    if !ok {
                        return None;
                    }
                    sha256 = Some(value.to_string());
                }
                "locked" if locked.is_none() => {
                    locked = Some(match value {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    });
                }
                _ => return None,
            }
        }
        Some(Meta {
            created: created?,
            size: size?,
            sha256: sha256?,
            locked: locked?,
        })
    }
}

/// Reads and parses a sidecar. A missing file is `NotFound`; anything wrong
/// with the file itself is a damaged sidecar (`Io`), never a panic.
pub(crate) fn read(path: &Path) -> Result<Meta, BackupError> {
    let meta = match regular_meta(path) {
        Ok(m) => m,
        Err(BackupError::NotFound) => return Err(BackupError::NotFound),
        Err(_) => return Err(damaged()),
    };
    if meta.len() > MAX_META_BYTES {
        return Err(damaged());
    }
    let file = fs::File::open(path)?;
    let mut text = String::new();
    // Capped again at read time: the file may have grown since the lstat.
    file.take(MAX_META_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| damaged())?;
    if u64::try_from(text.len()).map_or(true, |n| n > MAX_META_BYTES) {
        return Err(damaged());
    }
    Meta::parse(&text).ok_or_else(damaged)
}

/// Writes `meta` to `tmp`, flushes it, and renames it to `dst`. On failure
/// `tmp` is removed again. `dst` is replaced atomically if it exists.
pub(crate) fn write_atomic(tmp: &Path, dst: &Path, meta: &Meta) -> Result<(), BackupError> {
    let result = (|| -> Result<(), BackupError> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
        file.write_all(meta.render().as_bytes())?;
        file.sync_all()?;
        drop(file);
        hook::fail("meta-rename")?;
        fs::rename(tmp, dst)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    } else if let Some(dir) = dst.parent() {
        sync_dir(dir);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Meta {
        Meta {
            created: 1_760_000_000,
            size: 42,
            sha256: "a".repeat(64),
            locked: true,
        }
    }

    #[test]
    fn render_then_parse_is_the_same() {
        assert_eq!(Meta::parse(&good().render()), Some(good()));
    }

    #[test]
    fn anything_unexpected_is_damaged() {
        let ok = good().render();
        let bad = [
            "".to_string(),
            "exosphere-backup 2\ncreated=1\nsize=1\nsha256=".to_string()
                + &"a".repeat(64)
                + "\nlocked=0\n",
            ok.replace("created=1760000000", "created=-1"),
            ok.replace("locked=1", "locked=2"),
            ok.replace(&"a".repeat(64), &"A".repeat(64)),
            ok.replace(&"a".repeat(64), &"a".repeat(63)),
            format!("{ok}locked=0\n"),
            format!("{ok}extra=1\n"),
            ok.replace("size=42\n", ""),
            ok.replace("created=", "created ="),
            "\0\0\0".to_string(),
        ];
        for text in bad {
            assert_eq!(Meta::parse(&text), None, "{text:?}");
        }
    }
}
