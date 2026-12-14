// SPDX-License-Identifier: AGPL-3.0-only
//! Small filesystem helpers shared by the modules.

use std::fmt::Write as _;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::link::is_link;
use crate::BackupError;

pub(crate) const CHUNK: usize = 64 * 1024;

impl From<io::Error> for BackupError {
    /// Keeps only the *kind* of the error. The message of an `io::Error` can
    /// carry whatever wrote it, including paths.
    fn from(e: io::Error) -> Self {
        BackupError::Io(e.kind().to_string())
    }
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `lstat` of a backup file: it must exist and be a plain file. A link, a
/// folder or anything else in its place is not a backup.
pub(crate) fn regular_meta(path: &Path) -> Result<Metadata, BackupError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(BackupError::NotFound),
        Err(e) => return Err(e.into()),
    };
    if is_link(&meta) || !meta.is_file() {
        return Err(BackupError::Io("backup file is not a regular file".into()));
    }
    Ok(meta)
}

/// Opens a backup file after [`regular_meta`] and checks that what was opened
/// is still a plain file. Returns the file and its size.
pub(crate) fn open_regular(path: &Path) -> Result<(File, u64), BackupError> {
    regular_meta(path)?;
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(BackupError::NotFound),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(BackupError::Io("backup file is not a regular file".into()));
    }
    Ok((file, meta.len()))
}

/// SHA-256 of everything `reader` yields, reading at most `cap` bytes.
/// Returns the digest in hex and the number of bytes read.
pub(crate) fn hash_reader(mut reader: impl Read, cap: u64) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let want = usize::try_from(cap.saturating_sub(total).min(CHUNK as u64)).unwrap_or(CHUNK);
        if want == 0 {
            break;
        }
        let window = buf.get_mut(..want).unwrap_or(&mut []);
        let n = match reader.read(window) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(window.get(..n).unwrap_or(&[]));
        total += u64::try_from(n).unwrap_or(0);
    }
    Ok((hex(&hasher.finalize()), total))
}

/// Flushes a folder's entries to disk where the OS allows it. Best effort:
/// opening a folder fails on Windows, and then nothing is done.
pub(crate) fn sync_dir(dir: &Path) {
    let _ = File::open(dir).and_then(|d| d.sync_all());
}
