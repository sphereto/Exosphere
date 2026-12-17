// SPDX-License-Identifier: AGPL-3.0-only
//! The key the panel and the agent share, in a file only they can read.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use crate::Key;

/// Whether `sid` is the text form of a Windows security identifier.
pub fn is_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-").is_some_and(|rest| {
        rest.split('-')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

pub fn load_key(path: &Path) -> io::Result<Key> {
    fs::read(path)?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the key file is damaged"))
}

/// Reads the key, or makes one. On Windows the new file is opened only to the
/// system, administrators and (to read) `panel_sid`, before the key goes in.
pub fn create_or_load_key(path: &Path, panel_sid: Option<&str>) -> io::Result<Key> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = match options.open(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return load_key(path),
        other => other?,
    };
    let made = (|| {
        restrict(path, panel_sid)?;
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| io::Error::other("no random numbers"))?;
        file.write_all(&key)?;
        file.sync_all()?;
        Ok(key)
    })();
    if made.is_err() {
        let _ = fs::remove_file(path);
    }
    made
}

#[cfg(windows)]
fn restrict(path: &Path, panel_sid: Option<&str>) -> io::Result<()> {
    let root = std::env::var("SystemRoot").map_err(io::Error::other)?;
    let mut icacls = std::process::Command::new(format!(r"{root}\System32\icacls.exe"));
    icacls.arg(path).args([
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:F",
        "*S-1-5-32-544:F",
    ]);
    if let Some(sid) = panel_sid {
        if !is_sid(sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
        }
        icacls.arg(format!("*{sid}:R"));
    }
    if icacls.output()?.status.success() {
        Ok(())
    } else {
        Err(io::Error::other("icacls could not restrict the key file"))
    }
}

#[cfg(not(windows))]
fn restrict(_: &Path, _: Option<&str>) -> io::Result<()> {
    Ok(())
}
