// SPDX-License-Identifier: AGPL-3.0-only
//! Keeps file paths inside a server's own folder.
//!
//! [`clean_relative`] checks the text of a user-supplied path against the
//! Windows tricks that escape or confuse a folder check. [`resolve`] adds a
//! check for symlinks and junctions on the part of the path that exists.
//!
//! This is the first line of defense. File operations must still re-check the
//! final location of the file they actually opened, because a path can change
//! between this check and the open (see the plan, step 3).

use std::path::{Path, PathBuf};

use thiserror::Error;

const MAX_COMPONENT_LEN: usize = 255;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SandboxError {
    #[error("path contains a parent-directory component")]
    ParentDir,
    #[error("path contains a character Windows does not allow: {0:?}")]
    InvalidChar(char),
    #[error("path contains a drive letter or an alternate data stream")]
    Colon,
    #[error("path component is a reserved Windows device name: {0}")]
    ReservedName(String),
    #[error("path component ends with a dot or a space: {0:?}")]
    TrailingDotOrSpace(String),
    #[error("path component looks like a Windows short (8.3) name: {0}")]
    ShortName(String),
    #[error("path component is longer than {MAX_COMPONENT_LEN} characters")]
    TooLong,
    #[error("path passes through a link or junction at {0}")]
    ReparsePoint(PathBuf),
    #[error("could not inspect path: {0}")]
    Io(String),
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6",
    "LPT7", "LPT8", "LPT9",
];

/// Splits a user-supplied path into safe components.
///
/// Both `/` and `\` separate components. Leading separators mean "the server's
/// root" (the UI shows `/` as the root), empty and `.` components are dropped,
/// and anything that could leave the folder or name a device is refused.
pub fn clean_relative(rel: &str) -> Result<Vec<String>, SandboxError> {
    let mut out = Vec::new();
    for comp in rel.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        check_component(comp)?;
        out.push(comp.to_string());
    }
    Ok(out)
}

fn check_component(comp: &str) -> Result<(), SandboxError> {
    if comp == ".." {
        return Err(SandboxError::ParentDir);
    }
    if comp.chars().count() > MAX_COMPONENT_LEN {
        return Err(SandboxError::TooLong);
    }
    for c in comp.chars() {
        if c == ':' {
            return Err(SandboxError::Colon);
        }
        if c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*') {
            return Err(SandboxError::InvalidChar(c));
        }
    }
    if comp.ends_with('.') || comp.ends_with(' ') {
        return Err(SandboxError::TrailingDotOrSpace(comp.to_string()));
    }
    // Windows treats "con", "CON.txt" and "con.tar.gz" all as the device CON.
    let stem = comp.split('.').next().unwrap_or(comp).trim_end();
    if RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r)) {
        return Err(SandboxError::ReservedName(comp.to_string()));
    }
    // Conservative: refuse anything shaped like PROGRA~1. This also refuses a
    // legitimate "file~1.txt"; accepted for safety.
    if is_short_name(comp) {
        return Err(SandboxError::ShortName(comp.to_string()));
    }
    Ok(())
}

fn is_short_name(comp: &str) -> bool {
    let base = comp.split('.').next().unwrap_or(comp);
    match base.rfind('~') {
        Some(i) => {
            let digits = &base[i + 1..];
            i > 0 && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// Joins `rel` onto `root` after [`clean_relative`], and refuses the result if
/// any existing part of it is a symlink or a junction.
pub fn resolve(root: &Path, rel: &str) -> Result<PathBuf, SandboxError> {
    let comps = clean_relative(rel)?;
    let mut cur = root.to_path_buf();
    let mut exists = true;
    for c in &comps {
        cur.push(c);
        if exists {
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_link(&meta) {
                        return Err(SandboxError::ReparsePoint(cur));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => exists = false,
                Err(e) => return Err(SandboxError::Io(e.to_string())),
            }
        }
    }
    Ok(cur)
}

#[cfg(windows)]
fn is_link(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Vec<String> {
        clean_relative(s).unwrap_or_else(|e| panic!("{s:?} should be allowed: {e}"))
    }

    fn bad(s: &str) -> SandboxError {
        clean_relative(s).expect_err(&format!("{s:?} should be refused"))
    }

    #[test]
    fn normal_paths_are_allowed() {
        assert_eq!(ok(""), Vec::<String>::new());
        assert_eq!(ok("/"), Vec::<String>::new());
        assert_eq!(ok("world/level.dat"), ["world", "level.dat"]);
        assert_eq!(
            ok("/plugins/Essentials/config.yml"),
            ["plugins", "Essentials", "config.yml"]
        );
        assert_eq!(
            ok(r"config\paper-global.yml"),
            ["config", "paper-global.yml"]
        );
        assert_eq!(ok("./a//b/./c"), ["a", "b", "c"]);
        assert_eq!(ok("whitelist.json"), ["whitelist.json"]);
        assert_eq!(ok("my world (1)"), ["my world (1)"]);
    }

    #[test]
    fn parent_directory_is_refused_in_both_separators() {
        assert_eq!(bad(".."), SandboxError::ParentDir);
        assert_eq!(bad("a/../b"), SandboxError::ParentDir);
        assert_eq!(bad(r"a\..\b"), SandboxError::ParentDir);
        assert_eq!(bad("../../Windows/System32"), SandboxError::ParentDir);
    }

    #[test]
    fn drive_letters_and_streams_are_refused() {
        assert_eq!(bad(r"C:\Windows"), SandboxError::Colon);
        assert_eq!(bad("C:foo"), SandboxError::Colon);
        assert_eq!(bad("server.properties:hidden"), SandboxError::Colon);
        assert_eq!(bad("file.txt::$DATA"), SandboxError::Colon);
    }

    #[test]
    fn reserved_device_names_are_refused_with_or_without_extension() {
        for name in [
            "CON",
            "con",
            "nul",
            "Aux.txt",
            "COM1",
            "com9.log",
            "LPT3.tar.gz",
            "CONIN$",
            "con .txt",
        ] {
            assert!(
                matches!(bad(&format!("a/{name}")), SandboxError::ReservedName(_)),
                "{name} should be reserved"
            );
        }
        // Names that merely contain a reserved word are fine.
        ok("console.log");
        ok("communist");
        ok("COM10");
    }

    #[test]
    fn trailing_dot_or_space_is_refused() {
        assert!(matches!(bad("a."), SandboxError::TrailingDotOrSpace(_)));
        assert!(matches!(bad("a/b "), SandboxError::TrailingDotOrSpace(_)));
    }

    #[test]
    fn forbidden_characters_are_refused() {
        for s in ["a|b", "a?b", "a*b", "a<b", "a>b", "a\"b", "a\0b", "a\nb"] {
            assert!(matches!(bad(s), SandboxError::InvalidChar(_)), "{s:?}");
        }
    }

    #[test]
    fn short_names_are_refused() {
        assert!(matches!(bad("PROGRA~1"), SandboxError::ShortName(_)));
        assert!(matches!(bad("a/MYFILE~2.TXT"), SandboxError::ShortName(_)));
        ok("~backup"); // a leading tilde is a normal name
        ok("notes~"); // no digits after the tilde
    }

    #[test]
    fn very_long_components_are_refused() {
        assert_eq!(bad(&"a".repeat(256)), SandboxError::TooLong);
        ok(&"a".repeat(255));
    }

    #[test]
    fn resolve_joins_under_the_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("world")).unwrap();
        let p = resolve(dir.path(), "/world/new-file.dat").unwrap();
        assert_eq!(p, dir.path().join("world").join("new-file.dat"));
        assert_eq!(resolve(dir.path(), "/").unwrap(), dir.path());
        assert!(resolve(dir.path(), "../x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_refuses_symlinks_pointing_outside() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "x").unwrap();
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();

        let err = resolve(root.path(), "link/secret.txt").unwrap_err();
        assert!(matches!(err, SandboxError::ReparsePoint(_)), "{err:?}");
        // The link itself is refused too, so it cannot be read or replaced through us.
        assert!(matches!(
            resolve(root.path(), "link").unwrap_err(),
            SandboxError::ReparsePoint(_)
        ));
    }

    /// Junctions are the Windows way to escape a folder without admin rights,
    /// so this is the check that matters on the real filesystem (NTFS).
    #[cfg(windows)]
    #[test]
    fn resolve_refuses_junctions_pointing_outside() {
        use std::os::windows::process::CommandExt;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "x").unwrap();
        let root = tempfile::tempdir().unwrap();
        let link = root.path().join("link");
        let status = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/C mklink /J \"{}\" \"{}\"",
                link.display(),
                outside.path().display()
            ))
            .output()
            .expect("cmd runs");
        assert!(status.status.success(), "mklink failed: {status:?}");

        let err = resolve(root.path(), "link/secret.txt").unwrap_err();
        assert!(matches!(err, SandboxError::ReparsePoint(_)), "{err:?}");
        assert!(matches!(
            resolve(root.path(), "link").unwrap_err(),
            SandboxError::ReparsePoint(_)
        ));
    }
}
