// SPDX-License-Identifier: AGPL-3.0-only
//! Cleaning of user-supplied relative paths.
//!
//! `exosphere_core::sandbox::clean_relative` is deliberately forgiving (it
//! accepts a leading `/`, treats `\` as a separator and drops empty and `.`
//! components). This crate is stricter: a path argument is *one* relative path
//! written with `/`, and anything else is refused, so a client that sends
//! something odd gets an error instead of a guess. The per-component Windows
//! rules (reserved names, `:`, trailing dot or space, 8.3 names, control
//! characters) are delegated to the core crate so there is one definition.
//!
//! These rules are text rules and apply on every OS, not only Windows.

use exosphere_core::sandbox::{clean_relative, SandboxError};

use crate::FileError;

/// Longest path accepted, in bytes.
const MAX_PATH_BYTES: usize = 4096;

/// Splits `rel` into safe components. The empty string is the server folder
/// itself and yields no components.
pub(crate) fn clean(rel: &str) -> Result<Vec<String>, FileError> {
    if rel.len() > MAX_PATH_BYTES {
        return Err(FileError::Forbidden("path too long"));
    }
    if rel.is_empty() {
        return Ok(Vec::new());
    }
    if rel.contains('\0') {
        return Err(FileError::Forbidden("NUL byte in path"));
    }
    if rel.contains('\\') {
        return Err(FileError::Forbidden("backslash in path"));
    }
    if rel.starts_with('/') {
        return Err(FileError::Forbidden("absolute path"));
    }
    let mut out = Vec::new();
    for comp in rel.split('/') {
        out.push(clean_component(comp)?);
    }
    Ok(out)
}

fn clean_component(comp: &str) -> Result<String, FileError> {
    match comp {
        "" => return Err(FileError::Forbidden("empty path component")),
        "." => return Err(FileError::Forbidden("current-directory component")),
        _ => {}
    }
    // `comp` holds no separator, so the core check sees exactly one component.
    match clean_relative(comp) {
        Ok(parts) if parts.len() == 1 => {}
        Ok(_) => return Err(FileError::Forbidden("path not allowed")),
        Err(e) => return Err(FileError::Forbidden(sandbox_reason(&e))),
    }
    if is_superscript_device(comp) {
        return Err(FileError::Forbidden("reserved Windows device name"));
    }
    Ok(comp.to_string())
}

fn sandbox_reason(e: &SandboxError) -> &'static str {
    match e {
        SandboxError::ParentDir => "parent-directory component",
        SandboxError::InvalidChar(_) => "invalid character in path",
        SandboxError::Colon => "drive letter or alternate data stream",
        SandboxError::ReservedName(_) => "reserved Windows device name",
        SandboxError::TrailingDotOrSpace(_) => "component ends with a dot or space",
        SandboxError::ShortName(_) => "Windows short (8.3) name",
        SandboxError::TooLong => "path component too long",
        SandboxError::ReparsePoint(_) | SandboxError::Io(_) => "path not allowed",
    }
}

/// Windows also treats `COM¹`, `COM²`, `COM³` and the `LPT` forms as devices;
/// the core list only has the ASCII digits.
fn is_superscript_device(comp: &str) -> bool {
    let stem = comp.split('.').next().unwrap_or(comp).trim_end();
    let upper = stem.to_uppercase();
    ["COM", "LPT"].iter().any(|p| {
        upper
            .strip_prefix(p)
            .is_some_and(|rest| matches!(rest, "\u{b9}" | "\u{b2}" | "\u{b3}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(s: &str) -> &'static str {
        match clean(s) {
            Err(FileError::Forbidden(why)) => why,
            other => panic!("{s:?} should be Forbidden, got {other:?}"),
        }
    }

    #[test]
    fn good_paths_split_into_components() {
        assert_eq!(clean("").unwrap(), Vec::<String>::new());
        assert_eq!(clean("a").unwrap(), ["a"]);
        assert_eq!(
            clean("plugins/Essentials/config.yml").unwrap(),
            ["plugins", "Essentials", "config.yml"]
        );
        assert_eq!(clean("my world (1)/level.dat").unwrap().len(), 2);
        // Names that only contain a reserved word are fine.
        assert!(clean("console.log").is_ok());
        assert!(clean("COM10").is_ok());
    }

    #[test]
    fn every_text_rule_has_its_own_reason() {
        assert_eq!(bad("/etc/passwd"), "absolute path");
        assert_eq!(bad("a/b\\c"), "backslash in path");
        assert_eq!(bad("\\\\server\\share"), "backslash in path");
        assert_eq!(bad("a\0b"), "NUL byte in path");
        assert_eq!(bad("a//b"), "empty path component");
        assert_eq!(bad("a/"), "empty path component");
        assert_eq!(bad("a/./b"), "current-directory component");
        assert_eq!(bad("a/../b"), "parent-directory component");
        assert_eq!(bad(".."), "parent-directory component");
        assert_eq!(bad("C:/Windows"), "drive letter or alternate data stream");
        assert_eq!(bad("a.txt:hidden"), "drive letter or alternate data stream");
        assert_eq!(bad("a/CON"), "reserved Windows device name");
        assert_eq!(bad("nul.txt"), "reserved Windows device name");
        assert_eq!(bad("lpt9.tar.gz"), "reserved Windows device name");
        assert_eq!(bad("COM\u{b9}"), "reserved Windows device name");
        assert_eq!(bad("lpt\u{b3}.log"), "reserved Windows device name");
        assert_eq!(bad("a."), "component ends with a dot or space");
        assert_eq!(bad("a/b "), "component ends with a dot or space");
        assert_eq!(bad("a|b"), "invalid character in path");
        assert_eq!(bad("PROGRA~1"), "Windows short (8.3) name");
        assert_eq!(bad(&"a".repeat(256)), "path component too long");
        assert_eq!(bad(&"a/".repeat(3000)), "path too long");
    }
}
