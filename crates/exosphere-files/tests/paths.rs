// SPDX-License-Identifier: AGPL-3.0-only
//! The text rules for paths, checked through every public operation.
//!
//! Each case names the exact reason it must be refused for, so removing one
//! rule changes a message and fails a test even if another rule would still
//! have refused the same input.

mod common;

use common::{make_zip, Env, Z};
use exosphere_files::{ExtractLimits, FileError};

const DRIVE: &str = "drive letter or alternate data stream";
const RESERVED: &str = "reserved Windows device name";
const TRAILING: &str = "component ends with a dot or space";

/// (path, the reason it must be refused for)
fn bad_paths() -> Vec<(String, &'static str)> {
    let mut v: Vec<(&str, &'static str)> = vec![
        // Absolute, drive letters, UNC.
        ("/etc/passwd", "absolute path"),
        ("/", "absolute path"),
        ("//server/share/x", "absolute path"),
        ("C:/Windows/x", DRIVE),
        ("C:x", DRIVE),
        ("\\\\server\\share\\x", "backslash in path"),
        ("C:\\Windows\\x", "backslash in path"),
        // Backslash tricks.
        ("a\\b", "backslash in path"),
        ("..\\x", "backslash in path"),
        // Parent, current, empty components.
        ("..", "parent-directory component"),
        ("a/../b", "parent-directory component"),
        ("../outside.txt", "parent-directory component"),
        ("a/b/../../../c", "parent-directory component"),
        ("./a", "current-directory component"),
        ("a/./b", "current-directory component"),
        ("a//b", "empty path component"),
        ("a/", "empty path component"),
        // NUL.
        ("a\0b", "NUL byte in path"),
        ("a.txt\0.png", "NUL byte in path"),
        // Reserved device names, with and without extension, any case.
        ("CON", RESERVED),
        ("con", RESERVED),
        ("dir/nul.txt", RESERVED),
        ("AUX", RESERVED),
        ("COM1", RESERVED),
        ("lpt9.log", RESERVED),
        ("a/PRN.tar.gz", RESERVED),
        ("COM\u{b2}", RESERVED),
        // Trailing dot or space.
        ("a.", TRAILING),
        ("dir/a ", TRAILING),
        // Alternate data streams.
        ("file.txt:stream", DRIVE),
        ("file.txt::$DATA", DRIVE),
        ("dir/a:b", DRIVE),
        // Other characters Windows refuses, 8.3 names.
        ("a|b", "invalid character in path"),
        ("a\nb", "invalid character in path"),
        ("PROGRA~1", "Windows short (8.3) name"),
    ];
    let long_component = "a".repeat(256);
    let long_path = "a/".repeat(3000);
    let mut out: Vec<(String, &'static str)> = v.drain(..).map(|(p, r)| (p.into(), r)).collect();
    out.push((long_component, "path component too long"));
    out.push((long_path, "path too long"));
    out
}

fn forbidden(why: &'static str) -> FileError {
    FileError::Forbidden(why)
}

/// The server folder is set up with one file and one folder so that every
/// operation has something legitimate to work with, and a snapshot is kept to
/// prove that a refused call changed nothing.
fn env_with_content() -> Env {
    let env = Env::new();
    env.put("keep.txt", b"keep");
    env.put("dir/inner.txt", b"inner");
    env.put_zip("ok.zip", &make_zip(&[Z::File("a.txt", b"hello")]));
    env
}

#[test]
fn every_operation_refuses_every_bad_path_and_changes_nothing() {
    for (path, why) in bad_paths() {
        let env = env_with_content();
        let before = env.tree();
        let want = forbidden(why);
        let ctx = format!("{path:?}");

        assert_eq!(env.fs.list(&path).unwrap_err(), want, "list {ctx}");
        assert_eq!(env.fs.read(&path).unwrap_err(), want, "read {ctx}");
        assert_eq!(
            env.fs.open_read(&path).map(|_| ()).unwrap_err(),
            want,
            "open_read {ctx}"
        );
        assert_eq!(env.fs.write(&path, b"x").unwrap_err(), want, "write {ctx}");
        assert_eq!(env.fs.mkdir(&path).unwrap_err(), want, "mkdir {ctx}");
        assert_eq!(env.fs.delete(&path).unwrap_err(), want, "delete {ctx}");
        assert_eq!(
            env.fs.rename(&path, "moved.txt").unwrap_err(),
            want,
            "rename from {ctx}"
        );
        assert_eq!(
            env.fs.rename("keep.txt", &path).unwrap_err(),
            want,
            "rename to {ctx}"
        );
        assert_eq!(
            env.fs
                .extract_zip(&path, "dest", ExtractLimits::default())
                .unwrap_err(),
            want,
            "extract source {ctx}"
        );
        assert_eq!(
            env.fs
                .extract_zip("ok.zip", &path, ExtractLimits::default())
                .unwrap_err(),
            want,
            "extract destination {ctx}"
        );

        assert_eq!(
            env.tree(),
            before,
            "a refused call changed the folder: {ctx}"
        );
        assert!(env.out_tree().is_empty(), "something escaped: {ctx}");
    }
}

/// The real-world form of the absolute-path rule: a path that points at an
/// actual file outside the folder must neither be read nor be written.
#[cfg(unix)]
#[test]
fn an_absolute_path_to_a_real_outside_file_is_not_read_or_written() {
    let env = Env::new();
    let secret = env.out().join("secret.txt");
    std::fs::write(&secret, "top secret").unwrap();
    let abs = secret.to_str().unwrap();

    assert_eq!(env.fs.read(abs).unwrap_err(), forbidden("absolute path"));
    assert_eq!(
        env.fs.write(abs, b"overwritten").unwrap_err(),
        forbidden("absolute path")
    );
    assert_eq!(env.fs.delete(abs).unwrap_err(), forbidden("absolute path"));
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "top secret");

    // ".." climbing out to the same file.
    let climb = format!(
        "../{}/secret.txt",
        env.out().file_name().unwrap().to_str().unwrap()
    );
    assert_eq!(
        env.fs.read(&climb).unwrap_err(),
        forbidden("parent-directory component")
    );
}

#[test]
fn the_empty_path_is_the_server_folder_and_cannot_be_changed() {
    let env = env_with_content();
    let before = env.tree();
    let root = forbidden("the server folder itself cannot be changed");

    // Reading the folder is fine.
    assert_eq!(env.fs.list("").unwrap().len(), 3);
    // Everything that would change or consume it is not.
    assert_eq!(env.fs.read("").unwrap_err(), FileError::NotAFile);
    assert_eq!(env.fs.write("", b"x").unwrap_err(), root);
    assert_eq!(env.fs.mkdir("").unwrap_err(), root);
    assert_eq!(env.fs.delete("").unwrap_err(), root);
    assert_eq!(env.fs.rename("", "x").unwrap_err(), root);
    assert_eq!(env.fs.rename("keep.txt", "").unwrap_err(), root);
    assert_eq!(env.tree(), before);
}

#[test]
fn good_names_that_only_look_odd_are_accepted() {
    let env = Env::new();
    for name in [
        "console.log",
        "COM10",
        "my world (1)",
        "a.b.c",
        "~backup",
        "notes~",
    ] {
        env.fs
            .write(name, b"x")
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(env.fs.read(name).unwrap(), b"x");
    }
}
