// SPDX-License-Identifier: AGPL-3.0-only
//! The plain file operations: what they do, what they refuse, and their limits.

mod common;

use std::io::Read;

use common::Env;
use exosphere_files::{FileError, FileLimits, FileRoot};

fn limits(max_read: u64, max_write: u64, max_dir_entries: usize) -> FileLimits {
    FileLimits {
        max_read,
        max_write,
        max_dir_entries,
    }
}

#[test]
fn default_limits_are_the_documented_ones() {
    let d = FileLimits::default();
    assert_eq!(d.max_read, 2 * 1024 * 1024);
    assert_eq!(d.max_write, 256 * 1024 * 1024);
    assert_eq!(d.max_dir_entries, 5000);
}

// ---- FileRoot::new ---------------------------------------------------------

#[test]
fn the_root_must_be_an_existing_folder() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        FileRoot::new(dir.path().join("nope"), FileLimits::default()).unwrap_err(),
        FileError::NotFound
    );
    let file = dir.path().join("f");
    std::fs::write(&file, "x").unwrap();
    assert_eq!(
        FileRoot::new(file, FileLimits::default()).unwrap_err(),
        FileError::NotADirectory
    );
    assert!(FileRoot::new(dir.path().to_path_buf(), FileLimits::default()).is_ok());
}

// ---- list ------------------------------------------------------------------

#[test]
fn list_puts_folders_first_then_sorts_by_name_ignoring_case() {
    let env = Env::new();
    env.put("b.txt", b"12345");
    env.put("A.txt", b"");
    env.put("c.txt", b"x");
    std::fs::create_dir(env.root().join("zeta")).unwrap();
    std::fs::create_dir(env.root().join("Alpha")).unwrap();

    let names: Vec<_> = env
        .fs
        .list("")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["Alpha", "zeta", "A.txt", "b.txt", "c.txt"]);
}

#[test]
fn list_reports_kind_size_and_modification_time() {
    let env = Env::new();
    env.put("sub/file.bin", b"12345");
    let top = env.fs.list("").unwrap();
    assert_eq!(top.len(), 1);
    assert!(top[0].is_dir);
    assert_eq!(top[0].size, 0, "a folder has size 0");

    let inner = env.fs.list("sub").unwrap();
    assert_eq!(inner.len(), 1);
    assert_eq!(inner[0].name, "file.bin");
    assert!(!inner[0].is_dir);
    assert_eq!(inner[0].size, 5);
    let modified = inner[0].modified.expect("a modification time");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        modified <= now + 5 && modified + 3600 >= now,
        "{modified} vs {now}"
    );
}

#[test]
fn list_refuses_more_entries_than_the_limit() {
    let env = Env::with_limits(limits(1024, 1024, 3));
    for n in 0..3 {
        env.put(&format!("f{n}"), b"");
    }
    assert_eq!(
        env.fs.list("").unwrap().len(),
        3,
        "exactly the limit is fine"
    );
    env.put("f3", b"");
    assert_eq!(env.fs.list("").unwrap_err(), FileError::TooLarge);
}

#[test]
fn list_errors() {
    let env = Env::new();
    env.put("file.txt", b"x");
    assert_eq!(env.fs.list("missing").unwrap_err(), FileError::NotFound);
    assert_eq!(
        env.fs.list("file.txt").unwrap_err(),
        FileError::NotADirectory
    );
    assert_eq!(
        env.fs.list("file.txt/below").unwrap_err(),
        FileError::NotADirectory
    );
}

// ---- read / open_read ------------------------------------------------------

#[test]
fn read_returns_the_content_up_to_max_read_and_no_more() {
    let env = Env::with_limits(limits(10, 1024, 100));
    env.put("ten.txt", &[b'a'; 10]);
    env.put("eleven.txt", &[b'a'; 11]);
    assert_eq!(env.fs.read("ten.txt").unwrap(), vec![b'a'; 10]);
    assert_eq!(env.fs.read("eleven.txt").unwrap_err(), FileError::TooLarge);
}

#[test]
fn open_read_has_no_size_limit_and_reports_the_size() {
    let env = Env::with_limits(limits(10, 1024, 100));
    env.put("big.bin", &[7u8; 5000]);
    let (mut file, len) = env.fs.open_read("big.bin").unwrap();
    assert_eq!(len, 5000);
    let mut data = Vec::new();
    file.read_to_end(&mut data).unwrap();
    assert_eq!(data.len(), 5000);
}

#[test]
fn read_errors() {
    let env = Env::new();
    env.put("dir/file.txt", b"x");
    env.put("plain", b"x");
    assert_eq!(env.fs.read("nope").unwrap_err(), FileError::NotFound);
    assert_eq!(env.fs.read("dir/nope").unwrap_err(), FileError::NotFound);
    assert_eq!(env.fs.read("nodir/nope").unwrap_err(), FileError::NotFound);
    assert_eq!(env.fs.read("dir").unwrap_err(), FileError::NotAFile);
    assert_eq!(
        env.fs.open_read("dir").map(|_| ()).unwrap_err(),
        FileError::NotAFile
    );
    assert_eq!(
        env.fs.read("plain/x").unwrap_err(),
        FileError::NotADirectory
    );
}

// ---- write -----------------------------------------------------------------

#[test]
fn write_creates_and_replaces_files() {
    let env = Env::new();
    env.fs.write("a.txt", b"one").unwrap();
    assert_eq!(env.get("a.txt"), b"one");
    env.fs.write("a.txt", b"second version").unwrap();
    assert_eq!(env.get("a.txt"), b"second version");
    env.fs.write("a.txt", b"").unwrap();
    assert_eq!(env.get("a.txt"), b"");

    env.fs.mkdir("sub").unwrap();
    env.fs.write("sub/b.txt", b"in a folder").unwrap();
    assert_eq!(env.get("sub/b.txt"), b"in a folder");
}

#[test]
fn write_leaves_no_temporary_file_behind() {
    let env = Env::new();
    env.fs.write("a.txt", b"one").unwrap();
    env.fs.write("a.txt", b"two").unwrap();
    assert_eq!(env.tree(), ["a.txt"]);
}

#[test]
fn write_refuses_more_than_max_write_and_touches_nothing() {
    let env = Env::with_limits(limits(1024, 4, 100));
    env.fs.write("a.txt", b"1234").unwrap();
    assert_eq!(
        env.fs.write("a.txt", b"12345").unwrap_err(),
        FileError::TooLarge
    );
    assert_eq!(
        env.fs.write("new.txt", b"12345").unwrap_err(),
        FileError::TooLarge
    );
    assert_eq!(env.get("a.txt"), b"1234", "the old content survives");
    assert_eq!(env.tree(), ["a.txt"], "no new file and no temporary file");
}

#[test]
fn write_errors() {
    let env = Env::new();
    env.put("file.txt", b"x");
    env.put("dir/inner.txt", b"x");
    assert_eq!(
        env.fs.write("nodir/a.txt", b"x").unwrap_err(),
        FileError::NotFound,
        "write does not create parent folders"
    );
    assert_eq!(
        env.fs.write("file.txt/a.txt", b"x").unwrap_err(),
        FileError::NotADirectory
    );
    assert_eq!(env.fs.write("dir", b"x").unwrap_err(), FileError::NotAFile);
    assert_eq!(env.tree(), ["dir/", "dir/inner.txt", "file.txt"]);
}

#[cfg(unix)]
#[test]
fn write_keeps_the_permission_bits_of_the_file_it_replaces() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let p = env.put("start.sh", b"#!/bin/sh\n");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o750)).unwrap();
    env.fs.write("start.sh", b"#!/bin/sh\necho hi\n").unwrap();
    let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o750);
}

// ---- mkdir -----------------------------------------------------------------

#[test]
fn mkdir_creates_one_folder() {
    let env = Env::new();
    env.fs.mkdir("a").unwrap();
    env.fs.mkdir("a/b").unwrap();
    assert_eq!(env.tree(), ["a/", "a/b/"]);
}

#[test]
fn mkdir_errors() {
    let env = Env::new();
    env.put("file.txt", b"x");
    env.fs.mkdir("dir").unwrap();
    assert_eq!(env.fs.mkdir("dir").unwrap_err(), FileError::Exists);
    assert_eq!(env.fs.mkdir("file.txt").unwrap_err(), FileError::Exists);
    assert_eq!(env.fs.mkdir("x/y").unwrap_err(), FileError::NotFound);
    assert_eq!(
        env.fs.mkdir("file.txt/y").unwrap_err(),
        FileError::NotADirectory
    );
    assert_eq!(env.tree(), ["dir/", "file.txt"]);
}

// ---- delete ----------------------------------------------------------------

#[test]
fn delete_removes_files_and_folders_recursively() {
    let env = Env::new();
    env.put("keep.txt", b"k");
    env.put("gone.txt", b"g");
    env.put("tree/a/b/c.txt", b"c");
    env.put("tree/a/d.txt", b"d");
    env.put("tree/e.txt", b"e");

    env.fs.delete("gone.txt").unwrap();
    env.fs.delete("tree").unwrap();
    assert_eq!(env.tree(), ["keep.txt"]);
}

#[test]
fn delete_errors() {
    let env = Env::new();
    env.put("file.txt", b"x");
    assert_eq!(env.fs.delete("nope").unwrap_err(), FileError::NotFound);
    assert_eq!(
        env.fs.delete("nope/deeper").unwrap_err(),
        FileError::NotFound
    );
    assert_eq!(
        env.fs.delete("file.txt/deeper").unwrap_err(),
        FileError::NotADirectory
    );
}

// ---- rename ----------------------------------------------------------------

#[test]
fn rename_moves_files_and_folders() {
    let env = Env::new();
    env.put("a.txt", b"A");
    env.put("d/inner.txt", b"I");
    env.fs.mkdir("target").unwrap();

    env.fs.rename("a.txt", "b.txt").unwrap();
    env.fs.rename("b.txt", "target/b.txt").unwrap();
    env.fs.rename("d", "target/moved").unwrap();
    assert_eq!(
        env.tree(),
        [
            "target/",
            "target/b.txt",
            "target/moved/",
            "target/moved/inner.txt"
        ]
    );
    assert_eq!(env.get("target/b.txt"), b"A");
}

#[test]
fn rename_never_replaces_an_existing_entry() {
    let env = Env::new();
    env.put("a.txt", b"A");
    env.put("b.txt", b"B");
    env.put("d/x.txt", b"X");
    assert_eq!(
        env.fs.rename("a.txt", "b.txt").unwrap_err(),
        FileError::Exists
    );
    assert_eq!(env.fs.rename("a.txt", "d").unwrap_err(), FileError::Exists);
    assert_eq!(
        env.fs.rename("a.txt", "a.txt").unwrap_err(),
        FileError::Exists
    );
    assert_eq!(env.get("a.txt"), b"A");
    assert_eq!(env.get("b.txt"), b"B");
    assert_eq!(env.get("d/x.txt"), b"X");
}

#[test]
fn rename_errors() {
    let env = Env::new();
    env.put("a.txt", b"A");
    env.put("f", b"F");
    env.put("d/inner.txt", b"I");
    assert_eq!(env.fs.rename("nope", "x").unwrap_err(), FileError::NotFound);
    assert_eq!(
        env.fs.rename("a.txt", "missing/x").unwrap_err(),
        FileError::NotFound
    );
    assert_eq!(
        env.fs.rename("a.txt", "f/x").unwrap_err(),
        FileError::NotADirectory
    );
    assert_eq!(
        env.fs.rename("d", "d/sub").unwrap_err(),
        FileError::Forbidden("cannot move a folder into itself")
    );
    assert_eq!(
        env.fs.rename("d", "d/inner.txt/deeper").unwrap_err(),
        FileError::Forbidden("cannot move a folder into itself")
    );
    assert_eq!(env.tree(), ["a.txt", "d/", "d/inner.txt", "f"]);
}

// ---- errors never carry absolute paths ----------------------------------------

#[test]
fn io_errors_keep_only_their_kind() {
    let leaky = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "cannot open /var/panel/servers/abc/secret.txt",
    );
    let FileError::Io(text) = FileError::from(leaky) else {
        panic!("expected Io");
    };
    assert_eq!(text, "permission denied");
    assert!(!text.contains('/'));

    // NotFound and AlreadyExists map to their own variants.
    assert_eq!(
        FileError::from(std::io::Error::from(std::io::ErrorKind::NotFound)),
        FileError::NotFound
    );
    assert_eq!(
        FileError::from(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
        FileError::Exists
    );
}

#[test]
fn no_error_message_contains_the_server_folder() {
    let env = Env::new();
    env.put("file.txt", b"x");
    env.put("garbage.zip", b"this is not a zip archive at all");
    let root = env.root().to_str().unwrap().to_string();
    let errors = [
        env.fs.read("nope").unwrap_err(),
        env.fs.read("../x").unwrap_err(),
        env.fs.list("file.txt").unwrap_err(),
        env.fs.mkdir("file.txt").unwrap_err(),
        env.fs
            .extract_zip("garbage.zip", "out", Default::default())
            .unwrap_err(),
    ];
    for e in errors {
        let text = format!("{e} / {e:?}");
        assert!(!text.contains(&root), "{text}");
        assert!(!text.contains("garbage.zip"), "{text}");
    }
}
