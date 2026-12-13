// SPDX-License-Identifier: AGPL-3.0-only
//! The re-check after creating, proven with a test hook that changes the
//! filesystem at the exact moment between a check and the operation after it.
//!
//! Each Unix test swaps a folder for a symlink to an "outside" folder at that
//! moment, so the operation lands outside the root unless the re-check notices.
//! Without the re-check these tests end with a file or folder in `outside`.

// The link-swapping helpers are Unix-only; keep a Windows build warning-free.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::Path;
use std::rc::Rc;

use tempfile::TempDir;

use crate::{testhook, FileError, FileLimits, FileRoot};

struct Env {
    root_dir: TempDir,
    outside: TempDir,
    fs: FileRoot,
}

impl Env {
    fn new() -> Self {
        let root_dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let fs = FileRoot::new(root_dir.path().to_path_buf(), FileLimits::default()).unwrap();
        Self {
            root_dir,
            outside,
            fs,
        }
    }

    fn root(&self) -> &Path {
        self.root_dir.path()
    }

    fn outside_is_empty(&self) -> bool {
        fs::read_dir(self.outside.path()).unwrap().next().is_none()
    }
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::{Cursor, Write};
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in entries {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Removes the hook when a test ends, even if it panics.
struct HookGuard;
impl Drop for HookGuard {
    fn drop(&mut self) {
        testhook::set(None);
    }
}

#[cfg(unix)]
fn swap_for_link(dir: &Path, target: &Path) {
    let moved = dir.with_extension("moved");
    fs::rename(dir, &moved).unwrap();
    std::os::unix::fs::symlink(target, dir).unwrap();
}

/// Runs `swap` the first time the hook fires with `label`.
#[cfg(unix)]
fn on_first(label: &'static str, swap: impl Fn(&Path) + 'static) -> HookGuard {
    let done = Cell::new(false);
    testhook::set(Some(Box::new(move |l, p| {
        if l == label && !done.replace(true) {
            swap(p);
        }
    })));
    HookGuard
}

#[cfg(unix)]
#[test]
fn mkdir_notices_a_folder_swapped_for_a_link_before_it_was_created() {
    let env = Env::new();
    fs::create_dir(env.root().join("a")).unwrap();
    let out = env.outside.path().to_path_buf();
    let _g = on_first("mkdir", move |p| swap_for_link(p.parent().unwrap(), &out));

    let err = env.fs.mkdir("a/b").unwrap_err();
    assert!(matches!(err, FileError::Forbidden(_)), "{err:?}");
    assert!(
        env.outside_is_empty(),
        "the folder was left outside the root"
    );
}

#[cfg(unix)]
#[test]
fn write_notices_a_swap_before_the_temporary_file_is_created() {
    let env = Env::new();
    fs::create_dir(env.root().join("a")).unwrap();
    let out = env.outside.path().to_path_buf();
    let _g = on_first("write-temp", move |p| {
        swap_for_link(p.parent().unwrap(), &out)
    });

    let err = env.fs.write("a/f.txt", b"payload").unwrap_err();
    assert!(matches!(err, FileError::Forbidden(_)), "{err:?}");
    assert!(
        env.outside_is_empty(),
        "the temporary file was left outside"
    );
}

#[cfg(unix)]
#[test]
fn write_notices_a_swap_just_before_the_final_rename() {
    let env = Env::new();
    fs::create_dir(env.root().join("a")).unwrap();
    let out = env.outside.path().to_path_buf();
    let _g = on_first("write-rename", move |target| {
        let parent = target.parent().unwrap();
        // Put a copy of the temporary file where the link will lead, so that the
        // rename succeeds there and only the re-check can catch it.
        for e in fs::read_dir(parent).unwrap() {
            let name = e.unwrap().file_name();
            if name.to_string_lossy().starts_with(".exo-tmp-") {
                fs::write(out.join(&name), "copy").unwrap();
            }
        }
        swap_for_link(parent, &out);
    });

    let err = env.fs.write("a/f.txt", b"payload").unwrap_err();
    assert!(matches!(err, FileError::Forbidden(_)), "{err:?}");
    assert!(env.outside_is_empty(), "the file was left outside the root");
}

#[cfg(unix)]
#[test]
fn rename_notices_a_swap_and_puts_the_file_back() {
    let env = Env::new();
    fs::write(env.root().join("a.txt"), "A").unwrap();
    fs::create_dir(env.root().join("d")).unwrap();
    let out = env.outside.path().to_path_buf();
    let _g = on_first("rename", move |p| swap_for_link(p.parent().unwrap(), &out));

    let err = env.fs.rename("a.txt", "d/a.txt").unwrap_err();
    assert!(matches!(err, FileError::Forbidden(_)), "{err:?}");
    assert!(env.outside_is_empty(), "the file ended up outside the root");
    assert_eq!(fs::read_to_string(env.root().join("a.txt")).unwrap(), "A");
}

#[cfg(unix)]
#[test]
fn extract_notices_a_swap_before_a_file_is_created_and_rolls_back() {
    let env = Env::new();
    let zip = zip_of(&[("sub/f.txt", b"payload")]);
    fs::write(env.root().join("z.zip"), zip).unwrap();
    let out = env.outside.path().to_path_buf();
    let _g = on_first("extract-file", move |p| {
        swap_for_link(p.parent().unwrap(), &out)
    });

    let err = env
        .fs
        .extract_zip("z.zip", "dest", Default::default())
        .unwrap_err();
    assert!(matches!(err, FileError::Forbidden(_)), "{err:?}");
    assert!(env.outside_is_empty(), "a file was left outside the root");
}

#[cfg(unix)]
#[test]
fn extract_notices_a_swap_before_a_folder_is_created_and_rolls_back() {
    let env = Env::new();
    let zip = zip_of(&[("a/b/f.txt", b"payload")]);
    fs::write(env.root().join("z.zip"), zip).unwrap();
    let out = env.outside.path().to_path_buf();
    // The hook fires for dest, dest/a and dest/a/b; it acts on the last.
    testhook::set(Some(Box::new(move |label, p| {
        if label == "extract-mkdir" && p.ends_with("a/b") {
            swap_for_link(p.parent().unwrap(), &out);
        }
    })));
    let _g = HookGuard;

    let err = env
        .fs
        .extract_zip("z.zip", "dest", Default::default())
        .unwrap_err();
    assert!(matches!(err, FileError::Forbidden(_)), "{err:?}");
    assert!(env.outside_is_empty(), "a folder was left outside the root");
}

// ---- atomic write ---------------------------------------------------------------

#[test]
fn write_goes_through_a_temporary_file_in_the_same_folder() {
    let env = Env::new();
    fs::create_dir(env.root().join("d")).unwrap();
    fs::write(env.root().join("d/target.txt"), "old").unwrap();

    let log: Rc<RefCell<Vec<String>>> = Rc::default();
    let seen = Rc::clone(&log);
    testhook::set(Some(Box::new(move |label, path| {
        let mut log = seen.borrow_mut();
        match label {
            "write-temp" => {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let parent = path.parent().unwrap().file_name().unwrap();
                log.push(format!("temp {name} in {}", parent.to_string_lossy()));
            }
            "write-rename" => {
                let parent = path.parent().unwrap();
                let mut names: Vec<String> = fs::read_dir(parent)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                let tmp = names
                    .iter()
                    .find(|n| n.starts_with(".exo-tmp-"))
                    .expect("a temporary file next to the target");
                let tmp_content = fs::read_to_string(parent.join(tmp)).unwrap();
                let target_content = fs::read_to_string(path).unwrap();
                log.push(format!(
                    "at rename: tmp={tmp_content} target={target_content}"
                ));
            }
            _ => {}
        }
    })));
    let _g = HookGuard;

    env.fs.write("d/target.txt", b"new").unwrap();

    let log = log.borrow();
    assert_eq!(log.len(), 2, "{log:?}");
    assert!(
        log[0].starts_with("temp .exo-tmp-") && log[0].ends_with(" in d"),
        "{log:?}"
    );
    // The new data was complete in the temporary file while the target still
    // had the old content: the replacement is a single rename.
    assert_eq!(log[1], "at rename: tmp=new target=old");
    assert_eq!(
        fs::read_to_string(env.root().join("d/target.txt")).unwrap(),
        "new"
    );
    let left: Vec<_> = fs::read_dir(env.root().join("d")).unwrap().collect();
    assert_eq!(left.len(), 1, "the temporary file is gone");
}

#[cfg(unix)]
#[test]
fn a_failed_write_removes_its_temporary_file_and_keeps_the_old_content() {
    let env = Env::new();
    fs::write(env.root().join("t.txt"), "old").unwrap();
    // Just before the rename, the target turns into a folder: the rename fails.
    let _g = on_first("write-rename", |target| {
        fs::remove_file(target).unwrap();
        fs::create_dir(target).unwrap();
    });

    assert!(env.fs.write("t.txt", b"new").is_err());
    let names: Vec<_> = fs::read_dir(env.root())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["t.txt"], "no .exo-tmp file may remain");
}

// ---- the plan pass writes nothing ------------------------------------------------

/// Builds a zip from (name, data, kind) where kind is 'd' deflate, 's' stored,
/// 'l' symlink (data is the target).
fn zip_with(entries: &[(&str, &[u8], char)], comment: usize) -> Vec<u8> {
    use std::io::{Cursor, Write};
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let deflate = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, data, kind) in entries {
        match kind {
            'l' => w
                .add_symlink(*name, std::str::from_utf8(data).unwrap(), stored)
                .unwrap(),
            k => {
                w.start_file(*name, if *k == 'd' { deflate } else { stored })
                    .unwrap();
                w.write_all(data).unwrap();
            }
        }
    }
    if comment > 0 {
        w.set_comment("c".repeat(comment)).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Extracts `zip` into `dest` and returns how many times the extraction got as
/// far as creating a folder or file, with the result.
fn creations_attempted(
    env: &Env,
    zip: &[u8],
    dest: &str,
    limits: crate::ExtractLimits,
) -> (usize, Result<crate::ExtractReport, FileError>) {
    fs::write(env.root().join("z.zip"), zip).unwrap();
    let count = Rc::new(Cell::new(0usize));
    let seen = Rc::clone(&count);
    testhook::set(Some(Box::new(move |label, _| {
        if label.starts_with("extract-") {
            seen.set(seen.get() + 1);
        }
    })));
    let _g = HookGuard;
    let result = env.fs.extract_zip("z.zip", dest, limits);
    (count.get(), result)
}

fn lim(max_files: usize, max_total_bytes: u64, max_ratio: u64) -> crate::ExtractLimits {
    crate::ExtractLimits {
        max_files,
        max_total_bytes,
        max_ratio,
    }
}

/// Everything that can be judged from the archive's headers must be refused
/// before the first file or folder is created, so that a refusal does not even
/// need a rollback.
#[test]
fn header_level_refusals_happen_before_anything_is_created() {
    let zeros = vec![0u8; 8 * 1024 * 1024];
    let cases: Vec<(&str, Vec<u8>, crate::ExtractLimits)> = vec![
        (
            "ratio",
            zip_with(&[("ok.txt", b"fine", 's'), ("bomb", &zeros, 'd')], 0),
            lim(100, 1 << 30, 200),
        ),
        (
            // The archive as a whole is not suspicious (the big stored entry
            // dilutes it); only the bomb entry's own header gives it away.
            "ratio of one entry hidden in the archive-wide ratio",
            zip_with(
                &[
                    ("pad.bin", &vec![7u8; 1024 * 1024], 's'),
                    ("bomb", &zeros, 'd'),
                ],
                0,
            ),
            lim(100, 1 << 30, 200),
        ),
        (
            "total bytes",
            zip_with(&[("a", &[1u8; 60], 's'), ("b", &[1u8; 60], 's')], 0),
            lim(100, 100, 200),
        ),
        (
            "entry count",
            zip_with(&[("a", b"x", 's'), ("b", b"x", 's'), ("c", b"x", 's')], 0),
            lim(2, 1 << 30, 200),
        ),
        (
            "symlink after a good file",
            zip_with(&[("ok.txt", b"fine", 's'), ("l", b"/etc/passwd", 'l')], 0),
            lim(100, 1 << 30, 200),
        ),
        (
            "bad name after a good file",
            zip_with(&[("ok.txt", b"fine", 's'), ("CON", b"x", 's')], 0),
            lim(100, 1 << 30, 200),
        ),
        (
            "case-only duplicate",
            zip_with(&[("A.txt", b"1", 's'), ("a.TXT", b"2", 's')], 0),
            lim(100, 1 << 30, 200),
        ),
        (
            "file and folder clash",
            zip_with(&[("a", b"1", 's'), ("a/b", b"2", 's')], 0),
            lim(100, 1 << 30, 200),
        ),
    ];
    for (name, zip, limits) in cases {
        let env = Env::new();
        let (attempts, result) = creations_attempted(&env, &zip, "dest", limits);
        assert!(result.is_err(), "{name}: should be refused, got {result:?}");
        assert_eq!(
            attempts, 0,
            "{name}: something was created before the refusal"
        );
    }
}

#[test]
fn an_existing_file_is_found_before_anything_is_created() {
    let env = Env::new();
    fs::create_dir(env.root().join("dest")).unwrap();
    fs::write(env.root().join("dest/config.yml"), "mine").unwrap();
    let zip = zip_with(&[("new.txt", b"n", 's'), ("config.yml", b"theirs", 's')], 0);
    let (attempts, result) = creations_attempted(&env, &zip, "dest", lim(100, 1 << 30, 200));
    assert_eq!(result.unwrap_err(), FileError::Exists);
    assert_eq!(
        attempts, 0,
        "new.txt was created before the clash was found"
    );
}

/// A small archive padded with a huge comment: only the check on the size of
/// the archive file itself can turn it away before it is parsed.
#[test]
fn an_archive_file_too_big_for_its_limits_is_turned_away_before_parsing() {
    let env = Env::new();
    let zip = zip_with(&[("a", b"x", 's')], 60_000);
    let (attempts, result) = creations_attempted(&env, &zip, "dest", lim(1, 1000, 200));
    assert_eq!(result.unwrap_err(), FileError::TooLarge);
    assert_eq!(attempts, 0);

    // The same archive is fine when the limits leave room for its size.
    let env = Env::new();
    let (_, result) = creations_attempted(&env, &zip, "dest", lim(1, 1 << 20, 200));
    assert!(result.is_ok(), "{result:?}");
}
