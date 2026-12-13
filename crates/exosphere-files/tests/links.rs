// SPDX-License-Identifier: AGPL-3.0-only
//! Symlinks inside the server folder. A link is never followed, never written
//! through, and never deleted. Unix only: Windows junction behaviour is not
//! verified (see docs/FILES.md).
#![cfg(unix)]

mod common;

use common::{make_zip, Env, Z};
use exosphere_files::{ExtractLimits, FileError, FileLimits, FileRoot};

const LINK: FileError = FileError::Forbidden("path goes through a link");

/// root/link -> outside/ (a folder), root/file.lnk -> outside/secret.txt.
fn env_with_links() -> Env {
    let env = Env::new();
    std::fs::write(env.out().join("secret.txt"), "top secret").unwrap();
    env.link("link", env.out());
    env.link("file.lnk", &env.out().join("secret.txt"));
    env.put("plain.txt", b"plain");
    env
}

fn secret_intact(env: &Env) {
    assert_eq!(
        std::fs::read_to_string(env.out().join("secret.txt")).unwrap(),
        "top secret"
    );
    assert_eq!(env.out_tree(), ["secret.txt"], "nothing was added outside");
}

fn links_intact(env: &Env) {
    for l in ["link", "file.lnk"] {
        let meta = std::fs::symlink_metadata(env.root().join(l)).unwrap();
        assert!(meta.file_type().is_symlink(), "{l} must still be a link");
    }
}

#[test]
fn reading_through_a_link_is_refused() {
    let env = env_with_links();
    assert_eq!(env.fs.read("link/secret.txt").unwrap_err(), LINK);
    assert_eq!(
        env.fs.open_read("link/secret.txt").map(|_| ()).unwrap_err(),
        LINK
    );
    assert_eq!(env.fs.read("file.lnk").unwrap_err(), LINK);
    assert_eq!(env.fs.open_read("file.lnk").map(|_| ()).unwrap_err(), LINK);
    assert_eq!(env.fs.list("link").unwrap_err(), LINK);
    secret_intact(&env);
}

#[test]
fn a_link_that_points_inside_the_folder_is_refused_too() {
    let env = Env::new();
    env.put("real/data.txt", b"data");
    env.link("alias", &env.root().join("real"));
    assert_eq!(env.fs.read("alias/data.txt").unwrap_err(), LINK);
    assert_eq!(env.fs.list("alias").unwrap_err(), LINK);
    assert_eq!(env.fs.read("real/data.txt").unwrap(), b"data");
}

#[test]
fn writing_through_a_link_is_refused_and_the_target_is_untouched() {
    let env = env_with_links();
    assert_eq!(env.fs.write("link/new.txt", b"pwn").unwrap_err(), LINK);
    assert_eq!(env.fs.write("file.lnk", b"pwn").unwrap_err(), LINK);
    assert_eq!(env.fs.write("link", b"pwn").unwrap_err(), LINK);
    secret_intact(&env);
    links_intact(&env);
}

#[test]
fn a_dangling_link_is_not_written_through() {
    let env = Env::new();
    env.link("dangling", &env.out().join("not-yet.txt"));
    assert_eq!(env.fs.write("dangling", b"pwn").unwrap_err(), LINK);
    assert_eq!(env.fs.mkdir("dangling").unwrap_err(), LINK);
    assert!(env.out_tree().is_empty(), "the dangling target was created");
}

#[test]
fn mkdir_through_a_link_is_refused() {
    let env = env_with_links();
    assert_eq!(env.fs.mkdir("link/sub").unwrap_err(), LINK);
    assert_eq!(env.fs.mkdir("link").unwrap_err(), LINK);
    secret_intact(&env);
}

#[test]
fn deleting_a_link_is_forbidden_and_the_target_survives() {
    let env = env_with_links();
    assert_eq!(env.fs.delete("link").unwrap_err(), LINK);
    assert_eq!(env.fs.delete("file.lnk").unwrap_err(), LINK);
    assert_eq!(env.fs.delete("link/secret.txt").unwrap_err(), LINK);
    secret_intact(&env);
    links_intact(&env);
}

#[test]
fn deleting_a_folder_that_contains_a_link_removes_nothing() {
    let env = Env::new();
    std::fs::write(env.out().join("secret.txt"), "top secret").unwrap();
    env.put("d/keep.txt", b"keep");
    env.put("d/sub/deep.txt", b"deep");
    env.link("d/sub/escape", env.out());
    env.link("d/filelink", &env.out().join("secret.txt"));

    assert_eq!(
        env.fs.delete("d").unwrap_err(),
        FileError::Forbidden("the folder contains a link")
    );
    assert_eq!(env.get("d/keep.txt"), b"keep");
    assert_eq!(env.get("d/sub/deep.txt"), b"deep");
    assert_eq!(env.out_tree(), ["secret.txt"]);
    assert_eq!(
        std::fs::read_to_string(env.out().join("secret.txt")).unwrap(),
        "top secret"
    );
}

#[test]
fn rename_with_a_link_on_either_side_is_refused() {
    let env = env_with_links();
    assert_eq!(env.fs.rename("link", "moved").unwrap_err(), LINK);
    assert_eq!(env.fs.rename("file.lnk", "moved").unwrap_err(), LINK);
    assert_eq!(
        env.fs.rename("plain.txt", "link/plain.txt").unwrap_err(),
        LINK
    );
    assert_eq!(env.fs.rename("plain.txt", "file.lnk").unwrap_err(), LINK);
    assert_eq!(env.get("plain.txt"), b"plain");
    secret_intact(&env);
    links_intact(&env);
}

#[test]
fn listing_does_not_show_links() {
    let env = env_with_links();
    let names: Vec<_> = env
        .fs
        .list("")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["plain.txt"]);
}

#[test]
fn a_server_folder_that_is_itself_a_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(
        FileRoot::new(link, FileLimits::default()).unwrap_err(),
        FileError::Forbidden("the server folder is a link")
    );
    assert!(FileRoot::new(real, FileLimits::default()).is_ok());
}

#[test]
fn a_root_replaced_by_a_link_later_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "s").unwrap();
    let root = dir.path().join("server");
    std::fs::create_dir(&root).unwrap();
    let fs = FileRoot::new(root.clone(), FileLimits::default()).unwrap();
    // The folder is swapped for a link after the FileRoot was made.
    std::fs::remove_dir(&root).unwrap();
    std::os::unix::fs::symlink(outside.path(), &root).unwrap();
    assert_eq!(fs.list("").unwrap_err(), LINK);
    assert!(fs.read("secret.txt").is_err());
    assert!(fs.write("new.txt", b"x").is_err());
    assert_eq!(
        std::fs::read_dir(outside.path()).unwrap().count(),
        1,
        "nothing written outside"
    );
}

// ---- zip + links ---------------------------------------------------------------

#[test]
fn extract_refuses_a_zip_or_destination_behind_a_link() {
    let env = Env::new();
    std::fs::write(
        env.out().join("evil.zip"),
        make_zip(&[Z::File("a.txt", b"hello")]),
    )
    .unwrap();
    env.link("link", env.out());
    env.put_zip("ok.zip", &make_zip(&[Z::File("a.txt", b"hello")]));

    assert_eq!(
        env.fs
            .extract_zip("link/evil.zip", "dest", ExtractLimits::default())
            .unwrap_err(),
        LINK
    );
    assert_eq!(
        env.fs
            .extract_zip("ok.zip", "link", ExtractLimits::default())
            .unwrap_err(),
        LINK
    );
    assert_eq!(
        env.fs
            .extract_zip("ok.zip", "link/sub", ExtractLimits::default())
            .unwrap_err(),
        LINK
    );
    assert_eq!(env.out_tree(), ["evil.zip"]);
}

#[test]
fn extract_does_not_write_through_a_link_already_inside_the_destination() {
    let env = Env::new();
    env.put("dest/existing.txt", b"existing");
    env.link("dest/lnk", env.out());
    env.put_zip(
        "z.zip",
        &make_zip(&[Z::File("fine.txt", b"fine"), Z::File("lnk/pwn.txt", b"pwn")]),
    );
    let before = env.tree();

    assert_eq!(
        env.fs
            .extract_zip("z.zip", "dest", ExtractLimits::default())
            .unwrap_err(),
        LINK
    );
    assert!(env.out_tree().is_empty());
    assert_eq!(env.tree(), before, "the fine entry was not left behind");
}

#[test]
fn extract_does_not_overwrite_through_a_file_link() {
    let env = Env::new();
    std::fs::write(env.out().join("secret.txt"), "top secret").unwrap();
    std::fs::create_dir(env.root().join("dest")).unwrap();
    env.link("dest/secret.txt", &env.out().join("secret.txt"));
    env.put_zip("z.zip", &make_zip(&[Z::File("secret.txt", b"pwn")]));

    assert_eq!(
        env.fs
            .extract_zip("z.zip", "dest", ExtractLimits::default())
            .unwrap_err(),
        LINK
    );
    assert_eq!(
        std::fs::read_to_string(env.out().join("secret.txt")).unwrap(),
        "top secret"
    );
}

// ---- special files ---------------------------------------------------------------

/// A FIFO would block a reader forever. Only regular files are opened.
#[test]
fn a_fifo_is_not_opened() {
    let env = Env::new();
    let fifo = env.root().join("pipe");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status();
    let Ok(status) = status else {
        eprintln!("mkfifo not available; skipping");
        return;
    };
    assert!(status.success());
    assert_eq!(env.fs.read("pipe").unwrap_err(), FileError::NotAFile);
    assert_eq!(
        env.fs.open_read("pipe").map(|_| ()).unwrap_err(),
        FileError::NotAFile
    );
    assert_eq!(env.fs.write("pipe", b"x").unwrap_err(), FileError::NotAFile);
}
