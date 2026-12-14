// SPDX-License-Identifier: AGPL-3.0-only
//! Restoring: byte for byte, all or nothing, and against hostile archives.

mod common;

use std::fs;

use common::*;
use exosphere_backups::{BackupError, BackupLimits, MAX_ENTRIES};

fn limits(source: u64) -> BackupLimits {
    BackupLimits {
        max_count: 100,
        max_total_bytes: u64::MAX,
        max_source_bytes: source,
    }
}

/// The plan's pass condition: a backup restores byte for byte.
#[test]
fn a_backup_restores_byte_for_byte_and_removes_what_came_after() {
    let env = Env::new();
    let all_bytes: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    let mut binary = all_bytes.clone();
    binary.extend(noise(100_000, 9));
    env.put("a/b/c/deep.txt", b"deep file\r\nwith CRLF\n");
    env.put("empty.bin", b"");
    env.mkdir("emptydir");
    env.mkdir("a/also-empty/inner");
    env.put("world/region/r.0.0.mca", &noise(6 * 1024 * 1024 + 123, 42));
    env.put("bin.dat", &binary);
    env.put("unicode-\u{fc}n\u{ef}.txt", "h\u{e9}llo".as_bytes());
    env.put("spaces in name.txt", b"s");
    env.put(".hidden", b"h");
    let original = env.snap();
    let original_files = original.values().filter(|v| v.is_some()).count();
    let original_dirs = original.values().filter(|v| v.is_none()).count();
    let original_bytes: u64 = original.values().flatten().map(|v| v.len() as u64).sum();

    let info = env.store.create(1_700_000_000).unwrap();
    env.store.verify(&info.id).unwrap();

    // Change the server folder: changed file, deleted file, new files and
    // folders, a file in a folder that was empty, an empty file that grew.
    fs::write(env.server.join("a/b/c/deep.txt"), b"CHANGED").unwrap();
    fs::remove_file(env.server.join("bin.dat")).unwrap();
    fs::write(env.server.join("empty.bin"), b"no longer empty").unwrap();
    env.put("extra.txt", b"added after the backup");
    env.put("extradir/x/y/z.txt", b"added too");
    env.put("emptydir/new.txt", b"added");
    fs::remove_dir_all(env.server.join("a/also-empty")).unwrap();
    assert_ne!(env.snap(), original);

    let backups_before = snapshot(&env.backups);
    let report = env.store.restore(&info.id).unwrap();

    assert_eq!(env.snap(), original, "paths and bytes must match exactly");
    assert_eq!(report.files, original_files);
    assert_eq!(report.dirs, original_dirs);
    assert_eq!(report.bytes, original_bytes);
    assert!(!env.server.join("extra.txt").exists());
    assert!(!env.server.join("extradir").exists());
    // Nothing was left behind next to the server folder, and the backup is
    // exactly as it was.
    assert!(env.stages().is_empty(), "{:?}", env.stages());
    assert_eq!(snapshot(&env.backups), backups_before);
    env.store.verify(&info.id).unwrap();

    // And it can be done again.
    fs::write(env.server.join("bin.dat"), b"x").unwrap();
    env.store.restore(&info.id).unwrap();
    assert_eq!(env.snap(), original);
}

#[cfg(unix)]
#[test]
fn the_server_folder_itself_is_kept_in_place() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let env = Env::new();
    env.put("a.txt", b"a");
    env.put("dir/b.txt", b"b");
    let info = env.store.create(1).unwrap();
    fs::set_permissions(&env.server, fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(env.server.join("junk.txt"), b"j").unwrap();
    let before = fs::metadata(&env.server).unwrap();

    env.store.restore(&info.id).unwrap();

    let after = fs::metadata(&env.server).unwrap();
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    assert_eq!(after.permissions().mode() & 0o7777, 0o750);
    assert!(!env.server.join("junk.txt").exists());
    assert_eq!(env.get("dir/b.txt"), b"b");
}

#[cfg(unix)]
#[test]
fn a_server_folder_that_became_a_link_is_not_touched() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let info = env.store.create(1).unwrap();
    let real = env.server.with_file_name("s1-real");
    fs::rename(&env.server, &real).unwrap();
    std::os::unix::fs::symlink(&real, &env.server).unwrap();
    fs::write(real.join("keep.txt"), b"keep").unwrap();
    let before = snapshot(&real);
    assert!(matches!(
        env.store.restore(&info.id),
        Err(BackupError::Forbidden(_))
    ));
    assert_eq!(snapshot(&real), before);
}

// ---- the checksum comes first -------------------------------------------------------

#[test]
fn a_changed_zip_is_refused_before_anything_in_the_server_folder_is_touched() {
    let env = Env::new();
    env.put("a.txt", b"original");
    env.put("dir/b.txt", &noise(2000, 5));
    let info = env.store.create(1).unwrap();
    let good = fs::read(env.zip_path(&info.id)).unwrap();
    env.put("a.txt", b"edited after the backup");
    let before = env.snap();

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut flipped = good.clone();
    flipped[good.len() / 2] ^= 0x01;
    cases.push(("one flipped bit", flipped));
    // Another perfectly valid zip with different content: only the checksum
    // can tell.
    cases.push(("other valid zip", make_zip(&[Z::File("evil.txt", b"evil")])));
    cases.push(("truncated", good[..good.len() - 7].to_vec()));
    let mut longer = good.clone();
    longer.extend_from_slice(&[0u8; 1000]);
    cases.push(("extended", longer));
    cases.push(("empty", Vec::new()));
    for (label, bytes) in cases {
        fs::write(env.zip_path(&info.id), &bytes).unwrap();
        assert_eq!(
            env.store.restore(&info.id),
            Err(BackupError::ChecksumMismatch),
            "{label}"
        );
        assert_eq!(env.snap(), before, "{label}");
        assert!(env.stages().is_empty(), "{label}: {:?}", env.stages());
        assert!(!env.server.join("evil.txt").exists(), "{label}");
    }
    // The original bytes work again.
    fs::write(env.zip_path(&info.id), &good).unwrap();
    env.store.restore(&info.id).unwrap();
    assert_eq!(env.get("a.txt"), b"original");
}

// ---- hostile archives -------------------------------------------------------------------

/// Plants `zip` as a backup whose checksum is correct, so the checksum cannot
/// be what stops it, restores it, and checks that nothing changed.
fn refuse(env: &Env, label: &str, zip: &[u8]) -> BackupError {
    let id = "planted";
    env.plant(id, zip, 5);
    env.put("precious.txt", b"must survive");
    env.mkdir("keepdir");
    let before = env.snap();
    let err = env
        .store
        .restore(id)
        .expect_err(&format!("{label}: should be refused"));
    assert_eq!(env.snap(), before, "{label}: server folder changed");
    assert!(env.stages().is_empty(), "{label}: {:?}", env.stages());
    let parent = env.server.parent().unwrap();
    assert!(!parent.join("evil.txt").exists(), "{label}");
    assert!(!env.server.join("evil.txt").exists(), "{label}");
    assert!(
        !leaks_path(&err.to_string(), env) && !leaks_path(&format!("{err:?}"), env),
        "{label}: {err}"
    );
    fs::remove_file(env.zip_path(id)).unwrap();
    fs::remove_file(env.meta_path(id)).unwrap();
    err
}

#[test]
fn hostile_entry_names_are_refused_and_the_server_folder_is_untouched() {
    let env = Env::new();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("zip-slip", make_zip(&[Z::File("../evil.txt", b"x")])),
        (
            "deep zip-slip",
            make_zip(&[Z::File("a/../../evil.txt", b"x")]),
        ),
        ("absolute", make_zip(&[Z::File("/evil.txt", b"x")])),
        ("backslash", make_zip(&[Z::File("a\\evil.txt", b"x")])),
        ("drive letter", make_zip(&[Z::File("C:/evil.txt", b"x")])),
        ("stream", make_zip(&[Z::File("ok.txt:evil", b"x")])),
        ("reserved name", make_zip(&[Z::File("con.txt", b"x")])),
        ("reserved in folder", make_zip(&[Z::File("a/NUL", b"x")])),
        ("trailing dot", make_zip(&[Z::File("evil.", b"x")])),
        ("short name", make_zip(&[Z::File("PROGRA~1/x", b"x")])),
        ("empty component", make_zip(&[Z::File("a//evil.txt", b"x")])),
        (
            "symlink entry",
            make_zip(&[Z::File("ok.txt", b"x"), Z::Symlink("link", "/etc")]),
        ),
        (
            "case clash",
            make_zip(&[Z::File("A.txt", b"1"), Z::File("a.txt", b"2")]),
        ),
        (
            "file and folder",
            make_zip(&[Z::File("a", b"1"), Z::File("a/b", b"2")]),
        ),
    ];
    for (label, zip) in cases {
        let err = refuse(&env, label, &zip);
        assert!(
            matches!(err, BackupError::Forbidden(_)),
            "{label}: got {err:?}"
        );
    }
}

#[test]
fn a_compression_bomb_is_refused() {
    let env = Env::new();
    let bomb = make_zip(&[Z::File("bomb.bin", &vec![0u8; 8 * 1024 * 1024])]);
    assert!(bomb.len() < 100_000);
    let err = refuse(&env, "bomb", &bomb);
    assert_eq!(err, BackupError::Forbidden("compression ratio too high"));
}

#[test]
fn an_archive_over_the_byte_limit_is_refused() {
    let env = Env::with_limits(limits(1024 * 1024));
    let zip = make_zip(&[Z::Stored("big.bin", &noise(2 * 1024 * 1024, 3))]);
    assert_eq!(refuse(&env, "bytes", &zip), BackupError::SourceTooLarge);
    // Under the limit the same shape is accepted.
    let ok = make_zip(&[Z::Stored("big.bin", &noise(512 * 1024, 3))]);
    env.plant("fine", &ok, 1);
    env.store.restore("fine").unwrap();
    assert_eq!(env.get("big.bin").len(), 512 * 1024);
}

#[test]
fn an_archive_with_too_many_entries_is_refused() {
    let env = Env::new();
    let names: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("f{i}")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|n| Z::Stored(n, b"")).collect();
    let zip = make_zip(&entries);
    assert_eq!(refuse(&env, "entries", &zip), BackupError::SourceTooLarge);
}

#[test]
fn a_zip_replaced_by_junk_a_truncation_or_a_folder_never_panics() {
    let env = Env::new();
    env.put("a.txt", &noise(5000, 1));
    let info = env.store.create(1).unwrap();
    let good = fs::read(env.zip_path(&info.id)).unwrap();
    env.put("marker.txt", b"m");
    let before = env.snap();

    // The checksum is made to match, so unpacking itself has to cope.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("junk", noise(4096, 77)),
        ("text", b"this is not a zip file".to_vec()),
        ("truncated", good[..good.len() - 10].to_vec()),
        ("headless", good[20..].to_vec()),
    ];
    for (label, bytes) in cases {
        env.plant(&info.id, &bytes, 1);
        // None of these may panic or half-work.
        let err = env.store.restore(&info.id).expect_err(label);
        assert!(matches!(err, BackupError::Io(_)), "{label}: {err:?}");
        assert_eq!(env.snap(), before, "{label}");
        assert!(env.stages().is_empty(), "{label}");
    }
}

#[test]
fn a_zip_replaced_by_a_folder_or_a_link_is_refused() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let info = env.store.create(1).unwrap();
    let before = env.snap();
    fs::remove_file(env.zip_path(&info.id)).unwrap();
    fs::create_dir(env.zip_path(&info.id)).unwrap();
    assert!(env.store.restore(&info.id).is_err());
    assert_eq!(env.snap(), before);
    #[cfg(unix)]
    {
        fs::remove_dir(env.zip_path(&info.id)).unwrap();
        let other = env.outside.join("other.zip");
        fs::write(&other, make_zip(&[Z::File("evil.txt", b"x")])).unwrap();
        std::os::unix::fs::symlink(&other, env.zip_path(&info.id)).unwrap();
        assert!(env.store.restore(&info.id).is_err());
        assert_eq!(env.snap(), before);
        assert!(env.stages().is_empty());
    }
}

// ---- links in the server folder --------------------------------------------------------

#[cfg(unix)]
#[test]
fn clearing_the_server_folder_deletes_links_and_never_follows_them() {
    use std::os::unix::fs::symlink;
    let env = Env::new();
    env.put("a.txt", b"a");
    env.mkdir("sub");
    let info = env.store.create(1).unwrap();

    // The server (or someone) made links that point at precious outside data.
    let precious = env.outside.join("precious");
    fs::create_dir_all(precious.join("deeper")).unwrap();
    fs::write(precious.join("keep.txt"), b"KEEP").unwrap();
    fs::write(precious.join("deeper").join("keep2.txt"), b"KEEP2").unwrap();
    fs::write(env.outside.join("file.txt"), b"FILE").unwrap();
    symlink(&precious, env.server.join("link-to-dir")).unwrap();
    symlink(
        env.outside.join("file.txt"),
        env.server.join("link-to-file"),
    )
    .unwrap();
    symlink(env.outside.join("gone"), env.server.join("dangling")).unwrap();
    symlink(&precious, env.server.join("sub").join("nested-link")).unwrap();
    env.mkdir("realdir");
    symlink(&precious, env.server.join("realdir").join("deep-link")).unwrap();
    let outside_before = snapshot(&env.outside);

    env.store.restore(&info.id).unwrap();

    assert_eq!(
        snapshot(&env.outside),
        outside_before,
        "outside data changed"
    );
    let names: Vec<String> = env.snap().into_keys().collect();
    assert_eq!(names, ["a.txt", "sub/"]);
    assert!(env.stages().is_empty());
}
