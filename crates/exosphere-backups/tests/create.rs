// SPDX-License-Identifier: AGPL-3.0-only
//! Making backups: quotas, clean-up, links, names, and what is left out.

mod common;

use std::fs;
use std::sync::Arc;

use common::*;
use exosphere_backups::{BackupError, BackupLimits, MAX_ENTRIES};

fn limits(count: usize, total: u64, source: u64) -> BackupLimits {
    BackupLimits {
        max_count: count,
        max_total_bytes: total,
        max_source_bytes: source,
    }
}

#[test]
fn the_default_limits_are_the_documented_ones() {
    let d = BackupLimits::default();
    assert_eq!(d.max_count, 10);
    assert_eq!(d.max_total_bytes, 10 * 1024 * 1024 * 1024);
    assert_eq!(d.max_source_bytes, 20 * 1024 * 1024 * 1024);
}

#[test]
fn info_and_report_describe_what_was_stored() {
    let env = Env::new();
    env.put("a.txt", b"hello");
    env.put("world/region/r.0.0.mca", &noise(4000, 1));
    env.mkdir("empty");
    let (info, report) = env.store.create_with_report(1_700_000_000).unwrap();
    assert_eq!(info.created, 1_700_000_000);
    assert!(!info.locked);
    assert_eq!(report.files, 2);
    assert_eq!(report.dirs, 3); // world, world/region, empty
    assert_eq!(report.bytes, 4005);
    assert_eq!(report.skipped_links, 0);
    assert_eq!(report.skipped_other, 0);
    assert_eq!(env.store.list().unwrap(), vec![info.clone()]);
    // Exactly the zip and the sidecar: no temporary file is left behind.
    assert_eq!(
        env.backup_files(),
        [format!("{}.meta", info.id), format!("{}.zip", info.id)]
    );
}

#[test]
fn entry_names_are_relative_use_forward_slashes_and_mark_folders() {
    let env = Env::new();
    env.put("server.properties", b"a=b");
    env.put("plugins/Essentials/config.yml", b"x");
    env.mkdir("logs");
    let info = env.store.create(1).unwrap();
    let names = zip_names(&fs::read(env.zip_path(&info.id)).unwrap());
    assert_eq!(
        names,
        [
            "logs/",
            "plugins/",
            "plugins/Essentials/",
            "plugins/Essentials/config.yml",
            "server.properties"
        ]
    );
    for n in &names {
        assert!(
            !n.starts_with('/') && !n.contains('\\') && !n.contains(".."),
            "{n}"
        );
    }
}

// ---- quotas ------------------------------------------------------------------

#[test]
fn the_count_quota_refuses_and_never_deletes_an_old_backup() {
    let env = Env::with_limits(limits(2, u64::MAX, u64::MAX));
    env.put("a.txt", b"a");
    let first = env.store.create(1).unwrap();
    let second = env.store.create(2).unwrap();
    let before = env.backup_files();
    assert_eq!(env.store.create(3), Err(BackupError::QuotaCount));
    assert_eq!(env.backup_files(), before);
    assert_eq!(env.store.list().unwrap().len(), 2);
    env.store.verify(&first.id).unwrap();
    env.store.verify(&second.id).unwrap();
    // Even a locked-free, oldest backup stays: the caller decides.
    env.store.delete(&first.id).unwrap();
    env.store.create(4).unwrap();
}

#[test]
fn a_count_of_zero_allows_no_backup() {
    let env = Env::with_limits(limits(0, u64::MAX, u64::MAX));
    assert_eq!(env.store.create(1), Err(BackupError::QuotaCount));
    assert!(env.backup_files().is_empty());
}

#[test]
fn the_size_quota_stops_a_backup_that_would_pass_it_and_leaves_nothing() {
    let env = Env::new();
    env.put("big.bin", &noise(300_000, 7));
    let one = env.store.create(1).unwrap();
    env.store.delete(&one.id).unwrap();

    // Room for one backup and a half.
    let total = one.size + one.size / 2;
    let env2 = Env::with_limits(limits(10, total, u64::MAX));
    env2.put("big.bin", &noise(300_000, 7));
    let first = env2.store.create(1).unwrap();
    let before = env2.backup_files();
    assert_eq!(env2.store.create(2), Err(BackupError::QuotaBytes));
    // The refused call left no temporary file, no zip and no sidecar.
    assert_eq!(env2.backup_files(), before);
    env2.store.verify(&first.id).unwrap();
}

#[test]
fn a_full_size_quota_refuses_before_reading_anything() {
    let env = Env::with_limits(limits(10, 1, u64::MAX));
    env.put("a.txt", b"a");
    // Nothing used yet, but a backup is always more than 1 byte.
    assert_eq!(env.store.create(1), Err(BackupError::QuotaBytes));
    assert!(env.backup_files().is_empty());
    let env = Env::with_limits(limits(10, 0, u64::MAX));
    assert_eq!(env.store.create(1), Err(BackupError::QuotaBytes));
}

#[test]
fn a_source_over_the_limit_is_refused_and_leaves_nothing() {
    let env = Env::with_limits(limits(10, u64::MAX, 1000));
    env.put("a.bin", &noise(600, 1));
    env.put("b.bin", &noise(401, 2));
    assert_eq!(env.store.create(1), Err(BackupError::SourceTooLarge));
    assert!(env.backup_files().is_empty());
    // Exactly at the limit is fine.
    fs::write(env.server.join("b.bin"), noise(400, 2)).unwrap();
    env.store.create(2).unwrap();
}

#[test]
fn more_than_the_most_entries_is_refused() {
    let env = Env::new();
    for i in 0..=MAX_ENTRIES {
        fs::write(env.server.join(format!("f{i}")), b"").unwrap();
    }
    assert_eq!(env.store.create(1), Err(BackupError::SourceTooLarge));
    assert!(env.backup_files().is_empty());
}

#[test]
fn quota_checks_do_not_race() {
    let env = Env::with_limits(limits(3, u64::MAX, u64::MAX));
    env.put("a.txt", b"a");
    let store = Arc::new(env.reopen(limits(3, u64::MAX, u64::MAX)));
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.create(i))
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 3);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(BackupError::QuotaCount))
            .count(),
        5
    );
    assert_eq!(store.list().unwrap().len(), 3);
}

// ---- links and names ---------------------------------------------------------------

#[cfg(unix)]
#[test]
fn links_are_neither_followed_nor_stored_and_the_report_says_so() {
    use std::os::unix::fs::symlink;
    let env = Env::new();
    env.put("keep.txt", b"keep");
    fs::write(env.outside.join("secret.txt"), b"SECRET-OUTSIDE").unwrap();
    fs::create_dir(env.outside.join("dir")).unwrap();
    fs::write(env.outside.join("dir").join("inner.txt"), b"INNER-OUTSIDE").unwrap();
    symlink(env.outside.join("secret.txt"), env.server.join("file-link")).unwrap();
    symlink(env.outside.join("dir"), env.server.join("dir-link")).unwrap();
    symlink(env.outside.join("missing"), env.server.join("dangling")).unwrap();
    // A link to something *inside* the server folder is skipped too.
    symlink(env.server.join("keep.txt"), env.server.join("inside-link")).unwrap();
    env.mkdir("sub");
    symlink(
        env.outside.join("dir"),
        env.server.join("sub").join("nested-link"),
    )
    .unwrap();

    let (info, report) = env.store.create_with_report(1).unwrap();
    assert_eq!(report.skipped_links, 5);
    assert_eq!(report.files, 1);
    assert_eq!(report.bytes, 4);
    assert_eq!(report.dirs, 1); // sub
    let names = zip_names(&fs::read(env.zip_path(&info.id)).unwrap());
    assert_eq!(names, ["keep.txt", "sub/"]);

    // Restore into a clean folder: no link and nothing from outside.
    fs::remove_dir_all(env.server.join("sub")).unwrap();
    env.store.restore(&info.id).unwrap();
    let snap = env.snap();
    assert_eq!(
        snap.keys().map(String::as_str).collect::<Vec<_>>(),
        ["keep.txt", "sub/"]
    );
}

#[cfg(unix)]
#[test]
fn names_that_could_not_be_restored_are_left_out_and_counted() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let env = Env::new();
    env.put("good.txt", b"good");
    env.put("nested/ok.txt", b"ok");
    for bad in ["a:b", "con", "x ", "PROGRA~1", "a|b", "back\\slash"] {
        fs::write(env.server.join(bad), b"bad").unwrap();
    }
    // A folder with a bad name holds good files: one skip, not one per file.
    env.put("bad|dir/one.txt", b"1");
    env.put("bad|dir/two.txt", b"2");
    // Names that differ only in case cannot both be unpacked.
    env.put("Readme.txt", b"upper");
    env.put("readme.txt", b"lower");
    // Not valid UTF-8.
    fs::write(env.server.join(OsStr::from_bytes(b"caf\xe9.txt")), b"x").unwrap();
    // A socket is not a file.
    let _listener = std::os::unix::net::UnixListener::bind(env.server.join("sock")).unwrap();

    let (info, report) = env.store.create_with_report(1).unwrap();
    assert_eq!(report.skipped_links, 0);
    assert_eq!(report.skipped_other, 6 + 1 + 1 + 1 + 1);
    let names = zip_names(&fs::read(env.zip_path(&info.id)).unwrap());
    assert_eq!(
        names,
        ["Readme.txt", "good.txt", "nested/", "nested/ok.txt"]
    );

    // And what was kept restores (the odd entries are cleared away with the
    // rest of the old contents).
    env.store.restore(&info.id).unwrap();
    let after: Vec<String> = env.snap().into_keys().collect();
    assert_eq!(
        after,
        ["Readme.txt", "good.txt", "nested/", "nested/ok.txt"]
    );
}

// ---- what can be restored -----------------------------------------------------------

#[test]
fn a_highly_compressible_file_still_restores() {
    let env = Env::new();
    // Zeros compress by about 1000 to 1: over the 200 to 1 rule of unpacking.
    env.put("zeros.bin", &vec![0u8; 5 * 1024 * 1024]);
    env.put("small.txt", b"small");
    let info = env.store.create(1).unwrap();
    // It was stored without compression so that restore can accept it.
    assert!(info.size > 5 * 1024 * 1024, "{}", info.size);
    fs::write(env.server.join("zeros.bin"), b"changed").unwrap();
    env.store.restore(&info.id).unwrap();
    assert_eq!(env.get("zeros.bin"), vec![0u8; 5 * 1024 * 1024]);
    assert_eq!(env.get("small.txt"), b"small");
}

#[test]
fn many_small_compressible_files_still_restore() {
    let env = Env::new();
    // 300 files of 4 KiB zeros: no single file reaches 1 MiB, but together
    // they compress far beyond 200 to 1.
    for i in 0..300 {
        env.put(&format!("z/{i:03}.bin"), &[0u8; 4096]);
    }
    let info = env.store.create(1).unwrap();
    env.store.restore(&info.id).unwrap();
    assert_eq!(env.get("z/299.bin"), vec![0u8; 4096]);
}

#[test]
fn an_empty_server_folder_makes_a_backup_that_restores_to_empty() {
    let env = Env::new();
    let (info, report) = env.store.create_with_report(1).unwrap();
    assert_eq!((report.files, report.dirs, report.bytes), (0, 0, 0));
    env.put("later.txt", b"x");
    let r = env.store.restore(&info.id).unwrap();
    assert_eq!((r.files, r.dirs, r.bytes), (0, 0, 0));
    assert!(env.snap().is_empty());
}

#[test]
fn the_backups_folder_is_not_part_of_the_backup() {
    // Same parent for both, as in the real layout.
    let env = Env::new();
    env.put("a.txt", b"a");
    env.store.create(1).unwrap();
    let second = env.store.create(2).unwrap();
    let names = zip_names(&fs::read(env.zip_path(&second.id)).unwrap());
    assert_eq!(names, ["a.txt"]);
}
