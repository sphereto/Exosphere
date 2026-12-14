// SPDX-License-Identifier: AGPL-3.0-only
//! Where things live, ids, listing, verify, lock, delete, download.

mod common;

use std::fs;
use std::io::Read;

use common::*;
use exosphere_backups::{BackupError, BackupLimits, BackupStore};

fn limits() -> BackupLimits {
    BackupLimits::default()
}

// ---- where things live -------------------------------------------------------

#[test]
fn backups_folder_inside_the_server_folder_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fs::canonicalize(tmp.path()).unwrap().join("s");
    fs::create_dir_all(server.join("deep")).unwrap();

    // Existing folder inside the server folder.
    let err = BackupStore::new(server.clone(), server.join("deep"), limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");

    // A folder that does not exist yet must be refused *and not created*.
    let err =
        BackupStore::new(server.clone(), server.join("deep").join("new"), limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");
    assert!(!server.join("deep").join("new").exists());
    let err = BackupStore::new(server.clone(), server.join("backups"), limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");
    assert!(!server.join("backups").exists());
}

#[test]
fn server_folder_inside_the_backups_folder_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let backups = base.join("b");
    let server = backups.join("s1");
    fs::create_dir_all(&server).unwrap();
    let err = BackupStore::new(server, backups, limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");
}

#[test]
fn the_same_folder_for_both_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let err = BackupStore::new(base.clone(), base, limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");
}

#[cfg(unix)]
#[test]
fn a_link_cannot_hide_a_backups_folder_inside_the_server_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let server = base.join("s");
    fs::create_dir_all(server.join("inner")).unwrap();
    std::os::unix::fs::symlink(server.join("inner"), base.join("alias")).unwrap();
    let err = BackupStore::new(server.clone(), base.join("alias"), limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");

    // The same trick with the server folder is refused outright.
    std::os::unix::fs::symlink(&server, base.join("server-alias")).unwrap();
    let err = BackupStore::new(base.join("server-alias"), base.join("b"), limits()).unwrap_err();
    assert!(matches!(err, BackupError::Forbidden(_)), "{err:?}");
}

#[test]
fn a_sibling_backups_folder_is_created_when_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let server = base.join("s");
    fs::create_dir_all(&server).unwrap();
    let store = BackupStore::new(server, base.join("new-backups"), limits()).unwrap();
    assert!(base.join("new-backups").is_dir());
    assert_eq!(store.list().unwrap(), vec![]);
}

#[test]
fn a_missing_server_folder_is_an_error_not_a_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let err = BackupStore::new(base.join("nope"), base.join("b"), limits()).unwrap_err();
    assert_eq!(err, BackupError::NotFound);
}

// ---- ids ---------------------------------------------------------------------

const BAD_IDS: &[&str] = &[
    "",
    ".",
    "..",
    "../outside/evil",
    "..\\outside\\evil",
    "a/b",
    "a\\b",
    "/etc/passwd",
    "C:evil",
    "c:\\evil",
    "a\0b",
    "evil.zip",
    "evil.meta",
    "UPPER",
    "con",
    "nul",
    "-rf",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 41
];

#[test]
fn every_method_checks_the_id_before_anything_else() {
    let env = Env::new();
    // Files outside the backups folder that a bad id could name.
    fs::write(env.outside.join("evil.zip"), b"x").unwrap();
    fs::write(env.outside.join("evil.meta"), b"x").unwrap();
    for id in BAD_IDS {
        assert_eq!(
            env.store.info(id).unwrap_err(),
            BackupError::BadId,
            "{id:?}"
        );
        assert_eq!(
            env.store.open_read(id).unwrap_err(),
            BackupError::BadId,
            "{id:?}"
        );
        assert_eq!(
            env.store.verify(id).unwrap_err(),
            BackupError::BadId,
            "{id:?}"
        );
        assert_eq!(
            env.store.set_locked(id, true).unwrap_err(),
            BackupError::BadId,
            "{id:?}"
        );
        assert_eq!(
            env.store.delete(id).unwrap_err(),
            BackupError::BadId,
            "{id:?}"
        );
        assert_eq!(
            env.store.restore(id).unwrap_err(),
            BackupError::BadId,
            "{id:?}"
        );
    }
    assert!(env.outside.join("evil.zip").exists());
    assert!(env.outside.join("evil.meta").exists());
}

#[test]
fn a_path_like_id_cannot_reach_a_file_outside_the_backups_folder() {
    let env = Env::new();
    // `<backups>/../../outside/evil.zip` + `.meta` exist and are well formed.
    env.plant("evil", b"PK", 1);
    let moved = env.outside.join("evil.zip");
    fs::rename(env.zip_path("evil"), &moved).unwrap();
    fs::rename(env.meta_path("evil"), env.outside.join("evil.meta")).unwrap();
    let id = "../../outside/evil";
    assert_eq!(env.store.delete(id).unwrap_err(), BackupError::BadId);
    assert!(moved.exists());
}

#[test]
fn generated_ids_use_only_safe_characters_and_never_repeat() {
    let env = Env::with_limits(BackupLimits {
        max_count: 100,
        ..limits()
    });
    let mut seen = std::collections::HashSet::new();
    for _ in 0..30 {
        let info = env.store.create(1_760_000_000).unwrap();
        assert!(!info.id.is_empty() && info.id.len() <= 40, "{}", info.id);
        assert!(
            info.id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "{}",
            info.id
        );
        assert!(seen.insert(info.id), "id repeated");
    }
    // Even for the largest time the id still fits.
    let info = env.store.create(u64::MAX).unwrap();
    assert!(info.id.len() <= 40);
}

// ---- listing -------------------------------------------------------------------

#[test]
fn list_is_newest_first() {
    let env = Env::new();
    env.plant("aaa", b"x", 100);
    env.plant("bbb", b"x", 300);
    env.plant("ccc", b"x", 200);
    env.plant("ddd", b"x", 300);
    let ids: Vec<String> = env
        .store
        .list()
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ids, ["ddd", "bbb", "ccc", "aaa"]);
}

#[test]
fn strays_are_ignored_and_never_panic() {
    let env = Env::new();
    env.plant("good", b"data", 5);
    fs::write(env.backups.join("notes.txt"), b"hi").unwrap();
    fs::write(env.backups.join(".tmp-x.zip"), b"hi").unwrap();
    fs::write(env.backups.join("UPPER.zip"), b"hi").unwrap();
    fs::write(env.backups.join("orphan-zip.zip"), b"PK").unwrap(); // no sidecar
    env.plant("orphan-meta", b"PK", 1);
    fs::remove_file(env.zip_path("orphan-meta")).unwrap(); // sidecar, no zip
    fs::create_dir(env.backups.join("folder.zip")).unwrap();
    fs::create_dir(env.backups.join("folder2.zip")).unwrap();
    fs::create_dir(env.backups.join("folder2.meta")).unwrap();

    let ids: Vec<String> = env
        .store
        .list()
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ids, ["good"]);
    for id in ["orphan-zip", "orphan-meta"] {
        assert_eq!(
            env.store.info(id).unwrap_err(),
            BackupError::NotFound,
            "{id}"
        );
        assert_eq!(
            env.store.open_read(id).unwrap_err(),
            BackupError::NotFound,
            "{id}"
        );
        assert_eq!(
            env.store.verify(id).unwrap_err(),
            BackupError::NotFound,
            "{id}"
        );
        assert_eq!(
            env.store.delete(id).unwrap_err(),
            BackupError::NotFound,
            "{id}"
        );
        assert_eq!(
            env.store.restore(id).unwrap_err(),
            BackupError::NotFound,
            "{id}"
        );
    }
    // Folders where files should be: an error, not a panic, and still listed away.
    for id in ["folder", "folder2"] {
        assert!(env.store.info(id).is_err(), "{id}");
        assert!(env.store.verify(id).is_err(), "{id}");
        assert!(env.store.restore(id).is_err(), "{id}");
    }
    // Nothing was removed.
    assert!(env.backups.join("orphan-zip.zip").exists());
    assert!(env.meta_path("orphan-meta").exists());
}

#[test]
fn a_damaged_sidecar_is_an_error_for_that_backup_only() {
    let huge = "x".repeat(10_000);
    let samples: Vec<Vec<u8>> = vec![
        vec![],
        b"\0\0\xff\xfe binary".to_vec(),
        b"exosphere-backup 9\ncreated=1\n".to_vec(),
        b"exosphere-backup 1\ncreated=1\nsize=1\nsha256=zz\nlocked=0\n".to_vec(),
        huge.into_bytes(),
    ];
    for (n, bad) in samples.into_iter().enumerate() {
        let env = Env::new();
        env.plant("good", b"data", 5);
        env.plant("bad", b"data", 6);
        fs::write(env.meta_path("bad"), &bad).unwrap();

        let ids: Vec<String> = env
            .store
            .list()
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(ids, ["good"], "sample {n}");
        assert!(
            matches!(env.store.info("bad"), Err(BackupError::Io(_))),
            "sample {n}"
        );
        assert!(
            matches!(env.store.open_read("bad"), Err(BackupError::Io(_))),
            "sample {n}"
        );
        assert!(
            matches!(env.store.verify("bad"), Err(BackupError::Io(_))),
            "sample {n}"
        );
        assert!(
            matches!(env.store.restore("bad"), Err(BackupError::Io(_))),
            "sample {n}"
        );
        // Its lock flag is unknown, so it is not deleted.
        assert!(
            matches!(env.store.delete("bad"), Err(BackupError::Io(_))),
            "sample {n}"
        );
        assert!(env.zip_path("bad").exists() && env.meta_path("bad").exists());
        env.store.info("good").unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_link_in_place_of_a_sidecar_or_zip_is_not_followed() {
    let env = Env::new();
    env.plant("lnk", b"data", 5);
    let secret = env.outside.join("secret");
    fs::write(&secret, b"top secret").unwrap();
    fs::remove_file(env.zip_path("lnk")).unwrap();
    std::os::unix::fs::symlink(&secret, env.zip_path("lnk")).unwrap();
    assert!(env.store.info("lnk").is_err());
    assert!(env.store.open_read("lnk").is_err());
    assert!(env.store.verify("lnk").is_err());
    assert!(env.store.restore("lnk").is_err());
    assert!(env.store.list().unwrap().is_empty());
    assert_eq!(fs::read(&secret).unwrap(), b"top secret");
}

// ---- verify ----------------------------------------------------------------------

#[test]
fn verify_accepts_what_create_made_and_notices_any_change() {
    let env = Env::new();
    env.put("a.txt", &noise(5000, 1));
    let info = env.store.create(10).unwrap();
    env.store.verify(&info.id).unwrap();

    let original = fs::read(env.zip_path(&info.id)).unwrap();
    // One flipped bit in the middle.
    let mut flipped = original.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 1;
    fs::write(env.zip_path(&info.id), &flipped).unwrap();
    assert_eq!(
        env.store.verify(&info.id),
        Err(BackupError::ChecksumMismatch)
    );
    // Same length, different content, valid zip.
    let other = make_zip(&[Z::File("x", b"y")]);
    fs::write(env.zip_path(&info.id), &other).unwrap();
    assert_eq!(
        env.store.verify(&info.id),
        Err(BackupError::ChecksumMismatch)
    );
    // Truncated, and extended.
    fs::write(env.zip_path(&info.id), &original[..original.len() - 1]).unwrap();
    assert_eq!(
        env.store.verify(&info.id),
        Err(BackupError::ChecksumMismatch)
    );
    let mut longer = original.clone();
    longer.push(0);
    fs::write(env.zip_path(&info.id), &longer).unwrap();
    assert_eq!(
        env.store.verify(&info.id),
        Err(BackupError::ChecksumMismatch)
    );
    // Back to the original: fine again.
    fs::write(env.zip_path(&info.id), &original).unwrap();
    env.store.verify(&info.id).unwrap();
}

#[test]
fn verify_of_a_zip_replaced_by_a_folder_is_an_error() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let info = env.store.create(10).unwrap();
    fs::remove_file(env.zip_path(&info.id)).unwrap();
    fs::create_dir(env.zip_path(&info.id)).unwrap();
    assert!(matches!(
        env.store.verify(&info.id),
        Err(BackupError::Io(_))
    ));
    assert!(matches!(
        env.store.open_read(&info.id),
        Err(BackupError::Io(_))
    ));
}

#[test]
fn the_recorded_checksum_is_the_sha256_of_the_file() {
    let env = Env::new();
    env.put("a.txt", &noise(10_000, 2));
    let info = env.store.create(10).unwrap();
    let bytes = fs::read(env.zip_path(&info.id)).unwrap();
    assert_eq!(info.sha256, sha256(&bytes));
    assert_eq!(info.size, bytes.len() as u64);
    assert_eq!(info.sha256.len(), 64);
    assert_eq!(info.sha256, info.sha256.to_lowercase());
    assert_eq!(env.store.info(&info.id).unwrap(), info);
}

// ---- lock and delete -------------------------------------------------------------

#[test]
fn a_locked_backup_cannot_be_deleted_and_nothing_is_removed() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let info = env.store.create(10).unwrap();
    env.store.set_locked(&info.id, true).unwrap();
    assert!(env.store.info(&info.id).unwrap().locked);
    let before = env.backup_files();
    assert_eq!(env.store.delete(&info.id), Err(BackupError::Locked));
    assert_eq!(env.backup_files(), before);
    env.store.verify(&info.id).unwrap();
}

#[test]
fn the_lock_survives_a_new_store_and_can_be_lifted() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let info = env.store.create(10).unwrap();
    env.store.set_locked(&info.id, true).unwrap();

    let again = env.reopen(limits());
    assert!(again.info(&info.id).unwrap().locked);
    assert!(again.list().unwrap()[0].locked);
    assert_eq!(again.delete(&info.id), Err(BackupError::Locked));

    again.set_locked(&info.id, false).unwrap();
    assert!(!env.reopen(limits()).info(&info.id).unwrap().locked);
    // Locking changed nothing else about the backup.
    assert_eq!(again.info(&info.id).unwrap().sha256, info.sha256);
    again.verify(&info.id).unwrap();
}

#[test]
fn delete_removes_the_zip_and_its_sidecar() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let keep = env.store.create(10).unwrap();
    let gone = env.store.create(11).unwrap();
    env.store.delete(&gone.id).unwrap();
    assert!(!env.zip_path(&gone.id).exists());
    assert!(!env.meta_path(&gone.id).exists());
    assert_eq!(env.store.info(&gone.id), Err(BackupError::NotFound));
    assert_eq!(env.store.delete(&gone.id), Err(BackupError::NotFound));
    assert_eq!(env.store.list().unwrap().len(), 1);
    env.store.verify(&keep.id).unwrap();
}

#[test]
fn lock_and_delete_of_a_missing_backup_are_not_found() {
    let env = Env::new();
    assert_eq!(
        env.store.set_locked("nope", true),
        Err(BackupError::NotFound)
    );
    assert_eq!(env.store.delete("nope"), Err(BackupError::NotFound));
    assert_eq!(env.store.info("nope"), Err(BackupError::NotFound));
}

// ---- download ----------------------------------------------------------------------

#[test]
fn open_read_gives_the_zip_and_its_size() {
    let env = Env::new();
    env.put("a.txt", &noise(3000, 3));
    let info = env.store.create(10).unwrap();
    let (mut file, len) = env.store.open_read(&info.id).unwrap();
    assert_eq!(len, info.size);
    let mut got = Vec::new();
    file.read_to_end(&mut got).unwrap();
    assert_eq!(sha256(&got), info.sha256);
}

// ---- errors never carry paths ----------------------------------------------------------

#[test]
fn error_text_never_contains_an_absolute_path() {
    let env = Env::new();
    env.put("a.txt", b"a");
    let info = env.store.create(10).unwrap();

    let mut errors: Vec<BackupError> = Vec::new();
    for id in BAD_IDS.iter().copied().chain(["missing", &info.id]) {
        errors.extend(env.store.info(id).err());
        errors.extend(env.store.verify(id).err());
        errors.extend(env.store.restore("missing").err());
    }
    fs::remove_file(env.zip_path(&info.id)).unwrap();
    fs::create_dir(env.zip_path(&info.id)).unwrap();
    errors.extend(env.store.verify(&info.id).err());
    errors.extend(env.store.open_read(&info.id).err());
    errors.extend(env.store.restore(&info.id).err());
    fs::write(env.meta_path(&info.id), b"junk").unwrap();
    errors.extend(env.store.info(&info.id).err());
    errors.extend(env.store.delete(&info.id).err());
    // The backups folder disappears.
    fs::remove_dir_all(&env.backups).unwrap();
    errors.extend(env.store.list().err());
    errors.extend(env.store.create(1).err());

    assert!(errors.len() > 20);
    for e in errors {
        let (display, debug) = (e.to_string(), format!("{e:?}"));
        assert!(!leaks_path(&display, &env), "{display}");
        assert!(!leaks_path(&debug, &env), "{debug}");
    }
}
