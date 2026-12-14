// SPDX-License-Identifier: AGPL-3.0-only
//! Clean-up and rollback, proven by making single steps fail on purpose (see
//! `hook.rs`). These paths cannot be reached with a real disk in a test.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{hook, BackupError, BackupLimits, BackupStore};

struct Env {
    _tmp: tempfile::TempDir,
    server: PathBuf,
    backups: PathBuf,
    store: BackupStore,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let server = base.join("servers").join("s1");
        let backups = base.join("backups");
        fs::create_dir_all(&server).unwrap();
        fs::create_dir_all(&backups).unwrap();
        let store =
            BackupStore::new(server.clone(), backups.clone(), BackupLimits::default()).unwrap();
        hook::clear();
        Self {
            _tmp: tmp,
            server,
            backups,
            store,
        }
    }

    /// Four top-level entries, so a swap has several steps to fail at.
    fn fill(&self, tag: &str) {
        fs::write(self.server.join("a.txt"), format!("a-{tag}")).unwrap();
        fs::write(self.server.join("b.txt"), format!("b-{tag}")).unwrap();
        fs::create_dir_all(self.server.join("dir/sub")).unwrap();
        fs::write(self.server.join("dir/sub/c.txt"), format!("c-{tag}")).unwrap();
        fs::create_dir_all(self.server.join("emptydir")).unwrap();
    }

    fn clear_server(&self) {
        for e in fs::read_dir(&self.server).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                fs::remove_dir_all(p).unwrap();
            } else {
                fs::remove_file(p).unwrap();
            }
        }
    }

    fn stages(&self) -> Vec<PathBuf> {
        let parent = self.server.parent().unwrap();
        fs::read_dir(parent)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".exo-restore-")
            })
            .collect()
    }
}

fn snap(dir: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let rel = e
                .path()
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if e.file_type().unwrap().is_dir() {
                out.insert(format!("{rel}/"), None);
                walk(base, &e.path(), out);
            } else {
                out.insert(rel, Some(fs::read(e.path()).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

// ---- create ---------------------------------------------------------------------

#[test]
fn a_failure_before_the_zip_is_in_place_removes_everything() {
    let env = Env::new();
    env.fill("x");
    hook::arm("create-zip-rename", 1);
    let err = env.store.create(1).unwrap_err();
    assert!(matches!(err, BackupError::Io(_)), "{err:?}");
    assert_eq!(fs::read_dir(&env.backups).unwrap().count(), 0);
    hook::clear();
    env.store.create(2).unwrap();
}

#[test]
fn a_failure_after_the_zip_is_in_place_removes_the_zip_too() {
    let env = Env::new();
    env.fill("x");
    // The sidecar's temporary file is written, then its rename fails.
    hook::arm("meta-rename", 1);
    let err = env.store.create(1).unwrap_err();
    assert!(matches!(err, BackupError::Io(_)), "{err:?}");
    assert_eq!(
        fs::read_dir(&env.backups).unwrap().count(),
        0,
        "left: {:?}",
        fs::read_dir(&env.backups)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>()
    );
    assert!(env.store.list().unwrap().is_empty());
}

#[test]
fn a_failed_create_does_not_disturb_an_existing_backup() {
    let env = Env::new();
    env.fill("x");
    let first = env.store.create(1).unwrap();
    let files_before: Vec<_> = fs::read_dir(&env.backups)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    hook::arm("create-zip-rename", 1);
    assert!(env.store.create(2).is_err());
    hook::clear();
    let mut after: Vec<_> = fs::read_dir(&env.backups)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let mut before = files_before;
    before.sort();
    after.sort();
    assert_eq!(before, after);
    env.store.verify(&first.id).unwrap();
}

#[test]
fn a_failed_lock_change_leaves_the_old_sidecar_and_no_temporary_file() {
    let env = Env::new();
    env.fill("x");
    let info = env.store.create(1).unwrap();
    hook::arm("meta-rename", 1);
    assert!(env.store.set_locked(&info.id, true).is_err());
    hook::clear();
    assert!(!env.store.info(&info.id).unwrap().locked);
    assert_eq!(fs::read_dir(&env.backups).unwrap().count(), 2);
}

// ---- restore: every failing step puts everything back -----------------------------

fn restore_fails_cleanly(label: &'static str, nth: usize) {
    let env = Env::new();
    env.fill("backup");
    let info = env.store.create(1).unwrap();
    env.clear_server();
    env.fill("current");
    let before = snap(&env.server);

    hook::arm(label, nth);
    let err = env.store.restore(&info.id).unwrap_err();
    hook::clear();

    assert!(matches!(err, BackupError::Io(_)), "{label} {nth}: {err:?}");
    assert_eq!(snap(&env.server), before, "{label} {nth}: folder changed");
    assert!(env.stages().is_empty(), "{label} {nth}: {:?}", env.stages());
    // And the same restore works once the fault is gone.
    env.store.restore(&info.id).unwrap();
    assert_eq!(fs::read(env.server.join("a.txt")).unwrap(), b"a-backup");
}

#[test]
fn a_failure_while_moving_the_old_contents_out_changes_nothing() {
    for nth in 1..=4 {
        restore_fails_cleanly("swap-out", nth);
    }
}

#[test]
fn a_failure_while_moving_the_new_contents_in_changes_nothing() {
    for nth in 1..=4 {
        restore_fails_cleanly("swap-in", nth);
    }
}

#[test]
fn if_going_back_fails_too_the_old_contents_are_kept_and_the_error_says_where() {
    let env = Env::new();
    env.fill("backup");
    let info = env.store.create(1).unwrap();
    env.clear_server();
    env.fill("current");
    let original = snap(&env.server);

    hook::arm("swap-in", 2);
    hook::arm("swap-undo", 1);
    let err = env.store.restore(&info.id).unwrap_err();
    hook::clear();

    let BackupError::Io(text) = &err else {
        panic!("{err:?}")
    };
    assert!(text.contains(".exo-restore-"), "{text}");
    let tmp = env.server.parent().unwrap().to_string_lossy().into_owned();
    assert!(!text.contains(&tmp), "{text}");

    // The staging folder is next to the server folder, not inside it, and it
    // was kept because it holds data.
    let stages = env.stages();
    assert_eq!(stages.len(), 1, "{stages:?}");
    assert!(stages[0].starts_with(env.server.parent().unwrap()));
    assert!(!stages[0].starts_with(&env.server));
    assert!(snap(&env.server).keys().all(|k| !k.contains(".exo-")));

    // Nothing was lost: every file of the original folder is somewhere,
    // in the server folder or in the staging folder's `old`.
    let mut found = snap(&env.server);
    for (k, v) in snap(&stages[0].join("old")) {
        found.insert(k, v);
    }
    for (path, bytes) in &original {
        assert_eq!(found.get(path), Some(bytes), "lost: {path}");
    }
}

#[test]
fn a_failure_while_unpacking_leaves_no_staging_folder_and_no_change() {
    // A hostile archive fails during unpacking; whatever was staged is gone,
    // and the server folder never held any of it.
    let env = Env::new();
    env.fill("x");
    let before = snap(&env.server);
    let bad = {
        use std::io::{Cursor, Write};
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default();
        w.start_file("ok.txt", o).unwrap();
        w.write_all(b"ok").unwrap();
        w.start_file("../evil.txt", o).unwrap();
        w.write_all(b"evil").unwrap();
        w.finish().unwrap().into_inner()
    };
    fs::write(env.backups.join("bad.zip"), &bad).unwrap();
    let mut h = sha2::Sha256::default();
    sha2::Digest::update(&mut h, &bad);
    let sum = crate::fsx::hex(&sha2::Digest::finalize(h));
    fs::write(
        env.backups.join("bad.meta"),
        format!(
            "exosphere-backup 1\ncreated=1\nsize={}\nsha256={sum}\nlocked=0\n",
            bad.len()
        ),
    )
    .unwrap();
    assert!(env.store.restore("bad").is_err());
    assert_eq!(snap(&env.server), before);
    assert!(env.stages().is_empty());
}
