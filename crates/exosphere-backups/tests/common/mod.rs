// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use exosphere_backups::{BackupLimits, BackupStore};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Layout: `<tmp>/servers/s1` is the server folder, `<tmp>/backups/s1` the
/// backups folder, `<tmp>/outside` stands for "somewhere else on the machine".
pub struct Env {
    pub tmp: TempDir,
    pub server: PathBuf,
    pub backups: PathBuf,
    pub outside: PathBuf,
    pub store: BackupStore,
}

impl Env {
    pub fn new() -> Self {
        Self::with_limits(BackupLimits::default())
    }

    pub fn with_limits(limits: BackupLimits) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(tmp.path()).expect("canonical");
        let server = base.join("servers").join("s1");
        let backups = base.join("backups").join("s1");
        let outside = base.join("outside");
        fs::create_dir_all(&server).expect("server dir");
        fs::create_dir_all(&backups).expect("backups dir");
        fs::create_dir_all(&outside).expect("outside dir");
        let store = BackupStore::new(server.clone(), backups.clone(), limits).expect("store");
        Self {
            tmp,
            server,
            backups,
            outside,
            store,
        }
    }

    pub fn put(&self, rel: &str, data: &[u8]) {
        put_in(&self.server, rel, data);
    }

    pub fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.server.join(rel)).expect("mkdir");
    }

    pub fn get(&self, rel: &str) -> Vec<u8> {
        fs::read(self.server.join(rel)).expect("read")
    }

    /// A second store over the same folders (as after a restart).
    pub fn reopen(&self, limits: BackupLimits) -> BackupStore {
        BackupStore::new(self.server.clone(), self.backups.clone(), limits).expect("store")
    }

    /// Names that look like leftover staging folders next to the server folder.
    pub fn stages(&self) -> Vec<String> {
        let parent = self.server.parent().expect("parent");
        let mut out: Vec<String> = fs::read_dir(parent)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".exo-"))
            .collect();
        out.sort();
        out
    }

    /// Everything in the backups folder, by name.
    pub fn backup_files(&self) -> Vec<String> {
        names(&self.backups)
    }

    /// Writes `zip` as backup `id` with a correct sidecar, as if `create` had.
    pub fn plant(&self, id: &str, zip: &[u8], created: u64) {
        fs::write(self.backups.join(format!("{id}.zip")), zip).expect("zip");
        self.plant_meta(id, zip, created, false);
    }

    pub fn plant_meta(&self, id: &str, zip: &[u8], created: u64, locked: bool) {
        let meta = format!(
            "exosphere-backup 1\ncreated={created}\nsize={}\nsha256={}\nlocked={}\n",
            zip.len(),
            sha256(zip),
            u8::from(locked)
        );
        fs::write(self.backups.join(format!("{id}.meta")), meta).expect("meta");
    }

    pub fn zip_path(&self, id: &str) -> PathBuf {
        self.backups.join(format!("{id}.zip"))
    }

    pub fn meta_path(&self, id: &str) -> PathBuf {
        self.backups.join(format!("{id}.meta"))
    }

    pub fn snap(&self) -> BTreeMap<String, Option<Vec<u8>>> {
        snapshot(&self.server)
    }
}

pub fn put_in(base: &Path, rel: &str, data: &[u8]) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(&p, data).expect("write");
}

pub fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

pub fn sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Every path under `dir` (folders map to `None`, files to their bytes,
/// links to `@` plus their target). Never follows a link.
pub fn snapshot(dir: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in fs::read_dir(dir).expect("read_dir") {
            let e = e.expect("entry");
            let rel = e
                .path()
                .strip_prefix(base)
                .expect("prefix")
                .to_string_lossy()
                .replace('\\', "/");
            let ft = e.file_type().expect("type");
            if ft.is_symlink() {
                let target = fs::read_link(e.path()).expect("link");
                out.insert(
                    format!("{rel}@"),
                    Some(target.to_string_lossy().into_owned().into_bytes()),
                );
            } else if ft.is_dir() {
                out.insert(format!("{rel}/"), None);
                walk(base, &e.path(), out);
            } else {
                out.insert(rel, Some(fs::read(e.path()).expect("read")));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Deterministic pseudo-random bytes (no `rand` dependency).
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// True if `text` contains something that looks like an absolute path of the
/// test environment.
pub fn leaks_path(text: &str, env: &Env) -> bool {
    let tmp = env.tmp.path().to_string_lossy().into_owned();
    let canon = fs::canonicalize(env.tmp.path())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    text.contains(&tmp) || (!canon.is_empty() && text.contains(&canon))
}

// ---- zip building ---------------------------------------------------------

pub enum Z<'a> {
    File(&'a str, &'a [u8]),
    Stored(&'a str, &'a [u8]),
    Dir(&'a str),
    Symlink(&'a str, &'a str),
}

pub fn make_zip(entries: &[Z<'_>]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let deflate = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for e in entries {
        match e {
            Z::File(name, data) => {
                w.start_file(*name, deflate).expect("start");
                w.write_all(data).expect("data");
            }
            Z::Stored(name, data) => {
                w.start_file(*name, stored).expect("start");
                w.write_all(data).expect("data");
            }
            Z::Dir(name) => w.add_directory(*name, stored).expect("dir"),
            Z::Symlink(name, target) => w.add_symlink(*name, *target, stored).expect("link"),
        }
    }
    w.finish().expect("finish").into_inner()
}

/// Entry names of a zip, in order.
pub fn zip_names(bytes: &[u8]) -> Vec<String> {
    let archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("zip");
    archive
        .file_names()
        .map(|n| n.expect("name").into_owned())
        .collect()
}
