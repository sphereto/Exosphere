// SPDX-License-Identifier: AGPL-3.0-only
//! Backups of one server's folder: zip files plus a SHA-256 checksum.
//!
//! There is no HTTP and no database here. A caller builds a [`BackupStore`]
//! for one server's folder and one backups folder and calls `create`, `list`,
//! `verify`, `open_read` (for a download), `set_locked`, `delete` and
//! `restore`. The caller checks permissions (`backups.read`, `backups.create`,
//! `backups.restore`, `backups.delete`); nothing here knows about users.
//!
//! The rules, in short (details and limits in `docs/BACKUPS.md`):
//!
//! 1. **Where things live.** The backups folder is never inside the server
//!    folder and the server folder is never inside it. A server's own account
//!    must not be able to read or change its backups.
//! 2. **Ids** are made here, hold only `a-z0-9-` and are checked on every way
//!    in, before any path is built from them.
//! 3. **Creating** walks the folder without following links, skips links and
//!    anything that could not be restored again, writes a temporary zip while
//!    hashing it, then renames it into place and writes a sidecar file. On any
//!    failure everything the call made is removed. Old backups are never
//!    deleted to make room.
//! 4. **Verify and restore** recompute the checksum first. A mismatch changes
//!    nothing.
//! 5. **Restore is all-or-nothing.** The archive is unpacked by
//!    `exosphere-files` (its path rules, link checks and limits) into a fresh
//!    staging folder next to the server folder; only then are the server
//!    folder's *contents* swapped for the staged ones.
//!
//! Limit of this design: it does not stop a *running* server from changing
//! files while they are copied (a fuzzy copy), and it does not make a restore
//! safe against a process that can write to the server's parent folder. See
//! `docs/BACKUPS.md`.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

mod create;
mod fsx;
mod hook;
mod id;
mod link;
mod meta;
mod restore;

#[cfg(test)]
mod failure_tests;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use exosphere_files::{ExtractLimits, FileError, FileLimits, FileRoot};
use thiserror::Error;

use crate::id::{validate, ValidId};

pub use create::CreateReport;
pub use id::MAX_ID_LEN;

/// Most entries (files and folders) one backup may hold. More than this and
/// `create` refuses with [`BackupError::SourceTooLarge`], because `restore`
/// would refuse to unpack it again.
pub const MAX_ENTRIES: usize = 100_000;

/// Most files in the backups folder that [`BackupStore::list`] will look at.
const MAX_SCANNED: usize = 100_000;

const GIB: u64 = 1024 * 1024 * 1024;

/// Per-server backup limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupLimits {
    /// Most backups at once. `create` refuses with [`BackupError::QuotaCount`]
    /// when this many already exist. Default 10.
    pub max_count: usize,
    /// Most bytes the zip files of all backups may take together. `create`
    /// refuses with [`BackupError::QuotaBytes`] when the new total would pass
    /// it. Default 10 GiB.
    pub max_total_bytes: u64,
    /// Most uncompressed bytes the server folder may hold for a backup to be
    /// made. Also the most a restore will unpack. Default 20 GiB.
    pub max_source_bytes: u64,
}

impl Default for BackupLimits {
    fn default() -> Self {
        Self {
            max_count: 10,
            max_total_bytes: 10 * GIB,
            max_source_bytes: 20 * GIB,
        }
    }
}

/// One backup, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub id: String,
    /// Unix seconds, as given by the caller of `create`.
    pub created: u64,
    /// Bytes of the zip file on disk.
    pub size: u64,
    /// SHA-256 of the zip file, lowercase hex, as recorded when it was made.
    pub sha256: String,
    pub locked: bool,
}

/// What a restore did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreReport {
    /// Files written.
    pub files: usize,
    /// Folders written (not counting the server folder itself).
    pub dirs: usize,
    /// Bytes written.
    pub bytes: u64,
}

/// Everything that can go wrong. Text never contains an absolute path (an
/// `io::Error` is reduced to its kind, zip errors to fixed text).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BackupError {
    #[error("backup not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    #[error("too many backups")]
    QuotaCount,
    #[error("backup size limit reached")]
    QuotaBytes,
    #[error("the server folder is too large to back up")]
    SourceTooLarge,
    #[error("the backup is locked")]
    Locked,
    #[error("the backup does not match its checksum")]
    ChecksumMismatch,
    #[error("invalid backup id")]
    BadId,
    #[error("i/o error: {0}")]
    Io(String),
}

impl From<FileError> for BackupError {
    /// Used for what `exosphere-files` says while opening or unpacking.
    fn from(e: FileError) -> Self {
        match e {
            FileError::NotFound => BackupError::NotFound,
            FileError::Forbidden(why) => BackupError::Forbidden(why),
            FileError::TooLarge => BackupError::SourceTooLarge,
            FileError::NotADirectory => BackupError::Forbidden("not a folder"),
            FileError::Exists | FileError::NotAFile => {
                BackupError::Io("unexpected file state".into())
            }
            FileError::Io(text) => BackupError::Io(text),
        }
    }
}

/// The backups of one server.
#[derive(Debug)]
pub struct BackupStore {
    /// Canonical path of the server's folder.
    server_dir: PathBuf,
    /// Canonical path of the backups folder.
    backups_dir: PathBuf,
    limits: BackupLimits,
    /// The server folder as `exosphere-files` sees it: every file read for a
    /// backup is opened through it, so its path and link rules apply.
    files: FileRoot,
    /// Serializes everything that changes the backups folder, so two calls in
    /// this process cannot both pass a quota check.
    lock: Mutex<()>,
}

impl BackupStore {
    /// `server_dir` must be an existing folder and not a link. `backups_dir`
    /// is created (one level) if it does not exist. Neither may be inside the
    /// other, or the same: that is [`BackupError::Forbidden`]. Both are stored
    /// in canonical form.
    pub fn new(
        server_dir: PathBuf,
        backups_dir: PathBuf,
        limits: BackupLimits,
    ) -> Result<Self, BackupError> {
        // Refuses a link, a non-folder and a missing folder.
        let files = FileRoot::new(server_dir.clone(), FileLimits::default())?;
        let server = fs::canonicalize(&server_dir)?;
        let backups = prepare_backups_dir(&server, &backups_dir)?;
        if backups.starts_with(&server) {
            return Err(BackupError::Forbidden(
                "the backups folder is inside the server folder",
            ));
        }
        if server.starts_with(&backups) {
            return Err(BackupError::Forbidden(
                "the server folder is inside the backups folder",
            ));
        }
        Ok(Self {
            server_dir: server,
            backups_dir: backups,
            limits,
            files,
            lock: Mutex::new(()),
        })
    }

    /// Makes a backup of the server folder, stamped `now` (Unix seconds).
    /// Same as [`BackupStore::create_with_report`] without the report.
    pub fn create(&self, now: u64) -> Result<BackupInfo, BackupError> {
        self.create_with_report(now).map(|(info, _)| info)
    }

    /// Makes a backup and also says what was left out. Links and anything
    /// that could not be restored again are skipped and counted in the
    /// [`CreateReport`], never silently.
    ///
    /// The caller guarantees the server is stopped or accepts a fuzzy copy.
    pub fn create_with_report(&self, now: u64) -> Result<(BackupInfo, CreateReport), BackupError> {
        create::run(self, now)
    }

    /// All backups, newest first (by `created`, ties by id). A stray file, a
    /// zip without a sidecar, a sidecar without a zip, and a backup whose
    /// sidecar or zip is damaged are not listed; [`BackupStore::info`] says
    /// what is wrong with a damaged one.
    pub fn list(&self) -> Result<Vec<BackupInfo>, BackupError> {
        let mut out = Vec::new();
        let mut seen = 0usize;
        for entry in fs::read_dir(&self.backups_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".zip")) else {
                continue;
            };
            let Ok(id) = validate(id) else { continue };
            seen += 1;
            if seen > MAX_SCANNED {
                return Err(BackupError::Io(
                    "too many files in the backups folder".into(),
                ));
            }
            if let Ok(info) = self.load(id) {
                out.push(info);
            }
        }
        out.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| b.id.cmp(&a.id)));
        Ok(out)
    }

    /// One backup. `NotFound` if the zip or its sidecar is missing, `Io` if
    /// the sidecar is damaged or the zip is not a plain file.
    pub fn info(&self, id: &str) -> Result<BackupInfo, BackupError> {
        self.load(validate(id)?)
    }

    /// Opens the zip for reading and returns it with its size: the download
    /// path. The zip is not hashed here; call [`BackupStore::verify`] first
    /// if a bad file must not be served.
    pub fn open_read(&self, id: &str) -> Result<(File, u64), BackupError> {
        let id = validate(id)?;
        // Only a complete backup (readable sidecar) can be downloaded.
        meta::read(&self.meta_path(id))?;
        fsx::open_regular(&self.zip_path(id))
    }

    /// Recomputes the SHA-256 of the zip and compares it with the sidecar.
    /// [`BackupError::ChecksumMismatch`] if they differ.
    pub fn verify(&self, id: &str) -> Result<(), BackupError> {
        let id = validate(id)?;
        let sidecar = meta::read(&self.meta_path(id))?;
        let (file, len) = fsx::open_regular(&self.zip_path(id))?;
        // A zip of another length cannot have the recorded checksum.
        if len != sidecar.size {
            return Err(BackupError::ChecksumMismatch);
        }
        let (digest, _) = fsx::hash_reader(file, sidecar.size)?;
        if digest == sidecar.sha256 {
            Ok(())
        } else {
            Err(BackupError::ChecksumMismatch)
        }
    }

    /// Locks or unlocks a backup. The flag is stored in the sidecar, so it
    /// survives a new `BackupStore`. A locked backup cannot be deleted.
    pub fn set_locked(&self, id: &str, locked: bool) -> Result<(), BackupError> {
        let id = validate(id)?;
        let _guard = self.guard();
        let mut sidecar = meta::read(&self.meta_path(id))?;
        fsx::regular_meta(&self.zip_path(id))?;
        sidecar.locked = locked;
        let tmp = self.tmp_path(id, "meta");
        meta::write_atomic(&tmp, &self.meta_path(id), &sidecar)
    }

    /// Deletes the zip and its sidecar. [`BackupError::Locked`] if locked, and
    /// then nothing is removed. A backup whose sidecar cannot be read is not
    /// deleted either (its lock flag is unknown).
    pub fn delete(&self, id: &str) -> Result<(), BackupError> {
        let id = validate(id)?;
        let _guard = self.guard();
        let sidecar = meta::read(&self.meta_path(id))?;
        // Only a pair that exists is deleted: a stray sidecar is not ours to
        // remove here.
        fsx::regular_meta(&self.zip_path(id))?;
        if sidecar.locked {
            return Err(BackupError::Locked);
        }
        // Zip first: if that fails nothing has changed and the call can be
        // repeated. A sidecar left without a zip is ignored by `list`.
        fs::remove_file(self.zip_path(id))?;
        fs::remove_file(self.meta_path(id))?;
        fsx::sync_dir(&self.backups_dir);
        Ok(())
    }

    /// Replaces the *contents* of the server folder with the backup's. All or
    /// nothing; see `docs/BACKUPS.md` for exactly what happens if the process
    /// is killed during the final swap. The caller guarantees the server is
    /// stopped.
    pub fn restore(&self, id: &str) -> Result<RestoreReport, BackupError> {
        let id = validate(id)?;
        let _guard = self.guard();
        restore::run(self, id)
    }

    // ---- helpers ---------------------------------------------------------

    pub(crate) fn guard(&self) -> MutexGuard<'_, ()> {
        // A panic in another call must not lock everyone out for good.
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn zip_path(&self, id: ValidId<'_>) -> PathBuf {
        self.backups_dir.join(format!("{}.zip", id.as_str()))
    }

    pub(crate) fn meta_path(&self, id: ValidId<'_>) -> PathBuf {
        self.backups_dir.join(format!("{}.meta", id.as_str()))
    }

    /// A temporary name in the backups folder. It starts with a dot and holds
    /// characters an id cannot, so it never collides with a backup.
    pub(crate) fn tmp_path(&self, id: ValidId<'_>, ext: &str) -> PathBuf {
        self.backups_dir.join(format!(".tmp-{}.{ext}", id.as_str()))
    }

    /// The limits `exosphere-files` applies when a backup is unpacked. The
    /// byte total and entry count are this crate's limits; the compression
    /// ratio is the default of `exosphere-files`.
    pub(crate) fn extract_limits(&self) -> ExtractLimits {
        ExtractLimits {
            max_files: MAX_ENTRIES,
            max_total_bytes: self.limits.max_source_bytes,
            ..ExtractLimits::default()
        }
    }

    /// Sidecar and zip of one backup, as `BackupInfo`.
    pub(crate) fn load(&self, id: ValidId<'_>) -> Result<BackupInfo, BackupError> {
        let sidecar = meta::read(&self.meta_path(id))?;
        let zip = fsx::regular_meta(&self.zip_path(id))?;
        Ok(BackupInfo {
            id: id.as_str().to_string(),
            created: sidecar.created,
            size: zip.len(),
            sha256: sidecar.sha256,
            locked: sidecar.locked,
        })
    }
}

/// Makes sure the backups folder exists and returns its canonical path. The
/// folder is only created after its parent is known not to be inside the
/// server folder, so a bad setting cannot leave a folder behind in it.
fn prepare_backups_dir(server: &Path, backups: &Path) -> Result<PathBuf, BackupError> {
    match fs::symlink_metadata(backups) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let name = backups
                .file_name()
                .ok_or(BackupError::Forbidden("the backups folder has no name"))?;
            let parent = match backups.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let parent = fs::canonicalize(parent)?;
            if parent.starts_with(server) {
                return Err(BackupError::Forbidden(
                    "the backups folder is inside the server folder",
                ));
            }
            match fs::create_dir(parent.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) => return Err(e.into()),
    }
    let canon = fs::canonicalize(backups)?;
    if !fs::metadata(&canon)?.is_dir() {
        return Err(BackupError::Forbidden("the backups folder is not a folder"));
    }
    Ok(canon)
}
