// SPDX-License-Identifier: AGPL-3.0-only
//! Restoring a backup, all or nothing.
//!
//! 1. The sidecar is read and the zip is **copied into a fresh staging
//!    folder** next to the server folder, hashing it on the way. The hash must
//!    equal the sidecar's, or the call ends with `ChecksumMismatch` and the
//!    server folder has not been looked at. Extracting from the copy means the
//!    bytes that were checked are the bytes that are unpacked.
//! 2. `exosphere-files` unpacks the copy into `<staging>/tree` with all its
//!    rules and limits (zip-slip, absolute names, streams, reserved names,
//!    symlink entries, entry count, byte total, compression ratio).
//! 3. Only when that fully succeeded, the **contents** of the server folder
//!    are swapped for the staged ones with renames (see [`swap`]). The server
//!    folder itself is never renamed, replaced or recreated.
//! 4. The staging folder, now holding the old contents, is deleted.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use exosphere_files::{FileError, FileLimits, FileRoot};
use sha2::{Digest, Sha256};

use crate::fsx::{hex, open_regular, CHUNK};
use crate::id::ValidId;
use crate::link::is_link;
use crate::{hook, meta, BackupError, BackupStore, RestoreReport};

const STAGE_PREFIX: &str = ".exo-restore-";
const COPY_NAME: &str = "backup.zip";
const TREE_NAME: &str = "tree";
const OLD_NAME: &str = "old";

/// A staging folder that removes itself, unless a rollback failed and it holds
/// the only copy of something.
struct Stage {
    path: PathBuf,
    keep: bool,
}

impl Drop for Stage {
    fn drop(&mut self) {
        if !self.keep {
            // `remove_dir_all` does not follow links: a link inside is unlinked.
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

impl Stage {
    fn create(parent: &Path, id: ValidId<'_>) -> Result<Stage, BackupError> {
        for _ in 0..16 {
            let mut salt = [0u8; 4];
            getrandom::fill(&mut salt)
                .map_err(|_| BackupError::Io("no random source available".into()))?;
            let name = format!(
                "{STAGE_PREFIX}{}-{:08x}",
                id.as_str(),
                u32::from_le_bytes(salt)
            );
            let path = parent.join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Stage { path, keep: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(BackupError::Io("could not make a staging folder".into()))
    }
}

pub(crate) fn run(store: &BackupStore, id: ValidId<'_>) -> Result<RestoreReport, BackupError> {
    let sidecar = meta::read(&store.meta_path(id))?;

    // The folder we are about to change must still be the one we were given.
    let server = &store.server_dir;
    let lstat = fs::symlink_metadata(server)?;
    if is_link(&lstat) || !lstat.is_dir() || fs::canonicalize(server)? != *server {
        return Err(BackupError::Forbidden("the server folder changed"));
    }
    let parent = server.parent().ok_or(BackupError::Forbidden(
        "the server folder has no parent folder",
    ))?;

    let mut stage = Stage::create(parent, id)?;

    // Step 1: copy and hash.
    let copy = stage.path.join(COPY_NAME);
    copy_and_check(&store.zip_path(id), &copy, &sidecar)?;

    // Step 2: unpack with the rules of exosphere-files.
    let staged = FileRoot::new(stage.path.clone(), FileLimits::default())?;
    let report = staged
        .extract_zip(COPY_NAME, TREE_NAME, store.extract_limits())
        .map_err(extract_err)?;
    // The copy is no longer needed; give the space back before the swap.
    let _ = fs::remove_file(&copy);

    // Step 3: swap the contents.
    let tree = stage.path.join(TREE_NAME);
    let old = stage.path.join(OLD_NAME);
    match swap(server, &tree, &old) {
        Ok(()) => {}
        Err(SwapFail::Clean(e)) => return Err(e),
        Err(SwapFail::Stuck) => {
            // What is in the staging folder is the only copy of something.
            stage.keep = true;
            return Err(BackupError::Io(
                "restore failed and could not be undone; the previous contents are kept in a \
                 folder named .exo-restore-* next to the server folder"
                    .into(),
            ));
        }
    }

    // Step 4: the staging folder goes when `stage` is dropped. A failure to
    // delete it does not undo a restore that worked.
    drop(stage);
    Ok(RestoreReport {
        files: report.files,
        // `extract_zip` counts the folder it unpacks into; that is `tree`, not
        // something that was in the backup.
        dirs: report.dirs.saturating_sub(1),
        bytes: report.bytes,
    })
}

/// What `exosphere-files` says while unpacking, as backup errors. `NotFound`
/// would read as "no such backup", so it is turned into an I/O error.
fn extract_err(e: FileError) -> BackupError {
    match e {
        FileError::NotFound
        | FileError::Exists
        | FileError::NotAFile
        | FileError::NotADirectory => BackupError::Io("the backup could not be unpacked".into()),
        other => other.into(),
    }
}

/// Copies the zip to `dst` while hashing it, and compares the hash with the
/// sidecar. A zip of another length than the sidecar says is refused before
/// anything is copied, and the copy never reads more than the sidecar says.
fn copy_and_check(src: &Path, dst: &Path, sidecar: &meta::Meta) -> Result<(), BackupError> {
    let (mut input, len) = open_regular(src)?;
    if len != sidecar.size {
        return Err(BackupError::ChecksumMismatch);
    }
    let mut out = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let want =
            usize::try_from(sidecar.size.saturating_sub(total).min(CHUNK as u64)).unwrap_or(CHUNK);
        if want == 0 {
            break;
        }
        let window = buf.get_mut(..want).unwrap_or(&mut []);
        let n = match input.read(window) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let chunk = window.get(..n).unwrap_or(&[]);
        hasher.update(chunk);
        out.write_all(chunk)?;
        total += u64::try_from(n).unwrap_or(0);
    }
    out.flush()?;
    drop(out);
    if total != sidecar.size || hex(&hasher.finalize()) != sidecar.sha256 {
        return Err(BackupError::ChecksumMismatch);
    }
    Ok(())
}

// ---- the swap ---------------------------------------------------------------

enum SwapFail {
    /// Nothing changed in the server folder.
    Clean(BackupError),
    /// Something went wrong and going back also failed.
    Stuck,
}

fn names(dir: &Path) -> io::Result<Vec<OsString>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        out.push(entry?.file_name());
    }
    out.sort();
    Ok(out)
}

fn rename_step(label: &'static str, from: &Path, to: &Path) -> io::Result<()> {
    hook::fail(label)?;
    fs::rename(from, to)
}

/// Replaces what is in `server` with what is in `tree`.
///
/// Both lists of names are read first. Then every entry of `server` is
/// *renamed* into `old`, and every entry of `tree` is *renamed* into
/// `server`. A rename moves a link as a link (it never follows it), moves a
/// whole folder in one step, and copies no data, so the whole swap is a few
/// dozen renames (one per top-level entry) and nothing is deleted until it is
/// complete. If a step fails, the steps already done are undone in reverse.
///
/// If the process is killed between the first and the last rename, the server
/// folder holds a mix and nothing is lost: the old entries are in `old` and
/// the new ones still in `tree`, both inside the staging folder, which is not
/// deleted by anything automatic.
fn swap(server: &Path, tree: &Path, old: &Path) -> Result<(), SwapFail> {
    let clean = |e: io::Error| SwapFail::Clean(e.into());
    let out_names = names(server).map_err(clean)?;
    let in_names = names(tree).map_err(clean)?;
    fs::create_dir(old).map_err(clean)?;

    let mut moved_out: Vec<&OsString> = Vec::new();
    for name in &out_names {
        if let Err(e) = rename_step("swap-out", &server.join(name), &old.join(name)) {
            return Err(undo(server, old, &moved_out, &[], tree, e));
        }
        moved_out.push(name);
    }

    let mut moved_in: Vec<&OsString> = Vec::new();
    for name in &in_names {
        let dst = server.join(name);
        // Something appeared in the emptied folder (the server was not
        // stopped): do not replace it.
        let step = if fs::symlink_metadata(&dst).is_ok() {
            Err(io::Error::from(io::ErrorKind::AlreadyExists))
        } else {
            rename_step("swap-in", &tree.join(name), &dst)
        };
        if let Err(e) = step {
            return Err(undo(server, old, &moved_out, &moved_in, tree, e));
        }
        moved_in.push(name);
    }
    Ok(())
}

/// Puts back what a failed swap moved: first the new entries into `tree`,
/// then the old ones into `server`, newest step first. Keeps going when a step
/// fails, so as much as possible is put back.
fn undo(
    server: &Path,
    old: &Path,
    moved_out: &[&OsString],
    moved_in: &[&OsString],
    tree: &Path,
    cause: io::Error,
) -> SwapFail {
    let mut stuck = false;
    for name in moved_in.iter().rev() {
        if rename_step("swap-undo", &server.join(name), &tree.join(name)).is_err() {
            stuck = true;
        }
    }
    for name in moved_out.iter().rev() {
        if rename_step("swap-undo", &old.join(name), &server.join(name)).is_err() {
            stuck = true;
        }
    }
    if stuck {
        SwapFail::Stuck
    } else {
        SwapFail::Clean(cause.into())
    }
}
