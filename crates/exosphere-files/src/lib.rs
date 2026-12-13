// SPDX-License-Identifier: AGPL-3.0-only
//! Safe file operations inside one server's folder.
//!
//! There is no HTTP and no database here: a caller builds a [`FileRoot`] for a
//! server's folder and passes it *relative* paths taken from a user. The rules,
//! in the order they are applied:
//!
//! 1. **Text rules** (`path.rs`): the path must be one relative path written
//!    with `/`. Absolute paths, drive letters, UNC, `..`, `.`, empty
//!    components, NUL, backslashes, reserved Windows names, trailing dots or
//!    spaces and `name:stream` are refused on every OS.
//! 2. **Link rules**: every component that exists is inspected with
//!    `symlink_metadata`; a symlink, junction or other reparse point anywhere
//!    on the path is [`FileError::Forbidden`].
//! 3. **Re-check after creating**: whatever an operation creates or moves is
//!    verified again afterwards (no link on the path, canonical location still
//!    inside the root) and removed again if the check fails.
//!
//! Limit of this design: the checks and the operation are separate system
//! calls on a *path*, not on an open directory handle. A process that can write
//! inside the folder and wins a race between them is narrowed (rule 3 undoes
//! the damage it can detect) but not excluded. See `docs/FILES.md`.

#![forbid(unsafe_code)]

mod extract;
mod link;
mod path;

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

pub use extract::{ExtractLimits, ExtractReport};

use link::is_link;
use path::clean;

const ROOT_FORBIDDEN: &str = "the server folder itself cannot be changed";
const LINK_FORBIDDEN: &str = "path goes through a link";

/// Everything that can go wrong. Text never contains an absolute path.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FileError {
    #[error("not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    #[error("too large")]
    TooLarge,
    #[error("already exists")]
    Exists,
    #[error("not a file")]
    NotAFile,
    #[error("not a directory")]
    NotADirectory,
    #[error("i/o error: {0}")]
    Io(String),
}

impl From<io::Error> for FileError {
    /// Keeps only the *kind* of the error. The message of an `io::Error` can
    /// carry whatever the code that made it wrote, including paths.
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound => FileError::NotFound,
            io::ErrorKind::AlreadyExists => FileError::Exists,
            kind => FileError::Io(kind.to_string()),
        }
    }
}

/// Size limits for the plain file operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileLimits {
    /// Largest file [`FileRoot::read`] returns (the editor). Default 2 MiB.
    pub max_read: u64,
    /// Largest payload [`FileRoot::write`] accepts. Default 256 MiB.
    pub max_write: u64,
    /// A folder with more entries than this is refused by [`FileRoot::list`].
    /// Default 5000.
    pub max_dir_entries: usize,
}

impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_read: 2 * 1024 * 1024,
            max_write: 256 * 1024 * 1024,
            max_dir_entries: 5000,
        }
    }
}

/// One line of a folder listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    /// Bytes for a file, 0 for a folder.
    pub size: u64,
    /// Last modification, Unix seconds, if the filesystem says.
    pub modified: Option<u64>,
}

/// What the filesystem looks like at one path, from `symlink_metadata`.
pub(crate) struct Located {
    pub path: PathBuf,
    /// The last component's metadata, or `None` if it does not exist.
    pub meta: Option<Metadata>,
    /// A component above the last one does not exist.
    pub missing_parent: bool,
}

/// A server's folder. All operations stay inside it.
#[derive(Debug, Clone)]
pub struct FileRoot {
    root: PathBuf,
    limits: FileLimits,
}

impl FileRoot {
    /// `root` must be an existing folder and must not itself be a link. It is
    /// stored in canonical form.
    pub fn new(root: PathBuf, limits: FileLimits) -> Result<Self, FileError> {
        let meta = fs::symlink_metadata(&root)?;
        if is_link(&meta) {
            return Err(FileError::Forbidden("the server folder is a link"));
        }
        if !meta.is_dir() {
            return Err(FileError::NotADirectory);
        }
        let root = fs::canonicalize(&root)?;
        Ok(Self { root, limits })
    }

    /// Lists a folder: folders first, then by name (case-insensitive, ties by
    /// exact name). Links are not listed. Names that are not valid UTF-8 are
    /// not listed. More than `max_dir_entries` entries is [`FileError::TooLarge`].
    pub fn list(&self, rel: &str) -> Result<Vec<Entry>, FileError> {
        let comps = clean(rel)?;
        let loc = self.locate(&comps)?;
        let meta = loc.meta.ok_or(FileError::NotFound)?;
        if !meta.is_dir() {
            return Err(FileError::NotADirectory);
        }
        let dir = fs::read_dir(&loc.path)?;
        self.confirm(&comps)?;

        let mut out = Vec::new();
        let mut seen = 0usize;
        for item in dir {
            let item = item?;
            seen += 1;
            if seen > self.limits.max_dir_entries {
                return Err(FileError::TooLarge);
            }
            let meta = match item.metadata() {
                Ok(m) => m,
                // Removed while we were listing.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if is_link(&meta) {
                continue;
            }
            let Ok(name) = item.file_name().into_string() else {
                continue;
            };
            let is_dir = meta.is_dir();
            out.push(Entry {
                name,
                is_dir,
                size: if is_dir { 0 } else { meta.len() },
                modified: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
            });
        }
        out.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(out)
    }

    /// Reads a whole file for the editor. Above `max_read` it is
    /// [`FileError::TooLarge`]; downloads use [`FileRoot::open_read`].
    pub fn read(&self, rel: &str) -> Result<Vec<u8>, FileError> {
        let (file, len) = self.open_read(rel)?;
        if len > self.limits.max_read {
            return Err(FileError::TooLarge);
        }
        // The file can grow after the size check, so the read is capped too.
        let mut buf = Vec::new();
        file.take(self.limits.max_read.saturating_add(1))
            .read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).map_or(true, |n| n > self.limits.max_read) {
            return Err(FileError::TooLarge);
        }
        Ok(buf)
    }

    /// Opens a regular file for reading and returns it with its size. There
    /// is no size limit here: this is the download path.
    pub fn open_read(&self, rel: &str) -> Result<(File, u64), FileError> {
        let comps = clean(rel)?;
        self.open_regular(&comps)
    }

    /// Replaces or creates a file atomically: the data goes to a temporary
    /// file in the same folder, which is then renamed over the target. The
    /// parent folder must exist. Above `max_write` it is [`FileError::TooLarge`]
    /// and nothing is touched. When the target already exists its permission
    /// bits are kept.
    pub fn write(&self, rel: &str, data: &[u8]) -> Result<(), FileError> {
        if u64::try_from(data.len()).map_or(true, |n| n > self.limits.max_write) {
            return Err(FileError::TooLarge);
        }
        let comps = clean(rel)?;
        let (_, parent_comps) = comps
            .split_last()
            .ok_or(FileError::Forbidden(ROOT_FORBIDDEN))?;
        let loc = self.locate(&comps)?;
        if loc.missing_parent {
            return Err(FileError::NotFound);
        }
        if loc.meta.as_ref().is_some_and(|m| !m.is_file()) {
            return Err(FileError::NotAFile);
        }
        let parent = loc
            .path
            .parent()
            .ok_or(FileError::Forbidden(ROOT_FORBIDDEN))?;

        let (mut tmp, mut file) = create_temp(parent)?;
        // The folder must still be where we think it is, before any data goes in.
        self.confirm(parent_comps)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        if let Some(old) = &loc.meta {
            // Best effort: keeps e.g. the executable bit of a script.
            let _ = fs::set_permissions(&tmp.path, old.permissions());
        }

        // Look at the whole path once more right before the rename.
        let again = self.locate(&comps)?;
        if again.missing_parent {
            return Err(FileError::NotFound);
        }
        if again.meta.as_ref().is_some_and(|m| !m.is_file()) {
            return Err(FileError::NotAFile);
        }
        race_point("write-rename", &loc.path);
        fs::rename(&tmp.path, &loc.path)?;
        tmp.armed = false;

        if let Err(e) = self.confirm(&comps) {
            let _ = fs::remove_file(&loc.path);
            return Err(e);
        }
        Ok(())
    }

    /// Creates one folder. The parent must exist ([`FileError::NotFound`]
    /// otherwise); an existing entry of any kind is [`FileError::Exists`].
    pub fn mkdir(&self, rel: &str) -> Result<(), FileError> {
        let comps = clean(rel)?;
        if comps.is_empty() {
            return Err(FileError::Forbidden(ROOT_FORBIDDEN));
        }
        let loc = self.locate(&comps)?;
        if loc.missing_parent {
            return Err(FileError::NotFound);
        }
        if loc.meta.is_some() {
            return Err(FileError::Exists);
        }
        race_point("mkdir", &loc.path);
        fs::create_dir(&loc.path)?;
        if let Err(e) = self.confirm(&comps) {
            let _ = fs::remove_dir(&loc.path);
            return Err(e);
        }
        Ok(())
    }

    /// Deletes a file, or a folder with everything in it. A link is never
    /// followed and never deleted: a link at the path, or anywhere inside the
    /// folder, is [`FileError::Forbidden`] and nothing is removed.
    pub fn delete(&self, rel: &str) -> Result<(), FileError> {
        let comps = clean(rel)?;
        if comps.is_empty() {
            return Err(FileError::Forbidden(ROOT_FORBIDDEN));
        }
        let loc = self.locate(&comps)?;
        let meta = loc.meta.ok_or(FileError::NotFound)?;
        if meta.is_dir() {
            refuse_links_inside(&loc.path)?;
            // std's remove_dir_all does not follow links, so even a link that
            // appears after the scan is unlinked, never traversed.
            fs::remove_dir_all(&loc.path)?;
        } else {
            fs::remove_file(&loc.path)?;
        }
        Ok(())
    }

    /// Moves a file or folder. `to` must not exist ([`FileError::Exists`]) and
    /// its parent must. Neither path may be the server folder itself.
    pub fn rename(&self, from: &str, to: &str) -> Result<(), FileError> {
        let from_c = clean(from)?;
        let to_c = clean(to)?;
        if from_c.is_empty() || to_c.is_empty() {
            return Err(FileError::Forbidden(ROOT_FORBIDDEN));
        }
        let src = self.locate(&from_c)?;
        let src_meta = src.meta.ok_or(FileError::NotFound)?;
        if src_meta.is_dir() && to_c.len() > from_c.len() && to_c.starts_with(&from_c) {
            return Err(FileError::Forbidden("cannot move a folder into itself"));
        }
        let dst = self.locate(&to_c)?;
        if dst.missing_parent {
            return Err(FileError::NotFound);
        }
        if dst.meta.is_some() {
            return Err(FileError::Exists);
        }
        race_point("rename", &dst.path);
        fs::rename(&src.path, &dst.path)?;
        if let Err(e) = self.confirm(&to_c) {
            // Put it back; if that fails too the original error still wins.
            let _ = fs::rename(&dst.path, &src.path);
            return Err(e);
        }
        Ok(())
    }

    // ---- shared helpers -------------------------------------------------

    /// Walks `comps` from the root with `symlink_metadata`, refusing links and
    /// non-folders in the middle of the path.
    pub(crate) fn locate(&self, comps: &[String]) -> Result<Located, FileError> {
        let mut cur = self.root.clone();
        if comps.is_empty() {
            let meta = fs::symlink_metadata(&cur)?;
            if is_link(&meta) {
                return Err(FileError::Forbidden(LINK_FORBIDDEN));
            }
            return Ok(Located {
                path: cur,
                meta: Some(meta),
                missing_parent: false,
            });
        }
        for (i, comp) in comps.iter().enumerate() {
            let is_last = i + 1 == comps.len();
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_link(&meta) {
                        return Err(FileError::Forbidden(LINK_FORBIDDEN));
                    }
                    if is_last {
                        return Ok(Located {
                            path: cur,
                            meta: Some(meta),
                            missing_parent: false,
                        });
                    }
                    if !meta.is_dir() {
                        return Err(FileError::NotADirectory);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    for rest in &comps[i + 1..] {
                        cur.push(rest);
                    }
                    return Ok(Located {
                        path: cur,
                        meta: None,
                        missing_parent: !is_last,
                    });
                }
                Err(e) => return Err(e.into()),
            }
        }
        // The loop returns on the last component.
        Err(FileError::Forbidden("path not allowed"))
    }

    /// The check that runs after something was created, opened or moved: the
    /// path must exist, contain no link, and resolve to a place inside the root.
    pub(crate) fn confirm(&self, comps: &[String]) -> Result<(), FileError> {
        let loc = self.locate(comps)?;
        if loc.meta.is_none() {
            return Err(FileError::Forbidden("path changed while working"));
        }
        let canon = fs::canonicalize(&loc.path)?;
        if !canon.starts_with(&self.root) {
            return Err(FileError::Forbidden("path leaves the server folder"));
        }
        Ok(())
    }

    /// Opens a regular file, then re-checks the path (see [`Self::confirm`]).
    pub(crate) fn open_regular(&self, comps: &[String]) -> Result<(File, u64), FileError> {
        let loc = self.locate(comps)?;
        let meta = loc.meta.ok_or(FileError::NotFound)?;
        if !meta.is_file() {
            return Err(FileError::NotAFile);
        }
        let file = File::open(&loc.path)?;
        self.confirm(comps)?;
        let opened = file.metadata()?;
        if !opened.is_file() {
            return Err(FileError::NotAFile);
        }
        Ok((file, opened.len()))
    }
}

/// A temporary file that removes itself unless it was renamed away.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a new, empty temporary file in `dir` (never overwriting anything).
fn create_temp(dir: &Path) -> Result<(TempFile, File), FileError> {
    for _ in 0..16 {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let path = dir.join(format!(".exo-tmp-{}-{n}-{nanos:08x}", std::process::id()));
        race_point("write-temp", &path);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((TempFile { path, armed: true }, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(FileError::Io("could not create a temporary file".into()))
}

/// Walks a folder without following anything and refuses if it holds a link.
fn refuse_links_inside(dir: &Path) -> Result<(), FileError> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for item in fs::read_dir(&d)? {
            let item = item?;
            let meta = item.metadata()?;
            if is_link(&meta) {
                return Err(FileError::Forbidden("the folder contains a link"));
            }
            if meta.is_dir() {
                stack.push(item.path());
            }
        }
    }
    Ok(())
}

/// Test seam: lets a test change the filesystem at the exact moment between a
/// check and the operation that follows it, to prove the re-check works.
#[cfg(test)]
pub(crate) mod testhook {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn Fn(&'static str, &Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(crate) fn set(hook: Option<Hook>) {
        HOOK.with(|h| *h.borrow_mut() = hook);
    }

    pub(crate) fn fire(label: &'static str, path: &Path) {
        HOOK.with(|h| {
            if let Some(f) = &*h.borrow() {
                f(label, path);
            }
        });
    }
}

#[cfg(test)]
pub(crate) fn race_point(label: &'static str, path: &Path) {
    testhook::fire(label, path);
}

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn race_point(_label: &'static str, _path: &Path) {}

#[cfg(test)]
mod race_tests;
