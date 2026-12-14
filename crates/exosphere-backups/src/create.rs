// SPDX-License-Identifier: AGPL-3.0-only
//! Making a backup.
//!
//! 1. **Plan** (nothing is written): the server folder is walked with
//!    `symlink_metadata`, never following anything. Links are skipped and
//!    counted; so are names this crate could not restore again. The planned
//!    totals are checked against `max_source_bytes` and [`MAX_ENTRIES`].
//! 2. **Write**: every file is opened through `exosphere-files` (its path
//!    rules, link checks and canonical re-check). The zip is written as a
//!    stream to a temporary file in the backups folder, hashed while it is
//!    written, flushed to disk, and checked to be restorable.
//! 3. **Publish**: the temporary zip is renamed to `<id>.zip`, then the
//!    sidecar is written the same atomic way. The sidecar is what makes the
//!    backup visible. If anything fails, everything this call made is removed.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use exosphere_files::{ExtractLimits, FileError};
use sha2::{Digest, Sha256};
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::fsx::{hex, sync_dir, CHUNK};
use crate::id;
use crate::link::is_link;
use crate::meta::{self, Meta};
use crate::{hook, BackupError, BackupInfo, BackupStore, MAX_ENTRIES};

/// Files from this size on get zip64 headers.
const LARGE_FILE: u64 = 2 * 1024 * 1024 * 1024;
/// Same limit `exosphere-files` puts on a path, in bytes. It is private there.
const MAX_PATH_BYTES: usize = 4096;
/// `exosphere-files` only applies its compression-ratio rule from this many
/// bytes up. The constant is private there, so it is repeated here; a test
/// (`a_highly_compressible_file_still_restores`) fails if the two drift apart
/// in a way that matters.
const RATIO_MIN_BYTES: u64 = 1024 * 1024;

/// What `create` did and what it left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateReport {
    /// Files stored.
    pub files: usize,
    /// Folders stored (not counting the server folder itself).
    pub dirs: usize,
    /// Uncompressed bytes stored.
    pub bytes: u64,
    /// Symlinks, junctions and other reparse points. Not followed, not stored.
    pub skipped_links: usize,
    /// Entries left out for another reason: a name `exosphere-files` would
    /// refuse (so the backup could not be restored), a name that is not valid
    /// UTF-8, a name that differs from another only in case, a special file
    /// (socket, device, pipe), or a path over 4096 bytes. A skipped folder
    /// counts as one, whatever it holds.
    pub skipped_other: usize,
}

struct Item {
    rel: String,
    is_dir: bool,
    size: u64,
}

struct Plan {
    items: Vec<Item>,
    total: u64,
    skipped_links: usize,
    skipped_other: usize,
}

struct Pending {
    abs: PathBuf,
    rel: String,
    is_dir: bool,
    size: u64,
}

/// Removes what a failed call created. Disarmed once everything is in place.
struct Cleanup {
    paths: Vec<PathBuf>,
    armed: bool,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.armed {
            for path in self.paths.iter().rev() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

pub(crate) fn run(
    store: &BackupStore,
    now: u64,
) -> Result<(BackupInfo, CreateReport), BackupError> {
    let _guard = store.guard();

    // Quotas that can be decided before reading the server folder.
    let existing = store.list()?;
    if existing.len() >= store.limits.max_count {
        return Err(BackupError::QuotaCount);
    }
    let used: u64 = existing.iter().map(|i| i.size).sum();
    let remaining = store.limits.max_total_bytes.saturating_sub(used);
    if remaining == 0 {
        return Err(BackupError::QuotaBytes);
    }

    let plan = plan(&store.server_dir, store.limits.max_source_bytes)?;

    // Claim an id by creating its (empty) zip file. `create_new` fails if the
    // name is taken, so an id is never reused, even by another process.
    let mut cleanup = Cleanup {
        paths: Vec::new(),
        armed: true,
    };
    let (id_text, zip_path) = claim_id(store, now, &mut cleanup)?;
    let id = id::validate(&id_text)?;
    let meta_path = store.meta_path(id);
    let tmp_zip = store.tmp_path(id, "zip");
    let tmp_meta = store.tmp_path(id, "meta");
    cleanup.paths.push(tmp_zip.clone());
    cleanup.paths.push(tmp_meta.clone());

    // Deflate first. If that produces an archive `restore` would refuse for
    // compressing too well (a big file of zeros), write it again without
    // compression, so a backup that was made can always be restored.
    let mut built = build(
        store,
        &plan,
        &tmp_zip,
        CompressionMethod::Deflated,
        remaining,
    )?;
    if !built.restorable {
        fs::remove_file(&tmp_zip)?;
        built = build(store, &plan, &tmp_zip, CompressionMethod::Stored, remaining)?;
        if !built.restorable {
            return Err(BackupError::Io("backup could not be verified".into()));
        }
    }

    hook::fail("create-zip-rename")?;
    fs::rename(&tmp_zip, &zip_path)?;
    sync_dir(&store.backups_dir);

    let sidecar = Meta {
        created: now,
        size: built.size,
        sha256: built.sha256.clone(),
        locked: false,
    };
    meta::write_atomic(&tmp_meta, &meta_path, &sidecar)?;
    // The sidecar is in place: the backup is complete and visible.
    cleanup.armed = false;

    let info = BackupInfo {
        id: id_text,
        created: now,
        size: built.size,
        sha256: built.sha256,
        locked: false,
    };
    let report = CreateReport {
        files: built.files,
        dirs: built.dirs,
        bytes: built.bytes,
        skipped_links: plan.skipped_links,
        skipped_other: plan.skipped_other + built.skipped_other,
    };
    Ok((info, report))
}

/// Makes ids until one whose zip name is free; creates that empty zip file.
fn claim_id(
    store: &BackupStore,
    now: u64,
    cleanup: &mut Cleanup,
) -> Result<(String, PathBuf), BackupError> {
    for _ in 0..16 {
        let text = id::generate(now)?;
        let id = id::validate(&text)?;
        // A sidecar left over from an earlier backup with this id also
        // blocks the id.
        if fs::symlink_metadata(store.meta_path(id)).is_ok() {
            continue;
        }
        let zip_path = store.zip_path(id);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&zip_path)
        {
            Ok(_) => {
                cleanup.paths.push(zip_path.clone());
                return Ok((text, zip_path));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(BackupError::Io("could not make a unique backup id".into()))
}

// ---- plan ---------------------------------------------------------------

/// Walks `root` without following links and lists what a backup would hold.
fn plan(root: &Path, max_source: u64) -> Result<Plan, BackupError> {
    let mut plan = Plan {
        items: Vec::new(),
        total: 0,
        skipped_links: 0,
        skipped_other: 0,
    };
    let mut seen = 0usize;
    let mut names = HashSet::new();
    let mut stack: Vec<Pending> = Vec::new();
    stack.extend(
        children(root, "", &mut plan, &mut seen, &mut names, max_source)?
            .into_iter()
            .rev(),
    );
    // A stack of what is still to do, children pushed in reverse order: items
    // come out sorted, and a folder is always followed by what is inside it.
    while let Some(item) = stack.pop() {
        if item.is_dir {
            let inside = children(
                &item.abs, &item.rel, &mut plan, &mut seen, &mut names, max_source,
            )?;
            plan.items.push(Item {
                rel: item.rel,
                is_dir: true,
                size: 0,
            });
            stack.extend(inside.into_iter().rev());
        } else {
            plan.items.push(Item {
                rel: item.rel,
                is_dir: false,
                size: item.size,
            });
        }
    }
    Ok(plan)
}

/// The entries of one folder, sorted by name, links and odd entries removed.
fn children(
    dir: &Path,
    prefix: &str,
    plan: &mut Plan,
    seen: &mut usize,
    names: &mut HashSet<String>,
    max_source: u64,
) -> Result<Vec<Pending>, BackupError> {
    let mut found = Vec::new();
    let listing = match fs::read_dir(dir) {
        Ok(l) => l,
        // The folder vanished while we walked (a fuzzy copy).
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
        Err(e) => return Err(e.into()),
    };
    for entry in listing {
        let entry = entry?;
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if is_link(&meta) {
            plan.skipped_links += 1;
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            plan.skipped_other += 1;
            continue;
        };
        *seen += 1;
        if *seen > MAX_ENTRIES {
            return Err(BackupError::SourceTooLarge);
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if rel.len() > MAX_PATH_BYTES {
            plan.skipped_other += 1;
            continue;
        }
        if meta.is_dir() {
            found.push(Pending {
                abs: entry.path(),
                rel,
                is_dir: true,
                size: 0,
            });
        } else if meta.is_file() {
            found.push(Pending {
                abs: entry.path(),
                rel,
                is_dir: false,
                size: meta.len(),
            });
        } else {
            plan.skipped_other += 1;
        }
    }
    // Sorted first, so that which of two names is kept below does not depend
    // on the order the filesystem lists them in.
    found.sort_by(|a, b| a.rel.cmp(&b.rel));
    let mut out = Vec::with_capacity(found.len());
    for item in found {
        // `exosphere-files` compares names case-insensitively when it
        // unpacks and refuses a clash, so only the first one is kept.
        if !names.insert(item.rel.to_lowercase()) {
            plan.skipped_other += 1;
            continue;
        }
        if !item.is_dir {
            plan.total = plan.total.saturating_add(item.size);
            if plan.total > max_source {
                return Err(BackupError::SourceTooLarge);
            }
        }
        out.push(item);
    }
    Ok(out)
}

// ---- write ----------------------------------------------------------------

/// A writer that hashes and counts what passes through and refuses to go past
/// `limit` bytes, so a backup that would break the size quota stops early.
struct Sink {
    inner: BufWriter<File>,
    hasher: Sha256,
    written: u64,
    limit: u64,
    over: Arc<AtomicBool>,
    /// Set when the zip writer is dropped before it finished. Its `Drop` then
    /// tries to write the end of the archive and complains on stderr if that
    /// fails, so from here on the output is quietly thrown away.
    abandoned: Arc<AtomicBool>,
}

/// Sets the flag when it goes out of scope. Declared after the zip writer so
/// that it is dropped (and the flag set) before the writer's own `Drop` runs.
struct Abandon(Arc<AtomicBool>);

impl Drop for Abandon {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.abandoned.load(Ordering::Relaxed) {
            return Ok(buf.len());
        }
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len) > self.limit {
            self.over.store(true, Ordering::Relaxed);
            return Err(io::Error::other("size quota"));
        }
        let n = self.inner.write(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or(&[]));
        self.written += u64::try_from(n).unwrap_or(0);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.abandoned.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.inner.flush()
    }
}

struct Built {
    sha256: String,
    size: u64,
    files: usize,
    dirs: usize,
    bytes: u64,
    skipped_other: usize,
    restorable: bool,
}

fn build(
    store: &BackupStore,
    plan: &Plan,
    tmp: &Path,
    method: CompressionMethod,
    remaining: u64,
) -> Result<Built, BackupError> {
    let file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
    let over = Arc::new(AtomicBool::new(false));
    let abandoned = Arc::new(AtomicBool::new(false));
    let sink = Sink {
        inner: BufWriter::with_capacity(256 * 1024, file),
        hasher: Sha256::new(),
        written: 0,
        limit: remaining,
        over: Arc::clone(&over),
        abandoned: Arc::clone(&abandoned),
    };
    let mut zw = ZipWriter::new_stream(sink);
    let _abandon = Abandon(abandoned);
    let base = SimpleFileOptions::default()
        .compression_method(method)
        .unix_permissions(0o644);
    let dir_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .unix_permissions(0o755);

    let wrap_zip = |e: ZipError, over: &AtomicBool| -> BackupError {
        if over.load(Ordering::Relaxed) {
            return BackupError::QuotaBytes;
        }
        match e {
            ZipError::Io(e) => e.into(),
            _ => BackupError::Io("could not write the zip file".into()),
        }
    };

    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut bytes = 0u64;
    let mut skipped_other = 0usize;
    let mut skip_under: Option<String> = None;
    let mut buf = vec![0u8; CHUNK];

    for item in &plan.items {
        if let Some(prefix) = &skip_under {
            if item.rel.starts_with(prefix.as_str()) {
                continue;
            }
            skip_under = None;
        }
        // Opening through `exosphere-files` applies its path rules and link
        // checks to this exact path. A folder gives `NotAFile`, which is how
        // it is told apart from a file that could be read.
        let opened = store.files.open_read(&item.rel);
        if item.is_dir {
            match opened {
                Err(FileError::NotAFile) => {
                    zw.add_directory(format!("{}/", item.rel), dir_opts)
                        .map_err(|e| wrap_zip(e, &over))?;
                    dirs += 1;
                }
                Err(FileError::NotFound) => skip_under = Some(format!("{}/", item.rel)),
                Err(FileError::Forbidden(_)) | Ok(_) => {
                    skipped_other += 1;
                    skip_under = Some(format!("{}/", item.rel));
                }
                Err(e) => return Err(e.into()),
            }
            continue;
        }
        let mut source = match opened {
            Ok((file, _)) => file,
            // Gone, or no longer something we may store.
            Err(FileError::NotFound) => continue,
            Err(FileError::NotAFile | FileError::Forbidden(_)) => {
                skipped_other += 1;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let opts = base.large_file(item.size >= LARGE_FILE);
        zw.start_file(item.rel.as_str(), opts)
            .map_err(|e| wrap_zip(e, &over))?;
        loop {
            let n = match source.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            bytes = bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            // The file may have grown since the plan: check again.
            if bytes > store.limits.max_source_bytes {
                return Err(BackupError::SourceTooLarge);
            }
            let chunk = buf.get(..n).unwrap_or(&[]);
            zw.write_all(chunk).map_err(|e| {
                if over.load(Ordering::Relaxed) {
                    BackupError::QuotaBytes
                } else {
                    e.into()
                }
            })?;
        }
        files += 1;
    }

    let mut sink = zw.finish().map_err(|e| wrap_zip(e, &over))?.into_inner();
    sink.flush().map_err(|e| {
        if over.load(Ordering::Relaxed) {
            BackupError::QuotaBytes
        } else {
            e.into()
        }
    })?;
    let digest = hex(&sink.hasher.finalize_reset());
    let size = sink.written;
    let file = sink
        .inner
        .into_inner()
        .map_err(|e| BackupError::from(io::Error::new(e.error().kind(), "flush")))?;
    file.sync_all()?;
    drop(file);

    let restorable = restorable(tmp, files + dirs, &store.extract_limits())?;
    Ok(Built {
        sha256: digest,
        size,
        files,
        dirs,
        bytes,
        skipped_other,
        restorable,
    })
}

/// Opens the finished zip again and checks what `restore` will check before
/// it writes anything: the entry count and the compression-ratio rules of
/// `exosphere-files`. A zip that was just written and does not parse, or does
/// not hold the entries that were written, is an error.
fn restorable(path: &Path, expected: usize, limits: &ExtractLimits) -> Result<bool, BackupError> {
    let file = File::open(path)?;
    let archive = ZipArchive::new(file)
        .map_err(|_| BackupError::Io("the new backup could not be read back".into()))?;
    if archive.len() != expected {
        return Err(BackupError::Io(
            "the new backup does not hold what was written".into(),
        ));
    }
    let (mut total, mut packed) = (0u64, 0u64);
    for index in 0..archive.len() {
        let entry = archive
            .by_index_data(index)
            .map_err(|_| BackupError::Io("the new backup could not be read back".into()))?;
        let (size, compressed) = (entry.size(), entry.compressed_size());
        total = total.saturating_add(size);
        packed = packed.saturating_add(compressed);
        if size >= RATIO_MIN_BYTES && ratio_exceeded(size, compressed, limits.max_ratio) {
            return Ok(false);
        }
    }
    Ok(!(total >= RATIO_MIN_BYTES && ratio_exceeded(total, packed, limits.max_ratio)))
}

fn ratio_exceeded(size: u64, compressed: u64, max_ratio: u64) -> bool {
    size > compressed.max(1).saturating_mul(max_ratio)
}
