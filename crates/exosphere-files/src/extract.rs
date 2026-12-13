// SPDX-License-Identifier: AGPL-3.0-only
//! Safe zip extraction.
//!
//! Extraction runs in two passes so that most refusals happen before anything
//! is written:
//!
//! 1. **Plan** (no writes): every entry name goes through the same path rules
//!    as any other path, links and clashes with existing files are looked for,
//!    and the declared sizes are checked against the limits.
//! 2. **Write**: entries are streamed out. The limits are enforced again on the
//!    bytes that really come out of the decompressor, because the sizes in a
//!    zip header are only what the archive *claims*. Anything created is
//!    re-verified, and if the call fails for any reason everything this call
//!    created is removed again.

use std::cell::Cell;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::rc::Rc;

use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};

use crate::{clean, race_point, FileError, FileRoot};

/// Limits for [`FileRoot::extract_zip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    /// Most entries (files and folders) in one archive. Default 10 000.
    pub max_files: usize,
    /// Most bytes written in total. Default 1 GiB.
    pub max_total_bytes: u64,
    /// Most uncompressed bytes per compressed byte. Default 200.
    pub max_ratio: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_files: 10_000,
            max_total_bytes: 1024 * 1024 * 1024,
            max_ratio: 200,
        }
    }
}

/// What an extraction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractReport {
    /// Files written.
    pub files: usize,
    /// Folders created by this call (folders that already existed are not counted).
    pub dirs: usize,
    /// Bytes written.
    pub bytes: u64,
}

/// The ratio rule only looks at data from this size up. Below it the cost is
/// bounded by `max_total_bytes` and by `max_files` anyway, and tiny padded
/// files would otherwise trip it.
const RATIO_MIN_BYTES: u64 = 1024 * 1024;
/// Room allowed per entry for headers, names and extra fields when judging
/// whether the archive file itself is too big to be one of ours.
const PER_ENTRY_OVERHEAD: u64 = 4096;
const CHUNK: usize = 64 * 1024;

impl From<ZipError> for FileError {
    /// Zip error texts can quote names from the archive, so only fixed text
    /// (or the kind of an underlying i/o error) is passed on.
    fn from(e: ZipError) -> Self {
        match e {
            ZipError::Io(e) => e.into(),
            _ => FileError::Io("invalid or unsupported zip archive".into()),
        }
    }
}

struct Planned {
    index: usize,
    comps: Vec<String>,
    is_dir: bool,
    size: u64,
}

impl FileRoot {
    /// Extracts `zip_rel` into the folder `dest_rel` (created if missing; its
    /// parent must exist). The archive is checked before anything is written.
    /// Existing files are never overwritten ([`FileError::Exists`]); existing
    /// folders are merged into. If the call fails, everything it created is
    /// removed again.
    ///
    /// Refused: names that are absolute, contain `..`, `.`, empty components,
    /// backslashes, `:` (drive letters, streams) or reserved Windows names;
    /// symlink and other special entries; entries that go through a link;
    /// encrypted entries; duplicate names (compared case-insensitively);
    /// archives over the limits. Unix permission bits in the archive are
    /// ignored.
    pub fn extract_zip(
        &self,
        zip_rel: &str,
        dest_rel: &str,
        limits: ExtractLimits,
    ) -> Result<ExtractReport, FileError> {
        let zip_comps = clean(zip_rel)?;
        let dest_comps = clean(dest_rel)?;

        let (file, zip_len) = self.open_regular(&zip_comps)?;
        self.guard_archive_size(&file, zip_len, &limits)?;

        let consumed = Rc::new(Cell::new(0u64));
        let reader = CountingReader {
            inner: file,
            count: Rc::clone(&consumed),
        };
        let mut archive = ZipArchive::new(reader)?;
        if archive.len() > limits.max_files {
            return Err(FileError::TooLarge);
        }

        let dest = self.locate(&dest_comps)?;
        if dest.missing_parent {
            return Err(FileError::NotFound);
        }
        if dest.meta.as_ref().is_some_and(|m| !m.is_dir()) {
            return Err(FileError::NotADirectory);
        }
        let dest_existed = dest.meta.is_some();

        // Entries that share bytes are how a few kilobytes become gigabytes
        // without any single entry looking suspicious.
        if archive.has_overlapping_entries()? {
            return Err(FileError::Forbidden("overlapping zip entries"));
        }
        let plan = self.plan(&archive, &dest_comps, &limits)?;

        // ---- pass 2: write ------------------------------------------------
        let mut run = Run {
            consumed: &consumed,
            limits: &limits,
            buf: vec![0u8; CHUNK],
            undo: Rollback::new(),
            report: ExtractReport {
                files: 0,
                dirs: 0,
                bytes: 0,
            },
        };
        if !dest_existed {
            self.make_dir(&dest_comps, &mut run.undo)?;
            run.report.dirs += 1;
        }
        for item in &plan {
            if item.is_dir {
                run.report.dirs +=
                    self.ensure_dirs(&item.comps, dest_comps.len(), &mut run.undo)?;
                continue;
            }
            let (parent, _) = item.comps.split_at(item.comps.len().saturating_sub(1));
            run.report.dirs += self.ensure_dirs(parent, dest_comps.len(), &mut run.undo)?;
            self.write_entry(&mut archive, item, &mut run)?;
        }
        run.undo.armed = false;
        Ok(run.report)
    }

    /// Cheap checks on the archive *file* before the zip library parses it:
    /// the library keeps every entry header in memory, so an archive with
    /// millions of tiny entries must be turned away first.
    fn guard_archive_size(
        &self,
        mut file: &File,
        zip_len: u64,
        limits: &ExtractLimits,
    ) -> Result<(), FileError> {
        let overhead = u64::try_from(limits.max_files)
            .unwrap_or(u64::MAX)
            .saturating_mul(PER_ENTRY_OVERHEAD);
        if zip_len > limits.max_total_bytes.saturating_add(overhead) {
            return Err(FileError::TooLarge);
        }
        if let Some(count) = peek_entry_count(&mut file, zip_len) {
            if count > u64::try_from(limits.max_files).unwrap_or(u64::MAX) {
                return Err(FileError::TooLarge);
            }
        }
        Ok(())
    }

    /// Pass 1: validates every entry and returns what to write.
    fn plan(
        &self,
        archive: &ZipArchive<CountingReader>,
        dest_comps: &[String],
        limits: &ExtractLimits,
    ) -> Result<Vec<Planned>, FileError> {
        let mut plan = Vec::with_capacity(archive.len());
        let mut seen = HashSet::new();
        let mut ancestors = HashSet::new();
        let mut file_keys = Vec::new();
        let mut declared_total = 0u64;
        let mut compressed_total = 0u64;

        for index in 0..archive.len() {
            let entry = archive.by_index_data(index)?;
            if entry.encrypted() {
                return Err(FileError::Forbidden("encrypted zip entry"));
            }
            if !matches!(
                entry.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            ) {
                return Err(FileError::Forbidden("unsupported zip compression method"));
            }
            let name = entry.name()?;
            let name: &str = &name;
            if name.starts_with('/') {
                return Err(FileError::Forbidden("absolute path"));
            }

            // Special entries: only plain files and folders are extracted.
            let mode_type = entry.unix_mode().map_or(0, |m| m & 0o170_000);
            match mode_type {
                0 | 0o100_000 | 0o040_000 => {}
                0o120_000 => return Err(FileError::Forbidden("symlink entry in zip")),
                _ => return Err(FileError::Forbidden("special file entry in zip")),
            }

            // `\` is refused by `clean` as well, but the trailing-slash
            // handling below must not see it as a folder marker.
            if name.contains('\\') {
                return Err(FileError::Forbidden("backslash in path"));
            }
            let (trimmed, is_dir) = match name.strip_suffix('/') {
                Some(t) => (t, true),
                None => (name, false),
            };
            if (mode_type == 0o040_000) != is_dir && mode_type != 0 {
                return Err(FileError::Forbidden(
                    "zip entry type does not match its name",
                ));
            }
            if trimmed.is_empty() {
                return Err(FileError::Forbidden("empty zip entry name"));
            }
            let entry_comps = clean(trimmed)?;
            let mut comps = dest_comps.to_vec();
            comps.extend(entry_comps);

            let key = comps.join("/").to_lowercase();
            if !seen.insert(key.clone()) {
                return Err(FileError::Forbidden("duplicate entry in zip"));
            }
            for k in 1..comps.len() {
                ancestors.insert(comps[..k].join("/").to_lowercase());
            }
            if !is_dir {
                file_keys.push(key);
            }

            let size = entry.size();
            let compressed = entry.compressed_size();
            declared_total = declared_total
                .checked_add(size)
                .ok_or(FileError::TooLarge)?;
            if declared_total > limits.max_total_bytes {
                return Err(FileError::TooLarge);
            }
            compressed_total = compressed_total.saturating_add(compressed);
            if size >= RATIO_MIN_BYTES && ratio_exceeded(size, compressed, limits.max_ratio) {
                return Err(FileError::Forbidden("compression ratio too high"));
            }

            // Links on the way, and clashes with what is already there.
            let loc = self.locate(&comps)?;
            match (&loc.meta, is_dir) {
                (Some(_), false) => return Err(FileError::Exists),
                (Some(m), true) if !m.is_dir() => return Err(FileError::Exists),
                _ => {}
            }
            plan.push(Planned {
                index,
                comps,
                is_dir,
                size,
            });
        }
        if declared_total >= RATIO_MIN_BYTES
            && ratio_exceeded(declared_total, compressed_total, limits.max_ratio)
        {
            return Err(FileError::Forbidden("compression ratio too high"));
        }
        if file_keys.iter().any(|k| ancestors.contains(k)) {
            return Err(FileError::Forbidden(
                "zip entry is both a file and a folder",
            ));
        }
        Ok(plan)
    }

    /// Creates the folder at `comps` (it must not exist) and verifies it.
    fn make_dir(&self, comps: &[String], undo: &mut Rollback) -> Result<(), FileError> {
        let loc = self.locate(comps)?;
        if loc.missing_parent {
            return Err(FileError::NotFound);
        }
        if loc.meta.is_some() {
            return Err(FileError::Exists);
        }
        race_point("extract-mkdir", &loc.path);
        fs::create_dir(&loc.path)?;
        undo.dirs.push(loc.path);
        self.confirm(comps)
    }

    /// Makes sure every folder from just below the destination down to
    /// `comps` exists. Returns how many were created.
    fn ensure_dirs(
        &self,
        comps: &[String],
        dest_len: usize,
        undo: &mut Rollback,
    ) -> Result<usize, FileError> {
        let mut created = 0;
        for k in (dest_len + 1)..=comps.len() {
            let prefix = &comps[..k];
            let loc = self.locate(prefix)?;
            match loc.meta {
                Some(m) if m.is_dir() => {}
                Some(_) => return Err(FileError::NotADirectory),
                None => {
                    self.make_dir(prefix, undo)?;
                    created += 1;
                }
            }
        }
        Ok(created)
    }

    /// Streams one file entry out, adding to `run.report`.
    fn write_entry(
        &self,
        archive: &mut ZipArchive<CountingReader>,
        item: &Planned,
        run: &mut Run<'_>,
    ) -> Result<(), FileError> {
        let loc = self.locate(&item.comps)?;
        if loc.missing_parent {
            return Err(FileError::NotFound);
        }
        if loc.meta.is_some() {
            return Err(FileError::Exists);
        }
        race_point("extract-file", &loc.path);
        // `create_new` fails on anything already there, links included.
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&loc.path)?;
        run.undo.files.push(loc.path.clone());
        self.confirm(&item.comps)?;

        let mut entry = archive.by_index(item.index)?;
        let start = run.consumed.get();
        let mut written = 0u64;
        loop {
            let n = match entry.read(&mut run.buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            written += u64::try_from(n).unwrap_or(u64::MAX);
            if written > item.size {
                return Err(FileError::Forbidden(
                    "zip entry larger than its declared size",
                ));
            }
            if run.report.bytes.saturating_add(written) > run.limits.max_total_bytes {
                return Err(FileError::TooLarge);
            }
            // The compressed bytes really read so far, whatever the header says.
            let used = run.consumed.get().saturating_sub(start);
            if written >= RATIO_MIN_BYTES && ratio_exceeded(written, used, run.limits.max_ratio) {
                return Err(FileError::Forbidden("compression ratio too high"));
            }
            let chunk = run
                .buf
                .get(..n)
                .ok_or_else(|| FileError::Io("invalid or unsupported zip archive".into()))?;
            out.write_all(chunk)?;
        }
        if written != item.size {
            return Err(FileError::Io("invalid or unsupported zip archive".into()));
        }
        out.flush()?;
        run.report.bytes += written;
        run.report.files += 1;
        Ok(())
    }
}

/// True if `size` bytes from `compressed` bytes is more than `max_ratio` to 1.
fn ratio_exceeded(size: u64, compressed: u64, max_ratio: u64) -> bool {
    size > compressed.max(1).saturating_mul(max_ratio)
}

/// State of one extraction while it writes.
struct Run<'a> {
    consumed: &'a Cell<u64>,
    limits: &'a ExtractLimits,
    buf: Vec<u8>,
    undo: Rollback,
    report: ExtractReport,
}

/// Removes what one extraction created, unless it finished. Only removes
/// files, and only folders that are empty by then: never anything that was not
/// created by this call. It also runs if the extraction panics.
struct Rollback {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    armed: bool,
}

impl Rollback {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            dirs: Vec::new(),
            armed: true,
        }
    }
}

impl Drop for Rollback {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for f in self.files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in self.dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

/// Counts the bytes the zip library reads from the archive file.
struct CountingReader {
    inner: File,
    count: Rc<Cell<u64>>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.set(
            self.count
                .get()
                .saturating_add(u64::try_from(n).unwrap_or(0)),
        );
        Ok(n)
    }
}

impl Seek for CountingReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Reads the entry count out of the end-of-central-directory record (and the
/// zip64 one if needed) without parsing the archive. `None` means "could not
/// tell"; the real check after parsing still applies.
fn peek_entry_count(file: &mut &File, len: u64) -> Option<u64> {
    const EOCD: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const LOCATOR: [u8; 4] = [0x50, 0x4b, 0x06, 0x07];
    const EOCD64: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];

    let tail_len = len.min(22 + 65_535);
    file.seek(SeekFrom::Start(len - tail_len)).ok()?;
    let mut tail = vec![0u8; usize::try_from(tail_len).ok()?];
    file.read_exact(&mut tail).ok()?;

    let pos = tail.windows(4).rposition(|w| w == EOCD)?;
    let total = u16::from_le_bytes(tail.get(pos + 10..pos + 12)?.try_into().ok()?);
    if total != u16::MAX {
        return Some(u64::from(total));
    }
    // 0xFFFF: the real count is in the zip64 record the locator points to.
    let locator = tail.get(pos.checked_sub(20)?..pos)?;
    if locator.get(..4)? != LOCATOR {
        return None;
    }
    let offset = u64::from_le_bytes(locator.get(8..16)?.try_into().ok()?);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut rec = [0u8; 56];
    file.read_exact(&mut rec).ok()?;
    if rec[..4] != EOCD64 {
        return None;
    }
    Some(u64::from_le_bytes(rec[32..40].try_into().ok()?))
}
