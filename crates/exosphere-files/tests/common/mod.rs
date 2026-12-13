// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use exosphere_files::{FileLimits, FileRoot};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// A server folder, plus a second folder that stands for "somewhere else on
/// the machine": nothing may ever appear in it.
pub struct Env {
    pub root_dir: TempDir,
    pub outside: TempDir,
    pub fs: FileRoot,
}

impl Env {
    pub fn new() -> Self {
        Self::with_limits(FileLimits::default())
    }

    pub fn with_limits(limits: FileLimits) -> Self {
        let root_dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("tempdir");
        let fs = FileRoot::new(root_dir.path().to_path_buf(), limits).expect("root");
        Self {
            root_dir,
            outside,
            fs,
        }
    }

    pub fn root(&self) -> &Path {
        self.root_dir.path()
    }

    pub fn out(&self) -> &Path {
        self.outside.path()
    }

    /// Creates a file (and its parent folders) directly on disk.
    pub fn put(&self, rel: &str, data: &[u8]) -> PathBuf {
        let p = self.root().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, data).expect("write");
        p
    }

    pub fn put_zip(&self, rel: &str, bytes: &[u8]) {
        self.put(rel, bytes);
    }

    pub fn get(&self, rel: &str) -> Vec<u8> {
        fs::read(self.root().join(rel)).expect("read")
    }

    #[cfg(unix)]
    pub fn link(&self, rel: &str, target: &Path) {
        std::os::unix::fs::symlink(target, self.root().join(rel)).expect("symlink");
    }

    /// A snapshot of everything under the server folder (links not followed).
    pub fn tree(&self) -> Vec<String> {
        tree(self.root())
    }

    pub fn out_tree(&self) -> Vec<String> {
        tree(self.out())
    }
}

/// Sorted relative paths under `dir`, folders marked with a trailing `/`,
/// links marked with a trailing `@`. Never follows links.
pub fn tree(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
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
                out.push(format!("{rel}@"));
            } else if ft.is_dir() {
                out.push(format!("{rel}/"));
                walk(base, &e.path(), out);
            } else {
                out.push(rel);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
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

// ---- zip patching (little-endian fields, no zip64) ------------------------

const LOCAL: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
const CENTRAL: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const EOCD: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];

pub fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
pub fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
pub fn put_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn positions(b: &[u8], sig: &[u8; 4]) -> Vec<usize> {
    b.windows(4)
        .enumerate()
        .filter(|(_, w)| *w == sig)
        .map(|(i, _)| i)
        .collect()
}

/// Offsets of the local headers, taken from the central directory (a plain
/// signature search could hit bytes inside compressed data).
pub fn local_headers(b: &[u8]) -> Vec<usize> {
    central_headers(b)
        .into_iter()
        .map(|c| u32_at(b, c + 42) as usize)
        .collect()
}

pub fn central_headers(b: &[u8]) -> Vec<usize> {
    let e = eocd(b);
    let n = u16_at(b, e + 10) as usize;
    let mut at = u32_at(b, e + 16) as usize;
    let mut out = Vec::new();
    for _ in 0..n {
        assert_eq!(&b[at..at + 4], &CENTRAL);
        out.push(at);
        let nlen = u16_at(b, at + 28) as usize;
        let elen = u16_at(b, at + 30) as usize;
        let clen = u16_at(b, at + 32) as usize;
        at += 46 + nlen + elen + clen;
    }
    out
}

pub fn eocd(b: &[u8]) -> usize {
    *positions(b, &EOCD).last().expect("eocd")
}

/// Replaces an entry name by another of the same length, in every header.
pub fn rename_entry(mut b: Vec<u8>, old: &str, new: &str) -> Vec<u8> {
    assert_eq!(old.len(), new.len(), "names must have the same length");
    let (old, new) = (old.as_bytes(), new.as_bytes());
    let mut hits = 0;
    let mut i = 0;
    while i + old.len() <= b.len() {
        if &b[i..i + old.len()] == old {
            b[i..i + old.len()].copy_from_slice(new);
            hits += 1;
            i += old.len();
        } else {
            i += 1;
        }
    }
    assert!(hits >= 2, "name should be in a local and a central header");
    b
}

/// Makes the end-of-central-directory record claim `count` entries.
pub fn claim_entry_count(mut b: Vec<u8>, count: u16) -> Vec<u8> {
    let e = eocd(&b);
    put_u16(&mut b, e + 8, count);
    put_u16(&mut b, e + 10, count);
    b
}

/// Makes the first entry claim `extra` more compressed bytes than it has, so
/// that its declared range reaches into the next entry (overlapping entries).
pub fn overlap_first_entry(mut b: Vec<u8>, extra: u32) -> Vec<u8> {
    let local = local_headers(&b)[0];
    let central = central_headers(&b)[0];
    let c = u32_at(&b, local + 18);
    put_u32(&mut b, local + 18, c + extra);
    put_u32(&mut b, central + 20, c + extra);
    b
}

/// Inserts `pad` garbage bytes right after the first entry's real compressed
/// data and makes the first entry claim them as its own. Nothing overlaps; the
/// header just says the entry is bigger (so its ratio looks smaller) than it is.
pub fn pad_first_entry(mut b: Vec<u8>, pad: u32) -> Vec<u8> {
    let local = local_headers(&b)[0];
    let nlen = u16_at(&b, local + 26) as usize;
    let elen = u16_at(&b, local + 28) as usize;
    let csize = u32_at(&b, local + 18);
    let end = local + 30 + nlen + elen + csize as usize;
    let garbage = vec![0xAAu8; pad as usize];
    b.splice(end..end, garbage);

    put_u32(&mut b, local + 18, csize + pad);
    let e = eocd(&b);
    let cd = u32_at(&b, e + 16);
    put_u32(&mut b, e + 16, cd + pad);
    for (i, c) in central_headers(&b).into_iter().enumerate() {
        if i == 0 {
            put_u32(&mut b, c + 20, csize + pad);
        }
        let off = u32_at(&b, c + 42);
        if off as usize >= end {
            put_u32(&mut b, c + 42, off + pad);
        }
    }
    assert_eq!(&b[local..local + 4], &LOCAL);
    b
}

/// Makes entry `index` claim an uncompressed size of `size` in both headers,
/// whatever it really holds.
pub fn understate_size(mut b: Vec<u8>, index: usize, size: u32) -> Vec<u8> {
    let local = local_headers(&b)[index];
    let central = central_headers(&b)[index];
    put_u32(&mut b, local + 22, size);
    put_u32(&mut b, central + 24, size);
    b
}

/// Sets the "encrypted" flag on entry `index` in both headers.
pub fn mark_encrypted(mut b: Vec<u8>, index: usize) -> Vec<u8> {
    let local = local_headers(&b)[index];
    let central = central_headers(&b)[index];
    let l = u16_at(&b, local + 6);
    put_u16(&mut b, local + 6, l | 1);
    let c = u16_at(&b, central + 8);
    put_u16(&mut b, central + 8, c | 1);
    b
}

/// Changes the compression method of entry `index` in both headers.
pub fn set_method(mut b: Vec<u8>, index: usize, method: u16) -> Vec<u8> {
    let local = local_headers(&b)[index];
    let central = central_headers(&b)[index];
    put_u16(&mut b, local + 8, method);
    put_u16(&mut b, central + 10, method);
    b
}

/// Gives entry `index` the Unix mode `mode` (file type and permission bits),
/// as a zip made on Unix would. The writer itself drops the file-type bits, so
/// the central directory is patched.
pub fn set_unix_mode(mut b: Vec<u8>, index: usize, mode: u32) -> Vec<u8> {
    let central = central_headers(&b)[index];
    b[central + 5] = 3; // "version made by": Unix
    put_u32(&mut b, central + 38, mode << 16);
    b
}
