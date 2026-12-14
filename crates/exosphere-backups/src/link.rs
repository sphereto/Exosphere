// SPDX-License-Identifier: AGPL-3.0-only
//! "Is this a link?" for the few places that need to ask directly.
//!
//! This is a copy of `exosphere-files/src/link.rs` (a few lines), because that
//! module is private and this task may not change `exosphere-files`. Every
//! other link decision in this crate goes through `exosphere-files` itself
//! (`FileRoot::open_read`, `FileRoot::extract_zip`). The fix is one line in
//! `exosphere-files`: `pub use link::is_link;`. See `docs/BACKUPS.md`.

use std::fs::Metadata;

/// True for a symlink on every OS, and on Windows also for any reparse point
/// (junctions, mount points, cloud placeholders).
pub(crate) fn is_link(meta: &Metadata) -> bool {
    meta.file_type().is_symlink() || is_reparse_point(meta)
}

/// UNVERIFIED: this Windows branch has never been compiled or run. It reads
/// the NTFS attribute `FILE_ATTRIBUTE_REPARSE_POINT` (0x400), the same check
/// `exosphere-files` and `exosphere-core::sandbox` use.
#[cfg(windows)]
fn is_reparse_point(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &Metadata) -> bool {
    false
}
