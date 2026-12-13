# File operations (first piece)

`exosphere-files` does file work inside **one** server's folder. It has no HTTP
and no database: a caller builds a `FileRoot` for the folder and passes it
relative paths taken from a user. This page says what is covered and what has
not been verified. It is not a finished feature, and nothing calls it yet.

## What exists

`FileRoot::new(root, FileLimits)` and these methods. Every path argument is a
relative path from the server folder, written with `/`.

| Method | Does |
|---|---|
| `list(rel)` | Folders first, then by name (case-insensitive). `TooLarge` above `max_dir_entries`. Links and non-UTF-8 names are not listed. |
| `read(rel)` | Whole file for the editor. `TooLarge` above `max_read`. |
| `open_read(rel)` | `(File, size)` for downloads, no size limit. |
| `write(rel, data)` | Temp file in the same folder, then rename. `TooLarge` above `max_write`. The parent must exist. Permission bits of a replaced file are kept. |
| `mkdir(rel)` | One folder; the parent must exist. |
| `delete(rel)` | A file, or a folder with everything in it. |
| `rename(from, to)` | `Exists` if `to` exists; never replaces. |
| `extract_zip(zip, dest, ExtractLimits)` | See below. Returns `ExtractReport { files, dirs, bytes }`. |

Defaults: `FileLimits` 2 MiB read, 256 MiB write, 5000 entries; `ExtractLimits`
10 000 entries, 1 GiB, ratio 200. Errors are `FileError`; its text never holds
an absolute path (an `io::Error` is reduced to its kind, zip errors to fixed text).

## Rules

1. **Path text** (every OS): refused are absolute paths, drive letters, UNC,
   `..`, `.`, empty components (so also a trailing `/`), NUL, any backslash,
   reserved Windows names (`CON`, `NUL`, `COM1`…, also `COM¹²³`), trailing dots
   or spaces, `name:stream`, 8.3 names such as `PROGRA~1` (this also refuses a
   real `file~1.txt`), control characters, components over 255 characters and
   paths over 4096 bytes. The per-component rules come from
   `exosphere-core::sandbox`. The empty string is the server folder itself:
   `list("")` works, anything that would change it is `Forbidden`. A leading
   `/` is refused, so a UI that shows `/` as the root must send `""`.
2. **Links**: every existing component is inspected with `symlink_metadata`. A
   symlink, junction or other reparse point anywhere on the path is
   `Forbidden`, including links that point inside the folder and dangling ones.
3. **Re-check after creating**: after a folder, temp file, extracted file or
   rename, the path is checked again (no link on it, canonical location inside
   the root). If that fails, what was created is removed (a rename is undone).
4. **Delete never follows links.** A link at the path is `Forbidden`. A folder
   that contains a link anywhere inside is `Forbidden` and nothing is removed
   (it is scanned first); the removal itself uses `std::fs::remove_dir_all`,
   which does not follow links.
5. **Zip extraction** refuses: `../`, absolute names, backslashes, drive letters
   and streams, reserved names, symlink and other special entries, encrypted
   entries, entries behind a link, names that differ only in case, a name that
   is both file and folder, overlapping entries, more than `max_files` entries,
   more than `max_total_bytes`, a compression ratio above `max_ratio`.
   Nothing is written until every entry has been checked; sizes are then checked
   again on the bytes actually decompressed (a header can lie); anything this
   call created is removed if it fails. Existing files are **never**
   overwritten (`Exists`); existing folders are merged into. Unix permission
   bits in the archive are ignored. The destination is created if missing (one
   level; its parent must exist). Entries under 1 MiB are exempt from the ratio
   rule (they are bounded by the other limits).

Each rule has a test that fails when the rule is removed: `tests/paths.rs`,
`tests/ops.rs`, `tests/links.rs` (Unix), `tests/extract.rs`, and `src/race_tests.rs`
(Unix; a test hook swaps a folder for a link between the check and the
operation).

## Known limits

- **Checks and operations are separate system calls on a path**, not calls on
  an open directory handle. A process that can write inside the folder (the
  game server itself) and wins a race between them is narrowed by rule 3 but not
  excluded. Closing this needs `openat`-style handles (Unix) and handle-based
  calls (Windows); it is not done.
- A FIFO swapped in for a regular file *between* the check and the open could
  block that one read. Regular-file checks happen before and after the open.
- Hard links are not detected. Replacing a file by `write` breaks a hard link
  (it replaces the name, not the data), but `read` of one reads the shared data.
- `rename("a", "A")` on a case-insensitive filesystem reports `Exists`.
- `rename` checks that `to` does not exist and then renames; a file created at
  `to` in between can be replaced.
- Parsing a zip keeps every entry header in memory. Before parsing, the archive
  file size and the entry count claimed in its end record are checked against
  the limits. An archive that hides its real count from that early look (two
  end records, say) is only caught by the check after parsing, so its headers
  are still read into memory first.
- The pre-delete scan of a folder is iterative and has no limit on size or depth.

## Unverified on Windows

**This crate has never been compiled or run on Windows.** Everything above was
tested on Linux only.

- The only Windows-only code is `is_reparse_point` in `src/link.rs` (file
  attribute `0x400`), the same check `exosphere-agent` uses. It is untested.
  Because it refuses *any* reparse point, files that cloud sync tools mark as
  placeholders are refused too.
- Link tests are Unix-only. There is no junction test; the one in
  `exosphere-core::sandbox` is the model for adding it.
- Not known on Windows: `rename` over a file that the server has open, whether
  `write` can replace a file that is in use (it will fail with an I/O error), the
  behaviour of `std::fs::remove_dir_all` on junctions, `\\?\` paths from
  `canonicalize`, and `sync_all` cost.
- Name rules are text rules and are tested on Linux; they are not tested
  against what NTFS actually does with such names.

## Dependencies

`zip` 9.9 (MIT) with `default-features = false` and `deflate-flate2`, plus
`flate2` with its pure-Rust `rust_backend` (miniz_oxide). Stored and Deflate
entries only. No encryption, bzip2, zstd or lzma. Every new package in the
lockfile is MIT or Apache-2.0 (or offers them in an `OR`). `zip` 9.9 declares
rust-version 1.89, above the workspace's `rust-version = 1.80`; the lockfile
already held packages needing 1.88.
