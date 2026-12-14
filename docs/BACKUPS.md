# Backups (first piece)

`exosphere-backups` makes, lists, verifies, locks, deletes and restores backups
of **one** server's folder. It has no HTTP and no database (the panel's routes are in `docs/API.md`, and
the names people give backups are kept by the panel): a caller builds a
`BackupStore` for the server folder and a backups folder and calls its methods.
The caller checks the permissions (`backups.read`, `backups.create`,
`backups.restore`, `backups.delete`); nothing here knows about users. This page
says what is covered and what has not been verified. It is not a finished
feature, and nothing calls it yet.

## What exists

| Method | Does |
|---|---|
| `BackupStore::new(server_dir, backups_dir, BackupLimits)` | Both folders are stored canonical. The backups folder is created (one level) if missing. `Forbidden` if either is inside the other or they are the same. |
| `create(now)` / `create_with_report(now)` | Zips the server folder. The report says how many links and other entries were left out. |
| `list()` | Newest first. |
| `info(id)` | One backup. |
| `open_read(id)` | `(File, size)` of the zip for a download. Not hashed; call `verify` first if a bad file must not be served. |
| `verify(id)` | Recomputes the SHA-256 of the zip and compares it with the sidecar. |
| `set_locked(id, bool)` | Stored in the sidecar. |
| `delete(id)` | `Locked` if locked. Removes the zip, then the sidecar. |
| `restore(id)` | Replaces the *contents* of the server folder. All or nothing. |

Defaults: `BackupLimits` 10 backups, 10 GiB of zips in total, 20 GiB of
uncompressed source. `MAX_ENTRIES` is 100 000 files and folders per backup.
Errors are `BackupError`; their text never holds an absolute path.

## Files in the backups folder

For backup `<id>`: `<id>.zip` and `<id>.meta`. The sidecar is five text lines:

```
exosphere-backup 1
created=1760000000
size=1234567
sha256=<64 lowercase hex digits>
locked=0
```

Parsing is strict; a sidecar that is not exactly this (or over 1 KiB) is
*damaged*. The sidecar is what makes a backup exist: a zip without one, a
sidecar without a zip, and any other file are ignored by `list` (`info` and the
rest say `NotFound`). A damaged sidecar is an error for that backup only; such a
backup is not listed and cannot be deleted through this crate (its lock flag is
unknown), so an administrator removes the two files by hand.

An id is `b<unix seconds>-<8 hex digits>`, for example `b1760000000-9f3a07c1`.
Ids are made here. Every method that takes an id first requires `a-z`, `0-9`
and `-` only, 1 to 40 characters, no leading `-`, and not a Windows device name
(`con`, `nul`, `com1`...), and returns `BadId` otherwise, before any path is built.

## Rules

1. **Where things live.** The backups folder must not be inside the server
   folder, and the server folder must not be inside it. Links are resolved
   first, so an alias does not get around this. A missing backups folder is only
   created after its parent is known to be outside the server folder.
2. **Creating** walks the folder with `lstat` and never follows a link. Symlinks,
   junctions and other reparse points are skipped and counted
   (`skipped_links`). Also left out, and counted in `skipped_other`: names that
   `exosphere-files` would refuse (so the backup could not be restored),
   non-UTF-8 names, names that differ only in case (the first in sorted order is
   kept), sockets, devices and pipes, and paths over 4096 bytes. A skipped
   folder counts as one. Every file is opened through
   `exosphere-files::FileRoot::open_read`, so its path rules, link checks and
   canonical re-check apply.
3. The zip is written as a stream to `.tmp-<id>.zip` in the backups folder,
   hashed while it is written, flushed, read back to check it holds the entries
   that were written, then renamed to `<id>.zip`. The sidecar is written the same
   way and renamed last. On any failure everything the call made is removed.
   Quotas are checked in this order: count, then size of what is used, then
   source size, and the size quota is enforced *while writing*, so a refused
   backup stops early. No old backup is ever deleted to make room.
4. **Restorable by construction.** If the deflated archive would break the
   compression-ratio rule of `exosphere-files` (for example a big file of
   zeros), the **whole** archive is written again without compression (so one
   such file makes the backup as big as the folder, which the size quota then
   counts). If it still cannot be restored, `create` fails instead of keeping a
   backup that cannot be used.
5. **Restore** (details below) checks the checksum first.

## Restore

1. The sidecar is read. A zip of another length than the sidecar says is
   `ChecksumMismatch` before anything is copied.
2. A staging folder `.exo-restore-<id>-<8 hex>` is made **next to the server
   folder** (same parent, same volume, not inside it). The zip is *copied* into
   it while hashing; the hash must equal the sidecar's, else `ChecksumMismatch`
   and the server folder has not been looked at. The copy is needed because
   `FileRoot::extract_zip` only reads a zip inside its own root, and it means the
   bytes that were checked are the bytes that are unpacked.
3. `exosphere-files` unpacks the copy into `<staging>/tree` with all its rules and
   limits: zip-slip, absolute names, drive letters, streams, reserved names,
   symlink entries, case clashes, entry count (`MAX_ENTRIES`), byte total
   (`max_source_bytes`), compression ratio (the `exosphere-files` default, 200).
   Any failure removes the staging folder and the server folder is as it was.
   Too many entries or bytes is `SourceTooLarge`.
4. Only then are the **contents** swapped, by renames: every top-level entry of
   the server folder is renamed into `<staging>/old`, then every top-level entry
   of `<staging>/tree` is renamed into the server folder. A rename moves a link
   as a link and never follows it, copies no data, and moves a whole folder in
   one step. The server folder itself is never renamed, replaced or recreated, so
   its identity and permissions do not change. If a step fails, the steps done are
   undone in reverse and the error is returned; the server folder is as it was.
5. The staging folder, which now holds the old contents, is deleted with
   `remove_dir_all`, which does not follow links (a link inside is unlinked, its
   target is not touched). If that deletion fails the restore still counts as done.

**If the process is killed during the swap** (between the first rename of step 4
and the last): the window is one rename per top-level entry of the server folder
plus one per top-level entry of the backup, with no copying or deleting in it.
The server folder is then a mix, and nothing is lost: the old entries are in
`.exo-restore-*/old` and the new ones still in `.exo-restore-*/tree`, both next
to the server folder. Nothing deletes them automatically, and there is no
recovery code: the administrator moves the entries back by hand (or deletes the
mix and moves `tree`'s entries in). The same folder is kept, with the error
`restore failed and could not be undone...`, if going back after a failed step
also fails. Killed *before* the swap: only a staging folder is left behind;
delete it.

After a crash during `create`, `.tmp-<id>.*` files and an empty `<id>.zip` can
remain in the backups folder. They are ignored and not removed automatically.

Restored files get default permissions and the time of the restore: modes,
modification times, owners and ACLs are **not** stored or restored. Disk needed
for a restore: the zip, plus its unpacked size, plus the old contents (kept
until the end), all next to the server folder.

## Not covered

- A running server changes files while they are copied (a fuzzy copy). Stop it,
  or accept this. `restore` must only be called with the server stopped.
- The only protection of the backups from the server's own account is that they
  are somewhere it cannot reach: nothing here sets folder permissions, and the
  crate cannot know what account the server runs as.
- Anything that can write to the server's *parent* folder or to the backups
  folder can race the checks in this crate (they are `lstat` then open, as in
  `exosphere-files`). That is outside the threat this crate is built for.
- Calls are serialized by a lock inside one `BackupStore`. Two `BackupStore`
  values, or two processes, on the same backups folder are not coordinated:
  quotas can then be passed by a race.
- Lowering `max_source_bytes` after a backup was made can make that backup
  refuse to restore (`SourceTooLarge`).
- `create` reads each file's size at planning time and checks again while
  copying; a file that grows in between is caught only by the total.

## UNVERIFIED

Everything above was run on Linux only. Nothing here was compiled or run on
Windows, and the panel is Windows-native. Specifically:

- `src/link.rs`: the `#[cfg(windows)]` reparse-point check (a few lines). It
  copies `exosphere-files/src/link.rs`, because that module is private there.
  Fix: `pub use link::is_link;` in `exosphere-files`, then delete the copy.
- Link tests (`#[cfg(unix)]`) and the folder-identity test (inode, mode) do not
  exist for Windows. Junction, mount-point and cloud-placeholder handling is
  unproven.
- **Restore on Windows moves files with rename.** A renamed file keeps the ACL it
  was created with. The staging folder is created under the server folder's
  *parent*, so restored files may not carry the permissions given to the server
  folder for the server's own account. This could leave a restored server unable
  to read or write its files. A copy-based swap, or resetting ACLs, would be the
  fix; neither is written.
- Renaming a folder fails on Windows while any process has a file open inside it
  (the server, an editor, a virus scanner). The swap then fails and is undone
  (tested with injected failures on Linux only), and the error is `Io`.
- `fs::rename` replacing an existing empty file (the reserved `<id>.zip`) relies on
  the Windows behaviour of the standard library; not run.
- Flushing the folder after a rename does nothing on Windows (opening a folder
  fails there; the error is ignored). A power cut there may lose a just-made
  backup's rename.
- Comparing canonical `\\?\` paths with `starts_with` for rule 1, long paths, and
  case-insensitive names: not run.

## Needed in `exosphere-files` (not changed here)

Export `is_link` (one line, see above). Optionally export `clean` so a name can
be checked without opening it; this crate gets the same answer from
`FileRoot::open_read`, at the cost of an open per file.
