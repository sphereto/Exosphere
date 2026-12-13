// SPDX-License-Identifier: AGPL-3.0-only
//! `extract_zip`: what it writes, and every way an archive can be hostile.

mod common;

use common::*;
use exosphere_files::{ExtractLimits, ExtractReport, FileError};

fn forbidden(why: &'static str) -> FileError {
    FileError::Forbidden(why)
}

fn extract(env: &Env, zip: &str, dest: &str) -> Result<ExtractReport, FileError> {
    env.fs.extract_zip(zip, dest, ExtractLimits::default())
}

fn limits(max_files: usize, max_total_bytes: u64, max_ratio: u64) -> ExtractLimits {
    ExtractLimits {
        max_files,
        max_total_bytes,
        max_ratio,
    }
}

/// Refused archives must leave the folder exactly as it was and put nothing
/// outside it.
fn assert_refused(env: &Env, zip: &[u8], dest: &str, lim: ExtractLimits, want: FileError) {
    env.put_zip("z.zip", zip);
    let before = env.tree();
    let got = env.fs.extract_zip("z.zip", dest, lim).unwrap_err();
    assert_eq!(got, want);
    assert_eq!(env.tree(), before, "the refused archive left files behind");
    assert!(env.out_tree().is_empty(), "something escaped the folder");
}

// ---- the normal case --------------------------------------------------------

#[test]
fn extracts_files_and_folders_and_reports_what_it_did() {
    let env = Env::new();
    env.put_zip(
        "plugin.zip",
        &make_zip(&[
            Z::Dir("conf/"),
            Z::File("conf/settings.yml", b"a: 1\n"),
            Z::File("readme.txt", b"hello"),
            Z::Stored("deep/er/still/file.bin", &[1, 2, 3]),
        ]),
    );
    let report = extract(&env, "plugin.zip", "plugins/new").unwrap_err();
    assert_eq!(
        report,
        FileError::NotFound,
        "the destination's parent must exist"
    );

    env.fs.mkdir("plugins").unwrap();
    let report = extract(&env, "plugin.zip", "plugins/new").unwrap();
    assert_eq!(report.files, 3);
    // new, conf, deep, deep/er, deep/er/still
    assert_eq!(report.dirs, 5);
    assert_eq!(report.bytes, 5 + 5 + 3);
    assert_eq!(env.get("plugins/new/conf/settings.yml"), b"a: 1\n");
    assert_eq!(env.get("plugins/new/readme.txt"), b"hello");
    assert_eq!(env.get("plugins/new/deep/er/still/file.bin"), [1, 2, 3]);
}

#[test]
fn extracts_into_the_server_folder_itself() {
    let env = Env::new();
    env.put_zip("z.zip", &make_zip(&[Z::File("a.txt", b"A")]));
    let report = extract(&env, "z.zip", "").unwrap();
    assert_eq!((report.files, report.dirs), (1, 0));
    assert_eq!(env.get("a.txt"), b"A");
}

#[test]
fn merges_into_an_existing_folder_and_keeps_its_files() {
    let env = Env::new();
    env.put("dest/old.txt", b"old");
    env.put_zip("z.zip", &make_zip(&[Z::File("new.txt", b"new")]));
    let report = extract(&env, "z.zip", "dest").unwrap();
    assert_eq!((report.files, report.dirs), (1, 0));
    assert_eq!(env.get("dest/old.txt"), b"old");
    assert_eq!(env.get("dest/new.txt"), b"new");
}

#[test]
fn an_empty_archive_extracts_to_an_empty_folder() {
    let env = Env::new();
    env.put_zip("z.zip", &make_zip(&[]));
    let report = extract(&env, "z.zip", "dest").unwrap();
    assert_eq!((report.files, report.dirs, report.bytes), (0, 1, 0));
    assert_eq!(env.tree(), ["dest/", "z.zip"]);
}

// ---- hostile names ------------------------------------------------------------

#[test]
fn zip_slip_names_are_refused_even_when_patched_into_the_headers() {
    // Same-length placeholders are patched into both headers afterwards, so the
    // test does not depend on what the zip writer does with odd names.
    let cases = [
        ("aa/evil.txt", "../evil.txt"),
        ("aaaaaaaaaaaaaaa", "a/../../../evil"),
        ("aaaaaaaaaaaaaaaaaaaa", "dir/../../../up/evil"),
    ];
    for (placeholder, hostile) in cases {
        assert_eq!(placeholder.len(), hostile.len());
        let env = Env::new();
        env.fs.mkdir("dest").unwrap();
        let zip = rename_entry(
            make_zip(&[Z::File("ok.txt", b"fine"), Z::File(placeholder, b"pwn")]),
            placeholder,
            hostile,
        );
        assert_refused(
            &env,
            &zip,
            "dest",
            ExtractLimits::default(),
            forbidden("parent-directory component"),
        );
    }
}

#[test]
fn hostile_names_are_each_refused_for_their_own_reason() {
    let table: Vec<(&str, &str, &'static str)> = vec![
        ("/abs/evil.txt", "", "absolute path"),
        ("a\\b.txt", "", "backslash in path"),
        ("..\\evil.txt", "", "backslash in path"),
        ("C:/evil.txt", "", "drive letter or alternate data stream"),
        (
            "a/file.txt:stream",
            "",
            "drive letter or alternate data stream",
        ),
        (
            "a/file.txt::$DATA",
            "",
            "drive letter or alternate data stream",
        ),
        ("dir/CON", "", "reserved Windows device name"),
        ("nul.txt", "", "reserved Windows device name"),
        ("a/COM1.log", "", "reserved Windows device name"),
        ("a/lpt9", "", "reserved Windows device name"),
        ("trailing./x", "", "component ends with a dot or space"),
        ("a/b ", "", "component ends with a dot or space"),
        ("a//b.txt", "", "empty path component"),
        ("./a.txt", "", "current-directory component"),
        ("a/./b.txt", "", "current-directory component"),
        ("PROGRA~1/x", "", "Windows short (8.3) name"),
        ("a|b", "", "invalid character in path"),
        ("..", "", "parent-directory component"),
        ("a/../b.txt", "", "parent-directory component"),
    ];
    for (name, _, why) in table {
        let env = Env::new();
        // The builder is given the hostile name directly: `start_file` keeps it.
        let zip = make_zip(&[Z::File("ok.txt", b"fine"), Z::File(name, b"pwn")]);
        assert_refused(&env, &zip, "dest", ExtractLimits::default(), forbidden(why));
    }
}

#[test]
fn an_entry_that_is_only_a_slash_or_empty_is_refused() {
    for name in ["/", ""] {
        let env = Env::new();
        let zip = make_zip(&[Z::Stored(name, b"x")]);
        let got = {
            env.put_zip("z.zip", &zip);
            env.fs
                .extract_zip("z.zip", "dest", ExtractLimits::default())
                .unwrap_err()
        };
        assert!(matches!(got, FileError::Forbidden(_)), "{name:?}: {got:?}");
        assert!(env.out_tree().is_empty());
    }
}

#[test]
fn an_entry_cannot_escape_the_destination_even_into_the_server_folder() {
    // Not outside the server, but outside the destination: also refused.
    let env = Env::new();
    env.put("server.properties", b"keep me");
    env.fs.mkdir("mods").unwrap();
    let zip = make_zip(&[Z::File("../server.properties", b"overwritten")]);
    assert_refused(
        &env,
        &zip,
        "mods",
        ExtractLimits::default(),
        forbidden("parent-directory component"),
    );
    assert_eq!(env.get("server.properties"), b"keep me");
}

// ---- special entries ------------------------------------------------------------

#[test]
fn symlink_entries_are_refused() {
    let env = Env::new();
    let zip = make_zip(&[
        Z::File("ok.txt", b"fine"),
        Z::Symlink("passwd", "/etc/passwd"),
    ]);
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("symlink entry in zip"),
    );
}

#[test]
fn a_symlink_entry_to_a_relative_target_is_refused_too() {
    let env = Env::new();
    let zip = make_zip(&[Z::Symlink("up", "../..")]);
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("symlink entry in zip"),
    );
}

#[test]
fn entries_whose_names_differ_only_in_case_are_refused() {
    // On Windows these would be the same file, so the second would silently
    // replace the first.
    let env = Env::new();
    let zip = make_zip(&[Z::File("Readme.txt", b"1"), Z::File("README.TXT", b"2")]);
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("duplicate entry in zip"),
    );
}

/// The zip library keeps one entry per exact name when it opens an archive,
/// so a repeated name cannot make a file be written twice.
#[test]
fn an_exactly_repeated_name_is_written_at_most_once() {
    let env = Env::new();
    let zip = rename_entry(
        make_zip(&[Z::File("a.txt", b"1"), Z::File("b.txt", b"2")]),
        "b.txt",
        "a.txt",
    );
    env.put_zip("z.zip", &zip);
    let report = extract(&env, "z.zip", "dest").unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(env.tree(), ["dest/", "dest/a.txt", "z.zip"]);
}

#[test]
fn an_entry_cannot_be_both_a_file_and_a_folder() {
    let env = Env::new();
    let zip = make_zip(&[Z::File("a", b"file"), Z::File("a/b.txt", b"below")]);
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("zip entry is both a file and a folder"),
    );
}

// ---- existing files ----------------------------------------------------------------

#[test]
fn an_existing_file_is_never_overwritten() {
    let env = Env::new();
    env.put("dest/config.yml", b"my settings");
    env.put_zip(
        "z.zip",
        &make_zip(&[Z::File("new.txt", b"n"), Z::File("config.yml", b"theirs")]),
    );
    let before = env.tree();
    assert_eq!(
        extract(&env, "z.zip", "dest").unwrap_err(),
        FileError::Exists
    );
    assert_eq!(env.get("dest/config.yml"), b"my settings");
    assert_eq!(env.tree(), before, "new.txt must not be left behind");
}

#[test]
fn a_file_entry_over_an_existing_folder_and_a_folder_entry_over_a_file_are_refused() {
    let env = Env::new();
    env.put("dest/thing/inner.txt", b"x");
    env.put("dest/other", b"a file");
    env.put_zip("a.zip", &make_zip(&[Z::File("thing", b"file now")]));
    env.put_zip("b.zip", &make_zip(&[Z::Dir("other/")]));
    let before = env.tree();
    assert_eq!(
        extract(&env, "a.zip", "dest").unwrap_err(),
        FileError::Exists
    );
    assert_eq!(
        extract(&env, "b.zip", "dest").unwrap_err(),
        FileError::Exists
    );
    assert_eq!(env.tree(), before);

    // A file in the way of a parent folder.
    env.put_zip("c.zip", &make_zip(&[Z::File("other/below.txt", b"x")]));
    let before = env.tree();
    assert_eq!(
        extract(&env, "c.zip", "dest").unwrap_err(),
        FileError::NotADirectory
    );
    assert_eq!(env.tree(), before);
}

// ---- limits ---------------------------------------------------------------------------

#[test]
fn default_limits_are_the_documented_ones() {
    let d = ExtractLimits::default();
    assert_eq!(d.max_files, 10_000);
    assert_eq!(d.max_total_bytes, 1024 * 1024 * 1024);
    assert_eq!(d.max_ratio, 200);
}

#[test]
fn too_many_entries_are_refused_and_exactly_the_limit_is_fine() {
    let four = make_zip(&[
        Z::File("1", b"x"),
        Z::File("2", b"x"),
        Z::File("3", b"x"),
        Z::File("4", b"x"),
    ]);
    let env = Env::new();
    assert_refused(
        &env,
        &four,
        "dest",
        limits(3, 1 << 20, 200),
        FileError::TooLarge,
    );

    let env = Env::new();
    env.put_zip("z.zip", &four);
    let report = env
        .fs
        .extract_zip("z.zip", "dest", limits(4, 1 << 20, 200))
        .unwrap();
    assert_eq!(report.files, 4);
}

#[test]
fn folder_entries_count_towards_the_entry_limit() {
    let env = Env::new();
    let zip = make_zip(&[Z::Dir("a/"), Z::Dir("b/"), Z::File("c", b"x")]);
    assert_refused(
        &env,
        &zip,
        "dest",
        limits(2, 1 << 20, 200),
        FileError::TooLarge,
    );
}

#[test]
fn too_many_total_bytes_are_refused_and_exactly_the_limit_is_fine() {
    let zip = make_zip(&[Z::Stored("a", &[1u8; 60]), Z::Stored("b", &[2u8; 41])]);
    let env = Env::new();
    assert_refused(
        &env,
        &zip,
        "dest",
        limits(10, 100, 200),
        FileError::TooLarge,
    );

    let env = Env::new();
    env.put_zip("z.zip", &zip);
    let report = env
        .fs
        .extract_zip("z.zip", "dest", limits(10, 101, 200))
        .unwrap();
    assert_eq!(report.bytes, 101);
}

#[test]
fn a_zip_bomb_is_refused_by_its_ratio_and_nothing_is_written() {
    let env = Env::new();
    // 32 MiB of zeros deflates to about 32 KiB: ratio ~1000.
    let zeros = vec![0u8; 32 * 1024 * 1024];
    let zip = make_zip(&[Z::File("small.txt", b"hi"), Z::File("bomb.bin", &zeros)]);
    assert!(
        zip.len() < 200_000,
        "the fixture should be small: {}",
        zip.len()
    );
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("compression ratio too high"),
    );
}

#[test]
fn the_same_archive_passes_when_the_ratio_limit_is_raised() {
    let env = Env::new();
    let zeros = vec![0u8; 4 * 1024 * 1024];
    env.put_zip("z.zip", &make_zip(&[Z::File("zeros.bin", &zeros)]));
    assert_eq!(
        env.fs
            .extract_zip("z.zip", "a", limits(10, 1 << 30, 50))
            .unwrap_err(),
        forbidden("compression ratio too high")
    );
    assert!(env
        .fs
        .extract_zip("z.zip", "b", limits(10, 1 << 30, 5000))
        .is_ok());
    assert_eq!(env.get("b/zeros.bin").len(), 4 * 1024 * 1024);
}

#[test]
fn ordinary_compressible_text_is_not_a_bomb() {
    let env = Env::new();
    let text: Vec<u8> = (0..300_000).map(|i| b"abcdefghij \n"[i % 12]).collect();
    env.put_zip("z.zip", &make_zip(&[Z::File("log.txt", &text)]));
    assert!(extract(&env, "z.zip", "dest").is_ok());
}

/// The sizes in a zip header are only claims. Here the first entry claims it
/// is much bigger (compressed) than it is, which makes its ratio look fine;
/// what the decompressor really produces is what counts.
#[test]
fn a_header_that_hides_the_ratio_is_caught_on_the_bytes_actually_read() {
    let zeros = vec![0u8; 32 * 1024 * 1024];
    let zip = make_zip(&[Z::File("bomb.bin", &zeros), Z::File("after.txt", b"after")]);
    let honest = zip.clone();
    let lying = pad_first_entry(zip, 400 * 1024);

    // Sanity: the honest archive is refused by its header alone, and the lying
    // one would pass that check (its declared ratio is under 200).
    let env = Env::new();
    assert_refused(
        &env,
        &honest,
        "dest",
        ExtractLimits::default(),
        forbidden("compression ratio too high"),
    );
    let declared = 32 * 1024 * 1024 / (lying.len() as u64);
    assert!(declared < 200, "fixture should hide the ratio: {declared}");

    let env = Env::new();
    assert_refused(
        &env,
        &lying,
        "dest",
        ExtractLimits::default(),
        forbidden("compression ratio too high"),
    );
}

#[test]
fn overlapping_entries_are_refused() {
    let zeros = vec![0u8; 8 * 1024 * 1024];
    let zip = make_zip(&[
        Z::File("big.bin", &zeros),
        Z::Stored("pad.bin", &[7u8; 60_000]),
    ]);
    let zip = overlap_first_entry(zip, 60_000);
    let env = Env::new();
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("overlapping zip entries"),
    );
}

#[test]
fn an_entry_count_claimed_by_the_archive_is_checked_before_it_is_parsed() {
    // The end record claims 60000 entries but the archive only has one. The
    // zip library would try to read them all; the claim is checked first.
    let zip = claim_entry_count(make_zip(&[Z::File("a", b"x")]), 60_000);
    let env = Env::new();
    assert_refused(
        &env,
        &zip,
        "dest",
        limits(100, 1 << 20, 200),
        FileError::TooLarge,
    );
}

#[test]
fn an_archive_file_far_bigger_than_the_limits_allow_is_refused_unread() {
    let env = Env::new();
    let zip = make_zip(&[Z::Stored("a", &vec![1u8; 100_000])]);
    // 100 KB of archive can never hold <= 1000 bytes (+ 1 entry of overhead).
    assert_refused(
        &env,
        &zip,
        "dest",
        limits(1, 1000, 200),
        FileError::TooLarge,
    );
}

// ---- not a zip / missing / wrong kind ------------------------------------------------------

#[test]
fn a_file_that_is_not_a_zip_is_an_error_without_any_path() {
    let env = Env::new();
    env.put_zip("z.zip", b"definitely not a zip file, just some text");
    let before = env.tree();
    let err = extract(&env, "z.zip", "dest").unwrap_err();
    assert_eq!(
        err,
        FileError::Io("invalid or unsupported zip archive".into())
    );
    assert_eq!(env.tree(), before);
}

#[test]
fn a_truncated_zip_is_an_error_and_leaves_nothing() {
    let env = Env::new();
    let zip = make_zip(&[Z::File("a.txt", b"hello world")]);
    env.put_zip("z.zip", &zip[..zip.len() - 10]);
    let before = env.tree();
    assert!(extract(&env, "z.zip", "dest").is_err());
    assert_eq!(env.tree(), before);
}

#[test]
fn a_corrupted_entry_is_an_error_and_everything_is_rolled_back() {
    let env = Env::new();
    env.put("dest/keep.txt", b"keep");
    let payload: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut zip = make_zip(&[
        Z::File("first/one.txt", b"one"),
        Z::Stored("second/two.bin", &payload),
    ]);
    // Flip a byte inside the second entry's data: its checksum no longer matches.
    let local = local_headers(&zip)[1];
    let nlen = u16_at(&zip, local + 26) as usize;
    let elen = u16_at(&zip, local + 28) as usize;
    zip[local + 30 + nlen + elen + 100] ^= 0xFF;
    env.put_zip("z.zip", &zip);
    let before = env.tree();

    assert!(matches!(
        extract(&env, "z.zip", "dest").unwrap_err(),
        FileError::Io(_)
    ));
    assert_eq!(env.tree(), before, "first/ and second/ must be gone again");
    assert_eq!(env.get("dest/keep.txt"), b"keep");
}

#[test]
fn source_and_destination_errors() {
    let env = Env::new();
    env.put("file.txt", b"x");
    env.put_zip("ok.zip", &make_zip(&[Z::File("a", b"a")]));
    env.fs.mkdir("folder").unwrap();
    assert_eq!(
        extract(&env, "missing.zip", "d").unwrap_err(),
        FileError::NotFound
    );
    assert_eq!(
        extract(&env, "folder", "d").unwrap_err(),
        FileError::NotAFile
    );
    assert_eq!(extract(&env, "", "d").unwrap_err(), FileError::NotAFile);
    assert_eq!(
        extract(&env, "ok.zip", "file.txt").unwrap_err(),
        FileError::NotADirectory
    );
    assert_eq!(
        extract(&env, "ok.zip", "no/such/parent").unwrap_err(),
        FileError::NotFound
    );
}

#[test]
fn extract_never_overwrites_the_archive_it_is_reading() {
    let env = Env::new();
    env.put_zip("z.zip", &make_zip(&[Z::File("z.zip", b"replaced")]));
    assert_eq!(extract(&env, "z.zip", "").unwrap_err(), FileError::Exists);
}

/// A header that understates the size of an entry must not let more than
/// that size be written.
#[test]
fn an_entry_bigger_than_its_header_says_is_refused_and_rolled_back() {
    let env = Env::new();
    let text: Vec<u8> = (0..100_000)
        .map(|i| b"lorem ipsum dolor \n"[i % 19])
        .collect();
    let zip = understate_size(
        make_zip(&[Z::File("first.txt", b"fine"), Z::File("big.txt", &text)]),
        1,
        1000,
    );
    env.put_zip("z.zip", &zip);
    let before = env.tree();
    let err = extract(&env, "z.zip", "dest").unwrap_err();
    assert!(
        matches!(err, FileError::Forbidden(_) | FileError::Io(_)),
        "{err:?}"
    );
    assert_eq!(env.tree(), before);
}

// ---- other kinds of entry that are not extracted ------------------------------------

#[test]
fn encrypted_entries_are_refused() {
    let env = Env::new();
    let zip = mark_encrypted(
        make_zip(&[Z::File("ok.txt", b"fine"), Z::Stored("secret.bin", b"data")]),
        1,
    );
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("encrypted zip entry"),
    );
}

#[test]
fn compression_methods_other_than_stored_and_deflate_are_refused() {
    for method in [9u16, 12, 14, 93] {
        let env = Env::new();
        let zip = set_method(
            make_zip(&[Z::File("ok.txt", b"fine"), Z::Stored("odd.bin", b"data")]),
            1,
            method,
        );
        assert_refused(
            &env,
            &zip,
            "dest",
            ExtractLimits::default(),
            forbidden("unsupported zip compression method"),
        );
    }
}

#[test]
fn device_socket_and_fifo_entries_are_refused() {
    // S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK, each with ordinary permission bits.
    for mode_type in [0o020_000u32, 0o060_000, 0o010_000, 0o140_000] {
        let env = Env::new();
        let zip = set_unix_mode(make_zip(&[Z::Stored("thing", b"")]), 0, mode_type | 0o644);
        assert_refused(
            &env,
            &zip,
            "dest",
            ExtractLimits::default(),
            forbidden("special file entry in zip"),
        );
    }
}

#[test]
fn an_entry_whose_type_disagrees_with_its_name_is_refused() {
    // Marked as a folder by its mode, but named like a file.
    let env = Env::new();
    let zip = set_unix_mode(
        make_zip(&[Z::Stored("looks-like-a-file", b"data")]),
        0,
        0o040_755,
    );
    assert_refused(
        &env,
        &zip,
        "dest",
        ExtractLimits::default(),
        forbidden("zip entry type does not match its name"),
    );
}

#[test]
fn ordinary_unix_modes_are_accepted_and_ignored() {
    let env = Env::new();
    env.put_zip(
        "z.zip",
        &set_unix_mode(
            make_zip(&[Z::Stored("run.sh", b"#!/bin/sh\n")]),
            0,
            0o100_755,
        ),
    );
    assert!(extract(&env, "z.zip", "dest").is_ok());
    assert_eq!(env.get("dest/run.sh"), b"#!/bin/sh\n");
}
