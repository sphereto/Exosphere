// SPDX-License-Identifier: AGPL-3.0-only
//! Cron parsing: the dialect, every refusal, and that nothing panics.

mod common;

use common::Rng;
use exosphere_schedules::{Cron, CronError};

fn ok(text: &str) -> Cron {
    match Cron::parse(text) {
        Ok(cron) => cron,
        Err(e) => panic!("`{text}` should parse, got: {e}"),
    }
}

fn err(text: &str) -> CronError {
    match Cron::parse(text) {
        Ok(_) => panic!("`{text}` should be refused"),
        Err(e) => e,
    }
}

/// 2024-01-01 00:00:00 UTC, a Monday.
const MON: i64 = 1_704_067_200;
const DAY: i64 = 86_400;

/// The minutes of the first hour after `MON` (minute-of-hour numbers).
fn minutes_firing(text: &str) -> Vec<i64> {
    let cron = ok(text);
    let mut out = Vec::new();
    let mut t = MON - 1;
    while let Some(next) = cron.next_after(t, 0) {
        if next >= MON + 3600 {
            break;
        }
        out.push((next - MON) / 60);
        t = next;
    }
    out
}

/// The days of the week (0 = Sunday) of the first 7 days after `MON` on which
/// the expression fires at 00:00.
fn weekdays_firing(text: &str) -> Vec<i64> {
    let cron = ok(text);
    let mut out = Vec::new();
    let mut t = MON - 1;
    while let Some(next) = cron.next_after(t, 0) {
        if next >= MON + 7 * DAY {
            break;
        }
        out.push(((next - MON) / DAY + 1) % 7);
        t = next;
    }
    out.sort();
    out
}

#[test]
fn accepts_the_five_field_forms() {
    for text in [
        "* * * * *",
        "0 4 * * *",
        "5 0 * * 1",
        "1-5 * * * *",
        "1,3,5 * * * *",
        "1-5,10,20-25 * * * *",
        "*/15 * * * *",
        "10-30/5 * * * *",
        "5/15 * * * *",
        "0 0 1 jan *",
        "0 0 * * mon-fri",
        "0 0 * * MON,Wed,FRI",
        "0 0 1 JAN-MAR *",
        "0 0 * * 7",
        "0 0 * * 0-7",
        "59 23 31 12 6",
        "  0   4\t* * *  ",
    ] {
        ok(text);
    }
}

#[test]
fn a_step_runs_from_the_start_to_the_top_of_the_field() {
    assert_eq!(minutes_firing("*/20 * * * *"), vec![0, 20, 40]);
    assert_eq!(minutes_firing("5/20 * * * *"), vec![5, 25, 45]);
    assert_eq!(minutes_firing("10-30/10 * * * *"), vec![10, 20, 30]);
    assert_eq!(minutes_firing("10-12,50 * * * *"), vec![10, 11, 12, 50]);
    assert_eq!(minutes_firing("55/3 * * * *"), vec![55, 58]);
}

#[test]
fn both_0_and_7_are_sunday() {
    // MON + 6 days is a Sunday.
    assert_eq!(weekdays_firing("0 0 * * 7"), vec![0]);
    assert_eq!(weekdays_firing("0 0 * * 0"), vec![0]);
    assert_eq!(weekdays_firing("0 0 * * 0,7"), vec![0]);
    assert_eq!(weekdays_firing("0 0 * * 5-7"), vec![0, 5, 6]);
    assert_eq!(weekdays_firing("0 0 * * 0-7"), vec![0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(weekdays_firing("0 0 * * */7"), vec![0]);
}

#[test]
fn names_work_for_months_and_weekdays_in_any_case() {
    assert_eq!(weekdays_firing("0 0 * * mon-fri"), vec![1, 2, 3, 4, 5]);
    assert_eq!(weekdays_firing("0 0 * * MON-FRI"), vec![1, 2, 3, 4, 5]);
    assert_eq!(weekdays_firing("0 0 * * Sat,sUn"), vec![0, 6]);
    assert_eq!(
        weekdays_firing("0 0 * * sun-sat"),
        vec![0, 1, 2, 3, 4, 5, 6]
    );
    assert_eq!(ok("0 0 1 dec *"), ok("0 0 1 12 *"));
    assert_eq!(ok("0 0 1 jan-mar *"), ok("0 0 1 1-3 *"));
    assert_eq!(ok("0 0 * * fri/2"), ok("0 0 * * 5/2"));
}

#[test]
fn rejects_the_wrong_number_of_fields() {
    assert_eq!(err(""), CronError::FieldCount { found: 0 });
    assert_eq!(err("   "), CronError::FieldCount { found: 0 });
    assert_eq!(err("*"), CronError::FieldCount { found: 1 });
    assert_eq!(err("* * * *"), CronError::FieldCount { found: 4 });
    assert_eq!(err("* * * * * *"), CronError::FieldCount { found: 6 });
    // A seconds field (six fields) is not part of the dialect.
    assert_eq!(err("0 0 4 * * *"), CronError::FieldCount { found: 6 });
}

#[test]
fn rejects_empty_fields_and_empty_list_parts() {
    for text in [
        ",1 * * * *",
        "1, * * * *",
        "1,,2 * * * *",
        "* * 1,, * *",
        "*/ * * * *",
        "/5 * * * *",
        "1- * * * *",
        "-1 * * * *",
        "1-,5 * * * *",
        "* * * * ,",
    ] {
        assert!(
            matches!(err(text), CronError::Empty { .. }),
            "`{text}` should be an empty-part error"
        );
    }
}

#[test]
fn rejects_out_of_range_numbers() {
    for text in [
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 0 *",
        "* * * 13 *",
        "* * * * 8",
        "0-60 * * * *",
        "* 5-24 * * *",
        "99999999999999999999 * * * *",
        "* * * * 7-8",
    ] {
        assert!(
            matches!(err(text), CronError::OutOfRange { .. }),
            "`{text}` should be out of range"
        );
    }
    // The edges themselves are fine.
    ok("0 0 1 1 0");
    ok("59 23 31 12 7");
}

#[test]
fn rejects_reversed_ranges() {
    for text in [
        "5-1 * * * *",
        "* 23-0 * * *",
        "* * 31-1 * *",
        "* * * dec-jan *",
        "* * * * mon-sun",
        "* * * * sat-sun",
    ] {
        assert!(
            matches!(err(text), CronError::ReversedRange { .. }),
            "`{text}` should be a reversed range"
        );
    }
    // A single-value range is not reversed.
    ok("5-5 * * * *");
}

#[test]
fn rejects_a_step_of_zero_and_one_that_is_too_large() {
    assert!(matches!(err("*/0 * * * *"), CronError::ZeroStep { .. }));
    assert!(matches!(err("1-5/0 * * * *"), CronError::ZeroStep { .. }));
    assert!(matches!(err("5/0 * * * *"), CronError::ZeroStep { .. }));
    assert!(matches!(err("*/00 * * * *"), CronError::ZeroStep { .. }));
    assert_eq!(
        err("*/60 * * * *"),
        CronError::StepTooLarge {
            field: "minute",
            max: 59
        }
    );
    assert!(matches!(err("* * * * */8"), CronError::StepTooLarge { .. }));
    ok("*/59 * * * *");
    ok("* * * * */7");
}

#[test]
fn rejects_unknown_names_and_names_in_the_wrong_field() {
    for text in [
        "* * * foo *",
        "* * * * funday",
        "* * * * monday",
        "* * * jan1 *",
        "foo * * * *",
        "* * * * mon-xyz",
        "jan * * * *",
        "* * * mon *",
        "* * * * jan",
        "* * * * ma",
    ] {
        assert!(
            matches!(
                err(text),
                CronError::UnknownName { .. } | CronError::Syntax { .. }
            ),
            "`{text}` should be refused as a name"
        );
    }
    assert!(matches!(
        err("* * * foo *"),
        CronError::UnknownName { field: "month" }
    ));
    assert!(matches!(
        err("jan * * * *"),
        CronError::UnknownName { field: "minute" }
    ));
}

#[test]
fn rejects_stray_characters() {
    for text in [
        "* * * * ?",
        "* * L * *",
        "+1 * * * *",
        "1.5 * * * *",
        "0x1 * * * *",
        "*/2/3 * * * *",
        "1-2-3 * * * *",
        "*-5 * * * *",
        "** * * * *",
        "(1) * * * *",
        "* * * * *\n",
        "* * * * *\r\n",
        "0 4 * *\n*",
        "0\u{0} 4 * * *",
        "0 4 * * * \u{7f}",
        "０ * * * *",
        "é * * * *",
        "* * * * 日",
        "* * * * *😀",
    ] {
        assert!(Cron::parse(text).is_err(), "`{text:?}` should be refused");
    }
}

#[test]
fn macros_are_refused_with_a_message_that_says_so() {
    for text in [
        "@hourly",
        "@daily",
        "@weekly",
        "@monthly",
        "@yearly",
        "@annually",
        "@reboot",
        "  @hourly",
        "@hourly extra words here",
    ] {
        let e = err(text);
        assert_eq!(e, CronError::Macro, "`{text}`");
        let message = e.to_string();
        assert!(
            message.contains("macro") && message.contains("@hourly"),
            "{message}"
        );
    }
    // An @ anywhere else is just a bad character.
    assert!(matches!(err("* @hourly * * *"), CronError::Syntax { .. }));
}

#[test]
fn rejects_more_than_200_characters() {
    // Exactly 200 characters: a valid expression padded with spaces.
    let padded = format!("* * * * *{}", " ".repeat(191));
    assert_eq!(padded.chars().count(), 200);
    ok(&padded);
    let over = format!("* * * * *{}", " ".repeat(192));
    assert_eq!(over.chars().count(), 201);
    assert_eq!(err(&over), CronError::TooLong);
    // Characters are counted, not bytes: 200 two-byte characters are not
    // "too long" (they are refused for another reason).
    let wide = "é".repeat(200);
    assert_ne!(Cron::parse(&wide).unwrap_err(), CronError::TooLong);
    let wider = "é".repeat(201);
    assert_eq!(err(&wider), CronError::TooLong);
    // A very long list is refused, not slow.
    let long = format!("{} * * * *", "1,".repeat(5000));
    assert_eq!(err(&long), CronError::TooLong);
}

#[test]
fn error_messages_never_repeat_the_input() {
    for marker in ["zq9x", "secretword", "0000zz"] {
        for text in [
            format!("{marker} * * * *"),
            format!("* * * {marker} *"),
            format!("@{marker}"),
            format!("{marker}-5 * * * *"),
            format!("* * * * {marker}/2"),
            format!("*/{marker} * * * *"),
        ] {
            let message = err(&text).to_string();
            assert!(!message.contains(marker), "{message}");
        }
    }
}

// ----------------------------------------------------------------- Vixie

#[test]
fn day_of_month_and_day_of_week_are_either_or_when_both_are_restricted() {
    // Fires on the 13th OR on a Friday. January 2024: Fridays are 5, 12, 19,
    // 26 and the 13th is a Saturday.
    let cron = ok("0 0 13 1 5");
    let mut fired = Vec::new();
    let mut t = MON - 1;
    loop {
        let next = cron.next_after(t, 0).unwrap();
        if next >= MON + 31 * DAY {
            break;
        }
        fired.push((next - MON) / DAY + 1); // the day of January
        t = next;
    }
    assert_eq!(fired, vec![5, 12, 13, 19, 26]);
}

#[test]
fn a_star_in_either_day_field_makes_it_a_plain_and() {
    // `*` in day of week: only the day of month counts.
    assert_eq!(first_days("0 0 13 1 *", 31), vec![13]);
    // `*` in day of month: only the day of week counts (Mondays in January
    // 2024: 1, 8, 15, 22, 29).
    assert_eq!(first_days("0 0 * 1 1", 31), vec![1, 8, 15, 22, 29]);
    // Vixie looks at the first character only, so `*/2` also counts as a
    // star: odd days AND Mondays.
    assert_eq!(first_days("0 0 */2 1 1", 31), vec![1, 15, 29]);
    // ...and so does `*/1` in day of week: the 13th AND every weekday.
    assert_eq!(first_days("0 0 13 1 */1", 31), vec![13]);
    // A range that happens to cover everything is NOT a star: 1-31 OR Monday
    // is every day.
    assert_eq!(first_days("0 0 1-31 1 1", 31).len(), 31);
    // Both restricted, no star: either.
    assert_eq!(first_days("0 0 1,2 1 3", 31), vec![1, 2, 3, 10, 17, 24, 31]);
}

/// The days of January 2024 (from the 1st, up to `count` days) on which the
/// expression fires at 00:00.
fn first_days(text: &str, count: i64) -> Vec<i64> {
    let cron = ok(text);
    let mut out = Vec::new();
    let mut t = MON - 1;
    while let Some(next) = cron.next_after(t, 0) {
        if next >= MON + count * DAY {
            break;
        }
        out.push((next - MON) / DAY + 1);
        t = next;
    }
    out
}

// ---------------------------------------------------------------- no panic

const TOKENS: &[&str] = &[
    "*",
    ",",
    "-",
    "/",
    " ",
    " ",
    " ",
    "\t",
    "0",
    "1",
    "5",
    "7",
    "9",
    "12",
    "23",
    "31",
    "59",
    "60",
    "99",
    "jan",
    "feb",
    "dec",
    "sun",
    "mon",
    "sat",
    "foo",
    "@",
    "@hourly",
    "é",
    "日",
    "😀",
    "\u{0}",
    "\n",
    "\r",
    "\u{7f}",
    "\u{2028}",
    "\u{85}",
    "99999999999999999999",
    "*/2",
    "1-5",
    "a-b",
];

const VALID: &[&str] = &[
    "* * * * *",
    "0 4 * * *",
    "*/15 1-5 1,15 jan-mar mon-fri",
    "5/20 * 29 2 *",
    "0 0 13 * 5",
    "59 23 31 12 7",
    "10-30/10 12 * * 0-7",
];

fn random_text(rng: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..rng.below(70) {
        s.push_str(TOKENS[rng.below(TOKENS.len() as u64) as usize]);
    }
    s
}

fn mutate(rng: &mut Rng, base: &str) -> String {
    let mut chars: Vec<char> = base.chars().collect();
    for _ in 0..=rng.below(4) {
        let at = rng.below(chars.len() as u64 + 1) as usize;
        match rng.below(5) {
            0 if at < chars.len() => {
                chars.remove(at);
            }
            1 => {
                let token: Vec<char> = TOKENS[rng.below(TOKENS.len() as u64) as usize]
                    .chars()
                    .collect();
                for (i, c) in token.into_iter().enumerate() {
                    chars.insert(at + i, c);
                }
            }
            2 if at < chars.len() => {
                let token = TOKENS[rng.below(TOKENS.len() as u64) as usize];
                chars[at] = token.chars().next().unwrap_or('x');
            }
            3 => chars.truncate(at),
            _ => {
                let copy: Vec<char> = chars[at.min(chars.len())..].to_vec();
                chars.extend(copy);
            }
        }
    }
    chars.into_iter().collect()
}

fn check_parsed(text: &str) {
    if let Ok(cron) = Cron::parse(text) {
        for after in [0, MON, -1, 4_102_444_800] {
            if let Some(next) = cron.next_after(after, 0) {
                assert!(next > after && next % 60 == 0);
            }
        }
    }
}

#[test]
fn random_and_mutated_text_never_panics() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0;
    for _ in 0..30_000 {
        let text = random_text(&mut rng);
        check_parsed(&text);
        let base = VALID[rng.below(VALID.len() as u64) as usize];
        let mutated = mutate(&mut rng, base);
        if Cron::parse(&mutated).is_ok() {
            accepted += 1;
        }
        check_parsed(&mutated);
    }
    // The mutations are close to valid text, so many still parse: the loop
    // really exercises `next_after` too.
    assert!(accepted > 1000, "only {accepted} mutated texts parsed");
}

#[test]
fn every_prefix_and_every_single_byte_edit_of_valid_text_is_handled() {
    for base in VALID {
        let chars: Vec<char> = base.chars().collect();
        for end in 0..=chars.len() {
            check_parsed(&chars[..end].iter().collect::<String>());
        }
        for at in 0..chars.len() {
            for replacement in TOKENS {
                let mut edited: Vec<char> = chars.clone();
                edited.splice(at..at + 1, replacement.chars());
                check_parsed(&edited.into_iter().collect::<String>());
            }
        }
    }
}
