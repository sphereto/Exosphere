// SPDX-License-Identifier: AGPL-3.0-only
//! Next fire time: hand-computed dates, then a comparison with a slow,
//! separately written calendar walk.

mod common;

use common::Rng;
use exosphere_schedules::{Cron, SEARCH_DAYS};

/// (cron, utc offset in minutes, `after`, expected next time). Every date was
/// worked out by hand (the comment says which) and only turned into unix
/// seconds with Python's `calendar.timegm`, checked with GNU `date -u`.
#[allow(clippy::type_complexity)]
const HAND_COMPUTED: &[(&str, i32, i64, Option<i64>)] = &[
    ("* * * * *", 0, 1704067200, Some(1704067260)), // 2024-01-01 00:00:00 -> 2024-01-01 00:01:00: strictly after a whole minute
    ("* * * * *", 0, 1704067230, Some(1704067260)), // 2024-01-01 00:00:30 -> 2024-01-01 00:01:00: seconds are dropped
    ("0 4 * * *", 0, 1710043200, Some(1710129600)), // 2024-03-10 04:00:00 -> 2024-03-11 04:00:00: at the fire time: the next day
    ("0 4 * * *", 0, 1710043199, Some(1710043200)), // 2024-03-10 03:59:59 -> 2024-03-10 04:00:00: one second before
    ("30 23 31 * *", 0, 1682856000, Some(1685575800)), // 2023-04-30 12:00:00 -> 2023-05-31 23:30:00: April has 30 days
    ("0 0 31 * *", 0, 1711843200, Some(1717113600)), // 2024-03-31 00:00:00 -> 2024-05-31 00:00:00: April has no 31st
    ("0 0 29 2 *", 0, 1672531200, Some(1709164800)), // 2023-01-01 00:00:00 -> 2024-02-29 00:00:00: Feb 29 only in a leap year
    ("0 0 29 2 *", 0, 1709164800, Some(1835395200)), // 2024-02-29 00:00:00 -> 2028-02-29 00:00:00: four years later
    ("0 0 29 2 *", 0, 4070908800, Some(4233686400)), // 2099-01-01 00:00:00 -> 2104-02-29 00:00:00: 2100 is not a leap year
    ("0 0 29 2 *", 0, 3981312000, Some(4233686400)), // 2096-02-29 00:00:00 -> 2104-02-29 00:00:00: the longest gap, 2921 days, still inside the search
    ("0 0 29 2 *", 0, 920246400, Some(951782400)), // 1999-03-01 00:00:00 -> 2000-02-29 00:00:00: 2000 is a leap year
    ("0 0 30 2 *", 0, 1704067200, None),           // 2024-01-01 00:00:00 -> None: no Feb 30
    ("0 0 31 4,6,9,11 *", 0, 1704067200, None), // 2024-01-01 00:00:00 -> None: months with 30 days have no 31st
    ("59 23 31 12 *", 0, 1735689540, Some(1767225540)), // 2024-12-31 23:59:00 -> 2025-12-31 23:59:00: year change, strictly after
    ("0 0 1 1 *", 0, 1735689599, Some(1735689600)), // 2024-12-31 23:59:59 -> 2025-01-01 00:00:00: year change
    ("0 0 13 * 5", 0, 1726272000, Some(1726790400)), // 2024-09-14 00:00:00 -> 2024-09-20 00:00:00: 13th OR Friday: Friday the 20th (AND would be Dec 13)
    ("0 0 13 * 5", 0, 1728691200, Some(1728777600)), // 2024-10-12 00:00:00 -> 2024-10-13 00:00:00: 13th OR Friday: Sunday the 13th
    ("0 0 13 * 5", 0, 1726142400, Some(1726185600)), // 2024-09-12 12:00:00 -> 2024-09-13 00:00:00: Friday the 13th matches both
    ("0 9 * * 1", 0, 1704099600, Some(1704704400)), // 2024-01-01 09:00:00 -> 2024-01-08 09:00:00: Monday to Monday
    ("0 0 * * 7", 0, 1704067200, Some(1704585600)), // 2024-01-01 00:00:00 -> 2024-01-07 00:00:00: 7 is Sunday
    ("0 0 * * 0", 0, 1704067200, Some(1704585600)), // 2024-01-01 00:00:00 -> 2024-01-07 00:00:00: 0 is Sunday
    ("0 0 * * 5-7", 0, 1704153600, Some(1704412800)), // 2024-01-02 00:00:00 -> 2024-01-05 00:00:00: 5-7 is Friday to Sunday
    ("0 0 * * 6,0", 0, 1704499200, Some(1704585600)), // 2024-01-06 00:00:00 -> 2024-01-07 00:00:00: Saturday then Sunday
    ("0 8 * * mon-fri", 0, 1704441600, Some(1704700800)), // 2024-01-05 08:00:00 -> 2024-01-08 08:00:00: Friday to Monday
    ("0 0 1 jan,jul *", 0, 1706745600, Some(1719792000)), // 2024-02-01 00:00:00 -> 2024-07-01 00:00:00: month names
    ("*/20 * * * *", 0, 1714905660, Some(1714906800)), // 2024-05-05 10:41:00 -> 2024-05-05 11:00:00: 0,20,40
    ("5/20 * * * *", 0, 1714905960, Some(1714907100)), // 2024-05-05 10:46:00 -> 2024-05-05 11:05:00: 5,25,45
    ("10-30/10 12 * * *", 0, 1714911630, Some(1714912200)), // 2024-05-05 12:20:30 -> 2024-05-05 12:30:00: 10,20,30
    ("0 12 * * 1-5/2", 0, 1704110400, Some(1704283200)), // 2024-01-01 12:00:00 -> 2024-01-03 12:00:00: Monday, Wednesday, Friday
    ("0 4 * * *", 480, 1704067200, Some(1704139200)), // 2024-01-01 00:00:00 -> 2024-01-01 20:00:00: UTC+8: 04:00 local is 20:00 UTC the day before
    ("0 0 * * *", -300, 1704110400, Some(1704171600)), // 2024-01-01 12:00:00 -> 2024-01-02 05:00:00: UTC-5
    ("0 0 * * *", 345, 1704067200, Some(1704132900)), // 2024-01-01 00:00:00 -> 2024-01-01 18:15:00: UTC+5:45
    ("0 0 1 * *", 840, 1706702400, Some(1709200800)), // 2024-01-31 12:00:00 -> 2024-02-29 10:00:00: UTC+14 into March 1st local, leap year
    ("0 0 * 2 *", 0, 1677585600, Some(1706745600)), // 2023-02-28 12:00:00 -> 2024-02-01 00:00:00: February 2023 is over
    ("0 0 * 2 *", 0, 1709121600, Some(1709164800)), // 2024-02-28 12:00:00 -> 2024-02-29 00:00:00: leap day is in February
    ("0 0 28 2 *", 0, 1709078400, Some(1740700800)), // 2024-02-28 00:00:00 -> 2025-02-28 00:00:00: Feb 28 a year later
    ("0 0 */2 * 1", 0, 1704067200, Some(1705276800)), // 2024-01-01 00:00:00 -> 2024-01-15 00:00:00: star-prefixed day of month: AND (Mondays on odd days)
    ("0 0 29 2 */2", 0, 1709251200, Some(1835395200)), // 2024-03-01 00:00:00 -> 2028-02-29 00:00:00: Feb 29 2028 is a Tuesday
    ("0 0 29 2 */2", 0, 1961712000, None), // 2032-03-01 00:00:00 -> None: Feb 29 on a Sun/Tue/Thu/Sat next in 2048: beyond 8 years
    ("0 0 * * *", 0, 1735689599, Some(1735689600)), // 2024-12-31 23:59:59 -> 2025-01-01 00:00:00: midnight
    ("15 14 1 * *", 0, 1704118500, Some(1706796900)), // 2024-01-01 14:15:00 -> 2024-02-01 14:15:00: first of the month
    ("0 0 1 1 *", 0, -18489600, Some(0)), // 1969-06-01 00:00:00 -> 1970-01-01 00:00:00: before 1970
];

#[test]
fn hand_computed_dates() {
    assert!(HAND_COMPUTED.len() >= 15);
    for (text, offset, after, expected) in HAND_COMPUTED {
        let cron = Cron::parse(text).unwrap();
        assert_eq!(
            cron.next_after(*after, *offset),
            *expected,
            "cron `{text}` offset {offset} after {after}"
        );
    }
}

#[test]
fn the_result_is_strictly_after_even_at_the_exact_fire_time() {
    let cron = Cron::parse("*/5 * * * *").unwrap();
    let fire = 1_704_067_200 + 5 * 60; // 00:05:00
    assert_eq!(cron.next_after(fire - 1, 0), Some(fire));
    assert_eq!(cron.next_after(fire, 0), Some(fire + 300));
    assert_eq!(cron.next_after(fire + 1, 0), Some(fire + 300));
}

#[test]
fn every_result_is_a_whole_minute_and_later_than_after() {
    let cron = Cron::parse("*/7 3-5 * * *").unwrap();
    let mut rng = Rng(7);
    for _ in 0..2000 {
        let after = rng.below(4_000_000_000) as i64 - 500_000_000;
        let offset = rng.below(1700) as i32 - 850;
        let next = cron.next_after(after, offset).unwrap();
        assert!(next > after);
        assert_eq!(next % 60, 0);
        assert!(next - after <= 86_400);
    }
}

#[test]
fn the_search_gives_up_after_eight_years() {
    assert_eq!(SEARCH_DAYS, 8 * 366);
    // Feb 30 never exists: this must return, and say so.
    let never = Cron::parse("* * 30 2 *").unwrap();
    assert_eq!(never.next_after(0, 0), None);
    // Every minute of every day of a month that does not have the day.
    let never = Cron::parse("59 23 31 11 *").unwrap();
    assert_eq!(never.next_after(1_700_000_000, 0), None);
}

#[test]
fn extreme_inputs_give_an_answer_or_none_and_do_not_panic() {
    let crons = ["* * * * *", "0 0 29 2 *", "0 0 30 2 *", "59 23 31 12 7"];
    let afters = [
        i64::MIN,
        i64::MIN + 1,
        i64::MIN / 2,
        -1,
        0,
        i64::MAX / 2,
        i64::MAX - 100_000,
        i64::MAX - 1,
        i64::MAX,
    ];
    let offsets = [i32::MIN, -86_400, -1, 0, 1, 840, i32::MAX];
    for text in crons {
        let cron = Cron::parse(text).unwrap();
        for after in afters {
            for offset in offsets {
                if let Some(next) = cron.next_after(after, offset) {
                    assert!(next > after);
                }
            }
        }
    }
}

#[test]
fn a_fixed_offset_shifts_the_wall_clock_without_any_daylight_saving() {
    // 2024-03-10 and 2024-11-03 are US daylight-saving changes; the offset
    // is fixed, so a daily 02:30 at UTC-5 is always 07:30 UTC.
    let cron = Cron::parse("30 2 * * *").unwrap();
    let day = 86_400;
    for start in [1_710_000_000i64, 1_730_600_000] {
        let mut t = start;
        for _ in 0..5 {
            let next = cron.next_after(t, -300).unwrap();
            assert_eq!(next % day, (7 * 60 + 30) * 60);
            assert!(next - t <= day);
            t = next;
        }
    }
}

// ------------------------------------------------- the slow calendar walk

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_len(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(y) => 29,
        _ => 28,
    }
}

fn days_from_date(y: i64, m: u32, d: u32) -> i64 {
    let mut days = 0;
    for year in 1970..y {
        days += if is_leap(year) { 366 } else { 365 };
    }
    for month in 1..m {
        days += i64::from(month_len(y, month));
    }
    days + i64::from(d) - 1
}

fn date_from_days(mut days: i64) -> (i64, u32, u32) {
    let mut y = 1970;
    loop {
        let len = if is_leap(y) { 366 } else { 365 };
        if days < len {
            break;
        }
        days -= len;
        y += 1;
    }
    let mut m = 1;
    while days >= i64::from(month_len(y, m)) {
        days -= i64::from(month_len(y, m));
        m += 1;
    }
    (y, m, days as u32 + 1)
}

struct Spec {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    days: Option<Vec<u32>>,     // None = `*`
    months: Option<Vec<u32>>,   // None = `*`
    weekdays: Option<Vec<u32>>, // None = `*`; 7 means Sunday
}

impl Spec {
    fn text(&self) -> String {
        let list = |v: &[u32]| {
            v.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let opt = |v: &Option<Vec<u32>>| v.as_deref().map_or("*".to_string(), list);
        format!(
            "{} {} {} {} {}",
            list(&self.minutes),
            list(&self.hours),
            opt(&self.days),
            opt(&self.months),
            opt(&self.weekdays)
        )
    }

    fn day_ok(&self, y: i64, m: u32, d: u32, days_since_epoch: i64) -> bool {
        let _ = y;
        if let Some(months) = &self.months {
            if !months.contains(&m) {
                return false;
            }
        }
        let weekday = ((days_since_epoch + 4) % 7) as u32; // 0 = Sunday
        let by_day = self.days.as_ref().is_none_or(|v| v.contains(&d));
        let by_weekday = self
            .weekdays
            .as_ref()
            .is_none_or(|v| v.iter().any(|&w| w % 7 == weekday));
        if self.days.is_none() || self.weekdays.is_none() {
            by_day && by_weekday
        } else {
            by_day || by_weekday
        }
    }

    /// The first firing strictly after `after`, looking at most `window`
    /// days ahead.
    fn slow_next(&self, after: i64, offset: i32, window: i64) -> Option<i64> {
        let local = after + i64::from(offset) * 60;
        let first_minute = local.div_euclid(60) + 1;
        let first_day = first_minute.div_euclid(1440);
        let first_minute_of_day = first_minute.rem_euclid(1440);
        for day in first_day..first_day + window {
            let (y, m, d) = date_from_days(day);
            if !self.day_ok(y, m, d, day) {
                continue;
            }
            let from = if day == first_day {
                first_minute_of_day
            } else {
                0
            };
            for h in &self.hours {
                for mi in &self.minutes {
                    let minute_of_day = i64::from(h * 60 + mi);
                    if minute_of_day >= from {
                        // hours and minutes are sorted, so the first hit of
                        // this loop order is the earliest.
                        return Some((day * 1440 + minute_of_day) * 60 - i64::from(offset) * 60);
                    }
                }
            }
        }
        None
    }
}

fn pick(rng: &mut Rng, min: u32, max: u32, most: u64) -> Vec<u32> {
    let how_many = 1 + rng.below(most);
    let mut v: Vec<u32> = (0..how_many)
        .map(|_| min + rng.below(u64::from(max - min + 1)) as u32)
        .collect();
    v.sort();
    v.dedup();
    v
}

#[test]
fn matches_a_slow_calendar_walk_on_random_lists() {
    assert_eq!(days_from_date(1970, 1, 1), 0);
    assert_eq!(days_from_date(2024, 1, 1), 19_723);
    assert_eq!(date_from_days(19_723 + 59), (2024, 2, 29));
    let window = 800;
    let mut rng = Rng(0xC0FF_EE12_3456_789A);
    let offsets = [0, 60, -60, 480, -300, 345, 840, -720, 30, -210];
    let mut found = 0;
    for _ in 0..600 {
        let spec = Spec {
            minutes: pick(&mut rng, 0, 59, 3),
            hours: pick(&mut rng, 0, 23, 3),
            days: (rng.below(2) == 0).then(|| pick(&mut rng, 1, 31, 4)),
            months: (rng.below(2) == 0).then(|| pick(&mut rng, 1, 12, 4)),
            weekdays: (rng.below(2) == 0).then(|| pick(&mut rng, 0, 7, 3)),
        };
        let text = spec.text();
        let cron = Cron::parse(&text).unwrap();
        // 2000-01-01 to 2100-01-01
        let after = 946_684_800 + rng.below(3_155_760_000) as i64;
        let offset = offsets[rng.below(offsets.len() as u64) as usize];
        let fast = cron.next_after(after, offset);
        match spec.slow_next(after, offset, window) {
            Some(slow) => {
                found += 1;
                assert_eq!(fast, Some(slow), "`{text}` offset {offset} after {after}");
            }
            None => {
                let limit = after + (window + 2) * 86_400;
                assert!(
                    fast.is_none_or(|t| t > limit),
                    "`{text}` offset {offset} after {after}: found {fast:?}"
                );
            }
        }
    }
    assert!(found > 450, "only {found} of 600 searches found a time");
}
