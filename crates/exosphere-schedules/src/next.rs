// SPDX-License-Identifier: AGPL-3.0-only
//! Finding the next time a [`Cron`] fires.

use crate::Cron;

/// How many days after the first candidate day the search goes on before it
/// gives up: 8 years of 366 days. The longest gap between two real firing
/// dates of an ordinary expression is Feb 29 2096 to Feb 29 2104 (2921 days,
/// because 2100 is not a leap year), which fits.
pub const SEARCH_DAYS: i64 = 8 * 366;

impl Cron {
    /// The first firing strictly after `after` (unix seconds, UTC), in a wall
    /// clock that is `utc_offset_minutes` ahead of UTC. The result is a whole
    /// minute (its seconds are zero) and is in unix seconds, UTC.
    /// `None` if the expression does not fire within [`SEARCH_DAYS`] days
    /// (for example Feb 30, or Feb 29 combined with a day of week that is
    /// more than 8 years away).
    ///
    /// **The offset is a fixed number of minutes. There is no daylight-saving
    /// handling and no time-zone database**: a wall clock that changes its
    /// offset twice a year needs the caller to pass a different offset, and
    /// nothing here notices. Every wall-clock minute exists exactly once.
    ///
    /// Day of month and day of week combine as in Vixie cron: when the text
    /// of both fields begins with something other than `*`, a day matches if
    /// *either* matches; if either field begins with `*` (including `*/2`),
    /// a day must match *both* (and the star field matches every day, or
    /// every second day for `*/2`).
    ///
    /// Never panics and never loops for long: every `after` and offset gives
    /// an answer or `None`; times that do not fit in an `i64` give `None`.
    pub fn next_after(&self, after: i64, utc_offset_minutes: i32) -> Option<i64> {
        let offset_seconds = i64::from(utc_offset_minutes) * 60;
        let local = after.checked_add(offset_seconds)?;
        // The first whole minute strictly after `after`, counted in minutes
        // since 1970-01-01 00:00 of the wall clock.
        let first_minute = local.div_euclid(60).checked_add(1)?;
        let first_day = first_minute.div_euclid(1440);
        let minute_of_day = first_minute.rem_euclid(1440) as u32;
        let (mut hour, mut minute) = (minute_of_day / 60, minute_of_day % 60);
        let last_day = first_day.checked_add(SEARCH_DAYS)?;

        let mut day = first_day;
        while day <= last_day {
            let (month, day_of_month) = month_and_day(day);
            if self.months & (1 << month) != 0 && self.day_matches(day_of_month, weekday(day)) {
                if let Some((h, m)) = self.first_time_from(hour, minute) {
                    let minutes = day.checked_mul(1440)?.checked_add(i64::from(h * 60 + m))?;
                    return minutes.checked_mul(60)?.checked_sub(offset_seconds);
                }
            }
            day += 1;
            hour = 0;
            minute = 0;
        }
        None
    }

    fn day_matches(&self, day_of_month: u32, weekday: u32) -> bool {
        let by_day = self.days & (1 << day_of_month) != 0;
        let by_weekday = self.weekdays & (1 << weekday) != 0;
        if self.days_star || self.weekdays_star {
            by_day && by_weekday
        } else {
            by_day || by_weekday
        }
    }

    /// The first (hour, minute) of a day that is at or after the given one.
    fn first_time_from(&self, hour: u32, minute: u32) -> Option<(u32, u32)> {
        if self.hours & (1 << hour) != 0 {
            let rest = self.minutes & (u64::MAX << minute);
            if rest != 0 {
                return Some((hour, rest.trailing_zeros()));
            }
        }
        let later = self.hours & !((1u32 << (hour + 1)) - 1);
        if later == 0 {
            None
        } else {
            Some((later.trailing_zeros(), self.minutes.trailing_zeros()))
        }
    }
}

/// Day of week of a day number (days since 1970-01-01): 0 = Sunday. The
/// epoch day was a Thursday.
fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

/// Month (1-12) and day of month of a day number (days since 1970-01-01), in
/// the proleptic Gregorian calendar. After Howard Hinnant's `civil_from_days`.
fn month_and_day(days: i64) -> (u32, u32) {
    let z = days + 719_468;
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153; // 0 = March
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    (month as u32, day as u32)
}
