// SPDX-License-Identifier: AGPL-3.0-only
//! Parsing a five-field cron expression.

use thiserror::Error;

/// Longest cron text accepted, in characters.
pub const MAX_CRON_CHARS: usize = 200;

/// A parsed cron expression: minute, hour, day of month, month, day of week.
///
/// Each field is stored as a set of bits. Day of week 7 is folded into 0
/// (Sunday). `days_star` and `weekdays_star` remember whether the day-of-month
/// and day-of-week text began with `*`, which decides how the two combine
/// (see [`Cron::next_after`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    pub(crate) minutes: u64,
    pub(crate) hours: u32,
    pub(crate) days: u32,
    pub(crate) months: u16,
    pub(crate) weekdays: u8,
    pub(crate) days_star: bool,
    pub(crate) weekdays_star: bool,
}

/// Why a cron expression was refused. The messages are fixed text (they name
/// the field, never the input) and are safe to show to a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CronError {
    #[error("the cron expression is longer than 200 characters")]
    TooLong,
    #[error("cron macros such as @hourly are not supported; write the five fields")]
    Macro,
    #[error("a cron expression has five fields (minute, hour, day of month, month, day of week), found {found}")]
    FieldCount { found: usize },
    #[error("the {field} field has an empty part")]
    Empty { field: &'static str },
    #[error("the {field} field is not valid")]
    Syntax { field: &'static str },
    #[error("a number in the {field} field must be from {min} to {max}")]
    OutOfRange {
        field: &'static str,
        min: u32,
        max: u32,
    },
    #[error("a range in the {field} field ends before it starts")]
    ReversedRange { field: &'static str },
    #[error("a step in the {field} field must be at least 1")]
    ZeroStep { field: &'static str },
    #[error("a step in the {field} field must be at most {max}")]
    StepTooLarge { field: &'static str, max: u32 },
    #[error("the {field} field has a name that is not known")]
    UnknownName { field: &'static str },
}

struct Spec {
    field: &'static str,
    min: u32,
    max: u32,
    /// Three-letter names, lowercase; the first one has the value `name_base`.
    names: &'static [&'static str],
    name_base: u32,
}

const MINUTE: Spec = Spec {
    field: "minute",
    min: 0,
    max: 59,
    names: &[],
    name_base: 0,
};
const HOUR: Spec = Spec {
    field: "hour",
    min: 0,
    max: 23,
    names: &[],
    name_base: 0,
};
const DAY_OF_MONTH: Spec = Spec {
    field: "day-of-month",
    min: 1,
    max: 31,
    names: &[],
    name_base: 0,
};
const MONTH: Spec = Spec {
    field: "month",
    min: 1,
    max: 12,
    names: &[
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ],
    name_base: 1,
};
const DAY_OF_WEEK: Spec = Spec {
    field: "day-of-week",
    min: 0,
    max: 7,
    names: &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
    name_base: 0,
};

impl Cron {
    /// Parses the text. Fields are separated by spaces or tabs (any number,
    /// also before and after). Never panics, whatever the input.
    pub fn parse(text: &str) -> Result<Cron, CronError> {
        if text.chars().nth(MAX_CRON_CHARS).is_some() {
            return Err(CronError::TooLong);
        }
        if text.trim_matches([' ', '\t']).starts_with('@') {
            return Err(CronError::Macro);
        }
        let fields: Vec<&str> = text
            .split([' ', '\t'])
            .filter(|part| !part.is_empty())
            .collect();
        let [minute, hour, day, month, weekday] = fields[..] else {
            return Err(CronError::FieldCount {
                found: fields.len(),
            });
        };
        let minutes = parse_field(minute, &MINUTE)?;
        let hours = parse_field(hour, &HOUR)?;
        let days = parse_field(day, &DAY_OF_MONTH)?;
        let months = parse_field(month, &MONTH)?;
        let mut weekdays = parse_field(weekday, &DAY_OF_WEEK)?;
        if weekdays & (1 << 7) != 0 {
            weekdays = (weekdays & !(1 << 7)) | 1;
        }
        Ok(Cron {
            minutes,
            hours: hours as u32,
            days: days as u32,
            months: months as u16,
            weekdays: weekdays as u8,
            days_star: day.starts_with('*'),
            weekdays_star: weekday.starts_with('*'),
        })
    }
}

/// Parses one field into a set of bits (bit `n` set = value `n` allowed).
fn parse_field(text: &str, spec: &Spec) -> Result<u64, CronError> {
    let field = spec.field;
    let mut bits = 0u64;
    for item in text.split(',') {
        if item.is_empty() {
            return Err(CronError::Empty { field });
        }
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => (range, Some(parse_step(step, spec)?)),
            None => (item, None),
        };
        if range.is_empty() {
            return Err(CronError::Empty { field });
        }
        let (low, high) = if range == "*" {
            (spec.min, spec.max)
        } else if let Some((from, to)) = range.split_once('-') {
            let from = parse_value(from, spec)?;
            let to = parse_value(to, spec)?;
            if from > to {
                return Err(CronError::ReversedRange { field });
            }
            (from, to)
        } else {
            let value = parse_value(range, spec)?;
            // `a/n` runs from a to the top of the field; a lone `a` is just a.
            (value, if step.is_some() { spec.max } else { value })
        };
        let step = step.unwrap_or(1);
        let mut value = low;
        while value <= high {
            bits |= 1u64 << value;
            value += step;
        }
    }
    Ok(bits)
}

fn parse_step(text: &str, spec: &Spec) -> Result<u32, CronError> {
    let field = spec.field;
    if text.is_empty() {
        return Err(CronError::Empty { field });
    }
    let Some(step) = parse_number(text) else {
        return Err(CronError::Syntax { field });
    };
    if step == 0 {
        return Err(CronError::ZeroStep { field });
    }
    if step > spec.max {
        return Err(CronError::StepTooLarge {
            field,
            max: spec.max,
        });
    }
    Ok(step)
}

/// A value in a field: a number, or a three-letter name where the field has
/// names.
fn parse_value(text: &str, spec: &Spec) -> Result<u32, CronError> {
    let field = spec.field;
    if text.is_empty() {
        return Err(CronError::Empty { field });
    }
    if let Some(number) = parse_number(text) {
        if number < spec.min || number > spec.max {
            return Err(CronError::OutOfRange {
                field,
                min: spec.min,
                max: spec.max,
            });
        }
        return Ok(number);
    }
    if text.bytes().all(|b| b.is_ascii_alphabetic()) {
        let found = spec
            .names
            .iter()
            .position(|name| name.eq_ignore_ascii_case(text));
        return match found {
            Some(index) => Ok(spec.name_base + index as u32),
            None => Err(CronError::UnknownName { field }),
        };
    }
    Err(CronError::Syntax { field })
}

/// ASCII digits only (no sign, no spaces). Huge numbers are capped, so they
/// land out of range instead of overflowing.
fn parse_number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut number = 0u32;
    for b in text.bytes() {
        number = (number * 10 + u32::from(b - b'0')).min(100_000);
    }
    Some(number)
}
