// SPDX-License-Identifier: AGPL-3.0-only
//! Schedules for Exosphere Panel: everything except storage, the clock and
//! the actual server control.
//!
//! * [`Cron`] parses a five-field cron expression and finds the next time it
//!   fires ([`Cron::next_after`]).
//! * [`Schedule`], [`Action`] and [`PowerAction`] are the model, with
//!   [`Schedule::validate`] for everything a user can type.
//! * [`Scheduler`] decides what to do and when. It never reads a clock: the
//!   caller passes `now` (unix seconds) to [`Scheduler::set_schedules`] and
//!   [`Scheduler::poll`], and does the real work through the [`Executor`]
//!   trait. There is no `SystemTime`, no thread, no randomness and no global
//!   state, so the same calls always give the same events.
//!
//! The permission checks (`schedules.read`, `schedules.manage`) belong to the
//! routes, not to this crate. Command text can hold secrets, so nothing here
//! logs it, no error repeats it, and the `Debug` output of [`Action`] hides it.
//!
//! The cron dialect, the firing rules and the limits are written down in
//! `docs/SCHEDULES.md`.

mod cron;
mod model;
mod next;
mod scheduler;

pub use cron::{Cron, CronError, MAX_CRON_CHARS};
pub use model::{
    Action, PowerAction, Schedule, ScheduleError, MAX_COMMAND_CHARS, MAX_NAME_CHARS, MAX_TASKS,
    MAX_TOTAL_WAIT_SECONDS, MAX_WAIT_SECONDS,
};
pub use next::SEARCH_DAYS;
pub use scheduler::{Event, Executor, Scheduler, SkipReason, LATE_GRACE_SECONDS};
