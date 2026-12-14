// SPDX-License-Identifier: AGPL-3.0-only
//! The deterministic runner: decides what to do and when.

use std::collections::BTreeMap;

use crate::{Action, Cron, Schedule};

/// A poll that comes this many seconds after a schedule's fire time (or less)
/// still fires it; a later one moves the schedule on without firing.
pub const LATE_GRACE_SECONDS: i64 = 60;

/// What the scheduler needs from the outside world. The panel implements it
/// on top of its power, console and backup code.
pub trait Executor {
    /// Is the server running right now? Asked only for schedules with
    /// `only_when_online`, and only when one is due.
    fn is_online(&mut self, server_id: &str) -> bool;

    /// Does one task and returns when it is done. `Err` fails the run; the
    /// string is for the panel's log only and is passed on unchanged in
    /// [`Event::TaskFailed`]. Never called with [`Action::Wait`]: the
    /// scheduler does the waiting itself.
    fn execute(&mut self, server_id: &str, action: &Action) -> Result<(), String>;
}

/// Something that happened during a poll. Index is the position of the task
/// in the schedule's list, counting from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Started {
        schedule_id: String,
    },
    Skipped {
        schedule_id: String,
        reason: SkipReason,
    },
    TaskDone {
        schedule_id: String,
        index: usize,
    },
    TaskFailed {
        schedule_id: String,
        index: usize,
        error: String,
    },
    Finished {
        schedule_id: String,
        ok: bool,
    },
}

/// Why a due schedule did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The previous run of the same schedule has not finished.
    StillRunning,
    /// `only_when_online` is set and the server is not running.
    ServerOffline,
    /// Never emitted: a disabled schedule is silent. Kept so the names match
    /// the panel's.
    Disabled,
}

/// The schedules, when each fires next and the runs in progress.
///
/// Plain data: no clock, no threads. All time comes from the `now` that the
/// caller passes (unix seconds, UTC).
///
/// **Runs in progress live only in memory.** After a restart they are gone
/// and nothing is caught up; the caller should treat every run that it saw
/// start but not finish as interrupted.
#[derive(Debug)]
pub struct Scheduler {
    utc_offset_minutes: i32,
    /// By schedule id, so every walk is in id order.
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug)]
struct Entry {
    schedule: Schedule,
    /// `None` if the cron text does not parse.
    cron: Option<Cron>,
    /// The next fire time. `None` if disabled, unparsable or never.
    next: Option<i64>,
    last_run: Option<i64>,
    run: Option<Run>,
}

/// A run in progress. It keeps its own copy of the server and the tasks, so
/// editing the schedule does not change a run that has begun.
#[derive(Debug)]
struct Run {
    server_id: String,
    tasks: Vec<Action>,
    /// The task being done or waited for.
    index: usize,
    /// `tasks[index]` is a Wait that has begun.
    waiting: bool,
    /// Nothing happens before this time.
    resume_at: i64,
}

impl Scheduler {
    /// `utc_offset_minutes` is the fixed offset of the wall clock the cron
    /// expressions are written in (480 for UTC+8). It has no daylight-saving
    /// handling; see [`Cron::next_after`].
    pub fn new(utc_offset_minutes: i32) -> Scheduler {
        Scheduler {
            utc_offset_minutes,
            entries: BTreeMap::new(),
        }
    }

    /// Replaces the set of schedules and computes every next fire time from
    /// `now`: a minute that falls exactly on `now` is not fired by the next
    /// poll, so call [`Scheduler::poll`] with the same `now` first if that
    /// matters.
    ///
    /// * A run in progress goes on if its schedule is still in the list and
    ///   enabled. It keeps the tasks it started with.
    /// * A run whose schedule was removed or disabled is dropped without
    ///   another event (no `TaskFailed`, no `Finished`); the caller should
    ///   record it as interrupted.
    /// * Disabled schedules have no next run. A schedule whose cron text does
    ///   not parse never fires. The tasks are not validated here; call
    ///   [`Schedule::validate`] before storing.
    /// * If two schedules share an id, the first one wins.
    /// * The last start time of a schedule is kept while its id stays in the
    ///   list.
    pub fn set_schedules(&mut self, list: Vec<Schedule>, now: i64) {
        let mut old = std::mem::take(&mut self.entries);
        for schedule in list {
            if self.entries.contains_key(&schedule.id) {
                continue;
            }
            let (last_run, run) = match old.remove(&schedule.id) {
                Some(previous) => (previous.last_run, previous.run),
                None => (None, None),
            };
            let run = if schedule.enabled { run } else { None };
            let cron = Cron::parse(&schedule.cron).ok();
            let next = if schedule.enabled {
                cron.as_ref()
                    .and_then(|c| c.next_after(now, self.utc_offset_minutes))
            } else {
                None
            };
            self.entries.insert(
                schedule.id.clone(),
                Entry {
                    schedule,
                    cron,
                    next,
                    last_run,
                    run,
                },
            );
        }
    }

    /// Does what is due at `now` and returns what happened, in order of
    /// schedule id and then task order.
    ///
    /// For each schedule: if its fire time has come (at most
    /// [`LATE_GRACE_SECONDS`] ago) it starts, or is skipped; either way its
    /// next fire time moves to the first one after `now`, so one schedule
    /// fires at most once per cron minute and a late poll never fires once
    /// per missed minute. A fire time more than the grace period in the past
    /// is moved on without firing. Then the schedule's run, if any, goes one
    /// step: at most one call to [`Executor::execute`] per run per poll.
    /// A Wait never blocks: the run waits until a poll with `now` at or past
    /// its resume time.
    pub fn poll(&mut self, now: i64, exec: &mut dyn Executor) -> Vec<Event> {
        let mut events = Vec::new();
        let offset = self.utc_offset_minutes;
        for (id, entry) in self.entries.iter_mut() {
            if let Some(due) = entry.next.filter(|next| now >= *next) {
                entry.next = entry.cron.as_ref().and_then(|c| c.next_after(now, offset));
                if now.saturating_sub(due) <= LATE_GRACE_SECONDS {
                    entry.fire(id, now, exec, &mut events);
                }
            }
            if let Some(run) = entry.run.as_mut() {
                if run.step(id, now, exec, &mut events) {
                    entry.run = None;
                }
            }
        }
        events
    }

    /// When the schedule fires next (unix seconds, a whole minute). `None`
    /// for an unknown id, a disabled schedule, a cron text that does not
    /// parse or one that never fires again.
    pub fn next_run(&self, schedule_id: &str) -> Option<i64> {
        self.entries.get(schedule_id).and_then(|e| e.next)
    }

    /// Is a run of this schedule in progress (started, not finished)?
    pub fn is_running(&self, schedule_id: &str) -> bool {
        self.entries
            .get(schedule_id)
            .is_some_and(|e| e.run.is_some())
    }

    /// The `now` of the poll that last started this schedule, kept in memory
    /// only: the caller stores it. Skipped fires do not count.
    pub fn last_run(&self, schedule_id: &str) -> Option<i64> {
        self.entries.get(schedule_id).and_then(|e| e.last_run)
    }
}

impl Entry {
    fn fire(&mut self, id: &str, now: i64, exec: &mut dyn Executor, events: &mut Vec<Event>) {
        let schedule_id = id.to_string();
        if self.run.is_some() {
            events.push(Event::Skipped {
                schedule_id,
                reason: SkipReason::StillRunning,
            });
        } else if self.schedule.only_when_online && !exec.is_online(&self.schedule.server_id) {
            events.push(Event::Skipped {
                schedule_id,
                reason: SkipReason::ServerOffline,
            });
        } else {
            self.last_run = Some(now);
            self.run = Some(Run {
                server_id: self.schedule.server_id.clone(),
                tasks: self.schedule.tasks.clone(),
                index: 0,
                waiting: false,
                resume_at: now,
            });
            events.push(Event::Started { schedule_id });
        }
    }
}

impl Run {
    /// One step of the run. Returns true when the run is over.
    ///
    /// A step does at most: end a Wait that is due, call the executor once,
    /// and begin the next Wait or finish the list. The next task that needs
    /// the executor waits for the next poll.
    fn step(
        &mut self,
        id: &str,
        now: i64,
        exec: &mut dyn Executor,
        events: &mut Vec<Event>,
    ) -> bool {
        if now < self.resume_at {
            return false;
        }
        if self.waiting {
            self.waiting = false;
            events.push(Event::TaskDone {
                schedule_id: id.to_string(),
                index: self.index,
            });
            self.index += 1;
        }
        if let Some(over) = self.settle(id, now, events) {
            return over;
        }
        // `settle` left a task that needs the executor at `index`.
        let index = self.index;
        if let Some(action) = self.tasks.get(index) {
            match exec.execute(&self.server_id, action) {
                Ok(()) => {
                    events.push(Event::TaskDone {
                        schedule_id: id.to_string(),
                        index,
                    });
                    self.index += 1;
                }
                Err(error) => {
                    events.push(Event::TaskFailed {
                        schedule_id: id.to_string(),
                        index,
                        error,
                    });
                    events.push(Event::Finished {
                        schedule_id: id.to_string(),
                        ok: false,
                    });
                    return true;
                }
            }
        }
        self.settle(id, now, events).unwrap_or(false)
    }

    /// Deals with what needs no executor: the end of the list (finish the
    /// run) or a Wait (begin it). `Some(over)` if it did one of those,
    /// `None` if the next task needs the executor.
    fn settle(&mut self, id: &str, now: i64, events: &mut Vec<Event>) -> Option<bool> {
        match self.tasks.get(self.index) {
            None => {
                events.push(Event::Finished {
                    schedule_id: id.to_string(),
                    ok: true,
                });
                Some(true)
            }
            Some(Action::Wait { seconds }) => {
                self.waiting = true;
                self.resume_at = now.saturating_add(i64::from(*seconds));
                Some(false)
            }
            Some(_) => None,
        }
    }
}
