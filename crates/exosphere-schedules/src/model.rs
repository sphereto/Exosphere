// SPDX-License-Identifier: AGPL-3.0-only
//! The model of a schedule and its tasks, and the checks on what a user
//! typed.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Cron, CronError};

/// Longest schedule name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Most tasks in one schedule.
pub const MAX_TASKS: usize = 10;
/// Longest command, in characters.
pub const MAX_COMMAND_CHARS: usize = 500;
/// Longest single Wait, in seconds.
pub const MAX_WAIT_SECONDS: u32 = 3600;
/// Most waiting in one schedule, all Waits added up, in seconds (30 minutes).
pub const MAX_TOTAL_WAIT_SECONDS: u64 = 30 * 60;

/// One task of a schedule.
///
/// JSON, so the panel can store it: a tag called `type` in snake case, and
/// the other fields next to it:
///
/// ```json
/// {"type":"command","text":"say hello"}
/// {"type":"wait","seconds":300}
/// {"type":"power","action":"restart"}
/// {"type":"backup"}
/// ```
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ActionJson", into = "ActionJson")]
pub enum Action {
    /// Send this text to the server's console.
    Command(String),
    /// Wait this many seconds before the next task.
    Wait { seconds: u32 },
    /// Start, stop, restart or kill the server.
    Power(PowerAction),
    /// Make a backup (the executor decides how).
    Backup,
}

/// What a power task does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Start,
    Stop,
    Restart,
    Kill,
}

// A command can carry a password, so `{:?}` never shows it.
impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Command(_) => f.write_str("Command(<hidden>)"),
            Action::Wait { seconds } => f.debug_struct("Wait").field("seconds", seconds).finish(),
            Action::Power(action) => f.debug_tuple("Power").field(action).finish(),
            Action::Backup => f.write_str("Backup"),
        }
    }
}

/// The JSON shape of [`Action`]. serde cannot put a tag on a tuple variant
/// that holds a string, so the public enum keeps the names the callers use
/// and converts to and from this one.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ActionJson {
    Command { text: String },
    Wait { seconds: u32 },
    Power { action: PowerAction },
    Backup,
}

impl From<ActionJson> for Action {
    fn from(json: ActionJson) -> Action {
        match json {
            ActionJson::Command { text } => Action::Command(text),
            ActionJson::Wait { seconds } => Action::Wait { seconds },
            ActionJson::Power { action } => Action::Power(action),
            ActionJson::Backup => Action::Backup,
        }
    }
}

impl From<Action> for ActionJson {
    fn from(action: Action) -> ActionJson {
        match action {
            Action::Command(text) => ActionJson::Command { text },
            Action::Wait { seconds } => ActionJson::Wait { seconds },
            Action::Power(action) => ActionJson::Power { action },
            Action::Backup => ActionJson::Backup,
        }
    }
}

/// A schedule: when (cron), what (tasks) and on which server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub id: String,
    pub server_id: String,
    pub name: String,
    /// Five fields, for example `0 4 * * *`.
    pub cron: String,
    /// `false` is "Paused" on the screen.
    pub enabled: bool,
    /// Skip a start while the server is not running.
    pub only_when_online: bool,
    pub tasks: Vec<Action>,
}

/// Why a schedule was refused. The messages are fixed text; none of them
/// repeats the name, the cron text or a command. `index` is the position of
/// the task in the list, counting from 0.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScheduleError {
    #[error("the name is empty")]
    NameEmpty,
    #[error("the name is longer than 64 characters")]
    NameTooLong,
    #[error("the name has a control character")]
    NameControl,
    #[error("invalid cron expression: {0}")]
    Cron(#[from] CronError),
    #[error("a schedule needs at least one task")]
    NoTasks,
    #[error("a schedule has at most 10 tasks")]
    TooManyTasks,
    #[error("task {} is a command that is empty", .index + 1)]
    CommandEmpty { index: usize },
    #[error("task {} is a command longer than 500 characters", .index + 1)]
    CommandTooLong { index: usize },
    #[error("task {} is a command with a new line or control character", .index + 1)]
    CommandControl { index: usize },
    #[error("task {} waits 0 seconds", .index + 1)]
    WaitZero { index: usize },
    #[error("task {} waits more than 3600 seconds", .index + 1)]
    WaitTooLong { index: usize },
    #[error("the waits add up to more than 30 minutes")]
    TotalWaitTooLong,
}

impl Schedule {
    /// Checks everything a user can type. The first problem found is
    /// returned, in this order: name, cron, number of tasks, each task in
    /// order, total waiting. `id` and `server_id` are not checked.
    pub fn validate(&self) -> Result<(), ScheduleError> {
        check_name(&self.name)?;
        Cron::parse(&self.cron)?;
        if self.tasks.is_empty() {
            return Err(ScheduleError::NoTasks);
        }
        if self.tasks.len() > MAX_TASKS {
            return Err(ScheduleError::TooManyTasks);
        }
        let mut total_wait = 0u64;
        for (index, task) in self.tasks.iter().enumerate() {
            match task {
                Action::Command(text) => check_command(index, text)?,
                Action::Wait { seconds } => {
                    if *seconds == 0 {
                        return Err(ScheduleError::WaitZero { index });
                    }
                    if *seconds > MAX_WAIT_SECONDS {
                        return Err(ScheduleError::WaitTooLong { index });
                    }
                    total_wait += u64::from(*seconds);
                }
                Action::Power(_) | Action::Backup => {}
            }
        }
        if total_wait > MAX_TOTAL_WAIT_SECONDS {
            return Err(ScheduleError::TotalWaitTooLong);
        }
        Ok(())
    }
}

/// Control characters (C0, DEL, C1) and the Unicode line and paragraph
/// separators, which also end a line.
fn is_unsafe(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}'
}

fn check_name(name: &str) -> Result<(), ScheduleError> {
    if name.is_empty() {
        return Err(ScheduleError::NameEmpty);
    }
    if name.chars().nth(MAX_NAME_CHARS).is_some() {
        return Err(ScheduleError::NameTooLong);
    }
    if name.chars().any(is_unsafe) {
        return Err(ScheduleError::NameControl);
    }
    // Only spaces (or other blanks) is as good as empty on the screen.
    if name.trim().is_empty() {
        return Err(ScheduleError::NameEmpty);
    }
    Ok(())
}

fn check_command(index: usize, text: &str) -> Result<(), ScheduleError> {
    if text.is_empty() {
        return Err(ScheduleError::CommandEmpty { index });
    }
    if text.chars().nth(MAX_COMMAND_CHARS).is_some() {
        return Err(ScheduleError::CommandTooLong { index });
    }
    if text.chars().any(is_unsafe) {
        return Err(ScheduleError::CommandControl { index });
    }
    // Only spaces (or other blanks) sends nothing useful.
    if text.trim().is_empty() {
        return Err(ScheduleError::CommandEmpty { index });
    }
    Ok(())
}
