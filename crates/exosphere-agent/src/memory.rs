// SPDX-License-Identifier: AGPL-3.0-only
//! A test double that records commands instead of carrying them out.

use std::path::PathBuf;
use std::sync::Mutex;

use exosphere_core::agent::AgentCommand;

use crate::{AgentError, AgentLink, AgentReply};

/// Records every command it is sent. It does not validate: it stands in for an
/// agent that has already accepted the command.
#[derive(Default)]
pub struct MemoryAgent {
    sent: Mutex<Vec<AgentCommand>>,
    fail_next: Mutex<Option<AgentError>>,
}

impl MemoryAgent {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every command sent so far, oldest first (including ones that were made to fail).
    pub fn sent(&self) -> Vec<AgentCommand> {
        lock(&self.sent).clone()
    }

    /// Makes the next `send` return `e`. The command is still recorded.
    pub fn fail_next(&self, e: AgentError) {
        *lock(&self.fail_next) = Some(e);
    }
}

impl AgentLink for MemoryAgent {
    fn send(&self, cmd: &AgentCommand) -> Result<AgentReply, AgentError> {
        lock(&self.sent).push(cmd.clone());
        if let Some(e) = lock(&self.fail_next).take() {
            return Err(e);
        }
        Ok(match cmd {
            AgentCommand::PrepareFolder { .. } => AgentReply::FolderReady {
                path: PathBuf::from("memory"),
                acl_applied: false,
            },
            _ => AgentReply::Done,
        })
    }
}

/// A poisoned lock only means a test thread panicked; the data is still fine.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use exosphere_core::agent::ServerId;

    fn prep(id: &str) -> AgentCommand {
        AgentCommand::PrepareFolder {
            server_id: ServerId::new(id).unwrap(),
        }
    }

    #[test]
    fn records_and_replies() {
        let a = MemoryAgent::new();
        assert!(a.sent().is_empty());
        assert!(matches!(
            a.send(&prep("smp")),
            Ok(AgentReply::FolderReady {
                acl_applied: false,
                ..
            })
        ));
        let stop = AgentCommand::StopProcess {
            server_id: ServerId::new("smp").unwrap(),
            kill: false,
        };
        assert!(matches!(a.send(&stop), Ok(AgentReply::Done)));
        assert_eq!(a.sent(), vec![prep("smp"), stop]);
    }

    #[test]
    fn fail_next_fails_once_and_still_records() {
        let a = MemoryAgent::default();
        a.fail_next(AgentError::Failed("boom".into()));
        assert!(matches!(a.send(&prep("a")), Err(AgentError::Failed(m)) if m == "boom"));
        assert!(a.send(&prep("a")).is_ok());
        assert_eq!(a.sent().len(), 2);
    }
}
