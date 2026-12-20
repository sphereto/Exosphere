// SPDX-License-Identifier: AGPL-3.0-only
//! A server run by the agent service instead of by the panel.

use std::path::Path;
use std::sync::Arc;

use exosphere_agent::{AgentLink, AgentReply};
use exosphere_core::agent::{AgentCommand, ProgramRef, ServerId};
use exosphere_core::launch::{LaunchSpec, StopMethod};
use exosphere_core::limits::ServerLimits;
use exosphere_supervisor::Remote;

/// A file in the server folder is named as such. Anything else is a runtime
/// the agent was installed with, such as `java`.
fn program_ref(program: &Path, dir: &Path) -> ProgramRef {
    match program.strip_prefix(dir) {
        Ok(inside) => ProgramRef::ServerFile {
            path: inside.to_string_lossy().replace('\\', "/"),
        },
        Err(_) => ProgramRef::Runtime {
            name: program
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase(),
        },
    }
}

pub(crate) struct AgentServer {
    agent: Arc<dyn AgentLink>,
    id: ServerId,
    start: AgentCommand,
}

impl AgentServer {
    pub(crate) fn new(
        agent: Arc<dyn AgentLink>,
        id: &str,
        spec: &LaunchSpec,
        limits: &ServerLimits,
    ) -> Result<Self, String> {
        let id = ServerId::new(id).map_err(|e| e.to_string())?;
        let start = AgentCommand::StartProcess {
            server_id: id.clone(),
            program: program_ref(&spec.program, &spec.cwd),
            args: spec.args.clone(),
            env: spec.env.clone(),
            limits: *limits,
            // So the agent can stop this server cleanly if it stops itself.
            stop_line: match &spec.stop {
                StopMethod::StdinCommand(line) => Some(line.clone()),
                StopMethod::Terminate => None,
            },
        };
        Ok(Self { agent, id, start })
    }

    fn send(&self, command: &AgentCommand) -> Result<AgentReply, String> {
        self.agent.send(command).map_err(|e| e.to_string())
    }
}

impl Remote for AgentServer {
    fn start(&self) -> Result<u64, String> {
        // Past the end: answers with where the output is now.
        let (_, end, running, _) = self.read(u64::MAX)?;
        if !running {
            self.send(&self.start)?;
        }
        Ok(end)
    }

    fn input(&self, line: &str) -> Result<(), String> {
        let server_id = self.id.clone();
        self.send(&AgentCommand::SendInput {
            server_id,
            line: line.to_string(),
        })
        .map(drop)
    }

    fn kill(&self) -> Result<(), String> {
        let server_id = self.id.clone();
        self.send(&AgentCommand::StopProcess {
            server_id,
            kill: true,
        })
        .map(drop)
    }

    fn read(&self, since: u64) -> Result<(String, u64, bool, Option<u32>), String> {
        let server_id = self.id.clone();
        match self.send(&AgentCommand::ReadConsole { server_id, since })? {
            AgentReply::Console {
                text,
                next,
                running,
                exit,
            } => Ok((text, next, running, exit)),
            _ => Err("the agent sent no console".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_files_and_runtimes_are_told_apart() {
        let dir = Path::new("/data/smp");
        assert_eq!(
            program_ref(Path::new("/data/smp/bin/server.exe"), dir),
            ProgramRef::ServerFile {
                path: "bin/server.exe".into()
            }
        );
        assert_eq!(
            program_ref(Path::new("/opt/jdk/bin/Java.exe"), dir),
            ProgramRef::Runtime {
                name: "java".into()
            }
        );
    }
}
