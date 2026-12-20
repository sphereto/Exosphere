// SPDX-License-Identifier: AGPL-3.0-only
//! What the agent does with the servers it runs when it is stopping itself.
#![cfg(unix)]
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use exosphere_agent::*;
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;

struct Shell(Mutex<Child>);
impl Process for Shell {
    fn kill(&self) {
        let mut child = self.0.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }
    fn exit_code(&self) -> Option<u32> {
        let status = self.0.lock().unwrap().try_wait().ok()??;
        Some(status.code().unwrap_or(1) as u32)
    }
}

/// `polite` exits when it reads a line `stop`; every other server reads its
/// console and ignores it.
struct Servers;
impl Spawner for Servers {
    fn spawn(
        &self,
        server: &ServerId,
        _: &std::path::Path,
        _: &ProgramRef,
        _: &[String],
        _: &[(String, String)],
        _: &ServerLimits,
    ) -> Result<Spawned, String> {
        let script = if server.as_str() == "polite" {
            r#"while read line; do [ "$line" = stop ] && exit 0; done"#
        } else {
            "while true; do sleep 0.1; done"
        };
        let mut child = Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(Spawned {
            input: Box::new(child.stdin.take().unwrap()),
            output: Box::new(std::io::empty()),
            process: Arc::new(Shell(Mutex::new(child))),
        })
    }
}

fn agent(dir: &std::path::Path) -> LocalAgent {
    LocalAgent::with_firewall(
        AgentPolicy::new(PortPolicy::default()),
        dir.into(),
        Arc::new(MemoryFirewall::default()),
    )
    .with_spawner(Arc::new(Servers))
}

fn start(server: &str, stop_line: Option<&str>) -> AgentCommand {
    AgentCommand::StartProcess {
        server_id: ServerId::new(server).unwrap(),
        program: ProgramRef::Runtime {
            name: "java".into(),
        },
        args: vec![],
        env: vec![],
        limits: ServerLimits {
            memory_mib: 512,
            cpu_cores: 1,
            disk_gib: 1,
        },
        stop_line: stop_line.map(String::from),
    }
}

fn running(agent: &LocalAgent, server: &str) -> bool {
    matches!(
        agent.send(&AgentCommand::ReadConsole {
            server_id: ServerId::new(server).unwrap(),
            since: 0,
        }),
        Ok(AgentReply::Console { running: true, .. })
    )
}

#[test]
fn a_server_is_asked_to_stop_and_left_to_finish() {
    let dir = tempfile::tempdir().unwrap();
    let agent = agent(dir.path());
    agent.send(&start("polite", Some("stop"))).unwrap();
    assert!(running(&agent, "polite"));
    let began = Instant::now();
    let done = agent.stop_all(Duration::from_secs(10));
    assert_eq!(
        done,
        StopAll {
            stopped: 1,
            ended: 0
        }
    );
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "it did not wait for nothing"
    );
    assert!(!running(&agent, "polite"));
}

#[test]
fn a_server_that_ignores_the_line_is_ended_when_the_time_is_up() {
    let dir = tempfile::tempdir().unwrap();
    let agent = agent(dir.path());
    agent.send(&start("stubborn", Some("stop"))).unwrap();
    let began = Instant::now();
    let done = agent.stop_all(Duration::from_millis(400));
    assert_eq!(
        done,
        StopAll {
            stopped: 0,
            ended: 1
        }
    );
    assert!(began.elapsed() >= Duration::from_millis(400));
    assert!(!running(&agent, "stubborn"));
}

#[test]
fn a_server_with_no_stop_line_is_ended_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let agent = agent(dir.path());
    agent.send(&start("plain", None)).unwrap();
    let began = Instant::now();
    let done = agent.stop_all(Duration::from_secs(30));
    assert_eq!(
        done,
        StopAll {
            stopped: 0,
            ended: 1
        }
    );
    assert!(began.elapsed() < Duration::from_secs(5));
    assert!(!running(&agent, "plain"));
}

#[test]
fn servers_are_stopped_together_and_nothing_starts_afterwards() {
    let dir = tempfile::tempdir().unwrap();
    let agent = agent(dir.path());
    agent.send(&start("polite", Some("stop"))).unwrap();
    agent.send(&start("stubborn", Some("stop"))).unwrap();
    agent.send(&start("plain", None)).unwrap();
    let done = agent.stop_all(Duration::from_millis(500));
    assert_eq!(
        done,
        StopAll {
            stopped: 1,
            ended: 2
        }
    );
    match agent.send(&start("polite", Some("stop"))) {
        Err(AgentError::Failed(why)) => assert!(why.contains("stopping"), "{why}"),
        other => panic!("{other:?}"),
    }
    // Asking again, with nothing left, is harmless.
    assert_eq!(agent.stop_all(Duration::from_secs(1)), StopAll::default());
}

#[test]
fn an_agent_that_runs_nothing_has_nothing_to_stop() {
    let dir = tempfile::tempdir().unwrap();
    let agent = LocalAgent::with_firewall(
        AgentPolicy::new(PortPolicy::default()),
        dir.path().into(),
        Arc::new(MemoryFirewall::default()),
    );
    assert_eq!(agent.stop_all(Duration::from_secs(1)), StopAll::default());
}
