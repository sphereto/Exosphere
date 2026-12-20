// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use exosphere_agent::*;
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;

/// A real shell with two sleeping programs below it.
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
    fn pid(&self) -> Option<u32> {
        Some(self.0.lock().unwrap().id())
    }
}

struct Sleepers;
impl Spawner for Sleepers {
    fn spawn(
        &self,
        _: &ServerId,
        _: &std::path::Path,
        _: &ProgramRef,
        _: &[String],
        _: &[(String, String)],
        _: &ServerLimits,
    ) -> Result<Spawned, String> {
        let child = Command::new("sh")
            .args(["-c", "sleep 30 & sleep 30 & wait"])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(Spawned {
            input: Box::new(std::io::sink()),
            output: Box::new(std::io::empty()),
            process: Arc::new(Shell(Mutex::new(child))),
        })
    }
}

fn id() -> ServerId {
    ServerId::new("smp").unwrap()
}

fn start() -> AgentCommand {
    AgentCommand::StartProcess {
        server_id: id(),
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
        stop_line: None,
    }
}

fn agent(dir: &std::path::Path) -> LocalAgent {
    LocalAgent::with_firewall(
        AgentPolicy::new(PortPolicy::default()),
        dir.into(),
        Arc::new(MemoryFirewall::default()),
    )
    .with_spawner(Arc::new(Sleepers))
    .with_stats_interval(Duration::ZERO)
}

fn stats() -> AgentCommand {
    AgentCommand::ReadStats { server_id: id() }
}

fn stop() -> AgentCommand {
    AgentCommand::StopProcess {
        server_id: id(),
        kill: true,
    }
}

#[test]
fn a_running_server_is_measured_with_everything_it_started() {
    let dir = tempfile::tempdir().unwrap();
    let agent = agent(dir.path());
    // Nothing is running: no reading, and not an error.
    assert!(matches!(agent.send(&stats()), Ok(AgentReply::Done)));
    agent.send(&start()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    // The first look at a program has no CPU figure yet.
    assert!(matches!(agent.send(&stats()), Ok(AgentReply::Done)));
    std::thread::sleep(Duration::from_millis(300));
    let Ok(AgentReply::Stats { cpu, memory }) = agent.send(&stats()) else {
        panic!("no reading");
    };
    assert!(cpu >= 0.0 && memory > 0, "{cpu} {memory}");
    agent.send(&stop()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(matches!(agent.send(&stats()), Ok(AgentReply::Done)));
}

#[test]
fn an_agent_that_runs_nothing_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let agent = LocalAgent::with_firewall(
        AgentPolicy::new(PortPolicy::default()),
        dir.path().into(),
        Arc::new(MemoryFirewall::default()),
    );
    assert!(matches!(
        agent.send(&stats()),
        Err(AgentError::Unsupported(_))
    ));
}

#[test]
fn a_reading_crosses_the_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let agent = agent(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = serve(stream.unwrap(), &[7; 32], &agent);
        }
    });
    let panel = RemoteAgent {
        connect: move || TcpStream::connect(address),
        key: [7; 32],
    };
    panel.send(&start()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(matches!(panel.send(&stats()), Ok(AgentReply::Done)));
    std::thread::sleep(Duration::from_millis(300));
    match panel.send(&stats()) {
        Ok(AgentReply::Stats { memory, .. }) => assert!(memory > 0),
        other => panic!("{other:?}"),
    }
    panel.send(&stop()).unwrap();
}
