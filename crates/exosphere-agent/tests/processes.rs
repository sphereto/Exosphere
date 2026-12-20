// SPDX-License-Identifier: AGPL-3.0-only
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use exosphere_agent::*;
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;

#[derive(Default)]
struct Flag(AtomicBool);
impl Process for Flag {
    fn kill(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    fn exit_code(&self) -> Option<u32> {
        self.0.load(Ordering::SeqCst).then_some(1)
    }
}

/// A stand-in program that prints whatever is typed into it.
struct Echo;
impl Spawner for Echo {
    fn spawn(
        &self,
        _: &ServerId,
        _: &std::path::Path,
        _: &ProgramRef,
        _: &[String],
        _: &[(String, String)],
        _: &ServerLimits,
    ) -> Result<Spawned, String> {
        let (output, input) = std::io::pipe().map_err(|e| e.to_string())?;
        Ok(Spawned {
            input: Box::new(input),
            output: Box::new(output),
            process: Arc::new(Flag::default()),
        })
    }
}

#[test]
fn start_type_read_and_stop_over_the_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let policy = AgentPolicy::new(PortPolicy::default());
    let firewall = Arc::new(MemoryFirewall::default());
    let agent =
        LocalAgent::with_firewall(policy, dir.path().into(), firewall).with_spawner(Arc::new(Echo));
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

    let id = || ServerId::new("smp").unwrap();
    let start = AgentCommand::StartProcess {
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
    };
    let type_in = |line: &str| {
        panel.send(&AgentCommand::SendInput {
            server_id: id(),
            line: line.into(),
        })
    };
    let read = |since| match panel.send(&AgentCommand::ReadConsole {
        server_id: id(),
        since,
    }) {
        Ok(AgentReply::Console {
            text,
            next,
            running,
            ..
        }) => (text, next, running),
        other => panic!("{other:?}"),
    };

    assert!(type_in("early").is_err());
    panel.send(&start).unwrap();
    assert!(panel.send(&start).is_err(), "started twice");
    assert!(type_in("two\nlines").is_err());
    // Control characters are the longest to escape: the reply must still fit.
    for _ in 0..3 {
        type_in(&"\u{1}".repeat(4000)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    let (first, next, running) = read(0);
    assert!(running && first.len() == 8192 && next == 8192);
    let (rest, end, _) = read(next);
    assert_eq!((rest.len(), end), (3811, 12003));

    panel
        .send(&AgentCommand::StopProcess {
            server_id: id(),
            kill: true,
        })
        .unwrap();
    assert!(!read(end).2);
    panel.send(&start).unwrap();
    type_in("again").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(read(end).0, "again\n", "positions carry over a restart");
}
