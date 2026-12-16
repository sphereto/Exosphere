// SPDX-License-Identifier: AGPL-3.0-only
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;

use exosphere_agent::{serve, AgentLink, LocalAgent, MemoryFirewall, RemoteAgent};
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ServerId};

const KEY: [u8; 32] = [7; 32];

/// An agent answering one connection; returns its address and data folder.
fn start(dir: &tempfile::TempDir) -> (std::net::SocketAddr, PathBuf, thread::JoinHandle<bool>) {
    let root = dir.path().join("data");
    let policy = AgentPolicy {
        ports: PortPolicy::default(),
        max_args: 8,
        max_arg_len: 64,
        max_env: 8,
    };
    let firewall = std::sync::Arc::new(MemoryFirewall::default());
    let agent = LocalAgent::with_firewall(policy, root.clone(), firewall);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve(stream, &KEY, &agent).is_ok()
    });
    (address, root, served)
}

fn prepare() -> AgentCommand {
    AgentCommand::PrepareFolder {
        server_id: ServerId::new("survival").unwrap(),
    }
}

#[test]
fn a_command_runs_when_both_sides_hold_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let (address, root, served) = start(&dir);
    let panel = RemoteAgent {
        connect: move || TcpStream::connect(address),
        key: KEY,
    };
    panel.send(&prepare()).unwrap();
    assert!(root.join("survival").is_dir());
    assert!(served.join().unwrap());
}

#[test]
fn an_agent_with_another_key_is_not_given_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let (address, root, served) = start(&dir);
    let panel = RemoteAgent {
        connect: move || TcpStream::connect(address),
        key: [8; 32],
    };
    assert!(panel.send(&prepare()).is_err());
    assert!(!served.join().unwrap());
    assert!(!root.exists());
}

#[test]
fn a_caller_without_the_key_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (address, root, served) = start(&dir);
    let mut stream = TcpStream::connect(address).unwrap();
    writeln!(stream, "{}", serde_json::to_string(&[1u8; 32]).unwrap()).unwrap();
    let mut hello = String::new();
    BufReader::new(&stream).read_line(&mut hello).unwrap();
    let body = serde_json::to_string(&prepare()).unwrap();
    let forged = serde_json::json!({ "body": body, "mac": vec![0u8; 32] });
    writeln!(stream, "{forged}").unwrap();
    assert!(!served.join().unwrap());
    assert!(!root.exists());
}
