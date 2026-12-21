// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting a server's folder.
#![cfg(unix)]
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use exosphere_agent::*;
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;

struct Sleeper(Mutex<Child>);
impl Process for Sleeper {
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

struct Sleepers;
impl Spawner for Sleepers {
    fn spawn(
        &self,
        _: &ServerId,
        _: &Path,
        _: &ProgramRef,
        _: &[String],
        _: &[(String, String)],
        _: &ServerLimits,
    ) -> Result<Spawned, String> {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(Spawned {
            input: Box::new(child.stdin.take().unwrap()),
            output: Box::new(std::io::empty()),
            process: Arc::new(Sleeper(Mutex::new(child))),
        })
    }
}

fn agent(root: &Path) -> LocalAgent {
    LocalAgent::with_firewall(
        AgentPolicy::new(PortPolicy::default()),
        root.into(),
        Arc::new(MemoryFirewall::default()),
    )
    .with_spawner(Arc::new(Sleepers))
}

fn remove(server: &str) -> AgentCommand {
    AgentCommand::RemoveServerFolder {
        server_id: ServerId::new(server).unwrap(),
    }
}

#[test]
fn a_servers_folder_is_deleted_with_everything_in_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("servers");
    let folder = root.join("smp");
    std::fs::create_dir_all(folder.join("world/region")).unwrap();
    std::fs::write(folder.join("world/region/r.0.0.mca"), b"chunk").unwrap();
    std::fs::write(folder.join("server.jar"), b"jar").unwrap();
    std::fs::create_dir_all(root.join("other")).unwrap();
    let agent = agent(&root);
    assert!(matches!(agent.send(&remove("smp")), Ok(AgentReply::Done)));
    assert!(!folder.exists());
    assert!(
        root.join("other").exists(),
        "another server's folder is left"
    );
    // Doing it again, or for a server that never had a folder, is fine.
    assert!(matches!(agent.send(&remove("smp")), Ok(AgentReply::Done)));
    assert!(matches!(agent.send(&remove("never")), Ok(AgentReply::Done)));
}

#[test]
fn a_running_server_keeps_its_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("servers");
    std::fs::create_dir_all(root.join("smp")).unwrap();
    let agent = agent(&root);
    agent
        .send(&AgentCommand::StartProcess {
            server_id: ServerId::new("smp").unwrap(),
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
        })
        .unwrap();
    match agent.send(&remove("smp")) {
        Err(AgentError::Failed(why)) => assert!(why.contains("still running"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(root.join("smp").exists());
    agent.stop_all(std::time::Duration::from_millis(100));
    assert!(matches!(agent.send(&remove("smp")), Ok(AgentReply::Done)));
    assert!(!root.join("smp").exists());
}

#[test]
fn a_link_is_removed_and_never_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("servers");
    let precious = tmp.path().join("precious");
    std::fs::create_dir_all(&precious).unwrap();
    std::fs::write(precious.join("keep.txt"), b"keep").unwrap();
    // One link inside a folder, and one that is the folder itself.
    std::fs::create_dir_all(root.join("inside")).unwrap();
    std::os::unix::fs::symlink(&precious, root.join("inside/link")).unwrap();
    std::os::unix::fs::symlink(&precious, root.join("itself")).unwrap();
    let agent = agent(&root);
    agent.send(&remove("inside")).unwrap();
    agent.send(&remove("itself")).unwrap();
    assert!(!root.join("inside").exists());
    assert!(root.join("itself").symlink_metadata().is_err());
    assert_eq!(std::fs::read(precious.join("keep.txt")).unwrap(), b"keep");
}

#[test]
fn remove_tree_is_the_same_for_a_panel_without_an_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("a/b");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("f"), b"x").unwrap();
    remove_tree(&tmp.path().join("a")).unwrap();
    assert!(!tmp.path().join("a").exists());
    remove_tree(&tmp.path().join("a")).unwrap();
}
