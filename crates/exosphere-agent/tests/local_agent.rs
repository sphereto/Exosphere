// SPDX-License-Identifier: AGPL-3.0-only
use std::fs;

use exosphere_agent::{AgentError, AgentLink, AgentReply, LocalAgent, MemoryAgent};
use exosphere_core::agent::{
    AgentCommand, AgentPolicy, PortPolicy, ProgramRef, Proto, ProtocolError, ServerId,
};
use exosphere_core::limits::ServerLimits;

fn id(s: &str) -> ServerId {
    ServerId::new(s).unwrap()
}

fn policy() -> AgentPolicy {
    AgentPolicy::new(PortPolicy::parse("25565-25599").unwrap())
}

fn prepare(s: &str) -> AgentCommand {
    AgentCommand::PrepareFolder { server_id: id(s) }
}

fn agent(dir: &tempfile::TempDir) -> (LocalAgent, std::path::PathBuf) {
    let root = dir.path().join("data");
    (LocalAgent::new(policy(), root.clone()), root)
}

#[test]
fn creates_folder_and_data_root() {
    let dir = tempfile::tempdir().unwrap();
    let (a, root) = agent(&dir);
    assert!(!root.exists());
    let reply = a.send(&prepare("survival")).unwrap();
    let AgentReply::FolderReady { path, acl_applied } = reply else {
        panic!("wrong reply");
    };
    assert!(path.is_dir());
    assert_eq!(path, fs::canonicalize(root.join("survival")).unwrap());
    assert!(!acl_applied);
}

#[test]
fn second_call_is_idempotent_and_keeps_contents() {
    let dir = tempfile::tempdir().unwrap();
    let (a, root) = agent(&dir);
    let first = a.send(&prepare("smp")).unwrap();
    fs::write(root.join("smp").join("keep.txt"), "x").unwrap();
    let second = a.send(&prepare("smp")).unwrap();
    assert_eq!(first, second);
    assert!(root.join("smp").join("keep.txt").is_file());
}

#[test]
fn bad_ids_cannot_be_built_or_parsed() {
    for bad in ["../x", "A", "", "a/b", "a\\b", "-a", "0123456789abcdefg"] {
        assert!(ServerId::new(bad).is_err(), "{bad:?}");
    }
    let json = r#"{"cmd":"prepare_folder","server_id":"../outside"}"#;
    assert!(serde_json::from_str::<AgentCommand>(json).is_err());
    let ok = r#"{"cmd":"prepare_folder","server_id":"outside"}"#;
    assert_eq!(
        serde_json::from_str::<AgentCommand>(ok).unwrap(),
        prepare("outside")
    );
}

#[test]
fn file_at_target_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (a, root) = agent(&dir);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("smp"), "not a folder").unwrap();
    assert!(matches!(
        a.send(&prepare("smp")),
        Err(AgentError::Failed(_))
    ));
    assert!(root.join("smp").is_file());
}

#[cfg(unix)]
#[test]
fn symlink_at_target_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (a, root) = agent(&dir);
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("smp")).unwrap();
    assert!(matches!(
        a.send(&prepare("smp")),
        Err(AgentError::Failed(_))
    ));
    // A dangling link is refused too.
    std::os::unix::fs::symlink(dir.path().join("missing"), root.join("dangling")).unwrap();
    assert!(matches!(
        a.send(&prepare("dangling")),
        Err(AgentError::Failed(_))
    ));
    assert!(!dir.path().join("missing").exists());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn unsupported_commands_after_validation_and_refused_before() {
    let dir = tempfile::tempdir().unwrap();
    let (a, _) = agent(&dir);
    let cmds = [
        AgentCommand::CreateServerAccount { server_id: id("a") },
        AgentCommand::RemoveServerAccount { server_id: id("a") },
        AgentCommand::StartProcess {
            server_id: id("a"),
            program: ProgramRef::Runtime {
                name: "java-21".into(),
            },
            args: vec![],
            env: vec![],
            limits: ServerLimits {
                memory_mib: 1024,
                cpu_cores: 1,
                disk_gib: 1,
            },
        },
        AgentCommand::StopProcess {
            server_id: id("a"),
            kill: true,
        },
        AgentCommand::OpenFirewallPort {
            server_id: id("a"),
            port: 25565,
            proto: Proto::Tcp,
        },
        AgentCommand::CloseFirewallPort {
            server_id: id("a"),
            port: 25565,
            proto: Proto::Udp,
        },
    ];
    for c in &cmds {
        match a.send(c) {
            Err(AgentError::Unsupported(m)) => {
                assert!(m.ends_with("is not implemented yet"), "{m}")
            }
            other => panic!("expected Unsupported for {c:?}, got {other:?}"),
        }
    }

    // Disallowed port: validation fails first, so Refused not Unsupported.
    for c in [
        AgentCommand::OpenFirewallPort {
            server_id: id("a"),
            port: 3389,
            proto: Proto::Tcp,
        },
        AgentCommand::CloseFirewallPort {
            server_id: id("a"),
            port: 22,
            proto: Proto::Tcp,
        },
    ] {
        assert!(matches!(
            a.send(&c),
            Err(AgentError::Refused(ProtocolError::PortNotAllowed(_)))
        ));
    }
}

#[test]
fn nothing_is_created_by_unsupported_or_refused_commands() {
    let dir = tempfile::tempdir().unwrap();
    let (a, root) = agent(&dir);
    let _ = a.send(&AgentCommand::CreateServerAccount { server_id: id("a") });
    let _ = a.send(&AgentCommand::OpenFirewallPort {
        server_id: id("a"),
        port: 1,
        proto: Proto::Tcp,
    });
    assert!(!root.exists());
}

#[test]
fn memory_agent_records_and_fail_next_works() {
    let m = MemoryAgent::new();
    let reply = m.send(&prepare("smp")).unwrap();
    assert!(matches!(
        reply,
        AgentReply::FolderReady {
            acl_applied: false,
            ..
        }
    ));
    m.fail_next(AgentError::Unsupported("nope"));
    assert!(matches!(
        m.send(&AgentCommand::CreateServerAccount {
            server_id: id("smp")
        }),
        Err(AgentError::Unsupported("nope"))
    ));
    assert!(matches!(
        m.send(&AgentCommand::StopProcess {
            server_id: id("smp"),
            kill: false
        }),
        Ok(AgentReply::Done)
    ));
    assert_eq!(m.sent().len(), 3);
}

#[test]
fn agent_link_is_object_safe_and_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LocalAgent>();
    assert_send_sync::<MemoryAgent>();
    let _: Box<dyn AgentLink> = Box::new(MemoryAgent::new());
}
