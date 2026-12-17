// SPDX-License-Identifier: AGPL-3.0-only
use std::sync::Arc;

#[cfg(windows)]
use exosphere_agent::platform_accounts;
use exosphere_agent::{AgentLink, LocalAgent, MemoryAccounts, MemoryFirewall};
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ServerId};

fn policy() -> AgentPolicy {
    AgentPolicy {
        ports: PortPolicy::default(),
        max_args: 8,
        max_arg_len: 64,
        max_env: 8,
    }
}

fn commands(id: &str) -> (AgentCommand, AgentCommand) {
    let server_id = ServerId::new(id).unwrap();
    (
        AgentCommand::CreateServerAccount {
            server_id: server_id.clone(),
        },
        AgentCommand::RemoveServerAccount { server_id },
    )
}

#[test]
fn account_commands_use_the_derived_name_and_make_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let memory = Arc::new(MemoryAccounts::default());
    let agent = LocalAgent::with_firewall(
        policy(),
        dir.path().into(),
        Arc::new(MemoryFirewall::default()),
    )
    .with_accounts(memory.clone());
    let (create, remove) = commands("survival");
    agent.send(&create).unwrap();
    agent.send(&remove).unwrap();
    assert!(dir.path().join("survival").is_dir());
    assert_eq!(
        *memory.0.lock().unwrap(),
        ["create exo-survival", "remove exo-survival"]
    );
}

/// Makes and removes a real account, so it only runs where CI asks for it.
#[cfg(windows)]
#[test]
fn a_real_account_is_made_locked_in_and_removed() {
    if std::env::var_os("EXOSPHERE_TEST_ACCOUNTS").is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let agent = LocalAgent::new(policy(), dir.path().into())
        .with_accounts(platform_accounts(None).unwrap());
    let (create, remove) = commands("ci-test");
    agent.send(&create).unwrap();
    agent.send(&create).unwrap();
    let acl = std::process::Command::new("icacls")
        .arg(dir.path().join("ci-test"))
        .output()
        .unwrap();
    let acl = String::from_utf8_lossy(&acl.stdout);
    assert!(acl.contains("exo-ci-test:"), "{acl}");
    assert!(!acl.contains("(I)"), "inherited access remains: {acl}");
    agent.send(&remove).unwrap();
    agent.send(&remove).unwrap();
}
