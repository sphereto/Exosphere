// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_agent::{create_or_load_key, is_sid, load_key};

#[test]
fn the_key_is_made_once_and_a_damaged_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.key");
    // On Windows the test reads it back as an administrator.
    let first = create_or_load_key(&path, None).unwrap();
    assert_eq!(create_or_load_key(&path, None).unwrap(), first);
    assert_eq!(load_key(&path).unwrap(), first);
    let damaged = dir.path().join("short.key");
    std::fs::write(&damaged, [1; 8]).unwrap();
    assert!(create_or_load_key(&damaged, None).is_err());
}

#[test]
fn only_plain_sids_are_accepted() {
    assert!(is_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
    for bad in ["", "S-1-", "S-1-5-", "BA", "S-1-5)(A;;GA;;;WD"] {
        assert!(!is_sid(bad), "{bad}");
    }
}

/// Needs no system changes, so it runs wherever the tests run on Windows.
#[cfg(windows)]
#[test]
fn a_command_crosses_a_real_named_pipe() {
    use exosphere_agent::{connect_pipe, AgentLink, MemoryAgent, PipeServer, RemoteAgent};
    use exosphere_core::agent::{AgentCommand, ServerId};

    let who = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let who = String::from_utf8_lossy(&who.stdout);
    let sid = who
        .trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_string();

    let name = format!(r"\\.\pipe\exosphere-test-{}", std::process::id());
    let mut server = PipeServer::bind(&name, &sid).unwrap();
    assert!(
        PipeServer::bind(&name, &sid).is_err(),
        "the name was taken twice"
    );
    let key = [3; 32];
    let served = std::thread::spawn(move || {
        let agent = MemoryAgent::new();
        server.serve_next(&key, &agent).is_ok()
    });
    let panel = RemoteAgent {
        connect: move || connect_pipe(&name),
        key,
    };
    let server_id = ServerId::new("survival").unwrap();
    // Whatever the test agent answers, it must be its answer and not a
    // failure to reach it.
    if let Err(e) = panel.send(&AgentCommand::PrepareFolder { server_id }) {
        assert!(!e.to_string().contains("cannot reach"), "{e}");
    }
    assert!(served.join().unwrap());
}
