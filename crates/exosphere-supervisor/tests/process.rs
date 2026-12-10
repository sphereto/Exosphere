// SPDX-License-Identifier: AGPL-3.0-only
//! Runs real child processes (small shell scripts that behave like a game
//! server console). Unix only: these exercise the supervisor logic on Linux;
//! the Windows Job Object path is checked on Windows (see PoC runbook).
#![cfg(unix)]

use std::path::Path;
use std::time::{Duration, Instant};

use exosphere_core::launch::{LaunchSpec, StopMethod};
use exosphere_core::limits::ServerLimits;
use exosphere_supervisor::{
    Console, ManagedProcess, ProcState, SendError, StopOutcome, Stream, SupervisorConfig,
};

const LIMITS: ServerLimits = ServerLimits {
    memory_mib: 512,
    cpu_cores: 1,
    disk_gib: 1,
};

/// A stand-in for a Minecraft server: prints a banner, echoes unknown
/// commands, and exits cleanly on `stop`.
const FAKE_MC: &str = r#"
echo "Starting fake server"
echo "Done (0.1s)! For help, type \"help\""
echo "a warning on stderr" 1>&2
while IFS= read -r line; do
  case "$line" in
    stop) echo "Stopping the server"; sleep 0.2; echo "Server stopped"; exit 0 ;;
    *) echo "Unknown command: $line" ;;
  esac
done
"#;

fn spec(dir: &Path, script: &str, stop: StopMethod, stop_timeout: Duration) -> LaunchSpec {
    let path = dir.join("server.sh");
    std::fs::write(&path, script).unwrap();
    LaunchSpec {
        program: "/bin/sh".into(),
        args: vec![path.to_string_lossy().into_owned()],
        cwd: dir.to_path_buf(),
        env: vec![],
        stop,
        stop_timeout,
    }
}

async fn wait_for_line(console: &Console, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if console.snapshot().iter().any(|l| l.text.contains(needle)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "never saw {needle:?}; console was: {:#?}",
        console.snapshot()
    );
}

fn texts(console: &Console) -> Vec<String> {
    console.snapshot().into_iter().map(|l| l.text).collect()
}

#[tokio::test]
async fn console_has_history_then_live_lines_and_commands_reach_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let spec = spec(
        dir.path(),
        FAKE_MC,
        StopMethod::StdinCommand("stop".into()),
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    assert!(p.is_running());

    wait_for_line(p.console(), "Done (0.1s)!").await;
    let (history, mut rx) = p.subscribe();
    assert!(history
        .iter()
        .any(|l| l.text == "Starting fake server" && l.stream == Stream::Stdout));
    assert!(history
        .iter()
        .any(|l| l.text == "a warning on stderr" && l.stream == Stream::Stderr));

    p.send_line("list").await.unwrap();
    let live = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(live.text, "Unknown command: list");
    assert!(live.seq > history.last().unwrap().seq);

    assert_eq!(p.stop().await, StopOutcome::Clean(Some(0)));
}

#[tokio::test]
async fn a_console_command_must_be_one_short_line() {
    let dir = tempfile::tempdir().unwrap();
    let spec = spec(
        dir.path(),
        FAKE_MC,
        StopMethod::StdinCommand("stop".into()),
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    wait_for_line(p.console(), "Done").await;

    assert_eq!(p.send_line("say hi\nstop").await, Err(SendError::MultiLine));
    assert_eq!(p.send_line("say hi\rstop").await, Err(SendError::MultiLine));
    assert!(matches!(
        p.send_line(&"x".repeat(5000)).await,
        Err(SendError::TooLong(4096))
    ));
    // Nothing above reached the server, so it is still running.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(p.is_running());
    p.kill().await;
}

#[tokio::test]
async fn stop_is_clean_and_later_calls_say_so() {
    let dir = tempfile::tempdir().unwrap();
    let spec = spec(
        dir.path(),
        FAKE_MC,
        StopMethod::StdinCommand("stop".into()),
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    wait_for_line(p.console(), "Done").await;

    let started = Instant::now();
    assert_eq!(p.stop().await, StopOutcome::Clean(Some(0)));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "a clean stop must not wait for the timeout"
    );

    // Everything the server printed while stopping is in the console, in order.
    let t = texts(p.console());
    let stopping = t
        .iter()
        .position(|l| l == "Stopping the server")
        .expect("stopping line");
    let stopped = t
        .iter()
        .position(|l| l == "Server stopped")
        .expect("stopped line");
    assert!(stopping < stopped);
    assert_eq!(t.last().unwrap(), "process exited with code 0");
    assert_eq!(p.state(), ProcState::Exited { code: Some(0) });

    assert_eq!(p.stop().await, StopOutcome::AlreadyStopped);
    assert_eq!(p.kill().await, StopOutcome::AlreadyStopped);
    assert_eq!(p.send_line("list").await, Err(SendError::NotRunning));
}

#[tokio::test]
async fn a_server_that_ignores_stop_is_killed_after_the_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let script = "trap '' TERM\necho ready\nwhile true; do sleep 1; done\n";
    let spec = spec(
        dir.path(),
        script,
        StopMethod::StdinCommand("stop".into()),
        Duration::from_millis(400),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    wait_for_line(p.console(), "ready").await;

    let started = Instant::now();
    assert_eq!(p.stop().await, StopOutcome::Killed);
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(400) && took < Duration::from_secs(4),
        "{took:?}"
    );
    assert_eq!(p.state(), ProcState::Exited { code: None });
}

fn pid_is_gone(pid: i32) -> bool {
    // A killed orphan can linger as a zombie until its new parent reaps it; that counts as gone.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(')')
            .next()
            .map(|rest| rest.trim_start().starts_with('Z'))
            .unwrap_or(false),
    }
}

#[tokio::test]
async fn killing_ends_the_whole_process_tree() {
    let dir = tempfile::tempdir().unwrap();
    let script = "sleep 300 &\necho $! > child.pid\necho ready\nwait\n";
    let spec = spec(
        dir.path(),
        script,
        StopMethod::StdinCommand("stop".into()),
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    wait_for_line(p.console(), "ready").await;

    let child: i32 = std::fs::read_to_string(dir.path().join("child.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !pid_is_gone(child),
        "the grandchild should be running before the kill"
    );

    assert_eq!(p.kill().await, StopOutcome::Killed);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pid_is_gone(child) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(pid_is_gone(child), "the grandchild survived the kill");
}

#[tokio::test]
async fn programs_without_a_console_stop_with_a_terminate_request() {
    let dir = tempfile::tempdir().unwrap();
    let script = "trap 'echo got-term; exit 0' TERM\necho ready\nwhile true; do sleep 0.1; done\n";
    let spec = spec(
        dir.path(),
        script,
        StopMethod::Terminate,
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    wait_for_line(p.console(), "ready").await;

    assert_eq!(p.stop().await, StopOutcome::Clean(Some(0)));
    assert!(texts(p.console()).iter().any(|l| l == "got-term"));
}

#[tokio::test]
async fn exit_codes_are_reported_and_output_is_not_lost() {
    let dir = tempfile::tempdir().unwrap();
    let spec = spec(
        dir.path(),
        "echo last words\nexit 3\n",
        StopMethod::Terminate,
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &SupervisorConfig::default()).unwrap();
    assert_eq!(p.wait_exit(Duration::from_secs(5)).await, Some(Some(3)));
    let t = texts(p.console());
    assert_eq!(t, ["last words", "process exited with code 3"]);
}

#[tokio::test]
async fn very_long_output_lines_are_split() {
    let dir = tempfile::tempdir().unwrap();
    let script = "i=0; line=''; while [ $i -lt 400 ]; do line=\"${line}0123456789\"; i=$((i+1)); done\necho \"$line\"\n";
    let cfg = SupervisorConfig {
        max_line_bytes: 1024,
        ..SupervisorConfig::default()
    };
    let spec = spec(
        dir.path(),
        script,
        StopMethod::Terminate,
        Duration::from_secs(5),
    );
    let p = ManagedProcess::spawn(&spec, &LIMITS, &cfg).unwrap();
    p.wait_exit(Duration::from_secs(5)).await.unwrap();
    let lens: Vec<usize> = p
        .console()
        .snapshot()
        .iter()
        .filter(|l| l.stream == Stream::Stdout)
        .map(|l| l.text.len())
        .collect();
    assert_eq!(lens, [1024, 1024, 1024, 928]); // 4000 characters
}

#[tokio::test]
async fn a_missing_program_is_an_error_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = spec(
        dir.path(),
        "",
        StopMethod::Terminate,
        Duration::from_secs(1),
    );
    s.program = "/no/such/program".into();
    assert!(ManagedProcess::spawn(&s, &LIMITS, &SupervisorConfig::default()).is_err());
}
