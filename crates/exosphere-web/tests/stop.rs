// SPDX-License-Identifier: AGPL-3.0-only
//! Stopping the real panel program the way the service host does: a line
//! `stop` on its standard input, or that input closing. Unix only: the service
//! itself is checked on Windows by the CI step that installs and stops it.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Panel {
    child: Child,
    stdin: Option<ChildStdin>,
    public: u16,
    log: Arc<Mutex<Vec<String>>>,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts the panel and returns once it is listening.
fn start(dir: &Path, extra: &[&str]) -> Panel {
    let (public, admin) = (free_port(), free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_exosphere-panel"))
        .arg("--db")
        .arg(dir.join("panel.db"))
        .args(["--public", &format!("127.0.0.1:{public}")])
        .args(["--admin", &format!("127.0.0.1:{admin}")])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let stderr = child.stderr.take().unwrap();
    let sink = log.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            sink.lock().unwrap().push(line);
        }
    });
    let panel = Panel {
        stdin: child.stdin.take(),
        child,
        public,
        log,
    };
    for _ in 0..200 {
        // The whole line: an earlier note also mentions "the admin door:".
        if panel.said("admin door:  http://") {
            return panel;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the panel never started: {:?}", panel.log.lock().unwrap());
}

impl Panel {
    fn said(&self, text: &str) -> bool {
        self.log.lock().unwrap().iter().any(|l| l.contains(text))
    }

    fn tell(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn exit_within(&mut self, limit: Duration) -> Option<ExitStatus> {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_stop_line_ends_the_panel_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mut panel = start(dir.path(), &["--stop-on-stdin"]);
    panel.tell("stop");
    let status = panel
        .exit_within(Duration::from_secs(5))
        .expect("it stopped");
    assert!(
        status.success(),
        "{status:?} {:?}",
        panel.log.lock().unwrap()
    );
    // Its last lines may still be on their way through the pipe.
    for _ in 0..40 {
        if panel.said("stopped") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(panel.said("shutting down") && panel.said("stopped"));
}

#[test]
fn the_host_going_away_ends_it_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut panel = start(dir.path(), &["--stop-on-stdin"]);
    panel.stdin = None; // the write end closes
    let status = panel
        .exit_within(Duration::from_secs(5))
        .expect("it stopped");
    assert!(status.success());
}

#[test]
fn without_the_option_standard_input_means_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut panel = start(dir.path(), &[]);
    panel.tell("stop");
    panel.stdin = None;
    assert!(panel.exit_within(Duration::from_secs(2)).is_none());
}

#[test]
fn a_connection_that_never_finishes_cannot_keep_it_running() {
    let dir = tempfile::tempdir().unwrap();
    let mut panel = start(dir.path(), &["--stop-on-stdin"]);
    // Half a request: the headers never end.
    let mut stuck = TcpStream::connect(("127.0.0.1", panel.public)).unwrap();
    stuck.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    panel.tell("stop");
    let status = panel
        .exit_within(Duration::from_secs(15))
        .expect("it stopped");
    assert!(status.success());
    for _ in 0..40 {
        if panel.said("shutting down") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(panel.said("shutting down"));
}
