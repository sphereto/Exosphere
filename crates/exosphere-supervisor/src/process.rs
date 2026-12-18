// SPDX-License-Identifier: AGPL-3.0-only
//! One running server process.

use std::io;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use exosphere_core::launch::{LaunchSpec, StopMethod};
use exosphere_core::limits::ServerLimits;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::timeout;

use crate::console::{pump_lines, Console, ConsoleLine, Stream};
use crate::platform::{self, Isolation};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcState {
    Running {
        pid: u32,
    },
    /// `code` is `None` when the process was ended by a signal.
    Exited {
        code: Option<i32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    AlreadyStopped,
    /// Exited on its own after the polite stop.
    Clean(Option<i32>),
    /// Did not exit in time, so the whole process tree was ended.
    Killed,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SendError {
    #[error("the server is not running")]
    NotRunning,
    #[error("a console command must be a single line")]
    MultiLine,
    #[error("console command is longer than {0} bytes")]
    TooLong(usize),
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Lines of console history kept per server.
    pub console_lines: usize,
    /// Longest single console line; longer output is split.
    pub max_line_bytes: usize,
    /// Longest command a user may send to the console.
    pub max_command_bytes: usize,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            console_lines: 1000,
            max_line_bytes: 16 * 1024,
            max_command_bytes: 4096,
        }
    }
}

/// How long to wait for readers to drain after the process exits; a
/// grandchild that kept a pipe open must not hold the state change back.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long to wait for a process to disappear after its tree was killed.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// A server that something else runs: the agent service. Calls block, so they
/// are made from a thread of their own.
pub trait Remote: Send + 'static {
    /// Starts it, or joins it if it already runs. Returns where its new output
    /// begins.
    fn start(&self) -> Result<u64, String>;
    fn input(&self, line: &str) -> Result<(), String>;
    fn kill(&self) -> Result<(), String>;
    /// Output from `since`, where to read next, whether it runs, its exit code.
    fn read(&self, since: u64) -> Result<(String, u64, bool, Option<u32>), String>;
}

trait Tree: Send + Sync {
    fn terminate_graceful(&self) -> bool;
    fn kill_tree(&self);
}

impl Tree for Isolation {
    fn terminate_graceful(&self) -> bool {
        Isolation::terminate_graceful(self)
    }
    fn kill_tree(&self) {
        Isolation::kill_tree(self);
    }
}

#[derive(Default)]
struct KillFlag(AtomicBool);

impl Tree for KillFlag {
    fn terminate_graceful(&self) -> bool {
        false
    }
    fn kill_tree(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// How often a remote server is asked for output, and for how many failed
/// askings in a row before it is given up on.
const POLL: Duration = Duration::from_millis(400);
const GIVE_UP: u32 = 60;

fn watch_remote(
    remote: impl Remote,
    console: &Console,
    mut input: mpsc::Receiver<String>,
    kill: &KillFlag,
    max_line: usize,
) -> Option<i32> {
    let system = |text: String| console.push(Stream::System, text);
    let mut since = match remote.start() {
        Ok(at) => at,
        Err(e) => {
            system(format!("could not start: {e}"));
            return None;
        }
    };
    let (mut partial, mut failures) = (String::new(), 0);
    loop {
        while let Ok(line) = input.try_recv() {
            if let Err(e) = remote.input(&line) {
                system(format!("not sent: {e}"));
            }
        }
        // Asked again each time round until it has gone.
        if kill.0.load(Ordering::SeqCst) {
            let _ = remote.kill();
        }
        match remote.read(since) {
            Ok((text, next, running, exit)) => {
                (since, failures) = (next, 0);
                for c in text.chars() {
                    if c != '\n' {
                        partial.push(c);
                    }
                    if c == '\n' || partial.len() >= max_line {
                        console.push(Stream::Stdout, partial.trim_end_matches('\r').to_string());
                        partial.clear();
                    }
                }
                if !text.is_empty() {
                    continue; // there may be more waiting
                }
                if !running {
                    if !partial.is_empty() {
                        console.push(Stream::Stdout, partial);
                    }
                    return exit.map(|c| c as i32);
                }
            }
            Err(e) => {
                failures += 1;
                if failures >= GIVE_UP {
                    system(format!("lost contact with the agent: {e}"));
                    return None;
                }
            }
        }
        std::thread::sleep(POLL);
    }
}

pub struct ManagedProcess {
    console: Console,
    stdin: mpsc::Sender<String>,
    state: watch::Receiver<ProcState>,
    isolation: Arc<dyn Tree>,
    stop: StopMethod,
    stop_timeout: Duration,
    max_command_bytes: usize,
}

impl ManagedProcess {
    pub fn spawn(
        spec: &LaunchSpec,
        limits: &ServerLimits,
        cfg: &SupervisorConfig,
    ) -> io::Result<Self> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        platform::prepare(&mut cmd);

        let mut child = cmd.spawn()?;
        let pid = child.id().unwrap_or(0);

        // A process that cannot be confined must not keep running.
        let isolation = match Isolation::attach(&child, limits) {
            Ok(iso) => iso,
            Err(e) => {
                let _ = child.start_kill();
                return Err(e);
            }
        };

        let console = Console::new(cfg.console_lines);
        let (state_tx, state_rx) = watch::channel(ProcState::Running { pid });
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<String>(64);

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("no stdin"))?;
        tokio::spawn(async move {
            while let Some(line) = stdin_rx.recv().await {
                let wrote = async {
                    stdin.write_all(line.as_bytes()).await?;
                    stdin.write_all(b"\n").await?;
                    stdin.flush().await
                };
                if wrote.await.is_err() {
                    break;
                }
            }
        });

        let max = cfg.max_line_bytes;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no stdout"))?;
        let err = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("no stderr"))?;
        let out_task = {
            let c = console.clone();
            tokio::spawn(async move { pump_lines(out, max, |l| c.push(Stream::Stdout, l)).await })
        };
        let err_task = {
            let c = console.clone();
            tokio::spawn(async move { pump_lines(err, max, |l| c.push(Stream::Stderr, l)).await })
        };

        let c = console.clone();
        tokio::spawn(async move {
            let status = child.wait().await;
            let _ = timeout(DRAIN_TIMEOUT, async {
                let _ = out_task.await;
                let _ = err_task.await;
            })
            .await;
            let code = status.ok().and_then(|s| s.code());
            match code {
                Some(n) => c.push(Stream::System, format!("process exited with code {n}")),
                None => c.push(Stream::System, "process was ended by a signal".to_string()),
            }
            let _ = state_tx.send(ProcState::Exited { code });
        });

        Ok(Self {
            console,
            stdin: stdin_tx,
            state: state_rx,
            isolation: Arc::new(isolation),
            stop: spec.stop.clone(),
            stop_timeout: spec.stop_timeout,
            max_command_bytes: cfg.max_command_bytes,
        })
    }

    /// The same controls for a server run elsewhere. Its process id is not
    /// known here and reads 0.
    pub fn remote(
        remote: impl Remote,
        stop: StopMethod,
        stop_timeout: Duration,
        cfg: &SupervisorConfig,
    ) -> Self {
        let console = Console::new(cfg.console_lines);
        let (state_tx, state_rx) = watch::channel(ProcState::Running { pid: 0 });
        let (stdin_tx, stdin_rx) = mpsc::channel::<String>(64);
        let kill = Arc::new(KillFlag::default());
        let (c, k, max) = (console.clone(), kill.clone(), cfg.max_line_bytes);
        std::thread::spawn(move || {
            let code = watch_remote(remote, &c, stdin_rx, &k, max);
            if let Some(n) = code {
                c.push(Stream::System, format!("process exited with code {n}"));
            }
            let _ = state_tx.send(ProcState::Exited { code });
        });
        Self {
            console,
            stdin: stdin_tx,
            state: state_rx,
            isolation: kill,
            stop,
            stop_timeout,
            max_command_bytes: cfg.max_command_bytes,
        }
    }

    pub fn state(&self) -> ProcState {
        *self.state.borrow()
    }

    /// A receiver that wakes whenever the process state changes.
    pub fn state_receiver(&self) -> watch::Receiver<ProcState> {
        self.state.clone()
    }

    pub fn is_running(&self) -> bool {
        matches!(self.state(), ProcState::Running { .. })
    }

    pub fn console(&self) -> &Console {
        &self.console
    }

    /// History so far plus a live feed; see [`Console::subscribe`].
    pub fn subscribe(&self) -> (Vec<ConsoleLine>, broadcast::Receiver<ConsoleLine>) {
        self.console.subscribe()
    }

    /// Writes one command to the server's console.
    pub async fn send_line(&self, line: &str) -> Result<(), SendError> {
        if line.contains(['\n', '\r']) {
            return Err(SendError::MultiLine);
        }
        if line.len() > self.max_command_bytes {
            return Err(SendError::TooLong(self.max_command_bytes));
        }
        if !self.is_running() {
            return Err(SendError::NotRunning);
        }
        self.stdin
            .send(line.to_string())
            .await
            .map_err(|_| SendError::NotRunning)
    }

    /// Waits until the process has exited, or `limit` passes.
    pub async fn wait_exit(&self, limit: Duration) -> Option<Option<i32>> {
        let mut rx = self.state.clone();
        let result = timeout(
            limit,
            rx.wait_for(|s| matches!(s, ProcState::Exited { .. })),
        )
        .await;
        // Bound to a local so the watch guard is dropped before `rx`.
        #[allow(clippy::let_and_return)]
        let exited = match result {
            Ok(Ok(state)) => match *state {
                ProcState::Exited { code } => Some(code),
                ProcState::Running { .. } => None,
            },
            _ => None,
        };
        exited
    }

    /// Stops the server the way its type asks, then ends the whole process
    /// tree if it has not exited within the stop timeout.
    pub async fn stop(&self) -> StopOutcome {
        if !self.is_running() {
            return StopOutcome::AlreadyStopped;
        }
        match &self.stop {
            StopMethod::StdinCommand(cmd) => {
                self.console
                    .push(Stream::System, format!("stopping: sent \"{cmd}\""));
                let _ = self.send_line(cmd).await;
            }
            StopMethod::Terminate => {
                self.console.push(
                    Stream::System,
                    "stopping: asked the process to exit".to_string(),
                );
                if !self.isolation.terminate_graceful() {
                    return self.kill_and_wait().await;
                }
            }
        }
        match self.wait_exit(self.stop_timeout).await {
            Some(code) => StopOutcome::Clean(code),
            None => self.kill_and_wait().await,
        }
    }

    /// Ends the whole process tree at once.
    pub async fn kill(&self) -> StopOutcome {
        if !self.is_running() {
            return StopOutcome::AlreadyStopped;
        }
        self.kill_and_wait().await
    }

    async fn kill_and_wait(&self) -> StopOutcome {
        self.console
            .push(Stream::System, "ending the process tree".to_string());
        self.isolation.kill_tree();
        let _ = self.wait_exit(KILL_WAIT).await;
        StopOutcome::Killed
    }
}
