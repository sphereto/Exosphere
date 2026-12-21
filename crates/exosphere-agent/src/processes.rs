// SPDX-License-Identifier: AGPL-3.0-only
//! The servers the agent is running, and their consoles.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use exosphere_core::agent::{ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;

/// Kept per server.
const KEPT: usize = 256 * 1024;
/// Sent per read. Escaped twice on the wire, it must stay under its line limit.
const CHUNK: usize = 8 * 1024;

pub trait Process: Send + Sync {
    /// Ends the program and everything it started.
    fn kill(&self);
    /// `None` while it runs.
    fn exit_code(&self) -> Option<u32>;
    /// The program's process id, where it has one.
    fn pid(&self) -> Option<u32> {
        None
    }
}

pub struct Spawned {
    pub input: Box<dyn Write + Send>,
    /// Standard output and error together.
    pub output: Box<dyn Read + Send>,
    pub process: Arc<dyn Process>,
}

/// How a program is started as a server's account.
pub trait Spawner: Send + Sync {
    fn spawn(
        &self,
        server: &ServerId,
        dir: &Path,
        program: &ProgramRef,
        args: &[String],
        env: &[(String, String)],
        limits: &ServerLimits,
    ) -> Result<Spawned, String>;
}

/// The latest output. Positions count from the first byte ever seen, across
/// restarts, so a reader never confuses one run with another.
#[derive(Default)]
struct Console {
    bytes: VecDeque<u8>,
    start: u64,
}

impl Console {
    fn push(&mut self, more: &[u8]) {
        self.bytes.extend(more);
        let extra = self.bytes.len().saturating_sub(KEPT);
        self.bytes.drain(..extra);
        self.start += extra as u64;
    }

    fn since(&self, since: u64) -> (String, u64) {
        let skip = since
            .saturating_sub(self.start)
            .min(self.bytes.len() as u64);
        let mut part: Vec<u8> = self
            .bytes
            .iter()
            .skip(skip as usize)
            .take(CHUNK)
            .copied()
            .collect();
        // Leave a character that is only half here for the next read.
        if let Err(e) = std::str::from_utf8(&part) {
            if e.error_len().is_none() {
                part.truncate(e.valid_up_to());
            }
        }
        let next = self.start + skip + part.len() as u64;
        (String::from_utf8_lossy(&part).into_owned(), next)
    }
}

struct Running {
    process: Arc<dyn Process>,
    input: SyncSender<String>,
    /// The console line that stops this server politely, if it has one.
    stop_line: Option<String>,
}

/// What `stop_all` did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StopAll {
    /// Servers that stopped by themselves after being asked.
    pub stopped: usize,
    /// Servers that had no stop line or did not stop in time, and were ended.
    pub ended: usize,
}

#[derive(Default)]
struct Server {
    console: Arc<Mutex<Console>>,
    running: Option<Running>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) struct Processes {
    spawner: Arc<dyn Spawner>,
    servers: Mutex<HashMap<String, Server>>,
    /// Set by `stop_all`: nothing is started after that.
    stopping: AtomicBool,
}

impl Processes {
    pub(crate) fn new(spawner: Arc<dyn Spawner>) -> Self {
        Self {
            spawner,
            servers: Mutex::default(),
            stopping: AtomicBool::new(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        &self,
        id: &ServerId,
        dir: &Path,
        program: &ProgramRef,
        args: &[String],
        env: &[(String, String)],
        limits: &ServerLimits,
        stop_line: Option<&str>,
    ) -> Result<(), String> {
        let mut servers = lock(&self.servers);
        if self.stopping.load(Ordering::SeqCst) {
            return Err("the agent is stopping".into());
        }
        let server = servers.entry(id.as_str().to_string()).or_default();
        if let Some(old) = &server.running {
            if old.process.exit_code().is_none() {
                return Err("the server is already running".into());
            }
            old.process.kill(); // anything it left behind
        }
        let spawned = self.spawner.spawn(id, dir, program, args, env, limits)?;
        let console = server.console.clone();
        let mut output = spawned.output;
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = output.read(&mut buf) {
                lock(&console).push(&buf[..n]);
            }
        });
        // Its own thread: a program that stops reading must not stall the agent.
        let (send, lines) = mpsc::sync_channel::<String>(64);
        let mut input = spawned.input;
        std::thread::spawn(move || {
            for line in lines {
                if writeln!(input, "{line}")
                    .and_then(|()| input.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
        server.running = Some(Running {
            process: spawned.process,
            input: send,
            stop_line: stop_line.map(str::to_string),
        });
        Ok(())
    }

    /// Stops every server the way the panel would: types its stop line, waits
    /// up to `grace` for the program to exit, and ends what is left. A server
    /// with no stop line is ended at once. Nothing can be started afterwards.
    pub(crate) fn stop_all(&self, grace: Duration) -> StopAll {
        let mut running = Vec::new();
        {
            let servers = lock(&self.servers);
            self.stopping.store(true, Ordering::SeqCst);
            for server in servers.values() {
                if let Some(r) = server.running.as_ref() {
                    if r.process.exit_code().is_none() {
                        running.push((r.process.clone(), r.input.clone(), r.stop_line.clone()));
                    }
                }
            }
        }
        let mut result = StopAll::default();
        let mut waiting = Vec::new();
        for (process, input, line) in running {
            if line.is_some_and(|line| input.try_send(line).is_ok()) {
                waiting.push(process);
            } else {
                process.kill();
                result.ended += 1;
            }
        }
        let until = Instant::now() + grace;
        while Instant::now() < until && waiting.iter().any(|p| p.exit_code().is_none()) {
            std::thread::sleep(Duration::from_millis(50));
        }
        for process in waiting {
            if process.exit_code().is_none() {
                process.kill();
                result.ended += 1;
            } else {
                result.stopped += 1;
            }
        }
        result
    }

    /// Stopping a server that is not running is not an error.
    pub(crate) fn kill(&self, id: &ServerId) {
        if let Some(r) = lock(&self.servers)
            .get(id.as_str())
            .and_then(|s| s.running.as_ref())
        {
            r.process.kill();
        }
    }

    /// Whether the server's program is running now.
    pub(crate) fn is_running(&self, id: &ServerId) -> bool {
        let servers = lock(&self.servers);
        servers
            .get(id.as_str())
            .and_then(|s| s.running.as_ref())
            .is_some_and(|r| r.process.exit_code().is_none())
    }

    /// The process id of the server's program while it runs.
    pub(crate) fn pid(&self, id: &ServerId) -> Option<u32> {
        let servers = lock(&self.servers);
        let running = servers.get(id.as_str())?.running.as_ref()?;
        running
            .process
            .exit_code()
            .is_none()
            .then(|| running.process.pid())?
    }

    pub(crate) fn input(&self, id: &ServerId, line: &str) -> Result<(), String> {
        let servers = lock(&self.servers);
        let running = servers
            .get(id.as_str())
            .and_then(|s| s.running.as_ref())
            .filter(|r| r.process.exit_code().is_none())
            .ok_or("the server is not running")?;
        running
            .input
            .try_send(line.to_string())
            .map_err(|_| "the server is not reading its console".into())
    }

    /// Output from `since` on, where to read next, whether it is running and
    /// the last exit code.
    pub(crate) fn read(&self, id: &ServerId, since: u64) -> (String, u64, bool, Option<u32>) {
        let servers = lock(&self.servers);
        let Some(server) = servers.get(id.as_str()) else {
            return (String::new(), 0, false, None);
        };
        let exit = server.running.as_ref().and_then(|r| r.process.exit_code());
        let running = server.running.is_some() && exit.is_none();
        let (text, next) = lock(&server.console).since(since);
        (text, next, running, exit)
    }
}
