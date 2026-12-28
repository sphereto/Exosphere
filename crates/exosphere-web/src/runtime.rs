// SPDX-License-Identifier: AGPL-3.0-only
//! Running servers from the web service: which program a server starts, and
//! the table of processes that are running (or ran last).
//!
//! INTERIM DESIGN (step 4). The processes started here are children of the
//! panel and run under the panel's own Windows account. The plan has the
//! elevated agent start each server under its own low-privilege account; the
//! agent's `StartProcess` command is not implemented yet. Until it is, a user
//! who can run code inside a server (`console.send`, `files.write`,
//! `startup.write`) runs it as the panel's account, and servers stop when the
//! panel stops. See docs/AGENT.md and docs/API.md.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use std::time::Instant;

use crate::remote::AgentServer;
use exosphere_agent::AgentLink;
use exosphere_core::launch::{self, LaunchSpec, StopMethod};
use exosphere_store::{LaunchConfig, Server, ServerKind};
use exosphere_supervisor::{ManagedProcess, ProcState, SupervisorConfig};
use serde_json::{json, Value};

/// File name of the official Bedrock Dedicated Server program.
#[cfg(windows)]
pub(crate) const BEDROCK_PROGRAM: &str = "bedrock_server.exe";
#[cfg(not(windows))]
pub(crate) const BEDROCK_PROGRAM: &str = "bedrock_server";

/// What the host provides for running servers. Without it the panel manages
/// accounts and permissions but cannot start anything.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// Each server gets `data_root/<server id>` as its folder.
    pub data_root: PathBuf,
    /// The Java program Minecraft Java servers run with.
    pub java: Option<PathBuf>,
    /// The jar every Java server starts, inside its own folder. Per-server
    /// start settings arrive with the Startup screen.
    pub jar: String,
    /// How often an open console re-checks that its user may still watch it.
    pub recheck: Duration,
    /// Each server's backups go in `backups_root/<server id>`. Must not be
    /// inside `data_root` (a server's own files must not reach its backups).
    pub backups_root: PathBuf,
    /// Backup quota of every server.
    pub backup_limits: exosphere_backups::BackupLimits,
}

impl RuntimeConfig {
    pub fn new(data_root: PathBuf) -> Self {
        // Next to the servers folder, so `.../servers` pairs with `.../backups`.
        let backups_root = match data_root.parent() {
            Some(p) => p.join("backups"),
            None => PathBuf::from("backups"),
        };
        Self {
            data_root,
            backups_root,
            backup_limits: exosphere_backups::BackupLimits::default(),
            java: None,
            jar: "server.jar".into(),
            recheck: Duration::from_secs(2),
        }
    }
}

#[derive(Debug)]
pub(crate) enum RunError {
    /// The server is not startable as configured; the text says why.
    NotStartable(String),
    AlreadyRunning,
    /// A job on the server's files is under way that must finish first.
    Busy(Job),
    Spawn(std::io::Error),
}

/// What to run for `s`. `launch` is the server's own settings (the registered
/// runtime and start command), if it has any. Java servers without settings
/// use the host's `--java` and `--jar` from step 4; custom servers have no
/// default and cannot start until their start command is set.
pub(crate) fn launch_spec(
    cfg: &RuntimeConfig,
    s: &Server,
    launch: Option<&LaunchConfig>,
) -> Result<LaunchSpec, RunError> {
    let dir = cfg.data_root.join(&s.id);
    if !dir.is_dir() {
        return Err(RunError::NotStartable(
            "the server's folder does not exist".into(),
        ));
    }
    let bad_command = |e: launch::LaunchError| RunError::NotStartable(e.to_string());
    let program_of = |l: &LaunchConfig| {
        let p = PathBuf::from(&l.program);
        if p.is_file() {
            Ok(p)
        } else {
            // The registered path is the host admin's business, not the user's.
            Err(RunError::NotStartable(
                "the runtime this server uses is not installed where the host registered it".into(),
            ))
        }
    };
    match (s.kind, launch) {
        (ServerKind::Java, Some(l)) => launch::runtime_spec(
            &program_of(l)?,
            &l.command,
            &dir,
            StopMethod::StdinCommand("stop".into()),
            Duration::from_secs(30),
        )
        .map_err(bad_command),
        (ServerKind::Java, None) => {
            let java = cfg.java.as_deref().ok_or_else(|| {
                RunError::NotStartable("no Java runtime is registered on this host".into())
            })?;
            if !dir.join(&cfg.jar).is_file() {
                return Err(RunError::NotStartable(format!(
                    "{} is not in the server's folder",
                    cfg.jar
                )));
            }
            launch::java_spec(java, &dir, &cfg.jar, &s.limits).map_err(|_| {
                RunError::NotStartable("the jar name in the host settings is not valid".into())
            })
        }
        (ServerKind::Bedrock, _) => {
            let exe = dir.join(BEDROCK_PROGRAM);
            if !exe.is_file() {
                return Err(RunError::NotStartable(format!(
                    "{BEDROCK_PROGRAM} is not in the server's folder"
                )));
            }
            // Written by an install the owner has not yet agreed to.
            if std::fs::read_to_string(dir.join("eula.txt"))
                .is_ok_and(|t| !t.lines().any(|l| l.trim() == "eula=true"))
            {
                return Err(RunError::NotStartable(
                    "the server's owner has to accept the Minecraft EULA first".into(),
                ));
            }
            Ok(launch::bedrock_spec(&exe, &dir))
        }
        (ServerKind::Custom, Some(l)) => launch::runtime_spec(
            &program_of(l)?,
            &l.command,
            &dir,
            StopMethod::Terminate,
            Duration::from_secs(10),
        )
        .map_err(bad_command),
        (ServerKind::Custom, None) => Err(RunError::NotStartable(
            "a start command has not been set for this server".into(),
        )),
    }
}

/// A long piece of work on one server's files. At most one per server at a
/// time. Reinstalling, restoring and installing software replace files, so the
/// server cannot start meanwhile; making or deleting a backup does not stop it from starting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Job {
    Reinstall,
    Restore,
    Backup,
    Install,
    Delete,
}

impl Job {
    /// For the person who was refused.
    pub fn describe(self) -> &'static str {
        match self {
            Job::Reinstall => "the server is being reinstalled",
            Job::Restore => "a backup is being restored",
            Job::Backup => "a backup is being made or changed",
            Job::Install => "server software is being installed",
            Job::Delete => "the server is being deleted",
        }
    }

    fn blocks_start(self) -> bool {
        !matches!(self, Job::Backup)
    }
}

/// Ends the job when dropped, however the task ends.
pub(crate) struct JobGuard {
    shared: Arc<crate::Shared>,
    server: String,
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.shared.registry.end_job(&self.server);
    }
}

/// Marks `server` busy with `job` and hands back its current process, if any.
/// `Err` names the job already running.
pub(crate) fn begin_job(
    shared: &Arc<crate::Shared>,
    server: &str,
    job: Job,
) -> Result<(JobGuard, Option<Arc<ManagedProcess>>), Job> {
    let current = shared.registry.begin_job(server, job)?;
    Ok((
        JobGuard {
            shared: shared.clone(),
            server: server.to_string(),
        },
        current,
    ))
}

/// The newest process of each server. A finished process stays listed so its
/// console can still be read; starting again replaces it. A server with a
/// job under way is marked here too, under the same lock, so a start can never
/// slip in between "stop it" and "prepare its folder".
#[derive(Default)]
pub(crate) struct Registry {
    inner: Mutex<Inner>,
    /// Set when the agent service runs the servers.
    pub service: OnceLock<Arc<dyn AgentLink>>,
}

#[derive(Default)]
struct Inner {
    map: HashMap<String, Arc<ManagedProcess>>,
    jobs: HashMap<String, Job>,
    /// When each process in `map` was started by this panel.
    since: HashMap<String, Instant>,
    /// The last measure of each server folder: when, and bytes.
    disk: HashMap<String, (Instant, u64)>,
}

impl Registry {
    pub fn get(&self, server: &str) -> Option<Arc<ManagedProcess>> {
        self.lock().map.get(server).cloned()
    }

    /// How long the server has been running, as far as this panel knows.
    pub fn uptime(&self, server: &str) -> Option<u64> {
        let inner = self.lock();
        inner.map.get(server).filter(|p| p.is_running())?;
        Some(inner.since.get(server)?.elapsed().as_secs())
    }

    /// Bytes under `folder`, measured at most once a minute per server.
    pub fn disk_used(&self, server: &str, folder: &std::path::Path) -> u64 {
        if let Some((at, bytes)) = self.lock().disk.get(server) {
            if at.elapsed() < Duration::from_secs(60) {
                return *bytes;
            }
        }
        let bytes = folder_bytes(folder);
        let measured = (Instant::now(), bytes);
        self.lock().disk.insert(server.to_string(), measured);
        bytes
    }

    /// Every running server with its process id.
    pub fn running(&self) -> Vec<(String, u32)> {
        let inner = self.lock();
        let pid = |p: &Arc<ManagedProcess>| match p.state() {
            // 0: run by the agent, so there is no process here to sample.
            ProcState::Running { pid } if pid != 0 => Some(pid),
            _ => None,
        };
        inner
            .map
            .iter()
            .filter_map(|(id, p)| Some((id.clone(), pid(p)?)))
            .collect()
    }

    /// Every running server the agent service runs, which has no process id
    /// here: its CPU and memory are asked of the agent.
    pub fn remote_running(&self) -> Vec<String> {
        let inner = self.lock();
        inner
            .map
            .iter()
            .filter(|(_, p)| matches!(p.state(), ProcState::Running { pid: 0 }))
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn remove(&self, server: &str) -> Option<Arc<ManagedProcess>> {
        self.lock().map.remove(server)
    }

    /// Starts the server unless it is already running or a job forbids it.
    /// The lock is held across the checks and the spawn, so two requests
    /// cannot both start it. Must be called inside the Tokio runtime.
    pub fn start(
        &self,
        cfg: &RuntimeConfig,
        s: &Server,
        launch: Option<&LaunchConfig>,
    ) -> Result<Arc<ManagedProcess>, RunError> {
        let mut inner = self.lock();
        if let Some(job) = inner.jobs.get(&s.id).filter(|j| j.blocks_start()) {
            return Err(RunError::Busy(*job));
        }
        if inner.map.get(&s.id).is_some_and(|p| p.is_running()) {
            return Err(RunError::AlreadyRunning);
        }
        let spec = launch_spec(cfg, s, launch)?;
        let settings = SupervisorConfig::default();
        let p = match self.service.get() {
            Some(agent) => {
                let server = AgentServer::new(agent.clone(), &s.id, &spec, &s.limits)
                    .map_err(|e| RunError::Spawn(std::io::Error::other(e)))?;
                ManagedProcess::remote(server, spec.stop.clone(), spec.stop_timeout, &settings)
            }
            None => ManagedProcess::spawn(&spec, &s.limits, &settings).map_err(RunError::Spawn)?,
        };
        let p = Arc::new(p);
        inner.map.insert(s.id.clone(), p.clone());
        inner.since.insert(s.id.clone(), Instant::now());
        Ok(p)
    }

    /// Marks the server as busy with `job` and hands back its current
    /// process, if any. `Err` names the job already under way. From here
    /// until [`Registry::end_job`], `start` refuses if the job forbids it.
    pub fn begin_job(&self, server: &str, job: Job) -> Result<Option<Arc<ManagedProcess>>, Job> {
        let mut inner = self.lock();
        if let Some(running) = inner.jobs.get(server) {
            return Err(*running);
        }
        inner.jobs.insert(server.to_string(), job);
        Ok(inner.map.get(server).cloned())
    }

    pub fn end_job(&self, server: &str) {
        self.lock().jobs.remove(server);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Adds up file sizes. Links are not followed, since a server can make them,
/// and the walk stops after enough entries to bound the work.
fn folder_bytes(folder: &std::path::Path) -> u64 {
    let (mut total, mut left, mut queue) = (0u64, 200_000u32, vec![folder.to_path_buf()]);
    while let Some(dir) = queue.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            left = match left.checked_sub(1) {
                Some(left) => left,
                None => return total,
            };
            match entry.metadata() {
                Ok(m) if m.is_dir() => queue.push(entry.path()),
                Ok(m) if m.is_file() => total = total.saturating_add(m.len()),
                _ => {}
            }
        }
    }
    total
}

pub(crate) fn state_json(p: Option<&ManagedProcess>) -> Value {
    match p.map(ManagedProcess::state) {
        Some(ProcState::Running { pid }) => json!({ "state": "running", "pid": pid }),
        Some(ProcState::Exited { code }) => json!({ "state": "stopped", "code": code }),
        None => json!({ "state": "stopped", "code": null }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exosphere_core::limits::ServerLimits;

    fn server(id: &str) -> Server {
        Server {
            id: id.into(),
            name: id.into(),
            kind: ServerKind::Custom,
            owner_id: None,
            limits: ServerLimits {
                memory_mib: 512,
                cpu_cores: 1,
                disk_gib: 1,
            },
            created_at: 0,
            description: String::new(),
        }
    }

    #[test]
    fn a_server_with_a_job_cannot_start_and_has_one_job_at_a_time() {
        let reg = Registry::default();
        let cfg = RuntimeConfig::new(std::env::temp_dir().join("exosphere-no-such-root"));
        assert!(reg.begin_job("a", Job::Reinstall).unwrap().is_none());
        assert!(matches!(
            reg.begin_job("a", Job::Backup),
            Err(Job::Reinstall)
        ));
        // Other servers are unaffected.
        assert!(reg.begin_job("b", Job::Restore).is_ok());
        // The refusal comes before anything about the host is looked at.
        assert!(matches!(
            reg.start(&cfg, &server("a"), None),
            Err(RunError::Busy(Job::Reinstall))
        ));
        assert!(matches!(
            reg.start(&cfg, &server("b"), None),
            Err(RunError::Busy(Job::Restore))
        ));
        reg.end_job("a");
        assert!(matches!(
            reg.start(&cfg, &server("a"), None),
            Err(RunError::NotStartable(_))
        ));
        assert!(reg.begin_job("a", Job::Reinstall).is_ok(), "free again");
    }

    #[test]
    fn making_a_backup_does_not_stop_the_server_from_starting() {
        let reg = Registry::default();
        let cfg = RuntimeConfig::new(std::env::temp_dir().join("exosphere-no-such-root"));
        assert!(reg.begin_job("a", Job::Backup).is_ok());
        assert!(matches!(
            reg.start(&cfg, &server("a"), None),
            Err(RunError::NotStartable(_))
        ));
    }
}
