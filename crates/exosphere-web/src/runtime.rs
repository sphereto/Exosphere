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

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use exosphere_core::launch::{self, LaunchSpec, StopMethod};
use exosphere_store::{LaunchConfig, Server, ServerKind};
use exosphere_supervisor::{ManagedProcess, ProcState, SupervisorConfig};
use serde_json::{json, Value};

/// File name of the official Bedrock Dedicated Server program.
#[cfg(windows)]
const BEDROCK_PROGRAM: &str = "bedrock_server.exe";
#[cfg(not(windows))]
const BEDROCK_PROGRAM: &str = "bedrock_server";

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
}

impl RuntimeConfig {
    pub fn new(data_root: PathBuf) -> Self {
        Self {
            data_root,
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
    /// The server's files are being reinstalled; it cannot start meanwhile.
    Reinstalling,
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

/// The newest process of each server. A finished process stays listed so its
/// console can still be read; starting again replaces it. A server being
/// reinstalled is marked here too, under the same lock, so a start can never
/// slip in between "stop it" and "prepare its folder".
#[derive(Default)]
pub(crate) struct Registry {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    map: HashMap<String, Arc<ManagedProcess>>,
    reinstalling: HashSet<String>,
}

impl Registry {
    pub fn get(&self, server: &str) -> Option<Arc<ManagedProcess>> {
        self.lock().map.get(server).cloned()
    }

    pub fn remove(&self, server: &str) -> Option<Arc<ManagedProcess>> {
        self.lock().map.remove(server)
    }

    /// Starts the server unless it is already running or being reinstalled.
    /// The lock is held across the checks and the spawn, so two requests
    /// cannot both start it. Must be called inside the Tokio runtime.
    pub fn start(
        &self,
        cfg: &RuntimeConfig,
        s: &Server,
        launch: Option<&LaunchConfig>,
    ) -> Result<Arc<ManagedProcess>, RunError> {
        let mut inner = self.lock();
        if inner.reinstalling.contains(&s.id) {
            return Err(RunError::Reinstalling);
        }
        if inner.map.get(&s.id).is_some_and(|p| p.is_running()) {
            return Err(RunError::AlreadyRunning);
        }
        let spec = launch_spec(cfg, s, launch)?;
        let p = ManagedProcess::spawn(&spec, &s.limits, &SupervisorConfig::default())
            .map_err(RunError::Spawn)?;
        let p = Arc::new(p);
        inner.map.insert(s.id.clone(), p.clone());
        Ok(p)
    }

    /// Marks the server as being reinstalled and hands back its current
    /// process, if any. `Err(())` when a reinstall is already under way. From
    /// here until [`Registry::end_reinstall`], `start` refuses.
    #[allow(clippy::result_unit_err)]
    pub fn begin_reinstall(&self, server: &str) -> Result<Option<Arc<ManagedProcess>>, ()> {
        let mut inner = self.lock();
        if !inner.reinstalling.insert(server.to_string()) {
            return Err(());
        }
        Ok(inner.map.get(server).cloned())
    }

    pub fn end_reinstall(&self, server: &str) {
        self.lock().reinstalling.remove(server);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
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
    fn a_server_being_reinstalled_cannot_start_and_cannot_be_reinstalled_twice() {
        let reg = Registry::default();
        let cfg = RuntimeConfig::new(std::env::temp_dir().join("exosphere-no-such-root"));
        assert!(reg.begin_reinstall("a").unwrap().is_none());
        assert!(reg.begin_reinstall("a").is_err(), "one reinstall at a time");
        // Other servers are unaffected.
        assert!(reg.begin_reinstall("b").is_ok());
        // The refusal comes before anything about the host is looked at.
        assert!(matches!(
            reg.start(&cfg, &server("a"), None),
            Err(RunError::Reinstalling)
        ));
        reg.end_reinstall("a");
        assert!(matches!(
            reg.start(&cfg, &server("a"), None),
            Err(RunError::NotStartable(_))
        ));
        assert!(reg.begin_reinstall("a").is_ok(), "free again after it ends");
    }
}
