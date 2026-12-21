// SPDX-License-Identifier: AGPL-3.0-only
//! The agent that runs in the elevated process itself.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use exosphere_core::agent::{AgentCommand, AgentPolicy, ServerId};

use crate::accounts::Accounts;
use crate::firewall::{platform_firewall, Firewall, FirewallError};
use crate::processes::{Processes, Spawner, StopAll};
use crate::stats::Sampler;
use crate::{AgentError, AgentLink, AgentReply};

/// Validates every command against the agent's policy, then carries out the
/// ones that are implemented. The only paths it ever touches are
/// Deletes a folder and everything in it. A link inside it is removed, never
/// followed. A folder that is already gone is fine. Windows can hold a file
/// open for a moment after its program ends, so it tries a few times.
pub fn remove_tree(path: &std::path::Path) -> std::io::Result<()> {
    let mut last = None;
    for attempt in 0..8 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(250));
        }
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one attempt was made"))
}

/// `data_root/<server id>`, built from a validated [`ServerId`].
pub struct LocalAgent {
    policy: AgentPolicy,
    data_root: PathBuf,
    firewall: Arc<dyn Firewall>,
    accounts: Option<Arc<dyn Accounts>>,
    processes: Option<Processes>,
    /// Made when the first reading is asked for.
    sampler: Mutex<Option<Sampler>>,
    stats_every: Duration,
}

impl LocalAgent {
    /// Uses this platform's firewall backend: Windows Firewall on Windows
    /// (unverified), and none elsewhere, where the firewall commands return
    /// `Unsupported`.
    pub fn new(policy: AgentPolicy, data_root: PathBuf) -> Self {
        Self::with_firewall(policy, data_root, platform_firewall())
    }

    pub fn with_firewall(
        policy: AgentPolicy,
        data_root: PathBuf,
        firewall: Arc<dyn Firewall>,
    ) -> Self {
        Self {
            policy,
            data_root,
            firewall,
            accounts: None,
            processes: None,
            sampler: Mutex::new(None),
            stats_every: Duration::from_secs(2),
        }
    }

    /// Stops every server it runs, politely where it can, for when the agent
    /// itself is stopping: see `Processes::stop_all`. Nothing starts after it.
    pub fn stop_all(&self, grace: Duration) -> StopAll {
        self.processes
            .as_ref()
            .map_or_else(StopAll::default, |p| p.stop_all(grace))
    }

    /// How often the system's process list is read again for `ReadStats`.
    /// The default is two seconds, so servers asked about in one round share a
    /// reading; tests use `Duration::ZERO`.
    pub fn with_stats_interval(mut self, every: Duration) -> Self {
        self.stats_every = every;
        self
    }

    /// No accounts are managed unless a backend is given here, so nothing
    /// creates real ones by accident.
    pub fn with_accounts(mut self, accounts: Arc<dyn Accounts>) -> Self {
        self.accounts = Some(accounts);
        self
    }

    fn processes(&self, missing: &'static str) -> Result<&Processes, AgentError> {
        self.processes
            .as_ref()
            .ok_or(AgentError::Unsupported(missing))
    }

    /// Without one the agent cannot run servers.
    pub fn with_spawner(mut self, spawner: Arc<dyn Spawner>) -> Self {
        self.processes = Some(Processes::new(spawner));
        self
    }

    fn accounts(&self) -> Result<&dyn Accounts, AgentError> {
        self.accounts
            .as_deref()
            .ok_or(AgentError::Unsupported("no accounts backend is set up"))
    }

    fn prepare_folder(&self, id: &ServerId) -> Result<AgentReply, AgentError> {
        fs::create_dir_all(&self.data_root)
            .map_err(|e| failed("cannot create the data folder", &e))?;
        let root = fs::canonicalize(&self.data_root)
            .map_err(|e| failed("cannot resolve the data folder", &e))?;
        let target = root.join(id.as_str());

        match fs::symlink_metadata(&target) {
            Ok(meta) => check_real_dir(&target, &meta)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&target) {
                Ok(()) => {}
                // Someone made it between the check and now: accept only a real directory.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&target)
                        .map_err(|e| failed("cannot inspect the server folder", &e))?;
                    check_real_dir(&target, &meta)?;
                }
                Err(e) => return Err(failed("cannot create the server folder", &e)),
            },
            Err(e) => return Err(failed("cannot inspect the server folder", &e)),
        }

        // The folder must resolve to exactly data_root/<id>, nowhere else.
        let resolved = fs::canonicalize(&target)
            .map_err(|e| failed("cannot resolve the server folder", &e))?;
        if resolved != target || resolved.parent() != Some(root.as_path()) {
            return Err(AgentError::Failed(
                "the server folder is not directly inside the data folder".into(),
            ));
        }

        // Only `CreateServerAccount` restricts access.
        Ok(AgentReply::FolderReady {
            path: resolved,
            acl_applied: false,
        })
    }
}

impl AgentLink for LocalAgent {
    fn send(&self, cmd: &AgentCommand) -> Result<AgentReply, AgentError> {
        cmd.validate(&self.policy).map_err(AgentError::Refused)?;
        match cmd {
            AgentCommand::PrepareFolder { server_id } => self.prepare_folder(server_id),
            AgentCommand::CreateServerAccount { server_id } => {
                let accounts = self.accounts()?;
                let AgentReply::FolderReady { path, .. } = self.prepare_folder(server_id)? else {
                    return Err(AgentError::Failed("no server folder".into()));
                };
                accounts
                    .create(&server_id.account_name(), &path)
                    .map_err(AgentError::Failed)?;
                Ok(AgentReply::FolderReady {
                    path,
                    acl_applied: true,
                })
            }
            AgentCommand::RemoveServerAccount { server_id } => {
                if let Some(processes) = &self.processes {
                    processes.kill(server_id);
                }
                self.accounts()?
                    .remove(&server_id.account_name())
                    .map(|()| AgentReply::Done)
                    .map_err(AgentError::Failed)
            }
            AgentCommand::StartProcess {
                server_id,
                program,
                args,
                env,
                limits,
                stop_line,
            } => {
                let processes = self.processes("StartProcess is not implemented yet")?;
                let AgentReply::FolderReady { path, .. } = self.prepare_folder(server_id)? else {
                    return Err(AgentError::Failed("no server folder".into()));
                };
                processes
                    .start(
                        server_id,
                        &path,
                        program,
                        args,
                        env,
                        limits,
                        stop_line.as_deref(),
                    )
                    .map(|()| AgentReply::Done)
                    .map_err(AgentError::Failed)
            }
            AgentCommand::StopProcess { server_id, kill } => {
                let processes = self.processes("StopProcess is not implemented yet")?;
                if !kill {
                    return Err(AgentError::Unsupported(
                        "no polite stop: type the server's stop command, then kill",
                    ));
                }
                processes.kill(server_id);
                Ok(AgentReply::Done)
            }
            AgentCommand::SendInput { server_id, line } => self
                .processes("the console is not available")?
                .input(server_id, line)
                .map(|()| AgentReply::Done)
                .map_err(AgentError::Failed),
            AgentCommand::ReadConsole { server_id, since } => {
                let (text, next, running, exit) = self
                    .processes("the console is not available")?
                    .read(server_id, *since);
                Ok(AgentReply::Console {
                    text,
                    next,
                    running,
                    exit,
                })
            }
            AgentCommand::RemoveServerFolder { server_id } => {
                if self
                    .processes
                    .as_ref()
                    .is_some_and(|p| p.is_running(server_id))
                {
                    return Err(AgentError::Failed("the server is still running".into()));
                }
                // The id is validated, so this is one folder under the root. If
                // it is a link, the link goes and not what it points to.
                let dir = self.data_root.join(server_id.as_str());
                remove_tree(&dir).map_err(|e| {
                    AgentError::Failed(format!("cannot delete {}: {e}", dir.display()))
                })?;
                Ok(AgentReply::Done)
            }
            AgentCommand::ReadStats { server_id } => {
                let processes = self.processes("the server is not running")?;
                let Some(pid) = processes.pid(server_id) else {
                    return Ok(AgentReply::Done);
                };
                let mut sampler = self.sampler.lock().unwrap_or_else(|e| e.into_inner());
                if sampler.is_none() {
                    *sampler = Some(Sampler::new(self.stats_every).map_err(|_| {
                        AgentError::Unsupported("this PC cannot say how busy a program is")
                    })?);
                }
                Ok(match sampler.as_mut().and_then(|s| s.usage(pid)) {
                    Some(u) => AgentReply::Stats {
                        cpu: u.cpu,
                        memory: u.memory,
                    },
                    None => AgentReply::Done,
                })
            }
            AgentCommand::OpenFirewallPort {
                server_id,
                port,
                proto,
            } => self
                .firewall
                .open(&server_id.firewall_rule(*port, *proto), *port, *proto)
                .map(|()| AgentReply::Done)
                .map_err(firewall_error),
            AgentCommand::CloseFirewallPort {
                server_id,
                port,
                proto,
            } => self
                .firewall
                .close(&server_id.firewall_rule(*port, *proto))
                .map(|()| AgentReply::Done)
                .map_err(firewall_error),
        }
    }
}

fn firewall_error(e: FirewallError) -> AgentError {
    match e {
        FirewallError::Unsupported => {
            AgentError::Unsupported("this platform has no firewall backend")
        }
        FirewallError::Failed(why) => AgentError::Failed(why),
    }
}

fn failed(what: &str, e: &io::Error) -> AgentError {
    AgentError::Failed(format!("{what}: {e}"))
}

/// Accepts only a real directory: not a file, symlink, junction or other
/// reparse point.
fn check_real_dir(path: &Path, meta: &fs::Metadata) -> Result<(), AgentError> {
    let ft = meta.file_type();
    if ft.is_symlink() || is_reparse_point(meta) {
        return Err(AgentError::Failed(format!(
            "{} is a link or junction, refusing to use it",
            path.display()
        )));
    }
    if !ft.is_dir() {
        return Err(AgentError::Failed(format!(
            "{} exists and is not a directory",
            path.display()
        )));
    }
    Ok(())
}

/// True for any NTFS reparse point (junctions, mount points, symlinks, cloud
/// placeholders). UNVERIFIED: this Windows branch has not been compiled or run.
#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}
