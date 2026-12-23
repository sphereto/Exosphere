// SPDX-License-Identifier: AGPL-3.0-only
//! The web service's link to the elevated agent.
//!
//! Callers hold an [`AgentLink`] and send it fixed [`AgentCommand`]s. The only
//! implementation that does real work is [`LocalAgent`], which runs in the
//! agent's own process and applies the agent's [`AgentPolicy`] to every
//! command before doing anything. [`MemoryAgent`] is a test double.
//!
//! `PrepareFolder` (without the Windows ACL step) and the two firewall
//! commands are implemented so far (see `docs/AGENT.md`). Everything else returns
//! [`AgentError::Unsupported`] once validation has passed.

mod accounts;
mod firewall;
mod keyfile;
mod launch;
mod local;
mod memory;
mod pipe;
mod processes;
mod service;
mod stats;
mod wire;
pub mod wizard;

pub use accounts::{platform_accounts, Accounts, MemoryAccounts};
#[cfg(windows)]
pub use firewall::NetshFirewall;
pub use firewall::{
    is_exosphere_rule, netsh_add, netsh_add_panel, netsh_add_panel_http, netsh_delete, netsh_show,
    platform_firewall, Firewall, FirewallError, MemoryFirewall, UnsupportedFirewall,
    PANEL_HTTP_RULE, PANEL_RULE,
};
pub use keyfile::{create_or_load_key, is_sid, load_key};
pub use launch::quote;
#[cfg(windows)]
pub use launch::{launch, AccountSpawner, Child, Running};
pub use local::{remove_tree, LocalAgent};
pub use memory::MemoryAgent;
pub use pipe::Timed;
#[cfg(windows)]
pub use pipe::{connect_pipe, PipeServer};
pub use processes::{Process, Spawned, Spawner, StopAll};
pub use service::{
    service_agent, service_dir, tls_files, PANEL_SERVICE_NAME, PIPE_NAME, SERVICE_NAME,
};
pub use stats::{tree_usage, Sampler, Usage};
pub use wire::{serve, Key, RemoteAgent};

use std::path::PathBuf;

use exosphere_core::agent::{AgentCommand, ProtocolError};
use thiserror::Error;

/// What the agent did for a command that succeeded.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentReply {
    Done,
    /// The server's folder exists. `acl_applied` says whether access was
    /// restricted to the server's account and the agent; it is `false` until
    /// the Windows implementation exists.
    FolderReady {
        path: PathBuf,
        acl_applied: bool,
    },
    /// The answer to `ReadConsole`. `next` is where to read from next.
    Console {
        text: String,
        next: u64,
        running: bool,
        exit: Option<u32>,
    },
    /// The answer to `ReadStats` when there is a reading: percent of one core
    /// (200 is two busy cores) and bytes of memory.
    Stats {
        cpu: f32,
        memory: u64,
    },
}

#[derive(Debug, Error)]
pub enum AgentError {
    /// The command failed the agent's own validation. Nothing was done.
    #[error("refused: {0}")]
    Refused(ProtocolError),
    /// The command is valid but this agent does not implement it yet.
    #[error("{0}")]
    Unsupported(&'static str),
    /// The command was accepted but carrying it out failed.
    #[error("failed: {0}")]
    Failed(String),
}

/// A way to send commands to the agent. `send` blocks until the agent replies.
pub trait AgentLink: Send + Sync {
    fn send(&self, cmd: &AgentCommand) -> Result<AgentReply, AgentError>;
}
