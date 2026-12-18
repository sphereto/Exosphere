// SPDX-License-Identifier: AGPL-3.0-only
//! Runs one server process: starts it from a [`exosphere_core::launch::LaunchSpec`],
//! keeps its console, writes commands to it, stops it cleanly (or ends the
//! whole process tree), and applies resource limits where the OS supports them.

mod console;
mod platform;
mod process;

#[cfg(windows)]
pub use platform::Isolation;

pub use console::{Console, ConsoleLine, Stream};
pub use process::{ManagedProcess, ProcState, Remote, SendError, StopOutcome, SupervisorConfig};
