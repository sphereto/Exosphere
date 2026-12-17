// SPDX-License-Identifier: AGPL-3.0-only
//! The agent as a Windows service.
//!
//! ```text
//! exosphere-agent install --data-root C:\exo\servers --panel-sid S-1-5-21-... [--ports 25565-25664]
//! exosphere-agent check        (run as the panel's account)
//! exosphere-agent uninstall
//! ```

#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match windows::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("exosphere-agent: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("exosphere-agent: the agent service exists only on Windows");
    std::process::ExitCode::FAILURE
}
