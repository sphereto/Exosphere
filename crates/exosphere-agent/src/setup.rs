// SPDX-License-Identifier: AGPL-3.0-only
//! The installer with a wizard. Run as administrator, from the folder that
//! holds `exosphere-agent.exe` and `exosphere-panel.exe`.
//!
//! ```text
//! exosphere-setup              quick setup: a few questions, sensible defaults
//! exosphere-setup --advanced   every choice, including the firewall and HTTPS
//! ```
//! `--unattended` takes the quick answers; the administrator then comes from
//! EXO_SETUP_USER and EXO_SETUP_PASSWORD. `--no-launch` leaves out creating the
//! administrator and opening the browser.

#[cfg(windows)]
mod setup_windows;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match setup_windows::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\nSetup stopped: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("exosphere-setup: this installer is for Windows");
    std::process::ExitCode::FAILURE
}
