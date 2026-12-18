// SPDX-License-Identifier: AGPL-3.0-only
//! Where the agent service is found, and the panel's link to it.

use std::path::PathBuf;
use std::sync::Arc;

use crate::AgentLink;

pub const SERVICE_NAME: &str = "ExosphereAgent";
pub const PANEL_SERVICE_NAME: &str = "ExospherePanel";
pub const PIPE_NAME: &str = r"\\.\pipe\exosphere-agent";

/// The folder only the service and administrators can change.
pub fn service_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("Exosphere")
}

/// The panel's link to the installed service.
#[cfg(windows)]
pub fn service_agent() -> Result<Arc<dyn AgentLink>, String> {
    let path = service_dir().join("agent.key");
    let key = crate::load_key(&path).map_err(|e| {
        format!(
            "cannot read {} ({e}). Is the {SERVICE_NAME} service installed and running?",
            path.display()
        )
    })?;
    Ok(Arc::new(crate::RemoteAgent {
        connect: || crate::connect_pipe(PIPE_NAME),
        key,
    }))
}

#[cfg(not(windows))]
pub fn service_agent() -> Result<Arc<dyn AgentLink>, String> {
    Err("the agent service exists only on Windows".into())
}
