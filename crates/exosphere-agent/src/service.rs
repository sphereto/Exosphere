// SPDX-License-Identifier: AGPL-3.0-only
//! Where the agent service is found, and the panel's link to it.

use std::path::{Path, PathBuf};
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

/// Where `install-panel --tls-cert` and `--tls-key` keep the panel's certificate
/// and key: in its own state folder, which only its account can open. A tool
/// that renews the certificate writes the new files to the same two names.
pub fn tls_files(state: &Path) -> (PathBuf, PathBuf) {
    (state.join("fullchain.pem"), state.join("privkey.pem"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_certificate_lives_in_the_panels_own_folder() {
        let (cert, key) = tls_files(Path::new("state"));
        assert_eq!(cert, Path::new("state").join("fullchain.pem"));
        assert_eq!(key, Path::new("state").join("privkey.pem"));
    }
}
