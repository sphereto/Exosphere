// SPDX-License-Identifier: AGPL-3.0-only
//! Exosphere Panel core: the rules that do not depend on the operating system.
//!
//! - [`perm`]: roles and the fine-grained permission checkboxes
//! - [`sandbox`]: rules that keep file paths inside a server's own folder
//! - [`limits`]: per-server resource limits and the host budget
//! - [`launch`]: how each server type is started and stopped
//! - [`agent`]: the fixed command list the web service may send to the elevated agent

pub mod agent;
pub mod launch;
pub mod limits;
pub mod perm;
pub mod sandbox;
