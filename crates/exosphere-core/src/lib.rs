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

/// Whether `s` can be given to a download service as the way to reach the
/// person running the panel: a website or an email address, short, with nothing
/// in it that could break the request header it goes into.
pub fn valid_contact(s: &str) -> bool {
    (5..=100).contains(&s.len())
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'(' | b')' | b'"' | b'\\'))
}
