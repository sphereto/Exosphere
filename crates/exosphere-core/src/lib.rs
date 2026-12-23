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

/// Whether `s` can be the name on a public certificate: a DNS name with a dot,
/// in ASCII (an international name is written in its `xn--` form). Not an IP
/// address and not a wildcard.
pub fn valid_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    s.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

#[cfg(test)]
mod domain_tests {
    use super::valid_domain;

    #[test]
    fn only_names_a_certificate_can_be_issued_for() {
        for ok in [
            "panel.example.com",
            "a-b.example.co",
            "xn--bcher-kva.example",
        ] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in [
            "",
            "localhost",
            "203.0.113.5",
            "*.example.com",
            "example.com.",
            "-a.example.com",
            "a b.example.com",
            "https://example.com",
            "example.com:443",
        ] {
            assert!(!valid_domain(bad), "{bad}");
        }
    }
}
