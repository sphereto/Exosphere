// SPDX-License-Identifier: AGPL-3.0-only
//! Inbound firewall rules for server ports.
//!
//! The agent opens one rule per (server, port, protocol) and nothing else. The
//! rule's name is built from a validated server id, a port and a protocol (see
//! `ServerId::firewall_rule`), and the backend refuses any other name, so no
//! command can touch a rule that Exosphere did not make.
//!
//! The Windows backend runs `netsh advfirewall`. **It has never been compiled
//! or run on Windows** (UNVERIFIED). The argument lists it uses are built by
//! plain functions below, which are tested on every platform.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use exosphere_core::agent::Proto;

#[derive(Debug, PartialEq, Eq)]
pub enum FirewallError {
    /// This platform has no firewall backend.
    Unsupported,
    Failed(String),
}

/// What the agent needs from the host's firewall.
pub trait Firewall: Send + Sync {
    /// Makes sure exactly one inbound "allow" rule with this name exists for
    /// `port` and `proto`. Repeating the call is safe.
    fn open(&self, rule: &str, port: u16, proto: Proto) -> Result<(), FirewallError>;
    /// Removes the rule. A rule that is already gone is not an error.
    fn close(&self, rule: &str) -> Result<(), FirewallError>;
}

/// True only for names `ServerId::firewall_rule` can produce:
/// `exosphere-<id>-<port>-<tcp|udp>`.
pub fn is_exosphere_rule(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("exosphere-") else {
        return false;
    };
    let ok_chars = rest
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let (head, proto) = match rest.rsplit_once('-') {
        Some(x) => x,
        None => return false,
    };
    let (id_part, port) = match head.rsplit_once('-') {
        Some(x) => x,
        None => return false,
    };
    ok_chars
        && name.len() <= 64
        && matches!(proto, "tcp" | "udp")
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && !id_part.is_empty()
}

/// Arguments for `netsh` (no shell is involved; each item is one argument).
pub fn netsh_show(rule: &str) -> Vec<String> {
    args(&[
        "advfirewall",
        "firewall",
        "show",
        "rule",
        &format!("name={rule}"),
    ])
}

pub fn netsh_delete(rule: &str) -> Vec<String> {
    args(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={rule}"),
    ])
}

pub fn netsh_add(rule: &str, port: u16, proto: Proto) -> Vec<String> {
    let proto = match proto {
        Proto::Tcp => "TCP",
        Proto::Udp => "UDP",
    };
    args(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={rule}"),
        "dir=in",
        "action=allow",
        "enable=yes",
        "profile=any",
        &format!("protocol={proto}"),
        &format!("localport={port}"),
    ])
}

/// The one rule for the panel's own port. It is not a name
/// `is_exosphere_rule` accepts, so no server command can reach it.
pub const PANEL_RULE: &str = "Exosphere-panel";
/// The second rule, for the certificate check on port 80. Something only
/// listens there while the panel is ordering a certificate.
pub const PANEL_HTTP_RULE: &str = "Exosphere-panel-http";

/// Lets other PCs reach the panel's public port. Private and domain networks
/// only: a PC that sits on a public network (a cafe, say) stays closed.
pub fn netsh_add_panel(port: u16) -> Vec<String> {
    netsh_add_private(PANEL_RULE, port)
}

/// As `netsh_add_panel`, for `PANEL_HTTP_RULE`.
pub fn netsh_add_panel_http(port: u16) -> Vec<String> {
    netsh_add_private(PANEL_HTTP_RULE, port)
}

fn netsh_add_private(rule: &str, port: u16) -> Vec<String> {
    args(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={rule}"),
        "dir=in",
        "action=allow",
        "enable=yes",
        "profile=private,domain",
        "protocol=TCP",
        &format!("localport={port}"),
    ])
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// For platforms without a backend: every call says so.
pub struct UnsupportedFirewall;

impl Firewall for UnsupportedFirewall {
    fn open(&self, _: &str, _: u16, _: Proto) -> Result<(), FirewallError> {
        Err(FirewallError::Unsupported)
    }
    fn close(&self, _: &str) -> Result<(), FirewallError> {
        Err(FirewallError::Unsupported)
    }
}

/// The backend `LocalAgent::new` uses on this platform.
pub fn platform_firewall() -> Arc<dyn Firewall> {
    #[cfg(windows)]
    {
        Arc::new(NetshFirewall)
    }
    #[cfg(not(windows))]
    {
        Arc::new(UnsupportedFirewall)
    }
}

/// Windows Firewall through `netsh advfirewall`. UNVERIFIED: never compiled or
/// run on Windows. The program is `%SystemRoot%\System32\netsh.exe` by full
/// path, not looked up on `PATH`, because the agent runs elevated.
#[cfg(windows)]
pub struct NetshFirewall;

#[cfg(windows)]
impl NetshFirewall {
    fn run(args: &[String]) -> Result<bool, FirewallError> {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let exe = std::path::Path::new(&root)
            .join("System32")
            .join("netsh.exe");
        std::process::Command::new(exe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map(|o| o.status.success())
            .map_err(|e| FirewallError::Failed(format!("cannot run netsh: {e}")))
    }

    // `show rule` exits 0 when a rule matches and non-zero when none does. The
    // exit code is used, never the text, because the text is translated.
    fn exists(rule: &str) -> Result<bool, FirewallError> {
        Self::run(&netsh_show(rule))
    }

    /// Allows inbound TCP to the panel's port. Repeating replaces both of the
    /// panel's rules, so call `open_panel_http` after this.
    pub fn open_panel(port: u16) -> Result<(), FirewallError> {
        Self::close_panel()?;
        Self::add(&netsh_add_panel(port))
    }

    /// Allows the certificate check in, on port 80.
    pub fn open_panel_http(port: u16) -> Result<(), FirewallError> {
        Self::remove(PANEL_HTTP_RULE)?;
        Self::add(&netsh_add_panel_http(port))
    }

    /// Removes the panel's rules. One that is already gone is not an error.
    pub fn close_panel() -> Result<(), FirewallError> {
        Self::remove(PANEL_RULE)?;
        Self::remove(PANEL_HTTP_RULE)
    }

    fn add(command: &[String]) -> Result<(), FirewallError> {
        if Self::run(command)? {
            Ok(())
        } else {
            Err(FirewallError::Failed("netsh could not add the rule".into()))
        }
    }

    fn remove(rule: &str) -> Result<(), FirewallError> {
        if !Self::exists(rule)? {
            return Ok(());
        }
        if Self::run(&netsh_delete(rule))? {
            Ok(())
        } else {
            Err(FirewallError::Failed(
                "netsh could not delete the rule".into(),
            ))
        }
    }
}

#[cfg(windows)]
impl Firewall for NetshFirewall {
    fn open(&self, rule: &str, port: u16, proto: Proto) -> Result<(), FirewallError> {
        if !is_exosphere_rule(rule) {
            return Err(FirewallError::Failed("not an Exosphere rule name".into()));
        }
        // Drop any earlier copy first so repeating never stacks duplicates.
        if Self::exists(rule)? && !Self::run(&netsh_delete(rule))? {
            return Err(FirewallError::Failed("could not replace the rule".into()));
        }
        if Self::run(&netsh_add(rule, port, proto))? {
            Ok(())
        } else {
            Err(FirewallError::Failed("netsh could not add the rule".into()))
        }
    }

    fn close(&self, rule: &str) -> Result<(), FirewallError> {
        if !is_exosphere_rule(rule) {
            return Err(FirewallError::Failed("not an Exosphere rule name".into()));
        }
        if !Self::exists(rule)? {
            return Ok(());
        }
        if Self::run(&netsh_delete(rule))? {
            Ok(())
        } else {
            Err(FirewallError::Failed(
                "netsh could not delete the rule".into(),
            ))
        }
    }
}

/// A firewall that keeps its rules in memory. For tests.
#[derive(Default)]
pub struct MemoryFirewall {
    rules: Mutex<BTreeMap<String, (u16, Proto)>>,
}

impl MemoryFirewall {
    pub fn new() -> Self {
        Self::default()
    }

    /// The rules that are open now: name, port, protocol.
    pub fn rules(&self) -> Vec<(String, u16, Proto)> {
        self.lock()
            .iter()
            .map(|(n, (p, pr))| (n.clone(), *p, *pr))
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, (u16, Proto)>> {
        self.rules.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Firewall for MemoryFirewall {
    fn open(&self, rule: &str, port: u16, proto: Proto) -> Result<(), FirewallError> {
        if !is_exosphere_rule(rule) {
            return Err(FirewallError::Failed("not an Exosphere rule name".into()));
        }
        self.lock().insert(rule.to_string(), (port, proto));
        Ok(())
    }

    fn close(&self, rule: &str) -> Result<(), FirewallError> {
        if !is_exosphere_rule(rule) {
            return Err(FirewallError::Failed("not an Exosphere rule name".into()));
        }
        self.lock().remove(rule);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exosphere_core::agent::ServerId;

    #[test]
    fn only_names_the_panel_makes_count_as_ours() {
        let made = ServerId::new("smp")
            .unwrap()
            .firewall_rule(25565, Proto::Tcp);
        assert!(is_exosphere_rule(&made));
        assert!(is_exosphere_rule(
            &ServerId::new("0123456789abcdef")
                .unwrap()
                .firewall_rule(65535, Proto::Udp)
        ));
        for bad in [
            "",
            "exosphere-",
            "exosphere-smp",
            "exosphere-smp-25565",
            "exosphere--25565-tcp",
            "exosphere-smp-x-tcp",
            "exosphere-smp-25565-icmp",
            "Exosphere-smp-25565-tcp",
            "other-smp-25565-tcp",
            "exosphere-smp-25565-tcp ",
            "exosphere-smp 25565-tcp",
            "exosphere-smp-25565-tcp\"",
            "exosphere-smp-25565-tcp,remoteip=any",
            "All",
            "exosphere-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-1-tcp",
        ] {
            assert!(!is_exosphere_rule(bad), "{bad:?}");
        }
    }

    #[test]
    fn netsh_arguments_are_exact() {
        assert_eq!(
            netsh_add("exosphere-smp-25565-tcp", 25565, Proto::Tcp),
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=exosphere-smp-25565-tcp",
                "dir=in",
                "action=allow",
                "enable=yes",
                "profile=any",
                "protocol=TCP",
                "localport=25565"
            ]
        );
        assert!(netsh_add("exosphere-b-19132-udp", 19132, Proto::Udp)
            .contains(&"protocol=UDP".to_string()));
        assert_eq!(
            netsh_delete("exosphere-smp-25565-tcp"),
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=exosphere-smp-25565-tcp"
            ]
        );
        assert_eq!(
            netsh_show("exosphere-smp-25565-tcp")[2],
            "show",
            "the existence check never changes anything"
        );
    }

    #[test]
    fn the_panel_rule_is_apart_from_the_server_rules() {
        assert!(!is_exosphere_rule(PANEL_RULE));
        assert!(!is_exosphere_rule(PANEL_HTTP_RULE));
        let http = netsh_add_panel_http(80).join(" ");
        assert!(http.contains("name=Exosphere-panel-http") && http.contains("localport=80"));
        assert!(MemoryFirewall::new()
            .open(PANEL_RULE, 8080, Proto::Tcp)
            .is_err());
        assert!(MemoryFirewall::new().close(PANEL_RULE).is_err());
        assert_eq!(
            netsh_add_panel(8080),
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Exosphere-panel",
                "dir=in",
                "action=allow",
                "enable=yes",
                "profile=private,domain",
                "protocol=TCP",
                "localport=8080"
            ]
        );
    }

    #[test]
    fn the_memory_firewall_refuses_foreign_names_and_repeats_safely() {
        let f = MemoryFirewall::new();
        assert!(f.open("Remote Desktop", 3389, Proto::Tcp).is_err());
        assert!(f.close("Remote Desktop").is_err());
        f.open("exosphere-smp-25565-tcp", 25565, Proto::Tcp)
            .unwrap();
        f.open("exosphere-smp-25565-tcp", 25565, Proto::Tcp)
            .unwrap();
        assert_eq!(f.rules().len(), 1);
        f.close("exosphere-smp-25565-tcp").unwrap();
        f.close("exosphere-smp-25565-tcp").unwrap();
        assert!(f.rules().is_empty());
    }
}
