// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed command list the web service may send to the elevated agent.
//!
//! The agent is the only part with admin rights, so it accepts nothing but the
//! commands below, validates every field against its own policy (loaded from
//! the agent's configuration on the host, never from the web service), and
//! refuses the rest. Notably there is no "run this program" command: programs
//! are named runtimes the host admin registered, or files inside the server's
//! own folder.

use std::fmt;
use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::limits::ServerLimits;
use crate::sandbox;

/// Windows local account names are limited to 20 characters; the account is
/// `exo-` plus the id, so ids are at most 16.
const MAX_ID_LEN: usize = 16;

/// Identifies one server. Lowercase letters, digits and `-`, 1 to 16 characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServerId(String);

impl ServerId {
    pub fn new(s: &str) -> Result<Self, ProtocolError> {
        let ok_len = (1..=MAX_ID_LEN).contains(&s.len());
        let ok_chars = s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let ok_edges = !s.starts_with('-') && !s.ends_with('-');
        if ok_len && ok_chars && ok_edges {
            Ok(Self(s.to_string()))
        } else {
            Err(ProtocolError::BadServerId(s.to_string()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The Windows local account this server runs as.
    pub fn account_name(&self) -> String {
        format!("exo-{}", self.0)
    }

    /// Name of the firewall rule for one port of this server.
    pub fn firewall_rule(&self, port: u16, proto: Proto) -> String {
        format!("exosphere-{}-{}-{}", self.0, port, proto)
    }
}

impl TryFrom<String> for ServerId {
    type Error = ProtocolError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        ServerId::new(&s)
    }
}

impl From<ServerId> for String {
    fn from(id: ServerId) -> String {
        id.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        })
    }
}

/// What to run. Never a free-form path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgramRef {
    /// A runtime the host admin registered with the agent, for example `java-21`.
    Runtime { name: String },
    /// A file inside the server's own folder, for example `bedrock_server.exe`.
    ServerFile { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AgentCommand {
    /// Create the local account for a server (no interactive logon, no admin rights).
    CreateServerAccount {
        server_id: ServerId,
    },
    RemoveServerAccount {
        server_id: ServerId,
    },
    /// Create the server's folder and give only its account (and the agent) access.
    PrepareFolder {
        server_id: ServerId,
    },
    StartProcess {
        server_id: ServerId,
        program: ProgramRef,
        args: Vec<String>,
        env: Vec<(String, String)>,
        limits: ServerLimits,
        /// The console line that stops this server politely (Minecraft:
        /// `stop`). With it the agent can stop the server cleanly when the
        /// agent itself stops; without it the server is ended.
        #[serde(default)]
        stop_line: Option<String>,
    },
    /// `kill: false` stops politely first; `kill: true` ends the whole process tree.
    StopProcess {
        server_id: ServerId,
        kill: bool,
    },
    /// One line typed into a running server's console.
    SendInput {
        server_id: ServerId,
        line: String,
    },
    /// Console output from a position returned by the previous read (or 0).
    ReadConsole {
        server_id: ServerId,
        since: u64,
    },
    /// Deletes the server's folder and everything in it. Refused while the
    /// server runs. A folder that is already gone is not an error.
    RemoveServerFolder {
        server_id: ServerId,
    },
    /// How much CPU and memory the server's program and everything it started
    /// use now. Answered with `Done` when there is no reading yet.
    ReadStats {
        server_id: ServerId,
    },
    OpenFirewallPort {
        server_id: ServerId,
        port: u16,
        proto: Proto,
    },
    CloseFirewallPort {
        server_id: ServerId,
        port: u16,
        proto: Proto,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("server id must be 1-16 characters of a-z, 0-9 and '-', not starting or ending with '-': {0:?}")]
    BadServerId(String),
    #[error("port {0} is not in the allowed port list")]
    PortNotAllowed(u16),
    #[error("runtime name {0:?} is not valid")]
    BadRuntimeName(String),
    #[error("program path is not a safe path inside the server folder: {0:?}")]
    BadProgramPath(String),
    #[error("too many arguments (limit {0})")]
    TooManyArgs(usize),
    #[error("an argument is too long or contains a NUL byte")]
    BadArg,
    #[error("too many environment variables (limit {0})")]
    TooManyEnv(usize),
    #[error("environment variable {0:?} is not valid")]
    BadEnv(String),
    #[error("invalid port list: {0}")]
    BadPortList(String),
}

/// Ports servers may use, set by the host admin in the agent's configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortPolicy(Vec<RangeInclusive<u16>>);

impl PortPolicy {
    /// Parses the text shown on the Host resources screen, for example
    /// `2456, 7777, 19132, 25565-25599, 27015, 28015`.
    pub fn parse(text: &str) -> Result<Self, ProtocolError> {
        let mut ranges = Vec::new();
        for part in text.split([',', ' ', '\n', '\t']).filter(|p| !p.is_empty()) {
            let bad = || ProtocolError::BadPortList(part.to_string());
            let (lo, hi) = match part.split_once('-') {
                Some((a, b)) => (
                    a.parse::<u16>().map_err(|_| bad())?,
                    b.parse::<u16>().map_err(|_| bad())?,
                ),
                None => {
                    let p = part.parse::<u16>().map_err(|_| bad())?;
                    (p, p)
                }
            };
            if lo == 0 || lo > hi {
                return Err(bad());
            }
            ranges.push(lo..=hi);
        }
        Ok(Self(ranges))
    }

    pub fn allows(&self, port: u16) -> bool {
        self.0.iter().any(|r| r.contains(&port))
    }
}

/// Limits and allow-lists the agent applies to every command.
#[derive(Debug, Clone)]
pub struct AgentPolicy {
    pub ports: PortPolicy,
    pub max_args: usize,
    pub max_arg_len: usize,
    pub max_env: usize,
}

impl AgentPolicy {
    pub fn new(ports: PortPolicy) -> Self {
        Self {
            ports,
            max_args: 64,
            max_arg_len: 4096,
            max_env: 64,
        }
    }
}

impl AgentCommand {
    pub fn validate(&self, policy: &AgentPolicy) -> Result<(), ProtocolError> {
        match self {
            AgentCommand::CreateServerAccount { .. }
            | AgentCommand::RemoveServerAccount { .. }
            | AgentCommand::PrepareFolder { .. }
            | AgentCommand::StopProcess { .. }
            | AgentCommand::ReadConsole { .. }
            | AgentCommand::RemoveServerFolder { .. }
            | AgentCommand::ReadStats { .. } => Ok(()),
            AgentCommand::SendInput { line, .. } => {
                if line.len() > policy.max_arg_len || line.contains(['\0', '\r', '\n']) {
                    return Err(ProtocolError::BadArg);
                }
                Ok(())
            }
            AgentCommand::OpenFirewallPort { port, .. }
            | AgentCommand::CloseFirewallPort { port, .. } => {
                if policy.ports.allows(*port) {
                    Ok(())
                } else {
                    Err(ProtocolError::PortNotAllowed(*port))
                }
            }
            AgentCommand::StartProcess {
                program,
                args,
                env,
                stop_line,
                ..
            } => {
                validate_program(program)?;
                if stop_line
                    .as_ref()
                    .is_some_and(|l| l.len() > policy.max_arg_len || l.contains(['\0', '\r', '\n']))
                {
                    return Err(ProtocolError::BadArg);
                }
                if args.len() > policy.max_args {
                    return Err(ProtocolError::TooManyArgs(policy.max_args));
                }
                if args
                    .iter()
                    .any(|a| a.len() > policy.max_arg_len || a.contains('\0'))
                {
                    return Err(ProtocolError::BadArg);
                }
                if env.len() > policy.max_env {
                    return Err(ProtocolError::TooManyEnv(policy.max_env));
                }
                for (name, value) in env {
                    let name_ok = !name.is_empty()
                        && name.len() <= 128
                        && !name.starts_with(|c: char| c.is_ascii_digit())
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    if !name_ok || value.len() > 32 * 1024 || value.contains('\0') {
                        return Err(ProtocolError::BadEnv(name.clone()));
                    }
                }
                Ok(())
            }
        }
    }
}

fn validate_program(p: &ProgramRef) -> Result<(), ProtocolError> {
    match p {
        ProgramRef::Runtime { name } => {
            let ok = !name.is_empty()
                && name.len() <= 32
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
                && !name.starts_with('.');
            if ok {
                Ok(())
            } else {
                Err(ProtocolError::BadRuntimeName(name.clone()))
            }
        }
        ProgramRef::ServerFile { path } => match sandbox::clean_relative(path) {
            Ok(parts) if !parts.is_empty() => Ok(()),
            _ => Err(ProtocolError::BadProgramPath(path.clone())),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> ServerId {
        ServerId::new(s).unwrap()
    }

    fn policy() -> AgentPolicy {
        AgentPolicy::new(PortPolicy::parse("2456, 7777, 19132, 25565-25599, 27015, 28015").unwrap())
    }

    fn start(program: ProgramRef, args: Vec<&str>, env: Vec<(&str, &str)>) -> AgentCommand {
        AgentCommand::StartProcess {
            server_id: id("survival"),
            program,
            args: args.into_iter().map(String::from).collect(),
            env: env
                .into_iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
            limits: ServerLimits {
                memory_mib: 2048,
                cpu_cores: 2,
                disk_gib: 10,
            },
            stop_line: None,
        }
    }

    #[test]
    fn server_ids() {
        for ok in ["a", "survival", "smp-2", "0123456789abcdef"] {
            assert!(ServerId::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Survival",
            "-a",
            "a-",
            "has space",
            "dots.dots",
            "0123456789abcdefg",
            "a/b",
            "ü",
        ] {
            assert!(ServerId::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn account_names_fit_windows_limit_of_20() {
        assert_eq!(id("survival").account_name(), "exo-survival");
        assert_eq!(id("0123456789abcdef").account_name().len(), 20);
    }

    #[test]
    fn firewall_rule_names_are_stable() {
        assert_eq!(
            id("smp").firewall_rule(25565, Proto::Tcp),
            "exosphere-smp-25565-tcp"
        );
    }

    #[test]
    fn port_list_from_the_host_resources_screen() {
        let p = PortPolicy::parse("2456, 7777, 19132, 25565-25599, 27015, 28015").unwrap();
        for ok in [2456, 7777, 19132, 25565, 25580, 25599, 27015, 28015] {
            assert!(p.allows(ok), "{ok}");
        }
        for no in [22, 80, 443, 3389, 25564, 25600, 65535] {
            assert!(!p.allows(no), "{no}");
        }
    }

    #[test]
    fn bad_port_lists_are_refused() {
        for bad in ["0", "70000", "a", "10-5", "1-", "-5", "1--2"] {
            assert!(PortPolicy::parse(bad).is_err(), "{bad:?}");
        }
        assert!(!PortPolicy::parse("").unwrap().allows(25565));
    }

    #[test]
    fn firewall_ports_must_be_in_policy() {
        let open = |port| AgentCommand::OpenFirewallPort {
            server_id: id("smp"),
            port,
            proto: Proto::Tcp,
        };
        assert_eq!(open(25565).validate(&policy()), Ok(()));
        assert_eq!(
            open(3389).validate(&policy()),
            Err(ProtocolError::PortNotAllowed(3389))
        );
        let close = AgentCommand::CloseFirewallPort {
            server_id: id("smp"),
            port: 445,
            proto: Proto::Udp,
        };
        assert_eq!(
            close.validate(&policy()),
            Err(ProtocolError::PortNotAllowed(445))
        );
    }

    #[test]
    fn programs_are_named_runtimes_or_files_in_the_server_folder() {
        let ok = |p| start(p, vec![], vec![]).validate(&policy());
        assert_eq!(
            ok(ProgramRef::Runtime {
                name: "java-21".into()
            }),
            Ok(())
        );
        assert_eq!(
            ok(ProgramRef::ServerFile {
                path: "bedrock_server.exe".into()
            }),
            Ok(())
        );

        for bad in [r"C:\Windows\System32\cmd.exe", "../cmd.exe", "", "/"] {
            assert!(
                matches!(
                    ok(ProgramRef::ServerFile { path: bad.into() }),
                    Err(ProtocolError::BadProgramPath(_))
                ),
                "{bad:?}"
            );
        }
        for bad in ["", "Java", "../java", r"c:\java", ".hidden", "a b"] {
            assert!(
                matches!(
                    ok(ProgramRef::Runtime { name: bad.into() }),
                    Err(ProtocolError::BadRuntimeName(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn args_and_env_are_bounded() {
        let rt = || ProgramRef::Runtime {
            name: "java-21".into(),
        };
        let p = policy();
        assert_eq!(
            start(
                rt(),
                vec!["-jar", "server.jar"],
                vec![("LOG_LEVEL", "info")]
            )
            .validate(&p),
            Ok(())
        );
        assert_eq!(
            start(rt(), vec!["a\0b"], vec![]).validate(&p),
            Err(ProtocolError::BadArg)
        );
        assert_eq!(
            start(rt(), vec![&"x".repeat(5000)], vec![]).validate(&p),
            Err(ProtocolError::BadArg)
        );
        assert!(matches!(
            start(rt(), vec!["a"; 65], vec![]).validate(&p),
            Err(ProtocolError::TooManyArgs(64))
        ));
        for bad in ["", "1A", "A=B", "A B", "A\0"] {
            assert!(
                matches!(
                    start(rt(), vec![], vec![(bad, "v")]).validate(&p),
                    Err(ProtocolError::BadEnv(_))
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            start(rt(), vec![], vec![("A", "v\0")]).validate(&p),
            Err(ProtocolError::BadEnv(_))
        ));
    }

    #[test]
    fn commands_round_trip_as_json_and_bad_ids_fail_to_parse() {
        let cmd = start(
            ProgramRef::Runtime {
                name: "java-21".into(),
            },
            vec!["-jar", "server.jar"],
            vec![],
        );
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains(r#""cmd":"start_process""#), "{json}");
        assert_eq!(serde_json::from_str::<AgentCommand>(&json).unwrap(), cmd);

        let bad = r#"{"cmd":"stop_process","server_id":"../etc","kill":true}"#;
        assert!(serde_json::from_str::<AgentCommand>(bad).is_err());
        // Unknown commands are refused outright: there is no "run this program".
        assert!(
            serde_json::from_str::<AgentCommand>(r#"{"cmd":"run","program":"cmd.exe"}"#).is_err()
        );
    }

    #[test]
    fn a_stop_line_is_one_short_line_or_absent() {
        let policy = AgentPolicy::new(PortPolicy::default());
        let with = |line: Option<&str>| match start(
            ProgramRef::Runtime {
                name: "java".into(),
            },
            vec![],
            vec![],
        ) {
            AgentCommand::StartProcess {
                server_id,
                program,
                args,
                env,
                limits,
                ..
            } => AgentCommand::StartProcess {
                server_id,
                program,
                args,
                env,
                limits,
                stop_line: line.map(String::from),
            },
            _ => unreachable!(),
        };
        assert!(with(None).validate(&policy).is_ok());
        assert!(with(Some("stop")).validate(&policy).is_ok());
        for bad in [
            "two\nlines",
            "ends\r",
            "nul\0",
            &"x".repeat(policy.max_arg_len + 1),
        ] {
            assert!(with(Some(bad)).validate(&policy).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_start_without_a_stop_line_still_reads() {
        let with = match start(
            ProgramRef::Runtime {
                name: "java".into(),
            },
            vec![],
            vec![],
        ) {
            AgentCommand::StartProcess {
                server_id,
                program,
                args,
                env,
                limits,
                ..
            } => AgentCommand::StartProcess {
                server_id,
                program,
                args,
                env,
                limits,
                stop_line: Some("stop".into()),
            },
            _ => unreachable!(),
        };
        let json = serde_json::to_string(&with).unwrap();
        assert!(json.contains(r#""stop_line":"stop""#), "{json}");
        assert_eq!(serde_json::from_str::<AgentCommand>(&json).unwrap(), with);
        // What a sender that does not know the field sends.
        let old = json.replace(r#","stop_line":"stop""#, "");
        assert!(!old.contains("stop_line"), "{old}");
        match serde_json::from_str::<AgentCommand>(&old).unwrap() {
            AgentCommand::StartProcess { stop_line, .. } => assert_eq!(stop_line, None),
            other => panic!("{other:?}"),
        }
    }
}
