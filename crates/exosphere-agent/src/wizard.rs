// SPDX-License-Identifier: AGPL-3.0-only
//! The questions and defaults of `exosphere-setup`, apart from Windows.

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use exosphere_core::agent::PortPolicy;

/// What the installer found out about this PC.
pub struct Machine {
    pub ram_mib: u64,
    pub cores: u32,
    pub free_gib: u64,
    pub java: Option<PathBuf>,
    pub system_drive: PathBuf,
    pub program_data: PathBuf,
}

pub struct Plan {
    pub data_root: PathBuf,
    pub backups_dir: PathBuf,
    /// The panel's database and key: locked to the panel's own account.
    pub state_dir: PathBuf,
    pub db: PathBuf,
    pub ports: Option<String>,
    pub memory_mib: u64,
    pub reserved_mib: u64,
    pub cpu_cores: u32,
    pub disk_gib: u64,
    pub java: Option<PathBuf>,
    pub public: String,
    pub admin: String,
}

/// Quick setup: sensible for a PC that does other things too.
pub fn suggest(m: &Machine) -> Plan {
    let base = m.system_drive.join("Exosphere");
    let state = m.program_data.join("Exosphere-panel");
    Plan {
        data_root: base.join("servers"),
        backups_dir: base.join("backups"),
        state_dir: state.clone(),
        db: state.join("panel.db"),
        ports: None,
        memory_mib: m.ram_mib * 3 / 4,
        reserved_mib: (m.ram_mib / 4).min(1024),
        cpu_cores: m.cores,
        disk_gib: m.free_gib * 8 / 10,
        java: m.java.clone(),
        public: "127.0.0.1:8080".into(),
        admin: "127.0.0.1:8745".into(),
    }
}

pub fn describe(p: &Plan) -> String {
    format!(
        "  Servers folder   {}\n  Memory for servers  {} MiB (the PC keeps {} MiB)\n  CPU cores        {}\n  Disk             {} GiB\n  Java             {}\n  Users open       http://{}\n  Administrator    http://{} (this PC only)\n",
        p.data_root.display(),
        p.memory_mib,
        p.reserved_mib,
        p.cpu_cores,
        p.disk_gib,
        p.java.as_ref().map_or("not found: add it later".into(), |j| j.display().to_string()),
        p.public,
        p.admin,
    )
}

fn field<T>(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    default: &str,
    parse: impl Fn(&str) -> Result<T, String>,
) -> io::Result<T> {
    for _ in 0..3 {
        write!(out, "{label} [{default}]: ")?;
        out.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim();
        match parse(if line.is_empty() { default } else { line }) {
            Ok(v) => return Ok(v),
            Err(why) => writeln!(out, "  {why}")?,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("no usable answer for: {label}"),
    ))
}

fn number<T: std::str::FromStr + PartialOrd + From<u8>>(s: &str) -> Result<T, String> {
    s.parse::<T>()
        .ok()
        .filter(|n| *n >= T::from(1))
        .ok_or_else(|| "give a whole number, 1 or more".to_string())
}

fn full_path(s: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(s);
    p.is_absolute()
        .then_some(p)
        .ok_or_else(|| "give the full path, such as C:\\Exosphere".into())
}

/// Advanced setup: every choice, with the quick answer as the default.
pub fn ask(mut p: Plan, input: &mut impl BufRead, out: &mut impl Write) -> io::Result<Plan> {
    let (i, o) = (input, out);
    p.data_root = field(
        i,
        o,
        "Servers folder",
        &p.data_root.to_string_lossy(),
        full_path,
    )?;
    p.backups_dir = p.data_root.with_file_name("backups");
    p.memory_mib = field(
        i,
        o,
        "Memory for servers (MiB)",
        &p.memory_mib.to_string(),
        number::<u64>,
    )?;
    p.cpu_cores = field(
        i,
        o,
        "CPU cores for servers",
        &p.cpu_cores.to_string(),
        number::<u32>,
    )?;
    p.disk_gib = field(
        i,
        o,
        "Disk for servers (GiB)",
        &p.disk_gib.to_string(),
        number::<u64>,
    )?;
    let java = p
        .java
        .as_ref()
        .map_or(String::new(), |j| j.to_string_lossy().into());
    let java = field(
        i,
        o,
        "Java (full path to java.exe, empty for none)",
        &java,
        |s| {
            if s.is_empty() {
                Ok(None)
            } else {
                full_path(s).map(Some)
            }
        },
    )?;
    p.java = java;
    let ports = field(
        i,
        o,
        "Game ports (such as 25565-25664, empty for the default)",
        "",
        |s| {
            if s.is_empty() {
                return Ok(None);
            }
            PortPolicy::parse(s)
                .map(|_| Some(s.to_string()))
                .map_err(|e| e.to_string())
        },
    )?;
    p.ports = ports;
    p.public = field(i, o, "Address users connect to", &p.public, |s| {
        s.parse::<SocketAddr>()
            .map(|_| s.to_string())
            .map_err(|_| "such as 127.0.0.1:8080, or 0.0.0.0:8080 to let others in".into())
    })?;
    Ok(p)
}

/// The panel's own options, as they follow `--` in `install-panel`.
pub fn panel_args(p: &Plan) -> Vec<String> {
    let path = |p: &Path| p.display().to_string();
    let mut args: Vec<String> = [
        ("--db", path(&p.db)),
        ("--data-dir", path(&p.data_root)),
        ("--backups-dir", path(&p.backups_dir)),
        ("--memory-mib", p.memory_mib.to_string()),
        ("--reserved-mib", p.reserved_mib.to_string()),
        ("--cpu-cores", p.cpu_cores.to_string()),
        ("--disk-gib", p.disk_gib.to_string()),
        ("--public", p.public.clone()),
        ("--admin", p.admin.clone()),
    ]
    .into_iter()
    .flat_map(|(name, value)| [name.to_string(), value])
    .collect();
    args.push("--agent-service".into());
    if let Some(j) = &p.java {
        args.extend(["--java".into(), path(j)]);
    }
    if let Some(ports) = &p.ports {
        args.extend(["--ports".into(), ports.clone()]);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> Machine {
        Machine {
            ram_mib: 16384,
            cores: 8,
            free_gib: 500,
            java: None,
            // Absolute on every system, as the questions require.
            system_drive: std::env::temp_dir(),
            program_data: std::env::temp_dir().join("data"),
        }
    }

    #[test]
    fn quick_setup_leaves_room_for_the_pc() {
        let p = suggest(&machine());
        assert_eq!(
            (p.memory_mib, p.reserved_mib, p.disk_gib),
            (12288, 1024, 400)
        );
        let small = suggest(&Machine {
            ram_mib: 2048,
            ..machine()
        });
        assert_eq!((small.memory_mib, small.reserved_mib), (1536, 512));
    }

    #[test]
    fn advanced_setup_keeps_defaults_and_asks_again_on_a_bad_answer() {
        let mut out = Vec::new();
        // Folder: kept. Memory: "lots" is refused, then 4096. Rest: kept.
        let answers = "\nlots\n4096\n\n\n\n\n0.0.0.0:9000\n";
        let p = ask(suggest(&machine()), &mut answers.as_bytes(), &mut out).unwrap();
        assert_eq!(p.memory_mib, 4096);
        assert_eq!(p.cpu_cores, 8);
        assert_eq!(p.public, "0.0.0.0:9000");
        assert!(String::from_utf8(out).unwrap().contains("whole number"));
        assert!(ask(
            suggest(&machine()),
            &mut "x\nx\nx\n".as_bytes(),
            &mut Vec::new()
        )
        .is_err());
    }

    #[test]
    fn the_panel_is_given_the_choices() {
        let mut p = suggest(&machine());
        p.java = Some(PathBuf::from("/j/java.exe"));
        p.ports = Some("25565-25570".into());
        let args = panel_args(&p).join(" ");
        assert!(args.contains("--agent-service") && args.contains("--memory-mib 12288"));
        assert!(args.contains("--java /j/java.exe") && args.contains("--ports 25565-25570"));
        assert!(p.db.starts_with(&p.state_dir));
    }
}
