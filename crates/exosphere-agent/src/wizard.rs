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
    /// Open the public port in Windows Firewall for other PCs. Off unless asked.
    pub open_firewall: bool,
    /// Certificate and private key (PEM files) for HTTPS on the public door.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Domain to get a Let's Encrypt certificate for, set only once its terms
    /// were accepted. Never together with `tls`.
    pub acme: Option<String>,
    /// A website or email address, which PaperMC requires of whoever downloads
    /// Paper. Without it the panel does not offer Paper.
    pub contact: Option<String>,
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
        open_firewall: false,
        tls: None,
        acme: None,
        contact: None,
    }
}

/// The Java the wizard offers to install: Temurin 21, the long-term release.
/// Current Minecraft needs 21, and older versions run on it too.
pub const JAVA_PACKAGE: &str = "EclipseAdoptium.Temurin.21.JDK";

/// What `winget` is given to install it, without asking anything.
pub fn winget_install_args() -> Vec<String> {
    [
        "install",
        "--id",
        JAVA_PACKAGE,
        "--exact",
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements",
    ]
    .map(String::from)
    .to_vec()
}

/// The major version in the name of a Java install folder: `jdk-21.0.4.7-hotspot`
/// is 21, `jdk-17.0.9` is 17, `jre1.8.0_391` is 8 (Java 8 calls itself 1.8).
pub fn java_major(folder: &str) -> Option<u32> {
    let start = folder.find(|c: char| c.is_ascii_digit())?;
    let mut numbers = folder[start..]
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty())
        .map(|n| n.parse::<u32>().ok());
    let first = numbers.next()??;
    if first == 1 {
        numbers.next()?
    } else {
        Some(first)
    }
}

/// Asks whether to install Java, for a PC that has none. Anything but a yes is
/// a no, so Enter alone installs nothing.
pub fn ask_install_java(input: &mut impl BufRead, out: &mut impl Write) -> io::Result<bool> {
    writeln!(
        out,
        "\nJava was not found. Minecraft servers need it. It can be installed now with the Windows package manager (Eclipse Temurin 21)."
    )?;
    write!(out, "Install Java now (yes/no) [no]: ")?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(yes_no(answer.trim()).unwrap_or(false))
}

/// The port of an address such as `0.0.0.0:8080`.
pub fn port_of(addr: &str) -> Option<u16> {
    addr.parse::<SocketAddr>().ok().map(|a| a.port())
}

/// True when other PCs could connect to this address.
fn reaches_others(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .is_ok_and(|a| !a.ip().is_loopback())
}

pub fn describe(p: &Plan) -> String {
    let https = p.tls.is_some() || p.acme.is_some();
    let scheme = if https { "https" } else { "http" };
    let mut text = format!(
        "  Servers folder   {}\n  Memory for servers  {} MiB (the PC keeps {} MiB)\n  CPU cores        {}\n  Disk             {} GiB\n  Java             {}\n  Users open       {scheme}://{}\n  Administrator    http://{} (this PC only)\n",
        p.data_root.display(),
        p.memory_mib,
        p.reserved_mib,
        p.cpu_cores,
        p.disk_gib,
        p.java.as_ref().map_or("not found: add it later".into(), |j| j.display().to_string()),
        p.public,
        p.admin,
    );
    if let Some((cert, _)) = &p.tls {
        text += &format!("  HTTPS            certificate {}\n", cert.display());
    }
    if let Some(domain) = &p.acme {
        text += &format!(
            "  HTTPS            free certificate from Let's Encrypt for {domain}; port 80 must reach this PC\n"
        );
    }
    if let (true, Some(port)) = (p.open_firewall, port_of(&p.public)) {
        let check = if p.acme.is_some() {
            " and port 80 for the certificate check"
        } else {
            ""
        };
        text += &format!(
            "  Firewall         opens port {port} for other PCs{check} (private and domain networks)\n"
        );
    }
    text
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

fn yes_no(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => Err("answer yes or no".into()),
    }
}

/// A full path to a PEM file that holds what the question is about.
fn pem_file(marker: &'static str, what: &'static str) -> impl Fn(&str) -> Result<PathBuf, String> {
    move |s| {
        let path = full_path(s)?;
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if text.contains(marker) {
            Ok(path)
        } else {
            Err(format!(
                "that file holds no {what} (a PEM file is expected)"
            ))
        }
    }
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
    (p.open_firewall, p.tls, p.acme) = (false, None, None);
    // Both questions matter only when other PCs can connect at all.
    if let (true, Some(port)) = (reaches_others(&p.public), port_of(&p.public)) {
        p.open_firewall = field(
            i,
            o,
            &format!("Open port {port} in Windows Firewall so other PCs can connect (yes/no)"),
            "yes",
            yes_no,
        )?;
        let domain = field(
            i,
            o,
            "Domain name pointing here, for a free Let's Encrypt HTTPS certificate (empty to skip)",
            "",
            |s| {
                let s = s.to_ascii_lowercase();
                if s.is_empty() {
                    Ok(None)
                } else if exosphere_core::valid_domain(&s) {
                    Ok(Some(s))
                } else {
                    Err("a name such as panel.example.com, without http:// or a port".into())
                }
            },
        )?;
        if let Some(domain) = domain {
            let accepted = field(
                i,
                o,
                "Do you accept Let's Encrypt's terms, at https://letsencrypt.org/repository/ (yes/no)",
                "no",
                yes_no,
            )?;
            p.acme = accepted.then_some(domain);
        }
        if p.acme.is_some() {
            return ask_contact(p, i, o);
        }
        let cert = field(
            i,
            o,
            "HTTPS certificate file (PEM with the full chain, empty for plain HTTP)",
            "",
            |s| {
                if s.is_empty() {
                    Ok(None)
                } else {
                    pem_file("BEGIN CERTIFICATE", "certificate")(s).map(Some)
                }
            },
        )?;
        if let Some(cert) = cert {
            let key = field(
                i,
                o,
                "HTTPS private key file (PEM)",
                "",
                pem_file("PRIVATE KEY", "private key"),
            )?;
            p.tls = Some((cert, key));
        }
    }
    ask_contact(p, i, o)
}

fn ask_contact(mut p: Plan, i: &mut impl BufRead, o: &mut impl Write) -> io::Result<Plan> {
    p.contact = field(
        i,
        o,
        "Website or email for PaperMC's download service (empty to leave Paper out)",
        "",
        |s| {
            if s.is_empty() {
                Ok(None)
            } else if exosphere_core::valid_contact(s) {
                Ok(Some(s.to_string()))
            } else {
                Err("a website or an email address, with no spaces".into())
            }
        },
    )?;
    Ok(p)
}

/// What follows `exosphere-agent.exe` to install the services: the agent's own
/// options, then `--` and the panel's.
pub fn install_args(p: &Plan, panel_exe: &Path) -> Vec<String> {
    let path = |p: &Path| p.display().to_string();
    let mut args: Vec<String> = vec![
        "install-panel".into(),
        "--data-root".into(),
        path(&p.data_root),
        "--state-dir".into(),
        path(&p.state_dir),
        "--grant".into(),
        path(&p.backups_dir),
        "--panel-exe".into(),
        path(panel_exe),
    ];
    if let Some(ports) = &p.ports {
        args.extend(["--ports".into(), ports.clone()]);
    }
    if let Some(java) = &p.java {
        args.extend(["--runtime".into(), format!("java={}", java.display())]);
    }
    if let (true, Some(port)) = (p.open_firewall, port_of(&p.public)) {
        args.extend(["--open-port".into(), port.to_string()]);
    }
    if p.open_firewall && p.acme.is_some() {
        args.extend(["--open-http-port".into(), "80".into()]);
    }
    if let Some((cert, key)) = &p.tls {
        args.extend([
            "--tls-cert".into(),
            path(cert),
            "--tls-key".into(),
            path(key),
        ]);
    }
    args.push("--".into());
    args.extend(panel_args(p));
    args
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
    if let Some(domain) = &p.acme {
        args.extend([
            "--acme-domain".into(),
            domain.clone(),
            "--acme-accept-terms".into(),
        ]);
    }
    if let Some(contact) = &p.contact {
        args.extend(["--contact".into(), contact.clone()]);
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
        // Folder: kept. Memory: "lots" is refused, then 4096. Rest: kept, the
        // firewall question included, and no certificate.
        let answers = "\nlots\n4096\n\n\n\n\n0.0.0.0:9000\n\n\n\n\n";
        let p = ask(suggest(&machine()), &mut answers.as_bytes(), &mut out).unwrap();
        assert_eq!(p.memory_mib, 4096);
        assert_eq!(p.cpu_cores, 8);
        assert_eq!(p.public, "0.0.0.0:9000");
        assert!(p.open_firewall && p.tls.is_none());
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

    /// Answers for everything before the address: all kept.
    const KEEP: &str = "\n\n\n\n\n\n";

    fn pem(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn a_panel_only_this_pc_can_reach_gets_no_questions_and_no_rule() {
        let mut p = suggest(&machine());
        (p.open_firewall, p.tls) = (true, Some(("c".into(), "k".into())));
        let answers = format!("{KEEP}127.0.0.1:9000\n\n");
        let p = ask(p, &mut answers.as_bytes(), &mut Vec::new()).unwrap();
        assert!(!p.open_firewall && p.tls.is_none());
        let args = install_args(&p, Path::new("/x/exosphere-panel.exe")).join(" ");
        assert!(!args.contains("--open-port") && !args.contains("--tls-cert"));
    }

    #[test]
    fn the_firewall_can_be_declined_and_https_is_checked_before_it_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let cert = pem(dir.path(), "c.pem", "-----BEGIN CERTIFICATE-----\nAA\n");
        let key = pem(dir.path(), "k.pem", "-----BEGIN PRIVATE KEY-----\nAA\n");
        let notes = pem(dir.path(), "n.txt", "hello");
        // Firewall: no. Certificate: a note file is refused, a missing one
        // is refused, then the real one. Key: the certificate is refused, then
        // the real one.
        let answers = format!(
            "{KEEP}0.0.0.0:443\nno\n\n{}\n{}\n{}\n{}\n{}\n\n",
            notes.display(),
            dir.path().join("missing.pem").display(),
            cert.display(),
            cert.display(),
            key.display(),
        );
        let mut out = Vec::new();
        let p = ask(suggest(&machine()), &mut answers.as_bytes(), &mut out).unwrap();
        assert!(!p.open_firewall);
        assert_eq!(p.tls, Some((cert, key)));
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("holds no certificate") && out.contains("cannot read"));
        assert!(out.contains("holds no private key"));
        let shown = describe(&p);
        assert!(shown.contains("https://0.0.0.0:443") && !shown.contains("Firewall"));
    }

    #[test]
    fn the_installer_is_told_the_port_and_the_certificate() {
        let mut p = suggest(&machine());
        p.public = "0.0.0.0:8443".into();
        p.open_firewall = true;
        p.tls = Some((PathBuf::from("/t/c.pem"), PathBuf::from("/t/k.pem")));
        let args = install_args(&p, Path::new("/x/exosphere-panel.exe"));
        let dashes = args.iter().position(|a| a == "--").unwrap();
        let mine = args[..dashes].join(" ");
        assert!(mine.starts_with("install-panel --data-root"));
        assert!(mine.contains("--open-port 8443"));
        assert!(mine.contains("--tls-cert /t/c.pem --tls-key /t/k.pem"));
        // The certificate options are the agent's: it copies the files into
        // the panel's own folder and gives the panel the new paths.
        let theirs = args[dashes + 1..].join(" ");
        assert!(theirs.contains("--public 0.0.0.0:8443") && !theirs.contains("--tls"));
        assert!(describe(&p).contains("opens port 8443"));
        assert_eq!(port_of("0.0.0.0:8443"), Some(8443));
        assert_eq!(port_of("nonsense"), None);
    }

    #[test]
    fn a_free_certificate_needs_a_domain_and_a_yes_to_the_terms() {
        // Firewall yes. An address is refused as a name; the name is taken in
        // lower case; then the terms.
        let answers = format!("{KEEP}0.0.0.0:443\nyes\n203.0.113.5\nPanel.Example.com\nyes\n\n");
        let mut out = Vec::new();
        let p = ask(suggest(&machine()), &mut answers.as_bytes(), &mut out).unwrap();
        assert_eq!(p.acme.as_deref(), Some("panel.example.com"));
        assert!(p.tls.is_none());
        let args = install_args(&p, Path::new("/x/exosphere-panel.exe")).join(" ");
        assert!(args.contains("--open-port 443") && args.contains("--open-http-port 80"));
        assert!(args.contains("--acme-domain panel.example.com --acme-accept-terms"));
        let shown = describe(&p);
        assert!(shown.contains("https://0.0.0.0:443") && shown.contains("port 80"));

        // Terms not accepted (the default): the certificate files are asked for.
        let answers = format!("{KEEP}0.0.0.0:443\nyes\npanel.example.com\n\n\n\n");
        let p = ask(
            suggest(&machine()),
            &mut answers.as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(p.acme.is_none() && p.tls.is_none());
        let args = install_args(&p, Path::new("/x/exosphere-panel.exe")).join(" ");
        assert!(!args.contains("--acme") && !args.contains("--open-http-port"));
    }

    #[test]
    fn quick_setup_changes_nothing_about_the_network() {
        let p = suggest(&machine());
        assert!(!p.open_firewall && p.tls.is_none());
        let args = install_args(&p, Path::new("/x/exosphere-panel.exe")).join(" ");
        assert!(!args.contains("--open-port") && !args.contains("--tls"));
        assert!(describe(&p).contains("http://127.0.0.1:8080"));
    }

    #[test]
    fn java_folders_are_compared_by_their_version_not_their_spelling() {
        assert_eq!(java_major("jdk-21.0.4.7-hotspot"), Some(21));
        assert_eq!(java_major("jdk-17.0.9.9-hotspot"), Some(17));
        assert_eq!(java_major("jre1.8.0_391"), Some(8));
        assert_eq!(java_major("jdk1.8.0_202"), Some(8));
        assert_eq!(java_major("zulu21.34.19-ca-jdk21.0.3-win_x64"), Some(21));
        assert_eq!(java_major("microsoft-jdk-17"), Some(17));
        assert_eq!(java_major("jdk-latest"), None);
        // Text order would put 8 above 21; the version does not.
        assert!(java_major("jdk-21.0.4") > java_major("jdk1.8.0_202"));
        assert!("jdk1.8.0_202" > "jdk-21.0.4");
    }

    #[test]
    fn installing_java_is_only_done_when_asked_for() {
        let ask = |answer: &str| {
            let mut out = Vec::new();
            let yes = ask_install_java(&mut answer.as_bytes(), &mut out).unwrap();
            assert!(String::from_utf8(out)
                .unwrap()
                .contains("Java was not found"));
            yes
        };
        assert!(ask("yes\n") && ask("Y\n"));
        assert!(!ask("\n") && !ask("no\n") && !ask("what?\n") && !ask(""));
        let args = winget_install_args().join(" ");
        assert!(args.starts_with("install --id EclipseAdoptium.Temurin.21.JDK --exact"));
        assert!(args.contains("--silent") && args.contains("--accept-package-agreements"));
    }

    #[test]
    fn the_contact_for_paper_is_optional_and_checked() {
        // A wrong one is asked for again.
        let answers = format!("{KEEP}127.0.0.1:9000\nnot a site\nme@example.org\n");
        let p = ask(
            suggest(&machine()),
            &mut answers.as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(p.contact.as_deref(), Some("me@example.org"));
        let args = panel_args(&p).join(" ");
        assert!(args.contains("--contact me@example.org"));
        let none = suggest(&machine());
        assert!(none.contact.is_none() && !panel_args(&none).join(" ").contains("--contact"));
    }
}
