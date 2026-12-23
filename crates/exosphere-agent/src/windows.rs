// SPDX-License-Identifier: AGPL-3.0-only
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use exosphere_agent::{
    create_or_load_key, is_sid, launch, platform_accounts, service_agent, service_dir, tls_files,
    AccountSpawner, Accounts, AgentLink, AgentReply, FirewallError, LocalAgent, NetshFirewall,
    PipeServer, Process, Running, StopAll, PANEL_SERVICE_NAME, PIPE_NAME, SERVICE_NAME,
};
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceDependency, ServiceErrorControl,
    ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Options {
    data_root: PathBuf,
    panel_sid: String,
    ports: Option<String>,
    /// `name=path` pairs, such as `java=C:\...\java.exe`.
    runtimes: Vec<String>,
    /// Only for `install-panel`.
    state_dir: Option<PathBuf>,
    grants: Vec<PathBuf>,
    panel_exe: Option<PathBuf>,
    /// Open this port in Windows Firewall for the panel.
    open_port: Option<u16>,
    /// Also open this one, for the certificate check.
    open_http_port: Option<u16>,
    /// Certificate and key for the panel's HTTPS, copied into its own folder.
    tls: Option<(PathBuf, PathBuf)>,
}

fn options(args: &[String], sid_required: bool) -> Result<Options> {
    let (mut data_root, mut panel_sid, mut ports) = (None, None, None);
    let mut runtimes = Vec::new();
    let (mut state_dir, mut grants, mut panel_exe) = (None, Vec::new(), None);
    let (mut open_port, mut tls_cert, mut tls_key) = (None, None, None);
    let mut open_http_port = None;
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err(format!("{} needs a value", pair[0]).into());
        };
        match name.as_str() {
            "--data-root" => data_root = Some(std::path::absolute(value)?),
            "--panel-sid" => panel_sid = Some(value.clone()),
            "--ports" => ports = Some(value.clone()),
            "--state-dir" => state_dir = Some(std::path::absolute(value)?),
            "--grant" => grants.push(std::path::absolute(value)?),
            "--panel-exe" => panel_exe = Some(std::path::absolute(value)?),
            "--open-port" => {
                let port = value.parse::<u16>().ok().filter(|p| *p > 0);
                open_port = Some(port.ok_or("--open-port is a port number, 1 to 65535")?);
            }
            "--open-http-port" => {
                let port = value.parse::<u16>().ok().filter(|p| *p > 0);
                open_http_port = Some(port.ok_or("--open-http-port is a port number, 1 to 65535")?);
            }
            "--tls-cert" => tls_cert = Some(std::path::absolute(value)?),
            "--tls-key" => tls_key = Some(std::path::absolute(value)?),
            "--runtime" => {
                runtime(value)?;
                runtimes.push(value.clone());
            }
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let panel_sid = match panel_sid {
        Some(s) => s,
        None if !sid_required => String::new(),
        None => return Err("--panel-sid is required".into()),
    };
    if sid_required && !is_sid(&panel_sid) {
        return Err("--panel-sid is not a SID (see `whoami /user`)".into());
    }
    let tls = match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };
    Ok(Options {
        data_root: data_root.ok_or("--data-root is required")?,
        panel_sid,
        ports,
        runtimes,
        state_dir,
        grants,
        panel_exe,
        open_port,
        open_http_port,
        tls,
    })
}

fn runtime(pair: &str) -> Result<(String, PathBuf)> {
    let (name, path) = pair.split_once('=').ok_or("--runtime is name=path")?;
    let path = PathBuf::from(path);
    if !path.is_absolute() || !path.is_file() {
        return Err(format!("--runtime {name}: give the full path of the program").into());
    }
    Ok((name.to_string(), path))
}

pub fn run() -> Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("install") => install(&args[1..]),
        Some("install-panel") => install_panel(&args[1..]),
        Some("uninstall") => uninstall(),
        Some("check") => check(),
        Some("selftest") => selftest(Path::new(args.get(1).ok_or("give a log file")?)),
        Some("service") => Ok(service_dispatcher::start(SERVICE_NAME, entry)?),
        Some("panel-service") => Ok(service_dispatcher::start(PANEL_SERVICE_NAME, entry)?),
        _ => Err("use: install, check or uninstall".into()),
    }
}

fn icacls(path: &Path, args: &[&str]) -> Result {
    let exe = format!(r"{}\System32\icacls.exe", std::env::var("SystemRoot")?);
    if Command::new(exe)
        .arg(path)
        .args(args)
        .output()?
        .status
        .success()
    {
        Ok(())
    } else {
        Err(format!("icacls could not restrict {}", path.display()).into())
    }
}

/// Copies the program where only administrators can replace it (it runs as
/// SYSTEM), makes a fresh locked folder for the key, and starts the service.
fn install(args: &[String]) -> Result {
    let o = options(args, true)?;
    install_agent(&o)?;
    Ok(())
}

/// Returns the installed program.
fn install_agent(o: &Options) -> Result<PathBuf> {
    let program = PathBuf::from(std::env::var("ProgramFiles")?).join("Exosphere");
    std::fs::create_dir_all(&program)?;
    let exe = program.join("exosphere-agent.exe");
    copy_program(&std::env::current_exe()?, &exe)?;

    // Anyone may make folders in ProgramData, so never trust one found there.
    let dir = service_dir();
    if dir.symlink_metadata().is_ok() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir(&dir)?;
    let panel = format!("*{}:(OI)(CI)RX", o.panel_sid);
    icacls(&dir, &["/setowner", "*S-1-5-32-544"])?;
    icacls(
        &dir,
        &[
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            &panel,
        ],
    )?;

    let mut launch: Vec<OsString> = vec![
        "service".into(),
        "--data-root".into(),
        o.data_root.clone().into(),
        "--panel-sid".into(),
        o.panel_sid.clone().into(),
    ];
    if let Some(ports) = &o.ports {
        PortPolicy::parse(ports).map_err(|e| format!("--ports: {e}"))?;
        launch.extend(["--ports".into(), ports.into()]);
    }
    for pair in &o.runtimes {
        launch.extend(["--runtime".into(), pair.into()]);
    }
    create_service(SERVICE_NAME, "Exosphere agent", exe.clone(), launch, vec![])?;
    Ok(exe)
}

fn create_service(
    name: &str,
    display: &str,
    exe: PathBuf,
    launch: Vec<OsString>,
    after: Vec<ServiceDependency>,
) -> Result {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let service = manager.create_service(
        &ServiceInfo {
            name: name.into(),
            display_name: display.into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: launch,
            dependencies: after,
            account_name: None,
            account_password: None,
        },
        ServiceAccess::START,
    )?;
    service.start::<&OsStr>(&[])?;
    Ok(())
}

/// A service that was deleted but is still shutting down.
fn marked_for_delete(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(1072))
}

/// Removes both services, and the panel's account if there is one. Returns when
/// they are really gone, so a new install can follow at once.
fn uninstall() -> Result {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let wanted = ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS;
    for name in [PANEL_SERVICE_NAME, SERVICE_NAME] {
        match manager.open_service(name, wanted) {
            Ok(service) => {
                // Already stopped is fine. The panel must be down before the agent.
                let _ = service.stop();
                for _ in 0..60 {
                    let state = service.query_status().map(|s| s.current_state);
                    if matches!(state, Ok(ServiceState::Stopped) | Err(_)) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                match service.delete() {
                    Err(e) if !marked_for_delete(&e) => return Err(e.into()),
                    _ => {}
                }
            }
            Err(e) if name == SERVICE_NAME => return Err(e.into()),
            Err(_) => continue, // the panel was never a service here
        }
        for _ in 0..60 {
            if manager
                .open_service(name, ServiceAccess::QUERY_STATUS)
                .is_err()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    if let Some(accounts) = platform_accounts(None) {
        let _ = accounts.remove(PANEL_ACCOUNT);
    }
    // The rule is only ever made by install-panel; one that is not there is fine.
    let _ = NetshFirewall::close_panel();
    Ok(())
}

/// A program that has only just stopped may stay locked for a moment.
fn copy_program(from: &Path, to: &Path) -> std::io::Result<()> {
    for _ in 0..100 {
        match std::fs::copy(from, to) {
            Err(e) if e.raw_os_error() == Some(32) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            other => return other.map(drop),
        }
    }
    std::fs::copy(from, to).map(drop)
}

const PANEL_ACCOUNT: &str = "exo-panel";

/// The agent service, and the panel as a service that runs as its own limited
/// account. `exosphere-agent install-panel <agent options> --state-dir DIR
/// [--panel-exe FILE] [--grant DIR]... -- <the panel's own options>`
fn install_panel(args: &[String]) -> Result {
    let split = args
        .iter()
        .position(|a| a == "--")
        .ok_or("end these options with --, then the panel's own")?;
    let (mine, panel_args) = (&args[..split], &args[split + 1..]);
    let mut panel_args: Vec<OsString> = panel_args.iter().map(OsString::from).collect();
    let mut o = options(mine, false)?;
    let state = o.state_dir.clone().ok_or("--state-dir is required")?;
    let accounts = platform_accounts(None).ok_or("no accounts here")?;
    std::fs::create_dir_all(&state)?;
    // Makes the account and locks the folder holding the panel's data to it.
    accounts.create(PANEL_ACCOUNT, &state)?;
    o.panel_sid = accounts.sid(PANEL_ACCOUNT)?;
    // The certificate goes into the folder only the panel's account can open, so
    // the panel can read it and nobody else can read the key. Renewals go to the
    // same two names.
    if let Some((cert, key)) = &o.tls {
        let (cert_to, key_to) = tls_files(&state);
        for (from, to) in [(cert, &cert_to), (key, &key_to)] {
            std::fs::copy(from, to).map_err(|e| format!("cannot copy {} ({e})", from.display()))?;
        }
        panel_args.extend([
            "--tls-cert".into(),
            cert_to.into(),
            "--tls-key".into(),
            key_to.into(),
        ]);
    }
    let modify = format!("*{}:(OI)(CI)M", o.panel_sid);
    for path in std::iter::once(&o.data_root).chain(&o.grants) {
        std::fs::create_dir_all(path)?;
        icacls(path, &["/grant", &modify])?;
    }
    let program = PathBuf::from(std::env::var("ProgramFiles")?).join("Exosphere");
    std::fs::create_dir_all(&program)?;
    let source = match &o.panel_exe {
        Some(p) => p.clone(),
        None => std::env::current_exe()?.with_file_name("exosphere-panel.exe"),
    };
    let panel = program.join("exosphere-panel.exe");
    copy_program(&source, &panel).map_err(|e| format!("cannot copy {} ({e})", source.display()))?;
    let agent = install_agent(&o)?;
    let mut launch: Vec<OsString> = vec![
        "panel-service".into(),
        "--panel".into(),
        panel.into(),
        "--dir".into(),
        state.into(),
        "--".into(),
    ];
    launch.extend(panel_args);
    let after = vec![ServiceDependency::Service(SERVICE_NAME.into())];
    create_service(PANEL_SERVICE_NAME, "Exosphere panel", agent, launch, after)?;
    if let Some(port) = o.open_port {
        // The panel works without it, only not from other PCs: say so and go on.
        if let Err(e) = NetshFirewall::open_panel(port) {
            let why = match e {
                FirewallError::Failed(why) => why,
                FirewallError::Unsupported => "this PC has no firewall backend".into(),
            };
            eprintln!(
                "exosphere-agent: the panel is installed, but Windows Firewall was not opened for port {port} ({why}). Allow TCP port {port} yourself to let other PCs in."
            );
        }
    }
    if let Some(port) = o.open_http_port {
        if NetshFirewall::open_panel_http(port).is_err() {
            eprintln!(
                "exosphere-agent: Windows Firewall was not opened for port {port}. Allow TCP port {port} yourself, or no certificate can be issued."
            );
        }
    }
    Ok(())
}

/// How long the panel gets to stop by itself before it is ended. Windows is told
/// to wait a little longer than this (see `STOP_WAIT`).
const PANEL_GRACE: Duration = Duration::from_secs(25);
const STOP_WAIT: Duration = Duration::from_secs(30);
/// How long the agent gives the servers it runs to stop by themselves (saving
/// a world takes a while) before it ends what is left, and what Windows is told.
const SERVERS_GRACE: Duration = Duration::from_secs(45);
const SERVERS_WAIT: Duration = Duration::from_secs(60);

/// Keeps the panel running as its own account until told to stop, and keeps
/// what it prints in `panel.log`. `stopping` is called when the stop begins.
fn host_panel(args: &[String], stopped: mpsc::Receiver<()>, stopping: &dyn Fn()) -> Result {
    let split = args
        .iter()
        .position(|a| a == "--")
        .ok_or("no panel options")?;
    let (mut exe, mut dir) = (None, None);
    for pair in args[..split].chunks(2) {
        match pair {
            [n, v] if n == "--panel" => exe = Some(PathBuf::from(v)),
            [n, v] if n == "--dir" => dir = Some(PathBuf::from(v)),
            _ => return Err("bad panel service options".into()),
        }
    }
    let (exe, dir) = (
        exe.ok_or("--panel is required")?,
        dir.ok_or("--dir is required")?,
    );
    // `--stop-on-stdin` is how this host asks the panel to stop cleanly.
    let mut panel_args: Vec<&str> = args[split + 1..].iter().map(String::as_str).collect();
    panel_args.push("--stop-on-stdin");
    let accounts = platform_accounts(None).ok_or("no accounts here")?;
    let limits = ServerLimits {
        memory_mib: 2048,
        cpu_cores: std::thread::available_parallelism().map_or(2, |n| n.get() as u32),
        disk_gib: 1,
    };
    let log = Arc::new(Mutex::new(
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true) // a fresh log each time the service starts
            .open(service_dir().join("panel.log"))?,
    ));
    let note = |text: &str| {
        let _ = writeln!(
            log.lock().unwrap_or_else(|e| e.into_inner()),
            "[service] {text}"
        );
    };
    loop {
        match accounts.new_password(PANEL_ACCOUNT).and_then(|password| {
            launch(
                PANEL_ACCOUNT,
                &password,
                &exe,
                &panel_args,
                &dir,
                &limits,
                &[],
            )
            .map_err(|e| e.to_string())
        }) {
            Ok(Running {
                mut input,
                mut output,
                process,
            }) => {
                let sink = log.clone();
                std::thread::spawn(move || {
                    let mut buf = [0; 4096];
                    while let Ok(n @ 1..) = output.read(&mut buf) {
                        let mut file = sink.lock().unwrap_or_else(|e| e.into_inner());
                        // A runaway panel must not fill the disk.
                        if file.metadata().map_or(true, |m| m.len() < 10 << 20) {
                            let _ = file.write_all(&buf[..n]);
                        }
                    }
                });
                loop {
                    if stopped.try_recv().is_ok() {
                        stopping();
                        // Ask first: it finishes the requests and backups under
                        // way and closes its database. Only one that does not
                        // stop in time is ended.
                        let asked = writeln!(input, "stop").and_then(|()| input.flush()).is_ok();
                        let until = Instant::now() + PANEL_GRACE;
                        while asked && process.exit_code().is_none() && Instant::now() < until {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        match process.exit_code() {
                            Some(code) => {
                                note(&format!("the panel stopped by itself (exit code {code})"))
                            }
                            None => note("the panel did not stop in time; ended it"),
                        }
                        process.stop();
                        return Ok(());
                    }
                    if let Some(code) = process.exit_code() {
                        note(&format!(
                            "the panel exited with code {code}; starting it again"
                        ));
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                drop(input);
            }
            Err(e) => note(&format!("cannot start the panel: {e}")),
        }
        if stopped.recv_timeout(Duration::from_secs(5)).is_ok() {
            return Ok(());
        }
    }
}

/// Sends one harmless command through the pipe. Leaves an `agent-check`
/// folder in the data folder.
fn check() -> Result {
    let server_id = ServerId::new("agent-check")?;
    service_agent()?.send(&AgentCommand::PrepareFolder { server_id })?;
    println!("the agent answered");
    Ok(())
}

/// For CI, run as the system account: a program started as one server's
/// account must not be able to read another server's files. Makes and removes
/// two real accounts.
fn selftest(log: &Path) -> Result {
    let report = match isolation() {
        Ok(output) => format!("PASS\n{output}"),
        Err(e) => format!("FAIL {e}"),
    };
    Ok(std::fs::write(log, report)?)
}

fn isolation() -> Result<String> {
    // Stands in for the panel's account: LOCAL SERVICE.
    const PANEL: &str = "S-1-5-19";
    let limits = ServerLimits {
        memory_mib: 512,
        cpu_cores: 1,
        disk_gib: 1,
    };
    let root = PathBuf::from(format!(
        r"{}\exosphere-selftest",
        std::env::var("SystemDrive")?
    ));
    let accounts = platform_accounts(Some(PANEL)).ok_or("no accounts here")?;
    let agent = LocalAgent::new(AgentPolicy::new(PortPolicy::default()), root.clone())
        .with_accounts(accounts.clone());
    let ids = [ServerId::new("ci-launch")?, ServerId::new("ci-other")?];
    let run = || -> Result<String> {
        for server_id in ids.clone() {
            agent.send(&AgentCommand::CreateServerAccount { server_id })?;
        }
        std::fs::write(root.join("ci-other").join("secret.txt"), "TOPSECRET")?;
        std::fs::write(root.join("ci-launch").join("mine.txt"), "MINE")?;
        let name = ids[0].account_name();
        let password = accounts.new_password(&name)?;
        let cmd = PathBuf::from(std::env::var("SystemRoot")?).join(r"System32\cmd.exe");
        let line = r"whoami & type mine.txt & type ..\ci-other\secret.txt";
        let dir = root.join("ci-launch");
        let mut running = launch(
            &name,
            &password,
            &cmd,
            &["/d", "/c", line],
            &dir,
            &limits,
            &[],
        )?;
        let code = running.process.wait(Duration::from_secs(60))?;
        let mut output = Vec::new();
        running.output.read_to_end(&mut output)?;
        let output = String::from_utf8_lossy(&output).into_owned();
        // It must run as the account, read its own file and be refused the other.
        let refused = output.contains("denied") && !output.contains("TOPSECRET");
        if !output.contains(&name) || !output.contains("MINE") || !refused {
            return Err(format!("exit {code}: {output}").into());
        }
        let acl = Command::new("icacls").arg(&dir).output()?;
        if !String::from_utf8_lossy(&acl.stdout).contains("LOCAL SERVICE") {
            return Err("the panel's account was not given access".into());
        }
        console(&root, &accounts, &limits)?;
        // `cmd` leaves at once; `ping` stays and holds the output open.
        let line = "start /b ping -n 60 127.0.0.1";
        let password = accounts.new_password(&name)?;
        let running = launch(
            &name,
            &password,
            &cmd,
            &["/d", "/c", line],
            &dir,
            &limits,
            &[],
        )?;
        let mut reader = running.output.try_clone()?;
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = reader.read_to_end(&mut Vec::new());
            let _ = done.send(());
        });
        if finished.recv_timeout(Duration::from_secs(3)).is_ok() {
            return Err("nothing was left running to stop".into());
        }
        running.process.stop();
        finished
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "a child process outlived Stop")?;
        Ok(output)
    };
    let result = run();
    for server_id in ids.clone() {
        let _ = agent.send(&AgentCommand::RemoveServerAccount { server_id });
    }
    let _ = std::fs::remove_dir_all(&root);
    result
}

/// Types into a real program through the agent's own commands.
fn console(root: &Path, accounts: &Arc<dyn Accounts>, limits: &ServerLimits) -> Result {
    let cmd = PathBuf::from(std::env::var("SystemRoot")?).join(r"System32\cmd.exe");
    let spawner = AccountSpawner {
        accounts: accounts.clone(),
        runtimes: [("cmd".to_string(), cmd)].into(),
    };
    let agent = LocalAgent::new(AgentPolicy::new(PortPolicy::default()), root.into())
        .with_spawner(Arc::new(spawner));
    let id = || ServerId::new("ci-launch");
    let start = |stop_line: Option<&str>| -> Result<AgentCommand> {
        Ok(AgentCommand::StartProcess {
            server_id: id()?,
            program: ProgramRef::Runtime { name: "cmd".into() },
            args: vec!["/d".into()],
            env: vec![],
            limits: *limits,
            stop_line: stop_line.map(String::from),
        })
    };
    agent.send(&start(None)?)?;
    for line in ["echo from-the-console", "exit"] {
        agent.send(&AgentCommand::SendInput {
            server_id: id()?,
            line: line.into(),
        })?;
    }
    let (mut all, mut since) = (String::new(), 0);
    for _ in 0..150 {
        std::thread::sleep(Duration::from_millis(200));
        let read = AgentCommand::ReadConsole {
            server_id: id()?,
            since,
        };
        let AgentReply::Console {
            text,
            next,
            running,
            ..
        } = agent.send(&read)?
        else {
            return Err("no console came back".into());
        };
        all += &text;
        since = next;
        if !running && text.is_empty() {
            break;
        }
    }
    if !all.contains("from-the-console") {
        return Err(format!("the console showed: {all}").into());
    }
    // The agent stopping: a server that was given its stop line is asked to
    // stop, and left to finish; nothing can be started after that.
    agent.send(&start(Some("exit"))?)?;
    let done = agent.stop_all(Duration::from_secs(20));
    if done
        != (StopAll {
            stopped: 1,
            ended: 0,
        })
    {
        return Err(format!("stopping the agent's servers did this instead: {done:?}").into());
    }
    if agent.send(&start(None)?).is_ok() {
        return Err("a server was started while the agent was stopping".into());
    }
    Ok(())
}

define_windows_service!(entry, service_main);

fn service_main(_: Vec<OsString>) {
    // A failure shows up as a service that stopped with an error.
    let _ = serve();
}

fn serve() -> Result {
    let (stop, stopped) = mpsc::channel();
    let panel_mode = std::env::args().nth(1).as_deref() == Some("panel-service");
    let name = if panel_mode {
        PANEL_SERVICE_NAME
    } else {
        SERVICE_NAME
    };
    let handle = service_control_handler::register(name, move |control| match control {
        // The PC is going down, and a service that does not ask for this is
        // simply ended. The agent asks for the early warning (preshutdown),
        // which gives it longer, so its servers can save.
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state: ServiceState, code: u32, hint: Duration| {
        let running = matches!(state, ServiceState::Running);
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if running && panel_mode {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else if running {
                ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: u32::from(!running && !hint.is_zero()),
            wait_hint: hint,
            process_id: None,
        })
    };
    let report = |state, code| status(state, code, Duration::default());
    // Windows may end a service that stays silent for long; this says it is
    // stopping and how long that may take.
    let stopping = |wait: Duration| {
        let _ = status(ServiceState::StopPending, 0, wait);
    };
    let ready = || -> Result<_> {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let o = options(&args, true)?;
        let key = create_or_load_key(&service_dir().join("agent.key"), Some(&o.panel_sid))?;
        let ports = match o.ports {
            Some(p) => PortPolicy::parse(&p).map_err(|e| e.to_string())?,
            None => PortPolicy::default(),
        };
        let accounts = platform_accounts(Some(&o.panel_sid)).ok_or("no accounts here")?;
        let spawner = AccountSpawner {
            accounts: accounts.clone(),
            runtimes: o
                .runtimes
                .iter()
                .map(|p| runtime(p))
                .collect::<Result<_>>()?,
        };
        let agent = LocalAgent::new(AgentPolicy::new(ports), o.data_root)
            .with_accounts(accounts)
            .with_spawner(Arc::new(spawner));
        Ok((PipeServer::bind(PIPE_NAME, &o.panel_sid)?, key, agent))
    };
    if panel_mode {
        report(ServiceState::Running, 0)?;
        let args: Vec<String> = std::env::args().skip(2).collect();
        let result = host_panel(&args, stopped, &|| stopping(STOP_WAIT));
        report(ServiceState::Stopped, u32::from(result.is_err()))?;
        return result;
    }
    match ready() {
        Ok((mut pipe, key, agent)) => {
            let agent = Arc::new(agent);
            let serving = agent.clone();
            std::thread::spawn(move || loop {
                if pipe.serve_next(&key, &*serving).is_err() {
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
            report(ServiceState::Running, 0)?;
            let _ = stopped.recv();
            stopping(SERVERS_WAIT);
            // The servers are told to stop as the panel would tell them; only
            // one that does not stop in time, or has no stop command, is ended.
            agent.stop_all(SERVERS_GRACE);
            report(ServiceState::Stopped, 0)?;
        }
        Err(e) => {
            report(ServiceState::Stopped, 1)?;
            return Err(e);
        }
    }
    Ok(())
}
