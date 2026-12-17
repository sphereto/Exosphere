// SPDX-License-Identifier: AGPL-3.0-only
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use exosphere_agent::{
    create_or_load_key, is_sid, launch, platform_accounts, service_agent, service_dir,
    AccountSpawner, Accounts, AgentLink, AgentReply, LocalAgent, PipeServer, PIPE_NAME,
    SERVICE_NAME,
};
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ProgramRef, ServerId};
use exosphere_core::limits::ServerLimits;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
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
}

fn options(args: &[String]) -> Result<Options> {
    let (mut data_root, mut panel_sid, mut ports) = (None, None, None);
    let mut runtimes = Vec::new();
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err(format!("{} needs a value", pair[0]).into());
        };
        match name.as_str() {
            "--data-root" => data_root = Some(std::path::absolute(value)?),
            "--panel-sid" => panel_sid = Some(value.clone()),
            "--ports" => ports = Some(value.clone()),
            "--runtime" => {
                runtime(value)?;
                runtimes.push(value.clone());
            }
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let panel_sid = panel_sid.ok_or("--panel-sid is required")?;
    if !is_sid(&panel_sid) {
        return Err("--panel-sid is not a SID (see `whoami /user`)".into());
    }
    Ok(Options {
        data_root: data_root.ok_or("--data-root is required")?,
        panel_sid,
        ports,
        runtimes,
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
        Some("uninstall") => uninstall(),
        Some("check") => check(),
        Some("selftest") => selftest(Path::new(args.get(1).ok_or("give a log file")?)),
        Some("service") => Ok(service_dispatcher::start(SERVICE_NAME, entry)?),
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
    let o = options(args)?;
    let program = PathBuf::from(std::env::var("ProgramFiles")?).join("Exosphere");
    std::fs::create_dir_all(&program)?;
    let exe = program.join("exosphere-agent.exe");
    std::fs::copy(std::env::current_exe()?, &exe)?;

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
        o.data_root.into(),
        "--panel-sid".into(),
        o.panel_sid.into(),
    ];
    if let Some(ports) = o.ports {
        PortPolicy::parse(&ports).map_err(|e| format!("--ports: {e}"))?;
        launch.extend(["--ports".into(), ports.into()]);
    }
    for pair in o.runtimes {
        launch.extend(["--runtime".into(), pair.into()]);
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let service = manager.create_service(
        &ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: "Exosphere agent".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: launch,
            dependencies: vec![],
            account_name: None,
            account_password: None,
        },
        ServiceAccess::START,
    )?;
    service.start::<&OsStr>(&[])?;
    Ok(())
}

fn uninstall() -> Result {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service =
        manager.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE)?;
    // Already stopped is fine.
    let _ = service.stop();
    service.delete()?;
    Ok(())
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
    agent.send(&AgentCommand::StartProcess {
        server_id: id()?,
        program: ProgramRef::Runtime { name: "cmd".into() },
        args: vec!["/d".into()],
        env: vec![],
        limits: *limits,
    })?;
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
    if all.contains("from-the-console") {
        Ok(())
    } else {
        Err(format!("the console showed: {all}").into())
    }
}

define_windows_service!(entry, service_main);

fn service_main(_: Vec<OsString>) {
    // A failure shows up as a service that stopped with an error.
    let _ = serve();
}

fn serve() -> Result {
    let (stop, stopped) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop => {
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let report = |state, code| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
    };
    let ready = || -> Result<_> {
        let args: Vec<String> = std::env::args().skip(2).collect();
        let o = options(&args)?;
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
    match ready() {
        Ok((mut pipe, key, agent)) => {
            std::thread::spawn(move || loop {
                if pipe.serve_next(&key, &agent).is_err() {
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
            report(ServiceState::Running, 0)?;
            let _ = stopped.recv();
            report(ServiceState::Stopped, 0)?;
        }
        Err(e) => {
            report(ServiceState::Stopped, 1)?;
            return Err(e);
        }
    }
    Ok(())
}
