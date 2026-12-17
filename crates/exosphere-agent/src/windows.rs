// SPDX-License-Identifier: AGPL-3.0-only
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use exosphere_agent::{
    create_or_load_key, is_sid, service_agent, service_dir, LocalAgent, PipeServer, PIPE_NAME,
    SERVICE_NAME,
};
use exosphere_core::agent::{AgentCommand, AgentPolicy, PortPolicy, ServerId};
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
}

fn options(args: &[String]) -> Result<Options> {
    let (mut data_root, mut panel_sid, mut ports) = (None, None, None);
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err(format!("{} needs a value", pair[0]).into());
        };
        match name.as_str() {
            "--data-root" => data_root = Some(std::path::absolute(value)?),
            "--panel-sid" => panel_sid = Some(value.clone()),
            "--ports" => ports = Some(value.clone()),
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
    })
}

pub fn run() -> Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("install") => install(&args[1..]),
        Some("uninstall") => uninstall(),
        Some("check") => check(),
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
        // No accounts backend yet: locking folders waits until servers can
        // be started under their accounts.
        let agent = LocalAgent::new(AgentPolicy::new(ports), o.data_root);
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
