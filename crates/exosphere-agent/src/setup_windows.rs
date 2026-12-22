// SPDX-License-Identifier: AGPL-3.0-only
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use exosphere_agent::wizard::{
    ask, ask_install_java, describe, install_args, java_major, suggest, winget_install_args,
    Machine, Plan,
};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn env(name: &str) -> Result<String> {
    Ok(std::env::var(name).map_err(|_| format!("{name} is not set"))?)
}

fn find_java() -> Option<PathBuf> {
    let home = std::env::var_os("JAVA_HOME").map(|h| PathBuf::from(h).join(r"bin\java.exe"));
    let files = PathBuf::from(std::env::var_os("ProgramFiles")?);
    let found = [
        "Eclipse Adoptium",
        "Java",
        "Microsoft",
        "Amazon Corretto",
        "Zulu",
    ]
    .iter()
    .filter_map(|vendor| std::fs::read_dir(files.join(vendor)).ok())
    .flatten()
    .filter_map(|e| Some(e.ok()?.path().join(r"bin\java.exe")))
    .filter(|p| p.is_file())
    // The newest, by version: by name, "jdk1.8" would beat "jdk-21".
    .max_by_key(|p| {
        let folder = p.parent().and_then(Path::parent).and_then(Path::file_name);
        (
            folder.and_then(|f| java_major(&f.to_string_lossy())),
            p.clone(),
        )
    });
    home.filter(|h| h.is_file()).or(found)
}

fn machine() -> Result<Machine> {
    let drive = format!(r"{}\", env("SystemDrive")?);
    // SAFETY: both calls fill the structures given, which are sized and live.
    let (ram, free) = unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        GlobalMemoryStatusEx(&mut m);
        let (mut free, wide): (u64, Vec<u16>) = (0, drive.encode_utf16().chain([0]).collect());
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        (m.ullTotalPhys, free)
    };
    Ok(Machine {
        ram_mib: ram >> 20,
        cores: std::thread::available_parallelism().map_or(2, |n| n.get() as u32),
        free_gib: free >> 30,
        java: find_java(),
        system_drive: PathBuf::from(drive),
        program_data: PathBuf::from(env("ProgramData")?),
    })
}

fn line(input: &mut impl BufRead, prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut s = String::new();
    input.read_line(&mut s)?;
    Ok(s.trim().to_string())
}

/// The password is not shown as it is typed.
fn password(input: &mut impl BufRead, prompt: &str) -> Result<String> {
    // SAFETY: plain console-mode calls on this process's own input handle.
    let (handle, old) = unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        let hidden =
            GetConsoleMode(h, &mut mode) != 0 && SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) != 0;
        (h, hidden.then_some(mode))
    };
    let typed = line(input, prompt);
    if let Some(mode) = old {
        // SAFETY: restores the mode read above.
        unsafe { SetConsoleMode(handle, mode) };
        println!();
    }
    typed
}

fn admin_login(input: &mut impl BufRead) -> Result<(String, String)> {
    println!("\nCreate the administrator account for this panel.");
    let user = line(input, "Administrator name: ")?;
    loop {
        let one = password(input, "Password: ")?;
        if one == password(input, "Password again: ")? {
            return Ok((user, one));
        }
        println!("They did not match. Try again.");
    }
}

fn post_setup(admin: &str, user: &str, pass: &str) -> Result {
    let addr = admin.to_socket_addrs()?.next().ok_or("bad admin address")?;
    let mut stream = None;
    for _ in 0..60 {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
    let mut stream =
        stream.ok_or("the panel did not start. See panel.log in C:\\ProgramData\\Exosphere")?;
    let body = serde_json::json!({ "username": user, "password": pass }).to_string();
    write!(
        stream,
        "POST /api/setup HTTP/1.1\r\nHost: {admin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    if reply.starts_with("HTTP/1.1 201") {
        Ok(())
    } else {
        Err(format!(
            "the panel refused the account: {}",
            reply.lines().last().unwrap_or("")
        )
        .into())
    }
}

/// Installs Java with the Windows package manager and looks for it again. The
/// result of the install is not trusted, only whether Java is there after it.
fn install_java() -> Option<PathBuf> {
    println!("Installing Java (this can take a minute)...");
    let _ = Command::new("winget").args(winget_install_args()).status();
    let found = find_java();
    if found.is_none() {
        println!(
            "Java could not be installed from here. Get it from https://adoptium.net and add it in the panel later; everything else is set up as usual."
        );
    }
    found
}

fn install(p: &Plan, here: &Path) -> Result {
    println!("Installing the agent and the panel as services...");
    let mut cmd = Command::new(here.join("exosphere-agent.exe"));
    cmd.args(install_args(p, &here.join("exosphere-panel.exe")));
    if !cmd.status()?.success() {
        return Err("the services could not be installed".into());
    }
    // A shortcut to the administrator page.
    if let Ok(profile) = env("USERPROFILE") {
        let link = Path::new(&profile)
            .join("Desktop")
            .join("Exosphere administrator.url");
        let _ = std::fs::write(
            link,
            format!("[InternetShortcut]\r\nURL=http://{}\r\n", p.admin),
        );
    }
    Ok(())
}

pub fn run() -> Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |f: &str| args.iter().any(|a| a == f);
    let (unattended, launch) = (has("--unattended"), !has("--no-launch"));
    let here = std::env::current_exe()?
        .parent()
        .ok_or("no folder")?
        .to_path_buf();
    let mut input = io::stdin().lock();

    let installed = Command::new("sc.exe")
        .args(["query", "ExosphereAgent"])
        .output()?;
    if installed.status.success() {
        return Err("Exosphere is already installed here. To start over, run exosphere-agent.exe uninstall as administrator first".into());
    }
    println!("Exosphere setup\n");
    let mut plan = suggest(&machine()?);
    if has("--advanced") {
        plan = ask(plan, &mut input, &mut io::stdout())?;
    }
    // Asked only in a console someone is sitting at, unless it is asked for.
    if plan.java.is_none()
        && (has("--install-java")
            || (!unattended && ask_install_java(&mut input, &mut io::stdout())?))
    {
        plan.java = install_java();
    }
    println!("This will set up:\n{}", describe(&plan));
    let admin = if unattended {
        env("EXO_SETUP_USER")
            .ok()
            .zip(env("EXO_SETUP_PASSWORD").ok())
    } else {
        let login = admin_login(&mut input)?;
        line(
            &mut input,
            "\nPress Enter to install, or close this window to cancel. ",
        )?;
        Some(login)
    };
    install(&plan, &here)?;
    if launch {
        println!("Waiting for the panel to start...");
        if let Some((user, pass)) = admin {
            post_setup(&plan.admin, &user, &pass)?;
            Command::new("explorer.exe")
                .arg(format!("http://{}", plan.admin))
                .spawn()?;
            println!(
                "\nDone. Sign in as {user} in the browser; it will ask you to set up two-factor."
            );
        }
    }
    println!("\nThe panel is a Windows service now: it starts with this PC. Use \"Exosphere administrator\" on your desktop to open it.");
    Ok(())
}
