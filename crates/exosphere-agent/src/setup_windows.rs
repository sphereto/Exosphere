// SPDX-License-Identifier: AGPL-3.0-only
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use exosphere_agent::wizard::{ask, describe, script, suggest, Machine, Plan};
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
    .max();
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
    let who = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    let who = String::from_utf8_lossy(&who.stdout).into_owned();
    let sid = who
        .trim()
        .rsplit(',')
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    Ok(Machine {
        ram_mib: ram >> 20,
        cores: std::thread::available_parallelism().map_or(2, |n| n.get() as u32),
        free_gib: free >> 30,
        java: find_java(),
        sid,
        system_drive: PathBuf::from(drive),
        app_data: PathBuf::from(env("LOCALAPPDATA")?),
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
        stream.ok_or("the panel did not start. Open Start Exosphere on your desktop to see why")?;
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

fn install(p: &Plan, here: &Path, launch: bool) -> Result<PathBuf> {
    let target = PathBuf::from(env("ProgramFiles")?).join("Exosphere");
    std::fs::create_dir_all(&target).map_err(|e| {
        format!(
            "cannot write to {} ({e}). Run this as administrator",
            target.display()
        )
    })?;
    let panel = target.join("exosphere-panel.exe");
    std::fs::copy(here.join("exosphere-panel.exe"), &panel)
        .map_err(|e| format!("exosphere-panel.exe must sit beside this installer ({e})"))?;
    for dir in [
        &p.data_root,
        &p.backups_dir,
        p.db.parent().unwrap_or(&p.data_root),
    ] {
        std::fs::create_dir_all(dir)?;
    }
    println!("Installing the agent service...");
    let mut agent = Command::new(here.join("exosphere-agent.exe"));
    agent
        .args(["install", "--data-root"])
        .arg(&p.data_root)
        .args(["--panel-sid", &p.panel_sid]);
    if let Some(ports) = &p.ports {
        agent.args(["--ports", ports]);
    }
    if let Some(java) = &p.java {
        agent
            .arg("--runtime")
            .arg(format!("java={}", java.display()));
    }
    if !agent.status()?.success() {
        return Err("the agent service could not be installed".into());
    }
    let start = target.join("Start Exosphere.cmd");
    std::fs::write(&start, script(p, &panel))?;
    if let Ok(profile) = env("USERPROFILE") {
        let desktop = Path::new(&profile)
            .join("Desktop")
            .join("Start Exosphere.cmd");
        let _ = std::fs::write(desktop, format!("@call \"{}\"\r\n", start.display()));
    }
    if launch {
        // Through Explorer, so the panel runs as you and not as administrator.
        Command::new("explorer.exe").arg(&start).spawn()?;
    }
    Ok(start)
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

    println!("Exosphere setup\n");
    let mut plan = suggest(&machine()?);
    if has("--advanced") {
        plan = ask(plan, &mut input, &mut io::stdout())?;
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
    let start = install(&plan, &here, launch)?;
    if launch {
        println!("Starting the panel...");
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
    println!(
        "\nTo start the panel again, use \"Start Exosphere\" on your desktop ({}).",
        start.display()
    );
    Ok(())
}
