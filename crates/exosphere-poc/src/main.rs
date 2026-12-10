// SPDX-License-Identifier: AGPL-3.0-only
//! `exosphere-poc`: run one server and expose its console on localhost.
//!
//! ```text
//! EXO_POC_ADMIN_TOKEN=... [EXO_POC_VIEWER_TOKEN=...] exosphere-poc \
//!   --dir <server folder> --kind java --java <java.exe> --jar server.jar \
//!   [--memory-mib 2048] [--cpus 2] [--listen 127.0.0.1:8750]
//! ```
//! Other kinds: `--kind bedrock --exe <bedrock_server.exe>` and
//! `--kind custom --cmd "node index.js"`. Type a line to send it to the
//! server's console. Ctrl-C stops the server cleanly, then exits.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use exosphere_core::launch::{bedrock_spec, custom_spec, java_spec, LaunchSpec};
use exosphere_core::limits::ServerLimits;
use exosphere_core::perm::{Access, PermissionSet};
use exosphere_poc::{router, App, Tokens};
use exosphere_supervisor::{ManagedProcess, Stream, SupervisorConfig};
use tokio::io::{AsyncBufReadExt, BufReader};

struct Args {
    dir: PathBuf,
    kind: String,
    java: Option<PathBuf>,
    jar: Option<String>,
    exe: Option<PathBuf>,
    cmd: Option<String>,
    memory_mib: u64,
    cpus: u32,
    listen: SocketAddr,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        dir: PathBuf::new(),
        kind: String::new(),
        java: None,
        jar: None,
        exe: None,
        cmd: None,
        memory_mib: 2048,
        cpus: 2,
        listen: "127.0.0.1:8750".parse().unwrap(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--dir" => a.dir = value()?.into(),
            "--kind" => a.kind = value()?,
            "--java" => a.java = Some(value()?.into()),
            "--jar" => a.jar = Some(value()?),
            "--exe" => a.exe = Some(value()?.into()),
            "--cmd" => a.cmd = Some(value()?),
            "--memory-mib" => a.memory_mib = value()?.parse().map_err(|_| "bad --memory-mib")?,
            "--cpus" => a.cpus = value()?.parse().map_err(|_| "bad --cpus")?,
            "--listen" => a.listen = value()?.parse().map_err(|_| "bad --listen")?,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if a.dir.as_os_str().is_empty() || a.kind.is_empty() {
        return Err("--dir and --kind are required".into());
    }
    if !a.listen.ip().is_loopback() {
        return Err(
            "--listen must be a loopback address; the proof of concept has no sign-in".into(),
        );
    }
    Ok(a)
}

fn build_spec(a: &Args, limits: &ServerLimits) -> Result<LaunchSpec, String> {
    match a.kind.as_str() {
        "java" => {
            let java = a
                .java
                .as_deref()
                .ok_or("--java is required for --kind java")?;
            let jar = a
                .jar
                .as_deref()
                .ok_or("--jar is required for --kind java")?;
            java_spec(java, &a.dir, jar, limits).map_err(|e| e.to_string())
        }
        "bedrock" => {
            let exe = a
                .exe
                .as_deref()
                .ok_or("--exe is required for --kind bedrock")?;
            Ok(bedrock_spec(exe, &a.dir))
        }
        "custom" => {
            let cmd = a
                .cmd
                .as_deref()
                .ok_or("--cmd is required for --kind custom")?;
            custom_spec(cmd, &a.dir, vec![]).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown --kind {other} (java, bedrock or custom)")),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let code = match run().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("exosphere-poc: {e}");
            2
        }
    };
    // Exit now: the terminal-input reader is a blocking read that would
    // otherwise keep the process alive until someone presses Enter.
    std::process::exit(i32::from(code));
}

async fn run() -> Result<u8, String> {
    let args = parse_args()?;
    let admin = std::env::var("EXO_POC_ADMIN_TOKEN").unwrap_or_default();
    if admin.len() < 16 {
        return Err("set EXO_POC_ADMIN_TOKEN to a random value of at least 16 characters".into());
    }
    let mut tokens = Tokens::new().with(&admin, Access::owner());
    if let Ok(viewer) = std::env::var("EXO_POC_VIEWER_TOKEN") {
        if viewer.len() >= 16 && viewer != admin {
            let view_only = PermissionSet::from_keys(["console.view"]).expect("known key");
            tokens = tokens.with(&viewer, Access::subuser(view_only));
        }
    }

    let limits = ServerLimits {
        memory_mib: args.memory_mib,
        cpu_cores: args.cpus,
        disk_gib: 0,
    };
    let spec = build_spec(&args, &limits)?;
    let process = Arc::new(
        ManagedProcess::spawn(&spec, &limits, &SupervisorConfig::default())
            .map_err(|e| format!("could not start {}: {e}", spec.program.display()))?,
    );
    eprintln!(
        "started {} in {}",
        spec.program.display(),
        args.dir.display()
    );

    // Show the console here too, and let this terminal type commands.
    let (history, mut live) = process.subscribe();
    for l in history {
        println!("{}", l.text);
    }
    tokio::spawn(async move {
        while let Ok(l) = live.recv().await {
            match l.stream {
                Stream::Stderr => eprintln!("{}", l.text),
                _ => println!("{}", l.text),
            }
        }
    });
    let typed = Arc::clone(&process);
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let _ = typed.send_line(&line).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.listen))?;
    eprintln!("console WebSocket: ws://{}/console?token=...", args.listen);
    let app = Arc::new(App {
        process: Arc::clone(&process),
        tokens,
    });
    let server = tokio::spawn(async move { axum::serve(listener, router(app)).await });

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            eprintln!("stopping the server...");
            let outcome = process.stop().await;
            eprintln!("stop result: {outcome:?}");
        }
        _ = process.wait_exit(Duration::from_secs(60 * 60 * 24 * 365)) => {
            eprintln!("the server exited on its own");
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await; // let clients read the last lines
    server.abort();
    Ok(0)
}
