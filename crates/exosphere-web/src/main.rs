// SPDX-License-Identifier: AGPL-3.0-only
//! `exosphere-panel`: starts the public and host-admin listeners.
//!
//! ```text
//! exosphere-panel --db C:\exo\panel.db [--key C:\exo\panel.key] \
//!     [--public 127.0.0.1:8080] [--admin 127.0.0.1:8745] \
//!     [--host panel.example.com]... [--secure-cookies] [--trust-forwarded-for] \
//!     [--memory-mib N --cpu-cores N --disk-gib N [--reserved-mib N]] \
//!     [--data-dir C:\exo\servers [--java C:\java21\bin\java.exe] [--jar server.jar]] \
//!     [--backups-dir C:\exo\backups] [--ports "25565-25599, 19132"] \
//!     [--utc-offset +08:00]
//!
//! `--data-dir` turns on running servers: each gets a folder there. INTERIM:
//! servers then run under the panel's own account (see docs/AGENT.md).
//! `--stop-on-stdin` is how the panel service asks for a stop (see
//! docs/AGENT.md): a line `stop` on standard input, or standard input closing,
//! ends the panel cleanly. Without it, only Ctrl+C does.
//! `--utc-offset` is the time zone schedules are written in (default UTC;
//! `+08:00` for Manila). It is fixed: change it when the clocks change.
//! Backups go to `--backups-dir`, default a `backups` folder next to
//! `--data-dir`. It must not be inside the servers folder.
//! The `--memory-mib` line tells the panel how much of this PC it may hand out
//! to servers (`--reserved-mib` is kept back for Windows, default 4096).
//! Without it, servers cannot be created.
//! `--ports` is the list of ports servers may be given on the Network screen;
//! each one allocated opens a Windows Firewall rule through the agent
//! (UNVERIFIED on Windows, see docs/AGENT.md). Without it no port can be
//! allocated.
//! ```
//! TLS is not built in yet. Until it is, keep the public listener on
//! localhost, or put it behind a TLS reverse proxy that you run.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use exosphere_core::agent::PortPolicy;
use exosphere_core::limits::HostBudget;
use exosphere_store::{load_or_create_key, Auth, AuthConfig, Store};
use exosphere_web::{admin_router, public_router, shared, RuntimeConfig, WebConfig};

/// How long requests under way get to finish once a stop is asked for.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(10);

struct Args {
    tls: Option<(PathBuf, PathBuf)>,
    agent_service: bool,
    stop_on_stdin: bool,
    db: PathBuf,
    key: PathBuf,
    public: SocketAddr,
    admin: SocketAddr,
    cfg: WebConfig,
}

fn parse_args() -> Result<Args, String> {
    let mut agent_service = false;
    let mut stop_on_stdin = false;
    let (mut tls_cert, mut tls_key) = (None, None);
    let mut db = None;
    let mut key = None;
    let mut public: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut admin: SocketAddr = "127.0.0.1:8745".parse().unwrap();
    let mut cfg = WebConfig::default();
    let (mut mem, mut cpu, mut disk, mut reserved) = (None, None, None, 4096u64);
    let (mut data_dir, mut java, mut jar) = (None::<PathBuf>, None::<PathBuf>, None::<String>);
    let mut backups_dir = None::<PathBuf>;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--db" => db = Some(PathBuf::from(value()?)),
            "--key" => key = Some(PathBuf::from(value()?)),
            "--public" => public = value()?.parse().map_err(|_| "bad --public address")?,
            "--admin" => admin = value()?.parse().map_err(|_| "bad --admin address")?,
            "--host" => cfg.public_hosts.push(value()?),
            "--agent-service" => agent_service = true,
            "--stop-on-stdin" => stop_on_stdin = true,
            "--tls-cert" => tls_cert = Some(PathBuf::from(value()?)),
            "--tls-key" => tls_key = Some(PathBuf::from(value()?)),
            "--contact" => {
                let contact = value()?;
                if !exosphere_core::valid_contact(&contact) {
                    return Err("--contact is a website or an email address".into());
                }
                cfg.contact = Some(contact);
            }
            "--secure-cookies" => cfg.secure_cookies = true,
            "--trust-forwarded-for" => cfg.trust_forwarded_for = true,
            "--memory-mib" => mem = Some(value()?.parse::<u64>().map_err(|_| "bad --memory-mib")?),
            "--cpu-cores" => cpu = Some(value()?.parse::<u32>().map_err(|_| "bad --cpu-cores")?),
            "--disk-gib" => disk = Some(value()?.parse::<u64>().map_err(|_| "bad --disk-gib")?),
            "--reserved-mib" => reserved = value()?.parse().map_err(|_| "bad --reserved-mib")?,
            "--data-dir" => data_dir = Some(PathBuf::from(value()?)),
            "--backups-dir" => backups_dir = Some(PathBuf::from(value()?)),
            "--utc-offset" => {
                cfg.schedule_utc_offset_minutes = exosphere_web::parse_utc_offset(&value()?)
                    .ok_or("bad --utc-offset (write it like +08:00, -05:30 or Z)")?
            }
            "--java" => java = Some(PathBuf::from(value()?)),
            "--jar" => jar = Some(value()?),
            "--ports" => {
                cfg.ports = PortPolicy::parse(&value()?).map_err(|e| format!("--ports: {e}"))?
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    match data_dir {
        Some(dir) => {
            let mut rt = RuntimeConfig::new(dir);
            rt.java = java;
            if let Some(b) = backups_dir.take() {
                rt.backups_root = b;
            }
            if let Some(j) = jar {
                rt.jar = j;
            }
            cfg.runtime = Some(rt);
        }
        None if java.is_some() || jar.is_some() || backups_dir.is_some() => {
            return Err("--java, --jar and --backups-dir need --data-dir".into())
        }
        None => {}
    }
    cfg.budget = match (mem, cpu, disk) {
        (Some(m), Some(c), Some(d)) => Some(HostBudget {
            total_memory_mib: m,
            reserved_memory_mib: reserved,
            cpu_cores: c,
            disk_gib: d,
        }),
        (None, None, None) => None,
        _ => return Err("give all of --memory-mib, --cpu-cores and --disk-gib, or none".into()),
    };
    if !admin.ip().is_loopback() {
        return Err("--admin must be a loopback address: host administration is only reachable from this PC".into());
    }
    if public == admin {
        return Err("--public and --admin must be different addresses".into());
    }
    let db: PathBuf = db.ok_or("--db is required")?;
    // The key that encrypts stored secrets lives beside the database unless
    // told otherwise. Keeping it elsewhere (another drive, a USB stick) is
    // better: a stolen database alone is then useless.
    let key = key.unwrap_or_else(|| PathBuf::from(format!("{}.key", db.display())));
    if agent_service && cfg.runtime.is_none() {
        return Err("--agent-service needs --data-dir".into());
    }
    let tls = match (tls_cert, tls_key) {
        (Some(c), Some(k)) => {
            cfg.secure_cookies = true; // HTTPS is on, so cookies stay on HTTPS
            Some((c, k))
        }
        (None, None) => None,
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };
    Ok(Args {
        tls,
        agent_service,
        stop_on_stdin,
        db,
        key,
        public,
        admin,
        cfg,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("exosphere-panel: {e}");
            ExitCode::from(2)
        }
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let key_is_new = !args.key.exists();
    let key = load_or_create_key(&args.key)
        .map_err(|e| format!("secret key {}: {e}", args.key.display()))?;
    if key_is_new {
        eprintln!(
            "created a new secret key at {}. Back it up with the database: without it, stored two-factor secrets and the mail password cannot be read.",
            args.key.display()
        );
    }
    let store = Store::open(&args.db, key)
        .map_err(|e| format!("cannot open {}: {e}", args.db.display()))?;
    let admins = store.admin_count().map_err(|e| e.to_string())?;
    if store
        .get_setting("smtp.host")
        .map_err(|e| e.to_string())?
        .is_none()
    {
        eprintln!("note: email is not set up, so invitations and password reset by email are off. Set it on the admin door: POST /api/admin/settings/mail");
    }
    let auth = Auth::new(store, AuthConfig::default());
    let shared = if args.agent_service {
        exosphere_web::shared_with_service(auth, args.cfg.clone())?
    } else {
        shared(auth, args.cfg.clone())
    };

    let public = tokio::net::TcpListener::bind(args.public)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.public))?;
    let admin = tokio::net::TcpListener::bind(args.admin)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.admin))?;
    let certificate = match &args.tls {
        Some((cert, key)) => Some(exosphere_web::tls::Certificate::new(
            cert.clone(),
            key.clone(),
        )?),
        None => None,
    };
    let scheme = if certificate.is_some() {
        "https"
    } else {
        "http"
    };
    eprintln!("public door: {scheme}://{}   (users)", args.public);
    eprintln!("admin door:  http://{}   (this PC only)", args.admin);
    if !args.public.ip().is_loopback() && !args.cfg.secure_cookies {
        eprintln!("warning: the public door is open to the network without HTTPS. Put it behind a TLS proxy and use --secure-cookies.");
    }
    if args.cfg.budget.is_none() {
        eprintln!("note: servers cannot be created until --memory-mib, --cpu-cores and --disk-gib are given");
    }
    if args.cfg.runtime.is_none() {
        eprintln!("note: servers cannot be started until --data-dir is given");
    } else if !args.agent_service {
        eprintln!("warning: servers run under THIS account, not their own, unless the agent service runs them (--agent-service). Give console, files and startup permissions only to people you would let run a program on this PC. Servers also stop when the panel stops.");
    }
    if admins == 0 {
        eprintln!("no administrator yet: POST /api/setup on the admin door to create one");
    }

    if args.cfg.runtime.is_some() {
        tokio::spawn(exosphere_web::run_schedules(shared.clone()));
        tokio::spawn(exosphere_web::run_metrics(shared.clone()));
    }
    // Asked to stop by Ctrl+C or, when the service host runs the panel, by a
    // line `stop` on standard input (or the host going away, which closes it).
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    {
        let stop_tx = stop_tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stop_tx.send(true);
        });
    }
    if args.stop_on_stdin {
        // A thread of its own: a read that never returns must not keep the
        // program from exiting.
        let stop_tx = stop_tx.clone();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::stdin().lock().lines() {
                if line.map_or(true, |l| l.trim() == "stop") {
                    break;
                }
            }
            let _ = stop_tx.send(true);
        });
    }
    let public_app = public_router(shared.clone());
    if let Some(c) = &certificate {
        tokio::spawn(c.clone().watch(std::time::Duration::from_secs(300)));
    }
    let serve_public = async {
        match certificate {
            Some(c) => exosphere_web::tls::serve_until(public, public_app, c, stop.clone()).await,
            None => {
                axum::serve(
                    public,
                    public_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(exosphere_web::stopped(stop.clone()))
                .await
            }
        }
        .map_err(|e| e.to_string())
    };
    let admin_app =
        admin_router(shared, args.admin).into_make_service_with_connect_info::<SocketAddr>();
    let serve_admin = async {
        let begin = {
            let stop = stop.clone();
            async move {
                exosphere_web::stopped(stop).await;
                eprintln!("shutting down");
            }
        };
        axum::serve(admin, admin_app)
            .with_graceful_shutdown(begin)
            .await
            .map_err(|e| e.to_string())
    };
    // After a stop is asked for, requests under way get DRAIN to finish.
    let out_of_time = async {
        exosphere_web::stopped(stop.clone()).await;
        tokio::time::sleep(DRAIN).await;
        eprintln!(
            "some connections were still open after {} seconds; closing them",
            DRAIN.as_secs()
        );
    };
    tokio::select! {
        r = async { tokio::try_join!(serve_public, serve_admin).map(|_| ()) } => {
            if r.is_ok() {
                eprintln!("stopped");
            }
            r
        }
        () = out_of_time => Ok(()),
    }
}
