// SPDX-License-Identifier: AGPL-3.0-only
//! `exosphere-panel`: starts the public and host-admin listeners.
//!
//! ```text
//! exosphere-panel --db C:\exo\panel.db \
//!     [--public 127.0.0.1:8080] [--admin 127.0.0.1:8745] \
//!     [--host panel.example.com]... [--secure-cookies] [--trust-forwarded-for]
//! ```
//! TLS is not built in yet. Until it is, keep the public listener on
//! localhost, or put it behind a TLS reverse proxy that you run.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use exosphere_store::{Auth, AuthConfig, Store};
use exosphere_web::{admin_router, public_router, shared, WebConfig};

struct Args {
    db: PathBuf,
    public: SocketAddr,
    admin: SocketAddr,
    cfg: WebConfig,
}

fn parse_args() -> Result<Args, String> {
    let mut db = None;
    let mut public: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut admin: SocketAddr = "127.0.0.1:8745".parse().unwrap();
    let mut cfg = WebConfig::default();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--db" => db = Some(PathBuf::from(value()?)),
            "--public" => public = value()?.parse().map_err(|_| "bad --public address")?,
            "--admin" => admin = value()?.parse().map_err(|_| "bad --admin address")?,
            "--host" => cfg.public_hosts.push(value()?),
            "--secure-cookies" => cfg.secure_cookies = true,
            "--trust-forwarded-for" => cfg.trust_forwarded_for = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if !admin.ip().is_loopback() {
        return Err("--admin must be a loopback address: host administration is only reachable from this PC".into());
    }
    if public == admin {
        return Err("--public and --admin must be different addresses".into());
    }
    Ok(Args {
        db: db.ok_or("--db is required")?,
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
    let store =
        Store::open(&args.db).map_err(|e| format!("cannot open {}: {e}", args.db.display()))?;
    let admins = store.admin_count().map_err(|e| e.to_string())?;
    let shared = shared(Auth::new(store, AuthConfig::default()), args.cfg.clone());

    let public = tokio::net::TcpListener::bind(args.public)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.public))?;
    let admin = tokio::net::TcpListener::bind(args.admin)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.admin))?;
    eprintln!("public door: http://{}   (users)", args.public);
    eprintln!("admin door:  http://{}   (this PC only)", args.admin);
    if !args.public.ip().is_loopback() && !args.cfg.secure_cookies {
        eprintln!("warning: the public door is open to the network without HTTPS. Put it behind a TLS proxy and use --secure-cookies.");
    }
    if admins == 0 {
        eprintln!("no administrator yet: POST /api/setup on the admin door to create one");
    }

    let public_app =
        public_router(shared.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let admin_app =
        admin_router(shared, args.admin).into_make_service_with_connect_info::<SocketAddr>();
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("shutting down");
    };
    tokio::select! {
        r = axum::serve(public, public_app) => r.map_err(|e| e.to_string()),
        r = axum::serve(admin, admin_app) => r.map_err(|e| e.to_string()),
        _ = stop => Ok(()),
    }
}
