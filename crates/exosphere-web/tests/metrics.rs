// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]
mod common;
use common::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use exosphere_agent::{AgentError, AgentLink, AgentReply, MemoryAgent};
use exosphere_core::agent::AgentCommand;
use exosphere_web::WebConfig;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn a_running_server_is_sampled_and_only_readers_see_it() {
    let dir = tempfile::tempdir().unwrap();
    let w = runtime_world(dir.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    add_jar(dir.path(), "survival");
    let mut alice = login_user(&w, "alice");
    grant(&mut alice, "bob", &["metrics.read"]);
    grant(&mut alice, "carol", &["console.view"]);
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let path = "/api/servers/survival/metrics";
    let csv = "/api/servers/survival/metrics/export";
    let mut sampler = exosphere_web::Sampler::new().unwrap();
    exosphere_web::metrics_tick(&w.shared, &mut sampler);
    assert_eq!(alice.get(path).body["samples"], json!([]));
    exosphere_web::metrics_tick(&w.shared, &mut sampler);

    let mut bob = login_user(&w, "bob");
    let r = bob.get(path);
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["current"]["memory"].as_u64().unwrap() > 0);
    assert_eq!(r.body["limits"]["memory_mib"], 4096);
    let out = String::from_utf8(bob.get(csv).raw).unwrap();
    assert!(out.starts_with("unix_time,cpu_percent,memory_bytes\n"));
    assert_eq!(out.lines().count(), 2);

    let mut carol = login_user(&w, "carol");
    for p in [path, csv] {
        assert_eq!(carol.get(p).status, StatusCode::FORBIDDEN);
        assert_eq!(w.public().get(p).status, StatusCode::UNAUTHORIZED);
    }

    // A sample goes stale, and a new server of the same name starts clean.
    w.advance(31);
    assert!(alice.get(path).body["current"].is_null());
    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert!(r.status.is_success(), "{:?}", r.body);
    assert!(new_server(&mut admin, "survival", Some("alice"))
        .status
        .is_success());
    assert_eq!(alice.get(path).body["samples"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_administrator_reads_the_whole_pc() {
    let dir = tempfile::tempdir().unwrap();
    let w = runtime_world(dir.path(), true, vec![PUBLIC_HOST.into()]);
    let mut admin = with_server(&w);
    let mut sampler = exosphere_web::Sampler::new().unwrap();
    exosphere_web::metrics_tick(&w.shared, &mut sampler);
    exosphere_web::metrics_tick(&w.shared, &mut sampler);

    let path = "/api/admin/host";
    let r = admin.get(path);
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["samples"].as_array().unwrap().len(), 1);
    assert!(r.body["current"]["memory"].as_u64().unwrap() > 0);
    assert!(r.body["memory_total"].as_u64().unwrap() > 0);
    assert!(r.body["disk"]["total"].as_u64().unwrap() > 0);
    assert_eq!(r.body["allocated"]["memory_mib"], 4096);
    assert_eq!(r.body["budget"]["cpu_cores"], 12);

    assert_eq!(w.admin().get(path).status, StatusCode::UNAUTHORIZED);
    let mut alice = login_user(&w, "alice");
    assert_eq!(alice.get(path).status, StatusCode::NOT_FOUND);
    // Signed in on the admin door is still not enough without being the admin.
    let mut local = w.admin();
    local.post("/api/login", json!({"username": "alice", "password": PW}));
    assert_eq!(local.get(path).status, StatusCode::FORBIDDEN);
}

/// An agent service that "runs" the server and reports a fixed reading while
/// it does, or none.
struct Service {
    inner: MemoryAgent,
    running: AtomicBool,
    reading: AtomicBool,
    started: std::sync::Mutex<Vec<AgentCommand>>,
}

impl AgentLink for Service {
    fn send(&self, command: &AgentCommand) -> Result<AgentReply, AgentError> {
        match command {
            AgentCommand::StartProcess { .. } => {
                self.started.lock().unwrap().push(command.clone());
                self.running.store(true, Ordering::SeqCst);
                Ok(AgentReply::Done)
            }
            AgentCommand::StopProcess { .. } => {
                self.running.store(false, Ordering::SeqCst);
                Ok(AgentReply::Done)
            }
            AgentCommand::ReadConsole { .. } => {
                let running = self.running.load(Ordering::SeqCst);
                Ok(AgentReply::Console {
                    text: String::new(),
                    next: 0,
                    running,
                    exit: (!running).then_some(0),
                })
            }
            AgentCommand::ReadStats { .. } => {
                let live =
                    self.running.load(Ordering::SeqCst) && self.reading.load(Ordering::SeqCst);
                Ok(if live {
                    AgentReply::Stats {
                        cpu: 150.0,
                        memory: 123_456_789,
                    }
                } else {
                    AgentReply::Done
                })
            }
            other => self.inner.send(other),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_run_by_the_service_is_measured_by_asking_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let service = Arc::new(Service {
        inner: MemoryAgent::new(),
        running: AtomicBool::new(false),
        reading: AtomicBool::new(false),
        started: Default::default(),
    });
    let mut rt = exosphere_web::RuntimeConfig::new(dir.path().join("servers"));
    rt.java = Some(fake_java(dir.path()));
    rt.recheck = Duration::from_millis(100);
    let w = World::with_service_and_file_db(
        dir.path(),
        WebConfig {
            public_hosts: vec![PUBLIC_HOST.into()],
            secure_cookies: true,
            budget: Some(BUDGET),
            runtime: Some(rt),
            ..Default::default()
        },
        service.clone(),
    );
    let _admin = with_server(&w);
    std::fs::create_dir_all(dir.path().join("servers/survival")).unwrap();
    add_jar(dir.path(), "survival");
    let mut alice = login_user(&w, "alice");
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // The agent is given the server's stop command, so it can stop the server
    // cleanly when the agent itself is stopped.
    for _ in 0..30 {
        if !service.started.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    match service.started.lock().unwrap().first() {
        Some(AgentCommand::StartProcess { stop_line, .. }) => {
            assert_eq!(stop_line.as_deref(), Some("stop"));
        }
        other => panic!("{other:?}"),
    }

    let path = "/api/servers/survival/metrics";
    // The agent has no reading yet: nothing is recorded, and nothing breaks.
    for _ in 0..30 {
        exosphere_web::remote_tick(&w.shared).await;
        if service.running.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(alice.get(path).body["samples"], json!([]));

    // Then it has one, and the server's graph gets it like any other server's.
    service.reading.store(true, Ordering::SeqCst);
    let mut current = serde_json::Value::Null;
    for _ in 0..30 {
        exosphere_web::remote_tick(&w.shared).await;
        current = alice.get(path).body["current"].clone();
        if !current.is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(current["memory"], 123_456_789, "{current:?}");
    assert_eq!(current["cpu"], 150.0);

    alice.post_csrf("/api/servers/survival/power", json!({"action": "kill"}));
    tokio::time::sleep(Duration::from_millis(500)).await;
}
