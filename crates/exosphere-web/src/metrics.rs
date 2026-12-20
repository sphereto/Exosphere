// SPDX-License-Identifier: AGPL-3.0-only
//! CPU and memory of running servers. History is kept in memory only, so it
//! is lost when the panel stops: every sample for one hour, then one-minute
//! averages up to a day.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use exosphere_agent::{tree_usage, AgentReply};
use exosphere_core::agent::{AgentCommand, ServerId};
use exosphere_core::perm::Permission;
use exosphere_store::Server;
use serde::Serialize;
use serde_json::json;
use sysinfo::{Disks, ProcessRefreshKind, ProcessesToUpdate, System};

use crate::{
    ok, require_admin, require_session, server_err, with_auth, ApiError, AppState, Shared,
};

const EVERY: u64 = 10;
const FINE: u64 = 3600;
const KEEP: u64 = 86_400;
/// History key of the whole PC. No server id is empty.
const HOST: &str = "";

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct Sample {
    t: u64,
    /// Percent of one core, so two busy cores read 200.
    cpu: f32,
    memory: u64,
    /// How many readings this one averages.
    #[serde(skip)]
    n: u32,
}

#[derive(Default)]
pub(crate) struct History(Mutex<HashMap<String, Vec<Sample>>>);

impl History {
    fn record(&self, server: &str, s: Sample) {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let list = all.entry(server.to_string()).or_default();
        list.push(s);
        thin(list, s.t);
    }

    fn since(&self, server: &str, now: u64) -> Vec<Sample> {
        let all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let list = all.get(server).map(Vec::as_slice).unwrap_or_default();
        list.iter().filter(|s| s.t + KEEP > now).copied().collect()
    }

    pub(crate) fn forget(&self, server: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(server);
    }
}

/// Drops day-old samples and merges those past the first hour by minute.
fn thin(list: &mut Vec<Sample>, now: u64) {
    let mut out: Vec<Sample> = Vec::with_capacity(list.len());
    for s in list.drain(..).filter(|s| s.t + KEEP > now) {
        match out.last_mut() {
            Some(p) if s.t + FINE <= now && p.t / 60 == s.t / 60 => {
                let n = p.n + s.n;
                p.cpu = (p.cpu * p.n as f32 + s.cpu * s.n as f32) / n as f32;
                p.memory = (p.memory * u64::from(p.n) + s.memory * u64::from(s.n)) / u64::from(n);
                p.n = n;
            }
            _ => out.push(s),
        }
    }
    *list = out;
}

/// Kept between ticks: CPU use is the difference between two readings.
pub struct Sampler {
    system: System,
    seen: HashSet<u32>,
    /// Set once there is an earlier CPU reading to compare with.
    primed: bool,
}

impl Sampler {
    /// Fails where the system will not say how busy it is.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            system: System::new().map_err(|e| e.to_string())?,
            seen: HashSet::new(),
            primed: false,
        })
    }
}

/// Takes one reading of every running server.
pub fn metrics_tick(shared: &Arc<Shared>, sampler: &mut Sampler) {
    sampler.system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_cpu().with_memory(),
    );
    let now = (shared.now)();
    sampler.system.refresh_cpu_usage();
    sampler.system.refresh_memory();
    if sampler.primed {
        let cores = sampler.system.cpus().len() as f32;
        let s = Sample {
            t: now,
            cpu: sampler.system.global_cpu_usage() * cores,
            memory: sampler.system.used_memory(),
            n: 1,
        };
        shared.metrics.record(HOST, s);
    }
    sampler.primed = true;
    let procs = sampler.system.processes();
    let mut seen = HashSet::new();
    for (server, root) in shared.registry.running() {
        let Some(usage) = tree_usage(procs, root) else {
            continue;
        };
        seen.insert(root);
        // A first reading has no CPU figure yet.
        if !sampler.seen.contains(&root) {
            continue;
        }
        if shared.registry.get(&server).is_none() {
            continue; // deleted while we were reading
        }
        shared.metrics.record(
            &server,
            Sample {
                t: now,
                cpu: usage.cpu,
                memory: usage.memory,
                n: 1,
            },
        );
    }
    sampler.seen = seen;
}

/// Takes one reading of every server the agent service runs, by asking the
/// agent: it runs as the system and can see what the panel's own account
/// cannot. A server the agent has no reading for yet is left out.
pub async fn remote_tick(shared: &Arc<Shared>) {
    let Some(agent) = shared.registry.service.get().cloned() else {
        return;
    };
    let now = (shared.now)();
    for server in shared.registry.remote_running() {
        let Ok(server_id) = ServerId::new(&server) else {
            continue;
        };
        let agent = agent.clone();
        let asked =
            tokio::task::spawn_blocking(move || agent.send(&AgentCommand::ReadStats { server_id }))
                .await;
        let Ok(Ok(AgentReply::Stats { cpu, memory })) = asked else {
            continue;
        };
        if shared.registry.get(&server).is_none() {
            continue; // deleted while we were asking
        }
        shared.metrics.record(
            &server,
            Sample {
                t: now,
                cpu,
                memory,
                n: 1,
            },
        );
    }
}

/// Samples for as long as the panel runs.
pub async fn run_metrics(shared: Arc<Shared>) {
    // Without this PC's own readings the agent's can still be had.
    let mut sampler = match Sampler::new() {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("exosphere: this PC's metrics are off: {e}");
            None
        }
    };
    if sampler.is_none() && shared.registry.service.get().is_none() {
        return;
    }
    let mut every = tokio::time::interval(Duration::from_secs(EVERY));
    loop {
        every.tick().await;
        if let Some(sampler) = sampler.as_mut() {
            metrics_tick(&shared, sampler);
        }
        remote_tick(&shared).await;
    }
}

async fn read(
    st: &AppState,
    headers: &HeaderMap,
    id: &str,
) -> Result<(Server, Vec<Sample>), ApiError> {
    let (_, info) = require_session(st, headers, false).await?;
    let (me, sid) = (info.user.id, id.to_string());
    let (server, _) = with_auth(st, move |a, _| {
        a.store().require(me, &sid, Permission::MetricsRead)
    })
    .await?
    .map_err(server_err)?;
    let samples = st.shared.metrics.since(id, (st.shared.now)());
    Ok((server, samples))
}

/// `GET /api/servers/{id}/metrics`. `current` is null unless the server is
/// running and has been sampled in the last 30 seconds.
pub(crate) async fn get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (server, samples) = read(&st, &headers, &id).await?;
    let running = st.shared.registry.get(&id).is_some_and(|p| p.is_running());
    let fresh = (st.shared.now)().saturating_sub(3 * EVERY);
    let current = samples.last().filter(|s| running && s.t >= fresh);
    Ok(ok(
        StatusCode::OK,
        json!({
            "current": current,
            "samples": samples,
            "limits": { "cpu_cores": server.limits.cpu_cores, "memory_mib": server.limits.memory_mib },
        }),
    ))
}

/// `GET /api/servers/{id}/metrics/export`: the same history as CSV.
pub(crate) async fn export(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (server, samples) = read(&st, &headers, &id).await?;
    let mut csv = String::from("unix_time,cpu_percent,memory_bytes\n");
    for s in samples {
        csv += &format!("{},{:.1},{}\n", s.t, s.cpu, s.memory);
    }
    let name = format!("attachment; filename=\"{}-metrics.csv\"", server.id);
    Ok((
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (CONTENT_DISPOSITION, name),
        ],
        csv,
    )
        .into_response())
}

/// Size and free space of the disk that holds `path`.
fn disk_of(path: &std::path::Path) -> Option<(u64, u64)> {
    // Not `canonicalize`: on Windows its `\\?\` form matches no mount point.
    let path = std::path::absolute(path).ok()?;
    let disks = Disks::new_with_refreshed_list().ok()?;
    let disk = disks
        .iter()
        .filter(|d| path.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())?;
    Some((disk.total_space(), disk.available_space()))
}

/// `GET /api/admin/host` (admin door only): the whole PC, and how much of the
/// budget the servers' limits already take.
pub(crate) async fn host(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let me = require_admin(&st, &headers, false).await?.user.id;
    let servers = with_auth(&st, move |a, _| a.store().list_servers(me))
        .await?
        .map_err(server_err)?;
    let (mut memory, mut cores, mut disk_gib) = (0u64, 0u64, 0u64);
    for (s, _) in &servers {
        memory += s.limits.memory_mib;
        cores += u64::from(s.limits.cpu_cores);
        disk_gib += s.limits.disk_gib;
    }
    let samples = st.shared.metrics.since(HOST, (st.shared.now)());
    let fresh = (st.shared.now)().saturating_sub(3 * EVERY);
    // Null where the system cannot be asked.
    let system = System::new().ok().map(|mut system| {
        system.refresh_memory();
        system.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
        system
    });
    let disk = st
        .shared
        .cfg
        .runtime
        .as_ref()
        .and_then(|r| disk_of(&r.data_root));
    let budget = st.shared.cfg.budget.map(|b| {
        json!({
            "memory_mib": b.total_memory_mib,
            "reserved_memory_mib": b.reserved_memory_mib,
            "cpu_cores": b.cpu_cores,
            "disk_gib": b.disk_gib,
        })
    });
    Ok(ok(
        StatusCode::OK,
        json!({
            "current": samples.last().filter(|s| s.t >= fresh),
            "samples": samples,
            "cpu_cores": system.as_ref().map(|s| s.cpus().len()),
            "memory_total": system.as_ref().map(System::total_memory),
            "disk": disk.map(|(total, free)| json!({ "total": total, "free": free })),
            "budget": budget,
            "allocated": { "memory_mib": memory, "cpu_cores": cores, "disk_gib": disk_gib },
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_samples_are_averaged_by_minute_and_day_old_ones_dropped() {
        let h = History::default();
        let at = |t, cpu| Sample {
            t,
            cpu,
            memory: 100,
            n: 1,
        };
        let start = 6_000_000;
        h.record("a", at(start, 10.0));
        h.record("a", at(start + 10, 20.0));
        h.record("a", at(start + 20, 60.0));
        assert_eq!(h.since("a", start + 20).len(), 3);
        h.record("a", at(start + FINE + 30, 1.0));
        let list = h.since("a", start + FINE + 30);
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].cpu, list[0].n, list[0].memory), (30.0, 3, 100));
        h.record("a", at(start + KEEP + 40, 1.0));
        assert_eq!(h.since("a", start + KEEP + 40).len(), 2);
        h.forget("a");
        assert!(h.since("a", start).is_empty());
    }
}
