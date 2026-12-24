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
use exosphere_store::{MetricRow, Server};
use serde::Serialize;
use serde_json::json;
use sysinfo::{Disks, ProcessRefreshKind, ProcessesToUpdate, System};

use crate::{
    ok, require_admin, require_session, server_err, with_auth, ApiError, AppState, Shared,
};

const EVERY: u64 = 10;
const FINE: u64 = 3600;
const DAY: u64 = 86_400;
const KEEP: u64 = 7 * DAY;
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

/// Readings waiting to be saved are capped, so a database that cannot be
/// written to does not make the panel's memory grow without end.
const MAX_UNSAVED: usize = 20_000;

#[derive(Default)]
pub(crate) struct History {
    samples: Mutex<HashMap<String, Vec<Sample>>>,
    /// Taken since the last save, as they were taken.
    unsaved: Mutex<Vec<(String, Sample)>>,
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl History {
    fn record(&self, server: &str, s: Sample) {
        let mut all = locked(&self.samples);
        let list = all.entry(server.to_string()).or_default();
        list.push(s);
        thin(list, s.t);
        let mut unsaved = locked(&self.unsaved);
        if unsaved.len() >= MAX_UNSAVED {
            unsaved.drain(..MAX_UNSAVED / 2);
        }
        unsaved.push((server.to_string(), s));
    }

    fn since(&self, server: &str, now: u64) -> Vec<Sample> {
        let all = locked(&self.samples);
        let list = all.get(server).map(Vec::as_slice).unwrap_or_default();
        list.iter().filter(|s| s.t + KEEP > now).copied().collect()
    }

    pub(crate) fn forget(&self, server: &str) {
        locked(&self.samples).remove(server);
        locked(&self.unsaved).retain(|(id, _)| id != server);
    }

    fn take_unsaved(&self) -> Vec<(String, Sample)> {
        std::mem::take(&mut *locked(&self.unsaved))
    }

    /// Readings that could not be saved, to be tried again with the next ones.
    fn put_back(&self, mut rows: Vec<(String, Sample)>) {
        let mut unsaved = locked(&self.unsaved);
        rows.append(&mut unsaved);
        let extra = rows.len().saturating_sub(MAX_UNSAVED);
        rows.drain(..extra);
        *unsaved = rows;
    }

    /// Readings saved earlier, oldest first per server, as at the start.
    fn load(&self, rows: Vec<MetricRow>, now: u64) {
        let mut loaded: HashMap<String, Vec<Sample>> = HashMap::new();
        for r in rows {
            loaded.entry(r.server_id).or_default().push(Sample {
                t: r.t,
                cpu: r.cpu,
                memory: r.memory,
                n: 1,
            });
        }
        let mut all = locked(&self.samples);
        for (server, mut list) in loaded {
            // Anything taken since the panel started comes after what was saved.
            let last = list.last().map_or(0, |s| s.t);
            if let Some(newer) = all.remove(&server) {
                list.extend(newer.into_iter().filter(|s| s.t > last));
            }
            thin(&mut list, now);
            all.insert(server, list);
        }
    }
}

/// Drops week-old samples. Past the first hour they are averaged by minute, and
/// past the first day by ten minutes.
fn thin(list: &mut Vec<Sample>, now: u64) {
    let mut out: Vec<Sample> = Vec::with_capacity(list.len());
    for s in list.drain(..).filter(|s| s.t + KEEP > now) {
        let width = if s.t + DAY <= now { 600 } else { 60 };
        match out.last_mut() {
            Some(p) if s.t + FINE <= now && p.t / width == s.t / width => {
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
/// Writes the readings taken since the last call to the database. If that
/// fails they are kept and tried again with the next ones.
pub fn save_metrics(shared: &Shared) {
    let rows = shared.metrics.take_unsaved();
    if rows.is_empty() {
        return;
    }
    let list: Vec<MetricRow> = rows
        .iter()
        .map(|(server, s)| MetricRow {
            server_id: server.clone(),
            t: s.t,
            cpu: s.cpu,
            memory: s.memory,
        })
        .collect();
    let saved = locked(&shared.auth).store_mut().metrics_add(&list);
    if let Err(e) = saved {
        eprintln!("exosphere: the metrics history was not saved: {e}");
        shared.metrics.put_back(rows);
    }
}

/// Reads back the history saved before the panel last stopped.
pub fn load_metrics(shared: &Shared) {
    let now = (shared.now)();
    let rows = locked(&shared.auth)
        .store()
        .metrics_since(now.saturating_sub(KEEP));
    match rows {
        Ok(rows) => shared.metrics.load(rows, now),
        Err(e) => eprintln!("exosphere: the metrics history could not be read: {e}"),
    }
}

/// Removes saved readings that are more than a day old.
pub fn prune_metrics(shared: &Shared) {
    let before = (shared.now)().saturating_sub(KEEP);
    if let Err(e) = locked(&shared.auth).store_mut().metrics_prune(before) {
        eprintln!("exosphere: old metrics history was not removed: {e}");
    }
}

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
    // What was saved before the last stop comes back, so the graphs do not
    // start empty; the database is asked from threads that may wait for it.
    let saved = shared.clone();
    let _ = tokio::task::spawn_blocking(move || {
        load_metrics(&saved);
        prune_metrics(&saved);
    })
    .await;
    let mut every = tokio::time::interval(Duration::from_secs(EVERY));
    let mut ticks = 0u64;
    loop {
        every.tick().await;
        if let Some(sampler) = sampler.as_mut() {
            metrics_tick(&shared, sampler);
        }
        remote_tick(&shared).await;
        ticks += 1;
        let saved = shared.clone();
        let _ = tokio::task::spawn_blocking(move || {
            save_metrics(&saved);
            // Once an hour.
            if ticks.is_multiple_of(360) {
                prune_metrics(&saved);
            }
        })
        .await;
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
    let (servers, mut extra) = with_auth(&st, move |a, _| {
        let store = a.store();
        let servers = store.list_servers(me)?;
        let users = store.list_users()?;
        let mut extra = Vec::new();
        for (s, _) in &servers {
            let owner = users.iter().find(|u| Some(u.id) == s.owner_id);
            let ports: Vec<u16> = store
                .allocations(me, &s.id)?
                .iter()
                .map(|p| p.port)
                .collect();
            extra.push((owner.map(|u| u.username.clone()), ports));
        }
        Ok::<_, exosphere_store::ServerError>((servers, extra))
    })
    .await?
    .map_err(server_err)?;
    let (mut memory, mut cores, mut disk_gib) = (0u64, 0u64, 0u64);
    let list: Vec<_> = servers
        .iter()
        .zip(extra.drain(..))
        .map(|((s, _), (owner, ports))| {
            let running = st.shared.registry.get(&s.id).is_some_and(|p| p.is_running());
            json!({ "owner": owner, "ports": ports, "running": running, "name": s.name, "memory_mib": s.limits.memory_mib,
                "cpu_cores": s.limits.cpu_cores, "disk_gib": s.limits.disk_gib })
        })
        .collect();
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
            "servers": list,
            "allocated": { "memory_mib": memory, "cpu_cores": cores, "disk_gib": disk_gib },
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_samples_are_averaged_by_minute_and_week_old_ones_dropped() {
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

    #[test]
    fn samples_past_a_day_are_averaged_by_ten_minutes() {
        let h = History::default();
        let start = 6_000_000;
        for (after, cpu) in [(0, 10.0), (120, 30.0)] {
            h.record("a", reading(start + after, cpu));
        }
        h.record("a", reading(start + DAY + 200, 1.0));
        let list = h.since("a", start + DAY + 200);
        assert_eq!((list.len(), list[0].cpu), (2, 20.0));
    }

    fn reading(t: u64, cpu: f32) -> Sample {
        Sample {
            t,
            cpu,
            memory: 1,
            n: 1,
        }
    }

    fn row(server: &str, t: u64, cpu: f32) -> MetricRow {
        MetricRow {
            server_id: server.into(),
            t,
            cpu,
            memory: 1,
        }
    }

    #[test]
    fn readings_wait_to_be_saved_and_are_taken_once() {
        let h = History::default();
        h.record("a", reading(10, 1.0));
        h.record("b", reading(10, 2.0));
        h.record("a", reading(20, 3.0));
        let taken = h.take_unsaved();
        let order: Vec<(&str, u64)> = taken.iter().map(|(s, r)| (s.as_str(), r.t)).collect();
        assert_eq!(order, [("a", 10), ("b", 10), ("a", 20)]);
        assert!(h.take_unsaved().is_empty());
        // The graphs do not depend on them being saved.
        assert_eq!(h.since("a", 30).len(), 2);
    }

    #[test]
    fn readings_that_could_not_be_saved_go_first_next_time() {
        let h = History::default();
        h.record("a", reading(10, 1.0));
        let failed = h.take_unsaved();
        h.record("a", reading(20, 2.0));
        h.put_back(failed);
        let ts: Vec<u64> = h.take_unsaved().iter().map(|(_, r)| r.t).collect();
        assert_eq!(ts, [10, 20]);
    }

    #[test]
    fn unsaved_readings_are_capped_and_a_deleted_server_has_none() {
        let h = History::default();
        for t in 0..(MAX_UNSAVED as u64 + 5) {
            h.record("a", reading(t, 1.0));
        }
        let taken = h.take_unsaved();
        assert!(taken.len() <= MAX_UNSAVED);
        assert_eq!(
            taken.last().unwrap().1.t,
            MAX_UNSAVED as u64 + 4,
            "newest kept"
        );
        h.record("a", reading(1, 1.0));
        h.record("b", reading(1, 1.0));
        h.forget("a");
        let left = h.take_unsaved();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0, "b");
        assert!(h.since("a", 10).is_empty());
    }

    #[test]
    fn saved_history_is_thinned_when_loaded_and_keeps_what_is_newer() {
        let h = History::default();
        let now = 100_000;
        // Taken since the panel started.
        h.record("a", reading(now - 5, 9.0));
        // Saved before: one every 10 seconds for two hours, ending an hour ago.
        let saved: Vec<MetricRow> = (0..720)
            .map(|i| row("a", now - 3 * 3600 + i * 10, 1.0))
            .chain([row("", now - 100, 2.0)])
            .collect();
        h.load(saved, now);
        let a = h.since("a", now);
        // An hour of old readings became minute averages: far fewer than 720.
        assert!(a.len() < 200, "{}", a.len());
        assert_eq!(a.last().unwrap().t, now - 5, "the newer reading is kept");
        assert!(a.windows(2).all(|w| w[0].t < w[1].t), "in order");
        assert_eq!(h.since("", now).len(), 1);
    }
}
