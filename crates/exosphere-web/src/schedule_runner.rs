// SPDX-License-Identifier: AGPL-3.0-only
//! Carries out schedules. The timing is `exosphere_schedules::Scheduler`; this
//! file gives it hands: it sends console commands, starts and stops servers
//! and makes backups, and writes down how each run went.
//!
//! * **One scheduler per server, each polled on its own blocking thread**, so
//!   a slow task (a polite stop, a big backup) holds up only that server's
//!   schedules. While a server's poll is still running, the next tick skips
//!   it. A schedule more than a minute late when it is finally polled is
//!   moved on without firing (the crate's rule), so a very long task can make
//!   a nearby schedule on the same server miss its time.
//! * **Changes** made through the routes bump a counter; the next tick reloads
//!   every schedule from the database and each server's scheduler recomputes
//!   its next times from the moment it applies them.
//! * **Nothing is caught up.** Runs in progress live in memory only. At
//!   start-up a row left "running" is marked "interrupted".
//! * Tasks run as the panel, not as the person who wrote them. That is why the
//!   store only lets someone add a task they could do by hand.
//! * Start, stop and kill aim at a state: starting a running server, or
//!   stopping a stopped one, is a success, not a failure.
//! * What goes in the record is a fixed sentence per failure ("task 2 failed:
//!   the server is not running"); command text is never written down.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use exosphere_schedules::{Action, Event, Executor, PowerAction, Schedule, Scheduler};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::backups::store_for;
use crate::runtime::{begin_job, Job, RunError};
use crate::Shared;

/// Name given to a backup a schedule made.
const SCHEDULED_NAME: &str = "Scheduled backup";

pub(crate) struct State {
    /// Bumped whenever a schedule is created, changed or deleted.
    gen: AtomicU64,
    /// The `gen` the slots were last loaded for. Starts different, so the
    /// first tick loads.
    loaded: AtomicU64,
    slots: Mutex<HashMap<String, Arc<Slot>>>,
}

impl Default for State {
    fn default() -> Self {
        State {
            gen: AtomicU64::new(0),
            loaded: AtomicU64::new(u64::MAX),
            slots: Mutex::new(HashMap::new()),
        }
    }
}

impl State {
    /// Tell the runner the schedules in the database changed.
    pub fn changed(&self) {
        self.gen.fetch_add(1, Ordering::SeqCst);
    }
}

struct Slot {
    sched: Mutex<Scheduler>,
    /// A new list for this server, applied by the next poll.
    pending: Mutex<Option<Vec<Schedule>>>,
    /// Why the current run of each schedule failed, until it finishes.
    errors: Mutex<HashMap<String, String>>,
    busy: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Clears `busy` when the poll ends, however it ends.
struct Busy(Arc<Slot>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::SeqCst);
    }
}

/// The runner. Call once, inside the Tokio runtime, and let it run for the
/// life of the process. Does nothing until the first tick.
pub async fn run_schedules(shared: Arc<Shared>) {
    let s = shared.clone();
    let marked = tokio::task::spawn_blocking(move || {
        let auth = lock(&s.auth);
        auth.store().interrupt_running_schedules().unwrap_or(0)
    })
    .await
    .unwrap_or(0);
    if marked > 0 {
        eprintln!("schedules: {marked} run(s) were interrupted by the last shutdown");
    }
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        start_polls(&shared).await;
    }
}

/// One tick, and waits for the polls it started. For tests, which set the
/// clock and call this.
pub async fn schedule_tick(shared: &Arc<Shared>) {
    for h in start_polls(shared).await {
        let _ = h.await;
    }
}

async fn start_polls(shared: &Arc<Shared>) -> Vec<JoinHandle<()>> {
    reload_if_changed(shared).await;
    let slots: Vec<(String, Arc<Slot>)> = lock(&shared.sched.slots)
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut handles = Vec::new();
    for (_, slot) in slots {
        if slot.busy.swap(true, Ordering::SeqCst) {
            continue; // the last poll of this server is still going
        }
        let busy = Busy(slot);
        let shared = shared.clone();
        let handle = Handle::current();
        handles.push(tokio::task::spawn_blocking(move || {
            poll_server(&shared, &handle, &busy.0);
        }));
    }
    handles
}

async fn reload_if_changed(shared: &Arc<Shared>) {
    let st = &shared.sched;
    let g = st.gen.load(Ordering::SeqCst);
    if st.loaded.load(Ordering::SeqCst) == g {
        return;
    }
    let s = shared.clone();
    let list = tokio::task::spawn_blocking(move || lock(&s.auth).store().runner_schedules()).await;
    let list = match list {
        Ok(Ok(l)) => l,
        other => {
            eprintln!(
                "schedules: could not load them: {:?}",
                other.map(|r| r.err())
            );
            return;
        }
    };
    let mut by_server: HashMap<String, Vec<Schedule>> = HashMap::new();
    for s in list {
        by_server.entry(s.server_id.clone()).or_default().push(s);
    }
    let offset = shared.cfg.schedule_utc_offset_minutes;
    let mut slots = lock(&st.slots);
    for slot in slots.values() {
        // Servers that no longer have any: an empty list.
        *lock(&slot.pending) = Some(Vec::new());
    }
    for (server, list) in by_server {
        let slot = slots.entry(server).or_insert_with(|| {
            Arc::new(Slot {
                sched: Mutex::new(Scheduler::new(offset)),
                pending: Mutex::new(None),
                errors: Mutex::new(HashMap::new()),
                busy: AtomicBool::new(false),
            })
        });
        *lock(&slot.pending) = Some(list);
    }
    st.loaded.store(g, Ordering::SeqCst);
}

fn poll_server(shared: &Arc<Shared>, handle: &Handle, slot: &Slot) {
    let now = (shared.now)() as i64;
    let mut sched = lock(&slot.sched);
    if let Some(list) = lock(&slot.pending).take() {
        sched.set_schedules(list, now);
    }
    let mut exec = PanelExecutor {
        shared: shared.clone(),
        handle: handle.clone(),
    };
    let events = sched.poll(now, &mut exec);
    drop(sched);
    if events.is_empty() {
        return;
    }
    let at = (shared.now)();
    let auth = lock(&shared.auth);
    let mut errors = lock(&slot.errors);
    for ev in events {
        let record = |id: &str, f: &dyn Fn(&exosphere_store::Store, i64)| {
            if let Ok(n) = id.parse::<i64>() {
                f(auth.store(), n);
            }
        };
        match ev {
            Event::Started { schedule_id } => {
                errors.remove(&schedule_id);
                record(&schedule_id, &|s, n| {
                    let _ = s.schedule_started(n, at);
                });
            }
            Event::TaskFailed {
                schedule_id,
                index,
                error,
            } => {
                errors.insert(schedule_id, format!("task {} failed: {error}", index + 1));
            }
            Event::Finished { schedule_id, ok } => {
                let why = errors.remove(&schedule_id).unwrap_or_default();
                record(&schedule_id, &|s, n| {
                    let _ = s.schedule_finished(n, ok, &why);
                });
            }
            Event::Skipped { .. } | Event::TaskDone { .. } => {}
        }
    }
}

struct PanelExecutor {
    shared: Arc<Shared>,
    handle: Handle,
}

impl Executor for PanelExecutor {
    fn is_online(&mut self, server_id: &str) -> bool {
        self.shared
            .registry
            .get(server_id)
            .is_some_and(|p| p.is_running())
    }

    fn execute(&mut self, server_id: &str, action: &Action) -> Result<(), String> {
        match action {
            // The scheduler does its own waiting and never passes one here.
            Action::Wait { .. } => Ok(()),
            Action::Command(text) => self.command(server_id, text),
            Action::Power(a) => self.power(server_id, *a),
            Action::Backup => self.backup(server_id),
        }
    }
}

impl PanelExecutor {
    fn command(&self, server: &str, text: &str) -> Result<(), String> {
        let p = self
            .shared
            .registry
            .get(server)
            .filter(|p| p.is_running())
            .ok_or("the server is not running")?;
        self.handle
            .block_on(p.send_line(text))
            .map_err(|e| e.to_string())
    }

    fn power(&self, server: &str, action: PowerAction) -> Result<(), String> {
        let current = self.shared.registry.get(server).filter(|p| p.is_running());
        match action {
            PowerAction::Stop => {
                if let Some(p) = current {
                    self.handle.block_on(p.stop());
                }
                Ok(())
            }
            PowerAction::Kill => {
                if let Some(p) = current {
                    self.handle.block_on(p.kill());
                }
                Ok(())
            }
            PowerAction::Start => {
                if current.is_some() {
                    return Ok(());
                }
                self.start(server)
            }
            PowerAction::Restart => {
                if let Some(p) = current {
                    self.handle.block_on(p.stop());
                }
                self.start(server)
            }
        }
    }

    fn start(&self, server: &str) -> Result<(), String> {
        let rt = self
            .shared
            .cfg
            .runtime
            .clone()
            .ok_or("this host is not set up to run servers")?;
        let (s, launch) = {
            let auth = lock(&self.shared.auth);
            let s = auth
                .store()
                .server_by_id(server)
                .map_err(|e| e.to_string())?
                .ok_or("the server no longer exists")?;
            let launch = auth
                .store()
                .launch_config(server)
                .map_err(|e| e.to_string())?;
            (s, launch)
        };
        // `start` spawns tasks, which needs the runtime's context.
        let _in_runtime = self.handle.enter();
        match self.shared.registry.start(&rt, &s, launch.as_ref()) {
            Ok(_) | Err(RunError::AlreadyRunning) => Ok(()),
            Err(RunError::NotStartable(why)) => Err(why),
            Err(RunError::Busy(job)) => Err(job.describe().to_string()),
            Err(RunError::Spawn(e)) => {
                eprintln!("schedules: could not start server {server}: {e}");
                Err("the server did not start".into())
            }
        }
    }

    fn backup(&self, server: &str) -> Result<(), String> {
        let rt = self
            .shared
            .cfg
            .runtime
            .clone()
            .ok_or("this host is not set up to store server files")?;
        let (_job, _) = begin_job(&self.shared, server, Job::Backup).map_err(|j| j.describe())?;
        let store = store_for(&rt, server).map_err(|e| e.message)?;
        let now = (self.shared.now)();
        let info = store.create(now).map_err(|e| e.to_string())?;
        let auth = lock(&self.shared.auth);
        let _ = auth
            .store()
            .set_backup_name(server, &info.id, SCHEDULED_NAME, None, now);
        let _ = auth
            .store()
            .audit_server(None, server, "backup_created", &info.id, "", now);
        Ok(())
    }
}
