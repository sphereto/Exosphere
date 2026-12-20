// SPDX-License-Identifier: AGPL-3.0-only
//! How busy a server's program is: the CPU and memory of it and of everything
//! it started.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use sysinfo::{Pid, Process, ProcessRefreshKind, ProcessesToUpdate, System};

/// One reading. `cpu` is percent of one core, so two busy cores read 200;
/// `memory` is in bytes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Usage {
    pub cpu: f32,
    pub memory: u64,
}

/// The program with process id `root` and everything below it, or `None` when
/// it is not among `procs`.
pub fn tree_usage(procs: &HashMap<Pid, Process>, root: u32) -> Option<Usage> {
    let top = procs.get(&Pid::from_u32(root))?;
    let (mut cpu, mut memory) = (0.0, 0);
    for p in procs.values() {
        // Linux lists threads too; a parent id can be reused by Windows.
        if p.thread_kind().is_some() || p.start_time() < top.start_time() {
            continue;
        }
        let mut at = Some(p.pid());
        for _ in 0..32 {
            match at {
                Some(id) if id.as_u32() == root => {
                    cpu += p.cpu_usage();
                    memory += p.memory();
                    break;
                }
                Some(id) => at = procs.get(&id).and_then(|p| p.parent()),
                None => break,
            }
        }
    }
    Some(Usage { cpu, memory })
}

/// Readings for any number of programs from one list of the system's
/// processes, which it refreshes at most once every `every`. CPU use is the
/// change since the last refresh, so a program has no reading until it has
/// been asked about in an earlier round.
pub struct Sampler {
    system: System,
    every: Duration,
    refreshed: Option<Instant>,
    asked: HashSet<u32>,
    known: HashSet<u32>,
}

impl Sampler {
    /// Fails where the system will not say how busy a program is.
    pub fn new(every: Duration) -> Result<Self, String> {
        Ok(Self {
            system: System::new().map_err(|e| e.to_string())?,
            every,
            refreshed: None,
            asked: HashSet::new(),
            known: HashSet::new(),
        })
    }

    pub fn usage(&mut self, root: u32) -> Option<Usage> {
        if self.refreshed.is_none_or(|at| at.elapsed() >= self.every) {
            self.system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing().with_cpu().with_memory(),
            );
            self.refreshed = Some(Instant::now());
            self.known = std::mem::take(&mut self.asked);
        }
        self.asked.insert(root);
        if !self.known.contains(&root) {
            return None;
        }
        tree_usage(self.system.processes(), root)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    /// A shell with two sleeping programs below it.
    fn tree() -> Child {
        Command::new("sh")
            .args(["-c", "sleep 30 & sleep 30 & wait"])
            .spawn()
            .unwrap()
    }

    #[test]
    fn a_program_and_what_it_started_are_counted_together() {
        let mut child = tree();
        std::thread::sleep(Duration::from_millis(300));
        let mut system = System::new().unwrap();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        let procs = system.processes();
        let whole = tree_usage(procs, child.id()).unwrap();
        let alone = procs[&Pid::from_u32(child.id())].memory();
        assert!(alone > 0 && whole.memory > alone, "{whole:?} {alone}");
        assert_eq!(tree_usage(procs, u32::MAX), None);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_program_has_no_reading_until_it_was_asked_about_before() {
        let mut child = tree();
        std::thread::sleep(Duration::from_millis(300));
        let mut sampler = Sampler::new(Duration::ZERO).unwrap();
        assert_eq!(sampler.usage(child.id()), None);
        std::thread::sleep(Duration::from_millis(300));
        let reading = sampler.usage(child.id()).unwrap();
        assert!(reading.memory > 0);
        child.kill().unwrap();
        child.wait().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(sampler.usage(child.id()), None, "a program that ended");
    }

    #[test]
    fn programs_asked_in_the_same_round_share_one_refresh() {
        let mut child = tree();
        std::thread::sleep(Duration::from_millis(300));
        let mut sampler = Sampler::new(Duration::from_secs(3600)).unwrap();
        assert_eq!(sampler.usage(child.id()), None);
        // Within the interval nothing is refreshed, so a second program asked
        // about now still has no earlier round behind it.
        assert_eq!(sampler.usage(std::process::id()), None);
        assert_eq!(sampler.usage(child.id()), None);
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
