// SPDX-License-Identifier: AGPL-3.0-only
//! Per-server resource limits and the host budget they must fit in.
//!
//! Mirrors the Host resources and New server screens: memory is checked
//! against what is left after the amount kept for Windows, CPU cores against
//! the cores the PC has, disk against the data drive.

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MIB_PER_GIB: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLimits {
    pub memory_mib: u64,
    pub cpu_cores: u32,
    pub disk_gib: u64,
}

impl ServerLimits {
    pub fn new(memory_gib: f64, cpu_cores: u32, disk_gib: u64) -> Self {
        Self {
            memory_mib: (memory_gib * MIB_PER_GIB as f64).round() as u64,
            cpu_cores,
            disk_gib,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBudget {
    pub total_memory_mib: u64,
    /// Kept for Windows and never given to servers.
    pub reserved_memory_mib: u64,
    pub cpu_cores: u32,
    pub disk_gib: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BudgetError {
    #[error("memory limit must be at least {min} MiB")]
    MemoryTooSmall { min: u64 },
    #[error("CPU cores must be at least 1")]
    NoCpu,
    #[error("not enough memory left: {left_mib} MiB free, {wanted_mib} MiB requested")]
    Memory { left_mib: u64, wanted_mib: u64 },
    #[error("not enough CPU cores left: {left} free, {wanted} requested")]
    Cpu { left: u32, wanted: u32 },
    #[error("not enough disk left: {left_gib} GiB free, {wanted_gib} GiB requested")]
    Disk { left_gib: u64, wanted_gib: u64 },
}

/// Smallest memory limit the panel accepts for any server.
pub const MIN_MEMORY_MIB: u64 = 128;

impl HostBudget {
    pub fn available_memory_mib(&self) -> u64 {
        self.total_memory_mib
            .saturating_sub(self.reserved_memory_mib)
    }

    /// Can `new` be added next to the servers that already have `existing` limits?
    pub fn check_fits(
        &self,
        existing: &[ServerLimits],
        new: &ServerLimits,
    ) -> Result<(), BudgetError> {
        if new.memory_mib < MIN_MEMORY_MIB {
            return Err(BudgetError::MemoryTooSmall {
                min: MIN_MEMORY_MIB,
            });
        }
        if new.cpu_cores == 0 {
            return Err(BudgetError::NoCpu);
        }
        let used_mem: u64 = existing.iter().map(|l| l.memory_mib).sum();
        let used_cpu: u32 = existing.iter().map(|l| l.cpu_cores).sum();
        let used_disk: u64 = existing.iter().map(|l| l.disk_gib).sum();

        let left_mem = self.available_memory_mib().saturating_sub(used_mem);
        if new.memory_mib > left_mem {
            return Err(BudgetError::Memory {
                left_mib: left_mem,
                wanted_mib: new.memory_mib,
            });
        }
        let left_cpu = self.cpu_cores.saturating_sub(used_cpu);
        if new.cpu_cores > left_cpu {
            return Err(BudgetError::Cpu {
                left: left_cpu,
                wanted: new.cpu_cores,
            });
        }
        let left_disk = self.disk_gib.saturating_sub(used_disk);
        if new.disk_gib > left_disk {
            return Err(BudgetError::Disk {
                left_gib: left_disk,
                wanted_gib: new.disk_gib,
            });
        }
        Ok(())
    }
}

/// CPU cap as the Windows Job Object wants it: hundredths of a percent of the
/// whole PC (10000 = all cores), at least 1.
pub fn cpu_rate_hundredths(cores: u32, host_cores: u32) -> u32 {
    let host = host_cores.max(1) as u64;
    ((cores as u64 * 10_000) / host).clamp(1, 10_000) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers shown on the Host resources screen.
    fn host() -> HostBudget {
        HostBudget {
            total_memory_mib: 32 * 1024,
            reserved_memory_mib: 4 * 1024,
            cpu_cores: 12,
            disk_gib: 465,
        }
    }

    fn existing() -> Vec<ServerLimits> {
        vec![
            ServerLimits::new(6.0, 3, 20),
            ServerLimits::new(3.0, 1, 15),
            ServerLimits::new(2.0, 1, 10),
            ServerLimits::new(0.5, 1, 2),
            ServerLimits::new(4.0, 1, 40),
            ServerLimits::new(2.0, 1, 15),
            ServerLimits::new(2.0, 1, 60),
            ServerLimits::new(4.0, 1, 100),
        ]
    }

    #[test]
    fn ui_sample_adds_up() {
        let e = existing();
        assert_eq!(e.iter().map(|l| l.memory_mib).sum::<u64>(), 24_064); // 23.5 GiB
        assert_eq!(e.iter().map(|l| l.cpu_cores).sum::<u32>(), 10);
        assert_eq!(e.iter().map(|l| l.disk_gib).sum::<u64>(), 262);
        assert_eq!(host().available_memory_mib(), 28 * 1024);
    }

    #[test]
    fn new_server_screen_example_fits() {
        // 4 GiB, 2 cores, 20 GiB: the New server screen says "Fits".
        assert_eq!(
            host().check_fits(&existing(), &ServerLimits::new(4.0, 2, 20)),
            Ok(())
        );
    }

    #[test]
    fn over_budget_is_refused_per_resource() {
        let h = host();
        let e = existing();
        assert_eq!(
            h.check_fits(&e, &ServerLimits::new(5.0, 1, 10)),
            Err(BudgetError::Memory {
                left_mib: 4_608,
                wanted_mib: 5_120
            })
        );
        assert_eq!(
            h.check_fits(&e, &ServerLimits::new(1.0, 3, 10)),
            Err(BudgetError::Cpu { left: 2, wanted: 3 })
        );
        assert_eq!(
            h.check_fits(&e, &ServerLimits::new(1.0, 1, 204)),
            Err(BudgetError::Disk {
                left_gib: 203,
                wanted_gib: 204
            })
        );
    }

    #[test]
    fn degenerate_limits_are_refused() {
        let h = host();
        assert!(matches!(
            h.check_fits(&[], &ServerLimits::new(0.05, 1, 1)),
            Err(BudgetError::MemoryTooSmall { .. })
        ));
        assert_eq!(
            h.check_fits(&[], &ServerLimits::new(1.0, 0, 1)),
            Err(BudgetError::NoCpu)
        );
    }

    #[test]
    fn cpu_rate_is_a_share_of_the_whole_pc() {
        assert_eq!(cpu_rate_hundredths(12, 12), 10_000);
        assert_eq!(cpu_rate_hundredths(3, 12), 2_500);
        assert_eq!(cpu_rate_hundredths(1, 12), 833);
        assert_eq!(cpu_rate_hundredths(99, 12), 10_000); // never above the whole PC
        assert_eq!(cpu_rate_hundredths(0, 12), 1); // never zero (zero means "no cap")
        assert_eq!(cpu_rate_hundredths(2, 0), 10_000); // a bad host value cannot divide by zero
    }
}
