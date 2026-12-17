// SPDX-License-Identifier: AGPL-3.0-only
//! The operating-system part of running a server: keeping the whole process
//! tree together, stopping it, and enforcing limits.
//!
//! Windows: a Job Object with a memory cap, a hard CPU cap, a process-count
//! cap, and kill-everything-when-closed. This is the real implementation and
//! has NOT been compiled or run by the author (see the PoC runbook).
//!
//! Unix: a process group, so tests and development on Linux can exercise the
//! same supervisor. It enforces no memory or CPU limits.

use std::io;

use exosphere_core::limits::ServerLimits;
use tokio::process::{Child, Command};

#[cfg(unix)]
mod imp {
    use super::*;

    pub struct Isolation {
        pgid: i32,
    }

    pub fn prepare(cmd: &mut Command) {
        // The child leads its own process group, so one signal reaches its whole tree.
        cmd.process_group(0);
    }

    impl Isolation {
        pub fn attach(child: &Child, _limits: &ServerLimits) -> io::Result<Self> {
            let pid = child
                .id()
                .ok_or_else(|| io::Error::other("process has no id"))?;
            Ok(Self { pgid: pid as i32 })
        }

        /// Asks the process tree to exit. Returns false if that is not possible.
        pub fn terminate_graceful(&self) -> bool {
            // SAFETY: kill(2) with a negative pid signals a process group; no memory is touched.
            unsafe { libc::kill(-self.pgid, libc::SIGTERM) == 0 }
        }

        pub fn kill_tree(&self) {
            // SAFETY: as above.
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::{AsRawHandle, BorrowedHandle};
    use std::ptr::null;

    use exosphere_core::limits::cpu_rate_hundredths;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectCpuRateControlInformation,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    /// A server that starts more programs than this is stopped from starting more.
    const MAX_PROCESSES: u32 = 128;

    pub struct Isolation {
        job: HANDLE,
    }

    // A Job Object handle may be used from any thread.
    unsafe impl Send for Isolation {}
    unsafe impl Sync for Isolation {}

    pub fn prepare(cmd: &mut Command) {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    impl Isolation {
        pub fn attach(child: &Child, limits: &ServerLimits) -> io::Result<Self> {
            let process = child
                .raw_handle()
                .ok_or_else(|| io::Error::other("process has no handle"))?;
            // SAFETY: `child` keeps the handle open for this call.
            let process = unsafe { BorrowedHandle::borrow_raw(process) };
            Self::attach_handle(process, limits)
        }

        /// The same for a process that was started some other way.
        pub fn attach_handle(
            process: BorrowedHandle<'_>,
            limits: &ServerLimits,
        ) -> io::Result<Self> {
            let host_cores = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1);

            // SAFETY: plain Win32 calls with correctly sized, initialised structures;
            // the job handle is closed by `Drop` or on every error path below.
            unsafe {
                let job = CreateJobObjectW(null(), null());
                if job.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let this = Isolation { job }; // closes the job if anything below fails

                let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
                ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                ext.BasicLimitInformation.ActiveProcessLimit = MAX_PROCESSES;
                ext.JobMemoryLimit = (limits.memory_mib as usize).saturating_mul(1024 * 1024);
                if SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &ext as *const _ as *const c_void,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }

                let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = zeroed();
                cpu.ControlFlags =
                    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
                cpu.Anonymous.CpuRate = cpu_rate_hundredths(limits.cpu_cores, host_cores);
                if SetInformationJobObject(
                    job,
                    JobObjectCpuRateControlInformation,
                    &cpu as *const _ as *const c_void,
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }

                if AssignProcessToJobObject(job, process.as_raw_handle() as HANDLE) == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(this)
            }
        }

        /// Windows has no polite stop for a background process, so callers
        /// fall back to ending the whole tree.
        pub fn terminate_graceful(&self) -> bool {
            false
        }

        pub fn kill_tree(&self) {
            // SAFETY: the handle is valid for the life of `self`.
            unsafe {
                TerminateJobObject(self.job, 1);
            }
        }
    }

    impl Drop for Isolation {
        fn drop(&mut self) {
            // Closing the last handle also ends the processes (KILL_ON_JOB_CLOSE).
            // SAFETY: the handle is owned by `self` and closed once.
            unsafe {
                CloseHandle(self.job);
            }
        }
    }
}

pub(crate) use imp::prepare;
pub use imp::Isolation;
