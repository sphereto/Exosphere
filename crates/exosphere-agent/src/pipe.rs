// SPDX-License-Identifier: AGPL-3.0-only
//! The named pipe `wire.rs` runs over, and a time limit on each read and write.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::runtime::Runtime;

/// A blocking stream over an async one that gives up on a silent peer.
pub struct Timed<T> {
    rt: Arc<Runtime>,
    io: T,
    limit: Duration,
}

#[cfg(any(windows, test))]
fn runtime() -> io::Result<Arc<Runtime>> {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    Ok(Arc::new(builder.enable_all().build()?))
}

fn late() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the other side went quiet")
}

impl<T: AsyncRead + Unpin> Read for Timed<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (io, limit) = (&mut self.io, self.limit);
        self.rt.block_on(async {
            tokio::time::timeout(limit, io.read(buf))
                .await
                .map_err(|_| late())?
        })
    }
}

impl<T: AsyncWrite + Unpin> Write for Timed<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (io, limit) = (&mut self.io, self.limit);
        self.rt.block_on(async {
            tokio::time::timeout(limit, io.write(buf))
                .await
                .map_err(|_| late())?
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.rt.block_on(self.io.flush())
    }
}

#[cfg(windows)]
pub use windows::{connect_pipe, PipeServer};

#[cfg(windows)]
mod windows {
    use std::ptr::null_mut;

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    use super::*;
    use crate::{is_sid, serve, AgentLink, Key};

    const PIPE_BUSY: i32 = 231;

    /// One instance that only the system, administrators and `sid` can open.
    fn instance(rt: &Runtime, name: &str, sid: &str, first: bool) -> io::Result<NamedPipeServer> {
        // Checked so that nothing can be added to the access list below.
        if !is_sid(sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
        }
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})\0")
            .encode_utf16()
            .collect();
        let mut descriptor = null_mut();
        // SAFETY: `sddl` ends in a zero and `descriptor` receives an
        // allocation that is freed below.
        let made = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if made == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let _inside = rt.enter();
        // SAFETY: `attributes` and its descriptor outlive the call, which
        // copies what it needs.
        let pipe = unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
        };
        // SAFETY: allocated by the conversion above and not used again.
        unsafe { LocalFree(descriptor) };
        pipe
    }

    pub struct PipeServer {
        rt: Arc<Runtime>,
        name: String,
        sid: String,
        next: NamedPipeServer,
    }

    impl PipeServer {
        /// Fails if something else already holds the name.
        pub fn bind(name: &str, sid: &str) -> io::Result<Self> {
            let rt = runtime()?;
            let next = instance(&rt, name, sid, true)?;
            Ok(Self {
                rt,
                name: name.to_string(),
                sid: sid.to_string(),
                next,
            })
        }

        /// Waits for one caller and answers its command.
        pub fn serve_next(&mut self, key: &Key, agent: &dyn AgentLink) -> io::Result<()> {
            self.rt.block_on(self.next.connect())?;
            // Made before this one closes, so the name never disappears.
            let fresh = instance(&self.rt, &self.name, &self.sid, false)?;
            let mut stream = Timed {
                rt: self.rt.clone(),
                io: std::mem::replace(&mut self.next, fresh),
                limit: Duration::from_secs(10),
            };
            let result = serve(&mut stream, key, agent);
            // Closing at once could lose the reply: wait for the caller to go.
            let _ = stream.read(&mut [0]);
            result
        }
    }

    /// For [`crate::RemoteAgent`]. Commands can take a while, so it waits longer.
    pub fn connect_pipe(name: &str) -> io::Result<Timed<NamedPipeClient>> {
        let rt = runtime()?;
        let mut tries = 0;
        let pipe = loop {
            let opened = {
                let _inside = rt.enter();
                ClientOptions::new().open(name)
            };
            match opened {
                Err(e) if e.raw_os_error() == Some(PIPE_BUSY) && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => break other?,
            }
        };
        Ok(Timed {
            rt,
            io: pipe,
            limit: Duration::from_secs(60),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_peer_times_out() {
        let (near, _far) = tokio::io::duplex(8);
        let mut stream = Timed {
            rt: runtime().unwrap(),
            io: near,
            limit: Duration::from_millis(20),
        };
        let error = stream.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
