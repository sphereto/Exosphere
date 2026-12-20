// SPDX-License-Identifier: AGPL-3.0-only
//! Starts a program as a server's own account. The caller must be the system
//! account, inside a Job Object so its limits apply to everything it starts.

/// One argument as Windows programs split command lines.
pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '"' {
            // Backslashes before a quote count double, plus one for the quote.
            out.extend(std::iter::repeat_n('\\', slashes + 1));
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes));
    out.push('"');
    out
}

#[cfg(windows)]
pub use windows::{launch, AccountSpawner, Child, Running};

#[cfg(windows)]
mod windows {
    use std::collections::HashMap;
    use std::io::{self, PipeReader, PipeWriter};
    use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::Arc;
    use std::time::Duration;

    use exosphere_core::agent::{ProgramRef, ServerId};

    use exosphere_core::limits::ServerLimits;
    use exosphere_supervisor::Isolation;
    use windows_sys::Win32::Foundation::{
        SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, LogonUserW, SecurityImpersonation, TokenPrimary, LOGON32_LOGON_NETWORK,
        LOGON32_PROVIDER_DEFAULT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetExitCodeProcess, ResumeThread, TerminateProcess,
        WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
        PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
    };

    use super::quote;
    use crate::{Accounts, Process, Spawned, Spawner};

    /// Starts each server as its own account, making and locking it first.
    pub struct AccountSpawner {
        pub accounts: Arc<dyn Accounts>,
        /// Where named runtimes such as `java` are installed.
        pub runtimes: HashMap<String, PathBuf>,
    }

    impl Spawner for AccountSpawner {
        fn spawn(
            &self,
            server: &ServerId,
            dir: &Path,
            program: &ProgramRef,
            args: &[String],
            env: &[(String, String)],
            limits: &ServerLimits,
        ) -> Result<Spawned, String> {
            let program = match program {
                ProgramRef::Runtime { name } => self
                    .runtimes
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("no runtime called {name} is set up"))?,
                ProgramRef::ServerFile { path } => {
                    let file = dir.join(path).canonicalize().map_err(|e| e.to_string())?;
                    let inside = dir.canonicalize().map_err(|e| e.to_string())?;
                    if !file.starts_with(inside) {
                        return Err("the program is outside the server folder".into());
                    }
                    file
                }
            };
            let account = server.account_name();
            self.accounts.create(&account, dir)?;
            let password = self.accounts.new_password(&account)?;
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let running = launch(&account, &password, &program, &args, dir, limits, env)
                .map_err(|e| format!("cannot start it: {e}"))?;
            Ok(Spawned {
                input: Box::new(running.input),
                output: Box::new(running.output),
                process: running.process,
            })
        }
    }

    /// A started program. Dropping it ends everything it started.
    pub struct Child {
        process: OwnedHandle,
        pid: u32,
        tree: Isolation,
    }

    pub struct Running {
        pub process: Arc<Child>,
        pub input: PipeWriter,
        /// Standard output and error together.
        pub output: PipeReader,
    }

    impl Process for Child {
        fn kill(&self) {
            self.stop();
        }

        fn pid(&self) -> Option<u32> {
            Some(self.pid)
        }

        fn exit_code(&self) -> Option<u32> {
            let process = self.process.as_raw_handle() as HANDLE;
            let mut code = 0;
            // SAFETY: `process` is open for as long as `self` is.
            let ended = unsafe {
                WaitForSingleObject(process, 0) == WAIT_OBJECT_0
                    && GetExitCodeProcess(process, &mut code) != 0
            };
            ended.then(|| {
                self.stop(); // whatever it left running
                code
            })
        }
    }

    impl Child {
        /// Ends the program and everything it started.
        pub fn stop(&self) {
            self.tree.kill_tree();
        }

        /// The exit code. A program still running after `limit` is ended.
        pub fn wait(&self, limit: Duration) -> io::Result<u32> {
            let process = self.process.as_raw_handle() as HANDLE;
            let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
            // SAFETY: `process` is open for as long as `self` is.
            unsafe {
                if WaitForSingleObject(process, millis) != WAIT_OBJECT_0 {
                    self.stop();
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "it did not finish"));
                }
                let mut code = 0;
                check(GetExitCodeProcess(process, &mut code))?;
                Ok(code)
            }
        }
    }

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// A primary token for a local account. A network logon needs no group or
    /// user right.
    fn token(account: &str, password: &str) -> io::Result<OwnedHandle> {
        let (name, local, password) = (wide(account), wide("."), wide(password));
        let (mut logon, mut primary): (HANDLE, HANDLE) = (null_mut(), null_mut());
        // SAFETY: the strings end in zero, and each handle is owned as soon
        // as its call succeeds.
        unsafe {
            check(LogonUserW(
                name.as_ptr(),
                local.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &mut logon,
            ))?;
            let logon = OwnedHandle::from_raw_handle(logon.cast());
            const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
            check(DuplicateTokenEx(
                logon.as_raw_handle() as HANDLE,
                MAXIMUM_ALLOWED,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            ))?;
            Ok(OwnedHandle::from_raw_handle(primary.cast()))
        }
    }

    /// Runs `program` in `dir` as `account`, with a small environment of its
    /// own and nothing of the caller's.
    pub fn launch(
        account: &str,
        password: &str,
        program: &Path,
        args: &[&str],
        dir: &Path,
        limits: &ServerLimits,
        env: &[(String, String)],
    ) -> io::Result<Running> {
        let token = token(account, password)?;
        let text = |p: &Path| {
            let p = p.to_string_lossy();
            p.strip_prefix(r"\\?\").unwrap_or(&p).to_string()
        };
        let (program, dir) = (text(program), text(dir));
        let line: Vec<String> = std::iter::once(program.as_str())
            .chain(args.iter().copied())
            .map(quote)
            .collect();
        let mut line = wide(&line.join(" "));

        let root = std::env::var("SystemRoot").map_err(io::Error::other)?;
        let mut pairs = vec![
            format!(r"PATH={root}\System32;{root}"),
            format!("SystemRoot={root}"),
            format!("TEMP={dir}"),
            format!("TMP={dir}"),
            format!("USERPROFILE={dir}"),
        ];
        // What is set above cannot be replaced by the request.
        for (name, value) in env {
            let set = |p: &String| {
                p.split('=')
                    .next()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            };
            if !pairs.iter().any(set) {
                pairs.push(format!("{name}={value}"));
            }
        }
        let environment: Vec<u16> = pairs
            .iter()
            .flat_map(|pair| wide(pair))
            .chain([0])
            .collect();

        let (input_read, input) = io::pipe()?;
        let (output, output_write) = io::pipe()?;
        // Only the child's two ends are inherited. The agent handles one
        // command at a time, so no other child can pick them up.
        let child_in = input_read.as_raw_handle() as HANDLE;
        let child_out = output_write.as_raw_handle() as HANDLE;
        let (program, dir, mut desktop) = (wide(&program), wide(&dir), wide(""));
        // SAFETY: every pointer is to a zero-terminated buffer or a sized
        // structure that outlives the call, and the returned handles are
        // owned at once.
        unsafe {
            for handle in [child_in, child_out] {
                check(SetHandleInformation(
                    handle,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                ))?;
            }
            let mut startup: STARTUPINFOW = std::mem::zeroed();
            startup.cb = size_of::<STARTUPINFOW>() as u32;
            // Empty: Windows makes the account a window station of its own.
            startup.lpDesktop = desktop.as_mut_ptr();
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdInput = child_in;
            startup.hStdOutput = child_out;
            startup.hStdError = child_out;
            let mut made: PROCESS_INFORMATION = std::mem::zeroed();
            check(CreateProcessAsUserW(
                token.as_raw_handle() as HANDLE,
                program.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                environment.as_ptr().cast(),
                dir.as_ptr(),
                &startup,
                &mut made,
            ))?;
            let thread = OwnedHandle::from_raw_handle(made.hThread.cast());
            let process = OwnedHandle::from_raw_handle(made.hProcess.cast());
            // Still suspended, so nothing it starts can escape the job.
            let tree = Isolation::attach_handle(process.as_handle(), limits).and_then(|tree| {
                if ResumeThread(thread.as_raw_handle() as HANDLE) == u32::MAX {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(tree)
                }
            });
            match tree {
                Ok(tree) => Ok(Running {
                    process: Arc::new(Child {
                        process,
                        pid: made.dwProcessId,
                        tree,
                    }),
                    input,
                    output,
                }),
                Err(e) => {
                    TerminateProcess(process.as_raw_handle() as HANDLE, 1);
                    Err(e)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn arguments_are_quoted_the_windows_way() {
        assert_eq!(quote("-Xmx1G"), "-Xmx1G");
        assert_eq!(quote("a b"), r#""a b""#);
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote(r"C:\my dir\"), r#""C:\my dir\\""#);
    }
}
