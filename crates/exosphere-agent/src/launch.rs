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
pub use windows::{launch, Running};

#[cfg(windows)]
mod windows {
    use std::io::{self, PipeReader, PipeWriter};
    use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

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

    pub struct Running {
        process: OwnedHandle,
        /// Dropping this ends everything the program started.
        tree: Isolation,
        pub input: PipeWriter,
        /// Standard output and error together.
        pub output: PipeReader,
    }

    impl Running {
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
        let environment: Vec<u16> = [
            format!(r"PATH={root}\System32;{root}"),
            format!("SystemRoot={root}"),
            format!("TEMP={dir}"),
            format!("TMP={dir}"),
            format!("USERPROFILE={dir}"),
        ]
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
                    process,
                    tree,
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
