// SPDX-License-Identifier: AGPL-3.0-only
//! One low-privilege Windows account per server, and the folder only it,
//! the agent, administrators and the system can open.

use std::path::Path;
use std::sync::Mutex;

pub trait Accounts: Send + Sync {
    /// Makes the account if it is missing and restricts `folder` to it.
    /// Safe to repeat.
    fn create(&self, name: &str, folder: &Path) -> Result<(), String>;
    /// The Windows security identifier of the account.
    fn sid(&self, name: &str) -> Result<String, String>;
    /// Sets a new random password and returns it.
    fn new_password(&self, name: &str) -> Result<String, String>;
    /// Removes the account. Removing a missing one is not an error.
    fn remove(&self, name: &str) -> Result<(), String>;
}

/// Test double that records what was asked.
#[derive(Default)]
pub struct MemoryAccounts(pub Mutex<Vec<String>>);

impl MemoryAccounts {
    fn note(&self, what: String) -> Result<(), String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(what);
        Ok(())
    }
}

impl Accounts for MemoryAccounts {
    fn create(&self, name: &str, _: &Path) -> Result<(), String> {
        self.note(format!("create {name}"))
    }
    fn sid(&self, name: &str) -> Result<String, String> {
        self.note(format!("sid {name}"))?;
        Ok("S-1-5-21-1-2-3-1000".to_string())
    }
    fn new_password(&self, name: &str) -> Result<String, String> {
        self.note(format!("password {name}"))?;
        Ok("memory".to_string())
    }
    fn remove(&self, name: &str) -> Result<(), String> {
        self.note(format!("remove {name}"))
    }
}

/// Windows PowerShell 5.1. The script is fixed and has no double quotes;
/// names, paths and the password arrive in environment variables, so none of
/// them is ever read as code or shown on a command line.
#[cfg(windows)]
pub struct PowerShellAccounts {
    /// The panel's account, which keeps full access to every server folder.
    panel_sid: Option<String>,
}

#[cfg(windows)]
const SCRIPT: &str = r"
$ErrorActionPreference = 'Stop'
$mark = 'Exosphere Panel server account'
$u = Get-LocalUser | Where-Object { $_.Name -eq $env:EXO_NAME }
if ($u -and $u.Description -ne $mark) { throw 'an account with this name exists that the panel did not make' }
if ($env:EXO_OP -eq 'remove') {
    if ($u) { Remove-LocalUser -Name $env:EXO_NAME }
    exit 0
}
if ($env:EXO_OP -eq 'sid') {
    if (-not $u) { throw 'the account does not exist' }
    Write-Output $u.SID.Value
    exit 0
}
if ($env:EXO_OP -eq 'password') {
    if (-not $u) { throw 'the account does not exist' }
    $u | Set-LocalUser -Password (ConvertTo-SecureString $env:EXO_PASSWORD -AsPlainText -Force)
    exit 0
}
if (-not $u) {
    $p = ConvertTo-SecureString $env:EXO_PASSWORD -AsPlainText -Force
    $u = New-LocalUser -Name $env:EXO_NAME -Password $p -Description $mark -PasswordNeverExpires -UserMayNotChangePassword
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$grants = @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', ('*' + $me + ':(OI)(CI)F'), ('*' + $u.SID.Value + ':(OI)(CI)M'))
if ($env:EXO_PANEL) { $grants += '*' + $env:EXO_PANEL + ':(OI)(CI)F' }
& ($env:SystemRoot + '\System32\icacls.exe') $env:EXO_PATH /inheritance:r /grant:r $grants | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'icacls could not restrict the folder' }
";

#[cfg(windows)]
impl PowerShellAccounts {
    fn run(&self, op: &str, name: &str, more: &[(&str, &str)]) -> Result<(), String> {
        self.run_text(op, name, more).map(drop)
    }

    fn run_text(&self, op: &str, name: &str, more: &[(&str, &str)]) -> Result<String, String> {
        let root = std::env::var("SystemRoot").map_err(|_| "SystemRoot is not set")?;
        let exe = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let out = std::process::Command::new(exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            // PowerShell 7's module path breaks 5.1 when inherited.
            .env_remove("PSModulePath")
            .env("EXO_OP", op)
            .env("EXO_NAME", name)
            .envs(more.iter().copied())
            .output()
            .map_err(|e| format!("cannot start PowerShell: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        let why = String::from_utf8_lossy(&out.stderr);
        Err(why.chars().take(400).collect())
    }
}

#[cfg(windows)]
impl Accounts for PowerShellAccounts {
    fn create(&self, name: &str, folder: &Path) -> Result<(), String> {
        // Never stored: starting a server sets a fresh one.
        let password = random_password()?;
        // icacls does not take the `\\?\` form that `canonicalize` returns.
        let path = folder.to_string_lossy();
        let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
        let panel = self.panel_sid.as_deref().unwrap_or("");
        self.run(
            "create",
            name,
            &[
                ("EXO_PATH", path),
                ("EXO_PASSWORD", &password),
                ("EXO_PANEL", panel),
            ],
        )
    }

    fn sid(&self, name: &str) -> Result<String, String> {
        self.run_text("sid", name, &[])
    }

    fn new_password(&self, name: &str) -> Result<String, String> {
        let password = random_password()?;
        self.run("password", name, &[("EXO_PASSWORD", &password)])?;
        Ok(password)
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        self.run("remove", name, &[])
    }
}

#[cfg(windows)]
fn random_password() -> Result<String, String> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| "no random numbers")?;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{hex}Aa1!"))
}

/// This platform's backend, where there is one. `panel_sid` must pass
/// [`crate::is_sid`].
pub fn platform_accounts(panel_sid: Option<&str>) -> Option<std::sync::Arc<dyn Accounts>> {
    #[cfg(windows)]
    return Some(std::sync::Arc::new(PowerShellAccounts {
        panel_sid: panel_sid.filter(|s| crate::is_sid(s)).map(str::to_string),
    }));
    #[cfg(not(windows))]
    {
        let _ = panel_sid;
        None
    }
}
