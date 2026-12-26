# SPDX-License-Identifier: AGPL-3.0-only
# CI: A server account cannot read another server's files. Expects the programs in target/debug.
$ErrorActionPreference = 'Stop'
$log = "$env:RUNNER_TEMP\selftest.log"
$exe = (Resolve-Path target/debug/exosphere-agent.exe).Path
$action = New-ScheduledTaskAction -Execute $exe -Argument "selftest `"$log`""
Register-ScheduledTask -TaskName exo-selftest -Action $action -User SYSTEM | Out-Null
Start-ScheduledTask -TaskName exo-selftest
for ($i = 0; $i -lt 90 -and -not (Test-Path $log); $i++) { Start-Sleep -Seconds 2 }
Unregister-ScheduledTask -TaskName exo-selftest -Confirm:$false
Start-Sleep -Seconds 2
Get-Content $log
if (-not (Select-String -Path $log -Pattern '^PASS' -Quiet)) { throw 'isolation selftest failed' }
