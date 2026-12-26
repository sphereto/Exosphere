# SPDX-License-Identifier: AGPL-3.0-only
# CI: Panel runs as a service under its own account. Expects the programs in target/debug.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$agent = (Resolve-Path ./target/debug/exosphere-agent.exe).Path
$panel = (Resolve-Path ./target/debug/exosphere-panel.exe).Path
$state = "$env:RUNNER_TEMP\panelstate"
try {
  & $agent install-panel --data-root "$env:RUNNER_TEMP\psrv" --grant "$env:RUNNER_TEMP\pbak" --state-dir $state --panel-exe $panel -- --db "$state\panel.db" --data-dir "$env:RUNNER_TEMP\psrv" --backups-dir "$env:RUNNER_TEMP\pbak" --memory-mib 2048 --reserved-mib 512 --cpu-cores 2 --disk-gib 10 --admin 127.0.0.1:18745 --public 127.0.0.1:18080 --agent-service
  $up = $false
  for ($i = 0; $i -lt 40 -and -not $up; $i++) {
    try { $c = [Net.Sockets.TcpClient]::new('127.0.0.1', 18745); $c.Close(); $up = $true } catch { Start-Sleep -Seconds 1 }
  }
  if (-not $up) { throw 'the panel service did not answer' }
  $p = Get-CimInstance Win32_Process -Filter "Name='exosphere-panel.exe'"
  $owner = (Invoke-CimMethod -InputObject $p -MethodName GetOwner).User
  if ($owner -ne 'exo-panel') { throw "the panel runs as '$owner'" }
} finally {
  Get-Content "$env:ProgramData\Exosphere\panel.log" -ErrorAction SilentlyContinue
  & $agent uninstall
}
