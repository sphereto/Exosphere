# SPDX-License-Identifier: AGPL-3.0-only
# CI: Setup wizard installs everything without asking. Expects the programs in target/debug.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
try {
  ./target/debug/exosphere-setup.exe --unattended --no-launch
  ./target/debug/exosphere-agent.exe check
  $up = $false
  for ($i = 0; $i -lt 40 -and -not $up; $i++) {
    try { $c = [Net.Sockets.TcpClient]::new('127.0.0.1', 8745); $c.Close(); $up = $true } catch { Start-Sleep -Seconds 1 }
  }
  if (-not $up) { throw 'the panel service did not answer' }
} finally {
  Get-Content "$env:ProgramData\Exosphere\panel.log" -ErrorAction SilentlyContinue
  ./target/debug/exosphere-agent.exe uninstall
}
