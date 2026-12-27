# SPDX-License-Identifier: AGPL-3.0-only
# CI: install the panel as a service and run a real Minecraft server through it.
# Expects the programs in target/debug and `npm ci` done in e2e.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$agent = (Resolve-Path ./target/debug/exosphere-agent.exe).Path
$panel = (Resolve-Path ./target/debug/exosphere-panel.exe).Path
$java = "$env:JAVA_HOME_21_X64\bin\java.exe"
$state = "$env:RUNNER_TEMP\realstate"
if (-not (Test-Path $java)) { Write-Output "::error::no Java 21 at $java"; exit 1 }
try {
  & $agent install-panel --data-root "$env:RUNNER_TEMP\rsrv" --grant "$env:RUNNER_TEMP\rbak" --state-dir $state --panel-exe $panel --runtime "java=$java" -- --db "$state\panel.db" --data-dir "$env:RUNNER_TEMP\rsrv" --backups-dir "$env:RUNNER_TEMP\rbak" --java $java --memory-mib 4096 --reserved-mib 512 --cpu-cores 2 --disk-gib 10 --admin 127.0.0.1:18747 --public 127.0.0.1:18081 --agent-service
  Push-Location e2e
  try { node real-server.mjs } finally { Pop-Location }
} finally {
  Get-Content "$env:ProgramData\Exosphere\panel.log" -ErrorAction SilentlyContinue
  & $agent uninstall
}
