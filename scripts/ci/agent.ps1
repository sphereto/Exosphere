# SPDX-License-Identifier: AGPL-3.0-only
# CI: Agent service installs, answers and uninstalls. Expects the programs in target/debug.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$agent = './target/debug/exosphere-agent.exe'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& $agent install --data-root "$env:RUNNER_TEMP\servers" --panel-sid $sid
Start-Sleep -Seconds 5
& $agent check
& $agent uninstall
