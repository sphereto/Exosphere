# SPDX-License-Identifier: AGPL-3.0-only
# CI: Panel opens its port in the firewall and serves HTTPS. Expects the programs in target/debug.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$agent = (Resolve-Path ./target/debug/exosphere-agent.exe).Path
$panel = (Resolve-Path ./target/debug/exosphere-panel.exe).Path
$state = "$env:RUNNER_TEMP\httpsstate"
# A throwaway certificate and key, as PEM files.
$rsa = [Security.Cryptography.RSA]::Create(2048)
$req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
$certFile = "$env:RUNNER_TEMP\throwaway-cert.pem"
$keyFile = "$env:RUNNER_TEMP\throwaway-key.pem"
[IO.File]::WriteAllText($certFile, $cert.ExportCertificatePem())
[IO.File]::WriteAllText($keyFile, $rsa.ExportPkcs8PrivateKeyPem())
try {
  & $agent install-panel --data-root "$env:RUNNER_TEMP\hsrv" --grant "$env:RUNNER_TEMP\hbak" --state-dir $state --panel-exe $panel --open-port 18443 --tls-cert $certFile --tls-key $keyFile -- --db "$state\panel.db" --data-dir "$env:RUNNER_TEMP\hsrv" --backups-dir "$env:RUNNER_TEMP\hbak" --memory-mib 2048 --reserved-mib 512 --cpu-cores 2 --disk-gib 10 --admin 127.0.0.1:18746 --public 127.0.0.1:18443 --agent-service
  $up = $false
  for ($i = 0; $i -lt 40 -and -not $up; $i++) {
    try { $c = [Net.Sockets.TcpClient]::new('127.0.0.1', 18746); $c.Close(); $up = $true } catch { Start-Sleep -Seconds 1 }
  }
  if (-not $up) { throw 'the panel service did not answer' }
  # The files are in the panel's own folder.
  foreach ($f in 'fullchain.pem', 'privkey.pem') {
    if (-not (Test-Path "$state\$f")) { throw "$f was not copied into the panel's folder" }
  }
  # The public door speaks HTTPS and says so.
  $handler = [Net.Http.HttpClientHandler]::new()
  $handler.ServerCertificateCustomValidationCallback = [Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
  $client = [Net.Http.HttpClient]::new($handler)
  $reply = $client.GetAsync('https://127.0.0.1:18443/').GetAwaiter().GetResult()
  if (-not $reply.Headers.Contains('Strict-Transport-Security')) { throw 'the panel answered without Strict-Transport-Security' }
  # The firewall rule is there, for that port, on private and domain networks only.
  $rule = Get-NetFirewallRule -DisplayName 'Exosphere-panel'
  $profiles = "$($rule.Profile)"
  if ($profiles -notmatch 'Private' -or $profiles -notmatch 'Domain' -or $profiles -match 'Public' -or $profiles -match 'Any') { throw "the firewall rule is for: $profiles" }
  $port = ($rule | Get-NetFirewallPortFilter).LocalPort
  if ("$port" -ne '18443') { throw "the firewall rule is for port $port" }
} finally {
  Get-Content "$env:ProgramData\Exosphere\panel.log" -ErrorAction SilentlyContinue
  & $agent uninstall
}
if (Get-NetFirewallRule -DisplayName 'Exosphere-panel' -ErrorAction SilentlyContinue) { throw 'uninstall left the firewall rule behind' }
# Stopping the service asked the panel to stop; it was not just ended.
$log = Get-Content "$env:ProgramData\Exosphere\panel.log" -Raw
Write-Host $log
if ($log -notmatch 'the panel stopped by itself') { throw 'the panel did not stop by itself when the service was stopped' }
