# Windows proof-of-concept runbook

Copy-paste commands for a real Windows 10/11 or Server 2019+ machine. Each
check says what a pass looks like. Write down the result of every check. A
failed check changes the plan, so stop and report it.

Use **PowerShell** (run as Administrator only where a step says so). Folders
below avoid spaces on purpose.

## 0. Setup

1. Download the zip from the **build** workflow (Actions tab, artifacts) and
   check it:
   ```powershell
   cd $HOME\Downloads
   Get-FileHash .\exosphere-poc-*-windows-x64.zip -Algorithm SHA256
   Get-Content .\exosphere-poc-*-windows-x64.zip.sha256
   # the two hashes must match
   Expand-Archive .\exosphere-poc-*-windows-x64.zip -DestinationPath C:\exo\poc
   ```
2. Create the folders and a random test token:
   ```powershell
   New-Item -ItemType Directory C:\exo\java, C:\exo\bedrock, C:\exo\tests -Force | Out-Null
   $poc = (Get-ChildItem C:\exo\poc -Recurse -Filter exosphere-poc.exe).FullName
   $env:EXO_POC_ADMIN_TOKEN  = -join ((48..57 + 97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
   $env:EXO_POC_VIEWER_TOKEN = -join ((48..57 + 97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
   $poc   # prints the exe path; it must not be empty
   ```
3. Java server: put a Minecraft Java `server.jar` (for example Paper) in
   `C:\exo\java`, and accept the EULA:
   ```powershell
   Set-Content C:\exo\java\eula.txt "eula=true"
   $java = (Get-Command java).Source   # or the full path to java.exe
   ```
4. Bedrock server: unzip the official Bedrock Dedicated Server into
   `C:\exo\bedrock` so that `C:\exo\bedrock\bedrock_server.exe` exists.
5. Optional, for WebSocket checks: Node.js, then use `npx wscat`.

Keep the same PowerShell window for the whole runbook (the variables above live
in it).

## 1. Java: console and clean stop

```powershell
& $poc --dir C:\exo\java --kind java --java $java --jar server.jar --memory-mib 2048 --cpus 2
```
- Pass: console lines appear and the server prints `Done (...)!`.
- Type `list` and press Enter. Pass: the server answers.
- In a second PowerShell window: `Get-Process java`. Note the memory used.
- Back in the first window press **Ctrl-C**. Pass: it prints `stopping the
  server...`, then `stop result: Clean(Some(0))`, and the prompt returns.
- Then run `Get-Process java -ErrorAction SilentlyContinue`. Pass: nothing is
  listed (no leftover java).

## 2. Bedrock: console and clean stop

```powershell
& $poc --dir C:\exo\bedrock --kind bedrock --exe C:\exo\bedrock\bedrock_server.exe
```
Same pass criteria as check 1. Use `Get-Process bedrock_server` for leftovers.
(Bedrock has no memory flag in the PoC.)

## 3. WebSocket and permissions

Start the Java server as in check 1, leaving it running. In a second window
(the token variables must be set there too; copy them from window 1 with
`$env:EXO_POC_ADMIN_TOKEN`):

```powershell
curl.exe -s -w " [%{http_code}]`n" "http://127.0.0.1:8750/status?token=$env:EXO_POC_ADMIN_TOKEN"   # expect running true [200]
curl.exe -s -o NUL -w "[%{http_code}]`n" "http://127.0.0.1:8750/status"                              # expect [401]
curl.exe -s -o NUL -w "[%{http_code}]`n" "http://127.0.0.1:8750/status?token=wrong"                  # expect [401]

npx wscat -c "ws://127.0.0.1:8750/console?token=$env:EXO_POC_ADMIN_TOKEN"
```
In wscat:
- Pass: history lines and `{"type":"state","running":true,...}` arrive.
- Send `{"type":"command","text":"list"}`. Pass: `{"type":"ack",...}` then the
  server's reply line.

Viewer (watch only):
```powershell
npx wscat -c "ws://127.0.0.1:8750/console?token=$env:EXO_POC_VIEWER_TOKEN"
```
- Pass: lines arrive. Send `{"type":"command","text":"say hi"}`. Pass: an
  `error` message mentioning `console.send`, and nothing appears in the server
  console. Send `{"type":"power","action":"stop"}`. Pass: an `error`, and the
  server keeps running.

Cross-site refusal:
```powershell
npx wscat -c "ws://127.0.0.1:8750/console?token=$env:EXO_POC_ADMIN_TOKEN" -o https://evil.example
```
Pass: the connection is refused (`403`).

Remote stop: connect as admin and send `{"type":"power","action":"stop"}`.
Pass: a `state` message with `running` false and code `0`, and the poc prints
`the server exited on its own`.

## 4. Memory limit (Job Object)

```powershell
@'
$list = New-Object System.Collections.ArrayList
while ($true) {
  [void]$list.Add((New-Object byte[] 10MB))
  Write-Host ("allocated {0} MB" -f ($list.Count * 10))
  Start-Sleep -Milliseconds 50
}
'@ | Set-Content C:\exo\tests\alloc.ps1

& $poc --dir C:\exo\tests --kind custom --cmd "powershell.exe -NoProfile -File C:\exo\tests\alloc.ps1" --memory-mib 300
```
- Pass: the counter stops climbing at roughly 250 to 300 MB and the script
  fails with an out-of-memory error or is ended by Windows. The machine stays
  responsive.
- Fail: the counter keeps climbing past 400 MB. Press Ctrl-C and report it.
- Repeat with `--memory-mib 1000` and confirm it gets further (about 3x
  higher) before stopping, to prove the limit follows the setting.

## 5. Process-count limit and tree kill

```powershell
@'
1..300 | ForEach-Object {
  try { Start-Process ping.exe -ArgumentList '-t','127.0.0.1' -WindowStyle Hidden -ErrorAction Stop } catch { }
}
Write-Host ("ping processes running: {0}" -f @(Get-Process ping -ErrorAction SilentlyContinue).Count)
Start-Sleep 600
'@ | Set-Content C:\exo\tests\fork.ps1

& $poc --dir C:\exo\tests --kind custom --cmd "powershell.exe -NoProfile -File C:\exo\tests\fork.ps1"
```
- Pass: it prints a count under about 128 (not 300).
- Then press **Ctrl-C** and run
  `Get-Process ping -ErrorAction SilentlyContinue`.
  Pass: nothing is listed. Fail: pings remain, meaning the child processes
  escaped the Job Object. If any remain, clean up with `Stop-Process -Name ping`.

## 6. CPU limit

```powershell
@'
1..8 | ForEach-Object {
  Start-Process powershell.exe -ArgumentList '-NoProfile','-Command','while($true){}' -WindowStyle Hidden
}
Start-Sleep 600
'@ | Set-Content C:\exo\tests\spin.ps1

& $poc --dir C:\exo\tests --kind custom --cmd "powershell.exe -NoProfile -File C:\exo\tests\spin.ps1" --cpus 1
```
In a second window, after 10 seconds:
```powershell
"cores: $env:NUMBER_OF_PROCESSORS"
(Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 2 -MaxSamples 3).CounterSamples.CookedValue
```
- Pass: the total CPU is roughly `100 / cores` percent (for 12 cores, around
  8 to 15) even though eight spinners are running.
- Fail: near 100. Ctrl-C and report.

Then repeat with `--cpus 4`. Pass: about four times higher.

## 7. Per-account folder isolation (what the agent will rely on)

The PoC does not launch servers as other accounts yet; this checks that
Windows itself does what the design assumes. Run as Administrator.

```powershell
$pw = "Tmp-Passw0rd!x91"
net user exo-a $pw /add
net user exo-b $pw /add
New-Item -ItemType Directory C:\exo\a, C:\exo\b, C:\exo\panel -Force | Out-Null
"panel secret" | Set-Content C:\exo\panel\secret.txt
icacls C:\exo\a /inheritance:r /grant "exo-a:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /grant "SYSTEM:(OI)(CI)F"
icacls C:\exo\b /inheritance:r /grant "exo-b:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /grant "SYSTEM:(OI)(CI)F"
icacls C:\exo\panel /inheritance:r /grant "Administrators:(OI)(CI)F" /grant "SYSTEM:(OI)(CI)F"
runas /user:exo-a cmd
```
Enter the password when asked. In the new cmd window:
```bat
whoami
echo hello> C:\exo\a\ok.txt
dir C:\exo\b
type C:\exo\panel\secret.txt
```
- Pass: `whoami` ends in `exo-a`; writing to `a` works; `b` and `panel` give
  "Access is denied".

Admin port reachability (start check 3's server first so port 8750 is
listening), still inside the `exo-a` window:
```bat
curl.exe -s -o NUL -w "%{http_code}" http://127.0.0.1:8750/status
```
- Result `401` means a server account **can** reach the localhost admin port.
  Expected today; it is why the design adds a firewall rule for server accounts
  and a named-pipe admin transport. Record it. A connection error would mean
  something already blocks it.

Clean up:
```powershell
net user exo-a /delete
net user exo-b /delete
Remove-Item C:\exo\a, C:\exo\b, C:\exo\panel -Recurse -Force
```

## 8. Path sandbox on NTFS

The junction test runs automatically in CI on Windows
(`resolve_refuses_junctions_pointing_outside`). To run it yourself:
```powershell
cargo test -p exosphere-core junction
```
Pass: `1 passed`. (Needs Rust installed; skip if you rely on CI.)

## 9. Internet reachability (decides the networking plan)

```powershell
(Invoke-RestMethod https://ifconfig.me/ip)    # your public address
```
Open your router's status page and compare its WAN address to that.
- Different: the ISP uses CGNAT. Inbound ports will not work without a tunnel
  or relay. Stop here and report.
- Same: continue.

Allow the ports in Windows Firewall (Administrator) and forward the same ports
on the router to this PC:
```powershell
New-NetFirewallRule -DisplayName "exo-test java"    -Direction Inbound -Protocol TCP -LocalPort 25565 -Action Allow
New-NetFirewallRule -DisplayName "exo-test bedrock" -Direction Inbound -Protocol UDP -LocalPort 19132 -Action Allow
New-NetFirewallRule -DisplayName "exo-test https"   -Direction Inbound -Protocol TCP -LocalPort 443   -Action Allow
```
Start the Java and Bedrock servers (checks 1 and 2). From a phone on **mobile
data** (not your Wi-Fi), join `YOUR.PUBLIC.IP:25565` (Java) and
`YOUR.PUBLIC.IP:19132` (Bedrock).
- Pass: both connect. For port 443, from the phone browse to
  `http://YOUR.PUBLIC.IP:443` after starting any listener, or use a
  port-check site.

Remove the test rules afterwards:
```powershell
Remove-NetFirewallRule -DisplayName "exo-test java","exo-test bedrock","exo-test https"
```

## 10. Panel features that touch Windows (not part of the original proof of concept)

These were written on Linux and have not been run on Windows. Start the panel
with `--data-dir`, `--backups-dir`, `--ports` and `--utc-offset +08:00` (your
own offset), and sign in.

1. **Firewall rule.** As the host administrator add an allocation (admin door,
   `POST /api/admin/servers/{id}/allocations`). Expected: a rule named like
   `exosphere-survival-25565-tcp` in Windows Defender Firewall. Remove the
   allocation: the rule goes. Delete a server that has one: its rules go first.
2. **Backup and restore.** Make a backup of a server with a world, change a
   file, stop the server and restore. Expected: the file is back, and the
   server then starts and can read and write its files. Also restore while a
   file in the folder is open in another program: expected a clear failure and
   the folder untouched, not a half-restored folder.
3. **Backup of a running server** completes (open files are read, not locked
   out) and the zip opens in Windows Explorer.
4. **Schedules.** Create `* * * * *` with a backup task: expected a backup named
   "Scheduled backup" within two minutes. Create one at a clock time a few
   minutes ahead in your own time zone: expected it fires then (this checks
   `--utc-offset`). Stop the panel during a wait task and start it again:
   expected the schedule shows `interrupted` and nothing is caught up.

## Results table

| Check | Pass / fail | Notes |
| --- | --- | --- |
| 1 Java console + clean stop | | |
| 2 Bedrock console + clean stop | | |
| 3 WebSocket, viewer refusal, cross-site refusal | | |
| 4 Memory limit | | |
| 5 Process-count limit + tree kill | | |
| 6 CPU limit | | |
| 7 Account folder isolation + admin port reachable? | | |
| 8 Junction refused (CI) | | |
| 9 CGNAT? Java / Bedrock reachable from mobile data | | |
| 10a Firewall rule added and removed | | |
| 10b Backup restore, including with an open file | | |
| 10c Backup of a running server | | |
| 10d Schedules fire at the right local time | | |

Not covered here because the agent does not exist yet: running a server as its
own account, NTFS disk quotas, panel restarts not stopping servers.
