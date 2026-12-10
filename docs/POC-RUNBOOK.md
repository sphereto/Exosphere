# Windows proof-of-concept runbook

Run these on the real Windows host before building further. Each check says
what a pass looks like. Record the result of each one; a failed check changes
the plan, so stop and report it.

Setup: Windows 10/11 or Server 2019+, Rust stable (MSVC), a Java runtime, and a
small server jar. Open PowerShell in the repository folder.

## A. It builds and the automated tests pass
1. `cargo test --workspace`
   Pass: no compile errors in `platform.rs` (Job Object code) and tests pass.
   Compile errors here are expected to be small (a missing feature flag or a
   type); fix and note them.

## B. Console and clean stop
2. Start a Java server with `exosphere-poc` (see README). Pass: the console
   prints in the terminal and the server says it is ready.
3. Type `list`. Pass: the server's reply appears.
4. Press Ctrl-C. Pass: the server saves and stops (`stop result: Clean`), no
   `java.exe` is left in Task Manager.
5. Repeat with the Bedrock server (`--kind bedrock`). Pass: same.

## C. Limits (Job Object)
6. Start Java with `--memory-mib 600` and a jar that needs more (or set the
   heap above the cap by editing a start flag). Pass: Windows ends the process
   rather than letting it grow past 600 MiB. Note what the console shows.
7. Start a bot that spawns children (`--kind custom --cmd "node fork-bomb.js"`
   with a script that starts processes in a loop). Pass: the process count stops
   at 128 and the machine stays responsive.
8. Start a CPU spinner with `--cpus 1` on a multi-core host. Pass: Task Manager
   shows the process near 1 core, not all of them.
9. Press Ctrl-C while a child process of the server is running. Pass: the
   child is gone too (Job Object kill-on-close).

## D. Panel restart does not stop servers (decision: agent owns processes)
10. This needs the agent, which does not exist yet. Skip for the PoC and
    record it as open.

## E. Per-server accounts and folder isolation (needs the agent)
11. Manually create two local users `exo-a` and `exo-b`, give each its own
    folder with an ACL for that user only. Run `cmd.exe` as `exo-a`
    (`runas /user:exo-a cmd`). Pass: it can read and write its own folder and
    gets "Access is denied" on `exo-b`'s folder and on the panel's data
    folder.
12. As `exo-a`, try to connect to the admin port on 127.0.0.1. Note whether
    it connects: this is the reason a named-pipe admin transport is on the
    roadmap, and the firewall rule for server accounts needs testing.

## F. Path sandbox on NTFS
13. In a server folder create a junction pointing outside it:
    `mklink /J escape C:\Windows`. Pass: the panel's path sandbox refuses
    `escape\win.ini`. Also try `file.txt:hidden` and `CON`. Pass: refused.

## G. Internet reachability (decides the networking plan)
14. Check the router's WAN address against what `https://ifconfig.me` shows. If
    they differ, the ISP uses CGNAT and inbound ports will not work without a
    tunnel or relay.
15. Forward TCP 443 and TCP 25565 to the host, add Windows Firewall inbound
    allow rules, and connect from a phone on mobile data. Pass: it connects.
    Also test UDP 19132 for Bedrock. Pass: a Bedrock client on mobile data
    joins.
