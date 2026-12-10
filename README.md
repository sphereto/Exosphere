# Exosphere Panel

A self-hosted game server and Discord bot panel for Windows, written in Rust.
Java and Bedrock Minecraft servers and Node.js / Python / custom bots, with
per-user fine-grained permissions, reachable from the internet on your own
domain. First deployment: 1M1S Network.

Licence: AGPL-3.0-only plus attribution terms (see `NOTICE`). `LICENSE` still
needs the official AGPL text added (see the note in `NOTICE`).

## Status

This repository holds the **step 1 proof of concept**, not the panel yet.

| Crate | What it is |
| --- | --- |
| `exosphere-core` | Permission model (26 keys, deny by default), path sandbox, resource limits, launch specs, the agent command list and its validation |
| `exosphere-supervisor` | Runs one server: console ring buffer, safe command sending, clean stop then tree kill, Job Object limits on Windows |
| `exosphere-poc` | Runs one server and streams its console over a WebSocket, checking permissions on every message |

## Try it

```text
set EXO_POC_ADMIN_TOKEN=<random, 16+ characters>
set EXO_POC_VIEWER_TOKEN=<optional, console.view only>
cargo run -p exosphere-poc -- --dir C:\servers\test --kind java ^
    --java "C:\Program Files\Java\jdk-21\bin\java.exe" --jar server.jar ^
    --memory-mib 2048 --cpus 2
```

Other kinds: `--kind bedrock --exe bedrock_server.exe`, and
`--kind custom --cmd "node index.js"`. Type in the terminal to send console
commands. Ctrl-C stops the server cleanly. The WebSocket is
`ws://127.0.0.1:8750/console?token=...`; it only binds to loopback and has no
sign-in beyond the token, so it is a test tool, not something to expose.

## What is verified

- **Linux, automated:** 39 core tests, 6 supervisor unit tests, 9 supervisor
  process tests, 11 WebSocket and permission tests. All pass; the suite was
  run 15 times in a row without failure after one test bug was fixed.
- **Windows: not verified.** The Windows Job Object code, reparse-point
  (junction) detection and everything in `docs/POC-RUNBOOK.md` have never been
  compiled or run. The build environment could not install the Windows Rust
  target. The CI workflow compiles and tests on `windows-latest`; the runbook
  lists the manual checks.
- **Not built yet:** the elevated agent that creates per-server Windows
  accounts, NTFS quotas, firewall rules, domain/ACME, sign-in/2FA, the real UI.
