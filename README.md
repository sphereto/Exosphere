# Exosphere Panel

A self-hosted game server and Discord bot panel for Windows, written in Rust.
Java and Bedrock Minecraft servers and Node.js / Python / custom bots, with
per-user fine-grained permissions, reachable from the internet on your own
domain. First deployment: 1M1S Network.

Licence: AGPL-3.0-only plus attribution terms (see `NOTICE`). `LICENSE` still
needs the official AGPL text added (see the note in `NOTICE`).

## Status

This repository holds the panel's backend, built up in steps: sign-in and
permissions, servers, power and console, files, players, settings, network,
activity, backups and schedules. There is no production UI yet, and the Windows
runtime has not been verified (see below).

| Crate | What it is |
| --- | --- |
| `exosphere-core` | Permission model (26 keys, deny by default), path sandbox, resource limits, launch specs, the agent command list and its validation |
| `exosphere-supervisor` | Runs one server: console ring buffer, safe command sending, clean stop then tree kill, Job Object limits on Windows |
| `exosphere-auth` | Password hashing (Argon2id), TOTP 2FA, recovery codes, session tokens and expiry, login throttling. Pure logic, no database |
| `exosphere-store` | SQLite storage: sign-in flow (password, 2FA, sessions), admin actions, servers, owners, subuser permissions, audit log |
| `exosphere-web` | The HTTP API and the `exosphere-panel` program: public door for users, loopback-only admin door for the host PC (see `docs/API.md`) |
| `exosphere-agent` | The elevated-agent protocol: `AgentLink`, a `LocalAgent` that creates server folders, and a recording test double. Everything else returns Unsupported for now (`docs/AGENT.md`) |
| `exosphere-files` | Safe file operations inside one server's folder: list, read, atomic write, rename, delete, zip extraction; links and junctions refused (`docs/FILES.md`) |
| `exosphere-players` | Reads and edits Minecraft player-list files (Java whitelist, ops, bans; Bedrock allowlist, permissions) (`docs/PLAYERS.md`) |
| `exosphere-backups` | Zip backups of one server's folder with checksums, quotas, lock and all-or-nothing restore (`docs/BACKUPS.md`) |
| `exosphere-schedules` | Cron, the schedule and task model, and a deterministic runner driven by the clock the caller passes (`docs/SCHEDULES.md`) |
| `exosphere-poc` | Runs one server and streams its console over a WebSocket, checking permissions on every message |

## Getting started (install and usage)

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

## Email

Invitations, forgotten-password links and user management by email need an
SMTP account. The host administrator sets it up from the host PC; see
[docs/EMAIL.md](docs/EMAIL.md).

## Download

Windows builds are produced by CI, so you do not need to compile anything
yourself: open the **Actions** tab, run the **build** workflow, and download the
zip from the run's artifacts. Pushing a tag such as `v0.1.0` also publishes it
as a GitHub release. The zip includes a SHA-256 file to check the download.

## What is verified

- **Linux, automated:** 39 core tests, 15 supervisor tests, 11 WebSocket and
  permission tests, 28 auth tests (including the RFC 4226 and RFC 6238 test
  vectors), 26 sign-in and storage tests, 17 invitation and password-reset
  tests, 15 server-access tests, 9 mail tests (against a fake SMTP server) and
  35 HTTP API tests. The panel binary was also run for real with its real SMTP
  sender against a local mail sink: invite, accept, forgotten password and reset
  all worked end to end.
- **Not tested:** sending through a real provider over TLS or STARTTLS (the
  tests use an unencrypted local sink), and the Windows runtime.
- **Windows, CI:** the maintainer reports that the workspace compiles and the
  CI tests pass on `windows-latest`. The process tests that need `/bin/sh` are
  unix-only and do not run there.
- **Windows, runtime: not verified.** The Job Object limits, junction
  detection and everything in `docs/POC-RUNBOOK.md` have not been run on a real
  Windows machine yet.
- **Web UI:** sign-in, two-factor, the server list, console, files, editor, startup, backups, network, schedules, users, players, activity, settings, account and new server (admin door) are at `/`; invite and reset links work. Other pages are not wired yet.
- **Not built yet:** the elevated agent that creates per-server Windows
  accounts (agent `StartProcess` and the other commands), NTFS quotas,
  domain/ACME and built-in TLS, host metrics and other
  server routes, the production UI. Power, console, Startup, Files, Players,
  Settings, Network, Activity, Backups and Schedules routes exist but run servers under the panel's own
  account for now: see `docs/API.md`. Firewall rules for allocated ports are
  written but unverified on Windows.

## Contributing

See `CONTRIBUTING.md`. Report security problems privately: see `SECURITY.md`.

## License

AGPL-3.0-only with additional attribution terms: see `NOTICE`. The official
AGPL text still has to be added as `LICENSE`.
