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
| `exosphere-auth` | Password hashing (Argon2id), TOTP 2FA, recovery codes, session tokens and expiry, login throttling. Pure logic, no database |
| `exosphere-store` | SQLite storage: sign-in flow (password, 2FA, sessions), admin actions, servers, owners, subuser permissions, audit log |
| `exosphere-web` | The HTTP API and the `exosphere-panel` program: public door for users, loopback-only admin door for the host PC (see `docs/API.md`) |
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

## Download

Windows builds are produced by CI, so you do not need to compile anything
yourself: open the **Actions** tab, run the **build** workflow, and download the
zip from the run's artifacts. Pushing a tag such as `v0.1.0` also publishes it
as a GitHub release. The zip includes a SHA-256 file to check the download.

## What is verified

- **Linux, automated:** 39 core tests, 6 supervisor unit tests, 9 supervisor
  process tests, 11 WebSocket and permission tests, 24 auth tests (including
  the RFC 4226 and RFC 6238 test vectors), 21 sign-in flow tests, 15 server-access tests and 24 HTTP API
  tests. The panel binary was also smoke-tested with curl. All pass; the suite was
  run 15 times in a row without failure after one test bug was fixed (the
  auth and store tests were run once).
- **Windows, CI:** the maintainer reports that the workspace compiles and the
  CI tests pass on `windows-latest`. The process tests that need `/bin/sh` are
  unix-only and do not run there.
- **Windows, runtime: not verified.** The Job Object limits, junction
  detection and everything in `docs/POC-RUNBOOK.md` have not been run on a real
  Windows machine yet.
- **Not built yet:** the elevated agent that creates per-server Windows
  accounts, NTFS quotas, firewall rules, domain/ACME and built-in TLS, wiring the permission checks to the real
  console, files and power routes, the real UI.

## Contributing

See `CONTRIBUTING.md`. Report security problems privately: see `SECURITY.md`.

## License

AGPL-3.0-only with additional attribution terms: see `NOTICE`. The official
AGPL text still has to be added as `LICENSE`.
