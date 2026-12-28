# Exosphere Panel

A self-hosted game server and Discord bot panel for Windows, written in Rust.
Java and Bedrock Minecraft servers and Node.js / Python / custom bots, with
per-user fine-grained permissions, reachable from the internet on your own
domain. First deployment: 1M1S Network.

Licence: AGPL-3.0-only (see `LICENSE`) plus attribution terms (see `NOTICE`).

## Status

Pre-release. The panel runs on Windows as a service, with each Java server under
its own restricted account, and has a web UI for everyday work: sign-in with
two-factor, console with live figures, files, players, backups, schedules,
users and accounts, network, startup, metrics, server software, SQLite database
files, panel and email settings, and HTTPS (your certificate or Let's Encrypt).
See `docs/ROADMAP.md` for what is left.

| Crate | What it is |
| --- | --- |
| `exosphere-web` | The HTTP API, the web UI and the `exosphere-panel` program: a public door for users and an admin door on this PC only (`docs/API.md`) |
| `exosphere-agent` | The elevated service that creates server accounts and runs servers, the installer and the setup wizard (`docs/AGENT.md`) |
| `exosphere-supervisor` | Runs one server: console, safe commands, clean stop, Job Object limits |
| `exosphere-store`, `exosphere-auth` | SQLite storage; passwords, two-factor and sessions |
| `exosphere-files`, `-players`, `-backups`, `-schedules` | The features of those names (`docs/`) |
| `exosphere-software`, `exosphere-mail` | Server downloads; email |
| `exosphere-core` | Permissions, path rules, limits and shared types |
| `exosphere-poc` | An early single-server test tool, not for exposing to a network |

## Install

Get a Windows build (below), then run `exosphere-setup.exe` as administrator.
Open the admin address it shows. For HTTPS, run it with `--advanced`.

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

- **CI, Linux and Windows:** formatting, Clippy, the Rust tests, and a browser
  test that drives the real panel (`docs/CI.md`).
- **CI, Windows only:** service install, setup wizard, HTTPS and firewall,
  account isolation, and a real Minecraft server that is downloaded, started,
  given a command and stopped.
- **Not yet verified:** joining from the game, starting again after a restart of
  the PC, Let's Encrypt itself, a real mail provider, access from the internet,
  and joining a Bedrock server from the game. `docs/WINDOWS-TEST.md` is the checklist.

## Contributing

See `CONTRIBUTING.md`. Report security problems privately: see `SECURITY.md`.

## License

AGPL-3.0-only, in `LICENSE`, with additional attribution terms in `NOTICE`.
