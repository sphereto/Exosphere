# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- `exosphere-core`: permission model (26 keys, deny by default), path sandbox,
  resource limits, Java/Bedrock/custom launch specs, agent command list.
- `exosphere-supervisor`: process supervisor with console ring buffer, safe
  command sending, clean stop then process-tree kill, Windows Job Object limits.
- `exosphere-poc`: runs one server and streams its console over a WebSocket
  with per-message permission checks.
- `exosphere-auth`: Argon2id passwords, TOTP 2FA, recovery codes, session
  tokens (stored hashed) and expiry, login throttling.
- `exosphere-store`: SQLite schema with migrations and the sign-in flow;
  host administrators must set up 2FA; admin user management; audit log.
- `exosphere-web` and the `exosphere-panel` program: sign-in, 2FA setup, sessions,
  CSRF and host protections, first-run setup and user management. Host
  administration is only reachable on a loopback listener; administrators
  cannot sign in over the internet.
- Servers: the host administrator creates servers (checked against the host's
  CPU, memory and disk), assigns owners and sets limits; owners manage subusers
  with the 26 per-server permissions, with a confirmation required for the
  four that can run code. Strangers get 404.
- CI on Linux and Windows, and a workflow that builds a Windows binary.
