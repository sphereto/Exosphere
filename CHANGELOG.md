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
- CI on Linux and Windows, and a workflow that builds a Windows binary.
