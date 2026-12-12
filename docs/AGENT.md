# Elevated agent (first piece)

The agent is the only part of Exosphere Panel meant to run with admin rights.
The web service sends it a fixed list of commands (`exosphere-core::agent`) and
nothing else. This page says what exists today. It is not a finished feature.

## What exists

The `exosphere-agent` crate provides:

- `AgentLink`, a trait with one method, `send(&AgentCommand)`, returning an
  `AgentReply` or an `AgentError`.
- `LocalAgent`, which runs inside the agent process. It checks every command
  with `AgentCommand::validate` against the agent's own `AgentPolicy` first. A
  failure returns `AgentError::Refused` and nothing is done.
- `MemoryAgent`, a test double that records commands.

There is no transport yet (no pipe, socket or service). `LocalAgent` is called
in-process only.

## What is implemented

`PrepareFolder { server_id }` creates `<data_root>/<server_id>` (and the data
root if needed) with ordinary file calls. The path comes only from the
validated server id. It is safe to repeat. It fails with `AgentError::Failed`
if the target is a file, a symlink, a junction or other reparse point, or does
not resolve to a folder directly inside the data root. The reply is
`FolderReady { path, acl_applied }`, and `acl_applied` is always `false`.

## What returns Unsupported

After validation passes, these return `AgentError::Unsupported("<name> is not
implemented yet")`: `CreateServerAccount`, `RemoveServerAccount`,
`StartProcess`, `StopProcess`, `OpenFirewallPort`, `CloseFirewallPort`.
A firewall command for a port outside the policy returns `Refused` instead.

## Used by the panel

`exosphere-web` holds an `AgentLink` (a `LocalAgent` over `--data-dir`) and
sends `PrepareFolder` when the host admin creates a server; if it fails the
server record is rolled back. Starting a server does **not** go through the
agent yet: the panel starts the process itself (see "Interim limits" in
`docs/API.md`), so a user who can run code in a server runs it as the panel's
account until `StartProcess` is implemented.

## Unverified on Windows

Nothing here has been compiled or run on Windows.

- The folder access restriction (ACL) is not written. The private function
  `apply_folder_acl` in `crates/exosphere-agent/src/local.rs` is the place for
  it and returns `Ok(false)`. Until it exists, a prepared folder has only the
  access it inherits from the data folder, and no server account is created.
- The Windows-only reparse-point check (file attribute `0x400`) in the same
  file is untested. Tests for links run on Unix only.
- The tests have only been run on Linux.
