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

`wire.rs` can carry commands over any byte stream, with both sides proving they
hold a shared key. On Windows it can run over a named pipe that only the
system, administrators and the panel's account can open, and the key lives in a
file locked the same way. The `exosphere-agent` service starts the pipe; the panel uses it
only with `--agent-service`.

## What is implemented

`PrepareFolder { server_id }` creates `<data_root>/<server_id>` (and the data
root if needed) with ordinary file calls. The path comes only from the
validated server id. It is safe to repeat. It fails with `AgentError::Failed`
if the target is a file, a symlink, a junction or other reparse point, or does
not resolve to a folder directly inside the data root. The reply is
`FolderReady { path, acl_applied }`, and `acl_applied` is always `false`.

`OpenFirewallPort` and `CloseFirewallPort` go to a `Firewall` backend
(`crates/exosphere-agent/src/firewall.rs`). One rule per server, port and
protocol, named `exosphere-<id>-<port>-<tcp|udp>`; the backend refuses any
other name, so it can never touch a rule the panel did not make. Opening is
safe to repeat, and closing a rule that is already gone is not an error. A
port outside the policy is `Refused` before the backend is reached.

- **Windows:** `NetshFirewall` runs `%SystemRoot%\System32\netsh.exe
  advfirewall firewall` (full path, no shell, no `PATH` lookup). It checks
  whether a rule exists by the exit code of `show rule`, never by its
  translated text. **UNVERIFIED: never compiled or run on Windows.** The exact
  argument lists are built by plain functions and tested on every platform.
- **Elsewhere:** `UnsupportedFirewall`; both commands return
  `AgentError::Unsupported`.
- `LocalAgent::with_firewall` takes a backend (tests use `MemoryFirewall`);
  `LocalAgent::new` picks the platform one. The firewall tests never use the
  real backend, so Windows CI does not change the CI machine's firewall.

## What returns Unsupported

After validation passes, these return `AgentError::Unsupported("<name> is not
implemented yet")`: `StartProcess`, `StopProcess`.

## Used by the panel

`exosphere-web` holds an `AgentLink` (a `LocalAgent` over `--data-dir`) and
sends `PrepareFolder` when the host admin creates a server; if it fails the
server record is rolled back. It sends the firewall commands when the host
admin adds or removes a port on the Network screen, and closes a server's rules
before deleting it (`docs/API.md`, "Network: ports"). Starting a server does **not** go through the
agent yet: the panel starts the process itself (see "Interim limits" in
`docs/API.md`), so a user who can run code in a server runs it as the panel's
account until `StartProcess` is implemented.

## Unverified on Windows

Nothing here has been compiled or run on Windows by the author. (The maintainer
reports the workspace compiles and CI passes on `windows-latest`; that does not
cover the firewall backend running against a real firewall.)

- The `netsh` firewall backend: whether the rule is made as intended, whether
  `show rule` exit codes behave as assumed on every Windows language, and
  whether the process has the rights to change the firewall.

- The Windows-only reparse-point check (file attribute `0x400`) in the same
  file is untested. Tests for links run on Unix only.
- The tests have only been run on Linux.

## Server accounts

`CreateServerAccount` makes the folder, a local account `exo-<id>` (in no
group) and restricts the folder to that account (modify), the agent's account,
administrators and the system. `RemoveServerAccount` deletes the account. An
existing account the panel did not make is never touched. The password is
random and never stored. Windows only, through Windows PowerShell, and only for an agent given a
backend with `with_accounts`.

With `--agent-service` the agent makes a server's account when the server first
starts, and the panel asks the agent to remove it when the server is deleted.
The folder stays unless the delete asked for the files to go too
(`RemoveServerFolder`: refused while the server runs; a link inside the folder
is removed, never followed). A removal that fails does not undo the delete: the answer
says so and how to finish by hand (`net user exo-<id> /delete`).

## Installing the service

In an administrator PowerShell. `--panel-sid` is the account the panel runs as
(`whoami /user`), and `--data-root` must equal the panel's `--data-dir`. Pass
the same `--ports` to both if you change them.

```
exosphere-agent install --data-root C:\exo\servers --panel-sid S-1-5-21-...
```

Then, as the panel's account, `exosphere-agent check`, and start the panel with
`--agent-service`. The panel then needs no admin rights to open firewall ports.
Remove with `exosphere-agent uninstall`.

Without `--agent-service` servers still run as the panel's account and are not
isolated from each other.

To let the service run Java servers, add the full path of `java.exe` at install,
in a folder every account can read (Program Files is one):

```
--runtime java=C:\Program Files\...\bin\java.exe
```

Starting a server through the agent makes its account if needed and locks its
folder. With `--agent-service` the panel now does this for Start, Stop and the console.
The `--runtime` name must match the program the panel would run (`java` for
Java servers). An agent installed before this needs uninstalling and installing
again. After a panel restart, pressing Start on a server the agent still runs
reconnects to it.

CPU and memory graphs work for these servers too. The panel's account may not
be allowed to read another account's processes, so every 10 seconds the panel
asks the agent (`ReadStats`), which runs as the system and measures the
server's program and everything it started. A server has no reading until the
agent has seen it twice, so its graph starts about 10 to 20 seconds after Start.
An agent installed before this needs uninstalling and installing again.

**Stopping the panel service.** Stop (or a PC shutdown) asks the panel to stop
by itself: the host starts the panel with `--stop-on-stdin` and writes `stop`
to its standard input. The panel then takes no new connections, answers the
requests under way (a browser tab left on the console can hold this up), closes
its database and exits. It gets 10 seconds to drain and the host waits up to 25
seconds in all before ending it as before; Windows is told the service is
stopping meanwhile. `panel.log` says which happened: "the panel stopped by
itself" or "the panel did not stop in time; ended it". The panel also stops if
the host goes away, which closes that input.

**Stopping the agent service stops the servers it runs first.** The panel gives
the agent each server's stop command when it starts it (Minecraft: `stop`). When
the agent is stopped, or the PC is shutting down (the agent asks Windows for the
early shutdown warning, which gives it longer), it types that command into every
server, waits up to 45 seconds for them to exit, and only then ends what is
left. A server that has no stop command, or does not stop in time, is ended.
Windows is told the stop may take up to 60 seconds. No server can be started
while this goes on. Stopping the panel does not touch the servers.

A server started by an agent from before this has no stop command on record and
is ended at once, so stop those from the panel first (and reinstall the agent).

## Easy install

`exosphere-setup.exe` does the install above for you. Run it as administrator
from the folder holding it, `exosphere-agent.exe` and `exosphere-panel.exe`.
Quick setup asks only for an administrator name and password and picks the
rest from this PC. `--advanced` asks about each choice. It installs the agent
and the panel as Windows services (see below), creates the administrator and
opens the browser, where you set up two-factor. A shortcut to the
administrator page is left on the desktop. If Exosphere is already installed,
run `exosphere-agent.exe uninstall` first.

If the PC has no Java, setup offers to install Eclipse Temurin 21 with the
Windows package manager (`winget`); Enter alone says no, and `--install-java`
says yes without asking. If that does not work, setup says where to get Java and
carries on. With several Javas installed the newest version is used.

Advanced setup also asks for a website or email address for PaperMC's download
service (empty leaves Paper out; see "Server software" in `docs/API.md`).

With `--advanced`, if the address users connect to lets other PCs in (not
`127.0.0.1`), the wizard also asks whether to open that port in Windows
Firewall and for an HTTPS certificate and key (`docs/HTTPS.md`). Quick setup
asks neither: the panel stays on this PC until you choose otherwise.

## The panel as a service

`exosphere-agent install-panel` installs the agent service and also makes the
panel a service, `ExospherePanel`. It starts with the PC, runs as a new
low-privilege account `exo-panel`, and is started again if it stops. It needs
no open window and no administrator rights to run.

```
exosphere-agent install-panel --data-root C:\Exosphere\servers ^
  --state-dir C:\ProgramData\Exosphere-panel [--grant C:\Exosphere\backups] ^
  -- --db C:\ProgramData\Exosphere-panel\panel.db --data-dir C:\Exosphere\servers ^
     --backups-dir C:\Exosphere\backups --memory-mib 8192 --cpu-cores 4 --disk-gib 100 ^
     --agent-service
```

`--state-dir` holds the panel's database and key, and is locked to `exo-panel`.
Two optional settings: `--open-port N` opens that TCP port in Windows Firewall
for the panel (one rule, `Exosphere-panel`, private and domain networks only),
and `--tls-cert FILE --tls-key FILE` copies a certificate and key into
`--state-dir` and starts the panel with HTTPS. For a Let's Encrypt domain, `--open-http-port 80` adds the rule for the
certificate check, and `--acme-domain` and `--acme-accept-terms` go after `--`
(`docs/HTTPS.md`). If the firewall cannot be
changed the install still completes and says so.
`--data-root` and each `--grant` folder are opened to it too. Everything after
`--` is the panel's own options. What the panel prints goes to `panel.log` in the
agent's folder, up to 10 MiB, fresh each time the service starts.
`exosphere-agent uninstall` removes both services,
the account and the `Exosphere-panel` firewall rule. `exosphere-setup` uses it.
