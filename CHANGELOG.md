# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Bedrock Dedicated Server can be installed and updated from **Server software**. Updates keep worlds, `server.properties`, the allowlist and permissions.
- A first-run page: on a fresh install the admin door offers to create the administrator, then set up two-factor.
- The console page shows uptime, CPU, memory, storage and port beside the console.
- The administrator can change a server’s limits and owner from the web UI.
- A **Databases** tab for SQLite: find, create, download and delete database files. The panel does not open them.
- Zip files can be unzipped from the files page. Existing files are never overwritten.
- An **Accounts** page for the administrator: disable and enable users, set a password and reset two-factor.
- Email can be set up, tested and turned off from **Panel settings**.
- A **Server software** page for the administrator: pick Vanilla or Paper and a version, and install it from the web UI.

### Security
- The content security policy no longer allows inline styles.

### Changed
- Stop and Kill are one button: it becomes Kill after a stop is asked for, and Kill asks first.
- Only a server's owner can accept the Minecraft EULA (the administrator when it has none). An administrator installing software for someone else leaves `eula.txt` alone, and the owner accepts on the console page.

### Fixed
- A server can no longer be deleted while software is being installed, or during a reinstall, restore or backup.
- A server can no longer be started, reinstalled, restored or backed up while its software is being installed.
- Installing software no longer writes through a link left in the server's folder. A planted link at the temporary download name made the panel overwrite the file it pointed to; `eula.txt` was written the same way.

### Added
- The `LICENSE` file (the unchanged AGPL-3.0 text).
- Automatic HTTPS certificates from Let's Encrypt: `--acme-domain` with `--acme-accept-terms`, renewal without a restart, a staging option, a wizard question and a port 80 firewall rule. Off unless asked. Tested against a stand-in authority and by hand against Pebble, not against Let's Encrypt itself.

### Fixed
- The build workflow asked cargo for a package called `exosphere-panel`, which does not exist. The package is `exosphere-web`; `exosphere-panel` is the program inside it.

### Fixed
- `exosphere-agent uninstall` waits for the services to stop and be gone, so an install can follow at once; program copies retry while the old one is still closing; Windows errors show their cause.
- With `--agent-service` the panel no longer says servers cannot be started when `--data-dir` is given.

### Changed
- The "servers run under THIS account" warning is no longer shown with `--agent-service`.
- `argon2` 0.6. Passwords already stored still work; a test keeps a hash made before the upgrade.
- `sysinfo` 0.40. Building from source now needs Rust 1.95 or newer. Host totals show null if the system cannot be asked.

### Changed
- `exosphere-setup` now installs the panel as a Windows service (under its own account) instead of a start file.

### Added
- Server software: the administrator can list Minecraft versions and install Mojang's server jar or Paper into a Java server (`GET /api/admin/software`, `.../versions`, `POST /api/admin/servers/{id}/software`). Downloads go only to Mojang and PaperMC over HTTPS, are checked against the publisher's checksum, replace the jar all-or-nothing and keep the old one as `server.jar.previous`. The Minecraft EULA must be accepted in the request. A new crate, `exosphere-software`, does the downloading.
- `--contact <website or email>` on the panel (and a question in advanced setup), which PaperMC requires; without it Paper is not offered.
- Setup offers to install Java (Temurin 21) with `winget` when there is none, and now picks the newest installed Java by version: it used to pick by name, which put Java 8 above Java 21.
- Deleting a server can also delete its folder: `delete_files: true` in the delete request (default false, so nothing changes unless asked). With `--agent-service` the agent does it (new `RemoveServerFolder` command, refused while the server runs); otherwise the panel does. Links inside the folder are removed, never followed. The answer has `files_deleted`, and a failure is a `warning`, not a reason to keep the server. Backups are kept.
- `GET /api/setup` on the admin door says whether the administrator still has to be created and whether this panel can run servers, for a first-run page. An agent installed before this needs reinstalling for the new command.
- The CPU and memory history is saved in the panel's database and read back at start, so graphs no longer empty when the panel restarts (there is a gap for the time it was off). Readings older than 24 hours are removed hourly, and deleting a server deletes its history. This adds one table (`metrics`) to the database.
- Stopping the agent service (or shutting the PC down) now stops the servers it runs the way the panel would: the panel gives the agent each server's stop command when it starts it, and the agent types it into every server and waits up to 45 seconds before ending what is left. Servers with no stop command are ended at once. Before this, stopping the agent ended every server instantly. The agent now asks Windows for the early shutdown warning so there is time. An agent installed before this needs uninstalling and installing again.
- Stopping the panel service (or shutting the PC down) now asks the panel to stop by itself instead of ending it: `exosphere-panel --stop-on-stdin` stops on a line `stop` on its standard input, or when that input closes. It takes no new connections, lets requests and backups under way finish (10 seconds for connections, 25 in all before the host ends it), and closes its database. `panel.log` records which happened. Without the option the panel behaves as before.
- CPU and memory graphs for servers run by the agent service. The panel asks the agent for each server's reading (`ReadStats`) every 10 seconds, since its own account may not be allowed to read another account's processes. An agent installed before this needs uninstalling and installing again.
- With `--agent-service`, deleting a server now removes the Windows account the agent made for it. If that fails the server is still deleted and the answer carries a `warning` with the command to finish by hand. The folder is still left in place.
- `exosphere-setup --advanced` asks, when the address lets other PCs in, whether to open the panel's port in Windows Firewall and for an HTTPS certificate and key. Quick setup is unchanged.
- `exosphere-agent install-panel --open-port N` makes one firewall rule for the panel (`Exosphere-panel`, private and domain networks only); `--tls-cert` and `--tls-key` copy a certificate into the panel's own folder. `uninstall` removes the rule.
- HTTPS for the public door: `--tls-cert` and `--tls-key`, renewed certificates picked up without a restart (docs/HTTPS.md).
- `exosphere-agent install-panel`: the panel as a Windows service under its own account.
- `exosphere-setup`: console installer with quick and `--advanced` setup (agent service, start file, first administrator).
- With `--agent-service`, Start, Stop and the console go through the agent, so each server runs as its own account.
- Agent: starts servers under their own accounts; `--runtime name=path` at install.
- Agent: runs servers and carries their console (no Windows launcher connected yet).
- Agent: memory and CPU limits and whole-tree stop for programs it starts; the panel keeps access to locked folders.
- Agent: starts a program as a server's account (not used by the panel yet).
- `exosphere-agent` Windows service and the panel option `--agent-service`.
- Agent: Windows named pipe and locked key file for the protocol (not used yet).
- Agent: a key-checked protocol between panel and agent (not connected yet).
- `docs/ROADMAP.md`, including the setup wizard.
- Agent: create and remove a Windows account per server and restrict its folder to it. Not used by the panel yet.
- Whole-PC CPU, memory, disk and allocated limits for the administrator (`/api/admin/host`). No page yet.
- Server CPU and memory metrics: history and CSV export (`metrics.read`). No page yet.
- Web UI, first slice, built into the program: sign-in, two-factor (including
  first-time setup and recovery codes) and the server list with Start and Stop.
- Web UI, second slice: live console with power buttons, file browser (upload,
  download, new, rename, delete) and file editor.
- Web UI, third slice: startup, backups and network pages.
- Web UI, fourth slice: schedules and users pages.
- Web UI, fifth slice: invite and password reset pages, and the forgot-password link.
- Web UI, sixth slice: settings, activity and players pages.
- Web UI, seventh slice: account page (password, two-factor status) and the admin New server page, with the Servers, Account and Admin tabs.
  Rebuild the pages from the design with `tools/ui-build.py`.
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
- Email (`exosphere-mail`, SMTP over TLS or STARTTLS, plain text only): invite
  people to a server by email (single-use links, 7 days, rate limited,
  re-checked when used), invite a server's first owner, forgotten-password
  reset links (generic answer, host admins excluded, signs out every device,
  two-factor still required), and host-admin SMTP settings with a test email.
  Accounts can have an email address (unique, set by the host admin or by
  accepting an invite).
- Secrets in the database (two-factor secrets, the SMTP password) are
  encrypted with a key in a separate file (`<db>.key`, `--key` to move it).
  Older plain values still work. The program refuses to start with a damaged
  key file rather than making a new one.
- `exosphere-agent`: first piece of the elevated-agent protocol. `AgentLink`
  trait, `LocalAgent` (validates every command, then implements only
  `PrepareFolder`, without the Windows ACL step) and a `MemoryAgent` test
  double. The other commands return `Unsupported`. Not verified on Windows.
  See `docs/AGENT.md`.
- Power and console in `exosphere-web` (step 4): `POST /api/servers/{id}/power`
  (start, stop, restart, kill, each its own permission), `GET .../status`, and
  a console WebSocket that checks `console.view` on connect and on a timer and
  `console.send` on every command, follows restarts, and is closed when the
  session or permission goes. Power actions and command use are audited (not
  command text). Creating a server prepares its folder through the agent
  (rolled back on failure); deleting a server kills its process. New flags:
  `--data-dir`, `--java`, `--jar`. Interim: servers run under the panel's
  account until the agent can start them.
- Startup (step 3, first piece): the host admin registers runtimes (Java,
  Node.js, Python, other) by name; each server stores a runtime and start
  command (`startup.read` and `startup.write`, audited). The command is split
  into words with no shell. Servers with settings start from them, others
  keep the step-4 host defaults. A runtime in use cannot be removed.
- `exosphere-players`: pure functions that read and edit Minecraft player lists
  (Java whitelist, ops, bans, IP bans; Bedrock allowlist and permissions) with
  Minecraft's file layout, validation, size limits and `offline_uuid`. File
  formats are from memory, not checked against a real server. See
  `docs/PLAYERS.md`.
- Files and Players routes in `exosphere-web` (step 3): list, read, download,
  save, upload, mkdir, rename, delete and zip extraction inside a server's own
  folder, each with its own permission and audited; player lists (whitelist,
  ops, bans, IP bans, Bedrock allowlist and permissions) with edits refused
  while the server runs. Raw file bytes are accepted only for `PUT` on the
  content route, and an upload body is read only after the permission check.
  Adds `tokio-util`. The minimum Rust version is now stated as 1.89, which the
  lockfile and `zip` already required.
- Settings routes in `exosphere-web` (step 3): `POST /api/servers/{id}/rename`
  now also saves an optional description (new `description` column on
  servers, up to 200 characters, shown in the server JSON), and
  `POST /api/servers/{id}/reinstall` (`settings.reinstall`) stops the server
  and runs the agent's folder preparation again without touching any file.
  Starting is refused while it runs; the outcome is audited. There is no
  install script yet.
- Network routes (step 3): a server's ports ("allocations") in a new
  `allocations` table. `GET /api/servers/{id}/allocations` needs
  `network.read`; adding, removing and choosing the primary port are the host
  administrator's, on the admin door only. Ports come from a host-wide list
  (`--ports`), each pair belongs to one server, at most 5 per server. The
  record and the firewall rule are changed in an order that never leaves a
  port open without a record, and deleting a server closes its rules first.
- Activity route (step 3): `GET /api/servers/{id}/activity` (`activity.read`)
  lists a server's log newest first, with filters (user, type, time range) and
  paging. The `audit` table gains a `server_id` column; entries written before
  this version have none and are not listed. The log is now append-only
  (database triggers refuse update and delete). Subusers see no IP addresses
  and no detail on membership entries; the owner and host administrator see
  everything.
- `exosphere-backups` (from the T4 thread): zip backups of one server's
  folder with SHA-256 checksums, count and size quotas, lock and delete, and
  all-or-nothing restore through a staging folder. See `docs/BACKUPS.md`.
- `exosphere-schedules` (from the T5 thread): five-field cron with next-fire
  times for a fixed UTC offset, the schedule and task model with validation,
  and a deterministic runner driven by `poll(now)`. See `docs/SCHEDULES.md`.
- Backups routes (step 3): list, make, download, lock, delete and restore
  (`backups.read|create|delete|restore`, audited), at most one job per server,
  restore only with the server stopped and never startable meanwhile. Backups
  live in `--backups-dir` (default next to `--data-dir`); their names are in a
  new `backup_names` table. Quota is 10 backups and 10 GiB per server for now.
- Schedules routes and runner (step 3): list, create, change and delete
  (`schedules.read|manage`, 20 per server, audited) in a new `schedules` table;
  a background runner (one scheduler per server) sends commands, starts and
  stops servers and makes backups, and records each schedule's last run. The
  time zone is `--utc-offset` (default UTC). Whoever adds a task needs the
  permission that doing it by hand needs. The Activity screen gains a
  `schedules` type.
- Agent: `OpenFirewallPort` and `CloseFirewallPort` now work through a
  `Firewall` backend. The Windows backend (`netsh advfirewall`) is
  **unverified**; other platforms report `Unsupported`. The web service now
  passes `--ports` to the agent's policy too.
