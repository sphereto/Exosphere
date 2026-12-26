# Exosphere Panel HTTP API (sign-in and accounts)

The `exosphere-panel` program opens two listeners:

| Door | Default address | Who uses it |
| --- | --- | --- |
| Public | `127.0.0.1:8080` | Ordinary users, over the internet (behind HTTPS) |
| Admin | `127.0.0.1:8745` | The host administrator, on the host PC only |

The admin address must be a loopback address; the program refuses anything
else. The admin routes (`/api/setup`, `/api/admin/*`) do not exist on the
public door. Host administrators cannot sign in on the public door; they get
the same "invalid username or password" as a wrong password.

TLS is not built in yet. For anything beyond localhost, put the public door
behind a TLS reverse proxy you run and start the program with
`--host panel.example.com --secure-cookies` (and `--trust-forwarded-for` only
if that proxy sets `X-Forwarded-For`).

```text
exosphere-panel --db C:\exo\panel.db [--public ADDR] [--admin ADDR]
                [--host NAME]... [--secure-cookies] [--trust-forwarded-for]
                [--memory-mib N --cpu-cores N --disk-gib N [--reserved-mib N]]
```

## Rules every request follows

- Bodies are JSON, with `Content-Type: application/json`, at most 16 KiB.
- State-changing calls need an `Origin` that matches the `Host` (scripts that
  send neither `Origin` nor `Sec-Fetch-Site` are allowed), and, once signed in,
  an `X-CSRF-Token` header carrying the `csrf` value from sign-in or `/api/me`.
- The `Host` header must be one the door expects (pinned domain on the public
  door; `127.0.0.1`, `localhost`, `[::1]` plus the port on the admin door).
- Sessions use an `HttpOnly`, `SameSite=Strict` cookie (`__Host-` prefixed and
  `Secure` when `--secure-cookies` is on). The server keeps only a hash.
- Errors are `{"error": "..."}`. `429` includes `Retry-After`.

## Routes

| Method and path | Needs | Result |
| --- | --- | --- |
| `POST /api/login` `{username, password}` | | `{"status":"signed_in","csrf"}`, `{"status":"needs_code"}` or `{"status":"must_enroll"}` |
| `POST /api/login/code` `{code}` | pending cookie | `{"status":"signed_in","csrf"}`. `code` is the 6-digit code or a recovery code |
| `POST /api/2fa/start` | pending cookie, or session + CSRF | `{"secret","otpauth_uri"}` |
| `POST /api/2fa/confirm` `{code}` | same | `{"recovery_codes":[...],"signed_in", "csrf"?}` (shown once) |
| `GET /api/me` | session | `{id, username, is_admin, totp_enabled, email, csrf}` |
| `POST /api/logout` | session + CSRF | |
| `POST /api/password` `{old, new}` | session + CSRF | signs out other devices |
| `POST /api/setup` `{username, password}` | admin door | creates the host administrator, only while none exists |
| `GET /api/setup` | admin door | `{needed, can_run_servers}`: `needed` is true until the administrator exists, which is what a first-run page asks; `can_run_servers` is false for a panel started without `--data-dir` or a budget |
| `GET /api/admin/users` | admin session | list |
| `POST /api/admin/users` `{username, password, email?}` | admin session + CSRF | creates an ordinary user (never an admin) |
| `POST /api/admin/users/{id}/email` `{email}` | admin session + CSRF | sets the address, or clears it with `null`; `409` if another account uses it |
| `POST /api/admin/users/{id}/disable` / `enable` | admin session + CSRF | |
| `POST /api/admin/users/{id}/reset-password` `{password}` | admin session + CSRF | signs the user out everywhere |
| `POST /api/admin/users/{id}/reset-2fa` | admin session + CSRF | for a lost authenticator |

Host administrators must set up 2FA on first sign-in (`must_enroll`).

### Servers and who can use them

Roles: the **host administrator** creates servers and sets limits, owners and
deletions (admin door only); an **owner** (assigned by the administrator) has
all 26 permissions on their server and manages its subusers but cannot create
servers; a **subuser** has exactly the permissions an owner ticked. Someone with
no access to a server gets `404`, never `403`, so server ids cannot be probed.

| Method and path | Needs | Result |
| --- | --- | --- |
| `GET /api/permissions` | session | the 26 permission keys, each with `high_impact` |
| `GET /api/servers` | session | the servers you can see, with your `role` and `permissions` |
| `GET /api/servers/{id}` | session | one server (`id`, `name`, `description`, `kind`, limits), your role and permissions |
| `POST /api/servers/{id}/rename` `{name, description?}` | `settings.rename` + CSRF | the Settings screen's Save changes; see Settings below |
| `GET /api/servers/{id}/members` | owner or admin | subusers and their permissions |
| `POST /api/servers/{id}/members` `{username, permissions:[...], confirm_high_impact}` | owner or admin + CSRF | adds an existing account or changes its permissions |
| `POST /api/servers/{id}/members/{user_id}/remove` | owner or admin + CSRF | |
| `POST /api/admin/servers` `{id, name, kind, memory_mib, cpu_cores, disk_gib, owner?}` | admin door | `kind` is `java`, `bedrock` or `custom`; checked against the host budget |
| `POST /api/admin/servers/{id}/owner` `{username}` | admin door | the previous owner loses all access |
| `POST /api/admin/servers/{id}/limits` `{memory_mib, cpu_cores, disk_gib}` | admin door | |
| `POST /api/admin/servers/{id}/delete` `{delete_files?}` | admin door | `delete_files` (default false) also deletes the server's folder, which is its world and everything else it made; the backups are kept either way. A body that is not JSON of that shape is refused and nothing is deleted. The answer has `files_deleted`. Closes the server's firewall rules first (refused if one cannot be closed); with `--agent-service`, then removes its Windows account. If that fails the server is still deleted and the answer carries a `warning` saying how to remove the account by hand. Without `delete_files` the folder is left in place |

Four permissions let a user run code as the server's limited account:
`console.send`, `files.write`, `schedules.manage` and `startup.write`. Granting
any of them is refused with `400` and a `high_impact` list until the request
repeats with `"confirm_high_impact": true`. Subusers can be added by username
(an existing account) or invited by email, below.

Start the program with `--memory-mib`, `--cpu-cores` and `--disk-gib` (and
optionally `--reserved-mib`, default 4096, kept back for Windows) so it knows
how much of the PC can be given to servers. Without them, creating servers
returns `503`.

## Running a server: power, status, console

These need the program to be started with `--data-dir` (and `--java` for Java
servers). Without `--data-dir` they answer `503`, but only to people who have
the permission: everyone else gets `404`/`403` first, so the host's setup is
not revealed.

| Method and path | Needs | Result |
| --- | --- | --- |
| `POST /api/servers/{id}/power` `{action}` | `power.start`, `power.stop`, `power.restart` or `power.kill` for that action, + CSRF | `start`: `200 {state, pid}`. `stop`, `restart`, `kill`: `202`, finished in the background. `409` if already running (start) or not running (stop, kill), or if the server cannot start (the message says why: no Java registered, jar missing, no start command). `restart` of a stopped server starts it |
| `GET /api/servers/{id}/status` | any access to the server | `{state: "running", pid}` or `{state: "stopped", code}` |
| `GET /api/servers/{id}/console` (WebSocket) | `console.view` | see below |

The console socket signs in with the session cookie. The `Origin` header, when
present, must name the host that was connected to. Messages from the server
are JSON: `line` (`seq`, `stream`, `text`), `state` (`running`, `code`), `ack`,
`error`, `notice`. The client sends `{"type":"command","text":"..."}` and
nothing else (power is the route above).

- `console.send` is checked against the database for **every command**, at the
  moment it is sent. A refused command is not written to the server.
- Every 2 seconds (configurable in code) the session and `console.view` are
  checked again; if either is gone the socket is closed with code 1008.
- When the server restarts, the same socket receives the new run's history and
  continues.
- Power actions and the fact that a command was sent are written to the audit
  log (user, action, server, IP). **The text of commands is not logged**,
  because commands can carry passwords.

Creating a server also creates its folder `<data-dir>/<id>` through the agent.
If that fails, the server is not created. Deleting a server kills its process
but leaves its folder in place.

**Interim limits (step 4).** Server processes are started by the panel itself
and run under the panel's own Windows account; each server does not yet have
its own account, ACLs or NTFS quota, and servers stop when the panel stops.
Memory and CPU limits come from the Job Object and have not been run on
Windows. Until the agent starts servers, give `console.send`, `files.write`
and `startup.write` only to people you would let run a program on the PC.
Without per-server settings (below), a Java server runs the host's `--java`
with `--jar` (default `server.jar`) from its folder, and Bedrock runs
`bedrock_server.exe` from its folder. A `custom` server cannot start until its
start command is set.

## Settings: rename, description, reinstall

The Settings screen has Save changes and Reinstall. Both check the permission
first (no access at all is `404`).

| Method and path | Needs | Result |
| --- | --- | --- |
| `POST /api/servers/{id}/rename` `{name, description?}` | `settings.rename` + CSRF | `200`. `name` is 1 to 48 characters. `description` is at most 200 characters on one line; leave it out to keep the current one, send `""` to clear it. A bad value is `400` and **nothing** is saved. The description is not copied into the audit log |
| `POST /api/servers/{id}/reinstall` | `settings.reinstall` + CSRF | `202 {status: "reinstalling"}`, finished in the background. `409` if it is already being reinstalled. `503` when the host is not set up to run servers (no `--data-dir`) |

What reinstall does today: it **stops the server** (a polite stop, then a
forced one after the stop timeout) and runs the agent's `PrepareFolder` again,
which recreates a missing server folder and, once the agent can do it on
Windows, re-applies the folder's permissions. **It does not change or delete
any file in the server's folder.** There is no install script, jar download or
template yet; they come with server templates.

- While it runs, starting the server answers `409 "the server is being
  reinstalled"`. The mark is cleared when it ends, including when it fails.
- It stops a running server by itself: `settings.reinstall` is enough, the
  person does not also need `power.stop`. Give it to people you would let stop
  the server.
- The result is written to the audit log (`server_reinstall` when accepted,
  then `server_reinstall_done` or `server_reinstall_failed`) and, if the server
  has a console, as a system line there. Failure details go to the host's log,
  never to the user.
- The debug-information card's **Host** line has no data behind it yet (it
  needs the host name from Panel settings). Server id and limits are in
  `GET /api/servers/{id}`.

## Startup: runtimes and start commands

The host admin registers **runtimes** (Java 17, Java 21, Node.js, Python...) as
names for programs on the PC. Users choose a name, never a path.

| Method and path | Needs | Result |
| --- | --- | --- |
| `GET /api/admin/runtimes` | admin door | every runtime with its path |
| `POST /api/admin/runtimes` `{name, path, kind}` | admin door + CSRF | `kind` is `java`, `node`, `python` or `other`. The path must be absolute and name an existing file. Names are `a-z 0-9 - .`, up to 32 |
| `POST /api/admin/runtimes/{name}/delete` | admin door + CSRF | refused while a server uses it |
| `GET /api/runtimes` | session | names and kinds only, no paths |
| `GET /api/servers/{id}/startup` | `startup.read` | `{kind, editable, runtime, command, default_command, runtimes}`; `default_command` is shown for Java; `editable` is false for Bedrock |
| `POST /api/servers/{id}/startup` `{runtime, command}` | `startup.write` + CSRF | saved and audited |

Rules: a Java server needs a Java runtime and a command; a custom server
(a bot, say) needs any runtime and a command; a Bedrock server runs a fixed
program and cannot be set. The command is what follows the runtime on the
command line (for Java, for example `-Xmx4G -jar paper.jar nogui`). There is
**no shell**: it is split into words (double quotes group words) and handed to
the program as they are, so `;`, `$HOME`, pipes and backticks are plain text.
At most 1000 characters and 64 words, no control characters. A server with
settings starts from them in place of the host defaults. If the registered
program is gone, the start fails with a message that does not reveal the
path.

`startup.write` can still change what the server runs (for example JVM
flags), which is why it is one of the four permissions that need a
confirmation when granted. Environment variables (and encrypted bot tokens)
come with the Discord bot step.

## Files

All paths are relative to the server's own folder: no leading slash, `""` is
the folder itself. Every call checks the permission first (no access at all is
`404`); with no `--data-dir` the answer is `503`. The path rules, and the
refusal to follow symlinks, junctions and other links, are in `docs/FILES.md`.
Bad paths are `400` with the reason; `404` not found; `409` already exists or
wrong kind; `413` too large.

| Method and path | Needs | Result |
| --- | --- | --- |
| `GET /api/servers/{id}/files?path=` | `files.read` | `{path, entries: [{name, is_dir, size, modified}]}`, folders first |
| `GET /api/servers/{id}/files/content?path=` | `files.read` | `{content, size}` for the editor. `413` over 2 MiB, `415` if not UTF-8 text |
| `GET /api/servers/{id}/files/download?path=` | `files.read` | the raw file, streamed, always `attachment` and `application/octet-stream` |
| `PUT /api/servers/{id}/files/content?path=` | `files.write` + CSRF | the request body (`Content-Type: application/octet-stream`) becomes the file, replaced atomically. Editor saves and uploads. At most 64 MiB; the body is read only after the permission check |
| `POST /api/servers/{id}/files/mkdir` `{path}` | `files.write` + CSRF | one level; the parent must exist |
| `POST /api/servers/{id}/files/rename` `{from, to}` | `files.write` + CSRF | `409` if `to` exists |
| `POST /api/servers/{id}/files/delete` `{path}` | `files.delete` + CSRF | files and folders; the root itself is refused; a folder containing a link is refused whole |
| `POST /api/servers/{id}/files/extract` `{path, dest}` | `files.write` + CSRF | unpacks a zip already in the folder. Never overwrites, all or nothing, zip-slip and zip-bomb limits. `{files, folders, bytes}` |

The raw-bytes content type is accepted only for `PUT` on the content route;
every other write still needs `application/json`. Writes, renames, deletes,
folder creation and extraction are audited with the server and path. Reads are
not. There is no disk quota yet (that is the NTFS quota in the agent), and no
streaming upload: anything over 64 MiB must wait for one.

## Network: ports

A server's ports ("allocations"). Reading needs `network.read` (no access at
all is `404`). **Changing ports is the host administrator's alone**, on the
admin door (`127.0.0.1`), because a port is shared by the whole host and opens
a hole in its firewall; there is no permission to delegate it, so even a
server's owner cannot. The public door does not have those routes.

| Method and path | Needs | Result |
| --- | --- | --- |
| `GET /api/servers/{id}/allocations` | `network.read` | `{allocations: [{port, proto, alias, notes, primary}], limit}`, primary first, then by port. `limit` is 5 |
| `POST /api/admin/servers/{id}/allocations` `{port, proto?, alias?, notes?}` | host admin + CSRF | `201` with the new entry. `proto` is `"tcp"` or `"udp"`; left out it is UDP for Bedrock and TCP otherwise. `alias` up to 64 and `notes` up to 100 characters on one line |
| `POST /api/admin/servers/{id}/allocations/primary` `{port, proto}` | host admin + CSRF | `200` |
| `POST /api/admin/servers/{id}/allocations/remove` `{port, proto}` | host admin + CSRF | `200` |

- **Where ports come from.** One host-wide list, given to the panel with
  `--ports "25565-25599, 19132"`. Without it no port can be allocated (`400`).
  The agent checks the same list again before it touches the firewall.
- **Rules.** A port and protocol pair belongs to at most one server (`409`;
  the message does not say which). At most 5 per server (`409`). The first port
  added is the primary. The primary cannot be removed while others remain
  (`409`): make another one primary first.
- **Firewall order, so a port is never open without a record.** Add writes the
  record, then opens the firewall; if that fails the record is removed again
  and the answer is `500` (or `503` when this host has no firewall backend).
  Remove closes the firewall first, then deletes the record; if closing fails
  the record stays. Deleting a server closes all its rules first and is
  refused if any cannot be closed (a retry closes the rest). Why a firewall
  call failed goes to the host's log, never to the user.
- `503` also when the host has no `--data-dir` (no agent).
- Every change is audited (`allocation_added`, `allocation_primary`,
  `allocation_removed`, and `allocation_open_failed`).
- **Not covered yet.** The screen's "IP address" column has no data: the panel
  does not know the host's public address until Panel settings exists. The
  rules are not tied to the server's account (that needs `StartProcess`). Only
  the port is open; nothing checks that something is listening.
- Removing an allocation whose port has since left `--ports` is refused by the
  agent until the port is added back to the list.

## Activity: who did what

`GET /api/servers/{id}/activity` needs `activity.read` (no access at all is
`404`). It returns this server's log, newest first:
`{entries: [{id, at, user, action, type, detail, ip}], next_before}`.

Query string, all optional: `user` (a username), `type` (`power`, `console`,
`files`, `players`, `users`, `network`, `backups`, `schedules`, `settings`, `other`; any
other value is `400`), `since` (seconds since the epoch, inclusive), `until`
(exclusive), `limit` (default 100, at most 500) and `before`. For the next,
older page pass the previous answer's `next_before` as `before`; it is `null`
on the last page. A `user` nobody has that name gives an empty list (after the
permission check). The screen's "Today, 24h, 7d, 30d" ranges are `since`
values the page works out itself.

- **Read only.** There is no route to add or change an entry, and the
  database refuses any `UPDATE` or `DELETE` on the log (triggers), so the log
  is append-only for the panel itself too.
- **What belongs to a server.** Entries written for one server carry its id
  (power, console, files, players, members and invitations, ports, settings,
  startup). Sign-ins, account changes and password resets belong to no server
  and are not listed. **Entries from before this version have no server id and
  are not listed**; they stay in the database.
- **Who sees what.** The host administrator and the server's owner see
  everything. A subuser with `activity.read` sees no IP addresses (`ip` is
  `null`) and no `detail` on the `users` type (invited email addresses, who was
  given which permissions). This is stricter than the design, which shows
  addresses to everyone; change `exosphere-store/src/activity.rs` if you
  disagree.
- **Detail.** Short and about the target: the path for files, `port/proto` for
  ports, the email for an invitation. Console commands are recorded as
  "a command was sent", never the command itself (it can hold secrets).
- Deleting a server keeps its entries; the delete is the last one.

## Backups

All under `/api/servers/{id}/backups`; a server nobody may see is `404`.
Backups are zip files of the server's folder in `backups_root/<server id>`
(`--backups-dir`, default a `backups` folder next to `--data-dir`), never
inside the server's own folder. The rules (checksums, quotas, what is skipped)
are in `docs/BACKUPS.md`.

| Request | Needs | Result |
| --- | --- | --- |
| `GET .../backups` | `backups.read` | `{backups: [{id, name, created, size, sha256, locked}], limit: {count, bytes}, used_bytes}`, newest first |
| `POST .../backups` `{name?}` + CSRF | `backups.create` | `201` with the backup and `skipped: {links, other}`; a name is 1 to 64 characters on one line (default "Backup") |
| `GET .../backups/{backup}/download` | `backups.read` | the zip, with its checksum in `X-Content-SHA256` |
| `POST .../backups/{backup}/lock` `{locked}` + CSRF | `backups.delete` | a locked backup cannot be deleted |
| `POST .../backups/{backup}/delete` + CSRF | `backups.delete` | `409` if locked |
| `POST .../backups/{backup}/restore` + CSRF | `backups.restore` | replaces the server's files; `{status, files, dirs, bytes}` |

- **One job per server.** Making, locking and deleting take one slot;
  restoring and reinstalling take it too and also stop the server from
  starting. A second request meanwhile gets `409` saying what is running.
- **Restore needs the server stopped** (`409` otherwise). The checksum is
  checked before anything changes, and the swap is all or nothing: a damaged
  or failing restore leaves the server's files as they were.
- **Quota** is 10 backups and 10 GiB per server for now; over it is `409`.
  Making room is deleting an unlocked backup.
- **Making a backup of a running server** is allowed, but files change while
  they are copied, so the copy can be inconsistent. Stop the server, or send
  `save-all` and `save-off`, for a copy that is sure to be whole.
- **Names** are kept in the panel's database (the zip files do not hold them).
- Making and restoring happen within the request, which can take minutes for
  a large server. Entries on the Activity screen: `backup_created`,
  `backup_locked`, `backup_unlocked`, `backup_deleted`, `backup_restored` and
  `backup_restore_failed`, with the backup id as detail.
- Downloads are not audited. A server's backups are not removed when the
  server is deleted.

## Schedules

| Request | Needs | Result |
| --- | --- | --- |
| `GET .../schedules` | `schedules.read` | `{schedules: [...], limit: 20, utc_offset_minutes}` |
| `POST .../schedules` + CSRF | `schedules.manage` | `201` with the schedule |
| `POST .../schedules/{schedule}` + CSRF | `schedules.manage` | replaces its settings and tasks |
| `POST .../schedules/{schedule}/delete` + CSRF | `schedules.manage` | |

The body of create and update is `{name, cron, enabled?, only_when_online?,
tasks}`; `enabled` defaults to true. A task is one of
`{"type":"command","text":"say hi"}`, `{"type":"wait","seconds":300}`,
`{"type":"power","action":"start|stop|restart|kill"}` or `{"type":"backup"}`.
A schedule comes back as `{id, name, cron, enabled, status ("active" or
"paused"), only_when_online, tasks, last_run, last_status, last_error,
next_run}`. `last_status` is `""` (never run), `running`, `ok`, `failed` or
`interrupted` (the panel stopped during the run). `next_run` is `null` when
paused. The cron dialect and every limit are in `docs/SCHEDULES.md`.

- **Time zone.** Cron times are read in the host's time zone, `--utc-offset`
  (for example `+08:00`; default UTC). It is a fixed offset with no daylight
  saving: change it when the clocks change.
- **Who may add a task.** Tasks run later with no one signed in, so adding or
  changing one needs the permission that doing it by hand needs:
  `console.send` for a command, `power.start|stop|restart|kill` for a power
  task, `backups.create` for a backup. Editing checks only tasks that are new
  or changed, so someone may still pause or rename a schedule. Taking a
  permission away later does not stop schedules that already exist.
- **Who sees what.** Anyone with `schedules.read` sees the commands in the
  tasks. Do not put a secret in a command. The run record, the audit log and
  errors never contain command text.
- **Running.** A background runner (started with `--data-dir`) polls once a
  second. Each server has its own scheduler on its own thread, so a long task
  holds up only that server. Nothing is caught up after the panel was
  stopped; a schedule that is more than a minute late is skipped. Start, stop
  and kill aim at a state: starting a running server is a success. A failed
  task stops the run and is recorded as `task N failed: <reason>`.
- **Limits.** 20 schedules per server. Entries on the Activity screen:
  `schedule_created`, `schedule_updated`, `schedule_deleted` (the name as
  detail). Backups a schedule makes are named "Scheduled backup" and appear on
  the Activity screen with no user.

## Players

Java servers have `whitelist`, `ops`, `banned_players`, `banned_ips`; Bedrock
servers have `allowlist` and `permissions`; other kinds answer `409`.

| Method and path | Needs | Result |
| --- | --- | --- |
| `GET /api/servers/{id}/players` | `players.read` | `{kind, running, lists: {<name>: [{name, id, detail}]}}` |
| `POST /api/servers/{id}/players/add` `{list, name, ...}` | `players.manage` + CSRF | `201`. Extra fields: `id` (Java UUID or Bedrock XUID), `level` (ops, 1 to 4, required), `bypasses_player_limit`, `reason`, `expires` (bans), `permission` (Bedrock: visitor, member, operator) |
| `POST /api/servers/{id}/players/remove` `{list, name}` | `players.manage` + CSRF | removes every entry with that name |

- **Changes are refused (`409`) while the server runs.** A running Minecraft
  server keeps these lists in memory and can overwrite the files.
- Java entries need a UUID. Looking a name up needs the network, which the
  panel does not use yet, so without `id` the panel works the UUID out itself
  **only** if `server.properties` says `online-mode=false`; otherwise the
  request is refused (`400`) and must carry the UUID.
- Bans record the signed-in user as the source (`Exosphere (<username>)`), the
  time in Minecraft's format, and `forever` unless `expires` is given. Bedrock
  `permissions` is keyed by XUID.
- A list file that is damaged answers `422` and is left untouched. The file
  formats come from the `exosphere-players` crate and are not yet checked
  against a real Minecraft server (see `docs/PLAYERS.md`).
- Changes are audited.

## Email: invitations, forgotten passwords, settings

Sending needs the host administrator to save SMTP settings and the panel's
public address first (see `docs/EMAIL.md`). Until then invitations return `503`
and forgotten-password requests do nothing (but still answer `202`).

Links in emails look like `https://panel.example.com/invite#<token>` and
`https://panel.example.com/reset#<token>`. The token is after the `#` so it is
never sent to a web server or written to a log; the page you build at `/invite`
and `/reset` reads it from `location.hash` and sends it in a request body.
The panel does not serve those pages yet.

| Method and path | Needs | Result |
| --- | --- | --- |
| `POST /api/servers/{id}/invites` `{email, permissions:[...], confirm_high_impact?}` | owner or admin + CSRF | `201 {"status":"invited"}` and an email with a link, or `200 {"status":"added"}` if an account already uses that address (it is added at once and told by email). `429` when sending too much; `502` if the email could not be sent (the invite is withdrawn); `503` if email is not set up |
| `GET /api/servers/{id}/invites` | owner or admin | pending invitations (never the token) |
| `POST /api/servers/{id}/invites/{invite_id}/revoke` | owner or admin + CSRF | |
| `POST /api/admin/servers/{id}/invite-owner` `{email}` | admin door | for a server with no owner; `{"status":"invited"}` or `{"status":"assigned"}` |
| `POST /api/invite/preview` `{token}` | nothing | `{email, server_name, inviter, as_owner}`, or `410` |
| `POST /api/invite/accept` `{token, username, password}` | nothing | creates the account with that email and the invited access, and signs it in (`{"status":"created","csrf"}`). `410` if the link is dead; a weak password or taken username leaves the link usable |
| `POST /api/password/forgot` `{email}` | nothing | always `202` with the same body and about the same time (300 ms minimum) whether or not the address has an account. Host administrators never get a reset email |
| `POST /api/password/reset/check` `{token}` | nothing | `{"valid":true}` or `410` |
| `POST /api/password/reset` `{token, password}` | nothing | signs the account out everywhere; two-factor is still required at the next sign-in. The address is sent a notice |
| `GET /api/admin/settings/mail` | admin session | `{ready, smtp:{host,port,security,username,password_set,from_address,from_name}\|null, public_url}`; the password is never returned |
| `POST /api/admin/settings/mail` `{smtp:{...}\|null, public_url}` | admin session + CSRF | replaces the settings. Leave `password` out to keep the stored one. `security` is `tls`, `starttls` or `none` (`none` only for a server on this PC) |
| `POST /api/admin/settings/mail/test` `{to}` | admin session + CSRF | sends a test email; on failure the reason is returned |

Invitation rules: owners and the host admin can invite, only for permissions
they hold; the link works once and expires after 7 days; it is checked again
when used, so it stops working if the inviter was disabled, removed or lost the
server. At most 10 invitations an hour and 40 a day per inviter, 3 a day per
address, 50 pending per server (revoked and used ones still count). Reset
links work once for 1 hour and only the newest works; at most 3 per account an
hour.

## Trying it from PowerShell

```powershell
$a = "http://127.0.0.1:8745"
Invoke-RestMethod "$a/api/setup" -Method Post -ContentType application/json `
  -Body (@{username="boss"; password="a long passphrase here"} | ConvertTo-Json)
$s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
Invoke-RestMethod "$a/api/login" -Method Post -ContentType application/json -WebSession $s `
  -Body (@{username="boss"; password="a long passphrase here"} | ConvertTo-Json)   # must_enroll
$e = Invoke-RestMethod "$a/api/2fa/start" -Method Post -ContentType application/json -WebSession $s -Body "{}"
$e.secret    # add this to your authenticator app, then:
Invoke-RestMethod "$a/api/2fa/confirm" -Method Post -ContentType application/json -WebSession $s `
  -Body (@{code="123456"} | ConvertTo-Json)   # use the real 6-digit code; save the recovery codes
```

## Metrics

`GET /api/servers/{id}/metrics` (needs `metrics.read`) returns `current`,
`samples` and `limits`. A sample is `{"t", "cpu", "memory"}`: Unix seconds,
percent of one core (two busy cores read 200) and bytes, summed over the
server's process tree. `current` is null unless the server is running and was
sampled in the last 30 seconds. `limits` holds `cpu_cores` and `memory_mib`.

`GET /api/servers/{id}/metrics/export` returns the same history as CSV.

For a server the agent service runs (`--agent-service`) the readings come
from the agent instead, in the same units, and a server only gets its first
sample once the agent has looked at it twice.

Samples are taken every 10 seconds, kept in full for one hour and as
one-minute averages up to 24 hours and ten-minute averages up to 7 days. Every reading is also saved in the panel's
database as it is taken (a few thousand small rows per server per day) and read
back when the panel starts, so a restart does not empty the graphs. While the
panel was off there are no readings, so the graph has a gap. Saved readings
older than a day are removed once an hour, and a deleted server's go with it.

## Whole PC (admin door only)

`GET /api/admin/host` returns `current` and `samples` (as above, for the whole
PC: `cpu` is again percent of one core), `cpu_cores` and `memory_total` (null if the system cannot be asked), `disk`
(`total` and `free` bytes of the disk holding the servers folder, or null),
`budget` (or null), `allocated` (the sum of every server's limits) and
`servers` (each with `name`, `running`, `owner`, `ports` and its limits). There is
no CSV export for the whole PC.

## Server software

The panel can download a Minecraft server into a Java server's folder. It asks
only Mojang (`*.mojang.com`) and PaperMC (`*.papermc.io`), only over HTTPS on
port 443, follows redirects only to those same hosts, checks every file against
the checksum its publisher gives (SHA-1 from Mojang, SHA-256 from PaperMC) and
against its size, and puts it in place all-or-nothing. The jar it replaces is
kept as `server.jar.previous`.

| Request | Who | Notes |
|---|---|---|
| `GET /api/admin/software` | admin door | `{software: [{id, name, available}], eula}`. Paper is not `available` without `--contact` |
| `GET /api/admin/software/{id}/versions?snapshots=true` | admin door | `{versions: [{id, kind}]}`, newest first, `kind` is `release` or `snapshot`; the list is kept for ten minutes |
| `POST /api/admin/servers/{id}/software` `{software, version, accept_eula}` | admin door + CSRF | `accept_eula` must be true: show the person the EULA link and let them tick it; the panel then writes `eula=true`. `409` while the server runs or is busy (another install, a reinstall, a restore or a backup). The server cannot be started until the install ends; `400` for a server that is not Java; `422` for a version that does not exist, has no server, or (Paper) has no stable build; `502` when the publisher cannot be reached or the file is wrong. The answer has `version`, `build` (Paper), `file`, `size`, `sha256`, `replaced_previous` and, from Mojang, `java_major` (the Java that version needs) |

`accept_eula` is for the server's owner: required from an administrator who owns
it (or when it has no owner), refused (`403`) otherwise. `GET
/api/servers/{id}/eula` says whether acceptance is still `needed` and whether
you `can_accept`; `POST` to the same path accepts. A user with permission to
write files can still edit `eula.txt` by hand.

The request lasts as long as the download. **Paper** needs the contact:
`exosphere-panel --contact https://your.site` (or an email address), which
PaperMC requires in the `User-Agent` of every request; the setup wizard asks for
it in advanced setup. Each install is written to the server's activity log.

The panel does not write through links a server leaves in its folder: the
temporary download replaces whatever is at its name, and an `eula.txt` that is a
link is refused.

