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
| `GET /api/me` | session | `{id, username, is_admin, totp_enabled, csrf}` |
| `POST /api/logout` | session + CSRF | |
| `POST /api/password` `{old, new}` | session + CSRF | signs out other devices |
| `POST /api/setup` `{username, password}` | admin door | creates the host administrator, only while none exists |
| `GET /api/admin/users` | admin session | list |
| `POST /api/admin/users` `{username, password}` | admin session + CSRF | creates an ordinary user (never an admin) |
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
| `GET /api/servers/{id}` | session | one server, your role and permissions |
| `POST /api/servers/{id}/rename` `{name}` | `settings.rename` + CSRF | |
| `GET /api/servers/{id}/members` | owner or admin | subusers and their permissions |
| `POST /api/servers/{id}/members` `{username, permissions:[...], confirm_high_impact}` | owner or admin + CSRF | adds an existing account or changes its permissions |
| `POST /api/servers/{id}/members/{user_id}/remove` | owner or admin + CSRF | |
| `POST /api/admin/servers` `{id, name, kind, memory_mib, cpu_cores, disk_gib, owner?}` | admin door | `kind` is `java`, `bedrock` or `custom`; checked against the host budget |
| `POST /api/admin/servers/{id}/owner` `{username}` | admin door | the previous owner loses all access |
| `POST /api/admin/servers/{id}/limits` `{memory_mib, cpu_cores, disk_gib}` | admin door | |
| `POST /api/admin/servers/{id}/delete` | admin door | |

Four permissions let a user run code as the server's limited account:
`console.send`, `files.write`, `schedules.manage` and `startup.write`. Granting
any of them is refused with `400` and a `high_impact` list until the request
repeats with `"confirm_high_impact": true`. Subusers are existing accounts
(the administrator creates accounts); there is no email invitation.

Start the program with `--memory-mib`, `--cpu-cores` and `--disk-gib` (and
optionally `--reserved-mib`, default 4096, kept back for Windows) so it knows
how much of the PC can be given to servers. Without them, creating servers
returns `503`.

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
