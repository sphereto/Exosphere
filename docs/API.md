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
repeats with `"confirm_high_impact": true`. Subusers can be added by username
(an existing account) or invited by email, below.

Start the program with `--memory-mib`, `--cpu-cores` and `--disk-gib` (and
optionally `--reserved-mib`, default 4096, kept back for Windows) so it knows
how much of the PC can be given to servers. Without them, creating servers
returns `503`.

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
