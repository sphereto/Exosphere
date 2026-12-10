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
