# Email setup

Exosphere Panel can send email so that owners can invite people by address and
people can reset a forgotten password. It is optional: without it, accounts are
created by the host administrator and added to servers by username.

Email is configured on the **admin door** (the host PC only). Nothing here is
reachable from the internet.

## 1. Get SMTP details

Any SMTP service works: your mail provider's SMTP, a transactional email
service, or your own server. You need:

- the server name and port (usually 587 with STARTTLS, or 465 with TLS),
- a username and password (an app password or API key, not your main password),
- a From address the service allows you to send as.

## 2. Save the settings

With the panel running and signed in as the host administrator, send the
settings to `POST /api/admin/settings/mail` (see `docs/API.md`):

```json
{
  "smtp": {
    "host": "smtp.example.com",
    "port": 587,
    "security": "starttls",
    "username": "mailer",
    "password": "the-smtp-password",
    "from_address": "panel@example.com",
    "from_name": "1M1S Network"
  },
  "public_url": "https://panel.example.com"
}
```

`security` is `tls`, `starttls` or `none`. `none` (no encryption) is refused
unless the server is on this PC. `public_url` is the address people use to open
the panel; links in emails are built from it. It must be `https://...` (plain
`http://` only for `localhost`) and have no path.

The password is stored encrypted and is never shown again. Saving again
without a `password` keeps the stored one.

Then send a test: `POST /api/admin/settings/mail/test` with `{"to": "you@example.com"}`.
If it fails, the reason from the mail server is returned, which is usually
enough to fix the settings.

## What gets sent

All mail is plain text. Invitation and reset links put the token after a `#`
(`https://panel.example.com/invite#...`), so it is not logged by web servers or
proxies. The user interface must serve `/invite` and `/reset` pages that read
the token and call the API; this is not built yet.

| Email | When |
| --- | --- |
| Invitation | an owner or the host admin invites an address with no account |
| Access notice | an owner invites an address that already has an account (added at once) |
| Password reset | someone asks for it on the sign-in page and the address has an account |
| Password changed | after a reset completes |

Host administrators never receive reset emails: their password is changed from
the host PC.

## The secret key file

The SMTP password and everyone's two-factor secrets are encrypted in the
database with a key kept in a separate file, by default `<database>.key` next
to the database (`--key` chooses another place).

- **Back it up with the database.** Without it those secrets cannot be read:
  you would re-enter the SMTP password and users would have to set up two-factor
  again.
- The program creates the file the first time it starts and never replaces it.
  If it exists but is damaged the program refuses to start.
- Encryption protects a stolen database file or backup on its own. It does not
  protect against someone who has both files, so keep the key somewhere the
  panel's service account can read but others cannot (on Windows, restrict the
  folder's permissions; ideally put the key on a different drive from backups of
  the database).

## Limits and honest caveats

- Sending through a real provider over TLS or STARTTLS has not been tested by
  the project yet; use the test email to check yours.
- Delivery is up to your provider. Without SPF, DKIM and DMARC set up for your
  From domain, invitations may land in spam.
- Mail is sent while the person waits for invitations (so failures are
  reported and the invite withdrawn), and in the background for password
  resets (so the answer does not reveal which addresses have accounts).
