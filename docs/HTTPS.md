# HTTPS

The public door can serve HTTPS itself. Give it a certificate and its private
key, both PEM files (the certificate file should hold the full chain):

```
exosphere-panel ... --public 0.0.0.0:443 --tls-cert C:\...\fullchain.pem --tls-key C:\...\privkey.pem
```

Both options go together. With them the panel also turns on secure cookies and
sends `Strict-Transport-Security`. The admin door stays on this PC and plain
HTTP; do not open it to a network.

- **Renewals.** The files are checked every five minutes. A renewed pair is
  used from the next connection on, with no restart. A pair that does not load is
  reported in the panel's output and the working one stays in place.
- **Where to get a certificate.** For a name you own, a free one from Let's
  Encrypt, made by a tool such as win-acme or certbot, which can also renew it.
  Exosphere does not fetch certificates itself yet.
- **As a service.** Keep the two files in the panel's `--state-dir`, which only
  its account can open, and pass the options after `--` in `install-panel`.
- **Windows Firewall.** Allow the port yourself. Exosphere only opens game ports.
- **Cipher suites.** TLS 1.2 and 1.3 with the `ring` library: strong, but without
  the newer post-quantum key exchange some browsers offer. They fall back to
  X25519 on their own.
