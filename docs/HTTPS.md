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
- **With the setup wizard.** `exosphere-setup --advanced` asks for a certificate
  and key file when the address lets other PCs in (such as `0.0.0.0:443`). It
  checks that they are PEM files, and the installer copies them into the
  panel's own folder as `fullchain.pem` and `privkey.pem`, which only the
  panel's account can open. Quick setup never turns HTTPS on.
- **As a service, by hand.** Give `install-panel` `--tls-cert FILE --tls-key FILE`
  (before the `--`). It does the same copy and passes the new paths to the
  panel. A renewal tool should write its new files to those same two names.
- **Windows Firewall.** The wizard asks whether to open the panel's port
  (default yes, and only when the address lets other PCs in); by hand it is
  `install-panel --open-port 443`. That makes one rule, `Exosphere-panel`:
  inbound TCP to that port, on private and domain networks only, and
  `exosphere-agent uninstall` removes it. If Windows calls your network
  "public", the rule does not apply: set the network to private, or make your
  own rule. Exosphere opens no other port for the panel.
- **Cipher suites.** TLS 1.2 and 1.3 with the `ring` library: strong, but without
  the newer post-quantum key exchange some browsers offer. They fall back to
  X25519 on their own.
