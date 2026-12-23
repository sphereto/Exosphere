# HTTPS

The public door can serve HTTPS itself, either with a free certificate it gets
and renews from Let's Encrypt, or with your own files.

## A free certificate (Let's Encrypt)

```
exosphere-panel ... --public 0.0.0.0:443 --acme-domain panel.example.com --acme-accept-terms
```

`--acme-accept-terms` says you accept the
[subscriber agreement](https://letsencrypt.org/repository/); nothing is ordered
without it. The wizard (`exosphere-setup --advanced`) asks for the domain and
for that yes.

What has to be true:

- The domain's DNS record points to this PC's public address.
- **Port 80 reaches this PC from the internet** (router forwarding and
  firewall). Let's Encrypt fetches a file from it to prove the name is yours.
- No other program, such as IIS or another web server, holds port 80.

The panel listens on port 80 only while it is ordering, and answers nothing but
the check there. It does not redirect `http://` visitors, so give users the
`https://` address, with the port if it is not 443.

- Until the first certificate arrives the public door accepts no connections.
  The admin door works as usual. The panel's output says why an order failed.
- A failed order is tried again after 15 minutes, then with doubling waits up to
  12 hours.
- Renewal happens two thirds of the way through the certificate's life, so it
  follows Let's Encrypt as certificates get shorter. It needs no restart. ACME
  Renewal Information (the authority suggesting a time) is not used.
- The account, certificate and key are in an `acme` folder beside the database.
- **Try it first** with `--acme-staging`: the test authority has generous limits,
  and browsers do not trust its certificates. Remove the option afterwards and
  a real one is ordered. The real authority limits how often you may fail or
  repeat an order.
- A different authority: `--acme-directory URL`, plus `--acme-ca FILE` if its
  own HTTPS needs an extra root. `--acme-http ADDRESS` changes where the check
  is answered (default `0.0.0.0:80`), for a router that forwards port 80
  elsewhere.

## Your own certificate

Give the panel a certificate and its private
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
- These files and `--acme-domain` cannot be used together.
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
  own rule. With a Let's Encrypt domain the wizard adds a second rule,
  `Exosphere-panel-http`, for port 80 (`install-panel --open-http-port 80`),
  also removed by `uninstall`. Without one, Exosphere opens no other port for
  the panel.
- **Cipher suites.** TLS 1.2 and 1.3 with the `ring` library: strong, but without
  the newer post-quantum key exchange some browsers offer. They fall back to
  X25519 on their own.
