# Roadmap

What is left, in the order it is planned. Nothing here is a promise of a date.

1. **Agent service.** Written: protocol, pipe, key file, service, the
   `--agent-service` panel option, graceful stop of the panel and of the
   servers it runs, and deleting a server's account and, if asked, its files.
   Tested in CI only: it needs trying on a real PC.
2. **Start servers under their own accounts**, with Job Object limits. Written
   and used by the panel with `--agent-service`, including CPU and memory
   graphs (saved across restarts). Needs trying on a real PC.
3. **HTTPS** and safe access from the internet. Written: HTTPS from a
   certificate you provide or one from Let's Encrypt (`docs/HTTPS.md`), firewall
   rules, and the advanced wizard asking. Automatic certificates have not been
   tried against Let's Encrypt or on Windows.
   Server software (Mojang and Paper) can be downloaded and installed.
4. **Easy install with a setup wizard** (below). Written: a console
   wizard, `exosphere-setup`, which installs the panel as a service and, in
   advanced setup, asks about the firewall and HTTPS. Not yet: a browser
   wizard.
5. **Web pages** for the features that have none yet.

## Easy install with a setup wizard

Goal: download one installer, approve one admin prompt, and finish in the
browser without editing files or typing commands.

**Quick setup (default).** The installer adds the panel and agent as services
and opens the browser. The wizard asks only for an administrator name,
password and two-factor code. It picks the servers folder, suggests a memory,
CPU and disk budget from this PC, finds Java or offers to install it, and can
create a first server. Accepting the Minecraft EULA stays your own tick box.

**Advanced setup (optional).** The same wizard with every choice shown: folder,
budget, ports, hostname and HTTPS, email, backup limits and firewall rules.
Everything can be changed later.

Safety stays on in both: two-factor is required, and nothing is reachable from
the internet until you turn it on.
