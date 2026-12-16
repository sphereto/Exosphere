# Roadmap

What is left, in the order it is planned. Nothing here is a promise of a date.

1. **Agent service.** Named pipe, key file readable only by the panel and
   administrators, timeouts, Windows service. (The signed protocol is written.)
2. **Start servers under their own accounts**, with Job Object limits.
3. **HTTPS** and safe access from the internet.
4. **Easy install with a setup wizard** (below).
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
