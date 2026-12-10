# Exosphere changes

Your design is kept as is: same CSS, same components, same layout rules. Nothing was restyled.

## New screens (7)

| File | What it is |
| --- | --- |
| `Players.dc.html` | Whitelist, operators and bans for a Minecraft server, plus who is online. New "Players" tab. |
| `BotConsole.dc.html` | Discord bot console (same layout as the server console). |
| `BotStartup.dc.html` | Bot runtime (Node.js, Python or custom), start command, auto-restart, environment variables with a masked secret. |
| `HostResources.dc.html` | Admin: memory, CPU and disk allocated across servers, per-server table, safety limits. |
| `NewServer.dc.html` | Admin: create a server, set resources and port, assign the owner. Host PC only. |
| `PanelSettings.dc.html` | Admin: network name, domain, certificate, reachability, admin pages host-only, require 2FA. |
| `Permissions.dc.html` | Dialog with every permission as a checkbox, grouped. "High impact" marks boxes that can run code. |

## Changes to existing screens

- Renamed Gamepanel to Exosphere (header, sign-in, account, admin). API key prefix `gp_` to `ex_`.
- "Players" tab added to every Minecraft server tab bar, after Console.
- Servers (home): added a Bedrock server and a Discord bot card. "Minecraft" is now "Minecraft Java".
- Admin: Nodes is now a single Host PC; Eggs is now Templates; templates list gains Bedrock, Discord bot and custom executable; added a row of section chips (Overview, Host resources, New server, Panel settings). Sample counts match the new screens.
- Startup: "Docker image" is now "Runtime" (no Docker on Windows).
- Settings: "Node" is now "Host".
- Files and Editor: the root label `/home/container` is now `survival-smp`.

## Left as is on purpose

- Invite dialog keeps its quick group checkboxes; the Edit permissions dialog has the full set.
- Databases screen and the SSH keys card in Account are unchanged. Both need a backend decision (see the plan, Open questions).
- Sign-in and Two-factor are unchanged. No separate Setup or Invite pages were added.

All numbers are sample data.
