# Roadmap

What is left before and after a first release. Nothing here is a promise of a date.

## Before the first release

1. Run `docs/WINDOWS-TEST.md` on a real PC and fix what it finds.
2. Get the things CI cannot check working: joining from the game, restart of the
   PC, Let's Encrypt, a real mail provider and access from the internet.
3. Tag `v0.1.0`; the build workflow publishes the release.

## After it

- **Installer:** one download that needs no command line and opens the browser
  by itself. Today `exosphere-setup.exe` is a console wizard.
- **Creating a first server** as part of first-run setup.
- **Bedrock:** joining from the game, and a version list beyond the current one
  (Mojang publishes only that).
- **Network traffic and players online** in Metrics, which are not measured.
- **SQLite table viewing.** It needs care: the files belong to the server, so
  opening one in the panel is a security risk.

## Rules that stay

Two-factor is required for the administrator. Nothing is reachable from the
internet until you turn it on. Accepting the Minecraft EULA stays the server
owner's own choice.
