# Continuous integration

`ci.yml` calls one reusable workflow for each concern. Require the single check **ci-ok** on the main branch.

| Workflow | What it proves |
|---|---|
| `lint` | Formatting and Clippy, on Linux and Windows |
| `test` | The Rust tests, on Linux and Windows |
| `windows` | Built once; then install, setup, service, HTTPS, firewall and account isolation, each on a clean Windows machine (`scripts/ci/`) |
| `windows` / `real-server` | The panel service downloads Minecraft (Java 1.21.4 and the current Bedrock), starts it, answers a console command and stops it. This accepts the Minecraft EULA for that throwaway server |
| `ui` | The committed JavaScript matches the TypeScript, and every page works in a real browser |
| `security` | Vulnerable or badly licensed crates (`deny.toml`), npm audit, and CodeQL on a public repository. Also weekly |

A newer push cancels the run before it. Actions are pinned to commits; Dependabot proposes updates.

## Looking at the pages without a PC

Open the run, download `screenshots-ubuntu-latest` or `screenshots-windows-latest`. To run the browser test yourself: build `exosphere-web`, then `npm ci && node smoke.mjs` in `e2e/` (needs Chrome).

## Not covered

Joining from the game, restarting the PC, Let's Encrypt itself, and access from the internet.
