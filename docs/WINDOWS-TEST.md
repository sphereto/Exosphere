# First test on a real Windows PC

Use a PC where a problem is harmless, or a virtual machine.

## Get the programs

GitHub → Actions → **build** → Run workflow. When it finishes, download the zip from the run and unpack it to a folder such as `C:\Exosphere`.

## Check, in order

Stop at the first failure and keep what was on screen.

1. Run `exosphere-setup.exe` as administrator and accept the quick setup.
2. Open the admin address it shows, sign in and set up two-step sign-in. (If it offers to create an administrator instead, do that and note it in your report.)
3. Create a Java server, then use **Server software** on its console page.
4. Start it. The console should show output, and a command such as `list` should answer. Check that uptime, CPU, memory and storage show beside it.
5. Join from the game on the same PC.
6. Leave it five minutes, then open **Metrics**.
7. Make a backup, then restore it.
8. Press **Stop** and see the server end. Then restart the PC and check that the panel comes back.
9. Open a few pages with the browser's developer console (F12) and look for "Content Security Policy" messages.

## Report

The step number, what you saw, a screenshot, and `panel.log` from the agent's folder. Remove passwords and addresses you do not want to share.

## Remove

`exosphere-agent.exe uninstall` from an administrator prompt.
