# Security Policy

## Reporting a vulnerability

**Please don't open a public issue for a security problem.**

Use GitHub's private reporting instead: go to the **Security** tab → **Report a
vulnerability**. That opens a private channel visible only to the maintainer.

I'll acknowledge within a few days. This is a one-person project, so I can't
promise enterprise response times, but security reports go to the front of the
queue.

## What's in scope

This program runs with administrator rights and changes network configuration,
so the interesting attack surface is:

- **The PowerShell and `netsh` command strings.** Adapter names and Wi-Fi
  network names are attacker-influenceable — anyone can name a hotspot, and
  anyone who can plug in a device can influence an adapter's name. They are
  never spliced into PowerShell: adapters are selected by hardware address and
  passed as objects, and `netsh` / `ipconfig` are run directly with their
  arguments as a list. The values that do appear inside PowerShell are hardware
  addresses (reduced to hex digits first) and fixed registry paths (escaped,
  including the typographic quotes PowerShell also treats as apostrophes).
  Anything that gets around this is in scope.
- **`sparenet_settings.json`.** It's read at startup and drives which adapters get
  enabled, disabled and routed. It sits beside the program with normal file
  permissions.
- **The deadman** — a PowerShell process started at launch, with its commands
  passed on the command line (no script file is written). It runs with the
  privileges of the process that spawned it. Adapter names never appear in it;
  adapters are identified by hardware address only.
- **Privilege escalation** — anything that lets an unprivileged local user cause
  this program to run commands on their behalf.

## What's out of scope

- The SmartScreen warning. That's expected for unsigned software; see the README.
- Antivirus false positives. Real, annoying, not a vulnerability.
- The fact that the program needs administrator rights. It changes the routing
  table; that requires privilege by design.
- Anything requiring physical access to an already-unlocked machine.

## Privacy

The program makes outbound connections only for connectivity testing — the exact
endpoints are listed in the README. No telemetry, no accounts, no data leaves
your machine. If you find otherwise, that is a security bug and I want to hear
about it immediately.
