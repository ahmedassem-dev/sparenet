# SpareNet

**Your internet's spare tyre.**

**Keeps a Windows PC online by switching between Wi-Fi, cable and a tethered
phone automatically — fast enough that a Teams or Zoom call doesn't notice.**

A thin strip sits above your taskbar showing every connection you have and which
one is actually carrying your traffic. When the line you're on dies, it moves you
to one it already knows is alive. Typically in about a second.

---

## Before you start

SpareNet is honest about what it is. Please read this before you install it.

- **Windows 10 or 11 only.** There is no Mac or Linux version.
- **It needs administrator rights.** It changes which connection Windows uses,
  and Windows only allows that with admin rights. You'll see a prompt each time
  you start it, unless you turn on **Start with Windows** in its settings.
- **You need at least two connections** for it to be useful: Wi-Fi plus a
  phone over USB, a second Wi-Fi adapter or a cable.
- **It changes network settings while it runs, and puts them back when you
  close it.** The full list is under
  [Changes it makes to your system](#changes-it-makes-to-your-system).
- **It is new and has been tested on a small number of setups.** If something
  doesn't work with your hardware, please [open an issue](../../issues).
- **Windows may warn you about it** until the download is code-signed. See
  [Why Windows warns you](#why-windows-warns-you).

---

## Why this exists

Windows already has a preference order for network adapters, but it is slow and
credulous. It will happily sit on an Ethernet cable that is plugged in but has no
internet behind it, or on hotel Wi-Fi that "connected" successfully and only
serves you a login page. By the time Windows notices, your call has dropped.

SpareNet tests every connection you have — including the idle ones —
twice a second, from that adapter's own address. So when it needs to move you, it
already knows where to move you to.

---

## What it does

- **Tests all your connections at once**, not just the one in use, so failover is
  a decision rather than a search.
- **Catches captive portals.** It fetches a known file from Microsoft's
  connectivity server and checks the contents byte-for-byte. Hotel and airport
  Wi-Fi that looks connected but isn't gets marked dead. A ping would pass.
- **Catches ghost connections.** A phone whose data bundle has run out stays
  connected and often still answers DNS. Every DNS reply is checked against a
  known answer, and a time-server check notices a line that has stopped
  passing data. The tile then reads **No data**.
- **Measures call quality, not just reachability.** Latency, jitter and real
  per-packet loss, because a line can reach the internet and still be useless
  for a call.
- **Refuses to flap.** A connection that has failed before must pass a full
  three-minute audition at 85% success before it is trusted with your traffic
  again, and the audition doubles each time it fails again, up to 15 minutes.
  A router that dies every two minutes never gets your call back. It
  never bounces straight back to a line it just left, never mistakes a busy
  line for a dead one, and never moves you onto a line that is poor right now.
- **Reads network names without Location.** Windows' own Location-free API is
  used; your privacy settings are left alone.
- **Saves your phone's data.** When a tethered phone is the line in use, your
  own traffic counts as proof it works, so SpareNet sends far fewer checks of
  its own. It still notices a failure within about a second. You can turn
  this off in the settings.
- **Shows you it's working.** The settings panel tells you how many times
  SpareNet stepped in today, and roughly how much phone data its own checks
  used.
- **Starts with Windows if you want it to**, with no admin prompt: one switch
  in the settings.
- **Puts everything back when it exits** — routing preferences, route blocks,
  and any adapter it switched off.

Want a second line? [Hardware that makes SpareNet worth having](docs/HARDWARE.md)
covers phones, second Wi-Fi adapters, cable adapters and spare data plans.

It works out which hardware you have on its own and labels it by what it is —
**Wi-Fi**, **Wi-Fi 2**, then **Tether** (a phone over USB / USB-C) or **Cable**
(Ethernet, a USB-C adapter or dock). No brand or model is assumed. Three
adapters, two, or one — nothing breaks. Phones are detected whether they're
iPhone or Android.

---

## Requirements

- Windows 10 or 11
- Administrator rights (it changes the routing table; it cannot work without them)
- Python 3.10+ if running from source — no third-party packages needed

---

## Install

**From source**

```
git clone https://github.com/ahmedassem-dev/sparenet.git
cd sparenet
```

Right-click `SpareNet.pyw` → **Run as administrator**.

**From a release**

Download the `.exe` from [Releases](../../releases) and run it as administrator.

Every release is built by GitHub Actions directly from this source — not on
anyone's laptop — and ships with a `SHA256SUMS.txt` and a build-provenance
attestation. To prove the file you downloaded came from this repository:

```
gh attestation verify SpareNet.exe --repo ahmedassem-dev/sparenet
```

Keep the `.exe` in a folder of its own (for example `Documents\SpareNet`):
it writes its settings and log beside itself.

> **Windows will warn you the first time.** You'll see "Windows protected your
> PC". This is SmartScreen telling you it hasn't seen this file before — not that
> anything is wrong with it. Click **More info** → **Run anyway**. See
> [Why Windows warns you](#why-windows-warns-you) below.
>
> **"Smart App Control blocked an app"** is different: it has no Run anyway
> button. Use the **From source** route above instead — Smart App Control checks
> the program that runs, and Python itself is signed, so the tool runs normally
> with Smart App Control left on. Install Python 3.10+ from the Microsoft Store
> or python.org first.

---

## Changes it makes to your system

This program cannot do its job without changing network settings. In plain terms,
while it runs it will:

| Change | Why | Reverted on exit? |
|---|---|---|
| Set interface metrics on your adapters | This is how the active connection is chosen | Yes — returned to automatic, or to the number you had set by hand |
| Add or remove default routes | To move traffic between connections | Yes |
| Disable IPv6 bindings on managed adapters, including ones plugged in later | IPv6 routes are chosen separately and would leak traffic | Yes — only on adapters where this program switched it off |
| Windows Location Services | **Not touched by default** — exact network names are read without it. Only if you opt in (`allow_location`), to show the Wi-Fi band | Yes — restored exactly as found |
| Enable or disable network adapters | To wake a backup dongle, or quiet a USB dongle's or phone tether's LEDs on exit | Switched back on at next launch — built-in adapters are never switched off |
| Write `sparenet_settings.json` beside the program | Remembers which device fills which role | File remains; delete it to reset |
| A scheduled task named **SpareNet** — **only if you turn on Start with Windows** | Starts SpareNet at sign-in without a UAC prompt | No — it stays until you switch it off in the settings |

**Everything is restored when you close it properly.** If the process is killed
outright, a small watcher process started at launch performs the same tidy-up.
No script file is written anywhere.

It will **not** override a Group Policy that disables location services. If your
IT department has set one, it logs that and leaves it alone.

---

## Privacy

**This program does not transfer any information to other networked systems
except the connectivity checks required to do its job.** Specifically:

- TCP connections to `8.8.8.8:443` and `1.1.1.1:443`
- DNS queries for `dns.google` to `8.8.8.8`, `1.1.1.1` and `9.9.9.9` — and to
  your own router, only on a network that blocks all three
- Time (NTP) requests to Google's and Cloudflare's public time servers
  (`216.239.35.0`, `216.239.35.4`, `162.159.200.1`), about every 5 seconds per
  connection
- An HTTP request to `www.msftconnecttest.com/connecttest.txt` (Microsoft's
  standard connectivity check, the same one Windows itself uses)
- **Only if you turn on "Check for updates once a day":** one HTTPS request a
  day to `api.github.com` asking for the latest SpareNet release. Nothing is
  downloaded or installed; it only shows a line in the settings with a link.

No telemetry, no analytics, no accounts, no phone-home. Nothing is uploaded
anywhere. The log file stays on your machine.

---

## Uninstall

1. If you turned on **Start with Windows**, open the settings (the gear) and
   switch it off first, so the scheduled task is removed.
2. Close the program with the **✕** button — this restores every system setting
   it changed. It also switches off a USB Wi-Fi dongle or a phone tether, if you
   have one, so their lights stop; normally the next launch switches them back on.
   Since there won't be a next launch, turn them back on in **Settings → Network
   & Internet → Advanced network settings**. Built-in adapters are never
   switched off.
3. Delete the folder.

That's all. It installs no services, writes nothing to Program Files, and creates
no registry keys of its own. The only thing it can add to Windows is the
optional Start with Windows task. The only files it makes are `sparenet_settings.json` and
`sparenet.log`, both beside the program.

If it was ever killed rather than closed, check that your adapters are enabled in
**Settings → Network & Internet → Advanced network settings**.

---

## Reading the strip

- **A highlighted, pressed-in button** is the connection actually carrying your
  traffic — read from Windows' routing table, not from what the tool intended.
- **AUTO: ON / OFF** — click to toggle. OFF means you've picked a line yourself.
- **Hover any button** for the network name and a one-word verdict: *Stable*,
  *Slow*, *Unstable* or *No internet*, plus data used.
- **⚠ with a word** means the line works but isn't good enough for a call.
- **⏳ with a countdown** means the line failed earlier and is re-auditioning.
- **The gear** opens the settings: what you use the connection for, your
  primary line, and three switches — Start with Windows, Save phone data, and
  Check for updates once a day. It also shows how many times SpareNet stepped
  in today.
- Drag the strip anywhere; it remembers where you put it.
- **—** minimises to a chip. **✕** shuts down cleanly.

For the full behaviour — timings, thresholds, how each decision is made — see
[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

---

## Why Windows warns you

**Smart App Control** (on many new Windows 11 PCs) blocks any program that is
not signed with a trusted certificate and that Microsoft's cloud doesn't yet
recognise, with no way to allow one app. Until the release is code-signed, run
it from source as described under [Install](#install); that works with Smart
App Control on. Turning Smart App Control off also works, but lowers protection
for every app on the PC.

Windows shows "Windows protected your PC" for any program it hasn't seen many
times before. It is a reputation check, not a virus check.

This program is also more likely than most to be flagged by antivirus, because it
does things malware also does: changes network routes, edits adapter settings and
runs PowerShell. That is inherent to what it is for. **The source is here — read
it.** That is the entire reason this project is open.

If your antivirus quarantines it, you can report the false positive to your
vendor, and please [open an issue](../../issues) so it can be tracked.

---

## Platform support

Windows only, and not portable in any practical sense. Roughly two-thirds of the
code calls Windows-specific APIs directly — the IP Helper API, the registry, the
WLAN API, `netsh` and PowerShell. macOS and Linux have entirely different
networking stacks. Porting would mean rewriting the engine, not adjusting it.

---

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)
(application pending — current releases are unsigned).
Who may change the code, review it and approve each signed release, how
releases are built, and the privacy policy: [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

---

## Contributing

Bug reports are especially useful if you have hardware I don't — different Wi-Fi
chipsets, docks, or tethering phones. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Licence

[GNU General Public License v3.0](LICENSE).

You may use, study, modify and share this freely. If you distribute a modified
version, you must publish your source under the same licence.

---

## Support

This is free software given away for free. If it saved a call for you and you'd
like to say thanks, there's a sponsor button at the top of the repository — but
it is genuinely optional and nothing is withheld without it.
