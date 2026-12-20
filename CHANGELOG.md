# Changelog

## 1.0.0 — first public release

### New
- **Start with Windows.** A switch in the settings panel creates a scheduled
  task that starts SpareNet at sign-in with no admin prompt. The same switch
  removes it. Nothing else is installed.
- **Save phone data.** On a tethered phone that is carrying your traffic, the
  incoming data itself counts as proof the line works, so the sentinel only
  sends a probe when that traffic stops (and at least every 5 seconds), and
  the full check runs once a second instead of twice. Any missed
  probe, switch or sign of trouble puts both back to full rate at once. On by
  default; `"phone_data_saver": false` or the settings switch turns it off.
- **"Stepped in" counter.** The settings panel and the AUTO hint show how many
  times today SpareNet moved you off a failing or poor line, and roughly how
  much phone data its own checks used.
- **Optional update check**, off by default: once a day, one request to
  GitHub's API for the latest release; a newer version shows a link in the
  settings. Nothing is downloaded or installed.
- README: a plain-language **Before you start** section.

## Unreleased — reliability pass

### New name
- The project is now **SpareNet** (it was Network HUD, briefly Internet
  Failsafe). The program is `SpareNet.pyw` / `SpareNet.exe`, settings live in
  `sparenet_settings.json` and the log in `sparenet.log`. An existing
  `hud_adapters.json` is renamed automatically on first launch, so nothing is
  lost.

### Ghost links (connected, but no data)
- DNS probes are now validated: a reply only counts if it carries the right
  transaction id, no error, and the known address of `dns.google`. A captive
  portal or an exhausted data plan that answers every query no longer passes.
- New NTP data-plane check. A link that used to pass NTP and goes silent while
  DNS still answers is treated as having no internet (about 15 seconds). The
  tile reads **No data**.
- Probes now go to three operators (Google, Cloudflare, Quad9).
- On networks that block every public resolver, the link's own gateway is
  asked the same validated question instead of the link reading "No internet".

### Failover speed
- Real per-packet loss is measured. Previously a pass counted as good if any
  one of five probes returned, so a line losing a third of its packets read 0%.
- A link flagged for jitter or loss is now left for any healthy alternative;
  the latency margin applies only when latency is the complaint.

### Flapping
- Probation escalates for repeat offenders: 3, 6, 12, then 15 minutes. One
  failure is forgiven per 30 minutes of stable running.
- The sentinel waits a full interval after every missed probe. An address
  change (DHCP renewal, Wi-Fi roam) could previously spend every strike within
  milliseconds and abandon a healthy link.
- The busy-link latency allowance lingers 20 seconds after a transfer ends, so
  a download starting or stopping no longer flips a link degraded/recovered.

### Routing and clean-up
- IPv6 is taken off adapters that arrive after launch, not only those present
  at start-up.
- Exit restores what was there: a hand-set interface metric goes back to its
  number, and IPv6 is re-enabled only on adapters where this program disabled
  it (recorded in `sparenet_settings.json`, so it survives a crash).
- Interface metrics are flipped only after a switch passes its safety gate.
- Auto-reconnect retries every 5 s for 30 s, then once a minute. Set
  `"auto_reconnect": false` in `sparenet_settings.json` to turn it off.

### Second pass
- **Primary connection.** The settings panel (gear) now lets you choose which
  of the three slots AUTO prefers and returns to. Saved in `sparenet_settings.json`.
- **Phone or cable plugged in after launch gets its tile.** Arrival detection
  now watches interface indexes and names as well as hardware addresses, and
  takes a fresh inventory whenever traffic is leaving through an adapter that
  has no tile ("Online via another adapter").
- **Latency and jitter are judged per server.** Samples from three operators
  at different distances were being compared with each other, which reported
  the gap between servers as jitter and flagged steady lines as unsteady.
- **Speed reading.** The 5% downward correction is gone, and rates below
  1 Mbps are shown in Kbps instead of being hidden, so a call no longer looks
  like an idle line.
- **Wi-Fi band without Location.** 2.4 GHz and 5 GHz are told apart from the
  channel the card is tuned to, which Windows answers without Location.
- **Tiles keep one fixed width**, and a poor line is marked with the amber
  colour and ⚠ only; the word (Slow / Unstable) is on the hover card.
- A line that recovered from poor quality now waits 3 minutes, not 1, before
  AUTO moves back to it.

### Third pass — data bundles, IPv6
- **A link that is out of data can no longer condemn the others.** The web
  check looked its test host up through Windows' resolver, which asks the link
  in use. When that link was the one out of data, its carrier's answer sent
  every other link's check to the top-up page, and the healthy standby read
  "No internet" too. Each link now looks the name up through itself.
- **Out of data is caught in seconds, not half a minute.** A link that
  connects and answers DNS but returns a portal for the web check four times
  running is marked **No data** and left at once, like a dead link. AUTO's
  minimum dwell (25 s, 150 s when streaming) no longer applies to leaving a
  link that has failed.
- **Second web witness.** If the first test server does not answer, a second
  is asked before the check counts as failed. A wrong answer is still a portal.
- **Standby links cost about a tenth of the data.** A healthy standby is
  checked every 5 seconds instead of twice a second (measured: 6.7 MB an hour
  per idle link before). Full-rate checking resumes the moment anything is in
  doubt, and the sentinel asks a standby directly before escaping to it.
- **IPv6 can follow the active link** instead of being switched off: add
  `"ipv6": "follow"` to this computer's section of `sparenet_settings.json`. The
  link in use keeps IPv6; standbys ignore IPv6 default routes. Off by default.
- **The crash watchdog now actually runs.** It was started with no console, and
  PowerShell given no console exits at once having done nothing; a killed HUD
  left its metrics and route pins behind. It is now started hidden, checked a
  second later, and a route metric left by a dead session is put back.
- **Tiles:** a drawn icon per link (Wi-Fi arcs; a network-cable plug for tether and cable), `Tether | Connected`
  with a bar between the link and its status, and a mark on AUTO (↻ on, ■ off).
- **The dongle is switched back on at launch, every time.** A USB adapter that
  was switched off on exit, unplugged and plugged back in is listed by Windows
  as "Not Present" with its device disabled, which nothing looked for — the
  Wi-Fi 2 tile never came back. It is now enabled at the device, at launch and
  within about 10 seconds of being plugged in, and the remembered dongle and
  tether are switched on at launch even if the record of having switched them
  off was lost.
- Gateways are now actually learned (a missing flag meant never), which the
  fallback for networks that block public DNS depends on.

### Interface and logs
- After an automatic switch, the tile that took over says where the traffic
  came from for ten seconds.
- Log lines carry the date.

### Packaging
- **The packaged .exe now keeps its settings and log beside itself.** Both
  paths were built from the script's own location, which in a one-file build is
  a temporary folder deleted on exit — so the .exe forgot its adapters, the
  strip's position and the crash-survival record of switched-off IPv6 every
  time it closed. Source runs are unaffected.
- Releases are built by GitHub Actions on every `v*` tag, with a SHA-256
  checksum and a build-provenance attestation.
