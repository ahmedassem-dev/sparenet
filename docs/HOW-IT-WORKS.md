# SpareNet — what it does, in plain English

A small strip that sits above your taskbar and makes sure the laptop is always
using the best internet connection you have, switching between them fast enough
that a Teams or Zoom call doesn't notice.

---

## The three lines it manages

| Slot | On the HUD | What fills it |
|---|---|---|
| 1 | **Wi-Fi** | Your main wireless card — built-in if there is one, otherwise a dongle |
| 2 | **Wi-Fi 2** | A second wireless card — typically a USB dongle. On a machine without one, a spare wired adapter can sit here instead and the tile says **Cable 2** |
| 3 | **Tether** or **Cable** | Anything on a wire. **Tether** when it is a phone sharing its connection over USB or USB-C (iPhone or Android); **Cable** for a USB / USB-C Ethernet adapter, a dock, or a built-in Ethernet port |

The tiles sit left to right in that order, and that is also the order AUTO
prefers them in: Wi-Fi first, then Wi-Fi 2, then the tether or cable. The phone
comes last on purpose — it is usually metered mobile data and a battery, so it
is the line kept in reserve. (If you would rather the wire came before the
second Wi-Fi, it is one line in the program: `ROLE_PRIORITY`.)

Nothing about this is tied to particular hardware. The tool asks Windows three
questions about every network adapter — *is it wireless, does it plug in over
USB, is it currently connected* — and fills the three slots from whatever it
finds. It works the same on a different laptop, with an Android phone instead of
an iPhone, with a different brand of dongle, with a USB-C dock instead of a
phone, or with nothing but two Ethernet ports.

If you only have two adapters, the HUD shows two buttons. If you only have one,
it shows one. Nothing breaks.

Phones are recognised whichever kind you plug in. An iPhone appears to Windows
as an "Apple Mobile Device Ethernet" adapter; an Android appears as a "Remote
NDIS" or "NCM" device. Both are detected as a tethered phone and given slot 3
ahead of any other wired adapter — because a phone is the line you
deliberately brought along, not the dock you happened to be sitting at. The tool
also notes *which kind* it is, so the tidy-up on exit only touches the helper
service that phone actually uses. An Android tether needs no helper at all, and
nothing is stopped.

Devices are identified by their **hardware address**, not their name, so
Windows renaming an adapter, or you moving a dongle to a different port, doesn't
confuse it. Each launch, every adapter that is present competes for the slots on
what it is and whether it is connected; the assignment remembered from last time
only breaks ties. So a connected phone always gets a slot, even if last time
that slot belonged to an Ethernet port with no cable in it — and a device that
is unplugged keeps its place in memory for when it comes back.

**Using it on more than one computer:** the settings file keeps a separate
section per machine, identified by the computer's own permanent Windows ID. Copy
the whole folder to a second laptop — or run it from a USB stick on both — and
each one detects and remembers its own hardware without disturbing the other.

---

## Reading the strip

```
⚙ | AUTO: ON | Wi-Fi  24.0 Mbps ↓ | Wi-Fi 2  ⚠ Slow ⏳2:14 | Tether  Ready | — ✕
```

- **AUTO: ON / OFF** — click it to toggle. ON means the tool chooses for you.
  OFF means you have picked a line yourself and it will stay there.
- **A highlighted, pressed-in button** is the line actually carrying your
  traffic right now. This is measured from Windows' routing table, not from what
  the tool intended — so if it says Cable is connected, Cable really is carrying
  the packets.
- **→ in front of a name** means you asked for that line but it hasn't taken
  over yet.
- **⚠ with a word** means the line reaches the internet but isn't good enough
  for a call. It says which problem it is: **Slow** (replies take too long),
  **Unsteady** (the line keeps changing speed), or **Dropping** (data is going
  missing).
- **⏳ with a countdown** means the line failed earlier and is currently
  auditioning to be trusted again. More on that below.
- **Labels**: *Connected* = carrying traffic, *Ready* = healthy and standing by,
  *No internet* = the adapter is connected to something, but nothing is getting
  through — or a live speed reading when data is actually moving.
- A line only appears when its adapter is switched on and present.
- **Speed** is read from the adapter's own byte counters (no test traffic) and
  shown as usable throughput — about 95% of the raw rate on the wire, the same
  basis a speed-test site uses. Phone tethers that update their counters only
  once a second are handled, so the figure does not jump or over-read.
- **Hover over any button** for the network name and a one-word verdict —
  *Stable*, *Slow*, *Unstable* or *No internet* — plus the data used, and a
  countdown if it's being re-tested. (*Checking* appears briefly on a line with
  no measurements yet.) The card deliberately omits the millisecond figure and
  the speed, because the button beside it already carries the live number.
- **When every line disappears**, the strip consolidates to a single
  **No connection** message, in the same place and weight as the shutdown
  notice. The minimise and close buttons stay reachable.
- **✕** shuts the tool down cleanly. **—** minimises it to a chip; hover the chip
  and the card names the adapter as well as the network, since no button is on
  screen to say which one it is.
- Drag the strip anywhere; it remembers where you put it.

---

## How it decides

### Watching

Four times a second it checks who is really carrying your traffic. Twice a
second it tests **all three lines at once** — including the two sitting idle —
by opening connections from each adapter's own address. Each test races two
direct connections against three DNS lookups, and then fetches a small file from
Microsoft's connectivity server and checks the contents are exactly right. That
last step is what catches hotel and airport Wi-Fi that looks connected but is
really showing you a login page, and DNS that has been quietly redirected. A
simple ping would pass all of those.

The DNS lookups go to three different operators (Google, Cloudflare, Quad9) and
a reply only counts if it is the *right* answer: the tool asks for a name whose
address never changes and checks what comes back. "Something replied" is not
enough, because a portal or a phone that is out of data replies to everything.

On a network that blocks every outside DNS server, the tool notices that none
of them has ever answered from that connection, asks your own router the same
question instead, and says so in the log.

### Ghost lines — connected, but out of data

A phone whose bundle has run out stays connected, keeps its address, and very
often still answers DNS so the carrier can show a top-up page. Two checks catch
it:

- The validated DNS answer above fails at once if the carrier answers every
  name with its own page.
- Every 5 seconds each line is also asked for the time from public time
  servers, which echo back a random stamp nothing in between can fake. A line
  where that **used to work** and has now been silent three times in a row
  (about 15 seconds), with no real traffic moving on it, is treated as having
  no internet. The tile reads **No data** and AUTO moves off it.

- Every check also fetches a small known file from the web **through that
  line**, with the server's name looked up through that line too. A carrier
  that answers every web request with its top-up page fails this even when
  DNS and connections still work. Four wrong answers in a row (a few seconds)
  and the line reads **No data** and is left immediately. If the first test
  server does not answer at all, a second one is asked before the check counts
  as failed.

The time check is only believed on a line where it has already succeeded, since
some networks block it outright. A phone that is *already* out of data when you
plug it in is caught by the web check and the DNS check.

### Not spending your bundle on checking

A standby line that is qualified and steady is checked every 5 seconds, not
twice a second — about a tenth of the data. The line in use is always checked
at the full rate. A standby goes back to the full rate the moment one of its
checks fails, while it is auditioning, when the line in use is poor or misses
a check, and for 20 seconds after any switch. Before escaping to a standby the
tool asks it one last direct question, so it never runs to a line that died
in the last few seconds.

### IPv6

By default the tool switches IPv6 off on the lines it manages while it runs
(and back on at exit), because Windows prefers IPv6 and would otherwise send
traffic through a standby. With `"ipv6": "follow"` in this computer's section
of `sparenet_settings.json`, IPv6 stays on instead and follows the line in use:
standbys are told to ignore IPv6 default routes, and the two swap on a switch.

A line counts as **healthy** when at least 12 of its last 20 checks succeeded,
and as **failing** at 8 or fewer.

### Leaving a line that has died

A separate watcher does nothing but test the line you are currently using,
about three times a second, against three servers at two providers at once.

- **Cable pulled out, or Wi-Fi drops**: about **1–2 seconds** — it doesn't bother
  testing something that has physically gone away.
- **Internet drops but the connection stays up** (your router is fine, the line
  outside isn't): about **2–4 seconds**. Three missed checks in a row, *and* the
  main health checker — slower, more thorough, independent — has to agree.
  If the main checker still sees the line working, the line is slow, not dead,
  and the watcher waits for twice as many misses before believing otherwise.

How long it waits for each reply adapts to the line: a quick 0.6 seconds on a
fast line, stretching to 1.2 on a slow or busy one. A fixed short timeout is
what used to declare a perfectly good line "dead" in the middle of a video
call — the call itself was filling the line and slowing the replies.

Every missed check costs at least a third of a second before the next one. When
a line's address changes (a DHCP renewal, a Wi-Fi roam) checks can fail
instantly, and without that pause all the misses were spent in milliseconds and
a healthy line was abandoned.

It only moves to a line it already knows is alive, because it has been testing
all of them the whole time. If nothing better exists, it stays where it is and
opens everything up so Windows can use whatever it can find. A poor line beats
no line.

**It will not bounce.** A line it has just run away from is off-limits for 60
seconds. If the line it ran to then struggles as well, the problem is almost
certainly shared — one router behind both, or a congested connection upstream —
and switching back would only cut every connection again for nothing. So it
stays put and says so in the log. The one exception: if the line you are on is
physically gone, it goes to anything that works.

### Coming back

Deliberately much slower, because bouncing back and forth is worse than sitting
on the backup.

- A line that **has not failed** since you started the tool is trusted after
  about **16 seconds** of good behaviour. This is what makes the tool usable
  straight after launch.
- A line that **has failed at any point** must audition for a **full 3 minutes**
  and pass **at least 85% of its checks** across that whole window before it is
  allowed to carry traffic again. Any drop restarts the clock from zero.
- A line that **keeps failing** waits longer each time: 3 minutes, then 6, then
  12, then 15. One failure is forgiven for every 30 minutes it then stays
  stable.

So a router that dies every couple of minutes never gets your call back — it can
never string together three clean minutes — and one that dies every ten gets it
back less and less often. The countdown on the button tells you
how long is left; the log records the percentage it is currently achieving.

### Call quality, not just "is it connected"

Reaching the internet isn't the same as being good enough for a video call. Every
check already opens a connection, so the tool times it — no extra traffic, and it
works on idle backup lines too.

A line is marked **poor for calls** when, over at least 8 samples, it shows:

- round-trip time above **150 ms**, or
- jitter above **40 ms**, or
- packet loss above **20%**

Packet loss is counted probe by probe. A health check passes if any one of its
probes gets through, so on its own it would show a line losing a third of its
packets as perfect; the loss figure counts every probe separately. A server
that never answers on a given network is treated as blocked, not as loss.

If the problem is **slowness** and it lasts more than 5 seconds, it switches
when another line is **at least 30 ms better**. The margin matters: swapping a
160 ms line for a 140 ms one would interrupt your call to gain nothing. If the
problem is **jitter or loss**, any healthy line will do — a line that is
breaking up can still have a fast round trip, and there is no reason to make
the alternative beat it. And if everything is poor, it stays put.

A line carrying a big transfer is allowed more latency and jitter, because the
transfer itself causes them. That allowance lasts 20 seconds past the end of
the transfer, and packet loss is not judged probe by probe while it applies.

Three more rules stop a borderline line from causing a swap every half-minute:

- A line only counts as **recovered** once every figure is clearly back under its
  limit — below 85% of it — and has stayed there for 10 seconds. A line hovering
  at 148 ms is still poor.
- AUTO **never moves you onto a line that is poor right now**.
- AUTO **won't move you back** to a line that recovered less than 3 minutes ago
  while the line you are on is healthy.

**Choosing your primary line.** By default AUTO prefers Wi-Fi, then Wi-Fi 2,
then the tether or cable. Click the gear and pick a different one under
*Primary connection* and AUTO prefers that instead, fails over to the others,
and returns to it once it has passed its audition. The choice is remembered.
When you close the tool, routing goes back to whatever Windows decides.

Jitter is measured in a way that ignores a single spike — one 400 ms hiccup among
good samples won't demote a healthy line, but a line genuinely bouncing between
20 ms and 200 ms will be caught.

### Clicking a line yourself

Immediate. No waiting, no audition — it switches as soon as it can, and turns
AUTO off so nothing overrides you.

Two things it will still refuse to do, both protecting you:

1. It won't cut every other line over to something that has no way out to the
   internet. If your pick can't route, it says so in the log and leaves you
   online.
2. If your pick dies while you're on it, the failsafe wins. After 6 seconds
   without a route it hands control back to AUTO and moves you somewhere that
   works, rather than leaving you stranded on a dead line because you asked for
   it.

---

## What happens at launch and at shutdown

**When you launch it** it asks for administrator rights (it has to, to change
routing), switches back on any adapter it turned off last time, works out which
device is which, and starts watching.

**When you close it** it puts everything back: routing preferences returned to
Windows' own automatic handling, all route blocks cleared, location services
returned exactly as they were (if you allowed it to touch them), and the dongle and tether switched off so their
LEDs stop blinking overnight. Only USB dongles and phone tethers are switched
off — a built-in Ethernet port or Wi-Fi card never is. It writes down which ones
it switched off so it can switch them back on next time.

If the tool is ever killed outright rather than closed properly, a small watcher
process started at launch does the same tidy-up. It is kept up to date whenever
hardware is plugged in or removed, and it identifies adapters by hardware
address, so a renamed or re-plugged adapter is still found.

Only one copy runs at a time. Starting a second copy while one is running does
nothing at all — it exits before touching any adapter or setting.

### The first seconds, and waking from sleep

Nothing is judged before it has been measured. For the first second or two after
launch every line is still being tested, and the fast failover watcher waits for
that first measurement rather than treating "not tested yet" as "down". A line
that was simply still connecting at launch is not counted as having failed.

Waking from sleep is treated like a fresh launch. Every adapter reconnects at its
own pace after the lid opens, and none of them has let you down, so their
records are cleared and no line is sent to the three-minute audition because of
the sleep. Lines go back to qualifying in about 16 seconds.

### Location services — left alone

The Wi-Fi name shown is always the **exact** name of the network you are
connected to — never a guess, never a remembered one. Two sources, both
ordinary documented Windows calls (nothing at kernel level, no driver):

- **Location off (the default):** Windows' **GetConnectedSsid**, the call
  Microsoft provides for exactly this. A small watcher asks Windows every 1.5
  seconds and only looks at the network you are *actually connected to* —
  Windows also keeps every network you have ever joined, and those are ignored.
  A change of network shows within about two seconds.
- **Location on:** the Wi-Fi driver itself, which also reports the **band**
  (2.4, 5 or 6 GHz). The hover card then reads, for example,
  `Home  ·  5 GHz`.

Why the band needs Location: on Windows 11 24H2 and later, Windows hides the
band, channel and access-point address unless Location is allowed, because
those can reveal where you are. If your router gives its bands different names
("Home" and "Home-5G"), the exact name already tells them apart. If it uses one
name for both, only the band can — and that is Windows' privacy rule, not
something any tool can securely get around.

The tool never switches Location on by itself. If you want the band shown and
are happy for the tool to switch Location on while it runs, add
`"allow_location": true` to this computer's section of `sparenet_settings.json`. It
never overrides a Group Policy, and on exit puts every setting back exactly as
it found it. If you turn Location on yourself, the band appears without any
setting at all.

---

## Keeping your backup a real backup

Both wireless cards ending up on the same network is a silent loss of
redundancy — one router failing takes out two of your three lines. The tool
remembers which network your dongle should be on, puts it back there if it drops,
and warns you in the log whenever both cards end up on the same one.

Reconnecting is tried every 5 seconds for the first half-minute after a drop,
then once a minute. To stop the tool reconnecting Wi-Fi at all, add
`"auto_reconnect": false` to your computer's section of `sparenet_settings.json`.

---

## Files it keeps

Everything lives beside the program.

- **`sparenet_settings.json`** — which physical device fills which role, which
  adapters it switched off, which ones it took IPv6 off, your dongle's home
  network, and what kind of phone the tether is. Organised per computer, so the same file serves several
  machines. Delete it to make the tool re-detect everything from scratch.
- **`sparenet.log`** — what it did and why, with `.1` and `.2` as older
  copies. Worth a look if it ever behaves oddly; it explains each decision in
  words. Launch it with `--debug` if you need the full detail.

---

## Numbers at a glance

| Situation | Time |
|---|---|
| Internet drops on the line you're using | ~2–4 s |
| Cable unplugged / Wi-Fi drops | ~1–2 s |
| You click a line yourself | Immediate |
| First trust in a line after launch | ~16 s |
| Trust in a line that failed before | 3 min at ≥85%, doubling per repeat failure up to 15 min |
| A line that is connected but out of data | ~15 s, shown as "No data" |
| Switch away from a slow line | 5 s sustained, if something is 30 ms better |
| Switch away from a jittery or lossy line | 5 s sustained, to any healthy line |
| A manual pick that can't route | Handed back to AUTO after 6 s without a route |
| A line it just ran away from | Not run back to for 60 s (unless the current line is physically gone) |
| A line that recovered from poor quality | Gets traffic back after 3 min clean |

| Setting | Value |
|---|---|
| Healthy | 12 of the last 20 checks |
| No internet | 8 or fewer of the last 20 |
| Too slow for calls | Over 150 ms round trip |
| Too erratic for calls | Over 40 ms jitter |
| Too lossy for calls | Over 20% loss |

All of these are named constants near the top of the file if you want to change
them — `REQUAL_PROBATION_SECS`, `REQUAL_MIN_SUCCESS_PCT`, `CALL_LATENCY_MS`,
`CALL_JITTER_MS`, `CALL_LOSS_PCT`, `QUALITY_MARGIN_MS`, `FAST_FAIL_STRIKES`.

---

## If something looks wrong

**A line is missing from the strip** — either that adapter is switched off or
unplugged, or this machine simply doesn't have a third network device. The log
lists what it found for each of the three roles at startup, in plain words.

**A role was filled by the wrong device** — delete `sparenet_settings.json` and
relaunch to force a fresh detection. If you want a specific device in a specific
slot permanently, the file is readable text: the hardware address under each role
is what decides it.

**A line says "No internet" but Windows says it's connected** — connected and
*working* are different things. Hover it: you'll see whether nothing is getting
through at all, or whether it works but is too slow or unsteady for a call. A
second network with no internet behind it reads "No internet", correctly.

**It won't go back to Wi-Fi** — check the countdown on the button. If Wi-Fi
failed earlier it's serving its 3 minutes (longer if it has failed repeatedly),
and if it can't hold 85% it will keep restarting. That is the tool telling you the connection isn't actually reliable
yet.

**Nothing switches when you click** — the log will name the reason on the line
starting `Target ... not ready`. Almost always it means the line you picked has
no route to the internet.

**Every line says "No internet" on a work laptop** — some security software
(Forcepoint, Zscaler, Netskope and similar) redirects all web traffic through a
local proxy, which makes it impossible to test a specific adapter over TCP. The
tool detects this, says so once in the log (`TCP connections cannot be pinned`),
and judges each line by its DNS replies instead. The web-page portal check is not
available on such a machine, but the validated DNS answers and the time-server
check still are, so a portal or an exhausted bundle is still caught.

**A line says "No data"** — it is connected and answers DNS, but nothing else is
getting through. On a phone this almost always means the data bundle has run
out. It clears by itself once data flows again, and the line then serves its
usual audition before AUTO uses it.
