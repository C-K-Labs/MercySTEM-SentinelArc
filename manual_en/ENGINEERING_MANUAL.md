# SentinelArc / CyberReporting: Engineering Manual

Audience: project teammates who need to fully understand how every part works.
Scope: architecture, the exact technology used in each part and why it was chosen
over the obvious alternatives, the pros and cons of each choice, precise runtime
behavior, known weaknesses, and how the system maps to a real deployment. A Korean
version with identical content exists as `ENGINEERING_MANUAL_KO.md`.

---

> **Public build notice.** This public version is defensive-only. The offensive
> counter-attack module described in this manual (a source-spoofed multi-vector
> flooder) has been NEUTRALIZED in this build: the packet-generation code is
> removed and nodes generate no traffic. Sections that describe the flooder
> reflect the original design; the runnable attack code is not present.

## 0. TL;DR mental model

SentinelArc is a **single-host, application-layer DDoS detection and mitigation
prototype** for Windows. It does four things:

1. **Sees** traffic: captures packets with Npcap/scapy and scores them.
2. **Decides**: per-second threshold checks plus a multi-dimensional flow score
   classify a source as an attacker.
3. **Acts**: blocks the attacker with a Windows Firewall rule, and optionally
   tarpits, honeypots, scrubs (ScrubGate), or diverts (agent).
4. **Reports**: pushes incidents to a dashboard and to an ASP.NET incident
   recorder backed by SQLite.

It is NOT a commercial scrubbing service. The single most important limitation to
keep in mind (it explains almost every "is this a bug?" question): **everything
here runs AFTER packets have already reached this host's network card.** So it can
protect the application/CPU/state tables, but it cannot give back inbound link
bandwidth. That requires something upstream (switch/router/ISP).

One more framing note that matters for this manual: there is **no Rust and no Go
anywhere in this project.** The whole defensive stack is Python (standard library
plus scapy and Flask), and the only non-Python component is the IncidentReporter,
which is C# on ASP.NET Core with SQLite. Section 2 explains why.

---

## 1. Components and ports

| Component | File | Listens | Role |
| --- | --- | --- | --- |
| Detection Server | `detection/detection_server.py` | TCP 5000 (Flask API + dashboard), UDP 9997 (BLOCK_SYNC), UDP 9996 (node status), UDP 9994 (diversion signal out), TCP 9999 (C2 accept) | Capture, scoring, blocking, honeypot, dashboard/API, component bridge |
| Firewall module | `detection/firewall.py` | (library) | Adds/removes OS firewall rules, manages whitelists + block log |
| C2 Server | `c2/server.py` | TCP 9999, UDP 9998 (beacon out), UDP 9997 (sync) | Node registry, auto-whitelist, attack/stop broadcast |
| C2 Client (node) | `c2/client.py` | UDP 9998 (beacon in), TCP 9999, UDP 9996 (heartbeat out) | Discovery, obeys commands, heartbeat, counter-attack (OFFENSIVE, see 4.5) |
| ScrubGate | `scrubgate/gate.py` | TCP 8080 (in) to backend | Always-on reverse-proxy scrubbing gate |
| Diversion Agent | `scrubgate/agent.py` | UDP 9994 (control in) | Host-cooperative, non-spoofing traffic diversion |
| IncidentReporter | `IncidentReporter/` | TCP 5001 | ASP.NET Core app; records incidents to SQLite (`POST /api/ddos`) |
| Dashboard | `detection/sentinelarc.html` | served on 5000 | Single-page operator UI |

Port design: the 999x range (9994/9996/9997/9998/9999) is an internal control
plane kept deliberately separate from the user-facing HTTP ports (5000/5001/8080),
so control traffic never collides with dashboard/API/data traffic.

---

## 2. Technology stack at a glance, and why

| Layer | Technology used | Where | Chosen over | One-line reason |
| --- | --- | --- | --- | --- |
| Capture | Npcap + scapy | detection | raw sockets, pydivert/WinDivert, log parsing | per-packet flags/ports/sizes in real time, cross-platform API |
| Detection runtime | Python 3 standard library + threads | detection, c2 | Rust, Go, C++ | fastest to write/iterate; the bottleneck is the NIC, not the language |
| Detection concurrency | `threading` (one thread per loop) | detection | asyncio, multiprocessing | scapy `sniff()` is blocking C code; a thread per long-running loop is the simplest correct model |
| Web API + dashboard host | Flask + flask-cors | detection | FastAPI, Django, ASP.NET | tiny synchronous API serving one local SPA; no need for async or an ORM |
| Proxy runtime | Python asyncio (stdlib only) | scrubgate/gate.py | threads, nginx, HAProxy | thousands of mostly-idle sockets is the exact workload asyncio is built for |
| OS enforcement | `netsh advfirewall` to WFP (Windows), `iptables`/`pf` elsewhere | firewall, agent, honeypot | dropping packets in Python, a custom kernel driver | the kernel firewall already drops in-kernel, before the app, for free |
| Firewall/whitelist/block state | JSON files + in-memory sets | firewall | SQLite, Redis | a few hundred rows of operator state; a file is simpler and human-readable |
| Incident record store | SQLite via EF Core 9 (.NET 9) | IncidentReporter | PostgreSQL/SQL Server, a JSON file | durable, queryable, zero-install single-file DB; perfect for a single host |
| Incident web app | ASP.NET Core Razor Pages + Bootstrap | IncidentReporter | another Flask app | demonstrates a second realistic stack and a typed ORM-backed record UI |
| Launcher GUI | PyQt5 | host_launcher.py | Tkinter, a batch file | one window that supervises five processes and streams their logs live |

The four decisions worth defending in an interview:

- **Why Python and not Rust/Go for the defensive core.** This is a detection and
  orchestration prototype, not a packet-forwarding data plane. Every hot path that
  could actually saturate a core (the real packet drop) is delegated to the kernel
  firewall (WFP) or to scapy's C capture engine. Python only runs the per-second
  counting and the once-per-second decision loop, which is nowhere near a
  bottleneck. So Rust/Go would buy almost no runtime benefit while costing a large
  amount of development speed, and scapy plus the Windows tooling have no
  first-class Rust/Go equivalent. Cons, stated honestly: Python's GIL means the
  threads do not run CPU-bound work in parallel, and a genuine line-rate data plane
  (millions of packets per second) would indeed need Rust/Go/C with a kernel
  bypass. We are not building that; see section 5.

- **Why two different concurrency models (threads in detection, asyncio in
  ScrubGate).** They have opposite workloads. Detection runs a handful of
  long-lived loops, one of which (`sniff()`) is a blocking C call that cannot be
  awaited, so a thread each is the clean fit. ScrubGate instead juggles potentially
  thousands of client sockets that are individually almost always idle (waiting on
  I/O); that is the textbook case for an asyncio event loop, where one thread
  multiplexes them all without the memory and context-switch cost of one OS thread
  per connection.

- **Why SQLite (not PostgreSQL, not a JSON file) for incident records.** Incidents
  must be durable and queryable (the `/DdosAttacks` UI sorts and pages over them),
  which rules out a JSON file. But this is a single host with one writer, so a
  server database like PostgreSQL is pure operational overhead: a process to
  install, run, secure, and back up. SQLite gives a real, transactional, indexable
  SQL store in a single `.db` file with zero install. It runs in WAL mode here (the
  `IncidentReporter.db-wal` and `-shm` files), which lets the writer and the page
  readers proceed concurrently. Its only real limit, a single writer, is exactly
  what we have.

- **Why the OS firewall instead of dropping packets in Python.** A packet dropped
  by a `netsh` rule is dropped by WFP inside the kernel, before it is ever copied
  up to a user-space socket, and it keeps being dropped even if the Python process
  is busy or crashes. Dropping in Python would mean the packet already traveled the
  whole stack into our app just to be discarded, which is both slower and pointless.

The rest of section 4 repeats this how/why/pros/cons pattern per component.

---

## 3. End-to-end data flow

```
                 attacker / client traffic
                          |
        (optional) ScrubGate :8080  -- clean only -->  backend :5001
                          |                              (IncidentReporter, SQLite)
                          v
   NIC -> NDIS miniport -> NDIS LWF (Npcap capture tap) -> WFP (Windows Firewall) -> TCP/IP stack -> app
                                   |                              |
                                   |                              +- firewall.block() drops here
                                   +- scapy sees the packet HERE (before the firewall)
                                          |
                         detection_server.packet_handler()
                                          |
              per-second counters + MDAFS 5s flow score + port-scan window
                                          |
                          threshold_checker() every 1s
                                          |
                      log_alert() -> IncidentReporter + dashboard
                                          |
              auto_block? -> firewall.block() + BLOCK_SYNC broadcast (peers block too)
                                          |
        operator confirms -> counter-attack (C2) and/or diversion signal
```

Why the capture tap sits before the firewall matters a lot: see 4.3.

---

## 4. Component deep-dive (how it works, tech used, why, pros/cons)

### 4.1 Detection Server (`detection/detection_server.py`)

**How it works.** This is the hub. On `main()` it: clears per-session state (node
status, live whitelist); registers `atexit` plus `SIGINT/SIGTERM` handlers that
call `_cleanup_honeypot()` (so a honeypot IP/alias is never left behind, the fix
for the old "my laptop IP got stuck static" bug); then starts one daemon thread
per long-running loop and hands the main thread to Flask. The threads are
`threshold_checker`, `start_sniffing`, `firewall.auto_expire_check`,
`listen_block_sync`, `_node_status_listener`, `_honeypot_rotation_loop`,
`_diversion_signal_loop`, and the C2 listener.

The capture loop (`start_sniffing`) does not bind the interface list once at
startup (the old bug). It re-evaluates the interface set every
`SNIFF_REBIND_INTERVAL` (30 s) and rebinds if it changed, so pulling a cable or
switching Ethernet to Wi-Fi is picked up without a restart. It calls scapy
`sniff(prn=packet_handler, store=False, filter="ip", timeout=...)`; the timeout
makes the blocking call return periodically so the rebind check can run.
`packet_handler` is the per-packet callback; `threshold_checker` is the
once-per-second decision loop.

**Tech used.** Python standard library (`socket`, `threading`, `time`, `json`,
`ipaddress`, `collections.defaultdict`, `datetime`), scapy (`sniff`, `IP`, `TCP`,
`UDP`, `ICMP`, `Raw`), Flask + flask-cors for the API/dashboard, and the local
`firewall`, `netutil`, `ip_intel` modules.

**Why this and not alternatives.** scapy gives per-packet visibility (flags,
ports, sizes) through one cross-platform Python API, which log parsing cannot and
raw sockets would make far more painful on Windows. Threads rather than asyncio
because `sniff()` is a blocking C call you cannot `await`; one thread per loop is
the simplest model that keeps the blocking capture, the 1 Hz decision loop, and
Flask all alive at once. Flask rather than FastAPI/Django because the API is a
handful of synchronous endpoints serving one local SPA, with no async or ORM need.

**Pros.** Fast to write and reason about; full packet detail; clean separation of
capture, decision, and API. **Cons.** The GIL means these threads do not run
CPU-bound work truly in parallel; under an extreme packet rate the single Python
callback can fall behind (a real data plane would push counting into the kernel or
into Rust/C). `sniff()` being blocking is the whole reason the timeout/rebind dance
exists.

### 4.2 Firewall module: how IP blocking actually works

**How it works.** This answers the specific question "is blocking done at the
firewall, or just by blocking an IP range?" It is done by the **operating-system
host firewall, per individual IP, on the inbound direction.** It is NOT a coarse
subnet/range block. On Windows, `block(ip)` shells out to:

```
netsh advfirewall firewall add rule name=CyberReporting_Block_<ip>
      dir=in action=block remoteip=<ip>
```

`dir=in` is inbound only (outbound untouched); `action=block` is drop;
`remoteip=<ip>` is exactly that one source IP (a /32, no range). The rule is
enforced by **WFP (Windows Filtering Platform)**, the kernel filtering engine the
Windows Firewall is built on, so the drop happens in the kernel network stack
before the packet reaches any application socket.

`block()` is more than the shell command: it refuses whitelisted IPs, refuses to
double-block an IP that already has an open entry, then under a thread lock appends
a record to `block_log.json` with block time, expiry, reason, and a
`counterattack_executed` flag. `unblock(ip)` deletes the named rule and stamps
`unblock_time`. `auto_expire_check()` loops on a timer, deletes rules whose expiry
has passed, and stamps them unblocked. `list_blocked()` derives the live set from
the log (entries with no `unblock_time` and a future expiry).

Cross-platform: the same per-IP idea, different engine. Linux uses
`iptables -A INPUT -s <ip> -j DROP`; macOS loads a `pf` anchor rule
`block in quick from <ip> to any`. The code picks the branch from
`platform.system()`.

Whitelisting is two-layered. The **static whitelist** (`static_whitelist.json`) is
user-managed, persistent, and accepts a single IP OR a CIDR range (e.g.
`192.168.1.0/24`), matched with the `ipaddress` module; this is the only place
ranges are used, and only to exempt, never to block. The **live whitelist** is
in-memory only (a Python `set`): when a C2 node connects it is auto-whitelisted and
the addition is broadcast so peers exempt it too, and it is cleared on restart so
it never accumulates stale entries.

**Tech used.** `subprocess` to drive `netsh`/`iptables`/`pfctl`; JSON files
(`block_log.json`, `static_whitelist.json`) plus an in-memory `set` for state;
`threading.Lock` to serialize log writes; `ipaddress` for CIDR membership.

**Why this and not alternatives.** Driving the OS firewall (rather than dropping in
Python) puts the actual drop in the kernel, cheaply, before the app, and it
survives even if Python is busy. JSON files (rather than SQLite) because this is a
few hundred rows of operator-facing state that benefits from being human-readable
and trivially editable; a database would be overkill here, which is the mirror
image of the IncidentReporter decision in 4.10.

**Pros.** Kernel-level enforcement for free; portable concept across three OSes;
state you can open in a text editor. **Cons.** Shelling out to `netsh` per IP is
slow (tens of ms each), so this is not built for blocking thousands of IPs per
second; the JSON log is rewritten whole on each change (fine at this scale, not at
millions of rows); a forged BLOCK_SYNC on a hostile LAN could induce a block (see
section 5).

### 4.3 Why scapy still counts packets AFTER a block (correct, not a bug)

The Windows inbound path, simplified:

```
NIC hardware -> NDIS miniport -> NDIS LWF (Npcap tap) -> WFP (firewall) -> TCP/IP stack -> app
```

Npcap/scapy capture at the **NDIS lightweight-filter** layer; the Windows Firewall
(and ScrubGate/WinDivert too) act at **WFP**, which is downstream of the capture
tap. So after `block()`: the attacker's packets are dropped at WFP and the
application never receives them (the defense works), but the capture tap already
saw them one layer earlier, so the dashboard keeps counting them as incoming.

This is by design: detection intentionally observes farther upstream than the
block point. Two consequences to internalize: (1) "firewall blocked it but scapy
still sees it" is expected; (2) "Task Manager Ethernet usage stays high" is
unsolvable on this host because the bytes already arrived at the NIC, and only
upstream filtering (switch ACL/router/ISP) can reduce that.

### 4.4 Detection algorithms (per-second counters + MDAFS)

**How it works.** Two cooperating mechanisms.

(a) **Per-second counters plus thresholds.** `packet_handler()` increments
per-source counters: ICMP, SYN (flag 0x02), ACK (0x10), RST (0x04), UDP, oversized
packets (`> LARGE_PACKET` bytes), IP fragments, HTTP requests (HTTP verbs in the
TCP payload), and a "connection surge" (pure SYNs to HTTP ports). It also records
(timestamp, dport) into a 5 s port-scan window. `threshold_checker()` wakes every
1 s, atomically snapshots-and-clears the counters, and raises an alert whenever a
counter exceeds its per-mode threshold. Thresholds differ by mode: **lab** mode is
sensitive (SYN_FLOOD 100/s, HTTP_FLOOD 30, CONN_SURGE 30), **internet** mode is
relaxed (SYN_FLOOD 1000/s, HTTP_FLOOD 200, etc.), because real internet baselines
are noisier than a lab.

(b) **MDAFS, Multi-Dimensional Adaptive Flow Scoring** (`_FlowTracker`). A 5 s
sliding window per source tracks packet rate, byte rate, SYN ratio, distinct-port
count, and large-packet ratio, then computes an integer score: SYN-flood signal
(high pps + high SYN ratio), port-scan signal (many distinct ports), volume flood
(very high pps), large-packet flood, minus **context reducers** that subtract
points for patterns that look legitimate (e.g. only port 443 with low diversity,
or high bandwidth at low pps like a normal download). In internet mode the
oversized-packet alert only fires if MDAFS also clears a score threshold, which
suppresses false positives from normal large transfers.

Why both: counters are simple and fast but blunt; MDAFS adds context so a single
metric spike (a big download) does not look like an attack. Together they give low
false positives without missing real floods.

**Tech used.** Plain Python: `collections.defaultdict` counters, a custom
`_FlowTracker` class holding per-source sliding-window state in memory, integer
arithmetic for the score. No NumPy, no ML model.

**Why this and not alternatives.** A hand-tuned scoring function rather than a
machine-learning classifier because it is explainable (you can point at exactly why
a source scored as an attacker), needs no training data or labels, and has constant
per-packet cost. An ML model would be a heavier dependency, a black box to a
reviewer, and easy to over- or under-fit on a small lab.

**Pros.** Transparent, dependency-free, fast, easy to tune per environment.
**Cons.** Thresholds are manual and environment-specific (hence lab vs internet
modes); a sophisticated low-and-slow attacker who stays under every threshold can
evade it; all state is in memory and resets on restart.

### 4.5 C2 server/client and the counter-attack (OFFENSIVE, handle with care)

**How it works.** Discovery: the C2 server UDP-broadcasts `CYR_HOST|<ip>|9999|5001`
every 2 s, with `<ip>` re-resolved every cycle (old code resolved it once and
beaconed a stale IP). A node listens for the beacon, connects back over TCP 9999,
and is auto-whitelisted. Counter-attack: when an operator confirms an attack, the
server broadcasts `START|<ip>|0|ICMP`; each node then runs a multi-vector flood
(SYN+UDP+ICMP, 4 threads each) with randomized spoofed source IPs.

**Tech used.** Python stdlib only: `socket` UDP broadcast for discovery/commands,
TCP for the node registry, `threading` for the flood workers, scapy to craft the
spoofed packets.

**Why it exists and the honest caveat.** It is included to show the full offensive
and defensive picture, but it is a working botnet-style C2 plus a source-spoofing
flooder. Source-IP-spoofing floods are illegal in most jurisdictions and are not
recognized as self-defense. For a public portfolio this module should be replaced
with a simulation stub or removed and described only. The defensive stack does not
depend on it.

**Pros (as a teaching artifact).** Demonstrates beaconing, a node registry, and
multi-vector traffic generation end to end. **Cons.** Unauthenticated and plaintext
(any LAN host can pose as a node or controller); the spoofing flooder must not ship
as runnable code.

### 4.6 ScrubGate (`scrubgate/gate.py`)

**How it works.** An always-on **asyncio reverse proxy** in front of a protected
backend (default: IncidentReporter on 5001, fronted on 8080). Every connection
enters the gate first; clean traffic is forwarded, malicious flows are dropped at
the gate so the backend never sees them. The decision lives in `_admit(src_ip)`,
which runs these checks in order:

1. **Whitelist:** trusted IPs skip every limit and pass.
2. **Hard block:** if the IP is in the firewall block snapshot, or is a flagged
   offender still inside its 60 s cooldown, drop immediately.
3. **Global concurrency cap:** if total backend concurrent connections exceed
   `global_max_concurrent` (2000), drop, to protect the backend from overload.
4. **Per-source concurrency cap:** more than `max_concurrent_per_src` (100)
   simultaneous from one IP, drop (slowloris / connection exhaustion).
5. **Per-source new-connection rate:** too many new connections inside the 5 s
   window (derived from 50/s), drop (SYN / connection flood).
6. **Per-source byte rate:** over ~5 MB/s from one IP, drop (volumetric flood).

Checks 4, 5, 6 do more than drop: they call `_flag_offender()`, which registers a
60 s cooldown and (since `block_offenders` is true) pushes the IP to
`firewall.block` off the event loop (because `netsh` is blocking). Per-source state
lives in a `_Src` sliding-window object (window start, conn count, byte count, live
concurrent count); when the 5 s window rolls over the counts reset but the live
concurrent count carries over. Once admitted, `_pump()` copies bytes both ways with
a 30 s idle timeout (kills slowloris) and re-checks the byte budget mid-stream;
`_release()` decrements the concurrency counts when the connection ends. Counters
are split into **ingress / dropped / forwarded** and POSTed every 2 s to the
detection server (`/scrubgate/report`); the dashboard reads `/scrubgate/stats`.
That split is the visual proof that detection stays complete (ingress) while the
backend stays protected (forwarded is the clean subset).

Robustness: a port already in use is logged and that one service is skipped rather
than crashing the whole gate; stdout is forced to UTF-8 line-buffered so a log line
can never crash it and logs appear live in the launcher.

**Tech used.** Python `asyncio` (`start_server`, `open_connection`, `gather`,
`wait_for`) and stdlib only; `urllib.request` to POST stats; the shared `firewall`
module via a snapshot refreshed off the event loop so admission stays non-blocking.
No third-party packages, no nginx, no drivers.

**Why this and not alternatives.** asyncio because a scrubbing gate holds many
sockets that are individually idle; one event-loop thread multiplexes thousands of
them far more cheaply than one OS thread each. A reverse proxy rather than ARP/route
tricks because an always-on front door is robust and gives a single chokepoint
where all traffic is visible and filterable. Stdlib rather than nginx/HAProxy
because we need custom admission logic (per-source sliding windows, offender
promotion into our firewall) that those tools do not express natively, and zero
extra install matters for a portable demo.

**Pros.** Handles many idle connections cheaply; protocol-agnostic at the
connection layer; integrates directly with our firewall and dashboard; no
dependencies. **Cons.** Like everything here it runs after the NIC, so it protects
the backend's CPU/sockets/state tables, not this host's raw link bandwidth; being a
single async process it is bounded by one core; tuning is manual in
`scrubgate/config.json`.

### 4.7 Diversion agent (`scrubgate/agent.py`): host-cooperative, non-spoofing

**How it works.** Runs on a protected host. Instead of ARP/route hijacking (which
impersonates a victim and is fragile and unlawful), the host *voluntarily* narrows
who may reach its service. On a divert signal it installs ONE inbound firewall
**block** rule on the protected TCP port whose RemoteIP covers every address
**except** the ScrubGate IP:

```
netsh advfirewall firewall add rule name=CYR_Divert_<port>
      dir=in action=block protocol=TCP localport=<port>
      remoteip=0.0.0.0-<gate-1>,<gate+1>-255.255.255.255
```

The "everyone except the gate" range list is built by `_except_ranges()`, which
converts the gate IP to a 32-bit integer and emits the two ranges below and above
it. Why expressed as an exclusion rather than "block all, allow the gate": on
Windows, **block rules are evaluated ahead of allow rules**, so a block-all plus
allow-gate would let the block win and also block the gate. Excluding the gate from
the block itself is the correct way to let only the scrubber's relayed traffic
through while direct attackers are dropped at the host.

Safety, which is why it cannot strand the host like the old honeypot bug: only the
one service port is ever scoped, the rest of the host is untouched; a watchdog
(`_watchdog_loop`) auto-reverts if the controller goes silent past
`watchdog_timeout_sec`; `atexit` and signal handlers always delete the rule on
exit. Control plane: the detection server broadcasts `CYR_DIVERT|<gate-ip>` /
`CYR_UNDIVERT` on UDP 9994 only while a confirmed counter-attack target is active,
and `CYR_DIVERT` doubles as the watchdog keepalive. The gate IP in the signal is
the detection host's real active IP, resolved live, not hardcoded.

**Tech used.** Python stdlib only: `socket` UDP listener for the control plane,
`subprocess` to drive `netsh`, `threading` for the listener/watchdog/status loops,
hand-rolled 32-bit integer/IP conversion for the range math, `urllib.request` for
status reporting.

**Why this and not alternatives.** Firewall-scoped diversion rather than spoofing
because it achieves "only the gate may reach me" without impersonating anyone and
without touching OS routing, so it is fully reversible (one rule delete) and lawful.
A block-with-exclusion rather than allow-listing because of the Windows
block-before-allow evaluation order described above.

**Pros.** Safe (scoped to one port, self-reverting, exit-clean); no spoofing, no
routing surgery; trivially reversible. **Cons.** Windows-only as written (the
`netsh` path); the UDP control plane is unauthenticated, so a forged DIVERT on a
hostile LAN is possible (section 5); it narrows reachability rather than absorbing
volume, so it complements but does not replace the gate.

### 4.8 Honeypot + tarpit

**How it works.** Goal: bind a spare, unused IP on the LAN, lure attackers to it,
and hold their connections open (tarpit) to waste their resources.

- `_find_honeypot_ip()` reads the ARP table and pings candidates from `.254`
  downward to find an unused IP. The subnet prefix is read **live** from the OS
  (not a hardcoded /24), but the scan is bounded to at most a /24 so it never hangs
  on a large subnet.
- `_add_honeypot_alias()` adds that IP as a **secondary** address with
  `netsh interface ipv4 add address`. It deliberately does NOT use any
  `set address ... static` form, which was what previously wiped DHCP and hijacked
  the host's own primary IP.
- It only ever operates on a **separate wired LAN adapter**
  (`netutil.get_wired_lan_ip()`); with no wired LAN (a Wi-Fi-only laptop) it refuses
  and touches nothing, returning a clear message. This is the guarantee that
  activating the honeypot can never break your active connection.
- `_tarpit_server` listens on common ports (80/8080/22/25/443/3389) and holds each
  inbound connection ~60 s, spawning a thread per held connection.
- `_honeypot_rotation_loop` rotates to a fresh free IP on each local date change so
  an attacker cannot pin it.
- Cleanup restores DHCP on the interface if it was on DHCP before, and runs on any
  exit.

**Tech used.** Python stdlib: `subprocess` to drive `netsh` (alias add/delete, DHCP
restore), a `socket` TCP listener plus `threading` for the tarpit (one held thread
per connection), and the local `netutil` to pick a safe wired adapter.

**Why this and not alternatives.** A secondary IP via `add address` rather than
`set address static` because the static form rewrites the primary configuration and
was the exact cause of the old "host IP got stranded" bug; a secondary alias leaves
the DHCP primary untouched. A thread-per-connection tarpit (rather than asyncio)
because the count is tiny (a handful of ports, slow attackers) and a blocking
`recv` that simply sleeps is the clearest possible implementation here.

**Pros.** Costs an attacker time and connection state on a decoy IP; the
wired-only guard makes it safe to enable; self-cleaning on exit and on date
rotation. **Cons.** On a single Wi-Fi laptop or a flat lab LAN the effect is not
fully observable (it safely no-ops without a wired segment); a savvy attacker can
fingerprint and avoid a tarpit; it needs real separate hardware to demo well.

### 4.9 Dynamic interface / IP detection (`detection/netutil.py`)

**How it works.** The "find what is actually in use, no hardcoding" layer.
`get_primary_ip()` opens a UDP socket and `connect()`s it to a route probe
(`8.8.8.8:80`); a UDP connect performs no I/O, it just makes the OS reveal the
source IP it would route outbound, i.e. the interface genuinely in use right now.
`get_active_interface()` maps that IP to its scapy NPF interface name.
`get_prefix_for_ip()` reads the real subnet prefix from `netsh ... show addresses`
(falling back to /24 only if it cannot be determined). `classify_interfaces()`
enumerates interfaces, keeps those with a private IPv4, and excludes Wi-Fi and
virtual adapters (VMware/VBox/Hyper-V/WSL/Docker/Tailscale) by description keyword
so the system never latches onto a virtual IP like 192.168.226.1.
`get_sniff_interfaces()` returns the LAN selection plus a guarantee that the active
interface is included, so capture never misses the live interface.

**Tech used.** Python stdlib `socket` for the route-probe trick, scapy
(`get_if_list`, `get_if_addr`, `conf.ifaces`) for interface enumeration and
descriptions, `subprocess` + `re` to read the real prefix from `netsh`,
`ipaddress` for private-range tests.

**Why this and not alternatives.** The connect-no-send route probe rather than
parsing routing tables or guessing by adapter name because it asks the OS the exact
question that matters ("which source IP would you actually use right now") in three
lines, portably, with no packets sent. Keyword exclusion of virtual adapters
because on a dev machine those adapters carry private IPs too and would otherwise
hijack the selection.

**Pros.** Zero hardcoding, survives cable pulls and Wi-Fi/Ethernet switches,
correct on machines full of virtual adapters. **Cons.** The virtual-adapter list is
a keyword denylist, so an unusual adapter name could slip through; the `netsh`
prefix parse is Windows-specific.

### 4.10 IncidentReporter + Dashboard

**How it works (IncidentReporter).** An ASP.NET Core app on TCP 5001. The detection
server `POST`s incidents to a minimal-API endpoint `POST /api/ddos`, which binds the
JSON body to an `ApiDdosAttack` model, adds it through the `ReporterContext`
EF Core `DbContext`, and `SaveChangesAsync()` writes it to SQLite. On startup
`db.Database.EnsureCreated()` creates the schema if the file is new. Razor Pages
under `/DdosAttacks` (Index/Details/Create/Delete) provide the operator UI over the
same context, and Bootstrap styles it. The store is `IncidentReporter.db` running
in WAL mode, which is why you also see `IncidentReporter.db-wal` (the write-ahead
log) and `-shm` (its shared-memory index) next to it.

**How it works (Dashboard).** `sentinelarc.html` served on 5000 is the operator SPA:
live alerts, blocks, whitelist, nodes, the counter-attack tab, honeypot control, and
the ScrubGate/Diversion panel (ingress/dropped/forwarded plus diversion status). It
polls the Flask API and is plain HTML/CSS/JS, no framework or build step.

**Tech used.** C# on .NET 9 / ASP.NET Core Razor Pages; EF Core 9 with the
`Microsoft.EntityFrameworkCore.Sqlite` provider; SQLite in WAL mode; Bootstrap. The
dashboard is dependency-free HTML/JS.

**Why this and not alternatives.** SQLite via EF Core because incidents need durable,
queryable, paged storage and this is a single-writer host, so a server database
(PostgreSQL/SQL Server) would add a process to install, secure, and back up for no
benefit, while a JSON file could not be queried or paged. EF Core because it gives a
typed model and migrations-free `EnsureCreated()` for a demo. A second stack (C#)
rather than another Flask app deliberately, to show the detection side (Python) and
the record side (.NET) as two realistic, separable services. A no-build HTML SPA for
the dashboard because it is a local operator tool that only needs to poll JSON.

**Pros.** Durable transactional records in a single zero-install file; typed,
maintainable record UI; the two-stack split mirrors a realistic separation of
concerns. **Cons.** SQLite is single-writer (fine here, not for a multi-host
ingest); the .NET dependency means an extra SDK to install and run (section 7); the
no-build dashboard would not scale to a large app.

---

## 5. Vulnerabilities and limitations (be honest about these)

- **Known dependency CVE (GHSA-2m69-gcr7-jv3q) — internal use only until patched.**
  The bundled SQLite native library, pulled in transitively through
  `Microsoft.EntityFrameworkCore.Sqlite` 9.0.0, carries a High-severity SQLite
  memory-corruption advisory (CVSS 7.2). It is not reachable here (the DB is
  local, single-writer, and queried only via fixed EF Core models, never from
  external input), so the practical risk is negligible, but this build must stay
  on an internal controlled network until it is patched: pin
  `SQLitePCLRaw.bundle_e_sqlite3` to 3.50.3 or later and rebuild.
- **Cannot reduce inbound link bandwidth.** Everything runs after the NIC; a
  volumetric flood that saturates the line cannot be fixed on this host. Needs
  upstream (switch ACL / router / ISP / cloud scrubbing).
- **Single host, application/host layer.** No HA, no horizontal scale, no kernel
  driver of our own. A true line-rate data plane would need Rust/Go/C with a kernel
  bypass (DPDK/XDP), which is explicitly out of scope.
- **Python GIL.** The detection threads do not run CPU-bound work in parallel; under
  an extreme rate the single packet callback can fall behind.
- **Requires administrator.** Capture, `netsh` firewall, and IP aliasing all need
  elevation; without it, blocking/honeypot silently fail.
- **Npcap dependency.** No Npcap, no capture.
- **Unauthenticated control plane.** BLOCK_SYNC / node heartbeat / diversion signals
  are plaintext UDP broadcasts. On a hostile LAN they could be spoofed (a forged
  BLOCK_SYNC to cause a block, or a forged DIVERT). Acceptable for a trusted lab;
  would need authentication for production.
- **C2 is unauthenticated and plaintext.** Any host on the LAN can act as a node.
- **Offensive counter-attack is illegal** (source spoofing) and must not ship in a
  portfolio as runnable code.
- **Honeypot needs a separate wired segment** to be meaningful; it safely no-ops
  otherwise.
- **SQLite is single-writer.** Right for one host; not an ingest tier for many
  hosts.
- **`except Exception: pass` in many paths** hides errors; prefer logging when
  hardening.
- **Detection sees post-block traffic** (4.3): correct, but operators must
  understand it or it looks like a failure.

---

## 6. Real-world deployment

- Put the scrubber/gate at the **upstream edge** (gateway/router position), not
  beside the backend, if you want to relieve the actual line. On the same link as
  the backend it only protects the backend's CPU/sockets.
- For volumetric attacks you need **upstream capacity**: provider BGP diversion to
  a scrubbing center, or cloud (Cloudflare/AWS Shield/etc.). No single host solves
  link saturation.
- Multi-host: run the detection server centrally; deploy diversion agents on each
  protected host; let BLOCK_SYNC propagate blocks across peers.
- Lock the backend so it only accepts connections from the gate's IP (firewall), so
  attackers cannot bypass the gate by hitting the backend directly.
- Switch to **internet mode** thresholds on a real network; **lab mode** is tuned
  for a quiet test segment.
- If incident volume ever outgrows one host, the SQLite store is the first thing to
  swap for a server database; the EF Core layer makes that a provider change.

---

## 7. Run / operate / troubleshoot

Prereqs: Windows + administrator, Npcap, Python with `flask flask-cors scapy
PyQt5`, .NET 9 SDK (`dotnet`) for IncidentReporter.

Start: run `host_launcher.py` (a PyQt5 GUI) or `START_ALL.bat`, which elevates.
"LAUNCH ALL" starts IncidentReporter, Detection Server, C2 Server/Client, ScrubGate,
and the Diversion Agent, then opens the dashboard. "STOP ALL" kills them and frees
ports (5000/5001/9999/8080).

Common issues:
- **ScrubGate shows "stopped"**: port 8080 is held by a leftover instance. Click
  STOP ALL (frees 8080), then start again. The gate now logs the reason instead of
  dying silently.
- **Honeypot activation says "no wired LAN"**: expected on a Wi-Fi-only laptop; the
  honeypot refuses to touch your active adapter. Demo on wired hardware.
- **Blocking does nothing**: not running as administrator.
- **No packets**: Npcap not installed, or wrong interface (the sniffer now
  auto-includes the active interface).
- **IncidentReporter will not start**: the .NET 9 SDK is missing, or port 5001 is
  taken; the SQLite file is created automatically on first run.

---

## 8. Security and publication notes

- Publish the **defensive** system; replace or remove the **offensive** C2 flooder
  (`c2/client.py` flood loops, `c2/server.py` attack broadcast, counter-attack
  execution) with a description or a no-op simulation.
- Before any public push: exclude `GeoLite2-*.mmdb` (MaxMind license + size),
  runtime data (`block_log.json`, `ip_cache.json`, `reports/`, the
  `IncidentReporter.db*` files, logs), and genericize real private IPs in
  `config.json`. Never commit `.env`.
- This is a research prototype, not a commercial product; say so in the README.
  Stating the limitations in section 5 is a maturity signal, not a weakness.
