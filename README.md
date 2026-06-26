# SentinelArc — Cyber Defense Operations

SentinelArc is a LAN-oriented DDoS detection, defense, and incident-reporting
platform. It captures live traffic, scores multi-vector threats, blocks
offending hosts at the OS firewall, coordinates a fleet of connected nodes over
a custom C2 channel, and records confirmed incidents in a separate web app — all
driven from a single browser dashboard.

> Built for the Mercy University STEM Ready SRI 2026 research program as a
> controlled environment for studying distributed denial-of-service attacks and
> automated defenses. Authorized research use only.

> **Public build notice.** This public version is defensive-only. The offensive
> counter-attack module (a source-spoofed multi-vector flooder) has been
> NEUTRALIZED: the packet-generation code is removed and the nodes generate no
> traffic. Licensed third-party assets are not bundled: the MaxMind GeoLite2
> databases and the Npcap installer must be obtained separately (see
> Prerequisites).

---

## 1. System at a glance

```
                         ┌──────────────────────────────────────────────┐
                         │  HOST machine (host_launcher.py / START_ALL)   │
                         │                                                │
   live packets ──scapy──▶  Detection Server  (Flask :5000)              │
                         │   - sniff + classify + MDAFS score            │
                         │   - firewall block/unblock (netsh)            │
                         │   - serves sentinelarc.html dashboard         │
                         │          │ POST /api/ddos                     │
                         │          ▼                                    │
                         │   IncidentReporter (ASP.NET :5001)            │
                         │                                                │
                         │   C2 Server (TCP :9999)                        │
                         │   - UDP beacon :9998  "CYR_HOST|ip|9999|5001" │
                         │   - broadcast START/STOP/EXIT to nodes        │
                         └───────────────┬────────────────────────────────┘
                                         │  (same LAN)
                  ┌──────────────────────┼───────────────────────┐
                  ▼                      ▼                        ▼
            NODE (launcher_node.py)  NODE                     NODE
            - Detection Server       - C2 Client              - C2 Client
            - C2 Client              - heartbeat UDP :9996    - counter-attack
            - "Change IP" evasion    - counter-attack floods    floods on START
```

The system has two deployment roles that share the same codebase:

- **Host role** (`host_launcher.py`, PyQt5): starts all four services and is the
  control center / C2 server.
- **Node role** (`launcher_node.py`, Tkinter): runs a local Detection Server plus
  a C2 Client that auto-discovers the host and obeys counter-attack commands.

---

## 2. Components and ports

| Component | File | Port(s) | Role |
| --- | --- | --- | --- |
| Detection Server | `detection/detection_server.py` | TCP 5000 (Flask), UDP 9997 (BLOCK_SYNC listen), UDP 9996 (node-status listen), TCP 9999 (C2 accept) | Packet capture, scoring, firewall, dashboard + JSON API |
| C2 Server | `c2/server.py` | TCP 9999 (control), UDP 9998 (beacon out), UDP 9997 (sync) | Node registry, command broadcast, auto-whitelist |
| C2 Client (node) | `c2/client.py` | UDP 9998 (beacon in), TCP 9999 (connect), UDP 9996 (heartbeat out) | Discovery, obeys START/STOP/EXIT, heartbeat (counter-attack neutralized in public build) |
| IncidentReporter | `IncidentReporter/` | TCP 5001 | ASP.NET app; `POST /api/ddos` records incidents, `/DdosAttacks` UI |
| ScrubGate | `scrubgate/gate.py` | TCP 8080 (gate in) -> backend | Always-on reverse-proxy scrubbing gate; forwards only clean traffic, drops floods, split ingress/dropped/forwarded counters |
| Diversion Agent | `scrubgate/agent.py` | UDP 9994 (control in) | Host-cooperative diversion; on attack signal scopes the protected port to the gate only (watchdog auto-revert + exit cleanup) |
| Dashboard | `detection/sentinelarc.html` | served on 5000 | SPA: Overview, Traffic, Threat Map, Analytics, Firewall, Nodes, Block History, Reports, Counter-Attack, ScrubGate/Diversion |

Port rationale: 9999/9998/9997/9996 are an internal control plane (C2 + sync +
heartbeat) deliberately separate from the user-facing HTTP ports (5000/5001) so
control traffic never collides with dashboard/API traffic.

---

## 3. Detailed flow

### 3.1 Discovery (how a node finds the host)

1. The C2 Server runs `_beacon_loop()`: every 2 s it UDP-broadcasts
   `CYR_HOST|<server_ip>|9999|5001` to `255.255.255.255:9998`.
   `<server_ip>` is **re-resolved every cycle** via `_get_wired_lan_ip()`
   (falls back to the default-route IP), so switching networks or a DHCP lease
   change is advertised to nodes instead of beaconing a stale IP.
2. A node's C2 Client binds UDP `0.0.0.0:9998`, waits for a `CYR_HOST|` beacon,
   parses `server_ip / c2_port / reporter_port`, then opens a TCP connection to
   `server_ip:9999`.
3. On accept, the C2 Server records the peer in `client_map` (keyed by the TCP
   source IP) and **auto-adds it to the Live whitelist**, broadcasting
   `CYR_WHITELIST_ADD|<ip>` so every peer whitelists it too.

### 3.2 Detection (per packet → per second)

- `packet_handler()` runs on each sniffed IP packet:
  - updates the **MDAFS** 5-second flow window (`_FlowTracker`),
  - increments per-second counters (`ICMP/SYN/ACK/RST/UDP/LARGE/FRAG`),
  - records port hits in a 5-second **port-scan window**,
  - increments `http_counters` (HTTP verbs in TCP payload) and `conn_counters`
    (pure SYN to HTTP ports) — the dedicated HTTP_FLOOD / CONN_SURGE detectors,
  - appends a row to the rolling `packets_log` (max 1000).
- `threshold_checker()` wakes every 1 s, snapshots-and-clears the counters under
  a lock, then compares each counter to its per-mode threshold and raises alerts.

### 3.3 Alerting and auto-block

`log_alert()` is the funnel for every detection:

1. **If the source IP is already blocked, it returns immediately** (suppresses
   repeated alerts — added so a single attacker does not spam the feed).
2. Looks up IP intelligence (`ip_intel.lookup`), appends to the in-memory
   `alerts` list (max 500), and registers a `pending_confirmation`.
3. Posts the incident to IncidentReporter via `reporter.post()` (with a
   fallback log on failure).
4. If `auto_block` is on and the IP is not whitelisted, calls
   `firewall.block()` (creates a `netsh advfirewall` rule, default 24 h TTL,
   auto-expiring) and broadcasts `CYR_BLOCK_SYNC|<ip>` so peer detectors block
   it too.

### 3.4 Counter-attack (operator-authorized) — NEUTRALIZED in the public build

> The orchestration below is preserved so the design is visible, but the actual
> attack-traffic generation has been removed (see `c2/client.py`). Nodes generate
> no traffic in this build.

1. A detection creates a `pending_confirmation`; the dashboard shows an
   authorization modal.
2. Operator confirms → `POST /confirm-attack` → `send_attack(ip)` →
   C2 Server `broadcast("START|<ip>|0|ICMP")`.
3. In the original system each node's client launched a multi-vector flood
   (SYN + UDP + ICMP, spoofed source IPs) against the target. **In this public
   build that packet generation is removed: the node logs the request but
   generates no traffic.**
4. The server records the target in `_ca_targets`; the **Counter-Attack tab**
   polls `/counterattack/status`, `/counterattack/history`, and can trigger
   `/counterattack/start/<ip>` (manual re-attack) or `/counterattack/stop/<ip>`.
   - **Stop is a global C2 command** (`broadcast("STOP")`): the protocol has no
     per-IP stop, so stopping one target halts all active floods. The UI states
     this explicitly.
5. `POST /unblock` (and stop) move the target from `_ca_targets` to
   `_ca_history` with a `stop_time`.

### 3.5 Node heartbeat

Each client sends `NODE_HEARTBEAT|<my_ip>|<pps>|<under_attack>|<targets>` to the
host on UDP 9996 every 5 s. The Detection Server's `_node_status_listener`
stores this in `node_status`, surfaced via `GET /node-status` and the dashboard.

### 3.6 Honeypot + tarpit

`POST /honeypot/activate`:
1. `_find_honeypot_ip()` reads the ARP table, then pings candidate `/24`
   addresses from `.254` downward to find an unused IP.
2. `_add_honeypot_alias()` adds that IP to the interface (`netsh ... ipv4 add
   address`, with a fallback form) — **requires administrator**.
3. A `_tarpit_server` listens on ports 80/8080/22/25/443/3389 and holds each
   incoming connection open for 60 s. Cumulative/active connection counts are
   exposed via `GET /honeypot/status` and shown on the dashboard.

Lifecycle safety (so a stale static IP never breaks connectivity on another
network):
- The interface's DHCP state is recorded **before** the alias is added.
- `_cleanup_honeypot()` removes the alias and, if the interface was on DHCP,
  restores DHCP. It is registered with `atexit` and `SIGINT/SIGTERM`, so it runs
  on normal exit, Ctrl+C, or a launcher kill — not only on explicit deactivate.
- `_honeypot_rotation_loop()` rotates the honeypot to a fresh free IP on each
  local date change, so an attacker cannot pin it.

### 3.7 ScrubGate (always-on scrubbing gate)

`scrubgate/gate.py` is an L4/L7 asyncio reverse proxy placed in front of a
protected backend (default: IncidentReporter on 5001). Every connection enters
the gate first; clean traffic is forwarded, malicious flows are dropped at the
gate so the backend never sees them. One gate defends several DoS classes at the
connection layer, protocol-agnostically:

- **connection / SYN floods** — per-source new-connection rate limit,
- **connection exhaustion / slowloris** — per-source concurrent cap + idle
  timeout,
- **volumetric floods** — per-source byte-rate limit,
- **backend overload** — global concurrent-connection cap.

It reuses the detection-side `firewall` (block list + whitelist): blocked IPs are
rejected immediately, whitelisted IPs bypass limits, and repeat offenders can be
pushed to `firewall.block`. Counters are split into **ingress / dropped /
forwarded** and POSTed every 2 s to `POST /scrubgate/report`; the dashboard reads
`GET /scrubgate/stats`. This is exactly the "detection stays complete, backend
stays protected" picture: ingress shows the full incoming volume, forwarded shows
the clean subset the backend actually received.

Honest limitation: the gate runs after packets have hit this host's NIC, so it
protects the backend's CPU / sockets / state tables, not this host's raw inbound
link bandwidth. Link saturation can only be solved upstream (switch / router /
ISP). Tuning lives in `scrubgate/config.json`.

### 3.8 Diversion agent (host-cooperative, non-spoofing)

`scrubgate/agent.py` runs on a protected host. Instead of ARP/route hijacking
(which impersonates a victim and is fragile + unlawful), the host *voluntarily*
narrows who may reach its service: on a divert signal it installs a single
inbound firewall **block** rule on the protected TCP port whose `RemoteIP`
covers every address **except** the ScrubGate IP. Because Windows evaluates block
rules ahead of allow rules, excluding the gate is what keeps the scrubber's
relayed traffic flowing while direct attackers are dropped at the host.

- Control plane: the Detection Server broadcasts `CYR_DIVERT` / `CYR_UNDIVERT` on
  UDP 9994 (`_diversion_signal_loop`) based on whether a confirmed counter-attack
  target is active. `CYR_DIVERT` doubles as a watchdog keepalive.
- Safety: only the one service port is ever scoped; a watchdog auto-reverts if
  the controller goes silent, and `atexit`/signal handlers always delete the rule
  on exit — general connectivity is never at risk.
- Status is POSTed to `POST /diversion/report` and shown on the dashboard.

---

## 4. Whitelist model (two layers)

| Layer | Storage | Source | Lifetime | Managed by |
| --- | --- | --- | --- | --- |
| **Static** | `detection/static_whitelist.json` | Manual (operator) | Persists across restarts | `POST /whitelist/add` / `/whitelist/remove`, dashboard "Static Whitelist" |
| **Live** | in-memory set | C2 nodes (auto) | Cleared on every server start | C2 connect/disconnect + BLOCK_SYNC |

`is_whitelisted(ip)` returns true if the IP matches the Static list (plain IP or
CIDR) **or** is present in the Live set. `GET /whitelist` returns a combined list
of `{ip, source}` objects. Rationale: connected nodes must never be blocked
(Live, automatic), while operator exceptions must survive restarts (Static).

---

## 5. Detection thresholds and scoring

Thresholds are loaded per mode by `_load_thresholds()`. Most values come from
`detection/config.json` (`thresholds_lab` / `thresholds_internet`); HTTP_FLOOD
and CONN_SURGE are set in code per mode, and the LARGE_PACKET size uses the
config value (no override).

| Module | What it counts | LAB | INTERNET | Source |
| --- | --- | --- | --- | --- |
| ICMP_FLOOD | ICMP pkt/sec | 100 | 500 | config |
| SYN_FLOOD | TCP SYN pkt/sec | 100 | 1000 | config |
| UDP_FLOOD | UDP pkt/sec | 50 | 500 | config |
| ACK_FLOOD | TCP ACK pkt/sec | 200 | 5000 | config |
| RST_FLOOD | TCP RST pkt/sec | 100 | 500 | config |
| HTTP_FLOOD | HTTP requests/interval | 30 | 150 | code override |
| PORT_SCAN | distinct ports / 5 s | 15 | 15 | config |
| LARGE_PACKET | oversized byte limit | 1400 | 1400 | config |
| CONN_SURGE | SYN to HTTP ports/interval | 30 | 100 | code override |
| IP_FRAG | fragmented pkt/sec | 10 | 10 | config |

**MDAFS (Multi-Dimensional Adaptive Flow Scoring):** a 5-second per-source
window produces a composite score from packet rate, byte rate, SYN ratio, port
diversity, and large-packet ratio, minus reducers for legitimate-looking
traffic. LARGE_PACKET handling:

- **LAB mode:** alerts as soon as the oversized-packet count threshold is hit
  (no MDAFS gate — fast feedback in a closed lab).
- **INTERNET mode:** only alerts if the MDAFS score also meets the per-mode
  threshold (LAB gate value 4, INTERNET 6) — reduces false positives on public
  links.

LARGE_PACKET / CONN_SURGE / HTTP_FLOOD ports of interest:
`{80, 443, 8080, 8443, 8000, 3000}`.

---

## 6. Network interface selection

Both the Detection Server (`_get_lan_interfaces`) and C2 Server
(`_get_wired_lan_ip`) pick interfaces by:
1. having a private IPv4 (192.168/16, 10/8, 172.16/12), and
2. NOT matching Wi-Fi keywords (`wi-fi`, `wireless`, `wlan`, `802.11`, ...).

Wired interfaces are preferred; if none, all private interfaces are used; final
fallback is all non-loopback interfaces.

> **Known limitation (see Troubleshooting):** virtual adapters (VMware `vmnet`,
> VirtualBox, Hyper-V `vEthernet`, WSL) are private and non-Wi-Fi, so they are
> NOT excluded and can be selected by mistake.

---

## 7. IP intelligence

`ip_intel.lookup()` (private IPs are skipped, results cached in
`ip_cache.json`):
1. Local MaxMind DBs (`GeoLite2-City.mmdb`, `GeoLite2-ASN.mmdb`) if present.
2. Else a remote lookup against the discovered host's `/ip-intel/<ip>`.
3. Else `ip-api.com`.
Tor exit-node membership is flagged from a cached bulk exit list (1 h TTL).

---

## 8. JSON API (Detection Server, port 5000)

- Dashboard: `GET /sentinelarc.html`
- Status: `GET /status`, `GET /stats`, `GET /pending-count`
- Traffic/alerts: `GET /packets`, `GET /alerts`, `POST /clear-alerts`
- Blocks: `GET /blocks`, `GET /block-history`, `POST /block`, `POST /unblock`,
  `POST /unblock-all`, `POST /clear-blocks`
- Whitelist: `GET /whitelist` (returns `[{ip, source}]`),
  `POST /whitelist/add`, `POST /whitelist/remove` (both manage **Static**)
- Intel: `GET /ip-intel/<ip>`, `GET /geoevents`
- Mode: `GET /mode`, `POST /mode`, `POST /toggle-mode`
- Auto-block: `POST /toggle-auto-block`, `GET /auto-block-status`
- Nodes: `GET /nodes`, `GET /node-status`
- Counter-attack (confirm flow): `POST /confirm-attack`, `POST /counter-attack`,
  `POST /deny-counter-attack`
- Counter-attack (tab): `GET /counterattack/status`, `GET /counterattack/history`,
  `POST /counterattack/start/<ip>`, `POST /counterattack/stop/<ip>`
- Honeypot: `POST /honeypot/activate`, `GET /honeypot/status`,
  `POST /honeypot/deactivate`
- ScrubGate: `POST /scrubgate/report` (gate -> server), `GET /scrubgate/stats`
- Diversion: `POST /diversion/report` (agent -> server), `GET /diversion/status`
- Lifecycle: `POST /shutdown`

---

## 9. Prerequisites

- Windows with **administrator** privileges (packet capture + `netsh` firewall +
  honeypot IP aliasing all require it).
- **Npcap** installed (scapy packet capture driver). Not bundled in this repo;
  download from https://npcap.com.
- Python 3 with: `flask`, `flask-cors`, `scapy`, `PyQt5`
  (`pip install flask flask-cors scapy PyQt5`). Optional: `geoip2` plus the
  MaxMind GeoLite2 databases (not bundled; download from https://www.maxmind.com
  and place `GeoLite2-City.mmdb` / `GeoLite2-ASN.mmdb` in `detection/`).
- **.NET SDK** (`dotnet`) for IncidentReporter.

---

## 10. Quick start

Run as administrator. Simplest path:

```
START_ALL.bat
```

This self-elevates and launches `host_launcher.py` (PyQt5 control panel), which
starts IncidentReporter (:5001), Detection Server (:5000), C2 Server (:9999),
and C2 Client, then opens `http://localhost:5000/sentinelarc.html`.

Run the detection server directly (host only):

```
python detection/detection_server.py
```

Run a node:

```
python launcher_node.py
```

---

## 11. Troubleshooting

### A connected node shows up as `192.168.226.1` (or another `.1` gateway/host IP)

`192.168.226.1` is almost always the **host side of a virtual adapter**
(VMware `vmnet8` NAT, VirtualBox host-only, or Hyper-V `vEthernet`), i.e. a
gateway/host `.1` address, not a real LAN node.

Why it happens: interface selection (§6) only excludes Wi-Fi, not virtual
adapters. A virtual adapter has a private, non-Wi-Fi IP, so:
- `_get_wired_lan_ip()` may pick it, making the beacon advertise
  `192.168.226.1`; a local node then connects via that interface and the C2
  server records the peer as `192.168.226.1`.
- `_heartbeat_loop()`'s `gethostbyname(gethostname())` may also resolve to it.

Mitigations:
- Disable unused VMware/VirtualBox/Hyper-V/WSL virtual adapters while running, or
- Extend the interface filter to also skip virtual/loopback adapter names
  (`vmware`, `vmnet`, `virtualbox`, `vethernet`, `hyper-v`, `loopback`, `wsl`)
  and prefer the interface matching the default route.

### Honeypot activation fails

The IP-aliasing step (`netsh interface ipv4 add address`) needs administrator.
Check the launcher console for `[IFACE]` / `[!] netsh failed ...` lines to tell
whether IP discovery or the alias step failed.

### Silent failures / hard to debug

Many code paths use `except Exception: pass`, which hides errors; prefer
logging over swallowing when hardening.

---

## 12. Repository layout and legacy files

Active system:
- `detection/detection_server.py`, `detection/firewall.py`,
  `detection/reporter.py`, `detection/ip_intel.py`, `detection/sentinelarc.html`
- `c2/server.py`, `c2/client.py`
- `scrubgate/gate.py`, `scrubgate/agent.py`, `scrubgate/config.json`
- `host_launcher.py`, `launcher_node.py`, `IncidentReporter/`

Legacy / standalone (NOT imported by the active launchers, kept for reference):
- `detection/netwatch_server.py`, `detection/netwatch.html`,
  `detection/detector.py` — the earlier single-file sniffer + dashboard.

---

## Credits & Acknowledgments

Mercy University STEM Ready SRI 2026 — Authorized research use only.

- **Independently developed by Chang Hyun Kim:** the detection/defense system
  (detection server, MDAFS scoring, firewall integration, ScrubGate, diversion
  agent), the IncidentReporter app, and the operator dashboard (reimplemented).
- **Collaborative research (SRI 2026 team):** the DDoS counter-attack concept
  and the overall theoretical framework. [add teamname]
- **Attack-method taxonomy:** referenced from the team's research; reproduced
  only as a safe, no-traffic visualization in `simulator/`.
- **Third-party components:** Leaflet and CartoDB / OpenStreetMap (threat map),
  MaxMind GeoLite2 (IP geolocation data), Bootstrap and jQuery (UI). Each is
  used under its own license.