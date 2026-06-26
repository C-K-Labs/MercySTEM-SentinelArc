# SentinelArc User Manual

Audience: end users who install and operate SentinelArc themselves.
Scope: from prerequisites through installation, running, dashboard usage, every feature, and troubleshooting.
The identical Korean version is in `USER_MANUAL_KO.md`.
If you want the internal design rationale (why it is built this way), see the engineering manual `ENGINEERING_MANUAL.md` (same `manual_en/` folder).

> This system is a prototype built for the Mercy University STEM Ready SRI 2026 research program as a controlled environment for studying DDoS attacks and automated defenses. Authorized research use only.

---

> **Public build notice.** This public version is defensive-only. The offensive
> counter-attack feature described here has been NEUTRALIZED in this build: the
> attack-traffic code is removed and nodes generate no traffic.

## 1. What SentinelArc is

SentinelArc is a Windows, LAN-oriented DDoS detection / defense / reporting platform. From a single browser dashboard it does four things:

1. Captures live packets and scores threats. (sees)
2. Classifies offending sources using per-second thresholds plus multi-dimensional flow scoring. (decides)
3. Blocks attacker IPs at the Windows firewall and applies scrubbing / honeypot / diversion. (acts)
4. Records confirmed incidents to the dashboard and a separate web reporting app. (reports)

The single most important limitation: everything here runs after packets have already reached this PC's network card (NIC). So it protects the application / CPU / connection resources, but it cannot reduce inbound link bandwidth itself (only upstream — switch / router / ISP — can).

---

## 2. Components and ports

| Component | Port | Role |
| --- | --- | --- |
| Detection Server | TCP 5000 | Packet capture, threat scoring, firewall blocking, serves the dashboard (`sentinelarc.html`) |
| C2 Server | TCP 9999, UDP 9998 | Node auto-discovery, auto-whitelist, counter-attack/stop broadcast |
| C2 Client (node) | UDP 9998/9996 | Host discovery, obeys commands, heartbeat |
| IncidentReporter | TCP 5001 | Permanent incident records (ASP.NET), `/DdosAttacks` reporting UI |
| ScrubGate | TCP 8080 | Always-on reverse proxy; forwards only clean traffic to the backend |
| Diversion Agent | UDP 9994 | During attacks, scopes the protected port to the gate only |

There are two deployment roles:
- Host: the central console + C2 server that starts all services via `host_launcher.py`.
- Node: local detection + a C2 client that auto-finds the host via `launcher_node.py`.

---

## 3. Prerequisites

Before installing, make sure you have:

1. A Windows PC with Administrator privileges.
   - Packet capture, `netsh` firewall control, and honeypot IP aliasing all require administrator.
2. Npcap (packet capture driver).
   - Required for scapy to capture packets. (Installable from `build/npcap-installer.exe` in the repo.)
3. Python 3.
   - Required packages: `flask`, `flask-cors`, `scapy`, `PyQt5` (the node launcher uses the standard-library Tkinter).
   - Optional: `geoip2` for local GeoIP lookups. This also needs the MaxMind
     GeoLite2 databases in the `detection/` folder; see section 4-5 for how to
     obtain them. Without them, GeoIP simply falls back to no location data.
4. .NET SDK (`dotnet`).
   - Required to build/run IncidentReporter (ASP.NET).

---

## 4. Installation

Run the commands below in PowerShell or Command Prompt. Each command's purpose is noted.

### 4-1. Install Npcap
Run the installer included in the repo and accept the defaults in the wizard.
```
build\npcap-installer.exe
```
This is the driver that lets scapy capture network packets.

### 4-2. Install Python packages
```
pip install flask flask-cors scapy PyQt5
```
This installs the detection server (Flask), CORS support, packet capture (scapy), and the host launcher GUI (PyQt5).

Verify:
```
python -c "import flask, flask_cors, scapy, PyQt5; print('OK')"
```
If it prints `OK`, you are set.

### 4-3. Check the .NET SDK
```
dotnet --version
```
A version number means it is installed. If not, install the .NET SDK from Microsoft. IncidentReporter targets .NET 9.

### 4-4. (Optional) Pre-build IncidentReporter
The launcher runs it automatically, but pre-building makes the first start faster.
```
cd IncidentReporter
dotnet build
```

### 4-5. (Optional) GeoLite2 GeoIP databases
The threat map and ASN lookups use MaxMind's GeoLite2 databases. They are free
but licensed and may not be redistributed, so they are not bundled in public
copies of this project. To enable GeoIP:
1. Create a free account at maxmind.com and sign in.
2. Download `GeoLite2-City` and `GeoLite2-ASN` in the `.mmdb` (binary) format.
3. Place `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` in the `detection/` folder.
Without these files the system still runs; GeoIP lookups simply return no
location and the threat map shows fewer details.

---

## 5. Running

### 5-1. Simplest path — run the whole host
From the repo root, run:
```
START_ALL.bat
```
This batch file self-elevates if it is not already administrator, then launches `host_launcher.py` (the SentinelArc control panel).

In the control panel window (titled "SentinelArc"):
- LAUNCH ALL: starts the five services (IncidentReporter, Detection Server, C2 Server, C2 Client, ScrubGate) in order, and after about 11 seconds auto-opens the dashboard (`http://localhost:5000/sentinelarc.html`).
- STOP ALL: stops all services and frees their ports (5000/5001/9999/8080).
- The Start/Stop button next to each service: turns that one service on/off.
- Open Dashboard: reopens the dashboard.
- C2 Monitor: opens the C2 server/client status monitor window.
- Incident Reporter: opens the reporting UI (`http://localhost:5001/DdosAttacks`).

### 5-2. Run only the detection server (host, standalone)
To quickly check the dashboard/detection only:
```
python detection/detection_server.py
```
Then open `http://localhost:5000/sentinelarc.html` in a browser.

### 5-3. Run a node (connect another PC on the same LAN)
On another PC on the same network as the host:
```
python launcher_node.py
```
The node listens for the host's UDP beacon and connects automatically. Once connected it appears in the host dashboard's Nodes tab and Live whitelist.

---

## 6. Dashboard Tour

The dashboard header shows service status lights (Detection :5000 / C2 :9999 / Reporter :5001 / Nodes), the mode indicator (LAB/INTERNET), and a clock. The tabs below switch views.

| Tab | What it shows | What you mainly do |
| --- | --- | --- |
| Overview | Threat level, captured packet count, defense integrity, active blocks, live feed, connected nodes | See the whole situation at a glance |
| Traffic | Live table of time / source IP / protocol / size / threat type / status | Filter by IP/protocol to inspect anomalies |
| Threat Map | Geographic map of threat sources | See where attacks come from |
| Analytics | Packets per second (60s), attack-type breakdown, top 5 attackers | Analyze trends |
| Firewall | Active blocks, manual block input, static/live whitelists | Block/unblock manually, manage whitelists |
| Nodes | Connected node table, node attack status, honeypot control, ScrubGate/diversion stats, topology | Manage nodes, enable honeypot, view scrubbing |
| Block History | Block / sync / counter-attack / unblock history | Trace past actions |
| Reports | Embedded IncidentReporter UI | Review permanent records |
| Counter-Attack | Active targets, connected nodes, counter-attack history | Manage counter-attacks |

Threat level indicator: 0 alerts shows CLEAR (green), 1-2 shows MEDIUM (amber), 3 or more shows HIGH (red).

---

## 7. Feature Guide

### 7-1. Detection mode (LAB / INTERNET)
Click the mode indicator in the header (`Mode: LAB`) to toggle LAB ↔ INTERNET.
- LAB: thresholds are sensitive. For fast feedback on a quiet lab/test network.
- INTERNET: thresholds are relaxed. To reduce false positives on a noisy real network.

### 7-2. Auto-block
An IP classified as an attacker is automatically blocked at the Windows firewall (inbound, that IP only, auto-expiring after 24h by default). The block is synced to other nodes too (BLOCK_SYNC).

Note: even after an IP is blocked, the dashboard's "packets captured" may keep rising. This is normal. The capture point sits upstream of the firewall, so even when the firewall drops a packet (the app never receives it), the capture tap one layer earlier has already seen it.

### 7-3. Manual block / unblock (Firewall tab)
- Manual block: enter an IP in the "Manual Block" field and press Block.
- Unblock one: the unblock button on that IP's row in the active blocks table.
- Unblock all: "Unblock All".

### 7-4. Whitelist (Firewall tab)
There are two kinds:
- Static whitelist: added manually by you. Persists permanently (survives restarts). Accepts a single IP or a CIDR range (e.g. `192.168.1.0/24`). Manage with Add/Remove.
- Live whitelist: added automatically when a C2 node connects. Cleared on restart. Ensures connected nodes are never blocked by mistake.
An IP on either whitelist is never blocked.

### 7-5. Counter-attack (requires operator authorization)
1. When an attack is detected, an "Counter-attack confirmation required" banner appears atop Overview, and the Counter-Attack tab/modal requests authorization.
2. The modal shows the target IP, attack type, location, and firewall status, and auto-denies after a 30-second countdown.
3. Pressing "Execute Counter-Attack" makes the C2 server send the command to all nodes, and each node performs a multi-vector flood against the target.
4. Stop: the Stop button in the Counter-Attack tab is a global command. Stopping one target stops all active counter-attacks (the protocol has no per-IP stop).

Caution: the counter-attack is an aggressive feature and includes source-spoofed floods. Use it only in a controlled research environment with clear authorization.

### 7-6. Honeypot + tarpit (Nodes tab)
- Pressing "Activate Dynamic Honeypot" finds an unused IP on the LAN, adds it as a secondary address, and holds incoming connections on common ports (80/8080/22/25/443/3389) for about 60 seconds (tarpit).
- Cumulative/currently-held connection counts are shown. It auto-rotates to a fresh IP daily and self-cleans on exit (restoring DHCP if needed).
- It only works on a separate wired LAN adapter. On a Wi-Fi-only PC it refuses, to protect your active connection (this is normal).

### 7-7. ScrubGate (always-on, no manual action needed)
A reverse proxy on port 8080 sits in front of the protected backend (default 5001) at all times. Every connection passes the gate first; only clean traffic is forwarded to the backend, while malicious flows are dropped at the gate. The Nodes tab shows Ingress / Dropped / Forwarded counters. "Ingress" is the full incoming volume (detection stays complete); "Forwarded" is the clean subset the backend actually received (the backend stays protected).

### 7-8. Node management (Nodes tab)
Connected nodes show their status, packets per second, and whether they are under attack. Nodes are auto-whitelisted on connect and also apply blocks sent by the host.

### 7-9. Reports (Reports tab)
Detected incidents are stored permanently in IncidentReporter (:5001). View the embedded reporting UI in the Reports tab, or open it in a new window via the launcher's "Incident Reporter" button.

---

## 8. Typical Workflow

1. Run `START_ALL.bat` as administrator → LAUNCH ALL → dashboard opens automatically.
2. Pick the mode (LAB/INTERNET) for your environment.
3. (Optional) Run `launcher_node.py` on another PC on the same LAN → confirm the node appears in the Nodes tab.
4. When an attack starts, watch the threat level/live feed in Overview and the Traffic table in real time.
5. Confirm auto-block stops the attacker IP in Firewall / Block History.
6. If needed, authorize a response in the Counter-Attack modal.
7. When finished, use STOP ALL to shut down all services and free the ports.

---

## 9. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| No packets captured | Npcap not installed, or a capture-interface issue. Verify Npcap. The detection server auto-includes the active interface. |
| Blocking does not work | Not running as administrator. `START_ALL.bat` self-elevates, but if you launch directly, run from an administrator console. |
| Honeypot activation says "no wired LAN" | Normal on a Wi-Fi-only PC. The honeypot only works on a separate wired adapter to protect your active connection. Demo on wired hardware. |
| ScrubGate is "stopped/offline" | Port 8080 held by a previous instance. Use STOP ALL to free 8080, then start again. |
| A node shows as `192.168.x.1` (gateway) | A VMware/VirtualBox/Hyper-V/WSL virtual adapter was selected. Disable unused virtual adapters and restart. |
| A dashboard status light is red | That service is off. Use the per-service Start, or LAUNCH ALL. |

---

## 10. Safety and Legal Notes

> ALERT — Known dependency vulnerability (internal use only). A transitive
> dependency (the bundled SQLite native library, pulled in via EF Core Sqlite
> 9.0.0) has a known High-severity advisory: GHSA-2m69-gcr7-jv3q (SQLite memory
> corruption, CVSS 7.2). In this system the database is local, single-writer, and
> reached only by IncidentReporter through fixed EF Core models, so it is not
> exposed to external input and the practical risk here is negligible. Even so,
> this build is for internal, controlled-research use only: do not expose it to
> untrusted networks or use it in production until the dependency is patched (pin
> `SQLitePCLRaw.bundle_e_sqlite3` to 3.50.3 or later, then rebuild).

- This system is a research prototype, not a commercial defense product.
- The counter-attack module includes source-spoofed floods; use it only on a controlled research network with clear authorization. For public distribution, replacing it with a simulation/explanation is recommended.
- Never commit or share secret files such as `.env`.
- Use only on networks you own or have explicit written authorization to test.

---

For a presentation/demo simulator (runs button-only with no real traffic), see `SIMULATOR_GUIDE.md` in this `manual_en/` folder and the `simulator/` folder.

Mercy University STEM Ready SRI 2026 — Authorized research use only.
