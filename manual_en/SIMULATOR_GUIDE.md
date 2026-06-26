# SentinelArc Presentation Simulator Guide

Audience: presenters who will demo SentinelArc's attack-detection-defense-response flow.
Korean version: `SIMULATOR_GUIDE_KO.md` in the `simulator/` folder (identical content).

This simulator runs with the same dashboard and the same operating sequence as the real SentinelArc system, but generates no real network traffic at all. Everything is simulated client-side and runs button-only. No Npcap, no administrator rights, no second PC, and no internet required.

---

## 1. What it is

Inside one window (a virtual desktop) it shows three windows plus a Task Manager popup.

- Attacker window (red): a DoS operator console that faithfully mirrors the 6 attack vectors of the team's real `DOSV3.txt` (HTTP, TCP, SMB, ICMP, UDP, HOLD).
- Client window (the protected node): a faithful reproduction of the real SentinelArc dashboard. It detects, auto-blocks, scrubs, and tarpits the attack.
- Server window (host / C2 console): records incidents and authorizes the counter-attack.
- Task Manager popup: a CPU / memory / Ethernet (send/receive) monitor for the attacker PC. It shows the attacker being crippled during the counter-attack.

All three windows can be moved (drag the title bar), resized (bottom-right corner), and minimized (window controls or the taskbar buttons).

---

## 2. How to run

Note: the prebuilt `.exe` is a build output and is not included in the shared
copy of this project. Build it once with `simulator\build.bat` (see "To rebuild
the exe" below), or run the simulator directly with Python or in a browser.

Simplest (after building): double-click the single executable in the `dist` folder.
```
simulator\dist\SentinelArc_Simulator.exe
```
- No installation needed. It opens as a native window using the Windows WebView2 runtime (built into Windows 11).
- On first run an intro screen appears. Press "Enter Simulator" to reveal the desktop.

Alternative (for development/editing): run with Python.
```
py -m pip install pywebview
py simulator\app.py
```

Alternative (browser): double-clicking `simulator\simulator.html` also works (a modern browser is required). For presentations, the exe is recommended.

### To rebuild the exe
Double-click `simulator\build.bat` or run it in a terminal. (Prerequisite: `py -m pip install pywebview pyinstaller`.)
Output: `simulator\dist\SentinelArc_Simulator.exe`

---

## 3. Layout at a glance

- Top system bar: logo on the left; the current scenario state (IDLE / UNDER ATTACK / COUNTER-ATTACK / STOPPED) and a clock on the right.
- Bottom taskbar (launcher):
  - Attacker / Client / Server / Task Manager: show/hide each window.
  - Tile Windows: arrange the three windows neatly left-center-right.
  - Auto Demo: play the whole scenario automatically (see section 6).
  - Reset: return all state to its initial values.

---

## 4. Demo sequence (manual, recommended)

Pressing the buttons in this order reproduces exactly how the real system operates.

### Step 0 — Setup
1. Launch the exe → "Enter Simulator".
2. Press "Tile Windows" in the taskbar to arrange the three windows.
3. Introduce them: left is Attacker (red), center is Client (blue), right is Server (green).
4. Confirm the top state reads IDLE.

### Step 1 — Launch the attack (Attacker window)
1. In the Attacker window, show the target IP (`192.168.12.198`, the client), threads (200), and that all 6 vectors are on.
   - You can click a vector to turn it off and change the attack composition.
2. Click "LAUNCH DoS ATTACK".
3. What happens immediately:
   - The attacker console streams logs in the exact format of `DOSV3.txt` (`[+] Running Ns | Methods: HTTP TCP SMB ICMP UDP HOLD | ... is under fire`).
   - The attacker's Outbound (Mbps) and Packets/s meters spike.
   - The top state changes to UNDER ATTACK.

### Step 2 — Detection and automatic defense (Client + Server windows)
Talking point: "The operator presses nothing here. Defense is automatic."
1. Client window, Overview:
   - Threat level rises CLEAR → CRITICAL, Packets Captured surges, and the Live Feed fills with SYN_FLOOD/UDP_FLOOD/ICMP_FLOOD/HTTP_FLOOD/PORT_SCAN alerts.
2. Client window, Nodes / ScrubGate tab:
   - ScrubGate, with no manual action, shows Ingress vs Dropped, keeping Forwarded low → the backend is protected.
   - The honeypot auto-activates (Active) and tarpit connections accumulate.
3. Shortly after, auto-block:
   - The attacker IP is added to the block list in the Client/Server Firewall tab, and Active Blocks becomes 1.
   - Block History shows BLOCK / BLOCK_SYNC events.
   - Key explanation: "Even after the block, Packets Captured keeps rising, because the capture point sits upstream of the firewall. The Task Manager's Ethernet usage does not drop either. Link bandwidth can only be solved upstream, not on this host." (This demonstrates the real system's core limitation.)
4. Server window:
   - A red "Counter-attack confirmation required" banner appears atop Overview.
   - The Reports tab records the incident as an IncidentReporter entry.

### Step 3 — Authorize the counter-attack (Server window)
1. Click "Review" in the server's red banner (or open the Counter-Attack tab).
2. The authorization modal appears: target IP, attack type, location (LAN research network), firewall status, and a 30-second auto-deny countdown.
3. Explain: "Stop is a global command. Stopping one target halts all counter-attacks at once."
4. Click "Execute Counter-Attack".

### Step 4 — Counter-attack and the attacker's collapse (Attacker window + Task Manager)
1. Immediately on execution:
   - Server: C2 broadcasts START to the node. The top state reads COUNTER-ATTACK.
   - Client: the node performs a multi-vector flood (SYN+UDP+ICMP, spoofed source) against the attacker. The Counter-Attack tab shows the active target.
   - The Task Manager window pops up automatically.
2. Attacker window:
   - A red "INCOMING TRAFFIC ..." banner. The console shows socket-exhaustion / unresponsive-system messages.
   - The Inbound (Mbps) meter spikes.
3. Task Manager window (attacker PC):
   - CPU 100%, memory surging, the Ethernet ↓ Recv graph saturating red.
   - The status changes to "NETWORK SATURATED — host not responding".
   - The process list shows `dos_v3.ps1` sending, System/svchost receiving floods (TIME_WAIT flood), explorer (hung).
   - Key line: "You can check the attacker's Ethernet usage right here."

### Step 5 — Stop and wrap up
1. Click "Stop All" in the Counter-Attack tab of the server or client → the counter-attack ends and is logged in History.
2. Click "STOP" in the attacker window → the attack ends, meters fall, state reads STOPPED.
3. (Optional) Use the taskbar "Reset" to return to the initial state for a re-run.

---

## 5. Sample narration (summary)

1. "The attacker launches a DoS with 6 vectors." (LAUNCH)
2. "With no operator action, SentinelArc detects it, and scrubbing, honeypot, and auto-block all engage at once." (Client)
3. "Even after the block, capture and link usage persist. This is not a bug, it is by design. The link can only be defended upstream."
4. "Confirmed incidents are recorded on the server, and the operator is asked to authorize a counter-attack." (Server)
5. "Once authorized, the node pushes back on the attacker, and you can watch the attacker PC collapse in Task Manager." (Task Manager)
6. "Stop is a global command. And all of this runs on the same dashboard and the same sequence as the real system."

---

## 6. Fully automatic demo (Auto Demo)

When your hands are busy mid-presentation: the "Auto Demo" button in the taskbar.
- It automatically tiles the windows → launches the attack → detection/block → opens the authorization modal → executes the counter-attack → shows the Task Manager → stops, over about 14 seconds.
- You can interrupt at any time with "Reset" and start over.
- A good approach: play Auto Demo once to show the flow, then walk each step in detail manually (section 4).

---

## 7. FAQ / Troubleshooting

| Situation | Explanation / fix |
| --- | --- |
| Does it send real traffic? | No. It is all simulated. No packet is sent over the network. |
| The exe will not open | Windows 11 ships WebView2 by default. On older systems, install the Microsoft "Edge WebView2 Runtime". Or open `simulator.html` directly in a browser. |
| Windows overlap | Use "Tile Windows" to arrange. Drag a title bar to move, and drag the bottom-right corner to resize. |
| I want to re-run the demo | "Reset" → start over. |
| I want to change attack vectors | Click the vector chips (HTTP/TCP/SMB/ICMP/UDP/HOLD) in the Attacker window to toggle them. |
| The Task Manager is not visible | It pops up automatically when the counter-attack runs. Manually, use the "Task Manager" taskbar button. |

---

## 8. Reference: simulator file layout

```
simulator/
├─ SentinelArc_Simulator.spec   PyInstaller build config
├─ app.py                       pywebview native-window launcher
├─ build.bat                    exe rebuild script
├─ simulator.html               the simulator itself (self-contained, no external deps)
├─ SIMULATOR_GUIDE_KO.md        Korean guide
├─ SIMULATOR_GUIDE.md (in manual_en/)     this document
└─ dist/
   └─ SentinelArc_Simulator.exe the single distributable executable
```

Mercy University STEM Ready SRI 2026 — for authorized research/education demos.
