"""
CyberReporting Detection Server
Mercy University STEM Ready SRI 2026
"""

import sys
import os
import json
import socket
import threading
import time
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

import firewall
import ip_intel
import netutil

try:
    from reporter import post as reporter_post
except ImportError:
    reporter_post = None

try:
    from c2 import server as c2_server
except ImportError:
    c2_server = None

# ── MDAFS: Multi-Dimensional Adaptive Flow Scoring ────────────────────────────

import time as _time


class _FlowTracker:
    """Multi-dimensional threat scoring over a 5-second sliding window."""
    WINDOW = 5.0

    def __init__(self):
        self._flows: dict = {}

    def _fresh(self):
        return {
            'pkt_count':       0,
            'byte_count':      0,
            'syn_count':       0,
            'unique_ports':    set(),
            'large_pkt_count': 0,
            'first_seen':      _time.time(),
        }

    def update(self, src_ip: str, pkt_len: int,
               is_syn: bool = False,
               dport: int = 0,
               is_large: bool = False) -> dict:
        now = _time.time()
        if src_ip not in self._flows or \
           now - self._flows[src_ip]['first_seen'] > self.WINDOW:
            self._flows[src_ip] = self._fresh()
        f = self._flows[src_ip]
        f['pkt_count']  += 1
        f['byte_count'] += pkt_len
        if is_syn:   f['syn_count'] += 1
        if dport:    f['unique_ports'].add(dport)
        if is_large: f['large_pkt_count'] += 1
        return f

    def score(self, src_ip: str) -> int:
        f = self._flows.get(src_ip)
        if not f or f['pkt_count'] == 0:
            return 0
        age = max(_time.time() - f['first_seen'], 0.1)
        pps         = f['pkt_count']  / age
        bps         = f['byte_count'] / age
        syn_ratio   = f['syn_count']  / f['pkt_count']
        port_div    = len(f['unique_ports'])
        large_ratio = f['large_pkt_count'] / f['pkt_count']
        s = 0
        # SYN flood signal
        if pps > 100 and syn_ratio > 0.7: s += 3
        elif syn_ratio > 0.8:             s += 2
        # Port scan signal
        if port_div > 15:   s += 3
        elif port_div > 10: s += 1
        # Volume flood
        if pps > 500:   s += 2
        elif pps > 100: s += 1
        # Large packet flood
        if large_ratio > 0.8 and pps > 20: s += 2
        # Context reducers (legitimate traffic signals)
        if 443 in f['unique_ports'] and port_div <= 2: s -= 1
        if bps > 1_000_000 and pps < 50:               s -= 1
        # HTTP port concentration pattern (CONN_SURGE signal)
        _HTTP_PORT_SET = {80, 443, 8080, 8443, 8000, 3000}
        if f['unique_ports'] & _HTTP_PORT_SET and \
           len(f['unique_ports'] - _HTTP_PORT_SET) == 0 and pps > 30:
            s += 2
        return max(s, 0)

    def get_attack_type(self, src_ip: str) -> str:
        f = self._flows.get(src_ip)
        if not f:
            return "UNKNOWN"
        age = max(_time.time() - f['first_seen'], 0.1)
        pps       = f['pkt_count'] / age
        syn_ratio = f['syn_count'] / f['pkt_count']
        port_div  = len(f['unique_ports'])
        large_r   = f['large_pkt_count'] / f['pkt_count']
        if syn_ratio > 0.7: return "SYN_FLOOD"
        if port_div  > 15:  return "PORT_SCAN"
        if large_r   > 0.8: return "LARGE_PACKET"
        if pps       > 500: return "UDP_FLOOD"
        return "VOLUME_ATTACK"


_flow_tracker = _FlowTracker()

# ── Config ────────────────────────────────────────────────────────────────────

_CONFIG_PATH = Path(__file__).parent / "config.json"
LOG_PATH     = Path(__file__).parent / "block_log.json"


def _load_config() -> dict:
    if _CONFIG_PATH.exists():
        with open(_CONFIG_PATH, encoding="utf-8") as f:
            return json.load(f)
    return {}


_config = _load_config()
_config.setdefault('auto_block', True)

CURRENT_MODE: str = _config.get("mode", "lab")


def _load_thresholds(cfg: dict, mode: str) -> dict:
    key = "thresholds_lab" if mode == "lab" else "thresholds_internet"
    src = cfg.get(key, cfg.get("thresholds", {}))
    base = {
        "ICMP_FLOOD":        src.get("ICMP_FLOOD",        100),
        "SYN_FLOOD":         src.get("SYN_FLOOD",         100),
        "UDP_FLOOD":         src.get("UDP_FLOOD",          50),
        "ACK_FLOOD":         src.get("ACK_FLOOD",         200),
        "RST_FLOOD":         src.get("RST_FLOOD",         100),
        "HTTP_FLOOD":        src.get("HTTP_FLOOD",         50),
        "PORT_SCAN":         src.get("PORT_SCAN",          15),
        "LARGE_PACKET":      src.get("LARGE_PACKET",      1400),
        "LARGE_PACKET_COUNT":src.get("LARGE_PACKET_COUNT",   1),
        "CONN_SURGE":        src.get("CONN_SURGE",         50),
        "IP_FRAG":           src.get("IP_FRAG",            10),
    }
    if mode == "internet":
        base["HTTP_FLOOD"] = 150
        base["CONN_SURGE"] = 100
    else:  # lab
        base["HTTP_FLOOD"] = 30
        base["CONN_SURGE"] = 30
    return base


THRESHOLDS: dict = _load_thresholds(_config, CURRENT_MODE)

PORT_SCAN_WINDOW = 5   # seconds for sliding window
FLASK_PORT       = _config.get("flask_port", 5000)

MODULES: dict = {k: True for k in THRESHOLDS}

# ── Shared state ──────────────────────────────────────────────────────────────

lock             = threading.Lock()
counters         = defaultdict(lambda: defaultdict(int))
http_counters: dict = defaultdict(int)
conn_counters: dict = defaultdict(int)
port_scan_window = defaultdict(list)   # ip -> [(timestamp, port), ...]
packets_log: list = []
alerts: list      = []
pending_confirmations: dict = {}       # ip -> alert entry
total_packets: int = 0
running: bool      = True

# Counter-attack state
_ca_targets: dict = {}
# {ip: {"start_time": iso_str, "trigger": str}}

_ca_history: list = []
# [{"ip": str, "trigger": str, "start_time": iso_str,
#   "stop_time": iso_str}]

# MDAFS score thresholds (per LAB/INTERNET mode)
_MDAFS_THRESHOLD = {"lab": 4, "internet": 6}

# Node attack-status reports (ip -> {pps, under_attack, flood_targets, ts})
node_status: dict = {}

# Dynamic honeypot state
honeypot_ip: "str | None"    = None
honeypot_iface: "str | None" = None
# True if the honeypot interface was on DHCP before we added the alias, so
# cleanup can put it back on DHCP and never leave a stale static IP behind.
_honeypot_iface_was_dhcp: bool = False
# Local calendar date (YYYY-MM-DD) when the current honeypot IP was assigned;
# used by the daily rotation scheduler.
_honeypot_date: "str | None" = None

# Tarpit statistics
_tarpit_total: int  = 0   # cumulative connection count
_tarpit_active: int = 0   # connections currently held

# Dashboard state pushed in by the ScrubGate proxy and the diversion agent.
scrubgate_status: dict = {"active": False}
diversion_status: dict = {"diverted": False}

# ── Flask ─────────────────────────────────────────────────────────────────────

app = Flask(__name__)
# Restrict CORS to the dashboard's own loopback origins. The previous wildcard
# CORS(app) let any website read cross-origin responses from this API.
_ALLOWED_ORIGINS = {"http://localhost:5000", "http://127.0.0.1:5000"}
CORS(app, origins=list(_ALLOWED_ORIGINS))


@app.before_request
def _csrf_origin_guard():
    # CSRF defense. A browser always attaches an Origin header to a cross-origin
    # state-changing request, so reject any mutating request whose Origin is
    # present and not one of ours. Requests with no Origin (local server-to-server
    # POSTs such as /scrubgate/report and /diversion/report, or curl) are not
    # browser CSRF and are allowed through.
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("Origin")
        if origin is not None and origin not in _ALLOWED_ORIGINS:
            return jsonify({"error": "cross-origin request rejected"}), 403


@app.route("/sentinelarc.html")
def dashboard():
    html_path = os.path.join(os.path.dirname(__file__), "sentinelarc.html")
    return send_from_directory(os.path.dirname(html_path),
                               os.path.basename(html_path))

# ── Helpers ───────────────────────────────────────────────────────────────────

def send_attack(ip: str):
    if c2_server is None:
        return
    try:
        c2_server.broadcast(f"START|{ip}|0|ICMP")
    except Exception as e:
        print(f"[!] send_attack failed: {e}")


def send_stop():
    # The C2 STOP command is global (no per-IP target), so this halts
    # all active counter-attacks on connected nodes.
    if c2_server is None:
        return
    try:
        c2_server.broadcast("STOP")
    except Exception as e:
        print(f"[!] send_stop failed: {e}")


def log_alert(attack_type: str, src_ip: str, detail: str):
    # Suppress repeated alerts for IPs that are already blocked
    if firewall.is_blocked(src_ip):
        return
    now   = datetime.now(timezone.utc).strftime("%H:%M:%S")
    intel = ip_intel.lookup(src_ip)
    entry = {
        "time":   now,
        "type":   attack_type,
        "src_ip": src_ip,
        "detail": detail,
        "intel":  intel,
    }
    with lock:
        alerts.append(entry)
        if len(alerts) > 500:
            alerts.pop(0)
        pending_confirmations[src_ip] = entry

    if reporter_post is not None:
        try:
            reporter_post({
                "ip":          src_ip,
                "attack_type": attack_type,
                "detail":      detail,
                "time":        datetime.now(timezone.utc).isoformat(),
                "intel":       intel if intel else {},
            })
        except Exception as exc:
            print(f"[!] reporter.post failed: {exc}")

    if _config.get('auto_block', True):
        if not firewall.is_blocked(src_ip):
            firewall.block(src_ip, reason=f"{attack_type}: {detail}")
            broadcast_block_sync(src_ip)

    print(f"[!] {now} | {attack_type:<18} | {src_ip:<18} | {detail}")


# ── BLOCK_SYNC (UDP 9997) ─────────────────────────────────────────────────────

BLOCK_SYNC_PORT = 9997


def _broadcast_udp(message: str):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(message.encode(), ("255.255.255.255", BLOCK_SYNC_PORT))
    except Exception as e:
        print(f"[!] UDP broadcast failed: {e}")


def broadcast_block_sync(ip: str):
    _broadcast_udp(f"CYR_BLOCK_SYNC|{ip}")


def handle_block_sync_message(ip: str):
    if not firewall.block(ip, reason="BLOCK_SYNC from peer"):
        return
    now = datetime.now(timezone.utc).strftime("%H:%M:%S")
    with lock:
        alerts.append({
            "time":   now,
            "type":   "BLOCK_SYNC",
            "src_ip": ip,
            "detail": f"BLOCK_SYNC received — {ip} blocked locally",
            "intel":  None,
        })
    print(f"[!] BLOCK_SYNC received — {ip} blocked locally")


def listen_block_sync():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", BLOCK_SYNC_PORT))
        print(f"[*] BLOCK_SYNC listener on UDP {BLOCK_SYNC_PORT}")
        while running:
            try:
                data, _ = s.recvfrom(256)
                msg   = data.decode().strip()
                parts = msg.split("|", 1)
                if len(parts) != 2:
                    continue
                cmd, ip = parts
                if cmd == "CYR_BLOCK_SYNC":
                    handle_block_sync_message(ip)
                elif cmd == "CYR_WHITELIST_ADD":
                    firewall.add_to_whitelist(ip)
                    print(f"[*] Whitelist auto-added: {ip}")
                elif cmd == "CYR_WHITELIST_REMOVE":
                    firewall.remove_from_whitelist(ip)
                    print(f"[*] Whitelist auto-removed: {ip}")
            except Exception:
                pass
    except Exception as e:
        print(f"[!] BLOCK_SYNC listener failed: {e}")


# ── Node status listener (UDP 9996) ───────────────────────────────────────────

NODE_STATUS_PORT = 9996


def _node_status_listener():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", NODE_STATUS_PORT))
        print(f"[*] Node status listener on UDP {NODE_STATUS_PORT}")
        while running:
            try:
                data, _ = s.recvfrom(512)
                parts = data.decode().split('|')
                if parts[0] == 'NODE_HEARTBEAT' and len(parts) >= 4:
                    try:
                        node_ip = str(ipaddress.ip_address(parts[1]))
                    except ValueError:
                        continue  # drop datagrams whose node IP is not a valid IP
                    pps_val   = int(parts[2]) if parts[2].isdigit() else 0
                    under_atk = parts[3] == '1'
                    n_targets = (int(parts[4]) if len(parts) > 4
                                 and parts[4].isdigit() else 0)
                    with lock:
                        node_status[node_ip] = {
                            'pps':           pps_val,
                            'under_attack':  under_atk,
                            'flood_targets': n_targets,
                            'ts':            datetime.now(timezone.utc).isoformat(),
                        }
            except Exception:
                pass
    except Exception as e:
        print(f"[!] Node status listener failed: {e}")


# ── Dynamic honeypot + tarpit ─────────────────────────────────────────────────

def _find_honeypot_ip():
    """Use the ARP table to learn in-use IPs, then return a free slot.

    Only ever operates on a genuine WIRED LAN interface. We intentionally do
    NOT fall back to the default-outbound IP, because on a Wi-Fi-only laptop
    that would target the host's own active adapter and the honeypot must never
    touch the interface that provides your connectivity.
    """
    import subprocess, re

    cur_ip = netutil.get_wired_lan_ip()
    if not cur_ip:
        print("[!] Honeypot: no wired LAN interface; skipping "
              "(will not touch the active Wi-Fi/primary adapter)")
        return None

    # Read IPs currently responding on the network via "arp -a"
    try:
        r = subprocess.run(
            ['arp', '-a'],
            capture_output=True, text=True,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        known_ips = set(re.findall(r'(\d{1,3}(?:\.\d{1,3}){3})', r.stdout))
    except Exception:
        known_ips = set()

    known_ips.add(cur_ip)
    print(f"[*] Honeypot scan: current={cur_ip}, arp_known={len(known_ips)} IPs")

    # Look for an IP in the local subnet that is not in the ARP table.
    # Use the REAL prefix from the OS, but never enumerate more than a /24
    # (a honeypot only needs a free neighbour, and scanning a huge subnet by
    # ping would hang). max(prefix, 24) keeps the scan bounded yet honours
    # smaller subnets like /25.
    prefix = max(netutil.get_prefix_for_ip(cur_ip), 24)
    try:
        net = ipaddress.IPv4Network(f'{cur_ip}/{prefix}', strict=False)
    except Exception:
        return None

    candidates = sorted(
        net.hosts(),
        key=lambda h: -int(str(h).split('.')[-1])  # descending from .254
    )

    for host in candidates:
        ip_str = str(host)
        if ip_str in known_ips:
            continue
        # Confirm the ARP-free IP is empty with a final ping
        r = subprocess.run(
            ['ping', '-n', '1', '-w', '200', ip_str],
            capture_output=True,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if r.returncode != 0:
            print(f"[*] Honeypot candidate: {ip_str}")
            return ip_str

    print("[!] No honeypot IP found in subnet")
    return None


def _add_honeypot_alias(ip: str, iface: str) -> bool:
    import subprocess
    # Add ONLY a secondary IP. We deliberately do not use any "set address"/
    # "static" form: that would convert the adapter's primary config to static
    # and wipe DHCP, which is exactly what previously hijacked the host's own
    # IP. "add address" leaves the existing (DHCP) primary untouched.
    cmd = ['netsh', 'interface', 'ipv4', 'add', 'address',
           iface, ip, '255.255.255.0']
    r = subprocess.run(cmd, capture_output=True, text=True,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if r.returncode == 0:
        print(f"[*] Honeypot alias added: {ip} on {iface}")
        return True
    print(f"[!] netsh add-address failed (rc={r.returncode}): {r.stderr.strip()}")
    return False


def _remove_honeypot_alias(ip: str, iface: str):
    import subprocess
    subprocess.run(
        ['netsh', 'interface', 'ip', 'delete', 'address', iface, ip],
        capture_output=True,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def _iface_is_dhcp(iface: str) -> bool:
    """Return True if the interface's IPv4 is DHCP-assigned. We only restore
    DHCP on cleanup for interfaces that were on DHCP to begin with, so a
    genuinely static host is never disturbed."""
    import subprocess, re
    try:
        r = subprocess.run(
            ['netsh', 'interface', 'ipv4', 'show', 'config', f'name={iface}'],
            capture_output=True, text=True,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return bool(re.search(r'dhcp\s+enabled:\s*yes', r.stdout, re.I))
    except Exception:
        return False


def _restore_iface_dhcp(iface: str):
    """Put the interface's IPv4 address and DNS back on DHCP. This is the fix
    for the old bug where the honeypot left the adapter on a static IP and
    broke connectivity on a different network."""
    import subprocess
    for args in (
        ['netsh', 'interface', 'ipv4', 'set', 'address',
         f'name={iface}', 'source=dhcp'],
        ['netsh', 'interface', 'ipv4', 'set', 'dnsservers',
         f'name={iface}', 'source=dhcp'],
    ):
        try:
            subprocess.run(args, capture_output=True,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            pass


def _cleanup_honeypot():
    """Remove the honeypot alias and, if the interface was DHCP before we
    touched it, restore DHCP. Idempotent and safe to call from atexit, a
    signal handler, or the rotation scheduler so a static IP never lingers."""
    global honeypot_ip, honeypot_iface, _honeypot_iface_was_dhcp, _honeypot_date
    ip, iface, was_dhcp = honeypot_ip, honeypot_iface, _honeypot_iface_was_dhcp
    if ip and iface:
        try:
            _remove_honeypot_alias(ip, iface)
            if was_dhcp:
                _restore_iface_dhcp(iface)
            print(f"[*] Honeypot cleaned up: removed {ip} from '{iface}'")
        except Exception as e:
            print(f"[!] Honeypot cleanup error: {e}")
    honeypot_ip = honeypot_iface = None
    _honeypot_iface_was_dhcp = False
    _honeypot_date = None


def _tarpit_server(bind_ip: str):
    import socket as _ts
    TARPIT_PORTS = [80, 8080, 22, 25, 443, 3389]

    def _hold(conn):
        global _tarpit_total, _tarpit_active
        _tarpit_total  += 1
        _tarpit_active += 1
        try:
            conn.settimeout(60)
            time.sleep(60)
        except Exception:
            pass
        finally:
            _tarpit_active = max(0, _tarpit_active - 1)
            try:
                conn.close()
            except Exception:
                pass

    servers = []
    for port in TARPIT_PORTS:
        try:
            s = _ts.socket(_ts.AF_INET, _ts.SOCK_STREAM)
            s.setsockopt(_ts.SOL_SOCKET, _ts.SO_REUSEADDR, 1)
            s.bind((bind_ip, port))
            s.listen(50)
            s.settimeout(1.0)
            servers.append(s)
        except Exception:
            pass
    while honeypot_ip:
        for srv in servers:
            try:
                conn, _ = srv.accept()
                threading.Thread(target=_hold, args=(conn,),
                                 daemon=True).start()
            except Exception:
                pass


def activate_honeypot():
    global honeypot_ip, honeypot_iface
    if honeypot_ip:
        return honeypot_ip
    # Require a wired LAN interface; never touch the active Wi-Fi/primary adapter.
    cur = netutil.get_wired_lan_ip()
    if not cur:
        print("[!] Honeypot: no wired LAN interface; skipping to protect "
              "the active adapter")
        return None
    ip = _find_honeypot_ip()
    if not ip:
        return None
    import subprocess, re
    r = subprocess.run(
        ['netsh', 'interface', 'ip', 'show', 'addresses'],
        capture_output=True, text=True,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    # Match the interface that owns the wired LAN IP (same subnet we sniff).
    iface = None
    lines = r.stdout.splitlines()
    for idx, line in enumerate(lines):
        if cur in line:
            for prev in reversed(lines[:idx + 1]):
                m = re.search(r'"(.+)"', prev)
                if m:
                    iface = m.group(1)
                    break
            break
    if not iface:
        print(f"[!] Honeypot: could not detect interface for {cur}")
        return None

    print(f"[*] Honeypot: trying alias {ip} on interface '{iface}'")
    # Record DHCP state BEFORE adding the alias so cleanup can restore it.
    was_dhcp = _iface_is_dhcp(iface)
    if _add_honeypot_alias(ip, iface):
        global _honeypot_iface_was_dhcp, _honeypot_date
        honeypot_ip    = ip
        honeypot_iface = iface
        _honeypot_iface_was_dhcp = was_dhcp
        _honeypot_date = datetime.now().strftime("%Y-%m-%d")
        threading.Thread(target=_tarpit_server, args=(ip,),
                         daemon=True).start()
        print(f"[*] Honeypot activated: {ip} (iface DHCP={was_dhcp})")
        return ip
    print(f"[!] Honeypot: alias failed for {ip} on '{iface}'")
    return None


def _honeypot_rotation_loop():
    """Once a day, on a local date change, rotate the honeypot to a fresh
    free IP so an attacker cannot pin it. No-op while the honeypot is off."""
    while running:
        time.sleep(60)
        try:
            if not honeypot_ip:
                continue
            today = datetime.now().strftime("%Y-%m-%d")
            if _honeypot_date and today != _honeypot_date:
                print("[*] Honeypot rotation: date changed -> new free IP")
                _cleanup_honeypot()
                time.sleep(1)
                activate_honeypot()
        except Exception as e:
            print(f"[!] Honeypot rotation error: {e}")


# ── Packet handler ────────────────────────────────────────────────────────────

def packet_handler(pkt):
    global total_packets

    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src

    with lock:
        total_packets += 1

    # MDAFS flow update
    try:
        _len      = len(pkt)
        _is_syn   = pkt.haslayer(TCP) and int(pkt[TCP].flags) == 0x02
        _dport    = (pkt[TCP].dport if pkt.haslayer(TCP)
                     else (pkt[UDP].dport if pkt.haslayer(UDP) else 0))
        _is_large = _len > THRESHOLDS.get('LARGE_PACKET', 1400)
        _flow_tracker.update(src_ip, _len, _is_syn, _dport, _is_large)
    except Exception:
        pass

    if MODULES["ICMP_FLOOD"] and pkt.haslayer(ICMP):
        with lock:
            counters[src_ip]["ICMP"] += 1

    if pkt.haslayer(TCP):
        flags = int(pkt[TCP].flags)
        dport = pkt[TCP].dport

        if MODULES["SYN_FLOOD"] and flags == 0x02:
            with lock:
                counters[src_ip]["SYN"] += 1

        if MODULES["ACK_FLOOD"] and flags == 0x10:
            with lock:
                counters[src_ip]["ACK"] += 1

        if MODULES["RST_FLOOD"] and (flags & 0x04):
            with lock:
                counters[src_ip]["RST"] += 1

        if MODULES["PORT_SCAN"]:
            with lock:
                port_scan_window[src_ip].append((time.time(), dport))

    if MODULES["UDP_FLOOD"] and pkt.haslayer(UDP):
        with lock:
            counters[src_ip]["UDP"] += 1

    if MODULES["LARGE_PACKET"] and len(pkt) > THRESHOLDS["LARGE_PACKET"]:
        with lock:
            counters[src_ip]["LARGE"] += 1

    if MODULES["IP_FRAG"]:
        if pkt[IP].flags == 1 or pkt[IP].frag > 0:
            with lock:
                counters[src_ip]["FRAG"] += 1

    HTTP_PORTS = {80, 443, 8080, 8443, 8000, 3000}

    # HTTP_FLOOD: detect HTTP methods in the TCP payload
    try:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load[:8])
            HTTP_VERBS = (b'GET ', b'POST', b'HEAD',
                          b'PUT ', b'DELE', b'OPTIO')
            if any(payload.startswith(v) for v in HTTP_VERBS):
                with lock:
                    http_counters[src_ip] += 1
    except Exception:
        pass

    # CONN_SURGE: count pure SYN packets to HTTP ports
    try:
        if pkt.haslayer(TCP):
            flags = int(pkt[TCP].flags)
            if (flags & 0x02) and not (flags & 0x10):
                if pkt[TCP].dport in HTTP_PORTS:
                    with lock:
                        conn_counters[src_ip] += 1
    except Exception:
        pass

    proto = ("TCP"  if pkt.haslayer(TCP)  else
             "UDP"  if pkt.haslayer(UDP)  else
             "ICMP" if pkt.haslayer(ICMP) else "IP")
    port  = (pkt[TCP].dport if pkt.haslayer(TCP) else
             pkt[UDP].dport if pkt.haslayer(UDP) else 0)

    entry = {
        "time":  datetime.now(timezone.utc).strftime("%H:%M:%S"),
        "src":   src_ip,
        "dst":   pkt[IP].dst,
        "proto": proto,
        "port":  port,
        "size":  len(pkt),
    }
    with lock:
        packets_log.append(entry)
        if len(packets_log) > 1000:
            packets_log.pop(0)

# ── Threshold checker (1-second window) ───────────────────────────────────────

def threshold_checker():
    CHECK_MAP = [
        ("ICMP", "ICMP_FLOOD"),
        ("SYN",  "SYN_FLOOD"),
        ("UDP",  "UDP_FLOOD"),
        ("ACK",  "ACK_FLOOD"),
        ("RST",  "RST_FLOOD"),
        ("FRAG", "IP_FRAG"),
    ]

    while running:
        time.sleep(1)

        port_alerts: list = []

        with lock:
            snap = {ip: dict(c) for ip, c in counters.items()}
            counters.clear()
            http_snap = dict(http_counters)
            conn_snap = dict(conn_counters)
            http_counters.clear()
            conn_counters.clear()

            now = time.time()
            for ip in list(port_scan_window.keys()):
                port_scan_window[ip] = [
                    (ts, p) for ts, p in port_scan_window[ip]
                    if now - ts <= PORT_SCAN_WINDOW
                ]
                distinct = set(p for _, p in port_scan_window[ip])
                if MODULES["PORT_SCAN"] and len(distinct) > THRESHOLDS["PORT_SCAN"]:
                    port_alerts.append((ip, len(distinct)))
                    del port_scan_window[ip]
                elif not port_scan_window[ip]:
                    del port_scan_window[ip]

        for src_ip, cnts in snap.items():
            for key, module in CHECK_MAP:
                if MODULES[module]:
                    count = cnts.get(key, 0)
                    if count > THRESHOLDS[module]:
                        log_alert(
                            module, src_ip,
                            f"{count} pkt/sec (threshold: {THRESHOLDS[module]})"
                        )
            if MODULES["LARGE_PACKET"] and cnts.get("LARGE", 0) > \
                    THRESHOLDS.get("LARGE_PACKET_COUNT", 1):
                if CURRENT_MODE == "lab":
                    log_alert(
                        "LARGE_PACKET", src_ip,
                        f"{cnts['LARGE']} oversized packets "
                        f"(>{THRESHOLDS['LARGE_PACKET']} bytes)"
                    )
                else:
                    mdafs_score = _flow_tracker.score(src_ip)
                    threshold   = _MDAFS_THRESHOLD.get(CURRENT_MODE, 4)
                    if mdafs_score >= threshold:
                        log_alert(
                            "LARGE_PACKET", src_ip,
                            f"{cnts['LARGE']} oversized packets "
                            f"(>{THRESHOLDS['LARGE_PACKET']} bytes, "
                            f"MDAFS={mdafs_score})"
                        )

        for src_ip, port_count in port_alerts:
            log_alert(
                "PORT_SCAN", src_ip,
                f"{port_count} distinct ports in {PORT_SCAN_WINDOW}s "
                f"(threshold: {THRESHOLDS['PORT_SCAN']})"
            )

        if MODULES.get("HTTP_FLOOD", True):
            for src_ip, count in list(http_snap.items()):
                if count > THRESHOLDS.get("HTTP_FLOOD", 30):
                    log_alert(
                        "HTTP_FLOOD", src_ip,
                        f"{count} HTTP requests in interval "
                        f"(threshold: {THRESHOLDS.get('HTTP_FLOOD', 30)})"
                    )

        if MODULES.get("CONN_SURGE", True):
            for src_ip, count in list(conn_snap.items()):
                if count > THRESHOLDS.get("CONN_SURGE", 30):
                    log_alert(
                        "CONN_SURGE", src_ip,
                        f"{count} TCP connections to HTTP ports "
                        f"(threshold: {THRESHOLDS.get('CONN_SURGE', 30)})"
                    )

# ── Flask API ─────────────────────────────────────────────────────────────────

@app.route("/packets")
def api_packets():
    limit = int(request.args.get("limit", 100))
    with lock:
        recent = list(packets_log[-limit:])
    return jsonify(recent)


@app.route("/stats")
def api_stats():
    with lock:
        pending = dict(pending_confirmations)
    return jsonify({
        "total_packets":          total_packets,
        "total_alerts":           len(alerts),
        "blocked_ips":            firewall.list_blocked(),
        "pending_confirmations":  pending,
    })


@app.route("/block-history")
def api_block_history():
    if LOG_PATH.exists():
        with open(LOG_PATH, encoding="utf-8") as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                data = []
    else:
        data = []
    return jsonify(data)


@app.route("/confirm-attack", methods=["POST"])
def api_confirm_attack():
    body      = request.get_json(silent=True) or {}
    ip        = body.get("ip")
    confirmed = body.get("confirmed", False)

    if not ip:
        return jsonify({"ok": False, "reason": "ip required"}), 400

    with lock:
        entry = pending_confirmations.pop(ip, None)

    if entry is None:
        return jsonify({"ok": False, "reason": "no pending confirmation for this ip"}), 404

    if not confirmed:
        return jsonify({
            "ok":              True,
            "confirmed":       False,
            "ip":              ip,
            "already_blocked": firewall.is_blocked(ip),
        })

    attack_type = entry.get("type", "UNKNOWN")
    intel       = entry.get("intel")

    incident = {
        "ip":          ip,
        "attack_type": attack_type,
        "detail":      entry.get("detail", ""),
        "time":        entry.get("time", ""),
        "intel":       intel,
    }

    if reporter_post is not None:
        try:
            reporter_post(incident)
        except Exception as e:
            print(f"[!] reporter.post failed: {e}")

    send_attack(ip)
    firewall.mark_counterattack_executed(ip)

    _ca_targets[ip] = {
        "start_time": datetime.now(timezone.utc).isoformat(),
        "trigger": entry.get("type", "UNKNOWN")
    }

    return jsonify({
        "ok":              True,
        "confirmed":       True,
        "ip":              ip,
        "already_blocked": firewall.is_blocked(ip),
    })


@app.route("/unblock", methods=["POST"])
def api_unblock():
    body = request.get_json(silent=True) or {}
    ip   = body.get("ip")
    if not ip:
        return jsonify({"ok": False, "reason": "ip required"}), 400
    result = firewall.unblock(ip)

    if ip in _ca_targets:
        entry = _ca_targets.pop(ip)
        entry["stop_time"] = datetime.now(timezone.utc).isoformat()
        entry["ip"] = ip
        _ca_history.append(entry)

    return jsonify({"ok": result})


@app.route("/status")
def api_status():
    return jsonify({
        "server":                 "sentinelarc",
        "running":                True,
        "total_packets":          total_packets,
        "total_alerts":           len(alerts),
        "pending_confirmations":  len(pending_confirmations),
        "blocked_count":          len(firewall.list_blocked()),
        "mode":                   CURRENT_MODE,
        "auto_block":             _config.get("auto_block", True),
    })


@app.route("/pending-count")
def api_pending_count():
    with lock:
        count = len(pending_confirmations)
    return jsonify({"count": count})


@app.route("/whitelist")
def api_whitelist():
    static = [{"ip": e, "source": "static"}
              for e in firewall.get_static_whitelist()]
    live   = [{"ip": e, "source": "live"}
              for e in firewall.get_live_whitelist()]
    return jsonify(static + live)


@app.route("/whitelist/add", methods=["POST"])
def api_whitelist_add():
    body  = request.get_json(silent=True) or {}
    entry = str(body.get("ip", "")).strip()
    if not entry:
        return jsonify({"ok": False, "reason": "ip required"}), 400
    try:
        if '/' in entry: ipaddress.ip_network(entry, strict=False)
        else:            ipaddress.ip_address(entry)
    except ValueError:
        return jsonify({"ok": False, "reason": "invalid IP or CIDR"}), 400
    firewall.add_to_static_whitelist(entry)
    return jsonify({"ok": True})


@app.route("/ip-intel/<ip>")
def api_ip_intel(ip):
    result = ip_intel.lookup(ip)
    if result is not None:
        return jsonify(result), 200
    return jsonify({
        "raw_ip":     ip,
        "country":    "",
        "city":       "",
        "isp":        "",
        "org":        "",
        "asn":        "",
        "is_hosting": False,
        "is_tor":     False,
    }), 200


@app.route("/mode")
def api_mode():
    return jsonify({"mode": CURRENT_MODE})


@app.route("/mode", methods=["POST"])
def api_set_mode():
    global CURRENT_MODE, THRESHOLDS
    body = request.get_json(silent=True) or {}
    mode = body.get("mode")
    if mode not in ("lab", "internet"):
        return jsonify({"ok": False, "reason": "mode must be 'lab' or 'internet'"}), 400
    CURRENT_MODE = mode
    cfg = _load_config()
    cfg["mode"] = mode
    THRESHOLDS   = _load_thresholds(cfg, CURRENT_MODE)
    with open(_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=4)
    return jsonify({"ok": True, "mode": CURRENT_MODE})


@app.route("/whitelist/remove", methods=["POST"])
def api_whitelist_remove():
    body  = request.get_json(silent=True) or {}
    entry = str(body.get("ip", "")).strip()
    firewall.remove_from_static_whitelist(entry)
    return jsonify({"ok": True})


@app.route("/geoevents")
def api_geoevents():
    return jsonify([])


@app.route("/unblock-all", methods=["POST"])
def api_unblock_all():
    blocked = list(firewall.list_blocked())
    for ip in blocked:
        firewall.unblock(ip)
    return jsonify({"ok": True, "unblocked": blocked, "count": len(blocked)})


@app.route("/shutdown", methods=["POST"])
def api_shutdown():
    for ip in list(firewall.list_blocked()):
        firewall.unblock(ip)
    threading.Timer(1.0, lambda: os._exit(0)).start()
    return jsonify({"ok": True, "message": "Shutting down..."})


@app.route("/alerts")
def api_alerts():
    with lock:
        data = list(alerts)
    return jsonify(data)


@app.route("/blocks")
def api_blocks():
    if LOG_PATH.exists():
        with open(LOG_PATH, encoding="utf-8") as f:
            try:
                all_entries = json.load(f)
            except json.JSONDecodeError:
                all_entries = []
    else:
        all_entries = []
    now = datetime.now(timezone.utc)
    result = [
        e for e in all_entries
        if e["unblock_time"] is None
        and datetime.fromisoformat(e["expiry_time"]) > now
    ]
    return jsonify(result)


@app.route("/toggle-auto-block", methods=["POST"])
def api_toggle_auto_block():
    _config["auto_block"] = not _config.get("auto_block", True)
    return jsonify({"auto_block": _config["auto_block"]})


@app.route("/auto-block-status")
def auto_block_status():
    return jsonify({"enabled": _config.get("auto_block", True)})


@app.route("/clear-alerts", methods=["POST"])
def api_clear_alerts():
    global total_packets
    with lock:
        alerts.clear()
        pending_confirmations.clear()
        total_packets = 0
    return jsonify({"status": "ok"})


@app.route("/nodes")
def api_nodes():
    if c2_server is None:
        return jsonify([])
    try:
        with c2_server.lock:
            raw = dict(c2_server.client_map)
        connected = getattr(c2_server, "client_connected", {})
        nodes = [
            {
                "ip":              ip,
                "status":          "online",
                "connected_since": connected.get(ip, "—"),
            }
            for ip in raw.values()
            if ip not in ("127.0.0.1", "localhost")
        ]
        return jsonify(nodes)
    except Exception:
        return jsonify([])


@app.route("/node-status")
def api_node_status():
    with lock:
        return jsonify(dict(node_status))


@app.route("/honeypot/activate", methods=["POST"])
def api_honeypot_activate():
    # Guard first: the honeypot only binds a spare IP on a SEPARATE wired LAN
    # adapter. With no wired LAN (e.g. a Wi-Fi-only laptop) we refuse and touch
    # nothing, so it can never hijack your active connection.
    if not netutil.get_wired_lan_ip():
        return jsonify({
            "ok": False,
            "reason": ("No wired LAN interface detected. The honeypot will not "
                       "touch your active Wi-Fi/primary adapter, so it is "
                       "skipped here. Run on a host with a separate wired LAN "
                       "to demo it.")
        }), 400
    ip = activate_honeypot()
    if ip:
        return jsonify({"ok": True, "honeypot_ip": ip})
    return jsonify({
        "ok": False,
        "reason": "Activation failed (no free IP or interface). Check launcher log."
    }), 500


@app.route("/honeypot/status")
def api_honeypot_status():
    return jsonify({
        "active":         honeypot_ip is not None,
        "ip":             honeypot_ip,
        "iface":          honeypot_iface,
        "assigned_date":  _honeypot_date,
        "tarpit_total":   _tarpit_total,
        "tarpit_active":  _tarpit_active,
    })


@app.route("/honeypot/deactivate", methods=["POST"])
def api_honeypot_deactivate():
    _cleanup_honeypot()
    return jsonify({"ok": True})


# ── ScrubGate + diversion dashboard bridge ─────────────────────────────────────

@app.route("/scrubgate/report", methods=["POST"])
def api_scrubgate_report():
    global scrubgate_status
    body = request.get_json(silent=True) or {}
    body["received"] = datetime.now(timezone.utc).isoformat()
    scrubgate_status = body
    return jsonify({"ok": True})


@app.route("/scrubgate/stats")
def api_scrubgate_stats():
    return jsonify(scrubgate_status)


@app.route("/diversion/report", methods=["POST"])
def api_diversion_report():
    global diversion_status
    body = request.get_json(silent=True) or {}
    body["received"] = datetime.now(timezone.utc).isoformat()
    diversion_status = body
    return jsonify({"ok": True})


@app.route("/diversion/status")
def api_diversion_status():
    return jsonify(diversion_status)


@app.route("/block", methods=["POST"])
def api_block():
    body = request.get_json(silent=True) or {}
    ip   = body.get("ip")
    if not ip:
        return jsonify({"ok": False, "reason": "ip required"}), 400
    result = firewall.block(ip, reason="Manual block")
    return jsonify({"ok": result})


@app.route("/clear-blocks", methods=["POST"])
def api_clear_blocks():
    blocked = list(firewall.list_blocked())
    for ip in blocked:
        firewall.unblock(ip)
    return jsonify({"ok": True, "unblocked": blocked})


@app.route("/toggle-mode", methods=["POST"])
def api_toggle_mode():
    global CURRENT_MODE, THRESHOLDS
    CURRENT_MODE = "internet" if CURRENT_MODE == "lab" else "lab"
    cfg = _load_config()
    cfg["mode"] = CURRENT_MODE
    THRESHOLDS   = _load_thresholds(cfg, CURRENT_MODE)
    with open(_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=4)
    return jsonify({"ok": True, "mode": CURRENT_MODE})


@app.route("/counter-attack", methods=["POST"])
def api_counter_attack():
    body = request.get_json(silent=True) or {}
    ip   = body.get("ip")
    with lock:
        if not ip:
            ip = next(iter(pending_confirmations), None)
        entry = pending_confirmations.pop(ip, None) if ip else None
    if entry is None:
        return jsonify({"ok": False, "reason": "no pending confirmation"}), 404
    send_attack(ip)
    firewall.mark_counterattack_executed(ip)
    _ca_targets[ip] = {
        "start_time": datetime.now(timezone.utc).isoformat(),
        "trigger": entry.get("type", "UNKNOWN")
    }
    return jsonify({"ok": True, "ip": ip})


@app.route("/deny-counter-attack", methods=["POST"])
def api_deny_counter_attack():
    body = request.get_json(silent=True) or {}
    ip   = body.get("ip")
    with lock:
        if not ip:
            ip = next(iter(pending_confirmations), None)
        if ip:
            pending_confirmations.pop(ip, None)
    return jsonify({"ok": True, "ip": ip})


@app.route("/counterattack/status")
def counterattack_status():
    now = datetime.now(timezone.utc)
    targets = []
    for t_ip, info in _ca_targets.items():
        start = datetime.fromisoformat(info["start_time"])
        elapsed = int((now - start).total_seconds())
        targets.append({
            "ip": t_ip,
            "trigger": info["trigger"],
            "start_time": info["start_time"],
            "elapsed_sec": elapsed
        })
    return jsonify({
        "is_active": len(targets) > 0,
        "targets": targets
    })


@app.route("/counterattack/history")
def counterattack_history():
    return jsonify(list(reversed(_ca_history)))


@app.route("/counterattack/stop/<path:ip>", methods=["POST"])
def counterattack_stop(ip):
    send_stop()
    if ip in _ca_targets:
        entry = _ca_targets.pop(ip)
        entry["stop_time"] = datetime.now(timezone.utc).isoformat()
        entry["ip"] = ip
        _ca_history.append(entry)
    return jsonify({"ok": True})


@app.route("/counterattack/start/<path:ip>", methods=["POST"])
def counterattack_start_manual(ip):
    if not firewall.is_blocked(ip):
        return jsonify({
            "ok": False,
            "reason": "IP not in block list"
        }), 400
    now_iso = datetime.now(timezone.utc).isoformat()
    _ca_targets[ip] = {"start_time": now_iso, "trigger": "MANUAL"}
    send_attack(ip)
    return jsonify({"ok": True})


# ── Background threads ────────────────────────────────────────────────────────

def _get_lan_interfaces():
    # Capture set that always includes the interface actually in use right now
    # (resolved live via the OS route), so we never bind to a stale guess.
    return netutil.get_sniff_interfaces()


# Interval (seconds) after which the sniffer re-evaluates the LAN
# interface set so that pulling a cable or switching Ethernet<->Wi-Fi is
# picked up automatically without a manual restart.
SNIFF_REBIND_INTERVAL = 30


def start_sniffing():
    print("[*] Packet capture starting...")
    current_ifaces = None
    while running:
        try:
            ifaces = _get_lan_interfaces()
            if not ifaces:
                print("[IFACE] No capture interface available; retrying...")
                time.sleep(3)
                continue
            if ifaces != current_ifaces:
                current_ifaces = ifaces
                print(f'[IFACE] (Re)binding sniffer on {len(ifaces)} '
                      f'interface(s): {ifaces}')
            # timeout makes sniff() return periodically so the interface
            # set is re-checked; stop_filter lets shutdown break out fast.
            sniff(prn=packet_handler, store=False, filter="ip",
                  iface=ifaces, timeout=SNIFF_REBIND_INTERVAL,
                  stop_filter=lambda _p: not running)
        except Exception as e:
            print(f"[!] Sniff error: {e}")
            print("[!] Ensure Npcap/libpcap is installed and run as administrator.")
            time.sleep(3)


DIVERSION_PORT = 9994


def _diversion_signal_loop():
    """Tell cooperative diversion agents to divert while an attack is active and
    to revert when it clears. CYR_DIVERT doubles as the watchdog keepalive, so
    agents auto-revert if this server stops broadcasting."""
    while running:
        time.sleep(5)
        try:
            # Only divert on a confirmed, active counter-attack target so routine
            # detection noise never scopes the protected port unexpectedly.
            active = bool(_ca_targets)
            if active:
                # Carry this host's real active IP so the agent scopes the
                # protected port to the actual gate, not a hardcoded address.
                gate_ip = netutil.get_primary_ip()
                msg = f"CYR_DIVERT|{gate_ip}" if gate_ip else "CYR_DIVERT"
            else:
                msg = "CYR_UNDIVERT"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                s.sendto(msg.encode(), ("255.255.255.255", DIVERSION_PORT))
        except Exception:
            pass


def _start_c2_listener():
    if c2_server is None:
        return
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", 9999))
        srv.listen()
        print("[*] C2 listener started on port 9999")
        threading.Thread(
            target=c2_server.accept_clients,
            args=(srv,),
            daemon=True
        ).start()
    except Exception as e:
        print(f"[!] C2 listener failed: {e}")

# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    global running

    print("=" * 60)
    print("  CyberReporting Detection Server")
    print("  Mercy University STEM Ready SRI 2026")
    print("=" * 60)

    # On restart, clear the previous session's node status.
    # C2 nodes re-register automatically when they reconnect.
    # Whitelist is left untouched to avoid removing manual entries;
    # it stays under user control.
    try:
        with lock:
            node_status.clear()
        print("[*] Node status cleared on startup")
    except Exception:
        pass

    # Clear the live whitelist on server start (static whitelist is preserved).
    firewall.clear_live_whitelist()
    print("[*] Live whitelist cleared on startup")

    # Guarantee the honeypot alias is removed (and DHCP restored) no matter how
    # the process exits: normal return, Ctrl+C, or a SIGTERM from the launcher.
    import atexit, signal
    atexit.register(_cleanup_honeypot)

    def _sig_handler(_signum, _frame):
        _cleanup_honeypot()
        os._exit(0)

    for _s in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None)):
        if _s is not None:
            try:
                signal.signal(_s, _sig_handler)
            except (ValueError, OSError):
                # signal.signal only works in the main thread; the launcher
                # runs this in a worker thread, where atexit still covers us.
                pass

    threading.Thread(target=threshold_checker,  daemon=True).start()
    threading.Thread(target=start_sniffing,     daemon=True).start()
    threading.Thread(target=firewall.auto_expire_check, daemon=True).start()
    threading.Thread(target=listen_block_sync,  daemon=True).start()
    threading.Thread(target=_node_status_listener, daemon=True).start()
    threading.Thread(target=_honeypot_rotation_loop, daemon=True).start()
    threading.Thread(target=_diversion_signal_loop, daemon=True).start()
    _start_c2_listener()

    print(f"[*] Flask API listening on http://127.0.0.1:{FLASK_PORT}")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        app.run(
            host="127.0.0.1",
            port=FLASK_PORT,
            debug=False,
            use_reloader=False,
        )
    except KeyboardInterrupt:
        running = False
        _cleanup_honeypot()
        print("\n[*] Shutdown complete.")


if __name__ == "__main__":
    main()
