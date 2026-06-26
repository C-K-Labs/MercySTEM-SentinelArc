"""
DDoS Detection and Attacker Identification Tool
Academic Research Use Only
Mercy University STEM Ready SRI 2026
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from collections import defaultdict
import threading
import time
import datetime
import os
import sys

# ------------------------------------------------------------------
# DETECTION MODULES (True = ON, False = OFF)
# ------------------------------------------------------------------
MODULES = {
    "ICMP_FLOOD":   {"enabled": True,  "desc": "ICMP Flood          > 100 pkt/sec"},
    "SYN_FLOOD":    {"enabled": True,  "desc": "SYN Flood           > 200 pkt/sec"},
    "UDP_FLOOD":    {"enabled": True,  "desc": "UDP Flood           >  50 pkt/sec"},
    "ACK_FLOOD":    {"enabled": True,  "desc": "ACK Flood           > 200 pkt/sec"},
    "RST_FLOOD":    {"enabled": True,  "desc": "RST Flood           > 100 pkt/sec"},
    "HTTP_FLOOD":   {"enabled": True,  "desc": "HTTP Flood          >  50 req/sec"},
    "PORT_SCAN":    {"enabled": True,  "desc": "Port Scan           >  10 ports/sec"},
    "LARGE_PACKET": {"enabled": True,  "desc": "Abnormal Packet     > 1000 bytes"},
    "CONN_SURGE":   {"enabled": True,  "desc": "Connection Surge    >  50 conn/sec"},
    "IP_FRAG":      {"enabled": True,  "desc": "IP Fragmentation    >  10 frag/sec"},
}

# ------------------------------------------------------------------
# THRESHOLDS
# ------------------------------------------------------------------
THRESHOLDS = {
    "ICMP_FLOOD":    100,
    "SYN_FLOOD":     200,
    "UDP_FLOOD":      50,
    "ACK_FLOOD":     200,
    "RST_FLOOD":     100,
    "HTTP_FLOOD":     50,
    "PORT_SCAN":      10,
    "LARGE_PACKET": 1000,
    "CONN_SURGE":     50,
    "IP_FRAG":        10,
}

# ------------------------------------------------------------------
# SHARED STATE
# ------------------------------------------------------------------
lock          = threading.Lock()
counters      = defaultdict(lambda: defaultdict(int))
port_tracker  = defaultdict(set)
alerts        = []
attackers     = {}
total_packets = 0
running       = True

# ------------------------------------------------------------------
# ALERT AND ATTACKER LOGGING
# ------------------------------------------------------------------
def log_alert(attack_type, src_ip, detail):
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    entry = {
        "time":   timestamp,
        "type":   attack_type,
        "src_ip": src_ip,
        "detail": detail,
    }
    with lock:
        alerts.append(entry)
        if len(alerts) > 500:
            alerts.pop(0)
        if src_ip not in attackers:
            attackers[src_ip] = {
                "types":       set(),
                "first_seen":  timestamp,
                "last_seen":   timestamp,
                "total_flags": 0,
            }
        attackers[src_ip]["types"].add(attack_type)
        attackers[src_ip]["last_seen"]    = timestamp
        attackers[src_ip]["total_flags"] += 1

    print(
        f"\n  [!] {timestamp} | "
        f"{attack_type:<18} | "
        f"{src_ip:<18} | "
        f"{detail}"
    )

# ------------------------------------------------------------------
# PACKET HANDLER
# ------------------------------------------------------------------
def packet_handler(pkt):
    global total_packets

    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    with lock:
        total_packets += 1

    # ICMP FLOOD
    if MODULES["ICMP_FLOOD"]["enabled"] and pkt.haslayer(ICMP):
        with lock:
            counters[src_ip]["ICMP"] += 1

    if pkt.haslayer(TCP):
        flags = int(pkt[TCP].flags)
        dport = pkt[TCP].dport

        # SYN FLOOD
        if MODULES["SYN_FLOOD"]["enabled"] and flags == 0x02:
            with lock:
                counters[src_ip]["SYN"] += 1

        # ACK FLOOD
        if MODULES["ACK_FLOOD"]["enabled"] and flags == 0x10:
            with lock:
                counters[src_ip]["ACK"] += 1

        # RST FLOOD
        if MODULES["RST_FLOOD"]["enabled"] and (flags & 0x04):
            with lock:
                counters[src_ip]["RST"] += 1

        # CONNECTION SURGE
        if MODULES["CONN_SURGE"]["enabled"] and flags == 0x02:
            with lock:
                counters[src_ip]["CONN"] += 1

        # PORT SCAN
        if MODULES["PORT_SCAN"]["enabled"]:
            with lock:
                port_tracker[src_ip].add(dport)

        # HTTP FLOOD
        if MODULES["HTTP_FLOOD"]["enabled"] and dport in [80, 443, 8080, 8443]:
            if pkt.haslayer(Raw):
                try:
                    payload = bytes(pkt[Raw]).decode(errors="ignore")
                    if payload.startswith(("GET", "POST", "HEAD", "PUT")):
                        with lock:
                            counters[src_ip]["HTTP"] += 1
                except Exception:
                    pass

    # UDP FLOOD
    if MODULES["UDP_FLOOD"]["enabled"] and pkt.haslayer(UDP):
        with lock:
            counters[src_ip]["UDP"] += 1

    # LARGE PACKET
    if MODULES["LARGE_PACKET"]["enabled"] and len(pkt) > THRESHOLDS["LARGE_PACKET"]:
        with lock:
            counters[src_ip]["LARGE"] += 1

    # IP FRAGMENTATION
    if MODULES["IP_FRAG"]["enabled"]:
        if pkt[IP].flags == 1 or pkt[IP].frag > 0:
            with lock:
                counters[src_ip]["FRAG"] += 1

# ------------------------------------------------------------------
# THRESHOLD CHECKER (runs every second)
# ------------------------------------------------------------------
def threshold_checker():
    CHECK_MAP = [
        ("ICMP", "ICMP_FLOOD"),
        ("SYN",  "SYN_FLOOD"),
        ("UDP",  "UDP_FLOOD"),
        ("ACK",  "ACK_FLOOD"),
        ("RST",  "RST_FLOOD"),
        ("HTTP", "HTTP_FLOOD"),
        ("CONN", "CONN_SURGE"),
        ("FRAG", "IP_FRAG"),
    ]

    while running:
        time.sleep(1)

        with lock:
            snap  = {ip: dict(c) for ip, c in counters.items()}
            ports = {ip: set(p)  for ip, p in port_tracker.items()}
            counters.clear()
            port_tracker.clear()

        for src_ip, cnts in snap.items():
            for key, module in CHECK_MAP:
                if MODULES[module]["enabled"]:
                    count = cnts.get(key, 0)
                    if count > THRESHOLDS[module]:
                        log_alert(
                            module, src_ip,
                            f"{count} pkt/sec (threshold: {THRESHOLDS[module]})"
                        )
            if MODULES["LARGE_PACKET"]["enabled"] and cnts.get("LARGE", 0) > 0:
                log_alert(
                    "LARGE_PACKET", src_ip,
                    f"{cnts['LARGE']} oversized packets detected"
                )

        for src_ip, port_set in ports.items():
            if MODULES["PORT_SCAN"]["enabled"]:
                if len(port_set) > THRESHOLDS["PORT_SCAN"]:
                    log_alert(
                        "PORT_SCAN", src_ip,
                        f"{len(port_set)} distinct ports/sec "
                        f"(threshold: {THRESHOLDS['PORT_SCAN']})"
                    )

# ------------------------------------------------------------------
# DISPLAY FUNCTIONS
# ------------------------------------------------------------------
def show_status():
    os.system("cls" if os.name == "nt" else "clear")
    print("=" * 65)
    print("  DDoS DETECTION TOOL  |  Mercy University STEM Ready SRI 2026")
    print("=" * 65)
    print(f"  Packets Captured : {total_packets}")
    print(f"  Alerts Generated : {len(alerts)}")
    print(f"  Attackers Found  : {len(attackers)}")
    print(f"  Time             : "
          f"{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    print("  [DETECTION MODULES]")
    print(f"  {'#':<4} {'Status':<7} Description")
    print("  " + "-" * 55)
    for i, (key, val) in enumerate(MODULES.items(), 1):
        status = "[ON] " if val["enabled"] else "[OFF]"
        print(f"  {i:<4} {status:<7} {val['desc']}")
    print()
    print("  Commands: S=Status  T=Toggle  A=Alerts  I=Attackers  "
          "R=Reset  Q=Quit")
    print("=" * 65)

def show_alerts():
    print()
    print("  [RECENT ALERTS - Last 20]")
    print(f"  {'Time':<10} {'Type':<20} {'Source IP':<18} Detail")
    print("  " + "-" * 72)
    with lock:
        recent = list(alerts[-20:])
    if not recent:
        print("  No alerts detected yet.")
        return
    for a in reversed(recent):
        print(
            f"  {a['time']:<10} {a['type']:<20} "
            f"{a['src_ip']:<18} {a['detail']}"
        )

def show_attackers():
    print()
    print("  [IDENTIFIED ATTACKERS]")
    print(
        f"  {'Source IP':<18} {'First Seen':<12} "
        f"{'Last Seen':<12} {'Flags':<7} Attack Types"
    )
    print("  " + "-" * 78)
    with lock:
        snap = dict(attackers)
    if not snap:
        print("  No attackers identified yet.")
        return
    for ip, info in snap.items():
        types = ", ".join(sorted(info["types"]))
        print(
            f"  {ip:<18} {info['first_seen']:<12} "
            f"{info['last_seen']:<12} {info['total_flags']:<7} {types}"
        )

def toggle_menu():
    print()
    print("  [TOGGLE MODULES] Enter number to toggle, 0 to return.")
    for i, (key, val) in enumerate(MODULES.items(), 1):
        status = "ON " if val["enabled"] else "OFF"
        print(f"  {i}. [{status}] {key}")
    choice = input("  Select: ").strip()
    if choice == "0":
        return
    try:
        idx = int(choice) - 1
        key = list(MODULES.keys())[idx]
        MODULES[key]["enabled"] = not MODULES[key]["enabled"]
        new_status = "ON" if MODULES[key]["enabled"] else "OFF"
        print(f"  {key} turned {new_status}.")
    except (ValueError, IndexError):
        print("  Invalid selection.")

def reset_all():
    global total_packets
    with lock:
        alerts.clear()
        attackers.clear()
        counters.clear()
        total_packets = 0
    print("  [*] All data reset.")

# ------------------------------------------------------------------
# MAIN
# ------------------------------------------------------------------
def main():
    global running

    print("[*] DDoS Detection Tool starting...")
    print("[*] Administrator privileges required.")
    print("[*] Listening for packets...")
    print()

    threading.Thread(target=threshold_checker, daemon=True).start()
    threading.Thread(
        target=lambda: sniff(prn=packet_handler, store=False),
        daemon=True
    ).start()

    show_status()

    COMMANDS = {
        "s": show_status,
        "a": show_alerts,
        "i": show_attackers,
        "t": toggle_menu,
        "r": reset_all,
    }

    while True:
        cmd = input("  > ").strip().lower()
        if cmd in COMMANDS:
            COMMANDS[cmd]()
        elif cmd == "q":
            running = False
            print("[*] Stopping detection tool.")
            sys.exit(0)
        else:
            print("  Commands: S=Status  T=Toggle  A=Alerts  "
                  "I=Attackers  R=Reset  Q=Quit")

if __name__ == "__main__":
    main()