import socket
import threading
import time

import os as _os
_HEADLESS = _os.environ.get("SENTINELARC_HEADLESS") == "1"

# ---------------------------------------------------------------------------
# PUBLIC PORTFOLIO BUILD - OFFENSIVE CODE NEUTRALIZED
# The original node could run a source-spoofed multi-vector flood
# (SYN/UDP/ICMP) as an authorized "counter-attack". That packet-generation code
# has been removed from this public build. The discovery, heartbeat, and command
# orchestration below are kept so the system design is visible, but the node
# never generates any attack traffic. For a safe, no-traffic demonstration of the
# full attack-detection-defense-response flow, see the simulator/ folder.
# ---------------------------------------------------------------------------

REPORTER_ENDPOINT: str | None = None
STATUS            = "SEARCHING"   # SEARCHING | CONNECTED | DISCONNECTED
DISCOVERED_HOST: str | None = None

BEACON_PORT      = 9998
C2_PORT          = 9999
NODE_STATUS_PORT = 9996

# Counter-attack target state (kept for dashboard status only; no traffic)
_stop_events: dict = {}

# Node heartbeat state
_my_pps: int             = 0
_under_attack: bool      = False
_flood_target_count: int = 0


def _launch_counter_attack(target_ip, target_port):
    """NEUTRALIZED in the public build.

    Records the requested target so the dashboard node-status view still
    reflects the orchestration, but generates NO network traffic. The original
    source-spoofed SYN/UDP/ICMP flood has been removed.
    """
    global _flood_target_count, _under_attack
    if target_ip in _stop_events:
        _stop_events[target_ip].set()
    else:
        _flood_target_count += 1
        _under_attack = True
    _stop_events[target_ip] = threading.Event()
    print(f"[SIMULATED] Counter-attack requested -> {target_ip} "
          f"(no traffic generated in this build)")


def _stop_counter_attack(target_ip=None):
    global _flood_target_count, _under_attack
    if target_ip and target_ip in _stop_events:
        _stop_events[target_ip].set()
        del _stop_events[target_ip]
        _flood_target_count = max(0, _flood_target_count - 1)
    elif not target_ip:
        for ev in _stop_events.values():
            ev.set()
        _stop_events.clear()
        _flood_target_count = 0
    _under_attack = _flood_target_count > 0


def _heartbeat_loop():
    import socket as _hs
    global _my_pps, _under_attack, _flood_target_count
    while True:
        try:
            host = DISCOVERED_HOST
            if host:
                with _hs.socket(_hs.AF_INET, _hs.SOCK_DGRAM) as s:
                    # Connecting picks the local IP that actually routes to the
                    # host, avoiding gethostbyname() returning a virtual-adapter
                    # address on multi-NIC machines.
                    s.connect((host, NODE_STATUS_PORT))
                    my_ip = s.getsockname()[0]
                    ua    = '1' if _flood_target_count > 0 else '0'
                    msg   = (f"NODE_HEARTBEAT|{my_ip}|{_my_pps}|{ua}|"
                             f"{_flood_target_count}")
                    s.sendto(msg.encode(), (host, NODE_STATUS_PORT))
        except Exception:
            pass
        time.sleep(5)


def _handle_commands(sock: socket.socket):
    global REPORTER_ENDPOINT, STATUS, DISCOVERED_HOST
    while True:
        try:
            data = sock.recv(1024).decode().strip()
            if not data:
                break
            if data.startswith("START"):
                _, target_ip, target_port, attack_type = data.split("|")
                _launch_counter_attack(target_ip, target_port)
            elif data == "STOP":
                _stop_counter_attack()
                print("[*] Attack stopped by controller.")
            elif data == "EXIT":
                _stop_counter_attack()
                print("[*] Disconnected by controller.")
                break
        except Exception as e:
            print(f"[-] Connection error: {e}")
            break

    _stop_counter_attack()
    REPORTER_ENDPOINT = None
    DISCOVERED_HOST   = None
    STATUS            = "DISCONNECTED"
    print("[-] Disconnected from controller. Re-entering discovery mode...")


def discover_and_connect():
    global REPORTER_ENDPOINT, STATUS, DISCOVERED_HOST

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind(("0.0.0.0", BEACON_PORT))
    udp_sock.settimeout(5.0)
    print(f"[*] Listening for CyberReporting beacon on UDP port {BEACON_PORT}...")

    while True:
        STATUS = "SEARCHING"
        try:
            data, _ = udp_sock.recvfrom(256)
            msg = data.decode().strip()
        except socket.timeout:
            continue
        except Exception as e:
            print(f"[-] Discovery error: {e}")
            time.sleep(1)
            continue

        if not msg.startswith("CYR_HOST|"):
            continue

        parts = msg.split("|")
        if len(parts) != 4:
            continue

        _, server_ip, c2_port_str, reporter_port_str = parts
        try:
            c2_port       = int(c2_port_str)
            reporter_port = int(reporter_port_str)
        except ValueError:
            continue

        REPORTER_ENDPOINT = f"http://{server_ip}:{reporter_port}/api/ddos"
        DISCOVERED_HOST   = server_ip
        print(f"[+] Discovered C2 server at {server_ip}:{c2_port}")
        print(f"[+] Reporter endpoint: {REPORTER_ENDPOINT}")

        try:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.connect((server_ip, c2_port))
            STATUS = "CONNECTED"
            print(f"[+] Connected to controller at {server_ip}:{c2_port}")
            _handle_commands(tcp_sock)
        except Exception as e:
            print(f"[-] TCP connection failed: {e}")
            REPORTER_ENDPOINT = None
            DISCOVERED_HOST   = None
            STATUS            = "DISCONNECTED"


def start():
    print("[!] This script is for authorized research use only.")
    print("[!] By proceeding, you confirm you have permission to participate.")
    if _HEADLESS:
        pass  # headless mode: auto-consent
    else:
        try:
            _ans = input("Do you consent to participate? (yes/no): ")
        except EOFError:
            _ans = "yes"  # auto-consent when run from the launcher
        if _ans.strip().lower() not in ("yes", "y"):
            import sys; sys.exit(0)
    threading.Thread(target=_heartbeat_loop, daemon=True).start()
    discover_and_connect()


if __name__ == "__main__":
    start()
