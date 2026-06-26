import socket
import threading
import time
import sys
import sys as _sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "detection"))
import firewall
import netutil

import os as _os
_HEADLESS = _os.environ.get("SENTINELARC_HEADLESS") == "1"

# ---------------------------------------------------------------------------
# PUBLIC PORTFOLIO BUILD - OFFENSIVE CODE NEUTRALIZED
# Discovery and auto-whitelist below are defensive and preserved. Connected
# nodes generate NO attack traffic in this build (see c2/client.py), so the
# attack-command path is inert. The interactive manual attack launcher in the
# menu is disabled.
# ---------------------------------------------------------------------------

HOST = "0.0.0.0"
PORT = 9999
client_map: dict = {}       # conn -> ip
client_connected: dict = {} # ip -> connected_at string
lock = threading.Lock()

BEACON_PORT = 9998
SYNC_PORT   = 9997


def _broadcast_udp(message: str):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(message.encode(), ("255.255.255.255", SYNC_PORT))
    except Exception:
        pass


def _on_client_connect(conn: socket.socket, ip: str):
    with lock:
        client_map[conn] = ip
        client_connected[ip] = datetime.now(timezone.utc).strftime("%H:%M:%S")
    firewall.add_to_whitelist(ip)
    _broadcast_udp(f"CYR_WHITELIST_ADD|{ip}")
    print(f"[*] Auto-whitelisted client: {ip}")


def _on_client_disconnect(conn: socket.socket):
    with lock:
        ip = client_map.pop(conn, None)
        if ip is not None:
            client_connected.pop(ip, None)
    if ip is not None:
        firewall.remove_from_whitelist(ip)
        _broadcast_udp(f"CYR_WHITELIST_REMOVE|{ip}")
        print(f"[*] Auto-removed from whitelist: {ip}")
    try:
        conn.close()
    except Exception:
        pass


def handle_client(conn: socket.socket, addr):
    print(f"[+] Connected: {addr}")
    while True:
        try:
            data = conn.recv(1024)
            if not data:
                break
        except Exception:
            break
    _on_client_disconnect(conn)


def broadcast(message: str):
    with lock:
        for conn in list(client_map):
            try:
                conn.send(message.encode())
            except Exception:
                threading.Thread(target=_on_client_disconnect, args=(conn,), daemon=True).start()


def send_attack(target_ip: str, port: int, attack_type: str, duration: int = 0):
    command = f"START|{target_ip}|{port}|{attack_type}"
    broadcast(command)
    print(f"[*] Attack broadcast sent: {attack_type} -> {target_ip}:{port}")
    if duration > 0:
        threading.Timer(duration, lambda: (broadcast("STOP"), print("[*] Auto-stop sent."))).start()


def _get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _get_wired_lan_ip():
    """First wired LAN IP (excludes Wi-Fi and virtual adapters)."""
    return netutil.get_wired_lan_ip()


def _beacon_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    # Prefer the wired LAN IP; fall back to the default outbound IP.
    # Re-resolved every cycle so that switching networks (or a DHCP lease
    # change) is advertised to nodes instead of beaconing a stale IP.
    last_ip = None
    while True:
        try:
            lan_ip = _get_wired_lan_ip() or _get_local_ip()
            if lan_ip != last_ip:
                last_ip = lan_ip
                print(f"[*] Beacon advertising host IP: {lan_ip}")
            payload = f"CYR_HOST|{lan_ip}|9999|5001".encode()
            sock.sendto(payload, ("255.255.255.255", BEACON_PORT))
        except Exception:
            pass
        time.sleep(2)


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[*] Server listening on port {PORT}")
    print("[*] Waiting for clients to connect...")

    threading.Thread(target=_beacon_loop,   daemon=True).start()
    threading.Thread(target=accept_clients, args=(server,), daemon=True).start()

    if _sys.stdin.isatty():
        while True:
            if _HEADLESS:
                __import__('time').sleep(2)
                continue
            if not __import__('sys').stdin.isatty():
                __import__('time').sleep(2); continue
            print("\n[MENU]")
            print("  1. Show connected clients")
            print("  2. Start attack")
            print("  3. Stop attack")
            print("  4. Exit")
            try:
                choice = input("Select: ").strip()
            except EOFError:
                import time as _t; _t.sleep(0.5)
                continue

            if choice == "1":
                with lock:
                    print(f"[*] Connected clients: {len(client_map)}")

            elif choice == "2":
                # NEUTRALIZED in the public build: the manual attack launcher has
                # been disabled. Nodes generate no traffic in this build (see
                # c2/client.py); the simulator/ folder demonstrates the flow safely.
                print("[disabled] Manual attack launch is removed in this public build.")

            elif choice == "3":
                broadcast("STOP")
                print("[*] Stop command sent.")

            elif choice == "4":
                broadcast("EXIT")
                break
    else:
        try:
            while True:
                import time as _time
                _time.sleep(1)
        except (KeyboardInterrupt, SystemExit):
            pass


def accept_clients(server: socket.socket):
    while True:
        try:
            conn, addr = server.accept()
            ip = addr[0]
            _on_client_connect(conn, ip)
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
        except Exception:
            break


if __name__ == "__main__":
    main()
