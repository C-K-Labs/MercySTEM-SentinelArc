"""
ScrubGate diversion agent - host-cooperative, non-spoofing traffic diversion.

This runs on a protected host. Unlike ARP/route hijacking (which impersonates a
victim and is fragile + unlawful), this host *voluntarily* narrows who may reach
its protected service: during an attack it accepts inbound to that service port
ONLY from the ScrubGate node, so clean traffic must arrive via the scrubber and
direct attackers are dropped at the host. No spoofing, no OS routing surgery.

Mechanism (Windows): a single inbound firewall BLOCK rule on the protected TCP
port whose RemoteIP covers every address EXCEPT the ScrubGate IP. Because
Windows evaluates block rules ahead of allow rules, excluding ScrubGate from the
block is what keeps the scrubber's relayed traffic flowing. Reverting is just a
rule delete, so general connectivity is never at risk.

Safety:
  - Only the one service port is ever scoped; the rest of the host is untouched.
  - A watchdog auto-reverts if the controller goes silent, so the host can never
    get stranded behind a dead scrubber.
  - atexit + signal handlers guarantee the rule is removed on any exit.

Control plane: listens on a UDP port for CYR_DIVERT / CYR_UNDIVERT from the
detection server. CYR_DIVERT also acts as a keepalive that feeds the watchdog.
"""
import atexit
import json
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

CONFIG_PATH = Path(__file__).parent / "config.json"

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _load_agent_cfg() -> dict:
    cfg = {}
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                cfg = json.load(f).get("agent", {})
        except Exception:
            cfg = {}
    cfg.setdefault("protected_port", 5001)
    cfg.setdefault("scrubgate_ip", "127.0.0.1")
    cfg.setdefault("control_port", 9994)
    cfg.setdefault("watchdog_timeout_sec", 30)
    cfg.setdefault("status_report_url", "")
    return cfg


CFG          = _load_agent_cfg()
PORT         = int(CFG["protected_port"])
CONTROL_PORT = int(CFG["control_port"])
WATCHDOG     = float(CFG["watchdog_timeout_sec"])
REPORT_URL   = CFG["status_report_url"]
RULE_NAME    = f"CYR_Divert_{PORT}"

# ── State ───────────────────────────────────────────────────────────────────────
_diverted        = False
_active_sg_ip    = None
_last_signal_ts  = 0.0
_running         = True
_lock            = threading.Lock()


# ── IPv4 helpers (build the "everyone except ScrubGate" range list) ─────────────

def _ip_to_int(ip: str) -> int:
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def _int_to_ip(n: int) -> str:
    return f"{(n >> 24) & 255}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"


def _except_ranges(ip: str) -> str:
    """Every IPv4 address except `ip`, as netsh-style comma-separated ranges."""
    n = _ip_to_int(ip)
    parts = []
    if n > 0:
        parts.append(f"0.0.0.0-{_int_to_ip(n - 1)}")
    if n < 0xFFFFFFFF:
        parts.append(f"{_int_to_ip(n + 1)}-255.255.255.255")
    return ",".join(parts)


# ── Firewall scoping ────────────────────────────────────────────────────────────

def _run(cmd: list) -> bool:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                           creationflags=_NO_WINDOW)
        return r.returncode == 0
    except Exception:
        return False


def _enable_divert(sg_ip: str) -> bool:
    if sys.platform != "win32":
        print("[agent] Divert is Windows-only; signal ignored.")
        return False
    remoteip = _except_ranges(sg_ip)
    # Replace any stale rule first so re-divert with a new gate IP is clean.
    _run(["netsh", "advfirewall", "firewall", "delete", "rule",
          f"name={RULE_NAME}"])
    ok = _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={RULE_NAME}", "dir=in", "action=block",
        "protocol=TCP", f"localport={PORT}", f"remoteip={remoteip}",
    ])
    if ok:
        print(f"[agent] DIVERTED: port {PORT} now accepts only {sg_ip}")
    else:
        print("[agent] Failed to apply divert rule (admin required?)")
    return ok


def _disable_divert():
    if sys.platform != "win32":
        return
    _run(["netsh", "advfirewall", "firewall", "delete", "rule",
          f"name={RULE_NAME}"])
    print(f"[agent] UNDIVERTED: port {PORT} open to all again")


def _set_diverted(state: bool, sg_ip: str = None):
    global _diverted, _active_sg_ip
    with _lock:
        if state and not _diverted:
            if _enable_divert(sg_ip):
                _diverted = True
                _active_sg_ip = sg_ip
        elif state and _diverted and sg_ip and sg_ip != _active_sg_ip:
            # Gate IP changed mid-attack - re-apply with the new exclusion.
            if _enable_divert(sg_ip):
                _active_sg_ip = sg_ip
        elif not state and _diverted:
            _disable_divert()
            _diverted = False
            _active_sg_ip = None


def _cleanup():
    """Always remove the rule on exit so the host is never left scoped."""
    global _running
    _running = False
    try:
        _disable_divert()
    except Exception:
        pass


# ── Control plane ───────────────────────────────────────────────────────────────

def _control_listener():
    global _last_signal_ts
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", CONTROL_PORT))
    except Exception as e:
        print(f"[agent] Cannot bind control port {CONTROL_PORT}: {e}")
        return
    sock.settimeout(1.0)
    print(f"[agent] Listening for divert signals on UDP {CONTROL_PORT}")
    while _running:
        try:
            data, addr = sock.recvfrom(256)
        except socket.timeout:
            continue
        except Exception:
            continue
        msg = data.decode(errors="ignore").strip()
        parts = msg.split("|")
        cmd = parts[0]
        if cmd == "CYR_DIVERT":
            # Optional explicit gate IP; otherwise default to the sender.
            sg_ip = parts[1] if len(parts) > 1 and parts[1] else \
                    (CFG["scrubgate_ip"] or addr[0])
            _last_signal_ts = time.monotonic()
            _set_diverted(True, sg_ip)
        elif cmd == "CYR_UNDIVERT":
            _set_diverted(False)


def _watchdog_loop():
    """Auto-revert if the controller goes silent while diverted, so a dead
    scrubber can never strand this host."""
    while _running:
        time.sleep(2)
        if _diverted and (time.monotonic() - _last_signal_ts) > WATCHDOG:
            print("[agent] Watchdog: controller silent -> auto-undivert")
            _set_diverted(False)


def _status_loop():
    while _running:
        time.sleep(3)
        if not REPORT_URL:
            continue
        payload = {
            "diverted":     _diverted,
            "protected_port": PORT,
            "scrubgate_ip": _active_sg_ip,
            "ts":           time.time(),
        }
        try:
            req = urllib.request.Request(
                REPORT_URL, data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=2).read()
        except Exception:
            pass


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    print("=" * 60)
    print("  ScrubGate Diversion Agent")
    print("=" * 60)
    atexit.register(_cleanup)
    for s in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None)):
        if s is not None:
            try:
                signal.signal(s, lambda *_: (_cleanup(), sys.exit(0)))
            except (ValueError, OSError):
                pass
    threading.Thread(target=_control_listener, daemon=True).start()
    threading.Thread(target=_watchdog_loop,    daemon=True).start()
    threading.Thread(target=_status_loop,      daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _cleanup()


if __name__ == "__main__":
    main()
