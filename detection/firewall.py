import ipaddress as _ipaddress
import json
import platform
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import sys as _sys
_NO_WIN = __import__('subprocess').CREATE_NO_WINDOW \
          if _sys.platform == "win32" else 0

LOG_PATH = Path(__file__).parent / "block_log.json"

# Static whitelist: permanent, user-managed, persisted to its own file.
# Live whitelist is runtime-only (in-memory) and has no file.
STATIC_WL_PATH = Path(__file__).parent / "static_whitelist.json"

_log_lock    = threading.Lock()
_config_lock = threading.Lock()


def _get_config_path() -> Path:
    exe_dir  = Path(sys.executable).parent
    external = exe_dir / "config.json"
    if not external.exists() and hasattr(sys, "_MEIPASS"):
        bundled = Path(sys._MEIPASS) / "detection" / "config.json"
        if bundled.exists():
            shutil.copy(bundled, external)
    if external.exists():
        return external
    return Path(__file__).parent / "config.json"


def _load_config() -> dict:
    path = _get_config_path()
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return {}
    return {}


def _save_config(config: dict):
    with open(_get_config_path(), "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)


def _get_whitelist() -> list:
    return _load_config().get("whitelist", [])


def get_whitelist() -> list:
    return _load_config().get("whitelist", [])


# ── Static whitelist (permanent, user-managed) ─────────────────────

def _load_static_wl() -> list:
    if STATIC_WL_PATH.exists():
        try:
            with open(STATIC_WL_PATH, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []
    return []


def _save_static_wl(entries: list):
    with open(STATIC_WL_PATH, 'w', encoding="utf-8") as f:
        json.dump(entries, f, indent=2)


def get_static_whitelist() -> list:
    return _load_static_wl()


def add_to_static_whitelist(entry: str) -> bool:
    entries = _load_static_wl()
    if entry not in entries:
        entries.append(entry)
        _save_static_wl(entries)
    return True


def remove_from_static_whitelist(entry: str) -> bool:
    entries = _load_static_wl()
    if entry in entries:
        entries.remove(entry)
        _save_static_wl(entries)
        return True
    return False


# ── Live whitelist (runtime-only, auto-managed for C2 nodes) ───────

_live_whitelist: set = set()   # no file, memory only


def clear_live_whitelist():
    """Called on server start to clear leftover entries from the prior session."""
    global _live_whitelist
    _live_whitelist = set()


def get_live_whitelist() -> list:
    return sorted(_live_whitelist)


def add_to_live_whitelist(ip: str):
    _live_whitelist.add(ip)


def remove_from_live_whitelist(ip: str):
    _live_whitelist.discard(ip)


def add_to_whitelist(ip: str) -> bool:
    add_to_live_whitelist(ip)
    return True


def remove_from_whitelist(ip: str) -> bool:
    remove_from_live_whitelist(ip)
    return True


def is_whitelisted(ip: str) -> bool:
    """Return True if ip is in either the static or the live whitelist."""
    try:
        ip_obj = _ipaddress.ip_address(ip)
    except ValueError:
        return False

    # Live list (plain IPs)
    if ip in _live_whitelist:
        return True

    # Static list (IP or CIDR)
    for entry in _load_static_wl():
        entry = str(entry).strip()
        if not entry:
            continue
        try:
            if '/' in entry:
                if ip_obj in _ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if ip_obj == _ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def _load_log() -> list:
    if LOG_PATH.exists():
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return []
    return []


def _save_log(entries: list):
    with open(LOG_PATH, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)


def _get_os() -> str:
    return platform.system()


def _run(cmd: list) -> bool:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                                creationflags=_NO_WIN)
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def _add_firewall_rule(ip: str) -> bool:
    os_name = _get_os()
    if os_name == "Windows":
        return _run([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=CyberReporting_Block_{ip}",
            "dir=in", "action=block",
            f"remoteip={ip}"
        ])
    elif os_name == "Darwin":
        rule = f"block in quick from {ip} to any\n"
        try:
            proc = subprocess.run(
                ["pfctl", "-a", "cyberreporting", "-f", "-"],
                input=rule, text=True, capture_output=True, timeout=10,
                creationflags=_NO_WIN
            )
            return proc.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    elif os_name == "Linux":
        return _run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
    return False


def _remove_firewall_rule(ip: str) -> bool:
    os_name = _get_os()
    if os_name == "Windows":
        return _run([
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name=CyberReporting_Block_{ip}"
        ])
    elif os_name == "Darwin":
        try:
            proc = subprocess.run(
                ["pfctl", "-a", "cyberreporting", "-sr"],
                capture_output=True, text=True, timeout=10,
                creationflags=_NO_WIN
            )
            existing = proc.stdout if proc.returncode == 0 else ""
            new_rules = "\n".join(
                line for line in existing.splitlines()
                if ip not in line
            )
            reload_proc = subprocess.run(
                ["pfctl", "-a", "cyberreporting", "-f", "-"],
                input=new_rules, text=True, capture_output=True, timeout=10,
                creationflags=_NO_WIN
            )
            return reload_proc.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    elif os_name == "Linux":
        return _run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
    return False


def block(ip: str, duration: int = 86400, reason: str = "", counterattack_executed: bool = False) -> bool:
    if is_whitelisted(ip):
        return False

    now = datetime.now(timezone.utc)
    expiry_ts = now.timestamp() + duration

    with _log_lock:
        entries = _load_log()
        for entry in entries:
            if entry["ip"] == ip and entry["unblock_time"] is None:
                return False

        if not _add_firewall_rule(ip):
            return False

        entries.append({
            "ip": ip,
            "block_time": now.isoformat(),
            "expiry_time": datetime.fromtimestamp(expiry_ts, tz=timezone.utc).isoformat(),
            "unblock_time": None,
            "reason": reason,
            "counterattack_executed": counterattack_executed
        })
        _save_log(entries)

    return True


def unblock(ip: str) -> bool:
    with _log_lock:
        entries = _load_log()
        now = datetime.now(timezone.utc).isoformat()
        updated = False
        for entry in entries:
            if entry["ip"] == ip and entry["unblock_time"] is None:
                _remove_firewall_rule(ip)
                entry["unblock_time"] = now
                updated = True
                break
        if updated:
            _save_log(entries)
    return updated


def list_blocked() -> list:
    entries = _load_log()
    now = datetime.now(timezone.utc)
    result = []
    for entry in entries:
        if entry["unblock_time"] is None:
            expiry = datetime.fromisoformat(entry["expiry_time"])
            if expiry > now:
                result.append(entry["ip"])
    return result


def is_blocked(ip: str) -> bool:
    return ip in list_blocked()


def mark_counterattack_executed(ip: str) -> bool:
    with _log_lock:
        entries = _load_log()
        for entry in reversed(entries):
            if entry["ip"] == ip and entry["unblock_time"] is None:
                entry["counterattack_executed"] = True
                _save_log(entries)
                return True
    return False


def auto_expire_check(interval: int = 30):
    while True:
        try:
            with _log_lock:
                entries = _load_log()
                now = datetime.now(timezone.utc)
                changed = False
                for entry in entries:
                    if entry["unblock_time"] is None:
                        expiry = datetime.fromisoformat(entry["expiry_time"])
                        if expiry <= now:
                            _remove_firewall_rule(entry["ip"])
                            entry["unblock_time"] = now.isoformat()
                            changed = True
                if changed:
                    _save_log(entries)
        except Exception:
            pass
        time.sleep(interval)
