"""
Shared LAN interface selection for SentinelArc.

A wired LAN interface is one that:
  1. has a private IPv4 address (192.168/16, 10/8, 172.16/12), and
  2. does NOT match Wi-Fi or virtual-adapter description keywords.

Excluding virtual adapters (VMware/VirtualBox/Hyper-V/WSL/loopback) is what
keeps the beacon and node registry from latching onto host-side virtual IPs
such as 192.168.226.1.
"""
import ipaddress

_WIFI_KEYWORDS = {
    'wi-fi', 'wifi', 'wireless', 'wlan', '802.11', 'airport', 'wi_fi',
}
_VIRTUAL_KEYWORDS = {
    'vmware', 'vmnet', 'virtualbox', 'vbox', 'vethernet', 'hyper-v',
    'hyperv', 'wsl', 'loopback', 'docker', 'tailscale', 'tap-windows',
}
_PRIVATE_NETS = [
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
]


def _is_private(ip: str) -> bool:
    try:
        return any(ipaddress.ip_address(ip) in n for n in _PRIVATE_NETS)
    except ValueError:
        return False


def _iface_desc(iface: str) -> str:
    try:
        from scapy.all import conf
        obj = conf.ifaces.get(iface)
        return (getattr(obj, 'description', '') or
                getattr(obj, 'name', '') or '').lower()
    except Exception:
        return ''


def classify_interfaces():
    """Return (wired, all_private) as lists of (iface_name, ip) tuples.

    'wired' excludes Wi-Fi and virtual adapters; 'all_private' is every
    interface with a private IPv4 (used only as a fallback).
    """
    from scapy.all import get_if_list, get_if_addr
    wired, all_private = [], []
    for iface in get_if_list():
        try:
            ip = get_if_addr(iface)
            if not ip or ip == '0.0.0.0' or not _is_private(ip):
                continue
            all_private.append((iface, ip))
            desc = _iface_desc(iface)
            if any(kw in desc for kw in _WIFI_KEYWORDS):
                continue
            if any(kw in desc for kw in _VIRTUAL_KEYWORDS):
                continue
            wired.append((iface, ip))
        except Exception:
            continue
    return wired, all_private


def get_lan_interfaces(log=print):
    """Interface names to sniff on: wired LAN first, then any private,
    then all non-loopback as a last resort."""
    wired, all_private = classify_interfaces()
    for iface, ip in wired:
        log(f'[IFACE] Wired LAN: {iface} ({ip})')
    if wired:
        return [i for i, _ in wired]
    if all_private:
        log('[IFACE] No wired found. Using all private.')
        return [i for i, _ in all_private]
    from scapy.all import get_if_list
    fallback = [i for i in get_if_list() if 'loopback' not in i.lower()]
    log(f'[IFACE] Fallback: {fallback}')
    return fallback


def get_wired_lan_ip() -> str:
    """First wired-LAN private IP (Wi-Fi and virtual adapters excluded)."""
    wired, _ = classify_interfaces()
    if wired:
        return wired[0][1]
    return ''


# ── Active-path detection (find what is ACTUALLY in use, no hardcoding) ─────────

# A connect() on a UDP socket performs no I/O; it only makes the OS pick the
# source IP it would route a packet through. That is the interface genuinely in
# use right now, independent of adapter names or keyword guesses.
_ROUTE_PROBE = ('8.8.8.8', 80)


def get_primary_ip() -> str:
    """The local IPv4 the OS would use for outbound traffic right now, i.e. the
    interface actually in use. Sends no packets. Returns '' on failure."""
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(_ROUTE_PROBE)
            ip = s.getsockname()[0]
        return ip if ip and ip != '0.0.0.0' else ''
    except Exception:
        return ''


def get_active_interface() -> str:
    """scapy interface name that currently owns the primary (active) IP."""
    ip = get_primary_ip()
    if not ip:
        return ''
    try:
        from scapy.all import get_if_list, get_if_addr
        for iface in get_if_list():
            try:
                if get_if_addr(iface) == ip:
                    return iface
            except Exception:
                continue
    except Exception:
        pass
    return ''


def get_prefix_for_ip(ip: str) -> int:
    """Real subnet prefix length for `ip`, read live from the OS instead of
    assuming /24. Falls back to 24 only if it cannot be determined."""
    if not ip:
        return 24
    try:
        import subprocess, re
        r = subprocess.run(
            ['netsh', 'interface', 'ipv4', 'show', 'addresses'],
            capture_output=True, text=True,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        lines = r.stdout.splitlines()
        for i, ln in enumerate(lines):
            if ip in ln:
                for k in range(i, min(i + 6, len(lines))):
                    m = re.search(r'/(\d+)', lines[k])
                    if m:
                        return int(m.group(1))
    except Exception:
        pass
    return 24


def get_sniff_interfaces(log=print):
    """Interfaces to capture on, guaranteeing the active interface is included.

    Starts from the LAN selection (wired-first), then makes sure whatever
    interface is carrying live traffic right now is in the list, so detection
    never misses the interface actually in use even if heuristics would skip it.
    """
    ifaces = list(get_lan_interfaces(log))
    active = get_active_interface()
    if active and active not in ifaces:
        log(f'[IFACE] Adding active interface to capture set: {active}')
        ifaces.insert(0, active)
    return ifaces
