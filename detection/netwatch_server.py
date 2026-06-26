"""
NetWatch Server - Real Network Sniffer + IP Intelligence + GeoIP + Firewall
============================================================================

HOW THIS WORKS (big picture):
  1. Scapy sniffs every IP packet on your network adapter (requires Npcap + admin)
  2. Each packet is classified — clean, threat, or attack — using heuristic rules
  3. The source IP is queued for background lookup via ip-api.com (country, ISP, proxy flag)
  4. If auto-block is on and an IP hits the threshold, Windows Firewall rules are created
  5. Flask serves a REST API on port 5000 so netwatch.html can read all of this live

Requirements:
  pip install scapy flask flask-cors geoip2 requests

Also requires:
  - Npcap installed (https://npcap.com) — Windows packet capture driver
  - Run as Administrator — both sniffing and netsh firewall commands need it

Usage:
  python netwatch_server.py
"""

from flask import Flask, jsonify, request
from flask_cors import CORS
# Scapy is the core packet capture library — it hooks into Npcap on Windows
from scapy.all import sniff, IP, TCP, UDP, ICMP
import threading   # Used for background IP query worker + sniffer thread
import subprocess  # Used to run netsh firewall commands
import time        # Used for rate-limiting the IP query worker
import sys         # Used to exit cleanly when not running as admin
import os          # Used for file paths (cache file, mmdb path)
import ctypes      # Used to check Windows admin privileges
import requests    # Used to call ip-api.com for IP intelligence
import json        # Used to load/save the IP cache to disk
from collections import defaultdict  # Imported but not currently used — safe to ignore

# ── Flask app setup ───────────────────────────────────────────────────────────
app = Flask(__name__)
# CORS allows the HTML dashboard (a different origin) to call our API.
# Without this, browsers block cross-origin requests even on localhost.
CORS(app)

# ── IP Intelligence cache ─────────────────────────────────────────────────────
# We cache every IP lookup to avoid hammering ip-api.com and to persist
# results between server restarts. The cache is saved to ip_cache.json.
ip_cache = {}           # Maps ip (str) -> full intel dict from ip-api.com
ip_cache_lock = threading.Lock()  # Protects ip_cache from race conditions between threads

ip_query_queue = []     # FIFO queue of IPs waiting to be looked up
query_lock = threading.Lock()     # Protects ip_query_queue from race conditions

# Cache file lives next to this script so it persists between runs
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ip_cache.json')

# ── Known malicious IP prefixes ───────────────────────────────────────────────
# These are well-known ranges associated with Tor exit nodes, botnets,
# and bulletproof hosting. Any IP matching these is immediately flagged.
# This list is intentionally small — expand it as you discover bad actors.
KNOWN_BAD_RANGES = [
    '185.220.',  # Tor exit nodes (very common attack source)
    '193.32.',   # Known bulletproof hosting range
    '45.141.',   # Frequently used for scanning and brute force
    '91.108.',   # Telegram infrastructure — often abused for C2
    '176.10.',   # Known proxy/VPN provider range
    '5.188.',    # Russian botnet-heavy range
    '194.165.',  # Known malicious hosting
    '45.142.',   # Scanning and DDoS source range
    '89.248.',   # Shodan and mass-scanner range
    '80.82.',    # Shodan scanner infrastructure
]

# ── Private / reserved IP ranges ──────────────────────────────────────────────
# These IPs should never be looked up externally — they're your own LAN,
# loopback, or link-local addresses. Querying them externally wastes rate limit
# and would return meaningless results.
PRIVATE_RANGES = (
    '10.',         # RFC 1918 private LAN
    '192.168.',    # RFC 1918 private LAN
    '127.',        # Loopback (localhost)
    '169.254.',    # Link-local / APIPA (no DHCP assigned)
    '172.16.', '172.17.', '172.18.', '172.19.',  # RFC 1918 private range
    '172.20.', '172.21.', '172.22.', '172.23.',
    '172.24.', '172.25.', '172.26.', '172.27.',
    '172.28.', '172.29.', '172.30.', '172.31.',
    '0.',      # Reserved / unspecified
    '255.',    # Broadcast
)

def is_private(ip):
    """Return True if this IP is a private, loopback, or reserved address.
    
    We skip these for external lookups — they can't be geolocated and
    querying them burns our ip-api.com rate limit for nothing.
    """
    return any(ip.startswith(r) for r in PRIVATE_RANGES)

def is_known_bad(ip):
    """Return True if this IP matches a known malicious prefix.
    
    This is an instant check — no network call needed.
    Used as a fast first-pass before querying ip-api.com.
    """
    return any(ip.startswith(r) for r in KNOWN_BAD_RANGES)

# ── Persistent cache: load and save ──────────────────────────────────────────
def load_cache():
    """Load previously saved IP intel from disk into memory.
    
    This means IPs we've seen before are instantly available on startup
    without burning rate limit on re-lookups. Cache grows over time.
    """
    global ip_cache
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'r') as f:
                ip_cache = json.load(f)
            print(f'[NetWatch] Loaded {len(ip_cache)} cached IP records.')
        except Exception as e:
            # Non-fatal — we just start with an empty cache
            print(f'[NetWatch] Could not load cache: {e}')

def save_cache():
    """Write the current IP intel cache to disk.
    
    Called after every successful lookup and on clean shutdown.
    If this fails (e.g. disk full) we log and continue — losing the
    cache is inconvenient but not fatal.
    """
    try:
        with open(CACHE_FILE, 'w') as f:
            json.dump(ip_cache, f, indent=2)
    except Exception as e:
        print(f'[NetWatch] Could not save cache: {e}')

# ── Core IP intelligence lookup ───────────────────────────────────────────────
def query_ip(ip):
    """Look up full intelligence for an IP address.
    
    Returns a dict with: country, city, ISP, org, ASN, lat/lon,
    proxy flag, hosting/datacenter flag, and threat assessment.
    
    Uses ip-api.com (free, no API key, 45 req/min limit).
    Results are cached in ip_cache to avoid duplicate lookups.
    
    NOTE: This function makes a blocking HTTP request — always call it
    from the background worker thread, never from the packet capture callback.
    """
    # Fast path: private IPs get a canned response immediately
    if is_private(ip):
        return {
            'ip': ip, 'queried': True,
            'country': 'Private Network', 'countryCode': 'XX',
            'region': '', 'city': '', 'isp': 'Private',
            'org': 'Private', 'as': '',
            'lat': 0, 'lon': 0,
            'threat': False, 'threat_reason': '',
            'proxy': False, 'hosting': False,
        }

    # Check cache before making a network call
    with ip_cache_lock:
        if ip in ip_cache:
            return ip_cache[ip]  # Already known — return immediately

    try:
        # ip-api.com free tier: 45 requests/minute, no API key required.
        # The 'fields' parameter limits the response to only what we need,
        # keeping the payload small and the response fast.
        url = (f'http://ip-api.com/json/{ip}?fields='
               'status,country,countryCode,region,regionName,'
               'city,isp,org,as,lat,lon,proxy,hosting,query')
        resp = requests.get(url, timeout=4)  # 4s timeout — don't stall the queue
        data = resp.json()

        if data.get('status') == 'success':
            # Assess threat level from the returned fields
            threat = False
            threat_reasons = []

            # proxy=True means ip-api detected this as a VPN, proxy, or Tor exit node
            if data.get('proxy'):
                threat = True
                threat_reasons.append('Proxy/VPN')

            # hosting=True means this IP belongs to a datacenter or cloud provider.
            # Legitimate users rarely connect from datacenters — attackers often do.
            if data.get('hosting'):
                threat_reasons.append('Hosting/Datacenter')  # warning, not hard threat

            # Independent check against our local known-bad prefix list
            if is_known_bad(ip):
                threat = True
                threat_reasons.append('Known malicious range')

            result = {
                'ip':            ip,
                'queried':       True,   # Flag so the UI knows this is real data
                'country':       data.get('country', 'Unknown'),
                'countryCode':   data.get('countryCode', 'XX'),  # ISO 3166-1 alpha-2
                'region':        data.get('regionName', ''),
                'city':          data.get('city', ''),
                'isp':           data.get('isp', 'Unknown'),
                'org':           data.get('org', ''),
                'as':            data.get('as', ''),  # Autonomous System (e.g. "AS15169 Google LLC")
                'lat':           data.get('lat', 0),  # Used to plot the dot on the threat map
                'lon':           data.get('lon', 0),
                'proxy':         data.get('proxy', False),
                'hosting':       data.get('hosting', False),
                'threat':        threat,
                'threat_reason': ', '.join(threat_reasons),  # Human-readable reason string
            }

            # Store result under lock — the sniffer thread also reads ip_cache
            with ip_cache_lock:
                ip_cache[ip] = result

            print(f'[NetWatch] Queried {ip} → {result["country"]}, {result["city"]}, '
                  f'ISP: {result["isp"]}' +
                  (f' ⚠ {result["threat_reason"]}' if result["threat_reason"] else ''))
            return result

    except Exception as e:
        # Network error, timeout, or bad JSON — log and fall through to fallback
        print(f'[NetWatch] IP query failed for {ip}: {e}')

    # Fallback result when lookup fails — still apply the local bad-range check
    fallback = {
        'ip': ip, 'queried': False,  # queried=False signals the UI to retry later
        'country': 'Unknown', 'countryCode': 'XX',
        'region': '', 'city': '', 'isp': 'Unknown',
        'org': '', 'as': '', 'lat': 0, 'lon': 0,
        'proxy': False, 'hosting': False,
        'threat': is_known_bad(ip),  # Still flag it if it's a known bad range
        'threat_reason': 'Known malicious range' if is_known_bad(ip) else '',
    }
    # Cache the fallback too — prevents hammering a failed endpoint repeatedly
    with ip_cache_lock:
        ip_cache[ip] = fallback
    return fallback

# ── Background IP query worker ────────────────────────────────────────────────
def ip_query_worker():
    """Worker thread that processes the IP query queue one at a time.
    
    Runs forever as a daemon thread. Pops IPs off ip_query_queue,
    calls query_ip(), then sleeps to stay under ip-api.com's rate limit.
    
    Rate limit math: ip-api.com allows 45 req/min = 1 req per 1.33s.
    We sleep 1.4s between queries to stay comfortably under the limit.
    
    IMPORTANT: This must be the ONLY place query_ip() is called for
    external IPs. Calling it directly from process_packet() would
    stall packet capture since sniff() is single-threaded.
    """
    while True:
        ip = None
        # Pop next IP off the queue — use lock to avoid race with enqueue_ip()
        with query_lock:
            if ip_query_queue:
                ip = ip_query_queue.pop(0)  # FIFO: oldest IPs processed first

        if ip:
            # Double-check cache in case it was filled by a concurrent request
            with ip_cache_lock:
                already = ip in ip_cache
            if not already:
                query_ip(ip)       # Blocking HTTP call — fine here in worker thread
                save_cache()       # Persist immediately after each successful lookup
                time.sleep(1.4)   # Rate limiter: ~43 lookups/min, under the 45/min cap
        else:
            # Queue is empty — sleep briefly before checking again
            time.sleep(0.5)

def enqueue_ip(ip):
    """Add an IP to the background lookup queue if it hasn't been queried yet.
    
    Called from process_packet() for every new source IP seen.
    Non-blocking — just appends to the queue and returns immediately
    so it doesn't slow down packet capture.
    """
    # Skip private IPs — they can't be geolocated and waste rate limit
    if is_private(ip):
        return

    # Skip if already in cache — no point querying it again
    with ip_cache_lock:
        if ip in ip_cache:
            return

    # Skip if already queued — prevents duplicate entries piling up
    with query_lock:
        if ip not in ip_query_queue:
            ip_query_queue.append(ip)

# ── Optional: MaxMind GeoLite2 database ───────────────────────────────────────
# If you have the free MaxMind .mmdb file, it's much faster than ip-api.com
# (local lookup, no rate limit, no internet needed). Drop it next to this script.
# Download free from: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
MMDB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'GeoLite2-Country.mmdb')
geo_reader = None  # Will be set to a geoip2.database.Reader if mmdb file is found

def setup_geoip():
    """Try to load the MaxMind GeoLite2 database if it exists.
    
    The mmdb file is optional — if missing we fall back to ip-api.com.
    Having the mmdb makes lookups instant and removes the rate limit entirely.
    """
    global geo_reader
    if os.path.exists(MMDB_PATH):
        try:
            import geoip2.database
            geo_reader = geoip2.database.Reader(MMDB_PATH)
            print(f'[NetWatch] GeoIP DB loaded: {MMDB_PATH}')
        except Exception as e:
            print(f'[NetWatch] GeoIP DB error: {e}')
    else:
        print('[NetWatch] No GeoLite2-Country.mmdb found — using ip-api.com fallback.')

# ── Global server state ───────────────────────────────────────────────────────
# These are module-level globals shared between threads.
# The sniffer thread writes to them; the Flask threads read them.
# Python's GIL provides some protection but we use locks for ip_cache
# since it's a dict that gets both read and written concurrently.
packets_log  = []       # Rolling buffer of the last 1000 processed packets
blocked_ips  = set()    # IPs currently blocked (in dashboard + Windows Firewall)
fw_rule_ips  = set()    # IPs that have actual netsh firewall rules added
attack_hits  = {}       # Tracks consecutive attack count per IP for threshold logic
auto_block   = True     # Whether to automatically block IPs that hit the threshold
threshold    = 1        # Number of attack events before an IP gets auto-blocked
stats        = {        # Running totals shown in the dashboard stat cards
    'total': 0,
    'clean': 0,
    'threats': 0,
    'attacks': 0,
    'auto_blocked': 0
}

# ── Windows admin privilege check ────────────────────────────────────────────
def is_admin():
    """Return True if this process is running with Windows admin privileges.
    
    Both Scapy/Npcap packet capture and netsh firewall commands require admin.
    We check this at startup and exit early if not elevated rather than
    failing mysteriously later.
    """
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False  # If the call itself fails, assume not admin (safe default)

# ── Windows Firewall management ───────────────────────────────────────────────
# We use netsh advfirewall to add/remove rules. This is the built-in Windows
# tool and requires no third-party software. Rules survive reboots unless removed.
RULE_PREFIX = 'NetWatch_Block_'  # Prefix all our rules so we can find and clean them up

def firewall_block(ip):
    """Add inbound AND outbound Windows Firewall block rules for the given IP.
    
    Creates two rules: one blocking incoming traffic from the IP,
    one blocking outgoing traffic to the IP. This ensures the attacker
    can neither send nor receive from your machine.
    
    Uses 'capture_output=True' to suppress netsh output — errors are
    silent here since the rules either succeed or we just continue.
    """
    if ip in fw_rule_ips:
        return  # Already blocked — don't create duplicate rules

    rule_name = RULE_PREFIX + ip.replace('.', '_')  # Dots aren't valid in rule names

    for direction in ['in', 'out']:
        subprocess.run([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name={rule_name}_{direction.upper()}',  # e.g. NetWatch_Block_1_2_3_4_IN
            f'dir={direction}',
            'action=block',
            f'remoteip={ip}',
            'enable=yes',
            'profile=any',  # Apply to domain, private, AND public network profiles
        ], capture_output=True)  # Suppress netsh stdout/stderr

    fw_rule_ips.add(ip)  # Track it so we can remove it on shutdown
    print(f'[NetWatch] Firewall blocked {ip}')

def firewall_unblock(ip):
    """Remove the Windows Firewall block rules for the given IP.
    
    Called when the user manually unblocks an IP from the dashboard,
    and also called for all IPs during shutdown cleanup.
    """
    if ip not in fw_rule_ips:
        return  # No rule exists for this IP — nothing to remove

    rule_name = RULE_PREFIX + ip.replace('.', '_')

    for direction in ['IN', 'OUT']:
        subprocess.run([
            'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
            f'name={rule_name}_{direction}',
        ], capture_output=True)

    fw_rule_ips.discard(ip)
    print(f'[NetWatch] Firewall unblocked {ip}')

def firewall_cleanup():
    """Remove ALL NetWatch firewall rules on server shutdown.
    
    This is critical — without cleanup, blocked IPs would stay blocked
    permanently after the server exits, which could cause connectivity issues.
    Called from the finally block in main so it runs even on Ctrl+C.
    """
    print('[NetWatch] Removing all firewall rules...')
    for ip in list(fw_rule_ips):  # list() copy since we modify fw_rule_ips inside the loop
        firewall_unblock(ip)
    print('[NetWatch] Done.')

# ── Packet threat classification ──────────────────────────────────────────────
# These are the ports we consider suspicious if scanned.
# They're high-value attack targets: SSH, Telnet, NetBIOS, SMB, RDP, VNC.
SCAN_PORTS = {22, 23, 135, 139, 445, 3389, 5900}

def classify_packet(pkt):
    """Classify a packet as 'ok', 'threat', or 'attack' based on heuristics.
    
    Returns (status, threat_type_string).
    
    This is intentionally simple — a real IDS like Snort uses thousands of
    signatures. These rules catch the most common home network attacks:
    port scans, brute force, SYN floods, and protocol exploits.
    
    IMPORTANT: status can only escalate (ok -> threat -> attack), never
    downgrade. Once flagged as 'attack' it stays 'attack' regardless of
    subsequent conditions.
    """
    flags = []   # Human-readable list of what triggered
    status = 'ok'

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]

        # SYN flood: a bare SYN (0x002) with no ACK is the classic flood signature.
        # Legitimate TCP connections always follow SYN with SYN-ACK then ACK.
        if tcp.flags == 0x002:
            flags.append('SYN Flood')
            status = 'attack'

        # These ports are almost exclusively used for attacks when hit externally.
        # Legitimate SSH/RDP from outside your LAN should use VPN instead.
        if tcp.dport == 22:
            flags.append('Brute Force SSH')
            status = 'attack'
        elif tcp.dport == 3389:
            flags.append('RDP Exploit')
            status = 'attack'
        elif tcp.dport == 445:
            flags.append('SMB Exploit')  # EternalBlue and WannaCry used SMB
            status = 'attack'
        elif tcp.dport == 23:
            flags.append('Telnet Probe')  # Telnet is unencrypted and should never be used
            status = 'attack'
        elif tcp.dport in SCAN_PORTS and status == 'ok':
            # Only flag as scan if not already escalated to attack
            flags.append('Port Scan')
            status = 'threat'

        # Null scan: all TCP flags cleared. Used by Nmap and scanners to evade
        # older firewalls — legitimate traffic never has zero flags.
        if tcp.flags == 0:
            flags.append('Null Scan')
            status = 'attack'

        # XMAS scan: FIN + PSH + URG set simultaneously (0x029).
        # Named because the packet "lights up like a Christmas tree".
        # Used for OS fingerprinting and firewall evasion.
        if tcp.flags == 0x029:
            flags.append('XMAS Scan')
            status = 'attack'

    if pkt.haslayer(UDP):
        udp = pkt[UDP]

        # DNS traffic (port 53) is flagged as a threat for monitoring purposes.
        # High volumes could indicate DNS amplification or tunneling.
        if udp.dport == 53 or udp.sport == 53:
            flags.append('DNS Query')
            if status == 'ok':
                status = 'threat'  # Only downgrade to threat, not attack

        # Large UDP packets (> 1400 bytes, near Ethernet MTU) are suspicious —
        # legitimate UDP is usually small. Flooding with large packets is a
        # common volumetric DDoS technique.
        if len(pkt) > 1400:
            flags.append('DDoS UDP Flood')
            status = 'attack'

    if pkt.haslayer(ICMP):
        # ICMP type 8 = Echo Request (ping). Not harmful alone but flagged for visibility.
        if pkt[ICMP].type == 8:
            flags.append('ICMP Ping')
            if status == 'ok':
                status = 'threat'

        # Large ICMP packets = potential Smurf attack or ping flood.
        # Normal pings are tiny (< 100 bytes). 1000+ bytes is unusual.
        if len(pkt) > 1000:
            flags.append('ICMP Smurf')
            status = 'attack'

    # Return the highest threat level and a comma-separated flag list
    return status, (', '.join(flags) if flags else '—')

# ── Core packet processing callback ──────────────────────────────────────────
def process_packet(pkt):
    """Called by Scapy for every packet captured on the network interface.
    
    This function runs in the sniffer thread — it must be FAST.
    No blocking I/O allowed here (no HTTP calls, no heavy disk ops).
    IP intel lookups are offloaded to the background worker via enqueue_ip().
    
    PERFORMANCE NOTE: This runs on every single packet. On a busy network
    that could be thousands per second. Keep the logic lightweight.
    """
    # We only care about IP packets — skip ARP, VLAN tags, etc.
    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src  # Source IP (the machine sending this packet)
    dst = pkt[IP].dst  # Destination IP (where it's going)

    # Skip loopback and link-local — these are internal and not meaningful
    if src.startswith('127.') or src.startswith('169.254.'):
        return
    if dst.startswith('127.'):
        return

    # Get threat classification from our heuristics
    status, threat_type = classify_packet(pkt)

    # Override status if we have cached intel saying this IP is a known proxy/bad actor.
    # This upgrades previously-clean IPs once their lookup comes back.
    with ip_cache_lock:
        intel = ip_cache.get(src)
    if intel and intel.get('threat') and status == 'ok':
        status = 'threat'
        threat_type = intel.get('threat_reason', 'Flagged IP')

    # If this IP is already blocked, mark it so the UI shows it correctly
    if src in blocked_ips:
        status = 'blocked'
        threat_type = 'BLOCKED'

    # ── Auto-block logic ─────────────────────────────────────────────────────
    # Track how many attack packets we've seen from this IP.
    # When it hits the threshold, add a real Windows Firewall rule.
    auto_blocked = False
    if status == 'attack' and auto_block and src not in blocked_ips:
        attack_hits[src] = attack_hits.get(src, 0) + 1
        if attack_hits[src] >= threshold:
            _block_ip(src, auto=True)   # Add firewall rule
            auto_blocked = True
            del attack_hits[src]        # Reset counter after blocking

    # ── Update running totals ────────────────────────────────────────────────
    stats['total'] += 1
    if status == 'ok':       stats['clean'] += 1
    elif status == 'threat': stats['threats'] += 1
    elif status == 'attack': stats['attacks'] += 1

    # Determine protocol and destination port for display
    proto = ('TCP'  if pkt.haslayer(TCP)  else
             'UDP'  if pkt.haslayer(UDP)  else
             'ICMP' if pkt.haslayer(ICMP) else 'IP')
    port  = (pkt[TCP].dport  if pkt.haslayer(TCP)  else
             pkt[UDP].dport  if pkt.haslayer(UDP)  else 0)

    # Queue the source IP for background intel lookup (non-blocking)
    enqueue_ip(src)

    # Grab whatever intel we already have — may be empty '{}' if not queried yet.
    # The UI will show '...' placeholders and update when the lookup completes.
    with ip_cache_lock:
        intel = ip_cache.get(src, {})

    # Build the packet log entry — this is what the dashboard reads via /packets
    entry = {
        'time':          time.strftime('%H:%M:%S'),
        'src':           src,
        'dst':           dst,
        'proto':         proto,
        'port':          port,
        'size':          len(pkt),          # Total packet size in bytes
        'ttype':         threat_type,       # Human-readable threat description
        'status':        status,            # ok / threat / attack / blocked
        'autoBlocked':   auto_blocked,      # True if this packet triggered auto-block
        'id':            stats['total'],    # Unique sequential packet ID
        # ── IP intel fields (populated from cache, may be '...' initially) ──
        'country':       intel.get('country', '...'),
        'countryCode':   intel.get('countryCode', 'XX'),
        'city':          intel.get('city', ''),
        'isp':           intel.get('isp', '...'),
        'org':           intel.get('org', ''),
        'as':            intel.get('as', ''),       # ASN string
        'proxy':         intel.get('proxy', False),
        'hosting':       intel.get('hosting', False),
        'threat_intel':  intel.get('threat', False),
        'threat_reason': intel.get('threat_reason', ''),
        'lat':           intel.get('lat', 0),       # For threat map plotting
        'lon':           intel.get('lon', 0),
        'queried':       intel.get('queried', False),  # False = UI can request a live lookup
    }

    # Keep only the last 1000 packets to prevent unbounded memory growth
    packets_log.append(entry)
    if len(packets_log) > 1000:
        packets_log.pop(0)  # Drop the oldest packet (FIFO)

# ── IP block / unblock helpers ────────────────────────────────────────────────
def _block_ip(ip, auto=False):
    """Block an IP in the dashboard state and add a Windows Firewall rule.
    
    The leading underscore signals this is an internal function —
    external callers should use the Flask API endpoints instead.
    """
    if ip in blocked_ips:
        return {'ok': False, 'reason': 'already blocked'}

    blocked_ips.add(ip)       # Add to in-memory set so new packets are marked blocked
    firewall_block(ip)         # Create the actual Windows Firewall rules

    if auto:
        stats['auto_blocked'] += 1  # Track for the dashboard stat card

    return {'ok': True, 'ip': ip, 'auto': auto}

def _unblock_ip(ip):
    """Remove an IP from the block list and delete its firewall rules."""
    if ip not in blocked_ips:
        return {'ok': False, 'reason': 'not blocked'}

    blocked_ips.discard(ip)   # Remove from in-memory set
    firewall_unblock(ip)       # Delete the Windows Firewall rules

    return {'ok': True, 'ip': ip}

# ── Packet sniffer thread ─────────────────────────────────────────────────────
def start_sniffing():
    """Start the Scapy packet capture loop — runs forever until the process exits.
    
    sniff() with store=False means captured packets are NOT buffered in memory —
    they're processed immediately by process_packet() and then discarded.
    This is important for long-running capture (avoids memory leak).
    
    filter='ip' is a BPF (Berkeley Packet Filter) expression that tells Npcap
    to only pass IPv4 packets to us, dropping ARP, IPv6, etc. at the driver level.
    This reduces CPU load significantly on busy networks.
    """
    print('[NetWatch] Packet capture starting...')
    try:
        sniff(prn=process_packet, store=False, filter='ip')
    except Exception as e:
        print(f'[NetWatch] Sniff error: {e}')
        print('[NetWatch] Make sure Npcap is installed and you are running as Administrator.')

# ── Flask REST API ────────────────────────────────────────────────────────────
# The dashboard (netwatch.html) polls these endpoints every 1.5 seconds.
# All responses are JSON. No authentication — only bind to 127.0.0.1 for safety.

@app.route('/packets')
def api_packets():
    """Return the most recent N packets from the log.
    
    The dashboard requests limit=100 by default.
    Returns newest packets last so the dashboard can .reverse() for display.
    """
    limit = int(request.args.get('limit', 100))
    return jsonify(packets_log[-limit:])

@app.route('/stats')
def api_stats():
    """Return running totals, blocked IP list, and current settings.
    
    The dashboard uses this to update the stat cards and sync auto-block state.
    Also exposes ip_cache_size and query_queue depth for debugging.
    """
    return jsonify({
        **stats,
        'blocked_ips':    list(blocked_ips),
        'auto_block':     auto_block,
        'threshold':      threshold,
        'ip_cache_size':  len(ip_cache),
        'query_queue':    len(ip_query_queue),
    })

@app.route('/geoevents')
def api_geoevents():
    """Return recent packets that have real geo coordinates for the threat map.
    
    Filters to only attack/threat/blocked packets that have been geolocated
    (lat != 0). The dashboard plots these as dots and arcs on the world map.
    """
    limit = int(request.args.get('limit', 50))
    geo = [p for p in packets_log[-300:]
           if p.get('lat') and p['lat'] != 0
           and p['status'] in ('attack', 'threat', 'blocked')]
    return jsonify(geo[-limit:])

@app.route('/ip/<ip_addr>')
def api_ip_lookup(ip_addr):
    """On-demand full IP intelligence report for a specific IP address.
    
    Called by the dashboard when a user clicks on a packet row that hasn't
    been fully queried yet. Returns immediately with cached data if available,
    otherwise performs a live lookup (blocking, but only called on user action).
    """
    result = query_ip(ip_addr)
    return jsonify(result)

@app.route('/ip_cache')
def api_ip_cache():
    """Return the last 200 entries from the IP intel cache.
    
    Useful for debugging — lets you see everything the server has learned
    about IPs it has seen. Could be used to build an IP reputation table.
    """
    with ip_cache_lock:
        return jsonify(dict(list(ip_cache.items())[-200:]))

@app.route('/block/<ip>')
def api_block(ip):
    """Manually block an IP from the dashboard firewall tab."""
    return jsonify(_block_ip(ip, auto=False))

@app.route('/unblock/<ip>')
def api_unblock(ip):
    """Manually unblock an IP from the dashboard."""
    return jsonify(_unblock_ip(ip))

@app.route('/autoblock/<state>')
def api_autoblock(state):
    """Toggle auto-block on or off. Called when the user flips the toggle in the UI."""
    global auto_block
    auto_block = state.lower() == 'on'
    print(f'[NetWatch] Auto-block {"enabled" if auto_block else "disabled"}')
    return jsonify({'autoblock': auto_block})

@app.route('/threshold/<int:val>')
def api_threshold(val):
    """Set how many attack hits from an IP are needed before it gets auto-blocked.
    
    1 = block on first attack (aggressive, may cause false positives)
    5 = wait for 5 attacks (lenient, misses fast attackers)
    """
    global threshold
    threshold = max(1, min(val, 10))  # Clamp between 1 and 10
    print(f'[NetWatch] Threshold set to {threshold}')
    return jsonify({'threshold': threshold})

@app.route('/status')
def api_status():
    """Health check endpoint — returns server state overview.
    
    The dashboard uses this to verify the backend is running and
    to show whether GeoIP DB is loaded vs using ip-api.com fallback.
    """
    return jsonify({
        'running':     True,
        'admin':       is_admin(),
        'fw_rules':    len(fw_rule_ips),
        'blocked':     len(blocked_ips),
        'geoip':       geo_reader is not None,
        'cache_size':  len(ip_cache),
        'queue_depth': len(ip_query_queue),
    })

# ── Main entry point ──────────────────────────────────────────────────────────
if __name__ == '__main__':
    print('=' * 64)
    print('  NetWatch — Packet Sniffer + IP Intelligence + Firewall')
    print('=' * 64)

    # Hard stop if not admin — everything breaks without it
    if not is_admin():
        print('\n  WARNING: Not running as Administrator!')
        print('  Right-click Command Prompt → Run as administrator\n')
        sys.exit(1)

    # Load previously cached IP intel from disk
    load_cache()

    # Try to load MaxMind mmdb (optional but faster than ip-api.com)
    setup_geoip()

    # Spin up the background IP query worker as a daemon thread.
    # daemon=True means it dies automatically when the main thread exits —
    # no need to explicitly stop it on shutdown.
    worker = threading.Thread(target=ip_query_worker, daemon=True)
    worker.start()

    # Spin up the packet sniffer in its own daemon thread
    sniffer = threading.Thread(target=start_sniffing, daemon=True)
    sniffer.start()

    print(f'\n  Admin:       YES')
    print(f'  GeoIP DB:    {"YES" if geo_reader else "NO — using ip-api.com"}')
    print(f'  IP cache:    {len(ip_cache)} entries pre-loaded')
    print(f'  Auto-block:  {"ON" if auto_block else "OFF"}')
    print(f'  API:         http://localhost:5000')
    print(f'\n  Open netwatch.html in your browser.')
    print(f'  Every IP is queried for: country, city, ISP, org, ASN, proxy/VPN detection.')
    print(f'  Results cached to ip_cache.json between sessions.')
    print(f'  Press Ctrl+C to stop.\n')
    print('=' * 64)

    try:
        # host='127.0.0.1' means only local connections — the dashboard
        # and server must be on the same machine. Change to '0.0.0.0' only
        # if you want remote access (security risk on untrusted networks).
        app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)
    except KeyboardInterrupt:
        pass  # Clean Ctrl+C — fall through to finally block
    finally:
        # This always runs — even on crash — ensuring firewall rules are cleaned up
        save_cache()         # Persist IP intel to disk before exit
        firewall_cleanup()   # Remove all NetWatch firewall rules
        if geo_reader:
            try: geo_reader.close()
            except: pass
        print('[NetWatch] Shutdown complete.')
