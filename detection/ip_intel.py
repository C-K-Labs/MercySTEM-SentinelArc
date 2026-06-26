import ipaddress
import json
import threading
import time
import urllib.request
from pathlib import Path

try:
    import geoip2.database
    _GEOIP2_AVAILABLE = True
except ImportError:
    _GEOIP2_AVAILABLE = False

CACHE_PATH = Path(__file__).parent / "ip_cache.json"
IPAPI_URL  = "http://ip-api.com/json/{ip}?fields=country,city,isp,org,as,hosting"
CITY_DB    = Path(__file__).parent / "GeoLite2-City.mmdb"
ASN_DB     = Path(__file__).parent / "GeoLite2-ASN.mmdb"
TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
TOR_CACHE_TTL = 3600

_cache_lock = threading.Lock()
_tor_lock = threading.Lock()
_tor_exit_nodes: set = set()
_tor_last_fetched: float = 0.0


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _clean(v) -> str:
    """Coerce an untrusted geo field to a plain string and drop angle brackets.
    Defense in depth: this endpoint is cleartext HTTP and the value is later
    rendered in the dashboard (which also HTML-escapes on render)."""
    return ("" if v is None else str(v)).replace("<", "").replace(">", "")


def _load_cache() -> dict:
    if CACHE_PATH.exists():
        with open(CACHE_PATH, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return {}
    return {}


def _save_cache(cache: dict):
    with open(CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)


def _fetch_tor_exit_nodes() -> set:
    try:
        with urllib.request.urlopen(TOR_LIST_URL, timeout=10) as resp:
            data = resp.read().decode("utf-8")
        nodes = set()
        for line in data.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                nodes.add(line)
        return nodes
    except Exception:
        return set()


def _get_tor_exit_nodes() -> set:
    global _tor_exit_nodes, _tor_last_fetched
    with _tor_lock:
        if time.time() - _tor_last_fetched > TOR_CACHE_TTL:
            fetched = _fetch_tor_exit_nodes()
            if fetched:
                _tor_exit_nodes = fetched
                _tor_last_fetched = time.time()
    return _tor_exit_nodes


def _lookup_maxmind(ip: str) -> dict | None:
    if not _GEOIP2_AVAILABLE:
        return None
    if not CITY_DB.exists() and not ASN_DB.exists():
        return None
    country = ""
    city    = ""
    isp     = ""
    org     = ""
    asn     = ""
    try:
        if CITY_DB.exists():
            with geoip2.database.Reader(str(CITY_DB)) as reader:
                city_resp = reader.city(ip)
                country   = city_resp.country.name or ""
                city      = city_resp.city.name or ""
    except Exception:
        pass
    try:
        if ASN_DB.exists():
            with geoip2.database.Reader(str(ASN_DB)) as reader:
                asn_resp = reader.asn(ip)
                isp      = asn_resp.autonomous_system_organization or ""
                org      = asn_resp.autonomous_system_organization or ""
                asn      = f"AS{asn_resp.autonomous_system_number}"
    except Exception:
        pass
    return {
        "raw_ip":      ip,
        "country":     country,
        "city":        city,
        "isp":         isp,
        "org":         org,
        "asn":         asn,
        "is_hosting":  False,
        "is_tor":      False,
    }


def _lookup_remote(ip: str) -> dict | None:
    try:
        import sys
        sys.path.insert(0, str(Path(__file__).parent.parent))
        from c2 import client as c2_client
        host = getattr(c2_client, "DISCOVERED_HOST", None)
        if not host:
            return None
        url = f"http://{host}:5000/ip-intel/{ip}"
        with urllib.request.urlopen(url, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _query_ipapi(ip: str) -> dict | None:
    try:
        url = IPAPI_URL.format(ip=ip)
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") != "success":
            return None
        return data
    except Exception:
        return None


def lookup(ip: str) -> dict | None:
    if _is_private(ip):
        return None

    with _cache_lock:
        cache = _load_cache()
        if ip in cache:
            return cache[ip]

    result = _lookup_maxmind(ip)

    if result is None:
        result = _lookup_remote(ip)

    if result is None:
        api_data = _query_ipapi(ip)
        if api_data is None:
            return None
        result = {
            "raw_ip":     ip,
            "country":    _clean(api_data.get("country", "")),
            "city":       _clean(api_data.get("city", "")),
            "isp":        _clean(api_data.get("isp", "")),
            "org":        _clean(api_data.get("org", "")),
            "asn":        _clean(api_data.get("as", "")),
            "is_hosting": bool(api_data.get("hosting", False)),
            "is_tor":     False,
        }

    result["is_tor"] = ip in _get_tor_exit_nodes()

    with _cache_lock:
        cache = _load_cache()
        cache[ip] = result
        _save_cache(cache)

    return result
