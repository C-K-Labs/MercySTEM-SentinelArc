"""
ScrubGate - always-on software scrubbing gate for CyberReporting.

ScrubGate is an L4/L7 reverse proxy that sits in front of a protected backend
service. Every connection enters here first; clean traffic is forwarded to the
backend and malicious flows are dropped at the gate, so the backend never has
to see them. It is the software equivalent of a DDoS scrubbing center scaled to
a single host.

Defended DoS classes (all at the connection layer, protocol-agnostic):
  - connection / SYN floods      -> per-source new-connection rate limit
  - connection-exhaustion / slow -> per-source concurrent cap + idle timeout
  - volumetric floods            -> per-source byte-rate limit
  - backend overload             -> global concurrent-connection cap

Honest limitation (same physics noted elsewhere in the project): ScrubGate runs
after packets have already hit this host's NIC, so it protects the backend's
CPU / sockets / state tables, not this host's raw inbound link bandwidth. Link
saturation can only be solved upstream (switch / router / ISP).

Counters are split into ingress / dropped / forwarded so the dashboard shows the
full incoming volume while proving the backend only received the clean subset.

Standard library only (asyncio + urllib); no extra dependencies, no drivers.
"""
import asyncio
import json
import time
import urllib.request
from pathlib import Path

# Reuse the detection-side firewall (block list + whitelist) without coupling
# to the running detection server.
import sys as _sys
_sys.path.insert(0, str(Path(__file__).parent.parent / "detection"))
try:
    import firewall  # noqa: E402
except Exception:    # firewall is optional; gate still runs without it
    firewall = None

CONFIG_PATH = Path(__file__).parent / "config.json"


def _load_config() -> dict:
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                pass
    return {}


CFG = _load_config()
TH  = CFG.get("thresholds", {})

WINDOW            = float(CFG.get("window_sec", 5))
IDLE_TIMEOUT      = float(CFG.get("idle_timeout_sec", 30))
OFFENDER_COOLDOWN = float(CFG.get("offender_cooldown_sec", 60))
REPORT_INTERVAL   = float(CFG.get("report_interval_sec", 2))
REPORT_URL        = CFG.get("detection_report_url", "")
BLOCK_OFFENDERS   = bool(CFG.get("block_offenders", True))

CONN_RATE        = float(TH.get("conn_rate_per_sec", 50))
MAX_CONC_PER_SRC = int(TH.get("max_concurrent_per_src", 100))
BYTE_RATE        = float(TH.get("byte_rate_per_sec", 5_000_000))
GLOBAL_MAX_CONC  = int(TH.get("global_max_concurrent", 2000))

# Per-window allowances derived from the per-second thresholds.
CONN_LIMIT_WIN = max(1, int(CONN_RATE * WINDOW))
BYTE_LIMIT_WIN = max(1, int(BYTE_RATE * WINDOW))


# ── Per-source sliding-window tracker ──────────────────────────────────────────

class _Src:
    __slots__ = ("win_start", "conns", "bytes", "concurrent")

    def __init__(self, now):
        self.win_start  = now
        self.conns      = 0
        self.bytes      = 0
        self.concurrent = 0


_tracker: dict = {}          # src_ip -> _Src
_offenders: dict = {}        # src_ip -> cooldown_expiry (monotonic)
_global_concurrent = 0

# Snapshots refreshed by the reporter task so admission stays non-blocking.
_blocked_snapshot: set = set()
_whitelist_snapshot: set = set()


class _Stats:
    """Cumulative split counters; rates are derived by the reporter."""
    def __init__(self):
        self.ingress_conns   = 0
        self.ingress_bytes   = 0
        self.dropped_conns   = 0
        self.dropped_bytes   = 0
        self.forwarded_conns = 0
        self.forwarded_bytes = 0


_stats = _Stats()


def _get_src(src_ip: str, now: float) -> _Src:
    s = _tracker.get(src_ip)
    if s is None:
        s = _Src(now)
        _tracker[src_ip] = s
    elif now - s.win_start > WINDOW:
        # Reset the counting window but carry over live concurrent count.
        conc = s.concurrent
        s = _Src(now)
        s.concurrent = conc
        _tracker[src_ip] = s
    return s


def _flag_offender(src_ip: str, now: float):
    _offenders[src_ip] = now + OFFENDER_COOLDOWN
    if BLOCK_OFFENDERS and firewall is not None:
        # netsh is blocking; never run it on the event loop.
        loop = asyncio.get_event_loop()
        loop.run_in_executor(
            None,
            lambda: firewall.block(src_ip, reason="ScrubGate offender"),
        )


def _admit(src_ip: str) -> "tuple[bool, str]":
    """Decide whether a freshly accepted connection may reach the backend.
    Updates the per-source window. Returns (allow, reason)."""
    global _global_concurrent
    now = time.monotonic()
    s = _get_src(src_ip, now)

    # Whitelisted sources bypass every limit.
    if src_ip in _whitelist_snapshot:
        s.conns += 1
        s.concurrent += 1
        _global_concurrent += 1
        return True, "whitelist"

    # Hard blocks (firewall list or active offender cooldown).
    if src_ip in _blocked_snapshot:
        return False, "blocked"
    exp = _offenders.get(src_ip)
    if exp is not None:
        if now < exp:
            return False, "offender"
        del _offenders[src_ip]

    # Protect the backend from total overload regardless of source.
    if _global_concurrent >= GLOBAL_MAX_CONC:
        return False, "global_cap"

    # Per-source concurrency (slowloris / connection exhaustion).
    if s.concurrent + 1 > MAX_CONC_PER_SRC:
        _flag_offender(src_ip, now)
        return False, "concurrent"

    # Per-source new-connection flood (SYN / connection flood).
    if s.conns + 1 > CONN_LIMIT_WIN:
        _flag_offender(src_ip, now)
        return False, "conn_rate"

    # Per-source volumetric flood.
    if s.bytes > BYTE_LIMIT_WIN:
        _flag_offender(src_ip, now)
        return False, "byte_rate"

    s.conns += 1
    s.concurrent += 1
    _global_concurrent += 1
    return True, "ok"


def _release(src_ip: str):
    global _global_concurrent
    s = _tracker.get(src_ip)
    if s is not None:
        s.concurrent = max(0, s.concurrent - 1)
    _global_concurrent = max(0, _global_concurrent - 1)


def _account_bytes(src_ip: str, n: int) -> bool:
    """Add transferred bytes to the source window. Returns False if the source
    just crossed the volumetric limit (caller should drop the connection)."""
    now = time.monotonic()
    s = _get_src(src_ip, now)
    s.bytes += n
    if src_ip in _whitelist_snapshot:
        return True
    if s.bytes > BYTE_LIMIT_WIN:
        _flag_offender(src_ip, now)
        return False
    return True


# ── Proxy core ─────────────────────────────────────────────────────────────────

async def _pump(reader, writer, src_ip, count_bytes):
    """Copy one direction until EOF/idle. If count_bytes, enforce byte-rate."""
    try:
        while True:
            try:
                data = await asyncio.wait_for(reader.read(65536),
                                              timeout=IDLE_TIMEOUT)
            except asyncio.TimeoutError:
                break  # idle connection (slowloris) - drop it
            if not data:
                break
            if count_bytes:
                _stats.forwarded_bytes += len(data)
                if not _account_bytes(src_ip, len(data)):
                    break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def _handle(client_reader, client_writer, svc):
    peer = client_writer.get_extra_info("peername")
    src_ip = peer[0] if peer else "?"
    _stats.ingress_conns += 1

    allow, reason = _admit(src_ip)
    if not allow:
        _stats.dropped_conns += 1
        try:
            client_writer.close()
        except Exception:
            pass
        return

    # Connect to the protected backend.
    try:
        backend_reader, backend_writer = await asyncio.open_connection(
            svc["backend_host"], svc["backend_port"])
    except Exception:
        _stats.dropped_conns += 1
        _release(src_ip)
        try:
            client_writer.close()
        except Exception:
            pass
        return

    _stats.forwarded_conns += 1
    try:
        await asyncio.gather(
            _pump(client_reader, backend_writer, src_ip, count_bytes=True),
            _pump(backend_reader, client_writer, src_ip, count_bytes=False),
        )
    finally:
        _release(src_ip)


async def _serve(svc):
    name = svc.get("name", "?")
    port = svc["listen_port"]
    try:
        server = await asyncio.start_server(
            lambda r, w: _handle(r, w, svc),
            svc.get("listen_host", "0.0.0.0"),
            port,
        )
    except OSError as e:
        # Most commonly the port is already taken by a leftover ScrubGate or
        # another app. Do NOT crash the whole gate: log it and skip this
        # service so the process stays up (the launcher then shows it running
        # and the operator can see the reason instead of a silent exit).
        print(f"[!] ScrubGate '{name}': cannot bind port {port} ({e}). "
              f"Another ScrubGate or app may be using it. Run STOP ALL (frees "
              f":8080) then start again. This service is skipped.", flush=True)
        return
    addr = ", ".join(str(s.getsockname()) for s in server.sockets)
    print(f"[*] ScrubGate '{name}' listening on {addr} "
          f"-> {svc['backend_host']}:{svc['backend_port']}", flush=True)
    try:
        async with server:
            await server.serve_forever()
    except asyncio.CancelledError:
        pass


# ── Reporting + housekeeping ────────────────────────────────────────────────────

def _refresh_snapshots():
    global _blocked_snapshot, _whitelist_snapshot
    if firewall is None:
        return
    try:
        _blocked_snapshot = set(firewall.list_blocked())
    except Exception:
        pass
    try:
        wl = set(firewall.get_static_whitelist()) | set(firewall.get_live_whitelist())
        # Only plain IPs are useful for direct membership tests here.
        _whitelist_snapshot = {x for x in wl if "/" not in str(x)}
    except Exception:
        pass


def _post_report(payload: dict):
    if not REPORT_URL:
        return
    try:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            REPORT_URL, data=data,
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=2).read()
    except Exception:
        pass  # detection server may be down; counters still tracked locally


async def _reporter():
    prev = (0, 0, 0, 0, 0, 0)
    prev_t = time.monotonic()
    while True:
        await asyncio.sleep(REPORT_INTERVAL)
        # Run blocking snapshot refresh off-loop.
        await asyncio.get_event_loop().run_in_executor(None, _refresh_snapshots)

        now = time.monotonic()
        dt = max(now - prev_t, 0.001)
        cur = (_stats.ingress_conns, _stats.dropped_conns, _stats.forwarded_conns,
               _stats.ingress_bytes, _stats.dropped_bytes, _stats.forwarded_bytes)
        # ingress_bytes is the sum of forwarded+dropped-attempted; we track the
        # forwarded byte stream directly, so ingress_bytes mirrors forwarded.
        rates = {
            "ingress_cps":   round((cur[0] - prev[0]) / dt, 1),
            "dropped_cps":   round((cur[1] - prev[1]) / dt, 1),
            "forwarded_cps": round((cur[2] - prev[2]) / dt, 1),
            "forwarded_bps": round((cur[5] - prev[5]) / dt, 1),
        }
        prev, prev_t = cur, now

        # Expire stale tracker entries to bound memory.
        cutoff = now - max(WINDOW, OFFENDER_COOLDOWN) - 5
        for ip in [k for k, v in _tracker.items()
                   if v.concurrent == 0 and v.win_start < cutoff]:
            _tracker.pop(ip, None)
        for ip in [k for k, e in _offenders.items() if e < now]:
            _offenders.pop(ip, None)

        payload = {
            "active":            True,
            "global_concurrent": _global_concurrent,
            "offenders":         sorted(_offenders.keys()),
            "totals": {
                "ingress_conns":   _stats.ingress_conns,
                "dropped_conns":   _stats.dropped_conns,
                "forwarded_conns": _stats.forwarded_conns,
                "forwarded_bytes": _stats.forwarded_bytes,
            },
            "rates": rates,
        }
        await asyncio.get_event_loop().run_in_executor(
            None, _post_report, payload)


async def _main_async():
    services = CFG.get("services", [])
    if not services:
        print("[!] ScrubGate: no services configured; nothing to protect.")
        return
    _refresh_snapshots()
    tasks = [asyncio.create_task(_serve(svc)) for svc in services]
    tasks.append(asyncio.create_task(_reporter()))
    print(f"[*] ScrubGate active. window={WINDOW}s "
          f"conn_rate={CONN_RATE}/s conc/src={MAX_CONC_PER_SRC} "
          f"global_cap={GLOBAL_MAX_CONC} block_offenders={BLOCK_OFFENDERS}",
          flush=True)
    await asyncio.gather(*tasks)


def main():
    # The launcher pipes stdout with the system code page (cp949 on Korean
    # Windows); force UTF-8 so no log line can ever crash the gate.
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace",
                                line_buffering=True)
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace",
                                line_buffering=True)
    except Exception:
        pass
    print("=" * 60, flush=True)
    print("  ScrubGate - CyberReporting scrubbing gate", flush=True)
    print("=" * 60, flush=True)
    try:
        asyncio.run(_main_async())
    except KeyboardInterrupt:
        print("\n[*] ScrubGate stopped.")


if __name__ == "__main__":
    main()
