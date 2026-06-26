import json
import uuid
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

CONFIG_PATH   = Path(__file__).parent / "config.json"
FALLBACK_LOG  = Path(__file__).parent / "reporter_fallback.log"
DEFAULT_ENDPOINT = "http://localhost:5001/api/ddos"


def _load_endpoint() -> str:
    try:
        from c2 import client as c2_client
        ep = getattr(c2_client, "REPORTER_ENDPOINT", None)
        if ep:
            return ep
    except (ImportError, AttributeError):
        pass

    try:
        if CONFIG_PATH.exists():
            with open(CONFIG_PATH) as f:
                ep = json.load(f).get("aspnet_endpoint", "")
                if ep:
                    return ep
    except Exception:
        pass

    return DEFAULT_ENDPOINT


def _write_fallback(reason: str, incident_data: dict):
    timestamp = datetime.now(timezone.utc).isoformat()
    line = json.dumps({
        "timestamp": timestamp,
        "reason":    reason,
        "incident":  incident_data,
    })
    try:
        with open(FALLBACK_LOG, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass


def post(incident_data: dict) -> bool:
    endpoint = _load_endpoint()

    payload = {
        "ip":           incident_data.get("ip", ""),
        "url":          incident_data.get("url", ""),
        "incidentName": str(uuid.uuid4()),
        "dateTime":     datetime.now(timezone.utc).isoformat(),
    }

    body = json.dumps(payload).encode("utf-8")
    req  = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status == 201
    except urllib.error.HTTPError as e:
        _write_fallback(f"HTTP {e.code}", incident_data)
        return False
    except Exception as e:
        _write_fallback(str(e), incident_data)
        return False
