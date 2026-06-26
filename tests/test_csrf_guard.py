"""Regression tests for the CORS/CSRF Origin guard on the detection API (fix F1).

A cross-origin state-changing request must be rejected with 403; same-origin and
no-Origin (server-to-server / curl) requests must pass; GETs are never blocked.
"""
import detection_server as ds


def _client():
    return ds.app.test_client()


def test_cross_origin_post_is_rejected():
    r = _client().post("/clear-alerts", headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_same_origin_post_is_allowed():
    r = _client().post("/clear-alerts", headers={"Origin": "http://localhost:5000"})
    assert r.status_code != 403


def test_no_origin_post_is_allowed():
    r = _client().post("/clear-alerts")
    assert r.status_code != 403


def test_get_requests_are_not_blocked():
    r = _client().get("/status")
    assert r.status_code != 403
