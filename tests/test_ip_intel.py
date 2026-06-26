"""Regression tests for ip_intel sanitization (security fix F4) and helpers."""
import ip_intel


def test_clean_strips_angle_brackets():
    payload = "<img src=x onerror=alert(1)>"
    cleaned = ip_intel._clean(payload)
    assert "<" not in cleaned and ">" not in cleaned
    assert cleaned == "img src=x onerror=alert(1)"


def test_clean_coerces_non_strings():
    assert ip_intel._clean(None) == ""
    assert ip_intel._clean(123) == "123"


def test_is_private_classification():
    assert ip_intel._is_private("10.0.0.1") is True
    assert ip_intel._is_private("192.168.1.10") is True
    assert ip_intel._is_private("8.8.8.8") is False
    assert ip_intel._is_private("not-an-ip") is False
