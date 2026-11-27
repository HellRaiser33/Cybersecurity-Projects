
from datetime import datetime, timedelta
import pytest

from soc.analyzers.auth_detector import detect_brute_force


def make_events(count, ip="192.168.1.20", event_type="LOGIN_FAILED"):
    start = datetime(2026, 11, 25, 10, 0, 0)

    return [
        {
            "timestamp": (start + timedelta(seconds=i * 30)).isoformat(),
            "source_ip": ip,
            "event_type": event_type,
            "username": "admin"
        }
        for i in range(count)
    ]


def test_detect_brute_force():
    alerts = detect_brute_force(make_events(5))
    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "BRUTE_FORCE"
    assert alerts[0]["attempts"] == 5


def test_no_alert_below_threshold():
    assert len(detect_brute_force(make_events(4))) == 0


def test_successful_logins_are_ignored():
    events = make_events(6, event_type="LOGIN_SUCCESS")
    assert len(detect_brute_force(events)) == 0


def test_separate_ips_are_analyzed_separately():
    events = make_events(3, ip="192.168.1.20")
    events += make_events(3, ip="192.168.1.30")
    assert len(detect_brute_force(events)) == 0


def test_attempts_outside_window_are_ignored():
    start = datetime(2026, 11, 25, 10, 0, 0)
    events = [
        {
            "timestamp": (start + timedelta(minutes=i * 10)).isoformat(),
            "source_ip": "192.168.1.20",
            "event_type": "LOGIN_FAILED",
            "username": "admin"
        }
        for i in range(5)
    ]
    assert len(detect_brute_force(events)) == 0


def test_invalid_threshold():
    with pytest.raises(ValueError):
        detect_brute_force([], threshold=1)
