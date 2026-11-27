
import pytest

from soc.detection.severity import calculate_severity
from soc.detection.threat_engine import run_detection_engine


def test_brute_force_severity():
    assert calculate_severity("BRUTE_FORCE", 15) == "CRITICAL"
    assert calculate_severity("BRUTE_FORCE", 5) == "HIGH"


def test_network_severity():
    assert calculate_severity("REPEATED_CONNECTIONS", 50) == "HIGH"
    assert calculate_severity("REPEATED_CONNECTIONS", 10) == "MEDIUM"


def test_unknown_alert():
    assert calculate_severity("UNKNOWN") == "LOW"


def test_integrated_detection():
    events = []

    for i in range(15):
        events.append({
            "timestamp": f"2026-11-25T10:00:{i:02d}",
            "source_ip": "192.168.1.20",
            "event_type": "LOGIN_FAILED",
            "username": "admin"
        })

    for i in range(12):
        events.append({
            "timestamp": f"2026-11-25T10:01:{i:02d}",
            "source_ip": "192.168.1.30",
            "event_type": "NETWORK_CONNECTION",
            "port": 22
        })

    alerts = run_detection_engine(events)

    assert len(alerts) == 2
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[1]["severity"] == "MEDIUM"
