
import pytest
from soc.analyzers.ip_analyzer import classify_ip, analyze_ip_activity


def test_private_ip():
    result = classify_ip("192.168.1.20")
    assert result["category"] == "PRIVATE"


def test_loopback_ip():
    result = classify_ip("127.0.0.1")
    assert result["category"] == "LOOPBACK"


def test_public_ip():
    result = classify_ip("8.8.8.8")
    assert result["category"] == "PUBLIC"


def test_invalid_ip():
    with pytest.raises(ValueError):
        classify_ip("999.999.999.999")


def test_ip_activity():
    events = [
        {
            "source_ip": "192.168.1.20",
            "event_type": "LOGIN_FAILED"
        },
        {
            "source_ip": "192.168.1.20",
            "event_type": "LOGIN_SUCCESS"
        }
    ]

    result = analyze_ip_activity(events)

    assert len(result) == 1
    assert result[0]["total_events"] == 2
    assert result[0]["failed_logins"] == 1
    assert result[0]["successful_logins"] == 1
