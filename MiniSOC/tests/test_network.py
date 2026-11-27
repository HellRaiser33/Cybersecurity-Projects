
import pytest

from soc.collectors.network_collector import check_port
from soc.analyzers.network_analyzer import analyze_network_events


def test_invalid_port():
    with pytest.raises(ValueError):
        check_port("127.0.0.1", 70000)


def test_empty_host():
    with pytest.raises(ValueError):
        check_port("", 80)


def test_detect_repeated_connections():
    events = [
        {
            "source_ip": "192.168.1.20",
            "event_type": "NETWORK_CONNECTION",
            "port": 22
        }
        for _ in range(12)
    ]

    result = analyze_network_events(events, threshold=10)

    assert result["results"][0]["connection_count"] == 12
    assert result["results"][0]["suspicious"] is True


def test_connections_below_threshold():
    events = [
        {
            "source_ip": "192.168.1.30",
            "event_type": "NETWORK_CONNECTION",
            "port": 443
        }
        for _ in range(3)
    ]

    result = analyze_network_events(events, threshold=10)

    assert result["results"][0]["suspicious"] is False


def test_invalid_network_event():
    events = [
        {
            "source_ip": "invalid-ip",
            "event_type": "NETWORK_CONNECTION",
            "port": 22
        }
    ]

    result = analyze_network_events(events)

    assert result["invalid_events"] == 1
    assert result["results"] == []
