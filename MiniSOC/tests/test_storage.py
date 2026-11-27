
import json
import pytest

from soc.alerts.alert_manager import AlertManager
from soc.storage.event_store import EventStore


def test_save_and_load_alerts(tmp_path):
    manager = AlertManager(tmp_path / "alerts.json")

    alerts = [
        {"alert_type": "BRUTE_FORCE", "severity": "HIGH"}
    ]

    manager.save_alerts(alerts)

    saved = manager.load_alerts()

    assert len(saved) == 1
    assert saved[0]["severity"] == "HIGH"


def test_alert_summary(tmp_path):
    manager = AlertManager(tmp_path / "alerts.json")

    manager.save_alerts([
        {"severity": "CRITICAL"},
        {"severity": "HIGH"},
        {"severity": "HIGH"}
    ])

    summary = manager.get_alert_summary()

    assert summary["total"] == 3
    assert summary["CRITICAL"] == 1
    assert summary["HIGH"] == 2


def test_clear_alerts(tmp_path):
    manager = AlertManager(tmp_path / "alerts.json")

    manager.save_alerts([{"severity": "LOW"}])
    assert manager.clear_alerts() is True
    assert manager.load_alerts() == []


def test_corrupted_alert_file(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text("{invalid json", encoding="utf-8")

    manager = AlertManager(path)

    assert manager.load_alerts() == []


def test_event_storage(tmp_path):
    store = EventStore(tmp_path / "events.csv")

    events = [
        {
            "timestamp": "2026-11-25T10:00:00",
            "source_ip": "192.168.1.20",
            "event_type": "LOGIN_FAILED",
            "username": "admin",
            "port": None
        }
    ]

    assert store.save_events(events) == 1

    saved = store.load_events()

    assert len(saved) == 1
    assert saved[0]["source_ip"] == "192.168.1.20"


def test_invalid_event_input(tmp_path):
    store = EventStore(tmp_path / "events.csv")

    with pytest.raises(TypeError):
        store.save_events(["invalid event"])
