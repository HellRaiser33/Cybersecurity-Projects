
import pytest
from soc.alerts.tcp_alert_sender import send_alert
from soc.monitoring.scheduler import start_scheduler


def test_invalid_alert():
    with pytest.raises(TypeError):
        send_alert("invalid", "127.0.0.1", 9000)


def test_invalid_port():
    with pytest.raises(ValueError):
        send_alert({}, "127.0.0.1", 70000)


def test_invalid_host():
    with pytest.raises(ValueError):
        send_alert({}, "", 9000)


def test_scheduler_invalid_interval():
    with pytest.raises(ValueError):
        start_scheduler(
            "/tmp",
            lambda events: [],
            interval_seconds=0
        )


def test_scheduler_invalid_cycles():
    with pytest.raises(ValueError):
        start_scheduler(
            "/tmp",
            lambda events: [],
            interval_seconds=1,
            max_cycles=0
        )
