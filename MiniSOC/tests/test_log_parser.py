
import pytest

from soc.analyzers.log_parser import parse_record, parse_csv_log


def test_valid_record():
    row = {
        "timestamp": "2026-11-25T10:00:01",
        "source_ip": "192.168.1.20",
        "event_type": "LOGIN_FAILED",
        "username": "admin",
        "port": "22"
    }

    event = parse_record(row)

    assert event["source_ip"] == "192.168.1.20"
    assert event["event_type"] == "LOGIN_FAILED"
    assert event["port"] == 22


def test_invalid_ip():
    row = {
        "timestamp": "2026-11-25T10:00:01",
        "source_ip": "999.999.999.999",
        "event_type": "LOGIN_FAILED",
        "username": "admin",
        "port": "22"
    }

    with pytest.raises(ValueError):
        parse_record(row)


def test_invalid_port():
    row = {
        "timestamp": "2026-11-25T10:00:01",
        "source_ip": "192.168.1.20",
        "event_type": "LOGIN_FAILED",
        "username": "admin",
        "port": "70000"
    }

    with pytest.raises(ValueError):
        parse_record(row)


def test_missing_field():
    row = {
        "timestamp": "2026-11-25T10:00:01",
        "source_ip": "192.168.1.20"
    }

    with pytest.raises(ValueError):
        parse_record(row)
