
import csv
import json
import re
import ipaddress
from datetime import datetime

ALLOWED_EVENTS = {
    "LOGIN_FAILED",
    "LOGIN_SUCCESS",
    "NETWORK_CONNECTION",
    "SYSTEM_ALERT"
}

EVENT_ALIASES = {
    "FAILED_LOGIN": "LOGIN_FAILED",
    "LOGIN_FAILURE": "LOGIN_FAILED",
    "SUCCESSFUL_LOGIN": "LOGIN_SUCCESS",
    "CONNECTION": "NETWORK_CONNECTION",
    "ALERT": "SYSTEM_ALERT"
}


def parse_record(row, line_number=None):
    timestamp = row.get("timestamp") or row.get("time")
    source_ip = row.get("source_ip") or row.get("src_ip")
    event_type = row.get("event_type") or row.get("event")

    if not timestamp or not source_ip or not event_type:
        raise ValueError("Missing timestamp, source_ip or event_type.")

    timestamp = datetime.fromisoformat(str(timestamp).strip())
    source_ip = str(ipaddress.ip_address(str(source_ip).strip()))

    event_type = str(event_type).strip().upper()
    event_type = EVENT_ALIASES.get(event_type, event_type)

    if event_type not in ALLOWED_EVENTS:
        raise ValueError(f"Unsupported event type: {event_type}")

    port_value = row.get("port") or row.get("destination_port") or ""
    port = int(port_value) if str(port_value).strip() else None

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    return {
        "timestamp": timestamp.isoformat(),
        "source_ip": source_ip,
        "event_type": event_type,
        "username": str(
            row.get("username") or row.get("user") or ""
        ).strip(),
        "port": port,
        "line_number": line_number
    }


def parse_csv_log(file_path):
    events, errors = [], []

    with open(file_path, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV file has no header.")

        for number, row in enumerate(reader, start=2):
            try:
                events.append(parse_record(row, number))
            except (ValueError, TypeError) as error:
                errors.append({
                    "line_number": number,
                    "error": str(error),
                    "content": str(row)[:180]
                })

    return events, errors


def parse_json_log(file_path):
    with open(file_path, "r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if isinstance(data, dict):
        data = data.get("events", data.get("records", [data]))

    if not isinstance(data, list):
        raise ValueError("JSON must contain an event or a list of events.")

    events, errors = [], []

    for number, row in enumerate(data, start=1):
        try:
            events.append(parse_record(row, number))
        except (ValueError, TypeError, AttributeError) as error:
            errors.append({
                "line_number": number,
                "error": str(error),
                "content": str(row)[:180]
            })

    return events, errors


def parse_jsonl_log(file_path):
    events, errors = [], []

    with open(file_path, "r", encoding="utf-8-sig") as file:
        for number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                row = json.loads(line)
                events.append(parse_record(row, number))
            except (json.JSONDecodeError, ValueError, TypeError) as error:
                errors.append({
                    "line_number": number,
                    "error": str(error),
                    "content": line[:180]
                })

    return events, errors


def parse_text_log(file_path):
    events, errors = [], []

    failed_pattern = re.compile(
        r"Failed password for (?:invalid user )?(\S+) "
        r"from ([0-9a-fA-F:.]+) port (\d+)",
        re.IGNORECASE
    )

    success_pattern = re.compile(
        r"Accepted (?:password|publickey) for (\S+) "
        r"from ([0-9a-fA-F:.]+) port (\d+)",
        re.IGNORECASE
    )

    timestamp_pattern = re.compile(
        r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    )

    with open(file_path, "r", encoding="utf-8-sig", errors="replace") as file:
        for number, line in enumerate(file, start=1):
            line = line.strip()

            if not line:
                continue

            try:
                match = failed_pattern.search(line)

                if match:
                    username, source_ip, port = match.groups()
                    event_type = "LOGIN_FAILED"

                else:
                    match = success_pattern.search(line)

                    if match:
                        username, source_ip, port = match.groups()
                        event_type = "LOGIN_SUCCESS"

                    else:
                        ip_candidates = re.findall(
                            r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
                            line
                        )

                        source_ip = None
                        for candidate in ip_candidates:
                            try:
                                source_ip = str(ipaddress.ip_address(candidate))
                                break
                            except ValueError:
                                continue

                        lower = line.lower()

                        if "failed" in lower and (
                            "login" in lower or "password" in lower
                        ):
                            event_type = "LOGIN_FAILED"
                        elif "login success" in lower or "authentication success" in lower:
                            event_type = "LOGIN_SUCCESS"
                        elif "connection" in lower and source_ip:
                            event_type = "NETWORK_CONNECTION"
                        elif "security alert" in lower and source_ip:
                            event_type = "SYSTEM_ALERT"
                        else:
                            raise ValueError("Unrecognized log event.")

                        if not source_ip:
                            raise ValueError("Source IP not found.")

                        username_match = re.search(
                            r"(?:user|for)\s+([\w.@-]+)",
                            line,
                            re.IGNORECASE
                        )
                        username = username_match.group(1) if username_match else ""

                        port_match = re.search(
                            r"\bport\s+(\d+)\b",
                            line,
                            re.IGNORECASE
                        )
                        port = port_match.group(1) if port_match else None

                timestamp_match = timestamp_pattern.search(line)

                if timestamp_match:
                    timestamp = timestamp_match.group(0).replace(" ", "T")
                else:
                    # SSH syslog lines often omit the year.
                    syslog_match = re.search(
                        r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})",
                        line
                    )

                    if syslog_match:
                        month, day, clock = syslog_match.groups()
                        timestamp = datetime.strptime(
                            f"{datetime.now().year} {month} {day} {clock}",
                            "%Y %b %d %H:%M:%S"
                        ).isoformat()
                    else:
                        raise ValueError("Timestamp not found.")

                events.append(parse_record({
                    "timestamp": timestamp,
                    "source_ip": source_ip,
                    "event_type": event_type,
                    "username": username,
                    "port": port
                }, number))

            except (ValueError, TypeError) as error:
                errors.append({
                    "line_number": number,
                    "error": str(error),
                    "content": line[:180]
                })

    return events, errors


def parse_log_file(file_path):
    extension = str(file_path).lower().rsplit(".", 1)[-1]

    parsers = {
        "csv": parse_csv_log,
        "json": parse_json_log,
        "jsonl": parse_jsonl_log,
        "log": parse_text_log,
        "txt": parse_text_log
    }

    if extension not in parsers:
        raise ValueError("Supported formats: CSV, JSON, JSONL, LOG and TXT.")

    return parsers[extension](file_path)
