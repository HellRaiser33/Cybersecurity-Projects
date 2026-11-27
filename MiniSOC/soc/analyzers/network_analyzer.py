
from collections import defaultdict
import ipaddress


def analyze_network_events(events, threshold=10):
    """Summarize network connection activity by source IP and port."""

    if not isinstance(threshold, int) or threshold < 1:
        raise ValueError("Threshold must be a positive integer.")

    activity = defaultdict(int)
    invalid_events = 0

    for event in events:
        if event.get("event_type") != "NETWORK_CONNECTION":
            continue

        try:
            source_ip = str(ipaddress.ip_address(event["source_ip"]))
            port = int(event["port"])

            if not 1 <= port <= 65535:
                raise ValueError("Invalid port")

        except (KeyError, ValueError, TypeError):
            invalid_events += 1
            continue

        activity[(source_ip, port)] += 1

    results = []

    for (source_ip, port), count in activity.items():
        results.append({
            "source_ip": source_ip,
            "destination_port": port,
            "connection_count": count,
            "suspicious": count >= threshold,
            "severity": "MEDIUM" if count >= threshold else "LOW"
        })

    results.sort(
        key=lambda item: item["connection_count"],
        reverse=True
    )

    return {
        "results": results,
        "invalid_events": invalid_events
    }
