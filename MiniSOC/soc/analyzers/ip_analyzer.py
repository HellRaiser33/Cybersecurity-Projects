
import ipaddress
from collections import defaultdict


def classify_ip(ip):
    """Validate and classify an IPv4 or IPv6 address."""
    address = ipaddress.ip_address(ip)

    if address.is_loopback:
        category = "LOOPBACK"
    elif address.is_private:
        category = "PRIVATE"
    elif address.is_reserved:
        category = "RESERVED"
    elif address.is_multicast:
        category = "MULTICAST"
    else:
        category = "PUBLIC"

    return {
        "ip": str(address),
        "version": f"IPv{address.version}",
        "category": category,
        "is_private": address.is_private,
        "is_global": address.is_global
    }


def analyze_ip_activity(events):
    """Summarize authentication and security events by source IP."""
    ip_summary = defaultdict(lambda: {
        "total_events": 0,
        "failed_logins": 0,
        "successful_logins": 0,
        "network_connections": 0,
        "system_alerts": 0
    })

    for event in events:
        try:
            ip = str(ipaddress.ip_address(event["source_ip"]))
        except (KeyError, ValueError, TypeError):
            continue

        summary = ip_summary[ip]
        summary["total_events"] += 1

        event_type = event.get("event_type")

        if event_type == "LOGIN_FAILED":
            summary["failed_logins"] += 1
        elif event_type == "LOGIN_SUCCESS":
            summary["successful_logins"] += 1
        elif event_type == "NETWORK_CONNECTION":
            summary["network_connections"] += 1
        elif event_type == "SYSTEM_ALERT":
            summary["system_alerts"] += 1

    results = []

    for ip, stats in ip_summary.items():
        classification = classify_ip(ip)

        results.append({
            **classification,
            **stats,
            "suspicious": stats["failed_logins"] >= 5
        })

    return sorted(
        results,
        key=lambda item: (
            item["failed_logins"],
            item["total_events"]
        ),
        reverse=True
    )
