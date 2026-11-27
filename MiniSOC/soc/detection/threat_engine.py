
from soc.analyzers.auth_detector import detect_brute_force
from soc.analyzers.network_analyzer import analyze_network_events
from soc.detection.severity import calculate_severity
from soc.detection.rules import DETECTION_RULES


def run_detection_engine(events):
    """Run all detection rules and return unified security alerts."""

    alerts = []

    # Authentication detection
    auth_rule = DETECTION_RULES["BRUTE_FORCE"]

    auth_alerts = detect_brute_force(
        events,
        threshold=auth_rule["threshold"],
        window_minutes=auth_rule["window_minutes"]
    )

    for alert in auth_alerts:
        alert["severity"] = calculate_severity(
            "BRUTE_FORCE",
            alert["attempts"]
        )
        alerts.append(alert)

    # Network activity detection
    network_rule = DETECTION_RULES["REPEATED_CONNECTIONS"]

    network_result = analyze_network_events(
        events,
        threshold=network_rule["threshold"]
    )

    for item in network_result["results"]:
        if item["suspicious"]:
            alerts.append({
                "alert_type": "REPEATED_CONNECTIONS",
                "source_ip": item["source_ip"],
                "destination_port": item["destination_port"],
                "attempts": item["connection_count"],
                "severity": calculate_severity(
                    "REPEATED_CONNECTIONS",
                    item["connection_count"]
                ),
                "description": (
                    f"{item['connection_count']} connections from "
                    f"{item['source_ip']} to port "
                    f"{item['destination_port']}."
                )
            })

    # System-generated alerts
    for event in events:
        if event.get("event_type") == "SYSTEM_ALERT":
            alerts.append({
                "alert_type": "SYSTEM_ALERT",
                "source_ip": event.get("source_ip"),
                "severity": calculate_severity("SYSTEM_ALERT"),
                "description": event.get(
                    "username",
                    "System security alert detected."
                )
            })

    return alerts
