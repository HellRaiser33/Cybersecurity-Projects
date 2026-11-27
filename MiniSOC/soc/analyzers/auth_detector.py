
from collections import defaultdict, deque
from datetime import datetime, timedelta
import ipaddress


def detect_brute_force(events, threshold=5, window_minutes=5):
    """
    Detect repeated failed logins from the same IP within a time window.

    Returns a list of suspicious authentication alerts.
    """
    if not isinstance(threshold, int) or threshold < 2:
        raise ValueError("Threshold must be an integer of at least 2.")

    if not isinstance(window_minutes, (int, float)) or window_minutes <= 0:
        raise ValueError("Window must be a positive number of minutes.")

    failures_by_ip = defaultdict(list)

    # Keep only failed login events and validate their data.
    for event in events:
        if event.get("event_type") != "LOGIN_FAILED":
            continue

        try:
            source_ip = str(ipaddress.ip_address(event["source_ip"]))
            timestamp = datetime.fromisoformat(event["timestamp"])
        except (KeyError, ValueError, TypeError):
            continue

        failures_by_ip[source_ip].append({
            "timestamp": timestamp,
            "username": event.get("username", "").strip()
        })

    alerts = []
    time_window = timedelta(minutes=window_minutes)

    for source_ip, failures in failures_by_ip.items():
        failures.sort(key=lambda item: item["timestamp"])
        recent_failures = deque()
        ip_alert = None

        for failure in failures:
            current_time = failure["timestamp"]
            recent_failures.append(failure)

            # Remove attempts outside the rolling time window.
            while (recent_failures and
                   current_time - recent_failures[0]["timestamp"] > time_window):
                recent_failures.popleft()

            if len(recent_failures) >= threshold:
                usernames = sorted({
                    item["username"]
                    for item in recent_failures
                    if item["username"]
                })

                if ip_alert is None:
                    ip_alert = {
                        "alert_type": "BRUTE_FORCE",
                        "source_ip": source_ip,
                        "severity": "HIGH",
                        "attempts": len(recent_failures),
                        "threshold": threshold,
                        "window_minutes": window_minutes,
                        "first_seen": recent_failures[0]["timestamp"].isoformat(),
                        "last_seen": current_time.isoformat(),
                        "usernames": usernames,
                        "description": (
                            f"{len(recent_failures)} failed login attempts "
                            f"from {source_ip} within {window_minutes} minutes."
                        )
                    }
                    alerts.append(ip_alert)

                elif len(recent_failures) > ip_alert["attempts"]:
                    ip_alert["attempts"] = len(recent_failures)
                    ip_alert["first_seen"] = recent_failures[0]["timestamp"].isoformat()
                    ip_alert["last_seen"] = current_time.isoformat()
                    ip_alert["usernames"] = usernames
                    ip_alert["description"] = (
                        f"{len(recent_failures)} failed login attempts "
                        f"from {source_ip} within {window_minutes} minutes."
                    )

    return alerts
