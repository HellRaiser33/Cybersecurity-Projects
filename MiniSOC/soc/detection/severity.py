
def calculate_severity(alert_type, count=0):
    """Assign severity based on the alert type and activity count."""

    if alert_type == "BRUTE_FORCE":
        if count >= 15:
            return "CRITICAL"
        elif count >= 5:
            return "HIGH"
        return "LOW"

    elif alert_type == "REPEATED_CONNECTIONS":
        if count >= 50:
            return "HIGH"
        elif count >= 10:
            return "MEDIUM"
        return "LOW"

    elif alert_type == "SYSTEM_ALERT":
        return "HIGH"

    return "LOW"
