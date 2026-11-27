
DETECTION_RULES = {
    "BRUTE_FORCE": {
        "description": "Repeated failed login attempts from one IP",
        "threshold": 5,
        "window_minutes": 5
    },
    "REPEATED_CONNECTIONS": {
        "description": "Repeated network connections to the same port",
        "threshold": 10
    },
    "SYSTEM_ALERT": {
        "description": "System-generated security alert",
        "severity": "HIGH"
    }
}
