
import socket
from datetime import datetime


def check_port(host, port, timeout=3):
    """Check TCP connectivity to an explicitly specified host and port."""

    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host cannot be empty.")

    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("Timeout must be positive.")

    result = {
        "host": host,
        "port": port,
        "checked_at": datetime.now().isoformat(),
        "reachable": False,
        "status": "UNREACHABLE",
        "error": None
    }

    try:
        with socket.create_connection((host, port), timeout=timeout):
            result["reachable"] = True
            result["status"] = "REACHABLE"

    except (OSError, socket.timeout) as error:
        result["error"] = str(error)

    return result
