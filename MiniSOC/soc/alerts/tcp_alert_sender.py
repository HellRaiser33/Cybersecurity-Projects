
import json
import socket


def send_alert(alert, host, port, timeout=5):
    """Send a JSON security alert to a TCP server."""

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary.")

    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host cannot be empty.")

    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid TCP port.")

    if timeout <= 0:
        raise ValueError("Timeout must be positive.")

    message = json.dumps(alert).encode("utf-8") + b"\n"

    try:
        with socket.create_connection(
            (host, port),
            timeout=timeout
        ) as connection:
            connection.sendall(message)

        return {
            "success": True,
            "message": "Alert sent successfully."
        }

    except OSError as error:
        return {
            "success": False,
            "message": str(error)
        }
