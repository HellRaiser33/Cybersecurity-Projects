
import json
from pathlib import Path
from datetime import datetime


class AlertManager:

    def __init__(self, storage_path="/content/MiniSOC/data/alerts.json"):
        self.storage_path = Path(storage_path)
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)

    def load_alerts(self):
        """Load previously saved alerts."""

        if not self.storage_path.exists():
            return []

        try:
            with open(self.storage_path, "r", encoding="utf-8") as file:
                alerts = json.load(file)

            if not isinstance(alerts, list):
                raise ValueError("Alert storage must contain a JSON list.")

            return alerts

        except (json.JSONDecodeError, OSError, ValueError):
            return []

    def save_alerts(self, new_alerts):
        """Append new alerts to historical storage."""

        if not isinstance(new_alerts, list):
            raise TypeError("Alerts must be provided as a list.")

        existing_alerts = self.load_alerts()

        for alert in new_alerts:
            if not isinstance(alert, dict):
                continue

            alert_record = alert.copy()
            alert_record["recorded_at"] = datetime.now().isoformat()
            existing_alerts.append(alert_record)

        with open(self.storage_path, "w", encoding="utf-8") as file:
            json.dump(existing_alerts, file, indent=4)

        return len(existing_alerts)

    def get_alert_summary(self):
        """Return counts grouped by severity."""

        alerts = self.load_alerts()

        summary = {
            "total": len(alerts),
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for alert in alerts:
            severity = alert.get("severity", "LOW")
            if severity in summary:
                summary[severity] += 1

        return summary

    def clear_alerts(self):
        """Clear historical alert storage."""

        with open(self.storage_path, "w", encoding="utf-8") as file:
            json.dump([], file, indent=4)

        return True
