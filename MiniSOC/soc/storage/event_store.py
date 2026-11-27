
import csv
from pathlib import Path


class EventStore:

    def __init__(self, storage_path="/content/MiniSOC/data/events.csv"):
        self.storage_path = Path(storage_path)
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)

    def save_events(self, events):
        """Append security events to CSV storage."""

        if not events:
            return 0

        if not all(isinstance(event, dict) for event in events):
            raise TypeError("Every event must be a dictionary.")

        fields = [
            "timestamp",
            "source_ip",
            "event_type",
            "username",
            "port"
        ]

        file_exists = (
            self.storage_path.exists()
            and self.storage_path.stat().st_size > 0
        )

        with open(
            self.storage_path,
            "a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fields,
                extrasaction="ignore"
            )

            if not file_exists:
                writer.writeheader()

            for event in events:
                writer.writerow(event)

        return len(events)

    def load_events(self):
        """Read stored security events."""

        if not self.storage_path.exists():
            return []

        with open(self.storage_path, "r", newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))


    def clear_events(self):
        """Clear all stored events while preserving the CSV header."""

        fields = [
            "timestamp",
            "source_ip",
            "event_type",
            "username",
            "port"
        ]

        with open(self.storage_path, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(fields)

        return True
