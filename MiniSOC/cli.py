
import sys
from pathlib import Path

PROJECT_ROOT = Path("/content/MiniSOC")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from soc.collectors.log_collector import collect_sample_logs
from soc.collectors.network_collector import check_port
from soc.detection.threat_engine import run_detection_engine
from soc.alerts.alert_manager import AlertManager
from soc.storage.event_store import EventStore


alert_manager = AlertManager()
event_store = EventStore()


def analyze_sample_logs():
    results = collect_sample_logs(
        PROJECT_ROOT / "sample_logs"
    )

    events = []

    for result in results:
        if "events" in result:
            events.extend(result["events"])

    alerts = run_detection_engine(events)

    event_store.save_events(events)
    alert_manager.save_alerts(alerts)

    print("\\nFiles processed:", len(results))
    print("Events processed:", len(events))
    print("Alerts detected:", len(alerts))

    for alert in alerts:
        print("\\n", alert)


def show_alerts():
    print("\\nALERT SUMMARY")
    print(alert_manager.get_alert_summary())

    print("\\nALERT HISTORY")
    for alert in alert_manager.load_alerts():
        print(alert)


def network_menu():
    host = input("Enter authorized host/IP: ").strip()

    try:
        port = int(input("Enter TCP port: ").strip())
        result = check_port(host, port)
        print("\\nNETWORK RESULT")
        print(result)

    except ValueError as error:
        print("Invalid input:", error)


def main():
    while True:
        print("\\n========== MINI SOC ==========")
        print("1. Analyze sample logs")
        print("2. View alert history")
        print("3. Check network connectivity")
        print("4. Exit")

        choice = input("Select an option: ").strip()

        if choice == "1":
            analyze_sample_logs()

        elif choice == "2":
            show_alerts()

        elif choice == "3":
            network_menu()

        elif choice == "4":
            print("Exiting Mini SOC.")
            break

        else:
            print("Invalid choice. Please select 1 to 4.")


if __name__ == "__main__":
    main()
