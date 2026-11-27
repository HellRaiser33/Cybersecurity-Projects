
import time
import logging


def run_monitoring_cycle(log_directory, detection_function,
                         event_store=None, alert_manager=None):
    """Collect logs, detect threats, and save results."""

    from soc.collectors.log_collector import collect_sample_logs

    log_results = collect_sample_logs(log_directory)

    all_events = []

    for result in log_results:
        if "events" not in result:
            continue

        all_events.extend(result["events"])

    alerts = detection_function(all_events)

    if event_store:
        event_store.save_events(all_events)

    if alert_manager:
        alert_manager.save_alerts(alerts)

    return {
        "files_processed": len(log_results),
        "events_processed": len(all_events),
        "alerts_detected": len(alerts),
        "alerts": alerts
    }


def start_scheduler(log_directory, detection_function,
                    interval_seconds=60, event_store=None,
                    alert_manager=None, max_cycles=None):
    """Run monitoring repeatedly at the specified interval."""

    if not isinstance(interval_seconds, (int, float)):
        raise ValueError("Interval must be numeric.")

    if interval_seconds <= 0:
        raise ValueError("Interval must be positive.")

    if max_cycles is not None:
        if not isinstance(max_cycles, int) or max_cycles < 1:
            raise ValueError("max_cycles must be a positive integer.")

    cycle_count = 0

    while True:
        try:
            result = run_monitoring_cycle(
                log_directory,
                detection_function,
                event_store,
                alert_manager
            )

            cycle_count += 1

            logging.info(
                "Monitoring cycle %s completed: %s events, %s alerts",
                cycle_count,
                result["events_processed"],
                result["alerts_detected"]
            )

            print("Monitoring cycle:", cycle_count)
            print("Events:", result["events_processed"])
            print("Alerts:", result["alerts_detected"])

        except Exception as error:
            logging.exception("Monitoring cycle failed: %s", error)

        if max_cycles is not None and cycle_count >= max_cycles:
            break

        time.sleep(interval_seconds)
