
from pathlib import Path
from soc.analyzers.log_parser import parse_log_file

SUPPORTED_EXTENSIONS = {
    ".csv", ".json", ".jsonl", ".log", ".txt"
}


def collect_log_file(file_path):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    if not path.is_file():
        raise ValueError("The provided path is not a file.")

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("Unsupported file format.")

    events, errors = parse_log_file(path)

    return {
        "file": path.name,
        "total_records": len(events) + len(errors),
        "valid_records": len(events),
        "invalid_records": len(errors),
        "events": events,
        "errors": errors
    }


def collect_sample_logs(directory):
    directory = Path(directory)

    if not directory.exists() or not directory.is_dir():
        raise FileNotFoundError("Sample log directory is unavailable.")

    results = []

    for file_path in directory.iterdir():
        if file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue

        try:
            results.append(collect_log_file(file_path))
        except (OSError, ValueError) as error:
            results.append({
                "file": file_path.name,
                "error": str(error)
            })

    return results
